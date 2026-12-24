#![cfg(any(test, feature = "test-support"))]
//! I2, I3, I4, I6 and I9: the consent revocation journal writers.
//!
//! [`SqliteStore::begin_consent_revocation_intent`] is I2 and
//! [`SqliteStore::append_consent_revocation`] is I3. Each runs one
//! `BEGIN IMMEDIATE` transaction whose first step is the L6 generation fence,
//! and each retries a transaction that never began on the I4 schedule.
//! Compaction (I6) is part of both writers, so the journal never holds more
//! than two rows, and the ceiling-free append (I9) is the one the I3 writer
//! performs: it never consults `max_owned_events`.
//!
//! Only the lease-holding Gateway composes these writers (I7); the owner
//! composition has no API that reaches them. The I3 append is signed by the
//! Gateway's `TimelineIntegritySigning` identity inside its transaction and is
//! admitted by the `ErasureProtectedOperationV1::ConsentRevocationAppend`
//! decision, which lifts the frozen refusal and nothing else: unavailable
//! containment state still refuses, as a transient failure.
//!
//! Everything here stays test-support gated until owner activation.

use std::num::NonZeroU64;
use std::time::Duration;

use pos_core::{
    AppendDedupScope, ConsentAppendPermit, ConsentLeaseGenerationV1, ErasureProtectedOperationV1,
    Event, EventDraft, EventId, TimelineId,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::consent_revocation_checks::{
    grant_exists, revocation_binding, revocation_exists, sql_integer, stitched_segments,
    RevocationBinding,
};
use super::consent_revocation_signing::ConsentRevocationSigningV1;
use super::consent_revocation_types::{
    ConsentAuthorityErrorV1, ConsentRevocationAbortV1, ConsentRevocationAppendV1,
    ConsentRevocationIntentV1, ConsentRevocationJournalErrorV1 as Refusal,
    ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1, ConsentRevocationReceiptV1,
    ConsentRevocationRequestV1,
};
use super::gateway_consent_lease::require_current_consent_lease_generation;
use super::{
    parse_entity_id, parse_event_id, parse_timeline_id, ForkChain, SqliteStore, SQLITE_BUSY_TIMEOUT,
};

/// `state` of a row whose Event is not yet decided.
const STATE_PENDING: i64 = 1;
/// `state` of a row whose Event is committed.
const STATE_COMMITTED: i64 = 2;
/// `state` of a row that ended without an Event.
const STATE_ABORTED: i64 = 3;
/// `abort_reason` of [`ConsentRevocationAbortV1::CoordinateChanged`].
const ABORT_COORDINATE_CHANGED: i64 = 1;
/// `abort_reason` of [`ConsentRevocationAbortV1::SessionResolved`].
const ABORT_SESSION_RESOLVED: i64 = 2;

/// The sleeps before attempts 2 to 8 of the I4 schedule, in milliseconds.
///
/// With `K_BEGIN = 8` attempts the total added wait is 1.27 s.
pub(super) const BACKOFF_MILLIS: [u64; 7] = [10, 20, 40, 80, 160, 320, 640];

/// The columns of one journal row, in the order [`RawRow`] reads them.
const ROW_COLUMNS: &str = "operation_id, generation, timeline_id, subject_id, grantee_id,
    grant_seq, requested_fence, binding_digest, state, abort_reason, event_id";

/// The stored columns of one journal row.
type RawRow = (
    Vec<u8>,
    i64,
    String,
    String,
    String,
    i64,
    i64,
    Vec<u8>,
    i64,
    Option<i64>,
    Option<String>,
);

/// What I3 needs from the caller to append one revocation.
#[derive(Debug)]
pub struct ConsentRevocationAppendRequestV1 {
    /// The Timeline that holds the grant.
    pub timeline: TimelineId,
    /// Exactly one `consent.revoked.v1` draft, whose payload is the row's canonical payload.
    pub draft: EventDraft,
    /// The Gateway's consent append permit.
    pub permit: ConsentAppendPermit,
    /// The cleanup marker scope the append records.
    pub cleanup_scope: AppendDedupScope,
    /// The journal row this append completes.
    pub operation_id: ConsentRevocationOperationIdV1,
}

/// How one journal transaction attempt ended without a result.
#[derive(Debug, Eq, PartialEq)]
enum Attempt {
    /// `SQLITE_BUSY` on `BEGIN IMMEDIATE`: nothing ran, so the same attempt may repeat.
    NeverBegan,
    /// The attempt is over and must not repeat.
    Failed(Refusal),
}

impl From<Refusal> for Attempt {
    fn from(refusal: Refusal) -> Self {
        Self::Failed(refusal)
    }
}

impl From<Attempt> for Refusal {
    fn from(attempt: Attempt) -> Self {
        match attempt {
            Attempt::Failed(refusal) => refusal,
            Attempt::NeverBegan => Self::RetryBoundExhausted,
        }
    }
}

/// The I3 outcome and, when this call appended it, the revocation Event.
///
/// A frozen Timeline refuses reading the Event back, so the writer hands it on.
pub type ConsentRevocationAppendedV1 = (ConsentRevocationAppendV1, Option<Event>);

/// What an I3 transaction committed.
enum Decision {
    /// The outcome the caller receives.
    Done(ConsentRevocationAppendV1),
    /// This transaction appended the revocation Event.
    Committed(Box<Event>),
    /// The abort to `SessionResolved` committed; the caller still receives `NoConsent`.
    NoConsent,
}

/// One journal row.
struct JournalRow {
    operation_id: ConsentRevocationOperationIdV1,
    generation: u64,
    request: ConsentRevocationRequestV1,
    requested_fence: u64,
    binding_digest: [u8; 32],
    state: i64,
    abort_reason: Option<i64>,
    event_id: Option<EventId>,
}

/// The stitched chain of a Timeline and where its head is.
struct Coordinates {
    chain: ForkChain,
    /// The logical sequence the leaf inherits.
    prefix: u64,
    /// The leaf's own Events.
    owned_head: u64,
}

impl Coordinates {
    /// The logical head of the stitched Timeline.
    const fn logical_head(&self) -> u64 {
        self.prefix + self.owned_head
    }

    /// The fence the next Event takes, which must fit the signed integer the journal stores.
    fn next_fence(&self) -> Result<u64, Refusal> {
        let fence = self.logical_head() + 1;
        require(i64::try_from(fence).is_ok(), Refusal::Corrupt).map(|()| fence)
    }
}

/// `bytes` as exactly `N` bytes, else `Corrupt`.
fn exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Refusal> {
    <[u8; N]>::try_from(bytes).map_err(|_| Refusal::Corrupt)
}

/// A stored integer that must be at least one.
fn positive(value: i64) -> Result<u64, Refusal> {
    u64::try_from(value)
        .ok()
        .and_then(NonZeroU64::new)
        .map(NonZeroU64::get)
        .ok_or(Refusal::Corrupt)
}

/// The generation, grant sequence and requested fence a row stores.
fn decode_counters(
    generation: i64,
    grant_seq: i64,
    requested_fence: i64,
) -> Result<(u64, u64, u64), Refusal> {
    Ok((
        positive(generation)?,
        positive(grant_seq)?,
        positive(requested_fence)?,
    ))
}

/// `Ok` when `condition` holds, else `refusal`.
const fn require(condition: bool, refusal: Refusal) -> Result<(), Refusal> {
    if condition {
        Ok(())
    } else {
        Err(refusal)
    }
}

/// Run `effect` under the revocation append fence and keep its value.
///
/// Only a refusal of the fence itself is an error here, so containment that
/// turns unavailable after the effect committed cannot discard the committed
/// result.
fn fenced<T>(
    gate: &pos_core::ErasureContainmentGateV1,
    timeline: TimelineId,
    effect: impl FnOnce() -> T,
) -> Result<T, Attempt> {
    gate.with_fence_value(
        timeline,
        ErasureProtectedOperationV1::ConsentRevocationAppend,
        effect,
    )
    .map_err(|error| gate_refusal(pos_core::store::erasure_containment_error(error)))
}

/// Classify a refusal of the erasure gate (I4).
///
/// Unavailable containment state at the fence is transient: the fence refused
/// before the effect ran, so the same `operation_id` is retried on the
/// schedule and never becomes `Indeterminate`. Every other refusal leaves the
/// outcome unproved.
fn gate_refusal(error: pos_core::CoreError) -> Attempt {
    match error {
        pos_core::CoreError::ErasureContainmentUnavailable => Attempt::NeverBegan,
        other => Attempt::Failed(Refusal::from(other)),
    }
}

/// The L6 fence: the stored lease generation must equal `generation`.
fn fence(conn: &Connection, generation: ConsentLeaseGenerationV1) -> Result<(), Refusal> {
    require_current_consent_lease_generation(conn, generation)
        .map_err(|_| Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced))
}

/// Classify a `BEGIN IMMEDIATE` failure: only contention means nothing ran.
fn begin_failure(error: &rusqlite::Error) -> Attempt {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            Attempt::NeverBegan
        }
        _ => Attempt::Failed(Refusal::Indeterminate),
    }
}

/// Holds the connection busy timeout at zero and restores the previous value on drop.
///
/// I4 lets the schedule alone govern retries, so a contended
/// `BEGIN IMMEDIATE` must return `SQLITE_BUSY` at once instead of waiting out
/// the store's busy timeout.
struct ZeroBusyTimeout<'a> {
    conn: &'a Connection,
    previous: Duration,
}

impl<'a> ZeroBusyTimeout<'a> {
    /// Read the current busy timeout, falling back to the store default, and set zero.
    fn enter(conn: &'a Connection) -> Self {
        let previous = conn
            .pragma_query_value(None, "busy_timeout", |row| row.get::<_, i64>(0))
            .map_or(SQLITE_BUSY_TIMEOUT, |millis| {
                Duration::from_millis(millis.unsigned_abs())
            });
        conn.busy_timeout(Duration::ZERO).ok();
        Self { conn, previous }
    }
}

impl Drop for ZeroBusyTimeout<'_> {
    fn drop(&mut self) {
        self.conn.busy_timeout(self.previous).ok();
    }
}

/// Run `body` in one `BEGIN IMMEDIATE` transaction, committing on `Ok` and rolling back on `Err`.
///
/// The connection busy timeout is zero for the attempt. A `COMMIT` or
/// `ROLLBACK` that fails leaves the outcome unproved.
///
/// The zero timeout also applies to the body and the `COMMIT`. That is harmless
/// in WAL mode, which the store requires for every store file these writers
/// accept. In a rollback-journal database a `COMMIT` waiting on readers would
/// return `SQLITE_BUSY` at once and map to `Indeterminate`.
fn run_transaction<T, E: Into<Attempt>>(
    conn: &Connection,
    body: impl FnOnce(&Connection) -> Result<T, E>,
) -> Result<T, Attempt> {
    let _immediate = ZeroBusyTimeout::enter(conn);
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| begin_failure(&error))
        .and_then(|()| match body(conn) {
            Ok(value) => conn.execute_batch("COMMIT").map(|()| value).map_err(|_| {
                // A failed COMMIT can leave the transaction open.
                conn.execute_batch("ROLLBACK").ok();
                Attempt::Failed(Refusal::Indeterminate)
            }),
            Err(failure) => conn
                .execute_batch("ROLLBACK")
                .map_err(|_| Attempt::Failed(Refusal::Indeterminate))
                .and_then(|()| Err(failure.into())),
        })
}

/// Repeat `attempt` while it never began, sleeping the I4 schedule between attempts.
///
/// The first attempt runs at once; attempts 2 to 8 follow a sleep of
/// [`BACKOFF_MILLIS`]. When all eight never began the result is
/// [`Refusal::RetryBoundExhausted`].
fn with_begin_retry<T>(
    sleep: &mut dyn FnMut(Duration),
    mut attempt: impl FnMut() -> Result<T, Attempt>,
) -> Result<T, Refusal> {
    let mut outcome = attempt();
    for millis in BACKOFF_MILLIS {
        if !matches!(outcome, Err(Attempt::NeverBegan)) {
            break;
        }
        sleep(Duration::from_millis(millis));
        outcome = attempt();
    }
    outcome.map_err(Refusal::from)
}

impl JournalRow {
    /// Decode the stored columns, refusing an identity that is not a ULID or a value out of range.
    fn decode(raw: RawRow) -> Result<Self, Refusal> {
        let (
            operation_id,
            generation,
            timeline,
            subject,
            grantee,
            grant_seq,
            requested_fence,
            digest,
            state,
            abort_reason,
            event_id,
        ) = raw;
        let (generation, grant_seq, requested_fence) =
            decode_counters(generation, grant_seq, requested_fence)?;
        let request = decode_request(&timeline, &subject, &grantee, grant_seq)?;
        Ok(Self {
            operation_id: ConsentRevocationOperationIdV1::from_bytes(exact(&operation_id)?),
            generation,
            request,
            requested_fence,
            binding_digest: exact(&digest)?,
            state,
            abort_reason,
            event_id: decode_event_id(event_id)?,
        })
    }

    /// The receipt of a terminal row.
    const fn receipt(&self) -> Result<ConsentRevocationReceiptV1, Refusal> {
        match (self.state, self.event_id, self.abort_reason) {
            (STATE_COMMITTED, Some(event_id), None) => {
                Ok(ConsentRevocationReceiptV1::Committed { event_id })
            }
            (STATE_ABORTED, None, Some(ABORT_COORDINATE_CHANGED)) => Ok(
                ConsentRevocationReceiptV1::Aborted(ConsentRevocationAbortV1::CoordinateChanged),
            ),
            (STATE_ABORTED, None, Some(ABORT_SESSION_RESOLVED)) => Ok(
                ConsentRevocationReceiptV1::Aborted(ConsentRevocationAbortV1::SessionResolved),
            ),
            _ => Err(Refusal::Corrupt),
        }
    }
}

/// The request a row stores.
fn decode_request(
    timeline: &str,
    subject: &str,
    grantee: &str,
    grant_seq: u64,
) -> Result<ConsentRevocationRequestV1, Refusal> {
    Ok(ConsentRevocationRequestV1 {
        timeline: parse_timeline_id(timeline).map_err(|_| Refusal::Corrupt)?,
        subject_id: parse_entity_id(subject).map_err(|_| Refusal::Corrupt)?,
        grantee_id: parse_entity_id(grantee).map_err(|_| Refusal::Corrupt)?,
        grant_seq,
    })
}

/// The committed Event id a row stores, if any.
fn decode_event_id(stored: Option<String>) -> Result<Option<EventId>, Refusal> {
    stored
        .map(|text| parse_event_id(&text).map_err(|_| Refusal::Corrupt))
        .transpose()
}

/// The stored columns of the row the cursor is on.
fn read_raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    RawRow::try_from(row)
}

/// The row of `operation_id`, if any.
fn load_row(
    conn: &Connection,
    operation_id: ConsentRevocationOperationIdV1,
) -> Result<Option<JournalRow>, Refusal> {
    conn.query_row(
        &format!("SELECT {ROW_COLUMNS} FROM consent_revocation_journal WHERE operation_id = ?1"),
        params![operation_id.as_bytes().as_slice()],
        read_raw,
    )
    .optional()
    .map_err(Refusal::from)
    .and_then(|raw| raw.map(JournalRow::decode).transpose())
}

/// The stitched chain of `timeline` and its head.
fn chain_coordinates(conn: &Connection, timeline: TimelineId) -> Result<Coordinates, Refusal> {
    SqliteStore::fork_chain_with_leaf_head_on(conn, timeline)
        .map_err(Refusal::from)
        .map(|(chain, owned_head)| Coordinates {
            prefix: chain.last().map_or(0, |(_, fork)| fork.as_u64()),
            chain,
            owned_head,
        })
}

/// Insert one `Pending` row stamped with `generation`.
fn insert_pending_row(
    conn: &Connection,
    request: &ConsentRevocationRequestV1,
    generation: ConsentLeaseGenerationV1,
    operation_id: ConsentRevocationOperationIdV1,
    requested_fence: u64,
) -> Result<(), Refusal> {
    revocation_binding(request, requested_fence).and_then(|binding| {
        conn.execute(
            "INSERT INTO consent_revocation_journal
                 (journal_seq, operation_id, generation, timeline_id, subject_id, grantee_id,
                  grant_seq, requested_fence, binding_digest, state)
             VALUES ((SELECT COALESCE(MAX(journal_seq), 0) + 1 FROM consent_revocation_journal),
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
            params![
                operation_id.as_bytes().as_slice(),
                sql_integer(generation.get()),
                request.timeline.to_string(),
                request.subject_id.to_string(),
                request.grantee_id.to_string(),
                sql_integer(request.grant_seq),
                sql_integer(requested_fence),
                binding.digest.as_slice(),
            ],
        )
        .map(|_| ())
        .map_err(Refusal::from)
    })
}

/// I2 steps 2 to 6 after the fence: validate the session, compact, and insert the `Pending` row.
fn record_intent(
    conn: &Connection,
    request: &ConsentRevocationRequestV1,
    generation: ConsentLeaseGenerationV1,
    published: ConsentRevocationPublishedStateV1,
    expected_fence: Option<u64>,
) -> Result<ConsentRevocationIntentV1, Refusal> {
    fence(conn, generation).and_then(|()| match published {
        ConsentRevocationPublishedStateV1::Absent => Err(Refusal::NoConsent),
        ConsentRevocationPublishedStateV1::Revoked => Ok(ConsentRevocationIntentV1::AlreadyRevoked),
        ConsentRevocationPublishedStateV1::Active | ConsentRevocationPublishedStateV1::Frozen => {
            require_not_admitted_fork(conn, request.timeline)
                .and_then(|()| insert_intent(conn, request, generation, expected_fence))
        }
    })
}

/// Refuse a Timeline that is an admitted Fork, whose Events need classified authority.
fn require_not_admitted_fork(conn: &Connection, timeline: TimelineId) -> Result<(), Refusal> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM fork_admissions WHERE child_id = ?1)",
        params![timeline.to_string()],
        |row| row.get::<_, bool>(0),
    )
    .map_err(Refusal::from)
    .and_then(|admitted| require(!admitted, Refusal::AdmittedFork))
}

/// I2 steps 3 to 5: compact the terminal rows, read the head and insert the `Pending` row.
fn insert_intent(
    conn: &Connection,
    request: &ConsentRevocationRequestV1,
    generation: ConsentLeaseGenerationV1,
    expected_fence: Option<u64>,
) -> Result<ConsentRevocationIntentV1, Refusal> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM consent_revocation_journal WHERE state = 1)",
        [],
        |row| row.get::<_, bool>(0),
    )
    .map_err(Refusal::from)
    .and_then(|pending| require(!pending, Refusal::JournalBusy))
    .and_then(|()| {
        conn.execute(
            "DELETE FROM consent_revocation_journal
             WHERE state <> 1
               AND journal_seq < (SELECT MAX(journal_seq) FROM consent_revocation_journal)",
            [],
        )
        .map_err(Refusal::from)
    })
    .and_then(|_| chain_coordinates(conn, request.timeline))
    .and_then(|coordinates| {
        let head = coordinates.logical_head();
        require_expected_fence(&coordinates, expected_fence)
            // A grant at sequence zero or beyond the head cannot exist.
            .and_then(|()| require((1..=head).contains(&request.grant_seq), Refusal::NoConsent))
            .and_then(|()| record_pending(conn, request, generation, &coordinates))
    })
}

/// Refuse a caller's fence that is not the next one.
fn require_expected_fence(
    coordinates: &Coordinates,
    expected_fence: Option<u64>,
) -> Result<(), Refusal> {
    coordinates.next_fence().and_then(|next| {
        require(
            expected_fence.is_none_or(|fence| fence == next),
            Refusal::FenceMismatch,
        )
    })
}

/// Insert the `Pending` row at the next fence and report it.
fn record_pending(
    conn: &Connection,
    request: &ConsentRevocationRequestV1,
    generation: ConsentLeaseGenerationV1,
    coordinates: &Coordinates,
) -> Result<ConsentRevocationIntentV1, Refusal> {
    let operation_id = ConsentRevocationOperationIdV1::fresh();
    coordinates.next_fence().and_then(|requested_fence| {
        insert_pending_row(conn, request, generation, operation_id, requested_fence).map(|()| {
            ConsentRevocationIntentV1::Recorded {
                operation_id,
                requested_fence,
            }
        })
    })
}

/// Set a `Pending` row to `Aborted(SessionResolved)`.
fn resolve_session(conn: &Connection, row: &JournalRow) -> Result<(), Refusal> {
    conn.execute(
        "UPDATE consent_revocation_journal SET state = 3, abort_reason = 2
         WHERE operation_id = ?1 AND state = 1",
        params![row.operation_id.as_bytes().as_slice()],
    )
    .map_err(Refusal::from)
    .and_then(|changed| require(changed == 1, Refusal::Corrupt))
}

/// I3 step 4: abort the row with `CoordinateChanged`, compact, and insert the successor.
fn abort_with_successor(
    conn: &Connection,
    generation: ConsentLeaseGenerationV1,
    row: &JournalRow,
    fence: u64,
) -> Result<Decision, Refusal> {
    let successor = ConsentRevocationOperationIdV1::fresh();
    conn.execute(
        "UPDATE consent_revocation_journal SET state = 3, abort_reason = 1
         WHERE operation_id = ?1 AND state = 1",
        params![row.operation_id.as_bytes().as_slice()],
    )
    .map_err(Refusal::from)
    .and_then(|changed| require(changed == 1, Refusal::Corrupt))
    .and_then(|()| {
        conn.execute(
            "DELETE FROM consent_revocation_journal WHERE state <> 1 AND operation_id <> ?1",
            params![row.operation_id.as_bytes().as_slice()],
        )
        .map_err(Refusal::from)
    })
    .and_then(|_| insert_pending_row(conn, &row.request, generation, successor, fence))
    .map(|()| {
        Decision::Done(ConsentRevocationAppendV1::CoordinateChanged {
            successor,
            requested_fence: fence,
        })
    })
}

/// How many journal rows `filter` selects, with `bound` bound as `?1`, `?2` and so on.
fn journal_rows(conn: &Connection, filter: &str, bound: &[i64]) -> Result<i64, Refusal> {
    conn.query_row(
        &format!("SELECT count(*) FROM consent_revocation_journal WHERE {filter}"),
        rusqlite::params_from_iter(bound),
        |row| row.get::<_, i64>(0),
    )
    .map_err(Refusal::from)
}

/// The re-stamped `Pending` row: its identity, session and requested fence.
pub type RestampedPendingV1 = (
    ConsentRevocationOperationIdV1,
    ConsentRevocationRequestV1,
    u64,
);

/// I5 steps 4 and 5: refuse a journal that is too big or from a later generation, then re-stamp.
fn restamp_pending(
    conn: &Connection,
    generation: ConsentLeaseGenerationV1,
) -> Result<Option<RestampedPendingV1>, Refusal> {
    fence(conn, generation)
        .and_then(|()| {
            journal_rows(
                conn,
                "generation > ?1 OR generation < 1",
                &[sql_integer(generation.get())],
            )
        })
        .and_then(|later| require(later == 0, Refusal::Corrupt))
        .and_then(|()| journal_rows(conn, "1", &[]))
        .and_then(|rows| require(rows <= 2, Refusal::Corrupt))
        .and_then(|()| {
            conn.execute(
                "UPDATE consent_revocation_journal SET generation = ?1 WHERE state = 1",
                params![sql_integer(generation.get())],
            )
            .map_err(Refusal::from)
        })
        .and_then(|_| {
            conn.query_row(
                &format!("SELECT {ROW_COLUMNS} FROM consent_revocation_journal WHERE state = 1"),
                [],
                read_raw,
            )
            .optional()
            .map_err(Refusal::from)
        })
        .and_then(|raw| raw.map(JournalRow::decode).transpose())
        .map(|row| row.map(|row| (row.operation_id, row.request, row.requested_fence)))
}

impl SqliteStore {
    /// I5 steps 4 and 5: re-stamp the `Pending` row to the new lease generation.
    ///
    /// The Gateway runs this under the coordinator after L5, then drives I3
    /// on the returned operation, so a row left by an earlier lease holder
    /// passes I3's generation check. The transaction fences the lease
    /// generation, refuses a journal of more than two rows or with a row of a
    /// later generation as `Corrupt`, and returns the `Pending` row, if any,
    /// read in the same transaction. Terminal rows keep their generation. The
    /// Event readback of `Committed` rows and the publication of the
    /// authority are the Gateway's, so they are not part of this writer.
    ///
    /// # Errors
    /// Returns `Authority(LeaseFenced)` when the lease generation differs,
    /// `Corrupt`, `RetryBoundExhausted` and `Indeterminate`.
    pub fn restamp_pending_consent_revocation(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Option<RestampedPendingV1>, Refusal> {
        with_begin_retry(sleep, || {
            run_transaction(&self.conn, |conn| restamp_pending(conn, generation))
        })
    }

    /// I2: record the durable intent to revoke one session.
    ///
    /// The caller holds the coordinator and the authority guard, and reads
    /// `published` under them. The transaction fences the lease generation,
    /// refuses an absent grant with `NoConsent`, reports an existing
    /// revocation as [`ConsentRevocationIntentV1::AlreadyRevoked`] without a
    /// write, compacts the terminal rows (I6), and commits one `Pending` row
    /// at `requested_fence = head + 1`. A `Frozen` Timeline skips the
    /// published-state check; I3's stitched checks then decide. An admitted
    /// Fork is refused with `AdmittedFork` before any row is written, because
    /// I3 could never commit its Event. The caller
    /// installs `R-1` only after this returns.
    ///
    /// A transaction that never began is retried on the I4 schedule with
    /// `sleep`, which receives each delay.
    ///
    /// # Errors
    /// Returns `Authority(LeaseFenced)` when the lease generation differs,
    /// `NoConsent`, `AdmittedFork` for an admitted Fork, `JournalBusy` when a `Pending` row exists,
    /// `FenceMismatch`, writing nothing, when `expected_fence` is not the next sequence,
    /// `RetryBoundExhausted` when no attempt began, `Corrupt` and
    /// `Indeterminate`.
    pub fn begin_consent_revocation_intent(
        &self,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
        published: ConsentRevocationPublishedStateV1,
        expected_fence: Option<u64>,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        with_begin_retry(sleep, || {
            run_transaction(&self.conn, |conn| {
                record_intent(conn, request, generation, published, expected_fence)
            })
        })
    }

    /// I3: append one `consent.revoked.v1` idempotently for a journal row.
    ///
    /// One transaction fences the lease generation, looks the row up
    /// (`UnknownOperation` when absent, its receipt when terminal), requires
    /// the row's generation, and runs the coordinate check. A moved
    /// coordinate aborts the row and returns the successor. Otherwise the
    /// stitched grant and duplicate checks decide: no grant commits
    /// `Aborted(SessionResolved)` and returns `NoConsent`, and an existing
    /// revocation commits `Aborted(SessionResolved)` with no Event. Only then
    /// is the revocation appended, without any owned-event ceiling (I9), with
    /// its cleanup marker and `Committed`.
    ///
    /// The Event is signed by `signing` inside the transaction. An identity
    /// that is absent, inactive, destroyed or pending destruction refuses with
    /// `SigningIdentityUnavailable`, which rolls back and leaves the row
    /// `Pending`.
    ///
    /// # Errors
    /// Returns `Authority(LeaseFenced)` for a wrong permit, a lease
    /// generation mismatch or a row of another generation, `Corrupt` for a
    /// draft that is not the row's canonical revocation, `NoConsent`,
    /// `UnknownOperation`, `SigningIdentityUnavailable`, `RetryBoundExhausted`, and
    /// `Indeterminate` for any
    /// store refusal other than unavailable erasure containment state, which
    /// is transient and retried like a transaction that never began
    /// (`RetryBoundExhausted` once the schedule runs out).
    pub fn append_consent_revocation(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationAppendedV1, Refusal> {
        require(
            self.consent_permits.gateway() == Some(request.permit),
            Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced),
        )
        .and_then(|()| {
            crate::ensure_gateway_consent_revocation(
                std::slice::from_ref(&request.draft),
                request.timeline,
            )
            .map_err(|_| Refusal::Corrupt)
        })
        .and_then(|()| {
            with_begin_retry(sleep, || self.append_attempt(request, signing, generation))
        })
    }

    /// One I3 attempt under the erasure fence.
    fn append_attempt(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
    ) -> Result<ConsentRevocationAppendedV1, Attempt> {
        self.validated_erasure_gate()
            .map_err(gate_refusal)
            .and_then(|gate| {
                fenced(&gate, request.timeline, || {
                    run_transaction(&self.conn, |conn| {
                        self.append_body(conn, request, signing, generation)
                    })
                })
            })
            .and_then(std::convert::identity)
            .and_then(|decision| match decision {
                Decision::Done(appended) => Ok((appended, None)),
                Decision::Committed(event) => Ok((
                    ConsentRevocationAppendV1::Receipt(ConsentRevocationReceiptV1::Committed {
                        event_id: event.id,
                    }),
                    Some(*event),
                )),
                Decision::NoConsent => Err(Attempt::Failed(Refusal::NoConsent)),
            })
    }

    /// I3 steps 1 to 3: fence, recheck the inventory data version and answer from the row.
    ///
    /// A data version that moved after the gate was validated fails before
    /// any write, so the attempt never began and is retried.
    fn append_body(
        &self,
        conn: &Connection,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
    ) -> Result<Decision, Attempt> {
        fence(conn, generation)
            .map_err(Attempt::from)
            .and_then(|()| {
                self.validate_erasure_inventory_data_version()
                    .map_err(gate_refusal)
            })
            .and_then(|()| {
                self.append_row(conn, (request, signing), generation)
                    .map_err(Attempt::from)
            })
    }

    /// I3 steps 2 and 3: look the row up and answer a terminal row.
    fn append_row(
        &self,
        conn: &Connection,
        (request, signing): (
            &ConsentRevocationAppendRequestV1,
            &ConsentRevocationSigningV1<'_>,
        ),
        generation: ConsentLeaseGenerationV1,
    ) -> Result<Decision, Refusal> {
        load_row(conn, request.operation_id)
            .and_then(|row| row.ok_or(Refusal::UnknownOperation))
            .and_then(|row| {
                require(row.request.timeline == request.timeline, Refusal::Corrupt).map(|()| row)
            })
            .and_then(|row| match row.state {
                STATE_PENDING => self.append_pending(conn, (request, signing), generation, &row),
                _ => row
                    .receipt()
                    .map(|receipt| Decision::Done(ConsentRevocationAppendV1::Receipt(receipt))),
            })
    }

    /// I3 steps 3 and 4 for a `Pending` row: the generation and the coordinate check.
    fn append_pending(
        &self,
        conn: &Connection,
        (request, signing): (
            &ConsentRevocationAppendRequestV1,
            &ConsentRevocationSigningV1<'_>,
        ),
        generation: ConsentLeaseGenerationV1,
        row: &JournalRow,
    ) -> Result<Decision, Refusal> {
        require(
            row.generation == generation.get(),
            Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced),
        )
        .and_then(|()| chain_coordinates(conn, row.request.timeline))
        .and_then(|coordinates| {
            revocation_binding(&row.request, row.requested_fence)
                .and_then(|binding| {
                    require(binding.digest == row.binding_digest, Refusal::Corrupt)
                        .map(|()| binding)
                })
                .and_then(|binding| {
                    coordinates.next_fence().and_then(|fence| {
                        if fence == row.requested_fence {
                            self.decide_session(
                                conn,
                                (request, signing),
                                row,
                                &coordinates,
                                &binding,
                            )
                        } else {
                            abort_with_successor(conn, generation, row, fence)
                        }
                    })
                })
        })
    }

    /// I3 step 5: the stitched grant and duplicate checks, then the append.
    fn decide_session(
        &self,
        conn: &Connection,
        append: (
            &ConsentRevocationAppendRequestV1,
            &ConsentRevocationSigningV1<'_>,
        ),
        row: &JournalRow,
        coordinates: &Coordinates,
        binding: &RevocationBinding,
    ) -> Result<Decision, Refusal> {
        stitched_segments(conn, &coordinates.chain).and_then(|segments| {
            grant_exists(conn, &segments, &row.request).and_then(|granted| {
                if !granted {
                    return resolve_session(conn, row).map(|()| Decision::NoConsent);
                }
                revocation_exists(conn, &segments, &row.request).and_then(|revoked| {
                    if revoked {
                        resolve_session(conn, row).map(|()| {
                            Decision::Done(ConsentRevocationAppendV1::Receipt(
                                ConsentRevocationReceiptV1::Aborted(
                                    ConsentRevocationAbortV1::SessionResolved,
                                ),
                            ))
                        })
                    } else {
                        self.commit_revocation(conn, append, row, coordinates, binding)
                    }
                })
            })
        })
    }

    /// I3 step 6 and I9: append the draft without a ceiling and mark the row `Committed`.
    fn commit_revocation(
        &self,
        conn: &Connection,
        (request, signing): (
            &ConsentRevocationAppendRequestV1,
            &ConsentRevocationSigningV1<'_>,
        ),
        row: &JournalRow,
        coordinates: &Coordinates,
        binding: &RevocationBinding,
    ) -> Result<Decision, Refusal> {
        require(
            request.draft.payload.as_slice() == binding.payload.as_slice()
                && request.draft.entity == row.request.subject_id,
            Refusal::Corrupt,
        )
        .and_then(|()| {
            self.ensure_generic_fork_append_is_rejected(request.timeline)
                .map_err(Refusal::from)
        })
        .and_then(|()| {
            Self::timeline_owner_in_transaction(conn, request.timeline).map_err(Refusal::from)
        })
        .and_then(|existing_owner| {
            crate::ensure_gateway_consent_drafts(
                std::slice::from_ref(&request.draft),
                request.timeline,
                existing_owner,
                coordinates.logical_head() + 1,
            )
            .map_err(Refusal::from)
        })
        .and_then(|_| {
            self.append_signed_revocation(
                request.timeline,
                (coordinates.owned_head, coordinates.prefix),
                request.draft.clone(),
                signing,
            )
            .and_then(|event| {
                conn.execute(
                    "INSERT OR IGNORE INTO pending_append_identity_cleanup (scope_key)
                     VALUES (?1)",
                    params![request.cleanup_scope.as_bytes().as_slice()],
                )
                .map_err(Refusal::from)
                .map(|_| event)
            })
        })
        .and_then(|event| {
            conn.execute(
                "UPDATE consent_revocation_journal SET state = 2, event_id = ?1
                 WHERE operation_id = ?2 AND state = 1",
                params![event.id.to_string(), row.operation_id.as_bytes().as_slice()],
            )
            .map_err(Refusal::from)
            .and_then(|changed| require(changed == 1, Refusal::Corrupt))
            .map(|()| Decision::Committed(Box::new(event)))
        })
    }
}

mod inventory;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
