#![cfg(any(test, feature = "test-support"))]
//! The startup readback of the journal rows (steps 3 and 4).
//!
//! [`SqliteStore::verify_consent_revocation_journal`] reads every row in one
//! `BEGIN IMMEDIATE` transaction behind the L6 fence. A `Committed` row on a
//! frozen Timeline is verified by that Timeline's B6 row alone and no Event is
//! read; any other `Committed` row must sit at its `requested_fence` in the
//! stitched history with the exact revocation payload, subject and binding
//! digest. Every Event read runs under the erasure read gate, so a Timeline
//! the gate freezes without a B6 row is an incomplete inventory. Step 5
//! (re-driving the `Pending` row) and step 6 (publication) belong to the
//! Gateway coordinator and are not part of this readback.

use std::time::Duration;

use pos_core::{
    ConsentLeaseGenerationV1, ErasureContainmentGateV1, ErasureProtectedOperationV1, TimelineId,
    EVENT_TYPE_CONSENT_REVOKED_V1,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    chain_coordinates, fence, gate_refusal, read_raw, require, run_transaction, with_begin_retry,
    Attempt, JournalRow, Refusal, SqliteStore, ROW_COLUMNS, STATE_ABORTED, STATE_COMMITTED,
    STATE_PENDING,
};
use crate::sqlite::consent_revocation_checks::{
    revocation_binding, sql_integer, stitched_segments, Segment,
};
use crate::sqlite::erasure_fence_rows::row_parses_sql;

/// The most rows the journal may hold (I6).
const MAX_ROWS: usize = 2;

/// The `(event_id, event_type, payload, entity_id)` columns of one stored Event.
type StoredEvent = (String, String, Vec<u8>, String);

/// The two counts of the B6 row query.
fn read_counts(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, i64)> {
    <(i64, i64)>::try_from(row)
}

/// The stored columns of one Event.
fn read_stored(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredEvent> {
    StoredEvent::try_from(row)
}

/// Every row of the journal, oldest first.
fn all_rows(conn: &Connection) -> Result<Vec<JournalRow>, Refusal> {
    conn.prepare(&format!(
        "SELECT {ROW_COLUMNS} FROM consent_revocation_journal ORDER BY journal_seq"
    ))
    .and_then(|mut statement| {
        statement
            .query_map([], read_raw)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
    })
    .map_err(Refusal::from)
    .and_then(|raws| raws.into_iter().map(JournalRow::decode).collect())
}

/// Whether the exact Timeline has a B6 erasure fence row (`AccessFrozen` or later).
///
/// # Errors
/// Returns [`Refusal::Indeterminate`] when the rows cannot be read and
/// [`Refusal::Corrupt`] when a row for the Timeline does not parse.
fn timeline_is_frozen(conn: &Connection, row: &JournalRow) -> Result<bool, Refusal> {
    conn.query_row(
        concat!(
            "SELECT count(*), COALESCE(SUM(",
            row_parses_sql!(),
            "), 0) FROM erasure_fence_rows WHERE timeline_id = ?1"
        ),
        params![row.request.timeline.to_string()],
        read_counts,
    )
    .map_err(Refusal::from)
    .and_then(|(rows, well_formed)| {
        require(rows == well_formed, Refusal::Corrupt).map(|()| rows > 0)
    })
}

/// The Event stored at logical sequence `logical` of the stitched chain.
fn event_at(
    conn: &Connection,
    segments: &[Segment],
    logical: u64,
) -> Result<Option<StoredEvent>, Refusal> {
    segments
        .iter()
        .find_map(|segment| segment.locate(logical))
        .map_or(Ok(None), |(timeline, local)| {
            conn.query_row(
                "SELECT event_id, event_type, payload, entity_id FROM events
                 WHERE timeline_id = ?1 AND seq = ?2",
                params![timeline.to_string(), sql_integer(local)],
                read_stored,
            )
            .optional()
            .map_err(Refusal::from)
        })
}

/// The Event of the row's `requested_fence` in the stitched history, read under the erasure read gate.
///
/// A refusal of the gate is an incomplete inventory.
fn stored_event(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    row: &JournalRow,
) -> Result<Option<StoredEvent>, Refusal> {
    let read = || {
        chain_coordinates(conn, row.request.timeline)
            .and_then(|coordinates| stitched_segments(conn, &coordinates.chain))
            .and_then(|segments| event_at(conn, &segments, row.requested_fence))
    };
    gate.with_fence_value(
        row.request.timeline,
        ErasureProtectedOperationV1::Read,
        read,
    )
    .map_err(|_| Refusal::InventoryIncomplete)
    .and_then(std::convert::identity)
}

/// I5 step 3 for one `Committed` row on an unfrozen Timeline.
fn verify_event(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    row: &JournalRow,
) -> Result<(), Refusal> {
    row.event_id.ok_or(Refusal::Corrupt).and_then(|event_id| {
        revocation_binding(&row.request, row.requested_fence).and_then(|binding| {
            require(binding.digest == row.binding_digest, Refusal::Corrupt).and_then(|()| {
                let expected = (
                    event_id.to_string(),
                    EVENT_TYPE_CONSENT_REVOKED_V1.to_owned(),
                    binding.payload.as_slice().to_vec(),
                    row.request.subject_id.to_string(),
                );
                stored_event(conn, gate, row)
                    .and_then(|stored| require(stored == Some(expected), Refusal::Corrupt))
            })
        })
    })
}

/// I5 step 3 for one row: only a `Committed` row is checked.
fn verify_committed(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    row: &JournalRow,
) -> Result<(), Refusal> {
    if row.state != STATE_COMMITTED {
        return Ok(());
    }
    timeline_is_frozen(conn, row).and_then(|frozen| {
        if frozen {
            Ok(())
        } else {
            verify_event(conn, gate, row)
        }
    })
}

/// I5 step 3 over every row; any failure is an incomplete inventory.
fn verify_committed_rows(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    rows: &[JournalRow],
) -> Result<(), Refusal> {
    rows.iter()
        .try_for_each(|row| verify_committed(conn, gate, row))
        .map_err(|_| Refusal::InventoryIncomplete)
}

/// I5 step 4 for one `Aborted` row on an unfrozen Timeline: the revocation Event must not exist at its fence.
fn reject_abort_event(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    row: &JournalRow,
) -> Result<(), Refusal> {
    revocation_binding(&row.request, row.requested_fence).and_then(|binding| {
        stored_event(conn, gate, row).and_then(|stored| {
            require(
                !stored.is_some_and(|(_, kind, payload, _)| {
                    kind == EVENT_TYPE_CONSENT_REVOKED_V1 && payload == binding.payload.as_slice()
                }),
                Refusal::Corrupt,
            )
        })
    })
}

/// I5 step 4 for one row: only an `Aborted` row is checked, and a frozen Timeline's Event is never read.
fn reject_contradicted_abort(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    row: &JournalRow,
) -> Result<(), Refusal> {
    if row.state != STATE_ABORTED {
        return Ok(());
    }
    timeline_is_frozen(conn, row).and_then(|frozen| {
        if frozen {
            Ok(())
        } else {
            reject_abort_event(conn, gate, row)
        }
    })
}

/// Whether a row's fields agree with its state: a `Pending` row has no Event or abort reason.
const fn row_is_consistent(row: &JournalRow) -> bool {
    if row.state == STATE_PENDING {
        row.event_id.is_none() && row.abort_reason.is_none()
    } else {
        row.receipt().is_ok()
    }
}

/// The row count, generation and `Pending` count the journal may hold.
fn rows_within_bounds(rows: &[JournalRow], generation: ConsentLeaseGenerationV1) -> bool {
    rows.len() <= MAX_ROWS
        && rows.iter().all(|row| row.generation <= generation.get())
        && rows.iter().filter(|row| row.state == STATE_PENDING).count() <= 1
}

/// Whether a row's binding digest is the one its own request and fence give.
fn binds_its_own_request(row: &JournalRow) -> Result<(), Refusal> {
    revocation_binding(&row.request, row.requested_fence)
        .and_then(|binding| require(binding.digest == row.binding_digest, Refusal::Corrupt))
}

/// I5 step 4: no extra row, no newer generation and no row that contradicts its fields or Event.
fn reject_extra_rows(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    rows: &[JournalRow],
    generation: ConsentLeaseGenerationV1,
) -> Result<(), Refusal> {
    require(
        rows_within_bounds(rows, generation) && rows.iter().all(row_is_consistent),
        Refusal::Corrupt,
    )
    .and_then(|()| rows.iter().try_for_each(binds_its_own_request))
    .and_then(|()| {
        rows.iter()
            .try_for_each(|row| reject_contradicted_abort(conn, gate, row))
    })
}

/// The Timelines the rows name that have no B6 row, each once, in row order.
fn unfrozen_row_timelines(
    conn: &Connection,
    rows: &[JournalRow],
) -> Result<Vec<TimelineId>, Refusal> {
    rows.iter().try_fold(Vec::new(), |mut named, row| {
        let timeline = row.request.timeline;
        if named.contains(&timeline) {
            return Ok(named);
        }
        timeline_is_frozen(conn, row).map(|frozen| {
            if !frozen {
                named.push(timeline);
            }
            named
        })
    })
}

/// One I5 readback transaction body.
fn inventory(
    conn: &Connection,
    gate: &ErasureContainmentGateV1,
    generation: ConsentLeaseGenerationV1,
) -> Result<(), Refusal> {
    fence(conn, generation)
        .and_then(|()| all_rows(conn))
        .and_then(|rows| {
            verify_committed_rows(conn, gate, &rows)
                .and_then(|()| reject_extra_rows(conn, gate, &rows, generation))
        })
}

impl SqliteStore {
    /// One readback body: recheck the inventory data version, then read the journal.
    ///
    /// A data version that moved after the gate was validated fails before
    /// any read, so the attempt never began and is retried.
    pub(super) fn readback(
        &self,
        conn: &Connection,
        gate: &ErasureContainmentGateV1,
        generation: ConsentLeaseGenerationV1,
    ) -> Result<(), Attempt> {
        self.validate_erasure_inventory_data_version()
            .map_err(gate_refusal)
            .and_then(|()| inventory(conn, gate, generation).map_err(Attempt::from))
    }

    /// Verify every `Committed` row and reject extra rows (I5 steps 3 and 4).
    ///
    /// The transaction retries on the I4 schedule while it never begins,
    /// including while the erasure gate is unbound or unavailable.
    ///
    /// Any failure of step 3 gives `InventoryIncomplete` (the ADR's literal
    /// wording), including a failed or indeterminate read of the B6 row or the
    /// Event, and a refusal of the erasure read gate. Step 4 and the row reads
    /// may instead give `Corrupt` or `Indeterminate`.
    ///
    /// # Errors
    /// Returns `Authority(LeaseFenced)` for a stale lease generation,
    /// `InventoryIncomplete` when a `Committed` row cannot be verified (by its
    /// B6 row on a frozen Timeline, otherwise by its Event), `Corrupt` for a
    /// row that does not decode, a row of a newer generation, a third row, a
    /// second `Pending` row or a row whose fields contradict its state, and
    /// `RetryBoundExhausted` or `Indeterminate` for a transaction that never
    /// began or whose outcome is unknown.
    pub fn verify_consent_revocation_journal(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), Refusal> {
        with_begin_retry(sleep, || {
            self.validated_erasure_gate()
                .map_err(gate_refusal)
                .and_then(|gate| {
                    run_transaction(&self.conn, |conn| self.readback(conn, &gate, generation))
                })
        })
    }

    /// The Timelines the journal rows name, except frozen ones, each once, in row order.
    ///
    /// Every row counts, whatever its state. A Timeline with a B6 row is
    /// frozen and left out.
    ///
    /// # Errors
    /// Returns `Authority(LeaseFenced)` for a stale lease generation,
    /// `Corrupt` for a row that does not decode, a third row or a malformed B6 row, and
    /// `RetryBoundExhausted` or `Indeterminate` for a transaction that never
    /// began or whose outcome is unknown.
    pub fn consent_revocation_journal_timelines(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Vec<TimelineId>, Refusal> {
        with_begin_retry(sleep, || {
            run_transaction(&self.conn, |conn| {
                fence(conn, generation)
                    .and_then(|()| all_rows(conn))
                    .and_then(|rows| {
                        require(rows.len() <= MAX_ROWS, Refusal::Corrupt)
                            .and_then(|()| unfrozen_row_timelines(conn, &rows))
                    })
            })
        })
    }
}
