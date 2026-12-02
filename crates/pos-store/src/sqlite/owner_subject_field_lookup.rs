#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The one tag-aware lookup of the latest value of a subject field.
//!
//! `latest_subject_field_event` finds the latest committed `subject.data.v1`
//! Event of one subject and one `field_tag` in Timeline Order over the
//! stitched Fork chain. The owner field read and the owner append both call
//! it, so they cannot disagree on the latest value. A candidate whose payload
//! does not parse ends the walk as an unparsed hit; an unreadable row refuses
//! the lookup, since an older segment's value would be stale.
//!
//! It reads clear metadata and the SDP1 header only, on the caller's
//! connection and transaction.

use pos_core::clock::Seq;
use pos_core::{EntityId, Event, TimelineId};
use pos_crypto::subject_data::{SubjectDataV1, SUBJECT_DATA_EVENT_TYPE};
use rusqlite::{params, Connection};

use super::SqliteStore;

/// Every `subject.data.v1` Event of one subject within one Fork segment, newest first.
///
/// `INDEXED BY` makes a missing `idx_events_entity_type` an error, never a
/// scan. The bound is the segment's logical length: a parent segment ends at
/// its child's Fork point.
const CANDIDATES_IN_SEGMENT_SQL: &str = "SELECT seq, payload
     FROM events INDEXED BY idx_events_entity_type
     WHERE timeline_id = ?1 AND entity_id = ?2 AND event_type = ?3 AND seq <= ?4
     ORDER BY seq DESC";

/// The newest `subject.data.v1` Event of the field, and whether its payload parsed.
#[derive(Debug)]
pub(super) struct FieldHit {
    /// The stored Event, with its segment-local sequence.
    pub(super) event: Event,
    /// False when the payload is not an SDP1 payload, so its field is unknown.
    pub(super) parsed: bool,
}

/// The latest `subject.data.v1` Event of `subject` and `field_tag` in the stitched Timeline.
///
/// `Ok(None)` means no Event of the field exists in the chain. An Event whose
/// payload does not parse is returned with `parsed` false. The Event keeps its
/// segment-local sequence.
///
/// # Errors
/// Returns `Err(())` when the chain, a segment, the index, a candidate row or
/// the Event of a found row cannot be read; the latest value is then unknown
/// and the caller refuses. A found row never falls through to an older segment.
pub(super) fn latest_subject_field_event(
    conn: &Connection,
    (timeline, subject): (TimelineId, EntityId),
    field_tag: &str,
) -> Result<Option<FieldHit>, ()> {
    SqliteStore::fork_chain_on(conn, timeline)
        .map_err(drop)
        .and_then(|chain| {
            (0..chain.len()).rev().try_fold(None, |found, index| {
                found.map_or_else(
                    || segment_latest(conn, &chain, index, (subject, field_tag)),
                    |hit| Ok(Some(hit)),
                )
            })
        })
}

/// The newest hit of the field within one segment, found through the index.
fn segment_latest(
    conn: &Connection,
    chain: &[(TimelineId, Seq)],
    index: usize,
    (subject, field_tag): (EntityId, &str),
) -> Result<Option<FieldHit>, ()> {
    let member = chain[index].0;
    SqliteStore::logical_segment_length_on(conn, chain, index, member)
        .map_err(drop)
        .and_then(|length| candidate_seq(conn, (member, subject), length, field_tag))
        .and_then(|found| {
            found
                .map(|(local, parsed)| segment_hit(conn, member, (local, parsed)))
                .transpose()
        })
}

/// The local sequence of the newest candidate of the field, if any, and whether it parsed.
fn candidate_seq(
    conn: &Connection,
    (member, subject): (TimelineId, EntityId),
    length: u64,
    field_tag: &str,
) -> Result<Option<(Seq, bool)>, ()> {
    conn.prepare_cached(CANDIDATES_IN_SEGMENT_SQL)
        .map_err(drop)
        .and_then(|mut statement| {
            let found = statement
                .query_map(
                    params![
                        member.to_string(),
                        subject.to_string(),
                        SUBJECT_DATA_EVENT_TYPE,
                        i64::try_from(length).unwrap_or(i64::MAX)
                    ],
                    candidate_row,
                )
                .map_err(drop)
                .and_then(|mut rows| {
                    rows.find_map(|row| matching_candidate(row, (subject, field_tag)))
                        .transpose()
                });
            found
        })
}

/// The stored Event at `local` in the segment, as a hit.
///
/// An index row whose Event does not read, or is absent, is an inconsistent
/// store: the lookup refuses instead of walking on to an older segment, whose
/// value would be a stale latest.
fn segment_hit(
    conn: &Connection,
    member: TimelineId,
    (local, parsed): (Seq, bool),
) -> Result<FieldHit, ()> {
    SqliteStore::read_own_events_on(conn, member, local, Some(local))
        .map_err(drop)
        .and_then(|events| {
            events
                .into_iter()
                .next()
                .map(|event| FieldHit { event, parsed })
                .ok_or(())
        })
}

fn candidate_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, Vec<u8>)> {
    row.get::<_, i64>(0)
        .and_then(|seq| row.get::<_, Vec<u8>>(1).map(|payload| (seq, payload)))
}

/// `Some(Ok)` for the field's Event or an unparsed one, `None` for another
/// field's, and `Some(Err)` for a candidate row that does not read.
fn matching_candidate(
    row: rusqlite::Result<(i64, Vec<u8>)>,
    key: (EntityId, &str),
) -> Option<Result<(Seq, bool), ()>> {
    row.ok()
        .and_then(|(seq, payload)| {
            u64::try_from(seq)
                .ok()
                .map(|seq| (Seq::from_u64(seq), SubjectDataV1::from_bytes(&payload).ok()))
        })
        .map_or(Some(Err(())), |(seq, data)| classify(seq, data, key))
}

/// An unparsed candidate, or one sealed for another subject, stops the walk;
/// a parsed one counts only for its own field.
fn classify(
    seq: Seq,
    data: Option<SubjectDataV1>,
    (subject, field_tag): (EntityId, &str),
) -> Option<Result<(Seq, bool), ()>> {
    data.filter(|data| data.ciphertext().subject_id() == subject)
        .map_or(Some(Ok((seq, false))), |data| {
            (data.ciphertext().field_tag() == field_tag).then_some(Ok((seq, true)))
        })
}
