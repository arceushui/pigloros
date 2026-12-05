#![cfg(any(test, feature = "test-support"))]
//! I1 binding digest and I3 step 5 stitched grant and duplicate checks.
//!
//! The checks read only clear Event metadata and payloads, inside the caller's
//! open transaction, and only through `idx_events_entity_type` on
//! `(timeline_id, entity_id, event_type, seq)`. They are store-internal checks,
//! not an erasure read, so they also run over a frozen ancestor segment.

use pos_core::{
    CanonicalBytes, ConsentGrantedV1, ConsentRevokedV1, EntityId, Seq, TimelineId,
    EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_crypto::consent_grant::ConsentGrantPayloadV1;
use rusqlite::{params, Connection};

use super::consent_revocation_types::{
    ConsentRevocationJournalErrorV1 as Refusal, ConsentRevocationRequestV1,
};
use super::{fork_segment_length, SqliteStore};

/// The domain that separates the I1 binding digest from every other hash.
const BINDING_DOMAIN: &[u8] = b"pigloros/consent-revocation-intent/v1\0";

/// The canonical `consent.revoked.v1` payload of one intent and its I1 binding digest.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct RevocationBinding {
    /// The canonical payload with `fence_seq = requested_fence`.
    pub(super) payload: CanonicalBytes,
    /// `BLAKE3(domain || timeline_id_bytes16 || requested_fence_u64be || payload)`.
    pub(super) digest: [u8; 32],
}

/// One segment of a stitched Timeline chain, root first.
#[derive(Clone, Copy, Debug)]
pub(super) struct Segment {
    timeline: TimelineId,
    /// The logical sequence the segment inherits.
    prefix: u64,
    /// How many of the segment's own Events the next segment inherits, or all of them for the leaf.
    visible: u64,
}

impl Segment {
    /// The segment and local sequence that hold `logical`, if this segment does.
    pub(super) fn locate(&self, logical: u64) -> Option<(TimelineId, u64)> {
        logical
            .checked_sub(self.prefix)
            .filter(|local| (1..=self.visible).contains(local))
            .map(|local| (self.timeline, local))
    }
}

/// The binding of `request` at `requested_fence`.
///
/// # Errors
/// Returns [`Refusal::Corrupt`] when either coordinate is zero, so the payload has no canonical form.
pub(super) fn revocation_binding(
    request: &ConsentRevocationRequestV1,
    requested_fence: u64,
) -> Result<RevocationBinding, Refusal> {
    ConsentRevokedV1 {
        subject_id: request.subject_id,
        grantee_id: request.grantee_id,
        grant_seq: request.grant_seq,
        fence_seq: requested_fence,
    }
    .encode()
    .map_err(|_| Refusal::Corrupt)
    .map(|payload| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(BINDING_DOMAIN);
        hasher.update(&request.timeline.inner().to_bytes());
        hasher.update(&requested_fence.to_be_bytes());
        hasher.update(payload.as_slice());
        RevocationBinding {
            payload,
            digest: *hasher.finalize().as_bytes(),
        }
    })
}

/// The stitched chain's segments with the Events each one contributes.
///
/// # Errors
/// Returns [`Refusal::Corrupt`] when a Fork point lies before the inherited
/// history or beyond its parent's head, and [`Refusal::Indeterminate`] when a
/// head cannot be read.
pub(super) fn stitched_segments(
    conn: &Connection,
    chain: &[(TimelineId, Seq)],
) -> Result<Vec<Segment>, Refusal> {
    chain
        .iter()
        .enumerate()
        .map(|(index, (timeline, fork))| {
            SqliteStore::get_head_seq_on(conn, *timeline)
                .map_err(Refusal::from)
                .and_then(|head| {
                    fork_segment_length(
                        fork.as_u64(),
                        head.as_u64(),
                        chain.get(index + 1).map(|(_, next)| next.as_u64()),
                    )
                    .map_err(|_| Refusal::Corrupt)
                })
                .map(|visible| Segment {
                    timeline: *timeline,
                    prefix: fork.as_u64(),
                    visible,
                })
        })
        .collect()
}

/// Whether a grant Event for the session sits at its logical `grant_seq` in the stitched chain.
///
/// # Errors
/// Returns [`Refusal::Corrupt`] for an Event of the right type and place whose
/// payload does not decode, and [`Refusal::Indeterminate`] when the lookup fails.
pub(super) fn grant_exists(
    conn: &Connection,
    segments: &[Segment],
    request: &ConsentRevocationRequestV1,
) -> Result<bool, Refusal> {
    any_segment(segments, |segment| {
        request
            .grant_seq
            .checked_sub(segment.prefix)
            .filter(|local| (1..=segment.visible).contains(local))
            .map_or(Ok(false), |local| {
                stored_events(
                    conn,
                    segment,
                    request.subject_id,
                    EVENT_TYPE_CONSENT_GRANTED_V1,
                    (local, local),
                )
                .and_then(|events| {
                    any_event(&events, |payload| grant_names_session(payload, request))
                })
            })
    })
}

/// Whether a revocation Event for the session sits anywhere in the stitched chain's inherited history.
///
/// # Errors
/// Returns [`Refusal::Corrupt`] for a revocation Event whose payload does not
/// decode, and [`Refusal::Indeterminate`] when the lookup fails.
pub(super) fn revocation_exists(
    conn: &Connection,
    segments: &[Segment],
    request: &ConsentRevocationRequestV1,
) -> Result<bool, Refusal> {
    any_segment(segments, |segment| {
        stored_events(
            conn,
            segment,
            request.subject_id,
            EVENT_TYPE_CONSENT_REVOKED_V1,
            (1, segment.visible),
        )
        .and_then(|events| {
            any_event(&events, |payload| {
                revocation_names_session(payload, request)
            })
        })
    })
}

/// Whether `probe` holds for any segment, stopping at the first that does.
fn any_segment(
    segments: &[Segment],
    mut probe: impl FnMut(&Segment) -> Result<bool, Refusal>,
) -> Result<bool, Refusal> {
    segments.iter().try_fold(
        false,
        |found, segment| {
            if found {
                Ok(true)
            } else {
                probe(segment)
            }
        },
    )
}

/// Whether `probe` holds for any payload, stopping at the first that does.
fn any_event(
    events: &[Vec<u8>],
    mut probe: impl FnMut(&[u8]) -> Result<bool, Refusal>,
) -> Result<bool, Refusal> {
    events.iter().try_fold(
        false,
        |found, payload| {
            if found {
                Ok(true)
            } else {
                probe(payload)
            }
        },
    )
}

/// The payloads of the subject's Events of `kind` in `range` (local sequences, inclusive).
fn stored_events(
    conn: &Connection,
    segment: &Segment,
    subject_id: EntityId,
    kind: &str,
    range: (u64, u64),
) -> Result<Vec<Vec<u8>>, Refusal> {
    conn.prepare_cached(
        "SELECT payload FROM events
         WHERE timeline_id = ?1 AND entity_id = ?2 AND event_type = ?3
           AND seq >= ?4 AND seq <= ?5
         ORDER BY seq",
    )
    .and_then(|mut statement| {
        statement
            .query_map(
                params![
                    segment.timeline.to_string(),
                    subject_id.to_string(),
                    kind,
                    sql_integer(range.0),
                    sql_integer(range.1),
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .and_then(Iterator::collect)
    })
    .map_err(Refusal::from)
}

/// Whether a grant's subject and grantee are the request's.
fn names_request(
    subject: EntityId,
    grantee: EntityId,
    request: &ConsentRevocationRequestV1,
) -> bool {
    subject == request.subject_id && grantee == request.grantee_id
}

/// Whether a stored grant payload, encrypted or plaintext, names the request's subject and grantee.
fn grant_names_session(
    payload: &[u8],
    request: &ConsentRevocationRequestV1,
) -> Result<bool, Refusal> {
    ConsentGrantPayloadV1::from_bytes(payload).map_or_else(
        |_| {
            ConsentGrantedV1::decode(&CanonicalBytes::from_vec(payload.to_vec()))
                .map_err(|_| Refusal::Corrupt)
                .map(|grant| names_request(grant.subject_id, grant.grantee_id, request))
        },
        |grant| {
            Ok(names_request(
                grant.policy().subject_id,
                grant.policy().grantee_id,
                request,
            ))
        },
    )
}

/// Whether a stored revocation payload names the request's session.
fn revocation_names_session(
    payload: &[u8],
    request: &ConsentRevocationRequestV1,
) -> Result<bool, Refusal> {
    ConsentRevokedV1::decode(&CanonicalBytes::from_vec(payload.to_vec()))
        .map_err(|_| Refusal::Corrupt)
        .map(|revocation| {
            revocation.subject_id == request.subject_id
                && revocation.grantee_id == request.grantee_id
                && revocation.grant_seq == request.grant_seq
        })
}

/// A sequence as the signed integer `SQLite` stores, saturating at its maximum.
pub(super) fn sql_integer(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
