//! The commit command of a Replay request.
//!
//! One call runs inside one store command: it looks the claim key up again,
//! checks the quotas, opens the host Timeline and the actor root, and appends
//! the `RRC1` content Event and then the `RRQ1` claim. A Replay counts as one
//! member.

use std::{sync::PoisonError, time::Instant};

use pos_core::{counterfactual_requests_timeline, EntityId, Event};
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

use super::{
    actor_root, append, check_members, claim_of, content_event, current_root, open_timelines,
    plan::keyed_entity, read_actor_root, CommitErrorV1, CommitLimitsV1, CommitStateV1,
    RequestedMembers,
};
use crate::executor::counterfactual::{
    host::{scan_requests, REQUEST_EVENT_TYPE},
    rebuild::HostClassificationV1,
    records::{
        replay::{ReplayClaimRecordV1, ReplayContentV1, ReplayRequestV1},
        EventRefV1, RequestedClaimV1,
    },
    replay::replay_content,
};

/// The claim key tag of a Replay.
const REPLAY_TAG: u8 = 0x03;
/// The members a Replay counts as.
const MEMBERS: u8 = 1;

/// One Replay commit as the Gateway decided it.
#[derive(Clone, Debug)]
pub(crate) struct ReplayCommitV1 {
    pub(crate) principal_id: [u8; 16],
    pub(crate) actor: Ulid,
    pub(crate) entity: EntityId,
    pub(crate) request: ReplayRequestV1,
    pub(crate) request_digest: [u8; 32],
    pub(crate) now: Instant,
}

/// What the admission of a fresh Replay fixes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReplayBindingV1 {
    pub(crate) consent_ref: Ulid,
    pub(crate) profile_digest: [u8; 32],
    pub(crate) mode_profile_digest: [u8; 32],
    pub(crate) replay_claim: RequestedClaimV1,
}

/// The claim a Replay commit answers with.
#[derive(Clone, Debug)]
pub(crate) struct CommittedReplayV1 {
    pub(crate) claim_event_id: Ulid,
    pub(crate) claim: ReplayClaimRecordV1,
    pub(crate) content: ReplayContentV1,
}

/// The entity of a Replay claim key, equal for every retry with the same key.
pub(crate) fn replay_entity(
    principal_id: [u8; 16],
    actor: Ulid,
    idempotency_key: &[u8],
) -> EntityId {
    keyed_entity(REPLAY_TAG, principal_id, actor, idempotency_key)
}

/// Count a stored claim the ledger missed after an append that errored.
fn count_stored_replay(
    state: &CommitStateV1<'_>,
    events: &[Event],
    claim_event_id: Ulid,
    claim: &ReplayClaimRecordV1,
    now: Instant,
) {
    let mut quota = state.quota();
    quota.admit_claim(
        claim_event_id,
        claim.principal_id,
        claim.actor_entity_id,
        MEMBERS,
        now,
    );
    if HostClassificationV1::of(events)
        .marker_of(claim_event_id)
        .is_some()
    {
        quota.claim_ended(claim_event_id);
    }
}

/// The stored claim of `event`, when it is for the request of `commit`.
fn matched_replay(
    host: &mut ErasureExecutionHostV1,
    event: &Event,
    claim: ReplayClaimRecordV1,
    commit: &ReplayCommitV1,
) -> Result<CommittedReplayV1, CommitErrorV1> {
    let root = pos_core::TimelineId::from_ulid(claim.request_content_ref.timeline_id);
    read_actor_root(host, root)
        .map_err(CommitErrorV1::from)
        .and_then(|events| {
            replay_content(&events, event.entity, &claim).ok_or(CommitErrorV1::Internal)
        })
        .and_then(|content| {
            if content.request_digest != commit.request_digest {
                return Err(CommitErrorV1::IdempotencyConflict);
            }
            Ok(CommittedReplayV1 {
                claim_event_id: event.id.inner(),
                claim,
                content,
            })
        })
}

/// The claim the key of `commit` already has, if any. A stored claim the
/// ledger misses is counted.
///
/// # Errors
/// [`CommitErrorV1::Deleted`] when its content is erased,
/// [`CommitErrorV1::IdempotencyConflict`] when it is for another request, and
/// the causes of a failed read.
pub(crate) fn lookup_replay(
    host: &mut ErasureExecutionHostV1,
    state: &CommitStateV1<'_>,
    commit: &ReplayCommitV1,
) -> Result<Option<CommittedReplayV1>, CommitErrorV1> {
    scan_requests(host)
        .map_err(CommitErrorV1::from)
        .and_then(|scan| {
            claim_of(&scan.events, commit.entity)
                .map(|event| {
                    ReplayClaimRecordV1::from_payload(event.payload.as_slice())
                        .ok()
                        .ok_or(CommitErrorV1::Internal)
                        .and_then(|claim| {
                            let id = event.id.inner();
                            count_stored_replay(state, &scan.events, id, &claim, commit.now);
                            matched_replay(host, event, claim, commit)
                        })
                })
                .transpose()
        })
}

/// The content record and the claim, complete but for the content reference.
fn records_of(
    commit: &ReplayCommitV1,
    binding: ReplayBindingV1,
    root: Ulid,
) -> (ReplayContentV1, ReplayClaimRecordV1) {
    let content = ReplayContentV1 {
        request: commit.request.clone(),
        request_digest: commit.request_digest,
        replay_claim: binding.replay_claim,
    };
    let claim = ReplayClaimRecordV1 {
        principal_id: Ulid::from_bytes(commit.principal_id),
        actor_entity_id: commit.actor,
        export_id: commit.request.export_id,
        profile_id: commit.request.profile_id.clone(),
        profile_digest: binding.profile_digest,
        minimum_replay_claim: commit.request.minimum_replay_claim,
        consent_ref: binding.consent_ref,
        mode_profile_digest: binding.mode_profile_digest,
        request_content_ref: EventRefV1 {
            timeline_id: root,
            event_id: Ulid::nil(),
        },
        timeline_id: commit.request.timeline_id,
    };
    (content, claim)
}

/// Append the claim of `commit`, whose key has none.
///
/// # Errors
/// A quota refusal, a record that does not encode, and the store failures.
/// Nothing is appended unless the quotas admit the request.
pub(crate) fn commit_replay(
    host: &mut ErasureExecutionHostV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    commit: &ReplayCommitV1,
    binding: ReplayBindingV1,
) -> Result<CommittedReplayV1, CommitErrorV1> {
    let requested = RequestedMembers {
        principal: Ulid::from_bytes(commit.principal_id),
        actor: commit.actor,
        members: MEMBERS,
        now: commit.now,
    };
    // A copy, so the ledger is not held across the root count.
    let ledger = state.quota().clone();
    current_root(host, commit.actor)
        .and_then(|current| actor_root(host, current))
        .and_then(|root| check_members(host, &ledger, &root, limits, requested).map(|()| root))
        .and_then(|root| {
            let (content, claim) = records_of(commit, binding, root.id.inner());
            // Both records must encode before anything is written.
            content
                .to_payload()
                .and_then(|payload| claim.to_payload().map(|_| payload))
                .map_err(CommitErrorV1::Record)
                .and_then(|payload| {
                    state
                        .timelines
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert_root(root.id);
                    open_timelines(host, &root, commit.actor)
                        .and_then(|()| {
                            content_event(
                                host,
                                &root,
                                commit.entity,
                                payload,
                                limits.actor_root_events,
                            )
                        })
                        .map(|event_id| (content, claim, event_id))
                })
        })
        .and_then(|(content, mut claim, event_id)| {
            claim.request_content_ref.event_id = event_id;
            claim
                .to_payload()
                .map_err(CommitErrorV1::Record)
                .and_then(|payload| {
                    append(
                        host,
                        counterfactual_requests_timeline(),
                        (commit.entity, REQUEST_EVENT_TYPE, payload),
                        limits.requests_events,
                    )
                })
                .map(|claim_event_id| {
                    state.quota().admit_claim(
                        claim_event_id,
                        claim.principal_id,
                        claim.actor_entity_id,
                        MEMBERS,
                        commit.now,
                    );
                    CommittedReplayV1 {
                        claim_event_id,
                        claim,
                        content,
                    }
                })
        })
}
