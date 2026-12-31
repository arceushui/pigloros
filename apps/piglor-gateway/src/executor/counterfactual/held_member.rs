//! What the store holds of a member that has no result.
//!
//! The member's Fork Timeline comes from its admission receipt. A committed
//! generation's parent cut digest comes from its stored frontier and the rest
//! of its provenance from the claim's room revision and parent cut. A resumed
//! member's cut Tick and admission provenance digest come from the frontier too.

use pos_core::{
    CounterfactualGenerationReceiptV1, CounterfactualStoreErrorV1, ErasureHostErrorV1,
    ErasureReferenceV1, ForkGenerationV1, FrontierSuffixBindingV1, RecomputationFrontierBytesV1,
    TimelineId,
};
use pos_runtime::{CounterfactualHostPortsV1, ErasureExecutionHostV1};
use ulid::Ulid;

use super::{
    claim_records::{read_refusal, refusal_of, ClaimRefV1},
    claim_run::{HeldMemberV1, WriteRefusalV1},
    commit::{
        load_room_sources, stored_content, CommitErrorV1, RoomSourcesErrorV1, StoredContentV1,
    },
    records::{fork_operation, ForkProvenanceV1},
    worker::CommittedGenerationV1,
};

/// A committed generation, its last Tick and what its frontier recorded.
#[derive(Clone, Copy)]
pub(super) struct CommittedV1 {
    pub(super) at: ForkGenerationV1,
    pub(super) tick: u64,
    pub(super) plan_digest: [u8; 32],
    pub(super) parent_cut_digest: [u8; 32],
    pub(super) suffix_binding: Option<FrontierSuffixBindingV1>,
}

/// What the counterfactual store holds of a committed generation.
#[derive(Clone, Copy)]
pub(super) enum ForkHeldV1 {
    /// A record of the committed generation is lost for good.
    Lost,
    Committed(CommittedV1),
}

/// The committed generation `at` with what its stored frontier recorded.
fn with_frontier(
    ports: &dyn CounterfactualHostPortsV1,
    at: ForkGenerationV1,
    frontier_digest: pos_core::Hash,
    tick: u64,
) -> Result<ForkHeldV1, CounterfactualStoreErrorV1> {
    ports
        .read_generation_artifact(at, frontier_digest)
        .map(|bytes| {
            bytes
                .and_then(|bytes| RecomputationFrontierBytesV1::try_from_canonical(bytes).ok())
                .filter(|frontier| frontier.digest() == frontier_digest)
                .map_or(ForkHeldV1::Lost, |frontier| {
                    ForkHeldV1::Committed(CommittedV1 {
                        at,
                        tick,
                        plan_digest: *frontier.plan_digest().as_bytes(),
                        parent_cut_digest: *frontier.parent_cut_digest().as_bytes(),
                        suffix_binding: frontier.suffix_binding(),
                    })
                })
        })
}

/// Generation `at`; one without a receipt has lost it.
pub(super) fn committed_at(
    ports: &dyn CounterfactualHostPortsV1,
    at: ForkGenerationV1,
) -> Result<ForkHeldV1, CounterfactualStoreErrorV1> {
    ports
        .committed_generation_receipt(at)
        .and_then(|receipt| ports.last_committed_tick(at).map(|tick| receipt.zip(tick)))
        .and_then(|found| {
            found.map_or(Ok(ForkHeldV1::Lost), |(receipt, tick)| {
                with_frontier(ports, at, receipt.frontier_digest(), tick)
            })
        })
}

/// A failed read of a committed generation that no retry can repair.
pub(super) const fn lost_for_good(
    error: CounterfactualStoreErrorV1,
) -> Result<ForkHeldV1, CounterfactualStoreErrorV1> {
    match error {
        CounterfactualStoreErrorV1::CorruptState
        | CounterfactualStoreErrorV1::InvalidArtifactReuse
        | CounterfactualStoreErrorV1::ForkNotFound => Ok(ForkHeldV1::Lost),
        error => Err(error),
    }
}

/// The committed generation of the member's Fork, or the failure to read it;
/// `None` when nothing committed.
pub(super) fn committed_generation(
    ports: &dyn CounterfactualHostPortsV1,
    child: TimelineId,
) -> Option<Result<ForkGenerationV1, CounterfactualStoreErrorV1>> {
    match ports.current_fork_generation(child) {
        Ok(ForkGenerationV1 { generation: 0, .. })
        | Err(CounterfactualStoreErrorV1::ForkNotFound) => None,
        read => Some(read),
    }
}

/// A stale mode binding stops the process; any other store failure may pass.
const fn store_refusal(error: CounterfactualStoreErrorV1) -> WriteRefusalV1 {
    match error {
        CounterfactualStoreErrorV1::ModeBindingStale => WriteRefusalV1::Stale,
        _ => WriteRefusalV1::Refused,
    }
}

/// Run `read` on the store of the member's Fork; an erased Fork is refused as
/// erased here.
pub(super) fn on_fork<T>(
    host: &mut ErasureExecutionHostV1,
    child: TimelineId,
    read: impl FnOnce(&dyn CounterfactualHostPortsV1) -> T,
) -> Result<T, WriteRefusalV1> {
    host.command_sender()
        .and_then(|mut commands| commands.with_counterfactual_store(child, |ports| read(ports)))
        .map_err(refusal_of)
}

/// Refuse an erased Timeline. The store reads that follow do not tell an erasure
/// from a failure, so it is asked first; every other answer is ignored.
pub(super) fn check_erasure(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> Result<(), WriteRefusalV1> {
    let read = host.read_fenced(|reads| reads.timeline(timeline));
    match read.map_err(read_refusal) {
        Err(WriteRefusalV1::Erased) => Err(WriteRefusalV1::Erased),
        _ => Ok(()),
    }
}

/// A room lost for good is an answer; every other failure may pass.
const fn room_answer(error: RoomSourcesErrorV1) -> Result<HeldMemberV1, WriteRefusalV1> {
    match error {
        RoomSourcesErrorV1::NotFound | RoomSourcesErrorV1::Unreadable => Ok(HeldMemberV1::Lost),
        error => Err(room_refusal(error)),
    }
}

/// The refusal for a room read that doesn't say the member is lost.
const fn room_refusal(error: RoomSourcesErrorV1) -> WriteRefusalV1 {
    match error {
        RoomSourcesErrorV1::Erased => WriteRefusalV1::Erased,
        // Only the Fork and parent checks say that an input is erased.
        RoomSourcesErrorV1::Authority(_)
        | RoomSourcesErrorV1::NotFound
        | RoomSourcesErrorV1::Unreadable
        | RoomSourcesErrorV1::Host(ErasureHostErrorV1::AccessFrozen) => WriteRefusalV1::Refused,
        RoomSourcesErrorV1::Host(error) => refusal_of(error),
    }
}

/// A content record that is missing or damaged is lost; every other failure
/// keeps its cause.
const fn content_answer(error: CommitErrorV1) -> Result<HeldMemberV1, WriteRefusalV1> {
    match error {
        CommitErrorV1::Internal => Ok(HeldMemberV1::Lost),
        CommitErrorV1::Deleted => Err(WriteRefusalV1::Erased),
        CommitErrorV1::Host(error) => Err(refusal_of(error)),
        _ => Err(WriteRefusalV1::Refused),
    }
}

/// The plan digest the content record stored for `member`.
fn stored_plan_digest(content: &StoredContentV1, member: u8) -> Option<[u8; 32]> {
    match content {
        StoredContentV1::Fork(fork) => Some(fork.plan_digest),
        StoredContentV1::Ensemble(ensemble) => ensemble
            .plan
            .members
            .get(usize::from(member))
            .map(|planned| planned.plan_digest),
    }
}

/// A committed member, unless its frontier is not of the claim's plan.
fn committed_member(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    timeline_id: Ulid,
    committed: CommittedV1,
) -> Result<HeldMemberV1, WriteRefusalV1> {
    let cut = &claim.record.parent_cut;
    load_room_sources(host, &claim.record.scenario_room).map_or_else(room_answer, |room| {
        stored_content(host, claim.entity, claim.record).map_or_else(content_answer, |content| {
            if stored_plan_digest(&content, member) != Some(committed.plan_digest) {
                return Ok(HeldMemberV1::Lost);
            }
            Ok(HeldMemberV1::Committed {
                generation: CommittedGenerationV1 {
                    timeline_id,
                    fork_generation: committed.at.generation,
                    provenance: ForkProvenanceV1 {
                        descriptor_hash: room.descriptor_hash,
                        parent_logical_head_seq: cut.seq,
                        parent_logical_head_digest: committed.parent_cut_digest,
                        tick_boundary_seq: cut.seq,
                        scheduler_seed: room.scheduler_seed,
                        plugin_composition_hash: room.plugin_composition_hash,
                    },
                },
                committed_through_tick: committed.tick,
            })
        })
    })
}

/// A committed member, checked for an erased parent before its records are
/// read. A member with nothing committed is not checked here: its run, unless
/// the claim is stopped first, meets an erased parent.
fn held_child(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
    child: TimelineId,
) -> Result<HeldMemberV1, WriteRefusalV1> {
    let timeline_id = child.inner();
    on_fork(host, child, |ports| committed_generation(ports, child)).and_then(|generation| {
        let Some(generation) = generation else {
            return Ok(HeldMemberV1::Uncommitted { timeline_id });
        };
        committed_record(host, claim, child, generation).and_then(|held| match held {
            ForkHeldV1::Lost => Ok(HeldMemberV1::Lost),
            ForkHeldV1::Committed(committed) => {
                committed_member(host, claim, member, timeline_id, committed)
            }
        })
    })
}

/// What the store holds of the committed `generation` of `child`, checked for
/// an erased parent before its records are read; an erased Fork is refused too.
pub(super) fn committed_record(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    child: TimelineId,
    generation: Result<ForkGenerationV1, CounterfactualStoreErrorV1>,
) -> Result<ForkHeldV1, WriteRefusalV1> {
    let parent = TimelineId::from_ulid(claim.record.parent_cut.timeline_id);
    check_erasure(host, parent)
        .and_then(|()| {
            on_fork(host, child, |ports| {
                generation
                    .and_then(|at| committed_at(ports, at))
                    .or_else(lost_for_good)
            })
        })
        .and_then(|held| held.map_err(store_refusal))
}

/// A receipt read whose lost records answer `None`.
fn kept_receipt(
    read: Result<Option<CounterfactualGenerationReceiptV1>, CounterfactualStoreErrorV1>,
) -> Result<Option<CounterfactualGenerationReceiptV1>, CounterfactualStoreErrorV1> {
    read.or_else(|error| lost_for_good(error).map(|_| None))
}

/// The receipt of the committed generation `at`, read as
/// [`committed_record`] reads; `None` when it is lost.
pub(super) fn committed_receipt(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    at: ForkGenerationV1,
) -> Result<Option<CounterfactualGenerationReceiptV1>, WriteRefusalV1> {
    let parent = TimelineId::from_ulid(claim.record.parent_cut.timeline_id);
    check_erasure(host, parent)
        .and_then(|()| {
            on_fork(host, at.fork, |ports| {
                kept_receipt(ports.committed_generation_receipt(at))
            })
        })
        .and_then(|read| read.map_err(store_refusal))
}

/// Read what the store holds of member `member` of the claim.
///
/// # Errors
/// The refusal of the receipt, erasure, generation, room or content read.
pub fn read_held_member(
    host: &mut ErasureExecutionHostV1,
    claim: ClaimRefV1<'_>,
    member: u8,
) -> Result<HeldMemberV1, WriteRefusalV1> {
    let operation = ErasureReferenceV1::from_digest(fork_operation(claim.claim_event_id, member));
    host.command_sender()
        .and_then(|mut commands| commands.fork_admission_child(operation))
        .map_err(refusal_of)
        .and_then(|child| {
            child.map_or(Ok(HeldMemberV1::NoChild), |child| {
                held_child(host, claim, member, child)
            })
        })
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
