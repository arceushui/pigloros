//! What the store holds of a member that has no result.
//!
//! The member's Fork Timeline comes from its admission receipt, and a
//! committed generation's provenance from the claim's room revision and
//! parent cut.

use pos_core::{CounterfactualStoreErrorV1, ErasureReferenceV1, ForkGenerationV1, TimelineId};
use pos_runtime::{CounterfactualHostPortsV1, ErasureExecutionHostV1};
use ulid::Ulid;

use super::{
    claim_records::{read_refusal, refusal_of, ClaimRefV1},
    claim_run::{HeldMemberV1, WriteRefusalV1},
    commit::{load_commit_sources, CommitSourcesErrorV1},
    records::{fork_operation, ClaimRecordV1, ForkProvenanceV1},
    worker::CommittedGenerationV1,
};

/// A committed generation and its last committed Tick.
type CommittedTickV1 = (ForkGenerationV1, u64);

fn committed_of(
    ports: &dyn CounterfactualHostPortsV1,
    child: TimelineId,
) -> Result<Option<CommittedTickV1>, CounterfactualStoreErrorV1> {
    match ports.current_fork_generation(child) {
        Ok(ForkGenerationV1 { generation: 0, .. })
        | Err(CounterfactualStoreErrorV1::ForkNotFound) => Ok(None),
        // A generation without a receipt committed no Tick.
        read => read.and_then(|at| {
            ports
                .last_committed_tick(at)
                .map(|tick| tick.map(|tick| (at, tick)))
        }),
    }
}

fn committed_generation(
    host: &mut ErasureExecutionHostV1,
    child: TimelineId,
) -> Result<Option<CommittedTickV1>, WriteRefusalV1> {
    host.command_sender()
        .and_then(|mut commands| {
            commands.with_counterfactual_store(child, |ports| committed_of(ports, child))
        })
        .map_err(refusal_of)
        .and_then(|read| read.or(Err(WriteRefusalV1::Refused)))
}

/// A room lost for good is an answer; every other failure may pass.
const fn sources_answer(error: CommitSourcesErrorV1) -> Result<HeldMemberV1, WriteRefusalV1> {
    match error {
        CommitSourcesErrorV1::RoomNotFound | CommitSourcesErrorV1::RoomUnreadable => {
            Ok(HeldMemberV1::RoomLost)
        }
        CommitSourcesErrorV1::Parent(error) => Err(read_refusal(error)),
        CommitSourcesErrorV1::Room(error) => Err(refusal_of(error)),
    }
}

fn committed_member(
    host: &mut ErasureExecutionHostV1,
    record: &ClaimRecordV1,
    timeline_id: Ulid,
    (at, committed_through_tick): CommittedTickV1,
) -> Result<HeldMemberV1, WriteRefusalV1> {
    let cut = &record.parent_cut;
    load_commit_sources(host, &record.scenario_room, cut).map_or_else(sources_answer, |sources| {
        Ok(HeldMemberV1::Committed {
            generation: CommittedGenerationV1 {
                timeline_id,
                fork_generation: at.generation,
                provenance: ForkProvenanceV1 {
                    descriptor_hash: sources.descriptor_hash,
                    parent_logical_head_seq: cut.seq,
                    parent_logical_head_digest: sources.parent_cut_digest,
                    tick_boundary_seq: cut.seq,
                    scheduler_seed: sources.scheduler_seed,
                    plugin_composition_hash: sources.plugin_composition_hash,
                },
            },
            committed_through_tick,
        })
    })
}

fn held_child(
    host: &mut ErasureExecutionHostV1,
    record: &ClaimRecordV1,
    child: TimelineId,
) -> Result<HeldMemberV1, WriteRefusalV1> {
    let timeline_id = child.inner();
    committed_generation(host, child).and_then(|committed| {
        committed.map_or(Ok(HeldMemberV1::Uncommitted { timeline_id }), |committed| {
            committed_member(host, record, timeline_id, committed)
        })
    })
}

/// Read what the store holds of member `member` of the claim.
///
/// # Errors
/// The refusal of the receipt, generation, room or parent read.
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
                held_child(host, claim.record, child)
            })
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
