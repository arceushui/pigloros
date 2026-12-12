//! The Finish-side assembler up to the Seal: the pass candidate and the
//! Seal's input.
//!
//! [`MemoryCommunityDomainV1::assemble_finish`] reads the Reserved pass and
//! the Timeline's selected state and builds the candidate of the pass. It
//! derives only what the records determine:
//!
//! - from the pass record: the CPR1 fields, the scope binding and provenance
//!   commitments, the generation horizon, the due members and their CIN1
//!   digests;
//! - from the selected state: the roster, the member heads of the members
//!   the pass did not invoke and the graph counts the pass extends;
//! - from the retained members' revision nodes: their roots;
//! - from the candidate: the Seal's candidate and the graph roots.
//!
//! Every other value is carried verbatim from the host.

use pos_core::community_lifecycle::{
    CommunityAnnotationCandidateV1, CommunityAnnotationContextV1, CommunityAnnotationOmissionsV1,
    CommunityLifecycleErrorV1 as Error, CommunityMaterializationReferenceV1,
    CommunityMemberBindingV1, CommunityNativeNodeReferenceV1, CommunityPreparedInvocationInputV1,
    CommunityPreparedInvocationV1, CommunityReservationInputV1, CommunitySourceClosureV1,
};
use pos_core::{Hash, TimelineId};

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_candidate::{
    CommunityPassCandidateInputV1, CommunityPassCandidateV1, CommunityPassEvidenceV1,
    CommunityPassHostV1, CommunityPassMemberInputV1, CommunityPassPriorV1, CommunityPassProgressV1,
    CommunityPassWorkerOutputV1, CommunityRetainedMemberV1,
};
use super::super::super::pass_record::{
    CommunityPassMemberDigestsV1, CommunityPassStatusV1, CommunityReservedPassV1,
};
use super::super::super::pass_seal::{
    CommunitySealInputV1, CommunitySealInvocationV1, CommunitySealRetainedV1,
};
use super::view::PassReadV1;

/// One invoked member's host-supplied facts.
#[derive(Clone, Copy)]
pub struct CommunityFinishMemberSuppliedV1<'a> {
    /// The member's position in the roster the Reserve was planned over: the
    /// `roster_index` of its due-member row, not its rank by binding digest.
    pub roster_index: usize,
    /// The member's binding.
    pub binding: &'a CommunityMemberBindingV1<'a>,
    /// The member's exact CIN1 fields.
    pub prepared: CommunityPreparedInvocationInputV1<'a>,
    /// The source closure the prepared invocation names.
    pub closure: &'a CommunitySourceClosureV1<'a>,
    /// The ARD1 height of each closure input, in closure order.
    pub input_heights: &'a [u64],
    /// The CSR1 the new revision follows.
    pub predecessor_revision_digest: Hash,
    /// The ARD1 height of that predecessor.
    pub predecessor_revision_height: u64,
    /// The validated worker output.
    pub output: &'a CommunityPassWorkerOutputV1,
    /// The successor progress.
    pub progress: CommunityPassProgressV1<'a>,
    /// The trace horizon of the member's annotation records.
    pub trace_horizon_micros: u64,
    /// The omission reasons the earlier validation of the member recorded.
    pub omissions: CommunityAnnotationOmissionsV1,
    /// The member's validated annotation items, in the guest's order.
    pub annotations: &'a [CommunityAnnotationCandidateV1<'a>],
}

/// Everything the host supplies to assemble the candidate of one pass.
pub struct CommunityFinishSuppliedV1<'a> {
    /// T.
    pub timeline: TimelineId,
    /// The call's `reservation_operation_id`.
    pub reservation_operation_id: [u8; 16],
    /// The steps of the due members, by roster index.
    pub members: &'a [CommunityFinishMemberSuppliedV1<'a>],
    /// The members the pass did not invoke, with their selected revision
    /// nodes and CSR1s.
    pub retained: &'a [CommunitySealRetainedV1<'a>],
    /// The authorization commitment of the pass's nodes.
    pub authorization_digest: Hash,
    /// The horizon of the recording records.
    pub recording_horizon_micros: u64,
    /// The committed host progress.
    pub host: CommunityPassHostV1,
    /// The keys the pass's closure records add.
    pub new_keys: u64,
    /// The native nodes of the selected closure.
    pub required_nodes: &'a [CommunityNativeNodeReferenceV1],
    /// The registered CEB1 that the CED1 names.
    pub event_draft_materialization: CommunityMaterializationReferenceV1,
}

/// What the pass record and the host fixed for every record of the pass.
#[derive(Clone, Copy)]
pub(super) struct FinishFactsV1 {
    pub(super) reservation: CommunityReservationInputV1,
    pub(super) scope_binding_digest: Hash,
    pub(super) provenance_digest: Hash,
    pub(super) authorization_digest: Hash,
    pub(super) host_tick: u64,
}

/// The candidate of a Reserved pass and the Seal's input over it.
pub struct CommunityFinishCandidateV1<'a> {
    pub(super) facts: FinishFactsV1,
    timeline: TimelineId,
    reservation_operation_id: [u8; 16],
    candidate: CommunityPassCandidateV1,
    invocations: Vec<CommunitySealInvocationV1<'a>>,
    retained: &'a [CommunitySealRetainedV1<'a>],
}

impl CommunityFinishCandidateV1<'_> {
    /// The candidate the Seal and the Commit derive from.
    #[must_use]
    pub const fn candidate(&self) -> &CommunityPassCandidateV1 {
        &self.candidate
    }

    /// The Seal's input over the candidate.
    #[must_use]
    pub fn seal_input(&self) -> CommunitySealInputV1<'_> {
        CommunitySealInputV1 {
            timeline: self.timeline,
            reservation_operation_id: self.reservation_operation_id,
            candidate: self.candidate.seal_candidate(),
            invocations: self.invocations.clone(),
            retained: self.retained,
            graph_roots: self.candidate.graph_roots(),
        }
    }
}

/// One due member: its rank in the selected head, which is the roster index
/// the candidate and the node layout use, the host's step and the Reserve's
/// digests.
struct DueMemberV1<'r, 'a> {
    rank: usize,
    step: CommunityFinishMemberSuppliedV1<'a>,
    due: &'r CommunityPassMemberDigestsV1,
}

/// The due members in ascending binding-digest rank, each with the step the
/// host supplied for its due row's roster index. Exactly one step per due
/// member is required: a step that names no due member or a second step for
/// one is refused.
fn chosen<'r, 'a>(
    read: &PassReadV1,
    reserved: &'r CommunityReservedPassV1,
    supplied: &[CommunityFinishMemberSuppliedV1<'a>],
) -> Result<Vec<DueMemberV1<'r, 'a>>, Error> {
    let mut members = reserved
        .members
        .iter()
        .map(|due| {
            read.heads
                .iter()
                .position(|head| head.member_binding_digest == due.cmb1_digest)
                .zip(
                    supplied
                        .iter()
                        .find(|member| member.roster_index == due.roster_index)
                        .copied(),
                )
                .map(|(rank, step)| DueMemberV1 { rank, step, due })
                .ok_or(Error::InvalidBinding)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if members.len() != supplied.len() {
        return Err(Error::InvalidBinding);
    }
    members.sort_by_key(|member| member.rank);
    Ok(members)
}

/// The Seal's invocations: each due member's annotation context from the
/// candidate, which holds exactly one per member in member order, and the
/// items the host validated.
fn invocations_of<'a>(
    contexts: Vec<CommunityAnnotationContextV1>,
    members: &[DueMemberV1<'_, 'a>],
) -> Vec<CommunitySealInvocationV1<'a>> {
    contexts
        .into_iter()
        .zip(members)
        .map(|(context, member)| CommunitySealInvocationV1 {
            context,
            omissions: member.step.omissions,
            items: member.step.annotations.to_vec(),
        })
        .collect()
}

/// The prepared invocations, each the one the Reserve bound.
fn prepared_of<'a>(
    members: &[DueMemberV1<'_, 'a>],
) -> Result<Vec<CommunityPreparedInvocationV1<'a>>, Error> {
    members
        .iter()
        .map(|member| {
            CommunityPreparedInvocationV1::new(member.step.prepared).and_then(|prepared| {
                if prepared.digest() == member.due.cin1_digest {
                    Ok(prepared)
                } else {
                    Err(Error::InvalidBinding)
                }
            })
        })
        .collect()
}

fn member_inputs<'p>(
    members: &'p [DueMemberV1<'_, 'p>],
    prepared: &'p [CommunityPreparedInvocationV1<'p>],
) -> Vec<CommunityPassMemberInputV1<'p>> {
    members
        .iter()
        .zip(prepared)
        .map(|(member, prepared)| CommunityPassMemberInputV1 {
            roster_index: member.rank,
            binding: member.step.binding,
            prepared,
            closure: member.step.closure,
            input_heights: member.step.input_heights,
            predecessor_revision_digest: member.step.predecessor_revision_digest,
            predecessor_revision_height: member.step.predecessor_revision_height,
            output: member.step.output,
            progress: member.step.progress,
            trace_horizon_micros: member.step.trace_horizon_micros,
        })
        .collect()
}

/// The members the pass did not invoke, ranked in the selected head.
fn retained_of(
    read: &PassReadV1,
    retained: &[CommunitySealRetainedV1<'_>],
) -> Result<Vec<CommunityRetainedMemberV1>, Error> {
    retained
        .iter()
        .map(|member| {
            read.heads
                .iter()
                .enumerate()
                .find(|(_, head)| head.member_binding_digest == member.member_binding_digest)
                .map(|(roster_index, head)| CommunityRetainedMemberV1 {
                    roster_index,
                    head: *head,
                    root: member.revision_node.reference(),
                })
                .ok_or(Error::InvalidBinding)
        })
        .collect()
}

/// The commitments every record of the pass carries. The rule bundle is the
/// first due member's execution profile.
fn evidence_of(
    reserved: &CommunityReservedPassV1,
    supplied: &CommunityFinishSuppliedV1<'_>,
    prepared: &[CommunityPreparedInvocationV1<'_>],
) -> Result<CommunityPassEvidenceV1, Error> {
    prepared
        .first()
        .map(|first| CommunityPassEvidenceV1 {
            scope_binding_digest: reserved.csb1_digest,
            authorization_digest: supplied.authorization_digest,
            provenance_digest: reserved.cpv1_digest,
            rule_bundle_digest: Hash::from_bytes(first.as_input().execution_profile_digest),
            execution_horizon_micros: reserved.generation_horizon_micros,
            recording_horizon_micros: supplied.recording_horizon_micros,
        })
        .ok_or(Error::InvalidBinding)
}

/// The selected state is the one the pass was reserved over.
fn check_selected(read: &PassReadV1, reserved: &CommunityReservedPassV1) -> Result<(), Error> {
    let reservation = &reserved.reservation;
    if read.generation != reservation.pass_key.generation() {
        Err(Error::StaleGeneration)
    } else if read.head != reservation.predecessor_head_digest {
        Err(Error::StaleFrontier)
    } else {
        Ok(())
    }
}

impl MemoryCommunityDomainV1 {
    /// Assemble the candidate of the Reserved pass and the Seal's input.
    ///
    /// The domain is only read.
    ///
    /// # Errors
    /// `InvalidBinding` for a pass that is not Reserved, a due member the
    /// host supplied no step for, a step for no due member or a second step
    /// for one, a prepared invocation that is not the one the Reserve bound
    /// and a retained member that is not in the selected head.
    /// `EvidenceUnavailable` for a Timeline whose selected state cannot be
    /// read. `StaleGeneration` and `StaleFrontier` for a selected state other
    /// than the one the pass was reserved over. After those, the candidate
    /// builder's refusals.
    pub fn assemble_finish<'a>(
        &self,
        supplied: &CommunityFinishSuppliedV1<'a>,
    ) -> Result<CommunityFinishCandidateV1<'a>, Error> {
        let record = self
            .pass_record(supplied.timeline, supplied.reservation_operation_id)
            .filter(|record| record.status == CommunityPassStatusV1::Reserved)
            .ok_or(Error::InvalidBinding)?;
        let read = self.pass_read(supplied.timeline)?;
        check_selected(&read, &record.reserved)?;
        self.build_candidate(&read, &record.reserved, supplied)
    }

    fn build_candidate<'a>(
        &self,
        read: &PassReadV1,
        reserved: &CommunityReservedPassV1,
        supplied: &CommunityFinishSuppliedV1<'a>,
    ) -> Result<CommunityFinishCandidateV1<'a>, Error> {
        let members = chosen(read, reserved, supplied.members)?;
        let prepared = prepared_of(&members)?;
        let retained = retained_of(read, supplied.retained)?;
        let evidence = evidence_of(reserved, supplied, &prepared)?;
        CommunityPassCandidateV1::build(&CommunityPassCandidateInputV1 {
            store_incarnation: self.store_incarnation(),
            reservation: reserved.reservation,
            roster_size: read.heads.len(),
            members: &member_inputs(&members, &prepared),
            retained: &retained,
            evidence,
            host: supplied.host,
            prior: CommunityPassPriorV1 {
                graph_counts: read.graph_counts,
                new_keys: supplied.new_keys,
                required_nodes: supplied.required_nodes,
            },
            event_draft_materialization: supplied.event_draft_materialization,
        })
        .map(|candidate| CommunityFinishCandidateV1 {
            facts: FinishFactsV1 {
                reservation: reserved.reservation,
                scope_binding_digest: reserved.csb1_digest,
                provenance_digest: reserved.cpv1_digest,
                authorization_digest: supplied.authorization_digest,
                host_tick: supplied.host.tick,
            },
            timeline: supplied.timeline,
            reservation_operation_id: supplied.reservation_operation_id,
            invocations: invocations_of(candidate.annotation_contexts(), &members),
            candidate,
            retained: supplied.retained,
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod tests;
