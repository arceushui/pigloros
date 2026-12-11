//! The Run half of the host-side pass driver.
//!
//! [`MemoryCommunityDomainV1::drive_pass`] assembles a pass from the values
//! the host supplies and runs it to the end of the worker loop. It does not
//! seal or commit: the pass stays Reserved when every member returned its
//! output, and [`CommunityPassRunFactsV1`] carries what the Finish side
//! needs of the pass that was run.

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;
use pos_core::{AuthorityTrustRootSealV1, Hash, TimelineId};

use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::pass_record::CommunityPassMemberDigestsV1;
use super::{
    CommunityPassAuthorityV1, CommunityPassObservationSuppliedV1, CommunityPassRunOutcomeV1,
    CommunityPassRunV1, CommunityPassSuppliedV1, CommunityPassWorkerV1,
};

/// What the Finish side needs of a pass the Run half drove.
pub struct CommunityPassRunFactsV1 {
    /// T.
    pub timeline: TimelineId,
    /// The call's `reservation_operation_id`.
    pub reservation_operation_id: [u8; 16],
    /// T's active generation the pass was planned under.
    pub generation: [u8; 16],
    /// `H(CSH1)` of the selected head the pass was planned over.
    pub selected_head: Hash,
    /// The canonical CBQ1 of the pass.
    pub quote: Vec<u8>,
    /// The canonical CSB1 of the pass.
    pub scope_binding: Vec<u8>,
    /// The canonical CPV1 of the pass.
    pub provenance: Vec<u8>,
    /// The digests of the due members, in roster order.
    pub members: Vec<CommunityPassMemberDigestsV1>,
}

/// A pass the Run half drove.
pub struct CommunityDrivenPassV1 {
    /// What the Finish side needs.
    pub facts: CommunityPassRunFactsV1,
    /// How the run ended.
    pub outcome: CommunityPassRunOutcomeV1,
}

impl CommunityPassRunFactsV1 {
    fn of(run: &CommunityPassRunV1<'_>) -> Self {
        let input = &run.reserve.input;
        let scope = run.abort.scope;
        Self {
            timeline: input.timeline,
            reservation_operation_id: input.reservation_operation_id,
            generation: input.generation,
            selected_head: input.selected_head,
            quote: scope.cbq1.to_vec(),
            scope_binding: scope.csb1.to_vec(),
            provenance: scope.cpv1.to_vec(),
            members: input.pass.members.clone(),
        }
    }
}

impl MemoryCommunityDomainV1 {
    /// Assemble a pass from `supplied` and run it through `worker`, or
    /// return `None` when no member is due.
    ///
    /// The pass is not sealed. When the outcome is `Workers`, the pass stays
    /// Reserved and live for the Finish side.
    ///
    /// # Errors
    /// The refusals of [`Self::assemble_pass`], then those of
    /// [`Self::run_pass`].
    pub fn drive_pass<W: CommunityPassWorkerV1>(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        (supplied, observation): (
            CommunityPassSuppliedV1<'_>,
            CommunityPassObservationSuppliedV1<'_>,
        ),
        authority: CommunityPassAuthorityV1<'_>,
        (worker, gate): (&mut W, &mut impl FnMut() -> bool),
    ) -> Result<Option<CommunityDrivenPassV1>, Error> {
        self.assemble_pass(supplied, observation)?
            .map(|assembled| {
                assembled.with_run(|run| {
                    let facts = CommunityPassRunFactsV1::of(&run);
                    self.run_pass(seal, run, authority, worker, gate)
                        .map(|outcome| CommunityDrivenPassV1 { facts, outcome })
                })
            })
            .transpose()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
