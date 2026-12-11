//! The Run half of the host-side pass driver.
//!
//! [`MemoryCommunityDomainV1::drive_pass`] assembles a pass from the values
//! the host supplies and runs it to the end of the worker loop. It does not
//! seal or commit: the pass stays Reserved when every member returned its
//! output, and [`CommunityPassRunFactsV1`] carries what the Finish side
//! needs of the pass that was run.

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;
use pos_core::{AuthorityTrustRootSealV1, Hash, TimelineId};
use zeroize::Zeroizing;

use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::pass_record::CommunityPassMemberDigestsV1;
use super::assemble::ScopeBytesV1;
use super::{
    CommunityAssembledPassV1, CommunityPassAuthorityV1, CommunityPassObservationSuppliedV1,
    CommunityPassRunOutcomeV1, CommunityPassRunV1, CommunityPassSuppliedV1, CommunityPassWorkerV1,
};

/// What the Finish side needs of a pass the Run half drove.
///
/// The three byte fields are secret plaintext records. The host hands them
/// to the Finish side verbatim and they are wiped when this value drops. The
/// value is neither `Clone` nor `Debug`.
pub struct CommunityPassRunFactsV1 {
    /// The Timeline the pass ran on.
    pub timeline: TimelineId,
    /// The `reservation_operation_id` the pass was reserved under.
    pub reservation_operation_id: [u8; 16],
    /// The generation of the Timeline's state the pass was planned under.
    pub generation: [u8; 16],
    /// `H(CSH1)` of the selected head the pass was planned over.
    pub selected_head: Hash,
    /// The canonical CBQ1 of the pass: the Commit's `quote` plaintext.
    pub quote: Zeroizing<Vec<u8>>,
    /// The canonical CSB1 of the pass: the Commit's `scope_binding` plaintext.
    pub scope_binding: Zeroizing<Vec<u8>>,
    /// The canonical CPV1 of the pass: the Commit's `provenance` plaintext.
    pub provenance: Zeroizing<Vec<u8>>,
    /// The digests of the due members, in roster order.
    pub members: Vec<CommunityPassMemberDigestsV1>,
}

/// A pass the Run half drove.
pub struct CommunityDrivenPassV1 {
    /// What the Finish side needs.
    pub facts: CommunityPassRunFactsV1,
    /// How the run ended. `NoPass` is never the outcome: a due member was
    /// established by the assembly, and the domain is exclusively borrowed
    /// between the assembly and the run.
    pub outcome: CommunityPassRunOutcomeV1,
}

/// What the run itself fixes of the facts, read before the run consumes it.
struct PassIdentityV1 {
    timeline: TimelineId,
    reservation_operation_id: [u8; 16],
    generation: [u8; 16],
    selected_head: Hash,
    members: Vec<CommunityPassMemberDigestsV1>,
}

impl PassIdentityV1 {
    fn of(run: &CommunityPassRunV1<'_>) -> Self {
        let input = &run.reserve.input;
        Self {
            timeline: input.timeline,
            reservation_operation_id: input.reservation_operation_id,
            generation: input.generation,
            selected_head: input.selected_head,
            members: input.pass.members.clone(),
        }
    }

    fn with_bytes(self, bytes: ScopeBytesV1) -> CommunityPassRunFactsV1 {
        CommunityPassRunFactsV1 {
            timeline: self.timeline,
            reservation_operation_id: self.reservation_operation_id,
            generation: self.generation,
            selected_head: self.selected_head,
            quote: bytes.cbq1,
            scope_binding: bytes.csb1,
            provenance: bytes.cpv1,
            members: self.members,
        }
    }
}

impl MemoryCommunityDomainV1 {
    /// Assemble a pass from `supplied` and run it through `worker`, or
    /// return `None` when no member is due.
    ///
    /// The context is checked before anything is read, so a latched context
    /// gives `ContextClosed` (17) and another active call gives
    /// `OperationActive` (15) ahead of every other refusal and ahead of
    /// `None`. `gate` is asked only when a member is due, at the start of the
    /// run.
    ///
    /// The pass is not sealed. After the Reserve:
    /// - `Workers` leaves the pass Reserved and live for the Finish side;
    /// - `Aborted` resolves it;
    /// - `AbortRefused` ends the call, leaving the pass Reserved but no
    ///   longer live, and hands the failures back for the operator Abort;
    /// - a failure that records nothing latches the context and returns
    ///   `ContextClosed`: the pass stays Reserved and live and the facts are
    ///   dropped. Only an operator Abort resolves it, after the host ends the
    ///   live call with `end_live_call`.
    ///
    /// # Errors
    /// `ContextClosed`, then `OperationActive`, then the refusals of
    /// [`Self::assemble_pass`], then those of [`Self::run_pass`].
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
        drop(self.enter_context()?);
        let assembled = self.assemble_pass(supplied, observation)?;
        self.run_assembled(seal, assembled, authority, (worker, gate))
    }

    fn run_assembled<W: CommunityPassWorkerV1>(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        assembled: Option<CommunityAssembledPassV1<'_>>,
        authority: CommunityPassAuthorityV1<'_>,
        (worker, gate): (&mut W, &mut impl FnMut() -> bool),
    ) -> Result<Option<CommunityDrivenPassV1>, Error> {
        assembled
            .map(|assembled| {
                let (ran, bytes) = assembled.with_run_keeping_scope(|run| {
                    let identity = PassIdentityV1::of(&run);
                    self.run_pass(seal, run, authority, worker, gate)
                        .map(|outcome| (identity, outcome))
                });
                ran.map(|(identity, outcome)| CommunityDrivenPassV1 {
                    facts: identity.with_bytes(bytes),
                    outcome,
                })
            })
            .transpose()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
