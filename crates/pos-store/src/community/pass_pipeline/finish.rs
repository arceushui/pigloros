//! The Seal and the Commit of a pass whose workers returned their outputs.
//!
//! [`MemoryCommunityDomainV1::seal_and_commit_pass`] takes the Reserved pass
//! that [`MemoryCommunityDomainV1::run_pass`] left live and, in one lifecycle
//! call, plans the annotations, builds the Replay recording's digest from the
//! plan, stages and applies the Seal, then stages and commits the Commit over
//! what the Seal bound.
//!
//! Everything the call consumes is assembled by the caller: the Seal's
//! candidate, the verified batch, the decisions, the clock and the view. The
//! Commit's CPS1 and CPD1 are the Seal's own, so the sealed result the Commit
//! re-checks is the one the Seal latched.
//!
//! The call does not end the pass's live call. A refusal before the Seal
//! applies leaves the pass Reserved and a refusal after it leaves the pass
//! Sealed; either way the caller can retry or end the live call and Abort.

use pos_core::community_lifecycle::{
    CommunityCopyInventoryV1, CommunityCurrentViewV1, CommunityLifecycleErrorV1 as Error,
};
use pos_core::{AuthorityTrustRootSealV1, Hash};

use super::super::extractor::CommunityArtifactBatchV1;
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::pass_commit::CommunityCommitRecordNameV1;
use super::super::pass_seal::{
    CommunityAnnotationPlanV1, CommunitySealInputV1, CommunitySealedPassV1, CommunityStagedSealV1,
};
use super::super::pass_transaction::{
    CommunityCommitAuthorityV1, CommunityCommitEffectsV1, CommunityCommitPlaintextsV1,
    CommunityPassCommitCallV1, CommunityPassCommitReceiptV1,
};
use super::super::quarantine::CommunityQuarantineContextV1;

/// The plaintext records the Commit re-derives against. The sealed result
/// and the dependency bundle are not among them: the Seal supplies both.
#[derive(Clone, Copy)]
pub struct CommunityPassFinishPlaintextsV1<'a> {
    /// The pass quote.
    pub quote: &'a [u8],
    /// The pass scope binding.
    pub scope_binding: &'a [u8],
    /// The pass provenance.
    pub provenance: &'a [u8],
    /// The execution root of the new graph.
    pub graph_root: &'a [u8],
    /// The progress of each invoked member, in roster order.
    pub member_progress: &'a [&'a [u8]],
    /// The host progress.
    pub host_progress: &'a [u8],
    /// The selected head.
    pub selected_head: &'a [u8],
}

/// One call of the Seal and the Commit. The pass is the Seal's.
pub struct CommunityPassFinishV1<'a> {
    /// The Seal's inputs.
    pub seal: CommunitySealInputV1<'a>,
    /// The installed composition the pass was reserved under.
    pub context: CommunityQuarantineContextV1<'a>,
    /// The records the Commit re-derives against.
    pub plaintexts: CommunityPassFinishPlaintextsV1<'a>,
    /// The verified batch, one record per name, in the same order.
    pub batch: &'a CommunityArtifactBatchV1,
    /// The CMI1 names of the batch's records.
    pub names: &'a [CommunityCommitRecordNameV1],
    /// The current view the Commit's evidence binds.
    pub view: &'a CommunityCurrentViewV1,
    /// The copy rows the Commit changes.
    pub copies: &'a [CommunityCopyInventoryV1],
    /// The decisions and the clock.
    pub authority: CommunityCommitAuthorityV1,
    /// The pass state the Commit changes.
    pub effects: CommunityCommitEffectsV1,
    /// The call's trusted time at the writer.
    pub writer_time_micros: u64,
}

impl MemoryCommunityDomainV1 {
    /// Seal the Reserved pass and commit it.
    ///
    /// `recording` returns the digest of the Replay recording built over the
    /// annotation plan the Seal admitted.
    ///
    /// # Errors
    /// Returns `ContextClosed` (17) once the context has latched, then
    /// `OperationActive` (15) while another call holds it, and `InvalidBinding`
    /// for a pass that has no live call. After those, the refusals of the
    /// annotation plan, of `recording`, of the Seal and of the Commit, in that
    /// order. A Seal that applied stays applied when the Commit refuses.
    pub fn seal_and_commit_pass(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        finish: &CommunityPassFinishV1<'_>,
        recording: impl FnOnce(&CommunityAnnotationPlanV1) -> Result<Hash, Error>,
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        let held = self.enter_context()?;
        if !self.pass_is_live(finish.seal.timeline, finish.seal.reservation_operation_id) {
            return Err(Error::InvalidBinding);
        }
        let staged = self.apply_planned_seal(seal, &finish.seal, recording)?;
        let call = commit_call(finish, staged.sealed());
        let commit = self.stage_pass_commit(seal, &call)?;
        self.commit_staged_pass(seal, &held, commit, finish.writer_time_micros)
    }

    fn apply_planned_seal(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        input: &CommunitySealInputV1<'_>,
        recording: impl FnOnce(&CommunityAnnotationPlanV1) -> Result<Hash, Error>,
    ) -> Result<CommunityStagedSealV1, Error> {
        let plan = self.plan_annotations(input)?;
        let staged = self.stage_seal(input, recording(&plan)?, &plan)?;
        self.apply_seal(seal, &staged).map(|()| staged)
    }
}

/// The Commit's call over the Seal's own CPS1 and CPD1.
fn commit_call<'b>(
    finish: &'b CommunityPassFinishV1<'_>,
    sealed: &'b CommunitySealedPassV1,
) -> CommunityPassCommitCallV1<'b> {
    let plaintexts = finish.plaintexts;
    CommunityPassCommitCallV1 {
        context: finish.context,
        timeline: finish.seal.timeline,
        reservation_operation_id: finish.seal.reservation_operation_id,
        plaintexts: CommunityCommitPlaintextsV1 {
            quote: plaintexts.quote,
            scope_binding: plaintexts.scope_binding,
            provenance: plaintexts.provenance,
            sealed_result: &sealed.sealed_result,
            dependency_bundle: &sealed.dependency_bundle,
            graph_root: plaintexts.graph_root,
            member_progress: plaintexts.member_progress,
            host_progress: plaintexts.host_progress,
            selected_head: plaintexts.selected_head,
        },
        batch: finish.batch,
        names: finish.names,
        view: finish.view,
        copies: finish.copies,
        authority: finish.authority.clone(),
        effects: finish.effects.clone(),
    }
}
