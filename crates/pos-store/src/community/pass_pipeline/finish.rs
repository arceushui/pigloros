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
//! call hands the Seal's own CPS1 and CPD1 to the Commit, so the sealed result
//! the Commit re-checks is the one the Seal latched.
//!
//! The call does not end the pass's live call. A refusal before the Seal
//! applies leaves the pass Reserved and a refusal after it leaves the pass
//! Sealed; either way the caller can retry or end the live call and Abort.

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;
use pos_core::{AuthorityTrustRootSealV1, Hash};

use super::super::context_guard::ContextCallV1;
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::pass_seal::{
    CommunityAnnotationPlanV1, CommunitySealInputV1, CommunitySealedPassV1, CommunityStagedSealV1,
};
use super::super::pass_transaction::{
    CommunityCommitPlaintextsV1, CommunityPassCommitCallV1, CommunityPassCommitReceiptV1,
};

/// One call of the Seal and the Commit.
pub struct CommunityPassFinishV1<'a> {
    /// The Seal's inputs.
    pub seal: CommunitySealInputV1<'a>,
    /// The Commit's inputs. Its `sealed_result` and `dependency_bundle`
    /// plaintexts are replaced by the Seal's, so the caller leaves them empty.
    pub commit: CommunityPassCommitCallV1<'a>,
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
    /// when the Seal and the Commit name different passes. After those, the
    /// refusals of the annotation plan, of `recording`, of the Seal and of the
    /// Commit, in that order. A Seal that applied stays applied when the
    /// Commit refuses.
    pub fn seal_and_commit_pass(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        finish: CommunityPassFinishV1<'_>,
        recording: impl FnOnce(&CommunityAnnotationPlanV1) -> Result<Hash, Error>,
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        let held = self.enter_context()?;
        check_same_pass(&finish)?;
        let staged = self.apply_planned_seal(seal, &finish.seal, recording)?;
        self.commit_sealed(
            seal,
            &held,
            (staged.sealed(), finish.commit),
            finish.writer_time_micros,
        )
    }

    /// Stage and commit the Commit over the Seal's own CPS1 and CPD1.
    fn commit_sealed(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        held: &ContextCallV1,
        (sealed, commit): (&CommunitySealedPassV1, CommunityPassCommitCallV1<'_>),
        writer_time_micros: u64,
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        let mut call: CommunityPassCommitCallV1<'_> = commit;
        call.plaintexts = CommunityCommitPlaintextsV1 {
            sealed_result: &sealed.sealed_result,
            dependency_bundle: &sealed.dependency_bundle,
            ..call.plaintexts
        };
        let staged = self.stage_pass_commit(seal, &call)?;
        self.commit_staged_pass(seal, held, staged, writer_time_micros)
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

/// The Seal and the Commit name one pass.
fn check_same_pass(finish: &CommunityPassFinishV1<'_>) -> Result<(), Error> {
    let facts = [
        finish.seal.timeline == finish.commit.timeline,
        finish.seal.reservation_operation_id == finish.commit.reservation_operation_id,
    ];
    if facts.iter().all(|fact| *fact) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}
