//! The Finish half of the host-side pass driver.
//!
//! [`MemoryCommunityDomainV1::drive_finish`] takes a pass the Run half left
//! Reserved, assembles the Seal's candidate and the Commit's call from the
//! values the host supplies and runs the Seal and the Commit. The host
//! builds the protected batch over the candidate's records in `batch`, which
//! sees the candidate before anything is sealed.

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;
use pos_core::AuthorityTrustRootSealV1;

use super::super::super::extractor::CommunityArtifactBatchV1;
use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_transaction::CommunityPassCommitReceiptV1;
use super::{
    CommunityFinishCandidateV1, CommunityFinishCommitSuppliedV1, CommunityFinishSuppliedV1,
};

/// What the host builds over the candidate: the verified batch and the
/// Commit's supplied values.
type CommunityFinishHostV1<'a> = (
    CommunityArtifactBatchV1,
    CommunityFinishCommitSuppliedV1<'a>,
);

impl MemoryCommunityDomainV1 {
    /// Seal and commit the Reserved pass of `supplied`.
    ///
    /// The context is checked before anything is read, so a latched context
    /// gives `ContextClosed` (17) and another active call gives
    /// `OperationActive` (15) ahead of every other refusal. `batch` is given
    /// the candidate and the domain and returns the protected batch and the
    /// Commit's values.
    ///
    /// A refusal before the Seal applies leaves the pass Reserved and a
    /// refusal after it leaves the pass Sealed; the pass's live call stays
    /// open either way.
    ///
    /// # Errors
    /// `ContextClosed`, then `OperationActive`, then the refusals of
    /// [`Self::assemble_finish`], of `batch`, of [`Self::assemble_commit`]
    /// and of [`Self::seal_and_commit_pass`].
    pub fn drive_finish<'h>(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        supplied: &CommunityFinishSuppliedV1<'_>,
        batch: impl FnOnce(
            &Self,
            &CommunityFinishCandidateV1<'_>,
        ) -> Result<CommunityFinishHostV1<'h>, Error>,
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        drop(self.enter_context()?);
        let finish = self.assemble_finish(supplied)?;
        let (prepared, commit_supplied) = batch(self, &finish)?;
        let commit = self.assemble_commit(seal, &finish, (&prepared, commit_supplied))?;
        self.seal_and_commit_pass(seal, &commit.finish(), |plan| {
            finish
                .candidate()
                .replay_recording(plan)
                .map(|recording| recording.logical_digest())
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
