//! The Finish-side inputs of the Commit that the candidate determines: the
//! Replay recording, the CMI1 names of the batch's records and the
//! extractor's input.

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;
use pos_core::Hash;

use super::super::super::extractor::{
    CommunityArtifactRecordInputV1, CommunityPassBatchInputV1, CommunityRetainedRecordV1,
};
use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_candidate::CommunityCandidateRecordV1;
use super::super::super::pass_commit::CommunityCommitRecordNameV1;
use super::candidate::CommunityFinishCandidateV1;

/// The protected batch the host built over the candidate's records.
pub struct CommunityFinishBatchSuppliedV1<'a> {
    /// The COB1 commitment every CAR1 and CSR1 binds.
    pub owner_binding_digest: Hash,
    /// Every COW1 of the batch, in the order of the candidate's records and
    /// then the Replay recording.
    pub records: &'a [CommunityArtifactRecordInputV1<'a>],
    /// The records the batch lists as children without republishing them.
    pub retained: &'a [CommunityRetainedRecordV1],
    /// The registration addresses of the selected closure and of every
    /// materialization a Reserve published, selected or not.
    pub closure_index: &'a [Hash],
    /// The registration addresses the pass's Reserve registered.
    pub reserve_registered: &'a [Hash],
}

impl CommunityFinishCandidateV1<'_> {
    /// The CRR1 over the annotation plan the Seal admits.
    ///
    /// # Errors
    /// The annotation plan's and the recording's refusals.
    pub fn recording(
        &self,
        domain: &MemoryCommunityDomainV1,
    ) -> Result<CommunityCandidateRecordV1, Error> {
        domain
            .plan_annotations(&self.seal_input())
            .and_then(|plan| self.candidate().replay_recording(&plan))
    }

    /// The CMI1 names of the batch's records: the candidate's records in
    /// order, then the recording.
    #[must_use]
    pub fn record_names(
        &self,
        recording: &CommunityCandidateRecordV1,
    ) -> Vec<CommunityCommitRecordNameV1> {
        let request = self.facts.reservation.request_digest;
        self.candidate()
            .records()
            .chain([recording])
            .map(|record| {
                CommunityCommitRecordNameV1::new(
                    record.magic(),
                    record.logical_digest(),
                    record.bytes().len() as u64,
                    (record.producer(), request),
                )
            })
            .collect()
    }
}

impl MemoryCommunityDomainV1 {
    /// The extractor's input over the candidate and the host's protected
    /// records.
    ///
    /// # Errors
    /// `EvidenceUnavailable` for a Timeline with no agreed head: no selected
    /// view, or one whose head the pass state does not hold.
    pub fn finish_batch_input<'a>(
        &self,
        finish: &'a CommunityFinishCandidateV1<'_>,
        supplied: &CommunityFinishBatchSuppliedV1<'a>,
    ) -> Result<CommunityPassBatchInputV1<'a>, Error> {
        let facts = finish.facts;
        let reservation = facts.reservation;
        self.agreed_view(reservation.pass_key.timeline())
            .ok_or(Error::EvidenceUnavailable)
            .map(|selected| CommunityPassBatchInputV1 {
                store_incarnation: self.store_incarnation(),
                pass_key: reservation.pass_key,
                profile_digest: reservation.profile_digest,
                producer_ordinal: reservation.native_producer_ordinal,
                owner_binding_digest: supplied.owner_binding_digest,
                scope_cover_digest: facts.scope_binding_digest,
                provenance_digest: facts.provenance_digest,
                authorization_digest: facts.authorization_digest,
                records: supplied.records,
                graph_root: finish.candidate().graph_root(),
                selected_head: finish.candidate().selected_head(),
                retained: supplied.retained,
                closure_index: supplied.closure_index,
                reserve_registered: supplied.reserve_registered,
                current_head: selected.head_digest,
                expected_head: reservation.predecessor_head_digest,
            })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
