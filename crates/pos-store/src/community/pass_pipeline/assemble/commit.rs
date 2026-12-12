//! The Finish-side assembler from the Seal to the Commit: the effects, the
//! names and the call of [`CommunityPassFinishV1`].
//!
//! [`MemoryCommunityDomainV1::assemble_commit`] stages the Seal read-only to
//! learn what it will bind, derives the Commit's records over the host's
//! verified batch and reads the effects off them. It derives:
//!
//! - from the candidate: the graph counts, the pass's additions and the host
//!   Tick;
//! - from the annotation plan: the annotation charge and count;
//! - from the Commit's records: the head ref.
//!
//! The decisions, the clock, the view, the copy rows, the closure terms, the
//! Observation node and the scope rows are carried verbatim from the host.

use pos_core::community_lifecycle::{
    CommunityAnnotationChargeV1, CommunityAnnotationRecordsV1, CommunityCopyInventoryV1,
    CommunityCurrentViewV1, CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationReferenceV1, CommunityNativeNodeReferenceV1, CommunityScopeMemberV1,
    CommunitySharedCountsV1,
};
use pos_core::{AuthorityTrustRootSealV1, Hash};

use super::super::super::extractor::CommunityArtifactBatchV1;
use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_commit::{build_commit_records, CommunityCommitRecordNameV1};
use super::super::super::pass_seal::{
    CommunityAnnotationPlanV1, CommunitySealedPassV1, CommunityStagedSealV1,
};
use super::super::super::pass_transaction::{
    expected_head_ref, CommunityCommitAuthorityV1, CommunityCommitEffectsV1,
};
use super::super::super::quarantine::CommunityQuarantineContextV1;
use super::super::{
    CommunityPassFinishPlaintextsV1, CommunityPassFinishV1, CommunityPassRunFactsV1,
};
use super::candidate::CommunityFinishCandidateV1;

type StagedSealV1 = (
    CommunityAnnotationPlanV1,
    CommunityStagedSealV1,
    Vec<CommunityCommitRecordNameV1>,
);

/// What the host supplies to the Commit beside the verified batch.
pub struct CommunityFinishCommitSuppliedV1<'a> {
    /// The installed composition the pass was reserved under.
    pub context: CommunityQuarantineContextV1<'a>,
    /// What the Run half returned: the quote, scope binding and provenance.
    pub run: &'a CommunityPassRunFactsV1,
    /// The current view the Commit's evidence binds.
    pub view: &'a CommunityCurrentViewV1,
    /// The copy rows the Commit changes.
    pub copies: &'a [CommunityCopyInventoryV1],
    /// The decisions and the clock.
    pub authority: CommunityCommitAuthorityV1,
    /// The logical digests of the CES1s added to the selected closure.
    pub closure: Vec<Hash>,
    /// The Observation node whose records join the selected closure.
    pub observation: Option<CommunityNativeNodeReferenceV1>,
    /// The scope rows of the nodes the Commit mints, by ref digest.
    pub scope_rows: Vec<(Hash, Vec<CommunityScopeMemberV1>)>,
    /// The call's trusted time at the writer.
    pub writer_time_micros: u64,
}

/// The call of the Seal and the Commit over one candidate.
pub struct CommunityFinishCommitV1<'a> {
    candidate: &'a CommunityFinishCandidateV1<'a>,
    supplied: CommunityFinishCommitSuppliedV1<'a>,
    batch: &'a CommunityArtifactBatchV1,
    names: Vec<CommunityCommitRecordNameV1>,
    progress: Vec<&'a [u8]>,
    effects: CommunityCommitEffectsV1,
}

impl CommunityFinishCommitV1<'_> {
    /// The effects the Commit changes.
    #[must_use]
    pub const fn effects(&self) -> &CommunityCommitEffectsV1 {
        &self.effects
    }

    /// The call [`MemoryCommunityDomainV1::seal_and_commit_pass`] takes.
    #[must_use]
    pub fn finish(&self) -> CommunityPassFinishV1<'_> {
        let run = self.supplied.run;
        CommunityPassFinishV1 {
            seal: self.candidate.seal_input(),
            context: self.supplied.context,
            plaintexts: CommunityPassFinishPlaintextsV1 {
                quote: &run.quote,
                scope_binding: &run.scope_binding,
                provenance: &run.provenance,
                graph_root: self.candidate.candidate().graph_root(),
                member_progress: &self.progress,
                host_progress: self.candidate.candidate().host_progress(),
                selected_head: self.candidate.candidate().selected_head(),
            },
            batch: self.batch,
            names: &self.names,
            view: self.supplied.view,
            copies: self.supplied.copies,
            authority: self.supplied.authority.clone(),
            effects: self.effects.clone(),
            writer_time_micros: self.supplied.writer_time_micros,
        }
    }
}

impl MemoryCommunityDomainV1 {
    /// The call of the Seal and the Commit over `finish` and the verified
    /// `batch`.
    ///
    /// # Errors
    /// The annotation plan's, the recording's and the Seal's refusals,
    /// `EvidenceUnavailable` for a refused metadata decision, `InvalidBinding`
    /// for a head ref the Commit's records do not mint (including the
    /// current head ref of a Timeline with no agreed head) and the Commit
    /// builder's refusals. The batch and the view are not checked against the
    /// pass here: staging the Commit refuses them.
    pub fn assemble_commit<'a>(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        finish: &'a CommunityFinishCandidateV1<'a>,
        (batch, supplied): (
            &'a CommunityArtifactBatchV1,
            CommunityFinishCommitSuppliedV1<'a>,
        ),
    ) -> Result<CommunityFinishCommitV1<'a>, Error> {
        let (plan, staged, names) = self.staged_seal(finish)?;
        let progress: Vec<&[u8]> = finish
            .candidate()
            .member_progress()
            .map(|(_, bytes)| bytes)
            .collect();
        self.finish_effects(
            seal,
            (finish, &plan, staged.sealed()),
            (batch, &names, &progress),
            &supplied,
        )
        .map(|effects| CommunityFinishCommitV1 {
            candidate: finish,
            supplied,
            batch,
            names,
            progress,
            effects,
        })
    }

    /// The annotation plan, the Seal staged over it and the record names.
    fn staged_seal(&self, finish: &CommunityFinishCandidateV1<'_>) -> Result<StagedSealV1, Error> {
        let input = finish.seal_input();
        let plan = self.plan_annotations(&input)?;
        let recording = finish.candidate().replay_recording(&plan)?;
        let names = finish.record_names(&recording);
        self.stage_seal(&input, recording.logical_digest(), &plan)
            .map(|staged| (plan, staged, names))
    }

    fn finish_effects(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        (finish, plan, sealed): (
            &CommunityFinishCandidateV1<'_>,
            &CommunityAnnotationPlanV1,
            &CommunitySealedPassV1,
        ),
        (batch, names, progress): (
            &CommunityArtifactBatchV1,
            &[CommunityCommitRecordNameV1],
            &[&[u8]],
        ),
        supplied: &CommunityFinishCommitSuppliedV1<'_>,
    ) -> Result<CommunityCommitEffectsV1, Error> {
        let head_ref =
            self.head_ref_of(seal, (finish, sealed), (batch, names, progress), supplied)?;
        let charge = plan
            .records
            .as_ref()
            .map(CommunityAnnotationRecordsV1::charge)
            .unwrap_or_default();
        Ok(CommunityCommitEffectsV1 {
            graph: finish.candidate().graph_counts(),
            additions: charged(finish.candidate().seal_candidate().additions, charge),
            annotations: charge.nodes,
            closure: supplied.closure.clone(),
            observation: supplied.observation,
            scope_rows: supplied.scope_rows.clone(),
            head_ref,
            host_tick: host_tick(finish),
        })
    }

    /// The head ref the Commit's records leave, derived over the records the
    /// Commit would mint.
    fn head_ref_of(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        (finish, sealed): (&CommunityFinishCandidateV1<'_>, &CommunitySealedPassV1),
        (batch, names, progress): (
            &CommunityArtifactBatchV1,
            &[CommunityCommitRecordNameV1],
            &[&[u8]],
        ),
        supplied: &CommunityFinishCommitSuppliedV1<'_>,
    ) -> Result<CommunityMaterializationReferenceV1, Error> {
        let input = finish.seal_input();
        let record = self.pass_record(input.timeline, input.reservation_operation_id);
        let metadata = supplied
            .authority
            .metadata
            .ok_or(Error::EvidenceUnavailable)?;
        let records = record
            .map(|record| {
                self.commit_facts(
                    &record.reserved,
                    (
                        sealed.result_digest,
                        finish.candidate().seal_candidate().candidate_head_digest,
                        sealed.dependency_bundle_digest,
                    ),
                    (&supplied.authority, supplied.view, metadata.row),
                )
            })
            .map(|facts| build_commit_records(seal, &facts, batch.records(), names))
            .transpose()?;
        let current = self
            .agreed_view(input.timeline)
            .map(|selected| selected.head_ref);
        record
            .zip(records)
            .and_then(|(record, records)| expected_head_ref(progress, record, (&records, current)))
            .ok_or(Error::InvalidBinding)
    }
}

/// The pass's own additions and its annotations' charge.
const fn charged(
    additions: CommunitySharedCountsV1,
    charge: CommunityAnnotationChargeV1,
) -> CommunitySharedCountsV1 {
    CommunitySharedCountsV1 {
        nodes: additions.nodes.saturating_add(charge.nodes),
        edges: additions.edges.saturating_add(charge.edges),
        declared_inputs: additions.declared_inputs,
        encoded_record_bytes: additions.encoded_record_bytes.saturating_add(charge.bytes),
    }
}

/// The host Tick of the candidate's host progress, which the candidate
/// builder already decoded.
fn host_tick(finish: &CommunityFinishCandidateV1<'_>) -> u64 {
    CommunityHostProgressV1::from_canonical_cbor(finish.candidate().host_progress())
        .ok()
        .and_then(|host| host.host_tick())
        .unwrap_or_default()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod tests;
