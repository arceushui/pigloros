//! Verification of a report from the bytes of a store alone.
//!
//! A report is judged by the trust at its publication and the revocations of now: its signers
//! must be roots of the CTP1 policy its index names, and neither their keys nor its digests may
//! be revoked by the current policy or TPS1 snapshot.

use super::checkpoint::ReadTrust;
use super::evaluator_release::verify_release_for_report;
use super::provenance::check_build_provenance;
use super::references::report_key;
use super::{
    check_labels, claim_layers, decode_added, ConformanceHistoryAnchorV1,
    ConformancePublicationErrorV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    ConformanceTrustBundleV1, ConformanceTrustPinsV1, PublishedObjectKindV1, PublishedObjectV1,
    VerifiedPublishedReportV1, MAX_BUILD_PROVENANCE_BYTES_V1,
    MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1, MAX_PUBLISHED_LIMITATIONS_BYTES_V1,
    MAX_PUBLISHED_OBJECT_BYTES_V1, MAX_PUBLISHED_PROFILE_BYTES_V1,
};
use crate::{
    verify_report_attestation_v1, ConformanceArtifactKindV1, ConformanceArtifactRefusalV1,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceKeyRefusalV1, ConformanceReportV1,
    ConformanceTrustAdmissionPortV1, ConformanceTrustAdmissionV1, ConformanceTrustRoleV1,
    ConformanceWithdrawalV1, ConformanceWithdrawnReportV1, ProfileLifecycleV1,
    ReportAttestationArtifactsV1, MAX_REPORT_ATTESTATION_BYTES_V1,
};
use ed25519_dalek::VerifyingKey;

/// The trust of a publication: the roots of the policy its index names, under the standing and
/// revocations of the current chain.
struct PublicationTrust<'a, 'n> {
    admission: &'a ConformanceTrustAdmissionV1<'n>,
    policy_digest: [u8; 32],
}

impl ConformanceTrustAdmissionPortV1 for PublicationTrust<'_, '_> {
    fn admit_key(
        &self,
        role: ConformanceTrustRoleV1,
        key_id: &[u8; 32],
    ) -> Result<VerifyingKey, ConformanceKeyRefusalV1> {
        self.admission
            .admit_key_at(&self.policy_digest, role, key_id)
    }

    fn check_artifact_revocation(
        &self,
        report_digest: &[u8; 32],
        evaluator_binary_digest: &[u8; 32],
    ) -> Result<(), ConformanceArtifactRefusalV1> {
        self.admission
            .check_artifact_revocation(report_digest, evaluator_binary_digest)
    }
}

impl<S: ConformancePublicationStorePortV1> ConformancePublisherV1<S> {
    /// Verify a published report with the trust the store holds for its newest checkpoint and
    /// the caller's pins.
    ///
    /// The checkpoint is resolved in reader mode, every named object is read back and checked
    /// against its name, the G1 attestation order runs, the index entry, the build provenance
    /// and the label rules are checked again, and the history the manifest holds for the
    /// profile is replayed.
    ///
    /// A node of a stored revocation set is read only when the keep rule or a lookup needs it,
    /// so a successful verification does not notice a missing or altered node that neither
    /// reaches. A refused one reports it.
    ///
    /// # Errors
    /// Returns the first refusal: the current checkpoint, a removed report (`ReportRemoved`),
    /// an unpublished one, a missing, unsafe or altered entry, a trust or attestation failure,
    /// an index mismatch, a label violation, or a history that does not replay or replays to
    /// Stable.
    pub fn verify_published_report_v1(
        &self,
        report_digest: &[u8; 32],
        pins: ConformanceTrustPinsV1,
        anchor: ConformanceHistoryAnchorV1,
    ) -> Result<VerifiedPublishedReportV1, ConformancePublicationErrorV1> {
        self.read_current(anchor, ReadTrust::Stored(pins), |top, admission| {
            self.verify_listed(report_digest, top.checkpoint().manifest_root, admission)
        })
    }

    /// Verify a published report with a caller-supplied trust bundle, such as a newer CTP1
    /// chain that revokes a key or the report after it was published.
    ///
    /// # Errors
    /// Returns the same refusals as [`Self::verify_published_report_v1`], and
    /// `HistoryRolledBack` when the chain does not reach the policy of the checkpoint.
    pub fn verify_published_report_with_trust_v1(
        &self,
        report_digest: &[u8; 32],
        trust: &ConformanceTrustBundleV1<'_>,
        anchor: ConformanceHistoryAnchorV1,
    ) -> Result<VerifiedPublishedReportV1, ConformancePublicationErrorV1> {
        self.read_current(anchor, ReadTrust::Supplied(trust), |top, admission| {
            self.verify_listed(report_digest, top.checkpoint().manifest_root, admission)
        })
    }

    /// Verify the report the manifest with root `root` lists.
    fn verify_listed(
        &self,
        report_digest: &[u8; 32],
        root: Option<[u8; 32]>,
        admission: &ConformanceTrustAdmissionV1<'_>,
    ) -> Result<VerifiedPublishedReportV1, ConformancePublicationErrorV1> {
        let kind = ConformanceArtifactKindV1::Report;
        if self.tombstone(root, kind, *report_digest)?.is_some() {
            return Err(ConformancePublicationErrorV1::ReportRemoved(*report_digest));
        }
        let record_digest = self
            .manifest_value(root, &report_key(report_digest))?
            .ok_or(ConformancePublicationErrorV1::ReportNotPublished(
                *report_digest,
            ))?;
        let index = self.listed_index(*report_digest, record_digest)?;
        let publication = admission
            .policy_at(&index.trust_policy_object)
            .ok_or(ConformancePublicationErrorV1::PublicationTrustNotOnChain)?;
        let trust = PublicationTrust {
            admission,
            policy_digest: index.trust_policy_object,
        };
        let object =
            |kind, name, max_bytes| self.read_object(PublishedObjectV1 { kind, name }, max_bytes);
        let envelope = object(
            PublishedObjectKindV1::ReportAttestation,
            index.attestation_object,
            MAX_REPORT_ATTESTATION_BYTES_V1,
        )?;
        let subject = object(
            PublishedObjectKindV1::SubjectArtifact,
            index.subject_object,
            MAX_PUBLISHED_OBJECT_BYTES_V1,
        )?;
        let profile = object(
            PublishedObjectKindV1::Profile,
            index.profile_digest,
            MAX_PUBLISHED_PROFILE_BYTES_V1,
        )?;
        let fixture_bundle = object(
            PublishedObjectKindV1::FixtureBundle,
            index.fixture_bundle_object,
            MAX_PUBLISHED_OBJECT_BYTES_V1,
        )?;
        let evaluator_binary = object(
            PublishedObjectKindV1::EvaluatorBinary,
            index.evaluator_object,
            MAX_PUBLISHED_OBJECT_BYTES_V1,
        )?;
        let limitations = object(
            PublishedObjectKindV1::Limitations,
            index.limitations_object,
            MAX_PUBLISHED_LIMITATIONS_BYTES_V1,
        )?;
        let attestation = verify_report_attestation_v1(
            &envelope,
            &trust,
            ReportAttestationArtifactsV1 {
                subject_artifact: &subject,
                profile_cpf1: &profile,
                fixture_bundle: &fixture_bundle,
                evaluator_binary: &evaluator_binary,
            },
        )
        .map_err(ConformancePublicationErrorV1::Attestation)?;
        let report = attestation.report();
        if [index.report_digest, report.report_digest] != [*report_digest; 2]
            || index.signer_key_id != *attestation.key_id()
            || index.claim_layers != claim_layers(report)
        {
            return Err(ConformancePublicationErrorV1::IndexMismatch);
        }
        let release = object(
            PublishedObjectKindV1::EvaluatorRelease,
            index.evaluator_release_object,
            MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
        )?;
        verify_release_for_report(
            &release,
            &trust,
            &publication.minimum_evaluator_protocol_version,
            &evaluator_binary,
            report,
        )?;
        let provenance = object(
            PublishedObjectKindV1::BuildProvenance,
            index.build_provenance_object,
            MAX_BUILD_PROVENANCE_BYTES_V1,
        )?;
        check_build_provenance(&provenance, report, &evaluator_binary)?;
        check_labels(report, &limitations)?;
        let (lifecycle, withdrawals) = self.history_state(root, report)?;
        Ok(VerifiedPublishedReportV1 {
            attestation,
            index,
            lifecycle,
            withdrawals,
        })
    }

    /// Replay the history the manifest holds for the report's profile: its lifecycle and the
    /// withdrawals naming the report.
    fn history_state(
        &self,
        root: Option<[u8; 32]>,
        report: &ConformanceReportV1,
    ) -> Result<
        (ProfileLifecycleV1, Vec<ConformanceWithdrawnReportV1>),
        ConformancePublicationErrorV1,
    > {
        let Some((_, history)) = self.listed_history(root, report.profile_digest)? else {
            return Ok((ProfileLifecycleV1::Draft, Vec::new()));
        };
        let records = self.stored_records(&history.entries)?;
        let record_refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let lifecycle = history
            .replay(&record_refs)
            .map_err(ConformancePublicationErrorV1::Governance)?
            .lifecycle();
        if lifecycle == ProfileLifecycleV1::Stable {
            return Err(ConformancePublicationErrorV1::StableLifecycleRefused);
        }
        let added: Vec<(Kind, &[u8])> = history
            .entries
            .iter()
            .map(|entry| entry.record_kind)
            .zip(record_refs.iter().copied())
            .collect();
        let withdrawals = decode_added(
            &added,
            Kind::Withdrawal,
            ConformanceWithdrawalV1::from_canonical_cbor,
        )
        .into_iter()
        .filter(|withdrawal| withdrawal.withdrawn_report_digest == report.report_digest)
        .map(|withdrawal| ConformanceWithdrawnReportV1 {
            report: report.clone(),
            withdrawn_claim_layers: withdrawal.withdrawn_claim_layers,
            withdrawal_digest: withdrawal.record_digest,
        })
        .collect();
        Ok((lifecycle, withdrawals))
    }
}
