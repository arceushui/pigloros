//! Verification of a report from the bytes of a store alone.

use super::evaluator_release::verify_release_for_report;
use super::{
    admission, check_labels, claim_layers, decode_added, ConformancePublicationErrorV1,
    ConformancePublicationIndexV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    ConformanceTrustBundleV1, ConformanceTrustPinsV1, PublishedObjectKindV1, PublishedObjectV1,
    VerifiedPublishedReportV1, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
    MAX_PUBLISHED_OBJECT_BYTES_V1,
};
use crate::{
    verify_report_attestation_v1, ConformanceHistoryRecordKindV1 as Kind, ConformanceReportV1,
    ConformanceTrustAdmissionV1, ConformanceWithdrawalV1, ConformanceWithdrawnReportV1,
    ProfileLifecycleV1, ReportAttestationArtifactsV1, MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1,
    MAX_REPORT_ATTESTATION_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};

impl<S: ConformancePublicationStorePortV1> ConformancePublisherV1<S> {
    /// Verify a published report with the trust the store holds for it and the caller's pins.
    ///
    /// Every named object is read back and checked against its name, the G1 attestation order
    /// runs, the index entry and the label rules are checked again, and the latest history of
    /// the profile is replayed.
    ///
    /// # Errors
    /// Returns the first refusal: an unpublished report, a report whose removal has started
    /// (`ReportRemoved`), a missing, removed, unsafe or altered
    /// object, a trust or attestation failure, an index mismatch, a label violation, or a
    /// history that does not replay or replays to Stable.
    pub fn verify_published_report_v1(
        &self,
        report_digest: &[u8; 32],
        pins: ConformanceTrustPinsV1,
    ) -> Result<VerifiedPublishedReportV1, ConformancePublicationErrorV1> {
        let index = self.live_index(report_digest)?;
        let policies = self.read_objects(
            PublishedObjectKindV1::TrustPolicy,
            &index.trust_policy_objects,
            MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1,
        )?;
        let snapshots = self.read_objects(
            PublishedObjectKindV1::TrustSnapshot,
            &index.trust_snapshot_objects,
            MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
        )?;
        let chain: Vec<&[u8]> = policies.iter().map(Vec::as_slice).collect();
        let snapshots: Vec<&[u8]> = snapshots.iter().map(Vec::as_slice).collect();
        self.verify_indexed(
            &index,
            &ConformanceTrustBundleV1 {
                policy_chain: &chain,
                trust_policy_snapshots: &snapshots,
                revocation_nodes: &[],
                pins,
            },
        )
    }

    /// Verify a published report with a caller-supplied trust bundle, such as a newer CTP1
    /// chain that revokes a key or the report after it was published.
    ///
    /// # Errors
    /// Returns the same refusals as [`Self::verify_published_report_v1`].
    pub fn verify_published_report_with_trust_v1(
        &self,
        report_digest: &[u8; 32],
        trust: &ConformanceTrustBundleV1<'_>,
    ) -> Result<VerifiedPublishedReportV1, ConformancePublicationErrorV1> {
        let index = self.live_index(report_digest)?;
        self.verify_indexed(&index, trust)
    }

    /// The bytes of each named object of one kind, in the order of `names`.
    fn read_objects(
        &self,
        kind: PublishedObjectKindV1,
        names: &[[u8; 32]],
        max_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, ConformancePublicationErrorV1> {
        names
            .iter()
            .map(|name| self.read_object(PublishedObjectV1 { kind, name: *name }, max_bytes))
            .collect()
    }

    /// The index of a report whose removal has not started.
    fn live_index(
        &self,
        report_digest: &[u8; 32],
    ) -> Result<ConformancePublicationIndexV1, ConformancePublicationErrorV1> {
        let index = self.require_index(report_digest)?;
        self.ensure_report_not_removed(report_digest)?;
        Ok(index)
    }

    fn verify_indexed(
        &self,
        index: &ConformancePublicationIndexV1,
        trust: &ConformanceTrustBundleV1<'_>,
    ) -> Result<VerifiedPublishedReportV1, ConformancePublicationErrorV1> {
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
            MAX_PUBLISHED_OBJECT_BYTES_V1,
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
            MAX_PUBLISHED_OBJECT_BYTES_V1,
        )?;
        let admission = admission(trust)?;
        let attestation = verify_report_attestation_v1(
            &envelope,
            &admission,
            ReportAttestationArtifactsV1 {
                subject_artifact: &subject,
                profile_cpf1: &profile,
                fixture_bundle: &fixture_bundle,
                evaluator_binary: &evaluator_binary,
            },
        )
        .map_err(ConformancePublicationErrorV1::Attestation)?;
        let report = attestation.report();
        if index.report_digest != report.report_digest
            || index.signer_key_id != *attestation.key_id()
            || index.claim_layers != claim_layers(report)
        {
            return Err(ConformancePublicationErrorV1::IndexMismatch);
        }
        self.check_release_and_labels(index, &admission, &evaluator_binary, &limitations, report)?;
        let (lifecycle, withdrawals) = self.history_state(report)?;
        Ok(VerifiedPublishedReportV1 {
            attestation,
            index: index.clone(),
            lifecycle,
            withdrawals,
        })
    }

    /// Read the stored evaluator release and check it with the label rules.
    fn check_release_and_labels(
        &self,
        index: &ConformancePublicationIndexV1,
        admission: &ConformanceTrustAdmissionV1,
        evaluator_binary: &[u8],
        limitations: &[u8],
        report: &ConformanceReportV1,
    ) -> Result<(), ConformancePublicationErrorV1> {
        let release = self.read_object(
            PublishedObjectV1 {
                kind: PublishedObjectKindV1::EvaluatorRelease,
                name: index.evaluator_release_object,
            },
            MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
        )?;
        verify_release_for_report(&release, admission, evaluator_binary, report)?;
        check_labels(report, limitations)
    }

    /// Replay the latest history of the report's profile: its lifecycle and the withdrawals
    /// naming the report.
    fn history_state(
        &self,
        report: &ConformanceReportV1,
    ) -> Result<
        (ProfileLifecycleV1, Vec<ConformanceWithdrawnReportV1>),
        ConformancePublicationErrorV1,
    > {
        let Some(history) = self.latest_history(&report.profile_digest)? else {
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
