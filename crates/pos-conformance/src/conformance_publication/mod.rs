//! The immutable publication store of signed conformance reports.
//!
//! A store holds content-addressed objects, one index entry per report (CPI1, the commit point
//! of a report), governance records and their list segments, one CHS1 history per profile and
//! CRM1 removal tombstones.
//! Nothing is rewritten: a correction or withdrawal is a new record, and the only way to delete
//! anything is [`ConformancePublisherV1::remove_retired_v1`], which first checks the CRT1
//! retention bounds. Every report is Local-relaxation engineering evidence, at most Candidate,
//! and never organizationally independent. A report is published only with the signed release
//! statement of its evaluator binary, stored as an object beside the binary; the statement must
//! be admitted by the trust policy, repeat the evaluator digests of the report and carry a
//! protocol version not below the policy minimum. Publication and verification work from bytes only;
//! nothing here uses the network. A store has one writer at a time: publication and removal
//! check and then act, so concurrent writers must be serialised by the caller.

mod evaluator_release;
mod filesystem;
mod index;
mod removal;
mod verify;

use crate::atomic_tree_publication::AtomicPublicationErrorV1;
use crate::ConformanceWithdrawnReportV1;
use crate::{
    verify_report_attestation_v1, ClaimLayerV1, ConformanceAffectedReportV1,
    ConformanceArtifactKindV1, ConformanceConflictV1, ConformanceCorrectionV1,
    ConformanceGovernanceErrorV1, ConformanceHistoryRecordKindV1 as Kind,
    ConformanceHistorySegmentV1, ConformanceHistoryV1, ConformanceImpactAnalysisV1,
    ConformanceImpactEffectV1, ConformanceKeyRefusalV1, ConformanceProfileV1, ConformanceReportV1,
    ConformanceTrustAdmissionErrorV1, ConformanceTrustAdmissionPortV1, ConformanceTrustAdmissionV1,
    ConformanceTrustAnchorV1, ConformanceTrustRoleV1, ConformanceWithdrawalReasonV1,
    ConformanceWithdrawalSourceKindV1, ConformanceWithdrawalSourceV1, ConformanceWithdrawalV1,
    ProfileLifecycleV1, ReportAttestationArtifactsV1, ReportAttestationErrorV1,
    VerifiedReportAttestationV1, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
    MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1, MAX_REPORT_ATTESTATION_BYTES_V1,
    MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use evaluator_release::verify_release_for_report;
use pos_crypto::dsse::DsseEnvelopeV1;
use std::collections::{BTreeMap, BTreeSet};

pub use evaluator_release::{
    sign_evaluator_release_v1, verify_evaluator_release_v1, EvaluatorReleaseErrorV1,
    EvaluatorReleaseV1, VerifiedEvaluatorReleaseV1, EVALUATOR_RELEASE_PREDICATE_SCHEMA_V1,
    EVALUATOR_RELEASE_PREDICATE_TYPE_V1, EVALUATOR_RELEASE_SUBJECT_NAME_V1,
    MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
};
pub use filesystem::FilesystemPublicationStoreV1;
pub use index::{
    ConformancePublicationIndexV1, EvidenceClassV1, LifecycleCeilingV1,
    CONFORMANCE_PUBLICATION_INDEX_MAGIC_V1,
};
pub use removal::{ConformanceRemovalV1, CONFORMANCE_REMOVAL_MAGIC_V1};

/// The content of the `STORE` file that marks a directory as a publication store.
pub const CONFORMANCE_PUBLICATION_STORE_MARKER_V1: &[u8] =
    b"PiglorOS.ConformancePublicationStore.v1\n";
/// The largest published object (1 GiB, inclusive), except for the bounded kinds below it.
pub const MAX_PUBLISHED_OBJECT_BYTES_V1: usize = 1 << 30;
/// The most CTP1 policies of one report's trust chain.
pub const MAX_PUBLISHED_TRUST_POLICIES_V1: usize = 64;

/// The kind of a content-addressed object.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PublishedObjectKindV1 {
    /// A report attestation envelope, named by the BLAKE3 digest of its bytes.
    ReportAttestation,
    /// The subject artifact, named by its BLAKE3 digest.
    SubjectArtifact,
    /// A CPF1 profile, named by its profile digest.
    Profile,
    /// A CFB1 fixture bundle, named by its BLAKE3 digest.
    FixtureBundle,
    /// An evaluator binary, named by its BLAKE3 digest.
    EvaluatorBinary,
    /// The evaluator-release envelope of an evaluator binary, named by the BLAKE3 digest of its
    /// bytes.
    EvaluatorRelease,
    /// A limitations text, named by its BLAKE3 digest.
    Limitations,
    /// A CTP1 trust policy, named by the BLAKE3 digest of its bytes.
    TrustPolicy,
    /// A TPS1 trust policy snapshot, named by the BLAKE3 digest of its bytes.
    TrustSnapshot,
}

impl PublishedObjectKindV1 {
    /// Every kind.
    pub const ALL: [Self; 9] = [
        Self::ReportAttestation,
        Self::SubjectArtifact,
        Self::Profile,
        Self::FixtureBundle,
        Self::EvaluatorBinary,
        Self::EvaluatorRelease,
        Self::Limitations,
        Self::TrustPolicy,
        Self::TrustSnapshot,
    ];

    /// The store directory and file name of the kind.
    pub(crate) const fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::ReportAttestation => ("attestation", "envelope.json"),
            Self::SubjectArtifact => ("subject", "subject.bin"),
            Self::Profile => ("profile", "profile.cpf1"),
            Self::FixtureBundle => ("fixture-bundle", "bundle.cfb1"),
            Self::EvaluatorBinary => ("evaluator", "evaluator.bin"),
            Self::EvaluatorRelease => ("evaluator-release", "release.json"),
            Self::Limitations => ("limitations", "limitations.md"),
            Self::TrustPolicy => ("trust-policy", "policy.ctp1"),
            Self::TrustSnapshot => ("trust-snapshot", "snapshot.tps1"),
        }
    }

    /// The artifact kind of a removable object kind.
    pub(crate) const fn removal_kind(self) -> Option<ConformanceArtifactKindV1> {
        match self {
            Self::Profile => Some(ConformanceArtifactKindV1::ConformanceProfile),
            Self::FixtureBundle => Some(ConformanceArtifactKindV1::FixtureBundle),
            Self::EvaluatorBinary => Some(ConformanceArtifactKindV1::EvaluatorBinary),
            _ => None,
        }
    }
}

/// One content-addressed object.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublishedObjectV1 {
    pub kind: PublishedObjectKindV1,
    pub name: [u8; 32],
}

/// What a stored governance record is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreRecordKindV1 {
    /// A record a CHS1 history entry names.
    History(Kind),
    /// A CIS1 segment of a CIA1 impact analysis.
    ImpactSegment,
    /// A CCS1 segment of a CCF1 conflict.
    ConflictSegment,
}

/// One addressable entry of a store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreEntryV1 {
    /// A content-addressed object.
    Object(PublishedObjectV1),
    /// A governance record or list segment, by kind and record digest.
    Record(StoreRecordKindV1, [u8; 32]),
    /// The CPI1 index entry of a report, by CNR1 report digest.
    ReportIndex([u8; 32]),
    /// The CHS1 history of a profile with exactly `position` entries.
    History {
        profile_digest: [u8; 32],
        position: u16,
    },
    /// The CRM1 tombstone of a removed artifact.
    Removal {
        artifact_kind: ConformanceArtifactKindV1,
        artifact_digest: [u8; 32],
    },
}

/// Whether `create` wrote the entry or found it already present.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateOutcomeV1 {
    Created,
    AlreadyExists,
}

/// The storage a publisher runs over.
pub trait ConformancePublicationStorePortV1 {
    /// The bytes of `entry`, or `None` when it does not exist.
    ///
    /// # Errors
    /// Returns `UnsafeEntry` for a non-regular entry or a link in a directory component,
    /// `InputTooLarge` for more than `max_bytes`, and `StoreRead` when the store cannot be read,
    /// which includes a link in the last component on Linux.
    fn read(
        &self,
        entry: &StoreEntryV1,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ConformancePublicationErrorV1>;

    /// Atomically create `entry`; an existing entry is left untouched.
    ///
    /// # Errors
    /// Returns the refusal of the store writer.
    fn create(
        &mut self,
        entry: &StoreEntryV1,
        bytes: &[u8],
    ) -> Result<CreateOutcomeV1, ConformancePublicationErrorV1>;

    /// Delete an object or a report index. Every other entry is permanent.
    ///
    /// # Errors
    /// Returns `RemovalForbidden` for a permanent entry and `ObjectMissing` for an absent one.
    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), ConformancePublicationErrorV1>;

    /// The CNR1 digests of every indexed report, ascending.
    ///
    /// # Errors
    /// Returns `StoreRead` or `UnsafeEntry` when the store cannot be listed.
    fn report_digests(&self) -> Result<Vec<[u8; 32]>, ConformancePublicationErrorV1>;

    /// The most entries of any stored history of the profile.
    ///
    /// # Errors
    /// Returns `StoreRead` or `UnsafeEntry` when the store cannot be listed.
    fn latest_history_position(
        &self,
        profile_digest: &[u8; 32],
    ) -> Result<Option<u16>, ConformancePublicationErrorV1>;
}

/// Why a publication, verification or removal was refused.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformancePublicationErrorV1 {
    #[error("the store writer refused: {0}")]
    Writer(AtomicPublicationErrorV1),
    #[error("a store entry could not be read")]
    StoreRead,
    #[error("the directory is not a conformance publication store")]
    NotAStore,
    #[error("a store entry is a symbolic link or not a regular file")]
    UnsafeEntry,
    #[error("an input or stored entry exceeds its size bound")]
    InputTooLarge,
    #[error("the trust bundle is invalid: {0}")]
    TrustBundle(ConformanceTrustAdmissionErrorV1),
    #[error("the report attestation is refused: {0}")]
    Attestation(ReportAttestationErrorV1),
    #[error("the evaluator release is refused: {0}")]
    EvaluatorRelease(EvaluatorReleaseErrorV1),
    #[error("the evaluator release does not describe the evaluator the report names")]
    EvaluatorReleaseMismatch,
    #[error("the evaluator protocol version is below the trust policy minimum")]
    EvaluatorProtocolBelowMinimum,
    #[error("a report index entry is invalid: {0}")]
    IndexInvalid(ConformanceGovernanceErrorV1),
    #[error("a governance record is refused: {0}")]
    Governance(#[from] ConformanceGovernanceErrorV1),
    #[error("the report claims organizational independence")]
    OrganizationalIndependenceClaimed,
    #[error("the limitations text is not the one the report commits to")]
    LimitationsMismatch,
    #[error("the limitations text lacks the Local-relaxation label of the {0:?} layer")]
    LocalRelaxationLabelMissing(ClaimLayerV1),
    #[error("a profile cannot be published as Stable")]
    StableLifecycleRefused,
    #[error("a different entry already exists: {0:?}")]
    DigestConflict(StoreEntryV1),
    #[error("a store entry is missing: {0:?}")]
    ObjectMissing(StoreEntryV1),
    #[error("a stored object does not match its name: {0:?}")]
    ObjectDigestMismatch(StoreEntryV1),
    #[error("an object was removed: {0:?}")]
    ObjectRemoved(PublishedObjectV1),
    #[error("the report was removed: {0:?}")]
    ReportRemoved([u8; 32]),
    #[error("no report with this digest is published: {0:?}")]
    ReportNotPublished([u8; 32]),
    #[error("the report index entry does not match the report")]
    IndexMismatch,
    #[error("the supplied records are not the records the history adds")]
    HistoryRecordsMismatch,
    #[error("another history already holds this position")]
    HistoryPositionConflict,
    #[error("a correction was supplied without its impact analysis")]
    CorrectionWithoutImpactAnalysis,
    #[error("a withdrawn report has no withdrawal: {0:?}")]
    WithdrawalMissing([u8; 32]),
    #[error("the withdrawal signer is not admitted: {0:?}")]
    WithdrawalSignerNotAdmitted(ConformanceKeyRefusalV1),
    #[error("the retention record is not named by the latest history of the profile")]
    RetentionRecordNotPublished,
    #[error("artifacts of this kind are not stored: {0:?}")]
    NotStoredKind(ConformanceArtifactKindV1),
    #[error("a published report still names the object: {0:?}")]
    StillReferenced([u8; 32]),
    #[error("this store entry can never be removed")]
    RemovalForbidden,
}

/// The caller-pinned inputs of CTP1 trust: the operator key, the anti-rollback anchor and the
/// trusted UTC second.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceTrustPinsV1 {
    pub operator_public_key: [u8; 32],
    pub anchor: ConformanceTrustAnchorV1,
    pub trusted_utc_second: i64,
}

/// A CTP1 chain (oldest first), the TPS1 snapshots its policies extend and the pins.
#[derive(Clone, Copy, Debug)]
pub struct ConformanceTrustBundleV1<'a> {
    pub policy_chain: &'a [&'a [u8]],
    /// In any order.
    pub trust_policy_snapshots: &'a [&'a [u8]],
    /// The nodes of the chain's revocation sets, in any order. The store does not keep them.
    pub revocation_nodes: &'a [&'a [u8]],
    pub pins: ConformanceTrustPinsV1,
}

/// The exact bytes of one report publication.
#[derive(Clone, Copy, Debug)]
pub struct ReportPublicationV1<'a> {
    pub envelope: &'a [u8],
    /// The evaluator-release envelope of `artifacts.evaluator_binary`.
    pub evaluator_release: &'a [u8],
    pub artifacts: ReportAttestationArtifactsV1<'a>,
    pub limitations: &'a [u8],
    pub trust: ConformanceTrustBundleV1<'a>,
}

/// Whether a publication wrote new entries or every entry was already published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationOutcomeV1 {
    Published,
    AlreadyPublished,
}

/// A published report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedReportV1 {
    pub report_digest: [u8; 32],
    /// The CPI1 record digest.
    pub index_digest: [u8; 32],
    pub outcome: PublicationOutcomeV1,
}

/// A CHS1 history and the governance records it adds to the published history.
#[derive(Clone, Copy, Debug)]
pub struct GovernancePublicationV1<'a> {
    pub history: &'a [u8],
    /// The records of the last `records.len()` entries of `history`, in order.
    pub records: &'a [&'a [u8]],
    /// Exactly the CIS1 and CCS1 segments of the CIA1 and CCF1 records in `records`, in any
    /// order.
    pub segments: &'a [&'a [u8]],
    /// The trust that admits the signer of every withdrawal.
    pub trust: ConformanceTrustBundleV1<'a>,
}

/// A published history position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedHistoryV1 {
    pub profile_digest: [u8; 32],
    /// The entry count of the history.
    pub position: u16,
    pub outcome: PublicationOutcomeV1,
}

/// A request to remove a retired artifact under a published CRT1 record.
#[derive(Clone, Copy, Debug)]
pub struct RemovalRequestV1<'a> {
    pub retention_record_digest: [u8; 32],
    pub profile_digest: [u8; 32],
    /// The UTC calendar date `YYYY-MM-DD` of the removal.
    pub today: &'a str,
    pub current_stable_major: u64,
}

/// A report verified from published bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPublishedReportV1 {
    pub attestation: VerifiedReportAttestationV1,
    pub index: ConformancePublicationIndexV1,
    /// The lifecycle the latest history of the profile replays to.
    pub lifecycle: ProfileLifecycleV1,
    /// The withdrawals of the latest history that name this report.
    pub withdrawals: Vec<ConformanceWithdrawnReportV1>,
}

/// Publishes to, verifies from and removes from a store.
#[derive(Debug)]
pub struct ConformancePublisherV1<S> {
    store: S,
}

impl<S: ConformancePublicationStorePortV1> ConformancePublisherV1<S> {
    /// A publisher over `store`.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Verify a signed report fully, then publish its objects and last its index entry.
    ///
    /// # Errors
    /// Returns the first refusal: a size bound, the trust bundle, the attestation, the
    /// evaluator release, a label rule, a removed object or report, or a conflicting entry already in the store.
    pub fn publish_report_v1(
        &mut self,
        input: &ReportPublicationV1<'_>,
    ) -> Result<PublishedReportV1, ConformancePublicationErrorV1> {
        if !within_bounds(input) {
            return Err(ConformancePublicationErrorV1::InputTooLarge);
        }
        let admission = admission(&input.trust)?;
        let verified = verify_report_attestation_v1(input.envelope, &admission, input.artifacts)
            .map_err(ConformancePublicationErrorV1::Attestation)?;
        let report = verified.report();
        check_release_and_labels(input, &admission, report)?;
        let snapshots = bound_snapshot_objects(&input.trust, &admission);
        let mut index = ConformancePublicationIndexV1 {
            report_digest: report.report_digest,
            attestation_object: *blake3::hash(input.envelope).as_bytes(),
            subject_object: report.subject_artifact_digest,
            profile_digest: report.profile_digest,
            fixture_bundle_object: report.fixture_bundle_digest,
            evaluator_object: report.evaluator_binary_digest,
            evaluator_release_object: *blake3::hash(input.evaluator_release).as_bytes(),
            limitations_object: report.limitations_digest,
            trust_policy_objects: input
                .trust
                .policy_chain
                .iter()
                .map(|policy| *blake3::hash(policy).as_bytes())
                .collect(),
            trust_snapshot_objects: snapshots.iter().map(|(name, _)| *name).collect(),
            signer_key_id: *verified.key_id(),
            claim_layers: claim_layers(report),
            evidence_class: EvidenceClassV1::LocalRelaxationEngineeringEvidence,
            lifecycle_ceiling: LifecycleCeilingV1::Candidate,
            record_digest: [0; 32],
        };
        index.record_digest = index.computed_record_digest();
        let index_bytes = index
            .to_canonical_cbor()
            .map_err(ConformancePublicationErrorV1::IndexInvalid)?;
        self.ensure_report_not_removed(&index.report_digest)?;
        let existing = self.store.read(
            &StoreEntryV1::ReportIndex(index.report_digest),
            MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
        )?;
        if existing.is_some_and(|stored| stored != index_bytes) {
            return Err(ConformancePublicationErrorV1::DigestConflict(
                StoreEntryV1::ReportIndex(index.report_digest),
            ));
        }
        let artifacts = input.artifacts;
        let bytes = [
            input.envelope,
            artifacts.subject_artifact,
            artifacts.profile_cpf1,
            artifacts.fixture_bundle,
            artifacts.evaluator_binary,
            input.evaluator_release,
            input.limitations,
        ]
        .into_iter()
        .chain(input.trust.policy_chain.iter().copied())
        .chain(snapshots.iter().map(|(_, bytes)| *bytes));
        let objects = index.objects();
        for object in &objects {
            self.ensure_not_removed(*object)?;
        }
        for (object, bytes) in objects.into_iter().zip(bytes) {
            self.put(StoreEntryV1::Object(object), bytes)?;
        }
        let outcome = self.put(StoreEntryV1::ReportIndex(index.report_digest), &index_bytes)?;
        Ok(PublishedReportV1 {
            report_digest: index.report_digest,
            index_digest: index.record_digest,
            outcome: match outcome {
                CreateOutcomeV1::Created => PublicationOutcomeV1::Published,
                CreateOutcomeV1::AlreadyExists => PublicationOutcomeV1::AlreadyPublished,
            },
        })
    }

    /// Publish a history position and the records and segments it adds, in append-only order.
    ///
    /// # Errors
    /// Returns the first refusal: the trust bundle, a record, segment or history rule, a
    /// missing segment (`ObjectMissing`), a segment no added record names, a missing
    /// impact analysis or withdrawal, an unpublished or unadmitted withdrawal, a Stable
    /// lifecycle, or another history already at the position.
    pub fn publish_governance_v1(
        &mut self,
        input: &GovernancePublicationV1<'_>,
    ) -> Result<PublishedHistoryV1, ConformancePublicationErrorV1> {
        let admission = admission(&input.trust)?;
        let history = segment_history(input.history)?;
        let published_len = history.entries.len();
        let count = input.records.len();
        if count == 0 || count > published_len {
            return Err(ConformancePublicationErrorV1::HistoryRecordsMismatch);
        }
        let base_len = published_len - count;
        let latest = self.latest_history(&history.profile_digest)?;
        let latest_len = latest.as_ref().map_or(0, |latest| latest.entries.len());
        if let Some(latest) = &latest {
            history
                .extends(&latest.head_digest())
                .map_err(ConformancePublicationErrorV1::Governance)?;
        }
        if latest_len != base_len && latest_len != published_len {
            return Err(ConformancePublicationErrorV1::HistoryRecordsMismatch);
        }
        let mut records = self.stored_records(&history.entries[..base_len])?;
        records.extend(input.records.iter().copied().map(<[u8]>::to_vec));
        let record_refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let state = history
            .replay(&record_refs)
            .map_err(ConformancePublicationErrorV1::Governance)?;
        if state.lifecycle() == ProfileLifecycleV1::Stable {
            return Err(ConformancePublicationErrorV1::StableLifecycleRefused);
        }
        let added: Vec<(Kind, &[u8])> = history.entries[base_len..]
            .iter()
            .map(|entry| entry.record_kind)
            .zip(input.records.iter().copied())
            .collect();
        let segments = self.check_added(&added, input.segments, &admission)?;
        self.put_records(&history.entries[base_len..], input.records, &segments)?;
        let position = u16::try_from(published_len)
            .or(Err(ConformancePublicationErrorV1::HistoryRecordsMismatch))?;
        let entry = StoreEntryV1::History {
            profile_digest: history.profile_digest,
            position,
        };
        let outcome = match self.store.create(&entry, input.history)? {
            CreateOutcomeV1::Created => PublicationOutcomeV1::Published,
            CreateOutcomeV1::AlreadyExists => {
                let stored = self
                    .store
                    .read(&entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?;
                if stored.as_deref() == Some(input.history) {
                    PublicationOutcomeV1::AlreadyPublished
                } else {
                    return Err(ConformancePublicationErrorV1::HistoryPositionConflict);
                }
            }
        };
        Ok(PublishedHistoryV1 {
            profile_digest: history.profile_digest,
            position,
            outcome,
        })
    }

    /// Check the added records and return the segments their lists name.
    fn check_added<'a>(
        &self,
        added: &[(Kind, &[u8])],
        supplied: &'a [&'a [u8]],
        admission: &ConformanceTrustAdmissionV1,
    ) -> Result<Vec<(StoreEntryV1, &'a [u8])>, ConformancePublicationErrorV1> {
        let lists = named_lists(added, &by_record_digest(supplied))?;
        if !supplied.iter().all(|bytes| {
            bytes
                .last_chunk()
                .and_then(|digest| lists.segments.get(digest))
                .is_some_and(|(_, named)| named == bytes)
        }) {
            return Err(ConformancePublicationErrorV1::HistoryRecordsMismatch);
        }
        self.check_corrections(added, &lists.impacts)?;
        self.check_withdrawals(added, admission)?;
        Ok(lists.segments.into_values().collect())
    }

    fn put_records(
        &mut self,
        entries: &[crate::ConformanceHistoryEntryV1],
        records: &[&[u8]],
        segments: &[(StoreEntryV1, &[u8])],
    ) -> Result<(), ConformancePublicationErrorV1> {
        let records = entries
            .iter()
            .map(|entry| history_record(entry.record_kind, entry.record_digest))
            .zip(records.iter().copied());
        for (entry, bytes) in records.chain(segments.iter().copied()) {
            self.put(entry, bytes)?;
        }
        Ok(())
    }

    fn check_corrections(
        &self,
        added: &[(Kind, &[u8])],
        impacts: &[ListedImpact],
    ) -> Result<(), ConformancePublicationErrorV1> {
        let corrections = decode_added(
            added,
            Kind::Correction,
            ConformanceCorrectionV1::from_canonical_cbor,
        );
        let withdrawals = decode_added(
            added,
            Kind::Withdrawal,
            ConformanceWithdrawalV1::from_canonical_cbor,
        );
        for correction in &corrections {
            let (impact, affected_reports) = impacts
                .iter()
                .find(|(impact, _)| impact.record_digest == correction.impact_analysis_digest)
                .ok_or(ConformancePublicationErrorV1::CorrectionWithoutImpactAnalysis)?;
            impact.validate_listed(
                correction,
                affected_reports,
                &self.reports_naming(&correction.old_digest)?,
            )?;
            let source = ConformanceWithdrawalSourceV1 {
                kind: ConformanceWithdrawalSourceKindV1::Correction,
                record_digest: correction.record_digest,
            };
            for affected in affected_reports
                .iter()
                .filter(|affected| affected.effect == ConformanceImpactEffectV1::Withdrawn)
            {
                if !withdrawals.iter().any(|withdrawal| {
                    withdrawal.withdrawn_report_digest == affected.report_digest
                        && withdrawal.reason == ConformanceWithdrawalReasonV1::Corrected
                        && withdrawal.source == Some(source)
                }) {
                    return Err(ConformancePublicationErrorV1::WithdrawalMissing(
                        affected.report_digest,
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_withdrawals(
        &self,
        added: &[(Kind, &[u8])],
        admission: &ConformanceTrustAdmissionV1,
    ) -> Result<(), ConformancePublicationErrorV1> {
        let withdrawals = decode_added(
            added,
            Kind::Withdrawal,
            ConformanceWithdrawalV1::from_canonical_cbor,
        );
        for withdrawal in &withdrawals {
            let index = self.require_index(&withdrawal.withdrawn_report_digest)?;
            withdrawal
                .flag(&self.report_cnr1(&index)?)
                .map_err(ConformancePublicationErrorV1::Governance)?;
            admission
                .admit_key(
                    ConformanceTrustRoleV1::ReportSigning,
                    &withdrawal.signer_key_id,
                )
                .map_err(ConformancePublicationErrorV1::WithdrawalSignerNotAdmitted)?;
        }
        Ok(())
    }

    /// The digests of every indexed report whose CNR1 contains `digest`.
    fn reports_naming(
        &self,
        digest: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, ConformancePublicationErrorV1> {
        let mut naming = Vec::new();
        for report in self.store.report_digests()? {
            let cnr1 = self.report_cnr1(&self.require_index(&report)?)?;
            let names = cnr1.windows(32).any(|window| window == digest.as_slice());
            naming.extend(names.then_some(report));
        }
        Ok(naming)
    }

    /// The exact CNR1 bytes embedded in the stored attestation of a report.
    fn report_cnr1(
        &self,
        index: &ConformancePublicationIndexV1,
    ) -> Result<Vec<u8>, ConformancePublicationErrorV1> {
        let envelope = self.read_object(
            PublishedObjectV1 {
                kind: PublishedObjectKindV1::ReportAttestation,
                name: index.attestation_object,
            },
            MAX_REPORT_ATTESTATION_BYTES_V1,
        )?;
        DsseEnvelopeV1::from_canonical_json(&envelope, MAX_REPORT_ATTESTATION_BYTES_V1)
            .ok()
            .and_then(|envelope| {
                serde_json::from_slice::<serde_json::Value>(envelope.payload()).ok()
            })
            .and_then(|statement| {
                statement
                    .pointer("/predicate/report_cnr1")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|encoded| STANDARD.decode(encoded).ok())
            })
            .ok_or(ConformancePublicationErrorV1::Attestation(
                ReportAttestationErrorV1::StatementShape,
            ))
    }

    /// Create `entry`, accepting an existing entry only when its bytes are identical.
    fn put(
        &mut self,
        entry: StoreEntryV1,
        bytes: &[u8],
    ) -> Result<CreateOutcomeV1, ConformancePublicationErrorV1> {
        let outcome = self.store.create(&entry, bytes)?;
        if outcome == CreateOutcomeV1::AlreadyExists && !self.holds_exactly(&entry, bytes)? {
            return Err(ConformancePublicationErrorV1::DigestConflict(entry));
        }
        Ok(outcome)
    }

    /// Whether the stored entry has exactly these bytes. A stored entry longer than `bytes`
    /// differs.
    fn holds_exactly(
        &self,
        entry: &StoreEntryV1,
        bytes: &[u8],
    ) -> Result<bool, ConformancePublicationErrorV1> {
        match self.store.read(entry, bytes.len()) {
            Ok(stored) => Ok(stored.as_deref() == Some(bytes)),
            Err(ConformancePublicationErrorV1::InputTooLarge) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read_required(
        &self,
        entry: &StoreEntryV1,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ConformancePublicationErrorV1> {
        self.store
            .read(entry, max_bytes)?
            .ok_or(ConformancePublicationErrorV1::ObjectMissing(*entry))
    }

    /// An object's bytes, checked against its name and the removal tombstones.
    fn read_object(
        &self,
        object: PublishedObjectV1,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ConformancePublicationErrorV1> {
        self.ensure_not_removed(object)?;
        let entry = StoreEntryV1::Object(object);
        let bytes = self.read_required(&entry, max_bytes)?;
        let digest = match object.kind {
            PublishedObjectKindV1::Profile => ConformanceProfileV1::from_canonical_cbor(&bytes)
                .ok()
                .map(|profile| profile.profile_digest),
            _ => Some(*blake3::hash(&bytes).as_bytes()),
        };
        if digest == Some(object.name) {
            Ok(bytes)
        } else {
            Err(ConformancePublicationErrorV1::ObjectDigestMismatch(entry))
        }
    }

    fn ensure_not_removed(
        &self,
        object: PublishedObjectV1,
    ) -> Result<(), ConformancePublicationErrorV1> {
        let Some(artifact_kind) = object.kind.removal_kind() else {
            return Ok(());
        };
        let tombstone = StoreEntryV1::Removal {
            artifact_kind,
            artifact_digest: object.name,
        };
        if self
            .store
            .read(&tombstone, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
            .is_some()
        {
            Err(ConformancePublicationErrorV1::ObjectRemoved(object))
        } else {
            Ok(())
        }
    }

    fn ensure_report_not_removed(
        &self,
        report_digest: &[u8; 32],
    ) -> Result<(), ConformancePublicationErrorV1> {
        let tombstone = StoreEntryV1::Removal {
            artifact_kind: ConformanceArtifactKindV1::Report,
            artifact_digest: *report_digest,
        };
        if self
            .store
            .read(&tombstone, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
            .is_some()
        {
            Err(ConformancePublicationErrorV1::ReportRemoved(*report_digest))
        } else {
            Ok(())
        }
    }

    /// The CPI1 entry of a report, or `None` when it is not indexed.
    fn read_index(
        &self,
        report_digest: &[u8; 32],
    ) -> Result<Option<ConformancePublicationIndexV1>, ConformancePublicationErrorV1> {
        self.store
            .read(
                &StoreEntryV1::ReportIndex(*report_digest),
                MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
            )?
            .map(|bytes| {
                ConformancePublicationIndexV1::from_canonical_cbor(&bytes)
                    .map_err(ConformancePublicationErrorV1::IndexInvalid)
                    .and_then(|index| {
                        if index.report_digest == *report_digest {
                            Ok(index)
                        } else {
                            Err(ConformancePublicationErrorV1::IndexMismatch)
                        }
                    })
            })
            .transpose()
    }

    fn require_index(
        &self,
        report_digest: &[u8; 32],
    ) -> Result<ConformancePublicationIndexV1, ConformancePublicationErrorV1> {
        self.read_index(report_digest)?
            .ok_or(ConformancePublicationErrorV1::ReportNotPublished(
                *report_digest,
            ))
    }

    /// The highest stored CHS1 history of a profile.
    fn latest_history(
        &self,
        profile_digest: &[u8; 32],
    ) -> Result<Option<ConformanceHistoryV1>, ConformancePublicationErrorV1> {
        self.store
            .latest_history_position(profile_digest)?
            .map(|position| {
                self.read_required(
                    &StoreEntryV1::History {
                        profile_digest: *profile_digest,
                        position,
                    },
                    MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
                )
                .and_then(|bytes| segment_history(&bytes))
                .and_then(|history| {
                    if history.profile_digest == *profile_digest {
                        Ok(history)
                    } else {
                        Err(ConformancePublicationErrorV1::Governance(
                            ConformanceGovernanceErrorV1::ProfileMismatch,
                        ))
                    }
                })
            })
            .transpose()
    }

    /// The stored record of each history entry, in order.
    fn stored_records(
        &self,
        entries: &[crate::ConformanceHistoryEntryV1],
    ) -> Result<Vec<Vec<u8>>, ConformancePublicationErrorV1> {
        entries
            .iter()
            .map(|entry| {
                self.read_required(
                    &history_record(entry.record_kind, entry.record_digest),
                    MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
                )
            })
            .collect()
    }
}

const fn history_record(kind: Kind, record_digest: [u8; 32]) -> StoreEntryV1 {
    StoreEntryV1::Record(StoreRecordKindV1::History(kind), record_digest)
}

/// The supplied segments by record digest, which is the last field of their bytes.
type SuppliedSegments<'a> = BTreeMap<[u8; 32], &'a [u8]>;

/// The segments some record names, by record digest, with the entry that stores each.
type NamedSegments<'a> = BTreeMap<[u8; 32], (StoreEntryV1, &'a [u8])>;

/// An added CIA1 and the affected reports of its segment chain.
type ListedImpact = (
    ConformanceImpactAnalysisV1,
    Vec<ConformanceAffectedReportV1>,
);

/// The lists of the added records, each walked once.
struct NamedLists<'a> {
    segments: NamedSegments<'a>,
    impacts: Vec<ListedImpact>,
}

fn by_record_digest<'a>(supplied: &[&'a [u8]]) -> SuppliedSegments<'a> {
    supplied
        .iter()
        .filter_map(|bytes| bytes.last_chunk().map(|digest| (*digest, *bytes)))
        .collect()
}

/// A segment loader over `supplied` that notes in `named` each segment it serves.
fn noting<'a, 'b>(
    supplied: &'b SuppliedSegments<'a>,
    kind: StoreRecordKindV1,
    named: &'b mut NamedSegments<'a>,
) -> impl FnMut(&[u8; 32]) -> Result<Vec<u8>, ConformancePublicationErrorV1> + use<'a, 'b> {
    move |digest| {
        let entry = StoreEntryV1::Record(kind, *digest);
        supplied
            .get(digest)
            .ok_or(ConformancePublicationErrorV1::ObjectMissing(entry))
            .map(|bytes| {
                named.insert(*digest, (entry, *bytes));
                bytes.to_vec()
            })
    }
}

/// Every list the added CCF1 and CIA1 records name, fully checked.
fn named_lists<'a>(
    added: &[(Kind, &[u8])],
    supplied: &SuppliedSegments<'a>,
) -> Result<NamedLists<'a>, ConformancePublicationErrorV1> {
    let mut segments = NamedSegments::new();
    for conflict in decode_added(
        added,
        Kind::Conflict,
        ConformanceConflictV1::from_canonical_cbor,
    ) {
        let kind = StoreRecordKindV1::ConflictSegment;
        conflict.report_digests(noting(supplied, kind, &mut segments))?;
    }
    let mut impacts = Vec::new();
    for impact in decode_added(
        added,
        Kind::ImpactAnalysis,
        ConformanceImpactAnalysisV1::from_canonical_cbor,
    ) {
        let kind = StoreRecordKindV1::ImpactSegment;
        let affected = impact.affected_reports(noting(supplied, kind, &mut segments))?;
        impacts.push((impact, affected));
    }
    Ok(NamedLists { segments, impacts })
}

/// The history a CHS1 segment holds on its own. The store keeps no earlier segments, so a
/// segment that names one is refused.
fn segment_history(bytes: &[u8]) -> Result<ConformanceHistoryV1, ConformancePublicationErrorV1> {
    ConformanceHistorySegmentV1::from_canonical_cbor(bytes)
        .and_then(|segment| {
            ConformanceHistoryV1::from_newest_segment(segment, |_| {
                Err(ConformanceGovernanceErrorV1::BrokenHistoryLink)
            })
        })
        .map_err(ConformancePublicationErrorV1::Governance)
}

/// Decode every added record of `kind`. The history replay has already validated every record,
/// so a record that does not decode cannot occur here and is skipped.
fn decode_added<T>(
    added: &[(Kind, &[u8])],
    kind: Kind,
    decode: impl Fn(&[u8]) -> Result<T, ConformanceGovernanceErrorV1>,
) -> Vec<T> {
    added
        .iter()
        .filter(|(added_kind, _)| *added_kind == kind)
        .flat_map(|(_, bytes)| decode(bytes))
        .collect()
}

fn admission<'a>(
    trust: &ConformanceTrustBundleV1<'a>,
) -> Result<ConformanceTrustAdmissionV1<'a>, ConformancePublicationErrorV1> {
    ConformanceTrustAdmissionV1::from_chain_v1(
        trust.policy_chain,
        trust.trust_policy_snapshots,
        trust.revocation_nodes,
        &trust.pins.operator_public_key,
        trust.pins.anchor,
        trust.pins.trusted_utc_second,
    )
    .map_err(ConformancePublicationErrorV1::TrustBundle)
}

/// The name and bytes of each distinct TPS1 the admitted chain binds, in chain order.
///
/// The admission has already matched every one of them, and no chain it admits returns to an
/// earlier TPS1.
fn bound_snapshot_objects<'a>(
    trust: &ConformanceTrustBundleV1<'a>,
    admission: &ConformanceTrustAdmissionV1<'_>,
) -> Vec<([u8; 32], &'a [u8])> {
    let supplied: BTreeMap<[u8; 32], &'a [u8]> = trust
        .trust_policy_snapshots
        .iter()
        .map(|bytes| (*blake3::hash(bytes).as_bytes(), *bytes))
        .collect();
    let mut names = admission.bound_snapshot_digests();
    names.dedup();
    names
        .into_iter()
        .map(|name| (name, supplied[&name]))
        .collect()
}

/// Whether the chain and its snapshots are within their maximum counts and record sizes.
fn trust_within_bounds(trust: &ConformanceTrustBundleV1<'_>) -> bool {
    let chain = trust.policy_chain;
    let snapshots = trust.trust_policy_snapshots;
    chain.len() <= MAX_PUBLISHED_TRUST_POLICIES_V1
        && snapshots.len() <= chain.len()
        && snapshots
            .iter()
            .all(|snapshot| snapshot.len() <= MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)
        && chain
            .iter()
            .all(|policy| policy.len() <= MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1)
}

fn within_bounds(input: &ReportPublicationV1<'_>) -> bool {
    within_bounds_with(input, MAX_PUBLISHED_OBJECT_BYTES_V1)
}

fn within_bounds_with(input: &ReportPublicationV1<'_>, max_object_bytes: usize) -> bool {
    let artifacts = &input.artifacts;
    trust_within_bounds(&input.trust)
        && [
            (input.envelope.len(), MAX_REPORT_ATTESTATION_BYTES_V1),
            (
                input.evaluator_release.len(),
                MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
            ),
        ]
        .iter()
        .all(|(length, maximum)| length <= maximum)
        && [
            artifacts.subject_artifact,
            artifacts.profile_cpf1,
            artifacts.fixture_bundle,
            artifacts.evaluator_binary,
            input.limitations,
        ]
        .iter()
        .all(|bytes| bytes.len() <= max_object_bytes)
}

/// The evaluator release and label rules every published report must meet.
fn check_release_and_labels(
    input: &ReportPublicationV1<'_>,
    admission: &ConformanceTrustAdmissionV1,
    report: &ConformanceReportV1,
) -> Result<(), ConformancePublicationErrorV1> {
    verify_release_for_report(
        input.evaluator_release,
        admission,
        input.artifacts.evaluator_binary,
        report,
    )?;
    check_labels(report, input.limitations)
}

/// The sorted, distinct claim layers of a report's cases.
fn claim_layers(report: &ConformanceReportV1) -> Vec<ClaimLayerV1> {
    report
        .cases
        .iter()
        .map(|case| case.claim_layer)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The label rules every published report must meet.
fn check_labels(
    report: &ConformanceReportV1,
    limitations: &[u8],
) -> Result<(), ConformancePublicationErrorV1> {
    if report.independence.organizational_independent {
        return Err(ConformancePublicationErrorV1::OrganizationalIndependenceClaimed);
    }
    if *blake3::hash(limitations).as_bytes() != report.limitations_digest {
        return Err(ConformancePublicationErrorV1::LimitationsMismatch);
    }
    let text = normalized(std::str::from_utf8(limitations).unwrap_or_default());
    claim_layers(report).into_iter().try_for_each(|layer| {
        if labelled(&text, layer) {
            Ok(())
        } else {
            Err(ConformancePublicationErrorV1::LocalRelaxationLabelMissing(
                layer,
            ))
        }
    })
}

/// A text with every run of whitespace collapsed to one space, so a wrapped sentence matches,
/// and the offsets at which its non-blank lines start.
struct NormalizedText {
    text: String,
    line_starts: Vec<usize>,
}

fn normalized(text: &str) -> NormalizedText {
    let mut normalized = NormalizedText {
        text: String::new(),
        line_starts: Vec::new(),
    };
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if !normalized.text.is_empty() {
            normalized.text.push(' ');
        }
        normalized.line_starts.push(normalized.text.len());
        normalized
            .text
            .push_str(&line.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    normalized
}

/// Whether the text holds the layer's label sentence where a sentence can start: at the start of
/// the text or of a line, or after a space that follows `.`, `!` or `?`. A line break inside
/// the sentence is not a boundary. A hard-wrapped sentence is matched at any non-blank line
/// start, so a negation that is itself wrapped onto the previous line is not detected: the
/// limitations text is bound by digest to the signed report, so this is a heuristic over
/// trusted text.
fn labelled(text: &NormalizedText, layer: ClaimLayerV1) -> bool {
    let label = format!(
        "For the {} layer: results are Local-relaxation engineering evidence, not hosted conformance.",
        layer.catalog_name()
    );
    text.text.match_indices(&label).any(|(at, _)| {
        let before = &text.text[..at];
        text.line_starts.contains(&at)
            || (before.ends_with(' ') && before.trim_end().ends_with(['.', '!', '?']))
    })
}

#[cfg(test)]
mod tests {
    use super::{
        labelled, normalized, within_bounds, within_bounds_with, ConformanceTrustBundleV1,
        ConformanceTrustPinsV1, ReportPublicationV1, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
        MAX_PUBLISHED_OBJECT_BYTES_V1, MAX_PUBLISHED_TRUST_POLICIES_V1,
    };
    use crate::{ClaimLayerV1, ConformanceTrustAnchorV1, ReportAttestationArtifactsV1};

    const WRAPPED: &str = "For the artifact-integrity layer: results are Local-relaxation\n  engineering evidence,\nnot hosted conformance.\n";

    fn holds(text: &str, layer: ClaimLayerV1) -> bool {
        labelled(&normalized(text), layer)
    }

    #[test]
    fn a_wrapped_sentence_matches_at_a_text_line_or_sentence_start() {
        let layer = ClaimLayerV1::ArtifactIntegrity;
        assert!(holds(WRAPPED, layer));
        assert!(holds(&format!("Intro.\n\n{WRAPPED}"), layer));
        assert!(holds(&format!("Heading\n{WRAPPED}"), layer));
        assert!(holds(&format!("Intro. {WRAPPED}"), layer));
        assert!(holds(&format!("Really! {WRAPPED}"), layer));
    }

    #[test]
    fn a_sentence_inside_another_is_not_a_label() {
        let layer = ClaimLayerV1::ArtifactIntegrity;
        assert!(!holds(&format!("It is not true that {WRAPPED}"), layer));
        assert!(!holds(&format!("x{WRAPPED}"), layer));
        assert!(!holds(&format!("Do not read: {WRAPPED}"), layer));
        assert!(!holds(&format!("- {WRAPPED}"), layer));
        assert!(!holds(WRAPPED, ClaimLayerV1::ReplayConformance));
    }

    #[test]
    fn the_shipped_limitations_label_every_claim_layer() {
        let text = include_str!("../../../../fixtures/conformance/support/limitations.md");
        let layers = (0..=u8::MAX).filter_map(ClaimLayerV1::from_wire_code);
        assert_eq!(layers.clone().count(), 7);
        for layer in layers {
            assert!(holds(text, layer));
        }
    }

    fn input(objects: [&[u8]; 5]) -> ReportPublicationV1<'_> {
        let [subject_artifact, profile_cpf1, fixture_bundle, evaluator_binary, limitations] =
            objects;
        ReportPublicationV1 {
            envelope: &[],
            evaluator_release: &[],
            artifacts: ReportAttestationArtifactsV1 {
                subject_artifact,
                profile_cpf1,
                fixture_bundle,
                evaluator_binary,
            },
            limitations,
            trust: ConformanceTrustBundleV1 {
                policy_chain: &[],
                trust_policy_snapshots: &[],
                revocation_nodes: &[],
                pins: ConformanceTrustPinsV1 {
                    operator_public_key: [0; 32],
                    anchor: ConformanceTrustAnchorV1 {
                        epoch: 0,
                        policy_digest: [0; 32],
                    },
                    trusted_utc_second: 0,
                },
            },
        }
    }

    /// Five empty objects except for `bytes` at `position`.
    fn only(position: usize, bytes: &[u8]) -> [&[u8]; 5] {
        std::array::from_fn(|index| if index == position { bytes } else { &[] })
    }

    #[test]
    fn each_object_has_its_own_size_bound() {
        const MAX: usize = 16;
        for position in 0..5 {
            assert!(
                within_bounds_with(&input(only(position, &[0; MAX])), MAX),
                "{position} at"
            );
            assert!(
                !within_bounds_with(&input(only(position, &[0; MAX + 1])), MAX),
                "{position} beyond"
            );
        }
    }

    #[test]
    fn the_published_bounds_are_the_documented_ones() {
        assert_eq!(MAX_PUBLISHED_OBJECT_BYTES_V1, 1 << 30);
        assert_eq!(MAX_PUBLISHED_TRUST_POLICIES_V1, 64);
        assert_eq!(MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1, 65_536);
        assert!(within_bounds(&input([&[]; 5])));
    }
}
