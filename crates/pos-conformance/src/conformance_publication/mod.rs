//! The immutable publication store of signed conformance reports.
//!
//! A store holds content-addressed objects, one index entry per report (CPI1), governance
//! records and their list segments, the CHS1 history segments of each profile and CRM1 removal
//! tombstones. A signed CHC1 checkpoint names the manifest that binds them and is the commit
//! point of every change: it is written last, and a reader accepts nothing the newest checkpoint
//! does not bind. The caller pins a checkpoint, so a store cannot be rolled back behind it.
//! Nothing is rewritten: a correction or withdrawal is a new record, and the only way to delete
//! anything published is [`ConformancePublisherV1::remove_retired_v1`], which first checks the
//! CRT1 retention bounds. An index a stopped publication left, which no checkpoint lists, is
//! replaced by the next publication of its report. Every report is Local-relaxation engineering
//! evidence, at most Candidate, and never organizationally independent. A report is published only
//! with the signed release statement of its evaluator binary, stored as an object beside the
//! binary; the statement must be admitted by the trust policy, repeat the evaluator digests of the
//! report and carry a protocol version not below the policy minimum. Publication and verification
//! work from bytes only; nothing here uses the network. Publication, renewal and removal check
//! and then act, so each holds the store's writer lock for its whole duration and a second writer
//! is refused with `StoreWriterBusy`; verification and other reads take no lock.
//!
//! Damage to a stored revocation node is only partly caught. A read with the store's trust reads
//! a node only when the keep rule or a lookup needs it, so a successful one does not notice
//! damage elsewhere, while a refused one reports it. A write does not read the stored sets: it
//! checks the nodes of the caller's bundle, writes a missing one again, refuses a changed one
//! (`DigestConflict`), and checks no stored node when it commits nothing.

mod checkpoint;
mod evaluator_release;
mod filesystem;
mod index;
mod provenance;
mod references;
mod removal;
mod verify;

use crate::atomic_tree_publication::AtomicPublicationErrorV1;
use crate::ConformanceWithdrawnReportV1;
use crate::{
    verify_report_attestation_v1, ClaimLayerV1, ConformanceAffectedReportV1,
    ConformanceArtifactKindV1, ConformanceConflictV1, ConformanceCorrectionV1,
    ConformanceGovernanceErrorV1, ConformanceHistoryRecordKindV1 as Kind,
    ConformanceHistorySegmentV1, ConformanceHistoryV1, ConformanceImpactAnalysisV1,
    ConformanceImpactEffectV1, ConformanceKeyRefusalV1, ConformanceManifestUpdateV1,
    ConformanceProfileV1, ConformanceReportV1, ConformanceTrustAdmissionErrorV1,
    ConformanceTrustAdmissionPortV1, ConformanceTrustAdmissionV1, ConformanceTrustAnchorV1,
    ConformanceTrustRoleV1, ConformanceWithdrawalReasonV1, ConformanceWithdrawalSourceKindV1,
    ConformanceWithdrawalSourceV1, ConformanceWithdrawalV1, HistorySignerV1, ProfileLifecycleV1,
    ReportAttestationArtifactsV1, ReportAttestationErrorV1, VerifiedReportAttestationV1,
    MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1, MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1,
    MAX_REPORT_ATTESTATION_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use checkpoint::{
    admit_history_signer, decode_policy, trust_content, Content, ReadTrust, WriteRequest, Writing,
};
use evaluator_release::verify_release_for_report;
use pos_core::{KeyRegistryErrorV1, KeyRegistrySigningPortV1};
use pos_crypto::dsse::DsseEnvelopeV1;
use provenance::check_build_provenance;
use references::{profile_key, reference_keys, reference_prefix, report_key, REFERENCE_CODES};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub use checkpoint::ConformanceHistoryAnchorV1;
pub use evaluator_release::{
    sign_evaluator_release_v1, verify_evaluator_release_v1, EvaluatorReleaseErrorV1,
    EvaluatorReleaseV1, VerifiedEvaluatorReleaseV1, EVALUATOR_RELEASE_PREDICATE_SCHEMA_V1,
    EVALUATOR_RELEASE_PREDICATE_TYPE_V1, EVALUATOR_RELEASE_SUBJECT_NAME_V1,
    MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
};
pub use filesystem::{
    ConformanceStoreInitV1, ConformanceStoreInstanceV1, FilesystemPublicationStoreV1,
    FilesystemWriterLockV1,
};
pub use index::{
    ConformancePublicationIndexV1, EvidenceClassV1, LifecycleCeilingV1,
    CONFORMANCE_PUBLICATION_INDEX_MAGIC_V1,
};
pub use provenance::MAX_BUILD_PROVENANCE_BYTES_V1;
pub use removal::{ConformanceRemovalV1, CONFORMANCE_REMOVAL_MAGIC_V1};

/// The content of the `STORE` file that marks a directory as a publication store.
pub const CONFORMANCE_PUBLICATION_STORE_MARKER_V1: &[u8] =
    b"PiglorOS.ConformancePublicationStore.v2\n";
/// The largest published object (1 GiB, inclusive), except for the bounded kinds below it.
pub const MAX_PUBLISHED_OBJECT_BYTES_V1: usize = 1 << 30;
/// The largest published CPF1 profile (16 MiB, inclusive), the bound of the profile contract.
pub const MAX_PUBLISHED_PROFILE_BYTES_V1: usize = 16 << 20;
/// The largest published limitations text (1 MiB, inclusive).
pub const MAX_PUBLISHED_LIMITATIONS_BYTES_V1: usize = 1 << 20;
/// The bounds of the subject artifact, profile, fixture bundle, evaluator binary and
/// limitations text, in that order.
const OBJECT_BOUNDS: [usize; 5] = [
    MAX_PUBLISHED_OBJECT_BYTES_V1,
    MAX_PUBLISHED_PROFILE_BYTES_V1,
    MAX_PUBLISHED_OBJECT_BYTES_V1,
    MAX_PUBLISHED_OBJECT_BYTES_V1,
    MAX_PUBLISHED_LIMITATIONS_BYTES_V1,
];

/// Declares the object kinds with the store directory and file name of each, so that no kind can
/// be added without them.
macro_rules! published_object_kinds {
    ($($(#[$doc:meta])* $kind:ident => ($directory:literal, $file:literal),)+) => {
        /// The kind of a content-addressed object.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub enum PublishedObjectKindV1 {
            $($(#[$doc])* $kind,)+
        }

        impl PublishedObjectKindV1 {
            /// Every kind.
            pub const ALL: [Self; [$(Self::$kind),+].len()] = [$(Self::$kind),+];

            /// The store directory and file name of the kind.
            pub(crate) const fn names(self) -> (&'static str, &'static str) {
                match self {
                    $(Self::$kind => ($directory, $file),)+
                }
            }
        }
    };
}

published_object_kinds! {
    /// A report attestation envelope, named by the BLAKE3 digest of its bytes.
    ReportAttestation => ("attestation", "envelope.json"),
    /// The subject artifact, named by its BLAKE3 digest.
    SubjectArtifact => ("subject", "subject.bin"),
    /// A CPF1 profile, named by its profile digest.
    Profile => ("profile", "profile.cpf1"),
    /// A CFB1 fixture bundle, named by its BLAKE3 digest.
    FixtureBundle => ("fixture-bundle", "bundle.cfb1"),
    /// An evaluator binary, named by its BLAKE3 digest.
    EvaluatorBinary => ("evaluator", "evaluator.bin"),
    /// The evaluator-release envelope of an evaluator binary, named by the BLAKE3 digest of its
    /// bytes.
    EvaluatorRelease => ("evaluator-release", "release.json"),
    /// A limitations text, named by its BLAKE3 digest.
    Limitations => ("limitations", "limitations.md"),
    /// A CTP1 trust policy, named by the BLAKE3 digest of its bytes.
    TrustPolicy => ("trust-policy", "policy.ctp1"),
    /// A TPS1 trust policy snapshot, named by the BLAKE3 digest of its bytes.
    TrustSnapshot => ("trust-snapshot", "snapshot.tps1"),
    /// An evaluator build provenance, named by its BLAKE3 digest.
    BuildProvenance => ("build-provenance", "provenance.json"),
}

impl PublishedObjectKindV1 {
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
    /// A CHS1 history segment of a profile, by record digest.
    History {
        profile_digest: [u8; 32],
        record_digest: [u8; 32],
    },
    /// The CHC1 checkpoint envelope of a sequence.
    Checkpoint(u64),
    /// A CSN1 node of the store manifest, by node digest.
    ManifestNode([u8; 32]),
    /// A CSN1 node of a CTP1 revocation set, by node digest.
    RevocationNode([u8; 32]),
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
    /// The held writer lock; dropping it releases the lock.
    type WriterLock;

    /// Take the store's exclusive writer lock without waiting. A writer holds it from its first
    /// read to its last write. `create` and `remove` take it themselves when the caller does not
    /// hold it.
    ///
    /// # Errors
    /// Returns `StoreWriterBusy` while another writer holds the lock, and the refusal of reaching
    /// the store.
    fn lock_writer(&mut self) -> Result<Self::WriterLock, ConformancePublicationErrorV1>;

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

    /// Delete a report index or a removable object. Trust policies, TPS1 snapshots, build
    /// provenance and every other entry are permanent.
    ///
    /// # Errors
    /// Returns `RemovalForbidden` for a permanent entry and `ObjectMissing` for an absent one.
    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), ConformancePublicationErrorV1>;

    /// The sequences of the stored checkpoints, ascending.
    ///
    /// # Errors
    /// Returns `HistoryCheckpointInvalid` for an entry that is no checkpoint or staging
    /// directory, and `StoreRead` or `UnsafeEntry` when the store cannot be listed.
    fn checkpoint_sequences(&self) -> Result<Vec<u64>, ConformancePublicationErrorV1>;
}

/// Why a publication, verification or removal was refused.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformancePublicationErrorV1 {
    #[error("another writer holds the publication store")]
    StoreWriterBusy,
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
    #[error("the store does not reach the pinned checkpoint")]
    HistoryRolledBack,
    #[error("the store holds a checkpoint newer than the pinned one")]
    HistoryCheckpointUnpinned,
    #[error("a history checkpoint is invalid")]
    HistoryCheckpointInvalid,
    #[error("the history checkpoint signer is not admitted: {0:?}")]
    HistoryCheckpointSignerNotAdmitted(ConformanceKeyRefusalV1),
    #[error("the history checkpoint signature does not verify")]
    HistoryCheckpointSignature,
    #[error("a history checkpoint is revoked")]
    HistoryCheckpointRevoked,
    #[error("the store id is reserved for the project store")]
    StoreIdReserved,
    #[error("the history checkpoint is stale")]
    HistoryCheckpointStale,
    #[error("the next checkpoint already exists")]
    HistoryCheckpointConflict,
    #[error("the history checkpoint validity window is refused")]
    HistoryCheckpointValidity,
    #[error("history checkpoint signing was refused: {0}")]
    HistoryCheckpointSigning(KeyRegistryErrorV1),
    #[error("an entry the checkpoint binds is missing or differs: {0:?}")]
    CheckpointEntryMismatch(StoreEntryV1),
    #[error("a store manifest node is invalid")]
    ManifestNodeInvalid,
    #[error("the newest checkpoint drops or changes a published report, its reference keys or a tombstone")]
    CheckpointSetShrunk,
    #[error("the trust policy of the publication is not on the current chain")]
    PublicationTrustNotOnChain,
    #[error("the build provenance is not the one of the evaluator the report names")]
    BuildProvenanceMismatch,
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
    #[error("the oldest trust policy names no predecessor but is not epoch 1")]
    TrustChainNotFromFirstEpoch,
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
    /// The nodes of the chain's revocation sets, in any order. The store keeps those the
    /// chain's revocation roots reach.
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
    /// The build provenance of `artifacts.evaluator_binary`.
    pub build_provenance: &'a [u8],
    pub trust: ConformanceTrustBundleV1<'a>,
    /// The `offline_valid_through` of the checkpoint that commits the report.
    pub valid_through: &'a str,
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
    /// The newest checkpoint after the call.
    pub checkpoint: ConformanceHistoryAnchorV1,
}

/// The new CHS1 segments of a history and the governance records they add to the published one.
#[derive(Clone, Copy, Debug)]
pub struct GovernancePublicationV1<'a> {
    /// The segments the store does not hold yet, in any order.
    pub history: &'a [&'a [u8]],
    /// The records of the last `records.len()` entries of the history, in order.
    pub records: &'a [&'a [u8]],
    /// Exactly the CIS1 and CCS1 segments of the CIA1 and CCF1 records in `records`, in any
    /// order.
    pub segments: &'a [&'a [u8]],
    /// The trust that admits the signer of every withdrawal.
    pub trust: ConformanceTrustBundleV1<'a>,
    /// The `offline_valid_through` of the checkpoint that commits the history.
    pub valid_through: &'a str,
}

/// A published history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedHistoryV1 {
    pub profile_digest: [u8; 32],
    pub outcome: PublicationOutcomeV1,
    /// The newest checkpoint after the call.
    pub checkpoint: ConformanceHistoryAnchorV1,
}

/// A request to remove a retired artifact under a published CRT1 record.
#[derive(Clone, Copy, Debug)]
pub struct RemovalRequestV1<'a> {
    pub retention_record_digest: [u8; 32],
    pub profile_digest: [u8; 32],
    /// The UTC calendar date `YYYY-MM-DD` of the removal.
    pub today: &'a str,
    pub current_stable_major: u64,
    /// The trust the new checkpoint names.
    pub trust: ConformanceTrustBundleV1<'a>,
    /// The pinned checkpoint.
    pub anchor: ConformanceHistoryAnchorV1,
    /// The `offline_valid_through` of the checkpoint that commits the removal.
    pub valid_through: &'a str,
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

    /// Verify a signed report fully, then publish its objects, its index entry and the
    /// checkpoint that binds them.
    ///
    /// # Errors
    /// Returns `StoreWriterBusy` while another writer holds the store, or else the first
    /// refusal: a size bound, the trust bundle, the attestation, the evaluator release, the build
    /// provenance, a label rule, the history signer, the current checkpoint, a removed object or
    /// report, or a conflicting entry already in the store.
    pub fn publish_report_v1<R: KeyRegistrySigningPortV1>(
        &mut self,
        input: &ReportPublicationV1<'_>,
        anchor: ConformanceHistoryAnchorV1,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<PublishedReportV1, ConformancePublicationErrorV1> {
        let _writer = self.store.lock_writer()?;
        if !within_bounds(input) {
            return Err(ConformancePublicationErrorV1::InputTooLarge);
        }
        let admission = admission(&input.trust)?;
        let verified = verify_report_attestation_v1(input.envelope, &admission, input.artifacts)
            .map_err(ConformancePublicationErrorV1::Attestation)?;
        let report = verified.report();
        check_release_and_labels(input, &admission, report)?;
        let index = publication_index(input, &admission, report, *verified.key_id());
        let index_bytes = index
            .to_canonical_cbor()
            .map_err(ConformancePublicationErrorV1::IndexInvalid)?;
        let trusted_second = input.trust.pins.trusted_utc_second;
        admit_history_signer(&admission, trusted_second, signer)?;
        let writing = self.writing(WriteRequest {
            admission: &admission,
            anchor,
            trusted_second,
            valid_through: input.valid_through,
        })?;
        let published = |outcome, checkpoint| PublishedReportV1 {
            report_digest: index.report_digest,
            index_digest: index.record_digest,
            outcome,
            checkpoint,
        };
        if self.is_published(&writing, &index)? {
            return Ok(published(PublicationOutcomeV1::AlreadyPublished, anchor));
        }
        let mut content = object_content(input, &index);
        content.push((
            StoreEntryV1::ReportIndex(index.report_digest),
            Cow::Owned(index_bytes),
        ));
        content.extend(trust_content(&input.trust, &admission)?);
        let snapshot = admission.policy().trust_policy_snapshot_digest;
        let inserts = reference_keys(report, &index, snapshot)
            .into_iter()
            .chain([report_key(&index.report_digest)])
            .map(|key| (key, index.record_digest))
            .collect();
        let update = self.manifest_update(writing.manifest_root(), &inserts, &BTreeSet::new())?;
        self.commit(&writing, content, update, signer)
            .map(|checkpoint| published(PublicationOutcomeV1::Published, checkpoint))
    }

    /// Whether the manifest already holds exactly this index. A removed report, a removed
    /// object the index names or another index of the report is refused.
    fn is_published(
        &self,
        writing: &Writing<'_>,
        index: &ConformancePublicationIndexV1,
    ) -> Result<bool, ConformancePublicationErrorV1> {
        let root = writing.manifest_root();
        let digest = index.report_digest;
        if self
            .tombstone(root, ConformanceArtifactKindV1::Report, digest)?
            .is_some()
        {
            return Err(ConformancePublicationErrorV1::ReportRemoved(digest));
        }
        if let Some(stored) = self.manifest_value(root, &report_key(&digest))? {
            return if stored == index.record_digest {
                Ok(true)
            } else {
                Err(ConformancePublicationErrorV1::DigestConflict(
                    StoreEntryV1::ReportIndex(digest),
                ))
            };
        }
        for object in index.objects() {
            if let Some(kind) = object.kind.removal_kind() {
                if self.tombstone(root, kind, object.name)?.is_some() {
                    return Err(ConformancePublicationErrorV1::ObjectRemoved(object));
                }
            }
        }
        Ok(false)
    }

    /// Delete the index a stopped publication left at `entry` when it is not the one being
    /// published. The manifest must not list the report.
    fn drop_unlisted_index(
        &mut self,
        entry: &StoreEntryV1,
        index_bytes: &[u8],
    ) -> Result<(), ConformancePublicationErrorV1> {
        match self
            .store
            .read(entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
        {
            Some(stored) if stored != index_bytes => self.store.remove(entry),
            _ => Ok(()),
        }
    }

    /// Publish new history segments and the records and list segments they add, in append-only
    /// order, under a new checkpoint.
    ///
    /// # Errors
    /// Returns `StoreWriterBusy` while another writer holds the store, or else the first
    /// refusal: the trust bundle, the history signer, the current checkpoint,
    /// a record, segment or history rule, a missing segment (`ObjectMissing`), a segment no
    /// added record or history names, a missing impact analysis or withdrawal, an unpublished
    /// or unadmitted withdrawal, or a Stable lifecycle.
    pub fn publish_governance_v1<R: KeyRegistrySigningPortV1>(
        &mut self,
        input: &GovernancePublicationV1<'_>,
        anchor: ConformanceHistoryAnchorV1,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<PublishedHistoryV1, ConformancePublicationErrorV1> {
        let _writer = self.store.lock_writer()?;
        let admission = admission(&input.trust)?;
        let trusted_second = input.trust.pins.trusted_utc_second;
        admit_history_signer(&admission, trusted_second, signer)?;
        let writing = self.writing(WriteRequest {
            admission: &admission,
            anchor,
            trusted_second,
            valid_through: input.valid_through,
        })?;
        let root = writing.manifest_root();
        let (supplied, history) = self.supplied_chain(input)?;
        let profile_digest = supplied.newest.profile_digest;
        let base_len = history.entries.len() - input.records.len();
        let listed = self.listed_extension(root, &supplied, &history, base_len)?;
        let segments = self.check_new_records(root, &history, base_len, input, &admission)?;
        let published = |outcome, checkpoint| PublishedHistoryV1 {
            profile_digest,
            outcome,
            checkpoint,
        };
        let newest_digest = supplied.newest.record_digest;
        if listed == Some(newest_digest) {
            return Ok(published(PublicationOutcomeV1::AlreadyPublished, anchor));
        }
        let added = &history.entries[base_len..];
        let content = governance_content(input, added, segments, &supplied, &admission)?;
        let inserts = BTreeMap::from([(profile_key(&profile_digest), newest_digest)]);
        let update = self.manifest_update(root, &inserts, &BTreeSet::new())?;
        self.commit(&writing, content, update, signer)
            .map(|checkpoint| published(PublicationOutcomeV1::Published, checkpoint))
    }

    /// The supplied segments and the history they chain to, which must hold at least the added
    /// records and every supplied segment.
    fn supplied_chain<'a>(
        &self,
        input: &GovernancePublicationV1<'a>,
    ) -> Result<(SuppliedHistory<'a>, ConformanceHistoryV1), ConformancePublicationErrorV1> {
        let supplied = supplied_history(input.history)?;
        let load = |digest: &[u8; 32]| self.new_segment(&supplied, digest);
        let history = ConformanceHistoryV1::from_newest_segment(supplied.newest.clone(), load)?;
        // A loaded history always segments again; an empty chain would refuse the publication.
        let chain: BTreeSet<[u8; 32]> = history
            .segments()
            .unwrap_or_default()
            .iter()
            .map(|segment| segment.record_digest)
            .collect();
        let count = input.records.len();
        if count == 0
            || count > history.entries.len()
            || !supplied.bytes.keys().all(|digest| chain.contains(digest))
        {
            return Err(ConformancePublicationErrorV1::HistoryRecordsMismatch);
        }
        Ok((supplied, history))
    }

    /// The newest segment digest the manifest lists for the profile, after checking that the
    /// supplied history extends it from the first `base_len` entries or already equals it.
    fn listed_extension(
        &self,
        root: Option<[u8; 32]>,
        supplied: &SuppliedHistory<'_>,
        history: &ConformanceHistoryV1,
        base_len: usize,
    ) -> Result<Option<[u8; 32]>, ConformancePublicationErrorV1> {
        let mismatch = ConformancePublicationErrorV1::HistoryRecordsMismatch;
        let Some((newest, published)) =
            self.listed_history(root, supplied.newest.profile_digest)?
        else {
            return (base_len == 0).then_some(None).ok_or(mismatch);
        };
        let load = |digest: &[u8; 32]| self.new_segment(supplied, digest);
        supplied.newest.extends(&newest, load)?;
        [base_len, history.entries.len()]
            .contains(&published.entries.len())
            .then_some(Some(newest.record_digest))
            .ok_or(mismatch)
    }

    /// Replay the whole history with the added records and check them, returning the segments
    /// their lists name.
    fn check_new_records<'a>(
        &self,
        root: Option<[u8; 32]>,
        history: &ConformanceHistoryV1,
        base_len: usize,
        input: &GovernancePublicationV1<'a>,
        admission: &ConformanceTrustAdmissionV1,
    ) -> Result<Vec<(StoreEntryV1, &'a [u8])>, ConformancePublicationErrorV1> {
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
        self.check_added(root, &added, input.segments, admission)
    }

    /// Sign the next checkpoint over the same manifest with a new validity window, which also
    /// takes a newer CTP1 policy and another history key into use. An expired store can be
    /// renewed.
    ///
    /// # Errors
    /// Returns `StoreWriterBusy` while another writer holds the store, or the refusal of the
    /// trust bundle, the history signer, the current checkpoint, the validity window or the
    /// store.
    pub fn renew_history_checkpoint_v1<R: KeyRegistrySigningPortV1>(
        &mut self,
        anchor: ConformanceHistoryAnchorV1,
        trust: &ConformanceTrustBundleV1<'_>,
        valid_through: &str,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<ConformanceHistoryAnchorV1, ConformancePublicationErrorV1> {
        let _writer = self.store.lock_writer()?;
        let admission = admission(trust)?;
        let trusted_second = trust.pins.trusted_utc_second;
        admit_history_signer(&admission, trusted_second, signer)?;
        let writing = self.writing(WriteRequest {
            admission: &admission,
            anchor,
            trusted_second,
            valid_through,
        })?;
        let update = ConformanceManifestUpdateV1 {
            root: writing.manifest_root(),
            nodes: BTreeMap::new(),
        };
        let content = trust_content(trust, &admission)?;
        self.commit(&writing, content, update, signer)
    }

    /// The history of a profile and the record of each of its entries, as the newest checkpoint
    /// binds them: the input of the promotion gate. A profile without a history has an empty one.
    ///
    /// # Errors
    /// Returns the refusal of the current checkpoint in reader mode, or of reading the history.
    pub fn checkpointed_history_v1(
        &self,
        profile_digest: [u8; 32],
        pins: ConformanceTrustPinsV1,
        anchor: ConformanceHistoryAnchorV1,
    ) -> Result<(ConformanceHistoryV1, Vec<Vec<u8>>), ConformancePublicationErrorV1> {
        self.read_current(anchor, ReadTrust::Stored(pins), |top, _| {
            let history = self
                .listed_history(top.checkpoint().manifest_root, profile_digest)?
                .map_or_else(
                    || ConformanceHistoryV1::new(profile_digest),
                    |(_, history)| history,
                );
            let records = self.stored_records(&history.entries)?;
            Ok((history, records))
        })
    }

    /// A segment of a history being published: a supplied one, or else a stored one.
    fn new_segment(
        &self,
        supplied: &SuppliedHistory<'_>,
        digest: &[u8; 32],
    ) -> Result<Vec<u8>, ConformancePublicationErrorV1> {
        supplied.bytes.get(digest).map_or_else(
            || {
                self.read_required(
                    &history_entry(supplied.newest.profile_digest, *digest),
                    MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
                )
            },
            |bytes| Ok(bytes.to_vec()),
        )
    }

    /// Check the added records and return the segments their lists name.
    fn check_added<'a>(
        &self,
        root: Option<[u8; 32]>,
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
        self.check_corrections(root, added, &lists.impacts)?;
        self.check_withdrawals(root, added, admission)?;
        Ok(lists.segments.into_values().collect())
    }

    fn check_corrections(
        &self,
        root: Option<[u8; 32]>,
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
                &self.reports_naming(root, &correction.old_digest)?,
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
        root: Option<[u8; 32]>,
        added: &[(Kind, &[u8])],
        admission: &ConformanceTrustAdmissionV1,
    ) -> Result<(), ConformancePublicationErrorV1> {
        let withdrawals = decode_added(
            added,
            Kind::Withdrawal,
            ConformanceWithdrawalV1::from_canonical_cbor,
        );
        for withdrawal in &withdrawals {
            self.check_withdrawal(root, withdrawal, admission)?;
        }
        Ok(())
    }

    /// Check that a withdrawal flags a published report and that its signer is admitted.
    fn check_withdrawal(
        &self,
        root: Option<[u8; 32]>,
        withdrawal: &ConformanceWithdrawalV1,
        admission: &ConformanceTrustAdmissionV1,
    ) -> Result<(), ConformancePublicationErrorV1> {
        let digest = withdrawal.withdrawn_report_digest;
        let record_digest = self
            .manifest_value(root, &report_key(&digest))?
            .ok_or(ConformancePublicationErrorV1::ReportNotPublished(digest))?;
        let index = self.listed_index(digest, record_digest)?;
        withdrawal
            .flag(&self.report_cnr1(&index)?)
            .map_err(ConformancePublicationErrorV1::Governance)?;
        admission
            .admit_key(
                ConformanceTrustRoleV1::ReportSigning,
                &withdrawal.signer_key_id,
            )
            .map_err(ConformancePublicationErrorV1::WithdrawalSignerNotAdmitted)?;
        Ok(())
    }

    /// The digests of every published report that binds `digest` in any field.
    fn reports_naming(
        &self,
        root: Option<[u8; 32]>,
        digest: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, ConformancePublicationErrorV1> {
        let naming = self.reference_entries(root, digest)?;
        for (report, record_digest) in &naming {
            self.listed_index(*report, *record_digest)?;
        }
        Ok(naming.into_keys().collect())
    }

    /// The CPI1 record digest the manifest holds, by report digest, of every report with a
    /// reference key for `digest`.
    fn reference_entries(
        &self,
        root: Option<[u8; 32]>,
        digest: &[u8; 32],
    ) -> Result<BTreeMap<[u8; 32], [u8; 32]>, ConformancePublicationErrorV1> {
        let mut naming = BTreeMap::new();
        for code in REFERENCE_CODES {
            let prefix = reference_prefix(code, digest);
            for (key, record_digest) in self.manifest_keys(root, &prefix)? {
                let mut report = [0; 32];
                report.copy_from_slice(&key[prefix.len()..]);
                naming.insert(report, record_digest);
            }
        }
        Ok(naming)
    }

    /// The report the stored attestation of an index embeds.
    fn stored_report(
        &self,
        index: &ConformancePublicationIndexV1,
    ) -> Result<ConformanceReportV1, ConformancePublicationErrorV1> {
        ConformanceReportV1::from_canonical_cbor(&self.report_cnr1(index)?).map_err(|_| {
            ConformancePublicationErrorV1::Attestation(ReportAttestationErrorV1::StatementShape)
        })
    }

    /// The TPS1 digest the CTP1 policy of an index binds.
    fn bound_snapshot(
        &self,
        index: &ConformancePublicationIndexV1,
    ) -> Result<[u8; 32], ConformancePublicationErrorV1> {
        let policy = self.read_object(
            PublishedObjectV1 {
                kind: PublishedObjectKindV1::TrustPolicy,
                name: index.trust_policy_object,
            },
            MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1,
        )?;
        Ok(decode_policy(&policy)?.trust_policy_snapshot_digest)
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

    /// An object's bytes, checked against its name.
    fn read_object(
        &self,
        object: PublishedObjectV1,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ConformancePublicationErrorV1> {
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

const fn history_entry(profile_digest: [u8; 32], record_digest: [u8; 32]) -> StoreEntryV1 {
    StoreEntryV1::History {
        profile_digest,
        record_digest,
    }
}

/// The record entries of history entries and their bytes.
fn record_content<'a>(
    entries: &[crate::ConformanceHistoryEntryV1],
    records: &[&'a [u8]],
) -> Vec<Content<'a>> {
    entries
        .iter()
        .zip(records)
        .map(|(entry, bytes)| {
            let record = history_record(entry.record_kind, entry.record_digest);
            (record, Cow::Borrowed(*bytes))
        })
        .collect()
}

/// The entries of a governance publication: the added records, the segments their lists name,
/// the supplied history segments and the trust.
fn governance_content<'a>(
    input: &GovernancePublicationV1<'a>,
    added: &[crate::ConformanceHistoryEntryV1],
    segments: Vec<(StoreEntryV1, &'a [u8])>,
    supplied: &SuppliedHistory<'a>,
    admission: &ConformanceTrustAdmissionV1,
) -> Result<Vec<Content<'a>>, ConformancePublicationErrorV1> {
    let mut content = record_content(added, input.records);
    content.extend(
        segments
            .into_iter()
            .map(|(entry, bytes)| (entry, Cow::Borrowed(bytes))),
    );
    let profile_digest = supplied.newest.profile_digest;
    content.extend(supplied.bytes.iter().map(|(digest, bytes)| {
        let entry = history_entry(profile_digest, *digest);
        (entry, Cow::Borrowed(*bytes))
    }));
    content.extend(trust_content(&input.trust, admission)?);
    Ok(content)
}

/// The CPI1 entry of a verified report under the current policy of `admission`.
fn publication_index(
    input: &ReportPublicationV1<'_>,
    admission: &ConformanceTrustAdmissionV1<'_>,
    report: &ConformanceReportV1,
    signer_key_id: [u8; 32],
) -> ConformancePublicationIndexV1 {
    let mut index = ConformancePublicationIndexV1 {
        report_digest: report.report_digest,
        attestation_object: *blake3::hash(input.envelope).as_bytes(),
        subject_object: report.subject_artifact_digest,
        profile_digest: report.profile_digest,
        fixture_bundle_object: report.fixture_bundle_digest,
        evaluator_object: report.evaluator_binary_digest,
        evaluator_release_object: *blake3::hash(input.evaluator_release).as_bytes(),
        limitations_object: report.limitations_digest,
        build_provenance_object: report.evaluator_build_provenance_digest,
        trust_policy_object: admission.policy_digest(),
        signer_key_id,
        claim_layers: claim_layers(report),
        evidence_class: EvidenceClassV1::LocalRelaxationEngineeringEvidence,
        lifecycle_ceiling: LifecycleCeilingV1::Candidate,
        record_digest: [0; 32],
    };
    index.record_digest = index.computed_record_digest();
    index
}

/// The objects of a publication other than its trust, in the order [`ConformancePublicationIndexV1`]
/// names them.
fn object_content<'a>(
    input: &ReportPublicationV1<'a>,
    index: &ConformancePublicationIndexV1,
) -> Vec<Content<'a>> {
    let artifacts = input.artifacts;
    let bytes = [
        input.envelope,
        artifacts.subject_artifact,
        artifacts.profile_cpf1,
        artifacts.fixture_bundle,
        artifacts.evaluator_binary,
        input.evaluator_release,
        input.limitations,
        input.build_provenance,
    ];
    index
        .objects()
        .into_iter()
        .zip(bytes)
        .map(|(object, bytes)| (StoreEntryV1::Object(object), Cow::Borrowed(bytes)))
        .collect()
}

/// The new segments of a history, by record digest, and the newest of them.
struct SuppliedHistory<'a> {
    newest: ConformanceHistorySegmentV1,
    bytes: SuppliedSegments<'a>,
}

fn supplied_history<'a>(
    supplied: &[&'a [u8]],
) -> Result<SuppliedHistory<'a>, ConformancePublicationErrorV1> {
    let mut segments = Vec::new();
    let mut bytes = SuppliedSegments::new();
    for segment_bytes in supplied {
        let segment = ConformanceHistorySegmentV1::from_canonical_cbor(segment_bytes)?;
        bytes.insert(segment.record_digest, *segment_bytes);
        segments.push(segment);
    }
    segments
        .into_iter()
        .max_by_key(|segment| segment.first_index)
        .map(|newest| SuppliedHistory { newest, bytes })
        .ok_or(ConformancePublicationErrorV1::HistoryRecordsMismatch)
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

/// Whether the chain has no more snapshots than policies and every record is within its size.
fn trust_within_bounds(trust: &ConformanceTrustBundleV1<'_>) -> bool {
    let chain = trust.policy_chain;
    let snapshots = trust.trust_policy_snapshots;
    snapshots.len() <= chain.len()
        && snapshots
            .iter()
            .all(|snapshot| snapshot.len() <= MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1)
        && chain
            .iter()
            .all(|policy| policy.len() <= MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1)
}

fn within_bounds(input: &ReportPublicationV1<'_>) -> bool {
    within_bounds_with(input, OBJECT_BOUNDS)
}

fn within_bounds_with(input: &ReportPublicationV1<'_>, bounds: [usize; 5]) -> bool {
    let artifacts = &input.artifacts;
    trust_within_bounds(&input.trust)
        && [
            (input.envelope.len(), MAX_REPORT_ATTESTATION_BYTES_V1),
            (
                input.evaluator_release.len(),
                MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
            ),
            (input.build_provenance.len(), MAX_BUILD_PROVENANCE_BYTES_V1),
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
        .zip(bounds)
        .all(|(bytes, maximum)| bytes.len() <= maximum)
}

/// The evaluator release, provenance and label rules every published report must meet.
fn check_release_and_labels(
    input: &ReportPublicationV1<'_>,
    admission: &ConformanceTrustAdmissionV1,
    report: &ConformanceReportV1,
) -> Result<(), ConformancePublicationErrorV1> {
    check_evaluator_evidence(input, admission, report)?;
    check_labels(report, input.limitations)
}

/// The signed release and the build provenance of the evaluator must match the report.
fn check_evaluator_evidence(
    input: &ReportPublicationV1<'_>,
    admission: &ConformanceTrustAdmissionV1,
    report: &ConformanceReportV1,
) -> Result<(), ConformancePublicationErrorV1> {
    verify_release_for_report(
        input.evaluator_release,
        admission,
        &admission.policy().minimum_evaluator_protocol_version,
        input.artifacts.evaluator_binary,
        report,
    )?;
    check_build_provenance(
        input.build_provenance,
        report,
        input.artifacts.evaluator_binary,
    )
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
        ConformanceTrustPinsV1, ReportPublicationV1, MAX_BUILD_PROVENANCE_BYTES_V1,
        MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1, MAX_PUBLISHED_LIMITATIONS_BYTES_V1,
        MAX_PUBLISHED_OBJECT_BYTES_V1, MAX_PUBLISHED_PROFILE_BYTES_V1, OBJECT_BOUNDS,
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
            build_provenance: &[],
            valid_through: "",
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
                within_bounds_with(&input(only(position, &[0; MAX])), [MAX; 5]),
                "{position} at"
            );
            assert!(
                !within_bounds_with(&input(only(position, &[0; MAX + 1])), [MAX; 5]),
                "{position} beyond"
            );
        }
    }

    #[test]
    fn the_published_bounds_are_the_documented_ones() {
        assert_eq!(MAX_PUBLISHED_OBJECT_BYTES_V1, 1 << 30);
        assert_eq!(MAX_PUBLISHED_PROFILE_BYTES_V1, 16_777_216);
        assert_eq!(MAX_PUBLISHED_LIMITATIONS_BYTES_V1, 1_048_576);
        assert_eq!(
            OBJECT_BOUNDS,
            [1 << 30, 16_777_216, 1 << 30, 1 << 30, 1_048_576]
        );
        assert_eq!(MAX_BUILD_PROVENANCE_BYTES_V1, 1_048_576);
        assert_eq!(MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1, 65_536);
        assert!(within_bounds(&input([&[]; 5])));
    }
}
