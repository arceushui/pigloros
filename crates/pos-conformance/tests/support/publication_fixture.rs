//! Signed report, trust and store-directory fixtures for the publication store tests.
//!
//! Keys are repository test keys: seeds 7 and 8 are admitted for report signing, seed 6 is not,
//! and seed 10 signs history checkpoints.

use super::revocations::recorded_nodes;
use super::{current_archives, TestResult};
use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::conformance_publication::{
    sign_evaluator_release_v1, ConformanceHistoryAnchorV1, ConformancePublicationErrorV1,
    ConformancePublicationIndexV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    ConformanceStoreInitV1, ConformanceStoreInstanceV1, ConformanceTrustBundleV1,
    ConformanceTrustPinsV1, CreateOutcomeV1, EvaluatorReleaseV1, EvidenceClassV1,
    FilesystemPublicationStoreV1, LifecycleCeilingV1, PublishedObjectKindV1, PublishedObjectV1,
    PublishedReportV1, ReportPublicationV1, StoreEntryV1,
};
use pos_conformance::{
    sign_history_checkpoint_v1, sign_report_attestation_v1, verify_history_checkpoint_v1,
    BundleMemberRoleV1, BundleModeV1, CaseOutcomeStatusV1, CaseOutcomeV1, ClaimLayerV1,
    ConformanceBundleV1, ConformanceCheckpointPositionV1, ConformanceHistoryCheckpointRequestV1,
    ConformanceHistoryCheckpointV1, ConformanceHistoryPredecessorV1, ConformanceHistoryReadModeV1,
    ConformanceHistoryV1, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceProfileV1, ConformanceReportV1, ConformanceTrustAdmissionV1,
    ConformanceTrustAnchorV1, ConformanceTrustPolicyV1, ExecutionModeV1, HistorySignerV1,
    ImplementationIdentityV1, IndependenceEvidenceV1, ManifestNodeSourceV1, RedactionStateV1,
    ReplayClaimV1, ReportAttestationArtifactsV1, TrustPolicySnapshotV1,
};
use pos_core::{KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1};
use pos_crypto::dsse::{key_id_v1, DsseEnvelopeV1};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::public_key_from_verifying_key;
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::mem::{discriminant, Discriminant};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// The CHS1 bytes of the newest segment of a history, which are the whole history when it fits
/// one segment.
///
/// # Errors
/// Returns the history's validation error, or a refusal of an empty history.
pub fn chs1(history: &ConformanceHistoryV1) -> TestResult<Vec<u8>> {
    let newest = history.segments()?.pop().ok_or("an empty history")?;
    Ok(newest.to_canonical_cbor()?)
}

pub const SUBJECT_ARTIFACT: &[u8] = b"subject artifact";
pub const EVALUATOR_BINARY: &[u8] = b"evaluator binary";
pub const LIMITATIONS: &[u8] = b"For the artifact-integrity layer: results are Local-relaxation \
engineering evidence, not hosted conformance.\n";
/// The trusted verification time: 2027-01-15T08:00:00Z.
pub const TRUSTED_UTC_SECOND: i64 = 1_800_000_000;
/// One second after [`TRUSTED_UTC_SECOND`].
pub const VALID_THROUGH: &str = "2027-01-15T08:00:01Z";
/// The end of the longer trust of [`Inputs::with_longer_trust`].
pub const LATER_VALID_THROUGH: &str = "2027-03-01T00:00:00Z";
/// The store id and nonce of a sandbox store.
pub const STORE_ID: &str = "test-store";
pub const STORE_NONCE: [u8; 32] = [3; 32];
/// The seed of the admitted history signing key.
pub const HISTORY_SEED: u8 = 10;

/// A materialized Air-Gapped CFB1 archive, its CPF1 profile, that profile's digest and the
/// archive's TPS1 snapshot.
pub struct Fixture {
    pub archive: Vec<u8>,
    pub profile: Vec<u8>,
    pub profile_digest: [u8; 32],
    pub snapshot: Vec<u8>,
}

static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();

fn materialize() -> TestResult<Fixture> {
    let (archive, bundle) = current_archives()?
        .into_iter()
        .map(|archive| {
            ConformanceBundleV1::from_canonical_cbor(&archive).map(|bundle| (archive, bundle))
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .find(|(_, bundle)| bundle.manifest.mode == BundleModeV1::AirGapped)
        .ok_or("the release has no Air-Gapped archive")?;
    let member = |role| {
        bundle
            .members
            .iter()
            .find(|member| member.role == role)
            .map(|member| member.bytes.clone())
            .ok_or("the archive lacks a member")
    };
    let profile = member(BundleMemberRoleV1::Profile)?;
    let snapshot = member(BundleMemberRoleV1::TrustPolicySnapshot)?;
    let profile_digest = ConformanceProfileV1::from_canonical_cbor(&profile)?.profile_digest;
    Ok(Fixture {
        archive,
        profile,
        profile_digest,
        snapshot,
    })
}

/// The shared archives and snapshot every test signs over.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn fixture() -> TestResult<&'static Fixture> {
    FIXTURE
        .get_or_init(|| materialize().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|error| error.clone().into())
}

/// The first admitted report signing key.
#[must_use]
pub fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// The second admitted report signing key.
#[must_use]
pub fn other_signer() -> SigningKey {
    SigningKey::from_bytes(&[8; 32])
}

/// The admitted history signing key.
#[must_use]
pub fn history_signer() -> SigningKey {
    SigningKey::from_bytes(&[10; 32])
}

/// The operator key that signs trust policies.
#[must_use]
pub fn operator() -> SigningKey {
    SigningKey::from_bytes(&[15; 32])
}

/// The key id of the report signer with seed 7.
#[must_use]
pub fn signer_key_id() -> [u8; 32] {
    key_id_v1(&signer().verifying_key())
}

/// The operator-signed CTP1 policy (epoch 1) over the fixture TPS1 snapshot, after `edit`.
///
/// It admits seeds 7 and 8 for report signing, seed 9 for evaluator releases, seed 10 for
/// history signing, seed 11 for trap reproduction and seed 12 for non-interference evidence.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn policy_bytes(edit: impl FnOnce(&mut ConformanceTrustPolicyV1)) -> TestResult<Vec<u8>> {
    let mut roots = vec![
        signer().verifying_key().to_bytes(),
        other_signer().verifying_key().to_bytes(),
    ];
    roots.sort_unstable();
    let mut policy = ConformanceTrustPolicyV1 {
        policy_id: "conformance-trust".to_owned(),
        epoch: 1,
        previous_policy_digest: None,
        trust_policy_snapshot_digest: *blake3::hash(&fixture()?.snapshot).as_bytes(),
        evaluator_release_roots: vec![SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()],
        report_signing_roots: roots,
        history_signing_roots: vec![history_signer().verifying_key().to_bytes()],
        trap_reproduction_roots: vec![SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes()],
        non_interference_evidence_roots: vec![SigningKey::from_bytes(&[12; 32])
            .verifying_key()
            .to_bytes()],
        revocation_set_root: None,
        minimum_evaluator_protocol_version: "1.0.0".to_owned(),
        offline_valid_through: VALID_THROUGH.to_owned(),
        next_operator_public_key: None,
        operator_signature: [0; 64],
    };
    edit(&mut policy);
    policy.operator_signature = operator()
        .sign(&policy.operator_signature_message_v1()?)
        .to_bytes();
    Ok(policy.to_canonical_cbor()?)
}

/// The high-water mark pinning the policy with these exact bytes.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn anchor(bytes: &[u8]) -> TestResult<ConformanceTrustAnchorV1> {
    Ok(ConformanceTrustAnchorV1 {
        epoch: ConformanceTrustPolicyV1::from_canonical_cbor(bytes)?.epoch,
        policy_digest: *blake3::hash(bytes).as_bytes(),
    })
}

/// The pins of a chain whose oldest policy is `oldest`, at `trusted_utc_second`.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn pins(oldest: &[u8], trusted_utc_second: i64) -> TestResult<ConformanceTrustPinsV1> {
    Ok(ConformanceTrustPinsV1 {
        operator_public_key: operator().verifying_key().to_bytes(),
        anchor: anchor(oldest)?,
        trusted_utc_second,
    })
}

/// A registry holding `role` epoch 1 for the key with `seed`, that key's material and identity.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn registered(
    role: KeyRoleV1,
    seed: u8,
) -> TestResult<(KeyRegistryStateV1, SigningKeyMaterial, KeyIdentityV1)> {
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let public_key = public_key_from_verifying_key(&signing_key.verifying_key());
    let material = SigningKeyMaterial::new(signing_key);
    let identity = KeyIdentityV1::new("conformance-report", role, 1);
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(public_key),
    ))?;
    Ok((registry, material, identity))
}

/// The canonical build provenance of [`EVALUATOR_BINARY`].
#[must_use]
pub fn build_provenance() -> Vec<u8> {
    format!(
        concat!(
            "{{\"cargo_lock_blake3\":\"00\",\"commit\":\"abc\",",
            "\"evaluator_blake3\":\"{}\",\"evaluator_sha256\":\"{}\",",
            "\"repository\":\"pigloros\",\"run_attempt\":\"1\",\"run_id\":\"2\",",
            "\"runner_image\":\"ubuntu\",\"rustc_version\":\"rustc\",",
            "\"workflow_path\":\"a.yml\",\"workflow_ref\":\"main\"}}"
        ),
        hex(blake3::hash(EVALUATOR_BINARY).as_bytes()),
        hex(&Sha256::digest(EVALUATOR_BINARY).into()),
    )
    .into_bytes()
}

/// The standard evaluator release.
///
/// Its digests are those of [`report_with`] and its protocol version 1.0.0 equals the minimum of
/// [`policy_bytes`].
#[must_use]
pub fn standard_release() -> EvaluatorReleaseV1 {
    EvaluatorReleaseV1 {
        protocol_digest: [9; 32],
        protocol_version: "1.0.0".to_owned(),
        source_digest: [7; 32],
        build_provenance_digest: *blake3::hash(&build_provenance()).as_bytes(),
    }
}

/// The release envelope of `binary` signed by the key with `seed` under `role`.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn release_envelope(
    binary: &[u8],
    release: &EvaluatorReleaseV1,
    role: KeyRoleV1,
    seed: u8,
) -> TestResult<Vec<u8>> {
    let (mut registry, material, identity) = registered(role, seed)?;
    Ok(sign_evaluator_release_v1(
        binary,
        release,
        &mut registry,
        &material,
        identity,
    )?)
}

/// The standard release of [`EVALUATOR_BINARY`] signed by the admitted evaluator key.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn standard_release_envelope() -> TestResult<Vec<u8>> {
    release_envelope(
        EVALUATOR_BINARY,
        &standard_release(),
        KeyRoleV1::ConformanceEvaluatorSigning,
        9,
    )
}

/// A valid CNR1 report bound to the fixture subjects, after `edit` and a fresh self digest.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn report_with(
    limitations: &[u8],
    edit: impl FnOnce(&mut ConformanceReportV1),
) -> TestResult<ConformanceReportV1> {
    let fixture = fixture()?;
    let case = CaseOutcomeV1 {
        case_id: "case-00001".to_owned(),
        fixture_digest: [3; 32],
        execution_profile_digest: [4; 32],
        mode: ExecutionModeV1::Local,
        claim_layer: ClaimLayerV1::ArtifactIntegrity,
        outcome: CaseOutcomeStatusV1::Pass,
        first_coordinate: None,
        expected_digest: Some([7; 32]),
        actual_digest: Some([7; 32]),
        expected_error: None,
        actual_error: None,
        replay_claim: ReplayClaimV1::Exact,
        redaction_state: RedactionStateV1::None,
        provenance_digest: [6; 32],
    };
    let mut report = ConformanceReportV1 {
        report_id: [1; 16],
        subject_artifact_digest: *blake3::hash(SUBJECT_ARTIFACT).as_bytes(),
        profile_digest: fixture.profile_digest,
        normative_spec_digest: [4; 32],
        execution_profile_digest: [5; 32],
        fixture_bundle_digest: *blake3::hash(&fixture.archive).as_bytes(),
        evaluator_source_digest: [7; 32],
        evaluator_binary_digest: *blake3::hash(EVALUATOR_BINARY).as_bytes(),
        evaluator_protocol_digest: [9; 32],
        implementation: ImplementationIdentityV1 {
            implementation_id: "independent".to_owned(),
            source_digest: [10; 32],
            build_digest: [11; 32],
            binary_digest: [12; 32],
            public_contract_digest: [13; 32],
            organization_id: None,
        },
        independence: IndependenceEvidenceV1 {
            technical_independent: true,
            authorship_independent: true,
            organizational_independent: false,
            declaration_digest: [14; 32],
            shared_code_audit_digest: [15; 32],
            reviewer_ids: vec!["reviewer".to_owned()],
        },
        passed: 1,
        failed: 0,
        skipped: 0,
        unavailable: 0,
        not_applicable: 0,
        cases: vec![case],
        replay_claim: ReplayClaimV1::Exact,
        redaction_state: RedactionStateV1::None,
        limitations_digest: *blake3::hash(limitations).as_bytes(),
        evaluator_build_provenance_digest: *blake3::hash(&build_provenance()).as_bytes(),
        report_digest: [0; 32],
    };
    edit(&mut report);
    report.report_digest = report.digest()?;
    report.validate()?;
    Ok(report)
}

/// Every byte input of one report publication, signed by the key with `signer_seed`.
#[derive(Clone)]
pub struct Inputs {
    pub report: ConformanceReportV1,
    pub cnr1: Vec<u8>,
    pub envelope: Vec<u8>,
    pub subject: Vec<u8>,
    pub profile: Vec<u8>,
    pub fixture_bundle: Vec<u8>,
    pub evaluator: Vec<u8>,
    pub evaluator_release: Vec<u8>,
    pub limitations: Vec<u8>,
    pub build_provenance: Vec<u8>,
    pub valid_through: String,
    pub chain: Vec<Vec<u8>>,
    pub snapshots: Vec<Vec<u8>>,
    pub pins: ConformanceTrustPinsV1,
}

impl Inputs {
    /// The standard passing report signed by the first admitted key.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn new() -> TestResult<Self> {
        Self::build(LIMITATIONS, 7, |_| {})
    }

    /// The report of `edit`, signed by the key with `signer_seed`, with its byte inputs.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn build(
        limitations: &[u8],
        signer_seed: u8,
        edit: impl FnOnce(&mut ConformanceReportV1),
    ) -> TestResult<Self> {
        let fixture = fixture()?;
        let report = report_with(limitations, edit)?;
        let cnr1 = report.to_canonical_cbor()?;
        let artifacts = ReportAttestationArtifactsV1 {
            subject_artifact: SUBJECT_ARTIFACT,
            profile_cpf1: &fixture.profile,
            fixture_bundle: &fixture.archive,
            evaluator_binary: EVALUATOR_BINARY,
        };
        let (mut registry, material, identity) =
            registered(KeyRoleV1::ConformanceReportSigning, signer_seed)?;
        let envelope =
            sign_report_attestation_v1(&cnr1, artifacts, None, &mut registry, &material, identity)?;
        let policy = policy_bytes(|_| {})?;
        Ok(Self {
            report,
            cnr1,
            envelope,
            subject: SUBJECT_ARTIFACT.to_vec(),
            profile: fixture.profile.clone(),
            fixture_bundle: fixture.archive.clone(),
            evaluator: EVALUATOR_BINARY.to_vec(),
            evaluator_release: standard_release_envelope()?,
            limitations: limitations.to_vec(),
            build_provenance: build_provenance(),
            valid_through: VALID_THROUGH.to_owned(),
            snapshots: vec![fixture.snapshot.clone()],
            pins: pins(&policy, TRUSTED_UTC_SECOND)?,
            chain: vec![policy],
        })
    }

    /// Run `use_bundle` over the trust bundle of these inputs.
    pub fn with_bundle<R>(&self, use_bundle: impl FnOnce(&ConformanceTrustBundleV1<'_>) -> R) -> R {
        let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let snapshots: Vec<&[u8]> = self.snapshots.iter().map(Vec::as_slice).collect();
        let nodes = recorded_nodes();
        use_bundle(&ConformanceTrustBundleV1 {
            policy_chain: &chain,
            trust_policy_snapshots: &snapshots,
            revocation_nodes: &nodes,
            pins: self.pins,
        })
    }

    /// Publish these inputs to `publisher` with their own trust bundle, building on the
    /// checkpoint `anchor` pins.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn publish<S: ConformancePublicationStorePortV1>(
        &self,
        publisher: &mut ConformancePublisherV1<S>,
        anchor: ConformanceHistoryAnchorV1,
    ) -> Result<PublishedReportV1, ConformancePublicationErrorV1> {
        let (mut registry, material, identity) =
            registered(KeyRoleV1::ConformanceHistorySigning, HISTORY_SEED)
                .map_err(|_| ConformancePublicationErrorV1::StoreRead)?;
        let mut signer = HistorySignerV1 {
            registry: &mut registry,
            key: &material,
            identity,
        };
        self.with_bundle(|trust| {
            let input = ReportPublicationV1 {
                envelope: &self.envelope,
                evaluator_release: &self.evaluator_release,
                artifacts: ReportAttestationArtifactsV1 {
                    subject_artifact: &self.subject,
                    profile_cpf1: &self.profile,
                    fixture_bundle: &self.fixture_bundle,
                    evaluator_binary: &self.evaluator,
                },
                limitations: &self.limitations,
                build_provenance: &self.build_provenance,
                trust: *trust,
                valid_through: &self.valid_through,
            };
            publisher.publish_report_v1(&input, anchor, &mut signer)
        })
    }

    /// These inputs under a single policy and snapshot that both last to
    /// [`LATER_VALID_THROUGH`].
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn with_longer_trust(mut self) -> TestResult<Self> {
        let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&self.snapshots[0])?;
        LATER_VALID_THROUGH.clone_into(&mut snapshot.offline_valid_through);
        let snapshot = snapshot.to_canonical_cbor()?;
        let policy = policy_bytes(|policy| {
            policy.trust_policy_snapshot_digest = *blake3::hash(&snapshot).as_bytes();
            LATER_VALID_THROUGH.clone_into(&mut policy.offline_valid_through);
        })?;
        self.pins = pins(&policy, TRUSTED_UTC_SECOND)?;
        self.chain = vec![policy];
        self.snapshots = vec![snapshot];
        Ok(self)
    }
}

/// Run `run` with the history signer of the key with `seed`.
///
/// # Errors
/// Returns the error of the registration.
pub fn with_signer<T>(
    seed: u8,
    run: impl FnOnce(&mut HistorySignerV1<'_, KeyRegistryStateV1>) -> T,
) -> TestResult<T> {
    let (mut registry, material, identity) =
        registered(KeyRoleV1::ConformanceHistorySigning, seed)?;
    Ok(run(&mut HistorySignerV1 {
        registry: &mut registry,
        key: &material,
        identity,
    }))
}

/// Create a store at `root` holding the trust of `inputs`.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn init_store(root: &Path, inputs: &Inputs) -> TestResult<ConformanceHistoryAnchorV1> {
    let anchor = inputs.with_bundle(|trust| {
        let input = ConformanceStoreInitV1 {
            instance: ConformanceStoreInstanceV1::Project,
            store_id: STORE_ID,
            store_nonce: STORE_NONCE,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            FilesystemPublicationStoreV1::init_v1(root, &input, signer)
        })
    })??;
    Ok(anchor)
}

/// The path of the checkpoint of `sequence` in the store at `root`.
#[must_use]
pub fn checkpoint_path(root: &Path, sequence: u64) -> PathBuf {
    root.join("checkpoints")
        .join(sequence.to_string())
        .join("checkpoint.json")
}

/// The anchor of the checkpoint of `sequence` in the store at `root`.
///
/// # Errors
/// Returns the error of reading it.
pub fn anchor_at(root: &Path, sequence: u64) -> TestResult<ConformanceHistoryAnchorV1> {
    let envelope = fs::read(checkpoint_path(root, sequence))?;
    Ok(ConformanceHistoryAnchorV1 {
        sequence,
        checkpoint_digest: *blake3::hash(&envelope).as_bytes(),
    })
}

/// The anchor of the newest checkpoint of the store at `root`: the pin of a caller that accepts
/// every checkpoint.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn newest_anchor(root: &Path) -> TestResult<ConformanceHistoryAnchorV1> {
    let mut newest = 0;
    for entry in fs::read_dir(root.join("checkpoints"))? {
        let name = entry?.file_name();
        newest = name
            .to_str()
            .and_then(|name| name.parse().ok())
            .map_or(newest, |sequence: u64| sequence.max(newest));
    }
    anchor_at(root, newest)
}

/// The checkpoint record of `sequence` in the store at `root`.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn checkpoint_at(root: &Path, sequence: u64) -> TestResult<ConformanceHistoryCheckpointV1> {
    let envelope = fs::read(checkpoint_path(root, sequence))?;
    let envelope = DsseEnvelopeV1::from_canonical_json(&envelope, 1 << 16)?;
    Ok(ConformanceHistoryCheckpointV1::from_canonical_cbor(
        envelope.payload(),
    )?)
}

/// The manifest nodes of a store on disk.
struct DiskNodes<'a>(&'a Path);

impl ManifestNodeSourceV1 for DiskNodes<'_> {
    type Error = std::io::Error;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Self::Error> {
        fs::read(self.0.join("manifest").join(hex(digest)).join("node.csn1"))
            .map(|bytes| Some(Cow::Owned(bytes)))
    }
}

/// The value of `key` in the manifest of the checkpoint of `sequence`.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn manifest_value(root: &Path, sequence: u64, key: &[u8]) -> TestResult<Option<[u8; 32]>> {
    let nodes = DiskNodes(root);
    let trie = ConformanceManifestTrieV1 {
        kind: ConformanceManifestKindV1::StoreManifest,
        source: &nodes,
    };
    Ok(trie.lookup(checkpoint_at(root, sequence)?.manifest_root, key)?)
}

/// The manifest key of `digest` in `space` with the second byte `tag`.
#[must_use]
pub fn manifest_key(space: u8, tag: u8, digest: &[u8; 32]) -> Vec<u8> {
    let mut key = vec![space, tag];
    key.extend_from_slice(digest);
    key
}

/// Sign, with the fixture history key, the next checkpoint over the newest manifest with `inserts`
/// added and `deletes` removed, without any of the writer's checks, and return its anchor.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn forge_checkpoint(
    root: &Path,
    inputs: &Inputs,
    inserts: &BTreeMap<Vec<u8>, [u8; 32]>,
    deletes: &BTreeSet<Vec<u8>>,
) -> TestResult<ConformanceHistoryAnchorV1> {
    let pinned = newest_anchor(root)?;
    let envelope = fs::read(checkpoint_path(root, pinned.sequence))?;
    let nodes = DiskNodes(root);
    let trie = ConformanceManifestTrieV1 {
        kind: ConformanceManifestKindV1::StoreManifest,
        source: &nodes,
    };
    let previous_root = checkpoint_at(root, pinned.sequence)?.manifest_root;
    let update = trie.apply(previous_root, inserts, deletes)?;
    let next = inputs.with_bundle(|trust| -> TestResult<_> {
        let admission = ConformanceTrustAdmissionV1::from_chain_v1(
            trust.policy_chain,
            trust.trust_policy_snapshots,
            trust.revocation_nodes,
            &trust.pins.operator_public_key,
            trust.pins.anchor,
            trust.pins.trusted_utc_second,
        )?;
        let previous = verify_history_checkpoint_v1(
            &envelope,
            &admission,
            trust.pins.trusted_utc_second,
            ConformanceHistoryReadModeV1::Writer,
            ConformanceCheckpointPositionV1::Pinned {
                digest: pinned.checkpoint_digest,
            },
        )?;
        let request = ConformanceHistoryCheckpointRequestV1 {
            predecessor: ConformanceHistoryPredecessorV1::After {
                checkpoint: &previous,
                anchor_digest: pinned.checkpoint_digest,
            },
            manifest_root: update.root,
            offline_valid_through: &inputs.valid_through,
        };
        Ok(with_signer(HISTORY_SEED, |signer| {
            sign_history_checkpoint_v1(request, &admission, trust.pins.trusted_utc_second, signer)
        })??)
    })?;
    let mut store = FilesystemPublicationStoreV1::open_v1(root)?;
    for (digest, bytes) in &update.nodes {
        store.create(&StoreEntryV1::ManifestNode(*digest), bytes)?;
    }
    let sequence = next.checkpoint().sequence;
    store.create(&StoreEntryV1::Checkpoint(sequence), next.envelope())?;
    anchor_at(root, sequence)
}

/// A private temporary directory, removed on drop.
pub struct Sandbox {
    pub root: PathBuf,
}

static SEQUENCE: AtomicUsize = AtomicUsize::new(0);

impl Sandbox {
    /// A new private temporary directory.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn new() -> TestResult<Self> {
        let root = std::env::temp_dir().join(format!(
            "pigloros-publication-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self { root })
    }

    /// A path below the sandbox.
    #[must_use]
    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// A new store named `store` in the sandbox, holding the trust of the standard inputs.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn store(&self) -> TestResult<FilesystemPublicationStoreV1> {
        self.store_of(&Inputs::new()?)
    }

    /// A new store named `store` in the sandbox, holding the trust of `inputs`.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn store_of(&self, inputs: &Inputs) -> TestResult<FilesystemPublicationStoreV1> {
        let root = self.path("store");
        init_store(&root, inputs)?;
        Ok(FilesystemPublicationStoreV1::open_v1(&root)?)
    }

    /// The anchor of the newest checkpoint of the store.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn anchor(&self) -> TestResult<ConformanceHistoryAnchorV1> {
        newest_anchor(&self.path("store"))
    }

    /// A publisher over a new store.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    pub fn publisher(&self) -> TestResult<ConformancePublisherV1<FilesystemPublicationStoreV1>> {
        Ok(ConformancePublisherV1::new(self.store()?))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        drop(fs::set_permissions(
            &self.root,
            fs::Permissions::from_mode(0o700),
        ));
        drop(fs::remove_dir_all(&self.root));
    }
}

/// Each path below a root with its inode and, for a file, its bytes.
pub type TreeSnapshot = BTreeMap<String, (u64, Option<Vec<u8>>)>;

/// Every path below `root` with its inode, and the bytes of every file.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn tree_snapshot(root: &Path) -> TestResult<TreeSnapshot> {
    fn walk(
        root: &Path,
        directory: &Path,
        snapshot: &mut BTreeMap<String, (u64, Option<Vec<u8>>)>,
    ) -> TestResult {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            let metadata = fs::symlink_metadata(&path)?;
            let name = path.strip_prefix(root)?.to_string_lossy().into_owned();
            if metadata.is_dir() {
                snapshot.insert(name, (metadata.ino(), None));
                walk(root, &path, snapshot)?;
            } else {
                snapshot.insert(name, (metadata.ino(), Some(fs::read(&path)?)));
            }
        }
        Ok(())
    }
    let mut snapshot = BTreeMap::new();
    walk(root, root, &mut snapshot)?;
    Ok(snapshot)
}

/// Copy a directory tree into a new directory.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn copy_tree(from: &Path, to: &Path) -> TestResult {
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Lowercase hex of a digest.
#[must_use]
pub fn hex(bytes: &[u8; 32]) -> String {
    blake3::Hash::from_bytes(*bytes).to_hex().to_string()
}

/// One port call: the method and, where it names one, the kind of its entry.
pub type PortCall = (&'static str, Option<Discriminant<StoreEntryV1>>);

/// A store whose `fail_at`-th port call, counting from zero, fails with `StoreRead`.
pub struct FailNth {
    inner: FilesystemPublicationStoreV1,
    fail_at: usize,
    calls: Rc<RefCell<Vec<PortCall>>>,
}

impl FailNth {
    fn tick(
        &self,
        method: &'static str,
        entry: Option<&StoreEntryV1>,
    ) -> Result<(), ConformancePublicationErrorV1> {
        let mut calls = self.calls.borrow_mut();
        let call = calls.len();
        calls.push((method, entry.map(discriminant)));
        if call == self.fail_at {
            Err(ConformancePublicationErrorV1::StoreRead)
        } else {
            Ok(())
        }
    }
}

impl ConformancePublicationStorePortV1 for FailNth {
    type WriterLock =
        <FilesystemPublicationStoreV1 as ConformancePublicationStorePortV1>::WriterLock;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, ConformancePublicationErrorV1> {
        self.inner.lock_writer()
    }

    fn read(
        &self,
        entry: &StoreEntryV1,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, ConformancePublicationErrorV1> {
        self.tick("read", Some(entry))
            .and_then(|()| self.inner.read(entry, max_bytes))
    }

    fn create(
        &mut self,
        entry: &StoreEntryV1,
        bytes: &[u8],
    ) -> Result<CreateOutcomeV1, ConformancePublicationErrorV1> {
        self.tick("create", Some(entry))?;
        self.inner.create(entry, bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), ConformancePublicationErrorV1> {
        self.tick("remove", Some(entry))?;
        self.inner.remove(entry)
    }

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, ConformancePublicationErrorV1> {
        self.tick("checkpoint_sequences", None)
            .and_then(|()| self.inner.checkpoint_sequences())
    }
}

/// Run `run` once on a new store prepared by `setup`, failing its port call `fail_at`, and
/// return how it ended with the port calls it made.
fn attempt(
    setup: &impl Fn(&Sandbox, &mut ConformancePublisherV1<FilesystemPublicationStoreV1>) -> TestResult,
    run: &impl Fn(
        &Sandbox,
        &mut ConformancePublisherV1<FailNth>,
    ) -> Result<(), ConformancePublicationErrorV1>,
    fail_at: usize,
) -> TestResult<(Result<(), ConformancePublicationErrorV1>, Vec<PortCall>)> {
    let sandbox = Sandbox::new()?;
    setup(&sandbox, &mut sandbox.publisher()?)?;
    let calls = Rc::new(RefCell::new(Vec::new()));
    let mut publisher = ConformancePublisherV1::new(FailNth {
        inner: FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?,
        fail_at,
        calls: Rc::clone(&calls),
    });
    let outcome = run(&sandbox, &mut publisher);
    let made = calls.borrow().clone();
    Ok((outcome, made))
}

/// Run `run` on a new store prepared by `setup`, failing each port call of `run` in turn: every
/// run must end in `StoreRead` until the first one that is not reached by any failure.
///
/// # Errors
/// Returns the error of a failing setup or fixture step.
///
/// # Panics
/// Panics when a run ends in another error than the injected one, makes no port call, or
/// swallows the injected failure.
pub fn sweep(
    setup: impl Fn(&Sandbox, &mut ConformancePublisherV1<FilesystemPublicationStoreV1>) -> TestResult,
    run: impl Fn(
        &Sandbox,
        &mut ConformancePublisherV1<FailNth>,
    ) -> Result<(), ConformancePublicationErrorV1>,
) -> TestResult {
    for fail_at in 0.. {
        match attempt(&setup, &run, fail_at)? {
            (Ok(()), calls) => {
                assert!(fail_at > 0, "the run made no port call");
                assert!(
                    calls.len() <= fail_at,
                    "the failure at port call {fail_at} was swallowed"
                );
                break;
            }
            (Err(error), _) => assert_eq!(
                error,
                ConformancePublicationErrorV1::StoreRead,
                "port call {fail_at}"
            ),
        }
    }
    Ok(())
}

/// As [`sweep`], failing only the first and the last call of each kind and the first manifest
/// lookups, for a run with too many port calls to repeat once for each.
///
/// # Errors
/// Returns the error of a failing setup or fixture step, or of the run without a failure.
///
/// # Panics
/// Panics when the run makes no port call or a failed run ends in another error.
pub fn sweep_kinds(
    setup: impl Fn(&Sandbox, &mut ConformancePublisherV1<FilesystemPublicationStoreV1>) -> TestResult,
    run: impl Fn(
        &Sandbox,
        &mut ConformancePublisherV1<FailNth>,
    ) -> Result<(), ConformancePublicationErrorV1>,
) -> TestResult {
    let (outcome, calls) = attempt(&setup, &run, usize::MAX)?;
    outcome?;
    assert!(!calls.is_empty(), "the run made no port call");
    // Manifest lookups come from several places, so more of the first ones are failed.
    let node = discriminant(&StoreEntryV1::ManifestNode([0; 32]));
    let lookups: Vec<usize> = calls
        .iter()
        .enumerate()
        .filter(|(_, call)| **call == ("read", Some(node)))
        .map(|(index, _)| index)
        .take(16)
        .collect();
    let mut ends = HashMap::new();
    for (index, call) in calls.into_iter().enumerate() {
        ends.entry(call).or_insert((index, index)).1 = index;
    }
    let mut chosen: BTreeSet<usize> = ends.into_values().flat_map(<[usize; 2]>::from).collect();
    chosen.extend(lookups);
    for fail_at in chosen {
        assert_eq!(
            attempt(&setup, &run, fail_at)?.0,
            Err(ConformancePublicationErrorV1::StoreRead),
            "port call {fail_at}"
        );
    }
    Ok(())
}

/// Write every object and the index of a report to the sandbox store without any check, and
/// commit the index under a new checkpoint.
///
/// # Errors
/// Returns the error of the first step that fails.
pub fn forge_publish(sandbox: &Sandbox, inputs: &Inputs) -> TestResult {
    let report = &inputs.report;
    let name = |bytes: &[u8]| *blake3::hash(bytes).as_bytes();
    let objects = [
        (PublishedObjectKindV1::ReportAttestation, &inputs.envelope),
        (PublishedObjectKindV1::SubjectArtifact, &inputs.subject),
        (PublishedObjectKindV1::FixtureBundle, &inputs.fixture_bundle),
        (PublishedObjectKindV1::EvaluatorBinary, &inputs.evaluator),
        (
            PublishedObjectKindV1::EvaluatorRelease,
            &inputs.evaluator_release,
        ),
        (PublishedObjectKindV1::Limitations, &inputs.limitations),
        (
            PublishedObjectKindV1::BuildProvenance,
            &inputs.build_provenance,
        ),
    ];
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    for (kind, bytes) in objects {
        let object = PublishedObjectV1 {
            kind,
            name: name(bytes),
        };
        store.create(&StoreEntryV1::Object(object), bytes)?;
    }
    let profile = PublishedObjectV1 {
        kind: PublishedObjectKindV1::Profile,
        name: report.profile_digest,
    };
    store.create(&StoreEntryV1::Object(profile), &inputs.profile)?;
    let mut index = ConformancePublicationIndexV1 {
        report_digest: report.report_digest,
        attestation_object: name(&inputs.envelope),
        subject_object: report.subject_artifact_digest,
        profile_digest: report.profile_digest,
        fixture_bundle_object: report.fixture_bundle_digest,
        evaluator_object: report.evaluator_binary_digest,
        evaluator_release_object: name(&inputs.evaluator_release),
        limitations_object: report.limitations_digest,
        build_provenance_object: name(&inputs.build_provenance),
        trust_policy_object: name(&inputs.chain[0]),
        signer_key_id: signer_key_id(),
        claim_layers: vec![ClaimLayerV1::ArtifactIntegrity],
        evidence_class: EvidenceClassV1::LocalRelaxationEngineeringEvidence,
        lifecycle_ceiling: LifecycleCeilingV1::Candidate,
        record_digest: [0; 32],
    };
    index.record_digest = index.computed_record_digest();
    store.create(
        &StoreEntryV1::ReportIndex(report.report_digest),
        &index.to_canonical_cbor()?,
    )?;
    let inserts = BTreeMap::from([(
        manifest_key(1, 0, &report.report_digest),
        index.record_digest,
    )]);
    forge_checkpoint(&sandbox.path("store"), inputs, &inserts, &BTreeSet::new())?;
    Ok(())
}
