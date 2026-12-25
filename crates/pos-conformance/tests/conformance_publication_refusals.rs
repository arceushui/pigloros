#![cfg(target_os = "linux")]
//! Public-interface tests for the refusals of the publication store over incomplete trust,
//! tampered entries and failing store calls.

use crate::support::publication_fixture::{
    anchor_at, checkpoint_at, checkpoint_path, chs1, forge_checkpoint, hex, history_signer,
    manifest_key, pins, policy_bytes, signer_key_id, sweep, sweep_kinds, tree_snapshot,
    with_signer, Inputs, Sandbox, HISTORY_SEED, STORE_ID, STORE_NONCE, TRUSTED_UTC_SECOND,
};
use crate::support::revocations::{recorded_nodes, revoke};
use crate::support::TestResult;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pos_conformance::conformance_publication::{
    ConformanceHistoryAnchorV1, ConformancePublicationErrorV1 as Error,
    ConformancePublicationIndexV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    ConformanceRemovalV1, ConformanceStoreInitV1, ConformanceStoreInstanceV1,
    ConformanceTrustBundleV1, EvidenceClassV1, FilesystemPublicationStoreV1,
    GovernancePublicationV1, LifecycleCeilingV1, PublishedObjectKindV1, PublishedObjectV1,
    RemovalRequestV1, ReportPublicationV1, StoreEntryV1,
};
use pos_conformance::{
    conformance_revocation_key_v1, ClaimLayerV1, ConformanceArtifactKindV1 as ArtifactKind,
    ConformanceHistoryCheckpointV1, ConformanceHistoryRecordKindV1 as Kind, ConformanceHistoryV1,
    ConformanceKeyRefusalV1, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceRetentionV1, ConformanceRevocationKindV1, ConformanceTrustAdmissionErrorV1,
    ManifestNodeSourceV1, ReportAttestationArtifactsV1, ReportAttestationErrorV1,
    HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
};
use pos_crypto::dsse::DsseEnvelopeV1;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

type Publisher = ConformancePublisherV1<FilesystemPublicationStoreV1>;

const PROFILE: [u8; 32] = [5; 32];
/// A key no policy of these tests admits.
const UNKNOWN_SEED: u8 = 13;

/// A publisher over a new store holding the standard report.
fn published() -> TestResult<(Sandbox, Publisher, Inputs)> {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    Ok((sandbox, publisher, inputs))
}

fn renew<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
) -> TestResult<Result<ConformanceHistoryAnchorV1, Error>> {
    inputs.with_bundle(|trust| {
        with_signer(HISTORY_SEED, |signer| {
            publisher.renew_history_checkpoint_v1(anchor, trust, &inputs.valid_through, signer)
        })
    })
}

/// Publish the history of `history` with `records` over `trust` on the newest checkpoint.
fn govern_with<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    trust: &ConformanceTrustBundleV1<'_>,
    history: &ConformanceHistoryV1,
    records: &[&[u8]],
) -> TestResult<Result<ConformanceHistoryAnchorV1, Error>> {
    let history = chs1(history)?;
    let anchor = sandbox.anchor()?;
    let input = GovernancePublicationV1 {
        history: &[&history],
        records,
        segments: &[],
        trust: *trust,
        valid_through: &inputs.valid_through,
    };
    let outcome = with_signer(HISTORY_SEED, |signer| {
        publisher.publish_governance_v1(&input, anchor, signer)
    })?;
    Ok(outcome.map(|published| published.checkpoint))
}

fn govern<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    history: &ConformanceHistoryV1,
    records: &[&[u8]],
) -> TestResult<ConformanceHistoryAnchorV1> {
    Ok(inputs
        .with_bundle(|trust| govern_with(sandbox, publisher, inputs, trust, history, records))??)
}

/// Ask to remove what `record` of [`PROFILE`]'s history retires, over `trust`.
fn remove_with<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    trust: &ConformanceTrustBundleV1<'_>,
    record: &ConformanceRetentionV1,
) -> TestResult<Result<ConformanceRemovalV1, Error>> {
    let request = RemovalRequestV1 {
        retention_record_digest: record.record_digest,
        profile_digest: PROFILE,
        today: "2027-01-01",
        current_stable_major: 2,
        trust: *trust,
        anchor: sandbox.anchor()?,
        valid_through: &inputs.valid_through,
    };
    let outcome = with_signer(HISTORY_SEED, |signer| {
        publisher.remove_retired_v1(&request, signer)
    })?;
    Ok(outcome.map(|(removal, _)| removal))
}

fn remove<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    record: &ConformanceRetentionV1,
) -> TestResult<Result<ConformanceRemovalV1, Error>> {
    inputs.with_bundle(|trust| remove_with(sandbox, publisher, inputs, trust, record))
}

fn retention(kind: ArtifactKind, digest: [u8; 32]) -> TestResult<ConformanceRetentionV1> {
    Ok(ConformanceRetentionV1::new(digest, kind, "2025-01-01", 0)?)
}

/// Publish a history of [`PROFILE`] that names one retention record, and return the record.
fn retire(
    sandbox: &Sandbox,
    publisher: &mut Publisher,
    inputs: &Inputs,
    kind: ArtifactKind,
    digest: [u8; 32],
) -> TestResult<ConformanceRetentionV1> {
    let record = retention(kind, digest)?;
    let history = ConformanceHistoryV1::new(PROFILE).append(Kind::Retention, record.record_digest);
    let bytes = record.to_canonical_cbor()?;
    govern(sandbox, publisher, inputs, &history, &[&bytes])?;
    Ok(record)
}

fn init(
    root: &Path,
    inputs: &Inputs,
    trust: &ConformanceTrustBundleV1<'_>,
) -> TestResult<Option<Error>> {
    let input = ConformanceStoreInitV1 {
        instance: ConformanceStoreInstanceV1::Project,
        store_id: STORE_ID,
        store_nonce: STORE_NONCE,
        trust: *trust,
        valid_through: &inputs.valid_through,
    };
    with_signer(HISTORY_SEED, |signer| {
        FilesystemPublicationStoreV1::init_v1(root, &input, signer).err()
    })
}

/// The standard inputs under a single policy whose revocation set lists two checkpoint digests
/// under every first byte, so that the set has one node for each first byte. No digest it lists
/// is that of a real checkpoint.
fn with_wide_set() -> TestResult<(Inputs, [u8; 32])> {
    let entries: Vec<(ConformanceRevocationKindV1, [u8; 32])> = (0..=u8::MAX)
        .flat_map(|first| {
            [0, 1].map(|tail| {
                let mut digest = [tail; 32];
                digest[0] = first;
                (ConformanceRevocationKindV1::Checkpoint, digest)
            })
        })
        .collect();
    let root = revoke(&entries).ok_or("an empty set")?;
    let mut inputs = Inputs::new()?;
    let policy = policy_bytes(|policy| policy.revocation_set_root = Some(root))?;
    inputs.pins = pins(&policy, TRUSTED_UTC_SECOND)?;
    inputs.chain = vec![policy];
    Ok((inputs, root))
}

/// Revocation nodes that note the digest of every node asked for.
struct Noting {
    nodes: Vec<&'static [u8]>,
    asked: RefCell<Vec<[u8; 32]>>,
}

impl ManifestNodeSourceV1 for Noting {
    type Error = Infallible;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Self::Error> {
        self.asked.borrow_mut().push(*digest);
        Ok(self
            .nodes
            .iter()
            .find(|bytes| bytes.last_chunk() == Some(digest))
            .map(|bytes| Cow::Borrowed(*bytes)))
    }
}

/// The digest of the deepest node on the path of `checkpoint` in the set with root `root`.
fn deepest_node(root: [u8; 32], checkpoint: [u8; 32]) -> TestResult<[u8; 32]> {
    let source = Noting {
        nodes: recorded_nodes(),
        asked: RefCell::default(),
    };
    let trie = ConformanceManifestTrieV1 {
        kind: ConformanceManifestKindV1::RevocationSet,
        source: &source,
    };
    let key = conformance_revocation_key_v1(ConformanceRevocationKindV1::Checkpoint, &checkpoint);
    trie.lookup(Some(root), &key)?;
    let deepest = source.asked.borrow().last().copied();
    Ok(deepest.ok_or("no node was read")?)
}

/// Run `run` over the trust of `inputs` without the revocation node `omitted`.
fn without_node<R>(
    inputs: &Inputs,
    omitted: [u8; 32],
    run: impl FnOnce(&ConformanceTrustBundleV1<'_>) -> R,
) -> R {
    inputs.with_bundle(|trust| {
        let nodes: Vec<&[u8]> = trust
            .revocation_nodes
            .iter()
            .copied()
            .filter(|bytes| bytes.last_chunk() != Some(&omitted))
            .collect();
        run(&ConformanceTrustBundleV1 {
            revocation_nodes: &nodes,
            ..*trust
        })
    })
}

#[test]
fn trust_that_lacks_a_revocation_node_writes_nothing() -> TestResult {
    let (inputs, set) = with_wide_set()?;
    let sandbox = Sandbox::new()?;
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(&inputs)?);
    let record = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        ArtifactKind::FixtureBundle,
        [1; 32],
    )?;
    let anchor = sandbox.anchor()?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    // A first byte that no lookup of these calls takes.
    let mut unused = anchor.checkpoint_digest;
    unused[0] ^= 0x80;
    let omitted = deepest_node(set, unused)?;
    let refused = Some(Error::CheckpointEntryMismatch(
        StoreEntryV1::RevocationNode(omitted),
    ));

    let history = ConformanceHistoryV1::new(PROFILE)
        .append(Kind::Retention, record.record_digest)
        .append(Kind::Retention, record.record_digest);
    let bytes = record.to_canonical_cbor()?;
    let root = sandbox.path("refused");
    let outcomes = without_node(&inputs, omitted, |trust| -> TestResult<_> {
        let publication = ReportPublicationV1 {
            envelope: &inputs.envelope,
            evaluator_release: &inputs.evaluator_release,
            artifacts: ReportAttestationArtifactsV1 {
                subject_artifact: &inputs.subject,
                profile_cpf1: &inputs.profile,
                fixture_bundle: &inputs.fixture_bundle,
                evaluator_binary: &inputs.evaluator,
            },
            limitations: &inputs.limitations,
            build_provenance: &inputs.build_provenance,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        Ok([
            init(&root, &inputs, trust)?,
            with_signer(HISTORY_SEED, |signer| {
                publisher
                    .publish_report_v1(&publication, anchor, signer)
                    .err()
            })?,
            govern_with(
                &sandbox,
                &mut publisher,
                &inputs,
                trust,
                &history,
                &[&bytes],
            )?
            .err(),
            with_signer(HISTORY_SEED, |signer| {
                publisher
                    .renew_history_checkpoint_v1(anchor, trust, &inputs.valid_through, signer)
                    .err()
            })?,
            remove_with(&sandbox, &mut publisher, &inputs, trust, &record)?.err(),
        ])
    })?;
    assert_eq!(outcomes, [(); 5].map(|()| refused.clone()));
    assert!(!root.exists());
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn a_linked_checkpoint_whose_revocation_cannot_be_looked_up_is_refused() -> TestResult {
    let (inputs, set) = with_wide_set()?;
    let sandbox = Sandbox::new()?;
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(&inputs)?);
    let pin = sandbox.anchor()?;
    let mut below = pin;
    let mut top = renew(&mut publisher, &inputs, pin)??;
    // The newest checkpoint and the one below it must take different nodes.
    while top.checkpoint_digest[0] == below.checkpoint_digest[0] {
        below = top;
        top = renew(&mut publisher, &inputs, top)??;
    }
    let omitted = deepest_node(set, below.checkpoint_digest)?;
    let report = inputs.report.report_digest;
    let refused = without_node(&inputs, omitted, |trust| {
        publisher
            .verify_published_report_with_trust_v1(&report, trust, pin)
            .err()
    });
    assert_eq!(
        refused,
        Some(Error::TrustBundle(
            ConformanceTrustAdmissionErrorV1::RevocationSet
        ))
    );
    Ok(())
}

#[test]
fn a_writer_is_refused_a_checkpoint_its_trust_revokes() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let first = inputs.chain[0].clone();
    let set = revoke(&[(
        ConformanceRevocationKindV1::Checkpoint,
        pin.checkpoint_digest,
    )]);
    let next = policy_bytes(|policy| {
        policy.epoch = 2;
        policy.previous_policy_digest = Some(*blake3::hash(&first).as_bytes());
        policy.revocation_set_root = set;
    })?;
    let mut revoked = inputs;
    revoked.chain.push(next);
    assert_eq!(
        renew(&mut publisher, &revoked, pin)?.err(),
        Some(Error::HistoryCheckpointRevoked)
    );
    Ok(())
}

#[test]
fn an_unadmitted_publication_signer_and_unsigned_pins_are_refused() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let anchor = sandbox.anchor()?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    let refused = inputs.with_bundle(|trust| {
        let publication = ReportPublicationV1 {
            envelope: &inputs.envelope,
            evaluator_release: &inputs.evaluator_release,
            artifacts: ReportAttestationArtifactsV1 {
                subject_artifact: &inputs.subject,
                profile_cpf1: &inputs.profile,
                fixture_bundle: &inputs.fixture_bundle,
                evaluator_binary: &inputs.evaluator,
            },
            limitations: &inputs.limitations,
            build_provenance: &inputs.build_provenance,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        with_signer(UNKNOWN_SEED, |signer| {
            publisher
                .publish_report_v1(&publication, anchor, signer)
                .err()
        })
    })?;
    assert_eq!(
        refused,
        Some(Error::HistoryCheckpointSignerNotAdmitted(
            ConformanceKeyRefusalV1::UnknownRoot
        ))
    );

    let mut unsigned = inputs;
    unsigned.pins.operator_public_key = [1; 32];
    let record = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    let root = sandbox.path("refused");
    for refused in [
        renew(&mut publisher, &unsigned, anchor)?.err(),
        remove(&sandbox, &mut publisher, &unsigned, &record)?.err(),
        unsigned.with_bundle(|trust| init(&root, &unsigned, trust))?,
    ] {
        assert!(
            matches!(refused, Some(Error::TrustBundle(_))),
            "{refused:?}"
        );
    }
    assert!(!root.exists());
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn an_undecodable_pinned_or_linked_checkpoint_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = sandbox.path("store");
    let next = renew(&mut publisher, &inputs, pin)??;
    renew(&mut publisher, &inputs, next)??;
    let report = inputs.report.report_digest;
    let verify = |publisher: &Publisher, anchor| {
        publisher
            .verify_published_report_v1(&report, inputs.pins, anchor)
            .err()
    };
    let invalid = Some(Error::HistoryCheckpointInvalid);

    let junk: &[u8] = b"junk";
    let mut relinked = checkpoint_at(&root, next.sequence + 1)?;
    fs::write(checkpoint_path(&root, next.sequence), junk)?;
    assert_eq!(verify(&publisher, pin), Some(Error::HistoryRolledBack));
    relinked.previous_checkpoint_digest = Some(*blake3::hash(junk).as_bytes());
    plant(&root, relinked)?;
    assert_eq!(verify(&publisher, pin), invalid);
    fs::remove_dir_all(root.join("checkpoints").join(next.sequence.to_string()))?;
    assert_eq!(verify(&publisher, pin), Some(Error::HistoryRolledBack));

    fs::write(checkpoint_path(&root, 1), b"junk")?;
    assert_eq!(verify(&publisher, anchor_at(&root, 1)?), invalid);
    Ok(())
}

/// Write `checkpoint`, signed by the history key, as the checkpoint of its sequence.
fn plant(root: &Path, mut checkpoint: ConformanceHistoryCheckpointV1) -> TestResult {
    checkpoint.record_digest = checkpoint.computed_record_digest();
    let envelope = DsseEnvelopeV1::sign(
        HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
        checkpoint.to_canonical_cbor()?,
        &history_signer(),
    )
    .to_canonical_json();
    let path = checkpoint_path(root, checkpoint.sequence);
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::write(path, envelope)?;
    Ok(())
}

#[test]
fn a_stored_policy_that_does_not_decode_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = sandbox.path("store");
    let junk: &[u8] = b"not a policy";
    let name = *blake3::hash(junk).as_bytes();
    let mut store = FilesystemPublicationStoreV1::open_v1(&root)?;
    let kind = PublishedObjectKindV1::TrustPolicy;
    store.create(
        &StoreEntryV1::Object(PublishedObjectV1 { kind, name }),
        junk,
    )?;
    let mut next = checkpoint_at(&root, pin.sequence)?;
    next.sequence += 1;
    next.previous_checkpoint_digest = Some(pin.checkpoint_digest);
    next.current_trust_policy_object = name;
    plant(&root, next)?;
    let refused = publisher
        .verify_published_report_v1(&inputs.report.report_digest, inputs.pins, pin)
        .err();
    assert!(
        matches!(
            refused,
            Some(Error::TrustBundle(
                ConformanceTrustAdmissionErrorV1::Policy(_)
            ))
        ),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn a_resumed_removal_refuses_an_undecodable_earlier_checkpoint() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let record = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        ArtifactKind::Report,
        inputs.report.report_digest,
    )?;
    remove(&sandbox, &mut publisher, &inputs, &record)??;
    let root = sandbox.path("store");
    let top = sandbox.anchor()?.sequence;
    let junk: &[u8] = b"junk";
    let mut relinked = checkpoint_at(&root, top)?;
    relinked.previous_checkpoint_digest = Some(*blake3::hash(junk).as_bytes());
    fs::write(checkpoint_path(&root, top - 1), junk)?;
    plant(&root, relinked)?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &inputs, &record)?.err(),
        Some(Error::HistoryCheckpointInvalid)
    );
    Ok(())
}

#[test]
fn a_tombstone_of_a_report_no_checkpoint_ever_listed_is_completed() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let report = [0x42; 32];
    let record = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        ArtifactKind::Report,
        report,
    )?;
    let mut removal = ConformanceRemovalV1 {
        artifact_kind: ArtifactKind::Report,
        artifact_digest: report,
        retention_record_digest: record.record_digest,
        profile_digest: PROFILE,
        removal_date: "2027-01-01".to_owned(),
        current_stable_major: 2,
        record_digest: [0; 32],
    };
    removal.record_digest = removal.computed_record_digest();
    let root = sandbox.path("store");
    let mut store = FilesystemPublicationStoreV1::open_v1(&root)?;
    store.create(
        &StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::Report,
            artifact_digest: report,
        },
        &removal.to_canonical_cbor()?,
    )?;
    let inserts = BTreeMap::from([(manifest_key(2, 7, &report), removal.record_digest)]);
    forge_checkpoint(&root, &inputs, &inserts, &BTreeSet::new())?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &inputs, &record)?,
        Ok(removal)
    );
    Ok(())
}

/// An index of `report` naming the attestation `attestation` and digests of nothing else.
fn index_of(report: [u8; 32], attestation: [u8; 32]) -> ConformancePublicationIndexV1 {
    let mut index = ConformancePublicationIndexV1 {
        report_digest: report,
        attestation_object: attestation,
        subject_object: [1; 32],
        profile_digest: [2; 32],
        fixture_bundle_object: [3; 32],
        evaluator_object: [4; 32],
        evaluator_release_object: [8; 32],
        limitations_object: [5; 32],
        build_provenance_object: [7; 32],
        trust_policy_object: [6; 32],
        signer_key_id: signer_key_id(),
        claim_layers: vec![ClaimLayerV1::ArtifactIntegrity],
        evidence_class: EvidenceClassV1::LocalRelaxationEngineeringEvidence,
        lifecycle_ceiling: LifecycleCeilingV1::Candidate,
        record_digest: [0; 32],
    };
    index.record_digest = index.computed_record_digest();
    index
}

/// Bind `index` to its report in the manifest, without any check.
fn bind_index(
    sandbox: &Sandbox,
    inputs: &Inputs,
    index: &ConformancePublicationIndexV1,
) -> TestResult {
    let key = manifest_key(1, 0, &index.report_digest);
    let inserts = BTreeMap::from([(key, index.record_digest)]);
    forge_checkpoint(&sandbox.path("store"), inputs, &inserts, &BTreeSet::new())?;
    Ok(())
}

#[test]
fn a_report_whose_statement_does_not_hold_a_report_cannot_be_removed() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let report = [0x42; 32];
    let statement = serde_json::json!({
        "predicate": { "report_cnr1": STANDARD.encode(b"not a report") }
    });
    let envelope = DsseEnvelopeV1::sign(
        "application/vnd.in-toto+json",
        serde_json::to_vec(&statement)?,
        &history_signer(),
    )
    .to_canonical_json();
    let index = index_of(report, *blake3::hash(&envelope).as_bytes());
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let kind = PublishedObjectKindV1::ReportAttestation;
    let name = index.attestation_object;
    store.create(
        &StoreEntryV1::Object(PublishedObjectV1 { kind, name }),
        &envelope,
    )?;
    store.create(
        &StoreEntryV1::ReportIndex(report),
        &index.to_canonical_cbor()?,
    )?;
    bind_index(&sandbox, &inputs, &index)?;
    let record = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        ArtifactKind::Report,
        report,
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &inputs, &record)?.err(),
        Some(Error::Attestation(ReportAttestationErrorV1::StatementShape))
    );
    Ok(())
}

#[test]
fn a_report_whose_stored_policy_does_not_decode_cannot_be_removed() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let record = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        ArtifactKind::Report,
        report,
    )?;
    let junk: &[u8] = b"not a policy";
    let name = *blake3::hash(junk).as_bytes();
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let kind = PublishedObjectKindV1::TrustPolicy;
    store.create(
        &StoreEntryV1::Object(PublishedObjectV1 { kind, name }),
        junk,
    )?;
    let path = sandbox
        .path("store/reports")
        .join(hex(&report))
        .join("index.cpi1");
    let mut index = ConformancePublicationIndexV1::from_canonical_cbor(&fs::read(&path)?)?;
    index.trust_policy_object = name;
    index.record_digest = index.computed_record_digest();
    fs::write(path, index.to_canonical_cbor()?)?;
    bind_index(&sandbox, &inputs, &index)?;
    let refused = remove(&sandbox, &mut publisher, &inputs, &record)?.err();
    assert!(
        matches!(
            refused,
            Some(Error::TrustBundle(
                ConformanceTrustAdmissionErrorV1::Policy(_)
            ))
        ),
        "{refused:?}"
    );
    Ok(())
}

#[test]
fn a_newer_manifest_with_a_missing_node_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let root = sandbox.path("store");
    let genesis = anchor_at(&root, 1)?;
    let manifest = checkpoint_at(&root, 2)?
        .manifest_root
        .ok_or("no manifest")?;
    fs::remove_dir_all(root.join("manifest").join(hex(&manifest)))?;
    assert_eq!(
        publisher
            .checkpointed_history_v1(PROFILE, inputs.pins, genesis)
            .err(),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::ManifestNode(
            manifest
        )))
    );
    Ok(())
}

/// Removal and correction checks find a published report by its reference keys.
#[test]
fn a_newer_manifest_that_drops_or_changes_a_reference_key_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = sandbox.path("store");
    let report = inputs.report.report_digest;
    let mut key = manifest_key(3, 1, &inputs.report.subject_artifact_digest);
    key.extend_from_slice(&report);
    let cases = [
        (BTreeMap::from([(key.clone(), [6; 32])]), BTreeSet::new()),
        (BTreeMap::new(), BTreeSet::from([key])),
    ];
    for (number, (inserts, deletes)) in cases.into_iter().enumerate() {
        let next = forge_checkpoint(&root, &inputs, &inserts, &deletes)?;
        assert_eq!(
            publisher
                .verify_published_report_v1(&report, inputs.pins, pin)
                .err(),
            Some(Error::CheckpointSetShrunk),
            "case {number}"
        );
        fs::remove_dir_all(root.join("checkpoints").join(next.sequence.to_string()))?;
    }
    Ok(())
}

#[test]
fn a_rewritten_history_needs_both_its_old_and_new_segment() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let record = retention(ArtifactKind::NormativeSpec, [1; 32])?;
    let bytes = record.to_canonical_cbor()?;
    let first = ConformanceHistoryV1::new(PROFILE).append(Kind::Retention, record.record_digest);
    let pin = govern(&sandbox, &mut publisher, &inputs, &first, &[&bytes])?;
    let second = first.clone().append(Kind::Retention, record.record_digest);
    govern(&sandbox, &mut publisher, &inputs, &second, &[&bytes])?;

    for history in [first, second] {
        let segment = history.segments()?.pop().ok_or("no segment")?;
        let path = sandbox
            .path("store/history")
            .join(hex(&PROFILE))
            .join(hex(&segment.record_digest));
        let aside = sandbox.path("aside");
        fs::rename(&path, &aside)?;
        assert_eq!(
            publisher
                .checkpointed_history_v1(PROFILE, inputs.pins, pin)
                .err(),
            Some(Error::CheckpointEntryMismatch(StoreEntryV1::History {
                profile_digest: PROFILE,
                record_digest: segment.record_digest,
            }))
        );
        fs::rename(&aside, &path)?;
    }
    Ok(())
}

#[test]
fn a_history_growing_into_a_second_segment_is_followed_from_an_older_pin() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let record = retention(ArtifactKind::NormativeSpec, [1; 32])?;
    let bytes = record.to_canonical_cbor()?;
    let mut full = ConformanceHistoryV1::new(PROFILE);
    for _ in 0..4096 {
        full = full.append(Kind::Retention, record.record_digest);
    }
    let records = vec![bytes.as_slice(); 4096];
    let pin = govern(&sandbox, &mut publisher, &inputs, &full, &records)?;
    let longer = full.append(Kind::Retention, record.record_digest);
    let newest = govern(&sandbox, &mut publisher, &inputs, &longer, &[&bytes])?;
    let (read, _) = publisher.checkpointed_history_v1(PROFILE, inputs.pins, pin)?;
    assert_eq!(read, longer);

    let first = longer.segments()?[0].record_digest;
    fs::remove_dir_all(
        sandbox
            .path("store/history")
            .join(hex(&PROFILE))
            .join(hex(&first)),
    )?;
    assert_eq!(
        publisher
            .checkpointed_history_v1(PROFILE, inputs.pins, newest)
            .err(),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::History {
            profile_digest: PROFILE,
            record_digest: first,
        }))
    );
    Ok(())
}

#[test]
fn every_port_failure_while_reading_from_an_old_pin_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    let report = inputs.report.report_digest;
    let record = retention(ArtifactKind::Report, report)?;
    let other = retention(ArtifactKind::NormativeSpec, [1; 32])?;
    let first = ConformanceHistoryV1::new(PROFILE).append(Kind::Retention, other.record_digest);
    let second = first.clone().append(Kind::Retention, record.record_digest);
    let set = revoke(&[(ConformanceRevocationKindV1::Report, [9; 32])]);
    let older = inputs.chain[0].clone();
    let newer = policy_bytes(|policy| {
        policy.epoch = 2;
        policy.previous_policy_digest = Some(*blake3::hash(&older).as_bytes());
        policy.revocation_set_root = set;
    })?;
    let mut revoking = inputs.clone();
    revoking.chain.push(newer);
    sweep(
        |sandbox, publisher| {
            inputs.publish(publisher, sandbox.anchor()?)?;
            let bytes = other.to_canonical_cbor()?;
            govern(sandbox, publisher, &inputs, &first, &[&bytes])?;
            let bytes = record.to_canonical_cbor()?;
            govern(sandbox, publisher, &inputs, &second, &[&bytes])?;
            remove(sandbox, publisher, &inputs, &record)??;
            renew(publisher, &revoking, sandbox.anchor()?)??;
            Ok(())
        },
        |sandbox, publisher| {
            let pin = anchor_at(&sandbox.path("store"), 3).map_err(|_| Error::NotAStore)?;
            publisher.checkpointed_history_v1(PROFILE, inputs.pins, pin)?;
            Ok(())
        },
    )
}

#[test]
fn every_port_failure_while_publishing_a_second_report_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    let second = Inputs::build(&inputs.limitations, 7, |report| report.report_id = [2; 16])?;
    sweep_kinds(
        |sandbox, publisher| {
            inputs.publish(publisher, sandbox.anchor()?)?;
            Ok(())
        },
        |sandbox, publisher| {
            let anchor = sandbox.anchor().map_err(|_| Error::NotAStore)?;
            second.publish(publisher, anchor)?;
            Ok(())
        },
    )
}

#[test]
fn a_directory_that_cannot_be_used_refuses_the_store_call() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut store = sandbox.store()?;
    let mode = |name: &str, mode| {
        fs::set_permissions(sandbox.path(name), fs::Permissions::from_mode(mode))
    };

    mode("store/reports", 0o600)?;
    let removal = store.remove(&StoreEntryV1::ReportIndex([1; 32]));
    mode("store/reports", 0o700)?;
    assert_eq!(removal, Err(Error::StoreRead));

    mode("store/checkpoints", 0o000)?;
    let listed = store.checkpoint_sequences();
    mode("store/checkpoints", 0o700)?;
    assert_eq!(listed, Err(Error::StoreRead));
    fs::remove_dir_all(sandbox.path("store/checkpoints"))?;
    assert_eq!(store.checkpoint_sequences(), Ok(Vec::new()));

    let entry = StoreEntryV1::History {
        profile_digest: PROFILE,
        record_digest: [1; 32],
    };
    let profile = sandbox.path("store/history").join(hex(&PROFILE));
    fs::write(&profile, b"x")?;
    assert_eq!(
        store.create(&entry, b"segment").err(),
        Some(Error::UnsafeEntry)
    );
    fs::remove_dir_all(sandbox.path("store/history"))?;
    let refused = store.create(&entry, b"segment").err();
    assert!(matches!(refused, Some(Error::Writer(_))), "{refused:?}");
    Ok(())
}
