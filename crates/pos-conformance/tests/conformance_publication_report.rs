#![cfg(target_os = "linux")]
//! Public-interface tests for publishing a signed conformance report to the publication store
//! and verifying it from the stored bytes alone.

use crate::support::publication_fixture::{
    copy_tree, forge_publish, hex, other_signer, pins, policy_bytes, signer_key_id, sweep,
    tree_snapshot, Inputs, Sandbox, LIMITATIONS, TRUSTED_UTC_SECOND,
};
use crate::support::revocations::revoke;
use crate::support::TestResult;
use ciborium::value::Value;
use pos_conformance::atomic_tree_publication::AtomicPublicationErrorV1;
use pos_conformance::conformance_publication::{
    ConformancePublicationErrorV1 as Error, ConformancePublicationIndexV1,
    ConformancePublicationStorePortV1, ConformancePublisherV1, EvidenceClassV1,
    FilesystemPublicationStoreV1, LifecycleCeilingV1, PublicationOutcomeV1, PublishedObjectKindV1,
    PublishedObjectV1, StoreEntryV1, StoreRecordKindV1, VerifiedPublishedReportV1,
    MAX_PUBLISHED_OBJECT_BYTES_V1, MAX_PUBLISHED_TRUST_POLICIES_V1,
};
use pos_conformance::{
    ClaimLayerV1, ConformanceArtifactRefusalV1, ConformanceGovernanceErrorV1,
    ConformanceHistoryRecordKindV1, ConformanceKeyRefusalV1, ConformanceRevocationKindV1,
    ConformanceTrustAdmissionErrorV1, ConformanceTrustPolicyContractErrorV1,
    ConformanceTrustPolicyV1, ProfileLifecycleV1, ReportAttestationErrorV1,
    TrustPolicySnapshotContractErrorV1, TrustPolicySnapshotV1,
    MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1, MAX_REPORT_ATTESTATION_BYTES_V1,
    MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_crypto::dsse::DsseParseErrorV1;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, DirBuilderExt};
use std::path::{Path, PathBuf};

type Publisher = ConformancePublisherV1<FilesystemPublicationStoreV1>;

const fn object(kind: PublishedObjectKindV1, name: [u8; 32]) -> PublishedObjectV1 {
    PublishedObjectV1 { kind, name }
}

fn object_dir(sandbox: &Sandbox, directory: &str, name: &[u8; 32]) -> PathBuf {
    sandbox
        .path("store")
        .join("objects")
        .join(directory)
        .join(hex(name))
}

fn index_path(sandbox: &Sandbox, report_digest: &[u8; 32]) -> PathBuf {
    sandbox
        .path("store")
        .join("reports")
        .join(hex(report_digest))
        .join("index.cpi1")
}

fn flip_first_byte(path: &Path) -> TestResult {
    let mut bytes = fs::read(path)?;
    bytes[0] ^= 1;
    fs::write(path, bytes)?;
    Ok(())
}

fn verify(publisher: &Publisher, inputs: &Inputs) -> Result<VerifiedPublishedReportV1, Error> {
    publisher.verify_published_report_v1(&inputs.report.report_digest, inputs.pins)
}

fn verify_with_trust(
    publisher: &Publisher,
    inputs: &Inputs,
) -> Result<VerifiedPublishedReportV1, Error> {
    inputs.with_bundle(|trust| {
        publisher.verify_published_report_with_trust_v1(&inputs.report.report_digest, trust)
    })
}

/// The inputs with a newer CTP1 policy after the pinned one, edited by `edit`.
fn with_newer_policy(
    inputs: &Inputs,
    edit: impl FnOnce(&mut ConformanceTrustPolicyV1),
) -> TestResult<Inputs> {
    let older = inputs.chain[0].clone();
    let newer = policy_bytes(|policy| {
        policy.epoch = 2;
        policy.previous_policy_digest = Some(*blake3::hash(&older).as_bytes());
        edit(policy);
    })?;
    let mut inputs = inputs.clone();
    inputs.chain = vec![older, newer];
    Ok(inputs)
}

/// Rewrite the stored CPI1 of a report after `edit`, with a fresh record digest.
fn rewrite_index(
    sandbox: &Sandbox,
    report_digest: &[u8; 32],
    edit: impl FnOnce(&mut ConformancePublicationIndexV1),
) -> TestResult {
    let path = index_path(sandbox, report_digest);
    let mut index = ConformancePublicationIndexV1::from_canonical_cbor(&fs::read(&path)?)?;
    edit(&mut index);
    index.record_digest = index.computed_record_digest();
    fs::write(path, index.to_canonical_cbor()?)?;
    Ok(())
}

#[test]
fn a_published_report_verifies_from_the_store_with_its_labels() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let receipt = inputs.publish(&mut publisher)?;
    assert_eq!(receipt.report_digest, inputs.report.report_digest);
    assert_eq!(receipt.outcome, PublicationOutcomeV1::Published);
    let verified = verify(&publisher, &inputs)?;
    assert_eq!(verified.attestation.report(), &inputs.report);
    assert_eq!(verified.attestation.key_id(), &signer_key_id());
    assert_eq!(
        verified.index.evidence_class,
        EvidenceClassV1::LocalRelaxationEngineeringEvidence
    );
    assert_eq!(
        verified.index.lifecycle_ceiling,
        LifecycleCeilingV1::Candidate
    );
    assert_eq!(verified.index.record_digest, receipt.index_digest);
    assert_eq!(
        verified.index.claim_layers,
        [ClaimLayerV1::ArtifactIntegrity]
    );
    assert_eq!(verified.lifecycle, ProfileLifecycleV1::Draft);
    assert!(verified.withdrawals.is_empty());
    Ok(())
}

#[test]
fn a_copied_store_verifies_with_the_bundled_trust() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let copy = sandbox.path("copy");
    copy_tree(&sandbox.path("store"), &copy)?;
    let copied = ConformancePublisherV1::new(FilesystemPublicationStoreV1::open_v1(&copy)?);
    assert!(verify_with_trust(&copied, &inputs).is_ok());
    assert!(verify(&copied, &inputs).is_ok());
    Ok(())
}

#[test]
fn republishing_the_same_report_changes_nothing() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let first = inputs.publish(&mut publisher)?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    let second = inputs.publish(&mut publisher)?;
    assert_eq!(second.outcome, PublicationOutcomeV1::AlreadyPublished);
    assert_eq!(second.index_digest, first.index_digest);
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn a_flipped_envelope_byte_is_an_object_digest_mismatch() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let name = *blake3::hash(&inputs.envelope).as_bytes();
    flip_first_byte(&object_dir(&sandbox, "attestation", &name).join("envelope.json"))?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::ObjectDigestMismatch(StoreEntryV1::Object(object(
            PublishedObjectKindV1::ReportAttestation,
            name
        ))))
    );
    Ok(())
}

#[test]
fn a_deleted_evaluator_object_is_missing() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let name = inputs.report.evaluator_binary_digest;
    fs::remove_dir_all(object_dir(&sandbox, "evaluator", &name))?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::ObjectMissing(StoreEntryV1::Object(object(
            PublishedObjectKindV1::EvaluatorBinary,
            name
        ))))
    );
    Ok(())
}

#[test]
fn a_symlinked_object_directory_is_unsafe() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let directory = object_dir(&sandbox, "subject", &inputs.report.subject_artifact_digest);
    let real = sandbox.path("real");
    fs::rename(&directory, &real)?;
    symlink(&real, &directory)?;
    assert_eq!(verify(&publisher, &inputs).err(), Some(Error::UnsafeEntry));
    Ok(())
}

#[test]
fn an_oversized_stored_trust_policy_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let name = *blake3::hash(&inputs.chain[0]).as_bytes();
    fs::write(
        object_dir(&sandbox, "trust-policy", &name).join("policy.ctp1"),
        vec![0; 1024 * 1024 + 1],
    )?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::InputTooLarge)
    );
    Ok(())
}

#[test]
fn a_signer_the_trust_does_not_admit_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let unknown = Inputs::build(LIMITATIONS, 6, |_| {})?;
    assert_eq!(
        unknown.publish(&mut publisher).err(),
        Some(Error::Attestation(ReportAttestationErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::UnknownRoot
        )))
    );
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let newer = with_newer_policy(&inputs, |policy| {
        policy.report_signing_roots = vec![other_signer().verifying_key().to_bytes()];
    })?;
    assert_eq!(
        verify_with_trust(&publisher, &newer).err(),
        Some(Error::Attestation(ReportAttestationErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::UnknownRoot
        )))
    );
    Ok(())
}

#[test]
fn a_stale_snapshot_and_an_unpinned_anchor_are_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let stale = pins(&inputs.chain[0], TRUSTED_UTC_SECOND + 1)?;
    assert_eq!(
        publisher
            .verify_published_report_v1(&inputs.report.report_digest, stale)
            .err(),
        Some(Error::Attestation(ReportAttestationErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::SnapshotStale
        )))
    );
    let mut unpinned = inputs.pins;
    unpinned.anchor.policy_digest = [1; 32];
    assert_eq!(
        publisher
            .verify_published_report_v1(&inputs.report.report_digest, unpinned)
            .err(),
        Some(Error::Attestation(ReportAttestationErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::RolledBack
        )))
    );
    Ok(())
}

#[test]
fn a_newer_policy_that_revokes_the_report_is_seen() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let revoked = with_newer_policy(&inputs, |policy| {
        policy.revocation_set_root = revoke(&[(
            ConformanceRevocationKindV1::Report,
            inputs.report.report_digest,
        )]);
    })?;
    assert_eq!(
        verify_with_trust(&publisher, &revoked).err(),
        Some(Error::Attestation(
            ReportAttestationErrorV1::ArtifactRevocation(
                ConformanceArtifactRefusalV1::RevokedReport
            )
        ))
    );
    assert!(verify(&publisher, &inputs).is_ok());
    Ok(())
}

#[test]
fn an_index_naming_another_report_or_signer_or_layers_is_a_mismatch() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    inputs.publish(&mut publisher)?;
    other.publish(&mut publisher)?;
    let digest = inputs.report.report_digest;
    let other_index = fs::read(index_path(&sandbox, &other.report.report_digest))?;
    fs::write(index_path(&sandbox, &digest), other_index)?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::IndexMismatch)
    );

    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher)?;
    rewrite_index(&sandbox, &digest, |index| index.signer_key_id = [1; 32])?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::IndexMismatch)
    );

    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher)?;
    rewrite_index(&sandbox, &digest, |index| {
        index.claim_layers = vec![ClaimLayerV1::ReplayConformance];
    })?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::IndexMismatch)
    );
    Ok(())
}

#[test]
fn an_unpublished_report_has_no_verification() -> TestResult {
    let sandbox = Sandbox::new()?;
    let publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::ReportNotPublished(inputs.report.report_digest))
    );
    Ok(())
}

#[test]
fn a_second_key_over_the_same_report_conflicts_at_the_index() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let second_signer = Inputs::build(LIMITATIONS, 8, |_| {})?;
    assert_eq!(second_signer.report, inputs.report);
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        second_signer.publish(&mut publisher).err(),
        Some(Error::DigestConflict(StoreEntryV1::ReportIndex(
            inputs.report.report_digest
        )))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn a_tampered_object_conflicts_on_republication() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let name = inputs.report.evaluator_binary_digest;
    flip_first_byte(&object_dir(&sandbox, "evaluator", &name).join("evaluator.bin"))?;
    assert_eq!(
        inputs.publish(&mut publisher).err(),
        Some(Error::DigestConflict(StoreEntryV1::Object(object(
            PublishedObjectKindV1::EvaluatorBinary,
            name
        ))))
    );
    Ok(())
}

#[test]
fn an_organizational_independence_claim_is_refused_and_writes_nothing() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let claimed = Inputs::build(LIMITATIONS, 7, |report| {
        report.independence.organizational_independent = true;
    })?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        claimed.publish(&mut publisher).err(),
        Some(Error::OrganizationalIndependenceClaimed)
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn the_limitations_text_must_match_and_carry_the_label() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let mut other_text = Inputs::new()?;
    other_text.limitations.push(b'x');
    assert_eq!(
        other_text.publish(&mut publisher).err(),
        Some(Error::LimitationsMismatch)
    );
    let unlabelled = Inputs::build(b"These fixtures prove nothing.\n", 7, |_| {})?;
    assert_eq!(
        unlabelled.publish(&mut publisher).err(),
        Some(Error::LocalRelaxationLabelMissing(
            ClaimLayerV1::ArtifactIntegrity
        ))
    );
    let not_text = Inputs::build(&[0xff, 0xfe], 7, |_| {})?;
    assert_eq!(
        not_text.publish(&mut publisher).err(),
        Some(Error::LocalRelaxationLabelMissing(
            ClaimLayerV1::ArtifactIntegrity
        ))
    );
    Ok(())
}

#[test]
fn an_index_cannot_hold_a_stronger_class_or_ceiling() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let digest = inputs.report.report_digest;
    let path = index_path(&sandbox, &digest);
    let canonical = fs::read(&path)?;
    for offset in [36, 35] {
        let mut patched = canonical.clone();
        let position = patched.len() - offset;
        patched[position] = 1;
        assert_eq!(
            ConformancePublicationIndexV1::from_canonical_cbor(&patched).err(),
            Some(ConformanceGovernanceErrorV1::FieldOutOfBounds)
        );
        fs::write(&path, &patched)?;
        assert_eq!(
            verify(&publisher, &inputs).err(),
            Some(Error::IndexInvalid(
                ConformanceGovernanceErrorV1::FieldOutOfBounds
            ))
        );
    }
    Ok(())
}

#[test]
fn the_index_codec_is_canonical_and_bounded() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let index = verify(&publisher, &inputs)?.index;
    let canonical = index.to_canonical_cbor()?;
    assert_eq!(
        ConformancePublicationIndexV1::from_canonical_cbor(&canonical)?,
        index
    );
    let mut trailing = canonical.clone();
    trailing.push(0);
    assert!(ConformancePublicationIndexV1::from_canonical_cbor(&trailing).is_err());
    let mut altered = canonical;
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert_eq!(
        ConformancePublicationIndexV1::from_canonical_cbor(&altered).err(),
        Some(ConformanceGovernanceErrorV1::RecordDigestMismatch)
    );
    let edited = |edit: fn(&mut ConformancePublicationIndexV1)| {
        let mut index = index.clone();
        edit(&mut index);
        index.record_digest = index.computed_record_digest();
        index.to_canonical_cbor().err()
    };
    let out_of_bounds = Some(ConformanceGovernanceErrorV1::FieldOutOfBounds);
    assert_eq!(
        edited(|index| index.trust_policy_objects.clear()),
        out_of_bounds
    );
    assert_eq!(
        edited(|index| {
            index.trust_policy_objects = vec![[1; 32]; MAX_PUBLISHED_TRUST_POLICIES_V1 + 1];
        }),
        out_of_bounds
    );
    assert_eq!(
        edited(|index| {
            index.trust_policy_objects = vec![[1; 32]; MAX_PUBLISHED_TRUST_POLICIES_V1];
        }),
        None
    );
    assert_eq!(
        edited(|index| index.trust_snapshot_objects.clear()),
        out_of_bounds
    );
    // No more snapshots than policies.
    assert_eq!(
        edited(|index| index.trust_snapshot_objects = vec![[1; 32]; 2]),
        out_of_bounds
    );
    assert_eq!(
        edited(|index| {
            index.trust_policy_objects = vec![[1; 32]; 2];
            index.trust_snapshot_objects = vec![[1; 32]; 2];
        }),
        None
    );
    assert_eq!(edited(|index| index.claim_layers.clear()), out_of_bounds);
    assert_eq!(index.validate(), Ok(()));
    let mut invalid = index.clone();
    invalid.claim_layers.clear();
    invalid.record_digest = invalid.computed_record_digest();
    assert_eq!(
        invalid.validate(),
        Err(ConformanceGovernanceErrorV1::FieldOutOfBounds)
    );
    let unordered = Some(ConformanceGovernanceErrorV1::NonCanonicalOrder);
    assert_eq!(
        edited(|index| {
            index.claim_layers = vec![
                ClaimLayerV1::ReplayConformance,
                ClaimLayerV1::ArtifactIntegrity,
            ];
        }),
        unordered
    );
    assert_eq!(
        edited(|index| {
            index.claim_layers = vec![ClaimLayerV1::ArtifactIntegrity; 2];
        }),
        unordered
    );
    Ok(())
}

#[test]
fn inputs_beyond_their_bound_are_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let mut inputs = Inputs::new()?;
    inputs.envelope = vec![0; MAX_REPORT_ATTESTATION_BYTES_V1 + 1];
    assert_eq!(
        inputs.publish(&mut publisher).err(),
        Some(Error::InputTooLarge)
    );
    Ok(())
}

#[test]
fn a_trust_bundle_the_operator_did_not_sign_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let mut inputs = Inputs::new()?;
    inputs.pins.operator_public_key = other_signer().verifying_key().to_bytes();
    assert!(matches!(
        inputs.publish(&mut publisher).err(),
        Some(Error::TrustBundle(_))
    ));
    Ok(())
}

#[test]
fn a_store_directory_that_is_gone_refuses_the_publication() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    fs::remove_dir_all(sandbox.path("store").join("objects").join("limitations"))?;
    let inputs = Inputs::new()?;
    assert_eq!(
        inputs.publish(&mut publisher).err(),
        Some(Error::Writer(AtomicPublicationErrorV1::UntrustedDirectory))
    );
    Ok(())
}

#[test]
fn a_store_is_initialized_once_and_opened_only_if_marked() -> TestResult {
    let sandbox = Sandbox::new()?;
    let store = sandbox.store()?;
    assert_eq!(
        FilesystemPublicationStoreV1::init_v1(&sandbox.path("store")).err(),
        Some(Error::Writer(AtomicPublicationErrorV1::DestinationExists))
    );
    assert!(FilesystemPublicationStoreV1::open_v1(&sandbox.path("store")).is_ok());
    assert_eq!(store.report_digests()?, Vec::<[u8; 32]>::new());

    let empty = sandbox.path("empty");
    fs::DirBuilder::new().mode(0o700).create(&empty)?;
    let file = sandbox.path("file");
    fs::write(&file, b"x")?;
    let link = sandbox.path("link");
    symlink(sandbox.path("store"), &link)?;
    for not_a_store in [empty, file, link, sandbox.path("missing")] {
        assert_eq!(
            FilesystemPublicationStoreV1::open_v1(&not_a_store).err(),
            Some(Error::NotAStore)
        );
    }
    assert_eq!(
        FilesystemPublicationStoreV1::open_v1(Path::new(OsStr::from_bytes(b"a\0b"))).err(),
        Some(Error::StoreRead)
    );
    Ok(())
}

#[test]
fn a_read_beyond_its_bound_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let subject = StoreEntryV1::Object(object(
        PublishedObjectKindV1::SubjectArtifact,
        inputs.report.subject_artifact_digest,
    ));
    assert_eq!(store.read(&subject, 1).err(), Some(Error::InputTooLarge));
    assert_eq!(store.read(&subject, 16)?, Some(inputs.subject.clone()));
    assert_eq!(store.report_digests()?, [inputs.report.report_digest]);
    Ok(())
}

#[test]
fn a_chain_of_two_policies_is_stored_and_verified() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = with_newer_policy(&Inputs::new()?, |_| {})?;
    inputs.publish(&mut publisher)?;
    let verified = verify(&publisher, &inputs)?;
    assert_eq!(verified.index.trust_policy_objects.len(), 2);
    Ok(())
}

/// The inputs with a second epoch that binds a successor of the first TPS1, edited by `edit`.
fn with_newer_snapshot(
    inputs: &Inputs,
    edit: impl FnOnce(&mut TrustPolicySnapshotV1),
) -> TestResult<Inputs> {
    let first = inputs.snapshots[0].clone();
    let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&first)?;
    snapshot.epoch += 1;
    snapshot.previous_snapshot_digest = Some(*blake3::hash(&first).as_bytes());
    edit(&mut snapshot);
    let second = snapshot.to_canonical_cbor()?;
    let mut inputs = with_newer_policy(inputs, |policy| {
        policy.trust_policy_snapshot_digest = *blake3::hash(&second).as_bytes();
    })?;
    inputs.snapshots.push(second);
    Ok(inputs)
}

#[test]
fn every_bound_snapshot_is_stored_and_read_back() -> TestResult {
    let inputs = with_newer_snapshot(&Inputs::new()?, |_| {})?;
    let names: Vec<[u8; 32]> = inputs
        .snapshots
        .iter()
        .map(|snapshot| *blake3::hash(snapshot).as_bytes())
        .collect();
    for name in &names {
        let sandbox = Sandbox::new()?;
        let mut publisher = sandbox.publisher()?;
        inputs.publish(&mut publisher)?;
        assert_eq!(
            verify(&publisher, &inputs)?.index.trust_snapshot_objects,
            names
        );
        fs::remove_dir_all(object_dir(&sandbox, "trust-snapshot", name))?;
        assert_eq!(
            verify(&publisher, &inputs).err(),
            Some(Error::ObjectMissing(StoreEntryV1::Object(object(
                PublishedObjectKindV1::TrustSnapshot,
                *name
            ))))
        );
    }
    Ok(())
}

#[test]
fn a_report_the_current_snapshot_revokes_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let revoked = with_newer_snapshot(&inputs, |snapshot| {
        snapshot.revoked_artifact_digests = vec![inputs.report.report_digest];
    })?;
    let refusal = Some(Error::Attestation(
        ReportAttestationErrorV1::ArtifactRevocation(ConformanceArtifactRefusalV1::RevokedReport),
    ));
    assert_eq!(revoked.publish(&mut publisher).err(), refusal);
    inputs.publish(&mut publisher)?;
    assert_eq!(verify_with_trust(&publisher, &revoked).err(), refusal);
    Ok(())
}

#[test]
fn an_index_naming_another_attestation_is_a_mismatch() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    inputs.publish(&mut publisher)?;
    other.publish(&mut publisher)?;
    let other_index = ConformancePublicationIndexV1::from_canonical_cbor(&fs::read(index_path(
        &sandbox,
        &other.report.report_digest,
    ))?)?;
    rewrite_index(&sandbox, &inputs.report.report_digest, |index| {
        index.attestation_object = other_index.attestation_object;
    })?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::IndexMismatch)
    );
    Ok(())
}

#[test]
fn a_wrapped_label_counts_and_a_negated_one_does_not() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let wrapped = Inputs::build(
        b"Intro.\n\nFor the artifact-integrity layer: results are Local-relaxation\n  \
          engineering evidence,\nnot hosted conformance.\n",
        7,
        |_| {},
    )?;
    wrapped.publish(&mut publisher)?;
    assert!(verify(&publisher, &wrapped).is_ok());

    let negation = Inputs::build(
        b"Not For the artifact-integrity layer: results are Local-relaxation engineering \
          evidence, not hosted conformance.\n",
        7,
        |_| {},
    )?;
    assert_eq!(
        negation.publish(&mut publisher).err(),
        Some(Error::LocalRelaxationLabelMissing(
            ClaimLayerV1::ArtifactIntegrity
        ))
    );
    Ok(())
}

#[test]
fn a_profile_object_that_does_not_decode_is_a_digest_mismatch() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let name = inputs.report.profile_digest;
    fs::write(
        object_dir(&sandbox, "profile", &name).join("profile.cpf1"),
        b"not a profile",
    )?;
    assert_eq!(
        verify(&publisher, &inputs).err(),
        Some(Error::ObjectDigestMismatch(StoreEntryV1::Object(object(
            PublishedObjectKindV1::Profile,
            name
        ))))
    );
    Ok(())
}

#[test]
fn a_stored_file_must_be_a_regular_file_that_is_not_a_link() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let file = object_dir(
        &sandbox,
        "evaluator",
        &inputs.report.evaluator_binary_digest,
    )
    .join("evaluator.bin");
    let kept = sandbox.path("kept");
    fs::rename(&file, &kept)?;
    symlink(&kept, &file)?;
    assert_eq!(verify(&publisher, &inputs).err(), Some(Error::StoreRead));
    fs::remove_file(&file)?;
    assert!(std::process::Command::new("mkfifo")
        .arg(&file)
        .status()?
        .success());
    assert_eq!(verify(&publisher, &inputs).err(), Some(Error::UnsafeEntry));
    Ok(())
}

#[test]
fn every_port_failure_while_publishing_and_verifying_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    let digest = inputs.report.report_digest;
    sweep(
        |_, _| Ok(()),
        |publisher| {
            inputs.publish(publisher)?;
            inputs.publish(publisher)?;
            publisher.verify_published_report_v1(&digest, inputs.pins)?;
            inputs.with_bundle(|trust| {
                publisher.verify_published_report_with_trust_v1(&digest, trust)
            })?;
            Ok(())
        },
    )
}

#[test]
fn a_verification_with_pins_the_operator_did_not_sign_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let mut inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    inputs.pins.operator_public_key = other_signer().verifying_key().to_bytes();
    assert!(matches!(
        verify(&publisher, &inputs).err(),
        Some(Error::TrustBundle(_))
    ));
    Ok(())
}

#[test]
fn a_stored_report_without_its_label_does_not_verify() -> TestResult {
    let sandbox = Sandbox::new()?;
    let publisher = sandbox.publisher()?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let unlabelled = Inputs::build(b"These fixtures prove nothing.\n", 7, |_| {})?;
    forge_publish(&mut store, &unlabelled)?;
    assert_eq!(
        verify(&publisher, &unlabelled).err(),
        Some(Error::LocalRelaxationLabelMissing(
            ClaimLayerV1::ArtifactIntegrity
        ))
    );
    Ok(())
}

#[test]
fn a_store_whose_directory_is_gone_refuses_every_operation() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut store = sandbox.store()?;
    fs::remove_dir_all(sandbox.path("store"))?;
    let not_a_store = Some(Error::NotAStore);
    let entry = StoreEntryV1::Object(object(PublishedObjectKindV1::Limitations, [1; 32]));
    let history = StoreEntryV1::History {
        profile_digest: [2; 32],
        position: 1,
    };
    assert_eq!(store.read(&entry, 8).err(), not_a_store);
    assert_eq!(store.create(&history, b"x").err(), not_a_store);
    assert_eq!(store.remove(&entry).err(), not_a_store);
    assert_eq!(store.report_digests().err(), not_a_store);
    assert_eq!(store.latest_history_position(&[2; 32]).err(), not_a_store);
    Ok(())
}

#[test]
fn every_record_kind_has_its_own_directory() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut store = sandbox.store()?;
    let directories = [
        "cwv1",
        "ccf1",
        "ccr1",
        "cia1",
        "cwd1",
        "crt1",
        "cpr1",
        "impact-segment",
        "conflict-segment",
    ];
    for (number, kind) in [
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::Waiver),
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::Conflict),
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::Correction),
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::ImpactAnalysis),
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::Withdrawal),
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::Retention),
        StoreRecordKindV1::History(ConformanceHistoryRecordKindV1::Promotion),
        StoreRecordKindV1::ImpactSegment,
        StoreRecordKindV1::ConflictSegment,
    ]
    .into_iter()
    .enumerate()
    {
        let digest = [u8::try_from(number)?; 32];
        let entry = StoreEntryV1::Record(kind, digest);
        store.create(&entry, b"record")?;
        assert_eq!(store.read(&entry, 64)?, Some(b"record".to_vec()));
        assert_eq!(
            fs::read(
                sandbox
                    .path("store/records")
                    .join(directories[number])
                    .join(hex(&digest))
                    .join("record.cbor")
            )?,
            b"record"
        );
    }
    Ok(())
}

#[test]
fn only_canonical_history_positions_in_range_count_as_the_latest() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut store = sandbox.store()?;
    let profile = [4; 32];
    assert_eq!(store.latest_history_position(&profile)?, None);
    store.create(
        &StoreEntryV1::History {
            profile_digest: profile,
            position: 1,
        },
        b"history",
    )?;
    assert_eq!(store.latest_history_position(&profile)?, Some(1));
    let directory = sandbox.path("store/history").join(hex(&profile));
    for name in ["0", "02", "4097", "x", "65536"] {
        fs::create_dir(directory.join(name))?;
        assert_eq!(store.latest_history_position(&profile)?, Some(1), "{name}");
    }
    fs::create_dir(directory.join("4096"))?;
    assert_eq!(store.latest_history_position(&profile)?, Some(4096));
    Ok(())
}

/// The canonical bytes of a record with item `position` replaced by `value`.
fn with_item(bytes: &[u8], position: usize, value: Value) -> TestResult<Vec<u8>> {
    let Value::Array(mut items) = ciborium::from_reader::<Value, _>(bytes)? else {
        return Err("not an array".into());
    };
    items[position] = value;
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Array(items), &mut out)?;
    Ok(out)
}

#[test]
fn an_index_field_of_the_wrong_type_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let index = verify(&publisher, &inputs)?.index;
    assert_eq!(index.validate(), Ok(()));
    let canonical = index.to_canonical_cbor()?;
    for position in 2..=15 {
        let altered = with_item(&canonical, position, Value::Text("x".to_owned()))?;
        assert_eq!(
            ConformancePublicationIndexV1::from_canonical_cbor(&altered).err(),
            Some(ConformanceGovernanceErrorV1::InvalidEncoding),
            "field {position}"
        );
    }
    for position in [10, 13] {
        let altered = with_item(
            &canonical,
            position,
            Value::Array(vec![Value::Text("x".to_owned())]),
        )?;
        assert_eq!(
            ConformancePublicationIndexV1::from_canonical_cbor(&altered).err(),
            Some(ConformanceGovernanceErrorV1::InvalidEncoding)
        );
    }
    Ok(())
}

#[test]
fn every_publication_input_has_its_own_size_gate() -> TestResult {
    let refused = |edit: &dyn Fn(&mut Inputs)| -> TestResult<Option<Error>> {
        let sandbox = Sandbox::new()?;
        let mut publisher = sandbox.publisher()?;
        let mut inputs = Inputs::new()?;
        edit(&mut inputs);
        Ok(inputs.publish(&mut publisher).err())
    };
    let too_large = Some(Error::InputTooLarge);
    assert_eq!(
        refused(&|inputs| {
            inputs.chain = vec![inputs.chain[0].clone(); MAX_PUBLISHED_TRUST_POLICIES_V1 + 1];
        })?,
        too_large
    );
    assert_eq!(
        refused(&|inputs| {
            inputs.chain[0] = vec![0; MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1 + 1];
        })?,
        too_large
    );
    let full_chain = refused(&|inputs| {
        inputs.chain = vec![inputs.chain[0].clone(); MAX_PUBLISHED_TRUST_POLICIES_V1];
    })?;
    assert_eq!(
        full_chain,
        Some(Error::Attestation(ReportAttestationErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::RolledBack
        )))
    );
    let policy_at_bound = vec![0_u8; MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1];
    assert_eq!(
        refused(&|inputs| inputs.chain[0].clone_from(&policy_at_bound))?,
        Some(Error::TrustBundle(
            ConformanceTrustAdmissionErrorV1::Policy(
                ConformanceTrustPolicyContractErrorV1::InvalidEncoding
            )
        ))
    );
    assert_eq!(
        refused(&|inputs| {
            inputs.snapshots = vec![vec![0; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 + 1]];
        })?,
        too_large
    );
    // A snapshot at the bound is matched by digest and then decoded.
    let at_bound = vec![0_u8; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1];
    let binds_it = policy_bytes(|policy| {
        policy.trust_policy_snapshot_digest = *blake3::hash(&at_bound).as_bytes();
    })?;
    assert_eq!(
        refused(&|inputs| {
            inputs.chain = vec![binds_it.clone()];
            inputs.snapshots = vec![at_bound.clone()];
        })?,
        Some(Error::TrustBundle(
            ConformanceTrustAdmissionErrorV1::Snapshot(
                TrustPolicySnapshotContractErrorV1::InvalidEncoding
            )
        ))
    );
    assert_eq!(
        refused(&|inputs| inputs.snapshots.push(inputs.snapshots[0].clone()))?,
        too_large
    );
    assert_eq!(
        refused(&|inputs| {
            inputs.envelope = vec![0; MAX_REPORT_ATTESTATION_BYTES_V1];
        })?,
        Some(Error::Attestation(ReportAttestationErrorV1::BoundedParse(
            DsseParseErrorV1::Malformed
        )))
    );
    Ok(())
}

#[test]
fn an_index_digest_field_of_the_wrong_length_is_refused() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let canonical = verify(&publisher, &inputs)?.index.to_canonical_cbor()?;
    for position in [2, 3, 4, 5, 6, 7, 8, 9, 12, 16] {
        for length in [31, 33] {
            let altered = with_item(&canonical, position, Value::Bytes(vec![1; length]))?;
            assert_eq!(
                ConformancePublicationIndexV1::from_canonical_cbor(&altered).err(),
                Some(ConformanceGovernanceErrorV1::InvalidEncoding),
                "field {position}, {length} bytes"
            );
        }
    }
    for (position, length) in [(10, 31), (10, 33), (11, 31), (11, 33)] {
        let altered = with_item(
            &canonical,
            position,
            Value::Array(vec![Value::Bytes(vec![1; length])]),
        )?;
        assert_eq!(
            ConformancePublicationIndexV1::from_canonical_cbor(&altered).err(),
            Some(ConformanceGovernanceErrorV1::InvalidEncoding),
            "list element {position}, {length} bytes"
        );
    }
    Ok(())
}

/// The directory and file name of each kind, spelled out and exhaustive over the kinds.
const fn expected_names(kind: PublishedObjectKindV1) -> (&'static str, &'static str) {
    match kind {
        PublishedObjectKindV1::ReportAttestation => ("attestation", "envelope.json"),
        PublishedObjectKindV1::SubjectArtifact => ("subject", "subject.bin"),
        PublishedObjectKindV1::Profile => ("profile", "profile.cpf1"),
        PublishedObjectKindV1::FixtureBundle => ("fixture-bundle", "bundle.cfb1"),
        PublishedObjectKindV1::EvaluatorBinary => ("evaluator", "evaluator.bin"),
        PublishedObjectKindV1::EvaluatorRelease => ("evaluator-release", "release.json"),
        PublishedObjectKindV1::Limitations => ("limitations", "limitations.md"),
        PublishedObjectKindV1::TrustPolicy => ("trust-policy", "policy.ctp1"),
        PublishedObjectKindV1::TrustSnapshot => ("trust-snapshot", "snapshot.tps1"),
    }
}

/// The position of each kind in [`PublishedObjectKindV1::ALL`], exhaustive over the kinds.
const fn position(kind: PublishedObjectKindV1) -> usize {
    match kind {
        PublishedObjectKindV1::ReportAttestation => 0,
        PublishedObjectKindV1::SubjectArtifact => 1,
        PublishedObjectKindV1::Profile => 2,
        PublishedObjectKindV1::FixtureBundle => 3,
        PublishedObjectKindV1::EvaluatorBinary => 4,
        PublishedObjectKindV1::EvaluatorRelease => 5,
        PublishedObjectKindV1::Limitations => 6,
        PublishedObjectKindV1::TrustPolicy => 7,
        PublishedObjectKindV1::TrustSnapshot => 8,
    }
}

#[test]
fn every_object_kind_is_stored_under_its_own_directory_and_file() -> TestResult {
    let kinds = PublishedObjectKindV1::ALL;
    let mut positions: Vec<usize> = kinds.into_iter().map(position).collect();
    positions.sort_unstable();
    assert_eq!(positions, (0..kinds.len()).collect::<Vec<_>>());
    let sandbox = Sandbox::new()?;
    let mut store = sandbox.store()?;
    for (number, kind) in kinds.into_iter().enumerate() {
        assert_eq!(position(kind), number, "{kind:?}");
        let (directory, file) = expected_names(kind);
        let name = [u8::try_from(number)? + 1; 32];
        let bytes = [u8::try_from(number)?];
        let entry = StoreEntryV1::Object(object(kind, name));
        store.create(&entry, &bytes)?;
        let path = object_dir(&sandbox, directory, &name).join(file);
        assert_eq!(fs::read(path)?, bytes, "{kind:?}");
        assert_eq!(store.read(&entry, 16)?, Some(bytes.to_vec()), "{kind:?}");
    }
    Ok(())
}

#[test]
fn an_object_beyond_the_published_bound_is_refused_before_anything_is_hashed() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let mut inputs = Inputs::new()?;
    inputs.subject = vec![0; MAX_PUBLISHED_OBJECT_BYTES_V1 + 1];
    assert_eq!(
        inputs.publish(&mut publisher).err(),
        Some(Error::InputTooLarge)
    );
    Ok(())
}
