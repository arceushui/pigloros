#![cfg(target_os = "linux")]
//! The checked-in test-only trust fixtures: keys, CTP1 policy and TPS1 snapshot.

pub mod support;

use ed25519_dalek::SigningKey;
use pos_conformance::conformance_publication::{
    ConformancePublisherV1, ConformanceStoreInitV1, ConformanceStoreInstanceV1,
    ConformanceTrustBundleV1, ConformanceTrustPinsV1, FilesystemPublicationStoreV1,
    PublicationOutcomeV1, ReportPublicationV1,
};
use pos_conformance::{
    draft_trust_policy_snapshot_bytes_v1, hex_digest, sign_report_attestation_v1,
    ConformanceKeyRefusalV1, ConformanceTrustAdmissionPortV1, ConformanceTrustAdmissionV1,
    ConformanceTrustAnchorV1, ConformanceTrustPolicyV1, ConformanceTrustRoleV1,
    ReportAttestationArtifactsV1,
};
use pos_core::KeyRoleV1;
use pos_crypto::dsse::key_id_v1;
use std::fs;
use std::process::Command;
use support::publication_fixture::{
    build_provenance, fixture, registered, release_envelope, report_with, standard_release,
    with_signer, Sandbox, EVALUATOR_BINARY, STORE_ID, STORE_NONCE, SUBJECT_ARTIFACT,
    TRUSTED_UTC_SECOND, VALID_THROUGH,
};
use support::TestResult;

const SHIPPED_LIMITATIONS: &[u8] =
    include_bytes!("../../../fixtures/conformance/support/limitations.md");
const POLICY: &[u8] =
    include_bytes!("../../../fixtures/conformance/trust/conformance-test-only.ctp1");
const SNAPSHOT: &[u8] =
    include_bytes!("../../../fixtures/conformance/trust/conformance-test-only.tps1");
const REPORT_SEED: &str = include_str!("../../../fixtures/conformance/trust/report-signing.seed");
const RELEASE_SEED: &str =
    include_str!("../../../fixtures/conformance/trust/evaluator-release.seed");
const HISTORY_SEED: &str = include_str!("../../../fixtures/conformance/trust/history-signing.seed");
const TRAP_SEED: &str = include_str!("../../../fixtures/conformance/trust/trap-reproduction.seed");
const EVIDENCE_SEED: &str = include_str!("../../../fixtures/conformance/trust/ni-evidence.seed");
const OPERATOR_SEED: &str = include_str!("../../../fixtures/conformance/trust/operator.seed");

fn key(seed_file: &str) -> TestResult<SigningKey> {
    let digits = seed_file
        .strip_suffix('\n')
        .ok_or("a seed file ends in a line end")?;
    let seed = pos_conformance::decode_hex_digest(digits).ok_or("a seed file is 64 hex digits")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn pins() -> TestResult<ConformanceTrustPinsV1> {
    Ok(ConformanceTrustPinsV1 {
        operator_public_key: key(OPERATOR_SEED)?.verifying_key().to_bytes(),
        anchor: ConformanceTrustAnchorV1 {
            epoch: 1,
            policy_digest: *blake3::hash(POLICY).as_bytes(),
        },
        trusted_utc_second: TRUSTED_UTC_SECOND,
    })
}

fn admission() -> TestResult<ConformanceTrustAdmissionV1<'static>> {
    let pins = pins()?;
    Ok(ConformanceTrustAdmissionV1::from_chain_v1(
        &[POLICY],
        &[SNAPSHOT],
        &[],
        &pins.operator_public_key,
        pins.anchor,
        pins.trusted_utc_second,
    )?)
}

#[test]
fn the_seeds_are_the_documented_repeated_bytes() -> TestResult {
    for (text, byte) in [
        (REPORT_SEED, 0x11),
        (RELEASE_SEED, 0x22),
        (OPERATOR_SEED, 0x33),
        (HISTORY_SEED, 0x44),
        (TRAP_SEED, 0x55),
        (EVIDENCE_SEED, 0x66),
    ] {
        assert_eq!(key(text)?.to_bytes(), [byte; 32]);
    }
    Ok(())
}

#[test]
fn the_snapshot_is_the_draft_snapshot_of_the_bundles() -> TestResult {
    assert_eq!(SNAPSHOT, draft_trust_policy_snapshot_bytes_v1()?);
    assert_eq!(SNAPSHOT, fixture()?.snapshot);
    Ok(())
}

#[test]
fn the_policy_names_the_snapshot_and_admits_exactly_the_five_keys() -> TestResult {
    let policy = ConformanceTrustPolicyV1::from_canonical_cbor(POLICY)?;
    assert_eq!(policy.policy_id, "conformance-test-only");
    assert_eq!(policy.epoch, 1);
    assert_eq!(policy.previous_policy_digest, None);
    assert_eq!(
        policy.trust_policy_snapshot_digest,
        *blake3::hash(SNAPSHOT).as_bytes()
    );
    assert_eq!(
        policy.report_signing_roots,
        [key(REPORT_SEED)?.verifying_key().to_bytes()]
    );
    assert_eq!(
        policy.evaluator_release_roots,
        [key(RELEASE_SEED)?.verifying_key().to_bytes()]
    );
    assert_eq!(
        policy.history_signing_roots,
        [key(HISTORY_SEED)?.verifying_key().to_bytes()]
    );
    assert_eq!(
        policy.trap_reproduction_roots,
        [key(TRAP_SEED)?.verifying_key().to_bytes()]
    );
    assert_eq!(
        policy.non_interference_evidence_roots,
        [key(EVIDENCE_SEED)?.verifying_key().to_bytes()]
    );
    assert_eq!(policy.revocation_set_root, None);
    assert_eq!(policy.next_operator_public_key, None);
    assert_eq!(policy.minimum_evaluator_protocol_version, "1.0.0");
    assert_eq!(policy.offline_valid_through, "2030-01-01T00:00:00Z");
    Ok(())
}

#[test]
fn each_key_is_admitted_for_its_own_role_only() -> TestResult {
    let admission = admission()?;
    let ids = [REPORT_SEED, RELEASE_SEED, HISTORY_SEED, OPERATOR_SEED]
        .map(|seed| key(seed).map(|key| key_id_v1(&key.verifying_key())));
    let [report, release, history, operator] = ids;
    let (report, release, history, operator) = (report?, release?, history?, operator?);
    assert!(admission
        .admit_key(ConformanceTrustRoleV1::ReportSigning, &report)
        .is_ok());
    assert!(admission
        .admit_key(ConformanceTrustRoleV1::EvaluatorRelease, &release)
        .is_ok());
    assert!(admission
        .admit_key(ConformanceTrustRoleV1::HistorySigning, &history)
        .is_ok());
    for (role, seed) in [
        (ConformanceTrustRoleV1::TrapReproduction, TRAP_SEED),
        (
            ConformanceTrustRoleV1::NonInterferenceEvidence,
            EVIDENCE_SEED,
        ),
    ] {
        let id = key_id_v1(&key(seed)?.verifying_key());
        assert!(admission.admit_key(role, &id).is_ok());
    }
    for (role, id, refusal) in [
        (
            ConformanceTrustRoleV1::EvaluatorRelease,
            report,
            ConformanceKeyRefusalV1::RoleMismatch,
        ),
        (
            ConformanceTrustRoleV1::ReportSigning,
            release,
            ConformanceKeyRefusalV1::RoleMismatch,
        ),
        (
            ConformanceTrustRoleV1::ReportSigning,
            operator,
            ConformanceKeyRefusalV1::UnknownRoot,
        ),
        (
            ConformanceTrustRoleV1::EvaluatorRelease,
            operator,
            ConformanceKeyRefusalV1::UnknownRoot,
        ),
        (
            ConformanceTrustRoleV1::HistorySigning,
            release,
            ConformanceKeyRefusalV1::RoleMismatch,
        ),
        (
            ConformanceTrustRoleV1::EvaluatorRelease,
            history,
            ConformanceKeyRefusalV1::RoleMismatch,
        ),
        (
            ConformanceTrustRoleV1::HistorySigning,
            report,
            ConformanceKeyRefusalV1::RoleMismatch,
        ),
        (
            ConformanceTrustRoleV1::ReportSigning,
            history,
            ConformanceKeyRefusalV1::RoleMismatch,
        ),
        (
            ConformanceTrustRoleV1::HistorySigning,
            operator,
            ConformanceKeyRefusalV1::UnknownRoot,
        ),
    ] {
        assert_eq!(admission.admit_key(role, &id).err(), Some(refusal));
    }
    Ok(())
}

#[test]
fn a_report_signed_with_the_fixture_keys_publishes_with_the_shipped_limitations() -> TestResult {
    let fixture = fixture()?;
    let report = report_with(SHIPPED_LIMITATIONS, |_| {})?;
    let cnr1 = report.to_canonical_cbor()?;
    let (mut registry, material, identity) = registered(KeyRoleV1::ConformanceReportSigning, 0x11)?;
    let envelope = sign_report_attestation_v1(
        &cnr1,
        ReportAttestationArtifactsV1 {
            subject_artifact: SUBJECT_ARTIFACT,
            profile_cpf1: &fixture.profile,
            fixture_bundle: &fixture.archive,
            evaluator_binary: EVALUATOR_BINARY,
        },
        None,
        &mut registry,
        &material,
        identity,
    )?;
    let release = release_envelope(
        EVALUATOR_BINARY,
        &standard_release(),
        KeyRoleV1::ConformanceEvaluatorSigning,
        0x22,
    )?;
    let sandbox = Sandbox::new()?;
    let pins = pins()?;
    let trust = ConformanceTrustBundleV1 {
        policy_chain: &[POLICY],
        trust_policy_snapshots: &[SNAPSHOT],
        revocation_nodes: &[],
        pins,
    };
    let init = ConformanceStoreInitV1 {
        instance: ConformanceStoreInstanceV1::Project,
        store_id: STORE_ID,
        store_nonce: STORE_NONCE,
        trust,
        valid_through: VALID_THROUGH,
    };
    // The checked-in history seed is 0x44 repeated.
    assert_eq!(key(HISTORY_SEED)?.to_bytes(), [0x44; 32]);
    let root = sandbox.path("store");
    let anchor = with_signer(0x44, |signer| {
        FilesystemPublicationStoreV1::init_v1(&root, &init, signer)
    })??;
    let mut publisher = ConformancePublisherV1::new(FilesystemPublicationStoreV1::open_v1(&root)?);
    let provenance = build_provenance();
    let input = ReportPublicationV1 {
        envelope: &envelope,
        evaluator_release: &release,
        artifacts: ReportAttestationArtifactsV1 {
            subject_artifact: SUBJECT_ARTIFACT,
            profile_cpf1: &fixture.profile,
            fixture_bundle: &fixture.archive,
            evaluator_binary: EVALUATOR_BINARY,
        },
        limitations: SHIPPED_LIMITATIONS,
        build_provenance: &provenance,
        trust,
        valid_through: VALID_THROUGH,
    };
    let result = with_signer(0x44, |signer| {
        publisher.publish_report_v1(&input, anchor, signer)
    })??;
    assert_eq!(result.report_digest, report.report_digest);
    assert_eq!(result.outcome, PublicationOutcomeV1::Published);
    publisher.verify_published_report_v1(&report.report_digest, pins, result.checkpoint)?;
    Ok(())
}

#[test]
fn the_checked_in_records_are_what_the_driver_generates_from_the_seeds() -> TestResult {
    let sandbox = Sandbox::new()?;
    fs::write(sandbox.path("operator"), OPERATOR_SEED)?;
    let public = |seed: &str| -> TestResult<String> {
        Ok(hex_digest(&key(seed)?.verifying_key().to_bytes()))
    };
    let path = |name: &str| sandbox.path(name).to_string_lossy().into_owned();
    let driver = |arguments: &[&str]| -> TestResult {
        let output = Command::new(env!("CARGO_BIN_EXE_sign-conformance-report"))
            .args(arguments)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    driver(&["draft-snapshot", "--out", &path("snapshot")])?;
    driver(&[
        "trust-policy",
        "--snapshot",
        &path("snapshot"),
        "--operator-key",
        &path("operator"),
        "--report-key",
        &public(REPORT_SEED)?,
        "--evaluator-key",
        &public(RELEASE_SEED)?,
        "--history-key",
        &public(HISTORY_SEED)?,
        "--trap-key",
        &public(TRAP_SEED)?,
        "--ni-evidence-key",
        &public(EVIDENCE_SEED)?,
        "--policy-id",
        "conformance-test-only",
        "--minimum-protocol-version",
        "1.0.0",
        "--valid-through",
        "2030-01-01T00:00:00Z",
        "--out",
        &path("policy"),
    ])?;
    assert_eq!(fs::read(path("snapshot"))?, SNAPSHOT);
    assert_eq!(fs::read(path("policy"))?, POLICY);
    Ok(())
}
