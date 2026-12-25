#![cfg(target_os = "linux")]
//! Public-interface tests for the signed evaluator-release statement and its enforcement when a
//! report is published and verified from the store.

use crate::support::publication_fixture::{
    build_provenance, forge_checkpoint, hex, manifest_key, pins, policy_bytes, registered,
    release_envelope, signer, standard_release, standard_release_envelope, tree_snapshot, Inputs,
    Sandbox, EVALUATOR_BINARY, LIMITATIONS, TRUSTED_UTC_SECOND,
};
use crate::support::revocations::{recorded_nodes, revoke};
use crate::support::TestResult;
use ed25519_dalek::SigningKey;
use pos_conformance::conformance_publication::{
    sign_evaluator_release_v1, verify_evaluator_release_v1, ConformancePublicationErrorV1 as Error,
    ConformancePublicationIndexV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    EvaluatorReleaseErrorV1, EvaluatorReleaseV1, FilesystemPublicationStoreV1,
    PublicationOutcomeV1, PublishedObjectKindV1, PublishedObjectV1, StoreEntryV1,
    MAX_BUILD_PROVENANCE_BYTES_V1, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
};
use pos_conformance::{
    ConformanceKeyRefusalV1, ConformanceRevocationKindV1, ConformanceTrustAdmissionV1,
    ConformanceTrustPolicyV1, IN_TOTO_STATEMENT_TYPE_V1,
};
use pos_core::{KeyRegistryErrorV1, KeyRoleV1};
use pos_crypto::dsse::{
    key_id_v1, DsseEnvelopeV1, DsseParseErrorV1, DsseSignatureErrorV1, IN_TOTO_PAYLOAD_TYPE_V1,
};
use pos_crypto::jcs::JsonV1;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const PREDICATE_TYPE: &str =
    "https://piglor.com/pigloros/attestation/conformance-evaluator-release/v1";

fn evaluator_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn admission(inputs: &Inputs) -> TestResult<ConformanceTrustAdmissionV1<'static>> {
    inputs.with_bundle(
        |bundle| -> TestResult<ConformanceTrustAdmissionV1<'static>> {
            Ok(ConformanceTrustAdmissionV1::from_chain_v1(
                bundle.policy_chain,
                bundle.trust_policy_snapshots,
                &recorded_nodes(),
                &bundle.pins.operator_public_key,
                bundle.pins.anchor,
                bundle.pins.trusted_utc_second,
            )?)
        },
    )
}

fn statement_of(envelope: &[u8]) -> TestResult<Value> {
    let envelope =
        DsseEnvelopeV1::from_canonical_json(envelope, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1)?;
    Ok(serde_json::from_slice(envelope.payload())?)
}

fn resigned_by(statement: &Value, key: &SigningKey) -> TestResult<Vec<u8>> {
    let payload = JsonV1::from_json_value(statement.clone())
        .ok_or("the edited Statement is JSON")?
        .canonical();
    Ok(DsseEnvelopeV1::sign(IN_TOTO_PAYLOAD_TYPE_V1, payload, key).to_canonical_json())
}

fn release_with(edit: impl FnOnce(&mut EvaluatorReleaseV1)) -> EvaluatorReleaseV1 {
    let mut release = standard_release();
    edit(&mut release);
    release
}

fn verify(
    inputs: &Inputs,
    envelope: &[u8],
    binary: &[u8],
) -> TestResult<Result<EvaluatorReleaseV1, EvaluatorReleaseErrorV1>> {
    Ok(
        verify_evaluator_release_v1(envelope, &admission(inputs)?, binary)
            .map(|verified| verified.release().clone()),
    )
}

#[test]
fn the_statement_is_the_exact_canonical_in_toto_statement() -> TestResult {
    let inputs = Inputs::new()?;
    let envelope = standard_release_envelope()?;
    let parsed =
        DsseEnvelopeV1::from_canonical_json(&envelope, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1)?;
    assert!(parsed.has_payload_type(IN_TOTO_PAYLOAD_TYPE_V1));
    assert_eq!(
        parsed.key_id(),
        &key_id_v1(&evaluator_key().verifying_key())
    );
    let blake3_digest = hex(blake3::hash(EVALUATOR_BINARY).as_bytes());
    let sha256_digest = hex(&Sha256::digest(EVALUATOR_BINARY).into());
    let expected = format!(
        concat!(
            "{{\"_type\":\"https://in-toto.io/Statement/v1\",",
            "\"predicate\":{{\"build_provenance_digest\":\"{}\",",
            "\"evaluator_protocol_digest\":\"{}\",",
            "\"evaluator_protocol_version\":\"1.0.0\",",
            "\"evaluator_source_digest\":\"{}\",",
            "\"schema\":\"PiglorOS.ConformanceEvaluatorReleasePredicate.v1\"}},",
            "\"predicateType\":\"{}\",",
            "\"subject\":[{{\"digest\":{{\"blake3\":\"{}\",\"sha256\":\"{}\"}},",
            "\"name\":\"evaluator-binary\"}}]}}"
        ),
        hex(blake3::hash(&build_provenance()).as_bytes()),
        hex(&[9; 32]),
        hex(&[7; 32]),
        PREDICATE_TYPE,
        blake3_digest,
        sha256_digest,
    );
    assert_eq!(String::from_utf8(parsed.payload().to_vec())?, expected);
    assert_eq!(IN_TOTO_STATEMENT_TYPE_V1, "https://in-toto.io/Statement/v1");

    let verified = verify_evaluator_release_v1(&envelope, &admission(&inputs)?, EVALUATOR_BINARY)?;
    assert_eq!(verified.release(), &standard_release());
    assert_eq!(
        verified.key_id(),
        &key_id_v1(&evaluator_key().verifying_key())
    );
    Ok(())
}

#[test]
fn only_an_evaluator_signing_identity_signs_a_valid_release() {
    for role in [
        KeyRoleV1::ConformanceReportSigning,
        KeyRoleV1::PluginReleaseSigning,
    ] {
        assert_eq!(
            sign_for(role, &standard_release()).err(),
            Some(EvaluatorReleaseErrorV1::Signing(
                KeyRegistryErrorV1::SigningPurposeMismatch
            )),
            "{role:?}"
        );
    }
    let evaluator = KeyRoleV1::ConformanceEvaluatorSigning;
    let invalid = release_with(|release| "1.0".clone_into(&mut release.protocol_version));
    assert_eq!(
        sign_for(evaluator, &invalid).err(),
        Some(EvaluatorReleaseErrorV1::InvalidRelease)
    );
    let longest = format!("1.0.0-{}", "a".repeat(58));
    assert_eq!(longest.len(), 64);
    let at_bound = release_with(|release| release.protocol_version.clone_from(&longest));
    assert!(sign_for(evaluator, &at_bound).is_ok());
    let beyond = release_with(|release| release.protocol_version = format!("{longest}a"));
    assert_eq!(
        sign_for(evaluator, &beyond).err(),
        Some(EvaluatorReleaseErrorV1::InvalidRelease)
    );
}

fn sign_for(
    role: KeyRoleV1,
    release: &EvaluatorReleaseV1,
) -> Result<Vec<u8>, EvaluatorReleaseErrorV1> {
    let (mut registry, material, identity) =
        registered(role, 9).map_err(|_| EvaluatorReleaseErrorV1::StatementShape)?;
    sign_evaluator_release_v1(
        EVALUATOR_BINARY,
        release,
        &mut registry,
        &material,
        identity,
    )
}

#[test]
fn every_verification_step_refuses_in_order() -> TestResult {
    let inputs = Inputs::new()?;
    let envelope = standard_release_envelope()?;
    let refused = |result: TestResult<Result<EvaluatorReleaseV1, EvaluatorReleaseErrorV1>>| {
        result.map(Result::err)
    };

    let oversized = vec![0xff; MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1 + 1];
    assert_eq!(
        refused(verify(&inputs, &oversized, EVALUATOR_BINARY))?,
        Some(EvaluatorReleaseErrorV1::BoundedParse(
            DsseParseErrorV1::Oversized
        ))
    );
    let at_bound = vec![b' '; MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1];
    assert_eq!(
        refused(verify(&inputs, &at_bound, EVALUATOR_BINARY))?,
        Some(EvaluatorReleaseErrorV1::BoundedParse(
            DsseParseErrorV1::Malformed
        ))
    );

    let statement = statement_of(&envelope)?;
    let payload = JsonV1::from_json_value(statement.clone())
        .ok_or("the Statement is JSON")?
        .canonical();
    let foreign_type =
        DsseEnvelopeV1::sign("application/json", payload, &evaluator_key()).to_canonical_json();
    assert_eq!(
        refused(verify(&inputs, &foreign_type, EVALUATOR_BINARY))?,
        Some(EvaluatorReleaseErrorV1::PayloadType)
    );

    let unknown = resigned_by(&statement, &SigningKey::from_bytes(&[6; 32]))?;
    assert_eq!(
        refused(verify(&inputs, &unknown, EVALUATOR_BINARY))?,
        Some(EvaluatorReleaseErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::UnknownRoot
        ))
    );
    let report_key = resigned_by(&statement, &signer())?;
    assert_eq!(
        refused(verify(&inputs, &report_key, EVALUATOR_BINARY))?,
        Some(EvaluatorReleaseErrorV1::KeyAdmission(
            ConformanceKeyRefusalV1::RoleMismatch
        ))
    );

    let text = String::from_utf8(envelope.clone())?;
    let value: Value = serde_json::from_str(&text)?;
    let signature = value["signatures"][0]["sig"].as_str().ok_or("sig")?;
    let mut bytes = base64_decode(signature)?;
    bytes[0] ^= 1;
    let tampered = text.replace(signature, &base64_encode(&bytes));
    assert_eq!(
        refused(verify(&inputs, tampered.as_bytes(), EVALUATOR_BINARY))?,
        Some(EvaluatorReleaseErrorV1::Signature(
            DsseSignatureErrorV1::InvalidSignature
        ))
    );

    assert_eq!(
        refused(verify(&inputs, &envelope, b"another evaluator"))?,
        Some(EvaluatorReleaseErrorV1::SubjectDigest)
    );
    let mut sha_only = statement.clone();
    sha_only["subject"][0]["digest"]["sha256"] = json!(hex(&[1; 32]));
    assert_eq!(
        refused(verify(
            &inputs,
            &resigned_by(&sha_only, &evaluator_key())?,
            EVALUATOR_BINARY
        ))?,
        Some(EvaluatorReleaseErrorV1::SubjectDigest)
    );
    let mut blake3_only = statement;
    blake3_only["subject"][0]["digest"]["blake3"] = json!(hex(&[1; 32]));
    assert_eq!(
        refused(verify(
            &inputs,
            &resigned_by(&blake3_only, &evaluator_key())?,
            EVALUATOR_BINARY
        ))?,
        Some(EvaluatorReleaseErrorV1::SubjectDigest)
    );
    Ok(())
}

fn base64_decode(text: &str) -> TestResult<Vec<u8>> {
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::STANDARD.decode(text)?)
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

type Edit = (&'static str, fn(&mut Value));

/// Re-sign each edited standard statement with the evaluator key and require a shape refusal.
fn assert_shape_refused(edits: &[Edit]) -> TestResult {
    let inputs = Inputs::new()?;
    let statement = statement_of(&standard_release_envelope()?)?;
    for (name, edit) in edits {
        let mut edited = statement.clone();
        edit(&mut edited);
        assert_eq!(
            verify(
                &inputs,
                &resigned_by(&edited, &evaluator_key())?,
                EVALUATOR_BINARY
            )?
            .err(),
            Some(EvaluatorReleaseErrorV1::StatementShape),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn every_statement_structure_violation_is_refused() -> TestResult {
    assert_shape_refused(&[
        ("_type", |value| {
            value["_type"] = json!("other");
        }),
        ("predicateType", |value| {
            value["predicateType"] = json!("https://piglor.com/other");
        }),
        ("schema", |value| {
            value["predicate"]["schema"] = json!("other");
        }),
        ("extra statement key", |value| {
            value["extra"] = json!(1);
        }),
        ("missing statement key", |value| {
            if let Some(object) = value.as_object_mut() {
                drop(object.remove("subject"));
            }
        }),
        ("extra predicate key", |value| {
            value["predicate"]["extra"] = json!(1);
        }),
        ("missing predicate key", |value| {
            if let Some(object) = value["predicate"].as_object_mut() {
                drop(object.remove("evaluator_source_digest"));
            }
        }),
        ("version not semver", |value| {
            value["predicate"]["evaluator_protocol_version"] = json!("1.0");
        }),
        ("version not text", |value| {
            value["predicate"]["evaluator_protocol_version"] = json!(1);
        }),
        ("protocol digest not hex", |value| {
            value["predicate"]["evaluator_protocol_digest"] = json!("zz");
        }),
        ("source digest not hex", |value| {
            value["predicate"]["evaluator_source_digest"] = json!("zz");
        }),
        ("provenance digest not hex", |value| {
            value["predicate"]["build_provenance_digest"] = json!("zz");
        }),
        ("subject name", |value| {
            value["subject"][0]["name"] = json!("other");
        }),
        ("two subjects", |value| {
            let first = value["subject"][0].clone();
            value["subject"] = json!([first.clone(), first]);
        }),
        ("no subject", |value| {
            value["subject"] = json!([]);
        }),
        ("subject not an array", |value| {
            value["subject"] = json!(1);
        }),
        ("subject item key", |value| {
            value["subject"][0]["extra"] = json!(1);
        }),
        ("digest key", |value| {
            value["subject"][0]["digest"]["sha512"] = json!("zz");
        }),
        ("blake3 not hex", |value| {
            value["subject"][0]["digest"]["blake3"] = json!("zz");
        }),
        ("sha256 not hex", |value| {
            value["subject"][0]["digest"]["sha256"] = json!("zz");
        }),
        ("missing subject digest", |value| {
            if let Some(object) = value["subject"][0].as_object_mut() {
                drop(object.remove("digest"));
            }
        }),
        ("missing subject name", |value| {
            if let Some(object) = value["subject"][0].as_object_mut() {
                drop(object.remove("name"));
            }
        }),
        ("missing blake3", |value| {
            if let Some(object) = value["subject"][0]["digest"].as_object_mut() {
                drop(object.remove("blake3"));
            }
        }),
        ("missing sha256", |value| {
            if let Some(object) = value["subject"][0]["digest"].as_object_mut() {
                drop(object.remove("sha256"));
            }
        }),
    ])
}

#[test]
fn every_statement_value_violation_is_refused() -> TestResult {
    assert_shape_refused(&[
        ("uppercase digest", |value| {
            value["predicate"]["evaluator_source_digest"] = json!(hex(&[0xab; 32]).to_uppercase());
        }),
        ("63 hex characters", |value| {
            value["predicate"]["evaluator_source_digest"] = json!("a".repeat(63));
        }),
        ("65 hex characters", |value| {
            value["predicate"]["evaluator_source_digest"] = json!("a".repeat(65));
        }),
        ("63 hex characters in the subject", |value| {
            value["subject"][0]["digest"]["blake3"] = json!("a".repeat(63));
        }),
        ("65 hex characters in the subject", |value| {
            value["subject"][0]["digest"]["sha256"] = json!("a".repeat(65));
        }),
        ("leading zero", |value| {
            value["predicate"]["evaluator_protocol_version"] = json!("01.0.0");
        }),
        ("numeric prerelease with a leading zero", |value| {
            value["predicate"]["evaluator_protocol_version"] = json!("1.0.0-01");
        }),
        ("two build parts", |value| {
            value["predicate"]["evaluator_protocol_version"] = json!("1.0.0+a+b");
        }),
        ("empty build", |value| {
            value["predicate"]["evaluator_protocol_version"] = json!("1.0.0+");
        }),
    ])
}

#[test]
fn a_statement_that_is_not_canonical_json_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    let envelope = standard_release_envelope()?;
    let parsed =
        DsseEnvelopeV1::from_canonical_json(&envelope, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1)?;
    let canonical = String::from_utf8(parsed.payload().to_vec())?;
    let type_member = "\"_type\":\"https://in-toto.io/Statement/v1\"";
    let without_type = canonical
        .strip_prefix(&format!("{{{type_member},"))
        .and_then(|rest| rest.strip_suffix('}'))
        .ok_or("the canonical statement starts with its type")?;
    let sign = |payload: &[u8]| {
        DsseEnvelopeV1::sign(IN_TOTO_PAYLOAD_TYPE_V1, payload.to_vec(), &evaluator_key())
            .to_canonical_json()
    };
    let pretty = serde_json::to_vec_pretty(&statement_of(&envelope)?)?;
    let variants = [
        ("pretty printed", pretty),
        (
            "unsorted keys",
            format!("{{{without_type},{type_member}}}").into_bytes(),
        ),
        (
            "duplicate key",
            format!("{{{type_member},{type_member},{without_type}}}").into_bytes(),
        ),
        (
            "non-minimal escape",
            canonical
                .replace("evaluator-binary", "evaluator\\u002dbinary")
                .into_bytes(),
        ),
        ("trailing newline", format!("{canonical}\n").into_bytes()),
        ("not json", b"not json".to_vec()),
    ];
    for (name, payload) in variants {
        assert_eq!(
            verify(&inputs, &sign(&payload), EVALUATOR_BINARY)?.err(),
            Some(EvaluatorReleaseErrorV1::StatementShape),
            "{name}"
        );
    }
    assert_eq!(
        verify(&inputs, &sign(canonical.as_bytes()), EVALUATOR_BINARY)?,
        Ok(standard_release())
    );
    Ok(())
}

fn publish_with(inputs: &Inputs) -> TestResult<Result<(), Error>> {
    let sandbox = Sandbox::new()?;
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(inputs)?);
    Ok(inputs
        .publish(&mut publisher, sandbox.anchor()?)
        .map(|_published| ()))
}

fn with_release(inputs: &Inputs, release: &EvaluatorReleaseV1) -> TestResult<Inputs> {
    let mut inputs = inputs.clone();
    inputs.evaluator_release = release_envelope(
        EVALUATOR_BINARY,
        release,
        KeyRoleV1::ConformanceEvaluatorSigning,
        9,
    )?;
    Ok(inputs)
}

fn with_minimum(inputs: &Inputs, minimum: &str) -> TestResult<Inputs> {
    let policy = policy_bytes(|policy| {
        minimum.clone_into(&mut policy.minimum_evaluator_protocol_version);
    })?;
    let mut inputs = inputs.clone();
    inputs.pins = pins(&policy, TRUSTED_UTC_SECOND)?;
    inputs.chain = vec![policy];
    Ok(inputs)
}

type Refusal = (&'static str, Inputs, Error);

/// Inputs whose release must be refused when the report is published, with the refusal.
fn release_refusals(inputs: &Inputs) -> TestResult<Vec<Refusal>> {
    Ok(vec![
        (
            "missing",
            Inputs {
                evaluator_release: Vec::new(),
                ..inputs.clone()
            },
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::BoundedParse(
                DsseParseErrorV1::Malformed,
            )),
        ),
        (
            "report signer",
            Inputs {
                evaluator_release: resigned_by(
                    &statement_of(&inputs.evaluator_release)?,
                    &signer(),
                )?,
                ..inputs.clone()
            },
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::KeyAdmission(
                ConformanceKeyRefusalV1::RoleMismatch,
            )),
        ),
        (
            "unknown signer",
            Inputs {
                evaluator_release: resigned_by(
                    &statement_of(&inputs.evaluator_release)?,
                    &SigningKey::from_bytes(&[6; 32]),
                )?,
                ..inputs.clone()
            },
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::KeyAdmission(
                ConformanceKeyRefusalV1::UnknownRoot,
            )),
        ),
        (
            "another evaluator",
            Inputs {
                evaluator_release: release_envelope(
                    b"another evaluator",
                    &standard_release(),
                    KeyRoleV1::ConformanceEvaluatorSigning,
                    9,
                )?,
                ..inputs.clone()
            },
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::SubjectDigest),
        ),
        (
            "protocol digest",
            with_release(
                inputs,
                &release_with(|release| release.protocol_digest = [1; 32]),
            )?,
            Error::EvaluatorReleaseMismatch,
        ),
        (
            "source digest",
            with_release(
                inputs,
                &release_with(|release| release.source_digest = [1; 32]),
            )?,
            Error::EvaluatorReleaseMismatch,
        ),
        (
            "build provenance digest",
            with_release(
                inputs,
                &release_with(|release| release.build_provenance_digest = [1; 32]),
            )?,
            Error::EvaluatorReleaseMismatch,
        ),
        (
            "oversized",
            Inputs {
                evaluator_release: vec![0; MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1 + 1],
                ..inputs.clone()
            },
            Error::InputTooLarge,
        ),
        (
            "at the bound",
            Inputs {
                evaluator_release: vec![b' '; MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1],
                ..inputs.clone()
            },
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::BoundedParse(
                DsseParseErrorV1::Malformed,
            )),
        ),
    ])
}

#[test]
fn a_report_is_published_only_with_an_admitted_release_of_its_evaluator() -> TestResult {
    let inputs = Inputs::new()?;
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let name = *blake3::hash(&inputs.evaluator_release).as_bytes();
    let stored = sandbox
        .path("store")
        .join("objects/evaluator-release")
        .join(hex(&name))
        .join("release.json");
    assert_eq!(fs::read(stored)?, inputs.evaluator_release);
    let verified = publisher.verify_published_report_v1(
        &inputs.report.report_digest,
        inputs.pins,
        sandbox.anchor()?,
    )?;
    assert_eq!(verified.index.evaluator_release_object, name);

    for (name, refused, error) in release_refusals(&inputs)? {
        let empty = Sandbox::new()?;
        let mut publisher = empty.publisher()?;
        let before = tree_snapshot(&empty.path("store"))?;
        let anchor = empty.anchor()?;
        assert_eq!(
            refused.publish(&mut publisher, anchor).err(),
            Some(error),
            "{name}"
        );
        assert_eq!(tree_snapshot(&empty.path("store"))?, before, "{name}");
    }
    Ok(())
}

#[test]
fn the_protocol_version_must_not_be_below_the_policy_minimum() -> TestResult {
    let base = Inputs::new()?;
    let cases = [
        ("1.2.3", "1.2.2", false),
        ("1.2.3", "1.2.3", true),
        ("1.2.3", "1.2.4", true),
        ("1.2.3", "1.3.0", true),
        ("1.2.3", "2.0.0", true),
        ("1.2.3", "1.10.0", true),
        ("1.2.3", "1.2.3-rc.1", false),
        ("1.2.3-rc.1", "1.2.3", true),
        ("2.0.0", "1.99.99", false),
        ("1.2.3+build.1", "1.2.3", true),
        ("1.2.3", "1.2.3+build.1", true),
        ("1.2.3+build.1", "1.2.3+build.2", true),
        ("1.2.3+build.2", "1.2.3+build.1", true),
        ("1.0.0-alpha+b", "1.0.0-alpha.1", true),
        ("1.0.0-alpha.1", "1.0.0-alpha+b", false),
        ("1.0.0-rc.1", "1.0.0-rc.1", true),
        ("1.0.0-rc.10", "1.0.0-rc.2", false),
        ("1.0.0-rc.2", "1.0.0-rc.10", true),
        ("1.0.0-rc.a", "1.0.0-rc.1", false),
        ("1.0.0-rc.1", "1.0.0-rc.a", true),
        ("1.0.0-rc.1", "1.0.0-rc", false),
        ("1.0.0-rc", "1.0.0-rc.1", true),
    ];
    for (minimum, version, accepted) in cases {
        let inputs = with_release(
            &with_minimum(&base, minimum)?,
            &release_with(|release| version.clone_into(&mut release.protocol_version)),
        )?;
        let result = publish_with(&inputs)?;
        let expected = if accepted {
            Ok(())
        } else {
            Err(Error::EvaluatorProtocolBelowMinimum)
        };
        assert_eq!(result, expected, "minimum {minimum}, version {version}");
    }
    Ok(())
}

fn rewrite_index(
    sandbox: &Sandbox,
    inputs: &Inputs,
    edit: impl FnOnce(&mut ConformancePublicationIndexV1),
) -> TestResult {
    let path = sandbox
        .path("store")
        .join("reports")
        .join(hex(&inputs.report.report_digest))
        .join("index.cpi1");
    let mut index = ConformancePublicationIndexV1::from_canonical_cbor(&fs::read(&path)?)?;
    edit(&mut index);
    index.record_digest = index.computed_record_digest();
    fs::write(path, index.to_canonical_cbor()?)?;
    let inserts = BTreeMap::from([(
        manifest_key(1, 0, &inputs.report.report_digest),
        index.record_digest,
    )]);
    forge_checkpoint(&sandbox.path("store"), inputs, &inserts, &BTreeSet::new())?;
    Ok(())
}

const fn release_object(name: [u8; 32]) -> PublishedObjectV1 {
    PublishedObjectV1 {
        kind: PublishedObjectKindV1::EvaluatorRelease,
        name,
    }
}

#[test]
fn verification_rechecks_the_stored_release() -> TestResult {
    let inputs = Inputs::new()?;
    let name = *blake3::hash(&inputs.evaluator_release).as_bytes();
    let object_dir = |sandbox: &Sandbox| {
        sandbox
            .path("store")
            .join("objects/evaluator-release")
            .join(hex(&name))
    };

    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let file = object_dir(&sandbox).join("release.json");
    let mut flipped = fs::read(&file)?;
    flipped[0] ^= 1;
    fs::write(&file, flipped)?;
    assert_eq!(
        publisher
            .verify_published_report_v1(
                &inputs.report.report_digest,
                inputs.pins,
                sandbox.anchor()?
            )
            .err(),
        Some(Error::ObjectDigestMismatch(StoreEntryV1::Object(
            release_object(name)
        )))
    );
    fs::remove_dir_all(object_dir(&sandbox))?;
    assert_eq!(
        publisher
            .verify_published_report_v1(
                &inputs.report.report_digest,
                inputs.pins,
                sandbox.anchor()?
            )
            .err(),
        Some(Error::ObjectMissing(StoreEntryV1::Object(release_object(
            name
        ))))
    );

    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    // The publication policy's minimum and evaluator roots apply, not newer ones.
    let newer: [fn(&mut ConformanceTrustPolicyV1); 2] = [
        |policy| "1.0.1".clone_into(&mut policy.minimum_evaluator_protocol_version),
        |policy| policy.evaluator_release_roots.clear(),
    ];
    for edit in newer {
        let newer = with_newer_trust(&inputs, edit)?;
        let anchor = sandbox.anchor()?;
        assert!(newer
            .with_bundle(|trust| {
                publisher.verify_published_report_with_trust_v1(
                    &inputs.report.report_digest,
                    trust,
                    anchor,
                )
            })
            .is_ok());
    }
    Ok(())
}

/// Replace the release a published report names by `release` without any check.
fn forge_release(sandbox: &Sandbox, inputs: &Inputs, release: &[u8]) -> TestResult {
    let other = *blake3::hash(release).as_bytes();
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    store.create(&StoreEntryV1::Object(release_object(other)), release)?;
    rewrite_index(sandbox, inputs, |index| {
        index.evaluator_release_object = other;
    })
}

#[test]
fn a_forged_index_naming_another_release_is_refused_on_verification() -> TestResult {
    let inputs = Inputs::new()?;
    let digest = |edit: fn(&mut EvaluatorReleaseV1)| -> TestResult<Vec<u8>> {
        Ok(with_release(&inputs, &release_with(edit))?.evaluator_release)
    };
    let statement = statement_of(&inputs.evaluator_release)?;
    let cases = [
        (
            digest(|release| release.protocol_digest = [1; 32])?,
            Error::EvaluatorReleaseMismatch,
        ),
        (
            digest(|release| release.source_digest = [1; 32])?,
            Error::EvaluatorReleaseMismatch,
        ),
        (
            digest(|release| release.build_provenance_digest = [1; 32])?,
            Error::EvaluatorReleaseMismatch,
        ),
        (
            release_envelope(
                b"another evaluator",
                &standard_release(),
                KeyRoleV1::ConformanceEvaluatorSigning,
                9,
            )?,
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::SubjectDigest),
        ),
        (
            resigned_by(&statement, &signer())?,
            Error::EvaluatorRelease(EvaluatorReleaseErrorV1::KeyAdmission(
                ConformanceKeyRefusalV1::RoleMismatch,
            )),
        ),
    ];
    for (release, error) in cases {
        let sandbox = Sandbox::new()?;
        let mut publisher = sandbox.publisher()?;
        inputs.publish(&mut publisher, sandbox.anchor()?)?;
        forge_release(&sandbox, &inputs, &release)?;
        assert_eq!(
            publisher
                .verify_published_report_v1(
                    &inputs.report.report_digest,
                    inputs.pins,
                    sandbox.anchor()?
                )
                .err(),
            Some(error)
        );
    }
    Ok(())
}

#[test]
fn a_stale_or_rolled_back_trust_refuses_the_release_and_the_report() -> TestResult {
    let inputs = Inputs::new()?;
    let envelope = &inputs.evaluator_release;
    let stale = pins(&inputs.chain[0], TRUSTED_UTC_SECOND + 1)?;
    let mut unpinned = inputs.pins;
    unpinned.anchor.epoch += 1;
    for (name, pins, refusal) in [
        ("stale", stale, ConformanceKeyRefusalV1::SnapshotStale),
        ("rolled back", unpinned, ConformanceKeyRefusalV1::RolledBack),
    ] {
        let trust = inputs.with_bundle(|bundle| {
            ConformanceTrustAdmissionV1::from_chain_v1(
                bundle.policy_chain,
                bundle.trust_policy_snapshots,
                &recorded_nodes(),
                &pins.operator_public_key,
                pins.anchor,
                pins.trusted_utc_second,
            )
        })?;
        assert_eq!(
            verify_evaluator_release_v1(envelope, &trust, EVALUATOR_BINARY).err(),
            Some(EvaluatorReleaseErrorV1::KeyAdmission(refusal)),
            "{name}"
        );
        let sandbox = Sandbox::new()?;
        let mut publisher = sandbox.publisher()?;
        inputs.publish(&mut publisher, sandbox.anchor()?)?;
        assert_eq!(
            publisher
                .verify_published_report_v1(&inputs.report.report_digest, pins, sandbox.anchor()?)
                .err(),
            Some(Error::HistoryCheckpointSignerNotAdmitted(refusal)),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn republishing_is_a_no_op_and_another_release_conflicts_at_the_index() -> TestResult {
    let inputs = Inputs::new()?;
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        inputs.publish(&mut publisher, sandbox.anchor()?)?.outcome,
        PublicationOutcomeV1::AlreadyPublished
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);

    let newer = with_release(
        &inputs,
        &release_with(|release| "1.0.1".clone_into(&mut release.protocol_version)),
    )?;
    assert_eq!(
        newer.publish(&mut publisher, sandbox.anchor()?).err(),
        Some(Error::DigestConflict(StoreEntryV1::ReportIndex(
            inputs.report.report_digest
        )))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn a_stored_release_of_another_length_conflicts_on_republication() -> TestResult {
    let inputs = Inputs::new()?;
    let name = *blake3::hash(&inputs.evaluator_release).as_bytes();
    let release = &inputs.evaluator_release;
    let mut flipped = release.clone();
    flipped[0] ^= 1;
    for (label, altered) in [
        ("one longer", [release.clone(), vec![b' ']].concat()),
        ("two longer", [release.clone(), vec![b' '; 2]].concat()),
        ("shorter", release[..release.len() - 1].to_vec()),
        ("same length", flipped),
    ] {
        let sandbox = Sandbox::new()?;
        let mut publisher = sandbox.publisher()?;
        inputs.publish(&mut publisher, sandbox.anchor()?)?;
        fs::write(
            sandbox
                .path("store/objects/evaluator-release")
                .join(hex(&name))
                .join("release.json"),
            altered,
        )?;
        let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
        assert_eq!(
            other.publish(&mut publisher, sandbox.anchor()?).err(),
            Some(Error::DigestConflict(StoreEntryV1::Object(release_object(
                name
            )))),
            "{label}"
        );
    }
    Ok(())
}

/// The inputs with a newer CTP1 policy after the pinned one, edited by `edit`.
fn with_newer_trust(
    inputs: &Inputs,
    edit: impl FnOnce(&mut pos_conformance::ConformanceTrustPolicyV1),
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

#[test]
fn a_revoked_evaluator_release_key_is_not_admitted() -> TestResult {
    let inputs = Inputs::new()?;
    let revoked = key_id_v1(&evaluator_key().verifying_key());
    let newer = with_newer_trust(&inputs, |policy| {
        policy.revocation_set_root = revoke(&[(ConformanceRevocationKindV1::KeyId, revoked)]);
    })?;
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let anchor = sandbox.anchor()?;
    assert_eq!(
        newer.with_bundle(|trust| {
            publisher
                .verify_published_report_with_trust_v1(&inputs.report.report_digest, trust, anchor)
                .err()
        }),
        Some(Error::EvaluatorRelease(
            EvaluatorReleaseErrorV1::KeyAdmission(ConformanceKeyRefusalV1::Revoked)
        ))
    );
    Ok(())
}

/// Inputs whose report and release commit to `provenance`.
fn committing_to(provenance: Vec<u8>) -> TestResult<Inputs> {
    let digest = *blake3::hash(&provenance).as_bytes();
    let mut inputs = with_release(
        &Inputs::build(LIMITATIONS, 7, |report| {
            report.evaluator_build_provenance_digest = digest;
        })?,
        &release_with(|release| release.build_provenance_digest = digest),
    )?;
    inputs.build_provenance = provenance;
    Ok(inputs)
}

#[test]
fn a_report_is_published_only_with_the_provenance_of_its_evaluator() -> TestResult {
    let standard = String::from_utf8(build_provenance())?;
    let refused = Some(Error::BuildProvenanceMismatch);

    let mut other = Inputs::new()?;
    other.build_provenance = standard.replace("\"abc\"", "\"abd\"").into_bytes();
    assert_eq!(publish_with(&other)?.err(), refused, "another digest");

    let blake3_digest = hex(blake3::hash(EVALUATOR_BINARY).as_bytes());
    let sha256_digest = hex(&Sha256::digest(EVALUATOR_BINARY).into());
    let cases = [
        (
            "another blake3",
            standard.replace(&blake3_digest, &hex(&[1; 32])),
        ),
        (
            "another sha256",
            standard.replace(&sha256_digest, &hex(&[1; 32])),
        ),
        (
            "a missing member",
            standard.replace("\"commit\":\"abc\",", ""),
        ),
        (
            "an empty member",
            standard.replace("\"commit\":\"abc\"", "\"commit\":\"\""),
        ),
        (
            "a member that is no string",
            standard.replace("\"run_id\":\"2\"", "\"run_id\":2"),
        ),
        ("not canonical", format!("{standard}\n")),
    ];
    for (name, provenance) in cases {
        let inputs = committing_to(provenance.into_bytes())?;
        assert_eq!(publish_with(&inputs)?.err(), refused, "{name}");
    }
    let renamed = committing_to(standard.replace("\"abc\"", "\"abd\"").into_bytes())?;
    assert_eq!(publish_with(&renamed)?, Ok(()));
    Ok(())
}

#[test]
fn the_stored_provenance_is_checked_on_verification() -> TestResult {
    let inputs = Inputs::new()?;
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let report = inputs.report.report_digest;
    let name = *blake3::hash(&inputs.build_provenance).as_bytes();
    let other = *blake3::hash(b"other").as_bytes();
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let object = |name| {
        StoreEntryV1::Object(PublishedObjectV1 {
            kind: PublishedObjectKindV1::BuildProvenance,
            name,
        })
    };
    assert_eq!(
        store.read(&object(name), 1 << 16)?,
        Some(build_provenance())
    );
    store.create(&object(other), b"other")?;
    rewrite_index(&sandbox, &inputs, |index| {
        index.build_provenance_object = other;
    })?;
    assert_eq!(
        publisher
            .verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)
            .err(),
        Some(Error::BuildProvenanceMismatch)
    );
    Ok(())
}

#[test]
fn a_provenance_at_its_size_bound_is_published_and_verified() -> TestResult {
    let standard = String::from_utf8(build_provenance())?;
    let padding = MAX_BUILD_PROVENANCE_BYTES_V1 - standard.len();
    let commit = format!("abc{}", "a".repeat(padding));
    let provenance = standard.replace("\"abc\"", &format!("\"{commit}\""));
    assert_eq!(provenance.len(), MAX_BUILD_PROVENANCE_BYTES_V1);
    let inputs = committing_to(provenance.into_bytes())?;
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let report = inputs.report.report_digest;
    publisher.verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)?;
    Ok(())
}
