//! The client corpus: its family records, its adapter, and the CNR1 that the script makes of
//! the kept transcripts of a client, through the program.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ciborium::value::Value;
use pos_reference::client_family::{
    client_family_executor_v1, client_family_record_v1, ClientFamilyAdapterV1, CLIENT_CAPABILITY,
    CLIENT_FAMILIES, CLIENT_PROVIDER_ID,
};
use pos_reference::client_transcript::{GatewayContractV1, TranscriptSetupErrorV1};
use pos_reference::evaluator::{
    AdapterError, AttemptArtifact, AttemptTransportCaps, CaseAttempt, SubjectAdapter, SubjectResult,
};
use pos_reference::evaluator_domain::{ClaimLayer, ExecutionMode, FixtureFamily};
use pos_reference::evaluator_protocol::SubjectAdapterKind;
use pos_reference::profile::DeterministicBudget;
use serde_json::{json, Value as Json};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const CONTRACT: &[u8] = include_bytes!("../../../contracts/gateway/v1/openapi.json");
const TRANSCRIPT: &[u8] = include_bytes!("vectors/client_transcript/transcript.json");
const RULES: &[u8] = include_bytes!("vectors/client_transcript/rules.json");
const OUTCOME: &[u8] = include_bytes!("vectors/client_transcript/outcome.cbor");
const DECLARATION: &[u8] =
    include_bytes!("../../../docs/conformance/client-independence-declaration.md");
const AUDIT: &[u8] = include_bytes!("../../../docs/conformance/client-shared-code-audit.md");
const CASES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/client-conformance"
);
const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts");
const PAYLOAD_FORMAT: &str = "pigloros.client-family-payload.v1";
const PROGRAM: &str = env!("CARGO_BIN_EXE_pos-reference-client-cnr1");
const DIGEST: [u8; 32] = [7; 32];

/// A run of the script over a tree whose reviews hold a test record of the command-line
/// client's present files.
const REVIEWED_RUN: &str = r#"
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import client_cnr1, client_identity
root = Path(sys.argv[2])
for entry in client_identity.RECORDING:
    path = root / entry
    if (client_identity.ROOT / entry).is_dir():
        path = path / "stand-in"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text("{}")
source = client_identity.identity("command-line", None, root)["source_digest"]
review = {"reviewer": "a test reviewer", "reviewer_id": "test/reviewer", "date": "a day",
          "cases_digest": client_identity.case_files_digest(root),
          "clients": {"command-line": source}}
(root / client_identity.REVIEWS).write_text(json.dumps({"reviews": [review]}))
sys.exit(client_cnr1.main(sys.argv[3:], root))
"#;

fn cases() -> PathBuf {
    PathBuf::from(CASES)
}

fn cbor(value: &Value) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (text(key), value))
            .collect(),
    )
}

/// A family payload whose cases each have the rules given.
fn payload(
    format: &str,
    family: &str,
    contract_digest: Value,
    case_rules: &[(&str, Value)],
) -> TestResult<Vec<u8>> {
    let cases = case_rules
        .iter()
        .map(|(id, rules)| map(vec![("id", text(id)), ("rules", rules.clone())]))
        .collect();
    cbor(&map(vec![
        ("format", text(format)),
        ("family", text(family)),
        ("contract_digest", contract_digest),
        ("cases", Value::Array(cases)),
    ]))
}

fn pinned() -> TestResult<Value> {
    let digest = GatewayContractV1::parse(CONTRACT)
        .map_err(TranscriptSetupErrorV1::code)?
        .digest();
    Ok(Value::Bytes(digest.to_vec()))
}

/// The rules that the vector transcript keeps to.
fn kept_rules() -> TestResult<Value> {
    let rules: Json = serde_json::from_slice(RULES)?;
    Ok(Value::serialized(&rules)?)
}

/// Rules that the vector transcript breaks: it dropped an answer that they do not name.
fn broken_rules() -> TestResult<Value> {
    let mut rules: Json = serde_json::from_slice(RULES)?;
    rules["lost_answers"] = json!([]);
    Ok(Value::serialized(&rules)?)
}

fn attempt(payload: Vec<u8>) -> CaseAttempt {
    let empty = AttemptArtifact {
        digest: [0; 32],
        bytes: Vec::new(),
    };
    CaseAttempt {
        case_id: "a-case".to_owned(),
        claim_layer: ClaimLayer::GatewayClientConformance,
        family: FixtureFamily::Positive,
        mode: ExecutionMode::Local,
        fixture_digest: [0; 32],
        schema: empty.clone(),
        payload: AttemptArtifact {
            digest: [0; 32],
            bytes: payload,
        },
        auxiliary: vec![empty],
        budget: DeterministicBudget {
            memory_bytes: 1,
            cpu_fuel: 1,
            host_calls: 1,
            event_count: 1,
            output_bytes: 1,
            storage_bytes: 1,
            execution_steps: 1,
            simulation_time_ns: 1,
        },
        watchdog_ms: 1,
        network_allowed: false,
        capability_ids: Vec::new(),
        transport_caps: AttemptTransportCaps {
            max_member_bytes: 1,
            max_attempt_bytes: 1,
        },
    }
}

/// The record the adapter observes of a payload, with the transcripts of the named cases; an
/// empty name list keeps none.
fn observed(payload: Vec<u8>, transcripts: &[(&str, &[u8])]) -> TestResult<Option<Vec<u8>>> {
    let contract = GatewayContractV1::parse(CONTRACT).map_err(TranscriptSetupErrorV1::code)?;
    let transcripts: BTreeMap<String, Vec<u8>> = transcripts
        .iter()
        .map(|(case, bytes)| ((*case).to_owned(), bytes.to_vec()))
        .collect();
    let mut adapter = ClientFamilyAdapterV1 {
        contract: &contract,
        implementation_digest: DIGEST,
        transcripts: &transcripts,
    };
    assert_eq!(adapter.kind(), SubjectAdapterKind::ExportedArtifact);
    assert_eq!(adapter.subject_artifact_digest(), DIGEST);
    match adapter.execute(&attempt(payload)) {
        Ok(observation) => {
            let SubjectResult::Output(record) = observation.result else {
                return Err("the adapter observes an output".into());
            };
            assert_eq!(observation.usage.output_bytes, record.len() as u64);
            Ok(Some(record))
        }
        Err(AdapterError::Unavailable) => Ok(None),
        Err(other) => Err(format!("{other:?}").into()),
    }
}

fn record(family: &str, outcomes: &[(&str, &[u8])]) -> TestResult<Vec<u8>> {
    client_family_record_v1(family, outcomes).ok_or_else(|| "an outcome is not CBOR".into())
}

fn rejected(code: &str) -> TestResult<Vec<u8>> {
    cbor(&map(vec![("rejected", text(code))]))
}

#[test]
fn a_family_record_is_the_one_the_generator_wrote() -> TestResult {
    let families: [(&str, &[&str]); 6] = [
        ("denied", &["denied", "revoked"]),
        ("malformed", &[]),
        ("resource-exhaustion", &[]),
        (
            "deletion-redaction",
            &[
                "erased",
                "incomplete-fork",
                "missing-artifact",
                "missing-artifact-replay",
            ],
        ),
        ("downgrade", &["unsupported-version"]),
        ("independent-evaluation", &[]),
    ];
    for (family, ids) in families {
        let mut outcomes = Vec::new();
        for id in ids {
            outcomes.push((*id, fs::read(cases().join(id).join("outcome.cbor"))?));
        }
        let outcomes: Vec<_> = outcomes
            .iter()
            .map(|(id, outcome)| (*id, outcome.as_slice()))
            .collect();
        let written = cases().join(format!("families/{family}.record.cbor"));
        assert_eq!(record(family, &outcomes)?, fs::read(written)?, "{family}");
    }
    assert_eq!(client_family_record_v1("positive", &[("a", b"")]), None);
    Ok(())
}

#[test]
fn the_executor_declares_the_provider_and_the_seven_schemas() -> TestResult {
    let executor = client_family_executor_v1(DIGEST);
    assert_eq!(executor.provider.provider_id, CLIENT_PROVIDER_ID);
    assert_eq!(executor.provider.contract_version, "1.0.0");
    assert_eq!(
        (executor.provider.abi_major, executor.provider.abi_minor),
        (1, 0)
    );
    assert_eq!(
        executor.subject_adapter,
        SubjectAdapterKind::ExportedArtifact
    );
    assert_eq!(executor.implementation_digest, DIGEST);
    assert_eq!(executor.capability_ids, [CLIENT_CAPABILITY]);
    for (family, digest) in CLIENT_FAMILIES.iter().zip(executor.schema_digests) {
        let schema = fs::read(cases().join(format!("families/{family}.schema.json")))?;
        assert_eq!(digest, *blake3::hash(&schema).as_bytes(), "{family}");
    }
    Ok(())
}

#[test]
fn a_family_is_judged_case_by_case() -> TestResult {
    let two = |second: Value| -> TestResult<Vec<u8>> {
        let rules = [("one", kept_rules()?), ("two", second)];
        payload(PAYLOAD_FORMAT, "denied", pinned()?, &rules)
    };
    let both: [(&str, &[u8]); 2] = [("one", TRANSCRIPT), ("two", TRANSCRIPT)];
    let first: [(&str, &[u8]); 1] = [("one", TRANSCRIPT)];
    let second: [(&str, &[u8]); 1] = [("two", TRANSCRIPT)];
    let cut: [(&str, &[u8]); 2] = [("one", TRANSCRIPT), ("two", b"{")];
    let passed = record("denied", &[("one", OUTCOME), ("two", OUTCOME)])?;
    assert_eq!(observed(two(kept_rules()?)?, &both)?, Some(passed));
    let lost = rejected("lost-answer-mismatch")?;
    let failed = record("denied", &[("one", OUTCOME), ("two", &lost)])?;
    assert_eq!(observed(two(broken_rules()?)?, &both)?, Some(failed));
    // A broken rule fails the family although another case was not run.
    let failed = record("denied", &[("two", &lost)])?;
    assert_eq!(observed(two(broken_rules()?)?, &second)?, Some(failed));
    assert_eq!(observed(two(kept_rules()?)?, &first)?, None);
    assert_eq!(observed(two(kept_rules()?)?, &cut)?, None);
    // Rules that cannot be read leave their case unexecuted.
    let unreadable = Value::Map(vec![(Value::Integer(1.into()), Value::Null)]);
    assert_eq!(observed(two(unreadable)?, &both)?, None);
    assert_eq!(observed(two(map(Vec::new()))?, &both)?, None);
    Ok(())
}

#[test]
fn a_payload_that_is_not_of_this_corpus_is_not_executed() -> TestResult {
    let kept: [(&str, &[u8]); 1] = [("one", TRANSCRIPT)];
    let broken = [("one", broken_rules()?)];
    for (format, digest, rules) in [
        ("another-format", pinned()?, &broken[..]),
        (PAYLOAD_FORMAT, Value::Bytes(vec![0; 32]), &broken[..]),
        (PAYLOAD_FORMAT, text("a digest"), &broken[..]),
        (PAYLOAD_FORMAT, pinned()?, &[]),
    ] {
        let payload = payload(format, "denied", digest, rules)?;
        assert_eq!(observed(payload, &kept)?, None);
    }
    assert_eq!(observed(b"{".to_vec(), &kept)?, None);
    Ok(())
}

#[test]
fn the_generated_payloads_name_the_pinned_contract_and_readable_rules() -> TestResult {
    for (family, ids) in [
        ("positive", &["main-path", "lost-answer"][..]),
        ("denied", &["denied", "revoked"]),
        (
            "deletion-redaction",
            &[
                "erased",
                "incomplete-fork",
                "missing-artifact",
                "missing-artifact-replay",
            ],
        ),
        ("downgrade", &["unsupported-version"]),
        ("malformed", &[]),
    ] {
        let payload = fs::read(cases().join(format!("families/{family}.payload.cbor")))?;
        // The vector transcript is not of these cases: a case whose rules were read fails,
        // even when it is the only one that has a transcript.
        for id in ids {
            let kept = [(*id, TRANSCRIPT)];
            assert!(observed(payload.clone(), &kept)?.is_some(), "{family} {id}");
        }
        assert_eq!(observed(payload, &[])?, None, "{family}");
    }
    Ok(())
}

fn write(path: &Path, content: &[u8]) -> TestResult {
    fs::create_dir_all(path.parent().ok_or("a file has a folder")?)?;
    fs::write(path, content)?;
    Ok(())
}

/// A tree with a client, the contract, the generated family files and the independence files.
///
/// The positive and denied families are replaced by ones that the vector transcript passes.
fn tree(root: &Path) -> TestResult {
    write(&root.join("clients/clean-room-cli/pigloros.py"), b"start")?;
    write(
        &root.join("clients/clean-room-cli/pigloros_client/a.py"),
        b"a",
    )?;
    for (file, content) in [
        ("contracts/gateway/v1/openapi.json", CONTRACT),
        (
            "docs/conformance/client-independence-declaration.md",
            DECLARATION,
        ),
        ("docs/conformance/client-shared-code-audit.md", AUDIT),
    ] {
        write(&root.join(file), content)?;
    }
    let families = root.join("fixtures/client-conformance/families");
    for entry in fs::read_dir(cases().join("families"))? {
        let entry = entry?;
        write(&families.join(entry.file_name()), &fs::read(entry.path())?)?;
    }
    write(
        &root.join("fixtures/client-conformance/lost-answer/outcome.cbor"),
        OUTCOME,
    )?;
    let positive = [("main-path", kept_rules()?), ("lost-answer", kept_rules()?)];
    write(
        &families.join("positive.payload.cbor"),
        &payload(PAYLOAD_FORMAT, "positive", pinned()?, &positive)?,
    )?;
    write(
        &families.join("denied.payload.cbor"),
        &payload(
            PAYLOAD_FORMAT,
            "denied",
            pinned()?,
            &[("denied", kept_rules()?)],
        )?,
    )?;
    write(
        &families.join("denied.record.cbor"),
        &record("denied", &[("denied", OUTCOME)])?,
    )
}

/// The transcripts that the tests of one run keep: the positive and denied cases in both
/// modes, and the unsupported version, which the vector transcript fails.
fn transcripts(folder: &Path) -> TestResult {
    for mode in ["local", "air-gapped"] {
        write(
            &folder.join(format!("{mode}.main-path.expected.cbor")),
            OUTCOME,
        )?;
        for case in ["main-path", "lost-answer", "denied", "unsupported-version"] {
            let name = format!("command-line.{mode}.{case}.transcript.json");
            write(&folder.join(name), TRANSCRIPT)?;
        }
    }
    // A folder of a transcript's name cannot be read, so its case is not executed.
    fs::create_dir_all(folder.join("command-line.local.erased.transcript.json"))?;
    Ok(())
}

#[test]
fn a_reviewed_client_gets_one_cnr1_for_each_mode() -> TestResult {
    let folder = tempfile::tempdir()?;
    let root = folder.path().join("tree");
    let kept = folder.path().join("transcripts");
    let output = folder.path().join("reports");
    tree(&root)?;
    transcripts(&kept)?;
    let ran = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .args(["-c", REVIEWED_RUN])
        .arg(SCRIPTS)
        .arg(&root)
        .arg("--program")
        .arg(PROGRAM)
        .arg("--transcripts")
        .arg(&kept)
        .arg("--output")
        .arg(&output)
        .args(["--client", "command-line"])
        .output()?;
    let said = String::from_utf8(ran.stdout)?;
    // A mandatory family did not pass, which the script reports after writing the CNR1s.
    assert_eq!(ran.status.code(), Some(1), "{said}");
    for (line, mode) in said.lines().zip(["local", "air-gapped"]) {
        let (name, report) = line.split_once(": ").ok_or_else(|| said.clone())?;
        assert_eq!(name, format!("command-line {mode}"));
        let report: Json = serde_json::from_str(report).map_err(|_| said.clone())?;
        let positive = format!("client-conformance-positive-{mode}");
        let mut expected = serde_json::Map::new();
        expected.insert(positive, json!("pass"));
        for (family, outcome) in [
            ("denied", "pass"),
            ("malformed", "unavailable"),
            ("resource-exhaustion", "unavailable"),
            ("deletion-redaction", "unavailable"),
            ("downgrade", "fail"),
            ("independent-evaluation", "unavailable"),
        ] {
            expected.insert(format!("client-conformance-{family}"), json!(outcome));
        }
        assert_eq!(report["cases"], Json::Object(expected), "{said}");
        let mut failed: Vec<&str> = report["failed"]
            .as_array()
            .ok_or("no failed list")?
            .iter()
            .filter_map(Json::as_str)
            .collect();
        failed.sort_unstable();
        assert_eq!(
            failed,
            [
                "client-conformance-deletion-redaction",
                "client-conformance-downgrade"
            ]
        );
        for suffix in [
            "cnr1.cbor",
            "request.cbor",
            "bundle.cfb1",
            "trust-policy.tps1",
        ] {
            let file = output.join(format!("command-line.{mode}.{suffix}"));
            assert!(fs::metadata(file)?.len() > 0);
        }
    }
    assert_eq!(said.lines().count(), 2, "{said}");
    Ok(())
}

#[test]
fn the_program_says_why_it_made_no_report() -> TestResult {
    let ran = Command::new(PROGRAM).output()?;
    assert_eq!(ran.status.code(), Some(1));
    assert!(String::from_utf8(ran.stdout)?.starts_with("error arguments"));
    Ok(())
}
