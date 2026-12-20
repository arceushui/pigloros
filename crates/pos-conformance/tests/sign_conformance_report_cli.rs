#![cfg(target_os = "linux")]
//! Process tests of the `sign-conformance-report` command line.

pub mod support;

use pos_conformance::draft_trust_policy_snapshot_bytes_v1;
use pos_core::KeyRoleV1;
use std::ffi::OsStr;
use std::fs;
use std::process::Command;
use support::publication_fixture::{
    fixture, hex, policy_bytes, release_envelope, signer_key_id, standard_release, Inputs, Sandbox,
    EVALUATOR_BINARY, VALID_THROUGH,
};
use support::TestResult;

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run<S: AsRef<OsStr>>(arguments: &[S]) -> TestResult<Run> {
    let output = Command::new(env!("CARGO_BIN_EXE_sign-conformance-report"))
        .args(arguments)
        .output()?;
    Ok(Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
    })
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

fn seed_text(seed: u8) -> String {
    format!("{}\n", hex(&[seed; 32]))
}

/// A sandbox holding the inputs of the standard report as files and the seed files 7 to 9 and
/// 15.
struct Files {
    sandbox: Sandbox,
    inputs: Inputs,
}

impl Files {
    fn new() -> TestResult<Self> {
        let sandbox = Sandbox::new()?;
        let inputs = Inputs::new()?;
        let files: [(&str, &[u8]); 5] = [
            ("report.cnr1", &inputs.cnr1),
            ("subject.bin", &inputs.subject),
            ("profile.cpf1", &inputs.profile),
            ("bundle.cfb1", &inputs.fixture_bundle),
            ("evaluator.bin", &inputs.evaluator),
        ];
        for (name, bytes) in files {
            fs::write(sandbox.path(name), bytes)?;
        }
        for seed in [7, 8, 9, 15] {
            fs::write(sandbox.path(&format!("seed{seed}")), seed_text(seed))?;
        }
        Ok(Self { sandbox, inputs })
    }

    fn file(&self, name: &str) -> String {
        self.sandbox.path(name).to_string_lossy().into_owned()
    }

    fn written(&self, name: &str) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.sandbox.path(name))?)
    }

    fn report_arguments(&self, key: &str, out: &str) -> Vec<String> {
        let mut arguments = strings(&["report"]);
        for (flag, name) in [
            ("--cnr1", "report.cnr1"),
            ("--subject", "subject.bin"),
            ("--profile", "profile.cpf1"),
            ("--fixture-bundle", "bundle.cfb1"),
            ("--evaluator", "evaluator.bin"),
            ("--key", key),
            ("--out", out),
        ] {
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments
    }

    fn release_arguments(&self, out: &str) -> Vec<String> {
        let mut arguments = strings(&[
            "evaluator-release",
            "--protocol-digest",
            &hex(&[9; 32]),
            "--protocol-version",
            "1.0.0",
            "--source-digest",
            &hex(&[7; 32]),
            "--provenance-digest",
            &hex(&[17; 32]),
        ]);
        for (flag, name) in [
            ("--evaluator", "evaluator.bin"),
            ("--key", "seed9"),
            ("--out", out),
        ] {
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments
    }

    fn policy_arguments(&self, out: &str) -> Vec<String> {
        let mut arguments = strings(&[
            "trust-policy",
            "--policy-id",
            "conformance-trust",
            "--minimum-protocol-version",
            "1.0.0",
            "--valid-through",
            VALID_THROUGH,
        ]);
        for (flag, name) in [
            ("--report-key", "seed8"),
            ("--report-key", "seed7"),
            ("--evaluator-key", "seed9"),
            ("--operator-key", "seed15"),
            ("--snapshot", "snapshot.tps1"),
            ("--out", out),
        ] {
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments
    }
}

fn refused(run: &Run, code: i32, stderr: &str) {
    assert_eq!(run.code, Some(code));
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, stderr);
}

#[test]
fn a_report_is_signed_byte_for_byte_like_the_library_signs_it() -> TestResult {
    let files = Files::new()?;
    let result = run(&files.report_arguments("seed7", "envelope.json"))?;
    assert_eq!(result.code, Some(0));
    assert_eq!(result.stdout, format!("signed {}\n", hex(&signer_key_id())));
    assert_eq!(result.stderr, "");
    assert_eq!(files.written("envelope.json")?, files.inputs.envelope);
    Ok(())
}

#[test]
fn a_diagnostics_digest_is_bound_into_the_statement() -> TestResult {
    let files = Files::new()?;
    let mut arguments = files.report_arguments("seed7", "envelope.json");
    arguments.extend(strings(&["--diagnostics-digest", &hex(&[21; 32])]));
    assert_eq!(run(&arguments)?.code, Some(0));
    let with_digest = files.written("envelope.json")?;
    assert_ne!(with_digest, files.inputs.envelope);
    let mut bad = files.report_arguments("seed7", "other.json");
    bad.extend(strings(&["--diagnostics-digest", "zz"]));
    refused(
        &run(&bad)?,
        2,
        "usage: --diagnostics-digest is not 64 lowercase hex digits\n",
    );
    Ok(())
}

#[test]
fn an_evaluator_release_is_signed_like_the_library_signs_it() -> TestResult {
    let files = Files::new()?;
    let result = run(&files.release_arguments("release.json"))?;
    let evaluator_key_id = pos_crypto::dsse::key_id_v1(
        &ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key(),
    );
    assert_eq!(result.code, Some(0));
    assert_eq!(
        result.stdout,
        format!("signed {}\n", hex(&evaluator_key_id))
    );
    assert_eq!(
        files.written("release.json")?,
        release_envelope(
            EVALUATOR_BINARY,
            &standard_release(),
            KeyRoleV1::ConformanceEvaluatorSigning,
            9
        )?
    );
    Ok(())
}

#[test]
fn a_release_with_a_malformed_version_is_refused() -> TestResult {
    let files = Files::new()?;
    let mut arguments = files.release_arguments("release.json");
    let at = arguments
        .iter()
        .position(|argument| argument == "1.0.0")
        .ok_or("no version")?;
    arguments[at] = "one".to_owned();
    refused(
        &run(&arguments)?,
        1,
        "refused: evaluator release protocol version is not a semantic version\n",
    );
    assert!(!files.sandbox.path("release.json").exists());
    Ok(())
}

#[test]
fn a_trust_policy_is_the_operator_signed_policy_over_the_snapshot() -> TestResult {
    let files = Files::new()?;
    fs::write(files.sandbox.path("snapshot.tps1"), &fixture()?.snapshot)?;
    let result = run(&files.policy_arguments("policy.ctp1"))?;
    let expected = policy_bytes(|_| {})?;
    assert_eq!(result.code, Some(0));
    assert_eq!(
        result.stdout,
        format!("written {}\n", hex(blake3::hash(&expected).as_bytes()))
    );
    assert_eq!(files.written("policy.ctp1")?, expected);
    Ok(())
}

#[test]
fn a_trust_policy_that_fails_validation_is_refused() -> TestResult {
    let files = Files::new()?;
    fs::write(files.sandbox.path("snapshot.tps1"), &fixture()?.snapshot)?;
    let mut arguments = files.policy_arguments("policy.ctp1");
    arguments.extend(strings(&["--report-key", &files.file("seed9")]));
    let result = run(&arguments)?;
    assert_eq!(result.code, Some(1));
    assert!(result.stderr.starts_with("refused: "));
    assert!(!files.sandbox.path("policy.ctp1").exists());
    Ok(())
}

#[test]
fn the_draft_snapshot_is_written_as_the_library_builds_it() -> TestResult {
    let sandbox = Sandbox::new()?;
    let out = sandbox.path("snapshot.tps1").to_string_lossy().into_owned();
    let result = run(&["draft-snapshot", "--out", &out])?;
    let expected = draft_trust_policy_snapshot_bytes_v1()?;
    assert_eq!(result.code, Some(0));
    assert_eq!(
        result.stdout,
        format!("written {}\n", hex(blake3::hash(&expected).as_bytes()))
    );
    assert_eq!(fs::read(&out)?, expected);
    assert_eq!(expected, fixture()?.snapshot);
    Ok(())
}

#[test]
fn an_existing_output_file_is_never_overwritten() -> TestResult {
    let files = Files::new()?;
    fs::write(files.sandbox.path("envelope.json"), b"kept")?;
    let result = run(&files.report_arguments("seed7", "envelope.json"))?;
    assert_eq!(result.code, Some(1));
    assert_eq!(result.stdout, "");
    assert!(result.stderr.starts_with(&format!(
        "refused: cannot write {}: ",
        files.file("envelope.json")
    )));
    assert_eq!(files.written("envelope.json")?, b"kept");
    Ok(())
}

#[test]
fn an_embedded_report_that_is_not_cnr1_is_refused() -> TestResult {
    let files = Files::new()?;
    fs::write(files.sandbox.path("report.cnr1"), b"not cbor")?;
    refused(
        &run(&files.report_arguments("seed7", "envelope.json"))?,
        1,
        "refused: report attestation embeds no valid CNR1 report\n",
    );
    Ok(())
}

#[test]
fn a_key_file_is_one_lowercase_hex_seed_with_an_optional_line_end() -> TestResult {
    let files = Files::new()?;
    let bare = hex(&[7; 32]);
    let uppercase = bare.to_uppercase();
    let padded = format!("{bare}\n\n");
    let oversized = format!("{bare}\r\nxx");
    for (name, text, code, stderr) in [
        ("bare", bare.as_str(), 0, ""),
        (
            "uppercase",
            uppercase.as_str(),
            2,
            "usage: --key is not a 64-digit hex seed file\n",
        ),
        (
            "padded",
            padded.as_str(),
            2,
            "usage: --key is not a 64-digit hex seed file\n",
        ),
    ] {
        fs::write(files.sandbox.path(name), text)?;
        let result = run(&files.report_arguments(name, &format!("{name}.json")))?;
        assert_eq!(result.code, Some(code), "{name}");
        assert_eq!(result.stderr, stderr, "{name}");
    }
    fs::write(files.sandbox.path("oversized"), &oversized)?;
    let result = run(&files.report_arguments("oversized", "oversized.json"))?;
    assert_eq!(result.code, Some(1));
    assert_eq!(
        result.stderr,
        format!(
            "refused: {} is larger than 65 bytes\n",
            files.file("oversized")
        )
    );
    assert_eq!(files.written("bare.json")?, files.inputs.envelope);
    Ok(())
}

#[test]
fn an_unreadable_input_is_refused_with_its_path() -> TestResult {
    let files = Files::new()?;
    let missing = files.file("missing");
    let mut arguments = files.report_arguments("seed7", "envelope.json");
    let at = arguments
        .iter()
        .position(|argument| *argument == files.file("subject.bin"))
        .ok_or("no subject")?;
    arguments[at].clone_from(&missing);
    let result = run(&arguments)?;
    assert_eq!(result.code, Some(1));
    assert!(result
        .stderr
        .starts_with(&format!("refused: cannot read {missing}: ")));
    Ok(())
}

#[test]
fn bad_usage_exits_two_and_names_the_problem() -> TestResult {
    let files = Files::new()?;
    refused(
        &run::<&str>(&[])?,
        2,
        "usage: sign-conformance-report <command> [flags]\n",
    );
    refused(&run(&["sign"])?, 2, "usage: unknown command\n");
    refused(
        &run(&["draft-snapshot", "--bogus", "x"])?,
        2,
        "usage: unknown flag\n",
    );
    refused(
        &run(&["draft-snapshot", "--out"])?,
        2,
        "usage: a flag has no value\n",
    );
    refused(
        &run(&["draft-snapshot"])?,
        2,
        "usage: --out is required exactly once\n",
    );
    let mut twice = files.report_arguments("seed7", "envelope.json");
    twice.extend(strings(&["--key", &files.file("seed8")]));
    refused(&run(&twice)?, 2, "usage: --key is required exactly once\n");
    let mut text = files.release_arguments("release.json");
    let at = text
        .iter()
        .position(|argument| argument == "--protocol-digest")
        .ok_or("no digest flag")?;
    text[at + 1] = "12".to_owned();
    refused(
        &run(&text)?,
        2,
        "usage: --protocol-digest is not 64 lowercase hex digits\n",
    );
    Ok(())
}
