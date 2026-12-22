#![cfg(target_os = "linux")]
//! Process tests of the `sign-conformance-report` command line.

pub mod support;

use ed25519_dalek::SigningKey;
use pos_conformance::draft_trust_policy_snapshot_bytes_v1;
use pos_conformance::{MAX_REPORT_ATTESTATION_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1};
use pos_core::KeyRoleV1;
use pos_crypto::dsse::{key_id_v1, DsseEnvelopeV1};
use std::ffi::OsStr;
use std::fs;
use std::process::{Command, Stdio};
use support::publication_fixture::{
    fixture, hex, policy_bytes, release_envelope, report_with, signer_key_id, standard_release,
    Inputs, Sandbox, EVALUATOR_BINARY, LIMITATIONS, VALID_THROUGH,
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

fn public_hex(seed: u8) -> String {
    hex(&SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes())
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
        let files: [(&str, &[u8]); 6] = [
            ("report.cnr1", &inputs.cnr1),
            ("subject.bin", &inputs.subject),
            ("profile.cpf1", &inputs.profile),
            ("bundle.cfb1", &inputs.fixture_bundle),
            ("evaluator.bin", &inputs.evaluator),
            ("snapshot.tps1", &fixture()?.snapshot),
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

    fn policy_arguments(
        &self,
        report_keys: &[String],
        evaluator_keys: &[String],
        out: &str,
    ) -> Vec<String> {
        let mut arguments = strings(&[
            "trust-policy",
            "--policy-id",
            "conformance-trust",
            "--minimum-protocol-version",
            "1.0.0",
            "--valid-through",
            VALID_THROUGH,
        ]);
        for key in report_keys {
            arguments.extend(["--report-key".to_owned(), key.clone()]);
        }
        for key in evaluator_keys {
            arguments.extend(["--evaluator-key".to_owned(), key.clone()]);
        }
        arguments.extend(["--history-key".to_owned(), public_hex(10)]);
        for (flag, name) in [
            ("--operator-key", "seed15"),
            ("--snapshot", "snapshot.tps1"),
            ("--out", out),
        ] {
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments
    }

    fn standard_policy_arguments(&self, out: &str) -> Vec<String> {
        self.policy_arguments(&[public_hex(8), public_hex(7)], &[public_hex(9)], out)
    }
}

fn refused(run: &Run, code: i32, stderr: &str) {
    assert_eq!(run.code, Some(code));
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, stderr);
}

fn statement(envelope: &[u8]) -> TestResult<serde_json::Value> {
    let envelope = DsseEnvelopeV1::from_canonical_json(envelope, MAX_REPORT_ATTESTATION_BYTES_V1)?;
    Ok(serde_json::from_slice(envelope.payload())?)
}

#[test]
fn a_report_is_signed_byte_for_byte_like_the_library_signs_it() -> TestResult {
    let files = Files::new()?;
    let result = run(&files.report_arguments("seed7", "envelope.json"))?;
    assert_eq!(result.code, Some(0));
    assert_eq!(result.stdout, format!("signed {}\n", hex(&signer_key_id())));
    assert_eq!(result.stderr, "");
    assert_eq!(files.written("envelope.json")?, files.inputs.envelope);
    assert_eq!(
        statement(&files.inputs.envelope)?["predicate"]["diagnostics_digest_or_null"],
        serde_json::Value::Null
    );
    Ok(())
}

#[test]
fn a_diagnostics_digest_is_bound_into_the_statement() -> TestResult {
    let files = Files::new()?;
    let mut arguments = files.report_arguments("seed7", "envelope.json");
    arguments.extend(strings(&["--diagnostics-digest", &hex(&[21; 32])]));
    assert_eq!(run(&arguments)?.code, Some(0));
    assert_eq!(
        statement(&files.written("envelope.json")?)?["predicate"]["diagnostics_digest_or_null"],
        serde_json::Value::String(hex(&[21; 32]))
    );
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
    let evaluator_key_id = key_id_v1(&SigningKey::from_bytes(&[9; 32]).verifying_key());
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
    let result = run(&files.standard_policy_arguments("policy.ctp1"))?;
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
fn a_trust_policy_that_cannot_be_built_is_refused_with_its_reason() -> TestResult {
    let files = Files::new()?;
    let (seven, eight, nine, operator) =
        (public_hex(7), public_hex(8), public_hex(9), public_hex(15));
    let one = |key: &str| vec![key.to_owned()];
    let cases = [
        (
            files.policy_arguments(&one(&operator), &one(&nine), "out"),
            "refused: the operator key is also a --report-key root\n",
        ),
        (
            files.policy_arguments(&one(&seven), &one(&operator), "out"),
            "refused: the operator key is also a --evaluator-key root\n",
        ),
        (
            files.policy_arguments(&[seven.clone(), eight], &one(&seven), "out"),
            "refused: CTP1 conformance trust policy key is a root of more than one role\n",
        ),
        (
            files.policy_arguments(&[seven.clone(), seven.clone()], &one(&nine), "out"),
            "refused: CTP1 conformance trust policy lists are not canonical\n",
        ),
    ];
    for (arguments, stderr) in cases {
        let mut arguments = arguments;
        let at = arguments.len() - 1;
        arguments[at] = files.file("out");
        refused(&run(&arguments)?, 1, stderr);
    }
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_policy_root_is_a_valid_public_key_given_as_lowercase_hex() -> TestResult {
    use std::os::unix::ffi::OsStrExt as _;
    let files = Files::new()?;
    let (seven, nine) = (public_hex(7), public_hex(9));
    let out = files.file("out");
    let invalid_hex = "usage: --report-key is not 64 lowercase hex digits\n";
    assert_ne!(seven.to_uppercase(), seven);
    for key in [seven.to_uppercase(), seven[1..].to_owned()] {
        refused(
            &run(&files.policy_arguments(&[key], std::slice::from_ref(&nine), &out))?,
            2,
            invalid_hex,
        );
    }
    refused(
        &run(&files.policy_arguments(&[], std::slice::from_ref(&nine), &out))?,
        2,
        "usage: --report-key is required at least once\n",
    );
    refused(
        &run(&files.policy_arguments(std::slice::from_ref(&seven), &[], &out))?,
        2,
        "usage: --evaluator-key is required at least once\n",
    );
    for (flag, message) in [
        ("--report-key", invalid_hex),
        (
            "--evaluator-key",
            "usage: --evaluator-key is not 64 lowercase hex digits\n",
        ),
    ] {
        let mut arguments: Vec<std::ffi::OsString> = files
            .policy_arguments(
                std::slice::from_ref(&seven),
                std::slice::from_ref(&nine),
                &out,
            )
            .into_iter()
            .map(Into::into)
            .collect();
        let at = arguments
            .iter()
            .position(|argument| argument == flag)
            .ok_or("no key flag")?;
        arguments[at + 1] = OsStr::from_bytes(&[0xff; 64]).to_owned();
        refused(&run(&arguments)?, 2, message);
    }
    let not_a_key = 0x02;
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&[not_a_key; 32]).is_err());
    refused(
        &run(&files.policy_arguments(&[hex(&[not_a_key; 32])], &[nine], &out))?,
        1,
        "refused: CTP1 conformance trust policy field is out of bounds\n",
    );
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_policy_needs_a_tps1_snapshot_and_hex_public_keys() -> TestResult {
    let files = Files::new()?;
    fs::write(files.sandbox.path("snapshot.tps1"), b"not tps1")?;
    refused(
        &run(&files.standard_policy_arguments(&files.file("out")))?,
        1,
        "refused: invalid TPS1 trust-policy snapshot encoding\n",
    );
    let arguments =
        files.policy_arguments(&["nothex".to_owned()], &[public_hex(9)], &files.file("out"));
    refused(
        &run(&arguments)?,
        2,
        "usage: --report-key is not 64 lowercase hex digits\n",
    );
    assert!(!files.sandbox.path("out").exists());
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
fn no_command_replaces_an_existing_output_file_or_leaves_a_temporary() -> TestResult {
    let files = Files::new()?;
    let out = files.file("exists");
    let commands = [
        files.report_arguments("seed7", &out),
        files.release_arguments(&out),
        files.standard_policy_arguments(&out),
        strings(&["draft-snapshot", "--out", &out]),
    ];
    for arguments in commands {
        fs::write(files.sandbox.path("exists"), b"kept")?;
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(1), "{}", arguments[0]);
        assert_eq!(result.stdout, "");
        assert!(
            result
                .stderr
                .starts_with(&format!("refused: cannot write {out}: ")),
            "{}",
            result.stderr
        );
        assert_eq!(files.written("exists")?, b"kept");
        let leftovers = fs::read_dir(&files.sandbox.root)?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }
    Ok(())
}

#[test]
fn an_unrelated_temporary_file_survives_a_write() -> TestResult {
    let files = Files::new()?;
    fs::write(files.sandbox.path(".envelope.json.1.1.tmp"), b"stale")?;
    let result = run(&files.report_arguments("seed7", "envelope.json"))?;
    assert_eq!(result.code, Some(0));
    assert_eq!(files.written(".envelope.json.1.1.tmp")?, b"stale");
    assert_eq!(files.written("envelope.json")?, files.inputs.envelope);
    Ok(())
}

#[test]
fn an_unreadable_operator_key_does_not_mask_a_malformed_root() -> TestResult {
    let files = Files::new()?;
    let mut arguments = files.policy_arguments(&["nothex".to_owned()], &[public_hex(9)], "out");
    let at = arguments
        .iter()
        .position(|argument| argument == "--operator-key")
        .ok_or("no operator flag")?;
    arguments[at + 1] = files.file("missing-operator");
    refused(
        &run(&arguments)?,
        2,
        "usage: --report-key is not 64 lowercase hex digits\n",
    );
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
fn artifacts_that_do_not_match_the_report_are_refused_before_signing() -> TestResult {
    let files = Files::new()?;
    for (flag, name) in [
        ("--subject", "subject.bin"),
        ("--fixture-bundle", "bundle.cfb1"),
        ("--evaluator", "evaluator.bin"),
    ] {
        let original = files.written(name)?;
        fs::write(files.sandbox.path(name), b"other bytes")?;
        refused(
            &run(&files.report_arguments("seed7", "envelope.json"))?,
            1,
            &format!("refused: {flag} does not match the report\n"),
        );
        fs::write(files.sandbox.path(name), original)?;
    }
    fs::write(files.sandbox.path("profile.cpf1"), b"not cpf1")?;
    refused(
        &run(&files.report_arguments("seed7", "envelope.json"))?,
        1,
        "refused: --profile is not a valid CPF1 profile\n",
    );
    fs::write(files.sandbox.path("profile.cpf1"), &files.inputs.profile)?;
    let other = report_with(LIMITATIONS, |report| report.profile_digest = [1; 32])?;
    fs::write(
        files.sandbox.path("report.cnr1"),
        other.to_canonical_cbor()?,
    )?;
    refused(
        &run(&files.report_arguments("seed7", "envelope.json"))?,
        1,
        "refused: --profile does not match the report\n",
    );
    assert!(!files.sandbox.path("envelope.json").exists());
    Ok(())
}

#[test]
fn a_key_file_is_64_lowercase_hex_digits_and_at_most_one_final_line_feed() -> TestResult {
    let files = Files::new()?;
    let digits = hex(&[7; 32]);
    let invalid = "usage: --key is not 64 lowercase hex digits with an optional final line feed\n";
    let cases = [
        (digits.clone(), 0, ""),
        (format!("{digits}\n"), 0, ""),
        (format!("{digits}\r\n"), 2, invalid),
        (format!("{digits}\r"), 2, invalid),
        (format!("{digits}\n\n"), 2, invalid),
        (format!("{digits}\r\nxx"), 2, invalid),
        (digits[1..].to_owned(), 2, invalid),
        (hex(&[0xab; 32]).to_uppercase(), 2, invalid),
        (String::new(), 2, invalid),
    ];
    for (index, (text, code, stderr)) in cases.into_iter().enumerate() {
        fs::write(files.sandbox.path("key"), &text)?;
        let result = run(&files.report_arguments("key", &format!("out{index}.json")))?;
        assert_eq!(result.code, Some(code), "case {index}");
        assert_eq!(result.stderr, stderr, "case {index}");
        if code == 0 {
            assert_eq!(
                files.written(&format!("out{index}.json"))?,
                files.inputs.envelope
            );
        }
    }
    Ok(())
}

#[test]
fn an_unreadable_input_is_refused_with_its_path() -> TestResult {
    let files = Files::new()?;
    let missing = files.file("missing");
    let subject = files.file("subject.bin");
    let mut arguments = files.report_arguments("seed7", "envelope.json");
    let at = arguments
        .iter()
        .position(|argument| *argument == subject)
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
fn an_oversized_or_missing_file_is_refused() -> TestResult {
    let files = Files::new()?;
    let oversized = MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 + 1;
    fs::write(files.sandbox.path("snapshot.tps1"), vec![0; oversized])?;
    refused(
        &run(&files.standard_policy_arguments(&files.file("out")))?,
        1,
        &format!(
            "refused: {} is larger than {MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1} bytes\n",
            files.file("snapshot.tps1")
        ),
    );
    let result = run(&files.report_arguments("missing-key", "envelope.json"))?;
    assert_eq!(result.code, Some(1));
    assert!(result.stderr.starts_with(&format!(
        "refused: cannot read {}: ",
        files.file("missing-key")
    )));
    Ok(())
}

#[test]
fn a_file_of_exactly_the_size_bound_passes_the_size_gate() -> TestResult {
    let files = Files::new()?;
    fs::write(
        files.sandbox.path("snapshot.tps1"),
        vec![0; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1],
    )?;
    let out = files.file("out");
    let result = run(&files.standard_policy_arguments(&out))?;
    assert_eq!(result.code, Some(1));
    assert_eq!(result.stdout, "");
    assert_eq!(
        result.stderr,
        "refused: invalid TPS1 trust-policy snapshot encoding\n"
    );
    assert!(!std::path::Path::new(&out).exists());
    Ok(())
}

#[test]
fn a_flag_value_that_is_not_utf8_is_a_usage_error() -> TestResult {
    use std::os::unix::ffi::OsStrExt as _;
    let files = Files::new()?;
    let mut arguments: Vec<std::ffi::OsString> = files
        .standard_policy_arguments(&files.file("out"))
        .into_iter()
        .map(Into::into)
        .collect();
    let at = arguments
        .iter()
        .position(|argument| argument == "conformance-trust")
        .ok_or("no policy id")?;
    arguments[at] = OsStr::from_bytes(&[0xff, 0xfe]).to_owned();
    refused(&run(&arguments)?, 2, "usage: --policy-id is not UTF-8\n");
    Ok(())
}

/// `arguments` without the flag `name` and its value.
fn without(arguments: &[String], name: &str) -> Vec<String> {
    let mut kept = arguments.to_vec();
    if let Some(at) = kept.iter().position(|argument| argument == name) {
        kept.drain(at..=at + 1);
    }
    kept
}

/// `arguments` with the value of the flag `name` replaced.
fn with_value(arguments: &[String], name: &str, value: &OsStr) -> Vec<std::ffi::OsString> {
    let mut changed: Vec<std::ffi::OsString> = arguments.iter().map(Into::into).collect();
    if let Some(at) = arguments.iter().position(|argument| argument == name) {
        value.clone_into(&mut changed[at + 1]);
    }
    changed
}

fn cannot_read(run: &Run) {
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr.starts_with("refused: cannot read "),
        "{}",
        run.stderr
    );
}

#[test]
fn every_command_refuses_an_unknown_flag() -> TestResult {
    for command in ["report", "evaluator-release", "trust-policy"] {
        refused(
            &run(&[command, "--bogus", "x"])?,
            2,
            "usage: unknown flag\n",
        );
    }
    Ok(())
}

#[test]
fn a_missing_input_file_of_each_report_flag_is_refused() -> TestResult {
    let files = Files::new()?;
    let missing = OsStr::new("/nonexistent/input");
    let arguments = files.report_arguments("seed7", "envelope.json");
    for flag in ["--cnr1", "--profile", "--fixture-bundle", "--evaluator"] {
        cannot_read(&run(&with_value(&arguments, flag, missing))?);
    }
    Ok(())
}

#[test]
fn a_release_needs_every_flag_and_valid_values() -> TestResult {
    use std::os::unix::ffi::OsStrExt as _;
    let files = Files::new()?;
    let arguments = files.release_arguments("release.json");
    for flag in [
        "--evaluator",
        "--key",
        "--out",
        "--protocol-digest",
        "--protocol-version",
        "--source-digest",
        "--provenance-digest",
    ] {
        refused(
            &run(&without(&arguments, flag))?,
            2,
            &format!("usage: {flag} is required exactly once\n"),
        );
    }
    for flag in ["--source-digest", "--provenance-digest"] {
        refused(
            &run(&with_value(&arguments, flag, OsStr::new("zz")))?,
            2,
            &format!("usage: {flag} is not 64 lowercase hex digits\n"),
        );
    }
    refused(
        &run(&with_value(
            &arguments,
            "--protocol-version",
            OsStr::from_bytes(&[0xff]),
        ))?,
        2,
        "usage: --protocol-version is not UTF-8\n",
    );
    cannot_read(&run(&with_value(
        &arguments,
        "--evaluator",
        OsStr::new("/nonexistent/input"),
    ))?);
    fs::write(files.sandbox.path("seed9"), b"short\n")?;
    refused(
        &run(&arguments)?,
        2,
        "usage: --key is not 64 lowercase hex digits with an optional final line feed\n",
    );
    fs::write(files.sandbox.path("seed9"), [0xff; 65])?;
    refused(
        &run(&arguments)?,
        2,
        "usage: --key is not 64 lowercase hex digits with an optional final line feed\n",
    );
    Ok(())
}

#[test]
fn a_trust_policy_needs_every_flag_and_a_writable_destination() -> TestResult {
    let files = Files::new()?;
    let arguments = files.standard_policy_arguments("out");
    for flag in [
        "--snapshot",
        "--operator-key",
        "--out",
        "--policy-id",
        "--minimum-protocol-version",
        "--valid-through",
    ] {
        refused(
            &run(&without(&arguments, flag))?,
            2,
            &format!("usage: {flag} is required exactly once\n"),
        );
    }
    fs::write(files.sandbox.path("seed15"), b"short\n")?;
    refused(
        &run(&arguments)?,
        2,
        "usage: --operator-key is not 64 lowercase hex digits with an optional final line feed\n",
    );
    fs::write(files.sandbox.path("seed15"), seed_text(15))?;
    let result = run(&files.standard_policy_arguments("/nonexistent/dir/out"))?;
    assert_eq!(result.code, Some(1));
    assert!(result
        .stderr
        .starts_with("refused: cannot write /nonexistent/dir/out: "));
    Ok(())
}

#[test]
fn a_failed_stdout_write_is_not_a_success() -> TestResult {
    let sandbox = Sandbox::new()?;
    let out = sandbox.path("snapshot.tps1");
    let output = Command::new(env!("CARGO_BIN_EXE_sign-conformance-report"))
        .args(["draft-snapshot", "--out"])
        .arg(&out)
        .stdout(Stdio::from(
            fs::OpenOptions::new().write(true).open("/dev/full")?,
        ))
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)?
        .starts_with("refused: cannot write the result to stdout:"));
    assert_eq!(fs::read(&out)?, draft_trust_policy_snapshot_bytes_v1()?);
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
        &run(&["draft-snapshot", "--out", "--bogus"])?,
        2,
        "usage: a flag has no value\n",
    );
    refused(
        &run(&["draft-snapshot"])?,
        2,
        "usage: --out is required exactly once\n",
    );
    let mut broken = files.report_arguments("seed7", "envelope.json");
    broken.extend(strings(&["--diagnostics-digest", "zz"]));
    fs::remove_file(files.sandbox.path("subject.bin"))?;
    refused(
        &run(&broken)?,
        2,
        "usage: --diagnostics-digest is not 64 lowercase hex digits\n",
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

#[test]
fn a_trust_policy_needs_a_history_key_that_is_a_root_of_no_other_role() -> TestResult {
    use std::os::unix::ffi::OsStrExt as _;
    let files = Files::new()?;
    let arguments = files.standard_policy_arguments(&files.file("out"));
    refused(
        &run(&without(&arguments, "--history-key"))?,
        2,
        "usage: --history-key is required at least once\n",
    );
    for value in [OsStr::new("nothex"), OsStr::from_bytes(&[0xff; 64])] {
        refused(
            &run(&with_value(&arguments, "--history-key", value))?,
            2,
            "usage: --history-key is not 64 lowercase hex digits\n",
        );
    }
    for (key, stderr) in [
        (
            public_hex(15),
            "refused: the operator key is also a --history-key root\n",
        ),
        (
            public_hex(7),
            "refused: CTP1 conformance trust policy key is a root of more than one role\n",
        ),
        (
            public_hex(9),
            "refused: CTP1 conformance trust policy key is a root of more than one role\n",
        ),
    ] {
        refused(
            &run(&with_value(&arguments, "--history-key", OsStr::new(&key)))?,
            1,
            stderr,
        );
    }
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}
