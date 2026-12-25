#![cfg(target_os = "linux")]
//! Process tests of the `sign-conformance-report` command line.

use crate::support::publication_fixture::{
    fixture, hex, policy_bytes, release_envelope, report_with, signer_key_id, standard_release,
    Inputs, Sandbox, EVALUATOR_BINARY, LIMITATIONS, VALID_THROUGH,
};
use crate::support::revocations::{recorded_nodes, revoke};
use crate::support::TestResult;
use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::{
    conformance_revoked_key_id_v1, draft_trust_policy_snapshot_bytes_v1, ConformanceKeyRefusalV1,
    ConformanceRevocationKindV1, ConformanceTrustAdmissionV1, ConformanceTrustAnchorV1,
    ConformanceTrustRoleV1, MinimumArtifactVersionV1, TrustPolicyRootV1, TrustPolicySnapshotV1,
};
use pos_conformance::{MAX_REPORT_ATTESTATION_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1};
use pos_core::KeyRoleV1;
use pos_crypto::dsse::{key_id_v1, DsseEnvelopeV1};
use std::ffi::OsStr;
use std::fs;
use std::process::{Command, Stdio};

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
            &hex(&standard_release().build_provenance_digest),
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
        for (flag, seed) in [
            ("--history-key", 10),
            ("--trap-key", 11),
            ("--ni-evidence-key", 12),
        ] {
            arguments.extend([flag.to_owned(), public_hex(seed)]);
        }
        for (flag, name) in [
            ("--operator-key", "seed15"),
            ("--snapshot", "snapshot.tps1"),
            ("--out", out),
        ] {
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments
    }

    /// The arguments of an epoch 1 snapshot signed with the operator seed.
    fn snapshot_arguments(&self, out: &str) -> Vec<String> {
        let mut arguments = strings(&[
            "trust-snapshot",
            "--policy-id",
            "conformance-trust",
            "--epoch",
            "1",
            "--valid-through",
            VALID_THROUGH,
        ]);
        for (flag, name) in [("--operator-key", "seed15"), ("--out", out)] {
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
fn a_trust_policy_may_end_with_its_snapshot_but_not_after_it() -> TestResult {
    let files = Files::new()?;
    // The Draft snapshot ends at 2030-01-01T00:00:00Z.
    let arguments = files.standard_policy_arguments("longer.ctp1");
    let longer = OsStr::new("2030-01-01T00:00:01Z");
    refused(
        &run(&with_value(&arguments, "--valid-through", longer))?,
        1,
        "refused: the trust policy outlives its snapshot\n",
    );
    let mut snapshot =
        pos_conformance::TrustPolicySnapshotV1::from_canonical_cbor(&fixture()?.snapshot)?;
    snapshot.offline_valid_through = "never".to_owned();
    fs::write(
        files.sandbox.path("unending.tps1"),
        snapshot.to_canonical_cbor()?,
    )?;
    let unending = files.file("unending.tps1");
    let arguments = files.standard_policy_arguments("unending.ctp1");
    refused(
        &run(&with_value(&arguments, "--snapshot", OsStr::new(&unending)))?,
        1,
        "refused: the snapshot's end is not a UTC instant\n",
    );
    let arguments = files.standard_policy_arguments("equal.ctp1");
    let equal = OsStr::new("2030-01-01T00:00:00Z");
    let result = run(&with_value(&arguments, "--valid-through", equal))?;
    assert_eq!(result.code, Some(0));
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
        files.snapshot_arguments("exists"),
        strings(&["generate-key", "--out", &out]),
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
fn an_output_name_of_the_longest_length_is_written() -> TestResult {
    let files = Files::new()?;
    let name = "n".repeat(255);
    let result = run(&["draft-snapshot", "--out", &files.file(&name)])?;
    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        files.written(&name)?,
        draft_trust_policy_snapshot_bytes_v1()?
    );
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

/// `arguments` with the value of the flag `name` replaced.
fn with_value_os(
    mut arguments: Vec<std::ffi::OsString>,
    name: &str,
    value: &str,
) -> Vec<std::ffi::OsString> {
    if let Some(at) = arguments.iter().position(|argument| argument == name) {
        arguments[at + 1] = value.into();
    }
    arguments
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
    for command in [
        "report",
        "evaluator-release",
        "trust-policy",
        "trust-snapshot",
        "generate-key",
        "public-key",
    ] {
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

/// The standard policy arguments writing `out`, followed by `extra`.
fn policy_with(files: &Files, out: &str, extra: &[(&str, &str)]) -> Vec<String> {
    let mut arguments = files.standard_policy_arguments(&files.file(out));
    for (flag, value) in extra {
        arguments.extend([(*flag).to_owned(), (*value).to_owned()]);
    }
    arguments
}

#[test]
fn a_trust_policy_may_hand_over_the_operator_key_and_leave_trap_and_evidence_empty() -> TestResult {
    let files = Files::new()?;
    let next = public_hex(20);
    let arguments = policy_with(&files, "next.ctp1", &[("--next-operator-key", &next)]);
    assert_eq!(run(&arguments)?.code, Some(0));
    let key = SigningKey::from_bytes(&[20; 32]).verifying_key().to_bytes();
    assert_eq!(
        files.written("next.ctp1")?,
        policy_bytes(|policy| policy.next_operator_public_key = Some(key))?
    );

    let arguments = without(
        &without(
            &files.standard_policy_arguments(&files.file("short.ctp1")),
            "--trap-key",
        ),
        "--ni-evidence-key",
    );
    assert_eq!(run(&arguments)?.code, Some(0));
    assert_eq!(
        files.written("short.ctp1")?,
        policy_bytes(|policy| {
            policy.trap_reproduction_roots.clear();
            policy.non_interference_evidence_roots.clear();
        })?
    );
    Ok(())
}

#[test]
fn a_trust_policy_refuses_bad_next_trap_and_evidence_keys() -> TestResult {
    let files = Files::new()?;
    for (flag, value, code, stderr) in [
        (
            "--next-operator-key",
            public_hex(15),
            1,
            "refused: the operator key is also the next operator key\n",
        ),
        (
            "--next-operator-key",
            public_hex(7),
            1,
            "refused: CTP1 conformance trust policy key is a root of more than one role\n",
        ),
        (
            "--next-operator-key",
            "nothex".to_owned(),
            2,
            "usage: --next-operator-key is not 64 lowercase hex digits\n",
        ),
        (
            "--trap-key",
            public_hex(15),
            1,
            "refused: the operator key is also a --trap-key root\n",
        ),
        (
            "--ni-evidence-key",
            public_hex(15),
            1,
            "refused: the operator key is also a --ni-evidence-key root\n",
        ),
        (
            "--trap-key",
            "nothex".to_owned(),
            2,
            "usage: --trap-key is not 64 lowercase hex digits\n",
        ),
        (
            "--ni-evidence-key",
            "nothex".to_owned(),
            2,
            "usage: --ni-evidence-key is not 64 lowercase hex digits\n",
        ),
        (
            "--revoked-checkpoint",
            "nothex".to_owned(),
            2,
            "usage: --revoked-checkpoint is not 64 lowercase hex digits\n",
        ),
        (
            "--revoked-report",
            hex(&[1; 32]),
            2,
            "usage: --revocations-dir is required exactly once\n",
        ),
    ] {
        refused(
            &run(&policy_with(&files, "out", &[(flag, &value)]))?,
            code,
            stderr,
        );
    }
    let twice = [("--next-operator-key", public_hex(20))];
    let arguments = policy_with(
        &files,
        "out",
        &[(twice[0].0, &twice[0].1), (twice[0].0, &twice[0].1)],
    );
    refused(
        &run(&arguments)?,
        2,
        "usage: --next-operator-key is required exactly once\n",
    );
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_policy_builds_and_extends_its_revocation_set() -> TestResult {
    let files = Files::new()?;
    let nodes = files.file("nodes");
    fs::create_dir(&nodes)?;
    let digests = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let [key_id, evaluator, report, checkpoint] = digests.map(|digest| hex(&digest));
    let first_flags = [
        ("--revocations-dir", nodes.as_str()),
        ("--revoked-key-id", key_id.as_str()),
        ("--revoked-evaluator", evaluator.as_str()),
    ];
    assert_eq!(
        run(&policy_with(&files, "first.ctp1", &first_flags))?.code,
        Some(0)
    );
    let first_entries = [
        (ConformanceRevocationKindV1::KeyId, digests[0]),
        (ConformanceRevocationKindV1::EvaluatorBinary, digests[1]),
    ];
    let first = policy_bytes(|policy| policy.revocation_set_root = revoke(&first_entries))?;
    assert_eq!(files.written("first.ctp1")?, first);
    // A rerun finds its nodes already written.
    assert_eq!(
        run(&policy_with(&files, "again.ctp1", &first_flags))?.code,
        Some(0)
    );

    let previous = files.file("first.ctp1");
    let arguments = policy_with(
        &files,
        "second.ctp1",
        &[
            ("--previous", &previous),
            ("--previous-snapshot", &files.file("snapshot.tps1")),
            ("--revocations-dir", &nodes),
            ("--revoked-report", &report),
            ("--revoked-checkpoint", &checkpoint),
        ],
    );
    assert_eq!(run(&arguments)?.code, Some(0));
    let second = policy_bytes(|policy| {
        policy.epoch = 2;
        policy.previous_policy_digest = Some(*blake3::hash(&first).as_bytes());
        policy.revocation_set_root = revoke(&[
            first_entries[0],
            first_entries[1],
            (ConformanceRevocationKindV1::Report, digests[2]),
            (ConformanceRevocationKindV1::Checkpoint, digests[3]),
        ]);
    })?;
    assert_eq!(files.written("second.ctp1")?, second);
    let mut written = Vec::new();
    for entry in fs::read_dir(&nodes)? {
        written.push(fs::read(entry?.path())?);
    }
    let written: Vec<&[u8]> = written.iter().map(Vec::as_slice).collect();
    let trust = ConformanceTrustAdmissionV1::from_chain_v1(
        &[&first, &second],
        &[&fixture()?.snapshot],
        &written,
        &SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes(),
        ConformanceTrustAnchorV1 {
            epoch: 1,
            policy_digest: *blake3::hash(&first).as_bytes(),
        },
        0,
    )?;
    assert_eq!(trust.is_checkpoint_revoked(&digests[3]), Ok(true));
    Ok(())
}

#[test]
fn a_previous_record_without_revocations_needs_no_node_directory() -> TestResult {
    let files = Files::new()?;
    let first = policy_bytes(|_| {})?;
    fs::write(files.sandbox.path("first.ctp1"), &first)?;
    let previous = files.file("first.ctp1");
    let snapshot = files.file("snapshot.tps1");
    let flags = [
        ("--previous", previous.as_str()),
        ("--previous-snapshot", snapshot.as_str()),
    ];
    let arguments = policy_with(&files, "second.ctp1", &flags);
    assert_eq!(run(&arguments)?.code, Some(0));
    assert_eq!(
        files.written("second.ctp1")?,
        policy_bytes(|policy| {
            policy.epoch = 2;
            policy.previous_policy_digest = Some(*blake3::hash(&first).as_bytes());
        })?
    );
    Ok(())
}

#[test]
fn a_previous_record_or_node_directory_that_cannot_be_used_is_refused() -> TestResult {
    let files = Files::new()?;
    let root = revoke(&[(ConformanceRevocationKindV1::KeyId, [1; 32])]);
    let revoking = policy_bytes(|policy| policy.revocation_set_root = root)?;
    let last = policy_bytes(|policy| policy.epoch = u64::MAX)?;
    for (name, bytes) in [
        ("revoking.ctp1", &revoking[..]),
        ("last.ctp1", &last),
        ("junk.ctp1", b"not CTP1"),
    ] {
        fs::write(files.sandbox.path(name), bytes)?;
    }
    let empty = files.file("empty");
    fs::create_dir(&empty)?;
    let not_a_directory = files.file("junk.ctp1");
    let looped = files.file("looped");
    let blocked = files.file("blocked");
    let name = format!("{}.csn1", hex(&root.ok_or("a root")?));
    fs::create_dir_all(files.sandbox.path("blocked").join(&name))?;
    fs::create_dir(&looped)?;
    let link = files.sandbox.path("looped").join(&name);
    std::os::unix::fs::symlink(&link, &link)?;
    let digest = hex(&[2; 32]);
    let previous = |name: &str| files.file(name);
    let not_a_directory_refusal = format!("refused: {not_a_directory} is not a directory\n");
    let absent = files.file("absent");
    let absent_refusal = format!("refused: {absent} is not a directory\n");
    let cases = [
        (
            vec![("--previous", previous("junk.ctp1"))],
            "refused: invalid CTP1 conformance trust policy encoding\n",
        ),
        (
            vec![("--previous", previous("last.ctp1"))],
            "refused: the previous epoch is the last one\n",
        ),
        (
            vec![
                ("--previous", previous("revoking.ctp1")),
                ("--revocations-dir", empty),
            ],
            "refused: a named manifest node is absent or differs\n",
        ),
        (
            vec![
                ("--previous", previous("revoking.ctp1")),
                ("--revocations-dir", looped),
            ],
            "refused: the manifest node source failed: ",
        ),
        (
            vec![
                ("--previous", previous("revoking.ctp1")),
                ("--revocations-dir", not_a_directory),
            ],
            not_a_directory_refusal.as_str(),
        ),
        (
            vec![
                ("--previous", previous("revoking.ctp1")),
                ("--revocations-dir", blocked),
            ],
            "refused: the manifest node source failed: ",
        ),
        (
            vec![("--revocations-dir", absent), ("--revoked-key-id", digest)],
            absent_refusal.as_str(),
        ),
    ];
    let snapshot = files.file("snapshot.tps1");
    for (flags, stderr) in cases {
        let mut flags: Vec<(&str, &str)> = flags
            .iter()
            .map(|(flag, value)| (*flag, value.as_str()))
            .collect();
        if flags.iter().any(|(flag, _)| *flag == "--previous") {
            flags.push(("--previous-snapshot", &snapshot));
        }
        let result = run(&policy_with(&files, "out", &flags))?;
        assert_eq!(result.code, Some(1));
        assert!(result.stderr.starts_with(stderr), "{}", result.stderr);
    }
    let junk = files.file("junk.ctp1");
    refused(
        &run(&policy_with(
            &files,
            "out",
            &[
                ("--previous", &junk),
                ("--previous", &junk),
                ("--previous-snapshot", &snapshot),
            ],
        ))?,
        2,
        "usage: --previous is required exactly once\n",
    );
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_policy_leaves_empty_the_roles_its_chain_does_not_use() -> TestResult {
    let files = Files::new()?;
    let mut arguments = files.policy_arguments(&[], &[], &files.file("bare.ctp1"));
    for flag in ["--history-key", "--trap-key", "--ni-evidence-key"] {
        arguments = without(&arguments, flag);
    }
    assert_eq!(run(&arguments)?.code, Some(0));
    assert_eq!(
        files.written("bare.ctp1")?,
        policy_bytes(|policy| {
            policy.evaluator_release_roots.clear();
            policy.report_signing_roots.clear();
            policy.history_signing_roots.clear();
            policy.trap_reproduction_roots.clear();
            policy.non_interference_evidence_roots.clear();
        })?
    );
    Ok(())
}

#[test]
fn a_later_record_is_signed_by_the_key_the_previous_one_continues_with() -> TestResult {
    let files = Files::new()?;
    let next = SigningKey::from_bytes(&[20; 32]).verifying_key().to_bytes();
    let handing = policy_bytes(|policy| policy.next_operator_public_key = Some(next))?;
    fs::write(files.sandbox.path("handing.ctp1"), &handing)?;
    fs::write(files.sandbox.path("plain.ctp1"), policy_bytes(|_| {})?)?;
    fs::write(files.sandbox.path("seed20"), seed_text(20))?;
    let signed_by = |previous: &str, seed: &str, out: &str| {
        let previous = files.file(previous);
        let snapshot = files.file("snapshot.tps1");
        let flags = [
            ("--previous", previous.as_str()),
            ("--previous-snapshot", snapshot.as_str()),
        ];
        let arguments = policy_with(&files, out, &flags);
        with_value(&arguments, "--operator-key", OsStr::new(&files.file(seed)))
    };
    assert_eq!(
        run(&signed_by("handing.ctp1", "seed20", "next.ctp1"))?.code,
        Some(0)
    );
    for (previous, seed) in [("handing.ctp1", "seed15"), ("plain.ctp1", "seed20")] {
        refused(
            &run(&signed_by(previous, seed, "out"))?,
            1,
            "refused: the operator key does not continue the previous record\n",
        );
    }
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn no_node_is_written_for_a_record_that_is_refused() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let files = Files::new()?;
    let nodes = files.file("nodes");
    fs::create_dir(&nodes)?;
    let revoked = hex(&[1; 32]);
    let flags = [
        ("--revocations-dir", nodes.as_str()),
        ("--revoked-key-id", revoked.as_str()),
    ];
    fs::write(files.sandbox.path("exists"), b"kept")?;
    std::os::unix::fs::symlink("nowhere", files.sandbox.path("dangling"))?;
    let readonly = files.sandbox.path("readonly");
    fs::create_dir(&readonly)?;
    fs::set_permissions(&readonly, fs::Permissions::from_mode(0o555))?;
    let shared = public_hex(7);
    let mut invalid = flags.to_vec();
    invalid.push(("--trap-key", &shared));
    for arguments in [
        policy_with(&files, "exists", &flags),
        policy_with(&files, "absent/out", &flags),
        policy_with(&files, "slash/", &flags),
        policy_with(&files, "dangling", &flags),
        policy_with(&files, "readonly/out", &flags),
        policy_with(&files, "out", &invalid),
    ] {
        assert_eq!(run(&arguments)?.code, Some(1));
        assert_eq!(fs::read_dir(&nodes)?.count(), 0);
    }

    // A node file with other bytes is refused, not replaced.
    let root = revoke(&[(ConformanceRevocationKindV1::KeyId, [1; 32])]).ok_or("a root")?;
    let node = files
        .sandbox
        .path("nodes")
        .join(format!("{}.csn1", hex(&root)));
    fs::write(&node, b"other")?;
    refused(
        &run(&policy_with(&files, "out", &flags))?,
        1,
        &format!("refused: {} holds other bytes\n", node.display()),
    );
    assert_eq!(fs::read(&node)?, b"other");
    Ok(())
}

#[test]
fn a_node_that_cannot_be_written_removes_the_ones_already_written() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let files = Files::new()?;
    let revoked = [hex(&[1; 32]), hex(&[2; 32])];
    let root = revoke(&[
        (ConformanceRevocationKindV1::KeyId, [1; 32]),
        (ConformanceRevocationKindV1::Report, [2; 32]),
    ]);
    assert!(root.is_some());
    // The set has two nodes, written in digest order; the second meets a dangling link.
    let mut names = recorded_nodes()
        .iter()
        .map(|node| {
            node.last_chunk::<32>()
                .map(|digest| format!("{}.csn1", hex(digest)))
                .ok_or("a node digest")
        })
        .collect::<Result<Vec<_>, _>>()?;
    names.sort_unstable();
    assert_eq!(names.len(), 2);
    let nodes = files.file("nodes");
    fs::create_dir(&nodes)?;
    std::os::unix::fs::symlink("nowhere", files.sandbox.path("nodes").join(&names[1]))?;
    let flags = [
        ("--revocations-dir", nodes.as_str()),
        ("--revoked-key-id", revoked[0].as_str()),
        ("--revoked-report", revoked[1].as_str()),
    ];
    let result = run(&policy_with(&files, "out", &flags))?;
    assert_eq!(result.code, Some(1));
    assert!(
        result.stderr.starts_with("refused: cannot write "),
        "{}",
        result.stderr
    );
    let left = fs::read_dir(&nodes)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(left, [std::ffi::OsString::from(&names[1])]);
    assert!(!files.sandbox.path("out").exists());

    // A directory that cannot be written keeps nothing either.
    fs::remove_file(files.sandbox.path("nodes").join(&names[1]))?;
    fs::set_permissions(&nodes, fs::Permissions::from_mode(0o555))?;
    let result = run(&policy_with(&files, "out", &flags))?;
    assert_eq!(result.code, Some(1));
    assert_eq!(fs::read_dir(&nodes)?.count(), 0);
    assert!(!files.sandbox.path("out").exists());
    let leftovers = fs::read_dir(&files.sandbox.root)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftovers, 0);
    Ok(())
}

/// `arguments` followed by the flags of `extra`.
fn followed_by(mut arguments: Vec<String>, extra: &[(&str, &str)]) -> Vec<String> {
    for (flag, value) in extra {
        arguments.extend([(*flag).to_owned(), (*value).to_owned()]);
    }
    arguments
}

/// The snapshot `name`, after checking the operator signature on it.
fn signed_snapshot(files: &Files, name: &str) -> TestResult<TrustPolicySnapshotV1> {
    let snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&files.written(name)?)?;
    let operator = SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes();
    snapshot.verify_operator_signature_v1(&operator, "deployment-operator")?;
    Ok(snapshot)
}

#[test]
fn a_generated_key_is_a_private_seed_file_with_its_public_key_printed() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let files = Files::new()?;
    let result = run(&["generate-key", "--out", &files.file("new.seed")])?;
    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = String::from_utf8(files.written("new.seed")?)?;
    assert_eq!(text.len(), 65);
    let digits = text.strip_suffix('\n').ok_or("no line feed")?;
    let seed = pos_conformance::decode_hex_digest(digits).ok_or("not a seed")?;
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    assert_eq!(result.stdout, format!("public-key {}\n", hex(&public)));
    let mode = fs::metadata(files.sandbox.path("new.seed"))?
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let printed = run(&["public-key", "--key", &files.file("new.seed")])?;
    assert_eq!(printed.code, Some(0));
    assert_eq!(printed.stdout, result.stdout);

    let other = run(&["generate-key", "--out", &files.file("other.seed")])?;
    assert_eq!(other.code, Some(0));
    assert_ne!(other.stdout, result.stdout);
    refused(
        &run(&["generate-key"])?,
        2,
        "usage: --out is required exactly once\n",
    );
    Ok(())
}

#[test]
fn the_fixture_seeds_have_the_documented_public_keys() -> TestResult {
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/conformance/trust"
    );
    for (name, public) in [
        (
            "report-signing",
            "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
        ),
        (
            "evaluator-release",
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        ),
        (
            "history-signing",
            "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48",
        ),
        (
            "trap-reproduction",
            "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
        ),
        (
            "ni-evidence",
            "34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746",
        ),
    ] {
        let result = run(&["public-key", "--key", &format!("{fixtures}/{name}.seed")])?;
        assert_eq!(result.code, Some(0), "{}", result.stderr);
        assert_eq!(result.stdout, format!("public-key {public}\n"), "{name}");
    }
    Ok(())
}

#[test]
fn a_public_key_needs_a_readable_seed_file() -> TestResult {
    let files = Files::new()?;
    refused(
        &run(&["public-key"])?,
        2,
        "usage: --key is required exactly once\n",
    );
    fs::write(files.sandbox.path("short"), b"short\n")?;
    refused(
        &run(&["public-key", "--key", &files.file("short")])?,
        2,
        "usage: --key is not 64 lowercase hex digits with an optional final line feed\n",
    );
    cannot_read(&run(&["public-key", "--key", &files.file("missing")])?);
    Ok(())
}

#[test]
fn a_trust_snapshot_is_signed_by_its_only_root_and_a_trust_policy_admits_over_it() -> TestResult {
    let files = Files::new()?;
    let result = run(&files.snapshot_arguments("made.tps1"))?;
    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let bytes = files.written("made.tps1")?;
    assert_eq!(
        result.stdout,
        format!("written {}\n", hex(blake3::hash(&bytes).as_bytes()))
    );
    let operator = SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes();
    let draft =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
    let snapshot = signed_snapshot(&files, "made.tps1")?;
    assert_eq!(
        snapshot,
        TrustPolicySnapshotV1 {
            policy_id: "conformance-trust".to_owned(),
            epoch: 1,
            effective_timeline_position: 0,
            trust_roots: vec![TrustPolicyRootV1 {
                key_id: "deployment-operator".to_owned(),
                root_version: 1,
                algorithm: "Ed25519".to_owned(),
                public_key: operator,
            }],
            revoked_key_ids: Vec::new(),
            revoked_artifact_digests: Vec::new(),
            minimum_versions: draft.minimum_versions,
            offline_valid_through: VALID_THROUGH.to_owned(),
            previous_snapshot_digest: None,
            operator_signature: snapshot.operator_signature,
        }
    );

    let arguments = with_value(
        &files.standard_policy_arguments("policy.ctp1"),
        "--snapshot",
        OsStr::new(&files.file("made.tps1")),
    );
    assert_eq!(run(&arguments)?.code, Some(0));
    let policy = files.written("policy.ctp1")?;
    let trust = ConformanceTrustAdmissionV1::from_chain_v1(
        &[&policy],
        &[&bytes],
        &[],
        &operator,
        ConformanceTrustAnchorV1 {
            epoch: 1,
            policy_digest: *blake3::hash(&policy).as_bytes(),
        },
        0,
    )?;
    let report = SigningKey::from_bytes(&[7; 32]).verifying_key();
    assert_eq!(
        trust.admit_key_at(
            blake3::hash(&policy).as_bytes(),
            ConformanceTrustRoleV1::ReportSigning,
            &key_id_v1(&report),
        ),
        Ok(report)
    );
    Ok(())
}

#[test]
fn a_later_trust_snapshot_links_the_previous_one_and_keeps_its_revocations() -> TestResult {
    let files = Files::new()?;
    let (first_key, second_key) = (
        conformance_revoked_key_id_v1(&[1; 32]),
        conformance_revoked_key_id_v1(&[2; 32]),
    );
    let (first_artifact, second_artifact) = (hex(&[3; 32]), hex(&[4; 32]));
    let first = followed_by(
        files.snapshot_arguments("first.tps1"),
        &[
            ("--revoked-key-id", &second_key),
            ("--revoked-artifact", &second_artifact),
        ],
    );
    assert_eq!(run(&first)?.code, Some(0));
    let previous = files.file("first.tps1");
    let second = followed_by(
        files.snapshot_arguments("second.tps1"),
        &[
            ("--previous", &previous),
            ("--revoked-key-id", &first_key),
            ("--revoked-key-id", &second_key),
            ("--revoked-artifact", &first_artifact),
        ],
    );
    let mut second: Vec<std::ffi::OsString> = with_value(&second, "--epoch", OsStr::new("3"));
    assert_eq!(run(&second)?.code, Some(0));
    let snapshot = signed_snapshot(&files, "second.tps1")?;
    assert_eq!(snapshot.epoch, 3);
    assert_eq!(
        snapshot.previous_snapshot_digest,
        Some(*blake3::hash(&files.written("first.tps1")?).as_bytes())
    );
    assert_eq!(snapshot.revoked_key_ids, [first_key, second_key]);
    assert_eq!(snapshot.revoked_artifact_digests, [[3; 32], [4; 32]]);

    second.extend(["--previous".into(), previous.into()]);
    refused(
        &run(&second)?,
        2,
        "usage: --previous may be given only once\n",
    );
    Ok(())
}

#[test]
fn a_trust_snapshot_that_does_not_follow_is_refused() -> TestResult {
    let files = Files::new()?;
    assert_eq!(run(&files.snapshot_arguments("first.tps1"))?.code, Some(0));
    fs::write(files.sandbox.path("junk.tps1"), b"not TPS1")?;
    let mut edited = signed_snapshot(&files, "first.tps1")?;
    edited.offline_valid_through = "2030-01-01T00:00:00Z".to_owned();
    fs::write(
        files.sandbox.path("edited.tps1"),
        edited.to_canonical_cbor()?,
    )?;
    let edited = files.file("edited.tps1");
    // The root of the Draft snapshot is not the operator key.
    let draft = files.file("snapshot.tps1");
    let first = files.file("first.tps1");
    let junk = files.file("junk.tps1");
    let arguments = files.snapshot_arguments("out");
    let mut after_first = followed_by(arguments.clone(), &[("--previous", &first)]);
    // A later epoch, so the cases below reach the checks after the epoch one.
    "2".clone_into(&mut after_first[4]);
    for (arguments, flag, value, stderr) in [
        (
            &arguments,
            "--epoch",
            "2",
            "refused: a snapshot without --previous is epoch 1\n",
        ),
        (
            &after_first,
            "--epoch",
            "1",
            "refused: the TPS1 snapshot's epoch is not after that of the previous one\n",
        ),
        (
            &after_first,
            "--policy-id",
            "other",
            "refused: the TPS1 snapshot has another policy id than the previous one\n",
        ),
        (
            &after_first,
            "--previous",
            junk.as_str(),
            "refused: invalid TPS1 trust-policy snapshot encoding\n",
        ),
        (
            &after_first,
            "--previous",
            edited.as_str(),
            "refused: the previous record breaks the single-root rule\n",
        ),
        (
            &after_first,
            "--previous",
            draft.as_str(),
            "refused: the previous record's trust root is not the expected operator key\n",
        ),
        (
            &arguments,
            "--policy-id",
            "not an id",
            "refused: TPS1 trust-policy snapshot field is out of bounds\n",
        ),
    ] {
        refused(
            &run(&with_value(arguments, flag, OsStr::new(value)))?,
            1,
            stderr,
        );
    }
    let missing = files.file("missing");
    cannot_read(&run(&with_value(
        &after_first,
        "--previous",
        OsStr::new(&missing),
    ))?);
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_snapshot_needs_every_flag_and_valid_values() -> TestResult {
    use std::os::unix::ffi::OsStrExt as _;
    let files = Files::new()?;
    let arguments = files.snapshot_arguments("out");
    for flag in [
        "--operator-key",
        "--out",
        "--policy-id",
        "--epoch",
        "--valid-through",
    ] {
        refused(
            &run(&without(&arguments, flag))?,
            2,
            &format!("usage: {flag} is required exactly once\n"),
        );
    }
    refused(
        &run(&with_value(&arguments, "--epoch", OsStr::new("one")))?,
        2,
        "usage: --epoch is not a positive number\n",
    );
    for flag in ["--epoch", "--policy-id", "--valid-through"] {
        refused(
            &run(&with_value(&arguments, flag, OsStr::from_bytes(&[0xff])))?,
            2,
            &format!("usage: {flag} is not UTF-8\n"),
        );
    }
    refused(
        &run(&with_value(
            &arguments,
            "--valid-through",
            OsStr::new("tomorrow"),
        ))?,
        2,
        "usage: --valid-through is not YYYY-MM-DDTHH:MM:SSZ\n",
    );
    refused(
        &run(&followed_by(
            arguments.clone(),
            &[("--revoked-artifact", "zz")],
        ))?,
        2,
        "usage: --revoked-artifact is not 64 lowercase hex digits\n",
    );
    fs::write(files.sandbox.path("seed15"), b"short\n")?;
    refused(
        &run(&arguments)?,
        2,
        "usage: --operator-key is not 64 lowercase hex digits with an optional final line feed\n",
    );
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_snapshot_takes_a_revoked_key_id_in_its_revoking_form_only() -> TestResult {
    use std::os::unix::ffi::OsStrExt as _;
    let files = Files::new()?;
    let arguments = files.snapshot_arguments("out");
    let bare = hex(&[1; 32]);
    let upper = format!("ckr1-{}", hex(&[0xab; 32]).to_uppercase());
    for id in [bare.as_str(), "ckr1-short", upper.as_str()] {
        refused(
            &run(&followed_by(arguments.clone(), &[("--revoked-key-id", id)]))?,
            2,
            "usage: --revoked-key-id is not ckr1- and 64 lowercase hex digits\n",
        );
    }
    let revoking = followed_by(arguments.clone(), &[("--revoked-key-id", "key")]);
    refused(
        &run(&with_value(
            &revoking,
            "--revoked-key-id",
            OsStr::from_bytes(&[0xff]),
        ))?,
        2,
        "usage: --revoked-key-id is not UTF-8\n",
    );
    refused(
        &run(&followed_by(
            arguments,
            &[("--revoked-key-id", &format!("pkr1-{}", hex(&[1; 32])))],
        ))?,
        2,
        "usage: --revoked-key-id is not ckr1- and 64 lowercase hex digits\n",
    );
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_trust_snapshot_takes_each_optional_flag_once_and_a_plain_epoch() -> TestResult {
    let files = Files::new()?;
    let arguments = files.snapshot_arguments("out");
    let twice = [("--previous", "a"), ("--previous", "b")];
    let mut duplicated = followed_by(arguments.clone(), &twice);
    let at = duplicated
        .iter()
        .position(|argument| argument == "--operator-key")
        .ok_or("no operator flag")?;
    duplicated[at + 1] = files.file("missing");
    refused(
        &run(&duplicated)?,
        2,
        "usage: --previous may be given only once\n",
    );
    let public = public_hex(15);
    let off_curve = hex(&[2; 32]);
    for (extra, stderr) in [
        (
            vec![
                ("--previous", "a"),
                ("--previous-operator-key", public.as_str()),
                ("--previous-operator-key", public.as_str()),
            ],
            "usage: --previous-operator-key may be given only once\n",
        ),
        (
            vec![("--previous-operator-key", public.as_str())],
            "usage: --previous-operator-key needs --previous\n",
        ),
        (
            vec![("--previous", "a"), ("--previous-operator-key", "zz")],
            "usage: --previous-operator-key is not 64 lowercase hex digits\n",
        ),
        (
            vec![
                ("--previous", "a"),
                ("--previous-operator-key", off_curve.as_str()),
            ],
            "usage: --previous-operator-key is not an Ed25519 public key\n",
        ),
        (
            vec![("--policy-id", "other")],
            "usage: --policy-id is required exactly once\n",
        ),
        (
            vec![("--epoch", "1")],
            "usage: --epoch is required exactly once\n",
        ),
    ] {
        refused(&run(&followed_by(arguments.clone(), &extra))?, 2, stderr);
    }
    for epoch in ["0", "+1", "01", "-1", "18446744073709551616", ""] {
        refused(
            &run(&with_value(&arguments, "--epoch", OsStr::new(epoch)))?,
            2,
            "usage: --epoch is not a positive number\n",
        );
    }
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

/// Write `name` as the snapshot `from` after `edit`, signed again with the operator seed.
fn resigned(
    files: &Files,
    from: &str,
    name: &str,
    edit: impl FnOnce(&mut TrustPolicySnapshotV1),
) -> TestResult<String> {
    let mut snapshot = signed_snapshot(files, from)?;
    edit(&mut snapshot);
    let message = snapshot.operator_signature_message_v1()?;
    snapshot.operator_signature = SigningKey::from_bytes(&[15; 32]).sign(&message).to_bytes();
    fs::write(files.sandbox.path(name), snapshot.to_canonical_cbor()?)?;
    Ok(files.file(name))
}

/// The arguments of the epoch 2 snapshot `out` after `previous`.
fn successor_arguments(files: &Files, previous: &str, out: &str) -> Vec<std::ffi::OsString> {
    let arguments = followed_by(files.snapshot_arguments(out), &[("--previous", previous)]);
    with_value(&arguments, "--epoch", OsStr::new("2"))
}

#[test]
fn a_key_id_revoked_by_the_snapshot_is_refused_as_revoked() -> TestResult {
    let files = Files::new()?;
    let report = SigningKey::from_bytes(&[7; 32]).verifying_key();
    let revoked = conformance_revoked_key_id_v1(&key_id_v1(&report));
    let arguments = followed_by(
        files.snapshot_arguments("made.tps1"),
        &[("--revoked-key-id", &revoked)],
    );
    assert_eq!(run(&arguments)?.code, Some(0));
    let arguments = with_value(
        &files.standard_policy_arguments("policy.ctp1"),
        "--snapshot",
        OsStr::new(&files.file("made.tps1")),
    );
    assert_eq!(run(&arguments)?.code, Some(0));
    let policy = files.written("policy.ctp1")?;
    let snapshot = files.written("made.tps1")?;
    let trust = ConformanceTrustAdmissionV1::from_chain_v1(
        &[&policy],
        &[&snapshot],
        &[],
        &SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes(),
        ConformanceTrustAnchorV1 {
            epoch: 1,
            policy_digest: *blake3::hash(&policy).as_bytes(),
        },
        0,
    )?;
    assert_eq!(
        trust.admit_key_at(
            blake3::hash(&policy).as_bytes(),
            ConformanceTrustRoleV1::ReportSigning,
            &key_id_v1(&report),
        ),
        Err(ConformanceKeyRefusalV1::Revoked)
    );
    Ok(())
}

fn minimum(artifact_kind: &str, semantic_version: &str) -> MinimumArtifactVersionV1 {
    MinimumArtifactVersionV1 {
        artifact_kind: artifact_kind.to_owned(),
        semantic_version: semantic_version.to_owned(),
    }
}

#[test]
fn a_successor_takes_the_higher_minimum_version_and_drops_none() -> TestResult {
    let files = Files::new()?;
    assert_eq!(run(&files.snapshot_arguments("first.tps1"))?.code, Some(0));
    let draft = vec![
        minimum("execution-profile", "1.0.0"),
        minimum("fixture-provider-package", "1.0.0"),
    ];
    assert_eq!(
        signed_snapshot(&files, "first.tps1")?.minimum_versions,
        draft
    );
    let cases = [
        // The Draft version is higher; one kind is only in the Draft list, one only before.
        (
            vec![
                minimum("execution-profile", "1.0.0-rc.1"),
                minimum("kept-kind", "0.1.0"),
            ],
            vec![
                draft[0].clone(),
                draft[1].clone(),
                minimum("kept-kind", "0.1.0"),
            ],
        ),
        // The previous version is higher, or of equal precedence with another string.
        (
            vec![
                minimum("execution-profile", "2.0.0"),
                minimum("fixture-provider-package", "1.0.0+held"),
            ],
            vec![
                minimum("execution-profile", "2.0.0"),
                minimum("fixture-provider-package", "1.0.0+held"),
            ],
        ),
    ];
    for (index, (held, expected)) in cases.into_iter().enumerate() {
        let previous = resigned(&files, "first.tps1", &format!("held{index}"), |snapshot| {
            snapshot.minimum_versions = held;
        })?;
        let out = format!("next{index}");
        assert_eq!(
            run(&successor_arguments(&files, &previous, &out))?.code,
            Some(0)
        );
        assert_eq!(signed_snapshot(&files, &out)?.minimum_versions, expected);
    }
    Ok(())
}

#[test]
fn an_operator_key_change_needs_the_previous_operator_key() -> TestResult {
    let files = Files::new()?;
    assert_eq!(run(&files.snapshot_arguments("first.tps1"))?.code, Some(0));
    let previous = files.file("first.tps1");
    let mut arguments = with_value_os(
        successor_arguments(&files, &previous, "second.tps1"),
        "--operator-key",
        &files.file("seed8"),
    );
    refused(
        &run(&arguments)?,
        1,
        "refused: the previous record's trust root is not the expected operator key\n",
    );
    arguments.extend([
        "--previous-operator-key".into(),
        std::ffi::OsString::from(public_hex(15)),
    ]);
    assert_eq!(run(&arguments)?.code, Some(0));
    let snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&files.written("second.tps1")?)?;
    let operator = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    snapshot.verify_operator_signature_v1(&operator, "deployment-operator")?;
    assert_eq!(snapshot.trust_roots.len(), 1);
    assert_eq!(snapshot.trust_roots[0].public_key, operator);
    assert_eq!(
        snapshot.previous_snapshot_digest,
        Some(*blake3::hash(&files.written("first.tps1")?).as_bytes())
    );
    Ok(())
}

#[test]
fn a_previous_record_with_other_roots_or_no_consistent_predecessor_is_refused() -> TestResult {
    let files = Files::new()?;
    assert_eq!(run(&files.snapshot_arguments("first.tps1"))?.code, Some(0));
    let extra = resigned(&files, "first.tps1", "extra.tps1", |snapshot| {
        let mut root = snapshot.trust_roots[0].clone();
        root.key_id = "plugin-root".to_owned();
        root.public_key = [1; 32];
        snapshot.trust_roots.push(root);
    })?;
    // Signed by the operator key, but naming another key as its only root.
    let foreign = resigned(&files, "first.tps1", "foreign.tps1", |snapshot| {
        snapshot.trust_roots[0].public_key = [1; 32];
    })?;
    let linked_first = resigned(&files, "first.tps1", "linked.tps1", |snapshot| {
        snapshot.previous_snapshot_digest = Some([1; 32]);
    })?;
    let unlinked_later = resigned(&files, "first.tps1", "unlinked.tps1", |snapshot| {
        snapshot.epoch = 2;
    })?;
    for previous in [extra, foreign, linked_first, unlinked_later] {
        let arguments = successor_arguments(&files, &previous, "out");
        refused(
            &run(&arguments)?,
            1,
            "refused: the previous record breaks the single-root rule\n",
        );
    }

    let last = resigned(&files, "first.tps1", "last.tps1", |snapshot| {
        snapshot.epoch = u64::MAX;
        snapshot.previous_snapshot_digest = Some([1; 32]);
    })?;
    let arguments = successor_arguments(&files, &last, "out");
    refused(
        &run(&with_value_os(arguments, "--epoch", &u64::MAX.to_string()))?,
        1,
        "refused: the TPS1 snapshot's epoch is not after that of the previous one\n",
    );
    let oversized = files.file("oversized.tps1");
    fs::write(&oversized, vec![0; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 + 1])?;
    refused(
        &run(&successor_arguments(&files, &oversized, "out"))?,
        1,
        &format!(
            "refused: {oversized} is larger than {MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1} bytes\n"
        ),
    );
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}

#[test]
fn a_successor_cannot_hold_more_revocations_than_a_record_may() -> TestResult {
    let files = Files::new()?;
    assert_eq!(run(&files.snapshot_arguments("first.tps1"))?.code, Some(0));
    let full = resigned(&files, "first.tps1", "full.tps1", |snapshot| {
        snapshot.revoked_artifact_digests = (0..4096_u16)
            .map(|index| {
                let mut digest = [0; 32];
                digest[..2].copy_from_slice(&index.to_be_bytes());
                digest
            })
            .collect();
    })?;
    assert_eq!(
        run(&successor_arguments(&files, &full, "same.tps1"))?.code,
        Some(0)
    );
    let mut arguments = successor_arguments(&files, &full, "out");
    arguments.extend([
        "--revoked-artifact".into(),
        std::ffi::OsString::from(hex(&[0xff; 32])),
    ]);
    refused(
        &run(&arguments)?,
        1,
        "refused: TPS1 trust-policy snapshot field is out of bounds\n",
    );
    Ok(())
}

#[test]
fn an_unusable_destination_takes_no_key_or_snapshot() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let files = Files::new()?;
    std::os::unix::fs::symlink("nowhere", files.sandbox.path("dangling"))?;
    let readonly = files.sandbox.path("readonly");
    let unreadable = files.sandbox.path("unreadable");
    for (directory, mode) in [(&readonly, 0o555), (&unreadable, 0o333)] {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(mode))?;
    }
    for out in [
        files.file("dangling"),
        files.file("slash/"),
        String::new(),
        files.file("readonly/out"),
        files.file("unreadable/out"),
    ] {
        let snapshot = with_value(&files.snapshot_arguments("out"), "--out", OsStr::new(&out));
        let key = strings(&["generate-key", "--out", &out]);
        for result in [run(&snapshot)?, run(&key)?] {
            assert_eq!(result.code, Some(1), "{out}");
            assert!(
                result
                    .stderr
                    .starts_with(&format!("refused: cannot write {out}: ")),
                "{}",
                result.stderr
            );
            if out.is_empty() {
                assert_eq!(result.stderr, "refused: cannot write : it names no file\n");
            }
        }
    }
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755))?;
    assert_eq!(fs::read_dir(&unreadable)?.count(), 0);
    assert_eq!(fs::read_dir(&readonly)?.count(), 0);
    Ok(())
}

#[test]
fn a_key_is_private_under_a_permissive_umask_and_may_be_named_relatively() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    let files = Files::new()?;
    let output = Command::new("sh")
        .args(["-c", "umask 000 && exec \"$0\" generate-key --out key.seed"])
        .arg(env!("CARGO_BIN_EXE_sign-conformance-report"))
        .current_dir(&files.sandbox.root)
        .output()?;
    assert_eq!(output.status.code(), Some(0));
    let mode = fs::metadata(files.sandbox.path("key.seed"))?
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    Ok(())
}

#[test]
fn a_key_that_would_not_be_readable_by_its_owner_is_not_written() -> TestResult {
    let files = Files::new()?;
    let out = files.file("key.seed");
    let output = Command::new("sh")
        .args(["-c", "umask 277 && exec \"$0\" generate-key --out \"$1\""])
        .args([env!("CARGO_BIN_EXE_sign-conformance-report"), out.as_str()])
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stderr)?,
        format!(
            "refused: cannot write {out}: it cannot be made readable and writable by its owner alone\n"
        )
    );
    assert!(!files.sandbox.path("key.seed").exists());
    let leftovers = fs::read_dir(&files.sandbox.root)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftovers, 0);
    Ok(())
}

#[test]
fn a_draft_snapshot_is_continued_under_its_own_root_as_the_previous_operator_key() -> TestResult {
    let files = Files::new()?;
    let draft = TrustPolicySnapshotV1::from_canonical_cbor(&fixture()?.snapshot)?;
    let previous = files.file("snapshot.tps1");
    let arguments = with_value_os(
        successor_arguments(&files, &previous, "second.tps1"),
        "--policy-id",
        &draft.policy_id,
    );
    let mut arguments = with_value_os(arguments, "--epoch", &(draft.epoch + 1).to_string());
    arguments.extend([
        "--previous-operator-key".into(),
        std::ffi::OsString::from(hex(&draft.trust_roots[0].public_key)),
    ]);
    let result = run(&arguments)?;
    assert_eq!(result.code, Some(0), "{}", result.stderr);
    signed_snapshot(&files, "second.tps1")?;
    Ok(())
}

/// The policy arguments writing `out` over the snapshot `snapshot`, after the record
/// `previous.ctp1` that binds the snapshot `bound`.
fn following(files: &Files, out: &str, snapshot: &str, bound: &str) -> Vec<std::ffi::OsString> {
    let previous = files.file("previous.ctp1");
    let bound = files.file(bound);
    let flags = [
        ("--previous", previous.as_str()),
        ("--previous-snapshot", bound.as_str()),
    ];
    let arguments = policy_with(files, out, &flags);
    with_value(&arguments, "--snapshot", OsStr::new(&files.file(snapshot)))
}

/// Files with the snapshot `first.tps1`, its successor `second.tps1` and `previous.ctp1`, a
/// record that binds the first and needs protocol 2.0.0.
fn chain_files() -> TestResult<Files> {
    let files = Files::new()?;
    assert_eq!(run(&files.snapshot_arguments("first.tps1"))?.code, Some(0));
    let first = files.file("first.tps1");
    assert_eq!(
        run(&successor_arguments(&files, &first, "second.tps1"))?.code,
        Some(0)
    );
    let digest = *blake3::hash(&files.written("first.tps1")?).as_bytes();
    let previous = policy_bytes(|policy| {
        policy.trust_policy_snapshot_digest = digest;
        "2.0.0".clone_into(&mut policy.minimum_evaluator_protocol_version);
    })?;
    fs::write(files.sandbox.path("previous.ctp1"), previous)?;
    Ok(files)
}

#[test]
fn a_later_trust_policy_binds_the_previous_snapshot_or_its_successor() -> TestResult {
    let files = chain_files()?;
    for (out, snapshot) in [("same.ctp1", "first.tps1"), ("next.ctp1", "second.tps1")] {
        let arguments = with_value_os(
            following(&files, out, snapshot, "first.tps1"),
            "--minimum-protocol-version",
            "2.0.0",
        );
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(0), "{}", result.stderr);
    }
    Ok(())
}

#[test]
fn a_later_trust_policy_that_readers_would_refuse_is_not_signed() -> TestResult {
    let files = chain_files()?;
    resigned(&files, "second.tps1", "roots.tps1", |snapshot| {
        let mut root = snapshot.trust_roots[0].clone();
        root.key_id = "plugin-root".to_owned();
        root.public_key = [1; 32];
        snapshot.trust_roots.push(root);
    })?;
    resigned(&files, "second.tps1", "foreign.tps1", |snapshot| {
        snapshot.trust_roots[0].public_key = [1; 32];
    })?;
    fs::write(files.sandbox.path("junk.tps1"), b"not TPS1")?;
    let unbound = "refused: the previous record does not bind --previous-snapshot\n";
    let single_root = "refused: --snapshot breaks the single-root rule\n";
    for (snapshot, bound, minimum, stderr) in [
        ("first.tps1", "second.tps1", "2.0.0", unbound),
        ("first.tps1", "junk.tps1", "2.0.0", unbound),
        ("roots.tps1", "first.tps1", "2.0.0", single_root),
        ("foreign.tps1", "first.tps1", "2.0.0", single_root),
        (
            "snapshot.tps1",
            "first.tps1",
            "2.0.0",
            "refused: the TPS1 snapshot does not name the previous one as its predecessor\n",
        ),
        (
            "second.tps1",
            "first.tps1",
            "1.0.0",
            "refused: a CTP1 record lowers the minimum evaluator protocol version\n",
        ),
    ] {
        let arguments = with_value_os(
            following(&files, "out", snapshot, bound),
            "--minimum-protocol-version",
            minimum,
        );
        refused(&run(&arguments)?, 1, stderr);
    }

    let absent = files.file("absent.tps1");
    let result = run(&following(&files, "out", "first.tps1", "absent.tps1"))?;
    assert_eq!(result.code, Some(1));
    assert!(
        result
            .stderr
            .starts_with(&format!("refused: cannot read {absent}")),
        "{}",
        result.stderr
    );
    // A record that binds bytes which are not a TPS1.
    let digest = *blake3::hash(b"not TPS1").as_bytes();
    let binds_junk = policy_bytes(|policy| policy.trust_policy_snapshot_digest = digest)?;
    fs::write(files.sandbox.path("previous.ctp1"), binds_junk)?;
    refused(
        &run(&following(&files, "out", "first.tps1", "junk.tps1"))?,
        1,
        "refused: invalid TPS1 trust-policy snapshot encoding\n",
    );

    let previous = files.file("previous.ctp1");
    let first = files.file("first.tps1");
    for (flags, stderr) in [
        (
            vec![("--previous", previous.as_str())],
            "usage: --previous and --previous-snapshot go together\n",
        ),
        (
            vec![("--previous-snapshot", first.as_str())],
            "usage: --previous and --previous-snapshot go together\n",
        ),
        (
            vec![
                ("--previous", previous.as_str()),
                ("--previous-snapshot", first.as_str()),
                ("--previous-snapshot", first.as_str()),
            ],
            "usage: --previous-snapshot may be given only once\n",
        ),
    ] {
        refused(&run(&policy_with(&files, "out", &flags))?, 2, stderr);
    }
    assert!(!files.sandbox.path("out").exists());
    Ok(())
}
