#![cfg(target_os = "linux")]
//! Process tests of the `publish-conformance-report` command line over a real store.

pub mod support;

use pos_conformance::conformance_publication::{
    ConformancePublicationErrorV1, EvaluatorReleaseErrorV1,
    MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
};
use pos_conformance::{
    ClaimLayerV1, ConformanceArtifactKindV1, ConformanceConflictKindV1,
    ConformanceConflictResolutionV1, ConformanceConflictSegmentV1, ConformanceConflictV1,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceHistoryV1, ConformanceRetentionV1,
    ConformanceTrustAdmissionErrorV1, ConformanceWithdrawalReasonV1, ConformanceWithdrawalV1,
    TrustPolicySnapshotV1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::KeyRoleV1;
use pos_crypto::dsse::DsseParseErrorV1;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;
use support::publication_fixture::{
    chs1, copy_tree, hex, operator, policy_bytes, release_envelope, signer_key_id,
    standard_release, Inputs, Sandbox,
};
use support::TestResult;

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run<S: AsRef<OsStr>>(arguments: &[S]) -> TestResult<Run> {
    let output = Command::new(env!("CARGO_BIN_EXE_publish-conformance-report"))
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

/// The inputs of one report, written as files in a sandbox.
struct Cli {
    sandbox: Sandbox,
    inputs: Inputs,
}

impl Cli {
    fn new() -> TestResult<Self> {
        let sandbox = Sandbox::new()?;
        let inputs = Inputs::new()?;
        let files: [(&str, &[u8]); 9] = [
            ("envelope.json", &inputs.envelope),
            ("subject.bin", &inputs.subject),
            ("profile.cpf1", &inputs.profile),
            ("bundle.cfb1", &inputs.fixture_bundle),
            ("evaluator.bin", &inputs.evaluator),
            ("release.json", &inputs.evaluator_release),
            ("limitations.md", &inputs.limitations),
            ("policy.ctp1", &inputs.chain[0]),
            ("snapshot.tps1", &inputs.snapshots[0]),
        ];
        for (name, bytes) in files {
            fs::write(sandbox.path(name), bytes)?;
        }
        Ok(Self { sandbox, inputs })
    }

    fn file(&self, name: &str) -> String {
        self.sandbox.path(name).to_string_lossy().into_owned()
    }

    fn pins(&self) -> Vec<String> {
        strings(&[
            "--operator-key",
            &hex(&operator().verifying_key().to_bytes()),
            "--anchor-epoch",
            "1",
            "--anchor-digest",
            &hex(&self.inputs.pins.anchor.policy_digest),
            "--at",
            "2027-01-15T08:00:00Z",
        ])
    }

    fn trust_files(&self) -> Vec<String> {
        vec![
            "--trust-policy".to_owned(),
            self.file("policy.ctp1"),
            "--trust-snapshot".to_owned(),
            self.file("snapshot.tps1"),
        ]
    }

    fn publish_report(&self, store: &str) -> TestResult<Run> {
        let mut arguments = strings(&["publish-report", store]);
        for (flag, name) in [
            ("--envelope", "envelope.json"),
            ("--subject", "subject.bin"),
            ("--profile", "profile.cpf1"),
            ("--fixture-bundle", "bundle.cfb1"),
            ("--evaluator", "evaluator.bin"),
            ("--evaluator-release", "release.json"),
            ("--limitations", "limitations.md"),
        ] {
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments.extend(self.trust_files());
        arguments.extend(self.pins());
        run(&arguments)
    }

    fn verify(&self, store: &str, with_trust: bool) -> TestResult<Run> {
        let mut arguments = strings(&[
            "verify",
            store,
            "--report-digest",
            &hex(&self.inputs.report.report_digest),
        ]);
        arguments.extend(self.pins());
        if with_trust {
            arguments.extend(self.trust_files());
        }
        run(&arguments)
    }

    /// Publish `history` and `record`, written as files, and return the command's result.
    fn publish_governance(
        &self,
        store: &str,
        history: &ConformanceHistoryV1,
        record: &[u8],
    ) -> TestResult<Run> {
        fs::write(self.sandbox.path("history.chs1"), chs1(history)?)?;
        fs::write(self.sandbox.path("record.cbor"), record)?;
        let mut arguments = strings(&["publish-governance", store]);
        arguments.extend([
            "--history".to_owned(),
            self.file("history.chs1"),
            "--record".to_owned(),
            self.file("record.cbor"),
        ]);
        arguments.extend(self.trust_files());
        arguments.extend(self.pins());
        run(&arguments)
    }
}

#[test]
fn every_command_succeeds_with_one_line_of_output() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    let report = hex(&cli.inputs.report.report_digest);
    let profile = hex(&cli.inputs.report.profile_digest);

    let init = run(&["init", &store])?;
    assert_eq!(
        (init.code, init.stdout.as_str()),
        (Some(0), "initialized\n")
    );

    let published = cli.publish_report(&store)?;
    assert_eq!(published.code, Some(0), "{}", published.stderr);
    assert_eq!(published.stdout, format!("{report} published\n"));
    let again = cli.publish_report(&store)?;
    assert_eq!(again.stdout, format!("{report} already-published\n"));

    let verified = cli.verify(&store, false)?;
    assert_eq!(verified.code, Some(0), "{}", verified.stderr);
    assert_eq!(verified.stdout, format!("{report} verified\n"));

    let copy = cli.file("copy");
    copy_tree(&cli.sandbox.path("store"), &cli.sandbox.path("copy"))?;
    let air_gapped = cli.verify(&copy, true)?;
    assert_eq!(air_gapped.code, Some(0), "{}", air_gapped.stderr);
    assert_eq!(air_gapped.stdout, format!("{report} verified\n"));

    let withdrawal = {
        let mut record = ConformanceWithdrawalV1 {
            withdrawn_report_digest: cli.inputs.report.report_digest,
            withdrawn_claim_layers: vec![ClaimLayerV1::ArtifactIntegrity],
            reason: ConformanceWithdrawalReasonV1::SubmitterRequest,
            source: None,
            epoch: 1,
            signer_key_id: signer_key_id(),
            record_digest: [0; 32],
        };
        record.record_digest = record.computed_record_digest();
        record
    };
    let first = ConformanceHistoryV1::new(cli.inputs.report.profile_digest)
        .append(Kind::Withdrawal, withdrawal.record_digest);
    let governed = cli.publish_governance(&store, &first, &withdrawal.to_canonical_cbor()?)?;
    assert_eq!(governed.code, Some(0), "{}", governed.stderr);
    assert_eq!(governed.stdout, format!("{profile} 1 published\n"));
    let flagged = cli.verify(&store, false)?;
    assert_eq!(flagged.stdout, format!("{report} verified withdrawn\n"));

    let retention = ConformanceRetentionV1::new(
        cli.inputs.report.report_digest,
        ConformanceArtifactKindV1::Report,
        "2025-01-01",
        0,
    )?;
    let second = first.append(Kind::Retention, retention.record_digest);
    let governed = cli.publish_governance(&store, &second, &retention.to_canonical_cbor()?)?;
    assert_eq!(governed.stdout, format!("{profile} 2 published\n"));
    let removed = run(&strings(&[
        "remove",
        &store,
        "--retention-record",
        &hex(&retention.record_digest),
        "--profile-digest",
        &profile,
        "--today",
        "2027-01-01",
        "--current-stable-major",
        "2",
    ]))?;
    assert_eq!(removed.code, Some(0), "{}", removed.stderr);
    assert_eq!(removed.stdout, format!("{report} removed\n"));

    let gone = cli.verify(&store, false)?;
    assert_eq!(gone.code, Some(1));
    assert!(gone.stdout.is_empty());
    assert!(gone.stderr.starts_with("refused: "), "{}", gone.stderr);
    Ok(())
}

#[test]
fn a_conflict_is_published_with_its_segment_file() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    run(&["init", &store])?;
    let profile = cli.inputs.report.profile_digest;
    let segments = ConformanceConflictSegmentV1::list(&[cli.inputs.report.report_digest])?;
    let segment = segments.first().ok_or("no segment")?;
    let mut conflict = ConformanceConflictV1 {
        kind: ConformanceConflictKindV1::ConflictOfInterest,
        profile_digest: profile,
        report_count: 1,
        first_segment: Some(segment.record_digest),
        first_coordinate: None,
        disclosure_digest: [5; 32],
        raised_by: "carol".to_owned(),
        epoch: 1,
        resolution: ConformanceConflictResolutionV1::Open,
        resolving_profile_digest: None,
        record_digest: [0; 32],
    };
    conflict.record_digest = conflict.computed_record_digest();
    let history = ConformanceHistoryV1::new(profile).append(Kind::Conflict, conflict.record_digest);
    fs::write(cli.sandbox.path("history.chs1"), chs1(&history)?)?;
    fs::write(
        cli.sandbox.path("record.cbor"),
        conflict.to_canonical_cbor()?,
    )?;
    fs::write(
        cli.sandbox.path("segment.cbor"),
        segment.to_canonical_cbor()?,
    )?;
    let mut arguments = strings(&["publish-governance", &store]);
    arguments.extend([
        "--history".to_owned(),
        cli.file("history.chs1"),
        "--record".to_owned(),
        cli.file("record.cbor"),
        "--segment".to_owned(),
        cli.file("segment.cbor"),
    ]);
    arguments.extend(cli.trust_files());
    arguments.extend(cli.pins());
    let governed = run(&arguments)?;
    assert_eq!(governed.code, Some(0), "{}", governed.stderr);
    assert_eq!(governed.stdout, format!("{} 1 published\n", hex(&profile)));
    Ok(())
}

#[test]
fn a_refusal_is_one_line_on_stderr_with_exit_one() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    run(&["init", &store])?;
    let existing = run(&["init", &store])?;
    assert_eq!(existing.code, Some(1));
    assert!(
        existing.stderr.starts_with("refused: "),
        "{}",
        existing.stderr
    );
    assert!(existing.stdout.is_empty());

    let missing_store = cli.verify(&cli.file("missing"), false)?;
    assert_eq!(missing_store.code, Some(1));
    assert!(missing_store.stderr.starts_with("refused: "));

    let unreadable = run(&strings(&[
        "publish-report",
        &store,
        "--envelope",
        &cli.file("nothing"),
    ]))?;
    assert_eq!(unreadable.code, Some(1));
    assert!(unreadable.stderr.starts_with("refused: cannot read "));

    let endless = run(&strings(&[
        "publish-report",
        &store,
        "--envelope",
        "/dev/zero",
    ]))?;
    assert_eq!(endless.code, Some(1));
    assert!(endless.stderr.contains("size bound"), "{}", endless.stderr);
    Ok(())
}

#[test]
fn bad_usage_exits_two_with_a_usage_line() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    let digest = hex(&cli.inputs.report.report_digest);
    let operator_key = hex(&operator().verifying_key().to_bytes());
    let anchor = hex(&cli.inputs.pins.anchor.policy_digest);
    let verify = |digest: &str, key: &str, epoch: &str, at: &str| {
        strings(&[
            "verify",
            &store,
            "--report-digest",
            digest,
            "--operator-key",
            key,
            "--anchor-epoch",
            epoch,
            "--anchor-digest",
            &anchor,
            "--at",
            at,
        ])
    };
    let at = "2027-01-15T08:00:00Z";
    let with_pins = |mut arguments: Vec<String>| {
        arguments.extend(cli.pins());
        arguments
    };
    let policy_only = with_pins(strings(&[
        "verify",
        &store,
        "--report-digest",
        &digest,
        "--trust-policy",
        &cli.file("policy.ctp1"),
    ]));
    let snapshot_only = with_pins(strings(&[
        "verify",
        &store,
        "--report-digest",
        &digest,
        "--trust-snapshot",
        &cli.file("snapshot.tps1"),
    ]));
    let mut no_snapshot = strings(&["publish-report", &store]);
    for (flag, name) in [
        ("--envelope", "envelope.json"),
        ("--subject", "subject.bin"),
        ("--profile", "profile.cpf1"),
        ("--fixture-bundle", "bundle.cfb1"),
        ("--evaluator", "evaluator.bin"),
        ("--evaluator-release", "release.json"),
        ("--limitations", "limitations.md"),
        ("--trust-policy", "policy.ctp1"),
    ] {
        no_snapshot.extend([flag.to_owned(), cli.file(name)]);
    }
    no_snapshot.extend(cli.pins());
    let cases: Vec<Vec<String>> = vec![
        policy_only,
        snapshot_only,
        no_snapshot,
        Vec::new(),
        strings(&["init"]),
        strings(&["bogus", &store]),
        strings(&["init", &store, "--unexpected", "1"]),
        strings(&["verify", &store, "--report-digest"]),
        with_pins(strings(&["verify", &store])),
        with_pins(strings(&[
            "verify",
            &store,
            "--report-digest",
            &digest,
            "--report-digest",
            &digest,
        ])),
        verify("not-hex", &operator_key, "1", at),
        verify(&digest, "00", "1", at),
        verify(&digest, &operator_key, "x", at),
        verify(&digest, &operator_key, "1", "yesterday"),
        strings(&["verify", &store, "--report-digest", &digest]),
        strings(&["remove", &store, "--retention-record", "zz"]),
    ];
    for arguments in cases {
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(2), "{arguments:?}: {}", result.stderr);
        assert!(result.stderr.starts_with("usage: "), "{}", result.stderr);
        assert!(result.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn a_non_utf8_argument_exits_two() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    let digest = hex(&cli.inputs.report.report_digest);
    let not_utf8 = Command::new(env!("CARGO_BIN_EXE_publish-conformance-report"))
        .args([
            OsStr::new("remove"),
            OsStr::new(&store),
            OsStr::new("--retention-record"),
            OsStr::new(&digest),
            OsStr::new("--profile-digest"),
            OsStr::new(&digest),
            OsStr::new("--today"),
            OsStr::from_bytes(&[0xff]),
            OsStr::new("--current-stable-major"),
            OsStr::new("2"),
        ])
        .output()?;
    assert_eq!(not_utf8.status.code(), Some(2));
    Ok(())
}

fn files_for(cli: &Cli, store: &str, replaced: Option<&str>) -> Vec<String> {
    let mut arguments = strings(&["publish-report", store]);
    for (flag, name) in [
        ("--envelope", "envelope.json"),
        ("--subject", "subject.bin"),
        ("--profile", "profile.cpf1"),
        ("--fixture-bundle", "bundle.cfb1"),
        ("--evaluator", "evaluator.bin"),
        ("--evaluator-release", "release.json"),
        ("--limitations", "limitations.md"),
        ("--trust-policy", "policy.ctp1"),
        ("--trust-snapshot", "snapshot.tps1"),
    ] {
        let path = if replaced == Some(flag) {
            cli.file("absent")
        } else {
            cli.file(name)
        };
        arguments.extend([flag.to_owned(), path]);
    }
    arguments.extend(cli.pins());
    arguments
}

#[test]
fn an_unreadable_input_or_missing_store_is_refused_at_its_own_step() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    run(&["init", &store])?;
    for flag in [
        "--envelope",
        "--subject",
        "--profile",
        "--fixture-bundle",
        "--evaluator",
        "--evaluator-release",
        "--limitations",
        "--trust-policy",
        "--trust-snapshot",
    ] {
        let result = run(&files_for(&cli, &store, Some(flag)))?;
        assert_eq!(result.code, Some(1), "{flag}: {}", result.stderr);
        assert!(result.stderr.starts_with("refused: cannot read "));
    }
    let missing_store = run(&files_for(&cli, &cli.file("missing"), None))?;
    assert_eq!(missing_store.code, Some(1));

    fs::write(cli.sandbox.path("junk"), b"x")?;
    let junk = cli.file("junk");
    let governance = |history: &str, record: &str, policy: &str, snapshot: &str, store: &str| {
        let mut arguments = strings(&[
            "publish-governance",
            store,
            "--history",
            history,
            "--record",
            record,
            "--trust-policy",
            policy,
            "--trust-snapshot",
            snapshot,
        ]);
        arguments.extend(cli.pins());
        arguments
    };
    let absent = cli.file("absent");
    let policy = cli.file("policy.ctp1");
    let snapshot = cli.file("snapshot.tps1");
    for arguments in [
        governance(&absent, &junk, &policy, &snapshot, &store),
        governance(&junk, &absent, &policy, &snapshot, &store),
        governance(&junk, &junk, &absent, &snapshot, &store),
        governance(&junk, &junk, &policy, &snapshot, &cli.file("missing")),
        [
            governance(&junk, &junk, &policy, &snapshot, &store),
            strings(&["--segment", &absent]),
        ]
        .concat(),
    ] {
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(1), "{arguments:?}: {}", result.stderr);
    }
    let mut verify = cli.verify(&store, false)?;
    assert_eq!(verify.code, Some(1));
    verify = run(&{
        let mut arguments = strings(&[
            "verify",
            &store,
            "--report-digest",
            &hex(&cli.inputs.report.report_digest),
            "--trust-policy",
            &absent,
            "--trust-snapshot",
            &snapshot,
        ]);
        arguments.extend(cli.pins());
        arguments
    })?;
    assert_eq!(verify.code, Some(1));
    let remove = run(&strings(&[
        "remove",
        &cli.file("missing"),
        "--retention-record",
        &hex(&[1; 32]),
        "--profile-digest",
        &hex(&[2; 32]),
        "--today",
        "2027-01-01",
        "--current-stable-major",
        "2",
    ]))?;
    assert_eq!(remove.code, Some(1));
    Ok(())
}

#[test]
fn an_input_file_is_refused_only_beyond_its_size_bound() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    run(&["init", &store])?;
    let too_large = format!(
        "refused: {}\n",
        ConformancePublicationErrorV1::InputTooLarge
    );
    // A file at the bound is read, and then matches no digest the chain binds.
    fs::write(
        cli.sandbox.path("snapshot.tps1"),
        vec![0_u8; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1],
    )?;
    let missing = ConformancePublicationErrorV1::TrustBundle(
        ConformanceTrustAdmissionErrorV1::SnapshotMissing,
    );
    let at_bound = cli.publish_report(&store)?;
    assert_eq!(at_bound.code, Some(1));
    assert_eq!(at_bound.stderr, format!("refused: {missing}\n"));
    fs::write(
        cli.sandbox.path("snapshot.tps1"),
        vec![0_u8; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 + 1],
    )?;
    let beyond = cli.publish_report(&store)?;
    assert_eq!(beyond.code, Some(1));
    assert_eq!(beyond.stderr, too_large);
    Ok(())
}

#[test]
fn a_release_the_evaluator_does_not_have_refuses_the_publication() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    run(&["init", &store])?;
    let release = cli.sandbox.path("release.json");
    let malformed = ConformancePublicationErrorV1::EvaluatorRelease(
        EvaluatorReleaseErrorV1::BoundedParse(DsseParseErrorV1::Malformed),
    );
    fs::write(
        &release,
        vec![b' '; MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1],
    )?;
    let at_bound = cli.publish_report(&store)?;
    assert_eq!(at_bound.code, Some(1));
    assert_eq!(at_bound.stderr, format!("refused: {malformed}\n"));
    fs::write(
        &release,
        vec![b' '; MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1 + 1],
    )?;
    let beyond = cli.publish_report(&store)?;
    assert_eq!(beyond.code, Some(1));
    assert_eq!(
        beyond.stderr,
        format!(
            "refused: {}\n",
            ConformancePublicationErrorV1::InputTooLarge
        )
    );
    let other = release_envelope(
        b"another evaluator",
        &standard_release(),
        KeyRoleV1::ConformanceEvaluatorSigning,
        9,
    )?;
    fs::write(&release, other)?;
    let foreign = cli.publish_report(&store)?;
    assert_eq!(foreign.code, Some(1));
    assert_eq!(
        foreign.stderr,
        format!(
            "refused: {}\n",
            ConformancePublicationErrorV1::EvaluatorRelease(EvaluatorReleaseErrorV1::SubjectDigest)
        )
    );
    assert!(foreign.stdout.is_empty());
    Ok(())
}

#[test]
fn a_flag_that_cannot_be_read_is_a_usage_error_at_its_own_step() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    let mut bad_at = files_for(&cli, &store, None);
    let at = bad_at.len() - 1;
    bad_at[at] = "tomorrow".to_owned();
    let mut cases = vec![bad_at];
    for command in ["publish-report", "publish-governance", "remove"] {
        cases.push(strings(&[command, &store, "--bogus", "1"]));
    }
    cases.push(strings(&[
        "remove",
        &store,
        "--retention-record",
        &hex(&[1; 32]),
        "--profile-digest",
        "zz",
    ]));
    cases.push(strings(&[
        "remove",
        &store,
        "--retention-record",
        &hex(&[1; 32]),
        "--profile-digest",
        &hex(&[2; 32]),
        "--today",
        "2027-01-01",
        "--current-stable-major",
        "many",
    ]));
    let mut anchor = strings(&["verify", &store, "--report-digest", &hex(&[1; 32])]);
    anchor.extend(strings(&[
        "--operator-key",
        &hex(&[1; 32]),
        "--anchor-epoch",
        "1",
        "--anchor-digest",
        "zz",
        "--at",
        "2027-01-15T08:00:00Z",
    ]));
    cases.push(anchor);
    for arguments in cases {
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(2), "{arguments:?}: {}", result.stderr);
    }
    let digest = hex(&[1; 32]);
    let mut raw: Vec<OsString> = ["verify", &store, "--report-digest", &digest]
        .iter()
        .map(OsString::from)
        .collect();
    raw.extend(
        [
            "--operator-key",
            &digest,
            "--anchor-epoch",
            "1",
            "--anchor-digest",
            &digest,
        ]
        .iter()
        .map(OsString::from),
    );
    raw.extend([
        OsString::from("--at"),
        OsStr::from_bytes(&[0xff]).to_owned(),
    ]);
    assert_eq!(run(&raw)?.code, Some(2));
    let mut epoch = raw[..4].to_vec();
    epoch.extend([
        OsString::from("--operator-key"),
        OsString::from(&digest),
        OsString::from("--anchor-epoch"),
        OsStr::from_bytes(&[0xff]).to_owned(),
    ]);
    assert_eq!(run(&epoch)?.code, Some(2));
    Ok(())
}

#[test]
fn each_epoch_may_bring_its_own_snapshot() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    run(&["init", &store])?;
    let first = &cli.inputs.snapshots[0];
    let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(first)?;
    snapshot.epoch += 1;
    snapshot.previous_snapshot_digest = Some(*blake3::hash(first).as_bytes());
    let second = snapshot.to_canonical_cbor()?;
    let newer = policy_bytes(|policy| {
        policy.epoch = 2;
        policy.previous_policy_digest = Some(*blake3::hash(&cli.inputs.chain[0]).as_bytes());
        policy.trust_policy_snapshot_digest = *blake3::hash(&second).as_bytes();
    })?;
    fs::write(cli.sandbox.path("newer.ctp1"), newer)?;
    fs::write(cli.sandbox.path("second.tps1"), second)?;
    let chain = strings(&["--trust-policy", &cli.file("newer.ctp1")]);
    let added = strings(&["--trust-snapshot", &cli.file("second.tps1")]);

    let without = [files_for(&cli, &store, None), chain].concat();
    let missing = ConformancePublicationErrorV1::TrustBundle(
        ConformanceTrustAdmissionErrorV1::SnapshotMissing,
    );
    let refused = run(&without)?;
    assert_eq!(refused.code, Some(1));
    assert_eq!(refused.stderr, format!("refused: {missing}\n"));

    let too_many = [without.clone(), added.clone(), added.clone()].concat();
    let usage = run(&too_many)?;
    assert_eq!(usage.code, Some(2));
    assert_eq!(
        usage.stderr,
        "usage: give --trust-snapshot at least once and at most as often as --trust-policy\n"
    );

    let published = run(&[without, added].concat())?;
    assert_eq!(published.code, Some(0), "{}", published.stderr);
    let verified = cli.verify(&store, false)?;
    assert_eq!(verified.code, Some(0), "{}", verified.stderr);
    Ok(())
}
