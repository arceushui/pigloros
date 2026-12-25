#![cfg(target_os = "linux")]
//! Process tests of the `publish-conformance-report` command line over a real store.

use crate::support::publication_fixture::{
    build_provenance, chs1, copy_tree, hex, newest_anchor, operator, policy_bytes,
    release_envelope, signer_key_id, standard_release, Inputs, Sandbox, HISTORY_SEED, STORE_ID,
    VALID_THROUGH,
};
use crate::support::revocations::{recorded_nodes, revoke};
use crate::support::TestResult;
use pos_conformance::conformance_publication::{
    ConformancePublicationErrorV1, ConformancePublicationStorePortV1, EvaluatorReleaseErrorV1,
    FilesystemPublicationStoreV1, MAX_EVALUATOR_RELEASE_ATTESTATION_BYTES_V1,
};
use pos_conformance::{
    ClaimLayerV1, ConformanceArtifactKindV1, ConformanceConflictKindV1,
    ConformanceConflictResolutionV1, ConformanceConflictSegmentV1, ConformanceConflictV1,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceHistoryV1, ConformanceRetentionV1,
    ConformanceRevocationKindV1, ConformanceTrustAdmissionErrorV1, ConformanceWithdrawalReasonV1,
    ConformanceWithdrawalV1, TrustPolicySnapshotV1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::KeyRoleV1;
use pos_crypto::dsse::DsseParseErrorV1;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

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
        let seed = format!("{HISTORY_SEED:02x}").repeat(32) + "\n";
        let provenance = build_provenance();
        let files: [(&str, &[u8]); 11] = [
            ("history.seed", seed.as_bytes()),
            ("provenance.json", &provenance),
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

    /// The pin of the newest checkpoint of `store`, or of no checkpoint for no store.
    fn history_pins(store: &str) -> Vec<String> {
        let (sequence, digest) = newest_anchor(Path::new(store)).map_or((1, [0; 32]), |anchor| {
            (anchor.sequence, anchor.checkpoint_digest)
        });
        strings(&[
            "--history-sequence",
            &sequence.to_string(),
            "--history-digest",
            &hex(&digest),
        ])
    }

    fn signer(&self) -> Vec<String> {
        strings(&[
            "--history-key",
            &self.file("history.seed"),
            "--valid-through",
            VALID_THROUGH,
        ])
    }

    /// The trust, history pin and signer flags of a writing command.
    fn writing(&self, store: &str) -> Vec<String> {
        [
            self.trust_files(),
            self.pins(),
            Self::history_pins(store),
            self.signer(),
        ]
        .concat()
    }

    fn init_arguments(&self, store: &str) -> Vec<String> {
        [
            strings(&["init", store, "--store-id", STORE_ID]),
            self.trust_files(),
            self.pins(),
            self.signer(),
        ]
        .concat()
    }

    fn init(&self, store: &str) -> TestResult<Run> {
        run(&self.init_arguments(store))
    }

    /// The `publish-report` input flags, with the file of `replaced` absent.
    fn report_files(&self, store: &str, replaced: Option<&str>) -> Vec<String> {
        let mut arguments = strings(&["publish-report", store]);
        for (flag, name) in [
            ("--envelope", "envelope.json"),
            ("--subject", "subject.bin"),
            ("--profile", "profile.cpf1"),
            ("--fixture-bundle", "bundle.cfb1"),
            ("--evaluator", "evaluator.bin"),
            ("--evaluator-release", "release.json"),
            ("--limitations", "limitations.md"),
            ("--build-provenance", "provenance.json"),
        ] {
            let name = if replaced == Some(flag) {
                "absent"
            } else {
                name
            };
            arguments.extend([flag.to_owned(), self.file(name)]);
        }
        arguments
    }

    fn publish_report(&self, store: &str) -> TestResult<Run> {
        run(&[self.report_files(store, None), self.writing(store)].concat())
    }

    fn verify_arguments(&self, store: &str, with_trust: bool) -> Vec<String> {
        let mut arguments = strings(&[
            "verify",
            store,
            "--report-digest",
            &hex(&self.inputs.report.report_digest),
        ]);
        arguments.extend(self.pins());
        arguments.extend(Self::history_pins(store));
        if with_trust {
            arguments.extend(self.trust_files());
        }
        arguments
    }

    fn verify(&self, store: &str, with_trust: bool) -> TestResult<Run> {
        run(&self.verify_arguments(store, with_trust))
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
        arguments.extend(self.writing(store));
        run(&arguments)
    }

    fn remove_arguments(&self, store: &str, retention: &str, profile: &str) -> Vec<String> {
        let mut arguments = strings(&[
            "remove",
            store,
            "--retention-record",
            retention,
            "--profile-digest",
            profile,
            "--today",
            "2027-01-01",
            "--current-stable-major",
            "2",
        ]);
        arguments.extend(self.writing(store));
        arguments
    }

    /// `<sequence> <digest>` of the newest checkpoint of `store`.
    fn newest(store: &str) -> TestResult<String> {
        let anchor = newest_anchor(Path::new(store))?;
        Ok(format!(
            "{} {}",
            anchor.sequence,
            hex(&anchor.checkpoint_digest)
        ))
    }
}

#[test]
fn every_command_succeeds_with_one_line_of_output() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    let report = hex(&cli.inputs.report.report_digest);
    let profile = hex(&cli.inputs.report.profile_digest);

    let init = cli.init(&store)?;
    assert_eq!(init.code, Some(0), "{}", init.stderr);
    let genesis = Cli::newest(&store)?;
    assert_eq!(init.stdout, format!("{STORE_ID} {genesis}\n"));
    assert!(genesis.starts_with("1 "));

    let published = cli.publish_report(&store)?;
    assert_eq!(published.code, Some(0), "{}", published.stderr);
    let second = Cli::newest(&store)?;
    assert!(second.starts_with("2 "));
    assert_eq!(published.stdout, format!("{report} published {second}\n"));
    let again = cli.publish_report(&store)?;
    assert_eq!(
        again.stdout,
        format!("{report} already-published {second}\n")
    );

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
    let third = Cli::newest(&store)?;
    assert_eq!(governed.stdout, format!("{profile} {third} published\n"));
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
    let fourth = Cli::newest(&store)?;
    assert_eq!(governed.stdout, format!("{profile} {fourth} published\n"));
    let removed = run(&cli.remove_arguments(&store, &hex(&retention.record_digest), &profile))?;
    assert_eq!(removed.code, Some(0), "{}", removed.stderr);
    let fifth = Cli::newest(&store)?;
    assert!(fifth.starts_with("5 "));
    assert_eq!(removed.stdout, format!("{report} removed {fifth}\n"));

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
    cli.init(&store)?;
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
    arguments.extend(cli.writing(&store));
    let governed = run(&arguments)?;
    assert_eq!(governed.code, Some(0), "{}", governed.stderr);
    assert_eq!(
        governed.stdout,
        format!("{} {} published\n", hex(&profile), Cli::newest(&store)?)
    );
    Ok(())
}

#[test]
fn a_refusal_is_one_line_on_stderr_with_exit_one() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    cli.init(&store)?;
    let existing = cli.init(&store)?;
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
fn a_writer_is_refused_with_exit_one_while_another_handle_holds_the_lock() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    cli.init(&store)?;
    let mut holder = FilesystemPublicationStoreV1::open_v1(Path::new(&store))?;
    let held = holder.lock_writer()?;
    let refused = cli.publish_report(&store)?;
    assert_eq!(refused.code, Some(1));
    assert_eq!(
        refused.stderr,
        format!(
            "refused: {}\n",
            ConformancePublicationErrorV1::StoreWriterBusy
        )
    );
    assert!(refused.stdout.is_empty());
    drop(held);
    let published = cli.publish_report(&store)?;
    assert_eq!(published.code, Some(0), "{}", published.stderr);
    Ok(())
}

/// `arguments` with the value of `flag` replaced by `value`.
fn with_value(mut arguments: Vec<String>, flag: &str, value: &str) -> TestResult<Vec<String>> {
    let position = arguments
        .iter()
        .position(|argument| argument == flag)
        .ok_or("no such flag")?;
    value.clone_into(&mut arguments[position + 1]);
    Ok(arguments)
}

/// `arguments` without `flag` and its value.
fn without(mut arguments: Vec<String>, flag: &str) -> TestResult<Vec<String>> {
    let position = arguments
        .iter()
        .position(|argument| argument == flag)
        .ok_or("no such flag")?;
    arguments.drain(position..=position + 1);
    Ok(arguments)
}

#[test]
fn bad_usage_exits_two_with_a_usage_line() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    cli.init(&store)?;
    fs::write(cli.sandbox.path("bad.seed"), b"00")?;
    // A whole seed followed by one more byte, which a read cut at the seed length would accept.
    let long_seed = format!("{HISTORY_SEED:02x}").repeat(32) + "\nx";
    fs::write(cli.sandbox.path("long.seed"), long_seed)?;
    let verify = cli.verify_arguments(&store, true);
    let publish = [cli.report_files(&store, None), cli.writing(&store)].concat();
    let init = cli.init_arguments(&cli.file("other"));
    let remove = cli.remove_arguments(&store, &hex(&[1; 32]), &hex(&[2; 32]));
    let mut cases: Vec<Vec<String>> = vec![
        Vec::new(),
        strings(&["init"]),
        strings(&["bogus", &store]),
        strings(&["init", &store, "--unexpected", "1"]),
        strings(&["verify", &store, "--report-digest"]),
        [
            verify.clone(),
            strings(&["--report-digest", &hex(&[1; 32])]),
        ]
        .concat(),
        with_value(verify.clone(), "--report-digest", "not-hex")?,
        with_value(verify.clone(), "--operator-key", "00")?,
        with_value(verify.clone(), "--anchor-epoch", "x")?,
        with_value(verify.clone(), "--anchor-digest", "zz")?,
        with_value(verify.clone(), "--at", "yesterday")?,
        with_value(verify.clone(), "--history-sequence", "x")?,
        with_value(verify.clone(), "--history-digest", "zz")?,
        with_value(remove.clone(), "--retention-record", "zz")?,
        with_value(remove.clone(), "--profile-digest", "zz")?,
        with_value(remove.clone(), "--current-stable-major", "many")?,
        with_value(publish.clone(), "--history-key", &cli.file("bad.seed"))?,
        with_value(publish.clone(), "--history-key", &cli.file("long.seed"))?,
        [
            strings(&["publish-governance", &store]),
            cli.writing(&store),
        ]
        .concat(),
    ];
    let governance = [
        strings(&[
            "publish-governance",
            &store,
            "--history",
            &cli.file("bad.seed"),
        ]),
        cli.writing(&store),
    ]
    .concat();
    for (arguments, flags) in [
        (&governance, ["--history-sequence", "--history-key"]),
        (&remove, ["--trust-snapshot", "--history-key"]),
        (&verify, ["--report-digest", "--history-sequence"]),
        (&verify, ["--history-digest", "--trust-policy"]),
        (&verify, ["--trust-snapshot", "--operator-key"]),
        (&publish, ["--history-key", "--valid-through"]),
        (&publish, ["--history-sequence", "--trust-snapshot"]),
        (&init, ["--store-id", "--history-key"]),
        (&init, ["--valid-through", "--trust-policy"]),
        (&remove, ["--history-digest", "--today"]),
    ] {
        for flag in flags {
            cases.push(without(arguments.clone(), flag)?);
        }
    }
    for command in ["publish-report", "publish-governance", "remove"] {
        cases.push(strings(&[command, &store, "--bogus", "1"]));
    }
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

#[test]
fn an_unreadable_input_or_missing_store_is_refused_at_its_own_step() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    cli.init(&store)?;
    let absent = cli.file("absent");
    let publish = [cli.report_files(&store, None), cli.writing(&store)].concat();
    let mut unreadable = Vec::new();
    for flag in [
        "--envelope",
        "--subject",
        "--profile",
        "--fixture-bundle",
        "--evaluator",
        "--evaluator-release",
        "--limitations",
        "--build-provenance",
        "--trust-policy",
        "--trust-snapshot",
        "--history-key",
    ] {
        unreadable.push(with_value(publish.clone(), flag, &absent)?);
    }
    unreadable.push([publish.clone(), strings(&["--revocation-node", &absent])].concat());
    for arguments in unreadable {
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(1), "{arguments:?}: {}", result.stderr);
        assert!(result.stderr.starts_with("refused: cannot read "));
    }

    fs::write(cli.sandbox.path("junk"), b"x")?;
    let junk = cli.file("junk");
    let missing = cli.file("missing");
    let governance = |store: &str, history: &str, record: &str| {
        let mut arguments = strings(&[
            "publish-governance",
            store,
            "--history",
            history,
            "--record",
            record,
        ]);
        arguments.extend(cli.writing(store));
        arguments
    };
    let cases = [
        governance(&store, &absent, &junk),
        governance(&store, &junk, &absent),
        governance(&missing, &junk, &junk),
        [
            governance(&store, &junk, &junk),
            strings(&["--segment", &absent]),
        ]
        .concat(),
        with_value(governance(&store, &junk, &junk), "--trust-policy", &absent)?,
        with_value(publish, "--history-sequence", "7")?,
        cli.verify_arguments(&store, false),
        with_value(
            cli.verify_arguments(&store, true),
            "--trust-policy",
            &absent,
        )?,
        cli.verify_arguments(&missing, false),
        cli.remove_arguments(&missing, &hex(&[1; 32]), &hex(&[2; 32])),
        [
            strings(&["publish-report", &missing]),
            cli.report_files(&missing, None).split_off(2),
            cli.writing(&missing),
        ]
        .concat(),
    ];
    for arguments in cases {
        let result = run(&arguments)?;
        assert_eq!(result.code, Some(1), "{arguments:?}: {}", result.stderr);
        assert!(result.stderr.starts_with("refused: "), "{}", result.stderr);
    }
    Ok(())
}

#[test]
fn a_chain_with_a_revocation_set_is_stored_with_its_nodes() -> TestResult {
    let mut cli = Cli::new()?;
    let store = cli.file("store");
    let policy = policy_bytes(|policy| {
        policy.revocation_set_root = revoke(&[(ConformanceRevocationKindV1::KeyId, [9; 32])]);
    })?;
    fs::write(cli.sandbox.path("policy.ctp1"), &policy)?;
    cli.inputs.pins.anchor.policy_digest = *blake3::hash(&policy).as_bytes();
    let mut nodes = Vec::new();
    for (number, node) in recorded_nodes().into_iter().enumerate() {
        let name = format!("node-{number}.csn1");
        fs::write(cli.sandbox.path(&name), node)?;
        nodes.extend(strings(&["--revocation-node", &cli.file(&name)]));
    }

    let without_nodes = cli.init(&store)?;
    assert_eq!(without_nodes.code, Some(1), "{}", without_nodes.stdout);
    let init = run(&[cli.init_arguments(&store), nodes].concat())?;
    assert_eq!(init.code, Some(0), "{}", init.stderr);
    assert_eq!(
        fs::read_dir(cli.sandbox.path("store/trust-revocation"))?.count(),
        2
    );
    Ok(())
}

#[test]
fn an_input_file_is_refused_only_beyond_its_size_bound() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
    cli.init(&store)?;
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
    cli.init(&store)?;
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
fn a_flag_that_is_not_text_is_a_usage_error_at_its_own_step() -> TestResult {
    let cli = Cli::new()?;
    let store = cli.file("store");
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
    cli.init(&store)?;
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

    let without = [cli.report_files(&store, None), cli.writing(&store), chain].concat();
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
