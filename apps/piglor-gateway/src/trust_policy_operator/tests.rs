use std::path::{Path, PathBuf};

use ed25519_dalek::Signer as _;
use pos_conformance::TrustPolicySnapshotV1;
use pos_local_erasure_loader::deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME;

use super::{
    read_policy, TrustPolicyOperatorCommandV1 as Command, TrustPolicyOperatorErrorV1 as Refusal,
    MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use crate::local_erasure_signing_fixture::{
    credential_directory, operator, Deployment, TestResult, BUNDLE_ROOT,
};

struct Fixture {
    directory: tempfile::TempDir,
    deployment: Deployment,
    credentials: PathBuf,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let deployment = Deployment::new(&[])?;
        let credentials = credential_directory(
            &directory.path().join("credentials"),
            &[(RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes())],
        )?;
        Ok(Self {
            directory,
            deployment,
            credentials,
        })
    }

    /// Write a signed successor that revokes the bundle root.
    fn successor(&self, valid_through: &str) -> TestResult<Command> {
        let current = self.deployment.trust()?;
        let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(current.bytes())?;
        snapshot.epoch += 1;
        snapshot.previous_snapshot_digest = Some(current.digest());
        snapshot.revoked_key_ids = vec![BUNDLE_ROOT.to_owned()];
        valid_through.clone_into(&mut snapshot.offline_valid_through);
        let message = snapshot.operator_signature_message_v1()?;
        snapshot.operator_signature = operator().sign(&message).to_bytes();
        self.file(&snapshot.to_canonical_cbor()?)
    }

    fn file(&self, bytes: &[u8]) -> TestResult<Command> {
        let path = self.directory.path().join("successor.tps1");
        std::fs::write(&path, bytes)?;
        Ok(Command::Advance(path))
    }

    fn run(&self, command: &Command) -> Result<String, Refusal> {
        run(command, &self.credentials, &self.deployment.state)
    }
}

/// Run `command` and return the report it wrote.
fn run(command: &Command, credentials: &Path, trust_state: &Path) -> Result<String, Refusal> {
    let mut output = Vec::new();
    command
        .execute(credentials, trust_state, &mut output)
        .map(|()| String::from_utf8_lossy(&output).into_owned())
}

fn refusal(result: Result<String, Refusal>) -> TestResult<String> {
    Ok(result
        .err()
        .ok_or("the command must be refused")?
        .to_string())
}

#[test]
fn an_advance_installs_the_successor_and_its_revocations() -> TestResult {
    let fixture = Fixture::new()?;
    let command = fixture.successor("9999-12-31T23:59:59Z")?;
    assert_eq!(fixture.run(&command)?, "TPS1 epoch 2 is installed\n");
    let current = fixture.deployment.trust()?;
    assert_eq!(current.snapshot().epoch, 2);
    assert_eq!(current.snapshot().revoked_key_ids, [BUNDLE_ROOT]);
    assert_eq!(fixture.run(&command)?, "TPS1 epoch 2 is installed\n");
    Ok(())
}

#[test]
fn a_refused_advance_says_that_its_revocations_are_not_active() -> TestResult {
    let fixture = Fixture::new()?;
    let expired = refusal(fixture.run(&fixture.successor("2020-01-01T00:00:00Z")?))?;
    assert!(expired.contains("Nothing was saved"));
    assert!(expired.contains("NOT active"));
    assert!(expired.contains("later expiry"));
    let malformed = refusal(fixture.run(&fixture.file(b"not a TPS1")?))?;
    assert!(malformed.contains("invalid deployment TPS1 snapshot"));
    assert!(malformed.contains("NOT active"));
    assert_eq!(fixture.deployment.trust()?.snapshot().epoch, 1);
    Ok(())
}

/// The fixture's installed genesis TPS1 as a command that provisions it.
fn genesis(fixture: &Fixture) -> TestResult<Command> {
    let path = fixture.directory.path().join("genesis.tps1");
    std::fs::write(&path, fixture.deployment.trust()?.bytes())?;
    Ok(Command::Provision(path))
}

#[test]
fn provisioning_creates_the_store_once_from_the_genesis() -> TestResult {
    let fixture = Fixture::new()?;
    let command = genesis(&fixture)?;
    let state = fixture.directory.path().join("fresh.db");
    assert_eq!(
        run(&command, &fixture.credentials, &state)?,
        "the trust state store is created with the genesis TPS1\n"
    );
    let before = std::fs::read(&state)?;
    let refused = refusal(run(&command, &fixture.credentials, &state))?;
    assert!(refused.contains("not confirmed as created"));
    assert!(refused.contains("already provisioned"));
    assert_eq!(std::fs::read(&state)?, before);
    Ok(())
}

#[test]
fn a_refused_provisioning_says_why_and_creates_no_store() -> TestResult {
    let fixture = Fixture::new()?;
    let installed = fixture.deployment.trust()?;
    let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(installed.bytes())?;
    "2020-01-01T00:00:00Z".clone_into(&mut snapshot.offline_valid_through);
    let message = snapshot.operator_signature_message_v1()?;
    snapshot.operator_signature = operator().sign(&message).to_bytes();
    let passed = snapshot.to_canonical_cbor()?;
    // A release anchor that pins the passed genesis.
    let release = fixture.deployment.release.replace(
        blake3::hash(installed.bytes()).to_hex().as_str(),
        blake3::hash(&passed).to_hex().as_str(),
    );
    let credentials = credential_directory(
        &fixture.directory.path().join("passed"),
        &[(RELEASE_TRUST_CREDENTIAL_NAME, release.as_bytes())],
    )?;
    let path = fixture.directory.path().join("passed.tps1");
    std::fs::write(&path, &passed)?;
    let state = fixture.directory.path().join("fresh.db");
    let expired = refusal(run(&Command::Provision(path), &credentials, &state))?;
    assert!(expired.contains("No trust state store was created"));
    assert!(expired.contains("later expiry"));
    assert!(expired.contains("genesis_digest"));
    let unpinned = refusal(run(&genesis(&fixture)?, &credentials, &state))?;
    assert!(unpinned.contains("genesis does not match"));
    let absent = Command::Provision(fixture.directory.path().join("absent.tps1"));
    assert!(refusal(run(&absent, &fixture.credentials, &state))?.contains("cannot be read"));
    assert!(!state.exists());
    Ok(())
}

#[test]
fn a_clock_reset_keeps_the_installed_policy() -> TestResult {
    let fixture = Fixture::new()?;
    let before = fixture.deployment.trust()?.digest();
    assert!(fixture.run(&Command::ResetClock)?.contains("reset"));
    assert_eq!(fixture.deployment.trust()?.digest(), before);
    let absent = run(
        &Command::ResetClock,
        &fixture.credentials,
        Path::new("/absent/trust.db"),
    );
    assert!(refusal(absent)?.contains("reset is not confirmed"));
    Ok(())
}

#[test]
fn unavailable_inputs_refuse_before_the_store_changes() -> TestResult {
    let fixture = Fixture::new()?;
    let absent = Command::Advance(fixture.directory.path().join("absent.tps1"));
    assert!(refusal(fixture.run(&absent))?.contains("cannot be read"));
    let invalid = credential_directory(
        &fixture.directory.path().join("invalid"),
        &[(RELEASE_TRUST_CREDENTIAL_NAME, b"policy_id = 1")],
    )?;
    for (directory, expected) in [
        (invalid, "credential is invalid"),
        (
            fixture.directory.path().join("absent"),
            "credential is unavailable",
        ),
    ] {
        let refused = run(&Command::ResetClock, &directory, &fixture.deployment.state);
        assert!(refusal(refused)?.contains(expected));
    }
    Ok(())
}

#[test]
fn a_report_that_cannot_be_written_says_that_the_command_succeeded() -> TestResult {
    let fixture = Fixture::new()?;
    let command = fixture.successor("9999-12-31T23:59:59Z")?;
    let mut full: &mut [u8] = &mut [];
    let refused = command
        .execute(&fixture.credentials, &fixture.deployment.state, &mut full)
        .err()
        .ok_or("a full output refuses the report")?;
    assert!(refused.to_string().contains("the command succeeded"));
    assert_eq!(fixture.deployment.trust()?.snapshot().epoch, 2);
    Ok(())
}

#[test]
fn an_oversized_policy_file_is_read_one_byte_past_the_limit() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("oversized.tps1");
    let limit = MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 + 1;
    std::fs::write(&path, vec![0; limit + 1])?;
    assert_eq!(read_policy(&path)?.len(), limit);
    Ok(())
}

#[test]
fn only_the_documented_command_lines_parse() -> TestResult {
    let parse = |command: &str, arguments: &[&str]| {
        let arguments: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
        Command::parse(command, &arguments)
    };
    assert_eq!(
        parse("advance-trust-policy", &["/policy.tps1"])?,
        Command::Advance(PathBuf::from("/policy.tps1"))
    );
    assert_eq!(
        parse("provision-trust-state", &["/policy.tps1"])?,
        Command::Provision(PathBuf::from("/policy.tps1"))
    );
    assert_eq!(parse("reset-trust-clock", &[])?, Command::ResetClock);
    for (command, arguments) in [
        ("advance-trust-policy", [].as_slice()),
        ("advance-trust-policy", ["policy.tps1"].as_slice()),
        ("advance-trust-policy", ["/a", "/b"].as_slice()),
        ("provision-trust-state", [].as_slice()),
        ("provision-trust-state", ["policy.tps1"].as_slice()),
        ("other", ["/a"].as_slice()),
        ("reset-trust-clock", ["/a"].as_slice()),
        ("other", [].as_slice()),
    ] {
        assert!(matches!(parse(command, arguments), Err(Refusal::Usage)));
    }
    Ok(())
}

#[test]
fn each_unit_runs_a_command_that_parses() -> TestResult {
    for (unit, expected) in [
        (
            include_str!("../../../../deploy/systemd/piglor-gateway-trust-policy-advance.service"),
            Command::Advance(PathBuf::from(
                "/var/lib/pigloros/trust-policy-successor.tps1",
            )),
        ),
        (
            include_str!("../../../../deploy/systemd/piglor-gateway-trust-state-provision.service"),
            Command::Provision(PathBuf::from("/var/lib/pigloros/trust-policy-genesis.tps1")),
        ),
        (
            include_str!("../../../../deploy/systemd/piglor-gateway-trust-clock-reset.service"),
            Command::ResetClock,
        ),
    ] {
        let line = unit
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart=/usr/bin/piglor-gateway "))
            .ok_or("the unit starts the Gateway binary")?;
        let words: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let (command, arguments) = words.split_first().ok_or("the unit names a command")?;
        assert_eq!(Command::parse(command, arguments)?, expected);
    }
    Ok(())
}
