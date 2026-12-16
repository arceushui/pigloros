use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use pos_core::{
    EventStore, Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
};
use pos_crypto::subject_key::subject_owner_id;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;

use super::*;
use crate::command::Command;
use crate::subject::Standing;
use crate::test_support::{open_attached, Installed, SoftEnv, TestResult};

const PROMPT: &[u8] = b"Type the subject ID to confirm: ";
const FENCE_INSERT: &str = "INSERT INTO erasure_fence_rows \
    (timeline_id, erasure_request_id, lifecycle_code) VALUES (?1, ?2, ?3)";

fn typed(fixture: &Installed) -> Vec<u8> {
    format!("{}\n", fixture.subject.inner()).into_bytes()
}

fn at_terminal(fixture: &Installed, line: Option<Vec<u8>>) -> SoftEnv {
    SoftEnv {
        terminal: line,
        ..fixture.env()
    }
}

fn destroy(fixture: &Installed) -> Result<(), CliError> {
    run(
        &mut at_terminal(fixture, Some(typed(fixture))),
        &fixture.request(Command::Destroy, None),
    )
}

fn rotate(fixture: &Installed) -> Result<(), CliError> {
    crate::cmd::rotate::run(
        &mut at_terminal(fixture, Some(typed(fixture))),
        &fixture.request(Command::Rotate, None),
    )
}

fn two_epochs() -> TestResult<Installed> {
    let fixture = Installed::enrolled()?;
    rotate(&fixture)?;
    Ok(fixture)
}

fn keys_directory(fixture: &Installed) -> PathBuf {
    fixture.state_leaf().join("subject-keys.v1")
}

fn artifacts(fixture: &Installed) -> TestResult<Vec<String>> {
    let mut names = fs::read_dir(keys_directory(fixture))?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

fn requests(fixture: &Installed) -> usize {
    fixture.device.requests().len()
}

fn owner_text(fixture: &Installed) -> TestResult<String> {
    Ok(subject_owner_id(fixture.subject)?)
}

fn key(fixture: &Installed, epoch: u64) -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(owner_text(fixture)?)?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

fn standing_of(fixture: &Installed) -> Result<Standing, CliError> {
    let request = fixture.request(Command::Destroy, None);
    Session::with(&mut fixture.env(), &request, |_, session| {
        Ok(subject::standing(session, fixture.subject))
    })
}

fn registry_snapshot(fixture: &Installed) -> Result<KeyRegistryStateV1, CliError> {
    let request = fixture.request(Command::Destroy, None);
    Session::with(&mut fixture.env(), &request, |_, session| {
        read_owner_key_registry(session.root().seams().store)
            .ok()
            .flatten()
            .ok_or(CliError::RegistryRefused)
    })
}

const fn standing(active: bool, retained: bool, pending: bool) -> Standing {
    Standing {
        active,
        retained,
        pending,
    }
}

fn prompts(env: &SoftEnv) -> Vec<u8> {
    env.terminal_output
        .lock()
        .map(|output| output.clone())
        .unwrap_or_default()
}

fn root_timeline_text(fixture: &Installed) -> TestResult<String> {
    Ok(rusqlite::Connection::open(fixture.store_path())?.query_row(
        "SELECT timeline_id FROM timeline_owners LIMIT 1",
        [],
        |row| row.get(0),
    )?)
}

fn fence_row(fixture: &Installed, request: u8, lifecycle: i64) -> TestResult {
    rusqlite::Connection::open(fixture.store_path())?.execute(
        FENCE_INSERT,
        rusqlite::params![
            root_timeline_text(fixture)?,
            [request; 32].as_slice(),
            lifecycle
        ],
    )?;
    Ok(())
}

fn malformed_fence_row(fixture: &Installed) -> TestResult {
    let connection = rusqlite::Connection::open(fixture.store_path())?;
    connection.execute_batch("PRAGMA ignore_check_constraints = ON")?;
    connection.execute(
        FENCE_INSERT,
        rusqlite::params![root_timeline_text(fixture)?, [1_u8; 32].as_slice(), 0],
    )?;
    Ok(())
}

#[test]
fn every_epoch_is_destroyed_without_an_authenticator_touch() -> TestResult {
    let fixture = two_epochs()?;
    let before = requests(&fixture);
    let mut env = at_terminal(&fixture, Some(typed(&fixture)));
    assert_eq!(
        run(&mut env, &fixture.request(Command::Destroy, None)),
        Ok(())
    );
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
    assert_eq!(prompts(&env), PROMPT);
    assert_eq!(requests(&fixture), before);
    assert!(artifacts(&fixture)?.is_empty());
    let registry = registry_snapshot(&fixture)?;
    for epoch in [1, 2] {
        let identity = key(&fixture, epoch)?;
        assert!(registry.tombstone(identity).is_some(), "epoch {epoch}");
        assert!(registry
            .key_record(identity)
            .is_some_and(|record| record.private_material_digest.is_none()));
    }
    assert_eq!(standing_of(&fixture), Ok(Standing::default()));
    Ok(())
}

#[test]
fn the_owner_signing_identity_survives() -> TestResult {
    let fixture = Installed::enrolled()?;
    let before = registry_snapshot(&fixture)?;
    let owner = OwnerIdV1::from_static("piglor-owner");
    let signing = before
        .active_key(&owner, KeyRoleV1::TimelineIntegritySigning)
        .ok_or("signing identity")?;
    assert_eq!(destroy(&fixture), Ok(()));
    let after = registry_snapshot(&fixture)?;
    assert_eq!(
        after
            .active_key(&owner, KeyRoleV1::TimelineIntegritySigning)
            .map(|record| record.identity),
        Some(signing.identity)
    );
    assert!(fixture.state_leaf().join("owner-signing-key.v1").exists());
    Ok(())
}

#[test]
fn a_second_destroy_finds_no_key_and_the_subject_enrolls_again_above_the_old_epoch() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(destroy(&fixture), Ok(()));
    assert_eq!(destroy(&fixture), Err(CliError::NotEnrolled));
    fixture.enroll()?;
    let active = registry_snapshot(&fixture)?
        .active_key(
            &OwnerIdV1::new(owner_text(&fixture)?)?,
            KeyRoleV1::SubjectDataEncryption,
        )
        .map(|record| record.identity.epoch);
    assert_eq!(active, Some(2));
    Ok(())
}

#[test]
fn a_wrong_confirmation_or_no_terminal_destroys_nothing() -> TestResult {
    let fixture = Installed::enrolled()?;
    let upper = typed(&fixture);
    let lower = String::from_utf8(upper.clone())?
        .to_lowercase()
        .into_bytes();
    for line in [lower, upper[..upper.len() - 1].to_vec(), Vec::new()] {
        let mut env = at_terminal(&fixture, Some(line));
        assert_eq!(
            run(&mut env, &fixture.request(Command::Destroy, None)),
            Err(CliError::ConfirmationMismatch)
        );
        assert!(env.terminal_discarded.load(Ordering::Relaxed));
        assert!(env.stdout.is_empty());
    }
    assert_eq!(
        run(
            &mut at_terminal(&fixture, None),
            &fixture.request(Command::Destroy, None)
        ),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(standing_of(&fixture), Ok(standing(true, false, false)));
    Ok(())
}

#[test]
fn a_subject_with_no_live_key_is_refused_before_the_prompt() -> TestResult {
    for fixture in [Installed::new()?, Installed::without_registry()?] {
        let mut env = at_terminal(&fixture, Some(typed(&fixture)));
        assert_eq!(
            run(&mut env, &fixture.request(Command::Destroy, None)),
            Err(CliError::NotEnrolled)
        );
        assert!(prompts(&env).is_empty());
        assert_eq!(requests(&fixture), 0);
    }
    Ok(())
}

#[test]
fn a_subject_without_exactly_one_root_is_unavailable() -> TestResult {
    for roots in [0, 2] {
        let fixture = Installed::with_roots(roots)?;
        let mut env = at_terminal(&fixture, Some(typed(&fixture)));
        assert_eq!(
            run(&mut env, &fixture.request(Command::Destroy, None)),
            Err(CliError::SubjectUnavailable),
            "{roots} roots"
        );
        assert!(prompts(&env).is_empty());
    }
    Ok(())
}

#[test]
fn a_valid_fence_row_at_every_lifecycle_does_not_block() -> TestResult {
    let fixture = Installed::enrolled()?;
    for code in 2..=6_u8 {
        fence_row(&fixture, code, i64::from(code))?;
    }
    assert_eq!(destroy(&fixture), Ok(()));
    assert!(artifacts(&fixture)?.is_empty());
    Ok(())
}

#[test]
fn a_malformed_fence_row_refuses_before_the_prompt_and_destroys_nothing() -> TestResult {
    let fixture = Installed::enrolled()?;
    malformed_fence_row(&fixture)?;
    let mut env = at_terminal(&fixture, Some(typed(&fixture)));
    assert_eq!(
        run(&mut env, &fixture.request(Command::Destroy, None)),
        Err(CliError::ErasureFenceUnreadable)
    );
    assert!(prompts(&env).is_empty());
    assert_eq!(artifacts(&fixture)?.len(), 2);
    assert_eq!(standing_of(&fixture), Ok(standing(true, false, false)));
    Ok(())
}

#[test]
fn the_fence_is_not_read_for_a_subject_without_a_key() -> TestResult {
    let fixture = Installed::new()?;
    malformed_fence_row(&fixture)?;
    assert_eq!(destroy(&fixture), Err(CliError::NotEnrolled));
    Ok(())
}

#[test]
fn a_definite_failure_leaves_that_epoch_pending_and_a_rerun_finishes_it() -> TestResult {
    let fixture = two_epochs()?;
    let owner = owner_text(&fixture)?;
    let wrap = keys_directory(&fixture).join(format!(
        "wrap.{}.1.skw1",
        owner.trim_start_matches("subject:")
    ));
    let loose = keys_directory(&fixture).join("loose");
    fs::write(&loose, fs::read(&wrap)?)?;

    assert_eq!(destroy(&fixture), Err(CliError::DestructionFailed));

    assert_eq!(artifacts(&fixture)?.len(), 3);
    assert_eq!(standing_of(&fixture), Ok(standing(false, false, true)));
    let registry = registry_snapshot(&fixture)?;
    assert!(registry.tombstone(key(&fixture, 2)?).is_some());
    let pending: Vec<_> = registry.pending_destruction_requests().collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].identity, key(&fixture, 1)?);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pigloros/owner-destroy/v1\0");
    hasher.update(owner.as_bytes());
    hasher.update(&1_u64.to_be_bytes());
    hasher.update(pending[0].expected_material_digest.as_bytes());
    assert_eq!(
        pending[0].authorization_digest,
        Hash::from_bytes(*hasher.finalize().as_bytes())
    );
    assert_eq!(rotate(&fixture), Err(CliError::DestructionRetryLater));

    fs::remove_file(&loose)?;
    assert_eq!(destroy(&fixture), Ok(()));
    assert!(artifacts(&fixture)?.is_empty());
    assert_eq!(standing_of(&fixture), Ok(Standing::default()));
    Ok(())
}

#[test]
fn a_pending_destruction_of_another_authorization_is_refused_and_marks_nothing() -> TestResult {
    let fixture = Installed::uninstalled()?;
    let owner = OwnerIdV1::new(subject_owner_id(fixture.subject)?)?;
    let foreign = KeyDestructionRequestV1::new(
        KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, 1),
        Hash::from_bytes([1; 32]),
        Hash::from_bytes([9; 32]),
    );
    let mut store = open_attached(&fixture.store_path())?;
    let mut registry = store.load_key_registry()?.ok_or("registry")?;
    registry.register_key(KeyRegistrationV1::new(
        foreign.identity,
        foreign.expected_material_digest,
        None,
    ))?;
    store.save_key_registry(&registry)?;
    store.begin_key_registry_destruction(foreign)?;
    drop(store);
    fixture.install()?;
    let signing = fs::read(fixture.state_leaf().join("owner-signing-key.v1")).ok();

    assert_eq!(destroy(&fixture), Err(CliError::DestructionConflict));

    let pending: Vec<_> = registry_snapshot(&fixture)?
        .pending_destruction_requests()
        .collect();
    assert_eq!(pending, vec![foreign]);
    assert_eq!(
        fs::read(fixture.state_leaf().join("owner-signing-key.v1")).ok(),
        signing
    );
    assert!(fixture.device.requests().is_empty());
    Ok(())
}

fn identity(epoch: u64) -> KeyIdentityV1 {
    KeyIdentityV1::new(
        OwnerIdV1::from_static("subject:00000000000000000000000000000001"),
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    )
}

#[test]
fn each_destruction_failure_maps_to_its_fixed_refusal() {
    for (failure, expected) in [
        (
            DestructionFailureV1::ArtifactIdentityMismatch,
            CliError::DestructionFailed,
        ),
        (
            DestructionFailureV1::ArtifactInventoryUnrecognized,
            CliError::DestructionFailed,
        ),
        (
            DestructionFailureV1::DestructionRetryLater,
            CliError::DestructionRetryLater,
        ),
        (
            DestructionFailureV1::ContextQuarantined,
            CliError::StoreUnavailable,
        ),
        (
            DestructionFailureV1::AuthorizationConflict,
            CliError::DestructionConflict,
        ),
    ] {
        assert_eq!(refusal(failure), expected, "{failure:?}");
    }
}

#[test]
fn the_first_failure_in_epoch_order_is_the_one_reported() {
    let report = DestructionReportV1 {
        destroyed: vec![identity(3)],
        failed: vec![
            (identity(1), DestructionFailureV1::DestructionRetryLater),
            (identity(2), DestructionFailureV1::ArtifactIdentityMismatch),
        ],
    };
    assert_eq!(first_failure(&report), Err(CliError::DestructionRetryLater));
    assert_eq!(first_failure(&DestructionReportV1::default()), Ok(()));
}
