use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_core::{
    EntityId, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, KeyRegistryStateV1, TimelineMeta,
};
use pos_crypto::subject_key::subject_owner_id;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::{Failure, Installed, SoftEnv, TestResult, MAIN};

fn leaf(env: &SoftEnv) -> TestResult<PathBuf> {
    Ok(env.state.clone().ok_or("state")?.join("pigloros"))
}

fn artifacts(env: &SoftEnv) -> TestResult<Vec<String>> {
    let mut names = match fs::read_dir(leaf(env)?.join("subject-keys.v1")) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?,
        Err(_) => Vec::new(),
    };
    names.sort();
    Ok(names)
}

fn ledger_epochs(env: &SoftEnv) -> TestResult<Vec<u64>> {
    let ledger =
        SubjectNonceLedgerV1::from_bytes(&fs::read(leaf(env)?.join("subject-nonce-ledger.v1"))?)?;
    Ok(ledger.rows().map(|row| row.epoch).collect())
}

fn enroll(fixture: &Installed, env: &mut SoftEnv) -> Result<(), CliError> {
    run(env, &fixture.request(Command::Enroll, None))
}

fn create_store_with_roots(path: &Path, owners: &[EntityId]) -> TestResult {
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    let profile = GatewayModeProfileRefV1::try_new("enroll-test", [3; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    for owner in owners {
        store.create_timeline_with_meta(TimelineMeta::root_owned("subject", *owner))?;
    }
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn enrollment_stores_the_wrap_and_binding_and_leaves_the_streams_empty() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    let owner = subject_owner_id(fixture.subject)?;
    let hex = owner.as_str().replace("subject:", "");
    assert_eq!(
        artifacts(&env)?,
        vec![
            format!("binding.{hex}.1.scb1"),
            format!("wrap.{hex}.1.skw1")
        ]
    );
    assert_eq!(ledger_epochs(&env)?, vec![1]);
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
    Ok(())
}

#[test]
fn the_same_authenticator_cannot_enroll_a_subject_twice() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    let enrolled = artifacts(&env)?;
    assert_eq!(enroll(&fixture, &mut env), Err(CliError::CeremonyFailed));
    assert_eq!(artifacts(&env)?, enrolled);
    assert_eq!(ledger_epochs(&env)?, vec![1]);
    Ok(())
}

#[test]
fn an_uninstalled_store_is_refused() -> TestResult {
    let fixture = Installed::uninstalled()?;
    let mut env = fixture.env();
    assert_eq!(enroll(&fixture, &mut env), Err(CliError::StoreUnavailable));
    assert!(artifacts(&env)?.is_empty());
    assert!(env.stdout.is_empty());
    Ok(())
}

#[test]
fn a_subject_without_a_root_timeline_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let mut request = fixture.request(Command::Enroll, None);
    request.subject = EntityId::new();
    assert_eq!(run(&mut env, &request), Err(CliError::SubjectUnavailable));
    assert!(artifacts(&env)?.is_empty());
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    Ok(())
}

#[test]
fn a_subject_with_several_root_timelines_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let database = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()?;
    create_store_with_roots(
        &database.path().join(MAIN),
        &[fixture.subject, fixture.subject],
    )?;
    install_owner_store_namespace_v1(database.path(), MAIN)?;
    let mut request = fixture.request(Command::Enroll, None);
    request.store = database.path().join(MAIN);
    assert_eq!(run(&mut env, &request), Err(CliError::SubjectUnavailable));
    assert!(artifacts(&env)?.is_empty());
    Ok(())
}

#[test]
fn an_unreadable_nonce_ledger_is_a_registry_refusal() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    fs::write(leaf(&env)?.join("subject-nonce-ledger.v1"), b"not a ledger")?;
    assert_eq!(enroll(&fixture, &mut env), Err(CliError::RegistryRefused));
    assert!(artifacts(&env)?.is_empty());
    Ok(())
}

#[test]
fn a_missing_authenticator_enrolls_nothing_and_releases_the_root() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    env.failure = Some(Failure::Authenticator);
    assert_eq!(
        enroll(&fixture, &mut env),
        Err(CliError::AuthenticatorUnavailable)
    );
    assert!(artifacts(&env)?.is_empty());
    assert!(env.stdout.is_empty());
    env.failure = None;
    assert_eq!(enroll(&fixture, &mut env), Ok(()));
    Ok(())
}
