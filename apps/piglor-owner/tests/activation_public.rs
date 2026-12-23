//! The owner activation, end to end through the public command seam: one
//! installed store, one subject, and the six commands in their lifecycle order.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use piglor_owner::app::execute;
use piglor_owner::command::Command;
use piglor_owner::error::CliError;
use piglor_owner::session::Session;
use piglor_owner::test_support::{open_attached, Failure, Installed, SoftEnv, TestResult, MAIN};
use pos_core::{EntityId, EventStore, KeyRoleV1, OwnerIdV1, Seq, SeqRange};
use pos_crypto::subject_key::subject_owner_id;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::sqlite::subject_append_receipts::APPEND_MAC_KEY_FILE_NAME;
use pos_store::subject_data_consumer::PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG as TAG;

const WEIGHTS: [u8; 10] = [0xa1, 0x61, b'a', 0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00];

const POLICY: &str = concat!(
    "[[consent.grants]]\n",
    "purpose = \"operation\"\n",
    "modalities = 0\n",
    "min_geo_resolution = 0\n",
    "fork_permitted = false\n",
    "export_permitted = true\n",
    "retention_days = 0\n",
    "expiry_secs = 0\n",
);

fn arguments(fixture: &Installed, command: &str, tag: Option<&str>) -> Vec<OsString> {
    [
        Some(command.to_owned()),
        Some(fixture.subject.inner().to_string()),
        Some(fixture.store_path().display().to_string()),
        tag.map(str::to_owned),
    ]
    .into_iter()
    .flatten()
    .map(OsString::from)
    .collect()
}

fn typed(fixture: &Installed) -> Vec<u8> {
    format!("{}\n", fixture.subject.inner()).into_bytes()
}

fn run(fixture: &Installed, env: &mut SoftEnv, command: &str, tag: Option<&str>) -> u8 {
    execute(env, arguments(fixture, command, tag))
}

/// The fixture environment on a machine with a terminal that types nothing.
fn attended(fixture: &Installed) -> SoftEnv {
    SoftEnv {
        terminal: Some(Vec::new()),
        ..fixture.env()
    }
}

fn plain(fixture: &Installed, command: &str) -> (u8, SoftEnv) {
    let mut env = attended(fixture);
    (run(fixture, &mut env, command, None), env)
}

fn confirmed(fixture: &Installed, command: &str, line: Vec<u8>) -> (u8, SoftEnv) {
    let mut env = SoftEnv {
        terminal: Some(line),
        ..fixture.env()
    };
    (run(fixture, &mut env, command, None), env)
}

fn write_field(fixture: &Installed, plaintext: &[u8]) -> u8 {
    let mut env = SoftEnv {
        stdin: plaintext.to_vec(),
        ..attended(fixture)
    };
    run(fixture, &mut env, "write-field", Some(TAG))
}

fn read_field(fixture: &Installed) -> (u8, SoftEnv) {
    let mut env = attended(fixture);
    (run(fixture, &mut env, "read-field", Some(TAG)), env)
}

fn grant_consent(fixture: &Installed) -> u8 {
    let document = format!(
        "[consent]\nsubject = \"{}\"\ngrantee = \"{}\"\n\n{POLICY}",
        fixture.subject,
        EntityId::new()
    );
    let mut env = SoftEnv {
        stdin: document.into_bytes(),
        ..attended(fixture)
    };
    run(fixture, &mut env, "grant-consent", None)
}

/// How many Events the consent Timeline holds, read from a copy of the store
/// files so the installed store is never opened a second time.
fn consent_events(fixture: &Installed) -> TestResult<usize> {
    let copy = tempfile::tempdir()?;
    let directory = fixture
        .store_path()
        .parent()
        .ok_or("store directory")?
        .to_path_buf();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let named = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if path.is_file() && named.starts_with(MAIN) {
            fs::copy(&path, copy.path().join(named))?;
        }
    }
    let store = open_attached(&copy.path().join(MAIN))?;
    let range = SeqRange {
        from: Seq::ZERO,
        to: None,
    };
    let events = store.read(local_principal_consent_timeline(), range)?;
    Ok(events.len())
}

fn epoch_of(fixture: &Installed, role: KeyRoleV1) -> TestResult<Option<u64>> {
    let owner = match role {
        KeyRoleV1::SubjectDataEncryption => OwnerIdV1::new(subject_owner_id(fixture.subject)?)?,
        _ => OwnerIdV1::from_static("piglor-owner"),
    };
    let request = fixture.request(Command::Rotate, None);
    let registry = Session::with(&mut fixture.env(), &request, |_, session| {
        read_owner_key_registry(session.root().seams().store)
            .ok()
            .flatten()
            .ok_or(CliError::RegistryRefused)
    })?;
    Ok(registry
        .active_key(&owner, role)
        .map(|record| record.identity.epoch))
}

fn refused(env: &SoftEnv, error: CliError) {
    assert!(env.stdout.is_empty());
    assert_eq!(env.stderr, error.line().into_bytes());
}

#[test]
fn the_six_commands_run_the_activation_lifecycle() -> TestResult {
    let fixture = Installed::new()?;

    let (code, env) = plain(&fixture, "enroll");
    assert_eq!((code, env.stderr.is_empty()), (0, true));
    assert_eq!(
        epoch_of(&fixture, KeyRoleV1::SubjectDataEncryption)?,
        Some(1)
    );
    let signing = epoch_of(&fixture, KeyRoleV1::TimelineIntegritySigning)?;
    assert!(signing.is_some());

    let (code, env) = plain(&fixture, "enroll");
    assert_eq!(code, 1);
    refused(&env, CliError::AlreadyEnrolled);
    assert_eq!(env.stderr, b"error: already enrolled\n");

    assert_eq!(write_field(&fixture, &WEIGHTS), 0);
    let (code, env) = read_field(&fixture);
    assert_eq!((code, env.stdout), (0, WEIGHTS.to_vec()));
    let granted = consent_events(&fixture)?;
    assert_eq!(grant_consent(&fixture), 0);
    assert_eq!(consent_events(&fixture)?, granted + 1);

    let (code, env) = confirmed(&fixture, "rotate", typed(&fixture));
    assert_eq!((code, env.stderr.is_empty()), (0, true));
    assert_eq!(
        epoch_of(&fixture, KeyRoleV1::SubjectDataEncryption)?,
        Some(2)
    );
    let (code, env) = read_field(&fixture);
    assert_eq!((code, env.stdout), (0, WEIGHTS.to_vec()));

    let (code, env) = confirmed(&fixture, "destroy", b"someone-else\n".to_vec());
    assert_eq!(code, 1);
    refused(&env, CliError::ConfirmationMismatch);
    assert_eq!(
        epoch_of(&fixture, KeyRoleV1::SubjectDataEncryption)?,
        Some(2)
    );
    assert_eq!(read_field(&fixture).0, 0);

    let (code, env) = confirmed(&fixture, "destroy", typed(&fixture));
    assert_eq!((code, env.stderr.is_empty()), (0, true));
    assert_eq!(epoch_of(&fixture, KeyRoleV1::SubjectDataEncryption)?, None);
    assert_eq!(
        epoch_of(&fixture, KeyRoleV1::TimelineIntegritySigning)?,
        signing
    );

    let (code, env) = read_field(&fixture);
    assert_eq!(code, 1);
    refused(&env, CliError::ReadRefused);
    Ok(())
}

const LEDGER: &str = "subject-nonce-ledger.v1";

/// Every entry below `directory`, with the bytes of each file.
fn snapshot(directory: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            entries.extend(snapshot(&path)?);
            entries.insert(path, Vec::new());
        } else {
            let bytes = fs::read(&path)?;
            entries.insert(path, bytes);
        }
    }
    Ok(entries)
}

/// Run `enroll` in `env`, which must refuse with `error` before any ceremony.
fn refuses(fixture: &Installed, mut env: SoftEnv, error: CliError) {
    env.authenticators_left = Some(9);
    assert_eq!(run(fixture, &mut env, "enroll", None), 1);
    refused(&env, error);
    assert_eq!(env.authenticators_left, Some(9));
}

#[test]
fn the_first_five_startup_steps_refuse_in_order_with_nothing_later() -> TestResult {
    let fixture = Installed::unbound_uninstalled()?;
    let leaf = fixture.state_leaf();
    let state = leaf.parent().ok_or("state directory")?;
    let database = fixture.store_path();
    let database = database.parent().ok_or("store directory")?;
    let untouched = (snapshot(state)?, snapshot(database)?);

    // No terminal wins over a hardening that would fail.
    let mut env = fixture.env();
    env.failure = Some(Failure::Harden);
    refuses(&fixture, env, CliError::InterfaceUnavailable);
    assert_eq!((snapshot(state)?, snapshot(database)?), untouched);

    // A failed hardening creates no lock file.
    let mut env = attended(&fixture);
    env.failure = Some(Failure::Harden);
    refuses(&fixture, env, CliError::HardeningFailed);
    assert_eq!((snapshot(state)?, snapshot(database)?), untouched);

    // A held encryptor lock wins over the uninstalled store.
    let holder = SubjectEncryptorLock::acquire(state)?;
    let locked = snapshot(state)?;
    refuses(&fixture, attended(&fixture), CliError::InterfaceUnavailable);
    assert_eq!(snapshot(state)?, locked);
    assert_eq!(snapshot(database)?, untouched.1);
    drop(holder);

    // An uninstalled store is not opened, and no append key is created.
    refuses(&fixture, attended(&fixture), CliError::StoreUnavailable);
    assert_eq!(snapshot(state)?, locked);
    assert_eq!(snapshot(database)?, untouched.1);

    // An unbound store is refused before the append key and the ledger.
    fixture.install()?;
    fs::remove_file(leaf.join(LEDGER))?;
    let main = fs::read(fixture.store_path())?;
    refuses(&fixture, attended(&fixture), CliError::InterfaceUnavailable);
    assert!(!leaf.join(APPEND_MAC_KEY_FILE_NAME).exists());
    assert!(!leaf.join(LEDGER).exists());
    assert_eq!(fs::read(fixture.store_path())?, main);
    Ok(())
}

#[test]
fn the_last_startup_steps_refuse_in_order_and_then_admit() -> TestResult {
    let fixture = Installed::new()?;
    let leaf = fixture.state_leaf();
    let key = leaf.join(APPEND_MAC_KEY_FILE_NAME);
    let ledger = leaf.join(LEDGER);
    let main = fs::read(fixture.store_path())?;

    // An unusable append key stops the start before the ledger is provisioned.
    fs::remove_file(&ledger)?;
    fs::create_dir(&key)?;
    refuses(&fixture, attended(&fixture), CliError::InterfaceUnavailable);
    assert!(!ledger.exists());
    assert_eq!(fs::read(fixture.store_path())?, main);
    fs::remove_dir(&key)?;

    // An unreadable ledger is refused before any ceremony or store write.
    fs::write(&ledger, b"not a ledger")?;
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600))?;
    refuses(&fixture, attended(&fixture), CliError::InterfaceUnavailable);
    assert_eq!(fs::read(&ledger)?, b"not a ledger");
    assert_eq!(fs::read(fixture.store_path())?, main);
    fs::remove_file(&ledger)?;

    let (code, env) = plain(&fixture, "enroll");
    assert_eq!((code, env.stderr.is_empty()), (0, true));
    Ok(())
}
