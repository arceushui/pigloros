//! The owner activation, end to end through the public command seam: one
//! installed store, one subject, and the six commands in their lifecycle order.
#![cfg(any(test, feature = "test-support"))]
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use piglor_owner::app::execute;
use piglor_owner::command::Command;
use piglor_owner::error::CliError;
use piglor_owner::session::Session;
use piglor_owner::test_support::{open_attached, Failure, Installed, SoftEnv, TestResult, MAIN};
use pos_core::{EntityId, EventStore, KeyRoleV1, OwnerIdV1, Seq, SeqRange};
use pos_crypto::subject_key::subject_owner_id;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_store::sqlite::owner_subject_append::read_owner_key_registry;
use pos_store::sqlite::subject_append_receipts::APPEND_MAC_KEY_FILE_NAME;
use pos_store::sqlite::SqliteStore;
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

/// A copy of the store files, so the installed store is never opened a second
/// time.
fn copied_store(fixture: &Installed) -> TestResult<(tempfile::TempDir, SqliteStore)> {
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
    Ok((copy, store))
}

/// How many Events the consent Timeline holds.
fn consent_events(fixture: &Installed) -> TestResult<usize> {
    let (_copy, store) = copied_store(fixture)?;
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
const ENCRYPTOR_LOCK: &str = "pigloros.subject-encryptor.v1.lock";

type Snapshot = BTreeMap<PathBuf, Vec<u8>>;

/// Every entry below `directory`, with the bytes of each file.
fn snapshot(directory: &Path) -> TestResult<Snapshot> {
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

/// The owner state and the store directory of the fixture.
fn on_disk(fixture: &Installed) -> TestResult<(Snapshot, Snapshot)> {
    let leaf = fixture.state_leaf();
    let database = fixture.store_path();
    Ok((
        snapshot(leaf.parent().ok_or("state directory")?)?,
        snapshot(database.parent().ok_or("store directory")?)?,
    ))
}

/// Run `enroll` in `env`, which must refuse with `error` before any ceremony.
fn refuses(fixture: &Installed, mut env: SoftEnv, error: CliError) {
    env.authenticators_left = Some(9);
    assert_eq!(run(fixture, &mut env, "enroll", None), 1);
    refused(&env, error);
    assert_eq!(env.authenticators_left, Some(9));
}

/// Refuse on a machine with a terminal, changing nothing on disk.
fn refuses_untouched(fixture: &Installed, error: CliError) -> TestResult {
    let before = on_disk(fixture)?;
    refuses(fixture, attended(fixture), error);
    assert_eq!(on_disk(fixture)?, before);
    Ok(())
}

#[test]
fn the_first_five_startup_steps_refuse_in_order_with_nothing_later() -> TestResult {
    let fixture = Installed::unbound_uninstalled()?;
    let blocked = fixture.state_leaf().join(ENCRYPTOR_LOCK);
    let untouched = on_disk(&fixture)?;

    // No terminal wins over a hardening that would fail.
    let mut env = fixture.env();
    env.failure = Some(Failure::Harden);
    refuses(&fixture, env, CliError::InterfaceUnavailable);
    assert_eq!(on_disk(&fixture)?, untouched);

    // A failed hardening creates no lock file.
    let mut env = attended(&fixture);
    env.failure = Some(Failure::Harden);
    refuses(&fixture, env, CliError::HardeningFailed);
    assert_eq!(on_disk(&fixture)?, untouched);

    // An unusable encryptor lock wins over the uninstalled store.
    fs::create_dir(&blocked)?;
    refuses_untouched(&fixture, CliError::InterfaceUnavailable)?;
    fs::remove_dir(&blocked)?;

    // An uninstalled store is not opened, and no append key is created.
    refuses(&fixture, attended(&fixture), CliError::StoreUnavailable);
    assert!(!fixture.state_leaf().join(APPEND_MAC_KEY_FILE_NAME).exists());
    assert_eq!(on_disk(&fixture)?.1, untouched.1);

    // An unbound store is refused before the append key and the ledger.
    fixture.install()?;
    fs::remove_file(fixture.state_leaf().join(LEDGER))?;
    refuses_untouched(&fixture, CliError::InterfaceUnavailable)
}

/// The staging records and the pending destructions of the store.
fn startup_work(fixture: &Installed) -> TestResult<(usize, usize)> {
    let (_copy, store) = copied_store(fixture)?;
    let registry = store.load_key_registry()?.ok_or("registry")?;
    Ok((
        store.read_subject_key_staging_records()?.len(),
        registry.pending_destruction_requests().count(),
    ))
}

/// Run one statement on the installed store, leaving its file private.
fn alter_store(fixture: &Installed, statement: &str) -> TestResult {
    rusqlite::Connection::open(fixture.store_path())?.execute_batch(statement)?;
    fs::set_permissions(fixture.store_path(), fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// An installed store that owes the next start a staging recovery and a
/// destruction, with a stray entry that orphan recovery refuses.
fn owing_startup_work() -> TestResult<(Installed, PathBuf)> {
    let fixture = Installed::uninstalled()?;
    fixture.leave_startup_work()?;
    fixture.install()?;
    let keys = fixture.state_leaf().join("subject-keys.v1");
    fs::DirBuilder::new().mode(0o700).create(&keys)?;
    // A stray entry is unrecognized under any name only if it is not a file.
    let stray = keys.join("stray");
    fs::DirBuilder::new().mode(0o700).create(&stray)?;
    Ok((fixture, stray))
}

#[test]
fn the_last_startup_steps_refuse_in_order_and_then_admit() -> TestResult {
    let (fixture, stray) = owing_startup_work()?;
    let key = fixture.state_leaf().join(APPEND_MAC_KEY_FILE_NAME);
    let ledger = fixture.state_leaf().join(LEDGER);
    fs::remove_file(&ledger)?;
    let lock = fixture.state_leaf().join(ENCRYPTOR_LOCK);
    fs::write(&lock, b"")?;
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600))?;
    alter_store(
        &fixture,
        "ALTER TABLE erasure_fence_rows RENAME TO hidden_rows",
    )?;

    // An unusable append key wins over the unreadable fence.
    fs::create_dir(&key)?;
    refuses_untouched(&fixture, CliError::InterfaceUnavailable)?;
    fs::remove_dir(&key)?;

    // An unreadable fence stops the start before the ledger is provisioned.
    let database = on_disk(&fixture)?.1;
    refuses(
        &fixture,
        attended(&fixture),
        CliError::ErasureFenceUnreadable,
    );
    assert!(!ledger.exists());
    assert_eq!(on_disk(&fixture)?.1, database);
    alter_store(
        &fixture,
        "ALTER TABLE hidden_rows RENAME TO erasure_fence_rows",
    )?;

    // An unreadable ledger stops the start before any recovery.
    fs::write(&ledger, b"not a ledger")?;
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600))?;
    refuses_untouched(&fixture, CliError::InterfaceUnavailable)?;
    assert_eq!(startup_work(&fixture)?, (1, 1));
    fs::remove_file(&ledger)?;

    // Orphan recovery drops the staging record, then refuses the stray entry
    // before any destruction is resumed.
    refuses(&fixture, attended(&fixture), CliError::InterfaceUnavailable);
    assert_eq!(startup_work(&fixture)?, (0, 1));
    fs::remove_dir(stray)?;

    let (code, env) = plain(&fixture, "enroll");
    assert_eq!((code, env.stderr.is_empty()), (0, true));
    assert_eq!(startup_work(&fixture)?, (0, 0));
    Ok(())
}

#[test]
fn a_destruction_that_cannot_resume_is_refused_before_any_ceremony() -> TestResult {
    let fixture = Installed::uninstalled()?;
    fixture.pend_under_own_authorization(fixture.subject)?;
    fixture.leave_startup_work()?;
    fixture.install()?;
    refuses(
        &fixture,
        attended(&fixture),
        CliError::DestructionRetryLater,
    );
    // The start resumed the unrelated destruction and left this one pending.
    assert_eq!(startup_work(&fixture)?, (0, 1));
    Ok(())
}

fn staging_rows(fixture: &Installed) -> TestResult<i64> {
    Ok(rusqlite::Connection::open(fixture.store_path())?.query_row(
        "SELECT count(*) FROM subject_key_staging",
        [],
        |row| row.get(0),
    )?)
}

#[test]
fn an_unreadable_registry_at_the_resume_is_refused_before_any_ceremony() -> TestResult {
    let fixture = Installed::uninstalled()?;
    fixture.leave_startup_work()?;
    fixture.install()?;
    // Recovery reads a valid registry; dropping its staging record breaks it.
    alter_store(
        &fixture,
        "CREATE TRIGGER corrupt_registry_after_staging AFTER DELETE ON subject_key_staging \
         BEGIN UPDATE key_registry SET state_cbor = X'01' WHERE singleton = 1; END",
    )?;
    assert_eq!(staging_rows(&fixture)?, 1);
    refuses(&fixture, attended(&fixture), CliError::InterfaceUnavailable);
    assert_eq!(staging_rows(&fixture)?, 0);
    Ok(())
}
