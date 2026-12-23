use std::fs;

use pos_core::{EventStore, Seq, SeqRange};
use pos_crypto::consent_grant::ConsentGrantPayloadV1;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::command::Command;
use crate::test_support::mode_writer::change_mode_elsewhere;
use crate::test_support::{
    open_attached, software_device, Failure, Installed, SoftEnv, TestResult, MAIN,
};

const GRANT: &str = concat!(
    "[[consent.grants]]\n",
    "purpose = \"operation\"\n",
    "modalities = 0\n",
    "min_geo_resolution = 0\n",
    "fork_permitted = false\n",
    "export_permitted = true\n",
    "retention_days = 0\n",
    "expiry_secs = 0\n",
);

fn request(fixture: &Installed) -> Request {
    fixture.request(Command::GrantConsent, None)
}

fn header(subject: &str, grantee: &str) -> String {
    format!("[consent]\nsubject = \"{subject}\"\ngrantee = \"{grantee}\"\n\n")
}

fn grantee() -> String {
    EntityId::new().to_string()
}

fn document(fixture: &Installed, grants: usize) -> String {
    format!(
        "{}{}",
        header(&fixture.subject.to_string(), &grantee()),
        GRANT.repeat(grants)
    )
}

/// A document of grants that differ only in their expiry, one to `grants`.
fn distinct_document(fixture: &Installed, grants: u32) -> String {
    let entries: String = (1..=grants)
        .map(|expiry| GRANT.replace("expiry_secs = 0", &format!("expiry_secs = {expiry}")))
        .collect();
    format!(
        "{}{entries}",
        header(&fixture.subject.to_string(), &grantee())
    )
}

/// An ordinary handle over a copy of the store, which the protected namespace
/// of the installed original refuses to open.
fn inspected(fixture: &Installed) -> TestResult<(tempfile::TempDir, SqliteStore)> {
    let directory = copy_store(fixture)?;
    let store = open_attached(&directory.path().join(MAIN))?;
    Ok((directory, store))
}

/// A new directory holding a copy of every file of the store.
fn copy_store(fixture: &Installed) -> TestResult<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    for path in store_files(fixture)? {
        let target = directory.path().join(path.file_name().unwrap_or_default());
        fs::copy(&path, target)?;
    }
    Ok(directory)
}

/// The main file of the store and the files that belong to it.
fn store_files(fixture: &Installed) -> TestResult<Vec<std::path::PathBuf>> {
    let parent = fixture
        .store_path()
        .parent()
        .map(std::path::Path::to_path_buf);
    let mut files = Vec::new();
    for entry in fs::read_dir(parent.ok_or("store directory")?)? {
        files.push(entry?.path());
    }
    Ok(files
        .into_iter()
        .filter(|path| is_store_file(path))
        .collect())
}

fn is_store_file(path: &std::path::Path) -> bool {
    path.is_file()
        && path
            .file_name()
            .and_then(|file| file.to_str())
            .is_some_and(|file| file.starts_with(MAIN))
}

/// The expiry of every stored grant, in Timeline order.
fn expiries(fixture: &Installed) -> TestResult<Vec<u32>> {
    let (_copy, store) = inspected(fixture)?;
    let range = SeqRange {
        from: Seq::ZERO,
        to: None,
    };
    let events = store.read(local_principal_consent_timeline(), range)?;
    events
        .iter()
        .map(|event| {
            ConsentGrantPayloadV1::from_bytes(event.payload.as_slice())
                .map(|grant| grant.policy().expiry_secs)
                .map_err(Into::into)
        })
        .collect()
}

fn run_document(env: &mut SoftEnv, fixture: &Installed, text: &str) -> Result<(), CliError> {
    env.stdin = text.as_bytes().to_vec();
    run(env, &request(fixture))
}

/// How many Events the consent Timeline holds.
fn stored(fixture: &Installed) -> TestResult<usize> {
    let (_copy, store) = inspected(fixture)?;
    let timeline = local_principal_consent_timeline();
    let range = SeqRange {
        from: Seq::ZERO,
        to: None,
    };
    let events = store.read(timeline, range)?;
    Ok(events.len())
}

/// The root was closed: a new session composes.
fn assert_closed(fixture: &Installed) {
    let mut env = fixture.env();
    assert_eq!(
        Session::with(&mut env, &request(fixture), |_, _| Ok(())),
        Ok(())
    );
}

fn assert_refused(env: &mut SoftEnv, fixture: &Installed, text: &str, expected: CliError) {
    assert_eq!(run_document(env, fixture, text), Err(expected));
    assert!(env.stdout.is_empty());
    assert_closed(fixture);
}

#[test]
fn every_grant_is_appended_in_order() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    assert_eq!(
        run_document(&mut env, &fixture, &distinct_document(&fixture, 3)),
        Ok(())
    );
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
    assert_eq!(expiries(&fixture)?, vec![1, 2, 3]);
    Ok(())
}

#[test]
fn a_failed_grant_leaves_the_earlier_ones_and_a_rerun_completes_the_rest() -> TestResult {
    let fixture = Installed::enrolled()?;
    let text = distinct_document(&fixture, 3);
    let mut failing = fixture.env();
    failing.authenticators_left = Some(1);
    assert_eq!(
        run_document(&mut failing, &fixture, &text),
        Err(CliError::AuthenticatorUnavailable)
    );
    assert_eq!(expiries(&fixture)?, vec![1]);
    assert_closed(&fixture);
    let mut rerun = fixture.env();
    assert_eq!(run_document(&mut rerun, &fixture, &text), Ok(()));
    assert_eq!(expiries(&fixture)?, vec![1, 2, 3]);
    assert_eq!(run_document(&mut rerun, &fixture, &text), Ok(()));
    assert_eq!(expiries(&fixture)?, vec![1, 2, 3]);
    Ok(())
}

#[test]
fn running_the_same_document_again_appends_nothing() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    let text = document(&fixture, 2);
    assert_eq!(run_document(&mut env, &fixture, &text), Ok(()));
    assert_eq!(run_document(&mut env, &fixture, &text), Ok(()));
    assert_eq!(stored(&fixture)?, 2);
    Ok(())
}

#[test]
fn a_changed_document_is_a_new_request() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    let text = document(&fixture, 1);
    assert_eq!(run_document(&mut env, &fixture, &text), Ok(()));
    let changed = text.replace("operation", "action");
    assert_eq!(run_document(&mut env, &fixture, &changed), Ok(()));
    assert_eq!(stored(&fixture)?, 2);
    Ok(())
}

#[test]
fn a_terminal_standard_input_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = SoftEnv::new();
    env.stdin = document(&fixture, 1).into_bytes();
    env.stdin_terminal = true;
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::StdinIsTerminal)
    );
    assert!(env.stdout.is_empty());
    Ok(())
}

#[test]
fn an_oversize_document_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = SoftEnv::new();
    env.stdin = vec![b'#'; MAX_DOCUMENT_BYTES + 1];
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::InputTooLarge)
    );
    assert!(env.stdout.is_empty());
    Ok(())
}

fn invalid_documents(subject: &str) -> Vec<String> {
    let other = grantee();
    let head = header(subject, &other);
    let one = format!("{head}{GRANT}");
    vec![
        "not toml [".to_owned(),
        String::new(),
        format!("other = 1\n{one}"),
        format!("extra = 1\n{one}"),
        format!("{head}extra = 1\n{GRANT}"),
        format!("{one}extra = 1\n"),
        one.replace("expiry_secs = 0\n", ""),
        one.replace("modalities = 0", "modalities = \"0\""),
        format!("{head}grants = []\n"),
        format!("{head}{}", GRANT.repeat(MAX_GRANTS + 1)),
        one.replace("modalities = 0", "modalities = 256"),
        one.replace("retention_days = 0", "retention_days = 65536"),
        one.replace("expiry_secs = 0", "expiry_secs = -1"),
        one.replace("modalities = 0", "modalities = 16"),
        one.replace("min_geo_resolution = 0", "min_geo_resolution = 2"),
        one.replace("\"operation\"", &format!("\"{}\"", "p".repeat(129))),
        format!("{}{GRANT}", header(&grantee(), &other)),
        format!("{}{GRANT}", header(subject, "not-a-ulid")),
        format!("{}{GRANT}", header(subject, "00000000000000000000000000")),
    ]
}

#[test]
fn every_malformed_document_is_refused_before_anything_is_composed() -> TestResult {
    let fixture = Installed::new()?;
    for text in invalid_documents(&fixture.subject.to_string()) {
        let mut env = SoftEnv::new();
        env.stdin = text.into_bytes();
        assert_eq!(
            run(&mut env, &request(&fixture)),
            Err(CliError::InvalidDocument)
        );
        assert!(env.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn a_document_that_is_not_utf8_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = SoftEnv::new();
    env.stdin = vec![0xff, 0xfe];
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::InvalidDocument)
    );
    Ok(())
}

#[test]
fn the_maximum_number_of_grants_is_accepted_by_the_parser() -> TestResult {
    let fixture = Installed::new()?;
    let grants = parse(document(&fixture, MAX_GRANTS).as_bytes(), fixture.subject)?;
    assert_eq!(grants.len(), MAX_GRANTS);
    Ok(())
}

#[test]
fn an_absent_consent_timeline_is_unavailable_before_any_ceremony() -> TestResult {
    let fixture = Installed::without_consent_timeline()?;
    fixture.enroll()?;
    let before = fixture.device.requests().len();
    let mut env = fixture.env();
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::SubjectUnavailable);
    assert_eq!(fixture.device.requests().len(), before);
    Ok(())
}

#[test]
fn a_subject_without_exactly_one_root_is_unavailable_before_any_ceremony() -> TestResult {
    for roots in [0, 2] {
        let fixture = Installed::with_roots(roots)?;
        let mut env = fixture.env();
        let text = document(&fixture, 1);
        assert_refused(&mut env, &fixture, &text, CliError::SubjectUnavailable);
        assert!(fixture.device.requests().is_empty());
        assert_eq!(stored(&fixture)?, 0);
    }
    Ok(())
}

#[test]
fn a_subject_without_a_key_is_refused() -> TestResult {
    let fixture = Installed::new()?;
    let mut env = fixture.env();
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::RegistryRefused);
    Ok(())
}

#[test]
fn an_unavailable_authenticator_is_refused() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    env.failure = Some(Failure::Authenticator);
    let text = document(&fixture, 1);
    assert_refused(
        &mut env,
        &fixture,
        &text,
        CliError::AuthenticatorUnavailable,
    );
    assert_eq!(stored(&fixture)?, 0);
    Ok(())
}

#[test]
fn an_authenticator_without_the_credential_fails_the_ceremony() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    env.device = software_device(&fixture.clock);
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::CeremonyFailed);
    assert_eq!(stored(&fixture)?, 0);
    Ok(())
}

#[test]
fn a_missing_binding_refuses_the_unlock() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    for entry in fs::read_dir(fixture.state_leaf().join("subject-keys.v1"))? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("binding."))
        {
            fs::remove_file(path)?;
        }
    }
    let text = document(&fixture, 1);
    assert_refused(&mut env, &fixture, &text, CliError::RegistryRefused);
    assert_eq!(stored(&fixture)?, 0);
    Ok(())
}

#[test]
fn a_ledger_without_the_subjects_row_is_a_refused_write_and_writes_nothing() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    fs::write(
        fixture.state_leaf().join("subject-nonce-ledger.v1"),
        SubjectNonceLedgerV1::new(Vec::new())?.as_bytes(),
    )?;
    let text = document(&fixture, 2);
    assert_refused(&mut env, &fixture, &text, CliError::WriteRefused);
    assert_eq!(stored(&fixture)?, 0);
    Ok(())
}

#[test]
fn a_corrupt_ledger_refuses_startup_and_writes_nothing() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = fixture.env();
    fs::write(
        fixture.state_leaf().join("subject-nonce-ledger.v1"),
        b"garbage",
    )?;
    let text = document(&fixture, 2);
    assert_eq!(
        run_document(&mut env, &fixture, &text),
        Err(CliError::InterfaceUnavailable)
    );
    assert!(env.stdout.is_empty());
    assert_eq!(stored(&fixture)?, 0);
    Ok(())
}

/// Change the persisted mode binding, as another process would, in the
/// transaction that commits the first grant.
fn change_mode_after_the_first_grant(
    fixture: &Installed,
    profile_id: &str,
    kind: u8,
) -> TestResult {
    rusqlite::Connection::open(fixture.store_path())?.execute_batch(&format!(
        "CREATE TRIGGER change_mode AFTER INSERT ON gateway_mode_commit_epochs
         WHEN NEW.binding_epoch = 1
         BEGIN
             INSERT INTO gateway_mode_binding_history
                 (binding_epoch, profile_id, profile_digest, kind)
                 VALUES (2, '{profile_id}', zeroblob(32), {kind});
             UPDATE gateway_mode_binding
                 SET binding_epoch = 2, profile_id = '{profile_id}',
                     profile_digest = zeroblob(32);
         END"
    ))?;
    Ok(())
}

/// The mode epoch each committed grant was written under.
fn commit_epochs(fixture: &Installed) -> TestResult<Vec<i64>> {
    let conn = rusqlite::Connection::open(fixture.store_path())?;
    let mut statement =
        conn.prepare("SELECT binding_epoch FROM gateway_mode_commit_epochs ORDER BY rowid")?;
    let epochs = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(epochs)
}

#[test]
fn a_rotation_between_grants_is_followed() -> TestResult {
    let fixture = Installed::enrolled()?;
    change_mode_after_the_first_grant(&fixture, "owner-commands-test", 2)?;
    let mut env = fixture.env();
    assert_eq!(
        run_document(&mut env, &fixture, &distinct_document(&fixture, 2)),
        Ok(())
    );
    assert_eq!(commit_epochs(&fixture)?, vec![1, 2]);
    Ok(())
}

#[test]
fn a_profile_change_between_grants_refuses_before_the_next_ceremony() -> TestResult {
    let fixture = Installed::enrolled()?;
    change_mode_after_the_first_grant(&fixture, "owner-commands-other", 3)?;
    let mut env = fixture.env();
    env.authenticators_left = Some(1);
    assert_refused(
        &mut env,
        &fixture,
        &distinct_document(&fixture, 2),
        CliError::StoreUnavailable,
    );
    assert_eq!(commit_epochs(&fixture)?, vec![1]);
    Ok(())
}

#[test]
fn a_rotation_under_a_ceremony_refuses_that_grant_and_a_rerun_writes_it() -> TestResult {
    let fixture = Installed::enrolled_alone()?;
    let text = distinct_document(&fixture, 2);
    let mut env = fixture.env();
    env.before_authenticator = Some(change_mode_elsewhere(&fixture, "rotate"));
    assert_eq!(
        run_document(&mut env, &fixture, &text),
        Err(CliError::StoreUnavailable)
    );
    assert_eq!(commit_epochs(&fixture)?, Vec::<i64>::new());
    let mut rerun = fixture.env();
    assert_eq!(run_document(&mut rerun, &fixture, &text), Ok(()));
    assert_eq!(commit_epochs(&fixture)?, vec![2, 2]);
    Ok(())
}

#[test]
fn a_rotation_under_the_ceremony_of_a_stored_grant_is_not_success() -> TestResult {
    let fixture = Installed::enrolled_alone()?;
    let text = distinct_document(&fixture, 1);
    assert_eq!(run_document(&mut fixture.env(), &fixture, &text), Ok(()));
    let mut env = fixture.env();
    env.before_authenticator = Some(change_mode_elsewhere(&fixture, "rotate"));
    assert_eq!(
        run_document(&mut env, &fixture, &text),
        Err(CliError::StoreUnavailable)
    );
    assert_eq!(commit_epochs(&fixture)?, vec![1]);
    assert_eq!(run_document(&mut fixture.env(), &fixture, &text), Ok(()));
    Ok(())
}
