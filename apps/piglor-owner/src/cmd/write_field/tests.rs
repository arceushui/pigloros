use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use pos_core::{EntityId, EventId, TimelineId};
use pos_store::sqlite::owner_store_adapters::{
    latest_subject_field_event_id, subject_root_timeline,
};

use pos_store::subject_data_consumer::PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;

use super::*;
use crate::command::Command;
use crate::test_support::mode_writer::change_mode_elsewhere;
use crate::test_support::{software_device, Failure, Installed, SoftEnv, TestResult};

const TAG: &str = PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;

/// The accepted weight set `{name: [0.5, 1.0]}` for a short name.
fn weights(name: &str) -> Vec<u8> {
    let mut bytes = vec![0xa1, 0x60 + u8::try_from(name.len()).unwrap_or(u8::MAX)];
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(&[0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00]);
    bytes
}

fn with_stdin(fixture: &Installed, stdin: &[u8]) -> SoftEnv {
    SoftEnv {
        stdin: stdin.to_vec(),
        ..fixture.env()
    }
}

fn request(fixture: &Installed) -> Request {
    fixture.request(Command::WriteField, Some(TAG))
}

fn write(fixture: &Installed, plaintext: &[u8]) -> Result<(), CliError> {
    run(&mut with_stdin(fixture, plaintext), &request(fixture))
}

fn latest(fixture: &Installed) -> TestResult<Option<EventId>> {
    let subject = fixture.subject;
    let asked = request(fixture);
    let found = Session::with(&mut fixture.env(), &asked, |_, session| {
        session
            .root()
            .seams()
            .store
            .guarded(|binding| {
                subject_root_timeline(binding, subject).and_then(|timeline| {
                    latest_subject_field_event_id(binding, timeline, subject, TAG)
                })
            })
            .ok()
            .and_then(Result::ok)
            .ok_or(CliError::ReadRefused)
    });
    Ok(found?)
}

/// Append `plaintext` after `predecessor` as the command does, with the
/// predecessor given instead of read.
fn append_after(
    fixture: &Installed,
    plaintext: &[u8],
    predecessor: Option<EventId>,
) -> Result<(), CliError> {
    let asked = request(fixture);
    Session::with(&mut fixture.env(), &asked, |env, session| {
        let timeline = subject::root_timeline(session, fixture.subject)?;
        let Signer {
            epoch,
            signing,
            mut keys,
        } = subject::signer(session, fixture.subject)?;
        let mut seams = session.root().seams();
        let id = SubjectId::from_bytes(fixture.subject.inner().to_bytes());
        unlock_subject(&mut seams, id, epoch, || bridge(env))?
            .install_into(&mut keys)
            .ok()
            .ok_or(CliError::RegistryRefused)?;
        let target = Target {
            subject: fixture.subject,
            timeline,
            epoch,
            tag: TAG,
            selector: SubjectFieldSelectorV1::PersonaPreferenceWeights,
            plaintext,
        };
        append_owner_subject_field(
            seams.store,
            &mut keys,
            &mut seams.nonces,
            seams.mac_key,
            &OwnerSubjectFieldAppendV1 {
                timeline_id: timeline,
                epoch,
                field_tag: TAG,
                plaintext,
                retry_identity: &retry_identity(&target, predecessor),
                expected_predecessor: predecessor,
                signing: &signing,
            },
        )
        .map(drop)
        .map_err(|_| CliError::WriteRefused)
    })
}

#[test]
fn a_first_value_is_written_with_nothing_on_standard_output() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(latest(&fixture)?, None);
    let mut env = with_stdin(&fixture, &weights("alpha"));
    assert_eq!(run(&mut env, &request(&fixture)), Ok(()));
    assert!(env.stdout.is_empty());
    assert_eq!(env.last_stdin_limit, MAX_SUBJECT_DATA_BYTES + 1);
    assert!(latest(&fixture)?.is_some());
    Ok(())
}

#[test]
fn a_second_value_replaces_the_first_through_its_predecessor() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    let first = latest(&fixture)?;
    assert_eq!(write(&fixture, &weights("beta")), Ok(()));
    let second = latest(&fixture)?;
    assert!(first.is_some() && second.is_some());
    assert_ne!(first, second);
    Ok(())
}

#[test]
fn a_retry_of_the_same_plaintext_commits_nothing_more() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    let first = latest(&fixture)?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    assert_eq!(latest(&fixture)?, first);
    assert_eq!(write(&fixture, &weights("beta")), Ok(()));
    assert_ne!(latest(&fixture)?, first);
    Ok(())
}

#[test]
fn a_value_that_was_replaced_can_be_written_again() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    let first = latest(&fixture)?;
    assert_eq!(write(&fixture, &weights("beta")), Ok(()));
    let second = latest(&fixture)?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    let third = latest(&fixture)?;
    assert!(third.is_some());
    assert_ne!(third, first);
    assert_ne!(third, second);
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    assert_eq!(latest(&fixture)?, third);
    Ok(())
}

#[test]
fn an_append_after_a_stale_predecessor_fails_closed() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    let stale = latest(&fixture)?;
    assert_eq!(write(&fixture, &weights("beta")), Ok(()));
    let current = latest(&fixture)?;
    assert_eq!(
        append_after(&fixture, &weights("gamma"), stale),
        Err(CliError::WriteRefused)
    );
    assert_eq!(latest(&fixture)?, current);
    assert_eq!(append_after(&fixture, &weights("gamma"), current), Ok(()));
    assert_ne!(latest(&fixture)?, current);
    Ok(())
}

#[test]
fn a_rerun_after_a_committed_event_commits_nothing_more() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    let committed = latest(&fixture)?;
    assert!(committed.is_some());
    let mut rerun = with_stdin(&fixture, &weights("alpha"));
    assert_eq!(run(&mut rerun, &request(&fixture)), Ok(()));
    assert!(rerun.stdout.is_empty());
    assert_eq!(latest(&fixture)?, committed);
    Ok(())
}

#[test]
fn a_destruction_that_fails_for_one_subject_does_not_block_another_subjects_write() -> TestResult {
    let fixture = Installed::uninstalled()?;
    fixture.pend_with_a_mismatched_wrap(EntityId::new())?;
    fixture.install()?;
    fixture.enroll()?;
    let keys = fixture.state_leaf().join("subject-keys.v1");
    let files = fs::read_dir(&keys)?.count();
    let mut env = with_stdin(&fixture, &weights("alpha"));
    assert_eq!(run(&mut env, &request(&fixture)), Ok(()));
    assert!(env.stdout.is_empty());
    assert_eq!(fs::read_dir(&keys)?.count(), files);
    assert!(latest(&fixture)?.is_some());
    Ok(())
}

fn retry_target(subject: EntityId, tag: &'static str, plaintext: &'static [u8]) -> Target<'static> {
    Target {
        subject,
        timeline: TimelineId::new(),
        epoch: 1,
        tag,
        selector: SubjectFieldSelectorV1::PersonaPreferenceWeights,
        plaintext,
    }
}

fn counted_subject() -> EntityId {
    EntityId::from_ulid(ulid::Ulid::from_bytes(std::array::from_fn(|index| {
        u8::try_from(index).unwrap_or_default()
    })))
}

fn counted_event() -> EventId {
    EventId::from_ulid(ulid::Ulid::from_bytes(std::array::from_fn(|index| {
        0x20 + u8::try_from(index).unwrap_or_default()
    })))
}

fn golden(hex: &str) -> blake3::Hash {
    blake3::Hash::from_hex(hex).unwrap_or_else(|_| blake3::Hash::from_bytes([0; 32]))
}

#[test]
fn the_retry_identity_binds_the_subject_the_tag_the_predecessor_and_the_plaintext() {
    let subject = EntityId::new();
    let predecessor = Some(EventId::new());
    let identity = retry_identity(&retry_target(subject, "tag", b"value"), predecessor);
    assert_eq!(
        identity,
        retry_identity(&retry_target(subject, "tag", b"value"), predecessor)
    );
    for other in [
        retry_identity(&retry_target(EntityId::new(), "tag", b"value"), predecessor),
        retry_identity(&retry_target(subject, "tag2", b"value"), predecessor),
        retry_identity(&retry_target(subject, "tag", b"value2"), predecessor),
        retry_identity(&retry_target(subject, "ta", b"gvalue"), predecessor),
        retry_identity(
            &retry_target(subject, "tag", b"value"),
            Some(EventId::new()),
        ),
        retry_identity(&retry_target(subject, "tag", b"value"), None),
    ] {
        assert_ne!(identity, other);
    }
}

#[test]
fn the_retry_identity_matches_its_golden_vectors() {
    let target = retry_target(counted_subject(), "tag", b"value");
    assert_eq!(
        blake3::Hash::from_bytes(retry_identity(&target, None)),
        golden("5bc10a36c279702ec84f941c2b4e89e5d32abcc9af40721dad7357535485fe16")
    );
    assert_eq!(
        blake3::Hash::from_bytes(retry_identity(&target, Some(counted_event()))),
        golden("751519b9c08bb2613b7aa2fe31f39248dbb9b18665b4f620fc200cba79edfb7d")
    );
}

#[test]
fn the_byte_comparison_sees_every_difference() {
    assert!(same_bytes(b"", b""));
    assert!(same_bytes(&[1, 2, 255], &[1, 2, 255]));
    assert!(!same_bytes(&[1, 2], &[1, 2, 0]));
    assert!(!same_bytes(&[1, 2, 0], &[1, 2]));
    assert!(!same_bytes(&[1], &[2]));
    assert!(!same_bytes(&[1, 1], &[0, 0]));
    assert!(!same_bytes(&[1, 2, 3], &[1, 2, 4]));
    assert!(!same_bytes(&[0, 9], &[0, 8]));
}

#[test]
fn input_that_is_not_a_document_is_refused_before_the_ceremony() -> TestResult {
    let fixture = Installed::enrolled()?;
    let requests = fixture.device.requests().len();
    for stdin in [Vec::new(), b"not a weight set".to_vec()] {
        assert_eq!(write(&fixture, &stdin), Err(CliError::InvalidDocument));
    }
    assert_eq!(fixture.device.requests().len(), requests);
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn an_unregistered_tag_is_refused_before_standard_input_is_read() -> TestResult {
    let fixture = Installed::enrolled()?;
    let requests = fixture.device.requests().len();
    for tag in [Some("other.field".to_owned()), None] {
        let asked = Request {
            tag,
            ..request(&fixture)
        };
        let mut env = with_stdin(&fixture, &weights("alpha"));
        assert_eq!(run(&mut env, &asked), Err(CliError::InvalidFieldTag));
        assert_eq!(env.last_stdin_limit, 0);
    }
    assert_eq!(fixture.device.requests().len(), requests);
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn oversize_input_and_a_terminal_are_refused() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut env = with_stdin(&fixture, &vec![0; MAX_SUBJECT_DATA_BYTES + 1]);
    assert_eq!(
        run(&mut env, &request(&fixture)),
        Err(CliError::InputTooLarge)
    );
    assert_eq!(env.last_stdin_limit, MAX_SUBJECT_DATA_BYTES + 1);
    let mut terminal = with_stdin(&fixture, &weights("alpha"));
    terminal.stdin_terminal = true;
    assert_eq!(
        run(&mut terminal, &request(&fixture)),
        Err(CliError::StdinIsTerminal)
    );
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn an_unknown_subject_is_unavailable_and_an_unenrolled_one_is_refused() -> TestResult {
    let fixture = Installed::enrolled()?;
    let stranger = Request {
        subject: EntityId::new(),
        ..request(&fixture)
    };
    assert_eq!(
        run(&mut with_stdin(&fixture, &weights("alpha")), &stranger),
        Err(CliError::SubjectUnavailable)
    );
    let unenrolled = Installed::new()?;
    assert_eq!(
        write(&unenrolled, &weights("alpha")),
        Err(CliError::RegistryRefused)
    );
    Ok(())
}

#[test]
fn a_ceremony_that_fails_leaves_the_root_closed_and_the_next_write_succeeds() -> TestResult {
    let fixture = Installed::enrolled()?;
    let mut stranger_device = with_stdin(&fixture, &weights("alpha"));
    stranger_device.device = software_device(&fixture.clock);
    assert_eq!(
        run(&mut stranger_device, &request(&fixture)),
        Err(CliError::CeremonyFailed)
    );
    let mut missing = with_stdin(&fixture, &weights("alpha"));
    missing.failure = Some(Failure::Authenticator);
    assert_eq!(
        run(&mut missing, &request(&fixture)),
        Err(CliError::AuthenticatorUnavailable)
    );
    assert!(stranger_device.stdout.is_empty());
    assert_eq!(latest(&fixture)?, None);
    assert_eq!(write(&fixture, &weights("alpha")), Ok(()));
    Ok(())
}

#[test]
fn a_subject_without_its_wrap_cannot_be_unlocked() -> TestResult {
    let fixture = Installed::enrolled()?;
    let keys = fixture.state_leaf().join("subject-keys.v1");
    for entry in fs::read_dir(&keys)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("wrap."))
        {
            fs::remove_file(path)?;
        }
    }
    assert_eq!(
        write(&fixture, &weights("alpha")),
        Err(CliError::RegistryRefused)
    );
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn an_unusable_signing_key_file_refuses_before_the_ceremony() -> TestResult {
    let fixture = Installed::enrolled()?;
    let path = fixture.state_leaf().join("owner-signing-key.v1");
    fs::write(&path, b"short")?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    let requests = fixture.device.requests().len();
    assert_eq!(
        write(&fixture, &weights("alpha")),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(fixture.device.requests().len(), requests);
    Ok(())
}

#[test]
fn a_ledger_without_the_subjects_row_is_a_refused_write_and_leaves_no_value() -> TestResult {
    let fixture = Installed::enrolled()?;
    fs::write(
        fixture.state_leaf().join("subject-nonce-ledger.v1"),
        pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1::new(Vec::new())?.as_bytes(),
    )?;
    assert_eq!(
        write(&fixture, &weights("alpha")),
        Err(CliError::WriteRefused)
    );
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn a_corrupt_ledger_refuses_startup_and_leaves_no_value() -> TestResult {
    let fixture = Installed::enrolled()?;
    let ledger = fixture.state_leaf().join("subject-nonce-ledger.v1");
    let original = fs::read(&ledger)?;
    fs::write(&ledger, b"garbage")?;
    assert_eq!(
        write(&fixture, &weights("alpha")),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(fs::read(&ledger)?, b"garbage");
    fs::write(&ledger, original)?;
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn the_registry_runs_the_command() -> TestResult {
    let fixture = Installed::enrolled()?;
    assert_eq!(
        crate::cmd::run(
            &mut with_stdin(&fixture, &weights("alpha")),
            &request(&fixture)
        ),
        Ok(())
    );
    assert!(latest(&fixture)?.is_some());
    Ok(())
}

#[test]
fn a_profile_change_refuses_the_write_before_its_ceremony() -> TestResult {
    let fixture = Installed::enrolled_alone()?;
    let asked = request(&fixture);
    let mut env = fixture.env();
    env.authenticators_left = Some(0);
    let plaintext = weights("a");
    let field = registered_field(Some(TAG))?;
    let change = change_mode_elsewhere(&fixture, "migrate");
    let refused = Session::with(&mut env, &asked, |env, session| {
        change();
        super::write(env, session, asked.subject, (field, &plaintext))
    });
    assert_eq!(refused, Err(CliError::StoreUnavailable));
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

/// Run a write during whose ceremony another process changes the mode.
fn write_across(fixture: &Installed, change: &str) -> Result<(), CliError> {
    let mut env = with_stdin(fixture, &weights("a"));
    env.before_authenticator = Some(change_mode_elsewhere(fixture, change));
    run(&mut env, &request(fixture))
}

#[test]
fn a_rotation_under_the_ceremony_refuses_the_append_and_a_rerun_writes() -> TestResult {
    let fixture = Installed::enrolled_alone()?;
    assert_eq!(
        write_across(&fixture, "rotate"),
        Err(CliError::StoreUnavailable)
    );
    assert_eq!(latest(&fixture)?, None);
    assert_eq!(write(&fixture, &weights("a")), Ok(()));
    assert!(latest(&fixture)?.is_some());
    Ok(())
}

#[test]
fn a_profile_change_under_the_ceremony_refuses_the_append() -> TestResult {
    let fixture = Installed::enrolled_alone()?;
    assert_eq!(
        write_across(&fixture, "migrate"),
        Err(CliError::StoreUnavailable)
    );
    assert_eq!(latest(&fixture)?, None);
    Ok(())
}

#[test]
fn a_rotation_under_the_ceremony_of_an_unchanged_value_is_not_success() -> TestResult {
    let fixture = Installed::enrolled_alone()?;
    write(&fixture, &weights("a"))?;
    assert_eq!(
        write_across(&fixture, "rotate"),
        Err(CliError::StoreUnavailable)
    );
    assert_eq!(write(&fixture, &weights("a")), Ok(()));
    Ok(())
}
