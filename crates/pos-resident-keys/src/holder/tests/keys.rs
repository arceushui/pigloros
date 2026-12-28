//! Ready keys, keys kept out of the copy, assigning, lending and the backup.

use pos_core::{
    GatewayRevisionKeyV1, KeyIdentityV1, KeyRoleV1, Kind, PersonRowKeyV1, Seq,
    MAX_EXPORT_SEAL_BYTES,
};
use pos_crypto::resident::key_file::{ResidentCopyNoteV1, ResidentLogEntryV1};

use super::*;

fn count(holder: &ResidentKeyHolder, role: ResidentRoleV1) -> usize {
    let facts = holder.facts();
    facts.keys.iter().filter(|key| key.role == role).count()
}

#[test]
fn nothing_is_made_or_lent_before_the_start_has_finished() -> TestResult {
    let directory = state()?;
    let mut holder = ResidentKeyHolder::create(config(&directory), file_key(), None)?;
    let refused = ResidentKeyErrorV1::NotStarted;
    assert_eq!(holder.make_keys(), Err(refused));
    assert_eq!(holder.take_ready(ROOM), Err(refused));
    assert_eq!(holder.make_kept_out_key(ROOM), Err(refused));
    assert_eq!(holder.mark_handed_out([1; 16]), Err(refused));
    assert_eq!(holder.with_keys(&[[1; 16]], |_| ()), Err(refused));
    assert_eq!(
        holder.destroy(retention(vec![[1; 16]]), now(), now()),
        Err(refused)
    );
    assert_eq!(holder.drop_due_entries(now(), None), Err(refused));
    assert_eq!(holder.reserved_material_digest([1; 16]), Err(refused));
    Ok(())
}

#[test]
fn only_a_reserved_key_tells_its_fingerprint() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.make_keys()?;
    let first = holder.take_ready(ROOM)?.ok_or("no key")?;
    let second = holder.take_ready(ROOM)?.ok_or("no key")?;
    let digest = holder.reserved_material_digest(first)?;
    let entries = holder.content.shared.keys.iter();
    let own: Vec<Hash> = entries
        .filter(|entry| entry.key.id() == first)
        .map(|entry| entry.key.material_digest())
        .collect();
    assert_eq!(own, [digest]);
    assert_ne!(holder.reserved_material_digest(second)?, digest);
    let unknown = Err(ResidentKeyErrorV1::UnknownKey);
    holder.give_back(second);
    assert_eq!(holder.reserved_material_digest(second), unknown);
    holder.mark_handed_out(first)?;
    assert_eq!(holder.reserved_material_digest(first), unknown);
    Ok(())
}

#[test]
fn it_says_whether_anything_stands_under_the_key_files_name() -> TestResult {
    let directory = state()?;
    assert!(!config(&directory).key_file_there());
    fs::write(key_path(&directory), b"not a key file")?;
    assert!(config(&directory).key_file_there());
    // A name that can't be looked up counts as there.
    let mut settings = config(&directory);
    settings.state_directory = key_path(&directory);
    assert!(settings.key_file_there());
    Ok(())
}

#[test]
fn thirty_two_keys_are_made_for_each_role_and_more_at_sixteen() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    assert_eq!(holder.make_keys()?, 64);
    assert_eq!(holder.facts().number, 2);
    assert_eq!(holder.make_keys()?, 0);
    assert_eq!(holder.facts().number, 2);
    assert_eq!(count(&holder, ResidentRoleV1::PersonSpeech), 0);
    for _ in 0..15 {
        let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
        holder.mark_handed_out(key_id)?;
    }
    assert_eq!(holder.facts().number, 2);
    assert_eq!(holder.make_keys()?, 0);
    // A reserved key counts as taken.
    holder.take_ready(ROOM)?;
    assert_eq!(holder.make_keys()?, 32);
    assert_eq!((count(&holder, ROOM), count(&holder, MEMORY)), (64, 32));
    Ok(())
}

#[test]
fn a_role_that_the_holder_cant_have_is_refused() -> TestResult {
    let directory = state()?;
    let mut settings = config(&directory);
    settings.roles = vec![ResidentRoleV1::Provenance];
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::Refused));
    Ok(())
}

#[test]
fn a_reserved_key_is_offered_to_nobody_else_until_given_back() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    assert_eq!(holder.take_ready(ROOM)?, None);
    holder.make_keys()?;
    let first = holder.take_ready(ROOM)?.ok_or("no key")?;
    let second = holder.take_ready(ROOM)?.ok_or("no key")?;
    assert_ne!(first, second);
    holder.give_back(first);
    assert_eq!(holder.take_ready(ROOM)?, Some(first));
    holder.mark_handed_out(first)?;
    assert_eq!(
        holder.mark_handed_out(first),
        Err(ResidentKeyErrorV1::UnknownKey)
    );
    holder.give_back(first);
    assert_ne!(holder.take_ready(ROOM)?, Some(first));
    Ok(())
}

#[test]
fn a_mark_that_cant_be_written_leaves_the_key_reserved() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.make_keys()?;
    let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
    holder.hook = fail_at(Step::Written, 1);
    assert_eq!(
        holder.mark_handed_out(key_id),
        Err(ResidentKeyErrorV1::NotWritten)
    );
    assert_ne!(holder.take_ready(ROOM)?, Some(key_id));
    holder.mark_handed_out(key_id)?;
    Ok(())
}

#[test]
fn with_a_backup_only_keys_of_a_confirmed_copy_are_ready() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, true)?;
    holder.make_keys()?;
    // Once a copy is begun.
    holder.content.host.begun_copies = vec![ResidentCopyNoteV1 {
        number: holder.content.shared.number,
        digest: [1; 32],
    }];
    assert_eq!(holder.take_ready(ROOM)?, None);
    let held = holder.facts().keys[0].key_id;
    holder.content.host.held_keys = vec![held];
    assert_eq!(holder.take_ready(ROOM)?, Some(held));
    assert_eq!(holder.take_ready(ROOM)?, None);
    Ok(())
}

#[test]
fn a_room_without_a_backup_gets_one_key_that_stays_out_of_the_copy() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, true)?;
    let number = holder.facts().number;
    let first = holder.make_kept_out_key(ROOM)?;
    assert_eq!(holder.facts().number, number);
    assert_eq!(holder.content.shared.keys.len(), 0);
    assert!(holder.facts().keys.iter().all(|key| key.kept_out_of_copy));
    assert_eq!(holder.take_ready(ROOM)?, None);
    let second = holder.make_kept_out_key(ROOM)?;
    assert_ne!(first, second);
    holder.give_back(first);
    assert_eq!(holder.make_kept_out_key(ROOM)?, first);
    holder.mark_handed_out(first)?;
    let third = holder.make_kept_out_key(ROOM)?;
    assert!(third != first && third != second);
    // A spare of another role isn't taken.
    holder.give_back(third);
    assert_ne!(holder.make_kept_out_key(MEMORY)?, third);
    Ok(())
}

#[test]
fn lent_keys_seal_and_open_records() -> TestResult {
    let directory = state()?;
    let mut settings = config(&directory);
    settings.roles = vec![ResidentRoleV1::PersonSpeech, MEMORY];
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    let one = handed_out(&mut holder, ResidentRoleV1::PersonSpeech)?;
    let two = handed_out(&mut holder, ResidentRoleV1::PersonSpeech)?;
    let sealed = holder.with_keys(&[one, two], |keys| keys.seal(1, b"record", b"hello"))??;
    let opened = holder.with_keys(&[two, one], |keys| keys.open(&sealed.bytes, 1, b"record"))??;
    assert_eq!(opened.plaintext.as_slice(), b"hello");
    assert_eq!(*opened.digest_key, *sealed.digest_key);
    let other = holder.with_keys(&[one], |keys| keys.open(&sealed.bytes, 1, b"record"))?;
    assert_eq!(other.err(), Some(ResidentErrorV1::ContextMismatch));
    Ok(())
}

#[test]
fn only_marked_keys_of_one_role_are_lent() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let marked = handed_out(&mut holder, ROOM)?;
    let memory = handed_out(&mut holder, MEMORY)?;
    let unmarked = holder.take_ready(ROOM)?.ok_or("no key")?;
    for asked in [
        &[][..],
        &[unmarked],
        &[[9; 16]],
        &[marked, unmarked],
        &[marked, memory],
        &[memory, marked],
    ] {
        assert_eq!(
            holder.with_keys(asked, |_| ()),
            Err(ResidentKeyErrorV1::UnknownKey)
        );
    }
    assert!(holder.with_keys(&[marked], |_| ()).is_ok());
    Ok(())
}

#[test]
fn a_backup_is_set_up_once_and_its_check_code_entered() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    assert_eq!(
        holder.enter_check_code([0; 5], &[]),
        Err(ResidentKeyErrorV1::NoBackup)
    );
    let checking_key = holder.set_up_backup(recovery()?, &[])?;
    let backup = holder.content.host.backup.clone().ok_or("no backup")?;
    assert_eq!(backup.signing_seed.checking_key(), checking_key);
    assert_eq!(backup.recovery_public_key, recovery()?);
    assert!(holder.facts().backup);
    assert_eq!(holder.facts().number, 2);
    assert_eq!(
        holder.set_up_backup(recovery()?, &[]),
        Err(ResidentKeyErrorV1::BackupExists)
    );
    let code = holder.content.shared.check_code.ok_or("no code")?;
    let mut wrong = code;
    wrong[4] ^= 1;
    assert_eq!(
        holder.enter_check_code(wrong, &[]),
        Err(ResidentKeyErrorV1::WrongCheckCode)
    );
    assert!(!holder.content.host.check_code_entered);
    holder.enter_check_code(code, &[])?;
    drop(holder);
    let holder = reopened(&directory)?;
    assert!(holder.content.host.check_code_entered);
    assert_eq!(holder.facts().number, 2);
    Ok(())
}

#[test]
fn a_file_made_with_a_backup_has_its_check_code_from_the_start() -> TestResult {
    let directory = state()?;
    let holder = created(&directory, true)?;
    assert!(holder.facts().backup);
    assert_eq!(holder.facts().number, 1);
    assert!(holder.content.shared.check_code.is_some());
    Ok(())
}

#[test]
fn no_new_key_passes_the_size_bounds() -> TestResult {
    assert!(key_fits(65_536, 16_777_216));
    assert!(!key_fits(65_537, 0));
    assert!(!key_fits(0, 16_777_217));
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    record(
        &mut holder.content.shared.log,
        retention(countless(1_000_000)),
        now(),
        1,
    );
    assert_eq!(holder.make_keys(), Err(ResidentKeyErrorV1::Full));
    assert_eq!(
        holder.make_kept_out_key(ROOM),
        Err(ResidentKeyErrorV1::Full)
    );
    Ok(())
}

#[test]
fn every_write_of_the_file_is_counted() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    let before = holder.writes();
    assert!(holder.make_keys()? > 0);
    assert_eq!(holder.writes(), before + 1);
    // No role is low now, so nothing is written.
    assert_eq!(holder.make_keys()?, 0);
    assert_eq!(holder.writes(), before + 1);
    Ok(())
}

#[test]
fn a_mark_and_a_deletion_are_written_past_the_size_for_a_new_key() -> TestResult {
    let directory = state()?;
    let mut holder = created(&directory, false)?;
    holder.make_keys()?;
    let key_id = holder.take_ready(ROOM)?.ok_or("no key")?;
    // Set, not written: the mark and the deletion are the writes under test.
    holder.content.shared.number += 1;
    holder.content.shared.log.push(ResidentLogEntryV1 {
        number: holder.content.shared.number,
        time: now(),
        deletion: retention(countless(1_000_000)),
    });
    assert!(holder.status().file_is_large);
    holder.mark_handed_out(key_id)?;
    holder.destroy(erasure(1, Vec::new())?, now(), now())?;
    assert_eq!(holder.facts().log.len(), 2);
    Ok(())
}

/// The Event that records a consent grant of [`person`].
fn grant_event() -> TimelineEventEnvelopeInputV1 {
    TimelineEventEnvelopeInputV1 {
        identity: KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1),
        origin_timeline_id: TimelineId::from_ulid(Ulid::from_bytes([1; 16])),
        event_id: EventId::from_ulid(Ulid::from_bytes([2; 16])),
        origin_logical_seq: Seq::from_u64(1),
        entity_id: person(),
        event_type: Kind::new("consent.granted.v1"),
        schema_version: 1,
        wall_time: now(),
        causation_id: None,
        correlation_id: None,
    }
}

#[test]
fn one_person_data_key_seals_and_opens_a_consent_purpose() -> TestResult {
    let state = state()?;
    let settings = ResidentKeyConfigV1 {
        roles: vec![ResidentRoleV1::PersonData, ROOM],
        ..config(&state)
    };
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    let key_id = handed_out(&mut holder, ResidentRoleV1::PersonData)?;
    let room_key = handed_out(&mut holder, ROOM)?;
    let event = grant_event();
    let sealed = holder.with_keys(&[key_id], |keys| {
        keys.seal_consent_purpose(2, &event, b"header", b"words")
    })??;
    assert_eq!((sealed.subject_id(), sealed.epoch()), (person(), 2));
    assert_eq!(sealed.key_use(), SubjectKeyUseV1::Bootstrap);
    assert_eq!(sealed.field_tag(), "purpose");
    let opened = holder.with_keys(&[key_id], |keys| {
        keys.open_consent_purpose(&sealed, &event, b"header")
    })??;
    assert_eq!(opened.as_slice(), b"words");
    let refused = PersonRecordErrorV1::ContextMismatch { ordinal: 3 };
    let other_role = holder.with_keys(&[room_key], |keys| {
        keys.seal_consent_purpose(2, &event, b"header", b"words")
    })?;
    assert_eq!(other_role.err(), Some(refused));
    let other_role = holder.with_keys(&[room_key], |keys| {
        keys.open_consent_purpose(&sealed, &event, b"header")
    })?;
    assert_eq!(other_role.err(), Some(refused));
    Ok(())
}

#[test]
fn one_person_data_key_seals_and_opens_a_persons_row() -> TestResult {
    let state = state()?;
    let settings = ResidentKeyConfigV1 {
        roles: vec![ResidentRoleV1::PersonData, ROOM],
        ..config(&state)
    };
    let mut holder = ResidentKeyHolder::create(settings, file_key(), None)?;
    start(&mut holder)?;
    let key_id = handed_out(&mut holder, ResidentRoleV1::PersonData)?;
    let other = handed_out(&mut holder, ResidentRoleV1::PersonData)?;
    let room_key = handed_out(&mut holder, ROOM)?;
    let revision = GatewayRevisionKeyV1::new(
        pos_core::GatewayRevisionKindV1::Preference,
        [7; 16],
        NonZeroU64::MIN,
    );
    let row = holder.with_keys(&[key_id], |keys| {
        keys.seal_person_row(person(), 1, revision, b"words")
    })??;
    assert_eq!((row.person_id(), row.epoch()), (person(), 1));
    let opened = holder.with_keys(&[key_id], |keys| {
        keys.open_person_row(person(), 1, revision, row.as_bytes())
    })??;
    assert_eq!(opened.as_slice(), b"words");
    let elsewhere = holder.with_keys(&[other], |keys| {
        keys.open_person_row(person(), 1, revision, row.as_bytes())
    })?;
    assert_eq!(
        elsewhere.err(),
        Some(PersonRecordErrorV1::AuthenticationFailed)
    );
    // The largest export seal goes through the lent key as a revision does.
    let seal = PersonRowKeyV1::ExportSeal([8; 16]);
    let content = vec![6; MAX_EXPORT_SEAL_BYTES];
    let sealed = holder.with_keys(&[key_id], |keys| {
        keys.seal_person_row(person(), 1, seal, &content)
    })??;
    let opened = holder.with_keys(&[key_id], |keys| {
        keys.open_person_row(person(), 1, seal, sealed.as_bytes())
    })??;
    assert_eq!(opened.as_slice(), content.as_slice());
    let refused = PersonRecordErrorV1::ContextMismatch { ordinal: 3 };
    for lent in [vec![room_key], vec![key_id, other]] {
        let sealed = holder.with_keys(&lent, |keys| {
            keys.seal_person_row(person(), 1, revision, b"words")
        })?;
        assert_eq!(sealed.err(), Some(refused));
        let opened = holder.with_keys(&lent, |keys| {
            keys.open_person_row(person(), 1, revision, row.as_bytes())
        })?;
        assert_eq!(opened.err(), Some(refused));
    }
    Ok(())
}
