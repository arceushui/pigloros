//! The refusals in their order, the actions of a start and the log for
//! starting again.

use pos_core::{
    local_erasure_request_v1, ErasureErrorV1, EventId, ResidentDestructionReasonV1,
    ResidentEndedGrantV1, ResidentErasureClassV1, ResidentErasureIdentityV1,
    ResidentPersonRecordV1, ResidentRepeatV1, ResidentRetentionEndV1, ResidentRoleV1, TimelineId,
};
use pos_crypto::resident::channel::{
    ResidentChannelFilePlanV1, ResidentChannelFileV1, ResidentChannelKeyV1,
    ResidentChannelRequestV1, ResidentInferenceFactsV1,
};
use ulid::Ulid;

use super::*;
use crate::{ResidentKeyFactV1, ResidentLogFactV1, ResidentStartLeftV1};

mod person;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
type Refusal = ResidentStartRefusalV1;

const GATEWAY: ResidentHolderV1 = ResidentHolderV1::Gateway;
const FILE: [u8; 16] = [1; 16];

fn at(micros: u64) -> WallTime {
    WallTime::from_micros(micros)
}

fn key(n: u8) -> [u8; 16] {
    [n; 16]
}

fn entity(n: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([n; 16]))
}

fn grant(n: u8) -> ResidentGrantRefV1 {
    ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([0x88; 16])),
        event: EventId::from_ulid(Ulid::from_bytes([n; 16])),
    }
}

fn digest() -> Hash {
    Hash::from_bytes([0xaa; 32])
}

fn identity(n: u8, person: u8) -> Result<ResidentErasureIdentityV1, ErasureErrorV1> {
    let erasure_id = Ulid::from_bytes([n; 16]);
    local_erasure_request_v1(erasure_id).map(|request| ResidentErasureIdentityV1 {
        request,
        erasure_id,
        person: entity(person),
        class: ResidentErasureClassV1::PrivateSubjectData,
    })
}

fn frozen(n: u8, person: u8, time: Option<u64>) -> Result<ResidentStoredErasureV1, ErasureErrorV1> {
    identity(n, person).map(|identity| ResidentStoredErasureV1 {
        identity,
        time: time.map(at),
        receipt: false,
        logged: false,
    })
}

fn erased(n: u8, person: u8, keys: Vec<[u8; 16]>) -> Result<ResidentDeletionV1, ErasureErrorV1> {
    identity(n, person).map(|identity| ResidentDeletionV1::Erasure {
        person: identity.person,
        key_ids: keys,
        erasure_id: identity.erasure_id,
        request_digest: identity.request,
        class: identity.class,
    })
}

fn ended(
    n: u8,
    person: u8,
    key_id: Option<[u8; 16]>,
    cause: ResidentEndCauseV1,
) -> ResidentDeletionV1 {
    ResidentDeletionV1::PermissionEnded {
        room: entity(0x55),
        person: entity(person),
        key_id,
        grant_timeline: grant(n).timeline,
        grant_event: grant(n).event,
        grant_digest: digest(),
        cause,
    }
}

fn revoked(n: u8, person: u8) -> ResidentDeletionV1 {
    ended(n, person, None, ResidentEndCauseV1::Revoked)
}

fn retained(room: u8, keys: Vec<[u8; 16]>) -> ResidentDeletionV1 {
    ResidentDeletionV1::RetentionEnded {
        room: entity(room),
        key_ids: keys,
    }
}

fn logged(time: u64, deletion: ResidentDeletionV1, held: bool) -> ResidentLogFactV1 {
    ResidentLogFactV1 {
        entry: ResidentLogEntryV1 {
            number: 3,
            time: at(time),
            deletion,
        },
        held,
    }
}

/// A noted ending of a revoked grant.
fn ending(n: u8, person: u8, time: u64, logged: bool) -> ResidentEndedGrantV1 {
    ResidentEndedGrantV1 {
        grant: grant(n),
        room: entity(0x55),
        person: entity(person),
        grant_digest: digest(),
        cause: ResidentEndCauseV1::Revoked,
        time: at(time),
        logged,
    }
}

fn in_file(n: u8, handed_out: bool) -> ResidentKeyFactV1 {
    ResidentKeyFactV1 {
        key_id: key(n),
        role: ResidentRoleV1::RoomSpeech,
        handed_out,
        kept_out_of_copy: false,
    }
}

fn file() -> ResidentFileFactsV1 {
    ResidentFileFactsV1 {
        holder: GATEWAY,
        file_id: FILE,
        number: 5,
        dropped_through: 0,
        just_restored: false,
        keys: Vec::new(),
        log: Vec::new(),
        confirmed_number: Some(4),
        stands_in: false,
        backup: true,
    }
}

fn noted(file_id: [u8; 16], number: u64) -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id,
        number: NonZeroU64::new(number),
    }
}

fn store() -> ResidentStartFactsV1 {
    ResidentStartFactsV1 {
        keys: Vec::new(),
        person_records: Vec::new(),
        files: vec![noted(FILE, 4)],
        erasures: Vec::new(),
        ended_grants: Vec::new(),
        retentions: Vec::new(),
        log_grants: Vec::new(),
        withdrawn: Vec::new(),
        repeats: Vec::new(),
        highest_time: at(0),
        principal_actors: Vec::new(),
    }
}

const fn person_data(person: EntityId, epoch: u64) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::PersonData { person, epoch }
}

fn record(person: u8, epoch: u64, state: ResidentPersonRecordStateV1) -> ResidentPersonRecordV1 {
    ResidentPersonRecordV1 {
        person: Some(entity(person)),
        epoch,
        state,
    }
}

fn speech(room: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::RoomSpeech { room: entity(room) }
}

fn memory(person: u8, n: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Memory {
        room: entity(0x55),
        person: entity(person),
        grant: grant(n),
        grant_digest: digest(),
    }
}

fn row(n: u8, assignment: ResidentKeyAssignmentV1, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: key(n),
        assignment,
        kept_out_of_copy: false,
        state,
        lost: false,
        reason: None,
        highest_time_read: at(0),
    }
}

fn active(n: u8) -> ResidentKeyRowV1 {
    row(n, speech(0x55), ResidentKeyStateV1::Active)
}

/// A row that waits to be destroyed, with no recorded reason.
fn pending(n: u8, assignment: ResidentKeyAssignmentV1) -> ResidentKeyRowV1 {
    row(n, assignment, ResidentKeyStateV1::DestructionPending)
}

fn because(row: ResidentKeyRowV1, reason: ResidentDestructionReasonV1) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        reason: Some(reason),
        ..row
    }
}

fn for_erasure(
    row: ResidentKeyRowV1,
    n: u8,
    person: u8,
) -> Result<ResidentKeyRowV1, ErasureErrorV1> {
    identity(n, person)
        .map(|identity| because(row, ResidentDestructionReasonV1::Erasure(identity.request)))
}

fn for_grant(row: ResidentKeyRowV1, n: u8) -> ResidentKeyRowV1 {
    because(row, ResidentDestructionReasonV1::GrantEnding(grant(n)))
}

fn for_retention(row: ResidentKeyRowV1, room: u8) -> ResidentKeyRowV1 {
    because(
        row,
        ResidentDestructionReasonV1::RetentionEnding(entity(room)),
    )
}

fn check(
    facts: ResidentFileFactsV1,
    store: &ResidentStartFactsV1,
) -> Result<Option<ResidentStartPlanV1>, Refusal> {
    let file = ResidentFileStateV1::Read(facts);
    check_start(GATEWAY, &file, None, store)
}

fn plan(
    facts: ResidentFileFactsV1,
    store: &ResidentStartFactsV1,
) -> Result<ResidentStartPlanV1, Box<dyn std::error::Error>> {
    check(facts, store)?.ok_or_else(|| "nothing to do".into())
}

#[test]
fn without_a_file_and_a_noted_one_there_is_nothing_to_do() {
    let mut store = store();
    store.files.clear();
    let missing = ResidentFileStateV1::Missing;
    assert!(check_start(GATEWAY, &missing, None, &store).is_ok_and(|plan| plan.is_none()));
    let unreadable = ResidentFileStateV1::Unreadable;
    assert_eq!(
        check_start(GATEWAY, &unreadable, None, &store).err(),
        Some(Refusal::KeyFileLostOrOld)
    );
}

#[test]
fn a_noted_file_that_is_missing_is_lost() {
    for file in [
        ResidentFileStateV1::Missing,
        ResidentFileStateV1::Unreadable,
    ] {
        assert_eq!(
            check_start(GATEWAY, &file, None, &store()).err(),
            Some(Refusal::KeyFileLostOrOld)
        );
    }
}

type Broken = (
    ResidentFileFactsV1,
    ResidentStartFactsV1,
    Option<ResidentPlaceAnswerV1>,
);
type Break = fn(&mut Broken) -> Result<(), ErasureErrorV1>;

#[test]
fn each_refusal_holds_alone_and_before_every_later_one() -> TestResult {
    let breaks: [(Refusal, Break); 6] = [
        (Refusal::ResidentStoreDamaged, |broken| {
            broken.1.erasures.push(frozen(9, 9, None)?);
            Ok(())
        }),
        (Refusal::KeyFileLostOrOld, |broken| {
            broken.1.files.insert(0, noted([2; 16], 1));
            Ok(())
        }),
        (Refusal::CopyNotOurs, |broken| {
            broken.2 = Some(ResidentPlaceAnswerV1::NotOurs);
            Ok(())
        }),
        (Refusal::DatabaseTooOld, |broken| {
            broken.0.dropped_through = 5;
            Ok(())
        }),
        (Refusal::UnknownHandedOutKeys(2), |broken| {
            broken.0.keys.extend([in_file(1, true), in_file(2, true)]);
            Ok(())
        }),
        (Refusal::KeysLost(1), |broken| {
            broken.1.keys.push(active(3));
            Ok(())
        }),
    ];
    for (first, (expected, break_first)) in breaks.iter().enumerate() {
        for (second, (_, break_later)) in breaks.iter().enumerate().skip(first) {
            let mut broken = (file(), store(), None);
            break_first(&mut broken)?;
            if second > first {
                break_later(&mut broken)?;
            }
            let (facts, store, second_place) = broken;
            let file = ResidentFileStateV1::Read(facts);
            assert_eq!(
                check_start(GATEWAY, &file, second_place, &store).err(),
                Some(*expected)
            );
        }
    }
    Ok(())
}

#[test]
fn what_makes_a_file_old_and_what_doesnt() {
    let mut behind = store();
    behind.files = vec![noted(FILE, 6)];
    assert_eq!(
        check(file(), &behind).err(),
        Some(Refusal::KeyFileLostOrOld)
    );
    let mut equal = store();
    equal.files = vec![noted(FILE, 5)];
    assert!(check(file(), &equal).is_ok());
    let mut another = store();
    another.files.insert(0, noted([2; 16], 1));
    let restored = ResidentFileFactsV1 {
        just_restored: true,
        ..file()
    };
    assert!(check(restored, &another).is_ok());
    let mut unknown = store();
    unknown.files = vec![noted([2; 16], 9)];
    assert!(check(file(), &unknown).is_ok());
    let away = Some(ResidentPlaceAnswerV1::Away);
    let read = ResidentFileStateV1::Read(file());
    assert!(check_start(GATEWAY, &read, away, &store()).is_ok());
}

#[test]
fn a_database_is_too_old_below_the_last_dropped_number() {
    let dropped = || ResidentFileFactsV1 {
        dropped_through: 4,
        ..file()
    };
    assert!(check(dropped(), &store()).is_ok());
    let mut none = store();
    none.files = vec![noted(FILE, 0)];
    assert_eq!(check(dropped(), &none).err(), Some(Refusal::DatabaseTooOld));
}

#[test]
fn only_an_active_row_without_a_key_and_an_entry_is_lost() {
    let mut store = store();
    store.retentions = vec![ResidentRetentionEndV1 {
        room: entity(0x55),
        time: at(1),
        keys: vec![key(3)],
    }];
    store.keys = vec![
        active(1),
        active(2),
        for_retention(pending(3, speech(0x55)), 0x55),
        row(4, speech(0x55), ResidentKeyStateV1::Destroyed),
        ResidentKeyRowV1 {
            kept_out_of_copy: true,
            ..active(5)
        },
    ];
    let facts = || ResidentFileFactsV1 {
        keys: vec![in_file(1, false)],
        log: vec![logged(10, retained(0x55, vec![key(2)]), false)],
        ..file()
    };
    assert_eq!(check(facts(), &store).err(), Some(Refusal::KeysLost(1)));
    let restored = ResidentFileFactsV1 {
        just_restored: true,
        ..facts()
    };
    assert!(check(restored, &store).is_ok());
}

/// A start after a crash: an erasure, an ended grant and an ended retention
/// whose entries and rows are unfinished.
fn unfinished() -> Result<(ResidentFileFactsV1, ResidentStartFactsV1), ErasureErrorV1> {
    let facts = ResidentFileFactsV1 {
        keys: vec![
            in_file(1, true),
            in_file(2, true),
            in_file(3, false),
            in_file(4, true),
            in_file(5, true),
            in_file(6, false),
        ],
        ..file()
    };
    let mut store = store();
    let pending_record = ResidentPersonRecordStateV1::DestructionPending(digest());
    store.person_records = vec![record(0x66, 1, pending_record)];
    let person_speech = ResidentKeyAssignmentV1::PersonSpeech {
        room: entity(0x55),
        person: entity(0x66),
    };
    store.keys = vec![
        active(1),
        for_grant(pending(2, memory(0x66, 1)), 1),
        for_erasure(pending(3, person_speech), 1, 0x66)?,
        for_retention(pending(4, speech(0x77)), 0x77),
        row(5, speech(0x55), ResidentKeyStateV1::Destroyed),
        active(6),
        for_erasure(pending(7, person_data(entity(0x66), 1)), 1, 0x66)?,
    ];
    store.erasures = vec![frozen(1, 0x66, Some(100))?];
    store.ended_grants = vec![ending(1, 0x66, 90, false)];
    store.retentions = vec![ResidentRetentionEndV1 {
        room: entity(0x77),
        time: at(80),
        keys: vec![key(4)],
    }];
    Ok((facts, store))
}

#[test]
fn missing_entries_are_written_and_their_keys_finished_on_both_sides() -> TestResult {
    let (facts, store) = unfinished()?;
    let plan = plan(facts, &store)?;
    let entries = vec![
        (erased(1, 0x66, vec![key(3), key(7)])?, at(100)),
        (
            ended(1, 0x66, Some(key(2)), ResidentEndCauseV1::Revoked),
            at(90),
        ),
        (retained(0x77, vec![key(4)]), at(80)),
    ];
    assert_eq!(plan.file.actions.log, entries);
    assert_eq!(plan.file.actions.destroy, [key(2), key(3), key(4), key(5)]);
    assert_eq!(plan.file.actions.mark, [key(6)]);
    assert_eq!(plan.store.destroyed, [key(2), key(3), key(4)]);
    assert!(plan.store.lost.is_empty());
    let registry: Vec<_> = plan
        .with_registry
        .iter()
        .map(|action| (action.key_id, action.lost))
        .collect();
    assert_eq!(registry, [(key(7), false)]);
    assert_eq!(plan.store.highest_time, at(0));
    assert_eq!(plan.store.file.file, noted(FILE, 4));
    assert!(plan.store.file.logged_erasures.is_empty());
    assert!(plan.store.file.logged_grants.is_empty());
    Ok(())
}

#[test]
fn the_debug_forms_of_a_start_name_no_key_or_person() -> TestResult {
    let (facts, store) = unfinished()?;
    let state = format!("{:?}", ResidentFileStateV1::Read(facts.clone()));
    let plan = plan(facts, &store)?;
    let text = format!("{state} {plan:?} {:?}", plan.with_registry);
    assert!(!text.contains(&format!("{:?}", key(2))), "{text}");
    assert!(!text.contains("EntityId"), "{text}");
    assert_eq!(
        format!("{plan:?} {:?}", plan.with_registry),
        "ResidentStartPlanV1 { file: ResidentFilePlanV1 { number: 5, \
         actions: ResidentFileActionsV1 { log: 3, destroy: 4, mark: 1 }, .. }, \
         destroyed: 3, lost: 0, with_registry: 1, revoke: 0, .. } \
         [ResidentRegistryActionV1 { lost: false, logged: false, .. }]"
    );
    Ok(())
}

#[test]
fn a_plan_leaves_out_the_rows_of_keys_that_stay() -> TestResult {
    let (facts, store) = unfinished()?;
    let plan = plan(facts, &store)?;
    let file = plan.file.clone();
    let plan = plan.without_kept_keys(&[]);
    assert_eq!(plan.store.destroyed, [key(2), key(3), key(4)]);
    assert_eq!(plan.with_registry.len(), 1);
    let plan = plan.without_kept_keys(&[key(3), key(9)]);
    assert_eq!(plan.store.destroyed, [key(2), key(4)]);
    assert_eq!(plan.with_registry.len(), 1);
    let plan = plan.without_kept_keys(&[key(7)]);
    assert_eq!(plan.store.destroyed, [key(2), key(4)]);
    assert!(plan.with_registry.is_empty());
    // The part of the file is as the check made it.
    assert_eq!(plan.file, file);
    assert_eq!((file.file_id, file.number), (FILE, 5));
    Ok(())
}

#[test]
fn what_is_noted_as_logged_is_not_written_again() -> TestResult {
    let (mut facts, mut store) = unfinished()?;
    facts.keys.clear();
    store.keys = vec![row(2, memory(0x66, 1), ResidentKeyStateV1::Destroyed)];
    store.person_records.clear();
    store.erasures[0].logged = true;
    store.ended_grants[0].logged = true;
    let plan = plan(facts, &store)?;
    assert!(plan.file.actions.log.is_empty());
    assert!(plan.store.destroyed.is_empty());
    Ok(())
}

#[test]
fn the_inference_service_logs_only_ended_retentions() -> TestResult {
    let (facts, store) = unfinished()?;
    let file = ResidentFileStateV1::Read(ResidentFileFactsV1 {
        holder: ResidentHolderV1::Inference,
        ..facts
    });
    let plan = check_start(ResidentHolderV1::Inference, &file, None, &store)?.ok_or("none")?;
    assert_eq!(
        plan.file.actions.log,
        [(retained(0x77, vec![key(4)]), at(80))]
    );
    assert_eq!(plan.store.holder, ResidentHolderV1::Inference);
    assert!(plan.store.repeats.is_empty() && plan.revoke.is_empty());
    Ok(())
}

/// The facts of a key file in another process, as that process tells them.
fn from_channel(file: ResidentChannelFileV1) -> ResidentFileFactsV1 {
    let held: BTreeSet<u64> = file.held_numbers.into_iter().collect();
    let keys = file.keys.into_iter().map(|key| ResidentKeyFactV1 {
        key_id: key.key_id,
        role: key.role,
        handed_out: key.handed_out,
        kept_out_of_copy: key.kept_out_of_copy,
    });
    let log = file.log.into_iter().map(|entry| ResidentLogFactV1 {
        held: held.contains(&entry.number),
        entry,
    });
    ResidentFileFactsV1 {
        holder: ResidentHolderV1::Inference,
        file_id: file.file_id,
        number: file.number,
        dropped_through: file.dropped_through,
        just_restored: file.just_restored,
        keys: keys.collect(),
        log: log.collect(),
        confirmed_number: file.confirmed_number,
        stands_in: file.stands_in,
        backup: file.backup,
    }
}

#[test]
fn a_start_is_planned_from_what_another_process_tells_of_its_file() -> TestResult {
    let provenance = |room| ResidentKeyAssignmentV1::Provenance { room: entity(room) };
    let store = ResidentInferenceFactsV1 {
        keys: vec![
            row(1, provenance(0x55), ResidentKeyStateV1::Active),
            for_retention(pending(4, provenance(0x77)), 0x77),
        ],
        retentions: vec![(entity(0x77), at(80))],
        files: vec![noted(FILE, 5)],
        highest_time: at(80),
    };
    let key_of = |n, handed_out| ResidentChannelKeyV1 {
        key_id: key(n),
        role: ResidentRoleV1::Provenance,
        handed_out,
        kept_out_of_copy: false,
    };
    let file = from_channel(ResidentChannelFileV1 {
        file_id: FILE,
        number: 5,
        dropped_through: 0,
        just_restored: false,
        stands_in: true,
        backup: false,
        confirmed_number: None,
        keys: vec![key_of(1, false), key_of(4, true)],
        log: vec![ResidentLogEntryV1 {
            number: 3,
            time: at(7),
            deletion: retained(0x78, vec![key(9)]),
        }],
        held_numbers: vec![3],
    });
    assert!(file.log[0].held);
    let file = ResidentFileStateV1::Read(file);
    let store = store.into_start_facts();
    let plan = check_start(ResidentHolderV1::Inference, &file, None, &store)?.ok_or("none")?;
    // The file part crosses to that process and is the same there.
    let sent = ResidentChannelFilePlanV1 {
        file_id: plan.file.file_id,
        number: plan.file.number,
        log: plan.file.actions.log.clone(),
        destroy: plan.file.actions.destroy.clone(),
        mark: plan.file.actions.mark.clone(),
    };
    let bytes = ResidentChannelRequestV1::Begin(sent.clone()).to_bytes()?;
    let received = ResidentChannelRequestV1::from_bytes(&bytes)?;
    assert_eq!(received, ResidentChannelRequestV1::Begin(sent));
    assert_eq!((plan.file.file_id, plan.file.number), (FILE, 5));
    let deletion = retained(0x77, vec![key(4)]);
    assert_eq!(plan.file.actions.log, [(deletion.clone(), at(80))]);
    assert_eq!(plan.file.actions.destroy, [key(4)]);
    assert_eq!(plan.file.actions.mark, [key(1)]);
    assert_eq!(plan.store.destroyed, [key(4)]);
    // That deletion doesn't fit there, so the row of its key is left alone.
    let left = ResidentStartLeftV1::of(vec![deletion]);
    assert_eq!(left.keys, [key(4)]);
    assert!(plan
        .without_kept_keys(&left.keys)
        .store
        .destroyed
        .is_empty());
    Ok(())
}

#[test]
fn missing_keys_of_rooms_without_a_backup_are_lost_after_a_restore() -> TestResult {
    let mut store = store();
    store.person_records = vec![record(0x66, 1, ResidentPersonRecordStateV1::Active)];
    store.keys = vec![
        ResidentKeyRowV1 {
            kept_out_of_copy: true,
            ..active(1)
        },
        ResidentKeyRowV1 {
            kept_out_of_copy: true,
            ..row(2, person_data(entity(0x66), 1), ResidentKeyStateV1::Active)
        },
    ];
    let restored = ResidentFileFactsV1 {
        just_restored: true,
        ..file()
    };
    let plan = plan(restored, &store)?;
    assert_eq!(plan.store.lost, [key(1)]);
    assert!(plan
        .with_registry
        .iter()
        .any(|a| a.key_id == key(2) && a.lost));
    Ok(())
}

/// The log of a file that an older database is checked against.
fn told() -> Result<Vec<ResidentLogFactV1>, ErasureErrorV1> {
    let ran_out = ended(5, 0x66, None, ResidentEndCauseV1::RanOut);
    Ok(vec![
        logged(10, revoked(2, 0x66), true),
        logged(11, revoked(3, 0x66), true),
        logged(12, revoked(4, 0x44), true),
        logged(13, erased(4, 0x44, Vec::new())?, true),
        logged(14, ran_out, true),
        logged(15, revoked(6, 0x66), true),
        logged(16, revoked(7, 0x66), true),
        logged(17, revoked(8, 0x33), true),
        logged(9, erased(8, 0x33, Vec::new())?, false),
        logged(18, erased(2, 0x22, vec![key(1)])?, false),
        logged(18, erased(2, 0x22, Vec::new())?, false),
        logged(19, erased(5, 0x11, Vec::new())?, false),
    ])
}

fn older() -> Result<ResidentStartFactsV1, ErasureErrorV1> {
    let mut store = store();
    store.keys = vec![active(1)];
    // Frozen again, later than the withdrawal that the log holds after it.
    store.erasures = vec![frozen(8, 0x33, Some(40))?];
    store.ended_grants = vec![ending(3, 0x66, 11, false), ending(9, 0x66, 11, true)];
    store.log_grants = vec![
        ResidentGrantStandingV1::Given,
        ResidentGrantStandingV1::NotHeld,
        ResidentGrantStandingV1::NotHeld,
        ResidentGrantStandingV1::NotHeld,
        ResidentGrantStandingV1::NotHeld,
        ResidentGrantStandingV1::Ended,
        ResidentGrantStandingV1::NotHeld,
    ];
    store.withdrawn = vec![ResidentWithdrawnV1 {
        room: entity(0x55),
        person: entity(0x66),
        grant: grant(6),
        grant_digest: digest(),
        time: at(15),
    }];
    store.repeats = vec![ResidentRepeatV1 {
        note: ResidentRepeatNoteV1 {
            identity: identity(5, 0x11)?,
            time: at(19),
        },
        frozen_then: Vec::new(),
    }];
    store.principal_actors = vec![entity(0x44)];
    Ok(store)
}

#[test]
fn permissions_of_the_log_are_revoked_again_or_noted_as_withdrawn() -> TestResult {
    let facts = ResidentFileFactsV1 {
        log: told()?,
        ..file()
    };
    let query = resident_start_query(
        GATEWAY,
        &ResidentFileStateV1::Read(facts.clone()),
        Some(digest()),
    );
    let asked: Vec<_> = query.log_grants.iter().map(|g| g.grant).collect();
    assert_eq!(asked, [2, 3, 4, 5, 6, 7, 8].map(grant));
    assert_eq!(query.principal_grant, Some(digest()));
    let plan = plan(facts, &older()?)?;
    let revoked_again: Vec<_> = plan.revoke.iter().map(|r| r.grant).collect();
    assert_eq!(revoked_again, [grant(2)]);
    let text = format!("{:?}", plan.revoke);
    assert!(!text.contains("EntityId"), "{text}");
    assert_eq!(text, "[ResidentRevocationV1 { cause: Revoked, .. }]");
    let withdrawn: Vec<_> = plan
        .store
        .withdrawn
        .iter()
        .map(|note| (note.grant, note.time))
        .collect();
    // Grant 4 was erased later, grant 8 again later by the store's time.
    assert_eq!(withdrawn, [(grant(3), at(11))]);
    Ok(())
}

#[test]
fn erasures_that_the_store_doesnt_hold_are_noted_to_be_repeated() -> TestResult {
    let facts = ResidentFileFactsV1 {
        log: told()?,
        ..file()
    };
    let plan = plan(facts, &older()?)?;
    let repeats: Vec<_> = plan
        .store
        .repeats
        .iter()
        .map(|note| (note.identity.erasure_id, note.time))
        .collect();
    let id = |n: u8| Ulid::from_bytes([n; 16]);
    assert_eq!(repeats, [(id(4), at(13)), (id(2), at(18))]);
    assert_eq!(plan.askable, [identity(4, 0x44)?.request]);
    assert_eq!(plan.store.highest_time, at(19));
    // The key that the log names is finished.
    assert_eq!(plan.store.destroyed, [key(1)]);
    // Only what a confirmed copy holds is noted as logged.
    assert!(plan.store.file.logged_erasures.is_empty());
    assert_eq!(plan.store.file.logged_grants, [grant(3)]);
    Ok(())
}

#[test]
fn held_entries_are_noted_with_the_file_and_without_a_backup_its_number() -> TestResult {
    let facts = ResidentFileFactsV1 {
        backup: false,
        confirmed_number: None,
        stands_in: true,
        log: vec![logged(7, erased(1, 0x66, Vec::new())?, true)],
        ..file()
    };
    let mut store = store();
    store.erasures = vec![frozen(1, 0x66, None)?];
    let plan = plan(facts, &store)?;
    assert_eq!(plan.store.file.file, noted(FILE, 5));
    let logged: Vec<_> = plan
        .store
        .file
        .logged_erasures
        .iter()
        .map(|erasure| (erasure.person, erasure.time))
        .collect();
    assert_eq!(logged, [(entity(0x66), at(7))]);
    assert!(plan.file.actions.log.is_empty());
    Ok(())
}

fn new_log_of(holder: ResidentHolderV1) -> Result<Vec<ResidentLogEntryV1>, ErasureErrorV1> {
    let old: Vec<ResidentLogEntryV1> = [
        logged(5, erased(1, 0x66, vec![key(1)])?, true),
        logged(5, erased(1, 0x66, vec![key(1)])?, true),
        logged(6, revoked(1, 0x66), true),
    ]
    .map(|fact| fact.entry)
    .to_vec();
    let mut store = store();
    store.erasures = vec![
        frozen(1, 0x66, Some(50))?,
        frozen(2, 0x22, Some(60))?,
        frozen(3, 0x33, None)?,
    ];
    store.keys = vec![
        active(9),
        for_grant(pending(2, memory(0x66, 1)), 1),
        for_grant(pending(3, memory(0x44, 2)), 2),
    ];
    store.ended_grants = vec![ending(1, 0x66, 70, true), ending(2, 0x44, 80, true)];
    store.withdrawn = vec![ResidentWithdrawnV1 {
        room: entity(0x55),
        person: entity(0x22),
        grant: grant(3),
        grant_digest: digest(),
        time: at(55),
    }];
    store.repeats = vec![ResidentRepeatV1 {
        note: ResidentRepeatNoteV1 {
            identity: identity(4, 0x11)?,
            time: at(90),
        },
        frozen_then: Vec::new(),
    }];
    Ok(log_for_new_file(holder, &old, &store))
}

#[test]
fn the_log_for_starting_again_has_each_deletion_once_with_its_old_time() -> TestResult {
    let log = new_log_of(GATEWAY)?;
    assert!(log.iter().all(|entry| entry.number == 1));
    let entries: Vec<_> = log
        .iter()
        .map(|entry| (entry.time, entry.deletion.clone()))
        .collect();
    let memory_of = |n, person, key_id| ended(n, person, Some(key_id), ResidentEndCauseV1::Revoked);
    assert_eq!(
        entries,
        [
            (at(5), erased(1, 0x66, vec![key(1)])?),
            (at(6), revoked(1, 0x66)),
            (at(60), erased(2, 0x22, Vec::new())?),
            (at(80), memory_of(2, 0x44, key(3))),
            (at(55), revoked(3, 0x22)),
            (at(90), erased(4, 0x11, Vec::new())?),
        ]
    );
    assert_eq!(new_log_of(ResidentHolderV1::Inference)?.len(), 2);
    Ok(())
}

#[test]
fn a_start_on_a_new_log_notes_no_permission_of_an_erased_person() -> TestResult {
    let log = new_log_of(GATEWAY)?;
    let facts = ResidentFileFactsV1 {
        number: 1,
        file_id: [3; 16],
        log: log
            .into_iter()
            .map(|entry| ResidentLogFactV1 { entry, held: false })
            .collect(),
        ..file()
    };
    let mut store = store();
    store.files.clear();
    store.log_grants = vec![ResidentGrantStandingV1::NotHeld; 3];
    let plan = plan(facts, &store)?;
    let noted: Vec<_> = plan.store.withdrawn.iter().map(|note| note.grant).collect();
    // Grant 3 was withdrawn before the erasure of its person, grant 1 after.
    assert_eq!(noted, [grant(1), grant(2)]);
    Ok(())
}

#[test]
fn a_grant_that_the_log_names_twice_is_asked_about_once_with_its_first_time() -> TestResult {
    let ran_out = ended(1, 0x66, None, ResidentEndCauseV1::RanOut);
    let facts = ResidentFileFactsV1 {
        log: vec![
            logged(10, revoked(1, 0x66), true),
            logged(11, ran_out, true),
        ],
        ..file()
    };
    let read = ResidentFileStateV1::Read(facts.clone());
    let query = resident_start_query(GATEWAY, &read, None);
    assert_eq!(query.log_grants.len(), 1);
    let mut store = store();
    store.log_grants = vec![ResidentGrantStandingV1::NotHeld];
    let plan = plan(facts, &store)?;
    let withdrawn: Vec<_> = plan
        .store
        .withdrawn
        .iter()
        .map(|note| (note.grant, note.time))
        .collect();
    assert_eq!(withdrawn, [(grant(1), at(10))]);
    Ok(())
}

#[test]
fn a_withdrawal_at_the_time_of_an_erasure_is_noted() -> TestResult {
    let facts = ResidentFileFactsV1 {
        log: vec![
            logged(11, revoked(3, 0x66), true),
            logged(11, erased(1, 0x66, Vec::new())?, true),
            logged(17, revoked(8, 0x33), true),
        ],
        ..file()
    };
    // One erasure is as old as its withdrawal by the log, one by the store.
    let mut store = store();
    store.erasures = vec![frozen(8, 0x33, Some(17))?];
    store.log_grants = vec![ResidentGrantStandingV1::NotHeld; 2];
    let plan = plan(facts, &store)?;
    let withdrawn: Vec<_> = plan
        .store
        .withdrawn
        .iter()
        .map(|note| (note.grant, note.time))
        .collect();
    assert_eq!(withdrawn, [(grant(3), at(11)), (grant(8), at(17))]);
    Ok(())
}

#[test]
fn an_ended_grant_gets_its_entry_while_unlogged_or_its_key_is_left() -> TestResult {
    let facts = ResidentFileFactsV1 {
        keys: vec![in_file(2, true), in_file(3, true), in_file(4, true)],
        ..file()
    };
    let mut store = store();
    store.keys = vec![
        row(2, memory(0x66, 1), ResidentKeyStateV1::Active),
        for_grant(pending(3, memory(0x44, 2)), 2),
        // A stop left this one active; the other is destroyed already.
        row(4, memory(0x33, 3), ResidentKeyStateV1::Active),
        for_grant(row(5, memory(0x22, 4), ResidentKeyStateV1::Destroyed), 4),
    ];
    store.ended_grants = vec![
        ending(1, 0x66, 90, false),
        ending(2, 0x44, 91, true),
        ending(3, 0x33, 92, true),
        ending(4, 0x22, 93, true),
    ];
    let plan = plan(facts, &store)?;
    let cause = ResidentEndCauseV1::Revoked;
    assert_eq!(
        plan.file.actions.log,
        [
            (ended(1, 0x66, Some(key(2)), cause), at(90)),
            (ended(2, 0x44, Some(key(3)), cause), at(91)),
            (ended(3, 0x33, Some(key(4)), cause), at(92)),
        ]
    );
    Ok(())
}

#[test]
fn a_lost_key_of_a_grant_leaves_the_entry_to_the_key_that_followed_it() -> TestResult {
    let lost = ResidentKeyRowV1 {
        lost: true,
        ..row(2, memory(0x66, 1), ResidentKeyStateV1::Destroyed)
    };
    let pending = for_grant(pending(3, memory(0x66, 1)), 1);
    let active = row(3, memory(0x66, 1), ResidentKeyStateV1::Active);
    for later in [pending, active] {
        let mut store = store();
        store.keys = vec![lost, later];
        store.ended_grants = vec![ending(1, 0x66, 90, false)];
        let facts = ResidentFileFactsV1 {
            keys: vec![in_file(3, true)],
            ..file()
        };
        let plan = plan(facts, &store)?;
        let entry = ended(1, 0x66, Some(key(3)), ResidentEndCauseV1::Revoked);
        assert_eq!(plan.file.actions.log, [(entry.clone(), at(90))]);
        assert_eq!(plan.file.actions.destroy, [key(3)]);
        assert_eq!(plan.store.destroyed, [key(3)]);
        let new = log_for_new_file(GATEWAY, &[], &store);
        let entries: Vec<_> = new.into_iter().map(|entry| entry.deletion).collect();
        assert_eq!(entries, [entry]);
    }
    // A key destroyed for this ending is named while the grant isn't logged.
    let mut store = store();
    store.keys = vec![for_grant(
        row(2, memory(0x66, 1), ResidentKeyStateV1::Destroyed),
        1,
    )];
    store.ended_grants = vec![ending(1, 0x66, 90, false)];
    let entry = ended(1, 0x66, Some(key(2)), ResidentEndCauseV1::Revoked);
    assert_eq!(plan(file(), &store)?.file.actions.log, [(entry, at(90))]);
    Ok(())
}

#[test]
fn an_ended_retention_names_only_the_keys_that_wait_for_it() -> TestResult {
    let speech_of = ResidentKeyAssignmentV1::PersonSpeech {
        room: entity(0x55),
        person: entity(0x66),
    };
    let mut store = reasons()?;
    store.keys = vec![
        for_retention(pending(1, speech(0x55)), 0x55),
        for_erasure(pending(2, speech_of), 3, 0x66)?,
        for_grant(pending(3, memory(0x66, 1)), 1),
    ];
    assert_eq!(
        plan(file(), &store)?.file.actions.log,
        [
            (erased(3, 0x66, vec![key(2)])?, at(30)),
            (
                ended(1, 0x66, Some(key(3)), ResidentEndCauseV1::Revoked),
                at(20)
            ),
            (retained(0x55, vec![key(1)]), at(1)),
        ]
    );
    Ok(())
}

#[test]
fn an_erasure_of_someone_without_a_key_is_logged_at_the_start() -> TestResult {
    let mut store = store();
    store.erasures = vec![frozen(1, 0x66, Some(100))?];
    let plan = plan(file(), &store)?;
    assert_eq!(
        plan.file.actions.log,
        [(erased(1, 0x66, Vec::new())?, at(100))]
    );
    Ok(())
}

#[test]
fn an_ended_grant_without_a_key_is_logged_with_its_cause() -> TestResult {
    let mut store = store();
    store.keys = vec![row(2, speech(0x55), ResidentKeyStateV1::Active)];
    store.ended_grants = vec![
        ResidentEndedGrantV1 {
            cause: ResidentEndCauseV1::RanOut,
            ..ending(1, 0x66, 90, false)
        },
        ending(2, 0x44, 91, true),
    ];
    let facts = ResidentFileFactsV1 {
        keys: vec![in_file(2, true)],
        ..file()
    };
    let ran_out = ended(1, 0x66, None, ResidentEndCauseV1::RanOut);
    let plan = plan(facts, &store)?;
    assert_eq!(plan.file.actions.log, [(ran_out, at(90))]);
    // A new log has the revoked ones only, also one noted as logged.
    let log: Vec<_> = log_for_new_file(GATEWAY, &[], &store)
        .into_iter()
        .map(|entry| (entry.time, entry.deletion))
        .collect();
    assert_eq!(log, [(at(91), revoked(2, 0x44))]);
    Ok(())
}

#[test]
fn until_a_copy_is_begun_the_file_is_noted_with_its_own_number() -> TestResult {
    let facts = ResidentFileFactsV1 {
        confirmed_number: None,
        stands_in: true,
        ..file()
    };
    assert_eq!(plan(facts, &store())?.store.file.file, noted(FILE, 5));
    let begun = ResidentFileFactsV1 {
        confirmed_number: None,
        ..file()
    };
    let noted_file = plan(begun, &store())?.store.file.file;
    assert_eq!(noted_file, noted(FILE, 0));
    Ok(())
}

/// A store that holds one reason of each kind.
fn reasons() -> Result<ResidentStartFactsV1, ErasureErrorV1> {
    let retention = ResidentRetentionEndV1 {
        room: entity(0x55),
        time: at(1),
        keys: vec![key(9)],
    };
    frozen(3, 0x66, Some(30)).map(|erasure| ResidentStartFactsV1 {
        erasures: vec![erasure],
        ended_grants: vec![ending(1, 0x66, 20, true)],
        retentions: vec![retention],
        ..store()
    })
}

/// What a start says to a row that waits to be destroyed.
fn waiting(
    row: ResidentKeyRowV1,
    store: &ResidentStartFactsV1,
    log: Vec<ResidentLogFactV1>,
) -> Option<Refusal> {
    let store = ResidentStartFactsV1 {
        keys: vec![row],
        ..store.clone()
    };
    check(ResidentFileFactsV1 { log, ..file() }, &store).err()
}

#[test]
fn a_row_waiting_to_be_destroyed_needs_a_valid_reason_or_an_entry() -> TestResult {
    let damage = Some(Refusal::ResidentStoreDamaged);
    let store = reasons()?;
    let served = || pending(9, memory(0x66, 1));
    let erasable = for_erasure(served(), 3, 0x66)?;
    let fitting = [
        for_retention(pending(9, speech(0x55)), 0x55),
        for_grant(served(), 1),
        erasable,
    ];
    for row in fitting {
        assert_eq!(waiting(row, &store, Vec::new()), None);
    }

    let other_digest = ResidentKeyAssignmentV1::Memory {
        room: entity(0x55),
        person: entity(0x66),
        grant: grant(1),
        grant_digest: Hash::from_bytes([1; 32]),
    };
    let unfitting = [
        pending(9, speech(0x55)),
        // Another room, and an ending that isn't noted.
        for_retention(pending(9, speech(0x77)), 0x55),
        for_retention(pending(9, speech(0x77)), 0x77),
        // Another grant, another digest and a key that serves none.
        for_grant(pending(9, memory(0x66, 2)), 2),
        for_grant(pending(9, memory(0x66, 2)), 1),
        for_grant(pending(9, other_digest), 1),
        for_grant(pending(9, speech(0x55)), 1),
        // An erasure that the store lacks, of another person, of a key for no
        // person and from before the key.
        for_erasure(served(), 4, 0x66)?,
        for_erasure(pending(9, memory(0x22, 1)), 3, 0x66)?,
        for_erasure(pending(9, speech(0x55)), 3, 0x66)?,
        ResidentKeyRowV1 {
            highest_time_read: at(30),
            ..erasable
        },
    ];
    for row in unfitting {
        assert_eq!(waiting(row, &store, Vec::new()), damage);
    }

    let mut shared = reasons()?;
    shared.erasures[0].identity.class = ResidentErasureClassV1::ConsentedSharedData;
    assert_eq!(waiting(erasable, &shared, Vec::new()), damage);
    // An erasure without a time of its own covers nothing.
    let mut untimed = reasons()?;
    untimed.erasures[0].time = None;
    let log = vec![logged(30, erased(3, 0x66, Vec::new())?, false)];
    assert_eq!(waiting(erasable, &untimed, log), damage);

    // A key that the log names is destroyed whatever its row says.
    let log = vec![logged(10, retained(0x55, vec![key(9)]), false)];
    assert_eq!(waiting(pending(9, speech(0x77)), &store, log), None);
    Ok(())
}

#[test]
fn a_waiting_key_goes_only_into_the_entry_of_its_reason() -> TestResult {
    let mut store = store();
    // Besides the erasure that the key waits for, the same person has one of
    // shared data and one that was completed long ago.
    let mut shared = frozen(2, 0x66, Some(20))?;
    shared.identity.class = ResidentErasureClassV1::ConsentedSharedData;
    let completed = ResidentStoredErasureV1 {
        logged: true,
        ..frozen(1, 0x66, Some(10))?
    };
    store.erasures = vec![completed, shared, frozen(3, 0x66, Some(30))?];
    store.keys = vec![for_erasure(pending(2, memory(0x66, 1)), 3, 0x66)?];
    store.ended_grants = vec![ending(1, 0x66, 90, false)];
    let shared_entry = ResidentDeletionV1::Erasure {
        person: shared.identity.person,
        key_ids: Vec::new(),
        erasure_id: shared.identity.erasure_id,
        request_digest: shared.identity.request,
        class: shared.identity.class,
    };
    assert_eq!(
        plan(file(), &store)?.file.actions.log,
        [
            (shared_entry, at(20)),
            (erased(3, 0x66, vec![key(2)])?, at(30)),
            (revoked(1, 0x66), at(90)),
        ]
    );
    Ok(())
}

/// The erasures that a start on this log notes to be repeated.
fn asked_again(
    log: Vec<ResidentLogFactV1>,
    store: &ResidentStartFactsV1,
) -> Result<Vec<Ulid>, Box<dyn std::error::Error>> {
    let facts = ResidentFileFactsV1 { log, ..file() };
    let plan = plan(facts, store)?;
    let repeats = plan.store.repeats.iter();
    Ok(repeats.map(|note| note.identity.erasure_id).collect())
}

/// A store that holds one frozen erasure with its first receipt.
fn holding(erasure: ResidentStoredErasureV1) -> ResidentStartFactsV1 {
    ResidentStartFactsV1 {
        erasures: vec![ResidentStoredErasureV1 {
            receipt: true,
            ..erasure
        }],
        ..store()
    }
}

#[test]
fn a_noted_erasure_stays_askable_at_each_start_until_it_is_repeated() -> TestResult {
    let facts = ResidentFileFactsV1 {
        log: vec![logged(10, erased(1, 0x66, Vec::new())?, true)],
        ..file()
    };
    let request = identity(1, 0x66)?.request;
    let other = identity(4, 0x44)?.request;
    let mut store = store();
    store.principal_actors = vec![entity(0x44), entity(0x66)];

    let first = plan(facts.clone(), &store)?;
    assert_eq!(first.askable, [request]);
    // The host stops before anyone asks: the store holds only the note.
    store.repeats = first
        .store
        .repeats
        .into_iter()
        .map(|note| ResidentRepeatV1 {
            note,
            frozen_then: Vec::new(),
        })
        .collect();
    // The store also holds the note of a person whom nobody here can ask for,
    // and the log has one more erasure.
    let mut with_stranger = store.clone();
    with_stranger.repeats.push(ResidentRepeatV1 {
        note: ResidentRepeatNoteV1 {
            identity: identity(3, 0x11)?,
            time: at(9),
        },
        frozen_then: Vec::new(),
    });
    let mut longer = facts.clone();
    longer
        .log
        .push(logged(11, erased(4, 0x44, Vec::new())?, true));
    let second = plan(longer, &with_stranger)?;
    let new: Vec<_> = second
        .store
        .repeats
        .iter()
        .map(|note| note.identity.request)
        .collect();
    assert_eq!(new, [other]);
    assert!(second.repeated.is_empty());
    assert_eq!(second.askable, [request, other]);

    store.erasures = vec![ResidentStoredErasureV1 {
        receipt: true,
        ..frozen(2, 0x66, Some(20))?
    }];
    let third = plan(facts, &store)?;
    assert_eq!(third.repeated, [request]);
    assert!(third.askable.is_empty());
    Ok(())
}

#[test]
fn an_erasure_that_a_later_one_repeated_is_not_asked_for_again() -> TestResult {
    let first = logged(10, erased(1, 0x66, Vec::new())?, true);
    let second = logged(20, erased(2, 0x66, Vec::new())?, true);
    let id = |n: u8| Ulid::from_bytes([n; 16]);

    // The database from before the erasure: it is asked for.
    let asked = asked_again(vec![first.clone()], &store())?;
    assert_eq!(asked, [id(1)]);
    // It is asked for again, frozen and has its receipt; the note is gone.
    let repeated = holding(frozen(2, 0x66, Some(20))?);
    let log = vec![first.clone(), second];
    assert!(asked_again(log.clone(), &repeated)?.is_empty());
    // Only the store's own freeze time counts, not the log's.
    let early = holding(frozen(2, 0x66, Some(5))?);
    assert_eq!(asked_again(log.clone(), &early)?, [id(1)]);
    let untimed = holding(frozen(2, 0x66, None)?);
    assert_eq!(asked_again(log.clone(), &untimed)?, [id(1)]);
    // A still older database asks again.
    assert_eq!(asked_again(log, &store())?, [id(1), id(2)]);

    // An equal time, another class or person and no receipt repeat nothing.
    let equal = holding(frozen(2, 0x66, Some(10))?);
    let other_person = holding(frozen(2, 0x22, Some(20))?);
    let mut other_class = holding(frozen(2, 0x66, Some(20))?);
    other_class.erasures[0].identity.class = ResidentErasureClassV1::ConsentedSharedData;
    let mut without_receipt = holding(frozen(2, 0x66, Some(20))?);
    without_receipt.erasures[0].receipt = false;
    for store in [equal, other_person, other_class, without_receipt] {
        assert_eq!(asked_again(vec![first.clone()], &store)?, [id(1)]);
    }
    Ok(())
}

#[test]
fn an_erasure_frozen_before_the_logged_one_does_not_repeat_it() -> TestResult {
    // A database froze E3 at 50 and stopped before the log had it. An older
    // one was put back, E1 was frozen at 100, and E3 was sent again with its
    // old key and logged at 120. Then the first database came back.
    let log = vec![
        logged(100, erased(1, 0x66, Vec::new())?, true),
        logged(120, erased(3, 0x66, Vec::new())?, true),
    ];
    let first_database = holding(frozen(3, 0x66, Some(50))?);
    let asked = asked_again(log, &first_database)?;
    assert_eq!(asked, [Ulid::from_bytes([1; 16])]);
    Ok(())
}

#[test]
fn a_note_is_ended_once_its_erasure_has_been_repeated() -> TestResult {
    let note = ResidentRepeatNoteV1 {
        identity: identity(1, 0x66)?,
        time: at(10),
    };
    // What a start ends of this note, with the erasure that the store holds.
    let ended = |erasure: ResidentStoredErasureV1,
                 receipt: bool,
                 frozen_then: bool|
     -> Result<bool, Box<dyn std::error::Error>> {
        let mut store = store();
        store.repeats = vec![ResidentRepeatV1 {
            note,
            frozen_then: frozen_then
                .then_some(erasure.identity.request)
                .into_iter()
                .collect(),
        }];
        store.erasures = vec![ResidentStoredErasureV1 { receipt, ..erasure }];
        // Without a time the log has to tell of it, or the store is damaged.
        let log = match erasure.time {
            Some(_) => Vec::new(),
            None => vec![logged(30, erased(2, 0x66, Vec::new())?, false)],
        };
        let ended = plan(ResidentFileFactsV1 { log, ..file() }, &store)?.repeated;
        Ok(ended == [note.identity.request])
    };

    // Not frozen when the note was written, whatever its time.
    assert!(ended(frozen(2, 0x66, Some(5))?, true, false)?);
    assert!(ended(frozen(2, 0x66, None)?, true, false)?);
    // Frozen then, but after the logged time.
    assert!(ended(frozen(2, 0x66, Some(20))?, true, true)?);
    // Neither, or no receipt, or another person or class.
    assert!(!ended(frozen(2, 0x66, Some(10))?, true, true)?);
    assert!(!ended(frozen(2, 0x66, None)?, true, true)?);
    assert!(!ended(frozen(2, 0x66, Some(20))?, false, false)?);
    assert!(!ended(frozen(2, 0x22, Some(20))?, true, false)?);
    let mut other_class = frozen(2, 0x66, Some(20))?;
    other_class.identity.class = ResidentErasureClassV1::ConsentedSharedData;
    assert!(!ended(other_class, true, false)?);
    Ok(())
}
