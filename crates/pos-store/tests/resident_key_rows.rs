//! The host-owned records about resident keys, the same on `MemoryStore` and
//! `SqliteStore`.
#![cfg(feature = "sqlite")]

use std::{num::NonZeroU64, path::Path, sync::Arc};

use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, CoreError, EntityId, ErasureArtifactClassV1,
    ErasureContainmentGateV1, ErasureReferenceV1, ErasureReplayClaimV1, EventDraft, EventId,
    EventStore, Hash, Kind, RegisteredArtifactV1, ReplayClaimEvaluatorV1,
    ResidentDestructionReasonV1, ResidentErasureClassV1, ResidentErasureIdentityV1,
    ResidentFileNoteV1, ResidentGrantRefV1, ResidentGrantStandingV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1, ResidentLogGrantV1, ResidentLoggedErasureV1, ResidentNotedFileV1,
    ResidentRepeatNoteV1, ResidentRepeatV1, ResidentStartActionsV1, ResidentStartFactsV1,
    ResidentStartQueryV1, ResidentWithdrawnV1, TimelineId, WallTime,
};
use pos_store::{export_timeline_own, memory::MemoryStore, sqlite::SqliteStore};
use rusqlite::Connection;
use tempfile::tempdir;
use ulid::Ulid;

trait Store: EventStore + ResidentKeyStorePortV1 {}

impl<T: EventStore + ResidentKeyStorePortV1> Store for T {}

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Both adapters, each with its name.
type Stores = Vec<(&'static str, Box<dyn Store>)>;

use ResidentHolderV1::{Gateway, Inference};
use ResidentKeyStateV1::{Active, Destroyed, DestructionPending};

/// The highest time of a store that has noted none.
const UNREAD: WallTime = WallTime::from_micros(0);

const EXPORT_DIGEST: ErasureReferenceV1 = ErasureReferenceV1::from_digest([181; 32]);

fn stores() -> Result<Stores, CoreError> {
    let memory: Box<dyn Store> = Box::new(MemoryStore::new());
    let sqlite: Box<dyn Store> = Box::new(SqliteStore::open_in_memory()?);
    Ok(vec![("memory", memory), ("sqlite", sqlite)])
}

fn open(path: &Path) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    Ok(SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?)
}

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const fn memory_key() -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Memory {
        room: entity(21),
        person: entity(22),
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([23; 16])),
            event: EventId::from_ulid(Ulid::from_bytes([24; 16])),
        },
        grant_digest: Hash::from_bytes([25; 32]),
    }
}

/// One row of each role that is assigned alone, in the order of their key ids.
fn rows() -> [ResidentKeyRowV1; 4] {
    let row = |byte, assignment, kept_out_of_copy| ResidentKeyRowV1 {
        key_id: [byte; 16],
        assignment,
        kept_out_of_copy,
        state: Active,
        lost: false,
        reason: None,
        highest_time_read: UNREAD,
    };
    [
        row(
            1,
            ResidentKeyAssignmentV1::Provenance { room: entity(11) },
            false,
        ),
        row(
            2,
            ResidentKeyAssignmentV1::RoomSpeech { room: entity(12) },
            true,
        ),
        row(
            3,
            ResidentKeyAssignmentV1::PersonSpeech {
                room: entity(13),
                person: entity(14),
            },
            false,
        ),
        row(4, memory_key(), false),
    ]
}

fn assign(store: &mut dyn Store, row: ResidentKeyRowV1) -> Result<(), ResidentKeyStoreErrorV1> {
    store.assign_resident_key(row.key_id, row.assignment, row.kept_out_of_copy, UNREAD)
}

fn assign_all(store: &mut dyn Store) -> Result<(), ResidentKeyStoreErrorV1> {
    rows().iter().rev().try_for_each(|row| assign(store, *row))
}

const fn retention(room: u8) -> ResidentDestructionReasonV1 {
    ResidentDestructionReasonV1::RetentionEnding(entity(room))
}

/// End the retention of `room`, which leaves its keys pending, and finish one.
fn destroy(
    store: &mut dyn Store,
    room: u8,
    key_id: [u8; 16],
) -> Result<(), ResidentKeyStoreErrorV1> {
    store.end_resident_room_retention(entity(room))?;
    store.finish_resident_key_destruction(key_id)
}

const fn noted(byte: u8, number: Option<NonZeroU64>) -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id: [byte; 16],
        number,
    }
}

/// The note of a file whose copy holds nothing to mark as logged.
const fn file(byte: u8, number: Option<NonZeroU64>) -> ResidentFileNoteV1 {
    ResidentFileNoteV1 {
        file: noted(byte, number),
        logged_erasures: Vec::new(),
        logged_grants: Vec::new(),
    }
}

#[test]
fn a_row_of_each_role_is_read_back_by_id_and_by_holder() -> TestResult {
    for (name, mut store) in stores()? {
        assert_eq!(store.resident_key([1; 16])?, None, "{name}");
        assign_all(&mut *store)?;
        for row in rows() {
            assert_eq!(store.resident_key(row.key_id)?, Some(row), "{name}");
        }
        let [provenance, gateway @ ..] = rows();
        assert_eq!(
            store.resident_keys(Inference, Active)?,
            [provenance],
            "{name}"
        );
        assert_eq!(store.resident_keys(Gateway, Active)?, gateway, "{name}");
        assert_eq!(store.resident_keys(Gateway, Destroyed)?, [], "{name}");
    }
    Ok(())
}

#[test]
fn a_state_only_moves_forward() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        assert_eq!(
            store.finish_resident_key_destruction([4; 16]),
            Err(ResidentKeyStoreErrorV1::NoDestructionReason),
            "{name}"
        );
        assert_eq!(store.resident_key([4; 16])?, Some(rows()[3]), "{name}");
        store.end_resident_room_retention(entity(21))?;
        store.begin_resident_key_destruction([4; 16], retention(21))?;
        let pending = ResidentKeyRowV1 {
            state: DestructionPending,
            reason: Some(retention(21)),
            ..rows()[3]
        };
        assert_eq!(
            store.resident_keys(Gateway, DestructionPending)?,
            [pending],
            "{name}"
        );
        store.finish_resident_key_destruction([4; 16])?;
        store.finish_resident_key_destruction([4; 16])?;
        store.begin_resident_key_destruction([4; 16], retention(21))?;
        let destroyed = ResidentKeyRowV1 {
            state: Destroyed,
            ..pending
        };
        assert_eq!(store.resident_key([4; 16])?, Some(destroyed), "{name}");
        assert_eq!(
            store.begin_resident_key_destruction([4; 16], retention(13)),
            Err(ResidentKeyStoreErrorV1::Conflict),
            "{name}"
        );
        // A lost row has no reason, and none moves it back.
        store.record_resident_key_lost([3; 16])?;
        assert_eq!(
            store.begin_resident_key_destruction([3; 16], retention(13)),
            Err(ResidentKeyStoreErrorV1::BackwardState),
            "{name}"
        );
        for refused in [
            store.begin_resident_key_destruction([9; 16], retention(21)),
            store.finish_resident_key_destruction([9; 16]),
        ] {
            assert_eq!(refused, Err(ResidentKeyStoreErrorV1::NotFound), "{name}");
        }
    }
    Ok(())
}

#[test]
fn a_retention_end_is_a_reason_for_a_key_of_every_role() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        for row in rows() {
            let room = row.assignment.room().ok_or("no room")?;
            store.end_resident_room_retention(room)?;
            let reason = ResidentDestructionReasonV1::RetentionEnding(room);
            store.begin_resident_key_destruction(row.key_id, reason)?;
            let pending = ResidentKeyRowV1 {
                state: DestructionPending,
                reason: Some(reason),
                ..row
            };
            assert_eq!(store.resident_key(row.key_id)?, Some(pending), "{name}");
        }
    }
    Ok(())
}

/// A memory key of one person for the grant that `event` names.
const fn memory_of(room: u8, event: u8, digest: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Memory {
        room: entity(room),
        person: entity(22),
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([23; 16])),
            event: EventId::from_ulid(Ulid::from_bytes([event; 16])),
        },
        grant_digest: Hash::from_bytes([digest; 32]),
    }
}

#[test]
fn a_grant_has_at_most_one_memory_key_that_is_not_destroyed() -> TestResult {
    let refused = Err(ResidentKeyStoreErrorV1::GrantHasKey);
    for (name, mut store) in stores()? {
        store.assign_resident_key([1; 16], memory_of(21, 24, 25), false, UNREAD)?;
        // The reference names the grant, whatever the digest and the room.
        let second = memory_of(22, 24, 26);
        assert_eq!(
            store.assign_resident_key([2; 16], second, false, UNREAD),
            refused,
            "{name}"
        );
        assert_eq!(store.resident_key([2; 16])?, None, "{name}");
        // Another grant is not affected.
        store.assign_resident_key([3; 16], memory_of(21, 27, 25), false, UNREAD)?;
        store.end_resident_room_retention(entity(21))?;
        assert_eq!(
            store.assign_resident_key([2; 16], second, false, UNREAD),
            refused,
            "{name}"
        );
        store.finish_resident_key_destruction([1; 16])?;
        store.assign_resident_key([2; 16], second, false, UNREAD)?;
        assert_eq!(
            store.assign_resident_key([4; 16], second, false, UNREAD),
            refused,
            "{name}"
        );
        store.record_resident_key_lost([2; 16])?;
        store.assign_resident_key([4; 16], second, false, UNREAD)?;
    }
    Ok(())
}

#[test]
fn a_room_has_at_most_one_provenance_key_that_is_not_destroyed() -> TestResult {
    let of = |room| ResidentKeyAssignmentV1::Provenance { room: entity(room) };
    let refused = Err(ResidentKeyStoreErrorV1::RoomHasKey);
    for (name, mut store) in stores()? {
        // Keys of other roles don't take the room, and don't exclude each other.
        let speech = ResidentKeyAssignmentV1::RoomSpeech { room: entity(41) };
        store.assign_resident_key([1; 16], speech, false, UNREAD)?;
        store.assign_resident_key([2; 16], speech, false, UNREAD)?;
        store.assign_resident_key([3; 16], of(41), false, UNREAD)?;
        // Whether the key stays out of the copy makes no difference.
        for kept_out_of_copy in [false, true] {
            assert_eq!(
                store.assign_resident_key([4; 16], of(41), kept_out_of_copy, UNREAD),
                refused,
                "{name}"
            );
        }
        assert_eq!(store.resident_key([4; 16])?, None, "{name}");
        // A key id that has a row is refused as one, before its room.
        assert_eq!(
            store.assign_resident_key([3; 16], of(41), false, UNREAD),
            Err(ResidentKeyStoreErrorV1::Conflict),
            "{name}"
        );
        // Another room is not affected, and the refused id stays free.
        store.assign_resident_key([4; 16], of(42), false, UNREAD)?;
        // A lost key is destroyed, so the room takes another one, once.
        store.record_resident_key_lost([3; 16])?;
        store.assign_resident_key([5; 16], of(41), false, UNREAD)?;
        assert_eq!(
            store.assign_resident_key([6; 16], of(41), false, UNREAD),
            refused,
            "{name}"
        );
        let active = store.resident_keys(Inference, Active)?;
        let ids: Vec<[u8; 16]> = active.iter().map(|row| row.key_id).collect();
        assert_eq!(ids, [[4; 16], [5; 16]], "{name}");
        // After the end of its retention the room takes no key at all.
        store.end_resident_room_retention(entity(41))?;
        assert_eq!(
            store.assign_resident_key([6; 16], of(41), false, UNREAD),
            Err(ResidentKeyStoreErrorV1::RetentionEnded),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_damaged_row_refuses_a_provenance_key() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let mut store = open(&path)?;
    // The record kind of the key rows is 0.
    Connection::open(&path)?.execute(
        "INSERT INTO resident_records (kind, record_key, record) VALUES (0, ?1, x'ff')",
        [[9_u8; 16]],
    )?;
    let room = entity(41);
    assert_eq!(
        store.assign_resident_key(
            [1; 16],
            ResidentKeyAssignmentV1::Provenance { room },
            false,
            UNREAD
        ),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    assert_eq!(store.resident_key([1; 16])?, None);
    Ok(())
}

#[test]
fn an_erased_key_row_leaves_its_grant_free_and_a_later_key_stays() -> TestResult {
    for (name, mut store) in stores()? {
        let memory = memory_of(21, 24, 25);
        let refused = Err(ResidentKeyStoreErrorV1::GrantHasKey);
        // A refused assignment leaves nothing that takes the grant.
        assert_eq!(
            store.assign_resident_key([1; 16], memory, false, WallTime::from_micros(9)),
            Err(ResidentKeyStoreErrorV1::TimeNotRead),
            "{name}"
        );
        store.assign_resident_key([2; 16], memory, false, UNREAD)?;
        store.record_resident_key_lost([2; 16])?;
        store.erase_resident_key([2; 16])?;
        store.assign_resident_key([3; 16], memory, false, UNREAD)?;
        // Erasing an older row of the grant keeps the newer key's claim.
        store.record_resident_key_lost([3; 16])?;
        store.assign_resident_key([4; 16], memory, false, UNREAD)?;
        store.erase_resident_key([3; 16])?;
        assert_eq!(
            store.assign_resident_key([5; 16], memory, false, UNREAD),
            refused,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_reason_that_is_not_noted_for_the_key_is_refused() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        store.end_resident_room_retention(entity(90))?;
        // Key 2 is of room 12, whose retention has not ended.
        let reasons = [
            retention(90),
            retention(12),
            ResidentDestructionReasonV1::GrantEnding(withdrawn(1, 0).grant),
            ResidentDestructionReasonV1::Erasure(EXPORT_DIGEST),
        ];
        for reason in reasons {
            assert_eq!(
                store.begin_resident_key_destruction([2; 16], reason),
                Err(ResidentKeyStoreErrorV1::NoDestructionReason),
                "{name}"
            );
        }
        assert_eq!(store.resident_key([2; 16])?, Some(rows()[1]), "{name}");
    }
    Ok(())
}

#[test]
fn a_damaged_reason_record_is_no_reason() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let mut store = open(&path)?;
    assign_all(&mut store)?;
    let grant = withdrawn(1, 0).grant;
    let key = [
        grant.timeline.inner().to_bytes(),
        grant.event.inner().to_bytes(),
    ]
    .concat();
    // The record kind of the ended grants is 4.
    Connection::open(&path)?.execute(
        "INSERT INTO resident_records (kind, record_key, record) VALUES (4, ?1, x'ff')",
        [key],
    )?;
    assert_eq!(
        store.begin_resident_key_destruction(
            [4; 16],
            ResidentDestructionReasonV1::GrantEnding(grant)
        ),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    assert_eq!(store.resident_key([4; 16])?, Some(rows()[3]));
    Ok(())
}

#[test]
fn the_debug_form_of_a_file_note_shows_no_id() {
    let note = ResidentFileNoteV1 {
        logged_erasures: vec![ResidentLoggedErasureV1 {
            request: EXPORT_DIGEST,
            person: entity(14),
            time: WallTime::from_micros(9),
        }],
        logged_grants: vec![withdrawn(1, 0).grant],
        ..file(1, NonZeroU64::new(5))
    };
    assert_eq!(
        format!("{note:?}"),
        "ResidentFileNoteV1 { number: Some(5), logged_erasures: 1, logged_grants: 1, .. }"
    );
}

#[test]
fn a_row_is_erased_only_once_destroyed() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        assert_eq!(
            store.erase_resident_key([2; 16]),
            Err(ResidentKeyStoreErrorV1::NotDestroyed),
            "{name}"
        );
        store.end_resident_room_retention(entity(12))?;
        assert_eq!(
            store.erase_resident_key([2; 16]),
            Err(ResidentKeyStoreErrorV1::NotDestroyed),
            "{name}"
        );
        store.finish_resident_key_destruction([2; 16])?;
        assert!(store.resident_key([2; 16])?.is_some(), "{name}");
        store.erase_resident_key([2; 16])?;
        assert_eq!(store.resident_key([2; 16])?, None, "{name}");
        store.erase_resident_key([2; 16])?;
        assert!(store.resident_key([3; 16])?.is_some(), "{name}");
        // The key id stays taken.
        let again = ResidentKeyRowV1 {
            assignment: rows()[2].assignment,
            ..rows()[1]
        };
        assert_eq!(
            assign(&mut *store, again),
            Err(ResidentKeyStoreErrorV1::Conflict),
            "{name}"
        );
        assert_eq!(store.resident_key([2; 16])?, None, "{name}");
        // A key id that never had a row is free.
        store.erase_resident_key([9; 16])?;
        store.assign_resident_key([9; 16], rows()[2].assignment, false, UNREAD)?;
    }
    Ok(())
}

#[test]
fn a_taken_or_zero_id_is_refused_and_changes_nothing() -> TestResult {
    for (name, mut store) in stores()? {
        let [first, second, ..] = rows();
        assign(&mut *store, first)?;
        assert_eq!(
            assign(&mut *store, first),
            Err(ResidentKeyStoreErrorV1::Conflict),
            "{name}"
        );
        let taken = ResidentKeyRowV1 {
            key_id: first.key_id,
            ..second
        };
        assert_eq!(
            assign(&mut *store, taken),
            Err(ResidentKeyStoreErrorV1::Conflict),
            "{name}"
        );
        assert_eq!(store.resident_key(first.key_id)?, Some(first), "{name}");
        let zero = ResidentKeyRowV1 {
            key_id: [0; 16],
            ..second
        };
        assert_eq!(
            assign(&mut *store, zero),
            Err(ResidentKeyStoreErrorV1::ZeroId),
            "{name}"
        );
        assert_eq!(store.resident_key([0; 16])?, None, "{name}");
    }
    Ok(())
}

#[test]
fn a_person_key_row_is_not_assigned_alone() -> TestResult {
    let person_key = ResidentKeyAssignmentV1::PersonData {
        person: entity(15),
        epoch: 1,
    };
    for (name, mut store) in stores()? {
        assert_eq!(
            store.assign_resident_key([5; 16], person_key, false, UNREAD),
            Err(ResidentKeyStoreErrorV1::NeedsKeyRegistry),
            "{name}"
        );
        assert_eq!(store.resident_key([5; 16])?, None, "{name}");
    }
    Ok(())
}

#[test]
fn a_noted_number_never_goes_down_and_is_kept_under_its_file_id() -> TestResult {
    let (five, six) = (NonZeroU64::new(5), NonZeroU64::new(6));
    let highest = NonZeroU64::new(u64::MAX);
    for (name, mut store) in stores()? {
        assert_eq!(store.resident_key_files(Gateway)?, [], "{name}");
        store.note_resident_key_file(Gateway, &file(1, None))?;
        assert_eq!(
            store.resident_key_files(Gateway)?,
            [noted(1, None)],
            "{name}"
        );
        store.note_resident_key_file(Gateway, &file(1, five))?;
        store.note_resident_key_file(Gateway, &file(1, five))?;
        store.note_resident_key_file(Gateway, &file(2, None))?;
        assert_eq!(
            store.resident_key_files(Gateway)?,
            [noted(2, None), noted(1, five)],
            "{name}"
        );
        assert_eq!(
            store.note_resident_key_file(Gateway, &file(1, NonZeroU64::new(4))),
            Err(ResidentKeyStoreErrorV1::NumberLowered),
            "{name}"
        );
        assert_eq!(
            store.resident_key_files(Gateway)?,
            [noted(2, None), noted(1, five)],
            "{name}"
        );
        store.note_resident_key_file(Gateway, &file(1, None))?;
        assert_eq!(
            store.resident_key_files(Gateway)?,
            [noted(1, five), noted(2, None)],
            "{name}"
        );
        store.note_resident_key_file(Gateway, &file(1, six))?;
        store.note_resident_key_file(Gateway, &file(2, highest))?;
        assert_eq!(
            store.resident_key_files(Gateway)?,
            [noted(2, highest), noted(1, six)],
            "{name}"
        );
        assert_eq!(store.resident_key_files(Inference)?, [], "{name}");
        store.note_resident_key_file(Inference, &file(1, NonZeroU64::new(1)))?;
        assert_eq!(
            store.resident_key_files(Inference)?,
            [noted(1, NonZeroU64::new(1))],
            "{name}"
        );
        assert_eq!(
            store.note_resident_key_file(Inference, &file(0, None)),
            Err(ResidentKeyStoreErrorV1::ZeroId),
            "{name}"
        );
        assert_eq!(store.resident_key_files(Inference)?.len(), 1, "{name}");
    }
    Ok(())
}

#[test]
fn rows_and_noted_files_persist_across_a_reopen() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    {
        let mut store = open(&path)?;
        assign_all(&mut store)?;
        destroy(&mut store, 21, [4; 16])?;
        store.note_resident_key_file(Gateway, &file(1, NonZeroU64::new(5)))?;
        store.note_resident_key_file(Gateway, &file(2, None))?;
    }
    let store = open(&path)?;
    let destroyed = ResidentKeyRowV1 {
        state: Destroyed,
        reason: Some(retention(21)),
        ..rows()[3]
    };
    assert_eq!(store.resident_key([4; 16])?, Some(destroyed));
    assert_eq!(store.resident_keys(Gateway, Active)?.len(), 2);
    assert_eq!(
        store.resident_key_files(Gateway)?,
        [noted(2, None), noted(1, NonZeroU64::new(5))]
    );
    Ok(())
}

#[test]
fn a_changed_table_is_refused_at_open() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    drop(open(&path)?);
    Connection::open(&path)?.execute_batch(
        "DROP TABLE resident_records;
         CREATE TABLE resident_records (kind INTEGER NOT NULL);",
    )?;
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    for opened in [
        SqliteStore::open(location),
        SqliteStore::open_read_only(location),
    ] {
        assert!(matches!(
            opened,
            Err(CoreError::Storage(message)) if message.contains("resident_records")
        ));
    }
    Ok(())
}

/// The bytes of the export of the own segment of `timeline`.
fn exported(
    store: &dyn EventStore,
    timeline: TimelineId,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let evaluation = ReplayClaimEvaluatorV1::evaluate(
        ErasureReplayClaimV1::Exact,
        &[ArtifactClaimInputV1 {
            registration: RegisteredArtifactV1::new(
                ErasureArtifactClassV1::Export,
                EXPORT_DIGEST,
                ArtifactDataClassV1::StructuralAuditMetadata,
                None,
                ErasureReferenceV1::from_digest([182; 32]),
                ArtifactOptionalityV1::Required,
                ArtifactTransitionRuleV1::PreserveExact,
            ),
            current_claim: ErasureReplayClaimV1::Exact,
            state: ArtifactStateV1::Retained,
        }],
    )
    .map_err(|error| format!("{error:?}"))?;
    let export = export_timeline_own(store, timeline, EXPORT_DIGEST, &evaluation)?;
    Ok(serde_json::to_vec(&export)?)
}

#[test]
fn no_row_or_noted_file_appears_in_an_export() -> TestResult {
    for (name, mut store) in stores()? {
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store.create_timeline("room")?.id();
        let draft = EventDraft::new(
            entity(1),
            Kind::new("room.created.v1"),
            CanonicalBytes::from_vec(vec![1]),
        );
        store.append(timeline, &[draft])?;
        let before = exported(&*store, timeline)?;
        assign_all(&mut *store)?;
        store.note_resident_key_file(Gateway, &file(1, NonZeroU64::new(5)))?;
        assert_eq!(exported(&*store, timeline)?, before, "{name}");
    }
    Ok(())
}

fn facts(
    store: &dyn Store,
    holder: ResidentHolderV1,
) -> Result<ResidentStartFactsV1, ResidentKeyStoreErrorV1> {
    store.resident_start_facts(&ResidentStartQueryV1 {
        holder,
        log_grants: Vec::new(),
        principal_grant: None,
    })
}

const fn withdrawn(event: u8, time: u64) -> ResidentWithdrawnV1 {
    ResidentWithdrawnV1 {
        room: entity(31),
        person: entity(32),
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([33; 16])),
            event: EventId::from_ulid(Ulid::from_bytes([event; 16])),
        },
        grant_digest: Hash::from_bytes([34; 32]),
        time: WallTime::from_micros(time),
    }
}

fn actions(destroyed: Vec<[u8; 16]>, lost: Vec<[u8; 16]>) -> ResidentStartActionsV1 {
    ResidentStartActionsV1 {
        holder: Gateway,
        highest_time: WallTime::from_micros(800),
        destroyed,
        lost,
        withdrawn: vec![withdrawn(1, 700)],
        repeats: Vec::new(),
        file: file(1, NonZeroU64::new(3)),
    }
}

#[test]
fn a_lost_key_is_destroyed_and_marked() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        store.end_resident_room_retention(entity(12))?;
        for key_id in [[1; 16], [2; 16], [2; 16]] {
            store.record_resident_key_lost(key_id)?;
        }
        let [first, second, ..] = rows();
        for (row, reason) in [(first, None), (second, Some(retention(12)))] {
            let lost = ResidentKeyRowV1 {
                state: Destroyed,
                lost: true,
                reason,
                ..row
            };
            assert_eq!(store.resident_key(row.key_id)?, Some(lost), "{name}");
        }
        store.finish_resident_key_destruction([1; 16])?;
        destroy(&mut *store, 13, [3; 16])?;
        assert_eq!(
            store.record_resident_key_lost([3; 16]),
            Err(ResidentKeyStoreErrorV1::BackwardState),
            "{name}"
        );
        assert_eq!(
            store.record_resident_key_lost([9; 16]),
            Err(ResidentKeyStoreErrorV1::NotFound),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_withdrawal_is_noted_once_under_its_grant() -> TestResult {
    for (name, mut store) in stores()? {
        let (first, second) = (withdrawn(1, 700), withdrawn(2, 600));
        for note in [second, first, first] {
            store.note_resident_withdrawal(&note)?;
        }
        let changed = ResidentWithdrawnV1 {
            time: WallTime::from_micros(701),
            ..first
        };
        assert_eq!(
            store.note_resident_withdrawal(&changed),
            Err(ResidentKeyStoreErrorV1::Conflict),
            "{name}"
        );
        assert_eq!(
            facts(&*store, Gateway)?.withdrawn,
            [first, second],
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_rooms_retention_ends_once_with_its_remaining_keys() -> TestResult {
    let room = entity(70);
    let in_room = |person| ResidentKeyAssignmentV1::PersonSpeech {
        room,
        person: entity(person),
    };
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        for (byte, person) in [(7, 71), (8, 72), (9, 73)] {
            store.assign_resident_key([byte; 16], in_room(person), false, UNREAD)?;
        }
        store.record_resident_key_lost([9; 16])?;
        let ended = store.end_resident_room_retention(room)?;
        assert_eq!(ended.room, room, "{name}");
        assert_eq!(ended.keys, [[7; 16], [8; 16]], "{name}");
        assert_eq!(store.end_resident_room_retention(room)?, ended, "{name}");
        let pending = store.resident_keys(Gateway, DestructionPending)?;
        let ids: Vec<[u8; 16]> = pending.iter().map(|row| row.key_id).collect();
        assert_eq!(ids, ended.keys, "{name}");
        let reason = Some(ResidentDestructionReasonV1::RetentionEnding(room));
        assert!(pending.iter().all(|row| row.reason == reason), "{name}");
        let after = facts(&*store, Gateway)?;
        assert_eq!(after.retentions, std::slice::from_ref(&ended), "{name}");
        assert_eq!(after.highest_time, ended.time, "{name}");
        assert_eq!(
            store.assign_resident_key([10; 16], in_room(74), false, UNREAD),
            Err(ResidentKeyStoreErrorV1::RetentionEnded),
            "{name}"
        );
        assert_eq!(store.resident_key([10; 16])?, None, "{name}");
    }
    Ok(())
}

#[test]
fn a_retention_end_is_noted_for_a_room_without_a_live_key() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        // Lost, so room 12 has no live key and no noted end yet.
        store.record_resident_key_lost([2; 16])?;
        for room in [entity(12), entity(90)] {
            let ended = store.end_resident_room_retention(room)?;
            assert_eq!((ended.room, ended.keys.len()), (room, 0), "{name}");
            assert_eq!(store.end_resident_room_retention(room)?, ended, "{name}");
            assert_eq!(
                store.assign_resident_key(
                    [10; 16],
                    ResidentKeyAssignmentV1::RoomSpeech { room },
                    false,
                    UNREAD
                ),
                Err(ResidentKeyStoreErrorV1::RetentionEnded),
                "{name}"
            );
        }
        assert_eq!(store.resident_key([10; 16])?, None, "{name}");
        assert_eq!(facts(&*store, Gateway)?.retentions.len(), 2, "{name}");
    }
    Ok(())
}

#[test]
fn a_retention_end_that_fails_part_way_changes_no_row() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let mut store = open(&path)?;
    assign_all(&mut store)?;
    // The record kind of the ends of retention is 5.
    Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER deny_end AFTER INSERT ON resident_records
         WHEN NEW.kind = 5 BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    assert_eq!(
        store.end_resident_room_retention(entity(13)),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    let after = facts(&store, Gateway)?;
    assert_eq!(after.keys, rows()[1..]);
    assert_eq!(after.highest_time, WallTime::from_micros(0));
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn memory_changes_no_row_when_a_retention_end_fails_part_way() -> TestResult {
    let mut store = MemoryStore::new();
    assign_all(&mut store)?;
    store.damage_resident_highest_time_for_test();
    assert_eq!(
        store.end_resident_room_retention(entity(13)),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    assert_eq!(
        store.assign_resident_key([9; 16], rows()[1].assignment, false, UNREAD),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    assert_eq!(store.resident_keys(Gateway, Active)?, rows()[1..]);
    Ok(())
}

#[test]
fn the_actions_of_a_start_are_carried_out_together_or_not_at_all() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        assert_eq!(
            store.apply_resident_start(&actions(vec![[2; 16]], vec![[9; 16]])),
            Err(ResidentKeyStoreErrorV1::NotFound),
            "{name}"
        );
        let untouched = facts(&*store, Gateway)?;
        assert_eq!(untouched.keys, rows()[1..], "{name}");
        assert_eq!(untouched.highest_time, WallTime::from_micros(0), "{name}");
        assert_eq!(untouched.withdrawn, [], "{name}");
        assert_eq!(untouched.files, [], "{name}");

        store.apply_resident_start(&actions(vec![[2; 16]], vec![[3; 16]]))?;
        let applied = facts(&*store, Gateway)?;
        let states: Vec<(ResidentKeyStateV1, bool)> = applied
            .keys
            .iter()
            .map(|row| (row.state, row.lost))
            .collect();
        assert_eq!(
            states,
            [(Destroyed, false), (Destroyed, true), (Active, false)],
            "{name}"
        );
        assert_eq!(applied.highest_time, WallTime::from_micros(800), "{name}");
        assert_eq!(applied.withdrawn, [withdrawn(1, 700)], "{name}");
        assert_eq!(applied.files, [noted(1, NonZeroU64::new(3))], "{name}");
    }
    Ok(())
}

#[test]
fn a_start_notes_erasures_to_repeat_or_nothing() -> TestResult {
    let note = ResidentRepeatNoteV1 {
        identity: ResidentErasureIdentityV1 {
            request: EXPORT_DIGEST,
            erasure_id: Ulid::from_bytes([91; 16]),
            person: entity(14),
            class: ResidentErasureClassV1::PrivateSubjectData,
        },
        time: WallTime::from_micros(9),
    };
    for (name, mut store) in stores()? {
        store.note_resident_key_file(Gateway, &file(1, NonZeroU64::new(5)))?;
        // The file note is the last step, and its number is below the noted one.
        let mut repeating = actions(Vec::new(), Vec::new());
        repeating.repeats = vec![note];
        assert_eq!(
            store.apply_resident_start(&repeating),
            Err(ResidentKeyStoreErrorV1::NumberLowered),
            "{name}"
        );
        assert_eq!(facts(&*store, Gateway)?.repeats, [], "{name}");
        repeating.file = file(1, NonZeroU64::new(6));
        store.apply_resident_start(&repeating)?;
        let noted = ResidentRepeatV1 {
            note,
            frozen_then: Vec::new(),
        };
        assert_eq!(facts(&*store, Gateway)?.repeats, [noted], "{name}");
    }
    Ok(())
}

#[test]
fn the_facts_of_a_start_are_those_of_one_holder() -> TestResult {
    let log_grant = ResidentLogGrantV1 {
        grant: withdrawn(1, 0).grant,
        digest: Hash::from_bytes([34; 32]),
    };
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        store.note_resident_key_file(Inference, &file(2, None))?;
        let [provenance, ..] = rows();
        let answered = store.resident_start_facts(&ResidentStartQueryV1 {
            holder: Inference,
            log_grants: vec![log_grant],
            principal_grant: Some(Hash::from_bytes([80; 32])),
        })?;
        assert_eq!(
            answered,
            ResidentStartFactsV1 {
                keys: vec![provenance],
                person_records: Vec::new(),
                files: vec![noted(2, None)],
                erasures: Vec::new(),
                ended_grants: Vec::new(),
                retentions: Vec::new(),
                log_grants: vec![ResidentGrantStandingV1::NotHeld],
                withdrawn: Vec::new(),
                repeats: Vec::new(),
                highest_time: WallTime::from_micros(0),
                principal_actors: Vec::new(),
            },
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn notes_and_times_persist_across_a_reopen() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let written = {
        let mut store = open(&path)?;
        assign_all(&mut store)?;
        store.apply_resident_start(&actions(vec![[2; 16]], Vec::new()))?;
        store.end_resident_room_retention(entity(13))?;
        facts(&store, Gateway)?
    };
    assert_eq!(facts(&open(&path)?, Gateway)?, written);
    Ok(())
}

#[test]
fn a_write_that_fails_part_way_leaves_nothing() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let mut store = open(&path)?;
    assign_all(&mut store)?;
    // The record kind of the noted files is 1, of the logged grants 7.
    Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER deny_logged AFTER INSERT ON resident_records
         WHEN NEW.kind = 7 BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    let note = ResidentFileNoteV1 {
        logged_grants: vec![withdrawn(1, 0).grant],
        ..file(1, None)
    };
    assert_eq!(
        store.note_resident_key_file(Gateway, &note),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(store.resident_key_files(Gateway)?, []);
    Ok(())
}
