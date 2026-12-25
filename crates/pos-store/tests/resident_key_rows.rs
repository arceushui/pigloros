//! The host-owned records about resident keys, the same on `MemoryStore` and
//! `SqliteStore`.
#![cfg(feature = "sqlite")]

use std::{num::NonZeroU64, path::Path, sync::Arc};

use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, CoreError, EntityId, ErasureArtifactClassV1,
    ErasureContainmentGateV1, ErasureReferenceV1, ErasureReplayClaimV1, EventDraft, EventId,
    EventStore, Hash, Kind, RegisteredArtifactV1, ReplayClaimEvaluatorV1, ResidentFileNoteV1,
    ResidentGrantRefV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1,
    ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentNotedFileV1,
    TimelineId,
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
    store.assign_resident_key(row.key_id, row.assignment, row.kept_out_of_copy)
}

fn assign_all(store: &mut dyn Store) -> Result<(), ResidentKeyStoreErrorV1> {
    rows().iter().rev().try_for_each(|row| assign(store, *row))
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
        for state in [Active, DestructionPending, DestructionPending] {
            store.advance_resident_key([4; 16], state)?;
        }
        assert_eq!(
            store.advance_resident_key([4; 16], Active),
            Err(ResidentKeyStoreErrorV1::BackwardState),
            "{name}"
        );
        let pending = ResidentKeyRowV1 {
            state: DestructionPending,
            ..rows()[3]
        };
        assert_eq!(
            store.resident_keys(Gateway, DestructionPending)?,
            [pending],
            "{name}"
        );
        store.advance_resident_key([4; 16], Destroyed)?;
        store.advance_resident_key([3; 16], Destroyed)?;
        for earlier in [Active, DestructionPending] {
            assert_eq!(
                store.advance_resident_key([4; 16], earlier),
                Err(ResidentKeyStoreErrorV1::BackwardState),
                "{name}"
            );
        }
        let destroyed = store.resident_keys(Gateway, Destroyed)?;
        let ids: Vec<[u8; 16]> = destroyed.iter().map(|row| row.key_id).collect();
        assert_eq!(ids, [[3; 16], [4; 16]], "{name}");
        assert_eq!(
            store.advance_resident_key([9; 16], Destroyed),
            Err(ResidentKeyStoreErrorV1::NotFound),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_row_is_erased_only_once_destroyed() -> TestResult {
    for (name, mut store) in stores()? {
        assign_all(&mut *store)?;
        for state in [Active, DestructionPending] {
            store.advance_resident_key([2; 16], state)?;
            assert_eq!(
                store.erase_resident_key([2; 16]),
                Err(ResidentKeyStoreErrorV1::NotDestroyed),
                "{name}"
            );
        }
        store.advance_resident_key([2; 16], Destroyed)?;
        assert!(store.resident_key([2; 16])?.is_some(), "{name}");
        store.erase_resident_key([2; 16])?;
        assert_eq!(store.resident_key([2; 16])?, None, "{name}");
        store.erase_resident_key([2; 16])?;
        assert!(store.resident_key([3; 16])?.is_some(), "{name}");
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
    let person_key = ResidentKeyAssignmentV1::PersonData { person: entity(15) };
    for (name, mut store) in stores()? {
        assert_eq!(
            store.assign_resident_key([5; 16], person_key, false),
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
        store.advance_resident_key([4; 16], Destroyed)?;
        store.note_resident_key_file(Gateway, &file(1, NonZeroU64::new(5)))?;
        store.note_resident_key_file(Gateway, &file(2, None))?;
    }
    let store = open(&path)?;
    let destroyed = ResidentKeyRowV1 {
        state: Destroyed,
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
