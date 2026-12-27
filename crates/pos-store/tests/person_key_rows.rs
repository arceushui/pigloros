//! A person key's row and its key registry record, written together, the same
//! on `MemoryStore` and `SqliteStore`.
#![cfg(feature = "sqlite")]

use std::{path::Path, sync::Arc};

use pos_core::{
    deletion_receipt, CoreError, EntityId, ErasureContainmentGateV1, ErasureReferenceV1,
    EventStore, Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, PublicKey, ResidentDestructionReasonV1,
    ResidentErasureClassV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1,
    ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1,
    ResidentPersonDestructionV1, ResidentPersonRecordStateV1, ResidentPersonRecordV1,
    ResidentStartQueryV1, WallTime,
};
use pos_crypto::resident::authorization::{
    resident_log_entry_authorization, resident_lost_key_authorization,
};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentLogEntryV1};
use pos_crypto::subject_key::subject_owner_id;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};
use rusqlite::Connection;
use tempfile::tempdir;
use ulid::Ulid;

use ResidentKeyStateV1::{Active, Destroyed, DestructionPending};
use ResidentKeyStoreErrorV1::{
    BackwardState, Conflict, Damaged, NeedsKeyRegistry, NoDestructionReason, NotFound,
    NotPersonKey, PersonHasKey, TimeNotRead, Unavailable, ZeroId,
};

trait Store: EventStore + ResidentKeyStorePortV1 {}

impl<T: EventStore + ResidentKeyStorePortV1> Store for T {}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Both adapters, each with its name.
type Stores = Vec<(&'static str, Box<dyn Store>)>;

/// The row of the first key and the registry, as they are stored.
type Snapshot = (Option<ResidentKeyRowV1>, Option<KeyRegistryStateV1>);

/// The key and the person of the published test values.
const KEY: [u8; 16] = [0x7a; 16];
const PERSON: EntityId = entity(0x66);
const UNREAD: WallTime = WallTime::from_micros(0);
const T: u64 = 1_800_000_000_000_000;
const REQUEST_DIGEST: &str = "0d1441251bad59080c1b3b33f1a6210a41ece4d651a1d967463b5de2423cc0b5";
const LOG_ENTRY_DIGEST: &str = "6cee538ee78d3c62e0ae4f6626830126d2128531e3edf87c3f3529239c0b64f4";
const LOST_KEY_DIGEST: &str = "f84e3d1998f35b0ecaafa2e8e255f18dee52b6ed16e4d6eaf8835f53430649bf";

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn hex(text: &str) -> TestResult<[u8; 32]> {
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = text.get(2 * index..2 * index + 2).ok_or("short")?;
        *byte = u8::from_str_radix(pair, 16)?;
    }
    Ok(bytes)
}

fn stores() -> Result<Stores, CoreError> {
    let memory: Box<dyn Store> = Box::new(MemoryStore::new());
    let sqlite: Box<dyn Store> = Box::new(SqliteStore::open_in_memory()?);
    Ok(vec![("memory", memory), ("sqlite", sqlite)])
}

fn open(path: &Path) -> TestResult<SqliteStore> {
    Ok(SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?)
}

fn owner(person: EntityId) -> TestResult<OwnerIdV1> {
    Ok(OwnerIdV1::new(subject_owner_id(person)?)?)
}

fn identity(person: EntityId, epoch: u64) -> TestResult<KeyIdentityV1> {
    let role = KeyRoleV1::SubjectDataEncryption;
    Ok(KeyIdentityV1::new(owner(person)?, role, epoch))
}

fn registry(store: &dyn Store) -> TestResult<KeyRegistryStateV1> {
    Ok(store.load_key_registry()?.unwrap_or_default())
}

fn snapshot(store: &dyn Store) -> TestResult<Snapshot> {
    Ok((store.resident_key(KEY)?, store.load_key_registry()?))
}

/// Whether the record of `PERSON`'s epoch was destroyed under `authorization`.
fn destroyed_under(
    store: &dyn Store,
    epoch: u64,
    material: Hash,
    authorization: Hash,
) -> TestResult<bool> {
    let identity = identity(PERSON, epoch)?;
    let request = KeyDestructionRequestV1::new(identity, material, authorization);
    Ok(registry(store)?
        .tombstone(identity)
        .is_some_and(|tombstone| tombstone.deletion_receipt == deletion_receipt(&request)))
}

fn person_records(
    store: &dyn Store,
    holder: ResidentHolderV1,
) -> Result<Vec<ResidentPersonRecordV1>, ResidentKeyStoreErrorV1> {
    store
        .resident_start_facts(&ResidentStartQueryV1 {
            holder,
            log_grants: Vec::new(),
            principal_grant: None,
        })
        .map(|facts| facts.person_records)
}

fn listed(store: &dyn Store) -> Result<Vec<ResidentPersonRecordV1>, ResidentKeyStoreErrorV1> {
    person_records(store, ResidentHolderV1::Gateway)
}

const fn listing(epoch: u64, state: ResidentPersonRecordStateV1) -> ResidentPersonRecordV1 {
    ResidentPersonRecordV1 {
        person: Some(PERSON),
        epoch,
        state,
    }
}

const fn row(epoch: u64, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: KEY,
        assignment: ResidentKeyAssignmentV1::PersonData {
            person: PERSON,
            epoch,
        },
        kept_out_of_copy: false,
        state,
        lost: false,
        reason: None,
        highest_time_read: UNREAD,
    }
}

const fn logged(digest: Hash) -> ResidentPersonDestructionV1 {
    ResidentPersonDestructionV1::LogEntry(digest)
}

/// The entry of the published test values, under any number.
fn naming(number: u64) -> TestResult<ResidentLogEntryV1> {
    Ok(ResidentLogEntryV1 {
        number,
        time: WallTime::from_micros(T + 2),
        deletion: ResidentDeletionV1::Erasure {
            person: PERSON,
            key_ids: vec![KEY],
            erasure_id: Ulid::from_bytes([0xbb; 16]),
            request_digest: ErasureReferenceV1::from_digest(hex(REQUEST_DIGEST)?),
            class: ResidentErasureClassV1::PrivateSubjectData,
        },
    })
}

fn assigned(store: &mut dyn Store) -> Result<u64, ResidentKeyStoreErrorV1> {
    store.assign_resident_person_key(KEY, PERSON, hash(1), UNREAD)
}

#[test]
fn assigning_writes_the_row_and_the_registry_record() -> TestResult {
    for (name, mut store) in stores()? {
        assert_eq!(assigned(&mut *store), Ok(1), "{name}");
        assert_eq!(store.resident_key(KEY)?, Some(row(1, Active)), "{name}");
        let registry = registry(&*store)?;
        let record = registry
            .active_key(&owner(PERSON)?, KeyRoleV1::SubjectDataEncryption)
            .ok_or("no active key")?;
        assert_eq!(record.identity, identity(PERSON, 1)?, "{name}");
        assert_eq!(record.private_material_digest, Some(hash(1)), "{name}");
        let live = listing(1, ResidentPersonRecordStateV1::Active);
        assert_eq!(listed(&*store)?, [live], "{name}");
        let inference = person_records(&*store, ResidentHolderV1::Inference)?;
        assert_eq!(inference, [], "{name}");
    }
    Ok(())
}

#[test]
fn a_refused_assignment_changes_nothing() -> TestResult {
    for (name, mut store) in stores()? {
        let nil = entity(0);
        let read = WallTime::from_micros(1);
        let no_key = store.assign_resident_person_key([0; 16], PERSON, hash(1), UNREAD);
        assert_eq!(no_key, Err(ZeroId), "{name}");
        let no_person = store.assign_resident_person_key(KEY, nil, hash(1), UNREAD);
        assert_eq!(no_person, Err(ZeroId), "{name}");
        let unread = store.assign_resident_person_key(KEY, PERSON, hash(1), read);
        assert_eq!(unread, Err(TimeNotRead), "{name}");
        assert_eq!(snapshot(&*store)?, (None, None), "{name}");

        assigned(&mut *store)?;
        let before = snapshot(&*store)?;
        let refused = [
            // The same id, another key of the person and the same material.
            (KEY, entity(0x44), hash(2), Conflict),
            ([2; 16], PERSON, hash(2), PersonHasKey),
            ([2; 16], entity(0x44), hash(1), Conflict),
        ];
        for (key_id, person, material, error) in refused {
            let answered = store.assign_resident_person_key(key_id, person, material, UNREAD);
            assert_eq!(answered, Err(error), "{name}");
            assert_eq!(snapshot(&*store)?, before, "{name}");
            assert_eq!(store.resident_key([2; 16])?, None, "{name}");
        }
    }
    Ok(())
}

#[test]
fn a_person_whose_key_waits_to_be_destroyed_gets_no_second_key() -> TestResult {
    for (name, mut store) in stores()? {
        assigned(&mut *store)?;
        store.begin_resident_person_key_destruction(KEY, logged(hash(9)))?;
        let before = snapshot(&*store)?;
        let second = store.assign_resident_person_key([2; 16], PERSON, hash(2), UNREAD);
        assert_eq!(second, Err(PersonHasKey), "{name}");
        assert_eq!(snapshot(&*store)?, before, "{name}");
        assert_eq!(store.resident_key([2; 16])?, None, "{name}");
        store.finish_resident_person_key_destruction(KEY)?;
        let second = store.assign_resident_person_key([2; 16], PERSON, hash(2), UNREAD);
        assert_eq!(second, Ok(2), "{name}");
    }
    Ok(())
}

#[test]
fn a_destruction_takes_both_through_both_states_and_a_replay_changes_nothing() -> TestResult {
    for (name, mut store) in stores()? {
        assigned(&mut *store)?;
        let early = store.finish_resident_person_key_destruction(KEY);
        assert_eq!(early, Err(NoDestructionReason), "{name}");
        // An erasure that the store doesn't hold covers no key.
        let erasure = ResidentPersonDestructionV1::Erasure {
            request: ErasureReferenceV1::from_digest([6; 32]),
            authorization: hash(9),
        };
        let unknown = store.begin_resident_person_key_destruction(KEY, erasure);
        assert_eq!(unknown, Err(NoDestructionReason), "{name}");

        store.begin_resident_person_key_destruction(KEY, logged(hash(9)))?;
        let reason = Some(ResidentDestructionReasonV1::LogEntry(hash(9)));
        let pending = ResidentKeyRowV1 {
            reason,
            ..row(1, DestructionPending)
        };
        assert_eq!(store.resident_key(KEY)?, Some(pending), "{name}");
        let waiting = ResidentPersonRecordStateV1::DestructionPending(hash(9));
        assert_eq!(listed(&*store)?, [listing(1, waiting)], "{name}");
        let before = snapshot(&*store)?;
        store.begin_resident_person_key_destruction(KEY, logged(hash(9)))?;
        assert_eq!(snapshot(&*store)?, before, "{name}");
        let other = store.begin_resident_person_key_destruction(KEY, logged(hash(8)));
        assert_eq!(other, Err(Conflict), "{name}");
        // The same authorization under another reason.
        let other = store.begin_resident_person_key_destruction(KEY, erasure);
        assert_eq!(other, Err(Conflict), "{name}");

        store.finish_resident_person_key_destruction(KEY)?;
        let destroyed = ResidentKeyRowV1 {
            reason,
            ..row(1, Destroyed)
        };
        assert_eq!(store.resident_key(KEY)?, Some(destroyed), "{name}");
        assert!(destroyed_under(&*store, 1, hash(1), hash(9))?, "{name}");
        let before = snapshot(&*store)?;
        store.finish_resident_person_key_destruction(KEY)?;
        store.begin_resident_person_key_destruction(KEY, logged(hash(9)))?;
        // A key that was destroyed on purpose is not lost.
        let lost = store.record_resident_person_key_lost(KEY);
        assert_eq!(lost, Err(BackwardState), "{name}");
        // Its person may have rows under a later key.
        let keyless = store.tombstone_resident_person_revisions(KEY);
        assert_eq!(keyless, Err(BackwardState), "{name}");
        assert_eq!(snapshot(&*store)?, before, "{name}");
        let gone = listing(1, ResidentPersonRecordStateV1::Destroyed);
        assert_eq!(listed(&*store)?, [gone], "{name}");
        // The row stays as long as its registry record.
        assert_eq!(
            store.erase_resident_key(KEY),
            Err(NeedsKeyRegistry),
            "{name}"
        );
        assert_eq!(snapshot(&*store)?, before, "{name}");
    }
    Ok(())
}

#[test]
fn a_person_method_takes_only_a_person_key_and_the_others_take_none() -> TestResult {
    for (name, mut store) in stores()? {
        let destruction = logged(hash(9));
        let begun = store.begin_resident_person_key_destruction(KEY, destruction);
        assert_eq!(begun, Err(NotFound), "{name}");
        let finished = store.finish_resident_person_key_destruction(KEY);
        assert_eq!(finished, Err(NotFound), "{name}");
        let lost = store.record_resident_person_key_lost(KEY);
        assert_eq!(lost, Err(NotFound), "{name}");
        let keyless = store.tombstone_resident_person_revisions(KEY);
        assert_eq!(keyless, Err(NotFound), "{name}");

        let speech = ResidentKeyAssignmentV1::RoomSpeech { room: entity(50) };
        store.assign_resident_key([3; 16], speech, false, UNREAD)?;
        let begun = store.begin_resident_person_key_destruction([3; 16], destruction);
        assert_eq!(begun, Err(NotPersonKey), "{name}");
        let finished = store.finish_resident_person_key_destruction([3; 16]);
        assert_eq!(finished, Err(NotPersonKey), "{name}");
        let lost = store.record_resident_person_key_lost([3; 16]);
        assert_eq!(lost, Err(NotPersonKey), "{name}");
        let keyless = store.tombstone_resident_person_revisions([3; 16]);
        assert_eq!(keyless, Err(NotPersonKey), "{name}");
        // Only a person key is destroyed for a log entry.
        let reason = ResidentDestructionReasonV1::LogEntry(hash(9));
        let room = store.begin_resident_key_destruction([3; 16], reason);
        assert_eq!(room, Err(NoDestructionReason), "{name}");

        assigned(&mut *store)?;
        let before = snapshot(&*store)?;
        let refused = Err(NeedsKeyRegistry);
        assert_eq!(store.begin_resident_key_destruction(KEY, reason), refused);
        assert_eq!(store.finish_resident_key_destruction(KEY), refused);
        assert_eq!(store.record_resident_key_lost(KEY), refused);
        assert_eq!(snapshot(&*store)?, before, "{name}");
    }
    Ok(())
}

#[test]
fn a_lost_key_goes_through_both_steps_under_the_published_digest() -> TestResult {
    let digest = Hash::from_bytes(hex(LOST_KEY_DIGEST)?);
    assert_eq!(resident_lost_key_authorization(KEY, PERSON, 1), digest);
    for (name, mut store) in stores()? {
        assigned(&mut *store)?;
        store.record_resident_person_key_lost(KEY)?;
        let lost = ResidentKeyRowV1 {
            lost: true,
            ..row(1, Destroyed)
        };
        assert_eq!(store.resident_key(KEY)?, Some(lost), "{name}");
        assert!(destroyed_under(&*store, 1, hash(1), digest)?, "{name}");
        let before = snapshot(&*store)?;
        store.record_resident_person_key_lost(KEY)?;
        store.finish_resident_person_key_destruction(KEY)?;
        assert_eq!(snapshot(&*store)?, before, "{name}");
        // It was destroyed without a reason.
        let begun = store.begin_resident_person_key_destruction(KEY, logged(hash(9)));
        assert_eq!(begun, Err(BackwardState), "{name}");
    }
    Ok(())
}

#[test]
fn a_named_key_has_the_published_digest_also_after_starting_again() -> TestResult {
    let digest = Hash::from_bytes(hex(LOG_ENTRY_DIGEST)?);
    let authorization = |number| -> TestResult<Hash> {
        Ok(resident_log_entry_authorization(&naming(number)?).ok_or("no digest")?)
    };
    assert_eq!(authorization(3)?, digest);
    let directory = tempdir()?;
    let path = directory.path().join("store.sqlite");
    let memory: Box<dyn Store> = Box::new(MemoryStore::new());
    let sqlite: Box<dyn Store> = Box::new(open(&path)?);
    for (name, mut store) in [("memory", memory), ("sqlite", sqlite)] {
        assigned(&mut *store)?;
        store.begin_resident_person_key_destruction(KEY, logged(authorization(3)?))?;
        let before = snapshot(&*store)?;
        // Starting again writes the entry under a new number.
        store.begin_resident_person_key_destruction(KEY, logged(authorization(1)?))?;
        assert_eq!(snapshot(&*store)?, before, "{name}");
        store.finish_resident_person_key_destruction(KEY)?;
        assert!(destroyed_under(&*store, 1, hash(1), digest)?, "{name}");
    }
    let reopened = open(&path)?;
    assert!(destroyed_under(&reopened, 1, hash(1), digest)?);
    let gone = listing(1, ResidentPersonRecordStateV1::Destroyed);
    assert_eq!(listed(&reopened)?, [gone]);
    Ok(())
}

#[test]
fn a_lost_key_that_is_pending_keeps_its_authorization() -> TestResult {
    for (name, mut store) in stores()? {
        assigned(&mut *store)?;
        store.begin_resident_person_key_destruction(KEY, logged(hash(9)))?;
        store.record_resident_person_key_lost(KEY)?;
        let lost = ResidentKeyRowV1 {
            lost: true,
            reason: Some(ResidentDestructionReasonV1::LogEntry(hash(9))),
            ..row(1, Destroyed)
        };
        assert_eq!(store.resident_key(KEY)?, Some(lost), "{name}");
        assert!(destroyed_under(&*store, 1, hash(1), hash(9))?, "{name}");
    }
    Ok(())
}

#[test]
fn two_epochs_of_one_person_each_have_their_own_row_and_record() -> TestResult {
    for (name, mut store) in stores()? {
        assigned(&mut *store)?;
        store.record_resident_person_key_lost(KEY)?;
        let second = store.assign_resident_person_key([2; 16], PERSON, hash(2), UNREAD);
        assert_eq!(second, Ok(2), "{name}");
        let next = ResidentKeyRowV1 {
            key_id: [2; 16],
            ..row(2, Active)
        };
        assert_eq!(store.resident_key([2; 16])?, Some(next), "{name}");
        let records = [
            listing(1, ResidentPersonRecordStateV1::Destroyed),
            listing(2, ResidentPersonRecordStateV1::Active),
        ];
        assert_eq!(listed(&*store)?, records, "{name}");
        // Each is compared with its own record.
        store.finish_resident_person_key_destruction(KEY)?;
        store.begin_resident_person_key_destruction([2; 16], logged(hash(9)))?;
        store.finish_resident_person_key_destruction([2; 16])?;
        assert!(destroyed_under(&*store, 2, hash(2), hash(9))?, "{name}");
        let third = store.assign_resident_person_key([3; 16], PERSON, hash(3), UNREAD);
        assert_eq!(third, Ok(3), "{name}");
    }
    Ok(())
}

/// Expects every change of the person key to find the store damaged.
fn assert_damaged(store: &mut dyn Store, name: &str) -> TestResult {
    let before = snapshot(store)?;
    let begun = store.begin_resident_person_key_destruction(KEY, logged(hash(5)));
    assert_eq!(begun, Err(Damaged), "{name}");
    let finished = store.finish_resident_person_key_destruction(KEY);
    assert_eq!(finished, Err(Damaged), "{name}");
    let lost = store.record_resident_person_key_lost(KEY);
    assert_eq!(lost, Err(Damaged), "{name}");
    assert_eq!(snapshot(store)?, before, "{name}");
    Ok(())
}

#[test]
fn a_record_in_another_state_than_its_row_is_damage() -> TestResult {
    for (name, mut store) in stores()? {
        assigned(&mut *store)?;
        let request = KeyDestructionRequestV1::new(identity(PERSON, 1)?, hash(1), hash(5));
        let mut behind = registry(&*store)?;
        behind.begin_key_destruction(request)?;
        store.save_key_registry(&behind)?;
        assert_damaged(&mut *store, name)?;
        behind.complete_key_destruction(request, deletion_receipt(&request))?;
        store.save_key_registry(&behind)?;
        assert_damaged(&mut *store, name)?;
    }
    Ok(())
}

#[test]
fn every_record_of_the_role_is_listed_also_without_a_row() -> TestResult {
    for (name, mut store) in stores()? {
        let mut registry = KeyRegistryStateV1::default();
        let nameless = OwnerIdV1::new("another-owner")?;
        let encryption = KeyRoleV1::SubjectDataEncryption;
        let signing = KeyRoleV1::SubjectAttributionSigning;
        for registration in [
            KeyRegistrationV1::new(identity(PERSON, 1)?, hash(1), None),
            KeyRegistrationV1::new(KeyIdentityV1::new(nameless, encryption, 4), hash(2), None),
            KeyRegistrationV1::new(
                KeyIdentityV1::new(owner(PERSON)?, signing, 1),
                hash(3),
                Some(PublicKey::from_bytes([4; 32])),
            ),
        ] {
            registry.register_key(registration)?;
        }
        store.save_key_registry(&registry)?;
        let mut records = listed(&*store)?;
        records.sort_by_key(|record| record.epoch);
        let odd = ResidentPersonRecordV1 {
            person: None,
            epoch: 4,
            state: ResidentPersonRecordStateV1::Active,
        };
        let live = listing(1, ResidentPersonRecordStateV1::Active);
        assert_eq!(records, [live, odd], "{name}");
    }
    Ok(())
}

/// What each port method needs before it, and what it does.
type Step = fn(&mut dyn Store) -> Result<(), ResidentKeyStoreErrorV1>;

const ASSIGN: Step = |store| assigned(store).map(drop);
const BEGIN: Step = |store| store.begin_resident_person_key_destruction(KEY, logged(hash(9)));
const FINISH: Step = |store| store.finish_resident_person_key_destruction(KEY);
const LOST: Step = |store| store.record_resident_person_key_lost(KEY).map(drop);

const METHODS: [(&str, &[Step], Step); 4] = [
    ("assign", &[], ASSIGN),
    ("begin", &[ASSIGN], BEGIN),
    ("finish", &[ASSIGN, BEGIN], FINISH),
    ("lost", &[ASSIGN], LOST),
];

/// Triggers that make one statement of a method fail.
fn faults(database: &Connection, method: &str) -> TestResult<Vec<String>> {
    let trigger = |table: &str, condition: &str| {
        ["INSERT", "UPDATE"]
            .map(|change| {
                format!(
                    "CREATE TRIGGER deny_{change} AFTER {change} ON {table} {condition}
                     BEGIN SELECT RAISE(ABORT, 'denied'); END;"
                )
            })
            .concat()
    };
    let mut faults = vec![
        trigger("resident_records", "WHEN NEW.kind = 0"),
        trigger("key_registry", ""),
    ];
    if method == "lost" {
        // The second registry write, which follows the row's.
        let row: String = database.query_row(
            "SELECT hex(record) FROM resident_records WHERE kind = 0",
            [],
            |found| found.get(0),
        )?;
        let changed = format!(
            "WHEN EXISTS (SELECT 1 FROM resident_records WHERE kind = 0 AND record <> X'{row}')"
        );
        faults.push(trigger("key_registry", &changed));
    }
    Ok(faults)
}

#[test]
fn a_failure_at_each_statement_leaves_neither_the_row_nor_the_record() -> TestResult {
    for (name, prepare, act) in METHODS {
        let directory = tempdir()?;
        let path = directory.path().join("store.sqlite");
        let mut store = open(&path)?;
        for step in prepare {
            step(&mut store)?;
        }
        let database = Connection::open(&path)?;
        let before = snapshot(&store)?;
        // A fault's text holds the stored row, so only its position is said.
        for (position, fault) in faults(&database, name)?.into_iter().enumerate() {
            database.execute_batch(&fault)?;
            assert_eq!(act(&mut store), Err(Unavailable), "{name}: {position}");
            database.execute_batch("DROP TRIGGER deny_INSERT; DROP TRIGGER deny_UPDATE;")?;
            assert_eq!(snapshot(&store)?, before, "{name}: {position}");
        }
        assert_eq!(act(&mut store), Ok(()), "{name}");
        assert_ne!(snapshot(&store)?, before, "{name}");
    }
    Ok(())
}

#[test]
fn a_refused_registry_write_keeps_no_row() -> TestResult {
    for (method, prepare, act) in METHODS {
        for (name, mut store) in stores()? {
            for step in prepare {
                step(&mut *store)?;
            }
            let before = snapshot(&*store)?;
            store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new()))?;
            assert_eq!(act(&mut *store), Err(Unavailable), "{name}: {method}");
            assert_eq!(snapshot(&*store)?, before, "{name}: {method}");
        }
    }
    Ok(())
}

#[test]
fn a_row_without_a_record_or_an_unreadable_registry_is_refused() -> TestResult {
    let cases = [
        ("DELETE FROM key_registry", Damaged, Ok(Vec::new())),
        (
            "UPDATE key_registry SET state_cbor = X'ff'",
            Damaged,
            Err(Damaged),
        ),
        ("DROP TABLE key_registry", Unavailable, Err(Unavailable)),
    ];
    for (change, refused, records) in cases {
        let directory = tempdir()?;
        let path = directory.path().join("store.sqlite");
        let mut store = open(&path)?;
        assigned(&mut store)?;
        Connection::open(&path)?.execute_batch(change)?;
        let begun = store.begin_resident_person_key_destruction(KEY, logged(hash(9)));
        assert_eq!(begun, Err(refused), "{change}");
        assert_eq!(
            store.finish_resident_person_key_destruction(KEY),
            Err(refused)
        );
        assert_eq!(store.record_resident_person_key_lost(KEY), Err(refused));
        assert_eq!(
            store.tombstone_resident_person_revisions(KEY),
            Err(refused),
            "{change}"
        );
        assert_eq!(store.resident_key(KEY)?, Some(row(1, Active)), "{change}");
        assert_eq!(listed(&store), records, "{change}");
        // A registry that can't be read takes no new key.
        if records.is_err() {
            let second = store.assign_resident_person_key([2; 16], PERSON, hash(2), UNREAD);
            assert_eq!(second, Err(refused), "{change}");
        }
    }
    Ok(())
}

#[test]
fn a_time_that_cannot_be_read_takes_no_new_key() -> TestResult {
    // The record kinds of the highest time and of the freeze times are 2 and 3.
    for damaged in [
        "INSERT INTO resident_records (kind, record_key, record) VALUES (2, X'', X'ff')",
        "INSERT INTO resident_records (kind, record_key, record) VALUES (3, zeroblob(32), X'ff')",
    ] {
        let directory = tempdir()?;
        let path = directory.path().join("store.sqlite");
        let mut store = open(&path)?;
        Connection::open(&path)?.execute_batch(damaged)?;
        assert_eq!(assigned(&mut store), Err(Damaged), "{damaged}");
        assert_eq!(snapshot(&store)?, (None, None), "{damaged}");
    }
    Ok(())
}

#[test]
fn a_person_key_row_that_cannot_be_read_is_damage() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("store.sqlite");
    let mut store = open(&path)?;
    assigned(&mut store)?;
    Connection::open(&path)?
        .execute_batch("UPDATE resident_records SET record = X'ff' WHERE kind = 0")?;
    let begun = store.begin_resident_person_key_destruction(KEY, logged(hash(9)));
    assert_eq!(begun, Err(Damaged));
    assert_eq!(
        store.finish_resident_person_key_destruction(KEY),
        Err(Damaged)
    );
    assert_eq!(store.record_resident_person_key_lost(KEY), Err(Damaged));
    assert_eq!(store.tombstone_resident_person_revisions(KEY), Err(Damaged));
    Ok(())
}
