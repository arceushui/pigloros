//! The erasure step of a person key on both adapters: its row and registry
//! record begun for a frozen erasure, and destroyed with its owner result.

use pos_core::{
    deletion_receipt, Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1, KeyRoleV1,
    LocalOwnerEffectV1, LocalOwnerResultBindingV1, OwnerIdV1, PreparedLocalOwnerEffectV1,
    ResidentKeyRowV1, ResidentPersonDestructionV1, ResidentPersonErasurePortV1,
    ResidentPersonErasureStepV1, ResidentPersonKeyRemovalV1, ResidentPersonRecordStateV1,
};
use pos_crypto::subject_key::subject_owner_id;

use super::*;

const KEY: [u8; 16] = [0x7a; 16];
const PERSON: u8 = 0x66;
const AUTHORIZATION: Hash = Hash::from_bytes([9; 32]);
const MATERIAL: Hash = Hash::from_bytes([1; 32]);

trait PersonStore: Store + ResidentPersonErasurePortV1 + EventStore {}

impl<T: Store + ResidentPersonErasurePortV1 + EventStore> PersonStore for T {}

type Shared<S> = Rc<RefCell<S>>;

fn role_identity(
    person: u8,
    role: KeyRoleV1,
    epoch: u64,
) -> Result<KeyIdentityV1, Box<dyn std::error::Error>> {
    let owner = OwnerIdV1::new(subject_owner_id(entity(person))?)?;
    Ok(KeyIdentityV1::new(owner, role, epoch))
}

fn identity(person: u8, epoch: u64) -> Result<KeyIdentityV1, Box<dyn std::error::Error>> {
    role_identity(person, KeyRoleV1::SubjectDataEncryption, epoch)
}

/// A store whose person has one key, assigned before any freeze.
fn assigned<S: PersonStore>(mut store: S) -> Result<Shared<S>, ResidentKeyStoreErrorV1> {
    store.assign_resident_person_key(KEY, entity(PERSON), MATERIAL, micros(0))?;
    Ok(Rc::new(RefCell::new(store)))
}

fn row<S: PersonStore>(store: &Shared<S>) -> Result<ResidentKeyRowV1, Box<dyn std::error::Error>> {
    Ok(store.borrow().resident_key(KEY)?.ok_or("no row")?)
}

/// The state of the key's row and of its record.
fn states<S: PersonStore>(
    store: &Shared<S>,
) -> Result<(ResidentKeyStateV1, ResidentPersonRecordStateV1), Box<dyn std::error::Error>> {
    let records = facts(store)?.person_records;
    let record = records.first().ok_or("no record")?;
    Ok((row(store)?.state, record.state))
}

fn begin<S: PersonStore>(
    store: &Shared<S>,
    identity: KeyIdentityV1,
    local: &Local,
    authorization: Hash,
) -> Result<ResidentPersonErasureStepV1, ResidentKeyStoreErrorV1> {
    let request = local.record.reference();
    store
        .borrow_mut()
        .begin_resident_person_erasure(identity, request, authorization)
}

/// Commit the tombstone of `destruction` with an owner result of `command`.
fn commit<S: PersonStore>(
    store: &Shared<S>,
    destruction: KeyDestructionRequestV1,
    command: u8,
) -> Result<(), ErasureErrorV1> {
    let effect = LocalOwnerEffectV1::KeyTombstone {
        request: Box::new(destruction),
        deletion_receipt: deletion_receipt(&destruction),
    };
    let binding = LocalOwnerResultBindingV1 {
        request: reference(command),
        attempt: reference(command),
        obligation: reference(command),
        command: reference(command),
        owner_ref: reference(command),
        error: None,
    };
    PreparedLocalOwnerEffectV1::new(effect, binding)
        .and_then(|prepared| store.borrow_mut().commit_local_owner_effect(prepared))
        .map(drop)
}

fn check_both_change_together<S: PersonStore>(store: S, clock: &SetClock) -> TestResult {
    let store = assigned(store)?;
    let identity = identity(PERSON, 1)?;
    assert_eq!(
        store.borrow().resident_person_key(identity)?,
        Some(row(&store)?)
    );
    let local = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    let step = begin(&store, identity, &local, AUTHORIZATION)?;
    let destruction = KeyDestructionRequestV1::new(identity, MATERIAL, AUTHORIZATION);
    assert_eq!(
        step,
        ResidentPersonErasureStepV1 {
            removal: ResidentPersonKeyRemovalV1 {
                key_id: KEY,
                person: entity(PERSON),
                erasure: Some((local.identity, micros(10))),
            },
            destruction,
        }
    );
    let pending = (
        ResidentKeyStateV1::DestructionPending,
        ResidentPersonRecordStateV1::DestructionPending(AUTHORIZATION),
    );
    assert_eq!(states(&store)?, pending);
    // A repeat answers the same and changes nothing.
    assert_eq!(begin(&store, identity, &local, AUTHORIZATION)?, step);
    assert_eq!(states(&store)?, pending);
    commit(&store, destruction, 1)?;
    let destroyed = (
        ResidentKeyStateV1::Destroyed,
        ResidentPersonRecordStateV1::Destroyed,
    );
    assert_eq!(states(&store)?, destroyed);
    let registry = store.borrow().load_key_registry()?.ok_or("no registry")?;
    let tombstone = registry.tombstone(identity).ok_or("no tombstone")?;
    assert_eq!(tombstone.deletion_receipt, deletion_receipt(&destruction));
    assert_eq!(
        begin(&store, identity, &local, AUTHORIZATION),
        Err(ResidentKeyStoreErrorV1::BackwardState)
    );
    assert_eq!(states(&store)?, destroyed);
    Ok(())
}

#[test]
fn the_step_begins_the_row_and_record_and_the_commit_destroys_both() -> TestResult {
    on_both!(check_both_change_together)
}

fn check_only_its_own_row<S: PersonStore>(store: S, clock: &SetClock) -> TestResult {
    let store = assigned(store)?;
    let local = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    let community = role_identity(PERSON, KeyRoleV1::CommunityArtifactEncryption, 1)?;
    for other in [identity(PERSON, 2)?, identity(0x44, 1)?, community] {
        assert_eq!(store.borrow().resident_person_key(other)?, None);
        assert_eq!(
            begin(&store, other, &local, AUTHORIZATION),
            Err(ResidentKeyStoreErrorV1::NotFound)
        );
    }
    // A key without a person key row is destroyed as before.
    let other = identity(0x44, 1)?;
    let destruction = KeyDestructionRequestV1::new(other, Hash::from_bytes([2; 32]), AUTHORIZATION);
    let mut registry = store.borrow().load_key_registry()?.ok_or("no registry")?;
    registry.register_key(KeyRegistrationV1::new(
        other,
        Hash::from_bytes([2; 32]),
        None,
    ))?;
    store.borrow_mut().save_key_registry(&registry)?;
    store
        .borrow_mut()
        .begin_key_registry_destruction(destruction)?;
    commit(&store, destruction, 2)?;
    assert_eq!(row(&store)?.state, ResidentKeyStateV1::Active);
    Ok(())
}

#[test]
fn only_the_row_of_that_identity_is_the_persons_key() -> TestResult {
    on_both!(check_only_its_own_row)
}

fn check_an_erasure_that_does_not_cover<S: PersonStore>(store: S, clock: &SetClock) -> TestResult {
    let store = assigned(store)?;
    let identity = identity(PERSON, 1)?;
    clock.set(10);
    let another = private(0x44, 1)?;
    frozen(&store, &another)?;
    let consented = local(PERSON, 2, ResidentErasureClassV1::ConsentedSharedData)?;
    frozen(&store, &consented)?;
    let unfrozen = private(PERSON, 3)?;
    submitted(&store, &unfrozen)?;
    for erasure in [&another, &consented, &unfrozen] {
        assert_eq!(
            begin(&store, identity, erasure, AUTHORIZATION),
            Err(ResidentKeyStoreErrorV1::NoDestructionReason)
        );
    }
    let active = (
        ResidentKeyStateV1::Active,
        ResidentPersonRecordStateV1::Active,
    );
    assert_eq!(states(&store)?, active);
    Ok(())
}

#[test]
fn an_erasure_that_does_not_cover_the_key_begins_nothing() -> TestResult {
    on_both!(check_an_erasure_that_does_not_cover)
}

fn check_a_pending_key_keeps_its_authorization<S: PersonStore>(
    store: S,
    clock: &SetClock,
) -> TestResult {
    let store = assigned(store)?;
    let identity = identity(PERSON, 1)?;
    let first = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &first)?;
    let begun = begin(&store, identity, &first, AUTHORIZATION)?;
    let second = private(PERSON, 2)?;
    clock.set(20);
    frozen(&store, &second)?;
    let other = Hash::from_bytes([8; 32]);
    for erasure in [&first, &second] {
        assert_eq!(begin(&store, identity, erasure, other)?, begun);
    }
    assert_eq!(
        row(&store)?.reason,
        Some(ResidentDestructionReasonV1::Erasure(
            first.record.reference()
        ))
    );
    Ok(())
}

#[test]
fn a_pending_key_is_finished_under_the_authorization_it_has() -> TestResult {
    on_both!(check_a_pending_key_keeps_its_authorization)
}

/// A key that a start made pending names no erasure: the log already names it.
fn check_a_key_pending_from_the_log<S: PersonStore>(store: S, clock: &SetClock) -> TestResult {
    let store = assigned(store)?;
    let identity = identity(PERSON, 1)?;
    let entry = Hash::from_bytes([5; 32]);
    let logged = ResidentPersonDestructionV1::LogEntry(entry);
    store
        .borrow_mut()
        .begin_resident_person_key_destruction(KEY, logged)?;
    let local = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    let step = begin(&store, identity, &local, AUTHORIZATION)?;
    assert_eq!(step.removal.erasure, None);
    assert_eq!(
        step.destruction,
        KeyDestructionRequestV1::new(identity, MATERIAL, entry)
    );
    Ok(())
}

#[test]
fn a_key_pending_from_the_log_names_no_erasure() -> TestResult {
    on_both!(check_a_key_pending_from_the_log)
}

/// A second transaction that fails writes neither the row nor the record, and
/// an erasure whose freeze time is damaged begins nothing.
#[test]
fn a_failed_commit_and_a_damaged_freeze_time_change_nothing() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let clock = SetClock::default();
    let store = assigned(SqliteStore::open_with_clock(path, Box::new(clock.clone()))?)?;
    let identity = identity(PERSON, 1)?;
    let local = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    let step = begin(&store, identity, &local, AUTHORIZATION)?;
    let pending = (
        ResidentKeyStateV1::DestructionPending,
        ResidentPersonRecordStateV1::DestructionPending(AUTHORIZATION),
    );
    let database = rusqlite::Connection::open(path)?;
    database.execute_batch(
        "CREATE TRIGGER deny_row BEFORE UPDATE ON resident_records
         BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    assert_eq!(
        commit(&store, step.destruction, 1),
        Err(ErasureErrorV1::KeyDestructionFailed)
    );
    database.execute_batch("DROP TRIGGER deny_row")?;
    assert_eq!(states(&store)?, pending);
    // Kind 3 holds the freeze times.
    database.execute_batch("DELETE FROM resident_records WHERE kind = 3")?;
    assert_eq!(
        begin(&store, identity, &local, AUTHORIZATION),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    assert_eq!(row(&store)?.state, ResidentKeyStateV1::DestructionPending);
    commit(&store, step.destruction, 1)?;
    assert_eq!(row(&store)?.state, ResidentKeyStateV1::Destroyed);
    Ok(())
}

/// An erasure whose freeze time is damaged begins no person key.
#[test]
fn a_damaged_freeze_time_begins_no_person_key() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let clock = SetClock::default();
    let store = assigned(SqliteStore::open_with_clock(path, Box::new(clock.clone()))?)?;
    let local = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    // Kind 3 holds the freeze times.
    rusqlite::Connection::open(path)?
        .execute_batch("UPDATE resident_records SET record = X'ff' WHERE kind = 3")?;
    let erasure = ResidentPersonDestructionV1::Erasure {
        request: local.record.reference(),
        authorization: AUTHORIZATION,
    };
    let answered = store
        .borrow_mut()
        .begin_resident_person_key_destruction(KEY, erasure);
    assert_eq!(answered, Err(ResidentKeyStoreErrorV1::Damaged));
    let active = (
        ResidentKeyStateV1::Active,
        ResidentPersonRecordStateV1::Active,
    );
    let registry = store.borrow().load_key_registry()?.ok_or("no registry")?;
    assert_eq!(row(&store)?.state, active.0);
    assert_eq!(registry.pending_destruction_requests().count(), 0);
    Ok(())
}

fn refused<T>(answered: &Result<T, pos_core::CoreError>) -> bool {
    matches!(
        answered,
        Err(pos_core::CoreError::Storage(message))
            if message == "a person key is destroyed only together with its row"
    )
}

/// The registry port changes no record of a person key that has a row, and
/// destroys another key as before.
fn check_the_record_never_changes_alone<S: PersonStore>(store: S, clock: &SetClock) -> TestResult {
    let store = assigned(store)?;
    let person = identity(PERSON, 1)?;
    let destruction = KeyDestructionRequestV1::new(person, MATERIAL, AUTHORIZATION);
    let receipt = deletion_receipt(&destruction);
    let change_alone = || {
        let mut store = store.borrow_mut();
        let begun = store.begin_key_registry_destruction(destruction);
        let completed = store.complete_key_registry_destruction(destruction, receipt);
        refused(&begun) && refused(&completed)
    };
    assert!(change_alone());
    let active = (
        ResidentKeyStateV1::Active,
        ResidentPersonRecordStateV1::Active,
    );
    assert_eq!(states(&store)?, active);
    let local = private(PERSON, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    begin(&store, person, &local, AUTHORIZATION)?;
    assert!(change_alone());
    let pending = (
        ResidentKeyStateV1::DestructionPending,
        ResidentPersonRecordStateV1::DestructionPending(AUTHORIZATION),
    );
    assert_eq!(states(&store)?, pending);
    let other = identity(0x44, 1)?;
    let material = Hash::from_bytes([2; 32]);
    let destruction = KeyDestructionRequestV1::new(other, material, AUTHORIZATION);
    let mut registry = store.borrow().load_key_registry()?.ok_or("no registry")?;
    registry.register_key(KeyRegistrationV1::new(other, material, None))?;
    let mut store = store.borrow_mut();
    store.save_key_registry(&registry)?;
    store.begin_key_registry_destruction(destruction)?;
    let receipt = deletion_receipt(&destruction);
    let (_, registry) = store.complete_key_registry_destruction(destruction, receipt)?;
    assert!(registry.tombstone(other).is_some());
    Ok(())
}

#[test]
fn the_registry_port_changes_no_person_record_alone() -> TestResult {
    on_both!(check_the_record_never_changes_alone)
}

/// A damaged row, and a pending key whose registry record is gone, begin
/// nothing.
#[test]
fn a_damaged_row_or_a_missing_record_begins_no_erasure() -> TestResult {
    let damages = [
        // Kind 0 holds the key rows.
        "UPDATE resident_records SET record = X'ff' WHERE kind = 0",
        "DELETE FROM key_registry",
    ];
    for (position, damage) in damages.into_iter().enumerate() {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let path = path.to_str().ok_or("non-UTF-8 path")?;
        let clock = SetClock::default();
        let store = assigned(SqliteStore::open_with_clock(path, Box::new(clock.clone()))?)?;
        let identity = identity(PERSON, 1)?;
        let local = private(PERSON, 1)?;
        clock.set(10);
        frozen(&store, &local)?;
        begin(&store, identity, &local, AUTHORIZATION)?;
        rusqlite::Connection::open(path)?.execute_batch(damage)?;
        assert_eq!(
            begin(&store, identity, &local, AUTHORIZATION),
            Err(ResidentKeyStoreErrorV1::Damaged),
            "damage {position}"
        );
    }
    Ok(())
}
