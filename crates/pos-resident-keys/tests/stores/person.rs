//! Person keys from the ready key to the registry record, through real starts
//! and real erasures.

use pos_core::{deletion_receipt, KeyDestructionRequestV1};
use pos_crypto::resident::authorization::{
    resident_log_entry_authorization, resident_lost_key_authorization,
};
use pos_crypto::subject_key::subject_owner_id;
use pos_resident_keys::ResidentNewFileV1;

use super::*;

on_both!(
    a_named_person_key_is_destroyed_with_its_record_at_the_next_start,
    a_pending_person_key_is_finished_under_its_authorization_at_the_next_start,
    an_erasure_destroys_a_person_key_and_the_next_epoch_follows,
    a_registry_that_differs_from_the_rows_stops_the_start,
    starting_again_records_a_lost_person_key_and_never_a_destroyed_one,
);

const PERSON: EntityId = entity(1);

/// The authorization of an erasure's step.
const STEP: Hash = Hash::from_bytes([9; 32]);

/// The file key of a host that starts again without its key file.
const NEW_KEY: [u8; 32] = [0x44; 32];

/// A started town that keeps ready person keys.
fn town<D: Database>() -> TestResult<Town<D>> {
    let mut town = Town::<D>::create(None)?;
    town.holder = None;
    let mut config = town.config();
    config.roles.push(ResidentRoleV1::PersonData);
    town.holder = Some(ResidentKeyHolder::open(config, file_key())?);
    town.start()?;
    town.holder()?.make_keys()?;
    Ok(town)
}

/// The fingerprint that the tests register for a key.
fn material(key_id: [u8; 16]) -> Hash {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(&key_id);
    Hash::from_bytes(bytes)
}

fn identity(epoch: u64) -> TestResult<KeyIdentityV1> {
    let owner = subject_owner_id(PERSON)?;
    let owner = pos_core::OwnerIdV1::new(owner)?;
    let role = KeyRoleV1::SubjectDataEncryption;
    Ok(KeyIdentityV1::new(owner, role, epoch))
}

/// Assigns a ready person key, in the order of an assignment.
fn assign<D: Database>(town: &mut Town<D>) -> TestResult<([u8; 16], u64)> {
    assign_to(town, PERSON)
}

fn assign_to<D: Database>(town: &mut Town<D>, person: EntityId) -> TestResult<([u8; 16], u64)> {
    let key_id = town.take(ResidentRoleV1::PersonData)?;
    let seen = town.data.highest_time()?;
    let epoch =
        town.data
            .port()
            .assign_resident_person_key(key_id, person, material(key_id), seen)?;
    town.holder()?.mark_handed_out(key_id)?;
    Ok((key_id, epoch))
}

/// Whether the record of an epoch was destroyed under `authorization`.
fn destroyed_under<D: Database>(
    town: &Town<D>,
    (key_id, epoch): ([u8; 16], u64),
    authorization: Hash,
) -> TestResult<bool> {
    let identity = identity(epoch)?;
    let request = KeyDestructionRequestV1::new(identity, material(key_id), authorization);
    let registry = town.data.port().load_key_registry()?.ok_or("no registry")?;
    Ok(registry
        .tombstone(identity)
        .is_some_and(|tombstone| tombstone.deletion_receipt == deletion_receipt(&request)))
}

/// Freezes an erasure of the person and writes its log entry for `key_id`.
fn logged_erasure<D: Database>(town: &mut Town<D>, key_id: [u8; 16]) -> TestResult<Erasure> {
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.freeze(&erasure)?;
    let time = town.data.frozen_time(&erasure)?;
    town.destroy(erasure.deletion(&[key_id]), time)?;
    Ok(erasure)
}

fn a_named_person_key_is_destroyed_with_its_record_at_the_next_start<D: Database>() -> TestResult {
    let mut town = town::<D>()?;
    let (key_id, epoch) = assign(&mut town)?;
    // The entry is in the file and the process ends before the row changes.
    let erasure = logged_erasure(&mut town, key_id)?;
    town.crash()?;
    let log = town.holder()?.facts().log;
    let entry = log
        .iter()
        .map(|fact| &fact.entry)
        .find(|entry| entry.deletion == erasure.deletion(&[key_id]))
        .ok_or("no entry")?;
    let digest = resident_log_entry_authorization(entry).ok_or("no digest")?;

    let plan = town.start()?;
    let action = ResidentRegistryActionV1 {
        key_id,
        lost: false,
        log_entry: Some(digest),
    };
    assert_eq!(plan.with_registry, [action]);
    let row = town.data.row(key_id)?;
    assert_eq!(row.state, ResidentKeyStateV1::Destroyed);
    assert_eq!(
        row.reason,
        Some(ResidentDestructionReasonV1::LogEntry(digest))
    );
    assert!(destroyed_under(&town, (key_id, epoch), digest)?);
    assert!(!town.holds(key_id)?);
    town.crash()?;
    assert_eq!(town.start()?.with_registry, []);
    Ok(())
}

fn a_pending_person_key_is_finished_under_its_authorization_at_the_next_start<D: Database>(
) -> TestResult {
    let mut town = town::<D>()?;
    let (key_id, epoch) = assign(&mut town)?;
    let erasure = logged_erasure(&mut town, key_id)?;
    let destruction = ResidentPersonDestructionV1::Erasure {
        request: erasure.request(),
        authorization: STEP,
    };
    // The process ends between the two registry transactions.
    town.data
        .port()
        .begin_resident_person_key_destruction(key_id, destruction)?;
    town.crash()?;
    let plan = town.start()?;
    let action = ResidentRegistryActionV1 {
        key_id,
        lost: false,
        log_entry: None,
    };
    assert_eq!(plan.with_registry, [action]);
    assert_eq!(town.data.state(key_id)?, ResidentKeyStateV1::Destroyed);
    assert!(destroyed_under(&town, (key_id, epoch), STEP)?);
    Ok(())
}

fn an_erasure_destroys_a_person_key_and_the_next_epoch_follows<D: Database>() -> TestResult {
    let mut town = town::<D>()?;
    let (key_id, epoch) = assign(&mut town)?;
    let before = town.data.highest_time()?;
    let erasure = Erasure::private(PERSON, 1)?;
    town.data.freeze(&erasure)?;
    let other = Erasure::private(entity(2), 2)?;
    town.data.freeze(&other)?;
    let under = |request, authorization| ResidentPersonDestructionV1::Erasure {
        request,
        authorization,
    };
    let begin = |town: &Town<D>, destruction| {
        town.data
            .port()
            .begin_resident_person_key_destruction(key_id, destruction)
    };
    let uncovered = begin(&town, under(other.request(), STEP));
    assert_eq!(uncovered, Err(ResidentKeyStoreErrorV1::NoDestructionReason));
    assert_eq!(begin(&town, under(erasure.request(), STEP)), Ok(()));
    assert_eq!(begin(&town, under(erasure.request(), STEP)), Ok(()));
    let conflict = Err(ResidentKeyStoreErrorV1::Conflict);
    let other_step = under(erasure.request(), Hash::from_bytes([8; 32]));
    assert_eq!(begin(&town, other_step), conflict);
    let logged = ResidentPersonDestructionV1::LogEntry(STEP);
    assert_eq!(begin(&town, logged), conflict);

    // No key is assigned from before the erasure.
    let spare = town.take(ResidentRoleV1::PersonData)?;
    let early = town
        .data
        .port()
        .assign_resident_person_key(spare, PERSON, material(spare), before);
    assert_eq!(early, Err(ResidentKeyStoreErrorV1::ErasedSince));

    // The start writes the entry that is missing and finishes both under the
    // stored authorization.
    town.crash()?;
    assert!(!town.logged()?.contains(&erasure.deletion(&[key_id])));
    let action = ResidentRegistryActionV1 {
        key_id,
        lost: false,
        log_entry: None,
    };
    assert_eq!(town.start()?.with_registry, [action]);
    assert!(town.logged()?.contains(&erasure.deletion(&[key_id])));
    assert!(!town.holds(key_id)?);
    assert!(destroyed_under(&town, (key_id, epoch), STEP)?);
    let (next, epoch) = assign(&mut town)?;
    assert_eq!(epoch, 2);
    town.crash()?;
    assert_eq!(town.start()?.with_registry, []);
    assert!(town.holds(next)?);
    Ok(())
}

fn a_registry_that_differs_from_the_rows_stops_the_start<D: Database>() -> TestResult {
    let damaged = Some(ResidentStartRefusalV1::ResidentStoreDamaged);
    // The registry begins a destruction that the row doesn't know.
    let mut pending = town::<D>()?;
    let (key_id, epoch) = assign(&mut pending)?;
    assert_eq!(pending.check()?.err(), None);
    let request = KeyDestructionRequestV1::new(identity(epoch)?, material(key_id), STEP);
    let mut behind = pending
        .data
        .port()
        .load_key_registry()?
        .ok_or("no registry")?;
    behind.begin_key_destruction(request)?;
    pending.data.port().save_key_registry(&behind)?;
    assert_eq!(pending.check()?.err(), damaged);

    // A record without its row.
    let mut unknown = town::<D>()?;
    let mut registry = KeyRegistryStateV1::default();
    registry.register_key(KeyRegistrationV1::new(identity(1)?, STEP, None))?;
    unknown.data.port().save_key_registry(&registry)?;
    assert_eq!(unknown.check()?.err(), damaged);
    Ok(())
}

fn starting_again_records_a_lost_person_key_and_never_a_destroyed_one<D: Database>() -> TestResult {
    let mut town = town::<D>()?;
    let (erased, _) = assign(&mut town)?;
    logged_erasure(&mut town, erased)?;
    town.crash()?;
    town.start()?;
    assert_eq!(town.data.state(erased)?, ResidentKeyStateV1::Destroyed);
    let (lost, epoch) = assign(&mut town)?;
    let (pending, _) = assign_to(&mut town, entity(3))?;
    let destruction = ResidentPersonDestructionV1::LogEntry(STEP);
    town.data
        .port()
        .begin_resident_person_key_destruction(pending, destruction)?;

    // The disk with the key file failed.
    town.holder = None;
    fs::remove_file(town.key_path())?;
    let given = ResidentNewFileV1 {
        new_file_key: &NEW_KEY,
        present_file_key: Some(&FILE_KEY),
        recovery: None,
    };
    let now = town.tick();
    let facts = town.data.facts()?;
    let mut config = town.config();
    config.roles.push(ResidentRoleV1::PersonData);
    let (holder, started) =
        ResidentKeyHolder::start_again_without_old_file(config, &given, false, &facts, now)?;
    town.holder = Some(holder);
    let action = ResidentRegistryActionV1 {
        key_id: lost,
        lost: true,
        log_entry: None,
    };
    assert_eq!(started.with_registry, [action]);
    assert!(started.lost.is_empty());
    let refused = Some(ResidentStartRefusalV1::KeysLost(1));
    assert_eq!(town.check()?.err(), refused);
    town.data.change_registry(&action)?;
    assert!(town.data.row(lost)?.lost);
    let digest = resident_lost_key_authorization(lost, PERSON, epoch);
    assert!(destroyed_under(&town, (lost, epoch), digest)?);

    // The pending key is finished under the authorization it has.
    let plan = town.start()?;
    let waiting = ResidentRegistryActionV1 {
        key_id: pending,
        lost: false,
        log_entry: None,
    };
    assert_eq!(plan.with_registry, [waiting]);
    assert_eq!(town.data.state(pending)?, ResidentKeyStateV1::Destroyed);

    // The destroyed rows aren't listed again, and an active person key that
    // is in the file stays.
    town.holder()?.make_keys()?;
    let (kept, _) = assign_to(&mut town, entity(4))?;
    let facts = town.data.facts()?;
    let now = town.tick();
    let again = town.holder()?.start_again(&facts, 0, now)?;
    assert_eq!(again.with_registry, []);
    assert!(again.lost.is_empty());
    let plan = town.start()?;
    assert_eq!(plan.with_registry, []);
    assert!(plan.file.actions.destroy.is_empty() && plan.store.destroyed.is_empty());
    assert!(plan.store.lost.is_empty());
    assert!(town.holds(kept)?);
    assert_eq!(town.data.state(kept)?, ResidentKeyStateV1::Active);
    Ok(())
}
