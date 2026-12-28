//! The rules of person keys, whose rows change together with their records in
//! the key registry.
//!
//! An adapter keeps the row and the registry of one method in one transaction.
//! A row and its record have to be in the same state, or the store is damaged.

use pos_core::{
    deletion_receipt, ensure_resident_id_v1, CoreError, EntityId, ErasureReferenceV1, EventStore,
    ExportSealDraftV1, ExportSealErrorV1, GatewayRevisionDraftV1, GatewayRevisionErrorV1, GatewayRevisionStateV1, Hash,
    KeyDestructionBeginOutcomeV1, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, PersonRowKeyV1, ResidentDestructionReasonV1,
    ResidentErasureIdentityV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1,
    ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentPersonDestructionV1,
    ResidentPersonErasureStepV1, ResidentPersonKeyRemovalV1, ResidentPersonRecordStateV1,
    ResidentPersonRecordV1, WallTime,
};
use pos_crypto::person_record::PersonRowV1;
use pos_crypto::resident::authorization::resident_lost_key_authorization;
use pos_crypto::subject_key::{parse_subject_owner_id, subject_owner_id};

use super::{
    covers, ensure_not_erased_since, ensure_unused_id, key_row, key_rows, save, stored_erasure,
    Outcome, ResidentHostV1, ResidentRecordsV1, KEY,
};

const ROLE: KeyRoleV1 = KeyRoleV1::SubjectDataEncryption;

/// The key registry inside the transaction of one port write.
pub(crate) trait ResidentRegistryV1 {
    fn registry(&self) -> Outcome<KeyRegistryStateV1>;
    /// Write `next`, which has to be an allowed replacement of the registry.
    fn replace_registry(&mut self, next: &KeyRegistryStateV1) -> Outcome<()>;
}

/// The error of a registry read or write that failed.
pub(crate) const fn registry_failure(error: &CoreError) -> ResidentKeyStoreErrorV1 {
    match error {
        CoreError::Serialization(_) => ResidentKeyStoreErrorV1::Damaged,
        _ => ResidentKeyStoreErrorV1::Unavailable,
    }
}

/// The store's key registry, which is empty until a key is registered.
pub(crate) fn stored_registry(store: &impl EventStore) -> Outcome<KeyRegistryStateV1> {
    store
        .load_key_registry()
        .map(Option::unwrap_or_default)
        .map_err(|error| registry_failure(&error))
}

fn owner(person: EntityId) -> Outcome<OwnerIdV1> {
    subject_owner_id(person)
        .ok()
        .and_then(|owner| OwnerIdV1::new(owner).ok())
        .ok_or(ResidentKeyStoreErrorV1::ZeroId)
}

/// The state of a registry record and the fingerprint of its key.
fn record(
    registry: &KeyRegistryStateV1,
    identity: KeyIdentityV1,
) -> Option<(ResidentPersonRecordStateV1, Hash)> {
    if let Some(tombstone) = registry.tombstone(identity) {
        let material = tombstone.destroyed_material_digest;
        return Some((ResidentPersonRecordStateV1::Destroyed, material));
    }
    let state = registry
        .pending_destruction_requests()
        .find(|request| request.identity == identity)
        .map_or(ResidentPersonRecordStateV1::Active, |request| {
            ResidentPersonRecordStateV1::DestructionPending(request.authorization_digest)
        });
    registry
        .key_record(identity)
        .and_then(|record| record.private_material_digest)
        .map(|material| (state, material))
}

/// A person key whose row and registry record agree.
struct PersonKey {
    row: ResidentKeyRowV1,
    person: EntityId,
    epoch: u64,
    identity: KeyIdentityV1,
    state: ResidentPersonRecordStateV1,
    material: Hash,
}

impl PersonKey {
    const fn request(&self, authorization: Hash) -> KeyDestructionRequestV1 {
        KeyDestructionRequestV1::new(self.identity, self.material, authorization)
    }

    const fn row_in(&self, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
        ResidentKeyRowV1 { state, ..self.row }
    }
}

fn person_key(
    records: &impl ResidentRecordsV1,
    registry: &KeyRegistryStateV1,
    key_id: [u8; 16],
) -> Outcome<PersonKey> {
    let row = key_row(records, key_id)?.ok_or(ResidentKeyStoreErrorV1::NotFound)?;
    let ResidentKeyAssignmentV1::PersonData { person, epoch } = row.assignment else {
        return Err(ResidentKeyStoreErrorV1::NotPersonKey);
    };
    owner(person).and_then(|owner| {
        let identity = KeyIdentityV1::new(owner, ROLE, epoch);
        record(registry, identity)
            .filter(|(state, _)| state.key_state() == row.state)
            .ok_or(ResidentKeyStoreErrorV1::Damaged)
            .map(|(state, material)| PersonKey {
                row,
                person,
                epoch,
                identity,
                state,
                material,
            })
    })
}

pub(crate) fn assign(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    registry: &mut impl ResidentRegistryV1,
    key_id: [u8; 16],
    person: EntityId,
    (material_digest, highest_time_read): (Hash, WallTime),
) -> Outcome<u64> {
    ensure_resident_id_v1(key_id)?;
    let owner = owner(person)?;
    ensure_unused_id(records, key_id)?;
    ensure_not_erased_since(records, host, Some(person), highest_time_read)?;
    let mut next = registry.registry()?;
    // A key that waits to be destroyed is still the person's key.
    let unfinished = next.key_records().any(|found| {
        let identity = found.identity;
        identity.owner_id == owner && identity.role == ROLE && next.tombstone(identity).is_none()
    });
    if unfinished {
        return Err(ResidentKeyStoreErrorV1::PersonHasKey);
    }
    let epoch = next
        .highest_epoch(&owner, ROLE)
        .unwrap_or_default()
        .saturating_add(1);
    let identity = KeyIdentityV1::new(owner, ROLE, epoch);
    next.register_key(KeyRegistrationV1::new(identity, material_digest, None))
        .ok()
        .ok_or(ResidentKeyStoreErrorV1::Conflict)?;
    let row = ResidentKeyRowV1 {
        key_id,
        assignment: ResidentKeyAssignmentV1::PersonData { person, epoch },
        kept_out_of_copy: false,
        state: ResidentKeyStateV1::Active,
        lost: false,
        reason: None,
        highest_time_read,
    };
    save(records, KEY, &key_id, &row)?;
    registry.replace_registry(&next).map(|()| epoch)
}

pub(crate) fn begin_destruction(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    registry: &mut impl ResidentRegistryV1,
    key_id: [u8; 16],
    destruction: ResidentPersonDestructionV1,
) -> Outcome<()> {
    let mut next = registry.registry()?;
    let key = person_key(records, &next, key_id)?;
    let reason = destruction.reason();
    match key.row.reason {
        Some(noted) if noted != reason => return Err(ResidentKeyStoreErrorV1::Conflict),
        Some(_) => {}
        None if key.row.state == ResidentKeyStateV1::Destroyed => {
            return Err(ResidentKeyStoreErrorV1::BackwardState)
        }
        // The store can't read the deletion log, so only an erasure is checked.
        None => {
            if matches!(destruction, ResidentPersonDestructionV1::Erasure { .. }) {
                covers(records, host, &key.row, reason).and_then(|covered| {
                    covered
                        .then_some(())
                        .ok_or(ResidentKeyStoreErrorV1::NoDestructionReason)
                })?;
            }
        }
    }
    let outcome = next
        .begin_key_destruction(key.request(destruction.authorization()))
        .ok()
        .ok_or(ResidentKeyStoreErrorV1::Conflict)?;
    if outcome != KeyDestructionBeginOutcomeV1::Started {
        return Ok(());
    }
    let pending = ResidentKeyRowV1 {
        reason: Some(reason),
        ..key.row_in(ResidentKeyStateV1::DestructionPending)
    };
    save(records, KEY, &key_id, &pending)?;
    registry.replace_registry(&next)
}

/// Take a pending record to its tombstone and write `row` with it.
fn complete(
    records: &mut impl ResidentRecordsV1,
    registry: &mut impl ResidentRegistryV1,
    mut next: KeyRegistryStateV1,
    request: KeyDestructionRequestV1,
    row: ResidentKeyRowV1,
) -> Outcome<()> {
    next.complete_key_destruction(request, deletion_receipt(&request))
        .ok()
        .ok_or(ResidentKeyStoreErrorV1::Damaged)
        .and_then(|_| save(records, KEY, &row.key_id, &row))
        .and_then(|()| registry.replace_registry(&next))
}

pub(crate) fn finish_destruction(
    records: &mut impl ResidentRecordsV1,
    registry: &mut impl ResidentRegistryV1,
    key_id: [u8; 16],
) -> Outcome<()> {
    let next = registry.registry()?;
    let key = person_key(records, &next, key_id)?;
    match key.state {
        ResidentPersonRecordStateV1::Active => Err(ResidentKeyStoreErrorV1::NoDestructionReason),
        ResidentPersonRecordStateV1::Destroyed => Ok(()),
        ResidentPersonRecordStateV1::DestructionPending(authorization) => {
            let row = key.row_in(ResidentKeyStateV1::Destroyed);
            complete(records, registry, next, key.request(authorization), row)
        }
    }
}

/// The person of the person key `key_id`, whose revision rows no key opens. A
/// destroyed key is refused, as the person's rows may be under a later one.
pub(crate) fn keyless_person(
    records: &impl ResidentRecordsV1,
    registry: &impl ResidentRegistryV1,
    key_id: [u8; 16],
) -> Outcome<EntityId> {
    registry
        .registry()
        .and_then(|registry| person_key(records, &registry, key_id))
        .and_then(|key| {
            (key.row.state != ResidentKeyStateV1::Destroyed)
                .then_some(key.person)
                .ok_or(ResidentKeyStoreErrorV1::BackwardState)
        })
}

/// Record a person key as lost, and answer the person whose rows no key
/// opens now; none for a repeat.
pub(crate) fn record_lost(
    records: &mut impl ResidentRecordsV1,
    registry: &mut impl ResidentRegistryV1,
    key_id: [u8; 16],
) -> Outcome<Option<EntityId>> {
    let mut next = registry.registry()?;
    let key = person_key(records, &next, key_id)?;
    if key.row.lost {
        return Ok(None);
    }
    let authorization = match key.state {
        ResidentPersonRecordStateV1::Destroyed => {
            return Err(ResidentKeyStoreErrorV1::BackwardState)
        }
        // A record that is already pending keeps the authorization it has.
        ResidentPersonRecordStateV1::DestructionPending(authorization) => authorization,
        ResidentPersonRecordStateV1::Active => {
            // The registry takes a tombstone only for a record that it has
            // stored as pending.
            let authorization = resident_lost_key_authorization(key_id, key.person, key.epoch);
            next.begin_key_destruction(key.request(authorization))
                .ok()
                .ok_or(ResidentKeyStoreErrorV1::Damaged)
                .and_then(|_| registry.replace_registry(&next))?;
            authorization
        }
    };
    let row = ResidentKeyRowV1 {
        lost: true,
        ..key.row_in(ResidentKeyStateV1::Destroyed)
    };
    complete(records, registry, next, key.request(authorization), row).map(|()| Some(key.person))
}

/// Refuses a new revision unless its content is the `PersonRowV1` of its
/// draft under an active person key of its subject.
///
/// A named `parent` has to be a row under that same key.
pub(crate) fn ensure_sealed_revision(
    registry: &KeyRegistryStateV1,
    draft: &GatewayRevisionDraftV1,
    parent: Option<&GatewayRevisionStateV1>,
) -> Result<(), GatewayRevisionErrorV1> {
    PersonRowV1::from_bytes(draft.content())
        .ok()
        .filter(|row| row.person_id() == draft.subject() && row.revision() == draft.key().into())
        .ok_or(GatewayRevisionErrorV1::InvalidRecord)
        .and_then(|row| {
            ensure_active_key(registry, draft.subject(), row.epoch())?;
            let stale = matches!(
                parent,
                Some(GatewayRevisionStateV1::Present(record))
                    if !PersonRowV1::from_bytes(record.content())
                        .is_ok_and(|parent| parent.epoch() == row.epoch())
            );
            (!stale)
                .then_some(())
                .ok_or(GatewayRevisionErrorV1::ParentUnavailable)
        })
}

/// Refuses a new export seal unless its content is the `PersonRowV1` of its
/// draft under an active person key of its subject.
pub(crate) fn ensure_sealed_export_seal(
    registry: &KeyRegistryStateV1,
    draft: &ExportSealDraftV1,
) -> Result<(), ExportSealErrorV1> {
    let named = PersonRowKeyV1::ExportSeal(draft.seal_id());
    PersonRowV1::from_bytes(draft.content())
        .ok()
        .filter(|row| row.person_id() == draft.subject() && row.revision() == named)
        .ok_or(ExportSealErrorV1::InvalidRecord)
        .and_then(|row| {
            ensure_active_key(registry, draft.subject(), row.epoch()).map_err(Into::into)
        })
}

fn ensure_active_key(
    registry: &KeyRegistryStateV1,
    person: EntityId,
    epoch: u64,
) -> Result<(), GatewayRevisionErrorV1> {
    let state = owner(person)
        .ok()
        .and_then(|owner| record(registry, KeyIdentityV1::new(owner, ROLE, epoch)));
    matches!(state, Some((ResidentPersonRecordStateV1::Active, _)))
        .then_some(())
        .ok_or(GatewayRevisionErrorV1::PersonKeyNotActive)
}

/// The row of the person key that is registered as `identity`.
pub(crate) fn row_of(
    records: &impl ResidentRecordsV1,
    identity: KeyIdentityV1,
) -> Outcome<Option<ResidentKeyRowV1>> {
    if identity.role != ROLE {
        return Ok(None);
    }
    let subject = parse_subject_owner_id(identity.owner_id.as_str()).ok();
    key_rows(records).map(|rows| {
        rows.into_iter().find(|row| {
            matches!(
                row.assignment,
                ResidentKeyAssignmentV1::PersonData { person, epoch }
                    if Some(person) == subject && epoch == identity.epoch
            )
        })
    })
}

/// Whether the person key of `person` at `epoch` has an active row and an
/// active registry record.
pub(crate) fn has_active_person_key(
    records: &impl ResidentRecordsV1,
    registry: &KeyRegistryStateV1,
    person: EntityId,
    epoch: u64,
) -> Outcome<bool> {
    owner(person).and_then(|owner| {
        let identity = KeyIdentityV1::new(owner, ROLE, epoch);
        let registered = matches!(
            record(registry, identity),
            Some((ResidentPersonRecordStateV1::Active, _))
        );
        row_of(records, identity)
            .map(|row| registered && row.is_some_and(|row| row.state == ResidentKeyStateV1::Active))
    })
}

/// Refuses a change of the record alone for a person key that has a row.
pub(crate) fn ensure_no_row(
    records: &impl ResidentRecordsV1,
    identity: KeyIdentityV1,
) -> Result<(), CoreError> {
    match row_of(records, identity) {
        Ok(None) => Ok(()),
        _ => Err(CoreError::Storage(
            "a person key is destroyed only together with its row".to_owned(),
        )),
    }
}

/// The erasure that a person key's reason names, with the time of its freeze.
fn reason_erasure(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    reason: Option<ResidentDestructionReasonV1>,
) -> Outcome<Option<(ResidentErasureIdentityV1, WallTime)>> {
    match reason {
        Some(ResidentDestructionReasonV1::Erasure(request)) => {
            stored_erasure(records, host, request)
                .and_then(|stored| {
                    stored
                        .and_then(|stored| stored.time.map(|time| (stored.identity, time)))
                        .ok_or(ResidentKeyStoreErrorV1::Damaged)
                })
                .map(Some)
        }
        _ => Ok(None),
    }
}

pub(crate) fn begin_erasure(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    registry: &mut impl ResidentRegistryV1,
    identity: KeyIdentityV1,
    request: ErasureReferenceV1,
    authorization: Hash,
) -> Outcome<ResidentPersonErasureStepV1> {
    let row = row_of(records, identity)?.ok_or(ResidentKeyStoreErrorV1::NotFound)?;
    let destruction = ResidentPersonDestructionV1::Erasure {
        request,
        authorization,
    };
    // A key that is already pending, after an attempt pinned to a revoked
    // bundle, a removal that did not fit the log or a start, is not begun
    // again: it is finished under the authorization that its record has.
    if row.state == ResidentKeyStateV1::Active {
        begin_destruction(records, host, registry, row.key_id, destruction)?;
    }
    let key = registry
        .registry()
        .and_then(|next| person_key(records, &next, row.key_id))?;
    let ResidentPersonRecordStateV1::DestructionPending(held) = key.state else {
        return Err(ResidentKeyStoreErrorV1::BackwardState);
    };
    reason_erasure(records, host, key.row.reason).map(|erasure| ResidentPersonErasureStepV1 {
        removal: ResidentPersonKeyRemovalV1 {
            key_id: row.key_id,
            person: key.person,
            erasure,
        },
        destruction: key.request(held),
    })
}

/// Record the row of the person key that is registered as `identity`, if the
/// store has one, as destroyed, beside the tombstone of its record.
pub(crate) fn complete_row(
    records: &mut impl ResidentRecordsV1,
    identity: KeyIdentityV1,
) -> Outcome<()> {
    row_of(records, identity).and_then(|row| {
        row.map_or(Ok(()), |row| {
            let destroyed = ResidentKeyRowV1 {
                state: ResidentKeyStateV1::Destroyed,
                ..row
            };
            save(records, KEY, &destroyed.key_id, &destroyed)
        })
    })
}

/// The registry record of each person key, which only the Gateway's holder
/// compares with its rows.
pub(crate) fn records(
    host: &impl ResidentHostV1,
    holder: ResidentHolderV1,
) -> Outcome<Vec<ResidentPersonRecordV1>> {
    if holder != ResidentHolderV1::Gateway {
        return Ok(Vec::new());
    }
    let registry = stored_registry(host)?;
    Ok(registry
        .key_records()
        .filter(|found| found.identity.role == ROLE)
        .filter_map(|found| {
            let identity = found.identity;
            record(&registry, identity).map(|(state, _)| ResidentPersonRecordV1 {
                person: parse_subject_owner_id(identity.owner_id.as_str()).ok(),
                epoch: identity.epoch,
                state,
            })
        })
        .collect())
}
