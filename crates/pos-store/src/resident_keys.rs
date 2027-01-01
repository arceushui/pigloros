//! The rules of the resident key store port, over the records that each
//! adapter keeps.
//!
//! An adapter keeps one record per `(kind, key)` pair and runs each port
//! method as one transaction. All rules are here, so both adapters behave
//! alike.

// Public module reachability keeps the crate-only items of the person key rules
// compatible with both visibility lints.
#[doc(hidden)]
pub mod person;

use std::collections::{BTreeMap, BTreeSet};

use pos_core::{
    ensure_resident_id_v1, ensure_standalone_resident_role_v1, local_erasure_id_v1,
    AuthorityPersistenceErrorV1, AuthorityPersistencePortV1, ConsentRevokedV1, CoreError, EntityId,
    ErasureErrorV1, ErasureLifecycleV1, ErasurePersistencePortV1, ErasureReferenceV1,
    ErasureRequestV1, ErasureScopeV1, Event, EventDraft, EventStore, Hash,
    LocalErasureAuthorizationV1, LocalErasureIdempotencyV1, PreparedErasureCasV1,
    ResidentDestructionReasonV1, ResidentEndCauseV1, ResidentEndedGrantV1, ResidentErasureClassV1,
    ResidentErasureIdentityV1, ResidentFileNoteV1, ResidentGrantRefV1, ResidentGrantStandingV1,
    ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1,
    ResidentKeyStoreErrorV1, ResidentLogGrantV1, ResidentLoggedErasureV1, ResidentNotedFileV1,
    ResidentRecordV1, ResidentRepeatNoteV1, ResidentRepeatV1, ResidentRetentionEndV1,
    ResidentRoleV1, ResidentStartActionsV1, ResidentStartFactsV1, ResidentStartQueryV1,
    ResidentStoredErasureV1, ResidentWithdrawnV1, StoredErasureManifestV1, TimelineId, WallTime,
    EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};

/// Key rows, by key id.
pub(crate) const KEY: u8 = 0;
/// Each holder's noted files, the last noted one first, by holder code.
const FILES: u8 = 1;
/// The highest time, under the empty key.
pub(crate) const HIGHEST_TIME: u8 = 2;
/// Freeze times, by request digest.
const FREEZE_TIME: u8 = 3;
/// Ended `remember` grants, by grant.
const GRANT_ENDING: u8 = 4;
/// Ends of room retention, by room.
const RETENTION_ENDING: u8 = 5;
/// Logged erasures, by request digest.
const LOGGED_ERASURE: u8 = 6;
/// Logged grants, by grant.
const LOGGED_GRANT: u8 = 7;
/// Withdrawn permissions, by grant.
const WITHDRAWN: u8 = 8;
/// Erasures to be repeated, by request digest.
const REPEAT: u8 = 9;
/// Key ids whose rows are erased, so none is accepted again.
const ERASED_KEY: u8 = 10;
/// The key id last assigned for a grant, by grant.
pub(crate) const GRANT_KEY: u8 = 11;

/// The last time that a clock reading counts: the end of the year 9999.
const LAST_READING: WallTime = WallTime::from_micros(253_402_300_799_999_999);

type Outcome<T> = Result<T, ResidentKeyStoreErrorV1>;

/// The records of one adapter.
pub(crate) trait ResidentRecordsV1 {
    fn value(&self, kind: u8, key: &[u8]) -> Outcome<Option<Vec<u8>>>;
    /// Every key and value of `kind`, ascending by key.
    fn entries(&self, kind: u8) -> Outcome<Vec<(Vec<u8>, Vec<u8>)>>;
    fn put(&mut self, kind: u8, key: &[u8], value: &[u8]) -> Outcome<()>;
    fn remove(&mut self, kind: u8, key: &[u8]) -> Outcome<()>;
}

/// What the rules read from a store besides its resident records.
pub(crate) trait ResidentHostV1:
    ErasurePersistencePortV1 + AuthorityPersistencePortV1 + EventStore
{
    /// Every stored erasure request with its manifest, ascending by request.
    fn erasure_manifests(&self) -> Outcome<Vec<(ErasureReferenceV1, StoredErasureManifestV1)>>;
    /// Every Event of a Timeline, outside the erasure fence.
    fn timeline_events(&self, timeline: TimelineId) -> Result<Vec<Event>, CoreError>;
}

/// Decode a record that is all of `bytes`.
fn decode<T: ResidentRecordV1>(bytes: &[u8]) -> Outcome<T> {
    let mut rest = bytes;
    ciborium::from_reader(&mut rest)
        .ok()
        .filter(|_: &T| rest.is_empty())
        .ok_or(ResidentKeyStoreErrorV1::Damaged)
}

fn load<T: ResidentRecordV1>(
    records: &impl ResidentRecordsV1,
    kind: u8,
    key: &[u8],
) -> Outcome<Option<T>> {
    records
        .value(kind, key)
        .and_then(|value| value.as_deref().map(decode).transpose())
}

fn load_all<T: ResidentRecordV1>(records: &impl ResidentRecordsV1, kind: u8) -> Outcome<Vec<T>> {
    records
        .entries(kind)
        .and_then(|entries| entries.iter().map(|(_, value)| decode(value)).collect())
}

/// A stored key row, whose key id has to be the key of its record.
fn keyed_row(key: &[u8], value: &[u8]) -> Outcome<ResidentKeyRowV1> {
    decode::<ResidentKeyRowV1>(value).and_then(|row| {
        (row.key_id == key)
            .then_some(row)
            .ok_or(ResidentKeyStoreErrorV1::Damaged)
    })
}

fn key_row(
    records: &impl ResidentRecordsV1,
    key_id: [u8; 16],
) -> Outcome<Option<ResidentKeyRowV1>> {
    records
        .value(KEY, &key_id)
        .and_then(|value| value.map(|value| keyed_row(&key_id, &value)).transpose())
}

/// The row of `person`'s data key: of `epoch`, or without one of the person's
/// highest epoch.
pub(crate) fn person_row(
    records: &impl ResidentRecordsV1,
    person: EntityId,
    epoch: Option<u64>,
) -> Outcome<Option<ResidentKeyRowV1>> {
    key_rows(records).map(|rows| {
        rows.into_iter()
            .filter_map(|row| match row.assignment {
                ResidentKeyAssignmentV1::PersonData {
                    person: of,
                    epoch: at,
                } if of == person && epoch.is_none_or(|wanted| wanted == at) => Some((at, row)),
                _ => None,
            })
            .max_by_key(|(at, _)| *at)
            .map(|(_, row)| row)
    })
}

/// The highest data key epoch of every person that has a key row.
pub(crate) fn person_epochs(records: &impl ResidentRecordsV1) -> Outcome<BTreeMap<EntityId, u64>> {
    key_rows(records).map(|rows| {
        let epochs = rows.into_iter().filter_map(|row| match row.assignment {
            ResidentKeyAssignmentV1::PersonData { person, epoch } => Some((person, epoch)),
            _ => None,
        });
        // Ascending, so each person keeps their highest epoch.
        epochs.collect::<BTreeSet<_>>().into_iter().collect()
    })
}

/// Every key row, ascending by key id.
fn key_rows(records: &impl ResidentRecordsV1) -> Outcome<Vec<ResidentKeyRowV1>> {
    records.entries(KEY).and_then(|entries| {
        entries
            .iter()
            .map(|(key, value)| keyed_row(key, value))
            .collect()
    })
}

fn save<T: ResidentRecordV1>(
    records: &mut impl ResidentRecordsV1,
    kind: u8,
    key: &[u8],
    record: &T,
) -> Outcome<()> {
    let mut bytes = Vec::new();
    ciborium::into_writer(record, &mut bytes)
        .ok()
        .ok_or(ResidentKeyStoreErrorV1::Unavailable)
        .and_then(|()| records.put(kind, key, &bytes))
}

fn has(records: &impl ResidentRecordsV1, kind: u8, key: &[u8]) -> Outcome<bool> {
    records.value(kind, key).map(|value| value.is_some())
}

fn grant_key(grant: ResidentGrantRefV1) -> Vec<u8> {
    [
        grant.timeline.inner().to_bytes(),
        grant.event.inner().to_bytes(),
    ]
    .concat()
}

/// Whether the key last assigned for `grant` has a row that is not destroyed.
fn has_live_key(records: &impl ResidentRecordsV1, grant: ResidentGrantRefV1) -> Outcome<bool> {
    let Some(latest) = records.value(GRANT_KEY, &grant_key(grant))? else {
        return Ok(false);
    };
    let key_id = <[u8; 16]>::try_from(latest)
        .ok()
        .ok_or(ResidentKeyStoreErrorV1::Damaged)?;
    key_row(records, key_id)
        .map(|row| row.is_some_and(|row| row.state != ResidentKeyStateV1::Destroyed))
}

/// A key id is accepted once, also after its row is erased.
fn ensure_unused_id(records: &impl ResidentRecordsV1, key_id: [u8; 16]) -> Outcome<()> {
    has(records, KEY, &key_id)
        .and_then(|used| has(records, ERASED_KEY, &key_id).map(|erased| used || erased))
        .and_then(|used| {
            (!used)
                .then_some(())
                .ok_or(ResidentKeyStoreErrorV1::Conflict)
        })
}

/// Refuses a time that the store has not reached, and a person erased after it.
fn ensure_not_erased_since(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    person: Option<EntityId>,
    highest_time_read: WallTime,
) -> Outcome<()> {
    if highest_time_read > highest_time(records)? {
        return Err(ResidentKeyStoreErrorV1::TimeNotRead);
    }
    if erased_since(records, host, person, highest_time_read)? {
        return Err(ResidentKeyStoreErrorV1::ErasedSince);
    }
    Ok(())
}

/// Whether a row that is not destroyed has this assignment.
fn is_assigned(
    records: &impl ResidentRecordsV1,
    assignment: ResidentKeyAssignmentV1,
) -> Outcome<bool> {
    key_rows(records).map(|rows| {
        rows.iter()
            .any(|row| row.assignment == assignment && row.state != ResidentKeyStateV1::Destroyed)
    })
}

/// Refuses a room whose retention has ended, and a second provenance key of a
/// room while the first is not destroyed.
fn ensure_room_takes(
    records: &impl ResidentRecordsV1,
    assignment: ResidentKeyAssignmentV1,
) -> Outcome<()> {
    let room_ended = assignment.room().map_or(Ok(false), |room| {
        has(records, RETENTION_ENDING, &room.inner().to_bytes())
    })?;
    if room_ended {
        return Err(ResidentKeyStoreErrorV1::RetentionEnded);
    }
    if assignment.role() == ResidentRoleV1::Provenance && is_assigned(records, assignment)? {
        return Err(ResidentKeyStoreErrorV1::RoomHasKey);
    }
    Ok(())
}

pub(crate) fn assign(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    key_id: [u8; 16],
    assignment: ResidentKeyAssignmentV1,
    (kept_out_of_copy, highest_time_read): (bool, WallTime),
) -> Outcome<()> {
    ensure_resident_id_v1(key_id)?;
    ensure_standalone_resident_role_v1(assignment.role())?;
    ensure_unused_id(records, key_id)?;
    ensure_room_takes(records, assignment)?;
    if let Some((grant, _)) = assignment.grant() {
        if has(records, GRANT_ENDING, &grant_key(grant))? {
            return Err(ResidentKeyStoreErrorV1::GrantEnded);
        }
        if has_live_key(records, grant)? {
            return Err(ResidentKeyStoreErrorV1::GrantHasKey);
        }
    }
    ensure_not_erased_since(records, host, assignment.person(), highest_time_read)?;
    let row = ResidentKeyRowV1 {
        key_id,
        assignment,
        kept_out_of_copy,
        state: ResidentKeyStateV1::Active,
        lost: false,
        reason: None,
        highest_time_read,
    };
    save(records, KEY, &key_id, &row)?;
    assignment.grant().map_or(Ok(()), |(grant, _)| {
        records.put(GRANT_KEY, &grant_key(grant), &key_id)
    })
}

/// The row of a key that the port may change on its own.
fn standalone_row(records: &impl ResidentRecordsV1, key_id: [u8; 16]) -> Outcome<ResidentKeyRowV1> {
    let row = key_row(records, key_id)?.ok_or(ResidentKeyStoreErrorV1::NotFound)?;
    ensure_standalone_resident_role_v1(row.assignment.role()).map(|()| row)
}

fn destroy(records: &mut impl ResidentRecordsV1, row: ResidentKeyRowV1) -> Outcome<()> {
    let destroyed = ResidentKeyRowV1 {
        state: ResidentKeyStateV1::Destroyed,
        ..row
    };
    save(records, KEY, &row.key_id, &destroyed)
}

/// Whether `erasure` is of the private data of `person` and froze above
/// `time`. One without a time did neither.
fn erases_after(
    erasure: &ResidentStoredErasureV1,
    person: Option<EntityId>,
    time: WallTime,
) -> bool {
    erasure.identity.class == ResidentErasureClassV1::PrivateSubjectData
        && person == Some(erasure.identity.person)
        && erasure.time.is_some_and(|frozen| frozen > time)
}

/// Whether the store holds an erasure of the private data of `person` that
/// froze above `time`. Only the requests with a time above it are read.
fn erased_since(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    person: Option<EntityId>,
    time: WallTime,
) -> Outcome<bool> {
    if person.is_none() {
        return Ok(false);
    }
    for (key, value) in records.entries(FREEZE_TIME)? {
        if decode::<WallTime>(&value)? <= time {
            continue;
        }
        let request = <[u8; 32]>::try_from(key)
            .map(ErasureReferenceV1::from_digest)
            .map_err(|_| ResidentKeyStoreErrorV1::Damaged)?;
        if stored_erasure(records, host, request)?
            .is_some_and(|erasure| erases_after(&erasure, person, time))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the store has recorded `reason` and it covers the key of `row`.
fn covers(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    row: &ResidentKeyRowV1,
    reason: ResidentDestructionReasonV1,
) -> Outcome<bool> {
    match reason {
        ResidentDestructionReasonV1::Erasure(request) => stored_erasure(records, host, request)
            .map(|stored| {
                stored.is_some_and(|erasure| {
                    erases_after(&erasure, row.assignment.person(), row.highest_time_read)
                })
            }),
        ending => ending_covers(records, row, ending),
    }
}

/// Whether the store has noted the ending that `reason` names for the key of `row`.
fn ending_covers(
    records: &impl ResidentRecordsV1,
    row: &ResidentKeyRowV1,
    reason: ResidentDestructionReasonV1,
) -> Outcome<bool> {
    match reason {
        ResidentDestructionReasonV1::GrantEnding(grant) => {
            load(records, GRANT_ENDING, &grant_key(grant)).map(|ended| {
                ended.is_some_and(|ended: ResidentEndedGrantV1| {
                    row.assignment.grant() == Some((grant, ended.grant_digest))
                })
            })
        }
        ResidentDestructionReasonV1::RetentionEnding(room) => {
            has(records, RETENTION_ENDING, &room.inner().to_bytes())
                .map(|noted| noted && row.assignment.room() == Some(room))
        }
        // No ending: only a person key has a log entry, which the store can't read.
        ResidentDestructionReasonV1::Erasure(_) | ResidentDestructionReasonV1::LogEntry(_) => {
            Ok(false)
        }
    }
}

pub(crate) fn begin_destruction(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    key_id: [u8; 16],
    reason: ResidentDestructionReasonV1,
) -> Outcome<()> {
    let row = standalone_row(records, key_id)?;
    if let Some(noted) = row.reason {
        return (noted == reason)
            .then_some(())
            .ok_or(ResidentKeyStoreErrorV1::Conflict);
    }
    if row.state == ResidentKeyStateV1::Destroyed {
        return Err(ResidentKeyStoreErrorV1::BackwardState);
    }
    if !covers(records, host, &row, reason)? {
        return Err(ResidentKeyStoreErrorV1::NoDestructionReason);
    }
    let pending = ResidentKeyRowV1 {
        state: ResidentKeyStateV1::DestructionPending,
        reason: Some(reason),
        ..row
    };
    save(records, KEY, &key_id, &pending)
}

pub(crate) fn finish_destruction(
    records: &mut impl ResidentRecordsV1,
    key_id: [u8; 16],
) -> Outcome<()> {
    let row = standalone_row(records, key_id)?;
    if row.state == ResidentKeyStateV1::Active {
        return Err(ResidentKeyStoreErrorV1::NoDestructionReason);
    }
    destroy(records, row)
}

/// Destroy a key that the key file's deletion log names. The log entry is the
/// reason, so the row needs no recorded one.
fn destroy_logged(records: &mut impl ResidentRecordsV1, key_id: [u8; 16]) -> Outcome<()> {
    standalone_row(records, key_id).and_then(|row| destroy(records, row))
}

pub(crate) fn record_lost(records: &mut impl ResidentRecordsV1, key_id: [u8; 16]) -> Outcome<()> {
    let row = standalone_row(records, key_id)?;
    if row.lost {
        return Ok(());
    }
    if row.state == ResidentKeyStateV1::Destroyed {
        return Err(ResidentKeyStoreErrorV1::BackwardState);
    }
    let lost = ResidentKeyRowV1 {
        state: ResidentKeyStateV1::Destroyed,
        lost: true,
        ..row
    };
    save(records, KEY, &key_id, &lost)
}

pub(crate) fn erase(records: &mut impl ResidentRecordsV1, key_id: [u8; 16]) -> Outcome<()> {
    let Some(row) = key_row(records, key_id)? else {
        return Ok(());
    };
    ensure_standalone_resident_role_v1(row.assignment.role())?;
    if row.state != ResidentKeyStateV1::Destroyed {
        return Err(ResidentKeyStoreErrorV1::NotDestroyed);
    }
    records.remove(KEY, &key_id)?;
    if let Some((grant, _)) = row.assignment.grant() {
        let of_grant = grant_key(grant);
        // A later key of the grant keeps its record.
        if records.value(GRANT_KEY, &of_grant)?.as_deref() == Some(key_id.as_slice()) {
            records.remove(GRANT_KEY, &of_grant)?;
        }
    }
    records.put(ERASED_KEY, &key_id, &key_id)
}

pub(crate) fn key(
    records: &impl ResidentRecordsV1,
    key_id: [u8; 16],
) -> Outcome<Option<ResidentKeyRowV1>> {
    key_row(records, key_id)
}

/// Decode every row before filtering, so no damaged one is passed over.
fn holder_rows(
    records: &impl ResidentRecordsV1,
    holder: ResidentHolderV1,
) -> Outcome<Vec<ResidentKeyRowV1>> {
    let mut rows = key_rows(records)?;
    rows.retain(|row| row.assignment.holder() == holder);
    Ok(rows)
}

pub(crate) fn keys(
    records: &impl ResidentRecordsV1,
    holder: ResidentHolderV1,
    state: ResidentKeyStateV1,
) -> Outcome<Vec<ResidentKeyRowV1>> {
    let mut rows = holder_rows(records, holder)?;
    rows.retain(|row| row.state == state);
    Ok(rows)
}

pub(crate) fn files(
    records: &impl ResidentRecordsV1,
    holder: ResidentHolderV1,
) -> Outcome<Vec<ResidentNotedFileV1>> {
    load(records, FILES, &[holder.code()]).map(Option::unwrap_or_default)
}

pub(crate) fn note_file(
    records: &mut impl ResidentRecordsV1,
    holder: ResidentHolderV1,
    note: &ResidentFileNoteV1,
) -> Outcome<()> {
    let file_id = note.file.file_id;
    ensure_resident_id_v1(file_id)?;
    let mut noted = files(records, holder)?;
    let before = noted
        .iter()
        .position(|file| file.file_id == file_id)
        .and_then(|index| noted.remove(index).number);
    let number = note.file.number.or(before);
    if number < before {
        return Err(ResidentKeyStoreErrorV1::NumberLowered);
    }
    noted.insert(0, ResidentNotedFileV1 { file_id, number });
    save(records, FILES, &[holder.code()], &noted)?;
    note.logged_erasures
        .iter()
        .try_for_each(|erasure| note_logged_erasure(records, erasure))?;
    note.logged_grants
        .iter()
        .try_for_each(|grant| save(records, LOGGED_GRANT, &grant_key(*grant), grant))
}

/// Note a logged erasure and take away the withdrawal notes of its person that
/// are earlier than the higher of its two times.
fn note_logged_erasure(
    records: &mut impl ResidentRecordsV1,
    erasure: &ResidentLoggedErasureV1,
) -> Outcome<()> {
    let request = erasure.request.digest();
    save(records, LOGGED_ERASURE, &request, erasure)?;
    let frozen: Option<WallTime> = load(records, FREEZE_TIME, &request)?;
    let later = frozen.map_or(erasure.time, |time| time.max(erasure.time));
    let withdrawn: Vec<ResidentWithdrawnV1> = load_all(records, WITHDRAWN)?;
    withdrawn
        .iter()
        .filter(|note| note.person == erasure.person && note.time < later)
        .try_for_each(|note| records.remove(WITHDRAWN, &grant_key(note.grant)))
}

pub(crate) fn highest_time(records: &impl ResidentRecordsV1) -> Outcome<WallTime> {
    load(records, HIGHEST_TIME, &[]).map(|time| time.unwrap_or(WallTime::from_micros(0)))
}

pub(crate) fn raise_highest_time(
    records: &mut impl ResidentRecordsV1,
    time: WallTime,
) -> Outcome<()> {
    let highest = highest_time(records)?.max(time);
    save(records, HIGHEST_TIME, &[], &highest)
}

/// The time of a new ending or freeze, noted as the highest one.
///
/// It is the clock's reading, or one microsecond more than the highest time if
/// that is higher. A clock that can't be read, or reads past the year 9999,
/// doesn't count.
fn new_time(records: &mut impl ResidentRecordsV1, reading: Option<WallTime>) -> Outcome<WallTime> {
    let next = WallTime::from_micros(highest_time(records)?.as_micros().saturating_add(1));
    let time = reading
        .filter(|time| *time <= LAST_READING)
        .map_or(next, |time| time.max(next));
    save(records, HIGHEST_TIME, &[], &time).map(|()| time)
}

/// Whether a prepared erasure change writes an `AccessFrozen` state.
pub(crate) fn freezes(mutation: &PreparedErasureCasV1) -> bool {
    mutation
        .new_states()
        .iter()
        .any(|state| state.state().lifecycle() == ErasureLifecycleV1::AccessFrozen)
}

/// The time noted for the freeze of `request`.
pub(crate) fn freeze_time(
    records: &impl ResidentRecordsV1,
    request: ErasureReferenceV1,
) -> Outcome<Option<WallTime>> {
    load(records, FREEZE_TIME, &request.digest())
}

/// Note the time of a request's freeze, unless one is noted.
pub(crate) fn note_freeze(
    records: &mut impl ResidentRecordsV1,
    request: ErasureReferenceV1,
    clock: impl FnOnce() -> Option<WallTime>,
) -> Outcome<()> {
    let request = request.digest();
    if has(records, FREEZE_TIME, &request)? {
        return Ok(());
    }
    let time = new_time(records, clock())?;
    save(records, FREEZE_TIME, &request, &time)
}

pub(crate) fn note_withdrawal(
    records: &mut impl ResidentRecordsV1,
    withdrawn: &ResidentWithdrawnV1,
) -> Outcome<()> {
    let grant = grant_key(withdrawn.grant);
    let noted: Option<ResidentWithdrawnV1> = load(records, WITHDRAWN, &grant)?;
    if noted.is_some_and(|noted| noted != *withdrawn) {
        return Err(ResidentKeyStoreErrorV1::Conflict);
    }
    save(records, WITHDRAWN, &grant, withdrawn)
}

/// Why a stored erasure record was not read: a failed read is unavailability,
/// any other refusal damage.
const fn unreadable(error: ErasureErrorV1) -> ResidentKeyStoreErrorV1 {
    match error {
        ErasureErrorV1::ReceiptCommitFailed => ResidentKeyStoreErrorV1::Unavailable,
        _ => ResidentKeyStoreErrorV1::Damaged,
    }
}

/// What names a stored request of the local host.
fn identity(
    host: &impl ResidentHostV1,
    request: ErasureReferenceV1,
) -> Result<ResidentErasureIdentityV1, ErasureErrorV1> {
    let record = host
        .read_object(request)
        .and_then(|bytes| ErasureRequestV1::from_canonical_cbor(&bytes))?;
    let authorization = host
        .read_object(record.authorization())
        .and_then(|bytes| LocalErasureAuthorizationV1::from_canonical_cbor(&bytes))?;
    let idempotency = host
        .read_object(record.provenance())
        .and_then(|bytes| LocalErasureIdempotencyV1::from_canonical_cbor(&bytes))?;
    let class = match record.scope() {
        ErasureScopeV1::PrivateSubjectData => ResidentErasureClassV1::PrivateSubjectData,
        ErasureScopeV1::ConsentedSharedData => ResidentErasureClassV1::ConsentedSharedData,
        _ => return Err(ErasureErrorV1::ScopeInvalid),
    };
    local_erasure_id_v1(
        authorization.principal_ref,
        authorization.actor_entity,
        idempotency.idempotency_key_digest,
    )
    .map(|erasure_id| ResidentErasureIdentityV1 {
        request,
        erasure_id,
        person: authorization.actor_entity,
        class,
    })
}

/// The erasure of `request` as its `manifest` shows it, if it is frozen.
fn frozen_erasure(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    request: ErasureReferenceV1,
    manifest: &StoredErasureManifestV1,
) -> Outcome<Option<ResidentStoredErasureV1>> {
    let (state, receipt) = manifest.head_v1().map_err(unreadable)?;
    let state = host
        .resolve_state(state)
        .and_then(|state| state.ok_or(ErasureErrorV1::ProvenanceMissing))
        .map_err(unreadable)?;
    if state.freeze_position().is_none() {
        return Ok(None);
    }
    Ok(Some(ResidentStoredErasureV1 {
        identity: identity(host, request).map_err(unreadable)?,
        time: load(records, FREEZE_TIME, &request.digest())?,
        receipt,
        logged: has(records, LOGGED_ERASURE, &request.digest())?,
    }))
}

/// The erasure of one request, if the store holds it as frozen.
pub(crate) fn stored_erasure(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    request: ErasureReferenceV1,
) -> Outcome<Option<ResidentStoredErasureV1>> {
    host.read_manifest(request)
        .map_err(unreadable)?
        .map(|manifest| frozen_erasure(records, host, request, &manifest))
        .transpose()
        .map(Option::flatten)
}

/// Every stored erasure that is frozen.
fn frozen_erasures(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
) -> Outcome<Vec<ResidentStoredErasureV1>> {
    host.erasure_manifests()?
        .iter()
        .filter_map(|(request, manifest)| {
            frozen_erasure(records, host, *request, manifest).transpose()
        })
        .collect()
}

/// Whether two identities are of the same person and class.
fn same_kind(first: ResidentErasureIdentityV1, second: ResidentErasureIdentityV1) -> bool {
    first.person == second.person && first.class == second.class
}

pub(crate) fn note_repeat(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    note: &ResidentRepeatNoteV1,
) -> Outcome<()> {
    let request = note.identity.request.digest();
    if let Some(noted) = load::<ResidentRepeatV1>(records, REPEAT, &request)? {
        return if noted.note == *note {
            Ok(())
        } else {
            Err(ResidentKeyStoreErrorV1::Conflict)
        };
    }
    let frozen_then = frozen_erasures(records, host)?
        .iter()
        .filter(|erasure| same_kind(erasure.identity, note.identity))
        .map(|erasure| erasure.identity.request)
        .collect();
    let repeat = ResidentRepeatV1 {
        note: *note,
        frozen_then,
    };
    save(records, REPEAT, &request, &repeat)
}

pub(crate) fn end_repeat(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    request: ErasureReferenceV1,
) -> Outcome<()> {
    let digest = request.digest();
    let Some(noted) = load::<ResidentRepeatV1>(records, REPEAT, &digest)? else {
        return Ok(());
    };
    let repeated = frozen_erasures(records, host)?.iter().any(|erasure| {
        erasure.receipt
            && same_kind(erasure.identity, noted.note.identity)
            && (!noted.frozen_then.contains(&erasure.identity.request)
                || erasure.time.is_some_and(|time| time > noted.note.time))
    });
    if !repeated {
        return Err(ResidentKeyStoreErrorV1::NotRepeated);
    }
    records.remove(REPEAT, &digest)
}

pub(crate) fn end_retention(
    records: &mut impl ResidentRecordsV1,
    room: EntityId,
    reading: Option<WallTime>,
) -> Outcome<ResidentRetentionEndV1> {
    let room_key = room.inner().to_bytes();
    if let Some(ended) = load(records, RETENTION_ENDING, &room_key)? {
        return Ok(ended);
    }
    let mut rows = key_rows(records)?;
    rows.retain(|row| {
        row.assignment.room() == Some(room) && row.state != ResidentKeyStateV1::Destroyed
    });
    let reason = Some(ResidentDestructionReasonV1::RetentionEnding(room));
    rows.iter()
        .filter(|row| row.state == ResidentKeyStateV1::Active)
        .try_for_each(|row| {
            let pending = ResidentKeyRowV1 {
                state: ResidentKeyStateV1::DestructionPending,
                reason,
                ..*row
            };
            save(records, KEY, &row.key_id, &pending)
        })?;
    let ended = ResidentRetentionEndV1 {
        room,
        time: new_time(records, reading)?,
        keys: rows.iter().map(|row| row.key_id).collect(),
    };
    save(records, RETENTION_ENDING, &room_key, &ended).map(|()| ended)
}

fn refused(error: &dyn std::fmt::Display) -> CoreError {
    CoreError::Storage(error.to_string())
}

/// Note the ending of the grant that `draft` revokes, unless one is noted.
pub(crate) fn note_grant_ending(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    timeline: TimelineId,
    draft: &EventDraft,
    room: EntityId,
    cause: ResidentEndCauseV1,
    reading: Option<WallTime>,
) -> Result<(), CoreError> {
    let revocation = ConsentRevokedV1::decode(&draft.payload).map_err(|error| refused(&error))?;
    let events = host.timeline_events(timeline)?;
    let given = events
        .iter()
        .find(|event| {
            event.seq.as_u64() == revocation.grant_seq
                && event.event_type.as_str() == EVENT_TYPE_CONSENT_GRANTED_V1
        })
        .ok_or_else(|| refused(&"revocation names no grant of the Timeline"))?;
    let grant = ResidentGrantRefV1 {
        timeline,
        event: given.id,
    };
    let key = grant_key(grant);
    if has(records, GRANT_ENDING, &key).map_err(|error| refused(&error))? {
        return Ok(());
    }
    new_time(records, reading)
        .and_then(|time| {
            let ended = ResidentEndedGrantV1 {
                grant,
                room,
                person: revocation.subject_id,
                grant_digest: given.payload_hash,
                cause,
                time,
                logged: false,
            };
            save(records, GRANT_ENDING, &key, &ended)
        })
        .map_err(|error| refused(&error))
}

fn ended_grants(records: &impl ResidentRecordsV1) -> Outcome<Vec<ResidentEndedGrantV1>> {
    let mut ended: Vec<ResidentEndedGrantV1> = load_all(records, GRANT_ENDING)?;
    for grant in &mut ended {
        grant.logged = has(records, LOGGED_GRANT, &grant_key(grant.grant))?;
    }
    Ok(ended)
}

fn standing(
    host: &impl ResidentHostV1,
    named: &ResidentLogGrantV1,
) -> Outcome<ResidentGrantStandingV1> {
    let events = match host.timeline_events(named.grant.timeline) {
        Ok(events) => events,
        Err(CoreError::TimelineNotFound(_)) => return Ok(ResidentGrantStandingV1::NotHeld),
        Err(_) => return Err(ResidentKeyStoreErrorV1::Unavailable),
    };
    let Some(given) = events.iter().find(|event| {
        event.id == named.grant.event
            && event.payload_hash == named.digest
            && event.event_type.as_str() == EVENT_TYPE_CONSENT_GRANTED_V1
    }) else {
        return Ok(ResidentGrantStandingV1::NotHeld);
    };
    let revoked = events.iter().any(|event| {
        event.event_type.as_str() == EVENT_TYPE_CONSENT_REVOKED_V1
            && ConsentRevokedV1::decode(&event.payload)
                .is_ok_and(|revocation| revocation.grant_seq == given.seq.as_u64())
    });
    // A noted ending is appended with its revocation Event.
    if revoked {
        Ok(ResidentGrantStandingV1::Ended)
    } else {
        Ok(ResidentGrantStandingV1::Given)
    }
}

/// The persons that the Local Principal's root grant names.
fn principal_actors(
    host: &impl ResidentHostV1,
    principal_grant: Option<Hash>,
) -> Outcome<Vec<EntityId>> {
    let Some(grant) = principal_grant else {
        return Ok(Vec::new());
    };
    match host.load_authority(grant) {
        Ok(authority) => Ok(authority
            .chain()
            .grants()
            .last()
            .map(|grant| grant.scope().actor_entity_ids().to_vec())
            .unwrap_or_default()),
        // The store has no grant of that id.
        Err(AuthorityPersistenceErrorV1::Conflict) => Ok(Vec::new()),
        Err(AuthorityPersistenceErrorV1::Unavailable) => Err(ResidentKeyStoreErrorV1::Unavailable),
        Err(_) => Err(ResidentKeyStoreErrorV1::Damaged),
    }
}

pub(crate) fn start_facts(
    records: &impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    query: &ResidentStartQueryV1,
) -> Outcome<ResidentStartFactsV1> {
    let (keys, person_records) = holder_rows(records, query.holder).and_then(|keys| {
        person::records(host, query.holder).map(|person_records| (keys, person_records))
    })?;
    Ok(ResidentStartFactsV1 {
        keys,
        person_records,
        files: files(records, query.holder)?,
        erasures: frozen_erasures(records, host)?,
        ended_grants: ended_grants(records)?,
        retentions: load_all(records, RETENTION_ENDING)?,
        log_grants: query
            .log_grants
            .iter()
            .map(|named| standing(host, named))
            .collect::<Outcome<_>>()?,
        withdrawn: load_all(records, WITHDRAWN)?,
        repeats: load_all(records, REPEAT)?,
        highest_time: highest_time(records)?,
        principal_actors: principal_actors(host, query.principal_grant)?,
    })
}

pub(crate) fn apply_start(
    records: &mut impl ResidentRecordsV1,
    host: &impl ResidentHostV1,
    actions: &ResidentStartActionsV1,
) -> Outcome<()> {
    raise_highest_time(records, actions.highest_time)?;
    actions
        .destroyed
        .iter()
        .try_for_each(|key_id| destroy_logged(records, *key_id))?;
    actions
        .lost
        .iter()
        .try_for_each(|key_id| record_lost(records, *key_id))?;
    actions
        .withdrawn
        .iter()
        .try_for_each(|withdrawn| note_withdrawal(records, withdrawn))?;
    actions
        .repeats
        .iter()
        .try_for_each(|note| note_repeat(records, host, note))?;
    note_file(records, actions.holder, &actions.file)
}

/// Implement the port for a store that has `resident_read`, `resident_write`,
/// `resident_person_write`, `resident_reading`, `append_resident_ending` and
/// `tombstone_person_revisions`.
macro_rules! resident_key_store_port {
    ($store:ty) => {
        impl pos_core::ResidentKeyStorePortV1 for $store {
            fn assign_resident_key(
                &mut self,
                key_id: [u8; 16],
                assignment: pos_core::ResidentKeyAssignmentV1,
                kept_out_of_copy: bool,
                highest_time_read: pos_core::WallTime,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, store| {
                    let given = (kept_out_of_copy, highest_time_read);
                    crate::resident_keys::assign(records, store, key_id, assignment, given)
                })
            }

            fn begin_resident_key_destruction(
                &mut self,
                key_id: [u8; 16],
                reason: pos_core::ResidentDestructionReasonV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, store| {
                    crate::resident_keys::begin_destruction(records, store, key_id, reason)
                })
            }

            fn finish_resident_key_destruction(
                &mut self,
                key_id: [u8; 16],
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, _| {
                    crate::resident_keys::finish_destruction(records, key_id)
                })
            }

            fn record_resident_key_lost(
                &mut self,
                key_id: [u8; 16],
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, _| crate::resident_keys::record_lost(records, key_id))
            }

            fn erase_resident_key(
                &mut self,
                key_id: [u8; 16],
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, _| crate::resident_keys::erase(records, key_id))
            }

            fn assign_resident_person_key(
                &mut self,
                key_id: [u8; 16],
                person: pos_core::EntityId,
                material_digest: pos_core::Hash,
                highest_time_read: pos_core::WallTime,
            ) -> Result<u64, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_person_write(|records, registry, store| {
                    let given = (material_digest, highest_time_read);
                    crate::resident_keys::person::assign(
                        records, store, registry, key_id, person, given,
                    )
                })
            }

            fn begin_resident_person_key_destruction(
                &mut self,
                key_id: [u8; 16],
                destruction: pos_core::ResidentPersonDestructionV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_person_write(|records, registry, store| {
                    crate::resident_keys::person::begin_destruction(
                        records,
                        store,
                        registry,
                        key_id,
                        destruction,
                    )
                })
            }

            fn finish_resident_person_key_destruction(
                &mut self,
                key_id: [u8; 16],
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_person_write(|records, registry, _| {
                    crate::resident_keys::person::finish_destruction(records, registry, key_id)
                })
            }

            fn record_resident_person_key_lost(
                &mut self,
                key_id: [u8; 16],
            ) -> Result<usize, pos_core::ResidentKeyStoreErrorV1> {
                self.tombstone_person_revisions(|records, registry| {
                    crate::resident_keys::person::record_lost(records, registry, key_id)
                })
            }

            fn tombstone_resident_person_revisions(
                &mut self,
                key_id: [u8; 16],
            ) -> Result<usize, pos_core::ResidentKeyStoreErrorV1> {
                self.tombstone_person_revisions(|records, registry| {
                    crate::resident_keys::person::keyless_person(records, registry, key_id)
                        .map(Some)
                })
            }

            fn resident_key(
                &self,
                key_id: [u8; 16],
            ) -> Result<Option<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, _| crate::resident_keys::key(records, key_id))
            }

            fn resident_keys(
                &self,
                holder: pos_core::ResidentHolderV1,
                state: pos_core::ResidentKeyStateV1,
            ) -> Result<Vec<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, _| crate::resident_keys::keys(records, holder, state))
            }

            fn note_resident_key_file(
                &mut self,
                holder: pos_core::ResidentHolderV1,
                note: &pos_core::ResidentFileNoteV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, _| {
                    crate::resident_keys::note_file(records, holder, note)
                })
            }

            fn resident_key_files(
                &self,
                holder: pos_core::ResidentHolderV1,
            ) -> Result<Vec<pos_core::ResidentNotedFileV1>, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, _| crate::resident_keys::files(records, holder))
            }

            fn resident_highest_time(
                &self,
            ) -> Result<pos_core::WallTime, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, _| crate::resident_keys::highest_time(records))
            }

            fn resident_freeze_time(
                &self,
                request: pos_core::ErasureReferenceV1,
            ) -> Result<Option<pos_core::WallTime>, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, _| crate::resident_keys::freeze_time(records, request))
            }

            fn raise_resident_highest_time(
                &mut self,
                time: pos_core::WallTime,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, _| {
                    crate::resident_keys::raise_highest_time(records, time)
                })
            }

            fn note_resident_withdrawal(
                &mut self,
                withdrawn: &pos_core::ResidentWithdrawnV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, _| {
                    crate::resident_keys::note_withdrawal(records, withdrawn)
                })
            }

            fn note_resident_erasure_to_repeat(
                &mut self,
                note: &pos_core::ResidentRepeatNoteV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, store| {
                    crate::resident_keys::note_repeat(records, store, note)
                })
            }

            fn end_resident_erasure_to_repeat(
                &mut self,
                request: pos_core::ErasureReferenceV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, store| {
                    crate::resident_keys::end_repeat(records, store, request)
                })
            }

            fn end_resident_room_retention(
                &mut self,
                room: pos_core::EntityId,
            ) -> Result<pos_core::ResidentRetentionEndV1, pos_core::ResidentKeyStoreErrorV1> {
                let reading = self.resident_reading();
                self.resident_write(|records, _| {
                    crate::resident_keys::end_retention(records, room, reading)
                })
            }

            fn append_resident_grant_ending(
                &mut self,
                timeline: pos_core::TimelineId,
                draft: &pos_core::EventDraft,
                room: pos_core::EntityId,
                cause: pos_core::ResidentEndCauseV1,
                permit: pos_core::ConsentAppendPermit,
                cleanup_scope: pos_core::AppendDedupScope,
            ) -> Result<Vec<pos_core::Event>, pos_core::CoreError> {
                self.append_resident_ending(timeline, draft, room, cause, permit, cleanup_scope)
            }

            fn resident_stored_erasure(
                &self,
                request: pos_core::ErasureReferenceV1,
            ) -> Result<
                Option<pos_core::ResidentStoredErasureV1>,
                pos_core::ResidentKeyStoreErrorV1,
            > {
                self.resident_read(|records, store| {
                    crate::resident_keys::stored_erasure(records, store, request)
                })
            }

            fn resident_start_facts(
                &self,
                query: &pos_core::ResidentStartQueryV1,
            ) -> Result<pos_core::ResidentStartFactsV1, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, store| {
                    crate::resident_keys::start_facts(records, store, query)
                })
            }

            fn apply_resident_start(
                &mut self,
                actions: &pos_core::ResidentStartActionsV1,
            ) -> Result<(), pos_core::ResidentKeyStoreErrorV1> {
                self.resident_write(|records, store| {
                    crate::resident_keys::apply_start(records, store, actions)
                })
            }
        }

        impl pos_core::ResidentPersonErasurePortV1 for $store {
            fn resident_person_key(
                &self,
                identity: pos_core::KeyIdentityV1,
            ) -> Result<Option<pos_core::ResidentKeyRowV1>, pos_core::ResidentKeyStoreErrorV1> {
                self.resident_read(|records, _| {
                    crate::resident_keys::person::row_of(records, identity)
                })
            }

            fn begin_resident_person_erasure(
                &mut self,
                identity: pos_core::KeyIdentityV1,
                request: pos_core::ErasureReferenceV1,
                authorization: pos_core::Hash,
            ) -> Result<pos_core::ResidentPersonErasureStepV1, pos_core::ResidentKeyStoreErrorV1>
            {
                self.resident_person_write(|records, registry, store| {
                    crate::resident_keys::person::begin_erasure(
                        records,
                        store,
                        registry,
                        identity,
                        request,
                        authorization,
                    )
                })
            }
        }
    };
}

pub(crate) use resident_key_store_port;
