//! The times of freezes and endings in the resident key store, and what it
//! says about frozen erasures, on both adapters.

use std::sync::atomic::{AtomicU64, Ordering};

use pos_core::{
    local_erasure_body_digest_v1, local_erasure_id_v1, local_erasure_request_v1, AdmissionClock,
    EntityId, ErasureRequestInputV1, Hash, LocalErasureAuthorizationV1, LocalErasureIdempotencyV1,
    ResidentDestructionReasonV1, ResidentErasureClassV1, ResidentErasureIdentityV1,
    ResidentFileNoteV1, ResidentGrantRefV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentLoggedErasureV1,
    ResidentNotedFileV1, ResidentPersonDestructionV1, ResidentPersonRecordStateV1,
    ResidentRepeatNoteV1, ResidentRepeatV1, ResidentStartFactsV1, ResidentStartQueryV1,
    ResidentStoredErasureV1, ResidentWithdrawnV1, WallTime,
};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

trait Store:
    ResidentKeyStorePortV1 + ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1
{
}

impl<T> Store for T where
    T: ResidentKeyStorePortV1 + ErasurePersistencePortV1 + ErasureInventoryPersistencePortV1
{
}

/// The microseconds that a store's clock reads; `u64::MAX` can't be read.
#[derive(Clone, Default)]
struct SetClock(Arc<AtomicU64>);

impl SetClock {
    fn set(&self, micros: u64) {
        self.0.store(micros, Ordering::SeqCst);
    }
}

impl AdmissionClock for SetClock {
    fn now(&mut self) -> Result<WallTime, CoreError> {
        Some(self.0.load(Ordering::SeqCst))
            .filter(|micros| *micros != u64::MAX)
            .map(WallTime::from_micros)
            .ok_or_else(|| CoreError::Storage("no clock".to_owned()))
    }
}

/// Run one check on each adapter, with a clock that the check sets.
macro_rules! on_both {
    ($check:ident) => {{
        let clock = SetClock::default();
        $check(MemoryStore::with_clock(Box::new(clock.clone())), &clock)?;
        let clock = SetClock::default();
        let store = SqliteStore::open_with_clock(":memory:", Box::new(clock.clone()))?;
        $check(store, &clock)?;
        Ok(())
    }};
}

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const fn micros(micros: u64) -> WallTime {
    WallTime::from_micros(micros)
}

/// One erasure request of the local host, with its retained records.
struct Local {
    record: ErasureRequestV1,
    identity: ResidentErasureIdentityV1,
    retained: [Vec<u8>; 2],
}

fn local(person: u8, key: u8, class: ResidentErasureClassV1) -> Result<Local, ErasureErrorV1> {
    let scope = match class {
        ResidentErasureClassV1::PrivateSubjectData => ErasureScopeV1::PrivateSubjectData,
        ResidentErasureClassV1::ConsentedSharedData => ErasureScopeV1::ConsentedSharedData,
    };
    let body_digest = local_erasure_body_digest_v1(scope)?;
    let mut local = scoped(person, key, scope, body_digest)?;
    local.identity.class = class;
    Ok(local)
}

/// A request of any scope. Its identity names the private class.
fn scoped(
    person: u8,
    key: u8,
    scope: ErasureScopeV1,
    body_digest: ErasureReferenceV1,
) -> Result<Local, ErasureErrorV1> {
    let principal_ref = reference(120);
    let erasure_id = local_erasure_id_v1(principal_ref, entity(person), reference(key))?;
    let request = local_erasure_request_v1(erasure_id)?;
    let authorization = LocalErasureAuthorizationV1 {
        principal_ref,
        actor_entity: entity(person),
        operation: "erasure.request".to_owned(),
        authority_registry_digest: reference(121),
        authority_chain: TimelineId::from_ulid(Ulid::from_bytes([122; 16])),
        chain_head_position: 1,
        revocation_epoch: 0,
        erq1_request: request,
    };
    let idempotency = LocalErasureIdempotencyV1 {
        idempotency_key_digest: reference(key),
        body_digest,
    };
    let record = ErasureRequestV1::new(ErasureRequestInputV1 {
        request,
        subject: reference(person),
        scope,
        selectors: vec![reference(123)],
        requester: reference(124),
        authorization: authorization.reference()?,
        policy: reference(6),
        request_position: 9,
        horizon_position: 20,
        provenance: idempotency.reference()?,
    })?;
    Ok(Local {
        record,
        identity: ResidentErasureIdentityV1 {
            request,
            erasure_id,
            person: entity(person),
            class: ResidentErasureClassV1::PrivateSubjectData,
        },
        retained: [
            authorization.to_canonical_cbor()?,
            idempotency.to_canonical_cbor()?,
        ],
    })
}

fn private(person: u8, key: u8) -> Result<Local, ErasureErrorV1> {
    local(person, key, ResidentErasureClassV1::PrivateSubjectData)
}

type Coordinator<S> = ErasureCoordinatorStateMachineV1<Host<S>>;

/// Submit and authorize `local`; every CAS is then retried exactly.
fn submitted<S: Store>(
    store: &Rc<RefCell<S>>,
    local: &Local,
) -> Result<Coordinator<S>, ErasureErrorV1> {
    for object in &local.retained {
        store.borrow_mut().retain_erasure_object(object, 8_192)?;
    }
    let mut coordinator = ErasureCoordinatorStateMachineV1::new(
        Host {
            store: Rc::clone(store),
            targets: vec![target()],
            topology_override: None,
            verify_exact_retry: true,
            fail_read_object: false,
            manifest_sequence: None,
        },
        reference(30),
    );
    coordinator.submit(local.record.clone(), local.record.provenance())?;
    coordinator.authorize(local.record.reference(), reference(31))?;
    Ok(coordinator)
}

fn frozen<S: Store>(
    store: &Rc<RefCell<S>>,
    local: &Local,
) -> Result<Coordinator<S>, ErasureErrorV1> {
    let mut coordinator = submitted(store, local)?;
    coordinator.freeze_inventory(local.record.reference(), &transition())?;
    Ok(coordinator)
}

/// Take a frozen request to its first receipt.
fn finish<S: Store>(coordinator: &mut Coordinator<S>, local: &Local) -> Result<(), ErasureErrorV1> {
    let request = local.record.reference();
    let target = target();
    coordinator.dispatch_attempt(request, &admission(request, target)?)?;
    coordinator.acknowledge(
        request,
        ErasureAcknowledgementV1 {
            obligation: obligation(request, target)?.reference(),
            target,
            owner: target.replica_id,
            evidence: reference(32),
            outcome: ErasureAcknowledgementOutcomeV1::Acknowledged,
        },
    )?;
    coordinator.finalize(
        request,
        ErasureReceiptInputV1 {
            request: reference(0),
            terminal_state: reference(0),
            coordinator: reference(0),
            lifecycle: ErasureLifecycleV1::Complete,
            freeze_position: 10,
            acknowledgements: Vec::new(),
            frozen_targets: vec![target],
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            inventories: ErasureReceiptInventoriesV1 {
                artifacts: vec![inventory(target)],
                keys: Vec::new(),
                replicas: Vec::new(),
                backups: Vec::new(),
            },
            replay_claim: ErasureReplayClaimV1::StructuralOnly,
            policy: reference(0),
            trust: reference(0),
            provenance: reference(0),
            issue_position: 21,
            signature: reference(33),
            receipt_digest: reference(0),
        },
    )?;
    Ok(())
}

fn facts<S: Store>(
    store: &Rc<RefCell<S>>,
) -> Result<ResidentStartFactsV1, ResidentKeyStoreErrorV1> {
    store.borrow().resident_start_facts(&ResidentStartQueryV1 {
        holder: ResidentHolderV1::Gateway,
        log_grants: Vec::new(),
        principal_grant: None,
    })
}

const fn stored(
    local: &Local,
    time: Option<WallTime>,
    receipt: bool,
    logged: bool,
) -> ResidentStoredErasureV1 {
    ResidentStoredErasureV1 {
        identity: local.identity,
        time,
        receipt,
        logged,
    }
}

fn check_one_time_at_the_first_freeze<S: Store>(store: S, clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    let local = private(40, 41)?;
    clock.set(4_000);
    let mut coordinator = submitted(&store, &local)?;
    assert_eq!(facts(&store)?.erasures, []);
    assert_eq!(facts(&store)?.highest_time, micros(0));
    clock.set(5_000);
    coordinator.freeze_inventory(local.record.reference(), &transition())?;
    let first = facts(&store)?;
    assert_eq!(
        first.erasures,
        [stored(&local, Some(micros(5_000)), false, false)]
    );
    assert_eq!(first.highest_time, micros(5_000));
    let request = local.identity.request;
    assert_eq!(
        store.borrow().resident_freeze_time(request),
        Ok(Some(micros(5_000)))
    );
    let unknown = ErasureReferenceV1::from_digest([0xee; 32]);
    assert_eq!(store.borrow().resident_freeze_time(unknown), Ok(None));
    clock.set(9_000);
    finish(&mut coordinator, &local)?;
    let last = facts(&store)?;
    assert_eq!(
        last.erasures,
        [stored(&local, Some(micros(5_000)), true, false)]
    );
    assert_eq!(last.highest_time, micros(5_000));
    Ok(())
}

#[test]
fn a_freeze_gets_one_time_and_later_states_keep_it() -> TestResult {
    on_both!(check_one_time_at_the_first_freeze)
}

fn check_a_freeze_without_a_clock<S: Store>(store: S, clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    store
        .borrow_mut()
        .raise_resident_highest_time(micros(700))?;
    let local = private(40, 41)?;
    clock.set(u64::MAX);
    frozen(&store, &local)?;
    assert_eq!(
        facts(&store)?.erasures,
        [stored(&local, Some(micros(701)), false, false)]
    );
    Ok(())
}

#[test]
fn a_freeze_neither_fails_nor_waits_without_a_clock() -> TestResult {
    on_both!(check_a_freeze_without_a_clock)
}

fn check_every_time_is_higher<S: Store>(mut store: S, clock: &SetClock) -> TestResult {
    let last = 253_402_300_799_999_999;
    for room in 1..=8 {
        let assignment = ResidentKeyAssignmentV1::RoomSpeech { room: entity(room) };
        store.assign_resident_key([room; 16], assignment, false, micros(0))?;
    }
    let readings = [
        (1, 0, 1),
        (2, 1_000, 1_000),
        (3, 500, 1_001),
        (4, 9_000_000, 9_000_000),
        (5, last, last),
        (6, last + 1_000, last + 1),
        (7, u64::MAX, last + 2),
    ];
    for (room, reading, time) in readings {
        clock.set(reading);
        let ended = store.end_resident_room_retention(entity(room))?;
        assert_eq!(ended.time, micros(time), "{room}");
    }
    store.raise_resident_highest_time(micros(last + 100))?;
    store.raise_resident_highest_time(micros(1))?;
    clock.set(2);
    let ended = store.end_resident_room_retention(entity(8))?;
    assert_eq!(ended.time, micros(last + 101));
    Ok(())
}

#[test]
fn every_new_time_is_higher_than_all_before_it() -> TestResult {
    on_both!(check_every_time_is_higher)
}

const fn withdrawn(person: u8, event: u8, time: u64) -> ResidentWithdrawnV1 {
    ResidentWithdrawnV1 {
        room: entity(60),
        person: entity(person),
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([61; 16])),
            event: pos_core::EventId::from_ulid(Ulid::from_bytes([event; 16])),
        },
        grant_digest: pos_core::Hash::from_bytes([62; 32]),
        time: micros(time),
    }
}

/// The note of a file whose copy holds the erasure of `local` at `time`.
fn copy_holds(local: &Local, time: u64) -> ResidentFileNoteV1 {
    ResidentFileNoteV1 {
        file: ResidentNotedFileV1 {
            file_id: [1; 16],
            number: None,
        },
        logged_erasures: vec![ResidentLoggedErasureV1 {
            request: local.identity.request,
            person: local.identity.person,
            time: micros(time),
        }],
        logged_grants: Vec::new(),
    }
}

fn check_a_logged_erasure_takes_earlier_notes<S: Store>(store: S, clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    let local = private(40, 41)?;
    clock.set(5_000);
    frozen(&store, &local)?;
    let notes = [
        withdrawn(40, 1, 4_999),
        withdrawn(40, 2, 5_000),
        withdrawn(40, 3, 6_000),
        withdrawn(42, 4, 1),
    ];
    for note in &notes {
        store.borrow_mut().note_resident_withdrawal(note)?;
    }
    let holder = ResidentHolderV1::Gateway;
    // The store's time of the freeze is the higher one.
    store
        .borrow_mut()
        .note_resident_key_file(holder, &copy_holds(&local, 10))?;
    let after = facts(&store)?;
    assert_eq!(after.withdrawn, notes[1..]);
    assert_eq!(
        after.erasures,
        [stored(&local, Some(micros(5_000)), false, true)]
    );
    // The log's time is the higher one, and an equal note stays.
    store
        .borrow_mut()
        .note_resident_key_file(holder, &copy_holds(&local, 6_000))?;
    assert_eq!(facts(&store)?.withdrawn, notes[2..]);
    Ok(())
}

#[test]
fn a_logged_erasure_takes_away_the_earlier_withdrawal_notes() -> TestResult {
    on_both!(check_a_logged_erasure_takes_earlier_notes)
}

fn check_a_repeat<S: Store>(store: S, clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    clock.set(100);
    let first = private(40, 41)?;
    let mut first_coordinator = frozen(&store, &first)?;
    // The logged time is above every freeze here, so only the frozen ids can
    // show a repetition.
    let note = ResidentRepeatNoteV1 {
        identity: private(40, 50)?.identity,
        time: micros(1_000),
    };
    let request = note.identity.request;
    store.borrow_mut().note_resident_erasure_to_repeat(&note)?;
    store.borrow_mut().note_resident_erasure_to_repeat(&note)?;
    let other_time = ResidentRepeatNoteV1 {
        time: micros(1_001),
        ..note
    };
    assert_eq!(
        store
            .borrow_mut()
            .note_resident_erasure_to_repeat(&other_time),
        Err(ResidentKeyStoreErrorV1::Conflict)
    );
    let noted = ResidentRepeatV1 {
        note,
        frozen_then: vec![first.identity.request],
    };
    assert_eq!(facts(&store)?.repeats, [noted]);

    let end = || store.borrow_mut().end_resident_erasure_to_repeat(request);
    let not_repeated = Err(ResidentKeyStoreErrorV1::NotRepeated);
    // Frozen at the note: its receipt does not count.
    finish(&mut first_coordinator, &first)?;
    assert_eq!(end(), not_repeated);
    // Another person, and another class.
    for other in [
        private(42, 43)?,
        local(40, 44, ResidentErasureClassV1::ConsentedSharedData)?,
    ] {
        finish(&mut frozen(&store, &other)?, &other)?;
        assert_eq!(end(), not_repeated);
    }
    let later = private(40, 45)?;
    let mut later_coordinator = frozen(&store, &later)?;
    assert_eq!(end(), not_repeated);
    finish(&mut later_coordinator, &later)?;
    assert_eq!(end(), Ok(()));
    assert_eq!(facts(&store)?.repeats, []);
    assert_eq!(end(), Ok(()));
    Ok(())
}

#[test]
fn a_noted_erasure_is_repeated_by_one_frozen_after_the_note() -> TestResult {
    on_both!(check_a_repeat)
}

fn check_a_repeat_that_the_times_show<S: Store>(store: S, clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    clock.set(100);
    let later = private(40, 45)?;
    let mut coordinator = frozen(&store, &later)?;
    // Both are noted after the later one froze, so only the times can show it.
    let at_the_freeze = ResidentRepeatNoteV1 {
        identity: private(40, 50)?.identity,
        time: micros(100),
    };
    let before_it = ResidentRepeatNoteV1 {
        identity: private(40, 51)?.identity,
        time: micros(99),
    };
    for note in [at_the_freeze, before_it] {
        store.borrow_mut().note_resident_erasure_to_repeat(&note)?;
    }
    let end = |note: ResidentRepeatNoteV1| {
        let request = note.identity.request;
        store.borrow_mut().end_resident_erasure_to_repeat(request)
    };
    let not_repeated = Err(ResidentKeyStoreErrorV1::NotRepeated);
    assert_eq!(end(before_it), not_repeated);
    finish(&mut coordinator, &later)?;
    assert_eq!(end(at_the_freeze), not_repeated);
    assert_eq!(end(before_it), Ok(()));
    assert_eq!(facts(&store)?.repeats.len(), 1);
    Ok(())
}

#[test]
fn a_noted_erasure_is_repeated_by_one_whose_freeze_time_is_higher() -> TestResult {
    on_both!(check_a_repeat_that_the_times_show)
}

const fn speech(person: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::PersonSpeech {
        room: entity(50),
        person: entity(person),
    }
}

const fn erasure(local: &Local) -> ResidentDestructionReasonV1 {
    ResidentDestructionReasonV1::Erasure(local.identity.request)
}

/// A person key is begun for an erasure that covers it, and keeps the first
/// authorization that it got.
fn check_a_person_key_keeps_its_authorization<S: Store>(store: S, clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    let key_id = [0x7a; 16];
    let material = Hash::from_bytes([1; 32]);
    store
        .borrow_mut()
        .assign_resident_person_key(key_id, entity(0x66), material, micros(0))?;
    let local = private(0x66, 1)?;
    clock.set(10);
    frozen(&store, &local)?;
    let begin = |step| {
        let destruction = ResidentPersonDestructionV1::Erasure {
            request: local.identity.request,
            authorization: Hash::from_bytes([step; 32]),
        };
        store
            .borrow_mut()
            .begin_resident_person_key_destruction(key_id, destruction)
    };
    assert_eq!(begin(9), Ok(()));
    assert_eq!(begin(9), Ok(()));
    assert_eq!(begin(8), Err(ResidentKeyStoreErrorV1::Conflict));
    let row = store.borrow().resident_key(key_id)?.ok_or("no row")?;
    assert_eq!(row.state, ResidentKeyStateV1::DestructionPending);
    assert_eq!(row.reason, Some(erasure(&local)));
    let records = facts(&store)?.person_records;
    let states: Vec<_> = records.iter().map(|record| record.state).collect();
    let first = Hash::from_bytes([9; 32]);
    assert_eq!(
        states,
        [ResidentPersonRecordStateV1::DestructionPending(first)]
    );
    Ok(())
}

#[test]
fn a_person_key_begun_for_an_erasure_keeps_its_authorization() -> TestResult {
    on_both!(check_a_person_key_keeps_its_authorization)
}

fn check_an_erasure_is_a_reason<S: Store>(store: S, _clock: &SetClock) -> TestResult {
    use ResidentKeyStoreErrorV1::{Conflict, NoDestructionReason};
    let store = Rc::new(RefCell::new(store));
    let room_speech = ResidentKeyAssignmentV1::RoomSpeech { room: entity(50) };
    let memory = ResidentKeyAssignmentV1::Memory {
        room: entity(50),
        person: entity(40),
        grant: withdrawn(40, 1, 0).grant,
        grant_digest: withdrawn(40, 1, 0).grant_digest,
    };
    for (key, assignment) in (1..).zip([speech(40), speech(42), room_speech, memory]) {
        store
            .borrow_mut()
            .assign_resident_key([key; 16], assignment, false, micros(0))?;
    }
    let own = private(40, 41)?;
    let shared = local(40, 43, ResidentErasureClassV1::ConsentedSharedData)?;
    let begin = |key: u8, local: &Local| {
        store
            .borrow_mut()
            .begin_resident_key_destruction([key; 16], erasure(local))
    };
    // A submitted erasure is not frozen yet.
    let mut coordinator = submitted(&store, &own)?;
    assert_eq!(begin(1, &own), Err(NoDestructionReason));
    coordinator.freeze_inventory(own.record.reference(), &transition())?;
    frozen(&store, &shared)?;
    // Another person's key, a key without a person, and the other class.
    for (key, local) in [(2, &own), (3, &own), (1, &shared)] {
        assert_eq!(begin(key, local), Err(NoDestructionReason), "{key}");
    }
    begin(1, &own)?;
    begin(1, &own)?;
    assert_eq!(begin(1, &shared), Err(Conflict));
    let keys = facts(&store)?.keys;
    let states: Vec<_> = keys.iter().map(|row| (row.state, row.reason)).collect();
    assert_eq!(
        states,
        [
            (ResidentKeyStateV1::DestructionPending, Some(erasure(&own))),
            (ResidentKeyStateV1::Active, None),
            (ResidentKeyStateV1::Active, None),
            (ResidentKeyStateV1::Active, None),
        ]
    );
    // The erasure covers the person's memory key too. The room's retention end
    // then leaves each pending row its first reason.
    begin(4, &own)?;
    let ended = store.borrow_mut().end_resident_room_retention(entity(50))?;
    assert_eq!(ended.keys, [[1; 16], [2; 16], [3; 16], [4; 16]]);
    let retention = ResidentDestructionReasonV1::RetentionEnding(entity(50));
    let reasons: Vec<_> = facts(&store)?.keys.iter().map(|row| row.reason).collect();
    let first = [erasure(&own), retention, retention, erasure(&own)];
    assert_eq!(reasons, first.map(Some));
    store
        .borrow_mut()
        .finish_resident_key_destruction([1; 16])?;
    Ok(())
}

#[test]
fn a_private_data_erasure_is_a_reason_for_the_keys_of_its_person() -> TestResult {
    on_both!(check_an_erasure_is_a_reason)
}

fn check_a_key_is_refused_after_a_freeze<S: Store>(store: S, clock: &SetClock) -> TestResult {
    use ResidentKeyStoreErrorV1::{ErasedSince, NoDestructionReason, TimeNotRead};
    let store = Rc::new(RefCell::new(store));
    let assign = |key: u8, assignment, read| {
        store
            .borrow_mut()
            .assign_resident_key([key; 16], assignment, false, read)
    };
    let highest = || store.borrow().resident_highest_time();
    let begin = |key: u8, local: &Local| {
        store
            .borrow_mut()
            .begin_resident_key_destruction([key; 16], erasure(local))
    };
    let own = private(40, 41)?;
    let shared = local(40, 43, ResidentErasureClassV1::ConsentedSharedData)?;
    let read = highest()?;
    clock.set(5_000);
    let mut coordinator = frozen(&store, &own)?;
    // Frozen between the read and the assignment, before and after its receipt.
    assert_eq!(assign(1, speech(40), read), Err(ErasedSince));
    finish(&mut coordinator, &own)?;
    assert_eq!(assign(1, speech(40), read), Err(ErasedSince));
    assert_eq!(store.borrow().resident_key([1; 16])?, None);
    // Another person, and a key without one.
    assign(2, speech(42), read)?;
    assign(
        3,
        ResidentKeyAssignmentV1::RoomSpeech { room: entity(50) },
        read,
    )?;
    let after = highest()?;
    assert_eq!(after, micros(5_000));
    assert_eq!(assign(1, speech(40), micros(5_001)), Err(TimeNotRead));
    // The other class refuses no key.
    frozen(&store, &shared)?;
    assign(1, speech(40), after)?;
    let row = store.borrow().resident_key([1; 16])?.ok_or("no row")?;
    assert_eq!(row.highest_time_read, after);
    // The erasure before the key does not cover it; the next one does, also
    // with the clock set back.
    assert_eq!(begin(1, &own), Err(NoDestructionReason));
    clock.set(10);
    let next = private(40, 45)?;
    frozen(&store, &next)?;
    begin(1, &next)?;
    Ok(())
}

#[test]
fn a_key_is_refused_if_its_person_was_erased_since_the_read() -> TestResult {
    on_both!(check_a_key_is_refused_after_a_freeze)
}

#[test]
fn an_erasure_without_a_time_refuses_no_key_and_covers_none() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    let local = private(40, 41)?;
    frozen(&store, &local)?;
    // The record kind of the freeze times is 3.
    rusqlite::Connection::open(&path)?
        .execute("DELETE FROM resident_records WHERE kind = 3", [])?;
    store
        .borrow_mut()
        .assign_resident_key([1; 16], speech(40), false, micros(0))?;
    assert_eq!(
        store
            .borrow_mut()
            .begin_resident_key_destruction([1; 16], erasure(&local)),
        Err(ResidentKeyStoreErrorV1::NoDestructionReason)
    );
    Ok(())
}

fn check_an_unrelated_damaged_request_blocks_no_key<S: Store>(
    store: S,
    clock: &SetClock,
) -> TestResult {
    use ResidentKeyStoreErrorV1::Damaged;
    let store = Rc::new(RefCell::new(store));
    let assign = |key: u8, person, read| {
        store
            .borrow_mut()
            .assign_resident_key([key; 16], speech(person), false, read)
    };
    let begin = |key: u8, local: &Local| {
        store
            .borrow_mut()
            .begin_resident_key_destruction([key; 16], erasure(local))
    };
    // A frozen request that names no class of the deletion log.
    let public = scoped(40, 41, ErasureScopeV1::PublicRecord, reference(1))?;
    let before = store.borrow().resident_highest_time()?;
    clock.set(5_000);
    frozen(&store, &public)?;
    // Frozen after the read, it could be of this person.
    assert_eq!(assign(1, 40, before), Err(Damaged));
    let after = store.borrow().resident_highest_time()?;
    assign(1, 40, after)?;
    assert_eq!(begin(1, &public), Err(Damaged));
    let own = private(40, 45)?;
    frozen(&store, &own)?;
    assign(2, 42, after)?;
    begin(1, &own)?;
    assert_eq!(facts(&store), Err(Damaged));
    Ok(())
}

#[test]
fn an_unrelated_damaged_request_blocks_no_assignment_and_no_reason() -> TestResult {
    on_both!(check_an_unrelated_damaged_request_blocks_no_key)
}

#[test]
fn an_assignment_says_when_a_newer_freeze_cannot_be_read() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    frozen(&store, &private(40, 41)?)?;
    let assign = || {
        store
            .borrow_mut()
            .assign_resident_key([1; 16], speech(40), false, micros(0))
    };
    let raw = rusqlite::Connection::open(&path)?;
    // A freeze time under a key that is no request digest; 3 is its kind.
    raw.execute_batch(
        "INSERT INTO resident_records (kind, record_key, record)
         SELECT kind, x'00', record FROM resident_records WHERE kind = 3",
    )?;
    assert_eq!(assign(), Err(ResidentKeyStoreErrorV1::Damaged));
    raw.execute_batch(
        "DELETE FROM resident_records WHERE record_key = x'00';
         ALTER TABLE erasure_records RENAME TO gone",
    )?;
    assert_eq!(assign(), Err(ResidentKeyStoreErrorV1::Unavailable));
    Ok(())
}

#[test]
fn a_destruction_that_cannot_be_written_changes_no_row() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    store
        .borrow_mut()
        .assign_resident_key([1; 16], speech(40), false, micros(0))?;
    let local = private(40, 41)?;
    frozen(&store, &local)?;
    let before = facts(&store)?.keys;
    // The record kind of the key rows is 0.
    rusqlite::Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER deny_pending AFTER UPDATE ON resident_records
         WHEN NEW.kind = 0 BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    assert_eq!(
        store
            .borrow_mut()
            .begin_resident_key_destruction([1; 16], erasure(&local)),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(facts(&store)?.keys, before);
    Ok(())
}

fn check_a_foreign_request_is_damage<S: Store>(store: S, _clock: &SetClock) -> TestResult {
    let (store, ..) = complete(store)?;
    assert_eq!(facts(&store), Err(ResidentKeyStoreErrorV1::Damaged));
    let note = ResidentRepeatNoteV1 {
        identity: private(40, 50)?.identity,
        time: micros(90),
    };
    assert_eq!(
        store.borrow_mut().note_resident_erasure_to_repeat(&note),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    Ok(())
}

#[test]
fn a_frozen_request_without_its_local_records_is_damage() -> TestResult {
    on_both!(check_a_foreign_request_is_damage)
}

fn check_a_class_the_log_has_no_entry_for<S: Store>(store: S, _clock: &SetClock) -> TestResult {
    let store = Rc::new(RefCell::new(store));
    let public = scoped(40, 41, ErasureScopeV1::PublicRecord, reference(1))?;
    frozen(&store, &public)?;
    assert_eq!(facts(&store), Err(ResidentKeyStoreErrorV1::Damaged));
    Ok(())
}

#[test]
fn a_frozen_erasure_of_another_scope_is_damage() -> TestResult {
    on_both!(check_a_class_the_log_has_no_entry_for)
}

#[test]
fn a_frozen_erasure_that_cannot_be_read_says_damaged_or_unavailable() -> TestResult {
    use ResidentKeyStoreErrorV1::{Damaged, Unavailable};
    let cases = [
        ("UPDATE erasure_records SET manifest_cbor = x'00'", Damaged),
        ("UPDATE erasure_records SET manifest_cbor = 'text'", Damaged),
        (
            "UPDATE erasure_records SET manifest_digest = x'00'",
            Damaged,
        ),
        ("UPDATE erasure_records SET request_digest = x'00'", Damaged),
        ("DELETE FROM erasure_states", Damaged),
        ("DELETE FROM erasure_evidence", Damaged),
        ("ALTER TABLE erasure_records RENAME TO gone", Unavailable),
        ("ALTER TABLE erasure_states RENAME TO gone", Unavailable),
        ("ALTER TABLE erasure_evidence RENAME TO gone", Unavailable),
    ];
    for (damage, expected) in cases {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resident.sqlite3");
        let location = path.to_str().ok_or("non-UTF-8 path")?;
        let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
        frozen(&store, &private(40, 41)?)?;
        rusqlite::Connection::open(&path)?.execute_batch(&format!(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {damage}"
        ))?;
        assert_eq!(facts(&store), Err(expected), "{damage}");
    }
    Ok(())
}

#[test]
fn a_frozen_request_without_a_time_is_returned_without_one() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    let local = private(40, 41)?;
    frozen(&store, &local)?;
    let removed = rusqlite::Connection::open(&path)?
        .execute("DELETE FROM resident_records WHERE kind = 3", [])?;
    assert_eq!(removed, 1);
    assert_eq!(
        facts(&store)?.erasures,
        [stored(&local, None, false, false)]
    );
    Ok(())
}

#[test]
fn a_freeze_is_not_written_without_its_time() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    let local = private(40, 41)?;
    let mut coordinator = submitted(&store, &local)?;
    rusqlite::Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER deny_time AFTER INSERT ON resident_records
         WHEN NEW.kind = 3 BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    let request = local.record.reference();
    assert!(coordinator
        .freeze_inventory(request, &transition())
        .is_err());
    assert_eq!(facts(&store)?.erasures, []);
    assert_eq!(facts(&store)?.highest_time, micros(0));
    Ok(())
}

#[cfg(feature = "test-support")]
#[test]
fn memory_does_not_write_a_freeze_without_its_time() -> TestResult {
    let store = Rc::new(RefCell::new(MemoryStore::new()));
    let local = private(40, 41)?;
    let mut coordinator = submitted(&store, &local)?;
    store.borrow_mut().damage_resident_highest_time_for_test();
    let request = local.record.reference();
    assert!(coordinator
        .freeze_inventory(request, &transition())
        .is_err());
    let manifest = store.borrow().read_manifest(request)?;
    let (state, _) = manifest.ok_or("no manifest")?.head_v1()?;
    let state = store.borrow().resolve_state(state)?.ok_or("no state")?;
    assert_eq!(state.freeze_position(), None);
    Ok(())
}

/// Store `value`, a `SQLite` literal, as the record of `kind` about `request`.
fn put_record(
    raw: &rusqlite::Connection,
    kind: u8,
    request: ErasureReferenceV1,
    value: &str,
) -> rusqlite::Result<usize> {
    let insert = format!(
        "INSERT OR REPLACE INTO resident_records (kind, record_key, record)
         VALUES (?1, ?2, {value})"
    );
    raw.execute(&insert, rusqlite::params![kind, request.digest()])
}

#[test]
fn a_freeze_whose_noted_time_cannot_be_read_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    let local = private(40, 41)?;
    let mut coordinator = submitted(&store, &local)?;
    let request = local.record.reference();
    // The record kind of the freeze times is 3.
    put_record(&rusqlite::Connection::open(&path)?, 3, request, "'text'")?;
    assert!(coordinator
        .freeze_inventory(request, &transition())
        .is_err());
    assert_eq!(facts(&store)?.erasures, []);
    Ok(())
}

#[test]
fn a_frozen_erasure_with_a_damaged_note_is_damage() -> TestResult {
    // The record kinds of the freeze times and the logged erasures.
    for (kind, value) in [(3, "x'ff'"), (6, "'text'")] {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("resident.sqlite3");
        let location = path.to_str().ok_or("non-UTF-8 path")?;
        let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
        let local = private(40, 41)?;
        frozen(&store, &local)?;
        let raw = rusqlite::Connection::open(&path)?;
        put_record(&raw, kind, local.record.reference(), value)?;
        assert_eq!(
            facts(&store),
            Err(ResidentKeyStoreErrorV1::Damaged),
            "{kind}"
        );
    }
    Ok(())
}

#[test]
fn a_frozen_erasure_without_its_idempotency_record_is_damage() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let store = Rc::new(RefCell::new(SqliteStore::open(location)?));
    let local = private(40, 41)?;
    frozen(&store, &local)?;
    let raw = rusqlite::Connection::open(&path)?;
    raw.execute_batch("PRAGMA foreign_keys = OFF")?;
    let removed = raw.execute(
        "DELETE FROM erasure_evidence WHERE reference_digest = ?1",
        [local.record.provenance().digest()],
    )?;
    assert_eq!(removed, 1);
    assert_eq!(facts(&store), Err(ResidentKeyStoreErrorV1::Damaged));
    Ok(())
}

#[path = "resident_times/person_erasure.rs"]
mod person_erasure;
