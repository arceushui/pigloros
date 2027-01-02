//! The key-registry command of a person key: its row and registry record
//! change together in both transactions, and between them the key file step
//! takes the key out of its key file.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, PoisonError,
};

use super::*;

use pos_core::{
    ConsentGrantAppendV1, CoreError, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyFilePortV1, ResidentKeyRemovalErrorV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1, ResidentPersonDestructionV1, ResidentPersonKeyRemovalV1,
    ResidentPersonRecordStateV1, ResidentPersonRowErrorV1, ResidentPersonRowKeyV1,
    ResidentStartFactsV1, ResidentStartQueryV1, WallTime,
};
use zeroize::Zeroizing;
use ResidentKeyRemovalErrorV1::{DoesNotFit, Unavailable};
use ResidentPersonRecordStateV1::{Active, Destroyed, DestructionPending};

const PERSON_KEY: [u8; 16] = [0x7a; 16];
const EARLIER_KEY: [u8; 16] = [0x7b; 16];
const MATERIAL: Hash = Hash::from_bytes([0x81; 32]);

type Answer = Result<(), ResidentKeyRemovalErrorV1>;

/// A key file step that records each removal it is asked for and answers
/// what `answer` says for that call, counted from one.
struct KeyFile {
    removed: Mutex<Vec<ResidentPersonKeyRemovalV1>>,
    answer: Box<dyn Fn(usize) -> Answer + Send + Sync>,
}

impl ResidentKeyFilePortV1 for KeyFile {
    fn remove_person_key(&self, removal: &ResidentPersonKeyRemovalV1) -> Answer {
        let call = {
            let mut removed = self.removed.lock().unwrap_or_else(PoisonError::into_inner);
            removed.push(*removal);
            removed.len()
        };
        (self.answer)(call)
    }

    fn seal_person_row(
        &self,
        _row: &ResidentPersonRowKeyV1,
        _content: &[u8],
    ) -> Result<Vec<u8>, ResidentPersonRowErrorV1> {
        Err(ResidentPersonRowErrorV1::Unavailable)
    }

    fn open_person_row(
        &self,
        _row: &ResidentPersonRowKeyV1,
        _sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ResidentPersonRowErrorV1> {
        Err(ResidentPersonRowErrorV1::Unavailable)
    }
}

impl KeyFile {
    fn removed(&self) -> Vec<ResidentPersonKeyRemovalV1> {
        self.removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn key_file(answer: impl Fn(usize) -> Answer + Send + Sync + 'static) -> Arc<KeyFile> {
    Arc::new(KeyFile {
        removed: Mutex::default(),
        answer: Box::new(answer),
    })
}

/// A key file step that refuses with what `refusal` holds, and removes once
/// it holds nothing.
fn answering(refusal: &Arc<Mutex<Option<ResidentKeyRemovalErrorV1>>>) -> Arc<KeyFile> {
    let refusal = refusal.clone();
    key_file(move |_| {
        refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map_or(Ok(()), Err)
    })
}

/// [`OwnedStore`], with the actor's subject key as a person key.
fn person_store() -> TestResult<OwnedStore> {
    let store = LocalStore::new(&GrantShape::standard())?;
    let owned = store.owned_roots(actor(), 1)?[0];
    let other = store.owned_roots(other_actor(), 1)?[0];
    let mut sqlite = store.sqlite()?;
    let read = sqlite.resident_highest_time()?;
    sqlite.assign_resident_person_key(PERSON_KEY, actor(), MATERIAL, read)?;
    Ok(OwnedStore {
        store,
        owned,
        other,
    })
}

/// What the start check reads of the store at `path`, which this leaves
/// unwritten.
fn facts(path: &str) -> TestResult<ResidentStartFactsV1> {
    let store = SqliteStore::open_read_only(path)?;
    Ok(store.resident_start_facts(&ResidentStartQueryV1 {
        holder: ResidentHolderV1::Gateway,
        log_grants: Vec::new(),
        principal_grant: None,
    })?)
}

/// The record state of each epoch, after checking that each record has its
/// row in the same state and each row its record.
fn states(path: &str) -> TestResult<Vec<(u64, ResidentPersonRecordStateV1)>> {
    let facts = facts(path)?;
    assert_eq!(facts.keys.len(), facts.person_records.len());
    let mut states = Vec::new();
    for record in &facts.person_records {
        let row = facts
            .keys
            .iter()
            .find(|row| {
                matches!(
                    row.assignment,
                    ResidentKeyAssignmentV1::PersonData { epoch, .. } if epoch == record.epoch
                )
            })
            .ok_or("a record without its row")?;
        assert_eq!(row.state, record.state.key_state());
        states.push((record.epoch, record.state));
    }
    states.sort_unstable_by_key(|(epoch, _)| *epoch);
    Ok(states)
}

/// How many objects the store retains: an owner result adds to them.
fn retained(path: &str) -> TestResult<i64> {
    Ok(rusqlite::Connection::open(path)?.query_row(
        "SELECT COUNT(*) FROM erasure_evidence",
        [],
        |row| row.get(0),
    )?)
}

const fn pending_under(command: &ErasureOwnerCommandV1) -> ResidentPersonRecordStateV1 {
    DestructionPending(Hash::from_bytes(command.destruction.command.digest()))
}

/// The dispatched host of `attempted` with `file` as its key file step, and
/// its key command.
fn dispatched_with(
    attempted: &Attempted,
    file: &Arc<KeyFile>,
) -> TestResult<(ErasureExecutionHostV1, ErasureOwnerCommandV1)> {
    let mut host = attempted.dispatched()?;
    host.bind_resident_key_file(file.clone());
    let key = command_of(
        &mut host,
        attempted.request,
        ErasureInventoryCategoryV1::Key,
    )?;
    Ok((host, key))
}

#[test]
fn a_person_key_leaves_its_key_file_between_the_two_transactions() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let file = {
        let (path, seen) = (path.clone(), seen.clone());
        key_file(move |_| {
            let at_the_call = states(&path).map_err(|_| Unavailable)?;
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(at_the_call);
            Ok(())
        })
    };
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let destroyed = executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(destroyed.error(), None);
    // The first transaction was committed when the key file was asked.
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        [vec![(1, pending_under(&key))]]
    );
    let erasure = facts(&path)?
        .erasures
        .first()
        .copied()
        .ok_or("not frozen")?;
    assert_eq!(erasure.identity.request, attempted.request);
    assert_eq!(erasure.identity.person, actor());
    assert_eq!(
        file.removed(),
        [ResidentPersonKeyRemovalV1 {
            key_id: PERSON_KEY,
            person: actor(),
            erasure: Some((erasure.identity, erasure.time.ok_or("no freeze time")?)),
        }]
    );
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    // A repeat of a destroyed key asks nothing of the key file.
    assert_eq!(
        executor().execute(&key, &mut host).map_err(fail)?,
        destroyed
    );
    assert_eq!(file.removed().len(), 1);
    drop(host);
    attempted.assert_effect(&destroyed)
}

/// What the host answers when `person` is assigned the person key `key_id`.
fn assigned(
    host: &mut ErasureExecutionHostV1,
    key_id: u8,
    person: EntityId,
) -> TestResult<Result<(), ErasureHostErrorV1>> {
    Ok(host.command_sender()?.assign_resident_person_key(
        [key_id; 16],
        person,
        Hash::from_bytes([key_id; 32]),
    ))
}

/// A person key's id and epoch.
type ActiveKey = Option<([u8; 16], u64)>;

/// What the host answers when asked for the active person key of `person`.
fn active(
    host: &mut ErasureExecutionHostV1,
    person: EntityId,
) -> TestResult<Result<ActiveKey, ErasureHostErrorV1>> {
    Ok(host.command_sender()?.active_resident_person_key(person))
}

/// A frozen erasure holds its subject until its receipt, also once the key is
/// destroyed. Another subject is free.
#[test]
fn a_held_subject_is_assigned_no_person_key() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let (mut host, key) = dispatched_with(&attempted, &key_file(|_| Ok(())))?;
    executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    assert_eq!(
        assigned(&mut host, 0x7c, actor())?,
        Err(ErasureHostErrorV1::Conflict)
    );
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    assert_eq!(
        active(&mut host, actor())?,
        Err(ErasureHostErrorV1::Conflict)
    );
    assert_eq!(active(&mut host, other_actor())?, Ok(None));
    assert_eq!(assigned(&mut host, 0x7d, other_actor())?, Ok(()));
    assert_eq!(active(&mut host, other_actor())?, Ok(Some(([0x7d; 16], 1))));
    // Another person's key is not handed to someone without one.
    let third = EntityId::from_ulid(ulid::Ulid::from_bytes([0x33; 16]));
    assert_eq!(active(&mut host, third)?, Ok(None));
    // Room keys: a held subject has none, and the room's own speech does.
    let room = other_actor();
    let speech = ResidentKeyAssignmentV1::RoomSpeech { room };
    let held = ResidentKeyAssignmentV1::PersonSpeech {
        room,
        person: actor(),
    };
    let free = ResidentKeyAssignmentV1::PersonSpeech {
        room,
        person: other_actor(),
    };
    {
        let mut sender = host.command_sender()?;
        assert_eq!(
            sender.resident_room_key(held),
            Err(ErasureHostErrorV1::Conflict)
        );
        assert_eq!(
            sender.assign_resident_room_key([0x11; 16], held, false),
            Err(ErasureHostErrorV1::Conflict)
        );
        for (key_id, assignment) in [([0x12; 16], speech), ([0x13; 16], free)] {
            assert_eq!(sender.resident_room_key(assignment), Ok(None));
            assert_eq!(
                sender.assign_resident_room_key(key_id, assignment, false),
                Ok(Ok(()))
            );
            let row = sender.resident_room_key(assignment)?.ok_or("no row")?;
            assert_eq!((row.key_id, row.assignment), (key_id, assignment));
        }
        assert_eq!(
            sender.assign_resident_room_key([0x12; 16], speech, false),
            Ok(Err(ResidentKeyStoreErrorV1::Conflict))
        );
    }
    // The store refuses a second key of a person, and the host says so.
    assert_eq!(
        assigned(&mut host, 0x7e, other_actor())?,
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    Ok(())
}

/// A store that can't say its highest time assigns no person key.
#[test]
fn an_unreadable_highest_time_assigns_no_person_key() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    rusqlite::Connection::open(&attempted.store.path)?.execute(
        "INSERT OR REPLACE INTO resident_records (kind, record_key, record)
         VALUES (2, x'', x'ff')",
        [],
    )?;
    assert_eq!(
        assigned(&mut attempted.host()?, 0x7d, other_actor())?,
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    Ok(())
}

/// A partial failure holds its subject while a retry is active, and no more
/// once that retry has its receipt.
#[test]
fn an_active_retry_holds_its_subject_from_a_new_person_key() -> TestResult {
    let attempted = executor_attempted(OwnedStore::new()?, Vec::new())?;
    let (receipt, unresolved) = attempted.partially_failed()?;
    let retry = ErasureRetryAdmissionV1::new(Attempted::attempt_input(
        attempted.store.head,
        attempted.bundle.reference()?,
        &unresolved,
        Some(&receipt),
    )?)?;
    attempted
        .host()?
        .command_sender()?
        .dispatch_erasure_destruction(attempted.request, &retry)?;
    assert_eq!(
        assigned(&mut attempted.host()?, 0x7c, actor())?,
        Err(ErasureHostErrorV1::Conflict)
    );
    attempted.complete_retry(&retry, &unresolved)?;
    // The subject is no longer held: the store refuses, because the actor has a key.
    assert_eq!(
        assigned(&mut attempted.host()?, 0x7c, actor())?,
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    Ok(())
}

#[test]
fn without_a_key_file_step_a_person_key_command_writes_nothing() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let mut host = attempted.dispatched()?;
    let key = command_of(
        &mut host,
        attempted.request,
        ErasureInventoryCategoryV1::Key,
    )?;
    let before = retained(&path)?;
    assert_eq!(
        executor().execute(&key, &mut host),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(
        host.command_sender()?
            .destroy_key_for_erasure(&key, subject_key(1)?)
            .map(drop),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    assert_eq!(states(&path)?, [(1, Active)]);
    assert_eq!(retained(&path)?, before);
    host.bind_resident_key_file(key_file(|_| Ok(())));
    assert_eq!(
        executor().execute(&key, &mut host).map_err(fail)?.error(),
        None
    );
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    Ok(())
}

#[test]
fn a_refused_key_file_step_keeps_the_key_pending_and_a_repeat_finishes_it() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let file = key_file(|call| match call {
        1 => Err(DoesNotFit),
        2 => Err(Unavailable),
        _ => Ok(()),
    });
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let before = retained(&path)?;
    for _ in 0..2 {
        assert_eq!(
            executor().execute(&key, &mut host),
            Err(ErasureErrorV1::ProvenanceMissing)
        );
        assert_eq!(states(&path)?, [(1, pending_under(&key))]);
        // No tombstone and no owner result, negative or positive.
        assert_eq!(retained(&path)?, before);
    }
    let destroyed = executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(destroyed.error(), None);
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    let removed = file.removed();
    assert_eq!(removed.len(), 3);
    assert!(removed.iter().all(|removal| *removal == removed[0]));
    drop(host);
    attempted.assert_effect(&destroyed)
}

#[test]
fn a_failed_first_transaction_leaves_the_key_file_alone() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let database = rusqlite::Connection::open(&path)?;
    database.execute_batch(
        "CREATE TRIGGER deny_row BEFORE UPDATE ON resident_records
         BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    let file = key_file(|_| Ok(()));
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let before = retained(&path)?;
    assert_eq!(
        executor().execute(&key, &mut host),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(file.removed(), []);
    assert_eq!(states(&path)?, [(1, Active)]);
    assert_eq!(retained(&path)?, before);
    drop(host);
    database.execute_batch("DROP TRIGGER deny_row")?;
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let destroyed = executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(destroyed.error(), None);
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    Ok(())
}

#[test]
fn a_crash_after_the_key_file_step_is_finished_by_a_repeat() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let database = rusqlite::Connection::open(&path)?;
    // Refuses only the row as destroyed, which the second transaction writes.
    // It is added before the host opens: a change that another connection
    // makes later would make the host refuse its own write first.
    database.execute_batch(
        "CREATE TRIGGER deny_row BEFORE UPDATE ON resident_records
         WHEN instr(NEW.record, CAST('Destroyed' AS BLOB)) > 0
         BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    let file = key_file(|_| Ok(()));
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let before = retained(&path)?;
    // The second transaction fails: neither it nor the owner result is kept.
    assert_eq!(
        executor().execute(&key, &mut host),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    assert_eq!(file.removed().len(), 1);
    assert_eq!(states(&path)?, [(1, pending_under(&key))]);
    assert_eq!(retained(&path)?, before);
    drop(host);
    database.execute_batch("DROP TRIGGER deny_row")?;
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let destroyed = executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(destroyed.error(), None);
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    assert_eq!(file.removed().len(), 2);
    drop(host);
    attempted.assert_effect(&destroyed)
}

#[test]
fn a_key_without_a_person_key_row_never_asks_the_key_file() -> TestResult {
    let attempted = executor_attempted(OwnedStore::new()?, Vec::new())?;
    let file = key_file(|_| Err(Unavailable));
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let destroyed = executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(destroyed.error(), None);
    assert_eq!(file.removed(), []);
    drop(host);
    attempted.assert_effect(&destroyed)
}

/// An earlier person key of the actor that was lost, and the live one.
fn two_epochs(store: &mut dyn SeedStore) -> TestResult {
    let read = store.resident_highest_time()?;
    store.assign_resident_person_key(EARLIER_KEY, actor(), Hash::from_bytes([0x80; 32]), read)?;
    store.record_resident_person_key_lost(EARLIER_KEY)?;
    store.assign_resident_person_key(PERSON_KEY, actor(), MATERIAL, read)?;
    Ok(())
}

#[test]
fn a_driven_erasure_destroys_every_epoch_once_its_key_file_answers() -> TestResult {
    let request = request_of(1)?;
    for adapter in ADAPTERS {
        let (mut fixture, ()) = Fixture::open(
            adapter,
            &GrantShape::standard(),
            (driver_case()?, 4_096),
            |store| {
                driver_timelines(&mut *store)?;
                two_epochs(store)
            },
        )?;
        let file = key_file(|call| match call {
            1 => Err(Unavailable),
            2 => Err(DoesNotFit),
            _ => Ok(()),
        });
        submitted(&mut fixture.host, 1, ErasureScopeV1::PrivateSubjectData)?;
        for _ in 0..2 {
            fixture.host.bind_resident_key_file(file.clone());
            assert_eq!(
                driver().drive(&mut fixture.host, request).map(drop),
                Err(ErasureHostErrorV1::AdapterFailure),
                "{adapter:?}"
            );
            fixture = fixture.restarted()?;
        }
        fixture.host.bind_resident_key_file(file.clone());
        let receipt = finalized(driver().drive(&mut fixture.host, request)?)?;
        assert_eq!(receipt.lifecycle(), ErasureLifecycleV1::PartialFailure);
        let mut keys = Vec::new();
        for acknowledgement in receipt.acknowledgements() {
            if class_of(acknowledgement.owner)? == "key-registry" {
                keys.push(acknowledgement.outcome);
            }
        }
        assert_eq!(
            keys,
            [ErasureAcknowledgementOutcomeV1::Acknowledged; 2],
            "{adapter:?}"
        );
        // Only the live key was in the key file, and a pass asked for it once.
        let removed = file.removed();
        assert_eq!(removed.len(), 3, "{adapter:?}");
        assert!(removed.iter().all(|removal| removal.key_id == PERSON_KEY));
        if let Some(store) = &fixture.sqlite {
            assert_eq!(states(&store.path)?, [(1, Destroyed), (2, Destroyed)]);
        }
    }
    Ok(())
}

/// An erasure pinned to a revoked bundle leaves the key pending. The next
/// erasure finishes it under the authorization it has, and names the first
/// erasure to the key file, without any start check in between.
#[test]
fn a_new_erasure_finishes_a_key_that_an_earlier_one_left_pending() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let refusing = Arc::new(AtomicBool::new(true));
    let file = {
        let refusing = refusing.clone();
        key_file(move |_| {
            (!refusing.load(Ordering::SeqCst))
                .then_some(())
                .ok_or(DoesNotFit)
        })
    };
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    assert_eq!(
        executor().execute(&key, &mut host),
        Err(ErasureErrorV1::ProvenanceMissing)
    );
    drop(host);
    let revoked = attempted.bundle.signer_key_id.clone();
    let mut rotated = rotated_bundle(&attempted.store)?;
    rotated.host_timelines = required_host_timelines();
    rotated.issued_by = OTHER_ROOT.to_owned();
    let case = Case::signed(&rotated, &other_root(), &[revoked.as_str()])?;
    let mut host = attempted.store.host(&case, 4_096)?;
    host.bind_resident_key_file(file.clone());
    let driver = LocalErasureDriverV1::new(signer_of(rotated_signer(), 2));
    // The pinned attempt destroys no key while the key file step refuses. It
    // erases the next thing it holds, which it can no longer acknowledge.
    let before = retained(&path)?;
    assert!(driver.drive(&mut host, attempted.request).is_err());
    assert_eq!(states(&path)?, [(1, pending_under(&key))]);
    assert!(retained(&path)? > before);
    // The execution and the drive each asked the key file step once.
    assert_eq!(file.removed().len(), 2);
    refusing.store(false, Ordering::SeqCst);
    submitted(&mut host, 2, ErasureScopeV1::PrivateSubjectData)?;
    let receipt = finalized(driver.drive(&mut host, request_of(2)?)?)?;
    let mut keys = Vec::new();
    for acknowledgement in receipt.acknowledgements() {
        if class_of(acknowledgement.owner)? == "key-registry" {
            keys.push(acknowledgement.outcome);
        }
    }
    assert_eq!(keys, [ErasureAcknowledgementOutcomeV1::Acknowledged]);
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    let removed = file.removed();
    assert_eq!(removed.len(), 3);
    assert_eq!(removed[2], removed[0]);
    assert_eq!(
        removed[2].erasure.map(|(identity, _)| identity.request),
        Some(attempted.request)
    );
    // The key is destroyed under the first command's authorization.
    let first = subject_key_destruction(Hash::from_bytes(key.destruction.command.digest()))?;
    let registry = attempted
        .store
        .sqlite()?
        .load_key_registry()?
        .ok_or("no key registry")?;
    assert_eq!(
        registry
            .tombstone(subject_key(1)?)
            .map(|tombstone| tombstone.deletion_receipt),
        Some(deletion_receipt(&first))
    );
    Ok(())
}

#[test]
fn a_key_that_a_start_made_pending_is_finished_by_the_command() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let entry = Hash::from_bytes([0x55; 32]);
    attempted
        .store
        .sqlite()?
        .begin_resident_person_key_destruction(
            PERSON_KEY,
            ResidentPersonDestructionV1::LogEntry(entry),
        )?;
    let file = key_file(|_| Ok(()));
    let (mut host, key) = dispatched_with(&attempted, &file)?;
    let destroyed = executor().execute(&key, &mut host).map_err(fail)?;
    assert_eq!(destroyed.error(), None);
    assert_eq!(states(&path)?, [(1, Destroyed)]);
    // The log entry already names the key, so no erasure is handed on.
    assert_eq!(
        file.removed(),
        [ResidentPersonKeyRemovalV1 {
            key_id: PERSON_KEY,
            person: actor(),
            erasure: None,
        }]
    );
    drop(host);
    let receipt = deletion_receipt(&subject_key_destruction(entry)?);
    assert_eq!(
        attempted.store.elo1(&destroyed)?.effect_digest,
        ErasureReferenceV1::from_digest(*receipt.as_bytes())
    );
    Ok(())
}

#[test]
fn the_host_changes_no_person_record_alone() -> TestResult {
    let attempted = executor_attempted(person_store()?, Vec::new())?;
    let path = attempted.store.path.clone();
    let mut host = attempted.dispatched()?;
    let timeline = erasure_host_timeline()?;
    let destruction = subject_key_destruction(Hash::from_bytes([0x77; 32]))?;
    assert_eq!(
        host.command_sender()?
            .begin_key_registry_destruction(timeline, destruction)
            .map(drop),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    assert_eq!(
        host.command_sender()?
            .complete_key_registry_destruction(
                timeline,
                destruction,
                deletion_receipt(&destruction)
            )
            .map(drop),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    assert_eq!(states(&path)?, [(1, Active)]);
    Ok(())
}

/// The driver content with the actor's person key, and one recording that
/// only that key can read.
fn readable_by_the_person_key(store: &mut dyn SeedStore) -> TestResult {
    driver_timelines(&mut *store)?;
    let read = store.resident_highest_time()?;
    store.assign_resident_person_key(PERSON_KEY, actor(), MATERIAL, read)?;
    let verifier = TestOnlyStructuralOwnerVerifier {
        recording_data_class: ArtifactDataClassV1::PrivateSubjectData,
        recording_keys: vec![pos_core::ArtifactKeyDependencyV1 {
            identity: subject_key(1)?,
            material_digest: MATERIAL,
            private_material_required: true,
        }],
    };
    let timeline = memory_owned_timeline();
    let (owner_id, root_address, inputs) =
        prepare_repro_manifest_inputs(0x51, timeline, &verifier)?;
    let batch = prepare_artifact_registration_batch_v1(
        owner_id,
        root_address,
        Some(timeline),
        inputs,
        &verifier,
    )?;
    close_repro_manifest_recording(&mut *store, &batch)?;
    EventStore::commit_artifact_registration_batch(store, batch)?;
    Ok(())
}

/// The categories of the commands of `request` that have no acknowledgement.
fn outstanding(
    host: &mut ErasureExecutionHostV1,
    request: ErasureReferenceV1,
) -> TestResult<Vec<ErasureInventoryCategoryV1>> {
    Ok(host
        .command_sender()?
        .dispatched_owner_commands(request)?
        .iter()
        .map(|command| command.destruction.category)
        .collect())
}

/// How many of `categories` are `category`.
fn count(categories: &[ErasureInventoryCategoryV1], category: ErasureInventoryCategoryV1) -> usize {
    categories.iter().filter(|held| **held == category).count()
}

/// While a key file refuses, everything that does not need the key gone is
/// erased. What waits for it follows once the key is gone, after a restart
/// and without a new request.
#[test]
fn a_refused_key_erases_the_rest_and_what_waits_for_it_follows() -> TestResult {
    use ErasureInventoryCategoryV1::{Artifact, Key, Replica};

    let request = request_of(1)?;
    for adapter in ADAPTERS {
        for refused_with in [DoesNotFit, Unavailable] {
            let (mut fixture, ()) = Fixture::open(
                adapter,
                &GrantShape::standard(),
                (driver_case()?, 4_096),
                readable_by_the_person_key,
            )?;
            let refusal = Arc::new(Mutex::new(Some(refused_with)));
            let file = answering(&refusal);
            submitted(&mut fixture.host, 1, ErasureScopeV1::PrivateSubjectData)?;
            fixture.host.bind_resident_key_file(file.clone());
            assert_eq!(
                driver().drive(&mut fixture.host, request).map(drop),
                Err(ErasureHostErrorV1::AdapterFailure),
                "{adapter:?}"
            );
            // Left are the key, what only it can read, and the replica.
            let waiting = outstanding(&mut fixture.host, request)?;
            let (keys, artifacts, replicas) = (
                count(&waiting, Key),
                count(&waiting, Artifact),
                count(&waiting, Replica),
            );
            assert!(keys > 0 && artifacts > 0 && replicas > 0, "{adapter:?}");
            assert_eq!(keys + artifacts + replicas, waiting.len(), "{adapter:?}");

            *refusal.lock().unwrap_or_else(PoisonError::into_inner) = None;
            fixture = fixture.restarted()?;
            fixture.host.bind_resident_key_file(file.clone());
            let receipt = finalized(driver().drive(&mut fixture.host, request)?)?;
            // What waited was redacted, not given up on.
            let mut redacted = 0;
            let mut payloads = Vec::new();
            for acknowledgement in receipt.acknowledgements() {
                let class = class_of(acknowledgement.owner)?;
                if class == "artifact-store"
                    && acknowledgement.outcome == ErasureAcknowledgementOutcomeV1::Acknowledged
                {
                    redacted += 1;
                } else if class == "timeline-payload" {
                    payloads.push(acknowledgement.outcome);
                }
            }
            // The Timeline payload waited too. On SQLite the recording's rows
            // are also in a table that a served host never writes, which
            // counts as content in clear.
            let payload = match adapter {
                Adapter::Memory => ErasureAcknowledgementOutcomeV1::Acknowledged,
                Adapter::Sqlite => ErasureAcknowledgementOutcomeV1::Negative,
            };
            assert_eq!(payloads, [payload], "{adapter:?}");
            assert_eq!(redacted + payloads.len(), artifacts, "{adapter:?}");
        }
    }
    Ok(())
}

/// One store command of [`LocalErasureDriverV1::advance`] after another, up
/// to the one that finds nothing to do.
fn advanced_pass(
    driver: &LocalErasureDriverV1,
    host: &mut ErasureExecutionHostV1,
) -> TestResult<usize> {
    let mut steps = 0;
    while driver.advance(host)?.step != LocalErasureStepV1::Idle {
        steps += 1;
    }
    Ok(steps)
}

/// Every try of a key step copies and measures a key file, so a pass tries a
/// refused one once, however many commands it runs after it.
#[test]
fn a_pass_asks_a_refusing_key_file_once() -> TestResult {
    for adapter in ADAPTERS {
        let (mut fixture, ()) = Fixture::open(
            adapter,
            &GrantShape::standard(),
            (driver_case()?, 4_096),
            readable_by_the_person_key,
        )?;
        let file = key_file(|_| Err(DoesNotFit));
        fixture.host.bind_resident_key_file(file.clone());
        submitted(&mut fixture.host, 1, ErasureScopeV1::PrivateSubjectData)?;
        let driver = driver();
        assert!(
            advanced_pass(&driver, &mut fixture.host)? > 1,
            "{adapter:?}"
        );
        assert_eq!(file.removed().len(), 1, "{adapter:?}");
        // The next pass asks again, once.
        assert_eq!(advanced_pass(&driver, &mut fixture.host)?, 0);
        assert_eq!(file.removed().len(), 2, "{adapter:?}");
    }
    Ok(())
}

/// The bytes that the write-ahead log of `store` holds: none after a purge.
fn logged(store: &LocalStore) -> TestResult<u64> {
    Ok(std::fs::metadata(format!("{}-wal", store.path))?.len())
}

/// The local replica waits for a refused key, so the database file is purged
/// ahead of it, with no owner result. A purge that fails holds nothing up and
/// pauses; a restart tries at once.
#[test]
fn what_is_erased_is_purged_while_the_replica_waits() -> TestResult {
    let request = request_of(1)?;
    let (mut fixture, ()) = Fixture::open(
        Adapter::Sqlite,
        &GrantShape::standard(),
        (driver_case()?, 4_096),
        readable_by_the_person_key,
    )?;
    fixture
        .host
        .bind_resident_key_file(key_file(|_| Err(DoesNotFit)));
    submitted(&mut fixture.host, 1, ErasureScopeV1::PrivateSubjectData)?;
    let store = fixture.sqlite.as_ref().ok_or("no store")?;
    let (used, fresh) = (driver(), driver());
    // A held reader keeps the purge from emptying the log.
    let reader = held_reader(store)?;
    assert_eq!(
        used.drive(&mut fixture.host, request).map(drop),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    assert!(logged(store)? > 0);
    drop(reader);
    let results = retained(&store.path)?;
    // The pause keeps the next pass from trying, and a new driver has none.
    for (driver, purged) in [(used, false), (fresh, true)] {
        assert_eq!(
            driver.drive(&mut fixture.host, request).map(drop),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(logged(store)? == 0, purged);
    }
    assert_eq!(retained(&store.path)?, results);
    Ok(())
}

/// Only a key file that refuses is passed over: a store that refuses the key
/// step stops the pass at its first command, a key command.
#[test]
fn a_store_that_refuses_the_key_step_stops_the_pass() -> TestResult {
    let request = request_of(1)?;
    let (mut fixture, ()) = Fixture::open(
        Adapter::Sqlite,
        &GrantShape::standard(),
        (driver_case()?, 4_096),
        readable_by_the_person_key,
    )?;
    let path = fixture.sqlite.as_ref().ok_or("no store")?.path.clone();
    rusqlite::Connection::open(path)?.execute_batch(
        "CREATE TRIGGER deny_row BEFORE UPDATE ON resident_records
         WHEN instr(NEW.record, CAST('DestructionPending' AS BLOB)) > 0
         BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    fixture = fixture.restarted()?;
    let file = key_file(|_| Ok(()));
    fixture.host.bind_resident_key_file(file.clone());
    submitted(&mut fixture.host, 1, ErasureScopeV1::PrivateSubjectData)?;
    let mut acknowledged = 0;
    let error = loop {
        match driver().step(&mut fixture.host, request) {
            Ok(LocalErasureStepV1::Idle) => break None,
            Ok(step) => {
                acknowledged += usize::from(matches!(step, LocalErasureStepV1::Acknowledged(_)));
            }
            Err(error) => break Some(error),
        }
    };
    assert_eq!(
        (acknowledged, error),
        (0, Some(ErasureHostErrorV1::AdapterFailure))
    );
    assert_eq!(file.removed(), []);
    Ok(())
}

/// The resident key rows of a host's store are reached through its command
/// sender, and not in a store that records no erasure store identity.
#[test]
fn the_host_reaches_its_resident_key_rows() -> TestResult {
    let time = WallTime::from_micros(7);
    for adapter in ADAPTERS {
        let (mut fixture, ()) = Fixture::local(adapter, &GrantShape::standard(), 4_096, |store| {
            store.create_timeline_with_meta(host_timeline_meta()?)?;
            Ok(())
        })?;
        let mut sender = fixture.host.command_sender()?;
        sender.with_resident_key_store(|store| store.raise_resident_highest_time(time))??;
        assert_eq!(
            sender.with_resident_key_store(|store| store.resident_highest_time())??,
            time
        );
    }
    let mut bare = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    assert!(bare
        .command_sender()?
        .with_resident_key_store(|_| ())
        .is_err());
    Ok(())
}

/// The status learns why a fresh erasure request would be refused: the
/// operator's record, or a trust admission that has expired.
#[test]
fn the_host_says_why_a_fresh_request_is_refused() -> TestResult {
    for adapter in ADAPTERS {
        for (clock, closed, expected) in [
            (present as fn() -> u64, false, Ok(())),
            (
                present,
                true,
                Err(LocalErasureSubmitErrorV1::OperatorClosed),
            ),
            (
                after_trust_expiry,
                false,
                Err(LocalErasureSubmitErrorV1::AdmissionsClosed),
            ),
        ] {
            let mut case = local_case()?;
            case.clock = clock;
            let (mut fixture, _) =
                Fixture::open(adapter, &GrantShape::standard(), (case, 4_096), |store| {
                    let state = if closed {
                        ErasureAdmissionsStateV1::Closed
                    } else {
                        ErasureAdmissionsStateV1::Open
                    };
                    Ok(store.set_erasure_admissions(state)?)
                })?;
            assert_eq!(
                fixture.host.command_sender()?.local_erasure_admission(),
                expected,
                "{adapter:?}"
            );
        }
    }
    let mut bare = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    assert_eq!(
        bare.command_sender()?.local_erasure_admission(),
        Err(LocalErasureSubmitErrorV1::Unserved)
    );
    Ok(())
}

/// The host's grant append is the store's under the Timeline's fence, and it
/// says an erasure runs from its submission on.
#[test]
fn the_host_appends_as_its_store_does_and_tells_a_running_erasure() -> TestResult {
    let owned = person_store()?;
    let mut host = owned.store.host(&local_case()?, 4_096)?;
    let registry = KeyRegistryStateV1::new();
    let grant = ConsentGrantAppendV1 {
        timeline: owned.owned,
        expected_registry: &registry,
        signer: subject_key(1)?,
        grantor: actor(),
        person_key_epoch: 1,
    };
    let unreached = || CoreError::Storage("unreached".to_owned());
    let mut sender = host.command_sender()?;
    let refused = sender.append_consent_grant(&grant, &mut |_| Err(unreached()), &mut |_, _, _| {
        Err(unreached())
    });
    assert_eq!(refused, Err(ErasureHostErrorV1::AdapterFailure));
    assert_eq!(sender.erasure_is_running(), Ok(false));
    submitted(&mut host, 1, ErasureScopeV1::PrivateSubjectData)?;
    assert_eq!(host.command_sender()?.erasure_is_running(), Ok(true));
    Ok(())
}

/// A host without a submission authority can't say who is held.
#[test]
fn a_host_without_a_submission_authority_cannot_tell_a_running_erasure() -> TestResult {
    let mut host = ErasureExecutionHostV1::open_with_authority(
        StoreConfig::Memory,
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::from_maximum_requests(8)?,
    )?;
    assert_eq!(
        host.command_sender()?.erasure_is_running(),
        Err(ErasureHostErrorV1::AuthorizationDenied)
    );
    Ok(())
}

/// The driver content with the actor's person key.
fn person_keyed(store: &mut dyn SeedStore) -> TestResult {
    driver_timelines(&mut *store)?;
    let read = store.resident_highest_time()?;
    store.assign_resident_person_key(PERSON_KEY, actor(), MATERIAL, read)?;
    Ok(())
}

/// Once every row of the actor's Timeline is sealed and their key is
/// destroyed, its payload is erased, and the receipt is signed over that. A
/// Timeline with more bytes than one store command reads takes more than one.
#[test]
fn sealed_payload_is_erased_once_the_person_key_is_destroyed() -> TestResult {
    const LARGEST: usize = 262_144;
    let request = request_of(1)?;
    for adapter in ADAPTERS {
        // One store command reads at most 8 MiB of stored rows.
        for (events, unfinished) in [(2, 0), (40, 1)] {
            let (mut fixture, ()) = Fixture::open(
                adapter,
                &GrantShape::standard(),
                (driver_case()?, 4_096),
                person_keyed,
            )?;
            let draft = pos_core::EventDraft::new(
                actor(),
                pos_core::Kind::new("subject.note.v1"),
                CanonicalBytes::from_vec(vec![7; LARGEST]),
            );
            for _ in 0..events {
                fixture.host.command_sender()?.append_bounded(
                    memory_owned_timeline(),
                    std::slice::from_ref(&draft),
                    events,
                )?;
            }
            fixture.host.bind_resident_key_file(key_file(|_| Ok(())));
            submitted(&mut fixture.host, 1, ErasureScopeV1::PrivateSubjectData)?;
            let driver = driver();
            let mut paused = 0;
            let receipt = loop {
                match driver.step(&mut fixture.host, request)? {
                    LocalErasureStepV1::Finalized(receipt) => break *receipt,
                    LocalErasureStepV1::Unfinished => paused += 1,
                    LocalErasureStepV1::Idle => return Err("no receipt".into()),
                    _ => {}
                }
            };
            assert_eq!(paused, unfinished, "{adapter:?}");
            let mut payload = Vec::new();
            for acknowledgement in receipt.acknowledgements() {
                if class_of(acknowledgement.owner)? == "timeline-payload" {
                    payload.push(acknowledgement.outcome);
                }
            }
            assert_eq!(
                payload,
                [ErasureAcknowledgementOutcomeV1::Acknowledged],
                "{adapter:?}"
            );
            assert_evaluated_rows(&receipt)?;
        }
    }
    Ok(())
}

/// A `timeline-payload` effect saying that the content is destroyed is signed
/// only while every person key of the subject is destroyed.
#[test]
fn the_signer_signs_a_destroyed_payload_only_without_a_live_person_key() -> TestResult {
    let request = request_of(1)?;
    let signer = signer_of(erasure_signer(), 1);
    for (keyed, expected) in [
        (false, Ok(())),
        (true, Err(ErasureHostErrorV1::AuthorizationDenied)),
    ] {
        let store = LocalStore::new(&GrantShape::standard())?;
        if keyed {
            driver_content(&mut store.sqlite()?)?;
        } else {
            driver_timelines(&mut store.sqlite()?)?;
        }
        let mut host = store.host(&driver_case()?, 4_096)?;
        submitted(&mut host, 1, ErasureScopeV1::PrivateSubjectData)?;
        driven_steps(&mut host, |step| {
            matches!(step, LocalErasureStepV1::Dispatched(_))
        })?;
        let destruction = host
            .command_sender()?
            .dispatched_owner_commands(request)?
            .into_iter()
            .map(|command| command.destruction)
            .find(|destruction| {
                class_of(destruction.owner).is_ok_and(|class| class == "timeline-payload")
            })
            .ok_or("no timeline-payload command")?;
        let record = LocalErasureArtifactDispositionV1 {
            request,
            artifact_class: destruction.target.artifact_class,
            artifact_digest: destruction.target.artifact_digest,
            redaction: LocalErasureRedactionV1::Destroyed,
            replay_claim_to: ErasureReplayClaimV1::StructuralOnly,
        };
        let prepared = PreparedLocalOwnerEffectV1::new(
            LocalOwnerEffectV1::ArtifactDisposition(record.to_canonical_cbor()?),
            LocalOwnerResultBindingV1 {
                request,
                attempt: destruction.provenance,
                obligation: destruction.obligation,
                command: destruction.command,
                owner_ref: destruction.owner,
                error: None,
            },
        )?;
        let effect = prepared.effect_object().ok_or("no effect record")?;
        store.retain(&[
            effect.canonical_cbor().to_vec(),
            prepared.owner_result().canonical_cbor().to_vec(),
        ])?;
        let owner_result = prepared.owner_result().reference();
        let answer = signer
            .sign(
                &mut host,
                LocalErasureSigningRequestV1::OwnerResult { owner_result },
            )
            .map(drop);
        assert_eq!(answer, expected, "{keyed}");
    }
    Ok(())
}
