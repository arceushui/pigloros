//! A record of the resident key store that cannot be read, written or removed
//! refuses the port method that needs it, and the method changes nothing.
#![cfg(feature = "sqlite")]

use std::num::NonZeroU64;

use pos_core::{
    EntityId, ErasureReferenceV1, EventId, Hash, ResidentErasureClassV1, ResidentErasureIdentityV1,
    ResidentFileNoteV1, ResidentGrantRefV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentLoggedErasureV1, ResidentNotedFileV1,
    ResidentRepeatNoteV1, ResidentStartActionsV1, ResidentStartQueryV1, ResidentWithdrawnV1,
    TimelineId, WallTime,
};
use pos_store::sqlite::SqliteStore;
use rusqlite::{params, types::Value, Connection};
use tempfile::tempdir;
use ulid::Ulid;

use ResidentKeyStoreErrorV1::{Conflict, Damaged, NotFound, Unavailable};

type TestResult = Result<(), Box<dyn std::error::Error>>;

type Step = fn(&mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1>;

/// What is prepared, how the store is damaged, what is asked and the refusal.
type Case = (Step, Damage, Step, ResidentKeyStoreErrorV1);

/// The record kinds of the table.
const KEY: u8 = 0;
const FILES: u8 = 1;
const HIGHEST_TIME: u8 = 2;
const FREEZE_TIME: u8 = 3;
const GRANT_ENDING: u8 = 4;
const RETENTION_ENDING: u8 = 5;
const LOGGED_ERASURE: u8 = 6;
const WITHDRAWN: u8 = 8;
const REPEAT: u8 = 9;
const ERASED_KEY: u8 = 10;
const GRANT_KEY: u8 = 11;

const UNREAD: WallTime = WallTime::from_micros(0);
const MEMORY_KEY: [u8; 16] = [1; 16];
const SPEECH_KEY: [u8; 16] = [2; 16];
const NEW_KEY: [u8; 16] = [9; 16];
const ROOM: [u8; 16] = [21; 16];
const REQUEST: ErasureReferenceV1 = ErasureReferenceV1::from_digest([181; 32]);

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

const GRANT: ResidentGrantRefV1 = ResidentGrantRefV1 {
    timeline: TimelineId::from_ulid(Ulid::from_bytes([23; 16])),
    event: EventId::from_ulid(Ulid::from_bytes([24; 16])),
};

/// The record key of [`GRANT`].
fn grant_key() -> Vec<u8> {
    [[23; 16], [24; 16]].concat()
}

const MEMORY: ResidentKeyAssignmentV1 = ResidentKeyAssignmentV1::Memory {
    room: entity(21),
    person: entity(22),
    grant: GRANT,
    grant_digest: Hash::from_bytes([25; 32]),
};

const SPEECH: ResidentKeyAssignmentV1 = ResidentKeyAssignmentV1::PersonSpeech {
    room: entity(21),
    person: entity(22),
};

const WITHDRAWAL: ResidentWithdrawnV1 = ResidentWithdrawnV1 {
    room: entity(21),
    person: entity(22),
    grant: GRANT,
    grant_digest: Hash::from_bytes([25; 32]),
    time: WallTime::from_micros(700),
};

const REPEAT_NOTE: ResidentRepeatNoteV1 = ResidentRepeatNoteV1 {
    identity: ResidentErasureIdentityV1 {
        request: REQUEST,
        erasure_id: Ulid::from_bytes([26; 16]),
        person: entity(22),
        class: ResidentErasureClassV1::PrivateSubjectData,
    },
    time: WallTime::from_micros(90),
};

enum Damage {
    Nothing,
    /// A record that cannot be read as bytes.
    Unreadable(u8, Vec<u8>),
    /// A record that does not decode.
    Undecodable(u8, Vec<u8>),
    NoWrite(u8),
    NoRemove(u8),
    Sql(&'static str),
}

impl Damage {
    fn apply(&self, raw: &Connection) -> rusqlite::Result<()> {
        match self {
            Self::Nothing => Ok(()),
            Self::Unreadable(kind, key) => put(raw, *kind, key, "'text'"),
            Self::Undecodable(kind, key) => put(raw, *kind, key, "x'ff'"),
            Self::NoWrite(kind) => deny(raw, "INSERT", "NEW", *kind),
            Self::NoRemove(kind) => deny(raw, "DELETE", "OLD", *kind),
            Self::Sql(sql) => raw.execute_batch(sql),
        }
    }
}

fn put(raw: &Connection, kind: u8, key: &[u8], value: &str) -> rusqlite::Result<()> {
    let insert = format!(
        "INSERT OR REPLACE INTO resident_records (kind, record_key, record)
         VALUES (?1, ?2, {value})"
    );
    raw.execute(&insert, params![kind, key]).map(drop)
}

fn deny(raw: &Connection, change: &str, row: &str, kind: u8) -> rusqlite::Result<()> {
    raw.execute_batch(&format!(
        "CREATE TRIGGER deny BEFORE {change} ON resident_records
         WHEN {row}.kind = {kind} BEGIN SELECT RAISE(ABORT, 'denied'); END"
    ))
}

fn records(raw: &Connection) -> rusqlite::Result<Vec<(u8, Vec<u8>, Value)>> {
    let mut all =
        raw.prepare("SELECT kind, record_key, record FROM resident_records ORDER BY 1, 2")?;
    let rows = all
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect();
    rows
}

/// Each case runs on its own store, which holds a memory and a speech key.
fn refuses(cases: Vec<Case>) -> TestResult {
    for (number, (prepare, damage, act, expected)) in cases.into_iter().enumerate() {
        let directory = tempdir()?;
        let path = directory.path().join("resident.sqlite3");
        let mut store = SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?;
        store.assign_resident_key(MEMORY_KEY, MEMORY, false, UNREAD)?;
        store.assign_resident_key(SPEECH_KEY, SPEECH, false, UNREAD)?;
        prepare(&mut store)?;
        let raw = Connection::open(&path)?;
        damage.apply(&raw)?;
        let before = records(&raw)?;
        assert_eq!(act(&mut store), Err(expected), "case {number}");
        assert_eq!(records(&raw)?, before, "case {number}");
    }
    Ok(())
}

/// Prepare nothing: the two assigned keys are enough.
fn as_assigned(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.resident_highest_time().map(drop)
}

fn assign_speech(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.assign_resident_key(NEW_KEY, SPEECH, false, UNREAD)
}

fn assign_memory(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.assign_resident_key(NEW_KEY, MEMORY, false, UNREAD)
}

#[test]
fn an_assignment_is_refused_if_a_record_it_needs_cannot_be_read() -> TestResult {
    let cases = [
        (KEY, NEW_KEY.to_vec(), assign_speech as Step),
        (ERASED_KEY, NEW_KEY.to_vec(), assign_speech),
        (RETENTION_ENDING, ROOM.to_vec(), assign_speech),
        (FREEZE_TIME, vec![0; 32], assign_speech),
        (GRANT_ENDING, grant_key(), assign_memory),
        (GRANT_KEY, grant_key(), assign_memory),
    ];
    let mut cases: Vec<Case> = cases
        .into_iter()
        .map(|(kind, key, act)| {
            (
                as_assigned as Step,
                Damage::Unreadable(kind, key),
                act,
                Damaged,
            )
        })
        .collect();
    let no_time = Damage::Undecodable(FREEZE_TIME, vec![0; 32]);
    cases.push((as_assigned, no_time, assign_speech, Damaged));
    refuses(cases)
}

fn lose_the_memory_key(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.record_resident_key_lost(MEMORY_KEY)
}

fn erase(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.erase_resident_key(MEMORY_KEY)
}

fn finish(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.finish_resident_key_destruction(SPEECH_KEY)
}

fn end_retention(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.end_resident_room_retention(entity(21)).map(drop)
}

#[test]
fn a_change_of_a_row_is_all_or_nothing() -> TestResult {
    let lost = lose_the_memory_key as Step;
    let grant_record = || Damage::Unreadable(GRANT_KEY, grant_key());
    let speech_row = || Damage::Undecodable(KEY, SPEECH_KEY.to_vec());
    refuses(vec![
        (as_assigned, speech_row(), finish, Damaged),
        (lost, grant_record(), erase, Damaged),
        (lost, Damage::NoRemove(GRANT_KEY), erase, Unavailable),
        // The row and its grant record come back.
        (lost, Damage::NoWrite(ERASED_KEY), erase, Unavailable),
        (
            as_assigned,
            Damage::Unreadable(RETENTION_ENDING, ROOM.to_vec()),
            end_retention,
            Damaged,
        ),
        (as_assigned, speech_row(), end_retention, Damaged),
        (
            as_assigned,
            Damage::NoWrite(KEY),
            end_retention,
            Unavailable,
        ),
        // The rows and the highest time are written before this one.
        (
            as_assigned,
            Damage::NoWrite(RETENTION_ENDING),
            end_retention,
            Unavailable,
        ),
    ])
}

const fn file_note(logged_erasures: Vec<ResidentLoggedErasureV1>) -> ResidentFileNoteV1 {
    ResidentFileNoteV1 {
        file: ResidentNotedFileV1 {
            file_id: [1; 16],
            number: NonZeroU64::new(3),
        },
        logged_erasures,
        logged_grants: Vec::new(),
    }
}

fn note_a_logged_erasure(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    let logged = ResidentLoggedErasureV1 {
        request: REQUEST,
        person: entity(22),
        time: WallTime::from_micros(5),
    };
    store.note_resident_key_file(ResidentHolderV1::Gateway, &file_note(vec![logged]))
}

#[test]
fn a_file_note_is_all_or_nothing() -> TestResult {
    let request = || REQUEST.digest().to_vec();
    let cases = [
        // The noted files are keyed by the holder's code.
        (Damage::Undecodable(FILES, vec![0]), Damaged),
        (Damage::NoWrite(FILES), Unavailable),
        (Damage::NoWrite(LOGGED_ERASURE), Unavailable),
        (Damage::Undecodable(FREEZE_TIME, request()), Damaged),
        (Damage::Undecodable(WITHDRAWN, vec![0; 32]), Damaged),
    ];
    refuses(
        cases
            .into_iter()
            .map(|(damage, expected)| {
                let note = note_a_logged_erasure as Step;
                (as_assigned as Step, damage, note, expected)
            })
            .collect(),
    )
}

fn note_the_withdrawal(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.note_resident_withdrawal(&WITHDRAWAL)
}

fn note_the_repeat(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.note_resident_erasure_to_repeat(&REPEAT_NOTE)
}

fn end_the_repeat(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.end_resident_erasure_to_repeat(REQUEST)
}

#[test]
fn a_note_is_refused_if_a_record_it_needs_cannot_be_read() -> TestResult {
    let repeat = || Damage::Undecodable(REPEAT, REQUEST.digest().to_vec());
    let withdrawal = Damage::Undecodable(WITHDRAWN, grant_key());
    let no_erasures = Damage::Sql("ALTER TABLE erasure_records RENAME TO gone");
    refuses(vec![
        (as_assigned, withdrawal, note_the_withdrawal, Damaged),
        (as_assigned, repeat(), note_the_repeat, Damaged),
        (as_assigned, repeat(), end_the_repeat, Damaged),
        (note_the_repeat, no_erasures, end_the_repeat, Unavailable),
    ])
}

fn start_facts(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    let query = ResidentStartQueryV1 {
        holder: ResidentHolderV1::Gateway,
        log_grants: Vec::new(),
        principal_grant: None,
    };
    store.resident_start_facts(&query).map(drop)
}

#[test]
fn a_start_reads_no_facts_past_a_damaged_record() -> TestResult {
    let records = [
        (KEY, NEW_KEY.to_vec()),
        (FILES, vec![0]),
        (GRANT_ENDING, grant_key()),
        (RETENTION_ENDING, ROOM.to_vec()),
        (WITHDRAWN, grant_key()),
        (REPEAT, REQUEST.digest().to_vec()),
        (HIGHEST_TIME, Vec::new()),
    ];
    refuses(
        records
            .into_iter()
            .map(|(kind, key)| {
                let damage = Damage::Undecodable(kind, key);
                (as_assigned as Step, damage, start_facts as Step, Damaged)
            })
            .collect(),
    )
}

fn actions() -> ResidentStartActionsV1 {
    ResidentStartActionsV1 {
        holder: ResidentHolderV1::Gateway,
        highest_time: WallTime::from_micros(800),
        destroyed: vec![MEMORY_KEY],
        lost: Vec::new(),
        withdrawn: Vec::new(),
        repeats: Vec::new(),
        file: file_note(Vec::new()),
    }
}

fn apply(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.apply_resident_start(&actions())
}

fn destroy_an_unknown_key(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.apply_resident_start(&ResidentStartActionsV1 {
        destroyed: vec![NEW_KEY],
        ..actions()
    })
}

fn withdraw_with_another_time(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.apply_resident_start(&ResidentStartActionsV1 {
        withdrawn: vec![ResidentWithdrawnV1 {
            time: WallTime::from_micros(701),
            ..WITHDRAWAL
        }],
        ..actions()
    })
}

fn repeat_with_another_time(store: &mut SqliteStore) -> Result<(), ResidentKeyStoreErrorV1> {
    store.apply_resident_start(&ResidentStartActionsV1 {
        repeats: vec![ResidentRepeatNoteV1 {
            time: WallTime::from_micros(91),
            ..REPEAT_NOTE
        }],
        ..actions()
    })
}

#[test]
fn the_actions_of_a_start_stop_at_the_first_refusal() -> TestResult {
    let damaged_time = Damage::Undecodable(HIGHEST_TIME, Vec::new());
    refuses(vec![
        (as_assigned, damaged_time, apply, Damaged),
        (
            as_assigned,
            Damage::Nothing,
            destroy_an_unknown_key,
            NotFound,
        ),
        (
            note_the_withdrawal,
            Damage::Nothing,
            withdraw_with_another_time,
            Conflict,
        ),
        (
            note_the_repeat,
            Damage::Nothing,
            repeat_with_another_time,
            Conflict,
        ),
    ])
}
