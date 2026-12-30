//! A port write is one durable transaction that restores the store's
//! `synchronous=NORMAL`, and the records join a caller's transaction.

use std::sync::Arc;

use pos_core::{
    error::CoreError, AppendDedupScope, CanonicalBytes, ConsentAppendPermit,
    ConsentAppendRefusalV1, ConsentAuthority, ConsentAuthorityOriginV1, ConsentRevokedV1, EntityId,
    ErasureContainmentGateV1, EventDraft, EventId, EventStore as _, Hash, Kind, ResidentEndCauseV1,
    ResidentGrantRefV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1 as _, ResidentLogGrantV1, ResidentStartQueryV1, Seq, TimelineId,
    WallTime, EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use ulid::Ulid;

use super::{SqliteResidentRecords, SqliteStore};
use crate::sqlite::FAIL_BEGIN_IMMEDIATE;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The values `PRAGMA synchronous` reads back for `NORMAL` and `FULL`.
const SYNCHRONOUS_NORMAL: i64 = 1;
const SYNCHRONOUS_FULL: i64 = 2;

const ASSIGNMENT: ResidentKeyAssignmentV1 = ResidentKeyAssignmentV1::RoomSpeech {
    room: EntityId::from_ulid(Ulid::from_bytes([2; 16])),
};

fn level(store: &SqliteStore) -> rusqlite::Result<i64> {
    store
        .conn
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
}

fn file_store() -> Result<(tempfile::TempDir, SqliteStore), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("resident.sqlite3");
    let store = SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?;
    Ok((directory, store))
}

#[test]
fn a_port_write_runs_at_full_and_restores_the_normal_level() -> TestResult {
    let (_directory, mut store) = file_store()?;
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL);

    let mut during = None;
    store.resident_write(|_, store| {
        during = level(store).ok();
        Ok(())
    })?;
    assert_eq!(during, Some(SYNCHRONOUS_FULL));
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL, "after a write");

    let refused: Result<(), _> =
        store.resident_write(|_, _| Err(ResidentKeyStoreErrorV1::Conflict));
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::Conflict));
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL, "after a refused write");
    Ok(())
}

#[test]
fn a_port_write_is_refused_inside_an_open_transaction_and_a_read_is_not() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assert_eq!(
        store.assign_resident_key([1; 16], ASSIGNMENT, false, WallTime::from_micros(0)),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(store.resident_key([1; 16])?, None);
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(store.resident_key([1; 16])?, None);
    Ok(())
}

#[test]
fn the_records_join_and_roll_back_with_a_callers_transaction() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let assign = || {
        crate::resident_keys::assign(
            &mut SqliteResidentRecords(&store.conn),
            &store,
            [1; 16],
            ASSIGNMENT,
            (false, WallTime::from_micros(0)),
        )
    };

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assign()?;
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(store.resident_key([1; 16])?, None);

    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assign()?;
    store.conn.execute_batch("COMMIT")?;
    assert_eq!(
        store.resident_key([1; 16])?.map(|row| row.assignment),
        Some(ASSIGNMENT)
    );
    Ok(())
}

#[test]
fn a_damaged_record_is_refused() -> TestResult {
    for record in ["x'ff'", "'text'"] {
        let mut store = SqliteStore::open_in_memory()?;
        store.assign_resident_key([1; 16], ASSIGNMENT, false, WallTime::from_micros(0))?;
        store
            .conn
            .execute_batch(&format!("UPDATE resident_records SET record = {record}"))?;
        assert_eq!(
            store.resident_key([1; 16]),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
        assert_eq!(
            store.resident_keys(
                ResidentHolderV1::Gateway,
                pos_core::ResidentKeyStateV1::Active
            ),
            Err(ResidentKeyStoreErrorV1::Damaged)
        );
    }
    Ok(())
}

#[test]
fn a_store_without_its_table_is_unavailable() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch("DROP TABLE resident_records")?;
    let unavailable = Err(ResidentKeyStoreErrorV1::Unavailable);
    assert_eq!(store.resident_key([1; 16]).map(drop), unavailable);
    assert_eq!(
        store
            .resident_key_files(ResidentHolderV1::Gateway)
            .map(drop),
        unavailable
    );
    assert_eq!(
        store.raise_resident_highest_time(WallTime::from_micros(1)),
        unavailable
    );
    assert_eq!(level(&store)?, SYNCHRONOUS_NORMAL);
    Ok(())
}

/// The revocation of the one grant of a consent Timeline.
struct Ending {
    timeline: TimelineId,
    grant_seq: u64,
    permit: ConsentAppendPermit,
    revocation: EventDraft,
}

impl Ending {
    /// End the grant on `store`.
    fn on(&self, store: &mut SqliteStore) -> Result<(), CoreError> {
        store
            .append_resident_grant_ending(
                self.timeline,
                &self.revocation,
                EntityId::from_ulid(Ulid::from_bytes([7; 16])),
                ResidentEndCauseV1::Revoked,
                self.permit,
                AppendDedupScope::from_keyed_hash([6; 32]),
            )
            .map(drop)
    }

    fn assert_nothing_written(&self, store: &SqliteStore) -> TestResult {
        assert_eq!(
            store.logical_head(self.timeline)?,
            Seq::from_u64(self.grant_seq)
        );
        let facts = store.resident_start_facts(&ResidentStartQueryV1 {
            holder: ResidentHolderV1::Gateway,
            log_grants: Vec::new(),
            principal_grant: None,
        })?;
        assert_eq!(facts.ended_grants, []);
        assert_eq!(facts.highest_time, WallTime::from_micros(0));
        assert_eq!(level(store)?, SYNCHRONOUS_NORMAL);
        Ok(())
    }
}

/// A store with a consent Timeline that holds one grant, and its ending.
fn granted() -> Result<(SqliteStore, Ending), Box<dyn std::error::Error>> {
    let mut store = SqliteStore::open_in_memory()?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let timeline = store.create_timeline("consent")?.id();
    let permit =
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()?;
    store.bind_consent_authority(permit)?;
    let subject = EntityId::new();
    let grant = EventDraft::new(
        subject,
        Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
        CanonicalBytes::from_vec(b"remember".to_vec()),
    );
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    let grant = SqliteStore::append_one_in_transaction(
        &store.conn,
        store.hasher.as_ref(),
        store.mode_binding_epoch,
        &store.sealer(),
        timeline,
        grant,
    )?;
    store.conn.execute_batch("COMMIT")?;
    let grant_seq = grant.seq.as_u64();
    let payload = ConsentRevokedV1 {
        subject_id: subject,
        grantee_id: subject,
        grant_seq,
        fence_seq: grant_seq + 1,
    }
    .encode()
    .map_err(|error| error.to_string())?;
    let revocation = EventDraft::new(subject, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1), payload);
    let ending = Ending {
        timeline,
        grant_seq,
        permit,
        revocation,
    };
    Ok((store, ending))
}

#[test]
fn the_gate_fence_is_taken_before_the_ending_begins() -> TestResult {
    let (mut store, ending) = granted()?;
    let mut gateless = SqliteStore::open_in_memory()?;
    FAIL_BEGIN_IMMEDIATE.with(|flag| flag.set(true));
    let unfenced = ending.on(&mut gateless);
    let fenced = ending.on(&mut store);
    FAIL_BEGIN_IMMEDIATE.with(|flag| flag.set(false));
    assert!(matches!(
        unfenced,
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(fenced, Err(CoreError::Storage(_))));
    ending.assert_nothing_written(&store)
}

#[test]
fn a_constraint_commit_failure_is_a_definite_refusal_of_the_ending() -> TestResult {
    let (mut store, ending) = granted()?;
    store.conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE commit_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE commit_child(
             parent_id INTEGER REFERENCES commit_parent(id)
                 DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TRIGGER fail_commit AFTER INSERT ON resident_records
         BEGIN INSERT INTO commit_child(parent_id) VALUES (1); END",
    )?;
    assert!(matches!(
        ending.on(&mut store),
        Err(CoreError::ConsentAppendRefused(
            ConsentAppendRefusalV1::CommitRolledBack
        ))
    ));
    ending.assert_nothing_written(&store)
}

#[test]
fn an_ending_whose_rollback_fails_too_has_an_unknown_outcome() -> TestResult {
    let (mut store, ending) = granted()?;
    // The hook rolls the commit back, so the rollback after it fails.
    store.conn.commit_hook(Some(|| true))?;
    let ended = ending.on(&mut store);
    store.conn.commit_hook(None::<fn() -> bool>)?;
    assert!(matches!(ended, Err(CoreError::StorageOutcomeUnknown(_))));
    Ok(())
}

#[test]
fn a_port_write_whose_commit_fails_writes_nothing() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE commit_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE commit_child(
             parent_id INTEGER REFERENCES commit_parent(id)
                 DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TRIGGER fail_commit AFTER INSERT ON resident_records
         BEGIN INSERT INTO commit_child(parent_id) VALUES (1); END",
    )?;
    assert_eq!(
        store.assign_resident_key([1; 16], ASSIGNMENT, false, WallTime::from_micros(0)),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(store.resident_key([1; 16])?, None);
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_port_write_that_ends_its_own_transaction_keeps_its_error() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    // The trigger rolls back, so the rollback after the failed write fails.
    store.conn.execute_batch(
        "CREATE TRIGGER end_write BEFORE INSERT ON resident_records
         BEGIN SELECT RAISE(ROLLBACK, 'ended'); END",
    )?;
    assert_eq!(
        store.assign_resident_key([1; 16], ASSIGNMENT, false, WallTime::from_micros(0)),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(store.resident_key([1; 16])?, None);
    Ok(())
}

#[test]
fn an_erase_that_cannot_keep_the_key_id_keeps_the_row() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.assign_resident_key([1; 16], ASSIGNMENT, false, WallTime::from_micros(0))?;
    store.record_resident_key_lost([1; 16])?;
    let before = store.resident_key([1; 16])?;
    // The record kind of the erased key ids is 10.
    store.conn.execute_batch(
        "CREATE TRIGGER deny_taken BEFORE INSERT ON resident_records
         WHEN NEW.kind = 10 BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    assert_eq!(
        store.erase_resident_key([1; 16]),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert!(before.is_some());
    assert_eq!(store.resident_key([1; 16])?, before);
    Ok(())
}

const MEMORY: ResidentKeyAssignmentV1 = ResidentKeyAssignmentV1::Memory {
    room: EntityId::from_ulid(Ulid::from_bytes([2; 16])),
    person: EntityId::from_ulid(Ulid::from_bytes([3; 16])),
    grant: ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes([4; 16])),
        event: EventId::from_ulid(Ulid::from_bytes([5; 16])),
    },
    grant_digest: Hash::from_bytes([6; 32]),
};

/// How many records of `kind` the store holds; key rows are 0, grants' keys 11.
fn count(store: &SqliteStore, kind: u8) -> rusqlite::Result<i64> {
    store.conn.query_row(
        "SELECT COUNT(*) FROM resident_records WHERE kind = ?1",
        [kind],
        |row| row.get(0),
    )
}

#[test]
fn a_grant_record_that_cannot_be_written_takes_its_row_with_it() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch(
        "CREATE TRIGGER deny_grant BEFORE INSERT ON resident_records
         WHEN NEW.kind = 11 BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    let read = WallTime::from_micros(0);
    assert_eq!(
        store.assign_resident_key([1; 16], MEMORY, false, read),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!((count(&store, 0)?, count(&store, 11)?), (0, 0));
    store.conn.execute_batch("DROP TRIGGER deny_grant")?;
    store.assign_resident_key([1; 16], MEMORY, false, read)?;
    assert_eq!((count(&store, 0)?, count(&store, 11)?), (1, 1));
    Ok(())
}

#[test]
fn a_grant_record_answers_for_its_key_alone_and_goes_with_its_row() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    let read = WallTime::from_micros(0);
    store.assign_resident_key([9; 16], ASSIGNMENT, false, read)?;
    store
        .conn
        .execute_batch("UPDATE resident_records SET record = x'ff'")?;
    // The damaged row of another key is not read.
    store.assign_resident_key([1; 16], MEMORY, false, read)?;
    store.record_resident_key_lost([1; 16])?;
    store.erase_resident_key([1; 16])?;
    assert_eq!(count(&store, 11)?, 0);
    store.assign_resident_key([2; 16], MEMORY, false, read)?;
    assert_eq!(
        store.assign_resident_key([3; 16], MEMORY, false, read),
        Err(ResidentKeyStoreErrorV1::GrantHasKey)
    );
    Ok(())
}

/// The facts of a store that was damaged, for the given names.
fn damaged_facts(
    damage: &str,
    log_grants: Vec<ResidentLogGrantV1>,
) -> Result<Option<ResidentKeyStoreErrorV1>, Box<dyn std::error::Error>> {
    let store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch(damage)?;
    let query = ResidentStartQueryV1 {
        holder: ResidentHolderV1::Gateway,
        log_grants,
        principal_grant: Some(Hash::from_bytes([9; 32])),
    };
    Ok(store.resident_start_facts(&query).err())
}

#[test]
fn an_authority_record_that_cannot_be_read_says_why() -> TestResult {
    assert_eq!(
        damaged_facts("ALTER TABLE authority_state RENAME TO gone", Vec::new())?,
        Some(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert_eq!(
        damaged_facts(
            "INSERT INTO authority_state VALUES (1, 1, x'ff')",
            Vec::new()
        )?,
        Some(ResidentKeyStoreErrorV1::Damaged)
    );
    Ok(())
}

#[test]
fn a_named_grant_on_an_unreadable_timeline_is_unavailable() -> TestResult {
    let named = ResidentLogGrantV1 {
        grant: ResidentGrantRefV1 {
            timeline: TimelineId::from_ulid(Ulid::from_bytes([3; 16])),
            event: EventId::from_ulid(Ulid::from_bytes([4; 16])),
        },
        digest: Hash::from_bytes([5; 32]),
    };
    assert_eq!(
        damaged_facts("ALTER TABLE timelines RENAME TO gone", vec![named])?,
        Some(ResidentKeyStoreErrorV1::Unavailable)
    );
    Ok(())
}

#[test]
fn a_denied_delete_or_savepoint_is_unavailable() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    store.assign_resident_key([1; 16], ASSIGNMENT, false, WallTime::from_micros(0))?;
    store.record_resident_key_lost([1; 16])?;
    store.conn.execute_batch(
        "CREATE TRIGGER deny_erase BEFORE DELETE ON resident_records
         BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    assert_eq!(
        store.erase_resident_key([1; 16]),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert!(store.resident_key([1; 16])?.is_some());
    store.conn.authorizer(Some(|context: AuthContext<'_>| {
        if matches!(context.action, AuthAction::Savepoint { .. }) {
            Authorization::Deny
        } else {
            Authorization::Allow
        }
    }))?;
    assert_eq!(
        store.resident_key([1; 16]).map(drop),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    Ok(())
}
