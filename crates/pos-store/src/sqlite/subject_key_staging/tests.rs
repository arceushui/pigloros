//! ADR-137 P1, P3, P3a, P5 and D4: the staging table, the P3 store steps, the
//! P5 store recovery and the registry reads.

#![cfg(any(test, feature = "test-support"))]

use std::sync::Arc;

use pos_core::{
    deletion_receipt, error::CoreError, ids::TimelineId, ErasureContainmentGateV1, EventStore,
    Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1,
    OwnerIdV1, PublicKey,
};
use rusqlite::{params, types::Value, Connection};

use super::{
    sealed, PendingKeyDestructionsV1, SubjectKeyLifecycleV1 as Lifecycle,
    SubjectKeyStagingIdentityV1, SubjectKeyStagingRecordV1, MAX_STAGING_RECORDS, OUTCOME_UNKNOWN,
    OWNER_SIGNING_OWNER_ID, OWNER_SIGNING_ROLE, REFUSED,
};
use crate::sqlite::{SqliteStore, FAIL_BEGIN_IMMEDIATE};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const STORE: [u8; 20] = [7; 20];
const OTHER_STORE: [u8; 20] = [8; 20];

fn owner(number: u128) -> String {
    format!("subject:{number:032x}")
}

fn root() -> TimelineId {
    TimelineId::from_ulid(ulid::Ulid::from_bytes([5; 16]))
}

fn staging_identity<'a>(
    owner_id: &'a str,
    epoch: u64,
    store_file_id: &'a [u8],
) -> SubjectKeyStagingIdentityV1<'a> {
    SubjectKeyStagingIdentityV1::new(owner_id, epoch, store_file_id)
}

fn digest(seed: u8) -> Hash {
    Hash::from_bytes([seed; 32])
}

/// An in-memory store that holds an empty registry, as every owner store does
/// once its first identity is registered.
fn registry_store() -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let mut store = SqliteStore::open_in_memory()?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    Ok(store)
}

fn load_registry(store: &SqliteStore) -> Result<KeyRegistryStateV1, Box<dyn std::error::Error>> {
    Ok(store.load_key_registry()?.ok_or("no registry")?)
}

fn identity(owner_id: &str, epoch: u64) -> Result<KeyIdentityV1, Box<dyn std::error::Error>> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(owner_id)?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

/// Register the identity in the registry, bypassing the staging flow.
fn register_directly(store: &mut SqliteStore, owner_id: &str, epoch: u64, seed: u8) -> TestResult {
    register_identity(store, identity(owner_id, epoch)?, seed)
}

fn destruction_request(
    owner_id: &str,
    epoch: u64,
    seed: u8,
) -> Result<KeyDestructionRequestV1, Box<dyn std::error::Error>> {
    Ok(KeyDestructionRequestV1::new(
        identity(owner_id, epoch)?,
        digest(seed),
        digest(200),
    ))
}

fn begin_destruction(
    store: &mut SqliteStore,
    owner_id: &str,
    epoch: u64,
    seed: u8,
) -> Result<KeyDestructionRequestV1, Box<dyn std::error::Error>> {
    let request = destruction_request(owner_id, epoch, seed)?;
    store.begin_key_registry_destruction(request)?;
    Ok(request)
}

fn rows(conn: &Connection) -> rusqlite::Result<Vec<(String, i64, Vec<u8>)>> {
    let mut statement = conn
        .prepare("SELECT owner_id, epoch, store_file_id FROM subject_key_staging ORDER BY 1, 2")?;
    let collected = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect();
    collected
}

fn row_count(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT count(*) FROM subject_key_staging", [], |row| {
        row.get(0)
    })
}

fn row_of(owner_id: &str, epoch: i64, store: &[u8]) -> (String, i64, Vec<u8>) {
    (owner_id.to_owned(), epoch, store.to_vec())
}

fn table_exists(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*) FROM sqlite_master
         WHERE type = 'table' AND name = 'subject_key_staging'",
        [],
        |row| row.get(0),
    )
}

fn fence(conn: &Connection, timeline: TimelineId, lifecycle: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
         VALUES (?1, ?2, ?3)",
        params![timeline.to_string(), [3_u8; 32].as_slice(), lifecycle],
    )
}

#[track_caller]
fn assert_refused<T: std::fmt::Debug>(result: &Result<T, CoreError>) {
    assert!(
        matches!(result, Err(CoreError::Storage(text)) if text == REFUSED),
        "{result:?}"
    );
}

fn raw_insert(conn: &Connection, values: &[Value; 3]) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
         VALUES (?1, ?2, ?3, ?4)",
        params![values[0], values[1], values[2], root().to_string()],
    )
}

fn good_row() -> [Value; 3] {
    [
        Value::Text(owner(1)),
        Value::Integer(1),
        Value::Blob(STORE.to_vec()),
    ]
}

fn with(index: usize, value: Value) -> [Value; 3] {
    let mut values = good_row();
    values[index] = value;
    values
}

#[test]
fn a_writable_open_creates_the_table_and_a_reopen_keeps_its_rows() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("staging.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    {
        let store = SqliteStore::open(path)?;
        assert!(table_exists(&store.conn)?);
        raw_insert(&store.conn, &good_row())?;
    }
    let store = SqliteStore::open(path)?;
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    Ok(())
}

#[test]
fn a_read_only_open_creates_nothing_and_a_writable_open_adds_the_table() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("staging.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    drop(SqliteStore::open(path)?);
    Connection::open(path)?.execute_batch("DROP TABLE subject_key_staging")?;

    let store = SqliteStore::open_read_only(path)?;
    assert!(!table_exists(&store.conn)?);
    drop(store);

    let store = SqliteStore::open(path)?;
    assert!(table_exists(&store.conn)?);
    Ok(())
}

#[test]
fn a_table_without_the_checks_is_an_incompatible_schema() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("staging.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    drop(SqliteStore::open(path)?);
    Connection::open(path)?.execute_batch(
        "DROP TABLE subject_key_staging;
         CREATE TABLE subject_key_staging (
             owner_id TEXT NOT NULL, epoch INTEGER NOT NULL, store_file_id BLOB NOT NULL,
             PRIMARY KEY (owner_id, epoch));",
    )?;
    let error = SqliteStore::open(path)
        .err()
        .map(|error| error.to_string())
        .ok_or("the weak table was accepted")?;
    assert!(error.contains("incompatible schema"), "{error}");
    Ok(())
}

#[test]
fn the_table_accepts_a_good_row_and_refuses_each_malformed_one() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let refused = [
        (
            "owner as a blob",
            with(0, Value::Blob(owner(1).into_bytes())),
        ),
        (
            "owner too short",
            with(0, Value::Text("subject:ab".to_owned())),
        ),
        (
            "owner prefix",
            with(0, Value::Text(format!("subjecT:{:032x}", 2))),
        ),
        (
            "owner upper-case digits",
            with(0, Value::Text(format!("subject:{:032X}", 0xabc_u128))),
        ),
        (
            "owner non-hex digit",
            with(0, Value::Text(format!("subject:{}g", "1".repeat(31)))),
        ),
        ("epoch zero", with(1, Value::Integer(0))),
        ("epoch negative", with(1, Value::Integer(-1))),
        ("epoch as text", with(1, Value::Text("one".to_owned()))),
        ("epoch as a real", with(1, Value::Real(1.5))),
        ("store id as text", with(2, Value::Text("abc".to_owned()))),
        ("store id empty", with(2, Value::Blob(Vec::new()))),
        ("store id too long", with(2, Value::Blob(vec![1; 33]))),
        ("store id null", with(2, Value::Null)),
        ("owner null", with(0, Value::Null)),
        ("epoch null", with(1, Value::Null)),
    ];
    for (name, values) in refused {
        assert!(
            raw_insert(&store.conn, &values).is_err(),
            "{name} was accepted"
        );
    }
    raw_insert(&store.conn, &good_row())?;
    raw_insert(&store.conn, &with(2, Value::Blob(vec![1; 32])))
        .err()
        .ok_or("the duplicate key was accepted")?;
    raw_insert(
        &store.conn,
        &[
            Value::Text(owner(1)),
            Value::Integer(2),
            Value::Blob(vec![1; 32]),
        ],
    )?;
    assert_eq!(rows(&store.conn)?.len(), 2);
    Ok(())
}

#[test]
fn the_epoch_ceiling_is_the_highest_epoch_in_any_lifecycle_state() -> TestResult {
    let mut store = registry_store()?;
    let timeline = TimelineId::new();
    let subject = owner(1);
    assert_eq!(store.subject_registry_epoch_ceiling(&subject, timeline)?, 0);

    register_directly(&mut store, &subject, 1, 1)?;
    register_directly(&mut store, &subject, 3, 2)?;
    register_directly(&mut store, &owner(2), 9, 3)?;
    assert_eq!(store.subject_registry_epoch_ceiling(&subject, timeline)?, 3);
    assert_eq!(
        store.subject_registry_epoch_ceiling(&owner(2), timeline)?,
        9
    );
    assert_eq!(
        store.subject_registry_epoch_ceiling(&owner(3), timeline)?,
        0
    );

    begin_destruction(&mut store, &subject, 3, 2)?;
    assert_eq!(
        store.subject_registry_epoch_ceiling(&subject, timeline)?,
        3,
        "a pending identity keeps the ceiling"
    );
    let request = destruction_request(&subject, 3, 2)?;
    store.complete_key_registry_destruction(request, deletion_receipt(&request))?;
    assert_eq!(
        store.subject_registry_epoch_ceiling(&subject, timeline)?,
        3,
        "a tombstone keeps the ceiling"
    );
    assert!(store.conn.is_autocommit(), "the read left no transaction");
    Ok(())
}

#[test]
fn the_staged_ceiling_reads_the_root_that_the_own_record_names() -> TestResult {
    let mut store = registry_store()?;
    let subject = owner(1);
    register_directly(&mut store, &subject, 3, 1)?;
    let identity = staging_identity(&subject, 4, &STORE);
    assert_refused(&store.staged_registry_epoch_ceiling(&identity));

    store.commit_subject_key_staging_record(&identity, root())?;
    assert_eq!(store.staged_registry_epoch_ceiling(&identity)?, 3);
    assert!(store.conn.is_autocommit(), "the read left no transaction");
    assert_refused(&store.staged_registry_epoch_ceiling(&staging_identity(
        &subject,
        4,
        &OTHER_STORE,
    )));
    assert_refused(&store.staged_registry_epoch_ceiling(&staging_identity("owner-a", 4, &STORE)));

    fence(&store.conn, TimelineId::new(), 2)?;
    assert_eq!(store.staged_registry_epoch_ceiling(&identity)?, 3);
    fence(&store.conn, root(), 2)?;
    assert_refused(&store.staged_registry_epoch_ceiling(&identity));
    Ok(())
}

#[test]
fn the_table_refuses_a_root_that_is_not_26_characters_of_text() -> TestResult {
    let store = registry_store()?;
    for value in [
        Value::Text("U".repeat(25)),
        Value::Text("U".repeat(27)),
        Value::Integer(5),
        Value::Null,
    ] {
        assert!(store
            .conn
            .execute(
                "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
                 VALUES (?1, 1, ?2, ?3)",
                params![owner(1), STORE.as_slice(), value],
            )
            .is_err());
    }
    assert_eq!(row_count(&store.conn)?, 0);
    Ok(())
}

#[test]
fn a_record_with_an_unparseable_root_fails_every_read_closed() -> TestResult {
    let store = registry_store()?;
    store.conn.execute(
        "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
         VALUES (?1, 1, ?2, ?3)",
        params![owner(1), STORE.as_slice(), "U".repeat(26)],
    )?;
    store.conn.execute(
        "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
         VALUES (?1, 2, ?2, ?3)",
        params![owner(1), STORE.as_slice(), "01arz3ndektsv4rrffq69g5fav"],
    )?;
    assert_refused(&store.staged_registry_epoch_ceiling(&staging_identity(&owner(1), 1, &STORE)));
    assert_refused(&store.read_subject_key_staging_records());
    assert_refused(&store.recover_subject_key_staging(&STORE));
    assert_refused(&store.staged_registry_epoch_ceiling(&staging_identity(&owner(1), 2, &STORE)));
    assert_eq!(row_count(&store.conn)?, 2);
    Ok(())
}

#[test]
fn the_epoch_ceiling_refuses_a_bad_owner_a_fence_and_an_unreadable_registry() -> TestResult {
    let store = registry_store()?;
    let timeline = TimelineId::new();
    for bad in [
        String::new(),
        "owner-a".to_owned(),
        owner(1).to_uppercase(),
        format!("subject:{}", "a".repeat(31)),
        format!("subject:{}", "a".repeat(33)),
        format!("subject:{}g", "a".repeat(31)),
        format!("subject:{:032x}", 0),
        format!("subjec_:{:032x}", 1),
    ] {
        assert_refused(&store.subject_registry_epoch_ceiling(&bad, timeline));
    }

    fence(&store.conn, timeline, 2)?;
    assert_refused(&store.subject_registry_epoch_ceiling(&owner(1), timeline));
    assert_eq!(
        store.subject_registry_epoch_ceiling(&owner(1), TimelineId::new())?,
        0,
        "a fence of another Timeline does not refuse"
    );
    let malformed = TimelineId::new();
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints = ON")?;
    fence(&store.conn, malformed, 9)?;
    assert_refused(&store.subject_registry_epoch_ceiling(&owner(1), malformed));
    store.conn.execute_batch("DROP TABLE erasure_fence_rows")?;
    assert_refused(&store.subject_registry_epoch_ceiling(&owner(1), timeline));
    Ok(())
}

#[test]
fn p1_is_never_treated_as_empty() -> TestResult {
    let timeline = TimelineId::new();
    let store = SqliteStore::open_in_memory()?;
    assert_refused(&store.subject_registry_epoch_ceiling(&owner(1), timeline));
    assert_eq!(store.recover_subject_key_staging(&STORE)?, Vec::new());
    assert_refused(&store.read_subject_key_staging_records());
    assert_refused(&store.subject_key_lifecycle(&owner(1), 1));
    assert_refused(&store.pending_subject_key_destructions());

    let store = registry_store()?;
    store
        .conn
        .execute_batch("UPDATE key_registry SET state_cbor = X'00'")?;
    assert_refused(&store.subject_registry_epoch_ceiling(&owner(1), timeline));
    assert_refused(&store.subject_key_lifecycle(&owner(1), 1));
    assert_refused(&store.registered_subject_root_material_digest(&owner(1), 1));
    assert_refused(&store.pending_subject_key_destructions());
    store.conn.execute_batch("DROP TABLE key_registry")?;
    assert_refused(&store.recover_subject_key_staging(&STORE));
    assert_refused(&store.read_subject_key_staging_records());
    Ok(())
}

#[test]
fn a_staging_record_commits_once_and_is_never_replaced() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE), root())?;
    store
        .commit_subject_key_staging_record(&staging_identity(&owner(2), 1, &OTHER_STORE), root())?;
    assert_eq!(
        rows(&store.conn)?,
        vec![
            row_of(&owner(1), 1, &STORE),
            row_of(&owner(1), 2, &STORE),
            row_of(&owner(2), 1, &OTHER_STORE),
        ]
    );
    assert_refused(
        &store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root()),
    );
    assert_refused(
        &store.commit_subject_key_staging_record(
            &staging_identity(&owner(1), 1, &OTHER_STORE),
            root(),
        ),
    );
    assert_eq!(
        rows(&store.conn)?[0],
        row_of(&owner(1), 1, &STORE),
        "a later claim never replaces the first"
    );
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_staging_record_refuses_invalid_input_and_stages_nothing() -> TestResult {
    let store = registry_store()?;
    assert_refused(
        &store.commit_subject_key_staging_record(&staging_identity("owner-a", 1, &STORE), root()),
    );
    assert_refused(
        &store.commit_subject_key_staging_record(&staging_identity(&owner(1), 0, &STORE), root()),
    );
    assert_refused(
        &store.commit_subject_key_staging_record(
            &staging_identity(&owner(1), u64::MAX, &STORE),
            root(),
        ),
    );
    assert_refused(
        &store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &[]), root()),
    );
    assert_refused(
        &store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &[1; 33]), root()),
    );
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &[1; 32]), root())?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &[1]), root())?;
    assert_eq!(rows(&store.conn)?.len(), 2);
    Ok(())
}

#[test]
fn a_registration_registers_activates_and_unstages_in_one_commit() -> TestResult {
    let store = registry_store()?;
    let timeline = root();
    let subject = owner(1);
    store.commit_subject_key_staging_record(&staging_identity(&subject, 1, &STORE), root())?;
    assert_eq!(
        store.subject_key_lifecycle(&subject, 1)?,
        Lifecycle::Absent,
        "staging registers nothing"
    );
    store.register_subject_key(&staging_identity(&subject, 1, &STORE), timeline, digest(11))?;
    assert!(rows(&store.conn)?.is_empty());
    assert_eq!(
        store.subject_key_lifecycle(&subject, 1)?,
        Lifecycle::Live(digest(11))
    );
    assert_eq!(store.subject_registry_epoch_ceiling(&subject, timeline)?, 1);

    // A rotation retains the previous epoch for decryption only.
    store.commit_subject_key_staging_record(&staging_identity(&subject, 2, &STORE), root())?;
    store.register_subject_key(&staging_identity(&subject, 2, &STORE), timeline, digest(12))?;
    let registry = load_registry(&store)?;
    let owner_id = OwnerIdV1::new(&subject)?;
    assert_eq!(
        registry
            .active_key(&owner_id, KeyRoleV1::SubjectDataEncryption)
            .map(|record| record.identity.epoch),
        Some(2)
    );
    assert_eq!(
        store.registered_subject_root_material_digest(&subject, 1)?,
        digest(11)
    );
    assert_eq!(
        store.registered_subject_root_material_digest(&subject, 2)?,
        digest(12)
    );
    assert!(rows(&store.conn)?.is_empty());
    Ok(())
}

#[test]
fn a_registration_at_or_below_the_high_water_mark_is_refused() -> TestResult {
    let mut store = registry_store()?;
    let timeline = root();
    let subject = owner(1);
    register_directly(&mut store, &subject, 3, 1)?;
    for epoch in [1, 2, 3] {
        store.commit_subject_key_staging_record(
            &staging_identity(&subject, epoch, &STORE),
            root(),
        )?;
        assert_refused(&store.register_subject_key(
            &staging_identity(&subject, epoch, &STORE),
            timeline,
            digest(9),
        ));
    }
    // The very same material at the ceiling would be an idempotent
    // re-registration; the strict comparison still refuses it.
    assert_refused(&store.register_subject_key(
        &staging_identity(&subject, 3, &STORE),
        timeline,
        digest(1),
    ));
    assert_eq!(rows(&store.conn)?.len(), 3, "the records stay for P5");
    assert_eq!(
        store.subject_key_lifecycle(&subject, 1)?,
        Lifecycle::Absent,
        "nothing was registered"
    );
    store.commit_subject_key_staging_record(&staging_identity(&subject, 4, &STORE), root())?;
    store.register_subject_key(&staging_identity(&subject, 4, &STORE), timeline, digest(9))?;
    Ok(())
}

#[test]
fn a_registration_needs_its_own_stores_record() -> TestResult {
    let store = registry_store()?;
    let timeline = root();
    let subject = owner(1);
    assert_refused(&store.register_subject_key(
        &staging_identity(&subject, 1, &STORE),
        timeline,
        digest(1),
    ));
    store
        .commit_subject_key_staging_record(&staging_identity(&subject, 1, &OTHER_STORE), root())?;
    assert_refused(&store.register_subject_key(
        &staging_identity(&subject, 1, &STORE),
        timeline,
        digest(1),
    ));
    assert_eq!(rows(&store.conn)?, vec![row_of(&subject, 1, &OTHER_STORE)]);
    assert_eq!(store.subject_key_lifecycle(&subject, 1)?, Lifecycle::Absent);
    assert_eq!(
        load_registry(&store)?
            .highest_epoch(&OwnerIdV1::new(&subject)?, KeyRoleV1::SubjectDataEncryption),
        None,
        "the refused registration rolled back"
    );
    Ok(())
}

#[test]
fn a_registration_refuses_a_fence_reused_material_and_invalid_input() -> TestResult {
    let mut store = registry_store()?;
    let timeline = root();
    register_directly(&mut store, &owner(2), 1, 5)?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;

    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 1, &STORE),
        timeline,
        digest(5),
    ));
    assert_refused(&store.register_subject_key(
        &staging_identity("owner-a", 1, &STORE),
        timeline,
        digest(6),
    ));
    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 0, &STORE),
        timeline,
        digest(6),
    ));
    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 1, &[]),
        timeline,
        digest(6),
    ));
    fence(&store.conn, timeline, 3)?;
    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 1, &STORE),
        timeline,
        digest(6),
    ));
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Absent
    );

    let cleared = store.conn.execute_batch("DELETE FROM erasure_fence_rows");
    assert!(cleared.is_ok(), "{cleared:?}");
    store.register_subject_key(&staging_identity(&owner(1), 1, &STORE), timeline, digest(6))?;
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Live(digest(6))
    );
    Ok(())
}

#[test]
fn a_registration_refuses_a_root_other_than_the_one_the_record_names() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 1, &STORE),
        TimelineId::new(),
        digest(6),
    ));
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Absent,
        "the refused registration was taken back"
    );
    store.register_subject_key(&staging_identity(&owner(1), 1, &STORE), root(), digest(6))?;
    Ok(())
}

#[test]
fn deleting_a_record_is_idempotent_and_never_releases_another_stores_claim() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store
        .commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &OTHER_STORE), root())?;

    store.delete_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE))?;
    store.delete_subject_key_staging_record(&staging_identity(&owner(2), 1, &STORE))?;
    assert_eq!(rows(&store.conn)?.len(), 2, "no claim was released");

    store.delete_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE))?;
    store.delete_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE))?;
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 2, &OTHER_STORE)]);

    assert_refused(
        &store.delete_subject_key_staging_record(&staging_identity("owner-a", 1, &STORE)),
    );
    assert_refused(&store.delete_subject_key_staging_record(&staging_identity(
        &owner(1),
        0,
        &STORE,
    )));
    assert_refused(&store.delete_subject_key_staging_record(&staging_identity(&owner(1), 1, &[])));
    assert_eq!(rows(&store.conn)?.len(), 1);
    Ok(())
}

#[test]
fn recovery_deletes_foreign_and_registered_records_and_returns_the_orphans() -> TestResult {
    let mut store = registry_store()?;
    let foreign = owner(1);
    let orphan = owner(2);
    let registered = owner(3);
    let below_mark = owner(4);
    let pending = owner(5);
    let destroyed = owner(6);
    register_directly(&mut store, &registered, 1, 31)?;
    register_directly(&mut store, &below_mark, 5, 32)?;
    register_directly(&mut store, &pending, 1, 33)?;
    register_directly(&mut store, &destroyed, 1, 34)?;
    begin_destruction(&mut store, &pending, 1, 33)?;
    let request = begin_destruction(&mut store, &destroyed, 1, 34)?;
    store.complete_key_registry_destruction(request, deletion_receipt(&request))?;

    for (subject, epoch, bound) in [
        (&foreign, 1, OTHER_STORE),
        (&orphan, 1, STORE),
        (&registered, 1, STORE),
        (&below_mark, 2, STORE),
        (&pending, 1, STORE),
        (&destroyed, 1, STORE),
    ] {
        store
            .commit_subject_key_staging_record(&staging_identity(subject, epoch, &bound), root())?;
    }
    let before = load_registry(&store)?;

    let orphans = store.recover_subject_key_staging(&STORE)?;
    assert_eq!(
        orphans,
        vec![
            SubjectKeyStagingRecordV1 {
                owner_id: orphan.clone(),
                epoch: 1,
                store_file_id: STORE.to_vec(),
                root_timeline_id: root(),
            },
            SubjectKeyStagingRecordV1 {
                owner_id: below_mark.clone(),
                epoch: 2,
                store_file_id: STORE.to_vec(),
                root_timeline_id: root(),
            },
        ]
    );
    assert_eq!(
        rows(&store.conn)?,
        vec![row_of(&orphan, 1, &STORE), row_of(&below_mark, 2, &STORE)],
        "only the orphans keep their records"
    );
    assert!(load_registry(&store)? == before, "P5 never edits P1");

    assert_eq!(
        store.recover_subject_key_staging(&STORE)?.len(),
        2,
        "recovery is repeatable until the owner finishes the orphans"
    );
    for record in store.recover_subject_key_staging(&STORE)? {
        store.delete_subject_key_staging_record(&staging_identity(
            &record.owner_id,
            record.epoch,
            &record.store_file_id,
        ))?;
    }
    assert!(store.recover_subject_key_staging(&STORE)?.is_empty());
    assert!(rows(&store.conn)?.is_empty());
    Ok(())
}

#[test]
fn recovery_skips_an_attempt_whose_recorded_root_is_fenced() -> TestResult {
    let store = registry_store()?;
    let fenced = TimelineId::new();
    let malformed = TimelineId::new();
    let (well_formed, bad, free) = (owner(1), owner(2), owner(3));
    for (subject, timeline) in [(&well_formed, fenced), (&bad, malformed), (&free, root())] {
        store.commit_subject_key_staging_record(&staging_identity(subject, 1, &STORE), timeline)?;
    }
    fence(&store.conn, fenced, 2)?;
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints = ON")?;
    fence(&store.conn, malformed, 9)?;
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints = OFF")?;

    let orphans = store.recover_subject_key_staging(&STORE)?;
    assert_eq!(
        orphans
            .iter()
            .map(|record| &record.owner_id)
            .collect::<Vec<_>>(),
        vec![&free],
        "a fenced root keeps its attempt out of the orphans"
    );
    assert_eq!(
        rows(&store.conn)?,
        vec![
            row_of(&well_formed, 1, &STORE),
            row_of(&bad, 1, &STORE),
            row_of(&free, 1, &STORE)
        ],
        "no record is deleted"
    );
    store.conn.execute(
        "DELETE FROM erasure_fence_rows WHERE timeline_id = ?1",
        [fenced.to_string()],
    )?;
    assert_eq!(
        store.recover_subject_key_staging(&STORE)?.len(),
        2,
        "the attempt is recovered once the fence is gone"
    );
    Ok(())
}

#[test]
fn an_absent_registry_has_nothing_to_recover_and_nothing_is_written() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    store.conn.execute(
        "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
         VALUES (?1, 1, ?2, ?3)",
        params![owner(1), STORE.as_slice(), root().to_string()],
    )?;
    assert_eq!(store.recover_subject_key_staging(&STORE)?, Vec::new());
    assert_eq!(row_count(&store.conn)?, 1);
    assert!(store.load_key_registry()?.is_none());
    Ok(())
}

#[test]
fn reading_staging_records_preserves_foreign_and_registered_rows() -> TestResult {
    let mut store = registry_store()?;
    let registered = owner(1);
    let foreign = owner(2);
    register_directly(&mut store, &registered, 1, 31)?;
    store.commit_subject_key_staging_record(&staging_identity(&registered, 1, &STORE), root())?;
    store
        .commit_subject_key_staging_record(&staging_identity(&foreign, 1, &OTHER_STORE), root())?;

    assert_eq!(
        store.read_subject_key_staging_records()?,
        vec![
            SubjectKeyStagingRecordV1 {
                owner_id: registered.clone(),
                epoch: 1,
                store_file_id: STORE.to_vec(),
                root_timeline_id: root(),
            },
            SubjectKeyStagingRecordV1 {
                owner_id: foreign.clone(),
                epoch: 1,
                store_file_id: OTHER_STORE.to_vec(),
                root_timeline_id: root(),
            },
        ]
    );
    assert_eq!(
        rows(&store.conn)?,
        vec![
            row_of(&registered, 1, &STORE),
            row_of(&foreign, 1, &OTHER_STORE),
        ],
        "inspection leaves P5 recovery state unchanged"
    );
    Ok(())
}

#[test]
fn a_copied_store_deletes_only_its_foreign_record() -> TestResult {
    let original = registry_store()?;
    original.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    original.register_subject_key(&staging_identity(&owner(1), 1, &STORE), root(), digest(1))?;

    // The copy was taken between steps 3 and 6, so it still holds the record,
    // but it is a different file with another identity.
    let copy = registry_store()?;
    copy.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    assert!(copy.recover_subject_key_staging(&OTHER_STORE)?.is_empty());
    assert!(rows(&copy.conn)?.is_empty());
    assert_eq!(
        original.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Live(digest(1))
    );
    Ok(())
}

#[test]
fn an_unparseable_staging_table_fails_recovery_closed_and_deletes_nothing() -> TestResult {
    let bad_rows = [
        ("owner", with(0, Value::Text("owner-a".to_owned()))),
        ("epoch zero", with(1, Value::Integer(0))),
        ("epoch text", with(1, Value::Text("one".to_owned()))),
        ("store id empty", with(2, Value::Blob(Vec::new()))),
        ("store id long", with(2, Value::Blob(vec![1; 33]))),
        ("store id text", with(2, Value::Text("abc".to_owned()))),
    ];
    for (name, values) in bad_rows {
        let store = registry_store()?;
        store.commit_subject_key_staging_record(
            &staging_identity(&owner(2), 1, &OTHER_STORE),
            root(),
        )?;
        store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = ON")?;
        raw_insert(&store.conn, &values)?;
        assert_refused(&store.recover_subject_key_staging(&STORE));
        assert_eq!(row_count(&store.conn)?, 2, "{name}: nothing was deleted");
    }
    Ok(())
}

#[test]
fn a_staging_table_over_the_bound_fails_recovery_closed() -> TestResult {
    let store = registry_store()?;
    store.conn.execute_batch("BEGIN")?;
    for number in 1..=MAX_STAGING_RECORDS + 1 {
        store.conn.execute(
            "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
             VALUES (?1, 1, ?2, ?3)",
            params![
                owner(u128::try_from(number)?),
                OTHER_STORE.as_slice(),
                root().to_string()
            ],
        )?;
    }
    store.conn.execute_batch("COMMIT")?;
    assert_refused(&store.recover_subject_key_staging(&STORE));
    assert_eq!(rows(&store.conn)?.len(), MAX_STAGING_RECORDS + 1);

    store.conn.execute(
        "DELETE FROM subject_key_staging WHERE owner_id = ?1",
        [owner(1)],
    )?;
    assert!(store.recover_subject_key_staging(&STORE)?.is_empty());
    assert!(rows(&store.conn)?.is_empty());
    Ok(())
}

#[test]
fn recovery_refuses_a_bad_bound_identity_and_a_missing_table_and_deletes_nothing() -> TestResult {
    let store = registry_store()?;
    store
        .commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &OTHER_STORE), root())?;
    assert_refused(&store.recover_subject_key_staging(&[]));
    assert_refused(&store.recover_subject_key_staging(&[1; 33]));
    assert_eq!(rows(&store.conn)?.len(), 1, "an empty id matches no store");
    store.conn.execute_batch("DROP TABLE subject_key_staging")?;
    assert_refused(&store.recover_subject_key_staging(&STORE));
    Ok(())
}

#[test]
fn the_lifecycle_distinguishes_every_p1_state_and_unlock_accepts_only_live() -> TestResult {
    let mut store = registry_store()?;
    let subject = owner(1);
    assert_eq!(store.subject_key_lifecycle(&subject, 1)?, Lifecycle::Absent);
    assert_refused(&store.registered_subject_root_material_digest(&subject, 1));

    register_directly(&mut store, &subject, 1, 21)?;
    register_directly(&mut store, &subject, 2, 22)?;
    assert_eq!(
        store.subject_key_lifecycle(&subject, 1)?,
        Lifecycle::Live(digest(21)),
        "a retained epoch is live"
    );
    assert_eq!(
        store.registered_subject_root_material_digest(&subject, 2)?,
        digest(22)
    );
    assert_eq!(store.subject_key_lifecycle(&subject, 3)?, Lifecycle::Absent);
    assert_eq!(
        store.subject_key_lifecycle(&owner(2), 1)?,
        Lifecycle::Absent
    );

    let request = begin_destruction(&mut store, &subject, 2, 22)?;
    assert_eq!(
        store.subject_key_lifecycle(&subject, 2)?,
        Lifecycle::DestructionPending
    );
    assert_refused(&store.registered_subject_root_material_digest(&subject, 2));
    assert_eq!(
        store.registered_subject_root_material_digest(&subject, 1)?,
        digest(21),
        "another epoch is unaffected"
    );

    store.complete_key_registry_destruction(request, deletion_receipt(&request))?;
    assert_eq!(
        store.subject_key_lifecycle(&subject, 2)?,
        Lifecycle::Destroyed
    );
    assert_refused(&store.registered_subject_root_material_digest(&subject, 2));

    assert_refused(&store.subject_key_lifecycle("owner-a", 1));
    assert_refused(&store.subject_key_lifecycle(&subject, 0));
    assert_refused(&store.subject_key_lifecycle(&subject, u64::MAX));
    Ok(())
}

#[test]
fn a_live_key_is_active_retained_or_pending_and_never_destroyed() -> TestResult {
    let mut store = registry_store()?;
    let subject = owner(1);
    assert!(!store.subject_holds_live_key(&subject)?);

    register_directly(&mut store, &subject, 1, 21)?;
    assert!(store.subject_holds_live_key(&subject)?, "active");
    assert!(
        !store.subject_holds_live_key(&owner(2))?,
        "another owner's key is not this owner's"
    );

    register_directly(&mut store, &subject, 2, 22)?;
    let first = begin_destruction(&mut store, &subject, 1, 21)?;
    store.complete_key_registry_destruction(first, deletion_receipt(&first))?;
    assert!(store.subject_holds_live_key(&subject)?, "epoch 2 is active");

    let second = begin_destruction(&mut store, &subject, 2, 22)?;
    assert!(store.subject_holds_live_key(&subject)?, "pending");
    store.complete_key_registry_destruction(second, deletion_receipt(&second))?;
    assert!(
        !store.subject_holds_live_key(&subject)?,
        "only tombstones remain"
    );

    assert_refused(&store.subject_holds_live_key("owner-a"));
    assert_refused(&SqliteStore::open_in_memory()?.subject_holds_live_key(&subject));
    Ok(())
}

#[test]
fn the_active_epoch_follows_registration_and_destruction() -> TestResult {
    let mut store = registry_store()?;
    let subject = owner(1);
    assert_eq!(store.subject_active_epoch(&subject)?, None);

    register_directly(&mut store, &subject, 1, 21)?;
    assert_eq!(store.subject_active_epoch(&subject)?, Some(1));
    assert_eq!(store.subject_active_epoch(&owner(2))?, None);

    register_directly(&mut store, &subject, 2, 22)?;
    assert_eq!(store.subject_active_epoch(&subject)?, Some(2));

    let second = begin_destruction(&mut store, &subject, 2, 22)?;
    assert_eq!(store.subject_active_epoch(&subject)?, None, "pending");
    store.complete_key_registry_destruction(second, deletion_receipt(&second))?;
    assert_eq!(store.subject_active_epoch(&subject)?, None, "destroyed");

    assert_refused(&store.subject_active_epoch("owner-a"));
    assert_refused(&SqliteStore::open_in_memory()?.subject_active_epoch(&subject));
    Ok(())
}

#[test]
fn destroying_a_subject_key_leaves_a_tombstone_and_keeps_the_other_epochs() -> TestResult {
    let mut store = registry_store()?;
    let subject = owner(1);
    register_directly(&mut store, &subject, 1, 21)?;
    register_directly(&mut store, &subject, 2, 22)?;

    store.destroy_subject_key(&subject, 2)?;
    assert_eq!(
        store.subject_key_lifecycle(&subject, 2)?,
        Lifecycle::Destroyed
    );
    assert_eq!(
        store.subject_key_lifecycle(&subject, 1)?,
        Lifecycle::Live(digest(21))
    );
    assert_eq!(store.subject_active_epoch(&subject)?, None);

    assert_refused(&store.destroy_subject_key(&subject, 2));
    assert_refused(&store.destroy_subject_key(&subject, 3));
    assert_refused(&store.destroy_subject_key("owner-a", 1));
    Ok(())
}

fn none_pending() -> PendingKeyDestructionsV1 {
    PendingKeyDestructionsV1 {
        subject_keys: Vec::new(),
        signing_keys: Vec::new(),
    }
}

/// The verification key a registration of `identity` carries.
fn public_of(identity: KeyIdentityV1, seed: u8) -> Option<PublicKey> {
    identity
        .role
        .is_signing()
        .then_some(PublicKey::from_bytes([seed; 32]))
}

/// Register `identity` in the stored registry.
fn register_identity(store: &mut SqliteStore, identity: KeyIdentityV1, seed: u8) -> TestResult {
    let mut registry = load_registry(store)?;
    registry.register_key_for_fixture(KeyRegistrationV1::new(
        identity,
        digest(seed),
        public_of(identity, seed),
    ))?;
    Ok(store.save_key_registry(&registry)?)
}

/// Register `identity` and make its destruction pending.
fn pend(store: &mut SqliteStore, identity: KeyIdentityV1, seed: u8) -> TestResult {
    register_identity(store, identity, seed)?;
    store.begin_key_registry_destruction(KeyDestructionRequestV1::new(
        identity,
        digest(seed),
        digest(200),
    ))?;
    Ok(())
}

type IdentityResult = Result<KeyIdentityV1, Box<dyn std::error::Error>>;

fn key_identity(owner_id: &str, role: KeyRoleV1, epoch: u64) -> IdentityResult {
    Ok(KeyIdentityV1::new(OwnerIdV1::new(owner_id)?, role, epoch))
}

#[test]
fn startup_destruction_recovery_lists_every_pending_subject_key() -> TestResult {
    let mut store = registry_store()?;
    assert_eq!(store.pending_subject_key_destructions()?, none_pending());
    register_directly(&mut store, &owner(1), 1, 41)?;
    register_directly(&mut store, &owner(1), 2, 42)?;
    register_directly(&mut store, &owner(2), 1, 43)?;
    assert_eq!(store.pending_subject_key_destructions()?, none_pending());

    // A pending request of another owner and role is neither kind.
    pend(
        &mut store,
        key_identity("recipient-a", KeyRoleV1::ExportRecipientEncryption, 1)?,
        44,
    )?;
    assert_eq!(store.pending_subject_key_destructions()?, none_pending());

    let first = begin_destruction(&mut store, &owner(1), 2, 42)?;
    let second = begin_destruction(&mut store, &owner(2), 1, 43)?;
    let mut pending = store.pending_subject_key_destructions()?;
    pending
        .subject_keys
        .sort_by_key(|request| request.identity.owner_id.as_str().to_owned());
    assert_eq!(
        pending,
        PendingKeyDestructionsV1 {
            subject_keys: vec![first, second],
            signing_keys: Vec::new(),
        }
    );
    Ok(())
}

fn owner_signing(epoch: u64) -> IdentityResult {
    key_identity(OWNER_SIGNING_OWNER_ID, OWNER_SIGNING_ROLE, epoch)
}

fn request_of(identity: KeyIdentityV1, seed: u8) -> KeyDestructionRequestV1 {
    KeyDestructionRequestV1::new(identity, digest(seed), digest(200))
}

fn sorted_signing(store: &SqliteStore) -> Result<Vec<KeyDestructionRequestV1>, CoreError> {
    let mut keys = store.pending_subject_key_destructions()?.signing_keys;
    keys.sort_by_key(|request| request.identity.epoch);
    Ok(keys)
}

#[test]
fn the_owner_signing_identity_is_the_fixed_adr_137_pair() {
    assert_eq!(OWNER_SIGNING_OWNER_ID, "piglor-owner");
    assert_eq!(OWNER_SIGNING_ROLE, KeyRoleV1::TimelineIntegritySigning);
}

#[test]
fn no_pending_owner_signing_request_lists_nothing() -> TestResult {
    let mut store = registry_store()?;
    assert!(sorted_signing(&store)?.is_empty());
    register_identity(&mut store, owner_signing(1)?, 50)?;
    assert!(sorted_signing(&store)?.is_empty());
    Ok(())
}

#[test]
fn every_epoch_of_the_owner_signing_identity_is_listed() -> TestResult {
    let mut store = registry_store()?;
    pend(&mut store, owner_signing(1)?, 51)?;
    pend(&mut store, owner_signing(2)?, 52)?;
    pend(&mut store, owner_signing(3)?, 53)?;
    assert_eq!(
        sorted_signing(&store)?,
        vec![
            request_of(owner_signing(1)?, 51),
            request_of(owner_signing(2)?, 52),
            request_of(owner_signing(3)?, 53),
        ]
    );
    Ok(())
}

#[test]
fn another_owner_id_with_the_signing_role_is_excluded() -> TestResult {
    let mut store = registry_store()?;
    pend(&mut store, owner_signing(1)?, 51)?;
    pend(
        &mut store,
        key_identity("bundle-signer", OWNER_SIGNING_ROLE, 2)?,
        52,
    )?;
    assert_eq!(
        sorted_signing(&store)?,
        vec![request_of(owner_signing(1)?, 51)]
    );
    Ok(())
}

#[test]
fn the_owner_id_with_another_role_is_excluded() -> TestResult {
    let mut store = registry_store()?;
    pend(&mut store, owner_signing(1)?, 51)?;
    pend(
        &mut store,
        key_identity(OWNER_SIGNING_OWNER_ID, KeyRoleV1::PluginReleaseSigning, 2)?,
        52,
    )?;
    pend(
        &mut store,
        key_identity(
            OWNER_SIGNING_OWNER_ID,
            KeyRoleV1::ExportRecipientEncryption,
            3,
        )?,
        53,
    )?;
    assert_eq!(
        sorted_signing(&store)?,
        vec![request_of(owner_signing(1)?, 51)]
    );
    Ok(())
}

#[test]
fn both_groups_are_listed_together_and_independently() -> TestResult {
    let mut store = registry_store()?;
    pend(&mut store, owner_signing(1)?, 51)?;
    pend(
        &mut store,
        key_identity("bundle-signer", OWNER_SIGNING_ROLE, 2)?,
        52,
    )?;
    register_directly(&mut store, &owner(3), 1, 61)?;
    let subject = begin_destruction(&mut store, &owner(3), 1, 61)?;
    let both = store.pending_subject_key_destructions()?;
    assert_eq!(both.subject_keys, vec![subject]);
    assert_eq!(both.signing_keys, vec![request_of(owner_signing(1)?, 51)]);
    Ok(())
}

#[test]
fn staging_operations_compose_inside_an_outer_transaction_and_roll_back() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    let timeline = root();
    assert_eq!(
        store.subject_registry_epoch_ceiling(&owner(1), timeline)?,
        0
    );
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE), root())?;
    store.register_subject_key(&staging_identity(&owner(1), 1, &STORE), timeline, digest(1))?;
    assert_eq!(
        store.registered_subject_root_material_digest(&owner(1), 1)?,
        digest(1)
    );
    assert_eq!(store.read_subject_key_staging_records()?.len(), 1);
    assert_eq!(store.pending_subject_key_destructions()?, none_pending());
    assert!(
        !store.conn.is_autocommit(),
        "the caller's transaction is untouched"
    );
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Absent
    );
    Ok(())
}

#[test]
fn staging_operations_inside_an_outer_write_transaction_commit_with_it() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE), root())?;
    store.register_subject_key(&staging_identity(&owner(1), 1, &STORE), root(), digest(1))?;
    store.conn.execute_batch("COMMIT")?;
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 2, &STORE)]);
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Live(digest(1))
    );
    Ok(())
}

#[test]
fn a_refused_registration_in_an_outer_write_transaction_saves_no_registry() -> TestResult {
    let store = registry_store()?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    // Epoch 3 clears the high-water check and saves the registry; the missing
    // record then refuses, and the savepoint must take the save back.
    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 3, &STORE),
        TimelineId::new(),
        digest(1),
    ));
    assert!(
        !store.conn.is_autocommit(),
        "the caller's transaction is untouched"
    );
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 3)?,
        Lifecycle::Absent
    );
    let subject = owner(1);
    assert_eq!(
        load_registry(&store)?
            .highest_epoch(&OwnerIdV1::new(&subject)?, KeyRoleV1::SubjectDataEncryption),
        None
    );
    store.conn.execute_batch("ROLLBACK")?;
    Ok(())
}

#[test]
fn staging_writes_refuse_inside_any_outer_transaction_that_is_not_a_write() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store.conn.execute_batch("BEGIN")?;
    let timeline = root();
    let results = [
        store
            .subject_registry_epoch_ceiling(&owner(1), timeline)
            .map(|_| ()),
        store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE), root()),
        store.register_subject_key(&staging_identity(&owner(1), 1, &STORE), timeline, digest(1)),
        store.delete_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE)),
        store.recover_subject_key_staging(&OTHER_STORE).map(|_| ()),
    ];
    for result in results {
        assert_refused(&result);
    }
    assert!(!store.conn.is_autocommit());
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    assert_eq!(
        store.subject_key_lifecycle(&owner(1), 1)?,
        Lifecycle::Absent
    );
    Ok(())
}

#[test]
fn a_failed_snapshot_rollback_is_an_unknown_outcome() -> TestResult {
    let store = registry_store()?;
    let result = store.read_snapshot(stored_commit);
    assert!(
        matches!(&result, Err(CoreError::StorageOutcomeUnknown(text)) if text == OUTCOME_UNKNOWN),
        "{result:?}"
    );
    assert!(store.conn.is_autocommit());
    Ok(())
}

/// End the snapshot early, so that its closing rollback has nothing to roll back.
fn stored_commit(store: &SqliteStore) -> Result<(), CoreError> {
    store
        .conn
        .execute_batch("COMMIT")
        .map_err(|_| CoreError::Storage("commit".to_owned()))
}

#[test]
fn a_panic_in_a_read_snapshot_still_rolls_it_back() -> TestResult {
    let store = registry_store()?;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.read_snapshot(|store| -> Result<(), CoreError> {
            assert!(!store.conn.is_autocommit(), "the snapshot is open");
            std::panic::resume_unwind(Box::new("read failed"))
        })
    }));
    assert!(unwound.is_err());
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_failed_transaction_start_refuses_every_write_with_a_fixed_message() -> TestResult {
    let store = registry_store()?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    let timeline = root();
    FAIL_BEGIN_IMMEDIATE.with(|flag| flag.set(true));
    let write_results = [
        store
            .subject_registry_epoch_ceiling(&owner(1), timeline)
            .map(|_| ()),
        store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE), root()),
        store.register_subject_key(&staging_identity(&owner(1), 1, &STORE), timeline, digest(1)),
        store.delete_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE)),
        store.recover_subject_key_staging(&OTHER_STORE).map(|_| ()),
    ];
    let staged = store.read_subject_key_staging_records();
    let lifecycle = store.subject_key_lifecycle(&owner(1), 1);
    let pending = store.pending_subject_key_destructions();
    FAIL_BEGIN_IMMEDIATE.with(|flag| flag.set(false));
    for result in write_results {
        assert_refused(&result);
    }
    assert_eq!(staged?.len(), 1);
    assert_eq!(lifecycle?, Lifecycle::Absent);
    assert_eq!(pending?, none_pending());
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    Ok(())
}

#[test]
fn a_stale_inventory_data_version_refuses_every_write_first() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("staging.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let mut store = SqliteStore::open(path)?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let timeline = root();

    Connection::open(path)?.execute_batch("CREATE TABLE other_writer (value INTEGER)")?;
    assert_refused(&store.subject_registry_epoch_ceiling(&owner(1), timeline));
    assert_refused(
        &store.commit_subject_key_staging_record(&staging_identity(&owner(1), 2, &STORE), root()),
    );
    assert_refused(&store.register_subject_key(
        &staging_identity(&owner(1), 1, &STORE),
        timeline,
        digest(1),
    ));
    assert_refused(&store.delete_subject_key_staging_record(&staging_identity(
        &owner(1),
        1,
        &STORE,
    )));
    assert_refused(&store.recover_subject_key_staging(&OTHER_STORE));
    assert_eq!(rows(&store.conn)?, vec![row_of(&owner(1), 1, &STORE)]);
    Ok(())
}

#[test]
fn a_stale_inventory_data_version_refuses_every_read() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("staging.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let mut store = SqliteStore::open(path)?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    register_directly(&mut store, &owner(2), 1, 9)?;
    begin_destruction(&mut store, &owner(2), 1, 9)?;
    register_directly(&mut store, &owner(3), 1, 10)?;
    store.commit_subject_key_staging_record(&staging_identity(&owner(1), 1, &STORE), root())?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;

    // Each read succeeds before another connection writes.
    assert_eq!(
        store.subject_key_lifecycle(&owner(2), 1)?,
        Lifecycle::DestructionPending
    );
    assert_eq!(
        store.registered_subject_root_material_digest(&owner(3), 1)?,
        digest(10)
    );
    assert_eq!(
        store.pending_subject_key_destructions()?.subject_keys.len(),
        1
    );
    assert_eq!(store.read_subject_key_staging_records()?.len(), 1);

    Connection::open(path)?.execute_batch("CREATE TABLE other_writer (value INTEGER)")?;
    assert_refused(&store.subject_key_lifecycle(&owner(2), 1));
    assert_refused(&store.registered_subject_root_material_digest(&owner(3), 1));
    assert_refused(&store.pending_subject_key_destructions());
    assert_refused(&store.read_subject_key_staging_records());
    assert!(store.conn.is_autocommit(), "the snapshot is closed");
    Ok(())
}

#[test]
fn the_row_read_limit_is_one_above_the_bound() {
    assert!(
        super::STAGING_ROWS_SQL.ends_with(&format!("LIMIT {}", MAX_STAGING_RECORDS + 1)),
        "{}",
        super::STAGING_ROWS_SQL
    );
}

#[test]
fn errors_carry_only_fixed_text_and_an_unknown_outcome_stays_unknown() {
    let secret = "SQLITE_FULL at /secret/path";
    let unknown = sealed(&CoreError::StorageOutcomeUnknown(secret.to_owned()));
    assert!(
        matches!(&unknown, CoreError::StorageOutcomeUnknown(text) if text == OUTCOME_UNKNOWN),
        "{unknown:?}"
    );
    for error in [
        CoreError::Storage(secret.to_owned()),
        CoreError::ErasureContainmentUnavailable,
    ] {
        assert_refused::<()>(&Err(sealed(&error)));
    }
}
