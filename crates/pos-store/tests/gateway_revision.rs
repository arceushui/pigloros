//! Gateway-managed revisions (#304) shared by `MemoryStore` and
//! `SqliteStore`: admission under the persisted mode binding, idempotent
//! retries, head-only parents and erasure to a payload-free tombstone.
#![cfg(feature = "sqlite")]

use std::{num::NonZeroU64, path::Path, sync::Arc};

use pos_core::{
    CoreError, EntityId, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeBindingRecordV1, GatewayModeProfileRefV1,
    GatewayRevisionCommitV1, GatewayRevisionDraftV1, GatewayRevisionErasureHostV1,
    GatewayRevisionErrorV1, GatewayRevisionIdempotencyV1, GatewayRevisionKeyV1,
    GatewayRevisionKindV1, GatewayRevisionPortV1, GatewayRevisionStateV1, Hash,
    ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentPersonDestructionV1,
    ERASED_GATEWAY_REVISION_REQUEST_DIGEST, GATEWAY_REVISION_ERASURE_MAX_V1,
};
use pos_crypto::person_record::{PersonKeyV1, PersonRowV1};
use pos_crypto::resident::keys::ResidentKeyV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};
use tempfile::tempdir;

trait Store:
    EventStore + GatewayModeBindingPortV1 + GatewayRevisionPortV1 + ResidentKeyStorePortV1
{
}

impl<T> Store for T where
    T: EventStore + GatewayModeBindingPortV1 + GatewayRevisionPortV1 + ResidentKeyStorePortV1
{
}

const LOCAL: &str = "gateway-mode-local-v1";
const KIND: GatewayRevisionKindV1 = GatewayRevisionKindV1::Preference;
/// The authoring Principal of [`draft`].
const PRINCIPAL: [u8; 16] = [0xa5; 16];

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
    })
}

fn revision(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap_or(NonZeroU64::MIN)
}

fn binding() -> GatewayModeBindingRecordV1 {
    GatewayModeBindingRecordV1::new(
        ok(GatewayModeProfileRefV1::try_new(LOCAL, [7; 32])),
        NonZeroU64::MIN,
    )
}

fn bind(store: &mut dyn Store) {
    let profile = ok(GatewayModeProfileRefV1::try_new(LOCAL, [7; 32]));
    ok(store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile)));
}

fn gate(store: &mut dyn Store) {
    ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
}

fn stores() -> Vec<(&'static str, Box<dyn Store>)> {
    let mut memory = MemoryStore::new();
    let mut sqlite = ok(SqliteStore::open_in_memory());
    for store in [&mut memory as &mut dyn Store, &mut sqlite] {
        gate(store);
        bind(store);
    }
    let memory: Box<dyn Store> = Box::new(memory);
    let sqlite: Box<dyn Store> = Box::new(sqlite);
    vec![("memory", memory), ("sqlite", sqlite)]
}

/// Assign `subject` the person key `key_id`.
fn assign(store: &mut dyn Store, subject: EntityId, key_id: [u8; 16]) {
    let mut digest = [0; 32];
    digest[..16].copy_from_slice(&key_id);
    let highest = ok(store.resident_highest_time());
    ok(store.assign_resident_person_key(key_id, subject, Hash::from_bytes(digest), highest));
}

/// Assign each of `subjects` its first person key.
fn give_keys(store: &mut dyn Store, subjects: &[EntityId]) {
    for subject in subjects {
        assign(store, *subject, subject.inner().to_bytes());
    }
}

/// `content` as a row of `subject` at `revision` under the person key of
/// `epoch`. A store checks what a row names and opens none, so any key serves.
fn row(subject: EntityId, epoch: u64, revision: GatewayRevisionKeyV1, content: &[u8]) -> Vec<u8> {
    let key = ok(ResidentKeyV1::new([1; 16], [2; 32]));
    let key = PersonKeyV1 {
        key: &key,
        person: subject,
        epoch,
    };
    ok(PersonRowV1::encrypt(key, revision, content))
        .as_bytes()
        .to_vec()
}

/// `draft` with its content as a row under its subject's first person key.
fn sealed(draft: GatewayRevisionDraftV1) -> GatewayRevisionDraftV1 {
    let content = row(draft.subject(), 1, draft.key(), draft.content());
    ok(draft.with_content(content))
}

/// A draft of `subject` for `resource` after `parent`, keyed by `key` with
/// request digest `request`.
fn draft(
    resource: u8,
    parent: Option<u64>,
    subject: EntityId,
    key: u8,
    request: u8,
) -> GatewayRevisionDraftV1 {
    draft_of(
        GatewayRevisionIdempotencyV1::new(PRINCIPAL, KIND, [key; 32], [request; 32]),
        resource,
        parent,
        subject,
    )
}

/// A draft under `idempotency` of `subject` for `resource` after `parent`.
fn draft_of(
    idempotency: GatewayRevisionIdempotencyV1,
    resource: u8,
    parent: Option<u64>,
    subject: EntityId,
) -> GatewayRevisionDraftV1 {
    let request = idempotency.request_digest()[0];
    sealed(ok(GatewayRevisionDraftV1::try_new(
        idempotency,
        [resource; 16],
        parent.map(revision),
        subject,
        [resource ^ request; 32],
        vec![resource, request],
    )))
}

fn key(resource: u8, value: u64) -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(KIND, [resource; 16], revision(value))
}

fn committed(outcome: GatewayRevisionCommitV1) -> pos_core::GatewayRevisionRecordV1 {
    match outcome {
        GatewayRevisionCommitV1::Committed(record) => record,
        GatewayRevisionCommitV1::Replayed(state) => {
            std::panic::resume_unwind(Box::new(format!("unexpected replay: {state:?}")))
        }
    }
}

fn erase(
    store: &mut dyn Store,
    key: GatewayRevisionKeyV1,
) -> Result<Option<pos_core::GatewayRevisionTombstoneV1>, GatewayRevisionErrorV1> {
    store.erase_gateway_revision(GatewayRevisionErasureHostV1::new().authorize_erasure(key))
}

#[test]
fn a_revision_commits_once_with_its_binding_and_replays_exactly() {
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        let drafted = draft(1, None, subject, 1, 1);
        let content = drafted.content().to_vec();
        let first = committed(ok(store.commit_gateway_revision(drafted)));
        assert_eq!(first.tombstone().key(), key(1, 1), "{name}");
        assert_eq!(first.tombstone().subject(), subject, "{name}");
        assert_eq!(first.tombstone().digest(), [0; 32], "{name}");
        assert_eq!(first.principal_id(), PRINCIPAL, "{name}");
        assert_eq!(first.mode(), &binding(), "{name}");
        assert_eq!(first.content(), content, "{name}");
        let present = GatewayRevisionStateV1::Present(first.clone());
        assert_eq!(
            ok(store.load_gateway_revision(key(1, 1))),
            Some(present.clone()),
            "{name}"
        );
        assert_eq!(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1)),
            Ok(GatewayRevisionCommitV1::Replayed(present)),
            "{name}"
        );
        assert_eq!(
            store.commit_gateway_revision(draft(2, None, subject, 1, 2)),
            Err(GatewayRevisionErrorV1::IdempotencyConflict),
            "{name}"
        );
        assert_eq!(ok(store.load_gateway_revision(key(2, 1))), None, "{name}");
        assert_eq!(ok(store.load_gateway_revision(key(1, 2))), None, "{name}");
    }
}

#[test]
fn a_next_revision_names_the_available_head_of_its_subject() {
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ));
        let second = committed(ok(store.commit_gateway_revision(draft(
            1,
            Some(1),
            subject,
            2,
            2,
        ))));
        assert_eq!(second.tombstone().key(), key(1, 2), "{name}");
        for (draft, error) in [
            // The head moved past revision 1.
            (
                draft(1, Some(1), subject, 3, 3),
                GatewayRevisionErrorV1::ParentNotHead,
            ),
            // A new resource that already exists.
            (
                draft(1, None, subject, 4, 4),
                GatewayRevisionErrorV1::ParentNotHead,
            ),
            // Another subject's parent and an unknown one.
            (
                draft(1, Some(2), EntityId::new(), 5, 5),
                GatewayRevisionErrorV1::ParentUnavailable,
            ),
            (
                draft(9, Some(1), subject, 6, 6),
                GatewayRevisionErrorV1::ParentUnavailable,
            ),
        ] {
            assert_eq!(store.commit_gateway_revision(draft), Err(error), "{name}");
        }
        // A refused draft records no idempotency: the same key commits later.
        committed(ok(store.commit_gateway_revision(draft(
            1,
            Some(2),
            subject,
            3,
            3,
        ))));
    }
}

#[test]
fn heads_and_requests_are_scoped_to_their_kind_resource_and_principal() {
    let subject = EntityId::new();
    let other_principal = [0x3c; 16];
    let option_spec = GatewayRevisionKindV1::OptionSpec;
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ));
        // The same kind with another resource starts at revision 1.
        let other_resource = committed(ok(
            store.commit_gateway_revision(draft(2, None, subject, 2, 2))
        ));
        assert_eq!(other_resource.tombstone().key(), key(2, 1), "{name}");
        // The same resource ID under the other kind starts at revision 1.
        let other_kind = committed(ok(store.commit_gateway_revision(draft_of(
            GatewayRevisionIdempotencyV1::new(PRINCIPAL, option_spec, [3; 32], [3; 32]),
            1,
            None,
            subject,
        ))));
        assert_eq!(
            other_kind.tombstone().key(),
            GatewayRevisionKeyV1::new(option_spec, [1; 16], revision(1)),
            "{name}"
        );
        // Another Principal's request under the same key is its own.
        let other = committed(ok(store.commit_gateway_revision(draft_of(
            GatewayRevisionIdempotencyV1::new(other_principal, KIND, [1; 32], [4; 32]),
            3,
            None,
            subject,
        ))));
        assert_eq!(other.tombstone().key(), key(3, 1), "{name}");
        assert_eq!(other.principal_id(), other_principal, "{name}");
        assert_eq!(
            ok(store.load_gateway_revision(key(3, 1))),
            Some(GatewayRevisionStateV1::Present(other)),
            "{name}"
        );
    }
}

#[test]
fn another_subjects_revision_reads_as_absent() {
    let (subject, other) = (EntityId::new(), EntityId::new());
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        let first = committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ));
        let tombstone = *first.tombstone();
        assert_eq!(
            ok(store.load_gateway_revision_of(key(1, 1), subject)),
            Some(GatewayRevisionStateV1::Present(first)),
            "{name}"
        );
        for (at, reader) in [(key(1, 1), other), (key(2, 1), subject)] {
            assert_eq!(
                ok(store.load_gateway_revision_of(at, reader)),
                None,
                "{name}"
            );
        }
        ok(erase(store.as_mut(), key(1, 1)));
        assert_eq!(
            ok(store.load_gateway_revision_of(key(1, 1), subject)),
            Some(GatewayRevisionStateV1::Erased(tombstone)),
            "{name}"
        );
        assert_eq!(
            ok(store.load_gateway_revision_of(key(1, 1), other)),
            None,
            "{name}"
        );
    }
}

#[test]
fn erasure_keeps_only_a_tombstone_and_fences_the_revision() {
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        let first = committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ));
        let tombstone = *first.tombstone();
        assert_eq!(
            erase(store.as_mut(), key(1, 1)),
            Ok(Some(tombstone)),
            "{name}"
        );
        assert_eq!(
            erase(store.as_mut(), key(1, 1)),
            Ok(Some(tombstone)),
            "{name}"
        );
        assert_eq!(erase(store.as_mut(), key(5, 1)), Ok(None), "{name}");
        let erased = GatewayRevisionStateV1::Erased(tombstone);
        assert_eq!(erased.tombstone(), &tombstone, "{name}");
        assert_eq!(
            ok(store.load_gateway_revision(key(1, 1))),
            Some(erased.clone()),
            "{name}"
        );
        // The retry answers the tombstone, the erased parent is
        // unavailable, and the erased revision still holds its number.
        assert_eq!(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1)),
            Ok(GatewayRevisionCommitV1::Replayed(erased)),
            "{name}"
        );
        // Erasure cleared the request digest the record kept, so a retry
        // with any request under the key answers the tombstone.
        assert_eq!(
            store.commit_gateway_revision(draft(1, None, subject, 1, 9)),
            Ok(GatewayRevisionCommitV1::Replayed(
                GatewayRevisionStateV1::Erased(tombstone)
            )),
            "{name}"
        );
        assert_eq!(
            store.commit_gateway_revision(draft(1, Some(1), subject, 2, 2)),
            Err(GatewayRevisionErrorV1::ParentUnavailable),
            "{name}"
        );
        assert_eq!(
            store.commit_gateway_revision(draft(1, None, subject, 3, 3)),
            Err(GatewayRevisionErrorV1::ParentNotHead),
            "{name}"
        );
    }
}

#[test]
fn an_unbound_or_unattached_writer_commits_nothing() {
    let subject = EntityId::new();
    let mut memory = MemoryStore::new();
    let mut sqlite = ok(SqliteStore::open_in_memory());
    for store in [&mut memory as &mut dyn Store, &mut sqlite] {
        gate(store);
        assert_eq!(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1)),
            Err(GatewayRevisionErrorV1::ModeBindingStale)
        );
        assert_eq!(ok(store.load_gateway_revision(key(1, 1))), None);
    }
    // A second adapter of a bound store that never attached is stale.
    let directory = ok(tempdir());
    let path = directory.path().join("bound.db");
    let mut writer = open_file(&path);
    bind(&mut writer);
    give_keys(&mut writer, &[subject]);
    let mut unattached = open_file(&path);
    assert_eq!(
        unattached.commit_gateway_revision(draft(1, None, subject, 1, 1)),
        Err(GatewayRevisionErrorV1::ModeBindingStale)
    );
    committed(ok(
        writer.commit_gateway_revision(draft(1, None, subject, 1, 1))
    ));
}

fn open_file(path: &Path) -> SqliteStore {
    let mut store = ok(SqliteStore::open(path.to_str().unwrap_or_default()));
    gate(&mut store);
    store
}

fn execute(path: &Path, sql: &str) {
    ok(ok(rusqlite::Connection::open(path)).execute_batch(sql));
}

#[test]
fn sqlite_revisions_survive_a_reopen_and_their_erasure_destroys_the_row() {
    let directory = ok(tempdir());
    let path = directory.path().join("revisions.db");
    let subject = EntityId::new();
    let first = {
        let mut store = open_file(&path);
        bind(&mut store);
        give_keys(&mut store, &[subject]);
        committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ))
    };
    let mut reopened = open_file(&path);
    assert_eq!(
        ok(reopened.load_gateway_revision(key(1, 1))),
        Some(GatewayRevisionStateV1::Present(first.clone()))
    );
    assert_eq!(
        erase(&mut reopened, key(1, 1)),
        Ok(Some(*first.tombstone()))
    );
    let connection = ok(rusqlite::Connection::open(&path));
    let rows: i64 = ok(
        connection.query_row("SELECT COUNT(*) FROM gateway_revisions", [], |row| {
            row.get(0)
        }),
    );
    assert_eq!(rows, 0);
    let tombstones: i64 = ok(connection.query_row(
        "SELECT COUNT(*) FROM gateway_revision_tombstones",
        [],
        |row| row.get(0),
    ));
    assert_eq!(tombstones, 1);
    // No byte derived from the erased content survives: the idempotency
    // record keeps the constant digest, and no row holds the content.
    let kept: Vec<u8> = ok(connection.query_row(
        "SELECT request_digest FROM gateway_revision_requests",
        [],
        |row| row.get(0),
    ));
    assert_eq!(kept, ERASED_GATEWAY_REVISION_REQUEST_DIGEST);
    let content_rows: i64 = ok(connection.query_row(
        "SELECT COUNT(*) FROM gateway_revision_requests WHERE request_digest = ?1",
        [vec![1_u8; 32]],
        |row| row.get(0),
    ));
    assert_eq!(content_rows, 0);
}

/// A trigger that makes the next `COMMIT` fail on a deferred foreign key
/// once a row is inserted into `table`.
fn fail_commit_after_insert(path: &Path, table: &str) {
    execute(
        path,
        &format!(
            "CREATE TABLE commit_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE commit_child (parent_id INTEGER REFERENCES commit_parent(id)
                 DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER fail_commit AFTER INSERT ON {table}
             BEGIN INSERT INTO commit_child (parent_id) VALUES (1); END;"
        ),
    );
}

#[test]
fn sqlite_a_failed_commit_rolls_the_revision_back_and_closes_the_transaction() {
    let directory = ok(tempdir());
    let path = directory.path().join("commit.db");
    let subject = EntityId::new();
    let mut store = open_file(&path);
    bind(&mut store);
    give_keys(&mut store, &[subject]);
    fail_commit_after_insert(&path, "gateway_revision_requests");
    assert_eq!(
        store.commit_gateway_revision(draft(1, None, subject, 1, 1)),
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    assert_eq!(ok(store.load_gateway_revision(key(1, 1))), None);
    // The transaction was closed: another connection can change the schema
    // and this one commits the same request afterwards.
    execute(&path, "DROP TRIGGER fail_commit");
    committed(ok(
        store.commit_gateway_revision(draft(1, None, subject, 1, 1))
    ));
}

#[test]
fn sqlite_a_failed_binding_commit_rolls_back_and_closes_the_transaction() {
    let directory = ok(tempdir());
    let path = directory.path().join("binding.db");
    let mut store = open_file(&path);
    fail_commit_after_insert(&path, "gateway_mode_binding_history");
    let profile = ok(GatewayModeProfileRefV1::try_new(LOCAL, [7; 32]));
    assert_eq!(
        store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile)),
        Err(pos_core::GatewayModeBindingErrorV1::Unavailable)
    );
    assert_eq!(ok(store.load_mode_binding()), None);
    execute(&path, "DROP TRIGGER fail_commit");
    bind(&mut store);
    assert_eq!(ok(store.load_mode_binding()), Some(binding()));
}

#[test]
fn sqlite_an_untrustworthy_or_unreadable_revision_fails_closed() {
    let directory = ok(tempdir());
    let path = directory.path().join("corrupt.db");
    let subject = EntityId::new();
    let mut store = open_file(&path);
    bind(&mut store);
    give_keys(&mut store, &[subject]);
    committed(ok(
        store.commit_gateway_revision(draft(1, None, subject, 1, 1))
    ));
    committed(ok(
        store.commit_gateway_revision(draft(2, None, subject, 2, 2))
    ));
    execute(
        &path,
        "UPDATE gateway_revisions SET mode_profile_id = 'Not Canonical' WHERE resource_id = x'01010101010101010101010101010101'",
    );
    assert_eq!(
        store.load_gateway_revision(key(1, 1)),
        Err(GatewayRevisionErrorV1::InvalidRecord)
    );
    // An idempotency record whose revision vanished is invalid as well.
    execute(
        &path,
        "DELETE FROM gateway_revisions WHERE resource_id = x'02020202020202020202020202020202'",
    );
    assert_eq!(
        store.commit_gateway_revision(draft(2, None, subject, 2, 2)),
        Err(GatewayRevisionErrorV1::InvalidRecord)
    );
    assert_eq!(
        store.gateway_revision_of_request(&draft(2, None, subject, 2, 2)),
        Err(GatewayRevisionErrorV1::InvalidRecord)
    );
    // A store that refuses the tombstone rolls the erasure back.
    execute(
        &path,
        "CREATE TRIGGER deny_tombstone BEFORE INSERT ON gateway_revision_tombstones
         BEGIN SELECT RAISE(ABORT, 'denied'); END;
         UPDATE gateway_revisions SET mode_profile_id = 'gateway-mode-local-v1';",
    );
    assert_eq!(
        erase(&mut store, key(1, 1)),
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    assert!(matches!(
        ok(store.load_gateway_revision(key(1, 1))),
        Some(GatewayRevisionStateV1::Present(_))
    ));
    // A store that refuses the idempotency record commits no revision.
    execute(
        &path,
        "CREATE TRIGGER deny_request BEFORE INSERT ON gateway_revision_requests
         BEGIN SELECT RAISE(ABORT, 'denied'); END;",
    );
    assert_eq!(
        store.commit_gateway_revision(draft(3, None, subject, 3, 3)),
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    assert_eq!(ok(store.load_gateway_revision(key(3, 1))), None);
    execute(&path, "DROP TABLE gateway_revision_tombstones");
    assert_eq!(
        store.load_gateway_revision(key(9, 1)),
        Err(GatewayRevisionErrorV1::Unavailable)
    );
}

/// The refusal of reopening a valid store whose `gateway_revisions` table
/// was replaced by `ddl`.
fn open_refusal(ddl: &str) -> String {
    let directory = ok(tempdir());
    let path = directory.path().join("incompatible.db");
    drop(open_file(&path));
    execute(&path, &format!("DROP TABLE gateway_revisions; {ddl};"));
    let opened = SqliteStore::open(path.to_str().unwrap_or_default());
    match opened {
        Err(CoreError::Storage(message)) => message,
        other => {
            std::panic::resume_unwind(Box::new(format!("unexpected open: {:?}", other.map(drop))))
        }
    }
}

#[test]
fn sqlite_an_incompatible_revision_table_refuses_to_open() {
    assert_eq!(
        open_refusal("CREATE TABLE gateway_revisions (kind INTEGER)"),
        "SQLite gateway_revisions table has an incompatible schema"
    );
    // Every constraint holds, but the content column is TEXT.
    assert_eq!(
        open_refusal(
            "CREATE TABLE gateway_revisions (
                 kind INTEGER NOT NULL, resource_id BLOB NOT NULL,
                 revision INTEGER NOT NULL, subject BLOB NOT NULL, digest BLOB NOT NULL,
                 principal_id BLOB NOT NULL, mode_profile_id TEXT NOT NULL,
                 mode_profile_digest BLOB NOT NULL, binding_epoch INTEGER NOT NULL,
                 content TEXT NOT NULL,
                 CHECK (kind IN (1, 2)), CHECK (length(resource_id) = 16),
                 CHECK (revision >= 1), CHECK (length(subject) = 16),
                 CHECK (length(digest) = 32), CHECK (length(principal_id) = 16),
                 CHECK (length(mode_profile_digest) = 32), CHECK (binding_epoch >= 1),
                 CHECK (length(content) BETWEEN 1 AND 65536),
                 PRIMARY KEY (kind, resource_id, revision))"
        ),
        "SQLite gateway_revisions table has an incompatible schema: columns or key constraints"
    );
}

const fn permit(key: GatewayRevisionKeyV1) -> pos_core::GatewayRevisionErasurePermitV1 {
    GatewayRevisionErasureHostV1::new().authorize_erasure(key)
}

fn tombstone_of(
    store: &mut dyn Store,
    subject: EntityId,
    resource: u8,
    request: u8,
) -> pos_core::GatewayRevisionTombstoneV1 {
    let record = committed(ok(
        store.commit_gateway_revision(draft(resource, None, subject, request, request))
    ));
    *record.tombstone()
}

/// A first revision of `subject` in its own resource, keyed by `index`.
fn nth_draft(index: u32, subject: EntityId) -> GatewayRevisionDraftV1 {
    let mut resource = [0xcd; 16];
    resource[..4].copy_from_slice(&index.to_le_bytes());
    let mut caller = [0; 32];
    caller[..4].copy_from_slice(&index.to_le_bytes());
    sealed(ok(GatewayRevisionDraftV1::try_new(
        GatewayRevisionIdempotencyV1::new(PRINCIPAL, KIND, caller, [7; 32]),
        resource,
        None,
        subject,
        [8; 32],
        vec![9],
    )))
}

fn nth_key(index: u32) -> GatewayRevisionKeyV1 {
    nth_draft(index, EntityId::new()).key()
}

fn limit() -> u32 {
    ok(u32::try_from(GATEWAY_REVISION_ERASURE_MAX_V1))
}

fn fill(store: &mut dyn Store, subject: EntityId, count: u32) {
    for index in 0..count {
        committed(ok(store.commit_gateway_revision(nth_draft(index, subject))));
    }
}

fn assert_refused_at_the_limit(name: &str, store: &mut dyn Store, subject: EntityId) {
    let refused = nth_draft(limit(), subject);
    let key = refused.key();
    assert_eq!(
        store.commit_gateway_revision(refused),
        Err(GatewayRevisionErrorV1::SubjectRevisionLimit),
        "{name}"
    );
    assert_eq!(ok(store.load_gateway_revision(key)), None, "{name}");
    // A retry of an admitted request is answered, and a resource that
    // already exists is a head conflict before it is a limit.
    assert!(
        matches!(
            store.commit_gateway_revision(nth_draft(0, subject)),
            Ok(GatewayRevisionCommitV1::Replayed(_))
        ),
        "{name}"
    );
    let existing = nth_draft(0, subject).resource_id();
    let again = ok(GatewayRevisionDraftV1::try_new(
        GatewayRevisionIdempotencyV1::new(PRINCIPAL, KIND, [0xee; 32], [7; 32]),
        existing,
        None,
        subject,
        [8; 32],
        vec![9],
    ));
    assert_eq!(
        store.commit_gateway_revision(again),
        Err(GatewayRevisionErrorV1::ParentNotHead),
        "{name}"
    );
}

fn assert_erased_keys_still_count(name: &str, store: &mut dyn Store, subject: EntityId) {
    assert!(erase(store, nth_draft(0, subject).key()).is_ok(), "{name}");
    assert_eq!(
        store.commit_gateway_revision(nth_draft(limit() + 1, subject)),
        Err(GatewayRevisionErrorV1::SubjectRevisionLimit),
        "{name}"
    );
    let other = EntityId::new();
    give_keys(store, &[other]);
    committed(ok(
        store.commit_gateway_revision(nth_draft(limit() + 2, other))
    ));
}

#[test]
fn a_subject_holds_at_most_the_maximum_number_of_revision_keys() {
    assert_eq!(limit(), 4_096);
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        fill(store.as_mut(), subject, limit());
        assert_refused_at_the_limit(name, store.as_mut(), subject);
        assert_erased_keys_still_count(name, store.as_mut(), subject);
    }
}

/// Revisions of `subject` out of key order: Preference resource 2, then 1
/// with a second revision, then an `OptionSpec`, then a foreign subject.
fn seed_listing(store: &mut dyn Store, subject: EntityId) {
    let foreign = EntityId::new();
    give_keys(store, &[subject, foreign]);
    committed(ok(
        store.commit_gateway_revision(draft(2, None, subject, 1, 1))
    ));
    committed(ok(
        store.commit_gateway_revision(draft(1, None, subject, 2, 2))
    ));
    committed(ok(store.commit_gateway_revision(draft(
        1,
        Some(1),
        subject,
        3,
        3,
    ))));
    committed(ok(store.commit_gateway_revision(draft_of(
        GatewayRevisionIdempotencyV1::new(
            PRINCIPAL,
            GatewayRevisionKindV1::OptionSpec,
            [4; 32],
            [4; 32],
        ),
        1,
        None,
        subject,
    ))));
    committed(ok(
        store.commit_gateway_revision(draft(9, None, foreign, 5, 5))
    ));
}

#[test]
fn a_subjects_keys_are_listed_in_key_order_erased_ones_included_and_bounded() {
    let subject = EntityId::new();
    let option =
        GatewayRevisionKeyV1::new(GatewayRevisionKindV1::OptionSpec, [1; 16], NonZeroU64::MIN);
    let all = [key(1, 1), key(1, 2), key(2, 1), option];
    for (name, mut store) in stores() {
        seed_listing(store.as_mut(), subject);
        assert!(erase(store.as_mut(), key(1, 1)).is_ok(), "{name}");
        for (maximum, expected) in [(usize::MAX, 4), (4, 4), (3, 4), (2, 3), (0, 1)] {
            assert_eq!(
                ok(store.gateway_revisions_of_subject(subject, maximum)),
                all[..expected].to_vec(),
                "{name} {maximum}"
            );
        }
        assert_eq!(
            ok(store.gateway_revisions_of_subject(EntityId::new(), 9)),
            Vec::new(),
            "{name}"
        );
    }
}

#[test]
fn a_batch_erasure_answers_each_permit_like_a_single_erasure() {
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        let first = tombstone_of(store.as_mut(), subject, 1, 1);
        let second = tombstone_of(store.as_mut(), subject, 2, 2);
        assert_eq!(erase(store.as_mut(), key(1, 1)), Ok(Some(first)), "{name}");
        let permits = [key(1, 1), key(2, 1), key(5, 1), key(2, 1)].map(permit);
        assert_eq!(
            store.erase_gateway_revisions(permits.into()),
            Ok(vec![Some(first), Some(second), None, Some(second)]),
            "{name}"
        );
        assert_eq!(
            ok(store.load_gateway_revision(key(2, 1))),
            Some(GatewayRevisionStateV1::Erased(second)),
            "{name}"
        );
        assert_eq!(
            store.erase_gateway_revisions(Vec::new()),
            Ok(Vec::new()),
            "{name}"
        );
    }
}

#[test]
fn a_batch_erasure_names_at_most_the_maximum_number_of_permits() {
    for (name, mut store) in stores() {
        let within = (0..limit()).map(|index| permit(nth_key(index))).collect();
        assert_eq!(
            store
                .erase_gateway_revisions(within)
                .map(|erased| erased.len()),
            Ok(GATEWAY_REVISION_ERASURE_MAX_V1),
            "{name}"
        );
        let beyond = (0..=limit()).map(|index| permit(nth_key(index))).collect();
        assert_eq!(
            store.erase_gateway_revisions(beyond),
            Err(GatewayRevisionErrorV1::InvalidRecord),
            "{name}"
        );
    }
}

#[test]
fn sqlite_a_batch_erasure_is_all_or_nothing() {
    let directory = ok(tempdir());
    let path = directory.path().join("batch.db");
    let subject = EntityId::new();
    let mut store = open_file(&path);
    bind(&mut store);
    give_keys(&mut store, &[subject]);
    tombstone_of(&mut store, subject, 1, 1);
    tombstone_of(&mut store, subject, 2, 2);
    execute(
        &path,
        "UPDATE gateway_revisions SET mode_profile_id = 'Not Canonical' WHERE resource_id = x'02020202020202020202020202020202'",
    );
    assert_eq!(
        store.erase_gateway_revisions(vec![permit(key(1, 1)), permit(key(2, 1))]),
        Err(GatewayRevisionErrorV1::InvalidRecord)
    );
    assert!(matches!(
        ok(store.load_gateway_revision(key(1, 1))),
        Some(GatewayRevisionStateV1::Present(_))
    ));
    execute(
        &path,
        "UPDATE gateway_revisions SET mode_profile_id = 'gateway-mode-local-v1';
         CREATE TRIGGER deny_tombstone BEFORE INSERT ON gateway_revision_tombstones
         BEGIN SELECT RAISE(ABORT, 'denied'); END;",
    );
    assert_eq!(
        store.erase_gateway_revisions(vec![permit(key(1, 1))]),
        Err(GatewayRevisionErrorV1::Unavailable)
    );
    execute(&path, "DROP TABLE gateway_revision_tombstones");
    assert_eq!(
        store.gateway_revisions_of_subject(subject, 9),
        Err(GatewayRevisionErrorV1::Unavailable)
    );
}

const SUBJECT_INDEXES: [(&str, &str); 2] = [
    ("idx_gateway_revisions_subject", "gateway_revisions"),
    (
        "idx_gateway_revision_tombstones_subject",
        "gateway_revision_tombstones",
    ),
];

fn index_count(path: &Path) -> i64 {
    ok(ok(rusqlite::Connection::open(path)).query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_gateway_revision%_subject'",
        [],
        |row| row.get(0),
    ))
}

fn open_message(path: &Path, read_only: bool) -> String {
    let path = path.to_str().unwrap_or_default();
    let opened = if read_only {
        SqliteStore::open_read_only(path)
    } else {
        SqliteStore::open(path)
    };
    match opened {
        Err(CoreError::Storage(message)) => message,
        other => {
            std::panic::resume_unwind(Box::new(format!("unexpected open: {:?}", other.map(drop))))
        }
    }
}

#[test]
fn sqlite_the_subject_indexes_are_created_repaired_and_validated() {
    let directory = ok(tempdir());
    let path = directory.path().join("indexes.db");
    drop(open_file(&path));
    assert_eq!(index_count(&path), 2);
    for (name, table) in SUBJECT_INDEXES {
        let refusal = format!("SQLite index {name} is missing or has an incompatible schema");
        execute(&path, &format!("DROP INDEX {name}"));
        assert_eq!(open_message(&path, true), refusal);
        drop(open_file(&path));
        assert_eq!(index_count(&path), 2);
        execute(
            &path,
            &format!("DROP INDEX {name}; CREATE INDEX {name} ON {table}(digest)"),
        );
        assert_eq!(open_message(&path, false), refusal);
        execute(
            &path,
            &format!("DROP INDEX {name}; CREATE INDEX {name} ON {table}(subject)"),
        );
        drop(open_file(&path));
    }
}

#[test]
fn sqlite_a_read_only_open_refuses_a_store_without_the_subject_indexes_until_a_writable_open() {
    let directory = ok(tempdir());
    let path = directory.path().join("before.db");
    drop(open_file(&path));
    for (name, _) in SUBJECT_INDEXES {
        execute(&path, &format!("DROP INDEX {name}"));
    }
    assert_eq!(index_count(&path), 0);
    assert_eq!(
        open_message(&path, true),
        "SQLite index idx_gateway_revisions_subject is missing or has an incompatible schema"
    );
    assert_eq!(index_count(&path), 0);
    drop(open_file(&path));
    assert_eq!(index_count(&path), 2);
    assert!(SqliteStore::open_read_only(path.to_str().unwrap_or_default()).is_ok());
}

/// The `Store` answer for a draft that no active person key covers.
const NOT_ACTIVE: Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> =
    Err(GatewayRevisionErrorV1::PersonKeyNotActive);

#[test]
fn a_new_revision_needs_content_sealed_for_it_under_an_active_person_key() {
    let subject = EntityId::new();
    let invalid = Err(GatewayRevisionErrorV1::InvalidRecord);
    for (name, mut store) in stores() {
        let drafted = draft(1, None, subject, 1, 1);
        assert_eq!(
            store.commit_gateway_revision(drafted.clone()),
            NOT_ACTIVE,
            "{name}"
        );
        give_keys(store.as_mut(), &[subject]);
        let revision = drafted.key();
        for content in [
            // Clear content.
            vec![1, 1],
            // A row of another person.
            row(EntityId::new(), 1, revision, &[1]),
            // A row of another revision.
            row(subject, 1, key(1, 2), &[1]),
        ] {
            let refused = ok(drafted.clone().with_content(content));
            assert_eq!(store.commit_gateway_revision(refused), invalid, "{name}");
        }
        ok(store.begin_resident_person_key_destruction(
            subject.inner().to_bytes(),
            ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([3; 32])),
        ));
        assert_eq!(store.commit_gateway_revision(drafted), NOT_ACTIVE, "{name}");
        assert_eq!(ok(store.load_gateway_revision(key(1, 1))), None, "{name}");
    }
}

#[test]
fn a_parent_under_an_earlier_person_key_is_unavailable() {
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ));
        let first_key = subject.inner().to_bytes();
        ok(store.begin_resident_person_key_destruction(
            first_key,
            ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([3; 32])),
        ));
        ok(store.finish_resident_person_key_destruction(first_key));
        assign(store.as_mut(), subject, [0x2a; 16]);
        let next = draft(1, Some(1), subject, 2, 2);
        assert_eq!(
            store.commit_gateway_revision(next.clone()),
            NOT_ACTIVE,
            "{name}"
        );
        let content = row(subject, 2, next.key(), &[2]);
        assert_eq!(
            store.commit_gateway_revision(ok(next.with_content(content))),
            Err(GatewayRevisionErrorV1::ParentUnavailable),
            "{name}"
        );
    }
}

#[test]
fn a_recorded_request_answers_the_state_of_its_revision() {
    let subject = EntityId::new();
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject]);
        let drafted = draft(1, None, subject, 1, 1);
        assert_eq!(
            store.gateway_revision_of_request(&drafted),
            Ok(None),
            "{name}"
        );
        let first = committed(ok(store.commit_gateway_revision(drafted.clone())));
        assert_eq!(
            store.gateway_revision_of_request(&drafted),
            Ok(Some(GatewayRevisionStateV1::Present(first.clone()))),
            "{name}"
        );
        assert!(erase(store.as_mut(), key(1, 1)).is_ok(), "{name}");
        assert_eq!(
            store.gateway_revision_of_request(&drafted),
            Ok(Some(GatewayRevisionStateV1::Erased(*first.tombstone()))),
            "{name}"
        );
    }
}

#[test]
fn a_lost_person_key_turns_its_persons_rows_into_tombstones() {
    let (subject, other) = (EntityId::new(), EntityId::new());
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject, other]);
        let drafted = draft(1, None, subject, 1, 1);
        let first = committed(ok(store.commit_gateway_revision(drafted.clone())));
        committed(ok(store.commit_gateway_revision(draft(
            1,
            Some(1),
            subject,
            2,
            2,
        ))));
        let kept = committed(ok(
            store.commit_gateway_revision(draft(2, None, other, 3, 3))
        ));
        let lost = subject.inner().to_bytes();
        assert_eq!(store.record_resident_person_key_lost(lost), Ok(2), "{name}");
        let erased = GatewayRevisionStateV1::Erased(*first.tombstone());
        assert_eq!(
            ok(store.load_gateway_revision(key(1, 1))),
            Some(erased.clone()),
            "{name}"
        );
        assert_eq!(
            store.commit_gateway_revision(drafted),
            Ok(GatewayRevisionCommitV1::Replayed(erased)),
            "{name}"
        );
        assert_eq!(
            ok(store.load_gateway_revision(key(2, 1))),
            Some(GatewayRevisionStateV1::Present(kept)),
            "{name}"
        );
        assert_eq!(
            ok(store.gateway_revisions_of_subject(subject, 8)),
            [key(1, 1), key(1, 2)],
            "{name}"
        );
        assert_eq!(store.record_resident_person_key_lost(lost), Ok(0), "{name}");
    }
}

#[test]
fn a_person_keys_rows_become_tombstones_without_its_row_or_record() {
    let (subject, other) = (EntityId::new(), EntityId::new());
    for (name, mut store) in stores() {
        give_keys(store.as_mut(), &[subject, other]);
        let first = committed(ok(
            store.commit_gateway_revision(draft(1, None, subject, 1, 1))
        ));
        let kept = committed(ok(
            store.commit_gateway_revision(draft(2, None, other, 3, 3))
        ));
        let key_id = subject.inner().to_bytes();
        let row = ok(store.resident_key(key_id));
        let registry = ok(store.load_key_registry());
        assert_eq!(
            store.tombstone_resident_person_revisions(key_id),
            Ok(1),
            "{name}"
        );
        assert_eq!(ok(store.resident_key(key_id)), row, "{name}");
        assert_eq!(ok(store.load_key_registry()), registry, "{name}");
        assert_eq!(
            ok(store.load_gateway_revision(key(1, 1))),
            Some(GatewayRevisionStateV1::Erased(*first.tombstone())),
            "{name}"
        );
        assert_eq!(
            ok(store.load_gateway_revision(key(2, 1))),
            Some(GatewayRevisionStateV1::Present(kept)),
            "{name}"
        );
        assert_eq!(
            store.tombstone_resident_person_revisions(key_id),
            Ok(0),
            "{name}"
        );
        // An erasure that is repeated later finds the revision erased.
        assert_eq!(
            erase(store.as_mut(), key(1, 1)),
            Ok(Some(*first.tombstone())),
            "{name}"
        );
    }
}

/// Whether the database file or its write-ahead log holds `bytes`.
fn files_hold(path: &Path, bytes: &[u8]) -> bool {
    ["", "-wal"].iter().any(|suffix| {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        std::fs::read(file)
            .is_ok_and(|content| content.windows(bytes.len()).any(|window| window == bytes))
    })
}

#[test]
fn sqlite_a_lost_person_key_leaves_no_row_behind_and_is_all_or_nothing() {
    let directory = ok(tempdir());
    let path = directory.path().join("lost.db");
    let subject = EntityId::new();
    let mut store = open_file(&path);
    bind(&mut store);
    give_keys(&mut store, &[subject]);
    let drafted = draft(1, None, subject, 1, 1);
    let content = drafted.content().to_vec();
    committed(ok(store.commit_gateway_revision(drafted)));
    let lost = subject.inner().to_bytes();
    execute(
        &path,
        "CREATE TRIGGER deny_tombstone BEFORE INSERT ON gateway_revision_tombstones
         BEGIN SELECT RAISE(ABORT, 'denied'); END;",
    );
    // A store refuses a change of the key registry once another connection has
    // written, so a newly opened one records the loss.
    let refused = open_file(&path).record_resident_person_key_lost(lost);
    assert_eq!(refused, Err(ResidentKeyStoreErrorV1::Unavailable));
    assert!(files_hold(&path, &content));
    // Neither the key nor the row changed.
    committed(ok(
        store.commit_gateway_revision(draft(2, None, subject, 2, 2))
    ));
    execute(&path, "DROP TRIGGER deny_tombstone");
    let recorded = open_file(&path).record_resident_person_key_lost(lost);
    assert_eq!(recorded, Ok(2));
    assert!(!files_hold(&path, &content));
    let kept: i64 = ok(ok(rusqlite::Connection::open(&path)).query_row(
        "SELECT count(*) FROM gateway_revision_requests WHERE request_digest = ?1",
        [ERASED_GATEWAY_REVISION_REQUEST_DIGEST],
        |row| row.get(0),
    ));
    assert_eq!(kept, 2);
}

#[test]
fn sqlite_keyless_rows_are_erased_without_content_left_and_all_or_nothing() {
    let directory = ok(tempdir());
    let path = directory.path().join("keyless.db");
    let subject = EntityId::new();
    let mut store = open_file(&path);
    bind(&mut store);
    give_keys(&mut store, &[subject]);
    let drafted = draft(1, None, subject, 1, 1);
    let content = drafted.content().to_vec();
    committed(ok(store.commit_gateway_revision(drafted)));
    let key_id = subject.inner().to_bytes();
    execute(
        &path,
        "CREATE TRIGGER deny_tombstone BEFORE INSERT ON gateway_revision_tombstones
         BEGIN SELECT RAISE(ABORT, 'denied'); END;",
    );
    assert_eq!(
        store.tombstone_resident_person_revisions(key_id),
        Err(ResidentKeyStoreErrorV1::Unavailable)
    );
    assert!(files_hold(&path, &content));
    execute(&path, "DROP TRIGGER deny_tombstone");
    assert_eq!(store.tombstone_resident_person_revisions(key_id), Ok(1));
    assert!(!files_hold(&path, &content));
    let kept: i64 = ok(ok(rusqlite::Connection::open(&path)).query_row(
        "SELECT count(*) FROM gateway_revision_requests WHERE request_digest = ?1",
        [ERASED_GATEWAY_REVISION_REQUEST_DIGEST],
        |row| row.get(0),
    ));
    assert_eq!(kept, 1);
}
