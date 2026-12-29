//! Export seals shared by `MemoryStore` and `SqliteStore`: one row per seal
//! under an active person key, listed by subject, erased with the subject's
//! revisions to a row that still names the subject.
#![cfg(feature = "sqlite")]

use std::{num::NonZeroU64, path::Path, sync::Arc};

use pos_core::{
    CoreError, EntityId, ErasedSubjectContentV1, ErasureContainmentGateV1, EventStore,
    ExportSealDraftV1, ExportSealErasureHostV1, ExportSealErasurePermitV1, ExportSealErrorV1,
    ExportSealPortV1, ExportSealStateV1, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, GatewayRevisionDraftV1, GatewayRevisionErasureHostV1,
    GatewayRevisionErasurePermitV1, GatewayRevisionIdempotencyV1, GatewayRevisionKeyV1,
    GatewayRevisionKindV1, GatewayRevisionPortV1, GatewayRevisionStateV1, Hash, PersonRowKeyV1,
    ResidentKeyStorePortV1, ResidentPersonDestructionV1, EXPORT_SEALS_PER_SUBJECT_MAX_V1,
    GATEWAY_REVISION_ERASURE_MAX_V1,
};
use pos_crypto::person_record::{PersonKeyV1, PersonRowV1};
use pos_crypto::resident::keys::ResidentKeyV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};
use tempfile::tempdir;

trait Store:
    EventStore
    + ExportSealPortV1
    + GatewayModeBindingPortV1
    + GatewayRevisionPortV1
    + ResidentKeyStorePortV1
{
}

impl<T> Store for T where
    T: EventStore
        + ExportSealPortV1
        + GatewayModeBindingPortV1
        + GatewayRevisionPortV1
        + ResidentKeyStorePortV1
{
}

const UNAVAILABLE: ExportSealErrorV1 = ExportSealErrorV1::Unavailable;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
    })
}

fn prepare(store: &mut dyn Store) {
    ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
    let profile = ok(GatewayModeProfileRefV1::try_new(
        "gateway-mode-local-v1",
        [7; 32],
    ));
    ok(store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile)));
}

fn stores() -> Vec<(&'static str, Box<dyn Store>)> {
    let mut memory = MemoryStore::new();
    let mut sqlite = ok(SqliteStore::open_in_memory());
    prepare(&mut memory);
    prepare(&mut sqlite);
    let memory: Box<dyn Store> = Box::new(memory);
    let sqlite: Box<dyn Store> = Box::new(sqlite);
    vec![("memory", memory), ("sqlite", sqlite)]
}

/// Assign `subject` its first person key.
fn give_key(store: &mut dyn Store, subject: EntityId) {
    let key_id = subject.inner().to_bytes();
    let mut digest = [0; 32];
    digest[..16].copy_from_slice(&key_id);
    let highest = ok(store.resident_highest_time());
    ok(store.assign_resident_person_key(key_id, subject, Hash::from_bytes(digest), highest));
}

fn id(number: usize) -> [u8; 16] {
    u128::try_from(number).map_or([0; 16], u128::to_be_bytes)
}

/// `content` as the row of `subject` that `named` names, under the person key
/// of its first epoch. A store checks what a row names and opens none, so any
/// key serves.
fn row(subject: EntityId, named: impl Into<PersonRowKeyV1>, content: &[u8]) -> Vec<u8> {
    let key = ok(ResidentKeyV1::new([1; 16], [2; 32]));
    let key = PersonKeyV1 {
        key: &key,
        person: subject,
        epoch: 1,
    };
    ok(PersonRowV1::encrypt(key, named, content))
        .as_bytes()
        .to_vec()
}

fn draft_with(seal_id: [u8; 16], subject: EntityId, content: Vec<u8>) -> ExportSealDraftV1 {
    ok(ExportSealDraftV1::try_new(seal_id, subject, content))
}

/// A seal of `subject` numbered `number`.
fn draft(number: usize, subject: EntityId) -> ExportSealDraftV1 {
    let content = row(subject, PersonRowKeyV1::ExportSeal(id(number)), b"words");
    draft_with(id(number), subject, content)
}

/// The state of a seal that holds `draft`'s content.
fn present(draft: &ExportSealDraftV1) -> ExportSealStateV1 {
    ExportSealStateV1::Present(draft.content().to_vec().into())
}

fn permit(number: usize) -> ExportSealErasurePermitV1 {
    ExportSealErasureHostV1::new().authorize_erasure(id(number))
}

const fn revision_key(resource: u8) -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        [resource; 16],
        NonZeroU64::MIN,
    )
}

const fn revision_permit(resource: u8) -> GatewayRevisionErasurePermitV1 {
    GatewayRevisionErasureHostV1::new().authorize_erasure(revision_key(resource))
}

/// Commit the first revision of the `resource` Preference of `subject`.
fn commit_revision(store: &mut dyn Store, resource: u8, subject: EntityId) {
    let draft = ok(GatewayRevisionDraftV1::try_new(
        GatewayRevisionIdempotencyV1::new(
            [0xa5; 16],
            GatewayRevisionKindV1::Preference,
            [resource; 32],
            [resource; 32],
        ),
        [resource; 16],
        None,
        subject,
        [resource; 32],
        vec![resource],
    ));
    let content = row(subject, draft.key(), draft.content());
    ok(store.commit_gateway_revision(ok(draft.with_content(content))));
}

fn revision_is_present(store: &dyn Store, resource: u8) -> bool {
    matches!(
        ok(store.load_gateway_revision(revision_key(resource))),
        Some(GatewayRevisionStateV1::Present(_))
    )
}

#[test]
fn a_seal_commits_once_and_reads_back_for_its_subject_only() {
    let (subject, other) = (EntityId::new(), EntityId::new());
    for (name, mut store) in stores() {
        give_key(store.as_mut(), subject);
        give_key(store.as_mut(), other);
        let first = draft(2, subject);
        assert_eq!(store.commit_export_seal(first.clone()), Ok(()), "{name}");
        assert_eq!(
            store.load_export_seal_of(id(2), subject),
            Ok(Some(present(&first))),
            "{name}"
        );
        assert_eq!(store.load_export_seal_of(id(2), other), Ok(None), "{name}");
        assert_eq!(
            store.load_export_seal_of(id(3), subject),
            Ok(None),
            "{name}"
        );
        for taken in [first.clone(), draft(2, other)] {
            assert_eq!(
                store.commit_export_seal(taken),
                Err(ExportSealErrorV1::SealExists),
                "{name}"
            );
        }
        ok(store.commit_export_seal(draft(1, subject)));
        ok(store.commit_export_seal(draft(3, subject)));
        ok(store.commit_export_seal(draft(4, other)));
        assert_eq!(
            store.export_seals_of_subject(subject, 8),
            Ok(vec![id(1), id(2), id(3)]),
            "{name}"
        );
        // One more than the maximum tells that the set is over it.
        assert_eq!(
            store.export_seals_of_subject(subject, 1),
            Ok(vec![id(1), id(2)]),
            "{name}"
        );
        assert_eq!(
            store.export_seals_of_subject(EntityId::new(), 8),
            Ok(Vec::new()),
            "{name}"
        );
    }
}

#[test]
fn a_new_seal_needs_content_sealed_for_it_under_an_active_person_key() {
    let subject = EntityId::new();
    let not_active = Err(ExportSealErrorV1::PersonKeyNotActive);
    for (name, mut store) in stores() {
        assert_eq!(
            store.commit_export_seal(draft(1, subject)),
            not_active,
            "{name}"
        );
        give_key(store.as_mut(), subject);
        for content in [
            // Clear content.
            vec![1, 1],
            // A row of another person.
            row(EntityId::new(), PersonRowKeyV1::ExportSeal(id(1)), b"words"),
            // A row of another seal.
            row(subject, PersonRowKeyV1::ExportSeal(id(2)), b"words"),
            // A row of a revision.
            row(subject, revision_key(1), b"words"),
        ] {
            assert_eq!(
                store.commit_export_seal(draft_with(id(1), subject, content)),
                Err(ExportSealErrorV1::InvalidRecord),
                "{name}"
            );
        }
        ok(store.begin_resident_person_key_destruction(
            subject.inner().to_bytes(),
            ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([3; 32])),
        ));
        assert_eq!(
            store.commit_export_seal(draft(1, subject)),
            not_active,
            "{name}"
        );
        assert_eq!(
            store.load_export_seal_of(id(1), subject),
            Ok(None),
            "{name}"
        );
    }
}

#[test]
fn an_erasure_takes_revisions_and_seals_and_keeps_each_seal_row() {
    let (subject, other) = (EntityId::new(), EntityId::new());
    for (name, mut store) in stores() {
        give_key(store.as_mut(), subject);
        give_key(store.as_mut(), other);
        commit_revision(store.as_mut(), 1, subject);
        ok(store.commit_export_seal(draft(1, subject)));
        ok(store.commit_export_seal(draft(2, subject)));
        let kept = draft(3, other);
        ok(store.commit_export_seal(kept.clone()));
        let erased = ok(store.erase_subject_content(
            vec![revision_permit(1), revision_permit(9)],
            vec![permit(1), permit(9), permit(2)],
        ));
        let taken = erased
            .revisions
            .iter()
            .map(Option::is_some)
            .collect::<Vec<_>>();
        assert_eq!(taken, [true, false], "{name}");
        assert_eq!(erased.seals, [true, false, true], "{name}");
        assert!(!revision_is_present(store.as_ref(), 1), "{name}");
        for number in [1, 2] {
            assert_eq!(
                store.load_export_seal_of(id(number), subject),
                Ok(Some(ExportSealStateV1::Erased)),
                "{name}"
            );
        }
        assert_eq!(
            store.load_export_seal_of(id(3), other),
            Ok(Some(present(&kept))),
            "{name}"
        );
        // An erased seal keeps its ID and its place in the subject's list.
        assert_eq!(
            store.export_seals_of_subject(subject, 8),
            Ok(vec![id(1), id(2)]),
            "{name}"
        );
        assert_eq!(
            store.commit_export_seal(draft(1, subject)),
            Err(ExportSealErrorV1::SealExists),
            "{name}"
        );
        // A repeat answers as the first erasure did.
        assert_eq!(
            store
                .erase_subject_content(Vec::new(), vec![permit(1)])
                .map(|erased| erased.seals),
            Ok(vec![true]),
            "{name}"
        );
        let nothing = ErasedSubjectContentV1 {
            revisions: Vec::new(),
            seals: Vec::new(),
        };
        assert_eq!(
            store.erase_subject_content(Vec::new(), Vec::new()),
            Ok(nothing),
            "{name}"
        );
    }
}

#[test]
fn an_erasure_names_at_most_the_maximum_number_of_either_kind() {
    let invalid = Err(ExportSealErrorV1::InvalidRecord);
    let beyond = GATEWAY_REVISION_ERASURE_MAX_V1 + 1;
    for (name, mut store) in stores() {
        let revisions = (0..beyond).map(|_| revision_permit(1)).collect();
        assert_eq!(
            store.erase_subject_content(revisions, Vec::new()),
            invalid,
            "{name}"
        );
        let seals = (0..beyond).map(permit).collect();
        assert_eq!(
            store.erase_subject_content(Vec::new(), seals),
            invalid,
            "{name}"
        );
    }
}

#[test]
fn a_subject_holds_at_most_the_maximum_number_of_seals_erased_ones_included() {
    let subject = EntityId::new();
    let full = Err(ExportSealErrorV1::SubjectSealLimit);
    let maximum = EXPORT_SEALS_PER_SUBJECT_MAX_V1;
    for (name, mut store) in stores() {
        give_key(store.as_mut(), subject);
        for number in 1..=maximum {
            ok(store.commit_export_seal(draft(number, subject)));
        }
        assert_eq!(
            store.commit_export_seal(draft(maximum + 1, subject)),
            full,
            "{name}"
        );
        ok(store.erase_subject_content(Vec::new(), vec![permit(1)]));
        assert_eq!(
            store.commit_export_seal(draft(maximum + 1, subject)),
            full,
            "{name}"
        );
        assert_eq!(
            ok(store.export_seals_of_subject(subject, maximum)).len(),
            maximum,
            "{name}"
        );
    }
}

fn open_file(path: &Path) -> SqliteStore {
    let mut store = ok(SqliteStore::open(path.to_str().unwrap_or_default()));
    ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
    store
}

/// A store file with a bound mode and a person key for `subject`.
fn keyed_file(path: &Path, subject: EntityId) -> SqliteStore {
    let mut store = ok(SqliteStore::open(path.to_str().unwrap_or_default()));
    prepare(&mut store);
    give_key(&mut store, subject);
    store
}

fn execute(path: &Path, sql: &str) {
    ok(ok(rusqlite::Connection::open(path)).execute_batch(sql));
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
fn sqlite_seals_survive_a_reopen_and_their_erasure_leaves_no_content() {
    let directory = ok(tempdir());
    let path = directory.path().join("seals.db");
    let subject = EntityId::new();
    let first = draft(1, subject);
    ok(keyed_file(&path, subject).commit_export_seal(first.clone()));
    let mut reopened = open_file(&path);
    assert_eq!(
        reopened.load_export_seal_of(id(1), subject),
        Ok(Some(present(&first)))
    );
    assert!(files_hold(&path, first.content()));
    ok(reopened.erase_subject_content(Vec::new(), vec![permit(1)]));
    assert!(!files_hold(&path, first.content()));
    let kept: i64 = ok(ok(rusqlite::Connection::open(&path)).query_row(
        "SELECT count(*) FROM gateway_export_seals WHERE subject = ?1 AND content IS NULL",
        [subject.inner().to_bytes()],
        |row| row.get(0),
    ));
    assert_eq!(kept, 1);
}

#[test]
fn sqlite_a_lost_person_key_leaves_no_seal_content_on_disk() {
    let directory = ok(tempdir());
    let path = directory.path().join("lost.db");
    let subject = EntityId::new();
    let first = draft(1, subject);
    ok(keyed_file(&path, subject).commit_export_seal(first.clone()));
    let mut reopened = open_file(&path);
    assert!(files_hold(&path, first.content()));
    ok(reopened.record_resident_person_key_lost(subject.inner().to_bytes()));
    assert!(!files_hold(&path, first.content()));
}

#[test]
fn sqlite_a_refused_change_leaves_seals_and_revisions_as_they_were() {
    let directory = ok(tempdir());
    let path = directory.path().join("refused.db");
    let subject = EntityId::new();
    let mut store = keyed_file(&path, subject);
    commit_revision(&mut store, 1, subject);
    let first = draft(1, subject);
    ok(store.commit_export_seal(first.clone()));
    // A store that refuses the seal takes no revision either.
    execute(
        &path,
        "CREATE TRIGGER deny_seal_change BEFORE UPDATE ON gateway_export_seals
         BEGIN SELECT RAISE(ABORT, 'denied'); END;",
    );
    let erase = |store: &mut SqliteStore| {
        store.erase_subject_content(vec![revision_permit(1)], vec![permit(1)])
    };
    assert_eq!(erase(&mut store), Err(UNAVAILABLE));
    assert!(revision_is_present(&store, 1));
    assert_eq!(
        store.load_export_seal_of(id(1), subject),
        Ok(Some(present(&first)))
    );
    // A revision that reads as invalid stops the erasure of the seal too.
    execute(
        &path,
        "DROP TRIGGER deny_seal_change;
         UPDATE gateway_revisions SET mode_profile_id = 'Not Canonical';",
    );
    assert_eq!(erase(&mut store), Err(ExportSealErrorV1::InvalidRecord));
    assert_eq!(
        store.load_export_seal_of(id(1), subject),
        Ok(Some(present(&first)))
    );
    // A commit that fails leaves no seal and closes its transaction.
    execute(
        &path,
        "CREATE TABLE commit_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE commit_child (parent_id INTEGER REFERENCES commit_parent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_commit AFTER INSERT ON gateway_export_seals
         BEGIN INSERT INTO commit_child (parent_id) VALUES (1); END;",
    );
    assert_eq!(
        store.commit_export_seal(draft(2, subject)),
        Err(UNAVAILABLE)
    );
    assert_eq!(store.load_export_seal_of(id(2), subject), Ok(None));
    execute(&path, "DROP TRIGGER fail_commit");
    assert_eq!(store.commit_export_seal(draft(2, subject)), Ok(()));
}

#[test]
fn sqlite_a_store_that_cannot_be_read_is_unavailable() {
    let directory = ok(tempdir());
    let path = directory.path().join("unreadable.db");
    let subject = EntityId::new();
    let mut store = keyed_file(&path, subject);
    execute(&path, "UPDATE key_registry SET state_cbor = x'00'");
    assert_eq!(
        store.commit_export_seal(draft(1, subject)),
        Err(UNAVAILABLE)
    );
    execute(&path, "DROP TABLE gateway_export_seals");
    assert_eq!(
        store.commit_export_seal(draft(1, subject)),
        Err(UNAVAILABLE)
    );
    assert_eq!(store.load_export_seal_of(id(1), subject), Err(UNAVAILABLE));
    assert_eq!(store.export_seals_of_subject(subject, 8), Err(UNAVAILABLE));
    assert_eq!(
        store.erase_subject_content(Vec::new(), vec![permit(1)]),
        Err(UNAVAILABLE)
    );
}

/// The refusal of opening the store at `path`.
fn open_message(path: &Path) -> String {
    match SqliteStore::open(path.to_str().unwrap_or_default()) {
        Err(CoreError::Storage(message)) => message,
        other => {
            std::panic::resume_unwind(Box::new(format!("unexpected open: {:?}", other.map(drop))))
        }
    }
}

#[test]
fn sqlite_the_seal_table_and_its_index_are_created_and_validated() {
    let directory = ok(tempdir());
    let path = directory.path().join("schema.db");
    drop(open_file(&path));
    let name = "idx_gateway_export_seals_subject";
    execute(&path, &format!("DROP INDEX {name}"));
    drop(open_file(&path));
    execute(
        &path,
        &format!("DROP INDEX {name}; CREATE INDEX {name} ON gateway_export_seals(content)"),
    );
    assert_eq!(
        open_message(&path),
        format!("SQLite index {name} is missing or has an incompatible schema")
    );
    execute(
        &path,
        "DROP TABLE gateway_export_seals;
         CREATE TABLE gateway_export_seals (seal_id BLOB PRIMARY KEY)",
    );
    assert_eq!(
        open_message(&path),
        "SQLite gateway_export_seals table has an incompatible schema"
    );
}

#[test]
fn a_lost_person_key_takes_the_content_of_that_persons_seals() {
    for (name, mut store) in stores() {
        let (lost, kept) = (EntityId::new(), EntityId::new());
        give_key(&mut *store, lost);
        give_key(&mut *store, kept);
        ok(store.commit_export_seal(draft(1, lost)));
        // Sealing twice gives different bytes, so the kept seal is read
        // from the draft that is stored.
        let second = draft(2, kept);
        let stored = present(&second);
        ok(store.commit_export_seal(second));

        ok(store.record_resident_person_key_lost(lost.inner().to_bytes()));

        let erased = ok(store.load_export_seal_of(id(1), lost));
        assert_eq!(erased, Some(ExportSealStateV1::Erased), "{name}");
        let other = ok(store.load_export_seal_of(id(2), kept));
        assert_eq!(other, Some(stored), "{name}");
        let listed = ok(store.export_seals_of_subject(lost, 1));
        assert_eq!(listed, [id(1)], "{name}");
    }
}
