#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L2-L6: the lease lock, the generation row and the store fence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;

use super::{
    acquire_gateway_consent_lease, next_generation, require_current_consent_lease_generation,
    ConsentLeaseGenerationV1, GatewayConsentLeaseErrorV1, GatewayConsentLeaseV1,
};
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_pre_screen::OwnerStorePreScreenV1;
use crate::sqlite::SqliteStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Refusal = GatewayConsentLeaseErrorV1;

const MAIN: &str = "main.db";
const CHILD: &str = ".pigloros-store-namespace-v1";
/// A `SQLite` 3 header in WAL mode, which the installation step requires.
const MAIN_BYTES: [u8; 20] = *b"SQLite format 3\0\x10\x00\x02\x02";

struct Fixture {
    directory: tempfile::TempDir,
    identity: SubjectStoreFileIdV1,
    entry: std::path::PathBuf,
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
}

fn create_main(directory: &Path) -> std::io::Result<()> {
    let mut main = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(MAIN))?;
    main.write_all(&MAIN_BYTES)
}

fn install_when(directory: &Path, installed: bool) -> TestResult {
    if installed {
        install_owner_store_namespace_v1(directory, MAIN)?;
    }
    Ok(())
}

fn lock_entry(directory: &Path, device: u64, inode: u64) -> std::path::PathBuf {
    directory.join(CHILD).join(format!(
        "gateway-consent-lease.v1.{device:016x}.{inode:016x}.lock"
    ))
}

impl Fixture {
    fn new(installed: bool) -> Result<Self, Box<dyn std::error::Error>> {
        let directory = private_directory()?;
        create_main(directory.path())?;
        install_when(directory.path(), installed)?;
        let metadata = fs::metadata(directory.path().join(MAIN))?;
        let (device, inode) = (metadata.dev(), metadata.ino());
        let entry = lock_entry(directory.path(), device, inode);
        Ok(Self {
            directory,
            identity: SubjectStoreFileIdV1::Linux { device, inode },
            entry,
        })
    }

    fn path(&self) -> &Path {
        self.directory.path()
    }

    /// The pre-screen of the fixture's main file.
    fn pre_screen(&self) -> Result<OwnerStorePreScreenV1, Box<dyn std::error::Error>> {
        Ok(OwnerStorePreScreenV1::screen(self.path(), MAIN).ok_or("pre-screen refused")?)
    }

    /// Pre-screen the fixture's main file and take its lease lock.
    fn take_lease(&self) -> Result<GatewayConsentLeaseV1, Box<dyn std::error::Error>> {
        Ok(acquire_gateway_consent_lease(&self.pre_screen()?)?)
    }

    /// The lock refusal of a pre-screened acquisition.
    fn refusal(&self) -> Result<Option<Refusal>, Box<dyn std::error::Error>> {
        Ok(acquire_gateway_consent_lease(&self.pre_screen()?).err())
    }
}

/// Run the L5 decision in one `BEGIN IMMEDIATE`, as the guarded transaction does,
/// committing on success and rolling back on a refusal.
fn commit(store: &SqliteStore) -> Result<ConsentLeaseGenerationV1, Refusal> {
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    let next = next_generation(&store.conn);
    store
        .conn
        .execute_batch(if next.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
    next
}

/// The number of the generation that [`commit`] stores.
fn generation(store: &SqliteStore) -> Result<u64, Refusal> {
    commit(store).map(ConsentLeaseGenerationV1::get)
}

fn stored(store: &SqliteStore) -> rusqlite::Result<Vec<(i64, i64, i64)>> {
    let mut statement = store.conn.prepare(
        "SELECT singleton, format_version, generation FROM gateway_consent_lease ORDER BY 1",
    )?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    rows.collect()
}

/// Re-enables check constraints when dropped, even after a failed insert.
struct ConstraintsIgnored<'a>(&'a rusqlite::Connection);

impl Drop for ConstraintsIgnored<'_> {
    fn drop(&mut self) {
        self.0
            .execute_batch("PRAGMA ignore_check_constraints = OFF")
            .ok();
    }
}

fn insert_unchecked(store: &SqliteStore, values: &str) -> rusqlite::Result<()> {
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints = ON")?;
    let _reset = ConstraintsIgnored(&store.conn);
    store.conn.execute_batch(&format!(
        "INSERT INTO gateway_consent_lease
             (singleton, format_version, generation, lease_instance)
         VALUES {values}"
    ))
}

/// Replaces any journal table (real or stub) with a one-column stub, so the tests do not depend
/// on whether the store creates the real journal on open.
fn stub_journal(store: &SqliteStore, rows: bool) -> rusqlite::Result<()> {
    store.conn.execute_batch(
        "DROP TABLE IF EXISTS consent_revocation_journal;
         CREATE TABLE consent_revocation_journal (id INTEGER NOT NULL)",
    )?;
    if rows {
        store
            .conn
            .execute_batch("INSERT INTO consent_revocation_journal VALUES (1)")?;
    }
    Ok(())
}

/// A fresh store with the empty journal that L5 requires before it inserts generation one.
fn store_with_empty_journal() -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let store = SqliteStore::open_in_memory()?;
    stub_journal(&store, false)?;
    Ok(store)
}

#[test]
fn a_generation_is_never_zero() {
    assert_eq!(ConsentLeaseGenerationV1::new(0), None);
    assert_eq!(
        ConsentLeaseGenerationV1::new(1).map(ConsentLeaseGenerationV1::get),
        Some(1)
    );
    assert_eq!(
        ConsentLeaseGenerationV1::new(u64::MAX).map(ConsentLeaseGenerationV1::get),
        Some(u64::MAX)
    );
}

#[test]
fn every_refusal_has_one_fixed_text() {
    let expected = [
        (
            Refusal::LeaseUnavailable,
            "gateway consent lease unavailable",
        ),
        (Refusal::LeaseHeld, "gateway consent lease held"),
        (
            Refusal::LeaseIdentityMismatch,
            "gateway consent lease identity mismatch",
        ),
        (
            Refusal::LeaseStateMissing,
            "gateway consent lease state missing",
        ),
        (
            Refusal::LeaseStateCorrupt,
            "gateway consent lease state corrupt",
        ),
        (
            Refusal::GenerationExhausted,
            "gateway consent lease generation exhausted",
        ),
        (Refusal::LeaseFenced, "gateway consent lease fenced"),
        (
            Refusal::NotInTransaction,
            "gateway consent lease fence needs a transaction",
        ),
        (
            Refusal::StoreUnreadable,
            "gateway consent lease store unreadable",
        ),
    ];
    for (refusal, text) in expected {
        assert_eq!(refusal.to_string(), text);
    }
}

#[test]
fn a_writable_open_creates_an_empty_singleton_table() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    assert_eq!(stored(&store)?, Vec::new());
    Ok(())
}

#[test]
fn an_incompatible_table_refuses_a_writable_open() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("lease.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    drop(SqliteStore::open(path)?);
    rusqlite::Connection::open(path)?.execute_batch(
        "DROP TABLE gateway_consent_lease;
         CREATE TABLE gateway_consent_lease (generation INTEGER NOT NULL);",
    )?;
    let refusal = SqliteStore::open(path).err().ok_or("opened")?;
    assert!(refusal.to_string().contains("gateway_consent_lease"));
    Ok(())
}

#[test]
fn the_lease_is_keyed_on_the_pre_screen_and_commits_nothing() -> TestResult {
    let fixture = Fixture::new(true)?;
    let lease = fixture.take_lease()?;
    assert_eq!(lease.store_file_id(), fixture.identity);
    assert!(format!("{lease:?}").contains("GatewayConsentLeaseV1"));
    Ok(())
}

#[test]
fn the_first_generation_is_one() -> TestResult {
    let store = store_with_empty_journal()?;
    assert_eq!(generation(&store), Ok(1));
    assert_eq!(stored(&store)?, vec![(1, 2, 1)]);
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn each_generation_increments_the_stored_one() -> TestResult {
    let store = store_with_empty_journal()?;
    assert_eq!(generation(&store), Ok(1));
    assert_eq!(generation(&store), Ok(2));
    assert_eq!(generation(&store), Ok(3));
    assert_eq!(stored(&store)?, vec![(1, 2, 3)]);
    Ok(())
}

#[test]
fn contention_refuses_at_once_until_the_holder_releases() -> TestResult {
    let fixture = Fixture::new(true)?;
    let held = fixture.take_lease()?;
    assert_eq!(fixture.refusal()?, Some(Refusal::LeaseHeld));
    drop(held);
    assert_eq!(fixture.refusal()?, None);
    Ok(())
}

#[test]
fn a_missing_child_or_entry_refuses_and_creates_nothing() -> TestResult {
    let bare = Fixture::new(false)?;
    assert_eq!(bare.refusal()?, Some(Refusal::LeaseUnavailable));
    assert!(!bare.path().join(CHILD).exists());

    let installed = Fixture::new(true)?;
    fs::remove_file(&installed.entry)?;
    assert_eq!(installed.refusal()?, Some(Refusal::LeaseUnavailable));
    assert!(!installed.entry.exists());
    Ok(())
}

#[test]
fn an_unsafe_entry_is_unavailable_not_held() -> TestResult {
    let fixture = Fixture::new(true)?;
    fs::set_permissions(&fixture.entry, fs::Permissions::from_mode(0o644))?;
    assert_eq!(fixture.refusal()?, Some(Refusal::LeaseUnavailable));
    Ok(())
}

#[test]
fn an_unsafe_entry_locked_elsewhere_is_unavailable_not_held() -> TestResult {
    let fixture = Fixture::new(true)?;
    let other = fixture.take_lease()?;
    fs::set_permissions(&fixture.entry, fs::Permissions::from_mode(0o644))?;
    assert_eq!(fixture.refusal()?, Some(Refusal::LeaseUnavailable));
    drop(other);
    Ok(())
}

#[test]
fn the_lease_uses_the_pre_screen_key_not_the_current_path() -> TestResult {
    let fixture = Fixture::new(true)?;
    let pre_screen =
        OwnerStorePreScreenV1::screen(fixture.path(), MAIN).ok_or("pre-screen refused")?;
    fs::rename(fixture.path().join(MAIN), fixture.path().join("kept.db"))?;
    create_main(fixture.path())?;
    let lease = acquire_gateway_consent_lease(&pre_screen)?;
    assert_eq!(lease.store_file_id(), fixture.identity);
    let kept =
        OwnerStorePreScreenV1::screen(fixture.path(), "kept.db").ok_or("pre-screen refused")?;
    assert_eq!(
        acquire_gateway_consent_lease(&kept).err(),
        Some(Refusal::LeaseHeld)
    );
    Ok(())
}

#[test]
fn a_missing_row_with_a_journal_row_is_permanently_missing() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    stub_journal(&store, true)?;
    assert_eq!(generation(&store), Err(Refusal::LeaseStateMissing));
    assert_eq!(generation(&store), Err(Refusal::LeaseStateMissing));
    assert_eq!(stored(&store)?, Vec::new());
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_missing_row_with_an_empty_journal_starts_at_one() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    stub_journal(&store, false)?;
    assert_eq!(generation(&store), Ok(1));
    Ok(())
}

#[test]
fn a_missing_row_needs_a_readable_journal() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    store
        .conn
        .execute_batch("DROP TABLE IF EXISTS consent_revocation_journal")?;
    assert_eq!(generation(&store), Err(Refusal::StoreUnreadable));
    assert_eq!(stored(&store)?, Vec::new());
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_present_row_ignores_the_journal() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    insert_unchecked(&store, "(1, 2, 4, zeroblob(16))")?;
    stub_journal(&store, true)?;
    assert_eq!(generation(&store), Ok(5));
    store
        .conn
        .execute_batch("DROP TABLE IF EXISTS consent_revocation_journal")?;
    assert_eq!(generation(&store), Ok(6));
    Ok(())
}

#[test]
fn anything_but_one_valid_row_is_corrupt() -> TestResult {
    let cases = [
        ("(1, 1, 1, zeroblob(16))", 1),
        ("(1, 2, 0, zeroblob(16))", 1),
        ("(1, 2, -5, zeroblob(16))", 1),
        ("(2, 2, 1, zeroblob(16))", 1),
        ("(1, 2, 'x', zeroblob(16))", 1),
        ("(1, 'x', 1, zeroblob(16))", 1),
        ("(1, 2, 1, zeroblob(15))", 1),
        ("(1, 2, 1, zeroblob(17))", 1),
        ("(1, 2, 1, '0123456789abcdef')", 1),
        ("(1, 2, 1, zeroblob(16)), (2, 2, 1, zeroblob(16))", 2),
    ];
    for (values, rows) in cases {
        let store = SqliteStore::open_in_memory()?;
        insert_unchecked(&store, values)?;
        assert_eq!(
            generation(&store),
            Err(Refusal::LeaseStateCorrupt),
            "{values}"
        );
        let remaining: i64 =
            store
                .conn
                .query_row("SELECT count(*) FROM gateway_consent_lease", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(remaining, rows, "{values} was left unchanged");
        assert!(store.conn.is_autocommit());
    }
    Ok(())
}

#[test]
fn an_unreadable_table_is_corrupt() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    store
        .conn
        .execute_batch("DROP TABLE gateway_consent_lease")?;
    assert_eq!(generation(&store), Err(Refusal::LeaseStateCorrupt));
    Ok(())
}

#[test]
fn the_last_representable_generation_is_the_limit() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let near_limit = format!("(1, 2, {}, zeroblob(16))", i64::MAX - 1);
    insert_unchecked(&store, &near_limit)?;
    assert_eq!(generation(&store), Ok(i64::MAX.unsigned_abs()));
    assert_eq!(generation(&store), Err(Refusal::GenerationExhausted));
    assert_eq!(stored(&store)?, vec![(1, 2, i64::MAX)]);
    Ok(())
}

fn fenced(store: &SqliteStore, expected: ConsentLeaseGenerationV1) -> Result<(), Refusal> {
    store.conn.execute_batch("BEGIN").ok();
    let result = require_current_consent_lease_generation(&store.conn, expected);
    store.conn.execute_batch("ROLLBACK").ok();
    result
}

/// A generation no lease committed, with the all-zero instance.
fn made_up(value: u64) -> Result<ConsentLeaseGenerationV1, Refusal> {
    ConsentLeaseGenerationV1::new(value).ok_or(Refusal::LeaseFenced)
}

#[test]
fn the_fence_accepts_exactly_the_committed_generation() -> TestResult {
    let store = store_with_empty_journal()?;
    let current = commit(&store)?;
    assert_eq!(fenced(&store, current), Ok(()));
    for forged in [current.get(), current.get() + 1, u64::MAX] {
        assert_eq!(
            fenced(&store, made_up(forged)?),
            Err(Refusal::LeaseFenced),
            "{forged}"
        );
    }
    let next = commit(&store)?;
    assert_eq!(next.get(), 2);
    assert_eq!(fenced(&store, current), Err(Refusal::LeaseFenced));
    assert_eq!(fenced(&store, next), Ok(()));
    Ok(())
}

#[test]
fn a_generation_of_another_store_is_refused_at_the_same_number() -> TestResult {
    let store = store_with_empty_journal()?;
    let other = store_with_empty_journal()?;
    let here = commit(&store)?;
    let there = commit(&other)?;
    assert_eq!(here.get(), there.get());
    assert_ne!(here, there);
    assert_eq!(fenced(&store, there), Err(Refusal::LeaseFenced));
    assert_eq!(fenced(&other, here), Err(Refusal::LeaseFenced));
    assert_eq!(fenced(&store, here), Ok(()));
    Ok(())
}

#[test]
fn a_generation_of_an_earlier_run_of_a_recreated_store_is_refused() -> TestResult {
    let store = store_with_empty_journal()?;
    let before = commit(&store)?;
    store
        .conn
        .execute_batch("DELETE FROM gateway_consent_lease")?;
    let after = commit(&store)?;
    assert_eq!(after.get(), before.get());
    assert_eq!(fenced(&store, before), Err(Refusal::LeaseFenced));
    assert_eq!(fenced(&store, after), Ok(()));
    Ok(())
}

#[test]
fn each_commit_replaces_the_stored_instance() -> TestResult {
    let store = store_with_empty_journal()?;
    let instance = |store: &SqliteStore| {
        store.conn.query_row(
            "SELECT lease_instance FROM gateway_consent_lease",
            [],
            |row| row.get::<_, Vec<u8>>(0),
        )
    };
    let first = commit(&store)?;
    let written = instance(&store)?;
    let second = commit(&store)?;
    assert_eq!((first.get(), second.get()), (1, 2));
    assert_ne!(instance(&store)?, written);
    assert_eq!(fenced(&store, second), Ok(()));
    Ok(())
}

#[test]
fn a_row_without_an_instance_is_corrupt_and_fenced() -> TestResult {
    for instance in ["NULL", "zeroblob(17)"] {
        let store = store_with_empty_journal()?;
        let current = commit(&store)?;
        store.conn.execute_batch(&format!(
            "DROP TABLE gateway_consent_lease;
             CREATE TABLE gateway_consent_lease
                 (singleton, format_version, generation, lease_instance);
             INSERT INTO gateway_consent_lease VALUES (1, 2, 1, {instance});"
        ))?;
        assert_eq!(
            fenced(&store, current),
            Err(Refusal::LeaseFenced),
            "{instance}"
        );
        assert_eq!(
            generation(&store),
            Err(Refusal::LeaseStateCorrupt),
            "{instance}"
        );
    }
    Ok(())
}

#[test]
fn the_fence_needs_a_transaction() -> TestResult {
    let store = store_with_empty_journal()?;
    let current = commit(&store)?;
    assert_eq!(
        require_current_consent_lease_generation(&store.conn, current),
        Err(Refusal::NotInTransaction)
    );
    Ok(())
}

#[test]
fn the_fence_refuses_a_missing_corrupt_or_unreadable_row() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let expected = made_up(1)?;
    assert_eq!(fenced(&store, expected), Err(Refusal::LeaseFenced));
    insert_unchecked(&store, "(1, 1, 1, zeroblob(16))")?;
    assert_eq!(fenced(&store, expected), Err(Refusal::LeaseFenced));
    store
        .conn
        .execute_batch("DROP TABLE gateway_consent_lease")?;
    assert_eq!(fenced(&store, expected), Err(Refusal::LeaseFenced));
    Ok(())
}

#[test]
fn the_real_table_rejects_a_zero_generation_and_a_foreign_format() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    for values in [
        "(1, 2, 0, zeroblob(16))",
        "(1, 1, 1, zeroblob(16))",
        "(2, 2, 1, zeroblob(16))",
        "(1, 2, -1, zeroblob(16))",
        "(1, 'x', 1, zeroblob(16))",
        "(1, 2, 'x', zeroblob(16))",
        "('x', 2, 1, zeroblob(16))",
        "(1, 2, 1, zeroblob(15))",
        "(1, 2, 1, zeroblob(17))",
        "(1, 2, 1, NULL)",
        "(1, 2, 1, '0123456789abcdef')",
    ] {
        assert!(
            store
                .conn
                .execute_batch(&format!(
                    "INSERT INTO gateway_consent_lease
                         (singleton, format_version, generation, lease_instance)
                     VALUES {values}"
                ))
                .is_err(),
            "{values}"
        );
    }
    assert_eq!(stored(&store)?, Vec::new());
    Ok(())
}
