//! The store version in the database header, checked before anything is written.

use std::cmp::Ordering;

use pos_core::{error::CoreError, StoreVersionRefusalV1};
use rusqlite::{config::DbConfig, Connection, ErrorCode, OpenFlags};

use super::{open_ordinary_filename, SqliteStore, SQLITE_BUSY_TIMEOUT};

/// The store version this program reads and writes; a changed meaning of stored data needs a raise too.
const STORE_VERSION: i64 = 2;

/// The header value of a database whose tables this version has begun and not finished.
const UNFINISHED: i64 = -0x5047_0000 - STORE_VERSION;

const UNFINISHED_MESSAGE: &str =
    "SQLite database is not finished; open the store writable once to finish it";

/// Changes the journal mode, so it runs outside a transaction.
const WRITE_AHEAD_LOG_SQL: &str = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";

/// The version and whether the database holds no object, seen by one read.
const STORE_STATE_SQL: &str = "SELECT user_version, NOT EXISTS (
        SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'
    ) FROM pragma_user_version";

/// The version and whether the database holds no object.
fn read_state(conn: &Connection) -> rusqlite::Result<(i64, bool)> {
    conn.query_row(STORE_STATE_SQL, [], |row| {
        row.get(0)
            .and_then(|found| row.get(1).map(|empty| (found, empty)))
    })
}

/// Accept only a read version that is this one's.
fn judge(conn: &Connection, state: rusqlite::Result<(i64, bool)>) -> Result<(), CoreError> {
    state
        .map_err(SqliteStore::into_storage_error)
        .and_then(|(found, empty)| {
            refusal(found, empty).map_or(Ok(()), |refusal| Err(CoreError::from(refusal)))
        })
        // What was not accepted stays as it is, a log left by a crash included.
        .inspect_err(|_| keep_log(conn))
}

/// Refuse a database of another store version; version 0 without any object is new.
pub(super) fn require_store_version(conn: &Connection) -> Result<(), CoreError> {
    judge(conn, read_state(conn))
}

fn refusal(found: i64, empty: bool) -> Option<StoreVersionRefusalV1> {
    match found.cmp(&STORE_VERSION) {
        Ordering::Equal => None,
        Ordering::Greater => Some(StoreVersionRefusalV1::Newer { found }),
        Ordering::Less => (found != UNFINISHED && (found != 0 || !empty))
            .then_some(StoreVersionRefusalV1::NotThisVersion { found }),
    }
}

fn header_value(conn: &Connection) -> Result<i64, CoreError> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(SqliteStore::into_storage_error)
}

/// Refuse a database whose tables are still being made.
fn require_finished(conn: &Connection) -> Result<(), CoreError> {
    header_value(conn).and_then(|found| {
        (found != UNFINISHED)
            .then_some(())
            .ok_or_else(|| CoreError::Storage(UNFINISHED_MESSAGE.to_owned()))
    })
}

/// Refuse a database of another store version, and one that is not finished.
pub(super) fn require_finished_database(conn: &Connection) -> Result<(), CoreError> {
    require_store_version(conn).and_then(|()| require_finished(conn))
}

/// A write-ahead log left by a crash stays as it is: closing must not fold it into the file.
pub(super) fn keep_log(conn: &Connection) {
    if conn
        .path()
        .and_then(|path| std::fs::metadata(format!("{path}-wal")).ok())
        .is_some_and(|log| log.len() > 0)
    {
        // Should this fail, the close folds the log in, which loses nothing.
        drop(conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true));
    }
}

impl SqliteStore {
    /// Refuse the database at `path` unless it is new or of this store version, writing nothing.
    ///
    /// What does not open, or is no database, has no version: the open that follows refuses or
    /// creates it.
    ///
    /// # Errors
    /// Returns [`CoreError::StoreVersion`] for another version, else why the version is unread.
    pub fn refuse_other_store_version(path: &str) -> Result<(), CoreError> {
        open_ordinary_filename(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_URI),
        )
        .ok()
        .map_or(Ok(()), |conn| Self::require_readable_version(&conn))
    }

    fn require_readable_version(conn: &Connection) -> Result<(), CoreError> {
        Self::configure_busy_timeout(conn, SQLITE_BUSY_TIMEOUT)
            .map_err(Self::into_storage_error)
            .and_then(|()| match read_state(conn) {
                Err(error) if error.sqlite_error_code() == Some(ErrorCode::NotADatabase) => Ok(()),
                state => judge(conn, state),
            })
    }

    /// Create the first tables and mark the database unfinished, in one transaction.
    pub(super) fn create_store(&self) -> Result<(), CoreError> {
        self.run_sql("BEGIN IMMEDIATE")
            // Another program may have changed the database before the write lock was taken.
            .and_then(|()| require_store_version(&self.conn))
            .and_then(|()| self.database_is_empty())
            .and_then(|empty| self.begin_layout(empty))
            .and_then(|()| self.run_sql("COMMIT"))
            .inspect_err(|_| drop(self.run_sql("ROLLBACK")))
            // Only now is the database known to be ours.
            .and_then(|()| self.run_sql(WRITE_AHEAD_LOG_SQL))
    }

    fn begin_layout(&self, empty: bool) -> Result<(), CoreError> {
        if empty {
            self.init_schema()
                .and_then(|()| self.run_sql(&format!("PRAGMA user_version = {UNFINISHED}")))
        } else {
            self.validate_erasure_schema()
        }
    }

    /// Number a database whose layout is now complete; read-only, refuse an unfinished one.
    pub(super) fn finish_store(&self, read_only: bool) -> Result<(), CoreError> {
        if read_only {
            require_finished(&self.conn)
        } else {
            self.number_store()
        }
    }

    fn number_store(&self) -> Result<(), CoreError> {
        header_value(&self.conn).and_then(|found| {
            if found == UNFINISHED {
                // A stopped creation may have left the old journal mode.
                self.run_sql(&format!(
                    "{WRITE_AHEAD_LOG_SQL} PRAGMA user_version = {STORE_VERSION};"
                ))
            } else {
                Ok(())
            }
        })
    }

    fn run_sql(&self, sql: &str) -> Result<(), CoreError> {
        self.conn
            .execute_batch(sql)
            .map_err(Self::into_storage_error)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::sync::mpsc;

    #[cfg(target_os = "linux")]
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// The table layout of `STORE_VERSION`, see `the_table_layout_is_pinned_to_its_version`.
    #[cfg(target_os = "linux")]
    const STORE_LAYOUT_DIGEST: &str =
        "86b94ddf2efcfb175ed97ad20633c90bda3fb730f275f96077120eeb4445b52c";

    fn text(path: &Path) -> TestResult<&str> {
        Ok(path.to_str().ok_or("non-UTF-8 path")?)
    }

    /// A closed store whose `change` ran afterwards.
    fn changed_store(directory: &Path, change: &str) -> TestResult<String> {
        let path = text(&directory.join("store.db"))?.to_owned();
        drop(SqliteStore::open(&path)?);
        Connection::open(&path)?.execute_batch(change)?;
        Ok(path)
    }

    /// Every file of `directory` with its bytes.
    fn files(directory: &Path) -> TestResult<BTreeMap<String, Vec<u8>>> {
        let mut files = BTreeMap::new();
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            files.insert(
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path())?,
            );
        }
        Ok(files)
    }

    fn state(path: &str) -> TestResult<(i64, i64)> {
        Ok(Connection::open(path)?.query_row(
            "SELECT user_version, (SELECT count(*) FROM sqlite_master) FROM pragma_user_version",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    fn opened(result: Result<SqliteStore, CoreError>) -> Option<StoreVersionRefusalV1> {
        match result.err() {
            Some(CoreError::StoreVersion(refusal)) => Some(refusal),
            _ => None,
        }
    }

    fn precheck(path: &str) -> Option<StoreVersionRefusalV1> {
        SqliteStore::refuse_other_store_version(path)
            .err()
            .and_then(CoreError::into_store_version)
    }

    /// Every way to open `path` refuses with `expected` and changes no file.
    fn assert_refused(directory: &Path, path: &str, expected: StoreVersionRefusalV1) -> TestResult {
        let before = files(directory)?;
        assert_eq!(precheck(path), Some(expected));
        assert_eq!(files(directory)?, before);
        assert_eq!(opened(SqliteStore::open(path)), Some(expected));
        assert_eq!(files(directory)?, before);
        // A read-only open may leave the empty log and index it reads through.
        assert_eq!(opened(SqliteStore::open_read_only(path)), Some(expected));
        assert_eq!(files(directory)?.get("store.db"), before.get("store.db"));
        Ok(())
    }

    #[test]
    fn a_new_database_gets_its_number_with_its_tables() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = text(&directory.path().join("store.db"))?.to_owned();
        std::fs::write(&path, [])?;
        SqliteStore::refuse_other_store_version(&path)?;
        drop(SqliteStore::open(&path)?);
        let (version, objects) = state(&path)?;
        assert_eq!(version, STORE_VERSION);
        assert!(objects > 0);
        SqliteStore::refuse_other_store_version(&path)?;
        drop(SqliteStore::open(&path)?);
        drop(SqliteStore::open_read_only(&path)?);
        Ok(())
    }

    #[test]
    fn another_version_is_refused_and_no_file_changes() -> TestResult {
        for (change, expected) in [
            (
                "PRAGMA user_version = 3",
                StoreVersionRefusalV1::Newer { found: 3 },
            ),
            (
                "PRAGMA user_version = -1",
                StoreVersionRefusalV1::NotThisVersion { found: -1 },
            ),
            (
                // The version before this one.
                "PRAGMA user_version = 1",
                StoreVersionRefusalV1::NotThisVersion { found: 1 },
            ),
            (
                "PRAGMA user_version = 0",
                StoreVersionRefusalV1::NotThisVersion { found: 0 },
            ),
            (
                // Another version's unfinished database.
                "PRAGMA user_version = -1346830339",
                StoreVersionRefusalV1::NotThisVersion {
                    found: UNFINISHED - 1,
                },
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let path = changed_store(directory.path(), change)?;
            assert_refused(directory.path(), &path, expected)?;
        }
        Ok(())
    }

    #[test]
    fn a_numbered_database_without_objects_is_refused() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = text(&directory.path().join("store.db"))?.to_owned();
        Connection::open(&path)?.execute_batch("PRAGMA user_version = -1")?;
        assert_refused(
            directory.path(),
            &path,
            StoreVersionRefusalV1::NotThisVersion { found: -1 },
        )
    }

    /// What a crash leaves of a newer database whose version is only in its log.
    fn crashed_newer_store() -> TestResult<tempfile::TempDir> {
        let source = tempfile::tempdir()?;
        let original = changed_store(source.path(), "")?;
        let writer = Connection::open(&original)?;
        writer.execute_batch("PRAGMA user_version = 3")?;
        // The writer is still open, so this copy is what a crash leaves.
        let copy = tempfile::tempdir()?;
        for name in ["store.db", "store.db-wal"] {
            std::fs::copy(source.path().join(name), copy.path().join(name))?;
        }
        drop(writer);
        Ok(copy)
    }

    #[test]
    fn a_log_left_by_a_crash_is_not_folded_into_a_refused_database() -> TestResult {
        let copy = crashed_newer_store()?;
        let path = text(&copy.path().join("store.db"))?.to_owned();
        let before = files(copy.path())?;
        assert!(before
            .get("store.db-wal")
            .is_some_and(|log| !log.is_empty()));
        let newer = StoreVersionRefusalV1::Newer { found: 3 };
        for refused in [
            precheck(&path),
            opened(SqliteStore::open(&path)),
            opened(SqliteStore::open_read_only(&path)),
        ] {
            assert_eq!(refused, Some(newer));
            let after = files(copy.path())?;
            assert_eq!(after.get("store.db"), before.get("store.db"));
            assert_eq!(after.get("store.db-wal"), before.get("store.db-wal"));
        }
        Ok(())
    }

    #[test]
    fn a_log_is_not_folded_into_a_database_refused_before_its_version_is_read() -> TestResult {
        let source = tempfile::tempdir()?;
        let writer = Connection::open(source.path().join("store.db"))?;
        writer.execute_batch(
            "PRAGMA encoding = 'UTF-16le'; PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER)",
        )?;
        // The writer is still open, so this copy is what a crash leaves.
        let copy = tempfile::tempdir()?;
        for name in ["store.db", "store.db-wal"] {
            std::fs::copy(source.path().join(name), copy.path().join(name))?;
        }
        drop(writer);
        let before = files(copy.path())?;
        let error = SqliteStore::open(text(&copy.path().join("store.db"))?)
            .err()
            .ok_or("a UTF-16 database opened")?;
        assert!(error.to_string().contains("encoding"), "{error}");
        let after = files(copy.path())?;
        assert_eq!(after.get("store.db"), before.get("store.db"));
        assert_eq!(after.get("store.db-wal"), before.get("store.db-wal"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_log_is_not_folded_into_a_database_whose_version_cannot_be_read() -> TestResult {
        let copy = crashed_newer_store()?;
        let before = files(copy.path())?;
        let mut connection = Connection::open(copy.path().join("store.db"))?;
        // The log is now open, so a close would fold it in.
        connection.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
        connection.authorizer(Some(|_: AuthContext<'_>| Authorization::Deny))?;
        assert!(matches!(
            require_store_version(&connection),
            Err(CoreError::Storage(_))
        ));
        drop(connection);
        let after = files(copy.path())?;
        assert_eq!(after.get("store.db"), before.get("store.db"));
        assert_eq!(after.get("store.db-wal"), before.get("store.db-wal"));
        Ok(())
    }

    #[test]
    fn a_version_that_cannot_be_read_is_not_reported_as_fine() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = changed_store(directory.path(), "")?;
        let holder = Connection::open(&path)?;
        holder.execute_batch("PRAGMA locking_mode = EXCLUSIVE; PRAGMA user_version = 3")?;
        let error = SqliteStore::refuse_other_store_version(&path)
            .err()
            .ok_or("an unread version passed")?;
        assert!(error.to_string().contains("locked"), "{error}");
        drop(holder);
        assert_eq!(
            precheck(&path),
            Some(StoreVersionRefusalV1::Newer { found: 3 })
        );
        Ok(())
    }

    #[test]
    fn a_path_without_a_readable_database_is_left_to_the_open() -> TestResult {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing.db");
        SqliteStore::refuse_other_store_version(text(&missing)?)?;
        assert!(!missing.exists());
        let garbage = directory.path().join("garbage.db");
        std::fs::write(&garbage, [7_u8; 4096])?;
        SqliteStore::refuse_other_store_version(text(&garbage)?)?;
        assert!(matches!(
            SqliteStore::open(text(&garbage)?),
            Err(CoreError::Storage(_))
        ));
        Ok(())
    }

    #[test]
    fn a_database_made_elsewhere_before_the_write_lock_is_not_changed() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = text(&directory.path().join("store.db"))?.to_owned();
        Connection::open(&path)?.execute_batch("CREATE TABLE other (id INTEGER)")?;
        let before = files(directory.path())?;
        let store = SqliteStore::with_connection(
            Connection::open(&path)?,
            None,
            Box::new(pos_crypto::chain::Blake3Hasher),
            0,
        );
        assert!(matches!(
            store.create_store(),
            Err(CoreError::StoreVersion(
                StoreVersionRefusalV1::NotThisVersion { found: 0 }
            ))
        ));
        assert!(store.conn.is_autocommit());
        drop(store);
        assert_eq!(files(directory.path())?, before);
        Ok(())
    }

    #[test]
    fn creating_a_store_made_meanwhile_keeps_its_number() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = changed_store(directory.path(), "")?;
        let store = SqliteStore::open(&path)?;
        store.create_store()?;
        drop(store);
        assert_eq!(state(&path)?.0, STORE_VERSION);
        Ok(())
    }

    /// Whether `action` is the point of a creation named `stage`.
    #[cfg(target_os = "linux")]
    fn at_stage(action: &AuthAction<'_>, stage: &str) -> bool {
        match action {
            AuthAction::CreateTable { table_name } => *table_name == stage,
            AuthAction::Pragma {
                pragma_name,
                pragma_value: Some(value),
            } => format!("{pragma_name}={value}") == stage,
            _ => false,
        }
    }

    /// Stops a new store's creation at `stage`, and returns what a read-only open of the
    /// database said at that moment.
    #[cfg(target_os = "linux")]
    fn stopped_at(path: &str, stage: &'static str) -> TestResult<String> {
        let (sender, receiver) = mpsc::channel();
        let reader_path = path.to_owned();
        let mut connection = Connection::open(path)?;
        connection.authorizer(Some(move |context: AuthContext<'_>| {
            if !at_stage(&context.action, stage) {
                return Authorization::Allow;
            }
            let said = SqliteStore::open_read_only(&reader_path)
                .err()
                .map(|error| error.to_string());
            // The test asserts on the first answer, so a later send may be lost.
            drop(sender.send(said));
            Authorization::Deny
        }))?;
        let mut store = SqliteStore::with_connection(
            connection,
            None,
            Box::new(pos_crypto::chain::Blake3Hasher),
            0,
        );
        assert!(store.finish_open(true, false).is_err(), "{stage}");
        drop(store);
        Ok(receiver.try_recv()?.ok_or("the unfinished store opened")?)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_stop_at_any_stage_is_refused_read_only_and_finished_by_the_next_open() -> TestResult {
        for stage in [
            "erasure_records",
            "journal_mode=WAL",
            "artifact_registrations",
            "manifest_owner_admissions",
            "authority_state",
            "fork_admission_authority",
            "pipeline_admission_fences",
            "counterfactual_forks",
            "user_version=2",
        ] {
            let directory = tempfile::tempdir()?;
            let path = text(&directory.path().join("store.db"))?.to_owned();
            let said = stopped_at(&path, stage)?;
            // The read-only validations accept these two stops: only the number refuses them.
            assert_eq!(
                said.contains("not finished"),
                ["counterfactual_forks", "user_version=2"].contains(&stage),
                "{stage}: {said}"
            );
            let (version, objects) = state(&path)?;
            if stage == "erasure_records" {
                assert_eq!((version, objects), (0, 0));
            } else {
                assert_eq!(version, UNFINISHED, "{stage}");
            }
            assert!(SqliteStore::open_read_only(&path).is_err(), "{stage}");
            SqliteStore::refuse_other_store_version(&path)?;
            assert_eq!(layout_digest(&path)?, STORE_LAYOUT_DIGEST, "{stage}");
            assert_eq!(state(&path)?.0, STORE_VERSION, "{stage}");
            let mode: String =
                Connection::open(&path)?.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            assert_eq!(mode, "wal", "{stage}");
        }
        Ok(())
    }

    #[test]
    fn the_clock_writes_only_a_finished_database_of_this_version() -> TestResult {
        for (version, said) in [(3, "newer than this program"), (UNFINISHED, "not finished")] {
            let directory = tempfile::tempdir()?;
            let change = format!("PRAGMA user_version = {version}");
            let path = changed_store(directory.path(), &change)?;
            let before = files(directory.path())?;
            let error = crate::SqliteTrustedClockAuthorityV1::open(&path)
                .err()
                .ok_or("the clock opened")?;
            assert!(error.to_string().contains(said), "{error}");
            assert_eq!(files(directory.path())?, before);
        }
        Ok(())
    }

    /// Creates a new store at `path`, running `other` the first time it reaches `stage`, and
    /// returns how that first creation ended.
    #[cfg(target_os = "linux")]
    fn creating_while(
        path: &str,
        stage: &'static str,
        other: impl FnOnce() + Send + 'static,
    ) -> TestResult<Result<(), CoreError>> {
        let mut other = Some(other);
        let mut connection = Connection::open(path)?;
        connection.authorizer(Some(move |context: AuthContext<'_>| {
            if at_stage(&context.action, stage) {
                if let Some(run) = other.take() {
                    run();
                }
            }
            Authorization::Allow
        }))?;
        let mut store = SqliteStore::with_connection(
            connection,
            None,
            Box::new(pos_crypto::chain::Blake3Hasher),
            0,
        );
        Ok(store.finish_open(true, false))
    }

    /// Creates a new store while a second open of it runs at `stage`; returns what the
    /// second one said, after checking that the first one left a whole store.
    #[cfg(target_os = "linux")]
    fn second_open_at(stage: &'static str) -> TestResult<Option<String>> {
        let directory = tempfile::tempdir()?;
        let path = text(&directory.path().join("store.db"))?.to_owned();
        let (sender, receiver) = mpsc::channel();
        let second = path.clone();
        creating_while(&path, stage, move || {
            let said = SqliteStore::open(&second)
                .err()
                .map(|error| error.to_string());
            // The test asserts on the answer, so a lost send fails it.
            drop(sender.send(said));
        })??;
        assert_eq!(state(&path)?.0, STORE_VERSION, "{stage}");
        assert_eq!(layout_digest(&path)?, STORE_LAYOUT_DIGEST, "{stage}");
        Ok(receiver.try_recv()?)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_open_during_creation_is_busy_and_the_first_completes() -> TestResult {
        let said = second_open_at("erasure_records")?.ok_or("the second open succeeded")?;
        assert!(said.contains("locked"), "{said}");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_open_before_the_log_switch_finishes_the_same_store() -> TestResult {
        assert_eq!(second_open_at("journal_mode=WAL")?, None);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reader_at_the_log_switch_makes_the_open_busy_and_the_next_one_finishes() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = text(&directory.path().join("store.db"))?.to_owned();
        let reader = Connection::open(&path)?;
        let (sender, receiver) = mpsc::channel();
        let first = creating_while(&path, "journal_mode=WAL", move || {
            let held = reader.execute_batch("BEGIN; SELECT count(*) FROM sqlite_master");
            // The reader keeps its read lock until the test drops it.
            drop(sender.send((reader, held.map_err(|error| error.to_string()))));
        })?;
        let (reader, held) = receiver.try_recv()?;
        held?;
        let error = first.err().ok_or("the log switched under a reader")?;
        assert!(error.to_string().contains("locked"), "{error}");
        drop(reader);
        assert_eq!(state(&path)?.0, UNFINISHED);
        drop(SqliteStore::open(&path)?);
        assert_eq!(state(&path)?.0, STORE_VERSION);
        Ok(())
    }

    /// Every table, index and trigger, the ones created on first use included.
    #[cfg(target_os = "linux")]
    fn layout_digest(path: &str) -> TestResult<String> {
        use crate::sqlite::normalize_schema_sql;

        let store = SqliteStore::open(path)?;
        super::super::recipient_owner::ensure_recipient_custody_tables(&store.conn)?;
        super::super::recipient_owner::ensure_recipient_export_catalog(&store.conn)?;
        super::super::plugin_trust_registry_schema::ensure_for_provision(&store.conn)
            .map_err(|error| format!("{error:?}"))?;
        super::super::composition_fallback_registry_schema::ensure_for_provision(&store.conn)
            .map_err(|error| format!("{error:?}"))?;
        drop(crate::SqliteTrustedClockAuthorityV1::open(path)?);
        let mut statement = store
            .conn
            .prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")?;
        let objects = statement
            .query_map([], |row| {
                Ok(format!(
                    "{} {} {}\n",
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    normalize_schema_sql(&row.get::<_, Option<String>>(2)?.unwrap_or_default())
                ))
            })?
            .collect::<Result<String, _>>()?;
        Ok(blake3::hash(objects.as_bytes()).to_hex().to_string())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_table_layout_is_pinned_to_its_version() -> TestResult {
        let directory = tempfile::tempdir()?;
        let digest = layout_digest(text(&directory.path().join("store.db"))?)?;
        assert_eq!(
            digest, STORE_LAYOUT_DIGEST,
            "the table layout of store version {STORE_VERSION} changed: before the first release \
             update STORE_LAYOUT_DIGEST; after it, also raise STORE_VERSION"
        );
        Ok(())
    }
}
