//! The store version in the database header, checked before anything is written.

use std::cmp::Ordering;

use pos_core::{error::CoreError, StoreVersionRefusalV1};
use rusqlite::{config::DbConfig, Connection, OpenFlags};

use super::{open_ordinary_filename, SqliteStore};

/// The store version this program reads and writes; a changed meaning of stored data needs a raise too.
const STORE_VERSION: i64 = 1;

/// The version and whether the database holds no object, seen by one read.
const STORE_STATE_SQL: &str = "SELECT user_version, NOT EXISTS (
        SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'
    ) FROM pragma_user_version";

/// Refuse a database of another store version; version 0 without any object is new.
pub(super) fn require_store_version(conn: &Connection) -> Result<(), CoreError> {
    conn.query_row(STORE_STATE_SQL, [], |row| {
        row.get::<_, i64>(0)
            .and_then(|found| row.get::<_, bool>(1).map(|empty| (found, empty)))
    })
    .map_err(SqliteStore::into_storage_error)
    .and_then(|(found, empty)| {
        refusal(found, empty).map_or(Ok(()), |refusal| {
            keep_log(conn);
            Err(CoreError::from(refusal))
        })
    })
}

fn refusal(found: i64, empty: bool) -> Option<StoreVersionRefusalV1> {
    match found.cmp(&STORE_VERSION) {
        Ordering::Equal => None,
        Ordering::Greater => Some(StoreVersionRefusalV1::Newer { found }),
        Ordering::Less => {
            (found != 0 || !empty).then_some(StoreVersionRefusalV1::NotThisVersion { found })
        }
    }
}

/// A write-ahead log left by a crash stays as it is: closing must not fold it into the file.
fn keep_log(conn: &Connection) {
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
    /// Refuse the database at `path` when it has another store version, writing nothing.
    ///
    /// A path without a readable database is left to the open that follows.
    ///
    /// # Errors
    /// Returns the refusal of a newer database, or of one this version did not make.
    pub fn refuse_other_store_version(path: &str) -> Result<(), StoreVersionRefusalV1> {
        open_ordinary_filename(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_URI),
        )
        .and_then(|conn| require_store_version(&conn))
        .map_or_else(
            |error| match error {
                CoreError::StoreVersion(refusal) => Err(refusal),
                _ => Ok(()),
            },
            Ok,
        )
    }

    /// Create the tables and number them in one transaction.
    pub(super) fn create_store(&self) -> Result<(), CoreError> {
        self.conn
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; BEGIN IMMEDIATE;")
            .map_err(Self::into_storage_error)
            // Another program may have created the store before the write lock was taken.
            .and_then(|()| require_store_version(&self.conn))
            .and_then(|()| self.init_schema())
            .and_then(|()| {
                self.conn
                    .execute_batch(&format!("PRAGMA user_version = {STORE_VERSION}; COMMIT;"))
                    .map_err(Self::into_storage_error)
            })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// The table layout of `STORE_VERSION`, see `the_table_layout_is_pinned_to_its_version`.
    #[cfg(target_os = "linux")]
    const STORE_LAYOUT_DIGEST: &str =
        "92cee8a06039b982fbe7597ecc9a08a1d4e2f933380c1e8a1276ab70ed141872";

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

    /// Every way to open `path` refuses with `expected` and changes no file.
    fn assert_refused(directory: &Path, path: &str, expected: StoreVersionRefusalV1) -> TestResult {
        let before = files(directory)?;
        assert_eq!(SqliteStore::refuse_other_store_version(path), Err(expected));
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
        assert_eq!(SqliteStore::refuse_other_store_version(&path), Ok(()));
        drop(SqliteStore::open(&path)?);
        let (version, objects) = state(&path)?;
        assert_eq!(version, STORE_VERSION);
        assert!(objects > 0);
        assert_eq!(SqliteStore::refuse_other_store_version(&path), Ok(()));
        drop(SqliteStore::open(&path)?);
        drop(SqliteStore::open_read_only(&path)?);
        Ok(())
    }

    #[test]
    fn another_version_is_refused_and_no_file_changes() -> TestResult {
        for (change, expected) in [
            (
                "PRAGMA user_version = 2",
                StoreVersionRefusalV1::Newer { found: 2 },
            ),
            (
                "PRAGMA user_version = -1",
                StoreVersionRefusalV1::NotThisVersion { found: -1 },
            ),
            (
                "PRAGMA user_version = 0",
                StoreVersionRefusalV1::NotThisVersion { found: 0 },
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

    #[test]
    fn a_log_left_by_a_crash_is_not_folded_into_a_refused_database() -> TestResult {
        let source = tempfile::tempdir()?;
        let original = changed_store(source.path(), "")?;
        let writer = Connection::open(&original)?;
        writer.execute_batch("PRAGMA user_version = 2")?;
        // The writer is still open, so this copy is what a crash leaves.
        let copy = tempfile::tempdir()?;
        for name in ["store.db", "store.db-wal"] {
            std::fs::copy(source.path().join(name), copy.path().join(name))?;
        }
        drop(writer);
        let path = text(&copy.path().join("store.db"))?.to_owned();
        let before = files(copy.path())?;
        assert!(before
            .get("store.db-wal")
            .is_some_and(|log| !log.is_empty()));
        let newer = StoreVersionRefusalV1::Newer { found: 2 };
        for refused in [
            SqliteStore::refuse_other_store_version(&path).err(),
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
    fn a_path_without_a_readable_database_is_left_to_the_open() -> TestResult {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing.db");
        assert_eq!(
            SqliteStore::refuse_other_store_version(text(&missing)?),
            Ok(())
        );
        assert!(!missing.exists());
        let garbage = directory.path().join("garbage.db");
        std::fs::write(&garbage, [7_u8; 4096])?;
        assert_eq!(
            SqliteStore::refuse_other_store_version(text(&garbage)?),
            Ok(())
        );
        assert!(matches!(
            SqliteStore::open(text(&garbage)?),
            Err(CoreError::Storage(_))
        ));
        Ok(())
    }

    #[test]
    fn a_creation_that_stops_leaves_neither_tables_nor_a_number() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = text(&directory.path().join("store.db"))?.to_owned();
        let mut connection = Connection::open(&path)?;
        connection.authorizer(Some(|context: AuthContext<'_>| match context.action {
            AuthAction::CreateTable {
                table_name: "erasure_records",
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))?;
        let mut store = SqliteStore::with_connection(
            connection,
            None,
            Box::new(pos_crypto::chain::Blake3Hasher),
            0,
        );
        assert!(store.finish_open(true, false).is_err());
        drop(store);
        assert_eq!(state(&path)?, (0, 0));
        drop(SqliteStore::open(&path)?);
        Ok(())
    }

    #[test]
    fn creating_checks_the_version_again_under_the_write_lock() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = changed_store(directory.path(), "")?;
        let store = SqliteStore::open(&path)?;
        store.conn.execute_batch("PRAGMA user_version = 2")?;
        assert!(matches!(
            store.create_store(),
            Err(CoreError::StoreVersion(StoreVersionRefusalV1::Newer {
                found: 2
            }))
        ));
        drop(store);
        assert_eq!(state(&path)?.0, 2);
        Ok(())
    }

    #[test]
    fn opening_one_new_database_at_once_never_leaves_half_a_store() -> TestResult {
        for _ in 0..16 {
            let directory = tempfile::tempdir()?;
            let path = text(&directory.path().join("store.db"))?.to_owned();
            let start = std::sync::Barrier::new(4);
            let failures = std::thread::scope(|scope| {
                let openers = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            SqliteStore::open(&path)
                                .err()
                                .map(|error| error.to_string())
                        })
                    })
                    .collect::<Vec<_>>();
                openers
                    .into_iter()
                    .filter_map(|opener| opener.join().unwrap_or_else(|_| Some("panic".to_owned())))
                    .collect::<Vec<_>>()
            });
            assert!(failures.len() < 4, "{failures:?}");
            assert!(
                failures.iter().all(|failure| failure.contains("locked")),
                "{failures:?}"
            );
            assert_eq!(state(&path)?.0, STORE_VERSION);
            drop(SqliteStore::open(&path)?);
        }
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
