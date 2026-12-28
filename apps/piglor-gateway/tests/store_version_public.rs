//! A command refuses a database of another store version and writes nothing to
//! it, through the built binary.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::process::Command;

    use pos_store::sqlite::SqliteStore;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const GATEWAY: &str = env!("CARGO_BIN_EXE_piglor-gateway");

    #[test]
    fn every_command_names_a_newer_database_and_leaves_it_alone() -> TestResult {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let path = database.to_str().ok_or("non-UTF-8 path")?;
        drop(SqliteStore::open(path)?);
        rusqlite::Connection::open(&database)?.execute_batch("PRAGMA user_version = 2")?;
        let before = fs::read(&database)?;
        for arguments in [
            &[
                "serve",
                "--profile",
                "gateway-mode-local-v1",
                "127.0.0.1:0",
                path,
            ][..],
            &["erasure-admissions", "status", path][..],
            &["erasure-admissions", "close", path][..],
            &["owntracks", "status", path][..],
            &["owntracks", "revoke", path][..],
        ] {
            let output = Command::new(GATEWAY).args(arguments).output()?;
            let printed = String::from_utf8(output.stderr)?;
            assert!(!output.status.success(), "{arguments:?}: {printed}");
            assert!(
                printed.contains("newer than this program: its store version is 2"),
                "{arguments:?}: {printed}"
            );
            assert!(!printed.contains(path), "{arguments:?}: {printed}");
            assert_eq!(fs::read(&database)?, before, "{arguments:?}");
            for suffix in ["-wal", "-shm"] {
                assert!(!directory
                    .path()
                    .join(format!("gateway.db{suffix}"))
                    .exists());
            }
        }
        Ok(())
    }
}
