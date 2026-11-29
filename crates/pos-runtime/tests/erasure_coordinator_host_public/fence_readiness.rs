//! ADR-097 B6: the host reconciles the erasure fence rows before it is Ready.
//!
//! Each test freezes a Timeline and its Fork through a file-backed host, damages
//! the `erasure_fence_rows` table through a second connection the way a crash
//! or an older store would, and reopens the host through the public recovery
//! entry.

#[cfg(target_os = "linux")]
use super::{
    create_persisted_frozen_fork, open_read_only_with_authority, remove_sqlite_store_files,
};
use super::{open_with_authority, reference, test_stage, TestAuthority};
use pos_core::ERASURE_MAX_INVENTORY_REQUESTS;
#[cfg(target_os = "linux")]
use pos_core::{ErasureHostErrorV1, ErasureLifecycleV1, TimelineId};
#[cfg(target_os = "linux")]
use pos_runtime::ErasureExecutionHostV1;
use pos_runtime::{ErasureFenceReadyV1, ErasureHostStatusV1};
use pos_store::StoreConfig;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Every stored row as `(timeline_id, lifecycle_code)` SQL text.
#[cfg(target_os = "linux")]
fn rows(path: &str) -> rusqlite::Result<Vec<(String, String)>> {
    let connection = rusqlite::Connection::open(path)?;
    let mut statement = connection.prepare(
        "SELECT timeline_id, quote(lifecycle_code) FROM erasure_fence_rows ORDER BY timeline_id",
    )?;
    let stored = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    stored.collect()
}

#[cfg(target_os = "linux")]
fn exec(path: &str, sql: &str) -> rusqlite::Result<()> {
    rusqlite::Connection::open(path)?.execute_batch(sql)
}

#[cfg(target_os = "linux")]
fn reopen(
    path: &str,
    authority: &Arc<TestAuthority>,
) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    open_with_authority(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        authority.clone(),
        reference(30),
        ERASURE_MAX_INVENTORY_REQUESTS,
    )
}

#[cfg(target_os = "linux")]
fn store_path() -> (std::path::PathBuf, String) {
    let path =
        std::env::temp_dir().join(format!("pigloros-fence-ready-{}.sqlite", TimelineId::new()));
    let text = path.to_string_lossy().into_owned();
    (path, text)
}

#[cfg(target_os = "linux")]
#[test]
fn a_missing_fence_row_is_repaired_before_the_host_is_ready() -> TestResult {
    let (path, path_text) = store_path();
    let authority = Arc::new(TestAuthority::default());
    let (parent, child) = create_persisted_frozen_fork(&path_text, &authority)?;
    exec(&path_text, "DELETE FROM erasure_fence_rows;")?;
    assert!(rows(&path_text)?.is_empty());

    let host = test_stage(
        "reopen with a missing fence row",
        reopen(&path_text, &authority),
    )?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(
        host.fence_readiness(),
        Some(ErasureFenceReadyV1::Reconciled)
    );

    let frozen = (ErasureLifecycleV1::AccessFrozen as u8).to_string();
    let expected = {
        let mut expected = vec![
            (parent.to_string(), frozen.clone()),
            (child.to_string(), frozen),
        ];
        expected.sort();
        expected
    };
    assert_eq!(rows(&path_text)?, expected);
    drop(host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_refused_reconciliation_keeps_the_host_not_ready() -> TestResult {
    let (path, path_text) = store_path();
    let authority = Arc::new(TestAuthority::default());
    create_persisted_frozen_fork(&path_text, &authority)?;
    exec(&path_text, "DELETE FROM erasure_fence_rows;")?;
    let stray = TimelineId::new().to_string();
    exec(
        &path_text,
        &format!(
            "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
             VALUES ('{stray}', zeroblob(32), {})",
            ErasureLifecycleV1::AccessFrozen as u8
        ),
    )?;
    let before = rows(&path_text)?;
    assert_eq!(before.len(), 1);

    assert!(matches!(
        reopen(&path_text, &authority),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    ));
    assert_eq!(rows(&path_text)?, before);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_read_only_host_is_ready_having_skipped_the_reconciliation() -> TestResult {
    let (path, path_text) = store_path();
    let authority = Arc::new(TestAuthority::default());
    create_persisted_frozen_fork(&path_text, &authority)?;
    exec(&path_text, "DELETE FROM erasure_fence_rows;")?;

    let host = test_stage(
        "open read-only with a missing fence row",
        open_read_only_with_authority(
            &path_text,
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(host.fence_readiness(), Some(ErasureFenceReadyV1::Skipped));
    assert!(rows(&path_text)?.is_empty());
    drop(host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}

#[test]
fn a_memory_host_is_ready_without_a_fence_table() -> TestResult {
    let authority = Arc::new(TestAuthority::default());
    let host = test_stage(
        "open a memory host",
        open_with_authority(
            StoreConfig::Memory,
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(
        host.fence_readiness(),
        Some(ErasureFenceReadyV1::NoFenceTable)
    );
    Ok(())
}
