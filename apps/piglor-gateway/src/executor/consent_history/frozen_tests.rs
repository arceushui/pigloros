use super::*;
use crate::consent_read::fixtures::{
    plant_fence_row, TestResult, FROZEN_ROW, OWNER, UNREADABLE_ROW,
};
use crate::executor::StoreExecutor;
use pos_core::{ConsentAuthority, ErasureRecoveryLimitsV1};
use pos_store::StoreConfig;

fn frozen_executor(
    lifecycle: Option<i64>,
) -> TestResult<(
    StoreExecutor,
    TimelineId,
    (ConsentAuthority, tempfile::TempDir),
)> {
    let (directory, path) = sqlite_target()?;
    let timeline = sqlite_timeline(&path, OWNER)?;
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        limits,
    )?;
    host.freeze_timeline_for_test(timeline);
    plant_fence_row(&path, timeline, lifecycle)?;
    let (authority, permit) = ConsentAuthority::new_with_permit();
    Ok((
        StoreExecutor::new_with_erasure_host(host, permit)?,
        timeline,
        (authority, directory),
    ))
}

const fn is_access_frozen<T>(result: &Result<T, StoreExecutorError>) -> bool {
    matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::ErasureAccessFrozen))
    )
}

#[tokio::test]
async fn a_frozen_timeline_with_a_fence_row_is_skipped_by_the_catch_up() -> TestResult {
    let (executor, timeline, _directory) = frozen_executor(FROZEN_ROW)?;
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(
        matches!(catch_up, Ok(None)),
        "{:?}",
        catch_up.as_ref().map(Option::is_some)
    );
    let history = executor.read_consent_history(timeline, bounds()).await;
    assert!(is_access_frozen(&history));
    assert!(executor.shutdown().await.is_ok());
    Ok(())
}

#[tokio::test]
async fn a_frozen_refusal_without_a_fence_row_stays_a_refusal() -> TestResult {
    let (executor, timeline, _directory) = frozen_executor(None)?;
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(is_access_frozen(&catch_up));
    assert!(executor.shutdown().await.is_ok());
    Ok(())
}

#[tokio::test]
async fn an_unreadable_fence_row_stays_a_refusal() -> TestResult {
    let (executor, timeline, _directory) = frozen_executor(UNREADABLE_ROW)?;
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(catch_up.is_err());
    assert!(!is_access_frozen(&catch_up));
    assert!(executor.shutdown().await.is_ok());
    Ok(())
}

#[test]
fn the_host_reads_the_planted_row() -> TestResult {
    let (_directory, path) = sqlite_target()?;
    let timeline = sqlite_timeline(&path, OWNER)?;
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        limits,
    )?;
    plant_fence_row(&path, timeline, FROZEN_ROW)?;
    let mut sender = host.read_sender()?;
    let found = sender.timeline_has_fence_rows(timeline);
    assert_eq!(found, Ok(true), "{found:?}");
    Ok(())
}
