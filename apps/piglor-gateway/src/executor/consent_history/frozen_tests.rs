use super::*;
use crate::consent_read::fixtures::{
    open_frozen_host, FenceRow, TestResult, FROZEN_ROW, OWNER, UNREADABLE_ROW,
};
use crate::executor::StoreExecutor;
use pos_core::ConsentAuthority;

fn frozen_executor_host(
    row: Option<FenceRow>,
) -> TestResult<(ErasureExecutionHostV1, TimelineId, tempfile::TempDir)> {
    let (directory, path) = sqlite_target()?;
    let timeline = sqlite_timeline(&path, OWNER)?;
    let host = open_frozen_host(path, timeline, row)?;
    Ok((host, timeline, directory))
}

fn frozen_executor(
    row: Option<FenceRow>,
) -> TestResult<(
    StoreExecutor,
    TimelineId,
    (ConsentAuthority, tempfile::TempDir),
)> {
    let (host, timeline, directory) = frozen_executor_host(row)?;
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
