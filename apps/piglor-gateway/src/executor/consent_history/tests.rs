use super::*;
use crate::consent_read::fixtures::{
    grant_payload, new_ledger, policy, signer, Ledger, Signer, TestResult, OWNER,
};
use crate::executor::{expire_command, Command, StoreExecutor};
use pos_core::{
    ConsentAuthority, EntityId, ErasureRecoveryLimitsV1, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_store::{
    consent_seed::ConsentSeedingStoreV1, memory::MemoryStore, sqlite::SqliteStore, StoreConfig,
};

type Read = Result<Vec<ConsentHistoryItem>, StoreExecutorError>;

fn bounds() -> EventReadBounds {
    EventReadBounds::new(4096, 128, 64, 16)
}

fn grant_count(items: &[ConsentHistoryItem]) -> usize {
    let grants = items
        .iter()
        .filter(|item| matches!(item, ConsentHistoryItem::Grant(..)));
    grants.count()
}

const fn is_signature_rejection(result: &Read) -> bool {
    matches!(
        result,
        Err(StoreExecutorError::Store(
            CoreError::SignatureVerificationFailed
        ))
    )
}

fn is_missing_timeline(result: &Read, timeline: TimelineId) -> bool {
    let Err(StoreExecutorError::Store(CoreError::TimelineNotFound(found))) = result else {
        return false;
    };
    *found == timeline
}

const fn is_containment_unavailable(result: &Read) -> bool {
    matches!(
        result,
        Err(StoreExecutorError::Store(
            CoreError::ErasureContainmentUnavailable
        ))
    )
}

async fn host_read(
    owner: &'static str,
    timeline_of: fn(TimelineId) -> TimelineId,
) -> TestResult<Read> {
    let (host, timeline, _directory) = sqlite_host(owner)?;
    let permit = ConsentAuthority::new_with_permit().1;
    let executor = StoreExecutor::new_with_erasure_host(host, permit)?;
    let read = executor
        .read_consent_history(timeline_of(timeline), bounds())
        .await;
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    Ok(read)
}

fn seed_grant<S: ConsentSeedingStoreV1>(ledger: &mut Ledger<S>, writer: &Signer) -> TestResult {
    let subject = EntityId::new();
    let payload = grant_payload(policy(subject, EntityId::new(), 1))?;
    ledger.append(writer, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
    Ok(())
}

fn sqlite_target() -> TestResult<(tempfile::TempDir, String)> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("consent.sqlite");
    let utf8 = file.to_str().ok_or("temporary path is not UTF-8")?;
    let path = utf8.to_owned();
    Ok((directory, path))
}

fn sqlite_timeline(path: &str, owner: &'static str) -> TestResult<TimelineId> {
    let writer = signer(owner, 1);
    let mut ledger = new_ledger(SqliteStore::open(path)?, &[&writer])?;
    seed_grant(&mut ledger, &writer)?;
    Ok(ledger.timeline)
}

fn sqlite_host(
    owner: &'static str,
) -> TestResult<(ErasureExecutionHostV1, TimelineId, tempfile::TempDir)> {
    let (directory, path) = sqlite_target()?;
    let timeline = sqlite_timeline(&path, owner)?;
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let host = ErasureExecutionHostV1::open_verified_empty(StoreConfig::Sqlite { path }, limits)?;
    Ok((host, timeline, directory))
}

fn memory_grant_ledger() -> TestResult<Ledger<MemoryStore>> {
    let owner = signer(OWNER, 1);
    let mut ledger = new_ledger(MemoryStore::new(), &[&owner])?;
    seed_grant(&mut ledger, &owner)?;
    Ok(ledger)
}

fn variant_executor(gateway_store: bool, store: MemoryStore) -> StoreExecutor {
    if gateway_store {
        let permit = ConsentAuthority::new_with_permit().1;
        StoreExecutor::new_with_geo_location_admission(store, permit)
    } else {
        StoreExecutor::new(Box::new(store))
    }
}

fn is_one_grant(read: Read) -> bool {
    matches!(read, Ok(items) if grant_count(&items) == 1)
}

async fn check_variant(gateway_store: bool) -> TestResult {
    let ledger = memory_grant_ledger()?;
    let timeline = ledger.timeline;
    let executor = variant_executor(gateway_store, ledger.store);
    let read = executor.read_consent_history(timeline, bounds()).await;
    assert!(is_one_grant(read));
    let missing = TimelineId::new();
    let unknown = executor.read_consent_history(missing, bounds()).await;
    assert!(is_missing_timeline(&unknown, missing));
    drop(executor);
    Ok(())
}

#[tokio::test]
async fn every_test_store_variant_verifies_a_grant_and_propagates_read_errors() -> TestResult {
    for gateway_store in [false, true] {
        check_variant(gateway_store).await?;
    }
    Ok(())
}

#[tokio::test]
async fn the_erasure_host_verifies_a_grant_of_the_registered_owner() -> TestResult {
    let read = host_read(OWNER, |timeline| timeline).await?;
    let Ok(items) = read else {
        return Err("the history read failed".into());
    };
    assert_eq!(grant_count(&items), 1);
    let unknown = host_read(OWNER, |_| TimelineId::new()).await?;
    assert!(is_containment_unavailable(&unknown));
    Ok(())
}

#[tokio::test]
async fn the_erasure_host_rejects_a_grant_of_another_signer() -> TestResult {
    let accepted = host_read(OWNER, |timeline| timeline).await?;
    assert!(accepted.is_ok());
    let rejected = host_read("someone-else", |timeline| timeline).await?;
    assert!(is_signature_rejection(&rejected));
    Ok(())
}

#[test]
fn an_expired_consent_history_read_reports_the_deadline() {
    let (reply, result) = oneshot::channel();
    expire_command(Command::Action(Box::new(ConsentHistoryCommand {
        timeline: TimelineId::new(),
        bounds: bounds(),
        reply,
    })));
    assert!(matches!(
        result.blocking_recv(),
        Ok(Err(StoreExecutorError::DeadlineExceeded))
    ));
}

const FROZEN: Option<i64> = Some(2);
const UNREADABLE: Option<i64> = Some(9);

fn plant_fence_row(path: &str, timeline: TimelineId, lifecycle: Option<i64>) -> TestResult {
    let Some(lifecycle) = lifecycle else {
        return Ok(());
    };
    rusqlite::Connection::open(path)?.execute_batch(&format!(
        "PRAGMA ignore_check_constraints = ON;
         INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
         VALUES ('{timeline}', zeroblob(32), {lifecycle});"
    ))?;
    Ok(())
}

fn frozen_executor(
    lifecycle: Option<i64>,
) -> TestResult<(StoreExecutor, TimelineId, tempfile::TempDir)> {
    let (directory, path) = sqlite_target()?;
    let timeline = sqlite_timeline(&path, OWNER)?;
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        limits,
    )?;
    host.freeze_timeline_for_test(timeline);
    plant_fence_row(&path, timeline, lifecycle)?;
    let permit = ConsentAuthority::new_with_permit().1;
    Ok((
        StoreExecutor::new_with_erasure_host(host, permit)?,
        timeline,
        directory,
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
    let (executor, timeline, _directory) = frozen_executor(FROZEN)?;
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(matches!(catch_up, Ok(ConsentCatchUp::Frozen)));
    assert!(catch_up.is_ok_and(|read| read.history().is_none()));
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
    let (executor, timeline, _directory) = frozen_executor(UNREADABLE)?;
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(catch_up.is_err());
    assert!(!is_access_frozen(&catch_up));
    assert!(executor.shutdown().await.is_ok());
    Ok(())
}

#[tokio::test]
async fn an_unfrozen_catch_up_reports_the_history() -> TestResult {
    let ledger = memory_grant_ledger()?;
    let timeline = ledger.timeline;
    let executor = variant_executor(false, ledger.store);
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(catch_up.is_ok_and(|read| read.history().is_some_and(|items| grant_count(items) == 1)));
    drop(executor);
    Ok(())
}
