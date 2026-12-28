use super::*;
use crate::consent_read::fixtures::{
    grant_payload_by, new_ledger, policy, signer, Ledger, Signer, TestResult, GATEWAY_WRITER,
};
use crate::executor::{expire_command, Command, StoreExecutor};
use pos_core::{
    ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1,
    ConsentQuarantineCauseV1, EntityId, ErasureRecoveryLimitsV1, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_store::{
    consent_seed::ConsentSeedingStoreV1, memory::MemoryStore, sqlite::SqliteStore, StoreConfig,
};

#[cfg(target_os = "linux")]
#[path = "frozen_tests.rs"]
mod frozen_tests;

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
    let payload = grant_payload_by(writer, policy(subject, EntityId::new(), 1))?;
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
    let writer = signer(GATEWAY_WRITER, 1);
    let mut ledger = new_ledger(MemoryStore::new(), &[&writer])?;
    seed_grant(&mut ledger, &writer)?;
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
async fn the_erasure_host_verifies_a_grant_of_the_registered_gateway() -> TestResult {
    let read = host_read(GATEWAY_WRITER, |timeline| timeline).await?;
    let Ok(items) = read else {
        return Err("the history read failed".into());
    };
    assert_eq!(grant_count(&items), 1);
    let unknown = host_read(GATEWAY_WRITER, |_| TimelineId::new()).await?;
    assert!(is_containment_unavailable(&unknown));
    Ok(())
}

#[tokio::test]
async fn the_erasure_host_rejects_a_grant_of_another_signer() -> TestResult {
    let accepted = host_read(GATEWAY_WRITER, |timeline| timeline).await?;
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
        authority: None,
        reply,
    })));
    assert!(matches!(
        result.blocking_recv(),
        Ok(Err(StoreExecutorError::DeadlineExceeded))
    ));
}

#[tokio::test]
async fn an_unfrozen_catch_up_reports_the_history() -> TestResult {
    let ledger = memory_grant_ledger()?;
    let timeline = ledger.timeline;
    let executor = variant_executor(false, ledger.store);
    let catch_up = executor.read_consent_catch_up(timeline, bounds()).await;
    assert!(catch_up.is_ok_and(|read| read.is_some_and(|items| grant_count(&items) == 1)));
    drop(executor);
    Ok(())
}

type Fenced = Result<ConsentCatchUp, StoreExecutorError>;

async fn fenced_host_read(
    owner: &'static str,
    timeline_of: fn(TimelineId) -> TimelineId,
    authority: &ConsentAuthority,
    permit: ConsentAppendPermit,
) -> TestResult<Fenced> {
    let (host, timeline, _directory) = sqlite_host(owner)?;
    let executor = StoreExecutor::new_with_erasure_host(host, permit)?;
    let read = executor
        .read_fenced_consent_catch_up(timeline_of(timeline), bounds(), authority.clone())
        .await;
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    Ok(read)
}

#[tokio::test]
async fn a_fenced_catch_up_verifies_a_grant_of_the_registered_gateway() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let permit = authority.serving_append_permit()?;
    let read = fenced_host_read(GATEWAY_WRITER, |timeline| timeline, &authority, permit).await?;
    assert!(matches!(read, Ok(Some(items)) if grant_count(&items) == 1));
    Ok(())
}

#[tokio::test]
async fn a_fenced_catch_up_keeps_the_contained_read_errors() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let permit = authority.serving_append_permit()?;
    let unknown =
        fenced_host_read(GATEWAY_WRITER, |_| TimelineId::new(), &authority, permit).await?;
    assert!(is_containment_unavailable(&unknown.map(|_| Vec::new())));
    let permit = authority.serving_append_permit()?;
    let rejected =
        fenced_host_read("someone-else", |timeline| timeline, &authority, permit).await?;
    assert!(is_signature_rejection(&rejected.map(|_| Vec::new())));
    Ok(())
}

#[tokio::test]
async fn a_fenced_catch_up_of_a_quarantined_authority_is_refused() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let permit = authority.serving_append_permit()?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    let read = fenced_host_read(GATEWAY_WRITER, |timeline| timeline, &authority, permit).await?;
    assert!(matches!(
        read,
        Err(StoreExecutorError::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        )))
    ));
    Ok(())
}

#[test]
fn every_snapshot_refusal_maps_to_its_core_error() {
    let stale = snapshot_error_to_core(ConsentSnapshotReadErrorV1::Host(
        ErasureHostErrorV1::StaleGeneration,
    ));
    let expected = host_error_to_core(ErasureHostErrorV1::StaleGeneration);
    assert_eq!(format!("{stale:?}"), format!("{expected:?}"));
    for refusal in [
        ConsentAuthorityErrorV1::Busy,
        ConsentAuthorityErrorV1::LeaseFenced,
        ConsentAuthorityErrorV1::Quarantined,
    ] {
        let mapped = snapshot_error_to_core(ConsentSnapshotReadErrorV1::Authority(refusal));
        assert!(matches!(mapped, CoreError::ConsentAuthority(found) if found == refusal));
    }
    let read = snapshot_error_to_core(ConsentSnapshotReadErrorV1::Read(
        CoreError::SignatureVerificationFailed,
    ));
    assert!(matches!(read, CoreError::SignatureVerificationFailed));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_store_bound_to_another_permit_fences_and_quarantines_the_authority() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let foreign = ConsentAuthority::new_with_permit().1;
    let read = fenced_host_read(GATEWAY_WRITER, |timeline| timeline, &authority, foreign).await?;
    assert!(matches!(
        read,
        Err(StoreExecutorError::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::LeaseFenced
        )))
    ));
    assert!(authority.require_serving().is_err());
    Ok(())
}
