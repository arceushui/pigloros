use super::*;
use crate::consent_read::fixtures::{grant_payload, new_ledger, policy, signer, TestResult, OWNER};
use crate::executor::{expire_command, Command, StoreExecutor};
use pos_core::{
    ConsentAuthority, EntityId, ErasureRecoveryLimitsV1, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};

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

fn is_command_rejected(result: &Read) -> bool {
    let Err(StoreExecutorError::Store(CoreError::Storage(message))) = result else {
        return false;
    };
    message == "erasure host command rejected"
}

async fn host_read(
    owner: &'static str,
    timeline_of: fn(TimelineId) -> TimelineId,
) -> TestResult<Read> {
    let (host, timeline, _directory) = sqlite_host(owner)?;
    let permit = ConsentAuthority::new().append_permit();
    let executor = StoreExecutor::new_with_erasure_host(host, permit)?;
    let read = executor
        .read_consent_history(timeline_of(timeline), bounds())
        .await;
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    Ok(read)
}

fn sqlite_host(
    owner: &'static str,
) -> TestResult<(ErasureExecutionHostV1, TimelineId, tempfile::TempDir)> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("consent.sqlite");
    let utf8 = file.to_str().ok_or("temporary path is not UTF-8")?;
    let path = utf8.to_owned();
    let writer = signer(owner, 1);
    let mut ledger = new_ledger(SqliteStore::open(&path)?, &[&writer])?;
    let subject = EntityId::new();
    let payload = grant_payload(policy(subject, EntityId::new(), 1))?;
    ledger.append(&writer, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
    let timeline = ledger.timeline;
    drop(ledger);
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let host = ErasureExecutionHostV1::open_verified_empty(StoreConfig::Sqlite { path }, limits)?;
    Ok((host, timeline, directory))
}

#[tokio::test]
async fn every_test_store_variant_verifies_a_grant_and_propagates_read_errors() -> TestResult {
    for gateway_store in [false, true] {
        let owner = signer(OWNER, 1);
        let mut ledger = new_ledger(MemoryStore::new(), &[&owner])?;
        let subject = EntityId::new();
        let payload = grant_payload(policy(subject, EntityId::new(), 1))?;
        ledger.append(&owner, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
        let timeline = ledger.timeline;
        let executor = if gateway_store {
            let permit = ConsentAuthority::new().append_permit();
            StoreExecutor::new_with_geo_location_admission(ledger.store, permit)
        } else {
            StoreExecutor::new(Box::new(ledger.store))
        };
        let read = executor.read_consent_history(timeline, bounds()).await;
        let Ok(items) = read else {
            return Err("the history read failed".into());
        };
        assert_eq!(grant_count(&items), 1);
        let missing = TimelineId::new();
        let unknown = executor.read_consent_history(missing, bounds()).await;
        assert!(is_missing_timeline(&unknown, missing));
        drop(executor);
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
    assert!(is_command_rejected(&unknown));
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
    expire_command(Command::ReadConsentHistory {
        timeline: TimelineId::new(),
        bounds: bounds(),
        reply,
    });
    assert!(matches!(
        result.blocking_recv(),
        Ok(Err(StoreExecutorError::DeadlineExceeded))
    ));
}
