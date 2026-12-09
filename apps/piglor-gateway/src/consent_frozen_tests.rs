//! The consent catch-up skips a Timeline that a verified fence row freezes and
//! fails closed on a frozen refusal without one.

use pos_core::{
    ConsentAuthorityStateV1, ConsentGate, ConsentQuarantineCauseV1, CoreError, EntityId,
    ErasureRecoveryLimitsV1, Kind, TimelineId, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};

use crate::consent_read::fixtures::{grant_payload, new_ledger, policy, signer, TestResult, OWNER};
use crate::{Gateway, GatewayError};

const FROZEN: Option<i64> = Some(2);
const UNREADABLE: Option<i64> = Some(9);

struct Frozen {
    gateway: Gateway,
    timeline: TimelineId,
    subject: EntityId,
    _directory: tempfile::TempDir,
}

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

fn frozen_gateway(lifecycle: Option<i64>) -> TestResult<Frozen> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("consent.sqlite");
    let path = file
        .to_str()
        .ok_or("temporary path is not UTF-8")?
        .to_owned();
    let writer = signer(OWNER, 1);
    let mut ledger = new_ledger(SqliteStore::open(&path)?, &[&writer])?;
    let subject = EntityId::new();
    let payload = grant_payload(policy(subject, EntityId::new(), 1))?;
    ledger.append(&writer, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
    let timeline = ledger.timeline;
    drop(ledger);
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        limits,
    )?;
    host.freeze_timeline_for_test(timeline);
    plant_fence_row(&path, timeline, lifecycle)?;
    Ok(Frozen {
        gateway: Gateway::unprotected_for_harness(host)?,
        timeline,
        subject,
        _directory: directory,
    })
}

fn grant_is_active(frozen: &Frozen) -> bool {
    let kind = Kind::new("world.observation.v1");
    let checked = frozen.gateway.consent_authority.check_consent(
        frozen.timeline,
        frozen.subject,
        &kind,
        0,
        0,
    );
    checked.is_ok()
}

#[tokio::test]
async fn a_timeline_frozen_by_a_fence_row_restores_no_grant() -> TestResult {
    let frozen = frozen_gateway(FROZEN)?;
    frozen
        .gateway
        .restore_consent_history_locked(frozen.timeline)
        .await?;
    assert!(!grant_is_active(&frozen));
    assert_eq!(
        frozen.gateway.consent_authority.state(),
        ConsentAuthorityStateV1::Serving
    );
    drop(frozen);
    Ok(())
}

#[tokio::test]
async fn a_frozen_refusal_without_a_fence_row_quarantines_the_authority() -> TestResult {
    let frozen = frozen_gateway(None)?;
    let refused = frozen
        .gateway
        .restore_consent_history_locked(frozen.timeline)
        .await;
    assert!(matches!(
        refused,
        Err(GatewayError::Store(CoreError::ErasureAccessFrozen))
    ));
    assert_eq!(
        frozen.gateway.consent_authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    drop(frozen);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_fence_row_is_not_a_frozen_timeline() -> TestResult {
    let frozen = frozen_gateway(UNREADABLE)?;
    let refused = frozen
        .gateway
        .restore_consent_history_locked(frozen.timeline)
        .await;
    assert!(refused.is_err());
    assert!(!grant_is_active(&frozen));
    drop(frozen);
    Ok(())
}
