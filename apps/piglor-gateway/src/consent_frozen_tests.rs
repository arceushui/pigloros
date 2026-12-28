//! The consent catch-up skips a Timeline that a verified fence row freezes and
//! fails closed on a frozen refusal without one.

use pos_core::{
    ConsentAuthorityStateV1, ConsentGate, ConsentQuarantineCauseV1, ConsentRevokedV1, CoreError,
    EntityId, Kind, TimelineId, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::sqlite::SqliteStore;

use crate::consent_read::fixtures::{
    grant_payload_by, new_ledger, open_frozen_host, policy, signer, FenceRow, Ledger, Signer,
    TestResult, FROZEN_ROW, GATEWAY_WRITER, UNREADABLE_ROW,
};
use crate::{Gateway, GatewayError};

struct Frozen {
    gateway: Gateway,
    timeline: TimelineId,
    subject: EntityId,
    _directory: tempfile::TempDir,
}

fn temp_store_path() -> TestResult<(tempfile::TempDir, String)> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("consent.sqlite");
    let path = file
        .to_str()
        .ok_or("temporary path is not UTF-8")?
        .to_owned();
    Ok((directory, path))
}

fn seeded_ledger(path: &str) -> TestResult<(Ledger<SqliteStore>, Signer)> {
    let writer = signer(GATEWAY_WRITER, 1);
    let ledger = new_ledger(SqliteStore::open(path)?, &[&writer])?;
    Ok((ledger, writer))
}

fn append_grant(ledger: &mut Ledger<SqliteStore>, writer: &Signer) -> TestResult<EntityId> {
    let subject = EntityId::new();
    let payload = grant_payload_by(writer, policy(subject, EntityId::new(), 1))?;
    ledger.append(writer, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
    Ok(subject)
}

fn seed_grant(path: &str) -> TestResult<(TimelineId, EntityId)> {
    let (mut ledger, writer) = seeded_ledger(path)?;
    let subject = append_grant(&mut ledger, &writer)?;
    Ok((ledger.timeline, subject))
}

fn frozen_host(
    row: Option<FenceRow>,
) -> TestResult<(
    ErasureExecutionHostV1,
    TimelineId,
    EntityId,
    tempfile::TempDir,
)> {
    let (directory, path) = temp_store_path()?;
    let (timeline, subject) = seed_grant(&path)?;
    let host = open_frozen_host(path, timeline, row)?;
    Ok((host, timeline, subject, directory))
}

fn frozen_gateway(row: Option<FenceRow>) -> TestResult<Frozen> {
    let (host, timeline, subject, directory) = frozen_host(row)?;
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
    let frozen = frozen_gateway(FROZEN_ROW)?;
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
async fn an_unreadable_fence_row_quarantines_the_authority() -> TestResult {
    let frozen = frozen_gateway(UNREADABLE_ROW)?;
    let refused = frozen
        .gateway
        .restore_consent_history_locked(frozen.timeline)
        .await;
    assert!(refused.is_err());
    assert!(!grant_is_active(&frozen));
    assert_eq!(
        frozen.gateway.consent_authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    drop(frozen);
    Ok(())
}

#[tokio::test]
async fn a_revocation_on_a_frozen_timeline_reports_the_freeze() -> TestResult {
    let frozen = frozen_gateway(FROZEN_ROW)?;
    let revocation = ConsentRevokedV1 {
        subject_id: frozen.subject,
        grantee_id: EntityId::new(),
        grant_seq: 1,
        fence_seq: 2,
    };
    let refused = frozen
        .gateway
        .issue_consent_revocation(&frozen.timeline.to_string(), revocation)
        .await;
    assert!(
        matches!(
            refused,
            Err(GatewayError::Store(CoreError::ErasureAccessFrozen))
        ),
        "{:?}",
        refused.as_ref().map(|_| ())
    );
    drop(frozen);
    Ok(())
}

#[tokio::test]
async fn a_grant_held_in_memory_is_fenced_when_its_timeline_is_found_frozen() -> TestResult {
    let frozen = frozen_gateway(FROZEN_ROW)?;
    let held = policy(frozen.subject, EntityId::new(), 1);
    let _token = frozen.gateway.record_grant_for_test(frozen.timeline, &held);
    assert!(grant_is_active(&frozen));
    frozen
        .gateway
        .restore_consent_history_locked(frozen.timeline)
        .await?;
    assert!(!grant_is_active(&frozen));
    drop(frozen);
    Ok(())
}
