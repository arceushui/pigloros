//! The consent catch-up reads inside the authority's fenced snapshot.

use std::sync::Arc;

use pos_core::{
    store::EventReadBounds, ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1,
    ConsentAuthorityStateV1, ConsentGate, ConsentLeaseGenerationV1, ConsentQuarantineCauseV1,
    CoreError, EntityId, ErasureRecoveryLimitsV1, Kind, TimelineId, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};
use tokio::sync::broadcast;

use crate::consent_read::fixtures::{
    grant_payload_by, new_ledger, policy, signer, Ledger, Signer, TestResult, GATEWAY_WRITER,
};
use crate::executor::{self, StoreExecutorError};
use crate::{
    gateway_empty_action_registry, Gateway, GatewayError, GatewayLimits, GatewayProtection,
    EVENT_BUS_CAPACITY,
};

const QUARANTINED: ConsentAuthorityStateV1 =
    ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown);

struct Leased {
    gateway: Gateway,
    timeline: TimelineId,
    subject: EntityId,
    _directory: tempfile::TempDir,
}

fn temp_store_path() -> TestResult<(tempfile::TempDir, String)> {
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("consent.sqlite")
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

fn authority_at(generation: u64) -> TestResult<ConsentAuthority> {
    let generation = ConsentLeaseGenerationV1::new(generation).ok_or("zero generation")?;
    Ok(ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(
        generation,
    )))
}

struct Seeded {
    directory: tempfile::TempDir,
    path: String,
    ledger: Ledger<SqliteStore>,
    subject: EntityId,
}

struct Opened {
    host: ErasureExecutionHostV1,
    timeline: TimelineId,
    subject: EntityId,
    directory: tempfile::TempDir,
}

fn seeded_store() -> TestResult<Seeded> {
    let (directory, path) = temp_store_path()?;
    let (mut ledger, writer) = seeded_ledger(&path)?;
    let subject = append_grant(&mut ledger, &writer)?;
    Ok(Seeded {
        directory,
        path,
        ledger,
        subject,
    })
}

fn seeded_with_lease(stored: u32) -> TestResult<Seeded> {
    let seeded = seeded_store()?;
    seeded
        .ledger
        .store
        .plant_consent_lease_generation_for_test(stored)?;
    Ok(seeded)
}

fn seeded_with_unreadable_name() -> TestResult<Seeded> {
    let seeded = seeded_store()?;
    seeded
        .ledger
        .store
        .plant_unreadable_timeline_name_for_test(seeded.ledger.timeline)?;
    Ok(seeded)
}

fn open_host(seeded: Seeded) -> TestResult<Opened> {
    let Seeded {
        directory,
        path,
        ledger,
        subject,
    } = seeded;
    let timeline = ledger.timeline;
    drop(ledger);
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    Ok(Opened {
        host,
        timeline,
        subject,
        directory,
    })
}

fn gateway_over(host: ErasureExecutionHostV1, authority: ConsentAuthority) -> TestResult<Gateway> {
    let gate = host.containment_gate();
    let permit = authority.serving_append_permit()?;
    let store = executor::StoreExecutor::new_with_erasure_host(host, permit)?;
    Ok(Gateway::from_host_components(
        store,
        broadcast::channel(EVENT_BUS_CAPACITY).0,
        GatewayLimits::LOCAL_DEFAULT,
        false,
        Ok(Arc::new(gateway_empty_action_registry(
            authority.clone(),
            gate,
        ))),
        authority,
        GatewayProtection::Unprotected,
    )?)
}

fn leased_gateway(stored: u32, authority: ConsentAuthority) -> TestResult<Leased> {
    let opened = open_host(seeded_with_lease(stored)?)?;
    let gateway = gateway_over(opened.host, authority)?;
    Ok(Leased {
        gateway,
        timeline: opened.timeline,
        subject: opened.subject,
        _directory: opened.directory,
    })
}

fn grant_is_active(leased: &Leased) -> bool {
    let kind = Kind::new("world.observation.v1");
    leased
        .gateway
        .consent_authority
        .check_consent(leased.timeline, leased.subject, &kind, 0, 0)
        .is_ok()
}

#[tokio::test]
async fn a_current_generation_restores_the_grant_inside_the_snapshot() -> TestResult {
    let leased = leased_gateway(3, authority_at(3)?)?;
    leased
        .gateway
        .restore_consent_history_locked(leased.timeline)
        .await?;
    assert!(grant_is_active(&leased));
    assert_eq!(
        leased.gateway.consent_authority.state(),
        ConsentAuthorityStateV1::Serving
    );
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn another_generation_quarantines_the_authority_and_restores_nothing() -> TestResult {
    let leased = leased_gateway(3, authority_at(4)?)?;
    let refused = leased
        .gateway
        .restore_consent_history_locked(leased.timeline)
        .await;
    assert!(matches!(
        refused,
        Err(GatewayError::ConsentAuthority(
            ConsentAuthorityErrorV1::LeaseFenced
        ))
    ));
    assert!(!grant_is_active(&leased));
    assert_eq!(leased.gateway.consent_authority.state(), QUARANTINED);
    let again = leased
        .gateway
        .restore_consent_history_locked(leased.timeline)
        .await;
    assert!(matches!(
        again,
        Err(GatewayError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        ))
    ));
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_busy_snapshot_is_a_consent_authority_refusal_that_keeps_serving() -> TestResult {
    let leased = leased_gateway(3, authority_at(3)?)?;
    let busy =
        StoreExecutorError::Store(CoreError::ConsentAuthority(ConsentAuthorityErrorV1::Busy));
    let mapped = leased.gateway.fence_consent_append_failure(busy);
    assert!(matches!(
        mapped,
        GatewayError::ConsentAuthority(ConsentAuthorityErrorV1::Busy)
    ));
    assert_eq!(
        leased.gateway.consent_authority.state(),
        ConsentAuthorityStateV1::Serving
    );
    drop(leased);
    Ok(())
}

type Fenced = Result<executor::consent_history::ConsentCatchUp, StoreExecutorError>;

async fn fenced_read(opened: Opened, authority: ConsentAuthority) -> TestResult<Fenced> {
    let permit = authority.serving_append_permit()?;
    let executor = executor::StoreExecutor::new_with_erasure_host(opened.host, permit)?;
    let bounds = EventReadBounds::new(4096, 128, 64, 16);
    let read = executor
        .read_fenced_consent_catch_up(opened.timeline, bounds, authority)
        .await;
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    Ok(read)
}

fn is_contained_rejection(read: &Fenced) -> bool {
    matches!(
        read,
        Err(StoreExecutorError::Store(CoreError::Storage(message)))
            if message == "erasure host command rejected"
    )
}

#[tokio::test]
async fn a_failing_range_verification_is_contained_in_the_fenced_catch_up() -> TestResult {
    let opened = open_host(seeded_with_unreadable_name()?)?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let read = fenced_read(opened, authority).await?;
    assert!(is_contained_rejection(&read));
    Ok(())
}

#[test]
fn only_the_contained_rejection_is_a_contained_rejection() {
    let raw = Err(StoreExecutorError::Store(CoreError::Storage(
        "raw storage failure".to_owned(),
    )));
    assert!(!is_contained_rejection(&raw));
    assert!(!is_contained_rejection(&Ok(None)));
}
