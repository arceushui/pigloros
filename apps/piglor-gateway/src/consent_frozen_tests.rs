//! The consent catch-up skips a Timeline that a verified fence row freezes and
//! fails closed on a frozen refusal without one.

use pos_core::{
    ConsentAuthority, ConsentAuthorityStateV1, ConsentGate, ConsentLeaseGenerationV1,
    ConsentQuarantineCauseV1, ConsentRevokedV1, CoreError, EntityId, Event, Kind, TimelineId,
    EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::sqlite::SqliteStore;

use crate::consent_read::fixtures::{
    grant_payload, new_ledger, open_frozen_host, plant_fence_row, policy, signer, FenceRow, Ledger,
    Signer, TestResult, FROZEN_ROW, OWNER, UNREADABLE_ROW,
};
use crate::profile_authority::{bind_leased_consent_authority, leased_consent_authority};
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
    let writer = signer(OWNER, 1);
    let ledger = new_ledger(SqliteStore::open(path)?, &[&writer])?;
    Ok((ledger, writer))
}

fn append_grant(ledger: &mut Ledger<SqliteStore>, writer: &Signer) -> TestResult<EntityId> {
    let subject = EntityId::new();
    let payload = grant_payload(policy(subject, EntityId::new(), 1))?;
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
async fn an_unshared_revocation_of_a_fenced_grant_is_already_recorded() -> TestResult {
    let frozen = frozen_gateway(FROZEN_ROW)?;
    let grantee = EntityId::new();
    let held = policy(frozen.subject, grantee, 1);
    let _token = frozen.gateway.record_grant_for_test(frozen.timeline, &held);
    frozen
        .gateway
        .restore_consent_history_locked(frozen.timeline)
        .await?;
    let revocation = ConsentRevokedV1 {
        subject_id: frozen.subject,
        grantee_id: grantee,
        grant_seq: 1,
        fence_seq: 2,
    };
    let refused = frozen
        .gateway
        .issue_consent_revocation(&frozen.timeline.to_string(), revocation)
        .await;
    assert!(matches!(
        refused,
        Err(GatewayError::ConsentRevocationAlreadyRecorded)
    ));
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

const LEASE: u32 = 3;

struct Leased {
    gateway: Gateway,
    path: String,
    timeline: TimelineId,
    subject: EntityId,
    grantee: EntityId,
    _directory: tempfile::TempDir,
}

impl Leased {
    async fn revoke(&self, grantee: EntityId) -> Result<Event, GatewayError> {
        self.revoke_at(grantee, 2).await
    }

    async fn revoke_at(&self, grantee: EntityId, fence_seq: u64) -> Result<Event, GatewayError> {
        let revocation = ConsentRevokedV1 {
            subject_id: self.subject,
            grantee_id: grantee,
            grant_seq: 1,
            fence_seq,
        };
        self.gateway
            .issue_consent_revocation(&self.timeline.to_string(), revocation)
            .await
    }

    fn hold_grant(&self) {
        let held = policy(self.subject, self.grantee, 1);
        let _token = self.gateway.record_grant_for_test(self.timeline, &held);
    }

    fn count(&self, sql: &str) -> TestResult<i64> {
        let connection = rusqlite::Connection::open(&self.path)?;
        Ok(connection.query_row(sql, [], |row| row.get(0))?)
    }

    fn revoked_events(&self) -> TestResult<i64> {
        self.count("SELECT count(*) FROM events WHERE event_type = 'consent.revoked.v1'")
    }

    fn committed_rows(&self) -> TestResult<i64> {
        self.count("SELECT count(*) FROM consent_revocation_journal WHERE state = 2")
    }

    fn state(&self) -> ConsentAuthorityStateV1 {
        self.gateway.consent_authority.state()
    }
}

struct Seeded {
    timeline: TimelineId,
    subject: EntityId,
    grantee: EntityId,
    signer: Signer,
}

fn leased_ledger(path: &str, signers: &[&Signer]) -> TestResult<Ledger<SqliteStore>> {
    let store = SqliteStore::open(path)?;
    store.plant_consent_lease_generation_for_test(LEASE)?;
    new_ledger(store, signers)
}

fn seed_leased_grant(path: &str) -> TestResult<Seeded> {
    let (owner, gateway_signer) = (signer(OWNER, 1), signer("gateway-signer", 1));
    let mut ledger = leased_ledger(path, &[&owner, &gateway_signer])?;
    let (subject, grantee) = (EntityId::new(), EntityId::new());
    let payload = grant_payload(policy(subject, grantee, 1))?;
    ledger.append(&owner, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
    Ok(Seeded {
        timeline: ledger.timeline,
        subject,
        grantee,
        signer: gateway_signer,
    })
}

fn leased_host(
    path: String,
    seeded: &Seeded,
    frozen: bool,
    row: Option<FenceRow>,
) -> TestResult<ErasureExecutionHostV1> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        pos_store::StoreConfig::Sqlite { path },
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    host.install_consent_revocation_signer(seeded.signer.revocation_signer());
    if frozen {
        host.freeze_timeline_for_test(seeded.timeline);
        plant_fence_row(&mut host, seeded.timeline, row)?;
    }
    Ok(host)
}

fn bound_authority(host: &mut ErasureExecutionHostV1) -> TestResult<ConsentAuthority> {
    let generation =
        ConsentLeaseGenerationV1::new(u64::from(LEASE)).ok_or("lease generation is zero")?;
    let authority = leased_consent_authority(generation);
    bind_leased_consent_authority(host, &authority)?;
    Ok(authority)
}

fn compose_leased(mut host: ErasureExecutionHostV1) -> TestResult<Gateway> {
    let authority = bound_authority(&mut host)?;
    let gate = host.containment_gate();
    let permit = authority.serving_append_permit()?;
    let store = crate::executor::StoreExecutor::new_with_erasure_host(host, permit)?;
    Gateway::from_host_components(
        store,
        tokio::sync::broadcast::channel(crate::EVENT_BUS_CAPACITY).0,
        crate::GatewayLimits::LOCAL_DEFAULT,
        false,
        Ok(crate::gateway_empty_action_registry(
            authority.clone(),
            gate,
        )),
        authority,
        crate::GatewayProtection::Unprotected,
    )
    .map_err(Into::into)
}

/// A Gateway as started again over a granted Timeline: a leased authority that
/// has restored no grant, over a host that freezes the Timeline and plants
/// `row` when `frozen`.
fn leased_gateway(frozen: bool, row: Option<FenceRow>) -> TestResult<Leased> {
    let (directory, path) = temp_store_path()?;
    let seeded = seed_leased_grant(&path)?;
    let host = leased_host(path.clone(), &seeded, frozen, row)?;
    compose_leased(host).map(|gateway| Leased {
        gateway,
        path,
        timeline: seeded.timeline,
        subject: seeded.subject,
        grantee: seeded.grantee,
        _directory: directory,
    })
}

fn assert_one_revocation(leased: &Leased, committed: &Event) -> TestResult {
    assert_eq!(
        committed.event_type,
        Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1)
    );
    assert_eq!(committed.seq.as_u64(), 2);
    assert_eq!(leased.revoked_events()?, 1);
    assert_eq!(leased.committed_rows()?, 1);
    assert_eq!(leased.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[tokio::test]
async fn a_restarted_leased_gateway_revokes_once_on_a_frozen_timeline() -> TestResult {
    let leased = leased_gateway(true, FROZEN_ROW)?;
    let committed = leased.revoke(leased.grantee).await?;
    assert_one_revocation(&leased, &committed)?;
    assert!(matches!(
        leased.revoke(leased.grantee).await,
        Err(GatewayError::ConsentRevocationAlreadyRecorded)
    ));
    assert_eq!(leased.revoked_events()?, 1);
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_wrong_fence_on_a_frozen_timeline_is_refused_and_writes_nothing() -> TestResult {
    let leased = leased_gateway(true, FROZEN_ROW)?;
    assert!(matches!(
        leased.revoke_at(leased.grantee, 999).await,
        Err(GatewayError::ConsentRevocationFenceMismatch)
    ));
    assert_eq!(leased.revoked_events()?, 0);
    assert_eq!(
        leased.count("SELECT count(*) FROM consent_revocation_journal")?,
        0
    );
    assert_eq!(leased.state(), ConsentAuthorityStateV1::Serving);
    let committed = leased.revoke(leased.grantee).await?;
    assert_one_revocation(&leased, &committed)?;
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_grant_held_over_an_unobserved_freeze_is_revoked_once() -> TestResult {
    let leased = leased_gateway(true, FROZEN_ROW)?;
    leased.hold_grant();
    let committed = leased.revoke(leased.grantee).await?;
    assert_one_revocation(&leased, &committed)?;
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_grant_fenced_by_an_observed_freeze_is_still_revoked_as_an_event() -> TestResult {
    let leased = leased_gateway(true, FROZEN_ROW)?;
    leased.hold_grant();
    leased
        .gateway
        .restore_consent_history_locked(leased.timeline)
        .await?;
    let committed = leased.revoke(leased.grantee).await?;
    assert_one_revocation(&leased, &committed)?;
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_leased_revocation_of_an_absent_grant_on_a_frozen_timeline_is_refused() -> TestResult {
    let leased = leased_gateway(true, FROZEN_ROW)?;
    let refused = leased.revoke(EntityId::new()).await;
    assert!(matches!(
        refused,
        Err(GatewayError::Store(CoreError::Storage(message)))
            if message == "consent revocation did not name an active grant"
    ));
    assert_eq!(leased.revoked_events()?, 0);
    assert_eq!(leased.committed_rows()?, 0);
    assert_eq!(leased.state(), ConsentAuthorityStateV1::Serving);
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_leased_revocation_on_a_freeze_without_a_fence_row_quarantines() -> TestResult {
    let leased = leased_gateway(true, None)?;
    assert!(leased.revoke(leased.grantee).await.is_err());
    assert_eq!(leased.revoked_events()?, 0);
    assert_eq!(
        leased.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    drop(leased);
    Ok(())
}

#[tokio::test]
async fn a_second_leased_revocation_on_an_unfrozen_timeline_is_already_recorded() -> TestResult {
    let leased = leased_gateway(false, None)?;
    let committed = leased.revoke(leased.grantee).await?;
    assert_one_revocation(&leased, &committed)?;
    assert!(matches!(
        leased.revoke(leased.grantee).await,
        Err(GatewayError::ConsentRevocationAlreadyRecorded)
    ));
    drop(leased);
    Ok(())
}
