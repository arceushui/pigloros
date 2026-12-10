use super::*;
use crate::consent_read::fixtures::{
    grant_payload, new_ledger, policy, signer, Signer, TestResult, OWNER,
};
use pos_core::{
    AppendDedupScope, CanonicalBytes, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentError, ConsentGrantPolicyV1, ConsentPermanentRefusalV1, EntityId,
    ErasureRecoveryLimitsV1, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};

const GATEWAY: &str = "gateway-signer";
const LEASE: u64 = 3;
const SCOPE: [u8; 32] = [7; 32];

type Request = ConsentRevocationRequestV1;

struct World {
    path: String,
    _directory: tempfile::TempDir,
    timeline: TimelineId,
    subject: EntityId,
    grantee: EntityId,
    gateway: Signer,
}

#[derive(Clone, Copy)]
struct Setup {
    signer: bool,
    foreign_permit: bool,
}

const SIGNED: Setup = Setup {
    signer: true,
    foreign_permit: false,
};

fn generation() -> TestResult<ConsentLeaseGenerationV1> {
    Ok(ConsentLeaseGenerationV1::new(LEASE).ok_or("zero generation")?)
}

fn leased() -> TestResult<ConsentAuthority> {
    Ok(ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(
        generation()?,
    )))
}

fn world() -> TestResult<World> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("revocation.sqlite");
    let path = file.to_str().ok_or("non-UTF-8 path")?.to_owned();
    let owner = signer(OWNER, 1);
    let gateway = signer(GATEWAY, 1);
    let store = SqliteStore::open(&path)?;
    store.plant_consent_lease_generation_for_test(u32::try_from(LEASE)?)?;
    let mut ledger = new_ledger(store, &[&owner, &gateway])?;
    let (subject, grantee) = (EntityId::new(), EntityId::new());
    let payload = grant_payload(policy(subject, grantee, 1))?;
    ledger.append(&owner, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload)?;
    Ok(World {
        path,
        _directory: directory,
        timeline: ledger.timeline,
        subject,
        grantee,
        gateway,
    })
}

const fn grant_policy(world: &World) -> ConsentGrantPolicyV1 {
    policy(world.subject, world.grantee, 1)
}

impl World {
    fn host(&self, signer: bool) -> TestResult<ErasureExecutionHostV1> {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Sqlite {
                path: self.path.clone(),
            },
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        if signer {
            host.install_consent_revocation_signer(self.gateway.revocation_signer());
        }
        Ok(host)
    }

    const fn request(&self) -> Request {
        Request {
            timeline: self.timeline,
            subject_id: self.subject,
            grantee_id: self.grantee,
            grant_seq: 1,
        }
    }

    const fn revocation(&self, fence_seq: u64) -> ConsentRevokedV1 {
        ConsentRevokedV1 {
            subject_id: self.subject,
            grantee_id: self.grantee,
            grant_seq: 1,
            fence_seq,
        }
    }

    fn count(&self, sql: &str) -> TestResult<i64> {
        let connection = rusqlite::Connection::open(&self.path)?;
        Ok(connection.query_row(sql, [], |row| row.get(0))?)
    }

    fn revoked_events(&self) -> TestResult<i64> {
        self.count("SELECT count(*) FROM events WHERE event_type = 'consent.revoked.v1'")
    }

    fn journal_rows(&self, state: u8) -> TestResult<i64> {
        self.count(&format!(
            "SELECT count(*) FROM consent_revocation_journal WHERE state = {state}"
        ))
    }
}

const fn scope() -> AppendDedupScope {
    AppendDedupScope::from_keyed_hash(SCOPE)
}

fn is_fenced(world: &World, authority: &ConsentAuthority) -> bool {
    matches!(
        authority.begin_revocation_on_timeline(world.timeline, &world.revocation(3)),
        Err(ConsentError::Revoked)
    )
}

async fn revoke(
    world: &World,
    setup: Setup,
) -> TestResult<(Result<Event, StoreExecutorError>, ConsentAuthority)> {
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let command_permit = if setup.foreign_permit {
        leased()?.serving_append_permit()?
    } else {
        permit
    };
    let executor = StoreExecutor::new_with_erasure_host(world.host(setup.signer)?, permit)?;
    let _token = authority.record_grant_on_timeline(world.timeline, &grant_policy(world));
    let revocation = world.revocation(2);
    let reservation = authority.begin_revocation_on_timeline(world.timeline, &revocation)?;
    let result = executor
        .append_consent_revocation(
            world.timeline,
            (revocation, Some(CorrelationId::new())),
            scope(),
            command_permit,
            10,
            reservation,
            authority.clone(),
        )
        .await;
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    Ok((result, authority))
}

#[tokio::test]
async fn a_leased_host_commits_one_signed_revocation_through_the_journal() -> TestResult {
    let world = world()?;
    let (result, authority) = revoke(&world, SIGNED).await?;
    let event = result.map_err(|error| format!("{error:?}"))?;
    assert_eq!(event.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert_eq!(event.seq.as_u64(), 2);
    assert!(event.correlation_id.is_some());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(is_fenced(&world, &authority));
    assert_eq!(world.journal_rows(2)?, 1);
    assert_eq!(world.revoked_events()?, 1);
    assert_eq!(
        world.count("SELECT count(*) FROM events WHERE signature IS NOT NULL AND event_type = 'consent.revoked.v1'")?,
        1
    );
    assert_eq!(
        world.count("SELECT count(*) FROM pending_append_identity_cleanup")?,
        1
    );
    Ok(())
}

const fn is_quarantined(result: &Result<Event, StoreExecutorError>) -> bool {
    matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        )))
    )
}

#[tokio::test]
async fn a_host_without_the_signer_quarantines_with_the_permanent_cause() -> TestResult {
    let world = world()?;
    let setup = Setup {
        signer: false,
        ..SIGNED
    };
    let (result, authority) = revoke(&world, setup).await?;
    assert!(is_quarantined(&result));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::PermanentRefusal(
            ConsentPermanentRefusalV1::SigningIdentityUnavailable
        ))
    );
    assert_eq!(world.journal_rows(1)?, 1);
    assert_eq!(world.revoked_events()?, 0);
    Ok(())
}

#[tokio::test]
async fn a_foreign_permit_is_fenced_and_leaves_the_row_pending() -> TestResult {
    let world = world()?;
    let setup = Setup {
        foreign_permit: true,
        ..SIGNED
    };
    let (result, authority) = revoke(&world, setup).await?;
    assert!(is_quarantined(&result));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    assert_eq!(world.journal_rows(1)?, 1);
    assert_eq!(world.revoked_events()?, 0);
    Ok(())
}

fn probe(store: &mut ExecutorStore, authority: &ConsentAuthority) -> TestResult<bool> {
    let permit = authority.serving_append_permit()?;
    let revocation = ConsentRevokedV1 {
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        grant_seq: 1,
        fence_seq: 2,
    };
    let append = RevocationAppend {
        timeline: TimelineId::new(),
        revocation: &revocation,
        correlation: None,
        drafts: &[],
        permit,
        maximum: 10,
        cleanup_scope: scope(),
        authority,
    };
    Ok(journaled_revocation(store, &append).is_some())
}

fn memory_host() -> TestResult<ErasureExecutionHostV1> {
    Ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?)
}

#[test]
fn only_a_leased_authority_on_a_journal_host_is_journaled() -> TestResult {
    let world = world()?;
    let mut journal = ExecutorStore::Host(Box::new(world.host(true)?), None);
    let unshared = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    assert!(!probe(&mut journal, &unshared)?);
    let mut memory = ExecutorStore::Host(Box::new(memory_host()?), None);
    assert!(!probe(&mut memory, &leased()?)?);
    let mut generic = ExecutorStore::Generic(Box::new(MemoryStore::new()));
    assert!(!probe(&mut generic, &leased()?)?);
    Ok(())
}

#[test]
fn a_frozen_timeline_commits_the_revocation_but_cannot_read_it_back() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = world.host(true)?;
    host.bind_consent_authority(permit)?;
    host.freeze_timeline_for_test(world.timeline);
    let mut store = ExecutorStore::Host(Box::new(host), None);
    let revocation = world.revocation(2);
    let append = RevocationAppend {
        timeline: world.timeline,
        revocation: &revocation,
        correlation: None,
        drafts: &[],
        permit,
        maximum: 10,
        cleanup_scope: scope(),
        authority: &authority,
    };
    let outcome = journaled_revocation(&mut store, &append);
    assert!(matches!(outcome, Some(Err(CoreError::ErasureAccessFrozen))));
    drop(store);
    assert_eq!(world.journal_rows(2)?, 1);
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

fn note() -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.v1"),
        CanonicalBytes::from_vec(Vec::new()),
    )
}

fn bound_host(world: &World, permit: ConsentAppendPermit) -> TestResult<ErasureExecutionHostV1> {
    let mut host = world.host(true)?;
    host.bind_consent_authority(permit)?;
    Ok(host)
}

fn recorded(port: &mut HostPort<'_>, request: &Request) -> TestResult<PendingConsentRevocationV1> {
    match port.begin_intent(request, ConsentRevocationPublishedStateV1::Active) {
        Ok(ConsentRevocationIntentV1::Recorded {
            operation_id,
            requested_fence,
        }) => Ok(PendingConsentRevocationV1 {
            operation_id,
            request: *request,
            requested_fence,
        }),
        other => Err(format!("{other:?}").into()),
    }
}

#[test]
fn a_moved_coordinate_catches_up_and_commits_the_successor() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = bound_host(&world, permit)?;
    let mut port = host_port(&mut host, &authority, generation()?, (permit, None));
    let pending = recorded(&mut port, &world.request())?;
    port.host
        .command_sender()?
        .append_bounded(world.timeline, &[note()], 100)?;
    let Ok(ConsentRevocationAppendV1::CoordinateChanged {
        successor,
        requested_fence,
    }) = port.append(&pending)
    else {
        return Err("the coordinate did not move".into());
    };
    assert_eq!(requested_fence, pending.requested_fence + 1);
    let next = PendingConsentRevocationV1 {
        operation_id: successor,
        requested_fence,
        ..pending
    };
    assert!(authority
        .validate_revocation_on_timeline(world.timeline, &world.revocation(requested_fence))
        .is_err());
    assert_eq!(port.catch_up(&next), Ok(()));
    assert!(authority
        .validate_revocation_on_timeline(world.timeline, &world.revocation(requested_fence))
        .is_ok());
    assert!(matches!(
        port.append(&next),
        Ok(ConsentRevocationAppendV1::Receipt(_))
    ));
    assert_eq!(port.appended, Some(world.timeline));
    Ok(())
}

#[test]
fn a_catch_up_that_cannot_read_the_timeline_is_indeterminate() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = bound_host(&world, permit)?;
    let mut port = host_port(&mut host, &authority, generation()?, (permit, None));
    let pending = recorded(&mut port, &world.request())?;
    let unknown = PendingConsentRevocationV1 {
        request: Request {
            timeline: TimelineId::new(),
            ..pending.request
        },
        ..pending
    };
    assert_eq!(port.catch_up(&unknown), Err(Refusal::Indeterminate));
    assert_eq!(port.catch_up(&pending), Ok(()));
    Ok(())
}

#[test]
fn a_port_over_a_host_without_a_journal_is_indeterminate() -> TestResult {
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = memory_host()?;
    let mut port = host_port(&mut host, &authority, generation()?, (permit, None));
    let request = world()?.request();
    assert_eq!(
        port.begin_intent(&request, ConsentRevocationPublishedStateV1::Active),
        Err(Refusal::Indeterminate)
    );
    assert_eq!(port.verify_journal(), Err(Refusal::Indeterminate));
    Ok(())
}

#[test]
fn a_stale_lease_generation_fences_the_readback() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = world.host(true)?;
    let stale = ConsentLeaseGenerationV1::new(LEASE + 1).ok_or("zero generation")?;
    let mut port = host_port(&mut host, &authority, stale, (permit, None));
    assert_eq!(
        port.verify_journal(),
        Err(Refusal::Authority(StoreAuthorityError::LeaseFenced))
    );
    assert_eq!(port.restamp_pending().err(), port.verify_journal().err());
    Ok(())
}

#[test]
fn the_port_records_the_reservation_and_quarantines_the_authority() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = world.host(true)?;
    let mut port = host_port(&mut host, &authority, generation()?, (permit, None));
    assert_eq!((port.reserved, port.settled), (None, None));
    port.install_reservation(5);
    port.settle_reservation(ConsentReservationV1::Release);
    port.publish();
    assert_eq!(port.reserved, Some(5));
    assert_eq!(port.settled, Some(ConsentReservationV1::Release));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    port.quarantine(ConsentQuarantineCauseV1::RetryExhausted);
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::RetryExhausted)
    );
    Ok(())
}

#[test]
fn a_resolved_session_has_no_event_to_reply_with() -> TestResult {
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let mut host = memory_host()?;
    let mut port = host_port(&mut host, &authority, generation()?, (permit, None));
    let resolved = port.event_of(ConsentRevocationResolutionV1::SessionResolved);
    assert!(matches!(resolved, Err(CoreError::Storage(_))));
    let missing = port.event_of(ConsentRevocationResolutionV1::Committed {
        event_id: EventId::new(),
    });
    assert!(matches!(missing, Err(CoreError::Storage(_))));
    Ok(())
}

#[test]
fn a_frozen_catch_up_fences_the_held_grant_and_refusals_map_to_core_errors() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let _token = authority.record_grant_on_timeline(world.timeline, &grant_policy(&world));
    assert_eq!(restore_catch_up(&authority, world.timeline, None), Ok(()));
    assert!(is_fenced(&world, &authority));
    for (store, core) in [
        (
            StoreAuthorityError::LeaseFenced,
            ConsentAuthorityErrorV1::LeaseFenced,
        ),
        (StoreAuthorityError::Busy, ConsentAuthorityErrorV1::Busy),
        (
            StoreAuthorityError::Quarantined,
            ConsentAuthorityErrorV1::Quarantined,
        ),
    ] {
        assert!(matches!(
            refusal_to_core(Refusal::Authority(store)),
            CoreError::ConsentAuthority(found) if found == core
        ));
    }
    assert!(matches!(
        refusal_to_core(Refusal::NoConsent),
        CoreError::Storage(_)
    ));
    Ok(())
}

fn recover(
    world: &World,
    authority: &ConsentAuthority,
    pending: bool,
) -> TestResult<(StoreExecutor, ConsentAppendPermit)> {
    let permit = authority.serving_append_permit()?;
    let mut host = world.host(true)?;
    if pending {
        let mut port = host_port(&mut host, authority, generation()?, (permit, None));
        recorded(&mut port, &world.request())?;
    }
    Ok((StoreExecutor::new_with_erasure_host(host, permit)?, permit))
}

#[tokio::test]
async fn recovery_redrives_the_pending_row_once() -> TestResult {
    let world = world()?;
    let authority = leased()?;
    let (executor, _) = recover(&world, &authority, true)?;
    let first = executor.recover_consent_revocation(authority.clone()).await;
    assert!(matches!(
        first,
        Ok(Some(ConsentRevocationResolutionV1::Committed { .. }))
    ));
    let second = executor.recover_consent_revocation(authority.clone()).await;
    assert!(matches!(second, Ok(None)));
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    assert_eq!(world.revoked_events()?, 1);
    assert_eq!(world.journal_rows(2)?, 1);
    Ok(())
}

#[tokio::test]
async fn recovery_needs_a_serving_leased_authority_on_a_host() -> TestResult {
    let world = world()?;
    let (executor, _) = recover(&world, &leased()?, false)?;
    let unshared = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let leaseless = executor.recover_consent_revocation(unshared).await;
    assert!(matches!(
        leaseless,
        Err(StoreExecutorError::Store(CoreError::Storage(_)))
    ));
    let quarantined = leased()?;
    quarantined.quarantine(ConsentQuarantineCauseV1::Unknown);
    let refused = executor.recover_consent_revocation(quarantined).await;
    assert!(matches!(
        refused,
        Err(StoreExecutorError::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        )))
    ));
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    let generic = StoreExecutor::new(Box::new(MemoryStore::new()));
    let rejected = generic.recover_consent_revocation(leased()?).await;
    drop(generic);
    assert!(matches!(
        rejected,
        Err(StoreExecutorError::Store(CoreError::Storage(_)))
    ));
    Ok(())
}

#[test]
fn an_expired_recovery_reports_the_deadline() {
    let (reply, result) = oneshot::channel();
    Box::new(RecoverConsentRevocationCommand {
        authority: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
        reply,
    })
    .expire_unrun();
    assert!(matches!(
        result.blocking_recv(),
        Ok(Err(StoreExecutorError::DeadlineExceeded))
    ));
}

async fn memory_observation() -> TestResult<(Kind, u64, bool)> {
    let mut host = memory_host()?;
    let timeline = {
        let mut sender = host.command_sender()?;
        let timeline = sender.create_timeline("memory")?.id();
        sender.append_bounded(timeline, &[note()], 10)?;
        timeline
    };
    let (subject, grantee) = (EntityId::new(), EntityId::new());
    let authority = leased()?;
    let permit = authority.serving_append_permit()?;
    let executor = StoreExecutor::new_with_erasure_host(host, permit)?;
    let _token = authority.record_grant_on_timeline(timeline, &policy(subject, grantee, 1));
    let revocation = ConsentRevokedV1 {
        subject_id: subject,
        grantee_id: grantee,
        grant_seq: 1,
        fence_seq: 2,
    };
    let reservation = authority.begin_revocation_on_timeline(timeline, &revocation)?;
    let event = executor
        .append_consent_revocation(
            timeline,
            (revocation.clone(), None),
            scope(),
            permit,
            10,
            reservation,
            authority.clone(),
        )
        .await
        .map_err(|error| format!("{error:?}"))?;
    let later = ConsentRevokedV1 {
        fence_seq: 3,
        ..revocation
    };
    let fenced = matches!(
        authority.begin_revocation_on_timeline(timeline, &later),
        Err(ConsentError::Revoked)
    );
    drop(executor);
    Ok((event.event_type, event.seq.as_u64(), fenced))
}

#[tokio::test]
async fn the_memory_and_sqlite_hosts_revoke_alike() -> TestResult {
    let world = world()?;
    let (result, authority) = revoke(&world, SIGNED).await?;
    let event = result.map_err(|error| format!("{error:?}"))?;
    let sqlite = (
        event.event_type,
        event.seq.as_u64(),
        is_fenced(&world, &authority),
    );
    assert_eq!(memory_observation().await?, sqlite);
    Ok(())
}
