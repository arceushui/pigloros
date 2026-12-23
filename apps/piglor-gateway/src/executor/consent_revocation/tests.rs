use super::*;
use crate::consent_read::fixtures::{
    grant_payload, new_ledger, plant_fence_row, policy, signer, FenceRow, Signer, FROZEN_ROW,
    OWNER, UNREADABLE_ROW,
};
use crate::executor::revocation_command::{publish_revocation, revoke_on_store};
use pos_core::{
    AppendDedupScope, CanonicalBytes, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentCapabilityToken, ConsentError, ConsentGrantPolicyV1, ConsentPermanentRefusalV1,
    ConsentRevocationReservation, EntityId, ErasureRecoveryLimitsV1, EventDraft, Kind,
    EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use std::cell::RefCell;

const GATEWAY: &str = "gateway-signer";
const LEASE: u32 = 3;
const SCOPE: [u8; 32] = [7; 32];

type Request = ConsentRevocationRequestV1;
type Revoked = Result<Event, StoreExecutorError>;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn some<T>(value: Option<T>) -> T {
    value.unwrap_or_else(|| std::panic::resume_unwind(Box::new("missing value")))
}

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
    leased: bool,
    signer: bool,
    foreign_permit: bool,
}

const SIGNED: Setup = Setup {
    leased: true,
    signer: true,
    foreign_permit: false,
};

fn generation() -> ConsentLeaseGenerationV1 {
    some(ConsentLeaseGenerationV1::new(u64::from(LEASE)))
}

fn leased() -> ConsentAuthority {
    ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(generation()))
}

fn unshared() -> ConsentAuthority {
    ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
}

fn path_in(directory: &tempfile::TempDir) -> String {
    some(
        directory
            .path()
            .join("revocation.sqlite")
            .to_str()
            .map(str::to_owned),
    )
}

fn planted_store(path: &str) -> SqliteStore {
    let store = ok(SqliteStore::open(path));
    ok(store.plant_consent_lease_generation_for_test(LEASE));
    store
}

fn world() -> World {
    let directory = ok(tempfile::tempdir());
    let path = path_in(&directory);
    let (owner, gateway) = (signer(OWNER, 1), signer(GATEWAY, 1));
    let mut ledger = ok(new_ledger(planted_store(&path), &[&owner, &gateway]));
    let (subject, grantee) = (EntityId::new(), EntityId::new());
    let payload = ok(grant_payload(policy(subject, grantee, 1)));
    ok(ledger.append(&owner, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload));
    World {
        path,
        _directory: directory,
        timeline: ledger.timeline,
        subject,
        grantee,
        gateway,
    }
}

const fn grant_policy(world: &World) -> ConsentGrantPolicyV1 {
    policy(world.subject, world.grantee, 1)
}

impl World {
    fn host(&self, signer: bool) -> ErasureExecutionHostV1 {
        let mut host = ok(ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Sqlite {
                path: self.path.clone(),
            },
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        if signer {
            host.install_consent_revocation_signer(self.gateway.revocation_signer());
        }
        host
    }

    fn reading_host(&self, authority: &ConsentAuthority, signer: bool) -> ErasureExecutionHostV1 {
        let mut host = self.host(signer);
        host.bind_consent_read_authority(authority.clone());
        host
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

    fn count(&self, sql: &str) -> i64 {
        let connection = ok(rusqlite::Connection::open(&self.path));
        ok(connection.query_row(sql, [], |row| row.get(0)))
    }

    fn revoked_events(&self) -> i64 {
        self.count("SELECT count(*) FROM events WHERE event_type = 'consent.revoked.v1'")
    }

    fn journal_rows(&self, state: u8) -> i64 {
        self.count(&format!(
            "SELECT count(*) FROM consent_revocation_journal WHERE state = {state}"
        ))
    }

    fn bound_host(&self, permit: ConsentAppendPermit) -> ErasureExecutionHostV1 {
        let mut host = self.host(true);
        ok(host.bind_consent_authority(permit));
        host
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

fn fence_is_at(
    authority: &ConsentAuthority,
    timeline: TimelineId,
    template: &ConsentRevokedV1,
    fence: u64,
) -> bool {
    let at = |fence_seq| {
        authority.begin_revocation_on_timeline(
            timeline,
            &ConsentRevokedV1 {
                fence_seq,
                ..template.clone()
            },
        )
    };
    let lower = at(fence - 1);
    let below = lower.is_ok();
    drop(lower);
    below && matches!(at(fence), Err(ConsentError::Revoked))
}

fn fence_is(world: &World, authority: &ConsentAuthority, fence: u64) -> bool {
    fence_is_at(authority, world.timeline, &world.revocation(0), fence)
}

fn storage_message(result: &Revoked) -> &str {
    match result {
        Err(StoreExecutorError::Store(CoreError::Storage(message))) => message,
        _ => "",
    }
}

const fn is_quarantined(result: &Revoked) -> bool {
    matches!(
        result,
        Err(StoreExecutorError::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        )))
    )
}

async fn send(
    executor: &StoreExecutor,
    world: &World,
    authority: &ConsentAuthority,
    permit: ConsentAppendPermit,
    (revocation, reservation): (ConsentRevokedV1, ConsentRevocationReservation),
) -> Revoked {
    executor
        .revoke_consent(
            world.timeline,
            (revocation, Some(CorrelationId::new())),
            scope(),
            permit,
            reservation,
            authority.clone(),
        )
        .await
}

fn grant_valid(
    world: &World,
    authority: &ConsentAuthority,
    token: &ConsentCapabilityToken,
    head: u64,
) -> bool {
    authority
        .validate_on_timeline(world.timeline, token, head, 0)
        .is_ok()
}

fn early_fence(
    world: &World,
    authority: &ConsentAuthority,
    fence: u64,
) -> (ConsentCapabilityToken, ConsentRevocationReservation) {
    let token = authority.record_grant_on_timeline(world.timeline, &grant_policy(world));
    let reservation =
        ok(authority.begin_revocation_on_timeline(world.timeline, &world.revocation(fence)));
    assert!(!grant_valid(world, authority, &token, fence - 1));
    (token, reservation)
}

async fn reserve_and_append_with(
    executor: &StoreExecutor,
    world: &World,
    authority: &ConsentAuthority,
    (permit, fence): (ConsentAppendPermit, u64),
) -> (Revoked, ConsentCapabilityToken) {
    let (token, reservation) = early_fence(world, authority, fence);
    let result = send(
        executor,
        world,
        authority,
        permit,
        (world.revocation(fence), reservation),
    )
    .await;
    (result, token)
}

async fn reserve_and_append(
    executor: &StoreExecutor,
    world: &World,
    authority: &ConsentAuthority,
    permit_and_fence: (ConsentAppendPermit, u64),
) -> Revoked {
    reserve_and_append_with(executor, world, authority, permit_and_fence)
        .await
        .0
}

fn authority_of(setup: Setup) -> ConsentAuthority {
    if setup.leased {
        leased()
    } else {
        unshared()
    }
}

async fn revoke(world: &World, setup: Setup) -> (Revoked, ConsentAuthority) {
    let authority = authority_of(setup);
    let permit = ok(authority.serving_append_permit());
    let command_permit = if setup.foreign_permit {
        ok(leased().serving_append_permit())
    } else {
        permit
    };
    let executor = ok(StoreExecutor::new_with_erasure_host(
        world.reading_host(&authority, setup.signer),
        permit,
    ));
    let result = reserve_and_append(&executor, world, &authority, (command_permit, 2)).await;
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    (result, authority)
}

#[tokio::test]
async fn a_leased_host_commits_one_signed_revocation_through_the_journal() {
    let world = world();
    let (result, authority) = revoke(&world, SIGNED).await;
    let event = ok(result);
    assert_eq!(event.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert_eq!(event.seq.as_u64(), 2);
    assert!(event.correlation_id.is_some());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(fence_is(&world, &authority, 2));
    assert_eq!(world.journal_rows(2), 1);
    assert_eq!(world.revoked_events(), 1);
    assert_eq!(
        world.count("SELECT count(*) FROM events WHERE signature IS NOT NULL AND event_type = 'consent.revoked.v1'"),
        1
    );
    assert_eq!(
        world.count("SELECT count(*) FROM pending_append_identity_cleanup"),
        1
    );
}

#[tokio::test]
async fn an_unshared_authority_on_a_sqlite_host_keeps_the_unjournaled_append() {
    let world = world();
    let setup = Setup {
        leased: false,
        ..SIGNED
    };
    let (result, authority) = revoke(&world, setup).await;
    let event = ok(result);
    assert_eq!(event.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert!(fence_is(&world, &authority, 2));
    assert_eq!(world.revoked_events(), 1);
    assert_eq!(
        world.count("SELECT count(*) FROM consent_revocation_journal"),
        0
    );
}

#[tokio::test]
async fn a_host_without_the_signer_quarantines_with_the_permanent_cause() {
    let world = world();
    let setup = Setup {
        signer: false,
        ..SIGNED
    };
    let (result, authority) = revoke(&world, setup).await;
    assert!(is_quarantined(&result));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::PermanentRefusal(
            ConsentPermanentRefusalV1::SigningIdentityUnavailable
        ))
    );
    assert_eq!(world.journal_rows(1), 1);
    assert_eq!(world.revoked_events(), 0);
}

#[tokio::test]
async fn a_foreign_permit_is_fenced_and_leaves_the_row_pending() {
    let world = world();
    let setup = Setup {
        foreign_permit: true,
        ..SIGNED
    };
    let (result, authority) = revoke(&world, setup).await;
    assert!(is_quarantined(&result));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    assert_eq!(world.journal_rows(1), 1);
    assert_eq!(world.revoked_events(), 0);
}

fn dispatch(store: &mut ExecutorStore, authority: &ConsentAuthority) -> Result<Event, CoreError> {
    let (subject, grantee, timeline) = (EntityId::new(), EntityId::new(), TimelineId::new());
    let _token = authority.record_grant_on_timeline(timeline, &policy(subject, grantee, 1));
    let revocation = ConsentRevokedV1 {
        subject_id: subject,
        grantee_id: grantee,
        grant_seq: 1,
        fence_seq: 2,
    };
    let reservation = RefCell::new(ok(
        authority.begin_revocation_on_timeline(timeline, &revocation)
    ));
    revoke_on_store(
        store,
        &RevocationAppend {
            timeline,
            revocation: &revocation,
            correlation: None,
            permit: ok(authority.serving_append_permit()),
            cleanup_scope: scope(),
            authority,
            reservation: Some(&reservation),
        },
    )
}

fn memory_host() -> ErasureExecutionHostV1 {
    ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

#[test]
fn a_leased_authority_on_a_memory_host_is_refused_not_downgraded() {
    let mut store = ExecutorStore::Host(Box::new(memory_host()), None);
    let refused = dispatch(&mut store, &leased());
    assert!(matches!(refused, Err(CoreError::Storage(_))));
}

#[test]
fn a_leased_authority_on_a_generic_store_is_refused_not_downgraded() {
    let mut store = ExecutorStore::Generic(Box::new(MemoryStore::new()));
    let refused = dispatch(&mut store, &leased());
    assert!(matches!(refused, Err(CoreError::Storage(_))));
}

fn frozen_run(
    world: &World,
    row: Option<FenceRow>,
) -> (Result<Event, CoreError>, ConsentAuthority) {
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.bound_host(permit);
    host.freeze_timeline_for_test(world.timeline);
    ok(plant_fence_row(&mut host, world.timeline, row));
    let mut store = ExecutorStore::Host(Box::new(host), None);
    let reservation = RefCell::new(reserved_session(world, &authority));
    let revocation = world.revocation(2);
    let result = journaled_revocation(
        &mut store,
        &RevocationAppend {
            timeline: world.timeline,
            revocation: &revocation,
            correlation: None,
            permit,
            cleanup_scope: scope(),
            authority: &authority,
            reservation: Some(&reservation),
        },
    );
    assert!(reservation.into_inner().abort_durable());
    drop(store);
    (result, authority)
}

#[test]
fn a_commit_on_a_timeline_frozen_afterwards_fences_without_quarantine() {
    let world = world();
    let (result, authority) = frozen_run(&world, FROZEN_ROW);
    let event = ok(result);
    assert_eq!(event.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert_eq!(event.seq.as_u64(), 2);
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(is_fenced(&world, &authority));
    assert_eq!(world.journal_rows(2), 1);
    assert_eq!(world.revoked_events(), 1);
}

fn unverified_freeze_quarantines(row: Option<FenceRow>) {
    let world = world();
    let (result, authority) = frozen_run(&world, row);
    assert!(matches!(
        result,
        Err(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        ))
    ));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
}

#[test]
fn a_frozen_read_back_without_a_fence_row_quarantines() {
    unverified_freeze_quarantines(None);
}

#[test]
fn a_frozen_read_back_with_an_unreadable_fence_row_quarantines() {
    unverified_freeze_quarantines(UNREADABLE_ROW);
}

fn frozen_executor(
    world: &World,
    authority: &ConsentAuthority,
    row: Option<FenceRow>,
) -> StoreExecutor {
    let permit = ok(authority.serving_append_permit());
    let mut host = world.reading_host(authority, true);
    host.freeze_timeline_for_test(world.timeline);
    ok(plant_fence_row(&mut host, world.timeline, row));
    ok(StoreExecutor::new_with_erasure_host(host, permit))
}

/// Revoke the grant of `grantee` with no reservation, as for an authority
/// that restored no grant on the frozen Timeline.
async fn send_unreserved(
    executor: &StoreExecutor,
    world: &World,
    authority: &ConsentAuthority,
    grantee: EntityId,
) -> Revoked {
    let revocation = ConsentRevokedV1 {
        grantee_id: grantee,
        ..world.revocation(2)
    };
    executor
        .revoke_consent(
            world.timeline,
            (revocation, None),
            scope(),
            ok(authority.serving_append_permit()),
            None,
            authority.clone(),
        )
        .await
}

#[tokio::test]
async fn a_timeline_frozen_before_the_command_commits_under_its_reservation() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let executor = frozen_executor(&world, &authority, FROZEN_ROW);
    let (result, token) = reserve_and_append_with(&executor, &world, &authority, (permit, 2)).await;
    let event = ok(result);
    assert_eq!(event.seq.as_u64(), 2);
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert!(!grant_valid(&world, &authority, &token, 1));
    assert!(is_fenced(&world, &authority));
    assert_eq!(world.journal_rows(2), 1);
    assert_eq!(world.revoked_events(), 1);
    drop(executor);
}

#[tokio::test]
async fn a_frozen_revocation_without_a_reservation_commits_one_event() {
    let world = world();
    let authority = leased();
    let executor = frozen_executor(&world, &authority, FROZEN_ROW);
    let event = ok(send_unreserved(&executor, &world, &authority, world.grantee).await);
    assert_eq!(event.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert_eq!(event.seq.as_u64(), 2);
    let again = send_unreserved(&executor, &world, &authority, world.grantee).await;
    assert_eq!(storage_message(&again), ALREADY_RECORDED);
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(world.journal_rows(2), 1);
    assert_eq!(world.revoked_events(), 1);
    drop(executor);
}

#[tokio::test]
async fn a_frozen_revocation_of_an_absent_grant_is_no_consent() {
    let world = world();
    let authority = leased();
    let executor = frozen_executor(&world, &authority, FROZEN_ROW);
    let result = send_unreserved(&executor, &world, &authority, EntityId::new()).await;
    assert_eq!(storage_message(&result), NO_ACTIVE_GRANT);
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(world.journal_rows(1) + world.journal_rows(2), 0);
    assert_eq!(world.journal_rows(3), 1);
    assert_eq!(world.revoked_events(), 0);
    drop(executor);
}

#[tokio::test]
async fn a_frozen_revocation_without_a_fence_row_quarantines() {
    let world = world();
    let authority = leased();
    let executor = frozen_executor(&world, &authority, None);
    let result = send_unreserved(&executor, &world, &authority, world.grantee).await;
    assert!(is_quarantined(&result));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    drop(executor);
}

#[test]
fn a_frozen_read_back_of_an_event_this_port_did_not_append_is_an_error() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.bound_host(permit);
    host.freeze_timeline_for_test(world.timeline);
    ok(plant_fence_row(&mut host, world.timeline, FROZEN_ROW));
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    let unread = port.read_back(world.timeline, EventId::new());
    assert!(matches!(
        unread,
        Err(CoreError::Storage(message)) if message == COMMITTED_ON_FROZEN
    ));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
}

#[tokio::test]
async fn a_reservation_lost_before_the_command_still_fences_the_committed_event() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let executor = ok(StoreExecutor::new_with_erasure_host(
        world.reading_host(&authority, true),
        permit,
    ));
    let reservation = reserved_session(&world, &authority);
    ok(authority.restore_from_history_entries(world.timeline, &[]));
    let _token = authority.record_grant_on_timeline(world.timeline, &grant_policy(&world));
    let result = send(
        &executor,
        &world,
        &authority,
        permit,
        (world.revocation(2), reservation),
    )
    .await;
    assert!(result.is_ok());
    assert!(fence_is(&world, &authority, 2));
    drop(executor);
}

#[tokio::test]
async fn a_failure_before_the_append_aborts_the_reservation() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let executor = ok(StoreExecutor::new_with_erasure_host(
        world.reading_host(&authority, true),
        permit,
    ));
    let (result, token) = reserve_and_append_with(&executor, &world, &authority, (permit, 5)).await;
    assert_eq!(
        storage_message(&result),
        "consent revocation fence mismatch"
    );
    assert!(grant_valid(&world, &authority, &token, 4));
    let again = authority.begin_revocation_on_timeline(world.timeline, &world.revocation(5));
    assert!(again.is_ok());
    drop(again);
    drop(executor);
}

#[tokio::test]
async fn a_revocation_the_store_already_holds_resyncs_the_authority() {
    let world = world();
    let (first, _) = revoke(&world, SIGNED).await;
    assert!(first.is_ok());
    let stale = leased();
    let permit = ok(stale.serving_append_permit());
    let executor = ok(StoreExecutor::new_with_erasure_host(
        world.reading_host(&stale, true),
        permit,
    ));
    let second = reserve_and_append(&executor, &world, &stale, (permit, 3)).await;
    assert_eq!(storage_message(&second), ALREADY_RECORDED);
    assert!(fence_is(&world, &stale, 2));
    assert_eq!(stale.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(world.revoked_events(), 1);
    drop(executor);
}

#[tokio::test]
async fn a_grant_the_store_does_not_hold_is_dropped_from_the_authority() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let phantom = policy(world.subject, world.grantee, 2);
    let _token = authority.record_grant_on_timeline(world.timeline, &phantom);
    let revocation = ConsentRevokedV1 {
        grant_seq: 2,
        ..world.revocation(2)
    };
    let reservation = ok(authority.begin_revocation_on_timeline(world.timeline, &revocation));
    let executor = ok(StoreExecutor::new_with_erasure_host(
        world.reading_host(&authority, true),
        permit,
    ));
    let result = executor
        .revoke_consent(
            world.timeline,
            (revocation.clone(), None),
            scope(),
            permit,
            reservation,
            authority.clone(),
        )
        .await;
    assert_eq!(storage_message(&result), NO_ACTIVE_GRANT);
    assert_eq!(
        authority
            .begin_revocation_on_timeline(world.timeline, &revocation)
            .err(),
        Some(ConsentError::NoConsent)
    );
    drop(executor);
}

fn note() -> EventDraft {
    EventDraft::new(
        EntityId::new(),
        Kind::new("note.v1"),
        CanonicalBytes::from_vec(Vec::new()),
    )
}

fn recorded(port: &mut HostPort<'_>, request: &Request) -> PendingConsentRevocationV1 {
    match port.begin_intent(request, ConsentRevocationPublishedStateV1::Active) {
        Ok(ConsentRevocationIntentV1::Recorded {
            operation_id,
            requested_fence,
        }) => PendingConsentRevocationV1 {
            operation_id,
            request: *request,
            requested_fence,
        },
        other => std::panic::resume_unwind(Box::new(format!("{other:?}"))),
    }
}

fn moved(
    port: &mut HostPort<'_>,
    pending: &PendingConsentRevocationV1,
) -> PendingConsentRevocationV1 {
    let timeline = pending.request.timeline;
    ok(ok(port.host.command_sender()).append_bounded(timeline, &[note()], 100));
    match port.append(pending) {
        Ok(ConsentRevocationAppendV1::CoordinateChanged {
            successor,
            requested_fence,
        }) => PendingConsentRevocationV1 {
            operation_id: successor,
            requested_fence,
            ..*pending
        },
        other => std::panic::resume_unwind(Box::new(format!("{other:?}"))),
    }
}

fn reserved_session(world: &World, authority: &ConsentAuthority) -> ConsentRevocationReservation {
    let _token = authority.record_grant_on_timeline(world.timeline, &grant_policy(world));
    ok(authority.begin_revocation_on_timeline(world.timeline, &world.revocation(2)))
}

#[test]
fn a_moved_coordinate_catches_up_and_commits_the_successor() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let reservation = reserved_session(&world, &authority);
    let mut host = world.bound_host(permit);
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    let pending = recorded(&mut port, &world.request());
    let next = moved(&mut port, &pending);
    assert_eq!(next.requested_fence, pending.requested_fence + 1);
    assert_eq!(port.catch_up(&next), Ok(()));
    let window = authority
        .begin_revocation_on_timeline(world.timeline, &world.revocation(next.requested_fence));
    assert_eq!(window.err(), Some(ConsentError::Revoked));
    let receipt = port.append(&next);
    assert!(matches!(receipt, Ok(ConsentRevocationAppendV1::Receipt(_))));
    let revocation = world.revocation(2);
    let published = publish_revocation(reservation, &authority, world.timeline, &revocation, 3);
    assert_eq!(published, Ok(()));
    assert!(fence_is(&world, &authority, 2));
}

#[test]
fn consecutive_successors_each_carry_the_latest_reservation_fence() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let _reservation = reserved_session(&world, &authority);
    let mut host = world.bound_host(permit);
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    let pending = recorded(&mut port, &world.request());
    let first = moved(&mut port, &pending);
    assert_eq!(port.catch_up(&first), Ok(()));
    assert!(fence_is(&world, &authority, first.requested_fence - 1));
    let second = moved(&mut port, &first);
    assert_eq!(port.catch_up(&second), Ok(()));
    assert!(fence_is(&world, &authority, second.requested_fence - 1));
}

#[test]
fn a_reservation_lost_to_the_catch_up_still_fences_the_committed_revocation() {
    let world = world();
    let authority = leased();
    let reservation = reserved_session(&world, &authority);
    ok(authority.restore_from_history_entries(world.timeline, &[]));
    let _token = authority.record_grant_on_timeline(world.timeline, &grant_policy(&world));
    let revocation = world.revocation(2);
    let lost = publish_revocation(reservation, &authority, world.timeline, &revocation, 3);
    assert_eq!(lost, Ok(()));
    assert!(fence_is(&world, &authority, 3));
}

#[test]
fn a_session_that_is_gone_cannot_be_fenced_after_the_commit() {
    let world = world();
    let authority = leased();
    let reservation = reserved_session(&world, &authority);
    ok(authority.restore_from_history_entries(world.timeline, &[]));
    let revocation = world.revocation(2);
    let gone = publish_revocation(reservation, &authority, world.timeline, &revocation, 3);
    assert_eq!(gone, Err(ConsentError::NoConsent));
}

#[test]
fn a_catch_up_of_a_timeline_without_containment_state_is_refused_unchanged() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.bound_host(permit);
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    let pending = recorded(&mut port, &world.request());
    let unknown = PendingConsentRevocationV1 {
        request: Request {
            timeline: TimelineId::new(),
            ..pending.request
        },
        ..pending
    };
    assert_eq!(
        port.catch_up(&unknown),
        Err(Refusal::ContainmentUnavailable)
    );
    assert_eq!(port.catch_up(&pending), Ok(()));
}

#[test]
fn a_port_over_a_host_without_a_journal_is_indeterminate() {
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = memory_host();
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    let request = world().request();
    assert_eq!(
        port.begin_intent(&request, ConsentRevocationPublishedStateV1::Active),
        Err(Refusal::Indeterminate)
    );
    assert_eq!(port.verify_journal(), Err(Refusal::Indeterminate));
    assert_eq!(
        port.catch_up_journal_timelines(),
        Err(Refusal::Indeterminate)
    );
}

const FENCED: Refusal = Refusal::Authority(StoreAuthorityError::LeaseFenced);

#[test]
fn a_stale_lease_generation_fences_the_readback() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.host(true);
    let stale = some(ConsentLeaseGenerationV1::new(u64::from(LEASE) + 1));
    let mut port = host_port(&mut host, &authority, stale, (permit, None));
    assert_eq!(port.verify_journal(), Err(FENCED));
    assert_eq!(port.restamp_pending().err(), Some(FENCED));
    assert_eq!(port.catch_up_journal_timelines(), Err(FENCED));
}

#[test]
fn the_port_records_the_reservation_and_quarantines_the_authority() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.host(true);
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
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
}

#[test]
fn a_missing_committed_event_quarantines_the_authority() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let mut host = world.bound_host(permit);
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    let missing = port.read_back(world.timeline, EventId::new());
    assert!(missing.is_err());
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
}

#[test]
fn a_resync_that_cannot_read_the_timeline_quarantines_and_keeps_the_reservation() {
    let world = world();
    let authority = leased();
    let permit = ok(authority.serving_append_permit());
    let held = RefCell::new(reserved_session(&world, &authority));
    let mut host = world.bound_host(permit);
    let mut port = host_port(&mut host, &authority, generation(), (permit, None));
    let error = port.resynced(TimelineId::new(), "unread", Some(&held));
    assert!(matches!(
        error,
        CoreError::ConsentAuthority(ConsentAuthorityErrorV1::Quarantined)
    ));
    assert_eq!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
    );
    assert!(held.into_inner().abort_durable());
}

#[test]
fn a_frozen_catch_up_fences_the_held_grant() {
    let world = world();
    let authority = leased();
    let _token = authority.record_grant_on_timeline(world.timeline, &grant_policy(&world));
    assert_eq!(
        restore_catch_up(&authority, world.timeline, None, None),
        Ok(())
    );
    assert!(is_fenced(&world, &authority));
}

fn authority_pairs() -> [(StoreAuthorityError, ConsentAuthorityErrorV1); 3] {
    [
        (
            StoreAuthorityError::LeaseFenced,
            ConsentAuthorityErrorV1::LeaseFenced,
        ),
        (StoreAuthorityError::Busy, ConsentAuthorityErrorV1::Busy),
        (
            StoreAuthorityError::Quarantined,
            ConsentAuthorityErrorV1::Quarantined,
        ),
    ]
}

fn maps_to(store: StoreAuthorityError, core: ConsentAuthorityErrorV1) -> bool {
    matches!(
        refusal_to_core(Refusal::Authority(store)),
        CoreError::ConsentAuthority(found) if found == core
    )
}

#[test]
fn refusals_map_to_core_errors() {
    assert!(authority_pairs()
        .into_iter()
        .all(|(store, core)| maps_to(store, core)));
    assert!(matches!(
        refusal_to_core(Refusal::NoConsent),
        CoreError::Storage(_)
    ));
}

#[test]
fn refusals_that_began_nothing_keep_their_meaning() {
    assert!(matches!(
        refusal_to_core(Refusal::RetryBoundExhausted),
        CoreError::StoreBusy
    ));
    assert!(matches!(
        refusal_to_core(Refusal::ContainmentUnavailable),
        CoreError::ErasureContainmentUnavailable
    ));
}

#[test]
fn a_containment_refusal_of_the_catch_up_passes_through() {
    assert_eq!(
        Refusal::from(CoreError::ErasureContainmentUnavailable),
        Refusal::ContainmentUnavailable
    );
    assert_eq!(
        Refusal::from(CoreError::Storage("other".to_owned())),
        Refusal::Indeterminate
    );
}

#[test]
fn a_catch_up_authority_refusal_keeps_its_variant() {
    for (core, store) in [
        (ConsentAuthorityErrorV1::Busy, StoreAuthorityError::Busy),
        (
            ConsentAuthorityErrorV1::LeaseFenced,
            StoreAuthorityError::LeaseFenced,
        ),
        (
            ConsentAuthorityErrorV1::Quarantined,
            StoreAuthorityError::Quarantined,
        ),
    ] {
        assert_eq!(
            catch_up_refusal(CoreError::ConsentAuthority(core)),
            Refusal::Authority(store)
        );
    }
}

fn recover(world: &World, authority: &ConsentAuthority, pending: bool) -> StoreExecutor {
    let permit = ok(authority.serving_append_permit());
    let mut host = world.reading_host(authority, true);
    if pending {
        let mut port = host_port(&mut host, authority, generation(), (permit, None));
        recorded(&mut port, &world.request());
    }
    ok(StoreExecutor::new_with_erasure_host(host, permit))
}

async fn held_fence() -> ExclusiveFence {
    crate::authorization::test_authorization_for(EntityId::new())
        .exclusive_fence()
        .await
}

#[tokio::test]
async fn recovery_redrives_the_pending_row_once() {
    let fence = held_fence().await;
    let world = world();
    let authority = leased();
    let executor = recover(&world, &authority, true);
    let first = executor
        .recover_consent_revocation(authority.clone(), &fence)
        .await;
    assert!(matches!(
        first,
        Ok(Some(ConsentRevocationResolutionV1::Committed { .. }))
    ));
    let second = executor
        .recover_consent_revocation(authority.clone(), &fence)
        .await;
    drop(fence);
    assert!(matches!(second, Ok(None)));
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
    assert_eq!(world.revoked_events(), 1);
    assert_eq!(world.journal_rows(2), 1);
}

#[tokio::test]
async fn recovery_catches_up_the_timeline_a_committed_row_names() {
    let fence = held_fence().await;
    let world = world();
    let authority = leased();
    let executor = recover(&world, &authority, true);
    let first = executor
        .recover_consent_revocation(authority.clone(), &fence)
        .await;
    assert!(matches!(
        first,
        Ok(Some(ConsentRevocationResolutionV1::Committed { .. }))
    ));
    ok(authority.restore_from_history_entries(world.timeline, &[]));
    let forgotten = authority.begin_revocation_on_timeline(world.timeline, &world.revocation(99));
    assert_eq!(forgotten.err(), Some(ConsentError::NoConsent));
    let second = executor
        .recover_consent_revocation(authority.clone(), &fence)
        .await;
    drop(fence);
    assert!(matches!(second, Ok(None)));
    let restored = authority.begin_revocation_on_timeline(world.timeline, &world.revocation(99));
    assert_eq!(restored.err(), Some(ConsentError::Revoked));
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
}

#[tokio::test]
async fn recovery_needs_a_serving_leased_authority() {
    let fence = held_fence().await;
    let world = world();
    let executor = recover(&world, &leased(), false);
    let leaseless = executor
        .recover_consent_revocation(unshared(), &fence)
        .await;
    assert!(matches!(
        leaseless,
        Err(StoreExecutorError::Store(CoreError::Storage(_)))
    ));
    let quarantined = leased();
    quarantined.quarantine(ConsentQuarantineCauseV1::Unknown);
    let refused = executor
        .recover_consent_revocation(quarantined, &fence)
        .await;
    drop(fence);
    assert!(matches!(
        refused,
        Err(StoreExecutorError::Store(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        )))
    ));
    assert!(executor.shutdown().await.is_ok());
    drop(executor);
}

#[tokio::test]
async fn recovery_is_rejected_by_a_generic_store() {
    let fence = held_fence().await;
    let generic = StoreExecutor::new(Box::new(MemoryStore::new()));
    let rejected = generic.recover_consent_revocation(leased(), &fence).await;
    drop(fence);
    drop(generic);
    assert!(matches!(
        rejected,
        Err(StoreExecutorError::Store(CoreError::Storage(_)))
    ));
}

#[test]
fn an_expired_recovery_reports_the_deadline() {
    let (reply, result) = oneshot::channel();
    Box::new(RecoverConsentRevocationCommand {
        authority: unshared(),
        reply,
    })
    .expire_unrun();
    assert!(matches!(
        result.blocking_recv(),
        Ok(Err(StoreExecutorError::DeadlineExceeded))
    ));
}

struct Memory {
    executor: StoreExecutor,
    authority: ConsentAuthority,
    permit: ConsentAppendPermit,
    timeline: TimelineId,
    revocation: ConsentRevokedV1,
}

fn memory_world() -> Memory {
    let mut host = memory_host();
    let timeline = ok(ok(host.command_sender()).create_timeline("memory")).id();
    ok(ok(host.command_sender()).append_bounded(timeline, &[note()], 10));
    let (subject, grantee) = (EntityId::new(), EntityId::new());
    let authority = unshared();
    let permit = ok(authority.serving_append_permit());
    let _token = authority.record_grant_on_timeline(timeline, &policy(subject, grantee, 1));
    Memory {
        executor: ok(StoreExecutor::new_with_erasure_host(host, permit)),
        authority,
        permit,
        timeline,
        revocation: ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: grantee,
            grant_seq: 1,
            fence_seq: 2,
        },
    }
}

async fn memory_observation() -> (Kind, u64, bool) {
    let memory = memory_world();
    let reservation = ok(memory
        .authority
        .begin_revocation_on_timeline(memory.timeline, &memory.revocation));
    let result = memory
        .executor
        .revoke_consent(
            memory.timeline,
            (memory.revocation.clone(), None),
            scope(),
            memory.permit,
            reservation,
            memory.authority.clone(),
        )
        .await;
    let event = ok(result);
    let fenced = fence_is_at(&memory.authority, memory.timeline, &memory.revocation, 2);
    drop(memory);
    (event.event_type, event.seq.as_u64(), fenced)
}

#[tokio::test]
async fn the_memory_and_sqlite_hosts_revoke_alike() {
    let world = world();
    let (result, authority) = revoke(&world, SIGNED).await;
    let event = ok(result);
    let sqlite = (
        event.event_type,
        event.seq.as_u64(),
        fence_is(&world, &authority, 2),
    );
    assert_eq!(memory_observation().await, sqlite);
}

mod early_fence;
