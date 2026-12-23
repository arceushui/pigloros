#![cfg(any(test, feature = "test-support"))]
#![cfg(test)]
use super::*;
use crate::consent_read::fixtures::{grant_payload, new_ledger, policy, signer, Signer, OWNER};
use crate::local_principal::{LocalConsentDraftV1, LocalConsentGrantDraftV1};
use crate::profile_authority::leased_consent_authority;
use pos_core::{
    ConsentAuthorityOriginV1, ConsentError, ConsentGate, ConsentGrantPolicyV1,
    ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, ConsentRevokedV1, EntityId,
    ErasureRecoveryLimitsV1, PrincipalRefV1, TimelineId, EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_store::{
    sqlite::{
        consent_revocation_types::{ConsentRevocationPublishedStateV1, ConsentRevocationRequestV1},
        SqliteStore,
    },
    StoreConfig,
};
use ulid::Ulid;

const GATEWAY: &str = "gateway-signer";
const LEASE: u32 = 3;
const REVOKED: &str = "SELECT count(*) FROM events WHERE event_type = 'consent.revoked.v1'";
const COMMITTED_ROWS: &str = "SELECT count(*) FROM consent_revocation_journal WHERE state = 2";

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    assert!(result.is_ok(), "{:?}", result.as_ref().err());
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn generation(value: u32) -> ConsentLeaseGenerationV1 {
    ok(ConsentLeaseGenerationV1::new(u64::from(value)).ok_or("a lease generation is never zero"))
}

struct World {
    path: String,
    _directory: tempfile::TempDir,
    timeline: TimelineId,
    subject: EntityId,
    grantee: EntityId,
    gateway: Signer,
}

fn store_path(directory: &tempfile::TempDir) -> String {
    ok(directory
        .path()
        .join("startup.sqlite")
        .to_str()
        .map(str::to_owned)
        .ok_or("path"))
}

fn world() -> World {
    let directory = ok(tempfile::tempdir());
    let path = store_path(&directory);
    let store = ok(SqliteStore::open(&path));
    ok(store.plant_consent_lease_generation_for_test(LEASE));
    let (owner, gateway) = (signer(OWNER, 1), signer(GATEWAY, 1));
    let mut ledger = ok(new_ledger(store, &[&owner, &gateway]));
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

fn authorization() -> Arc<GatewayAuthorization> {
    Arc::new(crate::authorization::test_authorization_for(EntityId::new()))
}

impl World {
    fn host(&self) -> ErasureExecutionHostV1 {
        ok(ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Sqlite {
                path: self.path.clone(),
            },
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ))
    }

    const fn request(&self) -> ConsentRevocationRequestV1 {
        ConsentRevocationRequestV1 {
            timeline: self.timeline,
            subject_id: self.subject,
            grantee_id: self.grantee,
            grant_seq: 1,
        }
    }

    fn plant_pending(&self, host: &mut ErasureExecutionHostV1) {
        plant_pending_request(host, &self.request());
    }

    fn inputs(&self, authority: ConsentAuthority) -> ProfileStartupInputsV1 {
        ProfileStartupInputsV1 {
            signer: self.gateway.revocation_signer(),
            authority,
            authorization: authorization(),
        }
    }

    fn count(&self, sql: &str) -> i64 {
        let connection = ok(rusqlite::Connection::open(&self.path));
        ok(connection.query_row(sql, [], |row| row.get(0)))
    }
}

async fn start(
    world: &World,
    host: ErasureExecutionHostV1,
    authority: ConsentAuthority,
) -> Result<Gateway, ProfileStartupErrorV1> {
    start_profile_gateway(host, world.inputs(authority), |authority| {
        Ok(PluginRegistry::new().with_consent_authority(authority))
    })
    .await
}

async fn refusal(
    world: &World,
    host: ErasureExecutionHostV1,
    authority: ConsentAuthority,
) -> Option<ProfileStartupErrorV1> {
    start(world, host, authority).await.err()
}

async fn start_and_finish(
    world: &World,
    host: ErasureExecutionHostV1,
    authority: ConsentAuthority,
    revoked: i64,
) {
    ok(ok(start(world, host, authority).await).shutdown().await);
    assert_eq!(world.count(REVOKED), revoked);
    assert_eq!(world.count(COMMITTED_ROWS), revoked);
}

#[tokio::test]
async fn startup_redrives_the_pending_revocation_and_closes_the_store() {
    let world = world();
    let mut host = world.host();
    world.plant_pending(&mut host);
    let authority = leased_consent_authority(generation(LEASE));
    start_and_finish(&world, host, authority, 1).await;
}

#[tokio::test]
async fn startup_catches_up_the_timeline_a_committed_row_names() {
    let world = world();
    let mut host = world.host();
    world.plant_pending(&mut host);
    let first = leased_consent_authority(generation(LEASE));
    start_and_finish(&world, host, first, 1).await;
    let authority = leased_consent_authority(generation(LEASE));
    let probe = ConsentRevokedV1 {
        subject_id: world.subject,
        grantee_id: world.grantee,
        grant_seq: 1,
        fence_seq: 99,
    };
    let before = authority.begin_revocation_on_timeline(world.timeline, &probe);
    assert_eq!(before.err(), Some(ConsentError::NoConsent));
    start_and_finish(&world, world.host(), authority.clone(), 1).await;
    let after = authority.begin_revocation_on_timeline(world.timeline, &probe);
    assert_eq!(after.err(), Some(ConsentError::Revoked));
}

/// A world with three grants on its Timeline: the first is its own, the
/// second is returned for revocation and the third is never revoked.
fn three_grants() -> (World, ConsentRevocationRequestV1, ConsentGrantPolicyV1) {
    let directory = ok(tempfile::tempdir());
    let path = store_path(&directory);
    let store = ok(SqliteStore::open(&path));
    ok(store.plant_consent_lease_generation_for_test(LEASE));
    let (owner, gateway) = (signer(OWNER, 1), signer(GATEWAY, 1));
    let mut ledger = ok(new_ledger(store, &[&owner, &gateway]));
    let [first, second, third] = [1, 2, 3].map(|grant_seq| {
        let granted = policy(EntityId::new(), EntityId::new(), grant_seq);
        let payload = ok(grant_payload(granted));
        ok(ledger.append(
            &owner,
            granted.subject_id,
            EVENT_TYPE_CONSENT_GRANTED_V1,
            payload,
        ));
        granted
    });
    let world = World {
        path,
        _directory: directory,
        timeline: ledger.timeline,
        subject: first.subject_id,
        grantee: first.grantee_id,
        gateway,
    };
    let second = ConsentRevocationRequestV1 {
        timeline: world.timeline,
        subject_id: second.subject_id,
        grantee_id: second.grantee_id,
        grant_seq: second.grant_seq,
    };
    (world, second, third)
}

fn freeze(world: &World, host: &mut ErasureExecutionHostV1) {
    host.freeze_timeline_for_test(world.timeline);
    ok(host.plant_fence_row_for_test(world.timeline, 2));
}

fn is_active(world: &World, authority: &ConsentAuthority, held: &ConsentGrantPolicyV1) -> bool {
    let kind = pos_core::Kind::new("world.observation.v1");
    authority
        .check_consent(world.timeline, held.subject_id, &kind, 0, 0)
        .is_ok()
}

/// Start on the frozen Timeline: the never-revoked `held` grant stays absent.
async fn start_frozen(world: &World, held: &ConsentGrantPolicyV1, host: ErasureExecutionHostV1) {
    let authority = leased_consent_authority(generation(LEASE));
    start_and_finish(world, host, authority.clone(), 2).await;
    assert!(!is_active(world, &authority, held));
}

#[tokio::test]
async fn startup_on_a_frozen_timeline_redrives_and_then_verifies_by_the_fence_row() {
    let (world, second, third) = three_grants();
    let mut host = world.host();
    world.plant_pending(&mut host);
    let first = leased_consent_authority(generation(LEASE));
    start_and_finish(&world, host, first.clone(), 1).await;
    assert!(is_active(&world, &first, &third));
    let mut host = world.host();
    plant_pending_request(&mut host, &second);
    freeze(&world, &mut host);
    start_frozen(&world, &third, host).await;
    let connection = ok(rusqlite::Connection::open(&world.path));
    ok(connection.execute("DELETE FROM erasure_fence_rows", []));
    drop(connection);
    let mut host = world.host();
    freeze(&world, &mut host);
    start_frozen(&world, &third, host).await;
}

fn plant_pending_request(host: &mut ErasureExecutionHostV1, request: &ConsentRevocationRequestV1) {
    let sender = ok(host.command_sender());
    let journal = ok(ok(sender.consent_revocation_journal()).ok_or("no journal"));
    ok(journal.begin_intent(
        request,
        generation(LEASE),
        ConsentRevocationPublishedStateV1::Active,
        &mut |_| {},
    ));
}

#[tokio::test]
async fn startup_over_an_empty_journal_writes_nothing() {
    let world = world();
    let authority = leased_consent_authority(generation(LEASE));
    start_and_finish(&world, world.host(), authority, 0).await;
}

#[tokio::test]
async fn a_host_without_reconciled_fence_rows_does_not_start() {
    let world = world();
    let host = ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    let authority = leased_consent_authority(generation(LEASE));
    let started = refusal(&world, host, authority).await;
    assert!(matches!(
        started,
        Some(ProfileStartupErrorV1::HostNotReconciled)
    ));
}

#[tokio::test]
async fn a_quarantined_authority_does_not_start() {
    let world = world();
    let quarantined = leased_consent_authority(generation(LEASE));
    quarantined.quarantine(ConsentQuarantineCauseV1::Unknown);
    let refused = refusal(&world, world.host(), quarantined).await;
    assert!(matches!(refused, Some(ProfileStartupErrorV1::Authority(_))));
}

#[tokio::test]
async fn an_unshared_authority_does_not_start() {
    let world = world();
    let unshared = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let refused = refusal(&world, world.host(), unshared).await;
    assert!(matches!(
        refused,
        Some(ProfileStartupErrorV1::Binding(
            LeasedAuthorityBindingErrorV1::NotLeased
        ))
    ));
}

#[tokio::test]
async fn a_registry_that_cannot_be_built_stops_the_startup() {
    let world = world();
    let authority = leased_consent_authority(generation(LEASE));
    let refused = start_profile_gateway(world.host(), world.inputs(authority), |_| {
        Err(pos_runtime::RuntimeError::UnknownEventType("x".to_owned()))
    })
    .await
    .err();
    assert!(matches!(
        refused,
        Some(ProfileStartupErrorV1::Construction(_))
    ));
}

#[tokio::test]
async fn a_fenced_lease_fails_the_recovery_and_quarantines_the_authority() {
    let world = world();
    let mut host = world.host();
    world.plant_pending(&mut host);
    let authority = leased_consent_authority(generation(LEASE - 1));
    let refused = refusal(&world, host, authority.clone()).await;
    assert!(matches!(refused, Some(ProfileStartupErrorV1::Recovery(_))));
    assert!(matches!(
        authority.state(),
        pos_core::ConsentAuthorityStateV1::Quarantined(_)
    ));
    assert_eq!(world.count(REVOKED), 0);
}

#[tokio::test]
async fn a_store_without_an_erasure_host_cannot_be_provisioned() {
    let gateway = Gateway::new(Box::new(pos_store::memory::MemoryStore::new()));
    let refused = provision_over(&gateway, ok(provision_document(&DOCUMENT))).await;
    drop(gateway);
    assert!(matches!(refused, Err(ProfileProvisionErrorV1::NoHost)));
}

#[tokio::test]
async fn a_host_without_reconciled_fence_rows_is_not_provisioned() {
    let world = world();
    let host = ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    let inputs = world.inputs(leased_consent_authority(generation(LEASE)));
    let refused =
        provision_local_principal_under_profile(host, inputs, ok(provision_document(&DOCUMENT)))
            .await;
    assert!(matches!(
        refused,
        Err(ProfileProvisionErrorV1::Startup(
            ProfileStartupErrorV1::HostNotReconciled
        ))
    ));
}

#[tokio::test]
async fn a_closed_gateway_cannot_be_provisioned() {
    let gateway = Gateway::new(Box::new(pos_store::memory::MemoryStore::new()));
    ok(gateway.shutdown().await);
    let refused = provision_over(&gateway, ok(provision_document(&DOCUMENT))).await;
    drop(gateway);
    assert!(matches!(
        refused,
        Err(ProfileProvisionErrorV1::Gateway(
            GatewayError::StoreExecutorClosed
        ))
    ));
}

#[test]
fn every_provisioning_refusal_has_a_fixed_text() {
    assert_eq!(
        ProfileProvisionErrorV1::NoHost.to_string(),
        "the gateway has no erasure host to provision into"
    );
    assert_eq!(
        ProfileProvisionErrorV1::Provision(std::io::Error::other("refused")).to_string(),
        "the local principal could not be provisioned: refused"
    );
    assert_eq!(
        ProfileProvisionErrorV1::from(ProfileStartupErrorV1::HostNotReconciled).to_string(),
        ProfileStartupErrorV1::HostNotReconciled.to_string()
    );
    assert_eq!(
        ProfileProvisionErrorV1::from(GatewayError::StoreExecutorUnhealthy).to_string(),
        GatewayError::StoreExecutorUnhealthy.to_string()
    );
}

const DOCUMENT: [crate::GatewayOperationV1; 3] = [
    crate::GatewayOperationV1::CREATE_TIMELINE,
    crate::GatewayOperationV1::READ_SESSION,
    crate::GatewayOperationV1::REVOKE_CONSENT,
];

const ACTOR: &str = "01JC0GATEWAYQ0CA1ACT0R0000";

fn provision_document(
    operations: &[crate::GatewayOperationV1],
) -> Result<LocalPrincipalProvisionV1, Box<dyn std::error::Error>> {
    provision_document_of("01JC0GATEWAYQ0CA1PR1NC1PA1", operations)
}

fn provision_document_of(
    principal_id: &str,
    operations: &[crate::GatewayOperationV1],
) -> Result<LocalPrincipalProvisionV1, Box<dyn std::error::Error>> {
    let actor = EntityId::from_ulid(Ulid::from_string(ACTOR)?);
    let principal = PrincipalRefV1::try_new(Ulid::from_string(principal_id)?.to_bytes(), "local")?;
    let consent = LocalConsentDraftV1 {
        subject: actor,
        grantee: actor,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["timeline".to_owned()],
            export_permitted: false,
            fork_permitted: false,
        }],
    };
    Ok(LocalPrincipalProvisionV1::try_new_with_consent(
        &principal,
        [actor],
        operations.iter().copied(),
        Some(&consent),
    )?)
}

#[test]
fn every_startup_refusal_has_a_fixed_text() {
    assert_eq!(
        ProfileStartupErrorV1::HostNotReconciled.to_string(),
        "the erasure host is not ready with reconciled fence rows"
    );
    assert_eq!(
        ProfileStartupErrorV1::Recovery(GatewayError::StoreExecutorUnhealthy).to_string(),
        format!(
            "consent revocation recovery failed: {}",
            GatewayError::StoreExecutorUnhealthy
        )
    );
}

mod composed {
    use super::*;
    use crate::local_principal::provision_on_host;
    use pos_core::store::EventStore;
    use pos_core::{GatewayModeBindingHostV1, GatewayModeBindingPortV1, GatewayModeProfileRefV1};
    use pos_runtime::ErasureCoordinatorCompositionV1;
    use pos_store::{
        owner_store_binding::{release_claimed_identity_for_test, OwnerStoreContextV1},
        owner_store_composition::{
            reclaim_retained_connections_for_test, release_retired_roots_in, OwnerStoreRootGuardV1,
        },
        owner_store_installation::install_owner_store_namespace_v1,
        sqlite::qualified_host_store::QualifiedHostStoreV1,
    };
    use std::{
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    const MAIN: &str = "store.db";

    struct Release(PathBuf);

    impl Drop for Release {
        fn drop(&mut self) {
            reclaim_retained_connections_for_test();
            release_retired_roots_in(&self.0);
            if let Ok(metadata) = std::fs::metadata(self.0.join(MAIN)) {
                release_claimed_identity_for_test([
                    std::os::unix::fs::MetadataExt::dev(&metadata),
                    std::os::unix::fs::MetadataExt::ino(&metadata),
                ]);
            }
        }
    }

    fn mode(bits: u32) -> std::fs::Permissions {
        std::fs::Permissions::from_mode(bits)
    }

    fn bound_store(path: &Path) -> ConsentRevocationRequestV1 {
        let profile = ok(GatewayModeProfileRefV1::try_new(
            "profile-startup-test",
            [9; 32],
        ));
        let text = ok(path.to_str().ok_or("path"));
        let mut store = ok(SqliteStore::open(text));
        ok(store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile)));
        let (owner, gateway) = (signer(OWNER, 1), signer(GATEWAY, 1));
        let mut ledger = ok(new_ledger(store, &[&owner, &gateway]));
        let (subject, grantee) = (EntityId::new(), EntityId::new());
        let payload = ok(grant_payload(policy(subject, grantee, 1)));
        ok(ledger.append(&owner, subject, EVENT_TYPE_CONSENT_GRANTED_V1, payload));
        ConsentRevocationRequestV1 {
            timeline: ledger.timeline,
            subject_id: subject,
            grantee_id: grantee,
            grant_seq: 1,
        }
    }

    fn installed_with_grant() -> (tempfile::TempDir, ConsentRevocationRequestV1) {
        let directory = ok(tempfile::Builder::new().permissions(mode(0o700)).tempdir());
        let path = directory.path().join(MAIN);
        let request = bound_store(&path);
        ok(std::fs::set_permissions(&path, mode(0o600)));
        ok(install_owner_store_namespace_v1(directory.path(), MAIN));
        (directory, request)
    }

    fn installed_directory() -> tempfile::TempDir {
        installed_with_grant().0
    }

    fn composed_host(directory: &Path) -> (ErasureExecutionHostV1, ConsentLeaseGenerationV1) {
        let guard = ok(OwnerStoreRootGuardV1::lock_leased(directory, MAIN));
        let composed = ok(guard.open(Arc::new(OwnerStoreContextV1::default())));
        let generation = ok(composed.generation.ok_or("no lease generation"));
        let host = ok(ErasureExecutionHostV1::open_qualified_with_authority(
            QualifiedHostStoreV1::new(composed.store, |_| {}),
            &ErasureCoordinatorCompositionV1::closed(),
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        (host, generation)
    }

    async fn composed_gateway(directory: &Path) -> Gateway {
        let (host, generation) = composed_host(directory);
        let inputs = ProfileStartupInputsV1 {
            signer: signer(GATEWAY, 1).revocation_signer(),
            authority: leased_consent_authority(generation),
            authorization: authorization(),
        };
        let started = start_profile_gateway(host, inputs, |authority| {
            Ok(PluginRegistry::new().with_consent_authority(authority))
        })
        .await;
        ok(started)
    }

    async fn started_gateway(
        host: ErasureExecutionHostV1,
        generation: ConsentLeaseGenerationV1,
    ) -> Gateway {
        let started = start_profile_gateway(host, leased_inputs(generation), |authority| {
            Ok(PluginRegistry::new().with_consent_authority(authority))
        })
        .await;
        ok(started)
    }

    fn tamper_with_the_wal(directory: &Path) {
        let wal = directory.join(format!("{MAIN}-wal"));
        ok(std::fs::rename(&wal, directory.join("moved")));
        ok(std::fs::File::create_new(&wal));
        ok(std::fs::set_permissions(&wal, mode(0o600)));
    }

    fn plant_pending_on(
        host: &mut ErasureExecutionHostV1,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
    ) {
        let sender = ok(host.command_sender());
        let journal = ok(ok(sender.consent_revocation_journal()).ok_or("no journal"));
        ok(journal.begin_intent(
            request,
            generation,
            ConsentRevocationPublishedStateV1::Active,
            &mut |_| {},
        ));
    }

    #[tokio::test]
    async fn a_failed_recovery_closes_the_store_and_frees_the_claim() {
        let (directory, request) = installed_with_grant();
        let _release = Release(directory.path().to_owned());
        let (mut host, generation) = composed_host(directory.path());
        plant_pending_on(&mut host, &request, generation);
        let stale = ok(ConsentLeaseGenerationV1::new(generation.get() + 1).ok_or("generation"));
        let inputs = ProfileStartupInputsV1 {
            signer: signer(GATEWAY, 1).revocation_signer(),
            authority: leased_consent_authority(stale),
            authorization: authorization(),
        };
        let refused = start_profile_gateway(host, inputs, |authority| {
            Ok(PluginRegistry::new().with_consent_authority(authority))
        })
        .await
        .err();
        assert!(matches!(refused, Some(ProfileStartupErrorV1::Recovery(_))));
        reclaim_retained_connections_for_test();
        release_retired_roots_in(directory.path());
        let (reopened, _) = composed_host(directory.path());
        ok(reopened.close());
    }

    #[tokio::test]
    async fn a_clean_shutdown_ends_the_view_with_one_managed_close() {
        let directory = installed_directory();
        let _release = Release(directory.path().to_owned());
        let gateway = composed_gateway(directory.path()).await;
        ok(gateway.shutdown().await);
        drop(gateway);
    }

    #[tokio::test]
    async fn a_refused_managed_close_fails_the_shutdown() {
        let directory = installed_directory();
        let _release = Release(directory.path().to_owned());
        let gateway = composed_gateway(directory.path()).await;
        tamper_with_the_wal(directory.path());
        assert!(gateway.create_timeline("alpha", None).await.is_err());
        assert!(matches!(
            gateway.shutdown().await,
            Err(GatewayError::StoreExecutorUnhealthy)
        ));
        drop(gateway);
    }

    fn phase_one_store(provision: &LocalPrincipalProvisionV1) -> tempfile::TempDir {
        installed_store(Some(provision))
    }

    fn installed_store(phase_one: Option<&LocalPrincipalProvisionV1>) -> tempfile::TempDir {
        let directory = ok(tempfile::Builder::new().permissions(mode(0o700)).tempdir());
        let path = directory.path().join(MAIN);
        let text = ok(path.to_str().ok_or("path"));
        ok(crate::mode_profile::bind_test_store(
            &mut ok(SqliteStore::open(text)),
            crate::mode_profile::GatewayModeProfileIdV1::Local,
        ));
        if let Some(provision) = phase_one {
            ok(provision_on_host(&mut standard_host(text), provision));
            ok(crate::local_principal::owner_seed::seed_owner_grants(
                text, provision,
            ));
        }
        let mut store = ok(SqliteStore::open(text));
        let mut registry = ok(store.load_key_registry()).unwrap_or_default();
        ok(registry.register_key_for_fixture(signer(GATEWAY, 1).registration()));
        ok(store.save_key_registry(&registry));
        drop(store);
        ok(std::fs::set_permissions(&path, mode(0o600)));
        ok(install_owner_store_namespace_v1(directory.path(), MAIN));
        directory
    }

    fn standard_host(path: &str) -> ErasureExecutionHostV1 {
        ok(crate::startup::open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: path.to_owned(),
            },
            crate::startup::GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        ))
    }

    fn consented_chains_of(directory: &Path) -> usize {
        recorded_of(directory).1
    }

    fn recorded_of(directory: &Path) -> (bool, usize) {
        reclaim_retained_connections_for_test();
        release_retired_roots_in(directory);
        let (mut host, _) = composed_host(directory);
        let mut sender = ok(host.command_sender());
        let recorded = ok(ok(sender.with_scheduled_admission(|ports| {
            crate::local_principal::owner_seed::recorded_consented_chains(&*ports).and_then(
                |chains| {
                    crate::local_principal::load_local_principal(&*ports)
                        .map(|principal| (principal.is_some(), chains))
                },
            )
        })));
        drop(sender);
        ok(host.close());
        reclaim_retained_connections_for_test();
        release_retired_roots_in(directory);
        recorded
    }

    fn leased_inputs(generation: ConsentLeaseGenerationV1) -> ProfileStartupInputsV1 {
        ProfileStartupInputsV1 {
            signer: signer(GATEWAY, 1).revocation_signer(),
            authority: leased_consent_authority(generation),
            authorization: authorization(),
        }
    }

    #[tokio::test]
    async fn provisioning_under_the_lease_commits_the_consent_bound_grants() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        ok(
            provision_local_principal_under_profile(host, leased_inputs(generation), provision)
                .await,
        );
        assert_eq!(consented_chains_of(directory.path()), 1);
    }

    #[tokio::test]
    async fn a_conflicting_document_is_refused_and_the_store_is_closed() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        let other = ok(provision_document(&DOCUMENT[..2]));
        let refused =
            provision_local_principal_under_profile(host, leased_inputs(generation), other).await;
        assert!(matches!(
            refused,
            Err(ProfileProvisionErrorV1::Provision(_))
        ));
        assert_eq!(consented_chains_of(directory.path()), 0);
    }

    #[tokio::test]
    async fn an_unleased_authority_is_refused_before_provisioning() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        let (host, _) = composed_host(directory.path());
        let inputs = ProfileStartupInputsV1 {
            authority: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
            ..leased_inputs(generation(LEASE))
        };
        let refused = provision_local_principal_under_profile(host, inputs, provision).await;
        assert!(matches!(
            refused,
            Err(ProfileProvisionErrorV1::Startup(
                ProfileStartupErrorV1::Binding(LeasedAuthorityBindingErrorV1::NotLeased)
            ))
        ));
        assert_eq!(consented_chains_of(directory.path()), 0);
    }

    #[tokio::test]
    async fn provisioning_again_with_the_same_document_changes_nothing() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        for _ in 0..2 {
            let (host, generation) = composed_host(directory.path());
            ok(provision_local_principal_under_profile(
                host,
                leased_inputs(generation),
                provision.clone(),
            )
            .await);
            assert_eq!(consented_chains_of(directory.path()), 1);
        }
    }

    #[tokio::test]
    async fn a_store_that_skipped_the_first_phase_gets_only_the_root_grant() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = installed_store(None);
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        ok(
            provision_local_principal_under_profile(host, leased_inputs(generation), provision)
                .await,
        );
        assert_eq!(recorded_of(directory.path()), (true, 0));
    }

    #[tokio::test]
    async fn a_refused_close_on_a_startup_refusal_does_not_hide_the_error() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        tamper_with_the_wal(directory.path());
        let refused = start_profile_gateway(host, leased_inputs(generation), |authority| {
            Ok(PluginRegistry::new().with_consent_authority(authority))
        })
        .await
        .err();
        assert!(matches!(
            refused,
            Some(ProfileStartupErrorV1::Binding(
                LeasedAuthorityBindingErrorV1::Host(_)
            ))
        ));
    }

    #[tokio::test]
    async fn a_refused_close_on_a_check_refusal_does_not_hide_the_error() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        tamper_with_the_wal(directory.path());
        let refused =
            provision_local_principal_under_profile(host, leased_inputs(generation), provision)
                .await;
        assert!(matches!(
            refused,
            Err(ProfileProvisionErrorV1::Provision(_))
        ));
    }

    /// Every row of every table of the store in `directory`, but the lease
    /// generation, which each open advances.
    ///
    /// It opens a plain connection, which makes a live owner store refuse every
    /// later call, so call it only while no host holds the store.
    fn rows_of(directory: &Path) -> Vec<String> {
        let connection = ok(rusqlite::Connection::open(directory.join(MAIN)));
        let mut tables = ok(connection.prepare(
            "SELECT name FROM sqlite_master
                     WHERE type = 'table' AND name <> 'gateway_consent_lease' ORDER BY name",
        ));
        let names =
            ok(ok(tables.query_map([], |row| row.get::<_, String>(0)))
                .collect::<Result<Vec<_>, _>>());
        names
            .iter()
            .flat_map(|name| {
                let mut statement = ok(connection.prepare(&format!("SELECT * FROM \"{name}\"")));
                let columns = statement.column_count();
                let rows = ok(ok(statement.query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get::<_, rusqlite::types::Value>(column))
                        .collect::<rusqlite::Result<Vec<_>>>()
                }))
                .collect::<Result<Vec<_>, _>>());
                rows.into_iter()
                    .map(|row| format!("{name} {row:?}"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn revoked_in(directory: &Path) -> i64 {
        let connection = ok(rusqlite::Connection::open(directory.join(MAIN)));
        ok(connection.query_row(REVOKED, [], |row| row.get(0)))
    }

    /// Close `host` and free its root for the next open.
    fn closed(host: ErasureExecutionHostV1, directory: &Path) {
        ok(host.close());
        release_retired_roots_in(directory);
    }

    /// Plant a pending revocation of `request`, provision `provision`, and
    /// require a refusal for `cause` that changed no row an open alone leaves
    /// unchanged. The startup of a Gateway then completes the revocation, so
    /// the refusal came before a write that was due.
    async fn refused_before_recovery_writes(
        directory: &Path,
        request: &ConsentRevocationRequestV1,
        provision: LocalPrincipalProvisionV1,
        cause: &str,
    ) {
        let (mut host, generation) = composed_host(directory);
        plant_pending_on(&mut host, request, generation);
        closed(host, directory);
        closed(composed_host(directory).0, directory);
        let before = rows_of(directory);
        let (host, generation) = composed_host(directory);
        let refused =
            provision_local_principal_under_profile(host, leased_inputs(generation), provision)
                .await;
        assert!(
            matches!(
                &refused,
                Err(ProfileProvisionErrorV1::Provision(error)) if error.to_string() == cause
            ),
            "{refused:?}"
        );
        release_retired_roots_in(directory);
        assert_eq!(rows_of(directory), before);
        assert_eq!(revoked_in(directory), 0);
        let gateway = composed_gateway(directory).await;
        ok(gateway.shutdown().await);
        drop(gateway);
        assert_eq!(revoked_in(directory), 1);
    }

    #[tokio::test]
    async fn a_store_of_another_principal_is_refused_before_recovery_writes() {
        let recorded = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&recorded);
        let _release = Release(directory.path().to_owned());
        let actor = ok(Ulid::from_string(ACTOR));
        let request = ConsentRevocationRequestV1 {
            timeline: pos_local_erasure_loader::local_principal::local_principal_consent_timeline(),
            subject_id: EntityId::from_ulid(actor),
            grantee_id: EntityId::from_ulid(actor),
            grant_seq: 1,
        };
        let other = ok(provision_document_of(
            "01JC0GATEWAYQ0CA1PR1NC1PA2",
            &DOCUMENT,
        ));
        let cause = crate::local_principal::LocalPrincipalErrorV1::Conflict.to_string();
        refused_before_recovery_writes(directory.path(), &request, other, &cause).await;
    }

    #[tokio::test]
    async fn a_store_of_an_unknown_mode_is_refused_before_recovery_writes() {
        let (directory, request) = installed_with_grant();
        let _release = Release(directory.path().to_owned());
        let provision = ok(provision_document(&DOCUMENT));
        let cause = crate::mode_profile::GatewayModeErrorV1::ModeMismatch.to_string();
        refused_before_recovery_writes(directory.path(), &request, provision, &cause).await;
    }

    #[tokio::test]
    async fn a_registry_that_cannot_be_built_closes_the_store() {
        let (directory, _) = installed_with_grant();
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        let refused = start_profile_gateway(host, leased_inputs(generation), |_| {
            Err(pos_runtime::RuntimeError::UnknownEventType("x".to_owned()))
        })
        .await
        .err();
        assert!(matches!(
            refused,
            Some(ProfileStartupErrorV1::Construction(
                GatewayError::ActionRegistry(_)
            ))
        ));
        reclaim_retained_connections_for_test();
        release_retired_roots_in(directory.path());
        let (reopened, _) = composed_host(directory.path());
        ok(reopened.close());
    }

    #[test]
    fn a_host_that_cannot_take_the_executor_permit_is_closed() {
        let (directory, _) = installed_with_grant();
        let _release = Release(directory.path().to_owned());
        let (mut host, generation) = composed_host(directory.path());
        ok(bind_leased_consent_authority(
            &mut host,
            &leased_consent_authority(generation),
        ));
        let other = leased_consent_authority(generation);
        let refused = crate::executor::StoreExecutor::new_with_erasure_host(
            host,
            ok(other.serving_append_permit()),
        )
        .err();
        assert!(matches!(
            refused,
            Some(pos_core::CoreError::Storage(message)) if message == "erasure host command rejected"
        ));
        reclaim_retained_connections_for_test();
        release_retired_roots_in(directory.path());
        let (reopened, _) = composed_host(directory.path());
        ok(reopened.close());
    }

    #[test]
    fn a_registry_refusal_wins_over_a_bind_refusal_and_closes_the_store_once() {
        let (directory, _) = installed_with_grant();
        let _release = Release(directory.path().to_owned());
        let (mut host, generation) = composed_host(directory.path());
        ok(bind_leased_consent_authority(
            &mut host,
            &leased_consent_authority(generation),
        ));
        let other = leased_consent_authority(generation);
        let permit = ok(other.serving_append_permit());
        let authorization = authorization();
        let refused = build_gateway(host, permit, &other, &authorization, |_| {
            Err(pos_runtime::RuntimeError::UnknownEventType("x".to_owned()))
        })
        .err();
        assert!(matches!(refused, Some(GatewayError::ActionRegistry(_))));
        reclaim_retained_connections_for_test();
        release_retired_roots_in(directory.path());
        let (reopened, _) = composed_host(directory.path());
        ok(reopened.close());
    }

    /// No reopen follows: a refused managed close retains the connection until
    /// the process exits.
    #[tokio::test]
    async fn a_refused_close_after_a_provisioning_that_succeeded_is_reported() {
        let provision = ok(provision_document(&DOCUMENT));
        let directory = phase_one_store(&provision);
        let _release = Release(directory.path().to_owned());
        let (host, generation) = composed_host(directory.path());
        let gateway = started_gateway(host, generation).await;
        ok(provision_over(&gateway, provision).await);
        tamper_with_the_wal(directory.path());
        let closed = close_after(&gateway, Ok(())).await;
        drop(gateway);
        assert!(matches!(
            closed,
            Err(ProfileProvisionErrorV1::Gateway(
                GatewayError::StoreExecutorUnhealthy
            ))
        ));
    }
}
