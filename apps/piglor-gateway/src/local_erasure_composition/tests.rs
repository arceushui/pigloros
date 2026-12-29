//! `serve --require-local-erasure` composition, startup sweep and driver
//! task (#1448).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use pos_core::{
    EntityId, ErasureLifecycleV1, ErasureReferenceV1, ErasureScopeV1, LocalErasureBundleV1,
    OwnerIdV1, PrincipalRefV1, WallTime,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_local_erasure_loader::deployment_trust::{
    DeploymentTrustErrorV1, RELEASE_TRUST_CREDENTIAL_NAME,
};
use pos_local_erasure_loader::{
    LocalErasureLoadErrorV1, LocalErasureRecoveryV1, LocalErasureTrustSourceV1,
    LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
    MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES, MAX_WORLD_BODIES_CREDENTIAL_BYTES,
    WORLD_BODIES_CREDENTIAL_NAME,
};
use pos_runtime::{
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, LocalErasureCompositionErrorV1,
    LocalErasureDriverV1, LocalErasureSignerV1, LocalErasureSubmissionV1,
    LocalErasureSubmitErrorV1, LocalErasureSweepV1,
};
use pos_store::trust_policy_registry::TrustPolicyRegistryErrorV1;
use pos_store::StoreConfig;
use ulid::Ulid;

use super::{
    log_wake, open_bound_store, resident_source, show_unfinished, wake_once,
    LocalErasureDriverTaskV1, LocalErasureServeErrorV1, LocalErasureServeInputsV1,
    LocalErasureServeV1, LocalErasureStartV1, LocalErasureStepV1,
};
use crate::authorization::GatewayOperationV1;
use crate::local_erasure_provision::tests::Fixture;
use crate::local_erasure_provision::{
    provision_local_erasure, LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
};
use crate::local_erasure_signing_fixture::{
    bundle_root, signed, signer, Deployment, TestResult, ROTATED_SEED, SIGNER_SEED,
};
use crate::local_fork_authentication::MANAGED_CREDENTIAL_NAMES;
use crate::local_principal::{
    local_gateway, owner_seed::seed_gateway_grants, provision_on_host, LocalPrincipalProvisionV1,
};
use crate::mode_profile::{test_attach_host, test_binding, GatewayModeProfileIdV1};
use crate::startup::{open_recovered_erasure_host, GatewayHostStoreV1};
use crate::telemetry::{
    tests::{capture, series_at},
    TelemetryV1,
};
use crate::world_bodies::{provision_world_bodies_on_host, recorded_world_bodies};
use crate::Gateway;

const PRINCIPAL_ID: &str = "01JC0GATEWAYQ0CA1PR1NC1PA1";
const ACTOR: &str = "01JC0GATEWAYQ0CA1ACT0R0000";
const OTHER_ACTOR: &str = "01JC0GATEWAYQ0CA1ACT0R0001";

/// The provisioning clock: before the fixture TPS1 expires.
const PROVISIONED_AT: u64 = 1_800_000_000;

/// A Gateway store with its Local Principal, provisioned for Local erasure
/// under a signed bundle, and its deployment trust state.
pub(crate) struct World {
    deployment: Deployment,
    pub(crate) fixture: Fixture,
    pub(crate) bundle: Vec<u8>,
    signature: Vec<u8>,
}

impl World {
    /// The Local Principal of the provisioning fixture.
    pub(crate) fn new() -> TestResult<Self> {
        Self::over(Fixture::new(true)?)
    }

    /// Provision Local erasure on `fixture`, which records its Local
    /// Principal, and sign the bundle with the TPS1 bundle root.
    pub(crate) fn over(fixture: Fixture) -> TestResult<Self> {
        let deployment = Deployment::new(&[])?;
        let bundle = provision_local_erasure(
            &fixture.request("bundle.elb1"),
            &signer(SIGNER_SEED),
            &deployment.trust()?,
            PROVISIONED_AT,
        )?;
        let signature = signed(&bundle, &bundle_root())?;
        Ok(Self {
            deployment,
            fixture,
            bundle,
            signature,
        })
    }

    /// A protected credential directory `name` holding the four erasure
    /// credentials, with the signer seed `seed`, and `extra`.
    pub(crate) fn credentials(
        &self,
        name: &str,
        seed: &[u8],
        extra: &[(&str, &[u8])],
    ) -> TestResult<PathBuf> {
        let mut credentials: Vec<(&str, &[u8])> = vec![
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, self.bundle.as_slice()),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                self.signature.as_slice(),
            ),
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, seed),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                self.deployment.release.as_bytes(),
            ),
        ];
        credentials.extend_from_slice(extra);
        self.fixture.credentials(name, &credentials)
    }

    /// A protected credential directory `name` with the signer seed, the
    /// bundle and signature `bundles` and the release anchor `release`.
    fn with_bundle(
        &self,
        name: &str,
        (bundle, signature): (&[u8], &[u8]),
        release: &[u8],
    ) -> TestResult<PathBuf> {
        self.fixture.credentials(
            name,
            &[
                (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, bundle),
                (LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME, signature),
                (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
                (RELEASE_TRUST_CREDENTIAL_NAME, release),
            ],
        )
    }

    /// The credentials that read the bundle, without a signer.
    pub(crate) const fn trust_credentials(&self) -> [(&'static str, &[u8]); 3] {
        [
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, self.bundle.as_slice()),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                self.signature.as_slice(),
            ),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                self.deployment.release.as_bytes(),
            ),
        ]
    }

    /// The trust state store of this world's deployment.
    pub(crate) fn trust_state(&self) -> &Path {
        &self.deployment.state
    }

    /// The serve inputs over this world's store and trust state.
    pub(crate) fn inputs<'a>(&'a self, credentials: &'a Path) -> LocalErasureServeInputsV1<'a> {
        LocalErasureServeInputsV1 {
            sqlite_path: &self.fixture.path,
            credential_directory: credentials,
            trust_state: &self.deployment.state,
            with_fork_authority: false,
        }
    }

    /// Open this world's erasure host with `composition`, attached to the
    /// Local mode the fixture bound.
    pub(crate) fn host(
        &self,
        composition: &ErasureCoordinatorCompositionV1,
    ) -> TestResult<ErasureExecutionHostV1> {
        let host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: self.fixture.path.clone(),
            },
            GatewayHostStoreV1::Standard,
            composition,
        )?;
        Ok(test_attach_host(
            host,
            &test_binding(GatewayModeProfileIdV1::Local, []),
        ))
    }
}

pub(crate) fn principal() -> TestResult<PrincipalRefV1> {
    Ok(PrincipalRefV1::try_new(
        Ulid::from_string(PRINCIPAL_ID)?.to_bytes(),
        "local",
    )?)
}

pub(crate) fn actor() -> TestResult<EntityId> {
    Ok(EntityId::from_ulid(Ulid::from_string(ACTOR)?))
}

pub(crate) fn other_actor() -> TestResult<EntityId> {
    Ok(EntityId::from_ulid(Ulid::from_string(OTHER_ACTOR)?))
}

/// The submission of the fixture actor for private subject data.
fn submission() -> TestResult<LocalErasureSubmissionV1> {
    Ok(LocalErasureSubmissionV1 {
        principal: principal()?,
        actor: actor()?,
        scope: ErasureScopeV1::PrivateSubjectData,
        idempotency_key_digest: ErasureReferenceV1::from_digest([0x11; 32]),
        mode_profile: ErasureReferenceV1::from_digest([0x12; 32]),
        binding_epoch: 1,
    })
}

/// The refusal of a serve with `inputs`, if any.
fn refused(inputs: LocalErasureServeInputsV1<'_>) -> Option<LocalErasureServeErrorV1> {
    LocalErasureServeV1::for_serve(Some(inputs)).err()
}

/// `inputs` for a deployment that also requires the Local Fork authority.
const fn with_fork(inputs: LocalErasureServeInputsV1<'_>) -> LocalErasureServeInputsV1<'_> {
    LocalErasureServeInputsV1 {
        with_fork_authority: true,
        ..inputs
    }
}

/// D1, D2, D17: valid credentials compose the Local erasure authority on
/// `SQLite`; the startup sweep runs once, the production Gateway composes
/// over the host, and the driver starts and stops with it.
#[tokio::test]
async fn valid_credentials_compose_the_local_erasure_authority() -> TestResult {
    let world = World::new()?;
    let credentials = world.credentials("credentials", &SIGNER_SEED, &[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials)))?;
    let mut host = world.host(erasure.composition())?;
    let started = erasure.start(&mut host);
    assert_eq!(started.sweep(), Some(LocalErasureSweepV1::Swept(0)));
    let mode = test_binding(GatewayModeProfileIdV1::Local, []);
    let gateway = local_gateway(host, None, &mode, crate::PositiveRegistrationV1::Refused)?;
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, started);
    let trigger = driver.trigger().ok_or("a Local driver has a trigger")?;
    driver.stop().await;
    assert!(gateway.shutdown().await.is_ok());
    drop(gateway);
    // The stopped driver task and the dropped Gateway's admission hook
    // released the wake: only `trigger` holds it.
    assert_eq!(Arc::strong_count(&trigger.0), 1);
    Ok(())
}

/// D9: without `--require-local-erasure` the Gateway keeps the closed
/// composition, which admits no Local submission, runs no sweep and starts
/// no driver.
#[tokio::test]
async fn without_the_flag_the_composition_stays_closed() -> TestResult {
    let world = World::new()?;
    let erasure = LocalErasureServeV1::for_serve(None)?;
    let mut host = world.host(erasure.composition())?;
    assert_eq!(
        host.command_sender()?
            .submit_local_erasure(&submission()?)
            .err(),
        Some(LocalErasureSubmitErrorV1::Unserved)
    );
    let started = erasure.start(&mut host);
    assert_eq!(started.sweep(), None);
    let gateway = Gateway::new_with_erasure_host(host, None)?;
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, started);
    assert!(driver.trigger().is_none());
    driver.stop().await;
    assert!(gateway.shutdown().await.is_ok());
    drop(gateway);
    Ok(())
}

/// The export signer credential may sit beside the four erasure credentials.
#[test]
fn the_export_signer_credential_may_share_the_serve_directory() -> TestResult {
    let world = World::new()?;
    let seed = [9; 32];
    let beside = world.credentials(
        "beside",
        &SIGNER_SEED,
        &[(
            pos_local_erasure_loader::GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME,
            seed.as_slice(),
        )],
    )?;
    assert_eq!(refused(world.inputs(&beside)), None);
    Ok(())
}

/// The status of the resident keys says how long the bundle holds.
#[test]
fn the_resident_keys_take_the_bundles_expiry() -> TestResult {
    let world = World::new()?;
    let mut bundle = LocalErasureBundleV1::from_canonical_cbor(&world.bundle)?;
    bundle.expiry = 1_900_000_000;
    let inputs = world.inputs(Path::new("/credentials"));
    let source = resident_source(&inputs, &bundle.to_canonical_cbor()?);
    assert_eq!(source.bundle_expiry, 1_900_000_000);
    assert_eq!(source.credential_directory, Path::new("/credentials"));
    assert_eq!(source.second_place, None);
    assert_eq!(resident_source(&inputs, b"no bundle").bundle_expiry, 0);
    Ok(())
}

/// D9: every credential failure refuses startup with its typed,
/// payload-free error.
#[test]
fn each_credential_failure_refuses_startup() -> TestResult {
    let world = World::new()?;
    let missing = world.fixture.directory.path().join("missing");
    assert_eq!(
        refused(world.inputs(&missing)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    let extra = world.credentials(
        "extra",
        &SIGNER_SEED,
        &[("pigloros.extra", b"x".as_slice())],
    )?;
    assert_eq!(
        refused(world.inputs(&extra)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    let unsigned = world.fixture.credentials(
        "unsigned",
        &[
            (
                LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
                world.bundle.as_slice(),
            ),
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                world.deployment.release.as_bytes(),
            ),
        ],
    )?;
    assert_eq!(
        refused(world.inputs(&unsigned)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    // A short seed, and a long one refused without being read.
    let long_seed = [SIGNER_SEED.as_slice(), &[0]].concat();
    for (name, seed) in [
        ("short-seed", &SIGNER_SEED[..31]),
        ("long-seed", long_seed.as_slice()),
    ] {
        let credentials = world.credentials(name, seed, &[])?;
        assert_eq!(
            refused(world.inputs(&credentials)),
            Some(LocalErasureServeErrorV1::SignerCredentialInvalid),
            "{name}"
        );
    }
    let release = world.with_bundle(
        "release",
        (&world.bundle, &world.signature),
        b"policy_id = 1",
    )?;
    assert_eq!(
        refused(world.inputs(&release)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Trust(DeploymentTrustErrorV1::ReleaseTrustInvalid)
        ))
    );
    assert_eq!(
        LocalErasureServeErrorV1::Load(LocalErasureLoadErrorV1::Credentials).to_string(),
        "the local erasure credentials are unavailable or invalid"
    );
    Ok(())
}

/// The bundle and bundle-signature credentials are read up to the 64 KiB
/// ELB1 bound: a bundle at the bound reaches the bundle check, one byte
/// more of either is refused as a credential.
#[test]
fn bundle_credentials_are_bounded_by_the_elb1_record_bound() -> TestResult {
    assert_eq!(MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES, 65_536);
    let world = World::new()?;
    let release = world.deployment.release.as_bytes();
    let at_bound = vec![0x5a; MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES];
    let over_bound = vec![0x5a; MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES + 1];
    let bundle_at_bound = world.with_bundle("at-bound", (&at_bound, &world.signature), release)?;
    assert_eq!(
        refused(world.inputs(&bundle_at_bound)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Composition(LocalErasureCompositionErrorV1::BundleInvalid)
        ))
    );
    let bundle_over = world.with_bundle("bundle-over", (&over_bound, &world.signature), release)?;
    assert_eq!(
        refused(world.inputs(&bundle_over)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    let signature_over =
        world.with_bundle("signature-over", (&world.bundle, &over_bound), release)?;
    assert_eq!(
        refused(world.inputs(&signature_over)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    Ok(())
}

/// D9: trust and store failures refuse startup with their typed errors,
/// and composition never creates a store.
#[test]
fn each_trust_or_store_failure_refuses_startup() -> TestResult {
    let world = World::new()?;
    let valid = world.credentials("valid", &SIGNER_SEED, &[])?;
    let absent_trust = world.fixture.directory.path().join("absent-trust.db");
    assert_eq!(
        refused(LocalErasureServeInputsV1 {
            trust_state: &absent_trust,
            ..world.inputs(&valid)
        }),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Trust(DeploymentTrustErrorV1::TrustState(
                TrustPolicyRegistryErrorV1::MissingState
            ))
        ))
    );
    let path = |name: &str| -> TestResult<String> {
        Ok(world
            .fixture
            .directory
            .path()
            .join(name)
            .to_str()
            .ok_or("temporary path is not UTF-8")?
            .to_owned())
    };
    // A directory, an absent path (left absent) and an unbound store.
    let absent = path("absent.db")?;
    let unbound = path("unbound.db")?;
    drop(pos_store::sqlite::SqliteStore::open(&unbound)?);
    for store in [path("")?, absent.clone(), unbound] {
        assert_eq!(
            refused(LocalErasureServeInputsV1 {
                sqlite_path: &store,
                ..world.inputs(&valid)
            }),
            Some(LocalErasureServeErrorV1::StoreUnavailable),
            "{store}"
        );
    }
    assert!(!Path::new(&absent).exists());
    let unprovisioned = Fixture::new(false)?;
    assert_eq!(
        refused(LocalErasureServeInputsV1 {
            sqlite_path: &unprovisioned.path,
            ..world.inputs(&valid)
        }),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::PrincipalMissing
        ))
    );
    Ok(())
}

/// D9: a bundle the TPS1 root did not sign, or a signer seed the bundle
/// does not pin, refuses startup.
#[test]
fn each_bundle_failure_refuses_startup() -> TestResult {
    let world = World::new()?;
    let foreign_root = signed(&world.bundle, &SigningKey::from_bytes(&[0x63; 32]))?;
    let forged = world.with_bundle(
        "forged",
        (&world.bundle, &foreign_root),
        world.deployment.release.as_bytes(),
    )?;
    assert_eq!(
        refused(world.inputs(&forged)),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Composition(LocalErasureCompositionErrorV1::BundleInvalid)
        ))
    );
    let other_signer = world.credentials("other-signer", &ROTATED_SEED, &[])?;
    assert_eq!(
        refused(world.inputs(&other_signer)),
        Some(LocalErasureServeErrorV1::SignerMismatch)
    );
    Ok(())
}

/// With `--require-local-fork-authority` too, the unit's one directory
/// holds exactly the erasure and the Fork-admission credentials.
#[test]
fn the_erasure_credentials_share_the_directory_with_the_fork_credentials() -> TestResult {
    let world = World::new()?;
    let fork = MANAGED_CREDENTIAL_NAMES.map(|name| (name, b"fork".as_slice()));
    let shared = world.credentials("shared", &SIGNER_SEED, &fork)?;
    assert!(LocalErasureServeV1::for_serve(Some(with_fork(world.inputs(&shared)))).is_ok());
    assert_eq!(
        LocalErasureServeV1::for_serve(Some(world.inputs(&shared))).err(),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    let alone = world.credentials("alone", &SIGNER_SEED, &[])?;
    assert_eq!(
        LocalErasureServeV1::for_serve(Some(with_fork(world.inputs(&alone)))).err(),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::Credentials
        ))
    );
    Ok(())
}

/// A sweep that cannot read its objects is skipped and never fails
/// startup (#1431 Q13).
#[tokio::test]
async fn a_skipped_startup_sweep_does_not_fail_startup() -> TestResult {
    let world = World::new()?;
    // A retained ELO1 row without its evidence makes the sweep's read fail.
    rusqlite::Connection::open(&world.fixture.path)?.execute(
        "INSERT INTO erasure_retained_objects (reference_digest, tag) VALUES (?1, 'ELO1')",
        rusqlite::params![[0x5a_u8; 32].as_slice()],
    )?;
    let credentials = world.credentials("credentials", &SIGNER_SEED, &[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials)))?;
    let mut host = world.host(erasure.composition())?;
    let started = erasure.start(&mut host);
    assert_eq!(started.sweep(), Some(LocalErasureSweepV1::Skipped));
    let mode = test_binding(GatewayModeProfileIdV1::Local, []);
    let gateway = local_gateway(host, None, &mode, crate::PositiveRegistrationV1::Refused)?;
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, started);
    driver.stop().await;
    assert!(gateway.shutdown().await.is_ok());
    drop(gateway);
    Ok(())
}

/// A Local Principal store whose root grant lets the fixture actor request
/// erasure, provisioned for Local erasure.
fn erasure_world() -> TestResult<World> {
    erasure_world_granting(&[
        GatewayOperationV1::CREATE_TIMELINE,
        GatewayOperationV1::REQUEST_ERASURE,
    ])
}

/// A Local Principal store whose root grant covers both fixture actors for
/// `operations`, provisioned for Local erasure.
pub(crate) fn erasure_world_granting(operations: &[GatewayOperationV1]) -> TestResult<World> {
    erasure_world_provisioned(
        &LocalPrincipalProvisionV1::try_new(
            &principal()?,
            [actor()?, other_actor()?],
            operations.iter().copied(),
        )?,
        GatewayModeProfileIdV1::Local,
    )
}

/// A Local Principal store bound to `mode`, provisioned with `provision`,
/// then for Local erasure.
pub(crate) fn erasure_world_provisioned(
    provision: &LocalPrincipalProvisionV1,
    mode: GatewayModeProfileIdV1,
) -> TestResult<World> {
    let fixture = Fixture::in_mode(false, mode)?;
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: fixture.path.clone(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    provision_on_host(&mut host, provision)?;
    drop(host);
    seed_gateway_grants(&fixture.path, provision)?;
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: fixture.path.clone(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    provision_on_host(&mut host, provision)?;
    drop(host);
    World::over(fixture)
}

/// A Gateway over the erasure world's host, composed Local, with the
/// actor's owned root, its request `request` and another actor's request,
/// both submitted through the host seam
/// before the host moved into the executor; the world must outlive it.
struct Submitted {
    _world: World,
    gateway: Gateway,
    started: LocalErasureStartV1,
    request: ErasureReferenceV1,
    /// The second subject's request.
    other: ErasureReferenceV1,
}

fn submitted() -> TestResult<Submitted> {
    let world = erasure_world()?;
    let credentials = world.credentials("credentials", &SIGNER_SEED, &[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials)))?;
    let mut host = world.host(erasure.composition())?;
    host.command_sender()?
        .create_owned_timeline("owned", actor()?)?;
    host.command_sender()?
        .create_owned_timeline("other-owned", other_actor()?)?;
    let request = host
        .command_sender()?
        .submit_local_erasure(&submission()?)
        .map_err(|error| format!("{error:?}"))?
        .state
        .request();
    // A second subject's request beside it.
    let other = host
        .command_sender()?
        .submit_local_erasure(&LocalErasureSubmissionV1 {
            actor: other_actor()?,
            ..submission()?
        })
        .map_err(|error| format!("{error:?}"))?
        .state
        .request();
    let started = erasure.start(&mut host);
    let gateway = Gateway::new_with_erasure_host(host, None)?;
    Ok(Submitted {
        _world: world,
        gateway,
        started,
        request,
        other,
    })
}

/// The lifecycle of `request` as the Gateway's host holds it.
async fn lifecycle(
    gateway: &Gateway,
    request: ErasureReferenceV1,
) -> TestResult<Option<ErasureLifecycleV1>> {
    Ok(gateway
        .store
        .run_on_host(move |host| {
            host.read_sender()
                .and_then(|mut reads| reads.erasure_state(request))
                .ok()
                .flatten()
                .map(|state| state.lifecycle())
        })
        .await
        .map_err(|error| format!("{error:?}"))?
        .flatten())
}

/// Whether `lifecycle` follows a first receipt.
const fn receipted(lifecycle: Option<ErasureLifecycleV1>) -> bool {
    matches!(
        lifecycle,
        Some(ErasureLifecycleV1::Complete | ErasureLifecycleV1::PartialFailure)
    )
}

/// Whether the request exists and has no first receipt yet.
const fn unreceipted(lifecycle: Option<ErasureLifecycleV1>) -> bool {
    lifecycle.is_some() && !receipted(lifecycle)
}

/// The driver's task line names only the deferred count, and only when its
/// state changes.
#[test]
fn a_wake_logs_only_a_changed_driver_state() {
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    for deferred in [0, 2, 1, 0] {
        log_wake(&telemetry, deferred);
    }
    let task_line = "piglor-gateway v=1 event=task task=erasure-driver state=";
    assert_eq!(
        lines.take(),
        [
            format!("{task_line}deferred count=2\n"),
            format!("{task_line}ok count=0\n"),
        ]
    );
}

/// A driver whose key the store does not register.
fn foreign_driver() -> Arc<LocalErasureDriverV1> {
    Arc::new(LocalErasureDriverV1::new(LocalErasureSignerV1::new(
        SigningKeyMaterial::new(SigningKey::from_bytes(&ROTATED_SEED)),
        OwnerIdV1::from_static("foreign-signer"),
        1,
    )))
}

/// When the metrics of these tests are written, in seconds after the epoch.
const WRITTEN_AT: u64 = 1_600;
const UNFINISHED: &str = "piglor_erasures_unfinished";
const OLDEST_AGE: &str = "piglor_erasure_oldest_age_seconds";

/// Wake `driver` once and show in `telemetry` what it left unfinished.
async fn measured_wake(
    telemetry: &TelemetryV1,
    gateway: &Gateway,
    driver: &Arc<LocalErasureDriverV1>,
) -> String {
    let (_, unfinished) = wake_once(&gateway.store, driver).await;
    show_unfinished(telemetry, unfinished);
    series_at(telemetry, WRITTEN_AT)
}

/// Overwrite the stored freeze time of `request` with `record`.
fn set_freeze_record(world: &World, request: ErasureReferenceV1, record: &[u8]) -> TestResult {
    // The resident key records of kind 3 are the freeze times.
    let changed = rusqlite::Connection::open(&world.fixture.path)?.execute(
        "UPDATE resident_records SET record = ?1 WHERE kind = 3 AND record_key = ?2",
        (record, request.digest().as_slice()),
    )?;
    assert_eq!(changed, 1);
    Ok(())
}

/// The stored record of a freeze `seconds` after the epoch.
fn freeze_record(seconds: u64) -> TestResult<Vec<u8>> {
    let mut record = Vec::new();
    ciborium::into_writer(&WallTime::from_micros(seconds * 1_000_000), &mut record)?;
    Ok(record)
}

/// The gauges show what a wake left unfinished: two open requests, then one
/// once the other ends, with the age of the older freeze. A wake that cannot
/// list the requests or read a freeze time keeps what was shown.
#[tokio::test]
async fn the_gauges_show_what_a_wake_left_unfinished() -> TestResult {
    let Submitted {
        _world: world,
        gateway,
        started,
        request,
        other,
    } = submitted()?;
    let telemetry = TelemetryV1::default();
    let foreign = foreign_driver();
    // A wake that could not list the requests leaves both series out.
    show_unfinished(&telemetry, None);
    assert!(!series_at(&telemetry, WRITTEN_AT).contains(UNFINISHED));
    let text = measured_wake(&telemetry, &gateway, &foreign).await;
    assert!(text.contains(&format!("{UNFINISHED} 2\n")), "{text}");
    assert!(!text.contains(OLDEST_AGE), "{text}");

    let (driver, _) = started.started.ok_or("a Local start has a driver")?;
    let driver = Arc::new(driver);
    for freezing_request in [request, other] {
        let freezing = Arc::clone(&driver);
        let frozen = gateway
            .store
            .run_on_host(move |host| freezing.step(host, freezing_request))
            .await
            .map_err(|error| format!("{error:?}"))?;
        assert_eq!(frozen, Some(Ok(LocalErasureStepV1::Frozen)));
    }
    // The second request's freeze is the older one.
    set_freeze_record(&world, request, &freeze_record(1_000)?)?;
    set_freeze_record(&world, other, &freeze_record(400)?)?;
    let shown = measured_wake(&telemetry, &gateway, &foreign).await;
    assert!(shown.contains(&format!("{UNFINISHED} 2\n")), "{shown}");
    assert!(shown.contains(&format!("{OLDEST_AGE} 1200\n")), "{shown}");
    let later = series_at(&telemetry, WRITTEN_AT + 60);
    assert!(later.contains(&format!("{OLDEST_AGE} 1260\n")), "{later}");

    // The older freeze time cannot be read: the younger one is not shown.
    set_freeze_record(&world, other, &[0xff])?;
    assert_eq!(measured_wake(&telemetry, &gateway, &foreign).await, shown);
    set_freeze_record(&world, other, &freeze_record(400)?)?;

    gateway
        .store
        .run_on_host(move |host| driver.drive(host, request).map(drop))
        .await
        .map_err(|error| format!("{error:?}"))?
        .ok_or("the store has a host")??;
    assert!(receipted(lifecycle(&gateway, request).await?));
    // No freeze time of the one left can be read: the count stays too.
    set_freeze_record(&world, other, &[0xff])?;
    assert_eq!(measured_wake(&telemetry, &gateway, &foreign).await, shown);
    set_freeze_record(&world, other, &freeze_record(400)?)?;
    let text = measured_wake(&telemetry, &gateway, &foreign).await;
    assert!(text.contains(&format!("{UNFINISHED} 1\n")), "{text}");
    assert!(text.contains(&format!("{OLDEST_AGE} 1200\n")), "{text}");

    // Neither a wake that cannot list the requests nor a stopped store
    // changes anything.
    assert!(gateway.shutdown().await.is_ok());
    assert_eq!(wake_once(&gateway.store, &foreign).await, (0, None));
    show_unfinished(&telemetry, None);
    assert_eq!(series_at(&telemetry, WRITTEN_AT), text);
    Ok(())
}

/// A partial failure with no automatic retry left is not unfinished. Each
/// request's Timeline payload has no destruction primitive, a permanent
/// negative, so both end in a partial failure that no later wake takes up.
#[tokio::test]
async fn a_partial_failure_with_no_retry_left_is_not_unfinished() -> TestResult {
    let Submitted {
        _world,
        gateway,
        started,
        request,
        other,
    } = submitted()?;
    let telemetry = TelemetryV1::default();
    let text = measured_wake(&telemetry, &gateway, &foreign_driver()).await;
    assert!(text.contains(&format!("{UNFINISHED} 2\n")), "{text}");
    let (driver, _) = started.started.ok_or("a Local start has a driver")?;
    let driver = Arc::new(driver);
    let text = measured_wake(&telemetry, &gateway, &driver).await;
    assert!(text.contains(&format!("{UNFINISHED} 0\n")), "{text}");
    assert!(!text.contains(OLDEST_AGE), "{text}");
    for ended in [request, other] {
        assert_eq!(
            lifecycle(&gateway, ended).await?,
            Some(ErasureLifecycleV1::PartialFailure)
        );
    }
    assert_eq!(
        wake_once(&gateway.store, &driver).await,
        (0, Some((0, None)))
    );
    assert!(gateway.shutdown().await.is_ok());
    Ok(())
}

/// A wake takes one step per store command until none is due, and counts
/// each request whose step failed once. A driver whose key the store does
/// not register authorizes both requests, then fails their freezes: three
/// failed steps over two requests count two. The deployment's driver then
/// takes both to their first receipt with none deferred.
#[tokio::test]
async fn a_wake_counts_each_deferred_request_once() -> TestResult {
    let Submitted {
        _world,
        gateway,
        started,
        request,
        ..
    } = submitted()?;
    let foreign = foreign_driver();
    assert_eq!(wake_once(&gateway.store, &foreign).await.0, 2);
    assert_eq!(
        lifecycle(&gateway, request).await?,
        Some(ErasureLifecycleV1::Authorized)
    );
    let (driver, _) = started.started.ok_or("a Local start has a driver")?;
    let (deferred, unfinished) = wake_once(&gateway.store, &Arc::new(driver)).await;
    assert_eq!((deferred, unfinished), (0, Some((0, None))));
    assert!(receipted(lifecycle(&gateway, request).await?));
    assert!(gateway.shutdown().await.is_ok());
    Ok(())
}

/// D7: a request submitted through the host seam is driven to its first
/// receipt by the driver task's startup run, one step per store command;
/// once the executor stops, the next admission wake ends the task.
#[tokio::test]
async fn the_driver_task_drives_a_submitted_request_end_to_end() -> TestResult {
    let Submitted {
        _world,
        gateway,
        started,
        request,
        ..
    } = submitted()?;
    // A tick far beyond the test: only the startup run and the
    // admission hook wake this driver.
    let mut driver =
        LocalErasureDriverTaskV1::spawn_every(&gateway, started, Duration::from_hours(1));
    let receipt_deadline = tokio::time::Instant::now() + Duration::from_mins(1);
    loop {
        let lifecycle = lifecycle(&gateway, request).await?;
        if receipted(lifecycle) {
            break;
        }
        if tokio::time::Instant::now() > receipt_deadline {
            return Err(format!("the driver left the request {lifecycle:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Once the executor stops, the next wake ends the driver.
    let trigger = driver.trigger().ok_or("a Local driver has a trigger")?;
    assert!(gateway.shutdown().await.is_ok());
    trigger.admitted();
    let (_, task) = driver.running.take().ok_or("a Local driver is running")?;
    let ended = tokio::time::timeout(Duration::from_mins(1), task).await;
    assert!(
        matches!(ended, Ok(Ok(()))),
        "the driver did not end cleanly after its executor stopped: {ended:?}"
    );
    driver.stop().await;
    Ok(())
}

/// The `n`th world body the provisioning tests name.
const fn body_ulid(n: u128) -> Ulid {
    Ulid::from_parts(0, n)
}

/// The `count` world bodies the provisioning tests name.
fn body_ids(count: u128) -> Vec<EntityId> {
    (1..=count)
        .map(|n| EntityId::from_ulid(body_ulid(n)))
        .collect()
}

/// The world bodies document naming [`body_ids`] of `count`.
fn bodies_document(count: u128) -> String {
    let list = (1..=count)
        .map(|n| format!("\"{}\"", body_ulid(n)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("schema_version = 1\nbodies = [{list}]\n")
}

/// Provision the `count` bodies of `world`'s identified store as the
/// command does, from the credential directory `name` holding the world
/// bodies credential and the three key-less trust credentials, and return
/// the bodies recorded afterwards.
fn provision_bodies(world: &World, name: &str, count: u128) -> TestResult<Vec<EntityId>> {
    let text = bodies_document(count);
    let directory = world.fixture.credentials(
        name,
        &[
            (
                LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
                world.bundle.as_slice(),
            ),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                world.signature.as_slice(),
            ),
            (
                RELEASE_TRUST_CREDENTIAL_NAME,
                world.deployment.release.as_bytes(),
            ),
            (WORLD_BODIES_CREDENTIAL_NAME, text.as_bytes()),
        ],
    )?;
    let source = LocalErasureTrustSourceV1 {
        credential_directory: Some(directory),
        trust_state: world.deployment.state.clone(),
    };
    let (mut host, bytes) = LocalErasureRecoveryV1::open_host_with_credential(
        StoreConfig::Sqlite {
            path: world.fixture.path.clone(),
        },
        &source,
        WORLD_BODIES_CREDENTIAL_NAME,
        MAX_WORLD_BODIES_CREDENTIAL_BYTES,
    )?;
    assert_eq!(bytes.as_slice(), text.as_bytes());
    provision_world_bodies_on_host(&mut host, std::str::from_utf8(&bytes)?)?;
    Ok(recorded_world_bodies(&mut host)?)
}

/// Serve `world` again, drive its requests to their first receipt and stop,
/// and return the lifecycle of `request` at the end.
async fn finish_requests(
    world: &World,
    request: ErasureReferenceV1,
) -> TestResult<Option<ErasureLifecycleV1>> {
    let credentials = world.credentials("serve-again", &SIGNER_SEED, &[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials)))?;
    let mut host = world.host(erasure.composition())?;
    let started = erasure.start(&mut host);
    let gateway = Gateway::new_with_erasure_host(host, None)?;
    let (driver, _) = started.started.ok_or("a Local start has a driver")?;
    assert_eq!(wake_once(&gateway.store, &Arc::new(driver)).await.0, 0);
    let finished = lifecycle(&gateway, request).await?;
    gateway.shutdown().await?;
    drop(gateway);
    Ok(finished)
}

/// An identified store provisions its world bodies from the full credential
/// set.
#[test]
fn an_identified_store_provisions_world_bodies_with_every_credential() -> TestResult {
    let world = erasure_world()?;
    assert_eq!(provision_bodies(&world, "bodies-first", 2)?, body_ids(2));
    assert_eq!(provision_bodies(&world, "bodies-second", 3)?, body_ids(3));
    Ok(())
}

/// World bodies re-provision while an erasure request is active, and again
/// once it has its first receipt; the latest record wins each time.
#[tokio::test]
async fn world_bodies_re_provision_while_an_erasure_is_active_and_once_finished() -> TestResult {
    let Submitted {
        _world: world,
        gateway,
        request,
        ..
    } = submitted()?;
    let active = lifecycle(&gateway, request).await?;
    assert!(unreceipted(active), "{active:?}");
    gateway.shutdown().await?;
    drop(gateway);
    assert_eq!(provision_bodies(&world, "bodies-active", 3)?, body_ids(3));
    let finished = finish_requests(&world, request).await?;
    assert!(receipted(finished), "{finished:?}");
    assert_eq!(provision_bodies(&world, "bodies-finished", 2)?, body_ids(2));
    Ok(())
}

#[test]
fn a_newer_database_keeps_its_refusal_at_composition() -> TestResult {
    let directory = tempfile::tempdir()?;
    let database = directory.path().join("gateway.db");
    let path = database.to_str().ok_or("non-UTF-8 path")?;
    drop(pos_store::sqlite::SqliteStore::open(path)?);
    rusqlite::Connection::open(&database)?.execute_batch("PRAGMA user_version = 3")?;
    assert_eq!(
        open_bound_store(path).err(),
        Some(LocalErasureServeErrorV1::Load(
            LocalErasureLoadErrorV1::StoreVersion(pos_core::StoreVersionRefusalV1::Newer {
                found: 3
            })
        ))
    );
    Ok(())
}
