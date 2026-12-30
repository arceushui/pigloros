use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::TrustPolicySnapshotV1;
use pos_core::{
    local_erasure_bundle_signing_message_v1, local_erasure_host_timeline_v1,
    local_erasure_signer_key_id_v1, ErasureInventoryPersistencePortV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, EventStore, GatewayModeBindingErrorV1, KeyIdentityV1, KeyRoleV1,
    LocalErasureBundleSignatureV1, LocalErasureBundleV1, OwnerIdV1, TimelineId,
};
use pos_local_erasure_loader::deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME;
use pos_local_erasure_loader::local_principal::{
    local_principal_authority_timeline, local_principal_consent_timeline, local_principal_grant_id,
    recorded_registry_digest,
};
use pos_runtime::{
    local_erasure_execution_binding_v1, ErasureCoordinatorCompositionV1,
    LocalErasureCompositionErrorV1, LocalErasureCompositionInputsV1, LocalErasureRotationRefusalV1,
    LocalErasureSignerRotationV1, LOCAL_ERASURE_POLICY_REFERENCE_V1,
};
use pos_store::sqlite::SqliteStore;
use pos_store::StoreConfig;

use super::{
    provision_local_erasure, provision_local_erasure_from_credentials,
    LocalErasureProvisionErrorV1, LocalErasureProvisionRequestV1,
    LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
};
use crate::local_erasure_signing_fixture::{
    bundle_root, credential_directory, operator, signer, Deployment, TestResult, BUNDLE_ROOT,
    ROTATED_SEED, SIGNER_OWNER, SIGNER_SEED, UNPREFIXED_ROOT,
};
use crate::local_principal::{provision_on_host, LocalPrincipalProvisionV1};
use crate::mode_profile::{
    bind_test_store, GatewayModeErrorV1, GatewayModeProfileIdV1, GatewayModeStoreLockV1,
};
use crate::startup::{open_recovered_erasure_host, GatewayHostStoreV1};

pub(crate) const PRINCIPAL: &str = "principal_id = \"01JC0GATEWAYQ0CA1PR1NC1PA1\"\n\
    trust_domain = \"local\"\n\
    actor_entity_ids = [\"01JC0GATEWAYQ0CA1ACT0R0000\"]\n\
    operations = [\"timeline.create\"]\n";

fn signer_key_id(seed: [u8; 32]) -> String {
    local_erasure_signer_key_id_v1(&SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

/// A Gateway store bound to a compiled execution mode, with or without its
/// Local Principal.
pub(crate) struct Fixture {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) path: String,
}

impl Fixture {
    /// A store bound to the Local mode.
    pub(crate) fn new(principal: bool) -> TestResult<Self> {
        Self::in_mode(principal, GatewayModeProfileIdV1::Local)
    }

    /// A store bound to the compiled `mode`, as the first `serve` binds it.
    pub(crate) fn in_mode(principal: bool, mode: GatewayModeProfileIdV1) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("gateway.db")
            .to_str()
            .ok_or("temporary path is not UTF-8")?
            .to_owned();
        bind_test_store(&mut SqliteStore::open(&path)?, mode)?;
        if principal {
            let provision = LocalPrincipalProvisionV1::from_toml(PRINCIPAL)?;
            let mut host = open_recovered_erasure_host(
                StoreConfig::Sqlite { path: path.clone() },
                GatewayHostStoreV1::Standard,
                &ErasureCoordinatorCompositionV1::closed(),
            )?;
            provision_on_host(&mut host, &provision)?;
        }
        Ok(Self { directory, path })
    }

    pub(crate) fn request(&self, out: &str) -> LocalErasureProvisionRequestV1 {
        LocalErasureProvisionRequestV1 {
            sqlite_path: self.path.clone(),
            out: self.directory.path().join(out),
            issued_by: BUNDLE_ROOT.to_owned(),
            expiry: 0,
            signer_owner: SIGNER_OWNER.to_owned(),
            signer_epoch: 1,
            rotation: LocalErasureSignerRotationV1::Routine,
        }
    }

    /// A protected credential directory `directory` holding `credentials`.
    pub(crate) fn credentials(
        &self,
        directory: &str,
        credentials: &[(&str, &[u8])],
    ) -> TestResult<PathBuf> {
        credential_directory(&self.directory.path().join(directory), credentials)
    }

    fn store_identity(&self) -> TestResult<Option<pos_core::Hash>> {
        Ok(SqliteStore::open(&self.path)?.erasure_store_identity()?)
    }

    /// The public key the key registry holds for the signer at `epoch`.
    fn registered_signer(&self, epoch: u64) -> TestResult<Option<[u8; 32]>> {
        let identity = KeyIdentityV1::from_parts(
            OwnerIdV1::new(SIGNER_OWNER)?,
            KeyRoleV1::TimelineIntegritySigning,
            epoch,
        );
        Ok(SqliteStore::open(&self.path)?
            .load_key_registry()?
            .and_then(|registry| registry.key_record(identity))
            .and_then(|record| record.public_verification_key)
            .map(|key| *key.as_bytes()))
    }

    fn holds_timeline(&self, timeline: TimelineId) -> TestResult<bool> {
        Ok(SqliteStore::open(&self.path)?
            .erasure_authority_snapshot_with_limits(
                ErasureRecoveryLimitsV1::compiled_maximum(),
                &[],
            )?
            .timeline(timeline)
            .is_some())
    }

    /// Sign `bundle` with the bundle root and compose the Local erasure
    /// root over this store with the binary's executor.
    fn compose(
        &self,
        deployment: &Deployment,
        bundle: &[u8],
    ) -> TestResult<Option<LocalErasureCompositionErrorV1>> {
        let reference = LocalErasureBundleV1::from_canonical_cbor(bundle)?.reference()?;
        let message = local_erasure_bundle_signing_message_v1(reference)?;
        let signature = LocalErasureBundleSignatureV1 {
            bundle: reference,
            admin_signature: bundle_root().sign(&message).to_bytes(),
        }
        .to_canonical_cbor()?;
        let mut store = SqliteStore::open(&self.path)?;
        let registry = recorded_registry_digest(&store)?.ok_or("no Local Principal")?;
        let trust = deployment.trust()?;
        let binding = local_erasure_execution_binding_v1();
        let operator_public_key = operator().verifying_key().to_bytes();
        Ok(ErasureCoordinatorCompositionV1::local(
            &LocalErasureCompositionInputsV1 {
                bundle,
                bundle_signature: &signature,
                trust: &trust,
                operator_public_key,
                authority_registry_digest: ErasureReferenceV1::from_digest(*registry.as_bytes()),
                execution_binding: Some(&binding),
                principal_grant: local_principal_grant_id(),
                authority_timeline: local_principal_authority_timeline(),
                clock: present,
            },
            &mut store,
        )
        .err())
    }
}

const fn present() -> u64 {
    1_800_000_000
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn refusal(result: std::io::Result<Vec<u8>>) -> Option<LocalErasureProvisionErrorV1> {
    result
        .err()
        .and_then(std::io::Error::into_inner)
        .and_then(|inner| inner.downcast::<LocalErasureProvisionErrorV1>().ok())
        .map(|refusal| *refusal)
}

#[test]
fn the_command_line_parses_its_flags_and_defaults() {
    let parsed = LocalErasureProvisionRequestV1::parse(&args(&[
        "/var/lib/pigloros/gateway.db",
        "--out",
        "/tmp/bundle.elb1",
        "--signer-owner",
        "signer",
        "--issued-by",
        "erasure-bundle/root",
    ]));
    assert_eq!(
        parsed,
        Ok(LocalErasureProvisionRequestV1 {
            sqlite_path: "/var/lib/pigloros/gateway.db".to_owned(),
            out: PathBuf::from("/tmp/bundle.elb1"),
            issued_by: "erasure-bundle/root".to_owned(),
            expiry: 0,
            signer_owner: "signer".to_owned(),
            signer_epoch: 1,
            rotation: LocalErasureSignerRotationV1::Routine,
        })
    );
    let explicit = LocalErasureProvisionRequestV1::parse(&args(&[
        "db",
        "--issued-by",
        "erasure-bundle/root",
        "--expiry",
        "1900000000",
        "--signer-owner",
        "signer",
        "--signer-epoch",
        "2",
        "--out",
        "/bundle",
    ]));
    assert_eq!(
        explicit.map(|request| (request.expiry, request.signer_epoch)),
        Ok((1_900_000_000, 2))
    );
    for (value, rotation) in [
        ("routine", Ok(LocalErasureSignerRotationV1::Routine)),
        ("compromise", Ok(LocalErasureSignerRotationV1::Compromise)),
        ("forced", Err(LocalErasureProvisionErrorV1::Usage)),
    ] {
        let parsed = LocalErasureProvisionRequestV1::parse(&args(&[
            "db",
            "--issued-by",
            "erasure-bundle/root",
            "--signer-owner",
            "signer",
            "--out",
            "/bundle",
            "--rotation",
            value,
        ]));
        assert_eq!(parsed.map(|request| request.rotation), rotation, "{value}");
    }
}

#[test]
fn a_malformed_command_line_is_a_usage_error() {
    // Each case changes one thing in a valid command line.
    let valid = [
        "db",
        "--out",
        "/o",
        "--issued-by",
        "r",
        "--signer-owner",
        "s",
    ];
    assert!(LocalErasureProvisionRequestV1::parse(&args(&valid)).is_ok());
    for invalid in [
        args(&[]),
        args(&valid[..1]),
        args(&valid[..2]),
        args(&valid[..5]),
        args(&["db", "--issued-by", "r", "--signer-owner", "s"]),
        args(&["db", "--out", "/o", "--signer-owner", "s"]),
        args(&[
            "db",
            "--out",
            "relative",
            "--issued-by",
            "r",
            "--signer-owner",
            "s",
        ]),
        args(&[
            "--db",
            "--out",
            "/o",
            "--issued-by",
            "r",
            "--signer-owner",
            "s",
        ]),
        args(&[valid.as_slice(), ["--other", "x"].as_slice()].concat()),
        args(&[valid.as_slice(), ["--out", "/p"].as_slice()].concat()),
        args(&[valid.as_slice(), ["--expiry", "-1"].as_slice()].concat()),
        args(&[valid.as_slice(), ["--signer-epoch", "x"].as_slice()].concat()),
    ] {
        assert_eq!(
            LocalErasureProvisionRequestV1::parse(&invalid),
            Err(LocalErasureProvisionErrorV1::Usage),
            "{invalid:?}"
        );
    }
}

#[test]
fn a_provisioned_bundle_signed_by_its_root_composes() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let fixture = Fixture::new(true)?;
    let credentials = fixture.credentials(
        "credentials",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes()),
        ],
    )?;
    let request = fixture.request("bundle.elb1");
    let mut output = Vec::new();
    provision_local_erasure_from_credentials(
        &request,
        &credentials,
        &deployment.state,
        &mut output,
    )?;
    assert_eq!(std::fs::metadata(&request.out)?.mode() & 0o777, 0o600);
    let bytes = std::fs::read(&request.out)?;
    let bundle = LocalErasureBundleV1::from_canonical_cbor(&bytes)?;
    assert_eq!(
        String::from_utf8(output)?,
        format!("signer_key_id {}\n", bundle.signer_key_id)
    );

    let identity = fixture.store_identity()?.ok_or("no store identity")?;
    let store_identity = ErasureReferenceV1::from_digest(*identity.as_bytes());
    let host_timeline = local_erasure_host_timeline_v1(store_identity)?;
    let mut host_timelines = vec![
        local_principal_consent_timeline(),
        host_timeline,
        local_principal_authority_timeline(),
    ];
    host_timelines.sort_unstable();
    let signer_public_key = SigningKey::from_bytes(&SIGNER_SEED)
        .verifying_key()
        .to_bytes();
    assert_eq!(
        bundle.tps1,
        ErasureReferenceV1::from_digest(deployment.trust()?.digest())
    );
    assert_eq!(bundle.store_identity, store_identity);
    assert_eq!(bundle.host_timelines, host_timelines);
    assert_eq!(bundle.policy, LOCAL_ERASURE_POLICY_REFERENCE_V1);
    assert_eq!(
        bundle
            .owners
            .iter()
            .map(|owner| (owner.category, owner.ack_class.as_str()))
            .collect::<Vec<_>>(),
        [
            (0, "artifact-store"),
            (0, "client-cache-signal"),
            (0, "export-recipient"),
            (0, "gateway-revision"),
            (0, "host-record"),
            (0, "managed-report"),
            (0, "timeline-payload"),
            (1, "key-registry"),
            (2, "local-replica"),
            (3, "local-backup-inventory"),
        ]
    );
    assert_eq!(
        bundle.execution_binding,
        local_erasure_execution_binding_v1()
    );
    assert_eq!(bundle.signer_identity.owner_id, SIGNER_OWNER.as_bytes());
    assert_eq!(bundle.signer_identity.epoch, 1);
    assert_eq!(bundle.signer_public_key, signer_public_key);
    assert_eq!(bundle.signer_key_id, signer_key_id(SIGNER_SEED));
    assert_eq!(bundle.issued_by, BUNDLE_ROOT);
    assert_eq!(bundle.expiry, 0);
    assert!(fixture.holds_timeline(host_timeline)?);
    assert_eq!(fixture.registered_signer(1)?, Some(signer_public_key));
    assert_eq!(fixture.compose(&deployment, &bytes)?, None);

    // An exact re-run reuses the identity and the Erasure Host Timeline and
    // emits the same bundle; it never overwrites an existing file.
    let rerun = fixture.request("rerun.elb1");
    provision_local_erasure_from_credentials(
        &rerun,
        &credentials,
        &deployment.state,
        &mut std::io::sink(),
    )?;
    assert_eq!(std::fs::read(&rerun.out)?, bytes);
    assert_eq!(fixture.store_identity()?, Some(identity));
    let mut output = Vec::new();
    let exists = provision_local_erasure_from_credentials(
        &rerun,
        &credentials,
        &deployment.state,
        &mut output,
    )
    .err()
    .ok_or("an existing --out file is refused")?;
    assert_eq!(exists.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(output.is_empty());
    assert_eq!(std::fs::read(&rerun.out)?, bytes);
    Ok(())
}

#[test]
fn an_unwritable_signer_line_fails_and_keeps_the_bundle() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let fixture = Fixture::new(true)?;
    let credentials = fixture.credentials(
        "credentials",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes()),
        ],
    )?;
    let request = fixture.request("bundle.elb1");
    // An empty slice accepts no byte.
    let mut full: &mut [u8] = &mut [];
    let error = provision_local_erasure_from_credentials(
        &request,
        &credentials,
        &deployment.state,
        &mut full,
    )
    .err()
    .ok_or("an unwritable report is an error")?;
    assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
    assert_eq!(
        error.to_string(),
        LocalErasureProvisionErrorV1::Report.to_string()
    );
    let bundle = LocalErasureBundleV1::from_canonical_cbor(&std::fs::read(&request.out)?)?;
    assert_eq!(bundle.signer_key_id, signer_key_id(SIGNER_SEED));
    Ok(())
}

#[test]
fn a_routine_rotation_registers_the_next_signer_epoch() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let trust = deployment.trust()?;
    let fixture = Fixture::new(true)?;
    let first = provision_local_erasure(
        &fixture.request("a"),
        &signer(SIGNER_SEED),
        &trust,
        present(),
    )?;
    let mut rotation = fixture.request("b");
    rotation.signer_epoch = 2;
    let rotated = provision_local_erasure(&rotation, &signer(ROTATED_SEED), &trust, present())?;
    let first = LocalErasureBundleV1::from_canonical_cbor(&first)?;
    let decoded = LocalErasureBundleV1::from_canonical_cbor(&rotated)?;
    assert_eq!(decoded.store_identity, first.store_identity);
    assert_eq!(decoded.host_timelines, first.host_timelines);
    assert_eq!(decoded.owners, first.owners);
    assert_eq!(decoded.signer_identity.epoch, 2);
    assert_eq!(decoded.signer_key_id, signer_key_id(ROTATED_SEED));
    assert_eq!(fixture.compose(&deployment, &rotated)?, None);

    let sibling = Fixture::new(true)?;
    let other = provision_local_erasure(
        &sibling.request("a"),
        &signer(SIGNER_SEED),
        &trust,
        present(),
    )?;
    let other = LocalErasureBundleV1::from_canonical_cbor(&other)?;
    assert_ne!(other.store_identity, first.store_identity);
    assert_ne!(other.host_timelines, first.host_timelines);

    // The registry refuses another key for a registered identity, a lower
    // epoch, and a key already registered under another epoch.
    for (seed, epoch) in [(SIGNER_SEED, 2), (ROTATED_SEED, 1), (SIGNER_SEED, 3)] {
        let mut request = fixture.request("refused");
        request.signer_epoch = epoch;
        assert_eq!(
            refusal(provision_local_erasure(
                &request,
                &signer(seed),
                &trust,
                present()
            )),
            Some(LocalErasureProvisionErrorV1::SignerRefused)
        );
    }
    Ok(())
}

/// Every refusal but the key registry's comes before the first write.
#[test]
fn refusals_before_any_write_leave_the_store_unprovisioned() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let trust = deployment.trust()?;
    let no_principal = Fixture::new(false)?;
    assert_eq!(
        refusal(provision_local_erasure(
            &no_principal.request("o"),
            &signer(SIGNER_SEED),
            &trust,
            present()
        )),
        Some(LocalErasureProvisionErrorV1::PrincipalMissing)
    );
    assert_eq!(no_principal.store_identity()?, None);

    let fixture = Fixture::new(true)?;
    let mut absent_root = fixture.request("o");
    "erasure-bundle/absent".clone_into(&mut absent_root.issued_by);
    let mut unprefixed = fixture.request("o");
    UNPREFIXED_ROOT.clone_into(&mut unprefixed.issued_by);
    let mut epoch_zero = fixture.request("o");
    epoch_zero.signer_epoch = 0;
    let mut long_owner = fixture.request("o");
    long_owner.signer_owner = "o".repeat(129);
    let mut empty_owner = fixture.request("o");
    empty_owner.signer_owner = String::new();
    for (request, expected) in [
        (absent_root, LocalErasureProvisionErrorV1::IssuerUntrusted),
        (unprefixed, LocalErasureProvisionErrorV1::BundleInvalid),
        (epoch_zero, LocalErasureProvisionErrorV1::BundleInvalid),
        (long_owner, LocalErasureProvisionErrorV1::BundleInvalid),
        (empty_owner, LocalErasureProvisionErrorV1::BundleInvalid),
    ] {
        assert_eq!(
            refusal(provision_local_erasure(
                &request,
                &signer(SIGNER_SEED),
                &trust,
                present()
            )),
            Some(expected)
        );
    }
    for (revoked, expected) in [
        (
            BUNDLE_ROOT.to_owned(),
            LocalErasureProvisionErrorV1::IssuerUntrusted,
        ),
        (
            signer_key_id(SIGNER_SEED),
            LocalErasureProvisionErrorV1::SignerRevoked,
        ),
    ] {
        let revoking = Deployment::new(&[revoked.as_str()])?.trust()?;
        assert_eq!(
            refusal(provision_local_erasure(
                &fixture.request("o"),
                &signer(SIGNER_SEED),
                &revoking,
                present()
            )),
            Some(expected)
        );
    }
    assert_eq!(fixture.store_identity()?, None);
    assert_eq!(fixture.registered_signer(1)?, None);
    Ok(())
}

/// An installed TPS1 past its `offline_valid_through` is refused before any
/// write; at that second itself it still provisions.
#[test]
fn an_expired_tps1_is_refused_before_any_write() -> TestResult {
    let trust = Deployment::new(&[])?.trust()?;
    let fixture = Fixture::new(true)?;
    assert_eq!(
        refusal(provision_local_erasure(
            &fixture.request("o"),
            &signer(SIGNER_SEED),
            &trust,
            trust.expiry() + 1
        )),
        Some(LocalErasureProvisionErrorV1::TrustExpired)
    );
    assert_eq!(fixture.store_identity()?, None);
    assert_eq!(fixture.registered_signer(1)?, None);

    provision_local_erasure(
        &fixture.request("o"),
        &signer(SIGNER_SEED),
        &trust,
        trust.expiry(),
    )?;
    assert!(fixture.store_identity()?.is_some());
    Ok(())
}

/// Rewrite the trust state store as one whose installed TPS1 has passed since
/// it was installed; no operator command accepts a passed TPS1.
fn let_the_installed_tps1_pass(deployment: &Deployment) -> TestResult {
    let current = deployment.trust()?;
    let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(current.bytes())?;
    snapshot.epoch += 1;
    snapshot.previous_snapshot_digest = Some(current.digest());
    "2000-01-01T00:00:00Z".clone_into(&mut snapshot.offline_valid_through);
    let message = snapshot.operator_signature_message_v1()?;
    snapshot.operator_signature = operator().sign(&message).to_bytes();
    let bytes = snapshot.to_canonical_cbor()?;
    let digest = blake3::hash(&bytes);
    let store = rusqlite::Connection::open(&deployment.state)?;
    store.execute(
        "UPDATE deployment_trust_state SET epoch = 2, full_digest = ?1, exact_bytes = ?2",
        rusqlite::params![digest.as_bytes(), bytes],
    )?;
    store.execute(
        "UPDATE deployment_trust_audit SET epoch = 2, full_digest = ?1",
        rusqlite::params![digest.as_bytes()],
    )?;
    Ok(())
}

/// The credentialed command checks the installed TPS1 against the wall
/// clock: one whose `offline_valid_through` has passed is refused before
/// any write, and the claimed `--out` is removed.
#[test]
fn the_unit_refuses_a_tps1_the_clock_has_passed() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let_the_installed_tps1_pass(&deployment)?;
    let fixture = Fixture::new(true)?;
    let credentials = fixture.credentials(
        "credentials",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes()),
        ],
    )?;
    let request = fixture.request("o");
    let mut output = Vec::new();
    let error = provision_local_erasure_from_credentials(
        &request,
        &credentials,
        &deployment.state,
        &mut output,
    )
    .err()
    .ok_or("a TPS1 the clock has passed is refused")?;
    assert!(output.is_empty());
    assert_eq!(
        error.to_string(),
        LocalErasureProvisionErrorV1::TrustExpired.to_string()
    );
    assert_eq!(fixture.store_identity()?, None);
    assert_eq!(fixture.registered_signer(1)?, None);
    assert!(!request.out.exists());
    Ok(())
}

#[test]
fn provisioning_is_an_offline_writer() -> TestResult {
    let trust = Deployment::new(&[])?.trust()?;
    let directory = tempfile::tempdir()?;
    let unbound = directory.path().join("unbound.db");
    let mut request = Fixture::new(true)?.request("o");
    request.sqlite_path = unbound.to_str().ok_or("not UTF-8")?.to_owned();
    let unbound_store = |result: std::io::Result<Vec<u8>>| {
        result
            .err()
            .and_then(std::io::Error::into_inner)
            .and_then(|inner| inner.downcast::<GatewayModeErrorV1>().ok())
            .map(|refusal| *refusal)
    };
    assert_eq!(
        unbound_store(provision_local_erasure(
            &request,
            &signer(SIGNER_SEED),
            &trust,
            present()
        )),
        Some(GatewayModeErrorV1::Store(
            GatewayModeBindingErrorV1::Unbound
        ))
    );
    // A missing store is refused before the mode lock is taken or the store
    // opened, so neither a database nor its lock file is created.
    assert!(!unbound.exists());
    assert!(std::fs::read_dir(directory.path())?.next().is_none());
    request.sqlite_path = directory.path().to_str().ok_or("not UTF-8")?.to_owned();
    assert_eq!(
        unbound_store(provision_local_erasure(
            &request,
            &signer(SIGNER_SEED),
            &trust,
            present()
        )),
        Some(GatewayModeErrorV1::Store(
            GatewayModeBindingErrorV1::Unbound
        ))
    );

    let fixture = Fixture::new(true)?;
    let migrating = GatewayModeStoreLockV1::exclusive(&fixture.path)?;
    assert!(provision_local_erasure(
        &fixture.request("o"),
        &signer(SIGNER_SEED),
        &trust,
        present()
    )
    .is_err());
    drop(migrating);
    assert_eq!(fixture.store_identity()?, None);
    Ok(())
}

/// The unit's two credentials, with the Fork-authority custody checks.
#[test]
fn the_unit_reads_exactly_its_two_credentials() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let fixture = Fixture::new(true)?;
    let request = fixture.request("o");
    let release = deployment.release.as_bytes();
    let short_seed = fixture.credentials(
        "short",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, &SIGNER_SEED[..31]),
            (RELEASE_TRUST_CREDENTIAL_NAME, release),
        ],
    )?;
    let mut output = Vec::new();
    let error = provision_local_erasure_from_credentials(
        &request,
        &short_seed,
        &deployment.state,
        &mut output,
    )
    .err()
    .ok_or("a 31-byte seed is refused")?;
    assert!(output.is_empty());
    assert_eq!(
        error.to_string(),
        LocalErasureProvisionErrorV1::SignerCredentialInvalid.to_string()
    );
    let only_signer = fixture.credentials(
        "only-signer",
        &[(LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice())],
    )?;
    let extra = fixture.credentials(
        "extra",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, release),
            ("pigloros.other", b"".as_slice()),
        ],
    )?;
    let bad_release = fixture.credentials(
        "bad-release",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, b"policy_id = 1".as_slice()),
        ],
    )?;
    for directory in [&only_signer, &extra, &bad_release] {
        assert!(provision_local_erasure_from_credentials(
            &request,
            directory,
            &deployment.state,
            &mut std::io::sink()
        )
        .is_err());
    }
    let valid = fixture.credentials(
        "valid",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, release),
        ],
    )?;
    let absent_state = fixture.directory.path().join("absent-trust-state.db");
    assert!(provision_local_erasure_from_credentials(
        &request,
        &valid,
        &absent_state,
        &mut std::io::sink()
    )
    .is_err());
    assert_eq!(fixture.store_identity()?, None);
    assert!(!request.out.exists());
    Ok(())
}

#[test]
fn refusals_have_stable_operator_messages() {
    for (error, fragment) in [
        (
            LocalErasureProvisionErrorV1::Usage,
            "Usage: piglor-gateway provision-local-erasure",
        ),
        (LocalErasureProvisionErrorV1::OutExists, "--out"),
        (
            LocalErasureProvisionErrorV1::SignerCredentialInvalid,
            "32-byte Ed25519 seed",
        ),
        (
            LocalErasureProvisionErrorV1::TrustExpired,
            "TPS1 has expired",
        ),
        (LocalErasureProvisionErrorV1::IssuerUntrusted, "--issued-by"),
        (LocalErasureProvisionErrorV1::SignerRevoked, "revokes"),
        (
            LocalErasureProvisionErrorV1::PrincipalMissing,
            "provision-local-principal",
        ),
        (LocalErasureProvisionErrorV1::Report, "written to --out"),
        (
            LocalErasureProvisionErrorV1::BundleInvalid,
            "erasure-bundle/",
        ),
        (
            LocalErasureProvisionErrorV1::SignerRefused,
            "--signer-epoch",
        ),
    ] {
        assert!(error.to_string().contains(fragment), "{error}");
    }
}

use pos_core::{
    ErasureAcknowledgementProvenanceV1, ErasureAdministrativeResolutionV1,
    ErasureAtomicFreezeResultV1, ErasureAttemptQuotaReservationV1, ErasureAuthorizationDecisionV1,
    ErasureCorrectionProvenanceV1, ErasureDestructionCommandV1, ErasureErrorV1,
    ErasureForkAdmissionInputV1, ErasureForkScopeRequirementV1, ErasureFreezeAdmissionEvidenceV1,
    ErasureFreezeAuthorizationEvidenceV1, ErasureReceiptInputV1, ErasureReceiptV1,
    ErasureRequestInputV1, ErasureRequestV1, ErasureRetryAdmissionV1, ErasureScopeExtensionV1,
    ErasureScopeV1, ErasureStateTransitionV1, ErasureVerifiedTopologyObservationV1, TimelineMeta,
};
use pos_runtime::{
    ErasureAuthorityReadViewV1, ErasureCoordinatorAuthorityV1, ErasureExecutionHostV1,
};

/// A test authority that admits one submission and proves every Timeline
/// unaffected; it refuses every later lifecycle step.
struct SubmissionAuthority;

const REFUSED: ErasureErrorV1 = ErasureErrorV1::PolicyConflict;

impl ErasureCoordinatorAuthorityV1 for SubmissionAuthority {
    fn validate_freeze_authorization_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _admission: &ErasureFreezeAdmissionEvidenceV1,
        _authorization: &ErasureFreezeAuthorizationEvidenceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn validate_scope_extension_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn validate_administrative_resolution_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn validate_attempt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
        _admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn validate_acknowledgement_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn validate_receipt_with_view(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _attempt: &ErasureRetryAdmissionV1,
        _receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn verified_topology_observation(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        manifest_digest: ErasureReferenceV1,
    ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
        Ok(Some(ErasureVerifiedTopologyObservationV1::new(
            manifest_digest,
            Vec::new(),
            view.topology().to_vec(),
        )))
    }

    fn authenticate(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
    ) -> Result<(), ErasureErrorV1> {
        Ok(())
    }

    fn admit_authorization(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _provenance: ErasureReferenceV1,
        _decision: ErasureAuthorizationDecisionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_corrected_submission(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: &ErasureRequestV1,
        _correction: &ErasureCorrectionProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_atomic_freeze(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _requested: &ErasureStateTransitionV1,
    ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_fork_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _extension: &ErasureScopeExtensionV1,
        _input: &ErasureForkAdmissionInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn resolve_fork_child_scope(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _parent: TimelineId,
        _child: &TimelineMeta,
    ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
        Err(REFUSED)
    }

    fn resolve_fork_scope_extension(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _requirement: ErasureForkScopeRequirementV1,
        _input: &ErasureForkAdmissionInputV1,
    ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_administrative_resolution(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _resolution: &ErasureAdministrativeResolutionV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn dispatch_destruction(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _request: ErasureReferenceV1,
        _commands: &[ErasureDestructionCommandV1],
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_attempt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_acknowledgement(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }

    fn admit_receipt(
        &self,
        _view: &dyn ErasureAuthorityReadViewV1,
        _input: &ErasureReceiptInputV1,
    ) -> Result<(), ErasureErrorV1> {
        Err(REFUSED)
    }
}

const fn digest(value: u8) -> ErasureReferenceV1 {
    ErasureReferenceV1::from_digest([value; 32])
}

impl Fixture {
    /// Commit one erasure request into the store through a host composed
    /// with [`SubmissionAuthority`].
    fn commit_request(&self) -> TestResult {
        let composition = ErasureCoordinatorCompositionV1::new(
            std::sync::Arc::new(SubmissionAuthority),
            digest(30),
        )?;
        let mut host = ErasureExecutionHostV1::open_with_authority(
            StoreConfig::Sqlite {
                path: self.path.clone(),
            },
            &composition,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        crate::mode_profile::attach_offline_writer_v1(host.gateway_mode_binding())?;
        let request = ErasureRequestV1::new(ErasureRequestInputV1 {
            request: digest(1),
            subject: digest(2),
            scope: ErasureScopeV1::PrivateSubjectData,
            selectors: vec![digest(3)],
            requester: digest(4),
            authorization: digest(5),
            policy: digest(6),
            request_position: 9,
            horizon_position: 20,
            provenance: digest(7),
        })?;
        host.command_sender()?
            .submit_erasure_request(request.clone(), request.provenance())?;
        Ok(())
    }

    fn request_count(&self) -> TestResult<usize> {
        Ok(SqliteStore::open(&self.path)?
            .erasure_authority_snapshot_with_limits(
                ErasureRecoveryLimitsV1::compiled_maximum(),
                &[],
            )?
            .inventory()
            .request_heads()
            .len())
    }
}

#[test]
fn a_rotation_on_a_store_holding_a_request_needs_no_host() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let trust = deployment.trust()?;
    let fixture = Fixture::new(true)?;
    let first = provision_local_erasure(
        &fixture.request("a"),
        &signer(SIGNER_SEED),
        &trust,
        present(),
    )?;
    let first = LocalErasureBundleV1::from_canonical_cbor(&first)?;
    let host_timeline = local_erasure_host_timeline_v1(first.store_identity)?;
    fixture.commit_request()?;
    assert_eq!(fixture.request_count()?, 1);
    assert!(fixture.holds_timeline(host_timeline)?);

    let mut rotation = fixture.request("b");
    rotation.signer_epoch = 2;
    let rotated = provision_local_erasure(&rotation, &signer(ROTATED_SEED), &trust, present())?;
    let rotated = LocalErasureBundleV1::from_canonical_cbor(&rotated)?;
    assert_eq!(rotated.store_identity, first.store_identity);
    assert_eq!(rotated.host_timelines, first.host_timelines);
    assert_eq!(rotated.signer_identity.epoch, 2);
    assert_eq!(
        fixture.registered_signer(2)?,
        Some(
            SigningKey::from_bytes(&ROTATED_SEED)
                .verifying_key()
                .to_bytes()
        )
    );
    assert_eq!(fixture.request_count()?, 1);
    Ok(())
}

/// A store that holds an erasure request but no Erasure Host Timeline is
/// refused: the closed host that would open it does not serve the store.
#[test]
fn a_store_holding_a_request_without_its_host_timeline_is_refused() -> TestResult {
    let trust = Deployment::new(&[])?.trust()?;
    let fixture = Fixture::new(true)?;
    fixture.commit_request()?;
    let refused =
        crate::startup::erasure_host_failure(pos_core::ErasureHostErrorV1::RecoveryUnavailable)
            .to_string();
    let error = provision_local_erasure(
        &fixture.request("o"),
        &signer(SIGNER_SEED),
        &trust,
        present(),
    )
    .err()
    .ok_or("the closed host refuses a store that holds a request")?;
    assert_eq!(error.to_string(), refused);
    // The refusal comes after the idempotent signer and identity writes.
    let identity = fixture.store_identity()?.ok_or("no store identity")?;
    let public_key = SigningKey::from_bytes(&SIGNER_SEED)
        .verifying_key()
        .to_bytes();
    assert_eq!(fixture.registered_signer(1)?, Some(public_key));
    let host_timeline =
        local_erasure_host_timeline_v1(ErasureReferenceV1::from_digest(*identity.as_bytes()))?;
    assert!(!fixture.holds_timeline(host_timeline)?);
    assert_eq!(fixture.request_count()?, 1);
    // A re-run repeats both writes unchanged and is refused the same way.
    let again = provision_local_erasure(
        &fixture.request("o"),
        &signer(SIGNER_SEED),
        &trust,
        present(),
    )
    .err()
    .ok_or("a re-run is refused the same way")?;
    assert_eq!(again.to_string(), refused);
    assert_eq!(fixture.store_identity()?, Some(identity));
    assert_eq!(fixture.registered_signer(1)?, Some(public_key));
    Ok(())
}

/// A pre-existing `--out` is refused before the store is touched and is
/// left in place.
#[test]
fn an_existing_out_file_is_refused_before_any_store_write() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let fixture = Fixture::new(true)?;
    let credentials = fixture.credentials(
        "credentials",
        &[
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
            (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes()),
        ],
    )?;
    let request = fixture.request("existing.elb1");
    std::fs::write(&request.out, b"operator file")?;
    let error = provision_local_erasure_from_credentials(
        &request,
        &credentials,
        &deployment.state,
        &mut std::io::sink(),
    )
    .err()
    .ok_or("an existing --out file is refused")?;
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        error.to_string(),
        LocalErasureProvisionErrorV1::OutExists.to_string()
    );
    assert_eq!(std::fs::read(&request.out)?, b"operator file");
    assert_eq!(fixture.store_identity()?, None);
    assert_eq!(fixture.registered_signer(1)?, None);

    // A missing directory is the same refusal, with its own error kind.
    let mut orphan = fixture.request("missing");
    orphan.out = orphan.out.join("bundle.elb1");
    let error = provision_local_erasure_from_credentials(
        &orphan,
        &credentials,
        &deployment.state,
        &mut std::io::sink(),
    )
    .err()
    .ok_or("an --out in a missing directory is refused")?;
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        LocalErasureProvisionErrorV1::OutExists.to_string()
    );
    assert_eq!(fixture.store_identity()?, None);
    Ok(())
}

/// A crash after the signer registration and before the identity write
/// leaves a store a full re-run provisions.
#[test]
fn a_run_interrupted_after_the_signer_registration_completes() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let fixture = Fixture::new(true)?;
    let mut store = SqliteStore::open(&fixture.path)?;
    super::register_signer(
        &mut store,
        OwnerIdV1::new(SIGNER_OWNER)?,
        1,
        &signer(SIGNER_SEED),
    )?;
    drop(store);
    assert_eq!(fixture.store_identity()?, None);

    let bundle = provision_local_erasure(
        &fixture.request("o"),
        &signer(SIGNER_SEED),
        &deployment.trust()?,
        present(),
    )?;
    assert!(fixture.store_identity()?.is_some());
    assert_eq!(fixture.compose(&deployment, &bundle)?, None);
    Ok(())
}

#[test]
fn a_new_signer_key_is_registered_only_as_the_tps1_allows() -> TestResult {
    let deployment = Deployment::new(&[])?;
    let trust = deployment.trust()?;
    let fixture = Fixture::new(true)?;
    let first = provision_local_erasure(
        &fixture.request("a"),
        &signer(SIGNER_SEED),
        &trust,
        present(),
    )?;
    // The same key again: the exact same bundle, nothing new registered.
    assert_eq!(
        provision_local_erasure(
            &fixture.request("again"),
            &signer(SIGNER_SEED),
            &trust,
            present()
        )?,
        first
    );
    assert_eq!(fixture.registered_signer(2)?, None);

    // A compromise the installed TPS1 does not reflect registers nothing.
    let mut compromise = fixture.request("b");
    compromise.signer_epoch = 2;
    compromise.rotation = LocalErasureSignerRotationV1::Compromise;
    assert_eq!(
        refusal(provision_local_erasure(
            &compromise,
            &signer(ROTATED_SEED),
            &trust,
            present()
        )),
        Some(LocalErasureProvisionErrorV1::Rotation(
            LocalErasureRotationRefusalV1::NotRevoked
        ))
    );
    assert_eq!(fixture.registered_signer(2)?, None);
    assert_eq!(
        LocalErasureProvisionErrorV1::Rotation(LocalErasureRotationRefusalV1::NotRevoked)
            .to_string(),
        "refused to register a new local erasure signer key: the installed TPS1 does not \
         revoke the old signer's bundle"
    );

    // Once the TPS1 revokes the old signer key, the compromise registers
    // the new one.
    let old_signer = signer_key_id(SIGNER_SEED);
    let revoking = Deployment::new(&[old_signer.as_str()])?;
    let mut revoked = compromise;
    revoked.out = fixture.directory.path().join("c");
    provision_local_erasure(
        &revoked,
        &signer(ROTATED_SEED),
        &revoking.trust()?,
        present(),
    )?;
    assert_eq!(
        fixture.registered_signer(2)?,
        Some(
            SigningKey::from_bytes(&ROTATED_SEED)
                .verifying_key()
                .to_bytes()
        )
    );
    Ok(())
}
