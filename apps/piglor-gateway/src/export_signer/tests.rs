//! The export signing key: registration, loading at startup and its refusals.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use pos_core::{
    EventStore, KeyDestructionRequestV1, KeyRecordV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_local_erasure_loader::GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::sqlite::SqliteStore;
use pos_store::StoreConfig;
use rand::RngExt as _;

use super::{
    local_signing_gateway, provision_export_signer, serve_export_signer, served_export_signer_name,
    ExportSignerErrorV1, ExportSignerV1,
};
use crate::local_erasure_provision::tests::Fixture;
use crate::local_erasure_signing_fixture::TestResult;
use crate::mode_profile::{
    test_bind_vouched, GatewayModeBindingV1, GatewayModeProfileIdV1, GatewayModeStoreLockV1,
    GatewayServeCompositionV1,
};
use crate::startup::{open_recovered_erasure_host, GatewayHostStoreV1};

fn seed() -> [u8; 32] {
    let mut seed = [0; 32];
    rand::rng().fill(&mut seed);
    seed
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// The public key line of `seed` at `epoch`; `cGlnbG9yLWdhdGV3YXk` is the
/// unpadded base64url of `piglor-gateway`, and 11 is `ExportManifestSigning`.
fn line(seed: [u8; 32], epoch: u64) -> String {
    let public_key = SigningKeyMaterial::from_seed(&seed).public_verification_key();
    format!(
        "cGlnbG9yLWdhdGV3YXk/11/{epoch}={}",
        hex(public_key.as_bytes())
    )
}

/// A protected credential directory `name` holding `seed` as the export signer.
fn credentials(fixture: &Fixture, name: &str, seed: &[u8]) -> TestResult<PathBuf> {
    fixture.credentials(name, &[(GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME, seed)])
}

fn registry(fixture: &Fixture) -> TestResult<KeyRegistryStateV1> {
    Ok(SqliteStore::open(&fixture.path)?
        .load_key_registry()?
        .unwrap_or_default())
}

fn active(registry: &KeyRegistryStateV1) -> Option<KeyRecordV1> {
    let owner = OwnerIdV1::from_static("piglor-gateway");
    registry.active_key(&owner, KeyRoleV1::ExportManifestSigning)
}

fn refusal(seed: &[u8; 32], registry: &KeyRegistryStateV1) -> Option<ExportSignerErrorV1> {
    ExportSignerV1::from_registered_seed(seed, registry).err()
}

/// The error of `serve_export_signer` with the credentials of `directory`.
fn startup_refusal(host: &mut ErasureExecutionHostV1, directory: &Path) -> String {
    serve_export_signer(host, false, Some(directory))
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default()
}

/// An erasure host over `store`, attached to its Local mode binding.
fn host(store: StoreConfig) -> TestResult<(ErasureExecutionHostV1, GatewayModeBindingV1)> {
    let mut host = open_recovered_erasure_host(
        store,
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    let composition = GatewayServeCompositionV1 {
        tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        owntracks_owner_key: None,
        fork_admission_socket: None,
        ledger_source: None,
        network_grants: BTreeSet::new(),
        listed_hosts: BTreeSet::new(),
        bundle: None,
    };
    let mode = test_bind_vouched(GatewayModeProfileIdV1::Local, composition, &mut host)?;
    Ok((host, mode))
}

#[test]
fn a_seed_is_registered_once_and_a_new_seed_gets_the_next_epoch() -> TestResult {
    let fixture = Fixture::new(false)?;
    let (first, second) = (seed(), seed());
    let held = credentials(&fixture, "first", &first)?;
    assert_eq!(
        provision_export_signer(&fixture.path, &held)?,
        line(first, 1)
    );
    let registered = active(&registry(&fixture)?);
    assert_eq!(
        provision_export_signer(&fixture.path, &held)?,
        line(first, 1)
    );
    assert_eq!(active(&registry(&fixture)?), registered);

    let replaced = credentials(&fixture, "second", &second)?;
    assert_eq!(
        provision_export_signer(&fixture.path, &replaced)?,
        line(second, 2)
    );
    let after = registry(&fixture)?;
    assert_eq!(active(&after).map(|record| record.identity.epoch), Some(2));
    assert!(matches!(
        refusal(&first, &after),
        Some(ExportSignerErrorV1::Refused(_))
    ));
    // The earlier key is inactive, not destroyed.
    let earlier = registered.ok_or("no first record")?.identity;
    assert!(after.key_record(earlier).is_some());
    assert!(after.tombstone(earlier).is_none());
    // An earlier seed is no new key.
    assert!(provision_export_signer(&fixture.path, &held).is_err());
    Ok(())
}

#[test]
fn the_public_key_line_is_a_ledger_trust_anchor() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = credentials(&fixture, "held", &seed())?;
    let line = provision_export_signer(&fixture.path, &held)?;
    let store = piglor_ledger::Source::Store(PathBuf::from(&fixture.path));
    let refused = |anchor: &str| {
        piglor_ledger::verify_source(&store, Some(anchor), None)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    assert!(!refused(&line).contains("--pubkey"));
    assert!(refused(&line.replace("/11/", "/99/")).contains("--pubkey"));
    Ok(())
}

#[test]
fn provisioning_refuses_without_changing_the_store() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = credentials(&fixture, "held", &seed())?;
    let short = credentials(&fixture, "short", &seed()[..31])?;
    let absent = fixture.directory.path().join("absent.db");
    let absent_path = absent.to_string_lossy().into_owned();
    assert!(provision_export_signer(&absent_path, &held).is_err());
    assert!(!absent.exists());
    assert!(!fixture
        .directory
        .path()
        .join("absent.db.gateway-mode.lock")
        .exists());

    let unbound = fixture.directory.path().join("unbound.db");
    let unbound_path = unbound.to_string_lossy().into_owned();
    drop(SqliteStore::open(&unbound_path)?);
    assert!(provision_export_signer(&unbound_path, &held).is_err());
    assert!(SqliteStore::open(&unbound_path)?
        .load_key_registry()?
        .is_none());

    for refused in [&short, &fixture.directory.path().join("no-credentials")] {
        assert!(provision_export_signer(&fixture.path, refused).is_err());
    }
    let serving = GatewayModeStoreLockV1::shared(&fixture.path)?;
    assert!(provision_export_signer(&fixture.path, &held).is_err());
    drop(serving);
    assert!(active(&registry(&fixture)?).is_none());
    Ok(())
}

#[test]
fn only_the_registered_active_key_loads() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = seed();
    assert_eq!(
        refusal(&held, &KeyRegistryStateV1::default()),
        Some(ExportSignerErrorV1::NotProvisioned)
    );
    provision_export_signer(&fixture.path, &credentials(&fixture, "held", &held)?)?;
    let mut registry = registry(&fixture)?;
    let signer = ExportSignerV1::from_registered_seed(&held, &registry)?;
    let material = SigningKeyMaterial::from_seed(&held);
    assert_eq!(signer.identity().owner_id.as_str(), "piglor-gateway");
    assert_eq!(signer.identity().role, KeyRoleV1::ExportManifestSigning);
    assert_eq!(signer.identity().epoch, 1);
    assert_eq!(
        signer.public_verification_key().as_bytes(),
        material.public_verification_key().as_bytes()
    );
    let other = seed();
    let refused = refusal(&other, &registry).ok_or("another seed loaded")?;
    assert!(matches!(refused, ExportSignerErrorV1::Refused(_)));

    let request = KeyDestructionRequestV1::new(
        signer.identity(),
        material.material_digest(),
        material.material_digest(),
    );
    registry.begin_key_destruction(request)?;
    let pending = refusal(&held, &registry).ok_or("a key being destroyed loaded")?;
    registry.complete_key_destruction(request, pos_core::deletion_receipt(&request))?;
    let destroyed = refusal(&held, &registry).ok_or("a destroyed key loaded")?;
    for error in [refused, pending, destroyed] {
        let text = error.to_string();
        assert!(!text.contains(&hex(&held)) && !text.contains(&hex(&other)));
    }
    Ok(())
}

/// The message an export key signs, written out by hand.
fn signed_message(owner: &str, role: u8, epoch: u64, digest: [u8; 32]) -> TestResult<Vec<u8>> {
    Ok([
        b"pigloros/role-signature/v1".as_slice(),
        &u32::try_from(owner.len())?.to_be_bytes(),
        owner.as_bytes(),
        &[role],
        &epoch.to_be_bytes(),
        b"PiglorOS.GatewayExportManifestSignature.v1\0",
        &digest,
    ]
    .concat())
}

#[test]
fn a_manifest_signature_binds_the_key_identity_and_the_digest() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = seed();
    provision_export_signer(&fixture.path, &credentials(&fixture, "held", &held)?)?;
    let mut registry = registry(&fixture)?;
    let signer = ExportSignerV1::from_registered_seed(&held, &registry)?;
    let signature = signer.sign_export_manifest(&mut registry, [7; 32])?;
    let public_key =
        ed25519_dalek::VerifyingKey::from_bytes(signer.public_verification_key().as_bytes())?;
    let signature = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
    let message = signed_message("piglor-gateway", 11, 1, [7; 32])?;
    public_key.verify_strict(&message, &signature)?;
    for (owner, role, epoch, digest) in [
        ("piglor-gateway", 11, 1, [8; 32]),
        ("piglor-ledger", 11, 1, [7; 32]),
        ("piglor-gateway", 10, 1, [7; 32]),
        ("piglor-gateway", 11, 2, [7; 32]),
    ] {
        let other = signed_message(owner, role, epoch, digest)?;
        assert!(public_key.verify_strict(&other, &signature).is_err());
    }
    Ok(())
}

#[test]
fn a_registry_that_does_not_authorize_the_key_signs_nothing() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = seed();
    provision_export_signer(&fixture.path, &credentials(&fixture, "held", &held)?)?;
    let mut registry = registry(&fixture)?;
    let signer = ExportSignerV1::from_registered_seed(&held, &registry)?;
    assert!(signer
        .sign_export_manifest(&mut KeyRegistryStateV1::default(), [7; 32])
        .is_err());
    let material = SigningKeyMaterial::from_seed(&held);
    let request = KeyDestructionRequestV1::new(
        signer.identity(),
        material.material_digest(),
        material.material_digest(),
    );
    registry.begin_key_destruction(request)?;
    assert!(signer.sign_export_manifest(&mut registry, [7; 32]).is_err());
    Ok(())
}

#[tokio::test]
async fn a_memory_store_gets_a_key_of_its_own() -> TestResult {
    let (mut memory, mode) = host(StoreConfig::Memory)?;
    assert!(serve_export_signer(&mut memory, false, None)?.is_none());
    let signer = serve_export_signer(&mut memory, true, None)?.ok_or("no ephemeral key")?;
    let identity = signer.identity();
    assert_eq!(identity.epoch, 1);
    let registered = memory
        .read_sender()?
        .key_registry()?
        .as_ref()
        .and_then(active)
        .ok_or("the key is not registered")?;
    assert_eq!(registered.identity, identity);
    assert_eq!(
        registered.public_verification_key,
        Some(signer.public_verification_key())
    );
    let signing = (crate::PositiveRegistrationV1::Refused, Some(signer));
    let gateway = local_signing_gateway(memory, None, &mode, signing)?;
    assert_eq!(
        gateway.export_signer().map(ExportSignerV1::identity),
        Some(identity)
    );
    drop(gateway);
    Ok(())
}

#[test]
fn startup_requires_the_registered_credential() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = credentials(&fixture, "held", &seed())?;
    let other = credentials(&fixture, "other", &seed())?;
    let store = || StoreConfig::Sqlite {
        path: fixture.path.clone(),
    };
    let (mut unregistered, _) = host(store())?;
    assert_eq!(
        startup_refusal(&mut unregistered, &held),
        ExportSignerErrorV1::NotProvisioned.to_string()
    );
    drop(unregistered);
    provision_export_signer(&fixture.path, &held)?;

    let (mut registered, _) = host(store())?;
    let loaded = serve_export_signer(&mut registered, false, Some(&held))?;
    assert_eq!(loaded.map(|signer| signer.identity().epoch), Some(1));
    assert!(startup_refusal(&mut registered, &other)
        .starts_with("the export signer credential is not the store's active export signing key"));
    assert_eq!(
        startup_refusal(&mut registered, &fixture.directory.path().join("missing")),
        "the export signer credential is unavailable or invalid"
    );
    Ok(())
}

#[test]
fn a_serve_directory_names_the_credential_it_holds() -> TestResult {
    let fixture = Fixture::new(false)?;
    let held = credentials(&fixture, "held", &seed())?;
    assert_eq!(
        served_export_signer_name(&held),
        Some("pigloros.gateway-export-signer")
    );
    assert_eq!(served_export_signer_name(fixture.directory.path()), None);
    Ok(())
}
