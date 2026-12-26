//! The key-less Local erasure composition over a store the Gateway
//! provisioned (#1450, ADR-136 acceptance test 11): the shared loader's
//! `LocalErasureRecoveryV1` recovers a store that holds a Local erasure
//! request, which the closed composition cannot, from valid credentials
//! only, and refuses missing or invalid ones with typed errors.
#![cfg(target_os = "linux")]

#[path = "../../../crates/pos-local-erasure-loader/tests/support/signing.rs"]
pub mod signing;

#[path = "support/keyless_store.rs"]
pub mod keyless_store;

use ed25519_dalek::Signer as _;
use keyless_store::KeylessStore;
use pos_conformance::{
    draft_execution_profile_bytes_v1, encrypted_key_file_v1, open_key_file_v1,
    sign_erasure_bundle_v1,
};
use pos_core::{ErasureRecoveryLimitsV1, LocalErasureBundleV1};
use pos_local_erasure_loader::{
    LocalErasureLoadErrorV1, LocalErasureOpenErrorV1, LocalErasureRecoveryV1,
};
use pos_runtime::{
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, LocalErasureCompositionErrorV1,
};
use pos_store::trust_policy_registry::{
    DeploymentTrustPolicyRegistryV1, GatewayEpf1TrustRequestV1,
};
use signing::TestResult;

/// Whether `host` reads the state of `store`'s request.
fn reads_request(host: &mut ErasureExecutionHostV1, store: &KeylessStore) -> TestResult<bool> {
    Ok(host.read_sender()?.erasure_state(store.request)?.is_some())
}

/// The closed composition cannot recover the fixture store: a composition
/// that fell back to it would never open a store with a request.
#[test]
fn the_closed_composition_cannot_recover_a_store_that_holds_a_request() -> TestResult {
    let store = KeylessStore::new()?;
    assert!(ErasureExecutionHostV1::open_with_authority(
        store.config(),
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .is_err());
    Ok(())
}

/// Valid credentials recover the store read-write and read-only, and its
/// request's state reads back.
#[test]
fn valid_credentials_recover_the_store_and_its_request() -> TestResult {
    let store = KeylessStore::new()?;
    let source = store.valid_source("valid")?;
    let mut host = LocalErasureRecoveryV1::open_host(store.config(), &source)?;
    assert!(reads_request(&mut host, &store)?);
    drop(host);
    let mut host = LocalErasureRecoveryV1::open_read_only_host(&store.path, &source)?;
    assert!(reads_request(&mut host, &store)?);
    Ok(())
}

/// The loader accepts a bundle that the owner signing tool's library signs with the bundle root
/// key read from its encrypted key file.
#[test]
fn a_bundle_signed_from_an_encrypted_key_file_recovers_the_store() -> TestResult {
    let store = KeylessStore::new()?;
    let passphrase = "fixed test passphrase, not a secret";
    let file = encrypted_key_file_v1(&signing::bundle_root(), passphrase)?;
    let key = open_key_file_v1(file.as_bytes(), &mut |_| Ok(passphrase.to_owned().into()))?;
    let bundle = LocalErasureBundleV1::from_canonical_cbor(&store.bundle)?;
    let signature = sign_erasure_bundle_v1(&bundle, &key)?;
    let source = store.source_with("owner-signed", &store.bundle, &signature)?;
    let mut host = LocalErasureRecoveryV1::open_host(store.config(), &source)?;
    assert!(reads_request(&mut host, &store)?);
    Ok(())
}

/// The loader refuses a bundle whose root the installed trust snapshot revokes, in a successor of
/// the form `trust-snapshot --revoked-key-id` writes.
#[test]
fn a_bundle_whose_root_the_installed_trust_revokes_is_refused() -> TestResult {
    let store = KeylessStore::new()?;
    let mut registry = DeploymentTrustPolicyRegistryV1::open_current(
        &store.deployment.state,
        store.deployment.release_trust(),
    )?;
    let current = registry.current_trust_policy()?;
    let mut successor = current.snapshot().clone();
    successor.epoch += 1;
    successor.previous_snapshot_digest = Some(current.digest());
    successor.revoked_key_ids = vec![signing::BUNDLE_ROOT.to_owned()];
    let message = successor.operator_signature_message_v1()?;
    successor.operator_signature = signing::operator().sign(&message).to_bytes();
    registry.with_admitted_epf1(
        &successor.to_canonical_cbor()?,
        GatewayEpf1TrustRequestV1 {
            exact_epf1: &draft_execution_profile_bytes_v1("deterministic-local-v1")?,
            signing_key_id: signing::UNPREFIXED_ROOT,
            signing_root_version: 1,
        },
        |_| Ok(()),
    )?;
    let source = store.valid_source("revoked")?;
    assert_eq!(
        LocalErasureRecoveryV1::open_host(store.config(), &source).err(),
        Some(LocalErasureOpenErrorV1::Load(
            LocalErasureLoadErrorV1::Composition(LocalErasureCompositionErrorV1::TrustRevoked)
        ))
    );
    Ok(())
}

/// Missing credentials, an invalid bundle and a bundle another root signed
/// are typed refusals, never the closed composition.
#[test]
fn missing_or_invalid_credentials_are_typed_refusals() -> TestResult {
    let store = KeylessStore::new()?;
    assert_eq!(
        LocalErasureRecoveryV1::open_host(store.config(), &store.missing_source()).err(),
        Some(LocalErasureOpenErrorV1::Load(
            LocalErasureLoadErrorV1::CredentialsMissing
        ))
    );
    for source in [
        store.invalid_bundle_source("invalid-bundle")?,
        store.forged_signature_source("forged-signature")?,
    ] {
        assert_eq!(
            LocalErasureRecoveryV1::open_host(store.config(), &source).err(),
            Some(LocalErasureOpenErrorV1::Load(
                LocalErasureLoadErrorV1::Composition(LocalErasureCompositionErrorV1::BundleInvalid)
            ))
        );
    }
    Ok(())
}
