#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use pos_core::{
    CanonicalBytes, CoreError, EntityId, EventId, Hash, KeyDestructionRequestV1, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryErrorV1, KeyRegistryStateV1, KeyRoleV1, Kind, Seq, Signature,
    TimelineEventEnvelopeErrorV1, TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1,
    TimelineId, WallTime,
};
use pos_crypto::key_roles::{
    destroy_registered_signing_key, sign_dsse_for_registered_role, sign_for_registered_role,
    verify_for_role, with_registered_encryption_authorization, EncryptionKeyMaterial,
    SigningKeyMaterial,
};
use pos_crypto::signing::public_key_from_verifying_key;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const OWNER: &str = "piglor-gateway";
const SEED: [u8; 32] = [11; 32];

fn identity(epoch: u64) -> KeyIdentityV1 {
    KeyIdentityV1::new(OWNER, KeyRoleV1::ExportManifestSigning, epoch)
}

fn payload(digest: u8) -> CanonicalBytes {
    let mut bytes = b"PiglorOS.GatewayExportManifestSignature.v1\0".to_vec();
    bytes.extend_from_slice(&[digest; 32]);
    CanonicalBytes::from_vec(bytes)
}

/// The role-bound message, built without the code under test.
fn signature_over(
    seed: [u8; 32],
    owner: &str,
    role_code: u8,
    epoch: u64,
    payload: &CanonicalBytes,
) -> Result<Signature, std::num::TryFromIntError> {
    let mut message = b"pigloros/role-signature/v1".to_vec();
    message.extend_from_slice(&u32::try_from(owner.len())?.to_be_bytes());
    message.extend_from_slice(owner.as_bytes());
    message.push(role_code);
    message.extend_from_slice(&epoch.to_be_bytes());
    message.extend_from_slice(payload.as_slice());
    let signature = SigningKey::from_bytes(&seed).sign(&message);
    Ok(Signature::from_bytes(signature.to_bytes()))
}

fn register(
    registry: &mut KeyRegistryStateV1,
    identity: KeyIdentityV1,
    seed: [u8; 32],
) -> Result<SigningKeyMaterial, KeyRegistryErrorV1> {
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key = public_key_from_verifying_key(&signing_key.verifying_key());
    let material = SigningKeyMaterial::new(signing_key);
    registry.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(public_key),
    ))?;
    Ok(material)
}

fn verified(seed: [u8; 32], identity: KeyIdentityV1, signature: &Signature) -> bool {
    let verifying_key = SigningKey::from_bytes(&seed).verifying_key();
    verify_for_role(&verifying_key, identity, &payload(1), signature).is_ok()
}

#[test]
fn the_export_key_signs_the_role_bound_message() -> TestResult {
    let mut registry = KeyRegistryStateV1::new();
    let material = register(&mut registry, identity(1), SEED)?;
    let signature = sign_for_registered_role(&mut registry, &material, identity(1), &payload(1))?;
    assert_eq!(signature, signature_over(SEED, OWNER, 11, 1, &payload(1))?);
    verify_for_role(
        &SigningKey::from_bytes(&SEED).verifying_key(),
        identity(1),
        &payload(1),
        &signature,
    )?;
    Ok(())
}

#[test]
fn a_signature_of_another_role_owner_epoch_payload_or_key_is_refused() -> TestResult {
    let message = payload(1);
    let genuine = signature_over(SEED, OWNER, 11, 1, &message)?;
    assert!(verified(SEED, identity(1), &genuine));
    for forged in [
        signature_over(SEED, OWNER, 10, 1, &message)?,
        signature_over(
            SEED,
            OWNER,
            KeyRoleV1::PluginReleaseSigning.code(),
            1,
            &message,
        )?,
        signature_over(SEED, "piglor-ledger", 11, 1, &message)?,
        signature_over(SEED, OWNER, 11, 2, &message)?,
        signature_over(SEED, OWNER, 11, 1, &payload(2))?,
        signature_over([12; 32], OWNER, 11, 1, &message)?,
    ] {
        assert!(!verified(SEED, identity(1), &forged));
    }
    for claimed in [
        KeyIdentityV1::new(OWNER, KeyRoleV1::PluginReleaseSigning, 1),
        KeyIdentityV1::new("piglor-ledger", KeyRoleV1::ExportManifestSigning, 1),
        identity(2),
        identity(0),
    ] {
        assert!(!verified(SEED, claimed, &genuine), "{claimed:?}");
    }
    assert!(!verified([12; 32], identity(1), &genuine));
    assert!(matches!(
        verify_for_role(
            &SigningKey::from_bytes(&SEED).verifying_key(),
            identity(0),
            &message,
            &signature_over(SEED, OWNER, 11, 0, &message)?,
        ),
        Err(CoreError::SignatureVerificationFailed)
    ));
    Ok(())
}

#[test]
fn the_export_key_is_refused_for_every_other_purpose() -> TestResult {
    let mut registry = KeyRegistryStateV1::new();
    let material = register(&mut registry, identity(1), SEED)?;
    assert_eq!(
        sign_dsse_for_registered_role(
            &mut registry,
            &material,
            identity(1),
            "application/vnd.in-toto+json",
            b"{}".to_vec(),
        ),
        Err(KeyRegistryErrorV1::SigningPurposeMismatch)
    );
    assert_eq!(
        with_registered_encryption_authorization(
            &mut registry,
            &EncryptionKeyMaterial::new(SEED),
            identity(1),
            |_| (),
        ),
        Err(KeyRegistryErrorV1::EncryptionRoleRequired)
    );
    assert_eq!(
        identity(1).validate_historical_decryption(),
        Err(KeyRegistryErrorV1::HistoricalDecryptionRoleRequired)
    );
    let timeline_fields = TimelineEventEnvelopeInputV1 {
        identity: identity(1),
        origin_timeline_id: TimelineId::new(),
        event_id: EventId::new(),
        origin_logical_seq: Seq::from_u64(1),
        entity_id: EntityId::new(),
        event_type: Kind::new("test.event"),
        schema_version: 1,
        wall_time: WallTime::from_micros(1),
        causation_id: None,
        correlation_id: None,
    };
    assert_eq!(
        TimelineEventEnvelopeV1::new(timeline_fields, &payload(1)),
        Err(TimelineEventEnvelopeErrorV1::InvalidIdentity)
    );
    Ok(())
}

#[test]
fn only_the_active_epoch_signs_and_no_other_role_shares_the_key() -> TestResult {
    let mut registry = KeyRegistryStateV1::new();
    let first = register(&mut registry, identity(1), SEED)?;
    let revoker = KeyIdentityV1::new(OWNER, KeyRoleV1::TimelineIntegritySigning, 1);
    assert!(matches!(
        register(&mut registry, revoker, SEED),
        Err(KeyRegistryErrorV1::MaterialReuse)
    ));
    assert_eq!(
        sign_for_registered_role(&mut registry, &first, identity(0), &payload(1)),
        Err(KeyRegistryErrorV1::InvalidEpoch)
    );
    let unregistered = SigningKeyMaterial::from_seed(&[12; 32]);
    assert_eq!(
        sign_for_registered_role(&mut registry, &unregistered, identity(1), &payload(1)),
        Err(KeyRegistryErrorV1::SigningKeyMismatch)
    );
    let old = sign_for_registered_role(&mut registry, &first, identity(1), &payload(1))?;

    let second = register(&mut registry, identity(2), [12; 32])?;
    assert_eq!(
        sign_for_registered_role(&mut registry, &first, identity(1), &payload(1)),
        Err(KeyRegistryErrorV1::InactiveKey)
    );
    assert_eq!(
        sign_for_registered_role(&mut registry, &second, identity(2), &payload(1))?,
        signature_over([12; 32], OWNER, 11, 2, &payload(1))?
    );
    assert!(verified(SEED, identity(1), &old));
    Ok(())
}

#[test]
fn a_destroyed_export_key_signs_nothing_and_its_signatures_still_verify() -> TestResult {
    let mut registry = KeyRegistryStateV1::new();
    let mut material = register(&mut registry, identity(1), SEED)?;
    let signature = sign_for_registered_role(&mut registry, &material, identity(1), &payload(1))?;
    let request = KeyDestructionRequestV1::new(
        identity(1),
        material.material_digest(),
        Hash::from_bytes([9; 32]),
    );
    destroy_registered_signing_key(&mut material, request, &mut registry)?;
    assert_eq!(
        sign_for_registered_role(&mut registry, &material, identity(1), &payload(1)),
        Err(KeyRegistryErrorV1::Destroyed)
    );
    assert!(verified(SEED, identity(1), &signature));
    Ok(())
}

/// The identity point as key and as `R`, with a zero scalar, satisfies the
/// plain Ed25519 equation for every message.
#[test]
fn a_signature_only_plain_verification_accepts_is_refused() -> TestResult {
    let mut point = [0; 32];
    point[0] = 1;
    let weak_key = VerifyingKey::from_bytes(&point)?;
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&point);
    let mut message = b"pigloros/role-signature/v1".to_vec();
    message.extend_from_slice(&u32::try_from(OWNER.len())?.to_be_bytes());
    message.extend_from_slice(OWNER.as_bytes());
    message.push(11);
    message.extend_from_slice(&1_u64.to_be_bytes());
    message.extend_from_slice(payload(1).as_slice());
    weak_key.verify(&message, &ed25519_dalek::Signature::from_bytes(&bytes))?;
    let signature = Signature::from_bytes(bytes);
    assert!(verify_for_role(&weak_key, identity(1), &payload(1), &signature).is_err());
    Ok(())
}
