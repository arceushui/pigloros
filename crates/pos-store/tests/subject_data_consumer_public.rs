#![cfg(any(test, feature = "test-support"))]
//! Public conformance of the test-support subject key destruction over the
//! Memory and `SQLite` adapters.
//!
//! Destruction qualifies no native file binding, owner store or activation.

use std::sync::Arc;

use pos_core::{
    deletion_receipt, EntityId, ErasureContainmentGateV1, EventStore, Hash,
    KeyDestructionOutcomeV1, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapErrorV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1,
    SubjectPrfOutputV1, SubjectRootKeyV1,
};
use pos_store::subject_data_consumer::{
    destroy_subject_key, SubjectDataConsumerErrorV1 as Refusal, SubjectKeyringV1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};
use ulid::Ulid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SUBJECT: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x22; 16]));
const OTHER: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x33; 16]));

/// Distinct, non-repeating bytes for one seed.
fn pattern<const N: usize>(seed: u8) -> [u8; N] {
    let mut next = seed;
    std::array::from_fn(|_| {
        next = next.wrapping_mul(31).wrapping_add(17);
        next
    })
}

/// The public wrap and the test's own copy of the private inputs behind it.
struct SubjectKey {
    wrap: SubjectKeyWrapV1,
    root: [u8; 32],
    prf: [u8; 32],
}

impl SubjectKey {
    fn digest(&self) -> Hash {
        SubjectRootKeyV1::from_bytes(self.root).material_digest()
    }

    fn prf(&self) -> SubjectPrfOutputV1 {
        SubjectPrfOutputV1::from_bytes(self.prf)
    }
}

fn subject_key(
    subject: EntityId,
    epoch: u64,
    seed: u8,
) -> Result<SubjectKey, SubjectKeyWrapErrorV1> {
    let root = pattern(seed);
    let prf = pattern(seed.wrapping_add(1));
    SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: subject,
            epoch,
            rp_id: "localhost".to_owned(),
            credential_id: pattern::<16>(seed.wrapping_add(2)).to_vec(),
            prf_input: pattern(seed.wrapping_add(3)),
            wrap_salt: pattern(seed.wrapping_add(4)),
            subkey_salt: pattern(seed.wrapping_add(5)),
            wrap_nonce: pattern(seed.wrapping_add(6)),
        },
        &SubjectRootKeyV1::from_bytes(root),
        &SubjectPrfOutputV1::from_bytes(prf),
    )
    .map(|wrap| SubjectKey { wrap, root, prf })
}

fn encryption_identity(
    subject: EntityId,
    epoch: u64,
) -> Result<KeyIdentityV1, Box<dyn std::error::Error>> {
    let owner = OwnerIdV1::new(subject_owner_id(subject)?)?;
    Ok(KeyIdentityV1::new(
        owner,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

fn signing(owner: &'static str) -> (SigningKeyMaterial, KeyIdentityV1) {
    let (key, _) = generate_keypair();
    (
        SigningKeyMaterial::new(key),
        KeyIdentityV1::new(owner, KeyRoleV1::TimelineIntegritySigning, 1),
    )
}

/// The owner-process and Gateway signing identities, the subject's epoch 1 and
/// its unlocked keyring, over one bound store.
struct Fixture {
    gateway: SigningKeyMaterial,
    gateway_identity: KeyIdentityV1,
    key: SubjectKey,
    keys: SubjectKeyringV1,
}

fn fixture<S: EventStore>(store: &mut S) -> Result<Fixture, Box<dyn std::error::Error>> {
    fixture_with_role(store, KeyRoleV1::SubjectDataEncryption)
}

/// The fixture with the subject's key registered under `role` instead.
fn fixture_with_role<S: EventStore>(
    store: &mut S,
    role: KeyRoleV1,
) -> Result<Fixture, Box<dyn std::error::Error>> {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let (owner, owner_identity) = signing("piglor-owner");
    let (gateway, gateway_identity) = signing("timeline-owner");
    let key = subject_key(SUBJECT, 1, 0x10)?;
    let mut registry = KeyRegistryStateV1::new();
    for (identity, material) in [(owner_identity, &owner), (gateway_identity, &gateway)] {
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
    }
    let identity = encryption_identity(SUBJECT, 1)?;
    registry.register_key(KeyRegistrationV1::new(
        KeyIdentityV1 { role, ..identity },
        key.digest(),
        None,
    ))?;
    store.save_key_registry(&registry)?;
    let mut keys = SubjectKeyringV1::new(SUBJECT, owner_identity, owner.public_verification_key())?;
    assert_eq!(keys.unlock(key.wrap.clone(), &key.prf()), Ok(identity));
    Ok(Fixture {
        gateway,
        gateway_identity,
        key,
        keys,
    })
}

fn destruction_request(fx: &Fixture, authorization: u8) -> KeyDestructionRequestV1 {
    KeyDestructionRequestV1::new(
        fx.keys.key_identity(1),
        fx.key.digest(),
        Hash::from_bytes([authorization; 32]),
    )
}

/// The keyring still holds the epoch's root: unlocking it again is refused.
fn assert_holds_root(fx: &mut Fixture) {
    assert_eq!(fx.keys.root_material_digest(1), Some(fx.key.digest()));
    assert_eq!(
        fx.keys.unlock(fx.key.wrap.clone(), &fx.key.prf()),
        Err(Refusal::AlreadyUnlocked)
    );
}

/// The keyring dropped the epoch's root: unlocking it again succeeds, which
/// holds the root again.
fn assert_root_dropped(fx: &mut Fixture) {
    assert_eq!(fx.keys.root_material_digest(1), None);
    let identity = fx.keys.key_identity(1);
    assert_eq!(
        fx.keys.unlock(fx.key.wrap.clone(), &fx.key.prf()),
        Ok(identity)
    );
}

fn exercise_pending_destruction<S: EventStore>(store: &mut S) -> TestResult {
    let mut fx = fixture(store)?;
    let request = destruction_request(&fx, 7);

    // A request for another material fingerprint or another owner's key is
    // refused before the pending state, so the root stays unlocked.
    let wrong_material = KeyDestructionRequestV1::new(
        request.identity,
        Hash::from_bytes([8; 32]),
        request.authorization_digest,
    );
    let gateway_key = KeyDestructionRequestV1::new(
        fx.gateway_identity,
        fx.gateway.material_digest(),
        request.authorization_digest,
    );
    let wrong_role = KeyDestructionRequestV1::new(
        KeyIdentityV1 {
            role: KeyRoleV1::ExportRecipientEncryption,
            ..request.identity
        },
        request.expected_material_digest,
        request.authorization_digest,
    );
    for refused_request in [wrong_material, gateway_key, wrong_role] {
        assert_eq!(
            destroy_subject_key(store, &mut fx.keys, refused_request),
            Err(Refusal::DestructionRefused)
        );
    }
    assert_holds_root(&mut fx);
    let registry = store.load_key_registry()?.ok_or("key registry is absent")?;
    assert_eq!(registry.tombstone(request.identity), None);

    // The exact request resumes the pending destruction to its tombstone and
    // drops the root.
    store.begin_key_registry_destruction(request)?;
    assert_holds_root(&mut fx);
    let outcome = destroy_subject_key(store, &mut fx.keys, request)?;
    let KeyDestructionOutcomeV1::Destroyed(tombstone) = outcome else {
        return Err("expected the resumed request to commit the tombstone".into());
    };
    assert_eq!(
        (tombstone.identity, tombstone.deletion_receipt),
        (request.identity, deletion_receipt(&request))
    );
    assert_root_dropped(&mut fx);
    Ok(())
}

#[test]
fn pending_destruction_resumes_to_its_tombstone_in_both_adapters() -> TestResult {
    exercise_pending_destruction(&mut MemoryStore::new())?;
    exercise_pending_destruction(&mut SqliteStore::open_in_memory()?)
}

fn exercise_confirmed_destruction<S: EventStore>(store: &mut S) -> TestResult {
    let mut fx = fixture(store)?;
    let request = destruction_request(&fx, 7);

    let outcome = destroy_subject_key(store, &mut fx.keys, request)?;
    let KeyDestructionOutcomeV1::Destroyed(tombstone) = outcome else {
        return Err("expected the first request to commit the tombstone".into());
    };
    assert_root_dropped(&mut fx);
    // The exact retry is idempotent; a different authorization is refused.
    assert_eq!(
        destroy_subject_key(store, &mut fx.keys, request),
        Ok(KeyDestructionOutcomeV1::AlreadyDestroyed(tombstone))
    );
    let reauthorized = destruction_request(&fx, 6);
    assert_eq!(
        destroy_subject_key(store, &mut fx.keys, reauthorized),
        Err(Refusal::DestructionRefused)
    );
    let registry = store.load_key_registry()?.ok_or("key registry is absent")?;
    assert_eq!(registry.tombstone(request.identity), Some(tombstone));
    Ok(())
}

#[test]
fn confirmed_destruction_retries_idempotently_in_both_adapters() -> TestResult {
    exercise_confirmed_destruction(&mut MemoryStore::new())?;
    exercise_confirmed_destruction(&mut SqliteStore::open_in_memory()?)
}

fn exercise_wrong_role<S: EventStore>(store: &mut S) -> TestResult {
    // The same owner, epoch and root fingerprint under another encryption role.
    let mut fx = fixture_with_role(store, KeyRoleV1::ExportRecipientEncryption)?;
    let request = destruction_request(&fx, 7);
    assert_eq!(
        destroy_subject_key(store, &mut fx.keys, request),
        Err(Refusal::DestructionRefused)
    );
    assert_holds_root(&mut fx);
    Ok(())
}

#[test]
fn another_role_of_the_same_owner_and_epoch_is_refused_in_both_adapters() -> TestResult {
    exercise_wrong_role(&mut MemoryStore::new())?;
    exercise_wrong_role(&mut SqliteStore::open_in_memory()?)
}

#[test]
fn unlock_refusals_leave_the_keyring_locked() -> TestResult {
    let (owner, owner_identity) = signing("piglor-owner");
    let mut keys = SubjectKeyringV1::new(SUBJECT, owner_identity, owner.public_verification_key())?;
    let other = subject_key(OTHER, 1, 0x10)?;
    assert_eq!(
        keys.unlock(other.wrap.clone(), &other.prf()),
        Err(Refusal::WrapSubjectMismatch)
    );
    let own = subject_key(SUBJECT, 1, 0x10)?;
    let wrong_prf = SubjectPrfOutputV1::from_bytes(pattern(0x70));
    assert_eq!(
        keys.unlock(own.wrap.clone(), &wrong_prf),
        Err(Refusal::UnlockFailed)
    );
    assert_eq!(keys.root_material_digest(1), None);

    let identity = keys.key_identity(1);
    assert_eq!(keys.unlock(own.wrap.clone(), &own.prf()), Ok(identity));
    assert_eq!(keys.root_material_digest(1), Some(own.digest()));
    Ok(())
}
