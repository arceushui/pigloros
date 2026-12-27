//! Signed consent Timelines for the verified-read tests.

use std::sync::Arc;

use pos_core::{
    clock::WallTime, CanonicalBytes, ConsentGrantPolicyV1, CoreError, EntityId,
    ErasureContainmentGateV1, Event, EventDraft, EventId, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, KeyRoleV1, Kind, PublicKey, Seq, TimelineEventEnvelopeInputV1,
    TimelineEventEnvelopeV1, TimelineId,
};
use pos_crypto::{
    consent_grant::{
        consent_policy_public_header, consent_purpose_plaintext, ConsentGrantPayloadV1,
        ConsentPurposeCiphertextV1,
    },
    key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial},
    person_record::PersonKeyV1,
    resident::keys::ResidentKeyV1,
    subject_ciphertext::{SubjectCiphertextV1, SubjectCiphertextV2},
    subject_key::{
        SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
        SubjectRootKeyV1, SubjectSubkeyV1,
    },
};
use pos_store::consent_seed::ConsentSeedingStoreV1;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(crate) const OWNER: &str = "piglor-owner";
/// The owner id that signs an ordinary store's grants.
pub(crate) const GATEWAY_WRITER: &str = crate::gateway_signer::GATEWAY_SIGNER_OWNER_ID;

/// One signing identity with its private material, derived from its identity
/// so that every call for one identity yields the same key.
pub(crate) struct Signer {
    pub(crate) identity: KeyIdentityV1,
    material: SigningKeyMaterial,
    #[cfg(target_os = "linux")]
    seed: [u8; 32],
}

pub(crate) fn signer(owner: &'static str, epoch: u64) -> Signer {
    signer_with_role(owner, KeyRoleV1::TimelineIntegritySigning, epoch)
}

pub(crate) fn signer_with_role(owner: &'static str, role: KeyRoleV1, epoch: u64) -> Signer {
    let mut hasher = blake3::Hasher::new_derive_key("pigloros gateway consent fixture signer");
    hasher.update(owner.as_bytes());
    hasher.update(format!("{role:?}").as_bytes());
    hasher.update(&epoch.to_le_bytes());
    let seed: [u8; 32] = hasher.finalize().into();
    Signer {
        identity: KeyIdentityV1::new(owner, role, epoch),
        material: SigningKeyMaterial::new(ed25519_dalek::SigningKey::from_bytes(&seed)),
        #[cfg(target_os = "linux")]
        seed,
    }
}

impl Signer {
    #[cfg(target_os = "linux")]
    /// The Gateway revocation signer of this identity.
    pub(crate) fn revocation_signer(&self) -> pos_runtime::GatewayRevocationSignerV1 {
        let seed = self.seed;
        pos_runtime::GatewayRevocationSignerV1::new(
            self.identity,
            self.material.material_digest(),
            self.public_key(),
            move |registry, envelope, payload| {
                let material =
                    SigningKeyMaterial::new(ed25519_dalek::SigningKey::from_bytes(&seed));
                sign_timeline_event_for_registered_role(registry, &material, envelope, payload)
                    .map_err(|error| CoreError::Storage(error.to_string()))
            },
        )
    }

    pub(crate) const fn public_key(&self) -> PublicKey {
        self.material.public_verification_key()
    }

    pub(crate) const fn registration(&self) -> KeyRegistrationV1 {
        let digest = self.material.material_digest();
        KeyRegistrationV1::new(self.identity, digest, Some(self.public_key()))
    }
}

/// A store holding one consent Timeline and the registry that signed it.
pub(crate) struct Ledger<S> {
    pub(crate) store: S,
    pub(crate) registry: KeyRegistryStateV1,
    pub(crate) timeline: TimelineId,
}

fn registry_of<S: ConsentSeedingStoreV1>(
    store: &S,
    signers: &[&Signer],
) -> TestResult<KeyRegistryStateV1> {
    let mut registry = store.load_key_registry()?.unwrap_or_default();
    for signer in signers {
        registry.register_key_for_fixture(signer.registration())?;
    }
    Ok(registry)
}

fn bind_registry<S: ConsentSeedingStoreV1>(
    store: &mut S,
    registry: &KeyRegistryStateV1,
) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(registry)?;
    Ok(())
}

pub(crate) fn new_ledger<S: ConsentSeedingStoreV1>(
    mut store: S,
    signers: &[&Signer],
) -> TestResult<Ledger<S>> {
    let registry = registry_of(&store, signers)?;
    bind_registry(&mut store, &registry)?;
    let timeline = store.create_timeline("consent")?.id();
    Ok(Ledger {
        store,
        registry,
        timeline,
    })
}

impl<S: ConsentSeedingStoreV1> Ledger<S> {
    /// Append a signed Event; `signer` must be the active identity.
    pub(crate) fn append(
        &mut self,
        signer: &Signer,
        entity: EntityId,
        kind: &str,
        body: Vec<u8>,
    ) -> TestResult<Event> {
        let material = &signer.material;
        let mut sign = |authorized: &mut KeyRegistryStateV1,
                        envelope: &TimelineEventEnvelopeV1,
                        payload: &CanonicalBytes| {
            sign_timeline_event_for_registered_role(authorized, material, envelope, payload)
                .map_err(|error| CoreError::Storage(error.to_string()))
        };
        let draft = EventDraft::new(entity, Kind::new(kind), CanonicalBytes::from_vec(body));
        let event = self.store.seed_timeline_signed_authorized(
            self.timeline,
            &self.registry,
            draft,
            signer.identity,
            signer.material.material_digest(),
            signer.public_key(),
            &mut sign,
        )?;
        Ok(event)
    }

    /// Register `next` as the active identity, retaining earlier keys.
    pub(crate) fn rotate(&mut self, next: &Signer) -> TestResult {
        self.registry
            .register_key_for_fixture(next.registration())?;
        self.store.save_key_registry(&self.registry)?;
        Ok(())
    }
}

/// The clear policy of a grant of `subject` to `grantee` at `grant_seq`.
pub(crate) const fn policy(
    subject: EntityId,
    grantee: EntityId,
    grant_seq: u64,
) -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: subject,
        grantee_id: grantee,
        purpose_digest: [5; 32],
        modalities: 3,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: true,
        retention_days: 30,
        expiry_secs: 0,
        grant_seq,
    }
}

fn seed<const N: usize>(subject_id: EntityId, label: &str) -> [u8; N] {
    let digest = blake3::Hasher::new()
        .update(&subject_id.inner().to_bytes())
        .update(label.as_bytes())
        .finalize();
    std::array::from_fn(|i| digest.as_bytes()[i])
}

fn grant_subkey(subject_id: EntityId) -> TestResult<SubjectSubkeyV1> {
    let root = SubjectRootKeyV1::from_bytes(seed(subject_id, "root"));
    let wrap = SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id,
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: seed::<16>(subject_id, "credential").to_vec(),
            prf_input: seed(subject_id, "prf-input"),
            wrap_salt: seed(subject_id, "wrap-salt"),
            subkey_salt: seed(subject_id, "subkey-salt"),
            wrap_nonce: seed(subject_id, "wrap-nonce"),
        },
        &root,
        &SubjectPrfOutputV1::from_bytes(seed(subject_id, "prf-output")),
    )?;
    Ok(wrap.derive_subkey(&root, SubjectKeyUseV1::Bootstrap)?)
}

fn grant_context(policy: &ConsentGrantPolicyV1) -> TimelineEventEnvelopeInputV1 {
    TimelineEventEnvelopeInputV1 {
        identity: KeyIdentityV1::new(OWNER, KeyRoleV1::TimelineIntegritySigning, 1),
        origin_timeline_id: TimelineId::new(),
        event_id: EventId::new(),
        origin_logical_seq: Seq::from_u64(policy.grant_seq),
        entity_id: policy.subject_id,
        event_type: Kind::new("consent.granted.v1"),
        schema_version: 1,
        wall_time: WallTime::from_micros(1),
        causation_id: None,
        correlation_id: None,
    }
}

fn grant_ciphertext(
    subkey: &SubjectSubkeyV1,
    policy: &ConsentGrantPolicyV1,
) -> TestResult<SubjectCiphertextV1> {
    let purpose = consent_purpose_plaintext("demo")?;
    let header = consent_policy_public_header(policy)?;
    let context = grant_context(policy);
    Ok(SubjectCiphertextV1::encrypt(
        subkey, 1, &context, &header, "purpose", &purpose,
    )?)
}

/// The exact payload of a grant naming `policy` as `writer`'s kind of store
/// records it: under the owner's subject key for [`OWNER`], else under a
/// person key.
pub(crate) fn grant_payload_by(
    writer: &Signer,
    policy: ConsentGrantPolicyV1,
) -> TestResult<Vec<u8>> {
    if writer.identity.owner_id.as_str() == OWNER {
        grant_payload(policy)
    } else {
        person_grant_payload(policy)
    }
}

fn person_grant_payload(policy: ConsentGrantPolicyV1) -> TestResult<Vec<u8>> {
    let subject = policy.subject_id;
    let key = ResidentKeyV1::new(seed(subject, "person-key-id"), seed(subject, "person-key"))?;
    let sealed = SubjectCiphertextV2::encrypt(
        PersonKeyV1 {
            key: &key,
            person: subject,
            epoch: 1,
        },
        SubjectKeyUseV1::Bootstrap,
        &grant_context(&policy),
        &consent_policy_public_header(&policy)?,
        "purpose",
        &consent_purpose_plaintext("demo")?,
    )?;
    let purpose = ConsentPurposeCiphertextV1::Person(sealed);
    let grant = ConsentGrantPayloadV1::new(policy, purpose)?;
    Ok(grant.as_bytes().to_vec())
}

/// The exact payload of an owner signing store's grant naming `policy`.
pub(crate) fn grant_payload(policy: ConsentGrantPolicyV1) -> TestResult<Vec<u8>> {
    let subkey = grant_subkey(policy.subject_id)?;
    let ciphertext = grant_ciphertext(&subkey, &policy)?;
    let purpose = ConsentPurposeCiphertextV1::Owner(ciphertext);
    let grant = ConsentGrantPayloadV1::new(policy, purpose)?;
    Ok(grant.as_bytes().to_vec())
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(crate) enum FenceRow {
    Frozen,
    Malformed,
}

#[cfg(target_os = "linux")]
pub(crate) const FROZEN_ROW: Option<FenceRow> = Some(FenceRow::Frozen);
#[cfg(target_os = "linux")]
pub(crate) const UNREADABLE_ROW: Option<FenceRow> = Some(FenceRow::Malformed);

#[cfg(target_os = "linux")]
/// Plant one B6 fence row for `timeline` on the host's own store connection.
pub(crate) fn plant_fence_row(
    host: &mut pos_runtime::ErasureExecutionHostV1,
    timeline: TimelineId,
    row: Option<FenceRow>,
) -> TestResult {
    let planted = match row {
        Some(FenceRow::Frozen) => host.plant_fence_row_for_test(timeline, 2),
        Some(FenceRow::Malformed) => host.plant_malformed_fence_row_for_test(timeline, 9),
        None => Ok(()),
    };
    planted.map_err(Into::into)
}

#[cfg(target_os = "linux")]
/// Open the host over the store at `path`, freeze `timeline` and plant `row`.
pub(crate) fn open_frozen_host(
    path: String,
    timeline: TimelineId,
    row: Option<FenceRow>,
) -> TestResult<pos_runtime::ErasureExecutionHostV1> {
    let mut host = pos_runtime::ErasureExecutionHostV1::open_verified_empty(
        pos_store::StoreConfig::Sqlite { path },
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    host.freeze_timeline_for_test(timeline);
    plant_fence_row(&mut host, timeline, row)?;
    Ok(host)
}
