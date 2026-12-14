#![cfg(any(test, feature = "test-support"))]

use std::sync::{atomic::AtomicU64, Arc};

use pos_conformance::PluginTrustPolicyAnchorV1;
use pos_core::{
    store::{EventStore, SeqRange},
    trusted_clock::ScriptedTrustedWallSourceV1,
    CanonicalBytes, EntityId, ErasureContainmentGateV1, Event, EventDraft, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, OwnerIdV1, TimelineId,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::plugin_manifest::{
    decode_plugin_release_signature_claim_v1, verify_plugin_release_signature_v1,
    PluginReleaseSignatureFixtureV1, VerifiedPluginReleaseSignatureV1,
};
use pos_crypto::plugin_trust::ValidatedPluginManifestProjectionV1;
use pos_crypto::signing::generate_keypair;
use pos_plugin_content::validate_plugin_bundle_content_v1;
use pos_plugin_release::{BundleAddressV1, LocalOciPublisherV1, ReleaseSourceV1};
use pos_store::memory::MemoryStore;
use pos_store::plugin_trust_registry::{
    ActivationEventInputV1, ActiveReleaseV1, AdmittedPluginReleaseReceiptV1,
    CurrentReleaseEvaluationV1, PluginRollbackReceiptV1, PluginTrustLedgerRowV1,
    PluginTrustPolicyRegistryErrorV1, PluginTrustPolicyRegistryV1, PolicyAdvanceOutcomeV1,
    RetainedPolicyStateV1, RetainedReleaseDecisionV1, TrustEvaluationPointV1, TrustedUtcSecondV1,
};

use super::encoding::{Material, Policy, Revocations, Spec, FAR_FUTURE, OTHER_OWNER, OWNER, SCOPE};
use super::release::{address_of, closure, make_draft, FixtureContent, PrivateRoot, Shape};
use super::spy_registry::SpyRegistry;
use super::BoxResult;
use crate::{
    install_plugin_release_v1, publish_plugin_release_v1, rollback_plugin_release_v1,
    sign_plugin_release_v1, InstalledPluginReleaseV1, PluginInstallRequestV1,
    PluginReleaseInstallErrorV1, PluginReleaseRollbackErrorV1, PluginRollbackRequestV1,
    PublishedPluginReleaseV1, RolledBackPluginReleaseV1,
};

pub type Installed = Result<InstalledPluginReleaseV1, PluginReleaseInstallErrorV1>;
pub type RolledBack = Result<RolledBackPluginReleaseV1, PluginReleaseRollbackErrorV1>;
pub type WallSource = ScriptedTrustedWallSourceV1;
pub type Registry<T> = Result<T, PluginTrustPolicyRegistryErrorV1>;

pub const EXPIRED_UTC_OFFSET: i64 = 10;
pub const NOT_YET_VALID_UTC_OFFSET: i64 = -11;

/// # Errors
/// Returns the conversion error for a negative second.
pub fn wall(utc: i64) -> BoxResult<WallSource> {
    Ok(ScriptedTrustedWallSourceV1::from_micros([u64::try_from(
        utc,
    )? * 1_000_000]))
}

/// # Errors
/// Returns the scripted wall or trusted time error.
pub fn trusted_utc(utc: i64) -> BoxResult<TrustedUtcSecondV1> {
    Ok(TrustedUtcSecondV1::from_source(&mut wall(utc)?)?)
}

#[must_use]
pub fn activation(timeline: TimelineId, tag: u8) -> ActivationEventInputV1 {
    ActivationEventInputV1 {
        timeline,
        draft: EventDraft::new(
            EntityId::new(),
            Kind::new("plugin.activation.v1"),
            CanonicalBytes::from_vec(vec![tag]),
        ),
    }
}

#[must_use]
pub const fn key_bytes(material: &SigningKeyMaterial) -> [u8; 32] {
    *material.public_verification_key().as_bytes()
}

/// # Errors
/// Returns the owner identifier or key registration error.
pub fn register(
    keys: &mut KeyRegistryStateV1,
    owner: &str,
    epoch: u64,
) -> BoxResult<SigningKeyMaterial> {
    let material = generate_key();
    register_key(keys, owner, epoch, &material)?;
    Ok(material)
}

#[must_use]
pub fn generate_key() -> SigningKeyMaterial {
    let (signing_key, _verifying_key) = generate_keypair();
    SigningKeyMaterial::new(signing_key)
}

/// # Errors
/// Returns the owner identifier or key registration error.
pub fn register_key(
    keys: &mut KeyRegistryStateV1,
    owner: &str,
    epoch: u64,
    material: &SigningKeyMaterial,
) -> BoxResult<()> {
    keys.register_key(KeyRegistrationV1::new(
        KeyIdentityV1::new(
            OwnerIdV1::new(owner)?,
            KeyRoleV1::PluginReleaseSigning,
            epoch,
        ),
        material.material_digest(),
        Some(material.public_verification_key()),
    ))?;
    Ok(())
}

fn publish_signed(
    keys: &mut KeyRegistryStateV1,
    signer: &SigningKeyMaterial,
    store: &LocalOciPublisherV1,
    shape: Shape,
) -> BoxResult<PublishedPluginReleaseV1> {
    let content = FixtureContent::new(shape.component);
    let draft = make_draft(shape, &content)?;
    let published = publish_plugin_release_v1(keys, signer, shape.epoch, &draft, store)?;
    Ok(published)
}

fn next_epoch(spec: &Spec) -> Spec {
    let mut next = spec.clone();
    next.adopted.push(Revocations {
        epochs: spec.revoked_epochs.clone(),
        artifacts: spec.revoked_artifacts.clone(),
        tick: spec.record_tick,
    });
    next
}

#[derive(Clone)]
pub struct Config {
    pub plugin_id: &'static str,
    pub owner: &'static str,
    pub listed_key: Option<[u8; 32]>,
    pub extra_plugin_ids: &'static [&'static str],
    pub provision: bool,
    pub second_epoch_key: bool,
    pub clock: Option<Arc<AtomicU64>>,
    pub tps1_valid_through: &'static str,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            plugin_id: Shape::first().plugin_id,
            owner: OWNER,
            listed_key: None,
            extra_plugin_ids: &[],
            provision: true,
            second_epoch_key: false,
            clock: None,
            tps1_valid_through: FAR_FUTURE,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub policy: RetainedPolicyStateV1,
    pub ledger: Vec<PluginTrustLedgerRowV1>,
    pub decisions: Vec<Option<RetainedReleaseDecisionV1>>,
    pub active: Option<ActiveReleaseV1>,
    pub events: Vec<Event>,
}

pub struct World {
    pub root: PrivateRoot,
    pub store: LocalOciPublisherV1,
    pub keys: KeyRegistryStateV1,
    pub publisher: SigningKeyMaterial,
    pub other: SigningKeyMaterial,
    pub second: Option<SigningKeyMaterial>,
    pub policy: Policy,
    pub anchor: PluginTrustPolicyAnchorV1,
    pub registry: SpyRegistry,
    pub timeline: TimelineId,
    pub spec: Spec,
    pub previous: Option<[u8; 32]>,
}

impl World {
    /// # Errors
    /// Returns the fixture construction or registry error.
    pub fn new() -> BoxResult<Self> {
        Self::with_config(Config::default())
    }

    /// # Errors
    /// Returns the fixture construction or registry error.
    pub fn build(listed: Option<[u8; 32]>, provision: bool) -> BoxResult<Self> {
        Self::with_config(Config {
            listed_key: listed,
            provision,
            ..Config::default()
        })
    }

    /// # Errors
    /// Returns the fixture construction or registry error.
    pub fn with_clock(clock: Arc<AtomicU64>) -> BoxResult<Self> {
        Self::with_config(Config {
            clock: Some(clock),
            ..Config::default()
        })
    }

    /// # Errors
    /// Returns the fixture construction or registry error.
    pub fn with_config(config: Config) -> BoxResult<Self> {
        let root = PrivateRoot::new()?;
        let store = root.store()?;
        let mut keys = KeyRegistryStateV1::new();
        let publisher = register(&mut keys, config.owner, 1)?;
        let other = register(&mut keys, OTHER_OWNER, 1)?;
        let second = config.second_epoch_key.then(generate_key);
        let policy = Policy {
            other: key_bytes(&other),
            publisher_one: config.listed_key.unwrap_or_else(|| key_bytes(&publisher)),
            publisher_two: second.as_ref().map(key_bytes),
            plugin_id: config.plugin_id,
            extra_plugin_ids: config.extra_plugin_ids,
            owner: config.owner,
            tps1_valid_through: config.tps1_valid_through,
        };
        let (anchor, genesis_tps1) = policy.anchor()?;
        let mut memory = MemoryStore::new();
        memory.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = memory.create_timeline("plugin-activation")?.id();
        let mut registry = SpyRegistry::new(memory);
        if let Some(clock) = config.clock {
            registry = SpyRegistry::with_clock(registry.store, clock);
        }
        if config.provision {
            registry.provision(&anchor, &genesis_tps1)?;
        }
        Ok(Self {
            root,
            store,
            keys,
            publisher,
            other,
            second,
            policy,
            anchor,
            registry,
            timeline,
            spec: Spec::default(),
            previous: None,
        })
    }

    #[must_use]
    pub const fn first_shape(&self) -> Shape {
        Shape {
            plugin_id: self.policy.plugin_id,
            owner: self.policy.owner,
            ..Shape::first()
        }
    }

    /// # Errors
    /// Returns the draft or publication error.
    pub fn publish(&mut self, shape: Shape) -> BoxResult<PublishedPluginReleaseV1> {
        publish_signed(&mut self.keys, &self.publisher, &self.store, shape)
    }

    /// # Errors
    /// Returns the draft or publication error.
    pub fn publish_with_content(
        &mut self,
        shape: Shape,
        content: &FixtureContent,
    ) -> BoxResult<PublishedPluginReleaseV1> {
        let draft = make_draft(shape, content)?;
        Ok(publish_plugin_release_v1(
            &mut self.keys,
            &self.publisher,
            shape.epoch,
            &draft,
            &self.store,
        )?)
    }

    /// # Errors
    /// Returns the draft or publication error.
    pub fn publish_with(
        &mut self,
        signer: &SigningKeyMaterial,
        shape: Shape,
    ) -> BoxResult<PublishedPluginReleaseV1> {
        publish_signed(&mut self.keys, signer, &self.store, shape)
    }

    /// # Errors
    /// Returns an error when the world has no epoch-2 key, or the registration error.
    pub fn register_second_epoch(&mut self) -> BoxResult<()> {
        let second = self.second.as_ref().ok_or("no epoch-2 key")?;
        register_key(&mut self.keys, self.policy.owner, 2, second)
    }

    /// # Errors
    /// Returns an error when the world has no epoch-2 key, or the draft or publication error.
    pub fn publish_second_epoch(&mut self, shape: Shape) -> BoxResult<PublishedPluginReleaseV1> {
        let second = self.second.as_ref().ok_or("no epoch-2 key")?;
        publish_signed(&mut self.keys, second, &self.store, shape)
    }

    /// # Errors
    /// Returns the draft, closure, or store error.
    pub fn publish_raw(&self, pmf1: &[u8], component: &[u8]) -> BoxResult<BundleAddressV1> {
        let content = FixtureContent::new(Shape::first().component);
        let bundle = closure(&make_draft(Shape::first(), &content)?, pmf1, component)?;
        Ok(address_of(self.store.publish(&bundle)?))
    }

    /// # Errors
    /// Returns the draft, signing-envelope, closure, or store error.
    pub fn publish_with_signature(
        &self,
        shape: Shape,
        signature: [u8; 64],
    ) -> BoxResult<BundleAddressV1> {
        let content = FixtureContent::new(shape.component);
        let draft = make_draft(shape, &content)?;
        let pmf1 = draft.unsigned()?.with_signature(shape.epoch, signature)?;
        let bundle = closure(&draft, &pmf1, shape.component)?;
        Ok(address_of(self.store.publish(&bundle)?))
    }

    /// # Errors
    /// Returns the draft or signing error.
    pub fn other_owner_signature(&mut self) -> BoxResult<[u8; 64]> {
        let shape = Shape {
            owner: OTHER_OWNER,
            ..self.first_shape()
        };
        let signature = sign_plugin_release_v1(
            &mut self.keys,
            &self.other,
            1,
            &make_draft(shape, &FixtureContent::new(shape.component))?,
        )?;
        Ok(*signature.signature())
    }

    /// # Errors
    /// Returns the fixture construction or trust verification error.
    pub fn material(&self) -> BoxResult<Material> {
        self.policy.material_chained(&self.spec, self.previous)
    }

    /// # Errors
    /// Returns the fixture construction or trust verification error.
    pub fn expired_material(&self) -> BoxResult<Material> {
        self.shifted_material(EXPIRED_UTC_OFFSET)
    }

    /// # Errors
    /// Returns the fixture construction or trust verification error.
    pub fn not_yet_valid_material(&self) -> BoxResult<Material> {
        self.shifted_material(NOT_YET_VALID_UTC_OFFSET)
    }

    fn shifted_material(&self, utc_offset: i64) -> BoxResult<Material> {
        let spec = Spec {
            utc_offset,
            ..self.spec.clone()
        };
        self.policy.material_chained(&spec, self.previous)
    }

    /// # Errors
    /// Returns the fixture construction or trust verification error.
    pub fn key_revoked_material(&self, epochs: &[u64]) -> BoxResult<Material> {
        let spec = self.revoking_keys(epochs);
        self.policy.material_chained(&spec, self.previous)
    }

    /// # Errors
    /// Returns the fixture construction or trust verification error.
    pub fn artifact_revoked_material(&self, digests: &[[u8; 32]]) -> BoxResult<Material> {
        let spec = self.revoking_artifacts(digests);
        self.policy.material_chained(&spec, self.previous)
    }

    fn revoking_keys(&self, epochs: &[u64]) -> Spec {
        let mut spec = self.spec.clone();
        spec.revoked_epochs.extend_from_slice(epochs);
        spec
    }

    fn revoking_artifacts(&self, digests: &[[u8; 32]]) -> Spec {
        let mut spec = self.spec.clone();
        spec.revoked_artifacts.extend_from_slice(digests);
        spec
    }

    /// # Errors
    /// Returns the installer's typed refusal.
    pub fn install_with(
        &mut self,
        address: &BundleAddressV1,
        material: &Material,
        wall: &mut WallSource,
        tag: u8,
    ) -> Installed {
        install_plugin_release_v1(
            &self.store,
            address,
            &mut self.registry,
            wall,
            PluginInstallRequestV1 {
                anchor: &self.anchor,
                tps1_bytes: &material.tps1,
                evidence: &material.evidence,
                activation: activation(self.timeline, tag),
            },
        )
    }

    /// # Errors
    /// Returns the fixture construction error; the install result is the value.
    pub fn install(&mut self, address: &BundleAddressV1, tag: u8) -> BoxResult<Installed> {
        let material = self.material()?;
        let mut source = wall(material.utc)?;
        Ok(self.install_with(address, &material, &mut source, tag))
    }

    /// # Errors
    /// Returns the rollback entry's typed refusal.
    pub fn roll_back_with(
        &mut self,
        address: &BundleAddressV1,
        material: &Material,
        wall: &mut WallSource,
        tag: u8,
    ) -> RolledBack {
        rollback_plugin_release_v1(
            &self.store,
            address,
            &mut self.registry,
            wall,
            PluginRollbackRequestV1 {
                anchor: &self.anchor,
                tps1_bytes: &material.tps1,
                evidence: &material.evidence,
                activation: activation(self.timeline, tag),
            },
        )
    }

    /// # Errors
    /// Returns the fixture construction error; the rollback result is the value.
    pub fn roll_back(&mut self, address: &BundleAddressV1, tag: u8) -> BoxResult<RolledBack> {
        let material = self.material()?;
        let mut source = wall(material.utc)?;
        Ok(self.roll_back_with(address, &material, &mut source, tag))
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn advance_revoking_keys(
        &mut self,
        epochs: &[u64],
    ) -> BoxResult<Registry<PolicyAdvanceOutcomeV1>> {
        let mut next = next_epoch(&self.spec);
        next.revoked_epochs.extend_from_slice(epochs);
        self.advance_to(next)
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn advance_revoking_artifacts(
        &mut self,
        digests: &[[u8; 32]],
    ) -> BoxResult<Registry<PolicyAdvanceOutcomeV1>> {
        let mut next = next_epoch(&self.spec);
        next.revoked_artifacts.extend_from_slice(digests);
        self.advance_to(next)
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn advance_revoking_artifacts_at(
        &mut self,
        digests: &[[u8; 32]],
        record_tick: u64,
        tick: u64,
    ) -> BoxResult<Registry<PolicyAdvanceOutcomeV1>> {
        let mut next = next_epoch(&self.spec);
        next.revoked_artifacts.extend_from_slice(digests);
        next.record_tick = record_tick;
        next.tick = tick;
        self.advance_to(next)
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn advance_operator_denying(
        &mut self,
        digests: &[[u8; 32]],
    ) -> BoxResult<Registry<PolicyAdvanceOutcomeV1>> {
        let mut next = next_epoch(&self.spec);
        next.operator_denied.extend_from_slice(digests);
        self.advance_to(next)
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn advance_policy_at(
        &mut self,
        utc_offset: i64,
    ) -> BoxResult<Registry<PolicyAdvanceOutcomeV1>> {
        let mut next = next_epoch(&self.spec);
        next.utc_offset = utc_offset;
        self.advance_to(next)
    }

    /// # Errors
    /// Returns the fixture construction, registry read or trust verification error.
    pub fn unadopted_material(
        &self,
        digests: &[[u8; 32]],
        record_tick: u64,
    ) -> BoxResult<Material> {
        let (_, _, material) = self.unadopted_advance(digests, record_tick, self.spec.tick)?;
        Ok(material)
    }

    /// # Errors
    /// Returns the fixture construction, registry read or trust verification error.
    pub fn unadopted_advance(
        &self,
        digests: &[[u8; 32]],
        record_tick: u64,
        tick: u64,
    ) -> BoxResult<(Spec, Option<[u8; 32]>, Material)> {
        let previous = Some(self.registry.retained_policy_state(SCOPE)?.tps1_digest());
        let mut next = next_epoch(&self.spec);
        next.revoked_artifacts.extend_from_slice(digests);
        next.record_tick = record_tick;
        next.tick = tick;
        let material = self.policy.material_chained(&next, previous)?;
        Ok((next, previous, material))
    }

    /// # Errors
    /// Returns the fixture construction or trust verification error.
    pub fn forked_floor_material(&self) -> BoxResult<Material> {
        let spec = Spec {
            record_tick: self.spec.record_tick + 1,
            ..self.spec.clone()
        };
        self.policy.material_chained(&spec, self.previous)
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn advance_to(&mut self, next: Spec) -> BoxResult<Registry<PolicyAdvanceOutcomeV1>> {
        let previous = Some(self.registry.retained_policy_state(SCOPE)?.tps1_digest());
        let material = self.policy.material_chained(&next, previous)?;
        let mut source = wall(material.utc)?;
        let utc = TrustedUtcSecondV1::from_source(&mut source)?;
        let advanced = self.registry.advance_policy(
            &self.anchor,
            &material.tps1,
            &material.evidence,
            utc,
            next.tick,
        );
        if advanced.is_ok() {
            self.spec = next;
            self.previous = previous;
        }
        Ok(advanced)
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn rollback_to(
        &mut self,
        target: &BundleAddressV1,
        tag: u8,
    ) -> BoxResult<Registry<PluginRollbackReceiptV1>> {
        let bundle = self.store.read_verified(target)?;
        let projection = ValidatedPluginManifestProjectionV1::from_verified_bundle(&bundle)?;
        let material = self.material()?;
        let authorization = material.evidence.authorize_release(&projection)?;
        let proof = verify_plugin_release_signature_v1(&bundle, &authorization)?;
        let content = validate_plugin_bundle_content_v1(&bundle)?;
        let mut source = wall(material.utc)?;
        let utc = TrustedUtcSecondV1::from_source(&mut source)?;
        Ok(self.registry.rollback(
            &self.anchor,
            &material.tps1,
            &material.evidence,
            &projection,
            (&proof, &content),
            TrustEvaluationPointV1::new(utc, self.spec.tick),
            activation(self.timeline, tag),
        ))
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn admit_directly(
        &mut self,
        address: &BundleAddressV1,
        tag: u8,
    ) -> BoxResult<Registry<AdmittedPluginReleaseReceiptV1>> {
        let bundle = self.store.read_verified(address)?;
        let projection = ValidatedPluginManifestProjectionV1::from_verified_bundle(&bundle)?;
        let material = self.material()?;
        let authorization = material.evidence.authorize_release(&projection)?;
        let claim = decode_plugin_release_signature_claim_v1(&bundle)?;
        let proof = VerifiedPluginReleaseSignatureV1::from(PluginReleaseSignatureFixtureV1 {
            pmf1_digest: claim.pmf1_digest(),
            release_digest: claim.release_digest(),
            owner: claim.owner(),
            epoch: claim.epoch(),
            public_key: authorization.resolved_public_key(),
        });
        let content = validate_plugin_bundle_content_v1(&bundle)?;
        let utc = TrustedUtcSecondV1::from_source(&mut wall(material.utc)?)?;
        Ok(self.registry.admit(
            &self.anchor,
            &material.tps1,
            &material.evidence,
            &projection,
            (&proof, &content),
            TrustEvaluationPointV1::new(utc, self.spec.tick),
            activation(self.timeline, tag),
        ))
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn evaluate_at(
        &self,
        target: &BundleAddressV1,
        utc: i64,
        tick: u64,
    ) -> BoxResult<Registry<CurrentReleaseEvaluationV1>> {
        let bundle = self.store.read_verified(target)?;
        let projection = ValidatedPluginManifestProjectionV1::from_verified_bundle(&bundle)?;
        let material = self.material()?;
        let trusted = TrustedUtcSecondV1::from_source(&mut wall(utc)?)?;
        Ok(self.registry.evaluate_current_release(
            &self.anchor,
            &material.tps1,
            &material.evidence,
            &projection,
            trusted,
            tick,
        ))
    }

    /// # Errors
    /// Returns the fixture construction error; the registry result is the value.
    pub fn evaluate_material_at(
        &self,
        target: &BundleAddressV1,
        material: &Material,
        utc: i64,
        tick: u64,
    ) -> BoxResult<Registry<CurrentReleaseEvaluationV1>> {
        let bundle = self.store.read_verified(target)?;
        let projection = ValidatedPluginManifestProjectionV1::from_verified_bundle(&bundle)?;
        let trusted = TrustedUtcSecondV1::from_source(&mut wall(utc)?)?;
        Ok(self.registry.evaluate_current_release(
            &self.anchor,
            &material.tps1,
            &material.evidence,
            &projection,
            trusted,
            tick,
        ))
    }

    /// # Errors
    /// Returns the registry or store read error.
    pub fn snapshot(&self, digests: &[[u8; 32]]) -> BoxResult<Snapshot> {
        let store = &self.registry.store;
        let mut decisions = Vec::new();
        for pmf1 in digests {
            decisions.push(store.retained_release_decision(SCOPE, *pmf1)?);
        }
        Ok(Snapshot {
            policy: store.retained_policy_state(SCOPE)?,
            ledger: store.ledger(SCOPE)?,
            decisions,
            active: store.active_release(SCOPE, self.policy.plugin_id)?,
            events: store.read(self.timeline, SeqRange::all())?,
        })
    }
}
