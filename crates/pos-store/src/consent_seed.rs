#![cfg(any(test, feature = "test-support"))]
//! Test seeding of signed consent Events.
//!
//! Public appends refuse consent Events, because the owner write path is the
//! only production writer of them. [`ConsentSeedingStoreV1`] lets a test fixture
//! sign and append consent Events through the same signing and commit path as
//! the public signed append. Only the consent refusal is lifted; geographic
//! Events stay refused.

use pos_core::{
    store::EventStore, CanonicalBytes, CoreError, Event, EventDraft, Hash, KeyIdentityV1,
    KeyRegistryStateV1, PublicKey, Signature, TimelineEventEnvelopeV1, TimelineId,
};

use crate::{memory::MemoryStore, sqlite::SqliteStore, AppendScreenV1};

/// The screen of a seeded append: only geographic Events stay refused.
pub(crate) struct ConsentSeedScreenV1;

impl AppendScreenV1 for ConsentSeedScreenV1 {
    fn screen(events: &[Event], timeline: TimelineId) -> Result<(), CoreError> {
        match events
            .iter()
            .find(|event| pos_core::is_geographic_event_type(&event.event_type))
        {
            Some(_) => Err(CoreError::TimelineNotFound(timeline)),
            None => Ok(()),
        }
    }
}

/// A store that can append a signed consent Event for a test fixture.
pub trait ConsentSeedingStoreV1: EventStore {
    /// Sign and append one Event exactly like
    /// [`EventStore::append_timeline_signed_authorized`], except that consent
    /// Events are admitted.
    ///
    /// # Errors
    /// The same refusals as the public signed append, except for consent
    /// Events.
    fn seed_timeline_signed_authorized(
        &mut self,
        timeline: TimelineId,
        expected_registry: &KeyRegistryStateV1,
        draft: EventDraft,
        identity: KeyIdentityV1,
        material_digest: Hash,
        public_verification_key: PublicKey,
        sign: &mut dyn FnMut(
            &mut KeyRegistryStateV1,
            &TimelineEventEnvelopeV1,
            &CanonicalBytes,
        ) -> Result<Signature, CoreError>,
    ) -> Result<Event, CoreError>;
}

impl ConsentSeedingStoreV1 for MemoryStore {
    fn seed_timeline_signed_authorized(
        &mut self,
        timeline: TimelineId,
        expected_registry: &KeyRegistryStateV1,
        draft: EventDraft,
        identity: KeyIdentityV1,
        material_digest: Hash,
        public_verification_key: PublicKey,
        sign: &mut dyn FnMut(
            &mut KeyRegistryStateV1,
            &TimelineEventEnvelopeV1,
            &CanonicalBytes,
        ) -> Result<Signature, CoreError>,
    ) -> Result<Event, CoreError> {
        self.append_timeline_signed_screened::<ConsentSeedScreenV1>(
            timeline,
            expected_registry,
            draft,
            identity,
            material_digest,
            public_verification_key,
            sign,
        )
    }
}

impl ConsentSeedingStoreV1 for SqliteStore {
    fn seed_timeline_signed_authorized(
        &mut self,
        timeline: TimelineId,
        expected_registry: &KeyRegistryStateV1,
        draft: EventDraft,
        identity: KeyIdentityV1,
        material_digest: Hash,
        public_verification_key: PublicKey,
        sign: &mut dyn FnMut(
            &mut KeyRegistryStateV1,
            &TimelineEventEnvelopeV1,
            &CanonicalBytes,
        ) -> Result<Signature, CoreError>,
    ) -> Result<Event, CoreError> {
        self.append_timeline_signed_screened::<ConsentSeedScreenV1>(
            timeline,
            expected_registry,
            draft,
            identity,
            material_digest,
            public_verification_key,
            sign,
        )
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::Arc;

    use pos_core::{
        ErasureContainmentGateV1, KeyRegistrationV1, KeyRoleV1, Kind, EVENT_TYPE_CONSENT_GRANTED_V1,
    };
    use pos_crypto::{
        key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial},
        signing::generate_keypair,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Seeded<S> {
        store: S,
        registry: KeyRegistryStateV1,
        timeline: TimelineId,
        identity: KeyIdentityV1,
        material: SigningKeyMaterial,
    }

    fn seeded<S: ConsentSeedingStoreV1>(
        mut store: S,
    ) -> Result<Seeded<S>, Box<dyn std::error::Error>> {
        let (secret, _) = generate_keypair();
        let material = SigningKeyMaterial::new(secret);
        let identity = KeyIdentityV1::new("seed-owner", KeyRoleV1::TimelineIntegritySigning, 1);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        store.save_key_registry(&registry)?;
        let timeline = store.create_timeline("consent")?.id();
        Ok(Seeded {
            store,
            registry,
            timeline,
            identity,
            material,
        })
    }

    fn draft(kind: &str) -> EventDraft {
        EventDraft::new(
            pos_core::EntityId::new(),
            Kind::new(kind),
            CanonicalBytes::from_vec(b"body".to_vec()),
        )
    }

    fn signed_append<S: ConsentSeedingStoreV1>(
        fixture: &mut Seeded<S>,
        kind: &str,
        seeding: bool,
    ) -> Result<Event, CoreError> {
        let material = &fixture.material;
        let mut sign = |authorized: &mut KeyRegistryStateV1,
                        envelope: &TimelineEventEnvelopeV1,
                        payload: &CanonicalBytes| {
            sign_timeline_event_for_registered_role(authorized, material, envelope, payload)
                .map_err(|error| CoreError::Storage(error.to_string()))
        };
        let digest = material.material_digest();
        let key = material.public_verification_key();
        if seeding {
            fixture.store.seed_timeline_signed_authorized(
                fixture.timeline,
                &fixture.registry,
                draft(kind),
                fixture.identity,
                digest,
                key,
                &mut sign,
            )
        } else {
            fixture.store.append_timeline_signed_authorized(
                fixture.timeline,
                &fixture.registry,
                draft(kind),
                fixture.identity,
                digest,
                key,
                &mut sign,
            )
        }
    }

    fn seeding_admits_consent_and_public_append_refuses<S: ConsentSeedingStoreV1>(
        store: S,
    ) -> TestResult {
        let mut fixture = seeded(store)?;
        let refused = signed_append(&mut fixture, EVENT_TYPE_CONSENT_GRANTED_V1, false);
        assert!(matches!(
            refused,
            Err(CoreError::TimelineNotFound(id)) if id == fixture.timeline
        ));
        signed_append(&mut fixture, EVENT_TYPE_CONSENT_GRANTED_V1, true)?;
        signed_append(&mut fixture, "world.note.v1", true)?;
        let geographic = signed_append(&mut fixture, pos_core::GEOGRAPHIC_EVENT_TYPE, true);
        assert!(matches!(
            geographic,
            Err(CoreError::TimelineNotFound(id)) if id == fixture.timeline
        ));
        assert_eq!(fixture.store.logical_head(fixture.timeline)?.as_u64(), 2);
        Ok(())
    }

    #[test]
    fn memory_store_seeds_consent_events() -> TestResult {
        seeding_admits_consent_and_public_append_refuses(MemoryStore::new())
    }

    #[test]
    fn sqlite_store_seeds_consent_events() -> TestResult {
        seeding_admits_consent_and_public_append_refuses(SqliteStore::open_in_memory()?)
    }
}
