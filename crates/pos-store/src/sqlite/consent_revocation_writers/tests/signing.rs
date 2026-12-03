#![cfg(any(test, feature = "test-support"))]
//! The Gateway signature on the revocation Event, and its admission under the erasure fence.

use pos_core::{
    deletion_receipt, CanonicalBytes, CoreError, Event, EventStore, Hash, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, SeqRange, Signature,
    TimelineEventEnvelopeV1, TimelineEventVerificationV1, TimelineId,
};
use pos_crypto::key_roles::{verify_committed_timeline_event_v1, SigningKeyMaterial};

use super::{
    no_sleep, ConsentRevocationAppendRequestV1, ConsentRevocationSigningV1, EntityId, Failure,
    Outcome, Refusal, Request, Seq, TestResult, World, EVENT_TYPE_CONSENT_REVOKED_V1,
};

type Sign<'a> = &'a dyn Fn(
    &mut KeyRegistryStateV1,
    &TimelineEventEnvelopeV1,
    &CanonicalBytes,
) -> Result<Signature, CoreError>;

fn signer(
    material: &SigningKeyMaterial,
) -> impl Fn(
    &mut KeyRegistryStateV1,
    &TimelineEventEnvelopeV1,
    &CanonicalBytes,
) -> Result<Signature, CoreError>
       + '_ {
    move |registry, envelope, payload| super::sign_with(material, registry, envelope, payload)
}

fn fresh_material() -> SigningKeyMaterial {
    let (key, _) = pos_crypto::signing::generate_keypair();
    SigningKeyMaterial::new(key)
}

impl World {
    /// A recorded intent for a fresh grant, and the append that completes it.
    fn pending(&mut self) -> Result<(Request, ConsentRevocationAppendRequestV1), Failure> {
        let grant_seq = self.grant()?;
        let request = self.request(grant_seq);
        let (operation_id, fence) = self.intent(&request)?;
        let append = self.append_request(&request, operation_id, fence)?;
        Ok((request, append))
    }

    /// Append `append` as `identity`, signing with `sign` and presenting `material`.
    fn append_signing(
        &self,
        append: &ConsentRevocationAppendRequestV1,
        identity: KeyIdentityV1,
        material: &SigningKeyMaterial,
        sign: Sign<'_>,
    ) -> Outcome {
        let signing = ConsentRevocationSigningV1 {
            identity,
            material_digest: material.material_digest(),
            public_verification_key: material.public_verification_key(),
            sign,
        };
        self.store
            .append_consent_revocation(append, &signing, self.g1, &mut no_sleep)
    }

    /// The committed revocation Event on `timeline` verifies against the registry and the
    /// Gateway anchor, and the same Event with a zeroed signature does not.
    fn assert_signed_revocation(&self, timeline: TimelineId) -> TestResult {
        let registry = self.store.load_key_registry()?;
        let revoked = Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1);
        let events = self.store.read(timeline, SeqRange::all())?;
        let event = events
            .iter()
            .find(|event| event.event_type == revoked)
            .ok_or("no revocation Event")?;
        let anchor = (self.identity, self.material.public_verification_key());
        let verify = |event: &Event| {
            verify_committed_timeline_event_v1(event, registry.as_ref(), Some(anchor))
        };
        assert_eq!(verify(event), TimelineEventVerificationV1::Verified);
        let mut forged = event.clone();
        forged.signature = Some(Signature::from_bytes([0; 64]));
        assert_eq!(verify(&forged), TimelineEventVerificationV1::Invalid);
        Ok(())
    }

    /// The destruction request for the Gateway's signing identity.
    fn destruction(&self) -> KeyDestructionRequestV1 {
        KeyDestructionRequestV1::new(
            self.identity,
            self.material.material_digest(),
            Hash::from_bytes([93; 32]),
        )
    }

    /// An unfaulted world commits its pending append, so a refusal is the fault's.
    fn assert_unfaulted_commits() -> TestResult {
        let mut world = Self::new()?;
        let (_, append) = world.pending()?;
        assert!(Self::committed(&world.append_as(&append, world.g1)));
        Ok(())
    }

    /// The rows the refused append left behind: still `Pending`, with no Event.
    fn assert_still_pending(&self) -> TestResult {
        assert_eq!(self.rows()?, vec![(1, None)]);
        assert_eq!(self.revoked_events()?, 0);
        Ok(())
    }
}

fn gateway_identity(epoch: u64) -> KeyIdentityV1 {
    KeyIdentityV1::new("gateway-signer", KeyRoleV1::TimelineIntegritySigning, epoch)
}

#[test]
fn the_revocation_is_signed_by_the_registered_gateway_identity() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    assert!(World::committed(&world.revoke(&request)?));
    world.assert_signed_revocation(world.timeline)?;
    assert_eq!(
        world.count("SELECT count(*) FROM events WHERE signature IS NULL")?,
        1
    );
    Ok(())
}

#[test]
fn an_unregistered_identity_refuses_and_the_registered_one_then_commits() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let sign = signer(&world.material);
    let unregistered = gateway_identity(2);
    assert_eq!(
        world.append_signing(&append, unregistered, &world.material, &sign),
        Err(Refusal::SigningIdentityUnavailable)
    );
    world.assert_still_pending()?;
    assert!(World::committed(&world.append_as(&append, world.g1)));
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn a_rotated_away_identity_refuses_until_the_new_epoch_signs() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let next = fresh_material();
    let epoch_two = gateway_identity(2);
    let mut registry = world.store.load_key_registry()?.ok_or("no registry")?;
    registry.register_key(KeyRegistrationV1::new(
        epoch_two,
        next.material_digest(),
        Some(next.public_verification_key()),
    ))?;
    world.store.save_key_registry(&registry)?;
    assert_eq!(
        world.append_as(&append, world.g1),
        Err(Refusal::SigningIdentityUnavailable)
    );
    world.assert_still_pending()?;
    let sign = signer(&next);
    assert!(World::committed(
        &world.append_signing(&append, epoch_two, &next, &sign)
    ));
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn an_identity_pending_destruction_refuses() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let request = world.destruction();
    world.store.begin_key_registry_destruction(request)?;
    assert_eq!(
        world.append_as(&append, world.g1),
        Err(Refusal::SigningIdentityUnavailable)
    );
    world.assert_still_pending()?;
    World::assert_unfaulted_commits()
}

#[test]
fn a_destroyed_identity_refuses() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let request = world.destruction();
    world.store.begin_key_registry_destruction(request)?;
    world
        .store
        .complete_key_registry_destruction(request, deletion_receipt(&request))?;
    assert_eq!(
        world.append_as(&append, world.g1),
        Err(Refusal::SigningIdentityUnavailable)
    );
    world.assert_still_pending()?;
    World::assert_unfaulted_commits()
}

#[test]
fn a_corrupt_registry_is_indeterminate_not_an_unavailable_identity() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    world
        .store
        .conn
        .execute_batch("UPDATE key_registry SET state_cbor = x'ff'")?;
    assert_eq!(
        world.append_as(&append, world.g1),
        Err(Refusal::Indeterminate)
    );
    world.assert_still_pending()?;
    World::assert_unfaulted_commits()
}

#[test]
fn an_identity_that_cannot_sign_a_timeline_is_indeterminate() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let sign = signer(&world.material);
    assert_eq!(
        world.append_signing(&append, gateway_identity(0), &world.material, &sign),
        Err(Refusal::Indeterminate)
    );
    world.assert_still_pending()?;
    assert!(World::committed(&world.append_as(&append, world.g1)));
    Ok(())
}

#[test]
fn an_unreadable_chain_head_is_indeterminate() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    world
        .store
        .conn
        .execute_batch("UPDATE timelines SET chain_head = x'00'")?;
    assert_eq!(
        world.append_as(&append, world.g1),
        Err(Refusal::Indeterminate)
    );
    world.assert_still_pending()?;
    World::assert_unfaulted_commits()
}

#[test]
fn an_absent_registry_refuses() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    world.store.conn.execute_batch("DELETE FROM key_registry")?;
    assert_eq!(
        world.append_as(&append, world.g1),
        Err(Refusal::SigningIdentityUnavailable)
    );
    world.assert_still_pending()?;
    World::assert_unfaulted_commits()
}

#[test]
fn key_material_the_registry_does_not_hold_is_not_an_unavailable_identity() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let other = fresh_material();
    let sign = signer(&other);
    assert_eq!(
        world.append_signing(&append, world.identity, &other, &sign),
        Err(Refusal::Indeterminate)
    );
    world.assert_still_pending()?;
    assert!(World::committed(&world.append_as(&append, world.g1)));
    Ok(())
}

#[test]
fn a_failed_or_forged_signature_writes_nothing() -> TestResult {
    let mut world = World::new()?;
    let (_, append) = world.pending()?;
    let failing = |_: &mut KeyRegistryStateV1, _: &TimelineEventEnvelopeV1, _: &CanonicalBytes| {
        Err(CoreError::Storage("signer failed".to_owned()))
    };
    let forged = |_: &mut KeyRegistryStateV1, _: &TimelineEventEnvelopeV1, _: &CanonicalBytes| {
        Ok(Signature::from_bytes([0; 64]))
    };
    let other = fresh_material();
    let mismatched = signer(&other);
    for sign in [&failing as Sign<'_>, &forged, &mismatched] {
        assert_eq!(
            world.append_signing(&append, world.identity, &world.material, sign),
            Err(Refusal::Indeterminate)
        );
        world.assert_still_pending()?;
    }
    assert!(World::committed(&world.append_as(&append, world.g1)));
    Ok(())
}

#[test]
fn a_frozen_timeline_takes_the_signed_revocation_and_still_refuses_a_grant() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let gate = world.store.erasure_gate.clone().ok_or("no gate")?;
    gate.freeze_timeline_for_test(world.timeline);
    let refusal = world.grant().err().ok_or("grant on a frozen Timeline")?;
    assert!(matches!(
        refusal.downcast_ref::<CoreError>(),
        Some(CoreError::ErasureAccessFrozen)
    ));
    let outcome = world.append(&request, operation_id, fence)?;
    assert!(World::committed(&outcome));
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn a_signed_revocation_on_a_fork_child_records_its_logical_coordinate() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    world.grant_to(world.timeline, EntityId::new())?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(2), "child")?
        .id();
    let request = world.request_on(child, first);
    assert!(World::committed(&world.revoke(&request)?));
    let (local, logical): (i64, i64) = world.store.conn.query_row(
        "SELECT seq, origin_logical_seq FROM events
         WHERE timeline_id = ?1 AND event_type = 'consent.revoked.v1'",
        [child.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((local, logical), (1, 3));
    world.assert_signed_revocation(child)
}
