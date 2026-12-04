use super::*;
use crate::ErasureExecutionHostV1;
use pos_core::{
    CanonicalBytes, CoreError, EntityId, ErasureContainmentGateV1, ErasureReferenceV1, EventDraft,
    Hash, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, TimelineEventEnvelopeV1,
    TimelineEventVerificationV1,
};
use pos_crypto::{
    key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial},
    signing::generate_keypair,
};
use pos_store::{memory::MemoryStore, TimelineSignedRangeClaimV1};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    host: ErasureExecutionHostV1,
    timeline: TimelineId,
    event: Event,
    identity: KeyIdentityV1,
    key: PublicKey,
}

fn registered_store(
    identity: KeyIdentityV1,
    digest: Hash,
    key: PublicKey,
) -> TestResult<(MemoryStore, KeyRegistryStateV1)> {
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(identity, digest, Some(key)))?;
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&registry)?;
    Ok((store, registry))
}

fn signed_event(
    store: &mut MemoryStore,
    registry: &KeyRegistryStateV1,
    material: &SigningKeyMaterial,
    identity: KeyIdentityV1,
) -> TestResult<(TimelineId, Event)> {
    let timeline = store.create_timeline("signed-range")?.id();
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes| {
        sign_timeline_event_for_registered_role(authorized, material, envelope, payload)
            .map_err(|error| CoreError::Storage(error.to_string()))
    };
    let draft = EventDraft::new(
        EntityId::new(),
        Kind::new("range.test.v1"),
        CanonicalBytes::from_static(b"payload"),
    );
    let event = store.append_timeline_signed_authorized(
        timeline,
        registry,
        draft,
        identity,
        material.material_digest(),
        material.public_verification_key(),
        &mut sign,
    )?;
    Ok((timeline, event))
}

fn host_of(store: MemoryStore) -> TestResult<ErasureExecutionHostV1> {
    let store = store.detach_fixture_gate_for_host()?;
    Ok(ErasureExecutionHostV1::recover_verified_empty(
        Box::new(store),
        4,
    )?)
}

fn fixture() -> TestResult<Fixture> {
    let (secret, _) = generate_keypair();
    let material = SigningKeyMaterial::new(secret);
    let identity = KeyIdentityV1::new("range-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let key = material.public_verification_key();
    let (mut store, registry) = registered_store(identity, material.material_digest(), key)?;
    let (timeline, event) = signed_event(&mut store, &registry, &material, identity)?;
    let host = host_of(store)?;
    Ok(Fixture {
        host,
        timeline,
        event,
        identity,
        key,
    })
}

#[test]
fn an_anchored_signed_event_verifies_through_the_host_store() -> TestResult {
    let mut fixture = fixture()?;
    let anchors = [(fixture.identity, fixture.key)];
    let events = [fixture.event.clone()];
    let mut sender = fixture.host.read_sender()?;
    let report = sender.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &anchors,
        None,
    )?;
    assert_eq!(report.per_event(), [TimelineEventVerificationV1::Verified]);
    assert_eq!(
        report.range_claim(),
        TimelineSignedRangeClaimV1::ContiguousOnly
    );
    Ok(())
}

#[test]
fn an_event_signed_by_an_unanchored_identity_is_rejected() -> TestResult {
    let mut fixture = fixture()?;
    let stranger = KeyIdentityV1::new("someone-else", KeyRoleV1::TimelineIntegritySigning, 1);
    let events = [fixture.event.clone()];
    let mut sender = fixture.host.read_sender()?;
    let anchored = sender.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &[(fixture.identity, fixture.key)],
        None,
    )?;
    assert_eq!(
        anchored.range_claim(),
        TimelineSignedRangeClaimV1::ContiguousOnly
    );
    let report = sender.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &[(stranger, fixture.key)],
        None,
    )?;
    let missing = TimelineEventVerificationV1::MissingRequiredContext;
    assert_eq!(report.per_event(), [missing]);
    assert_eq!(report.range_claim(), TimelineSignedRangeClaimV1::Rejected);
    Ok(())
}

#[test]
fn an_invalid_anchor_configuration_is_a_host_error() -> TestResult {
    let mut fixture = fixture()?;
    let epoch_zero = KeyIdentityV1::new("range-owner", KeyRoleV1::TimelineIntegritySigning, 0);
    let events = [fixture.event.clone()];
    let mut sender = fixture.host.read_sender()?;
    let valid = sender.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &[(fixture.identity, fixture.key)],
        None,
    );
    assert!(valid.is_ok());
    let refused = sender.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &[(epoch_zero, fixture.key)],
        None,
    );
    assert_eq!(refused.err(), Some(ErasureHostErrorV1::AdapterFailure));
    Ok(())
}

#[test]
fn a_stale_sender_verifies_nothing() -> TestResult {
    let mut fixture = fixture()?;
    let events = [fixture.event.clone()];
    let anchors = [(fixture.identity, fixture.key)];
    let mut sender = fixture.host.read_sender()?;
    let current = sender.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &anchors,
        None,
    );
    assert!(current.is_ok());
    let mut stale = ErasureReadSenderV1 {
        host: &mut fixture.host,
        generation: ErasureReferenceV1::from_digest([129; 32]),
    };
    let refused = stale.verify_signed_timeline_range(
        fixture.timeline,
        SeqRange::all(),
        &events,
        &anchors,
        None,
    );
    assert_eq!(refused.err(), Some(ErasureHostErrorV1::StaleGeneration));
    Ok(())
}
