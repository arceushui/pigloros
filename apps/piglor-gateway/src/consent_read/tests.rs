use std::cell::Cell;

use super::fixtures::{
    grant_payload, new_ledger, policy, signer, signer_with_role, Ledger, Signer, TestResult, OWNER,
};
use super::*;
use crate::{Gateway, GatewayError};
use pos_core::{
    store::EventStore, CanonicalBytes, ConsentError, ConsentGate, ConsentGrantedV1,
    ConsentRevokedV1, EntityId, EventOriginV1, KeyRegistrationV1, KeyRoleV1, Kind, Seq, TimelineId,
    EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_store::{memory::MemoryStore, verify_signed_timeline_range_v1};

const GRANT: &str = EVENT_TYPE_CONSENT_GRANTED_V1;

type History = Result<Vec<ConsentHistoryItem>, CoreError>;
type MemoryLedger = Ledger<MemoryStore>;

fn memory_ledger(signers: &[&Signer]) -> TestResult<MemoryLedger> {
    new_ledger(MemoryStore::new(), signers)
}

fn verifier<'a>(
    store: &'a dyn EventStore,
    timeline: TimelineId,
    calls: &'a Cell<usize>,
) -> impl FnMut(SeqRange, &[Event], &Anchors) -> RangeResult + 'a {
    move |range, events, anchors| {
        calls.set(calls.get() + 1);
        verify_signed_timeline_range_v1(store, timeline, range, events, anchors, None)
    }
}

fn verified(ledger: &MemoryLedger, events: Vec<Event>) -> History {
    verified_with(ledger, Some(&ledger.registry), events)
}

fn verified_with(
    ledger: &MemoryLedger,
    registry: Option<&KeyRegistryStateV1>,
    events: Vec<Event>,
) -> History {
    let calls = Cell::new(0);
    let verify = verifier(&ledger.store, ledger.timeline, &calls);
    verified_history(events, registry, verify)
}

fn is_rejected(result: &History) -> bool {
    matches!(result, Err(CoreError::SignatureVerificationFailed))
}

fn append_grant(
    ledger: &mut MemoryLedger,
    signer: &Signer,
    subject: EntityId,
    grant_seq: u64,
) -> TestResult<Event> {
    let payload = grant_payload(policy(subject, EntityId::new(), grant_seq))?;
    ledger.append(signer, subject, GRANT, payload)
}

fn grant_flags(items: &[ConsentHistoryItem]) -> Vec<bool> {
    let is_grant = |item: &ConsentHistoryItem| matches!(item, ConsentHistoryItem::Grant(..));
    items.iter().map(is_grant).collect()
}

#[test]
fn an_owner_signed_grant_verifies_and_yields_its_policy() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let subject = EntityId::new();
    let expected = policy(subject, EntityId::new(), 1);
    let event = ledger.append(&owner, subject, GRANT, grant_payload(expected)?)?;
    let items = verified(&ledger, vec![event])?;
    assert_eq!(grant_flags(&items), [true]);
    let entries = history_entries(&items)?;
    assert!(matches!(
        entries.as_slice(),
        [ConsentHistoryEntry::Grant(found)] if *found == expected
    ));
    Ok(())
}

#[test]
fn a_different_signer_rejects_the_whole_range() -> TestResult {
    let owner = signer(OWNER, 1);
    let stranger = signer("someone-else", 1);
    let mut ledger = memory_ledger(&[&owner, &stranger])?;
    let subject = EntityId::new();
    let accepted = append_grant(&mut ledger, &owner, subject, 1)?;
    let foreign = append_grant(&mut ledger, &stranger, subject, 2)?;
    assert!(verified(&ledger, vec![accepted.clone()]).is_ok());
    assert!(is_rejected(&verified(&ledger, vec![foreign.clone()])));
    assert!(is_rejected(&verified(&ledger, vec![accepted, foreign])));
    Ok(())
}

#[test]
fn an_unsigned_grant_is_rejected() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let signed = append_grant(&mut ledger, &owner, EntityId::new(), 1)?;
    let mut unsigned = signed.clone();
    unsigned.signature = None;
    unsigned.signature_identity = None;
    assert!(verified(&ledger, vec![signed]).is_ok());
    assert!(is_rejected(&verified(&ledger, vec![unsigned])));
    Ok(())
}

#[test]
fn a_tampered_payload_is_rejected() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let subject = EntityId::new();
    let signed = append_grant(&mut ledger, &owner, subject, 1)?;
    let mut tampered = signed.clone();
    let forged = grant_payload(policy(subject, EntityId::new(), 1))?;
    tampered.payload = CanonicalBytes::from_vec(forged);
    assert!(verified(&ledger, vec![signed]).is_ok());
    assert!(is_rejected(&verified(&ledger, vec![tampered])));
    Ok(())
}

#[test]
fn a_retained_historical_owner_key_still_verifies() -> TestResult {
    let first = signer(OWNER, 1);
    let second = signer(OWNER, 2);
    let mut ledger = memory_ledger(&[&first])?;
    let subject = EntityId::new();
    let historical = append_grant(&mut ledger, &first, subject, 1)?;
    ledger.rotate(&second)?;
    let current = append_grant(&mut ledger, &second, subject, 2)?;
    assert!(verified(&ledger, vec![current.clone()]).is_ok());
    assert!(verified(&ledger, vec![historical.clone()]).is_ok());
    assert!(verified(&ledger, vec![historical, current]).is_ok());
    Ok(())
}

#[test]
fn a_missing_registry_rejects_a_grant() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let event = append_grant(&mut ledger, &owner, EntityId::new(), 1)?;
    assert!(verified(&ledger, vec![event.clone()]).is_ok());
    assert!(is_rejected(&verified_with(&ledger, None, vec![event])));
    Ok(())
}

#[test]
fn only_events_of_the_grant_type_are_verified() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let subject = EntityId::new();
    let note = ledger.append(&owner, subject, "world.note.v1", b"note".to_vec())?;
    let grant = append_grant(&mut ledger, &owner, subject, 2)?;
    let mut retyped = grant.clone();
    retyped.event_type = Kind::new("world.note.v1");

    let calls = Cell::new(0);
    let verify = verifier(&ledger.store, ledger.timeline, &calls);
    let events = vec![note, retyped, grant];
    let items = verified_history(events, Some(&ledger.registry), verify)?;
    assert_eq!(calls.get(), 1);
    assert_eq!(grant_flags(&items), [false, false, true]);
    Ok(())
}

#[test]
fn a_grant_typed_event_that_does_not_decode_is_an_integrity_failure() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let subject = EntityId::new();
    let sound = append_grant(&mut ledger, &owner, subject, 1)?;
    let undecodable = ledger.append(&owner, subject, GRANT, b"not a grant".to_vec())?;
    assert!(verified(&ledger, vec![sound.clone()]).is_ok());
    assert!(is_rejected(&verified(&ledger, vec![undecodable.clone()])));
    assert!(is_rejected(&verified(&ledger, vec![sound, undecodable])));
    Ok(())
}

#[test]
fn a_verifier_failure_is_returned_for_a_grant() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let event = append_grant(&mut ledger, &owner, EntityId::new(), 1)?;
    assert!(verified(&ledger, vec![event.clone()]).is_ok());
    let unavailable = |_: SeqRange, _: &[Event], _: &Anchors| -> RangeResult {
        Err(CoreError::Storage("verifier unavailable".to_owned()))
    };
    let failed = verified_history(vec![event], Some(&ledger.registry), unavailable);
    assert!(matches!(
        failed,
        Err(CoreError::Storage(message)) if message == "verifier unavailable"
    ));
    Ok(())
}

#[test]
fn a_grant_must_name_the_coordinates_of_its_event() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let subject = EntityId::new();
    let matching = policy(subject, EntityId::new(), 1);
    let event = ledger.append(&owner, subject, GRANT, grant_payload(matching)?)?;
    let accepted = [ConsentHistoryItem::Grant(event.clone(), matching)];
    assert!(history_entries(&accepted).is_ok());

    let other_subject = ConsentGrantPolicyV1 {
        subject_id: EntityId::new(),
        ..matching
    };
    let other_sequence = ConsentGrantPolicyV1 {
        grant_seq: 2,
        ..matching
    };
    for wrong in [other_subject, other_sequence] {
        let items = [ConsentHistoryItem::Grant(event.clone(), wrong)];
        assert_eq!(
            history_entries(&items).err(),
            Some(ConsentCodecError::HistoryCoordinateMismatch)
        );
    }
    let elsewhere = EventOriginV1 {
        origin_timeline_id: ledger.timeline,
        origin_logical_seq: Seq::from_u64(2),
    };
    for origin in [None, Some(elsewhere)] {
        let mut moved = event.clone();
        moved.origin = origin;
        let items = [ConsentHistoryItem::Grant(moved, matching)];
        assert_eq!(
            history_entries(&items).err(),
            Some(ConsentCodecError::HistoryCoordinateMismatch)
        );
    }
    Ok(())
}

#[test]
fn only_owner_signing_identities_of_the_registry_are_anchors() -> TestResult {
    let first = signer(OWNER, 1);
    let second = signer(OWNER, 2);
    let stranger = signer("someone-else", 1);
    let attribution = signer_with_role(OWNER, KeyRoleV1::SubjectAttributionSigning, 1);
    let encryption = signer_with_role(OWNER, KeyRoleV1::SubjectDataEncryption, 1);
    let keyless = KeyRegistrationV1::new(
        encryption.identity,
        encryption.registration().private_material_digest,
        None,
    );
    let mut registry = KeyRegistryStateV1::new();
    for registered in [&first, &second, &stranger, &attribution] {
        registry.register_key(registered.registration())?;
    }
    registry.register_key(keyless)?;
    let keyless_records = registry
        .key_records()
        .filter(|record| record.public_verification_key.is_none())
        .count();
    assert_eq!(keyless_records, 1);
    let anchors = owner_anchors(&registry);
    assert_eq!(anchors.len(), 2);
    assert!(anchors.contains(&(first.identity, first.public_key())));
    assert!(anchors.contains(&(second.identity, second.public_key())));
    Ok(())
}

const fn is_store_rejection(result: &Result<(), GatewayError>) -> bool {
    matches!(
        result,
        Err(GatewayError::Store(CoreError::SignatureVerificationFailed))
    )
}

const fn is_coordinate_mismatch(result: &Result<(), GatewayError>) -> bool {
    matches!(
        result,
        Err(GatewayError::ConsentCodec(
            ConsentCodecError::HistoryCoordinateMismatch
        ))
    )
}

async fn restore(ledger: MemoryLedger) -> (Gateway, TimelineId, Result<(), GatewayError>) {
    let timeline = ledger.timeline;
    let gateway = Gateway::new(Box::new(ledger.store));
    let restored = gateway.restore_consent_history_locked(timeline).await;
    (gateway, timeline, restored)
}

fn grant_is_active(gateway: &Gateway, timeline: TimelineId, subject: EntityId) -> bool {
    let kind = Kind::new("world.observation.v1");
    let checked = gateway
        .consent_authority
        .check_consent(timeline, subject, &kind, 0, 0);
    checked.is_ok()
}

#[tokio::test]
async fn the_gateway_restores_an_owner_signed_grant() -> TestResult {
    let owner = signer(OWNER, 1);
    let mut ledger = memory_ledger(&[&owner])?;
    let subject = EntityId::new();
    append_grant(&mut ledger, &owner, subject, 1)?;
    let (gateway, timeline, restored) = restore(ledger).await;
    assert!(restored.is_ok());
    assert!(grant_is_active(&gateway, timeline, subject));
    Ok(())
}

fn plaintext_grant(subject: EntityId, grantee: EntityId) -> TestResult<Vec<u8>> {
    let record = ConsentGrantedV1 {
        subject_id: subject,
        grantee_id: grantee,
        purpose: "demo".to_owned(),
        modalities: 3,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: true,
        retention_days: 30,
        expiry_secs: 0,
        grant_seq: 1,
    };
    Ok(record.encode()?.as_slice().to_vec())
}

#[tokio::test]
async fn the_gateway_refuses_a_plaintext_grant_even_when_owner_signed() -> TestResult {
    let owner = signer(OWNER, 1);
    let subject = EntityId::new();
    let mut sound = memory_ledger(&[&owner])?;
    append_grant(&mut sound, &owner, subject, 1)?;
    let (gateway, timeline, restored) = restore(sound).await;
    assert!(restored.is_ok());
    assert!(grant_is_active(&gateway, timeline, subject));

    let mut plain = memory_ledger(&[&owner])?;
    let payload = plaintext_grant(subject, EntityId::new())?;
    plain.append(&owner, subject, GRANT, payload)?;
    let (gateway, timeline, restored) = restore(plain).await;
    assert!(is_store_rejection(&restored));
    assert!(!grant_is_active(&gateway, timeline, subject));
    Ok(())
}

#[tokio::test]
async fn the_gateway_restores_nothing_from_an_unregistered_signer() -> TestResult {
    let stranger = signer("someone-else", 1);
    let mut ledger = memory_ledger(&[&stranger])?;
    let subject = EntityId::new();
    append_grant(&mut ledger, &stranger, subject, 1)?;
    let (gateway, timeline, restored) = restore(ledger).await;
    assert!(is_store_rejection(&restored));
    assert!(!grant_is_active(&gateway, timeline, subject));

    let owner = signer(OWNER, 1);
    let mut registered = memory_ledger(&[&owner])?;
    append_grant(&mut registered, &owner, subject, 1)?;
    let (gateway, timeline, restored) = restore(registered).await;
    assert!(restored.is_ok());
    assert!(grant_is_active(&gateway, timeline, subject));
    Ok(())
}

fn owner_ledger() -> TestResult<(Signer, MemoryLedger)> {
    let owner = signer(OWNER, 1);
    let ledger = memory_ledger(&[&owner])?;
    Ok((owner, ledger))
}

fn append_notes(
    ledger: &mut MemoryLedger,
    owner: &Signer,
    subject: EntityId,
    count: usize,
) -> TestResult {
    for _ in 0..count {
        ledger.append(owner, subject, "world.note.v1", b"first".to_vec())?;
    }
    Ok(())
}

fn append_policy_grant(
    ledger: &mut MemoryLedger,
    owner: &Signer,
    event_subject: EntityId,
    policy: ConsentGrantPolicyV1,
) -> TestResult {
    let payload = grant_payload(policy)?;
    ledger.append(owner, event_subject, GRANT, payload)?;
    Ok(())
}

type Restored = (Gateway, TimelineId, Result<(), GatewayError>);

async fn restore_with_grant(
    subject: EntityId,
    named: EntityId,
    grant_seq: u64,
    notes: usize,
) -> TestResult<Restored> {
    let (owner, mut ledger) = owner_ledger()?;
    append_notes(&mut ledger, &owner, subject, notes)?;
    let grant = policy(named, EntityId::new(), grant_seq);
    append_policy_grant(&mut ledger, &owner, subject, grant)?;
    let restored = restore(ledger).await;
    Ok(restored)
}

fn append_revocation(
    ledger: &mut MemoryLedger,
    owner: &Signer,
    revocation: &ConsentRevokedV1,
) -> TestResult {
    let encoded = revocation.encode()?.as_slice().to_vec();
    let subject = revocation.subject_id;
    ledger.append(owner, subject, EVENT_TYPE_CONSENT_REVOKED_V1, encoded)?;
    Ok(())
}

async fn restore_revoked(subject: EntityId, grantee: EntityId) -> TestResult<Restored> {
    let (owner, mut ledger) = owner_ledger()?;
    let grant = policy(subject, grantee, 1);
    append_policy_grant(&mut ledger, &owner, subject, grant)?;
    let revocation = ConsentRevokedV1 {
        subject_id: subject,
        grantee_id: grantee,
        grant_seq: 1,
        fence_seq: 2,
    };
    append_revocation(&mut ledger, &owner, &revocation)?;
    let restored = restore(ledger).await;
    Ok(restored)
}

#[tokio::test]
async fn the_gateway_refuses_a_grant_for_another_subject_than_its_event() -> TestResult {
    let (subject, named) = (EntityId::new(), EntityId::new());
    let (gateway, timeline, restored) = restore_with_grant(subject, named, 1, 0).await?;
    assert!(is_coordinate_mismatch(&restored));
    assert!(!grant_is_active(&gateway, timeline, named));
    assert!(!grant_is_active(&gateway, timeline, subject));

    let (gateway, timeline, restored) = restore_with_grant(subject, subject, 1, 0).await?;
    assert!(restored.is_ok());
    assert!(grant_is_active(&gateway, timeline, subject));
    Ok(())
}

#[tokio::test]
async fn the_gateway_refuses_a_grant_for_another_sequence_than_its_event() -> TestResult {
    let subject = EntityId::new();
    let (gateway, timeline, restored) = restore_with_grant(subject, subject, 1, 1).await?;
    assert!(is_coordinate_mismatch(&restored));
    assert!(!grant_is_active(&gateway, timeline, subject));

    let (gateway, timeline, restored) = restore_with_grant(subject, subject, 2, 1).await?;
    assert!(restored.is_ok());
    assert!(grant_is_active(&gateway, timeline, subject));
    Ok(())
}

#[tokio::test]
async fn a_revocation_after_a_verified_grant_fences_it() -> TestResult {
    let subject = EntityId::new();
    let (gateway, timeline, restored) = restore_revoked(subject, EntityId::new()).await?;
    assert!(restored.is_ok());
    let kind = Kind::new("world.observation.v1");
    let authority = &gateway.consent_authority;
    let token = authority.check_consent(timeline, subject, &kind, 0, 0)?;
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 1, 0),
        Ok(())
    );
    let fenced = authority.validate_on_timeline(timeline, &token, 2, 0);
    assert_eq!(fenced, Err(ConsentError::Revoked));
    Ok(())
}
