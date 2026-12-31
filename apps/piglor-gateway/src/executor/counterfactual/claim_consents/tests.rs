use std::sync::Arc;

use pos_core::{
    AuthenticatedPrincipalResultV1, AuthorityGranteeV1, AuthorityPersistenceHostV1,
    AuthorityPersistenceStateV1, AuthorityRegistrySnapshotV1, AuthorityRoleV1,
    AuthorityTrustRootSealV1, AuthorityViewV1, CapabilityGrantDraftV1, CapabilityGrantV1,
    CapabilityRevocationDraftV1, CapabilityRevocationV1, CapabilityScopeDraftV1, CapabilityScopeV1,
    ConsentAuthorityErrorV1, ConsentGrantRefDraftV1, ConsentGrantRefV1, ConsentGrantStatusV1,
    ErasureHostErrorV1, Hash, PrincipalRefV1, Seq, TimelineId, WallTime,
};
use pos_runtime::{RoomParticipantKindV1, RoomParticipantV1};
use pos_store::{memory::MemoryStore, StoreConfig};
use ulid::Ulid;

use super::*;
use crate::{
    authorization::{
        test_authorization_for, test_sourced_authorization_for, GatewayAuthenticationAdapter,
        GatewayAuthenticationError, GatewayAuthenticationRequest, GatewayConsentRevocationV1,
        GatewayConsentV1, GatewayConsentedAuthorityV1, GatewayPinnedAuthorityV1,
    },
    executor::counterfactual::{
        commit::{
            sources::tests::{must, Sources},
            RoomSourcesErrorV1,
        },
        records::{
            ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1, RoomRevisionRefV1,
        },
    },
};

const ACTOR: u128 = 0x52;
const ROOM: u128 = 21;
const GRANT: u128 = 22;
/// The recorded references of the room and grant consents.
const ROOM_REFERENCE: u8 = 61;
const GRANT_REFERENCE: u8 = 62;

fn record(room: u128, grant: u128) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Fork,
        principal_id: Ulid::from(3_u128),
        actor_entity_id: Ulid::from(ACTOR),
        preview_id: Ulid::from(6_u128),
        scenario_room: RoomRevisionRefV1 {
            room_id: Ulid::from(8_u128),
            revision: 2,
            provenance_digest: [0x4b; 32],
        },
        parent_cut: ParentCutV1 {
            timeline_id: Ulid::from(7_u128),
            seq: 9,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x44; 32],
        trust_policy_digest: [0x45; 32],
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(room),
            grant: Ulid::from(grant),
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: Ulid::from(10_u128),
            event_id: Ulid::from(11_u128),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

fn consent(id: u128, revoked: bool) -> GatewayConsentV1 {
    let granted = GatewayConsentV1::new(
        EventId::from_ulid(Ulid::from(id)),
        EntityId::from_ulid(Ulid::from(ACTOR)),
        Seq::from_u64(u64::try_from(id).unwrap_or_default()),
        false,
        true,
    );
    let revocation = GatewayConsentRevocationV1::new(EventId::new(), Seq::from_u64(4), None);
    if revoked {
        granted.revoked_by(revocation)
    } else {
        granted
    }
}

/// The stop of a claim naming `claimed` as its room and grant consents.
///
/// `subject` holds three consents: the room one, the grant one and a third.
/// `revoked` says which of them are revoked, in that order.
fn stop(subject: u128, revoked: [bool; 3], claimed: (u128, u128)) -> Option<ConsentStopV1> {
    let consents = GatewayConsentsV1::new(
        TimelineId::new(),
        Seq::from_u64(4),
        EntityId::from_ulid(Ulid::from(subject)),
        Vec::new(),
        vec![
            consent(ROOM, revoked[0]),
            consent(GRANT, revoked[1]),
            consent(23, revoked[2]),
        ],
    );
    stop_of(&consents, &record(claimed.0, claimed.1))
}

#[test]
fn standing_consents_stop_nothing_even_when_a_third_is_revoked() {
    assert_eq!(stop(ACTOR, [false, false, true], (ROOM, GRANT)), None);
    assert_eq!(stop(ACTOR, [false, true, false], (ROOM, ROOM)), None);
}

#[test]
fn revoking_either_claimed_consent_stops_the_claim() {
    let revoked = Some(ConsentStopV1::Revoked);
    assert_eq!(stop(ACTOR, [true, false, false], (ROOM, GRANT)), revoked);
    assert_eq!(stop(ACTOR, [false, true, false], (ROOM, GRANT)), revoked);
}

#[test]
fn a_missing_consent_outranks_a_revoked_one() {
    let not_found = Some(ConsentStopV1::NotFound);
    assert_eq!(stop(ACTOR, [true, false, false], (ROOM, 99)), not_found);
    assert_eq!(stop(ACTOR, [false, true, false], (99, GRANT)), not_found);
}

#[test]
fn a_grantee_who_is_not_the_subject_finds_no_consent() {
    let not_found = Some(ConsentStopV1::NotFound);
    assert_eq!(stop(1, [false, false, false], (ROOM, GRANT)), not_found);
}

#[test]
fn a_replay_grantee_who_is_not_the_subject_finds_no_consent() {
    let actor = EntityId::from_ulid(Ulid::from(ACTOR));
    let named = EventId::from_ulid(Ulid::from(ROOM));
    for (subject, stopped) in [(ACTOR, None), (1, Some(ConsentStopV1::NotFound))] {
        let consents = GatewayConsentsV1::new(
            TimelineId::new(),
            Seq::from_u64(4),
            EntityId::from_ulid(Ulid::from(subject)),
            Vec::new(),
            vec![consent(ROOM, false)],
        );
        assert_eq!(replay_stop_of(&consents, actor, named), stopped);
    }
}

async fn refusal(
    authorization: Option<GatewayAuthorization>,
) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
    let mut gateway = Gateway::new(Box::new(MemoryStore::default()));
    gateway.authorization = authorization.map(Arc::new);
    let room = RoomParticipantsV1::Unavailable;
    let answer = gateway
        .claimed_consent_stop(&record(ROOM, GRANT), &room)
        .await;
    drop(gateway);
    answer
}

#[tokio::test]
async fn a_composition_that_cannot_prove_consents_is_refused() {
    let actor = EntityId::new();
    let refused = Err(WriteRefusalV1::Refused);
    assert_eq!(refusal(None).await, refused);
    assert_eq!(refusal(Some(test_authorization_for(actor))).await, refused);
    let unreadable = test_sourced_authorization_for(actor);
    assert_eq!(refusal(Some(unreadable)).await, refused);
}

fn hash(value: u8) -> Hash {
    Hash::from_bytes([value; 32])
}

fn principal() -> PrincipalRefV1 {
    must(PrincipalRefV1::try_new([1; 16], "gateway.test"))
}

/// One grant of the Principal on the authority Timeline `timeline`.
fn capability(
    id: u8,
    timeline: u8,
    issuance: u64,
    epoch: u64,
    consent: Option<u8>,
) -> CapabilityGrantV1 {
    let scope = must(CapabilityScopeV1::try_from_draft(CapabilityScopeDraftV1 {
        resources: vec!["timeline.events".to_owned()],
        actions: vec!["read".to_owned()],
        purposes: vec!["read".to_owned()],
        audiences: vec!["gateway".to_owned()],
        actor_entity_ids: vec![EntityId::from_ulid(Ulid::from(ACTOR))],
        subject_ids: Vec::new(),
        participant_ids: Vec::new(),
        plugin_id: None,
        principal_roles: vec![AuthorityRoleV1::Actor],
        max_uses: 1,
        budget: 1,
        environment_constraints: Vec::new(),
    }));
    must(CapabilityGrantV1::try_from_draft(CapabilityGrantDraftV1 {
        grant_id: hash(id),
        grantor: principal(),
        grantee: AuthorityGranteeV1::Principal(principal()),
        trust_domain: "gateway.test".to_owned(),
        scope,
        valid_from_position: Seq::from_u64(issuance),
        valid_until_position: Seq::from_u64(50),
        parent_grant_id: None,
        delegation_depth: 0,
        max_delegation_depth: 0,
        permitted_delegate_classes: Vec::new(),
        consent_references: consent.into_iter().map(hash).collect(),
        policy_revision: hash(4),
        issuance_timeline: TimelineId::from_ulid(Ulid::from(u128::from(timeline))),
        issuance_seq: Seq::from_u64(issuance),
        revocation_epoch: epoch,
        revocation_fence: None,
        authority_registry_digest: hash(3),
    }))
}

fn registry(grants: &[CapabilityGrantV1]) -> AuthorityRegistrySnapshotV1 {
    let mut bindings: Vec<Hash> = grants
        .iter()
        .map(|grant| must(grant.binding_digest()))
        .collect();
    bindings.sort_unstable();
    must(AuthorityRegistrySnapshotV1::try_new(
        &AuthorityTrustRootSealV1::for_composition_root(),
        hash(3),
        vec![hash(9)],
        bindings,
        Vec::new(),
    ))
}

/// The chain of one grant `id` that references `consent`, on its own authority
/// Timeline, whose revocation epoch `epoch` revoked siblings leave behind.
fn chain(id: u8, consent: Option<u8>, epoch: u8) -> AuthorityViewV1 {
    let held = capability(id, id, 1, 0, consent);
    let siblings: Vec<CapabilityGrantV1> = (1..=epoch)
        .map(|step| {
            let issuance = 2 * u64::from(step);
            capability(10 * id + step, id, issuance, u64::from(step) - 1, None)
        })
        .collect();
    let mut grants = siblings.clone();
    grants.push(held.clone());
    let attested = registry(&grants);
    let host = AuthorityPersistenceHostV1::new(&attested);
    let mut state = AuthorityPersistenceStateV1::new();
    must(state.issue_grant(must(host.authorize_grant(&held)), held.clone()));
    for (step, sibling) in (1..=epoch).zip(siblings) {
        must(state.issue_grant(must(host.authorize_grant(&sibling)), sibling.clone()));
        let draft = CapabilityRevocationDraftV1 {
            grant_id: sibling.grant_id(),
            authority_timeline: sibling.issuance_timeline(),
            fence_position: Seq::from_u64(2 * u64::from(step) + 1),
            revocation_epoch: u64::from(step),
            policy_revision: hash(4),
            authority_registry_digest: hash(3),
        };
        let revocation = must(CapabilityRevocationV1::try_from_draft(draft));
        let permit = must(host.authorize_revocation(&sibling, &revocation));
        must(state.revoke_grant(permit, revocation));
    }
    must(state.view(held.grant_id()))
}

/// The recorded reference `id` of the consent granted at `position`.
fn reference(id: u8, position: u128) -> ConsentGrantRefV1 {
    let actor = EntityId::from_ulid(Ulid::from(ACTOR));
    must(ConsentGrantRefV1::try_from_draft(ConsentGrantRefDraftV1 {
        consent_id: hash(id),
        subject_id: actor,
        grantee_id: actor,
        data_categories: vec!["timeline.events".to_owned()],
        purposes: vec!["read".to_owned()],
        audiences: vec!["gateway".to_owned()],
        action_classes: vec!["read".to_owned()],
        valid_from: WallTime::from_micros(1),
        valid_until: WallTime::from_micros(100),
        withdrawal_retention_policy: "retain-none".to_owned(),
        policy_revision: hash(4),
        issuer: principal(),
        issuer_evidence: hash(5),
        consent_timeline: TimelineId::from_ulid(Ulid::from(90_u128)),
        grant_position: Seq::from_u64(must(u64::try_from(position))),
        status: ConsentGrantStatusV1::Active,
        revocation_fence: None,
        authority_registry_digest: hash(3),
    }))
}

/// A guard never authenticates.
struct NoAuthentication;

impl GatewayAuthenticationAdapter for NoAuthentication {
    fn authenticate(
        &self,
        _request: &GatewayAuthenticationRequest,
    ) -> Result<AuthenticatedPrincipalResultV1, GatewayAuthenticationError> {
        Err(GatewayAuthenticationError::Unavailable)
    }
}

/// A pinned authority of the acting entity, whose room and grant consents
/// stand, with `chains` under them and a root chain at revocation epoch 5.
fn pinned(chains: Vec<AuthorityViewV1>) -> GatewayAuthorization {
    let consents = GatewayConsentsV1::new(
        TimelineId::from_ulid(Ulid::from(90_u128)),
        Seq::from_u64(30),
        EntityId::from_ulid(Ulid::from(ACTOR)),
        vec![
            reference(ROOM_REFERENCE, ROOM),
            reference(GRANT_REFERENCE, GRANT),
        ],
        vec![consent(ROOM, false), consent(GRANT, false)],
    );
    let timeline = TimelineId::from_ulid(Ulid::from(90_u128));
    let consented = GatewayConsentedAuthorityV1::new(chains, timeline, Some(consents));
    let root = chain(9, None, 5);
    let pinned = GatewayPinnedAuthorityV1::new(root, registry(&[]), Some(consented));
    GatewayAuthorization::new_pinned(Arc::new(NoAuthentication), pinned)
}

/// [`pinned`] with one chain under each claimed consent, which needs no store
/// to hold them.
#[must_use]
pub fn pinned_consented() -> GatewayAuthorization {
    let [chains, _] = both_orders(2, 3);
    pinned(chains)
}

/// The epoch a guard answers on [`pinned`] over `chains`.
async fn guarded_epoch(chains: Vec<AuthorityViewV1>) -> Result<u64, GuardFailureV1> {
    let mut gateway = Gateway::new(Box::new(MemoryStore::default()));
    gateway.authorization = Some(Arc::new(pinned(chains)));
    let absent = RoomParticipantsV1::Unavailable;
    let guard = must(
        gateway
            .guard_member_step(&record(ROOM, GRANT), &absent)
            .await,
    );
    let epoch = guard.revocation_epoch();
    drop(guard);
    drop(gateway);
    epoch
}

/// The room and grant chains at those revocation epochs, in both list orders.
fn both_orders(room: u8, grant: u8) -> [Vec<AuthorityViewV1>; 2] {
    let room = chain(1, Some(ROOM_REFERENCE), room);
    let grant = chain(2, Some(GRANT_REFERENCE), grant);
    [vec![room.clone(), grant.clone()], vec![grant, room]]
}

#[tokio::test]
async fn the_epoch_is_that_of_the_grant_consents_chain_wherever_it_is_listed() {
    // The room chain's epoch moves first, then the grant chain's.
    for (room, grant) in [(2, 3), (4, 3), (4, 1)] {
        for chains in both_orders(room, grant) {
            assert_eq!(guarded_epoch(chains).await, Ok(u64::from(grant)));
        }
    }
}

#[tokio::test]
async fn a_pin_without_a_chain_for_the_grant_consent_gives_no_epoch() {
    let room = chain(1, Some(ROOM_REFERENCE), 2);
    let unrelated = chain(2, None, 3);
    for chains in [Vec::new(), vec![room, unrelated]] {
        assert_eq!(guarded_epoch(chains).await, Err(GuardFailureV1::StalePin));
    }
}

fn participant(id: u128, kind: RoomParticipantKindV1) -> RoomParticipantV1 {
    RoomParticipantV1 {
        entity_id: EntityId::from_ulid(Ulid::from(id)),
        kind,
    }
}

fn person(id: u128) -> EntityId {
    EntityId::from_ulid(Ulid::from(id))
}

#[test]
fn a_participant_that_is_not_a_persona_must_not_be_a_known_person() {
    use RoomParticipantKindV1::{Agent, Persona, Society, WorldBody};
    let subjects = [person(1), person(2)];
    let is_person = |participants: &[RoomParticipantV1]| {
        participant_is_person(participants, person(ACTOR), &subjects)
    };
    assert!(!is_person(&[]));
    assert!(!is_person(&[
        participant(ACTOR, Persona),
        participant(1, Persona),
        participant(7, Agent),
    ]));
    for kind in [Agent, Society, WorldBody] {
        // The acting entity, a listed persona and each consent subject.
        assert!(is_person(&[participant(ACTOR, kind)]));
        assert!(is_person(&[participant(7, Persona), participant(7, kind)]));
        assert!(is_person(&[participant(1, kind)]));
        assert!(is_person(&[participant(9, kind), participant(2, kind)]));
    }
}

/// The consents of `subject`, the only one claimed revoked.
fn only_revoked(subject: u128) -> GatewayConsentsV1 {
    GatewayConsentsV1::new(
        TimelineId::new(),
        Seq::from_u64(4),
        person(subject),
        Vec::new(),
        vec![consent(ROOM, true)],
    )
}

#[test]
fn a_subject_whose_only_consent_is_revoked_is_still_a_known_person() {
    let consents = only_revoked(ACTOR);
    assert_eq!(consent_subjects(&consents), [person(ACTOR)]);
}

#[test]
fn a_consent_stop_outranks_a_known_person() {
    let agent = RoomParticipantsV1::Listed(vec![participant(ACTOR, RoomParticipantKindV1::Agent)]);
    let claim = record(ROOM, ROOM);
    let revoked = claim_stop_of(&only_revoked(ACTOR), &claim, &agent);
    assert_eq!(revoked, Some(ConsentStopV1::Revoked));
    let standing = GatewayConsentsV1::new(
        TimelineId::new(),
        Seq::from_u64(4),
        person(ACTOR),
        Vec::new(),
        vec![consent(ROOM, false)],
    );
    let known = claim_stop_of(&standing, &claim, &agent);
    assert_eq!(known, Some(ConsentStopV1::ParticipantIsPerson));
    let absent = RoomParticipantsV1::Unavailable;
    assert_eq!(claim_stop_of(&standing, &claim, &absent), None);
}

#[test]
fn every_room_failure_of_the_check_has_its_answer() {
    let gone = Ok(RoomParticipantsV1::Unavailable);
    assert_eq!(room_unread(RoomSourcesErrorV1::NotFound), gone);
    assert_eq!(room_unread(RoomSourcesErrorV1::Unreadable), gone);
    assert_eq!(room_unread(RoomSourcesErrorV1::Erased), gone);
    let stale = RoomSourcesErrorV1::Host(ErasureHostErrorV1::ModeBindingStale);
    assert_eq!(room_unread(stale), Err(WriteRefusalV1::Stale));
    let frozen = RoomSourcesErrorV1::Host(ErasureHostErrorV1::AccessFrozen);
    assert_eq!(room_unread(frozen), Err(WriteRefusalV1::Refused));
    let authority = RoomSourcesErrorV1::Authority(ConsentAuthorityErrorV1::Busy);
    assert_eq!(room_unread(authority), Err(WriteRefusalV1::Refused));
}

#[tokio::test]
async fn a_room_is_read_once_and_a_refused_read_is_not_kept() {
    let sources = Sources::over(StoreConfig::Memory);
    let mut claim = record(ROOM, GRANT);
    claim.scenario_room = sources.room.clone();
    let room = ClaimRoomV1::default();
    // A Gateway with no host runs no read.
    let idle = Gateway::new(Box::new(MemoryStore::default()));
    let refused = room.participants(&idle, &claim).await;
    assert_eq!(refused, Err(WriteRefusalV1::Refused));
    let gateway = must(Gateway::unprotected_for_harness(sources.host));
    let persona = participant(ACTOR, RoomParticipantKindV1::Persona);
    let listed = RoomParticipantsV1::Listed(vec![persona]);
    assert_eq!(room.participants(&gateway, &claim).await, Ok(&listed));
    must(gateway.shutdown().await);
    drop(gateway);
    // What was read is kept.
    assert_eq!(room.participants(&idle, &claim).await, Ok(&listed));
    drop(idle);
}
