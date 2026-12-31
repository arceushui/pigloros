use std::{
    collections::BTreeSet,
    fmt::Debug,
    io::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use pos_core::{
    counterfactual_requests_timeline, CanonicalBytes, EntityId, ErasureRecoveryLimitsV1,
    EventDraft, EventId, EventReadBounds, Kind, SeqRange, TimelineId,
};
use pos_store::{memory::MemoryStore, StoreConfig};
use ulid::Ulid;

use super::*;
use crate::{
    executor::counterfactual::{
        claim_consents::RoomParticipantsV1,
        commit::{ACTOR_ROOT_NAME, CONTENT_EVENT_TYPE},
        host::{open_requests_timeline, scan_requests, REQUEST_EVENT_TYPE},
        rebuild::{HostClaimV1, HostClassificationV1},
        records::{
            ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, FailureV1,
            ForkContentV1, ForkRequestV1, InterventionRequestV1, MemberLabelsV1, MemberStateV1,
            ParentCutV1, RequestedClaimV1, RoomRevisionRefV1,
        },
        timelines::actor_results_root,
    },
    mode_profile::{
        bind_gateway_mode_v1, migrate_gateway_mode_v1, GatewayModeProfileIdV1,
        GatewayServeCompositionV1,
    },
    telemetry::tests::series,
};

const ACTOR: u128 = 0x52;
const PARENT: u128 = 0x07;
const ENTITY: u128 = 0x0e;

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

#[must_use]
pub fn parent() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(PARENT))
}

fn entity() -> EntityId {
    EntityId::from_ulid(Ulid::from(ENTITY))
}

#[must_use]
pub fn root() -> TimelineId {
    actor_results_root(Ulid::from(ACTOR), 1)
}

#[must_use]
pub fn content() -> ForkContentV1 {
    let request = ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: ParentCutV1 {
            timeline_id: Ulid::from(PARENT),
            seq: 9,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![InterventionRequestV1 {
            effective_tick: 5,
            ordinal: 0,
            target_entity_id: Ulid::from(9_u128),
            field: "price".to_owned(),
            value_micro: 1,
            rationale: None,
        }],
    };
    ForkContentV1 {
        request_digest: must(request.request_digest()),
        request,
        plan_digest: [0x11; 32],
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    }
}

#[must_use]
pub fn record(content_event: EventId) -> ClaimRecordV1 {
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
        parent_cut: content().request.parent_cut,
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x44; 32],
        trust_policy_digest: [0x45; 32],
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(21_u128),
            grant: Ulid::from(22_u128),
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: root().inner(),
            event_id: content_event.inner(),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

pub fn append_event(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    event_type: &str,
    payload: Vec<u8>,
) -> EventId {
    let draft = EventDraft::new(
        entity(),
        Kind::new(event_type),
        CanonicalBytes::from_vec(payload),
    );
    let mut commands = must(host.command_sender());
    let appended = must(commands.append(timeline, &[draft]));
    must(appended.into_iter().next().ok_or("no Event")).id
}

/// The readable claim `claim_event_id` as the host requests Timeline holds it.
#[must_use]
pub fn stored_claim_of(host: &mut ErasureExecutionHostV1, claim_event_id: Ulid) -> StoredClaimV1 {
    let events = must(scan_requests(host)).events;
    let claimed = events
        .iter()
        .find(|event| event.id.inner() == claim_event_id);
    let entity = must(claimed.ok_or("no claim Event")).entity;
    let record = HostClassificationV1::of(&events)
        .claims
        .into_iter()
        .find(|classified| classified.claim_event_id == claim_event_id)
        .and_then(|classified| match classified.claim {
            HostClaimV1::Readable(record) => Some(*record),
            HostClaimV1::Corrupt | HostClaimV1::Replay(_) => None,
        });
    StoredClaimV1 {
        claim_event_id,
        entity,
        record: must(record.ok_or("no readable claim")),
    }
}

/// Append a copy of `claim` whose actor is `actor`, with a copy of its content
/// on the results root of `actor`.
pub fn copy_claim_for(
    host: &mut ErasureExecutionHostV1,
    claim: &StoredClaimV1,
    actor: Ulid,
) -> Ulid {
    let content = &claim.record.request_content_ref;
    let source = TimelineId::from_ulid(content.timeline_id);
    let bounds = EventReadBounds::new(1_024, 64, 0, usize::MAX);
    let events = must(must(host.read_sender()).read_bounded(source, SeqRange::all(), bounds));
    let found = events
        .into_iter()
        .find(|event| event.id.inner() == content.event_id);
    let payload = must(found.ok_or("no content Event")).payload;
    let root = actor_results_root(actor, 1);
    {
        let mut commands = must(host.command_sender());
        must(commands.create_owned_root_with_id(root, ACTOR_ROOT_NAME, EntityId::from_ulid(actor)));
    }
    let copied = append_event(host, root, CONTENT_EVENT_TYPE, payload.as_slice().to_vec());
    let mut record = claim.record.clone();
    record.actor_entity_id = actor;
    record.request_content_ref = EventRefV1 {
        timeline_id: root.inner(),
        event_id: copied.inner(),
    };
    let payload = must(record.to_payload());
    let requests = counterfactual_requests_timeline();
    append_event(host, requests, REQUEST_EVENT_TYPE, payload).inner()
}

/// Write the parent, the host Timelines and one claim with its content.
pub fn seed(host: &mut ErasureExecutionHostV1) -> StoredClaimV1 {
    {
        let mut commands = must(host.command_sender());
        must(commands.open_root_timeline(parent(), "parent"));
    }
    seed_without_parent(host)
}

/// [`seed`] with a parent Timeline that was never created.
#[must_use]
pub fn seed_without_parent(host: &mut ErasureExecutionHostV1) -> StoredClaimV1 {
    seed_claim_of(host, Ulid::from(ACTOR))
}

/// [`seed_without_parent`] for a claim of `actor`, with its content on the
/// results root of `actor`.
#[must_use]
pub fn seed_claim_of(host: &mut ErasureExecutionHostV1, actor: Ulid) -> StoredClaimV1 {
    let root = actor_results_root(actor, 1);
    must(open_requests_timeline(host));
    {
        let mut commands = must(host.command_sender());
        must(commands.create_owned_root_with_id(root, ACTOR_ROOT_NAME, EntityId::from_ulid(actor)));
    }
    let payload = must(content().to_payload());
    let content_event = append_event(host, root, CONTENT_EVENT_TYPE, payload);
    let mut record = record(content_event);
    record.actor_entity_id = actor;
    record.request_content_ref.timeline_id = root.inner();
    let payload = must(record.to_payload());
    let requests = counterfactual_requests_timeline();
    let claim = append_event(host, requests, REQUEST_EVENT_TYPE, payload);
    StoredClaimV1 {
        claim_event_id: claim.inner(),
        entity: entity(),
        record,
    }
}

#[must_use]
pub fn open_host(config: StoreConfig) -> ErasureExecutionHostV1 {
    must(ErasureExecutionHostV1::open_verified_empty(
        config,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

fn gateway_with_claim(mut host: ErasureExecutionHostV1) -> (Gateway, Arc<StoredClaimV1>) {
    let claim = Arc::new(seed(&mut host));
    (must(Gateway::unprotected_for_harness(host)), claim)
}

#[must_use]
pub fn failed(claim: &StoredClaimV1) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: claim.claim_event_id,
        member: 0,
        state: MemberStateV1::Failed,
        timeline_id: None,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: Some(FailureV1 {
            code: "revoked".to_owned(),
            retryable: false,
        }),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

#[must_use]
pub fn marker(claim: &StoredClaimV1) -> TerminalMarkerV1 {
    TerminalMarkerV1 {
        claim_event_id: claim.claim_event_id,
        state: MemberStateV1::Complete,
        code: None,
    }
}

async fn freeze(gateway: &Gateway, timeline: TimelineId) {
    let frozen = gateway
        .store
        .run_on_host(move |host| host.freeze_timeline_for_test(timeline))
        .await;
    assert!(matches!(frozen, Ok(Some(()))));
}

fn ports<'a>(
    gateway: &'a Gateway,
    claim: &Arc<StoredClaimV1>,
    parent: ParentCheckV1,
) -> GatewayClaimStoreV1<'a> {
    GatewayClaimStoreV1::new(gateway, Arc::clone(claim), parent)
}

/// Every read and write of a readable claim answers from the store.
async fn assert_reads_and_writes(mut ports: GatewayClaimStoreV1<'_>, claim: &StoredClaimV1) {
    assert_eq!(ports.input_state().await, Ok(ClaimInputV1::Readable));
    assert_eq!(ports.written_results().await, Ok(Vec::new()));
    assert_eq!(ports.held_member(0).await, Ok(HeldMemberV1::NoChild));
    // This Gateway has no authorizer, so no pin can be proven current.
    assert_eq!(ports.consent_stop().await, Err(WriteRefusalV1::Refused));
    let result = failed(claim);
    assert_eq!(ports.append_result(&result).await, Ok(()));
    assert_eq!(ports.written_results().await, Ok(vec![result]));
    assert_eq!(ports.append_marker(&marker(claim)).await, Ok(()));
    // A written result and marker are counted by their state, and an exact
    // repeat of either appends nothing and counts nothing.
    assert_eq!(ports.append_result(&failed(claim)).await, Ok(()));
    assert_eq!(ports.append_marker(&marker(claim)).await, Ok(()));
    let text = series(&ports.gateway.telemetry);
    assert!(text.contains("piglor_evaluator_results_total{state=\"failed\"} 1\n"));
    assert!(text.contains("piglor_fork_claims_total{state=\"complete\"} 1\n"));
}

async fn assert_round_trip(config: StoreConfig) {
    let (gateway, claim) = gateway_with_claim(open_host(config));
    assert_reads_and_writes(ports(&gateway, &claim, ParentCheckV1::Read), &claim).await;
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_claim_is_read_and_written_over_memory() {
    assert_round_trip(StoreConfig::Memory).await;
}

#[tokio::test]
async fn a_claim_is_read_and_written_over_sqlite() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    assert_round_trip(StoreConfig::Sqlite { path }).await;
}

/// Both appends of a claim's run answer `expected`.
async fn assert_appends(
    ports: &mut GatewayClaimStoreV1<'_>,
    claim: &StoredClaimV1,
    expected: WriteRefusalV1,
) {
    assert_eq!(ports.append_result(&failed(claim)).await, Err(expected));
    assert_eq!(ports.append_marker(&marker(claim)).await, Err(expected));
}

async fn assert_full(mut ports: GatewayClaimStoreV1<'_>, claim: &StoredClaimV1) {
    assert_appends(&mut ports, claim, WriteRefusalV1::Refused).await;
}

#[tokio::test]
async fn the_timeline_ceiling_bounds_every_append() {
    let (mut gateway, claim) = gateway_with_claim(open_host(StoreConfig::Memory));
    gateway.limits.max_events_per_timeline = 1;
    assert_full(ports(&gateway, &claim, ParentCheckV1::Skip), &claim).await;
    must(gateway.shutdown().await);
    drop(gateway);
}

async fn assert_erased(mut ports: GatewayClaimStoreV1<'_>, claim: &StoredClaimV1) {
    let erased = WriteRefusalV1::Erased;
    assert_eq!(ports.input_state().await, Ok(ClaimInputV1::Erased));
    assert_eq!(ports.written_results().await, Err(erased));
    assert_appends(&mut ports, claim, erased).await;
}

#[tokio::test]
async fn an_erased_timeline_refuses_as_erased() {
    let (gateway, claim) = gateway_with_claim(open_host(StoreConfig::Memory));
    freeze(&gateway, root()).await;
    freeze(&gateway, counterfactual_requests_timeline()).await;
    assert_erased(ports(&gateway, &claim, ParentCheckV1::Skip), &claim).await;
    must(gateway.shutdown().await);
    drop(gateway);
}

#[must_use]
pub fn loopback() -> GatewayServeCompositionV1 {
    GatewayServeCompositionV1 {
        tcp_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        owntracks_owner_key: None,
        fork_admission_socket: None,
        ledger_source: None,
        network_grants: BTreeSet::new(),
        listed_hosts: BTreeSet::new(),
        bundle: None,
    }
}

async fn assert_stale(mut ports: GatewayClaimStoreV1<'_>, claim: &StoredClaimV1) {
    let stale = WriteRefusalV1::Stale;
    assert_eq!(ports.consent_stop().await, Err(stale));
    // The child is looked up without a fence, so a member with no Fork reads
    // as such; its first write is refused.
    assert_eq!(ports.held_member(0).await, Ok(HeldMemberV1::NoChild));
    assert_eq!(ports.input_state().await, Err(stale));
    assert_eq!(ports.written_results().await, Err(stale));
    assert_appends(&mut ports, claim, stale).await;
}

#[tokio::test]
async fn a_migrated_store_answers_stale() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let mut host = open_host(StoreConfig::Sqlite { path: path.clone() });
    let local = GatewayModeProfileIdV1::Local;
    must(bind_gateway_mode_v1(local, loopback(), &mut host));
    let (gateway, claim) = gateway_with_claim(host);
    let air_gapped = GatewayModeProfileIdV1::AirGapped;
    must(migrate_gateway_mode_v1(&path, local, air_gapped));
    assert_stale(ports(&gateway, &claim, ParentCheckV1::Skip), &claim).await;
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn the_member_ports_share_the_room_the_store_read() {
    let (gateway, claim) = gateway_with_claim(open_host(StoreConfig::Memory));
    let mut ports = ports(&gateway, &claim, ParentCheckV1::Skip);
    // This Gateway has no authorizer; the room is read and kept before that.
    let refused = Err(WriteRefusalV1::Refused);
    assert_eq!(ports.consent_stop().await, refused);
    // The kept room answers over a Gateway that could not read it.
    let unread = Gateway::new(Box::new(MemoryStore::default()));
    let shared = ports.room();
    drop(ports);
    let read = shared.participants(&unread, &claim.record).await;
    assert_eq!(read, Ok(&RoomParticipantsV1::Unavailable));
    must(unread.shutdown().await);
    must(gateway.shutdown().await);
    drop(shared);
    drop(unread);
    drop(gateway);
}

/// The answers of ports whose commands cannot run.
async fn assert_refused(mut ports: GatewayClaimStoreV1<'_>, claim: &StoredClaimV1) {
    let refused = WriteRefusalV1::Refused;
    assert_eq!(ports.input_state().await, Err(refused));
    assert_eq!(ports.written_results().await, Err(refused));
    assert_eq!(ports.consent_stop().await, Err(refused));
    assert_eq!(ports.held_member(0).await, Err(refused));
    assert_appends(&mut ports, claim, refused).await;
}

#[tokio::test]
async fn a_closed_executor_refuses_every_port() {
    let (gateway, claim) = gateway_with_claim(open_host(StoreConfig::Memory));
    must(gateway.shutdown().await);
    assert_refused(ports(&gateway, &claim, ParentCheckV1::Skip), &claim).await;
    drop(gateway);
}

#[tokio::test]
async fn a_store_without_an_erasure_host_refuses_every_port() {
    let claim = Arc::new(seed(&mut open_host(StoreConfig::Memory)));
    let gateway = Gateway::new(Box::new(MemoryStore::default()));
    assert_refused(ports(&gateway, &claim, ParentCheckV1::Skip), &claim).await;
    must(gateway.shutdown().await);
    drop(gateway);
}

/// The ports of a claim that did not decode write its marker and nothing else.
async fn assert_marker_only(mut ports: GatewayClaimStoreV1<'_>, claim: &StoredClaimV1) {
    let refused = WriteRefusalV1::Refused;
    assert_eq!(ports.input_state().await, Err(refused));
    assert_eq!(ports.written_results().await, Err(refused));
    assert_eq!(ports.consent_stop().await, Err(refused));
    assert_eq!(ports.held_member(0).await, Err(refused));
    assert_eq!(ports.append_result(&failed(claim)).await, Err(refused));
    assert_eq!(ports.append_marker(&marker(claim)).await, Ok(()));
}

#[tokio::test]
async fn a_claim_that_did_not_decode_takes_only_its_marker() {
    let mut host = open_host(StoreConfig::Memory);
    must(open_requests_timeline(&mut host));
    let requests = counterfactual_requests_timeline();
    let claim_event_id = append_event(&mut host, requests, REQUEST_EVENT_TYPE, vec![0xff]);
    let gateway = must(Gateway::unprotected_for_harness(host));
    let unread = StoredClaimV1 {
        claim_event_id: claim_event_id.inner(),
        entity: entity(),
        record: record(EventId::new()),
    };
    assert_marker_only(GatewayClaimStoreV1::corrupt(&gateway), &unread).await;
    must(gateway.shutdown().await);
    drop(gateway);
}
