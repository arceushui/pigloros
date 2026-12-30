//! The simulated-action store command on the production composition.
//!
//! ADR-141 C2: a bound `SQLite` store, a provisioned Local Principal that
//! may submit World actions, the seam installed-profile port of ADR-140 for
//! its committed previews, and the release or the seam World catalogue.

use axum::{http::StatusCode, response::IntoResponse as _};
use pos_core::{
    store::SeqRange, AuthorityPersistencePortV1, AuthorizationDenialEvidenceV1,
    AuthorizationOutcomeV1, CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1,
    ErasureRecoveryLimitsV1, EventDraft, Kind,
};
use pos_plugin_society::{SocietyDimension, SocietySignal};
use pos_runtime::{
    PreviewClaimKeyV1, PreviewClaimV1, PreviewFailureCodeV1, PreviewOutcomeV1, PreviewRequestV1,
    PreviewResultV1, PREVIEW_REQUEST_EVENT_TYPE_V1, PREVIEW_RESULT_EVENT_TYPE_V1,
};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use serde_json::json;

use super::{
    test_seam::{SeamActionCatalogueV1, UnboundActionCatalogueV1},
    *,
};
use crate::{
    authorization::GatewayAuthorizationAudit,
    counterfactual_routes::tests::serving_forks,
    decision_preview::{
        tests::{
            lose_the_key_service, on_host, permit, restarted_unkeyed, seam, seed, send,
            served_consenting, served_granting, served_with, store_path, table_rows, Served,
            OTHER_ACTOR,
        },
        DecisionPreviewStateV1, DecisionPreviewV1,
    },
    executor::{
        counterfactual::{admission::tests::installed_for, records::RoomRevisionRefV1},
        decision_preview::tests::{actor, entity, erase, raw, PRINCIPAL},
        simulated_action::last_action_bounds,
    },
    local_principal::LocalConsentGrantDraftV1,
    mode_profile::{
        migrate_gateway_mode_v1, test_binding, GatewayModeProfileIdV1, ModeBindingStaleResponseV1,
    },
    router, AppState, GatewayOperationV1, LedgerWriteMode, EVENT_TYPE_ACTION,
    MAX_EVENT_PAYLOAD_BYTES, MAX_TIMELINES,
};
use piglor_ledger::LedgerView;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The World body every fixture action moves.
pub(super) const BODY: &str = "01JC0GATEWAYW90B0DY0000001";
/// The operations the fixture Principal is granted beyond the preview ones.
pub(super) const ACTING: [GatewayOperationV1; 1] = [GatewayOperationV1::SUBMIT_WORLD_ACTION];

/// A served Gateway whose Principal may act, with the seam World catalogue.
async fn acting(directory: &tempfile::TempDir) -> TestResult<Served> {
    let bodies = [entity(BODY)?];
    served_with(directory, &ACTING, (&SeamActionCatalogueV1, &bodies)).await
}

/// A `committed` preview of the fixture actor, admitted under `key`.
async fn committed(served: &Served, key: &str) -> TestResult<EventId> {
    let request = seed(served).await?;
    committed_of(served, key, request).await
}

/// A `committed` preview of the fixture actor of `request`, admitted under
/// `key`; previews of one request under other keys share its inputs, so
/// they take no further root Timeline for a room.
async fn committed_of(
    served: &Served,
    key: &str,
    request: PreviewRequestV1,
) -> TestResult<EventId> {
    let gateway = seam(&served.gateway);
    let receipt = gateway
        .create_decision_preview(
            permit(&gateway).await.map_err(|error| error.to_string())?,
            key,
            request,
        )
        .await
        .map_err(|error| format!("{error:?}"));
    drop(gateway);
    Ok(receipt?.preview_id)
}

/// The proposal of `actor` moving the fixture body at `tick` under the
/// World catalogue `catalogue_version` (1 is the Gateway's).
fn proposal_of(actor: EntityId, tick: u64, catalogue_version: u32) -> TestResult<ProposedAction> {
    let payload = json!({
        "actor_entity_id": actor.to_string(),
        "body_entity_id": BODY,
        "action_kind": "impulse",
        "params": [0.5, 0.25],
        "action_scope": 0,
        "catalogue_version": catalogue_version,
        "tick": tick,
    });
    crate::build_proposed_action(actor, EVENT_TYPE_ACTION, &payload, "world.action.v1.submit")
        .map_err(|error| format!("{error:?}").into())
}

/// A request of the fixture actor on `preview_id` under `key`.
fn request(preview_id: EventId, key: &str, tick: u64, observed_seq: u64) -> TestResult<Request> {
    Ok(SimulatedActionRequestV1 {
        preview_id,
        idempotency_key: key.to_owned(),
        proposal: proposal_of(actor()?, tick, 1)?,
        observed_seq,
    })
}

type Request = SimulatedActionRequestV1;

/// The Debug text an approver's refusal starts with.
const APPROVER_REJECTION: &str = "Gateway(ActionRejectedBy { origin: Approver,";

fn refused<T: std::fmt::Debug>(result: Result<T, SimulatedActionErrorV1>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

fn admitted<T>(result: Result<T, SimulatedActionErrorV1>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

/// The metadata of the factual Timeline of `preview_id`, if recorded.
///
/// The inventory is asked first, as the Gateway does: the erasure read
/// fence cannot classify a Timeline the store does not record, so a
/// metadata read of one is refused, not answered `None`.
async fn factual(gateway: &Gateway, preview_id: EventId) -> TestResult<Option<pos_core::Timeline>> {
    let timeline = factual_timeline_id(preview_id);
    on_host(gateway, move |host| {
        let recorded = host
            .command_sender()
            .and_then(|mut commands| commands.records_timeline(timeline))
            .map_err(|error| format!("{error:?}"))?;
        if !recorded {
            return Ok(None);
        }
        host.read_sender()
            .and_then(|mut reads| reads.timeline(timeline))
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// Append `count` Events of `bytes` payload bytes to `timeline` as another
/// route would.
async fn append_foreign(
    gateway: &Gateway,
    timeline: TimelineId,
    count: usize,
    bytes: usize,
) -> TestResult {
    on_host(gateway, move |host| {
        let drafts = (0..count)
            .map(|_| {
                EventDraft::new(
                    EntityId::new(),
                    Kind::new("society.signal.v1"),
                    CanonicalBytes::from_vec(vec![0; bytes]),
                )
            })
            .collect::<Vec<_>>();
        host.command_sender()
            .and_then(|mut commands| commands.append(timeline, &drafts))
            .map(drop)
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// The preview `preview_id` as its actor reads it.
async fn read(gateway: &Gateway, preview_id: EventId) -> TestResult<DecisionPreviewV1> {
    let permit = permit(gateway).await?;
    Ok(admitted_preview(
        gateway.read_decision_preview(permit, preview_id).await,
    )?)
}

fn admitted_preview<T>(result: Result<T, DecisionPreviewErrorV1>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

/// ADR-141 P5: the derived identity, against the independent Python
/// BLAKE3 `derive_key` of the preview ID's 16 big-endian bytes.
#[test]
fn the_factual_timeline_identity_is_derived_from_the_preview() -> TestResult {
    for (preview, expected) in [
        ("01JC0GATEWAYW90PREV1EW0001", "6FFDPG8WFNNFDV2SX5Z8HQK76P"),
        ("00000000000000000000000000", "1Z06HXE0DJM95C0XN57H1SNNGS"),
        ("7ZZZZZZZZZZZZZZZZZZZZZZZZZ", "4RC9E64416GC1VPTYTP5BSADCA"),
    ] {
        let preview_id = EventId::from_ulid(Ulid::from_string(preview)?);
        assert_eq!(factual_timeline_id(preview_id).to_string(), expected);
    }
    assert_eq!(FACTUAL_TIMELINE_NAME, "decision-preview-factual");
    assert_eq!(MAX_SIMULATED_ACTIONS_IN_FLIGHT, 4);
    assert_eq!(MAX_SIMULATED_ACTIONS_PER_MINUTE, 60);
    assert_eq!(MAX_FACTUAL_TIMELINES_PER_PRINCIPAL, 16);
    Ok(())
}

/// The value of `result`; a fixture failure ends the test with its Debug
/// text (these tests end with an explicit shutdown, so they cannot use `?`).
fn must<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        use std::io::Write as _;
        // `resume_unwind` skips the panic hook, so the text is written first.
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

/// The acting Gateway of a fresh store at `directory`.
pub(super) async fn acting_must(directory: &tempfile::TempDir) -> Served {
    must(acting(directory).await)
}

/// A `committed` preview of the fixture actor, admitted under `key`.
pub(super) async fn preview_must(served: &Served, key: &str) -> EventId {
    must(committed(served, key).await)
}

/// A request of the fixture actor on `preview_id` under `key`.
fn request_must(preview_id: EventId, key: &str, tick: u64, observed_seq: u64) -> Request {
    must(request(preview_id, key, tick, observed_seq))
}

/// The answer to the fixture actor's action on `preview_id` under `key`.
async fn submit_on(
    gateway: &Gateway,
    preview_id: EventId,
    key: &str,
    (tick, observed_seq): (u64, u64),
) -> Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1> {
    let attempt = request_must(preview_id, key, tick, observed_seq);
    gateway.submit_simulated_action(attempt).await
}

/// The outcome of an action the Gateway must commit or recover.
async fn commit_on(
    gateway: &Gateway,
    preview_id: EventId,
    key: &str,
    attempt: (u64, u64),
) -> SimulatedActionOutcomeV1 {
    must(admitted(submit_on(gateway, preview_id, key, attempt).await))
}

/// The refusal of an action the Gateway must refuse, as text.
async fn refusal_on(
    gateway: &Gateway,
    preview_id: EventId,
    key: &str,
    attempt: (u64, u64),
) -> String {
    refused(submit_on(gateway, preview_id, key, attempt).await)
}

/// The factual Timeline of `preview_id`, if recorded.
async fn factual_must(gateway: &Gateway, preview_id: EventId) -> Option<pos_core::Timeline> {
    must(factual(gateway, preview_id).await)
}

/// The preview `preview_id` as its actor reads it.
async fn read_must(gateway: &Gateway, preview_id: EventId) -> DecisionPreviewV1 {
    must(read(gateway, preview_id).await)
}

/// Stop the served Gateway.
pub(super) async fn stop_served(served: &Served) {
    must(served.gateway.shutdown().await);
}

/// The acting Gateway's seam catalogue answers for `profile`, and a release
/// port that may not register does not.
fn assert_catalogues_answer(profile: &str, gate: &Arc<dyn ErasureGate>) {
    let bodies = [must(entity(BODY))];
    let seam_registry = SeamActionCatalogueV1.world_action_registry(
        profile,
        &bodies,
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
        Arc::clone(gate),
    );
    assert!(must(seam_registry).is_some(), "{profile}");
    let release = ReleaseActionCatalogueV1 { registers: false }.world_action_registry(
        profile,
        &bodies,
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
        Arc::clone(gate),
    );
    assert!(must(release).is_none(), "{profile}");
}

/// A release port that may not register installs no catalogue, and the seam
/// registers the reviewed entry under each mode's live profile.
#[test]
fn the_catalogue_port_answers_per_mode_profile() {
    let host = must(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    let gate = host.containment_gate();
    for (mode, profile) in [
        (GatewayModeProfileIdV1::Local, "live-local-v1"),
        (GatewayModeProfileIdV1::AirGapped, "live-air-gapped-v1"),
    ] {
        assert_eq!(test_binding(mode, []).registration_profile_id(), profile);
        assert_catalogues_answer(profile, &gate);
    }
}

/// A catalogue that cannot be bound leaves the composition and its routes
/// serving, with no World composed.
#[tokio::test]
async fn an_unbound_catalogue_leaves_the_gateway_serving() {
    let directory = must(tempfile::tempdir());
    let served = must(served_with(&directory, &ACTING, (&UnboundActionCatalogueV1, &[])).await);
    assert!(!served.gateway.world_composed());
    let preview_id = preview_must(&served, "p-1").await;
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(IncompatibleProfile)");
    stop_served(&served).await;
    drop(served);
}

/// Without an installed catalogue an authorized action that finds no preview
/// or no receipt is `409 incompatible-profile` and opens nothing; every other
/// refusal keeps its own answer, and the readiness latch comes first.
#[tokio::test]
async fn the_release_catalogue_admits_no_fresh_action() {
    let directory = must(tempfile::tempdir());
    let served = must(
        served_with(
            &directory,
            &ACTING,
            (&ReleaseActionCatalogueV1 { registers: false }, &[]),
        )
        .await,
    );
    let preview_id = preview_must(&served, "p-1").await;
    // An unknown preview, an absent factual Timeline and a stale observation
    // of it.
    for (preview, attempt) in [
        (EventId::new(), (1, 0)),
        (preview_id, (1, 0)),
        (preview_id, (1, 5)),
    ] {
        let refusal = refusal_on(&served.gateway, preview, "a-1", attempt).await;
        assert_eq!(refusal, "Refused(IncompatibleProfile)");
    }
    assert!(factual_must(&served.gateway, preview_id).await.is_none());

    let slots = take_all_slots(&served);
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(InFlightLimit)");
    drop(slots);

    misshapen_factual(&served.gateway, preview_id, "other", must(actor())).await;
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(refusal, "Preview(Internal)");

    served.gateway.action_readiness.set_ready(false);
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(AdmissionUnready)");
    stop_served(&served).await;
    drop(served);
}

/// The answer is the Gateway's authorization denial.
fn assert_authorization_denied(answer: &Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1>) {
    assert!(
        matches!(
            answer,
            Err(SimulatedActionErrorV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{answer:?}"
    );
}

/// ADR-141 P13 step 4: the authority decision and its `403` come before
/// the catalogue gate, whether the catalogue is bound or the release one.
#[tokio::test]
async fn an_ungranted_action_is_denied_before_the_gate() {
    let directory = must(tempfile::tempdir());
    let ungranted = must(served_with(&directory, &[], (&SeamActionCatalogueV1, &[])).await);
    let preview_id = preview_must(&ungranted, "p-1").await;
    let denied = submit_on(&ungranted.gateway, preview_id, "a-1", (1, 0)).await;
    assert_authorization_denied(&denied);
    stop_served(&ungranted).await;
    drop(ungranted);
}

/// ADR-141 P13 step 4: with no catalogue installed, an ungranted action is
/// still `403`, not `409 incompatible-profile`.
#[tokio::test]
async fn an_ungranted_action_is_denied_before_the_release_gate() {
    let directory = must(tempfile::tempdir());
    let released = must(
        served_with(
            &directory,
            &[],
            (&ReleaseActionCatalogueV1 { registers: false }, &[]),
        )
        .await,
    );
    let preview_id = preview_must(&released, "p-1").await;
    let denied = submit_on(&released.gateway, preview_id, "a-1", (1, 0)).await;
    assert_authorization_denied(&denied);
    stop_served(&released).await;
    drop(released);
}

/// ADR-141 P13 steps 5a and 6: a latched Gateway refuses an unknown
/// preview as unready, before any preview lookup.
#[tokio::test]
async fn the_readiness_latch_comes_before_the_preview_lookup() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    served.gateway.action_readiness.set_ready(false);
    let refusal = refusal_on(&served.gateway, EventId::new(), "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(AdmissionUnready)");
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 P38: a latched Gateway refuses after the gate, before any
/// lookup; released again it admits.
#[tokio::test]
async fn the_readiness_latch_holds_admission() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    served.gateway.action_readiness.set_ready(false);
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(AdmissionUnready)");
    assert!(factual_must(&served.gateway, preview_id).await.is_none());
    served.gateway.action_readiness.set_ready(true);
    let outcome = commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(outcome.receipt.seq, Seq::from_u64(1));
    stop_served(&served).await;
    drop(served);
}

/// The first action's receipt and the factual Timeline it opened.
async fn assert_first_commit(served: &Served, preview_id: EventId) -> SimulatedActionOutcomeV1 {
    let timeline_id = factual_timeline_id(preview_id);
    let first = commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert!(!first.retried);
    assert_eq!(first.receipt.timeline_id, timeline_id);
    assert_eq!(first.receipt.seq, Seq::from_u64(1));
    let cursor = first.receipt.next_cursor.clone().unwrap_or_default();
    assert!(cursor.starts_with("v1."), "{cursor}");
    assert!(cursor.ends_with(&format!(".{timeline_id}.2")), "{cursor}");
    let opened = factual_must(&served.gateway, preview_id).await;
    let meta = opened.map(|timeline| timeline.meta);
    assert_eq!(
        meta.as_ref().and_then(|meta| meta.owner),
        Some(must(actor()))
    );
    let name = meta.and_then(|meta| meta.name);
    assert_eq!(name.as_deref(), Some(FACTUAL_TIMELINE_NAME));
    first
}

/// The audits of the committed Event `event_id`.
fn audits_of(served: &Served, event_id: EventId) -> usize {
    served
        .gateway
        .authorization
        .as_ref()
        .map_or(0, |authorization| {
            authorization
                .audits()
                .iter()
                .filter(|audit| audit.event_id() == Some(event_id))
                .count()
        })
}

/// The action decision of the fixture actor on `preview_id` at `micros`.
fn decided_at(
    authorization: &GatewayAuthorization,
    preview_id: EventId,
    micros: u64,
) -> GatewayAuthorizationDecision {
    let proposal = must(proposal_of(must(actor()), 1, 1));
    must(
        authorization
            .authorize(GatewayAuthorizationRequest::action(
                proposal.actor_entity_id,
                factual_timeline_id(preview_id),
                proposal.event_type.as_str(),
                proposal.capability.as_str(),
                WallTime::from_micros(micros),
            ))
            .map_err(|_| "the action decision is refused"),
    )
}

/// A time far after every fixture decision, in microseconds.
const FAR_FUTURE_MICROS: u64 = 4_000_000_000_000_000;

/// The commit fence's clock of the retry test.
fn far_future_clock() -> WallTime {
    WallTime::from_micros(FAR_FUTURE_MICROS)
}

/// ADR-141 D10: an exact retry is audited with the decision re-authorized
/// at the commit fence, not the one of step 4.
#[tokio::test]
async fn an_exact_retry_audits_the_commit_fence_decision() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let committed = commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    let authorization = must(served.gateway.authorization.clone().ok_or("provisioned"));
    let fenced_gateway = served
        .gateway
        .clone()
        .with_fence_clock_for_test(far_future_clock);
    let retried = commit_on(&fenced_gateway, preview_id, "a-1", (1, 0)).await;
    drop(fenced_gateway);
    assert!(retried.retried);
    let audited = authorization
        .audits()
        .iter()
        .rev()
        .find(|audit| audit.event_id() == Some(committed.receipt.event_id))
        .map(GatewayAuthorizationAudit::request_digest);
    let fenced = decided_at(&authorization, preview_id, FAR_FUTURE_MICROS);
    assert_eq!(audited, Some(fenced.request_digest()));
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 P6, P17, D10 and D21: the first attempt opens the actor-owned
/// factual Timeline and commits; an exact retry answers the same Event,
/// audited again; the same key with another request conflicts.
#[tokio::test]
async fn an_action_commits_on_its_factual_timeline_and_retries() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let first = assert_first_commit(&served, preview_id).await;
    let retried = commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert!(retried.retried);
    assert_eq!(retried.receipt, first.receipt);
    // The commit and its exact retry are each audited.
    assert_eq!(audits_of(&served, first.receipt.event_id), 2);
    for attempt in [(2, 0), (1, 1)] {
        let refusal = refusal_on(&served.gateway, preview_id, "a-1", attempt).await;
        assert_eq!(refusal, "Gateway(IngressConflict)");
    }
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 P13 step 10.5: a later action binds the new head, a stale or a
/// foreign-moved head is refused, and the preview reads the last action
/// with its state unchanged.
#[tokio::test]
async fn a_later_action_binds_the_head_it_observed() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let timeline_id = factual_timeline_id(preview_id);
    commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    let second = commit_on(&served.gateway, preview_id, "a-2", (2, 1)).await;
    assert_eq!(second.receipt.seq, Seq::from_u64(2));
    let stale = refusal_on(&served.gateway, preview_id, "a-3", (3, 1)).await;
    assert_eq!(stale, "Gateway(ActionObservationStale)");
    must(append_foreign(&served.gateway, timeline_id, 1, 8).await);
    let moved = refusal_on(&served.gateway, preview_id, "a-4", (3, 2)).await;
    assert_eq!(moved, "Gateway(ActionObservationStale)");
    let preview = read_must(&served.gateway, preview_id).await;
    assert_eq!(preview.actions.factual_timeline_id, Some(timeline_id));
    assert_eq!(
        preview.actions.last_action,
        LastSimulatedActionV1::Receipt(second.receipt)
    );
    assert!(matches!(
        preview.state,
        DecisionPreviewStateV1::Committed { .. }
    ));
    assert_eq!(preview.state.generation(), 2);
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 P13 step 10.2: an absent factual Timeline admits only
/// `observed_seq` 0, opens nothing otherwise, and the preview reads no
/// factual Timeline.
#[tokio::test]
async fn an_absent_factual_timeline_admits_only_sequence_zero() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let stale = refusal_on(&served.gateway, preview_id, "a-0", (1, 1)).await;
    assert_eq!(stale, "Gateway(ActionObservationStale)");
    assert!(factual_must(&served.gateway, preview_id).await.is_none());
    let unopened = read_must(&served.gateway, preview_id).await;
    assert_eq!(unopened.actions.factual_timeline_id, None);
    assert_eq!(unopened.actions.last_action, LastSimulatedActionV1::Absent);
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 D18: an approver's refusal of a first attempt keeps the empty
/// factual Timeline the attempt opened, the preview reads it, and a second
/// first attempt commits on it.
#[tokio::test]
async fn a_refused_first_action_keeps_an_empty_factual_timeline() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let rejected = must(rejected_request(preview_id, "a-1"));
    let refusal = served.gateway.submit_simulated_action(rejected).await;
    assert!(
        matches!(
            refusal,
            Err(SimulatedActionErrorV1::Gateway(
                GatewayError::ActionRejectedBy {
                    origin: pos_runtime::ActionRejectionOriginV1::Approver,
                    ..
                }
            ))
        ),
        "{refusal:?}"
    );
    let opened = factual_must(&served.gateway, preview_id).await;
    assert_eq!(
        opened.as_ref().map(|timeline| timeline.head),
        Some(Seq::ZERO)
    );
    let owner = opened.and_then(|timeline| timeline.meta.owner);
    assert_eq!(owner, Some(must(actor())));
    let empty = read_must(&served.gateway, preview_id).await;
    let timeline_id = factual_timeline_id(preview_id);
    assert_eq!(empty.actions.factual_timeline_id, Some(timeline_id));
    assert_eq!(empty.actions.last_action, LastSimulatedActionV1::Absent);
    let outcome = commit_on(&served.gateway, preview_id, "a-2", (1, 0)).await;
    assert_eq!(outcome.receipt.seq, Seq::from_u64(1));
    stop_served(&served).await;
    drop(served);
}

/// The claim of `request` by `principal_id` under `key`, with the result
/// `outcome` when one is given.
fn claimed(
    host: &mut ErasureExecutionHostV1,
    (request, key, principal_id): (&PreviewRequestV1, &str, [u8; 16]),
    consent: EntityId,
    outcome: Option<PreviewOutcomeV1>,
) -> EventId {
    let actor = must(actor());
    let claim = PreviewClaimV1 {
        principal_id,
        actor_entity_id: actor,
        request: request.clone(),
        consent_ref: consent,
        profile_digest: [1; 32],
        mode_profile_digest: [0; 32],
    };
    let payload = must(claim.to_payload());
    let entity = PreviewClaimKeyV1::derive(principal_id, actor, key).entity();
    let preview_id = must(raw(host, entity, PREVIEW_REQUEST_EVENT_TYPE_V1, payload)).id;
    if let Some(outcome) = outcome {
        let result = PreviewResultV1 {
            preview_id,
            outcome,
        };
        let entity = EntityId::from_ulid(preview_id.inner());
        must(raw(
            host,
            entity,
            PREVIEW_RESULT_EVENT_TYPE_V1,
            result.to_payload(),
        ));
    }
    preview_id
}

/// An `admitted`, a `failed` and another Principal's `computed` preview of
/// the fixture actor, written as claims.
async fn unadmitting_previews(served: &Served) -> [EventId; 3] {
    let claims = must(seed(served).await);
    let consent = served.consent;
    on_host_must(&served.gateway, move |host| {
        let failed = PreviewOutcomeV1::Failed(PreviewFailureCodeV1::input_deleted());
        let computed = Some(PreviewOutcomeV1::Computed);
        Ok([
            claimed(host, (&claims, "c-1", PRINCIPAL), consent, None),
            claimed(host, (&claims, "c-2", PRINCIPAL), consent, Some(failed)),
            claimed(host, (&claims, "c-3", [9; 16]), consent, computed),
        ])
    })
    .await
}

/// A `committed` preview whose Preference was erased afterwards, so it
/// reads `degraded`.
async fn degraded_preview(served: &Served) -> EventId {
    let erased = must(seed(served).await);
    let preference = erased.preference.clone();
    let preview_id = must(committed_of(served, "p-2", erased).await);
    on_host_must(&served.gateway, move |host| {
        erase(
            host,
            pos_core::GatewayRevisionKindV1::Preference,
            &preference,
        )
        .map_err(|error| error.to_string())
    })
    .await;
    preview_id
}

/// ADR-141 D5: an unknown preview, another Principal's, and one that is
/// `admitted`, `failed` or `degraded` answer the same `404`, and none
/// opens the factual Timeline.
#[tokio::test]
async fn only_the_actors_committed_preview_admits_an_action() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let [admitted_id, failed_id, foreign_id] = unadmitting_previews(&served).await;
    let degraded = degraded_preview(&served).await;
    for (key, preview_id) in [
        ("a-1", EventId::new()),
        ("a-2", admitted_id),
        ("a-3", failed_id),
        ("a-4", foreign_id),
        ("a-5", degraded),
    ] {
        let refusal = refusal_on(&served.gateway, preview_id, key, (1, 0)).await;
        assert_eq!(refusal, "Preview(NotFound)", "{key}");
        let opened = factual_must(&served.gateway, preview_id).await;
        assert!(opened.is_none(), "{key}");
    }
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 D5: another actor's action on the fixture actor's `committed`
/// preview answers the same `404`.
#[tokio::test]
async fn another_actor_cannot_act_on_the_preview() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let mut other_actor = request_must(preview_id, "a-0", 1, 0);
    other_actor.proposal = must(proposal_of(must(entity(OTHER_ACTOR)), 1, 1));
    let refusal = refused(served.gateway.submit_simulated_action(other_actor).await);
    assert_eq!(refusal, "Preview(NotFound)");
    assert!(factual_must(&served.gateway, preview_id).await.is_none());
    stop_served(&served).await;
    drop(served);
}

/// Record a Timeline under the factual identity of `preview_id`, named
/// `name` and owned by `owner`.
async fn misshapen_factual(gateway: &Gateway, preview_id: EventId, name: &str, owner: EntityId) {
    let name = name.to_owned();
    on_host_must(gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| {
                commands.create_owned_root_with_id(factual_timeline_id(preview_id), &name, owner)
            })
            .map(drop)
            .map_err(|error| format!("{error:?}"))
    })
    .await;
}

/// ADR-141 P15: a recorded Timeline under the derived identity with
/// another owner or name is the internal-failure arm, for the action and
/// for the preview read, which share the shape check.
#[tokio::test]
async fn a_misshapen_factual_timeline_is_the_internal_failure_arm() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    for (key, name, owner) in [
        ("p-1", FACTUAL_TIMELINE_NAME, must(entity(OTHER_ACTOR))),
        ("p-2", "another-name", must(actor())),
    ] {
        let preview_id = preview_must(&served, key).await;
        misshapen_factual(&served.gateway, preview_id, name, owner).await;
        let refusal = refusal_on(&served.gateway, preview_id, key, (1, 0)).await;
        assert_eq!(refusal, "Preview(Internal)", "{key}");
        let read = served
            .gateway
            .read_decision_preview(
                must(
                    permit(&served.gateway)
                        .await
                        .map_err(|error| error.to_string()),
                ),
                preview_id,
            )
            .await;
        assert!(
            matches!(read, Err(DecisionPreviewErrorV1::Internal)),
            "{key}: {read:?}"
        );
    }
    stop_served(&served).await;
    drop(served);
}

/// A request on `preview_id` whose action the World approver refuses.
fn rejected_request(preview_id: EventId, key: &str) -> TestResult<Request> {
    let mut rejected = request(preview_id, key, 1, 0)?;
    rejected.proposal = proposal_of(actor()?, 1, 9)?;
    Ok(rejected)
}

/// A refused first attempt on a fresh `committed` preview numbered `index`:
/// the preview, the refusal and whether it opened the factual Timeline.
async fn first_attempt(
    served: &Served,
    request: &PreviewRequestV1,
    index: usize,
) -> (EventId, String, bool) {
    let key = format!("p-{index}");
    let preview_id = must(committed_of(served, &key, request.clone()).await);
    let first = must(rejected_request(preview_id, "a-1"));
    let refusal = refused(served.gateway.submit_simulated_action(first).await);
    let opened = must(factual(&served.gateway, preview_id).await).is_some();
    (preview_id, refusal, opened)
}

/// Run `operation` on the Gateway's host, ending the test on a failure.
async fn on_host_must<T: Send + 'static>(
    gateway: &Gateway,
    operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, String> + Send + 'static,
) -> T {
    must(on_host(gateway, operation).await)
}

/// Freeze the factual Timeline of `preview_id`, as an erasure of its owner
/// does.
async fn freeze_factual(gateway: &Gateway, preview_id: EventId) {
    let timeline = factual_timeline_id(preview_id);
    on_host_must(gateway, move |host| {
        host.freeze_timeline_for_test(timeline);
        Ok(())
    })
    .await;
}

/// A `computed` preview of another Principal whose factual Timeline the
/// store records, which the acting Principal's ceiling must not count.
async fn foreign_factual(served: &Served, request: PreviewRequestV1) {
    let consent = served.consent;
    let owner = must(actor());
    on_host_must(&served.gateway, move |host| {
        let computed = Some(PreviewOutcomeV1::Computed);
        let preview_id = claimed(host, (&request, "f-1", [9; 16]), consent, computed);
        host.command_sender()
            .and_then(|mut commands| {
                let timeline = factual_timeline_id(preview_id);
                commands.create_owned_root_with_id(timeline, FACTUAL_TIMELINE_NAME, owner)
            })
            .map(drop)
            .map_err(|error| format!("{error:?}"))
    })
    .await;
}

/// Each of `attempts` was refused by the approver and opened its factual
/// Timeline.
fn assert_rejected_and_opened(attempts: &[(EventId, String, bool)]) {
    for (index, (_, refusal, opened)) in attempts.iter().enumerate() {
        assert!(
            refusal.starts_with(APPROVER_REJECTION) && *opened,
            "{index} {refusal}"
        );
    }
}

/// A Principal's previews hold at most sixteen factual Timelines, each
/// opened by a first attempt even when the approver refused it; another
/// Principal's do not count. The seventeenth is refused and nothing is
/// opened, until an erasure freezes one, whose place is then free again.
#[tokio::test]
async fn the_seventeenth_factual_timeline_is_refused() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    // One request for every preview: each seed takes a root Timeline for
    // its room, and the room fixture admits at most 16 roots.
    let request = must(seed(&served).await);
    foreign_factual(&served, request.clone()).await;
    let mut attempts = Vec::new();
    for index in 0..MAX_FACTUAL_TIMELINES_PER_PRINCIPAL {
        attempts.push(first_attempt(&served, &request, index).await);
    }
    assert_rejected_and_opened(&attempts);
    let (_, refusal, opened) =
        first_attempt(&served, &request, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL).await;
    assert_eq!(refusal, "Refused(FactualTimelineLimit)");
    assert!(!opened);
    freeze_factual(&served.gateway, attempts[0].0).await;
    let after = first_attempt(&served, &request, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL + 1).await;
    assert_rejected_and_opened(&[after]);
    let (_, refusal, opened) =
        first_attempt(&served, &request, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL + 2).await;
    assert_eq!(refusal, "Refused(FactualTimelineLimit)");
    assert!(!opened);
    must(served.gateway.shutdown().await);
    drop(served);
}

/// A factual Timeline whose owner's key is gone holds no place. While the key
/// service can't be read, no place is taken as free.
#[tokio::test]
async fn a_lost_key_frees_a_factual_place_and_an_unread_one_does_not() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let request = must(seed(&served).await);
    let owner = must(actor());
    on_host_must(&served.gateway, move |host| {
        host.assign_test_person_key(owner)
            .map_err(|error| format!("{error:?}"))
    })
    .await;
    let mut attempts = Vec::new();
    for index in 0..MAX_FACTUAL_TIMELINES_PER_PRINCIPAL {
        attempts.push(first_attempt(&served, &request, index).await);
    }
    assert_rejected_and_opened(&attempts);
    on_host_must(&served.gateway, move |host| {
        host.destroy_test_person_key(owner)
            .and_then(|()| host.renew_test_person_key(owner))
            .map_err(|error| format!("{error:?}"))
    })
    .await;
    // The inputs under the lost key are gone too.
    let request = must(seed(&served).await);
    let after = first_attempt(&served, &request, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL).await;
    assert_rejected_and_opened(&[after]);

    let key = "p-unread";
    let preview_id = must(committed_of(&served, key, request.clone()).await);
    must(lose_the_key_service(&served.gateway).await);
    let attempt = must(rejected_request(preview_id, "a-1"));
    let refusal = refused(served.gateway.submit_simulated_action(attempt).await);
    assert!(
        refusal.contains("ErasureContainmentUnavailable"),
        "{refusal}"
    );
    assert!(must(factual(&served.gateway, preview_id).await).is_none());
    must(served.gateway.shutdown().await);
    drop(served);
}

/// A request of each route that stores what `actor` wrote, on identifiers
/// that name nothing.
fn writing_requests(actor: &str) -> [(String, serde_json::Value); 6] {
    let unknown = Ulid::generate().to_string();
    let action = json!({
        "entity_id": actor,
        "event_type": "world.action.v1",
        "capability": "world.action.v1.submit",
        "payload": {
            "actor_entity_id": actor,
            "body_entity_id": BODY,
            "action_kind": "impulse",
            "params": [0.5, 0.25],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1,
        },
    });
    let mut simulated = action.clone();
    simulated["observed_seq"] = json!(0);
    let intervention = json!({
        "ordinal": 0,
        "effective_tick": 5,
        "target_entity_id": actor,
        "field": "price",
        "operation": "set",
        "value_micro": 1,
    });
    let claim = json!({
        "parent_cut": {"timeline_id": unknown, "seq": 2},
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
    });
    let mut fork = claim.clone();
    fork["label"] = json!("fork");
    fork["interventions"] = json!([intervention]);
    let condition =
        |name: &str| json!({"label": "member", "condition": name, "interventions": [intervention]});
    let mut ensemble = claim;
    ensemble["conditions"] = json!([condition("ordinary"), condition("adversarial")]);
    ensemble["measures"] = json!([]);
    let preview = format!("/v1/decision-previews/{unknown}");
    [
        ("/v1/timelines".to_owned(), json!({"name": "unkeyed"})),
        (
            format!("/v1/timelines/{unknown}/signals"),
            json!({"entity_id": actor, "dimension": "trust", "value": 0.5, "subject": "s"}),
        ),
        (format!("/v1/timelines/{unknown}/actions"), action),
        (format!("{preview}/actions"), simulated),
        (format!("{preview}/forks"), fork),
        (format!("{preview}/ensembles"), ensemble),
    ]
}

/// Without a key service no route that stores what a person wrote does
/// anything: each answers `409 incompatible-profile`, before any Timeline is
/// looked up, and no table gains a row.
#[tokio::test]
async fn without_a_key_file_no_route_stores_what_a_person_wrote() -> TestResult {
    let directory = tempfile::tempdir()?;
    let operations = [
        GatewayOperationV1::APPEND_SIGNAL,
        GatewayOperationV1::SUBMIT_WORLD_ACTION,
        GatewayOperationV1::CREATE_FORK,
        GatewayOperationV1::CREATE_ENSEMBLE,
    ];
    let grant = |purpose: &str, categories: &[&str]| LocalConsentGrantDraftV1 {
        purpose: purpose.to_owned(),
        data_categories: categories
            .iter()
            .map(|&category| category.to_owned())
            .collect(),
        export_permitted: true,
        fork_permitted: true,
    };
    let operation = ["timeline", "society.signal", "fork", "ensemble"];
    let grants = vec![
        grant("operation", &operation),
        grant("action", &["world.action.v1"]),
    ];
    let bodies = [entity(BODY)?];
    let catalogue = (
        &SeamActionCatalogueV1 as &dyn InstalledActionCatalogueV1,
        bodies.as_slice(),
    );
    let mode = GatewayModeProfileIdV1::Local;
    let served = served_consenting(mode, &directory, &operations, catalogue, None, grants).await?;
    let request = seed(&served).await?;
    let room = RoomRevisionRefV1 {
        room_id: request.scenario_room.id,
        revision: request.scenario_room.revision.get(),
        provenance_digest: request.scenario_room.digest,
    };
    let installed = on_host(&served.gateway, move |host| Ok(installed_for(host, &room))).await?;
    served.gateway.shutdown().await?;
    drop(served);

    let unkeyed = restarted_unkeyed(&directory, catalogue).await?;
    let gateway = serving_forks(&unkeyed.gateway, installed)?;
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let routes = writing_requests(&actor()?.inner().to_string());
    let before = table_rows(&directory)?;
    for (uri, body) in routes {
        let (status, answer) = send(&app, "POST", &uri, Some("unkeyed"), Some(&body)).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{uri}: {answer}");
        assert_eq!(answer["code"], "incompatible-profile", "{uri}: {answer}");
    }
    assert_eq!(table_rows(&directory)?, before);
    drop(app);
    drop(gateway);
    unkeyed.gateway.shutdown().await?;
    Ok(())
}

/// ADR-141 P15: a claim on the `decision-previews` Timeline that does not
/// decode is the internal-failure arm of the per-Principal ceiling, and
/// nothing is opened.
#[tokio::test]
async fn an_undecodable_claim_is_the_internal_failure_arm() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = must(committed(&served, "p-1").await);
    on_host_must(&served.gateway, |host| {
        raw(
            host,
            EntityId::new(),
            PREVIEW_REQUEST_EVENT_TYPE_V1,
            vec![0xff],
        )
        .map(drop)
    })
    .await;
    let attempt = must(request(preview_id, "a-1", 1, 0));
    let refusal = refused(served.gateway.submit_simulated_action(attempt).await);
    assert_eq!(refusal, "Preview(Internal)");
    assert!(must(factual(&served.gateway, preview_id).await).is_none());
    must(served.gateway.shutdown().await);
    drop(served);
}

/// ADR-141 §3: a frozen factual Timeline refuses an exact retry as
/// deleted, never with its receipt, and the preview read withholds its last
/// action as deleted while still naming the Timeline.
#[tokio::test]
async fn a_frozen_factual_timeline_refuses_retries_and_withholds_its_action() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = must(committed(&served, "p-1").await);
    let attempt = must(request(preview_id, "a-1", 1, 0));
    must(admitted(
        served
            .gateway
            .submit_simulated_action(attempt.clone())
            .await,
    ));
    freeze_factual(&served.gateway, preview_id).await;
    let retry = served.gateway.submit_simulated_action(attempt).await;
    assert!(
        matches!(
            retry,
            Err(SimulatedActionErrorV1::Gateway(GatewayError::Store(
                pos_core::CoreError::ErasureAccessFrozen
            )))
        ),
        "{retry:?}"
    );
    let preview = must(read(&served.gateway, preview_id).await);
    let timeline_id = factual_timeline_id(preview_id);
    assert_eq!(preview.actions.factual_timeline_id, Some(timeline_id));
    assert_eq!(preview.actions.last_action, LastSimulatedActionV1::Deleted);
    must(served.gateway.shutdown().await);
    drop(served);
}

/// ADR-141 §3: the factual Timeline's actions are bounded by the Gateway's
/// `events_per_timeline`.
#[tokio::test]
async fn the_event_ceiling_bounds_a_factual_timeline() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = must(committed(&served, "p-1").await);
    let mut bounded = served.gateway.clone();
    bounded.limits.max_events_per_timeline = 1;
    let first = must(request(preview_id, "a-1", 1, 0));
    must(admitted(bounded.submit_simulated_action(first).await));
    let second = must(request(preview_id, "a-2", 2, 1));
    let refusal = refused(bounded.submit_simulated_action(second).await);
    drop(bounded);
    assert_eq!(refusal, "Gateway(EventLimitReached { maximum: 1 })");
    must(served.gateway.shutdown().await);
    drop(served);
}

/// Create client roots on the Gateway's host until one root is left under
/// the root ceiling.
async fn fill_roots_but_one(gateway: &Gateway) {
    let host_roots = gateway.store.host_timelines().roots();
    on_host_must(gateway, move |host| {
        let clients = host
            .read_sender()
            .and_then(|mut reads| {
                reads.client_root_timeline_count_bounded(MAX_TIMELINES, &host_roots)
            })
            .map_err(|error| format!("{error:?}"))?;
        (clients..MAX_TIMELINES - 1).try_for_each(|index| {
            host.command_sender()
                .and_then(|mut commands| commands.create_timeline(&format!("root-{index}")))
                .map(drop)
                .map_err(|error| format!("{error:?}"))
        })
    })
    .await;
}

/// ADR-141 P8: a factual Timeline counts against the root ceiling, so at
/// the ceiling a first attempt is refused for good and opens nothing.
#[tokio::test]
async fn a_full_root_ceiling_refuses_a_factual_timeline() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let filler = preview_must(&served, "p-2").await;
    fill_roots_but_one(&served.gateway).await;
    // One root is left: the filler's factual Timeline takes it.
    commit_on(&served.gateway, filler, "a-1", (1, 0)).await;
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(
        refusal,
        format!("Gateway(TimelineLimitReached {{ maximum: {MAX_TIMELINES} }})")
    );
    assert!(factual_must(&served.gateway, preview_id).await.is_none());
    stop_served(&served).await;
    drop(served);
}

/// An attempt that the root ceiling refuses writes nothing, so it needs no
/// person key and is not answered as unavailable without one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn without_a_person_key_a_full_root_ceiling_is_still_the_refusal() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let filler = preview_must(&served, "p-2").await;
    fill_roots_but_one(&served.gateway).await;
    commit_on(&served.gateway, filler, "a-1", (1, 0)).await;
    let keys = must(crate::resident_service::refuse_person_keys(&served.gateway));
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(
        refusal,
        format!("Gateway(TimelineLimitReached {{ maximum: {MAX_TIMELINES} }})")
    );
    stop_served(&served).await;
    drop((served, keys));
}

/// Count `attempts` more fresh attempts of the fixture Principal in the
/// current quota window.
pub(super) fn count_attempts(served: &Served, attempts: u32) {
    let mut quota = served
        .gateway
        .simulated_actions
        .quota
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    for _ in 0..attempts {
        quota.count(PRINCIPAL, now);
    }
    drop(quota);
}

/// ADR-141 P21: sixty fresh attempts per Principal and minute, counted even
/// when the approver refuses them; an exact retry and a refused preview
/// lookup are not counted.
#[tokio::test]
async fn the_per_minute_quota_counts_fresh_attempts() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    commit_on(&served.gateway, preview_id, "a-0", (1, 0)).await;
    let mut rejected = must(rejected_request(preview_id, "a-1"));
    rejected.observed_seq = 1;
    let refusal = refused(served.gateway.submit_simulated_action(rejected).await);
    assert!(refusal.starts_with(APPROVER_REJECTION), "{refusal}");
    let unknown = refusal_on(&served.gateway, EventId::new(), "a-2", (1, 0)).await;
    assert_eq!(unknown, "Preview(NotFound)");
    // Two attempts are counted: 57 more leave room for the 60th.
    count_attempts(&served, MAX_SIMULATED_ACTIONS_PER_MINUTE - 3);
    commit_on(&served.gateway, preview_id, "a-0", (1, 0)).await;
    let sixtieth = commit_on(&served.gateway, preview_id, "a-3", (2, 1)).await;
    assert_eq!(sixtieth.receipt.seq, Seq::from_u64(2));
    let refusal = submit_on(&served.gateway, preview_id, "a-4", (3, 2)).await;
    assert!(
        matches!(
            refusal,
            Err(SimulatedActionErrorV1::QuotaExceeded { retry_after })
                if retry_after <= Duration::from_mins(1)
        ),
        "{refusal:?}"
    );
    stop_served(&served).await;
    drop(served);
}

/// Every in-flight slot of the fixture Principal.
pub(super) fn take_all_slots(served: &Served) -> Vec<InFlightSlotV1> {
    (0..MAX_SIMULATED_ACTIONS_IN_FLIGHT)
        .filter_map(|_| {
            InFlightSlotV1::take(
                &served.gateway.simulated_actions.in_flight,
                PRINCIPAL,
                MAX_SIMULATED_ACTIONS_IN_FLIGHT,
            )
        })
        .collect()
}

/// ADR-141 P21 and P13 step 6: the in-flight ceiling comes before the
/// preview lookup, so an unknown preview is refused as the ceiling.
#[tokio::test]
async fn the_in_flight_ceiling_comes_before_the_preview_lookup() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let slots = take_all_slots(&served);
    let refusal = refusal_on(&served.gateway, EventId::new(), "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(InFlightLimit)");
    drop(slots);
    stop_served(&served).await;
    drop(served);
}

/// ADR-141 P21: four requests of one Principal in flight; a slot is freed
/// once its request is answered.
#[tokio::test]
async fn the_in_flight_slots_bound_concurrent_actions() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let mut slots = take_all_slots(&served);
    assert_eq!(slots.len(), MAX_SIMULATED_ACTIONS_IN_FLIGHT);
    let refusal = refusal_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_eq!(refusal, "Refused(InFlightLimit)");
    drop(slots.pop());
    commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    drop(slots);
    stop_served(&served).await;
    drop(served);
}

/// Revoke the fixture Principal's consent through the served route.
pub(super) async fn revoke_consent(served: &Served) {
    let body = json!({"consent_ref": served.consent.to_string()});
    let route = "/v1/me/consent-revocations";
    let (status, _) = must(send(&served.app, "POST", route, Some("revoke"), Some(&body)).await);
    assert_eq!(status, StatusCode::CREATED);
}

/// ADR-141 D12: once the preview's consent is revoked, an exact retry is
/// `403 revoked`, recorded first, and never its receipt.
#[tokio::test]
async fn a_revoked_preview_consent_refuses_an_exact_retry() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    revoke_consent(&served).await;
    let retry = submit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    assert_authorization_denied(&retry);
    stop_served(&served).await;
    drop(served);
    assert_eq!(
        denial_outcomes(&directory),
        [AuthorizationOutcomeV1::RevokedAtFence]
    );
}

/// The outcomes of the ADN1 denial records of the store at `directory`.
fn denial_outcomes(directory: &tempfile::TempDir) -> Vec<AuthorizationOutcomeV1> {
    let path = must(store_path(directory));
    must(
        must(SqliteStore::open(&path))
            .load_authorization_denials(0, pos_core::MAX_AUTHORIZATION_DENIALS_PER_READ),
    )
    .into_iter()
    .filter_map(|(_, evidence)| match evidence {
        AuthorizationDenialEvidenceV1::Denial(record) => Some(record.outcome()),
        AuthorizationDenialEvidenceV1::Suppressed(_) => None,
    })
    .collect()
}

/// ADR-141 P20: the backwards scan names the actor's last action behind
/// foreign Events within its byte budget, and withholds it once more
/// payload than the budget lies in front of it; the preview is answered
/// either way.
#[tokio::test]
async fn the_last_action_scan_is_bounded() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    let timeline_id = factual_timeline_id(preview_id);
    let first = commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    must(append_foreign(&served.gateway, timeline_id, 3, MAX_EVENT_PAYLOAD_BYTES).await);
    let behind = read_must(&served.gateway, preview_id).await;
    assert_eq!(
        behind.actions.last_action,
        LastSimulatedActionV1::Receipt(SimulatedActionReceiptV1 {
            next_cursor: must(behind_cursor(&behind)),
            ..first.receipt
        })
    );
    must(append_foreign(&served.gateway, timeline_id, 1, MAX_EVENT_PAYLOAD_BYTES).await);
    let withheld = read_must(&served.gateway, preview_id).await;
    assert_eq!(
        withheld.actions.last_action,
        LastSimulatedActionV1::Unavailable
    );
    assert_eq!(withheld.state, behind.state);
    stop_served(&served).await;
    drop(served);
}

/// The `next_cursor` the read derived, which follows the current generation.
fn behind_cursor(preview: &DecisionPreviewV1) -> Result<Option<String>, String> {
    match &preview.actions.last_action {
        LastSimulatedActionV1::Receipt(receipt) => Ok(receipt.next_cursor.clone()),
        other => Err(format!("a receipt is read: {other:?}")),
    }
}

/// A composition that protects nothing has no action authorizer.
#[tokio::test]
async fn an_unprotected_gateway_has_no_action_authorizer() {
    let open = Gateway::new(must(pos_store::open_store(StoreConfig::Memory)));
    let refusal = refusal_on(&open, EventId::new(), "a-1", (1, 0)).await;
    assert_eq!(refusal, "Gateway(ActionAuthorizationUnavailable)");
    must(open.shutdown().await);
    drop(open);
}

/// A store command that never ran is the action path's executor failure,
/// and an authorization failure is answered as the authorizer's.
#[tokio::test]
async fn an_action_fails_closed_without_an_executor() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let authorization = must(served.gateway.authorization.clone().ok_or("provisioned"));
    must(served.gateway.store.shutdown().await);
    let stopped = served.gateway.simulated_command(|_| Ok(())).await;
    let closed = refused(
        served
            .gateway
            .simulated_answer(&authorization, stopped)
            .await,
    );
    assert_eq!(closed, "Gateway(StoreExecutorClosed)");
    let unauthorized = Err(SimulatedCommitErrorV1::Action(
        ActionCommandError::Authorization(
            crate::authorization::GatewayAuthorizationError::AuthorityUnavailable,
        ),
    ));
    let answer = served
        .gateway
        .simulated_answer(&authorization, unauthorized)
        .await;
    assert_eq!(refused::<()>(answer), "Gateway(AuthorizationUnavailable)");
    drop(served);
}

/// The Events of the factual Timeline of `preview_id`, read with the
/// bounds of one last-action chunk.
pub(super) async fn factual_events(gateway: &Gateway, preview_id: EventId) -> Vec<pos_core::Event> {
    on_host_must(gateway, move |host| {
        host.read_sender()
            .and_then(|mut reads| {
                reads.read_bounded(
                    factual_timeline_id(preview_id),
                    SeqRange::all(),
                    last_action_bounds(),
                )
            })
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// The committed action Event fits the bounds the last-action scan reads
/// each chunk with.
#[tokio::test]
async fn the_committed_action_event_fits_the_last_action_bounds() {
    let directory = must(tempfile::tempdir());
    let served = acting_must(&directory).await;
    let preview_id = preview_must(&served, "p-1").await;
    commit_on(&served.gateway, preview_id, "a-1", (1, 0)).await;
    let events = factual_events(&served.gateway, preview_id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].entity, must(actor()));
    stop_served(&served).await;
    drop(served);
}

/// A client's write is refused while the owner of its Timeline can't be read:
/// nothing would seal it on a Timeline without one.
#[tokio::test]
async fn a_client_write_is_refused_while_the_owner_cannot_be_read() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let owner = actor()?;
    let loose = on_host(&served.gateway, move |host| {
        host.assign_test_person_key(owner)
            .map_err(|error| format!("{error:?}"))?;
        let created = host
            .command_sender()
            .and_then(|mut commands| commands.create_timeline("loose"))
            .map_err(|error| format!("{error:?}"))?;
        Ok(created.id())
    })
    .await?;
    let unreadable = "INSERT INTO timeline_owners(timeline_id, owner_id) VALUES (?1, 'no-id')";
    rusqlite::Connection::open(store_path(&directory)?)?
        .execute(unreadable, [loose.to_string()])?;
    let signal = SocietySignal {
        dimension: SocietyDimension::Trust,
        value: 0.5,
        subject: None,
        object: None,
    };
    let (timeline, entity) = (loose.inner().to_string(), owner.inner().to_string());
    let refused = served
        .gateway
        .append_signal(&timeline, &entity, &signal)
        .await;
    assert!(refused.is_err(), "{refused:?}");
    served.gateway.shutdown().await?;
    drop(served);
    let connection = rusqlite::Connection::open(store_path(&directory)?)?;
    let query = "SELECT COUNT(*) FROM events WHERE timeline_id = ?1";
    let stored: i64 = connection.query_row(query, [loose.to_string()], |row| row.get(0))?;
    assert_eq!(stored, 0);
    Ok(())
}

/// A client's write that meets a binding which another process migrated is
/// marked stale, which ends the serve loop.
#[tokio::test]
async fn a_client_write_after_a_migration_is_answered_as_a_stale_binding() -> TestResult {
    let directory = tempfile::tempdir()?;
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: ["timeline", "society.signal"].map(str::to_owned).to_vec(),
        export_permitted: true,
        fork_permitted: false,
    };
    let catalogue = (
        &SeamActionCatalogueV1 as &dyn InstalledActionCatalogueV1,
        &[] as &[EntityId],
    );
    let operations = [GatewayOperationV1::APPEND_SIGNAL];
    let served = served_granting(&directory, &operations, catalogue, None, grant).await?;
    let owner = actor()?;
    on_host(&served.gateway, move |host| {
        host.assign_test_person_key(owner)
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    let named = json!({"name": "stale"});
    let (status, created) = send(
        &served.app,
        "POST",
        "/v1/timelines",
        Some("named"),
        Some(&named),
    )
    .await?;
    assert!(status.is_success(), "{created}");
    migrate_gateway_mode_v1(
        &store_path(&directory)?,
        GatewayModeProfileIdV1::Local,
        GatewayModeProfileIdV1::AirGapped,
    )
    .map_err(|error| format!("{error:?}"))?;
    let signal = SocietySignal {
        dimension: SocietyDimension::Trust,
        value: 0.5,
        subject: None,
        object: None,
    };
    let timeline = created["id"].as_str().ok_or("the Timeline has an id")?;
    let refused = served
        .gateway
        .append_signal(timeline, &owner.inner().to_string(), &signal)
        .await;
    drop(served);
    let response = refused
        .err()
        .ok_or("the write was accepted")?
        .into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let marked = response.extensions().get::<ModeBindingStaleResponseV1>();
    assert!(marked.is_some());
    Ok(())
}

/// A Timeline is stored under a fixed name whatever the client called it, and
/// a client writes only to a Timeline that has an owner.
#[tokio::test]
async fn a_client_names_no_stored_timeline_and_writes_only_to_an_owned_one() -> TestResult {
    let directory = tempfile::tempdir()?;
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: ["timeline", "society.signal"].map(str::to_owned).to_vec(),
        export_permitted: true,
        fork_permitted: false,
    };
    let catalogue = (
        &SeamActionCatalogueV1 as &dyn InstalledActionCatalogueV1,
        &[] as &[EntityId],
    );
    let operations = [GatewayOperationV1::APPEND_SIGNAL];
    let served = served_granting(&directory, &operations, catalogue, None, grant).await?;
    let owner = actor()?;
    on_host(&served.gateway, move |host| {
        host.assign_test_person_key(owner)
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    let named = json!({"name": "my own diary"});
    let (status, answer) = send(
        &served.app,
        "POST",
        "/v1/timelines",
        Some("named"),
        Some(&named),
    )
    .await?;
    assert!(status.is_success(), "{answer}");
    assert_eq!(answer["name"], "my own diary");
    let loose = on_host(&served.gateway, |host| {
        host.command_sender()
            .and_then(|mut commands| commands.create_timeline("loose"))
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    let signal = json!({
        "entity_id": owner.inner().to_string(),
        "dimension": "trust",
        "value": 0.5,
        "subject": "s",
    });
    let created = answer["id"].as_str().ok_or("the Timeline has an id")?;
    let uri = format!("/v1/timelines/{created}/signals");
    let (status, answer) = send(&served.app, "POST", &uri, Some("owned"), Some(&signal)).await?;
    assert!(status.is_success(), "{answer}");
    let uri = format!("/v1/timelines/{}/signals", loose.id().inner());
    let (status, answer) = send(&served.app, "POST", &uri, Some("unowned"), Some(&signal)).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    served.gateway.shutdown().await?;
    drop(served);
    let connection = rusqlite::Connection::open(store_path(&directory)?)?;
    let count = |name: &str| {
        connection.query_row(
            "SELECT COUNT(*) FROM timelines WHERE name = ?1",
            [name],
            |row| row.get::<_, i64>(0),
        )
    };
    assert_eq!(count("my own diary")?, 0);
    assert_eq!(count("client")?, 1);
    Ok(())
}
