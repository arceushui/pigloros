//! The launch composition on the production serve composition, over
//! constructed release tables and real trust state stores.

use std::time::Instant;

use axum::{http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_conformance::hex_digest;
use pos_core::{world_bodies_timeline, EventId, ProposedAction, TimelineId};
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, PreviewRequestV1};
use pos_store::StoreConfig;
use serde_json::{json, Value};

use super::*;
use crate::{
    counterfactual_routes::{
        tests::{permit_of, Installed},
        CounterfactualReceiptV1,
    },
    decision_preview::tests::{
        on_host, permit, seed, send, served_granting, served_with, store_path, Served,
    },
    executor::{
        counterfactual::{
            admission::tests::{ensemble_of, fork_of, installed_for, record_factual},
            commit::CommitRequestV1,
            records::{ConditionV1, RoomRevisionRefV1},
        },
        decision_preview::tests::{actor, PRINCIPAL},
    },
    installed_profiles::tests::{
        raise_minimum, remove_minimum, replace_signing_root, revoke_digest, revoke_signing_key,
        Change, Deployment, Row, LOCAL,
    },
    local_principal::{
        local_gateway_over, local_gateway_serving, local_gateway_with_catalogue,
        LocalConsentGrantDraftV1,
    },
    mode_profile::{test_attach_host, test_binding, test_bound_host, GatewayModeProfileIdV1},
    router,
    simulated_action::{
        factual_timeline_id,
        test_seam::{SeamActionCatalogueV1, UnboundActionCatalogueV1},
        SimulatedActionRequestV1, MAX_SIMULATED_ACTIONS_PER_MINUTE,
    },
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    world_bodies::provision_world_bodies_on_host,
    AppState, GatewayOperationV1, HumanActionRequest, LedgerWriteMode, EVENT_TYPE_ACTION,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LIVE: &str = "live-local-v1";

const STRICT: &str = "deterministic-local-v1";

pub(crate) const BODY: &str = "01JC0GATEWAYW90B0DY0000001";

const REGISTERED: &str = "piglor-gateway: registration is active\n\
    piglor-gateway: the World catalogue is composed\n";

/// The report of a composition whose registration `reason` refused.
fn refused(reason: &str) -> String {
    format!(
        "piglor-gateway: registration is inactive: {reason}\n\
         piglor-gateway: no World catalogue is composed: no catalogue is installed\n"
    )
}

fn report_of(gateway: &Gateway) -> TestResult<String> {
    let mut log = Vec::new();
    gateway.report_composition(&mut log);
    Ok(String::from_utf8(log)?)
}

/// Record one world body in the bound store `host` owns.
pub(crate) fn provision_body(host: &mut ErasureExecutionHostV1) -> io::Result<()> {
    let document = format!("schema_version = 1\nbodies = [\"{BODY}\"]");
    provision_world_bodies_on_host(host, &document)
}

/// The proposal of `actor` moving `body` at `tick`.
pub(crate) fn move_of(actor: EntityId, body: &str, tick: u64) -> Result<ProposedAction, String> {
    let payload = json!({
        "actor_entity_id": actor.to_string(),
        "body_entity_id": body,
        "action_kind": "impulse",
        "params": [0.5, 0.25],
        "action_scope": 0,
        "catalogue_version": 1,
        "tick": tick,
    });
    crate::build_proposed_action(actor, EVENT_TYPE_ACTION, &payload, "world.action.v1.submit")
        .map_err(|error| format!("{error:?}"))
}

/// Both registries the composition configured approve a move of the body
/// [`provision_body`] records.
pub(crate) fn assert_body_accepted(gateway: &Gateway) -> Result<(), String> {
    let proposal = move_of(EntityId::new(), BODY, 1)?;
    let world = gateway
        .simulated_actions
        .registry
        .as_ref()
        .map_err(ToString::to_string)?;
    for registry in [&gateway.action_registry, world] {
        registry
            .submit_action(world_bodies_timeline(), &proposal)
            .map_err(|error| format!("{error:?}"))?;
    }
    Ok(())
}

/// The host table holds the live EPF1 of `deployment` on this thread.
fn install_host_epf1(deployment: &Deployment) {
    pos_runtime::install_test_host_execution_profile_v1(
        LIVE,
        LOCAL,
        deployment.bytes(Row::LiveLocal).to_vec(),
    );
}

/// A store with a provisioned Local Principal that may submit World actions
/// and a committed room, and a preview request over that room.
async fn provisioned() -> TestResult<(tempfile::TempDir, PreviewRequestV1)> {
    let directory = tempfile::tempdir()?;
    let served = served_with(
        &directory,
        &[GatewayOperationV1::SUBMIT_WORLD_ACTION],
        (&ReleaseActionCatalogueV1 { registers: false }, &[]),
    )
    .await?;
    let request = committed_room(&served).await?;
    drop(served);
    Ok((directory, request))
}

/// A preview request over a room committed on `served`, whose Gateway is
/// then shut down.
async fn committed_room(served: &Served) -> TestResult<PreviewRequestV1> {
    let request = seed(served).await?;
    served.gateway.shutdown().await?;
    Ok(request)
}

fn reopened(directory: &tempfile::TempDir) -> TestResult<ErasureExecutionHostV1> {
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store_path(directory)?,
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    // The stored revisions are person rows, which a host opens only with a
    // key file.
    host.assign_test_person_key(actor()?)?;
    Ok(test_attach_host(
        host,
        &test_binding(GatewayModeProfileIdV1::Local, []),
    ))
}

/// The production composition over the store of `directory` under
/// `registration`, with the profiles of `rows` installed from `deployment`.
fn composed(
    directory: &tempfile::TempDir,
    registration: PositiveRegistrationV1,
    deployment: &Deployment,
    rows: &[Row],
) -> TestResult<Gateway> {
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let tuples = deployment.tuples(rows);
    let install =
        |gateway: Gateway| gateway.with_table_profiles(&tuples, &deployment.path(), LOCAL, None);
    Ok(local_gateway_over(
        reopened(directory)?,
        None,
        &binding,
        (registration, install),
    )?)
}

fn app_of(gateway: &Gateway) -> Router {
    router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

/// The status of the Session read, which needs no registration.
async fn session_status(gateway: &Gateway) -> TestResult<StatusCode> {
    let app = app_of(gateway);
    let (status, _) = send(&app, "GET", "/v1/session", None, None).await?;
    Ok(status)
}

/// The profile digest of one fresh live Decision Preview, or its refusal.
async fn live_preview(
    gateway: &Gateway,
    key: &str,
    request: &PreviewRequestV1,
) -> TestResult<Result<[u8; 32], String>> {
    preview_under(gateway, LIVE, key, request).await
}

/// The profile digest of one Decision Preview under `profile_id`, or its
/// refusal.
async fn preview_under(
    gateway: &Gateway,
    profile_id: &str,
    key: &str,
    request: &PreviewRequestV1,
) -> TestResult<Result<[u8; 32], String>> {
    let request = PreviewRequestV1 {
        profile_id: profile_id.to_owned(),
        ..request.clone()
    };
    let answered = {
        let permit = permit(gateway).await?;
        gateway.create_decision_preview(permit, key, request).await
    };
    Ok(answered
        .map(|receipt| receipt.claim.profile_digest)
        .map_err(|error| format!("{error:?}")))
}

fn incompatible() -> Result<[u8; 32], String> {
    Err("IncompatibleProfile".to_owned())
}

#[tokio::test]
async fn without_the_start_option_nothing_is_registered() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    install_host_epf1(&deployment);
    let gateway = composed(
        &directory,
        PositiveRegistrationV1::Refused,
        &deployment,
        &Row::ALL,
    )?;
    assert!(!gateway.registration_active());
    assert!(!gateway.world_composed());
    assert!(gateway.action_registry.composition().plugins.is_empty());
    assert_eq!(
        report_of(&gateway)?,
        refused("serve was not started with --allow-positive-registration")
    );
    assert_eq!(session_status(&gateway).await?, StatusCode::OK);
    assert_eq!(
        live_preview(&gateway, "k-1", &request).await?,
        incompatible()
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn the_option_registers_the_launch_composition_over_an_installed_live_row() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    provision_body(&mut reopened(&directory)?)?;
    install_host_epf1(&deployment);
    let gateway = composed(
        &directory,
        PositiveRegistrationV1::Allowed,
        &deployment,
        &Row::ALL,
    )?;
    assert!(gateway.registration_active());
    assert!(gateway.world_composed());
    assert_eq!(report_of(&gateway)?, REGISTERED);
    assert_body_accepted(&gateway)?;

    let rows = gateway.action_registry.plugin_ownership_rows();
    assert_eq!(rows.len(), 4);
    let closure = rows[0].1.as_deref().ok_or("the entry has no closure")?;
    let envelope =
        pos_core::OutputPolicyClosureEnvelopeV1::from_canonical_bytes_unbound_v1(closure)
            .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        envelope.execution_profile_artifact(),
        deployment.bytes(Row::LiveLocal)
    );
    let budget =
        pos_core::ExecutableBudgetPolicyV1::from_canonical_cbor(envelope.executable_budget_bytes())
            .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        budget.fields().worldcut_meter,
        pos_core::WorldCutMeterIdentityV1::NotInstalled
    );

    assert_eq!(
        live_preview(&gateway, "k-1", &request).await?,
        Ok(deployment.digest(Row::LiveLocal))
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn the_option_registers_nothing_without_an_installed_live_row() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    install_host_epf1(&deployment);
    // An empty table, then one without the live row.
    for rows in [&[][..], &[Row::ReplayLocal, Row::DeterministicLocal][..]] {
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            rows,
        )?;
        assert!(!gateway.registration_active());
        assert!(!gateway.world_composed());
        assert!(gateway.action_registry.composition().plugins.is_empty());
        assert_eq!(
            report_of(&gateway)?,
            refused("the execution profile live-local-v1 is not installed")
        );
        assert_eq!(
            live_preview(&gateway, "k-1", &request).await?,
            incompatible()
        );
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_registration_leaves_the_gateway_serving() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, request) = provisioned().await?;
    // The installed port admits the live row, but the host table holds no
    // EPF1 to register under.
    let gateway = composed(
        &directory,
        PositiveRegistrationV1::Allowed,
        &deployment,
        &Row::ALL,
    )?;
    assert!(!gateway.registration_active());
    assert!(!gateway.world_composed());
    assert!(gateway.action_registry.composition().plugins.is_empty());
    let report = report_of(&gateway)?;
    for line in [
        "registration is inactive: gateway-world-actions did not register: ",
        "no World catalogue is composed: the catalogue did not bind: ",
    ] {
        assert!(report.contains(line), "{report}");
    }
    assert_eq!(session_status(&gateway).await?, StatusCode::OK);
    assert_eq!(
        live_preview(&gateway, "k-1", &request).await?,
        incompatible()
    );
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn a_successor_trust_policy_stops_live_previews_without_a_restart() -> TestResult {
    // `None` leaves the trust state unreadable.
    let changes: [Option<Change>; 6] = [
        Some(revoke_digest),
        Some(revoke_signing_key),
        Some(replace_signing_root),
        Some(remove_minimum),
        Some(raise_minimum),
        None,
    ];
    for change in changes {
        let deployment = Deployment::provisioned(LOCAL)?;
        let (directory, request) = provisioned().await?;
        install_host_epf1(&deployment);
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            &Row::ALL,
        )?;
        let digest = deployment.digest(Row::LiveLocal);
        assert_eq!(live_preview(&gateway, "k-1", &request).await?, Ok(digest));
        if let Some(change) = change {
            deployment.advance(|successor| change(successor, digest))?;
        } else {
            rusqlite::Connection::open(deployment.path())?
                .execute("DELETE FROM deployment_trust_audit", [])?;
        }
        assert_eq!(
            live_preview(&gateway, "k-2", &request).await?,
            incompatible()
        );
        // The composition's result is not read again.
        assert!(gateway.registration_active());
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn an_expired_trust_policy_stops_live_previews_without_a_restart() -> TestResult {
    // The operator command refuses an expired successor, so the state it
    // would leave is written directly; a current one proves the write.
    for (through, expired) in [
        ("9999-12-31T23:59:59Z", false),
        ("2000-01-01T00:00:00Z", true),
    ] {
        let deployment = Deployment::provisioned(LOCAL)?;
        let (directory, request) = provisioned().await?;
        install_host_epf1(&deployment);
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            &Row::ALL,
        )?;
        let digest = deployment.digest(Row::LiveLocal);
        assert_eq!(live_preview(&gateway, "k-1", &request).await?, Ok(digest));
        deployment.store_successor_valid_through(through)?;
        let after = if expired { incompatible() } else { Ok(digest) };
        assert_eq!(live_preview(&gateway, "k-2", &request).await?, after);
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

/// The golden refusal of each action route under a refused live row.
const ACTION_REFUSED: &str =
    include_str!("../../../../contracts/gateway/v1/examples/action-live-profile-refused.json");
const SIMULATED_REFUSED: &str = include_str!(
    "../../../../contracts/gateway/v1/examples/simulated-action-live-profile-refused.json"
);

/// Send the request of the golden `example` to `uri` and require its
/// response.
async fn assert_answers_example(gateway: &Gateway, uri: &str, example: &str) -> TestResult {
    let example: Value = serde_json::from_str(example)?;
    let key = example["request"]["headers"]["Idempotency-Key"].as_str();
    let body = Some(&example["request"]["body"]);
    let app = app_of(gateway);
    let (status, answered) = send(&app, "POST", uri, key, body).await?;
    assert_eq!(json!(status.as_u16()), example["response"]["status"]);
    assert_eq!(answered, example["response"]["body"]);
    Ok(())
}

/// The Event an action route answered, and whether it was an exact retry; a
/// refusal is its error.
type Answer = Result<(EventId, bool), String>;

fn refused_live() -> Answer {
    Err("IncompatibleProfile".to_owned())
}

/// `submitSimulatedAction` answers the same refusal as `submitAction`.
fn refused_simulated() -> Answer {
    Err("Gateway(IncompatibleProfile)".to_owned())
}

/// The answer of one `submitAction` of `proposal` on `timeline`.
async fn submit(
    gateway: &Gateway,
    timeline: TimelineId,
    key: &str,
    proposal: ProposedAction,
) -> Answer {
    let timeline_id = timeline.to_string();
    let answered = gateway
        .submit_human_action(HumanActionRequest {
            timeline_id: &timeline_id,
            proposal,
            idempotency_key: Some(key),
            observed_through: None,
        })
        .await;
    answered
        .map(|action| (action.event().id, action.duplicate()))
        .map_err(|error| format!("{error:?}"))
}

/// The answer of one `submitSimulatedAction` of the provisioned actor on
/// `preview_id`, moving the recorded body at `tick`.
async fn simulate(
    gateway: &Gateway,
    preview_id: EventId,
    key: &str,
    (tick, observed_seq): (u64, u64),
) -> TestResult<Answer> {
    let request = SimulatedActionRequestV1 {
        preview_id,
        idempotency_key: key.to_owned(),
        proposal: move_of(actor()?, BODY, tick)?,
        observed_seq,
    };
    let answered = gateway.submit_simulated_action(request).await;
    Ok(answered
        .map(|outcome| (outcome.receipt.event_id, outcome.retried))
        .map_err(|error| format!("{error:?}")))
}

/// A committed live Decision Preview.
async fn committed_preview(
    gateway: &Gateway,
    key: &str,
    request: &PreviewRequestV1,
) -> TestResult<EventId> {
    let request = PreviewRequestV1 {
        profile_id: LIVE.to_owned(),
        ..request.clone()
    };
    let answered = {
        let permit = permit(gateway).await?;
        gateway.create_decision_preview(permit, key, request).await
    };
    let receipt = answered.map_err(|error| format!("{error:?}"))?;
    Ok(receipt.preview_id)
}

/// The Events of `timeline`, or `None` where the store does not record it.
async fn events_on(gateway: &Gateway, timeline: TimelineId) -> TestResult<Option<u64>> {
    let recorded = on_host(gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| commands.records_timeline(timeline))
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    if !recorded {
        return Ok(None);
    }
    let head = gateway.store.protected_logical_head(timeline).await;
    Ok(Some(head.map_err(|error| format!("{error:?}"))?.as_u64()))
}

/// Count `attempts` more simulated actions of the Principal in the current
/// quota window.
fn count_attempts(gateway: &Gateway, attempts: u32) {
    let mut quota = gateway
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

/// No attempt past those [`count_attempts`] added is counted.
fn assert_quota_open(gateway: &Gateway) {
    let open = gateway
        .simulated_actions
        .quota
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .check(PRINCIPAL, Instant::now());
    assert_eq!(open, Ok(()));
}

/// A composed Gateway that accepted one action on each route, and holds a
/// second committed preview without one.
struct Accepted {
    deployment: Deployment,
    directory: tempfile::TempDir,
    gateway: Gateway,
    /// The Timeline of the accepted `submitAction`.
    room: TimelineId,
    action: EventId,
    /// The preview of the accepted `submitSimulatedAction`.
    preview: EventId,
    simulated: EventId,
    unused_preview: EventId,
}

impl Accepted {
    async fn compose() -> TestResult<Self> {
        let deployment = Deployment::provisioned(LOCAL)?;
        let (directory, request) = provisioned().await?;
        provision_body(&mut reopened(&directory)?)?;
        install_host_epf1(&deployment);
        let gateway = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            &Row::ALL,
        )?;
        let owner = Some(crate::operation::AdmittedActorV1::admitted_in_test(actor()?));
        let room = gateway.create_timeline("actions", owner).await?.id();
        let preview = committed_preview(&gateway, "p-1", &request).await?;
        let unused_preview = committed_preview(&gateway, "p-2", &request).await?;
        let first = move_of(actor()?, BODY, 1)?;
        let (action, retried) = submit(&gateway, room, "a-1", first).await?;
        assert!(!retried);
        let (simulated, retried) = simulate(&gateway, preview, "s-1", (1, 0)).await??;
        assert!(!retried);
        Ok(Self {
            deployment,
            directory,
            gateway,
            room,
            action,
            preview,
            simulated,
            unused_preview,
        })
    }

    /// An exact retry answers the stored Event, and an accepted key still
    /// refuses another request.
    async fn assert_retries_answered(&self) -> TestResult {
        let Self { gateway, room, .. } = self;
        let first = move_of(actor()?, BODY, 1)?;
        assert_eq!(
            submit(gateway, *room, "a-1", first).await,
            Ok((self.action, true))
        );
        assert_eq!(
            simulate(gateway, self.preview, "s-1", (1, 0)).await?,
            Ok((self.simulated, true))
        );
        let other = move_of(actor()?, BODY, 2)?;
        assert_eq!(
            submit(gateway, *room, "a-1", other).await,
            Err("IngressConflict".to_owned())
        );
        assert_eq!(
            simulate(gateway, self.preview, "s-1", (2, 1)).await?,
            Err("Gateway(IngressConflict)".to_owned())
        );
        Ok(())
    }

    /// Every fresh action is refused before any approver, and leaves no
    /// Event, no factual Timeline and no counted attempt.
    async fn assert_fresh_refused(&self) -> TestResult {
        let Self { gateway, room, .. } = self;
        // A stale observation of an absent factual Timeline is still stale.
        assert_eq!(
            simulate(gateway, self.unused_preview, "s-0", (1, 1)).await?,
            Err("Gateway(ActionObservationStale)".to_owned())
        );
        // One attempt is left in the window, so a counted refusal shows.
        count_attempts(gateway, MAX_SIMULATED_ACTIONS_PER_MINUTE - 2);
        let second = move_of(actor()?, BODY, 2)?;
        assert_eq!(submit(gateway, *room, "a-2", second).await, refused_live());
        // The approver would reject a body the host does not record.
        let foreign = move_of(actor()?, &EntityId::new().to_string(), 2)?;
        assert_eq!(submit(gateway, *room, "a-3", foreign).await, refused_live());
        // A library call without an idempotency key is always fresh.
        let keyless = gateway
            .submit_proposed_action(&room.to_string(), move_of(actor()?, BODY, 1)?)
            .await;
        assert!(
            matches!(keyless, Err(crate::GatewayError::IncompatibleProfile)),
            "{keyless:?}"
        );
        assert_eq!(
            simulate(gateway, self.preview, "s-2", (2, 1)).await?,
            refused_simulated()
        );
        assert_eq!(
            simulate(gateway, self.unused_preview, "s-3", (1, 0)).await?,
            refused_simulated()
        );
        let uri = format!("/v1/timelines/{room}/actions");
        assert_answers_example(gateway, &uri, ACTION_REFUSED).await?;
        let uri = format!("/v1/decision-previews/{}/actions", self.preview);
        assert_answers_example(gateway, &uri, SIMULATED_REFUSED).await?;
        let factual = factual_timeline_id(self.preview);
        assert_eq!(events_on(gateway, *room).await?, Some(1));
        assert_eq!(events_on(gateway, factual).await?, Some(1));
        let unopened = factual_timeline_id(self.unused_preview);
        assert_eq!(events_on(gateway, unopened).await?, None);
        assert_quota_open(gateway);
        Ok(())
    }

    /// This fixture with its Gateway restarted under `registration`, over a
    /// live row the trust policy has revoked when `revoked`.
    async fn restarted(
        self,
        revoked: bool,
        registration: PositiveRegistrationV1,
    ) -> TestResult<Self> {
        let Self {
            deployment,
            directory,
            gateway,
            room,
            action,
            preview,
            simulated,
            unused_preview,
        } = self;
        if revoked {
            Refusal::Successor(revoke_digest).apply(&deployment)?;
        }
        gateway.shutdown().await?;
        drop(gateway);
        let gateway = composed(&directory, registration, &deployment, &Row::ALL)?;
        Ok(Self {
            deployment,
            directory,
            gateway,
            room,
            action,
            preview,
            simulated,
            unused_preview,
        })
    }

    /// A Gateway that registered nothing admits nothing without a receipt,
    /// counts no attempt and opens no Timeline.
    async fn assert_unregistered_refuses(&self) -> TestResult {
        let Self { gateway, room, .. } = self;
        let second = move_of(actor()?, BODY, 2)?;
        let fresh = submit(gateway, *room, "a-2", second).await;
        assert!(
            fresh
                .as_ref()
                .is_err_and(|error| error.contains("UnknownEventType")),
            "{fresh:?}"
        );
        let keyless = gateway
            .submit_proposed_action(&room.to_string(), move_of(actor()?, BODY, 1)?)
            .await;
        assert!(keyless.is_err(), "{keyless:?}");
        // A new key, an unknown preview, and an absent factual Timeline
        // observed as it is or stale.
        for (preview_id, key, attempt) in [
            (self.preview, "s-2", (2, 1)),
            (EventId::new(), "s-3", (1, 0)),
            (self.unused_preview, "s-4", (1, 0)),
            (self.unused_preview, "s-5", (1, 1)),
        ] {
            assert_eq!(
                simulate(gateway, preview_id, key, attempt).await?,
                unadmitted()
            );
        }
        assert_quota_open(gateway);
        assert_eq!(events_on(gateway, *room).await?, Some(1));
        let factual = factual_timeline_id(self.preview);
        assert_eq!(events_on(gateway, factual).await?, Some(1));
        let unopened = factual_timeline_id(self.unused_preview);
        assert_eq!(events_on(gateway, unopened).await?, None);
        Ok(())
    }

    /// A latched Gateway answers nothing, and neither an erased factual
    /// Timeline nor a revoked preview consent answers a retry.
    async fn assert_retries_withheld(&self) -> TestResult {
        let Self { gateway, .. } = self;
        gateway.action_readiness.set_ready(false);
        for (key, attempt) in [("s-1", (1, 0)), ("s-2", (2, 1))] {
            assert_eq!(
                simulate(gateway, self.preview, key, attempt).await?,
                Err("Refused(AdmissionUnready)".to_owned())
            );
        }
        gateway.action_readiness.set_ready(true);

        freeze(gateway, factual_timeline_id(self.preview)).await?;
        assert_eq!(
            simulate(gateway, self.preview, "s-1", (1, 0)).await?,
            Err("Gateway(Store(ErasureAccessFrozen))".to_owned())
        );

        revoke_consent(gateway).await?;
        let retry = simulate(gateway, self.preview, "s-1", (1, 0)).await?;
        assert!(
            retry
                .as_ref()
                .is_err_and(|error| error.starts_with("Gateway(AuthorizationDenied")),
            "{retry:?}"
        );
        Ok(())
    }
}

/// One way the current trust policy can refuse the live row.
#[derive(Clone, Copy)]
enum Refusal {
    Successor(Change),
    Expired,
    Unreadable,
}

impl Refusal {
    const ALL: [Self; 7] = [
        Self::Successor(revoke_digest),
        Self::Successor(revoke_signing_key),
        Self::Successor(replace_signing_root),
        Self::Successor(remove_minimum),
        Self::Successor(raise_minimum),
        Self::Expired,
        Self::Unreadable,
    ];

    fn apply(self, deployment: &Deployment) -> TestResult {
        let digest = deployment.digest(Row::LiveLocal);
        match self {
            Self::Successor(change) => {
                deployment.advance(|successor| change(successor, digest))?;
            }
            Self::Expired => deployment.store_successor_valid_through("2000-01-01T00:00:00Z")?,
            Self::Unreadable => {
                rusqlite::Connection::open(deployment.path())?
                    .execute("DELETE FROM deployment_trust_audit", [])?;
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn every_refusal_of_the_live_row_stops_fresh_actions_and_keeps_retries() -> TestResult {
    for refusal in Refusal::ALL {
        let accepted = Accepted::compose().await?;
        refusal.apply(&accepted.deployment)?;
        accepted.assert_retries_answered().await?;
        accepted.assert_fresh_refused().await?;
        // The composition's result is not read again.
        assert!(accepted.gateway.registration_active());
        accepted.gateway.shutdown().await?;
        drop(accepted);
    }
    Ok(())
}

#[tokio::test]
async fn a_successor_that_accepts_the_live_row_again_lets_actions_through() -> TestResult {
    let Accepted {
        deployment,
        directory,
        gateway,
        room,
        action: first_action,
        preview,
        simulated: first_simulated,
        ..
    } = Accepted::compose().await?;
    Refusal::Successor(revoke_digest).apply(&deployment)?;
    let second = move_of(actor()?, BODY, 2)?;
    assert_eq!(
        submit(&gateway, room, "a-2", second.clone()).await,
        refused_live()
    );
    assert_eq!(
        simulate(&gateway, preview, "s-2", (2, 1)).await?,
        refused_simulated()
    );
    deployment.restore()?;
    let (action, retried) = submit(&gateway, room, "a-2", second).await?;
    assert!(!retried && action != first_action);
    let (simulated, retried) = simulate(&gateway, preview, "s-2", (2, 1)).await??;
    assert!(!retried && simulated != first_simulated);
    gateway.shutdown().await?;
    drop((gateway, directory));
    Ok(())
}

/// An absent receipt on a Gateway without a World catalogue.
fn unadmitted() -> Answer {
    Err("Refused(IncompatibleProfile)".to_owned())
}

/// Freeze `timeline`, as an erasure of its owner does.
async fn freeze(gateway: &Gateway, timeline: TimelineId) -> TestResult {
    on_host(gateway, move |host| {
        host.freeze_timeline_for_test(timeline);
        Ok(())
    })
    .await
}

/// Revoke the Principal's consent through the served route.
async fn revoke_consent(gateway: &Gateway) -> TestResult {
    let app = app_of(gateway);
    let (_, session) = send(&app, "GET", "/v1/session", None, None).await?;
    let body = json!({"consent_ref": session["consents"][0]["consent_ref"]});
    let route = "/v1/me/consent-revocations";
    let (status, _) = send(&app, "POST", route, Some("revoke"), Some(&body)).await?;
    assert_eq!(status, StatusCode::CREATED);
    Ok(())
}

/// The two starts that register nothing: one over a refused live row, and one
/// without the start option over a row that passes.
#[tokio::test]
async fn a_restart_that_registers_nothing_answers_only_exact_retries() -> TestResult {
    for (revoked, registration) in [
        (true, PositiveRegistrationV1::Allowed),
        (false, PositiveRegistrationV1::Refused),
    ] {
        let restarted = Accepted::compose()
            .await?
            .restarted(revoked, registration)
            .await?;
        assert!(!restarted.gateway.registration_active());
        assert!(!restarted.gateway.world_composed());
        // No route holds the live row, so no action request reads the trust
        // policy.
        assert!(!restarted.gateway.submit_action_row_refused().await);
        assert!(!restarted.gateway.simulated_row_refused().await);
        // One attempt is left in the window, so a counted one shows.
        count_attempts(&restarted.gateway, MAX_SIMULATED_ACTIONS_PER_MINUTE - 1);
        restarted.assert_retries_answered().await?;
        restarted.assert_unregistered_refuses().await?;
        restarted.assert_retries_withheld().await?;
        restarted.gateway.shutdown().await?;
        drop(restarted);
    }
    Ok(())
}

#[tokio::test]
async fn the_library_constructor_registers_only_under_the_start_option() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    install_host_epf1(&deployment);
    for (registration, active) in [
        (PositiveRegistrationV1::Refused, false),
        (PositiveRegistrationV1::Allowed, true),
    ] {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .map_err(|error| format!("{error:?}"))?;
        let binding = test_bound_host(&mut host, GatewayModeProfileIdV1::Local);
        let gateway = Gateway::new_with_erasure_host_and_authorization(
            host,
            [EntityId::new()],
            crate::authorization::test_sourced_authorization_for(EntityId::new()),
            &binding,
            registration,
        )?;
        assert_eq!(gateway.registration_active(), active);
        assert_eq!(
            gateway.action_registry.composition().plugins.len(),
            4 * usize::from(active)
        );
        gateway.shutdown().await?;
        drop(gateway);
    }
    Ok(())
}

#[tokio::test]
async fn a_world_catalogue_never_changes_registration_active() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (directory, _) = provisioned().await?;
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let fixture = local_gateway_serving(
        reopened(&directory)?,
        None,
        &binding,
        |gateway, bodies, gate| {
            gateway.with_simulated_actions(&SeamActionCatalogueV1, LIVE, bodies, gate)
        },
    )?;
    assert!(fixture.world_composed());
    assert!(!fixture.registration_active());
    fixture.shutdown().await?;
    drop(fixture);

    install_host_epf1(&deployment);
    let release = local_gateway_with_catalogue(
        reopened(&directory)?,
        None,
        &binding,
        (
            &ReleaseActionCatalogueV1 { registers: true },
            &[EntityId::new()],
        ),
    )?;
    assert!(release.world_composed());
    assert!(!release.registration_active());

    // A body list past its bound refuses the registration itself.
    let gate = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .map_err(|error| format!("{error:?}"))?
    .containment_gate();
    let unresolved = release.clone().with_launch_registration(
        Ok(()),
        std::iter::repeat(EntityId::new()),
        LIVE,
        Arc::clone(&gate),
    );
    assert!(!unresolved.registration_active());
    let report = report_of(&unresolved)?;
    assert!(
        report.contains("inactive: gateway-world-actions did not register: "),
        "{report}"
    );
    drop(unresolved);
    release.shutdown().await?;
    drop(release);

    // A catalogue that fails leaves an active registration active.
    let active = composed(
        &directory,
        PositiveRegistrationV1::Allowed,
        &deployment,
        &Row::ALL,
    )?;
    assert!(active.registration_active());
    assert!(active.world_composed());
    let unbound = active
        .clone()
        .with_simulated_actions(&UnboundActionCatalogueV1, LIVE, &[], gate);
    assert!(unbound.registration_active());
    assert!(!unbound.world_composed());
    drop(unbound);
    active.shutdown().await?;
    drop(active);
    Ok(())
}

#[test]
fn launch_entries_register_in_order_and_stop_at_the_first_refusal() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    install_host_epf1(&deployment);
    let configuration = FrozenGatewayActionConfiguration::resolve([EntityId::new()])?;
    let action = |registry: &mut PluginRegistry| {
        register_gateway_action_entry(registry, &configuration, PluginId::new(), LIVE)
    };
    let area = |_: &mut PluginRegistry| -> Result<(), RuntimeError> {
        Err(pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid {
            kind: "configuration",
        }
        .into())
    };
    let entries: [(&[LaunchEntryV1<'_>], usize); 2] = [
        // A later refusal keeps the action entry.
        (&[(GATEWAY_ACTION_ENTRY, &action), ("area", &area)], 1),
        // The action entry's turn never comes.
        (&[("area", &area), (GATEWAY_ACTION_ENTRY, &action)], 0),
    ];
    for (entries, registered) in entries {
        let mut registry = PluginRegistry::new().without_erasure_gate();
        let refusal = register_launch_entries(&mut registry, entries)
            .err()
            .map(|error| error.to_string())
            .ok_or("every entry registered")?;
        assert!(refusal.starts_with("area did not register: "), "{refusal}");
        assert_eq!(registry.composition().plugins.len(), registered);
    }
    Ok(())
}

/// The answer of one `createFork` or `createEnsemble` of `request` under
/// `key`.
async fn forked(
    gateway: &Gateway,
    key: &str,
    request: &CommitRequestV1,
) -> TestResult<Result<CounterfactualReceiptV1, String>> {
    let operation = match request {
        CommitRequestV1::Fork(_) => GatewayOperationV1::CREATE_FORK,
        CommitRequestV1::Ensemble(_) => GatewayOperationV1::CREATE_ENSEMBLE,
    };
    let answered = {
        let permit = permit_of(gateway, operation).await?;
        gateway
            .create_counterfactual(permit, key, request.clone())
            .await
    };
    Ok(answered.map_err(|error| format!("{error:?}")))
}

/// A composed Gateway with the admission inputs of the Fork and ensemble of
/// one committed strict preview.
struct Forkable {
    deployment: Deployment,
    directory: tempfile::TempDir,
    gateway: Gateway,
    preview: PreviewRequestV1,
    fork: CommitRequestV1,
    ensemble: CommitRequestV1,
}

impl Forkable {
    async fn compose() -> TestResult<Self> {
        let deployment = Deployment::provisioned(LOCAL)?;
        let grant = LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
            export_permitted: true,
            fork_permitted: true,
        };
        let operations = [
            GatewayOperationV1::CREATE_FORK,
            GatewayOperationV1::READ_FORK,
            GatewayOperationV1::CREATE_ENSEMBLE,
            GatewayOperationV1::READ_ENSEMBLE,
            GatewayOperationV1::SUBMIT_WORLD_ACTION,
        ];
        let directory = tempfile::tempdir()?;
        let served = served_granting(
            &directory,
            &operations,
            (&ReleaseActionCatalogueV1 { registers: false }, &[]),
            None,
            grant,
        )
        .await?;
        let preview = PreviewRequestV1 {
            profile_id: STRICT.to_owned(),
            ..committed_room(&served).await?
        };
        drop(served);
        provision_body(&mut reopened(&directory)?)?;
        install_host_epf1(&deployment);
        let release = composed(
            &directory,
            PositiveRegistrationV1::Allowed,
            &deployment,
            &Row::ALL,
        )?;
        let receipt = {
            let permit = permit(&release).await?;
            release
                .create_decision_preview(permit, "preview", preview.clone())
                .await
        };
        let preview_id = receipt
            .map_err(|error| format!("{error:?}"))?
            .preview_id
            .inner();
        let room = RoomRevisionRefV1 {
            room_id: preview.scenario_room.id,
            revision: preview.scenario_room.revision.get(),
            provenance_digest: preview.scenario_room.digest,
        };
        let (parent, inputs) = on_host(&release, move |host| {
            let parent = record_factual(host, preview_id);
            Ok((parent, installed_for(host, &room)))
        })
        .await?;
        let pair = [ConditionV1::Ordinary, ConditionV1::Adversarial];
        Ok(Self {
            deployment,
            directory,
            gateway: release.with_admission_inputs_for_test(Arc::new(Installed(inputs)), true),
            preview,
            fork: fork_of(preview_id, parent),
            ensemble: ensemble_of(preview_id, parent, pair),
        })
    }
}

#[tokio::test]
async fn every_refusal_of_the_live_row_stops_fresh_forks_ensembles_and_strict_previews(
) -> TestResult {
    for refusal in Refusal::ALL {
        let Forkable {
            deployment,
            directory,
            gateway,
            preview,
            fork,
            ensemble,
        } = Forkable::compose().await?;
        let first_fork = Box::pin(forked(&gateway, "f-1", &fork)).await?;
        let first_ensemble = Box::pin(forked(&gateway, "e-1", &ensemble)).await?;
        let first_preview = preview_under(&gateway, STRICT, "p-1", &preview).await?;
        assert!(first_fork.is_ok(), "{first_fork:?}");
        assert!(first_ensemble.is_ok(), "{first_ensemble:?}");
        assert_eq!(
            first_preview,
            Ok(deployment.digest(Row::DeterministicLocal))
        );

        refusal.apply(&deployment)?;
        let refused = Err("IncompatibleProfile".to_owned());
        assert_eq!(Box::pin(forked(&gateway, "f-2", &fork)).await?, refused);
        assert_eq!(Box::pin(forked(&gateway, "e-2", &ensemble)).await?, refused);
        assert_eq!(
            preview_under(&gateway, STRICT, "p-2", &preview).await?,
            incompatible()
        );
        // Exact retries answer as before.
        assert_eq!(Box::pin(forked(&gateway, "f-1", &fork)).await?, first_fork);
        assert_eq!(
            Box::pin(forked(&gateway, "e-1", &ensemble)).await?,
            first_ensemble
        );
        assert_eq!(
            preview_under(&gateway, STRICT, "p-1", &preview).await?,
            first_preview
        );
        // The composition's result is not read again.
        assert!(gateway.registration_active());
        gateway.shutdown().await?;
        drop((gateway, directory));
    }
    Ok(())
}

/// The `200` body of the counterfactual resource at `uri`.
async fn resource_of(gateway: &Gateway, uri: &str) -> TestResult<Value> {
    let (status, body) = send(&app_of(gateway), "GET", uri, None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body)
}

#[tokio::test]
async fn a_revoked_strict_row_stops_fresh_forks_and_keeps_every_read() -> TestResult {
    let Forkable {
        deployment,
        directory,
        gateway,
        preview,
        fork,
        ensemble,
    } = Forkable::compose().await?;
    let digest = deployment.digest(Row::DeterministicLocal);
    let forked_id = Box::pin(forked(&gateway, "f-1", &fork))
        .await??
        .claim_event_id;
    let ensemble_id = Box::pin(forked(&gateway, "e-1", &ensemble))
        .await??
        .claim_event_id;
    let installed = json!({
        "profile_kind": "epf1",
        "state": "installed",
        "profile_id": STRICT,
        "profile_digest": hex_digest(&digest),
    });
    let mut admitted = Vec::new();
    for uri in [
        format!("/v1/forks/{forked_id}"),
        format!("/v1/ensembles/{ensemble_id}"),
    ] {
        let body = resource_of(&gateway, &uri).await?;
        assert_eq!(body["execution_profile"], installed, "{uri}");
        admitted.push((uri, body));
    }

    // Only the row a fresh Fork asks for is revoked.
    deployment.advance(|successor| revoke_digest(successor, digest))?;
    assert_eq!(
        Box::pin(forked(&gateway, "f-2", &fork)).await?,
        Err("IncompatibleProfile".to_owned())
    );
    assert_eq!(
        live_preview(&gateway, "p-live", &preview).await?,
        Ok(deployment.digest(Row::LiveLocal))
    );
    // The same Gateway with no strict row installed.
    let tuples = deployment.tuples(&[Row::LiveLocal]);
    let uninstalled = gateway
        .clone()
        .with_table_profiles(&tuples, &deployment.path(), LOCAL, None);
    for (uri, body) in &admitted {
        assert_eq!(resource_of(&gateway, uri).await?, *body, "{uri}");
        assert_eq!(resource_of(&uninstalled, uri).await?, *body, "{uri}");
    }
    gateway.shutdown().await?;
    drop((gateway, uninstalled, directory));
    Ok(())
}

/// [`composed`] with every row, under the Plugin ids `ids`.
fn composed_with(
    directory: &tempfile::TempDir,
    deployment: &Deployment,
    ids: LaunchPluginIdsV1,
) -> TestResult<Gateway> {
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let tuples = deployment.tuples(&Row::ALL);
    Ok(local_gateway_serving(
        reopened(directory)?,
        None,
        &binding,
        |gateway, bodies, gate| {
            let profile_id = binding.registration_profile_id();
            let installed = gateway.with_table_profiles(&tuples, &deployment.path(), LOCAL, None);
            installed
                .composing_serve(
                    ids,
                    PositiveRegistrationV1::Allowed,
                    bodies,
                    profile_id,
                    gate,
                )
                .0
        },
    )?)
}

/// `gateway` with the admission inputs a Fork of `room` would use.
async fn admitting(gateway: Gateway, room: RoomRevisionRefV1) -> TestResult<Gateway> {
    let inputs = on_host(&gateway, move |host| Ok(installed_for(host, &room))).await?;
    Ok(gateway.with_admission_inputs_for_test(Arc::new(Installed(inputs)), true))
}

#[tokio::test]
async fn an_area_that_does_not_register_stops_forks_and_previews_but_not_actions() -> TestResult {
    let Forkable {
        deployment,
        directory,
        gateway,
        preview,
        fork,
        ensemble,
    } = Forkable::compose().await?;
    gateway.shutdown().await?;
    drop(gateway);
    // The second area takes the first one's id, so it cannot register.
    let mut ids = LaunchPluginIdsV1::fresh();
    ids.areas[1] = ids.areas[0];
    let room = RoomRevisionRefV1 {
        room_id: preview.scenario_room.id,
        revision: preview.scenario_room.revision.get(),
        provenance_digest: preview.scenario_room.digest,
    };
    let broken = admitting(composed_with(&directory, &deployment, ids)?, room).await?;
    assert!(!broken.registration_active());
    let report = report_of(&broken)?;
    assert!(
        report.contains("inactive: society-area-b did not register: "),
        "{report}"
    );
    assert_eq!(broken.action_registry.composition().plugins.len(), 2);

    let refused = Err("IncompatibleProfile".to_owned());
    assert_eq!(Box::pin(forked(&broken, "f-1", &fork)).await?, refused);
    assert_eq!(Box::pin(forked(&broken, "e-1", &ensemble)).await?, refused);
    for (key, profile_id) in [("p-strict", STRICT), ("p-live", LIVE)] {
        assert_eq!(
            preview_under(&broken, profile_id, key, &preview).await?,
            incompatible(),
            "{profile_id}"
        );
    }
    let CommitRequestV1::Fork(request) = &fork else {
        return Err("not a Fork".into());
    };
    let preview_id = EventId::from_ulid(request.preview_id);
    let admitted = simulate(&broken, preview_id, "action", (1, 2)).await?;
    assert!(admitted.is_ok(), "{admitted:?}");
    broken.shutdown().await?;
    drop((broken, directory));
    Ok(())
}
