//! The simulated-action store command on the production composition.
//!
//! ADR-141 C2: a bound `SQLite` store, a provisioned Local Principal that
//! may submit World actions, the seam installed-profile port of ADR-140 for
//! its committed previews, and the release or the seam World catalogue.

use axum::http::StatusCode;
use pos_core::{
    store::{EventReadBounds, SeqRange},
    CanonicalBytes, ErasureRecoveryLimitsV1, EventDraft, Kind,
};
use pos_runtime::{
    PreviewClaimKeyV1, PreviewClaimV1, PreviewFailureCodeV1, PreviewOutcomeV1, PreviewRequestV1,
    PreviewResultV1, PREVIEW_REQUEST_EVENT_TYPE_V1, PREVIEW_RESULT_EVENT_TYPE_V1,
};
use pos_store::StoreConfig;
use serde_json::json;

use super::{
    test_seam::{SeamActionCatalogueV1, UnboundActionCatalogueV1},
    *,
};
use crate::{
    decision_preview::{
        tests::{on_host, permit, seam, seed, send, served_with, Served, OTHER_ACTOR},
        DecisionPreviewStateV1, DecisionPreviewV1,
    },
    executor::decision_preview::tests::{actor, entity, erase, raw, PRINCIPAL},
    mode_profile::{test_binding, GatewayModeProfileIdV1},
    GatewayOperationV1, EVENT_TYPE_ACTION, MAX_EVENT_PAYLOAD_BYTES, MAX_TIMELINES,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The World body every fixture action moves.
const BODY: &str = "01JC0GATEWAYW90B0DY0000001";
/// The operations the fixture Principal is granted beyond the preview ones.
const ACTING: [GatewayOperationV1; 2] = [
    GatewayOperationV1::SUBMIT_WORLD_ACTION,
    GatewayOperationV1::APPEND_SIGNAL,
];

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

/// ADR-141 D4 and P11: the release port installs no catalogue, the seam
/// registers the reviewed entry under each mode's live profile, and a
/// catalogue that cannot be bound fails the composition.
#[tokio::test]
async fn the_catalogue_port_answers_per_mode_profile() -> TestResult {
    let host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let bodies = [entity(BODY)?];
    for (mode, profile) in [
        (GatewayModeProfileIdV1::Local, "live-local-v1"),
        (GatewayModeProfileIdV1::AirGapped, "live-air-gapped-v1"),
    ] {
        let binding = test_binding(mode, []);
        assert_eq!(binding.registration_profile_id(), profile);
        let registry = SeamActionCatalogueV1.world_action_registry(
            profile,
            &bodies,
            ConsentAuthority::new(),
            host.containment_gate(),
        )?;
        assert!(registry.is_some(), "{profile}");
        let release = NoInstalledActionCatalogueV1.world_action_registry(
            profile,
            &bodies,
            ConsentAuthority::new(),
            host.containment_gate(),
        )?;
        assert!(release.is_none(), "{profile}");
    }
    let directory = tempfile::tempdir()?;
    let unbound = served_with(&directory, &ACTING, (&UnboundActionCatalogueV1, &[]))
        .await
        .is_err();
    assert!(unbound);
    Ok(())
}

/// ADR-141 D4: without an installed catalogue an authorized action is
/// `409 incompatible-profile` and opens nothing; the authority decision and
/// its `403` come first, and the gate comes before the readiness latch.
#[tokio::test]
async fn the_release_catalogue_refuses_every_authorized_action() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served_with(&directory, &ACTING, (&NoInstalledActionCatalogueV1, &[])).await?;
    let preview_id = committed(&served, "p-1").await?;
    served.gateway.action_readiness.set_latched_for_test(true);
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
                .await
        ),
        "IncompatibleProfile"
    );
    assert!(factual(&served.gateway, preview_id).await?.is_none());
    served.gateway.shutdown().await?;
    drop(served);
    let directory = tempfile::tempdir()?;
    let ungranted = served_with(&directory, &[], (&SeamActionCatalogueV1, &[])).await?;
    let preview_id = committed(&ungranted, "p-1").await?;
    let denied = ungranted
        .gateway
        .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
        .await;
    assert!(
        matches!(
            denied,
            Err(SimulatedActionErrorV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{denied:?}"
    );
    ungranted.gateway.shutdown().await?;
    drop(ungranted);
    Ok(())
}

/// ADR-141 P38: a latched Gateway refuses after the gate, before any
/// lookup; released again it admits.
#[tokio::test]
async fn the_readiness_latch_holds_admission() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    served.gateway.action_readiness.set_latched_for_test(true);
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
                .await
        ),
        "AdmissionUnready"
    );
    assert!(factual(&served.gateway, preview_id).await?.is_none());
    served.gateway.action_readiness.set_latched_for_test(false);
    let outcome = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    assert_eq!(outcome.receipt.seq, Seq::from_u64(1));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 P6, P17, D10 and D21: the first attempt opens the actor-owned
/// factual Timeline and commits; an exact retry answers the same Event
/// without counting; the same key with another request conflicts; a later
/// action binds the new head, and a stale or foreign-moved head is refused.
#[tokio::test]
async fn an_action_commits_on_its_factual_timeline_and_retries() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    let timeline_id = factual_timeline_id(preview_id);
    let first = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    assert!(!first.retried);
    assert_eq!(first.receipt.timeline_id, timeline_id);
    assert_eq!(first.receipt.seq, Seq::from_u64(1));
    let cursor = first
        .receipt
        .next_cursor
        .clone()
        .ok_or("a host binds a generation")?;
    assert!(cursor.starts_with("v1."), "{cursor}");
    assert!(cursor.ends_with(&format!(".{timeline_id}.2")), "{cursor}");
    let opened = factual(&served.gateway, preview_id)
        .await?
        .ok_or("the Timeline is open")?;
    assert_eq!(opened.meta.owner, Some(actor()?));
    assert_eq!(opened.meta.name.as_deref(), Some(FACTUAL_TIMELINE_NAME));
    let retried = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    assert!(retried.retried);
    assert_eq!(retried.receipt, first.receipt);
    // The commit and its exact retry are each audited.
    let audited = served
        .gateway
        .authorization
        .as_ref()
        .ok_or("the Principal is provisioned")?
        .audits()
        .iter()
        .filter(|audit| audit.event_id() == Some(first.receipt.event_id))
        .count();
    assert_eq!(audited, 2);
    for (tick, observed) in [(2, 0), (1, 1)] {
        assert_eq!(
            refused(
                served
                    .gateway
                    .submit_simulated_action(request(preview_id, "a-1", tick, observed)?)
                    .await
            ),
            "Gateway(IngressConflict)"
        );
    }
    let second = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-2", 2, 1)?)
            .await,
    )?;
    assert_eq!(second.receipt.seq, Seq::from_u64(2));
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-3", 3, 1)?)
                .await
        ),
        "Gateway(ActionObservationStale)"
    );
    append_foreign(&served.gateway, timeline_id, 1, 8).await?;
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-4", 3, 2)?)
                .await
        ),
        "Gateway(ActionObservationStale)"
    );
    let preview = read(&served.gateway, preview_id).await?;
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
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 D18 and P13 step 10.2: an approver's refusal of a first attempt
/// keeps the empty factual Timeline the attempt opened, and the preview
/// reads it; an absent Timeline admits only `observed_seq` 0.
#[tokio::test]
async fn a_refused_first_action_keeps_an_empty_factual_timeline() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-0", 1, 1)?)
                .await
        ),
        "Gateway(ActionObservationStale)"
    );
    assert!(factual(&served.gateway, preview_id).await?.is_none());
    let unopened = read(&served.gateway, preview_id).await?;
    assert_eq!(unopened.actions.factual_timeline_id, None);
    assert_eq!(unopened.actions.last_action, LastSimulatedActionV1::Absent);
    let mut rejected = request(preview_id, "a-1", 1, 0)?;
    rejected.proposal = proposal_of(actor()?, 1, 9)?;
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
    let opened = factual(&served.gateway, preview_id)
        .await?
        .ok_or("the Timeline is open")?;
    assert_eq!(opened.head, Seq::ZERO);
    assert_eq!(opened.meta.owner, Some(actor()?));
    let empty = read(&served.gateway, preview_id).await?;
    assert_eq!(
        empty.actions.factual_timeline_id,
        Some(factual_timeline_id(preview_id))
    );
    assert_eq!(empty.actions.last_action, LastSimulatedActionV1::Absent);
    let outcome = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-2", 1, 0)?)
            .await,
    )?;
    assert_eq!(outcome.receipt.seq, Seq::from_u64(1));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// The claim of `request` by `principal_id` under `key`, with the result
/// `outcome` when one is given.
fn claimed(
    host: &mut ErasureExecutionHostV1,
    (request, key, principal_id): (&PreviewRequestV1, &str, [u8; 16]),
    consent: EntityId,
    outcome: Option<PreviewOutcomeV1>,
) -> Result<EventId, String> {
    let claim = PreviewClaimV1 {
        principal_id,
        actor_entity_id: actor()?,
        request: request.clone(),
        consent_ref: consent,
        profile_digest: [1; 32],
        mode_profile_digest: [0; 32],
    };
    let payload = claim.to_payload().map_err(|error| error.to_string())?;
    let entity = PreviewClaimKeyV1::derive(principal_id, actor()?, key).entity();
    let preview_id = raw(host, entity, PREVIEW_REQUEST_EVENT_TYPE_V1, payload)?.id;
    if let Some(outcome) = outcome {
        let result = PreviewResultV1 {
            preview_id,
            outcome,
        };
        raw(
            host,
            EntityId::from_ulid(preview_id.inner()),
            PREVIEW_RESULT_EVENT_TYPE_V1,
            result.to_payload(),
        )?;
    }
    Ok(preview_id)
}

/// ADR-141 D5: an unknown preview, another Principal's, another actor's,
/// and one that is `admitted`, `failed` or `degraded` answer the same
/// `404`, and none opens the factual Timeline.
#[tokio::test]
async fn only_the_actors_committed_preview_admits_an_action() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_request = seed(&served).await?;
    let consent = served.consent;
    let claims = preview_request.clone();
    let [admitted_id, failed_id, foreign_id] = on_host(&served.gateway, move |host| {
        let failed = PreviewOutcomeV1::Failed(PreviewFailureCodeV1::input_deleted());
        Ok([
            claimed(host, (&claims, "c-1", PRINCIPAL), consent, None)?,
            claimed(host, (&claims, "c-2", PRINCIPAL), consent, Some(failed))?,
            claimed(
                host,
                (&claims, "c-3", [9; 16]),
                consent,
                Some(PreviewOutcomeV1::Computed),
            )?,
        ])
    })
    .await?;
    let committed_id = committed(&served, "p-1").await?;
    let erased = seed(&served).await?;
    let degraded_gateway = seam(&served.gateway);
    let degraded = degraded_gateway
        .create_decision_preview(permit(&served.gateway).await?, "p-2", erased.clone())
        .await
        .map_err(|error| format!("{error:?}"));
    drop(degraded_gateway);
    let degraded = degraded?.preview_id;
    on_host(&served.gateway, move |host| {
        erase(
            host,
            pos_core::GatewayRevisionKindV1::Preference,
            &erased.preference,
        )
        .map_err(|error| error.to_string())
    })
    .await?;
    let mut other_actor = request(committed_id, "a-0", 1, 0)?;
    other_actor.proposal = proposal_of(entity(OTHER_ACTOR)?, 1, 1)?;
    let mut refusals = vec![refused(
        served.gateway.submit_simulated_action(other_actor).await,
    )];
    for (key, preview_id) in [
        ("a-1", EventId::new()),
        ("a-2", admitted_id),
        ("a-3", failed_id),
        ("a-4", foreign_id),
        ("a-5", degraded),
    ] {
        refusals.push(refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, key, 1, 0)?)
                .await,
        ));
        assert!(
            factual(&served.gateway, preview_id).await?.is_none(),
            "{key}"
        );
    }
    assert_eq!(refusals, ["Preview(NotFound)"; 6]);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 P15: a recorded Timeline under the derived identity with
/// another owner or name is the internal-failure arm, for the action and
/// for the preview read, which share the shape check.
#[tokio::test]
async fn a_misshapen_factual_timeline_is_the_internal_failure_arm() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let other = entity(OTHER_ACTOR)?;
    for (key, name, owner) in [
        ("p-1", FACTUAL_TIMELINE_NAME, other),
        ("p-2", "another-name", actor()?),
    ] {
        let preview_id = committed(&served, key).await?;
        let name = name.to_owned();
        on_host(&served.gateway, move |host| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.create_owned_root_with_id(
                        factual_timeline_id(preview_id),
                        &name,
                        owner,
                    )
                })
                .map(drop)
                .map_err(|error| format!("{error:?}"))
        })
        .await?;
        assert_eq!(
            refused(
                served
                    .gateway
                    .submit_simulated_action(request(preview_id, key, 1, 0)?)
                    .await
            ),
            "Preview(Internal)",
            "{key}"
        );
        let read = served
            .gateway
            .read_decision_preview(permit(&served.gateway).await?, preview_id)
            .await;
        assert!(
            matches!(read, Err(DecisionPreviewErrorV1::Internal)),
            "{key}: {read:?}"
        );
    }
    served.gateway.shutdown().await?;
    drop(served);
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
        let preview_id = claimed(host, (&request, "f-1", [9; 16]), consent, computed)?;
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

/// The acting Gateway of a fresh store at `directory`.
async fn acting_must(directory: &tempfile::TempDir) -> Served {
    must(acting(directory).await)
}

/// Each of `attempts` was refused by the approver and opened its factual
/// Timeline.
fn assert_rejected_and_opened(attempts: &[(EventId, String, bool)]) {
    for (index, (_, refusal, opened)) in attempts.iter().enumerate() {
        assert!(
            refusal.starts_with("Gateway(ActionRejectedBy") && *opened,
            "{index} {refusal}"
        );
    }
}

/// ADR-141 P36 and D18: a Principal's previews hold at most sixteen factual
/// Timelines, each opened by a first attempt even when the approver
/// refused it; another Principal's do not count, a frozen one still does,
/// and the seventeenth is refused for good and nothing is opened.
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
    freeze_factual(&served.gateway, attempts[0].0).await;
    let (_, refusal, opened) =
        first_attempt(&served, &request, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL).await;
    assert_eq!(refusal, "FactualTimelineLimit");
    assert!(!opened);
    must(served.gateway.shutdown().await);
    drop(served);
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

/// ADR-141 P8: a factual Timeline counts against the root ceiling, so at
/// the ceiling a first attempt is refused for good and opens nothing.
#[tokio::test]
async fn a_full_root_ceiling_refuses_a_factual_timeline() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    let filler = committed(&served, "p-2").await?;
    let host_roots = served.gateway.store.host_timelines().roots();
    let clients = on_host(&served.gateway, move |host| {
        host.read_sender()
            .and_then(|mut reads| {
                reads.client_root_timeline_count_bounded(MAX_TIMELINES, &host_roots)
            })
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    on_host(&served.gateway, move |host| {
        for index in clients..MAX_TIMELINES - 1 {
            host.command_sender()
                .and_then(|mut commands| commands.create_timeline(&format!("root-{index}")))
                .map_err(|error| format!("{error:?}"))?;
        }
        Ok(())
    })
    .await?;
    // One root is left: the filler's factual Timeline takes it.
    admitted(
        served
            .gateway
            .submit_simulated_action(request(filler, "a-1", 1, 0)?)
            .await,
    )?;
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
                .await
        ),
        format!("Gateway(TimelineLimitReached {{ maximum: {MAX_TIMELINES} }})")
    );
    assert!(factual(&served.gateway, preview_id).await?.is_none());
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 P21: sixty fresh attempts per Principal and minute, counted even
/// when the approver refuses them; an exact retry and a refused preview
/// lookup are not counted.
#[tokio::test]
async fn the_per_minute_quota_counts_fresh_attempts() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-0", 1, 0)?)
            .await,
    )?;
    let mut rejected = request(preview_id, "a-1", 1, 1)?;
    rejected.proposal = proposal_of(actor()?, 1, 9)?;
    assert!(
        refused(served.gateway.submit_simulated_action(rejected).await)
            .starts_with("Gateway(ActionRejectedBy")
    );
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(EventId::new(), "a-2", 1, 0)?)
                .await
        ),
        "Preview(NotFound)"
    );
    {
        let mut quota = served
            .gateway
            .simulated_actions
            .quota
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        // Two attempts are counted: 57 more leave room for the 60th.
        for _ in 2..MAX_SIMULATED_ACTIONS_PER_MINUTE - 1 {
            quota.count(PRINCIPAL, now);
        }
        drop(quota);
    }
    admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-0", 1, 0)?)
            .await,
    )?;
    let sixtieth = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-3", 2, 1)?)
            .await,
    )?;
    assert_eq!(sixtieth.receipt.seq, Seq::from_u64(2));
    let refusal = served
        .gateway
        .submit_simulated_action(request(preview_id, "a-4", 3, 2)?)
        .await;
    let Err(SimulatedActionErrorV1::QuotaExceeded { retry_after }) = refusal else {
        return Err(format!("the 61st attempt is refused: {refusal:?}").into());
    };
    assert!(retry_after <= Duration::from_mins(1));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 P21: four requests of one Principal in flight; a slot is freed
/// once its request is answered.
#[tokio::test]
async fn the_in_flight_slots_bound_concurrent_actions() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    let in_flight = &served.gateway.simulated_actions.in_flight;
    let mut slots = (0..MAX_SIMULATED_ACTIONS_IN_FLIGHT)
        .map(|_| InFlightSlotV1::take(in_flight, PRINCIPAL, MAX_SIMULATED_ACTIONS_IN_FLIGHT))
        .collect::<Option<Vec<_>>>()
        .ok_or("the Principal has four slots")?;
    assert_eq!(
        refused(
            served
                .gateway
                .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
                .await
        ),
        "InFlightLimit"
    );
    drop(slots.pop());
    admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    drop(slots);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 D12: once the preview's consent is revoked, an exact retry is
/// `403 revoked`, recorded first, and never its receipt.
#[tokio::test]
async fn a_revoked_preview_consent_refuses_an_exact_retry() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    let (status, _) = send(
        &served.app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(&json!({"consent_ref": served.consent.to_string()})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let retry = served
        .gateway
        .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
        .await;
    assert!(
        matches!(
            retry,
            Err(SimulatedActionErrorV1::Gateway(
                GatewayError::AuthorizationDenied(_)
            ))
        ),
        "{retry:?}"
    );
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// ADR-141 P20: the backwards scan names the actor's last action behind
/// foreign Events within its byte budget, and withholds it once more
/// payload than the budget lies in front of it; the preview is answered
/// either way.
#[tokio::test]
async fn the_last_action_scan_is_bounded() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    let timeline_id = factual_timeline_id(preview_id);
    let first = admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    append_foreign(&served.gateway, timeline_id, 3, MAX_EVENT_PAYLOAD_BYTES).await?;
    let behind = read(&served.gateway, preview_id).await?;
    assert_eq!(
        behind.actions.last_action,
        LastSimulatedActionV1::Receipt(SimulatedActionReceiptV1 {
            next_cursor: behind_cursor(&behind)?,
            ..first.receipt
        })
    );
    append_foreign(&served.gateway, timeline_id, 1, MAX_EVENT_PAYLOAD_BYTES).await?;
    let withheld = read(&served.gateway, preview_id).await?;
    assert_eq!(
        withheld.actions.last_action,
        LastSimulatedActionV1::Unavailable
    );
    assert_eq!(withheld.state, behind.state);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// The `next_cursor` the read derived, which follows the current generation.
fn behind_cursor(preview: &DecisionPreviewV1) -> Result<Option<String>, String> {
    match &preview.actions.last_action {
        LastSimulatedActionV1::Receipt(receipt) => Ok(receipt.next_cursor.clone()),
        other => Err(format!("a receipt is read: {other:?}")),
    }
}

/// A composition that protects nothing has no action authorizer, and a
/// store command that never ran is the action path's executor failure.
#[tokio::test]
async fn an_action_fails_closed_without_an_authorizer_or_an_executor() -> TestResult {
    let open = Gateway::new(pos_store::open_store(StoreConfig::Memory)?);
    assert_eq!(
        refused(
            open.submit_simulated_action(request(EventId::new(), "a-1", 1, 0)?)
                .await
        ),
        "Gateway(ActionAuthorizationUnavailable)"
    );
    open.shutdown().await?;
    drop(open);
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let authorization = served
        .gateway
        .authorization
        .clone()
        .ok_or("the Principal is provisioned")?;
    served
        .gateway
        .store
        .shutdown()
        .await
        .map_err(|error| format!("{error:?}"))?;
    let stopped = served.gateway.simulated_command(|_| Ok(())).await;
    assert_eq!(
        refused(
            served
                .gateway
                .simulated_answer(&authorization, stopped)
                .await
        ),
        "Gateway(StoreExecutorClosed)"
    );
    let unauthorized = Err(SimulatedCommitErrorV1::Action(
        ActionCommandError::Authorization(
            crate::authorization::GatewayAuthorizationError::AuthorityUnavailable,
        ),
    ));
    assert_eq!(
        refused::<()>(
            served
                .gateway
                .simulated_answer(&authorization, unauthorized)
                .await
        ),
        "Gateway(AuthorizationUnavailable)"
    );
    drop(served);
    Ok(())
}

/// The scan reads each chunk with bounds every route's Event fits.
#[tokio::test]
async fn a_factual_timeline_holds_what_the_routes_write() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = acting(&directory).await?;
    let preview_id = committed(&served, "p-1").await?;
    admitted(
        served
            .gateway
            .submit_simulated_action(request(preview_id, "a-1", 1, 0)?)
            .await,
    )?;
    let events = on_host(&served.gateway, move |host| {
        host.read_sender()
            .and_then(|mut reads| {
                reads.read_bounded(
                    factual_timeline_id(preview_id),
                    SeqRange::all(),
                    EventReadBounds::new(4_096, EVENT_TYPE_ACTION.len(), 0, 2),
                )
            })
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].entity, actor()?);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}
