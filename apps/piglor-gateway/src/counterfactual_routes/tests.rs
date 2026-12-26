//! The Gateway side of the Fork and Ensemble operations over a served `SQLite`
//! store. The fixtures are shared with the route tests of [`super::route`].

use std::{
    fmt::Debug,
    sync::{Arc, PoisonError},
    time::{Duration, Instant},
};

use axum::{body::Body, http::Request, http::StatusCode, Router};
use pos_core::{
    counterfactual_requests_timeline, decision_previews_timeline, AuthorityPersistencePortV1,
    AuthorizationDenialEvidenceV1, CanonicalBytes, EventDraft, Kind, Seq,
    MAX_AUTHORIZATION_DENIALS_PER_READ,
};
use pos_runtime::{PreviewRequestV1, RoomParticipantKindV1, RoomParticipantV1};
use pos_state::projection_withheld_provenance_digest_v1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tower::ServiceExt;

use super::*;
use crate::{
    authorization::{GatewayAuthorityDenial, RecordedAuthorityDenial},
    decision_preview::tests::{
        on_host, permit as preview_permit, seam, seed, send, served_granting, store_path, Served,
        OTHER_ACTOR,
    },
    executor::{
        counterfactual::{
            admission::tests::{ensemble_of, fork_of, installed_for, record_factual},
            claim_records::RESULT_EVENT_TYPE,
            host::{scan_requests, REQUEST_EVENT_TYPE},
            plan_rebuild::tests::installed_bindings,
            quota::{CounterfactualQuotaV1, QuotaLimitsV1},
            records::{ConditionV1, ParentCutV1, RoomRevisionRefV1},
            timelines::actor_results_root,
        },
        decision_preview::tests::{actor, PRINCIPAL},
    },
    local_principal::LocalConsentGrantDraftV1,
    operation::ACTOR_ENTITY_HEADER,
    projection::tests::{entity_root_of, observation},
    simulated_action::NoInstalledActionCatalogueV1,
    GatewayOperationV1,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// An installed composition of one execution profile.
pub(super) struct Installed(pub(super) InstalledAdmissionV1);

impl AdmissionInputsPortV1 for Installed {
    fn installed(&self, profile_id: &str) -> Option<InstalledAdmissionV1> {
        (profile_id == self.0.bindings.execution_profile.profile_id).then(|| self.0.clone())
    }
}

/// A served Gateway with a committed preview, its factual Timeline and an
/// installed composition.
pub(super) struct Forking {
    pub(super) served: Served,
    pub(super) gateway: Gateway,
    pub(super) installed: InstalledAdmissionV1,
    pub(super) preview_id: Ulid,
    pub(super) parent: TimelineId,
    pub(super) preview_digest: [u8; 32],
}

fn failed<E: Debug>(error: E) -> String {
    format!("{error:?}")
}

pub(super) async fn forking(directory: &tempfile::TempDir) -> TestResult<Forking> {
    forking_granting(directory, &[GatewayOperationV1::READ_EVENTS]).await
}

/// [`forking`] whose Principal also holds `reads`.
async fn forking_granting(
    directory: &tempfile::TempDir,
    reads: &[GatewayOperationV1],
) -> TestResult<Forking> {
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
        export_permitted: true,
        fork_permitted: true,
    };
    let mut extra = vec![
        GatewayOperationV1::CREATE_FORK,
        GatewayOperationV1::READ_FORK,
        GatewayOperationV1::CREATE_ENSEMBLE,
        GatewayOperationV1::READ_ENSEMBLE,
        GatewayOperationV1::READ_ENSEMBLE_RESULT,
    ];
    extra.extend_from_slice(reads);
    let catalogue = (
        &NoInstalledActionCatalogueV1 as &dyn crate::simulated_action::InstalledActionCatalogueV1,
        &[] as &[EntityId],
    );
    let served = served_granting(directory, &extra, catalogue, None, grant).await?;
    let preview: PreviewRequestV1 = seed(&served).await?;
    let seamed = seam(&served.gateway);
    let permit = preview_permit(&seamed).await?;
    let receipt = seamed
        .create_decision_preview(permit, "preview", preview.clone())
        .await
        .map_err(failed)?;
    let preview_id = receipt.preview_id.inner();
    let room = RoomRevisionRefV1 {
        room_id: preview.scenario_room.id,
        revision: preview.scenario_room.revision.get(),
        provenance_digest: preview.scenario_room.digest,
    };
    let actor = actor()?;
    let (parent, installed, preview_digest) = on_host(&served.gateway, move |host| {
        let parent = record_factual(host, preview_id);
        let installed = installed_for(host, &room);
        preview_digest(host, preview_id, PRINCIPAL, actor)
            .map(|digest| (parent, installed, digest))
            .map_err(failed)
    })
    .await?;
    let gateway = served
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(Installed(installed.clone())), true);
    Ok(Forking {
        served,
        gateway,
        installed,
        preview_id,
        parent,
        preview_digest,
    })
}

/// A permit of the fixture actor for `operation`.
pub(super) async fn permit_of(
    gateway: &Gateway,
    operation: GatewayOperationV1,
) -> TestResult<GatewayOperationPermitV1> {
    Ok(gateway
        .authorize_operation(operation, Some(actor()?), None, None)
        .await?)
}

impl Forking {
    pub(super) fn request(&self) -> CommitRequestV1 {
        fork_of(self.preview_id, self.parent)
    }

    async fn create(
        &self,
        gateway: &Gateway,
        key: &str,
        request: CommitRequestV1,
    ) -> TestResult<Result<CounterfactualReceiptV1, String>> {
        let permit = permit_of(gateway, GatewayOperationV1::CREATE_FORK).await?;
        Ok(gateway
            .create_counterfactual(permit, key, request)
            .await
            .map_err(failed))
    }

    async fn read_fork(&self, id: Ulid) -> TestResult<Result<ForkResourceV1, String>> {
        read_fork_on(&self.gateway, id).await
    }
}

/// The Fork of the claim `id` as `gateway` reads it for the fixture actor.
async fn read_fork_on(gateway: &Gateway, id: Ulid) -> TestResult<Result<ForkResourceV1, String>> {
    let permit = permit_of(gateway, GatewayOperationV1::READ_FORK).await?;
    Ok(gateway
        .read_counterfactual_fork(permit, id)
        .await
        .map_err(failed))
}

#[tokio::test]
async fn a_fork_is_admitted_retried_and_read() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let request = forking.request();
    let receipt = forking
        .create(&forking.gateway, "k", request.clone())
        .await??;
    let expected = CounterfactualReceiptV1 {
        kind: CounterfactualKindV1::Fork,
        claim_event_id: receipt.claim_event_id,
        idempotency_key_digest: *blake3::hash(b"k").as_bytes(),
        preview_digest: forking.preview_digest,
        request_digest: request.request_digest().map_err(failed)?,
        profile_digest: [0x44; 32],
    };
    assert_eq!(receipt, expected);
    // An exact retry is answered from the claim, without the profile gate.
    let uninstalled = forking
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(NoAdmissionInputsV1), true);
    let retried = forking.create(&uninstalled, "k", request).await?;
    assert_eq!(retried, Ok(expected));

    let fork = forking.read_fork(receipt.claim_event_id).await??;
    assert!(fork.installed);
    assert_eq!(fork.view.resource.claim_event_id, receipt.claim_event_id);
    assert_eq!(fork.view.member.label, "first");
    assert_eq!(fork.view.member.state.as_str(), "admitted");
    assert_eq!(fork.view.member.timeline_id, None);
    let read = read_fork_on(&uninstalled, receipt.claim_event_id).await??;
    assert!(!read.installed);
    let mut other_profile = forking.installed.clone();
    other_profile.bindings.execution_profile.profile_digest = [9; 32];
    let replaced = forking
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(Installed(other_profile)), true);
    let read = read_fork_on(&replaced, receipt.claim_event_id).await??;
    assert!(!read.installed);

    // A Fork is neither an Ensemble nor an Ensemble's result.
    let ensemble = forking
        .gateway
        .read_counterfactual_ensemble(
            permit_of(&forking.gateway, GatewayOperationV1::READ_ENSEMBLE).await?,
            receipt.claim_event_id,
        )
        .await
        .map_err(failed);
    assert_eq!(ensemble, Err("NotFound".to_owned()));
    let result = forking
        .gateway
        .read_counterfactual_ensemble_result(
            permit_of(&forking.gateway, GatewayOperationV1::READ_ENSEMBLE_RESULT).await?,
            receipt.claim_event_id,
        )
        .await;
    assert_eq!(failed(result), "NotFound");
    forking.served.gateway.shutdown().await?;
    drop((forking, uninstalled, replaced));
    Ok(())
}

#[tokio::test]
async fn a_claim_another_request_committed_first_is_a_retry() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let request = forking.request();
    let receipt = forking
        .create(&forking.gateway, "k", request.clone())
        .await??;
    let decided = permit_of(&forking.gateway, GatewayOperationV1::CREATE_FORK).await?;
    let acting = acting(&decided).map_err(failed)?;
    drop(decided);
    let entity = request_entity(
        request.kind(),
        acting.principal_id,
        acting.actor.inner(),
        b"k",
    );
    let committed = forking
        .gateway
        .admit_counterfactual(
            permit_of(&forking.gateway, GatewayOperationV1::CREATE_FORK).await?,
            &acting,
            entity,
            "k",
            request,
        )
        .await
        .map_err(failed)?
        .1;
    assert!(committed.retried);
    assert_eq!(committed.claim_event_id, receipt.claim_event_id);
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}

#[tokio::test]
async fn the_steps_refuse_in_order() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let request = forking.request();
    // The in-flight slot comes before the composition.
    let closed = forking
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(NoAdmissionInputsV1), false);
    let principal = Ulid::from_bytes(PRINCIPAL);
    let slots = (0..4)
        .map(|_| closed.counterfactual.take_slot(principal))
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    let refused = forking.create(&closed, "k", request.clone()).await?;
    assert_eq!(refused, Err("Quota(InFlight)".to_owned()));
    drop(slots);
    let refused = forking.create(&closed, "k", request.clone()).await?;
    assert_eq!(refused, Err("NotComposed".to_owned()));
    let uninstalled = forking
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(NoAdmissionInputsV1), true);
    let refused = forking.create(&uninstalled, "k", request.clone()).await?;
    assert_eq!(refused, Err("IncompatibleProfile".to_owned()));
    let mut unknown = request.clone();
    if let CommitRequestV1::Fork(fork) = &mut unknown {
        fork.preview_id = Ulid::from(9_u128);
    }
    let refused = forking.create(&forking.gateway, "k", unknown).await?;
    assert_eq!(refused, Err("NotFound".to_owned()));
    forking
        .create(&forking.gateway, "k", request.clone())
        .await??;
    let mut other = request;
    if let CommitRequestV1::Fork(fork) = &mut other {
        fork.label = "second".to_owned();
    }
    let refused = forking.create(&forking.gateway, "k", other).await?;
    assert_eq!(refused, Err("IdempotencyConflict".to_owned()));
    forking.served.gateway.shutdown().await?;
    drop((forking, closed, uninstalled));
    Ok(())
}

#[tokio::test]
async fn a_revoked_consent_refuses_reads_and_listings() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let receipt = forking
        .create(&forking.gateway, "k", forking.request())
        .await??;
    let child = started(&forking.gateway, receipt.claim_event_id).await?;
    let actor = actor()?;
    assert_eq!(listed(&forking, actor, child).await?, Ok(Some(child)));
    let (status, _) = send(
        &forking.served.app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(&json!({"consent_ref": forking.served.consent.to_string()})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let refused = forking.read_fork(receipt.claim_event_id).await?.err();
    let revoked = CounterfactualErrorV1::Gateway(GatewayError::AuthorizationDenied(
        RecordedAuthorityDenial::recorded_for_test(GatewayAuthorityDenial::Revoked),
    ));
    assert_eq!(refused, Some(failed(revoked)));
    let denied = GatewayError::AuthorizationDenied(RecordedAuthorityDenial::recorded_for_test(
        GatewayAuthorityDenial::Revoked,
    ));
    assert_eq!(listed(&forking, actor, child).await?, Err(failed(denied)));
    let events = format!("/v1/timelines/{child}/events");
    let (status, problem) = send(&forking.served.app, "GET", &events, None, None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], json!("revoked"));
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}

/// The status and problem code of a `GET` of `uri` by `actor`.
async fn got(app: &Router, actor: &str, uri: &str) -> TestResult<(StatusCode, Value)> {
    let request = Request::builder()
        .header("host", "localhost")
        .header(ACTOR_ENTITY_HEADER, actor)
        .uri(uri)
        .body(Body::empty())?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
    let body: Value = serde_json::from_slice(&bytes)?;
    Ok((status, body["code"].clone()))
}

/// The ADN1 denial outcomes the store at `directory` recorded.
fn denial_outcomes(directory: &tempfile::TempDir) -> TestResult<Vec<AuthorizationOutcomeV1>> {
    let records = SqliteStore::open(&store_path(directory)?)?
        .load_authorization_denials(0, MAX_AUTHORIZATION_DENIALS_PER_READ)?;
    Ok(records
        .into_iter()
        .filter_map(|(_, evidence)| match evidence {
            AuthorizationDenialEvidenceV1::Denial(record) => Some(record.outcome()),
            AuthorizationDenialEvidenceV1::Suppressed(_) => None,
        })
        .collect())
}

#[tokio::test]
async fn an_erased_fork_answers_only_its_owner_deleted() -> TestResult {
    let directory = tempfile::tempdir()?;
    let reads = [
        GatewayOperationV1::READ_EVENTS,
        GatewayOperationV1::READ_PROJECTION,
        GatewayOperationV1::SUBMIT_WORLD_ACTION,
    ];
    let forking = forking_granting(&directory, &reads).await?;
    let receipt = forking
        .create(&forking.gateway, "k", forking.request())
        .await??;
    let kept = forking
        .create(&forking.gateway, "kept", forking.request())
        .await??;
    let bodies = std::array::from_fn(|_| EntityId::new());
    let child = observed_fork(&forking.gateway, receipt.claim_event_id, bodies).await?;
    let kept = started(&forking.gateway, kept.claim_event_id).await?;
    let app = &forking.served.app;
    let owner = actor()?.to_string();
    let paths = [
        format!("/v1/timelines/{child}/events"),
        format!("/v1/timelines/{child}/projection"),
    ];
    let served = (StatusCode::OK, Value::Null);
    let hidden = (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"));
    let deleted = (StatusCode::FORBIDDEN, json!("deleted"));
    for path in &paths {
        assert_eq!(got(app, &owner, path).await?, served);
        assert_eq!(got(app, OTHER_ACTOR, path).await?, hidden);
    }
    on_host(&forking.gateway, move |host| {
        host.freeze_timeline_for_test(child);
        Ok(())
    })
    .await?;
    for path in &paths {
        assert_eq!(got(app, &owner, path).await?, deleted);
        assert_eq!(got(app, OTHER_ACTOR, path).await?, hidden);
    }
    let (status, _) = send(
        app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(&json!({"consent_ref": forking.served.consent.to_string()})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    // Erasure answers before the revoked consent does.
    for path in &paths {
        assert_eq!(got(app, &owner, path).await?, deleted);
        assert_eq!(got(app, OTHER_ACTOR, path).await?, hidden);
    }
    // A Fork no erasure reached is refused for its consent.
    let kept = format!("/v1/timelines/{kept}/events");
    let revoked = (StatusCode::FORBIDDEN, json!("revoked"));
    assert_eq!(got(app, &owner, &kept).await?, revoked);
    forking.served.gateway.shutdown().await?;
    drop(forking);
    // Only that refusal left evidence.
    assert_eq!(
        denial_outcomes(&directory)?,
        [AuthorizationOutcomeV1::RevokedAtFence]
    );
    Ok(())
}

/// Create the Fork Timeline of the claim `claim_event_id`, as the worker
/// does, and hold it in the set.
pub(super) async fn started(gateway: &Gateway, claim_event_id: Ulid) -> TestResult<TimelineId> {
    let child = TimelineId::new();
    let actor = actor()?;
    on_host(gateway, move |host| {
        let draft = EventDraft::new(
            actor,
            Kind::new("world.observed"),
            CanonicalBytes::from_vec(vec![1]),
        );
        let mut commands = host.command_sender().map_err(failed)?;
        commands
            .create_owned_root_with_id(child, "fork", actor)
            .map_err(failed)?;
        commands.append(child, &[draft]).map(drop).map_err(failed)
    })
    .await?;
    hold_member(gateway, claim_event_id, child);
    Ok(child)
}

/// Hold `child` in the set as the first member of the claim `claim_event_id`.
fn hold_member(gateway: &Gateway, claim_event_id: Ulid, child: TimelineId) {
    gateway.counterfactual.commit_with(|state| {
        let mut timelines = state
            .timelines
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        timelines.insert_member(claim_event_id, 0, child);
    });
}

#[tokio::test]
async fn only_the_requesters_fork_is_listed() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let receipt = forking
        .create(&forking.gateway, "k", forking.request())
        .await??;
    let actor = actor()?;
    let orphan = started(&forking.gateway, Ulid::from(9_u128)).await?;
    assert_eq!(listed(&forking, actor, orphan).await?, Ok(None));
    let child = started(&forking.gateway, receipt.claim_event_id).await?;
    assert_eq!(listed(&forking, actor, child).await?, Ok(Some(child)));
    let stranger = EntityId::new();
    assert_eq!(listed(&forking, stranger, child).await?, Ok(None));
    let unknown = listed(&forking, actor, TimelineId::new()).await?;
    assert_eq!(unknown, Ok(None));
    let open = Gateway::new(Box::new(MemoryStore::default()));
    hold_member(&open, receipt.claim_event_id, child);
    let decision = read_decision(&forking.gateway).await?;
    let unprotected = listed_by(&open, &decision, actor, child).await;
    assert_eq!(unprotected, Ok(None));
    let events = |timeline: TimelineId| format!("/v1/timelines/{timeline}/events");
    let (status, page) = send(&forking.served.app, "GET", &events(child), None, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["events"].as_array().map(Vec::len), Some(1));
    let (status, _) = send(&forking.served.app, "GET", &events(orphan), None, None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // No client route writes a Fork.
    let refused = forking
        .gateway
        .append_action(
            &child.to_string(),
            &actor.to_string(),
            crate::EVENT_TYPE_ACTION,
            &json!({}),
        )
        .await;
    assert!(
        matches!(refused, Err(GatewayError::ResourceUnavailable)),
        "{refused:?}"
    );
    forking.served.gateway.shutdown().await?;
    drop((forking, open));
    Ok(())
}

/// The decision of a `fork.read` of the fixture actor, its fence released.
async fn read_decision(gateway: &Gateway) -> TestResult<GatewayAuthorizationDecision> {
    let permit = permit_of(gateway, GatewayOperationV1::READ_FORK).await?;
    Ok(permit.decision().ok_or("no decision")?.clone())
}

/// What a listing of `timeline` by `actor` answers.
async fn listed(
    forking: &Forking,
    actor: EntityId,
    timeline: TimelineId,
) -> TestResult<Result<Option<TimelineId>, String>> {
    let decision = read_decision(&forking.gateway).await?;
    Ok(listed_by(&forking.gateway, &decision, actor, timeline).await)
}

/// What a listing of `timeline` under `decision` answers, its refusal recorded.
async fn listed_by(
    gateway: &Gateway,
    decision: &GatewayAuthorizationDecision,
    actor: EntityId,
    timeline: TimelineId,
) -> Result<Option<TimelineId>, String> {
    match gateway.listed_fork(decision, actor, timeline).await {
        Ok(listed) => Ok(listed),
        Err(refusal) => Err(failed(gateway.answer_fork_refusal(refusal).await)),
    }
}

/// Append one Event of `event_type` on `entity` to `timeline`, answering its ID.
async fn appended(
    gateway: &Gateway,
    timeline: TimelineId,
    (entity, event_type, payload): (EntityId, &'static str, Vec<u8>),
) -> TestResult<Ulid> {
    on_host(gateway, move |host| {
        let draft = EventDraft::new(
            entity,
            Kind::new(event_type),
            CanonicalBytes::from_vec(payload),
        );
        let mut commands = host.command_sender().map_err(failed)?;
        let events = commands.append(timeline, &[draft]).map_err(failed)?;
        events
            .first()
            .map(|event| event.id.inner())
            .ok_or_else(|| "nothing appended".to_owned())
    })
    .await
}

/// The stored claim of `claim_event_id` with its claim-key entity.
async fn stored_claim(
    gateway: &Gateway,
    claim_event_id: Ulid,
) -> TestResult<(EntityId, ClaimRecordV1)> {
    on_host(gateway, move |host| {
        let scan = scan_requests(host).map_err(failed)?;
        let event = scan
            .events
            .iter()
            .find(|event| event.id.inner() == claim_event_id)
            .ok_or("no claim")?;
        ClaimRecordV1::from_payload(event.payload.as_slice())
            .map(|record| (event.entity, record))
            .map_err(failed)
    })
    .await
}

/// Create an ensemble of an ordinary and an adversarial condition under `key`.
async fn ensemble_created(forking: &Forking, key: &str) -> TestResult<Ulid> {
    let pair = [ConditionV1::Ordinary, ConditionV1::Adversarial];
    let request = ensemble_of(forking.preview_id, forking.parent, pair);
    let pending = permit_of(&forking.gateway, GatewayOperationV1::CREATE_ENSEMBLE)
        .await
        .map(|permit| forking.gateway.create_counterfactual(permit, key, request))?;
    let created = pending.await;
    Ok(created.map_err(failed)?.claim_event_id)
}

#[tokio::test]
async fn a_listing_answers_why_the_claim_of_a_fork_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let actor = actor()?;
    let requests = counterfactual_requests_timeline();

    // A Fork of an ensemble member is listed too.
    let ensemble = Box::pin(ensemble_created(&forking, "e")).await?;
    let child = started(&forking.gateway, ensemble).await?;
    assert_eq!(listed(&forking, actor, child).await?, Ok(Some(child)));

    // A claim that names a consent the Principal does not hold.
    let (_, mut record) = stored_claim(&forking.gateway, ensemble).await?;
    record.consent_refs.room = Ulid::from(1_u128);
    let payload = record.to_payload().map_err(failed)?;
    let claim = (EntityId::new(), REQUEST_EVENT_TYPE, payload);
    let unheld = appended(&forking.gateway, requests, claim).await?;
    let unheld_child = started(&forking.gateway, unheld).await?;
    let invalid = GatewayError::AuthorizationDenied(RecordedAuthorityDenial::recorded_for_test(
        GatewayAuthorityDenial::ConsentInvalid,
    ));
    let answered = listed(&forking, actor, unheld_child).await?;
    assert_eq!(answered, Err(failed(invalid)));

    // A claim that does not decode leaves its owner unknown.
    let damaged = (EntityId::new(), REQUEST_EVENT_TYPE, vec![0xff]);
    let damaged = appended(&forking.gateway, requests, damaged).await?;
    let damaged_child = started(&forking.gateway, damaged).await?;
    let answered = listed(&forking, actor, damaged_child).await?;
    assert_eq!(answered, Err("StoreExecutorUnhealthy".to_owned()));

    // Nor is it known when the store no longer answers.
    let decision = read_decision(&forking.gateway).await?;
    forking.served.gateway.shutdown().await?;
    let answered = listed_by(&forking.gateway, &decision, actor, child).await;
    assert_eq!(answered, Err("StoreExecutorClosed".to_owned()));
    drop(forking);
    Ok(())
}

/// Whether a wake of the worker was pending, taking it.
async fn woken(signal: &Notify) -> bool {
    tokio::time::timeout(Duration::ZERO, signal.notified())
        .await
        .is_ok()
}

/// Replace the ledger with an empty one of `limits`.
fn reset_ledger(gateway: &Gateway, limits: QuotaLimitsV1) {
    gateway.counterfactual.commit_with(|state| {
        let mut ledger = state.quota.lock().unwrap_or_else(PoisonError::into_inner);
        *ledger = CounterfactualQuotaV1::new(limits);
    });
}

/// Whether the fixture Principal may still start sixteen members, which any
/// member the ledger counts prevents.
fn sixteen_more(gateway: &Gateway) -> TestResult<Result<(), QuotaRefusalV1>> {
    let actor = actor()?.inner();
    Ok(gateway.counterfactual.commit_with(|state| {
        let ledger = state.quota.lock().unwrap_or_else(PoisonError::into_inner);
        let principal = Ulid::from_bytes(PRINCIPAL);
        ledger.check_commit(principal, actor, 16, u64::MAX, Instant::now(), || true)
    }))
}

#[tokio::test]
async fn a_commit_and_an_exact_retry_wake_the_worker_and_count_the_claim() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let signal = forking.gateway.counterfactual.wake_signal_for_test();
    let request = forking.request();
    let receipt = forking
        .create(&forking.gateway, "k", request.clone())
        .await??;
    assert!(woken(&signal).await);

    // A claim the ledger misses is counted by its exact retry.
    reset_ledger(&forking.gateway, QuotaLimitsV1::SERVED);
    assert_eq!(sixteen_more(&forking.gateway)?, Ok(()));
    let retried = forking
        .create(&forking.gateway, "k", request.clone())
        .await?;
    assert_eq!(retried, Ok(receipt));
    assert_eq!(
        sixteen_more(&forking.gateway)?,
        Err(QuotaRefusalV1::Running)
    );
    assert!(woken(&signal).await);

    // A commit that fails wakes it too: it may have stored the claim.
    let closed = QuotaLimitsV1 {
        running: 0,
        ..QuotaLimitsV1::SERVED
    };
    reset_ledger(&forking.gateway, closed);
    let refused = forking.create(&forking.gateway, "other", request).await?;
    assert_eq!(refused, Err("Quota(Running)".to_owned()));
    assert!(woken(&signal).await);
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}

#[tokio::test]
async fn a_read_that_fails_after_its_consents_hold_keeps_its_cause() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let actor = actor()?;
    let fork = forking
        .create(&forking.gateway, "k", forking.request())
        .await??
        .claim_event_id;
    let ensemble = Box::pin(ensemble_created(&forking, "e")).await?;
    // A member result that does not decode, on the actor root.
    for claim in [fork, ensemble] {
        let (entity, _) = stored_claim(&forking.gateway, claim).await?;
        let root = actor_results_root(actor.inner());
        appended(
            &forking.gateway,
            root,
            (entity, RESULT_EVENT_TYPE, vec![0xff]),
        )
        .await?;
    }
    let read = forking.read_fork(fork).await?.map(|_| ());
    assert_eq!(read, Err("Internal".to_owned()));
    let permit = permit_of(&forking.gateway, GatewayOperationV1::READ_ENSEMBLE);
    let read = forking
        .gateway
        .read_counterfactual_ensemble(permit.await?, ensemble)
        .await;
    assert_eq!(read.map(|_| ()).map_err(failed), Err("Internal".to_owned()));
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}

#[tokio::test]
async fn a_preview_that_no_longer_reads_fails_the_retry() -> TestResult {
    let directory = tempfile::tempdir()?;
    let forking = forking(&directory).await?;
    let request = forking.request();
    forking
        .create(&forking.gateway, "k", request.clone())
        .await??;
    // An Event type longer than any the preview read allows.
    let unreadable = (EntityId::new(), "preview.request.v1.unreadable", vec![1]);
    appended(&forking.gateway, decision_previews_timeline(), unreadable).await?;
    let (actor, preview_id) = (actor()?, forking.preview_id);
    let cause = on_host(&forking.gateway, move |host| {
        preview_digest(host, preview_id, PRINCIPAL, actor)
            .err()
            .map(|error| failed(CounterfactualErrorV1::from(error)))
            .ok_or_else(|| "the preview read".to_owned())
    })
    .await?;
    let retried = forking.create(&forking.gateway, "k", request).await?;
    assert_eq!(retried, Err(cause));
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}

#[tokio::test]
async fn an_executor_that_does_not_run_a_step_is_reported() -> TestResult {
    let gateway = Gateway::new(Box::new(MemoryStore::default()));
    let ran = gateway.counterfactual_command(|_| Ok(())).await;
    assert_eq!(ran.map_err(failed), Err("Unavailable".to_owned()));
    gateway.shutdown().await?;
    let ran = gateway.counterfactual_command(|_| Ok(())).await;
    let closed = CounterfactualErrorV1::Gateway(GatewayError::StoreExecutorClosed);
    assert_eq!(ran.map_err(failed), Err(failed(closed)));
    drop(gateway);
    Ok(())
}

#[tokio::test]
async fn an_unprotected_gateway_has_no_decision_to_act_on() -> TestResult {
    let gateway = Gateway::new(Box::new(MemoryStore::default()));
    let request = fork_of(Ulid::from(6_u128), TimelineId::new());
    let open = || async {
        gateway
            .authorize_operation(GatewayOperationV1::CREATE_FORK, None, None, None)
            .await
    };
    let unavailable = failed(CounterfactualErrorV1::Gateway(
        GatewayError::AuthorizationUnavailable,
    ));
    let refused = gateway
        .create_counterfactual(open().await?, "k", request)
        .await
        .map_err(failed);
    assert_eq!(refused.err(), Some(unavailable.clone()));
    let refused = gateway
        .read_counterfactual_fork(open().await?, Ulid::nil())
        .await
        .map_err(failed);
    assert_eq!(refused.err(), Some(unavailable));
    // No decision names a caller, so no Fork is its own.
    let projected = gateway
        .projects_fork(&open().await?, TimelineId::new())
        .await;
    assert_eq!(projected.ok(), Some(false));
    // A claim whose consents cannot be proven is refused, and a permit with no
    // decision leaves no denial to record.
    let record = claim_record();
    let refused = gateway
        .claim_consents(open().await?, &record)
        .await
        .map(drop)
        .map_err(failed);
    let unrecorded = failed(CounterfactualErrorV1::Gateway(
        GatewayError::AuthorizationEvidenceUnavailable,
    ));
    assert_eq!(refused, Err(unrecorded));
    drop(gateway);
    Ok(())
}

fn claim_record() -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Fork,
        principal_id: Ulid::from(3_u128),
        actor_entity_id: Ulid::from(4_u128),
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
            room: Ulid::from(21_u128),
            grant: Ulid::from(22_u128),
        },
        member_count: 1,
        request_content_ref: crate::executor::counterfactual::records::EventRefV1 {
            timeline_id: Ulid::from(10_u128),
            event_id: Ulid::from(11_u128),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

const ROOM: u128 = 21;
const GRANT: u128 = 22;

fn entity_of(id: u128) -> EntityId {
    EntityId::from_ulid(Ulid::from(id))
}

/// One consent granted to the actor `0x52` at its own ID as position.
struct Given {
    id: u128,
    revoked: bool,
    fork: bool,
}

const fn standing(id: u128) -> Given {
    Given {
        id,
        revoked: false,
        fork: true,
    }
}

fn consents(subject: u128, given: [Given; 2]) -> GatewayConsentsV1 {
    let disclosed = given.map(|consent| {
        let granted = crate::authorization::GatewayConsentV1::new(
            EventId::from_ulid(Ulid::from(consent.id)),
            entity_of(0x52),
            Seq::from_u64(u64::try_from(consent.id).unwrap_or_default()),
            false,
            consent.fork,
        );
        let revocation = crate::authorization::GatewayConsentRevocationV1::new(
            EventId::new(),
            Seq::from_u64(30),
            None,
        );
        if consent.revoked {
            granted.revoked_by(revocation)
        } else {
            granted
        }
    });
    GatewayConsentsV1::new(
        TimelineId::new(),
        Seq::from_u64(30),
        entity_of(subject),
        Vec::new(),
        disclosed.into(),
    )
}

/// An admitted request over the room consent `room` with `participants`.
fn admitted(
    room: u128,
    owner: Option<u128>,
    participants: &[(u128, RoomParticipantKindV1)],
) -> AdmittedRequestV1 {
    AdmittedRequestV1 {
        inputs: crate::executor::counterfactual::commit::AdmittedInputsV1 {
            bindings: installed_bindings([0; 32]),
            room: claim_record().scenario_room,
            mode_profile_digest: [0x4c; 32],
            schema_ids: Vec::new(),
        },
        room_consent: entity_of(room),
        factual_owner: owner.map(entity_of),
        participants: participants
            .iter()
            .map(|(id, kind)| RoomParticipantV1 {
                entity_id: entity_of(*id),
                kind: *kind,
            })
            .collect(),
    }
}

#[test]
fn the_consent_decision_refuses_in_order() {
    let actor = entity_of(0x52);
    let persona = [(0x52, RoomParticipantKindV1::Persona)];
    let own = || admitted(ROOM, Some(0x52), &persona);
    let both = || consents(0x52, [standing(ROOM), standing(GRANT)]);
    let decide = |consents: &GatewayConsentsV1, seq: Option<u64>, admitted: &AdmittedRequestV1| {
        decide_consent(consents, actor, seq.map(Seq::from_u64), admitted)
    };
    let refs = ConsentRefsV1 {
        room: Ulid::from(ROOM),
        grant: Ulid::from(GRANT),
    };
    assert_eq!(decide(&both(), Some(22), &own()), Ok((refs.clone(), 30)));
    let invalid = Err(ConsentRefusalV1::Invalid);
    assert_eq!(decide(&both(), None, &own()), invalid);
    assert_eq!(decide(&both(), Some(9), &own()), invalid);
    let missing = admitted(99, Some(0x52), &persona);
    assert_eq!(decide(&both(), Some(22), &missing), invalid);
    let granted = consents(1, [standing(ROOM), standing(GRANT)]);
    assert_eq!(decide(&granted, Some(22), &own()), invalid);
    for owner in [None, Some(1)] {
        let other = admitted(ROOM, owner, &persona);
        assert_eq!(decide(&both(), Some(22), &other), invalid);
    }
    let revoked = Err(ConsentRefusalV1::Revoked);
    let revoked_room = Given {
        revoked: true,
        fork: false,
        ..standing(ROOM)
    };
    let room = consents(0x52, [revoked_room, standing(GRANT)]);
    assert_eq!(decide(&room, Some(22), &own()), revoked);
    let revoked_grant = Given {
        revoked: true,
        ..standing(GRANT)
    };
    let grant = consents(0x52, [standing(ROOM), revoked_grant]);
    assert_eq!(decide(&grant, Some(22), &own()), revoked);
    let unforkable = Given {
        fork: false,
        ..standing(ROOM)
    };
    let room = consents(0x52, [unforkable, standing(GRANT)]);
    assert_eq!(decide(&room, Some(22), &own()), invalid);
    // Only the room consent must permit a Fork.
    let unforkable = Given {
        fork: false,
        ..standing(GRANT)
    };
    let grant = consents(0x52, [standing(ROOM), unforkable]);
    assert_eq!(decide(&grant, Some(22), &own()), Ok((refs, 30)));
    let person = [(0x52, RoomParticipantKindV1::Agent)];
    let known = admitted(ROOM, Some(0x52), &person);
    assert_eq!(
        decide(&both(), Some(22), &known),
        Err(ConsentRefusalV1::KnownPerson)
    );
}

#[test]
fn a_refusal_names_its_evidence_and_answer() {
    let missing = (
        AuthorizationOutcomeV1::ConsentMissing,
        AuthorityErrorV1::ConsentMissing,
    );
    let revoked = (
        AuthorizationOutcomeV1::RevokedAtFence,
        AuthorityErrorV1::RevokedAtFence,
    );
    assert_eq!(ConsentRefusalV1::Invalid.evidence(), missing);
    assert_eq!(ConsentRefusalV1::KnownPerson.evidence(), missing);
    assert_eq!(ConsentRefusalV1::Revoked.evidence(), revoked);
    let denied = || {
        GatewayError::AuthorizationDenied(RecordedAuthorityDenial::recorded_for_test(
            GatewayAuthorityDenial::ConsentInvalid,
        ))
    };
    let known = refused_answer(ConsentRefusalV1::KnownPerson, denied());
    let detail = "a participant that is not a persona is a known person";
    assert_eq!(failed(known), format!("Rejected({detail:?})"));
    let invalid = refused_answer(ConsentRefusalV1::Invalid, denied());
    assert_eq!(
        failed(invalid),
        failed(CounterfactualErrorV1::from(denied()))
    );
    let unrecorded = refused_answer(
        ConsentRefusalV1::KnownPerson,
        GatewayError::AuthorizationEvidenceUnavailable,
    );
    assert_eq!(
        failed(unrecorded),
        "Gateway(AuthorizationEvidenceUnavailable)"
    );
}

#[test]
fn every_failure_has_its_answer() {
    use CommitErrorV1 as Commit;
    use CounterfactualReadErrorV1 as Read;
    let answered = |error: CounterfactualErrorV1| failed(error);
    let stale = ErasureHostErrorV1::ModeBindingStale;
    let stale_answer = failed(CounterfactualErrorV1::Preview(stale.into()));
    let frozen = ErasureHostErrorV1::AccessFrozen;
    let busy = pos_core::ConsentAuthorityErrorV1::Busy;
    let commits = [
        (Commit::IdempotencyConflict, "IdempotencyConflict"),
        (Commit::Deleted, "Deleted"),
        (Commit::NotFound, "NotFound"),
        (
            Commit::Rejected,
            "Rejected(\"the request is not admissible\")",
        ),
        (Commit::Quota(QuotaRefusalV1::Running), "Quota(Running)"),
        (
            Commit::Record(crate::executor::counterfactual::records::RecordErrorV1::Corrupt),
            "Internal",
        ),
        (Commit::Internal, "Internal"),
        (Commit::Host(frozen), "Unavailable"),
        (Commit::Authority(busy), "Unavailable"),
    ];
    for (error, expected) in commits {
        assert_eq!(answered(error.into()), expected);
    }
    assert_eq!(answered(Commit::Host(stale).into()), stale_answer);
    let store = pos_core::CounterfactualStoreErrorV1::InvalidEncoding;
    let binding = pos_core::GatewayModeBindingErrorV1::Unbound;
    let reads = [
        (Read::NotFound, "NotFound"),
        (Read::Deleted, "Deleted"),
        (Read::Corrupt, "Internal"),
        (Read::Revoked, "Revoked"),
        (Read::Binding(binding), "Preview(ModeUnavailable)"),
        (Read::Host(frozen), "Unavailable"),
        (Read::Authority(busy), "Unavailable"),
        (Read::Store(store), "Unavailable"),
    ];
    for (error, expected) in reads {
        assert_eq!(answered(error.into()), expected);
    }
    assert_eq!(answered(Read::Host(stale).into()), stale_answer);
    let admissions = [
        (AdmissionErrorV1::NotFound, "NotFound"),
        (AdmissionErrorV1::IncompatibleProfile, "IncompatibleProfile"),
        (
            AdmissionErrorV1::Rejected("why".to_owned()),
            "Rejected(\"why\")",
        ),
        (
            AdmissionErrorV1::Preview(DecisionPreviewErrorV1::Internal),
            "Preview(Internal)",
        ),
    ];
    for (error, expected) in admissions {
        assert_eq!(answered(error.into()), expected);
    }
    let admission = CommitRefusalV1::Admission(AdmissionErrorV1::NotFound);
    assert_eq!(answered(admission.into()), "NotFound");
    let commit = CommitRefusalV1::Commit(Commit::Internal);
    assert_eq!(answered(commit.into()), "Internal");
}

/// A Fork, cut after the first of two observations of a Timeline of the
/// fixture actor, with one observation on each side of the cut since. The set
/// holds it as the member of `claim_event_id`.
async fn observed_fork(
    gateway: &Gateway,
    claim_event_id: Ulid,
    bodies: [EntityId; 4],
) -> TestResult<TimelineId> {
    let parent = TimelineId::new();
    let actor = actor()?;
    let [inherited, after_cut, later, own] = bodies;
    let child = on_host(gateway, move |host| {
        let mut commands = host.command_sender().map_err(failed)?;
        commands
            .create_owned_root_with_id(parent, "observed", actor)
            .map_err(failed)?;
        let prefix = [observation(inherited, 1), observation(after_cut, 2)];
        commands.append(parent, &prefix).map_err(failed)?;
        let child = commands
            .fork_timeline(parent, Seq::from_u64(1), "member")
            .map_err(failed)?
            .id();
        commands
            .append(parent, &[observation(later, 3)])
            .map_err(failed)?;
        commands
            .append(child, &[observation(own, 4)])
            .map_err(failed)?;
        Ok(child)
    })
    .await?;
    hold_member(gateway, claim_event_id, child);
    Ok(child)
}

/// The entity, Tick and sequence of each entry of a Projection page.
fn observed(page: &Value) -> Vec<(Value, Value, Value)> {
    page["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["entity_id"].clone(),
                entry["value"]["tick"].clone(),
                entry["value"]["observation_seq"].clone(),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_fork_is_projected_over_its_own_lineage() -> TestResult {
    let directory = tempfile::tempdir()?;
    let reads = [
        GatewayOperationV1::READ_PROJECTION,
        GatewayOperationV1::SUBMIT_WORLD_ACTION,
    ];
    let forking = forking_granting(&directory, &reads).await?;
    let receipt = forking
        .create(&forking.gateway, "k", forking.request())
        .await??;
    let mut bodies = [
        EntityId::new(),
        EntityId::new(),
        EntityId::new(),
        EntityId::new(),
    ];
    bodies.sort_unstable();
    let child = observed_fork(&forking.gateway, receipt.claim_event_id, bodies).await?;
    let app = &forking.served.app;
    let path = format!("/v1/timelines/{child}/projection");
    let (status, page) = send(app, "GET", &path, None, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        [&page["generation"], &page["at_seq"], &page["next_cursor"]],
        [&json!(0), &json!(2), &Value::Null]
    );
    let inherited = (json!(bodies[0].to_string()), json!(1), json!(1));
    let own = (json!(bodies[3].to_string()), json!(4), json!(2));
    assert_eq!(observed(&page), [inherited.clone(), own]);
    let (status, page) = send(app, "GET", &format!("{path}?at_seq=1"), None, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(observed(&page), [inherited]);
    let (status, _) = send(app, "GET", &format!("{path}?at_seq=3"), None, None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(
        app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(&json!({"consent_ref": forking.served.consent.to_string()})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let (status, problem) = send(app, "GET", &path, None, None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], json!("revoked"));
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}

#[tokio::test]
async fn a_fork_owner_without_the_submit_grant_sees_withheld_values() -> TestResult {
    let directory = tempfile::tempdir()?;
    let reads = [
        GatewayOperationV1::READ_EVENTS,
        GatewayOperationV1::READ_PROJECTION,
    ];
    let forking = forking_granting(&directory, &reads).await?;
    let receipt = forking
        .create(&forking.gateway, "k", forking.request())
        .await??;
    let mut bodies = [
        EntityId::new(),
        EntityId::new(),
        EntityId::new(),
        EntityId::new(),
    ];
    bodies.sort_unstable();
    let child = observed_fork(&forking.gateway, receipt.claim_event_id, bodies).await?;
    let app = &forking.served.app;
    let events = format!("/v1/timelines/{child}/events");
    let (status, _) = send(app, "GET", &events, None, None).await?;
    assert_eq!(status, StatusCode::OK);
    let projection = format!("/v1/timelines/{child}/projection");
    let (status, page) = send(app, "GET", &projection, None, None).await?;
    assert_eq!(status, StatusCode::OK);
    let entry = |body: EntityId| {
        json!({
            "owner": "world",
            "entity_id": body.to_string(),
            "state_schema_id": "world.body.v1",
        })
    };
    assert_eq!(page["entries"], json!([entry(bodies[0]), entry(bodies[3])]));
    assert_eq!(
        page["availability"],
        json!({"state": "partial", "withheld": [
            {"member": "/entries/0/value", "reason": "unauthorized"},
            {"member": "/entries/1/value", "reason": "unauthorized"},
        ]})
    );
    let digest = projection_withheld_provenance_digest_v1(
        child,
        Seq::from_u64(2),
        "world",
        &entity_root_of(&[bodies[0], bodies[3]]),
    );
    let digest = blake3::Hash::from_bytes(*digest.as_bytes()).to_hex();
    assert_eq!(page["provenance"]["digest"], json!(digest.as_str()));
    forking.served.gateway.shutdown().await?;
    drop(forking);
    Ok(())
}
