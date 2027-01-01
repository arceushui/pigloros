//! `createReplay` and `getReplay` over an export of the served Gateway, and
//! the worker's handler of the claim.

use std::sync::atomic::{AtomicUsize, Ordering};

use pos_conformance::{DeploymentScopeV1, ReproManifestV1};
use pos_core::{
    counterfactual_requests_timeline,
    store::{EventReadBounds, SeqRange},
    subject_exports_timeline, AuthorityPersistencePortV1, AuthorizationDenialEvidenceV1,
    AuthorizationOutcomeV1, CanonicalBytes, EventDraft, Kind, Seq,
    MAX_AUTHORIZATION_DENIALS_PER_READ,
};
use pos_runtime::{decode_export_replay_records_v1, ExportEnsembleRowV1};
use ulid::Ulid;

use super::*;
use crate::{
    counterfactual_service::tests::settles,
    executor::{
        counterfactual::{
            claim_ports::store::GatewayClaimStoreV1,
            claim_records::RESULT_EVENT_TYPE,
            claim_run::{ClaimOutcomeV1, ClaimStorePortsV1, ReplayHandlerV1},
            commit::CONTENT_EVENT_TYPE,
            host::REQUEST_EVENT_TYPE,
            records::{
                replay::{ReplayContentV1, ReplayOutcomeV1, ReplayResultRecordV1},
                MemberStateV1,
            },
            worker::{terminal_marker, ClaimEndV1},
        },
        subject_export::tests::append_export_event,
    },
    export_signer::serve_export_signer,
    host_timelines::ResultsRootsV1,
    installed_profiles::tests::{
        revoke_digest, Deployment, Row, AIR_GAPPED, LOCAL, VERIFIED_CLOSURE,
    },
    local_principal::owner_seed::revoked_view,
    replay::worker::GatewayReplayHandlerV1,
};

mod erasure;
mod profile;

const REPLAYS: &str = "/v1/replays";
const REPLAY_GRANTS: [GatewayOperationV1; 2] = [
    GatewayOperationV1::CREATE_REPLAY,
    GatewayOperationV1::READ_REPLAY,
];

/// A served Gateway with the export key and one owned, empty Timeline.
struct Scene {
    served: ServedRoutes,
    timeline: String,
}

async fn scene(directory: &tempfile::TempDir) -> Scene {
    scene_in(directory, GatewayModeProfileIdV1::Local, true).await
}

/// The scene of `mode`, whose exports the host's export key signs when
/// `with_key`.
async fn scene_in(
    directory: &tempfile::TempDir,
    mode: GatewayModeProfileIdV1,
    with_key: bool,
) -> Scene {
    let grants: Vec<_> = EXPORT_GRANTS.into_iter().chain(REPLAY_GRANTS).collect();
    let store: (GatewayHostStoreV1, fn(&str)) = (GatewayHostStoreV1::Standard, |_| ());
    let principal = provision(&["export"], true, &grants);
    let served = served_bound(directory, &principal, store, mode).await;
    scene_over(served, with_key).await
}

/// `served` with a person key of the actor, the export key when `with_key`,
/// and one owned, empty Timeline.
async fn scene_over(mut served: ServedRoutes, with_key: bool) -> Scene {
    let actor = actor().must();
    let (signer, timeline) = served
        .gateway
        .store
        .run_on_host(move |host| {
            host.assign_test_person_key(actor).must();
            let signer = serve_export_signer(host, true, None).must();
            let timeline = host
                .command_sender()
                .and_then(|mut commands| commands.create_owned_timeline("t", actor))
                .must();
            (signer, timeline.meta.id.to_string())
        })
        .await
        .must()
        .ok_or("the host ran the setup")
        .must();
    served.gateway = served
        .gateway
        .with_export_signer(signer.filter(|_| with_key));
    served.app = router_of(&served.gateway);
    Scene { served, timeline }
}

fn router_of(gateway: &Gateway) -> Router {
    router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

/// The scene with the deployment's release table installed.
fn installed(scene: Scene, deployment: &Deployment) -> Scene {
    installed_in(scene, deployment, LOCAL)
}

/// [`installed`] with the profiles of `scope`.
fn installed_in(mut scene: Scene, deployment: &Deployment, scope: DeploymentScopeV1) -> Scene {
    scene.served.gateway = scene.served.gateway.with_table_profiles(
        &deployment.tuples(&Row::ALL),
        &deployment.path(),
        scope,
        Some(VERIFIED_CLOSURE),
    );
    scene.served.app = router_of(&scene.served.gateway);
    scene
}

/// Append one `note` of `entity` to the scene's Timeline.
async fn note(scene: &Scene, entity: EntityId) {
    let timeline = TimelineId::from_ulid(Ulid::from_string(&scene.timeline).must());
    scene
        .served
        .gateway
        .store
        .run_on_host(move |host| {
            append_export_event(host, timeline, entity, "note", vec![9]);
        })
        .await
        .must()
        .ok_or("the host appended the note")
        .must();
}

/// Admit the Replay `body` names, run it and read it.
async fn replayed(scene: &Scene, key: &str, body: &Value) -> Value {
    let admitted = replay(&scene.served.app, key, body).await;
    assert_eq!(admitted.status, StatusCode::ACCEPTED, "{}", admitted.json());
    let id = export_id_of(&admitted);
    let outcome = handle(&scene.served.gateway, &id).await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    let done = read(&scene.served.app, &id).await.json();
    done
}

/// The Plugins each Replay record of the export names.
async fn record_plugins(app: &Router, export_id: &str) -> Vec<Vec<String>> {
    let page = get(app, &format!("{EXPORTS}/{export_id}")).await.json();
    let last = page["member_count"].as_u64().unwrap_or_default() - 1;
    let member = get(app, &format!("{EXPORTS}/{export_id}/members/{last}")).await;
    decode_export_replay_records_v1(&member.body)
        .must()
        .entries
        .iter()
        .map(|entry| {
            let bytes = CanonicalBytes::from_vec(entry.manifest.clone());
            let manifest: ReproManifestV1 = pos_crypto::canonical::decode(&bytes).must();
            manifest.plugin_versions.into_keys().collect()
        })
        .collect()
}

/// An export of the launch composition of `mode` names the World Plugin, and
/// its Replay is `verified-exact`.
async fn verified_exact_in(mode: GatewayModeProfileIdV1, scope: DeploymentScopeV1) {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(scope).must();
    let scene = installed_in(scene_in(&directory, mode, true).await, &deployment, scope);
    note(&scene, actor().must()).await;
    let export = exported(&scene.served.app, "e-1").await;
    assert_eq!(
        record_plugins(&scene.served.app, &export.0).await,
        [vec!["world".to_owned()]]
    );
    let done = replayed(&scene, "r-1", &replay_of(&export, &scene.timeline)).await;
    assert_eq!(done["verification_outcome"], json!("verified-exact"));
    assert_eq!(done["replay_claim"], json!("exact"));
    finish(&scene.served).await;
    drop(scene);
}

#[tokio::test]
async fn an_export_replays_verified_exact_in_local_mode() {
    Box::pin(verified_exact_in(GatewayModeProfileIdV1::Local, LOCAL)).await;
}

#[tokio::test]
async fn an_export_replays_verified_exact_in_air_gapped_mode() {
    let mode = GatewayModeProfileIdV1::AirGapped;
    Box::pin(verified_exact_in(mode, AIR_GAPPED)).await;
}

/// An Event the export withholds leaves a redacted claim, which an `exact`
/// request refuses.
#[tokio::test]
async fn a_hidden_event_refuses_an_exact_replay_and_allows_a_redacted_one() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    note(&scene, EntityId::new()).await;
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    assert_eq!(
        answer(&replay(&scene.served.app, "r-1", &body).await),
        (StatusCode::CONFLICT, json!("replay-claim-insufficient"))
    );
    let redacted = "exact-authoritative-with-redacted-views";
    let body = with(body, "minimum_replay_claim", redacted);
    let done = replayed(&scene, "r-2", &body).await;
    assert_eq!(done["verification_outcome"], json!("verified-exact"));
    assert_eq!(done["replay_claim"], json!(redacted));
    finish(&scene.served).await;
    drop(scene);
}

/// Run a Replay under a Replay time of zero, which stops any fold.
async fn replayed_without_fold_time(scene: &Scene, export: &(String, String)) -> Value {
    let body = replay_of(export, &scene.timeline);
    let id = export_id_of(&replay(&scene.served.app, "r-1", &body).await);
    let limited = scene
        .served
        .gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            replay_time: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        });
    assert_eq!(handle(&limited, &id).await, ClaimOutcomeV1::Marked);
    drop(limited);
    read(&scene.served.app, &id).await.json()
}

/// An unsigned export is `invalid-manifest` without any fold, where a signed
/// one runs out of time in it.
#[tokio::test]
async fn an_unsigned_export_is_an_invalid_manifest_and_runs_nothing() {
    for (signed, state, outcome, failure) in [
        (false, "complete", json!("invalid-manifest"), Value::Null),
        (
            true,
            "failed",
            Value::Null,
            json!({"code": "temporarily-unavailable", "retryable": true}),
        ),
    ] {
        let directory = tempfile::tempdir().must();
        let deployment = Deployment::provisioned(LOCAL).must();
        let local = GatewayModeProfileIdV1::Local;
        let scene = installed(scene_in(&directory, local, signed).await, &deployment);
        note(&scene, actor().must()).await;
        let export = exported(&scene.served.app, "e-1").await;
        let done = replayed_without_fold_time(&scene, &export).await;
        assert_eq!(
            (
                &done["state"],
                &done["verification_outcome"],
                &done["failure"],
            ),
            (&json!(state), &outcome, &failure)
        );
        assert_eq!(done["divergence_report_digest"], Value::Null);
        finish(&scene.served).await;
        drop(scene);
    }
}

/// An `ensemble` export discloses the Replay's `RRC1` and `RRS1` as stored.
#[tokio::test]
async fn an_ensemble_export_discloses_the_replay_records() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    replayed(&scene, "r-1", &replay_of(&export, &scene.timeline)).await;
    let created = create(app, "e-2", &request_of(&json!(["ensemble"]))).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let id = export_id_of(&created);
    let member = get(app, &format!("{EXPORTS}/{id}/members/1")).await;
    assert_eq!(member.status, StatusCode::OK);
    let decoded = decode_export_ensemble_member_v1(&member.body, actor().must()).must();
    let records: Vec<_> = decoded
        .rows
        .iter()
        .filter_map(|row| match row {
            ExportEnsembleRowV1::Disclosed(event) => Some(event),
            ExportEnsembleRowV1::Withheld(_) => None,
        })
        .collect();
    let types: Vec<_> = records
        .iter()
        .map(|event| event.event_type.as_str())
        .collect();
    assert_eq!(types, [CONTENT_EVENT_TYPE, RESULT_EVENT_TYPE]);
    assert!(ReplayContentV1::from_payload(&records[0].record).is_ok());
    assert!(ReplayResultRecordV1::from_payload(&records[1].record).is_ok());
    finish(&scene.served).await;
    drop(scene);
}

/// Export the `events` class and answer its ID and manifest digest.
async fn exported(app: &Router, key: &str) -> (String, String) {
    let created = create(app, key, &request_of(&json!(["events"]))).await;
    let id = export_id_of(&created);
    let page = get(app, &format!("{EXPORTS}/{id}")).await.json();
    let digest = page["repro_manifest"]["digest"]
        .as_str()
        .ok_or("the page names its manifest")
        .must()
        .to_owned();
    (id, digest)
}

fn replay_of((export_id, digest): &(String, String), timeline: &str) -> Value {
    json!({
        "export_id": export_id,
        "expected_manifest_digest": digest,
        "timeline_id": timeline,
        "reproducibility_class": "recorded-replay",
        "profile_id": "replay-v1",
        "minimum_replay_claim": "exact",
    })
}

fn with(mut body: Value, member: &str, value: &str) -> Value {
    body[member] = json!(value);
    body
}

async fn replay(app: &Router, key: &str, body: &Value) -> Reply {
    call(
        app,
        "POST",
        REPLAYS,
        Some(key),
        Some(body.to_string()),
        true,
    )
    .await
}

async fn read(app: &Router, id: &str) -> Reply {
    get(app, &format!("{REPLAYS}/{id}")).await
}

/// Run the worker's handler on the claim `id` names.
async fn handle(gateway: &Gateway, id: &str) -> ClaimOutcomeV1 {
    GatewayReplayHandlerV1::new(gateway)
        .handle(Ulid::from_string(id).must(), &[])
        .await
}

fn answer(reply: &Reply) -> (StatusCode, Value) {
    (reply.status, reply.code())
}

#[tokio::test]
async fn a_replay_of_an_own_export_is_admitted_run_and_read() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);

    let admitted = replay(app, "r-1", &body).await;
    assert_eq!(admitted.status, StatusCode::ACCEPTED);
    let id = export_id_of(&admitted);
    assert_eq!(
        admitted.json()["operation_url"],
        json!(format!("{REPLAYS}/{id}"))
    );
    assert_eq!(admitted.json()["bound_inputs"]["manifest"], json!(export.1));
    let retried = replay(app, "r-1", &body).await;
    assert_eq!(
        (retried.status, &retried.body),
        (StatusCode::ACCEPTED, &admitted.body)
    );
    let other = with(
        body.clone(),
        "minimum_replay_claim",
        "exact-authoritative-with-redacted-views",
    );
    let unserved = with(
        body.clone(),
        "reproducibility_class",
        "profile-recomputation",
    );
    // The key is looked up before the class is refused.
    for other in [other, unserved] {
        assert_eq!(
            answer(&replay(app, "r-1", &other).await),
            (StatusCode::CONFLICT, json!("idempotency-conflict"))
        );
    }

    let waiting = read(app, &id).await.json();
    assert_eq!(
        (&waiting["state"], &waiting["generation"]),
        (&json!("admitted"), &json!(1))
    );
    assert!(settles(gateway).await);
    let done = read(app, &id).await.json();
    assert_eq!(
        (&done["state"], &done["generation"], &done["failure"]),
        (&json!("complete"), &json!(2), &Value::Null)
    );
    assert_eq!(done["verification_outcome"], json!("verified-exact"));
    assert_eq!(done["replay_claim"], json!("exact"));
    assert_eq!(done["reproducibility_class"], json!("recorded-replay"));
    assert_eq!(done["timeline_id"], json!(scene.timeline));
    assert_eq!(done["export_id"], json!(export.0));
    // A retry of an ended Replay answers as the admission did.
    assert_eq!(replay(app, "r-1", &body).await.body, admitted.body);
    finish(&scene.served).await;
    drop(scene);
}

/// An export made without a Replay profile holds no record. Its Replay is refused, and the
/// profile is then installed.
async fn installed_after_a_refusal(
    scene: Scene,
    deployment: &Deployment,
) -> (Scene, (String, String)) {
    let unrecorded = exported(&scene.served.app, "e-0").await;
    let early = replay(
        &scene.served.app,
        "r-0",
        &replay_of(&unrecorded, &scene.timeline),
    )
    .await;
    assert_eq!(
        answer(&early),
        (StatusCode::CONFLICT, json!("incompatible-profile"))
    );
    (installed(scene, deployment), unrecorded)
}

#[tokio::test]
async fn a_replay_the_export_cannot_serve_is_refused() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let (scene, unrecorded) = installed_after_a_refusal(scene(&directory).await, &deployment).await;
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let conflict = StatusCode::CONFLICT;
    let missing = (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"));
    let cases = [
        (
            replay_of(&unrecorded, &scene.timeline),
            (conflict, json!("artifact-missing")),
        ),
        (
            with(body.clone(), "export_id", UNKNOWN_EXPORT),
            missing.clone(),
        ),
        (
            with(body.clone(), "timeline_id", UNKNOWN_EXPORT),
            missing.clone(),
        ),
        (
            with(body.clone(), "expected_manifest_digest", &"0".repeat(64)),
            missing.clone(),
        ),
        (
            with(body.clone(), "profile_id", "deterministic-local-v1"),
            (conflict, json!("incompatible-profile")),
        ),
        (
            with(
                body.clone(),
                "reproducibility_class",
                "profile-recomputation",
            ),
            (conflict, json!("incompatible-profile")),
        ),
        (
            with(body.clone(), "minimum_replay_claim", "incompatible-profile"),
            (StatusCode::BAD_REQUEST, json!("invalid-request")),
        ),
        (
            with(body.clone(), "reproducibility_class", "other"),
            (StatusCode::BAD_REQUEST, json!("invalid-request")),
        ),
        (
            with(body.clone(), "export_id", "no"),
            (StatusCode::BAD_REQUEST, json!("invalid-request")),
        ),
        (
            json!([]),
            (StatusCode::BAD_REQUEST, json!("invalid-request")),
        ),
    ];
    for (number, (body, expected)) in cases.into_iter().enumerate() {
        let reply = replay(app, &format!("r-{number}"), &body).await;
        assert_eq!(answer(&reply), expected, "{body}");
    }

    let slot = gateway.export_build_slot().must();
    let busy = replay(app, "r-busy", &body).await;
    assert_eq!(
        answer(&busy),
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!("resource-limit-exceeded")
        )
    );
    assert_eq!(busy.headers.get(header::RETRY_AFTER), None);
    drop(slot);
    let principal = Ulid::from_bytes(PRINCIPAL);
    let in_flight: Vec<_> = std::iter::from_fn(|| gateway.counterfactual.take_slot(principal).ok())
        .take(8)
        .collect();
    assert_eq!(
        answer(&replay(app, "r-full", &body).await),
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!("resource-limit-exceeded")
        )
    );
    drop(in_flight);

    assert_eq!(answer(&read(app, UNKNOWN_EXPORT).await), missing);
    assert_eq!(
        answer(&read(app, "no").await),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    finish(&scene.served).await;
    drop(scene);
}

/// Fork the scene's Timeline at its first Event and give the Fork's ID.
async fn forked(scene: &Scene) -> String {
    let timeline = TimelineId::from_ulid(Ulid::from_string(&scene.timeline).must());
    scene
        .served
        .gateway
        .store
        .run_on_host(move |host| {
            host.command_sender()
                .and_then(|mut commands| commands.fork_timeline(timeline, Seq::from_u64(1), "f"))
                .must()
                .id()
                .to_string()
        })
        .await
        .must()
        .ok_or("the host forked the Timeline")
        .must()
}

/// The failure code of the last `RRS1` on the actor's results root.
async fn stored_failure(scene: &Scene) -> String {
    let actor = actor().must();
    scene
        .served
        .gateway
        .store
        .run_on_host(move |host| {
            let root = ResultsRootsV1::of_host(host).must().current(actor);
            let bounds = EventReadBounds::new(1 << 20, 256, 0, 256);
            let events = host
                .read_fenced(|reads| reads.read_bounded(root, SeqRange::all(), bounds))
                .must();
            let payload = events.last().ok_or("no result").must().payload.clone();
            match ReplayResultRecordV1::from_payload(payload.as_slice())
                .must()
                .outcome
            {
                ReplayOutcomeV1::Failed(failure) => failure.code,
                ReplayOutcomeV1::Complete { .. } => "complete".to_owned(),
            }
        })
        .await
        .must()
        .ok_or("the host read the result")
        .must()
}

#[tokio::test]
async fn a_revoked_consent_stops_the_replay_and_its_reads() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    note(&scene, actor().must()).await;
    let fork = forked(&scene).await;
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &fork);
    let id = export_id_of(&replay(app, "r-1", &body).await);
    let revoked = call(
        app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(json!({"consent_ref": scene.served.consent}).to_string()),
        true,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::CREATED);
    let denied = (StatusCode::FORBIDDEN, json!("revoked"));
    assert_eq!(answer(&replay(app, "r-1", &body).await), denied);
    assert_eq!(answer(&replay(app, "r-2", &body).await), denied);
    assert_eq!(answer(&read(app, &id).await), denied);
    // A read of the Fork's history would fail as `internal-safe-failure`.
    let unreadable = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            replay_read_bytes: 0,
            ..ExportLimitsV1::SERVED
        });
    assert_eq!(handle(&unreadable, &id).await, ClaimOutcomeV1::Marked);
    drop(unreadable);
    assert_eq!(stored_failure(&scene).await, "revoked");
    assert_eq!(answer(&read(app, &id).await), denied);
    finish(&scene.served).await;
    drop(scene);
}

/// An unreadable trust state is retryable at admission, and one that revokes
/// the profile refuses it for good.
#[tokio::test]
async fn an_admission_tells_an_unreadable_trust_state_from_a_revoked_profile() {
    for revoked in [false, true] {
        let directory = tempfile::tempdir().must();
        let deployment = Deployment::provisioned(LOCAL).must();
        let scene = installed(scene(&directory).await, &deployment);
        let app = &scene.served.app;
        let export = exported(app, "e-1").await;
        let expected = if revoked {
            let digest = deployment.digest(Row::ReplayLocal);
            deployment
                .advance(|successor| revoke_digest(successor, digest))
                .must();
            (StatusCode::CONFLICT, json!("incompatible-profile"))
        } else {
            rusqlite::Connection::open(deployment.path())
                .must()
                .execute("DELETE FROM deployment_trust_audit", [])
                .must();
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!("temporarily-unavailable"),
            )
        };
        let body = replay_of(&export, &scene.timeline);
        assert_eq!(answer(&replay(app, "r-1", &body).await), expected);
        finish(&scene.served).await;
        drop(scene);
    }
}

/// A step that can't take the authority fence is repeated and writes nothing,
/// as a missing pin is never an unrevoked consent. One that keeps running out
/// of time is repeated, then the Replay fails as temporarily unavailable.
#[tokio::test]
async fn a_replay_whose_steps_keep_failing_ends_as_unavailable() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(app, "r-1", &body).await);
    let mut unguarded = gateway.clone();
    unguarded.authorization = None;
    assert_eq!(handle(&unguarded, &id).await, ClaimOutcomeV1::Unwritten);
    drop(unguarded);
    let limited = gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            replay_time: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        });
    assert_eq!(handle(&limited, &id).await, ClaimOutcomeV1::Marked);
    drop(limited);
    let failed = read(app, &id).await.json();
    assert_eq!(
        (&failed["state"], &failed["failure"]),
        (
            &json!("failed"),
            &json!({"code": "temporarily-unavailable", "retryable": true})
        )
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A claim that does not decode gets its marker alone and reads as damage.
#[tokio::test]
async fn an_undecodable_claim_is_marked_and_read_as_damage() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    // The first claim opens the host Timeline.
    let body = replay_of(&export, &scene.timeline);
    assert_eq!(replay(app, "r-1", &body).await.status, StatusCode::ACCEPTED);
    let actor = actor().must();
    let damaged = gateway
        .store
        .run_on_host(move |host| {
            let draft = EventDraft::new(
                actor,
                Kind::new(REQUEST_EVENT_TYPE),
                CanonicalBytes::from_vec(vec![0x82, 0x64, b'R', b'R', b'Q', b'1', 0x00]),
            );
            host.command_sender()
                .and_then(|mut commands| {
                    commands.append_bounded(counterfactual_requests_timeline(), &[draft], 64)
                })
                .must()
                .and_then(|events| events.first().map(|event| event.id.to_string()))
        })
        .await
        .must()
        .flatten()
        .ok_or("the claim was appended")
        .must();
    assert_eq!(handle(gateway, &damaged).await, ClaimOutcomeV1::Marked);
    assert_eq!(
        answer(&read(app, &damaged).await),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!("internal-safe-failure")
        )
    );
    finish(&scene.served).await;
    // A closed store reads nothing.
    assert_eq!(handle(gateway, &damaged).await, ClaimOutcomeV1::Unread);
    drop(scene);
}

/// A Principal without the Replay grants neither creates nor reads one.
#[tokio::test]
async fn a_replay_needs_its_grants() {
    let directory = tempfile::tempdir().must();
    let served = served(&directory).await;
    let denied = (StatusCode::FORBIDDEN, json!("unauthorized"));
    let export = (UNKNOWN_EXPORT.to_owned(), "0".repeat(64));
    let body = replay_of(&export, UNKNOWN_EXPORT);
    assert_eq!(answer(&replay(&served.app, "r-1", &body).await), denied);
    assert_eq!(answer(&read(&served.app, UNKNOWN_EXPORT).await), denied);
    finish(&served).await;
    drop(served);
}

/// A frozen results root ends the Replay as deleted.
#[tokio::test]
async fn a_replay_of_an_erased_root_is_marked_and_read_as_deleted() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(app, "r-1", &body).await);
    let actor = actor().must();
    gateway
        .store
        .run_on_host(move |host| {
            let root = ResultsRootsV1::of_host(host).must().current(actor);
            host.freeze_timeline_for_test(root);
        })
        .await
        .must()
        .ok_or("the host froze the root")
        .must();
    assert_eq!(handle(gateway, &id).await, ClaimOutcomeV1::Marked);
    assert_eq!(
        answer(&read(app, &id).await),
        (StatusCode::GONE, json!("deleted"))
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A claim marked as ended without a result is damage.
#[tokio::test]
async fn a_marked_replay_without_a_result_reads_as_damage() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(app, "r-1", &body).await);
    let marker = terminal_marker(
        Ulid::from_string(&id).must(),
        ClaimEndV1::Settled(MemberStateV1::Complete),
    );
    GatewayClaimStoreV1::corrupt(gateway)
        .append_marker(&marker)
        .await
        .must();
    assert_eq!(
        answer(&read(app, &id).await),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!("internal-safe-failure")
        )
    );
    finish(&scene.served).await;
    drop(scene);
}

/// The scene with `count` more notes of the actor on its Timeline, under
/// limits that a slow runner does not meet.
async fn grown(mut scene: Scene, count: usize) -> Scene {
    let timeline = TimelineId::from_ulid(Ulid::from_string(&scene.timeline).must());
    let actor = actor().must();
    scene
        .served
        .gateway
        .store
        .run_on_host(move |host| {
            let draft =
                EventDraft::new(actor, Kind::new("note"), CanonicalBytes::from_vec(vec![9]));
            for chunk in vec![draft; count].chunks(512) {
                host.command_sender().must().append(timeline, chunk).must();
            }
        })
        .await
        .must()
        .ok_or("the host appended the notes")
        .must();
    scene.served.gateway =
        scene
            .served
            .gateway
            .with_subject_export_limits_for_test(ExportLimitsV1 {
                build_budget: Duration::from_mins(1),
                replay_time: Duration::from_mins(1),
                ..ExportLimitsV1::SERVED
            });
    scene.served.app = router_of(&scene.served.gateway);
    scene
}

/// A scene whose export takes more than one step.
async fn large_scene(directory: &tempfile::TempDir, deployment: &Deployment) -> Scene {
    grown(installed(scene(directory).await, deployment), 2_050).await
}

/// Run `pause` between two commands of each build and fold of `scene`.
fn pause_between(scene: &mut Scene, pause: Arc<dyn Fn() + Send + Sync>) {
    scene.served.gateway = scene
        .served
        .gateway
        .clone()
        .with_between_steps_for_test(pause);
    scene.served.app = router_of(&scene.served.gateway);
}

/// An export of more Events than one step is built, folded and verified one
/// command at a time: two pauses in `createReplay`, and two in the build and
/// two in the fold of the worker.
#[tokio::test]
async fn a_replay_of_an_export_larger_than_one_step_is_verified_exact() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = large_scene(&directory, &deployment).await;
    let export = exported(&scene.served.app, "e-1").await;
    let pauses = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pauses);
    pause_between(
        &mut scene,
        Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
    );
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let admitted = replay(app, "r-1", &replay_of(&export, &scene.timeline)).await;
    assert_eq!(admitted.status, StatusCode::ACCEPTED, "{}", admitted.json());
    assert_eq!(pauses.load(Ordering::SeqCst), 2);
    assert!(replay_claimed(gateway).await);
    assert!(settles(gateway).await);
    assert_eq!(pauses.load(Ordering::SeqCst), 6);
    let done = read(app, &export_id_of(&admitted)).await.json();
    assert_eq!(done["verification_outcome"], json!("verified-exact"));
    finish(&scene.served).await;
    drop(scene);
}

/// A source export that changes between two commands of the build of
/// `createReplay` is the retryable `503`.
#[tokio::test(flavor = "multi_thread")]
async fn a_row_that_changes_between_the_steps_of_create_replay_is_retryable() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = large_scene(&directory, &deployment).await;
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let timeline = TimelineId::from_ulid(Ulid::from_string(&scene.timeline).must());
    let (gateway, runtime) = (
        scene.served.gateway.clone(),
        tokio::runtime::Handle::current(),
    );
    pause_between(
        &mut scene,
        Arc::new(move || {
            let freeze = gateway
                .store
                .run_on_host(move |host| host.freeze_timeline_for_test(timeline));
            tokio::task::block_in_place(|| runtime.block_on(freeze)).must();
        }),
    );
    let refused = replay(&scene.served.app, "r-1", &body).await;
    assert_eq!(
        answer(&refused),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("temporarily-unavailable")
        )
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A createReplay request that goes away ends its build and leaves no claim;
/// the same key then builds again.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_create_replay_request_leaves_no_claim() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = large_scene(&directory, &deployment).await;
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let (entered, waiting) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hold = std::sync::Mutex::new(Some((entered, released)));
    let pauses = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pauses);
    pause_between(
        &mut scene,
        Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let taken = hold.lock().must().take();
            if let Some((entered, released)) = taken {
                entered.send(()).must();
                tokio::task::block_in_place(|| released.recv()).must();
            }
        }),
    );
    let (app, sent) = (scene.served.app.clone(), body.clone());
    let request = tokio::spawn(async move { replay(&app, "r-1", &sent).await.status });
    waiting.await.must();
    request.abort();
    assert!(request.await.is_err_and(|error| error.is_cancelled()));
    release.send(()).must();
    // The detached build gives the slot back when it has ended.
    while scene.served.gateway.export_build_slot().is_err() {
        tokio::task::yield_now().await;
    }
    assert_eq!(pauses.load(Ordering::SeqCst), 1);
    let admitted = replay(&scene.served.app, "r-1", &body).await;
    assert_eq!(admitted.status, StatusCode::ACCEPTED);
    // It was built again, so the dropped request had left no claim.
    assert_eq!(pauses.load(Ordering::SeqCst), 3);
    finish(&scene.served).await;
    drop(scene);
}

/// Withdraw the consent `consent` through `app`.
async fn withdraw(app: &Router, consent: &str) {
    let revoked = call(
        app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(json!({"consent_ref": consent}).to_string()),
        true,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::CREATED);
}

/// Export `scene`, then withdraw its consent at pause `at`. Answers the
/// Replay request of the export.
async fn withdraw_at(scene: &mut Scene, at: usize) -> Value {
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let (app, consent) = (scene.served.app.clone(), scene.served.consent.clone());
    let pauses = AtomicUsize::new(0);
    let runtime = tokio::runtime::Handle::current();
    let pause = move || {
        if pauses.fetch_add(1, Ordering::SeqCst) + 1 == at {
            tokio::task::block_in_place(|| runtime.block_on(withdraw(&app, &consent)));
        }
    };
    pause_between(scene, Arc::new(pause));
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn a_consent_withdrawn_between_the_steps_of_create_replay_refuses_it() {
    for at in [1, 2] {
        let directory = tempfile::tempdir().must();
        let deployment = Deployment::provisioned(LOCAL).must();
        let mut scene = large_scene(&directory, &deployment).await;
        let body = withdraw_at(&mut scene, at).await;
        let refused = replay(&scene.served.app, "r-1", &body).await;
        let denied = (StatusCode::FORBIDDEN, json!("revoked"));
        assert_eq!(answer(&refused), denied, "{at}");
        finish(&scene.served).await;
        drop(scene);
    }
}

/// Whether the store records the Timeline `createReplay` appends its claims
/// to.
async fn replay_claimed(gateway: &Gateway) -> bool {
    gateway
        .store
        .run_on_host(|host| {
            host.command_sender().and_then(|mut commands| {
                commands.records_timeline(counterfactual_requests_timeline())
            })
        })
        .await
        .must()
        .ok_or("the host answered")
        .must()
        .must()
}

/// The ADN1 denial outcomes the store at `directory` recorded.
fn denial_outcomes(directory: &tempfile::TempDir) -> Vec<AuthorizationOutcomeV1> {
    SqliteStore::open(&store_path(directory).must())
        .must()
        .load_authorization_denials(0, MAX_AUTHORIZATION_DENIALS_PER_READ)
        .must()
        .into_iter()
        .filter_map(|(_, evidence)| match evidence {
            AuthorizationDenialEvidenceV1::Denial(record) => Some(record.outcome()),
            AuthorizationDenialEvidenceV1::Suppressed(_) => None,
        })
        .collect()
}

/// The grant `createReplay` is decided on, revoked between two of its steps,
/// is a recorded denial that appends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_revoked_between_the_steps_of_create_replay_refuses_it() {
    for at in [1, 2] {
        let directory = tempfile::tempdir().must();
        let deployment = Deployment::provisioned(LOCAL).must();
        let mut scene = large_scene(&directory, &deployment).await;
        let export = exported(&scene.served.app, "e-1").await;
        let body = replay_of(&export, &scene.timeline);
        let grants: Vec<_> = EXPORT_GRANTS.into_iter().chain(REPLAY_GRANTS).collect();
        let view = revoked_view(&provision(&["export"], true, &grants)).must();
        let authorization = scene
            .served
            .gateway
            .authorization
            .clone()
            .ok_or("a provisioned host has an authorizer")
            .must();
        let runtime = tokio::runtime::Handle::current();
        let pauses = AtomicUsize::new(0);
        let pause = move || {
            if pauses.fetch_add(1, Ordering::SeqCst) + 1 == at {
                let replaced = authorization.replace_authority(view.clone());
                tokio::task::block_in_place(|| runtime.block_on(replaced)).must();
            }
        };
        pause_between(&mut scene, Arc::new(pause));
        let refused = replay(&scene.served.app, "r-1", &body).await;
        let denied = (StatusCode::FORBIDDEN, json!("revoked"));
        assert_eq!(answer(&refused), denied, "{at}");
        assert!(!replay_claimed(&scene.served.gateway).await, "{at}");
        finish(&scene.served).await;
        drop(scene);
        assert_eq!(
            denial_outcomes(&directory),
            [AuthorizationOutcomeV1::RevokedAtFence],
            "{at}"
        );
    }
}

/// Pauses 3 and 4 are in the worker's build and pauses 5 and 6 in its fold.
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_withdrawn_between_the_steps_of_the_worker_stops_the_replay() {
    for at in [3, 4, 5, 6] {
        let directory = tempfile::tempdir().must();
        let deployment = Deployment::provisioned(LOCAL).must();
        let mut scene = large_scene(&directory, &deployment).await;
        let body = withdraw_at(&mut scene, at).await;
        let admitted = replay(&scene.served.app, "r-1", &body).await;
        assert_eq!(admitted.status, StatusCode::ACCEPTED, "{at}");
        let id = export_id_of(&admitted);
        let marked = handle(&scene.served.gateway, &id).await;
        assert_eq!(marked, ClaimOutcomeV1::Marked, "{at}");
        assert_eq!(stored_failure(&scene).await, "revoked", "{at}");
        finish(&scene.served).await;
        drop(scene);
    }
}

/// A consent withdrawn during the last repeat of the steps is the recorded
/// failure, not the unavailability the repeats would end as.
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_withdrawn_in_the_last_attempt_is_recorded_as_revoked() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = installed(scene(&directory).await, &deployment);
    note(&scene, actor().must()).await;
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(&scene.served.app, "r-1", &body).await);
    // Each of the four attempts pauses before its build step and before its
    // fold step, which has no time left.
    let (app, consent) = (scene.served.app.clone(), scene.served.consent.clone());
    let pauses = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&pauses);
    let runtime = tokio::runtime::Handle::current();
    let pause = move || {
        if counted.fetch_add(1, Ordering::SeqCst) + 1 == 8 {
            tokio::task::block_in_place(|| runtime.block_on(withdraw(&app, &consent)));
        }
    };
    pause_between(&mut scene, Arc::new(pause));
    let limited = scene
        .served
        .gateway
        .clone()
        .with_subject_export_limits_for_test(ExportLimitsV1 {
            replay_time: Duration::ZERO,
            ..ExportLimitsV1::SERVED
        });
    assert_eq!(handle(&limited, &id).await, ClaimOutcomeV1::Marked);
    drop(limited);
    assert_eq!(pauses.load(Ordering::SeqCst), 8);
    assert_eq!(stored_failure(&scene).await, "revoked");
    finish(&scene.served).await;
    drop(scene);
}

/// The final command reads the trust state again: a successor that revokes the
/// profile between two steps of the worker is what the result records.
#[tokio::test]
async fn a_trust_change_between_the_steps_of_the_worker_is_recorded() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = installed(scene(&directory).await, &deployment);
    note(&scene, actor().must()).await;
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(&scene.served.app, "r-1", &body).await);
    let pauses = AtomicUsize::new(0);
    let advance = move || {
        if pauses.fetch_add(1, Ordering::SeqCst) == 0 {
            let digest = deployment.digest(Row::ReplayLocal);
            deployment
                .advance(|successor| revoke_digest(successor, digest))
                .must();
        }
    };
    pause_between(&mut scene, Arc::new(advance));
    let marked = handle(&scene.served.gateway, &id).await;
    assert_eq!(marked, ClaimOutcomeV1::Marked);
    let done = read(&scene.served.app, &id).await.json();
    assert_eq!(
        (&done["state"], &done["verification_outcome"]),
        (&json!("complete"), &json!("invalid-manifest"))
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A frozen `exports` Timeline, met by the worker's pin of the export, ends
/// the Replay as deleted.
#[tokio::test]
async fn a_replay_of_an_erased_export_is_marked_and_read_as_deleted() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(app, "r-1", &body).await);
    gateway
        .store
        .run_on_host(|host| host.freeze_timeline_for_test(subject_exports_timeline()))
        .await
        .must()
        .ok_or("the host froze the exports")
        .must();
    assert_eq!(handle(gateway, &id).await, ClaimOutcomeV1::Marked);
    assert_eq!(
        answer(&read(app, &id).await),
        (StatusCode::GONE, json!("deleted"))
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A pause that ends the task it is met on.
fn end_the_task() {
    std::panic::resume_unwind(Box::new("the pause ends the task"))
}

/// A `createReplay` whose task ends without an answer is the internal failure.
#[tokio::test]
async fn a_create_replay_task_that_ends_without_an_answer_is_internal() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = installed(scene(&directory).await, &deployment);
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    pause_between(&mut scene, Arc::new(end_the_task));
    let ended = replay(&scene.served.app, "r-1", &body).await;
    assert_eq!(
        answer(&ended),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!("internal-safe-failure")
        )
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A trust state that stops being readable during an attempt repeats it, and
/// the repeats end as temporarily unavailable.
#[tokio::test]
async fn a_trust_state_lost_during_an_attempt_ends_the_replay_as_unavailable() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let mut scene = installed(scene(&directory).await, &deployment);
    note(&scene, actor().must()).await;
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(&scene.served.app, "r-1", &body).await);
    // The pauses of the first attempt are before its build step and its fold
    // step.
    let trust = deployment.path();
    let pauses = AtomicUsize::new(0);
    pause_between(
        &mut scene,
        Arc::new(move || {
            if pauses.fetch_add(1, Ordering::SeqCst) == 1 {
                rusqlite::Connection::open(&trust)
                    .and_then(|connection| {
                        connection.execute("DELETE FROM deployment_trust_audit", [])
                    })
                    .must();
            }
        }),
    );
    let marked = handle(&scene.served.gateway, &id).await;
    assert_eq!(marked, ClaimOutcomeV1::Marked);
    assert_eq!(stored_failure(&scene).await, "temporarily-unavailable");
    finish(&scene.served).await;
    drop(scene);
}
