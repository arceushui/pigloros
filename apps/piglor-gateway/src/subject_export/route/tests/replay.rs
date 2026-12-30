//! `createReplay` and `getReplay` over an export of the served Gateway, and
//! the worker's handler of the claim.

use pos_core::{counterfactual_requests_timeline, CanonicalBytes, EventDraft, Kind};
use ulid::Ulid;

use super::*;
use crate::{
    executor::counterfactual::{
        claim_run::{ClaimOutcomeV1, ReplayHandlerV1},
        host::REQUEST_EVENT_TYPE,
    },
    export_signer::serve_export_signer,
    installed_profiles::tests::{Deployment, Row, LOCAL},
    replay::worker::GatewayReplayHandlerV1,
};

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
    let grants: Vec<_> = EXPORT_GRANTS.into_iter().chain(REPLAY_GRANTS).collect();
    let mut served = served_with(directory, &["export"], true, &grants).await;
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
    served.gateway = served.gateway.with_export_signer(signer);
    Scene { served, timeline }
}

/// The scene with the deployment's release table installed.
fn installed(mut scene: Scene, deployment: &Deployment) -> Scene {
    scene.served.gateway = scene.served.gateway.with_table_profiles(
        &deployment.tuples(&Row::ALL),
        &deployment.path(),
        LOCAL,
        None,
    );
    scene.served.app = router(AppState {
        gateway: scene.served.gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    scene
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
    assert_eq!(
        answer(&replay(app, "r-1", &other).await),
        (StatusCode::CONFLICT, json!("idempotency-conflict"))
    );

    let waiting = read(app, &id).await.json();
    assert_eq!(
        (&waiting["state"], &waiting["generation"]),
        (&json!("admitted"), &json!(1))
    );
    assert_eq!(handle(gateway, &id).await, ClaimOutcomeV1::Marked);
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
    let (scene, unrecorded) =
        installed_after_a_refusal(scene(&directory).await, &deployment).await;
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

    assert_eq!(answer(&read(app, UNKNOWN_EXPORT).await), missing);
    assert_eq!(
        answer(&read(app, "no").await),
        (StatusCode::BAD_REQUEST, json!("invalid-request"))
    );
    finish(&scene.served).await;
    drop(scene);
}

#[tokio::test]
async fn a_revoked_consent_stops_the_replay_and_its_reads() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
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
    assert_eq!(handle(gateway, &id).await, ClaimOutcomeV1::Marked);
    assert_eq!(answer(&read(app, &id).await), denied);
    finish(&scene.served).await;
    drop(scene);
}

/// A step that can't take the authority fence is repeated, then the Replay
/// fails as temporarily unavailable.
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
    assert_eq!(handle(&unguarded, &id).await, ClaimOutcomeV1::Marked);
    drop(unguarded);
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
