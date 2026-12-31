//! Which profile and reproducibility class a Replay is served under, what it
//! states of that profile and what a later trust state changes.

use std::sync::atomic::{AtomicUsize, Ordering};

use pos_runtime::ExportReplayReleaseV1;

use super::*;
use crate::decision_preview::{InstalledEpf1V1, InstalledProfilesV1, ReplayTrustV1};

/// The installed profiles, counting each read of the trust policy.
struct Counted {
    inner: Arc<dyn InstalledProfilesV1>,
    reads: Arc<AtomicUsize>,
}

impl Counted {
    fn read(&self) -> &dyn InstalledProfilesV1 {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.as_ref()
    }
}

impl InstalledProfilesV1 for Counted {
    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
        self.read().installed_epf1(profile_id)
    }

    fn replay_release(&self) -> Option<ExportReplayReleaseV1> {
        self.read().replay_release()
    }

    fn replay_trust(&self) -> Option<ReplayTrustV1> {
        self.read().replay_trust()
    }
}

/// The scene with every read of its installed profiles counted.
fn counted(mut scene: Scene) -> (Scene, Arc<AtomicUsize>) {
    let reads = Arc::new(AtomicUsize::new(0));
    let inner = scene.served.gateway.decision_previews.installed.clone();
    let port = Counted {
        inner: inner.ok_or("the scene has no profiles").must(),
        reads: Arc::clone(&reads),
    };
    scene.served.gateway = scene
        .served
        .gateway
        .with_installed_profiles_for_test(Arc::new(port));
    scene.served.app = router_of(&scene.served.gateway);
    (scene, reads)
}

/// The request that is served is refused under `key`.
async fn refused_as_incompatible(app: &Router, key: &str, body: &Value) {
    assert_eq!(
        answer(&replay(app, key, body).await),
        (StatusCode::CONFLICT, json!("incompatible-profile"))
    );
}

/// `body` accepting a weaker claim, which a claim of `body` under the same key
/// would refuse as a conflict.
fn weaker(body: Value) -> Value {
    let claim = "exact-authoritative-with-redacted-views";
    with(body, "minimum_replay_claim", claim)
}

/// The refused key holds no claim: another served request is admitted under it.
async fn admitted_under(app: &Router, key: &str, body: &Value) {
    let admitted = replay(app, key, body).await;
    assert_eq!(admitted.status, StatusCode::ACCEPTED, "{}", admitted.json());
}

#[tokio::test]
async fn a_cross_profile_conformance_replay_is_refused_and_claims_nothing() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let class = "cross-profile-conformance";
    let unserved = with(body.clone(), "reproducibility_class", class);
    refused_as_incompatible(app, "r-1", &unserved).await;
    admitted_under(app, "r-1", &body).await;
    finish(&scene.served).await;
    drop(scene);
}

/// The installed live profile of `mode` serves no Replay.
async fn live_profile_refused_in(
    mode: GatewayModeProfileIdV1,
    scope: DeploymentScopeV1,
    live: &str,
) {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(scope).must();
    let scene = installed_in(scene_in(&directory, mode, true).await, &deployment, scope);
    let profiles = scene.served.gateway.decision_previews.installed.as_ref();
    assert!(profiles.is_some_and(|profiles| profiles.installed_epf1(live).is_some()));
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    refused_as_incompatible(app, "r-1", &with(body.clone(), "profile_id", live)).await;
    admitted_under(app, "r-1", &body).await;
    finish(&scene.served).await;
    drop(scene);
}

#[tokio::test]
async fn a_replay_under_the_live_profile_is_refused_and_claims_nothing() {
    for (mode, scope, live) in [
        (GatewayModeProfileIdV1::Local, LOCAL, "live-local-v1"),
        (
            GatewayModeProfileIdV1::AirGapped,
            AIR_GAPPED,
            "live-air-gapped-v1",
        ),
    ] {
        Box::pin(live_profile_refused_in(mode, scope, live)).await;
    }
}

/// An exact retry answers from the stored claim, without asking the trust
/// policy, after that policy revoked the profile.
#[tokio::test]
async fn an_exact_retry_after_a_revocation_reads_no_trust_policy() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let (scene, reads) = counted(installed(scene(&directory).await, &deployment));
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let admitted = replay(app, "r-1", &body).await;
    assert_eq!(admitted.status, StatusCode::ACCEPTED);
    let digest = deployment.digest(Row::ReplayLocal);
    deployment
        .advance(|successor| revoke_digest(successor, digest))
        .must();

    let before = reads.load(Ordering::SeqCst);
    let retried = replay(app, "r-1", &body).await;
    assert_eq!(
        (retried.status, &retried.body),
        (StatusCode::ACCEPTED, &admitted.body)
    );
    assert_eq!(reads.load(Ordering::SeqCst), before);
    // A fresh request reads the policy, which now refuses the profile.
    refused_as_incompatible(app, "r-2", &body).await;
    assert!(reads.load(Ordering::SeqCst) > before);
    finish(&scene.served).await;
    drop(scene);
}

#[tokio::test]
async fn a_finished_replay_reads_the_same_after_its_profile_is_gone() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    let id = export_id_of(&replay(app, "r-1", &body).await);
    let outcome = handle(&scene.served.gateway, &id).await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    let stored = read(app, &id).await;
    assert_eq!(stored.json()["state"], json!("complete"));
    assert_eq!(stored.json()["replay_claim"], json!("exact"));

    // A release without the Replay row, under the same trust policy.
    let without = scene.served.gateway.clone().with_table_profiles(
        &deployment.tuples(&[Row::LiveLocal]),
        &deployment.path(),
        LOCAL,
        Some(VERIFIED_CLOSURE),
    );
    let uninstalled = router_of(&without);
    refused_as_incompatible(&uninstalled, "r-2", &body).await;
    let reread = read(&uninstalled, &id).await;
    assert_eq!(
        (reread.status, &reread.body),
        (StatusCode::OK, &stored.body)
    );
    drop(uninstalled);
    drop(without);

    let digest = deployment.digest(Row::ReplayLocal);
    deployment
        .advance(|successor| revoke_digest(successor, digest))
        .must();
    refused_as_incompatible(app, "r-3", &body).await;
    let reread = read(app, &id).await;
    assert_eq!(
        (reread.status, &reread.body),
        (StatusCode::OK, &stored.body)
    );
    finish(&scene.served).await;
    drop(scene);
}

/// The receipt and the resource name the installed EPF1 by the digest of its
/// exact bytes.
#[tokio::test]
async fn a_served_replay_states_its_installed_execution_profile() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let digest = hex_of(deployment.digest(Row::ReplayLocal));
    let stated = json!({
        "profile_kind": "epf1",
        "state": "installed",
        "profile_id": "replay-v1",
        "profile_digest": digest,
    });
    let admitted = replay(app, "r-1", &replay_of(&export, &scene.timeline)).await;
    assert_eq!(
        admitted.json()["bound_inputs"]["execution_profile"],
        json!(digest)
    );
    let id = export_id_of(&admitted);
    assert_eq!(read(app, &id).await.json()["execution_profile"], stated);
    let outcome = handle(&scene.served.gateway, &id).await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    let done = read(app, &id).await.json();
    assert_eq!(
        (&done["state"], &done["execution_profile"]),
        (&json!("complete"), &stated)
    );
    finish(&scene.served).await;
    drop(scene);
}

/// A trust state that is not currently valid gives no answer, so a new Replay
/// is retryable and claims nothing.
async fn refused_as_unavailable(app: &Router, key: &str, body: &Value) {
    let refused = replay(app, key, body).await;
    assert_eq!(
        (refused.status, refused.code(), &refused.json()["retryable"]),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("temporarily-unavailable"),
            &json!(true)
        )
    );
}

#[tokio::test]
async fn an_expired_trust_policy_makes_a_new_replay_retryable() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(LOCAL).must();
    let scene = installed(scene(&directory).await, &deployment);
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    deployment
        .store_successor_valid_through("2000-01-01T00:00:00Z")
        .must();
    refused_as_unavailable(app, "r-1", &body).await;
    deployment.restore().must();
    admitted_under(app, "r-1", &weaker(body)).await;
    finish(&scene.served).await;
    drop(scene);
}

/// Store `mark` as the UTC high-water mark and give the one it replaces.
fn replace_high_water(deployment: &Deployment, mark: i64) -> i64 {
    let connection = rusqlite::Connection::open(deployment.path()).must();
    let replaced = connection
        .query_row(
            "SELECT utc_high_water FROM deployment_trust_state",
            [],
            |row| row.get(0),
        )
        .must();
    connection
        .execute(
            "UPDATE deployment_trust_state SET utc_high_water = ?1",
            [mark],
        )
        .must();
    replaced
}

#[tokio::test]
async fn an_air_gapped_clock_behind_its_mark_makes_a_new_replay_retryable() {
    let directory = tempfile::tempdir().must();
    let deployment = Deployment::provisioned(AIR_GAPPED).must();
    let mode = GatewayModeProfileIdV1::AirGapped;
    let scene = installed_in(
        scene_in(&directory, mode, true).await,
        &deployment,
        AIR_GAPPED,
    );
    let app = &scene.served.app;
    let export = exported(app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    // `9999-01-01T00:00:00Z`, which the clock is behind.
    let mark = replace_high_water(&deployment, 253_370_764_800);
    refused_as_unavailable(app, "r-1", &body).await;
    replace_high_water(&deployment, mark);
    admitted_under(app, "r-1", &weaker(body)).await;
    finish(&scene.served).await;
    drop(scene);
}
