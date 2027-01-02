//! A member read and a Replay that a real erasure meets between two of their
//! commands.

use pos_core::{ErasureRecoveryLimitsV1, ResidentKeyStateV1};
use pos_runtime::ErasureExecutionHostV1;

use super::*;
use crate::{
    local_erasure_composition::{
        tests::{erasure_world_provisioned, World},
        LocalErasureDriverTaskV1, LocalErasureServeV1,
    },
    local_erasure_signing_fixture::SIGNER_SEED,
};

/// A scene over a served Local erasure authority, with its driver and its
/// world.
struct Erasing {
    scene: Scene,
    driver: LocalErasureDriverTaskV1,
    world: World,
}

async fn erasing() -> Erasing {
    let grants: Vec<_> = EXPORT_GRANTS
        .into_iter()
        .chain(REPLAY_GRANTS)
        .chain([
            GatewayOperationV1::REQUEST_ERASURE,
            GatewayOperationV1::CREATE_PREFERENCE,
        ])
        .collect();
    let mode = GatewayModeProfileIdV1::Local;
    let world = erasure_world_provisioned(&provision(&["export"], true, &grants), mode).must();
    let credentials = world.credentials("serve", &SIGNER_SEED, &[]).must();
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials))).must();
    let binding = test_binding(mode, []);
    let store = StoreConfig::Sqlite {
        path: world.fixture.path.clone(),
    };
    let limits = ErasureRecoveryLimitsV1::compiled_maximum();
    let opened =
        ErasureExecutionHostV1::open_with_authority(store, erasure.composition(), limits).must();
    let mut host = test_attach_host(opened, &binding);
    let started = erasure.start(&mut host);
    let mut gateway =
        local_gateway(host, None, &binding, crate::PositiveRegistrationV1::Refused).must();
    gateway.store.lift_deadlines_for_test();
    // The tick is far off, so only the startup run and an admission wake it.
    let driver = LocalErasureDriverTaskV1::spawn_every(&gateway, started, Duration::from_hours(1));
    let scene = scene_over(served_of(gateway).await, true).await;
    Erasing {
        scene,
        driver,
        world,
    }
}

async fn stop(scene: Scene, driver: LocalErasureDriverTaskV1, world: World) {
    driver.stop().await;
    finish(&scene.served).await;
    drop((scene, world));
}

/// Ask for the erasure of the actor's private subject; an exact retry wakes
/// the driver again.
async fn request_erasure(app: &Router) -> StatusCode {
    let body = json!({"scope": "private-subject-data", "impact_acknowledged": true});
    let uri = "/v1/me/erasures";
    let body = Some(body.to_string());
    call(app, "POST", uri, Some("erasure-1"), body, true)
        .await
        .status
}

/// Wait until the store at `path` has a key that waits for its destruction,
/// or has none, as `waiting` says.
fn keys_until(path: &str, waiting: bool) {
    let store = SqliteStore::open(path).must();
    let deadline = std::time::Instant::now() + Duration::from_mins(1);
    loop {
        let pending = store
            .resident_keys(
                ResidentHolderV1::Gateway,
                ResidentKeyStateV1::DestructionPending,
            )
            .must();
        if pending.is_empty() != waiting {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the key step did not advance from {waiting}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Request the erasure at pause `at` and hold that build until the key step
/// waits for it.
fn erase_at(scene: &mut Scene, path: &str, at: usize) {
    let (app, path) = (scene.served.app.clone(), path.to_owned());
    let pauses = AtomicUsize::new(0);
    let runtime = tokio::runtime::Handle::current();
    let pause = move || {
        if pauses.fetch_add(1, Ordering::SeqCst) + 1 == at {
            tokio::task::block_in_place(|| {
                let requested = runtime.block_on(request_erasure(&app));
                assert_eq!(requested, StatusCode::ACCEPTED);
                keys_until(&path, true);
            });
        }
    };
    pause_between(scene, Arc::new(pause));
}

/// The build has ended: the key step it held up finishes.
async fn key_step_finishes(app: &Router, path: &str) {
    assert_eq!(request_erasure(app).await, StatusCode::ACCEPTED);
    tokio::task::block_in_place(|| keys_until(path, false));
}

/// The key step of an erasure waits for a member read of a revision, which
/// drops what it opened and is refused; the key step then finishes. The
/// erasure comes before the revision is opened, and between the build that
/// holds its content and the final command.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_step_waits_for_a_member_read_of_a_revision() {
    for at in [1, 2] {
        let Erasing {
            mut scene,
            driver,
            world,
        } = erasing().await;
        let app = scene.served.app.clone();
        let preference = json!({
            "schema_version": 1,
            "weights": [{"dimension": "nature", "weight_micro": 5}],
        });
        let body = Some(preference.to_string());
        let created = call(&app, "POST", "/v1/preferences", Some("p-1"), body, true).await;
        assert_eq!(created.status, StatusCode::CREATED);
        let export = create(&app, "e-1", &request_of(&json!(["revisions"]))).await;
        let member = format!("{EXPORTS}/{}/members/1", export_id_of(&export));
        let path = world.fixture.path.clone();
        erase_at(&mut scene, &path, at);
        let refused = get(&scene.served.app, &member).await;
        assert_eq!(
            answer(&refused),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!("temporarily-unavailable")
            ),
            "{at}"
        );
        key_step_finishes(&scene.served.app, &path).await;
        stop(scene, driver, world).await;
    }
}

/// The Replay of `body`, with an erasure at pause `at`, is never verified:
/// `createReplay` is refused, and a claim the worker had is marked and reads
/// as deleted.
async fn never_verified(scene: &Scene, body: &Value, at: usize) {
    let (app, gateway) = (&scene.served.app, &scene.served.gateway);
    let admitted = replay(app, "r-1", body).await;
    if at <= 2 {
        let unavailable = (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("temporarily-unavailable"),
        );
        assert_eq!(answer(&admitted), unavailable, "{at}");
        return;
    }
    assert_eq!(admitted.status, StatusCode::ACCEPTED, "{at}");
    let id = export_id_of(&admitted);
    assert_eq!(handle(gateway, &id).await, ClaimOutcomeV1::Marked, "{at}");
    let deleted = (StatusCode::GONE, json!("deleted"));
    assert_eq!(answer(&read(app, &id).await), deleted, "{at}");
}

/// Export `scene`, erase at pause `at` of its Replay, and let the key step
/// the Replay held up finish.
async fn erased_replay(mut scene: Scene, path: &str, at: usize) -> Scene {
    let export = exported(&scene.served.app, "e-1").await;
    let body = replay_of(&export, &scene.timeline);
    erase_at(&mut scene, path, at);
    never_verified(&scene, &body, at).await;
    key_step_finishes(&scene.served.app, path).await;
    scene
}

/// An erasure at any pause of a Replay of an export larger than one step,
/// in `createReplay` or in the worker, is never verified, and the key step it
/// waited for finishes.
#[tokio::test(flavor = "multi_thread")]
async fn an_erasure_at_each_pause_of_a_replay_is_never_verified() {
    for at in 1..=6 {
        let deployment = Deployment::provisioned(LOCAL).must();
        let Erasing {
            scene,
            driver,
            world,
        } = erasing().await;
        let path = world.fixture.path.clone();
        let large = grown(installed(scene, &deployment), 2_050);
        stop(erased_replay(large.await, &path, at).await, driver, world).await;
    }
}
