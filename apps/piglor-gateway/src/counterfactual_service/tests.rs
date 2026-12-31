use std::{
    collections::VecDeque,
    sync::{mpsc::channel, Arc, Mutex, PoisonError},
    time::Duration,
};

use pos_core::{counterfactual_requests_timeline, ErasureHostErrorV1, TimelineId};
use pos_store::{memory::MemoryStore, StoreConfig};
use tokio::{sync::Notify, time::Instant};
use ulid::Ulid;

use super::*;
use crate::{
    executor::counterfactual::{
        claim_consents::tests::pinned_consented,
        claim_ports::store::tests::{
            append_event, failed, loopback, marker, open_host, parent, root, seed,
            seed_without_parent,
        },
        claim_run::ClaimStorePortsV1,
        member_fork::tests::{fork_host, poison},
        quota::QuotaRefusalV1,
        records::{MemberResultV1, MemberStateV1, TerminalMarkerV1},
        timelines::actor_results_root,
    },
    mode_profile::{
        bind_gateway_mode_v1, migrate_gateway_mode_v1, test_binding, GatewayModeProfileIdV1,
    },
    telemetry::tests::capture,
    GatewayError,
};

const WAIT: Duration = Duration::from_secs(30);
/// The head of a Replay claim, which only its own handler decodes.
const REPLAY: [u8; 7] = [0x82, 0x64, b'R', b'R', b'Q', b'1', 0x00];

fn must<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn harness(host: ErasureExecutionHostV1) -> Gateway {
    must(Gateway::unprotected_for_harness(host))
}

/// Whether the claim's Principal may still start sixteen members, which any
/// running member of its claim prevents.
fn room_for_sixteen(gateway: &Gateway, claim: &StoredClaimV1) -> Result<(), QuotaRefusalV1> {
    let quota = gateway.counterfactual.quota.lock();
    quota.unwrap_or_else(PoisonError::into_inner).check_commit(
        claim.record.principal_id,
        claim.record.actor_entity_id,
        16,
        u64::MAX,
        std::time::Instant::now(),
        || true,
    )
}

/// Whether the claim's actor root, holding at most `free_slots` more Events,
/// still takes a claim of one member.
///
/// # Errors
/// The quota refusal of that claim.
pub fn actor_root_takes_one(
    gateway: &Gateway,
    claim: &StoredClaimV1,
    free_slots: u64,
) -> Result<(), QuotaRefusalV1> {
    let quota = gateway.counterfactual.quota.lock();
    quota.unwrap_or_else(PoisonError::into_inner).check_commit(
        claim.record.principal_id,
        claim.record.actor_entity_id,
        1,
        free_slots,
        std::time::Instant::now(),
        || true,
    )
}

/// Count the open claims again from the store, as after a restart.
pub async fn recount(gateway: &mut Gateway) {
    gateway.counterfactual = CounterfactualStateV1::default();
    drop(must(rebuild(gateway).await));
}

async fn marked_claims(gateway: &Gateway) -> Vec<Ulid> {
    let command = |host: &mut ErasureExecutionHostV1| {
        scan_requests(host).map(|scan| HostClassificationV1::of(&scan.events))
    };
    let scanned = gateway.store.run_on_host(command).await;
    let classified = scanned.ok().flatten().and_then(Result::ok);
    classified
        .unwrap_or_default()
        .claims
        .into_iter()
        .filter(|claim| claim.marker.is_some())
        .map(|claim| claim.claim_event_id)
        .collect()
}

/// The claims that have a marker, once there are `count` of them.
pub async fn until_marked(gateway: &Gateway, count: usize) -> Vec<Ulid> {
    let marked = async {
        loop {
            let marked = marked_claims(gateway).await;
            if marked.len() >= count {
                return marked;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(WAIT, marked).await.unwrap_or_default()
}

/// The terminal marker of every marked claim.
pub async fn markers_of(gateway: &Gateway) -> Vec<TerminalMarkerV1> {
    let command = |host: &mut ErasureExecutionHostV1| {
        scan_requests(host).map(|scan| {
            let classified = HostClassificationV1::of(&scan.events);
            classified
                .claims
                .iter()
                .filter_map(|claim| claim.marker)
                .flat_map(|marker| {
                    let events = scan.events.iter();
                    events.filter(move |event| event.id.inner() == marker)
                })
                .filter_map(|event| TerminalMarkerV1::from_payload(event.payload.as_slice()).ok())
                .collect::<Vec<_>>()
        })
    };
    let scanned = gateway.store.run_on_host(command).await;
    scanned
        .ok()
        .flatten()
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// Whether one pass of a worker with Local erasure over `gateway` settles.
pub async fn settles(gateway: &Gateway) -> bool {
    let pass = WorkerV1::new(gateway, true, Arc::default()).pass().await;
    pass == PassV1::Settled
}

/// The results written for the members of `claim`.
pub async fn results_of(gateway: &Gateway, claim: &StoredClaimV1) -> Vec<MemberResultV1> {
    let claim = claim.clone();
    let read = gateway
        .store
        .run_on_host(move |host| read_member_results(host, claim.claim_ref()))
        .await;
    read.ok().flatten().and_then(Result::ok).unwrap_or_default()
}

/// Passes that answer in order, wake the worker when told to and record when
/// each ran.
struct Scripted {
    answers: VecDeque<(PassV1, bool)>,
    ran: Arc<Mutex<Vec<Instant>>>,
    wake: Arc<Notify>,
}

impl PassesV1 for Scripted {
    async fn pass(&mut self) -> PassV1 {
        let mut ran = self.ran.lock().unwrap_or_else(PoisonError::into_inner);
        ran.push(Instant::now());
        drop(ran);
        let (pass, wakes) = self.answers.pop_front().unwrap_or((PassV1::Stopped, false));
        if wakes {
            self.wake.notify_one();
        }
        pass
    }
}

/// The whole seconds between the passes the loop makes over `answers`.
async fn gaps(answers: impl IntoIterator<Item = (PassV1, bool)>) -> Vec<u64> {
    let wake = Arc::new(Notify::new());
    let ran = Arc::new(Mutex::new(Vec::new()));
    let passes = Scripted {
        answers: answers.into_iter().collect(),
        ran: Arc::clone(&ran),
        wake: Arc::clone(&wake),
    };
    drive(passes, wake).await;
    let ran = ran.lock().unwrap_or_else(PoisonError::into_inner);
    ran.windows(2)
        .map(|pair| (pair[1] - pair[0]).as_secs())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn an_unsettled_claim_is_passed_again_after_a_doubling_delay() {
    let pending = std::iter::repeat_n((PassV1::Pending, false), 11);
    let expected = [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300];
    assert_eq!(gaps(pending).await, expected);
}

#[tokio::test(start_paused = true)]
async fn a_wake_starts_the_next_pass_and_a_settled_one_resets_the_delay() {
    let answers = [
        (PassV1::Pending, false),
        (PassV1::Pending, false),
        (PassV1::Settled, true),
        (PassV1::Pending, false),
        (PassV1::Pending, true),
    ];
    assert_eq!(gaps(answers).await, [1, 2, 0, 1, 0]);
}

#[tokio::test(start_paused = true)]
async fn wakes_do_not_lengthen_the_delay() {
    let woken = (PassV1::Pending, true);
    let waited = (PassV1::Pending, false);
    let answers = [woken, woken, woken, waited, waited, waited];
    assert_eq!(gaps(answers).await, [0, 0, 0, 1, 2, 4]);
}

#[tokio::test(start_paused = true)]
async fn the_repeats_of_a_run_wait_as_the_passes_do() {
    let before = Instant::now();
    DoublingBackoffV1.pause(3).await;
    assert_eq!(before.elapsed().as_secs(), 4);
    assert_eq!(repeat_delay(u32::MAX), LONGEST_REPEAT_DELAY);
}

#[test]
fn a_pass_stands_as_its_worst_claim() {
    let stale = GatewayModeStaleSignalV1::default();
    for pass in [PassV1::Settled, PassV1::Pending] {
        for outcome in [ClaimOutcomeV1::Marked, ClaimOutcomeV1::Unhandled] {
            assert_eq!(after(outcome, &stale, pass), pass);
        }
    }
    for outcome in [ClaimOutcomeV1::Unread, ClaimOutcomeV1::Unwritten] {
        assert_eq!(after(outcome, &stale, PassV1::Settled), PassV1::Pending);
    }
    let poisoned = ClaimOutcomeV1::PoisonedStopped;
    assert_eq!(after(poisoned, &stale, PassV1::Pending), PassV1::Stopped);
    assert!(!stale.fired());
    let outdated = ClaimOutcomeV1::StaleStopped;
    assert_eq!(after(outdated, &stale, PassV1::Settled), PassV1::Stopped);
    assert!(stale.fired());
}

/// Without a Local erasure composition the worker ends a claim on what the
/// store holds, marks a corrupt one and leaves a Replay one.
async fn assert_closed_worker(config: StoreConfig) {
    let mut host = open_host(config);
    let claim = seed(&mut host);
    let requests = counterfactual_requests_timeline();
    let corrupt = append_event(&mut host, requests, REQUEST_EVENT_TYPE, b"no".to_vec());
    append_event(&mut host, requests, REQUEST_EVENT_TYPE, REPLAY.to_vec());
    let gateway = harness(host);
    drop(must(rebuild(&gateway).await));
    assert!(gateway.hidden_from_clients(root()));
    assert!(!gateway.hidden_from_clients(parent()));
    assert_eq!(
        room_for_sixteen(&gateway, &claim),
        Err(QuotaRefusalV1::Running)
    );
    let mode = test_binding(GatewayModeProfileIdV1::Local, []);
    let erasure = LocalErasureStartV1::default();
    drop(must(
        rebuild_counterfactual_state(&gateway, &erasure, &mode).await,
    ));
    // The claims end before the rebuild returns: no worker runs here.
    let marked = marked_claims(&gateway).await;
    assert_eq!(marked, [claim.claim_event_id, corrupt.inner()]);
    assert_eq!(room_for_sixteen(&gateway, &claim), Ok(()));
    let results = results_of(&gateway, &claim).await;
    let [result] = results.as_slice() else {
        std::panic::resume_unwind(Box::new(format!("{results:?}")));
    };
    assert_eq!(result.state, MemberStateV1::Failed);
    let entity = claim.entity.to_string();
    let payload = serde_json::json!({});
    let refused = gateway
        .append_action(
            &root().to_string(),
            &entity,
            crate::EVENT_TYPE_ACTION,
            &payload,
        )
        .await;
    assert!(matches!(refused, Err(GatewayError::ResourceUnavailable)));
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_closed_composition_ends_the_open_claims_over_memory() {
    assert_closed_worker(StoreConfig::Memory).await;
}

#[tokio::test]
async fn a_closed_composition_ends_the_open_claims_over_sqlite() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    assert_closed_worker(StoreConfig::Sqlite { path }).await;
}

fn seeded() -> (Gateway, Arc<StoredClaimV1>) {
    let mut host = open_host(StoreConfig::Memory);
    let claim = Arc::new(seed(&mut host));
    (harness(host), claim)
}

/// A claim whose parent does not read ends nothing without a Local erasure
/// composition and refuses the start; with one, a member's run meets it.
#[tokio::test]
async fn an_unreadable_claim_refuses_the_start_of_a_closed_composition() {
    let mut host = open_host(StoreConfig::Memory);
    let claim = seed_without_parent(&mut host);
    let gateway = harness(host);
    let refused = start(&gateway, false, Arc::default()).await.err();
    assert_eq!(refused, Some(CounterfactualStartErrorV1::Unread));
    assert!(marked_claims(&gateway).await.is_empty());
    assert!(results_of(&gateway, &claim).await.is_empty());
    let worker = must(start(&gateway, true, Arc::default()).await);
    worker.stop().await;
    must(gateway.shutdown().await);
    drop(gateway);
}

#[test]
fn a_running_commit_holds_no_lock_a_client_route_takes() {
    let state = CounterfactualStateV1::default();
    // Both would deadlock here if the commit held their locks.
    state.commit_with(|_| {
        assert!(!state.hides(TimelineId::new(), None));
        assert!(state.take_slot(Ulid::from(1_u128)).is_ok());
    });
}

#[tokio::test]
async fn a_poisoned_set_hides_every_timeline() {
    let gateway = harness(open_host(StoreConfig::Memory));
    let other = TimelineId::new();
    assert!(!gateway.hidden_from_clients(other));
    let timelines = gateway.counterfactual_timelines();
    let poisoner = std::thread::spawn(move || {
        let held = timelines.write();
        std::panic::resume_unwind(Box::new(held.is_ok()));
    });
    assert!(poisoner.join().is_err());
    assert!(gateway.hidden_from_clients(other));
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_written_result_stops_counting_its_member() {
    let (mut gateway, claim) = seeded();
    drop(must(rebuild(&gateway).await));
    let mut ports = GatewayClaimStoreV1::new(&gateway, Arc::clone(&claim), ParentCheckV1::Skip);
    assert_eq!(ports.append_result(&failed(&claim)).await, Ok(()));
    drop(ports);
    assert_eq!(room_for_sixteen(&gateway, &claim), Ok(()));
    // A restart counts the members from the results the store holds.
    gateway.counterfactual = CounterfactualStateV1::default();
    drop(must(rebuild(&gateway).await));
    assert_eq!(room_for_sixteen(&gateway, &claim), Ok(()));
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_marker_stops_counting_its_claim() {
    let (gateway, claim) = seeded();
    drop(must(rebuild(&gateway).await));
    let running = Err(QuotaRefusalV1::Running);
    assert_eq!(room_for_sixteen(&gateway, &claim), running);
    let mut ports = GatewayClaimStoreV1::new(&gateway, Arc::clone(&claim), ParentCheckV1::Skip);
    assert_eq!(ports.append_marker(&marker(&claim)).await, Ok(()));
    drop(ports);
    assert_eq!(room_for_sixteen(&gateway, &claim), Ok(()));
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn the_session_actors_root_is_hidden_without_a_claim() {
    let mut gateway = Gateway::new(Box::new(MemoryStore::default()));
    let authorization = pinned_consented();
    let actors = authorization.granted_actors();
    assert!(!actors.is_empty());
    gateway.authorization = Some(Arc::new(authorization));
    for actor in actors {
        assert!(gateway.hidden_from_clients(actor_results_root(actor.inner(), 1)));
    }
    assert!(!gateway.hidden_from_clients(TimelineId::new()));
    drop(gateway);
}

#[tokio::test]
async fn the_rebuild_records_the_root_of_every_granted_actor() {
    let mut gateway = harness(open_host(StoreConfig::Memory));
    let authorization = pinned_consented();
    let actors = authorization.granted_actors();
    gateway.authorization = Some(Arc::new(authorization));
    drop(must(rebuild(&gateway).await));
    let holds = |root| {
        let timelines = gateway.counterfactual.timelines.read();
        timelines
            .unwrap_or_else(PoisonError::into_inner)
            .contains(root)
    };
    let mut roots = actors
        .iter()
        .map(|actor| actor_results_root(actor.inner(), 1));
    assert!(roots.all(holds));
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn the_rebuild_records_the_root_of_every_key_epoch() {
    let authorization = pinned_consented();
    let actors = authorization.granted_actors();
    let actor = must(actors.first().copied().ok_or("no granted actor"));
    let mut host = open_host(StoreConfig::Memory);
    must(host.assign_test_person_key(actor));
    must(host.destroy_test_person_key(actor));
    must(host.renew_test_person_key(actor));
    let mut gateway = harness(host);
    gateway.authorization = Some(Arc::new(authorization));
    drop(must(rebuild(&gateway).await));
    for epoch in [1, 2] {
        let root = actor_results_root(actor.inner(), epoch);
        assert!(gateway.hidden_from_clients(root), "{epoch}");
    }
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_store_that_does_not_read_refuses_the_start() {
    let mut host = fork_host(StoreConfig::Memory);
    seed(&mut host);
    let gateway = harness(host);
    let poisoned = gateway
        .store
        .run_on_host(|host| poison(host, parent()))
        .await;
    assert!(matches!(poisoned, Ok(Some(()))));
    let refused = start(&gateway, true, Arc::default()).await.err();
    assert!(matches!(
        refused,
        Some(CounterfactualStartErrorV1::Requests(_))
    ));
    // A running worker leaves the claims for a later pass.
    let mut worker = WorkerV1::new(&gateway, true, Arc::default());
    let mut lines = capture(&gateway.telemetry);
    assert_eq!(worker.pass().await, PassV1::Pending);
    drop(gateway.shutdown().await);
    assert_eq!(worker.pass().await, PassV1::Stopped);
    let task_line = "piglor-gateway v=1 event=task task=counterfactual-worker state=";
    assert_eq!(
        lines.take(),
        [
            format!("{task_line}deferred count=0\n"),
            format!("{task_line}stopped count=0\n"),
        ]
    );
    drop(worker);
    let closed = rebuild(&gateway).await;
    assert_eq!(closed.err(), Some(CounterfactualStartErrorV1::Store));
    drop(gateway);
}

#[test]
fn a_settled_pass_returns_the_worker_to_ok() {
    let telemetry = TelemetryV1::default();
    let mut lines = capture(&telemetry);
    for pass in [PassV1::Pending, PassV1::Settled] {
        telemetry.task(TaskV1::CounterfactualWorker, task_state(pass), 0);
    }
    let task_line = "piglor-gateway v=1 event=task task=counterfactual-worker state=";
    assert_eq!(
        lines.take(),
        [
            format!("{task_line}deferred count=0\n"),
            format!("{task_line}ok count=0\n"),
        ]
    );
}

#[test]
fn every_start_refusal_reads_as_a_sentence() {
    for error in [
        CounterfactualStartErrorV1::Store,
        CounterfactualStartErrorV1::Requests(RequestsErrorV1::Full),
        CounterfactualStartErrorV1::Lookup(ErasureHostErrorV1::AccessFrozen),
        CounterfactualStartErrorV1::Unread,
    ] {
        assert!(!error.to_string().is_empty());
    }
}

#[tokio::test]
async fn a_migrated_store_stops_the_worker_and_fires_the_stale_signal() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let mut host = open_host(StoreConfig::Sqlite { path: path.clone() });
    let local = GatewayModeProfileIdV1::Local;
    must(bind_gateway_mode_v1(local, loopback(), &mut host));
    seed(&mut host);
    let gateway = harness(host);
    let air_gapped = GatewayModeProfileIdV1::AirGapped;
    must(migrate_gateway_mode_v1(&path, local, air_gapped));
    let stale = Arc::<GatewayModeStaleSignalV1>::default();
    let command =
        |host: &mut ErasureExecutionHostV1| scan_requests(host).map(drop).map_err(marker_refusal);
    let scanned = gateway.store.run_on_host(command).await;
    assert!(matches!(scanned, Ok(Some(Err(WriteRefusalV1::Stale)))));
    let mut worker = WorkerV1::new(&gateway, true, Arc::clone(&stale));
    assert_eq!(worker.pass().await, PassV1::Stopped);
    assert!(stale.fired());
    drop(worker);
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn a_worker_waiting_on_the_store_stops_at_once() {
    let gateway = harness(open_host(StoreConfig::Memory));
    let worker = must(start(&gateway, true, Arc::default()).await);
    let (release, held) = channel::<()>();
    let store = gateway.store.clone();
    let blocker = tokio::spawn(async move {
        store
            .run_on_host(move |_| held.recv_timeout(WAIT).is_ok())
            .await
    });
    tokio::task::yield_now().await;
    gateway.counterfactual.wake.notify_one();
    tokio::task::yield_now().await;
    let mut lines = capture(&gateway.telemetry);
    let stopped = tokio::time::timeout(Duration::from_secs(5), worker.stop()).await;
    assert!(stopped.is_ok());
    let line = "piglor-gateway v=1 event=task task=counterfactual-worker state=stopped count=0\n";
    assert_eq!(lines.take(), [line]);
    assert_eq!(Arc::strong_count(&gateway.counterfactual.wake), 1);
    assert!(release.send(()).is_ok());
    assert!(matches!(blocker.await, Ok(Ok(Some(true)))));
    must(gateway.shutdown().await);
    drop(gateway);
}

#[tokio::test]
async fn the_worker_ends_once_the_store_is_closed() {
    let gateway = harness(open_host(StoreConfig::Memory));
    let worker = must(start(&gateway, false, Arc::default()).await);
    must(gateway.shutdown().await);
    gateway.counterfactual.wake.notify_one();
    let ended = tokio::time::timeout(WAIT, worker.task).await;
    assert!(matches!(ended, Ok(Ok(()))));
    drop(gateway);
}

#[tokio::test]
async fn waking_the_worker_leaves_it_a_permit() {
    let state = CounterfactualStateV1::default();
    state.wake_worker();
    let woken = tokio::time::timeout(WAIT, state.wake.notified()).await;
    assert!(woken.is_ok());
}

#[tokio::test]
async fn the_start_records_whether_a_claim_can_be_worked() {
    for local in [false, true] {
        let gateway = harness(open_host(StoreConfig::Memory));
        assert!(!gateway.counterfactual.composed());
        let worker = must(start(&gateway, local, Arc::default()).await);
        assert_eq!(gateway.counterfactual.composed(), local);
        worker.stop().await;
        must(gateway.shutdown().await);
        drop(gateway);
    }
}
