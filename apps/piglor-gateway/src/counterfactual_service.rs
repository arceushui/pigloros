//! The Gateway's counterfactual state, its startup rebuild and its worker.
//!
//! One set holds every counterfactual Timeline and one ledger counts the open
//! claims. Both are rebuilt from the store before the worker starts, and the
//! worker starts after the Local erasure driver. It then runs each claim of the
//! host requests Timeline that has no marker, one at a time, and waits for a
//! wake or, while a claim is unsettled, for a doubling delay. It reads no claim
//! while an erasure has to be repeated.

use std::{
    convert::Infallible,
    future::Future,
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError, RwLock,
    },
    time::Duration,
};

use pos_core::{EntityId, ErasureHostErrorV1, Event, TimelineId};
use pos_runtime::ErasureExecutionHostV1;
use thiserror::Error;
use tokio::{sync::Notify, task::JoinHandle};
use ulid::Ulid;

use crate::{
    counterfactual_routes::{AdmissionInputsPortV1, NoAdmissionInputsV1},
    executor::counterfactual::{
        admission::InstalledAdmissionV1,
        claim_ports::{
            member::{
                ForkRegistryPortV1, MemberInputsPortV1, MemberRunSetupV1, UninstalledMemberPortsV1,
            },
            store::GatewayClaimStoreV1,
            GatewayClaimRunV1, StoredClaimV1,
        },
        claim_records::{
            marker_refusal, read_ensemble_result_record, read_member_results, ClaimRefV1,
            ParentCheckV1,
        },
        claim_run::{ClaimDispatcherV1, ClaimOutcomeV1, HostWorkV1, WriteRefusalV1},
        commit::CommitStateV1,
        host::{scan_requests, RequestsErrorV1, REQUEST_EVENT_TYPE},
        member_run::BackoffV1,
        quota::{CounterfactualQuotaV1, QuotaLimitsV1, QuotaRefusalV1},
        rebuild::{ClassifiedClaimV1, HostClaimV1, HostClassificationV1},
        timelines::CounterfactualTimelinesV1,
    },
    host_timelines::ResultsRootsV1,
    local_erasure_composition::{LocalErasureDriverTaskV1, LocalErasureStartV1},
    mode_profile::{GatewayModeBindingV1, GatewayModeStaleSignalV1},
    projection::MAX_PROJECTION_FOLD_TIME,
    replay::worker::GatewayReplayHandlerV1,
    telemetry::{TaskStateV1, TaskV1, TelemetryV1},
    Gateway, GatewayAuthorization,
};

mod release;

/// The most Ticks one suffix step commits. It holds the store worker for the
/// whole step, so near the end of the largest Fork it stays well under half a
/// second, and well inside the shutdown deadline.
pub(crate) const SUFFIX_TICK_BUDGET: NonZeroU64 = NonZeroU64::MIN.saturating_add(3);

/// The longest wait between two repeats.
const LONGEST_REPEAT_DELAY: Duration = Duration::from_mins(5);

/// What the Gateway keeps about counterfactual claims.
#[derive(Clone)]
pub(crate) struct CounterfactualStateV1 {
    timelines: Arc<RwLock<CounterfactualTimelinesV1>>,
    quota: Arc<Mutex<CounterfactualQuotaV1>>,
    /// Held for the whole of a commit, so two never pass one quota slot.
    commits: Arc<Mutex<()>>,
    wake: Arc<Notify>,
    /// Whether a Local erasure composition runs, so a new claim can be worked.
    composed: Arc<AtomicBool>,
    /// What the host has installed for new requests.
    installed: Arc<dyn AdmissionInputsPortV1>,
    /// Builds each Fork's registry.
    registries: Arc<dyn ForkRegistryPortV1>,
    /// Supplies each member's host inputs.
    member_inputs: Arc<dyn MemberInputsPortV1>,
    /// How preview evidence is read.
    pub(crate) evidence: crate::preview_evidence::EvidenceSettingsV1,
    /// The most time the observation check of a request's measures takes.
    pub(crate) measure_time: Duration,
}

impl Default for CounterfactualStateV1 {
    fn default() -> Self {
        let quota = CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED);
        Self {
            timelines: Arc::default(),
            quota: Arc::new(Mutex::new(quota)),
            commits: Arc::default(),
            wake: Arc::default(),
            composed: Arc::default(),
            installed: Arc::new(NoAdmissionInputsV1),
            registries: Arc::new(UninstalledMemberPortsV1),
            member_inputs: Arc::new(UninstalledMemberPortsV1),
            evidence: crate::preview_evidence::EvidenceSettingsV1::default(),
            measure_time: MAX_PROJECTION_FOLD_TIME,
        }
    }
}

/// One in-flight create request of a Principal, given back when it is dropped.
pub(crate) struct CounterfactualSlotV1 {
    quota: Arc<Mutex<CounterfactualQuotaV1>>,
    principal: Ulid,
}

impl Drop for CounterfactualSlotV1 {
    fn drop(&mut self) {
        self.quota
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .end_in_flight(self.principal);
    }
}

impl CounterfactualStateV1 {
    /// What the members of every claim run under, committing at most
    /// `tick_budget` Ticks in one suffix step.
    pub(crate) fn member_setup(&self, tick_budget: NonZeroU64) -> MemberRunSetupV1 {
        MemberRunSetupV1 {
            registries: Arc::clone(&self.registries),
            inputs: Arc::clone(&self.member_inputs),
            timelines: Arc::clone(&self.timelines),
            tick_budget,
        }
    }

    /// Whether `timeline` is a counterfactual Timeline, or the results root of
    /// an actor the session may act as. A poisoned set hides every Timeline.
    pub(crate) fn hides(
        &self,
        timeline: TimelineId,
        authorization: Option<&GatewayAuthorization>,
    ) -> bool {
        let Ok(timelines) = self.timelines.read() else {
            return true;
        };
        let hidden = timelines.contains(timeline)
            || authorization
                .into_iter()
                .flat_map(GatewayAuthorization::granted_actors)
                .any(|actor| timelines.contains_for_actor(timeline, actor.inner()));
        drop(timelines);
        hidden
    }

    /// Whether a new claim can be worked.
    pub(crate) fn composed(&self) -> bool {
        self.composed.load(Ordering::SeqCst)
    }

    /// What is installed for the profile `profile_id`.
    pub(crate) fn installed(&self, profile_id: &str) -> Option<InstalledAdmissionV1> {
        self.installed.installed(profile_id)
    }

    /// Take an in-flight slot of `principal`.
    pub(crate) fn take_slot(
        &self,
        principal: Ulid,
    ) -> Result<CounterfactualSlotV1, QuotaRefusalV1> {
        self.quota
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_in_flight(principal)
            .map(|()| CounterfactualSlotV1 {
                quota: Arc::clone(&self.quota),
                principal,
            })
    }

    /// Run `operation` on the set of counterfactual Timelines.
    pub(crate) fn read_timelines<T>(
        &self,
        operation: impl FnOnce(&CounterfactualTimelinesV1) -> T,
    ) -> T {
        operation(
            &self
                .timelines
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Run one commit on the ledger and the set.
    ///
    /// Commits run one at a time. Client routes wait for neither: the commit
    /// locks the ledger or the set for one step at a time.
    pub(crate) fn commit_with<T>(&self, operation: impl FnOnce(&CommitStateV1<'_>) -> T) -> T {
        let _commit = self.commits.lock().unwrap_or_else(PoisonError::into_inner);
        operation(&CommitStateV1 {
            quota: &self.quota,
            timelines: &self.timelines,
        })
    }

    /// The signal that wakes the worker.
    pub(crate) fn wake_signal(&self) -> Arc<Notify> {
        Arc::clone(&self.wake)
    }

    /// Wake the worker for a new claim.
    pub(crate) fn wake_worker(&self) {
        self.wake.notify_one();
    }

    /// Stop counting one member of a claim as running.
    pub(crate) fn member_ended(&self, claim_event_id: Ulid, member: u8) {
        self.quota
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .member_ended(claim_event_id, member);
    }

    /// Stop reserving room for a claim's Ensemble result.
    pub(crate) fn result_written(&self, claim_event_id: Ulid) {
        self.quota
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .result_written(claim_event_id);
    }

    /// Stop counting every member of a claim as running.
    pub(crate) fn claim_ended(&self, claim_event_id: Ulid) {
        self.quota
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .claim_ended(claim_event_id);
    }
}

impl Gateway {
    /// This Gateway with `installed` as its admission inputs and a Local
    /// erasure composition when `composed`.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) fn with_admission_inputs_for_test(
        mut self,
        installed: Arc<dyn AdmissionInputsPortV1>,
        composed: bool,
    ) -> Self {
        self.counterfactual.installed = installed;
        self.counterfactual.composed = Arc::new(AtomicBool::new(composed));
        self
    }

    /// This Gateway whose measure observation check takes at most `time`.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) const fn with_measure_time_for_test(mut self, time: Duration) -> Self {
        self.counterfactual.measure_time = time;
        self
    }

    /// This Gateway with a Local erasure composition, as the startup rebuild
    /// records it, for a test that runs no rebuild.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) fn with_composed_for_test(self) -> Self {
        self.counterfactual.composed.store(true, Ordering::SeqCst);
        self
    }

    /// The one set of counterfactual Timelines, which the Fork listener reads.
    pub(crate) fn counterfactual_timelines(&self) -> Arc<RwLock<CounterfactualTimelinesV1>> {
        Arc::clone(&self.counterfactual.timelines)
    }
}

/// Why the startup rebuild refused the process.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum CounterfactualStartErrorV1 {
    /// The store executor did not run the rebuild.
    #[error("the store did not run the counterfactual rebuild")]
    Store,
    /// The host requests Timeline did not read.
    #[error("the counterfactual requests Timeline did not read: {0:?}")]
    Requests(RequestsErrorV1),
    /// A Fork admission receipt lookup or the key rows failed to read.
    #[error("a Fork admission receipt did not read: {0:?}")]
    Lookup(ErasureHostErrorV1),
    /// A read of an open claim was refused at the closed-composition end.
    #[error("an open counterfactual claim did not read")]
    Unread,
}

fn claim_events(events: &[Event]) -> impl Iterator<Item = &Event> {
    events
        .iter()
        .filter(|event| event.event_type.as_str() == REQUEST_EVENT_TYPE)
}

/// The members of a claim that wrote a result; none when the results do not
/// read, so that every member counts until the worker has judged the claim.
fn ended_members(host: &mut ErasureExecutionHostV1, claim: ClaimRefV1<'_>) -> Vec<u8> {
    read_member_results(host, claim)
        .map(|results| results.iter().map(|result| result.member).collect())
        .unwrap_or_default()
}

fn restore_quota(
    host: &mut ErasureExecutionHostV1,
    quota: &mut CounterfactualQuotaV1,
    classified: &HostClassificationV1,
    events: &[Event],
) {
    let mut written = Vec::new();
    let Ok(()) = classified.restore(quota, |claim_event_id, record| {
        let claim = claim_events(events).find(|event| event.id.inner() == claim_event_id);
        let ended = claim.map(|event| {
            let claim = ClaimRefV1 {
                claim_event_id,
                entity: event.entity,
                record,
            };
            if has_ensemble_result(host, claim) {
                written.push(claim_event_id);
            }
            ended_members(host, claim)
        });
        Ok::<_, Infallible>(ended.unwrap_or_default())
    });
    for claim_event_id in written {
        quota.result_written(claim_event_id);
    }
}

/// Whether the claim wrote its Ensemble result; not when it does not read, so
/// that its room stays reserved until the worker has judged the claim.
fn has_ensemble_result(host: &mut ErasureExecutionHostV1, claim: ClaimRefV1<'_>) -> bool {
    matches!(read_ensemble_result_record(host, claim), Ok(Some(_)))
}

fn restore_claims(
    host: &mut ErasureExecutionHostV1,
    state: &CounterfactualStateV1,
    actors: &[EntityId],
    events: &[Event],
) -> Result<Vec<OpenClaimV1>, CounterfactualStartErrorV1> {
    let classified = HostClassificationV1::of(events);
    CounterfactualTimelinesV1::rebuild(classified.rebuild_claims(), |operation| {
        host.command_sender()
            .and_then(|mut commands| commands.fork_admission_child(operation))
    })
    .and_then(|timelines| ResultsRootsV1::of_host(host).map(|roots| (timelines, roots)))
    .map_err(CounterfactualStartErrorV1::Lookup)
    .map(|(mut timelines, roots)| {
        for root in actors.iter().flat_map(|actor| roots.every(*actor)) {
            timelines.insert_root(root);
        }
        restore_quota(
            host,
            &mut state.quota.lock().unwrap_or_else(PoisonError::into_inner),
            &classified,
            events,
        );
        *state
            .timelines
            .write()
            .unwrap_or_else(PoisonError::into_inner) = timelines;
        open_claims(events)
    })
}

/// Rebuild the set and the ledger from the store, as one command, so no client
/// can name a counterfactual Timeline the set lacks. Returns the open claims.
async fn rebuild(gateway: &Gateway) -> Result<Vec<OpenClaimV1>, CounterfactualStartErrorV1> {
    let state = gateway.counterfactual.clone();
    let authorization = gateway.authorization.as_deref();
    let actors = authorization
        .map(GatewayAuthorization::granted_actors)
        .unwrap_or_default();
    let command = move |host: &mut ErasureExecutionHostV1| {
        scan_requests(host)
            .map_err(CounterfactualStartErrorV1::Requests)
            .and_then(|scan| restore_claims(host, &state, &actors, &scan.events))
    };
    let ran = gateway.store.run_on_host(command).await;
    ran.ok()
        .flatten()
        .unwrap_or(Err(CounterfactualStartErrorV1::Store))
}

/// The wait before the `repeats`-th repeat: 1 s, doubling to 300 s.
fn repeat_delay(repeats: u32) -> Duration {
    let doubled = 1_u64 << repeats.saturating_sub(1).min(9);
    Duration::from_secs(doubled).min(LONGEST_REPEAT_DELAY)
}

/// The production wait between the repeats of one claim's run.
struct DoublingBackoffV1;

impl BackoffV1 for DoublingBackoffV1 {
    async fn pause(&mut self, repeats: u32) {
        tokio::time::sleep(repeat_delay(repeats)).await;
    }
}

/// One claim of the host requests Timeline that has no marker.
enum OpenClaimV1 {
    Counterfactual(Arc<StoredClaimV1>),
    Corrupt(Ulid),
    Replay(Ulid, Vec<u8>),
}

fn open_claim(claim: ClassifiedClaimV1, event: &Event) -> OpenClaimV1 {
    let claim_event_id = claim.claim_event_id;
    match claim.claim {
        HostClaimV1::Readable(record) => OpenClaimV1::Counterfactual(Arc::new(StoredClaimV1 {
            claim_event_id,
            entity: event.entity,
            record: *record,
        })),
        HostClaimV1::Corrupt => OpenClaimV1::Corrupt(claim_event_id),
        HostClaimV1::Replay(_) => {
            OpenClaimV1::Replay(claim_event_id, event.payload.as_slice().to_vec())
        }
    }
}

fn open_claims(events: &[Event]) -> Vec<OpenClaimV1> {
    HostClassificationV1::of(events)
        .claims
        .into_iter()
        .zip(claim_events(events))
        .filter(|(claim, _)| claim.marker.is_none())
        .map(|(claim, event)| open_claim(claim, event))
        .collect()
}

/// Whether `claim` is left to the spawned worker: a Replay is not ended at
/// startup.
const fn ends_at_startup(claim: &OpenClaimV1) -> bool {
    !matches!(claim, OpenClaimV1::Replay(..))
}

/// How one pass over the open claims ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PassV1 {
    /// No claim waits for a repeat.
    Settled,
    /// A claim waits for a repeat.
    Pending,
    /// The worker must write nothing more.
    Stopped,
}

/// How the pass stands after one more claim ended as `outcome`.
fn after(outcome: ClaimOutcomeV1, stale: &GatewayModeStaleSignalV1, pass: PassV1) -> PassV1 {
    match outcome {
        ClaimOutcomeV1::Marked | ClaimOutcomeV1::Waiting | ClaimOutcomeV1::Unhandled => pass,
        ClaimOutcomeV1::Unread | ClaimOutcomeV1::Unwritten => PassV1::Pending,
        ClaimOutcomeV1::StaleStopped => {
            stale.fire();
            PassV1::Stopped
        }
        ClaimOutcomeV1::PoisonedStopped => PassV1::Stopped,
    }
}

/// What the worker loop repeats.
trait PassesV1: Send {
    fn pass(&mut self) -> impl Future<Output = PassV1> + Send;
}

/// Run passes until one stops the worker. A wake starts the next, and while a
/// claim is unsettled so does a doubling delay.
async fn drive(mut passes: impl PassesV1, wake: Arc<Notify>) {
    // Only a delay that ran out lengthens the next one: wakes do not.
    let mut expired = 0;
    loop {
        let answer = passes.pass().await;
        match answer {
            PassV1::Settled => {
                expired = 0;
                wake.notified().await;
            }
            PassV1::Pending => {
                let delay = repeat_delay(expired + 1);
                let woken = tokio::time::timeout(delay, wake.notified()).await;
                expired += u32::from(woken.is_err());
            }
            PassV1::Stopped => break,
        }
    }
}

struct WorkerV1 {
    gateway: Gateway,
    /// Whether a Local erasure composition runs, so members can run.
    local: bool,
    stale: Arc<GatewayModeStaleSignalV1>,
    setup: Arc<MemberRunSetupV1>,
    dispatcher: ClaimDispatcherV1<GatewayReplayHandlerV1>,
    backoff: DoublingBackoffV1,
}

impl WorkerV1 {
    fn new(gateway: &Gateway, local: bool, stale: Arc<GatewayModeStaleSignalV1>) -> Self {
        let setup = gateway.counterfactual.member_setup(SUFFIX_TICK_BUDGET);
        Self {
            gateway: gateway.clone(),
            local,
            stale,
            setup: Arc::new(setup),
            dispatcher: ClaimDispatcherV1::new(Some(GatewayReplayHandlerV1::new(gateway))),
            backoff: DoublingBackoffV1,
        }
    }

    async fn run_claim(&mut self, claim: OpenClaimV1) -> ClaimOutcomeV1 {
        match claim {
            OpenClaimV1::Counterfactual(claim) => self.run_members(claim).await,
            OpenClaimV1::Corrupt(claim_event_id) => {
                self.end_unrun(HostWorkV1::Corrupt { claim_event_id }).await
            }
            OpenClaimV1::Replay(claim_event_id, payload) => {
                let work = HostWorkV1::Replay {
                    claim_event_id,
                    payload: &payload,
                };
                self.end_unrun(work).await
            }
        }
    }

    /// End every open claim of a closed composition before anything is served.
    /// A claim whose records are not written stays for the worker's repeats.
    async fn end_at_startup(
        &mut self,
        claims: Vec<OpenClaimV1>,
    ) -> Result<(), CounterfactualStartErrorV1> {
        let mut claims = claims.into_iter();
        let mut pass = PassV1::Settled;
        while let Some(claim) = claims.next().filter(|_| pass != PassV1::Stopped) {
            let outcome = self.run_claim(claim).await;
            if outcome == ClaimOutcomeV1::Unread {
                return Err(CounterfactualStartErrorV1::Unread);
            }
            pass = after(outcome, &self.stale, pass);
        }
        Ok(())
    }

    /// Run the open claims in order until one stops the worker.
    async fn run_claims(&mut self, claims: Vec<OpenClaimV1>) -> PassV1 {
        let mut claims = claims.into_iter();
        let mut pass = PassV1::Settled;
        while let Some(claim) = claims.next().filter(|_| pass != PassV1::Stopped) {
            let outcome = self.run_claim(claim).await;
            pass = after(outcome, &self.stale, pass);
        }
        pass
    }

    /// Work on a claim that has no member to read or run.
    async fn end_unrun(&mut self, work: HostWorkV1<'_>) -> ClaimOutcomeV1 {
        let mut ports = GatewayClaimStoreV1::corrupt(&self.gateway);
        let outcome = self
            .dispatcher
            .end_closed(work, &mut ports, &mut self.backoff)
            .await;
        drop(ports);
        outcome
    }

    /// Run a claim's members, or without a Local erasure composition end them
    /// on what the store holds.
    async fn run_members(&mut self, claim: Arc<StoredClaimV1>) -> ClaimOutcomeV1 {
        let work = HostWorkV1::Counterfactual {
            claim_event_id: claim.claim_event_id,
            members: claim.record.member_count,
        };
        if self.local {
            let setup = Arc::clone(&self.setup);
            let mut ports =
                GatewayClaimRunV1::new(&self.gateway, claim, ParentCheckV1::Skip, setup);
            let outcome = self
                .dispatcher
                .run(work, &mut ports, &mut self.backoff)
                .await;
            drop(ports);
            outcome
        } else {
            let mut ports = GatewayClaimStoreV1::new(&self.gateway, claim, ParentCheckV1::Read);
            let outcome = self
                .dispatcher
                .end_closed(work, &mut ports, &mut self.backoff)
                .await;
            drop(ports);
            outcome
        }
    }
}

impl PassesV1 for WorkerV1 {
    async fn pass(&mut self) -> PassV1 {
        let pass = self.gated_pass().await;
        let state = task_state(pass);
        self.gateway
            .telemetry
            .task(TaskV1::CounterfactualWorker, state, 0);
        pass
    }
}

/// The worker's state after `pass`.
const fn task_state(pass: PassV1) -> TaskStateV1 {
    match pass {
        PassV1::Settled => TaskStateV1::Ok,
        PassV1::Pending => TaskStateV1::Deferred,
        PassV1::Stopped => TaskStateV1::Stopped,
    }
}

impl WorkerV1 {
    /// Run the open claims, unless an erasure has to be repeated: then read no
    /// claim and write nothing until the last repeat's end wakes the worker.
    ///
    /// The gate can open but never close, so one check per pass is enough.
    async fn gated_pass(&mut self) -> PassV1 {
        if self.gateway.repeat_gate().closed() {
            return PassV1::Settled;
        }
        self.claims_pass().await
    }

    /// Run every open claim the requests Timeline holds.
    async fn claims_pass(&mut self) -> PassV1 {
        if !self.gateway.store.is_ready() {
            return PassV1::Stopped;
        }
        let command = |host: &mut ErasureExecutionHostV1| {
            scan_requests(host)
                .map(|scan| open_claims(&scan.events))
                .map_err(marker_refusal)
        };
        let ran = self.gateway.store.run_on_host(command).await;
        let scanned = ran.ok().flatten().unwrap_or(Err(WriteRefusalV1::Refused));
        match scanned {
            Ok(claims) => self.run_claims(claims).await,
            Err(WriteRefusalV1::Stale) => {
                after(ClaimOutcomeV1::StaleStopped, &self.stale, PassV1::Settled)
            }
            Err(WriteRefusalV1::Erased | WriteRefusalV1::Refused) => PassV1::Pending,
        }
    }
}

/// The running counterfactual worker.
pub struct CounterfactualWorkerTaskV1 {
    task: JoinHandle<()>,
    telemetry: TelemetryV1,
}

impl CounterfactualWorkerTaskV1 {
    /// Stop the worker before the executor drains, and log whether it had
    /// panicked. A store command already running ends on its own.
    pub async fn stop(self) {
        self.task.abort();
        let ended = self.task.await;
        self.telemetry
            .task_ended(TaskV1::CounterfactualWorker, &ended);
    }
}

/// A rebuilt counterfactual state whose worker has not started.
///
/// Starting it takes the running Local erasure driver, which binds the
/// erasure-repeat gate, so the worker never runs before the gate exists.
#[must_use]
pub struct RebuiltCounterfactualV1 {
    worker: WorkerV1,
}

impl RebuiltCounterfactualV1 {
    /// Spawn the worker behind the repeat gate that `_driver` bound.
    #[must_use]
    pub fn spawn(self, _driver: &LocalErasureDriverTaskV1) -> CounterfactualWorkerTaskV1 {
        self.spawn_unordered()
    }

    fn spawn_unordered(self) -> CounterfactualWorkerTaskV1 {
        let wake = self.worker.gateway.counterfactual.wake_signal();
        let telemetry = self.worker.gateway.telemetry.clone();
        CounterfactualWorkerTaskV1 {
            task: tokio::spawn(drive(self.worker, wake)),
            telemetry,
        }
    }
}

/// Rebuild the counterfactual state of `gateway` and prepare its worker.
///
/// A serve path awaits this before it serves. `erasure` says whether members
/// can run; when they cannot, every open claim ends here. A stale write of the
/// worker stops the process through `mode`.
///
/// # Errors
/// A [`CounterfactualStartErrorV1`] when the state cannot be rebuilt.
pub async fn rebuild_counterfactual_state(
    gateway: &Gateway,
    erasure: &LocalErasureStartV1,
    mode: &GatewayModeBindingV1,
) -> Result<RebuiltCounterfactualV1, CounterfactualStartErrorV1> {
    let local = erasure.sweep().is_some();
    prepare(gateway, local, mode.stale_signal()).await
}

/// [`rebuild_counterfactual_state`] with its two inputs already read.
async fn prepare(
    gateway: &Gateway,
    local: bool,
    stale: Arc<GatewayModeStaleSignalV1>,
) -> Result<RebuiltCounterfactualV1, CounterfactualStartErrorV1> {
    gateway
        .counterfactual
        .composed
        .store(local, Ordering::SeqCst);
    let claims = rebuild(gateway).await?;
    let mut worker = WorkerV1::new(gateway, local, stale);
    if !local {
        worker
            .end_at_startup(claims.into_iter().filter(ends_at_startup).collect())
            .await?;
    }
    Ok(RebuiltCounterfactualV1 { worker })
}

/// Rebuild and spawn at once, for a test that runs no Local erasure driver.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) async fn start(
    gateway: &Gateway,
    local: bool,
    stale: Arc<GatewayModeStaleSignalV1>,
) -> Result<CounterfactualWorkerTaskV1, CounterfactualStartErrorV1> {
    let prepared = prepare(gateway, local, stale).await;
    prepared.map(RebuiltCounterfactualV1::spawn_unordered)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
