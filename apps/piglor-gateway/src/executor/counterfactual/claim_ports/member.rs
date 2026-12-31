//! The production guarded steps of one member's run.
//!
//! Each step brings the authority current, takes the shared authority commit
//! fence, checks both claimed consents and the room's participants, runs one
//! store command and releases the fence. The guard moves into that command, so
//! a dropped step cannot release the fence while the command runs. Only the dry
//! run holds no fence.

use std::num::NonZeroU64;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, MutexGuard, PoisonError, RwLock,
};

use pos_core::{
    ArtifactStateV1, CounterfactualGenerationReceiptV1, EntityId, ForkGenerationV1,
    ReplayClaimEvaluationV1, TimelineId,
};
use pos_runtime::counterfactual::coordinator::CounterfactualPendingCommitV1;
use pos_runtime::counterfactual::host_ports::{fork_ancestry_over, CounterfactualHostPortsV1};
use pos_runtime::counterfactual::suffix::CounterfactualSuffixKeptV1;
use pos_runtime::{
    ErasureExecutionHostV1, OpenedDataHoldV1, PluginComposition, PluginRegistry,
    RoomParticipantKindV1, RoomParticipantV1, TimelineHistorySegment,
};
use ulid::Ulid;

use super::StoredClaimV1;
use crate::executor::counterfactual::{
    admission::InstalledAdmissionV1,
    claim_consents::{ClaimRoomV1, MemberGuardV1, RoomParticipantsV1},
    claim_records::ClaimRefV1,
    claim_run::WriteRefusalV1,
    member_fork::{
        fork_member, host_poisoned, member_input_erased, resume_fork, ForkedMemberV1,
        PreForkInputsV1,
    },
    member_run::{
        AdmittedV1, ForkRefusalV1, GuardFailureV1, GuardedReadV1, MemberPortsV1,
        RecordedGraphCheckV1, ResumeStepRefusalV1, SuffixOutcomeV1,
    },
    member_steps::{
        lend, snapshot::DryRunSnapshotV1, AdmittedMemberV1, MemberHostInputsV1, MemberStepsV1,
    },
    plan_rebuild::{reload_receipt, ResumeRefusalV1},
    records::ClaimRecordV1,
    replay_claim::parent_history_evaluation,
    run::{
        read_prefix, DeclaredGenerationV1, FailureAnswerV1, FailureCodeV1, ForkConsentGateV1,
        RecordedGraphProgressV1, StepFailureV1, PREFIX_READ_BOUNDS,
    },
    timelines::CounterfactualTimelinesV1,
    worker::stale_pin,
};
use crate::executor::scenario_room::recorded_room;
use crate::Gateway;

const INTERNAL_ANSWER: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
};
const INTERNAL: StepFailureV1 = StepFailureV1::Terminal(INTERNAL_ANSWER);
/// What is not installed is not the profile the claim was committed under.
const NOT_INSTALLED: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::IncompatibleProfile,
    retryable: false,
};
const REFUSED_HISTORY: StepFailureV1 = StepFailureV1::Terminal(FailureAnswerV1::Code {
    code: FailureCodeV1::CounterfactualIncomplete,
    retryable: false,
});

/// The registry of one Fork run and the composition it is compared with.
pub struct ForkRegistryV1 {
    /// The composition of the installed registry.
    pub installed: PluginComposition,
    /// A new registry built for the Fork.
    pub registry: PluginRegistry,
}

/// Builds the registry of one Fork run.
pub trait ForkRegistryPortV1: Send + Sync {
    /// A new registry for a Fork of `claim` over the room's `participants`, or
    /// `None` when none is installed.
    fn fork_registry(
        &self,
        claim: ClaimRefV1<'_>,
        participants: &[RoomParticipantV1],
    ) -> Option<ForkRegistryV1>;
}

/// What the host supplies for one member.
#[derive(Debug)]
pub struct MemberInputsV1 {
    /// What the host binds for the member's plan.
    pub admission: InstalledAdmissionV1,
    /// What its steps run under.
    pub host: MemberHostInputsV1,
}

/// Supplies the host inputs of a member.
pub trait MemberInputsPortV1: Send + Sync {
    /// The inputs of member `member`, or `None` when none are installed.
    ///
    /// It is read before the step takes the fence, and it may read the trust
    /// state store, so it must not run on the async runtime.
    fn member_inputs(&self, claim: ClaimRefV1<'_>, member: u8) -> Option<MemberInputsV1>;
}

/// The ports of a build that installs neither a registry nor host inputs.
#[derive(Clone, Copy, Debug, Default)]
pub struct UninstalledMemberPortsV1;

impl ForkRegistryPortV1 for UninstalledMemberPortsV1 {
    fn fork_registry(&self, _: ClaimRefV1<'_>, _: &[RoomParticipantV1]) -> Option<ForkRegistryV1> {
        None
    }
}

impl MemberInputsPortV1 for UninstalledMemberPortsV1 {
    fn member_inputs(&self, _: ClaimRefV1<'_>, _: u8) -> Option<MemberInputsV1> {
        None
    }
}

/// What the members of every claim run under.
pub struct MemberRunSetupV1 {
    /// Builds each Fork's registry.
    pub registries: Arc<dyn ForkRegistryPortV1>,
    /// Supplies each member's host inputs.
    pub inputs: Arc<dyn MemberInputsPortV1>,
    /// The Gateway's counterfactual Timelines, which gain each member's Fork.
    pub timelines: Arc<RwLock<CounterfactualTimelinesV1>>,
    /// The most Ticks one suffix step commits.
    pub tick_budget: NonZeroU64,
}

/// What the suffix steps of one member go on from.
#[derive(Default)]
struct SuffixFromV1 {
    /// The receipt of the admission.
    receipt: Option<CounterfactualGenerationReceiptV1>,
    /// What the last step rebuilt, with its opened Events.
    kept: CounterfactualSuffixKeptV1,
}

/// What one member keeps between its steps once its Fork is open.
struct LiveMemberV1 {
    forked: ForkedMemberV1,
    inputs: MemberHostInputsV1,
    replay_claim: ReplayClaimEvaluationV1,
    registry: PluginRegistry,
    gate: Arc<ForkConsentGateV1>,
    suffix: SuffixFromV1,
    /// The Timeline of the claim's room.
    room: TimelineId,
    /// Held while the member's opened data is in memory.
    _holds: [OpenedDataHoldV1; 3],
}

/// The value of `slot`; a poisoned lock still holds it.
fn locked<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Abandons a blocking step once the future that awaits it is gone.
#[derive(Default)]
struct AbandonOnDrop(Arc<AtomicBool>);

impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A step whose room did not read writes nothing; a stale mode binding stops
/// the process.
const fn room_refused(refusal: WriteRefusalV1) -> GuardFailureV1 {
    match refusal {
        WriteRefusalV1::Stale => GuardFailureV1::Step(StepFailureV1::StaleStop),
        WriteRefusalV1::Erased | WriteRefusalV1::Refused => GuardFailureV1::StalePin,
    }
}

/// The participants a Fork's area Drivers may draft about beside the acting
/// entity: every one that is not a persona.
fn non_personas(participants: &[RoomParticipantV1]) -> impl Iterator<Item = EntityId> + '_ {
    participants
        .iter()
        .filter(|participant| participant.kind != RoomParticipantKindV1::Persona)
        .map(|participant| participant.entity_id)
}

/// The participants of a room that read; none of one that did not.
fn listed(room: &RoomParticipantsV1) -> &[RoomParticipantV1] {
    match room {
        RoomParticipantsV1::Listed(participants) => participants,
        RoomParticipantsV1::Unavailable => &[],
    }
}

/// `failure`, or once the run was told to stop, that its input may be gone.
fn stopped_or(stop: &AtomicBool, failure: StepFailureV1) -> StepFailureV1 {
    if stop.load(Ordering::SeqCst) {
        StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased)
    } else {
        failure
    }
}

/// Restore the Drivers over the parent prefix of the Fork.
fn restore_over(
    ports: &dyn CounterfactualHostPortsV1,
    forked: &ForkedMemberV1,
    registry: &mut PluginRegistry,
) -> Result<(), StepFailureV1> {
    read_prefix(ports, &forked.rebuilt.plan, PREFIX_READ_BOUNDS)
        .and_then(|events| {
            fork_ancestry_over(ports, forked.timeline_id)
                .map_err(StepFailureV1::from)
                .map(|ancestry| (events, ancestry))
        })
        .and_then(|(events, ancestry)| {
            let segments: Vec<TimelineHistorySegment> = ancestry
                .iter()
                .rev()
                .filter_map(|meta| meta.fork_point)
                .map(|(timeline, through)| TimelineHistorySegment::new(timeline, through))
                .collect();
            registry
                .restore_driver_state(&segments, &events)
                .or(Err(REFUSED_HISTORY))
        })
}

/// Bind the consent gate to `registry` and restore it over the parent prefix.
///
/// `parent` says whether this step read the parent cut digest. A member that
/// committed a generation did not, and is never admitted again. An erasure of
/// the parent, the Fork or the room sets `stop` while the member is live.
fn open_live(
    host: &mut ErasureExecutionHostV1,
    record: &ClaimRecordV1,
    (forked, parent): (ForkedMemberV1, ArtifactStateV1),
    registry: PluginRegistry,
    inputs: MemberHostInputsV1,
    stop: &Arc<AtomicBool>,
) -> Result<LiveMemberV1, GuardFailureV1> {
    let actor = EntityId::from_ulid(record.actor_entity_id);
    let participants = &forked.rebuilt.participants;
    let gate = Arc::new(ForkConsentGateV1::new(actor, non_personas(participants)));
    let mut registry = registry.with_consent_gate(Arc::<ForkConsentGateV1>::clone(&gate));
    let fork = forked.timeline_id;
    let parent_timeline = TimelineId::from_ulid(record.parent_cut.timeline_id);
    // The room's maker may be another entity than the one that acts.
    let room_id = EntityId::from_ulid(record.scenario_room.room_id);
    let room = recorded_room(host, room_id).ok().flatten();
    room.ok_or(GuardFailureV1::Step(INTERNAL)).and_then(|room| {
        let holds =
            [fork, parent_timeline, room].map(|held| host.hold_opened_data(held, Arc::clone(stop)));
        parent_history_evaluation(forked.rebuilt.plan.parent_cut_digest, parent)
            .or(Err(GuardFailureV1::Step(INTERNAL)))
            .and_then(|replay_claim| {
                lend(host, fork, |ports| {
                    restore_over(ports, &forked, &mut registry)
                })
                .map(|()| LiveMemberV1 {
                    forked,
                    inputs,
                    replay_claim,
                    registry,
                    gate,
                    suffix: SuffixFromV1::default(),
                    room,
                    _holds: holds,
                })
            })
    })
}

/// The most calls of the final graph check one member makes in a test, so a
/// check that never finishes fails the test instead of looping.
#[cfg(test)]
const MAX_TEST_CHECK_CALLS: usize = 4_096;

/// Keep the receipt of an admission for the suffix steps.
fn keep(
    slot: &mut Option<CounterfactualGenerationReceiptV1>,
    admitted: Result<AdmittedMemberV1, GuardFailureV1>,
) -> Result<AdmittedV1, GuardFailureV1> {
    admitted.map(|admitted| {
        *slot = Some(admitted.receipt);
        admitted.admitted
    })
}

/// The guarded steps of one member of a claim.
pub struct GatewayMemberPortsV1<'a> {
    gateway: &'a Gateway,
    claim: Arc<StoredClaimV1>,
    member: u8,
    committed: Option<ForkGenerationV1>,
    child: Arc<Mutex<Option<TimelineId>>>,
    room: ClaimRoomV1,
    setup: Arc<MemberRunSetupV1>,
    live: Arc<Mutex<Option<LiveMemberV1>>>,
    graph: Arc<Mutex<RecordedGraphProgressV1>>,
    /// Set when an erasure waits for the member's opened data.
    stop: Arc<AtomicBool>,
    /// The calls of the final graph check so far.
    #[cfg(test)]
    checks: usize,
}

impl<'a> GatewayMemberPortsV1<'a> {
    /// The ports of member `member` of `claim`.
    ///
    /// `committed` is the generation the member committed before, which
    /// [`MemberPortsV1::rebuild_step`] needs, `child` is its Fork Timeline
    /// when nothing is committed, and `room` holds the claim's participants
    /// once read.
    #[must_use]
    pub fn new(
        gateway: &'a Gateway,
        claim: Arc<StoredClaimV1>,
        member: u8,
        committed: Option<ForkGenerationV1>,
        child: Option<TimelineId>,
        room: ClaimRoomV1,
        setup: Arc<MemberRunSetupV1>,
    ) -> Self {
        Self {
            gateway,
            claim,
            member,
            committed,
            child: Arc::new(Mutex::new(committed.map(|at| at.fork).or(child))),
            room,
            setup,
            live: Arc::default(),
            graph: Arc::default(),
            stop: Arc::default(),
            #[cfg(test)]
            checks: 0,
        }
    }

    /// Read at most `rows` rows of the recorded graph in one call.
    #[cfg(test)]
    pub(crate) fn read_graph_in(&self, rows: usize) {
        locked(&self.graph).step_rows = rows;
    }

    /// Count one call of the final graph check.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    const fn count_check(&mut self) {
        self.checks += 1;
        assert!(
            self.checks <= MAX_TEST_CHECK_CALLS,
            "the final graph check did not finish"
        );
    }

    /// The inputs a Fork is opened with, read on a blocking thread.
    ///
    /// Answers [`NOT_INSTALLED`] when nothing is installed for them, and an
    /// internal failure when the read did not finish.
    async fn inputs(&self) -> Result<MemberInputsV1, FailureAnswerV1> {
        let setup = Arc::clone(&self.setup);
        let claim = Arc::clone(&self.claim);
        let member = self.member;
        let read = tokio::task::spawn_blocking(move || {
            setup.inputs.member_inputs(claim.claim_ref(), member)
        });
        read.await
            .map_or(Err(INTERNAL_ANSWER), |found| found.ok_or(NOT_INSTALLED))
    }

    /// Read the room unless the claim has, then take the fence and check.
    async fn checked_guard(&self) -> Result<(MemberGuardV1, &RoomParticipantsV1), GuardFailureV1> {
        let record = &self.claim.record;
        match self.room.participants(self.gateway, record).await {
            Ok(room) => {
                let guarded = self.gateway.guard_member_step(record, room).await;
                guarded.map(|guard| (guard, room))
            }
            Err(refusal) => Err(room_refused(refusal)),
        }
    }

    /// Take the fence of one step; the consent gate follows what its check
    /// read.
    async fn guard(&self) -> Result<(MemberGuardV1, &RoomParticipantsV1), GuardFailureV1> {
        let guarded = self.checked_guard().await;
        let standing = guarded.is_ok();
        locked(&self.live)
            .iter()
            .for_each(|live| live.gate.set_standing(standing));
        guarded
    }

    /// Take the fence of one step and build the registry of a Fork over the
    /// room its check read.
    async fn guarded_registry<E: Send>(
        &self,
        absent: E,
        guarded: fn(GuardFailureV1) -> E,
    ) -> Result<(MemberGuardV1, ForkRegistryV1), E> {
        let (guard, room) = self.guard().await.map_err(guarded)?;
        let registries = &self.setup.registries;
        let registry = registries.fork_registry(self.claim.claim_ref(), listed(room));
        Ok((guard, registry.ok_or(absent)?))
    }

    /// Open the member's Fork with `create` in one guarded step.
    async fn open<E: Send + 'static>(
        &self,
        (inputs, parent): (MemberInputsV1, ArtifactStateV1),
        absent: E,
        guarded: fn(GuardFailureV1) -> E,
        create: impl FnOnce(
                &mut ErasureExecutionHostV1,
                &RwLock<CounterfactualTimelinesV1>,
                ClaimRefV1<'_>,
                u8,
                PreForkInputsV1,
            ) -> Result<ForkedMemberV1, E>
            + Send
            + 'static,
    ) -> Result<Ulid, E> {
        let (guard, registry) = self.guarded_registry(absent, guarded).await?;
        let claim = Arc::clone(&self.claim);
        let setup = Arc::clone(&self.setup);
        let live = Arc::clone(&self.live);
        let child = Arc::clone(&self.child);
        let stop = Arc::clone(&self.stop);
        let member = self.member;
        let ran = self
            .gateway
            .store
            .run_on_host(move |host| {
                let built = registry.registry.composition();
                let pre_fork = PreForkInputsV1 {
                    admission: inputs.admission,
                    installed: registry.installed,
                    models_admitted: built.models_admitted_by(&inputs.host.execution_profile),
                    built,
                };
                let created = create(host, &setup.timelines, claim.claim_ref(), member, pre_fork)
                    .inspect(|forked| *locked(&child) = Some(forked.timeline_id));
                let opened = created.and_then(|forked| {
                    let (built, host_inputs) = (registry.registry, inputs.host);
                    let forked = (forked, parent);
                    open_live(host, &claim.record, forked, built, host_inputs, &stop)
                        .map_err(guarded)
                });
                drop(guard);
                opened.map(|opened| {
                    let child = opened.forked.timeline_id.inner();
                    *locked(&live) = Some(opened);
                    child
                })
            })
            .await;
        ran.ok()
            .flatten()
            .unwrap_or(Err(guarded(GuardFailureV1::Step(stale_pin()))))
    }

    /// Run one guarded step over the open Fork.
    async fn step<T: Send + 'static>(
        &self,
        command: impl FnOnce(
                &mut ErasureExecutionHostV1,
                &MemberStepsV1<'_>,
                &mut PluginRegistry,
                &mut SuffixFromV1,
                &MemberGuardV1,
            ) -> Result<T, GuardFailureV1>
            + Send
            + 'static,
    ) -> Result<T, GuardFailureV1> {
        let (guard, _) = self.guard().await?;
        let claim = Arc::clone(&self.claim);
        let live = Arc::clone(&self.live);
        let stop = Arc::clone(&self.stop);
        let member = self.member;
        let ran = self
            .gateway
            .store
            .run_on_host(move |host| {
                let answer = locked(&live)
                    .as_mut()
                    .filter(|_| !stop.load(Ordering::SeqCst))
                    .map_or_else(
                        || Err(GuardFailureV1::Step(stopped_or(&stop, INTERNAL))),
                        |live| {
                            let steps = MemberStepsV1 {
                                claim: claim.claim_ref(),
                                member,
                                forked: &live.forked,
                                inputs: &live.inputs,
                                replay_claim: &live.replay_claim,
                            };
                            command(host, &steps, &mut live.registry, &mut live.suffix, &guard)
                        },
                    );
                drop(guard);
                answer
            })
            .await;
        ran.ok()
            .flatten()
            .unwrap_or(Err(GuardFailureV1::Step(stale_pin())))
    }
}

impl MemberPortsV1 for GatewayMemberPortsV1<'_> {
    type Snapshot = Arc<DryRunSnapshotV1>;
    type Declared = Arc<DeclaredGenerationV1>;

    async fn fork_step(&mut self) -> Result<Ulid, ForkRefusalV1> {
        let absent = ForkRefusalV1::Check(NOT_INSTALLED);
        let inputs = self.inputs().await.map_err(ForkRefusalV1::Check)?;
        let opened = (inputs, ArtifactStateV1::Retained);
        self.open(opened, absent, ForkRefusalV1::Guard, fork_member)
            .await
    }

    fn fork_child(&self) -> Option<Ulid> {
        locked(&self.child).map(|child| child.inner())
    }

    fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    async fn host_poisoned(&mut self) -> bool {
        let probed = self.gateway.store.run_on_host(host_poisoned).await;
        probed.ok().flatten().unwrap_or(false)
    }

    async fn input_erased(&mut self) -> bool {
        let claim = Arc::clone(&self.claim);
        let child = *locked(&self.child);
        let probed = self
            .gateway
            .store
            .run_on_host(move |host| member_input_erased(host, claim.claim_ref(), child))
            .await;
        probed.ok().flatten().unwrap_or(false)
    }

    async fn guarded_read(
        &mut self,
        restarted: bool,
    ) -> Result<GuardedReadV1<Self::Snapshot>, GuardFailureV1> {
        let read = self
            .step(move |host, steps, _, _, guard| {
                guard
                    .revocation_epoch()
                    .and_then(|epoch| steps.guarded_read(host, restarted, epoch))
            })
            .await;
        read.map(|read| GuardedReadV1 {
            snapshot: Arc::new(read.snapshot),
            revocation_epoch: read.revocation_epoch,
            generation: read.generation,
        })
    }

    async fn declare(
        &mut self,
        snapshot: &Self::Snapshot,
    ) -> Result<Self::Declared, StepFailureV1> {
        let snapshot = Arc::clone(snapshot);
        let claim = Arc::clone(&self.claim);
        let live = Arc::clone(&self.live);
        let member = self.member;
        let abandon = AbandonOnDrop::default();
        let abandoned = Arc::clone(&abandon.0);
        // The dry run stages no further Tick once an erasure waits for the
        // Fork's data, and holds it until this thread returns.
        let room = locked(&self.live).as_ref().map(|live| live.room);
        let (data, flag) = ([*locked(&self.child), room], Arc::clone(&abandon.0));
        let held = self
            .gateway
            .store
            .run_on_host(move |host| {
                data.map(|held| held.map(|held| host.hold_opened_data(held, Arc::clone(&flag))))
            })
            .await;
        let ran = tokio::task::spawn_blocking(move || {
            let _held = held;
            let mut slot = locked(&live);
            slot.as_mut().map_or(Err(INTERNAL), |live| {
                let steps = MemberStepsV1 {
                    claim: claim.claim_ref(),
                    member,
                    forked: &live.forked,
                    inputs: &live.inputs,
                    replay_claim: &live.replay_claim,
                };
                steps
                    .declare(&snapshot, &mut live.registry, &abandoned)
                    .map(Arc::new)
            })
        })
        .await;
        ran.unwrap_or(Err(INTERNAL))
            .map_err(|failure| stopped_or(&self.stop, failure))
    }

    async fn publish(
        &mut self,
        declared: &Self::Declared,
        read_epoch: u64,
    ) -> Result<(), GuardFailureV1> {
        let declared = Arc::clone(declared);
        self.step(move |host, steps, _, _, guard| {
            guard
                .revocation_epoch()
                .and_then(|epoch| steps.publish(host, &declared, read_epoch, epoch))
        })
        .await
    }

    async fn admit(
        &mut self,
        declared: &Self::Declared,
        read_epoch: u64,
    ) -> Result<AdmittedV1, GuardFailureV1> {
        let declared = Arc::clone(declared);
        self.step(move |host, steps, registry, suffix, guard| {
            let admitted = guard
                .revocation_epoch()
                .and_then(|epoch| steps.admit(host, registry, &declared, read_epoch, epoch));
            keep(&mut suffix.receipt, admitted)
        })
        .await
    }

    async fn resolve_pending(
        &mut self,
        pending: CounterfactualPendingCommitV1,
    ) -> Result<AdmittedV1, GuardFailureV1> {
        self.step(move |host, steps, _, suffix, _| {
            keep(&mut suffix.receipt, steps.resolve_pending(host, pending))
        })
        .await
    }

    async fn rebuild_step(&mut self) -> Result<(), ResumeStepRefusalV1> {
        let absent = ResumeStepRefusalV1::Read(ResumeRefusalV1::Member(NOT_INSTALLED));
        let inputs = self
            .inputs()
            .await
            .map_err(|answer| ResumeStepRefusalV1::Read(ResumeRefusalV1::Member(answer)))?;
        let at = self
            .committed
            .ok_or(ResumeStepRefusalV1::Read(ResumeRefusalV1::Member(
                INTERNAL_ANSWER,
            )))?;
        self.open(
            (inputs, ArtifactStateV1::MissingParentCut),
            absent,
            ResumeStepRefusalV1::Guard,
            move |host, timelines, claim, member, inputs| {
                resume_fork(host, timelines, claim, member, at, inputs)
                    .map_err(ResumeStepRefusalV1::Read)
            },
        )
        .await
        .map(drop)
    }

    async fn load_receipt(&mut self, generation: u64) -> Result<(), ResumeStepRefusalV1> {
        let loaded = self
            .step(move |host, steps, _, suffix, _| {
                let at = ForkGenerationV1 {
                    fork: steps.forked.timeline_id,
                    generation,
                };
                let read = reload_receipt(host, steps.claim, at);
                Ok(read.map(|found| suffix.receipt = Some(found)))
            })
            .await;
        loaded
            .map_err(ResumeStepRefusalV1::Guard)
            .and_then(|read| read.map_err(ResumeStepRefusalV1::Read))
    }

    async fn suffix_step(&mut self) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        let tick_budget = self.setup.tick_budget;
        self.step(move |host, steps, registry, suffix, _| {
            let kept = &mut suffix.kept;
            (suffix.receipt)
                .ok_or(GuardFailureV1::Step(INTERNAL))
                .and_then(|receipt| steps.suffix_step(host, registry, receipt, tick_budget, kept))
        })
        .await
    }

    async fn verify_recorded_graph(&mut self) -> Result<RecordedGraphCheckV1, GuardFailureV1> {
        #[cfg(test)]
        self.count_check();
        let graph = Arc::clone(&self.graph);
        self.step(move |host, steps, _, _, _| {
            steps.verify_recorded_graph(host, &mut locked(&graph))
        })
        .await
        .map(|finished| {
            if finished {
                RecordedGraphCheckV1::Verified
            } else {
                RecordedGraphCheckV1::Unfinished
            }
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
