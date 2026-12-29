//! The run of one counterfactual member over ports, with bounded repeats.
//!
//! The ports hide the guarded steps: each port call authenticates, takes the
//! shared fence, checks both claimed consents, runs one step and releases the
//! fence. The run decides only what follows a failure, using the pure answers
//! of the worker module, and returns the member's result record unwritten. A
//! member that already committed a generation is rebuilt without a Fork call
//! and resumed at its suffix. A failed read of that rebuild or of its receipt
//! writes nothing.
//!
//! An erasure that waits for the run's opened data sets the run's stop flag,
//! which ends a pause before a repeat.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pos_conformance::counterfactual::result::CounterfactualResultV1;
use pos_core::{CounterfactualStoreErrorV1, ErasureHostErrorV1, ForkGenerationV1};
use pos_runtime::counterfactual::coordinator::CounterfactualPendingCommitV1;
use ulid::Ulid;

use super::{
    plan_rebuild::ResumeRefusalV1,
    records::{FailureV1, ForkProvenanceV1, MemberResultV1},
    run::{FailureAnswerV1, FailureCodeV1, StepFailureV1},
    worker::{
        answer_failure, complete_result, creation_failure, failed_result, first_generation_free,
        incomplete_result, lending_failure, next_step, resolve_lending_failure, stale_pin,
        AttemptLedgerV1, ClaimEndV1, CommittedGenerationV1, ConsentStopV1, NextStepV1,
        WorkerFailureV1,
    },
};

const INTERNAL: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
};

/// Why a guarded step did not run its work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardFailureV1 {
    /// The step ran and failed.
    Step(StepFailureV1),
    /// A claimed consent was revoked or is no longer found.
    Consent(ConsentStopV1),
    /// The lending of the Fork's store was refused.
    Lending(ErasureHostErrorV1),
    /// The authority could not be brought current.
    StalePin,
    /// The host is poisoned or the consent read authority is fenced: nothing
    /// may be written until an operator restarts the process.
    Held,
}

/// Why the pre-Fork check and Fork Timeline creation did not finish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkRefusalV1 {
    /// The guard refused the step.
    Guard(GuardFailureV1),
    /// The pre-Fork check ended the member with this answer.
    Check(FailureAnswerV1),
    /// The host refused the Fork Timeline.
    Create(ErasureHostErrorV1),
}

/// Why a guarded read step of a resumed member did not finish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeStepRefusalV1 {
    /// The guard refused the step.
    Guard(GuardFailureV1),
    /// A read of the committed member refused it.
    Read(ResumeRefusalV1),
}

/// What one guarded read returns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardedReadV1<S> {
    /// The inputs of the dry run, owned so the run holds no fence.
    pub snapshot: S,
    /// The host revocation epoch the read saw.
    pub revocation_epoch: u64,
    /// The Fork's committed generation, read only by a restarted attempt.
    pub generation: Option<Result<ForkGenerationV1, CounterfactualStoreErrorV1>>,
}

/// The generation an admission committed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedV1 {
    /// The committed Fork generation.
    pub fork_generation: u64,
    /// The provenance of that generation.
    pub provenance: ForkProvenanceV1,
    /// The last Tick the admission committed.
    pub committed_through_tick: u64,
}

/// What one bounded suffix step did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SuffixOutcomeV1 {
    /// The budget ran out before the horizon.
    Paused {
        /// The last Tick committed so far.
        committed_through_tick: u64,
    },
    /// The suffix sealed a `Completed` result.
    Completed(CounterfactualResultV1),
    /// The suffix sealed a result that records a failed Tick.
    Failed {
        /// The step failure of that Tick.
        failure: StepFailureV1,
        /// The sealed result.
        result: CounterfactualResultV1,
    },
}

/// The guarded steps of one member's run.
///
/// An implementation keeps the member's state between calls.
pub trait MemberPortsV1: Send {
    /// The owned inputs of the dry run.
    type Snapshot: Send + Sync;
    /// The declared first generation.
    type Declared: Send + Sync;

    /// Check the rebuilt plan and create the Fork Timeline in one guarded step.
    fn fork_step(&mut self) -> impl Future<Output = Result<Ulid, ForkRefusalV1>> + Send;

    /// The member's Fork Timeline once it exists, whether or not the step that
    /// created it was refused.
    fn fork_child(&self) -> Option<Ulid>;

    /// The flag that tells the run to stop. Ports that hold no opened data
    /// never set it.
    fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::default()
    }

    /// Whether the host's probe read also fails as unavailable.
    fn host_poisoned(&mut self) -> impl Future<Output = bool> + Send;

    /// Whether the member's Fork Timeline or parent is erased.
    fn input_erased(&mut self) -> impl Future<Output = bool> + Send;

    /// Read the dry run's inputs and the host epochs in one guarded step.
    fn guarded_read(
        &mut self,
        restarted: bool,
    ) -> impl Future<Output = Result<GuardedReadV1<Self::Snapshot>, GuardFailureV1>> + Send;

    /// Dry-run the first generation outside any fence.
    fn declare(
        &mut self,
        snapshot: &Self::Snapshot,
    ) -> impl Future<Output = Result<Self::Declared, StepFailureV1>> + Send;

    /// Publish the declared facts after re-reading the epoch against `read_epoch`.
    fn publish(
        &mut self,
        declared: &Self::Declared,
        read_epoch: u64,
    ) -> impl Future<Output = Result<(), GuardFailureV1>> + Send;

    /// Admit the declared generation after re-reading the epoch against `read_epoch`.
    fn admit(
        &mut self,
        declared: &Self::Declared,
        read_epoch: u64,
    ) -> impl Future<Output = Result<AdmittedV1, GuardFailureV1>> + Send;

    /// Resolve an admission whose commit outcome was unknown.
    fn resolve_pending(
        &mut self,
        pending: CounterfactualPendingCommitV1,
    ) -> impl Future<Output = Result<AdmittedV1, GuardFailureV1>> + Send;

    /// Rebuild the committed member's plan in one guarded step, with no Fork
    /// Timeline call.
    fn rebuild_step(&mut self) -> impl Future<Output = Result<(), ResumeStepRefusalV1>> + Send;

    /// Rebuild the receipt of the committed generation in one guarded step.
    fn load_receipt(
        &mut self,
        generation: u64,
    ) -> impl Future<Output = Result<(), ResumeStepRefusalV1>> + Send;

    /// Commit the next bounded batch of Ticks.
    fn suffix_step(
        &mut self,
    ) -> impl Future<Output = Result<SuffixOutcomeV1, GuardFailureV1>> + Send;

    /// Check the recorded dependency graph of the sealed generation, or a
    /// part of it: the run calls again until the check is finished.
    fn verify_recorded_graph(
        &mut self,
    ) -> impl Future<Output = Result<RecordedGraphCheckV1, GuardFailureV1>> + Send;
}

/// How far one call of the recorded graph check got.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordedGraphCheckV1 {
    /// The recorded graph is the published one.
    Verified,
    /// The check isn't finished; the next call goes on with it.
    Unfinished,
}

/// The wait before a repeat.
pub trait BackoffV1: Send {
    /// Wait before the `repeats`-th repeat of the run.
    fn pause(&mut self, repeats: u32) -> impl Future<Output = ()> + Send;
}

/// How a member's run ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemberOutcomeV1 {
    /// The member ended; its result record is not yet written.
    Ended(MemberResultV1),
    /// A claimed consent stopped the run; the current member's result is kept.
    ConsentStopped {
        /// Why the consent stopped the run.
        cause: ConsentStopV1,
        /// The current member's result record.
        result: MemberResultV1,
    },
    /// The run has no result, and writes nothing itself.
    NoResult(NoResultV1),
}

/// Why a member run has no result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoResultV1 {
    /// A read of a committed member kept failing: a later start resumes it.
    Unread,
    /// The claim ends with its host terminal marker only.
    ClaimEnds(ClaimEndV1),
    /// The store's mode binding is stale: stop the process.
    Stale,
    /// The host is poisoned or the consent read authority is fenced: stop
    /// every member.
    Poisoned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Exit {
    End(FailureAnswerV1),
    Consent(ConsentStopV1),
    NoResult(NoResultV1),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flow {
    Restart,
    Resolve(CounterfactualPendingCommitV1),
    Exit(Exit),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decision {
    Again,
    Flow(Flow),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Step(StepFailureV1),
    Unread,
    Exit(Exit),
}

const POISONED: Failure = Failure::Exit(Exit::NoResult(NoResultV1::Poisoned));

const fn ends(answer: FailureAnswerV1) -> Failure {
    Failure::Exit(Exit::End(answer))
}

#[derive(Clone, Copy)]
struct Scope {
    restart: bool,
    resolve: bool,
}

const PLAIN: Scope = Scope {
    restart: false,
    resolve: false,
};
const RESTARTABLE: Scope = Scope {
    restart: true,
    resolve: false,
};
const ADMISSION: Scope = Scope {
    restart: true,
    resolve: true,
};

impl Scope {
    const fn allows(self, step: StepFailureV1) -> bool {
        match step {
            StepFailureV1::Restart { .. } => self.restart,
            StepFailureV1::ResolvePending { .. } => self.resolve,
            _ => true,
        }
    }
}

struct Committed {
    generation: CommittedGenerationV1,
    tick: u64,
    cfr1_digest: Option<[u8; 32]>,
}

type Finished = Result<MemberResultV1, Flow>;

const fn confine(step: StepFailureV1, scope: Scope) -> Failure {
    if scope.allows(step) {
        Failure::Step(step)
    } else {
        ends(INTERNAL)
    }
}

const fn resolution(
    step: StepFailureV1,
    pending: Option<CounterfactualPendingCommitV1>,
) -> StepFailureV1 {
    match (step, pending) {
        (StepFailureV1::Retry { then }, Some(pending)) => {
            StepFailureV1::ResolvePending { pending, then }
        }
        _ => step,
    }
}

fn lending_step(
    error: ErasureHostErrorV1,
    pending: Option<CounterfactualPendingCommitV1>,
) -> StepFailureV1 {
    pending.map_or_else(
        || lending_failure(error),
        |pending| resolve_lending_failure(error, pending),
    )
}

/// The step failure of a refused lending, or else of a stale pin.
fn refused_step(
    failure: GuardFailureV1,
    pending: Option<CounterfactualPendingCommitV1>,
) -> StepFailureV1 {
    match failure {
        GuardFailureV1::Lending(error) => lending_step(error, pending),
        _ => stale_pin(),
    }
}

/// The step failure of a guarded step, or the end it puts the member to.
fn guard_step(
    failure: GuardFailureV1,
    pending: Option<CounterfactualPendingCommitV1>,
) -> Result<StepFailureV1, Failure> {
    match failure {
        GuardFailureV1::Consent(cause) => Err(Failure::Exit(Exit::Consent(cause))),
        GuardFailureV1::Held => Err(POISONED),
        GuardFailureV1::Step(step) => Ok(step),
        refused => Ok(refused_step(refused, pending)),
    }
}

fn guard_failure(
    failure: GuardFailureV1,
    scope: Scope,
    pending: Option<CounterfactualPendingCommitV1>,
) -> Failure {
    match guard_step(failure, pending) {
        Ok(step) => confine(resolution(step, pending), scope),
        Err(ended) => ended,
    }
}

fn plain(failure: GuardFailureV1) -> Failure {
    guard_failure(failure, PLAIN, None)
}

const fn read_failure(refusal: ResumeRefusalV1) -> Failure {
    match refusal {
        ResumeRefusalV1::Member(answer) => ends(answer),
        ResumeRefusalV1::Claim(end) => Failure::Exit(Exit::NoResult(NoResultV1::ClaimEnds(end))),
        ResumeRefusalV1::Unread => Failure::Unread,
        ResumeRefusalV1::Stale => Failure::Step(StepFailureV1::StaleStop),
        ResumeRefusalV1::Held => POISONED,
    }
}

fn resume_step(refusal: ResumeStepRefusalV1) -> Failure {
    match refusal {
        ResumeStepRefusalV1::Guard(failure) => plain(failure),
        ResumeStepRefusalV1::Read(refusal) => read_failure(refusal),
    }
}

fn restartable(failure: GuardFailureV1) -> Failure {
    guard_failure(failure, RESTARTABLE, None)
}

fn admission(failure: GuardFailureV1) -> Failure {
    guard_failure(failure, ADMISSION, None)
}

const fn plain_step(failure: StepFailureV1) -> Failure {
    confine(failure, PLAIN)
}

fn checked<S>(read: GuardedReadV1<S>, restarted: bool) -> Result<GuardedReadV1<S>, GuardFailureV1> {
    match read.generation {
        Some(generation) => first_generation_free(generation).map_err(GuardFailureV1::Step)?,
        None if restarted => return Err(GuardFailureV1::Step(StepFailureV1::Terminal(INTERNAL))),
        None => {}
    }
    Ok(read)
}

struct Ctl<'a, B> {
    backoff: &'a mut B,
    stop: Arc<AtomicBool>,
    ledger: AttemptLedgerV1,
    /// The repeats of failed resume reads, which the steps do not share.
    reads: AttemptLedgerV1,
    repeats: u32,
    attempts: u32,
    claim: Ulid,
    member: u8,
    timeline: Option<Ulid>,
    committed: Option<Committed>,
}

/// How often a pause looks at the run's stop flag.
const STOP_POLL: Duration = Duration::from_millis(100);

/// Wait until `stop` is set.
async fn raised(stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        tokio::time::sleep(STOP_POLL).await;
    }
}

impl<B: BackoffV1> Ctl<'_, B> {
    async fn pause(&mut self, decision: Decision) -> Decision {
        self.repeats += 1;
        tokio::select! {
            () = self.backoff.pause(self.repeats) => {}
            () = raised(&self.stop) => {}
        }
        decision
    }

    async fn decide(&mut self, failure: StepFailureV1) -> Decision {
        match next_step(failure, &mut self.ledger) {
            NextStepV1::RepeatStep => self.pause(Decision::Again).await,
            NextStepV1::NewAttempt => self.pause(Decision::Flow(Flow::Restart)).await,
            NextStepV1::ResolveAgain(pending) => {
                self.pause(Decision::Flow(Flow::Resolve(pending))).await
            }
            NextStepV1::Stop => Decision::Flow(Flow::Exit(Exit::NoResult(NoResultV1::Stale))),
            NextStepV1::End(answer) => Decision::Flow(Flow::Exit(Exit::End(answer))),
        }
    }

    /// Repeat a failed read within the bound, then write nothing.
    async fn read_again(&mut self) -> Decision {
        let retry = StepFailureV1::Retry { then: INTERNAL };
        if next_step(retry, &mut self.reads) == NextStepV1::RepeatStep {
            self.pause(Decision::Again).await
        } else {
            Decision::Flow(Flow::Exit(Exit::NoResult(NoResultV1::Unread)))
        }
    }

    async fn settle(&mut self, failure: Failure) -> Decision {
        match failure {
            Failure::Step(step) => self.decide(step).await,
            Failure::Unread => self.read_again().await,
            Failure::Exit(exit) => Decision::Flow(Flow::Exit(exit)),
        }
    }

    const fn next_attempt(&mut self) -> bool {
        let restarted = self.attempts > 0;
        self.attempts += 1;
        restarted
    }

    fn progress(
        &mut self,
        generation: &CommittedGenerationV1,
        tick: u64,
        cfr1_digest: Option<[u8; 32]>,
    ) {
        self.committed = Some(Committed {
            generation: generation.clone(),
            tick,
            cfr1_digest,
        });
    }

    fn failure_result(&self, failure: FailureV1) -> MemberResultV1 {
        match &self.committed {
            Some(committed) => incomplete_result(
                self.claim,
                self.member,
                &committed.generation,
                committed.tick,
                committed.cfr1_digest,
                failure,
            ),
            None => failed_result(self.claim, self.member, self.timeline, failure),
        }
    }
}

type StepFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Failure>> + Send + 'a>>;

fn boxed<'a, T>(step: impl Future<Output = Result<T, Failure>> + Send + 'a) -> StepFuture<'a, T> {
    Box::pin(step)
}

async fn repeat<P: Send, C: Sync, T, B: BackoffV1>(
    ports: &mut P,
    context: &C,
    ctl: &mut Ctl<'_, B>,
    mut call: impl for<'a> FnMut(&'a mut P, &'a C) -> StepFuture<'a, T> + Send,
) -> Result<T, Flow> {
    loop {
        let outcome = call(&mut *ports, context).await;
        let failure = match outcome {
            Ok(value) => return Ok(value),
            Err(failure) => failure,
        };
        let decision = ctl.settle(failure).await;
        if let Decision::Flow(flow) = decision {
            return Err(flow);
        }
    }
}

async fn creation_failure_of<P: MemberPortsV1>(
    ports: &mut P,
    error: ErasureHostErrorV1,
) -> Failure {
    let poisoned = error == ErasureHostErrorV1::RecoveryUnavailable && ports.host_poisoned().await;
    match creation_failure(error, || poisoned) {
        WorkerFailureV1::Step(step) => confine(step, PLAIN),
        WorkerFailureV1::PoisonedStop => POISONED,
    }
}

async fn fork_call<P: MemberPortsV1>(ports: &mut P) -> Result<Ulid, Failure> {
    let outcome = ports.fork_step().await;
    match outcome {
        Ok(timeline) => Ok(timeline),
        Err(refusal) => Err(refusal_failure(ports, refusal).await),
    }
}

async fn refusal_failure<P: MemberPortsV1>(ports: &mut P, refusal: ForkRefusalV1) -> Failure {
    match refusal {
        ForkRefusalV1::Guard(failure) => plain(failure),
        ForkRefusalV1::Check(answer) => ends(answer),
        ForkRefusalV1::Create(error) => creation_failure_of(ports, error).await,
    }
}

struct Run<'a, P, B> {
    ports: &'a mut P,
    ctl: Ctl<'a, B>,
}

/// Run one member's steps and return how it ended.
///
/// `child` is the member's Fork Timeline when it already has one, which the
/// result keeps however early the member ends.
pub async fn run_member<P: MemberPortsV1, B: BackoffV1>(
    ports: &mut P,
    backoff: &mut B,
    claim: Ulid,
    member: u8,
    child: Option<Ulid>,
) -> MemberOutcomeV1 {
    let mut run = Run::new(ports, backoff, claim, member);
    run.ctl.timeline = child;
    run.execute().await
}

/// Finish the committed generation of a member without admitting it again.
///
/// The suffix continues from the Events already committed, and a finished
/// generation commits nothing and seals its result again. A consent stop, or a
/// failed pre-Fork check or step, leaves the member incomplete. A read of the
/// rebuild or receipt that keeps failing gives no result, and neither does a
/// lost, erased or corrupt record, which ends the claim. A stale stop and a
/// poisoned stop give no result.
pub async fn resume_member<P: MemberPortsV1, B: BackoffV1>(
    ports: &mut P,
    backoff: &mut B,
    claim: Ulid,
    member: u8,
    generation: &CommittedGenerationV1,
    committed_through_tick: u64,
) -> MemberOutcomeV1 {
    Run::new(ports, backoff, claim, member)
        .resume(generation, committed_through_tick)
        .await
}

impl<'a, P: MemberPortsV1, B: BackoffV1> Run<'a, P, B> {
    fn new(ports: &'a mut P, backoff: &'a mut B, claim: Ulid, member: u8) -> Self {
        let stop = ports.stop_flag();
        Run {
            ports,
            ctl: Ctl {
                backoff,
                stop,
                ledger: AttemptLedgerV1::default(),
                reads: AttemptLedgerV1::default(),
                repeats: 0,
                attempts: 0,
                claim,
                member,
                timeline: None,
                committed: None,
            },
        }
    }

    async fn resume(&mut self, generation: &CommittedGenerationV1, tick: u64) -> MemberOutcomeV1 {
        self.ctl.progress(generation, tick, None);
        let finished = self.finish(generation, tick).await;
        self.conclude(finished).await
    }

    async fn finish(&mut self, generation: &CommittedGenerationV1, tick: u64) -> Finished {
        repeat(&mut *self.ports, &(), &mut self.ctl, |ports, ()| {
            boxed(async move { ports.rebuild_step().await.map_err(resume_step) })
        })
        .await?;
        let number = generation.fork_generation;
        repeat(&mut *self.ports, &number, &mut self.ctl, |ports, number| {
            boxed(async move { ports.load_receipt(*number).await.map_err(resume_step) })
        })
        .await?;
        self.suffix(generation, tick).await
    }

    async fn execute(&mut self) -> MemberOutcomeV1 {
        let forked = self.create_fork().await;
        let finished = match forked {
            Ok(timeline) => self.attempts(timeline).await,
            Err(flow) => Err(flow),
        };
        self.conclude(finished).await
    }

    async fn conclude(&mut self, finished: Finished) -> MemberOutcomeV1 {
        match finished {
            Ok(result) => MemberOutcomeV1::Ended(result),
            Err(Flow::Exit(exit)) => self.exit(exit).await,
            Err(Flow::Restart | Flow::Resolve(_)) => self.exit(Exit::End(INTERNAL)).await,
        }
    }

    async fn exit(&mut self, exit: Exit) -> MemberOutcomeV1 {
        match exit {
            Exit::End(answer) => {
                let failure = self.failure_for(answer).await;
                MemberOutcomeV1::Ended(self.ctl.failure_result(failure))
            }
            Exit::Consent(cause) => MemberOutcomeV1::ConsentStopped {
                cause,
                result: self.ctl.failure_result(cause.failure()),
            },
            Exit::NoResult(none) => MemberOutcomeV1::NoResult(none),
        }
    }

    async fn failure_for(&mut self, answer: FailureAnswerV1) -> FailureV1 {
        let erased =
            answer == FailureAnswerV1::InputDeletedIfErased && self.ports.input_erased().await;
        answer_failure(answer, erased)
    }

    async fn create_fork(&mut self) -> Result<Ulid, Flow> {
        let created = repeat(&mut *self.ports, &(), &mut self.ctl, |ports, ()| {
            boxed(fork_call(ports))
        })
        .await;
        // A refused step keeps the Fork an earlier part of it created.
        self.ctl.timeline = self.ports.fork_child().or(self.ctl.timeline);
        let timeline = created?;
        self.ctl.timeline = Some(timeline);
        Ok(timeline)
    }

    async fn attempts(&mut self, timeline: Ulid) -> Finished {
        loop {
            let finished = self.attempt(timeline).await;
            match finished {
                Err(Flow::Restart) => {}
                finished => return finished,
            }
        }
    }

    async fn prepare(&mut self) -> Result<(P::Declared, u64), Flow> {
        let restarted = self.ctl.next_attempt();
        let read = repeat(&mut *self.ports, &(), &mut self.ctl, |ports, ()| {
            boxed(async move {
                ports
                    .guarded_read(restarted)
                    .await
                    .and_then(|read| checked(read, restarted))
                    .map_err(plain)
            })
        })
        .await?;
        let epoch = read.revocation_epoch;
        let declared = repeat(
            &mut *self.ports,
            &read.snapshot,
            &mut self.ctl,
            |ports, snapshot| {
                boxed(async move { ports.declare(snapshot).await.map_err(plain_step) })
            },
        )
        .await?;
        repeat(
            &mut *self.ports,
            &declared,
            &mut self.ctl,
            |ports, declared| {
                boxed(async move { ports.publish(declared, epoch).await.map_err(restartable) })
            },
        )
        .await?;
        Ok((declared, epoch))
    }

    async fn attempt(&mut self, timeline: Ulid) -> Finished {
        let (declared, epoch) = self.prepare().await?;
        let admitted = self.admit(&declared, epoch).await?;
        drop(declared);
        let generation = CommittedGenerationV1 {
            timeline_id: timeline,
            fork_generation: admitted.fork_generation,
            provenance: admitted.provenance,
        };
        self.ctl
            .progress(&generation, admitted.committed_through_tick, None);
        self.suffix(&generation, admitted.committed_through_tick)
            .await
    }

    async fn admit(&mut self, declared: &P::Declared, epoch: u64) -> Result<AdmittedV1, Flow> {
        let admitted = repeat(
            &mut *self.ports,
            declared,
            &mut self.ctl,
            |ports, declared| {
                boxed(async move { ports.admit(declared, epoch).await.map_err(admission) })
            },
        )
        .await;
        match admitted {
            Err(Flow::Resolve(pending)) => self.resolve(pending).await,
            other => other,
        }
    }

    async fn resolve(
        &mut self,
        mut pending: CounterfactualPendingCommitV1,
    ) -> Result<AdmittedV1, Flow> {
        loop {
            let resolved = repeat(&mut *self.ports, &(), &mut self.ctl, |ports, ()| {
                boxed(async move {
                    ports
                        .resolve_pending(pending)
                        .await
                        .map_err(|failure| guard_failure(failure, ADMISSION, Some(pending)))
                })
            })
            .await;
            match resolved {
                Err(Flow::Resolve(next)) => pending = next,
                other => return other,
            }
        }
    }

    async fn suffix(&mut self, generation: &CommittedGenerationV1, first_tick: u64) -> Finished {
        let mut tick = first_tick;
        loop {
            let outcome = repeat(&mut *self.ports, &(), &mut self.ctl, |ports, ()| {
                boxed(async move { ports.suffix_step().await.map_err(plain) })
            })
            .await?;
            match outcome {
                SuffixOutcomeV1::Paused {
                    committed_through_tick,
                } => {
                    tick = Self::advanced(tick, committed_through_tick)?;
                    self.ctl.progress(generation, tick, None);
                }
                SuffixOutcomeV1::Completed(result) => {
                    return self.complete(generation, tick, &result).await;
                }
                SuffixOutcomeV1::Failed { failure, result } => {
                    tick = self
                        .sealed_failure(generation, tick, failure, &result)
                        .await?;
                }
            }
        }
    }

    const fn advanced(tick: u64, reported: u64) -> Result<u64, Flow> {
        if reported > tick {
            Ok(reported)
        } else {
            Err(Flow::Exit(Exit::End(INTERNAL)))
        }
    }

    async fn sealed_failure(
        &mut self,
        generation: &CommittedGenerationV1,
        tick: u64,
        failure: StepFailureV1,
        result: &CounterfactualResultV1,
    ) -> Result<u64, Flow> {
        let tick = result.committed_through_tick.unwrap_or(tick);
        self.ctl
            .progress(generation, tick, Some(result.result_digest));
        let decision = self.ctl.settle(plain_step(failure)).await;
        if let Decision::Flow(flow) = decision {
            return Err(flow);
        }
        self.ctl.progress(generation, tick, None);
        Ok(tick)
    }

    async fn complete(
        &mut self,
        generation: &CommittedGenerationV1,
        tick: u64,
        result: &CounterfactualResultV1,
    ) -> Finished {
        let tick = result.committed_through_tick.unwrap_or(tick);
        self.ctl
            .progress(generation, tick, Some(result.result_digest));
        let record = complete_result(self.ctl.claim, self.ctl.member, generation, result)
            .map_err(|_| Flow::Exit(Exit::End(INTERNAL)))?;
        Box::pin(self.verify_whole_graph()).await?;
        Ok(record)
    }

    /// Check the recorded graph, one store command at a time, until all of it
    /// is verified.
    async fn verify_whole_graph(&mut self) -> Result<(), Flow> {
        loop {
            let checked = repeat(&mut *self.ports, &(), &mut self.ctl, |ports, ()| {
                boxed(async move { ports.verify_recorded_graph().await.map_err(plain) })
            })
            .await?;
            match checked {
                RecordedGraphCheckV1::Verified => return Ok(()),
                RecordedGraphCheckV1::Unfinished => {}
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
