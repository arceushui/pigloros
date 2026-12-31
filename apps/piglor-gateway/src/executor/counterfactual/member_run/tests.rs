use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pos_conformance::counterfactual::result::CounterfactualTerminalStateV1;
use pos_conformance::ReplayClaimV1;
use pos_core::{Hash, TimelineId};

use super::super::records::{MemberLabelsV1, MemberStateV1};
use super::*;

const CLAIM: u128 = 0x41;
const TIMELINE: u128 = 0x42;

const STALE_PIN: ResumeStepRefusalV1 = ResumeStepRefusalV1::Guard(GuardFailureV1::StalePin);

const UNAVAILABLE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::TemporarilyUnavailable,
    retryable: true,
};
const APPEND_CONFLICT: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::AppendConflict,
    retryable: true,
};
const INCOMPLETE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::CounterfactualIncomplete,
    retryable: false,
};

fn claim() -> Ulid {
    Ulid::from(CLAIM)
}

fn timeline() -> Ulid {
    Ulid::from(TIMELINE)
}

fn pending(digest: u8) -> CounterfactualPendingCommitV1 {
    CounterfactualPendingCommitV1 {
        generation: ForkGenerationV1 {
            fork: TimelineId::from_ulid(timeline()),
            generation: 1,
        },
        invalidation_digest: Hash::from_bytes([digest; 32]),
    }
}

fn sealed_failed(committed_through_tick: Option<u64>) -> CounterfactualResultV1 {
    CounterfactualResultV1 {
        terminal_state: CounterfactualTerminalStateV1::Failed,
        ..sealed(committed_through_tick)
    }
}

const fn resolve_failure(pending: CounterfactualPendingCommitV1) -> GuardFailureV1 {
    GuardFailureV1::Step(StepFailureV1::ResolvePending {
        pending,
        then: UNAVAILABLE,
    })
}

fn provenance() -> ForkProvenanceV1 {
    ForkProvenanceV1 {
        descriptor_hash: [1; 32],
        parent_logical_head_seq: 5,
        parent_logical_head_digest: [2; 32],
        tick_boundary_seq: 6,
        scheduler_seed: [3; 32],
        plugin_composition_hash: [4; 32],
    }
}

fn admitted() -> AdmittedV1 {
    AdmittedV1 {
        fork_generation: 1,
        provenance: provenance(),
        committed_through_tick: 1,
    }
}

fn sealed(committed_through_tick: Option<u64>) -> CounterfactualResultV1 {
    CounterfactualResultV1 {
        result_id: [5; 16],
        plan_digest: [6; 32],
        fork_id: [7; 16],
        fork_generation: 1,
        first_tick: 1,
        horizon_tick: 9,
        committed_through_tick,
        checkpoints: Vec::new(),
        terminal_state: CounterfactualTerminalStateV1::Completed,
        terminal_error: None,
        suffix_digest: [8; 32],
        dependency_root: [9; 32],
        provenance_root: [10; 32],
        replay_claim: ReplayClaimV1::Exact,
        execution_profile_digest: [11; 32],
        trust_policy_snapshot_digest: [12; 32],
        evaluator_identity_digest: [13; 32],
        result_digest: [14; 32],
    }
}

fn read(
    generation: Option<Result<ForkGenerationV1, CounterfactualStoreErrorV1>>,
) -> GuardedReadV1<()> {
    GuardedReadV1 {
        snapshot: (),
        revocation_epoch: 5,
        generation,
    }
}

fn generation(generation: u64) -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork: TimelineId::from_ulid(timeline()),
        generation,
    }
}

fn queue<T, const N: usize>(items: [T; N]) -> VecDeque<T> {
    VecDeque::from(items)
}

fn failure(code: &str, retryable: bool) -> FailureV1 {
    FailureV1 {
        code: code.to_owned(),
        retryable,
    }
}

fn failed(timeline_id: Option<Ulid>, code: &str, retryable: bool) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: claim(),
        member: 2,
        state: MemberStateV1::Failed,
        timeline_id,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: Some(failure(code, retryable)),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

fn incomplete(
    tick: u64,
    cfr1_digest: Option<[u8; 32]>,
    code: &str,
    retryable: bool,
) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: claim(),
        member: 2,
        state: MemberStateV1::Incomplete,
        timeline_id: Some(timeline()),
        fork_generation: Some(1),
        committed_through_tick: Some(tick),
        suffix_digest: None,
        cfr1_digest,
        failure: Some(failure(code, retryable)),
        fork_provenance: Some(provenance()),
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

fn complete() -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: claim(),
        member: 2,
        state: MemberStateV1::Complete,
        timeline_id: Some(timeline()),
        fork_generation: Some(1),
        committed_through_tick: Some(9),
        suffix_digest: Some([8; 32]),
        cfr1_digest: Some([14; 32]),
        failure: None,
        fork_provenance: Some(provenance()),
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

fn step(failure: StepFailureV1) -> GuardFailureV1 {
    GuardFailureV1::Step(failure)
}

const fn retry() -> StepFailureV1 {
    StepFailureV1::Retry { then: UNAVAILABLE }
}

const fn restart() -> StepFailureV1 {
    StepFailureV1::Restart { then: UNAVAILABLE }
}

struct Double {
    forks: VecDeque<Result<Ulid, ForkRefusalV1>>,
    reads: VecDeque<Result<GuardedReadV1<()>, GuardFailureV1>>,
    declares: VecDeque<Result<(), StepFailureV1>>,
    publishes: VecDeque<Result<(), GuardFailureV1>>,
    admits: VecDeque<Result<AdmittedV1, GuardFailureV1>>,
    resolves: VecDeque<Result<AdmittedV1, GuardFailureV1>>,
    pendings: Vec<CounterfactualPendingCommitV1>,
    suffixes: VecDeque<Result<SuffixOutcomeV1, GuardFailureV1>>,
    verifies: VecDeque<Result<(), GuardFailureV1>>,
    /// Checks of the recorded graph that answer unfinished first.
    unfinished_verifies: u32,
    rebuilds: VecDeque<Result<(), ResumeStepRefusalV1>>,
    receipts: VecDeque<Result<(), ResumeStepRefusalV1>>,
    chain: Option<Chain>,
    poisoned: bool,
    erased: bool,
    /// The Fork Timeline a step created before it was refused.
    child: Option<Ulid>,
    calls: Vec<String>,
    stop: Arc<AtomicBool>,
}

impl Double {
    fn next_suffix(&mut self) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        match &mut self.chain {
            Some(chain) => chain.step(),
            None => self
                .suffixes
                .pop_front()
                .unwrap_or(Err(GuardFailureV1::StalePin)),
        }
    }

    fn happy() -> Self {
        Self {
            forks: queue([Ok(timeline())]),
            reads: queue([Ok(read(None))]),
            declares: queue([Ok(())]),
            publishes: queue([Ok(())]),
            admits: queue([Ok(admitted())]),
            resolves: VecDeque::new(),
            pendings: Vec::new(),
            suffixes: queue([Ok(SuffixOutcomeV1::Completed(sealed(Some(9))))]),
            verifies: queue([Ok(())]),
            unfinished_verifies: 0,
            rebuilds: queue([Ok(())]),
            receipts: queue([Ok(())]),
            chain: None,
            poisoned: false,
            erased: false,
            child: None,
            calls: Vec::new(),
            stop: Arc::default(),
        }
    }

    fn log(&mut self, call: &str) {
        self.calls.push(call.to_owned());
    }
}

impl MemberPortsV1 for Double {
    type Snapshot = ();
    type Declared = ();

    async fn fork_step(&mut self) -> Result<Ulid, ForkRefusalV1> {
        self.log("fork");
        self.forks
            .pop_front()
            .unwrap_or(Err(ForkRefusalV1::Check(INCOMPLETE)))
    }

    fn fork_child(&self) -> Option<Ulid> {
        self.child
    }

    fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    async fn host_poisoned(&mut self) -> bool {
        self.log("poisoned");
        self.poisoned
    }

    async fn input_erased(&mut self) -> bool {
        self.log("erased");
        self.erased
    }

    async fn guarded_read(&mut self, restarted: bool) -> Result<GuardedReadV1<()>, GuardFailureV1> {
        self.log(&format!("read:{restarted}"));
        self.reads
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }

    async fn declare(&mut self, _snapshot: &()) -> Result<(), StepFailureV1> {
        self.log("declare");
        self.declares
            .pop_front()
            .unwrap_or(Err(StepFailureV1::StaleStop))
    }

    async fn publish(&mut self, _declared: &(), read_epoch: u64) -> Result<(), GuardFailureV1> {
        self.log(&format!("publish:{read_epoch}"));
        self.publishes
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }

    async fn admit(
        &mut self,
        _declared: &(),
        read_epoch: u64,
    ) -> Result<AdmittedV1, GuardFailureV1> {
        self.log(&format!("admit:{read_epoch}"));
        self.admits
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }

    async fn resolve_pending(
        &mut self,
        pending: CounterfactualPendingCommitV1,
    ) -> Result<AdmittedV1, GuardFailureV1> {
        self.log("resolve");
        self.pendings.push(pending);
        self.resolves
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }

    async fn rebuild_step(&mut self) -> Result<(), ResumeStepRefusalV1> {
        self.log("rebuild");
        self.rebuilds.pop_front().unwrap_or(Err(STALE_PIN))
    }

    async fn load_receipt(&mut self, generation: u64) -> Result<(), ResumeStepRefusalV1> {
        self.log(&format!("receipt:{generation}"));
        self.receipts.pop_front().unwrap_or(Err(STALE_PIN))
    }

    async fn suffix_step(&mut self) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        self.log("suffix");
        self.next_suffix()
    }

    async fn verify_recorded_graph(&mut self) -> Result<RecordedGraphCheckV1, GuardFailureV1> {
        self.log("verify");
        if self.unfinished_verifies > 0 {
            self.unfinished_verifies -= 1;
            return Ok(RecordedGraphCheckV1::Unfinished);
        }
        self.verifies
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
            .map(|()| RecordedGraphCheckV1::Verified)
    }
}

#[derive(Default)]
struct Pauses(Vec<u32>);

impl BackoffV1 for Pauses {
    async fn pause(&mut self, repeats: u32) {
        self.0.push(repeats);
    }
}

/// A wait that only the run's stop flag ends.
struct Endless;

impl BackoffV1 for Endless {
    async fn pause(&mut self, _: u32) {
        std::future::pending::<()>().await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_stop_flag_ends_a_pause_before_a_repeat() {
    let mut double = Double::happy();
    double.publishes = queue([Err(step(retry())), Ok(())]);
    let stop = double.stop_flag();
    let raise = async {
        tokio::time::sleep(Duration::from_mins(5)).await;
        stop.store(true, Ordering::SeqCst);
    };
    let mut endless = Endless;
    let ran = run_member(&mut double, &mut endless, claim(), 2, None);
    let (outcome, ()) = tokio::join!(ran, raise);
    assert_eq!(outcome, ended(complete()));
}

async fn run(double: &mut Double) -> (MemberOutcomeV1, Vec<u32>) {
    let mut pauses = Pauses::default();
    let outcome = run_member(double, &mut pauses, claim(), 2, None).await;
    (outcome, pauses.0)
}

fn count(double: &Double, call: &str) -> usize {
    double.calls.iter().filter(|logged| *logged == call).count()
}

fn restarted_read() -> GuardedReadV1<()> {
    read(Some(Ok(generation(0))))
}

fn reads_after_restarts(restarts: usize) -> VecDeque<Result<GuardedReadV1<()>, GuardFailureV1>> {
    let mut reads = queue([Ok(read(None))]);
    reads.extend((0..restarts).map(|_| Ok(restarted_read())));
    reads
}

fn declares(count: usize) -> VecDeque<Result<(), StepFailureV1>> {
    (0..count).map(|_| Ok(())).collect()
}

fn ended(result: MemberResultV1) -> MemberOutcomeV1 {
    MemberOutcomeV1::Ended(result)
}

fn unavailable_failed() -> MemberOutcomeV1 {
    ended(failed(Some(timeline()), "temporarily-unavailable", true))
}

fn internal_failed() -> MemberOutcomeV1 {
    ended(failed(Some(timeline()), "internal-safe-failure", false))
}

fn paused(tick: u64) -> SuffixOutcomeV1 {
    SuffixOutcomeV1::Paused {
        committed_through_tick: tick,
    }
}

fn sealed_failure(failure: StepFailureV1, tick: u64) -> SuffixOutcomeV1 {
    SuffixOutcomeV1::Failed {
        failure,
        result: sealed_failed(Some(tick)),
    }
}

#[tokio::test]
async fn a_run_without_failure_completes_in_the_guarded_order() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(paused(4)),
        Ok(SuffixOutcomeV1::Completed(sealed(Some(9)))),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert!(pauses.is_empty());
    assert_eq!(
        double.calls,
        [
            "fork",
            "read:false",
            "declare",
            "publish:5",
            "admit:5",
            "suffix",
            "suffix",
            "verify"
        ]
    );
}

#[tokio::test]
async fn an_unfinished_graph_check_is_called_again_without_a_pause() {
    let mut double = Double::happy();
    double.unfinished_verifies = 2;
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert!(pauses.is_empty());
    assert_eq!(count(&double, "verify"), 3);
}

#[tokio::test]
async fn a_failed_step_repeats_after_a_pause() {
    let mut double = Double::happy();
    double.publishes = queue([Err(step(retry())), Ok(())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1]);
    assert_eq!(count(&double, "publish:5"), 2);
    assert_eq!(count(&double, "read:false"), 1);
}

#[tokio::test]
async fn a_step_that_keeps_failing_ends_the_member_with_its_answer() {
    let mut double = Double::happy();
    double.publishes = queue([
        Err(step(retry())),
        Err(step(retry())),
        Err(step(retry())),
        Err(step(retry())),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, unavailable_failed());
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "publish:5"), 4);
}

#[tokio::test]
async fn a_restart_reads_again_and_marks_the_read_restarted() {
    let mut double = Double::happy();
    double.reads = reads_after_restarts(1);
    double.declares = declares(2);
    double.publishes = queue([Err(step(restart())), Ok(())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1]);
    assert_eq!(
        double.calls,
        [
            "fork",
            "read:false",
            "declare",
            "publish:5",
            "read:true",
            "declare",
            "publish:5",
            "admit:5",
            "suffix",
            "verify"
        ]
    );
}

#[tokio::test]
async fn restarts_are_bounded_and_end_with_their_answer() {
    let mut double = Double::happy();
    double.reads = reads_after_restarts(3);
    double.declares = declares(4);
    double.publishes = queue([
        Err(step(restart())),
        Err(step(restart())),
        Err(step(restart())),
        Err(step(restart())),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, unavailable_failed());
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "read:true"), 3);
}

#[tokio::test]
async fn a_restart_that_finds_a_committed_generation_ends_append_conflict() {
    let mut double = Double::happy();
    double.reads = queue([Ok(read(None)), Ok(read(Some(Ok(generation(1)))))]);
    double.publishes = queue([Err(step(restart()))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(failed(Some(timeline()), "append-conflict", true))
    );
    assert_eq!(count(&double, "publish:5"), 1);
}

#[tokio::test]
async fn a_restarted_read_without_a_generation_fails_closed() {
    let mut double = Double::happy();
    double.reads = queue([Ok(read(None)), Ok(read(None))]);
    double.publishes = queue([Err(step(restart()))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, internal_failed());
    assert_eq!(pauses, [1]);
    assert_eq!(count(&double, "read:true"), 1);
}

#[tokio::test]
async fn a_generation_read_that_fails_repeats_the_read_and_a_missing_fork_goes_on() {
    let mut double = Double::happy();
    double.reads = queue([
        Ok(read(None)),
        Ok(read(Some(Err(CounterfactualStoreErrorV1::StorageFailure)))),
        Ok(read(Some(Err(CounterfactualStoreErrorV1::ForkNotFound)))),
    ]);
    double.declares = declares(2);
    double.publishes = queue([Err(step(restart())), Ok(())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1, 2]);
    assert_eq!(count(&double, "read:true"), 2);
}

#[tokio::test]
async fn a_restart_from_the_admission_starts_a_new_attempt() {
    let mut double = Double::happy();
    double.reads = reads_after_restarts(1);
    double.declares = declares(2);
    double.publishes = queue([Ok(()), Ok(())]);
    double.admits = queue([Err(step(restart())), Ok(admitted())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1]);
    assert_eq!(count(&double, "admit:5"), 2);
}

#[tokio::test]
async fn an_unknown_commit_resolves_within_one_budget_and_never_admits_again() {
    let mut double = Double::happy();
    double.admits = queue([Err(resolve_failure(pending(0x11)))]);
    double.resolves = queue([
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
        Err(step(retry())),
        Ok(admitted()),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "admit:5"), 1);
    assert_eq!(double.pendings, [pending(0x11); 3]);
}

#[tokio::test]
async fn a_stale_pin_and_failed_lendings_spend_the_resolve_budget_only() {
    let mut double = Double::happy();
    double.admits = queue([Err(resolve_failure(pending(0x11)))]);
    double.resolves = queue([
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
        Err(GuardFailureV1::StalePin),
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::StaleGeneration)),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, unavailable_failed());
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "resolve"), 3);
}

#[tokio::test]
async fn a_pending_commit_the_resolve_returns_is_the_one_resolved_next() {
    let mut double = Double::happy();
    double.admits = queue([Err(resolve_failure(pending(0x11)))]);
    double.resolves = queue([Err(resolve_failure(pending(0x22))), Ok(admitted())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1, 2]);
    assert_eq!(double.pendings, [pending(0x11), pending(0x22)]);
}

#[tokio::test]
async fn a_commit_known_not_to_have_landed_restarts_the_attempt() {
    let mut double = Double::happy();
    double.reads = queue([
        Ok(read(None)),
        Ok(read(Some(Err(CounterfactualStoreErrorV1::ForkNotFound)))),
    ]);
    double.declares = declares(2);
    double.publishes = queue([Ok(()), Ok(())]);
    double.admits = queue([Err(resolve_failure(pending(0x11))), Ok(admitted())]);
    double.resolves = queue([Err(step(restart()))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1, 2]);
    assert_eq!(count(&double, "admit:5"), 2);
    assert_eq!(count(&double, "resolve"), 1);
}

#[tokio::test]
async fn a_commit_another_writer_won_restarts_and_the_new_attempt_ends_append_conflict() {
    let mut double = Double::happy();
    double.reads = queue([Ok(read(None)), Ok(read(Some(Ok(generation(1)))))]);
    double.admits = queue([Err(resolve_failure(pending(0x11)))]);
    double.resolves = queue([Err(step(StepFailureV1::Restart {
        then: APPEND_CONFLICT,
    }))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(failed(Some(timeline()), "append-conflict", true))
    );
    assert_eq!(pauses, [1, 2]);
}

#[tokio::test]
async fn a_refused_lending_of_the_admission_maps_its_host_error() {
    let mut double = Double::happy();
    double.admits = queue([Err(GuardFailureV1::Lending(
        ErasureHostErrorV1::AccessFrozen,
    ))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(failed(Some(timeline()), "input-deleted", false))
    );
    assert!(pauses.is_empty());
}

#[tokio::test]
async fn a_restart_asked_before_the_publish_step_ends_internal_without_a_pause() {
    let mut double = Double::happy();
    double.declares = queue([Err(restart())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, internal_failed());
    assert!(pauses.is_empty());
    assert_eq!(count(&double, "publish:5"), 0);
}

#[tokio::test]
async fn a_resolve_asked_outside_the_admission_ends_internal_without_a_pause() {
    let mut double = Double::happy();
    double.publishes = queue([Err(resolve_failure(pending(0x11)))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, internal_failed());
    assert!(pauses.is_empty());
    assert_eq!(count(&double, "admit:5"), 0);
}

#[tokio::test]
async fn a_restart_asked_by_the_suffix_ends_incomplete_without_a_pause() {
    let mut double = Double::happy();
    double.suffixes = queue([Err(step(restart()))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(1, None, "internal-safe-failure", false))
    );
    assert!(pauses.is_empty());
    assert_eq!(count(&double, "read:true"), 0);
}

#[tokio::test]
async fn a_restart_asked_by_the_graph_check_ends_incomplete_without_a_pause() {
    let mut double = Double::happy();
    double.verifies = queue([Err(step(restart()))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            9,
            Some([14; 32]),
            "internal-safe-failure",
            false
        ))
    );
    assert!(pauses.is_empty());
    assert_eq!(count(&double, "read:true"), 0);
}

#[tokio::test]
async fn a_held_suffix_step_writes_nothing_even_after_admission() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(paused(4)), Err(GuardFailureV1::Held)]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::NoResult(NoResultV1::Poisoned));
    assert!(pauses.is_empty());
}

#[tokio::test]
async fn a_consent_stop_before_admission_keeps_the_fork_timeline() {
    let mut double = Double::happy();
    double.publishes = queue([Err(GuardFailureV1::Consent(ConsentStopV1::Revoked))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::ConsentStopped {
            cause: ConsentStopV1::Revoked,
            result: failed(Some(timeline()), "revoked", false),
        }
    );
    assert!(pauses.is_empty());
}

#[tokio::test]
async fn a_consent_stop_after_admission_ends_incomplete_at_the_last_tick() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(paused(4)),
        Err(GuardFailureV1::Consent(ConsentStopV1::NotFound)),
    ]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::ConsentStopped {
            cause: ConsentStopV1::NotFound,
            result: incomplete(4, None, "consent-invalid", false),
        }
    );
}

#[tokio::test]
async fn a_stale_pin_that_never_clears_ends_temporarily_unavailable() {
    let mut double = Double::happy();
    double.reads = VecDeque::new();
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, unavailable_failed());
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "read:false"), 4);
}

#[tokio::test]
async fn a_stale_pin_after_admission_ends_incomplete() {
    let mut double = Double::happy();
    double.suffixes = VecDeque::new();
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(1, None, "temporarily-unavailable", true))
    );
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "suffix"), 4);
}

#[tokio::test]
async fn a_stale_binding_stops_the_process_without_a_result() {
    let mut double = Double::happy();
    double.declares = queue([Err(StepFailureV1::StaleStop)]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::NoResult(NoResultV1::Stale));
    assert!(pauses.is_empty());
    assert_eq!(count(&double, "publish:5"), 0);
}

#[tokio::test]
async fn a_poisoned_host_stops_every_member() {
    let mut double = Double::happy();
    double.poisoned = true;
    double.forks = queue([Err(ForkRefusalV1::Create(
        ErasureHostErrorV1::RecoveryUnavailable,
    ))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::NoResult(NoResultV1::Poisoned));
    assert!(pauses.is_empty());
    assert_eq!(double.calls, ["fork", "poisoned"]);
}

#[tokio::test]
async fn a_fenced_authority_stops_with_nothing_written() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(GuardFailureV1::Held))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::NoResult(NoResultV1::Poisoned));
    assert!(pauses.is_empty());
    assert_eq!(double.calls, ["fork"]);
}

#[tokio::test]
async fn an_unavailable_recovery_on_a_healthy_host_retries_then_ends_internal() {
    let mut double = Double::happy();
    double.forks = (0..4)
        .map(|_| {
            Err(ForkRefusalV1::Create(
                ErasureHostErrorV1::RecoveryUnavailable,
            ))
        })
        .collect();
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(failed(None, "internal-safe-failure", false)));
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "poisoned"), 4);
}

#[tokio::test]
async fn a_frozen_fork_creation_ends_input_deleted_without_asking_the_probe() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Create(ErasureHostErrorV1::AccessFrozen))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(outcome, ended(failed(None, "input-deleted", false)));
    assert_eq!(double.calls, ["fork"]);
}

#[tokio::test]
async fn a_failed_pre_fork_check_ends_the_member_before_any_fork() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Check(FailureAnswerV1::Code {
        code: FailureCodeV1::IncompatibleProfile,
        retryable: false,
    }))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(outcome, ended(failed(None, "incompatible-profile", false)));
    assert_eq!(double.calls, ["fork"]);
}

#[tokio::test]
async fn a_consent_stop_before_the_fork_has_no_timeline() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(GuardFailureV1::Consent(
        ConsentStopV1::Revoked,
    )))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::ConsentStopped {
            cause: ConsentStopV1::Revoked,
            result: failed(None, "revoked", false),
        }
    );
}

#[tokio::test]
async fn a_fork_step_refused_after_it_created_the_fork_keeps_the_timeline() {
    let cause = ConsentStopV1::Revoked;
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(GuardFailureV1::Consent(cause)))]);
    double.child = Some(timeline());
    let (outcome, _) = run(&mut double).await;
    let stopped = MemberOutcomeV1::ConsentStopped {
        cause,
        result: failed(Some(timeline()), "revoked", false),
    };
    assert_eq!(outcome, stopped);

    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Check(INCOMPLETE))]);
    double.child = Some(timeline());
    let (outcome, _) = run(&mut double).await;
    let kept = failed(Some(timeline()), "counterfactual-incomplete", false);
    assert_eq!(outcome, ended(kept));
}

#[tokio::test]
async fn a_restart_asked_before_the_fork_exists_ends_internal_without_a_pause() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(step(restart())))]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(failed(None, "internal-safe-failure", false)));
    assert!(pauses.is_empty());
    assert_eq!(double.calls, ["fork"]);
}

#[tokio::test]
async fn an_erased_input_is_asked_only_for_the_answer_that_depends_on_it() {
    let erased = FailureAnswerV1::InputDeletedIfErased;
    for (is_erased, code) in [(true, "input-deleted"), (false, "internal-safe-failure")] {
        let mut double = Double::happy();
        double.erased = is_erased;
        double.declares = queue([Err(StepFailureV1::Terminal(erased))]);
        let (outcome, _) = run(&mut double).await;
        assert_eq!(outcome, ended(failed(Some(timeline()), code, false)));
        assert_eq!(count(&double, "erased"), 1);
    }
}

#[tokio::test]
async fn another_answer_never_probes_the_erasure() {
    let mut double = Double::happy();
    double.erased = true;
    double.declares = queue([Err(StepFailureV1::Terminal(INCOMPLETE))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(failed(Some(timeline()), "counterfactual-incomplete", false))
    );
    assert_eq!(count(&double, "erased"), 0);
}

#[tokio::test]
async fn a_sealed_failed_tick_ends_incomplete_with_the_sealed_digest() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(paused(4)),
        Ok(sealed_failure(StepFailureV1::Terminal(INCOMPLETE), 7)),
    ]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            7,
            Some([14; 32]),
            "counterfactual-incomplete",
            false
        ))
    );
}

#[tokio::test]
async fn a_sealed_failed_tick_that_retries_calls_the_suffix_again() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(sealed_failure(retry(), 2)),
        Ok(SuffixOutcomeV1::Completed(sealed(Some(9)))),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(pauses, [1]);
    assert_eq!(count(&double, "suffix"), 2);
}

#[tokio::test]
async fn a_sealed_failed_tick_that_keeps_retrying_ends_with_its_answer_and_digest() {
    let mut double = Double::happy();
    double.suffixes = (0..4).map(|_| Ok(sealed_failure(retry(), 2))).collect();
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            2,
            Some([14; 32]),
            "temporarily-unavailable",
            true
        ))
    );
    assert_eq!(pauses, [1, 2, 3]);
}

#[tokio::test]
async fn a_retried_sealed_failure_leaves_no_digest_for_a_later_stop() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(sealed_failure(retry(), 2)),
        Err(GuardFailureV1::StalePin),
        Err(GuardFailureV1::StalePin),
        Err(GuardFailureV1::StalePin),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(2, None, "temporarily-unavailable", true))
    );
    assert_eq!(pauses, [1, 2, 3]);
}

#[tokio::test]
async fn a_recorded_graph_that_differs_ends_incomplete_with_the_sealed_digest() {
    let mut double = Double::happy();
    double.verifies = queue([Err(step(StepFailureV1::Terminal(INCOMPLETE)))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            9,
            Some([14; 32]),
            "counterfactual-incomplete",
            false
        ))
    );
}

#[tokio::test]
async fn a_completed_result_without_a_tick_ends_internal_before_the_graph_check() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(SuffixOutcomeV1::Completed(sealed(None)))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            1,
            Some([14; 32]),
            "internal-safe-failure",
            false
        ))
    );
    assert_eq!(count(&double, "verify"), 0);
}

#[tokio::test]
async fn a_completed_result_that_is_not_completed_ends_internal_before_the_graph_check() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(SuffixOutcomeV1::Completed(sealed_failed(Some(9))))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            9,
            Some([14; 32]),
            "internal-safe-failure",
            false
        ))
    );
    assert_eq!(count(&double, "verify"), 0);
}

#[tokio::test]
async fn the_last_paused_tick_is_the_tick_of_a_later_tickless_result() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(paused(4)), Ok(SuffixOutcomeV1::Completed(sealed(None)))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(
            4,
            Some([14; 32]),
            "internal-safe-failure",
            false
        ))
    );
}

#[tokio::test]
async fn a_restart_or_resolve_reaching_the_conclusion_ends_internal() {
    for flow in [Flow::Restart, Flow::Resolve(pending(0x11))] {
        let mut double = Double::happy();
        let mut pauses = Pauses::default();
        let mut run = Run {
            ports: &mut double,
            ctl: Ctl {
                backoff: &mut pauses,
                stop: Arc::default(),
                ledger: AttemptLedgerV1::default(),
                reads: AttemptLedgerV1::default(),
                repeats: 0,
                attempts: 0,
                claim: claim(),
                member: 2,
                timeline: None,
                committed: None,
            },
        };
        let outcome = run.conclude(Err(flow)).await;
        assert_eq!(outcome, ended(failed(None, "internal-safe-failure", false)));
    }
}

fn plain_resolve() -> StepFailureV1 {
    StepFailureV1::ResolvePending {
        pending: pending(0x11),
        then: UNAVAILABLE,
    }
}

fn fork_case(failure: StepFailureV1) -> (Double, MemberOutcomeV1) {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(step(failure)))]);
    (double, ended(failed(None, "internal-safe-failure", false)))
}

fn read_case(failure: StepFailureV1) -> (Double, MemberOutcomeV1) {
    let mut double = Double::happy();
    double.reads = queue([Err(step(failure))]);
    (double, internal_failed())
}

fn declare_case(failure: StepFailureV1) -> (Double, MemberOutcomeV1) {
    let mut double = Double::happy();
    double.declares = queue([Err(failure)]);
    (double, internal_failed())
}

fn suffix_case(failure: StepFailureV1) -> (Double, MemberOutcomeV1) {
    let mut double = Double::happy();
    double.suffixes = queue([Err(step(failure))]);
    let expected = ended(incomplete(1, None, "internal-safe-failure", false));
    (double, expected)
}

fn verify_case(failure: StepFailureV1) -> (Double, MemberOutcomeV1) {
    let mut double = Double::happy();
    double.verifies = queue([Err(step(failure))]);
    let expected = ended(incomplete(
        9,
        Some([14; 32]),
        "internal-safe-failure",
        false,
    ));
    (double, expected)
}

#[tokio::test]
async fn a_resolve_or_restart_asked_by_a_plain_step_ends_internal_without_a_pause() {
    for failure in [plain_resolve(), restart()] {
        let cases = [
            fork_case(failure),
            read_case(failure),
            declare_case(failure),
            suffix_case(failure),
            verify_case(failure),
        ];
        for (mut double, expected) in cases {
            let (outcome, pauses) = run(&mut double).await;
            assert_eq!(outcome, expected);
            assert!(pauses.is_empty());
        }
    }
}

#[tokio::test]
async fn a_paused_suffix_that_does_not_advance_ends_internal_at_the_last_tick() {
    for reported in [1, 0] {
        let mut double = Double::happy();
        double.suffixes = queue([Ok(paused(reported))]);
        let (outcome, pauses) = run(&mut double).await;
        assert_eq!(
            outcome,
            ended(incomplete(1, None, "internal-safe-failure", false))
        );
        assert!(pauses.is_empty());
        assert_eq!(count(&double, "suffix"), 1);
    }
}

#[tokio::test]
async fn a_paused_suffix_that_falls_back_ends_internal_at_the_highest_tick() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(paused(4)), Ok(paused(3))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        ended(incomplete(4, None, "internal-safe-failure", false))
    );
}

#[tokio::test]
async fn a_paused_suffix_that_advances_by_one_goes_on() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(paused(2)),
        Ok(SuffixOutcomeV1::Completed(sealed(Some(9)))),
    ]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(outcome, ended(complete()));
    assert_eq!(count(&double, "suffix"), 2);
}

fn assert_send<T: Send>(_: &T) {}

fn generic_run_is_send<P: MemberPortsV1, B: BackoffV1>(ports: &mut P, backoff: &mut B) {
    assert_send(&run_member(ports, backoff, claim(), 2, None));
    let generation = held_generation();
    assert_send(&resume_member(ports, backoff, claim(), 2, &generation, 1));
}

#[test]
fn the_run_future_is_send_for_any_ports() {
    let mut double = Double::happy();
    let mut pauses = Pauses::default();
    assert_send(&run_member(&mut double, &mut pauses, claim(), 2, None));
    generic_run_is_send(&mut double, &mut pauses);
}

/// The committed Ticks of one generation, which outlive the process.
struct Chain {
    ticks: Vec<u64>,
    dies_at: Option<usize>,
}

impl Chain {
    fn after_admission(dies_at: Option<usize>) -> Self {
        Self {
            ticks: vec![1],
            dies_at,
        }
    }

    fn step(&mut self) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        if self.dies_at == Some(self.ticks.len()) {
            return Err(step(StepFailureV1::StaleStop));
        }
        let next = self.ticks.len() as u64 + 1;
        self.ticks.extend((next <= 9).then_some(next));
        Ok(self.outcome())
    }

    fn outcome(&self) -> SuffixOutcomeV1 {
        let last = self.ticks.len() as u64;
        if last < 9 {
            return paused(last);
        }
        SuffixOutcomeV1::Completed(sealed(Some(last)))
    }
}

fn held_generation() -> CommittedGenerationV1 {
    CommittedGenerationV1 {
        timeline_id: timeline(),
        fork_generation: 1,
        provenance: provenance(),
    }
}

async fn resume(double: &mut Double, tick: u64) -> MemberOutcomeV1 {
    let mut pauses = Pauses::default();
    let generation = held_generation();
    resume_member(double, &mut pauses, claim(), 2, &generation, tick).await
}

#[tokio::test]
async fn a_resume_goes_from_the_receipt_to_the_suffix_without_admitting() {
    let mut double = Double::happy();
    assert_eq!(resume(&mut double, 4).await, ended(complete()));
    assert_eq!(double.calls, ["rebuild", "receipt:1", "suffix", "verify"]);
}

#[tokio::test]
async fn a_resume_that_cannot_rebuild_its_receipt_leaves_the_member_incomplete() {
    let mut double = Double::happy();
    let terminal = StepFailureV1::Terminal(INCOMPLETE);
    double.receipts = queue([Err(ResumeStepRefusalV1::Guard(step(terminal)))]);
    let expected = incomplete(4, None, "counterfactual-incomplete", false);
    assert_eq!(resume(&mut double, 4).await, ended(expected));
    assert_eq!(double.calls, ["rebuild", "receipt:1"]);
}

#[tokio::test]
async fn a_resume_whose_pre_fork_check_fails_leaves_the_member_incomplete() {
    let mut double = Double::happy();
    let refusal = ResumeRefusalV1::Member(INCOMPLETE);
    double.rebuilds = queue([Err(ResumeStepRefusalV1::Read(refusal))]);
    let expected = incomplete(4, None, "counterfactual-incomplete", false);
    assert_eq!(resume(&mut double, 4).await, ended(expected));
    assert_eq!(double.calls, ["rebuild"]);
}

/// A resume whose rebuild, or else whose receipt, answers `refusals` in turn
/// and then succeeds.
async fn refused_resume<const N: usize>(
    at_receipt: bool,
    refusals: [ResumeStepRefusalV1; N],
) -> (MemberOutcomeV1, Vec<u32>, usize) {
    let mut double = Double::happy();
    let answers = refusals.into_iter().map(Err).chain([Ok(())]).collect();
    let call = if at_receipt {
        double.receipts = answers;
        "receipt:1"
    } else {
        double.rebuilds = answers;
        "rebuild"
    };
    let mut pauses = Pauses::default();
    let generation = held_generation();
    let outcome = resume_member(&mut double, &mut pauses, claim(), 2, &generation, 4).await;
    assert_eq!(count(&double, "fork"), 0);
    (outcome, pauses.0, count(&double, call))
}

const fn read_refusal(refusal: ResumeRefusalV1) -> ResumeStepRefusalV1 {
    ResumeStepRefusalV1::Read(refusal)
}

#[tokio::test]
async fn a_failed_read_of_a_resume_repeats_and_then_writes_nothing() {
    let unread = read_refusal(ResumeRefusalV1::Unread);
    for at_receipt in [false, true] {
        let repeated = refused_resume(at_receipt, [unread]).await;
        assert_eq!(repeated, (ended(complete()), vec![1], 2));
        let kept = refused_resume(at_receipt, [unread; 4]).await;
        let given_up = MemberOutcomeV1::NoResult(NoResultV1::Unread);
        assert_eq!(kept, (given_up, vec![1, 2, 3], 4));
    }
}

#[tokio::test]
async fn failed_reads_of_a_resume_leave_the_suffix_its_retries() {
    let mut double = Double::happy();
    let unread = Err(read_refusal(ResumeRefusalV1::Unread));
    double.rebuilds = queue([unread, unread, unread, Ok(())]);
    let completed = SuffixOutcomeV1::Completed(sealed(Some(9)));
    double.suffixes = queue([Err(step(retry())), Ok(completed)]);
    assert_eq!(resume(&mut double, 4).await, ended(complete()));
}

#[tokio::test]
async fn a_read_of_a_resume_that_cannot_pass_is_not_repeated() {
    let deleted = ClaimEndV1::InputDeleted;
    let corrupt = ClaimEndV1::Corrupt;
    let cases = [
        (
            ResumeRefusalV1::Claim(deleted),
            NoResultV1::ClaimEnds(deleted),
        ),
        (
            ResumeRefusalV1::Claim(corrupt),
            NoResultV1::ClaimEnds(corrupt),
        ),
        (ResumeRefusalV1::Stale, NoResultV1::Stale),
        (ResumeRefusalV1::Held, NoResultV1::Poisoned),
    ];
    for at_receipt in [false, true] {
        for (refusal, none) in cases {
            let answered = refused_resume(at_receipt, [read_refusal(refusal)]).await;
            assert_eq!(answered, (MemberOutcomeV1::NoResult(none), Vec::new(), 1));
        }
    }
}

#[tokio::test]
async fn a_resume_is_still_a_guarded_step() {
    let cause = ConsentStopV1::Revoked;
    let consent = ResumeStepRefusalV1::Guard(GuardFailureV1::Consent(cause));
    for at_receipt in [false, true] {
        let stopped = MemberOutcomeV1::ConsentStopped {
            cause,
            result: incomplete(4, None, "revoked", false),
        };
        let answered = refused_resume(at_receipt, [consent]).await;
        assert_eq!(answered, (stopped, Vec::new(), 1));
        let expected = incomplete(4, None, "temporarily-unavailable", true);
        let stale = refused_resume(at_receipt, [STALE_PIN; 4]).await;
        assert_eq!(stale, (ended(expected), vec![1, 2, 3], 4));
    }
}

/// A run over the Fork Timeline the member already has, whose Fork step keeps
/// answering `failure`.
async fn restarted_member(failure: ForkRefusalV1) -> MemberOutcomeV1 {
    let mut double = Double::happy();
    double.forks = (0..4).map(|_| Err(failure)).collect();
    let mut pauses = Pauses::default();
    run_member(&mut double, &mut pauses, claim(), 2, Some(timeline())).await
}

#[tokio::test]
async fn a_restarted_member_keeps_its_fork_timeline_on_every_early_stop() {
    let cause = ConsentStopV1::Revoked;
    let consent = ForkRefusalV1::Guard(GuardFailureV1::Consent(cause));
    let stopped = MemberOutcomeV1::ConsentStopped {
        cause,
        result: failed(Some(timeline()), "revoked", false),
    };
    assert_eq!(restarted_member(consent).await, stopped);
    let stale = ForkRefusalV1::Guard(GuardFailureV1::StalePin);
    assert_eq!(restarted_member(stale).await, unavailable_failed());
    let check = ForkRefusalV1::Check(INCOMPLETE);
    let kept = failed(Some(timeline()), "counterfactual-incomplete", false);
    assert_eq!(restarted_member(check).await, ended(kept));
}

#[tokio::test]
async fn a_resume_must_advance_past_the_held_tick() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(paused(4))]);
    let expected = incomplete(4, None, "internal-safe-failure", false);
    assert_eq!(resume(&mut double, 4).await, ended(expected));
}

/// Stop the process after five committed Ticks and answer what they are.
async fn interrupted() -> Vec<u64> {
    let mut double = Double::happy();
    double.chain = Some(Chain::after_admission(Some(5)));
    assert_eq!(
        run(&mut double).await.0,
        MemberOutcomeV1::NoResult(NoResultV1::Stale)
    );
    double.chain.map(|chain| chain.ticks).unwrap_or_default()
}

#[tokio::test]
async fn a_resume_after_a_stop_mid_suffix_completes_without_recommitting_ticks() {
    let ticks = interrupted().await;
    assert_eq!(ticks, [1, 2, 3, 4, 5]);
    let mut double = Double::happy();
    double.chain = Some(Chain {
        ticks,
        dies_at: None,
    });
    assert_eq!(resume(&mut double, 5).await, ended(complete()));
    assert_eq!(
        double.calls,
        [
            "rebuild",
            "receipt:1",
            "suffix",
            "suffix",
            "suffix",
            "suffix",
            "verify"
        ]
    );
    let committed = double.chain.map(|chain| chain.ticks);
    assert_eq!(committed, Some((1..=9).collect()));
}
