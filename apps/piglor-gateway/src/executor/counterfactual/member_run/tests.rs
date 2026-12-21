use std::collections::VecDeque;

use pos_conformance::counterfactual::result::CounterfactualTerminalStateV1;
use pos_conformance::ReplayClaimV1;
use pos_core::{Hash, TimelineId};

use super::super::records::MemberStateV1;
use super::*;

const CLAIM: u128 = 0x41;
const TIMELINE: u128 = 0x42;

const UNAVAILABLE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::TemporarilyUnavailable,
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

fn pending() -> CounterfactualPendingCommitV1 {
    CounterfactualPendingCommitV1 {
        generation: ForkGenerationV1 {
            fork: TimelineId::from_ulid(timeline()),
            generation: 1,
        },
        invalidation_digest: Hash::from_bytes([0x11; 32]),
    }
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
    }
}

fn incomplete(tick: u64, cfr1_digest: Option<[u8; 32]>, code: &str) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id: claim(),
        member: 2,
        state: MemberStateV1::Incomplete,
        timeline_id: Some(timeline()),
        fork_generation: Some(1),
        committed_through_tick: Some(tick),
        suffix_digest: None,
        cfr1_digest,
        failure: Some(failure(code, false)),
        fork_provenance: Some(provenance()),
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
    suffixes: VecDeque<Result<SuffixOutcomeV1, GuardFailureV1>>,
    verifies: VecDeque<Result<(), GuardFailureV1>>,
    poisoned: bool,
    erased: bool,
    calls: Vec<String>,
}

impl Double {
    fn happy() -> Self {
        Self {
            forks: queue([Ok(timeline())]),
            reads: queue([Ok(read(None))]),
            declares: queue([Ok(())]),
            publishes: queue([Ok(())]),
            admits: queue([Ok(admitted())]),
            resolves: VecDeque::new(),
            suffixes: queue([Ok(SuffixOutcomeV1::Completed(sealed(Some(9))))]),
            verifies: queue([Ok(())]),
            poisoned: false,
            erased: false,
            calls: Vec::new(),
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
        _pending: CounterfactualPendingCommitV1,
    ) -> Result<AdmittedV1, GuardFailureV1> {
        self.log("resolve");
        self.resolves
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }

    async fn suffix_step(&mut self) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        self.log("suffix");
        self.suffixes
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }

    async fn verify_recorded_graph(&mut self) -> Result<(), GuardFailureV1> {
        self.log("verify");
        self.verifies
            .pop_front()
            .unwrap_or(Err(GuardFailureV1::StalePin))
    }
}

#[derive(Default)]
struct Pauses(Vec<u32>);

impl BackoffV1 for Pauses {
    async fn pause(&mut self, repeats: u32) {
        self.0.push(repeats);
    }
}

async fn run(double: &mut Double) -> (MemberOutcomeV1, Vec<u32>) {
    let mut pauses = Pauses::default();
    let outcome = run_member(double, &mut pauses, claim(), 2).await;
    (outcome, pauses.0)
}

fn count(double: &Double, call: &str) -> usize {
    double.calls.iter().filter(|logged| *logged == call).count()
}

#[tokio::test]
async fn a_run_without_failure_completes_in_the_guarded_order() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(SuffixOutcomeV1::Paused {
            committed_through_tick: 4,
        }),
        Ok(SuffixOutcomeV1::Completed(sealed(Some(9)))),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::Ended(complete()));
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
async fn a_failed_step_repeats_after_a_pause() {
    let mut double = Double::happy();
    double.publishes = queue([Err(step(retry())), Ok(())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::Ended(complete()));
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
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(Some(timeline()), "temporarily-unavailable", true))
    );
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "publish:5"), 4);
}

#[tokio::test]
async fn a_restart_reads_again_and_marks_the_read_restarted() {
    let mut double = Double::happy();
    double.reads = queue([Ok(read(None)), Ok(read(Some(Ok(generation(0)))))]);
    double.publishes = queue([Err(step(restart())), Ok(())]);
    double.declares = queue([Ok(()), Ok(())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::Ended(complete()));
    assert_eq!(pauses, [1]);
    assert_eq!(count(&double, "read:false"), 1);
    assert_eq!(count(&double, "read:true"), 1);
    assert_eq!(count(&double, "declare"), 2);
    assert_eq!(count(&double, "fork"), 1);
}

#[tokio::test]
async fn restarts_are_bounded_and_end_with_their_answer() {
    let mut double = Double::happy();
    double.reads = queue([
        Ok(read(None)),
        Ok(read(None)),
        Ok(read(None)),
        Ok(read(None)),
    ]);
    double.declares = queue([Ok(()), Ok(()), Ok(()), Ok(())]);
    double.publishes = queue([
        Err(step(restart())),
        Err(step(restart())),
        Err(step(restart())),
        Err(step(restart())),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(Some(timeline()), "temporarily-unavailable", true))
    );
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "read:true"), 3);
}

#[tokio::test]
async fn a_restart_that_finds_a_committed_generation_ends_append_conflict() {
    let mut double = Double::happy();
    double.reads = queue([Ok(read(None)), Ok(read(Some(Ok(generation(1)))))]);
    double.declares = queue([Ok(())]);
    double.publishes = queue([Err(step(restart()))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(Some(timeline()), "append-conflict", true))
    );
    assert_eq!(count(&double, "publish:5"), 1);
}

#[tokio::test]
async fn a_generation_read_that_fails_repeats_the_read_and_a_missing_fork_goes_on() {
    let mut double = Double::happy();
    double.reads = queue([
        Ok(read(None)),
        Ok(read(Some(Err(CounterfactualStoreErrorV1::StorageFailure)))),
        Ok(read(Some(Err(CounterfactualStoreErrorV1::ForkNotFound)))),
    ]);
    double.declares = queue([Ok(()), Ok(())]);
    double.publishes = queue([Err(step(restart())), Ok(())]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::Ended(complete()));
    assert_eq!(pauses, [1, 2]);
    assert_eq!(count(&double, "read:true"), 2);
}

#[tokio::test]
async fn an_unknown_commit_resolves_and_never_admits_again() {
    let mut double = Double::happy();
    double.admits = queue([Err(step(StepFailureV1::ResolvePending {
        pending: pending(),
        then: UNAVAILABLE,
    }))]);
    double.resolves = queue([
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
        Err(step(retry())),
        Ok(admitted()),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::Ended(complete()));
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "admit:5"), 1);
    assert_eq!(count(&double, "resolve"), 3);
}

#[tokio::test]
async fn a_resolve_that_keeps_failing_ends_the_member_with_its_answer() {
    let mut double = Double::happy();
    double.admits = queue([Err(step(StepFailureV1::ResolvePending {
        pending: pending(),
        then: UNAVAILABLE,
    }))]);
    double.resolves = queue([
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
        Err(GuardFailureV1::Lending(ErasureHostErrorV1::AdapterFailure)),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(Some(timeline()), "temporarily-unavailable", true))
    );
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "resolve"), 3);
}

#[tokio::test]
async fn a_resolve_outside_admission_ends_internal() {
    let mut double = Double::happy();
    double.publishes = queue([Err(step(StepFailureV1::ResolvePending {
        pending: pending(),
        then: UNAVAILABLE,
    }))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(Some(timeline()), "internal-safe-failure", false))
    );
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
        MemberOutcomeV1::Ended(failed(Some(timeline()), "input-deleted", false))
    );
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
        Ok(SuffixOutcomeV1::Paused {
            committed_through_tick: 4,
        }),
        Err(GuardFailureV1::Consent(ConsentStopV1::NotFound)),
    ]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::ConsentStopped {
            cause: ConsentStopV1::NotFound,
            result: incomplete(4, None, "consent-invalid"),
        }
    );
}

#[tokio::test]
async fn a_stale_pin_that_never_clears_ends_temporarily_unavailable() {
    let mut double = Double::happy();
    double.reads = VecDeque::new();
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(Some(timeline()), "temporarily-unavailable", true))
    );
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "read:false"), 4);
}

#[tokio::test]
async fn a_stale_binding_stops_the_process_without_a_result() {
    let mut double = Double::happy();
    double.declares = queue([Err(StepFailureV1::StaleStop)]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::StaleStopped);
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
    assert_eq!(outcome, MemberOutcomeV1::PoisonedStopped);
    assert!(pauses.is_empty());
    assert_eq!(double.calls, ["fork", "poisoned"]);
}

#[tokio::test]
async fn an_unavailable_recovery_on_a_healthy_host_retries_then_ends_internal() {
    let mut double = Double::happy();
    double.forks = queue([
        Err(ForkRefusalV1::Create(
            ErasureHostErrorV1::RecoveryUnavailable,
        )),
        Err(ForkRefusalV1::Create(
            ErasureHostErrorV1::RecoveryUnavailable,
        )),
        Err(ForkRefusalV1::Create(
            ErasureHostErrorV1::RecoveryUnavailable,
        )),
        Err(ForkRefusalV1::Create(
            ErasureHostErrorV1::RecoveryUnavailable,
        )),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(None, "internal-safe-failure", false))
    );
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(count(&double, "poisoned"), 4);
}

#[tokio::test]
async fn a_frozen_fork_creation_ends_input_deleted_without_asking_the_probe() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Create(ErasureHostErrorV1::AccessFrozen))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(None, "input-deleted", false))
    );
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
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(None, "incompatible-profile", false))
    );
    assert_eq!(double.calls, ["fork"]);
}

#[tokio::test]
async fn a_consent_stop_before_the_fork_has_no_timeline() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(GuardFailureV1::Consent(
        ConsentStopV1::NotFound,
    )))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::ConsentStopped {
            cause: ConsentStopV1::NotFound,
            result: failed(None, "consent-invalid", false),
        }
    );
}

#[tokio::test]
async fn a_restart_asked_before_the_fork_exists_ends_internal() {
    let mut double = Double::happy();
    double.forks = queue([Err(ForkRefusalV1::Guard(step(restart())))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(failed(None, "internal-safe-failure", false))
    );
}

#[tokio::test]
async fn an_erased_input_is_asked_only_for_the_answer_that_depends_on_it() {
    let erased = FailureAnswerV1::InputDeletedIfErased;
    for (is_erased, code) in [(true, "input-deleted"), (false, "internal-safe-failure")] {
        let mut double = Double::happy();
        double.erased = is_erased;
        double.declares = queue([Err(StepFailureV1::Terminal(erased))]);
        let (outcome, _) = run(&mut double).await;
        assert_eq!(
            outcome,
            MemberOutcomeV1::Ended(failed(Some(timeline()), code, false))
        );
        assert_eq!(count(&double, "erased"), 1);
    }
}

#[tokio::test]
async fn a_sealed_failed_tick_ends_incomplete_with_the_sealed_digest() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(SuffixOutcomeV1::Paused {
            committed_through_tick: 4,
        }),
        Ok(SuffixOutcomeV1::Failed {
            failure: StepFailureV1::Terminal(INCOMPLETE),
            result: sealed(Some(7)),
        }),
    ]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(incomplete(7, Some([14; 32]), "counterfactual-incomplete"))
    );
}

#[tokio::test]
async fn a_sealed_failed_tick_that_retries_calls_the_suffix_again() {
    let mut double = Double::happy();
    double.suffixes = queue([
        Ok(SuffixOutcomeV1::Failed {
            failure: retry(),
            result: sealed(Some(2)),
        }),
        Ok(SuffixOutcomeV1::Completed(sealed(Some(9)))),
    ]);
    let (outcome, pauses) = run(&mut double).await;
    assert_eq!(outcome, MemberOutcomeV1::Ended(complete()));
    assert_eq!(pauses, [1]);
    assert_eq!(count(&double, "suffix"), 2);
}

#[tokio::test]
async fn a_recorded_graph_that_differs_ends_incomplete_with_the_sealed_digest() {
    let mut double = Double::happy();
    double.verifies = queue([Err(step(StepFailureV1::Terminal(INCOMPLETE)))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(incomplete(9, Some([14; 32]), "counterfactual-incomplete"))
    );
}

#[tokio::test]
async fn a_completed_result_without_a_tick_ends_internal() {
    let mut double = Double::happy();
    double.suffixes = queue([Ok(SuffixOutcomeV1::Completed(sealed(None)))]);
    let (outcome, _) = run(&mut double).await;
    assert_eq!(
        outcome,
        MemberOutcomeV1::Ended(incomplete(1, Some([14; 32]), "internal-safe-failure"))
    );
}
