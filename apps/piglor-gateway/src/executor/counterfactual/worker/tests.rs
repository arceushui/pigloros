use std::cell::Cell;

use pos_conformance::counterfactual::result::CounterfactualTerminalStateV1;
use pos_conformance::ReplayClaimV1;
use pos_core::{Hash, TimelineId};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CLAIM: u128 = 0x41;
const TIMELINE: u128 = 0x42;
const TICK: u64 = 9;

const ALL_CODES: [(FailureCodeV1, &str); FailureCodeV1::COUNT] = [
    (
        FailureCodeV1::CounterfactualIncomplete,
        "counterfactual-incomplete",
    ),
    (
        FailureCodeV1::DependencyGraphIncomplete,
        "dependency-graph-incomplete",
    ),
    (FailureCodeV1::IncompatibleProfile, "incompatible-profile"),
    (FailureCodeV1::ArtifactMissing, "artifact-missing"),
    (FailureCodeV1::ArtifactUntrusted, "artifact-untrusted"),
    (
        FailureCodeV1::ReplayClaimInsufficient,
        "replay-claim-insufficient",
    ),
    (FailureCodeV1::AppendConflict, "append-conflict"),
    (FailureCodeV1::InputDeleted, "input-deleted"),
    (FailureCodeV1::Unauthorized, "unauthorized"),
    (FailureCodeV1::ConsentInvalid, "consent-invalid"),
    (
        FailureCodeV1::TemporarilyUnavailable,
        "temporarily-unavailable",
    ),
    (FailureCodeV1::InternalSafeFailure, "internal-safe-failure"),
];

const HOST_ERRORS: [ErasureHostErrorV1; ErasureHostErrorV1::COUNT] = [
    ErasureHostErrorV1::RecoveryUnavailable,
    ErasureHostErrorV1::AccessFrozen,
    ErasureHostErrorV1::StaleGeneration,
    ErasureHostErrorV1::AuthorizationDenied,
    ErasureHostErrorV1::Conflict,
    ErasureHostErrorV1::AdapterFailure,
    ErasureHostErrorV1::ModeBindingStale,
];

fn claim() -> Ulid {
    Ulid::from(CLAIM)
}

fn timeline() -> Ulid {
    Ulid::from(TIMELINE)
}

fn fork() -> TimelineId {
    TimelineId::from_ulid(timeline())
}

fn pending() -> CounterfactualPendingCommitV1 {
    CounterfactualPendingCommitV1 {
        generation: ForkGenerationV1 {
            fork: fork(),
            generation: 1,
        },
        invalidation_digest: Hash::from_bytes([0x11; 32]),
    }
}

const fn code(code: FailureCodeV1, retryable: bool) -> FailureAnswerV1 {
    FailureAnswerV1::Code { code, retryable }
}

const fn terminal(code_value: FailureCodeV1) -> StepFailureV1 {
    StepFailureV1::Terminal(code(code_value, false))
}

fn failure(code_text: &str, retryable: bool) -> FailureV1 {
    FailureV1 {
        code: code_text.to_owned(),
        retryable,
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

fn committed() -> CommittedGenerationV1 {
    CommittedGenerationV1 {
        timeline_id: timeline(),
        fork_generation: 1,
        provenance: provenance(),
    }
}

fn sealed(committed_through_tick: Option<u64>) -> CounterfactualResultV1 {
    CounterfactualResultV1 {
        result_id: [5; 16],
        plan_digest: [6; 32],
        fork_id: [7; 16],
        fork_generation: 1,
        first_tick: 1,
        horizon_tick: TICK,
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

fn spend(ledger: &mut AttemptLedgerV1, failure: StepFailureV1, times: u32) -> Vec<NextStepV1> {
    (0..times).map(|_| next_step(failure, ledger)).collect()
}

#[test]
fn a_retry_repeats_the_step_three_times_then_ends_with_its_answer() {
    let then = code(FailureCodeV1::TemporarilyUnavailable, true);
    let failure = StepFailureV1::Retry { then };
    let mut ledger = AttemptLedgerV1::default();
    assert_eq!(
        spend(&mut ledger, failure, 4),
        vec![
            NextStepV1::RepeatStep,
            NextStepV1::RepeatStep,
            NextStepV1::RepeatStep,
            NextStepV1::End(then),
        ]
    );
    assert_eq!(RETRY_BOUND, 3);
}

#[test]
fn a_restart_starts_three_new_attempts_then_ends_with_its_answer() {
    let then = code(FailureCodeV1::AppendConflict, true);
    let failure = StepFailureV1::Restart { then };
    let mut ledger = AttemptLedgerV1::default();
    assert_eq!(
        spend(&mut ledger, failure, 4),
        vec![
            NextStepV1::NewAttempt,
            NextStepV1::NewAttempt,
            NextStepV1::NewAttempt,
            NextStepV1::End(then),
        ]
    );
}

#[test]
fn a_pending_commit_resolves_three_times_then_ends_with_its_answer() {
    let then = code(FailureCodeV1::TemporarilyUnavailable, true);
    let failure = StepFailureV1::ResolvePending {
        pending: pending(),
        then,
    };
    let mut ledger = AttemptLedgerV1::default();
    let again = NextStepV1::ResolveAgain(pending());
    assert_eq!(
        spend(&mut ledger, failure, 4),
        vec![again, again, again, NextStepV1::End(then)]
    );
}

fn exhaust(ledger: &mut AttemptLedgerV1, failure: StepFailureV1, then: FailureAnswerV1) {
    spend(ledger, failure, 3);
    assert_eq!(next_step(failure, ledger), NextStepV1::End(then));
}

#[test]
fn an_exhausted_restart_budget_leaves_the_resolve_and_retry_budgets_whole() {
    let then = code(FailureCodeV1::AppendConflict, true);
    let mut ledger = AttemptLedgerV1::default();
    exhaust(&mut ledger, StepFailureV1::Restart { then }, then);
    let resolve = StepFailureV1::ResolvePending {
        pending: pending(),
        then,
    };
    assert_eq!(
        spend(&mut ledger, resolve, 3),
        vec![NextStepV1::ResolveAgain(pending()); 3]
    );
    assert_eq!(
        spend(&mut ledger, StepFailureV1::Retry { then }, 3),
        vec![NextStepV1::RepeatStep; 3]
    );
}

#[test]
fn an_exhausted_resolve_budget_leaves_the_restart_and_retry_budgets_whole() {
    let then = code(FailureCodeV1::TemporarilyUnavailable, true);
    let mut ledger = AttemptLedgerV1::default();
    let resolve = StepFailureV1::ResolvePending {
        pending: pending(),
        then,
    };
    exhaust(&mut ledger, resolve, then);
    assert_eq!(
        spend(&mut ledger, StepFailureV1::Restart { then }, 3),
        vec![NextStepV1::NewAttempt; 3]
    );
    assert_eq!(
        spend(&mut ledger, StepFailureV1::Retry { then }, 3),
        vec![NextStepV1::RepeatStep; 3]
    );
}

#[test]
fn an_exhausted_retry_budget_leaves_the_restart_and_resolve_budgets_whole() {
    let then = code(FailureCodeV1::InternalSafeFailure, false);
    let mut ledger = AttemptLedgerV1::default();
    exhaust(&mut ledger, StepFailureV1::Retry { then }, then);
    assert_eq!(
        spend(&mut ledger, StepFailureV1::Restart { then }, 3),
        vec![NextStepV1::NewAttempt; 3]
    );
    let resolve = StepFailureV1::ResolvePending {
        pending: pending(),
        then,
    };
    assert_eq!(
        spend(&mut ledger, resolve, 3),
        vec![NextStepV1::ResolveAgain(pending()); 3]
    );
}

#[test]
fn a_stale_binding_stops_and_a_terminal_answer_ends_without_spending() {
    let mut ledger = AttemptLedgerV1::default();
    assert_eq!(
        next_step(StepFailureV1::StaleStop, &mut ledger),
        NextStepV1::Stop
    );
    let answer = code(FailureCodeV1::Unauthorized, false);
    assert_eq!(
        next_step(StepFailureV1::Terminal(answer), &mut ledger),
        NextStepV1::End(answer)
    );
    assert_eq!(ledger, AttemptLedgerV1::default());
}

#[test]
fn a_stale_pin_retries_and_ends_temporarily_unavailable() {
    assert_eq!(
        stale_pin(),
        StepFailureV1::Retry {
            then: code(FailureCodeV1::TemporarilyUnavailable, true),
        }
    );
}

fn next_failure_code(code: FailureCodeV1) -> Option<FailureCodeV1> {
    match code {
        FailureCodeV1::CounterfactualIncomplete => Some(FailureCodeV1::DependencyGraphIncomplete),
        FailureCodeV1::DependencyGraphIncomplete => Some(FailureCodeV1::IncompatibleProfile),
        FailureCodeV1::IncompatibleProfile => Some(FailureCodeV1::ArtifactMissing),
        FailureCodeV1::ArtifactMissing => Some(FailureCodeV1::ArtifactUntrusted),
        FailureCodeV1::ArtifactUntrusted => Some(FailureCodeV1::ReplayClaimInsufficient),
        FailureCodeV1::ReplayClaimInsufficient => Some(FailureCodeV1::AppendConflict),
        FailureCodeV1::AppendConflict => Some(FailureCodeV1::InputDeleted),
        FailureCodeV1::InputDeleted => Some(FailureCodeV1::Unauthorized),
        FailureCodeV1::Unauthorized => Some(FailureCodeV1::ConsentInvalid),
        FailureCodeV1::ConsentInvalid => Some(FailureCodeV1::TemporarilyUnavailable),
        FailureCodeV1::TemporarilyUnavailable => Some(FailureCodeV1::InternalSafeFailure),
        FailureCodeV1::InternalSafeFailure => None,
    }
}

#[test]
fn the_code_table_walks_every_variant_in_declaration_order() {
    let mut walked = vec![ALL_CODES[0].0];
    while let Some(next) = next_failure_code(walked[walked.len() - 1]) {
        assert_eq!(next as usize, walked[walked.len() - 1] as usize + 1);
        walked.push(next);
    }
    assert_eq!(walked.len(), FailureCodeV1::COUNT);
    assert_eq!(walked[walked.len() - 1] as usize, FailureCodeV1::COUNT - 1);
    assert_eq!(walked, ALL_CODES.map(|(closed, _)| closed));
}

#[test]
fn every_closed_code_has_its_wire_text() {
    for (index, (closed, text)) in ALL_CODES.into_iter().enumerate() {
        assert_eq!(closed as usize, index);
        assert_eq!(failure_code_text(closed), text);
    }
}

#[test]
fn an_answer_with_a_code_keeps_its_retryable_flag() {
    assert_eq!(
        answer_failure(code(FailureCodeV1::AppendConflict, true), false),
        failure("append-conflict", true)
    );
    assert_eq!(
        answer_failure(code(FailureCodeV1::Unauthorized, false), true),
        failure("unauthorized", false)
    );
}

#[test]
fn input_deleted_if_erased_decides_on_the_erasure() {
    let answer = FailureAnswerV1::InputDeletedIfErased;
    assert_eq!(
        answer_failure(answer, true),
        failure("input-deleted", false)
    );
    assert_eq!(
        answer_failure(answer, false),
        failure("internal-safe-failure", false)
    );
}

#[test]
fn a_consent_stop_records_its_code_and_is_never_retryable() {
    assert_eq!(ConsentStopV1::Revoked.failure(), failure("revoked", false));
    assert_eq!(
        ConsentStopV1::NotFound.failure(),
        failure("consent-invalid", false)
    );
}

fn transient() -> StepFailureV1 {
    StepFailureV1::Retry {
        then: code(FailureCodeV1::CounterfactualIncomplete, false),
    }
}

#[test]
fn a_host_error_maps_to_its_step_failure() {
    let mapped = HOST_ERRORS.map(|error| host_failure(error, transient()));
    assert_eq!(
        mapped,
        [
            transient(),
            terminal(FailureCodeV1::InputDeleted),
            transient(),
            terminal(FailureCodeV1::TemporarilyUnavailable),
            terminal(FailureCodeV1::InternalSafeFailure),
            transient(),
            StepFailureV1::StaleStop,
        ]
    );
}

#[test]
fn a_lending_refusal_retries_what_is_transient() {
    let mapped = HOST_ERRORS.map(lending_failure);
    assert_eq!(
        mapped,
        [
            stale_pin(),
            terminal(FailureCodeV1::InputDeleted),
            stale_pin(),
            terminal(FailureCodeV1::TemporarilyUnavailable),
            terminal(FailureCodeV1::InternalSafeFailure),
            stale_pin(),
            StepFailureV1::StaleStop,
        ]
    );
}

#[test]
fn a_refused_resolve_lending_keeps_the_pending_commit() {
    let resolve = StepFailureV1::ResolvePending {
        pending: pending(),
        then: code(FailureCodeV1::TemporarilyUnavailable, true),
    };
    let mapped = HOST_ERRORS.map(|error| resolve_lending_failure(error, pending()));
    assert_eq!(
        mapped,
        [
            resolve,
            terminal(FailureCodeV1::InputDeleted),
            resolve,
            terminal(FailureCodeV1::TemporarilyUnavailable),
            terminal(FailureCodeV1::InternalSafeFailure),
            resolve,
            StepFailureV1::StaleStop,
        ]
    );
}

#[test]
fn a_refused_creation_asks_the_probe_only_for_unavailable_recovery() {
    let probes = Cell::new(0_u32);
    let probe = || {
        probes.set(probes.get() + 1);
        true
    };
    for error in HOST_ERRORS.into_iter().skip(1) {
        assert_eq!(
            creation_failure(error, probe),
            WorkerFailureV1::Step(lending_failure(error))
        );
    }
    assert_eq!(probes.get(), 0);
    assert_eq!(
        creation_failure(ErasureHostErrorV1::RecoveryUnavailable, probe),
        WorkerFailureV1::PoisonedStop
    );
    assert_eq!(probes.get(), 1);
}

#[test]
fn unavailable_recovery_without_poison_retries_then_ends_internal() {
    assert_eq!(
        creation_failure(ErasureHostErrorV1::RecoveryUnavailable, || false),
        WorkerFailureV1::Step(StepFailureV1::Retry {
            then: code(FailureCodeV1::InternalSafeFailure, false),
        })
    );
}

#[test]
fn an_unmoved_revocation_epoch_passes_and_a_moved_one_restarts() {
    let moved = Err(StepFailureV1::Restart {
        then: code(FailureCodeV1::AppendConflict, true),
    });
    assert_eq!(revocation_unmoved(4, 4), Ok(()));
    assert_eq!(revocation_unmoved(4, 5), moved);
    assert_eq!(revocation_unmoved(5, 4), moved);
}

const fn generation(fork: TimelineId, generation: u64) -> ForkGenerationV1 {
    ForkGenerationV1 { fork, generation }
}

#[test]
fn a_fork_without_a_committed_generation_is_free() {
    assert_eq!(first_generation_free(Ok(generation(fork(), 0))), Ok(()));
    assert_eq!(
        first_generation_free(Err(CounterfactualStoreErrorV1::ForkNotFound)),
        Ok(())
    );
}

#[test]
fn a_committed_generation_ends_append_conflict() {
    assert_eq!(
        first_generation_free(Ok(generation(fork(), 1))),
        Err(StepFailureV1::Terminal(code(
            FailureCodeV1::AppendConflict,
            true
        )))
    );
}

#[test]
fn another_store_error_of_the_generation_read_maps_like_any_store_error() {
    assert_eq!(
        first_generation_free(Err(CounterfactualStoreErrorV1::StorageFailure)),
        Err(StepFailureV1::from(
            CounterfactualStoreErrorV1::StorageFailure
        ))
    );
    assert_eq!(
        first_generation_free(Err(CounterfactualStoreErrorV1::ModeBindingStale)),
        Err(StepFailureV1::StaleStop)
    );
}

const MATCHING: PlanComparisonV1 = PlanComparisonV1 {
    plan_digest: true,
    profile: true,
};

#[test]
fn a_rebuilt_plan_that_still_matches_passes_the_pre_fork_check() {
    assert_eq!(pre_fork_check(MATCHING), Ok(()));
}

#[test]
fn a_changed_profile_ends_incompatible_even_with_an_equal_digest() {
    let comparison = PlanComparisonV1 {
        profile: false,
        ..MATCHING
    };
    assert_eq!(
        pre_fork_check(comparison),
        Err(code(FailureCodeV1::IncompatibleProfile, false))
    );
}

#[test]
fn a_changed_profile_wins_over_a_changed_digest() {
    let comparison = PlanComparisonV1 {
        plan_digest: false,
        profile: false,
    };
    assert_eq!(
        pre_fork_check(comparison),
        Err(code(FailureCodeV1::IncompatibleProfile, false))
    );
}

#[test]
fn a_digest_that_differs_alone_ends_internal() {
    let comparison = PlanComparisonV1 {
        plan_digest: false,
        ..MATCHING
    };
    assert_eq!(
        pre_fork_check(comparison),
        Err(code(FailureCodeV1::InternalSafeFailure, false))
    );
}

fn round_trip(result: &MemberResultV1) -> TestResult<MemberResultV1> {
    Ok(MemberResultV1::from_payload(&result.to_payload()?)?)
}

#[test]
fn a_failed_result_has_no_generation_and_round_trips() -> TestResult {
    let result = failed_result(claim(), 2, None, failure("input-deleted", false));
    assert_eq!(
        result,
        MemberResultV1 {
            claim_event_id: claim(),
            member: 2,
            state: MemberStateV1::Failed,
            timeline_id: None,
            fork_generation: None,
            committed_through_tick: None,
            suffix_digest: None,
            cfr1_digest: None,
            failure: Some(failure("input-deleted", false)),
            fork_provenance: None,
        }
    );
    assert_eq!(round_trip(&result)?, result);
    Ok(())
}

#[test]
fn a_failed_result_keeps_the_timeline_of_a_member_whose_admission_failed() -> TestResult {
    let result = failed_result(claim(), 0, Some(timeline()), failure("unauthorized", false));
    assert_eq!(result.timeline_id, Some(timeline()));
    assert_eq!(round_trip(&result)?, result);
    Ok(())
}

#[test]
fn an_incomplete_result_carries_the_generation_and_the_tick() -> TestResult {
    let result = incomplete_result(
        claim(),
        1,
        &committed(),
        TICK,
        Some([14; 32]),
        failure("counterfactual-incomplete", false),
    );
    assert_eq!(
        result,
        MemberResultV1 {
            claim_event_id: claim(),
            member: 1,
            state: MemberStateV1::Incomplete,
            timeline_id: Some(timeline()),
            fork_generation: Some(1),
            committed_through_tick: Some(TICK),
            suffix_digest: None,
            cfr1_digest: Some([14; 32]),
            failure: Some(failure("counterfactual-incomplete", false)),
            fork_provenance: Some(provenance()),
        }
    );
    assert_eq!(round_trip(&result)?, result);
    Ok(())
}

#[test]
fn an_incomplete_result_without_a_sealed_result_has_no_digest() -> TestResult {
    let result = incomplete_result(
        claim(),
        1,
        &committed(),
        TICK,
        None,
        failure("revoked", false),
    );
    assert_eq!(result.cfr1_digest, None);
    assert_eq!(round_trip(&result)?, result);
    Ok(())
}

#[test]
fn a_complete_result_takes_its_digests_from_the_sealed_result() -> TestResult {
    let result = complete_result(claim(), 3, &committed(), &sealed(Some(TICK)))
        .map_err(|failure| format!("{failure:?}"))?;
    assert_eq!(
        result,
        MemberResultV1 {
            claim_event_id: claim(),
            member: 3,
            state: MemberStateV1::Complete,
            timeline_id: Some(timeline()),
            fork_generation: Some(1),
            committed_through_tick: Some(TICK),
            suffix_digest: Some([8; 32]),
            cfr1_digest: Some([14; 32]),
            failure: None,
            fork_provenance: Some(provenance()),
        }
    );
    assert_eq!(round_trip(&result)?, result);
    Ok(())
}

#[test]
fn a_sealed_result_without_a_committed_tick_is_an_internal_failure() {
    let internal = terminal(FailureCodeV1::InternalSafeFailure);
    assert_eq!(sealed_tick(&sealed(Some(TICK))), Ok(TICK));
    assert_eq!(sealed_tick(&sealed(None)), Err(internal));
    assert_eq!(
        complete_result(claim(), 0, &committed(), &sealed(None)),
        Err(internal)
    );
}

#[test]
fn a_result_that_did_not_complete_is_an_internal_failure_even_with_a_tick() {
    for terminal_state in [
        CounterfactualTerminalStateV1::Failed,
        CounterfactualTerminalStateV1::SafeStopped,
    ] {
        let result = CounterfactualResultV1 {
            terminal_state,
            ..sealed(Some(TICK))
        };
        assert_eq!(
            complete_result(claim(), 0, &committed(), &result),
            Err(terminal(FailureCodeV1::InternalSafeFailure))
        );
    }
}

#[test]
fn an_ensemble_is_complete_only_when_every_member_is() {
    use MemberStateV1::{Complete, Failed, Incomplete};
    assert_eq!(ensemble_state(&[Complete, Complete]), Complete);
    assert_eq!(ensemble_state(&[Failed, Failed, Failed]), Failed);
    assert_eq!(ensemble_state(&[Complete, Failed]), Incomplete);
    assert_eq!(ensemble_state(&[Complete, Incomplete]), Incomplete);
    assert_eq!(ensemble_state(&[Failed, Incomplete]), Incomplete);
    assert_eq!(ensemble_state(&[Incomplete]), Incomplete);
}

#[test]
fn an_ensemble_without_members_is_failed() {
    assert_eq!(ensemble_state(&[]), MemberStateV1::Failed);
}

fn marker(end: ClaimEndV1) -> (MemberStateV1, Option<String>) {
    let marker = terminal_marker(claim(), end);
    assert_eq!(marker.claim_event_id, claim());
    (marker.state, marker.code)
}

#[test]
fn a_settled_claim_carries_its_state_and_no_code() {
    assert_eq!(
        marker(ClaimEndV1::Settled(MemberStateV1::Incomplete)),
        (MemberStateV1::Incomplete, None)
    );
    assert_eq!(
        marker(ClaimEndV1::Settled(MemberStateV1::Complete)),
        (MemberStateV1::Complete, None)
    );
    assert_eq!(
        marker(ClaimEndV1::Settled(MemberStateV1::Failed)),
        (MemberStateV1::Failed, None)
    );
}

#[test]
fn a_consent_stop_is_failed_before_a_commit_and_incomplete_after() {
    let stopped = |cause, committed| ClaimEndV1::ConsentStopped { cause, committed };
    assert_eq!(
        marker(stopped(ConsentStopV1::Revoked, false)),
        (MemberStateV1::Failed, Some("revoked".to_owned()))
    );
    assert_eq!(
        marker(stopped(ConsentStopV1::Revoked, true)),
        (MemberStateV1::Incomplete, Some("revoked".to_owned()))
    );
    assert_eq!(
        marker(stopped(ConsentStopV1::NotFound, true)),
        (
            MemberStateV1::Incomplete,
            Some("consent-invalid".to_owned())
        )
    );
}

#[test]
fn an_erased_or_corrupt_claim_ends_failed_with_its_code() {
    assert_eq!(
        marker(ClaimEndV1::InputDeleted),
        (MemberStateV1::Failed, Some("input-deleted".to_owned()))
    );
    assert_eq!(
        marker(ClaimEndV1::Corrupt),
        (
            MemberStateV1::Failed,
            Some("internal-safe-failure".to_owned())
        )
    );
}

#[test]
fn every_marker_encodes_and_decodes() -> TestResult {
    let ends = [
        ClaimEndV1::Settled(MemberStateV1::Complete),
        ClaimEndV1::Settled(MemberStateV1::Incomplete),
        ClaimEndV1::Settled(MemberStateV1::Failed),
        ClaimEndV1::ConsentStopped {
            cause: ConsentStopV1::Revoked,
            committed: true,
        },
        ClaimEndV1::ConsentStopped {
            cause: ConsentStopV1::NotFound,
            committed: false,
        },
        ClaimEndV1::InputDeleted,
        ClaimEndV1::Corrupt,
    ];
    for end in ends {
        let made = terminal_marker(claim(), end);
        assert_eq!(TerminalMarkerV1::from_payload(&made.to_payload()?)?, made);
    }
    Ok(())
}
