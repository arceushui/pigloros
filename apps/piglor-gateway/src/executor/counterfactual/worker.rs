//! The decisions of the counterfactual worker, free of I/O.
//!
//! Each function answers one question the worker asks between guarded steps:
//! what to do after a failed step, how a host error ends a member, whether a
//! host epoch or a Fork generation moved, whether the rebuilt plan still
//! matches, and which result and marker records end a member or a claim.

use pos_conformance::counterfactual::result::{
    CounterfactualResultV1, CounterfactualTerminalStateV1,
};
use pos_core::{CounterfactualStoreErrorV1, ErasureHostErrorV1, ForkGenerationV1};
use pos_runtime::counterfactual::coordinator::CounterfactualPendingCommitV1;
use ulid::Ulid;

use super::{
    records::{
        FailureV1, ForkProvenanceV1, MemberLabelsV1, MemberResultV1, MemberStateV1,
        TerminalMarkerV1,
    },
    run::{FailureAnswerV1, FailureCodeV1, StepFailureV1},
};

/// The most times one kind of repeat is spent before the member ends.
pub const RETRY_BOUND: u32 = 3;

const INTERNAL: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
};
const INCOMPATIBLE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::IncompatibleProfile,
    retryable: false,
};
const TEMPORARILY_UNAVAILABLE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::TemporarilyUnavailable,
    retryable: true,
};
const INPUT_DELETED: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InputDeleted,
    retryable: false,
};
const UNAVAILABLE_FINAL: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::TemporarilyUnavailable,
    retryable: false,
};
const APPEND_CONFLICT: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::AppendConflict,
    retryable: true,
};

/// How many repeats of each kind a member has used.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AttemptLedgerV1 {
    retries: u32,
    restarts: u32,
    resolves: u32,
}

/// What the worker does after a step failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextStepV1 {
    /// Call the same step again.
    RepeatStep,
    /// Start a new attempt from the guarded read.
    NewAttempt,
    /// Resolve the pending commit again; never admit again.
    ResolveAgain(CounterfactualPendingCommitV1),
    /// Write nothing and stop the process.
    Stop,
    /// End the member with this answer.
    End(FailureAnswerV1),
}

const fn bounded(used: &mut u32, repeat: NextStepV1, then: FailureAnswerV1) -> NextStepV1 {
    if *used < RETRY_BOUND {
        *used += 1;
        repeat
    } else {
        NextStepV1::End(then)
    }
}

/// Decide what follows `failure`, spending one repeat of its kind.
#[must_use]
pub const fn next_step(failure: StepFailureV1, ledger: &mut AttemptLedgerV1) -> NextStepV1 {
    match failure {
        StepFailureV1::Retry { then } => bounded(&mut ledger.retries, NextStepV1::RepeatStep, then),
        StepFailureV1::Restart { then } => {
            bounded(&mut ledger.restarts, NextStepV1::NewAttempt, then)
        }
        StepFailureV1::ResolvePending { pending, then } => bounded(
            &mut ledger.resolves,
            NextStepV1::ResolveAgain(pending),
            then,
        ),
        StepFailureV1::StaleStop => NextStepV1::Stop,
        StepFailureV1::Terminal(answer) => NextStepV1::End(answer),
    }
}

/// The step failure of a pin the authority could not bring current.
#[must_use]
pub const fn stale_pin() -> StepFailureV1 {
    StepFailureV1::Retry {
        then: TEMPORARILY_UNAVAILABLE,
    }
}

/// The `failure.code` text of a closed code.
#[must_use]
pub const fn failure_code_text(code: FailureCodeV1) -> &'static str {
    match code {
        FailureCodeV1::CounterfactualIncomplete => "counterfactual-incomplete",
        FailureCodeV1::DependencyGraphIncomplete => "dependency-graph-incomplete",
        FailureCodeV1::IncompatibleProfile => "incompatible-profile",
        FailureCodeV1::ArtifactMissing => "artifact-missing",
        FailureCodeV1::ArtifactUntrusted => "artifact-untrusted",
        FailureCodeV1::ReplayClaimInsufficient => "replay-claim-insufficient",
        FailureCodeV1::AppendConflict => "append-conflict",
        FailureCodeV1::InputDeleted => "input-deleted",
        FailureCodeV1::Unauthorized => "unauthorized",
        FailureCodeV1::ConsentInvalid => "consent-invalid",
        FailureCodeV1::TemporarilyUnavailable => "temporarily-unavailable",
        FailureCodeV1::InternalSafeFailure => "internal-safe-failure",
    }
}

/// The failure a member records for `answer`.
///
/// `erased` says whether the member's Fork Timeline or parent is erased, which
/// decides [`FailureAnswerV1::InputDeletedIfErased`].
#[must_use]
pub fn answer_failure(answer: FailureAnswerV1, erased: bool) -> FailureV1 {
    let (code, retryable) = match answer {
        FailureAnswerV1::Code { code, retryable } => (code, retryable),
        FailureAnswerV1::InputDeletedIfErased if erased => (FailureCodeV1::InputDeleted, false),
        FailureAnswerV1::InputDeletedIfErased => (FailureCodeV1::InternalSafeFailure, false),
    };
    FailureV1 {
        code: failure_code_text(code).to_owned(),
        retryable,
    }
}

/// How a claimed consent stopped the run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentStopV1 {
    /// A claimed consent was revoked.
    Revoked,
    /// A claimed consent is no longer found.
    NotFound,
    /// A room participant that is not a persona is a known person.
    ParticipantIsPerson,
}

impl ConsentStopV1 {
    const fn code(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::NotFound | Self::ParticipantIsPerson => "consent-invalid",
        }
    }

    /// The failure a stopped member records.
    #[must_use]
    pub fn failure(self) -> FailureV1 {
        FailureV1 {
            code: self.code().to_owned(),
            retryable: false,
        }
    }
}

/// What the worker does with a step the host lending or a guarded read refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerFailureV1 {
    /// The step failed as the engine's steps do.
    Step(StepFailureV1),
    /// The host is poisoned: write nothing and stop every member.
    PoisonedStop,
}

const FAIL_CLOSED: StepFailureV1 = StepFailureV1::Terminal(INTERNAL);

const HOST_FAILURES: [Option<StepFailureV1>; ErasureHostErrorV1::COUNT] = [
    None,
    Some(StepFailureV1::Terminal(INPUT_DELETED)),
    None,
    Some(StepFailureV1::Terminal(UNAVAILABLE_FINAL)),
    Some(StepFailureV1::Terminal(INTERNAL)),
    None,
    Some(StepFailureV1::StaleStop),
];

/// Map a host error with the answer its transient arms take.
///
/// The table is indexed by the error's discriminant: `RecoveryUnavailable`,
/// `StaleGeneration` and `AdapterFailure` take `transient`, and an index past
/// the table fails closed to `internal-safe-failure`.
#[must_use]
pub fn host_failure(error: ErasureHostErrorV1, transient: StepFailureV1) -> StepFailureV1 {
    HOST_FAILURES
        .get(error as usize)
        .copied()
        .map_or(FAIL_CLOSED, |mapped| mapped.unwrap_or(transient))
}

/// Map a refused lending of a publish, admit or suffix step.
///
/// An unavailable recovery here is transient: only Fork Timeline creation
/// probes the host for poison.
#[must_use]
pub fn lending_failure(error: ErasureHostErrorV1) -> StepFailureV1 {
    host_failure(error, stale_pin())
}

/// Map a refused lending around `resolve_pending`, keeping its pending commit.
#[must_use]
pub fn resolve_lending_failure(
    error: ErasureHostErrorV1,
    pending: CounterfactualPendingCommitV1,
) -> StepFailureV1 {
    host_failure(
        error,
        StepFailureV1::ResolvePending {
            pending,
            then: TEMPORARILY_UNAVAILABLE,
        },
    )
}

/// Map a refused Fork Timeline creation.
///
/// `host_poisoned` runs only for `RecoveryUnavailable` and tells whether the
/// host's probe read answers it too.
#[must_use]
pub fn creation_failure(
    error: ErasureHostErrorV1,
    host_poisoned: impl FnOnce() -> bool,
) -> WorkerFailureV1 {
    if error != ErasureHostErrorV1::RecoveryUnavailable {
        return WorkerFailureV1::Step(lending_failure(error));
    }
    if host_poisoned() {
        return WorkerFailureV1::PoisonedStop;
    }
    WorkerFailureV1::Step(StepFailureV1::Retry { then: INTERNAL })
}

/// Check that the revocation epoch read at the guarded read has not moved.
///
/// # Errors
/// A restart of the attempt, ending `append-conflict` after the bound.
pub const fn revocation_unmoved(read: u64, current: u64) -> Result<(), StepFailureV1> {
    if read == current {
        Ok(())
    } else {
        Err(StepFailureV1::Restart {
            then: APPEND_CONFLICT,
        })
    }
}

/// Check that a restarted attempt finds no committed generation of its Fork.
///
/// A Fork the store does not know yet counts as generation 0.
///
/// # Errors
/// `append-conflict` for a committed generation, and the step failure of any
/// other store error.
pub fn first_generation_free(
    read: Result<ForkGenerationV1, CounterfactualStoreErrorV1>,
) -> Result<(), StepFailureV1> {
    match read {
        Ok(ForkGenerationV1 { generation: 0, .. })
        | Err(CounterfactualStoreErrorV1::ForkNotFound) => Ok(()),
        Ok(_) => Err(StepFailureV1::Terminal(APPEND_CONFLICT)),
        Err(error) => Err(StepFailureV1::from(error)),
    }
}

/// Which parts of the rebuilt plan still equal what the claim stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanComparisonV1 {
    /// The rebuilt plan digest equals the stored one.
    pub plan_digest: bool,
    /// The installed composition hash, EPF1 digest, TPS1 digest and structural
    /// composition all equal the claim's and the Fork registry's.
    pub profile: bool,
}

/// The pre-Fork check: the answer ending the member before any Fork exists.
///
/// # Errors
/// `incompatible-profile` when the composition, EPF1 or TPS1 changed, else
/// `internal-safe-failure` when only the plan digest differs.
pub const fn pre_fork_check(comparison: PlanComparisonV1) -> Result<(), FailureAnswerV1> {
    if !comparison.profile {
        Err(INCOMPATIBLE)
    } else if !comparison.plan_digest {
        Err(INTERNAL)
    } else {
        Ok(())
    }
}

/// A committed generation of a member and its provenance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedGenerationV1 {
    /// The member's Fork Timeline.
    pub timeline_id: Ulid,
    /// The committed Fork generation.
    pub fork_generation: u64,
    /// The provenance of that generation.
    pub provenance: ForkProvenanceV1,
}

/// The result of a member that ended before any generation committed.
#[must_use]
pub const fn failed_result(
    claim_event_id: Ulid,
    member: u8,
    timeline_id: Option<Ulid>,
    failure: FailureV1,
) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id,
        member,
        state: MemberStateV1::Failed,
        timeline_id,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: Some(failure),
        fork_provenance: None,
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

/// The result of a member whose generation committed and whose suffix stopped.
///
/// `committed_through_tick` is the last Tick the coordinator knows committed,
/// and `cfr1_digest` is the sealed result's digest when one was sealed.
#[must_use]
pub fn incomplete_result(
    claim_event_id: Ulid,
    member: u8,
    committed: &CommittedGenerationV1,
    committed_through_tick: u64,
    cfr1_digest: Option<[u8; 32]>,
    failure: FailureV1,
) -> MemberResultV1 {
    MemberResultV1 {
        claim_event_id,
        member,
        state: MemberStateV1::Incomplete,
        timeline_id: Some(committed.timeline_id),
        fork_generation: Some(committed.fork_generation),
        committed_through_tick: Some(committed_through_tick),
        suffix_digest: None,
        cfr1_digest,
        failure: Some(failure),
        fork_provenance: Some(committed.provenance.clone()),
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    }
}

/// The last Tick a sealed result committed.
///
/// # Errors
/// An internal failure for a result that committed no Tick.
pub fn sealed_tick(result: &CounterfactualResultV1) -> Result<u64, StepFailureV1> {
    result
        .committed_through_tick
        .ok_or(StepFailureV1::Terminal(INTERNAL))
}

/// The result of a member whose suffix sealed a `Completed` result.
///
/// # Errors
/// An internal failure for a result that is not `Completed` or committed no
/// Tick.
pub fn complete_result(
    claim_event_id: Ulid,
    member: u8,
    committed: &CommittedGenerationV1,
    result: &CounterfactualResultV1,
) -> Result<MemberResultV1, StepFailureV1> {
    if result.terminal_state != CounterfactualTerminalStateV1::Completed {
        return Err(StepFailureV1::Terminal(INTERNAL));
    }
    Ok(MemberResultV1 {
        claim_event_id,
        member,
        state: MemberStateV1::Complete,
        timeline_id: Some(committed.timeline_id),
        fork_generation: Some(committed.fork_generation),
        committed_through_tick: Some(sealed_tick(result)?),
        suffix_digest: Some(result.suffix_digest),
        cfr1_digest: Some(result.result_digest),
        failure: None,
        fork_provenance: Some(committed.provenance.clone()),
        labels: MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    })
}

/// How a claim ended, which decides its marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimEndV1 {
    /// Every member ended on its own; the marker carries no code.
    Settled(MemberStateV1),
    /// A claimed consent stopped the run.
    ConsentStopped {
        /// Why the consent stopped it.
        cause: ConsentStopV1,
        /// Whether any member committed a generation.
        committed: bool,
    },
    /// The actor root, the content Event or the parent is erased.
    InputDeleted,
    /// A record the claim depends on is corrupt or lost.
    Corrupt,
}

/// The terminal state of an Ensemble whose members all ended.
///
/// No member at all counts as `Failed`: nothing completed.
#[must_use]
pub fn ensemble_state(members: &[MemberStateV1]) -> MemberStateV1 {
    if members.iter().all(|state| *state == MemberStateV1::Failed) {
        MemberStateV1::Failed
    } else if members
        .iter()
        .all(|state| *state == MemberStateV1::Complete)
    {
        MemberStateV1::Complete
    } else {
        MemberStateV1::Incomplete
    }
}

const fn stopped_state(committed: bool) -> MemberStateV1 {
    if committed {
        MemberStateV1::Incomplete
    } else {
        MemberStateV1::Failed
    }
}

/// The host terminal marker that ends `claim_event_id`.
#[must_use]
pub fn terminal_marker(claim_event_id: Ulid, end: ClaimEndV1) -> TerminalMarkerV1 {
    let (state, code) = match end {
        ClaimEndV1::Settled(state) => (state, None),
        ClaimEndV1::ConsentStopped { cause, committed } => {
            (stopped_state(committed), Some(cause.code()))
        }
        ClaimEndV1::InputDeleted => (MemberStateV1::Failed, Some("input-deleted")),
        ClaimEndV1::Corrupt => (MemberStateV1::Failed, Some("internal-safe-failure")),
    };
    TerminalMarkerV1 {
        claim_event_id,
        state,
        code: code.map(str::to_owned),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
