//! The Memory pass pipeline from the guard to the end of the worker loop.
//!
//! [`MemoryCommunityDomainV1::run_pass`] runs, in one lifecycle call:
//!
//! 1. the context guard, which gives 17 before 15;
//! 2. the planner, which ends the call with `NoPass` when no member is due;
//! 3. the retained-outcome and recording admission and the pass quote;
//! 4. the Reserve writer and its record publication;
//! 5. the due members' invocations through the worker loop, whose gate the
//!    caller supplies.
//!
//! The gate is asked once before anything else, so a guard or bound that is
//! already lost latches the context before a pass is planned.
//!
//! The Reserve's inputs come from the caller. Before anything is reserved
//! the call checks that they agree with the plan: the Reserve's members, the
//! requests and the control identities name the due members, the quote's
//! digest and maxima and the observation use are the Reserve's, and the pass
//! scope bytes match the pass facts. The Reserve's rows, keys and scope set
//! are the quote's; its Timeline, generation, sample, profile, quarantine
//! keys and member digests are the plan's. The members' trust policy digests
//! are the requests', a minted token is the quote's, and the scope binding
//! and provenance are for the Reserve's Timeline and generation and hold the
//! quote's scope set and the steps' refs. The writer then checks the rest
//! itself.
//! The call holds the guard from entry to the end of a failure Abort, and
//! the record stays live until the call ends.
//!
//! What the workers return decides what happens next:
//!
//! - outputs for every due member end the call with those outputs, and the
//!   pass stays Reserved;
//! - a failed invocation or a launch refusal is a failure Abort, decided
//!   under the guard the call already holds. When the Abort is refused after
//!   the Reserve, the call ends, the pass stays Reserved and no longer live,
//!   and the call returns the refusal with the failures for the operator to
//!   Abort;
//! - a failure that records nothing latches the context closed and gives 17.

mod binding;

use pos_core::community_lifecycle::{
    community_quarantine_reason_v1, CommunityAbortReasonV1 as Reason,
    CommunityLifecycleErrorV1 as Error,
};
use pos_core::{AuthorityTrustRootSealV1, TimelineId};

use self::binding::BindingV1;
use super::super::context_guard::ContextCallV1;
use super::super::lifecycle_authority::CommunityLifecycleAuthorityV1;
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::metadata_authority::CommunityMetadataAuthorityV1;
use super::super::pass_abort::{
    CommunityObservedFailureV1, CommunityPassAbortFailureCallV1, CommunityPassAbortFailureInputV1,
    CommunityPassAbortFailureV1, CommunityPassAbortReceiptV1, CommunityPassAbortScopeV1,
};
use super::super::pass_candidate::CommunityPassWorkerOutputV1;
use super::super::pass_planner::{
    plan_community_pass_v1, CommunityPassDueV1, CommunityPassInstallationV1,
    CommunityPassObservationUseV1, CommunityPassPlanV1, CommunityPassRequestV1,
    CommunityPassStepInputsV1, CommunityPassViewV1,
};
use super::super::pass_publish::{
    CommunityObservationPublicationV1, CommunityReservePublicationV1,
};
use super::super::pass_writer::CommunityReserveInputV1;
use super::{
    run_pass_workers, CommunityPassWorkFailureV1, CommunityPassWorkStopV1, CommunityPassWorkerV1,
    CommunityWorkerRequestV1,
};

/// What the planner and the quote judge.
#[derive(Clone, Copy)]
pub struct CommunityPassPlanInputV1<'a> {
    /// The installed composition.
    pub installation: CommunityPassInstallationV1<'a>,
    /// T's selected state, read by the caller: the writer re-checks the
    /// generation, head and counters.
    pub view: CommunityPassViewV1<'a>,
    /// The request values the planner judges.
    pub request: CommunityPassRequestV1,
    /// One entry per due member, in due order.
    pub steps: &'a [CommunityPassStepInputsV1<'a>],
    /// The observation the pass mints or reuses.
    pub observation: CommunityPassObservationUseV1<'a>,
}

/// The Reserve the caller assembled.
pub struct CommunityPassReserveV1<'a> {
    /// The writer's inputs.
    pub input: CommunityReserveInputV1,
    /// The installed composition the Reserve's records are sealed under.
    pub publication: CommunityReservePublicationV1<'a>,
    /// The materialization's publication: present exactly when the pass
    /// mints one.
    pub observation: Option<CommunityObservationPublicationV1>,
}

/// What a failure Abort needs beyond the failures the workers report.
#[derive(Clone, Copy)]
pub struct CommunityPassAbortInputV1<'a> {
    /// The pass scope bytes of the live call.
    pub scope: CommunityPassAbortScopeV1<'a>,
    /// The identity of the in-Abort `SetReason` of each roster member, by
    /// roster index. A member whose failure quarantines nothing uses none.
    pub control_operation_ids: &'a [[u8; 16]],
}

/// One call of the pipeline.
pub struct CommunityPassRunV1<'a> {
    /// The planner's and the quote's inputs.
    pub plan: CommunityPassPlanInputV1<'a>,
    /// The Reserve.
    pub reserve: CommunityPassReserveV1<'a>,
    /// One request per due member, in ascending roster order.
    pub requests: &'a [CommunityWorkerRequestV1<'a>],
    /// The failure Abort's inputs.
    pub abort: CommunityPassAbortInputV1<'a>,
}

/// The authorities a failure Abort decides under.
pub struct CommunityPassAuthorityV1<'a> {
    /// The lifecycle authority.
    pub lifecycle: &'a mut CommunityLifecycleAuthorityV1,
    /// The metadata authority.
    pub metadata: &'a mut CommunityMetadataAuthorityV1,
}

/// How a call of the pipeline ended without a refusal.
pub enum CommunityPassRunOutcomeV1 {
    /// No member was due: nothing was reserved.
    NoPass,
    /// Every due member returned its output, in roster order. The pass is
    /// still Reserved.
    Workers(Vec<CommunityPassWorkerOutputV1>),
    /// A member failed and the pass was Aborted.
    Aborted(CommunityPassAbortReceiptV1),
    /// A member failed and the Abort was refused. The pass stays Reserved,
    /// its call has ended, and the refusal carries the failures.
    AbortRefused(CommunityPassAbortRefusalV1),
}

/// A failure Abort the domain refused after the Reserve.
///
/// The call that reserved the pass has ended, so the pass stays Reserved but
/// is no longer live and the operator Abort of reason 0 can resolve it, unless
/// it meets the same refusal. A refusal can be a clock or authority failure
/// (`EvidenceUnavailable`), or one that does not depend on either, such as
/// reason 3, reason 2 code 1 (always `EvidenceUnavailable` in V1), a stale
/// generation or head, or a used control identity.
pub struct CommunityPassAbortRefusalV1 {
    /// Why the Abort was refused.
    pub error: Error,
    /// The Abort reason the failures call for.
    pub reason: Reason,
    /// The failures the workers reported, in the order the members ran.
    pub failures: Vec<CommunityPassWorkFailureV1>,
}

/// What the planner, the quote and the bindings read.
#[derive(Clone, Copy)]
struct PlanCallV1<'a> {
    plan: CommunityPassPlanInputV1<'a>,
    requests: &'a [CommunityWorkerRequestV1<'a>],
    abort: CommunityPassAbortInputV1<'a>,
}

/// The pass a failure Abort resolves.
#[derive(Clone, Copy)]
struct AbortCallV1<'a> {
    timeline: TimelineId,
    reservation_operation_id: [u8; 16],
    publication: CommunityReservePublicationV1<'a>,
    input: CommunityPassAbortInputV1<'a>,
    requests: &'a [CommunityWorkerRequestV1<'a>],
}

impl MemoryCommunityDomainV1 {
    /// Run one pass from the guard to the end of the worker loop.
    ///
    /// `gate` answers whether the guard and every bound still hold; it is
    /// asked before the pass is planned and around each delivery, and a
    /// `false` closes the context.
    ///
    /// # Errors
    /// Returns `ContextClosed` (17) once the context has latched, then
    /// `OperationActive` (15) while another call holds it. After those the
    /// planner's, the admission's, the quote's and the Reserve writer's
    /// refusals, each leaving the domain unchanged until the Reserve
    /// publishes. A failure that records nothing latches the context and
    /// gives `ContextClosed`. A failure Abort the domain refuses is not an
    /// error: it returns `AbortRefused` with the failures.
    pub fn run_pass<W: CommunityPassWorkerV1>(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        run: CommunityPassRunV1<'_>,
        authority: CommunityPassAuthorityV1<'_>,
        worker: &mut W,
        gate: &mut impl FnMut() -> bool,
    ) -> Result<CommunityPassRunOutcomeV1, Error> {
        let held = self.enter_context()?;
        if !gate() {
            held.latch();
            return Err(Error::ContextClosed);
        }
        let abort = AbortCallV1 {
            timeline: run.reserve.input.timeline,
            reservation_operation_id: run.reserve.input.reservation_operation_id,
            publication: run.reserve.publication,
            input: run.abort,
            requests: run.requests,
        };
        if !self.reserve_due(
            seal,
            PlanCallV1 {
                plan: run.plan,
                requests: run.requests,
                abort: run.abort,
            },
            run.reserve,
        )? {
            return Ok(CommunityPassRunOutcomeV1::NoPass);
        }
        let stopped = run_pass_workers(worker, run.requests, gate);
        match stopped {
            Ok(outputs) => Ok(CommunityPassRunOutcomeV1::Workers(outputs)),
            Err(stop) => self.stop_pass(seal, &held, stop, abort, authority),
        }
    }

    /// Plan, admit, quote and reserve: whether a pass was reserved.
    fn reserve_due(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        due: PlanCallV1<'_>,
        reserve: CommunityPassReserveV1<'_>,
    ) -> Result<bool, Error> {
        let plan = due.plan;
        match plan_community_pass_v1(&*self, plan.installation, plan.view, plan.request)? {
            CommunityPassPlanV1::NoPass => Ok(false),
            CommunityPassPlanV1::Due(planned) => {
                self.check_due(&planned, &due, &reserve)?;
                self.reserve(seal, reserve).map(|()| true)
            }
        }
    }

    /// Admit and quote the due set, then require the caller's inputs to
    /// agree with it.
    fn check_due(
        &self,
        planned: &CommunityPassDueV1<'_>,
        due: &PlanCallV1<'_>,
        reserve: &CommunityPassReserveV1<'_>,
    ) -> Result<(), Error> {
        let reused = due.plan.observation.reused();
        planned.admit(self, reused.is_none())?;
        let quoted = planned.quote(self, due.plan.steps, due.plan.observation)?;
        BindingV1 {
            plan: due.plan,
            due: planned.due_members(),
            quoted: &quoted,
            reserve: &reserve.input,
            requests: due.requests,
            steps: due.plan.steps,
            state_limit_bytes: due.plan.installation.state_limit_bytes,
            reused,
            port: self,
            scope: due.abort.scope,
            control_operation_ids: due.abort.control_operation_ids,
        }
        .check()
    }

    fn reserve(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        reserve: CommunityPassReserveV1<'_>,
    ) -> Result<(), Error> {
        let staged = self.stage_reserve(reserve.input)?;
        self.publish_reserved_pass(seal, staged, reserve.publication, reserve.observation)
    }

    /// Resolve a stopped worker loop: a failure Abort, or the latch.
    fn stop_pass(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        held: &ContextCallV1,
        stop: CommunityPassWorkStopV1,
        abort: AbortCallV1<'_>,
        authority: CommunityPassAuthorityV1<'_>,
    ) -> Result<CommunityPassRunOutcomeV1, Error> {
        match stop {
            CommunityPassWorkStopV1::ContextClosing => {
                held.latch();
                Err(Error::ContextClosed)
            }
            CommunityPassWorkStopV1::Failed(failures) => Ok(self.abort_stopped(
                seal,
                (Reason::ValidatedInvocationFailure, failures),
                abort,
                authority,
            )),
            CommunityPassWorkStopV1::Refused(failure) => Ok(self.abort_stopped(
                seal,
                (Reason::AdmissionRefused, vec![*failure]),
                abort,
                authority,
            )),
        }
    }

    /// The failure Abort, or the refusal that hands the failures back.
    fn abort_stopped(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        (reason, failures): (Reason, Vec<CommunityPassWorkFailureV1>),
        abort: AbortCallV1<'_>,
        authority: CommunityPassAuthorityV1<'_>,
    ) -> CommunityPassRunOutcomeV1 {
        let (timeline, operation) = (abort.timeline, abort.reservation_operation_id);
        match self.abort_failures(seal, (reason, &failures), abort, authority) {
            Ok(receipt) => CommunityPassRunOutcomeV1::Aborted(receipt),
            Err(error) => {
                self.end_live_call(seal, timeline, operation);
                CommunityPassRunOutcomeV1::AbortRefused(CommunityPassAbortRefusalV1 {
                    error,
                    reason,
                    failures,
                })
            }
        }
    }

    fn abort_failures(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        (reason, failures): (Reason, &[CommunityPassWorkFailureV1]),
        abort: AbortCallV1<'_>,
        CommunityPassAuthorityV1 {
            lifecycle,
            metadata,
        }: CommunityPassAuthorityV1<'_>,
    ) -> Result<CommunityPassAbortReceiptV1, Error> {
        let rows: Vec<CommunityObservedFailureV1<'_>> = failures
            .iter()
            .filter_map(|failure| failure_row(failure, abort.input.control_operation_ids))
            .collect();
        let sealed = CommunityPassAbortFailureV1::new(
            seal,
            CommunityPassAbortFailureInputV1 {
                timeline: abort.timeline,
                reservation_operation_id: abort.reservation_operation_id,
                reason,
                failures: &rows,
            },
        );
        let prepared: Vec<_> = abort
            .requests
            .iter()
            .map(|request| request.prepared)
            .collect();
        self.abort_failure_in_context(
            seal,
            abort.publication.context,
            lifecycle,
            metadata,
            CommunityPassAbortFailureCallV1 {
                failure: &sealed,
                scope: abort.input.scope,
                prepared_invocations: &prepared,
            },
        )
    }
}

/// The failure as an Abort observes it, with the control identity of its
/// member when the failure quarantines it.
fn failure_row<'f>(
    failure: &'f CommunityPassWorkFailureV1,
    control_operation_ids: &[[u8; 16]],
) -> Option<CommunityObservedFailureV1<'f>> {
    let control = failure
        .observed(None)
        .filter(|row| community_quarantine_reason_v1(row.host_failure).is_some())
        .and_then(|_| control_operation_ids.get(failure.roster_index()).copied());
    failure.observed(control)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
