//! The worker port of the pass pipeline and the loop that runs a pass's due
//! members through it.
//!
//! The pipeline hands each due member's prepared invocation to a
//! [`CommunityPassWorkerV1`] and takes back a [`CommunityPassWorkerOutputV1`].
//! The runtime's host member implements the port for production and a trusted
//! in-process fixture implements it for tests, so both feed the same candidate
//! builder.
//!
//! A worker's output is untrusted. [`run_member`] checks it against the
//! member's effective limits and State schema before it can reach the
//! candidate builder, and classifies every failure by what the pass does with
//! it:
//!
//! - an invocation failure carries the failed invocation's identity and
//!   becomes a failure Abort's observed failure;
//! - a launch refusal carries no invocation;
//! - anything else, an operational stop included, records nothing and closes
//!   the context.
//!
//! [`run_pass_workers`] is the pipeline's own loop. Its caller's gate is
//! checked before every delivery and again after every result, so a lost
//! guard or an expired bound stops the pass before an output or a failure is
//! accepted. Members run in the order given, which the planner supplies in
//! ascending roster order. The first failure decides what the pass does:
//!
//! - a failed invocation is recorded and the next member still runs;
//! - a launch refusal before any recorded failure is the only failure of the
//!   pass, and one after a recorded failure stops the loop and leaves the
//!   recorded failures to be reported;
//! - a context-closing failure stops the loop and drops everything recorded.
//!
//! Every output is discarded when any failure is recorded.
//!
//! `MemoryCommunityDomainV1::seal_and_commit_pass` then seals and commits the
//! pass `run_pass` left Reserved.
//!
//! `MemoryCommunityDomainV1::run_pass` composes the guard, the planner, the
//! Reserve and this loop. The loop and [`run_member`] are crate-private:
//! `run_pass` is the only way to run a pass.

use pos_core::community_lifecycle::{
    CommunityGuestErrorV1, CommunityPluginHostErrorV1 as HostError, CommunityPreparedInvocationV1,
    GuestPluginErrorV1, MeteringV1,
};
use pos_core::Hash;
use pos_crypto::plugin_execution::DeterministicBudgetV1;

use super::pass_abort::{
    CommunityObservedFailureV1, GUEST_DECLARED_FAILURE, REASON_ONE_CODES, REASON_TWO_CODES,
};
use super::pass_candidate::CommunityPassWorkerOutputV1;

/// The per-invocation trace annotation bound.
const MAXIMUM_TRACE_ANNOTATIONS: u64 = 1_024;

/// The first index of a missing feature or denied capability that a failure
/// record cannot hold.
const INDEX_LIMIT: usize = 256;

/// What a member's next State and metering must satisfy.
#[derive(Clone, Copy)]
pub struct CommunityWorkerLimitsV1 {
    /// The schema digest the member's binding declares for its State.
    pub state_schema_digest: Hash,
    /// The effective limits fixed at the member's negotiation.
    pub effective: DeterministicBudgetV1,
}

/// One due member's invocation.
#[derive(Clone, Copy)]
pub struct CommunityWorkerRequestV1<'a> {
    /// The member's rank in the roster's binding order.
    pub roster_index: usize,
    /// The prepared invocation the worker runs.
    pub prepared: &'a CommunityPreparedInvocationV1<'a>,
    /// The limits the output must respect.
    pub limits: CommunityWorkerLimitsV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Kind {
    Invocation {
        host: HostError,
        guest: Option<GuestPluginErrorV1>,
    },
    Launch(HostError),
    ContextClosing,
}

impl Kind {
    const fn host(&self) -> Option<HostError> {
        match self {
            Self::Invocation { host, .. } | Self::Launch(host) => Some(*host),
            Self::ContextClosing => None,
        }
    }

    const fn guest(&self) -> Option<&GuestPluginErrorV1> {
        match self {
            Self::Invocation { guest, .. } => guest.as_ref(),
            Self::Launch(_) | Self::ContextClosing => None,
        }
    }

    const fn is_invocation(&self) -> bool {
        matches!(self, Self::Invocation { .. })
    }
}

/// Whether a host code is a failed invocation a failure Abort records. The
/// guest-declared failure is not one: it needs its guest error.
fn is_invocation_code(code: u8) -> bool {
    REASON_ONE_CODES.contains(&code) && code != GUEST_DECLARED_FAILURE
}

/// Whether the Abort can record the failure's indices.
const fn recordable(host: HostError) -> bool {
    !matches!(
        host,
        HostError::MissingFeature { index } | HostError::CapabilityDenied { index }
            if index >= INDEX_LIMIT
    )
}

/// Why a worker returned no output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityWorkerFailureV1(Kind);

impl CommunityWorkerFailureV1 {
    /// A failure the host observed, with no guest error.
    ///
    /// The host code decides its class. A failed invocation, a launch refusal
    /// and every other code, which includes the operational watchdog stop, a
    /// guest-declared failure with no guest error and the codes a V1 host
    /// never produces, are three distinct classes; the last closes the
    /// context. A failure the Abort cannot record, an index it cannot hold,
    /// is an invalid guest output.
    #[must_use]
    pub fn host(host: HostError) -> Self {
        if !recordable(host) {
            return Self::host(HostError::InvalidGuestOutput);
        }
        let code = host.code();
        Self(if is_invocation_code(code) {
            Kind::Invocation { host, guest: None }
        } else if REASON_TWO_CODES.contains(&code) {
            Kind::Launch(host)
        } else {
            Kind::ContextClosing
        })
    }

    /// The guest returned its own error.
    ///
    /// An error the Abort cannot record, a coordinate over 128 bytes or an
    /// invalid capability ID, is an invalid guest output.
    #[must_use]
    pub fn guest_declared(error: GuestPluginErrorV1) -> Self {
        if CommunityGuestErrorV1::from_guest_error(&error)
            .check()
            .is_err()
        {
            return Self::host(HostError::InvalidGuestOutput);
        }
        Self(Kind::Invocation {
            host: HostError::GuestDeclaredFailure,
            guest: Some(error),
        })
    }
}

/// The port a pass runs its due members through.
pub trait CommunityPassWorkerV1 {
    /// Run one prepared invocation.
    ///
    /// # Errors
    /// The failure of the invocation, as the host observed it.
    fn invoke(
        &mut self,
        request: &CommunityWorkerRequestV1<'_>,
    ) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1>;
}

/// The member whose invocation failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityPassWorkFailureV1 {
    roster_index: usize,
    member_binding_digest: Hash,
    invocation_id: [u8; 16],
    failure: CommunityWorkerFailureV1,
}

impl CommunityPassWorkFailureV1 {
    /// The failing member's rank in the roster's binding order.
    #[must_use]
    pub const fn roster_index(&self) -> usize {
        self.roster_index
    }

    /// The failure as a failure Abort observes it, or `None` for a failure
    /// that closes the context instead.
    ///
    /// `control_operation_id` is the nonzero identity of the in-Abort
    /// `SetReason`, present exactly when the host failure maps to a
    /// quarantine reason.
    #[must_use]
    pub fn observed(
        &self,
        control_operation_id: Option<[u8; 16]>,
    ) -> Option<CommunityObservedFailureV1<'_>> {
        let kind = &self.failure.0;
        Some(CommunityObservedFailureV1 {
            member_binding_digest: self.member_binding_digest,
            invocation_id: kind.is_invocation().then_some(self.invocation_id),
            host_failure: kind.host()?,
            guest_error: kind.guest().map(CommunityGuestErrorV1::from_guest_error),
            control_operation_id,
        })
    }
}

/// Why a pass has no outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::community) enum CommunityPassWorkStopV1 {
    /// The failed invocations, in the order the members ran.
    Failed(Vec<CommunityPassWorkFailureV1>),
    /// The one launch refusal.
    Refused(Box<CommunityPassWorkFailureV1>),
    /// A failure that records nothing and closes the context.
    ContextClosing,
}

/// Run one member through the worker and validate its output.
///
/// # Errors
/// The worker's failure, or the invalid output as the failure of the
/// invocation.
pub(in crate::community) fn run_member<W: CommunityPassWorkerV1>(
    worker: &mut W,
    request: &CommunityWorkerRequestV1<'_>,
) -> Result<CommunityPassWorkerOutputV1, Box<CommunityPassWorkFailureV1>> {
    worker
        .invoke(request)
        .and_then(|output| validate_output(output, &request.limits))
        .map_err(|failure| Box::new(work_failure(request, failure)))
}

/// Run every member in request order.
///
/// `gate` answers whether the guard and every bound still hold. It is asked
/// before each delivery and after each result; a `false` closes the context.
///
/// # Errors
/// The failures that keep the pass from having outputs.
pub(in crate::community) fn run_pass_workers<W: CommunityPassWorkerV1>(
    worker: &mut W,
    requests: &[CommunityWorkerRequestV1<'_>],
    gate: &mut impl FnMut() -> bool,
) -> Result<Vec<CommunityPassWorkerOutputV1>, CommunityPassWorkStopV1> {
    let mut outputs = Vec::with_capacity(requests.len());
    let mut failures = Vec::new();
    for request in requests {
        let result = deliver(worker, request, gate);
        if let Some(stop) = settle(result, &mut outputs, &mut failures) {
            return Err(stop);
        }
    }
    finish(outputs, failures)
}

fn deliver<W: CommunityPassWorkerV1>(
    worker: &mut W,
    request: &CommunityWorkerRequestV1<'_>,
    gate: &mut impl FnMut() -> bool,
) -> Result<CommunityPassWorkerOutputV1, Box<CommunityPassWorkFailureV1>> {
    if !gate() {
        return Err(closing(request));
    }
    let result = run_member(worker, request);
    if gate() {
        result
    } else {
        Err(closing(request))
    }
}

fn closing(request: &CommunityWorkerRequestV1<'_>) -> Box<CommunityPassWorkFailureV1> {
    Box::new(work_failure(
        request,
        CommunityWorkerFailureV1(Kind::ContextClosing),
    ))
}

fn settle(
    result: Result<CommunityPassWorkerOutputV1, Box<CommunityPassWorkFailureV1>>,
    outputs: &mut Vec<CommunityPassWorkerOutputV1>,
    failures: &mut Vec<CommunityPassWorkFailureV1>,
) -> Option<CommunityPassWorkStopV1> {
    match result {
        Ok(output) => {
            outputs.push(output);
            None
        }
        Err(failure) => note_failure(failure, failures),
    }
}

fn note_failure(
    failure: Box<CommunityPassWorkFailureV1>,
    failures: &mut Vec<CommunityPassWorkFailureV1>,
) -> Option<CommunityPassWorkStopV1> {
    match failure.failure.0 {
        Kind::Invocation { .. } => {
            failures.push(*failure);
            None
        }
        Kind::Launch(_) => Some(refuse(failure, failures)),
        Kind::ContextClosing => Some(CommunityPassWorkStopV1::ContextClosing),
    }
}

/// A launch refusal is the pass's only failure unless an invocation already
/// failed: then the recorded failures stand.
fn refuse(
    refusal: Box<CommunityPassWorkFailureV1>,
    failures: &mut Vec<CommunityPassWorkFailureV1>,
) -> CommunityPassWorkStopV1 {
    if failures.is_empty() {
        CommunityPassWorkStopV1::Refused(refusal)
    } else {
        CommunityPassWorkStopV1::Failed(std::mem::take(failures))
    }
}

fn finish(
    outputs: Vec<CommunityPassWorkerOutputV1>,
    failures: Vec<CommunityPassWorkFailureV1>,
) -> Result<Vec<CommunityPassWorkerOutputV1>, CommunityPassWorkStopV1> {
    if failures.is_empty() {
        Ok(outputs)
    } else {
        Err(CommunityPassWorkStopV1::Failed(failures))
    }
}

fn validate_output(
    output: CommunityPassWorkerOutputV1,
    limits: &CommunityWorkerLimitsV1,
) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
    violation(&output, limits).map_or_else(
        || Ok(output),
        |host| Err(CommunityWorkerFailureV1::host(host)),
    )
}

/// The first limit, schema or identity the output breaks: the resources, then
/// the schema and identity, then the sizes.
fn violation(
    output: &CommunityPassWorkerOutputV1,
    limits: &CommunityWorkerLimitsV1,
) -> Option<HostError> {
    let budget = &limits.effective;
    let metering = &output.metering;
    [
        (metering.memory_bytes > budget.memory_bytes).then_some(HostError::MemoryLimitExceeded),
        (metering.host_calls > budget.host_calls).then_some(HostError::HostCallLimitExceeded),
        (fuel_used(metering) > u128::from(budget.fuel)).then_some(HostError::FuelExhausted),
        (output.state_schema_digest != limits.state_schema_digest)
            .then_some(HostError::InvalidGuestOutput),
        (output.validated_output_digest == Hash::zero()).then_some(HostError::InvalidGuestOutput),
        (output.state.len() as u64 > budget.state_bytes).then_some(HostError::OutputLimitExceeded),
        (output.validated_annotation_count > MAXIMUM_TRACE_ANNOTATIONS)
            .then_some(HostError::OutputLimitExceeded),
    ]
    .into_iter()
    .flatten()
    .next()
}

fn fuel_used(metering: &MeteringV1) -> u128 {
    u128::from(metering.startup_fuel) + u128::from(metering.call_fuel)
}

const fn work_failure(
    request: &CommunityWorkerRequestV1<'_>,
    failure: CommunityWorkerFailureV1,
) -> CommunityPassWorkFailureV1 {
    let prepared = request.prepared.as_input();
    CommunityPassWorkFailureV1 {
        roster_index: request.roster_index,
        member_binding_digest: prepared.member_binding_digest,
        invocation_id: prepared.invocation_id,
        failure,
    }
}

pub(in crate::community) mod assemble;
mod drive;
mod finish;
#[cfg(any(test, feature = "test-support"))]
mod fixture;
mod run;
pub use assemble::{
    CommunityAssembledPassV1, CommunityFinishBatchSuppliedV1, CommunityFinishCandidateV1,
    CommunityFinishCommitSuppliedV1, CommunityFinishCommitV1, CommunityFinishMemberSuppliedV1,
    CommunityFinishSuppliedV1, CommunityPassMemberSuppliedV1, CommunityPassMintedSuppliedV1,
    CommunityPassObservationSuppliedV1, CommunityPassSuppliedV1,
};
pub use drive::{CommunityDrivenPassV1, CommunityPassRunFactsV1};
pub use finish::{CommunityPassFinishPlaintextsV1, CommunityPassFinishV1};
#[cfg(any(test, feature = "test-support"))]
pub use fixture::{CommunityFixtureFailureV1, CommunityFixtureWorkerV1};
pub use run::{
    CommunityPassAbortInputV1, CommunityPassAbortRefusalV1, CommunityPassAuthorityV1,
    CommunityPassPlanInputV1, CommunityPassReserveV1, CommunityPassRunOutcomeV1,
    CommunityPassRunV1,
};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
