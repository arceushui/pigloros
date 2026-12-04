//! The worker port of the pass pipeline and the validation of what a worker
//! returns.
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
//! - a launch refusal carries no invocation and is the only failure of its
//!   Abort;
//! - anything else, an operational stop included, records nothing and closes
//!   the context.
//!
//! [`run_pass_workers`] runs every member in order. The pipeline owns the
//! time and guard checks around each delivery and result, so it drives
//! [`run_member`] itself; this loop is the part that decides how failures
//! combine. Everything but the port side is crate-private once the pipeline
//! uses it.

use pos_core::community_lifecycle::{
    CommunityGuestErrorV1, CommunityPluginHostErrorV1 as HostError, CommunityPreparedInvocationV1,
    GuestPluginErrorV1, MeteringV1,
};
use pos_core::Hash;
use pos_crypto::plugin_execution::DeterministicBudgetV1;

use super::pass_abort::CommunityObservedFailureV1;
use super::pass_candidate::CommunityPassWorkerOutputV1;

/// The host codes of a failed invocation that a failure Abort records. The
/// guest-declared failure is not among them: it needs its guest error.
const INVOCATION_CODES: [u8; 10] = [6, 7, 8, 11, 12, 13, 14, 15, 16, 19];

/// The host codes of a launch refusal after Reserve.
const LAUNCH_CODES: [u8; 6] = [0, 1, 3, 4, 5, 20];

/// The longest canonical coordinate a guest error carries.
const MAXIMUM_COORDINATE_BYTES: usize = 128;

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
    /// context.
    #[must_use]
    pub fn host(host: HostError) -> Self {
        let code = host.code();
        Self(if INVOCATION_CODES.contains(&code) {
            Kind::Invocation { host, guest: None }
        } else if LAUNCH_CODES.contains(&code) {
            Kind::Launch(host)
        } else {
            Kind::ContextClosing
        })
    }

    /// The guest returned its own error.
    ///
    /// A coordinate over 128 bytes is not a valid guest error: it is an
    /// invalid guest output.
    #[must_use]
    pub fn guest_declared(error: GuestPluginErrorV1) -> Self {
        let oversized = error
            .canonical_coordinate
            .as_ref()
            .is_some_and(|coordinate| coordinate.len() > MAXIMUM_COORDINATE_BYTES);
        if oversized {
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
pub enum CommunityPassWorkStopV1 {
    /// Every failed invocation, in ascending roster order.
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
pub fn run_member<W: CommunityPassWorkerV1>(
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
/// A failed invocation does not stop the pass: every member is run and every
/// failure is reported in roster order, with all outputs discarded. A launch
/// refusal or a context-closing failure stops it at once.
///
/// # Errors
/// The failures that keep the pass from having outputs.
pub fn run_pass_workers<W: CommunityPassWorkerV1>(
    worker: &mut W,
    requests: &[CommunityWorkerRequestV1<'_>],
) -> Result<Vec<CommunityPassWorkerOutputV1>, CommunityPassWorkStopV1> {
    let mut outputs = Vec::with_capacity(requests.len());
    let mut failures = Vec::new();
    for request in requests {
        if let Some(stop) = settle(run_member(worker, request), &mut outputs, &mut failures) {
            return Err(stop);
        }
    }
    finish(outputs, failures)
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
        Kind::Launch(_) => Some(CommunityPassWorkStopV1::Refused(failure)),
        Kind::ContextClosing => Some(CommunityPassWorkStopV1::ContextClosing),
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

/// The first limit or schema the output breaks.
fn violation(
    output: &CommunityPassWorkerOutputV1,
    limits: &CommunityWorkerLimitsV1,
) -> Option<HostError> {
    let budget = &limits.effective;
    let metering = &output.metering;
    [
        (output.state_schema_digest != limits.state_schema_digest)
            .then_some(HostError::InvalidGuestOutput),
        (output.state.len() as u64 > budget.state_bytes).then_some(HostError::OutputLimitExceeded),
        (metering.memory_bytes > budget.memory_bytes).then_some(HostError::MemoryLimitExceeded),
        (metering.host_calls > budget.host_calls).then_some(HostError::HostCallLimitExceeded),
        (fuel_used(metering) > u128::from(budget.fuel)).then_some(HostError::FuelExhausted),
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
