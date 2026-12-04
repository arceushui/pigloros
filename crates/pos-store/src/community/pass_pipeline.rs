//! The worker port of the pass pipeline and the validation of what a worker
//! returns.
//!
//! The pipeline hands each due member's prepared invocation to a
//! [`CommunityPassWorkerV1`] in roster order and takes back a
//! [`CommunityPassWorkerOutputV1`]. The runtime's host member implements the
//! port for production and a trusted in-process fixture implements it for
//! tests, so both feed the same candidate builder.
//!
//! A worker's output is untrusted. [`run_pass_workers`] checks it against the
//! limits of the member's request before it can reach the candidate builder.
//! The first failure, a refusal by the worker or a violated limit, stops the
//! pass: it is returned as a [`CommunityPassWorkFailureV1`] that becomes the
//! failure Abort's observed failure.

use pos_core::community_lifecycle::{
    CommunityGuestErrorV1, CommunityPluginHostErrorV1 as HostError, CommunityPreparedInvocationV1,
    GuestPluginErrorV1,
};
use pos_core::Hash;

use super::pass_abort::CommunityObservedFailureV1;
use super::pass_candidate::CommunityPassWorkerOutputV1;

/// What a member's next State must satisfy.
#[derive(Clone, Copy)]
pub struct CommunityWorkerLimitsV1 {
    /// The schema digest the member's binding declares for its State.
    pub state_schema_digest: Hash,
    /// The most bytes the member's next State may take.
    pub state_limit_bytes: u64,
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

/// Why a worker returned no output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityWorkerFailureV1 {
    host: HostError,
    guest: Option<GuestPluginErrorV1>,
}

impl CommunityWorkerFailureV1 {
    /// A failure the host observed, with no guest error.
    #[must_use]
    pub const fn host(host: HostError) -> Self {
        Self { host, guest: None }
    }

    /// The guest returned its own error.
    #[must_use]
    pub const fn guest_declared(error: GuestPluginErrorV1) -> Self {
        Self {
            host: HostError::GuestDeclaredFailure,
            guest: Some(error),
        }
    }

    /// The closed host failure.
    #[must_use]
    pub const fn host_failure(&self) -> HostError {
        self.host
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

/// The member whose invocation stopped the pass.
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

    /// The failure as a failure Abort observes it.
    ///
    /// `control_operation_id` is the nonzero identity of the in-Abort
    /// `SetReason`, present exactly when the host failure maps to a
    /// quarantine reason.
    #[must_use]
    pub fn observed(
        &self,
        control_operation_id: Option<[u8; 16]>,
    ) -> CommunityObservedFailureV1<'_> {
        CommunityObservedFailureV1 {
            member_binding_digest: self.member_binding_digest,
            invocation_id: Some(self.invocation_id),
            host_failure: self.failure.host,
            guest_error: self
                .failure
                .guest
                .as_ref()
                .map(CommunityGuestErrorV1::from_guest_error),
            control_operation_id,
        }
    }
}

/// Run every request through the worker in order, stopping at the first
/// failure.
///
/// # Errors
/// The first member whose invocation the worker refused, or whose output
/// exceeded its State limit or declared another State schema.
pub fn run_pass_workers<W: CommunityPassWorkerV1>(
    worker: &mut W,
    requests: &[CommunityWorkerRequestV1<'_>],
) -> Result<Vec<CommunityPassWorkerOutputV1>, Box<CommunityPassWorkFailureV1>> {
    requests
        .iter()
        .map(|request| run_member(worker, request))
        .collect()
}

fn run_member<W: CommunityPassWorkerV1>(
    worker: &mut W,
    request: &CommunityWorkerRequestV1<'_>,
) -> Result<CommunityPassWorkerOutputV1, Box<CommunityPassWorkFailureV1>> {
    worker
        .invoke(request)
        .and_then(|output| validate_output(output, &request.limits))
        .map_err(|failure| Box::new(work_failure(request, failure)))
}

fn validate_output(
    output: CommunityPassWorkerOutputV1,
    limits: &CommunityWorkerLimitsV1,
) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
    if output.state.len() as u64 > limits.state_limit_bytes {
        return Err(CommunityWorkerFailureV1::host(
            HostError::OutputLimitExceeded,
        ));
    }
    if output.state_schema_digest != limits.state_schema_digest {
        return Err(CommunityWorkerFailureV1::host(
            HostError::InvalidGuestOutput,
        ));
    }
    Ok(output)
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
mod tests;
