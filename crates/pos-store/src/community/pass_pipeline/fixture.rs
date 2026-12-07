//! A trusted in-process [`CommunityPassWorkerV1`] for tests.
//!
//! The fixture answers every member with a valid output inside the request's
//! limits: the member's invocation ID as its next State, the declared State
//! schema, a nonzero output digest and half of each metered limit. A member
//! listed in the failure table fails the way its entry says instead, so a
//! test can drive each failure class, alone or mixed across members.

use std::collections::BTreeMap;

use pos_core::community_lifecycle::{
    CommunityPluginHostErrorV1 as HostError, GuestPluginErrorV1, MeteringV1,
};
use pos_core::Hash;

use super::{
    CommunityPassWorkerOutputV1, CommunityPassWorkerV1, CommunityWorkerFailureV1,
    CommunityWorkerRequestV1,
};

/// How a fixture member fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommunityFixtureFailureV1 {
    /// A failed invocation: the pass records it and still runs the rest.
    Invocation,
    /// A launch refusal, which carries no invocation.
    Launch,
    /// A failure that records nothing and closes the context.
    ContextClosing,
    /// The guest returned this error itself.
    GuestDeclared(GuestPluginErrorV1),
}

impl CommunityFixtureFailureV1 {
    fn failure(&self) -> CommunityWorkerFailureV1 {
        match self {
            Self::Invocation => CommunityWorkerFailureV1::host(HostError::WorkerCrashed),
            Self::Launch => CommunityWorkerFailureV1::host(HostError::InvalidManifest),
            Self::ContextClosing => {
                CommunityWorkerFailureV1::host(HostError::OperationalWatchdogStop)
            }
            Self::GuestDeclared(error) => CommunityWorkerFailureV1::guest_declared(error.clone()),
        }
    }
}

/// The trusted fixture worker.
#[derive(Default)]
pub struct CommunityFixtureWorkerV1 {
    failures: BTreeMap<usize, CommunityFixtureFailureV1>,
    invoked: Vec<usize>,
}

impl CommunityFixtureWorkerV1 {
    /// A worker that succeeds for every member.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Make the member of `roster_index` fail as `failure` says.
    #[must_use]
    pub fn failing(mut self, roster_index: usize, failure: CommunityFixtureFailureV1) -> Self {
        self.failures.insert(roster_index, failure);
        self
    }

    /// The roster indices the worker was asked to run, in order.
    #[must_use]
    pub fn invoked(&self) -> &[usize] {
        &self.invoked
    }
}

impl CommunityPassWorkerV1 for CommunityFixtureWorkerV1 {
    fn invoke(
        &mut self,
        request: &CommunityWorkerRequestV1<'_>,
    ) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
        self.invoked.push(request.roster_index);
        self.failures
            .get(&request.roster_index)
            .map_or_else(|| Ok(output(request)), |failure| Err(failure.failure()))
    }
}

fn output(request: &CommunityWorkerRequestV1<'_>) -> CommunityPassWorkerOutputV1 {
    let invocation_id = request.prepared.as_input().invocation_id;
    let limits = request.limits.effective;
    let room = usize::try_from(limits.state_bytes).map_or(16, |bytes| bytes.min(16));
    let mut digest = [0xF1; 32];
    digest[..16].copy_from_slice(&invocation_id);
    CommunityPassWorkerOutputV1 {
        state_schema_digest: request.limits.state_schema_digest,
        state: invocation_id
            .into_iter()
            .take(room)
            .collect::<Vec<u8>>()
            .into(),
        validated_output_digest: Hash::from_bytes(digest),
        metering: MeteringV1 {
            startup_fuel: 0,
            call_fuel: limits.fuel / 2,
            memory_bytes: limits.memory_bytes / 2,
            host_calls: limits.host_calls / 2,
        },
        validated_annotation_count: 0,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
