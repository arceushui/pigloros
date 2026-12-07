//! The durable pass worker over the host's member invocation.

use pos_core::community_lifecycle::CommunityPreparedInvocationInputV1;
use pos_core::Hash;
use pos_store::community::{
    CommunityPassWorkerOutputV1, CommunityPassWorkerV1, CommunityWorkerFailureV1,
    CommunityWorkerRequestV1,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    plugin_output_digest_v1, CommunityPluginHostErrorV1, HostInputs, InvocationOptionsV1,
    InvocationReportV1, MeteringV1, OperationalLogRecord, PluginInvocationV1, PluginOutputV1,
};

/// Runs one member's invocation inside the host's supervised worker.
pub trait CommunityMemberInvokerV1 {
    /// Run `invocation` for the member at `roster_index`.
    ///
    /// # Errors
    /// The closed host error of the failed launch or invocation.
    fn invoke(
        &mut self,
        roster_index: usize,
        member_binding_digest: Hash,
        invocation: &PluginInvocationV1,
        options: InvocationOptionsV1,
    ) -> Result<InvocationReportV1<PluginOutputV1>, CommunityPluginHostErrorV1>;
}

/// The pass worker that runs each prepared invocation through a member invoker.
///
/// Every copy of the prepared bytes it makes is wiped when the invocation ends.
pub struct CommunityDurablePassWorkerV1<I> {
    invoker: I,
}

impl<I: CommunityMemberInvokerV1> CommunityDurablePassWorkerV1<I> {
    /// A worker over `invoker`.
    #[must_use]
    pub const fn new(invoker: I) -> Self {
        Self { invoker }
    }
}

impl<I: CommunityMemberInvokerV1> CommunityPassWorkerV1 for CommunityDurablePassWorkerV1<I> {
    fn invoke(
        &mut self,
        request: &CommunityWorkerRequestV1<'_>,
    ) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
        let prepared = request.prepared.as_input();
        let invocation = Zeroizing::new(invocation_of(prepared));
        let options = InvocationOptionsV1 {
            host_inputs: HostInputs {
                simulation_time: prepared.simulation_time,
            },
            watchdog_epochs: prepared.watchdog_epochs,
        };
        self.invoker
            .invoke(
                request.roster_index,
                prepared.member_binding_digest,
                &invocation,
                options,
            )
            .map_err(CommunityWorkerFailureV1::host)
            .and_then(|report| settle(report, invocation.invocation_id))
    }
}

fn invocation_of(prepared: &CommunityPreparedInvocationInputV1<'_>) -> PluginInvocationV1 {
    PluginInvocationV1 {
        invocation_id: prepared.invocation_id,
        timeline_position: prepared.timeline_position,
        output_base_ordinal: prepared.output_base_ordinal,
        principal_ref: prepared.principal_ref,
        authorization_decision: prepared.authorization_ref,
        observation_snapshot: prepared.observation_snapshot_ref,
        observation_bytes: prepared.observation_bytes.to_vec(),
        prior_state_schema: prepared.prior_state_schema_digest,
        prior_state_bytes: prepared.prior_state_bytes.to_vec(),
        execution_profile_digest: prepared.execution_profile_digest,
        trust_policy_snapshot_digest: prepared.trust_policy_snapshot_digest,
        deterministic_budget_id: prepared.deterministic_budget_id.to_owned(),
        deterministic_random_domain: prepared.deterministic_random_domain,
        provenance_root: prepared.provenance_root,
    }
}

fn settle(
    report: InvocationReportV1<PluginOutputV1>,
    invocation_id: [u8; 16],
) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
    let InvocationReportV1 {
        result,
        metering,
        operational_log,
    } = report;
    let _log = WipedLog(operational_log);
    result
        .map_err(CommunityWorkerFailureV1::guest_declared)
        .and_then(|output| output_of(output, metering, invocation_id))
}

/// The guest's operational log, wiped when dropped.
struct WipedLog(Vec<OperationalLogRecord>);

impl Drop for WipedLog {
    fn drop(&mut self) {
        self.0
            .iter_mut()
            .for_each(|record| record.message.zeroize());
        #[cfg(test)]
        tests::observe_log_erasure(&self.0);
    }
}

fn output_of(
    output: PluginOutputV1,
    metering: MeteringV1,
    invocation_id: [u8; 16],
) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
    refusal(&output, invocation_id).map_or_else(
        || Ok(passed(output, metering)),
        |host| Err(CommunityWorkerFailureV1::host(host)),
    )
}

fn refusal(output: &PluginOutputV1, invocation_id: [u8; 16]) -> Option<CommunityPluginHostErrorV1> {
    [
        (output.invocation_id != invocation_id)
            .then_some(CommunityPluginHostErrorV1::InvalidGuestOutput),
        (!output.event_drafts.is_empty()).then_some(CommunityPluginHostErrorV1::InvalidGuestOutput),
        (plugin_output_digest_v1(output) != output.output_digest)
            .then_some(CommunityPluginHostErrorV1::InvalidGuestOutput),
        (!output.consumed_dependencies.is_empty())
            .then_some(CommunityPluginHostErrorV1::UnsupportedSchema),
    ]
    .into_iter()
    .flatten()
    .next()
}

fn passed(mut output: PluginOutputV1, metering: MeteringV1) -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: Hash::from_bytes(output.next_state_schema),
        state: Zeroizing::new(std::mem::take(&mut output.next_state_bytes)),
        validated_output_digest: Hash::from_bytes(output.output_digest),
        metering,
        validated_annotation_count: output.trace_annotations.len() as u64,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
