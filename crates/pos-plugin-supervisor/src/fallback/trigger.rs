use pos_core::PluginId;
use pos_runtime::community_plugin_host::{CommunityPassOutcomeV1, PassResultV1};
use pos_runtime::FallbackTriggerCauseV1;

#[must_use]
pub fn fallback_trigger_cause_v1(
    outcome: &CommunityPassOutcomeV1,
    plugin: PluginId,
) -> Option<FallbackTriggerCauseV1> {
    let failed = matches!(
        outcome.result,
        PassResultV1::Failed { .. } | PassResultV1::Refused
    );
    let entry = outcome.gates.iter().find(|entry| entry.plugin == plugin);
    let failure = entry.and_then(|entry| entry.launch_failure);
    failure
        .filter(|_| failed)
        .map(FallbackTriggerCauseV1::from_host_error)
}
