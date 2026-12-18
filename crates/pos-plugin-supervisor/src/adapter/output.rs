use pos_core::{CanonicalBytes, EntityId, EventDraft, Kind};
use pos_crypto::plugin_execution::is_valid_id_v1;
use pos_runtime::community_plugin_host::{EventDraftV1, PluginOutputV1};
use pos_runtime::{DeclaredOutputV1, StepOutput};
use ulid::Ulid;

use super::{Error, OutputUsageV1};

const fn refuse_digests(digests: &[[u8; 32]]) -> Result<(), Error> {
    if digests.is_empty() {
        Ok(())
    } else {
        Err(Error::UnsupportedSchema)
    }
}

pub(super) fn map_draft(draft: &EventDraftV1) -> Result<DeclaredOutputV1, Error> {
    if !is_valid_id_v1(&draft.event_type) {
        return Err(Error::InvalidGuestOutput);
    }
    refuse_digests(&draft.dependency_digests).map(|()| DeclaredOutputV1 {
        draft: EventDraft::new(
            EntityId::from_ulid(Ulid::from(u128::from_be_bytes(draft.entity_id))),
            Kind::new(draft.event_type.clone()),
            CanonicalBytes::from_vec(draft.canonical_payload.clone()),
        ),
        direct_inputs: Vec::new(),
    })
}

fn length(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn payload_bytes(output: &PluginOutputV1) -> u64 {
    output
        .event_drafts
        .iter()
        .map(|draft| length(draft.canonical_payload.len()))
        .fold(0, u64::saturating_add)
}

pub(super) fn output_usage(output: &PluginOutputV1) -> OutputUsageV1 {
    OutputUsageV1 {
        event_count: length(output.event_drafts.len()),
        event_payload_bytes: payload_bytes(output),
        state_bytes: length(output.next_state_bytes.len()),
    }
}

pub(super) fn mapped_drafts(
    output: &PluginOutputV1,
    event_bytes: u64,
) -> Result<Vec<DeclaredOutputV1>, Error> {
    if payload_bytes(output) > event_bytes {
        return Err(Error::OutputLimitExceeded);
    }
    output.event_drafts.iter().map(map_draft).collect()
}

pub(super) fn mapped_output(
    output: &PluginOutputV1,
    event_bytes: u64,
) -> Result<StepOutput, Error> {
    mapped_drafts(output, event_bytes).and_then(|drafts| {
        refuse_digests(&output.consumed_dependencies)
            .map(|()| StepOutput::declared(Vec::new(), drafts))
    })
}
