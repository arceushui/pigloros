//! The read that resolves a claim's Intervention values to their bytes.

use std::collections::BTreeMap;

use pos_core::{
    ConsentAuthorityErrorV1, CoreError, EntityId, ErasureHostErrorV1, Event, EventId, TimelineId,
};
use pos_runtime::counterfactual::request_plan::{
    intervention_value_cbor_v1, intervention_value_digest_v1,
};
use pos_runtime::{
    ConsentSnapshotReadErrorV1, CounterfactualInterventionValueReadPortV1, ErasureExecutionHostV1,
};

use super::{content_root, StoredContentV1, CONTENT_EVENT_TYPE};
use crate::executor::counterfactual::records::{
    ClaimRecordV1, CounterfactualKindV1, InterventionRequestV1,
};

/// Why the Intervention values of a claim could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterventionValuesErrorV1 {
    /// The store holds no Event where the claim names its content.
    Missing,
    /// The named Event is not the intact content record of the claim.
    Corrupt,
    /// The content is erased.
    Erased,
    /// The host refused or failed the read.
    Host(ErasureHostErrorV1),
    /// The consent read authority refused the fenced read.
    Authority(ConsentAuthorityErrorV1),
}

impl From<ErasureHostErrorV1> for InterventionValuesErrorV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        if error == ErasureHostErrorV1::AccessFrozen {
            Self::Erased
        } else {
            Self::Host(error)
        }
    }
}

impl From<ConsentSnapshotReadErrorV1<ErasureHostErrorV1>> for InterventionValuesErrorV1 {
    fn from(error: ConsentSnapshotReadErrorV1<ErasureHostErrorV1>) -> Self {
        match error {
            ConsentSnapshotReadErrorV1::Host(error) | ConsentSnapshotReadErrorV1::Read(error) => {
                error.into()
            }
            ConsentSnapshotReadErrorV1::Authority(error) => Self::Authority(error),
        }
    }
}

/// The Intervention value bytes of one claim, resolved by their digest.
///
/// This is a snapshot of one read. Load it for each use and do not keep it
/// across commands: an erasure after [`Self::load`] is not seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayInterventionValuesV1 {
    values: BTreeMap<[u8; 32], Vec<u8>>,
}

impl GatewayInterventionValuesV1 {
    /// Read the values from the content Event the claim names.
    ///
    /// `entity` is that of the claim Event, which its content Event shares.
    /// The actor root is looked up first; the content Event is then read in
    /// one fenced read.
    ///
    /// # Errors
    /// The [`InterventionValuesErrorV1`] of a content record that is absent,
    /// damaged, erased or refused.
    pub fn load(
        host: &mut ErasureExecutionHostV1,
        entity: EntityId,
        claim: &ClaimRecordV1,
    ) -> Result<Self, InterventionValuesErrorV1> {
        content_event(host, claim)
            .and_then(|event| content_record(claim.kind, entity, &event))
            .and_then(|content| Self::from_content(&content))
    }

    fn from_content(content: &StoredContentV1) -> Result<Self, InterventionValuesErrorV1> {
        verified_interventions(content).map(|interventions| Self {
            values: interventions
                .into_iter()
                .map(|item| {
                    (
                        intervention_value_digest_v1(item.value_micro),
                        intervention_value_cbor_v1(item.value_micro),
                    )
                })
                .collect(),
        })
    }
}

impl CounterfactualInterventionValueReadPortV1 for GatewayInterventionValuesV1 {
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.values.get(value_digest).cloned())
    }
}

fn recorded_root(
    host: &mut ErasureExecutionHostV1,
    root: TimelineId,
) -> Result<TimelineId, InterventionValuesErrorV1> {
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(root))
        .map_err(InterventionValuesErrorV1::from)
        .and_then(|recorded| {
            recorded
                .then_some(root)
                .ok_or(InterventionValuesErrorV1::Missing)
        })
}

fn content_event(
    host: &mut ErasureExecutionHostV1,
    claim: &ClaimRecordV1,
) -> Result<Event, InterventionValuesErrorV1> {
    let id = EventId::from_ulid(claim.request_content_ref.event_id);
    content_root(claim)
        .map_err(|_| InterventionValuesErrorV1::Corrupt)
        .and_then(|root| recorded_root(host, root))
        .and_then(|root| {
            host.read_fenced(|reads| reads.event_by_id(root, id))
                .map_err(InterventionValuesErrorV1::from)
        })
        .and_then(|event| event.ok_or(InterventionValuesErrorV1::Missing))
}

fn content_record(
    kind: CounterfactualKindV1,
    entity: EntityId,
    event: &Event,
) -> Result<StoredContentV1, InterventionValuesErrorV1> {
    (event.event_type.as_str() == CONTENT_EVENT_TYPE && event.entity == entity)
        .then_some(event.payload.as_slice())
        .and_then(|payload| StoredContentV1::from_payload(kind, payload).ok())
        .ok_or(InterventionValuesErrorV1::Corrupt)
}

/// The Interventions of a record whose request still has its stored digest.
fn verified_interventions(
    content: &StoredContentV1,
) -> Result<Vec<&InterventionRequestV1>, InterventionValuesErrorV1> {
    let (computed, interventions): (_, Vec<_>) = match content {
        StoredContentV1::Fork(fork) => (
            fork.request.request_digest(),
            fork.request.interventions.iter().collect(),
        ),
        StoredContentV1::Ensemble(ensemble) => (
            ensemble.request.request_digest(),
            ensemble
                .request
                .forks
                .iter()
                .flat_map(|fork| &fork.interventions)
                .collect(),
        ),
    };
    (computed == Ok(content.request_digest()))
        .then_some(interventions)
        .ok_or(InterventionValuesErrorV1::Corrupt)
}
