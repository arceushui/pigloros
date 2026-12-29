//! A claim's Intervention values: their bytes and their artifact availability.

use std::collections::BTreeMap;

use pos_conformance::counterfactual::plan::FrozenArtifactDescriptorV1;
use pos_core::{
    ConsentAuthorityErrorV1, CoreError, EntityId, ErasureHostErrorV1, Event, TimelineId,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualFrozenArtifactsV1, FrozenArtifactAvailabilityV1,
};
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use pos_runtime::counterfactual::request_plan::intervention_value_digest_v1;
use pos_runtime::{
    ConsentSnapshotReadErrorV1, CounterfactualInterventionValueReadPortV1, ErasureExecutionHostV1,
};

use super::{
    bound_content, content_root, plan::members_digest, read_content_event, StoredContentV1,
};
use crate::executor::counterfactual::{
    host_inputs::frozen::INTERVENTION_VALUE_SCHEMA_ID,
    records::{ClaimRecordV1, InterventionRequestV1},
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
/// across commands: an erasure after [`Self::load`] is not seen. It also
/// answers which value artifacts it holds, and the default holds none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
        load_claim_content(host, entity, claim).map(|content| Self::from_content(&content))
    }

    fn from_content(content: &StoredContentV1) -> Self {
        Self {
            values: interventions_of(content)
                .into_iter()
                .map(|item| {
                    (
                        intervention_value_digest_v1(item.value_micro),
                        intervention_value_cbor_v1(item.value_micro),
                    )
                })
                .collect(),
        }
    }
}

impl CounterfactualInterventionValueReadPortV1 for GatewayInterventionValuesV1 {
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.values.get(value_digest).cloned())
    }
}

/// An artifact is `Present` when its schema is the Intervention value schema
/// and its digest is that of a held value, and `Missing` otherwise. No value is
/// keyed by anything but its digest, so a digest mismatch is never reported.
impl CounterfactualFrozenArtifactsV1 for GatewayInterventionValuesV1 {
    fn availability(
        &self,
        descriptor: &FrozenArtifactDescriptorV1,
    ) -> FrozenArtifactAvailabilityV1 {
        if descriptor.schema_id == INTERVENTION_VALUE_SCHEMA_ID
            && self.values.contains_key(&descriptor.artifact_digest)
        {
            FrozenArtifactAvailabilityV1::Present
        } else {
            FrozenArtifactAvailabilityV1::Missing
        }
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

fn recorded_content_event(
    host: &mut ErasureExecutionHostV1,
    claim: &ClaimRecordV1,
) -> Result<Event, InterventionValuesErrorV1> {
    content_root(host, claim)
        .map_err(InterventionValuesErrorV1::from)
        .and_then(|root| root.ok_or(InterventionValuesErrorV1::Corrupt))
        .and_then(|root| recorded_root(host, root))
        .and_then(|root| {
            read_content_event(host, root, claim).map_err(InterventionValuesErrorV1::from)
        })
        .and_then(|event| event.ok_or(InterventionValuesErrorV1::Missing))
}

/// The content record a claim names, checked to be that claim's and intact.
///
/// `entity` is that of the claim Event, which its content Event shares. The
/// actor root is looked up first; the content Event is then read in one fenced
/// read.
///
/// # Errors
/// The [`InterventionValuesErrorV1`] of a content record that is absent,
/// damaged, erased or refused.
pub(in crate::executor::counterfactual) fn load_claim_content(
    host: &mut ErasureExecutionHostV1,
    entity: EntityId,
    claim: &ClaimRecordV1,
) -> Result<StoredContentV1, InterventionValuesErrorV1> {
    recorded_content_event(host, claim)
        .and_then(|event| {
            bound_content(claim.kind, entity, &event)
                .map_err(|_| InterventionValuesErrorV1::Corrupt)
        })
        .and_then(intact)
        .and_then(|content| of_claim(claim, content))
}

/// A record whose request still has its stored digest.
fn intact(content: StoredContentV1) -> Result<StoredContentV1, InterventionValuesErrorV1> {
    let computed = match &content {
        StoredContentV1::Fork(fork) => fork.request.request_digest(),
        StoredContentV1::Ensemble(ensemble) => ensemble.request.request_digest(),
    };
    (computed == Ok(content.request_digest()))
        .then_some(content)
        .ok_or(InterventionValuesErrorV1::Corrupt)
}

/// A record that asks for what its claim names and, for an ensemble, whose
/// members still have their stored digest.
fn of_claim(
    claim: &ClaimRecordV1,
    content: StoredContentV1,
) -> Result<StoredContentV1, InterventionValuesErrorV1> {
    let (requested, members_intact) = match &content {
        StoredContentV1::Fork(fork) => {
            let request = &fork.request;
            let requested = (
                request.preview_id,
                &request.parent_cut,
                request.horizon_ticks,
                request.profile_id.as_str(),
                1,
            );
            (requested, true)
        }
        StoredContentV1::Ensemble(ensemble) => {
            let request = &ensemble.request;
            let requested = (
                request.preview_id,
                &request.parent_cut,
                request.horizon_ticks,
                request.profile_id.as_str(),
                u8::try_from(request.forks.len()).unwrap_or_default(),
            );
            let digest = members_digest(&ensemble.plan_digests, &request.forks);
            (requested, ensemble.ensemble_plan_digest == digest)
        }
    };
    let claimed = (
        claim.preview_id,
        &claim.parent_cut,
        claim.horizon_ticks,
        claim.profile_id.as_str(),
        claim.member_count,
    );
    (members_intact && claimed == requested)
        .then_some(content)
        .ok_or(InterventionValuesErrorV1::Corrupt)
}

fn interventions_of(content: &StoredContentV1) -> Vec<&InterventionRequestV1> {
    match content {
        StoredContentV1::Fork(fork) => fork.request.interventions.iter().collect(),
        StoredContentV1::Ensemble(ensemble) => ensemble
            .request
            .forks
            .iter()
            .flat_map(|fork| &fork.interventions)
            .collect(),
    }
}
