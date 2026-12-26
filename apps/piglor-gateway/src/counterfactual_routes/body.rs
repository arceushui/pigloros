//! The `createFork` and `createEnsemble` bodies, read into the stored request.
//!
//! A body outside the contract is `400`, a request this Gateway does not run
//! yet is `422 admission-rejected`, and a request whose canonical form does not
//! fit one content Event is `413`, all before the authority decision's claim
//! lookup.

use axum::http::StatusCode;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use ulid::Ulid;

use crate::{
    decision_preview::route::is_execution_profile_id,
    executor::counterfactual::{
        commit::CommitRequestV1,
        records::{
            ensemble_request_fits, fork_request_fits, ConditionV1, EnsembleForkRequestV1,
            EnsembleRequestV1, ForkRequestV1, InterventionRequestV1, ParentCutV1, RecordErrorV1,
            MAX_MEMBERS,
        },
    },
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
};

/// The most measures the contract lets a request name.
const MAX_MEASURES: usize = 16;

/// The body of `createFork`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForkBodyV1 {
    parent_cut: CutBodyV1,
    horizon_ticks: u16,
    profile_id: String,
    label: String,
    interventions: Vec<InterventionBodyV1>,
}

/// The body of `createEnsemble`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnsembleBodyV1 {
    parent_cut: CutBodyV1,
    horizon_ticks: u16,
    profile_id: String,
    conditions: Vec<ConditionBodyV1>,
    measures: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CutBodyV1 {
    timeline_id: String,
    seq: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionBodyV1 {
    label: String,
    condition: ConditionNameV1,
    interventions: Vec<InterventionBodyV1>,
    #[serde(default, deserialize_with = "present")]
    replicates: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    reissue_content_mode: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    min_complete: Option<Value>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConditionNameV1 {
    Ordinary,
    Adversarial,
}

#[derive(Deserialize)]
enum OperationNameV1 {
    #[serde(rename = "set")]
    Set,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterventionBodyV1 {
    ordinal: u16,
    effective_tick: u64,
    target_entity_id: String,
    field: String,
    #[serde(rename = "operation")]
    _operation: OperationNameV1,
    value_micro: i64,
    #[serde(default, deserialize_with = "present")]
    rationale: Option<String>,
}

/// A member that is there, so that a `null` is read as its own type rather
/// than as an absent member.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn malformed() -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::InvalidRequest,
        StatusCode::BAD_REQUEST,
        "the body or the path is not a counterfactual request",
    )
}

fn oversized() -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::ResourceLimitExceeded,
        StatusCode::PAYLOAD_TOO_LARGE,
        "the request does not fit one content record",
    )
}

fn not_run_yet(detail: &'static str) -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::AdmissionRejected,
        StatusCode::UNPROCESSABLE_ENTITY,
        detail,
    )
}

impl CutBodyV1 {
    fn into_cut(self) -> Option<ParentCutV1> {
        canonical_ulid(&self.timeline_id).map(|timeline_id| ParentCutV1 {
            timeline_id,
            seq: self.seq,
        })
    }
}

impl InterventionBodyV1 {
    fn into_intervention(self) -> Option<InterventionRequestV1> {
        canonical_ulid(&self.target_entity_id).map(|target_entity_id| InterventionRequestV1 {
            effective_tick: self.effective_tick,
            ordinal: self.ordinal,
            target_entity_id,
            field: self.field,
            value_micro: self.value_micro,
            rationale: self.rationale,
        })
    }
}

fn interventions(body: Vec<InterventionBodyV1>) -> Option<Vec<InterventionRequestV1>> {
    body.into_iter()
        .map(InterventionBodyV1::into_intervention)
        .collect()
}

impl ConditionBodyV1 {
    /// Whether the condition asks for something no run does yet.
    fn asks_for_replicates(&self) -> bool {
        [
            &self.replicates,
            &self.reissue_content_mode,
            &self.min_complete,
        ]
        .into_iter()
        .any(Option::is_some)
    }

    fn into_member(self) -> Option<EnsembleForkRequestV1> {
        let condition = match self.condition {
            ConditionNameV1::Ordinary => ConditionV1::Ordinary,
            ConditionNameV1::Adversarial => ConditionV1::Adversarial,
        };
        interventions(self.interventions).map(|interventions| EnsembleForkRequestV1 {
            label: self.label,
            condition,
            interventions,
        })
    }
}

/// The preview of the path and the profile of the body, when both are well
/// formed.
fn preview_of(preview_id: &str, profile_id: &str) -> Option<Ulid> {
    canonical_ulid(preview_id).filter(|_| is_execution_profile_id(profile_id))
}

/// `request` when its canonical form encodes and fits one content Event.
fn bounded(request: CommitRequestV1) -> Result<CommitRequestV1, ProblemV1> {
    let fits = match &request {
        CommitRequestV1::Fork(fork) => fork.to_bytes().map(|bytes| fork_request_fits(bytes.len())),
        CommitRequestV1::Ensemble(ensemble) => ensemble
            .to_bytes()
            .map(|bytes| ensemble_request_fits(bytes.len(), ensemble.forks.len())),
    };
    match fits {
        Ok(true) => Ok(request),
        Ok(false) | Err(RecordErrorV1::TooLarge) => Err(oversized()),
        Err(_) => Err(malformed()),
    }
}

/// The request of a `createFork` body on the preview `preview_id`.
///
/// # Errors
/// `400` for a body or path outside the contract, and `413` for a request too
/// large to store.
pub(super) fn fork_request(preview_id: &str, body: &Value) -> Result<CommitRequestV1, ProblemV1> {
    let body = ForkBodyV1::deserialize(body).map_err(|_| malformed())?;
    let preview_id = preview_of(preview_id, &body.profile_id).ok_or_else(malformed)?;
    let (parent_cut, interventions) = body
        .parent_cut
        .into_cut()
        .zip(interventions(body.interventions))
        .ok_or_else(malformed)?;
    bounded(CommitRequestV1::Fork(ForkRequestV1 {
        preview_id,
        parent_cut,
        horizon_ticks: body.horizon_ticks,
        profile_id: body.profile_id,
        label: body.label,
        interventions,
    }))
}

/// The refusal of what an ensemble body asks for and no run does yet.
fn interim_refusal(body: &EnsembleBodyV1) -> Option<ProblemV1> {
    if !body.measures.is_empty() {
        return Some(not_run_yet("measures are not computed yet"));
    }
    if body
        .conditions
        .iter()
        .any(ConditionBodyV1::asks_for_replicates)
    {
        return Some(not_run_yet("replicates are not run yet"));
    }
    if body
        .conditions
        .iter()
        .any(|condition| condition.interventions.is_empty())
    {
        return Some(not_run_yet("a condition needs an Intervention"));
    }
    (body.conditions.len() < 2).then(|| not_run_yet("an ensemble needs two conditions"))
}

/// Whether the arrays of an ensemble body are within the contract's counts.
fn counted(body: &EnsembleBodyV1) -> bool {
    (1..=usize::from(MAX_MEMBERS)).contains(&body.conditions.len())
        && body.measures.len() <= MAX_MEASURES
}

/// The request of a `createEnsemble` body on the preview `preview_id`.
///
/// # Errors
/// `400` for a body or path outside the contract, `422` for measures,
/// replicates, a condition without an Intervention or a single condition, and
/// `413` for a request too large to store.
pub(super) fn ensemble_request(
    preview_id: &str,
    body: &Value,
) -> Result<CommitRequestV1, ProblemV1> {
    let body = EnsembleBodyV1::deserialize(body)
        .ok()
        .filter(counted)
        .ok_or_else(malformed)?;
    let preview_id = preview_of(preview_id, &body.profile_id).ok_or_else(malformed)?;
    if let Some(refusal) = interim_refusal(&body) {
        return Err(refusal);
    }
    let forks = body
        .conditions
        .into_iter()
        .map(ConditionBodyV1::into_member)
        .collect::<Option<Vec<_>>>();
    let (parent_cut, forks) = body
        .parent_cut
        .into_cut()
        .zip(forks)
        .ok_or_else(malformed)?;
    bounded(CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id,
        parent_cut,
        horizon_ticks: body.horizon_ticks,
        profile_id: body.profile_id,
        forks,
    }))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
