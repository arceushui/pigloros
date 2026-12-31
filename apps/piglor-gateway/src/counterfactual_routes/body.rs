//! The `createFork` and `createEnsemble` bodies, read into the stored request.
//!
//! A body outside the contract is `400`, a request whose canonical form does
//! not fit one content Event is `413`, and after those a request this Gateway
//! does not run yet is `422 admission-rejected`, all before the authority
//! decision's claim lookup.

use axum::http::StatusCode;
use serde::{de::IntoDeserializer as _, Deserialize, Deserializer};
use serde_json::Value;
use ulid::Ulid;

use crate::{
    decision_preview::route::is_execution_profile_id,
    executor::counterfactual::{
        commit::CommitRequestV1,
        measure::is_measurable,
        records::{
            ensemble_request_fits, fork_request_fits, ConditionV1, EnsembleForkRequestV1,
            EnsemblePlanRecordV1, EnsembleRequestV1, ForkRequestV1, InterventionRequestV1,
            MeasureRequestV1, ParentCutV1, RecordErrorV1, MAX_MEASURES, MAX_MEMBERS,
        },
    },
    problem::{ProblemCodeV1, ProblemV1},
    revision::{canonical_ulid, domain_key},
};

/// The longest `state_schema_id` of a measure.
const MAX_STATE_SCHEMA_ID_BYTES: usize = 256;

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
    #[serde(deserialize_with = "named")]
    condition: ConditionNameV1,
    interventions: Vec<InterventionBodyV1>,
    #[serde(default, deserialize_with = "present")]
    replicates: Option<u8>,
    #[serde(default, deserialize_with = "present_name")]
    reissue_content_mode: Option<ReissueContentModeV1>,
    #[serde(default, deserialize_with = "present")]
    min_complete: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReissueContentModeV1 {
    Recorded,
    Fresh,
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
    #[serde(rename = "operation", deserialize_with = "named")]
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

/// A name written as a string: the derived reader of a unit variant also takes
/// `{name: null}`.
fn named<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    String::deserialize(deserializer).and_then(|name| T::deserialize(name.into_deserializer()))
}

/// A name that is there, written as a string.
fn present_name<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    named(deserializer).map(Some)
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
    const fn asks_for_replicates(&self) -> bool {
        self.replicates.is_some()
            || self.reissue_content_mode.is_some()
            || self.min_complete.is_some()
    }

    /// Whether each member count the condition states is within the contract.
    fn replication_in_bounds(&self) -> bool {
        [self.replicates, self.min_complete]
            .into_iter()
            .flatten()
            .all(|count| (1..=MAX_MEMBERS).contains(&count))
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

/// The entries of the list member `name` of `value`, or none.
fn entries<'a>(value: &'a Value, name: &'static str) -> impl Iterator<Item = &'a Value> {
    value
        .get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Whether the body, its parent cut, its conditions and its Interventions are
/// objects: the derived readers also take an array of the members in order.
fn all_objects(body: &Value) -> bool {
    let interventions = entries(body, "conditions")
        .chain([body])
        .flat_map(|holder| entries(holder, "interventions"));
    [Some(body), body.get("parent_cut")]
        .into_iter()
        .flatten()
        .chain(entries(body, "conditions"))
        .chain(interventions)
        .all(Value::is_object)
}

/// `body` read as a `T`, when every struct in it is an object.
fn read<'de, T: Deserialize<'de>>(body: &'de Value) -> Option<T> {
    T::deserialize(body).ok().filter(|_| all_objects(body))
}

/// The preview of the path and the profile of the body, when both are well
/// formed.
fn preview_of(preview_id: &str, profile_id: &str) -> Option<Ulid> {
    canonical_ulid(preview_id).filter(|_| is_execution_profile_id(profile_id))
}

/// Whether a Fork request encodes and fits one content Event.
fn fork_fits(fork: &ForkRequestV1) -> Result<bool, RecordErrorV1> {
    fork.to_bytes().map(|bytes| fork_request_fits(bytes.len()))
}

/// Whether an ensemble request encodes and fits one content Event.
///
/// An ensemble of one member has no canonical form and admission refuses it, so
/// it is bounded as the Fork of that member.
fn ensemble_fits(ensemble: &EnsembleRequestV1) -> Result<bool, RecordErrorV1> {
    match ensemble.forks.as_slice() {
        [only] => fork_fits(&ForkRequestV1 {
            preview_id: ensemble.preview_id,
            parent_cut: ensemble.parent_cut.clone(),
            horizon_ticks: ensemble.horizon_ticks,
            profile_id: ensemble.profile_id.clone(),
            label: only.label.clone(),
            interventions: only.interventions.clone(),
        }),
        _ => ensemble.to_bytes().map(|bytes| {
            ensemble_request_fits(bytes.len(), EnsemblePlanRecordV1::admission_len(ensemble))
        }),
    }
}

/// `request` when its canonical form encodes and fits one content Event.
fn bounded(request: CommitRequestV1) -> Result<CommitRequestV1, ProblemV1> {
    let fits = match &request {
        CommitRequestV1::Fork(fork) => fork_fits(fork),
        CommitRequestV1::Ensemble(ensemble) => ensemble_fits(ensemble),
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
    let body: ForkBodyV1 = read(body).ok_or_else(malformed)?;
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
    measurable(&body.measures).is_none().then(|| {
        not_run_yet("only the position and linear velocity of a world.body.v1 entity are measured")
    })
}

/// The measures of a body as they are stored, when every one of them names a
/// quantity that can be measured.
fn measurable(measures: &[Value]) -> Option<Vec<MeasureRequestV1>> {
    measures
        .iter()
        .map(|measure| {
            let text = |name: &str| measure.get(name).and_then(Value::as_str);
            let (schema, field) = (text("state_schema_id")?, text("field")?);
            let entity_id = text("entity_id").and_then(canonical_ulid)?;
            is_measurable(schema, field).then(|| MeasureRequestV1 {
                state_schema_id: schema.to_owned(),
                entity_id,
                field: field.to_owned(),
            })
        })
        .collect()
}

/// Whether the arrays and the member counts of an ensemble body are within
/// the contract's bounds.
fn counted(body: &EnsembleBodyV1) -> bool {
    (1..=usize::from(MAX_MEMBERS)).contains(&body.conditions.len())
        && body.measures.len() <= usize::from(MAX_MEASURES)
        && body
            .conditions
            .iter()
            .all(ConditionBodyV1::replication_in_bounds)
}

/// Whether `text` matches `^[a-z][a-z0-9_.:-]*$` in at most 256 bytes.
fn is_state_schema_id(text: &str) -> bool {
    text.len() <= MAX_STATE_SCHEMA_ID_BYTES
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.:-".contains(&byte)
        })
}

/// Whether `measure` is an object of the three string members of a measure,
/// naming its entity by ID.
fn is_measure(measure: &Value) -> bool {
    let text = |name: &str| measure.get(name).and_then(Value::as_str);
    measure
        .as_object()
        .is_some_and(|members| members.len() == 3)
        && text("state_schema_id").is_some_and(is_state_schema_id)
        && text("field").is_some_and(domain_key)
        && text("entity_id").and_then(canonical_ulid).is_some()
}

/// Whether the measures of an ensemble body are distinct measures.
fn listed(body: &EnsembleBodyV1) -> bool {
    body.measures
        .iter()
        .enumerate()
        .all(|(index, measure)| is_measure(measure) && !body.measures[..index].contains(measure))
}

/// `request` with a stand-in Intervention in each condition that has none, so
/// that the rest of it is still checked and bounded before the interim rule
/// refuses it.
fn completed(mut request: EnsembleRequestV1) -> EnsembleRequestV1 {
    let stand_in = InterventionRequestV1 {
        effective_tick: 0,
        ordinal: 0,
        target_entity_id: request.preview_id,
        field: "none".to_owned(),
        value_micro: 0,
        rationale: None,
    };
    for fork in &mut request.forks {
        if fork.interventions.is_empty() {
            fork.interventions.push(stand_in.clone());
        }
    }
    request
}

/// The request of a `createEnsemble` body on the preview `preview_id`.
///
/// # Errors
/// `400` for a body or path outside the contract, `413` for a request too
/// large to store, and then `422` for replicates, a condition without an
/// Intervention or a measure of a quantity that is not measured.
pub(super) fn ensemble_request(
    preview_id: &str,
    body: &Value,
) -> Result<CommitRequestV1, ProblemV1> {
    let body: EnsembleBodyV1 = read(body)
        .filter(counted)
        .filter(listed)
        .ok_or_else(malformed)?;
    let preview_id = preview_of(preview_id, &body.profile_id).ok_or_else(malformed)?;
    let refusal = interim_refusal(&body);
    let measures = measurable(&body.measures).unwrap_or_default();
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
    let request = bounded(CommitRequestV1::Ensemble(completed(EnsembleRequestV1 {
        preview_id,
        parent_cut,
        horizon_ticks: body.horizon_ticks,
        profile_id: body.profile_id,
        forks,
        measures,
    })))?;
    refusal.map_or(Ok(request), Err)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
