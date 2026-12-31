use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError};

use pos_core::{
    event::{CanonicalBytes, Event, EventDraft, Kind},
    ids::{EventId, TimelineId},
};
use pos_plugin_persona::{
    PredictionOutcomeV1, PredictionSourceV1, EVENT_TYPE_PREDICTION_SOURCE,
    PREDICTION_SOURCE_VERSION_V1,
};
use pos_runtime::{Driver, ObservationView, RuntimeError, StepOutput};
use serde::Deserialize;

use crate::{
    EvalError, OutcomeEvidenceV1, OutcomePayload, PredictionPayload, EVENT_TYPE_OUTCOME,
    EVENT_TYPE_PREDICTION,
};

pub const DERIVED_PREDICTION_ID_PREFIX: &str = "eval:src:";

pub const MIN_DRAFTS_PER_PASS: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalDerivationConfigV1 {
    max_drafts_per_pass: u32,
    source_versions: BTreeSet<u32>,
}

impl EvalDerivationConfigV1 {
    /// # Errors
    /// Returns [`EvalError::InvalidConfiguration`] when the budget is below
    /// [`MIN_DRAFTS_PER_PASS`].
    pub fn new(max_drafts_per_pass: u32) -> Result<Self, EvalError> {
        if max_drafts_per_pass < MIN_DRAFTS_PER_PASS {
            return Err(EvalError::InvalidConfiguration);
        }
        Ok(Self {
            max_drafts_per_pass,
            source_versions: BTreeSet::from([PREDICTION_SOURCE_VERSION_V1]),
        })
    }

    #[must_use]
    pub fn with_source_versions(mut self, versions: impl IntoIterator<Item = u32>) -> Self {
        self.source_versions = versions.into_iter().collect();
        self
    }

    #[must_use]
    pub const fn max_drafts_per_pass(&self) -> u32 {
        self.max_drafts_per_pass
    }

    #[must_use]
    pub fn configuration_details(&self) -> Vec<u8> {
        let versions: Vec<String> = self
            .source_versions
            .iter()
            .map(ToString::to_string)
            .collect();
        format!(
            "eval-derivation-v2;source={EVENT_TYPE_PREDICTION_SOURCE};versions={};max-drafts={}",
            versions.join(","),
            self.max_drafts_per_pass
        )
        .into_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvalIntegrityFindingKindV1 {
    OrphanOutcome,
    MissingOutcome,
    UnsupportedSourceVersion,
    UndecodableSource,
    InvalidPrediction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvalIntegrityFindingV1 {
    pub source: EventId,
    pub kind: EvalIntegrityFindingKindV1,
}

#[derive(Clone, Debug, Default)]
pub struct EvalDerivationV1 {
    pub drafts: Vec<EventDraft>,
    pub findings: Vec<EvalIntegrityFindingV1>,
    pub decoded_sources: Vec<EventId>,
}

#[derive(Clone, Copy)]
enum SourceStateV1 {
    Eligible,
    OrphanOutcome,
    AwaitingOutcome,
    Complete,
}

const fn source_state(has_prediction: bool, has_outcome: bool) -> SourceStateV1 {
    match (has_prediction, has_outcome) {
        (false, false) => SourceStateV1::Eligible,
        (false, true) => SourceStateV1::OrphanOutcome,
        (true, false) => SourceStateV1::AwaitingOutcome,
        (true, true) => SourceStateV1::Complete,
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "ADR-113 §7: the reducer-module type list applies only inside `reducer.rs`; \
              source membership tests need no iteration order"
)]
fn caused_sources(prefix: &[Event], event_type: &str) -> std::collections::HashSet<EventId> {
    prefix
        .iter()
        .filter(|event| event.event_type.as_str() == event_type)
        .filter_map(|event| event.causation_id)
        .collect()
}

#[derive(Deserialize)]
struct SourceEnvelopeV1 {
    version: u32,
}

fn decode_source(
    source: &Event,
    config: &EvalDerivationConfigV1,
) -> Result<PredictionSourceV1, EvalIntegrityFindingKindV1> {
    let bytes = source.payload.as_slice();
    ciborium::from_reader::<SourceEnvelopeV1, _>(bytes)
        .map_err(|_| EvalIntegrityFindingKindV1::UndecodableSource)
        .and_then(|envelope| {
            if config.source_versions.contains(&envelope.version) {
                Ok(())
            } else {
                Err(EvalIntegrityFindingKindV1::UnsupportedSourceVersion)
            }
        })
        .and_then(|()| {
            ciborium::from_reader::<PredictionSourceV1, _>(bytes)
                .map_err(|_| EvalIntegrityFindingKindV1::UndecodableSource)
        })
}

fn valid_prediction(
    payload: PredictionSourceV1,
) -> Result<PredictionSourceV1, EvalIntegrityFindingKindV1> {
    if (0.0..=1.0).contains(&payload.predicted_prob) {
        Ok(payload)
    } else {
        Err(EvalIntegrityFindingKindV1::InvalidPrediction)
    }
}

fn encode<T: serde::Serialize>(payload: &T) -> CanonicalBytes {
    let mut buf = Vec::new();
    drop(ciborium::into_writer(payload, &mut buf));
    CanonicalBytes::from_vec(buf)
}

fn derived_draft(source: &Event, event_type: &str, payload: CanonicalBytes) -> EventDraft {
    let mut draft = EventDraft::new(source.entity, Kind::new(event_type), payload);
    draft.causation_id = Some(source.id);
    draft
}

fn derived_unit(source: &Event, payload: &PredictionSourceV1) -> Vec<EventDraft> {
    let prediction_id = format!("{DERIVED_PREDICTION_ID_PREFIX}{}", source.id);
    let prediction = derived_draft(
        source,
        EVENT_TYPE_PREDICTION,
        encode(&PredictionPayload {
            entity_id: source.entity.to_string(),
            predicted_prob: payload.predicted_prob,
            prediction_id: prediction_id.clone(),
        }),
    );
    let outcome = match payload.outcome {
        PredictionOutcomeV1::Absent => None,
        PredictionOutcomeV1::Observed(outcome) => Some(derived_draft(
            source,
            EVENT_TYPE_OUTCOME,
            encode(&OutcomePayload {
                prediction_id,
                outcome,
                evidence: Some(OutcomeEvidenceV1::PredictorSupplied),
            }),
        )),
    };
    std::iter::once(prediction).chain(outcome).collect()
}

struct UnitBudgetV1 {
    remaining: usize,
    closed: bool,
}

impl UnitBudgetV1 {
    const fn admit(&mut self, unit_len: usize) -> bool {
        if self.closed || unit_len > self.remaining {
            self.closed = true;
            return false;
        }
        self.remaining -= unit_len;
        true
    }
}

impl EvalDerivationV1 {
    fn record(&mut self, source: &Event, kind: EvalIntegrityFindingKindV1) {
        self.findings.push(EvalIntegrityFindingV1 {
            source: source.id,
            kind,
        });
    }

    fn derive_eligible(
        &mut self,
        source: &Event,
        config: &EvalDerivationConfigV1,
        budget: &mut UnitBudgetV1,
    ) {
        self.decoded_sources.push(source.id);
        match decode_source(source, config).and_then(valid_prediction) {
            Ok(payload) => {
                let unit = derived_unit(source, &payload);
                let fits = budget.admit(unit.len());
                self.drafts.extend(unit.into_iter().filter(|_| fits));
            }
            Err(kind) => self.record(source, kind),
        }
    }

    fn check_awaiting_outcome(&mut self, source: &Event, config: &EvalDerivationConfigV1) {
        self.decoded_sources.push(source.id);
        match decode_source(source, config) {
            Ok(payload) if payload.outcome != PredictionOutcomeV1::Absent => {
                self.record(source, EvalIntegrityFindingKindV1::MissingOutcome);
            }
            Ok(_) => {}
            Err(kind) => self.record(source, kind),
        }
    }
}

#[must_use]
pub fn derive_eval_units(prefix: &[Event], config: &EvalDerivationConfigV1) -> EvalDerivationV1 {
    let predicted = caused_sources(prefix, EVENT_TYPE_PREDICTION);
    let resolved = caused_sources(prefix, EVENT_TYPE_OUTCOME);
    let mut derivation = EvalDerivationV1::default();
    let mut budget = UnitBudgetV1 {
        remaining: usize::try_from(config.max_drafts_per_pass).unwrap_or(usize::MAX),
        closed: false,
    };
    for source in prefix
        .iter()
        .filter(|event| event.event_type.as_str() == EVENT_TYPE_PREDICTION_SOURCE)
    {
        match source_state(
            predicted.contains(&source.id),
            resolved.contains(&source.id),
        ) {
            SourceStateV1::Eligible => derivation.derive_eligible(source, config, &mut budget),
            SourceStateV1::OrphanOutcome => {
                derivation.record(source, EvalIntegrityFindingKindV1::OrphanOutcome);
            }
            SourceStateV1::AwaitingOutcome => derivation.check_awaiting_outcome(source, config),
            SourceStateV1::Complete => {}
        }
    }
    derivation
}

#[derive(Clone, Debug, Default)]
struct EvalPassDiagnosticsV1 {
    findings: Vec<EvalIntegrityFindingV1>,
    decoded_sources: Vec<EventId>,
}

#[derive(Clone, Debug, Default)]
pub struct EvalDiagnosticsV1 {
    #[expect(
        clippy::disallowed_types,
        reason = "host-side diagnostics channel, not reducer code"
    )]
    pass: Arc<std::sync::Mutex<EvalPassDiagnosticsV1>>,
}

impl EvalDiagnosticsV1 {
    #[must_use]
    pub fn findings(&self) -> Vec<EvalIntegrityFindingV1> {
        self.read().findings
    }

    #[must_use]
    pub fn decoded_sources(&self) -> Vec<EventId> {
        self.read().decoded_sources
    }

    fn read(&self) -> EvalPassDiagnosticsV1 {
        self.pass
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn publish(&self, pass: EvalPassDiagnosticsV1) {
        *self.pass.lock().unwrap_or_else(PoisonError::into_inner) = pass;
    }
}

pub struct EvalDerivationDriver {
    config: EvalDerivationConfigV1,
    subscriptions: [Kind; 3],
    diagnostics: EvalDiagnosticsV1,
    staged: Option<EvalPassDiagnosticsV1>,
}

impl EvalDerivationDriver {
    #[must_use]
    pub fn new(config: EvalDerivationConfigV1, diagnostics: EvalDiagnosticsV1) -> Self {
        Self {
            config,
            subscriptions: [
                Kind::new(EVENT_TYPE_PREDICTION_SOURCE),
                Kind::new(EVENT_TYPE_PREDICTION),
                Kind::new(EVENT_TYPE_OUTCOME),
            ],
            diagnostics,
            staged: None,
        }
    }
}

impl Driver for EvalDerivationDriver {
    fn name(&self) -> &'static str {
        "eval-derivation"
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn requires_verified_event_prefix(&self) -> bool {
        true
    }

    fn step(
        &mut self,
        _timeline: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        observations
            .verified_prefix_events()
            .ok_or_else(|| RuntimeError::MissingSnapshotAnchor {
                driver: self.name().to_owned(),
            })
            .map(|prefix| {
                let derivation = derive_eval_units(prefix, &self.config);
                self.staged = Some(EvalPassDiagnosticsV1 {
                    findings: derivation.findings,
                    decoded_sources: derivation.decoded_sources,
                });
                StepOutput::new(derivation.drafts)
            })
    }

    fn commit_step(&mut self) {
        self.diagnostics
            .publish(self.staged.take().unwrap_or_default());
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}
