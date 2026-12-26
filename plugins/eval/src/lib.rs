#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

mod derivation;
mod event_mapping;
mod metric_profile;

pub use derivation::{
    derive_eval_units, EvalDerivationConfigV1, EvalDerivationDriver, EvalDerivationV1,
    EvalDiagnosticsV1, EvalIntegrityFindingKindV1, EvalIntegrityFindingV1,
    DERIVED_PREDICTION_ID_PREFIX, MIN_DRAFTS_PER_PASS,
};
pub use event_mapping::{
    compute_report_from_events, map_events_to_metric_input, CalibrationReport, EvalEvidenceV1,
    EvalMetricMappingV1,
};
pub use metric_profile::{
    decode_quantization_input_v1, encode_quantization_result_v1, quantize_probability,
    MetricCountsV1, MetricErrorV1, MetricFailureV1, MetricInputV1, MetricOutcomeV1,
    MetricRecordStateV1, MetricRecordV1, MetricRedactionStateV1, MetricResultV1, MetricValuesV1,
    ReliabilityBin, MAX_METRIC_IDENTIFIER_BYTES, MAX_METRIC_RECORDS, MAX_NESTING_DEPTH,
    MAX_QUANTIZATION_PATTERNS, METRIC_ALGORITHM_ID, METRIC_ALGORITHM_MAJOR, MICROS_PER_UNIT,
};

use pos_core::{
    event::Kind,
    ids::PluginId,
    plugin::{Capability, Plugin},
};
use pos_runtime::{
    InstalledPluginFactoryV1, InstalledPluginProductV1, NoActionApproverV1, PluginRunInputsV1,
};
use serde::{Deserialize, Serialize};

mod reducer;

pub use reducer::EvalReducer;

pub const EVENT_TYPE_PREDICTION: &str = "eval.prediction";
pub const EVENT_TYPE_OUTCOME: &str = "eval.outcome";
pub const ENTITY_KIND: &str = "eval-target";

#[derive(Debug, thiserror::Error)]
pub enum EvalError {
    #[error("payload decode error: {0}")]
    Decode(String),
    #[error("calibration artifact is unavailable for authoritative use")]
    ArtifactUnavailable,
    #[error("derivation budget must admit at least one whole prediction unit")]
    InvalidConfiguration,
    #[error("metric input rejected: {0}")]
    Metric(#[from] MetricFailureV1),
    #[error("duplicate outcome at {coordinate}")]
    DuplicateOutcome { coordinate: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PredictionPayload {
    pub entity_id: String,
    pub predicted_prob: f64,
    pub prediction_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutcomeEvidenceV1 {
    PredictorSupplied,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutcomePayload {
    pub prediction_id: String,
    pub outcome: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<OutcomeEvidenceV1>,
}

/// # Panics
/// Never panics; CBOR encoding of [`PredictionPayload`] is infallible.
#[must_use]
pub fn draft_prediction(
    entity: pos_core::ids::EntityId,
    entity_id: &str,
    predicted_prob: f64,
    prediction_id: &str,
) -> pos_core::event::EventDraft {
    use pos_core::event::{CanonicalBytes, EventDraft, Kind};

    let payload = PredictionPayload {
        entity_id: entity_id.to_owned(),
        predicted_prob,
        prediction_id: prediction_id.to_owned(),
    };
    let mut buf = Vec::new();
    assert!(ciborium::into_writer(&payload, &mut buf).is_ok());
    EventDraft::new(
        entity,
        Kind::new(EVENT_TYPE_PREDICTION),
        CanonicalBytes::from_vec(buf),
    )
}

/// # Panics
/// Never panics; CBOR encoding of [`OutcomePayload`] is infallible.
#[must_use]
pub fn draft_outcome(
    entity: pos_core::ids::EntityId,
    prediction_id: &str,
    outcome: bool,
) -> pos_core::event::EventDraft {
    use pos_core::event::{CanonicalBytes, EventDraft, Kind};

    let payload = OutcomePayload {
        prediction_id: prediction_id.to_owned(),
        outcome,
        evidence: None,
    };
    let mut buf = Vec::new();
    assert!(ciborium::into_writer(&payload, &mut buf).is_ok());
    EventDraft::new(
        entity,
        Kind::new(EVENT_TYPE_OUTCOME),
        CanonicalBytes::from_vec(buf),
    )
}

pub struct EvalPlugin {
    id: PluginId,
}

impl Default for EvalPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl EvalPlugin {
    #[must_use]
    pub fn new() -> Self {
        Self {
            id: PluginId::new(),
        }
    }
}

impl Plugin for EvalPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        "eval"
    }

    fn version(&self) -> &'static str {
        "0.3.0"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![
                Kind::new(EVENT_TYPE_PREDICTION),
                Kind::new(EVENT_TYPE_OUTCOME),
            ],
            owned_entity_kinds: vec![ENTITY_KIND.to_owned()],
            has_driver: true,
            has_reducer: true,
        }
    }
}

impl InstalledPluginFactoryV1 for EvalPlugin {
    type Configuration = ();
    type Plugin = Self;
    type Approver = NoActionApproverV1;

    fn configuration_details(_configuration: &()) -> Vec<u8> {
        pos_runtime::EMPTY_CONFIGURATION_DETAILS_V1.to_vec()
    }

    fn build(
        _configuration: &(),
        inputs: &PluginRunInputsV1,
    ) -> InstalledPluginProductV1<Self, NoActionApproverV1> {
        InstalledPluginProductV1 {
            plugin: Self {
                id: inputs.plugin_id,
            },
            reducer: Some(Box::new(EvalReducer)),
            driver: None,
            approver: None,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "unexpected eval fixture error: {error:?}"
                )))
            })
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| std::panic::resume_unwind(Box::new("missing fixture value")))
        }
    }

    use super::*;
    use pos_core::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::{CanonicalBytes, Event, Kind, SchemaVersion},
        ids::{EntityId, EventId},
        state::Reducer,
    };

    fn encode_prediction(entity_id: &str, predicted_prob: f64, prediction_id: &str) -> Vec<u8> {
        let p = PredictionPayload {
            entity_id: entity_id.to_owned(),
            predicted_prob,
            prediction_id: prediction_id.to_owned(),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&p, &mut buf).test_ok();
        buf
    }

    fn encode_outcome(prediction_id: &str, outcome: bool) -> Vec<u8> {
        let o = OutcomePayload {
            prediction_id: prediction_id.to_owned(),
            outcome,
            evidence: None,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&o, &mut buf).test_ok();
        buf
    }

    fn make_event(entity: EntityId, kind: &str, payload: Vec<u8>, seq: u64) -> Event {
        Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new(kind),
            payload: CanonicalBytes::from_vec(payload),
            wall_time: WallTime::from_micros(seq),
            seq: Seq::from_u64(seq),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_new_and_default_have_same_name() {
        let p1 = EvalPlugin::new();
        let p2 = EvalPlugin::default();
        assert_eq!(p1.name(), p2.name());
        assert_eq!(p1.name(), "eval");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_id_is_unique() {
        let p1 = EvalPlugin::new();
        let p2 = EvalPlugin::new();
        assert_ne!(p1.id(), p2.id());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_capability() {
        let plugin = EvalPlugin::new();
        let cap = plugin.capability();
        assert_eq!(cap.owned_event_types.len(), 2);
        assert!(cap
            .owned_event_types
            .iter()
            .any(|k| k.as_str() == EVENT_TYPE_PREDICTION));
        assert!(cap
            .owned_event_types
            .iter()
            .any(|k| k.as_str() == EVENT_TYPE_OUTCOME));
        assert_eq!(cap.owned_entity_kinds, vec![ENTITY_KIND.to_owned()]);
        assert!(cap.has_driver);
        assert!(cap.has_reducer);
        assert_eq!(plugin.version(), "0.3.0");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_initial_state() {
        let reducer = EvalReducer;
        let state = reducer.initial();
        assert_eq!(
            state
                .get("n_predictions")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            state.get("n_outcomes").and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            state
                .get("predictions")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            state
                .get("outcomes")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(0)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_appends_in_place_and_replaces_absent_or_non_array_records() {
        let reducer = EvalReducer;
        let entity = EntityId::new();
        let prediction = make_event(
            entity,
            EVENT_TYPE_PREDICTION,
            encode_prediction("e1", 0.25, "p1"),
            1,
        );
        let outcome = make_event(entity, EVENT_TYPE_OUTCOME, encode_outcome("p1", true), 2);

        let mut absent = pos_core::state::State::new();
        reducer.apply(&mut absent, &prediction);
        reducer.apply(&mut absent, &outcome);
        let mut non_array = pos_core::state::State::new();
        non_array.set("predictions", serde_json::json!("not an array"));
        non_array.set("outcomes", serde_json::json!({ "stale": true }));
        reducer.apply(&mut non_array, &prediction);
        reducer.apply(&mut non_array, &outcome);

        for state in [&absent, &non_array] {
            assert_eq!(
                state.get("predictions"),
                Some(&serde_json::json!([{ "prediction_id": "p1", "predicted_prob": 0.25 }]))
            );
            assert_eq!(
                state.get("outcomes"),
                Some(&serde_json::json!([{ "prediction_id": "p1", "outcome": true }]))
            );
            assert_eq!(state.get("n_predictions"), Some(&serde_json::json!(1)));
            assert_eq!(state.get("n_outcomes"), Some(&serde_json::json!(1)));
        }

        let mut grown = reducer.initial();
        for _ in 0..3 {
            reducer.apply(&mut grown, &prediction);
        }
        assert_eq!(
            grown
                .get("predictions")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(3)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_applies_prediction_events() {
        let reducer = EvalReducer;
        let entity = EntityId::new();
        let mut state = reducer.initial();

        let event = make_event(
            entity,
            EVENT_TYPE_PREDICTION,
            encode_prediction("e1", 0.7, "p1"),
            1,
        );
        reducer.apply(&mut state, &event);

        assert_eq!(
            state
                .get("n_predictions")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        let preds = state
            .get("predictions")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(preds.len(), 1);
        assert_eq!(preds[0]["prediction_id"].as_str(), Some("p1"));
        assert_eq!(
            preds[0]["predicted_prob"].as_f64().map(f64::to_bits),
            Some(0.7_f64.to_bits())
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_applies_outcome_events() {
        let reducer = EvalReducer;
        let entity = EntityId::new();
        let mut state = reducer.initial();

        let event = make_event(entity, EVENT_TYPE_OUTCOME, encode_outcome("p1", true), 1);
        reducer.apply(&mut state, &event);

        assert_eq!(
            state.get("n_outcomes").and_then(serde_json::Value::as_u64),
            Some(1)
        );
        let outcomes = state
            .get("outcomes")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0]["prediction_id"].as_str(), Some("p1"));
        assert_eq!(outcomes[0]["outcome"].as_bool(), Some(true));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_ignores_other_event_types() {
        let reducer = EvalReducer;
        let entity = EntityId::new();
        let mut state = reducer.initial();

        let event = make_event(entity, "some.other.event", vec![], 1);
        reducer.apply(&mut state, &event);

        assert_eq!(
            state
                .get("n_predictions")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert_eq!(
            state.get("n_outcomes").and_then(serde_json::Value::as_u64),
            Some(0)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_skips_bad_cbor_payload_silently() {
        let reducer = EvalReducer;
        let entity = EntityId::new();
        let mut state = reducer.initial();

        let event = make_event(entity, EVENT_TYPE_PREDICTION, vec![0xFF, 0x00], 1);
        reducer.apply(&mut state, &event);

        assert_eq!(
            state
                .get("n_predictions")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        let preds = state
            .get("predictions")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(preds.len(), 0);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reducer_skips_bad_cbor_outcome_payload_silently() {
        let reducer = EvalReducer;
        let entity = EntityId::new();
        let mut state = reducer.initial();

        let event = make_event(entity, EVENT_TYPE_OUTCOME, vec![0xFF, 0x00], 1);
        reducer.apply(&mut state, &event);

        assert_eq!(
            state.get("n_outcomes").and_then(serde_json::Value::as_u64),
            Some(1)
        );
        let outcomes = state
            .get("outcomes")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(outcomes.len(), 0);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn eval_error_decode_variant() {
        let eval_err = EvalError::Decode("bad payload".to_owned());
        let s = eval_err.to_string();
        assert!(s.contains("payload decode error"));
        assert!(s.contains("bad payload"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn draft_prediction_and_outcome_round_trip() {
        let entity = EntityId::new();
        let pred = draft_prediction(entity, "e1", 0.75, "p1");
        assert_eq!(pred.event_type.as_str(), EVENT_TYPE_PREDICTION);
        let decoded: PredictionPayload = ciborium::from_reader(pred.payload.as_slice()).test_ok();
        assert_eq!(decoded.entity_id, "e1");
        assert_eq!(decoded.predicted_prob.to_bits(), 0.75_f64.to_bits());
        assert_eq!(decoded.prediction_id, "p1");

        let out = draft_outcome(entity, "p1", true);
        assert_eq!(out.event_type.as_str(), EVENT_TYPE_OUTCOME);
        let decoded_o: OutcomePayload = ciborium::from_reader(out.payload.as_slice()).test_ok();
        assert_eq!(decoded_o.prediction_id, "p1");
        assert!(decoded_o.outcome);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn staged_factory_builds_a_fresh_reducer_per_candidate() {
        use pos_runtime::{
            fold_detached_candidate_v1, HostProjectionProviderV1, InitialStateV1,
            ProtectedProjectionProviderV1, StagedReducerAdmissionErrorV1,
        };

        let mut provider = HostProjectionProviderV1::default();
        assert_eq!(
            EvalPlugin::configuration_details(&()),
            pos_runtime::EMPTY_CONFIGURATION_DETAILS_V1
        );
        assert_eq!(
            provider.admit::<EvalPlugin>(std::sync::Arc::new(())),
            Err(StagedReducerAdmissionErrorV1::ConformanceEvidenceMissing)
        );
        let consumer = provider
            .admit_fixture::<EvalPlugin>(std::sync::Arc::new(()))
            .test_ok();
        let source =
            pos_core::staged_install::ProjectionSourceV1::bound(pos_core::TimelineId::new(), None);
        let open = || provider.open_candidate(&[consumer], InitialStateV1::Empty, source);
        let mut folded = open().test_ok();
        let fresh = open().test_ok();
        let entity = EntityId::new();
        let event = make_event(
            entity,
            EVENT_TYPE_PREDICTION,
            encode_prediction("e1", 0.5, "p1"),
            1,
        );
        fold_detached_candidate_v1(&mut folded, std::slice::from_ref(&event));

        let mut expected = EvalReducer.initial();
        EvalReducer.apply(&mut expected, &event);
        assert_eq!(
            folded.state_for(consumer.plugin_id(), &entity),
            Some(&expected)
        );
        assert!(fresh.state_for(consumer.plugin_id(), &entity).is_none());
    }
}
