use pos_core::{EntityId, TimelineId};
use pos_plugin_agent::{
    AgentAction, AgentContext, AgentDriver, AgentPolicy, Confidence, InvalidConfidence,
    EVENT_TYPE_ACTION,
};
use pos_runtime::{Driver, ObservationView};

#[test]
fn confidence_accepts_the_inclusive_range_and_keeps_its_numeric_representation(
) -> Result<(), Box<dyn std::error::Error>> {
    for fraction in [-0.0_f64, 0.0, 0.8125, 1.0] {
        let confidence = Confidence::try_from(fraction)?;
        assert_eq!(confidence.get().to_bits(), fraction.to_bits());
        let json = serde_json::to_string(&fraction)?;
        assert_eq!(serde_json::to_string(&confidence)?, json);
        assert_eq!(
            serde_json::from_str::<Confidence>(&json)?.get().to_bits(),
            fraction.to_bits()
        );

        let mut original = Vec::new();
        ciborium::into_writer(&fraction, &mut original)?;
        let mut encoded = Vec::new();
        ciborium::into_writer(&confidence, &mut encoded)?;
        assert_eq!(encoded, original);
        let decoded: Confidence = ciborium::from_reader(original.as_slice())?;
        assert_eq!(decoded.get().to_bits(), fraction.to_bits());
    }
    Ok(())
}

#[test]
fn confidence_rejects_nonfinite_and_out_of_range_values() -> Result<(), Box<dyn std::error::Error>>
{
    for value in [-0.25, 1.25, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(Confidence::try_from(value), Err(InvalidConfidence));
        let mut encoded = Vec::new();
        ciborium::into_writer(&value, &mut encoded)?;
        assert!(ciborium::from_reader::<Confidence, _>(encoded.as_slice()).is_err());
    }

    assert!(serde_json::from_str::<AgentAction>(r#"{"action":"wait","confidence":1.25}"#).is_err());
    Ok(())
}

struct FixedPolicy(Confidence);

impl AgentPolicy for FixedPolicy {
    fn name(&self) -> &'static str {
        "fixed"
    }

    fn decide(&mut self, _: &AgentContext) -> AgentAction {
        AgentAction {
            action: "wait".to_owned(),
            confidence: self.0,
        }
    }
}

#[test]
fn driver_preserves_action_event_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let mut driver = AgentDriver::new(
        EntityId::new(),
        Box::new(FixedPolicy(Confidence::try_from(0.8125)?)),
        vec!["wait".to_owned()],
    );
    let output = driver.step(TimelineId::new(), ObservationView::empty())?;
    assert_eq!(output.drafts().len(), 1);
    let draft = &output.outputs[0].draft;
    assert_eq!(draft.event_type.as_str(), EVENT_TYPE_ACTION);
    assert_eq!(
        draft.payload.as_slice(),
        b"\xa3\x66action\x64wait\x6aconfidence\xf9\x3a\x80\x64tick\x00"
    );
    Ok(())
}
