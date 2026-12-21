use pos_core::{
    clock::Seq,
    crypto::Hash,
    event::{Event, Kind},
    ids::{EntityId, PluginId, TimelineId},
    plugin::{Capability, Plugin},
};
use pos_runtime::{
    driver::{InterventionInputV1, InterventionTargetV1},
    DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView, RuntimeError, StepOutput,
};

use crate::{decode_signal, draft_signal_of_type, SocietyDimension, SocietySignal};

/// Event type owned by area A.
pub const EVENT_TYPE_SIGNAL_AREA_A: &str = "society.signal.area_a";

/// Event type owned by area B.
pub const EVENT_TYPE_SIGNAL_AREA_B: &str = "society.signal.area_b";

/// Event type owned by area C.
pub const EVENT_TYPE_SIGNAL_AREA_C: &str = "society.signal.area_c";

/// Schema ID of the Intervention target that area A declares.
pub const AREA_A_INTERVENTION_SCHEMA_ID: u32 = 7001;

/// Field of the Intervention target that area A declares.
pub const AREA_A_INTERVENTION_FIELD: &str = "signal";

/// Value digest of the moderate Intervention that area A recognises.
///
/// The scenario builder must use exactly this digest.
pub const AREA_A_MODERATE_INTERVENTION_DIGEST: Hash = Hash::from_bytes([0xA1; 32]);

/// Value digest of the adversarial Intervention that area A recognises.
///
/// The scenario builder must use exactly this digest.
pub const AREA_A_ADVERSARIAL_INTERVENTION_DIGEST: Hash = Hash::from_bytes([0xA2; 32]);

/// Signal value area A emits for the moderate Intervention.
pub const AREA_A_MODERATE_VALUE: f64 = 0.25;

/// Signal value area A emits for the adversarial Intervention.
pub const AREA_A_ADVERSARIAL_VALUE: f64 = 0.75;

/// Factor area B applies to the value of the last area A Event it observes.
pub const AREA_B_REACTION_VALUE: f64 = 0.5;

/// Factor area C applies to the value of the last area B Event it observes.
pub const AREA_C_REACTION_VALUE: f64 = 0.75;

const AREA_A_TABLE: [(Hash, f64); 2] = [
    (AREA_A_MODERATE_INTERVENTION_DIGEST, AREA_A_MODERATE_VALUE),
    (
        AREA_A_ADVERSARIAL_INTERVENTION_DIGEST,
        AREA_A_ADVERSARIAL_VALUE,
    ),
];

/// Signal value area A emits for a known Intervention value digest.
#[must_use]
pub fn area_a_signal_value(digest: Hash) -> Option<f64> {
    AREA_A_TABLE
        .iter()
        .find(|(known, _)| *known == digest)
        .map(|(_, value)| *value)
}

/// One of the three areas of the society scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocietyArea {
    /// The area that reacts to an Intervention.
    A,
    /// The area that reacts to area A.
    B,
    /// The area that reacts to area B.
    C,
}

impl SocietyArea {
    /// The areas in registration order.
    #[must_use]
    pub const fn all() -> [Self; 3] {
        [Self::A, Self::B, Self::C]
    }

    /// Name of the area Plugin.
    #[must_use]
    pub const fn plugin_name(self) -> &'static str {
        match self {
            Self::A => "society-area-a",
            Self::B => "society-area-b",
            Self::C => "society-area-c",
        }
    }

    /// Name of the area Driver.
    #[must_use]
    pub const fn driver_name(self) -> &'static str {
        match self {
            Self::A => "society-area-a-driver",
            Self::B => "society-area-b-driver",
            Self::C => "society-area-c-driver",
        }
    }

    /// Event type the area owns.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::A => EVENT_TYPE_SIGNAL_AREA_A,
            Self::B => EVENT_TYPE_SIGNAL_AREA_B,
            Self::C => EVENT_TYPE_SIGNAL_AREA_C,
        }
    }

    /// Dimension the area emits.
    #[must_use]
    pub const fn dimension(self) -> SocietyDimension {
        match self {
            Self::A => SocietyDimension::Trust,
            Self::B => SocietyDimension::Opinion,
            Self::C => SocietyDimension::Economy,
        }
    }

    /// Area whose Events trigger this area and the factor it applies to their value.
    #[must_use]
    pub const fn reaction(self) -> Option<(Self, f64)> {
        match self {
            Self::A => None,
            Self::B => Some((Self::A, AREA_B_REACTION_VALUE)),
            Self::C => Some((Self::B, AREA_C_REACTION_VALUE)),
        }
    }

    fn subscriptions(self) -> Vec<Kind> {
        Self::all()
            .into_iter()
            .filter(|area| *area != self)
            .map(|area| Kind::new(area.event_type()))
            .collect()
    }
}

/// Plugin of one society area, with a Driver and no Reducer.
pub struct SocietyAreaPlugin {
    id: PluginId,
    area: SocietyArea,
}

impl SocietyAreaPlugin {
    /// Create the Plugin of `area` with a fresh id.
    #[must_use]
    pub fn new(area: SocietyArea) -> Self {
        Self {
            id: PluginId::new(),
            area,
        }
    }
}

impl Plugin for SocietyAreaPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.area.plugin_name()
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(self.area.event_type())],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

/// Driver of one society area: emits one signal of its area per step.
pub struct SocietyAreaDriver {
    area: SocietyArea,
    entity: EntityId,
    subscriptions: Vec<Kind>,
}

impl SocietyAreaDriver {
    /// Create the Driver of `area` that emits onto `entity`.
    #[must_use]
    pub fn new(area: SocietyArea, entity: EntityId) -> Self {
        Self {
            area,
            entity,
            subscriptions: area.subscriptions(),
        }
    }
}

fn usable_triggers(trigger: SocietyArea, events: &[Event]) -> Vec<(Seq, f64)> {
    events
        .iter()
        .filter(|event| event.event_type.as_str() == trigger.event_type())
        .filter_map(|event| {
            decode_signal(event.payload.as_slice())
                .ok()
                .filter(|signal| signal.value.is_finite())
                .map(|signal| (event.seq, signal.value))
        })
        .collect()
}

fn without_negative_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

fn event_reaction(
    trigger: SocietyArea,
    factor: f64,
    events: &[Event],
) -> (f64, Vec<DirectInputRefV1>) {
    let usable = usable_triggers(trigger, events);
    let value = usable
        .last()
        .map_or(0.0, |(_, value)| without_negative_zero(factor * value));
    let inputs = usable
        .iter()
        .map(|(seq, _)| DirectInputRefV1::CommittedEvent { seq: *seq })
        .collect();
    (value, inputs)
}

fn intervention_reaction(interventions: &[InterventionInputV1]) -> (f64, Vec<DirectInputRefV1>) {
    let known: Vec<(f64, Hash)> = interventions
        .iter()
        .filter_map(|input| area_a_signal_value(input.value_digest()).map(|v| (v, input.root())))
        .collect();
    let value = known.last().map_or(0.0, |(value, _)| *value);
    let inputs = known
        .into_iter()
        .map(|(_, digest)| DirectInputRefV1::NodeDigest { digest })
        .collect();
    (value, inputs)
}

impl Driver for SocietyAreaDriver {
    fn name(&self) -> &'static str {
        self.area.driver_name()
    }

    fn step(
        &mut self,
        _timeline: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        let (value, direct_inputs) = match self.area.reaction() {
            Some((trigger, factor)) => event_reaction(trigger, factor, observations.events()),
            None => intervention_reaction(observations.interventions()),
        };
        let signal = SocietySignal {
            dimension: self.area.dimension(),
            value,
            subject: None,
            object: None,
        };
        let draft = draft_signal_of_type(self.entity, self.area.event_type(), &signal);
        Ok(StepOutput::declared(
            Vec::new(),
            vec![DeclaredOutputV1 {
                draft,
                direct_inputs,
            }],
        ))
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        match self.area {
            SocietyArea::A => vec![InterventionTargetV1 {
                target_schema_id: AREA_A_INTERVENTION_SCHEMA_ID,
                target_field: AREA_A_INTERVENTION_FIELD.to_owned(),
            }],
            SocietyArea::B | SocietyArea::C => Vec::new(),
        }
    }
}
