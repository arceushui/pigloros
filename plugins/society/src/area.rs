use pos_core::{
    clock::Seq,
    event::{Event, Kind},
    ids::{EntityId, PluginId, TimelineId},
    plugin::{Capability, Plugin},
};
use pos_runtime::{
    counterfactual::intervention_value::intervention_value_micro_from_cbor_v1,
    driver::{InterventionInputV1, InterventionTargetV1},
    CatalogueDriverV1, DeclaredOutputV1, DirectInputRefV1, Driver, InstalledPluginFactoryV1,
    InstalledPluginProductV1, NoActionApproverV1, ObservationView, PluginRunInputsV1, RuntimeError,
    StepOutput, EMPTY_CONFIGURATION_DETAILS_V1,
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
pub const AREA_A_INTERVENTION_FIELD: &str = "signal_a";

/// Schema ID of the Intervention target that area B declares.
pub const AREA_B_INTERVENTION_SCHEMA_ID: u32 = 7002;

/// Field of the Intervention target that area B declares.
pub const AREA_B_INTERVENTION_FIELD: &str = "signal_b";

/// Schema ID of the Intervention target that area C declares.
pub const AREA_C_INTERVENTION_SCHEMA_ID: u32 = 7003;

/// Field of the Intervention target that area C declares.
pub const AREA_C_INTERVENTION_FIELD: &str = "signal_c";

/// Factor area B applies to the value of the last area A Event it observes.
pub const AREA_B_REACTION_VALUE: f64 = 0.5;

/// Factor area C applies to the value of the last area B Event it observes.
pub const AREA_C_REACTION_VALUE: f64 = 0.75;

/// One of the three areas of the society scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocietyArea {
    /// The area that reacts to no other area.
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

    /// Schema ID of the Intervention target the area declares.
    #[must_use]
    pub const fn intervention_schema_id(self) -> u32 {
        match self {
            Self::A => AREA_A_INTERVENTION_SCHEMA_ID,
            Self::B => AREA_B_INTERVENTION_SCHEMA_ID,
            Self::C => AREA_C_INTERVENTION_SCHEMA_ID,
        }
    }

    /// Field of the Intervention target the area declares.
    #[must_use]
    pub const fn intervention_field(self) -> &'static str {
        match self {
            Self::A => AREA_A_INTERVENTION_FIELD,
            Self::B => AREA_B_INTERVENTION_FIELD,
            Self::C => AREA_C_INTERVENTION_FIELD,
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

/// The names of the area Drivers, in registration order.
pub const SOCIETY_AREA_DRIVER_ORDER_V1: [&str; 3] = [
    SocietyArea::A.driver_name(),
    SocietyArea::B.driver_name(),
    SocietyArea::C.driver_name(),
];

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

/// The catalogue factory of the three areas; the configuration names the one.
impl InstalledPluginFactoryV1 for SocietyAreaPlugin {
    type Configuration = SocietyArea;
    type Plugin = Self;
    type Approver = NoActionApproverV1;

    fn configuration_details(_area: &SocietyArea) -> Vec<u8> {
        EMPTY_CONFIGURATION_DETAILS_V1.to_vec()
    }

    fn build(
        area: &SocietyArea,
        inputs: &PluginRunInputsV1,
    ) -> InstalledPluginProductV1<Self, NoActionApproverV1> {
        InstalledPluginProductV1 {
            plugin: Self {
                id: inputs.plugin_id,
                area: *area,
            },
            reducer: None,
            driver: Some(CatalogueDriverV1::new(SocietyAreaDriver::new(
                *area,
                inputs.driver_entity,
            ))),
            approver: None,
        }
    }
}

/// Driver of one society area: emits one signal of its area per step.
///
/// Once it sees an Intervention on its own target, it emits the last assigned
/// value instead of reacting to its neighbour, and names the Interventions, not
/// the neighbour's Events, as its inputs.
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

/// The signal of a value in micro-units: the nearest `f64`, divided by one
/// million.
fn micro_signal(value_micro: i64) -> f64 {
    let [hi0, hi1, hi2, hi3, lo0, lo1, lo2, lo3] = value_micro.to_be_bytes();
    let upper = f64::from(i32::from_be_bytes([hi0, hi1, hi2, hi3]));
    let lower = f64::from(u32::from_be_bytes([lo0, lo1, lo2, lo3]));
    upper.mul_add(4_294_967_296.0, lower) / 1_000_000.0
}

/// The signal of the last assigned value, naming every Intervention read.
fn intervention_reaction(
    area: SocietyArea,
    interventions: &[InterventionInputV1],
) -> Result<(f64, Vec<DirectInputRefV1>), RuntimeError> {
    interventions
        .iter()
        .map(|input| {
            intervention_value_micro_from_cbor_v1(input.value())
                .map(|value_micro| (value_micro, input.root()))
                .ok_or_else(|| RuntimeError::InvalidPayload {
                    event_type: area.event_type().to_owned(),
                    reason: "an Intervention value is not a canonical integer".to_owned(),
                })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|values| {
            let value = values
                .last()
                .map_or(0.0, |(value_micro, _)| micro_signal(*value_micro));
            let inputs = values
                .into_iter()
                .map(|(_, digest)| DirectInputRefV1::NodeDigest { digest })
                .collect();
            (value, inputs)
        })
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
        let interventions = observations.interventions();
        let reaction = match self.area.reaction() {
            Some((trigger, factor)) if interventions.is_empty() => {
                Ok(event_reaction(trigger, factor, observations.events()))
            }
            _ => intervention_reaction(self.area, interventions),
        };
        reaction.map(|(value, direct_inputs)| {
            let signal = SocietySignal {
                dimension: self.area.dimension(),
                value,
                subject: None,
                object: None,
            };
            let draft = draft_signal_of_type(self.entity, self.area.event_type(), &signal);
            StepOutput::declared(
                Vec::new(),
                vec![DeclaredOutputV1 {
                    draft,
                    direct_inputs,
                }],
            )
        })
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        vec![InterventionTargetV1 {
            target_schema_id: self.area.intervention_schema_id(),
            target_field: self.area.intervention_field().to_owned(),
        }]
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}
