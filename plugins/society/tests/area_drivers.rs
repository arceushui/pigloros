#![cfg(feature = "installed-factory")]

use pos_core::{
    clock::{Seq, WallTime},
    crypto::Hash,
    event::{CanonicalBytes, Event, EventDraft, Kind, SchemaVersion},
    ids::{EntityId, EventId, TimelineId},
    Plugin,
};
use pos_plugin_society::{
    decode_signal, draft_signal, SocietyArea, SocietyAreaDriver, SocietyAreaPlugin,
    SocietyDimension, SocietySignal, AREA_A_INTERVENTION_FIELD, AREA_A_INTERVENTION_SCHEMA_ID,
    AREA_B_REACTION_VALUE, AREA_C_REACTION_VALUE, EVENT_TYPE_SIGNAL_AREA_A,
    EVENT_TYPE_SIGNAL_AREA_B, EVENT_TYPE_SIGNAL_AREA_C,
};
use pos_runtime::{
    driver::InterventionTargetV1, DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView,
    StepOutput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn entity() -> EntityId {
    EntityId::new()
}

fn event(event_type: &str, seq: u64) -> Event {
    Event {
        id: EventId::new(),
        entity: entity(),
        event_type: Kind::new(event_type),
        payload: CanonicalBytes::from_vec(Vec::new()),
        wall_time: WallTime::from_micros(1),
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

fn signal_event(event_type: &str, seq: u64, value: f64) -> Event {
    let signal = expected_signal(SocietyDimension::Polarization, value);
    let mut triggered = event(event_type, seq);
    triggered.payload = draft_signal(entity(), &signal).payload;
    triggered
}

fn emitted_event(output: &StepOutput, seq: u64) -> Event {
    let draft = &only_output(output).draft;
    let mut emitted = event(draft.event_type.as_str(), seq);
    emitted.payload = draft.payload.clone();
    emitted
}

fn step(area: SocietyArea, events: &[Event]) -> TestResult<StepOutput> {
    let mut driver = SocietyAreaDriver::new(area, entity());
    Ok(driver.step(TimelineId::new(), ObservationView::from_events(events))?)
}

fn only_output(output: &StepOutput) -> &DeclaredOutputV1 {
    assert!(output.step_inputs().is_empty());
    assert_eq!(output.outputs.len(), 1);
    &output.outputs[0]
}

fn signal_of(draft: &EventDraft) -> TestResult<SocietySignal> {
    Ok(decode_signal(draft.payload.as_slice())?)
}

fn assert_signal(draft: &EventDraft, dimension: SocietyDimension, value: f64) -> TestResult {
    let signal = signal_of(draft)?;
    assert_eq!(signal.dimension, dimension);
    assert_eq!(signal.value.to_bits(), value.to_bits());
    assert_eq!(signal.subject, None);
    assert_eq!(signal.object, None);
    Ok(())
}

const fn expected_signal(dimension: SocietyDimension, value: f64) -> SocietySignal {
    SocietySignal {
        dimension,
        value,
        subject: None,
        object: None,
    }
}

fn committed(seqs: &[u64]) -> Vec<DirectInputRefV1> {
    seqs.iter()
        .map(|seq| DirectInputRefV1::CommittedEvent {
            seq: Seq::from_u64(*seq),
        })
        .collect()
}

fn kinds(driver: &SocietyAreaDriver) -> Vec<&str> {
    driver
        .event_subscriptions()
        .iter()
        .map(Kind::as_str)
        .collect()
}

#[test]
fn area_plugins_own_one_type_each_and_have_a_driver_without_a_reducer() {
    let rows = [
        (SocietyArea::A, "society-area-a", "society.signal.area_a"),
        (SocietyArea::B, "society-area-b", "society.signal.area_b"),
        (SocietyArea::C, "society-area-c", "society.signal.area_c"),
    ];
    for (area, name, event_type) in rows {
        let plugin = SocietyAreaPlugin::new(area);
        let capability = plugin.capability();
        assert_eq!(plugin.name(), name);
        assert_eq!(capability.owned_event_types, vec![Kind::new(event_type)]);
        assert!(capability.owned_entity_kinds.is_empty());
        assert!(capability.has_driver);
        assert!(!capability.has_reducer);
        assert_ne!(plugin.id(), SocietyAreaPlugin::new(area).id());
    }
    assert_eq!(EVENT_TYPE_SIGNAL_AREA_A, "society.signal.area_a");
    assert_eq!(EVENT_TYPE_SIGNAL_AREA_B, "society.signal.area_b");
    assert_eq!(EVENT_TYPE_SIGNAL_AREA_C, "society.signal.area_c");
    assert_eq!(
        SocietyArea::all(),
        [SocietyArea::A, SocietyArea::B, SocietyArea::C]
    );
}

#[test]
fn each_driver_subscribes_to_the_other_two_areas() {
    let driver = |area| SocietyAreaDriver::new(area, entity());
    assert_eq!(
        kinds(&driver(SocietyArea::A)),
        vec!["society.signal.area_b", "society.signal.area_c"]
    );
    assert_eq!(
        kinds(&driver(SocietyArea::B)),
        vec!["society.signal.area_a", "society.signal.area_c"]
    );
    assert_eq!(
        kinds(&driver(SocietyArea::C)),
        vec!["society.signal.area_a", "society.signal.area_b"]
    );
}

#[test]
fn only_area_a_declares_an_intervention_target() {
    let a = SocietyAreaDriver::new(SocietyArea::A, entity());
    assert_eq!(
        a.intervention_targets(),
        vec![InterventionTargetV1 {
            target_schema_id: 7001,
            target_field: "signal".to_owned(),
        }]
    );
    assert_eq!(AREA_A_INTERVENTION_SCHEMA_ID, 7001);
    assert_eq!(AREA_A_INTERVENTION_FIELD, "signal");
    for area in [SocietyArea::B, SocietyArea::C] {
        let driver = SocietyAreaDriver::new(area, entity());
        assert_eq!(driver.intervention_targets(), Vec::new());
    }
}

#[test]
fn drivers_keep_the_default_cadence_and_need_no_verified_prefix() {
    for (area, name) in [
        (SocietyArea::A, "society-area-a-driver"),
        (SocietyArea::B, "society-area-b-driver"),
        (SocietyArea::C, "society-area-c-driver"),
    ] {
        let driver = SocietyAreaDriver::new(area, entity());
        assert_eq!(driver.name(), name);
        assert_eq!(
            driver.tick_interval(),
            std::time::Duration::from_millis(100)
        );
        assert!(!driver.requires_verified_event_prefix());
        assert!(driver.subscriptions().is_empty());
    }
}

#[test]
fn each_reacting_area_has_a_fixed_factor() {
    assert_eq!(AREA_B_REACTION_VALUE.to_bits(), 0.5_f64.to_bits());
    assert_eq!(AREA_C_REACTION_VALUE.to_bits(), 0.75_f64.to_bits());
}

#[test]
fn area_a_without_an_intervention_emits_a_zero_trust_signal() -> TestResult {
    let events = [
        event(EVENT_TYPE_SIGNAL_AREA_B, 1),
        event(EVENT_TYPE_SIGNAL_AREA_C, 2),
    ];
    let output = step(SocietyArea::A, &events)?;
    let only = only_output(&output);
    assert_eq!(only.draft.event_type.as_str(), "society.signal.area_a");
    assert_signal(&only.draft, SocietyDimension::Trust, 0.0)?;
    assert_eq!(only.direct_inputs, Vec::new());
    Ok(())
}

#[test]
fn area_b_reacts_only_to_area_a_events() -> TestResult {
    let calm = [
        event(EVENT_TYPE_SIGNAL_AREA_C, 1),
        event(EVENT_TYPE_SIGNAL_AREA_B, 2),
    ];
    let output = step(SocietyArea::B, &calm)?;
    let only = only_output(&output);
    assert_eq!(only.draft.event_type.as_str(), "society.signal.area_b");
    assert_signal(&only.draft, SocietyDimension::Opinion, 0.0)?;
    assert_eq!(only.direct_inputs, Vec::new());

    let triggered = [
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 3, 0.5),
        signal_event(EVENT_TYPE_SIGNAL_AREA_C, 4, 0.9),
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 5, 0.25),
    ];
    let output = step(SocietyArea::B, &triggered)?;
    let only = only_output(&output);
    assert_signal(&only.draft, SocietyDimension::Opinion, 0.125)?;
    assert_eq!(only.direct_inputs, committed(&[3, 5]));
    Ok(())
}

#[test]
fn area_c_reacts_only_to_area_b_events() -> TestResult {
    let calm = [
        event(EVENT_TYPE_SIGNAL_AREA_A, 1),
        event(EVENT_TYPE_SIGNAL_AREA_C, 2),
    ];
    let output = step(SocietyArea::C, &calm)?;
    let only = only_output(&output);
    assert_eq!(only.draft.event_type.as_str(), "society.signal.area_c");
    assert_signal(&only.draft, SocietyDimension::Economy, 0.0)?;
    assert_eq!(only.direct_inputs, Vec::new());

    let triggered = [
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 3, 0.9),
        signal_event(EVENT_TYPE_SIGNAL_AREA_B, 4, 0.5),
        signal_event(EVENT_TYPE_SIGNAL_AREA_B, 6, 0.25),
    ];
    let output = step(SocietyArea::C, &triggered)?;
    let only = only_output(&output);
    assert_signal(&only.draft, SocietyDimension::Economy, 0.1875)?;
    assert_eq!(only.direct_inputs, committed(&[4, 6]));
    Ok(())
}

#[test]
fn a_zero_valued_trigger_makes_the_reaction_zero() -> TestResult {
    let a_event = [signal_event(EVENT_TYPE_SIGNAL_AREA_A, 1, 0.0)];
    let output = step(SocietyArea::B, &a_event)?;
    assert_signal(&only_output(&output).draft, SocietyDimension::Opinion, 0.0)?;
    assert_eq!(only_output(&output).direct_inputs, committed(&[1]));
    let b_event = [signal_event(EVENT_TYPE_SIGNAL_AREA_B, 2, 0.0)];
    let output = step(SocietyArea::C, &b_event)?;
    assert_signal(&only_output(&output).draft, SocietyDimension::Economy, 0.0)?;
    assert_eq!(only_output(&output).direct_inputs, committed(&[2]));
    Ok(())
}

#[test]
fn a_trigger_that_does_not_decode_or_is_not_finite_is_unusable() -> TestResult {
    let events = [
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 1, 0.5),
        event(EVENT_TYPE_SIGNAL_AREA_A, 2),
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 3, f64::NAN),
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 4, f64::INFINITY),
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 5, f64::NEG_INFINITY),
    ];
    let output = step(SocietyArea::B, &events)?;
    let only = only_output(&output);
    assert_signal(&only.draft, SocietyDimension::Opinion, 0.25)?;
    assert_eq!(only.direct_inputs, committed(&[1]));

    let output = step(SocietyArea::B, &events[1..])?;
    let only = only_output(&output);
    assert_signal(&only.draft, SocietyDimension::Opinion, 0.0)?;
    assert_eq!(only.direct_inputs, Vec::new());
    Ok(())
}

#[test]
fn unusable_triggers_between_usable_ones_are_ignored_and_not_declared() -> TestResult {
    let events = [
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 1, 0.5),
        event(EVENT_TYPE_SIGNAL_AREA_A, 2),
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 3, f64::NAN),
        signal_event(EVENT_TYPE_SIGNAL_AREA_A, 4, 0.25),
    ];
    let output = step(SocietyArea::B, &events)?;
    let only = only_output(&output);
    assert_signal(&only.draft, SocietyDimension::Opinion, 0.125)?;
    assert_eq!(only.direct_inputs, committed(&[1, 4]));
    Ok(())
}

const TINY_NEGATIVE: f64 = -5e-324;

fn reaction_of(
    area: SocietyArea,
    event_type: &str,
    value: f64,
) -> TestResult<(u64, Vec<DirectInputRefV1>)> {
    let events = [signal_event(event_type, 1, value)];
    let output = step(area, &events)?;
    let only = only_output(&output);
    Ok((
        signal_of(&only.draft)?.value.to_bits(),
        only.direct_inputs.clone(),
    ))
}

#[test]
fn area_b_emits_positive_zero_for_a_negative_zero_trigger() -> TestResult {
    let reaction = reaction_of(SocietyArea::B, EVENT_TYPE_SIGNAL_AREA_A, -0.0)?;
    assert_eq!(reaction, (0.0_f64.to_bits(), committed(&[1])));
    Ok(())
}

#[test]
fn area_b_emits_positive_zero_when_the_product_underflows_to_negative_zero() -> TestResult {
    assert_eq!(TINY_NEGATIVE.to_bits(), 0x8000_0000_0000_0001);
    let reaction = reaction_of(SocietyArea::B, EVENT_TYPE_SIGNAL_AREA_A, TINY_NEGATIVE)?;
    assert_eq!(reaction, (0.0_f64.to_bits(), committed(&[1])));
    Ok(())
}

#[test]
fn area_c_emits_positive_zero_for_a_negative_zero_trigger() -> TestResult {
    let reaction = reaction_of(SocietyArea::C, EVENT_TYPE_SIGNAL_AREA_B, -0.0)?;
    assert_eq!(reaction, (0.0_f64.to_bits(), committed(&[1])));
    Ok(())
}

#[test]
fn area_c_keeps_the_rounded_gradual_underflow_value_of_a_tiny_negative_trigger() -> TestResult {
    let reaction = reaction_of(SocietyArea::C, EVENT_TYPE_SIGNAL_AREA_B, TINY_NEGATIVE)?;
    assert_eq!(reaction, (TINY_NEGATIVE.to_bits(), committed(&[1])));
    Ok(())
}

fn chain(a_value: f64) -> TestResult<[StepOutput; 2]> {
    let from_a = [signal_event(EVENT_TYPE_SIGNAL_AREA_A, 1, a_value)];
    let b = step(SocietyArea::B, &from_a)?;
    let from_b = [emitted_event(&b, 2)];
    let c = step(SocietyArea::C, &from_b)?;
    Ok([b, c])
}

#[test]
fn chaining_b_then_c_through_from_events_scales_each_area_a_value() -> TestResult {
    let rows = [
        (0.0, 0.0, 0.0),
        (0.25, 0.125, 0.09375),
        (0.75, 0.375, 0.28125),
    ];
    for (a_value, b_value, c_value) in rows {
        let [b, c] = chain(a_value)?;
        assert_signal(&only_output(&b).draft, SocietyDimension::Opinion, b_value)?;
        assert_signal(&only_output(&c).draft, SocietyDimension::Economy, c_value)?;
        assert_eq!(only_output(&b).direct_inputs, committed(&[1]));
        assert_eq!(only_output(&c).direct_inputs, committed(&[2]));
    }
    Ok(())
}

#[test]
fn a_driver_step_is_deterministic_and_targets_its_entity() -> TestResult {
    let events = [signal_event(EVENT_TYPE_SIGNAL_AREA_A, 7, 0.5)];
    let target = entity();
    let run = || -> TestResult<StepOutput> {
        let mut driver = SocietyAreaDriver::new(SocietyArea::B, target);
        Ok(driver.step(TimelineId::new(), ObservationView::from_events(&events))?)
    };
    let first = run()?;
    assert_eq!(first, run()?);
    assert_eq!(only_output(&first).draft.entity, target);
    Ok(())
}

#[cfg(target_os = "linux")]
mod registry {
    use std::sync::Arc;

    use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
    use pos_core::{fork_ancestry, ErasureContainmentGateV1, EventStore, SeqRange};
    use pos_runtime::counterfactual::coordinator::DeliveredInterventionV1;
    use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
    use pos_runtime::counterfactual::request_plan::intervention_value_digest_of_bytes_v1;
    use pos_runtime::{PluginRegistry, RuntimeError, TimelineHistorySegment};
    use pos_store::memory::MemoryStore;

    use super::*;

    /// One Intervention with the value bytes its digest binds.
    type Valued = (InterventionV1, Vec<u8>);

    fn valued(id: u8, value_micro: i64, schema: u32, field: &str) -> Valued {
        with_bytes(id, intervention_value_cbor_v1(value_micro), schema, field)
    }

    fn with_bytes(id: u8, value: Vec<u8>, schema: u32, field: &str) -> Valued {
        let digest = intervention_value_digest_of_bytes_v1(&value);
        (intervention(id, digest, schema, field), value)
    }

    fn intervention(id: u8, digest: [u8; 32], schema: u32, field: &str) -> InterventionV1 {
        InterventionV1 {
            intervention_id: [id; 16],
            target_schema_id: schema,
            target_entity_id: format!("area-{id}"),
            target_field: field.to_owned(),
            operation: InterventionOperationV1::AssignValue,
            value_digest: digest,
            effective_tick: 1,
            ordinal: 0,
            principal_id: "principal:operator".to_owned(),
            capability: "intervene".to_owned(),
            consent_epoch: 3,
            consent_decision_digest: [4; 32],
            rationale: "what if".to_owned(),
            provenance_digest: [6; 32],
        }
    }

    fn root_draft() -> EventDraft {
        EventDraft::new(
            entity(),
            Kind::new("test.root"),
            CanonicalBytes::from_static(b"root"),
        )
    }

    fn area_registry(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<PluginRegistry> {
        let shared = Arc::clone(gate);
        let mut registry = PluginRegistry::new().with_erasure_gate(shared);
        for area in SocietyArea::all() {
            let plugin = SocietyAreaPlugin::new(area);
            let driver = SocietyAreaDriver::new(area, entity());
            registry.register_generated(&plugin, None, Some(Box::new(driver)))?;
        }
        registry.compose_non_participant_drivers()?;
        Ok(registry)
    }

    fn seeded_store(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<(MemoryStore, TimelineId)> {
        let mut store = MemoryStore::new();
        store.bind_erasure_gate(Arc::clone(gate))?;
        let root = store.create_timeline("root")?.id();
        store.append(root, &[root_draft(), root_draft()])?;
        Ok((store, root))
    }

    fn restore_at_head(
        registry: &mut PluginRegistry,
        store: &MemoryStore,
        root: TimelineId,
    ) -> TestResult<(Seq, Vec<Event>)> {
        let cut = store.logical_head(root)?;
        let events = store.read(root, SeqRange::bounded(Seq::from_u64(1), cut))?;
        registry.restore_driver_state(&[TimelineHistorySegment::new(root, cut)], &events)?;
        Ok((cut, events))
    }

    fn fork_and_step(
        registry: &mut PluginRegistry,
        store: &mut MemoryStore,
        root: TimelineId,
        interventions: &[Valued],
    ) -> TestResult<Vec<StepOutput>> {
        let (cut, events) = restore_at_head(registry, store, root)?;
        let fork = registry
            .fork_restored_timeline(store, root, cut, "fork")?
            .id();
        let ancestry = fork_ancestry(&*store, fork)?;
        let delivered = interventions
            .iter()
            .map(|(intervention, value)| {
                DeliveredInterventionV1::checked(intervention, value.as_slice().into())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let steps =
            registry.step_fork_drivers(fork, &ancestry, cut, cut, &events, &[], &delivered)?;
        Ok(steps.into_iter().map(|step| step.output).collect())
    }

    fn fork_step(interventions: &[Valued]) -> TestResult<Vec<StepOutput>> {
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        let (mut store, root) = seeded_store(&gate)?;
        let mut registry = area_registry(&gate)?;
        fork_and_step(&mut registry, &mut store, root, interventions)
    }

    fn area_a_signal(interventions: &[Valued]) -> TestResult<(u64, Vec<DirectInputRefV1>)> {
        let outputs = fork_step(interventions)?;
        assert_eq!(outputs.len(), 3);
        let only = only_output(&outputs[0]);
        let signal = signal_of(&only.draft)?;
        assert_eq!(signal.dimension, SocietyDimension::Trust);
        Ok((signal.value.to_bits(), only.direct_inputs.clone()))
    }

    fn node((intervention, _): &Valued) -> TestResult<DirectInputRefV1> {
        Ok(DirectInputRefV1::NodeDigest {
            digest: Hash::from_bytes(intervention.digest()?),
        })
    }

    #[test]
    fn registered_in_order_the_areas_stage_one_zero_signal_each_without_interventions() -> TestResult
    {
        let outputs = fork_step(&[])?;
        let expected = [
            ("society.signal.area_a", SocietyDimension::Trust),
            ("society.signal.area_b", SocietyDimension::Opinion),
            ("society.signal.area_c", SocietyDimension::Economy),
        ];
        assert_eq!(outputs.len(), 3);
        for (output, (event_type, dimension)) in outputs.iter().zip(expected) {
            let only = only_output(output);
            assert_eq!(only.draft.event_type.as_str(), event_type);
            assert_signal(&only.draft, dimension, 0.0)?;
            assert_eq!(only.direct_inputs, Vec::new());
        }
        Ok(())
    }

    #[test]
    fn area_a_emits_the_delivered_value_in_units() -> TestResult {
        let rows = [
            (0_i64, 0.0_f64),
            (250_000, 0.25),
            (750_000, 0.75),
            (-250_000, -0.25),
            (5_000_000_000, 5_000.0),
            (-5_000_000_000, -5_000.0),
        ];
        for (value_micro, expected) in rows {
            let assigned = valued(1, value_micro, 7001, "signal");
            assert_eq!(
                area_a_signal(std::slice::from_ref(&assigned))?,
                (expected.to_bits(), vec![node(&assigned)?]),
                "{value_micro} micro-units"
            );
        }
        Ok(())
    }

    #[test]
    fn area_a_refuses_a_value_that_is_not_a_canonical_integer() -> TestResult {
        for bytes in [vec![0x40], vec![0x18, 0x05]] {
            let undecodable = with_bytes(3, bytes, 7001, "signal");
            let Err(error) = fork_step(&[undecodable]) else {
                return Err("the step must fail".into());
            };
            let failure = error.downcast_ref::<RuntimeError>();
            assert!(matches!(
                failure,
                Some(RuntimeError::InvalidPayload { event_type, reason })
                    if event_type == "society.signal.area_a"
                        && reason == "an Intervention value is not a canonical integer"
            ));
        }
        Ok(())
    }

    #[test]
    fn area_a_does_not_see_an_intervention_on_another_target() -> TestResult {
        let other_field = valued(4, 250_000, 7001, "other");
        let other_schema = valued(5, 250_000, 7002, "signal");
        assert_eq!(
            area_a_signal(&[other_field, other_schema])?,
            (0.0_f64.to_bits(), Vec::new())
        );
        Ok(())
    }

    #[test]
    fn the_last_intervention_sets_the_value_and_all_are_inputs() -> TestResult {
        let first = valued(6, 750_000, 7001, "signal");
        let last = valued(8, 250_000, 7001, "signal");
        assert_eq!(
            area_a_signal(&[first.clone(), last.clone()])?,
            (0.25_f64.to_bits(), vec![node(&first)?, node(&last)?])
        );
        Ok(())
    }
}
