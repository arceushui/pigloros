#![cfg(feature = "installed-factory")]

use pos_core::{
    clock::{Seq, WallTime},
    crypto::Hash,
    event::{CanonicalBytes, Event, EventDraft, Kind, SchemaVersion},
    ids::{EntityId, EventId, TimelineId},
    Plugin,
};
use pos_plugin_society::{
    area_a_signal_value, decode_signal, SocietyArea, SocietyAreaDriver, SocietyAreaPlugin,
    SocietyDimension, SocietySignal, AREA_A_ADVERSARIAL_INTERVENTION_DIGEST,
    AREA_A_ADVERSARIAL_VALUE, AREA_A_INTERVENTION_FIELD, AREA_A_INTERVENTION_SCHEMA_ID,
    AREA_A_MODERATE_INTERVENTION_DIGEST, AREA_A_MODERATE_VALUE, AREA_B_REACTION_VALUE,
    AREA_C_REACTION_VALUE, EVENT_TYPE_SIGNAL_AREA_A, EVENT_TYPE_SIGNAL_AREA_B,
    EVENT_TYPE_SIGNAL_AREA_C,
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
fn area_a_table_maps_known_digests_and_ignores_unknown_ones() {
    assert_eq!(
        area_a_signal_value(AREA_A_MODERATE_INTERVENTION_DIGEST),
        Some(0.25)
    );
    assert_eq!(
        area_a_signal_value(AREA_A_ADVERSARIAL_INTERVENTION_DIGEST),
        Some(0.75)
    );
    assert_eq!(area_a_signal_value(Hash::from_bytes([0xA3; 32])), None);
    assert_eq!(
        AREA_A_MODERATE_INTERVENTION_DIGEST,
        Hash::from_bytes([0xA1; 32])
    );
    assert_eq!(
        AREA_A_ADVERSARIAL_INTERVENTION_DIGEST,
        Hash::from_bytes([0xA2; 32])
    );
    assert_eq!(Some(AREA_A_MODERATE_VALUE), Some(0.25));
    assert_eq!(Some(AREA_A_ADVERSARIAL_VALUE), Some(0.75));
    assert_eq!(Some(AREA_B_REACTION_VALUE), Some(0.5));
    assert_eq!(Some(AREA_C_REACTION_VALUE), Some(0.75));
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
    assert_eq!(
        signal_of(&only.draft)?,
        expected_signal(SocietyDimension::Trust, 0.0)
    );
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
    assert_eq!(
        signal_of(&only.draft)?,
        expected_signal(SocietyDimension::Opinion, 0.0)
    );
    assert_eq!(only.direct_inputs, Vec::new());

    let triggered = [
        event(EVENT_TYPE_SIGNAL_AREA_A, 3),
        event(EVENT_TYPE_SIGNAL_AREA_C, 4),
        event(EVENT_TYPE_SIGNAL_AREA_A, 5),
    ];
    let output = step(SocietyArea::B, &triggered)?;
    let only = only_output(&output);
    assert_eq!(
        signal_of(&only.draft)?,
        expected_signal(SocietyDimension::Opinion, 0.5)
    );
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
    assert_eq!(
        signal_of(&only.draft)?,
        expected_signal(SocietyDimension::Economy, 0.0)
    );
    assert_eq!(only.direct_inputs, Vec::new());

    let triggered = [
        event(EVENT_TYPE_SIGNAL_AREA_A, 3),
        event(EVENT_TYPE_SIGNAL_AREA_B, 4),
    ];
    let output = step(SocietyArea::C, &triggered)?;
    let only = only_output(&output);
    assert_eq!(
        signal_of(&only.draft)?,
        expected_signal(SocietyDimension::Economy, 0.75)
    );
    assert_eq!(only.direct_inputs, committed(&[4]));
    Ok(())
}

#[test]
fn a_driver_step_is_deterministic_and_targets_its_entity() -> TestResult {
    let events = [event(EVENT_TYPE_SIGNAL_AREA_A, 7)];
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
    use pos_runtime::{PluginRegistry, TimelineHistorySegment};
    use pos_store::memory::MemoryStore;

    use super::*;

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

    fn fork_step(interventions: &[InterventionV1]) -> TestResult<Vec<StepOutput>> {
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        let (mut store, root) = seeded_store(&gate)?;
        let mut registry = area_registry(&gate)?;
        let cut = store.logical_head(root)?;
        let events = store.read(root, SeqRange::bounded(Seq::from_u64(1), cut))?;
        registry.restore_driver_state(&[TimelineHistorySegment::new(root, cut)], &events)?;
        let fork = registry
            .fork_restored_timeline(&mut store, root, cut, "fork")?
            .id();
        let ancestry = fork_ancestry(&store, fork)?;
        let steps = registry.step_fork_drivers(fork, &ancestry, cut, &events, interventions)?;
        Ok(steps.into_iter().map(|step| step.output).collect())
    }

    fn area_a_signal(interventions: &[InterventionV1]) -> TestResult<(f64, Vec<DirectInputRefV1>)> {
        let outputs = fork_step(interventions)?;
        assert_eq!(outputs.len(), 3);
        let only = only_output(&outputs[0]);
        let signal = signal_of(&only.draft)?;
        assert_eq!(signal.dimension, SocietyDimension::Trust);
        Ok((signal.value, only.direct_inputs.clone()))
    }

    fn node(intervention: &InterventionV1) -> TestResult<DirectInputRefV1> {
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
            assert_eq!(signal_of(&only.draft)?, expected_signal(dimension, 0.0));
            assert_eq!(only.direct_inputs, Vec::new());
        }
        Ok(())
    }

    #[test]
    fn area_a_maps_the_moderate_intervention_to_its_fixed_value() -> TestResult {
        let moderate = intervention(1, [0xA1; 32], 7001, "signal");
        assert_eq!(
            area_a_signal(std::slice::from_ref(&moderate))?,
            (0.25, vec![node(&moderate)?])
        );
        Ok(())
    }

    #[test]
    fn area_a_maps_the_adversarial_intervention_to_its_fixed_value() -> TestResult {
        let adversarial = intervention(2, [0xA2; 32], 7001, "signal");
        assert_eq!(
            area_a_signal(std::slice::from_ref(&adversarial))?,
            (0.75, vec![node(&adversarial)?])
        );
        Ok(())
    }

    #[test]
    fn area_a_does_not_react_to_an_unknown_digest() -> TestResult {
        let unknown = intervention(3, [0xA3; 32], 7001, "signal");
        assert_eq!(area_a_signal(&[unknown])?, (0.0, Vec::new()));
        Ok(())
    }

    #[test]
    fn area_a_does_not_see_an_intervention_on_another_target() -> TestResult {
        let other_field = intervention(4, [0xA1; 32], 7001, "other");
        let other_schema = intervention(5, [0xA1; 32], 7002, "signal");
        assert_eq!(
            area_a_signal(&[other_field, other_schema])?,
            (0.0, Vec::new())
        );
        Ok(())
    }

    #[test]
    fn the_last_recognised_intervention_sets_the_value_and_all_are_inputs() -> TestResult {
        let first = intervention(6, [0xA2; 32], 7001, "signal");
        let skipped = intervention(7, [0xA3; 32], 7001, "signal");
        let last = intervention(8, [0xA1; 32], 7001, "signal");
        assert_eq!(
            area_a_signal(&[first.clone(), skipped, last.clone()])?,
            (0.25, vec![node(&first)?, node(&last)?])
        );
        Ok(())
    }
}
