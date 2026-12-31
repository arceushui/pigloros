#![cfg(target_os = "linux")]

//! The registered Drivers step on a Fork's prefix and declare their steps.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    fork_ancestry, CanonicalBytes, Capability, EntityId, ErasureContainmentGateV1, Event,
    EventDraft, EventStore, ForkGenerationV1, Hash, Kind, Plugin, PluginId, Seq, SeqRange,
    TimelineId, TimelineMeta,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualDeclaredStepV1, CounterfactualDeclaringTickStagerV1, CounterfactualStagedTickV1,
    CounterfactualTickFailureV1, CounterfactualTickInputsV1, DeliveredInterventionV1,
    InterventionValueRejectionV1, MAX_INTERVENTION_VALUE_BYTES_V1,
};
use pos_runtime::counterfactual::declared_observation::{
    declared_observation_digest_v1, DeclaredDriverObservationV1, DeclaredObservationV1,
};
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::counterfactual::request_plan::intervention_value_digest_of_bytes_v1;
use pos_runtime::driver::{
    InterventionInputV1, InterventionTargetV1, MAX_INTERVENTION_TARGETS_V1,
    MAX_INTERVENTION_TARGET_FIELD_BYTES_V1,
};
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView, PluginCompositionErrorV1,
    PluginRegistry, RuntimeError, SnapshotAnchor, StepOutput, TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LEAD_EVENT: &str = "agent.stager.lead";
const TAIL_EVENT: &str = "agent.stager.tail";
const INPUT_EVENT: &str = "agent.stager.input";

/// What the Drivers observed and were told.
#[derive(Default)]
struct Probe {
    anchors: Vec<Option<SnapshotAnchor>>,
    delivered: Vec<Vec<InterventionInputV1>>,
    empty: Vec<bool>,
    commits: usize,
    aborts: usize,
}

#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Probe>>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Probe> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct FixturePlugin {
    id: u128,
    name: &'static str,
    event_type: &'static str,
}

impl Plugin for FixturePlugin {
    fn id(&self) -> PluginId {
        PluginId::from_ulid(Ulid::from(self.id))
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(self.event_type)],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

/// A Driver that emits `drafts` drafts of its Event type, each declaring
/// `direct_inputs`, and the step-level `step_inputs`.
struct FixtureDriver {
    name: &'static str,
    event_type: &'static str,
    drafts: usize,
    step_inputs: Vec<DirectInputRefV1>,
    direct_inputs: Vec<DirectInputRefV1>,
    targets: Vec<InterventionTargetV1>,
    fail: Arc<AtomicBool>,
    fault: Arc<AtomicBool>,
    probe: Shared,
}

fn draft(event_type: &str, index: usize) -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(7_u128)),
        Kind::new(event_type),
        CanonicalBytes::from_vec(vec![u8::try_from(index).unwrap_or(u8::MAX)]),
    )
}

impl FixtureDriver {
    fn output(&self, index: usize) -> DeclaredOutputV1 {
        DeclaredOutputV1 {
            draft: draft(self.event_type, index),
            direct_inputs: self.direct_inputs.clone(),
        }
    }
}

impl Driver for FixtureDriver {
    fn name(&self) -> &'static str {
        self.name
    }

    fn step(
        &mut self,
        _: TimelineId,
        view: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        self.probe.lock().anchors.push(view.anchor());
        self.probe.lock().empty.push(view.is_empty());
        self.probe
            .lock()
            .delivered
            .push(view.interventions().to_vec());
        if self.fail.load(Ordering::SeqCst) {
            return Err(RuntimeError::NoDriver {
                name: self.name.to_owned(),
            });
        }
        let outputs = (0..self.drafts).map(|index| self.output(index)).collect();
        Ok(StepOutput::declared(self.step_inputs.clone(), outputs))
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        self.targets.clone()
    }

    fn commit_step(&mut self) {
        self.probe.lock().commits += 1;
    }

    fn abort_step(&mut self) {
        self.probe.lock().aborts += 1;
        if self.fault.load(Ordering::SeqCst) {
            std::panic::resume_unwind(Box::new("abort fault"));
        }
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// A Driver registered without an output policy, which stages nothing.
struct SilentDriver;

impl Driver for SilentDriver {
    fn name(&self) -> &'static str {
        "silent"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// A registry restored over a root and handed the Fork cut at its head.
struct World {
    registry: PluginRegistry,
    fork: TimelineId,
    ancestry: Vec<TimelineMeta>,
    cut: Seq,
    events: Vec<Event>,
    fail: Arc<AtomicBool>,
    fault: Arc<AtomicBool>,
    lead: Shared,
    tail: Shared,
}

fn input_draft() -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(20_u128)),
        Kind::new(INPUT_EVENT),
        CanonicalBytes::from_static(b"input"),
    )
}

const fn node_digest(byte: u8) -> DirectInputRefV1 {
    DirectInputRefV1::NodeDigest {
        digest: Hash::from_bytes([byte; 32]),
    }
}

fn lead_driver(fail: &Arc<AtomicBool>, fault: &Arc<AtomicBool>, probe: &Shared) -> FixtureDriver {
    FixtureDriver {
        name: "lead",
        event_type: LEAD_EVENT,
        drafts: 2,
        step_inputs: vec![DirectInputRefV1::CommittedEvent {
            seq: Seq::from_u64(1),
        }],
        direct_inputs: vec![node_digest(0x31)],
        targets: Vec::new(),
        fail: Arc::clone(fail),
        fault: Arc::clone(fault),
        probe: probe.clone(),
    }
}

fn tail_driver(probe: &Shared) -> FixtureDriver {
    FixtureDriver {
        name: "tail",
        event_type: TAIL_EVENT,
        drafts: 1,
        step_inputs: Vec::new(),
        direct_inputs: Vec::new(),
        targets: Vec::new(),
        fail: Arc::new(AtomicBool::new(false)),
        fault: Arc::new(AtomicBool::new(false)),
        probe: probe.clone(),
    }
}

fn register(registry: &mut PluginRegistry, id: u128, driver: FixtureDriver) -> TestResult {
    let plugin = FixturePlugin {
        id,
        name: driver.name,
        event_type: driver.event_type,
    };
    registry.register_generated(&plugin, None, Some(Box::new(driver)))?;
    Ok(())
}

fn world() -> TestResult<World> {
    world_with(false)
}

/// A world whose registry also holds the Driver without an output policy
/// when `silent` is set.
fn world_with(silent: bool) -> TestResult<World> {
    build(silent, Vec::new(), Vec::new())
}

/// A world whose lead and tail Drivers declare the given Intervention targets.
fn world_targeting(
    lead: Vec<InterventionTargetV1>,
    tail: Vec<InterventionTargetV1>,
) -> TestResult<World> {
    build(false, lead, tail)
}

fn build(
    silent: bool,
    lead_targets: Vec<InterventionTargetV1>,
    tail_targets: Vec<InterventionTargetV1>,
) -> TestResult<World> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let root = store.create_timeline("root")?.id();
    store.append(root, &[input_draft(), input_draft()])?;
    let fail = Arc::new(AtomicBool::new(false));
    let fault = Arc::new(AtomicBool::new(false));
    let (lead, tail) = (Shared::default(), Shared::default());
    let mut registry = PluginRegistry::new().with_erasure_gate(gate);
    let lead_driver = FixtureDriver {
        targets: lead_targets,
        ..lead_driver(&fail, &fault, &lead)
    };
    let tail_driver = FixtureDriver {
        targets: tail_targets,
        ..tail_driver(&tail)
    };
    register(&mut registry, 0x7101, lead_driver)?;
    register(&mut registry, 0x7102, tail_driver)?;
    if silent {
        registry.register_driver(Box::new(SilentDriver))?;
    }
    registry.compose_non_participant_drivers()?;
    let cut = store.logical_head(root)?;
    let events = store.read(root, SeqRange::bounded(Seq::from_u64(1), cut))?;
    registry.restore_driver_state(&[TimelineHistorySegment::new(root, cut)], &events)?;
    let fork = registry
        .fork_restored_timeline(&mut store, root, cut, "fork")?
        .id();
    let ancestry = fork_ancestry(&store, fork)?;
    Ok(World {
        registry,
        fork,
        ancestry,
        cut,
        events,
        fail,
        fault,
        lead,
        tail,
    })
}

impl World {
    fn step(&mut self) -> Result<Vec<CounterfactualDeclaredStepV1>, RuntimeError> {
        self.step_with(&[])
    }

    fn step_with(
        &mut self,
        interventions: &[DeliveredInterventionV1<'_>],
    ) -> Result<Vec<CounterfactualDeclaredStepV1>, RuntimeError> {
        self.registry.step_fork_drivers(
            self.fork,
            &self.ancestry,
            self.cut,
            self.cut,
            &self.events,
            &[],
            interventions,
        )
    }
}

fn expected_step(
    world: &World,
    index: usize,
    driver: &FixtureDriver,
) -> TestResult<CounterfactualDeclaredStepV1> {
    let owners = world.registry.factual_owner_ids();
    let identities = world.registry.retained_closure_replay_identities();
    let outputs: Vec<DeclaredOutputV1> = (0..driver.drafts)
        .map(|output| driver.output(output))
        .collect();
    Ok(CounterfactualDeclaredStepV1 {
        owner: owners.get(index).ok_or("no owner")?.1.clone(),
        scheduler_position: u32::try_from(index + 1)?,
        policy_identity: *identities.get(index).ok_or("no identity")?,
        output_authorities: vec![OutputAuthorityV1::Authoritative; outputs.len()],
        output: StepOutput {
            step_inputs: driver.step_inputs.clone(),
            outputs,
        },
    })
}

fn expected_steps(world: &World) -> TestResult<Vec<CounterfactualDeclaredStepV1>> {
    let (lead, tail) = (&world.lead, &world.tail);
    let steps = vec![
        expected_step(world, 0, &lead_driver(&world.fail, &world.fault, lead))?,
        expected_step(world, 1, &tail_driver(tail))?,
    ];
    Ok(steps)
}

#[test]
fn every_driver_declares_a_step_with_the_registry_values() -> TestResult {
    let mut world = world()?;
    let expected = expected_steps(&world)?;
    let steps = world.step()?;
    assert_eq!(steps, expected);
    let positions: Vec<u32> = steps.iter().map(|step| step.scheduler_position).collect();
    assert_eq!(positions, vec![1, 2]);
    assert_ne!(steps[0].policy_identity, steps[1].policy_identity);
    assert_ne!(steps[0].policy_identity, Hash::zero());
    let authorities = |step: &CounterfactualDeclaredStepV1| step.output_authorities.clone();
    assert_eq!(
        authorities(&steps[0]),
        vec![OutputAuthorityV1::Authoritative; 2]
    );
    assert_eq!(
        authorities(&steps[1]),
        vec![OutputAuthorityV1::Authoritative]
    );
    let lead_inputs = vec![DirectInputRefV1::CommittedEvent {
        seq: Seq::from_u64(1),
    }];
    assert_eq!(steps[0].output.step_inputs, lead_inputs);
    assert_eq!(steps[1].output.step_inputs, Vec::new());
    assert_eq!(
        steps[0].output.outputs[1].direct_inputs,
        vec![node_digest(0x31)]
    );
    Ok(())
}

#[test]
fn the_drivers_observe_the_fork_at_its_cut() -> TestResult {
    let mut world = world()?;
    world.step()?;
    let anchor = Some(SnapshotAnchor::new(world.fork, world.cut));
    assert_eq!(world.lead.lock().anchors, vec![anchor]);
    assert_eq!(world.tail.lock().anchors, vec![anchor]);
    Ok(())
}

#[test]
fn a_step_stages_no_driver_state_and_repeats() -> TestResult {
    let mut world = world()?;
    let first = world.step()?;
    assert_eq!(world.step()?, first);
    for probe in [&world.lead, &world.tail] {
        assert_eq!(probe.lock().commits, 0);
        assert_eq!(probe.lock().aborts, 2);
    }
    Ok(())
}

#[test]
fn a_failing_driver_fails_the_call_and_the_next_call_succeeds() -> TestResult {
    let mut world = world()?;
    world.fail.store(true, Ordering::SeqCst);
    let error = world.step().err().ok_or("the call must fail")?;
    assert!(matches!(error, RuntimeError::NoDriver { ref name } if name == "lead"));
    assert_eq!(world.lead.lock().aborts, 1);
    assert_eq!(world.tail.lock().anchors, Vec::new());
    world.fail.store(false, Ordering::SeqCst);
    assert_eq!(world.step()?.len(), 2);
    Ok(())
}

#[test]
fn an_abort_that_panics_fails_the_call_and_poisons_the_registry() -> TestResult {
    let mut world = world()?;
    world.fault.store(true, Ordering::SeqCst);
    let error = world.step().err().ok_or("the call must fail")?;
    assert!(matches!(error, RuntimeError::DriverAbortPanicked { ref name } if name == "lead"));
    let next = world.step().err().ok_or("the registry is poisoned")?;
    assert!(matches!(next, RuntimeError::DriverCommitPanicked { ref name } if name == "lead"));
    Ok(())
}

#[test]
fn a_driver_without_an_output_policy_declares_a_zero_identity_and_no_authority() -> TestResult {
    let mut world = world_with(true)?;
    let steps = world.step()?;
    assert_eq!(steps.len(), 3);
    let silent = &steps[2];
    assert_eq!(silent.scheduler_position, 3);
    assert_eq!(silent.policy_identity, Hash::zero());
    assert_eq!(silent.output_authorities, Vec::new());
    assert_eq!(silent.output, StepOutput::empty());
    Ok(())
}

impl World {
    fn stager(&mut self) -> RegistryBackedStagerV1<'_> {
        RegistryBackedStagerV1::new(
            &mut self.registry,
            self.fork,
            self.ancestry.clone(),
            self.cut,
            self.events.clone(),
        )
    }
}

fn stage(world: &mut World) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
    stage_with(world, &[])
}

fn stage_with(
    world: &mut World,
    interventions: &[InterventionV1],
) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
    let generation = ForkGenerationV1 {
        fork: world.fork,
        generation: 1,
    };
    let delivered = delivered(interventions).or(Err(CounterfactualTickFailureV1))?;
    let inputs = CounterfactualTickInputsV1::new(
        generation,
        5,
        interventions,
        &delivered,
        &[],
        &[],
        world.cut,
        &[],
    );
    world.stager().stage_tick_with_dependencies(&inputs)
}

#[test]
fn the_stager_stages_the_declared_steps_and_no_records() -> TestResult {
    let mut world = world()?;
    let expected = CounterfactualStagedTickV1 {
        steps: expected_steps(&world)?,
        ..CounterfactualStagedTickV1::default()
    };
    assert_eq!(stage(&mut world), Ok(expected.clone()));
    assert_eq!(stage(&mut world), Ok(expected));
    Ok(())
}

#[test]
fn the_stager_reports_a_failing_driver_as_the_opaque_failure() -> TestResult {
    let mut world = world()?;
    world.fail.store(true, Ordering::SeqCst);
    assert_eq!(stage(&mut world), Err(CounterfactualTickFailureV1));
    assert_eq!(world.lead.lock().aborts, 1);
    assert_eq!(world.tail.lock().anchors, Vec::new());
    Ok(())
}

const VELOCITY: &str = "velocity";
const MASS: &str = "mass";

fn target(target_schema_id: u32, field: &str) -> InterventionTargetV1 {
    InterventionTargetV1 {
        target_schema_id,
        target_field: field.to_owned(),
    }
}

/// The value bytes of the Intervention `id`: the integer `id`.
fn value_of(id: u8) -> Vec<u8> {
    intervention_value_cbor_v1(i64::from(id))
}

/// Each Intervention with its value bytes.
fn delivered(
    interventions: &[InterventionV1],
) -> Result<Vec<DeliveredInterventionV1<'_>>, InterventionValueRejectionV1> {
    interventions
        .iter()
        .map(|intervention| {
            let value = value_of(intervention.intervention_id[0]);
            DeliveredInterventionV1::checked(intervention, value.into())
        })
        .collect()
}

fn intervention(target_schema_id: u32, field: &str, effective_tick: u64, id: u8) -> InterventionV1 {
    InterventionV1 {
        intervention_id: [id; 16],
        target_schema_id,
        target_entity_id: format!("body-{id}"),
        target_field: field.to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: intervention_value_digest_of_bytes_v1(&value_of(id)),
        effective_tick,
        ordinal: 0,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 3,
        consent_decision_digest: [4; 32],
        rationale: "what if".to_owned(),
        provenance_digest: [6; 32],
    }
}

/// Everything a Driver can read of one delivered Intervention.
type Delivered = (Hash, u32, String, String, Hash, u64, Vec<u8>);

fn visible(delivered: &[InterventionInputV1]) -> Vec<Delivered> {
    delivered
        .iter()
        .map(|input| {
            (
                input.root(),
                input.target_schema_id(),
                input.target_entity_id().to_owned(),
                input.target_field().to_owned(),
                input.value_digest(),
                input.effective_tick(),
                input.value().to_vec(),
            )
        })
        .collect()
}

fn expected(intervention: &InterventionV1) -> TestResult<Delivered> {
    Ok((
        Hash::from_bytes(intervention.digest()?),
        intervention.target_schema_id,
        intervention.target_entity_id.clone(),
        intervention.target_field.clone(),
        Hash::from_bytes(intervention.value_digest),
        intervention.effective_tick,
        value_of(intervention.intervention_id[0]),
    ))
}

fn last_delivered(probe: &Shared) -> Vec<Delivered> {
    probe
        .lock()
        .delivered
        .last()
        .map(|delivered| visible(delivered))
        .unwrap_or_default()
}

#[test]
fn a_driver_sees_only_the_interventions_that_match_its_declared_targets() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], vec![target(7, MASS)])?;
    let velocity = intervention(7, VELOCITY, 3, 1);
    let mass = intervention(7, MASS, 4, 2);
    let other_schema = intervention(9, VELOCITY, 4, 3);
    let other_field = intervention(7, "heading", 4, 4);
    let all = [velocity.clone(), mass.clone(), other_schema, other_field];
    world.step_with(&delivered(&all)?)?;
    assert_eq!(last_delivered(&world.lead), vec![expected(&velocity)?]);
    assert_eq!(last_delivered(&world.tail), vec![expected(&mass)?]);
    Ok(())
}

#[test]
fn a_driver_that_declares_no_target_sees_no_intervention() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], Vec::new())?;
    world.step_with(&delivered(&[intervention(7, VELOCITY, 3, 1)])?)?;
    assert_eq!(world.tail.lock().delivered, vec![Vec::new()]);
    Ok(())
}

#[test]
fn two_drivers_on_one_target_both_see_it_in_plan_order() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], vec![target(7, VELOCITY)])?;
    let first = intervention(7, VELOCITY, 3, 1);
    let second = intervention(7, VELOCITY, 5, 2);
    world.step_with(&delivered(&[first.clone(), second.clone()])?)?;
    let both = vec![expected(&first)?, expected(&second)?];
    assert_eq!(last_delivered(&world.lead), both);
    assert_eq!(last_delivered(&world.tail), both);
    Ok(())
}

#[test]
fn an_intervention_without_a_valid_digest_is_not_delivered() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], Vec::new())?;
    let mut invalid = intervention(7, VELOCITY, 3, 1);
    invalid.rationale = "x".repeat(5_000);
    let valid = intervention(7, VELOCITY, 4, 2);
    world.step_with(&delivered(&[invalid, valid.clone()])?)?;
    assert_eq!(last_delivered(&world.lead), vec![expected(&valid)?]);
    Ok(())
}

#[test]
fn the_stager_delivers_every_effective_intervention_on_a_later_tick() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], Vec::new())?;
    let earlier = intervention(7, VELOCITY, 3, 1);
    let riding = intervention(7, VELOCITY, 5, 2);
    stage_with(&mut world, &[earlier.clone(), riding.clone()])
        .map_err(|_| "the stager must stage the Tick")?;
    assert_eq!(
        last_delivered(&world.lead),
        vec![expected(&earlier)?, expected(&riding)?]
    );
    Ok(())
}

#[test]
fn the_delivered_view_holds_nothing_personal() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], Vec::new())?;
    world.step_with(&delivered(&[intervention(7, VELOCITY, 3, 1)])?)?;
    let shown = format!("{:?}", world.lead.lock().delivered);
    for personal in ["principal:operator", "what if", "intervene"] {
        assert!(
            !shown.contains(personal),
            "{personal} must not be delivered"
        );
    }
    Ok(())
}

fn registration_error(
    lead: Vec<InterventionTargetV1>,
) -> TestResult<Option<PluginCompositionErrorV1>> {
    let Err(error) = world_targeting(lead, Vec::new()) else {
        return Ok(None);
    };
    match error.downcast::<RuntimeError>().map(|error| *error)? {
        RuntimeError::Composition(composition) => Ok(Some(composition)),
        other => Err(Box::new(other)),
    }
}

fn distinct_targets(count: usize) -> TestResult<Vec<InterventionTargetV1>> {
    (0..count)
        .map(|index| Ok(target(u32::try_from(index + 1)?, VELOCITY)))
        .collect()
}

#[test]
fn a_duplicate_target_is_refused_at_registration() -> TestResult {
    let duplicated = vec![
        target(7, VELOCITY),
        target(8, VELOCITY),
        target(7, VELOCITY),
    ];
    assert_eq!(
        registration_error(duplicated)?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    let same_schema_other_field = vec![target(7, VELOCITY), target(7, MASS)];
    assert_eq!(registration_error(same_schema_other_field)?, None);
    Ok(())
}

#[test]
fn a_zero_schema_id_or_empty_field_is_refused_at_registration() -> TestResult {
    assert_eq!(
        registration_error(vec![target(0, VELOCITY)])?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    assert_eq!(
        registration_error(vec![target(7, "")])?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    assert_eq!(
        registration_error(vec![target(7, "vel\nocity")])?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    assert_eq!(registration_error(vec![target(1, "f")])?, None);
    Ok(())
}

#[test]
fn a_field_over_the_byte_bound_is_refused_at_registration() -> TestResult {
    let at_bound = vec![target(
        7,
        &"f".repeat(MAX_INTERVENTION_TARGET_FIELD_BYTES_V1),
    )];
    assert_eq!(registration_error(at_bound)?, None);
    let over = vec![target(
        7,
        &"f".repeat(MAX_INTERVENTION_TARGET_FIELD_BYTES_V1 + 1),
    )];
    assert_eq!(
        registration_error(over)?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    Ok(())
}

#[test]
fn more_targets_than_the_count_bound_are_refused_at_registration() -> TestResult {
    assert_eq!(
        registration_error(distinct_targets(MAX_INTERVENTION_TARGETS_V1)?)?,
        None
    );
    assert_eq!(
        registration_error(distinct_targets(MAX_INTERVENTION_TARGETS_V1 + 1)?)?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    Ok(())
}

#[test]
fn a_driver_with_two_targets_sees_exactly_the_matching_interventions_in_plan_order() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY), target(7, MASS)], Vec::new())?;
    let velocity = intervention(7, VELOCITY, 3, 1);
    let other = intervention(9, VELOCITY, 3, 2);
    let mass = intervention(7, MASS, 4, 3);
    let all = [velocity.clone(), other, mass.clone()];
    world.step_with(&delivered(&all)?)?;
    assert_eq!(
        last_delivered(&world.lead),
        vec![expected(&velocity)?, expected(&mass)?]
    );
    Ok(())
}

#[test]
fn target_fields_are_bounded_in_bytes_not_characters() -> TestResult {
    let accepted = vec![target(7, &"\u{e9}".repeat(64))];
    assert_eq!(registration_error(accepted)?, None);
    let refused = vec![target(7, &"\u{e9}".repeat(65))];
    assert_eq!(
        registration_error(refused)?,
        Some(PluginCompositionErrorV1::InvalidInterventionTargets)
    );
    Ok(())
}

#[test]
fn a_view_with_a_delivered_intervention_is_not_empty() -> TestResult {
    let mut world = world_targeting(vec![target(7, VELOCITY)], Vec::new())?;
    world.step_with(&delivered(&[intervention(7, VELOCITY, 3, 1)])?)?;
    assert_eq!(world.lead.lock().empty, vec![false]);
    assert_eq!(world.tail.lock().empty, vec![true]);
    Ok(())
}

#[test]
fn a_driver_that_does_not_override_declares_no_target() {
    assert_eq!(SilentDriver.intervention_targets(), Vec::new());
}

#[test]
fn the_registry_exposes_each_declared_target_once_in_registration_order() -> TestResult {
    let world = world_targeting(
        vec![target(7, VELOCITY), target(7, MASS)],
        vec![target(7, MASS), target(9, VELOCITY)],
    )?;
    assert_eq!(
        world.registry.declared_intervention_targets(),
        vec![target(7, VELOCITY), target(7, MASS), target(9, VELOCITY)]
    );
    Ok(())
}

#[test]
fn the_registry_exposes_no_target_when_no_driver_declares_one() -> TestResult {
    let world = world()?;
    assert_eq!(world.registry.declared_intervention_targets(), Vec::new());
    Ok(())
}

/// A cursor Driver that only declares what it observes.
struct ObservingDriver {
    verified_prefix: bool,
    subscriptions: Vec<Kind>,
    targets: Vec<InterventionTargetV1>,
}

impl Driver for ObservingDriver {
    fn name(&self) -> &'static str {
        "observing"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn requires_verified_event_prefix(&self) -> bool {
        self.verified_prefix
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        self.targets.clone()
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn observing_driver(verified_prefix: bool, kinds: &[&str]) -> ObservingDriver {
    ObservingDriver {
        verified_prefix,
        subscriptions: kinds.iter().copied().map(Kind::new).collect(),
        targets: Vec::new(),
    }
}

fn observation(verified_prefix: bool, kinds: &[&str]) -> DeclaredDriverObservationV1 {
    DeclaredDriverObservationV1 {
        verified_prefix_required: verified_prefix,
        event_subscriptions: kinds.iter().copied().map(Kind::new).collect(),
    }
}

/// A Plugin with neither a Driver nor a Reducer.
struct DriverlessPlugin;

impl Plugin for DriverlessPlugin {
    fn id(&self) -> PluginId {
        PluginId::from_ulid(Ulid::from(0x7103_u128))
    }

    fn name(&self) -> &'static str {
        "driverless"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new("agent.stager.driverless")],
            owned_entity_kinds: Vec::new(),
            has_driver: false,
            has_reducer: false,
        }
    }
}

fn stager_over(registry: &mut PluginRegistry) -> RegistryBackedStagerV1<'_> {
    RegistryBackedStagerV1::new(
        registry,
        TimelineId::new(),
        Vec::new(),
        Seq::ZERO,
        Vec::new(),
    )
}

#[test]
fn the_stager_declares_each_drivers_observation_in_registration_order() -> TestResult {
    let mut registry = PluginRegistry::new();
    registry.register_generated(&DriverlessPlugin, None, None)?;
    registry.register_driver(Box::new(observing_driver(
        true,
        &["society.signal", "world.observation", "society.signal"],
    )))?;
    registry.register_driver(Box::new(observing_driver(false, &[])))?;
    let expected = vec![
        observation(
            true,
            &["society.signal", "world.observation", "society.signal"],
        ),
        observation(false, &[]),
    ];
    assert_eq!(registry.declared_driver_observations(), expected);
    assert_eq!(
        stager_over(&mut registry).declared_observation(),
        DeclaredObservationV1 {
            intervention_targets: Vec::new(),
            driver_observations: expected,
        }
    );
    Ok(())
}

#[test]
fn a_registry_backed_stager_declares_the_pinned_observation_digest() -> TestResult {
    let mut registry = PluginRegistry::new();
    let value = target(0x4749_5631, "value_micro");
    registry.register_driver(Box::new(ObservingDriver {
        verified_prefix: false,
        subscriptions: vec![Kind::new("society.signal")],
        targets: vec![value.clone()],
    }))?;
    let stager = stager_over(&mut registry);
    let observed = stager.declared_observation();
    assert_eq!(observed.intervention_targets, vec![value]);
    let digest = declared_observation_digest_v1(
        &observed.intervention_targets,
        &observed.driver_observations,
    );
    let preimage = [
        &b"PiglorOS.DeclaredObservation.v1\0"[..],
        b"\x82\x81\x82\x1a\x47\x49\x56\x31\x6bvalue_micro",
        b"\x81\x82\xf4\x81\x6esociety.signal",
    ]
    .concat();
    assert_eq!(digest.as_bytes(), blake3::hash(&preimage).as_bytes());
    Ok(())
}

/// A Driver subscribed to the input type, which stages nothing.
struct Subscriber(Vec<Kind>);

impl Driver for Subscriber {
    fn name(&self) -> &'static str {
        "subscriber"
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.0
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// Register `driver` after the registry was restored: its cursor is zero.
fn add_late(world: &mut World, driver: Box<dyn Driver>) -> TestResult {
    world.registry.register_driver(driver)?;
    world.registry.compose_non_participant_drivers()?;
    Ok(())
}

fn late_subscriber() -> TestResult<World> {
    let mut world = world()?;
    let driver = Subscriber(vec![Kind::new(INPUT_EVENT)]);
    add_late(&mut world, Box::new(driver))?;
    Ok(world)
}

fn assert_refused_at_cut(world: &mut World) -> TestResult {
    let error = world.step().err().ok_or("the pass must be refused")?;
    assert!(matches!(
        error,
        RuntimeError::ForkPassRefused {
            ref driver,
            reason: "event cursor is not the parent cut",
        } if driver == "subscriber"
    ));
    // No Driver ran.
    assert_eq!(world.lead.lock().anchors, Vec::new());
    Ok(())
}

#[test]
fn a_subscribing_driver_off_the_cut_is_refused_before_any_driver_runs() -> TestResult {
    let mut world = late_subscriber()?;
    assert_refused_at_cut(&mut world)?;
    assert_eq!(stage(&mut world), Err(CounterfactualTickFailureV1));
    Ok(())
}

#[test]
fn a_late_driver_without_subscriptions_stages_normally() -> TestResult {
    let mut world = world()?;
    add_late(&mut world, Box::new(SilentDriver))?;
    assert_eq!(world.step()?.len(), 3);
    Ok(())
}

#[test]
fn a_delivered_intervention_exists_only_with_bytes_its_digest_binds() -> TestResult {
    let mut assigned = intervention(7, VELOCITY, 3, 0);
    let checked = DeliveredInterventionV1::checked(&assigned, vec![0x00].into())?;
    assert_eq!(checked.intervention(), &assigned);
    assert_eq!(checked.value(), [0x00]);
    assert_eq!(
        DeliveredInterventionV1::checked(&assigned, vec![0x20].into()),
        Err(InterventionValueRejectionV1::DigestMismatch)
    );
    // The bound is 64 KiB, so the boundary sizes are written out.
    assert_eq!(MAX_INTERVENTION_VALUE_BYTES_V1, 65_536);
    let largest = vec![0x5a; 65_536];
    assigned.value_digest = intervention_value_digest_of_bytes_v1(&largest);
    let checked = DeliveredInterventionV1::checked(&assigned, largest.clone().into())?;
    assert_eq!(checked.value(), largest);
    let oversize = vec![0x5a; 65_537];
    assigned.value_digest = intervention_value_digest_of_bytes_v1(&oversize);
    assert_eq!(
        DeliveredInterventionV1::checked(&assigned, oversize.into()),
        Err(InterventionValueRejectionV1::OutOfBounds)
    );
    assigned.operation = InterventionOperationV1::AssignArtifact;
    // The operation is refused first: for bytes the digest binds, for too
    // many bytes, and for bytes the digest does not bind.
    let oversize = vec![0x5a; MAX_INTERVENTION_VALUE_BYTES_V1 + 1];
    for (bound, bytes) in [
        (vec![0x00], vec![0x00]),
        (oversize.clone(), oversize),
        (vec![0x00], vec![0x20]),
    ] {
        assigned.value_digest = intervention_value_digest_of_bytes_v1(&bound);
        assert_eq!(
            DeliveredInterventionV1::checked(&assigned, bytes.into()),
            Err(InterventionValueRejectionV1::UnsupportedOperation)
        );
    }
    Ok(())
}

#[test]
fn each_value_rejection_says_why() {
    let messages = [
        InterventionValueRejectionV1::UnsupportedOperation,
        InterventionValueRejectionV1::Missing,
        InterventionValueRejectionV1::OutOfBounds,
        InterventionValueRejectionV1::DigestMismatch,
    ]
    .map(|rejection| rejection.to_string());
    assert_eq!(
        messages,
        [
            "the Intervention operation has no value bytes",
            "the Intervention value is missing",
            "the Intervention value is too large",
            "the Intervention value does not match its digest",
        ]
    );
}

#[test]
fn delivering_a_value_does_not_change_the_declared_observation() -> TestResult {
    // The digest of one `velocity` target and two Drivers with no
    // subscriptions, computed outside the code under test.
    const PINNED: [u8; 32] = [
        0x58, 0xdc, 0xd8, 0xfb, 0xf2, 0xbc, 0x55, 0x86, 0x7d, 0xac, 0xde, 0x49, 0xa1, 0x95, 0x6b,
        0xc7, 0x24, 0xec, 0x02, 0xa2, 0xcd, 0x4c, 0xd0, 0x87, 0x84, 0x2d, 0x22, 0x70, 0xa3, 0xcc,
        0x48, 0xb9,
    ];
    let digest = |registry: &PluginRegistry| {
        declared_observation_digest_v1(
            &registry.declared_intervention_targets(),
            &registry.declared_driver_observations(),
        )
    };
    let mut world = world_targeting(vec![target(7, VELOCITY)], Vec::new())?;
    assert_eq!(digest(&world.registry), Hash::from_bytes(PINNED));
    world.step_with(&delivered(&[intervention(7, VELOCITY, 3, 1)])?)?;
    let received: Vec<Vec<u8>> = world.lead.lock().delivered[0]
        .iter()
        .map(|input| input.value().to_vec())
        .collect();
    assert_eq!(received, vec![value_of(1)]);
    assert_eq!(digest(&world.registry), Hash::from_bytes(PINNED));
    Ok(())
}
