#![cfg(target_os = "linux")]

//! The registered Drivers step on a Fork's prefix and declare their steps.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    fork_ancestry, CanonicalBytes, Capability, EntityId, ErasureContainmentGateV1, Event,
    EventDraft, EventStore, ForkGenerationV1, Hash, Kind, Plugin, PluginId, Seq, SeqRange,
    TimelineId, TimelineMeta,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualDeclaredStepV1, CounterfactualDeclaringTickStagerV1, CounterfactualStagedTickV1,
    CounterfactualTickFailureV1, CounterfactualTickInputsV1,
};
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView, PluginRegistry, RuntimeError,
    SnapshotAnchor, StepOutput, TimelineHistorySegment,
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
        if self.fail.load(Ordering::SeqCst) {
            return Err(RuntimeError::NoDriver {
                name: self.name.to_owned(),
            });
        }
        let outputs = (0..self.drafts).map(|index| self.output(index)).collect();
        Ok(StepOutput::declared(self.step_inputs.clone(), outputs))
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
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let root = store.create_timeline("root")?.id();
    store.append(root, &[input_draft(), input_draft()])?;
    let fail = Arc::new(AtomicBool::new(false));
    let fault = Arc::new(AtomicBool::new(false));
    let (lead, tail) = (Shared::default(), Shared::default());
    let mut registry = PluginRegistry::new().with_erasure_gate(gate);
    register(&mut registry, 0x7101, lead_driver(&fail, &fault, &lead))?;
    register(&mut registry, 0x7102, tail_driver(&tail))?;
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
        self.registry
            .step_fork_drivers(self.fork, &self.ancestry, self.cut, &self.events)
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

fn stage(
    stager: &mut RegistryBackedStagerV1<'_>,
    fork: TimelineId,
) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
    let generation = ForkGenerationV1 {
        fork,
        generation: 1,
    };
    let inputs = CounterfactualTickInputsV1::for_test(generation, 5, &[], &[], &[]);
    stager.stage_tick_with_dependencies(&inputs)
}

#[test]
fn the_stager_stages_the_declared_steps_and_no_records() -> TestResult {
    let mut world = world()?;
    let expected = CounterfactualStagedTickV1 {
        steps: expected_steps(&world)?,
        ..CounterfactualStagedTickV1::default()
    };
    let fork = world.fork;
    let mut stager = world.stager();
    assert_eq!(stage(&mut stager, fork), Ok(expected.clone()));
    assert_eq!(stage(&mut stager, fork), Ok(expected));
    Ok(())
}

#[test]
fn the_stager_reports_a_failing_driver_as_the_opaque_failure() -> TestResult {
    let mut world = world()?;
    world.fail.store(true, Ordering::SeqCst);
    let fork = world.fork;
    assert_eq!(
        stage(&mut world.stager(), fork),
        Err(CounterfactualTickFailureV1)
    );
    assert_eq!(world.lead.lock().aborts, 1);
    assert_eq!(world.tail.lock().anchors, Vec::new());
    Ok(())
}
