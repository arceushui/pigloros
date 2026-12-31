use std::cell::Cell;
use std::error::Error;

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{ReplayClaimV1, UnknownEdgePolicyV1};
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    CanonicalBytes, CoreError, EntityId, EventDraft, FactualCutV1, FactualDependencyErrorV1,
    FactualFoldCursorV1, FactualFoldWindowV1, FactualHeadV1, FactualNextSegmentV1,
    FactualOwnerIdV1, Hash, Kind, RecordedSetCountsV1, SchemaVersion, Seq, TimelineId,
    MAX_PIPELINE_DRAFT_BATCH_BYTES,
};
use ulid::Ulid;

use super::*;
use crate::counterfactual::coordinator::{
    CounterfactualDeclaredStepV1, CounterfactualStagedTickV1, CounterfactualTickFailureV1,
    CounterfactualTickInputsV1, InterventionValueRejectionV1,
};
use crate::counterfactual::declared_observation::{
    DeclaredDriverObservationV1, DeclaredObservationV1,
};
use crate::counterfactual::host_ports::NoInterventionValuesV1;
use crate::counterfactual::request_plan::intervention_value_digest_of_bytes_v1;
use crate::driver::{DeclaredOutputV1, DirectInputRefV1, InterventionTargetV1, StepOutput};

type TestResult = Result<(), Box<dyn Error>>;

const HEAD: u64 = 50;
const FIRST: u64 = 11;

struct Prefix;

impl Prefix {
    fn unused<T>() -> Result<T, CoreError> {
        Err(CoreError::Storage("unused read".to_owned()))
    }
}

impl FactualPrefixReadPortV1 for Prefix {
    fn last_committed_factual_tick(&self, _: TimelineId) -> Result<FactualHeadV1, CoreError> {
        Self::unused()
    }

    fn cut_tick_at(&self, _: TimelineId, _: Seq) -> Result<FactualCutV1, CoreError> {
        Self::unused()
    }

    fn nodes_for_committed_events(
        &self,
        _: TimelineId,
        _: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        Self::unused()
    }

    fn nodes_by_digest(
        &self,
        _: TimelineId,
        _: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        Self::unused()
    }

    fn last_step_node(
        &self,
        _: TimelineId,
        _: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        Ok(None)
    }

    fn factual_set_counts(&self, _: TimelineId) -> Result<RecordedSetCountsV1, CoreError> {
        Self::unused()
    }

    fn next_factual_segment(&self, _: TimelineId) -> Result<FactualNextSegmentV1, CoreError> {
        Self::unused()
    }

    fn fold_cursor(&self, _: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        Self::unused()
    }

    fn fold_window(&self, _: TimelineId, _: Seq, _: Seq) -> Result<FactualFoldWindowV1, CoreError> {
        Self::unused()
    }
}

fn intervention(effective_tick: u64) -> InterventionV1 {
    InterventionV1 {
        intervention_id: [1; 16],
        target_schema_id: 7,
        target_entity_id: "body".to_owned(),
        target_field: "velocity".to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: intervention_value_digest_of_bytes_v1(&[0x00]),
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

fn plan(horizon_tick: u64, effective_tick: u64) -> CounterfactualPlanV1 {
    CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: String::new(),
        room_digest: [0; 32],
        parent_timeline_id: [0; 16],
        parent_cut_seq: HEAD,
        parent_cut_tick: FIRST - 1,
        parent_cut_digest: [0; 32],
        first_tick: FIRST,
        horizon_tick,
        interventions: vec![intervention(effective_tick)],
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
        classification_bundle_digest: [0; 32],
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        execution_profile: PlanExecutionProfileRefV1 {
            profile_id: String::new(),
            semantic_version: String::new(),
            profile_digest: [0; 32],
        },
        trust_policy: PlanTrustPolicyRefV1 {
            policy_id: String::new(),
            epoch: 1,
            snapshot_digest: [0; 32],
        },
        plugin_composition_digest: [0; 32],
        scheduler_digest: [0; 32],
        numeric_profile_digest: [0; 32],
        budget_digest: [0; 32],
        failure_policy_digest: [0; 32],
        replay_claim: ReplayClaimV1::Exact,
        previous_plan_digest: None,
        plan_digest: [7; 32],
    }
}

fn generation() -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork: TimelineId::from_ulid(Ulid::from(1_u128)),
        generation: 1,
    }
}

/// A stager whose one Driver reads the root at the first Tick and the Event
/// the previous Tick wrote at every later one.
struct Chain {
    start: u64,
    root: Hash,
    skew: u64,
    fail: bool,
}

impl Chain {
    /// The first staged Tick writes `HEAD + 1` and the next writes `HEAD + 2`,
    /// after which a checkpoint takes `HEAD + 3`. A later Tick reads the
    /// Event of the one before it; `skew` moves the read of the third Tick.
    fn read(&self, tick: u64) -> DirectInputRefV1 {
        let since = tick - self.start;
        match since {
            0 => DirectInputRefV1::NodeDigest { digest: self.root },
            _ => DirectInputRefV1::CommittedEvent {
                seq: Seq::from_u64(HEAD + since + self.skew * (since - 1)),
            },
        }
    }

    fn step(&self, tick: u64) -> CounterfactualDeclaredStepV1 {
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(9_u128)),
            Kind::new("tick.event"),
            CanonicalBytes::from_vec(vec![1]),
        );
        CounterfactualDeclaredStepV1 {
            owner: FactualOwnerIdV1::new("a".to_owned()),
            scheduler_position: 1,
            policy_identity: Hash::from_bytes([3; 32]),
            output: StepOutput {
                step_inputs: vec![self.read(tick)],
                outputs: vec![DeclaredOutputV1 {
                    draft,
                    direct_inputs: Vec::new(),
                }],
            },
            output_authorities: vec![OutputAuthorityV1::Authoritative],
        }
    }
}

impl CounterfactualDeclaringTickStagerV1 for Chain {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        if self.fail {
            return Err(CounterfactualTickFailureV1);
        }
        Ok(CounterfactualStagedTickV1 {
            steps: vec![self.step(inputs.tick())],
            ..CounterfactualStagedTickV1::default()
        })
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: Vec::new(),
            driver_observations: Vec::new(),
        }
    }
}

fn chain(skew: u64, fail: bool) -> Result<Chain, Box<dyn Error>> {
    rooted(FIRST, skew, fail)
}

/// A chain whose first staged Tick is `start`, reading the root of the
/// Intervention effective at `start`.
fn rooted(start: u64, skew: u64, fail: bool) -> Result<Chain, Box<dyn Error>> {
    let root = Hash::from_bytes(intervention(start).digest()?);
    Ok(Chain {
        start,
        root,
        skew,
        fail,
    })
}

fn declare(
    stager: &mut Chain,
    horizon_tick: u64,
) -> Result<CounterfactualDeclaredGenerationV1, CounterfactualAdmissionErrorV1> {
    declare_from(stager, (FIRST, FIRST), horizon_tick)
}

/// Declare from the frontier Tick `first_tick` over a plan whose Intervention
/// is effective at `effective_tick`.
fn declare_from(
    stager: &mut Chain,
    (first_tick, effective_tick): (u64, u64),
    horizon_tick: u64,
) -> Result<CounterfactualDeclaredGenerationV1, CounterfactualAdmissionErrorV1> {
    declare_generation(
        stager,
        &NoInterventionValuesV1,
        &Prefix,
        &plan(horizon_tick, effective_tick),
        generation(),
        (first_tick, HEAD),
    )
}

fn coordinates(declared: &CounterfactualDeclaredGenerationV1) -> Vec<(u64, u32, u32)> {
    declared
        .nodes
        .iter()
        .map(|node| {
            let at = node.coordinate();
            (at.tick(), at.scheduler_position(), at.output_ordinal())
        })
        .collect()
}

#[test]
fn every_tick_to_the_horizon_is_declared_in_order() -> TestResult {
    let declared = declare(&mut chain(0, false)?, FIRST + 2)?;
    let want = vec![
        (11, 0, 0),
        (11, 1, 0),
        (11, 1, 1),
        (12, 1, 0),
        (12, 1, 1),
        (13, 1, 0),
        (13, 1, 1),
    ];
    assert_eq!(coordinates(&declared), want);
    let inputs: usize = declared
        .nodes
        .iter()
        .map(|node| node.input_digests().len())
        .sum();
    assert_eq!(declared.edges.len(), inputs);
    Ok(())
}

#[test]
fn a_frontier_after_the_first_tick_starts_the_declaration_there() -> TestResult {
    let mut stager = rooted(FIRST + 1, 0, false)?;
    let declared = declare_from(&mut stager, (FIRST + 1, FIRST + 1), FIRST + 2)?;
    let want = vec![(12, 0, 0), (12, 1, 0), (12, 1, 1), (13, 1, 0), (13, 1, 1)];
    assert_eq!(coordinates(&declared), want);
    Ok(())
}

#[test]
fn a_step_reads_the_node_the_earlier_tick_gives_its_event() -> TestResult {
    let declared = declare(&mut chain(0, false)?, FIRST + 2)?;
    let digest_at = |index: usize| declared.nodes[index].coordinate().artifact_digest();
    assert_eq!(declared.nodes[5].input_digests().len(), 2);
    assert!(declared.nodes[5].input_digests().contains(&digest_at(3)));
    assert!(declared.nodes[5].input_digests().contains(&digest_at(4)));
    Ok(())
}

#[test]
fn the_checkpoint_event_of_a_tick_is_not_a_node_to_read() -> TestResult {
    let undeclarable = CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
        FactualDependencyErrorV1::UndeclarableInput,
    );
    let result = declare(&mut chain(1, false)?, FIRST + 2);
    assert_eq!(result.err(), Some(undeclarable));
    Ok(())
}

#[test]
fn a_failed_stager_stops_the_declaration() -> TestResult {
    let result = declare(&mut chain(0, true)?, FIRST + 2);
    assert_eq!(
        result.err(),
        Some(CounterfactualAdmissionErrorV1::PluginFailure)
    );
    Ok(())
}

#[test]
fn a_single_tick_plan_declares_the_roots_and_one_step() -> TestResult {
    let declared = declare(&mut chain(0, false)?, FIRST)?;
    assert_eq!(
        coordinates(&declared),
        vec![(11, 0, 0), (11, 1, 0), (11, 1, 1)]
    );
    Ok(())
}

/// A [`Chain`] whose Driver subscribes to its own Event type, with what each
/// Tick was lent.
struct Watching {
    chain: Chain,
    payload: usize,
    seen: Vec<(Seq, Vec<Event>)>,
    targets: Vec<InterventionTargetV1>,
}

impl CounterfactualDeclaringTickStagerV1 for Watching {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        self.seen.push((
            inputs.observed_through(),
            inputs.provisional_events().to_vec(),
        ));
        let mut staged = self.chain.stage_tick_with_dependencies(inputs)?;
        let draft = &mut staged.steps[0].output.outputs[0].draft;
        draft.payload = CanonicalBytes::from_vec(vec![1; self.payload]);
        draft.wall_time = (inputs.tick() == FIRST + 1).then(|| WallTime::from_micros(7));
        Ok(staged)
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        DeclaredObservationV1 {
            intervention_targets: self.targets.clone(),
            driver_observations: vec![DeclaredDriverObservationV1 {
                verified_prefix_required: false,
                event_subscriptions: vec![Kind::new("tick.event")],
            }],
        }
    }
}

fn watching(payload: usize) -> Result<Watching, Box<dyn Error>> {
    Ok(Watching {
        chain: chain(0, false)?,
        payload,
        seen: Vec::new(),
        targets: Vec::new(),
    })
}

/// A watching Driver that declares the plan's Intervention target.
fn targeted(payload: usize) -> Result<Watching, Box<dyn Error>> {
    Ok(Watching {
        targets: vec![InterventionTargetV1 {
            target_schema_id: 7,
            target_field: "velocity".to_owned(),
        }],
        ..watching(payload)?
    })
}

/// Holds the value for the given number of reads, then holds nothing.
struct RunsOut(Cell<u32>);

impl CounterfactualInterventionValueReadPortV1 for RunsOut {
    fn value_bytes(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        let left = self.0.get();
        self.0.set(left.saturating_sub(1));
        Ok((left > 0).then(|| vec![0x00]))
    }
}

fn declare_watched(
    stager: &mut Watching,
) -> Result<CounterfactualDeclaredGenerationV1, CounterfactualAdmissionErrorV1> {
    declare_generation(
        stager,
        &NoInterventionValuesV1,
        &Prefix,
        &plan(FIRST + 2, FIRST),
        generation(),
        (FIRST, HEAD),
    )
}

/// The Event the dry run synthesizes for the one-byte draft at `seq`.
fn synthesized(seq: u64, wall_time: u64) -> Event {
    Event {
        id: EventId::from_ulid(Ulid::from(u128::from(seq))),
        entity: EntityId::from_ulid(Ulid::from(9_u128)),
        event_type: Kind::new("tick.event"),
        payload: CanonicalBytes::from_vec(vec![1]),
        wall_time: WallTime::from_micros(wall_time),
        seq: Seq::from_u64(seq),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes(*blake3::hash(&[1]).as_bytes()),
    }
}

#[test]
fn later_ticks_are_lent_the_synthesized_window_at_the_predicted_head() -> TestResult {
    let mut stager = watching(1)?;
    declare_watched(&mut stager)?;
    // The second Tick's checkpoint takes `HEAD + 3`, so its head is there.
    let first = synthesized(HEAD + 1, 0);
    let second = synthesized(HEAD + 2, 7);
    let want = vec![
        (Seq::from_u64(HEAD), Vec::new()),
        (Seq::from_u64(HEAD + 1), vec![first.clone()]),
        (Seq::from_u64(HEAD + 3), vec![first, second]),
    ];
    assert_eq!(stager.seen, want);
    Ok(())
}

#[test]
fn a_window_over_the_byte_bound_fails_the_declaration() -> TestResult {
    let mut stager = watching(MAX_PIPELINE_DRAFT_BATCH_BYTES / 2)?;
    let full = CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
        FactualDependencyErrorV1::SetExhausted,
    );
    assert_eq!(declare_watched(&mut stager).err(), Some(full));
    assert_eq!(stager.seen.len(), 2);
    Ok(())
}

#[test]
fn a_full_window_is_reported_before_a_missing_value() -> TestResult {
    let mut stager = targeted(MAX_PIPELINE_DRAFT_BATCH_BYTES / 2)?;
    let values = RunsOut(Cell::new(2));
    let declared = declare_generation(
        &mut stager,
        &values,
        &Prefix,
        &plan(FIRST + 2, FIRST),
        generation(),
        (FIRST, HEAD),
    );
    let full = CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
        FactualDependencyErrorV1::SetExhausted,
    );
    assert_eq!(declared.err(), Some(full));
    assert_eq!(stager.seen.len(), 2);
    Ok(())
}

#[test]
fn the_dry_run_reads_the_value_of_every_tick() -> TestResult {
    let missing = CounterfactualAdmissionErrorV1::InterventionValueRejected(
        InterventionValueRejectionV1::Missing,
    );
    let mut stager = targeted(1)?;
    let values = RunsOut(Cell::new(2));
    let declared = declare_generation(
        &mut stager,
        &values,
        &Prefix,
        &plan(FIRST + 2, FIRST),
        generation(),
        (FIRST, HEAD),
    );
    assert_eq!(declared.err(), Some(missing));
    assert_eq!(stager.seen.len(), 2);
    Ok(())
}

#[test]
fn the_first_rejected_value_in_plan_order_is_reported() -> TestResult {
    let mut two = plan(FIRST, FIRST);
    let mut second = intervention(FIRST);
    second.intervention_id = [2; 16];
    second.value_digest = intervention_value_digest_of_bytes_v1(&[0x20]);
    two.interventions.push(second);
    let mut stager = targeted(1)?;
    // The first value is missing; the second would not match its digest.
    let values = FirstMissing(Cell::new(true));
    let declared = declare_generation(
        &mut stager,
        &values,
        &Prefix,
        &two,
        generation(),
        (FIRST, HEAD),
    );
    let missing = CounterfactualAdmissionErrorV1::InterventionValueRejected(
        InterventionValueRejectionV1::Missing,
    );
    assert_eq!(declared.err(), Some(missing));
    assert!(stager.seen.is_empty());
    Ok(())
}

/// Holds nothing on the first read, and other bytes on every later one.
struct FirstMissing(Cell<bool>);

impl CounterfactualInterventionValueReadPortV1 for FirstMissing {
    fn value_bytes(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok((!self.0.replace(false)).then(|| vec![0x40]))
    }
}
