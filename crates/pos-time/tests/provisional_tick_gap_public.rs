//! Public-interface tests for the dependency-graph gaps of an assembled
//! provisional Tick: an input-free step node is the unknown-closure gap.
#![cfg(target_os = "linux")]

use pos_conformance::counterfactual::dependency::InputDependencyV1;
use pos_conformance::counterfactual::frontier_artifacts::UnknownEdgeCoordinateV1;
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanV1, PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, DependencyClassV1,
    DependencyNodeV1, ExecutionProfileV1, ReplayClaimV1, TrustPolicySnapshotV1,
    UnknownEdgePolicyV1,
};
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    assemble_provisional_tick, CanonicalBytes, DependencyNodeCoordinateV1, DependencyNodeRecordV1,
    EntityId, EventDraft, FactualOwnerIdV1, FactualPriorNodeV1, Hash, Kind,
    ProvisionalDriverStepV1, ProvisionalInputV1, ProvisionalOutputV1,
    ProvisionalRootAuthorizationV1, ProvisionalRootV1, ProvisionalTickContextV1,
    ProvisionalTickShapeV1, RecordedDependencyClassV1, RecordedNodeOriginV1, TimelineId,
};
use pos_time::counterfactual::dependency_graph::{
    validate_dependency_graph_v1, DependencyGraphBoundsV1 as Bounds,
    DependencyGraphErrorV1 as GraphError, DependencyGraphNodeOriginV1 as Origin,
    DependencyGraphNodeV1 as Node, ValidatedDependencyGraphV1,
};
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Validation = Result<ValidatedDependencyGraphV1, GraphError>;

const PARENT_CUT_TICK: u64 = 9;
const FIRST_TICK: u64 = 10;
const HORIZON_TICK: u64 = 20;
const ROOT_SCHEMA: u32 = 7;
const CONSENT_DECISION: [u8; 32] = [4; 32];
const INTERVENTION_PROVENANCE: [u8; 32] = [6; 32];
const PRIOR_PROVENANCE: [u8; 32] = [0x71; 32];
const OWNER: &str = "plugin:alpha";
const BOUNDS: Bounds = Bounds {
    max_nodes: 64,
    max_edges: 64,
};

/// What one validation of an assembled Tick yields, and the step node's
/// coordinate in the graph.
struct Outcome {
    validation: Validation,
    step: DependencyNodeV1,
}

fn intervention() -> InterventionV1 {
    InterventionV1 {
        intervention_id: [1; 16],
        target_schema_id: ROOT_SCHEMA,
        target_entity_id: "body".to_owned(),
        target_field: "velocity".to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: [2; 32],
        effective_tick: FIRST_TICK,
        ordinal: 0,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 3,
        consent_decision_digest: CONSENT_DECISION,
        rationale: "what if".to_owned(),
        provenance_digest: INTERVENTION_PROVENANCE,
    }
}

fn plan(policy: UnknownEdgePolicyV1) -> TestResult<CounterfactualPlanV1> {
    let profile = ExecutionProfileV1::from_canonical_cbor(&draft_execution_profile_bytes_v1(
        "deterministic-local-v1",
    )?)?;
    let snapshot =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
    let mut plan = CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: "room.alpha".to_owned(),
        room_digest: [2; 32],
        parent_timeline_id: [3; 16],
        parent_cut_seq: 41,
        parent_cut_tick: PARENT_CUT_TICK,
        parent_cut_digest: [4; 32],
        first_tick: FIRST_TICK,
        horizon_tick: HORIZON_TICK,
        interventions: vec![intervention()],
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
        classification_bundle_digest: [5; 32],
        unknown_edge_policy: policy,
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(&profile)?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(&snapshot)?,
        plugin_composition_digest: [6; 32],
        scheduler_digest: [7; 32],
        numeric_profile_digest: [8; 32],
        budget_digest: [9; 32],
        failure_policy_digest: [10; 32],
        replay_claim: ReplayClaimV1::Exact,
        previous_plan_digest: None,
        plan_digest: [0; 32],
    };
    plan.plan_digest = plan.digest()?;
    Ok(plan)
}

const fn class_of(class: RecordedDependencyClassV1) -> DependencyClassV1 {
    match class {
        RecordedDependencyClassV1::ExogenousFrozen => DependencyClassV1::ExogenousFrozen,
        RecordedDependencyClassV1::InterventionAssigned => DependencyClassV1::InterventionAssigned,
        RecordedDependencyClassV1::EndogenousRecomputed => DependencyClassV1::EndogenousRecomputed,
        RecordedDependencyClassV1::FixedPolicy => DependencyClassV1::FixedPolicy,
        RecordedDependencyClassV1::PresentationOnly => DependencyClassV1::PresentationOnly,
    }
}

fn coordinate_of(coordinate: &DependencyNodeCoordinateV1) -> DependencyNodeV1 {
    DependencyNodeV1 {
        tick: coordinate.tick(),
        scheduler_position: coordinate.scheduler_position(),
        owner_id: coordinate.owner_id().to_owned(),
        output_ordinal: coordinate.output_ordinal(),
        schema_id: coordinate.schema_id(),
        artifact_digest: *coordinate.artifact_digest().as_bytes(),
    }
}

fn node_of(record: &DependencyNodeRecordV1, origin: Origin) -> Node {
    let digests = record.input_digests().iter();
    Node {
        node: coordinate_of(record.coordinate()),
        class: class_of(record.class()),
        origin,
        input_digests: digests.map(|digest| *digest.as_bytes()).collect(),
        provenance_digest: *record.provenance_digest().as_bytes(),
    }
}

fn prior_coordinate() -> TestResult<DependencyNodeCoordinateV1> {
    Ok(DependencyNodeCoordinateV1::try_new(
        PARENT_CUT_TICK,
        1,
        OWNER.to_owned(),
        0,
        1,
        Hash::from_bytes([0x44; 32]),
    )?)
}

fn prior_record() -> TestResult<DependencyNodeRecordV1> {
    Ok(DependencyNodeRecordV1::try_new(
        prior_coordinate()?,
        RecordedDependencyClassV1::EndogenousRecomputed,
        RecordedNodeOriginV1::Committed,
        Vec::new(),
        Hash::from_bytes(PRIOR_PROVENANCE),
    )?)
}

fn root(plan: &CounterfactualPlanV1) -> TestResult<ProvisionalRootV1> {
    let digest = plan.interventions[0].digest()?;
    Ok(ProvisionalRootV1 {
        coordinate: DependencyNodeCoordinateV1::try_new(
            FIRST_TICK,
            0,
            "intervention".to_owned(),
            0,
            ROOT_SCHEMA,
            Hash::from_bytes(digest),
        )?,
        class: RecordedDependencyClassV1::InterventionAssigned,
        provenance_digest: Hash::from_bytes(INTERVENTION_PROVENANCE),
    })
}

fn draft() -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(2_u128)),
        Kind::new("agent.alpha"),
        CanonicalBytes::from_static(b"payload"),
    )
}

fn shape(plan: &CounterfactualPlanV1, with_input: bool) -> TestResult<ProvisionalTickShapeV1> {
    let prior = FactualPriorNodeV1::new(
        prior_coordinate()?,
        RecordedDependencyClassV1::EndogenousRecomputed,
    );
    let step_inputs = if with_input {
        vec![ProvisionalInputV1::Prior(prior)]
    } else {
        Vec::new()
    };
    let output = ProvisionalOutputV1 {
        draft: draft(),
        authority: OutputAuthorityV1::Authoritative,
        direct_inputs: vec![ProvisionalInputV1::Root(0)],
    };
    Ok(ProvisionalTickShapeV1 {
        roots: vec![root(plan)?],
        drivers: vec![ProvisionalDriverStepV1 {
            owner: FactualOwnerIdV1::new(OWNER.to_owned()),
            scheduler_position: 1,
            policy_identity: Hash::from_bytes([0x11; 32]),
            step_inputs,
            outputs: vec![output],
        }],
    })
}

fn context(plan: &CounterfactualPlanV1) -> TestResult<ProvisionalTickContextV1> {
    Ok(ProvisionalTickContextV1 {
        fork_id: TimelineId::from_ulid(Ulid::from(0x5151_u128)),
        tick: FIRST_TICK,
        plan_digest: Hash::from_bytes(plan.plan_digest),
        root_authorizations: vec![ProvisionalRootAuthorizationV1 {
            root: Hash::from_bytes(plan.interventions[0].digest()?),
            authorization_digest: Hash::from_bytes(CONSENT_DECISION),
        }],
    })
}

/// Assemble the Tick and validate it, with the committed prior node, under a
/// plan sealed with `policy`.
fn validate(policy: UnknownEdgePolicyV1, with_input: bool) -> TestResult<Outcome> {
    let plan = plan(policy)?;
    let record = assemble_provisional_tick(&context(&plan)?, &shape(&plan, with_input)?)?;
    let mut nodes = vec![node_of(&prior_record()?, Origin::Committed)];
    nodes.extend(
        record
            .nodes()
            .iter()
            .map(|node| node_of(node, Origin::Provisional)),
    );
    nodes.sort_by(|left, right| {
        let (left, right) = (left.node.coordinate_key(), right.node.coordinate_key());
        left.cmp(&right)
    });
    let mut edges = Vec::new();
    for edge in record.edges() {
        edges.push(InputDependencyV1::from_canonical_cbor(edge.as_bytes())?);
    }
    edges.sort_by(InputDependencyV1::order_cmp);
    let step = nodes
        .iter()
        .find(|node| {
            let coordinate = &node.node;
            coordinate.owner_id == OWNER
                && coordinate.output_ordinal == 0
                && coordinate.tick == FIRST_TICK
        })
        .map(|node| node.node.clone())
        .ok_or("the step node is missing")?;
    let validation = validate_dependency_graph_v1(&plan, BOUNDS, nodes, edges);
    Ok(Outcome { validation, step })
}

const fn gap(step: DependencyNodeV1) -> UnknownEdgeCoordinateV1 {
    UnknownEdgeCoordinateV1 {
        consumer: step,
        missing_source_digest: None,
    }
}

#[test]
fn an_input_free_step_node_is_rejected_as_the_consumer_none_gap() -> TestResult {
    let outcome = validate(UnknownEdgePolicyV1::Reject, false)?;
    let expected = GraphError::DependencyGraphIncomplete(Box::new(gap(outcome.step)));
    assert_eq!(outcome.validation.map(drop), Err(expected));
    Ok(())
}

#[test]
fn an_input_free_step_node_is_recorded_as_the_consumer_none_gap_under_full_suffix() -> TestResult {
    let outcome = validate(UnknownEdgePolicyV1::FullSuffixFromCut, false)?;
    let step = outcome.step;
    let validated = outcome.validation?;
    assert_eq!(validated.unknown_edge_coordinates(), [gap(step)]);
    Ok(())
}

#[test]
fn a_step_node_with_an_input_leaves_no_gap() -> TestResult {
    let rejecting = validate(UnknownEdgePolicyV1::Reject, true)?;
    assert!(rejecting.validation.is_ok());
    let recording = validate(UnknownEdgePolicyV1::FullSuffixFromCut, true)?;
    assert!(recording.validation?.unknown_edge_coordinates().is_empty());
    Ok(())
}
