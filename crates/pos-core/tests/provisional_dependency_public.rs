#![cfg(feature = "test-support")]

//! Public-interface contract tests for the provisional Tick assembly: the
//! profile of a Fork Tick's record, the authorization digests of its edges,
//! and its shape against a hand-built reference graph.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::io::Write as _;

use pos_core::counterfactual_store::test_fixtures::{err, hash};
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    assemble_provisional_tick, factual_artifact_digest, factual_event_schema_id,
    factual_output_content_digest, factual_step_content_digest, CanonicalBytes,
    CounterfactualDependencyErrorV1, DependencyEdgeRecordV1, DependencyNodeCoordinateV1,
    DependencyNodeRecordV1, EntityId, EventDraft, FactualDependencyErrorV1, FactualHostOwnerV1,
    FactualNodeKeyV1, FactualOwnerIdV1, FactualPriorNodeV1, FactualRuleV1, Hash, Kind,
    ProvisionalDriverStepV1, ProvisionalInputV1, ProvisionalOutputV1,
    ProvisionalRootAuthorizationV1, ProvisionalRootV1, ProvisionalTickContextV1,
    ProvisionalTickShapeV1, RecordedDependencyClassV1, RecordedNodeOriginV1,
    TickDependencyRecordV1, TimelineId, FACTUAL_FOLD_HISTORY_SCHEMA_ID_V1,
    FACTUAL_FOLD_SCHEMA_ID_V1, FACTUAL_HISTORY_SCHEMA_ID_V1, FACTUAL_PREFIX_SCHEMA_ID_V1,
    FACTUAL_PROVIDER_REQUEST_SCHEMA_ID_V1, FACTUAL_PROVIDER_RESPONSE_SCHEMA_ID_V1,
    FACTUAL_SNAPSHOT_SCHEMA_ID_V1, FACTUAL_STEP_SCHEMA_ID_V1,
};
use ulid::Ulid;

type FactualError = FactualDependencyErrorV1;
type Record = TickDependencyRecordV1;
type Key = (u64, u32, String, u32);
type Graph = BTreeMap<Key, BTreeSet<Key>>;

const FIRST_TICK: u64 = 5;
const LAST_TICK: u64 = 7;
const ROOT_OWNER: &str = "intervention";
const ROOT_DIGEST: Hash = hash(0x70);
const ROOT_SCHEMA: u32 = 9;
const ALPHA: &str = "plugin:alpha";
const BETA: &str = "plugin:beta";
const ALPHA_EVENT: &str = "agent.alpha";
const BETA_EVENT: &str = "agent.beta";
const PLAN: Hash = hash(0x61);
const CONSENT: Hash = hash(0x62);
const FACTUAL_GRANT: Hash = hash(0x0f);
const POLICY: Hash = hash(0x11);
const ENDOGENOUS: RecordedDependencyClassV1 = RecordedDependencyClassV1::EndogenousRecomputed;
const EXOGENOUS: RecordedDependencyClassV1 = RecordedDependencyClassV1::ExogenousFrozen;
const INTERVENTION: RecordedDependencyClassV1 = RecordedDependencyClassV1::InterventionAssigned;
const FIXED_POLICY: RecordedDependencyClassV1 = RecordedDependencyClassV1::FixedPolicy;
const PRESENTATION: RecordedDependencyClassV1 = RecordedDependencyClassV1::PresentationOnly;
const AUTHORITATIVE: OutputAuthorityV1 = OutputAuthorityV1::Authoritative;
const DERIVED: OutputAuthorityV1 = OutputAuthorityV1::ReproducibleDerived;
const EPHEMERAL: OutputAuthorityV1 = OutputAuthorityV1::Ephemeral;

/// One Driver of the scenario.
struct Lane {
    owner: &'static str,
    position: u32,
    kind: &'static str,
}

const LANES: [Lane; 2] = [
    Lane {
        owner: ALPHA,
        position: 1,
        kind: ALPHA_EVENT,
    },
    Lane {
        owner: BETA,
        position: 2,
        kind: BETA_EVENT,
    },
];

/// The nodes one Tick hands the next.
struct Carry {
    steps: Vec<FactualPriorNodeV1>,
    outputs: Vec<FactualPriorNodeV1>,
}

/// Unwrap `result`, writing the error to stderr first so a failure is
/// diagnosable from a log.
fn ok<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr(),
            "unexpected test error: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
    })
}

fn fork() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(0x5151_u128))
}

fn context(tick: u64) -> ProvisionalTickContextV1 {
    ProvisionalTickContextV1 {
        fork_id: fork(),
        tick,
        plan_digest: PLAN,
        root_authorizations: vec![ProvisionalRootAuthorizationV1 {
            root: ROOT_DIGEST,
            authorization_digest: CONSENT,
        }],
    }
}

fn coordinate(
    tick: u64,
    position: u32,
    owner: &str,
    ordinal: u32,
    digest: Hash,
) -> DependencyNodeCoordinateV1 {
    ok(DependencyNodeCoordinateV1::try_new(
        tick,
        position,
        owner.to_owned(),
        ordinal,
        ROOT_SCHEMA,
        digest,
    ))
}

fn committed(
    tick: u64,
    position: u32,
    owner: &str,
    ordinal: u32,
    class: RecordedDependencyClassV1,
) -> FactualPriorNodeV1 {
    let key = FactualNodeKeyV1 {
        tick,
        scheduler_position: position,
        owner,
        output_ordinal: ordinal,
        schema_id: ROOT_SCHEMA,
    };
    let digest = factual_artifact_digest(fork(), key, hash(0x5a));
    FactualPriorNodeV1::new(coordinate(tick, position, owner, ordinal, digest), class)
}

fn root_at(tick: u64) -> ProvisionalRootV1 {
    ProvisionalRootV1 {
        coordinate: coordinate(tick, 0, ROOT_OWNER, 0, ROOT_DIGEST),
        class: INTERVENTION,
        provenance_digest: hash(0x71),
    }
}

fn root() -> ProvisionalRootV1 {
    root_at(FIRST_TICK)
}

fn draft(kind: &str) -> EventDraft {
    EventDraft::new(
        EntityId::from_ulid(Ulid::from(2_u128)),
        Kind::new(kind),
        CanonicalBytes::from_static(b"payload"),
    )
}

fn output(
    kind: &str,
    authority: OutputAuthorityV1,
    direct_inputs: Vec<ProvisionalInputV1>,
) -> ProvisionalOutputV1 {
    ProvisionalOutputV1 {
        draft: draft(kind),
        authority,
        direct_inputs,
    }
}

fn driver(
    owner: &str,
    position: u32,
    step_inputs: Vec<ProvisionalInputV1>,
    outputs: Vec<ProvisionalOutputV1>,
) -> ProvisionalDriverStepV1 {
    ProvisionalDriverStepV1 {
        owner: FactualOwnerIdV1::new(owner.to_owned()),
        scheduler_position: position,
        policy_identity: POLICY,
        step_inputs,
        outputs,
    }
}

fn single(driver: ProvisionalDriverStepV1) -> ProvisionalTickShapeV1 {
    ProvisionalTickShapeV1 {
        roots: Vec::new(),
        drivers: vec![driver],
    }
}

const fn prior_input(node: FactualPriorNodeV1) -> ProvisionalInputV1 {
    ProvisionalInputV1::Prior(node)
}

fn lone_driver(position: u32) -> ProvisionalDriverStepV1 {
    let before = committed(FIRST_TICK - 1, position, ALPHA, 0, ENDOGENOUS);
    driver(
        ALPHA,
        position,
        vec![prior_input(before)],
        vec![output(ALPHA_EVENT, AUTHORITATIVE, Vec::new())],
    )
}

fn assemble(
    tick: u64,
    shape: &ProvisionalTickShapeV1,
) -> Result<TickDependencyRecordV1, FactualError> {
    assemble_provisional_tick(&context(tick), shape)
}

fn find<'a>(record: &'a Record, owner: &str, ordinal: u32) -> &'a DependencyNodeRecordV1 {
    ok(record
        .nodes()
        .iter()
        .find(|node| {
            node.coordinate().owner_id() == owner && node.coordinate().output_ordinal() == ordinal
        })
        .ok_or("node is missing"))
}

fn key(node: &DependencyNodeCoordinateV1) -> Key {
    (
        node.tick(),
        node.scheduler_position(),
        node.owner_id().to_owned(),
        node.output_ordinal(),
    )
}

fn forwarded() -> Vec<FactualPriorNodeV1> {
    vec![
        committed(FIRST_TICK - 1, 0, "host.ingress", 0, EXOGENOUS),
        committed(FIRST_TICK - 1, 0, "host.ingress", 1, EXOGENOUS),
    ]
}

fn initial_carry() -> Carry {
    let steps = LANES
        .iter()
        .map(|lane| committed(FIRST_TICK - 1, lane.position, lane.owner, 0, ENDOGENOUS))
        .collect();
    Carry {
        steps,
        outputs: Vec::new(),
    }
}

fn lane_driver(
    index: usize,
    lane: &Lane,
    step: &FactualPriorNodeV1,
    carry: &Carry,
    first: bool,
) -> ProvisionalDriverStepV1 {
    let mut consumed = vec![step.clone()];
    consumed.extend(carry.outputs.iter().cloned());
    if first {
        consumed.extend(forwarded());
    }
    let seed = if first && index == 0 {
        vec![ProvisionalInputV1::Root(0)]
    } else {
        Vec::new()
    };
    driver(
        lane.owner,
        lane.position,
        consumed.into_iter().map(prior_input).collect(),
        vec![output(lane.kind, AUTHORITATIVE, seed)],
    )
}

fn tick_shape(tick: u64, carry: &Carry) -> ProvisionalTickShapeV1 {
    let first = tick == FIRST_TICK;
    let lanes = LANES.iter().zip(&carry.steps).enumerate();
    let drivers = lanes
        .map(|(index, (lane, step))| lane_driver(index, lane, step, carry, first))
        .collect();
    ProvisionalTickShapeV1 {
        roots: if first { vec![root()] } else { Vec::new() },
        drivers,
    }
}

fn priors_at(record: &Record, ordinal: u32) -> Vec<FactualPriorNodeV1> {
    let at_ordinal = |node: &&DependencyNodeRecordV1| {
        let coordinate = node.coordinate();
        coordinate.scheduler_position() > 0 && coordinate.output_ordinal() == ordinal
    };
    let nodes = record.nodes().iter();
    nodes
        .filter(at_ordinal)
        .map(FactualPriorNodeV1::from_record)
        .collect()
}

fn next_carry(record: &Record) -> Carry {
    Carry {
        steps: priors_at(record, 0),
        outputs: priors_at(record, 1),
    }
}

/// The records of every Tick from the first through the last.
fn run() -> Vec<Record> {
    let mut carry = initial_carry();
    let mut records = Vec::new();
    for tick in FIRST_TICK..=LAST_TICK {
        let record = ok(assemble(tick, &tick_shape(tick, &carry)));
        carry = next_carry(&record);
        records.push(record);
    }
    records
}

fn ticks() -> Vec<u64> {
    (FIRST_TICK..=LAST_TICK).collect()
}

fn edges_from(records: &[Record], source: Hash) -> Vec<Option<Hash>> {
    let edges = records.iter().flat_map(Record::edges);
    edges
        .filter(|edge| edge.source_digest() == source)
        .map(DependencyEdgeRecordV1::authorization_digest)
        .collect()
}

#[test]
fn edges_out_of_a_root_carry_the_plan_authorization_of_that_root() {
    let records = run();
    assert_eq!(records.len(), ticks().len());
    assert_eq!(edges_from(&records, ROOT_DIGEST), vec![Some(CONSENT)]);
}

#[test]
fn every_other_edge_carries_the_plan_digest_and_none_the_factual_grant() {
    let records = run();
    let edges: Vec<_> = records.iter().flat_map(Record::edges).collect();
    let expected: usize = reference_graph().values().map(BTreeSet::len).sum();
    assert_eq!(edges.len(), expected);
    let carried: BTreeSet<Option<Hash>> = edges
        .iter()
        .map(|edge| edge.authorization_digest())
        .collect();
    assert_eq!(carried, BTreeSet::from([Some(PLAN), Some(CONSENT)]));
    assert!(!carried.contains(&Some(FACTUAL_GRANT)));
}

#[test]
fn no_output_node_of_the_steps_graph_is_input_free() {
    let records = run();
    let nodes: Vec<_> = records.iter().flat_map(Record::nodes).collect();
    let outputs: Vec<_> = nodes
        .iter()
        .filter(|node| node.coordinate().output_ordinal() > 0)
        .collect();
    let drivers_times_ticks = LANES.len() * ticks().len();
    assert_eq!(outputs.len(), drivers_times_ticks);
    assert!(outputs.iter().all(|node| !node.input_digests().is_empty()));
    let steps: Vec<_> = nodes
        .iter()
        .filter(|node| {
            let coordinate = node.coordinate();
            coordinate.output_ordinal() == 0 && coordinate.scheduler_position() > 0
        })
        .collect();
    assert_eq!(steps.len(), drivers_times_ticks);
    assert!(steps.iter().all(|node| !node.input_digests().is_empty()));
}

fn known_keys(records: &[Record]) -> BTreeMap<Hash, Key> {
    let priors = initial_carry().steps.into_iter().chain(forwarded());
    let prior_coordinates = priors.map(|prior| prior.coordinate().clone());
    let recorded = records.iter().flat_map(Record::nodes);
    let recorded_coordinates = recorded.map(|node| node.coordinate().clone());
    prior_coordinates
        .chain(recorded_coordinates)
        .map(|coordinate| (coordinate.artifact_digest(), key(&coordinate)))
        .collect()
}

fn known(keys: &BTreeMap<Hash, Key>, digest: &Hash) -> Key {
    ok(keys.get(digest).cloned().ok_or("an input is unknown"))
}

fn assembled_graph(records: &[Record]) -> Graph {
    let keys = known_keys(records);
    let nodes = records.iter().flat_map(Record::nodes);
    nodes
        .map(|node| {
            let inputs = node.input_digests().iter();
            let inputs = inputs.map(|digest| known(&keys, digest)).collect();
            (key(node.coordinate()), inputs)
        })
        .collect()
}

fn assembled_edges(records: &[Record]) -> BTreeSet<(Key, Key)> {
    let keys = known_keys(records);
    let edges = records.iter().flat_map(Record::edges);
    edges
        .map(|edge| {
            let source = known(&keys, &edge.source_digest());
            (key(edge.consumer()), source)
        })
        .collect()
}

fn named(tick: u64, position: u32, owner: &str, ordinal: u32) -> Key {
    (tick, position, owner.to_owned(), ordinal)
}

fn forwarded_keys(tick: u64) -> Vec<Key> {
    if tick == FIRST_TICK {
        let ingress = "host.ingress";
        vec![
            named(FIRST_TICK - 1, 0, ingress, 0),
            named(FIRST_TICK - 1, 0, ingress, 1),
        ]
    } else {
        Vec::new()
    }
}

/// What a Tick of the hand-built reference hands the next.
struct ReferenceCarry {
    steps: Vec<Key>,
    outputs: Vec<Key>,
}

/// Declare a step node per Driver at ordinal zero and an output node at
/// ordinal one; a step node consumes the owner's previous step node, the
/// forwarded Events, and every previous output, and the first Driver's
/// output also consumes the seed.
fn reference_tick(
    graph: &mut Graph,
    tick: u64,
    seed: &Key,
    carry: &ReferenceCarry,
) -> ReferenceCarry {
    let mut next = ReferenceCarry {
        steps: Vec::new(),
        outputs: Vec::new(),
    };
    for (index, lane) in LANES.iter().enumerate() {
        let step = named(tick, lane.position, lane.owner, 0);
        let mut consumed = BTreeSet::from([carry.steps[index].clone()]);
        consumed.extend(forwarded_keys(tick));
        consumed.extend(carry.outputs.iter().cloned());
        graph.insert(step.clone(), consumed);
        let produced = named(tick, lane.position, lane.owner, 1);
        let mut inputs = BTreeSet::from([step.clone()]);
        if tick == FIRST_TICK && index == 0 {
            inputs.insert(seed.clone());
        }
        graph.insert(produced.clone(), inputs);
        next.steps.push(step);
        next.outputs.push(produced);
    }
    next
}

fn reference_graph() -> Graph {
    let seed = named(FIRST_TICK, 0, ROOT_OWNER, 0);
    let mut graph = Graph::new();
    graph.insert(seed.clone(), BTreeSet::new());
    let steps = LANES
        .iter()
        .map(|lane| named(FIRST_TICK - 1, lane.position, lane.owner, 0))
        .collect();
    let mut carry = ReferenceCarry {
        steps,
        outputs: Vec::new(),
    };
    for tick in FIRST_TICK..=LAST_TICK {
        carry = reference_tick(&mut graph, tick, &seed, &carry);
    }
    graph
}

#[test]
fn the_assembled_graph_has_the_nodes_and_inputs_of_the_hand_built_graph() {
    assert_eq!(assembled_graph(&run()), reference_graph());
}

#[test]
fn the_assembled_edges_are_those_of_the_hand_built_graph() {
    let reference = reference_graph();
    let edges = reference.iter().flat_map(|(consumer, sources)| {
        sources
            .iter()
            .map(move |source| (consumer.clone(), source.clone()))
    });
    let expected: BTreeSet<(Key, Key)> = edges.collect();
    assert_eq!(assembled_edges(&run()), expected);
}

#[test]
fn the_assembled_classes_are_those_of_the_hand_built_graph() {
    let records = run();
    let nodes = records.iter().flat_map(Record::nodes);
    let classes: BTreeMap<Key, RecordedDependencyClassV1> = nodes
        .map(|node| (key(node.coordinate()), node.class()))
        .collect();
    let seed = named(FIRST_TICK, 0, ROOT_OWNER, 0);
    assert_eq!(classes[&seed], INTERVENTION);
    let endogenous = classes.values().filter(|class| **class == ENDOGENOUS);
    assert_eq!(endogenous.count(), classes.len() - 1);
}

#[test]
fn every_record_orders_its_nodes_canonically() {
    let ordered = |record: &Record| {
        let keys: Vec<Key> = record
            .nodes()
            .iter()
            .map(|node| key(node.coordinate()))
            .collect();
        keys.windows(2).all(|pair| pair[0] < pair[1])
    };
    let records = run();
    assert!(records.iter().all(ordered));
    assert_eq!(records[0].nodes().len(), 2 * LANES.len() + 1);
    assert_eq!(records[1].nodes().len(), 2 * LANES.len());
}

#[test]
fn a_provisional_record_holds_no_host_node() {
    let host_owners = [
        FactualHostOwnerV1::Observation,
        FactualHostOwnerV1::Prefix,
        FactualHostOwnerV1::History,
        FactualHostOwnerV1::Ingress,
        FactualHostOwnerV1::Fold,
        FactualHostOwnerV1::FoldHistory,
    ]
    .map(FactualHostOwnerV1::as_str);
    let host_schemas = [
        FACTUAL_SNAPSHOT_SCHEMA_ID_V1,
        FACTUAL_PREFIX_SCHEMA_ID_V1,
        FACTUAL_HISTORY_SCHEMA_ID_V1,
        FACTUAL_FOLD_SCHEMA_ID_V1,
        FACTUAL_FOLD_HISTORY_SCHEMA_ID_V1,
    ];
    let records = run();
    let nodes: Vec<_> = records.iter().flat_map(Record::nodes).collect();
    let hosted = |node: &&DependencyNodeRecordV1| {
        let coordinate = node.coordinate();
        host_owners.contains(&coordinate.owner_id())
            || host_schemas.contains(&coordinate.schema_id())
    };
    assert_eq!(nodes.len(), reference_graph().len());
    assert_eq!(nodes.iter().copied().filter(hosted).count(), 0);
    let at_zero = nodes
        .iter()
        .filter(|node| node.coordinate().scheduler_position() == 0);
    assert_eq!(at_zero.count(), 1);
}

#[test]
fn every_node_and_the_record_carry_the_provisional_origin() {
    let records = run();
    let provisional = RecordedNodeOriginV1::Provisional;
    assert!(records.iter().all(|record| record.origin() == provisional));
    let nodes = records.iter().flat_map(Record::nodes);
    assert!(nodes.clone().all(|node| node.origin() == provisional));
    assert_eq!(nodes.count(), reference_graph().len());
    let ticks: Vec<u64> = records.iter().map(Record::tick).collect();
    assert_eq!(ticks, self::ticks());
}

#[test]
fn step_and_output_nodes_sit_at_their_coordinates_and_schemas() {
    let record = ok(assemble(FIRST_TICK, &single(lone_driver(4))));
    assert_eq!(record.nodes().len(), 2);
    let step = find(&record, ALPHA, 0).coordinate();
    assert_eq!(key(step), named(FIRST_TICK, 4, ALPHA, 0));
    assert_eq!(step.schema_id(), FACTUAL_STEP_SCHEMA_ID_V1);
    let produced = find(&record, ALPHA, 1).coordinate();
    assert_eq!(key(produced), named(FIRST_TICK, 4, ALPHA, 1));
    assert_eq!(produced.schema_id(), factual_event_schema_id(ALPHA_EVENT));
    assert_eq!(find(&record, ALPHA, 0).class(), ENDOGENOUS);
    assert_eq!(find(&record, ALPHA, 1).class(), ENDOGENOUS);
}

#[test]
fn outputs_take_ordinals_one_to_k_in_draft_order() {
    let before = committed(FIRST_TICK - 1, 1, ALPHA, 0, ENDOGENOUS);
    let outputs = vec![
        output(ALPHA_EVENT, AUTHORITATIVE, Vec::new()),
        output(BETA_EVENT, DERIVED, Vec::new()),
        output(ALPHA_EVENT, EPHEMERAL, Vec::new()),
    ];
    let shape = single(driver(ALPHA, 1, vec![prior_input(before)], outputs));
    let record = ok(assemble(FIRST_TICK, &shape));
    let ordinals: Vec<u32> = record
        .nodes()
        .iter()
        .map(|node| node.coordinate().output_ordinal())
        .collect();
    assert_eq!(ordinals, vec![0, 1, 2, 3]);
    let second = find(&record, ALPHA, 2).coordinate().schema_id();
    assert_eq!(second, factual_event_schema_id(BETA_EVENT));
    assert_eq!(find(&record, ALPHA, 3).class(), PRESENTATION);
}

#[test]
fn scheduler_position_zero_is_refused_and_one_is_accepted() {
    let refused = err(assemble(FIRST_TICK, &single(lone_driver(0))));
    assert_eq!(
        refused,
        FactualError::Record(CounterfactualDependencyErrorV1::FieldOutOfBounds)
    );
    let record = ok(assemble(FIRST_TICK, &single(lone_driver(1))));
    assert_eq!(find(&record, ALPHA, 0).coordinate().scheduler_position(), 1);
}

#[test]
fn an_input_free_step_node_is_recorded_without_inputs_or_edges() {
    let shape = single(driver(ALPHA, 1, Vec::new(), Vec::new()));
    let record = ok(assemble(FIRST_TICK, &shape));
    assert_eq!(record.nodes().len(), 1);
    assert_eq!(record.edges().len(), 0);
    let step = find(&record, ALPHA, 0);
    assert!(step.input_digests().is_empty());
    assert_eq!(step.class(), ENDOGENOUS);
    assert_eq!(step.origin(), RecordedNodeOriginV1::Provisional);
}

fn expected_provenance(owner: &str, rule: FactualRuleV1) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.ProvisionalNodeProvenance.v1");
    hasher.update(&[0]);
    hasher.update(&fork().inner().to_bytes());
    hasher.update(PLAN.as_bytes());
    hasher.update(&(owner.len() as u64).to_be_bytes());
    hasher.update(owner.as_bytes());
    hasher.update(POLICY.as_bytes());
    hasher.update(&(rule.rule_id().len() as u64).to_be_bytes());
    hasher.update(rule.rule_id().as_bytes());
    hasher.update(&FactualRuleV1::VERSION.to_be_bytes());
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

#[test]
fn provenance_binds_the_fork_the_plan_the_owner_the_policy_and_the_rule() {
    let record = ok(assemble(FIRST_TICK, &single(lone_driver(1))));
    let step = find(&record, ALPHA, 0).provenance_digest();
    assert_eq!(step, expected_provenance(ALPHA, FactualRuleV1::DriverStep));
    let produced = find(&record, ALPHA, 1).provenance_digest();
    assert_eq!(
        produced,
        expected_provenance(ALPHA, FactualRuleV1::DriverOutput)
    );
    let other_plan = ProvisionalTickContextV1 {
        plan_digest: hash(0x66),
        ..context(FIRST_TICK)
    };
    let shape = single(lone_driver(1));
    let moved = ok(assemble_provisional_tick(&other_plan, &shape));
    assert_ne!(find(&moved, ALPHA, 0).provenance_digest(), step);
}

#[test]
fn artifact_digests_bind_the_fork_the_coordinate_and_the_content() {
    let record = ok(assemble(FIRST_TICK, &single(lone_driver(1))));
    let key_at = |ordinal, schema_id| FactualNodeKeyV1 {
        tick: FIRST_TICK,
        scheduler_position: 1,
        owner: ALPHA,
        output_ordinal: ordinal,
        schema_id,
    };
    let drafts = [draft(ALPHA_EVENT)];
    let step_key = key_at(0, FACTUAL_STEP_SCHEMA_ID_V1);
    let step_content = factual_step_content_digest(POLICY, &drafts);
    assert_eq!(
        find(&record, ALPHA, 0).coordinate().artifact_digest(),
        factual_artifact_digest(fork(), step_key, step_content)
    );
    let output_key = key_at(1, factual_event_schema_id(ALPHA_EVENT));
    let output_content = factual_output_content_digest(&drafts[0]);
    assert_eq!(
        find(&record, ALPHA, 1).coordinate().artifact_digest(),
        factual_artifact_digest(fork(), output_key, output_content)
    );
}

#[test]
fn an_input_that_resolves_to_no_node_is_refused() {
    let at_step = |input| {
        let shape = single(driver(ALPHA, 1, vec![input], Vec::new()));
        assemble(FIRST_TICK, &shape)
    };
    let at_output = |input| {
        let produced = output(ALPHA_EVENT, AUTHORITATIVE, vec![input]);
        let shape = single(driver(ALPHA, 1, Vec::new(), vec![produced]));
        assemble(FIRST_TICK, &shape)
    };
    let unresolved = || {
        [
            ProvisionalInputV1::Root(0),
            prior_input(committed(FIRST_TICK, 1, BETA, 0, ENDOGENOUS)),
            prior_input(committed(FIRST_TICK + 1, 1, BETA, 0, ENDOGENOUS)),
        ]
    };
    for input in unresolved() {
        assert_eq!(err(at_step(input)), FactualError::UnresolvedInput);
    }
    for input in unresolved() {
        assert_eq!(err(at_output(input)), FactualError::UnresolvedInput);
    }
    let earlier = committed(FIRST_TICK - 1, 1, BETA, 0, ENDOGENOUS);
    assert!(at_step(prior_input(earlier.clone())).is_ok());
    assert!(at_output(prior_input(earlier)).is_ok());
}

#[test]
fn a_root_input_names_the_root_of_the_shape_by_index() {
    let consumed = |index| {
        let seed = vec![ProvisionalInputV1::Root(index)];
        let produced = output(ALPHA_EVENT, AUTHORITATIVE, seed);
        ProvisionalTickShapeV1 {
            roots: vec![root()],
            drivers: vec![driver(ALPHA, 1, Vec::new(), vec![produced])],
        }
    };
    let record = ok(assemble(FIRST_TICK, &consumed(0)));
    assert_eq!(edges_from(&[record], ROOT_DIGEST), vec![Some(CONSENT)]);
    assert_eq!(
        err(assemble(FIRST_TICK, &consumed(1))),
        FactualError::UnresolvedInput
    );
}

#[test]
fn a_root_needs_a_root_class_and_an_authorization_digest() {
    let rooted = |root: ProvisionalRootV1| ProvisionalTickShapeV1 {
        roots: vec![root],
        drivers: Vec::new(),
    };
    for class in [EXOGENOUS, INTERVENTION, FIXED_POLICY] {
        let shape = rooted(ProvisionalRootV1 { class, ..root() });
        assert_eq!(ok(assemble(FIRST_TICK, &shape)).nodes()[0].class(), class);
    }
    for class in [ENDOGENOUS, PRESENTATION] {
        let shape = rooted(ProvisionalRootV1 { class, ..root() });
        let refused = err(assemble(FIRST_TICK, &shape));
        assert_eq!(refused, FactualError::ClassRuleViolation);
    }
    let bare = ProvisionalTickContextV1 {
        root_authorizations: Vec::new(),
        ..context(FIRST_TICK)
    };
    let refused = err(assemble_provisional_tick(&bare, &rooted(root())));
    assert_eq!(refused, FactualError::UnresolvedInput);
}

#[test]
fn a_root_rides_a_record_at_or_after_its_own_tick_only() {
    let rooted = |tick| ProvisionalTickShapeV1 {
        roots: vec![root_at(tick)],
        drivers: Vec::new(),
    };
    assert!(assemble(FIRST_TICK, &rooted(FIRST_TICK - 1)).is_ok());
    assert!(assemble(FIRST_TICK, &rooted(FIRST_TICK)).is_ok());
    let refused = err(assemble(FIRST_TICK, &rooted(FIRST_TICK + 1)));
    assert_eq!(
        refused,
        FactualError::Record(CounterfactualDependencyErrorV1::BindingMismatch)
    );
}

#[test]
fn a_prior_root_class_node_carries_its_authorization_or_else_the_plan_digest() {
    let frozen = committed(FIRST_TICK - 1, 0, "frozen", 0, EXOGENOUS);
    let shape = single(driver(
        ALPHA,
        1,
        vec![prior_input(frozen.clone())],
        Vec::new(),
    ));
    let digest = frozen.coordinate().artifact_digest();
    let unlisted = ok(assemble(FIRST_TICK, &shape));
    assert_eq!(edges_from(&[unlisted], digest), vec![Some(PLAN)]);
    let authorized = ProvisionalTickContextV1 {
        root_authorizations: vec![ProvisionalRootAuthorizationV1 {
            root: digest,
            authorization_digest: hash(0x63),
        }],
        ..context(FIRST_TICK)
    };
    let record = ok(assemble_provisional_tick(&authorized, &shape));
    assert_eq!(edges_from(&[record], digest), vec![Some(hash(0x63))]);
}

#[test]
fn a_plan_bound_prior_without_an_authorization_entry_is_refused() {
    for class in [INTERVENTION, FIXED_POLICY] {
        let bound = committed(FIRST_TICK - 1, 0, "bound", 0, class);
        let digest = bound.coordinate().artifact_digest();
        let shape = single(driver(ALPHA, 1, vec![prior_input(bound)], Vec::new()));
        let refused = err(assemble(FIRST_TICK, &shape));
        assert_eq!(refused, FactualError::UnresolvedInput);
        let listed = ProvisionalTickContextV1 {
            root_authorizations: vec![ProvisionalRootAuthorizationV1 {
                root: digest,
                authorization_digest: hash(0x63),
            }],
            ..context(FIRST_TICK)
        };
        let record = ok(assemble_provisional_tick(&listed, &shape));
        assert_eq!(edges_from(&[record], digest), vec![Some(hash(0x63))]);
    }
}

#[test]
fn a_presentation_only_input_may_only_feed_a_presentation_only_node() {
    let ephemeral = committed(FIRST_TICK - 1, 1, BETA, 1, PRESENTATION);
    let into_step = single(driver(
        ALPHA,
        1,
        vec![prior_input(ephemeral.clone())],
        Vec::new(),
    ));
    let refused = err(assemble(FIRST_TICK, &into_step));
    assert_eq!(refused, FactualError::ClassRuleViolation);
    let authoritative = output(
        ALPHA_EVENT,
        AUTHORITATIVE,
        vec![prior_input(ephemeral.clone())],
    );
    let into_output = single(driver(ALPHA, 1, Vec::new(), vec![authoritative]));
    let refused = err(assemble(FIRST_TICK, &into_output));
    assert_eq!(refused, FactualError::ClassRuleViolation);
    let presentation = output(ALPHA_EVENT, EPHEMERAL, vec![prior_input(ephemeral)]);
    let accepted = single(driver(ALPHA, 1, Vec::new(), vec![presentation]));
    assert!(assemble(FIRST_TICK, &accepted).is_ok());
}

#[test]
fn equal_inputs_collapse_into_one_edge_and_assembly_is_deterministic() {
    let before = committed(FIRST_TICK - 1, 1, ALPHA, 0, ENDOGENOUS);
    let twice = vec![prior_input(before.clone()), prior_input(before)];
    let shape = single(driver(ALPHA, 1, twice, Vec::new()));
    let record = ok(assemble(FIRST_TICK, &shape));
    assert_eq!(record.edges().len(), 1);
    assert_eq!(record, ok(assemble(FIRST_TICK, &shape)));
}

#[test]
fn duplicate_root_authorizations_are_refused_even_when_equal() {
    let entry = |authorization_digest| ProvisionalRootAuthorizationV1 {
        root: ROOT_DIGEST,
        authorization_digest,
    };
    let shape = ProvisionalTickShapeV1 {
        roots: vec![root()],
        drivers: Vec::new(),
    };
    let conflicting = vec![entry(CONSENT), entry(hash(0x64))];
    let identical = vec![entry(CONSENT), entry(CONSENT)];
    for entries in [conflicting, identical] {
        let duplicated = ProvisionalTickContextV1 {
            root_authorizations: entries,
            ..context(FIRST_TICK)
        };
        let refused = err(assemble_provisional_tick(&duplicated, &shape));
        assert_eq!(
            refused,
            FactualError::Record(CounterfactualDependencyErrorV1::DuplicateIdentity)
        );
    }
}

#[test]
fn an_empty_shape_yields_an_empty_record_at_the_context_tick() {
    let empty = ProvisionalTickShapeV1 {
        roots: Vec::new(),
        drivers: Vec::new(),
    };
    let record = ok(assemble(FIRST_TICK, &empty));
    assert_eq!(record.tick(), FIRST_TICK);
    assert_eq!(record.origin(), RecordedNodeOriginV1::Provisional);
    assert!(record.nodes().is_empty());
    assert!(record.edges().is_empty());
}

#[test]
fn a_deferred_response_inputs_only_its_step_node_and_the_request_node() {
    let issued = vec![output("agent.request_issued.v1", AUTHORITATIVE, Vec::new())];
    let shape = single(driver(ALPHA, 1, Vec::new(), issued));
    let first = ok(assemble(FIRST_TICK, &shape));
    let request = find(&first, ALPHA, 1);
    assert_eq!(
        request.coordinate().schema_id(),
        FACTUAL_PROVIDER_REQUEST_SCHEMA_ID_V1
    );
    assert_eq!(
        request.provenance_digest(),
        expected_provenance(ALPHA, FactualRuleV1::ProviderRequest)
    );

    let inputs = || vec![prior_input(FactualPriorNodeV1::from_record(request))];
    let outputs = vec![
        output("runtime.recorded_output", AUTHORITATIVE, inputs()),
        output("agent.action", AUTHORITATIVE, inputs()),
    ];
    let shape = single(driver(ALPHA, 1, Vec::new(), outputs));
    let second = ok(assemble(FIRST_TICK + 1, &shape));
    let step = find(&second, ALPHA, 0).coordinate().artifact_digest();
    let mut expected = vec![step, request.coordinate().artifact_digest()];
    expected.sort_unstable();
    // The step, the record and the action: no snapshot node.
    assert_eq!(second.nodes().len(), 3);
    for ordinal in [1, 2] {
        let node = find(&second, ALPHA, ordinal);
        assert_eq!(
            node.coordinate().schema_id(),
            FACTUAL_PROVIDER_RESPONSE_SCHEMA_ID_V1
        );
        assert_eq!(node.class(), ENDOGENOUS);
        assert_eq!(node.input_digests(), expected);
    }
}
