//! The same factual history admitted on a real store with rollover on and off:
//! the frontier over its sealed prefix is the frontier over its whole prefix,
//! closed over the roots, and a lost row of a root refuses the derivation.
//!
//! Tick 1 is from before the record chain. Ticks 2 to 4 are admitted, and with
//! rollover on, Ticks 3 and 4 each open a segment.

use pos_core::counterfactual_store::test_fixtures::FactualSegmentRowsV1;
use pos_core::{
    assemble_factual_tick, factual_record_chain_digest_v1, pipeline_authority_revision_v1,
    pipeline_delegation_revision_v1, pipeline_erasure_revision_v1, AppendDedupKey,
    AppendDedupScope, AppendIdentity, AuthorityGranteeV1, AuthorityPersistenceHostV1,
    AuthorityPersistencePortV1, AuthorityRegistrySnapshotV1, AuthorityRoleV1,
    CapabilityGrantDraftV1, CapabilityGrantV1, CapabilityScopeDraftV1, CapabilityScopeV1,
    DelegateClassV1, FactualTickContextV1, FactualTickShapeV1, PipelineAdmissionBasisDraftV1,
    PipelineAdmissionBasisV1, PipelineAdmissionFencePublisherV1, PipelineAdmissionFenceV1,
    PipelineAdmissionPortV1, PipelineAttemptDraftV1, PipelineAttemptIdV1, PipelineAttemptV1,
    PipelineEvidenceRefV1, PipelineIngressV1, PipelineObservationAnchorV1, PipelineOutcomeV1,
    PipelinePreconditionV1, PipelineSecurityRevisionsDraftV1, PipelineSecurityRevisionsV1,
    PrincipalRefV1, RecordedSetCountsV1, TentativePipelineResultV1,
    MAX_RECORDED_DEPENDENCY_NODES_V1, MAX_TICK_DEPENDENCY_NODES_V1, PIPELINE_CONTRACT_VERSION_V1,
};
use pos_store::factual_segment_plan::SegmentRolloverV1;

use super::*;

/// The fewest recorded nodes that leave no room for one more Tick.
const FULL_NODES: usize = MAX_RECORDED_DEPENDENCY_NODES_V1 - MAX_TICK_DEPENDENCY_NODES_V1 + 1;

/// A real store that admits Ticks and whose rows a test can lose.
trait History:
    Backend + PipelineAdmissionPortV1 + PipelineAdmissionFencePublisherV1 + AuthorityPersistencePortV1
{
    /// A store that no erasure gate is bound to yet.
    fn unbound(rollover: SegmentRolloverV1) -> TestResult<Self>;

    /// Fill the open segment until it has no room for one more Tick.
    fn fill(&mut self, timeline: TimelineId) -> TestResult;

    /// The segment rows the store serves.
    fn rows(&self, timeline: TimelineId) -> TestResult<FactualSegmentRowsV1>;

    fn lose_chain_row(&mut self, timeline: TimelineId, tick: u64) -> TestResult;

    fn lose_edges(&mut self, timeline: TimelineId, tick: u64) -> TestResult;
}

const FULL: RecordedSetCountsV1 = RecordedSetCountsV1 {
    nodes: FULL_NODES,
    edges: 0,
    inputs: 0,
};

impl History for MemoryStore {
    fn unbound(rollover: SegmentRolloverV1) -> TestResult<Self> {
        Ok(Self::new().with_segment_rollover(rollover))
    }

    fn fill(&mut self, timeline: TimelineId) -> TestResult {
        self.fill_factual_set_for_test(timeline, FULL);
        Ok(())
    }

    fn rows(&self, timeline: TimelineId) -> TestResult<FactualSegmentRowsV1> {
        Ok(self.factual_segment_rows_for_test(timeline)?)
    }

    fn lose_chain_row(&mut self, timeline: TimelineId, tick: u64) -> TestResult {
        self.drop_chain_row_for_test(timeline, tick);
        Ok(())
    }

    fn lose_edges(&mut self, timeline: TimelineId, tick: u64) -> TestResult {
        self.drop_record_edges_for_test(timeline, tick);
        Ok(())
    }
}

impl History for SqliteStore {
    fn unbound(rollover: SegmentRolloverV1) -> TestResult<Self> {
        Ok(Self::open_in_memory()?.with_segment_rollover(rollover))
    }

    fn fill(&mut self, timeline: TimelineId) -> TestResult {
        Ok(self.fill_factual_set_for_test(timeline, FULL)?)
    }

    fn rows(&self, timeline: TimelineId) -> TestResult<FactualSegmentRowsV1> {
        Ok(self.factual_segment_rows_for_test(timeline)?)
    }

    fn lose_chain_row(&mut self, timeline: TimelineId, tick: u64) -> TestResult {
        Ok(self.drop_chain_row_for_test(timeline, tick)?)
    }

    fn lose_edges(&mut self, timeline: TimelineId, tick: u64) -> TestResult {
        Ok(self.drop_record_edges_for_test(timeline, tick)?)
    }
}

const fn hash(value: u8) -> Hash {
    Hash::from_bytes([value; 32])
}

fn entity(value: u128) -> EntityId {
    EntityId::from_ulid(Ulid::from(value))
}

fn principal(value: u8) -> TestResult<PrincipalRefV1> {
    Ok(PrincipalRefV1::try_new([value; 16], "local.test")?)
}

fn grant() -> TestResult<CapabilityGrantV1> {
    let scope = CapabilityScopeV1::try_from_draft(CapabilityScopeDraftV1 {
        resources: vec!["world".to_owned()],
        actions: vec!["act".to_owned()],
        purposes: vec!["simulation".to_owned()],
        audiences: vec!["local-host".to_owned()],
        actor_entity_ids: vec![entity(10)],
        subject_ids: vec![entity(50)],
        participant_ids: vec![entity(20)],
        plugin_id: None,
        principal_roles: vec![AuthorityRoleV1::Actor],
        max_uses: 10,
        budget: 100,
        environment_constraints: vec!["local-only".to_owned()],
    })?;
    Ok(CapabilityGrantV1::try_from_draft(CapabilityGrantDraftV1 {
        grant_id: hash(1),
        grantor: principal(1)?,
        grantee: AuthorityGranteeV1::Principal(principal(2)?),
        trust_domain: "local.test".to_owned(),
        scope,
        valid_from_position: Seq::from_u64(1),
        valid_until_position: Seq::from_u64(2),
        parent_grant_id: None,
        delegation_depth: 0,
        max_delegation_depth: 2,
        permitted_delegate_classes: vec![DelegateClassV1::Principal],
        consent_references: vec![hash(8)],
        policy_revision: hash(9),
        issuance_timeline: TimelineId::from_ulid(Ulid::from(30_u128)),
        issuance_seq: Seq::from_u64(1),
        revocation_epoch: 0,
        revocation_fence: None,
        authority_registry_digest: hash(7),
    })?)
}

/// The security revisions of the store, its authority and admission fence
/// installed for the root Timeline.
fn secured<S: History>(
    store: &mut S,
    gate: &ErasureContainmentGateV1,
) -> TestResult<PipelineSecurityRevisionsV1> {
    let grant = grant()?;
    let host = AuthorityPersistenceHostV1::new(&AuthorityRegistrySnapshotV1::try_new(
        &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        hash(7),
        vec![hash(200)],
        vec![grant.binding_digest()?],
        vec![],
    )?);
    store.bind_authority_persistence(host.persistence_binding())?;
    store.issue_capability_grant(host.authorize_grant(&grant)?, &grant)?;
    let authority = store.load_authority(hash(1))?;
    let revisions =
        PipelineSecurityRevisionsV1::try_from_draft(PipelineSecurityRevisionsDraftV1 {
            authority: pipeline_authority_revision_v1(&authority),
            consent: hash(11),
            capability: hash(12),
            delegation: pipeline_delegation_revision_v1(&authority),
            policy: hash(14),
            execution_profile: hash(15),
            erasure: pipeline_erasure_revision_v1(gate.inventory_generation().ok()),
        })?;
    let fence = PipelineAdmissionFenceV1::try_new(hash(1), revisions, Some(hash(40)), 10)?;
    store.set_pipeline_admission_fence(root_id(), fence)?;
    Ok(revisions)
}

/// Admit the human Tick `tick` of one Event, the Timeline's head at the Tick
/// before it.
fn admit<S: History>(
    store: &mut S,
    revisions: PipelineSecurityRevisionsV1,
    tick: u8,
) -> TestResult {
    let number = u64::from(tick);
    let drafts = vec![event_draft("world.action", number.to_be_bytes().to_vec())];
    let attempt_id = PipelineAttemptIdV1::try_new([tick; 16])?;
    let context = FactualTickContextV1 {
        timeline_id: root_id(),
        tick: number,
        attempt_id,
        evidence_digest: hash(60),
        authority_grant: hash(1),
        segment: store.next_factual_segment(root_id())?.binding,
    };
    let dependencies = assemble_factual_tick(&context, &FactualTickShapeV1::Human(drafts.clone()))?;
    let head = Seq::from_u64(number - 1);
    let attempt = PipelineAttemptV1::try_from_draft(PipelineAttemptDraftV1 {
        contract_version: PIPELINE_CONTRACT_VERSION_V1,
        attempt_id: Some(attempt_id),
        ingress: Some(PipelineIngressV1::HumanProposedAction),
        observation: Some(PipelineObservationAnchorV1::try_new(
            root_id(),
            head,
            hash(61),
        )?),
        idempotency: Some(AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([tick; 32]),
            AppendDedupScope::from_keyed_hash([62; 32]),
        )),
    })?;
    let evidence = PipelineEvidenceRefV1::try_new(hash(60))?;
    let basis = PipelineAdmissionBasisV1::try_from_draft(PipelineAdmissionBasisDraftV1 {
        contract_version: PIPELINE_CONTRACT_VERSION_V1,
        attempt: Some(attempt),
        tentative_result: Some(TentativePipelineResultV1::HumanDomainApproval(evidence)),
        precondition: Some(PipelinePreconditionV1::ExpectedLogicalHead(head)),
        security_revisions: Some(revisions),
        batch: Some(PipelineDraftBatchV1::try_new(drafts)?),
        dependencies,
    })?;
    match store.admit_pipeline_batch(&basis)? {
        PipelineOutcomeV1::Committed(_) => Ok(()),
        other => Err(format!("Tick {tick}: {other:?}").into()),
    }
}

/// The source and the root of Tick 1: a frozen input and the node that takes
/// it.
fn legacy_graph() -> Graph {
    let source = node(1, 0, "env", [0x50; 32], DependencyClassV1::ExogenousFrozen);
    connect(vec![source, endogenous(1, 1, "world", 1)], &[(1, 0)], &[])
}

fn legacy_tick() -> TestResult<SeededFactualTickV1> {
    let graph = legacy_graph();
    let nodes = graph.nodes.iter().map(node_record);
    let edges = graph.edges.iter().map(edge_record);
    let record = TickDependencyRecordV1::try_new(
        1,
        RecordedNodeOriginV1::Committed,
        nodes.collect::<TestResult<Vec<_>>>()?,
        edges.collect::<TestResult<Vec<_>>>()?,
    )?;
    Ok(SeededFactualTickV1 {
        record,
        first_seq: Seq::from_u64(1),
        last_seq: Seq::from_u64(1),
        event_nodes: Vec::new(),
    })
}

/// The history on the root Timeline.
fn history<S: History>(rollover: SegmentRolloverV1) -> TestResult<S> {
    let mut store = S::unbound(rollover)?;
    let gate = open_gate();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    let revisions = secured(&mut store, &gate)?;
    store.append(root_id(), &[event_draft("factual.tick", vec![1])])?;
    store.seed_prefix(root_id(), &[legacy_tick()?])?;
    for tick in 2..=4 {
        if rollover == SegmentRolloverV1::Active && tick > 2 {
            store.fill(root_id())?;
        }
        admit(&mut store, revisions, tick)?;
    }
    Ok(store)
}

/// The recorded prefix node of the Tick `tick` of the root Timeline.
fn recorded_at<S: History>(store: &S, tick: u64) -> TestResult<DependencyNodeRecordV1> {
    let scope = DependencyReadScopeV1::ParentPrefix {
        timeline: root_id(),
        through_tick: PARENT_CUT_TICK,
    };
    let request = DependencyPageRequestV1::try_new(scope, None, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
    let page = store.read_dependency_nodes(&request)?;
    let found = page
        .items()
        .iter()
        .find(|node| node.coordinate().tick() == tick);
    Ok(found.ok_or("no node at the Tick")?.clone())
}

const fn dependency_class(class: RecordedDependencyClassV1) -> DependencyClassV1 {
    match class {
        RecordedDependencyClassV1::ExogenousFrozen => DependencyClassV1::ExogenousFrozen,
        RecordedDependencyClassV1::InterventionAssigned => DependencyClassV1::InterventionAssigned,
        RecordedDependencyClassV1::EndogenousRecomputed => DependencyClassV1::EndogenousRecomputed,
        RecordedDependencyClassV1::FixedPolicy => DependencyClassV1::FixedPolicy,
        RecordedDependencyClassV1::PresentationOnly => DependencyClassV1::PresentationOnly,
    }
}

/// A committed node as the graph names it.
fn graph_node(record: &DependencyNodeRecordV1) -> Node {
    let at = record.coordinate();
    Node {
        node: DependencyNodeV1 {
            tick: at.tick(),
            scheduler_position: at.scheduler_position(),
            owner_id: at.owner_id().to_owned(),
            output_ordinal: at.output_ordinal(),
            schema_id: at.schema_id(),
            artifact_digest: *at.artifact_digest().as_bytes(),
        },
        class: dependency_class(record.class()),
        origin: Origin::Committed,
        input_digests: record
            .input_digests()
            .iter()
            .map(|digest| *digest.as_bytes())
            .collect(),
        provenance_digest: *record.provenance_digest().as_bytes(),
    }
}

/// A generation whose one consumer takes the plan's Interventions, the root of
/// segment 0 and the admitted nodes of Ticks 3 and 4.
fn generation_over<S: History>(store: &S, plan: &CounterfactualPlanV1) -> TestResult<Graph> {
    let nodes = vec![
        legacy_graph().nodes.swap_remove(1),
        graph_node(&recorded_at(store, 3)?),
        graph_node(&recorded_at(store, 4)?),
        intervention_node(plan, 0)?,
        intervention_node(plan, 1)?,
        endogenous(16, 0, "world", 9),
    ];
    let consumed = [(5, 0), (5, 1), (5, 2), (5, 3), (5, 4)];
    let whole = connect(nodes, &consumed, &[]);
    Ok(fork_part(&whole))
}

type Derived = Result<CounterfactualFrontierDerivationV1, Box<AdmissionError>>;

/// The frontier of `generation` over the store's prefix, derived twice.
fn derive<S: History>(store: S, generation: Graph, plan: &CounterfactualPlanV1) -> Derived {
    let mut source =
        PrefixSeededFrontierSourceV1::new(store, generation.nodes, generation.edges, BOUNDS);
    let first = derivation!(&mut source, plan);
    assert_eq!(derivation!(&mut source, plan), first);
    first.map_err(Box::new)
}

fn a_sealed_prefix_gives_the_whole_prefix_frontier<S: History>() -> TestResult {
    let plan = plan(|_| {})?;
    let unsealed: S = history(SegmentRolloverV1::Off)?;
    assert!(unsealed.rows(root_id())?.seals.is_empty());
    let sealed: S = history(SegmentRolloverV1::Active)?;
    assert_eq!(sealed.rows(root_id())?.seals.len(), 2);

    let generation = generation_over(&unsealed, &plan)?;
    let whole = derive(unsealed, generation, &plan)?;
    let generation = generation_over(&sealed, &plan)?;
    let closed = derive(sealed, generation, &plan)?;
    assert!(!whole.frontier.sealed_prefix);
    assert_ne!(
        closed.frontier.dependency_graph_digest,
        whole.frontier.dependency_graph_digest
    );
    assert_eq!(closed, closed_over(&whole, &closed));
    Ok(())
}
both_backends!(a_sealed_prefix_gives_the_whole_prefix_frontier);

fn a_lost_row_of_a_root_refuses_the_derivation<S: History>() -> TestResult {
    let plan = plan(|_| {})?;
    let incomplete = |consumer, missing_source_digest| {
        AdmissionError::DependencyGraphIncomplete(UnknownEdgeCoordinateV1 {
            consumer,
            missing_source_digest,
        })
    };

    let mut store: S = history(SegmentRolloverV1::Active)?;
    let chained = graph_node(&recorded_at(&store, 3)?).node;
    let generation = generation_over(&store, &plan)?;
    store.lose_chain_row(root_id(), 3)?;
    let refused = derive(store, generation, &plan);
    assert_eq!(refused, Err(Box::new(incomplete(chained, None))));

    let mut store: S = history(SegmentRolloverV1::Active)?;
    let generation = generation_over(&store, &plan)?;
    store.lose_edges(root_id(), 1)?;
    let [source, root] = [0, 1].map(|at| legacy_graph().nodes[at].node.clone());
    let refused = derive(store, generation, &plan);
    let lost = incomplete(root, Some(source.artifact_digest));
    assert_eq!(refused, Err(Box::new(lost)));
    Ok(())
}
both_backends!(a_lost_row_of_a_root_refuses_the_derivation);

/// Each chained root's segment is rebuilt from its record chain: up to its
/// seal, or up to the prefix commitment for the open segment.
fn each_chained_root_rebuilds_its_chain<S: History>() -> TestResult {
    let store: S = history(SegmentRolloverV1::Active)?;
    let rows = store.rows(root_id())?;
    let digests = [
        recorded_at(&store, 3)?.coordinate().artifact_digest(),
        recorded_at(&store, 4)?.coordinate().artifact_digest(),
    ];
    let prefix = store
        .read_sealed_prefix(root_id(), PARENT_CUT_TICK, &digests)?
        .ok_or("the prefix is not sealed")?;
    let [(first, first_digest), (second, second_digest)] = rows.seals[..] else {
        return Err("two segments are sealed".into());
    };
    let [(_, opened_second), (_, opened_third)] = rows.frontiers[..] else {
        return Err("two segments were opened".into());
    };
    assert_eq!(second.previous_seal_digest, first_digest);
    assert_eq!(second.opening_frontier_digest, opened_second);
    assert_eq!(prefix.commitment.len(), 1);
    assert_eq!(prefix.commitment[0].seal_digest, second_digest);
    assert_eq!(first.last_tick + 1, second.first_tick);

    let open = (
        second.last_tick + 1,
        PARENT_CUT_TICK,
        opened_third,
        prefix.commitment[0].chain_digest,
    );
    let sealed = (
        second.chain_from_tick,
        second.last_tick,
        second.opening_frontier_digest,
        second.record_chain_digest,
    );
    assert_eq!(prefix.roots.len(), 2);
    for root in &prefix.roots {
        assert_eq!(root.proof, ReferencedRootProofV1::CommitChain);
        let tick = root.node.coordinate().tick();
        let (from, through, opening, expected) = if tick > second.last_tick {
            open
        } else {
            sealed
        };
        let segment = rows
            .chain
            .iter()
            .filter(|(at, _, _)| (from..=through).contains(at));
        assert!(segment.clone().any(|(at, _, _)| *at == tick));
        let mut rebuilt = opening;
        for &(at, dependencies, chained) in segment {
            rebuilt = factual_record_chain_digest_v1(root_id(), at, rebuilt, dependencies);
            assert_eq!(rebuilt, chained);
        }
        assert_eq!(rebuilt, expected);
    }
    Ok(())
}
both_backends!(each_chained_root_rebuilds_its_chain);

fn a_fork_generation_is_declared_while_the_parent_s_segment_is_full<S: History>() -> TestResult {
    let mut store = Shared::new(S::open()?);
    let Seeded { host, fork, .. } = seed(&mut store)?;
    store.lock().fill(root_id())?;
    assert!(store.next_factual_segment(root_id())?.opens);
    let mut stager = DeclaringStager::new(&fork)?;
    let declared = declare_generation(
        &mut stager,
        &NoInterventionValuesV1,
        &store,
        &host.plan,
        generation(1),
        (FRONTIER_TICK, CUT_SEQ),
    )?;
    assert_eq!(declared.nodes.len(), fork.nodes.len());
    assert_eq!(declared.edges.len(), fork.edges.len());
    Ok(())
}
both_backends!(a_fork_generation_is_declared_while_the_parent_s_segment_is_full);
