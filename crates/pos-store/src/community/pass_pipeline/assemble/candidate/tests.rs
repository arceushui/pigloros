//! The Finish-side assembler over a real Reserved pass.

use pos_core::community_lifecycle::{
    CommunityAnnotationCandidateV1, CommunityAnnotationOmissionV1, CommunityAnnotationOmissionsV1,
    CommunityCarriedEventsV1, CommunityContentReferenceV1, CommunityGraphCountsV1,
    CommunityGraphRootV1, CommunityInputIndexV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationReferenceV1, CommunityMemberBindingV1, CommunityMemberProgressV1,
    CommunityNativeNodeInputV1, CommunityNativeNodeKindV1, CommunityNativeNodeV1,
    CommunityPassKeyV1, CommunityPreparedInvocationV1, CommunityProgressReferenceV1,
    CommunitySourceClosureInputV1, CommunitySourceClosureV1, CommunityStateContentV1,
    CommunityTypedInputRefV1, CommunityTypedInputRefsV1, MeteringV1,
};
use pos_core::{ErasureArtifactClassV1, Hash, ImplementationKeyV1, RecordedDependencyClassV1, Seq};
use std::fmt::Write as _;
use zeroize::Zeroizing;

use super::super::tests::{drive_reused, member_digests, members_of, Scene, REQUEST};
use super::super::view::schema_of;
use super::{
    evidence_of, retained_of, CommunityFinishCandidateV1, CommunityFinishMemberSuppliedV1,
    CommunityFinishSuppliedV1,
};
use crate::community::pass_candidate::{CommunityCandidateRecordV1, CommunityRecordKeyV1};
use crate::community::pass_publish::tests::{Case, OPERATION};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::private_hash::private_digest;
use crate::community::{
    CommunityFixtureWorkerV1, CommunityPassHostV1, CommunityPassMemberSuppliedV1,
    CommunityPassProgressV1, CommunityPassRunOutcomeV1, CommunityPassWorkerOutputV1,
    CommunityRecordProducerV1, CommunitySealRetainedV1, MemoryCommunityDomainV1,
};
use crate::community_initialization_fixture::{hash, target, Fallible, Roster, HORIZON, SCHEMA};

type TestResult = Fallible<()>;
type Schema = pos_core::community_lifecycle::CommunityMetadataSchemaV1;

/// What the borrowed supplied members point into.
struct Parts<'a> {
    bindings: Vec<CommunityMemberBindingV1<'a>>,
    closures: Vec<CommunitySourceClosureV1<'static>>,
    outputs: Vec<CommunityPassWorkerOutputV1>,
    heights: Vec<[u64; 1]>,
    outcome_horizon: u64,
}

/// The graph counts of the initialization's own CGR1.
fn initial_graph_counts(domain: &MemoryCommunityDomainV1) -> Fallible<CommunityGraphCountsV1> {
    let generation = domain.pass_read(target())?.generation;
    let (committed, key) = domain.admitting_initialization(target(), generation)?;
    let sealed = committed
        .records
        .iter()
        .find(|sealed| schema_of(sealed).is_ok_and(|schema| schema == Schema::Cgr1))
        .ok_or("a graph root")?;
    let bytes = domain.open_sealed(key, sealed)?.1;
    Ok(CommunityGraphRootV1::from_canonical_cbor(&bytes)?
        .as_input()
        .graph_counts)
}

/// Each invoked member's binding, state revision and cursor from its CMS1,
/// in candidate order.
fn progress_rows(finish: &CommunityFinishCandidateV1<'_>) -> Fallible<Vec<(Hash, Hash, u64)>> {
    finish
        .candidate()
        .member_progress()
        .map(|(_, bytes)| {
            let record = CommunityMemberProgressV1::from_canonical_cbor(bytes)?;
            let fields = record.as_input();
            Ok((
                fields.member_binding_digest,
                fields.state_revision_digest,
                fields.forwarded_cursor.as_u64(),
            ))
        })
        .collect()
}

/// The omissions the test gives the member at roster position `at`.
fn omissions_at(at: usize) -> CommunityAnnotationOmissionsV1 {
    CommunityAnnotationOmissionsV1::none().with_reason(
        [
            CommunityAnnotationOmissionV1::InvalidClaim,
            CommunityAnnotationOmissionV1::AnnotationPolicy,
        ][at],
    )
}

/// The CSR1 the CMS1's state revision digest names.
fn revision_record<'f>(
    finish: &'f CommunityFinishCandidateV1<'_>,
    digest: Hash,
) -> Fallible<&'f CommunityCandidateRecordV1> {
    Ok(finish
        .candidate()
        .records()
        .find(|record| record.magic() == *b"CSR1" && record.logical_digest() == digest)
        .ok_or("a revision record")?)
}

/// The input each closure names and the registration height the host
/// supplies for it.
/// The keys the host reports the pass adds.
const NEW_KEYS: u64 = 3;

const INPUT_HEIGHTS: [u64; 2] = [5, 7];

fn closures_of(
    generation: [u8; 16],
    incarnation: [u8; 16],
) -> Fallible<Vec<CommunitySourceClosureV1<'static>>> {
    (0_u8..2)
        .map(|at| {
            let inputs: &'static [CommunityTypedInputRefV1<'static>] =
                Box::leak(Box::new([CommunityTypedInputRefV1::Native(
                    node_of(incarnation, 60 + u32::from(at))?.reference(),
                )]));
            Ok(CommunitySourceClosureV1::new(
                CommunitySourceClosureInputV1 {
                    timeline: target(),
                    generation,
                    inputs: CommunityTypedInputRefsV1::from_references(inputs),
                    source_scope_union_digest: hash(0x36 + at),
                },
            )?)
        })
        .collect()
}

fn output(at: u8) -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: SCHEMA,
        state: Zeroizing::new(vec![7 + at; 8 + usize::from(at)]),
        validated_output_digest: hash(41 + at),
        metering: MeteringV1 {
            startup_fuel: 1 + u64::from(at),
            call_fuel: 2,
            memory_bytes: 3,
            host_calls: 4,
        },
        validated_annotation_count: 0,
    }
}

/// The CSC1 digest of the state `output(at)` carries.
fn state_digest_of(at: usize) -> Fallible<Hash> {
    let out = output(u8::try_from(at)?);
    let content = CommunityStateContentV1::new(out.state_schema_digest, out.state.as_slice())?
        .to_canonical_cbor();
    Ok(private_digest(b"PiglorOS.Community.CSC1.v1", &[&content]))
}

/// The CMB1 plaintexts of the initialization that admitted `generation`.
fn binding_bytes(
    domain: &MemoryCommunityDomainV1,
    generation: [u8; 16],
) -> Fallible<Vec<Zeroizing<Vec<u8>>>> {
    let (committed, key) = domain.admitting_initialization(target(), generation)?;
    committed
        .records
        .iter()
        .filter(|sealed| schema_of(sealed).is_ok_and(|schema| schema == Schema::Cmb1))
        .map(|sealed| Ok(domain.open_sealed(key, sealed)?.1))
        .collect()
}

/// The bindings in the roster's order, which is the CGI1's.
fn bindings_of<'a>(
    bytes: &'a [Zeroizing<Vec<u8>>],
    implementation: &'a ImplementationKeyV1,
    digests: &[Hash],
) -> Fallible<Vec<CommunityMemberBindingV1<'a>>> {
    let mut all = bytes
        .iter()
        .map(|bytes| CommunityMemberBindingV1::from_canonical_cbor(bytes, implementation))
        .collect::<Result<Vec<_>, _>>()?;
    all.sort_by_key(|binding| {
        digests
            .iter()
            .position(|digest| *digest == binding.digest())
    });
    Ok(all)
}

fn progress(at: usize) -> CommunityPassProgressV1<'static> {
    CommunityPassProgressV1 {
        forwarded_cursor: Seq::from_u64([5, 6][at]),
        carried_events: CommunityCarriedEventsV1::from_events(&[]),
        step_chain: CommunityProgressReferenceV1::None,
        history_input: CommunityProgressReferenceV1::None,
    }
}

impl<'a> Parts<'a> {
    fn members(
        &'a self,
        steps: &[CommunityPassMemberSuppliedV1<'a>],
    ) -> Vec<CommunityFinishMemberSuppliedV1<'a>> {
        steps
            .iter()
            .map(|step| CommunityFinishMemberSuppliedV1 {
                roster_index: step.roster_index,
                binding: &self.bindings[step.roster_index],
                prepared: step.prepared,
                closure: &self.closures[step.roster_index],
                input_heights: &self.heights[step.roster_index],
                predecessor_revision_digest: hash([0x50, 0x51][step.roster_index]),
                predecessor_revision_height: [1, 2][step.roster_index],
                output: &self.outputs[step.roster_index],
                progress: progress(step.roster_index),
                trace_horizon_micros: self.outcome_horizon,
                omissions: CommunityAnnotationOmissionsV1::none(),
                annotations: &[],
            })
            .collect()
    }
}

fn materialization() -> CommunityMaterializationReferenceV1 {
    CommunityMaterializationReferenceV1 {
        owner_reference: hash(44),
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        object_address: hash(45),
        artifact_digest: hash(46),
        registration_address: hash(47),
        attestation_address: hash(48),
    }
}

fn supplied<'a>(
    parts: &Parts<'_>,
    members: &'a [CommunityFinishMemberSuppliedV1<'a>],
    retained: &'a [CommunitySealRetainedV1<'a>],
) -> CommunityFinishSuppliedV1<'a> {
    CommunityFinishSuppliedV1 {
        timeline: target(),
        reservation_operation_id: OPERATION,
        members,
        retained,
        authorization_digest: hash(71),
        recording_horizon_micros: parts.outcome_horizon,
        host: CommunityPassHostV1 {
            tick: REQUEST.tick,
            simulation_time: REQUEST.simulation_time,
            event_logical_head: Seq::from_u64(1),
        },
        new_keys: NEW_KEYS,
        required_nodes: &[],
        event_draft_materialization: materialization(),
    }
}

/// Reserve a pass of both members, whose record holds them in the profile
/// roster's order, and hand its supplied facts to `check`.
fn finishing(
    check: impl FnOnce(&mut Case<'_>, &Parts<'_>, &[CommunityPassMemberSuppliedV1<'_>]) -> TestResult,
) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    reserved(&roster, &mut case, check)
}

fn reserved(
    roster: &Roster,
    case: &mut Case<'_>,
    check: impl FnOnce(&mut Case<'_>, &Parts<'_>, &[CommunityPassMemberSuppliedV1<'_>]) -> TestResult,
) -> TestResult {
    case.install(HORIZON, HORIZON);
    let generation = case.domain.world.domain.pass_read(target())?.generation;
    let closures = closures_of(generation, case.domain.world.domain.store_incarnation())?;
    let scene = Scene {
        roots: closures
            .iter()
            .map(|closure| *closure.digest().as_bytes())
            .collect(),
        ..Scene::standard()
    };
    let mut worker = CommunityFixtureWorkerV1::new();
    let outcome = drive_reused(case, &scene, &mut worker)??;
    assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
    let domain = &case.domain.world.domain;
    let digests = member_digests(domain)?;
    let bytes = binding_bytes(domain, generation)?;
    let parts = Parts {
        bindings: bindings_of(&bytes, &roster.implementation, &digests)?,
        closures,
        outputs: vec![output(0), output(1)],
        heights: INPUT_HEIGHTS.iter().map(|height| [*height]).collect(),
        outcome_horizon: domain
            .pass_reservation(target(), OPERATION)
            .ok_or("a reservation")?
            .evidence_not_after_micros,
    };
    let steps = members_of(&digests, &scene)?;
    check(case, &parts, &steps)
}

fn node(ordinal: u32) -> Fallible<CommunityNativeNodeV1<'static>> {
    node_of([0x5a; 16], ordinal)
}

fn node_of(store_incarnation: [u8; 16], ordinal: u32) -> Fallible<CommunityNativeNodeV1<'static>> {
    node_by(store_incarnation, 1, ordinal)
}

fn node_by(
    store_incarnation: [u8; 16],
    producer_ordinal: u64,
    ordinal: u32,
) -> Fallible<CommunityNativeNodeV1<'static>> {
    Ok(CommunityNativeNodeV1::new(CommunityNativeNodeInputV1 {
        store_incarnation,
        timeline: target(),
        generation: [2; 16],
        producer_ordinal,
        node_ordinal: ordinal,
        kind: CommunityNativeNodeKindV1::StateRevision,
        content: CommunityContentReferenceV1 {
            record_magic: *b"CSR1",
            logical_digest: hash(0x51),
        },
        dependency_class: RecordedDependencyClassV1::EndogenousRecomputed,
        input_index: CommunityInputIndexV1::Empty,
        scope_binding_digest: hash(6),
        authorization_digest: hash(7),
        provenance_digest: hash(8),
        evidence_not_after_micros: 1_000,
    })?)
}

#[test]
fn the_candidate_and_the_seal_input_are_derived_from_the_reserved_pass() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &case.domain.world.domain;
        let prior = initial_graph_counts(domain)?;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let input = finish.seal_input();
        assert_eq!(
            (input.timeline, input.reservation_operation_id),
            (target(), OPERATION)
        );
        assert_eq!(input.invocations.len(), 2);
        assert!(input.retained.is_empty());
        assert!(input.graph_roots == finish.candidate().graph_roots());
        assert_eq!(input.graph_roots.len(), 2);
        assert_eq!(
            input.candidate.graph_counts.registrations,
            finish.candidate().graph_counts().registrations
        );
        let closure: Vec<&CommunityCandidateRecordV1> = finish
            .candidate()
            .records()
            .filter(|record| record.in_graph())
            .collect();
        let counts = input.candidate.graph_counts;
        assert_eq!(counts.keys, prior.keys + NEW_KEYS);
        assert_eq!(
            counts.registrations,
            prior.registrations + closure.len() as u64 + 2 * members.len() as u64
        );
        let children: usize = closure.iter().map(|record| record.children().len()).sum();
        assert_eq!(
            counts.edges,
            prior.edges + children as u64 + members.len() as u64
        );
        Ok(())
    })
}

#[test]
fn the_seal_accepts_the_assembled_input() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let input = finish.seal_input();
        let plan = domain.plan_annotations(&input)?;
        let staged = domain.stage_seal(&input, hash(0x63), &plan)?;
        assert_eq!(
            input.candidate.candidate_head_digest,
            finish.candidate().seal_candidate().candidate_head_digest
        );
        assert_eq!(staged.sealed().result_digest.as_bytes().len(), 32);
        Ok(())
    })
}

#[test]
fn a_pass_that_was_never_reserved_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let mut input = supplied(parts, &members, &[]);
        input.reservation_operation_id = [0x99; 16];
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain.assemble_finish(&input).err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_pass_that_is_no_longer_reserved_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        domain
            .pass_records
            .get_mut(&(target(), OPERATION))
            .ok_or("a record")?
            .status = CommunityPassStatusV1::Sealed;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_timeline_with_no_selected_state_is_unavailable() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        domain.pass_states.remove(&target());
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::EvidenceUnavailable)
        );
        Ok(())
    })
}

#[test]
fn a_pass_reserved_over_another_head_is_stale() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        domain
            .pass_records
            .get_mut(&(target(), OPERATION))
            .ok_or("a record")?
            .reserved
            .reservation
            .predecessor_head_digest = hash(0xee);
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::StaleFrontier)
        );
        Ok(())
    })
}

#[test]
fn a_pass_reserved_under_another_generation_is_stale() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let record = domain
            .pass_records
            .get_mut(&(target(), OPERATION))
            .ok_or("a record")?;
        let key = record.reserved.reservation.pass_key;
        record.reserved.reservation.pass_key =
            CommunityPassKeyV1::new(target(), [9; 16], key.ordinal())?;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::StaleGeneration)
        );
        Ok(())
    })
}

#[test]
fn a_due_member_without_a_supplied_step_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(&steps[..1]);
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_prepared_invocation_the_reserve_did_not_bind_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        members[0].prepared.invocation_id = [0x77; 16];
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_pass_with_no_due_members_has_no_rule_bundle() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        domain
            .pass_records
            .get_mut(&(target(), OPERATION))
            .ok_or("a record")?
            .reserved
            .members
            .clear();
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_retained_member_that_is_not_in_the_selected_head_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let node = node(49)?;
        let retained = [CommunitySealRetainedV1 {
            member_binding_digest: hash(0xaa),
            revision_node: &node,
            revision: &[],
        }];
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &retained))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_retained_member_is_ranked_and_rooted_from_the_selected_head() -> TestResult {
    finishing(|case, _, _| {
        let read = case.domain.world.domain.pass_read(target())?;
        let node = node(49)?;
        for rank in 0..2 {
            let retained = [CommunitySealRetainedV1 {
                member_binding_digest: read.heads[rank].member_binding_digest,
                revision_node: &node,
                revision: &[],
            }];
            let members = retained_of(&read, &retained)?;
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].roster_index, rank);
            assert!(members[0].head == read.heads[rank]);
            assert!(members[0].root == node.reference());
        }
        Ok(())
    })
}

#[test]
fn the_candidate_builders_refusals_are_returned() -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        members[0].trace_horizon_micros = 0;
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

static ITEMS: [[CommunityAnnotationCandidateV1<'static>; 1]; 2] = [
    [CommunityAnnotationCandidateV1 {
        guest_index: 0,
        claim_bytes: b"first",
        inputs: &[],
    }],
    [CommunityAnnotationCandidateV1 {
        guest_index: 3,
        claim_bytes: b"second claim",
        inputs: &[],
    }],
];

#[test]
fn members_in_due_order_are_ranked_by_binding_digest() -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        for member in &mut members {
            member.omissions = omissions_at(member.roster_index);
            member.annotations = &ITEMS[member.roster_index];
        }
        let domain = &case.domain.world.domain;
        let finish = domain
            .assemble_finish(&supplied(parts, &members, &[]))
            .map_err(|e| format!("DIAG assemble: {e:?}"))?;
        let digests = member_digests(domain)?;
        let mut ranked = digests.clone();
        ranked.sort();
        assert_ne!(digests, ranked);
        let held: Vec<Hash> = domain
            .pass_record(target(), OPERATION)
            .ok_or("a record")?
            .reserved
            .members
            .iter()
            .map(|member| member.cmb1_digest)
            .collect();
        assert_eq!(held, digests);
        let contexts: Vec<Hash> = finish
            .candidate()
            .annotation_contexts()
            .iter()
            .map(|context| context.member_binding_digest)
            .collect();
        assert_eq!(contexts, ranked);
        let input = finish.seal_input();
        let invoked: Vec<Hash> = input
            .invocations
            .iter()
            .map(|invocation| invocation.context.member_binding_digest)
            .collect();
        assert_eq!(invoked, ranked);
        let indices: Vec<usize> = finish
            .candidate()
            .member_progress()
            .map(|(index, _)| index)
            .collect();
        assert_eq!(indices, vec![0, 1]);
        for (rank, (digest, revision, cursor)) in progress_rows(&finish)
            .map_err(|e| format!("DIAG rows: {e:?}"))?
            .into_iter()
            .enumerate()
        {
            let at = digests
                .iter()
                .position(|held| *held == digest)
                .ok_or("a member")?;
            assert_eq!(digest, ranked[rank]);
            assert_eq!(cursor, [5, 6][at]);
            assert!(revision_record(&finish, revision)?.children().contains(
                &CommunityRecordKeyV1 {
                    magic: *b"CSR1",
                    logical_digest: hash([0x50, 0x51][at]),
                }
            ));
            assert!(revision_record(&finish, revision)?.children().contains(
                &CommunityRecordKeyV1 {
                    magic: *b"CSC1",
                    logical_digest: state_digest_of(at)
                        .map_err(|e| format!("DIAG state_digest: {e:?}"))?,
                }
            ));
            assert!(input.invocations[rank].omissions == omissions_at(at));
            let items = &input.invocations[rank].items;
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].guest_index, ITEMS[at][0].guest_index);
            assert_eq!(items[0].claim_bytes, ITEMS[at][0].claim_bytes);
            let step = input.invocations[rank].context.step;
            let node = finish
                .candidate()
                .records()
                .find(|record| {
                    record.magic() == *b"CPN1" && record.logical_digest() == step.node_digest
                })
                .ok_or("a step node")?;
            assert_eq!(node.height(), INPUT_HEIGHTS[at] + 1);
            let named = node_of(domain.store_incarnation(), 60 + u32::try_from(at)?)
                .map_err(|e| format!("DIAG named: {e:?}"))?
                .reference()
                .node_digest;
            assert!(node.children().contains(&CommunityRecordKeyV1 {
                magic: *b"CPN1",
                logical_digest: named,
            }));
        }
        Ok(())
    })
}

#[test]
fn the_graph_roots_are_the_sorted_new_revisions() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let mut expected = Vec::new();
        for (_, revision, _) in progress_rows(&finish)? {
            match revision_record(&finish, revision)?.producer() {
                CommunityRecordProducerV1::Node(node) => expected.push(node),
                CommunityRecordProducerV1::Request => return Err("a node producer".into()),
            }
        }
        expected.sort_unstable();
        assert!(finish.candidate().graph_roots() == expected);
        Ok(())
    })
}

#[test]
fn a_retained_member_is_a_graph_root_and_passes_through_the_seal_input() -> TestResult {
    finishing(|case, parts, steps| {
        let domain = &mut case.domain.world.domain;
        let digests = member_digests(domain)?;
        let mut ranked = digests.clone();
        ranked.sort();
        let kept = ranked[1];
        domain
            .pass_records
            .get_mut(&(target(), OPERATION))
            .ok_or("a record")?
            .reserved
            .members
            .retain(|member| member.cmb1_digest != kept);
        let at = digests
            .iter()
            .position(|digest| *digest == kept)
            .ok_or("a member")?;
        let all = parts.members(steps);
        let members: Vec<_> = all
            .into_iter()
            .filter(|member| member.roster_index != at)
            .collect();
        let node =
            node_by(domain.store_incarnation(), 1, 0).map_err(|e| format!("DIAG node: {e:?}"))?;
        let retained = [CommunitySealRetainedV1 {
            member_binding_digest: kept,
            revision_node: &node,
            revision: &[],
        }];
        let required = [node.reference()];
        let sup = CommunityFinishSuppliedV1 {
            required_nodes: &required,
            ..supplied(parts, &members, &retained)
        };
        let finish = domain
            .assemble_finish(&sup)
            .map_err(|e| format!("DIAG assemble: {e:?}"))?;
        let roots = finish.candidate().graph_roots();
        assert_eq!(roots.len(), 2);
        let rows = progress_rows(&finish).map_err(|e| format!("DIAG rows: {e:?}"))?;
        assert_eq!(rows.len(), 1);
        let new_revision = match revision_record(&finish, rows[0].1)?.producer() {
            CommunityRecordProducerV1::Node(revision) => revision,
            CommunityRecordProducerV1::Request => return Err("a node producer".into()),
        };
        assert_eq!(rows[0].0, ranked[0]);
        assert!(node.reference() < new_revision);
        assert!(roots == [node.reference(), new_revision]);
        let input = finish.seal_input();
        assert_eq!(input.retained.len(), 1);
        assert_eq!(input.retained[0].member_binding_digest, kept);
        assert!(input.retained[0].revision_node.reference() == node.reference());
        assert_eq!(input.invocations.len(), 1);
        Ok(())
    })
}

#[test]
fn the_evidence_is_the_reserves_with_the_first_due_members_rule_bundle() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let sup = supplied(parts, &members, &[]);
        let domain = &case.domain.world.domain;
        let record = domain
            .pass_record(sup.timeline, sup.reservation_operation_id)
            .ok_or("a record")?;
        let reserved = &record.reserved;
        let mut other = members[1].prepared;
        other.execution_profile_digest = [0x99; 32];
        let first = CommunityPreparedInvocationV1::new(members[0].prepared)?;
        let second = CommunityPreparedInvocationV1::new(other)?;
        let evidence = evidence_of(reserved, &sup, &[first, second])?;
        assert_eq!(evidence.scope_binding_digest, reserved.csb1_digest);
        assert_eq!(evidence.provenance_digest, reserved.cpv1_digest);
        assert_eq!(evidence.authorization_digest, sup.authorization_digest);
        assert_eq!(
            evidence.rule_bundle_digest,
            Hash::from_bytes(members[0].prepared.execution_profile_digest)
        );
        assert_ne!(evidence.rule_bundle_digest, Hash::from_bytes([0x99; 32]));
        assert_eq!(
            evidence.execution_horizon_micros,
            reserved.generation_horizon_micros
        );
        assert_eq!(
            evidence.recording_horizon_micros,
            sup.recording_horizon_micros
        );
        Ok(())
    })
}

#[test]
fn a_due_member_that_is_not_in_the_selected_head_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        domain
            .pass_records
            .get_mut(&(target(), OPERATION))
            .ok_or("a record")?
            .reserved
            .members[0]
            .cmb1_digest = hash(0xcc);
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_step_for_no_due_member_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        let mut extra = members[0];
        extra.roster_index = 7;
        members.push(extra);
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_second_step_for_one_due_member_is_refused() -> TestResult {
    finishing(|case, parts, steps| {
        let mut members = parts.members(steps);
        members.push(members[0]);
        let domain = &case.domain.world.domain;
        assert_eq!(
            domain
                .assemble_finish(&supplied(parts, &members, &[]))
                .err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

fn put(out: &mut String, args: std::fmt::Arguments<'_>) {
    out.write_fmt(args).unwrap_or_default();
}

#[test]
fn diag_seal_acceptance() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &mut case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let input = finish.seal_input();
        let record = domain.pass_record(target(), OPERATION).ok_or("a record")?;
        let reserved = &record.reserved;
        let mut sorted: Vec<Hash> = reserved.members.iter().map(|m| m.cmb1_digest).collect();
        sorted.sort_unstable();
        let steps_list: Vec<Hash> = input.candidate.invocation_step_digests.iter().collect();
        let mut out = format!(
            "quote={:?} adds=({},{},{}) mat={:?} trace_h={:?} outcome_h={} gen_h={}",
            reserved.quote_maxima,
            input.candidate.additions.nodes,
            input.candidate.additions.edges,
            input.candidate.additions.encoded_record_bytes,
            record
                .materialization
                .map(|m| (m.nodes, m.edges, m.encoded_record_bytes)),
            reserved.trace_cohorts.map(|t| t.horizon_micros),
            reserved.outcome_horizon_micros,
            reserved.generation_horizon_micros,
        );
        for (at, invocation) in input.invocations.iter().enumerate() {
            let c = &invocation.context;
            let position = sorted.iter().position(|d| *d == c.member_binding_digest);
            put(
                &mut out,
                format_args!(
                    " | inv{at}: pass={} prod={} h={} inc={} sprod={} pos={:?} named={}",
                    c.pass_key == reserved.reservation.pass_key,
                    c.producer_ordinal == reserved.reservation.native_producer_ordinal,
                    c.evidence_not_after_micros,
                    c.step.store_incarnation == domain.store_incarnation(),
                    c.step.producer_ordinal == reserved.reservation.native_producer_ordinal,
                    position,
                    position
                        .and_then(|p| steps_list.get(p))
                        .is_some_and(|s| *s == c.invocation_step_digest),
                ),
            );
        }
        put(
            &mut out,
            format_args!(
                " | roots={} members={}",
                input.graph_roots.len(),
                reserved.members.len()
            ),
        );
        let mut empty = finish.seal_input();
        empty.invocations.clear();
        put(
            &mut out,
            format_args!(
                " | empty_plan_ok={}",
                domain.plan_annotations(&empty).is_ok()
            ),
        );
        let plan = domain.plan_annotations(&input);
        put(&mut out, format_args!(" | plan_ok={}", plan.is_ok()));
        if let Ok(plan) = plan {
            put(
                &mut out,
                format_args!(
                    " | stage={:?}",
                    domain.stage_seal(&input, hash(0x63), &plan).err()
                ),
            );
        }
        Err(out.into())
    })
}

static ONE: [u64; 1] = [1];

#[test]
fn diag_assemble_variants() -> TestResult {
    finishing(|case, parts, steps| {
        let domain = &case.domain.world.domain;
        let base = parts.members(steps);
        let run = |members: &[CommunityFinishMemberSuppliedV1<'_>],
                   edit: &dyn Fn(&mut CommunityFinishSuppliedV1<'_>)| {
            let mut sup = supplied(parts, members, &[]);
            edit(&mut sup);
            format!("{:?}", domain.assemble_finish(&sup).err())
        };
        let mut out = String::new();
        put(&mut out, format_args!("A={}", run(&base, &|_| {})));
        put(
            &mut out,
            format_args!(
                " B={}",
                run(&base, &|s| s.host.event_logical_head = Seq::from_u64(100))
            ),
        );
        put(
            &mut out,
            format_args!(" C={}", run(&base, &|s| s.new_keys = 0)),
        );
        let mut ones = parts.members(steps);
        for member in &mut ones {
            member.input_heights = &ONE;
        }
        put(&mut out, format_args!(" D={}", run(&ones, &|_| {})));
        let mut preds = parts.members(steps);
        for member in &mut preds {
            member.predecessor_revision_height = 10;
        }
        put(&mut out, format_args!(" E={}", run(&preds, &|_| {})));
        let mut traced = parts.members(steps);
        for member in &mut traced {
            member.trace_horizon_micros -= 1;
        }
        put(&mut out, format_args!(" F={}", run(&traced, &|_| {})));
        put(
            &mut out,
            format_args!(
                " G={}",
                run(&ones, &|s| {
                    s.host.event_logical_head = Seq::from_u64(100);
                    s.new_keys = 0;
                })
            ),
        );
        Err(out.into())
    })
}
