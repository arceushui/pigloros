//! The Finish-side assembler over a real Reserved pass.

use pos_core::community_lifecycle::{
    CommunityAnnotationOmissionsV1, CommunityCarriedEventsV1, CommunityContentReferenceV1,
    CommunityInputIndexV1, CommunityLifecycleErrorV1 as Error, CommunityMaterializationReferenceV1,
    CommunityMemberBindingV1, CommunityNativeNodeInputV1, CommunityNativeNodeKindV1,
    CommunityNativeNodeV1, CommunityPassKeyV1, CommunityPreparedInvocationV1,
    CommunityProgressReferenceV1, CommunitySourceClosureInputV1, CommunitySourceClosureV1,
    CommunityTypedInputRefV1, CommunityTypedInputRefsV1, MeteringV1,
};
use pos_core::{ErasureArtifactClassV1, Hash, ImplementationKeyV1, RecordedDependencyClassV1, Seq};
use zeroize::Zeroizing;

use super::super::tests::{drive_reused, member_digests, members_of, Scene, REQUEST};
use super::super::view::schema_of;
use super::{evidence_of, retained_of, CommunityFinishMemberSuppliedV1, CommunityFinishSuppliedV1};
use crate::community::pass_candidate::CommunityCandidateRecordV1;
use crate::community::pass_publish::tests::{Case, OPERATION};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::{
    CommunityFixtureWorkerV1, CommunityPassHostV1, CommunityPassMemberSuppliedV1,
    CommunityPassProgressV1, CommunityPassRunOutcomeV1, CommunityPassWorkerOutputV1,
    CommunitySealRetainedV1, MemoryCommunityDomainV1,
};
use crate::community_initialization_fixture::{hash, target, Fallible, Roster, HORIZON, SCHEMA};

type TestResult = Fallible<()>;
type Schema = pos_core::community_lifecycle::CommunityMetadataSchemaV1;

/// What the borrowed supplied members point into.
pub(in crate::community) struct Parts<'a> {
    bindings: Vec<CommunityMemberBindingV1<'a>>,
    closures: Vec<CommunitySourceClosureV1<'static>>,
    outputs: Vec<CommunityPassWorkerOutputV1>,
    outcome_horizon: u64,
}

fn closures_of(generation: [u8; 16]) -> Fallible<Vec<CommunitySourceClosureV1<'static>>> {
    let none: &'static [CommunityTypedInputRefV1<'static>] = &[];
    (0_u8..2)
        .map(|at| {
            Ok(CommunitySourceClosureV1::new(
                CommunitySourceClosureInputV1 {
                    timeline: target(),
                    generation,
                    inputs: CommunityTypedInputRefsV1::from_references(none),
                    source_scope_union_digest: hash(0x36 + at),
                },
            )?)
        })
        .collect()
}

fn output() -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: SCHEMA,
        state: Zeroizing::new(vec![7; 8]),
        validated_output_digest: hash(41),
        metering: MeteringV1 {
            startup_fuel: 1,
            call_fuel: 2,
            memory_bytes: 3,
            host_calls: 4,
        },
        validated_annotation_count: 0,
    }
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

const fn progress() -> CommunityPassProgressV1<'static> {
    CommunityPassProgressV1 {
        forwarded_cursor: Seq::from_u64(5),
        carried_events: CommunityCarriedEventsV1::from_events(&[]),
        step_chain: CommunityProgressReferenceV1::None,
        history_input: CommunityProgressReferenceV1::None,
    }
}

impl<'a> Parts<'a> {
    pub(in crate::community) fn members(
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
                input_heights: &[],
                predecessor_revision_digest: hash(0x50),
                predecessor_revision_height: 1,
                output: &self.outputs[step.roster_index],
                progress: progress(),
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

pub(in crate::community) fn supplied<'a>(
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
        new_keys: 0,
        required_nodes: &[],
        event_draft_materialization: materialization(),
    }
}

/// Reserve a pass of both members and hand its supplied facts to `check`.
pub(in crate::community) fn finishing(
    check: impl FnOnce(&mut Case<'_>, &Parts<'_>, &[CommunityPassMemberSuppliedV1<'_>]) -> TestResult,
) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    reserved(&roster, &mut case, check)
}

/// The fixture roster is in stable-entry order, which is not the digest
/// order the Seal expects the due members in: put the record's members in
/// digest order.
fn due_in_digest_order(case: &mut Case<'_>) -> TestResult {
    case.domain
        .world
        .domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("a record")?
        .reserved
        .members
        .sort_by_key(|member| member.cmb1_digest);
    Ok(())
}

fn reserved(
    roster: &Roster,
    case: &mut Case<'_>,
    check: impl FnOnce(&mut Case<'_>, &Parts<'_>, &[CommunityPassMemberSuppliedV1<'_>]) -> TestResult,
) -> TestResult {
    case.install(HORIZON, HORIZON);
    let generation = case.domain.world.domain.pass_read(target())?.generation;
    let closures = closures_of(generation)?;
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
    due_in_digest_order(case)?;
    let domain = &case.domain.world.domain;
    let digests = member_digests(domain)?;
    let bytes = binding_bytes(domain, generation)?;
    let parts = Parts {
        bindings: bindings_of(&bytes, &roster.implementation, &digests)?,
        closures,
        outputs: vec![output(), output()],
        outcome_horizon: domain
            .pass_reservation(target(), OPERATION)
            .ok_or("a reservation")?
            .evidence_not_after_micros,
    };
    let steps = members_of(&digests, &scene)?;
    check(case, &parts, &steps)
}

fn node(ordinal: u32) -> Fallible<CommunityNativeNodeV1<'static>> {
    Ok(CommunityNativeNodeV1::new(CommunityNativeNodeInputV1 {
        store_incarnation: [0x5a; 16],
        timeline: target(),
        generation: [2; 16],
        producer_ordinal: 9,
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
        let prior = domain.pass_read(target())?.graph_counts;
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
        assert_eq!(input.candidate.graph_counts.keys, prior.keys);
        assert!(input.candidate.graph_counts.registrations > prior.registrations);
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

#[test]
fn members_are_ranked_by_binding_digest_not_by_roster_position() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let digests = member_digests(domain)?;
        let mut ranked = digests.clone();
        ranked.sort();
        assert_ne!(digests, ranked);
        let contexts: Vec<Hash> = finish
            .candidate()
            .annotation_contexts()
            .iter()
            .map(|context| context.member_binding_digest)
            .collect();
        assert_eq!(contexts, ranked);
        let invoked: Vec<Hash> = finish
            .seal_input()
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
        Ok(())
    })
}

#[test]
fn the_graph_roots_are_the_sorted_new_revisions() -> TestResult {
    finishing(|case, parts, steps| {
        let members = parts.members(steps);
        let domain = &case.domain.world.domain;
        let finish = domain.assemble_finish(&supplied(parts, &members, &[]))?;
        let roots = finish.candidate().graph_roots();
        let nodes: Vec<Hash> = finish
            .candidate()
            .records()
            .filter(|record| record.magic() == *b"CPN1")
            .map(CommunityCandidateRecordV1::logical_digest)
            .collect();
        assert_eq!(roots.len(), 2);
        assert!(roots[0] < roots[1]);
        assert!(roots.iter().all(|root| nodes.contains(&root.node_digest)));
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
