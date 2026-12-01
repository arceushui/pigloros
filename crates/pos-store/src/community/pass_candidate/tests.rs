//! The pass candidate: node layout, record shapes, child lists, counts and
//! the trusted digests Seal takes.

use pos_core::community_lifecycle::{
    ArtifactRefV1, CommunityAnnotationOmissionsV1, CommunityCarriedEventsV1,
    CommunityGraphCountsV1, CommunityGraphRootV1, CommunityInputIndexV1,
    CommunityInvocationEvidenceV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationReferenceV1, CommunityMemberBindingInputV1, CommunityMemberBindingV1,
    CommunityMemberHeadV1, CommunityMemberProgressV1, CommunityNativeNodeKindV1 as NodeKind,
    CommunityNativeNodeReferenceV1 as Reference, CommunityNativeNodeV1, CommunityPassFrontierV1,
    CommunityPassKeyV1, CommunityPreparedInvocationInputV1, CommunityPreparedInvocationV1,
    CommunityProgressReferenceV1, CommunityProtectionSizesV1, CommunityReplayMemberBindingV1,
    CommunityReplayMemberV1, CommunityReplayRecordingInputV1, CommunityReplayRecordingV1,
    CommunityReservationInputV1, CommunitySelectedHeadV1, CommunitySourceClosureInputV1,
    CommunitySourceClosureV1, CommunityStateRevisionV1, CommunityTypedInputRefV1 as Typed,
    CommunityTypedInputRefsV1, MeteringV1, TimelinePositionV1,
};
use pos_core::{ErasureArtifactClassV1, Hash, ImplementationKeyV1, Seq, TimelineId};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T: TimelineId = TimelineId::from_ulid(Ulid::from_bytes([1; 16]));
const G: [u8; 16] = [2; 16];
const INCARNATION: [u8; 16] = [3; 16];
const PRODUCER: u64 = 9;
const HORIZON: u64 = u64::MAX / 2;
const RECORDING_HORIZON: u64 = u64::MAX / 3;
const SIMULATION: u64 = 1_000;
const PRIOR_DEPTH: u64 = 4;
const PREDECESSOR_HEIGHT: u64 = 4;

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn indexed(index: usize) -> Hash {
    let mut bytes = [9; 32];
    bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
    Hash::from_bytes(bytes)
}

fn native(ordinal: u8) -> Reference {
    Reference {
        store_incarnation: INCARNATION,
        producer_ordinal: 1,
        node_ordinal: u32::from(ordinal),
        node_digest: hash(0x40 + ordinal),
    }
}

/// `natives` mode-0 refs and `artifacts` mode-2 refs, in canonical order.
fn refs(natives: u8, artifacts: usize) -> Vec<Typed<'static>> {
    (0..natives)
        .map(|ordinal| Typed::Native(native(ordinal)))
        .chain((0..artifacts).map(|index| Typed::Artifact {
            owner_reference: hash(10),
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            artifact_digest: indexed(index),
            registration_address: hash(11),
            source_scope_binding_digest: hash(12),
        }))
        .collect()
}

/// One invoked member: its roster index and its input counts.
#[derive(Clone, Copy)]
struct Shape {
    roster_index: usize,
    natives: u8,
    artifacts: usize,
}

const fn shape(roster_index: usize, natives: u8, artifacts: usize) -> Shape {
    Shape {
        roster_index,
        natives,
        artifacts,
    }
}

fn reference(index: u32) -> ArtifactRefV1 {
    ArtifactRefV1 {
        schema_id: index,
        byte_length: 40,
        digest: [7; 32],
    }
}

fn prepared_input(
    member: Hash,
    closure: Hash,
    payload: &[u8],
    simulation_time: u64,
) -> CommunityPreparedInvocationInputV1<'_> {
    CommunityPreparedInvocationInputV1 {
        member_binding_digest: member,
        invocation_id: [8; 16],
        timeline_position: TimelinePositionV1 {
            timeline_id: T.inner().to_bytes(),
            seq: 300,
            tick: 7,
            scheduler_position: 2,
        },
        output_base_ordinal: 2,
        principal_ref: reference(0x4341_0003),
        authorization_ref: reference(0x4341_0002),
        observation_snapshot_ref: reference(9),
        observation_bytes: payload,
        prior_state_schema_digest: *hash(5).as_bytes(),
        prior_state_bytes: &payload[..payload.len() / 2],
        execution_profile_digest: [13; 32],
        trust_policy_snapshot_digest: [14; 32],
        deterministic_budget_id: "budget-a",
        deterministic_random_domain: [15; 32],
        provenance_root: *closure.as_bytes(),
        simulation_time,
        watchdog_epochs: 3,
    }
}

fn output(state: u8) -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: hash(5),
        state: Zeroizing::new(vec![state; 64]),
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

fn reservation() -> Result<CommunityReservationInputV1, Error> {
    Ok(CommunityReservationInputV1 {
        pass_key: CommunityPassKeyV1::new(T, G, 5)?,
        request_digest: hash(60),
        native_producer_ordinal: PRODUCER,
        predecessor_head_digest: hash(61),
        roster_digest: hash(62),
        prepared_input_set_digest: hash(63),
        profile_digest: hash(64),
        evidence_not_after_micros: HORIZON,
    })
}

/// The retained members of the roster and the prior required nodes.
struct Retained {
    members: Vec<CommunityRetainedMemberV1>,
    required: Vec<Reference>,
}

fn retained(indices: &[u8]) -> Retained {
    let members = indices
        .iter()
        .map(|index| CommunityRetainedMemberV1 {
            roster_index: usize::from(*index),
            head: CommunityMemberHeadV1 {
                member_binding_digest: hash(0x80 + *index),
                member_progress_digest: hash(0x90 + *index),
            },
            root: native(100 + *index),
        })
        .collect::<Vec<_>>();
    let required = vec![native(100), native(2), native(101)];
    Retained { members, required }
}

const fn evidence() -> CommunityPassEvidenceV1 {
    CommunityPassEvidenceV1 {
        scope_binding_digest: hash(70),
        authorization_digest: hash(71),
        provenance_digest: hash(72),
        rule_bundle_digest: hash(73),
        execution_horizon_micros: HORIZON,
        recording_horizon_micros: RECORDING_HORIZON,
    }
}

const fn prior_counts() -> CommunityGraphCountsV1 {
    CommunityGraphCountsV1 {
        registrations: 20,
        edges: 30,
        keys: 3,
        maximum_depth: PRIOR_DEPTH,
        registration_bytes: 4_000,
        artifact_bytes: 90_000,
    }
}

/// What a test may change before it builds.
#[derive(Clone, Copy)]
struct Tweak {
    simulation_time: u64,
    heights_missing: bool,
    foreign_class: bool,
    wrong_closure: bool,
    predecessor: Hash,
    schema: Hash,
}

const fn normal() -> Tweak {
    Tweak {
        simulation_time: SIMULATION,
        heights_missing: false,
        foreign_class: false,
        wrong_closure: false,
        predecessor: hash(0x50),
        schema: hash(5),
    }
}

/// The data the borrowed fixture records point into.
struct Owned {
    key: ImplementationKeyV1,
    entries: Vec<String>,
    payload: Vec<u8>,
    inputs: Vec<Vec<Typed<'static>>>,
    heights: Vec<Vec<u64>>,
    outputs: Vec<CommunityPassWorkerOutputV1>,
}

fn owned(shapes: &[Shape], tweak: Tweak) -> Result<Owned, Box<dyn std::error::Error>> {
    let mut inputs: Vec<Vec<Typed<'static>>> = shapes
        .iter()
        .map(|shape| refs(shape.natives, shape.artifacts))
        .collect();
    if tweak.foreign_class {
        inputs[0] = vec![Typed::Artifact {
            owner_reference: hash(10),
            artifact_class: ErasureArtifactClassV1::CausalTrace,
            artifact_digest: indexed(0),
            registration_address: hash(11),
            source_scope_binding_digest: hash(12),
        }];
    }
    let heights: Vec<Vec<u64>> = inputs
        .iter()
        .map(|list| {
            let length = list.len() - usize::from(tweak.heights_missing);
            (0..length).map(|at| 1 + (at as u64 % 5)).collect()
        })
        .collect();
    let outputs: Vec<CommunityPassWorkerOutputV1> = (7_u8..)
        .take(shapes.len())
        .map(|state| {
            let mut made = output(state);
            made.state_schema_digest = tweak.schema;
            made
        })
        .collect();
    Ok(Owned {
        key: ImplementationKeyV1::new("plugin-a".into(), "host-v1".into(), hash(4))?,
        entries: shapes
            .iter()
            .map(|shape| format!("entry-{:02}", shape.roster_index))
            .collect(),
        payload: vec![6_u8; 300],
        inputs,
        heights,
        outputs,
    })
}

fn bindings(owned: &Owned) -> Result<Vec<CommunityMemberBindingV1<'_>>, Error> {
    owned
        .entries
        .iter()
        .map(|entry| {
            CommunityMemberBindingV1::new(CommunityMemberBindingInputV1 {
                stable_entry: entry,
                implementation: &owned.key,
                pmf1_digest: hash(20),
                state_schema_digest: hash(5),
                negotiated_tuple_digest: hash(21),
                initial_state_content_digest: hash(22),
                protected_owner_binding_digest: hash(23),
            })
        })
        .collect()
}

fn closures(owned: &Owned) -> Result<Vec<CommunitySourceClosureV1<'_>>, Error> {
    owned
        .inputs
        .iter()
        .map(|list| {
            CommunitySourceClosureV1::new(CommunitySourceClosureInputV1 {
                timeline: T,
                generation: G,
                inputs: CommunityTypedInputRefsV1::from_references(list),
                source_scope_union_digest: hash(36),
            })
        })
        .collect()
}

fn prepared<'a>(
    owned: &'a Owned,
    bindings: &[CommunityMemberBindingV1<'_>],
    closures: &[CommunitySourceClosureV1<'_>],
    tweak: Tweak,
) -> Result<Vec<CommunityPreparedInvocationV1<'a>>, Error> {
    bindings
        .iter()
        .zip(closures)
        .map(|(binding, closure)| {
            let closure_digest = if tweak.wrong_closure {
                hash(0x77)
            } else {
                closure.digest()
            };
            CommunityPreparedInvocationV1::new(prepared_input(
                binding.digest(),
                closure_digest,
                &owned.payload,
                SIMULATION,
            ))
        })
        .collect()
}

/// Builds the fixture for `shapes` and `kept` roster members and hands the
/// candidate input to `test`.
fn with_input<R>(
    shapes: &[Shape],
    kept: &[u8],
    tweak: Tweak,
    test: impl FnOnce(&CommunityPassCandidateInputV1<'_>) -> Result<R, Box<dyn std::error::Error>>,
) -> Result<R, Box<dyn std::error::Error>> {
    let owned = owned(shapes, tweak)?;
    let bindings = bindings(&owned)?;
    let closures = closures(&owned)?;
    let prepared = prepared(&owned, &bindings, &closures, tweak)?;
    let members: Vec<CommunityPassMemberInputV1<'_>> = shapes
        .iter()
        .enumerate()
        .map(|(at, shape)| CommunityPassMemberInputV1 {
            roster_index: shape.roster_index,
            binding: &bindings[at],
            prepared: &prepared[at],
            closure: &closures[at],
            input_heights: &owned.heights[at],
            predecessor_revision_digest: tweak.predecessor,
            predecessor_revision_height: PREDECESSOR_HEIGHT,
            output: &owned.outputs[at],
            progress: CommunityPassProgressV1 {
                forwarded_cursor: Seq::ZERO,
                carried_events: CommunityCarriedEventsV1::from_events(&[]),
                step_chain: CommunityProgressReferenceV1::None,
                history_input: CommunityProgressReferenceV1::None,
            },
            trace_horizon_micros: HORIZON,
        })
        .collect();
    let kept_members = retained(kept);
    let input = CommunityPassCandidateInputV1 {
        store_incarnation: INCARNATION,
        reservation: reservation()?,
        roster_size: shapes.len() + kept.len(),
        members: &members,
        retained: &kept_members.members,
        evidence: evidence(),
        host: CommunityPassHostV1 {
            tick: 7,
            simulation_time: tweak.simulation_time,
            event_logical_head: Seq::ZERO,
        },
        prior: CommunityPassPriorV1 {
            graph_counts: prior_counts(),
            new_keys: 2,
            required_nodes: &kept_members.required,
        },
        event_draft_materialization: materialization(),
    };
    test(&input)
}

fn build_error(
    shapes: &[Shape],
    kept: &[u8],
    tweak: Tweak,
) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    with_input(shapes, kept, tweak, |input| {
        Ok(CommunityPassCandidateV1::build(input).err())
    })
}

fn decode(record: &CommunityCandidateRecordV1) -> Result<Reference, Error> {
    CommunityNativeNodeV1::from_canonical_cbor(record.bytes()).map(|node| node.reference())
}

fn ordinal_of(record: &CommunityCandidateRecordV1) -> Result<u32, Error> {
    CommunityNativeNodeV1::from_canonical_cbor(record.bytes())
        .map(|node| node.as_input().node_ordinal)
}

fn key_of(magic: [u8; 4], logical_digest: Hash) -> CommunityRecordKeyV1 {
    CommunityRecordKeyV1 {
        magic,
        logical_digest,
    }
}

#[test]
fn the_node_ordinal_is_32_per_member_plus_the_slot() -> TestResult {
    for roster in 0..COMMUNITY_MAXIMUM_ROSTER_V1 {
        let at = |slot| community_pass_node_ordinal_v1(roster, slot);
        let expected = |offset: usize| u32::try_from(roster * 32 + offset);
        for group in 0..16 {
            assert_eq!(
                at(CommunityPassNodeSlotV1::InputIndex(group))?,
                expected(group)?
            );
        }
        assert_eq!(at(CommunityPassNodeSlotV1::InvocationStep)?, expected(16)?);
        assert_eq!(at(CommunityPassNodeSlotV1::StateRevision)?, expected(17)?);
        assert_eq!(at(CommunityPassNodeSlotV1::Measurement)?, expected(18)?);
        assert_eq!(at(CommunityPassNodeSlotV1::Annotation)?, expected(19)?);
    }
    Ok(())
}

#[test]
fn a_roster_index_or_group_out_of_range_is_refused() {
    assert_eq!(
        community_pass_node_ordinal_v1(
            COMMUNITY_MAXIMUM_ROSTER_V1,
            CommunityPassNodeSlotV1::InvocationStep
        ),
        Err(Error::InvalidBinding)
    );
    assert_eq!(
        community_pass_node_ordinal_v1(0, CommunityPassNodeSlotV1::InputIndex(16)),
        Err(Error::InvalidBinding)
    );
}

#[test]
fn an_ungrouped_member_has_the_children_the_extractor_derives() -> TestResult {
    with_input(&[shape(1, 1, 2)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let magics: Vec<[u8; 4]> = records.iter().map(|record| record.magic()).collect();
        assert_eq!(
            magics,
            [
                *b"CPI1", *b"CSC1", *b"CSR1", *b"CPN1", *b"CPN1", *b"CIV1", *b"CPN1", *b"CEB1",
                *b"CED1"
            ]
        );
        let (instruction, content, lineage) = (records[0], records[1], records[2]);
        let (step, revision, evidence, measurement) =
            (records[3], records[4], records[5], records[6]);
        let (fragment, manifest) = (records[7], records[8]);
        let prepared = input.members[0].prepared.digest();
        assert_eq!(instruction.children(), [key_of(*b"CIN1", prepared)]);
        assert!(content.children().is_empty());
        assert_eq!(
            lineage.children(),
            [
                content.key(),
                instruction.key(),
                key_of(*b"CSR1", input.members[0].predecessor_revision_digest)
            ]
        );
        assert_eq!(
            step.children(),
            [
                instruction.key(),
                key_of(*b"CPN1", native(0).node_digest),
                key_of(*b"CES1", indexed(0)),
                key_of(*b"CES1", indexed(1)),
            ]
        );
        assert_eq!(
            revision.children(),
            [lineage.key(), content.key(), step.key()]
        );
        assert!(evidence.children().is_empty());
        assert_eq!(measurement.children(), [evidence.key(), step.key()]);
        assert!(fragment.children().is_empty());
        assert_eq!(manifest.children(), [fragment.key()]);
        Ok(())
    })
}

#[test]
fn each_record_has_its_protection_kind_producer_and_closure_membership() -> TestResult {
    with_input(&[shape(1, 1, 0)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let node = |at: usize| decode(records[at]);
        let kinds: Vec<Kind> = records.iter().map(|record| record.kind()).collect();
        assert!(
            kinds
                == [
                    Kind::ExecutionProvenance,
                    Kind::StateContent,
                    Kind::StateRevisionOrHead,
                    Kind::ExecutionProvenance,
                    Kind::ExecutionProvenance,
                    Kind::ReplayReceiptOrRoot,
                    Kind::ExecutionProvenance,
                    Kind::BoundedRecordBundle,
                    Kind::BoundedRecordBundle,
                ]
        );
        let producers = [
            CommunityRecordProducerV1::Node(node(3)?),
            CommunityRecordProducerV1::Node(node(4)?),
            CommunityRecordProducerV1::Node(node(4)?),
            CommunityRecordProducerV1::Request,
            CommunityRecordProducerV1::Request,
            CommunityRecordProducerV1::Node(node(6)?),
            CommunityRecordProducerV1::Request,
            CommunityRecordProducerV1::Request,
            CommunityRecordProducerV1::Request,
        ];
        assert!(records
            .iter()
            .zip(producers)
            .all(|(record, producer)| record.producer() == producer));
        let in_graph: Vec<bool> = records.iter().map(|record| record.in_graph()).collect();
        assert_eq!(
            in_graph,
            [true, true, true, true, true, false, false, false, false]
        );
        Ok(())
    })
}

#[test]
fn the_nodes_sit_at_the_slots_of_their_roster_index() -> TestResult {
    with_input(&[shape(1, 1, 0), shape(2, 0, 1)], &[0], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let ordinals = [3, 4, 6, 10, 11, 13]
            .into_iter()
            .map(|at| ordinal_of(records[at]))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(ordinals, [48, 49, 50, 80, 81, 82]);
        let contexts = candidate.annotation_contexts();
        assert_eq!(
            contexts
                .iter()
                .map(|context| context.node_ordinal)
                .collect::<Vec<_>>(),
            [51, 83]
        );
        assert!(contexts.iter().all(|context| {
            context.producer_ordinal == PRODUCER
                && context.scope_binding_digest == hash(70)
                && context.authorization_digest == hash(71)
                && context.provenance_digest == hash(72)
                && context.evidence_not_after_micros == HORIZON
        }));
        Ok(())
    })
}

#[test]
fn the_step_node_is_the_input_of_the_revision_and_the_measurement() -> TestResult {
    with_input(&[shape(0, 1, 1)], &[1, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let step = decode(records[3])?;
        let index = |at: usize| {
            CommunityNativeNodeV1::from_canonical_cbor(records[at].bytes()).map(|node| {
                let fields = *node.as_input();
                (
                    fields.kind,
                    fields.input_index,
                    fields.evidence_not_after_micros,
                )
            })
        };
        let (kind, _, horizon) = index(4)?;
        assert!(kind == NodeKind::StateRevision && horizon == HORIZON);
        let (kind, _, horizon) = index(6)?;
        assert!(kind == NodeKind::Measurement && horizon == RECORDING_HORIZON);
        for at in [4, 6] {
            let (_, input_index, _) = index(at)?;
            let CommunityInputIndexV1::Direct(inputs) = input_index else {
                return Err("direct index".into());
            };
            let listed: Vec<_> = inputs.iter().collect::<Result<_, _>>()?;
            assert!(listed == [Typed::Native(step)]);
        }
        Ok(())
    })
}

/// The registrations, edges, keys and bytes the closure records add.
fn expected_additions(
    input: &CommunityPassCandidateInputV1<'_>,
    candidate: &CommunityPassCandidateV1,
) -> Result<CommunityGraphCountsV1, Error> {
    let sizes = CommunityProtectionSizesV1::new(T, G)?;
    let mut terms = CommunityPassGraphTermsV1::default();
    for member in input.members {
        terms = terms
            .plus(sizes.record(member.prepared.to_canonical_cbor().len() as u64, 1))
            .plus(sizes.record(member.closure.to_canonical_cbor().len() as u64, 0));
    }
    for record in candidate.records().filter(|record| record.in_graph()) {
        terms =
            terms.plus(sizes.record(record.bytes().len() as u64, record.children().len() as u64));
    }
    let prior = prior_counts();
    Ok(CommunityGraphCountsV1 {
        registrations: prior.registrations + terms.registrations,
        edges: prior.edges + terms.edges,
        keys: prior.keys + 2,
        maximum_depth: prior.maximum_depth,
        registration_bytes: prior.registration_bytes + terms.registration_bytes,
        artifact_bytes: prior.artifact_bytes + terms.artifact_bytes,
    })
}

#[test]
fn the_graph_counts_are_the_prior_counts_plus_the_additions_exactly() -> TestResult {
    with_input(&[shape(1, 1, 2)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let counts = candidate.graph_counts();
        let expected = expected_additions(input, &candidate)?;
        // CIR1, CIN1, CPI1, step, CSC1, CSR1 and the StateRevision node.
        assert_eq!(counts.registrations, 20 + 7);
        // The CIN1 edge, the CPI1 edge, the step's CPI1 and 3 inputs, the
        // CSR1's 3 and the StateRevision's 3.
        assert_eq!(counts.edges, 30 + 1 + 1 + 1 + 3 + 3 + 3);
        assert_eq!(counts.keys, 5);
        assert_eq!(counts.registration_bytes, expected.registration_bytes);
        assert_eq!(counts.artifact_bytes, expected.artifact_bytes);
        // The tallest input is 3 high, so the step is 4, the CSR1 5 and the
        // StateRevision node 6.
        assert_eq!(counts.maximum_depth, 6);
        Ok(())
    })
}

#[test]
fn the_depth_follows_the_tallest_input_and_never_drops_below_the_prior() -> TestResult {
    with_input(&[shape(0, 0, 6)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        // The tallest input is 5 high, so the step is 6 and the
        // StateRevision node 7.
        assert_eq!(candidate.graph_counts().maximum_depth, 7);
        let deeper = CommunityPassCandidateInputV1 {
            prior: CommunityPassPriorV1 {
                graph_counts: CommunityGraphCountsV1 {
                    registrations: 100,
                    maximum_depth: 50,
                    ..prior_counts()
                },
                ..input.prior
            },
            ..*input
        };
        assert_eq!(
            CommunityPassCandidateV1::build(&deeper)?
                .graph_counts()
                .maximum_depth,
            50
        );
        Ok(())
    })
}

#[test]
fn a_member_with_no_inputs_has_an_empty_step_index() -> TestResult {
    with_input(&[shape(0, 0, 0)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let step = CommunityNativeNodeV1::from_canonical_cbor(records[3].bytes())?;
        assert!(matches!(
            step.as_input().input_index,
            CommunityInputIndexV1::Empty
        ));
        assert_eq!(records[3].children().len(), 1);
        assert_eq!(candidate.graph_counts().registrations, 20 + 7);
        assert_eq!(candidate.graph_counts().edges, 30 + 9);
        Ok(())
    })
}

#[test]
fn more_than_256_inputs_are_grouped_at_the_first_slots() -> TestResult {
    with_input(&[shape(1, 0, 300)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let magics: Vec<[u8; 4]> = records.iter().map(|record| record.magic()).collect();
        assert_eq!(
            magics[..6],
            [*b"CIB1", *b"CPN1", *b"CIB1", *b"CPN1", *b"CPI1", *b"CSC1"]
        );
        let first = ordinal_of(records[1])?;
        let second = ordinal_of(records[3])?;
        assert_eq!((first, second), (32, 33));
        let step = CommunityNativeNodeV1::from_canonical_cbor(records[7].bytes())?;
        let CommunityInputIndexV1::Grouped {
            groups,
            total_leaf_count,
        } = step.as_input().input_index
        else {
            return Err("grouped index".into());
        };
        assert_eq!(total_leaf_count, 300);
        let listed: Vec<_> = groups.iter().collect::<Result<_, _>>()?;
        assert!(listed == [decode(records[1])?, decode(records[3])?]);
        assert_eq!(
            records[7].children(),
            [records[4].key(), records[1].key(), records[3].key()]
        );
        assert_eq!(records[1].children().len(), 1 + 256);
        assert_eq!(records[3].children().len(), 1 + 44);
        assert_eq!(records[0].children().len(), 0);
        let counts = candidate.graph_counts();
        assert_eq!(counts.registrations, 20 + 7 + 4);
        assert_eq!(counts.edges, 30 + 300 + 4 + 9);
        Ok(())
    })
}

#[test]
fn a_group_records_the_step_content_as_its_consumer() -> TestResult {
    with_input(&[shape(0, 0, 257)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let group = pos_core::community_lifecycle::CommunityInputGroupV1::from_canonical_cbor(
            records[0].bytes(),
        )?;
        assert_eq!(group.as_input().consumer_content.record_magic, *b"CPI1");
        assert_eq!(
            group.as_input().consumer_content.logical_digest,
            records[4].logical_digest()
        );
        assert!(records[0].producer() == CommunityRecordProducerV1::Node(decode(records[1])?));
        Ok(())
    })
}

#[test]
fn the_measurement_and_draft_records_are_outside_the_graph_counts() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let outside: Vec<[u8; 4]> = candidate
            .records()
            .filter(|record| !record.in_graph())
            .map(CommunityCandidateRecordV1::magic)
            .collect();
        assert_eq!(outside, [*b"CIV1", *b"CPN1", *b"CEB1", *b"CED1"]);
        let expected = expected_additions(input, &candidate)?;
        assert_eq!(
            candidate.graph_counts().registrations,
            expected.registrations
        );
        assert_eq!(candidate.graph_counts().registrations, 20 + 7);
        Ok(())
    })
}

#[test]
fn the_measurement_node_is_presentation_only_with_the_civ1_and_step_children() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let node = CommunityNativeNodeV1::from_canonical_cbor(records[6].bytes())?;
        assert!(node.as_input().kind == NodeKind::Measurement);
        assert_eq!(
            node.as_input().dependency_class,
            pos_core::RecordedDependencyClassV1::PresentationOnly
        );
        assert_eq!(node.as_input().content.record_magic, *b"CIV1");
        assert_eq!(
            node.as_input().content.logical_digest,
            records[5].logical_digest()
        );
        assert_eq!(records[6].children(), [records[5].key(), records[3].key()]);
        Ok(())
    })
}

#[test]
fn the_state_revision_follows_the_predecessor_and_the_step() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let revision = CommunityStateRevisionV1::from_canonical_cbor(records[2].bytes())?;
        let fields = revision.as_input();
        assert_eq!(fields.predecessor_revision_digest, Some(hash(0x50)));
        assert_eq!(fields.producer_digest, records[0].logical_digest());
        assert_eq!(fields.state_content_digest, records[1].logical_digest());
        assert!(
            fields.producer_origin == CommunityStateProducerV1::Pass(input.reservation.pass_key)
        );
        assert_eq!(fields.evidence_not_after_micros, HORIZON);
        Ok(())
    })
}

#[test]
fn the_civ1_binds_the_state_the_step_and_the_empty_draft_vector() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let evidence =
            pos_core::community_lifecycle::CommunityInvocationEvidenceV1::from_canonical_cbor(
                records[5].bytes(),
            )?;
        let fields = evidence.as_input();
        assert_eq!(
            fields.next_state_content_digest,
            records[1].logical_digest()
        );
        assert_eq!(
            fields.prepared_invocation_digest,
            input.members[0].prepared.digest()
        );
        assert_eq!(fields.output_usage.state_bytes, 64);
        assert_eq!(fields.output_usage.event_count, 0);
        assert_eq!(
            fields.event_draft_vector_digest,
            candidate.seal_candidate().event_draft_vector_digest
        );
        Ok(())
    })
}

#[test]
fn the_progress_head_and_root_bind_the_new_revisions() -> TestResult {
    with_input(&[shape(1, 1, 0)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let (index, progress) = candidate.member_progress().next().ok_or("one progress")?;
        assert_eq!(index, 1);
        let record = CommunityMemberProgressV1::from_canonical_cbor(progress)?;
        assert_eq!(
            record.as_input().state_revision_digest,
            records[2].logical_digest()
        );
        assert_eq!(
            record.as_input().last_step_simulation_time,
            Some(SIMULATION)
        );
        let head = CommunitySelectedHeadV1::from_canonical_cbor(candidate.selected_head())?;
        assert!(
            head.as_input().frontier
                == CommunityPassFrontierV1::Committed(input.reservation.pass_key)
        );
        assert_eq!(head.as_input().member_heads.len(), 3);
        let listed: Vec<Hash> = head
            .as_input()
            .member_heads
            .iter()
            .map(|member| member.member_binding_digest)
            .collect();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted);
        let root = CommunityGraphRootV1::from_canonical_cbor(candidate.graph_root())?;
        assert_eq!(root.as_input().graph_counts, candidate.graph_counts());
        assert_eq!(root.as_input().roots.len(), 3);
        assert_eq!(candidate.seal_candidate().graph_root_digest, root.digest());
        assert_eq!(
            candidate.seal_candidate().candidate_head_digest,
            private_digest(b"PiglorOS.Community.CSH1.v1", &[candidate.selected_head()])
        );
        Ok(())
    })
}

#[test]
fn the_host_progress_carries_the_tick_and_the_simulation_time() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let host = pos_core::community_lifecycle::CommunityHostProgressV1::from_canonical_cbor(
            candidate.host_progress(),
        )?;
        assert_eq!(host.host_tick(), Some(7));
        assert_eq!(host.simulation_time(), Some(SIMULATION));
        Ok(())
    })
}

#[test]
fn the_required_nodes_are_the_prior_and_the_new_in_coordinate_order() -> TestResult {
    with_input(&[shape(1, 0, 300)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let new_nodes = [1, 3, 7, 8].map(|at| decode(records[at]));
        let mut expected: Vec<Reference> = input.prior.required_nodes.to_vec();
        for node in new_nodes {
            expected.push(node?);
        }
        expected.sort_unstable();
        let digests: Vec<Hash> = expected.iter().map(|node| node.node_digest).collect();
        let sealed = candidate.seal_candidate();
        assert_eq!(
            sealed.required_node_digests.iter().collect::<Vec<_>>(),
            digests
        );
        assert_eq!(digests.len(), 7);
        Ok(())
    })
}

#[test]
fn the_seal_candidate_lists_each_invoked_member_in_roster_order() -> TestResult {
    with_input(&[shape(0, 1, 0), shape(2, 1, 0)], &[1], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let sealed = candidate.seal_candidate();
        assert_eq!(
            sealed.invocation_step_digests.iter().collect::<Vec<_>>(),
            [records[0].logical_digest(), records[7].logical_digest()]
        );
        assert_eq!(
            sealed.new_revision_digests.iter().collect::<Vec<_>>(),
            [records[2].logical_digest(), records[9].logical_digest()]
        );
        assert_eq!(sealed.new_member_progress_digests.len(), 2);
        assert!(sealed.factual_binding.is_none());
        assert_eq!(sealed.graph_counts, candidate.graph_counts());
        assert_ne!(sealed.event_draft_manifest_digest, Hash::zero());
        Ok(())
    })
}

#[test]
fn the_additions_count_the_recorded_nodes_edges_and_record_bytes() -> TestResult {
    with_input(&[shape(1, 1, 2)], &[0, 2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let additions = candidate.seal_candidate().additions;
        assert_eq!(additions.nodes, 3);
        // The step's 3 inputs, the revision's 1 and the measurement's 1.
        assert_eq!(additions.edges, 5);
        assert_eq!(additions.declared_inputs, 0);
        let member = &input.members[0];
        let plaintext: u64 = candidate
            .records()
            .map(|record| record.bytes().len() as u64)
            .sum();
        assert_eq!(
            additions.encoded_record_bytes,
            plaintext
                + member.prepared.to_canonical_cbor().len() as u64
                + member.closure.to_canonical_cbor().len() as u64
        );
        Ok(())
    })
}

#[test]
fn a_grouped_member_adds_a_node_and_an_edge_per_group() -> TestResult {
    with_input(&[shape(0, 0, 300)], &[], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let additions = candidate.seal_candidate().additions;
        assert_eq!(additions.nodes, 3 + 2);
        assert_eq!(additions.edges, 300 + 2 + 2);
        Ok(())
    })
}

fn plan(count: usize) -> CommunityAnnotationPlanV1 {
    CommunityAnnotationPlanV1 {
        records: None,
        omissions: vec![CommunityAnnotationOmissionsV1::none(); count],
        retained: vec![Vec::new(); count],
    }
}

/// The CRR1 input the pass should have, rebuilt from the CIV1 records.
fn rebuilt_recording(
    input: &CommunityPassCandidateInputV1<'_>,
    candidate: &CommunityPassCandidateV1,
    bytes: &[u8],
) -> Result<(), Error> {
    let evidence = candidate
        .records()
        .filter(|record| record.magic() == *b"CIV1")
        .map(|record| CommunityInvocationEvidenceV1::from_canonical_cbor(record.bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut rows: Vec<(Hash, &CommunityInvocationEvidenceV1)> = input
        .members
        .iter()
        .map(|member| member.binding.digest())
        .zip(&evidence)
        .collect();
    rows.sort_by_key(|row| row.0);
    let roster: Vec<CommunityReplayMemberBindingV1> = rows
        .iter()
        .map(|row| CommunityReplayMemberBindingV1 {
            member_binding_digest: row.0,
            negotiated_tuple_digest: hash(21),
        })
        .collect();
    let members: Vec<CommunityReplayMemberV1<'_>> = rows
        .iter()
        .map(|row| CommunityReplayMemberV1 {
            invocation: row.1,
            retained_annotation_count: 0,
            omissions: CommunityAnnotationOmissionsV1::none(),
        })
        .collect();
    CommunityReplayRecordingV1::validate_canonical_cbor(
        bytes,
        CommunityReplayRecordingInputV1 {
            pass_key: input.reservation.pass_key,
            due_roster: &roster,
            members: &members,
            evidence_not_after_micros: RECORDING_HORIZON,
        },
    )
    .map(drop)
}

#[test]
fn the_replay_recording_names_every_civ1_and_measurement() -> TestResult {
    with_input(&[shape(0, 1, 0), shape(1, 1, 0)], &[2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let records: Vec<_> = candidate.records().collect();
        let recording = candidate.replay_recording(&plan(2))?;
        assert_eq!(recording.magic(), *b"CRR1");
        assert!(recording.kind() == Kind::ReplayReceiptOrRoot);
        assert!(recording.producer() == CommunityRecordProducerV1::Request);
        assert!(!recording.in_graph());
        assert_eq!(
            recording.children(),
            [
                records[5].key(),
                records[6].key(),
                records[12].key(),
                records[13].key()
            ]
        );
        assert_eq!(
            recording.height(),
            1 + records[6].height().max(records[13].height())
        );
        Ok(())
    })
}

#[test]
fn the_replay_recording_orders_its_roster_by_binding_digest() -> TestResult {
    with_input(&[shape(0, 1, 0), shape(1, 1, 0)], &[2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        let recording = candidate.replay_recording(&plan(2))?;
        rebuilt_recording(input, &candidate, recording.bytes())?;
        Ok(())
    })
}

#[test]
fn a_plan_that_misses_a_member_is_refused() -> TestResult {
    with_input(&[shape(0, 1, 0), shape(1, 1, 0)], &[2], normal(), |input| {
        let candidate = CommunityPassCandidateV1::build(input)?;
        for broken in [
            CommunityAnnotationPlanV1 {
                omissions: vec![CommunityAnnotationOmissionsV1::none()],
                ..plan(2)
            },
            CommunityAnnotationPlanV1 {
                retained: vec![Vec::new()],
                ..plan(2)
            },
        ] {
            assert_eq!(
                candidate.replay_recording(&broken).err(),
                Some(Error::InvalidBinding)
            );
        }
        Ok(())
    })
}

#[test]
fn a_roster_the_members_do_not_cover_is_refused() -> TestResult {
    assert_eq!(
        build_error(&[shape(0, 1, 0)], &[2], normal())?,
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        build_error(&[shape(1, 1, 0), shape(0, 1, 0)], &[], normal())?,
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        build_error(&[shape(0, 1, 0), shape(0, 1, 0)], &[], normal())?,
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        build_error(&[], &[0], normal())?,
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn a_roster_over_the_maximum_is_refused() -> TestResult {
    let too_many = COMMUNITY_MAXIMUM_ROSTER_V1 + 1;
    let shapes: Vec<Shape> = (0..too_many).map(|index| shape(index, 1, 0)).collect();
    assert_eq!(
        build_error(&shapes, &[], normal())?,
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn a_member_fact_that_differs_from_the_pass_is_refused() -> TestResult {
    let one = [shape(0, 1, 0)];
    let tweaks = [
        Tweak {
            simulation_time: SIMULATION + 1,
            ..normal()
        },
        Tweak {
            heights_missing: true,
            ..normal()
        },
        Tweak {
            wrong_closure: true,
            ..normal()
        },
        Tweak {
            schema: hash(6),
            ..normal()
        },
    ];
    for tweak in tweaks {
        assert_eq!(build_error(&one, &[], tweak)?, Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn a_registration_that_is_not_a_ces1_is_refused() -> TestResult {
    let tweak = Tweak {
        foreign_class: true,
        ..normal()
    };
    assert_eq!(
        build_error(&[shape(0, 1, 0)], &[], tweak)?,
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn a_zero_predecessor_revision_is_refused() -> TestResult {
    let tweak = Tweak {
        predecessor: Hash::zero(),
        ..normal()
    };
    assert_eq!(
        build_error(&[shape(0, 1, 0)], &[], tweak)?,
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn an_unnamed_draft_fragment_is_refused() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let broken = CommunityPassCandidateInputV1 {
            event_draft_materialization: CommunityMaterializationReferenceV1 {
                attestation_address: Hash::zero(),
                ..materialization()
            },
            ..*input
        };
        assert_eq!(
            CommunityPassCandidateV1::build(&broken).err(),
            Some(Error::InvalidBinding)
        );
        Ok(())
    })
}

#[test]
fn a_prior_graph_over_a_maximum_is_refused() -> TestResult {
    with_input(&[shape(0, 1, 0)], &[], normal(), |input| {
        let broken = CommunityPassCandidateInputV1 {
            prior: CommunityPassPriorV1 {
                graph_counts: CommunityGraphCountsV1 {
                    registrations: 4_096,
                    ..prior_counts()
                },
                ..input.prior
            },
            ..*input
        };
        assert!(CommunityPassCandidateV1::build(&broken).is_err());
        Ok(())
    })
}
