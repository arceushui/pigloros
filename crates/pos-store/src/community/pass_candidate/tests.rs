//! The pass candidate: node layout, record shapes, child lists, counts and
//! the trusted digests Seal takes.

use pos_core::community_lifecycle::{
    ArtifactRefV1, CommunityAnnotationOmissionV1 as Omission, CommunityAnnotationOmissionsV1,
    CommunityCarriedEventV1, CommunityCarriedEventsV1, CommunityGraphCountsV1,
    CommunityGraphRootV1, CommunityInputIndexV1, CommunityInvocationEvidenceV1,
    CommunityLifecycleErrorV1 as Error, CommunityLocatorProducerV1,
    CommunityMaterializationReferenceV1, CommunityMemberBindingInputV1, CommunityMemberBindingV1,
    CommunityMemberHeadV1, CommunityMemberProgressV1, CommunityMetadataLocatorV1,
    CommunityMetadataSchemaV1, CommunityNativeNodeKindV1 as NodeKind,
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
type PreparedInput<'a> = CommunityPreparedInvocationInputV1<'a>;
type Input<'a> = CommunityPassCandidateInputV1<'a>;
type Probe<'p, R> = dyn Fn(&Input<'_>) -> Result<R, Box<dyn std::error::Error>> + 'p;

const T: TimelineId = TimelineId::from_ulid(Ulid::from_bytes([1; 16]));
const G: [u8; 16] = [2; 16];
const INCARNATION: [u8; 16] = [3; 16];
const PRODUCER: u64 = 9;
const GENERATION_HORIZON: u64 = u64::MAX / 2;
const OUTCOME_HORIZON: u64 = u64::MAX / 4;
const RECORDING_HORIZON: u64 = u64::MAX / 5;
const SIMULATION: u64 = 1_000;
const PRIOR_DEPTH: u64 = 4;
const PREDECESSOR_HEIGHT: u64 = 4;
const LOGICAL_HEAD: u64 = 9;
const CURSOR: u64 = 5;

const EVENTS: [CommunityCarriedEventV1; 1] = [CommunityCarriedEventV1 {
    timeline: T,
    seq: Seq::from_u64(3),
    payload_hash: hash(33),
}];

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

fn metadata_ref(slot: u16) -> Typed<'static> {
    Typed::Metadata {
        schema: CommunityMetadataSchemaV1::Cmb1,
        locator: CommunityMetadataLocatorV1 {
            timeline: T,
            generation: G,
            producer: CommunityLocatorProducerV1::Control([4; 16]),
            record_role: 11,
            slot,
        },
        envelope_address: hash(14),
        private_record_digest: hash(15),
    }
}

fn artifact(index: usize, class: ErasureArtifactClassV1) -> Typed<'static> {
    Typed::Artifact {
        owner_reference: hash(10),
        artifact_class: class,
        artifact_digest: indexed(index),
        registration_address: hash(11),
        source_scope_binding_digest: hash(12),
    }
}

/// One invoked member: its roster index and its input counts.
#[derive(Clone, Copy)]
struct Shape {
    roster_index: usize,
    natives: u8,
    artifacts: usize,
    metadata: u16,
}

const fn shape(roster_index: usize, natives: u8, artifacts: usize) -> Shape {
    Shape {
        roster_index,
        natives,
        artifacts,
        metadata: 0,
    }
}

/// The inputs in canonical order: native nodes, artifacts, then metadata.
fn refs(shape: &Shape) -> Vec<Typed<'static>> {
    let class = ErasureArtifactClassV1::TimelineReplay;
    (0..shape.natives)
        .map(|ordinal| Typed::Native(native(ordinal)))
        .chain((0..shape.artifacts).map(|index| artifact(index, class)))
        .chain((0..shape.metadata).map(metadata_ref))
        .collect()
}

fn reference(index: u32) -> ArtifactRefV1 {
    ArtifactRefV1 {
        schema_id: index,
        byte_length: 40,
        digest: [7; 32],
    }
}

fn position() -> TimelinePositionV1 {
    TimelinePositionV1 {
        timeline_id: T.inner().to_bytes(),
        seq: 300,
        tick: 7,
        scheduler_position: 2,
    }
}

fn prepared_input(member: Hash, closure: Hash, payload: (&[u8], u8)) -> PreparedInput<'_> {
    PreparedInput {
        member_binding_digest: member,
        invocation_id: [payload.1; 16],
        timeline_position: position(),
        output_base_ordinal: 2,
        principal_ref: reference(0x4341_0003),
        authorization_ref: reference(0x4341_0002),
        observation_snapshot_ref: reference(9),
        observation_bytes: payload.0,
        prior_state_schema_digest: *hash(5).as_bytes(),
        prior_state_bytes: &payload.0[..payload.0.len() / 2],
        execution_profile_digest: [13; 32],
        trust_policy_snapshot_digest: [14; 32],
        deterministic_budget_id: "budget-a",
        deterministic_random_domain: [15; 32],
        provenance_root: *closure.as_bytes(),
        simulation_time: SIMULATION,
        watchdog_epochs: 3,
    }
}

fn output(state: u8, annotations: u64) -> CommunityPassWorkerOutputV1 {
    CommunityPassWorkerOutputV1 {
        state_schema_digest: hash(5),
        state: Zeroizing::new(vec![state; 64]),
        validated_output_digest: hash(41),
        metering: MeteringV1 {
            startup_fuel: 11,
            call_fuel: 12,
            memory_bytes: 13,
            host_calls: 14,
        },
        validated_annotation_count: annotations,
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
        evidence_not_after_micros: OUTCOME_HORIZON,
    })
}

/// The retained members of the roster and the prior required nodes.
struct Retained {
    members: Vec<CommunityRetainedMemberV1>,
    required: Vec<Reference>,
}

fn retained(indices: &[u8]) -> Retained {
    let members: Vec<CommunityRetainedMemberV1> = indices
        .iter()
        .map(|index| CommunityRetainedMemberV1 {
            roster_index: usize::from(*index),
            head: CommunityMemberHeadV1 {
                member_binding_digest: hash(0x80 + *index),
                member_progress_digest: hash(0x90 + *index),
            },
            root: native(100 + *index),
        })
        .collect();
    let required = (members.iter())
        .map(|member: &CommunityRetainedMemberV1| member.root)
        .chain([native(2)])
        .collect();
    Retained { members, required }
}

const fn evidence() -> CommunityPassEvidenceV1 {
    CommunityPassEvidenceV1 {
        scope_binding_digest: hash(70),
        authorization_digest: hash(71),
        provenance_digest: hash(72),
        rule_bundle_digest: hash(73),
        execution_horizon_micros: GENERATION_HORIZON,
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

/// What a test may break in the member's facts.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Fault {
    None,
    HeightsMissing,
    HeightsExtra,
    ForeignClass,
    WrongClosure,
    ClosureTimeline,
    ClosureGeneration,
    MetadataHeight,
    ZeroHeight,
}

/// What a test may change before it builds.
#[derive(Clone, Copy)]
struct Tweak {
    simulation_time: u64,
    predecessor: Hash,
    predecessor_height: u64,
    schema: Hash,
    trace_horizon: u64,
    annotations: u64,
    same_state: bool,
    fault: Fault,
}

const fn normal() -> Tweak {
    Tweak {
        simulation_time: SIMULATION,
        predecessor: hash(0x50),
        predecessor_height: PREDECESSOR_HEIGHT,
        schema: hash(5),
        trace_horizon: OUTCOME_HORIZON,
        annotations: 0,
        same_state: false,
        fault: Fault::None,
    }
}

const fn faulty(fault: Fault) -> Tweak {
    Tweak { fault, ..normal() }
}

/// The data the borrowed fixture records point into.
struct Owned {
    key: ImplementationKeyV1,
    entries: Vec<String>,
    indices: Vec<usize>,
    payload: Vec<u8>,
    heights: Vec<Vec<u64>>,
    outputs: Vec<CommunityPassWorkerOutputV1>,
    inputs: Vec<Vec<Typed<'static>>>,
}

fn registered_height(input: &Typed<'_>, at: usize) -> u64 {
    match input {
        Typed::Native(_) | Typed::Artifact { .. } => 1 + at as u64 % 5,
        _ => 0,
    }
}

fn heights_for(list: &[Typed<'_>], fault: Fault) -> Vec<u64> {
    let mut heights: Vec<u64> = list
        .iter()
        .enumerate()
        .map(|(at, input)| registered_height(input, at))
        .collect();
    resize_heights(&mut heights, fault);
    overwrite_height(&mut heights, fault);
    heights
}

fn resize_heights(heights: &mut Vec<u64>, fault: Fault) {
    match fault {
        Fault::HeightsMissing => drop(heights.pop()),
        Fault::HeightsExtra => heights.push(1),
        _ => {}
    }
}

fn overwrite_height(heights: &mut [u64], fault: Fault) {
    match fault {
        Fault::MetadataHeight => heights.iter_mut().rev().take(1).for_each(|h| *h = 1),
        Fault::ZeroHeight => heights.iter_mut().take(1).for_each(|h| *h = 0),
        _ => {}
    }
}

fn owned(shapes: &[Shape], tweak: Tweak) -> Result<Owned, Box<dyn std::error::Error>> {
    let mut inputs: Vec<Vec<Typed<'static>>> = shapes.iter().map(refs).collect();
    if tweak.fault == Fault::ForeignClass {
        inputs[0] = vec![artifact(0, ErasureArtifactClassV1::CausalTrace)];
    }
    Ok(Owned {
        key: ImplementationKeyV1::new("plugin-a".into(), "host-v1".into(), hash(4))?,
        entries: (shapes.iter())
            .map(|shape| format!("entry-{:02}", shape.roster_index))
            .collect(),
        indices: shapes.iter().map(|shape| shape.roster_index).collect(),
        payload: vec![6_u8; 300],
        heights: (inputs.iter())
            .map(|list| heights_for(list, tweak.fault))
            .collect(),
        outputs: (7_u8..)
            .take(shapes.len())
            .map(|state| output(if tweak.same_state { 7 } else { state }, tweak.annotations))
            .map(|made| CommunityPassWorkerOutputV1 {
                state_schema_digest: tweak.schema,
                ..made
            })
            .collect(),
        inputs,
    })
}

fn binding_with(
    owned: &Owned,
    at: usize,
    nonce: u16,
) -> Result<CommunityMemberBindingV1<'_>, Error> {
    CommunityMemberBindingV1::new(CommunityMemberBindingInputV1 {
        stable_entry: &owned.entries[at],
        implementation: &owned.key,
        pmf1_digest: hash(20),
        state_schema_digest: hash(5),
        negotiated_tuple_digest: indexed((at << 16) + usize::from(nonce)),
        initial_state_content_digest: hash(22),
        protected_owner_binding_digest: indexed(0x100_0000_0000 + at),
    })
}

/// Whether `digest` ranks at `index` among the digests of `around`.
fn fits(index: usize, digest: Hash, around: &[(usize, Hash)]) -> bool {
    around
        .iter()
        .all(|(other, held)| *other == index || (*other < index) == (*held < digest))
}

/// The binding of the member at `at` whose digest ranks consistently with
/// its roster index among the members chosen so far.
fn ranked_binding<'a>(
    owned: &'a Owned,
    at: usize,
    around: &[(usize, Hash)],
) -> Result<CommunityMemberBindingV1<'a>, Error> {
    (0..=u16::MAX)
        .map(|nonce| binding_with(owned, at, nonce))
        .find(|built| {
            built.as_ref().map_or(true, |binding| {
                fits(owned.indices[at], binding.digest(), around)
            })
        })
        .unwrap_or(Err(Error::InvalidBinding))
}

fn bindings<'a>(
    owned: &'a Owned,
    kept: &[(usize, Hash)],
) -> Result<Vec<CommunityMemberBindingV1<'a>>, Error> {
    let mut around = kept.to_vec();
    let mut chosen = Vec::new();
    for at in 0..owned.indices.len() {
        let binding = ranked_binding(owned, at, &around)?;
        around.push((owned.indices[at], binding.digest()));
        chosen.push(binding);
    }
    Ok(chosen)
}

fn closures(owned: &Owned, fault: Fault) -> Result<Vec<CommunitySourceClosureV1<'_>>, Error> {
    let other = TimelineId::from_ulid(Ulid::from_bytes([9; 16]));
    let timeline = if fault == Fault::ClosureTimeline {
        other
    } else {
        T
    };
    let generation = if fault == Fault::ClosureGeneration {
        [9; 16]
    } else {
        G
    };
    owned
        .inputs
        .iter()
        .map(|list| {
            CommunitySourceClosureV1::new(CommunitySourceClosureInputV1 {
                timeline,
                generation,
                inputs: CommunityTypedInputRefsV1::from_references(list),
                source_scope_union_digest: hash(36),
            })
        })
        .collect()
}

fn prepared<'a>(
    owned: &'a Owned,
    parts: (
        &[CommunityMemberBindingV1<'_>],
        &[CommunitySourceClosureV1<'_>],
    ),
    fault: Fault,
) -> Result<Vec<CommunityPreparedInvocationV1<'a>>, Error> {
    parts
        .0
        .iter()
        .zip(parts.1)
        .zip(8_u8..)
        .map(|((binding, closure), invocation)| {
            let root = if fault == Fault::WrongClosure {
                hash(0x77)
            } else {
                closure.digest()
            };
            CommunityPreparedInvocationV1::new(prepared_input(
                binding.digest(),
                root,
                (&owned.payload, invocation),
            ))
        })
        .collect()
}

const fn progress() -> CommunityPassProgressV1<'static> {
    CommunityPassProgressV1 {
        forwarded_cursor: Seq::from_u64(CURSOR),
        carried_events: CommunityCarriedEventsV1::from_events(&EVENTS),
        step_chain: CommunityProgressReferenceV1::Pending(hash(0x31)),
        history_input: CommunityProgressReferenceV1::Pending(hash(0x32)),
    }
}

/// The records every member of a fixture is built from.
struct Parts<'a> {
    owned: &'a Owned,
    bindings: Vec<CommunityMemberBindingV1<'a>>,
    closures: Vec<CommunitySourceClosureV1<'a>>,
    prepared: Vec<CommunityPreparedInvocationV1<'a>>,
}

fn member_inputs<'a>(
    shapes: &[Shape],
    parts: &'a Parts<'a>,
    tweak: Tweak,
) -> Vec<CommunityPassMemberInputV1<'a>> {
    shapes
        .iter()
        .enumerate()
        .map(|(at, shape)| CommunityPassMemberInputV1 {
            roster_index: shape.roster_index,
            binding: &parts.bindings[at],
            prepared: &parts.prepared[at],
            closure: &parts.closures[at],
            input_heights: &parts.owned.heights[at],
            predecessor_revision_digest: tweak.predecessor,
            predecessor_revision_height: tweak.predecessor_height,
            output: &parts.owned.outputs[at],
            progress: progress(),
            trace_horizon_micros: tweak.trace_horizon,
        })
        .collect()
}

fn candidate_input<'a>(
    members: &'a [CommunityPassMemberInputV1<'a>],
    kept: &'a Retained,
    roster_size: usize,
    tweak: Tweak,
) -> Result<Input<'a>, Error> {
    Ok(Input {
        store_incarnation: INCARNATION,
        reservation: reservation()?,
        roster_size,
        members,
        retained: &kept.members,
        evidence: evidence(),
        host: CommunityPassHostV1 {
            tick: 7,
            simulation_time: tweak.simulation_time,
            event_logical_head: Seq::from_u64(LOGICAL_HEAD),
        },
        prior: CommunityPassPriorV1 {
            graph_counts: prior_counts(),
            new_keys: 2,
            required_nodes: &kept.required,
        },
        event_draft_materialization: materialization(),
    })
}

fn fixture_parts<'a>(
    owned: &'a Owned,
    kept: &[(usize, Hash)],
    fault: Fault,
) -> Result<Parts<'a>, Error> {
    let bindings = bindings(owned, kept)?;
    let closures = closures(owned, fault)?;
    let prepared = prepared(owned, (&bindings, &closures), fault)?;
    Ok(Parts {
        owned,
        bindings,
        closures,
        prepared,
    })
}

/// Builds the fixture for `shapes` and `kept` roster members and hands the
/// candidate input to `test`.
fn with_input<R>(
    shapes: &[Shape],
    kept: &[u8],
    tweak: Tweak,
    test: &Probe<'_, R>,
) -> Result<R, Box<dyn std::error::Error>> {
    let owned = owned(shapes, tweak)?;
    let kept_members = retained(kept);
    let around: Vec<(usize, Hash)> = (kept_members.members.iter())
        .map(|member| (member.roster_index, member.head.member_binding_digest))
        .collect();
    let parts = fixture_parts(&owned, &around, tweak.fault)?;
    let members = member_inputs(shapes, &parts, tweak);
    let size = shapes.len() + kept.len();
    test(&candidate_input(&members, &kept_members, size, tweak)?)
}

/// Builds the candidate and hands it, with its input, to `check`.
fn run(
    shapes: &[Shape],
    kept: &[u8],
    tweak: Tweak,
    check: &dyn Fn(&Input<'_>, &CommunityPassCandidateV1) -> TestResult,
) -> TestResult {
    with_input(shapes, kept, tweak, &|input| {
        check(input, &CommunityPassCandidateV1::build(input)?)
    })
}

fn build_error(
    shapes: &[Shape],
    kept: &[u8],
    tweak: Tweak,
) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    with_input(shapes, kept, tweak, &|input| {
        Ok(CommunityPassCandidateV1::build(input).err())
    })
}

/// The error a build of a changed one-member input gives.
fn change_error(
    changed: &dyn Fn(&Input<'_>) -> Option<Error>,
) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    with_input(&[shape(0, 1, 0)], &[], normal(), &|input| {
        Ok(changed(input))
    })
}

fn records(candidate: &CommunityPassCandidateV1) -> Vec<&CommunityCandidateRecordV1> {
    candidate.records().collect()
}

fn key_of(magic: [u8; 4], logical_digest: Hash) -> CommunityRecordKeyV1 {
    CommunityRecordKeyV1 {
        magic,
        logical_digest,
    }
}

fn node_of(record: &CommunityCandidateRecordV1) -> Result<CommunityNativeNodeV1<'_>, Error> {
    CommunityNativeNodeV1::from_canonical_cbor(record.bytes())
}

fn decode(record: &CommunityCandidateRecordV1) -> Result<Reference, Error> {
    node_of(record).map(|node| node.reference())
}

fn ordinal_of(record: &CommunityCandidateRecordV1) -> Result<u32, Error> {
    node_of(record).map(|node| node.as_input().node_ordinal)
}

fn slot_expectations() -> Vec<(CommunityPassNodeSlotV1, usize)> {
    [
        (CommunityPassNodeSlotV1::InvocationStep, 16),
        (CommunityPassNodeSlotV1::StateRevision, 17),
        (CommunityPassNodeSlotV1::Measurement, 18),
        (CommunityPassNodeSlotV1::Annotation, 19),
    ]
    .into_iter()
    .chain((0..16).map(|group| (CommunityPassNodeSlotV1::InputIndex(group), group)))
    .collect()
}

#[test]
fn the_node_ordinal_is_32_per_member_plus_the_slot() -> TestResult {
    for roster in 0..COMMUNITY_MAXIMUM_ROSTER_V1 {
        for (slot, offset) in slot_expectations() {
            let expected = u32::try_from(roster * 32 + offset)?;
            assert_eq!(community_pass_node_ordinal_v1(roster, slot)?, expected);
        }
    }
    Ok(())
}

#[test]
fn a_roster_index_or_group_out_of_range_is_refused() {
    let step = CommunityPassNodeSlotV1::InvocationStep;
    let group = CommunityPassNodeSlotV1::InputIndex(16);
    let over = COMMUNITY_MAXIMUM_ROSTER_V1;
    assert_eq!(
        community_pass_node_ordinal_v1(over, step),
        Err(Error::InvalidBinding)
    );
    assert_eq!(
        community_pass_node_ordinal_v1(0, group),
        Err(Error::InvalidBinding)
    );
}

#[test]
fn the_state_records_have_the_children_the_extractor_derives() -> TestResult {
    run(&[shape(1, 1, 2)], &[0, 2], normal(), &|input, candidate| {
        let all = records(candidate);
        let prepared = input.members[0].prepared.digest();
        let predecessor = input.members[0].predecessor_revision_digest;
        assert_eq!(all[0].children(), [key_of(*b"CIN1", prepared)]);
        assert!(all[1].children().is_empty());
        let expected = [all[1].key(), all[0].key(), key_of(*b"CSR1", predecessor)];
        assert_eq!(all[2].children(), expected);
        Ok(())
    })
}

#[test]
fn the_node_records_have_the_children_the_extractor_derives() -> TestResult {
    run(&[shape(1, 1, 2)], &[0, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        let inputs = [
            key_of(*b"CPN1", native(0).node_digest),
            key_of(*b"CES1", indexed(0)),
            key_of(*b"CES1", indexed(1)),
        ];
        let step: Vec<_> = std::iter::once(all[0].key()).chain(inputs).collect();
        assert_eq!(all[3].children(), step);
        let revision = [all[2].key(), all[1].key(), all[3].key()];
        assert_eq!(all[4].children(), revision);
        Ok(())
    })
}

#[test]
fn the_recording_and_draft_records_have_their_children() -> TestResult {
    run(&[shape(1, 1, 2)], &[0, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        assert!(all[5].children().is_empty());
        assert_eq!(all[6].children(), [all[5].key(), all[3].key()]);
        assert!(all[7].children().is_empty());
        assert_eq!(all[8].children(), [all[7].key()]);
        Ok(())
    })
}

#[test]
fn the_records_come_in_dependency_order_with_their_magics() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|_, candidate| {
        let magics: Vec<[u8; 4]> = records(candidate).iter().map(|r| r.magic()).collect();
        let names = [
            "CPI1", "CSC1", "CSR1", "CPN1", "CPN1", "CIV1", "CPN1", "CEB1", "CED1",
        ];
        let expected: Vec<[u8; 4]> = names
            .iter()
            .map(|name| name.as_bytes().try_into().unwrap_or([0; 4]))
            .collect();
        assert_eq!(magics, expected);
        Ok(())
    })
}

#[test]
fn each_record_has_its_protection_kind() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|_, candidate| {
        let kinds: Vec<Kind> = records(candidate).iter().map(|r| r.kind()).collect();
        let provenance = Kind::ExecutionProvenance;
        let bundle = Kind::BoundedRecordBundle;
        let expected = [
            provenance,
            Kind::StateContent,
            Kind::StateRevisionOrHead,
            provenance,
            provenance,
            Kind::ReplayReceiptOrRoot,
            provenance,
            bundle,
            bundle,
        ];
        assert!(kinds == expected);
        Ok(())
    })
}

#[test]
fn each_record_has_its_producer() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        let node = |at: usize| decode(all[at]).map(CommunityRecordProducerV1::Node);
        let request = CommunityRecordProducerV1::Request;
        let expected = [
            node(3)?,
            node(4)?,
            node(4)?,
            request,
            request,
            node(6)?,
            request,
            request,
            request,
        ];
        assert!(all
            .iter()
            .zip(expected)
            .all(|(r, want)| r.producer() == want));
        Ok(())
    })
}

#[test]
fn only_the_closure_records_are_in_the_graph() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|_, candidate| {
        let in_graph: Vec<bool> = records(candidate).iter().map(|r| r.in_graph()).collect();
        let expected = [true, true, true, true, true, false, false, false, false];
        assert_eq!(in_graph, expected);
        Ok(())
    })
}

#[test]
fn the_nodes_sit_at_the_slots_of_their_roster_index() -> TestResult {
    run(
        &[shape(1, 1, 0), shape(2, 0, 1)],
        &[0],
        normal(),
        &|_, candidate| {
            let all = records(candidate);
            let ordinals = [3, 4, 6, 10, 11, 13].map(|at| ordinal_of(all[at]));
            let found: Result<Vec<u32>, Error> = ordinals.into_iter().collect();
            assert_eq!(found?, [48, 49, 50, 80, 81, 82]);
            let contexts = candidate.annotation_contexts();
            let slots: Vec<u32> = contexts.iter().map(|c| c.node_ordinal).collect();
            assert_eq!(slots, [51, 83]);
            Ok(())
        },
    )
}

#[test]
fn the_annotation_context_binds_the_pass_commitments() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|input, candidate| {
        let context = candidate.annotation_contexts()[0];
        let all = records(candidate);
        assert_eq!(context.producer_ordinal, PRODUCER);
        assert_eq!(context.scope_binding_digest, hash(70));
        assert_eq!(context.authorization_digest, hash(71));
        assert_eq!(context.provenance_digest, hash(72));
        assert_eq!(context.evidence_not_after_micros, OUTCOME_HORIZON);
        assert_eq!(context.invocation_step_digest, all[0].logical_digest());
        assert!(context.step == decode(all[3])?);
        assert!(context.pass_key == input.reservation.pass_key);
        Ok(())
    })
}

fn horizon_of(record: &CommunityCandidateRecordV1) -> Result<(NodeKind, u64), Error> {
    node_of(record).map(|node| {
        (
            node.as_input().kind,
            node.as_input().evidence_not_after_micros,
        )
    })
}

#[test]
fn the_revision_and_measurement_nodes_carry_their_horizons() -> TestResult {
    run(&[shape(0, 1, 1)], &[1, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        let (revision, horizon) = horizon_of(all[4])?;
        assert!(revision == NodeKind::StateRevision);
        assert_eq!(horizon, GENERATION_HORIZON);
        let (measurement, horizon) = horizon_of(all[6])?;
        assert!(measurement == NodeKind::Measurement);
        assert_eq!(horizon, RECORDING_HORIZON);
        Ok(())
    })
}

/// The inputs of a node whose input index is direct.
fn direct_refs(
    record: &CommunityCandidateRecordV1,
) -> Result<Vec<Typed<'_>>, Box<dyn std::error::Error>> {
    let node = node_of(record)?;
    let CommunityInputIndexV1::Direct(inputs) = node.as_input().input_index else {
        return Err("direct index".into());
    };
    Ok(inputs.iter().collect::<Result<_, _>>()?)
}

#[test]
fn the_step_node_is_the_only_input_of_the_revision_and_the_measurement() -> TestResult {
    run(&[shape(0, 1, 1)], &[1, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        let step = [Typed::Native(decode(all[3])?)];
        assert!(direct_refs(all[4])? == step);
        assert!(direct_refs(all[6])? == step);
        Ok(())
    })
}

#[test]
fn every_node_binds_the_producer_and_the_pass_commitments() -> TestResult {
    run(&[shape(0, 1, 300)], &[1, 2], normal(), &|_, candidate| {
        let nodes: Vec<_> = (records(candidate).into_iter())
            .filter(|record| record.magic() == *b"CPN1")
            .collect();
        assert_eq!(nodes.len(), 5);
        for record in nodes {
            let node = node_of(record)?;
            let fields = node.as_input();
            assert_eq!(fields.producer_ordinal, PRODUCER);
            assert_eq!(fields.store_incarnation, INCARNATION);
            assert_eq!(fields.scope_binding_digest, hash(70));
            assert_eq!(fields.authorization_digest, hash(71));
            assert_eq!(fields.provenance_digest, hash(72));
        }
        Ok(())
    })
}

#[test]
fn the_group_and_step_nodes_carry_the_generation_horizon() -> TestResult {
    run(&[shape(0, 0, 300)], &[1, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        for at in [1, 3, 7, 8] {
            assert_eq!(horizon_of(all[at])?.1, GENERATION_HORIZON);
        }
        let group = node_of(all[1])?;
        let endogenous = pos_core::RecordedDependencyClassV1::EndogenousRecomputed;
        assert_eq!(group.as_input().dependency_class, endogenous);
        Ok(())
    })
}

/// The registrations, edges, keys and bytes the closure records add.
fn expected_additions(
    input: &Input<'_>,
    candidate: &CommunityPassCandidateV1,
    horizon: u64,
) -> Result<CommunityGraphCountsV1, Error> {
    let sizes = CommunityProtectionSizesV1::for_horizon(T, G, horizon)?;
    let none = CommunityPassGraphTermsV1::default();
    let external = input.members.iter().fold(none, |terms, member| {
        let prepared = member.prepared.to_canonical_cbor().len() as u64;
        let closure = member.closure.to_canonical_cbor().len() as u64;
        (terms.plus(sizes.record(prepared, 1))).plus(sizes.record(closure, 0))
    });
    let terms = (candidate.records().filter(|r| r.in_graph())).fold(external, |terms, record| {
        let (bytes, children) = (record.bytes().len(), record.children().len());
        terms.plus(sizes.record(bytes as u64, children as u64))
    });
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
    run(&[shape(1, 1, 2)], &[0, 2], normal(), &|input, candidate| {
        let counts = candidate.graph_counts();
        let expected = expected_additions(input, candidate, GENERATION_HORIZON)?;
        assert_eq!(counts.registrations, 20 + 7);
        assert_eq!(counts.edges, 30 + 12);
        assert_eq!(counts.keys, 5);
        assert_eq!(counts.registration_bytes, expected.registration_bytes);
        assert_eq!(counts.artifact_bytes, expected.artifact_bytes);
        assert_eq!(counts.maximum_depth, 6);
        Ok(())
    })
}

#[test]
fn the_ungrouped_records_have_their_heights() -> TestResult {
    run(&[shape(1, 1, 2)], &[0, 2], normal(), &|_, candidate| {
        let heights: Vec<u64> = records(candidate).iter().map(|r| r.height()).collect();
        assert_eq!(heights, [3, 1, 5, 4, 6, 1, 5, 1, 2]);
        Ok(())
    })
}

#[test]
fn the_grouped_records_have_their_heights() -> TestResult {
    run(&[shape(0, 0, 300)], &[1, 2], normal(), &|_, candidate| {
        let heights: Vec<u64> = records(candidate).iter().map(|r| r.height()).collect();
        assert_eq!(heights[..9], [1, 6, 1, 6, 3, 1, 5, 7, 8]);
        assert_eq!(candidate.graph_counts().maximum_depth, 8);
        Ok(())
    })
}

#[test]
fn a_step_with_no_input_is_four_high_whatever_the_floor() -> TestResult {
    run(&[shape(0, 0, 0)], &[], normal(), &|_, candidate| {
        let all = records(candidate);
        let step = node_of(all[3])?;
        assert!(matches!(
            step.as_input().input_index,
            CommunityInputIndexV1::Empty
        ));
        assert_eq!(all[3].children().len(), 1);
        assert_eq!(all[3].height(), 4);
        assert_eq!(candidate.graph_counts().registrations, 20 + 7);
        assert_eq!(candidate.graph_counts().edges, 30 + 9);
        Ok(())
    })
}

#[test]
fn the_depth_follows_the_tallest_input_and_never_drops_below_the_prior() -> TestResult {
    run(&[shape(0, 0, 6)], &[], normal(), &|input, candidate| {
        assert_eq!(candidate.graph_counts().maximum_depth, 7);
        let counts = CommunityGraphCountsV1 {
            registrations: 100,
            maximum_depth: 50,
            ..prior_counts()
        };
        let prior = CommunityPassPriorV1 {
            graph_counts: counts,
            ..input.prior
        };
        let rebuilt = CommunityPassCandidateV1::build(&Input { prior, ..*input })?;
        assert_eq!(rebuilt.graph_counts().maximum_depth, 50);
        Ok(())
    })
}

#[test]
fn exactly_256_inputs_are_direct_and_257_are_grouped() -> TestResult {
    run(&[shape(0, 0, 256)], &[], normal(), &|_, candidate| {
        assert_eq!(records(candidate)[0].magic(), *b"CPI1");
        Ok(())
    })?;
    run(&[shape(0, 0, 257)], &[], normal(), &|_, candidate| {
        let first: Vec<[u8; 4]> = records(candidate)
            .iter()
            .take(5)
            .map(|r| r.magic())
            .collect();
        assert_eq!(first, [*b"CIB1", *b"CPN1", *b"CIB1", *b"CPN1", *b"CPI1"]);
        Ok(())
    })
}

/// The groups and leaf count of a step whose input index is grouped.
fn grouped_refs(
    record: &CommunityCandidateRecordV1,
) -> Result<(Vec<Reference>, u64), Box<dyn std::error::Error>> {
    let node = node_of(record)?;
    let CommunityInputIndexV1::Grouped {
        groups,
        total_leaf_count,
    } = node.as_input().input_index
    else {
        return Err("grouped index".into());
    };
    Ok((groups.iter().collect::<Result<_, _>>()?, total_leaf_count))
}

#[test]
fn more_than_256_inputs_are_grouped_at_the_first_slots() -> TestResult {
    run(&[shape(1, 0, 300)], &[0, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        assert_eq!((ordinal_of(all[1])?, ordinal_of(all[3])?), (32, 33));
        let (groups, leaves) = grouped_refs(all[7])?;
        assert_eq!(leaves, 300);
        assert!(groups == [decode(all[1])?, decode(all[3])?]);
        Ok(())
    })
}

#[test]
fn a_grouped_step_has_its_groups_as_children() -> TestResult {
    run(&[shape(1, 0, 300)], &[0, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        assert_eq!(
            all[7].children(),
            [all[4].key(), all[1].key(), all[3].key()]
        );
        assert_eq!(all[1].children().len(), 1 + 256);
        assert_eq!(all[3].children().len(), 1 + 44);
        assert!(all[0].children().is_empty());
        let counts = candidate.graph_counts();
        assert_eq!(counts.registrations, 20 + 7 + 4);
        assert_eq!(counts.edges, 30 + 300 + 4 + 9);
        Ok(())
    })
}

#[test]
fn a_group_records_the_step_content_as_its_consumer() -> TestResult {
    run(&[shape(0, 0, 257)], &[], normal(), &|_, candidate| {
        let all = records(candidate);
        let group = pos_core::community_lifecycle::CommunityInputGroupV1::from_canonical_cbor(
            all[0].bytes(),
        )?;
        let consumer = group.as_input().consumer_content;
        assert_eq!(consumer.record_magic, *b"CPI1");
        assert_eq!(consumer.logical_digest, all[4].logical_digest());
        assert!(all[0].producer() == CommunityRecordProducerV1::Node(decode(all[1])?));
        Ok(())
    })
}

#[test]
fn a_metadata_input_is_recorded_but_is_not_a_child() -> TestResult {
    let member = Shape {
        metadata: 1,
        ..shape(0, 1, 0)
    };
    run(&[member], &[], normal(), &|_, candidate| {
        let all = records(candidate);
        assert_eq!(all[3].children().len(), 2);
        assert_eq!(candidate.seal_candidate().additions.edges, 2 + 2);
        assert_eq!(candidate.graph_counts().edges, 30 + 1 + 1 + 2 + 3 + 3);
        Ok(())
    })
}

#[test]
fn the_measurement_and_draft_records_are_outside_the_graph_counts() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|input, candidate| {
        let outside: Vec<[u8; 4]> = (candidate.records())
            .filter(|record| !record.in_graph())
            .map(CommunityCandidateRecordV1::magic)
            .collect();
        assert_eq!(outside, [*b"CIV1", *b"CPN1", *b"CEB1", *b"CED1"]);
        let expected = expected_additions(input, candidate, GENERATION_HORIZON)?;
        assert_eq!(
            candidate.graph_counts().registrations,
            expected.registrations
        );
        assert_eq!(candidate.graph_counts().registrations, 20 + 7);
        Ok(())
    })
}

#[test]
fn the_measurement_node_is_presentation_only_over_the_civ1() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|_, candidate| {
        let all = records(candidate);
        let node = node_of(all[6])?;
        let fields = node.as_input();
        assert!(fields.kind == NodeKind::Measurement);
        let class = pos_core::RecordedDependencyClassV1::PresentationOnly;
        assert_eq!(fields.dependency_class, class);
        assert_eq!(fields.content.record_magic, *b"CIV1");
        assert_eq!(fields.content.logical_digest, all[5].logical_digest());
        assert_eq!(all[6].children(), [all[5].key(), all[3].key()]);
        Ok(())
    })
}

#[test]
fn the_state_revision_follows_the_predecessor_and_the_step() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|input, candidate| {
        let all = records(candidate);
        let revision = CommunityStateRevisionV1::from_canonical_cbor(all[2].bytes())?;
        let fields = revision.as_input();
        assert_eq!(fields.predecessor_revision_digest, Some(hash(0x50)));
        assert_eq!(fields.producer_digest, all[0].logical_digest());
        assert_eq!(fields.state_content_digest, all[1].logical_digest());
        let origin = CommunityStateProducerV1::Pass(input.reservation.pass_key);
        assert!(fields.producer_origin == origin);
        assert_eq!(fields.evidence_not_after_micros, GENERATION_HORIZON);
        Ok(())
    })
}

#[test]
fn the_civ1_binds_the_state_the_output_and_the_empty_draft_vector() -> TestResult {
    let tweak = Tweak {
        annotations: 3,
        ..normal()
    };
    run(&[shape(0, 1, 0)], &[], tweak, &|input, candidate| {
        let all = records(candidate);
        let evidence = CommunityInvocationEvidenceV1::from_canonical_cbor(all[5].bytes())?;
        let fields = evidence.as_input();
        assert_eq!(fields.next_state_content_digest, all[1].logical_digest());
        assert_eq!(
            fields.prepared_invocation_digest,
            input.members[0].prepared.digest()
        );
        assert_eq!(fields.output_usage.state_bytes, 64);
        assert_eq!(fields.output_usage.event_count, 0);
        assert_eq!(fields.validated_annotation_count, 3);
        assert_eq!(fields.validated_output_digest, hash(41));
        assert_eq!(fields.metering, input.members[0].output.metering);
        let sealed = candidate.seal_candidate();
        assert_eq!(
            fields.event_draft_vector_digest,
            sealed.event_draft_vector_digest
        );
        Ok(())
    })
}

#[test]
fn the_cms1_binds_the_new_revision_and_the_registry_progress() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|input, candidate| {
        let (index, bytes) = candidate.member_progress().next().ok_or("one progress")?;
        assert_eq!(index, 1);
        let record = CommunityMemberProgressV1::from_canonical_cbor(bytes)?;
        let fields = record.as_input();
        assert_eq!(
            fields.member_binding_digest,
            input.members[0].binding.digest()
        );
        assert_eq!(
            fields.state_revision_digest,
            records(candidate)[2].logical_digest()
        );
        assert_eq!(fields.last_step_simulation_time, Some(SIMULATION));
        assert_eq!(fields.forwarded_cursor, Seq::from_u64(CURSOR));
        assert_eq!(fields.carried_events.len(), 1);
        assert!(fields.step_chain == CommunityProgressReferenceV1::Pending(hash(0x31)));
        assert!(fields.history_input == CommunityProgressReferenceV1::Pending(hash(0x32)));
        Ok(())
    })
}

#[test]
fn the_cms1_digest_is_the_record_digest_of_its_bytes() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|_, candidate| {
        let (_, bytes) = candidate.member_progress().next().ok_or("one progress")?;
        let expected = private_digest(b"PiglorOS.Community.CMS1.v1", &[bytes]);
        let listed = candidate.seal_candidate().new_member_progress_digests;
        assert_eq!(listed.iter().collect::<Vec<_>>(), [expected]);
        Ok(())
    })
}

#[test]
fn the_head_names_the_pass_the_members_and_the_logical_head() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|input, candidate| {
        let head = CommunitySelectedHeadV1::from_canonical_cbor(candidate.selected_head())?;
        let fields = head.as_input();
        let frontier = CommunityPassFrontierV1::Committed(input.reservation.pass_key);
        assert!(fields.frontier == frontier);
        assert_eq!(fields.event_logical_head, Seq::from_u64(LOGICAL_HEAD));
        assert_eq!(fields.profile_digest, hash(64));
        let listed: Vec<Hash> = (fields.member_heads.iter())
            .map(|member| member.member_binding_digest)
            .collect();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted);
        let pairs: Vec<(Hash, Hash)> = (fields.member_heads.iter())
            .map(|m| (m.member_binding_digest, m.member_progress_digest))
            .collect();
        let (_, bytes) = candidate.member_progress().next().ok_or("progress")?;
        let own = private_digest(b"PiglorOS.Community.CMS1.v1", &[bytes]);
        let binding = input.members[0].binding.digest();
        let mut expected = vec![
            (hash(0x80), hash(0x90)),
            (hash(0x82), hash(0x92)),
            (binding, own),
        ];
        expected.sort_by_key(|pair| pair.0);
        assert_eq!(pairs, expected);
        Ok(())
    })
}

#[test]
fn the_head_digest_and_the_host_progress_are_bound() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|_, candidate| {
        let sealed = candidate.seal_candidate();
        let digest = private_digest(b"PiglorOS.Community.CSH1.v1", &[candidate.selected_head()]);
        assert_eq!(sealed.candidate_head_digest, digest);
        let host = pos_core::community_lifecycle::CommunityHostProgressV1::from_canonical_cbor(
            candidate.host_progress(),
        )?;
        assert_eq!(
            (host.host_tick(), host.simulation_time()),
            (Some(7), Some(SIMULATION))
        );
        let head = CommunitySelectedHeadV1::from_canonical_cbor(candidate.selected_head())?;
        assert_eq!(head.as_input().host_progress_digest, host.digest());
        Ok(())
    })
}

#[test]
fn the_root_carries_the_generation_horizon_and_the_counts() -> TestResult {
    run(&[shape(1, 1, 0)], &[0, 2], normal(), &|_, candidate| {
        let root = CommunityGraphRootV1::from_canonical_cbor(candidate.graph_root())?;
        let fields = root.as_input();
        assert_eq!(fields.evidence_not_after_micros, GENERATION_HORIZON);
        assert_ne!(GENERATION_HORIZON, OUTCOME_HORIZON);
        assert_eq!(fields.graph_counts, candidate.graph_counts());
        assert_eq!(fields.profile_digest, hash(64));
        let roots: Vec<Reference> = fields.roots.iter().collect::<Result<_, _>>()?;
        let revision = decode(records(candidate)[4])?;
        assert!(roots == [native(100), native(102), revision]);
        let sealed = candidate.seal_candidate();
        assert_eq!(fields.selected_head_digest, sealed.candidate_head_digest);
        assert_eq!(sealed.graph_root_digest, root.digest());
        Ok(())
    })
}

#[test]
fn the_required_nodes_are_the_prior_and_the_new_in_coordinate_order() -> TestResult {
    run(
        &[shape(1, 0, 300)],
        &[0, 2],
        normal(),
        &|input, candidate| {
            let all = records(candidate);
            let mut expected: Vec<Reference> = input.prior.required_nodes.to_vec();
            for at in [1, 3, 7, 8] {
                expected.push(decode(all[at])?);
            }
            expected.sort_unstable();
            let digests: Vec<Hash> = expected.iter().map(|node| node.node_digest).collect();
            let listed = candidate.seal_candidate().required_node_digests;
            assert_eq!(listed.iter().collect::<Vec<_>>(), digests);
            assert_eq!(digests.len(), 7);
            Ok(())
        },
    )
}

#[test]
fn the_seal_candidate_lists_each_invoked_member_in_roster_order() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(2, 1, 0)],
        &[1],
        normal(),
        &|_, candidate| {
            let all = records(candidate);
            let sealed = candidate.seal_candidate();
            let steps: Vec<Hash> = sealed.invocation_step_digests.iter().collect();
            assert_eq!(steps, [all[0].logical_digest(), all[7].logical_digest()]);
            let revisions: Vec<Hash> = sealed.new_revision_digests.iter().collect();
            assert_eq!(
                revisions,
                [all[2].logical_digest(), all[9].logical_digest()]
            );
            assert_eq!(sealed.new_member_progress_digests.len(), 2);
            assert!(sealed.factual_binding.is_none());
            assert_eq!(sealed.graph_counts, candidate.graph_counts());
            Ok(())
        },
    )
}

#[test]
fn the_manifest_digest_is_the_ced1_identity() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|_, candidate| {
        let ced1 = records(candidate)[8].logical_digest();
        let sealed = candidate.seal_candidate();
        assert_eq!(sealed.event_draft_manifest_digest, ced1);
        assert_ne!(ced1, sealed.event_draft_vector_digest);
        Ok(())
    })
}

fn plaintext_total(candidate: &CommunityPassCandidateV1) -> u64 {
    candidate.records().map(|r| r.bytes().len() as u64).sum()
}

fn external_total(input: &Input<'_>) -> u64 {
    let length = |member: &CommunityPassMemberInputV1<'_>| {
        member.prepared.to_canonical_cbor().len() + member.closure.to_canonical_cbor().len()
    };
    input
        .members
        .iter()
        .map(|member| length(member) as u64)
        .sum()
}

#[test]
fn the_additions_count_the_recorded_nodes_edges_and_record_bytes() -> TestResult {
    run(&[shape(1, 1, 2)], &[0, 2], normal(), &|input, candidate| {
        let additions = candidate.seal_candidate().additions;
        assert_eq!((additions.nodes, additions.edges), (3, 5));
        assert_eq!(additions.declared_inputs, 0);
        let bytes = plaintext_total(candidate) + external_total(input);
        assert_eq!(additions.encoded_record_bytes, bytes);
        Ok(())
    })
}

#[test]
fn the_additions_accumulate_across_members() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(1, 1, 300)],
        &[2],
        normal(),
        &|input, candidate| {
            let additions = candidate.seal_candidate().additions;
            assert_eq!(additions.nodes, 3 + 3 + 2);
            assert_eq!(additions.edges, (1 + 2) + (301 + 2 + 2));
            let bytes = plaintext_total(candidate) + external_total(input);
            assert_eq!(additions.encoded_record_bytes, bytes);
            Ok(())
        },
    )
}

fn plan(count: usize) -> CommunityAnnotationPlanV1 {
    CommunityAnnotationPlanV1 {
        records: None,
        omissions: vec![CommunityAnnotationOmissionsV1::none(); count],
        retained: vec![Vec::new(); count],
    }
}

/// A plan in which the first member keeps two of three and the second keeps
/// all three.
fn mixed_plan() -> CommunityAnnotationPlanV1 {
    let budget = CommunityAnnotationOmissionsV1::none().with_reason(Omission::AnnotationBudget);
    CommunityAnnotationPlanV1 {
        records: None,
        omissions: vec![budget, CommunityAnnotationOmissionsV1::none()],
        retained: vec![vec![0, 1], vec![0, 1, 2]],
    }
}

/// The CIV1s of a candidate, in roster order.
fn evidence_of(
    candidate: &CommunityPassCandidateV1,
) -> Result<Vec<CommunityInvocationEvidenceV1>, Error> {
    (candidate.records().filter(|r| r.magic() == *b"CIV1"))
        .map(|record| CommunityInvocationEvidenceV1::from_canonical_cbor(record.bytes()))
        .collect()
}

/// The CRR1 bindings and rows the pass should have, in binding order.
fn replay_rows(input: &Input<'_>) -> Vec<(Hash, usize)> {
    let mut rows: Vec<(Hash, usize)> = (input.members.iter())
        .map(|member| member.binding.digest())
        .zip(0..)
        .collect();
    rows.sort_by_key(|row| row.0);
    rows
}

fn replay_roster(input: &Input<'_>, rows: &[(Hash, usize)]) -> Vec<CommunityReplayMemberBindingV1> {
    rows.iter()
        .map(|row| CommunityReplayMemberBindingV1 {
            member_binding_digest: row.0,
            negotiated_tuple_digest: input.members[row.1]
                .binding
                .as_input()
                .negotiated_tuple_digest,
        })
        .collect()
}

fn replay_members<'a>(
    rows: &[(Hash, usize)],
    evidence: &'a [CommunityInvocationEvidenceV1],
    plan: &CommunityAnnotationPlanV1,
) -> Vec<CommunityReplayMemberV1<'a>> {
    rows.iter()
        .map(|row| CommunityReplayMemberV1 {
            invocation: &evidence[row.1],
            retained_annotation_count: plan.retained[row.1].len() as u64,
            omissions: plan.omissions[row.1],
        })
        .collect()
}

/// The identity of the CRR1 that `bytes` must equal, rebuilt independently.
fn rebuilt_recording(
    input: &Input<'_>,
    candidate: &CommunityPassCandidateV1,
    plan: &CommunityAnnotationPlanV1,
    bytes: &[u8],
) -> Result<Hash, Error> {
    let evidence = evidence_of(candidate)?;
    let rows = replay_rows(input);
    let roster = replay_roster(input, &rows);
    let members = replay_members(&rows, &evidence, plan);
    let expected = CommunityReplayRecordingInputV1 {
        pass_key: input.reservation.pass_key,
        due_roster: &roster,
        members: &members,
        evidence_not_after_micros: RECORDING_HORIZON,
    };
    CommunityReplayRecordingV1::validate_canonical_cbor(bytes, expected)
        .map(|record| CommunityReplayRecordingV1::digest(&record))
}

#[test]
fn the_replay_recording_names_every_civ1_and_measurement() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(1, 1, 0)],
        &[2],
        normal(),
        &|_, candidate| {
            let all = records(candidate);
            let recording = candidate.replay_recording(&plan(2))?;
            assert_eq!(recording.magic(), *b"CRR1");
            assert!(recording.kind() == Kind::ReplayReceiptOrRoot);
            assert!(recording.producer() == CommunityRecordProducerV1::Request);
            assert!(!recording.in_graph());
            let expected = [all[5].key(), all[6].key(), all[12].key(), all[13].key()];
            assert_eq!(recording.children(), expected);
            assert_eq!(
                recording.height(),
                1 + all[6].height().max(all[13].height())
            );
            Ok(())
        },
    )
}

#[test]
fn the_replay_recording_matches_an_empty_plan() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(1, 1, 0)],
        &[2],
        normal(),
        &|input, candidate| {
            let empty = plan(2);
            let recording = candidate.replay_recording(&empty)?;
            rebuilt_recording(input, candidate, &empty, recording.bytes())?;
            Ok(())
        },
    )
}

#[test]
fn the_replay_recording_binds_each_members_retained_count_and_omissions() -> TestResult {
    let tweak = Tweak {
        annotations: 3,
        ..normal()
    };
    run(
        &[shape(0, 1, 0), shape(1, 1, 0)],
        &[2],
        tweak,
        &|input, candidate| {
            let recording = candidate.replay_recording(&mixed_plan())?;
            let digest = rebuilt_recording(input, candidate, &mixed_plan(), recording.bytes())?;
            assert_eq!(recording.logical_digest(), digest);
            let retained = vec![vec![0, 1, 2], vec![0, 1]];
            let swapped = CommunityAnnotationPlanV1 {
                retained,
                ..mixed_plan()
            };
            assert!(candidate.replay_recording(&swapped).is_err());
            Ok(())
        },
    )
}

/// Plans whose lengths differ from the two members', in both directions.
fn broken_plans() -> [CommunityAnnotationPlanV1; 4] {
    let with = |omissions: usize, retained: usize| CommunityAnnotationPlanV1 {
        omissions: plan(omissions).omissions,
        retained: plan(retained).retained,
        records: None,
    };
    [with(1, 2), with(3, 2), with(2, 1), with(2, 3)]
}

#[test]
fn a_plan_that_does_not_match_the_members_is_refused() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(1, 1, 0)],
        &[2],
        normal(),
        &|_, candidate| {
            for bad in broken_plans() {
                let refused = candidate.replay_recording(&bad).err();
                assert_eq!(refused, Some(Error::InvalidBinding));
            }
            Ok(())
        },
    )
}

#[test]
fn a_roster_the_members_do_not_cover_is_refused() -> TestResult {
    let refused = Some(Error::InvalidBinding);
    assert_eq!(build_error(&[shape(0, 1, 0)], &[2], normal())?, refused);
    let unordered = [shape(1, 1, 0), shape(0, 1, 0)];
    assert_eq!(build_error(&unordered, &[], normal())?, refused);
    let repeated = [shape(0, 1, 0), shape(0, 1, 0)];
    assert_eq!(build_error(&repeated, &[], normal())?, refused);
    assert_eq!(build_error(&[], &[0], normal())?, refused);
    Ok(())
}

#[test]
fn an_overlapping_or_repeated_roster_index_is_refused() -> TestResult {
    let refused = Some(Error::InvalidBinding);
    assert_eq!(build_error(&[shape(0, 1, 0)], &[0], normal())?, refused);
    assert_eq!(build_error(&[shape(0, 1, 0)], &[1, 1], normal())?, refused);
    Ok(())
}

#[test]
fn a_roster_over_the_maximum_is_refused() -> TestResult {
    let shapes: Vec<Shape> = (0..=COMMUNITY_MAXIMUM_ROSTER_V1)
        .map(|at| shape(at, 1, 0))
        .collect();
    let refused = build_error(&shapes, &[], normal())?;
    assert_eq!(refused, Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_member_fact_that_differs_from_the_pass_is_refused() -> TestResult {
    let faults = [
        Fault::HeightsMissing,
        Fault::HeightsExtra,
        Fault::WrongClosure,
        Fault::ClosureTimeline,
        Fault::ClosureGeneration,
        Fault::MetadataHeight,
        Fault::ZeroHeight,
        Fault::ForeignClass,
    ];
    let member = Shape {
        metadata: 1,
        ..shape(0, 1, 0)
    };
    for fault in faults {
        let refused = build_error(&[member], &[], faulty(fault))?;
        assert_eq!(refused, Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn a_changed_simulation_time_schema_predecessor_or_height_is_refused() -> TestResult {
    let tweaks = [
        Tweak {
            simulation_time: SIMULATION + 1,
            ..normal()
        },
        Tweak {
            schema: hash(6),
            ..normal()
        },
        Tweak {
            predecessor: Hash::zero(),
            ..normal()
        },
        Tweak {
            predecessor_height: 0,
            ..normal()
        },
    ];
    for tweak in tweaks {
        let refused = build_error(&[shape(0, 1, 0)], &[], tweak)?;
        assert_eq!(refused, Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn a_trace_horizon_out_of_range_is_refused() -> TestResult {
    for trace_horizon in [0, OUTCOME_HORIZON + 1] {
        let tweak = Tweak {
            trace_horizon,
            ..normal()
        };
        let refused = build_error(&[shape(0, 1, 0)], &[], tweak)?;
        assert_eq!(refused, Some(Error::InvalidBinding));
    }
    Ok(())
}

/// The candidate's counts for a pass whose horizons are `horizon`.
fn counts_at(
    horizon: u64,
) -> Result<(CommunityGraphCountsV1, CommunityGraphCountsV1), Box<dyn std::error::Error>> {
    let tweak = Tweak {
        trace_horizon: 4_000,
        ..normal()
    };
    with_input(&[shape(0, 1, 0)], &[], tweak, &|input| {
        let evidence = CommunityPassEvidenceV1 {
            execution_horizon_micros: horizon,
            recording_horizon_micros: 5_000,
            ..input.evidence
        };
        let reservation = CommunityReservationInputV1 {
            evidence_not_after_micros: horizon,
            ..input.reservation
        };
        let changed = Input {
            reservation,
            evidence,
            ..*input
        };
        let candidate = CommunityPassCandidateV1::build(&changed)?;
        Ok((
            candidate.graph_counts(),
            expected_additions(input, &candidate, horizon)?,
        ))
    })
}

#[test]
fn narrow_horizons_are_accepted_and_size_the_artifacts_exactly() -> TestResult {
    let (narrow, expected) = counts_at(9_000)?;
    let (wide, _) = counts_at(GENERATION_HORIZON)?;
    assert_eq!(narrow.artifact_bytes, expected.artifact_bytes);
    assert_eq!(narrow.registration_bytes, expected.registration_bytes);
    assert!(narrow.artifact_bytes < wide.artifact_bytes);
    assert_eq!(narrow.registration_bytes, wide.registration_bytes);
    Ok(())
}

#[test]
fn an_unnamed_draft_fragment_is_refused() -> TestResult {
    let refused = change_error(&|input| {
        let broken = CommunityMaterializationReferenceV1 {
            attestation_address: Hash::zero(),
            ..materialization()
        };
        let changed = Input {
            event_draft_materialization: broken,
            ..*input
        };
        CommunityPassCandidateV1::build(&changed).err()
    })?;
    assert_eq!(refused, Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_prior_graph_over_a_maximum_or_overflowing_is_refused() -> TestResult {
    for registrations in [4_096, u64::MAX] {
        let refused = change_error(&|input| {
            let counts = CommunityGraphCountsV1 {
                registrations,
                ..prior_counts()
            };
            let prior = CommunityPassPriorV1 {
                graph_counts: counts,
                ..input.prior
            };
            CommunityPassCandidateV1::build(&Input { prior, ..*input }).err()
        })?;
        assert!(refused.is_some());
    }
    Ok(())
}

fn with_required(nodes: &[Reference]) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    change_error(&|input| {
        let prior = CommunityPassPriorV1 {
            required_nodes: nodes,
            ..input.prior
        };
        CommunityPassCandidateV1::build(&Input { prior, ..*input }).err()
    })
}

#[test]
fn a_required_node_that_is_not_sound_is_refused() -> TestResult {
    let refused = Some(Error::InvalidBinding);
    let bad = [
        vec![Reference {
            store_incarnation: [8; 16],
            ..native(1)
        }],
        vec![Reference {
            node_digest: Hash::zero(),
            ..native(1)
        }],
        vec![Reference {
            producer_ordinal: 0,
            ..native(1)
        }],
        vec![
            native(1),
            Reference {
                node_digest: hash(0xee),
                ..native(1)
            },
        ],
    ];
    for nodes in bad {
        assert_eq!(with_required(&nodes)?, refused);
    }
    assert_eq!(with_required(&[native(1), native(1)])?, None);
    Ok(())
}

#[test]
fn exactly_the_most_required_nodes_a_cpd1_lists_are_accepted() -> TestResult {
    let nodes = distinct_nodes(MAX_COMMUNITY_REQUIRED_NODES_V1 - 2);
    assert_eq!(with_required(&nodes)?, None);
    Ok(())
}

/// `count` prior nodes at distinct coordinates.
fn distinct_nodes(count: usize) -> Vec<Reference> {
    (0..count)
        .zip(0_u32..)
        .map(|(at, ordinal)| Reference {
            node_ordinal: ordinal,
            node_digest: indexed(at),
            ..native(1)
        })
        .collect()
}

#[test]
fn more_required_nodes_than_a_cpd1_lists_are_refused() -> TestResult {
    let nodes = distinct_nodes(MAX_COMMUNITY_REQUIRED_NODES_V1 - 1);
    assert_eq!(with_required(&nodes)?, Some(Error::BoundsExceeded));
    Ok(())
}

#[test]
fn a_registration_that_is_not_a_ces1_is_refused() -> TestResult {
    let refused = build_error(&[shape(0, 1, 0)], &[], faulty(Fault::ForeignClass))?;
    assert_eq!(refused, Some(Error::InvalidBinding));
    Ok(())
}

fn trace_error(trace: u64, outcome: u64) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    let tweak = Tweak {
        trace_horizon: trace,
        ..normal()
    };
    with_input(&[shape(0, 1, 0)], &[], tweak, &|input| {
        let reservation = CommunityReservationInputV1 {
            evidence_not_after_micros: outcome,
            ..input.reservation
        };
        Ok(CommunityPassCandidateV1::build(&Input {
            reservation,
            ..*input
        })
        .err())
    })
}

#[test]
fn the_trace_horizon_bounds_are_inclusive() -> TestResult {
    let maximum = u64::MAX / 2;
    assert_eq!(trace_error(1, OUTCOME_HORIZON)?, None);
    assert_eq!(trace_error(maximum, maximum)?, None);
    assert_eq!(
        trace_error(0, OUTCOME_HORIZON)?,
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        trace_error(maximum + 1, maximum)?,
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn a_predecessor_of_height_one_is_accepted_and_sets_the_revision_heights() -> TestResult {
    let tweak = Tweak {
        predecessor_height: 1,
        ..normal()
    };
    run(&[shape(0, 1, 0)], &[], tweak, &|_, candidate| {
        let all = records(candidate);
        assert_eq!(all[2].height(), 4);
        assert_eq!(all[4].height(), 5);
        Ok(())
    })
}

#[test]
fn a_full_roster_is_accepted() -> TestResult {
    let shapes: Vec<Shape> = (0..COMMUNITY_MAXIMUM_ROSTER_V1)
        .map(|at| shape(at, 1, 0))
        .collect();
    assert_eq!(build_error(&shapes, &[], normal())?, None);
    Ok(())
}

#[test]
fn a_group_of_metadata_leaves_is_two_high() -> TestResult {
    let member = Shape {
        metadata: 44,
        ..shape(0, 0, 256)
    };
    run(&[member], &[], normal(), &|_, candidate| {
        let all = records(candidate);
        assert_eq!(all[3].children().len(), 1);
        assert_eq!(all[3].height(), 2);
        assert_eq!(all[1].height(), 6);
        Ok(())
    })
}

#[test]
fn the_cpi1_binds_the_generation_horizon_and_the_rule_bundle() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|input, candidate| {
        let member = &input.members[0];
        let all = records(candidate);
        let step = |rule: Hash, horizon: u64| {
            CommunityInvocationStepV1::new(
                input.reservation.pass_key,
                member.binding,
                member.prepared,
                rule,
                horizon,
            )
        };
        assert!(step(hash(73), GENERATION_HORIZON)?
            .validate_canonical_cbor(all[0].bytes())
            .is_ok());
        assert!(step(hash(73), OUTCOME_HORIZON)?
            .validate_canonical_cbor(all[0].bytes())
            .is_err());
        assert!(step(hash(74), GENERATION_HORIZON)?
            .validate_canonical_cbor(all[0].bytes())
            .is_err());
        Ok(())
    })
}

#[test]
fn the_state_records_have_their_identities_and_contents() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|input, candidate| {
        let all = records(candidate);
        let content = CommunityStateContentV1::from_canonical_cbor(all[1].bytes())?;
        assert_eq!(content.schema_digest(), hash(5));
        assert_eq!(content.state_bytes(), [7; 64]);
        let state_id = private_digest(b"PiglorOS.Community.CSC1.v1", &[all[1].bytes()]);
        let revision_id = private_digest(b"PiglorOS.Community.CSR1.v1", &[all[2].bytes()]);
        assert_eq!(
            (all[1].logical_digest(), all[2].logical_digest()),
            (state_id, revision_id)
        );
        let revision = CommunityStateRevisionV1::from_canonical_cbor(all[2].bytes())?;
        let binding = input.members[0].binding;
        assert_eq!(revision.as_input().member_binding_digest, binding.digest());
        let owner = binding.as_input().protected_owner_binding_digest;
        assert_eq!(revision.as_input().protected_owner_binding_digest, owner);
        Ok(())
    })
}

#[test]
fn the_annotation_context_names_its_member_and_its_trace_horizon() -> TestResult {
    let tweak = Tweak {
        trace_horizon: OUTCOME_HORIZON / 2,
        ..normal()
    };
    run(&[shape(0, 1, 0)], &[], tweak, &|input, candidate| {
        let context = candidate.annotation_contexts()[0];
        assert_eq!(
            context.member_binding_digest,
            input.members[0].binding.digest()
        );
        assert_eq!(context.evidence_not_after_micros, OUTCOME_HORIZON / 2);
        Ok(())
    })
}

#[test]
fn a_group_has_its_cib1_and_its_leaves_as_children() -> TestResult {
    run(&[shape(0, 0, 300)], &[1, 2], normal(), &|_, candidate| {
        let all = records(candidate);
        let leaf = |at: usize| key_of(*b"CES1", indexed(at));
        let mut expected = vec![all[0].key()];
        expected.extend((0..256).map(leaf));
        assert_eq!(all[1].children(), expected);
        let tail: Vec<_> = (256..300).map(leaf).collect();
        assert_eq!(all[3].children()[1..], tail);
        Ok(())
    })
}

#[test]
fn each_members_records_bind_its_own_values() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(1, 1, 0)],
        &[2],
        normal(),
        &|input, candidate| {
            let all = records(candidate);
            let member = &input.members[1];
            let revision = CommunityStateRevisionV1::from_canonical_cbor(all[9].bytes())?;
            let owner = member.binding.as_input().protected_owner_binding_digest;
            assert_eq!(revision.as_input().protected_owner_binding_digest, owner);
            let civ1 = CommunityInvocationEvidenceV1::from_canonical_cbor(all[12].bytes())?;
            assert_eq!(civ1.as_input().invocation_id, [9; 16]);
            let tuple = member.binding.as_input().negotiated_tuple_digest;
            assert_eq!(civ1.as_input().negotiated_tuple_digest, tuple);
            let first = input.members[0].binding.as_input().negotiated_tuple_digest;
            assert_ne!(tuple, first);
            Ok(())
        },
    )
}

#[test]
fn the_replay_children_follow_the_binding_digest_order() -> TestResult {
    let shapes = [shape(0, 1, 0), shape(1, 1, 0), shape(2, 1, 0)];
    run(&shapes, &[], normal(), &|input, candidate| {
        let all = records(candidate);
        let mut order: Vec<usize> = (0..3).collect();
        order.sort_by_key(|at| input.members[*at].binding.digest());
        let expected: Vec<_> = order
            .iter()
            .flat_map(|at| [all[7 * at + 5].key(), all[7 * at + 6].key()])
            .collect();
        let recording = candidate.replay_recording(&plan(3))?;
        assert_eq!(recording.children(), expected);
        Ok(())
    })
}

#[test]
fn the_replay_height_follows_the_tallest_measurement() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(1, 0, 6)],
        &[2],
        normal(),
        &|_, candidate| {
            let all = records(candidate);
            assert_eq!((all[6].height(), all[13].height()), (5, 7));
            assert_eq!(candidate.replay_recording(&plan(2))?.height(), 8);
            Ok(())
        },
    )
}

#[test]
fn members_with_equal_state_share_a_csc1_key_but_keep_their_records() -> TestResult {
    let tweak = Tweak {
        same_state: true,
        ..normal()
    };
    run(
        &[shape(0, 1, 0), shape(1, 1, 0)],
        &[2],
        tweak,
        &|_, candidate| {
            let all = records(candidate);
            assert_eq!(all[1].key(), all[8].key());
            assert_ne!(all[2].key(), all[9].key());
            assert_eq!(all[2].children()[0], all[9].children()[0]);
            Ok(())
        },
    )
}

#[test]
fn one_invoked_member_with_a_full_retained_roster_is_refused() -> TestResult {
    let full: Vec<u8> = (1_u8..).take(COMMUNITY_MAXIMUM_ROSTER_V1).collect();
    let refused = build_error(&[shape(0, 1, 0)], &full, normal())?;
    assert_eq!(refused, Some(Error::InvalidBinding));
    let fits = &full[..COMMUNITY_MAXIMUM_ROSTER_V1 - 1];
    assert_eq!(build_error(&[shape(0, 1, 0)], fits, normal())?, None);
    Ok(())
}

fn counts_with(field: usize) -> CommunityGraphCountsV1 {
    let mut values = [0, 0, 0, 1, 0, 0];
    values[field] = u64::MAX;
    CommunityGraphCountsV1 {
        registrations: values[0] + u64::from(field != 0),
        edges: values[1],
        keys: values[2],
        maximum_depth: values[3],
        registration_bytes: values[4],
        artifact_bytes: values[5],
    }
}

#[test]
fn every_prior_count_at_its_ceiling_is_refused_without_overflow() -> TestResult {
    for field in 0..6 {
        let refused = change_error(&|input| {
            let prior = CommunityPassPriorV1 {
                graph_counts: counts_with(field),
                ..input.prior
            };
            CommunityPassCandidateV1::build(&Input { prior, ..*input }).err()
        })?;
        assert_eq!(refused, Some(Error::BoundsExceeded));
    }
    Ok(())
}

#[test]
fn the_draft_records_decode_to_the_empty_vector() -> TestResult {
    run(&[shape(0, 1, 0)], &[], normal(), &|input, candidate| {
        let all = records(candidate);
        let fragment = CommunityEventDraftFragmentV1::from_canonical_cbor(all[7].bytes())?;
        assert_eq!(fragment.as_input().fragment_bytes, [0x80]);
        let manifest = CommunityEventDraftManifestV1::from_canonical_cbor(all[8].bytes())?;
        let fields = manifest.as_input();
        assert!(fields.pass_key == input.reservation.pass_key);
        assert_eq!((fields.draft_count, fields.total_plaintext_bytes), (0, 1));
        assert_eq!(fields.fragments.len(), 1);
        assert_eq!(fields.fragments[0].fragment_digest, all[7].logical_digest());
        assert!(fields.fragments[0].materialization == materialization());
        Ok(())
    })
}

#[test]
fn the_seal_progress_digests_follow_the_member_order() -> TestResult {
    run(
        &[shape(0, 1, 0), shape(2, 1, 0)],
        &[1],
        normal(),
        &|_, candidate| {
            let expected: Vec<Hash> = candidate
                .member_progress()
                .map(|(_, bytes)| private_digest(b"PiglorOS.Community.CMS1.v1", &[bytes]))
                .collect();
            let listed = candidate.seal_candidate().new_member_progress_digests;
            assert_eq!(listed.iter().collect::<Vec<_>>(), expected);
            Ok(())
        },
    )
}

fn horizon_error(
    recording: u64,
    outcome: u64,
    execution: u64,
) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    let tweak = Tweak {
        trace_horizon: 1,
        ..normal()
    };
    with_input(&[shape(0, 1, 0)], &[], tweak, &|input| {
        let evidence = CommunityPassEvidenceV1 {
            execution_horizon_micros: execution,
            recording_horizon_micros: recording,
            ..input.evidence
        };
        let reservation = CommunityReservationInputV1 {
            evidence_not_after_micros: outcome,
            ..input.reservation
        };
        Ok(CommunityPassCandidateV1::build(&Input {
            reservation,
            evidence,
            ..*input
        })
        .err())
    })
}

#[test]
fn the_recording_outcome_and_generation_horizons_must_be_ordered() -> TestResult {
    assert_eq!(horizon_error(5, 5, 5)?, None);
    assert_eq!(horizon_error(4, 5, 6)?, None);
    let refused = Some(Error::InvalidBinding);
    assert_eq!(horizon_error(6, 5, 7)?, refused);
    assert_eq!(horizon_error(4, 6, 5)?, refused);
    Ok(())
}

/// The error a build gives when the retained members are replaced.
fn retained_error(
    members: &[CommunityRetainedMemberV1],
) -> Result<Option<Error>, Box<dyn std::error::Error>> {
    with_input(&[shape(0, 1, 0)], &[1], normal(), &|input| {
        let size = 1 + members.len();
        let changed = Input {
            retained: members,
            roster_size: size,
            ..*input
        };
        Ok(CommunityPassCandidateV1::build(&changed).err())
    })
}

fn kept_member(index: u8) -> CommunityRetainedMemberV1 {
    retained(&[index]).members[0]
}

#[test]
fn a_sound_retained_member_is_accepted() -> TestResult {
    assert_eq!(retained_error(&[kept_member(1)])?, None);
    Ok(())
}

#[test]
fn a_retained_root_outside_the_selected_closure_or_the_store_is_refused() -> TestResult {
    let good = kept_member(1);
    let foreign = Reference {
        store_incarnation: [8; 16],
        ..good.root
    };
    for root in [native(50), foreign] {
        let case = CommunityRetainedMemberV1 { root, ..good };
        assert_eq!(retained_error(&[case])?, Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn a_retained_head_with_a_zero_digest_is_refused() -> TestResult {
    let outcome = with_input(&[shape(1, 1, 0)], &[0], normal(), &|input| {
        let good = input.retained[0];
        let head = |binding: Hash, progress: Hash| CommunityMemberHeadV1 {
            member_binding_digest: binding,
            member_progress_digest: progress,
        };
        let heads = [
            good.head,
            head(good.head.member_binding_digest, Hash::zero()),
            head(Hash::zero(), hash(1)),
        ];
        Ok(heads.map(|head| {
            let case = [CommunityRetainedMemberV1 { head, ..good }];
            let changed = Input {
                retained: &case,
                ..*input
            };
            CommunityPassCandidateV1::build(&changed).err()
        }))
    })?;
    let refused = Some(Error::InvalidBinding);
    assert_eq!(outcome, [None, refused, refused]);
    Ok(())
}

#[test]
fn a_roster_size_that_differs_from_the_members_is_refused() -> TestResult {
    let outcome = with_input(&[shape(0, 1, 0)], &[1], normal(), &|input| {
        let changed = Input {
            roster_size: input.roster_size + 1,
            ..*input
        };
        Ok(CommunityPassCandidateV1::build(&changed).err())
    })?;
    assert_eq!(outcome, Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_binding_digest_shared_by_two_members_is_refused() -> TestResult {
    let refused = Some(Error::InvalidBinding);
    let twin = CommunityRetainedMemberV1 {
        roster_index: 2,
        ..kept_member(1)
    };
    assert_eq!(retained_error(&[kept_member(1), twin])?, refused);
    let invoked = with_input(&[shape(0, 1, 0)], &[1], normal(), &|input| {
        let head = CommunityMemberHeadV1 {
            member_binding_digest: input.members[0].binding.digest(),
            member_progress_digest: hash(1),
        };
        let clash = CommunityRetainedMemberV1 {
            head,
            ..kept_member(1)
        };
        let changed = Input {
            retained: &[clash],
            ..*input
        };
        Ok(CommunityPassCandidateV1::build(&changed).err())
    })?;
    assert_eq!(invoked, refused);
    Ok(())
}

#[test]
fn a_raw_recording_deadline_above_the_outcome_horizon_is_refused() -> TestResult {
    let refused = horizon_error(OUTCOME_HORIZON + 1, OUTCOME_HORIZON, GENERATION_HORIZON)?;
    assert_eq!(refused, Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn two_retained_members_sharing_a_root_are_refused() -> TestResult {
    let first = kept_member(1);
    let head = CommunityMemberHeadV1 {
        member_binding_digest: hash(0x99),
        member_progress_digest: hash(0x98),
    };
    let twin = CommunityRetainedMemberV1 {
        roster_index: 2,
        head,
        ..first
    };
    assert_eq!(retained_error(&[first, twin])?, Some(Error::InvalidBinding));
    Ok(())
}

fn relabelled<'a>(
    member: &CommunityPassMemberInputV1<'a>,
    roster_index: usize,
) -> CommunityPassMemberInputV1<'a> {
    CommunityPassMemberInputV1 {
        roster_index,
        ..*member
    }
}

#[test]
fn a_roster_index_is_the_rank_of_the_binding_digest() -> TestResult {
    let outcome = with_input(&[shape(0, 1, 0), shape(1, 1, 0)], &[], normal(), &|input| {
        let (first, second) = (input.members[0], input.members[1]);
        let wrong = [relabelled(&second, 0), relabelled(&first, 1)];
        let changed = Input {
            members: &wrong,
            ..*input
        };
        Ok((
            CommunityPassCandidateV1::build(input).err(),
            CommunityPassCandidateV1::build(&changed).err(),
        ))
    })?;
    assert_eq!(outcome, (None, Some(Error::InvalidBinding)));
    Ok(())
}

#[test]
fn a_retained_index_is_the_rank_of_its_binding_digest() -> TestResult {
    let outcome = with_input(&[shape(0, 1, 0)], &[1], normal(), &|input| {
        let member = CommunityPassMemberInputV1 {
            roster_index: 1,
            ..input.members[0]
        };
        let kept = CommunityRetainedMemberV1 {
            roster_index: 0,
            ..input.retained[0]
        };
        let changed = Input {
            members: &[member],
            retained: &[kept],
            ..*input
        };
        Ok(CommunityPassCandidateV1::build(&changed).err())
    })?;
    assert_eq!(outcome, Some(Error::InvalidBinding));
    Ok(())
}
