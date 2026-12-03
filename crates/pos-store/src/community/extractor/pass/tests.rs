//! The pass form of the extractor over the records the pass candidate
//! builds, protected under real keys.
//!
//! Each case edits the plan of one admitted pass and expects the extractor to
//! refuse exactly that edit.

use std::collections::BTreeMap;

use pos_core::community_lifecycle::{
    ArtifactRefV1, CommunityAnnotationItemV1, CommunityAnnotationManifestV1,
    CommunityAnnotationOmissionsV1, CommunityArtifactKindV1 as Kind,
    CommunityArtifactOperationV1 as Operation, CommunityArtifactPurposeV1 as Purpose,
    CommunityContentReferenceV1, CommunityDigestListV1, CommunityEventDraftFragmentInputV1,
    CommunityEventDraftFragmentV1, CommunityEventDraftManifestV1, CommunityGraphRootInputV1,
    CommunityGraphRootV1, CommunityInputGroupInputV1, CommunityInputGroupV1, CommunityInputIndexV1,
    CommunityInvocationEvidenceInputV1, CommunityInvocationEvidenceV1, CommunityInvocationStepV1,
    CommunityLifecycleErrorV1 as Error, CommunityLocatorProducerV1, CommunityMemberBindingInputV1,
    CommunityMemberBindingV1, CommunityMemberHeadV1, CommunityMemberHeadsV1,
    CommunityMemberSlotsV1, CommunityMetadataLocatorV1, CommunityMetadataSchemaV1,
    CommunityNativeNodeInputV1, CommunityNativeNodeKindV1 as NodeKind,
    CommunityNativeNodeReferenceV1 as Reference, CommunityNativeNodeReferencesV1,
    CommunityNativeNodeV1, CommunityPassFrontierV1, CommunityPassKeyV1,
    CommunityPreparedInvocationInputV1, CommunityPreparedInvocationV1, CommunityRecordKindsV1,
    CommunityReplayMemberBindingV1, CommunityReplayMemberV1, CommunityReplayRecordingInputV1,
    CommunityReplayRecordingV1, CommunityReservationInputV1, CommunitySelectedHeadInputV1,
    CommunitySelectedHeadV1, CommunitySourceClosureInputV1, CommunitySourceClosureV1,
    CommunityStateProducerV1, CommunityStateRevisionInputV1, CommunityStateRevisionV1,
    CommunityTypedInputRefV1 as Typed, CommunityTypedInputRefsV1, MeteringV1, TimelinePositionV1,
};
use pos_core::{
    ArtifactChildEdgeV1, ArtifactRegistrationV1, AuthorityTrustRootSealV1, ErasureArtifactClassV1,
    Hash, ImplementationKeyV1, RecordedDependencyClassV1, Seq, TimelineId,
};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::super::{
    prepare_community_artifact_batch_v1, CommunityArtifactBatchFormV1, CommunityArtifactBatchV1,
    CommunityArtifactRecordInputV1,
};
use super::{CommunityPassBatchInputV1, CommunityRetainedRecordV1};
use crate::community::pass_candidate::{
    CommunityCandidateRecordV1, CommunityPassCandidateInputV1, CommunityPassCandidateV1,
    CommunityPassEvidenceV1, CommunityPassHostV1, CommunityPassMemberInputV1, CommunityPassPriorV1,
    CommunityPassProgressV1, CommunityPassWorkerOutputV1, CommunityRetainedMemberV1,
};
use crate::community::pass_seal::CommunityAnnotationPlanV1;
use crate::community::protection::{
    CommunityArtifactProtectorV1, CommunityProtectedRecordV1, CommunityProtectionCohortV1,
    CommunityRecordEvidenceV1,
};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
type TestResult = Fallible<()>;
type Key = ([u8; 4], Hash);

const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();
const T: TimelineId = TimelineId::from_ulid(Ulid::from_bytes([1; 16]));
const G: [u8; 16] = [2; 16];
const INCARNATION: [u8; 16] = [3; 16];
const PRODUCER: u64 = 9;
const GENERATION_HORIZON: u64 = u64::MAX / 2;
const OUTCOME_HORIZON: u64 = u64::MAX / 4;
const RECORDING_HORIZON: u64 = u64::MAX / 5;
const TRACE_HORIZON: u64 = u64::MAX / 6;
const SIMULATION: u64 = 1_000;
const MEMBER_OWNER: u8 = 23;

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn indexed(index: usize) -> Hash {
    let mut bytes = [9; 32];
    bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
    Hash::from_bytes(bytes)
}

/// The registration address a retained record of that digest has.
fn address_of(digest: Hash) -> Hash {
    let mut bytes = *digest.as_bytes();
    bytes[31] ^= 0x5a;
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

fn artifact(index: usize) -> Typed<'static> {
    let digest = indexed(index);
    Typed::Artifact {
        owner_reference: hash(10),
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: digest,
        registration_address: address_of(digest),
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
    /// Annotations the invocation validates, all retained.
    annotations: usize,
}

const fn shape(roster_index: usize, natives: u8, artifacts: usize) -> Shape {
    Shape {
        roster_index,
        natives,
        artifacts,
        metadata: 0,
        annotations: 0,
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

/// The inputs in canonical order: native nodes, artifacts, then metadata.
fn refs(shape: &Shape) -> Vec<Typed<'static>> {
    (0..shape.natives)
        .map(|ordinal| Typed::Native(native(ordinal)))
        .chain((0..shape.artifacts).map(artifact))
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

fn prepared_input(
    member: Hash,
    closure: Hash,
    payload: &[u8],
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
        simulation_time: SIMULATION,
        watchdog_epochs: 3,
    }
}

fn output(state: u8) -> CommunityPassWorkerOutputV1 {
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
        validated_annotation_count: 0,
    }
}

fn pass_key() -> Result<CommunityPassKeyV1, Error> {
    CommunityPassKeyV1::new(T, G, 5)
}

fn reservation() -> Result<CommunityReservationInputV1, Error> {
    Ok(CommunityReservationInputV1 {
        pass_key: pass_key()?,
        request_digest: hash(60),
        native_producer_ordinal: PRODUCER,
        predecessor_head_digest: hash(61),
        roster_digest: hash(62),
        prepared_input_set_digest: hash(63),
        profile_digest: hash(64),
        evidence_not_after_micros: OUTCOME_HORIZON,
    })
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

/// The data the borrowed candidate input points into.
struct Owned {
    key: ImplementationKeyV1,
    entries: Vec<String>,
    payload: Vec<u8>,
    heights: Vec<Vec<u64>>,
    outputs: Vec<CommunityPassWorkerOutputV1>,
    inputs: Vec<Vec<Typed<'static>>>,
}

fn owned(shapes: &[Shape]) -> Fallible<Owned> {
    let inputs: Vec<Vec<Typed<'static>>> = shapes.iter().map(refs).collect();
    Ok(Owned {
        key: ImplementationKeyV1::new("plugin-a".into(), "host-v1".into(), hash(4))?,
        entries: (shapes.iter())
            .map(|shape| format!("entry-{:02}", shape.roster_index))
            .collect(),
        payload: vec![6_u8; 300],
        heights: (inputs.iter())
            .map(|list| {
                list.iter()
                    .enumerate()
                    .map(|(at, input)| match input {
                        Typed::Native(_) | Typed::Artifact { .. } => 1 + at as u64 % 5,
                        _ => 0,
                    })
                    .collect()
            })
            .collect(),
        outputs: (7_u8..)
            .zip(shapes)
            .map(|(state, shape)| CommunityPassWorkerOutputV1 {
                validated_annotation_count: shape.annotations as u64,
                ..output(state)
            })
            .collect(),
        inputs,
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
                protected_owner_binding_digest: hash(MEMBER_OWNER),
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

/// The records every member of a fixture is built from.
struct Parts<'a> {
    owned: &'a Owned,
    bindings: Vec<CommunityMemberBindingV1<'a>>,
    closures: Vec<CommunitySourceClosureV1<'a>>,
    prepared: Vec<CommunityPreparedInvocationV1<'a>>,
}

fn parts(owned: &Owned) -> Result<Parts<'_>, Error> {
    let bindings = bindings(owned)?;
    let closures = closures(owned)?;
    let prepared = bindings
        .iter()
        .zip(&closures)
        .map(|(binding, closure)| {
            CommunityPreparedInvocationV1::new(prepared_input(
                binding.digest(),
                closure.digest(),
                &owned.payload,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Parts {
        owned,
        bindings,
        closures,
        prepared,
    })
}

fn member_inputs<'a>(
    shapes: &[Shape],
    parts: &'a Parts<'a>,
    ranks: &[usize],
) -> Vec<CommunityPassMemberInputV1<'a>> {
    let mut members: Vec<CommunityPassMemberInputV1<'a>> = shapes
        .iter()
        .enumerate()
        .map(|(at, _)| CommunityPassMemberInputV1 {
            roster_index: ranks[at],
            binding: &parts.bindings[at],
            prepared: &parts.prepared[at],
            closure: &parts.closures[at],
            input_heights: &parts.owned.heights[at],
            predecessor_revision_digest: hash(0x50),
            predecessor_revision_height: 4,
            output: &parts.owned.outputs[at],
            progress: CommunityPassProgressV1 {
                forwarded_cursor: Seq::from_u64(5),
                carried_events:
                    pos_core::community_lifecycle::CommunityCarriedEventsV1::from_events(&[]),
                step_chain: pos_core::community_lifecycle::CommunityProgressReferenceV1::Pending(
                    hash(0x31),
                ),
                history_input: pos_core::community_lifecycle::CommunityProgressReferenceV1::Pending(
                    hash(0x32),
                ),
            },
            trace_horizon_micros: TRACE_HORIZON,
        })
        .collect();
    members.sort_by_key(|member| member.roster_index);
    members
}

/// The roster rank of each invoked member and each retained one. The
/// candidate requires an index to be the member's binding-digest rank, so the
/// indexes follow the digest order and not the order of `shapes`.
fn ranks_of(parts: &Parts<'_>, kept: &[u8]) -> (Vec<usize>, Vec<usize>) {
    let invoked: Vec<Hash> = parts
        .bindings
        .iter()
        .map(CommunityMemberBindingV1::digest)
        .collect();
    let retained: Vec<Hash> = kept.iter().map(|index| hash(0x80 + *index)).collect();
    let mut all: Vec<Hash> = invoked.iter().chain(&retained).copied().collect();
    all.sort_unstable();
    let rank = |digest: &Hash| all.iter().position(|known| known == digest).unwrap_or(0);
    (
        invoked.iter().map(rank).collect(),
        retained.iter().map(rank).collect(),
    )
}

fn kept_members(kept: &[u8], ranks: &[usize]) -> Vec<CommunityRetainedMemberV1> {
    kept.iter()
        .zip(ranks)
        .map(|(index, rank)| CommunityRetainedMemberV1 {
            roster_index: *rank,
            head: CommunityMemberHeadV1 {
                member_binding_digest: hash(0x80 + *index),
                member_progress_digest: hash(0x90 + *index),
            },
            root: native(100 + *index),
        })
        .collect()
}

fn materialization() -> pos_core::community_lifecycle::CommunityMaterializationReferenceV1 {
    pos_core::community_lifecycle::CommunityMaterializationReferenceV1 {
        owner_reference: hash(44),
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        object_address: hash(45),
        artifact_digest: hash(46),
        registration_address: hash(47),
        attestation_address: hash(48),
    }
}

/// The lane of a record: its key's purpose and horizon.
type Lane = (Purpose, u64);

const EXECUTION: Lane = (Purpose::ExecutionState, GENERATION_HORIZON);
const MEASURED: Lane = (Purpose::ExecutionState, RECORDING_HORIZON);
const ANNOTATED: Lane = (Purpose::ExecutionState, TRACE_HORIZON);
const REPLAY: Lane = (Purpose::ReplayEvidence, RECORDING_HORIZON);
const TRACE: Lane = (Purpose::PresentationTrace, TRACE_HORIZON);

/// One plaintext record to protect.
#[derive(Clone)]
struct Item {
    magic: [u8; 4],
    kind: Kind,
    lane: Lane,
    bytes: Vec<u8>,
    digest: Hash,
    children: Vec<Key>,
    /// The record is protected but left out of the batch.
    omit: bool,
    node: Option<(NodeKind, Reference)>,
    /// Edges the ARD1 lists beyond its children.
    extra: Vec<ArtifactChildEdgeV1>,
    /// The CAR1 provenance, when it is not the pass's.
    provenance: Option<Hash>,
}

/// A record the batch lists as a child without republishing it.
#[derive(Clone)]
struct Kept {
    key: Key,
    edge: ArtifactChildEdgeV1,
    in_closure: bool,
    registered: bool,
}

/// The facts every record is bound to.
#[derive(Clone, Copy)]
struct Facts {
    pass_key: CommunityPassKeyV1,
    profile: Hash,
    producer: u64,
    owner: Hash,
    cover: Hash,
    provenance: Hash,
    authorization: Hash,
    current: Hash,
    expected: Hash,
}

struct Plan {
    items: Vec<Item>,
    kept: Vec<Kept>,
    root: Vec<u8>,
    head: Vec<u8>,
    facts: Facts,
    members: Vec<Hash>,
    spares: BTreeMap<&'static str, Vec<u8>>,
}

fn node_facts(record: &CommunityCandidateRecordV1) -> Fallible<Option<(NodeKind, Reference)>> {
    if record.magic() != *b"CPN1" {
        return Ok(None);
    }
    let node = CommunityNativeNodeV1::from_canonical_cbor(record.bytes())?;
    Ok(Some((node.as_input().kind, node.reference())))
}

fn lane_of(magic: [u8; 4], node: Option<(NodeKind, Reference)>) -> Lane {
    match &magic {
        b"CIV1" | b"CRR1" => REPLAY,
        b"CAT1" => TRACE,
        _ => node_lane(node),
    }
}

fn node_lane(node: Option<(NodeKind, Reference)>) -> Lane {
    match node.map(|(kind, _)| kind) {
        Some(NodeKind::Measurement) => MEASURED,
        Some(NodeKind::Annotation) => ANNOTATED,
        _ => EXECUTION,
    }
}

fn item_of(record: &CommunityCandidateRecordV1) -> Fallible<Item> {
    let node = node_facts(record)?;
    Ok(Item {
        magic: record.magic(),
        kind: record.kind(),
        lane: lane_of(record.magic(), node),
        bytes: record.bytes().to_vec(),
        digest: record.logical_digest(),
        children: (record.children().iter())
            .map(|child| (child.magic, child.logical_digest))
            .collect(),
        omit: false,
        node,
        extra: Vec::new(),
        provenance: None,
    })
}

fn plain_item(magic: [u8; 4], kind: Kind, bytes: &[u8], digest: Hash, children: Vec<Key>) -> Item {
    Item {
        magic,
        kind,
        lane: EXECUTION,
        bytes: bytes.to_vec(),
        digest,
        children,
        omit: false,
        node: None,
        extra: Vec::new(),
        provenance: None,
    }
}

/// The plan keeps each member's annotations in the candidate's order, which is the binding-digest
/// order and not the order of `shapes`.
fn annotation_plan(shapes: &[Shape], parts: &Parts<'_>) -> CommunityAnnotationPlanV1 {
    let mut ranked: Vec<usize> = (0..shapes.len()).collect();
    ranked.sort_by_key(|at| parts.bindings[*at].digest());
    CommunityAnnotationPlanV1 {
        records: None,
        omissions: vec![CommunityAnnotationOmissionsV1::none(); shapes.len()],
        retained: (ranked.iter())
            .map(|at| (0..shapes[*at].annotations).collect())
            .collect(),
    }
}

/// The retained records every unresolved child and retained root needs.
fn kept_for(items: &[Item], kept: &[u8]) -> Vec<Kept> {
    let known: Vec<Key> = items.iter().map(|item| (item.magic, item.digest)).collect();
    let roots = kept
        .iter()
        .map(|index| (*b"CPN1", native(100 + *index).node_digest));
    let mut wanted: Vec<Key> = items
        .iter()
        .flat_map(|item| item.children.iter().copied())
        .filter(|child| !known.contains(child))
        .chain(roots)
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    wanted
        .into_iter()
        .map(|key| Kept {
            key,
            edge: ArtifactChildEdgeV1 {
                artifact_class: ErasureArtifactClassV1::TimelineReplay,
                artifact_digest: key.1,
                registration_address: address_of(key.1),
                required: true,
            },
            in_closure: key.0 != *b"CES1",
            registered: true,
        })
        .collect()
}

fn prior_of(required: &[Reference]) -> CommunityPassPriorV1<'_> {
    CommunityPassPriorV1 {
        graph_counts: pos_core::community_lifecycle::CommunityGraphCountsV1 {
            registrations: 20,
            edges: 30,
            keys: 3,
            maximum_depth: 4,
            registration_bytes: 4_000,
            artifact_bytes: 90_000,
        },
        new_keys: 2,
        required_nodes: required,
    }
}

fn candidate_of(
    shapes: &[Shape],
    parts: &Parts<'_>,
    kept: &[u8],
) -> Fallible<CommunityPassCandidateV1> {
    let (invoked_ranks, kept_ranks) = ranks_of(parts, kept);
    let members = member_inputs(shapes, parts, &invoked_ranks);
    let retained = kept_members(kept, &kept_ranks);
    let required = [native(100), native(2), native(101)];
    let input = CommunityPassCandidateInputV1 {
        store_incarnation: INCARNATION,
        reservation: reservation()?,
        roster_size: shapes.len() + kept.len(),
        members: &members,
        retained: &retained,
        evidence: evidence(),
        host: CommunityPassHostV1 {
            tick: 7,
            simulation_time: SIMULATION,
            event_logical_head: Seq::from_u64(9),
        },
        prior: prior_of(&required),
        event_draft_materialization: materialization(),
    };
    Ok(CommunityPassCandidateV1::build(&input)?)
}

/// The prepared invocations and the candidate's records, in dependency order.
fn items_of(
    parts: &Parts<'_>,
    candidate: &CommunityPassCandidateV1,
    shapes: &[Shape],
) -> Fallible<Vec<Item>> {
    let recording = candidate.replay_recording(&annotation_plan(shapes, parts))?;
    let mut items: Vec<Item> = (parts.closures.iter().zip(&parts.prepared))
        .flat_map(|(closure, prepared)| prepared_items(closure, prepared))
        .collect();
    for record in candidate.records().chain(std::iter::once(&recording)) {
        items.push(item_of(record)?);
    }
    Ok(items)
}

fn prepared_items(
    closure: &CommunitySourceClosureV1<'_>,
    prepared: &CommunityPreparedInvocationV1<'_>,
) -> [Item; 2] {
    [
        plain_item(
            *b"CIR1",
            Kind::ExecutionProvenance,
            &closure.to_canonical_cbor(),
            closure.digest(),
            Vec::new(),
        ),
        plain_item(
            *b"CIN1",
            Kind::PreparedInvocation,
            &prepared.to_canonical_cbor(),
            prepared.digest(),
            vec![(*b"CIR1", closure.digest())],
        ),
    ]
}

fn pass_facts() -> Fallible<Facts> {
    Ok(Facts {
        pass_key: pass_key()?,
        profile: hash(64),
        producer: PRODUCER,
        owner: hash(MEMBER_OWNER),
        cover: hash(70),
        provenance: hash(72),
        authorization: hash(71),
        current: hash(61),
        expected: hash(61),
    })
}

/// The records of one pass of `shapes`, with `kept` members not invoked.
fn base_of(shapes: &[Shape], kept: &[u8]) -> Fallible<Plan> {
    let owned = owned(shapes)?;
    let parts = parts(&owned)?;
    let candidate = candidate_of(shapes, &parts, kept)?;
    let items = items_of(&parts, &candidate, shapes)?;
    planned(&parts, &candidate, items, kept)
}

fn planned(
    parts: &Parts<'_>,
    candidate: &CommunityPassCandidateV1,
    items: Vec<Item>,
    kept: &[u8],
) -> Fallible<Plan> {
    Ok(Plan {
        kept: kept_for(&items, kept),
        items,
        root: candidate.graph_root().to_vec(),
        head: candidate.selected_head().to_vec(),
        facts: pass_facts()?,
        members: (parts.bindings.iter())
            .map(CommunityMemberBindingV1::digest)
            .collect(),
        spares: spares_of(parts)?,
    })
}

/// Records of the first member that differ in one fact.
fn spares_of(parts: &Parts<'_>) -> Fallible<BTreeMap<&'static str, Vec<u8>>> {
    let mut spares = BTreeMap::new();
    spares.extend(spare_steps(parts)?);
    spares.insert("cin1-timeline", spare_prepared(parts)?);
    spares.insert("cir1-generation", spare_closure()?);
    Ok(spares)
}

fn spare_steps(parts: &Parts<'_>) -> Fallible<[(&'static str, Vec<u8>); 2]> {
    let step = |pass: CommunityPassKeyV1, horizon: u64| {
        CommunityInvocationStepV1::new(
            pass,
            &parts.bindings[0],
            &parts.prepared[0],
            hash(73),
            horizon,
        )
        .map(|step| step.to_canonical_cbor().to_vec())
    };
    Ok([
        (
            "cpi1-pass",
            step(CommunityPassKeyV1::new(T, G, 6)?, GENERATION_HORIZON)?,
        ),
        ("cpi1-horizon", step(pass_key()?, GENERATION_HORIZON - 1)?),
    ])
}

fn spare_prepared(parts: &Parts<'_>) -> Fallible<Vec<u8>> {
    let mut fields = *parts.prepared[0].as_input();
    fields.timeline_position.timeline_id = [9; 16];
    Ok(CommunityPreparedInvocationV1::new(fields)?
        .to_canonical_cbor()
        .to_vec())
}

fn spare_closure() -> Fallible<Vec<u8>> {
    let list = refs(&shape(0, 1, 0));
    Ok(
        CommunitySourceClosureV1::new(CommunitySourceClosureInputV1 {
            timeline: T,
            generation: [9; 16],
            inputs: CommunityTypedInputRefsV1::from_references(&list),
            source_scope_union_digest: hash(36),
        })?
        .to_canonical_cbor()
        .to_vec(),
    )
}

const fn annotated_shape() -> Shape {
    Shape {
        metadata: 1,
        annotations: 1,
        ..shape(0, 1, 1)
    }
}

fn base() -> Fallible<Plan> {
    base_of(
        &[Shape {
            metadata: 1,
            ..shape(0, 1, 1)
        }],
        &[],
    )
}

fn allowed(purpose: Purpose) -> CommunityRecordKindsV1 {
    let kinds = CommunityRecordKindsV1::empty().with(Kind::ClassificationProof);
    match purpose {
        Purpose::ExecutionState => kinds
            .with(Kind::StateContent)
            .with(Kind::StateRevisionOrHead)
            .with(Kind::PreparedInvocation)
            .with(Kind::ExecutionProvenance)
            .with(Kind::BoundedRecordBundle),
        Purpose::ReplayEvidence => kinds.with(Kind::ReplayReceiptOrRoot),
        _ => kinds.with(Kind::TraceAnnotation),
    }
}

fn protector(parent: Operation, lane: Lane) -> Fallible<CommunityArtifactProtectorV1> {
    Ok(CommunityArtifactProtectorV1::provision(
        &SEAL,
        CommunityProtectionCohortV1 {
            parent_operation: parent,
            timeline: T,
            generation: G,
            purpose: lane.0,
            scope_set_digest: hash(0x43),
            scope_cover_digest: hash(70),
            evidence_not_after_micros: lane.1,
            allowed_record_kinds: allowed(lane.0),
            member_slots: CommunityMemberSlotsV1::new(&[0, 1, 2])?,
            authority_request_digest: hash(0x44),
        },
    )?)
}

fn edge_of(registration: &ArtifactRegistrationV1) -> ArtifactChildEdgeV1 {
    ArtifactChildEdgeV1 {
        artifact_class: registration.fields().artifact_class,
        artifact_digest: registration.fields().artifact_digest,
        registration_address: registration.address(),
        required: true,
    }
}

/// The ARD1 edges of an item's children: protected records, retained ones, or
/// an address nothing registered.
fn edges_of(
    plan: &Plan,
    done: &BTreeMap<Key, ArtifactRegistrationV1>,
    children: &[Key],
    extra: &[ArtifactChildEdgeV1],
) -> Vec<ArtifactChildEdgeV1> {
    let mut edges: Vec<ArtifactChildEdgeV1> = children
        .iter()
        .map(|child| {
            let kept = plan.kept.iter().find(|kept| kept.key == *child);
            match (kept, done.get(child)) {
                (Some(kept), _) => kept.edge,
                (None, Some(registration)) => edge_of(registration),
                (None, None) => ArtifactChildEdgeV1 {
                    artifact_class: ErasureArtifactClassV1::TimelineReplay,
                    artifact_digest: child.1,
                    registration_address: hash(0xee),
                    required: true,
                },
            }
        })
        .collect();
    edges.extend(extra.iter().copied());
    edges.sort_by_key(|edge| {
        (
            edge.artifact_class,
            edge.artifact_digest,
            edge.registration_address,
        )
    });
    edges
}

/// Every key of the plan, in lane order of first use.
struct Keys {
    lanes: Vec<(Lane, CommunityArtifactProtectorV1)>,
}

impl Keys {
    fn of(&mut self, plan: &Plan, lane: Lane) -> Fallible<&mut CommunityArtifactProtectorV1> {
        if self.lanes.iter().all(|(known, _)| *known != lane) {
            let parent = Operation::Pass(plan.facts.pass_key);
            self.lanes.push((lane, protector(parent, lane)?));
        }
        let at = (self.lanes.iter())
            .position(|(known, _)| *known == lane)
            .ok_or("lane")?;
        Ok(&mut self.lanes[at].1)
    }

    fn handles(&self) -> Vec<&CommunityArtifactProtectorV1> {
        self.lanes.iter().map(|(_, key)| key).collect()
    }
}

/// A plan protected under its keys.
struct Built {
    keys: Keys,
    records: Vec<(CommunityProtectedRecordV1, bool)>,
}

fn protect_all(plan: &Plan) -> Fallible<Built> {
    let mut keys = Keys { lanes: Vec::new() };
    let mut done: BTreeMap<Key, ArtifactRegistrationV1> = BTreeMap::new();
    let mut records = Vec::new();
    for item in &plan.items {
        let edges = edges_of(plan, &done, &item.children, &item.extra);
        let record = keys.of(plan, item.lane)?.protect(
            item.kind,
            &item.bytes,
            CommunityRecordEvidenceV1 {
                owner_binding_digest: plan.facts.owner,
                host_provenance_digest: item.provenance.unwrap_or(plan.facts.provenance),
                children: &edges,
            },
        )?;
        done.insert((item.magic, item.digest), record.registration().clone());
        records.push((record, item.omit));
    }
    Ok(Built { keys, records })
}

fn retained_of(plan: &Plan) -> Vec<CommunityRetainedRecordV1> {
    plan.kept
        .iter()
        .map(|kept| CommunityRetainedRecordV1 {
            magic: kept.key.0,
            digest: kept.key.1,
            edge: kept.edge,
        })
        .collect()
}

/// Prepare the built records, with `more` extra keys and `copies` copies of
/// each record.
fn prepare_with(
    plan: &Plan,
    built: &Built,
    more: &[&CommunityArtifactProtectorV1],
    copies: usize,
) -> Result<CommunityArtifactBatchV1, Error> {
    let total = built.records.iter().filter(|(_, omit)| !omit).count() * copies;
    prepare_total(plan, built, more, total)
}

/// Prepare exactly `total` record inputs, cycling through the built records.
fn prepare_total(
    plan: &Plan,
    built: &Built,
    more: &[&CommunityArtifactProtectorV1],
    total: usize,
) -> Result<CommunityArtifactBatchV1, Error> {
    let inputs: Vec<CommunityArtifactRecordInputV1<'_>> = built
        .records
        .iter()
        .filter(|(_, omit)| !omit)
        .map(|(record, _)| record)
        .cycle()
        .take(total)
        .map(|record| CommunityArtifactRecordInputV1 {
            object: record.object(),
            registration: record.registration(),
        })
        .collect();
    let retained = retained_of(plan);
    let address = |in_closure: bool| -> Vec<Hash> {
        plan.kept
            .iter()
            .filter(|kept| kept.registered && kept.in_closure == in_closure)
            .map(|kept| kept.edge.registration_address)
            .collect()
    };
    let (closure_index, reserve_registered) = (address(true), address(false));
    let mut keys = built.keys.handles();
    keys.extend(more);
    prepare_community_artifact_batch_v1(
        &SEAL,
        CommunityArtifactBatchFormV1::Pass(CommunityPassBatchInputV1 {
            store_incarnation: INCARNATION,
            pass_key: plan.facts.pass_key,
            profile_digest: plan.facts.profile,
            producer_ordinal: plan.facts.producer,
            owner_binding_digest: plan.facts.owner,
            scope_cover_digest: plan.facts.cover,
            provenance_digest: plan.facts.provenance,
            authorization_digest: plan.facts.authorization,
            records: &inputs,
            graph_root: &plan.root,
            selected_head: &plan.head,
            retained: &retained,
            closure_index: &closure_index,
            reserve_registered: &reserve_registered,
            current_head: plan.facts.current,
            expected_head: plan.facts.expected,
        }),
        &keys,
    )
}

fn run(plan: &Plan) -> Fallible<Result<CommunityArtifactBatchV1, Error>> {
    let built = protect_all(plan)?;
    Ok(prepare_with(plan, &built, &[], 1))
}

/// The plan after `edit`, which the extractor must refuse with `expected`.
fn refuses(edit: impl FnOnce(&mut Plan) -> TestResult, expected: Error) -> TestResult {
    let mut plan = base()?;
    edit(&mut plan)?;
    assert_eq!(run(&plan)?.err(), Some(expected));
    Ok(())
}

fn refused(edit: impl FnOnce(&mut Plan) -> TestResult) -> TestResult {
    refuses(edit, Error::InvalidBinding)
}

fn domain_digest(magic: [u8; 4], bytes: &[u8]) -> Fallible<Hash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(format!("PiglorOS.Community.{}.v1\0", std::str::from_utf8(&magic)?).as_bytes());
    hasher.update(bytes);
    Ok(Hash::from_bytes(*hasher.finalize().as_bytes()))
}

impl Plan {
    fn at(&self, magic: [u8; 4]) -> Fallible<usize> {
        self.items
            .iter()
            .position(|item| item.magic == magic)
            .ok_or_else(|| "no such record".into())
    }

    fn nodes(&self, kind: NodeKind) -> Vec<usize> {
        (0..self.items.len())
            .filter(|at| self.items[*at].node.is_some_and(|(found, _)| found == kind))
            .collect()
    }

    fn node(&self, kind: NodeKind) -> Fallible<usize> {
        self.nodes(kind)
            .first()
            .copied()
            .ok_or_else(|| "no such node".into())
    }

    fn set_bytes(&mut self, at: usize, bytes: &[u8]) {
        self.items[at].bytes = bytes.to_vec();
    }

    fn replace(&mut self, magic: [u8; 4], bytes: &[u8]) -> TestResult {
        let at = self.at(magic)?;
        self.set_bytes(at, bytes);
        Ok(())
    }

    fn spare(&self, name: &str) -> Fallible<Vec<u8>> {
        self.spares
            .get(name)
            .cloned()
            .ok_or_else(|| "no spare".into())
    }

    /// Every child key `from` becomes `to`.
    fn rekey(&mut self, from: Key, to: Key) {
        for item in &mut self.items {
            for child in &mut item.children {
                if *child == from {
                    *child = to;
                }
            }
        }
    }

    /// Replace a record's bytes and give it the digest of its new bytes.
    fn swap(&mut self, magic: [u8; 4], bytes: Vec<u8>) -> Fallible<Hash> {
        let at = self.at(magic)?;
        let old = self.items[at].digest;
        let new = domain_digest(magic, &bytes)?;
        self.items[at].bytes = bytes;
        self.items[at].digest = new;
        self.rekey((magic, old), (magic, new));
        Ok(new)
    }

    /// Replace bytes inside a record and give it the digest of its new bytes.
    fn patch(&mut self, magic: [u8; 4], from: &[u8], to: &[u8]) -> Fallible<Hash> {
        let mut bytes = self.items[self.at(magic)?].bytes.clone();
        let start = (bytes.windows(from.len()))
            .position(|window| window == from)
            .ok_or("bytes to patch")?;
        bytes.splice(start..start + from.len(), to.iter().copied());
        self.swap(magic, bytes)
    }

    fn reroot(&mut self, map: &dyn Fn(&[Reference]) -> Vec<Reference>) -> TestResult {
        let root = CommunityGraphRootV1::from_canonical_cbor(&self.root)?;
        let fields = root.as_input();
        let current: Vec<Reference> = fields.roots.iter().flatten().collect();
        let mut roots = map(&current);
        roots.sort_unstable();
        let made = CommunityGraphRootV1::new(CommunityGraphRootInputV1 {
            roots: CommunityNativeNodeReferencesV1::from_references(&roots),
            ..*fields
        })?;
        self.root = made.to_canonical_cbor().to_vec();
        Ok(())
    }

    /// Replace a node by its re-minted form, and every reference to it.
    fn reroute(&mut self, at: usize, bytes: &[u8], made: Reference) -> TestResult {
        let (kind, old) = self.items[at].node.ok_or("no node")?;
        self.items[at].bytes = bytes.to_vec();
        self.items[at].digest = made.node_digest;
        self.items[at].node = Some((kind, made));
        self.rekey((*b"CPN1", old.node_digest), (*b"CPN1", made.node_digest));
        self.reroot(&|roots| {
            roots
                .iter()
                .map(|root| if *root == old { made } else { *root })
                .collect()
        })
    }

    /// Edit the node at item `at`, and everything that names it.
    fn edit_at(&mut self, at: usize, edit: &Edit) -> Fallible<Reference> {
        let (bytes, made) = edited(&self.items[at].bytes.clone(), edit)?;
        self.reroute(at, &bytes, made)?;
        Ok(made)
    }

    fn edit_node(&mut self, kind: NodeKind, edit: &Edit) -> Fallible<Reference> {
        let at = self.node(kind)?;
        self.edit_at(at, edit)
    }

    /// The record is no longer republished: the batch lists it as retained.
    fn retain(&mut self, magic: [u8; 4]) -> TestResult {
        let at = self.at(magic)?;
        self.items[at].omit = true;
        self.kept.push(kept_of((magic, self.items[at].digest)));
        Ok(())
    }
}

/// A registered retained record of the selected closure.
fn kept_of(key: Key) -> Kept {
    Kept {
        key,
        edge: ArtifactChildEdgeV1 {
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            artifact_digest: key.1,
            registration_address: address_of(key.1),
            required: true,
        },
        in_closure: true,
        registered: true,
    }
}

/// One edit of a node's fields.
#[derive(Clone)]
enum Edit {
    Ordinal(u32),
    Store([u8; 16]),
    Producer(u64),
    Scope(Hash),
    Authorization(Hash),
    Provenance(Hash),
    Horizon(u64),
    Class(RecordedDependencyClassV1),
    Natives(Vec<Reference>),
    Inputs(Vec<Typed<'static>>),
    Groups(Vec<Reference>),
    Content(Hash),
    Kind(NodeKind, [u8; 4]),
}

/// The direct inputs of an index with each native node in `store`.
fn rehomed(index: CommunityInputIndexV1<'_>, store: [u8; 16]) -> Vec<Typed<'_>> {
    match index {
        CommunityInputIndexV1::Direct(inputs) => inputs
            .iter()
            .flatten()
            .map(|input| match input {
                Typed::Native(reference) => Typed::Native(Reference {
                    store_incarnation: store,
                    ..reference
                }),
                other => other,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The direct inputs an edit sets, when it sets any.
fn direct_of<'a>(index: CommunityInputIndexV1<'a>, edit: &'a Edit) -> Option<Vec<Typed<'a>>> {
    match edit {
        Edit::Store(store) => Some(rehomed(index, *store)),
        Edit::Natives(list) => Some(list.iter().copied().map(Typed::Native).collect()),
        Edit::Inputs(list) => Some(list.clone()),
        _ => None,
    }
}

/// The index regrouped over `list`, with the leaf total it had.
fn regrouped<'a>(
    index: CommunityInputIndexV1<'a>,
    list: &'a [Reference],
) -> CommunityInputIndexV1<'a> {
    let total = match index {
        CommunityInputIndexV1::Grouped {
            total_leaf_count, ..
        } => total_leaf_count,
        _ => 0,
    };
    CommunityInputIndexV1::Grouped {
        groups: CommunityNativeNodeReferencesV1::from_references(list),
        total_leaf_count: total,
    }
}

fn edit_coordinates(fields: &mut CommunityNativeNodeInputV1<'_>, edit: &Edit) {
    match edit {
        Edit::Ordinal(ordinal) => fields.node_ordinal = *ordinal,
        Edit::Store(store) => fields.store_incarnation = *store,
        Edit::Producer(producer) => fields.producer_ordinal = *producer,
        _ => {}
    }
}

fn edit_commitments(fields: &mut CommunityNativeNodeInputV1<'_>, edit: &Edit) {
    match edit {
        Edit::Scope(scope) => fields.scope_binding_digest = *scope,
        Edit::Authorization(digest) => fields.authorization_digest = *digest,
        Edit::Provenance(digest) => fields.provenance_digest = *digest,
        _ => {}
    }
}

fn edit_content(fields: &mut CommunityNativeNodeInputV1<'_>, edit: &Edit) {
    match edit {
        Edit::Horizon(horizon) => fields.evidence_not_after_micros = *horizon,
        Edit::Class(class) => fields.dependency_class = *class,
        Edit::Content(digest) => fields.content.logical_digest = *digest,
        _ => {}
    }
}

fn edit_kind(fields: &mut CommunityNativeNodeInputV1<'_>, edit: &Edit) {
    if let Edit::Kind(kind, magic) = edit {
        fields.kind = *kind;
        fields.content.record_magic = *magic;
    }
}

/// The node with one field edited.
fn edited(bytes: &[u8], edit: &Edit) -> Fallible<(Vec<u8>, Reference)> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(bytes)?;
    let mut fields = *node.as_input();
    edit_coordinates(&mut fields, edit);
    edit_commitments(&mut fields, edit);
    edit_content(&mut fields, edit);
    edit_kind(&mut fields, edit);
    let direct = direct_of(fields.input_index, edit);
    if let Some(list) = &direct {
        fields.input_index =
            CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(list));
    }
    if let Edit::Groups(list) = edit {
        fields.input_index = regrouped(fields.input_index, list);
    }
    let made = CommunityNativeNodeV1::new(fields)?;
    Ok((made.to_canonical_cbor().to_vec(), made.reference()))
}

/// The revision and measurement nodes follow a re-minted step.
fn restep(plan: &mut Plan, step: Reference) -> TestResult {
    plan.edit_node(NodeKind::StateRevision, &Edit::Natives(vec![step]))?;
    plan.edit_node(NodeKind::Measurement, &Edit::Natives(vec![step]))?;
    Ok(())
}

/// The CPI1 with bytes changed, and everything that names it.
fn forge_step(plan: &mut Plan, from: &[u8], to: &[u8]) -> TestResult {
    let old = plan.items[plan.at(*b"CPI1")?].digest;
    let new = plan.patch(*b"CPI1", from, to)?;
    renamed_step(plan, old, new)
}

/// The CPI1 replaced by `bytes`, and everything that names it.
fn forge_step_with(plan: &mut Plan, bytes: &[u8]) -> TestResult {
    let old = plan.items[plan.at(*b"CPI1")?].digest;
    let new = plan.swap(*b"CPI1", bytes.to_vec())?;
    renamed_step(plan, old, new)
}

/// The CSR1 bytes with one field changed.
fn remade_revision(
    source: &[u8],
    edit: impl FnOnce(&mut CommunityStateRevisionInputV1),
) -> Fallible<Vec<u8>> {
    let revision = CommunityStateRevisionV1::from_canonical_cbor(source)?;
    let mut fields = *revision.as_input();
    edit(&mut fields);
    Ok(CommunityStateRevisionV1::new(fields)?
        .to_canonical_cbor()
        .to_vec())
}

/// The CSR1 with one field changed, and the node that names it.
fn forge_revision_with(
    plan: &mut Plan,
    edit: impl FnOnce(&mut CommunityStateRevisionInputV1),
) -> TestResult {
    let source = plan.items[plan.at(*b"CSR1")?].bytes.clone();
    let new = plan.swap(*b"CSR1", remade_revision(&source, edit)?)?;
    plan.edit_node(NodeKind::StateRevision, &Edit::Content(new))
        .map(|_| ())
}

/// The CIB1 bytes with one field changed, and the digest it had.
fn remade_group(
    source: &[u8],
    edit: impl FnOnce(&mut CommunityInputGroupInputV1<'_>),
) -> Fallible<(Vec<u8>, Hash)> {
    let group = CommunityInputGroupV1::from_canonical_cbor(source)?;
    let mut fields = *group.as_input();
    edit(&mut fields);
    let bytes = CommunityInputGroupV1::new(fields)?.to_canonical_cbor();
    Ok((bytes.to_vec(), group.digest()))
}

/// The first CIB1 with one field changed, and the group and step that name it.
fn forge_group_with(
    plan: &mut Plan,
    edit: impl FnOnce(&mut CommunityInputGroupInputV1<'_>),
) -> TestResult {
    let source = plan.items[plan.at(*b"CIB1")?].bytes.clone();
    let (bytes, old) = remade_group(&source, edit)?;
    swap_group(plan, bytes, old)?;
    regroup(plan)
}

fn swap_group(plan: &mut Plan, bytes: Vec<u8>, old: Hash) -> TestResult {
    let new = plan.swap(*b"CIB1", bytes)?;
    let node = group_node_of(plan, old)?;
    plan.edit_at(node, &Edit::Content(new)).map(|_| ())
}

/// The group node whose content is the CIB1 `digest`.
fn group_node_of(plan: &Plan, digest: Hash) -> Fallible<usize> {
    for at in plan.nodes(NodeKind::InputIndex) {
        let node = CommunityNativeNodeV1::from_canonical_cbor(&plan.items[at].bytes)?;
        if node.as_input().content.logical_digest == digest {
            return Ok(at);
        }
    }
    Err("a group node".into())
}

fn renamed_step(plan: &mut Plan, old: Hash, new: Hash) -> TestResult {
    let step = plan.edit_node(NodeKind::InvocationStep, &Edit::Content(new))?;
    let revision = plan.patch(*b"CSR1", old.as_bytes(), new.as_bytes())?;
    plan.edit_node(NodeKind::StateRevision, &Edit::Content(revision))?;
    restep(plan, step)
}

/// The CSR1 with bytes changed, and the node that names it.
fn forge_revision(plan: &mut Plan, from: &[u8], to: &[u8]) -> TestResult {
    let new = plan.patch(*b"CSR1", from, to)?;
    plan.edit_node(NodeKind::StateRevision, &Edit::Content(new))
        .map(|_| ())
}

/// The CIV1 with bytes changed, and the node that names it.
fn forge_evidence(plan: &mut Plan, from: &[u8], to: &[u8]) -> TestResult {
    let old = plan.items[plan.at(*b"CIV1")?].digest;
    let new = plan.patch(*b"CIV1", from, to)?;
    plan.edit_node(NodeKind::Measurement, &Edit::Content(new))?;
    follow_recording(plan, old.as_bytes(), new.as_bytes())?;
    follow_recording(plan, from, to)
}

/// The CRR1 repeats a change of the CIV1 wherever it holds the changed bytes.
fn follow_recording(plan: &mut Plan, was: &[u8], now: &[u8]) -> TestResult {
    let recording = &plan.items[plan.at(*b"CRR1")?].bytes;
    let present = recording.windows(was.len()).any(|window| window == was);
    if present {
        plan.patch(*b"CRR1", was, now)?;
    }
    Ok(())
}

/// The CSH1 with one fact changed, and the CGR1 naming it.
fn rehead(plan: &mut Plan, frontier: Option<CommunityPassFrontierV1>, more: bool) -> TestResult {
    rehead_with(plan, frontier, |members| {
        if more {
            members.push(CommunityMemberHeadV1 {
                member_binding_digest: hash(0xf0),
                member_progress_digest: hash(0xf1),
            });
        }
    })
}

/// The CSH1 over the roster `order`, and the CGR1 naming it.
fn reroster(plan: &mut Plan, order: &[Hash]) -> TestResult {
    rehead_with(plan, None, |members| {
        *members = (order.iter())
            .map(|digest| CommunityMemberHeadV1 {
                member_binding_digest: *digest,
                member_progress_digest: hash(0xf1),
            })
            .collect();
    })
}

fn rehead_with(
    plan: &mut Plan,
    frontier: Option<CommunityPassFrontierV1>,
    members: impl FnOnce(&mut Vec<CommunityMemberHeadV1>),
) -> TestResult {
    let bytes = rebuilt_head(&plan.head, frontier, members)?;
    let digest = domain_digest(*b"CSH1", &bytes)?;
    with_root(plan, |fields| fields.selected_head_digest = digest)?;
    plan.head = bytes;
    Ok(())
}

fn rebuilt_head(
    head: &[u8],
    frontier: Option<CommunityPassFrontierV1>,
    edit: impl FnOnce(&mut Vec<CommunityMemberHeadV1>),
) -> Fallible<Vec<u8>> {
    let head = CommunitySelectedHeadV1::from_canonical_cbor(head)?;
    let fields = head.as_input();
    let mut members: Vec<CommunityMemberHeadV1> = fields.member_heads.iter().collect();
    edit(&mut members);
    let made = CommunitySelectedHeadV1::new(CommunitySelectedHeadInputV1 {
        timeline: fields.timeline,
        generation: fields.generation,
        frontier: frontier.unwrap_or(fields.frontier),
        member_heads: CommunityMemberHeadsV1::from_members(&members),
        event_logical_head: fields.event_logical_head,
        profile_digest: fields.profile_digest,
        host_progress_digest: fields.host_progress_digest,
    })?;
    Ok(made.to_canonical_cbor().to_vec())
}

/// The CGR1 with one field changed.
fn with_root(plan: &mut Plan, edit: impl FnOnce(&mut CommunityGraphRootInputV1<'_>)) -> TestResult {
    let source = plan.root.clone();
    let root = CommunityGraphRootV1::from_canonical_cbor(&source)?;
    let mut fields = *root.as_input();
    edit(&mut fields);
    plan.root = CommunityGraphRootV1::new(fields)?
        .to_canonical_cbor()
        .to_vec();
    Ok(())
}

/// What an Annotation CPN1 and its CAT1 bind.
#[derive(Clone)]
struct Note {
    member: Hash,
    step_digest: Hash,
    ordinal: u32,
    inputs: Option<Vec<Reference>>,
    pass_key: CommunityPassKeyV1,
    horizon: u64,
}

fn note_of(plan: &Plan) -> Fallible<Note> {
    let step = plan.node(NodeKind::InvocationStep)?;
    let ordinal = plan.items[step]
        .node
        .map(|(_, reference)| reference.node_ordinal)
        .ok_or("no step")?
        + 3;
    let record = &plan.items[plan.at(*b"CPI1")?];
    let covered = CommunityInvocationStepV1::from_canonical_cbor(&record.bytes)?;
    Ok(Note {
        member: covered.as_input().member_binding_digest,
        step_digest: record.digest,
        ordinal,
        inputs: None,
        pass_key: plan.facts.pass_key,
        horizon: TRACE_HORIZON,
    })
}

fn step_reference(plan: &Plan) -> Fallible<Reference> {
    plan.items[plan.node(NodeKind::InvocationStep)?]
        .node
        .map(|(_, reference)| reference)
        .ok_or_else(|| "no step".into())
}

/// Add a CAT1 and its Annotation CPN1 to the pass.
fn annotate(plan: &mut Plan, note: &Note) -> TestResult {
    let step = step_reference(plan)?;
    let digests = [hash(5)];
    let manifest = CommunityAnnotationManifestV1::new(
        pos_core::community_lifecycle::CommunityAnnotationManifestInputV1 {
            pass_key: note.pass_key,
            member_binding_digest: note.member,
            invocation_step_digest: note.step_digest,
            items: vec![CommunityAnnotationItemV1 {
                guest_index: 0,
                claim_bytes: &[1, 2, 3],
                resolved_input_digests: CommunityDigestListV1::from_digests(&digests),
            }],
            evidence_not_after_micros: note.horizon,
        },
    )?;
    let inputs: Vec<Typed<'_>> = (note.inputs.clone().unwrap_or_else(|| vec![step]))
        .into_iter()
        .map(Typed::Native)
        .collect();
    let minted = CommunityNativeNodeV1::new(CommunityNativeNodeInputV1 {
        store_incarnation: INCARNATION,
        timeline: T,
        generation: G,
        producer_ordinal: PRODUCER,
        node_ordinal: note.ordinal,
        kind: NodeKind::Annotation,
        content: CommunityContentReferenceV1 {
            record_magic: *b"CAT1",
            logical_digest: manifest.digest(),
        },
        dependency_class: RecordedDependencyClassV1::PresentationOnly,
        input_index: CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(
            &inputs,
        )),
        scope_binding_digest: hash(70),
        authorization_digest: hash(71),
        provenance_digest: hash(72),
        evidence_not_after_micros: TRACE_HORIZON,
    })?;
    let children: Vec<Key> = std::iter::once((*b"CAT1", manifest.digest()))
        .chain(
            (note.inputs.clone().unwrap_or_else(|| vec![step]))
                .iter()
                .map(|input| (*b"CPN1", input.node_digest)),
        )
        .collect();
    plan.items.push(Item {
        lane: TRACE,
        ..plain_item(
            *b"CAT1",
            Kind::TraceAnnotation,
            &manifest.to_canonical_cbor(),
            manifest.digest(),
            Vec::new(),
        )
    });
    plan.items.push(Item {
        lane: ANNOTATED,
        node: Some((NodeKind::Annotation, minted.reference())),
        ..plain_item(
            *b"CPN1",
            Kind::ExecutionProvenance,
            &minted.to_canonical_cbor(),
            minted.reference().node_digest,
            children,
        )
    });
    Ok(())
}

/// The base pass with its member's one annotation, as the CAT1 retains it.
fn annotatable() -> Fallible<Plan> {
    base_of(&[annotated_shape()], &[])
}

fn annotated() -> Fallible<Plan> {
    let mut plan = annotatable()?;
    let note = note_of(&plan)?;
    annotate(&mut plan, &note)?;
    Ok(plan)
}

fn grouped() -> Fallible<Plan> {
    base_of(&[shape(0, 0, 260)], &[])
}

/// A plan run and its outcome, which must be a batch.
fn admitted_of(plan: &Plan) -> Fallible<CommunityArtifactBatchV1> {
    Ok(run(plan)??)
}

fn refuses_plan(plan: &Plan) -> TestResult {
    assert_eq!(run(plan)?.err(), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn the_admitted_pass_is_prepared_with_every_record() -> TestResult {
    let plan = base()?;
    let batch = admitted_of(&plan)?;
    assert_eq!(batch.records().len(), plan.items.len());
    let root = CommunityGraphRootV1::from_canonical_cbor(&plan.root)?;
    assert_eq!(batch.graph_root_digest(), Some(root.digest()));
    Ok(())
}

#[test]
fn the_closure_index_is_the_selected_closure_and_the_records_the_roots_reach() -> TestResult {
    let plan = base()?;
    let built = protect_all(&plan)?;
    let batch = prepare_with(&plan, &built, &[], 1)?;
    let outside = |item: &Item| {
        matches!(
            (&item.magic, item.node.map(|(kind, _)| kind)),
            (b"CED1" | b"CEB1" | b"CIV1" | b"CRR1" | b"CAT1", _)
                | (_, Some(NodeKind::Measurement | NodeKind::Annotation))
        )
    };
    let mut expected: Vec<Hash> = (plan.kept.iter())
        .map(|kept| kept.edge.registration_address)
        .collect();
    expected.extend(
        (plan.items.iter().zip(&built.records))
            .filter(|(item, _)| !outside(item))
            .map(|(_, (record, _))| record.registration().address()),
    );
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(batch.closure_index(), expected.as_slice());
    assert!(expected.len() > plan.kept.len());
    let reserved = plan
        .kept
        .iter()
        .find(|kept| kept.key.0 == *b"CES1")
        .ok_or("a retained CES1")?;
    assert!(batch
        .closure_index()
        .contains(&reserved.edge.registration_address));
    Ok(())
}

#[test]
fn the_inventory_refs_are_sorted_with_required_derived_from_the_purpose() -> TestResult {
    let plan = annotated()?;
    let batch = admitted_of(&plan)?;
    let refs = batch.inventory_refs();
    assert_eq!(refs.len(), plan.items.len());
    let key = |reference: &pos_core::community_lifecycle::CommunityInventoryRefV1| {
        (
            reference.artifact_class,
            reference.artifact_digest,
            reference.registration_address,
        )
    };
    assert!(refs.windows(2).all(|pair| key(&pair[0]) < key(&pair[1])));
    let optional = refs.iter().filter(|reference| !reference.required).count();
    let outside = plan
        .items
        .iter()
        .filter(|item| item.lane.0 != Purpose::ExecutionState)
        .count();
    assert_eq!(optional, outside);
    assert_eq!(outside, 3);
    for record in batch.records() {
        let fields = record.registration().fields();
        let found = refs
            .iter()
            .find(|reference| reference.registration_address == record.registration().address())
            .ok_or("ref of a record")?;
        assert_eq!(found.artifact_digest, fields.artifact_digest);
        assert_eq!(found.artifact_class, fields.artifact_class);
    }
    Ok(())
}

#[test]
fn an_annotated_pass_is_admitted_and_its_trace_records_stay_out_of_the_closure() -> TestResult {
    let plan = annotated()?;
    let batch = admitted_of(&plan)?;
    let unannotated = admitted_of(&base()?)?;
    assert_eq!(batch.records().len(), unannotated.records().len() + 2);
    assert_eq!(
        batch.closure_index().len(),
        unannotated.closure_index().len()
    );
    Ok(())
}

#[test]
fn members_that_are_retained_or_have_no_inputs_are_admitted() -> TestResult {
    let kept = base_of(&[shape(0, 1, 0)], &[1])?;
    assert!(run(&kept)?.is_ok());
    let three = base_of(&[shape(0, 1, 0), shape(1, 2, 0), shape(2, 0, 0)], &[])?;
    let batch = admitted_of(&three)?;
    assert_eq!(batch.records().len(), three.items.len());
    Ok(())
}

#[test]
fn a_grouped_step_with_its_groups_is_admitted() -> TestResult {
    let plan = grouped()?;
    assert_eq!(plan.nodes(NodeKind::InputIndex).len(), 2);
    let batch = admitted_of(&plan)?;
    assert_eq!(batch.records().len(), plan.items.len());
    Ok(())
}

#[test]
fn a_stale_head_is_refused_before_any_record_is_read() -> TestResult {
    refuses(
        |plan| {
            plan.facts.current = hash(0x62);
            Ok(())
        },
        Error::StaleFrontier,
    )
}

#[test]
fn the_record_bound_is_2048() -> TestResult {
    let plan = base()?;
    let built = protect_all(&plan)?;
    let at_bound = prepare_total(&plan, &built, &[], 2048).err();
    assert_ne!(at_bound, Some(Error::BoundsExceeded));
    let over = prepare_total(&plan, &built, &[], 2049).err();
    assert_eq!(over, Some(Error::BoundsExceeded));
    Ok(())
}

#[test]
fn a_key_of_another_parent_is_refused() -> TestResult {
    let plan = base()?;
    let built = protect_all(&plan)?;
    let other = protector(Operation::Control([7; 16]), EXECUTION)?;
    let result = prepare_with(&plan, &built, &[&other], 1);
    assert_eq!(result.err(), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_retained_record_that_is_not_required_or_not_registered_is_refused() -> TestResult {
    refused(|plan| {
        plan.kept[0].edge.required = false;
        Ok(())
    })?;
    refused(|plan| {
        plan.kept[0].registered = false;
        Ok(())
    })
}

#[test]
fn a_gca1_and_any_other_family_are_refused() -> TestResult {
    for magic in [*b"GCA1", *b"CPE1", *b"SHRT"] {
        refused(|plan| {
            let mut bytes = vec![0x80, 0x44];
            bytes.extend_from_slice(&magic);
            bytes.push(1);
            plan.items.push(Item {
                lane: TRACE,
                ..plain_item(magic, Kind::TraceAnnotation, &bytes, hash(0x91), Vec::new())
            });
            Ok(())
        })?;
    }
    refused(|plan| {
        plan.items.push(plain_item(
            *b"CIR1",
            Kind::ExecutionProvenance,
            &[1, 2, 3],
            hash(0x93),
            Vec::new(),
        ));
        Ok(())
    })
}

#[test]
fn a_record_of_the_wrong_kind_or_cover_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CED1")?;
        plan.items[at].kind = Kind::ExecutionProvenance;
        Ok(())
    })?;
    refused(|plan| {
        plan.facts.cover = hash(0x99);
        Ok(())
    })
}

#[test]
fn a_record_that_does_not_decode_is_refused() -> TestResult {
    for magic in [
        b"CIR1", b"CIN1", b"CPI1", b"CSC1", b"CSR1", b"CPN1", b"CIV1", b"CED1", b"CEB1",
    ] {
        let mut plan = base()?;
        let at = plan.at(*magic)?;
        let mut bytes = plan.items[at].bytes.clone();
        bytes.truncate(bytes.len() - 1);
        plan.set_bytes(at, &bytes);
        assert!(run(&plan)?.is_err(), "{magic:?}");
    }
    let mut plan = annotated()?;
    let at = plan.at(*b"CAT1")?;
    let mut bytes = plan.items[at].bytes.clone();
    bytes.truncate(bytes.len() - 1);
    plan.set_bytes(at, &bytes);
    assert!(run(&plan)?.is_err());
    Ok(())
}

#[test]
fn closure_and_prepared_records_of_another_coordinate_are_refused() -> TestResult {
    refused(|plan| {
        let bytes = plan.spare("cir1-generation")?;
        plan.replace(*b"CIR1", &bytes)
    })?;
    refused(|plan| {
        let bytes = plan.spare("cin1-timeline")?;
        plan.replace(*b"CIN1", &bytes)
    })
}

#[test]
fn a_step_record_of_another_pass_or_horizon_alone_is_refused() -> TestResult {
    for spare in ["cpi1-pass", "cpi1-horizon"] {
        refused(|plan| {
            let bytes = plan.spare(spare)?;
            forge_step_with(plan, &bytes)
        })?;
    }
    Ok(())
}

#[test]
fn a_revision_of_another_pass_owner_or_horizon_alone_is_refused() -> TestResult {
    let other = CommunityStateProducerV1::Pass(CommunityPassKeyV1::new(T, G, 6)?);
    refused(|plan| forge_revision_with(plan, |fields| fields.producer_origin = other))?;
    refused(|plan| {
        forge_revision_with(plan, |fields| {
            fields.protected_owner_binding_digest = hash(0x77);
        })
    })?;
    refused(|plan| forge_revision_with(plan, |fields| fields.evidence_not_after_micros -= 1))
}

#[test]
fn draft_records_of_another_pass_are_refused() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CEB1")?;
        let fragment = CommunityEventDraftFragmentV1::from_canonical_cbor(&plan.items[at].bytes)?;
        let bytes = CommunityEventDraftFragmentV1::new(CommunityEventDraftFragmentInputV1 {
            pass_key: CommunityPassKeyV1::new(T, G, 6)?,
            ..*fragment.as_input()
        })?
        .to_canonical_cbor();
        plan.set_bytes(at, &bytes);
        Ok(())
    })?;
    refused(|plan| {
        let at = plan.at(*b"CED1")?;
        let manifest = CommunityEventDraftManifestV1::from_canonical_cbor(&plan.items[at].bytes)?;
        let mut fields = manifest.as_input().clone();
        fields.pass_key = CommunityPassKeyV1::new(T, G, 6)?;
        let bytes = CommunityEventDraftManifestV1::new(fields)?.to_canonical_cbor();
        plan.set_bytes(at, &bytes);
        Ok(())
    })
}

#[test]
fn an_evidence_record_of_another_pass_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CIV1")?;
        let evidence = CommunityInvocationEvidenceV1::from_canonical_cbor(&plan.items[at].bytes)?;
        let bytes = CommunityInvocationEvidenceV1::new(CommunityInvocationEvidenceInputV1 {
            pass_key: CommunityPassKeyV1::new(T, G, 6)?,
            ..*evidence.as_input()
        })?
        .to_canonical_cbor();
        plan.set_bytes(at, &bytes);
        Ok(())
    })
}

#[test]
fn every_node_binding_fact_is_checked() -> TestResult {
    let edits = [
        Edit::Store([4; 16]),
        Edit::Producer(PRODUCER + 1),
        Edit::Scope(hash(0x71)),
        Edit::Authorization(hash(0x72)),
        Edit::Provenance(hash(0x73)),
        Edit::Horizon(GENERATION_HORIZON - 1),
    ];
    for edit in &edits {
        refused(|plan| {
            let at = plan.node(NodeKind::InvocationStep)?;
            let (bytes, _) = edited(&plan.items[at].bytes.clone(), edit)?;
            plan.set_bytes(at, &bytes);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn a_node_of_a_kind_a_pass_does_not_mint_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan.node(NodeKind::InvocationStep)?;
        let (bytes, _) = edited(
            &plan.items[at].bytes.clone(),
            &Edit::Kind(NodeKind::Observation, *b"COV1"),
        )?;
        plan.set_bytes(at, &bytes);
        Ok(())
    })
}

#[test]
fn a_provenance_that_is_not_the_pass_provenance_is_refused() -> TestResult {
    refused(|plan| {
        plan.facts.provenance = hash(0x74);
        Ok(())
    })
}

#[test]
fn a_step_input_that_is_another_registration_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan.node(NodeKind::InvocationStep)?;
        let foreign = Typed::Artifact {
            owner_reference: hash(10),
            artifact_class: ErasureArtifactClassV1::CausalTrace,
            artifact_digest: indexed(1),
            registration_address: address_of(indexed(1)),
            source_scope_binding_digest: hash(12),
        };
        let (bytes, _) = edited(&plan.items[at].bytes.clone(), &Edit::Inputs(vec![foreign]))?;
        plan.set_bytes(at, &bytes);
        Ok(())
    })
}

#[test]
fn an_input_index_node_of_another_class_is_refused() -> TestResult {
    let mut plan = grouped()?;
    let at = plan.node(NodeKind::InputIndex)?;
    let (bytes, _) = edited(
        &plan.items[at].bytes.clone(),
        &Edit::Class(RecordedDependencyClassV1::PresentationOnly),
    )?;
    plan.set_bytes(at, &bytes);
    refuses_plan(&plan)
}

#[test]
fn a_group_of_another_coordinate_or_consumer_alone_is_refused() -> TestResult {
    refused_grouped(|plan| forge_group_with(plan, |fields| fields.generation = [9; 16]))?;
    refused_grouped(|plan| {
        forge_group_with(plan, |fields| {
            fields.consumer_content.record_magic = *b"CSR1";
        })
    })
}

#[test]
fn a_revision_node_over_another_input_is_refused() -> TestResult {
    refused(|plan| {
        plan.edit_node(NodeKind::StateRevision, &Edit::Natives(vec![native(0)]))
            .map(|_| ())
    })
}

#[test]
fn a_measurement_node_over_another_input_is_refused() -> TestResult {
    refused(|plan| {
        plan.edit_node(NodeKind::Measurement, &Edit::Natives(vec![native(0)]))
            .map(|_| ())
    })
}

#[test]
fn a_revision_and_a_measurement_at_the_wrong_slot_are_refused() -> TestResult {
    refused(|plan| {
        plan.edit_node(NodeKind::StateRevision, &Edit::Ordinal(20))
            .map(|_| ())
    })?;
    refused(|plan| {
        plan.edit_node(NodeKind::Measurement, &Edit::Ordinal(20))
            .map(|_| ())
    })
}

#[test]
fn a_step_that_is_not_at_its_slot_is_refused() -> TestResult {
    refused(|plan| {
        let step = plan.edit_node(NodeKind::InvocationStep, &Edit::Ordinal(15))?;
        restep(plan, step)
    })?;
    refused(|plan| {
        let step = plan.edit_node(NodeKind::InvocationStep, &Edit::Ordinal(48))?;
        plan.edit_node(NodeKind::StateRevision, &Edit::Ordinal(49))?;
        plan.edit_node(NodeKind::Measurement, &Edit::Ordinal(50))?;
        restep(plan, step)
    })
}

#[test]
fn a_record_with_another_car1_provenance_is_refused() -> TestResult {
    for magic in [*b"CIR1", *b"CSC1", *b"CED1"] {
        refused(|plan| {
            let at = plan.at(magic)?;
            plan.items[at].provenance = Some(hash(0x75));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn nodes_that_share_an_ordinal_are_refused() -> TestResult {
    refused(|plan| {
        plan.edit_node(NodeKind::Measurement, &Edit::Ordinal(17))
            .map(|_| ())
    })
}

#[test]
fn a_step_with_two_revisions_or_no_measurement_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan.node(NodeKind::StateRevision)?;
        let (bytes, made) = edited(&plan.items[at].bytes.clone(), &Edit::Ordinal(49))?;
        let mut copy = plan.items[at].clone();
        copy.bytes = bytes;
        copy.digest = made.node_digest;
        copy.node = Some((NodeKind::StateRevision, made));
        plan.items.push(copy);
        Ok(())
    })?;
    refused(|plan| {
        let at = plan.node(NodeKind::Measurement)?;
        let key = (*b"CPN1", plan.items[at].digest);
        plan.items.remove(at);
        let recording = plan.at(*b"CRR1")?;
        plan.items[recording].children.retain(|child| *child != key);
        Ok(())
    })
}

#[test]
fn the_cpi1_cin1_and_cir1_of_a_step_must_be_in_the_batch() -> TestResult {
    for magic in [b"CPI1", b"CIN1", b"CIR1"] {
        let mut plan = base()?;
        plan.retain(*magic)?;
        refuses_plan(&plan)?;
    }
    Ok(())
}

#[test]
fn a_step_whose_cpi1_names_another_member_is_refused() -> TestResult {
    refused(|plan| {
        let member = plan.members[0];
        forge_step(plan, member.as_bytes(), hash(0xaa).as_bytes())
    })?;
    refused(|plan| forge_step(plan, &[8; 16], &[0xaa; 16]))
}

#[test]
fn a_revision_of_another_member_is_refused() -> TestResult {
    refused(|plan| {
        let member = plan.members[0];
        forge_revision(plan, member.as_bytes(), hash(0xaa).as_bytes())
    })
}

#[test]
fn an_evidence_record_of_another_member_invocation_or_state_is_refused() -> TestResult {
    for fact in 0..5 {
        refused(|plan| {
            let (from, to) = match fact {
                0 => (plan.members[0].as_bytes().to_vec(), vec![0xaa; 32]),
                1 => (
                    plan.items[plan.at(*b"CIN1")?].digest.as_bytes().to_vec(),
                    vec![0xaa; 32],
                ),
                2 => (
                    plan.items[plan.at(*b"CSC1")?].digest.as_bytes().to_vec(),
                    vec![0xaa; 32],
                ),
                3 => (vec![8; 16], vec![0xaa; 16]),
                _ => (vec![21; 32], vec![0xaa; 32]),
            };
            forge_evidence(plan, &from, &to)
        })?;
    }
    Ok(())
}

#[test]
fn a_revision_whose_state_or_a_measurement_whose_civ1_is_retained_is_refused() -> TestResult {
    let mut plan = base()?;
    plan.retain(*b"CSC1")?;
    refuses_plan(&plan)?;
    let mut plan = base()?;
    let key = (*b"CIV1", plan.items[plan.at(*b"CIV1")?].digest);
    plan.retain(*b"CIV1")?;
    let recording = plan.at(*b"CRR1")?;
    plan.items[recording].children.retain(|child| *child != key);
    refuses_plan(&plan)
}

#[test]
fn a_revision_whose_csr1_is_retained_is_refused() -> TestResult {
    let mut plan = base()?;
    plan.retain(*b"CSR1")?;
    refuses_plan(&plan)
}

#[test]
fn a_group_of_a_step_must_be_at_its_slot_and_in_the_batch() -> TestResult {
    refused_grouped(|plan| {
        let last = *plan.nodes(NodeKind::InputIndex).last().ok_or("group")?;
        plan.edit_at(last, &Edit::Ordinal(5))?;
        regroup(plan)
    })?;
    refused_grouped(|plan| {
        let last = *plan.nodes(NodeKind::InputIndex).last().ok_or("group")?;
        let key = (*b"CPN1", plan.items[last].digest);
        plan.items[last].omit = true;
        plan.kept.push(Kept {
            key,
            edge: ArtifactChildEdgeV1 {
                artifact_class: ErasureArtifactClassV1::TimelineReplay,
                artifact_digest: key.1,
                registration_address: address_of(key.1),
                required: true,
            },
            in_closure: true,
            registered: true,
        });
        Ok(())
    })
}

/// The step names the groups as they are now.
fn regroup(plan: &mut Plan) -> TestResult {
    let groups: Vec<Reference> = plan
        .nodes(NodeKind::InputIndex)
        .into_iter()
        .filter_map(|at| plan.items[at].node.map(|(_, reference)| reference))
        .collect();
    let step = plan.edit_node(NodeKind::InvocationStep, &Edit::Groups(groups))?;
    restep(plan, step)
}

fn refused_grouped(edit: impl FnOnce(&mut Plan) -> TestResult) -> TestResult {
    let mut plan = grouped()?;
    edit(&mut plan)?;
    refuses_plan(&plan)
}

#[test]
fn an_input_index_node_no_step_names_is_refused() -> TestResult {
    refused_grouped(|plan| {
        let last = *plan.nodes(NodeKind::InputIndex).last().ok_or("group")?;
        let (bytes, made) = edited(&plan.items[last].bytes.clone(), &Edit::Ordinal(9))?;
        let mut copy = plan.items[last].clone();
        copy.bytes = bytes;
        copy.digest = made.node_digest;
        copy.node = Some((NodeKind::InputIndex, made));
        plan.items.push(copy);
        Ok(())
    })
}

#[test]
fn a_record_no_root_reaches_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CEB1")?;
        let copy = plan.items[at].clone();
        plan.items.push(copy);
        Ok(())
    })
}

#[test]
fn a_missing_record_and_an_unlisted_child_are_refused() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CSC1")?;
        plan.items[at].omit = true;
        Ok(())
    })?;
    refused(|plan| {
        let at = plan.node(NodeKind::InvocationStep)?;
        plan.items[at].children.pop();
        Ok(())
    })?;
    refused(|plan| {
        let at = plan.node(NodeKind::InvocationStep)?;
        let extra = (*b"CSC1", plan.items[plan.at(*b"CSC1")?].digest);
        plan.items[at].children.push(extra);
        Ok(())
    })
}

#[test]
fn another_children_list_is_refused_for_each_family() -> TestResult {
    for magic in [b"CIN1", b"CPI1", b"CSR1", b"CED1", b"CRR1"] {
        let mut plan = base()?;
        let at = plan.at(*magic)?;
        plan.items[at].children.pop();
        refuses_plan(&plan)?;
    }
    for magic in [b"CIR1", b"CSC1", b"CIV1", b"CEB1"] {
        let mut plan = base()?;
        let at = plan.at(*magic)?;
        plan.items[at].children.push((*b"CSC1", hash(0x95)));
        refuses_plan(&plan)?;
    }
    Ok(())
}

#[test]
fn a_child_two_records_could_satisfy_is_refused() -> TestResult {
    refused(|plan| {
        let at = plan
            .kept
            .iter()
            .position(|kept| kept.key.0 == *b"CPN1")
            .ok_or("a retained node")?;
        let kept = plan.kept[at].clone();
        let other = ArtifactChildEdgeV1 {
            registration_address: hash(0xcd),
            ..kept.edge
        };
        plan.kept.push(Kept {
            edge: other,
            ..kept
        });
        let parent = plan
            .items
            .iter()
            .position(|item| item.children.contains(&kept.key))
            .ok_or("a parent")?;
        plan.items[parent].extra.push(other);
        Ok(())
    })
}

#[test]
fn a_root_that_is_neither_new_nor_retained_is_refused() -> TestResult {
    refused(|plan| plan.reroot(&|roots| [roots, &[native(77)]].concat()))?;
    refused(|plan| plan.reroot(&|_| vec![native(77)]))
}

#[test]
fn the_roots_must_be_one_per_member_and_every_new_revision() -> TestResult {
    let mut plan = base_of(&[shape(0, 1, 0)], &[1])?;
    plan.reroot(&|_| vec![native(101)])?;
    refuses_plan(&plan)?;
    refused(|plan| rehead(plan, None, true))
}

#[test]
fn a_head_or_root_that_does_not_bind_is_refused() -> TestResult {
    refused(|plan| {
        plan.facts.profile = hash(0x65);
        Ok(())
    })?;
    refused(|plan| {
        plan.facts.pass_key = CommunityPassKeyV1::new(T, G, 6)?;
        Ok(())
    })?;
    refused(|plan| {
        rehead(
            plan,
            Some(CommunityPassFrontierV1::Committed(CommunityPassKeyV1::new(
                T, G, 6,
            )?)),
            false,
        )
    })?;
    for cut in [false, true] {
        let mut plan = base()?;
        let bytes = if cut { &mut plan.head } else { &mut plan.root };
        bytes.truncate(bytes.len() - 1);
        assert!(run(&plan)?.is_err());
    }
    Ok(())
}

#[test]
fn the_recording_and_draft_roots_are_exactly_one_each() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CRR1")?;
        plan.items.remove(at);
        Ok(())
    })?;
    refused(|plan| {
        let at = plan.at(*b"CED1")?;
        let copy = plan.items[at].clone();
        plan.items.push(copy);
        Ok(())
    })
}

#[test]
fn a_civ1_no_measurement_names_is_refused_even_when_the_recording_lists_it() -> TestResult {
    refused(|plan| {
        let at = plan.at(*b"CIV1")?;
        let evidence = CommunityInvocationEvidenceV1::from_canonical_cbor(&plan.items[at].bytes)?;
        let bytes = CommunityInvocationEvidenceV1::new(CommunityInvocationEvidenceInputV1 {
            next_state_content_digest: hash(0x78),
            ..*evidence.as_input()
        })?
        .to_canonical_cbor();
        let mut stray = plan.items[at].clone();
        stray.digest = domain_digest(*b"CIV1", &bytes)?;
        stray.bytes = bytes.to_vec();
        let key = (*b"CIV1", stray.digest);
        plan.items.push(stray);
        let recording = plan.at(*b"CRR1")?;
        plan.items[recording].children.push(key);
        Ok(())
    })
}

/// The first CIV1's digest, negotiated tuple and member binding.
fn recorded_digests(plan: &Plan) -> Fallible<[Hash; 3]> {
    let at = plan.at(*b"CIV1")?;
    let evidence = CommunityInvocationEvidenceV1::from_canonical_cbor(&plan.items[at].bytes)?;
    let fields = evidence.as_input();
    Ok([
        plan.items[at].digest,
        fields.negotiated_tuple_digest,
        fields.member_binding_digest,
    ])
}

#[test]
fn a_recording_that_repeats_another_digest_is_refused() -> TestResult {
    for at in 0..3 {
        refused(|plan| {
            let from = recorded_digests(plan)?[at];
            plan.patch(*b"CRR1", from.as_bytes(), hash(0x77).as_bytes())
                .map(|_| ())
        })?;
    }
    Ok(())
}

#[test]
fn a_recording_of_another_pass_is_refused() -> TestResult {
    refused(|plan| {
        let from = plan.facts.pass_key.to_canonical_cbor();
        let to = CommunityPassKeyV1::new(T, G, 6)?.to_canonical_cbor();
        plan.patch(*b"CRR1", &from, &to).map(|_| ())
    })
}

#[test]
fn a_recording_of_another_horizon_is_refused() -> TestResult {
    let horizon = |value: u64| [&[0x1b][..], &value.to_be_bytes()].concat();
    refused(|plan| {
        let (from, to) = (horizon(RECORDING_HORIZON), horizon(RECORDING_HORIZON - 1));
        plan.patch(*b"CRR1", &from, &to).map(|_| ())
    })
}

#[test]
fn a_recording_with_trailing_bytes_is_refused() -> TestResult {
    refuses(
        |plan| {
            let mut bytes = plan.items[plan.at(*b"CRR1")?].bytes.clone();
            bytes.push(0);
            plan.swap(*b"CRR1", bytes).map(|_| ())
        },
        Error::InvalidEncoding,
    )
}

#[test]
fn an_annotation_must_name_its_step_member_slot_and_pass() -> TestResult {
    let broken: [fn(&mut Note); 5] = [
        |note| note.member = hash(0xaa),
        |note| note.step_digest = hash(0xbb),
        |note| note.ordinal = 21,
        |note| note.pass_key = CommunityPassKeyV1::new(T, G, 6).unwrap_or(note.pass_key),
        |note| note.horizon = TRACE_HORIZON - 1,
    ];
    for change in broken {
        let mut plan = annotatable()?;
        let mut note = note_of(&plan)?;
        change(&mut note);
        annotate(&mut plan, &note)?;
        refuses_plan(&plan)?;
    }
    Ok(())
}

#[test]
fn an_annotation_over_no_step_or_a_second_annotation_is_refused() -> TestResult {
    let mut plan = annotatable()?;
    let note = Note {
        inputs: Some(vec![native(0)]),
        ..note_of(&plan)?
    };
    annotate(&mut plan, &note)?;
    refuses_plan(&plan)?;
    let mut plan = annotated()?;
    let note = Note {
        ordinal: 20,
        ..note_of(&plan)?
    };
    annotate(&mut plan, &note)?;
    refuses_plan(&plan)
}

/// The member of the two-member pass whose step the CAT1 covers.
fn covered_member() -> Fallible<Hash> {
    let probe = base_of(&[shape(0, 1, 0), shape(1, 1, 0)], &[])?;
    Ok(note_of(&probe)?.member)
}

/// The two members with `own` annotations on `covered` and `other` on the other.
fn pair_shapes(covered: Hash, (own, other): (usize, usize)) -> Fallible<Vec<Shape>> {
    let probe = base_of(&[shape(0, 1, 0), shape(1, 1, 0)], &[])?;
    Ok((probe.members.iter())
        .zip(0..)
        .map(|(member, index)| Shape {
            annotations: if *member == covered { own } else { other },
            ..shape(index, 1, 0)
        })
        .collect())
}

/// Two members, `own` annotations on the one the CAT1 covers and `other` on the other.
fn annotated_pair(own: usize, other: usize) -> Fallible<Plan> {
    let shapes = pair_shapes(covered_member()?, (own, other))?;
    let mut plan = base_of(&shapes, &[])?;
    let note = note_of(&plan)?;
    annotate(&mut plan, &note)?;
    Ok(plan)
}

#[test]
fn a_retained_count_that_is_not_the_cat1s_for_its_member_is_refused() -> TestResult {
    refuses_plan(&annotated_pair(2, 0)?)?;
    refuses_plan(&annotated_pair(1, 1)?)
}

#[test]
fn a_retained_count_without_a_cat1_is_refused() -> TestResult {
    refuses_plan(&base_of(&[annotated_shape()], &[])?)
}

#[test]
fn only_the_annotated_member_retains_a_count() -> TestResult {
    admitted_of(&annotated_pair(1, 0)?).map(|_| ())
}

#[test]
fn an_annotation_whose_cat1_is_retained_is_refused() -> TestResult {
    let mut plan = annotated()?;
    plan.retain(*b"CAT1")?;
    refuses_plan(&plan)
}

/// The inputs of the base pass's step, with each artifact at `address`.
fn rehomed_artifacts(address: Hash) -> Vec<Typed<'static>> {
    let members = Shape {
        metadata: 1,
        ..shape(0, 1, 1)
    };
    refs(&members)
        .into_iter()
        .map(|input| match input {
            Typed::Artifact {
                owner_reference,
                artifact_class,
                artifact_digest,
                source_scope_binding_digest,
                ..
            } => Typed::Artifact {
                owner_reference,
                artifact_class,
                artifact_digest,
                registration_address: address,
                source_scope_binding_digest,
            },
            other => other,
        })
        .collect()
}

#[test]
fn a_ces1_input_that_names_another_registration_address_is_refused() -> TestResult {
    refused(|plan| {
        let list = rehomed_artifacts(hash(0xcc));
        let step = plan.edit_node(NodeKind::InvocationStep, &Edit::Inputs(list))?;
        restep(plan, step)
    })
}

#[test]
fn a_foreign_input_beside_valid_ones_is_refused() -> TestResult {
    refused(|plan| {
        let foreign = Typed::Artifact {
            owner_reference: hash(10),
            artifact_class: ErasureArtifactClassV1::CausalTrace,
            artifact_digest: indexed(7),
            registration_address: address_of(indexed(7)),
            source_scope_binding_digest: hash(12),
        };
        let at = plan.node(NodeKind::InvocationStep)?;
        let step = [1, 2]
            .into_iter()
            .find_map(|position| {
                let mut list = rehomed_artifacts(address_of(indexed(0)));
                list.insert(position, foreign);
                plan.edit_at(at, &Edit::Inputs(list)).ok()
            })
            .ok_or("an ordered input list")?;
        restep(plan, step)
    })
}

#[test]
fn a_retained_twin_that_no_ard1_lists_is_ignored() -> TestResult {
    let mut plan = base()?;
    let kept = (plan.kept.iter())
        .find(|kept| kept.key.0 == *b"CPN1")
        .cloned()
        .ok_or("a retained node")?;
    let twin = ArtifactChildEdgeV1 {
        registration_address: hash(0xcd),
        ..kept.edge
    };
    plan.kept.push(Kept { edge: twin, ..kept });
    admitted_of(&plan)?;
    Ok(())
}

/// A copy of the last group node at another ordinal, which no step names.
fn group_twin(plan: &mut Plan) -> Fallible<Reference> {
    let last = *plan.nodes(NodeKind::InputIndex).last().ok_or("group")?;
    let (bytes, made) = edited(&plan.items[last].bytes.clone(), &Edit::Ordinal(15))?;
    let mut twin = plan.items[last].clone();
    twin.bytes = bytes;
    twin.digest = made.node_digest;
    twin.node = Some((NodeKind::InputIndex, made));
    plan.items.push(twin);
    Ok(made)
}

/// An Annotation CPN1 over the step and `extra`.
fn name_in_annotation(plan: &mut Plan, extra: Reference) -> TestResult {
    let step = step_reference(plan)?;
    let note = Note {
        inputs: Some(vec![extra, step]),
        ..note_of(plan)?
    };
    annotate(plan, &note)
}

#[test]
fn an_input_index_node_only_an_annotation_names_is_refused() -> TestResult {
    let mut plan = base_of(
        &[Shape {
            annotations: 1,
            ..shape(0, 0, 260)
        }],
        &[],
    )?;
    let twin = group_twin(&mut plan)?;
    name_in_annotation(&mut plan, twin)?;
    refuses_plan(&plan)
}

#[test]
fn a_root_that_is_not_a_retained_node_is_refused() -> TestResult {
    let mut plan = base_of(&[shape(0, 1, 0)], &[1])?;
    plan.reroot(&|roots| {
        (roots.iter())
            .map(|root| {
                if *root == native(101) {
                    native(77)
                } else {
                    *root
                }
            })
            .collect()
    })?;
    refuses_plan(&plan)
}

#[test]
fn a_retained_root_is_matched_by_its_node_digest() -> TestResult {
    let plan = base_of(&[shape(0, 0, 0)], &[1])?;
    admitted_of(&plan)?;
    Ok(())
}

#[test]
fn every_root_binding_fact_is_checked() -> TestResult {
    let edits: [fn(&mut CommunityGraphRootInputV1<'_>); 4] = [
        |fields| fields.profile_digest = hash(0x65),
        |fields| fields.generation = [9; 16],
        |fields| fields.selected_head_digest = hash(0x66),
        |fields| fields.timeline = TimelineId::from_ulid(Ulid::from_bytes([8; 16])),
    ];
    for edit in edits {
        refused(|plan| with_root(plan, edit))?;
    }
    Ok(())
}

/// The pass's nodes moved into the block of roster rank `rank`.
fn renumber(plan: &mut Plan, rank: u8) -> TestResult {
    let block = u32::from(rank) * 32;
    let step = plan.edit_node(NodeKind::InvocationStep, &Edit::Ordinal(block + 16))?;
    plan.edit_node(NodeKind::StateRevision, &Edit::Ordinal(block + 17))?;
    plan.edit_node(NodeKind::Measurement, &Edit::Ordinal(block + 18))?;
    restep(plan, step)
}

/// The roster lists `rank` retained members before the pass's member.
fn list_before(plan: &mut Plan, rank: u8) -> TestResult {
    let roots: Vec<Reference> = (0..rank).map(|at| native(110 + at)).collect();
    let mut order: Vec<Hash> = (0..rank).map(|at| hash(0xa0 + at)).collect();
    order.extend(plan.members.iter().copied());
    reroster(plan, &order)?;
    plan.reroot(&|current| [current, roots.as_slice()].concat())?;
    plan.kept.extend(
        roots
            .iter()
            .map(|root| kept_of((*b"CPN1", root.node_digest))),
    );
    Ok(())
}

/// A one-member pass whose roster lists `rank` retained members before it.
fn at_rank(rank: u8) -> Fallible<Plan> {
    let mut plan = base()?;
    renumber(&mut plan, rank)?;
    list_before(&mut plan, rank)?;
    Ok(plan)
}

#[test]
fn a_member_at_the_last_roster_rank_is_admitted_and_one_past_it_is_not() -> TestResult {
    admitted_of(&at_rank(2)?)?;
    refuses_plan(&at_rank(3)?)
}

/// The nodes of `kind` in ordinal order.
fn by_ordinal(plan: &Plan, kind: NodeKind) -> Vec<usize> {
    let mut found = plan.nodes(kind);
    found.sort_by_key(|at| plan.items[*at].node.map(|(_, node)| node.node_ordinal));
    found
}

/// The records of the second member's step, measurement and evidence are
/// left out, and the CRR1 no longer lists them.
fn drop_records(plan: &mut Plan, dropped: &[usize]) -> TestResult {
    let keys: Vec<Key> = dropped[1..]
        .iter()
        .map(|at| (plan.items[*at].magic, plan.items[*at].digest))
        .collect();
    for at in dropped {
        plan.items[*at].omit = true;
    }
    let recording = plan.at(*b"CRR1")?;
    plan.items[recording]
        .children
        .retain(|child| !keys.contains(child));
    Ok(())
}

/// The second member keeps a revision that follows the first member's
/// measurement instead of a step of its own.
fn strand_second_member(plan: &mut Plan) -> TestResult {
    let revisions = by_ordinal(plan, NodeKind::StateRevision);
    let (steps, measurements) = (
        by_ordinal(plan, NodeKind::InvocationStep),
        by_ordinal(plan, NodeKind::Measurement),
    );
    let measured = plan.items[measurements[0]].node.ok_or("no node")?.1;
    let evidence = plan.items.iter().rposition(|item| item.magic == *b"CIV1");
    let stepless = plan.items[steps[1]].digest;
    plan.edit_at(revisions[1], &Edit::Natives(vec![measured]))?;
    plan.rekey((*b"CPN1", stepless), (*b"CPN1", measured.node_digest));
    drop_records(
        plan,
        &[steps[1], measurements[1], evidence.ok_or("a CIV1")?],
    )
}

/// The CRR1 of the members whose CIV1 is still in the batch.
fn recorded_again(plan: &mut Plan) -> TestResult {
    let mut kept = Vec::new();
    for item in (plan.items.iter()).filter(|item| item.magic == *b"CIV1" && !item.omit) {
        kept.push(CommunityInvocationEvidenceV1::from_canonical_cbor(
            &item.bytes,
        )?);
    }
    let due: Vec<CommunityReplayMemberBindingV1> = (kept.iter())
        .map(|evidence| CommunityReplayMemberBindingV1 {
            member_binding_digest: evidence.as_input().member_binding_digest,
            negotiated_tuple_digest: evidence.as_input().negotiated_tuple_digest,
        })
        .collect();
    let rows: Vec<CommunityReplayMemberV1<'_>> = (kept.iter())
        .map(|evidence| CommunityReplayMemberV1 {
            invocation: evidence,
            retained_annotation_count: 0,
            omissions: CommunityAnnotationOmissionsV1::none(),
        })
        .collect();
    let bytes = CommunityReplayRecordingV1::new(CommunityReplayRecordingInputV1 {
        pass_key: plan.facts.pass_key,
        due_roster: &due,
        members: &rows,
        evidence_not_after_micros: RECORDING_HORIZON,
    })?
    .to_canonical_cbor();
    plan.swap(*b"CRR1", bytes.to_vec()).map(|_| ())
}

#[test]
fn a_revision_over_a_node_that_is_no_step_is_refused() -> TestResult {
    let mut plan = base_of(&[shape(0, 1, 0), shape(1, 1, 0)], &[])?;
    strand_second_member(&mut plan)?;
    recorded_again(&mut plan)?;
    refuses_plan(&plan)
}

/// Two invoked members whose order in `shapes` is not their digest order.
fn reversed_pair() -> Fallible<Plan> {
    (1..8)
        .map(|second| base_of(&[shape(0, 1, 0), shape(second, 1, 0)], &[]))
        .find(|built| {
            !built
                .as_ref()
                .is_ok_and(|plan| plan.members[0] < plan.members[1])
        })
        .unwrap_or(Err("a pair in reversed digest order".into()))
}

#[test]
fn the_roster_is_in_digest_order_when_the_stable_entry_order_differs() -> TestResult {
    let plan = reversed_pair()?;
    admitted_of(&plan)?;
    let head = CommunitySelectedHeadV1::from_canonical_cbor(&plan.head)?;
    let roster: Vec<Hash> = (head.as_input().member_heads.iter())
        .map(|member| member.member_binding_digest)
        .collect();
    let mut sorted = plan.members.clone();
    sorted.sort_unstable();
    assert_eq!(roster, sorted);
    assert_ne!(roster, plan.members);
    Ok(())
}

/// The CSH1 with `edit` applied, and the CGR1 naming it.
fn recoordinate(
    plan: &mut Plan,
    edit: impl FnOnce(&mut CommunitySelectedHeadInputV1<'_>),
) -> TestResult {
    let source = plan.head.clone();
    let head = CommunitySelectedHeadV1::from_canonical_cbor(&source)?;
    let fields = head.as_input();
    let members: Vec<CommunityMemberHeadV1> = fields.member_heads.iter().collect();
    let mut made = CommunitySelectedHeadInputV1 {
        timeline: fields.timeline,
        generation: fields.generation,
        frontier: fields.frontier,
        member_heads: CommunityMemberHeadsV1::from_members(&members),
        event_logical_head: fields.event_logical_head,
        profile_digest: fields.profile_digest,
        host_progress_digest: fields.host_progress_digest,
    };
    edit(&mut made);
    let bytes = CommunitySelectedHeadV1::new(made)?
        .to_canonical_cbor()
        .to_vec();
    let digest = domain_digest(*b"CSH1", &bytes)?;
    with_root(plan, |root| root.selected_head_digest = digest)?;
    plan.head = bytes;
    Ok(())
}

#[test]
fn a_head_of_another_profile_is_refused() -> TestResult {
    refused(|plan| recoordinate(plan, |fields| fields.profile_digest = hash(0x65)))
}

/// The CGR1 in another store, with its roots in that store too: the roots and
/// the store cannot differ alone, so the batch's nodes no longer match either.
fn rehome_root(plan: &mut Plan, store: [u8; 16]) -> TestResult {
    let source = plan.root.clone();
    let root = CommunityGraphRootV1::from_canonical_cbor(&source)?;
    let roots: Vec<Reference> = (root.as_input().roots.iter().flatten())
        .map(|reference| Reference {
            store_incarnation: store,
            ..reference
        })
        .collect();
    let made = CommunityGraphRootV1::new(CommunityGraphRootInputV1 {
        store_incarnation: store,
        roots: CommunityNativeNodeReferencesV1::from_references(&roots),
        ..*root.as_input()
    })?;
    plan.root = made.to_canonical_cbor().to_vec();
    Ok(())
}

#[test]
fn a_root_of_another_store_is_refused() -> TestResult {
    refused(|plan| rehome_root(plan, [4; 16]))
}
