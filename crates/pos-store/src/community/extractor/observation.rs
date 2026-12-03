//! The `Observation` form of the sealed extractor (ADR-129 revision 9, R9.7
//! and R11.2(4); owner decisions of 2026-11-29 on #560, erratum items 10-12).
//!
//! One minted materialization's records are admitted as one batch of at most
//! 2048 COW1s (the CAU1 `object_bindings` bound):
//!
//! - the CES1s it mints (purpose 0 / kind 3), each under its own source
//!   scope binding as scope cover, because the CSB1 names each CES1 by a ref
//!   that contains its registration address;
//! - the CPE1, the Observation CPN1 and the `InputIndex` CPN1s (purpose 0 /
//!   kind 3), the COV1 (kind 2, `PreparedInvocation`, as the annex says) and
//!   the CIB1 groups (kind 7), under the materialization's CSB1 as scope
//!   cover.
//!
//! Every key the caller supplies has the materialization as its parent
//! operation (`Control(M_id)`); a record's own `header.operation` is its
//! key's protection ID (ADR-128), so the parent is what ties a record to
//! `M_id`. There is no CGR1. The CSI1 head must still equal the CPR1
//! predecessor head of the Reserve it rides in.
//!
//! Each ARD1 lists the children R11.2(4) gives. A COV1, a CES1, a CIB1 and
//! the CPE1 each list no child. The Observation CPN1 lists its COV1 and its
//! CES1s (or its group CPN1s); an `InputIndex` CPN1 lists its CIB1 and its
//! CES1s. A child that is a CES1 ref must name the very record it lists: the
//! owner, class, digest, registration address and source scope of the ref are
//! those of the CES1 (in the batch, or retained). A child that is a group
//! ref must be the whole reference (store incarnation, producer ordinal, node
//! ordinal and digest) of a group `InputIndex` CPN1 of the batch. A CES1 a
//! former materialization already holds is listed without being republished.
//! The CPE1 is in the batch, outside the closure.
//!
//! A key no record of the batch names is refused: the keys are exactly the
//! ones the records need.
//!
//! The CPE1 is tied to the Observation CPN1 and the COV1: the CES1 inputs of
//! the Observation CPN1 (direct, or the leaves of its groups) are exactly the
//! CES1s of the CPE1's rows, `SourceGenesis` is its sole input exactly when
//! the CPE1 has no rows (R9.3; it is refused in any CIB1 or `InputIndex`
//! CPN1), the COV1 is the one the CPE1's `observation_value_digest` names, and
//! the CPE1's horizon is its header's. An `InputIndex` CPN1 has the
//! consumer's Endogenous class.
//!
//! A CIB1 records its group (ADR-129 §3): its leaves are the typed inputs of
//! the `InputIndex` CPN1 whose content it is, and its `consumer_content` is
//! the Observation CPN1's content, the COV1. The Observation CPN1's
//! groups are consecutive 256-leaf chunks of one strictly ascending list of
//! `total_leaf_count` leaves, in the order it lists them, and only the last
//! chunk may be shorter (the CPN1 codec holds the group count to
//! `ceil(total / 256)`, so 2 to 16). An `InputIndex` CPN1 with grouped inputs
//! cannot be built (the CPN1 codec refuses it), so the extractor never sees
//! one.
//!
//! The CAR1 host provenance of every record but a CES1 is the
//! materialization's CPV1 digest, the batch input's `provenance_digest`, which
//! the Observation CPN1 carries too; a CES1's is
//! its own logical digest (erratum item 14: the CPV1 commits to the CSB1,
//! which holds the CES1 registration addresses, so it cannot be a CES1's
//! provenance). A CES1's `owner_reference` is the catalogue owner of the
//! batch's own `(T, G)`, and so is a retained CES1's. That relies on the
//! minting rule that every CES1 of a pass has owner
//! `catalogue_owner(input.timeline, pass.generation)`, a fork child's
//! parent-owned CES1s included (they sit under two cohort KEYS, one per
//! owning Timeline, not under two owners); a minting change that gave a
//! parent-owned CES1 the parent's owner would fail the fork-child test. A
//! CES1's horizon is its header's.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::community_lifecycle::{
    community_catalogue_owner_reference_v1, CommunityArtifactKindV1, CommunityArtifactOperationV1,
    CommunityArtifactPurposeV1, CommunityEventSourceV1, CommunityInputGroupV1,
    CommunityInputIndexV1, CommunityLifecycleErrorV1 as Error, CommunityNativeNodeInputV1,
    CommunityNativeNodeKindV1, CommunityNativeNodeReferenceV1, CommunityNativeNodeV1,
    CommunityObservationSourceInputV1, CommunityObservationSourceV1, CommunityObservationValueV1,
    CommunityTypedInputRefV1, MAX_COMMUNITY_DIRECT_INPUTS_V1, MAX_COMMUNITY_OBJECT_BINDINGS_V1,
};
use pos_core::{
    ArtifactChildEdgeV1, ErasureArtifactClassV1, Hash, RecordedDependencyClassV1, TimelineId,
};

use super::{
    authenticate, Authenticated, BatchBinding, CommunityArtifactBatchV1,
    CommunityArtifactProtectorV1, CommunityArtifactRecordInputV1,
};
use crate::community::protection::CommunityProtectedRecordV1;

/// A CES1 an earlier materialization already registered: a new one lists it
/// as a child without republishing it.
#[derive(Clone, Copy)]
pub struct CommunityRetainedSourceV1 {
    /// `H(CES1)`, the logical identity.
    pub digest: Hash,
    /// Its ARD1 edge: class `TimelineReplay`, required.
    pub edge: ArtifactChildEdgeV1,
    /// Its CES1 `owner_reference`.
    pub owner_reference: Hash,
    /// Its CES1 `source_scope_binding_digest`.
    pub source_scope_binding_digest: Hash,
    /// Its CES1 `evidence_not_after`, in microseconds.
    pub evidence_not_after_micros: u64,
}

/// One minted materialization's batch and the facts every record must bind.
#[derive(Clone, Copy)]
pub struct CommunityObservationBatchInputV1<'a> {
    /// The protected store incarnation every CPN1 names.
    pub store_incarnation: [u8; 16],
    /// The execution Timeline.
    pub timeline: TimelineId,
    /// The execution generation.
    pub generation: [u8; 16],
    /// `M_id`, the CPE1's and the COV1's `operation_id`, and the parent
    /// operation of every key.
    pub operation_id: [u8; 16],
    /// The COB1 commitment every CAR1 binds.
    pub owner_binding_digest: Hash,
    /// The materialization's CSB1 digest, the cover of every record but the
    /// CES1s.
    pub scope_cover_digest: Hash,
    /// The materialization's CPV1 digest: the provenance of the Observation
    /// CPN1 and the CAR1 provenance of every record but a CES1.
    pub provenance_digest: Hash,
    /// The CPE1's `authority_request_digest`, which both CPN1 kinds carry as
    /// their `authorization_digest`.
    pub authority_request_digest: Hash,
    /// Every COW1 of the batch, at most 2048.
    pub records: &'a [CommunityArtifactRecordInputV1<'a>],
    /// The CES1s the closure already holds.
    pub retained_sources: &'a [CommunityRetainedSourceV1],
    /// The CSI1 row's current head.
    pub current_head: Hash,
    /// The Reserve's CPR1 predecessor head.
    pub expected_head: Hash,
}

/// The CES1 a child names: the fields of a mode-2 typed input ref.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SourceRef {
    owner: Hash,
    class: ErasureArtifactClassV1,
    digest: Hash,
    address: Hash,
    scope: Hash,
}

/// A logical child of a record.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Child {
    /// A record named by its family and logical digest.
    Plain([u8; 4], Hash),
    /// A group `InputIndex` CPN1, named by its whole native reference.
    Group(CommunityNativeNodeReferenceV1),
    /// A CES1 named by its whole ref.
    Source(SourceRef),
}

/// A record's logical identity, the children its ARD1 must list and whether
/// it is the Observation CPN1.
struct Facts {
    logical: Hash,
    children: Vec<Child>,
    observation: bool,
    cover: Hash,
    /// A CES1's `(owner_reference, source_scope_binding_digest)`.
    source: Option<(Hash, Hash)>,
    /// A CIB1's consumer content and leaves.
    bundle: Option<Bundle>,
    /// An `InputIndex` CPN1's CIB1 and direct inputs.
    indexed: Option<Indexed>,
    /// A CPN1's native reference.
    reference: Option<CommunityNativeNodeReferenceV1>,
    /// A grouped Observation CPN1's declared leaf total.
    total: Option<u64>,
    /// The `SourceGenesis` refs of a direct input index.
    genesis: usize,
    /// The Observation CPN1's direct CES1 inputs.
    inputs: Vec<Child>,
    /// What a CPE1 commits to.
    proof: Option<ProofFacts>,
}

/// What a CPE1 commits to: the CES1 of each row and the COV1 it observes.
struct ProofFacts {
    rows: Vec<Child>,
    value: Hash,
}

/// What a CIB1 records of its group.
struct Bundle {
    consumer: Child,
    leaves: Vec<Child>,
}

/// What an `InputIndex` CPN1 holds of its group.
struct Indexed {
    bundle: Hash,
    leaves: Vec<Child>,
}

impl Facts {
    /// A record with no children under the batch's cover.
    const fn plain(logical: Hash, cover: Hash) -> Self {
        Self {
            logical,
            children: Vec::new(),
            observation: false,
            cover,
            source: None,
            bundle: None,
            indexed: None,
            reference: None,
            total: None,
            genesis: 0,
            inputs: Vec::new(),
            proof: None,
        }
    }
}

/// One authenticated record of the batch.
struct Read {
    magic: [u8; 4],
    facts: Facts,
    provenance: Hash,
    /// The key operation that protected the record.
    operation: CommunityArtifactOperationV1,
    record: CommunityProtectedRecordV1,
}

/// A record or retained CES1 a child can resolve to.
#[derive(Clone, Copy)]
struct Known {
    index: Option<usize>,
    edge: ArtifactChildEdgeV1,
    source: Option<(Hash, Hash)>,
    reference: Option<CommunityNativeNodeReferenceV1>,
}

impl Known {
    /// A batch record, or a retained CES1 that is `TimelineReplay` and
    /// required.
    fn replayable(&self) -> bool {
        self.index.is_some()
            || (self.edge.artifact_class == ErasureArtifactClassV1::TimelineReplay
                && self.edge.required)
    }

    /// Whether this is the record a CES1 ref names.
    fn is(&self, reference: &SourceRef) -> bool {
        self.edge.registration_address == reference.address
            && self.edge.artifact_class == reference.class
            && self.source == Some((reference.owner, reference.scope))
    }
}

/// One family reader: the plain record and its binding to the batch.
type Reader = fn(&Authenticated, &CommunityObservationBatchInputV1<'_>) -> Result<Facts, Error>;

/// The families of a materialization by their record magic.
const FAMILIES: [([u8; 4], Reader); 5] = [
    (*b"CES1", read_source),
    (*b"COV1", read_value),
    (*b"CPE1", read_proof),
    (*b"CIB1", read_group),
    (*b"CPN1", read_node),
];

/// Verify one materialization's batch and prepare it.
pub(super) fn prepare_observation(
    input: &CommunityObservationBatchInputV1<'_>,
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<CommunityArtifactBatchV1, Error> {
    if input.current_head != input.expected_head {
        return Err(Error::StaleFrontier);
    }
    check_inputs(input, keys)?;
    let read = read_all(input, keys)?;
    check_set(&read, (input, keys))?;
    Ok(CommunityArtifactBatchV1 {
        #[cfg(target_os = "linux")]
        timeline: input.timeline,
        #[cfg(target_os = "linux")]
        generation: input.generation,
        records: read.into_iter().map(|read| read.record).collect(),
        graph_root_digest: None,
        closure_index: Vec::new(),
    })
}

/// At most 2048 records, under keys whose parent is this materialization.
fn check_inputs(
    input: &CommunityObservationBatchInputV1<'_>,
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<(), Error> {
    if input.records.len() > MAX_COMMUNITY_OBJECT_BINDINGS_V1 {
        return Err(Error::BoundsExceeded);
    }
    let parent = CommunityArtifactOperationV1::Control(input.operation_id);
    if keys
        .iter()
        .all(|key| key.key_intent().as_input().parent_operation == parent)
    {
        check_retained(input)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// A retained CES1 is of this generation's catalogue owner, like every
/// CES1 the batch itself holds.
fn check_retained(input: &CommunityObservationBatchInputV1<'_>) -> Result<(), Error> {
    // Any Timeline and generation have a catalogue owner, so `ok` never drops one.
    let owner = community_catalogue_owner_reference_v1(input.timeline, input.generation).ok();
    if input
        .retained_sources
        .iter()
        .all(|retained| Some(retained.owner_reference) == owner)
    {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Authenticate and read every record.
fn read_all(
    input: &CommunityObservationBatchInputV1<'_>,
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<Vec<Read>, Error> {
    let binding = BatchBinding {
        timeline: input.timeline,
        generation: input.generation,
        owner_binding_digest: input.owner_binding_digest,
    };
    input
        .records
        .iter()
        .map(|record| {
            authenticate(*record, binding, keys)
                .and_then(|authenticated| read_record(authenticated, input))
        })
        .collect()
}

/// The family of one authenticated COW1, with its header held to the
/// family's purpose, kind and cover.
fn read_record(
    authenticated: Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Read, Error> {
    let [_, _, a, b, c, d, ..] = authenticated.plaintext.as_slice() else {
        return Err(Error::InvalidBinding);
    };
    let magic = [*a, *b, *c, *d];
    let reader = FAMILIES
        .iter()
        .find(|(family, _)| *family == magic)
        .map(|(_, reader)| *reader)
        .ok_or(Error::InvalidBinding)?;
    let facts = reader(&authenticated, input)?;
    check_header(&authenticated, magic, facts.cover)?;
    Ok(Read {
        magic,
        facts,
        provenance: authenticated.provenance,
        operation: authenticated.header.operation,
        record: authenticated.record,
    })
}

/// The COW1 record kind of a family (erratum item 11, annex §1, §4): the
/// COV1 is kind 2, a CIB1 kind 7 and every other record kind 3.
const fn family_kind(magic: [u8; 4]) -> CommunityArtifactKindV1 {
    match &magic {
        b"COV1" => CommunityArtifactKindV1::PreparedInvocation,
        b"CIB1" => CommunityArtifactKindV1::BoundedRecordBundle,
        _ => CommunityArtifactKindV1::ExecutionProvenance,
    }
}

/// The header is purpose 0, the family's kind and the family's cover.
fn check_header(authenticated: &Authenticated, magic: [u8; 4], cover: Hash) -> Result<(), Error> {
    let header = &authenticated.header;
    if header.purpose == CommunityArtifactPurposeV1::ExecutionState
        && header.record_kind == family_kind(magic)
        && header.scope_cover_digest == cover
    {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// A CES1 of this generation's catalogue owner (a fork child's parent-owned
/// CES1 carries the child's owner, as its Timeline is the owning one), with
/// the horizon of its header, its own logical digest as CAR1 provenance
/// (erratum item 14) and its own source scope as cover. The Observation
/// CPN1's ref to it must then name this very owner and scope.
fn read_source(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let source = CommunityEventSourceV1::from_canonical_cbor(&authenticated.plaintext)?;
    check_source(&source, authenticated, input)?;
    let fields = source.as_input();
    Ok(Facts {
        source: Some((fields.owner_reference, fields.source_scope_binding_digest)),
        ..Facts::plain(source.digest(), fields.source_scope_binding_digest)
    })
}

/// The CES1's owner, header horizon and CAR1 provenance. A CES1's provenance
/// is its own digest because the materialization's CPV1 commits to the CSB1,
/// which holds the CES1 registration addresses, so it would be a cycle.
fn check_source(
    source: &CommunityEventSourceV1<'_>,
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<(), Error> {
    let fields = source.as_input();
    // Any Timeline and generation have a catalogue owner, so `ok` never drops one.
    let owner = community_catalogue_owner_reference_v1(input.timeline, input.generation).ok();
    if Some(fields.owner_reference) == owner
        && fields.evidence_not_after_micros == authenticated.header.evidence_not_after_micros
        && authenticated.provenance == source.digest()
    {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The COV1 of this materialization.
fn read_value(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let value = CommunityObservationValueV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = value.as_input();
    if (fields.timeline, fields.generation, fields.operation_id)
        != (input.timeline, input.generation, input.operation_id)
    {
        return Err(Error::InvalidBinding);
    }
    Ok(Facts::plain(value.digest(), input.scope_cover_digest))
}

/// The CPE1 of this materialization and its authority.
fn read_proof(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let proof = CommunityObservationSourceV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = proof.as_input();
    if (fields.timeline, fields.generation, fields.operation_id)
        != (input.timeline, input.generation, input.operation_id)
        || fields.authority_request_digest != input.authority_request_digest
        || fields.evidence_not_after_micros != authenticated.header.evidence_not_after_micros
    {
        return Err(Error::InvalidBinding);
    }
    proof_rows(fields).map(|rows| Facts {
        proof: Some(ProofFacts {
            rows,
            value: fields.observation_value_digest,
        }),
        ..Facts::plain(proof.digest(), input.scope_cover_digest)
    })
}

/// The CES1 each CPE1 row names, by its typed ref.
fn proof_rows(fields: &CommunityObservationSourceInputV1) -> Result<Vec<Child>, Error> {
    fields
        .event_rows
        .iter()
        .map(|row| ref_child(row.source.typed_ref()))
        .collect::<Result<Vec<_>, Error>>()
        .map(|rows| rows.into_iter().flatten().collect())
}

/// A CIB1 of the header's Timeline and generation, with the leaves and
/// consumer content it records.
fn read_group(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let group = CommunityInputGroupV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = group.as_input();
    let coordinates = (fields.timeline, fields.generation) == (input.timeline, input.generation);
    if !coordinates || genesis_refs(CommunityInputIndexV1::Direct(fields.leaves)) != 0 {
        return Err(Error::InvalidBinding);
    }
    let consumer = fields.consumer_content;
    let bundle = Bundle {
        consumer: Child::Plain(consumer.record_magic, consumer.logical_digest),
        leaves: input_children(CommunityInputIndexV1::Direct(fields.leaves))?,
    };
    Ok(Facts {
        bundle: Some(bundle),
        ..Facts::plain(group.digest(), input.scope_cover_digest)
    })
}

/// An Observation or `InputIndex` CPN1 bound to the batch, with the children
/// its ARD1 must list.
fn read_node(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = node.as_input();
    let observation = check_node(&node, authenticated, input)?;
    check_index(fields, observation)?;
    let content = fields.content;
    let inputs = input_children(fields.input_index)?;
    let indexed = (!observation).then(|| Indexed {
        bundle: content.logical_digest,
        leaves: inputs.clone(),
    });
    let mut children = vec![Child::Plain(content.record_magic, content.logical_digest)];
    let direct = direct_inputs(fields.input_index, observation, &inputs);
    children.extend(inputs);
    Ok(Facts {
        children,
        observation,
        indexed,
        reference: Some(node.reference()),
        total: grouped_total(fields.input_index),
        genesis: genesis_refs(fields.input_index),
        inputs: direct,
        ..Facts::plain(node.reference().node_digest, input.scope_cover_digest)
    })
}

/// The direct inputs of an Observation CPN1: its `inputs` when the index is
/// `Direct`. A grouped one lists its groups, whose leaves `observes` reads
/// through each group's `InputIndex` CPN1.
fn direct_inputs(
    index: CommunityInputIndexV1<'_>,
    observation: bool,
    inputs: &[Child],
) -> Vec<Child> {
    if observation && matches!(index, CommunityInputIndexV1::Direct(_)) {
        inputs.to_vec()
    } else {
        Vec::new()
    }
}

/// An `InputIndex` CPN1 has the consumer's Endogenous class and no
/// `SourceGenesis` input: presentation inputs never flow through an
/// Endogenous group (ADR-129 section 3) and genesis is the sole input of an
/// empty cut's Observation CPN1 (R9.3).
fn check_index(fields: &CommunityNativeNodeInputV1<'_>, observation: bool) -> Result<(), Error> {
    let plain = fields.dependency_class == RecordedDependencyClassV1::EndogenousRecomputed
        && genesis_refs(fields.input_index) == 0;
    if observation || plain {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// How many `SourceGenesis` refs a direct input index holds.
fn genesis_refs(index: CommunityInputIndexV1<'_>) -> usize {
    match index {
        CommunityInputIndexV1::Direct(inputs) => inputs
            .iter()
            .flatten()
            .filter(|input| matches!(input, CommunityTypedInputRefV1::SourceGenesis { .. }))
            .count(),
        _ => 0,
    }
}

/// The leaf total a grouped input index declares.
const fn grouped_total(index: CommunityInputIndexV1<'_>) -> Option<u64> {
    match index {
        CommunityInputIndexV1::Grouped {
            total_leaf_count, ..
        } => Some(total_leaf_count),
        _ => None,
    }
}

/// The CPN1 is an Observation or `InputIndex` node over its COV1 or CIB1,
/// bound to the store, the batch, the cover, the authority, the CAR1
/// provenance and the header's horizon; whether it is the Observation node.
fn check_node(
    node: &CommunityNativeNodeV1<'_>,
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<bool, Error> {
    let fields = node.as_input();
    // An `InputIndex` node's content is fixed to CIB1 by the codec.
    let (observation, content) = match fields.kind {
        CommunityNativeNodeKindV1::Observation => (true, *b"COV1"),
        CommunityNativeNodeKindV1::InputIndex => (false, fields.content.record_magic),
        _ => return Err(Error::InvalidBinding),
    };
    if node_binding(fields) == required_binding(authenticated, input, content) {
        Ok(observation)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// What a node binds: its content family, store, Timeline and generation,
/// cover, authority, provenance and horizon.
type NodeBinding = ([u8; 4], [u8; 16], (TimelineId, [u8; 16]), [Hash; 3], u64);

/// The binding the CPN1's own fields give.
const fn node_binding(fields: &CommunityNativeNodeInputV1<'_>) -> NodeBinding {
    (
        fields.content.record_magic,
        fields.store_incarnation,
        (fields.timeline, fields.generation),
        [
            fields.scope_binding_digest,
            fields.authorization_digest,
            fields.provenance_digest,
        ],
        fields.evidence_not_after_micros,
    )
}

/// The binding the batch requires of a CPN1 over `content`.
const fn required_binding(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
    content: [u8; 4],
) -> NodeBinding {
    let header = &authenticated.header;
    (
        content,
        input.store_incarnation,
        (header.timeline, header.generation),
        [
            input.scope_cover_digest,
            input.authority_request_digest,
            authenticated.provenance,
        ],
        header.evidence_not_after_micros,
    )
}

/// The logical children a node's inputs name: each CES1 ref, each group
/// CPN1, nothing for the `SourceGenesis` of an empty cut.
fn input_children(index: CommunityInputIndexV1<'_>) -> Result<Vec<Child>, Error> {
    match index {
        CommunityInputIndexV1::Direct(inputs) => inputs
            .iter()
            .flatten()
            .map(ref_child)
            .collect::<Result<Vec<_>, Error>>()
            .map(|children| children.into_iter().flatten().collect()),
        CommunityInputIndexV1::Grouped { groups, .. } => {
            Ok(groups.iter().flatten().map(Child::Group).collect())
        }
        CommunityInputIndexV1::Empty => Ok(Vec::new()),
    }
}

/// The child one direct input names: the CES1 of a mode-2 ref, none for the
/// `SourceGenesis` of an empty cut, and a refusal for any other ref.
const fn ref_child(input: CommunityTypedInputRefV1<'_>) -> Result<Option<Child>, Error> {
    match input {
        CommunityTypedInputRefV1::Artifact {
            owner_reference,
            artifact_class,
            artifact_digest,
            registration_address,
            source_scope_binding_digest,
        } => Ok(Some(Child::Source(SourceRef {
            owner: owner_reference,
            class: artifact_class,
            digest: artifact_digest,
            address: registration_address,
            scope: source_scope_binding_digest,
        }))),
        CommunityTypedInputRefV1::SourceGenesis { .. } => Ok(None),
        _ => Err(Error::InvalidBinding),
    }
}

/// The batch is one materialization: one CPE1, and the children and closure
/// its ARD1s give (one COV1 and one Observation CPN1 then follow from the
/// closure: a missing one leaves a child unresolved or no root, a second one
/// is unreachable).
fn check_set(
    read: &[Read],
    (input, keys): (
        &CommunityObservationBatchInputV1<'_>,
        &[&CommunityArtifactProtectorV1],
    ),
) -> Result<(), Error> {
    check_facts(read, (input.provenance_digest, keys))?;
    let known = known_records(read, input)?;
    let edges = read
        .iter()
        .map(|read| resolve_record(read, &known))
        .collect::<Result<Vec<_>, Error>>()?;
    check_links(read, &edges)
}

/// What the records themselves must agree on: their roles, the provenance of
/// the records but the CES1s, and each group's CIB1 and `InputIndex` CPN1.
fn check_facts(
    read: &[Read],
    (provenance, keys): (Hash, &[&CommunityArtifactProtectorV1]),
) -> Result<(), Error> {
    check_roles(read)?;
    check_provenance(read, provenance)?;
    check_keys_used(read, keys)?;
    check_bundles(read)
}

/// Every key the caller supplies protected a record of the batch, so no key
/// is provisioned beyond what the records need (R11.1(4)).
fn check_keys_used(read: &[Read], keys: &[&CommunityArtifactProtectorV1]) -> Result<(), Error> {
    let used = keys.iter().all(|key| {
        let operation = CommunityArtifactOperationV1::Control(
            key.key_intent().as_input().protection_operation_id,
        );
        read.iter().any(|read| read.operation == operation)
    });
    if used {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// What the resolved children must agree on: the partition of a grouped
/// Observation CPN1 and the closure.
fn check_links(read: &[Read], edges: &[Vec<usize>]) -> Result<(), Error> {
    check_partition(read, edges)?;
    check_proof(read, edges)?;
    check_closure(read, edges)
}

/// The CPE1 is tied to the Observation CPN1 and its COV1: the CES1 inputs of
/// the Observation CPN1 (direct, or the leaves of its groups) are the CES1s of
/// the CPE1's rows, `SourceGenesis` is its sole input exactly when there are
/// no rows, and the COV1 is the one the CPE1 observes.
fn check_proof(read: &[Read], edges: &[Vec<usize>]) -> Result<(), Error> {
    let holds = read
        .iter()
        .filter_map(|read| read.facts.proof.as_ref())
        .all(|proof| {
            let value = read
                .iter()
                .filter(|read| read.magic == *b"COV1")
                .all(|read| read.facts.logical == proof.value);
            let nodes = read
                .iter()
                .zip(edges)
                .filter(|(node, _)| node.facts.observation)
                .all(|(node, children)| observes(proof, node, (children.as_slice(), read)));
            value && nodes
        });
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Whether the Observation CPN1 `node`, with its resolved `children` among
/// `read`, observes the CES1s of the rows of `proof`.
fn observes(proof: &ProofFacts, node: &Read, (children, read): (&[usize], &[Read])) -> bool {
    let mut inputs: Vec<&Child> = node.facts.inputs.iter().collect();
    inputs.extend(
        children
            .iter()
            .filter_map(|child| read[*child].facts.indexed.as_ref())
            .flat_map(|indexed| indexed.leaves.iter()),
    );
    inputs.sort();
    let mut rows: Vec<&Child> = proof.rows.iter().collect();
    rows.sort();
    inputs == rows && (node.facts.genesis == 1) == rows.is_empty()
}

/// Every record but a CES1 carries the materialization's CPV1 digest as its CAR1
/// provenance, the Observation CPN1's included (its own `provenance_digest` is
/// bound to its CAR1's).
fn check_provenance(read: &[Read], provenance: Hash) -> Result<(), Error> {
    if read
        .iter()
        .filter(|read| read.magic != *b"CES1")
        .all(|read| read.provenance == provenance)
    {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Each CIB1 records the direct inputs of the `InputIndex` CPN1 whose content
/// it is, and the content of the Observation CPN1.
fn check_bundles(read: &[Read]) -> Result<(), Error> {
    let consumer = read
        .iter()
        .find(|read| read.facts.observation)
        .and_then(|read| read.facts.children.first());
    let bundles: BTreeMap<Hash, &Bundle> = read
        .iter()
        .filter_map(|read| {
            read.facts
                .bundle
                .as_ref()
                .map(|bundle| (read.facts.logical, bundle))
        })
        .collect();
    let holds = read
        .iter()
        .filter_map(|read| read.facts.indexed.as_ref())
        .all(|indexed| {
            bundles.get(&indexed.bundle).is_some_and(|bundle| {
                bundle.leaves == indexed.leaves && Some(&bundle.consumer) == consumer
            })
        });
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// A grouped Observation CPN1's groups partition its leaves (ADR-129 section
/// 3): see [`partitions`].
fn check_partition(read: &[Read], edges: &[Vec<usize>]) -> Result<(), Error> {
    let holds = read.iter().zip(edges).all(|(node, children)| {
        node.facts.total.is_none_or(|total| {
            let groups: Vec<&[Child]> = children
                .iter()
                .filter_map(|child| read[*child].facts.indexed.as_ref())
                .map(|indexed| indexed.leaves.as_slice())
                .collect();
            partitions(&groups, total)
        })
    });
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Whether `groups`, in the order the Observation CPN1 lists them, are the
/// consecutive 256-leaf chunks of one strictly ascending list of `total`
/// leaves, the last chunk the only one that may be shorter.
fn partitions(groups: &[&[Child]], total: u64) -> bool {
    let leaves: Vec<&Child> = groups.iter().flat_map(|group| group.iter()).collect();
    let short = groups
        .iter()
        .rev()
        .skip(1)
        .any(|group| group.len() != MAX_COMMUNITY_DIRECT_INPUTS_V1);
    !short && leaves.len() as u64 == total && leaves.windows(2).all(|pair| pair[0] < pair[1])
}

/// Exactly one COV1, one CPE1 and one Observation CPN1: a second Observation
/// node could otherwise be listed as a group child, making a second COV1 and
/// node reachable.
fn check_roles(read: &[Read]) -> Result<(), Error> {
    let once = |family: [u8; 4]| read.iter().filter(|read| read.magic == family).count() == 1;
    let observations = read.iter().filter(|read| read.facts.observation).count();
    if once(*b"COV1") && once(*b"CPE1") && observations == 1 {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Every batch record and retained CES1 by `(family, logical digest)`; an
/// identity twice, or a retained CES1 that is not `TimelineReplay` and
/// required, refuses.
fn known_records(
    read: &[Read],
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<BTreeMap<([u8; 4], Hash), Known>, Error> {
    let mut known = BTreeMap::new();
    for (identity, record) in batch_known(read).chain(retained_known(input)) {
        if !record.replayable() || known.insert(identity, record).is_some() {
            return Err(Error::InvalidBinding);
        }
    }
    Ok(known)
}

/// Each batch record by identity.
fn batch_known(read: &[Read]) -> impl Iterator<Item = (([u8; 4], Hash), Known)> + '_ {
    read.iter().enumerate().map(|(index, read)| {
        let known = Known {
            index: Some(index),
            edge: edge_of(&read.record),
            source: read.facts.source,
            reference: read.facts.reference,
        };
        ((read.magic, read.facts.logical), known)
    })
}

/// Each retained CES1 by identity.
fn retained_known<'a>(
    input: &'a CommunityObservationBatchInputV1<'a>,
) -> impl Iterator<Item = (([u8; 4], Hash), Known)> + 'a {
    input.retained_sources.iter().map(|retained| {
        let known = Known {
            index: None,
            edge: retained.edge,
            source: Some((
                retained.owner_reference,
                retained.source_scope_binding_digest,
            )),
            reference: None,
        };
        ((*b"CES1", retained.digest), known)
    })
}

/// The batch indices of one record's children, which its ARD1 lists
/// exactly.
fn resolve_record(
    read: &Read,
    known: &BTreeMap<([u8; 4], Hash), Known>,
) -> Result<Vec<usize>, Error> {
    let resolved = read
        .facts
        .children
        .iter()
        .map(|child| resolve_child(child, known))
        .collect::<Result<Vec<_>, Error>>()?;
    let mut expected: Vec<ArtifactChildEdgeV1> = resolved.iter().map(|known| known.edge).collect();
    expected.sort_by_key(edge_key);
    if expected == read.record.registration().fields().child_artifacts {
        Ok(resolved.iter().filter_map(|known| known.index).collect())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The record a child names.
fn resolve_child(child: &Child, known: &BTreeMap<([u8; 4], Hash), Known>) -> Result<Known, Error> {
    let found = match child {
        Child::Plain(magic, digest) => known.get(&(*magic, *digest)).copied(),
        Child::Group(reference) => known
            .get(&(*b"CPN1", reference.node_digest))
            .copied()
            .filter(|known| known.reference == Some(*reference)),
        Child::Source(reference) => known
            .get(&(*b"CES1", reference.digest))
            .copied()
            .filter(|known| known.is(reference)),
    };
    found.ok_or(Error::InvalidBinding)
}

/// The ARD1 child edge of one batch record.
const fn edge_of(record: &CommunityProtectedRecordV1) -> ArtifactChildEdgeV1 {
    let registration = record.registration();
    ArtifactChildEdgeV1 {
        artifact_class: registration.fields().artifact_class,
        artifact_digest: registration.fields().artifact_digest,
        registration_address: registration.address(),
        required: true,
    }
}

/// The strict `(class, digest, address)` order of child edges.
const fn edge_key(edge: &ArtifactChildEdgeV1) -> (ErasureArtifactClassV1, Hash, Hash) {
    (
        edge.artifact_class,
        edge.artifact_digest,
        edge.registration_address,
    )
}

/// Every record but the CPE1 is reachable from the Observation CPN1.
fn check_closure(read: &[Read], edges: &[Vec<usize>]) -> Result<(), Error> {
    // The CPE1 is the one record outside the closure; `check_roles` holds the
    // batch to exactly one Observation CPN1, its root.
    let closed = read
        .iter()
        .enumerate()
        .filter(|(_, read)| read.facts.observation)
        .all(|(root, _)| reachable(root, edges).len() + 1 == read.len());
    if closed {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The batch indices reachable from `root`, itself included.
fn reachable(root: usize, edges: &[Vec<usize>]) -> BTreeSet<usize> {
    let mut seen = BTreeSet::from([root]);
    let mut stack = vec![root];
    while let Some(index) = stack.pop() {
        stack.extend(edges[index].iter().filter(|child| seen.insert(**child)));
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::{partitions, Child, MAX_COMMUNITY_DIRECT_INPUTS_V1};
    use pos_core::Hash;

    fn leaf(byte: u8) -> Child {
        Child::Plain(*b"LEAF", Hash::from_bytes([byte; 32]))
    }

    #[test]
    fn leaves_must_be_strictly_ascending_and_full_chunks() {
        let ascending = [leaf(1), leaf(2), leaf(3)];
        assert!(partitions(&[&ascending], 3));
        assert!(!partitions(&[&ascending], 4));
        assert!(!partitions(&[&[leaf(1), leaf(1), leaf(2)]], 3));
        assert!(!partitions(&[&[leaf(2), leaf(1), leaf(3)]], 3));
    }

    /// A leaf whose digest orders by `index`, so any run of indices is distinct.
    fn indexed(index: usize) -> Child {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        Child::Plain(*b"LEAF", Hash::from_bytes(bytes))
    }

    #[test]
    fn only_the_last_chunk_may_be_short() {
        let short = [indexed(0)];
        let full: Vec<Child> = (1..=MAX_COMMUNITY_DIRECT_INPUTS_V1).map(indexed).collect();
        let total = MAX_COMMUNITY_DIRECT_INPUTS_V1 as u64 + 1;
        let tail = [indexed(MAX_COMMUNITY_DIRECT_INPUTS_V1 + 1)];
        assert!(partitions(&[&full, &tail], total));
        let ordered: Vec<Child> = short.iter().chain(&full).cloned().collect();
        assert!(ordered.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(!partitions(&[&short, &full], total));
    }
}
