//! The `Pass` form of the sealed extractor: the records of one Commit.
//!
//! The batch is one pass: for each invoked member the CIR1, CIN1, CPI1, the
//! CIB1 groups, the CSC1 and CSR1 and the `InputIndex`, `InvocationStep` and
//! `StateRevision` CPN1s, plus the Measurement CPN1 and its CIV1, and for the
//! pass the CRR1, the CED1 with its CEB1 and, when annotated, one
//! Annotation CPN1 with its CAT1. Every record is under the pass cover, and
//! every key has the pass as its parent operation.
//!
//! Each ARD1 lists exactly the children its own content gives. A child that
//! an earlier commit or this pass's Reserve already registered is listed
//! without being republished: the caller names it in `retained`, and its
//! registration must be in the selected closure or in the Reserve's rows.
//!
//! The CGR1 roots are one `StateRevision` CPN1 per roster member: the new one
//! of an invoked member (in the batch) or the retained one. Three records are
//! roots outside the CGR1 closure: the Replay root (CRR1), the draft root
//! (CED1) and the optional trace root (the Annotation CPN1). A record that no
//! root reaches, a missing record and an unlisted child are all refused. A
//! family the pass does not mint, such as a GCA1, is refused.
//!
//! The CRR1 is decoded against the CIV1s the measurements name: its pass, its
//! CIV1 digests, tuples and member bindings in roster order, each member's
//! validated annotation count, its retained count (the CAT1's item count for
//! the CAT1's member, zero for every other member) and its horizon. Only the
//! omission reasons are not derivable from the batch; they need only be
//! present exactly when an annotation was not retained.
//!
//! The CGR1 `graph_counts` are cumulative over the selected closure, so Seal
//! and Commit verify them, not the extractor. A retained CGR1 root is matched
//! by node digest only. Which member it belongs to is not checked here, since
//! the roster head carries member progress digests, not revision digests; the
//! Seal slice checks it.
//!
//! The node ordinals follow the member's block: `32 * r + k`, with `r` the
//! member's position in the CSH1 roster, which is its binding-digest order,
//! and `k` the group position below 16, then 16 for the step, 17 for the
//! revision, 18 for the measurement and 19 for the annotation.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::community_lifecycle::{
    CommunityAnnotationManifestV1, CommunityArtifactKindV1 as Kind, CommunityArtifactOperationV1,
    CommunityArtifactPurposeV1 as Purpose, CommunityEventDraftFragmentV1,
    CommunityEventDraftManifestV1, CommunityGraphRootInputV1, CommunityGraphRootV1,
    CommunityInputGroupV1, CommunityInputIndexV1, CommunityInvocationEvidenceV1,
    CommunityInvocationStepV1, CommunityLifecycleErrorV1 as Error, CommunityNativeNodeInputV1,
    CommunityNativeNodeKindV1 as NodeKind, CommunityNativeNodeReferenceV1 as Reference,
    CommunityNativeNodeV1, CommunityPassFrontierV1, CommunityPassKeyV1,
    CommunityPreparedInvocationV1, CommunityReplayRecordingV1, CommunitySelectedHeadInputV1,
    CommunitySelectedHeadV1, CommunitySourceClosureV1, CommunityStateContentV1,
    CommunityStateProducerV1, CommunityStateRevisionInputV1, CommunityStateRevisionV1,
    CommunityTypedInputRefV1, COMMUNITY_MAXIMUM_ROSTER_V1, MAX_COMMUNITY_OBJECT_BINDINGS_V1,
};
use pos_core::{
    ArtifactChildEdgeV1, ErasureArtifactClassV1, Hash, RecordedDependencyClassV1, TimelineId,
};

use super::{
    authenticate, Authenticated, BatchBinding, CommunityArtifactBatchV1,
    CommunityArtifactProtectorV1, CommunityArtifactRecordInputV1,
};
use zeroize::Zeroizing;

use crate::community::private_hash::private_digest;
use crate::community::protection::CommunityProtectedRecordV1;

/// The node ordinals one roster member owns.
const STRIDE: u32 = 32;
/// The slot of each fixed node of a member.
const STEP_SLOT: u32 = 16;
const REVISION_SLOT: u32 = 17;
const MEASUREMENT_SLOT: u32 = 18;
const ANNOTATION_SLOT: u32 = 19;

/// A record an earlier commit or this pass's Reserve already registered: a
/// new record lists it as a child without republishing it.
#[derive(Clone, Copy)]
pub struct CommunityRetainedRecordV1 {
    /// The record magic.
    pub magic: [u8; 4],
    /// The logical digest: `H(CES1)` for a CES1, the node digest for a CPN1 and
    /// the `CSR1` private digest of the record for a CSR1.
    pub digest: Hash,
    /// Its ARD1 edge, which must be required.
    pub edge: ArtifactChildEdgeV1,
}

/// One pass's batch and the facts every record must bind.
#[derive(Clone, Copy)]
pub struct CommunityPassBatchInputV1<'a> {
    /// The protected store incarnation every CPN1 names.
    pub store_incarnation: [u8; 16],
    /// The pass; every key has it as parent and every record names its
    /// Timeline and generation.
    pub pass_key: CommunityPassKeyV1,
    /// The CDP1 the graph is selected under.
    pub profile_digest: Hash,
    /// The pass's native producer ordinal.
    pub producer_ordinal: u64,
    /// The COB1 commitment every CAR1 and CSR1 binds.
    pub owner_binding_digest: Hash,
    /// The pass CSB1 digest, the cover of every record and the scope binding
    /// of every CPN1.
    pub scope_cover_digest: Hash,
    /// The pass CPV1 digest every CPN1 carries as its provenance.
    pub provenance_digest: Hash,
    /// The authorization digest every CPN1 carries.
    pub authorization_digest: Hash,
    /// Every COW1 of the batch, at most 2048.
    pub records: &'a [CommunityArtifactRecordInputV1<'a>],
    /// The canonical CGR1 execution root.
    pub graph_root: &'a [u8],
    /// The canonical CSH1 the root selects.
    pub selected_head: &'a [u8],
    /// The records the batch lists as children without republishing them.
    pub retained: &'a [CommunityRetainedRecordV1],
    /// The registration addresses of the selected closure and of every
    /// materialization a Reserve published, selected or not.
    pub closure_index: &'a [Hash],
    /// The registration addresses the pass's Reserve registered.
    pub reserve_registered: &'a [Hash],
    /// The CSI1 row's current head.
    pub current_head: Hash,
    /// The CPR1 predecessor head.
    pub expected_head: Hash,
}

/// A child a record's content names.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Want {
    magic: [u8; 4],
    digest: Hash,
    /// The registration address a CES1 ref names.
    address: Option<Hash>,
    /// A CSR1 whose CSC1 is a child too.
    revision: bool,
}

impl Want {
    const fn record(magic: [u8; 4], digest: Hash) -> Self {
        Self {
            magic,
            digest,
            address: None,
            revision: false,
        }
    }
}

/// What one authenticated record contributes; a fact a family does not have
/// stays zero.
struct Facts {
    digest: Hash,
    wants: Vec<Want>,
    member: Hash,
    /// A CIN1's provenance root and a CPI1's source closure root.
    root: Hash,
    /// A CSR1's CSC1.
    state: Hash,
    /// A CIN1's, CPI1's and CIV1's invocation identity.
    invocation: [u8; 16],
    /// A CPI1's and CIV1's negotiated tuple.
    tuple: Hash,
    /// A CIV1's prepared invocation.
    prepared: Hash,
    /// A CIV1's next State.
    next_state: Hash,
    /// A CAT1's invocation step and a CIB1's consumer.
    step: Hash,
    /// A CAT1's retained item count.
    retained: u64,
    /// A CIV1's decoded evidence.
    evidence: Option<CommunityInvocationEvidenceV1>,
    /// A CRR1's horizon and plaintext.
    recording: Option<(u64, Zeroizing<Vec<u8>>)>,
    kind: Option<NodeKind>,
    reference: Reference,
    natives: Vec<Reference>,
    leaves: Vec<Want>,
    grouped: bool,
}

impl Facts {
    const fn new(digest: Hash) -> Self {
        Self {
            digest,
            wants: Vec::new(),
            member: Hash::zero(),
            root: Hash::zero(),
            state: Hash::zero(),
            invocation: [0; 16],
            tuple: Hash::zero(),
            prepared: Hash::zero(),
            next_state: Hash::zero(),
            step: Hash::zero(),
            retained: 0,
            evidence: None,
            recording: None,
            kind: None,
            reference: Reference {
                store_incarnation: [0; 16],
                producer_ordinal: 0,
                node_ordinal: 0,
                node_digest: Hash::zero(),
            },
            natives: Vec::new(),
            leaves: Vec::new(),
            grouped: false,
        }
    }
}

/// One authenticated record of the batch.
struct Read {
    magic: [u8; 4],
    facts: Facts,
    record: CommunityProtectedRecordV1,
}

type Input<'a> = CommunityPassBatchInputV1<'a>;
type Reader = fn(&Authenticated, &Input<'_>) -> Result<Facts, Error>;

/// The families of a pass by their record magic: purpose, record kind and
/// reader.
const FAMILIES: [([u8; 4], Purpose, Kind, Reader); 12] = [
    (
        *b"CIR1",
        Purpose::ExecutionState,
        Kind::ExecutionProvenance,
        read_closure,
    ),
    (
        *b"CIN1",
        Purpose::ExecutionState,
        Kind::PreparedInvocation,
        read_prepared,
    ),
    (
        *b"CPI1",
        Purpose::ExecutionState,
        Kind::ExecutionProvenance,
        read_step_record,
    ),
    (
        *b"CIB1",
        Purpose::ExecutionState,
        Kind::BoundedRecordBundle,
        read_group,
    ),
    (
        *b"CSC1",
        Purpose::ExecutionState,
        Kind::StateContent,
        read_state,
    ),
    (
        *b"CSR1",
        Purpose::ExecutionState,
        Kind::StateRevisionOrHead,
        read_revision,
    ),
    (
        *b"CPN1",
        Purpose::ExecutionState,
        Kind::ExecutionProvenance,
        read_node,
    ),
    (
        *b"CED1",
        Purpose::ExecutionState,
        Kind::BoundedRecordBundle,
        read_drafts,
    ),
    (
        *b"CEB1",
        Purpose::ExecutionState,
        Kind::BoundedRecordBundle,
        read_fragment,
    ),
    (
        *b"CIV1",
        Purpose::ReplayEvidence,
        Kind::ReplayReceiptOrRoot,
        read_evidence,
    ),
    (
        *b"CRR1",
        Purpose::ReplayEvidence,
        Kind::ReplayReceiptOrRoot,
        |authenticated, _| Ok(recording_facts(authenticated)),
    ),
    (
        *b"CAT1",
        Purpose::PresentationTrace,
        Kind::TraceAnnotation,
        read_annotation,
    ),
];

/// The content family of each CPN1 kind a pass mints.
const NODE_CONTENT: [(NodeKind, [u8; 4]); 5] = [
    (NodeKind::InputIndex, *b"CIB1"),
    (NodeKind::InvocationStep, *b"CPI1"),
    (NodeKind::StateRevision, *b"CSR1"),
    (NodeKind::Measurement, *b"CIV1"),
    (NodeKind::Annotation, *b"CAT1"),
];

/// A batch record or a retained one.
#[derive(Clone, Copy)]
enum Target {
    Batch(usize),
    Retained(usize),
}

impl Target {
    const fn batch(self) -> Option<usize> {
        match self {
            Self::Batch(at) => Some(at),
            Self::Retained(_) => None,
        }
    }
}

/// A verified batch.
struct Verified {
    reads: Vec<Read>,
    root_digest: Hash,
    graph: Reached,
}

/// The records the CGR1 roots reach: batch records and retained ones.
struct Reached {
    batch: BTreeSet<usize>,
    kept: BTreeSet<usize>,
}

/// Verify one pass's batch and prepare it.
pub(super) fn prepare_pass(
    input: &Input<'_>,
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<CommunityArtifactBatchV1, Error> {
    if input.current_head != input.expected_head {
        return Err(Error::StaleFrontier);
    }
    let verified = verify(input, keys)?;
    let mut index: BTreeSet<Hash> = input.closure_index.iter().copied().collect();
    index.extend(
        (verified.graph.batch.iter()).map(|at| verified.reads[*at].record.registration().address()),
    );
    index.extend(
        (verified.graph.kept.iter()).map(|at| input.retained[*at].edge.registration_address),
    );
    Ok(CommunityArtifactBatchV1 {
        #[cfg(target_os = "linux")]
        timeline: input.pass_key.timeline(),
        #[cfg(target_os = "linux")]
        generation: input.pass_key.generation(),
        records: verified.reads.into_iter().map(|read| read.record).collect(),
        graph_root_digest: Some(verified.root_digest),
        closure_index: index.into_iter().collect(),
    })
}

/// The authenticated records and the targets of their children.
fn read_linked(
    input: &Input<'_>,
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<(Vec<Read>, Vec<Vec<Target>>), Error> {
    let reads = read_all(input, keys)?;
    let targets = link(&reads, input)?;
    Ok((reads, targets))
}

fn verify(input: &Input<'_>, keys: &[&CommunityArtifactProtectorV1]) -> Result<Verified, Error> {
    let (reads, targets) = read_linked(input, keys)?;
    let heads = read_heads(input)?;
    let graph = Graph {
        reads: &reads,
        targets: &targets,
        roster: &heads.members,
    };
    check_members(&graph)?;
    let reached = check_closure(&graph, input, &heads)?;
    check_recording(&graph, input)?;
    Ok(Verified {
        reads,
        root_digest: heads.digest,
        graph: reached,
    })
}

const fn coordinates(input: &Input<'_>) -> (TimelineId, [u8; 16]) {
    (input.pass_key.timeline(), input.pass_key.generation())
}

/// At most 2048 records, under keys of this pass, and retained records that
/// are required and registered.
fn check_inputs(input: &Input<'_>, keys: &[&CommunityArtifactProtectorV1]) -> Result<(), Error> {
    if input.records.len() > MAX_COMMUNITY_OBJECT_BINDINGS_V1 {
        return Err(Error::BoundsExceeded);
    }
    let parent = CommunityArtifactOperationV1::Pass(input.pass_key);
    let known: BTreeSet<Hash> = input
        .closure_index
        .iter()
        .chain(input.reserve_registered)
        .copied()
        .collect();
    let keyed = keys
        .iter()
        .all(|key| key.key_intent().as_input().parent_operation == parent);
    let kept = input
        .retained
        .iter()
        .all(|kept| kept.edge.required && known.contains(&kept.edge.registration_address));
    if keyed && kept {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Authenticate and read every record.
fn read_all(input: &Input<'_>, keys: &[&CommunityArtifactProtectorV1]) -> Result<Vec<Read>, Error> {
    check_inputs(input, keys)?;
    let (timeline, generation) = coordinates(input);
    let binding = BatchBinding {
        timeline,
        generation,
        owner_binding_digest: input.owner_binding_digest,
    };
    let mut reads = input
        .records
        .iter()
        .map(|record| {
            authenticate(*record, binding, keys)
                .and_then(|authenticated| read_record(authenticated, input))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    cover_recording(&mut reads);
    Ok(reads)
}

/// The family of one authenticated COW1, with its header held to the
/// family's purpose, kind and the pass cover.
fn read_record(authenticated: Authenticated, input: &Input<'_>) -> Result<Read, Error> {
    let [_, _, a, b, c, d, ..] = authenticated.plaintext.as_slice() else {
        return Err(Error::InvalidBinding);
    };
    let magic = [*a, *b, *c, *d];
    let (_, purpose, kind, reader) = FAMILIES
        .iter()
        .find(|family| family.0 == magic)
        .ok_or(Error::InvalidBinding)?;
    let header = &authenticated.header;
    if (
        header.purpose,
        header.record_kind,
        header.scope_cover_digest,
        authenticated.provenance,
    ) != (
        *purpose,
        *kind,
        input.scope_cover_digest,
        input.provenance_digest,
    ) {
        return Err(Error::InvalidBinding);
    }
    reader(&authenticated, input).map(|facts| Read {
        magic,
        facts,
        record: authenticated.record,
    })
}

/// The CRR1 lists every Measurement CPN1 of the pass and the CIV1 each names.
fn cover_recording(reads: &mut [Read]) {
    let covered: Vec<Want> = reads
        .iter()
        .filter(|read| read.facts.kind == Some(NodeKind::Measurement))
        .flat_map(|read| {
            [
                Want::record(read.magic, read.facts.digest),
                read.facts.wants[0],
            ]
        })
        .collect();
    for read in reads.iter_mut().filter(|read| read.magic == *b"CRR1") {
        read.facts.wants.clone_from(&covered);
    }
}

fn read_closure(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let closure = CommunitySourceClosureV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = closure.as_input();
    if (fields.timeline, fields.generation) != coordinates(input) {
        return Err(Error::InvalidBinding);
    }
    Ok(Facts::new(closure.digest()))
}

fn read_prepared(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let prepared = CommunityPreparedInvocationV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = prepared.as_input();
    if fields.timeline_position.timeline_id != input.pass_key.timeline().inner().to_bytes() {
        return Err(Error::InvalidBinding);
    }
    let root = Hash::from_bytes(fields.provenance_root);
    Ok(Facts {
        member: fields.member_binding_digest,
        invocation: fields.invocation_id,
        root,
        wants: vec![Want::record(*b"CIR1", root)],
        ..Facts::new(prepared.digest())
    })
}

fn read_step_record(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let step = CommunityInvocationStepV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = step.as_input();
    let horizon = authenticated.header.evidence_not_after_micros;
    if fields.pass_key != input.pass_key || fields.evidence_not_after_micros != horizon {
        return Err(Error::InvalidBinding);
    }
    Ok(Facts {
        member: fields.member_binding_digest,
        invocation: fields.invocation_id,
        tuple: fields.negotiated_tuple_digest,
        root: fields.source_closure_root,
        wants: vec![Want::record(*b"CIN1", fields.prepared_invocation_digest)],
        ..Facts::new(step.digest())
    })
}

fn read_group(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let group = CommunityInputGroupV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = group.as_input();
    let leaves = input_wants(CommunityInputIndexV1::Direct(fields.leaves))?;
    let consumer = fields.consumer_content;
    if (fields.timeline, fields.generation) != coordinates(input)
        || consumer.record_magic != *b"CPI1"
    {
        return Err(Error::InvalidBinding);
    }
    Ok(Facts {
        leaves,
        step: consumer.logical_digest,
        ..Facts::new(group.digest())
    })
}

fn read_state(authenticated: &Authenticated, _input: &Input<'_>) -> Result<Facts, Error> {
    let bytes: &[u8] = &authenticated.plaintext;
    CommunityStateContentV1::from_canonical_cbor(bytes)
        .map(|_| Facts::new(private_digest(b"PiglorOS.Community.CSC1.v1", &[bytes])))
}

/// A CSR1 of this pass and owner, at the header's horizon.
fn revision_bound(
    fields: &CommunityStateRevisionInputV1,
    authenticated: &Authenticated,
    input: &Input<'_>,
) -> bool {
    (
        fields.producer_origin,
        fields.protected_owner_binding_digest,
        fields.evidence_not_after_micros,
    ) == (
        CommunityStateProducerV1::Pass(input.pass_key),
        input.owner_binding_digest,
        authenticated.header.evidence_not_after_micros,
    )
}

fn read_revision(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let bytes: &[u8] = &authenticated.plaintext;
    let revision = CommunityStateRevisionV1::from_canonical_cbor(bytes)?;
    let fields = revision.as_input();
    if !revision_bound(fields, authenticated, input) {
        return Err(Error::InvalidBinding);
    }
    let predecessor =
        (fields.predecessor_revision_digest).map(|digest| Want::record(*b"CSR1", digest));
    let wants = [
        Some(Want::record(*b"CSC1", fields.state_content_digest)),
        Some(Want::record(*b"CPI1", fields.producer_digest)),
        predecessor,
    ];
    Ok(Facts {
        member: fields.member_binding_digest,
        state: fields.state_content_digest,
        wants: wants.into_iter().flatten().collect(),
        ..Facts::new(private_digest(b"PiglorOS.Community.CSR1.v1", &[bytes]))
    })
}

fn read_drafts(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let manifest = CommunityEventDraftManifestV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = manifest.as_input();
    if fields.pass_key != input.pass_key {
        return Err(Error::InvalidBinding);
    }
    Ok(Facts {
        wants: (fields.fragments.iter())
            .map(|fragment| Want::record(*b"CEB1", fragment.fragment_digest))
            .collect(),
        ..Facts::new(manifest.digest())
    })
}

fn read_fragment(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let fragment = CommunityEventDraftFragmentV1::from_canonical_cbor(&authenticated.plaintext)?;
    if fragment.as_input().pass_key == input.pass_key {
        Ok(Facts::new(fragment.digest()))
    } else {
        Err(Error::InvalidBinding)
    }
}

fn read_evidence(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let evidence = CommunityInvocationEvidenceV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = evidence.as_input();
    if fields.pass_key != input.pass_key {
        return Err(Error::InvalidBinding);
    }
    let digest = evidence.digest();
    Ok(Facts {
        member: fields.member_binding_digest,
        invocation: fields.invocation_id,
        tuple: fields.negotiated_tuple_digest,
        prepared: fields.prepared_invocation_digest,
        next_state: fields.next_state_content_digest,
        evidence: Some(evidence),
        ..Facts::new(digest)
    })
}

/// The CRR1 has no standalone decoder: its identity is the digest of its
/// bytes, its children come from the batch, and its content is checked
/// against the batch's CIV1s once they are known.
fn recording_facts(authenticated: &Authenticated) -> Facts {
    let bytes: &[u8] = &authenticated.plaintext;
    Facts {
        recording: Some((
            authenticated.header.evidence_not_after_micros,
            authenticated.plaintext.clone(),
        )),
        ..Facts::new(private_digest(b"PiglorOS.Community.CRR1.v1", &[bytes]))
    }
}

fn read_annotation(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let manifest = CommunityAnnotationManifestV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = manifest.as_input();
    let horizon = authenticated.header.evidence_not_after_micros;
    if fields.pass_key != input.pass_key || fields.evidence_not_after_micros != horizon {
        return Err(Error::InvalidBinding);
    }
    Ok(Facts {
        member: fields.member_binding_digest,
        step: fields.invocation_step_digest,
        retained: fields.items.len() as u64,
        ..Facts::new(manifest.digest())
    })
}

/// What a node binds: its store, coordinates, producer ordinal, scope,
/// authorization and provenance commitments, and horizon.
type NodeBinding = ([u8; 16], (TimelineId, [u8; 16]), u64, [Hash; 3], u64);

const fn node_binding(fields: &CommunityNativeNodeInputV1<'_>) -> NodeBinding {
    (
        fields.store_incarnation,
        (fields.timeline, fields.generation),
        fields.producer_ordinal,
        [
            fields.scope_binding_digest,
            fields.authorization_digest,
            fields.provenance_digest,
        ],
        fields.evidence_not_after_micros,
    )
}

const fn required_binding(authenticated: &Authenticated, input: &Input<'_>) -> NodeBinding {
    (
        input.store_incarnation,
        coordinates(input),
        input.producer_ordinal,
        [
            input.scope_cover_digest,
            input.authorization_digest,
            input.provenance_digest,
        ],
        authenticated.header.evidence_not_after_micros,
    )
}

/// The node is of a kind a pass mints over its own content family, an
/// `InputIndex` has the consumer's class, and it is bound to the pass.
fn node_admitted(
    fields: &CommunityNativeNodeInputV1<'_>,
    authenticated: &Authenticated,
    input: &Input<'_>,
) -> bool {
    let plain = fields.kind != NodeKind::InputIndex
        || fields.dependency_class == RecordedDependencyClassV1::EndogenousRecomputed;
    plain
        && NODE_CONTENT.contains(&(fields.kind, fields.content.record_magic))
        && node_binding(fields) == required_binding(authenticated, input)
}

/// The node's own content, which for a revision also lists its CSC1.
const fn node_content(fields: &CommunityNativeNodeInputV1<'_>) -> Want {
    Want {
        revision: matches!(fields.kind, NodeKind::StateRevision),
        ..Want::record(fields.content.record_magic, fields.content.logical_digest)
    }
}

/// A CPN1 of a kind a pass mints, bound to the pass, with the children its
/// ARD1 must list.
fn read_node(authenticated: &Authenticated, input: &Input<'_>) -> Result<Facts, Error> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = node.as_input();
    if !node_admitted(fields, authenticated, input) {
        return Err(Error::InvalidBinding);
    }
    let leaves = input_wants(fields.input_index)?;
    Ok(Facts {
        wants: std::iter::once(node_content(fields))
            .chain(leaves.iter().copied())
            .collect(),
        kind: Some(fields.kind),
        reference: node.reference(),
        natives: native_inputs(fields.input_index),
        leaves,
        grouped: matches!(fields.input_index, CommunityInputIndexV1::Grouped { .. }),
        ..Facts::new(node.reference().node_digest)
    })
}

/// The direct native node inputs of an index.
fn native_inputs(index: CommunityInputIndexV1<'_>) -> Vec<Reference> {
    match index {
        // Decoded rows are re-read from validated bytes, so no row is an error.
        CommunityInputIndexV1::Direct(inputs) => inputs
            .iter()
            .flatten()
            .filter_map(|input| match input {
                CommunityTypedInputRefV1::Native(reference) => Some(reference),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The children an index's inputs name: each native node and each CES1 of a
/// direct input, each group of a grouped one.
fn input_wants(index: CommunityInputIndexV1<'_>) -> Result<Vec<Want>, Error> {
    match index {
        // Decoded rows are re-read from validated bytes, so no row is an error.
        CommunityInputIndexV1::Direct(inputs) => inputs
            .iter()
            .flatten()
            .map(ref_want)
            .collect::<Result<Vec<_>, Error>>()
            .map(|wants| wants.into_iter().flatten().collect()),
        CommunityInputIndexV1::Grouped { groups, .. } => Ok(groups
            .iter()
            .flatten()
            .map(|group| Want::record(*b"CPN1", group.node_digest))
            .collect()),
        CommunityInputIndexV1::Empty => Ok(Vec::new()),
    }
}

/// The child one direct input names: a native node, a CES1, nothing for a
/// reference that is no registration, and a refusal for any other
/// registration.
const fn ref_want(input: CommunityTypedInputRefV1<'_>) -> Result<Option<Want>, Error> {
    match input {
        CommunityTypedInputRefV1::Native(reference) => {
            Ok(Some(Want::record(*b"CPN1", reference.node_digest)))
        }
        CommunityTypedInputRefV1::Artifact {
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            artifact_digest,
            registration_address,
            ..
        } => Ok(Some(Want {
            address: Some(registration_address),
            ..Want::record(*b"CES1", artifact_digest)
        })),
        CommunityTypedInputRefV1::Artifact { .. }
        | CommunityTypedInputRefV1::SourceGenesis { .. } => Err(Error::InvalidBinding),
        _ => Ok(None),
    }
}

/// Resolves each record's wanted children to batch or retained records.
struct Resolver<'a> {
    reads: &'a [Read],
    kept: &'a [CommunityRetainedRecordV1],
    batch: BTreeMap<([u8; 4], Hash), Vec<usize>>,
}

fn link(reads: &[Read], input: &Input<'_>) -> Result<Vec<Vec<Target>>, Error> {
    let mut batch: BTreeMap<([u8; 4], Hash), Vec<usize>> = BTreeMap::new();
    for (at, read) in reads.iter().enumerate() {
        batch
            .entry((read.magic, read.facts.digest))
            .or_default()
            .push(at);
    }
    let resolver = Resolver {
        reads,
        kept: input.retained,
        batch,
    };
    reads.iter().map(|read| resolver.targets(read)).collect()
}

impl Resolver<'_> {
    /// The one record that satisfies `want` among the parent's listed
    /// children.
    fn find(&self, parent: &Read, want: &Want) -> Result<Target, Error> {
        let listed = &parent.record.registration().fields().child_artifacts;
        let fits = |address: Hash| {
            want.address.is_none_or(|named| named == address)
                && listed
                    .iter()
                    .any(|edge| edge.registration_address == address)
        };
        let key = (want.magic, want.digest);
        let batch = (self.batch.get(&key).into_iter().flatten().copied())
            .filter(|at| fits(self.reads[*at].record.registration().address()))
            .map(Target::Batch);
        let kept = (self.kept.iter().enumerate())
            .filter(|(_, kept)| {
                (kept.magic, kept.digest) == key && fits(kept.edge.registration_address)
            })
            .map(|(at, _)| Target::Retained(at));
        let mut found = batch.chain(kept);
        match (found.next(), found.next()) {
            (Some(target), None) => Ok(target),
            _ => Err(Error::InvalidBinding),
        }
    }

    /// The target of one want, and a revision's CSC1 after it.
    fn want_targets(&self, parent: &Read, want: &Want) -> Result<Vec<Target>, Error> {
        let first = self.find(parent, want)?;
        if !want.revision {
            return Ok(vec![first]);
        }
        let state = first
            .batch()
            .map(|at| Want::record(*b"CSC1", self.reads[at].facts.state))
            .ok_or(Error::InvalidBinding)?;
        Ok(vec![first, self.find(parent, &state)?])
    }

    fn edge(&self, target: Target) -> ArtifactChildEdgeV1 {
        match target {
            Target::Batch(at) => {
                let registration = self.reads[at].record.registration();
                ArtifactChildEdgeV1 {
                    artifact_class: registration.fields().artifact_class,
                    artifact_digest: registration.fields().artifact_digest,
                    registration_address: registration.address(),
                    required: true,
                }
            }
            Target::Retained(at) => self.kept[at].edge,
        }
    }

    /// Every wanted child, which the ARD1 must list exactly.
    fn targets(&self, parent: &Read) -> Result<Vec<Target>, Error> {
        let found = (parent.facts.wants.iter())
            .map(|want| self.want_targets(parent, want))
            .collect::<Result<Vec<_>, Error>>()?;
        let targets: Vec<Target> = found.into_iter().flatten().collect();
        let mut expected: Vec<ArtifactChildEdgeV1> =
            targets.iter().map(|target| self.edge(*target)).collect();
        expected.sort_by_key(|edge| {
            (
                edge.artifact_class,
                edge.artifact_digest,
                edge.registration_address,
            )
        });
        if expected == parent.record.registration().fields().child_artifacts {
            Ok(targets)
        } else {
            Err(Error::InvalidBinding)
        }
    }
}

/// The resolved batch.
struct Graph<'a> {
    reads: &'a [Read],
    targets: &'a [Vec<Target>],
    /// The roster in CSH1 order: its position is a member's block.
    roster: &'a [Hash],
}

impl Graph<'_> {
    /// The batch record at `position` among `at`'s children.
    fn child(&self, at: usize, position: usize) -> Result<usize, Error> {
        self.targets[at]
            .get(position)
            .and_then(|target| target.batch())
            .ok_or(Error::InvalidBinding)
    }

    /// The first `N` children of `at`, which must all be batch records.
    fn firsts<const N: usize>(&self, at: usize) -> Result<[usize; N], Error> {
        let mut found = [0; N];
        for (position, slot) in found.iter_mut().enumerate() {
            *slot = self.child(at, position)?;
        }
        Ok(found)
    }

    fn nodes(&self, kind: NodeKind) -> Vec<usize> {
        (0..self.reads.len())
            .filter(|at| self.reads[*at].facts.kind == Some(kind))
            .collect()
    }

    fn facts(&self, at: usize) -> &Facts {
        &self.reads[at].facts
    }

    fn ordinal(&self, at: usize) -> u32 {
        self.reads[at].facts.reference.node_ordinal
    }

    /// The nodes of `kind` by the step at `position` among their children;
    /// a node whose child there is no batch record has no step.
    fn owners(&self, kind: NodeKind, position: usize) -> Owners {
        let mut owners = Owners::new();
        for node in self.nodes(kind) {
            if let Ok(step) = self.child(node, position) {
                owners.entry(step).or_default().push(node);
            }
        }
        owners
    }
}

/// Nodes by the step they follow.
type Owners = BTreeMap<usize, Vec<usize>>;

/// A step's CPI1 and CIN1.
struct Chain {
    cpi1: usize,
    cin1: usize,
}

/// The CPI1, CIN1 and CIR1 of a step, which agree on member and closure.
fn chain(graph: &Graph<'_>, step: usize) -> Result<Chain, Error> {
    let cpi1 = graph.child(step, 0)?;
    let cin1 = graph.child(cpi1, 0)?;
    graph.child(cin1, 0)?;
    let (record, prepared) = (graph.facts(cpi1), graph.facts(cin1));
    if (record.member, record.root, record.invocation)
        == (prepared.member, prepared.root, prepared.invocation)
    {
        Ok(Chain { cpi1, cin1 })
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The step ordinal of a member: its roster position's block, slot 16.
fn step_ordinal(graph: &Graph<'_>, member: Hash) -> Option<u32> {
    (graph.roster.iter().take(COMMUNITY_MAXIMUM_ROSTER_V1))
        .zip(0_u32..)
        .find(|(head, _)| **head == member)
        .map(|(_, block)| block * STRIDE + STEP_SLOT)
}

/// The ordinal of `slot` in the block of the step ordinal.
const fn slot_of(step_ordinal: u32, slot: u32) -> u32 {
    step_ordinal / STRIDE * STRIDE + slot
}

/// The single node of a step, or a refusal.
fn single(owners: &Owners, step: usize) -> Result<usize, Error> {
    match owners.get(&step).map(Vec::as_slice) {
        Some([only]) => Ok(*only),
        _ => Err(Error::InvalidBinding),
    }
}

/// The nodes of each member agree, the batch holds exactly one revision and
/// one measurement for each step, at most one annotation, and the groups of
/// the grouped steps.
fn check_members(graph: &Graph<'_>) -> Result<(), Error> {
    let owners = (
        graph.owners(NodeKind::StateRevision, 2),
        graph.owners(NodeKind::Measurement, 1),
    );
    let steps = graph.nodes(NodeKind::InvocationStep);
    let groups = check_steps(graph, &steps, (&owners.0, &owners.1))?;
    check_groups(graph, &groups)?;
    check_annotation(graph, &steps)
}

/// Every revision and measurement follows a step, no two nodes share an
/// ordinal, and each step has its nodes. Returns the group nodes.
fn check_steps(
    graph: &Graph<'_>,
    steps: &[usize],
    owners: (&Owners, &Owners),
) -> Result<Vec<usize>, Error> {
    let followed = |owners: &Owners, kind: NodeKind| {
        let owned: usize = owners.values().map(Vec::len).sum();
        owned == graph.nodes(kind).len() && owners.keys().all(|step| steps.contains(step))
    };
    let nodes = graph.reads.iter().filter(|read| read.facts.kind.is_some());
    let ordinals: BTreeSet<u32> = (nodes.clone())
        .map(|read| read.facts.reference.node_ordinal)
        .collect();
    let counted = [
        followed(owners.0, NodeKind::StateRevision),
        followed(owners.1, NodeKind::Measurement),
        ordinals.len() == nodes.count(),
    ];
    if !counted.iter().all(|fact| *fact) {
        return Err(Error::InvalidBinding);
    }
    let groups = (steps.iter())
        .map(|step| check_step(graph, *step, owners))
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(groups.concat())
}

/// One step with its revision, measurement and groups.
fn check_step(
    graph: &Graph<'_>,
    step: usize,
    owners: (&Owners, &Owners),
) -> Result<Vec<usize>, Error> {
    let chain = chain(graph, step)?;
    let nodes = (single(owners.0, step)?, single(owners.1, step)?);
    check_pair(graph, step, &chain, nodes)?;
    check_group_links(graph, step, &chain)
}

/// The revision and measurement of a step.
fn check_pair(
    graph: &Graph<'_>,
    step: usize,
    chain: &Chain,
    (revision, measurement): (usize, usize),
) -> Result<(), Error> {
    let state = check_revision(graph, (revision, step), chain)?;
    check_measurement(graph, (measurement, step), chain, state)?;
    check_slots(graph, (step, chain.cpi1), (revision, measurement))
}

/// The revision node's input is the step; its CSR1 is of the step's member
/// and producer. Returns its CSC1 digest.
fn check_revision(
    graph: &Graph<'_>,
    (revision, step): (usize, usize),
    chain: &Chain,
) -> Result<Hash, Error> {
    let [record, state] = graph.firsts(revision)?;
    let linked = [
        graph.facts(revision).natives == [graph.facts(step).reference],
        graph.facts(record).member == graph.facts(chain.cpi1).member,
        graph.child(record, 0).ok() == Some(state),
        graph.child(record, 1).ok() == Some(chain.cpi1),
    ];
    if linked.iter().all(|fact| *fact) {
        Ok(graph.facts(state).digest)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The measurement node's input is the step; its CIV1 is of the step's
/// member and CIN1 and records the revision's State.
fn check_measurement(
    graph: &Graph<'_>,
    (measurement, step): (usize, usize),
    chain: &Chain,
    state: Hash,
) -> Result<(), Error> {
    let [civ1] = graph.firsts(measurement)?;
    let evidence = graph.facts(civ1);
    let linked = [
        graph.facts(measurement).natives == [graph.facts(step).reference],
        evidence.member == graph.facts(chain.cpi1).member,
        (evidence.invocation, evidence.tuple)
            == (
                graph.facts(chain.cpi1).invocation,
                graph.facts(chain.cpi1).tuple,
            ),
        evidence.prepared == graph.facts(chain.cin1).digest,
        evidence.next_state == state,
    ];
    if linked.iter().all(|fact| *fact) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The step is at its member's block and the revision and the measurement
/// sit at their slots of it.
fn check_slots(
    graph: &Graph<'_>,
    (step, cpi1): (usize, usize),
    (revision, measurement): (usize, usize),
) -> Result<(), Error> {
    let at = graph.ordinal(step);
    let slots = [
        step_ordinal(graph, graph.facts(cpi1).member) == Some(at),
        graph.ordinal(revision) == slot_of(at, REVISION_SLOT),
        graph.ordinal(measurement) == slot_of(at, MEASUREMENT_SLOT),
    ];
    if slots.iter().all(|slot| *slot) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// A grouped step's other children are its groups, in group order at the
/// first slots of the block, each recording the step's CPI1 as consumer. A
/// direct step has no group. Returns the group nodes.
fn check_group_links(graph: &Graph<'_>, step: usize, chain: &Chain) -> Result<Vec<usize>, Error> {
    if !graph.facts(step).grouped {
        return Ok(Vec::new());
    }
    let listed = graph.targets[step].len() - 1;
    let groups: Vec<usize> = (1..=listed)
        .filter_map(|position| graph.child(step, position).ok())
        .collect();
    let consumer = graph.facts(chain.cpi1).digest;
    let block = graph.ordinal(step);
    let ordered = groups.len() == listed
        && (groups.iter().enumerate())
            .all(|(at, group)| group_fits(graph, *group, (at, block), consumer));
    if ordered {
        Ok(groups)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// A group node at its position's slot whose CIB1 records the consumer and
/// the node's own leaves.
fn group_fits(
    graph: &Graph<'_>,
    group: usize,
    (position, step_ordinal): (usize, u32),
    consumer: Hash,
) -> bool {
    let slot = u32::try_from(position).map(|slot| slot_of(step_ordinal, slot));
    graph.facts(group).kind == Some(NodeKind::InputIndex)
        && slot == Ok(graph.ordinal(group))
        && graph.child(group, 0).is_ok_and(|bundle| {
            (graph.facts(bundle).step, &graph.facts(bundle).leaves)
                == (consumer, &graph.facts(group).leaves)
        })
}

/// Every `InputIndex` node is a group of a step.
fn check_groups(graph: &Graph<'_>, groups: &[usize]) -> Result<(), Error> {
    let found: BTreeSet<usize> = graph.nodes(NodeKind::InputIndex).into_iter().collect();
    let used: BTreeSet<usize> = groups.iter().copied().collect();
    if found == used && used.len() == groups.len() {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// At most one Annotation CPN1.
fn check_annotation(graph: &Graph<'_>, steps: &[usize]) -> Result<(), Error> {
    match graph.nodes(NodeKind::Annotation).as_slice() {
        [] => Ok(()),
        [note] => check_note(graph, steps, *note),
        _ => Err(Error::InvalidBinding),
    }
}

/// The Annotation CPN1 names its step among its inputs, its CAT1 is of that
/// step and member, and it sits at the annotation slot.
fn check_note(graph: &Graph<'_>, steps: &[usize], note: usize) -> Result<(), Error> {
    let [catalogue] = graph.firsts(note)?;
    let manifest = graph.facts(catalogue);
    let (step, cpi1) = annotated_step(graph, steps, (note, manifest.step))?;
    let linked = [
        graph.facts(cpi1).member == manifest.member,
        graph.ordinal(note) == slot_of(graph.ordinal(step), ANNOTATION_SLOT),
    ];
    if linked.iter().all(|fact| *fact) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The step among the note's inputs whose CPI1 is the one its CAT1 names,
/// with that CPI1.
fn annotated_step(
    graph: &Graph<'_>,
    steps: &[usize],
    (note, wanted): (usize, Hash),
) -> Result<(usize, usize), Error> {
    graph.targets[note]
        .iter()
        .skip(1)
        .filter_map(|target| target.batch())
        .filter(|at| steps.contains(at))
        .filter_map(|at| graph.child(at, 0).ok().map(|cpi1| (at, cpi1)))
        .find(|(_, cpi1)| graph.facts(*cpi1).digest == wanted)
        .ok_or(Error::InvalidBinding)
}

/// The decoded CGR1 and CSH1 facts.
struct Heads {
    roots: Vec<Reference>,
    members: Vec<Hash>,
    digest: Hash,
}

/// The CGR1 names this store, profile and pass, and the CSH1 it selects.
fn root_binds(input: &Input<'_>, fields: &CommunityGraphRootInputV1<'_>) -> bool {
    let (timeline, generation) = coordinates(input);
    (
        fields.store_incarnation,
        fields.timeline,
        fields.generation,
        fields.profile_digest,
        fields.selected_head_digest,
    ) == (
        input.store_incarnation,
        timeline,
        generation,
        input.profile_digest,
        private_digest(b"PiglorOS.Community.CSH1.v1", &[input.selected_head]),
    )
}

/// The CSH1 carries the pass profile and names this pass as its committed frontier, which also
/// ties its timeline and generation to the pass key.
fn head_binds(input: &Input<'_>, selected: &CommunitySelectedHeadInputV1<'_>) -> bool {
    (selected.profile_digest, selected.frontier)
        == (
            input.profile_digest,
            CommunityPassFrontierV1::Committed(input.pass_key),
        )
}

/// Decode CGR1 and its CSH1 and check that they bind.
fn read_heads(input: &Input<'_>) -> Result<Heads, Error> {
    let root = CommunityGraphRootV1::from_canonical_cbor(input.graph_root)?;
    let head = CommunitySelectedHeadV1::from_canonical_cbor(input.selected_head)?;
    if !(root_binds(input, root.as_input()) && head_binds(input, head.as_input())) {
        return Err(Error::InvalidBinding);
    }
    Ok(Heads {
        // Decoded roots are re-read from validated bytes, so none is an error.
        roots: root.as_input().roots.iter().flatten().collect(),
        members: (head.as_input().member_heads.iter())
            .map(|member| member.member_binding_digest)
            .collect(),
        digest: root.digest(),
    })
}

/// A CGR1 root is a new `StateRevision` CPN1 of the batch or a retained
/// node.
fn root_target(
    graph: &Graph<'_>,
    input: &Input<'_>,
    root: &Reference,
) -> Result<Option<usize>, Error> {
    let new = (graph.nodes(NodeKind::StateRevision))
        .into_iter()
        .find(|at| graph.facts(*at).reference == *root);
    let kept = (input.retained.iter())
        .any(|kept| kept.magic == *b"CPN1" && kept.digest == root.node_digest);
    if new.is_some() || kept {
        Ok(new)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The roots are one per member and every new revision is one of them.
/// Returns the batch records they reach.
fn check_roots(
    graph: &Graph<'_>,
    input: &Input<'_>,
    heads: &Heads,
) -> Result<BTreeSet<usize>, Error> {
    let roots = (heads.roots.iter())
        .map(|root| root_target(graph, input, root))
        .collect::<Result<Vec<_>, Error>>()?;
    let new: BTreeSet<usize> = roots.into_iter().flatten().collect();
    let revisions = graph.nodes(NodeKind::StateRevision);
    let members: BTreeSet<Hash> = (revisions.iter())
        .filter_map(|at| graph.child(*at, 0).ok())
        .map(|record| graph.facts(record).member)
        .collect();
    let counted = [
        heads.roots.len() == heads.members.len(),
        new.len() == revisions.len(),
        members.len() == revisions.len(),
    ];
    if counted.iter().all(|fact| *fact) {
        Ok(new)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The closure of the CGR1 roots, the CRR1, the CED1 and the Annotation CPN1
/// is exactly the batch. Returns what the CGR1 roots reach.
fn check_closure(graph: &Graph<'_>, input: &Input<'_>, heads: &Heads) -> Result<Reached, Error> {
    let roots = check_roots(graph, input, heads)?;
    let reached = reach(graph, roots);
    let extra = extra_roots(graph)?;
    let all = reach(graph, reached.batch.iter().copied().chain(extra).collect());
    if all.batch.len() == graph.reads.len() {
        Ok(reached)
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The CRR1 repeats the pass, the CIV1 of every measurement in roster order, each member's
/// retained annotation count and the recording horizon. The omission reasons are Seal's.
fn check_recording(graph: &Graph<'_>, input: &Input<'_>) -> Result<(), Error> {
    let notes: Vec<&Facts> = (graph.nodes(NodeKind::Annotation))
        .into_iter()
        .filter_map(|node| graph.child(node, 0).ok())
        .map(|manifest| graph.facts(manifest))
        .collect();
    let retained = |member: Hash| -> u64 {
        (notes.iter())
            .filter(|note| note.member == member)
            .map(|note| note.retained)
            .sum()
    };
    let measurements = graph.nodes(NodeKind::Measurement);
    let mut named: Vec<(&CommunityInvocationEvidenceV1, u64)> = measurements
        .into_iter()
        .filter_map(|node| graph.child(node, 0).ok())
        .filter_map(|civ1| graph.facts(civ1).evidence.as_ref())
        .map(|evidence| {
            (
                evidence,
                retained(evidence.as_input().member_binding_digest),
            )
        })
        .collect();
    named.sort_by_key(|(evidence, _)| evidence.as_input().member_binding_digest);
    (graph.reads.iter())
        .filter_map(|read| read.facts.recording.as_ref())
        .try_for_each(|(horizon, bytes)| {
            CommunityReplayRecordingV1::validate_recorded_coverage(
                bytes,
                input.pass_key,
                &named,
                *horizon,
            )
        })
}

/// The one CRR1 and CED1 of the pass and its Annotation CPN1.
fn extra_roots(graph: &Graph<'_>) -> Result<Vec<usize>, Error> {
    let of = |magic: [u8; 4]| -> Vec<usize> {
        (0..graph.reads.len())
            .filter(|at| graph.reads[*at].magic == magic)
            .collect()
    };
    let (recording, drafts) = (of(*b"CRR1"), of(*b"CED1"));
    if recording.len() != 1 || drafts.len() != 1 {
        return Err(Error::InvalidBinding);
    }
    Ok(recording
        .into_iter()
        .chain(drafts)
        .chain(graph.nodes(NodeKind::Annotation))
        .collect())
}

/// Every record, batch or retained, reachable from the batch `roots`.
fn reach(graph: &Graph<'_>, roots: BTreeSet<usize>) -> Reached {
    let mut seen = BTreeSet::new();
    let mut kept = BTreeSet::new();
    let mut stack: Vec<usize> = roots.into_iter().collect();
    while let Some(at) = stack.pop() {
        if seen.insert(at) {
            for target in &graph.targets[at] {
                match *target {
                    Target::Batch(child) => stack.push(child),
                    Target::Retained(child) => {
                        kept.insert(child);
                    }
                }
            }
        }
    }
    Reached { batch: seen, kept }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
