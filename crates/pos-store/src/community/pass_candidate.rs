//! The pass candidate builder: every record a successful pass mints between
//! the Reserve writer and Seal, derived from the validated worker output and
//! the pass record.
//!
//! The builder is pure. It emits plaintext records with their logical
//! digests and logical ARD1 child lists, the native node layout of each
//! invoked member, and the trusted digests Seal takes. Protecting and
//! registering the records belongs to the commit pipeline, and the extractor
//! re-derives the ARD1 rows.
//!
//! A member of roster index `r` mints its nodes at `32 * r + k`: `k` in
//! 0..16 for the input-index groups, then 16 for the invocation step, 17 for
//! the state revision, 18 for the measurement and 19 for the annotation.
//!
//! The Replay recording depends on the annotation plan that Seal derives
//! from this candidate, so it is built in a second call,
//! [`CommunityPassCandidateV1::replay_recording`], once the plan exists. Its
//! bytes are not part of the candidate's shared counts, which Seal needs
//! first.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::community_lifecycle::{
    community_event_draft_vector_bytes_v1, CommunityAnnotationContextV1,
    CommunityArtifactKindV1 as Kind, CommunityCarriedEventsV1, CommunityContentReferenceV1,
    CommunityDigestListV1, CommunityEventDraftFragmentInputV1,
    CommunityEventDraftFragmentReferenceV1, CommunityEventDraftFragmentV1,
    CommunityEventDraftManifestInputV1, CommunityEventDraftManifestV1, CommunityGraphCountsV1,
    CommunityGraphRootInputV1, CommunityGraphRootV1, CommunityHostProgressV1,
    CommunityInputGroupInputV1, CommunityInputGroupV1, CommunityInputIndexV1,
    CommunityInvocationEvidenceInputV1, CommunityInvocationEvidenceV1, CommunityInvocationStepV1,
    CommunityLifecycleErrorV1 as Error, CommunityMaterializationReferenceV1,
    CommunityMemberBindingV1, CommunityMemberHeadV1, CommunityMemberHeadsV1,
    CommunityMemberProgressInputV1, CommunityMemberProgressV1, CommunityNativeNodeInputV1,
    CommunityNativeNodeKindV1, CommunityNativeNodeReferenceV1, CommunityNativeNodeReferencesV1,
    CommunityNativeNodeV1, CommunityOutputUsageV1, CommunityPassFrontierV1,
    CommunityPassGraphTermsV1, CommunityPassKeyV1, CommunityPreparedInvocationV1,
    CommunityProgressReferenceV1, CommunityProtectionSizesV1, CommunityReplayMemberBindingV1,
    CommunityReplayMemberV1, CommunityReplayRecordingInputV1, CommunityReplayRecordingV1,
    CommunityReservationInputV1, CommunitySelectedHeadInputV1, CommunitySelectedHeadV1,
    CommunitySharedCountsV1, CommunitySourceClosureV1, CommunityStateContentV1,
    CommunityStateProducerV1, CommunityStateRevisionInputV1, CommunityStateRevisionV1,
    CommunityTypedInputRefV1, CommunityTypedInputRefsV1, MeteringV1, COMMUNITY_MAXIMUM_ROSTER_V1,
    MAX_COMMUNITY_DIRECT_INPUTS_V1, MAX_COMMUNITY_REQUIRED_NODES_V1,
};
use pos_core::{
    pipeline_draft_vector_digest_v1, ErasureArtifactClassV1, EventDraft, Hash,
    RecordedDependencyClassV1, Seq, TimelineId,
};
use zeroize::Zeroizing;

use super::pass_seal::{CommunityAnnotationPlanV1, CommunitySealCandidateV1};
use super::private_hash::private_digest;

/// The length of the canonical empty Event draft vector.
const EMPTY_VECTOR_BYTES: u32 = 1;

/// The node ordinals one roster member owns.
const STRIDE: usize = 32;
/// The most input-index groups one step has.
const MAXIMUM_GROUPS: usize = 16;
/// The `k` of each fixed slot.
const STEP_SLOT: usize = 16;
const REVISION_SLOT: usize = 17;
const MEASUREMENT_SLOT: usize = 18;
const ANNOTATION_SLOT: usize = 19;

/// One of the nodes a pass mints for an invoked member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommunityPassNodeSlotV1 {
    /// The input-index group at this position, below 16.
    InputIndex(usize),
    /// The invocation step.
    InvocationStep,
    /// The new state revision.
    StateRevision,
    /// The measurement.
    Measurement,
    /// The annotation of the one annotated invocation.
    Annotation,
}

impl CommunityPassNodeSlotV1 {
    fn offset(self) -> Option<usize> {
        match self {
            Self::InputIndex(group) => (group < MAXIMUM_GROUPS).then_some(group),
            Self::InvocationStep => Some(STEP_SLOT),
            Self::StateRevision => Some(REVISION_SLOT),
            Self::Measurement => Some(MEASUREMENT_SLOT),
            Self::Annotation => Some(ANNOTATION_SLOT),
        }
    }
}

/// The node ordinal of `slot` for the member at `roster_index`:
/// `32 * roster_index + k`.
///
/// # Errors
/// Returns `InvalidBinding` for a roster index at or above the profile's
/// roster maximum or an input-index group at or above 16.
pub fn community_pass_node_ordinal_v1(
    roster_index: usize,
    slot: CommunityPassNodeSlotV1,
) -> Result<u32, Error> {
    (roster_index < COMMUNITY_MAXIMUM_ROSTER_V1)
        .then_some(roster_index)
        .zip(slot.offset())
        .and_then(|(index, offset)| u32::try_from(index * STRIDE + offset).ok())
        .ok_or(Error::InvalidBinding)
}

/// What the worker returns for one invoked member. It is untrusted until
/// the pipeline has validated it against the member's limits.
pub struct CommunityPassWorkerOutputV1 {
    /// The schema of the next State.
    pub state_schema_digest: Hash,
    /// The next State bytes.
    pub state: Zeroizing<Vec<u8>>,
    /// The validated output digest.
    pub validated_output_digest: Hash,
    /// The metering of the invocation.
    pub metering: MeteringV1,
    /// The number of validated guest annotations.
    pub validated_annotation_count: u64,
}

/// The successor progress the registry computes for an invoked member.
#[derive(Clone, Copy)]
pub struct CommunityPassProgressV1<'a> {
    /// The new forwarding cursor.
    pub forwarded_cursor: Seq,
    /// The carried Events after the pass.
    pub carried_events: CommunityCarriedEventsV1<'a>,
    /// The step chain after the pass.
    pub step_chain: CommunityProgressReferenceV1<'a>,
    /// The consumed-history reference after the pass.
    pub history_input: CommunityProgressReferenceV1<'a>,
}

/// One invoked member.
#[derive(Clone, Copy)]
pub struct CommunityPassMemberInputV1<'a> {
    /// The member's rank among the roster's binding digests in ascending
    /// order: its position in the selected head, which fixes its node block.
    pub roster_index: usize,
    /// The member's binding.
    pub binding: &'a CommunityMemberBindingV1<'a>,
    /// The prepared invocation.
    pub prepared: &'a CommunityPreparedInvocationV1<'a>,
    /// The source closure the prepared invocation names.
    pub closure: &'a CommunitySourceClosureV1<'a>,
    /// The ARD1 height of each closure input, in closure order: zero for an
    /// input that is not a registration.
    pub input_heights: &'a [u64],
    /// The CSR1 the new revision follows.
    pub predecessor_revision_digest: Hash,
    /// The ARD1 height of that predecessor.
    pub predecessor_revision_height: u64,
    /// The validated worker output.
    pub output: &'a CommunityPassWorkerOutputV1,
    /// The successor progress.
    pub progress: CommunityPassProgressV1<'a>,
    /// The trace horizon of the member's annotation records.
    pub trace_horizon_micros: u64,
}

/// A member the pass did not invoke.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CommunityRetainedMemberV1 {
    /// The member's rank among the roster's binding digests in ascending
    /// order: its position in the selected head, which fixes its node block.
    pub roster_index: usize,
    /// Its selected binding and progress digests.
    pub head: CommunityMemberHeadV1,
    /// Its selected `StateRevision` node, a root of the new graph.
    pub root: CommunityNativeNodeReferenceV1,
}

/// The commitments every record of the pass carries.
#[derive(Clone, Copy)]
pub struct CommunityPassEvidenceV1 {
    /// The pass CSB1 commitment.
    pub scope_binding_digest: Hash,
    /// The authorization commitment of the pass's nodes.
    pub authorization_digest: Hash,
    /// The CPV1 commitment of the pass's nodes.
    pub provenance_digest: Hash,
    /// The rule bundle of the invocation steps.
    pub rule_bundle_digest: Hash,
    /// The generation horizon: the horizon of the records a selected State
    /// needs and of the graph root. The protected sizes are computed for it.
    pub execution_horizon_micros: u64,
    /// The horizon of the recording records: the minimum of the outcome
    /// horizon and the installed recording deadline, not the raw deadline.
    /// A value above the outcome horizon is refused.
    pub recording_horizon_micros: u64,
}

/// The committed host progress the pass installs and the head it extends.
#[derive(Clone, Copy)]
pub struct CommunityPassHostV1 {
    /// The committed host Tick.
    pub tick: u64,
    /// The committed Simulation Time.
    pub simulation_time: u64,
    /// The Timeline's Event logical head.
    pub event_logical_head: Seq,
}

/// What the selected graph already holds.
#[derive(Clone, Copy)]
pub struct CommunityPassPriorV1<'a> {
    /// The selected CGR1 counts.
    pub graph_counts: CommunityGraphCountsV1,
    /// The keys the pass's closure records add.
    pub new_keys: u64,
    /// The native nodes of the selected closure.
    pub required_nodes: &'a [CommunityNativeNodeReferenceV1],
}

/// Everything the candidate is built from.
#[derive(Clone, Copy)]
pub struct CommunityPassCandidateInputV1<'a> {
    /// The protected store incarnation.
    pub store_incarnation: [u8; 16],
    /// The CPR1 fields of the pass.
    pub reservation: CommunityReservationInputV1,
    /// The roster size.
    pub roster_size: usize,
    /// The invoked members in roster order.
    pub members: &'a [CommunityPassMemberInputV1<'a>],
    /// The members that were not invoked.
    pub retained: &'a [CommunityRetainedMemberV1],
    /// The pass commitments and horizons.
    pub evidence: CommunityPassEvidenceV1,
    /// The host progress.
    pub host: CommunityPassHostV1,
    /// The selected graph.
    pub prior: CommunityPassPriorV1<'a>,
    /// The registered CEB1 that the CED1 names.
    pub event_draft_materialization: CommunityMaterializationReferenceV1,
}

/// A logical record identity: a child of an ARD1.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CommunityRecordKeyV1 {
    /// The record magic.
    pub magic: [u8; 4],
    /// The logical digest.
    pub logical_digest: Hash,
}

/// The CMI1 producer binding of a record.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum CommunityRecordProducerV1 {
    /// The native node that produced it.
    Node(CommunityNativeNodeReferenceV1),
    /// The pass's closed control request.
    Request,
}

/// One plaintext record of the pass.
pub struct CommunityCandidateRecordV1 {
    magic: [u8; 4],
    kind: Kind,
    logical_digest: Hash,
    bytes: Zeroizing<Vec<u8>>,
    children: Vec<CommunityRecordKeyV1>,
    producer: CommunityRecordProducerV1,
    height: u64,
    closure: bool,
}

impl CommunityCandidateRecordV1 {
    /// The record magic.
    #[must_use]
    pub const fn magic(&self) -> [u8; 4] {
        self.magic
    }

    /// The protection kind of the record.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The logical digest.
    #[must_use]
    pub const fn logical_digest(&self) -> Hash {
        self.logical_digest
    }

    /// The canonical plaintext.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The logical ARD1 children, in derivation order. A key is a logical
    /// identity, not a unique address: two members with equal State content
    /// share a CSC1 key, so protected records are addressed by their position
    /// in the candidate.
    #[must_use]
    pub fn children(&self) -> &[CommunityRecordKeyV1] {
        &self.children
    }

    /// The CMI1 producer binding.
    #[must_use]
    pub const fn producer(&self) -> CommunityRecordProducerV1 {
        self.producer
    }

    /// The ARD1 height, counting the record as one.
    #[must_use]
    pub const fn height(&self) -> u64 {
        self.height
    }

    /// Whether a CGR1 root reaches the record.
    #[must_use]
    pub const fn in_graph(&self) -> bool {
        self.closure
    }

    /// The record's identity as a child.
    #[must_use]
    pub const fn key(&self) -> CommunityRecordKeyV1 {
        CommunityRecordKeyV1 {
            magic: self.magic,
            logical_digest: self.logical_digest,
        }
    }
}

impl MemberBuild {
    const fn binding_digest(&self) -> Hash {
        self.evidence.as_input().member_binding_digest
    }

    const fn tuple_digest(&self) -> Hash {
        self.evidence.as_input().negotiated_tuple_digest
    }

    const fn step_digest(&self) -> Hash {
        self.annotation.invocation_step_digest
    }
}

/// A member's successor CMS1 and its identity.
struct Progress {
    bytes: Zeroizing<Vec<u8>>,
    digest: Hash,
}

/// The ARD1 terms and plaintext bytes of a member's CIN1 and CIR1.
struct External {
    terms: CommunityPassGraphTermsV1,
    bytes: u64,
}

/// One invoked member's candidate.
struct MemberBuild {
    roster_index: usize,
    revision_digest: Hash,
    progress: Progress,
    step: CommunityNativeNodeReferenceV1,
    revision: CommunityNativeNodeReferenceV1,
    measurement: CommunityNativeNodeReferenceV1,
    measurement_height: u64,
    groups: Vec<CommunityNativeNodeReferenceV1>,
    revision_height: u64,
    annotation: CommunityAnnotationContextV1,
    evidence: CommunityInvocationEvidenceV1,
    records: Vec<CommunityCandidateRecordV1>,
    external: External,
    recorded: CommunitySharedCountsV1,
}

/// The candidate of one pass, before its Replay recording.
pub struct CommunityPassCandidateV1 {
    pass_key: CommunityPassKeyV1,
    recording_horizon: u64,
    members: Vec<MemberBuild>,
    drafts: Vec<CommunityCandidateRecordV1>,
    host_progress: Vec<u8>,
    selected_head: Zeroizing<Vec<u8>>,
    graph_root: Zeroizing<Vec<u8>>,
    graph_root_digest: Hash,
    graph_roots: Vec<CommunityNativeNodeReferenceV1>,
    head_digest: Hash,
    draft_vector_digest: Hash,
    manifest_digest: Hash,
    steps: Vec<Hash>,
    revisions: Vec<Hash>,
    progress_digests: Vec<Hash>,
    required: Vec<Hash>,
    additions: CommunitySharedCountsV1,
    graph_counts: CommunityGraphCountsV1,
}

/// The pass-wide values the member builders share.
#[derive(Clone, Copy)]
struct Frame {
    store_incarnation: [u8; 16],
    timeline: TimelineId,
    generation: [u8; 16],
    producer_ordinal: u64,
    pass_key: CommunityPassKeyV1,
    evidence: CommunityPassEvidenceV1,
    simulation_time: u64,
    outcome_horizon: u64,
    sizes: CommunityProtectionSizesV1,
}

/// One native node to mint.
#[derive(Clone, Copy)]
struct NodeSpec<'a> {
    ordinal: u32,
    kind: CommunityNativeNodeKindV1,
    content: CommunityContentReferenceV1,
    index: CommunityInputIndexV1<'a>,
    horizon: u64,
}

/// A minted node.
struct Minted {
    bytes: Zeroizing<Vec<u8>>,
    reference: CommunityNativeNodeReferenceV1,
}

fn record_digest(domain: &[u8], bytes: &[u8]) -> Hash {
    private_digest(domain, &[bytes])
}

const fn content(magic: [u8; 4], logical_digest: Hash) -> CommunityContentReferenceV1 {
    CommunityContentReferenceV1 {
        record_magic: magic,
        logical_digest,
    }
}

const fn key(magic: [u8; 4], logical_digest: Hash) -> CommunityRecordKeyV1 {
    CommunityRecordKeyV1 {
        magic,
        logical_digest,
    }
}

/// `1 +` the tallest child.
fn height(children: &[u64]) -> u64 {
    children.iter().copied().fold(0, u64::max).saturating_add(1)
}

impl Frame {
    fn mint(&self, spec: NodeSpec<'_>) -> Result<Minted, Error> {
        CommunityNativeNodeV1::new(CommunityNativeNodeInputV1 {
            store_incarnation: self.store_incarnation,
            timeline: self.timeline,
            generation: self.generation,
            producer_ordinal: self.producer_ordinal,
            node_ordinal: spec.ordinal,
            kind: spec.kind,
            content: spec.content,
            dependency_class: spec
                .kind
                .fixed_class()
                .unwrap_or(RecordedDependencyClassV1::EndogenousRecomputed),
            input_index: spec.index,
            scope_binding_digest: self.evidence.scope_binding_digest,
            authorization_digest: self.evidence.authorization_digest,
            provenance_digest: self.evidence.provenance_digest,
            evidence_not_after_micros: spec.horizon,
        })
        .map(|node| Minted {
            bytes: node.to_canonical_cbor(),
            reference: node.reference(),
        })
    }
}

const fn plain(
    magic: [u8; 4],
    kind: Kind,
    bytes: Zeroizing<Vec<u8>>,
    logical_digest: Hash,
) -> CommunityCandidateRecordV1 {
    CommunityCandidateRecordV1 {
        magic,
        kind,
        logical_digest,
        bytes,
        children: Vec::new(),
        producer: CommunityRecordProducerV1::Request,
        height: 1,
        closure: true,
    }
}

impl CommunityCandidateRecordV1 {
    fn with_children(mut self, children: Vec<CommunityRecordKeyV1>, heights: &[u64]) -> Self {
        self.children = children;
        self.height = height(heights);
        self
    }

    const fn produced_by(mut self, node: CommunityNativeNodeReferenceV1) -> Self {
        self.producer = CommunityRecordProducerV1::Node(node);
        self
    }

    const fn outside_graph(mut self) -> Self {
        self.closure = false;
        self
    }
}

/// The ARD1 child a typed input names, if it is a registration.
const fn input_child(input: &CommunityTypedInputRefV1<'_>) -> Option<CommunityRecordKeyV1> {
    match input {
        CommunityTypedInputRefV1::Native(reference) => Some(key(*b"CPN1", reference.node_digest)),
        CommunityTypedInputRefV1::Artifact {
            artifact_digest, ..
        } => Some(key(*b"CES1", *artifact_digest)),
        _ => None,
    }
}

/// The step inputs, refusing a registration that is neither a native node
/// nor a CES1.
fn step_inputs<'a>(
    closure: &CommunitySourceClosureV1<'a>,
) -> Result<Vec<CommunityTypedInputRefV1<'a>>, Error> {
    closure
        .as_input()
        .inputs
        .iter()
        .collect::<Result<Vec<_>, Error>>()
        .and_then(refuse_foreign)
}

fn refuse_foreign(
    inputs: Vec<CommunityTypedInputRefV1<'_>>,
) -> Result<Vec<CommunityTypedInputRefV1<'_>>, Error> {
    let foreign = inputs.iter().any(|input| {
        matches!(
            input,
            CommunityTypedInputRefV1::Artifact { artifact_class, .. }
                if *artifact_class != ErasureArtifactClassV1::TimelineReplay
        )
    });
    if foreign {
        Err(Error::InvalidBinding)
    } else {
        Ok(inputs)
    }
}

/// One group's records and node.
struct GroupBuild {
    records: Vec<CommunityCandidateRecordV1>,
    reference: CommunityNativeNodeReferenceV1,
    height: u64,
}

/// The records of one group from its CIB1 and its minted node.
fn group_build(
    group: (Zeroizing<Vec<u8>>, Hash),
    node: Minted,
    chunk: (&[CommunityTypedInputRefV1<'_>], &[u64]),
) -> GroupBuild {
    let (leaves, heights) = chunk;
    let leaf_heights: Vec<u64> = heights.iter().copied().chain([1]).collect();
    let mut children = vec![key(*b"CIB1", group.1)];
    children.extend(leaves.iter().filter_map(input_child));
    let block =
        plain(*b"CIB1", Kind::BoundedRecordBundle, group.0, group.1).produced_by(node.reference);
    let index = plain(
        *b"CPN1",
        Kind::ExecutionProvenance,
        node.bytes,
        node.reference.node_digest,
    )
    .with_children(children, &leaf_heights);
    GroupBuild {
        height: index.height,
        records: vec![block, index],
        reference: node.reference,
    }
}

fn build_group(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    step: Hash,
    position: usize,
    chunk: (&[CommunityTypedInputRefV1<'_>], &[u64]),
) -> Result<GroupBuild, Error> {
    let refs = CommunityTypedInputRefsV1::from_references(chunk.0);
    CommunityInputGroupV1::new(CommunityInputGroupInputV1 {
        timeline: frame.timeline,
        generation: frame.generation,
        consumer_content: content(*b"CPI1", step),
        leaves: refs,
    })
    .and_then(|group| mint_group(frame, member, position, (group, refs), chunk))
}

fn mint_group(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    position: usize,
    built: (CommunityInputGroupV1<'_>, CommunityTypedInputRefsV1<'_>),
    chunk: (&[CommunityTypedInputRefV1<'_>], &[u64]),
) -> Result<GroupBuild, Error> {
    let (group, refs) = built;
    let group_digest = group.digest();
    community_pass_node_ordinal_v1(
        member.roster_index,
        CommunityPassNodeSlotV1::InputIndex(position),
    )
    .and_then(|ordinal| {
        frame.mint(NodeSpec {
            ordinal,
            kind: CommunityNativeNodeKindV1::InputIndex,
            content: content(*b"CIB1", group_digest),
            index: CommunityInputIndexV1::Direct(refs),
            horizon: frame.evidence.execution_horizon_micros,
        })
    })
    .map(|node| group_build((group.to_canonical_cbor(), group_digest), node, chunk))
}

/// The groups of a step with more than 256 inputs, none otherwise.
fn build_groups(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    step: Hash,
    inputs: &[CommunityTypedInputRefV1<'_>],
) -> Result<Vec<GroupBuild>, Error> {
    if inputs.len() <= MAX_COMMUNITY_DIRECT_INPUTS_V1 {
        return Ok(Vec::new());
    }
    inputs
        .chunks(MAX_COMMUNITY_DIRECT_INPUTS_V1)
        .zip(member.input_heights.chunks(MAX_COMMUNITY_DIRECT_INPUTS_V1))
        .enumerate()
        .map(|(position, chunk)| build_group(frame, member, step, position, chunk))
        .collect()
}

/// The step node over `inputs`, grouped when there are groups.
fn mint_step(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    step: Hash,
    inputs: &[CommunityTypedInputRefV1<'_>],
    groups: &[CommunityNativeNodeReferenceV1],
) -> Result<Minted, Error> {
    let index = if inputs.is_empty() {
        CommunityInputIndexV1::Empty
    } else if groups.is_empty() {
        CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(inputs))
    } else {
        CommunityInputIndexV1::Grouped {
            groups: CommunityNativeNodeReferencesV1::from_references(groups),
            total_leaf_count: inputs.len() as u64,
        }
    };
    community_pass_node_ordinal_v1(member.roster_index, CommunityPassNodeSlotV1::InvocationStep)
        .and_then(|ordinal| {
            frame.mint(NodeSpec {
                ordinal,
                kind: CommunityNativeNodeKindV1::InvocationStep,
                content: content(*b"CPI1", step),
                index,
                horizon: frame.evidence.execution_horizon_micros,
            })
        })
}

/// A node whose one input is the member's step.
#[derive(Clone, Copy)]
struct OverStep {
    slot: CommunityPassNodeSlotV1,
    kind: CommunityNativeNodeKindV1,
    content: CommunityContentReferenceV1,
    horizon: u64,
}

fn mint_over_step(
    frame: &Frame,
    roster_index: usize,
    step: CommunityNativeNodeReferenceV1,
    node: OverStep,
) -> Result<Minted, Error> {
    let single = [CommunityTypedInputRefV1::Native(step)];
    community_pass_node_ordinal_v1(roster_index, node.slot).and_then(|ordinal| {
        frame.mint(NodeSpec {
            ordinal,
            kind: node.kind,
            content: node.content,
            index: CommunityInputIndexV1::Direct(CommunityTypedInputRefsV1::from_references(
                &single,
            )),
            horizon: node.horizon,
        })
    })
}

/// Whether each input's height is nonzero exactly when it is a registration.
fn heights_are_valid(inputs: &[CommunityTypedInputRefV1<'_>], heights: &[u64]) -> bool {
    inputs.len() == heights.len()
        && inputs
            .iter()
            .zip(heights)
            .all(|(input, height)| input_child(input).is_some() == (*height >= 1))
}

/// Checks the member's local facts before anything is minted.
fn check_member(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    inputs: &[CommunityTypedInputRefV1<'_>],
) -> Result<(), Error> {
    let prepared = member.prepared.as_input();
    let closure = member.closure.as_input();
    let trace = member.trace_horizon_micros;
    let facts = [
        heights_are_valid(inputs, member.input_heights),
        member.predecessor_revision_height >= 1,
        Hash::from_bytes(prepared.provenance_root) == member.closure.digest(),
        closure.timeline == frame.timeline && closure.generation == frame.generation,
        prepared.simulation_time == frame.simulation_time,
        member.output.state_schema_digest == member.binding.as_input().state_schema_digest,
        (1..=frame.outcome_horizon).contains(&trace),
    ];
    if facts.iter().all(|fact| *fact) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The CIV1 of one invocation.
fn invocation_evidence(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    state_digest: Hash,
) -> Result<CommunityInvocationEvidenceV1, Error> {
    let output = member.output;
    let empty: &[EventDraft] = &[];
    CommunityInvocationEvidenceV1::new(CommunityInvocationEvidenceInputV1 {
        pass_key: frame.pass_key,
        member_binding_digest: member.binding.digest(),
        invocation_id: member.prepared.as_input().invocation_id,
        negotiated_tuple_digest: member.binding.as_input().negotiated_tuple_digest,
        prepared_invocation_digest: member.prepared.digest(),
        validated_output_digest: output.validated_output_digest,
        metering: output.metering,
        output_usage: CommunityOutputUsageV1 {
            event_count: 0,
            event_payload_bytes: 0,
            state_bytes: output.state.len() as u64,
        },
        validated_annotation_count: output.validated_annotation_count,
        next_state_content_digest: state_digest,
        event_draft_vector_digest: pipeline_draft_vector_digest_v1(empty),
    })
}

/// The successor CMS1 of an invoked member.
fn successor_progress(
    member: &CommunityPassMemberInputV1<'_>,
    revision_digest: Hash,
) -> Result<Progress, Error> {
    CommunityMemberProgressV1::new(CommunityMemberProgressInputV1 {
        member_binding_digest: member.binding.digest(),
        state_revision_digest: revision_digest,
        last_step_simulation_time: Some(member.prepared.as_input().simulation_time),
        forwarded_cursor: member.progress.forwarded_cursor,
        carried_events: member.progress.carried_events,
        step_chain: member.progress.step_chain,
        history_input: member.progress.history_input,
    })
    .map(|progress| {
        let bytes = progress.to_canonical_cbor();
        Progress {
            digest: record_digest(b"PiglorOS.Community.CMS1.v1", &bytes),
            bytes,
        }
    })
}

/// The new CSR1 of an invoked member.
fn new_revision(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    state_digest: Hash,
    step: Hash,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    CommunityStateRevisionV1::new(CommunityStateRevisionInputV1 {
        producer_origin: CommunityStateProducerV1::Pass(frame.pass_key),
        member_binding_digest: member.binding.digest(),
        predecessor_revision_digest: Some(member.predecessor_revision_digest),
        state_content_digest: state_digest,
        producer_digest: step,
        protected_owner_binding_digest: member.binding.as_input().protected_owner_binding_digest,
        evidence_not_after_micros: frame.evidence.execution_horizon_micros,
    })
    .map(|revision| revision.to_canonical_cbor())
}

/// Every plaintext a member mints, before it is assembled.
struct Pieces {
    parts: StateParts,
    groups: Vec<GroupBuild>,
    step_node: Minted,
    revision_node: Minted,
    measurement_node: Minted,
    evidence: CommunityInvocationEvidenceV1,
}

/// The CPI1, CSC1 and CSR1 plaintexts and their identities.
struct StateParts {
    step: Hash,
    cpi1: Zeroizing<Vec<u8>>,
    state: Zeroizing<Vec<u8>>,
    state_digest: Hash,
    revision: Zeroizing<Vec<u8>>,
    revision_digest: Hash,
}

fn mint_state_parts(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
) -> Result<StateParts, Error> {
    CommunityInvocationStepV1::new(
        frame.pass_key,
        member.binding,
        member.prepared,
        frame.evidence.rule_bundle_digest,
        frame.evidence.execution_horizon_micros,
    )
    .and_then(|cpi1| state_parts(frame, member, &cpi1))
}

fn state_parts(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    cpi1: &CommunityInvocationStepV1,
) -> Result<StateParts, Error> {
    let step = cpi1.digest();
    CommunityStateContentV1::new(
        member.output.state_schema_digest,
        member.output.state.as_slice(),
    )
    .map(|content| content.to_canonical_cbor())
    .and_then(|state| {
        let state_digest = record_digest(b"PiglorOS.Community.CSC1.v1", &state);
        new_revision(frame, member, state_digest, step).map(|revision| StateParts {
            step,
            cpi1: cpi1.to_canonical_cbor(),
            state,
            state_digest,
            revision_digest: record_digest(b"PiglorOS.Community.CSR1.v1", &revision),
            revision,
        })
    })
}

/// The nodes over a member's step and the recording its measurement cites.
struct Recorded {
    revision_node: Minted,
    measurement_node: Minted,
    evidence: CommunityInvocationEvidenceV1,
}

fn mint_recorded(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    step: CommunityNativeNodeReferenceV1,
    parts: &StateParts,
) -> Result<Recorded, Error> {
    invocation_evidence(frame, member, parts.state_digest)
        .and_then(|evidence| mint_recording(frame, member, step, (parts, evidence)))
}

fn mint_recording(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    step: CommunityNativeNodeReferenceV1,
    recording: (&StateParts, CommunityInvocationEvidenceV1),
) -> Result<Recorded, Error> {
    let (parts, evidence) = recording;
    let revision = OverStep {
        slot: CommunityPassNodeSlotV1::StateRevision,
        kind: CommunityNativeNodeKindV1::StateRevision,
        content: content(*b"CSR1", parts.revision_digest),
        horizon: frame.evidence.execution_horizon_micros,
    };
    let measurement = OverStep {
        slot: CommunityPassNodeSlotV1::Measurement,
        kind: CommunityNativeNodeKindV1::Measurement,
        content: content(*b"CIV1", evidence.digest()),
        horizon: frame.evidence.recording_horizon_micros,
    };
    mint_over_step(frame, member.roster_index, step, revision).and_then(|revision_node| {
        mint_over_step(frame, member.roster_index, step, measurement).map(|measurement_node| {
            Recorded {
                revision_node,
                measurement_node,
                evidence,
            }
        })
    })
}

fn mint_pieces(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    inputs: &[CommunityTypedInputRefV1<'_>],
) -> Result<Pieces, Error> {
    let parts = mint_state_parts(frame, member)?;
    build_groups(frame, member, parts.step, inputs)
        .and_then(|groups| mint_nodes(frame, member, inputs, (parts, groups)))
}

fn mint_nodes(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    inputs: &[CommunityTypedInputRefV1<'_>],
    built: (StateParts, Vec<GroupBuild>),
) -> Result<Pieces, Error> {
    let (parts, groups) = built;
    let refs: Vec<CommunityNativeNodeReferenceV1> =
        groups.iter().map(|group| group.reference).collect();
    mint_step(frame, member, parts.step, inputs, &refs).and_then(|step_node| {
        mint_recorded(frame, member, step_node.reference, &parts).map(|recorded| Pieces {
            parts,
            groups,
            step_node,
            revision_node: recorded.revision_node,
            measurement_node: recorded.measurement_node,
            evidence: recorded.evidence,
        })
    })
}

/// The step node's children: its CPI1 and the registrations among its
/// inputs, or its groups.
fn step_children(
    step: Hash,
    inputs: &[CommunityTypedInputRefV1<'_>],
    groups: &[GroupBuild],
) -> Vec<CommunityRecordKeyV1> {
    let mut children = vec![key(*b"CPI1", step)];
    if groups.is_empty() {
        children.extend(inputs.iter().filter_map(input_child));
    } else {
        children.extend(
            groups
                .iter()
                .map(|group| key(*b"CPN1", group.reference.node_digest)),
        );
    }
    children
}

/// The tallest registration among the step's inputs or groups.
fn step_reach(member: &CommunityPassMemberInputV1<'_>, groups: &[GroupBuild]) -> u64 {
    if groups.is_empty() {
        member.input_heights.iter().copied().fold(0, u64::max)
    } else {
        groups.iter().map(|group| group.height).fold(0, u64::max)
    }
}

/// The ARD1 lengths of the prepared invocation and its closure.
fn external_terms(frame: &Frame, member: &CommunityPassMemberInputV1<'_>) -> External {
    let prepared = member.prepared.to_canonical_cbor().len() as u64;
    let closure = member.closure.to_canonical_cbor().len() as u64;
    External {
        terms: frame
            .sizes
            .record(prepared, 1)
            .plus(frame.sizes.record(closure, 0)),
        bytes: prepared + closure,
    }
}

/// The ARD1 heights of a member's new records.
#[derive(Clone, Copy)]
struct Heights {
    step: u64,
    revision_record: u64,
    revision_node: u64,
}

fn heights(member: &CommunityPassMemberInputV1<'_>, groups: &[GroupBuild]) -> Heights {
    let step = height(&[3, step_reach(member, groups)]);
    let revision_record = height(&[1, 3, member.predecessor_revision_height]);
    Heights {
        step,
        revision_record,
        revision_node: height(&[revision_record, 1, step]),
    }
}

fn take(bytes: &mut Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    std::mem::take(bytes)
}

/// The CSR1: its CSC1, its CPI1 and its predecessor.
fn revision_record(
    member: &CommunityPassMemberInputV1<'_>,
    parts: &mut StateParts,
    producer: CommunityNativeNodeReferenceV1,
) -> CommunityCandidateRecordV1 {
    plain(
        *b"CSR1",
        Kind::StateRevisionOrHead,
        take(&mut parts.revision),
        parts.revision_digest,
    )
    .with_children(
        vec![
            key(*b"CSC1", parts.state_digest),
            key(*b"CPI1", parts.step),
            key(*b"CSR1", member.predecessor_revision_digest),
        ],
        &[1, 3, member.predecessor_revision_height],
    )
    .produced_by(producer)
}

/// The CPI1, CSC1 and CSR1.
fn state_records(
    member: &CommunityPassMemberInputV1<'_>,
    pieces: &mut Pieces,
) -> [CommunityCandidateRecordV1; 3] {
    let producer = pieces.revision_node.reference;
    let cpi1 = plain(
        *b"CPI1",
        Kind::ExecutionProvenance,
        take(&mut pieces.parts.cpi1),
        pieces.parts.step,
    )
    .with_children(vec![key(*b"CIN1", member.prepared.digest())], &[2])
    .produced_by(pieces.step_node.reference);
    let csc1 = plain(
        *b"CSC1",
        Kind::StateContent,
        take(&mut pieces.parts.state),
        pieces.parts.state_digest,
    )
    .produced_by(producer);
    [
        cpi1,
        csc1,
        revision_record(member, &mut pieces.parts, producer),
    ]
}

/// A CPN1 record over the plaintext of a minted node.
fn node_record(
    minted: &mut Minted,
    children: Vec<CommunityRecordKeyV1>,
    heights: &[u64],
) -> CommunityCandidateRecordV1 {
    plain(
        *b"CPN1",
        Kind::ExecutionProvenance,
        take(&mut minted.bytes),
        minted.reference.node_digest,
    )
    .with_children(children, heights)
}

/// The step and `StateRevision` CPN1s.
fn node_records(
    member: &CommunityPassMemberInputV1<'_>,
    inputs: &[CommunityTypedInputRefV1<'_>],
    pieces: &mut Pieces,
    heights: Heights,
) -> [CommunityCandidateRecordV1; 2] {
    let step_key = key(*b"CPN1", pieces.step_node.reference.node_digest);
    let step_children = step_children(pieces.parts.step, inputs, &pieces.groups);
    let revision_children = vec![
        key(*b"CSR1", pieces.parts.revision_digest),
        key(*b"CSC1", pieces.parts.state_digest),
        step_key,
    ];
    [
        node_record(
            &mut pieces.step_node,
            step_children,
            &[3, step_reach(member, &pieces.groups)],
        ),
        node_record(
            &mut pieces.revision_node,
            revision_children,
            &[heights.revision_record, 1, heights.step],
        ),
    ]
}

/// The CIV1 and the Measurement CPN1, which no CGR1 root reaches.
fn recording_records(pieces: &mut Pieces, step_height: u64) -> [CommunityCandidateRecordV1; 2] {
    let civ1 = key(*b"CIV1", pieces.evidence.digest());
    let step_key = key(*b"CPN1", pieces.step_node.reference.node_digest);
    let evidence = plain(
        *b"CIV1",
        Kind::ReplayReceiptOrRoot,
        pieces.evidence.to_canonical_cbor(),
        pieces.evidence.digest(),
    )
    .produced_by(pieces.measurement_node.reference)
    .outside_graph();
    let measurement = node_record(
        &mut pieces.measurement_node,
        vec![civ1, step_key],
        &[1, step_height],
    )
    .outside_graph();
    [evidence, measurement]
}

/// The recorded nodes and edges of a member: the step with its groups, the
/// revision and the measurement.
const fn recorded_counts(inputs: usize, groups: usize) -> CommunitySharedCountsV1 {
    CommunitySharedCountsV1 {
        nodes: 3 + groups as u64,
        edges: (inputs + groups + 2) as u64,
        declared_inputs: 0,
        encoded_record_bytes: 0,
    }
}

/// Every record of a member, in dependency order.
fn member_records(
    member: &CommunityPassMemberInputV1<'_>,
    inputs: &[CommunityTypedInputRefV1<'_>],
    pieces: &mut Pieces,
    shape: Heights,
) -> Vec<CommunityCandidateRecordV1> {
    let mut records: Vec<CommunityCandidateRecordV1> = pieces
        .groups
        .iter_mut()
        .flat_map(|group| std::mem::take(&mut group.records))
        .collect();
    records.extend(state_records(member, pieces));
    records.extend(node_records(member, inputs, pieces, shape));
    records.extend(recording_records(pieces, shape.step));
    records
}

/// The member's step inputs and the plaintexts it mints, after its facts
/// are checked.
fn member_pieces<'a>(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'a>,
) -> Result<(Vec<CommunityTypedInputRefV1<'a>>, Pieces), Error> {
    let inputs = step_inputs(member.closure)?;
    check_member(frame, member, &inputs)?;
    let pieces = mint_pieces(frame, member, &inputs)?;
    Ok((inputs, pieces))
}

/// Everything one invoked member mints.
fn build_member(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
) -> Result<MemberBuild, Error> {
    let (inputs, mut pieces) = member_pieces(frame, member)?;
    let shape = heights(member, &pieces.groups);
    let records = member_records(member, &inputs, &mut pieces, shape);
    let progress = successor_progress(member, pieces.parts.revision_digest);
    let annotation = annotation_context(frame, member, &pieces);
    progress.and_then(|progress| {
        annotation.map(|annotation| MemberBuild {
            roster_index: member.roster_index,
            revision_digest: pieces.parts.revision_digest,
            progress,
            step: pieces.step_node.reference,
            revision: pieces.revision_node.reference,
            measurement: pieces.measurement_node.reference,
            measurement_height: height(&[1, shape.step]),
            groups: pieces.groups.iter().map(|group| group.reference).collect(),
            revision_height: shape.revision_node,
            annotation,
            evidence: pieces.evidence,
            records,
            external: external_terms(frame, member),
            recorded: recorded_counts(inputs.len(), pieces.groups.len()),
        })
    })
}

/// The annotation context of a member, whose node ordinal is its slot 19.
fn annotation_context(
    frame: &Frame,
    member: &CommunityPassMemberInputV1<'_>,
    pieces: &Pieces,
) -> Result<CommunityAnnotationContextV1, Error> {
    community_pass_node_ordinal_v1(member.roster_index, CommunityPassNodeSlotV1::Annotation).map(
        |node_ordinal| CommunityAnnotationContextV1 {
            pass_key: frame.pass_key,
            member_binding_digest: member.binding.digest(),
            invocation_step_digest: pieces.parts.step,
            step: pieces.step_node.reference,
            producer_ordinal: frame.producer_ordinal,
            node_ordinal,
            scope_binding_digest: frame.evidence.scope_binding_digest,
            authorization_digest: frame.evidence.authorization_digest,
            provenance_digest: frame.evidence.provenance_digest,
            evidence_not_after_micros: member.trace_horizon_micros,
        },
    )
}

/// The facts one retained member must hold on its own.
fn retained_facts(
    input: &CommunityPassCandidateInputV1<'_>,
    member: &CommunityRetainedMemberV1,
) -> bool {
    let facts = [
        member.head.member_binding_digest != Hash::zero(),
        member.head.member_progress_digest != Hash::zero(),
        member.root.store_incarnation == input.store_incarnation,
        input.prior.required_nodes.contains(&member.root),
    ];
    facts.iter().all(|fact| *fact)
}

/// The retained members have distinct roots, each a node of this store in
/// the selected closure. Their binding digests are distinct because the
/// roster check ranks every digest and covers every index once.
fn check_retained(input: &CommunityPassCandidateInputV1<'_>) -> Result<(), Error> {
    let mut roots = BTreeSet::new();
    let mut sound = true;
    for member in input.retained {
        sound &= roots.insert(member.root) && retained_facts(input, member);
    }
    if sound {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The roster the pass covers: the invoked members in strict index order
/// and the retained ones, together exactly the roster, each indexed by the
/// rank of its binding digest.
fn check_roster(input: &CommunityPassCandidateInputV1<'_>) -> Result<(), Error> {
    if roster_fits(input) && roster_covered(input) && ranked_by_digest(input) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The members are present and within the bounded roster.
fn roster_fits(input: &CommunityPassCandidateInputV1<'_>) -> bool {
    let size = input.members.len() + input.retained.len();
    let facts = [
        !input.members.is_empty(),
        size <= COMMUNITY_MAXIMUM_ROSTER_V1,
    ];
    facts.iter().all(|fact| *fact)
}

/// The invoked indices ascend and, with the retained ones, are the roster.
fn roster_covered(input: &CommunityPassCandidateInputV1<'_>) -> bool {
    let invoked: Vec<usize> = input
        .members
        .iter()
        .map(|member| member.roster_index)
        .collect();
    let mut covered: Vec<usize> = invoked
        .iter()
        .copied()
        .chain(input.retained.iter().map(|member| member.roster_index))
        .collect();
    covered.sort_unstable();
    invoked.is_sorted() && covered.iter().copied().eq(0..input.roster_size)
}

/// Every member's index is the number of roster binding digests below its
/// own.
fn ranked_by_digest(input: &CommunityPassCandidateInputV1<'_>) -> bool {
    let heads: Vec<(usize, Hash)> = (input.members.iter())
        .map(|member| (member.roster_index, member.binding.digest()))
        .chain(
            (input.retained.iter())
                .map(|member| (member.roster_index, member.head.member_binding_digest)),
        )
        .collect();
    heads
        .iter()
        .all(|(index, digest)| heads.iter().filter(|(_, other)| other < digest).count() == *index)
}

/// The recording horizon is within the outcome horizon, which is within the
/// generation horizon.
const fn horizons_are_ordered(input: &CommunityPassCandidateInputV1<'_>) -> bool {
    let outcome = input.reservation.evidence_not_after_micros;
    input.evidence.recording_horizon_micros <= outcome
        && outcome <= input.evidence.execution_horizon_micros
}

fn frame(input: &CommunityPassCandidateInputV1<'_>) -> Result<Frame, Error> {
    let pass_key = input.reservation.pass_key;
    let horizon = input.evidence.execution_horizon_micros;
    if !horizons_are_ordered(input) {
        return Err(Error::InvalidBinding);
    }
    CommunityProtectionSizesV1::for_horizon(pass_key.timeline(), pass_key.generation(), horizon)
        .map(|sizes| Frame {
            store_incarnation: input.store_incarnation,
            timeline: pass_key.timeline(),
            generation: pass_key.generation(),
            producer_ordinal: input.reservation.native_producer_ordinal,
            pass_key,
            evidence: input.evidence,
            simulation_time: input.host.simulation_time,
            outcome_horizon: input.reservation.evidence_not_after_micros,
            sizes,
        })
}

/// The CEB1 and CED1 of the empty Event draft vector, with the vector
/// identity.
fn empty_drafts(
    input: &CommunityPassCandidateInputV1<'_>,
) -> Result<([CommunityCandidateRecordV1; 2], Hash), Error> {
    let empty: &[EventDraft] = &[];
    community_event_draft_vector_bytes_v1(empty).and_then(|vector| draft_manifest(input, &vector))
}

fn draft_manifest(
    input: &CommunityPassCandidateInputV1<'_>,
    vector: &[u8],
) -> Result<([CommunityCandidateRecordV1; 2], Hash), Error> {
    let pass_key = input.reservation.pass_key;
    let empty: &[EventDraft] = &[];
    let vector_digest = pipeline_draft_vector_digest_v1(empty);
    CommunityEventDraftFragmentV1::new(CommunityEventDraftFragmentInputV1 {
        pass_key,
        byte_offset: 0,
        total_plaintext_bytes: u64::from(EMPTY_VECTOR_BYTES),
        fragment_bytes: vector,
    })
    .and_then(|fragment| {
        CommunityEventDraftManifestV1::new(CommunityEventDraftManifestInputV1 {
            pass_key,
            fragments: vec![CommunityEventDraftFragmentReferenceV1 {
                byte_offset: 0,
                fragment_length: EMPTY_VECTOR_BYTES,
                fragment_digest: fragment.digest(),
                materialization: input.event_draft_materialization,
            }],
            total_plaintext_bytes: u64::from(EMPTY_VECTOR_BYTES),
            draft_count: 0,
            draft_vector_digest: vector_digest,
        })
        .map(|manifest| (draft_records(&fragment, &manifest), vector_digest))
    })
}

fn draft_records(
    fragment: &CommunityEventDraftFragmentV1<'_>,
    manifest: &CommunityEventDraftManifestV1,
) -> [CommunityCandidateRecordV1; 2] {
    [
        plain(
            *b"CEB1",
            Kind::BoundedRecordBundle,
            fragment.to_canonical_cbor(),
            fragment.digest(),
        )
        .outside_graph(),
        plain(
            *b"CED1",
            Kind::BoundedRecordBundle,
            manifest.to_canonical_cbor(),
            manifest.digest(),
        )
        .with_children(vec![key(*b"CEB1", fragment.digest())], &[1])
        .outside_graph(),
    ]
}

/// The new registrations a member's closure records add, with its CIN1 and
/// CIR1.
fn closure_terms(frame: &Frame, member: &MemberBuild) -> CommunityPassGraphTermsV1 {
    member.records.iter().filter(|record| record.closure).fold(
        member.external.terms,
        |terms, record| {
            terms.plus(
                frame
                    .sizes
                    .record(record.bytes.len() as u64, record.children.len() as u64),
            )
        },
    )
}

/// The selected graph's counts plus every closure record the members mint.
fn graph_counts(
    frame: &Frame,
    prior: &CommunityPassPriorV1<'_>,
    members: &[MemberBuild],
) -> CommunityGraphCountsV1 {
    let terms = members
        .iter()
        .fold(CommunityPassGraphTermsV1::default(), |terms, member| {
            terms.plus(closure_terms(frame, member))
        });
    let counts = prior.graph_counts;
    CommunityGraphCountsV1 {
        registrations: counts.registrations.saturating_add(terms.registrations),
        edges: counts.edges.saturating_add(terms.edges),
        keys: counts.keys.saturating_add(prior.new_keys),
        maximum_depth: members
            .iter()
            .map(|member| member.revision_height)
            .fold(counts.maximum_depth, u64::max),
        registration_bytes: counts
            .registration_bytes
            .saturating_add(terms.registration_bytes),
        artifact_bytes: counts.artifact_bytes.saturating_add(terms.artifact_bytes),
    }
}

/// The pass's own additions to the recorded set, without its Replay
/// recording and annotations.
fn shared_additions(
    members: &[MemberBuild],
    drafts: &[CommunityCandidateRecordV1],
) -> CommunitySharedCountsV1 {
    let bytes = |records: &[CommunityCandidateRecordV1]| -> u64 {
        records.iter().map(|record| record.bytes.len() as u64).sum()
    };
    members.iter().fold(
        CommunitySharedCountsV1 {
            nodes: 0,
            edges: 0,
            declared_inputs: 0,
            encoded_record_bytes: bytes(drafts),
        },
        |total, member| CommunitySharedCountsV1 {
            nodes: total.nodes.saturating_add(member.recorded.nodes),
            edges: total.edges.saturating_add(member.recorded.edges),
            declared_inputs: 0,
            encoded_record_bytes: total
                .encoded_record_bytes
                .saturating_add(bytes(&member.records))
                .saturating_add(member.external.bytes),
        },
    )
}

/// Whether a native node belongs to this store and names a real producer.
fn node_is_sound(frame: &Frame, node: &CommunityNativeNodeReferenceV1) -> bool {
    node.store_incarnation == frame.store_incarnation
        && node.producer_ordinal != 0
        && node.node_digest != Hash::zero()
}

/// The native nodes of the new closure, in native coordinate order.
///
/// A node of another store, a zero producer or digest, two digests at one
/// coordinate and more nodes than a CPD1 lists are refused.
fn required_nodes(
    frame: &Frame,
    prior: &CommunityPassPriorV1<'_>,
    members: &[MemberBuild],
) -> Result<Vec<Hash>, Error> {
    let added = members.iter().flat_map(|member| {
        member
            .groups
            .iter()
            .copied()
            .chain([member.step, member.revision])
    });
    let mut nodes: BTreeMap<(u64, u32), Hash> = BTreeMap::new();
    let mut sound = true;
    for node in prior.required_nodes.iter().copied().chain(added) {
        sound &= node_is_sound(frame, &node);
        let held = nodes.insert((node.producer_ordinal, node.node_ordinal), node.node_digest);
        sound &= held.is_none_or(|digest| digest == node.node_digest);
    }
    if !sound {
        return Err(Error::InvalidBinding);
    }
    if nodes.len() > MAX_COMMUNITY_REQUIRED_NODES_V1 {
        return Err(Error::BoundsExceeded);
    }
    Ok(nodes.into_values().collect())
}

/// The CSH1, CST1 and CGR1 of the pass.
struct Head {
    host: Vec<u8>,
    selected: Zeroizing<Vec<u8>>,
    selected_digest: Hash,
    root: Zeroizing<Vec<u8>>,
    root_digest: Hash,
}

/// Every member's binding and progress digests, by binding digest.
fn member_heads(
    input: &CommunityPassCandidateInputV1<'_>,
    members: &[MemberBuild],
) -> Vec<CommunityMemberHeadV1> {
    let mut heads: Vec<CommunityMemberHeadV1> = members
        .iter()
        .map(|member| CommunityMemberHeadV1 {
            member_binding_digest: member.binding_digest(),
            member_progress_digest: member.progress.digest,
        })
        .chain(input.retained.iter().map(|member| member.head))
        .collect();
    heads.sort_by_key(|head| head.member_binding_digest);
    heads
}

/// The CGR1 roots: the new revision of each invoked member and the selected
/// one of the others, in native order.
fn graph_roots(
    input: &CommunityPassCandidateInputV1<'_>,
    members: &[MemberBuild],
) -> Vec<CommunityNativeNodeReferenceV1> {
    let mut roots: Vec<CommunityNativeNodeReferenceV1> = members
        .iter()
        .map(|member| member.revision)
        .chain(input.retained.iter().map(|member| member.root))
        .collect();
    roots.sort_unstable();
    roots
}

/// The CSH1 and its identity over the member heads and the host progress.
fn selected_head(
    frame: &Frame,
    input: &CommunityPassCandidateInputV1<'_>,
    members: &[MemberBuild],
    host: &CommunityHostProgressV1,
) -> Result<(Zeroizing<Vec<u8>>, Hash), Error> {
    let heads = member_heads(input, members);
    CommunitySelectedHeadV1::new(CommunitySelectedHeadInputV1 {
        timeline: frame.timeline,
        generation: frame.generation,
        frontier: CommunityPassFrontierV1::Committed(frame.pass_key),
        member_heads: CommunityMemberHeadsV1::from_members(&heads),
        event_logical_head: input.host.event_logical_head,
        profile_digest: input.reservation.profile_digest,
        host_progress_digest: host.digest(),
    })
    .map(|selected| {
        let bytes = selected.to_canonical_cbor();
        let digest = record_digest(b"PiglorOS.Community.CSH1.v1", &bytes);
        (bytes, digest)
    })
}

/// The CGR1 over the roots, with the generation horizon.
fn graph_root(
    frame: &Frame,
    input: &CommunityPassCandidateInputV1<'_>,
    roots: &[CommunityNativeNodeReferenceV1],
    chosen: (CommunityGraphCountsV1, Hash),
) -> Result<(Zeroizing<Vec<u8>>, Hash), Error> {
    CommunityGraphRootV1::new(CommunityGraphRootInputV1 {
        store_incarnation: frame.store_incarnation,
        timeline: frame.timeline,
        generation: frame.generation,
        profile_digest: input.reservation.profile_digest,
        selected_head_digest: chosen.1,
        roots: CommunityNativeNodeReferencesV1::from_references(roots),
        graph_counts: chosen.0,
        evidence_not_after_micros: frame.evidence.execution_horizon_micros,
    })
    .map(|root| (root.to_canonical_cbor(), root.digest()))
}

/// The graph the pass selects: its counts and its CGR1 roots.
#[derive(Clone, Copy)]
struct Graph<'r> {
    counts: CommunityGraphCountsV1,
    roots: &'r [CommunityNativeNodeReferenceV1],
}

fn build_head(
    frame: &Frame,
    input: &CommunityPassCandidateInputV1<'_>,
    members: &[MemberBuild],
    graph: Graph<'_>,
) -> Result<Head, Error> {
    CommunityHostProgressV1::new(
        frame.timeline,
        frame.generation,
        Some(input.host.tick),
        Some(input.host.simulation_time),
    )
    .and_then(|host| head_over(frame, input, members, (graph, &host)))
}

fn head_over(
    frame: &Frame,
    input: &CommunityPassCandidateInputV1<'_>,
    members: &[MemberBuild],
    chosen: (Graph<'_>, &CommunityHostProgressV1),
) -> Result<Head, Error> {
    let (graph, host) = chosen;
    selected_head(frame, input, members, host).and_then(|(selected, selected_digest)| {
        graph_root(frame, input, graph.roots, (graph.counts, selected_digest)).map(
            |(root, root_digest)| Head {
                host: host.to_canonical_cbor(),
                selected,
                selected_digest,
                root,
                root_digest,
            },
        )
    })
}

fn build_members(
    frame: &Frame,
    input: &CommunityPassCandidateInputV1<'_>,
) -> Result<Vec<MemberBuild>, Error> {
    input
        .members
        .iter()
        .map(|member| build_member(frame, member))
        .collect()
}

fn digests(members: &[MemberBuild], pick: fn(&MemberBuild) -> Hash) -> Vec<Hash> {
    members.iter().map(pick).collect()
}

impl CommunityPassCandidateV1 {
    /// Build every record of the pass except its Replay recording.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for:
    /// - a roster that the invoked and retained members do not cover
    ///   exactly, or a roster index at or above the roster maximum;
    /// - invoked members out of ascending index order, or a member whose
    ///   index is not the rank of its binding digest among the roster's;
    /// - a retained member whose digests are zero, whose root repeats
    ///   another's, or whose root is of another store or absent from the
    ///   selected closure;
    /// - horizons out of order: the recording horizon above the outcome
    ///   horizon, or the outcome horizon above the generation horizon;
    /// - a closure of another Timeline or generation, a prepared invocation
    ///   whose source closure, Simulation Time or State schema differs from
    ///   the member's, or a trace horizon of zero or above the outcome
    ///   horizon;
    /// - a height that is not nonzero exactly for a registration, a zero
    ///   predecessor height, or a height list of another length than the
    ///   step's inputs;
    /// - a step input that is a registration other than a native node or a
    ///   CES1;
    /// - a required node of another store, with a zero producer or digest,
    ///   or with two digests at one coordinate;
    /// - the codec errors of every record, including a zero predecessor
    ///   revision or an invalid horizon.
    ///
    /// Returns `BoundsExceeded` for more required nodes than a CPD1 lists.
    pub fn build(input: &CommunityPassCandidateInputV1<'_>) -> Result<Self, Error> {
        check_roster(input)?;
        check_retained(input)?;
        Self::assemble(&frame(input)?, input)
    }

    fn assemble(frame: &Frame, input: &CommunityPassCandidateInputV1<'_>) -> Result<Self, Error> {
        let members = build_members(frame, input)?;
        let (drafts, vector_digest) = empty_drafts(input)?;
        let counts = graph_counts(frame, &input.prior, &members);
        let roots = graph_roots(input, &members);
        let head = build_head(
            frame,
            input,
            &members,
            Graph {
                counts,
                roots: &roots,
            },
        )?;
        Ok(Self {
            pass_key: frame.pass_key,
            recording_horizon: frame.evidence.recording_horizon_micros,
            steps: digests(&members, MemberBuild::step_digest),
            revisions: digests(&members, |member| member.revision_digest),
            progress_digests: digests(&members, |member| member.progress.digest),
            required: required_nodes(frame, &input.prior, &members)?,
            additions: shared_additions(&members, &drafts),
            graph_counts: counts,
            host_progress: head.host,
            selected_head: head.selected,
            graph_root: head.root,
            graph_root_digest: head.root_digest,
            graph_roots: roots,
            head_digest: head.selected_digest,
            draft_vector_digest: vector_digest,
            manifest_digest: drafts[1].logical_digest,
            drafts: Vec::from(drafts),
            members,
        })
    }

    /// The trusted digests Seal takes.
    #[must_use]
    pub fn seal_candidate(&self) -> CommunitySealCandidateV1<'_> {
        CommunitySealCandidateV1 {
            invocation_step_digests: CommunityDigestListV1::from_digests(&self.steps),
            event_draft_vector_digest: self.draft_vector_digest,
            event_draft_manifest_digest: self.manifest_digest,
            new_revision_digests: CommunityDigestListV1::from_digests(&self.revisions),
            new_member_progress_digests: CommunityDigestListV1::from_digests(
                &self.progress_digests,
            ),
            candidate_head_digest: self.head_digest,
            graph_root_digest: self.graph_root_digest,
            factual_binding: None,
            required_node_digests: CommunityDigestListV1::from_digests(&self.required),
            additions: self.additions,
            graph_counts: self.graph_counts,
        }
    }

    /// The annotation context of each invoked member, in roster order.
    #[must_use]
    pub fn annotation_contexts(&self) -> Vec<CommunityAnnotationContextV1> {
        self.members
            .iter()
            .map(|member| member.annotation)
            .collect()
    }

    /// Every plaintext record: each invoked member's, then the Event draft
    /// records.
    pub fn records(&self) -> impl Iterator<Item = &CommunityCandidateRecordV1> + '_ {
        self.members
            .iter()
            .flat_map(|member| member.records.iter())
            .chain(self.drafts.iter())
    }

    /// Each invoked member's roster index and canonical CMS1.
    pub fn member_progress(&self) -> impl Iterator<Item = (usize, &[u8])> + '_ {
        self.members
            .iter()
            .map(|member| (member.roster_index, member.progress.bytes.as_slice()))
    }

    /// The canonical CST1.
    #[must_use]
    pub fn host_progress(&self) -> &[u8] {
        &self.host_progress
    }

    /// The canonical CSH1.
    #[must_use]
    pub fn selected_head(&self) -> &[u8] {
        &self.selected_head
    }

    /// The canonical CGR1.
    #[must_use]
    pub fn graph_root(&self) -> &[u8] {
        &self.graph_root
    }

    /// The CGR1 roots, sorted: the new revision of each invoked member and
    /// the selected one of the others.
    #[must_use]
    pub fn graph_roots(&self) -> &[CommunityNativeNodeReferenceV1] {
        &self.graph_roots
    }

    /// The CGR1 and CPD1 graph counts.
    #[must_use]
    pub const fn graph_counts(&self) -> CommunityGraphCountsV1 {
        self.graph_counts
    }

    /// The CRR1 of the pass, over the annotation plan Seal derived.
    ///
    /// # Errors
    /// Returns `InvalidBinding` when the plan does not cover every invoked
    /// member, and the codec errors of the CRR1.
    pub fn replay_recording(
        &self,
        plan: &CommunityAnnotationPlanV1,
    ) -> Result<CommunityCandidateRecordV1, Error> {
        if plan.omissions.len() != self.members.len() || plan.retained.len() != self.members.len() {
            return Err(Error::InvalidBinding);
        }
        let mut order: Vec<usize> = (0..self.members.len()).collect();
        order.sort_by_key(|at| self.members[*at].binding_digest());
        let roster: Vec<CommunityReplayMemberBindingV1> = order
            .iter()
            .map(|at| CommunityReplayMemberBindingV1 {
                member_binding_digest: self.members[*at].binding_digest(),
                negotiated_tuple_digest: self.members[*at].tuple_digest(),
            })
            .collect();
        let rows = self.replay_rows(&order, plan);
        let recording = CommunityReplayRecordingV1::new(CommunityReplayRecordingInputV1 {
            pass_key: self.pass_key,
            due_roster: &roster,
            members: &rows,
            evidence_not_after_micros: self.recording_horizon,
        })?;
        Ok(self.recording_record(&order, &recording))
    }

    fn replay_rows(
        &self,
        order: &[usize],
        plan: &CommunityAnnotationPlanV1,
    ) -> Vec<CommunityReplayMemberV1<'_>> {
        order
            .iter()
            .map(|at| CommunityReplayMemberV1 {
                invocation: &self.members[*at].evidence,
                retained_annotation_count: plan.retained[*at].len() as u64,
                omissions: plan.omissions[*at],
            })
            .collect()
    }

    fn recording_record(
        &self,
        order: &[usize],
        recording: &CommunityReplayRecordingV1<'_>,
    ) -> CommunityCandidateRecordV1 {
        let ordered = || order.iter().map(|at| &self.members[*at]);
        let children: Vec<CommunityRecordKeyV1> = ordered()
            .flat_map(|member| {
                [
                    key(*b"CIV1", member.evidence.digest()),
                    key(*b"CPN1", member.measurement.node_digest),
                ]
            })
            .collect();
        let heights: Vec<u64> = ordered()
            .flat_map(|member| [1, member.measurement_height])
            .collect();
        plain(
            *b"CRR1",
            Kind::ReplayReceiptOrRoot,
            recording.to_canonical_cbor(),
            recording.digest(),
        )
        .with_children(children, &heights)
        .outside_graph()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
