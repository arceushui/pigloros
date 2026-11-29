//! The `Observation` form of the sealed extractor (ADR-129 revision 9, R9.7
//! and R11.2(4); owner decisions of 2026-11-29 on #560, erratum items 10-12).
//!
//! One minted materialization's records are admitted as one batch:
//!
//! - the CES1s it mints (purpose 0 / kind 3), each under its own source
//!   scope binding as scope cover, because the CSB1 names each CES1 by a ref
//!   that contains its registration address;
//! - the COV1, the CPE1, the Observation CPN1 and the `InputIndex` CPN1s
//!   (purpose 0 / kind 3) and the CIB1 groups (kind 7), under the
//!   materialization's CSB1 as scope cover.
//!
//! There is no CGR1. The CSI1 head must still equal the CPR1 predecessor head
//! of the Reserve it rides in. Each ARD1 lists the children R11.2(4) gives:
//! the COV1, a CES1, a CIB1 and the CPE1 none; the Observation CPN1 its COV1
//! and its CES1s (or its group CPN1s); an `InputIndex` CPN1 its CIB1 and its
//! CES1s. A CES1 a former materialization already holds is listed as a child
//! without being republished. The CPE1 is in the batch, outside the closure.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::community_lifecycle::{
    CommunityArtifactKindV1, CommunityArtifactPurposeV1, CommunityEventSourceV1,
    CommunityInputGroupV1, CommunityInputIndexV1, CommunityLifecycleErrorV1 as Error,
    CommunityNativeNodeKindV1, CommunityNativeNodeV1, CommunityObservationSourceV1,
    CommunityObservationValueV1, CommunityTypedInputRefV1,
};
use pos_core::{ArtifactChildEdgeV1, ErasureArtifactClassV1, Hash, TimelineId};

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
    /// Its ARD1 edge.
    pub edge: ArtifactChildEdgeV1,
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
    /// `M_id`, the CPE1's and the COV1's `operation_id`.
    pub operation_id: [u8; 16],
    /// The COB1 commitment every CAR1 binds.
    pub owner_binding_digest: Hash,
    /// The materialization's CSB1 digest, the cover of every record but the
    /// CES1s.
    pub scope_cover_digest: Hash,
    /// The CPE1's `authority_request_digest`, which both CPN1 kinds carry as
    /// their `authorization_digest`.
    pub authority_request_digest: Hash,
    /// Every COW1 of the batch.
    pub records: &'a [CommunityArtifactRecordInputV1<'a>],
    /// The CES1s the closure already holds.
    pub retained_sources: &'a [CommunityRetainedSourceV1],
    /// The CSI1 row's current head.
    pub current_head: Hash,
    /// The Reserve's CPR1 predecessor head.
    pub expected_head: Hash,
}

/// A record's logical identity, the logical children its ARD1 must list and
/// whether it is the Observation CPN1.
struct Facts {
    logical: Hash,
    children: Vec<([u8; 4], Hash)>,
    observation: bool,
    cover: Hash,
}

/// One authenticated record of the batch.
struct Read {
    magic: [u8; 4],
    facts: Facts,
    record: CommunityProtectedRecordV1,
}

/// Verify one materialization's batch and prepare it.
pub(super) fn prepare_observation(
    input: CommunityObservationBatchInputV1<'_>,
    keys: &[&CommunityArtifactProtectorV1],
) -> Result<CommunityArtifactBatchV1, Error> {
    if input.current_head != input.expected_head {
        return Err(Error::StaleFrontier);
    }
    let binding = BatchBinding {
        timeline: input.timeline,
        generation: input.generation,
        owner_binding_digest: input.owner_binding_digest,
    };
    let read = input
        .records
        .iter()
        .map(|record| {
            authenticate(*record, binding, keys)
                .and_then(|authenticated| read_record(authenticated, &input))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    check_set(&read, &input)?;
    Ok(CommunityArtifactBatchV1 {
        #[cfg(target_os = "linux")]
        timeline: input.timeline,
        #[cfg(target_os = "linux")]
        generation: input.generation,
        records: read.into_iter().map(|read| read.record).collect(),
        graph_root_digest: None,
    })
}

/// The family of one authenticated COW1, with its header held to the
/// family's purpose, kind and cover.
fn read_record(
    authenticated: Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Read, Error> {
    let magic = authenticated
        .plaintext
        .get(2..6)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .ok_or(Error::InvalidBinding)?;
    let facts = read_family(magic, &authenticated, input)?;
    let kind = if magic == *b"CIB1" {
        CommunityArtifactKindV1::BoundedRecordBundle
    } else {
        CommunityArtifactKindV1::ExecutionProvenance
    };
    let header = authenticated.header;
    if header.purpose != CommunityArtifactPurposeV1::ExecutionState
        || header.record_kind != kind
        || header.scope_cover_digest != facts.cover
    {
        return Err(Error::InvalidBinding);
    }
    Ok(Read {
        magic,
        facts,
        record: authenticated.record,
    })
}

/// Decode the plain record of `magic` and bind it to the batch.
fn read_family(
    magic: [u8; 4],
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let plaintext = authenticated.plaintext.as_slice();
    let cover = input.scope_cover_digest;
    let plain = |logical: Hash| Facts {
        logical,
        children: Vec::new(),
        observation: false,
        cover,
    };
    match &magic {
        b"CES1" => CommunityEventSourceV1::from_canonical_cbor(plaintext).map(|source| Facts {
            cover: source.as_input().source_scope_binding_digest,
            ..plain(source.digest())
        }),
        b"COV1" => read_value(plaintext, input).map(plain),
        b"CPE1" => read_proof(plaintext, input).map(plain),
        b"CIB1" => read_group(plaintext, authenticated).map(plain),
        b"CPN1" => read_node(authenticated, input),
        _ => Err(Error::InvalidBinding),
    }
}

/// The COV1's digest, for this materialization.
fn read_value(
    plaintext: &[u8],
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Hash, Error> {
    let value = CommunityObservationValueV1::from_canonical_cbor(plaintext)?;
    let fields = value.as_input();
    if (fields.timeline, fields.generation, fields.operation_id)
        != (input.timeline, input.generation, input.operation_id)
    {
        return Err(Error::InvalidBinding);
    }
    Ok(value.digest())
}

/// The CPE1's digest, for this materialization and its authority.
fn read_proof(
    plaintext: &[u8],
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Hash, Error> {
    let proof = CommunityObservationSourceV1::from_canonical_cbor(plaintext)?;
    let fields = proof.as_input();
    if (fields.timeline, fields.generation, fields.operation_id)
        != (input.timeline, input.generation, input.operation_id)
        || fields.authority_request_digest != input.authority_request_digest
    {
        return Err(Error::InvalidBinding);
    }
    Ok(proof.digest())
}

/// A CIB1's digest, for the header's Timeline and generation.
fn read_group(plaintext: &[u8], authenticated: &Authenticated) -> Result<Hash, Error> {
    let group = CommunityInputGroupV1::from_canonical_cbor(plaintext)?;
    let fields = group.as_input();
    if (fields.timeline, fields.generation)
        != (
            authenticated.header.timeline,
            authenticated.header.generation,
        )
    {
        return Err(Error::InvalidBinding);
    }
    Ok(group.digest())
}

/// An Observation or `InputIndex` CPN1 bound to the batch, with the children
/// its ARD1 must list.
fn read_node(
    authenticated: &Authenticated,
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Facts, Error> {
    let node = CommunityNativeNodeV1::from_canonical_cbor(&authenticated.plaintext)?;
    let fields = node.as_input();
    let header = &authenticated.header;
    let content = (fields.content.record_magic, fields.content.logical_digest);
    let (observation, expected) = match fields.kind {
        CommunityNativeNodeKindV1::Observation => (true, *b"COV1"),
        CommunityNativeNodeKindV1::InputIndex => (false, *b"CIB1"),
        _ => return Err(Error::InvalidBinding),
    };
    let facts = (
        fields.store_incarnation,
        fields.timeline,
        fields.generation,
        fields.scope_binding_digest,
        fields.authorization_digest,
        fields.provenance_digest,
        fields.evidence_not_after_micros,
    );
    let required = (
        input.store_incarnation,
        header.timeline,
        header.generation,
        input.scope_cover_digest,
        input.authority_request_digest,
        authenticated.provenance,
        header.evidence_not_after_micros,
    );
    if facts != required || content.0 != expected {
        return Err(Error::InvalidBinding);
    }
    let mut children = vec![content];
    children.extend(input_children(fields.input_index)?);
    Ok(Facts {
        logical: node.reference().node_digest,
        children,
        observation,
        cover: input.scope_cover_digest,
    })
}

/// The logical children a node's inputs name: each CES1 ref, each group
/// CPN1, nothing for the `SourceGenesis` of an empty cut.
fn input_children(index: CommunityInputIndexV1<'_>) -> Result<Vec<([u8; 4], Hash)>, Error> {
    match index {
        CommunityInputIndexV1::Direct(inputs) => inputs
            .iter()
            .flatten()
            .filter_map(|input| match input {
                CommunityTypedInputRefV1::Artifact {
                    artifact_digest, ..
                } => Some(Ok((*b"CES1", artifact_digest))),
                CommunityTypedInputRefV1::SourceGenesis { .. } => None,
                _ => Some(Err(Error::InvalidBinding)),
            })
            .collect(),
        CommunityInputIndexV1::Grouped { groups, .. } => Ok(groups
            .iter()
            .flatten()
            .map(|group| (*b"CPN1", group.node_digest))
            .collect()),
        CommunityInputIndexV1::Empty => Err(Error::InvalidBinding),
    }
}

/// The batch is one materialization: one COV1, one CPE1 and one Observation
/// CPN1, each identity once, with the children and the closure its ARD1s
/// give.
fn check_set(read: &[Read], input: &CommunityObservationBatchInputV1<'_>) -> Result<(), Error> {
    let count = |magic: [u8; 4]| read.iter().filter(|read| read.magic == magic).count();
    let observations = read.iter().filter(|read| read.facts.observation).count();
    let identities: BTreeSet<_> = read
        .iter()
        .map(|read| (read.magic, read.facts.logical))
        .collect();
    if count(*b"COV1") != 1
        || count(*b"CPE1") != 1
        || observations != 1
        || identities.len() != read.len()
    {
        return Err(Error::InvalidBinding);
    }
    let edges = resolve_edges(read, input)?;
    check_closure(read, &edges)
}

/// Every record's children resolved to batch records or retained CES1s,
/// with its ARD1 listing exactly their required edges; the resolved batch
/// indices of each record.
fn resolve_edges(
    read: &[Read],
    input: &CommunityObservationBatchInputV1<'_>,
) -> Result<Vec<Vec<usize>>, Error> {
    let mut known: BTreeMap<([u8; 4], Hash), (Option<usize>, ArtifactChildEdgeV1)> =
        BTreeMap::new();
    for (index, read) in read.iter().enumerate() {
        known.insert(
            (read.magic, read.facts.logical),
            (Some(index), edge_of(&read.record)),
        );
    }
    for retained in input.retained_sources {
        if known
            .insert((*b"CES1", retained.digest), (None, retained.edge))
            .is_some()
        {
            return Err(Error::InvalidBinding);
        }
    }
    read.iter()
        .map(|read| {
            let resolved = read
                .facts
                .children
                .iter()
                .map(|child| known.get(child).copied().ok_or(Error::InvalidBinding))
                .collect::<Result<Vec<_>, Error>>()?;
            let mut expected: Vec<ArtifactChildEdgeV1> =
                resolved.iter().map(|(_, edge)| *edge).collect();
            expected.sort_by_key(edge_key);
            if expected != read.record.registration().fields().child_artifacts {
                return Err(Error::InvalidBinding);
            }
            Ok(resolved.iter().filter_map(|(index, _)| *index).collect())
        })
        .collect()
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
    let root = read
        .iter()
        .position(|read| read.facts.observation)
        .ok_or(Error::InvalidBinding)?;
    let mut seen = BTreeSet::from([root]);
    let mut stack = vec![root];
    while let Some(index) = stack.pop() {
        for child in &edges[index] {
            if seen.insert(*child) {
                stack.push(*child);
            }
        }
    }
    let proofs = read.iter().filter(|read| read.magic == *b"CPE1").count();
    if seen.len() + proofs == read.len() {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}
