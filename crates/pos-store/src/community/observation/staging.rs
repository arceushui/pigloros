//! Staging of one observation materialization's records (ADR-129 revision 9,
//! R9.7; erratum items 13 and 14), in three steps the Reserve pipeline calls
//! around the evidence it already builds:
//!
//! 1. [`CommunityObservationSourcesV1::protect_sources`] protects each new
//!    CES1 under its owning Timeline's cohort key, with its own logical digest
//!    as CAR1 provenance (the CPV1 commits to the CSB1, which holds the CES1
//!    registration addresses, so it cannot be their provenance), and takes a
//!    retained CES1 from the closure;
//! 2. [`CommunityObservationSourcesV1::protect_records`] protects the COV1,
//!    the CPE1, each CIB1 group and `InputIndex` CPN1 and the Observation
//!    CPN1 under the union key, whose cover is the CSB1, with the CPV1 as
//!    provenance and the children R11.2(4) gives;
//! 3. [`CommunityObservationSourcesV1::stage`] gives each new record its COA1
//!    and CMI1. The COV1's producer is the Observation CPN1; every other
//!    record's is the materialization's control request `H(CPE1)`.
//!
//! The CAU1 binds the COW1 objects of step 2's records
//! ([`CommunityObservationProtectedV1::objects`]), so the caller builds it
//! between steps 2 and 3. Nothing here commits, publishes or reuses a record:
//! the Reserve commit does.

use std::collections::BTreeMap;

use pos_core::community_lifecycle::{
    CommunityArtifactAdmissionV1, CommunityArtifactKindV1, CommunityInputGroupV1,
    CommunityLifecycleErrorV1 as Error, CommunityMaterializationInputV1,
    CommunityMaterializationReferenceV1, CommunityMaterializationV1, CommunityNativeNodeV1,
    CommunityObjectBindingV1, CommunityObservationSourceV1, CommunityProducerBindingV1,
    MAX_COMMUNITY_DIRECT_INPUTS_V1,
};
use pos_core::{ArtifactChildEdgeV1, AuthorityTrustRootSealV1, Hash, TimelineId};
use zeroize::Zeroizing;

use super::{
    CommunityObservationEvidenceV1, CommunityObservationGroupV1, CommunityObservationRecordsV1,
    CommunityObservationSourcesV1, MintedSource,
};
use crate::community::extractor::{CommunityArtifactRecordInputV1, CommunityRetainedSourceV1};
use crate::community::protection::{
    CommunityArtifactProtectorV1, CommunityProtectedRecordV1, CommunityRecordEvidenceV1,
};

/// A CES1 cohort key and the owning Timeline whose CES1s it protects.
pub struct CommunityObservationSourceKeyV1<'a> {
    /// The owning Timeline `U` of the CES1s under this key.
    pub timeline: TimelineId,
    /// The `ExecutionState` key whose cover is `U`'s source scope.
    pub key: &'a mut CommunityArtifactProtectorV1,
}

/// The union cohort key and the COB1 every record of the materialization
/// binds.
pub struct CommunityObservationUnionKeyV1<'a> {
    /// The key whose cover is the materialization's CSB1.
    pub key: &'a mut CommunityArtifactProtectorV1,
    /// The COB1 owner-binding commitment.
    pub owner_binding_digest: Hash,
}

/// What each COA1 binds.
#[derive(Clone, Copy)]
pub struct CommunityObservationStageInputV1 {
    /// The protected store incarnation every CMI1 names.
    pub store_incarnation: [u8; 16],
    /// The inventory generation the CAU1's verifier read.
    pub inventory_generation: u64,
    /// `H(CAU1)`, the materialization's authority evidence.
    pub authority_evidence_digest: Hash,
}

/// One row's CES1: protected now, or held by an earlier materialization.
struct SourceRow {
    edge: ArtifactChildEdgeV1,
    fresh: Option<CommunityProtectedRecordV1>,
}

/// Step 1's output: every row's CES1 edge, in row order.
pub struct CommunityObservationProtectedSourcesV1 {
    rows: Vec<SourceRow>,
}

impl CommunityObservationProtectedSourcesV1 {
    /// The CES1 registration address of each row, in row order: the input of
    /// the materialization's evidence.
    #[must_use]
    pub fn registrations(&self) -> Vec<Hash> {
        self.rows
            .iter()
            .map(|row| row.edge.registration_address)
            .collect()
    }
}

/// One protected record with the facts its CMI1 binds.
struct Pending {
    protected: CommunityProtectedRecordV1,
    magic: [u8; 4],
    logical: Hash,
    length: u64,
    producer: CommunityProducerBindingV1,
}

impl Pending {
    const fn new(
        protected: CommunityProtectedRecordV1,
        magic: [u8; 4],
        (logical, length): (Hash, usize),
        producer: CommunityProducerBindingV1,
    ) -> Self {
        Self {
            protected,
            magic,
            logical,
            length: length as u64,
            producer,
        }
    }
}

/// Step 2's output: every new record of the materialization.
pub struct CommunityObservationProtectedV1 {
    records: Vec<Pending>,
}

impl CommunityObservationProtectedV1 {
    /// The COW1 objects of the new records, for the CAU1.
    #[must_use]
    pub fn objects(&self) -> Vec<CommunityObjectBindingV1> {
        self.records
            .iter()
            .map(|record| object_binding(&record.protected))
            .collect()
    }
}

/// The COW1 object of one protected record, as the CAU1 binds it.
const fn object_binding(protected: &CommunityProtectedRecordV1) -> CommunityObjectBindingV1 {
    let registration = protected.registration();
    CommunityObjectBindingV1 {
        object_address: protected.object_address(),
        artifact_digest: registration.fields().artifact_digest,
        registration_address: registration.address(),
    }
}

/// The records of step 2 before they are given their facts.
struct Union {
    value: CommunityProtectedRecordV1,
    proof: CommunityProtectedRecordV1,
    groups: Vec<(CommunityProtectedRecordV1, CommunityProtectedRecordV1)>,
    observation: CommunityProtectedRecordV1,
}

/// The key and commitments every union record is protected under.
struct Writer<'a> {
    key: &'a mut CommunityArtifactProtectorV1,
    owner_binding_digest: Hash,
    provenance: Hash,
}

impl Writer<'_> {
    fn protect(
        &mut self,
        kind: CommunityArtifactKindV1,
        plaintext: &[u8],
        edges: Vec<ArtifactChildEdgeV1>,
    ) -> Result<CommunityProtectedRecordV1, Error> {
        self.key.protect(
            kind,
            plaintext,
            CommunityRecordEvidenceV1 {
                owner_binding_digest: self.owner_binding_digest,
                host_provenance_digest: self.provenance,
                children: &ordered(edges),
            },
        )
    }
}

impl Writer<'_> {
    /// A CPE1 or CPN1, which are kind 3.
    fn provenance(
        &mut self,
        plaintext: &[u8],
        edges: Vec<ArtifactChildEdgeV1>,
    ) -> Result<CommunityProtectedRecordV1, Error> {
        self.protect(
            CommunityArtifactKindV1::ExecutionProvenance,
            plaintext,
            edges,
        )
    }
}

/// The required ARD1 child edge naming `record`.
const fn edge_of(record: &CommunityProtectedRecordV1) -> ArtifactChildEdgeV1 {
    let registration = record.registration();
    ArtifactChildEdgeV1 {
        artifact_class: registration.fields().artifact_class,
        artifact_digest: registration.fields().artifact_digest,
        registration_address: registration.address(),
        required: true,
    }
}

/// `edges` in the strict `(class, digest, address)` order a CAR1 lists them.
/// Every child of a materialization is `TimelineReplay`, so the class does not
/// order them.
fn ordered(mut edges: Vec<ArtifactChildEdgeV1>) -> Vec<ArtifactChildEdgeV1> {
    edges.sort_by_key(|edge| (edge.artifact_digest, edge.registration_address));
    edges
}

/// The Observation CPN1's children: its COV1 and its CES1s, or its groups.
fn observation_edges(
    value: &CommunityProtectedRecordV1,
    groups: &[(CommunityProtectedRecordV1, CommunityProtectedRecordV1)],
    sources: &CommunityObservationProtectedSourcesV1,
) -> Vec<ArtifactChildEdgeV1> {
    let mut edges: Vec<_> = if groups.is_empty() {
        sources.rows.iter().map(|row| row.edge).collect()
    } else {
        groups.iter().map(|(_, node)| edge_of(node)).collect()
    };
    edges.push(edge_of(value));
    edges
}

/// A CES1 an earlier materialization holds: its edge, nothing to protect.
const fn retained_row(entry: &CommunityRetainedSourceV1) -> SourceRow {
    SourceRow {
        edge: entry.edge,
        fresh: None,
    }
}

/// One CES1 protected under the key of its owning Timeline.
fn protect_source(
    source: &MintedSource,
    keys: &mut [CommunityObservationSourceKeyV1<'_>],
    owner_binding_digest: Hash,
) -> Result<SourceRow, Error> {
    keys.iter_mut()
        .find(|entry| entry.timeline == source.member.source_timeline)
        .ok_or(Error::InvalidBinding)
        .and_then(|entry| {
            entry.key.protect(
                CommunityArtifactKindV1::ExecutionProvenance,
                &source.bytes,
                CommunityRecordEvidenceV1 {
                    owner_binding_digest,
                    host_provenance_digest: source.digest,
                    children: &[],
                },
            )
        })
        .map(|record| SourceRow {
            edge: edge_of(&record),
            fresh: Some(record),
        })
}

impl CommunityObservationSourcesV1 {
    /// Step 1: protect each CES1 not in `retained` under the key of its owning
    /// Timeline, in row order.
    ///
    /// A refusal midway may already have used the nonces and credits of the
    /// keys that protected the earlier rows: the caller must treat every key
    /// in `keys` as consumed on error.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a fresh CES1 whose owning Timeline has no
    /// key, and the protection refusals (`CapacityExhausted` for a spent key,
    /// a kind the key does not allow, a zero COB1).
    pub fn protect_sources(
        &self,
        keys: &mut [CommunityObservationSourceKeyV1<'_>],
        retained: &[CommunityRetainedSourceV1],
        owner_binding_digest: Hash,
    ) -> Result<CommunityObservationProtectedSourcesV1, Error> {
        let held: BTreeMap<Hash, &CommunityRetainedSourceV1> =
            retained.iter().map(|entry| (entry.digest, entry)).collect();
        self.sources
            .iter()
            .map(|source| {
                held.get(&source.digest).map_or_else(
                    || protect_source(source, keys, owner_binding_digest),
                    |entry| Ok(retained_row(entry)),
                )
            })
            .collect::<Result<Vec<_>, Error>>()
            .map(|rows| CommunityObservationProtectedSourcesV1 { rows })
    }

    /// Step 2: protect the COV1, the CPE1, the groups and the CPN1s.
    ///
    /// A refusal midway may already have used the union key's nonces and
    /// credits for the records protected before it: the caller must treat the
    /// key behind `union` as consumed on error, and never protect another
    /// record with it.
    ///
    /// # Errors
    /// Returns `InvalidBinding` when the digests and references the records
    /// carry are not those of their own bytes (the CPE1's digest, the
    /// Observation CPN1's reference, a group's CIB1 digest and `InputIndex`
    /// node reference): the CMI1s name them, so they are never trusted. Then
    /// the protection refusals of step 1.
    pub fn protect_records(
        &self,
        union: &mut CommunityObservationUnionKeyV1<'_>,
        evidence: &CommunityObservationEvidenceV1,
        sources: CommunityObservationProtectedSourcesV1,
        records: &CommunityObservationRecordsV1,
    ) -> Result<CommunityObservationProtectedV1, Error> {
        check_records(records)?;
        let mut writer = Writer {
            key: &mut *union.key,
            owner_binding_digest: union.owner_binding_digest,
            provenance: evidence.provenance_digest,
        };
        self.protect_union(&mut writer, &sources, records)
            .map(|union| CommunityObservationProtectedV1 {
                records: self.pending(sources, union, records),
            })
    }

    /// The COV1, the CPE1, the groups and the Observation CPN1, in that
    /// order.
    fn protect_union(
        &self,
        writer: &mut Writer<'_>,
        sources: &CommunityObservationProtectedSourcesV1,
        records: &CommunityObservationRecordsV1,
    ) -> Result<Union, Error> {
        let prepared = CommunityArtifactKindV1::PreparedInvocation;
        writer
            .protect(prepared, &self.observation_value, Vec::new())
            .and_then(|value| {
                writer
                    .provenance(&records.source_proof, Vec::new())
                    .map(|proof| (value, proof))
            })
            .and_then(|(value, proof)| {
                self.protect_groups(writer, sources, records)
                    .map(|groups| (value, proof, groups))
            })
            .and_then(|(value, proof, groups)| {
                let edges = observation_edges(&value, &groups, sources);
                writer
                    .provenance(&records.observation_node, edges)
                    .map(|observation| Union {
                        value,
                        proof,
                        groups,
                        observation,
                    })
            })
    }

    /// The CES1 edges of each `InputIndex` group, in the canonical order of
    /// the Observation's typed inputs: by `(H(CES1), registration address)`,
    /// at most 256 to a group.
    fn leaf_chunks(
        &self,
        sources: &CommunityObservationProtectedSourcesV1,
    ) -> Vec<Vec<ArtifactChildEdgeV1>> {
        let mut rows: Vec<(Hash, ArtifactChildEdgeV1)> = self
            .sources
            .iter()
            .zip(&sources.rows)
            .map(|(source, row)| (source.digest, row.edge))
            .collect();
        rows.sort_by_key(|(digest, edge)| (*digest, edge.registration_address));
        rows.chunks(MAX_COMMUNITY_DIRECT_INPUTS_V1)
            .map(|chunk| chunk.iter().map(|(_, edge)| *edge).collect())
            .collect()
    }

    /// Each CIB1 group and the `InputIndex` CPN1 over it and its leaves.
    fn protect_groups(
        &self,
        writer: &mut Writer<'_>,
        sources: &CommunityObservationProtectedSourcesV1,
        records: &CommunityObservationRecordsV1,
    ) -> Result<Vec<(CommunityProtectedRecordV1, CommunityProtectedRecordV1)>, Error> {
        self.leaf_chunks(sources)
            .into_iter()
            .zip(&records.input_groups)
            .map(|(mut edges, minted)| {
                writer
                    .protect(
                        CommunityArtifactKindV1::BoundedRecordBundle,
                        &minted.group,
                        Vec::new(),
                    )
                    .and_then(|bundle| {
                        edges.push(edge_of(&bundle));
                        writer
                            .provenance(&minted.node, edges)
                            .map(|node| (bundle, node))
                    })
            })
            .collect()
    }

    /// Every new record with the facts its CMI1 binds, in a fixed order: the
    /// new CES1s in row order, the COV1, the CPE1, each group's CIB1 and
    /// `InputIndex` CPN1, and the Observation CPN1.
    fn pending(
        &self,
        sources: CommunityObservationProtectedSourcesV1,
        union: Union,
        records: &CommunityObservationRecordsV1,
    ) -> Vec<Pending> {
        let control = CommunityProducerBindingV1::Control(records.source_proof_digest);
        let observation = records.observation_reference;
        let mut pending = self.pending_sources(sources, control);
        pending.push(Pending::new(
            union.value,
            *b"COV1",
            (self.observation_value_digest, self.observation_value.len()),
            CommunityProducerBindingV1::Native(observation),
        ));
        pending.push(Pending::new(
            union.proof,
            *b"CPE1",
            (records.source_proof_digest, records.source_proof.len()),
            control,
        ));
        pending.extend(pending_groups(union.groups, records, control));
        pending.push(Pending::new(
            union.observation,
            *b"CPN1",
            (observation.node_digest, records.observation_node.len()),
            control,
        ));
        pending
    }

    /// The new CES1s, in row order.
    fn pending_sources(
        &self,
        sources: CommunityObservationProtectedSourcesV1,
        control: CommunityProducerBindingV1,
    ) -> Vec<Pending> {
        sources
            .rows
            .into_iter()
            .zip(&self.sources)
            .filter_map(|(row, source)| {
                row.fresh.map(|record| {
                    Pending::new(
                        record,
                        *b"CES1",
                        (source.digest, source.bytes.len()),
                        control,
                    )
                })
            })
            .collect()
    }

    /// Step 3: give each new record its COA1 and CMI1.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a zero authority evidence digest or a
    /// zero store incarnation.
    pub fn stage(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        protected: CommunityObservationProtectedV1,
        input: CommunityObservationStageInputV1,
    ) -> Result<CommunityStagedObservationV1, Error> {
        let coordinates = (self.timeline, self.generation);
        protected
            .records
            .into_iter()
            .map(|pending| stage_one(pending, seal, input, coordinates))
            .collect::<Result<Vec<_>, Error>>()
            .map(|records| CommunityStagedObservationV1 { records })
    }
}

/// Each group's CIB1 and `InputIndex` CPN1, both under the control request.
fn pending_groups(
    groups: Vec<(CommunityProtectedRecordV1, CommunityProtectedRecordV1)>,
    records: &CommunityObservationRecordsV1,
    control: CommunityProducerBindingV1,
) -> Vec<Pending> {
    groups
        .into_iter()
        .zip(&records.input_groups)
        .flat_map(|((bundle, node), minted)| {
            [
                Pending::new(
                    bundle,
                    *b"CIB1",
                    (minted.group_digest, minted.group.len()),
                    control,
                ),
                Pending::new(
                    node,
                    *b"CPN1",
                    (minted.node_reference.node_digest, minted.node.len()),
                    control,
                ),
            ]
        })
        .collect()
}

/// The digests and references the records carry are those of their bytes.
fn check_records(records: &CommunityObservationRecordsV1) -> Result<(), Error> {
    if head_is_own(records) && records.input_groups.iter().all(group_is_own) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// Whether the CPE1's digest and the Observation CPN1's reference are those of
/// their own bytes.
fn head_is_own(records: &CommunityObservationRecordsV1) -> bool {
    CommunityObservationSourceV1::from_canonical_cbor(&records.source_proof)
        .map(|proof| proof.digest())
        == Ok(records.source_proof_digest)
        && CommunityNativeNodeV1::from_canonical_cbor(&records.observation_node)
            .map(|node| node.reference())
            == Ok(records.observation_reference)
}

/// Whether a group's CIB1 digest and `InputIndex` node reference are those of
/// their own bytes.
fn group_is_own(group: &CommunityObservationGroupV1) -> bool {
    CommunityInputGroupV1::from_canonical_cbor(&group.group).map(|bundle| bundle.digest())
        == Ok(group.group_digest)
        && CommunityNativeNodeV1::from_canonical_cbor(&group.node).map(|node| node.reference())
            == Ok(group.node_reference)
}

/// One new record with its COA1 and CMI1.
pub struct CommunityStagedRecordV1 {
    protected: CommunityProtectedRecordV1,
    admission: CommunityArtifactAdmissionV1,
    materialization: Zeroizing<Vec<u8>>,
}

impl CommunityStagedRecordV1 {
    /// The record's COW1 and unpublished ARD1.
    #[must_use]
    pub const fn protected(&self) -> &CommunityProtectedRecordV1 {
        &self.protected
    }

    /// Its COA1.
    #[must_use]
    pub const fn admission(&self) -> &CommunityArtifactAdmissionV1 {
        &self.admission
    }

    /// Its canonical CMI1, which names its COA1's address.
    #[must_use]
    pub fn materialization(&self) -> &[u8] {
        &self.materialization
    }

    /// Its COA1 and canonical CMI1, which the Reserve retains and seals.
    #[must_use]
    pub fn into_parts(self) -> (CommunityArtifactAdmissionV1, Zeroizing<Vec<u8>>) {
        (self.admission, self.materialization)
    }
}

/// Step 3's output: the records the Reserve commit publishes, with their
/// COA1s and CMI1s, in step 2's order.
pub struct CommunityStagedObservationV1 {
    records: Vec<CommunityStagedRecordV1>,
}

#[cfg(test)]
impl CommunityStagedObservationV1 {
    /// A batch of `records` assembled by a test.
    pub(in crate::community) const fn from_records(records: Vec<CommunityStagedRecordV1>) -> Self {
        Self { records }
    }
}

impl CommunityStagedObservationV1 {
    /// The staged records.
    #[must_use]
    pub fn records(&self) -> &[CommunityStagedRecordV1] {
        &self.records
    }

    /// The staged records, in step 2's order, consumed.
    #[must_use]
    pub fn into_records(self) -> Vec<CommunityStagedRecordV1> {
        self.records
    }

    /// The COW1 objects of the staged records in the CAU1's order: what
    /// [`CommunityObservationProtectedV1::objects`] gave, sorted.
    #[must_use]
    pub fn objects(&self) -> Vec<CommunityObjectBindingV1> {
        let mut objects: Vec<_> = self
            .records
            .iter()
            .map(|record| object_binding(&record.protected))
            .collect();
        objects.sort();
        objects
    }

    /// The COW1 and ARD1 of every record: the extractor's batch.
    #[must_use]
    pub fn batch_records(&self) -> Vec<CommunityArtifactRecordInputV1<'_>> {
        self.records
            .iter()
            .map(|record| CommunityArtifactRecordInputV1 {
                object: record.protected.object(),
                registration: record.protected.registration(),
            })
            .collect()
    }
}

/// The CMI1 of one record, naming `attestation_address` as its COA1.
fn materialization(
    pending: &Pending,
    input: CommunityObservationStageInputV1,
    (timeline, generation): (TimelineId, [u8; 16]),
    attestation_address: Hash,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let registration = pending.protected.registration();
    CommunityMaterializationV1::new(CommunityMaterializationInputV1 {
        store_incarnation: input.store_incarnation,
        timeline,
        generation,
        record_magic: pending.magic,
        logical_record_digest: pending.logical,
        plaintext_length: pending.length,
        materialization: CommunityMaterializationReferenceV1 {
            owner_reference: registration.fields().owner_reference,
            artifact_class: registration.fields().artifact_class,
            object_address: pending.protected.object_address(),
            artifact_digest: registration.fields().artifact_digest,
            registration_address: registration.address(),
            attestation_address,
        },
        producer: pending.producer,
        scope_binding_digest: pending.protected.scope_cover_digest(),
        evidence_not_after_micros: pending.protected.evidence_not_after_micros(),
    })
    .map(|record| record.to_canonical_cbor())
}

/// One pending record with its COA1 and the CMI1 that names it.
fn stage_one(
    pending: Pending,
    seal: &'static AuthorityTrustRootSealV1,
    input: CommunityObservationStageInputV1,
    coordinates: (TimelineId, [u8; 16]),
) -> Result<CommunityStagedRecordV1, Error> {
    pending
        .protected
        .admission(
            seal,
            input.inventory_generation,
            input.authority_evidence_digest,
        )
        .and_then(|admission| {
            materialization(&pending, input, coordinates, admission.digest())
                .map(|materialization| (admission, materialization))
        })
        .map(|(admission, materialization)| CommunityStagedRecordV1 {
            protected: pending.protected,
            admission,
            materialization,
        })
}
