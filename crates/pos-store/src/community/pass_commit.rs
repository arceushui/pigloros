//! The records of a pass Commit: the CPC1, the CAU1 that binds it, one COA1
//! and one CMI1 per registered record.
//!
//! [`build_commit_records`] is pure. It is given what the Reserve and the
//! candidate already fixed and derives the records in the one order
//! their digests allow: the inventory commitment, then the CPC1, then the
//! CAU1 over the CPC1's digest, then each COA1 over the CAU1's digest, and
//! last each CMI1 over its COA1. The COA1s are published with the ARD1
//! batch, not as records of the Commit.

use pos_core::community_lifecycle::{
    community_inventory_commit_digest_v1, CommunityArtifactAdmissionV1,
    CommunityArtifactOperationV1, CommunityAuthorityEvidenceInputV1, CommunityAuthorityEvidenceV1,
    CommunityClockBoundV1, CommunityCommitInputV1 as CommitFields, CommunityCommitV1,
    CommunityDecisionRowV1, CommunityInventoryRefV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationInputV1, CommunityMaterializationReferenceV1,
    CommunityMaterializationV1, CommunityObjectBindingV1, CommunityProducerBindingV1,
    CommunityReservationInputV1, CommunityReservationV1,
};
use pos_core::{ArtifactOptionalityV1, AuthorityTrustRootSealV1, Hash, TimelineId};
use zeroize::Zeroizing;

use super::pass_candidate::CommunityRecordProducerV1;
use super::private_hash::private_digest;
use super::protection::CommunityProtectedRecordV1;

/// What the Reserve, Seal and the candidate fixed, and the Commit's records
/// derive from.
pub struct CommunityCommitFactsV1 {
    /// The protected store incarnation.
    pub store_incarnation: [u8; 16],
    /// The CPR1 fields of the pass.
    pub reservation: CommunityReservationInputV1,
    /// The latched `H(CPS1)`.
    pub sealed_result_digest: Hash,
    /// `H(CSH1)` of the head the Commit selects.
    pub selected_head_digest: Hash,
    /// `H(CPD1)`.
    pub dependency_bundle_digest: Hash,
    /// The inventory generation read before the Commit: the CAU1 and the
    /// COA1s carry it, and the Commit advances it by one.
    pub inventory_generation: u64,
    /// The Reserve's execute and source decision rows and the Commit's fresh
    /// metadata `write` row.
    pub decision_rows: Vec<CommunityDecisionRowV1>,
    /// `H(CAV1)` of the view the Commit read.
    pub current_view_digest: Hash,
    /// The admitted recipient identity digest.
    pub recipient_identity_digest: Hash,
    /// The reservation and decision bound of the call.
    pub clock_bound: CommunityClockBoundV1,
    /// `H_g`, the evidence horizon of the CAU1.
    pub generation_horizon_micros: u64,
}

/// A registered record's logical identity and CMI1 producer.
pub struct CommunityCommitRecordNameV1 {
    magic: [u8; 4],
    logical_digest: Hash,
    length: u64,
    producer: CommunityProducerBindingV1,
}

impl CommunityCommitRecordNameV1 {
    /// The name of a record bound to `producer` as it stands.
    pub(super) const fn bound(
        magic: [u8; 4],
        logical_digest: Hash,
        length: u64,
        producer: CommunityProducerBindingV1,
    ) -> Self {
        Self {
            magic,
            logical_digest,
            length,
            producer,
        }
    }

    /// The name of a record with the given magic, logical digest and
    /// plaintext length. A record that a native node produced is bound to
    /// that node, and every other record to the pass's closed request
    /// `request_digest`.
    #[must_use]
    pub const fn new(
        magic: [u8; 4],
        logical_digest: Hash,
        length: u64,
        (producer, request_digest): (CommunityRecordProducerV1, Hash),
    ) -> Self {
        Self::bound(
            magic,
            logical_digest,
            length,
            match producer {
                CommunityRecordProducerV1::Node(node) => CommunityProducerBindingV1::Native(node),
                CommunityRecordProducerV1::Request => {
                    CommunityProducerBindingV1::Control(request_digest)
                }
            },
        )
    }
}

/// The records a Commit derives, in the order of their dependence.
pub struct CommunityCommitRecordsV1 {
    commit: Zeroizing<Vec<u8>>,
    commit_digest: Hash,
    inventory_commit_digest: Hash,
    evidence: Zeroizing<Vec<u8>>,
    evidence_digest: Hash,
    admissions: Vec<CommunityArtifactAdmissionV1>,
    materializations: Vec<Zeroizing<Vec<u8>>>,
}

impl CommunityCommitRecordsV1 {
    /// The canonical CPC1.
    #[must_use]
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }

    /// `H(CPC1)`.
    #[must_use]
    pub const fn commit_digest(&self) -> Hash {
        self.commit_digest
    }

    /// The CPC1's `inventory_commit_digest`.
    #[must_use]
    pub const fn inventory_commit_digest(&self) -> Hash {
        self.inventory_commit_digest
    }

    /// The canonical CAU1.
    #[must_use]
    pub fn evidence(&self) -> &[u8] {
        &self.evidence
    }

    /// `H(CAU1)`.
    #[must_use]
    pub const fn evidence_digest(&self) -> Hash {
        self.evidence_digest
    }

    /// One COA1 per registered record, in record order.
    #[must_use]
    pub fn admissions(&self) -> &[CommunityArtifactAdmissionV1] {
        &self.admissions
    }

    /// One canonical CMI1 per registered record, in record order.
    #[must_use]
    pub fn materializations(&self) -> &[Zeroizing<Vec<u8>>] {
        &self.materializations
    }
}

/// Derive the CPC1, the CAU1, the COA1s and the CMI1s of one Commit.
///
/// `records` and `names` are aligned by position: the candidate addresses a
/// record by its position because two records can share a logical identity.
/// The inventory refs derive from the records' registrations.
///
/// # Errors
/// Returns `InvalidBinding` for lists of different lengths, for two records
/// with one registration, for a zero identity or link in the CPC1 or the CAU1, and for a name whose
/// family does not match its record or whose logical digest is zero.
/// Returns `BoundsExceeded` for an inventory generation with no successor,
/// for no decision row or more than 2,048 records or rows, and for a name
/// whose length is zero.
pub fn build_commit_records(
    seal: &'static AuthorityTrustRootSealV1,
    facts: &CommunityCommitFactsV1,
    records: &[CommunityProtectedRecordV1],
    names: &[CommunityCommitRecordNameV1],
) -> Result<CommunityCommitRecordsV1, Error> {
    if records.len() != names.len() {
        return Err(Error::InvalidBinding);
    }
    let pass_key = facts.reservation.pass_key;
    let coordinates = (pass_key.timeline(), pass_key.generation());
    let inventory_commit_digest = community_inventory_commit_digest_v1(
        coordinates.0,
        coordinates.1,
        facts.inventory_generation,
        &inventory_refs(records),
        &[],
    )?;
    let (commit, commit_digest) = commit_record(facts, inventory_commit_digest)?;
    let evidence = evidence_record(facts, records, commit_digest)?;
    let evidence_digest = evidence.digest();
    let (admissions, materializations): (Vec<_>, Vec<_>) = records
        .iter()
        .zip(names)
        .map(|(record, name)| {
            record
                .admission(seal, facts.inventory_generation, evidence_digest)
                .and_then(|admission| {
                    materialize(
                        facts.store_incarnation,
                        coordinates,
                        name,
                        (record, admission.digest()),
                    )
                    .map(|materialization| (admission, materialization))
                })
        })
        .collect::<Result<Vec<_>, Error>>()?
        .into_iter()
        .unzip();
    Ok(CommunityCommitRecordsV1 {
        commit,
        commit_digest,
        inventory_commit_digest,
        evidence: evidence.to_canonical_cbor(),
        evidence_digest,
        admissions,
        materializations,
    })
}

/// One ref per record's registration with its derived `required`, sorted by
/// class, then digest, then address.
pub(super) fn inventory_refs(
    records: &[CommunityProtectedRecordV1],
) -> Vec<CommunityInventoryRefV1> {
    let mut refs: Vec<CommunityInventoryRefV1> = records
        .iter()
        .map(|record| {
            let fields = record.registration().fields();
            CommunityInventoryRefV1 {
                artifact_class: fields.artifact_class,
                artifact_digest: fields.artifact_digest,
                registration_address: record.registration().address(),
                required: fields.optionality == ArtifactOptionalityV1::Required,
            }
        })
        .collect();
    refs.sort_by_key(|entry| {
        (
            entry.artifact_class,
            entry.artifact_digest,
            entry.registration_address,
        )
    });
    refs
}

/// The CPC1 and `H(CPC1)`.
fn commit_record(
    facts: &CommunityCommitFactsV1,
    inventory_commit_digest: Hash,
) -> Result<(Zeroizing<Vec<u8>>, Hash), Error> {
    let reservation = CommunityReservationV1::new(facts.reservation)?;
    CommunityCommitV1::new(CommitFields {
        pass_key: facts.reservation.pass_key,
        reservation_digest: reservation.digest(),
        sealed_result_digest: facts.sealed_result_digest,
        selected_head_digest: facts.selected_head_digest,
        factual_range: None,
        dependency_commit_digest: facts.dependency_bundle_digest,
        inventory_commit_digest,
        evidence_not_after_micros: facts.reservation.evidence_not_after_micros,
    })
    .map(|commit| {
        let bytes = commit.to_canonical_cbor();
        let digest = private_digest(b"PiglorOS.Community.CPC1.v1", &[bytes.as_slice()]);
        (bytes, digest)
    })
}

/// The CAU1: one object triple per registered record, the
/// decision rows sorted and without repeats.
fn evidence_record(
    facts: &CommunityCommitFactsV1,
    records: &[CommunityProtectedRecordV1],
    commit_digest: Hash,
) -> Result<CommunityAuthorityEvidenceV1, Error> {
    let pass_key = facts.reservation.pass_key;
    let mut object_bindings: Vec<CommunityObjectBindingV1> = records
        .iter()
        .map(|record| CommunityObjectBindingV1 {
            object_address: record.object_address(),
            artifact_digest: record.registration().fields().artifact_digest,
            registration_address: record.registration().address(),
        })
        .collect();
    object_bindings.sort_unstable();
    let mut decision_rows = facts.decision_rows.clone();
    decision_rows.sort_unstable();
    decision_rows.dedup();
    CommunityAuthorityEvidenceV1::new(CommunityAuthorityEvidenceInputV1 {
        store_incarnation: facts.store_incarnation,
        timeline: pass_key.timeline(),
        generation: pass_key.generation(),
        operation: CommunityArtifactOperationV1::Pass(pass_key),
        input_identity: commit_digest,
        object_bindings,
        inventory_generation: facts.inventory_generation,
        current_premise_digest: facts.current_view_digest,
        decision_rows,
        recipient_identity_digest: facts.recipient_identity_digest,
        clock_bound: facts.clock_bound,
        evidence_not_after_micros: facts.generation_horizon_micros,
    })
}

/// The CMI1 of one registered record: its producer, its own scope cover and
/// horizon, and its COA1's address.
pub(super) fn materialize(
    store_incarnation: [u8; 16],
    (timeline, generation): (TimelineId, [u8; 16]),
    name: &CommunityCommitRecordNameV1,
    (record, attestation_address): (&CommunityProtectedRecordV1, Hash),
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let registration = record.registration();
    let fields = registration.fields();
    CommunityMaterializationV1::new(CommunityMaterializationInputV1 {
        store_incarnation,
        timeline,
        generation,
        record_magic: name.magic,
        logical_record_digest: name.logical_digest,
        plaintext_length: name.length,
        materialization: CommunityMaterializationReferenceV1 {
            owner_reference: fields.owner_reference,
            artifact_class: fields.artifact_class,
            object_address: record.object_address(),
            artifact_digest: fields.artifact_digest,
            registration_address: registration.address(),
            attestation_address,
        },
        producer: name.producer,
        scope_binding_digest: record.scope_cover_digest(),
        evidence_not_after_micros: record.evidence_not_after_micros(),
    })
    .map(|materialization| materialization.to_canonical_cbor())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
