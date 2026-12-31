use std::collections::BTreeSet;

use crate::{
    EventOriginRecordV1, ForkAdmissionRecordInputV1, ForkAppendOperationInputV1,
    ForkAppendOperationV1, ForkAttributionAuthorityEnvelopeV1, ForkAttributionClassifierRecordsV1,
    ForkAttributionCodecErrorV1, ForkClassifierRegistrationV1, ForkClassifierSourceV1,
    ForkClassifierTableV1, ForkEventClassifierV1, ForkEventEvidenceV1, ForkEventProvenanceErrorV1,
    ForkInterventionAdmissionV1, ForkPublicationArtifactV1, ForkPublicationBindingV1, Hash,
    ImportedForkAdmissionRecordV1, ImportedForkPublicationOperationV1, ImportedKeyRecordV1,
    ImportedKeyTombstoneV1, ImportedPrincipalOwnerBindingV1, SignedForkReproManifestV1,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ForkAttributionImportClosureErrorV1 {
    #[error("Fork attribution import record encoding is invalid")]
    InvalidEncoding,
    #[error("Fork attribution import closure is inconsistent")]
    InvalidAuthorityClosure,
}

type Error = ForkAttributionImportClosureErrorV1;

impl From<ForkAttributionCodecErrorV1> for ForkAttributionImportClosureErrorV1 {
    fn from(error: ForkAttributionCodecErrorV1) -> Self {
        match error {
            ForkAttributionCodecErrorV1::FieldMismatch => Self::InvalidAuthorityClosure,
            ForkAttributionCodecErrorV1::InvalidEncoding
            | ForkAttributionCodecErrorV1::NonCanonical
            | ForkAttributionCodecErrorV1::UnsupportedVersion
            | ForkAttributionCodecErrorV1::FieldOutOfBounds
            | ForkAttributionCodecErrorV1::ImportedAuthorityUnavailable
            | ForkAttributionCodecErrorV1::InterventionOrder => Self::InvalidEncoding,
        }
    }
}

impl From<ForkEventProvenanceErrorV1> for ForkAttributionImportClosureErrorV1 {
    fn from(error: ForkEventProvenanceErrorV1) -> Self {
        match error {
            ForkEventProvenanceErrorV1::SourceRejected => Self::InvalidAuthorityClosure,
            ForkEventProvenanceErrorV1::InvalidEncoding
            | ForkEventProvenanceErrorV1::NonCanonical
            | ForkEventProvenanceErrorV1::UnsupportedVersion
            | ForkEventProvenanceErrorV1::FieldOutOfBounds
            | ForkEventProvenanceErrorV1::ImportedAuthorityUnavailable
            | ForkEventProvenanceErrorV1::ImpossibleClassification
            | ForkEventProvenanceErrorV1::DuplicateSourceRoute => Self::InvalidEncoding,
        }
    }
}

const fn closure_rule(holds: bool) -> Result<(), Error> {
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidAuthorityClosure)
    }
}

fn strictly_increasing<T>(records: &[T], sequence: fn(&T) -> u64) -> bool {
    records
        .windows(2)
        .all(|pair| sequence(&pair[0]) < sequence(&pair[1]))
}

const fn origin_seq(record: &EventOriginRecordV1) -> u64 {
    record.input().logical_seq
}

const fn intervention_seq(record: &ForkInterventionAdmissionV1) -> u64 {
    record.input().logical_seq
}

const fn operation_seq(record: &ForkAppendOperationV1) -> u64 {
    record.input().logical_seq
}

fn decode_list<T, E>(
    records: &[Vec<u8>],
    decode: fn(&[u8]) -> Result<T, E>,
) -> Result<Vec<T>, Error>
where
    Error: From<E>,
{
    records
        .iter()
        .map(|record| decode(record).map_err(Error::from))
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedForkClassifierGraphV1 {
    pub source: ForkClassifierSourceV1,
    pub table: ForkClassifierTableV1,
    pub registration: ForkClassifierRegistrationV1,
}

impl ImportedForkClassifierGraphV1 {
    fn decode(records: &ForkAttributionClassifierRecordsV1) -> Result<Self, Error> {
        Ok(Self {
            source: ForkClassifierSourceV1::from_canonical_cbor(&records.source)?,
            table: ForkClassifierTableV1::from_canonical_cbor(&records.table)?,
            registration: ForkClassifierRegistrationV1::from_canonical_cbor(&records.registration)?,
        })
    }

    #[must_use]
    pub fn matches_admission(
        &self,
        admission: &ForkAdmissionRecordInputV1,
        admission_digest: Hash,
    ) -> bool {
        let source = self.source.input();
        let table = self.table.input();
        let registration = self.registration.input();
        let descriptor = admission.room_revision_descriptor_hash;
        source.room_revision_descriptor_hash == descriptor
            && table.room_revision_descriptor_hash == descriptor
            && registration.room_revision_descriptor_hash == descriptor
            && table.registrar_identifier == source.registrar_identifier
            && table.source_configuration_revision_digest == self.source.digest()
            && table.routes == source.routes
            && table.fork_admission_digest == admission_digest
            && registration.fork_admission_digest == admission_digest
            && registration.classifier_revision_digest == self.table.digest()
            && registration.child_timeline_id == admission.child_timeline_id
            && table.child_timeline_id == admission.child_timeline_id
    }
}

#[derive(Default)]
struct DerivedInterventionsV1 {
    sequences: Vec<u64>,
    admissions: Vec<ForkInterventionAdmissionV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkAttributionImportClosureV1 {
    principal_owner_binding: ImportedPrincipalOwnerBindingV1,
    fork_admission: ImportedForkAdmissionRecordV1,
    fork_admission_digest: Hash,
    event_origins: Vec<EventOriginRecordV1>,
    intervention_admissions: Vec<ForkInterventionAdmissionV1>,
    classifier: Option<ImportedForkClassifierGraphV1>,
    append_operations: Vec<ForkAppendOperationV1>,
    publication_operation: ImportedForkPublicationOperationV1,
    publication_binding: ForkPublicationBindingV1,
    publication_artifact: ForkPublicationArtifactV1,
}

impl ForkAttributionImportClosureV1 {
    /// # Errors
    /// Returns `InvalidEncoding` for a record that does not decode strictly
    /// or a list that is not in strict logical-sequence order, and
    /// `InvalidAuthorityClosure` for a local code-1 origin or any failed
    /// equality.
    pub fn validate(envelope: &ForkAttributionAuthorityEnvelopeV1) -> Result<Self, Error> {
        let closure = Self::decode(envelope)?;
        closure.check(envelope).map(|()| closure)
    }

    fn decode(envelope: &ForkAttributionAuthorityEnvelopeV1) -> Result<Self, Error> {
        let input = envelope.unsigned().input();
        let records = &input.records;
        let fork_admission =
            ImportedForkAdmissionRecordV1::from_canonical_cbor(&records.fork_admission)?;
        let closure = Self {
            principal_owner_binding: ImportedPrincipalOwnerBindingV1::from_canonical_cbor(
                &records.principal_owner_binding,
            )?,
            fork_admission_digest: fork_admission.digest(),
            fork_admission,
            event_origins: decode_list(
                &records.event_origins,
                EventOriginRecordV1::from_canonical_cbor,
            )?,
            intervention_admissions: decode_list(
                &records.intervention_admissions,
                ForkInterventionAdmissionV1::from_canonical_cbor,
            )?,
            classifier: input
                .classifier
                .as_ref()
                .map(ImportedForkClassifierGraphV1::decode)
                .transpose()?,
            append_operations: decode_list(
                &input.append_operations,
                ForkAppendOperationV1::from_canonical_cbor,
            )?,
            publication_operation: ImportedForkPublicationOperationV1::from_canonical_cbor(
                &records.publication_operation,
            )?,
            publication_binding: ForkPublicationBindingV1::from_canonical_cbor(
                &records.publication_binding,
            )?,
            publication_artifact: ForkPublicationArtifactV1::from_canonical_cbor(
                &records.publication_artifact,
            )?,
        };
        closure.check_order().map(|()| closure)
    }

    fn check_order(&self) -> Result<(), Error> {
        if strictly_increasing(&self.event_origins, origin_seq)
            && strictly_increasing(&self.intervention_admissions, intervention_seq)
            && strictly_increasing(&self.append_operations, operation_seq)
        {
            Ok(())
        } else {
            Err(Error::InvalidEncoding)
        }
    }

    fn check(&self, envelope: &ForkAttributionAuthorityEnvelopeV1) -> Result<(), Error> {
        let input = envelope.unsigned().input();
        let final_logical_head = input.timeline_import.final_logical_head();
        let tombstone = input.key_tombstone.as_ref();
        closure_rule(
            self.origins_match(envelope)
                && self.admission_matches(final_logical_head)
                && self.empty_segment_matches(final_logical_head)
                && self.publication_matches()
                && self.key_evidence_matches(&input.key_record, tombstone)
                && self.classifier_matches(),
        )?;
        self.check_events(&input.event_evidence)
    }

    fn origins_match(&self, envelope: &ForkAttributionAuthorityEnvelopeV1) -> bool {
        let unsigned = envelope.unsigned();
        let origin = unsigned.authority_origin_digest();
        let fork = unsigned.input().timeline_import.input();
        let admission = self.fork_admission.fields();
        self.principal_owner_binding.authority_origin_digest() == origin
            && self.fork_admission.authority_origin_digest() == origin
            && self.publication_operation.authority_origin_digest() == origin
            && fork.parent_timeline_id == admission.parent_timeline_id
            && fork.child_timeline_id == admission.child_timeline_id
            && fork.parent_cut == admission.parent_logical_head
            && fork.parent_chain_hash == admission.parent_chain_head_hash
    }

    fn admission_matches(&self, final_logical_head: u64) -> bool {
        let admission = self.fork_admission.fields();
        let binding = &self.principal_owner_binding;
        let signed_manifest = self.signed_manifest();
        let manifest = signed_manifest.manifest().input();
        binding.digest() == admission.principal_owner_binding_digest
            && binding.owner() == admission.creator
            && signed_manifest.identity().owner_id == admission.creator
            && manifest.admission_digest == self.fork_admission_digest
            && manifest.cut_coordinates() == admission.cut_coordinates()
            && manifest.final_fork_logical_head == final_logical_head
    }

    fn empty_segment_matches(&self, final_logical_head: u64) -> bool {
        let admission = self.fork_admission.fields();
        let manifest = self.signed_manifest().manifest().input();
        final_logical_head != admission.parent_logical_head
            || manifest.final_fork_chain_head_hash == admission.parent_chain_head_hash
    }

    fn publication_matches(&self) -> bool {
        let operation = self.publication_operation.fields();
        let binding = self.publication_binding.input();
        let artifact = self.publication_artifact.input();
        let signed_manifest = self.signed_manifest();
        let manifest = signed_manifest.manifest().input();
        let record_id = artifact.signed_manifest_record_id;
        operation.child_timeline_id == manifest.fork_timeline_id
            && operation.final_logical_head == manifest.final_fork_logical_head
            && operation.final_chain_head_hash == manifest.final_fork_chain_head_hash
            && operation.admission_digest == self.fork_admission_digest
            && operation.signing_identity == signed_manifest.identity()
            && operation.signed_manifest_record_id == record_id
            && binding.child_timeline_id == operation.child_timeline_id
            && binding.final_logical_head == operation.final_logical_head
            && binding.operation_id == operation.operation_id
            && binding.signed_manifest_record_id == record_id
            && artifact.operation_id == operation.operation_id
    }

    fn key_evidence_matches(
        &self,
        key: &ImportedKeyRecordV1,
        tombstone: Option<&ImportedKeyTombstoneV1>,
    ) -> bool {
        let operation = self.publication_operation.fields();
        let destroyed = tombstone.map(ImportedKeyTombstoneV1::destroyed_material_digest);
        let material = key.private_material_digest().or(destroyed);
        key.identity() == operation.signing_identity
            && key.public_verification_key() == operation.public_verification_key
            && material == Some(operation.private_material_digest)
    }

    fn classifier_matches(&self) -> bool {
        let admission = self.fork_admission.fields();
        let digest = self.fork_admission_digest;
        self.classifier
            .as_ref()
            .is_none_or(|graph| graph.matches_admission(admission, digest))
    }

    fn check_events(&self, evidence: &[ForkEventEvidenceV1]) -> Result<(), Error> {
        let derived = self.classifier.as_ref().map_or_else(
            || Ok(DerivedInterventionsV1::default()),
            |graph| self.derive_and_check_events(graph, evidence),
        )?;
        let manifest = self.signed_manifest().manifest().input();
        closure_rule(
            derived.admissions == self.intervention_admissions
                && derived.sequences == manifest.intervention_sequences,
        )
    }

    fn derive_and_check_events(
        &self,
        graph: &ImportedForkClassifierGraphV1,
        evidence: &[ForkEventEvidenceV1],
    ) -> Result<DerivedInterventionsV1, Error> {
        let classifier = ForkEventClassifierV1::from_table(&graph.table);
        let table_digest = graph.table.digest();
        let mut derived = DerivedInterventionsV1::default();
        // `validate_structure` already proved one `EOR1` and one `FOP1` per `FEE1`.
        let events = evidence
            .iter()
            .zip(&self.event_origins)
            .zip(&self.append_operations);
        for ((event, origin), operation) in events {
            let fields = operation.input();
            let classification = classifier.classify_identity(&fields.source)?;
            let (expected_origin, implied) =
                operation.expected_provenance(&graph.table, classification);
            let implied_digest = implied.as_ref().map(ForkInterventionAdmissionV1::digest);
            closure_rule(
                self.event_matches(event, fields, table_digest)
                    && *origin == expected_origin
                    && origin.digest() == fields.event_origin_digest
                    && implied_digest == fields.intervention_admission_digest,
            )?;
            if let Some(admission) = implied {
                derived.sequences.push(fields.logical_seq);
                derived.admissions.push(admission);
            }
        }
        let operation_ids = self
            .append_operations
            .iter()
            .map(|operation| operation.input().operation_id)
            .collect::<BTreeSet<_>>();
        closure_rule(operation_ids.len() == self.append_operations.len())?;
        Ok(derived)
    }

    fn event_matches(
        &self,
        event: &ForkEventEvidenceV1,
        operation: &ForkAppendOperationInputV1,
        table_digest: Hash,
    ) -> bool {
        let envelope = event.envelope();
        let fields = envelope.input();
        operation.logical_seq == fields.origin_logical_seq.as_u64()
            && operation.child_timeline_id == self.fork_admission.fields().child_timeline_id
            && operation.fork_admission_digest == self.fork_admission_digest
            && operation.classifier_revision_digest == table_digest
            && operation.event_id == fields.event_id
            && operation.payload_hash == envelope.payload_hash()
            && operation.wall_time == fields.wall_time
    }

    #[must_use]
    pub const fn principal_owner_binding(&self) -> &ImportedPrincipalOwnerBindingV1 {
        &self.principal_owner_binding
    }

    #[must_use]
    pub const fn fork_admission(&self) -> &ImportedForkAdmissionRecordV1 {
        &self.fork_admission
    }

    #[must_use]
    pub const fn fork_admission_digest(&self) -> Hash {
        self.fork_admission_digest
    }

    #[must_use]
    pub const fn event_origins(&self) -> &[EventOriginRecordV1] {
        self.event_origins.as_slice()
    }

    #[must_use]
    pub const fn intervention_admissions(&self) -> &[ForkInterventionAdmissionV1] {
        self.intervention_admissions.as_slice()
    }

    #[must_use]
    pub const fn classifier(&self) -> Option<&ImportedForkClassifierGraphV1> {
        self.classifier.as_ref()
    }

    #[must_use]
    pub const fn append_operations(&self) -> &[ForkAppendOperationV1] {
        self.append_operations.as_slice()
    }

    #[must_use]
    pub const fn publication_operation(&self) -> &ImportedForkPublicationOperationV1 {
        &self.publication_operation
    }

    #[must_use]
    pub const fn publication_binding(&self) -> &ForkPublicationBindingV1 {
        &self.publication_binding
    }

    #[must_use]
    pub const fn publication_artifact(&self) -> &ForkPublicationArtifactV1 {
        &self.publication_artifact
    }

    #[must_use]
    pub const fn signed_manifest(&self) -> &SignedForkReproManifestV1 {
        self.publication_artifact.signed_manifest()
    }
}
