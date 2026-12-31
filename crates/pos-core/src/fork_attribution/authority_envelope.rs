use super::authority_evidence::{
    ForkEventEvidenceV1, ForkTimelineImportV1, ImportedKeyRecordV1, ImportedKeyTombstoneV1,
    MAX_FORK_EVENT_EVIDENCE_BYTES_V1, MAX_FORK_TIMELINE_IMPORT_BYTES_V1,
    MAX_IMPORTED_KEY_RECORD_BYTES_V1, MAX_IMPORTED_KEY_TOMBSTONE_BYTES_V1,
};
use super::authority_issuer::MAX_FORK_ATTRIBUTION_ISSUER_BYTES_V1;
use super::{
    array, authority_issuer::ForkAttributionIssuerV1, authority_wire, bytes, canonical,
    domain_digest, hash, text, timeline, uint, ForkAttributionCodecErrorV1 as Error, Reader,
    MAX_FORK_ADMISSION_RECORD_BYTES_V1, MAX_FORK_PUBLICATION_ARTIFACT_BYTES_V1,
    MAX_FORK_PUBLICATION_BINDING_BYTES_V1, MAX_FORK_PUBLICATION_OPERATION_BYTES_V1,
};
use crate::{
    Hash, Signature, TimelineId, MAX_EVENT_ORIGIN_RECORD_BYTES_V1,
    MAX_FORK_EVENT_APPEND_OPERATION_BYTES_V1, MAX_FORK_EVENT_CLASSIFIER_REGISTRATION_BYTES_V1,
    MAX_FORK_EVENT_CLASSIFIER_TABLE_BYTES_V1, MAX_FORK_INTERVENTION_ADMISSION_BYTES_V1,
    MAX_FORK_MANIFEST_INTERVENTIONS_V1, MAX_PRINCIPAL_OWNER_BINDING_BYTES_V1,
};

pub const MAX_FORK_ATTRIBUTION_AUTHORITY_ENVELOPE_BYTES_V1: usize = 67_108_864;
pub const MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1: usize = 10_000;
pub const MAX_FORK_ATTRIBUTION_AUTHORITY_INTERVENTIONS_V1: usize =
    MAX_FORK_MANIFEST_INTERVENTIONS_V1;
pub const MAX_FORK_ATTRIBUTION_AUTHORITY_PAYLOAD_BYTES_V1: usize = 62_914_560;
pub const MAX_IMPORTED_PRINCIPAL_OWNER_BINDING_BYTES_V1: usize =
    MAX_PRINCIPAL_OWNER_BINDING_BYTES_V1 + 34;

const LEAF_DOMAIN: &[u8] = b"pigloros/fork-attribution-closure-leaf/v1";
const ROOT_DOMAIN: &[u8] = b"pigloros/fork-attribution-final-closure/v1";
const ORIGIN_DOMAIN: &[u8] = b"pigloros/fork-attribution-authority-origin/v1";
const SIGNATURE_DOMAIN: &[u8] = b"pigloros/fork-attribution-authority-envelope/signature/v1";
const ENVELOPE_DOMAIN: &[u8] = b"pigloros/fork-attribution-authority-envelope/v1";

const UNSIGNED_FIELDS: u64 = 22;
const SIGNED_FIELDS: u64 = 23;
/// Both array heads (22 and 23 elements) are exactly one byte.
const ARRAY_HEAD_BYTES: usize = 1;
const SIGNATURE_ITEM_BYTES: usize = 2 + 64;
const DIGEST_HEAD_BYTES: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkAttributionClosureLeafTypeV1 {
    PrincipalOwnerBinding,
    ForkAdmission,
    EventOrigin,
    InterventionAdmission,
    PublicationOperation,
    PublicationBinding,
    PublicationArtifact,
    ImportedKeyRecord,
    ImportedKeyTombstone,
    EventEvidence,
    TimelineImport,
    ClassifierSource,
    ClassifierTable,
    ClassifierRegistration,
    AppendOperation,
}

impl ForkAttributionClosureLeafTypeV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PrincipalOwnerBinding => 1,
            Self::ForkAdmission => 2,
            Self::EventOrigin => 3,
            Self::InterventionAdmission => 4,
            Self::PublicationOperation => 5,
            Self::PublicationBinding => 6,
            Self::PublicationArtifact => 7,
            Self::ImportedKeyRecord => 8,
            Self::ImportedKeyTombstone => 9,
            Self::EventEvidence => 10,
            Self::TimelineImport => 11,
            Self::ClassifierSource => 12,
            Self::ClassifierTable => 13,
            Self::ClassifierRegistration => 14,
            Self::AppendOperation => 15,
        }
    }

    const fn maximum_bytes(self) -> usize {
        match self {
            Self::PrincipalOwnerBinding => MAX_IMPORTED_PRINCIPAL_OWNER_BINDING_BYTES_V1,
            Self::ForkAdmission => MAX_FORK_ADMISSION_RECORD_BYTES_V1,
            Self::EventOrigin => MAX_EVENT_ORIGIN_RECORD_BYTES_V1,
            Self::InterventionAdmission => MAX_FORK_INTERVENTION_ADMISSION_BYTES_V1,
            Self::PublicationOperation => MAX_FORK_PUBLICATION_OPERATION_BYTES_V1,
            Self::PublicationBinding => MAX_FORK_PUBLICATION_BINDING_BYTES_V1,
            Self::PublicationArtifact => MAX_FORK_PUBLICATION_ARTIFACT_BYTES_V1,
            Self::ImportedKeyRecord => MAX_IMPORTED_KEY_RECORD_BYTES_V1,
            Self::ImportedKeyTombstone => MAX_IMPORTED_KEY_TOMBSTONE_BYTES_V1,
            Self::EventEvidence => MAX_FORK_EVENT_EVIDENCE_BYTES_V1,
            Self::TimelineImport => MAX_FORK_TIMELINE_IMPORT_BYTES_V1,
            Self::ClassifierSource | Self::ClassifierTable => {
                MAX_FORK_EVENT_CLASSIFIER_TABLE_BYTES_V1
            }
            Self::ClassifierRegistration => MAX_FORK_EVENT_CLASSIFIER_REGISTRATION_BYTES_V1,
            Self::AppendOperation => MAX_FORK_EVENT_APPEND_OPERATION_BYTES_V1,
        }
    }

    const fn may_be_absent(self) -> bool {
        matches!(
            self,
            Self::ImportedKeyTombstone
                | Self::ClassifierSource
                | Self::ClassifierTable
                | Self::ClassifierRegistration
        )
    }

    const fn check_present(self, record: &[u8]) -> Result<(), Error> {
        if record.is_empty() || record.len() > self.maximum_bytes() {
            Err(Error::FieldOutOfBounds)
        } else {
            Ok(())
        }
    }

    const fn check(self, record: &[u8]) -> Result<(), Error> {
        if record.is_empty() && self.may_be_absent() {
            Ok(())
        } else {
            self.check_present(record)
        }
    }

    fn read(self, wire: &mut Reader<'_>) -> Result<Vec<u8>, Error> {
        wire.record(self.maximum_bytes()).map(<[u8]>::to_vec)
    }
}

/// # Errors
/// Returns `FieldOutOfBounds` for a present record above its bound
/// or an empty record whose type cannot be absent.
pub fn fork_attribution_closure_leaf_v1(
    leaf: ForkAttributionClosureLeafTypeV1,
    record: &[u8],
) -> Result<Hash, Error> {
    leaf.check(record).map(|()| leaf_digest(leaf, record))
}

#[must_use]
pub fn fork_attribution_authority_origin_digest_v1(
    import_operation_id: Hash,
    issuer: &ForkAttributionIssuerV1,
    issuer_policy_digest: Hash,
    parent_timeline_id: TimelineId,
    child_timeline_id: TimelineId,
) -> Hash {
    origin_digest(
        import_operation_id,
        &issuer.to_canonical_cbor(),
        issuer_policy_digest,
        parent_timeline_id,
        child_timeline_id,
    )
}

fn origin_digest(
    import_operation_id: Hash,
    issuer: &[u8],
    issuer_policy_digest: Hash,
    parent_timeline_id: TimelineId,
    child_timeline_id: TimelineId,
) -> Hash {
    let mut out = Vec::with_capacity(320);
    array(&mut out, 7);
    text(&mut out, "FAO1");
    uint(&mut out, 1);
    hash(&mut out, import_operation_id);
    bytes(&mut out, issuer);
    hash(&mut out, issuer_policy_digest);
    timeline(&mut out, parent_timeline_id);
    timeline(&mut out, child_timeline_id);
    domain_digest(ORIGIN_DOMAIN, &out)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkAttributionAuthorityRecordsV1 {
    pub principal_owner_binding: Vec<u8>,
    pub fork_admission: Vec<u8>,
    pub event_origins: Vec<Vec<u8>>,
    pub intervention_admissions: Vec<Vec<u8>>,
    pub publication_operation: Vec<u8>,
    pub publication_binding: Vec<u8>,
    pub publication_artifact: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkAttributionClassifierRecordsV1 {
    pub source: Vec<u8>,
    pub table: Vec<u8>,
    pub registration: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkAttributionAuthorityEnvelopeInputV1 {
    pub import_operation_id: Hash,
    pub issuer: ForkAttributionIssuerV1,
    pub issuer_policy_digest: Hash,
    pub records: ForkAttributionAuthorityRecordsV1,
    pub key_record: ImportedKeyRecordV1,
    pub key_tombstone: Option<ImportedKeyTombstoneV1>,
    pub event_evidence: Vec<ForkEventEvidenceV1>,
    pub timeline_import: ForkTimelineImportV1,
    pub classifier: Option<ForkAttributionClassifierRecordsV1>,
    pub append_operations: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkAttributionAuthorityUnsignedEnvelopeV1 {
    input: ForkAttributionAuthorityEnvelopeInputV1,
    closure_root: Hash,
    authority_origin_digest: Hash,
    canonical_bytes: Vec<u8>,
}

impl ForkAttributionAuthorityUnsignedEnvelopeV1 {
    /// # Errors
    /// Returns `FieldOutOfBounds` for a zero required digest, any record,
    /// count, aggregate-payload, or complete-envelope bound, and
    /// `FieldMismatch` for an Event count that `EOR1` or `FOP1` does not
    /// match, Events that are not exactly the `FTI1` child segment, a
    /// classifier triple absent for a nonempty segment or beside any Event
    /// record, or an inconsistent key tombstone.
    pub fn new(input: ForkAttributionAuthorityEnvelopeInputV1) -> Result<Self, Error> {
        validate_counts(&input)?;
        validate_structure(&input)?;
        let issuer = input.issuer.to_canonical_cbor();
        let fork = input.timeline_import.input();
        let authority_origin_digest = origin_digest(
            input.import_operation_id,
            &issuer,
            input.issuer_policy_digest,
            fork.parent_timeline_id,
            fork.child_timeline_id,
        );
        let mut writer = ClosureWriter::new();
        let root_at = writer.header(&input, &issuer, authority_origin_digest);
        writer.closure(&input);
        let (canonical_bytes, closure_root) = writer.finish(root_at)?;
        if canonical_bytes.len() + SIGNATURE_ITEM_BYTES
            > MAX_FORK_ATTRIBUTION_AUTHORITY_ENVELOPE_BYTES_V1
        {
            return Err(Error::FieldOutOfBounds);
        }
        Ok(Self {
            input,
            closure_root,
            authority_origin_digest,
            canonical_bytes,
        })
    }

    #[must_use]
    pub const fn input(&self) -> &ForkAttributionAuthorityEnvelopeInputV1 {
        &self.input
    }

    #[must_use]
    pub fn timeline_export(&self) -> crate::store::TimelineExport {
        self.input
            .timeline_import
            .segment_export(&self.input.event_evidence)
    }

    #[must_use]
    pub const fn closure_root(&self) -> Hash {
        self.closure_root
    }

    #[must_use]
    pub const fn authority_origin_digest(&self) -> Hash {
        self.authority_origin_digest
    }

    #[must_use]
    pub const fn canonical_bytes(&self) -> &[u8] {
        self.canonical_bytes.as_slice()
    }

    fn body(&self) -> &[u8] {
        &self.canonical_bytes[ARRAY_HEAD_BYTES..]
    }

    #[must_use]
    pub fn signature_message(&self) -> Vec<u8> {
        let mut message =
            Vec::with_capacity(SIGNATURE_DOMAIN.len() + 8 + self.canonical_bytes.len());
        message.extend_from_slice(SIGNATURE_DOMAIN);
        message.extend_from_slice(&(self.canonical_bytes.len() as u64).to_be_bytes());
        message.extend_from_slice(&self.canonical_bytes);
        message
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkAttributionAuthorityEnvelopeV1 {
    unsigned: ForkAttributionAuthorityUnsignedEnvelopeV1,
    signature: Signature,
}

impl ForkAttributionAuthorityEnvelopeV1 {
    #[must_use]
    pub const fn new(
        unsigned: ForkAttributionAuthorityUnsignedEnvelopeV1,
        signature: Signature,
    ) -> Self {
        Self {
            unsigned,
            signature,
        }
    }

    #[must_use]
    pub const fn unsigned(&self) -> &ForkAttributionAuthorityUnsignedEnvelopeV1 {
        &self.unsigned
    }

    #[must_use]
    pub const fn signature(&self) -> Signature {
        self.signature
    }

    #[must_use]
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(self.unsigned.canonical_bytes.len() + SIGNATURE_ITEM_BYTES);
        self.for_each_part(|part| out.extend_from_slice(part));
        out
    }

    #[must_use]
    pub fn full_envelope_digest(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ENVELOPE_DOMAIN);
        self.for_each_part(|part| {
            hasher.update(part);
        });
        Hash::from_bytes(*hasher.finalize().as_bytes())
    }

    fn for_each_part(&self, mut sink: impl FnMut(&[u8])) {
        let mut head = Vec::with_capacity(ARRAY_HEAD_BYTES);
        array(&mut head, SIGNED_FIELDS);
        let mut signature = Vec::with_capacity(SIGNATURE_ITEM_BYTES);
        bytes(&mut signature, self.signature.as_bytes());
        sink(&head);
        sink(self.unsigned.body());
        sink(&signature);
    }

    /// # Errors
    /// Rejects input above 64 MiB, any other violated bound, a wrong arity,
    /// an unsupported version, malformed or noncanonical bytes, any structural
    /// rule that [`ForkAttributionAuthorityUnsignedEnvelopeV1::new`] enforces,
    /// and a closure root or origin digest that differs from its derivation.
    pub fn from_canonical_cbor(bytes_in: &[u8]) -> Result<Self, Error> {
        let mut wire = Reader::new(bytes_in, MAX_FORK_ATTRIBUTION_AUTHORITY_ENVELOPE_BYTES_V1)?;
        wire.array(SIGNED_FIELDS)?;
        wire.magic("FAE1")?;
        wire.version()?;
        let import_operation_id = wire.hash()?;
        let issuer = ForkAttributionIssuerV1::from_canonical_cbor(
            wire.record(MAX_FORK_ATTRIBUTION_ISSUER_BYTES_V1)?,
        )?;
        let issuer_policy_digest = wire.hash()?;
        let closure_root = wire.hash()?;
        let authority_origin_digest = wire.hash()?;
        let records = read_records(&mut wire)?;
        let input = read_evidence(
            &mut wire,
            import_operation_id,
            issuer,
            issuer_policy_digest,
            records,
        )?;
        let signature = Signature::from_bytes(wire.fixed()?);
        wire.finish()?;
        let unsigned = ForkAttributionAuthorityUnsignedEnvelopeV1::new(input)?;
        if unsigned.closure_root != closure_root
            || unsigned.authority_origin_digest != authority_origin_digest
        {
            return Err(Error::FieldMismatch);
        }
        let envelope = Self::new(unsigned, signature);
        canonical(bytes_in, &envelope.to_canonical_cbor())?;
        Ok(envelope)
    }
}

fn read_records(wire: &mut Reader<'_>) -> Result<ForkAttributionAuthorityRecordsV1, Error> {
    use ForkAttributionClosureLeafTypeV1 as Leaf;
    Ok(ForkAttributionAuthorityRecordsV1 {
        principal_owner_binding: Leaf::PrincipalOwnerBinding.read(wire)?,
        fork_admission: Leaf::ForkAdmission.read(wire)?,
        event_origins: wire.records(
            MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1,
            Leaf::EventOrigin.maximum_bytes(),
        )?,
        intervention_admissions: wire.records(
            MAX_FORK_ATTRIBUTION_AUTHORITY_INTERVENTIONS_V1,
            Leaf::InterventionAdmission.maximum_bytes(),
        )?,
        publication_operation: Leaf::PublicationOperation.read(wire)?,
        publication_binding: Leaf::PublicationBinding.read(wire)?,
        publication_artifact: Leaf::PublicationArtifact.read(wire)?,
    })
}

fn read_evidence(
    wire: &mut Reader<'_>,
    import_operation_id: Hash,
    issuer: ForkAttributionIssuerV1,
    issuer_policy_digest: Hash,
    records: ForkAttributionAuthorityRecordsV1,
) -> Result<ForkAttributionAuthorityEnvelopeInputV1, Error> {
    use ForkAttributionClosureLeafTypeV1 as Leaf;
    Ok(ForkAttributionAuthorityEnvelopeInputV1 {
        import_operation_id,
        issuer,
        issuer_policy_digest,
        records,
        key_record: ImportedKeyRecordV1::from_canonical_cbor(
            wire.record(Leaf::ImportedKeyRecord.maximum_bytes())?,
        )?,
        key_tombstone: wire
            .optional_record(Leaf::ImportedKeyTombstone.maximum_bytes())?
            .map(ImportedKeyTombstoneV1::from_canonical_cbor)
            .transpose()?,
        event_evidence: read_event_evidence(wire)?,
        timeline_import: ForkTimelineImportV1::from_canonical_cbor(
            wire.record(Leaf::TimelineImport.maximum_bytes())?,
        )?,
        classifier: read_classifier(wire)?,
        append_operations: wire.records(
            MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1,
            Leaf::AppendOperation.maximum_bytes(),
        )?,
    })
}

fn read_event_evidence(wire: &mut Reader<'_>) -> Result<Vec<ForkEventEvidenceV1>, Error> {
    let count = wire.bounded_len(MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1)?;
    (0..count)
        .map(|_| ForkEventEvidenceV1::read(wire))
        .collect()
}

fn read_classifier(
    wire: &mut Reader<'_>,
) -> Result<Option<ForkAttributionClassifierRecordsV1>, Error> {
    use ForkAttributionClosureLeafTypeV1 as Leaf;
    let source = wire.optional_record(Leaf::ClassifierSource.maximum_bytes())?;
    let table = wire.optional_record(Leaf::ClassifierTable.maximum_bytes())?;
    let registration = wire.optional_record(Leaf::ClassifierRegistration.maximum_bytes())?;
    match (source, table, registration) {
        (Some(source), Some(table), Some(registration)) => {
            Ok(Some(ForkAttributionClassifierRecordsV1 {
                source: source.to_vec(),
                table: table.to_vec(),
                registration: registration.to_vec(),
            }))
        }
        (None, None, None) => Ok(None),
        _ => Err(Error::FieldMismatch),
    }
}

fn validate_counts(input: &ForkAttributionAuthorityEnvelopeInputV1) -> Result<(), Error> {
    let payload_bytes = input
        .event_evidence
        .iter()
        .map(|evidence| evidence.payload().len())
        .sum::<usize>();
    if input.import_operation_id == Hash::zero()
        || input.issuer_policy_digest == Hash::zero()
        || input.records.event_origins.len() > MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1
        || input.records.intervention_admissions.len()
            > MAX_FORK_ATTRIBUTION_AUTHORITY_INTERVENTIONS_V1
        || input.event_evidence.len() > MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1
        || input.append_operations.len() > MAX_FORK_ATTRIBUTION_AUTHORITY_EVENTS_V1
        || payload_bytes > MAX_FORK_ATTRIBUTION_AUTHORITY_PAYLOAD_BYTES_V1
    {
        return Err(Error::FieldOutOfBounds);
    }
    Ok(())
}

fn validate_structure(input: &ForkAttributionAuthorityEnvelopeInputV1) -> Result<(), Error> {
    let events = input.event_evidence.len();
    let unclassified_records = input.classifier.is_none()
        && (events != 0 || !input.records.intervention_admissions.is_empty());
    if input.records.event_origins.len() != events
        || input.append_operations.len() != events
        || unclassified_records
    {
        return Err(Error::FieldMismatch);
    }
    input
        .timeline_import
        .validate_segment(&input.event_evidence)
        .and_then(|()| {
            input
                .key_record
                .validate_tombstone(input.key_tombstone.as_ref())
        })
}

fn leaf_digest(kind: ForkAttributionClosureLeafTypeV1, record: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEAF_DOMAIN);
    hasher.update(&[kind.code()]);
    hasher.update(&(record.len() as u64).to_be_bytes());
    hasher.update(record);
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

struct ClosureWriter {
    out: Vec<u8>,
    root: blake3::Hasher,
    bounded: Result<(), Error>,
}

impl ClosureWriter {
    fn new() -> Self {
        let mut root = blake3::Hasher::new();
        root.update(ROOT_DOMAIN);
        Self {
            out: Vec::new(),
            root,
            bounded: Ok(()),
        }
    }

    fn header(
        &mut self,
        input: &ForkAttributionAuthorityEnvelopeInputV1,
        issuer: &[u8],
        authority_origin_digest: Hash,
    ) -> usize {
        let out = &mut self.out;
        array(out, UNSIGNED_FIELDS);
        text(out, "FAE1");
        uint(out, 1);
        hash(out, input.import_operation_id);
        bytes(out, issuer);
        hash(out, input.issuer_policy_digest);
        let root_at = out.len() + DIGEST_HEAD_BYTES;
        hash(out, Hash::zero());
        hash(out, authority_origin_digest);
        root_at
    }

    fn closure(&mut self, input: &ForkAttributionAuthorityEnvelopeInputV1) {
        use ForkAttributionClosureLeafTypeV1 as Leaf;
        let records = &input.records;
        let classifier = input.classifier.as_ref();
        self.record(
            Leaf::PrincipalOwnerBinding,
            &records.principal_owner_binding,
        );
        self.record(Leaf::ForkAdmission, &records.fork_admission);
        self.records(Leaf::EventOrigin, &records.event_origins);
        self.records(
            Leaf::InterventionAdmission,
            &records.intervention_admissions,
        );
        self.record(Leaf::PublicationOperation, &records.publication_operation);
        self.record(Leaf::PublicationBinding, &records.publication_binding);
        self.record(Leaf::PublicationArtifact, &records.publication_artifact);
        self.record(
            Leaf::ImportedKeyRecord,
            &input.key_record.to_canonical_cbor(),
        );
        self.optional(
            Leaf::ImportedKeyTombstone,
            input
                .key_tombstone
                .as_ref()
                .map(ImportedKeyTombstoneV1::to_canonical_cbor)
                .as_deref(),
        );
        self.evidence(&input.event_evidence);
        self.record(
            Leaf::TimelineImport,
            &input.timeline_import.to_canonical_cbor(),
        );
        self.optional(
            Leaf::ClassifierSource,
            classifier.map(|records| records.source.as_slice()),
        );
        self.optional(
            Leaf::ClassifierTable,
            classifier.map(|records| records.table.as_slice()),
        );
        self.optional(
            Leaf::ClassifierRegistration,
            classifier.map(|records| records.registration.as_slice()),
        );
        self.records(Leaf::AppendOperation, &input.append_operations);
    }

    fn push_leaf(&mut self, kind: ForkAttributionClosureLeafTypeV1, record: &[u8]) {
        self.root.update(leaf_digest(kind, record).as_bytes());
    }

    fn push_count(&mut self, count: usize) {
        array(&mut self.out, count as u64);
        // Validated counts are at most 10,000, so they always fit `u32`.
        self.root
            .update(&u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes());
    }

    fn record(&mut self, kind: ForkAttributionClosureLeafTypeV1, record: &[u8]) {
        bytes(&mut self.out, record);
        self.bounded = self.bounded.and_then(|()| kind.check_present(record));
        self.push_leaf(kind, record);
    }

    fn optional(&mut self, kind: ForkAttributionClosureLeafTypeV1, record: Option<&[u8]>) {
        if let Some(record) = record {
            self.record(kind, record);
        } else {
            self.out.push(authority_wire::NULL);
            self.push_leaf(kind, &[]);
        }
    }

    fn records(&mut self, kind: ForkAttributionClosureLeafTypeV1, records: &[Vec<u8>]) {
        self.push_count(records.len());
        for record in records {
            self.record(kind, record);
        }
    }

    fn evidence(&mut self, events: &[ForkEventEvidenceV1]) {
        self.push_count(events.len());
        for event in events {
            let start = self.out.len();
            event.encode(&mut self.out);
            let leaf = leaf_digest(
                ForkAttributionClosureLeafTypeV1::EventEvidence,
                &self.out[start..],
            );
            self.root.update(leaf.as_bytes());
        }
    }

    fn finish(mut self, root_at: usize) -> Result<(Vec<u8>, Hash), Error> {
        let closure_root = Hash::from_bytes(*self.root.finalize().as_bytes());
        self.out[root_at..root_at + 32].copy_from_slice(closure_root.as_bytes());
        self.bounded.map(|()| (self.out, closure_root))
    }
}
