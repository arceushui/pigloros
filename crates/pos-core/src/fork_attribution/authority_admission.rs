use crate::crypto::{CanonicalEmit, CanonicalSink};

use super::{
    array,
    authority_envelope::ForkAttributionAuthorityEnvelopeV1,
    authority_issuer::{ForkAttributionIssuerV1, MAX_FORK_ATTRIBUTION_ISSUER_BYTES_V1},
    canonical, domain_digest, hash, text, timeline, uint, ForkAttributionCodecErrorV1 as Error,
    Reader, ADMISSION_DOMAIN,
};
use crate::{Hash, TimelineId};

pub const MAX_IMPORTED_FORK_ATTRIBUTION_ADMISSION_BYTES_V1: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedForkAttributionAdmissionInputV1 {
    pub import_operation_id: Hash,
    pub authority_origin_digest: Hash,
    pub full_envelope_digest: Hash,
    pub issuer: ForkAttributionIssuerV1,
    pub issuer_policy_digest: Hash,
    pub issuer_policy_generation: u64,
    pub child_timeline_id: TimelineId,
    pub final_logical_head: u64,
    pub closure_root: Hash,
    pub fork_admission_digest: Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedForkAttributionAdmissionV1(ImportedForkAttributionAdmissionInputV1);

impl ImportedForkAttributionAdmissionV1 {
    /// # Errors
    /// Returns `FieldOutOfBounds` for any zero digest or a zero policy generation.
    pub fn new(input: ImportedForkAttributionAdmissionInputV1) -> Result<Self, Error> {
        let digests = [
            input.import_operation_id,
            input.authority_origin_digest,
            input.full_envelope_digest,
            input.issuer_policy_digest,
            input.closure_root,
            input.fork_admission_digest,
        ];
        if digests.contains(&Hash::zero()) || input.issuer_policy_generation == 0 {
            return Err(Error::FieldOutOfBounds);
        }
        Ok(Self(input))
    }

    /// # Errors
    /// Returns `FieldOutOfBounds` for a zero policy generation.
    pub fn from_envelope(
        envelope: &ForkAttributionAuthorityEnvelopeV1,
        issuer_policy_generation: u64,
    ) -> Result<Self, Error> {
        let unsigned = envelope.unsigned();
        let input = unsigned.input();
        let fork = &input.timeline_import;
        Self::new(ImportedForkAttributionAdmissionInputV1 {
            import_operation_id: input.import_operation_id,
            authority_origin_digest: unsigned.authority_origin_digest(),
            full_envelope_digest: envelope.full_envelope_digest(),
            issuer: input.issuer.clone(),
            issuer_policy_digest: input.issuer_policy_digest,
            issuer_policy_generation,
            child_timeline_id: fork.input().child_timeline_id,
            final_logical_head: fork.final_logical_head(),
            closure_root: unsigned.closure_root(),
            fork_admission_digest: domain_digest(ADMISSION_DOMAIN, &input.records.fork_admission),
        })
    }

    #[must_use]
    pub const fn input(&self) -> &ImportedForkAttributionAdmissionInputV1 {
        &self.0
    }

    #[must_use]
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(448);
        self.emit(&mut out);
        out
    }

    /// # Errors
    /// Returns `LengthOverflow` if checked arithmetic cannot fit the target's `usize`.
    pub fn canonical_cbor_len(&self) -> Result<usize, crate::CanonicalLengthErrorV1> {
        crate::crypto::measure(self)
    }

    /// # Errors
    /// Rejects malformed, out-of-bounds, unsupported-version, or noncanonical bytes.
    pub fn from_canonical_cbor(bytes_in: &[u8]) -> Result<Self, Error> {
        let mut wire = Reader::new(bytes_in, MAX_IMPORTED_FORK_ATTRIBUTION_ADMISSION_BYTES_V1)?;
        wire.array(12)?;
        wire.magic("IFA1")?;
        wire.version()?;
        let record = Self::new(ImportedForkAttributionAdmissionInputV1 {
            import_operation_id: wire.hash()?,
            authority_origin_digest: wire.hash()?,
            full_envelope_digest: wire.hash()?,
            issuer: ForkAttributionIssuerV1::from_canonical_cbor(
                wire.record(MAX_FORK_ATTRIBUTION_ISSUER_BYTES_V1)?,
            )?,
            issuer_policy_digest: wire.hash()?,
            issuer_policy_generation: wire.uint()?,
            child_timeline_id: wire.timeline()?,
            final_logical_head: wire.uint()?,
            closure_root: wire.hash()?,
            fork_admission_digest: wire.hash()?,
        })?;
        wire.finish()?;
        canonical(bytes_in, &record.to_canonical_cbor())?;
        Ok(record)
    }
}

impl CanonicalEmit for ImportedForkAttributionAdmissionV1 {
    fn emit(&self, out: &mut impl CanonicalSink) {
        let value = &self.0;
        array(out, 12);
        text(out, "IFA1");
        uint(out, 1);
        hash(out, value.import_operation_id);
        hash(out, value.authority_origin_digest);
        hash(out, value.full_envelope_digest);
        out.nested_byte_string(&value.issuer);
        hash(out, value.issuer_policy_digest);
        uint(out, value.issuer_policy_generation);
        timeline(out, value.child_timeline_id);
        uint(out, value.final_logical_head);
        hash(out, value.closure_root);
        hash(out, value.fork_admission_digest);
    }
}
