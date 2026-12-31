use crate::crypto::{CanonicalEmit, CanonicalSink};

use super::{
    authority_envelope::MAX_IMPORTED_PRINCIPAL_OWNER_BINDING_BYTES_V1, domain_digest,
    ForkAdmissionRecordInputV1, ForkAdmissionRecordV1, ForkAttributionCodecErrorV1 as Error,
    ForkPublicationOperationInputV1, ForkPublicationOperationV1, ADMISSION_DOMAIN,
    MAX_FORK_ADMISSION_RECORD_BYTES_V1, MAX_FORK_PUBLICATION_OPERATION_BYTES_V1,
};

use crate::{
    fork_admission::PRINCIPAL_OWNER_BINDING_DOMAIN, Hash, OwnerIdV1, PrincipalOwnerBindingInputV1,
    PrincipalOwnerBindingV1,
};

const LOCAL_ORIGIN: [u8; 2] = [0x81, 0x01];
const IMPORTED_ORIGIN_HEAD: [u8; 4] = [0x82, 0x02, 0x58, 0x20];
const IMPORTED_ORIGIN_BYTES: usize = IMPORTED_ORIGIN_HEAD.len() + 32;

fn decode_imported<T>(
    bytes_in: &[u8],
    maximum: usize,
    decode_local: fn(&[u8]) -> Result<T, Error>,
) -> Result<(T, Hash), Error> {
    if bytes_in.len() > maximum {
        return Err(Error::FieldOutOfBounds);
    }
    let Some((local, digest)) = local_projection(bytes_in) else {
        let rejection = if decode_local(bytes_in).is_ok() {
            Error::FieldMismatch
        } else {
            Error::InvalidEncoding
        };
        return Err(rejection);
    };
    decode_local(&local).map(|record| (record, digest))
}

fn local_projection(bytes_in: &[u8]) -> Option<(Vec<u8>, Hash)> {
    let (prefix, origin) = bytes_in.split_at(bytes_in.len().saturating_sub(IMPORTED_ORIGIN_BYTES));
    let tail = origin.strip_prefix(&IMPORTED_ORIGIN_HEAD)?;
    let digest = <[u8; 32]>::try_from(tail).ok()?;
    let mut local = prefix.to_vec();
    local.extend_from_slice(&LOCAL_ORIGIN);
    Some((local, Hash::from_bytes(digest)))
}

fn decode_local_binding(bytes_in: &[u8]) -> Result<PrincipalOwnerBindingV1, Error> {
    PrincipalOwnerBindingV1::from_canonical_cbor(bytes_in).map_err(|_| Error::InvalidEncoding)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedPrincipalOwnerBindingV1 {
    binding: PrincipalOwnerBindingV1,
    authority_origin_digest: Hash,
}

impl ImportedPrincipalOwnerBindingV1 {
    #[must_use]
    pub const fn from_local(
        binding: PrincipalOwnerBindingV1,
        authority_origin_digest: Hash,
    ) -> Self {
        Self {
            binding,
            authority_origin_digest,
        }
    }

    /// # Errors
    /// Returns `FieldOutOfBounds` above 241 bytes, `FieldMismatch` for a
    /// valid local code-1 binding, and `InvalidEncoding` for any other
    /// malformed, noncanonical, or zero-identity binding.
    pub fn from_canonical_cbor(bytes_in: &[u8]) -> Result<Self, Error> {
        decode_imported(
            bytes_in,
            MAX_IMPORTED_PRINCIPAL_OWNER_BINDING_BYTES_V1,
            decode_local_binding,
        )
        .map(|(binding, digest)| Self::from_local(binding, digest))
    }

    #[must_use]
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        self.binding
            .canonical_cbor_with_origin(Some(self.authority_origin_digest))
    }

    #[must_use]
    pub fn digest(&self) -> Hash {
        domain_digest(PRINCIPAL_OWNER_BINDING_DOMAIN, &self.to_canonical_cbor())
    }

    #[must_use]
    pub const fn authority_origin_digest(&self) -> Hash {
        self.authority_origin_digest
    }

    #[must_use]
    pub const fn input(&self) -> &PrincipalOwnerBindingInputV1 {
        self.binding.input()
    }

    #[must_use]
    pub(super) const fn owner(&self) -> OwnerIdV1 {
        self.binding.input().owner
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedForkAdmissionRecordV1 {
    record: ForkAdmissionRecordV1,
    authority_origin_digest: Hash,
}

impl ImportedForkAdmissionRecordV1 {
    #[must_use]
    pub const fn from_local(record: ForkAdmissionRecordV1, authority_origin_digest: Hash) -> Self {
        Self {
            record,
            authority_origin_digest,
        }
    }

    /// # Errors
    /// Returns `FieldMismatch` for a valid local code-1 `FAR1`,
    /// `InvalidEncoding` for any other bytes without the code-2 origin, and
    /// otherwise every error of the strict local `FAR1` decoder.
    pub fn from_canonical_cbor(bytes_in: &[u8]) -> Result<Self, Error> {
        decode_imported(
            bytes_in,
            MAX_FORK_ADMISSION_RECORD_BYTES_V1,
            ForkAdmissionRecordV1::from_canonical_cbor,
        )
        .map(|(record, digest)| Self::from_local(record, digest))
    }

    #[must_use]
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.emit(&mut out);
        out
    }

    /// # Errors
    /// Returns `LengthOverflow` if checked arithmetic cannot fit the target's `usize`.
    pub fn canonical_cbor_len(&self) -> Result<usize, crate::CanonicalLengthErrorV1> {
        crate::crypto::measure(self)
    }

    #[must_use]
    pub fn digest(&self) -> Hash {
        domain_digest(ADMISSION_DOMAIN, &self.to_canonical_cbor())
    }

    #[must_use]
    pub const fn authority_origin_digest(&self) -> Hash {
        self.authority_origin_digest
    }

    #[must_use]
    pub const fn fields(&self) -> &ForkAdmissionRecordInputV1 {
        self.record.input()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedForkPublicationOperationV1 {
    operation: ForkPublicationOperationV1,
    authority_origin_digest: Hash,
}

impl ImportedForkPublicationOperationV1 {
    #[must_use]
    pub const fn from_local(
        operation: ForkPublicationOperationV1,
        authority_origin_digest: Hash,
    ) -> Self {
        Self {
            operation,
            authority_origin_digest,
        }
    }

    /// # Errors
    /// Returns `FieldMismatch` for a valid local code-1 `FPO1`,
    /// `InvalidEncoding` for any other bytes without the code-2 origin, and
    /// otherwise every error of the strict local `FPO1` decoder.
    pub fn from_canonical_cbor(bytes_in: &[u8]) -> Result<Self, Error> {
        decode_imported(
            bytes_in,
            MAX_FORK_PUBLICATION_OPERATION_BYTES_V1,
            ForkPublicationOperationV1::from_canonical_cbor,
        )
        .map(|(operation, digest)| Self::from_local(operation, digest))
    }

    #[must_use]
    pub fn to_canonical_cbor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.emit(&mut out);
        out
    }

    /// # Errors
    /// Returns `LengthOverflow` if checked arithmetic cannot fit the target's `usize`.
    pub fn canonical_cbor_len(&self) -> Result<usize, crate::CanonicalLengthErrorV1> {
        crate::crypto::measure(self)
    }

    #[must_use]
    pub const fn authority_origin_digest(&self) -> Hash {
        self.authority_origin_digest
    }

    #[must_use]
    pub const fn fields(&self) -> &ForkPublicationOperationInputV1 {
        self.operation.input()
    }

    #[must_use]
    pub const fn projection(&self) -> &ForkPublicationOperationV1 {
        &self.operation
    }
}

impl CanonicalEmit for ImportedForkAdmissionRecordV1 {
    fn emit(&self, out: &mut impl CanonicalSink) {
        self.record.emit_body(out);
        out.extend_from_slice(&IMPORTED_ORIGIN_HEAD);
        out.extend_from_slice(self.authority_origin_digest.as_bytes());
    }
}

impl CanonicalEmit for ImportedForkPublicationOperationV1 {
    fn emit(&self, out: &mut impl CanonicalSink) {
        self.operation.emit_body(out);
        out.extend_from_slice(&IMPORTED_ORIGIN_HEAD);
        out.extend_from_slice(self.authority_origin_digest.as_bytes());
    }
}
