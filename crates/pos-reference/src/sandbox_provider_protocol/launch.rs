use std::io::{self, Read};

use ciborium::value::Value;

use super::codec::{
    array, bytes_value, decode_document, decode_text_list, digest32, encode, fixed_bytes, id16,
    key_id, normalized_absolute_path, record_digest, require_signature, self_digested, signed,
    text_value, uint, uint_value, valid_key_id, verify_digest, verify_signature,
};
use super::{Rls1, SandboxExecutionMode, SandboxProviderProtocolError, SelfDigested, Verified};

const MAX_LAUNCH_PARAMETER_BYTES: usize = 64 * 1024;
const MAX_ARGUMENTS: usize = 256;
const MAX_ARGUMENT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdIdentity {
    pub mount_id: u64,
    pub inode: u64,
}

impl FdIdentity {
    pub(super) fn decode(value: &Value) -> Result<Self, SandboxProviderProtocolError> {
        let pair = array::<2>(value)?;
        Ok(Self {
            mount_id: uint(&pair[0])?,
            inode: uint(&pair[1])?,
        })
    }

    pub(super) fn value(self) -> Value {
        Value::Array(vec![uint_value(self.mount_id), uint_value(self.inode)])
    }

    pub(super) const fn valid(self) -> bool {
        self.inode != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdRole {
    HostService,
    Release,
}

impl FdRole {
    const fn code(self) -> u64 {
        match self {
            Self::HostService => 0,
            Self::Release => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdLayoutEntry {
    pub fd_number: u64,
    pub role: FdRole,
}

/// # Errors
/// Rejects a layout whose entries are not unique and in ascending descriptor
/// order.
pub fn fdl1_digest(
    mode: SandboxExecutionMode,
    entries: &[FdLayoutEntry],
) -> Result<[u8; 32], SandboxProviderProtocolError> {
    if !entries
        .windows(2)
        .all(|pair| pair[0].fd_number < pair[1].fd_number)
    {
        return Err(SandboxProviderProtocolError::FieldOutOfBounds);
    }
    record_digest(
        "FDL1",
        &Value::Array(vec![
            text_value("FDL1"),
            uint_value(1),
            uint_value(mode.code()),
            Value::Array(
                entries
                    .iter()
                    .map(|entry| {
                        Value::Array(vec![
                            uint_value(entry.fd_number),
                            uint_value(entry.role.code()),
                        ])
                    })
                    .collect(),
            ),
        ]),
    )
}

/// # Errors
/// Returns the reader's I/O error.
pub fn blake3_digest_of(reader: impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(reader)?;
    Ok(*hasher.finalize().as_bytes())
}

fn nonzero(digests: &[[u8; 32]]) -> bool {
    digests.iter().all(|digest| digest != &[0; 32])
}

fn finish_self_digested(
    magic: &str,
    unsigned: &[Value],
) -> Result<([u8; 32], Vec<u8>), SandboxProviderProtocolError> {
    let unsigned = Value::Array(unsigned.to_vec());
    record_digest(magic, &unsigned).and_then(|digest| {
        encode(&Value::Array(vec![unsigned, bytes_value(&digest)])).map(|bytes| (digest, bytes))
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchParameters {
    pub attempt_id: [u8; 16],
    pub nonce: [u8; 32],
    pub sim1_digest: [u8; 32],
    pub adapter_path: String,
    pub arguments: Vec<String>,
    pub expected_fdl1_digest: [u8; 32],
    pub provider_identity: FdIdentity,
    pub digest: [u8; 32],
}

impl LaunchParameters {
    /// # Errors
    /// Rejects zero identities, a non-normalized path, an unrepresentable
    /// argument, or a record larger than 64 KiB.
    pub fn new(
        attempt_id: [u8; 16],
        nonce: [u8; 32],
        sim1_digest: [u8; 32],
        adapter_path: String,
        arguments: Vec<String>,
        expected_fdl1_digest: [u8; 32],
        provider_identity: FdIdentity,
    ) -> Result<Self, SandboxProviderProtocolError> {
        let mut record = Self {
            attempt_id,
            nonce,
            sim1_digest,
            adapter_path,
            arguments,
            expected_fdl1_digest,
            provider_identity,
            digest: [0; 32],
        };
        record.validate_fields()?;
        finish_self_digested("LPV1", &record.unsigned_value()).and_then(|(digest, bytes)| {
            if bytes.len() > MAX_LAUNCH_PARAMETER_BYTES {
                Err(SandboxProviderProtocolError::FieldOutOfBounds)
            } else {
                record.digest = digest;
                Ok(record)
            }
        })
    }

    /// # Errors
    /// Returns an encoding error if the record cannot be serialized.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, SandboxProviderProtocolError> {
        finish_self_digested("LPV1", &self.unsigned_value()).map(|(_, bytes)| bytes)
    }

    /// # Errors
    /// Returns a closed protocol error for malformed or inconsistent input.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, SandboxProviderProtocolError> {
        if bytes.len() > MAX_LAUNCH_PARAMETER_BYTES {
            return Err(SandboxProviderProtocolError::FieldOutOfBounds);
        }
        let document = decode_document(bytes)?;
        let (fields, digest) = self_digested::<9>(&document, "LPV1")?;
        let record = Self::from_fields(fields, digest)?;
        record.validate_fields()?;
        verify_digest("LPV1", fields, digest).map(|()| record)
    }

    fn from_fields(
        fields: &[Value; 9],
        digest: [u8; 32],
    ) -> Result<Self, SandboxProviderProtocolError> {
        Ok(Self {
            attempt_id: id16(&fields[2])?,
            nonce: fixed_bytes(&fields[3])?,
            sim1_digest: digest32(&fields[4])?,
            adapter_path: super::codec::text(&fields[5])?.to_owned(),
            arguments: decode_text_list(&fields[6])?,
            expected_fdl1_digest: digest32(&fields[7])?,
            provider_identity: FdIdentity::decode(&fields[8])?,
            digest,
        })
    }

    fn validate_fields(&self) -> Result<(), SandboxProviderProtocolError> {
        if self.attempt_id == [0; 16]
            || !nonzero(&[self.nonce, self.sim1_digest, self.expected_fdl1_digest])
            || !normalized_absolute_path(&self.adapter_path)
            || !self.arguments_valid()
            || !self.provider_identity_valid()
        {
            Err(SandboxProviderProtocolError::FieldOutOfBounds)
        } else {
            Ok(())
        }
    }

    fn arguments_valid(&self) -> bool {
        self.arguments.len() <= MAX_ARGUMENTS
            && self.arguments.iter().all(|argument| {
                !argument.is_empty()
                    && argument.len() <= MAX_ARGUMENT_BYTES
                    && !argument.contains('\0')
            })
    }

    const fn provider_identity_valid(&self) -> bool {
        self.provider_identity.valid() && self.provider_identity.mount_id != 0
    }

    fn unsigned_value(&self) -> [Value; 9] {
        [
            text_value("LPV1"),
            uint_value(1),
            bytes_value(&self.attempt_id),
            bytes_value(&self.nonce),
            bytes_value(&self.sim1_digest),
            text_value(&self.adapter_path),
            Value::Array(self.arguments.iter().map(|a| text_value(a)).collect()),
            bytes_value(&self.expected_fdl1_digest),
            self.provider_identity.value(),
        ]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LauncherReadyFields {
    pub attempt_id: [u8; 16],
    pub nonce: [u8; 32],
    pub launch_instance_id: [u8; 16],
    pub launcher_digest: [u8; 32],
    pub launcher_identity: FdIdentity,
    pub sim1_digest: [u8; 32],
    pub adapter_digest: [u8; 32],
    pub adapter_identity: FdIdentity,
    pub launch_parameter_digest: [u8; 32],
    pub expected_fdl1_digest: [u8; 32],
    pub observed_fdl1_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LauncherReady {
    pub fields: LauncherReadyFields,
    pub digest: [u8; 32],
}

impl LauncherReady {
    /// # Errors
    /// Rejects zero identities, digests or inodes.
    pub fn new(fields: LauncherReadyFields) -> Result<Self, SandboxProviderProtocolError> {
        validate_ready_fields(&fields)?;
        finish_self_digested("RDY1", &ready_unsigned_value(&fields))
            .map(|(digest, _)| Self { fields, digest })
    }

    /// # Errors
    /// Returns an encoding error if the record cannot be serialized.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, SandboxProviderProtocolError> {
        finish_self_digested("RDY1", &ready_unsigned_value(&self.fields)).map(|(_, bytes)| bytes)
    }

    /// # Errors
    /// Returns a closed protocol error for malformed or inconsistent input.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, SandboxProviderProtocolError> {
        let document = decode_document(bytes)?;
        let (values, digest) = self_digested::<13>(&document, "RDY1")?;
        let fields = LauncherReadyFields {
            attempt_id: id16(&values[2])?,
            nonce: fixed_bytes(&values[3])?,
            launch_instance_id: id16(&values[4])?,
            launcher_digest: digest32(&values[5])?,
            launcher_identity: FdIdentity::decode(&values[6])?,
            sim1_digest: digest32(&values[7])?,
            adapter_digest: digest32(&values[8])?,
            adapter_identity: FdIdentity::decode(&values[9])?,
            launch_parameter_digest: digest32(&values[10])?,
            expected_fdl1_digest: digest32(&values[11])?,
            observed_fdl1_digest: digest32(&values[12])?,
        };
        validate_ready_fields(&fields)?;
        verify_digest("RDY1", values, digest).map(|()| Self { fields, digest })
    }
}

fn validate_ready_fields(fields: &LauncherReadyFields) -> Result<(), SandboxProviderProtocolError> {
    if fields.attempt_id == [0; 16]
        || fields.launch_instance_id == [0; 16]
        || !fields.launcher_identity.valid()
        || !fields.adapter_identity.valid()
        || !nonzero(&[
            fields.nonce,
            fields.launcher_digest,
            fields.sim1_digest,
            fields.adapter_digest,
            fields.launch_parameter_digest,
            fields.expected_fdl1_digest,
            fields.observed_fdl1_digest,
        ])
    {
        Err(SandboxProviderProtocolError::FieldOutOfBounds)
    } else {
        Ok(())
    }
}

fn ready_unsigned_value(fields: &LauncherReadyFields) -> [Value; 13] {
    [
        text_value("RDY1"),
        uint_value(1),
        bytes_value(&fields.attempt_id),
        bytes_value(&fields.nonce),
        bytes_value(&fields.launch_instance_id),
        bytes_value(&fields.launcher_digest),
        fields.launcher_identity.value(),
        bytes_value(&fields.sim1_digest),
        bytes_value(&fields.adapter_digest),
        fields.adapter_identity.value(),
        bytes_value(&fields.launch_parameter_digest),
        bytes_value(&fields.expected_fdl1_digest),
        bytes_value(&fields.observed_fdl1_digest),
    ]
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionReleaseFields {
    pub attempt_id: [u8; 16],
    pub nonce: [u8; 32],
    pub ready1_digest: [u8; 32],
    pub trs1_digest: [u8; 32],
    pub rvs1_digest: [u8; 32],
    pub apt1_digest: [u8; 32],
    pub trust_epoch: u64,
    pub revocation_epoch: u64,
    pub policy_epoch: u64,
    pub expected_readback_digest: [u8; 32],
    pub observed_readback_digest: [u8; 32],
    pub deadline_monotonic_ns: u64,
    pub runtime_attestation_key_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionRelease {
    fields: ExecutionReleaseFields,
    digest: [u8; 32],
    signature: [u8; 64],
}

impl ExecutionRelease {
    #[must_use]
    pub const fn fields(&self) -> &ExecutionReleaseFields {
        &self.fields
    }

    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// # Errors
    /// Rejects zero identities, digests, deadline or an invalid key ID.
    pub fn self_digested(
        fields: ExecutionReleaseFields,
    ) -> Result<SelfDigested<Rls1>, SandboxProviderProtocolError> {
        validate_release_fields(&fields)
            .and_then(|()| finish_self_digested("RLS1", &release_unsigned_value(&fields)))
            .map(|(digest, _)| SelfDigested::sealed(fields, digest))
    }

    /// # Errors
    /// `SignatureInvalid` when the signature verified under another key.
    pub fn new(
        verified: Verified<Rls1>,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<Self, SandboxProviderProtocolError> {
        if verified.key() == key {
            let (fields, digest, signature) = verified.into_parts();
            Ok(Self {
                fields,
                digest,
                signature,
            })
        } else {
            Err(SandboxProviderProtocolError::SignatureInvalid)
        }
    }

    /// # Errors
    /// Returns an encoding error if the record cannot be serialized.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, SandboxProviderProtocolError> {
        encode(&Value::Array(vec![
            Value::Array(release_unsigned_value(&self.fields).to_vec()),
            bytes_value(&self.digest),
            bytes_value(&self.signature),
        ]))
    }

    /// Decoding does not verify the signature; call [`Self::verify_signature`]
    /// with the authorized runtime-attestation key.
    ///
    /// # Errors
    /// Returns a closed protocol error for malformed or inconsistent input.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, SandboxProviderProtocolError> {
        let document = decode_document(bytes)?;
        let (fields, digest, signature) = signed::<15>(&document, "RLS1")?;
        let body = ExecutionReleaseFields {
            attempt_id: id16(&fields[2])?,
            nonce: fixed_bytes(&fields[3])?,
            ready1_digest: digest32(&fields[4])?,
            trs1_digest: digest32(&fields[5])?,
            rvs1_digest: digest32(&fields[6])?,
            apt1_digest: digest32(&fields[7])?,
            trust_epoch: uint(&fields[8])?,
            revocation_epoch: uint(&fields[9])?,
            policy_epoch: uint(&fields[10])?,
            expected_readback_digest: digest32(&fields[11])?,
            observed_readback_digest: digest32(&fields[12])?,
            deadline_monotonic_ns: uint(&fields[13])?,
            runtime_attestation_key_id: key_id(&fields[14])?,
        };
        validate_release_fields(&body)?;
        require_signature(&signature)?;
        verify_digest("RLS1", fields, digest)?;
        Ok(Self {
            fields: body,
            digest,
            signature,
        })
    }

    /// # Errors
    /// Returns `SignatureInvalid` when verification fails.
    pub fn verify_signature(
        &self,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<(), SandboxProviderProtocolError> {
        verify_signature("RLS1", &self.digest, &self.signature, key)
    }
}

fn validate_release_fields(
    fields: &ExecutionReleaseFields,
) -> Result<(), SandboxProviderProtocolError> {
    if fields.attempt_id == [0; 16]
        || fields.deadline_monotonic_ns == 0
        || !valid_key_id(&fields.runtime_attestation_key_id)
        || !nonzero(&[
            fields.nonce,
            fields.ready1_digest,
            fields.trs1_digest,
            fields.rvs1_digest,
            fields.apt1_digest,
            fields.expected_readback_digest,
            fields.observed_readback_digest,
        ])
    {
        Err(SandboxProviderProtocolError::FieldOutOfBounds)
    } else {
        Ok(())
    }
}

fn release_unsigned_value(fields: &ExecutionReleaseFields) -> [Value; 15] {
    [
        text_value("RLS1"),
        uint_value(1),
        bytes_value(&fields.attempt_id),
        bytes_value(&fields.nonce),
        bytes_value(&fields.ready1_digest),
        bytes_value(&fields.trs1_digest),
        bytes_value(&fields.rvs1_digest),
        bytes_value(&fields.apt1_digest),
        uint_value(fields.trust_epoch),
        uint_value(fields.revocation_epoch),
        uint_value(fields.policy_epoch),
        bytes_value(&fields.expected_readback_digest),
        bytes_value(&fields.observed_readback_digest),
        uint_value(fields.deadline_monotonic_ns),
        text_value(&fields.runtime_attestation_key_id),
    ]
}
