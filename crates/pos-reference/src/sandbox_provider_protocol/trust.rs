use ciborium::value::Value;
use ed25519_dalek::VerifyingKey;

use super::codec::{
    array, bounded_array, decode_document, fixed_bytes, kernel_key_description, key_id,
    require_canonical_order, signed, uint, verify_digest, verify_signature,
};
use super::SandboxProviderProtocolError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SandboxTrustRole {
    OfflineTrustRoot,
    AdministratorPolicy,
    ProviderRelease,
    ProviderRuntimeAttestation,
    IndependentConformanceReviewer,
    ImageProject,
    DeploymentOperator,
}

impl SandboxTrustRole {
    const BY_CODE: [Self; 7] = [
        Self::OfflineTrustRoot,
        Self::AdministratorPolicy,
        Self::ProviderRelease,
        Self::ProviderRuntimeAttestation,
        Self::IndependentConformanceReviewer,
        Self::ImageProject,
        Self::DeploymentOperator,
    ];

    fn decode(value: &Value) -> Result<Self, SandboxProviderProtocolError> {
        uint(value).and_then(|code| {
            usize::try_from(code)
                .ok()
                .and_then(|index| Self::BY_CODE.get(index).copied())
                .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxTrustKey {
    pub key_id: String,
    pub role: SandboxTrustRole,
    pub public_key: [u8; 32],
    pub epoch: u64,
}

impl SandboxTrustKey {
    fn decode(value: &Value) -> Result<Self, SandboxProviderProtocolError> {
        let fields = array::<4>(value)?;
        Ok(Self {
            key_id: key_id(&fields[0])?,
            role: SandboxTrustRole::decode(&fields[1])?,
            public_key: fixed_bytes(&fields[2])?,
            epoch: uint(&fields[3])?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxTrustCertificate {
    pub fingerprint: [u8; 32],
    pub key_description: String,
    pub epoch: u64,
}

impl SandboxTrustCertificate {
    fn decode(value: &Value) -> Result<Self, SandboxProviderProtocolError> {
        let fields = array::<3>(value)?;
        Ok(Self {
            fingerprint: fixed_bytes(&fields[0])?,
            key_description: kernel_key_description(&fields[1])?,
            epoch: uint(&fields[2])?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxTrustSnapshot {
    trust_epoch: u64,
    keys: Vec<SandboxTrustKey>,
    certificates: Vec<SandboxTrustCertificate>,
    snapshot_digest: [u8; 32],
}

impl SandboxTrustSnapshot {
    /// # Errors
    /// Rejects malformed records, ambiguous identities, incorrect digests,
    /// a different named root, or an invalid signature.
    pub fn authenticate(
        bytes: &[u8],
        root_key_id: &str,
        root_key: &VerifyingKey,
    ) -> Result<Self, SandboxProviderProtocolError> {
        let document = decode_document(bytes)?;
        let (fields, snapshot_digest, signature) = signed::<6>(&document, "TRS1")?;
        let trust_epoch = uint(&fields[2])?;
        let key_values = bounded_array(&fields[3], 0)?;
        let certificate_values = bounded_array(&fields[4], 0)?;
        let signer = key_id(&fields[5])?;
        let keys = key_values
            .iter()
            .map(SandboxTrustKey::decode)
            .collect::<Result<Vec<_>, _>>()?;
        let certificates = certificate_values
            .iter()
            .map(SandboxTrustCertificate::decode)
            .collect::<Result<Vec<_>, _>>()?;
        require_canonical_order(key_values)?;
        require_canonical_order(certificate_values)?;
        reject_duplicate_identities(&keys, &certificates)?;
        verify_digest("TRS1", fields, snapshot_digest)?;
        if signer != root_key_id {
            return Err(SandboxProviderProtocolError::SignatureInvalid);
        }
        verify_signature("TRS1", &snapshot_digest, &signature, root_key)?;
        Ok(Self {
            trust_epoch,
            keys,
            certificates,
            snapshot_digest,
        })
    }

    #[must_use]
    pub const fn trust_epoch(&self) -> u64 {
        self.trust_epoch
    }

    #[must_use]
    pub const fn snapshot_digest(&self) -> [u8; 32] {
        self.snapshot_digest
    }

    #[must_use]
    pub fn keys(&self) -> &[SandboxTrustKey] {
        &self.keys
    }

    #[must_use]
    pub fn certificates(&self) -> &[SandboxTrustCertificate] {
        &self.certificates
    }

    pub(super) fn key_for_role(
        &self,
        id: &str,
        role: SandboxTrustRole,
    ) -> Result<VerifyingKey, super::SandboxTrustError> {
        let key = self
            .keys
            .iter()
            .find(|key| key.key_id == id)
            .ok_or(super::SandboxTrustError::UnknownKey)?;
        if key.role != role {
            return Err(super::SandboxTrustError::WrongRole);
        }
        VerifyingKey::from_bytes(&key.public_key)
            .map_err(|_| SandboxProviderProtocolError::SignatureInvalid.into())
    }
}

fn reject_duplicate_identities(
    keys: &[SandboxTrustKey],
    certificates: &[SandboxTrustCertificate],
) -> Result<(), SandboxProviderProtocolError> {
    let mut key_ids = std::collections::BTreeSet::new();
    let mut fingerprints = std::collections::BTreeSet::new();
    if keys.iter().any(|key| !key_ids.insert(&key.key_id))
        || certificates
            .iter()
            .any(|certificate| !fingerprints.insert(certificate.fingerprint))
    {
        return Err(SandboxProviderProtocolError::NonCanonicalOrder);
    }
    Ok(())
}
