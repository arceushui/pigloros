use super::codec::{
    bounded_array, decode_document, digest32, key_id, require_canonical_order, signed, uint,
    verify_digest, verify_signature,
};
use super::{SandboxProviderProtocolError, SandboxTrustRole, SandboxTrustSnapshot};

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SandboxTrustError {
    #[error(transparent)]
    Protocol(#[from] SandboxProviderProtocolError),
    #[error("sandbox signer is not trusted")]
    UnknownKey,
    #[error("sandbox signer has the wrong trust role")]
    WrongRole,
    #[error("sandbox trust role has more than one key")]
    AmbiguousRole,
    #[error("sandbox signing key is revoked")]
    Revoked,
    #[error("sandbox authority snapshots do not agree")]
    AuthorityMismatch,
    #[error("sandbox revocation epoch is not the immediate successor")]
    EpochDiscontinuity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxRevocationSnapshot {
    trust_digest: [u8; 32],
    revocation_epoch: u64,
    revoked_keys: Vec<String>,
    revoked_providers: Vec<[u8; 32]>,
    revoked_images: Vec<[u8; 32]>,
    snapshot_digest: [u8; 32],
}

impl SandboxRevocationSnapshot {
    /// # Errors
    /// Rejects invalid encoding, signatures, registry binding or signer role.
    pub fn authenticate(
        bytes: &[u8],
        trust: &SandboxTrustSnapshot,
    ) -> Result<Self, SandboxTrustError> {
        let document = decode_document(bytes)?;
        let (fields, snapshot_digest, signature) = signed::<8>(&document, "RVS1")?;
        let trust_digest = digest32(&fields[2])?;
        let revocation_epoch = uint(&fields[3])?;
        let keys = bounded_array(&fields[4], 0)?;
        let providers = bounded_array(&fields[5], 0)?;
        let images = bounded_array(&fields[6], 0)?;
        let signer = key_id(&fields[7])?;
        let revoked_keys = keys.iter().map(key_id).collect::<Result<Vec<_>, _>>()?;
        let revoked_providers = providers
            .iter()
            .map(digest32)
            .collect::<Result<Vec<_>, _>>()?;
        let revoked_images = images.iter().map(digest32).collect::<Result<Vec<_>, _>>()?;
        require_canonical_order(keys)?;
        require_canonical_order(providers)?;
        require_canonical_order(images)?;
        verify_digest("RVS1", fields, snapshot_digest)?;
        let key = trust.key_for_role(&signer, SandboxTrustRole::AdministratorPolicy)?;
        verify_signature("RVS1", &snapshot_digest, &signature, &key)?;
        if trust_digest != trust.snapshot_digest() {
            return Err(SandboxTrustError::AuthorityMismatch);
        }
        Ok(Self {
            trust_digest,
            revocation_epoch,
            revoked_keys,
            revoked_providers,
            revoked_images,
            snapshot_digest,
        })
    }

    /// # Errors
    /// Rejects a foreign registry, revoked key, absent key or incorrect role.
    pub fn active_key(
        &self,
        trust: &SandboxTrustSnapshot,
        id: &str,
        role: SandboxTrustRole,
    ) -> Result<ed25519_dalek::VerifyingKey, SandboxTrustError> {
        if self.trust_digest != trust.snapshot_digest() {
            return Err(SandboxTrustError::AuthorityMismatch);
        }
        if self.revoked_keys.iter().any(|revoked| revoked == id) {
            return Err(SandboxTrustError::Revoked);
        }
        trust.key_for_role(id, role)
    }

    /// # Errors
    /// Rejects a foreign registry, no or more than one deployment-operator
    /// record, a revoked record, or key bytes that are not an Ed25519
    /// verifying key.
    pub fn deployment_operator_key(
        &self,
        trust: &SandboxTrustSnapshot,
    ) -> Result<ed25519_dalek::VerifyingKey, SandboxTrustError> {
        if self.trust_digest != trust.snapshot_digest() {
            return Err(SandboxTrustError::AuthorityMismatch);
        }
        let mut operators = trust
            .keys()
            .iter()
            .filter(|key| key.role == SandboxTrustRole::DeploymentOperator);
        match (operators.next(), operators.next()) {
            (None, _) => Err(SandboxTrustError::UnknownKey),
            (Some(_), Some(_)) => Err(SandboxTrustError::AmbiguousRole),
            (Some(key), None) if self.revoked_keys.contains(&key.key_id) => {
                Err(SandboxTrustError::Revoked)
            }
            (Some(key), None) => ed25519_dalek::VerifyingKey::from_bytes(&key.public_key)
                .map_err(|_| SandboxProviderProtocolError::SignatureInvalid.into()),
        }
    }

    /// # Errors
    /// Rejects a different registry, skipped epoch, replay or epoch overflow.
    pub fn validate_immediate_epoch_for_same_registry(
        &self,
        next: &Self,
    ) -> Result<(), SandboxTrustError> {
        if self.trust_digest != next.trust_digest {
            return Err(SandboxTrustError::AuthorityMismatch);
        }
        if self.revocation_epoch.checked_add(1) != Some(next.revocation_epoch) {
            return Err(SandboxTrustError::EpochDiscontinuity);
        }
        Ok(())
    }

    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    #[must_use]
    pub const fn snapshot_digest(&self) -> [u8; 32] {
        self.snapshot_digest
    }

    #[must_use]
    pub fn provider_revoked(&self, digest: &[u8; 32]) -> bool {
        self.revoked_providers.binary_search(digest).is_ok()
    }

    #[must_use]
    pub fn image_revoked(&self, digest: &[u8; 32]) -> bool {
        self.revoked_images.binary_search(digest).is_ok()
    }
}
