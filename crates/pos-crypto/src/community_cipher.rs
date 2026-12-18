use aes_gcm_siv::{AeadInOut, Aes256GcmSiv, KeyInit};
use pos_core::Hash;
use thiserror::Error;
use zeroize::Zeroizing;

pub use pos_core::community_lifecycle::MAX_COMMUNITY_ENVELOPE_PLAINTEXT_BYTES_V1;
pub const MAX_COMMUNITY_KEY_ENCRYPTIONS_V1: u32 = 65_536;
const TAG_BYTES: usize = 16;

type Result<T> = std::result::Result<T, CommunityCipherErrorV1>;
type Entropy = fn(&mut [u8]) -> std::result::Result<(), getrandom::Error>;
type SealPrimitive = fn(
    &[u8; 32],
    &[u8; 12],
    &[u8],
    &mut [u8],
) -> std::result::Result<[u8; TAG_BYTES], aes_gcm_siv::Error>;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CommunityCipherErrorV1 {
    #[error("invalid community encryption budget")]
    InvalidBudget,
    #[error("community envelope bounds exceeded")]
    BoundsExceeded,
    #[error("community encryption is closed")]
    EncryptionClosed,
    #[error("community encryption entropy unavailable")]
    EntropyUnavailable,
    #[error("community encryption failed")]
    EncryptionFailed,
    #[error("community envelope authentication failed")]
    AuthenticationFailed,
}

pub struct CommunityCiphertextV1 {
    nonce: [u8; 12],
    ciphertext_and_tag: Zeroizing<Vec<u8>>,
}

impl CommunityCiphertextV1 {
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }

    #[must_use]
    pub fn ciphertext_and_tag(&self) -> &[u8] {
        &self.ciphertext_and_tag
    }
}

pub struct CommunityArtifactCipherV1 {
    material: Box<Zeroizing<[u8; 32]>>,
    material_digest: Hash,
    remaining_encryptions: u32,
}

impl CommunityArtifactCipherV1 {
    /// # Errors
    /// Rejects a zero budget or one above the accepted 65536-call ceiling.
    pub fn from_staged_material(
        material: Box<Zeroizing<[u8; 32]>>,
        maximum_encryptions: u32,
    ) -> Result<Self> {
        if maximum_encryptions == 0 || maximum_encryptions > MAX_COMMUNITY_KEY_ENCRYPTIONS_V1 {
            return Err(CommunityCipherErrorV1::InvalidBudget);
        }
        let mut cipher = Self::from_retained_material(material);
        cipher.remaining_encryptions = maximum_encryptions;
        Ok(cipher)
    }

    #[must_use]
    pub fn from_retained_material(material: Box<Zeroizing<[u8; 32]>>) -> Self {
        let material_digest = crate::key_roles::key_material_digest(&material);
        Self {
            material,
            material_digest,
            remaining_encryptions: 0,
        }
    }

    #[must_use]
    pub const fn material_digest(&self) -> Hash {
        self.material_digest
    }

    #[must_use]
    pub const fn remaining_encryptions(&self) -> u32 {
        self.remaining_encryptions
    }

    pub const fn close_encryption(&mut self) {
        self.remaining_encryptions = 0;
    }

    /// # Errors
    /// Rejects closed keys and oversized input before copying plaintext.
    /// Entropy/primitive failure closes further encryption and returns no
    /// candidate. Every primitive call burns its credit, even on failure.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8; 32],
    ) -> Result<CommunityCiphertextV1> {
        self.seal_with(plaintext, associated_data, getrandom::fill, aes_seal)
    }

    /// # Errors
    /// Rejects short/oversized ciphertext or authentication failure. No bytes
    /// from a failed decryption escape its zeroizing allocation.
    pub fn open(
        &self,
        nonce: &[u8; 12],
        ciphertext_and_tag: &[u8],
        associated_data: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !(TAG_BYTES..=MAX_COMMUNITY_ENVELOPE_PLAINTEXT_BYTES_V1 + TAG_BYTES)
            .contains(&ciphertext_and_tag.len())
        {
            return Err(CommunityCipherErrorV1::BoundsExceeded);
        }
        let (ciphertext, tag_bytes) =
            ciphertext_and_tag.split_at(ciphertext_and_tag.len() - TAG_BYTES);
        let mut buffer = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        buffer.extend_from_slice(ciphertext);
        let mut tag = [0; TAG_BYTES];
        tag.copy_from_slice(tag_bytes);
        let key: &[u8; 32] = &self.material;
        if Aes256GcmSiv::new(key.into())
            .decrypt_inout_detached(
                nonce.into(),
                associated_data,
                buffer.as_mut_slice().into(),
                (&tag).into(),
            )
            .is_ok()
        {
            Ok(buffer)
        } else {
            Err(CommunityCipherErrorV1::AuthenticationFailed)
        }
    }

    // Private function pointers provide narrow nonce/primitive fault injection;
    // no public constructor accepts a caller RNG, cipher or authority verifier.
    fn seal_with(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8; 32],
        entropy: Entropy,
        primitive: SealPrimitive,
    ) -> Result<CommunityCiphertextV1> {
        if self.remaining_encryptions == 0 {
            return Err(CommunityCipherErrorV1::EncryptionClosed);
        }
        if plaintext.len() > MAX_COMMUNITY_ENVELOPE_PLAINTEXT_BYTES_V1 {
            return Err(CommunityCipherErrorV1::BoundsExceeded);
        }
        let mut nonce = [0; 12];
        if entropy(&mut nonce).is_err() {
            self.close_encryption();
            return Err(CommunityCipherErrorV1::EntropyUnavailable);
        }
        let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_BYTES));
        buffer.extend_from_slice(plaintext);
        self.remaining_encryptions -= 1;
        primitive(&self.material, &nonce, associated_data, &mut buffer).map_or_else(
            |_| {
                self.close_encryption();
                Err(CommunityCipherErrorV1::EncryptionFailed)
            },
            |tag| {
                buffer.extend_from_slice(&tag);
                Ok(CommunityCiphertextV1 {
                    nonce,
                    ciphertext_and_tag: buffer,
                })
            },
        )
    }
}

fn aes_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> std::result::Result<[u8; TAG_BYTES], aes_gcm_siv::Error> {
    Aes256GcmSiv::new(key.into())
        .encrypt_inout_detached(nonce.into(), aad, buffer.into())
        .map(Into::into)
}

#[cfg(test)]
mod tests;
