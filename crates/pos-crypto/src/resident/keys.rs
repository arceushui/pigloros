//! The keys: resident keys, the file holder's signing seed and checking key,
//! and the recovery key pair.

use std::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use pos_core::Hash;
use x25519_dalek::x25519;
use zeroize::Zeroizing;

use super::{non_zero, require, ResidentErrorV1};
use crate::key_roles::key_material_digest;
use crate::recipient_key::recipient_public_key_from_private_v1;

/// One 32-byte resident key and its random id.
#[derive(Clone)]
pub struct ResidentKeyV1 {
    id: [u8; 16],
    material: Box<Zeroizing<[u8; 32]>>,
}

impl ResidentKeyV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for an id of zeros.
    pub fn new(id: [u8; 16], material: [u8; 32]) -> Result<Self, ResidentErrorV1> {
        Ok(Self {
            id: non_zero(id)?,
            material: Box::new(Zeroizing::new(material)),
        })
    }

    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub fn material_digest(&self) -> Hash {
        key_material_digest(&self.material)
    }

    pub(crate) fn material(&self) -> &[u8; 32] {
        &self.material
    }
}

impl fmt::Debug for ResidentKeyV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResidentKeyV1(<redacted>)")
    }
}

/// The Ed25519 seed with which a holder signs its copies.
#[derive(Clone)]
pub struct ResidentSigningSeedV1(Box<Zeroizing<[u8; 32]>>);

impl ResidentSigningSeedV1 {
    #[must_use]
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self(Box::new(Zeroizing::new(seed)))
    }

    #[must_use]
    pub fn checking_key(&self) -> ResidentCheckingKeyV1 {
        ResidentCheckingKeyV1(self.signing_key().verifying_key().to_bytes())
    }

    pub(crate) fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.0)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ResidentSigningSeedV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResidentSigningSeedV1(<redacted>)")
    }
}

/// Whether the little-endian number in `bytes`, its top bit aside, is the
/// field prime 2^255 - 19 or more.
fn reaches_field_prime(bytes: &[u8; 32]) -> bool {
    let mut prime = [0xff; 32];
    prime[0] = 0x7f;
    prime[31] = 0xed;
    let mut number = *bytes;
    number[31] &= 0x7f;
    // Arrays compare from their first element, so the top byte goes first.
    number.reverse();
    number >= prime
}

/// The Ed25519 public key that checks a holder's signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentCheckingKeyV1([u8; 32]);

impl ResidentCheckingKeyV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for bytes that are no point
    /// of the curve, a non-canonical y coordinate or a weak key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ResidentErrorV1> {
        let usable = !reaches_field_prime(&bytes)
            && VerifyingKey::from_bytes(&bytes).is_ok_and(|key| !key.is_weak());
        require(usable).map(|()| Self(bytes))
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// The public half of the recovery key, to which copies are sealed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentRecoveryPublicKeyV1([u8; 32]);

impl ResidentRecoveryPublicKeyV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for a non-canonical encoding
    /// or a key of low order.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ResidentErrorV1> {
        // Any clamped scalar gives the all-zero secret for a low-order point.
        let usable =
            bytes[31] < 0x80 && !reaches_field_prime(&bytes) && x25519([1; 32], bytes) != [0; 32];
        require(usable).map(|()| Self(bytes))
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// The private half of the recovery key, in X25519's clamped form.
#[derive(Clone)]
pub struct ResidentRecoveryKeyV1(Box<Zeroizing<[u8; 32]>>);

impl ResidentRecoveryKeyV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for a key that is not in
    /// clamped form.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ResidentErrorV1> {
        let bytes = Box::new(Zeroizing::new(bytes));
        require(bytes[0].trailing_zeros() >= 3 && bytes[31] & 0xc0 == 0x40).map(|()| Self(bytes))
    }

    #[must_use]
    pub fn public_key(&self) -> ResidentRecoveryPublicKeyV1 {
        ResidentRecoveryPublicKeyV1(recipient_public_key_from_private_v1(&self.0))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ResidentRecoveryKeyV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResidentRecoveryKeyV1(<redacted>)")
    }
}

/// A new recovery key pair. The private half is given out once, as its text:
/// the key itself is wiped before the pair is returned.
pub struct ResidentRecoveryPairV1 {
    /// The `pgrecovery` text. Nothing gives it again.
    pub private_text: Zeroizing<String>,
    pub public_key: ResidentRecoveryPublicKeyV1,
}

impl fmt::Debug for ResidentRecoveryPairV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResidentRecoveryPairV1(<redacted>)")
    }
}

impl ResidentRecoveryPairV1 {
    /// Makes a pair from operating system randomness. Run it on a machine
    /// that is offline.
    ///
    /// # Errors
    /// Returns [`ResidentErrorV1::EntropyUnavailable`] without randomness.
    pub fn generate() -> Result<Self, ResidentErrorV1> {
        Self::generate_with(getrandom::fill)
    }

    pub(crate) fn generate_with(
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, ResidentErrorV1> {
        // Filled where it is wiped, so that no other copy of it is made.
        let mut bytes = Box::new(Zeroizing::new([0; 32]));
        fill(bytes.as_mut_slice()).map_err(|_| ResidentErrorV1::EntropyUnavailable)?;
        bytes[0] &= 0xf8;
        bytes[31] = (bytes[31] & 0x7f) | 0x40;
        let key = ResidentRecoveryKeyV1(bytes);
        Ok(Self {
            private_text: key.to_text(),
            public_key: key.public_key(),
        })
    }
}
