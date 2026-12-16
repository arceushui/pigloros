use hkdf::{Hkdf, HmacImpl};
use hmac::Hmac;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::ProjectivePoint;
use pos_owner_bridge::{BridgeError, LifecycleCode, SecureRandom, UnavailableCode};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::cbc::{self, CbcBlock};

pub const PROTOCOL: u64 = 2;

const SCALAR_DRAWS: usize = 4;

const CLIENT_FAILED: BridgeError = BridgeError::Lifecycle(LifecycleCode::ClientFailed);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Point {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl Point {
    fn sec1(self) -> [u8; 65] {
        let mut encoded = [4; 65];
        encoded[1..33].copy_from_slice(&self.x);
        encoded[33..].copy_from_slice(&self.y);
        encoded
    }
}

pub struct SharedSecret {
    hmac: Zeroizing<[u8; 32]>,
    aes: Zeroizing<[u8; 32]>,
}

impl SharedSecret {
    #[must_use]
    pub fn hmac_key(&self) -> &[u8; 32] {
        &self.hmac
    }

    #[must_use]
    pub fn aes_key(&self) -> &[u8; 32] {
        &self.aes
    }
}

/// # Errors
/// Returns `Lifecycle(ClientFailed)` if HKDF rejects a 32-byte output.
pub fn kdf(z: &[u8; 32]) -> Result<SharedSecret, BridgeError> {
    let hkdf = Hkdf::<Sha256>::new(None, z);
    let mut hmac = Zeroizing::<[u8; 32]>::default();
    let mut aes = Zeroizing::<[u8; 32]>::default();
    hkdf.expand(b"CTAP2 HMAC key", hmac.as_mut_slice())
        .and_then(|()| hkdf.expand(b"CTAP2 AES key", aes.as_mut_slice()))
        .map(|()| SharedSecret { hmac, aes })
        .or(Err(CLIENT_FAILED))
}

fn shared_x(scalar: &SigningKey, peer: &VerifyingKey) -> Zeroizing<[u8; 32]> {
    let product = ProjectivePoint::from(*peer.as_affine()).mul(scalar.as_nonzero_scalar());
    let mut x = product.to_affine().x();
    let mut z = Zeroizing::<[u8; 32]>::default();
    z.copy_from_slice(&x);
    x.zeroize();
    z
}

fn verifying_key(point: Point) -> Result<VerifyingKey, BridgeError> {
    VerifyingKey::from_sec1_bytes(&point.sec1()).or(Err(CLIENT_FAILED))
}

#[must_use]
pub fn public_point(key: &SigningKey) -> Point {
    let affine = key.verifying_key().as_affine();
    let mut point = Point::default();
    point.x.copy_from_slice(&affine.x());
    point.y.copy_from_slice(&affine.y());
    point
}

/// # Errors
/// Returns `Unavailable(RngUnavailable)` when the source fails or yields no valid scalar.
pub fn ephemeral_key(random: &mut dyn SecureRandom) -> Result<SigningKey, BridgeError> {
    let mut scalar = Zeroizing::<[u8; 32]>::default();
    for _ in 0..SCALAR_DRAWS {
        random
            .fill(scalar.as_mut_slice())
            .map_err(BridgeError::Unavailable)?;
        if let Ok(key) = SigningKey::from_slice(scalar.as_slice()) {
            return Ok(key);
        }
    }
    Err(BridgeError::Unavailable(UnavailableCode::RngUnavailable))
}

/// # Errors
/// Returns `Lifecycle(ClientFailed)` when `peer` is not a valid P-256 point.
pub fn agree(scalar: &SigningKey, peer: Point) -> Result<SharedSecret, BridgeError> {
    let peer = verifying_key(peer)?;
    kdf(&shared_x(scalar, &peer))
}

/// # Errors
/// Returns `Lifecycle(ClientFailed)` for an invalid authenticator key or
/// `Unavailable(RngUnavailable)` when no ephemeral key can be drawn.
pub fn encapsulate(
    peer: Point,
    random: &mut dyn SecureRandom,
) -> Result<(Point, SharedSecret), BridgeError> {
    let peer = verifying_key(peer)?;
    let scalar = ephemeral_key(random)?;
    let z = shared_x(&scalar, &peer);
    kdf(&z).map(|secret| (public_point(&scalar), secret))
}

/// # Errors
/// Returns `Unavailable(RngUnavailable)` when no IV can be drawn.
pub fn encrypt(
    secret: &SharedSecret,
    plaintext: &[CbcBlock],
    random: &mut dyn SecureRandom,
) -> Result<Vec<u8>, BridgeError> {
    let mut iv = CbcBlock::default();
    random.fill(&mut iv).map_err(BridgeError::Unavailable)?;
    let mut blocks = Zeroizing::new(plaintext.to_vec());
    cbc::encrypt(secret.aes_key(), &iv, &mut blocks);
    let mut output = iv.to_vec();
    output.extend(blocks.iter().flatten());
    Ok(output)
}

#[must_use]
pub fn decrypt(secret: &SharedSecret, ciphertext: &[u8]) -> Option<Zeroizing<Vec<CbcBlock>>> {
    let (iv, rest) = ciphertext.split_first_chunk::<16>()?;
    let (blocks, remainder) = rest.as_chunks::<16>();
    if !remainder.is_empty() {
        return None;
    }
    let mut plaintext = Zeroizing::new(blocks.to_vec());
    cbc::decrypt(secret.aes_key(), iv, &mut plaintext);
    Some(plaintext)
}

#[must_use]
pub fn authenticate(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as HmacImpl>::new_from_slice(key);
    for part in parts {
        HmacImpl::update(&mut mac, part);
    }
    HmacImpl::finalize(mac).into()
}

#[cfg(test)]
mod tests;
