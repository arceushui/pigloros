//! `RKC1`: the shared part of a key file, padded, sealed to the public
//! recovery key with HPKE and signed by its holder.

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, setup_receiver,
    setup_sender_with_rng, Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use std::convert::Infallible;

use pos_core::ResidentHolderV1;
use rand::rand_core::{TryCryptoRng, TryRng};
use rand::CryptoRng;
use zeroize::Zeroizing;

use super::key_file::{decode_shared, encode_shared, ResidentKeyFileV1, ResidentSharedPartV1};
use super::keys::{ResidentCheckingKeyV1, ResidentRecoveryKeyV1, ResidentRecoveryPublicKeyV1};
use super::{
    domain_hash, encoded, expected, holder_of, length_prefixed, read_id, read_magic, require, Cbor,
    Out, ResidentErrorV1,
};

/// The longest copy that a reader accepts.
pub const MAX_RESIDENT_COPY_BYTES: usize = 67_109_120;

const MAGIC: [u8; 4] = *b"RKC1";
/// HPKE's DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
const SUITE: [u64; 3] = [0x0020, 0x0001, 0x0003];
const INFO: &[u8] = b"PiglorOS.ResidentCopy.v1";
const RECOVERY_KEY_ID_DOMAIN: &str = "PiglorOS.ResidentRecoveryKeyId.v1";
const SIGNATURE_DOMAIN: &[u8] = b"PiglorOS.ResidentCopySignature.v1";
const DIGEST_DOMAIN: &str = "PiglorOS.ResidentCopyDigest.v1";
const PADDING_BYTES: usize = 65_536;

/// What the clear header of a copy says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentCopyHeaderV1 {
    pub holder: ResidentHolderV1,
    pub file_id: [u8; 16],
    pub number: u64,
    pub recovery_key_id: [u8; 32],
}

/// Seals the shared part of a key file to its public recovery key.
///
/// # Errors
/// Returns the error of the first rule that the file breaks,
/// [`ResidentErrorV1::InvalidField`] for a file without a backup,
/// [`ResidentErrorV1::EntropyUnavailable`] without operating-system entropy and
/// [`ResidentErrorV1::EncryptionFailed`] if HPKE refuses.
pub fn seal_resident_copy_v1(file: &ResidentKeyFileV1) -> Result<Vec<u8>, ResidentErrorV1> {
    seal_with_entropy(file, getrandom::fill)
}

pub(crate) fn seal_with_entropy(
    file: &ResidentKeyFileV1,
    random: fn(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Vec<u8>, ResidentErrorV1> {
    let mut drawn = DrawnBytes(Zeroizing::new([0; 32]));
    random(drawn.0.as_mut_slice()).map_err(|_| ResidentErrorV1::EntropyUnavailable)?;
    seal_with_rng(file, &mut drawn)
}

/// The operating-system bytes of one seal, wiped when dropped. HPKE asks for
/// its 32 bytes of key material once, so it gets exactly these.
pub(crate) struct DrawnBytes(pub(crate) Zeroizing<[u8; 32]>);

impl TryRng for DrawnBytes {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut word = [0; 4];
        self.try_fill_bytes(&mut word)
            .map(|()| u32::from_le_bytes(word))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut word = [0; 8];
        self.try_fill_bytes(&mut word)
            .map(|()| u64::from_le_bytes(word))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        for (to, from) in destination.iter_mut().zip(self.0.iter().cycle()) {
            *to = *from;
        }
        Ok(())
    }
}

impl TryCryptoRng for DrawnBytes {}

pub(crate) fn seal_with_rng(
    file: &ResidentKeyFileV1,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, ResidentErrorV1> {
    // A file with a backup has a check code, which the reader checks here.
    file.plaintext()?;
    let backup = file
        .host
        .backup
        .as_ref()
        .ok_or(ResidentErrorV1::InvalidField)?;
    let header = ResidentCopyHeaderV1 {
        holder: file.shared.holder,
        file_id: file.shared.file_id,
        number: file.shared.number,
        recovery_key_id: backup.recovery_public_key.id(),
    };
    let padded = pad(&encode_shared(&file.shared));
    hpke_seal(header, backup.recovery_public_key, &padded, rng).map(|(enc, ciphertext)| {
        sign(
            header,
            &enc,
            &ciphertext,
            &backup.signing_seed.signing_key(),
        )
    })
}

pub(crate) fn hpke_seal(
    header: ResidentCopyHeaderV1,
    recovery_public_key: ResidentRecoveryPublicKeyV1,
    padded: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<([u8; 32], Vec<u8>), ResidentErrorV1> {
    let associated_data = encoded(|out| write_header(out, 7, header));
    <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&recovery_public_key.to_bytes())
        .and_then(|public_key| {
            setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &public_key,
                INFO,
                rng,
            )
        })
        .and_then(|(enc, mut context)| {
            context.seal(padded, &associated_data).map(|ciphertext| {
                let mut bytes = [0; 32];
                bytes.copy_from_slice(enc.to_bytes().as_slice());
                (bytes, ciphertext)
            })
        })
        .or(Err(ResidentErrorV1::EncryptionFailed))
}

/// The bytes of a copy: the header, `enc` and the ciphertext, signed.
pub(crate) fn sign(
    header: ResidentCopyHeaderV1,
    enc: &[u8; 32],
    ciphertext: &[u8],
    signing_key: &ed25519_dalek::SigningKey,
) -> Vec<u8> {
    let body = |out: &mut Out, members| {
        write_header(out, members, header);
        out.byte_string(enc);
        out.byte_string(ciphertext);
    };
    let message = signed_message(&encoded(|out| body(out, 9)));
    let signature = signing_key.sign(&message).to_bytes();
    let copy = encoded(|out| {
        body(out, 10);
        out.byte_string(&signature);
    });
    copy.to_vec()
}

/// Checks a copy's form, holder and signature, without opening it.
///
/// # Errors
/// Returns an encoding or bounds error for bytes that are no `RKC1`,
/// [`ResidentErrorV1::ContextMismatch`] for another holder and
/// [`ResidentErrorV1::InvalidSignature`] when the signature does not verify.
pub fn verify_resident_copy_v1(
    bytes: &[u8],
    holder: ResidentHolderV1,
    checking_key: ResidentCheckingKeyV1,
) -> Result<ResidentCopyHeaderV1, ResidentErrorV1> {
    verify(bytes, holder, checking_key).map(|parts| parts.header)
}

/// Opens a copy with the private recovery key and returns its shared part.
///
/// # Errors
/// Returns the errors of [`verify_resident_copy_v1`],
/// [`ResidentErrorV1::ContextMismatch`] for another recovery key or for a
/// header that differs from the content, [`ResidentErrorV1::AuthenticationFailed`]
/// when HPKE refuses, and an encoding or field error for a wrong padding or
/// shared part.
pub fn open_resident_copy_v1(
    bytes: &[u8],
    holder: ResidentHolderV1,
    checking_key: ResidentCheckingKeyV1,
    recovery_key: &ResidentRecoveryKeyV1,
) -> Result<ResidentSharedPartV1, ResidentErrorV1> {
    let parts = verify(bytes, holder, checking_key)?;
    let header = parts.header;
    expected(&header.recovery_key_id, &recovery_key.public_key().id())?;
    // The associated data is the header as its own array.
    let mut associated_data = bytes[..parts.header_end].to_vec();
    associated_data[0] = 0x87;
    let padded = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(recovery_key.bytes())
        .and_then(|private_key| {
            <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&parts.enc).and_then(|enc| {
                setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                    &OpModeR::Base,
                    &private_key,
                    &enc,
                    INFO,
                )
            })
        })
        .and_then(|mut context| context.open(parts.ciphertext, &associated_data))
        .map(Zeroizing::new)
        .map_err(|_| ResidentErrorV1::AuthenticationFailed)?;
    let shared = decode_shared(unpad(&padded)?)?;
    require(shared.check_code.is_some())?;
    expected(
        &(shared.holder, shared.file_id, shared.number),
        &(header.holder, header.file_id, header.number),
    )?;
    Ok(shared)
}

/// The digest by which a holder knows a copy that it wrote.
#[must_use]
pub fn resident_copy_digest_v1(bytes: &[u8]) -> [u8; 32] {
    domain_hash(DIGEST_DOMAIN, bytes)
}

impl ResidentRecoveryPublicKeyV1 {
    /// The id by which a copy and a restore record name this key.
    #[must_use]
    pub fn id(self) -> [u8; 32] {
        domain_hash(RECOVERY_KEY_ID_DOMAIN, &self.to_bytes())
    }
}

fn write_header(out: &mut Out, members: usize, header: ResidentCopyHeaderV1) {
    out.magic(members, MAGIC);
    out.array(SUITE.len());
    for id in SUITE {
        out.unsigned(id);
    }
    out.unsigned(u64::from(header.holder.code()));
    out.byte_string(&header.file_id);
    out.unsigned(header.number);
    out.byte_string(&header.recovery_key_id);
}

/// The signed bytes: the domain with its length, then the first nine
/// elements as their own array.
fn signed_message(body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut domain = Vec::new();
    length_prefixed(&mut domain, SIGNATURE_DOMAIN);
    Zeroizing::new([domain.as_slice(), body].concat())
}

pub(crate) fn pad(shared: &[u8]) -> Zeroizing<Vec<u8>> {
    let used = shared.len() + 8;
    let mut padded = Zeroizing::new(vec![0; used.next_multiple_of(PADDING_BYTES)]);
    padded[..8].copy_from_slice(&(shared.len() as u64).to_be_bytes());
    padded[8..used].copy_from_slice(shared);
    padded
}

pub(crate) fn unpad(padded: &[u8]) -> Result<&[u8], ResidentErrorV1> {
    padded
        .split_first_chunk::<8>()
        .and_then(|(length, rest)| {
            usize::try_from(u64::from_be_bytes(*length))
                .ok()
                .and_then(|length| rest.split_at_checked(length))
                .and_then(|(shared, zeros)| {
                    // Exactly the zeros up to the next multiple, and no more.
                    let fits = (shared.len() + 8).next_multiple_of(PADDING_BYTES) == padded.len()
                        && zeros.iter().all(|byte| *byte == 0);
                    fits.then_some(shared)
                })
        })
        .ok_or(ResidentErrorV1::InvalidEncoding)
}

struct Parts<'a> {
    header: ResidentCopyHeaderV1,
    header_end: usize,
    enc: [u8; 32],
    ciphertext: &'a [u8],
    body_end: usize,
    signature: [u8; 64],
}

fn parse(bytes: &[u8]) -> Result<Parts<'_>, ResidentErrorV1> {
    if bytes.len() > MAX_RESIDENT_COPY_BYTES {
        return Err(ResidentErrorV1::BoundsExceeded);
    }
    let mut reader = Cbor::new(bytes);
    read_magic(&mut reader, 10, MAGIC)?;
    reader.fixed_array(SUITE.len() as u64)?;
    for id in SUITE {
        require(reader.unsigned()? == id)?;
    }
    let header = ResidentCopyHeaderV1 {
        holder: holder_of(reader.unsigned()?)?,
        file_id: read_id(&mut reader)?,
        number: reader.unsigned()?,
        recovery_key_id: reader.bytes()?,
    };
    let header_end = reader.offset();
    let enc = reader.bytes()?;
    let ciphertext = reader.byte_string(MAX_RESIDENT_COPY_BYTES)?;
    let body_end = reader.offset();
    let signature = reader.bytes()?;
    reader.finish()?;
    Ok(Parts {
        header,
        header_end,
        enc,
        ciphertext,
        body_end,
        signature,
    })
}

fn verify(
    bytes: &[u8],
    holder: ResidentHolderV1,
    checking_key: ResidentCheckingKeyV1,
) -> Result<Parts<'_>, ResidentErrorV1> {
    let parts = parse(bytes)?;
    expected(&parts.header.holder, &holder)?;
    let mut body = Zeroizing::new(bytes[..parts.body_end].to_vec());
    body[0] = 0x89;
    VerifyingKey::from_bytes(&checking_key.to_bytes())
        .and_then(|key| {
            key.verify_strict(
                &signed_message(&body),
                &Signature::from_bytes(&parts.signature),
            )
        })
        .map_err(|_| ResidentErrorV1::InvalidSignature)?;
    Ok(parts)
}
