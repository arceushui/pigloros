//! `RSR1`: one record encrypted under a fresh key made from one or more
//! resident keys.

use std::borrow::Borrow;

use hkdf::Hkdf;
use pos_core::ResidentRoleV1;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::keys::ResidentKeyV1;
use super::{
    ascending, encoded, entropy, expected, length_prefixed, measured, read_id, read_list,
    read_magic, require, role_of, Cbor, Out, ResidentErrorV1,
};
use crate::subject_cbor::{aes_gcm_open, aes_gcm_seal};

pub const MAX_RESIDENT_RECORD_BYTES: usize = 262_144;
pub const MAX_RESIDENT_RECORD_ID_BYTES: usize = 64;
pub const MAX_RESIDENT_RECORD_KEYS: usize = 64;

const MAGIC: [u8; 4] = *b"RSR1";
const RECORD_DOMAIN: &str = "PiglorOS.ResidentRecord.v1";
const DIGEST_DOMAIN: &str = "PiglorOS.ResidentRecordDigest.v1";
const TAG_BYTES: usize = 16;

/// What a record is: its type, its own id and the role of its keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentRecordContextV1<'a> {
    pub record_type: u16,
    pub record_id: &'a [u8],
    pub role: ResidentRoleV1,
}

/// A sealed record and the digest key that goes with its keys and salt.
pub struct SealedResidentRecordV1 {
    pub bytes: Vec<u8>,
    pub digest_key: Zeroizing<[u8; 32]>,
}

/// The content of an authenticated record and its digest key.
pub struct OpenedResidentRecordV1 {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub digest_key: Zeroizing<[u8; 32]>,
}

/// Seals a record under a salt drawn from the operating system.
///
/// # Errors
/// Returns [`ResidentErrorV1::InvalidField`] for a type of zero, an id that is
/// empty or too long, the person-data role, or a number of keys or a repeated
/// key that the role does not allow, [`ResidentErrorV1::BoundsExceeded`] for
/// a record above 256 KiB, and an entropy or encryption error.
pub fn seal_resident_record_v1(
    context: ResidentRecordContextV1<'_>,
    keys: &[ResidentKeyV1],
    plaintext: &[u8],
) -> Result<SealedResidentRecordV1, ResidentErrorV1> {
    seal_with_entropy(context, keys, plaintext, getrandom::fill)
}

pub(crate) fn seal_with_entropy(
    context: ResidentRecordContextV1<'_>,
    keys: &[ResidentKeyV1],
    plaintext: &[u8],
    fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<SealedResidentRecordV1, ResidentErrorV1> {
    entropy(fill).and_then(|salt| seal_with_salt(context, keys, &salt, plaintext))
}

/// The same salt with another plaintext would repeat a key and nonce, so no
/// other crate may choose one.
pub(crate) fn seal_with_salt(
    context: ResidentRecordContextV1<'_>,
    keys: &[ResidentKeyV1],
    salt: &[u8; 32],
    plaintext: &[u8],
) -> Result<SealedResidentRecordV1, ResidentErrorV1> {
    let keys = by_id(keys);
    let ids: Vec<[u8; 16]> = keys.iter().map(|key| key.id()).collect();
    check(context, &ids)?;
    let header = |out: &mut Out, members| write_header(out, members, context, &ids, salt);
    // A slice is at most `isize::MAX` bytes, so this sum cannot overflow.
    let sealed_length = plaintext.len() + TAG_BYTES;
    let length = measured(|out| {
        header(out, 8);
        out.head(2, sealed_length as u64);
    });
    if length + sealed_length > MAX_RESIDENT_RECORD_BYTES {
        return Err(ResidentErrorV1::BoundsExceeded);
    }
    let associated_data = encoded(|out| header(out, 7));
    let mut sealed = Zeroizing::new([plaintext, &[0; TAG_BYTES]].concat());
    content_key(&keys, context.role, &ids, salt)
        .and_then(|(key, nonce)| {
            let body = &mut sealed[..plaintext.len()];
            aes_gcm_seal(&key, &nonce, &associated_data, body)
                .ok_or(ResidentErrorV1::EncryptionFailed)
        })
        .and_then(|tag| {
            sealed[plaintext.len()..].copy_from_slice(&tag);
            let bytes = encoded(|out| {
                header(out, 8);
                out.byte_string(&sealed);
            });
            digest_key(&keys, context.role, &ids, salt).map(|digest_key| SealedResidentRecordV1 {
                bytes: bytes.to_vec(),
                digest_key,
            })
        })
}

/// A record before anything in it is authenticated.
struct ResidentRecordHeader<'a> {
    found: ResidentRecordContextV1<'a>,
    ids: Vec<[u8; 16]>,
    salt: [u8; 32],
    header_end: usize,
    sealed: &'a [u8],
}

fn header(bytes: &[u8]) -> Result<ResidentRecordHeader<'_>, ResidentErrorV1> {
    if bytes.len() > MAX_RESIDENT_RECORD_BYTES {
        return Err(ResidentErrorV1::BoundsExceeded);
    }
    let mut reader = Cbor::new(bytes);
    read_magic(&mut reader, 8, MAGIC)?;
    let record_type =
        u16::try_from(reader.unsigned()?).map_err(|_| ResidentErrorV1::InvalidField)?;
    let record_id = reader.byte_string(MAX_RESIDENT_RECORD_ID_BYTES)?;
    let role = role_of(reader.unsigned()?)?;
    let ids = read_list(&mut reader, MAX_RESIDENT_RECORD_KEYS, read_id)?;
    let salt = reader.bytes::<32>()?;
    let header_end = reader.offset();
    let sealed = reader.byte_string(MAX_RESIDENT_RECORD_BYTES)?;
    reader.finish()?;
    let found = ResidentRecordContextV1 {
        record_type,
        record_id,
        role,
    };
    check(found, &ids)?;
    Ok(ResidentRecordHeader {
        found,
        ids,
        salt,
        header_end,
        sealed,
    })
}

/// The role and key ids that a record names, so that a holder knows which keys
/// to open it with. Nothing is authenticated until the record opens.
///
/// # Errors
/// Returns [`ResidentErrorV1::BoundsExceeded`] for a record above 256 KiB and
/// [`ResidentErrorV1::InvalidField`] or an encoding error for bytes that are
/// no record.
pub fn resident_record_keys_v1(
    bytes: &[u8],
) -> Result<(ResidentRoleV1, Vec<[u8; 16]>), ResidentErrorV1> {
    header(bytes).map(|record| (record.found.role, record.ids))
}

/// Opens a record that must have the given type, id, role and keys.
///
/// # Errors
/// Returns an encoding, bounds or field error for bytes that are no `RSR1`,
/// [`ResidentErrorV1::ContextMismatch`] for another type, id, role or key set,
/// and [`ResidentErrorV1::AuthenticationFailed`] when the tag does not verify.
pub fn open_resident_record_v1(
    bytes: &[u8],
    context: ResidentRecordContextV1<'_>,
    keys: &[ResidentKeyV1],
) -> Result<OpenedResidentRecordV1, ResidentErrorV1> {
    let ResidentRecordHeader {
        found,
        ids,
        salt,
        header_end,
        sealed,
    } = header(bytes)?;
    let role = found.role;
    expected(&found, &context)?;
    let keys = by_id(keys);
    let given: Vec<[u8; 16]> = keys.iter().map(|key| key.id()).collect();
    expected(&ids, &given)?;
    let (body, tag) = sealed
        .split_last_chunk::<TAG_BYTES>()
        .ok_or(ResidentErrorV1::InvalidField)?;
    // The associated data is the first seven elements as their own array.
    let mut associated_data = bytes[..header_end].to_vec();
    associated_data[0] = 0x87;
    let mut plaintext = Zeroizing::new(body.to_vec());
    content_key(&keys, role, &ids, &salt).and_then(|(key, nonce)| {
        if !aes_gcm_open(&key, &nonce, &associated_data, &mut plaintext, tag) {
            return Err(ResidentErrorV1::AuthenticationFailed);
        }
        digest_key(&keys, role, &ids, &salt).map(|digest_key| OpenedResidentRecordV1 {
            plaintext,
            digest_key,
        })
    })
}

fn by_id(keys: &[ResidentKeyV1]) -> Vec<&ResidentKeyV1> {
    let mut keys: Vec<&ResidentKeyV1> = keys.iter().collect();
    keys.sort_by_key(|key| key.id());
    keys
}

fn check(context: ResidentRecordContextV1<'_>, ids: &[[u8; 16]]) -> Result<(), ResidentErrorV1> {
    let most = match context.role {
        ResidentRoleV1::Provenance | ResidentRoleV1::RoomSpeech => 1,
        ResidentRoleV1::PersonSpeech | ResidentRoleV1::Memory => MAX_RESIDENT_RECORD_KEYS,
        ResidentRoleV1::PersonData => 0,
    };
    require(
        context.record_type != 0
            && (1..=MAX_RESIDENT_RECORD_ID_BYTES).contains(&context.record_id.len())
            && !ids.is_empty()
            && ids.len() <= most
            && ascending(ids),
    )
}

fn write_header(
    out: &mut Out,
    members: usize,
    context: ResidentRecordContextV1<'_>,
    ids: &[[u8; 16]],
    salt: &[u8; 32],
) {
    out.magic(members, MAGIC);
    out.unsigned(u64::from(context.record_type));
    out.byte_string(context.record_id);
    out.unsigned(u64::from(context.role.code()));
    out.array(ids.len());
    for id in ids {
        out.byte_string(id);
    }
    out.byte_string(salt);
}

pub(crate) fn info(domain: &str, role: ResidentRoleV1, ids: &[[u8; 16]]) -> Vec<u8> {
    let mut info = Vec::new();
    length_prefixed(&mut info, domain.as_bytes());
    length_prefixed(&mut info, &[role.code()]);
    for id in ids {
        length_prefixed(&mut info, id);
    }
    info
}

/// The keys' material, one after the other, as HKDF takes it.
fn key_input(keys: &[&ResidentKeyV1]) -> Zeroizing<Vec<[u8; 32]>> {
    Zeroizing::new(keys.iter().map(|key| *key.material()).collect())
}

fn expand<const N: usize>(
    extracted: &Hkdf<Sha256>,
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>, ResidentErrorV1> {
    let mut output = Zeroizing::new([0; N]);
    let expanded = extracted.expand(info, output.as_mut_slice());
    expanded
        .or(Err(ResidentErrorV1::EncryptionFailed))
        .map(|()| output)
}

fn derive<const N: usize>(
    keys: &[&ResidentKeyV1],
    salt: &impl Borrow<[u8; 32]>,
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>, ResidentErrorV1> {
    let input = key_input(keys);
    let extracted = Hkdf::<Sha256>::new(Some(salt.borrow()), input.as_flattened());
    expand(&extracted, info)
}

/// The key that the keys and info give with no HKDF salt, which HKDF reads as
/// 32 zero bytes.
pub(crate) fn unsalted_key(
    keys: &[&ResidentKeyV1],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ResidentErrorV1> {
    let input = key_input(keys);
    let extracted = Hkdf::<Sha256>::new(None, input.as_flattened());
    expand(&extracted, info)
}

pub(crate) type ContentKey = (Zeroizing<[u8; 32]>, [u8; 12]);

pub(crate) fn content_key(
    keys: &[&ResidentKeyV1],
    role: ResidentRoleV1,
    ids: &[[u8; 16]],
    salt: &[u8; 32],
) -> Result<ContentKey, ResidentErrorV1> {
    derived_content_key(keys, salt, &info(RECORD_DOMAIN, role, ids))
}

/// The AES-256-GCM key and nonce that the keys, salt and info give.
pub(crate) fn derived_content_key(
    keys: &[&ResidentKeyV1],
    salt: &impl Borrow<[u8; 32]>,
    info: &[u8],
) -> Result<ContentKey, ResidentErrorV1> {
    derive::<44>(keys, salt, info).map(|output| {
        let mut key = Zeroizing::new([0; 32]);
        let mut nonce = [0; 12];
        key.copy_from_slice(&output[..32]);
        nonce.copy_from_slice(&output[32..]);
        (key, nonce)
    })
}

fn digest_key(
    keys: &[&ResidentKeyV1],
    role: ResidentRoleV1,
    ids: &[[u8; 16]],
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ResidentErrorV1> {
    derive(keys, salt, &info(DIGEST_DOMAIN, role, ids))
}
