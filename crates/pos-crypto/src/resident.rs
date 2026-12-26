//! Byte formats that the keys of model residents rest on: the encrypted
//! record, the key file, its sealed recovery copy and the texts an operator
//! types by hand.

pub mod copy;
pub mod key_file;
pub mod keys;
pub mod record;
pub mod text;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentErrorV1 {
    #[error("resident key encoding is invalid")]
    InvalidEncoding,
    #[error("resident key data exceeds a bound")]
    BoundsExceeded,
    #[error("resident key data breaks a field rule")]
    InvalidField,
    #[error("resident key data is not the expected one")]
    ContextMismatch,
    #[error("resident key data failed authentication")]
    AuthenticationFailed,
    #[error("resident key copy signature is invalid")]
    InvalidSignature,
    #[error("resident key text is invalid")]
    InvalidText,
    #[error("resident key entropy is unavailable")]
    EntropyUnavailable,
    #[error("resident key encryption failed")]
    EncryptionFailed,
}

impl StrictCborError for ResidentErrorV1 {
    fn invalid_encoding(_: u8) -> Self {
        Self::InvalidEncoding
    }

    fn bounds_exceeded(_: u8) -> Self {
        Self::BoundsExceeded
    }
}

/// The service that holds a key file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentHolderV1 {
    Gateway,
    Inference,
}

impl ResidentHolderV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Gateway => 0,
            Self::Inference => 1,
        }
    }

    const fn from_code(code: u64) -> Result<Self, ResidentErrorV1> {
        match code {
            0 => Ok(Self::Gateway),
            1 => Ok(Self::Inference),
            _ => Err(ResidentErrorV1::InvalidField),
        }
    }
}

/// What a resident key is for. These codes are not those of `KeyRoleV1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentRoleV1 {
    Provenance,
    RoomSpeech,
    PersonSpeech,
    Memory,
    PersonData,
}

impl ResidentRoleV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Provenance => 0,
            Self::RoomSpeech => 1,
            Self::PersonSpeech => 2,
            Self::Memory => 3,
            Self::PersonData => 4,
        }
    }

    const fn from_code(code: u64) -> Result<Self, ResidentErrorV1> {
        match code {
            0 => Ok(Self::Provenance),
            1 => Ok(Self::RoomSpeech),
            2 => Ok(Self::PersonSpeech),
            3 => Ok(Self::Memory),
            4 => Ok(Self::PersonData),
            _ => Err(ResidentErrorV1::InvalidField),
        }
    }
}

const VERSION: u64 = 1;

const fn require(rule: bool) -> Result<(), ResidentErrorV1> {
    if rule {
        Ok(())
    } else {
        Err(ResidentErrorV1::InvalidField)
    }
}

fn expected<T: PartialEq>(found: &T, wanted: &T) -> Result<(), ResidentErrorV1> {
    if found == wanted {
        Ok(())
    } else {
        Err(ResidentErrorV1::ContextMismatch)
    }
}

fn ascending<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    let mut items = items.into_iter();
    let Some(mut previous) = items.next() else {
        return true;
    };
    items.all(|item| {
        let larger = previous < item;
        previous = item;
        larger
    })
}

/// Appends `LP(part)`: a 4-byte big-endian length, then the part. Every caller
/// passes a short constant or a bounded document.
pub(crate) fn length_prefixed(output: &mut Vec<u8>, part: &[u8]) {
    let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(part);
}

fn domain_hash(domain: &str, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0]);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

pub(crate) fn entropy<const N: usize>(
    fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<[u8; N], ResidentErrorV1> {
    let mut bytes = [0; N];
    fill(&mut bytes)
        .map(|()| bytes)
        .map_err(|_| ResidentErrorV1::EntropyUnavailable)
}

/// A CBOR writer that counts, and fills a wiping buffer when it has one. The
/// buffer is made at the counted size, so that no secret is left behind by a
/// growing allocation.
struct Out {
    bytes: Option<Zeroizing<Vec<u8>>>,
    length: usize,
}

impl Out {
    fn raw(&mut self, bytes: &[u8]) {
        self.length += bytes.len();
        if let Some(buffer) = &mut self.bytes {
            buffer.extend_from_slice(bytes);
        }
    }

    fn head(&mut self, major: u8, value: u64) {
        let mut head = Vec::with_capacity(9);
        subject_cbor::head(&mut head, major, value);
        self.raw(&head);
    }

    fn array(&mut self, members: usize) {
        self.head(4, members as u64);
    }

    fn unsigned(&mut self, value: u64) {
        self.head(0, value);
    }

    fn byte_string(&mut self, bytes: &[u8]) {
        self.head(2, bytes.len() as u64);
        self.raw(bytes);
    }

    fn null(&mut self) {
        self.raw(&[0xf6]);
    }

    fn boolean(&mut self, value: bool) {
        self.raw(&[0xf4 + u8::from(value)]);
    }

    fn magic(&mut self, members: usize, magic: [u8; 4]) {
        self.array(members);
        self.byte_string(&magic);
        self.unsigned(VERSION);
    }
}

fn measured(write: impl Fn(&mut Out)) -> usize {
    let mut out = Out {
        bytes: None,
        length: 0,
    };
    write(&mut out);
    out.length
}

fn encoded(write: impl Fn(&mut Out)) -> Zeroizing<Vec<u8>> {
    let mut out = Out {
        bytes: Some(Zeroizing::new(Vec::with_capacity(measured(&write)))),
        length: 0,
    };
    write(&mut out);
    out.bytes.unwrap_or_default()
}

type Cbor<'a> = Reader<'a, ResidentErrorV1>;

fn read_magic(reader: &mut Cbor<'_>, members: u64, magic: [u8; 4]) -> Result<(), ResidentErrorV1> {
    reader.fixed_array(members)?;
    if reader.bytes::<4>()? != magic || reader.unsigned()? != VERSION {
        return Err(ResidentErrorV1::InvalidEncoding);
    }
    Ok(())
}

fn non_zero(id: [u8; 16]) -> Result<[u8; 16], ResidentErrorV1> {
    require(id != [0; 16]).map(|()| id)
}

fn read_id(reader: &mut Cbor<'_>) -> Result<[u8; 16], ResidentErrorV1> {
    reader.bytes().and_then(non_zero)
}

/// Reads a definite array item by item. Nothing is set aside from the count.
fn read_list<'a, T>(
    reader: &mut Cbor<'a>,
    max: usize,
    mut item: impl FnMut(&mut Cbor<'a>) -> Result<T, ResidentErrorV1>,
) -> Result<Vec<T>, ResidentErrorV1> {
    let count = reader.array(max)?;
    (0..count).map(|_| item(reader)).collect()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
