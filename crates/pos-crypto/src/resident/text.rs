//! The Bech32m texts that an operator prints, writes down and types.

use std::fmt;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
use bech32::{Bech32m, Hrp};
use pos_core::WallTime;
use zeroize::Zeroizing;

use super::keys::{ResidentCheckingKeyV1, ResidentRecoveryKeyV1, ResidentRecoveryPublicKeyV1};
use super::{non_zero, require, ResidentErrorV1, ResidentHolderV1};

const RECEIPT: Hrp = Hrp::parse_unchecked("pgreceipt");
const RECOVERY: Hrp = Hrp::parse_unchecked("pgrecovery");
const PUBLIC: Hrp = Hrp::parse_unchecked("pgpublic");
const SIGNER: Hrp = Hrp::parse_unchecked("pgsigner");
const CHECK: Hrp = Hrp::parse_unchecked("pgcheck");
const NOTED: Hrp = Hrp::parse_unchecked("pgnoted");
const VERSION: u8 = 1;
/// BIP-173's limit, which holds every text here.
const MAX_TEXT_BYTES: usize = 90;
const CHECKSUM_CHARACTERS: usize = 6;

fn write(hrp: Hrp, fields: &[&[u8]]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(MAX_TEXT_BYTES));
    text.extend(
        std::iter::once(VERSION)
            .chain(fields.iter().flat_map(|field| field.iter().copied()))
            .bytes_to_fes()
            .with_checksum::<Bech32m>(&hrp)
            .chars(),
    );
    text
}

/// The `N` bytes after the version byte of a text with this prefix.
fn read<const N: usize>(hrp: Hrp, text: &str) -> Result<Zeroizing<[u8; N]>, ResidentErrorV1> {
    let characters = hrp.len() + 1 + ((N + 1) * 8).div_ceil(5) + CHECKSUM_CHARACTERS;
    if text.len() != characters {
        return Err(ResidentErrorV1::InvalidText);
    }
    let checked = CheckedHrpstring::new::<Bech32m>(text)
        .ok()
        .filter(|checked| checked.hrp() == hrp && checked.validate_segwit_padding().is_ok())
        .ok_or(ResidentErrorV1::InvalidText)?;
    let mut bytes = checked.byte_iter();
    if bytes.next() != Some(VERSION) {
        return Err(ResidentErrorV1::InvalidText);
    }
    let mut fields = Zeroizing::new([0; N]);
    for (field, byte) in fields.iter_mut().zip(bytes) {
        *field = byte;
    }
    Ok(fields)
}

/// The next `N` bytes of a text's fields.
fn take<const N: usize>(fields: &mut &[u8]) -> Result<[u8; N], ResidentErrorV1> {
    let (field, rest) = fields
        .split_first_chunk::<N>()
        .ok_or(ResidentErrorV1::InvalidText)?;
    *fields = rest;
    Ok(*field)
}

fn take_holder(fields: &mut &[u8]) -> Result<ResidentHolderV1, ResidentErrorV1> {
    take::<1>(fields).and_then(|[code]| ResidentHolderV1::from_code(u64::from(code)))
}

/// `pgreceipt`: which copy a holder last confirmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentReceiptTextV1 {
    pub holder: ResidentHolderV1,
    pub file_id: [u8; 16],
    pub number: u64,
    pub time: WallTime,
}

impl ResidentReceiptTextV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for an id of zeros or the
    /// number zero.
    pub fn to_text(self) -> Result<String, ResidentErrorV1> {
        let text = write(
            RECEIPT,
            &[
                &[self.holder.code()],
                &self.file_id,
                &self.number.to_be_bytes(),
                &self.time.as_micros().to_be_bytes(),
            ],
        );
        Self::from_text(&text).map(|_| text.to_string())
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidText`] for another form, prefix,
    /// length or checksum, and [`ResidentErrorV1::InvalidField`] for an
    /// unknown holder, an id of zeros or the number zero.
    pub fn from_text(text: &str) -> Result<Self, ResidentErrorV1> {
        let bytes = read::<33>(RECEIPT, text)?;
        let mut fields = bytes.as_slice();
        let holder = take_holder(&mut fields)?;
        let file_id = non_zero(take(&mut fields)?)?;
        let number = u64::from_be_bytes(take(&mut fields)?);
        require(number != 0)?;
        take(&mut fields).map(|time| Self {
            holder,
            file_id,
            number,
            time: WallTime::from_micros(u64::from_be_bytes(time)),
        })
    }
}

/// `pgsigner`: a holder's checking key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentSignerTextV1 {
    pub holder: ResidentHolderV1,
    pub checking_key: ResidentCheckingKeyV1,
}

impl ResidentSignerTextV1 {
    #[must_use]
    pub fn to_text(self) -> String {
        write(
            SIGNER,
            &[&[self.holder.code()], &self.checking_key.to_bytes()],
        )
        .to_string()
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidText`] for another form and
    /// [`ResidentErrorV1::InvalidField`] for an unknown holder or a key that
    /// [`ResidentCheckingKeyV1::from_bytes`] refuses.
    pub fn from_text(text: &str) -> Result<Self, ResidentErrorV1> {
        let bytes = read::<33>(SIGNER, text)?;
        let mut fields = bytes.as_slice();
        let holder = take_holder(&mut fields)?;
        take(&mut fields)
            .and_then(ResidentCheckingKeyV1::from_bytes)
            .map(|checking_key| Self {
                holder,
                checking_key,
            })
    }
}

/// `pgcheck`: the check code that a holder's copy shows.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentCheckCodeTextV1 {
    pub holder: ResidentHolderV1,
    pub check_code: [u8; 5],
}

impl fmt::Debug for ResidentCheckCodeTextV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentCheckCodeTextV1")
            .field("holder", &self.holder)
            .field("check_code", &"<redacted>")
            .finish()
    }
}

impl ResidentCheckCodeTextV1 {
    #[must_use]
    pub fn to_text(self) -> String {
        write(CHECK, &[&[self.holder.code()], &self.check_code]).to_string()
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidText`] for another form and
    /// [`ResidentErrorV1::InvalidField`] for an unknown holder.
    pub fn from_text(text: &str) -> Result<Self, ResidentErrorV1> {
        let bytes = read::<6>(CHECK, text)?;
        let mut fields = bytes.as_slice();
        let holder = take_holder(&mut fields)?;
        take(&mut fields).map(|check_code| Self { holder, check_code })
    }
}

/// What the store notes about a holder's file ids.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentNotedV1 {
    /// A file id noted before the last one.
    Earlier { file_id: [u8; 16], number: u64 },
    /// The file id noted last.
    Last { file_id: [u8; 16], number: u64 },
    /// The store has noted no file id for this holder.
    Nothing,
}

/// `pgnoted`: one line of what the store notes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentNotedTextV1 {
    pub holder: ResidentHolderV1,
    pub noted: ResidentNotedV1,
}

impl ResidentNotedTextV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for a noted id of zeros.
    pub fn to_text(self) -> Result<String, ResidentErrorV1> {
        let (kind, file_id, number) = match self.noted {
            ResidentNotedV1::Earlier { file_id, number } => (0, file_id, number),
            ResidentNotedV1::Last { file_id, number } => (1, file_id, number),
            ResidentNotedV1::Nothing => (2, [0; 16], 0),
        };
        let text = write(
            NOTED,
            &[&[self.holder.code(), kind], &file_id, &number.to_be_bytes()],
        );
        Self::from_text(&text).map(|_| text.to_string())
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidText`] for another form and
    /// [`ResidentErrorV1::InvalidField`] for an unknown holder or kind, or an
    /// id or number that the kind does not allow.
    pub fn from_text(text: &str) -> Result<Self, ResidentErrorV1> {
        let bytes = read::<26>(NOTED, text)?;
        let mut fields = bytes.as_slice();
        let holder = take_holder(&mut fields)?;
        let [kind] = take(&mut fields)?;
        let file_id: [u8; 16] = take(&mut fields)?;
        let number = u64::from_be_bytes(take(&mut fields)?);
        let noted = match kind {
            0 => non_zero(file_id).map(|file_id| ResidentNotedV1::Earlier { file_id, number }),
            1 => non_zero(file_id).map(|file_id| ResidentNotedV1::Last { file_id, number }),
            2 => require(file_id == [0; 16] && number == 0).map(|()| ResidentNotedV1::Nothing),
            _ => Err(ResidentErrorV1::InvalidField),
        }?;
        Ok(Self { holder, noted })
    }
}

impl ResidentRecoveryPublicKeyV1 {
    /// The `pgpublic` text.
    #[must_use]
    pub fn to_text(self) -> String {
        write(PUBLIC, &[&self.to_bytes()]).to_string()
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidText`] for another form and the
    /// error of [`Self::from_bytes`].
    pub fn from_text(text: &str) -> Result<Self, ResidentErrorV1> {
        read::<32>(PUBLIC, text).and_then(|bytes| Self::from_bytes(*bytes))
    }
}

impl ResidentRecoveryKeyV1 {
    /// The `pgrecovery` text. It is the secret itself.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        write(RECOVERY, &[self.bytes()])
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidText`] for another form and the
    /// error of [`Self::from_bytes`].
    pub fn from_text(text: &str) -> Result<Self, ResidentErrorV1> {
        read::<32>(RECOVERY, text).and_then(|bytes| Self::from_bytes(*bytes))
    }
}
