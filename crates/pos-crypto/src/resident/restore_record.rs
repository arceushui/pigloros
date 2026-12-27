//! `RKR1`, the note that a restore leaves beside the key file.

use std::fmt;

use pos_core::{ResidentHolderV1, WallTime};

use super::key_file::ResidentReceiptNoteV1;
use super::{encoded, holder_of, read_id, read_magic, require, Cbor, Out, ResidentErrorV1};

const MAGIC: [u8; 4] = *b"RKR1";

/// The longest record that a reader accepts.
pub const MAX_RESIDENT_RESTORE_RECORD_BYTES: usize = 96;

/// What a restore did. It holds no secret and proves nothing.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentRestoreRecordV1 {
    pub holder: ResidentHolderV1,
    /// The copy's file id.
    pub file_id: [u8; 16],
    /// The copy's number.
    pub number: u64,
    /// When the restore ran.
    pub time: WallTime,
    /// The id of the recovery key that the copy was sealed to.
    pub recovery_key_id: [u8; 32],
    /// The latest receipt, or none if the operator said there was none.
    pub receipt: Option<ResidentReceiptNoteV1>,
}

impl fmt::Debug for ResidentRestoreRecordV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentRestoreRecordV1")
            .field("holder", &self.holder)
            .field("number", &self.number)
            .field("time", &self.time)
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

impl ResidentRestoreRecordV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::InvalidField`] for an id of zeros, the
    /// number zero, or a receipt with the number zero or one higher than the
    /// copy's.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ResidentErrorV1> {
        self.checked()
            .map(|()| encoded(|out| self.write(out)).to_vec())
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for more bytes than a
    /// record has, [`ResidentErrorV1::InvalidEncoding`] for another layout,
    /// and [`ResidentErrorV1::InvalidField`] for an unknown holder and what
    /// [`Self::to_bytes`] refuses.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        if bytes.len() > MAX_RESIDENT_RESTORE_RECORD_BYTES {
            return Err(ResidentErrorV1::BoundsExceeded);
        }
        let mut reader = Cbor::new(bytes);
        read_magic(&mut reader, 8, MAGIC)?;
        let record = Self {
            holder: holder_of(reader.unsigned()?)?,
            file_id: read_id(&mut reader)?,
            number: reader.unsigned()?,
            time: WallTime::from_micros(reader.unsigned()?),
            recovery_key_id: reader.bytes()?,
            receipt: read_receipt(&mut reader)?,
        };
        reader.finish()?;
        record.checked().map(|()| record)
    }

    fn checked(&self) -> Result<(), ResidentErrorV1> {
        let of_the_copy =
            |receipt: ResidentReceiptNoteV1| (1..=self.number).contains(&receipt.number);
        require(self.file_id != [0; 16] && self.number != 0 && self.receipt.is_none_or(of_the_copy))
    }

    fn write(&self, out: &mut Out) {
        out.magic(8, MAGIC);
        out.unsigned(u64::from(self.holder.code()));
        out.byte_string(&self.file_id);
        out.unsigned(self.number);
        out.unsigned(self.time.as_micros());
        out.byte_string(&self.recovery_key_id);
        match self.receipt {
            Some(receipt) => {
                out.array(2);
                out.unsigned(receipt.number);
                out.unsigned(receipt.time.as_micros());
            }
            None => out.null(),
        }
    }
}

fn read_receipt(reader: &mut Cbor<'_>) -> Result<Option<ResidentReceiptNoteV1>, ResidentErrorV1> {
    if reader.null() {
        return Ok(None);
    }
    reader.fixed_array(2)?;
    let number = reader.unsigned()?;
    let time = WallTime::from_micros(reader.unsigned()?);
    Ok(Some(ResidentReceiptNoteV1 { number, time }))
}
