//! What the Gateway asks.

use std::fmt;
use std::num::NonZeroU64;

use pos_core::WallTime;

use super::{document, read_non_zero, read_only, retention_end, written};
use crate::resident::key_file::{
    read_ids, read_optional, read_unnumbered_entry, write_ids, write_optional,
    write_unnumbered_entry, ResidentDeletionV1,
};
use crate::resident::{
    ascending, read_id, read_list, read_magic, require, Cbor, Out, ResidentErrorV1,
};

const MAGIC: [u8; 4] = *b"RCQ1";

const HELLO: u64 = 0;
const START: u64 = 1;
const BEGIN: u64 = 2;
const FINISH: u64 = 3;
const REFUSED: u64 = 4;
const SYNC: u64 = 5;
const RESERVE: u64 = 6;
const HAND_OUT: u64 = 7;
const RELEASE: u64 = 8;
const DESTROY: u64 = 9;

/// What a start writes into the key file, and which file the check accepted.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentChannelFilePlanV1 {
    pub file_id: [u8; 16],
    pub number: u64,
    /// Ends of retention that the log may lack, in the order to write them,
    /// each with the time that the store recorded.
    pub log: Vec<(ResidentDeletionV1, WallTime)>,
    /// Keys to destroy, in any order.
    pub destroy: Vec<[u8; 16]>,
    /// Keys to mark as handed out, in any order.
    pub mark: Vec<[u8; 16]>,
}

/// The debug form counts each list and shows no id.
impl fmt::Debug for ResidentChannelFilePlanV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentChannelFilePlanV1")
            .field("number", &self.number)
            .field("log", &self.log.len())
            .field("destroy", &self.destroy.len())
            .field("mark", &self.mark.len())
            .finish_non_exhaustive()
    }
}

impl ResidentChannelFilePlanV1 {
    fn write(&self, out: &mut Out) {
        out.array(5);
        out.byte_string(&self.file_id);
        out.unsigned(self.number);
        out.array(self.log.len());
        for (deletion, time) in &self.log {
            write_unnumbered_entry(out, *time, deletion);
        }
        write_ids(out, &self.destroy);
        write_ids(out, &self.mark);
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        reader.fixed_array(5)?;
        let plan = Self {
            file_id: read_id(reader)?,
            number: reader.unsigned()?,
            log: read_list(reader, usize::MAX, read_retention_end)?,
            destroy: read_ids(reader)?,
            mark: read_ids(reader)?,
        };
        require(ascending(&plan.destroy) && ascending(&plan.mark)).map(|()| plan)
    }
}

fn read_retention_end(
    reader: &mut Cbor<'_>,
) -> Result<(ResidentDeletionV1, WallTime), ResidentErrorV1> {
    read_unnumbered_entry(reader).and_then(|entry| retention_end(&entry.0).map(|()| entry))
}

/// Why the Gateway's check refused a start. The codes stand on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentChannelRefusalV1 {
    StoreDamaged,
    KeyFileLostOrOld,
    CopyNotOurs,
    DatabaseTooOld,
    UnknownHandedOutKeys(NonZeroU64),
    KeysLost(NonZeroU64),
}

impl ResidentChannelRefusalV1 {
    fn write(self, out: &mut Out) {
        let (code, count) = match self {
            Self::StoreDamaged => (0, None),
            Self::KeyFileLostOrOld => (1, None),
            Self::CopyNotOurs => (2, None),
            Self::DatabaseTooOld => (3, None),
            Self::UnknownHandedOutKeys(count) => (4, Some(count)),
            Self::KeysLost(count) => (5, Some(count)),
        };
        out.array(2);
        out.unsigned(code);
        write_optional(out, count.as_ref(), |out, count| out.unsigned(count.get()));
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        reader.fixed_array(2)?;
        match (reader.unsigned()?, read_optional(reader, read_non_zero)?) {
            (0, None) => Ok(Self::StoreDamaged),
            (1, None) => Ok(Self::KeyFileLostOrOld),
            (2, None) => Ok(Self::CopyNotOurs),
            (3, None) => Ok(Self::DatabaseTooOld),
            (4, Some(count)) => Ok(Self::UnknownHandedOutKeys(count)),
            (5, Some(count)) => Ok(Self::KeysLost(count)),
            _ => Err(ResidentErrorV1::InvalidField),
        }
    }
}

/// `RCQ1`, one question of the Gateway.
#[derive(Clone, Eq, PartialEq)]
pub enum ResidentChannelRequestV1 {
    /// Which holder is there. The version of both sides is the document's.
    Hello,
    /// Open the key file anew and say what there is of it.
    Start,
    /// Write the file part of the plan that the check made.
    Begin(ResidentChannelFilePlanV1),
    /// The store has applied its part: finish the start.
    Finish,
    /// The check refused the start. Nothing changes and the connection ends,
    /// so this one has no answer.
    Refused(ResidentChannelRefusalV1),
    /// Say how the keys stand. `noted` is the number that the store has noted
    /// for this file id.
    Sync { noted: Option<NonZeroU64> },
    /// Reserve a ready key, or one that stays out of the copy.
    Reserve { kept_out_of_copy: bool },
    /// The row of this key is committed.
    HandOut { key_id: [u8; 16] },
    /// The store has no row of this key.
    Release { key_id: [u8; 16] },
    /// Destroy the keys of an ended retention, which the store has recorded at
    /// this time.
    Destroy {
        deletion: ResidentDeletionV1,
        time: WallTime,
    },
}

/// The debug form shows the kind of question and no id.
impl fmt::Debug for ResidentChannelRequestV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentChannelRequestV1")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl ResidentChannelRequestV1 {
    const fn kind(&self) -> u64 {
        match self {
            Self::Hello => HELLO,
            Self::Start => START,
            Self::Begin(_) => BEGIN,
            Self::Finish => FINISH,
            Self::Refused(_) => REFUSED,
            Self::Sync { .. } => SYNC,
            Self::Reserve { .. } => RESERVE,
            Self::HandOut { .. } => HAND_OUT,
            Self::Release { .. } => RELEASE,
            Self::Destroy { .. } => DESTROY,
        }
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] above 65 MiB and
    /// [`ResidentErrorV1::InvalidField`] for what [`Self::from_bytes`] refuses.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ResidentErrorV1> {
        written(|out| self.write(out), Self::from_bytes)
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for no bytes, for more than
    /// 65 MiB and for a log entry of more members than any has,
    /// [`ResidentErrorV1::InvalidEncoding`] for another layout or an unknown
    /// kind, and [`ResidentErrorV1::InvalidField`] for an id of zeros, key ids
    /// that don't ascend, an unknown refusal or one with a wrong count, a
    /// noted number of zero, and a deletion other than the end of a retention
    /// with its keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        document(bytes, Self::read)
    }

    fn write(&self, out: &mut Out) {
        out.magic(4, MAGIC);
        out.unsigned(self.kind());
        match self {
            Self::Hello | Self::Start | Self::Finish => out.array(0),
            Self::Begin(plan) => plan.write(out),
            Self::Refused(refusal) => refusal.write(out),
            Self::Sync { noted } => {
                out.array(1);
                write_optional(out, noted.as_ref(), |out, number| {
                    out.unsigned(number.get());
                });
            }
            Self::Reserve { kept_out_of_copy } => {
                out.array(1);
                out.boolean(*kept_out_of_copy);
            }
            Self::HandOut { key_id } | Self::Release { key_id } => {
                out.array(1);
                out.byte_string(key_id);
            }
            Self::Destroy { deletion, time } => {
                out.array(1);
                write_unnumbered_entry(out, *time, deletion);
            }
        }
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        read_magic(reader, 4, MAGIC)?;
        match reader.unsigned()? {
            HELLO => reader.fixed_array(0).map(|()| Self::Hello),
            START => reader.fixed_array(0).map(|()| Self::Start),
            BEGIN => ResidentChannelFilePlanV1::read(reader).map(Self::Begin),
            FINISH => reader.fixed_array(0).map(|()| Self::Finish),
            REFUSED => ResidentChannelRefusalV1::read(reader).map(Self::Refused),
            kind => Self::read_use(reader, kind),
        }
    }

    /// Reads what is asked only once a start is finished.
    fn read_use(reader: &mut Cbor<'_>, kind: u64) -> Result<Self, ResidentErrorV1> {
        match kind {
            SYNC => read_only(reader, |reader| read_optional(reader, read_non_zero))
                .map(|noted| Self::Sync { noted }),
            RESERVE => read_only(reader, Cbor::boolean)
                .map(|kept_out_of_copy| Self::Reserve { kept_out_of_copy }),
            HAND_OUT => read_only(reader, read_id).map(|key_id| Self::HandOut { key_id }),
            RELEASE => read_only(reader, read_id).map(|key_id| Self::Release { key_id }),
            DESTROY => read_only(reader, read_retention_end)
                .map(|(deletion, time)| Self::Destroy { deletion, time }),
            _ => Err(ResidentErrorV1::InvalidEncoding),
        }
    }
}
