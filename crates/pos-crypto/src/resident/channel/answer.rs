//! What the inference service answers.

use std::collections::BTreeSet;
use std::fmt;

use pos_core::{ResidentHolderV1, ResidentNotedFileV1, ResidentRoleV1};

use super::{document, read_noted, read_only, retention_end, write_noted, written};
use crate::resident::key_file::{
    check_log, read_deletion, read_entry, read_optional, read_pair, write_deletion, write_log,
    write_optional, write_pair, ResidentDeletionV1, ResidentLogEntryV1, ResidentReceiptNoteV1,
    MAX_RESIDENT_KEYS,
};
use crate::resident::{
    ascending, holder_of, read_id, read_list, read_magic, require, role_of, Cbor, Out,
    ResidentErrorV1,
};

const MAGIC: [u8; 4] = *b"RCA1";

const HELLO: u64 = 0;
const MISSING: u64 = 1;
const UNREADABLE: u64 = 2;
const READ: u64 = 3;
const STALE: u64 = 4;
const BEGUN: u64 = 5;
const FINISHED: u64 = 6;
const STATE: u64 = 7;
const RESERVED: u64 = 8;
const DONE: u64 = 9;
const DESTROYED: u64 = 10;
const DOES_NOT_FIT: u64 = 11;

/// One key of the key file, without the key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentChannelKeyV1 {
    pub key_id: [u8; 16],
    /// Always [`ResidentRoleV1::Provenance`] here: another role is refused.
    pub role: ResidentRoleV1,
    pub handed_out: bool,
    pub kept_out_of_copy: bool,
}

/// The debug form shows no id.
impl fmt::Debug for ResidentChannelKeyV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentChannelKeyV1")
            .field("role", &self.role)
            .field("handed_out", &self.handed_out)
            .field("kept_out_of_copy", &self.kept_out_of_copy)
            .finish_non_exhaustive()
    }
}

/// What the key file says, without any key. Its holder is the inference
/// service.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentChannelFileV1 {
    pub file_id: [u8; 16],
    pub number: u64,
    pub dropped_through: u64,
    pub just_restored: bool,
    /// Whether the file stands in for its confirmed copy: there is none and
    /// none is begun.
    pub stands_in: bool,
    pub backup: bool,
    /// The number of the last confirmed copy, if there is one.
    pub confirmed_number: Option<u64>,
    /// In any order; they are sorted by id as they are written.
    pub keys: Vec<ResidentChannelKeyV1>,
    /// In any order; it is sorted as in the key file.
    pub log: Vec<ResidentLogEntryV1>,
    /// The numbers of the log entries that a confirmed copy, or the file that
    /// stands in for it, holds: each once and ascending.
    pub held_numbers: Vec<u64>,
}

/// The debug form counts each list and shows no id.
impl fmt::Debug for ResidentChannelFileV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentChannelFileV1")
            .field("number", &self.number)
            .field("keys", &self.keys.len())
            .field("log", &self.log.len())
            .finish_non_exhaustive()
    }
}

impl ResidentChannelFileV1 {
    fn write(&self, out: &mut Out) {
        out.array(10);
        out.byte_string(&self.file_id);
        out.unsigned(self.number);
        out.unsigned(self.dropped_through);
        out.boolean(self.just_restored);
        out.boolean(self.stands_in);
        out.boolean(self.backup);
        write_optional(out, self.confirmed_number.as_ref(), |out, number| {
            out.unsigned(*number);
        });
        let mut keys = self.keys.clone();
        keys.sort_unstable_by_key(|key| key.key_id);
        out.array(keys.len());
        for key in &keys {
            out.array(4);
            out.byte_string(&key.key_id);
            out.unsigned(u64::from(key.role.code()));
            out.boolean(key.handed_out);
            out.boolean(key.kept_out_of_copy);
        }
        write_log(out, &self.log);
        out.array(self.held_numbers.len());
        for number in &self.held_numbers {
            out.unsigned(*number);
        }
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        reader.fixed_array(10)?;
        let file = Self {
            file_id: read_id(reader)?,
            number: reader.unsigned()?,
            dropped_through: reader.unsigned()?,
            just_restored: reader.boolean()?,
            stands_in: reader.boolean()?,
            backup: reader.boolean()?,
            confirmed_number: read_optional(reader, Cbor::unsigned)?,
            keys: read_list(reader, MAX_RESIDENT_KEYS, read_key)?,
            log: read_list(reader, usize::MAX, read_entry)?,
            held_numbers: read_list(reader, usize::MAX, Cbor::unsigned)?,
        };
        file.check().map(|()| file)
    }

    fn check(&self) -> Result<(), ResidentErrorV1> {
        let logged: BTreeSet<u64> = self.log.iter().map(|entry| entry.number).collect();
        require(
            ascending(self.keys.iter().map(|key| key.key_id))
                && self.confirmed_number.is_none_or(|number| {
                    // A file with a confirmed copy never stands in for one.
                    number <= self.number && !self.stands_in
                })
                && ascending(&self.held_numbers)
                && self
                    .held_numbers
                    .iter()
                    .all(|number| logged.contains(number)),
        )
        .and_then(|()| {
            let numbers = (self.dropped_through, self.number);
            check_log(ResidentHolderV1::Inference, numbers, &self.log)
        })
    }
}

fn read_key(reader: &mut Cbor<'_>) -> Result<ResidentChannelKeyV1, ResidentErrorV1> {
    reader.fixed_array(4)?;
    let key = ResidentChannelKeyV1 {
        key_id: read_id(reader)?,
        role: role_of(reader.unsigned()?)?,
        handed_out: reader.boolean()?,
        kept_out_of_copy: reader.boolean()?,
    };
    require(key.role == ResidentRoleV1::Provenance).map(|()| key)
}

/// What a look at the second place found. With `writable`, a copy can be
/// written there now. The codes stand on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentChannelPlaceV1 {
    Away,
    /// It holds a copy that the holder may not replace.
    NotOurs,
    Empty {
        writable: bool,
    },
    /// It holds the copy that the holder confirmed last.
    Confirmed {
        writable: bool,
    },
    /// It holds another copy that the holder may replace.
    Replaceable {
        writable: bool,
    },
}

impl ResidentChannelPlaceV1 {
    fn write(self, out: &mut Out) {
        let (code, writable) = match self {
            Self::Away => (0, None),
            Self::NotOurs => (1, None),
            Self::Empty { writable } => (2, Some(writable)),
            Self::Confirmed { writable } => (3, Some(writable)),
            Self::Replaceable { writable } => (4, Some(writable)),
        };
        out.array(2);
        out.unsigned(code);
        write_optional(out, writable.as_ref(), |out, writable| {
            out.boolean(*writable);
        });
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        reader.fixed_array(2)?;
        match (reader.unsigned()?, read_optional(reader, Cbor::boolean)?) {
            (0, None) => Ok(Self::Away),
            (1, None) => Ok(Self::NotOurs),
            (2, Some(writable)) => Ok(Self::Empty { writable }),
            (3, Some(writable)) => Ok(Self::Confirmed { writable }),
            (4, Some(writable)) => Ok(Self::Replaceable { writable }),
            _ => Err(ResidentErrorV1::InvalidField),
        }
    }
}

/// How the keys of a started holder stand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentChannelStateV1 {
    /// How many keys can be reserved now.
    pub ready: u64,
    /// What the store has to note, if anything is due.
    pub note: Option<ResidentNotedFileV1>,
    /// The latest receipt for this file id.
    pub receipt: Option<ResidentReceiptNoteV1>,
    /// The log entries of deletions that aren't final.
    pub deletions_not_final: u64,
    /// Whether the check code of the copy was entered.
    pub backup_proven: bool,
    /// What the last look found, if there was one.
    pub second_place: Option<ResidentChannelPlaceV1>,
    /// Whether the key file is so long that no key is made.
    pub full: bool,
}

impl ResidentChannelStateV1 {
    fn write(&self, out: &mut Out) {
        out.array(7);
        out.unsigned(self.ready);
        write_optional(out, self.note.as_ref(), write_noted);
        write_optional(out, self.receipt.as_ref(), |out, receipt| {
            write_pair(out, receipt.number, receipt.time);
        });
        out.unsigned(self.deletions_not_final);
        out.boolean(self.backup_proven);
        write_optional(out, self.second_place.as_ref(), |out, place| {
            place.write(out);
        });
        out.boolean(self.full);
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        reader.fixed_array(7)?;
        Ok(Self {
            ready: reader.unsigned()?,
            note: read_optional(reader, read_noted)?,
            receipt: read_optional(reader, read_receipt)?,
            deletions_not_final: reader.unsigned()?,
            backup_proven: reader.boolean()?,
            second_place: read_optional(reader, ResidentChannelPlaceV1::read)?,
            full: reader.boolean()?,
        })
    }
}

fn read_receipt(reader: &mut Cbor<'_>) -> Result<ResidentReceiptNoteV1, ResidentErrorV1> {
    read_pair(reader).and_then(|(number, time)| {
        require(number != 0).map(|()| ResidentReceiptNoteV1 { number, time })
    })
}

/// `RCA1`, one answer of the inference service.
#[derive(Clone, Eq, PartialEq)]
pub enum ResidentChannelAnswerV1 {
    /// The holder is the inference service: another one is refused.
    Hello {
        holder: ResidentHolderV1,
    },
    /// To a start: there is no key file.
    Missing,
    /// To a start: there is one that can't be used.
    Unreadable,
    /// To a start: what the file says, and what a fresh look at its second
    /// place found, or none without a backup.
    Read {
        file: ResidentChannelFileV1,
        second_place: Option<ResidentChannelPlaceV1>,
    },
    /// The file isn't the one that the plan was made for. Nothing was written,
    /// and the Gateway starts again.
    Stale,
    /// The file part is written but for these deletions, which didn't fit.
    /// The keys that they name stay.
    Begun {
        left: Vec<ResidentDeletionV1>,
    },
    /// The start is finished, and the store has to note this.
    Finished {
        note: ResidentNotedFileV1,
    },
    State(ResidentChannelStateV1),
    /// The reserved key, or none if none is left.
    Reserved {
        key_id: Option<[u8; 16]>,
    },
    /// The key is handed out or released.
    Done,
    /// The keys are destroyed. The note is there if the deletion is final.
    Destroyed {
        note: Option<ResidentNotedFileV1>,
    },
    /// The deletion doesn't fit the key file, and its keys stay.
    DoesNotFit,
}

/// The debug form shows the kind of answer and no id.
impl fmt::Debug for ResidentChannelAnswerV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentChannelAnswerV1")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl ResidentChannelAnswerV1 {
    const fn kind(&self) -> u64 {
        match self {
            Self::Hello { .. } => HELLO,
            Self::Missing => MISSING,
            Self::Unreadable => UNREADABLE,
            Self::Read { .. } => READ,
            Self::Stale => STALE,
            Self::Begun { .. } => BEGUN,
            Self::Finished { .. } => FINISHED,
            Self::State(_) => STATE,
            Self::Reserved { .. } => RESERVED,
            Self::Done => DONE,
            Self::Destroyed { .. } => DESTROYED,
            Self::DoesNotFit => DOES_NOT_FIT,
        }
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] above 65 MiB and for more
    /// keys than a key file holds, and [`ResidentErrorV1::InvalidField`] for
    /// what [`Self::from_bytes`] refuses.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ResidentErrorV1> {
        written(|out| self.write(out), Self::from_bytes)
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for no bytes, for more than
    /// 65 MiB, for more keys than a key file holds and for a log entry of more
    /// members than any has, [`ResidentErrorV1::InvalidEncoding`] for another
    /// layout or an unknown kind, and [`ResidentErrorV1::InvalidField`] for
    /// what no key file of the inference service can say, an id of zeros, a
    /// number of zero where there has to be one, and an unknown code.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        document(bytes, Self::read)
    }

    fn write(&self, out: &mut Out) {
        out.magic(4, MAGIC);
        out.unsigned(self.kind());
        match self {
            Self::Hello { holder } => {
                out.array(1);
                out.unsigned(u64::from(holder.code()));
            }
            Self::Missing | Self::Unreadable | Self::Stale | Self::Done | Self::DoesNotFit => {
                out.array(0);
            }
            Self::Read { file, second_place } => {
                out.array(2);
                file.write(out);
                write_optional(out, second_place.as_ref(), |out, place| place.write(out));
            }
            Self::Begun { left } => {
                out.array(left.len());
                for deletion in left {
                    write_deletion(out, deletion);
                }
            }
            Self::Finished { note } => write_noted(out, note),
            Self::State(state) => state.write(out),
            Self::Reserved { key_id } => {
                out.array(1);
                write_optional(out, key_id.as_ref(), |out, id| out.byte_string(id));
            }
            Self::Destroyed { note } => {
                out.array(1);
                write_optional(out, note.as_ref(), write_noted);
            }
        }
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        read_magic(reader, 4, MAGIC)?;
        match reader.unsigned()? {
            HELLO => read_only(reader, read_holder).map(|holder| Self::Hello { holder }),
            MISSING => reader.fixed_array(0).map(|()| Self::Missing),
            UNREADABLE => reader.fixed_array(0).map(|()| Self::Unreadable),
            READ => Self::read_file(reader),
            STALE => reader.fixed_array(0).map(|()| Self::Stale),
            BEGUN => read_list(reader, usize::MAX, read_left).map(|left| Self::Begun { left }),
            FINISHED => read_noted(reader).map(|note| Self::Finished { note }),
            kind => Self::read_use(reader, kind),
        }
    }

    fn read_file(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        reader.fixed_array(2)?;
        Ok(Self::Read {
            file: ResidentChannelFileV1::read(reader)?,
            second_place: read_optional(reader, ResidentChannelPlaceV1::read)?,
        })
    }

    /// Reads what is answered only once a start is finished.
    fn read_use(reader: &mut Cbor<'_>, kind: u64) -> Result<Self, ResidentErrorV1> {
        match kind {
            STATE => ResidentChannelStateV1::read(reader).map(Self::State),
            RESERVED => read_only(reader, |reader| read_optional(reader, read_id))
                .map(|key_id| Self::Reserved { key_id }),
            DONE => reader.fixed_array(0).map(|()| Self::Done),
            DESTROYED => read_only(reader, |reader| read_optional(reader, read_noted))
                .map(|note| Self::Destroyed { note }),
            DOES_NOT_FIT => reader.fixed_array(0).map(|()| Self::DoesNotFit),
            _ => Err(ResidentErrorV1::InvalidEncoding),
        }
    }
}

fn read_holder(reader: &mut Cbor<'_>) -> Result<ResidentHolderV1, ResidentErrorV1> {
    reader
        .unsigned()
        .and_then(holder_of)
        .and_then(|holder| require(holder == ResidentHolderV1::Inference).map(|()| holder))
}

fn read_left(reader: &mut Cbor<'_>) -> Result<ResidentDeletionV1, ResidentErrorV1> {
    read_deletion(reader).and_then(|deletion| retention_end(&deletion).map(|()| deletion))
}
