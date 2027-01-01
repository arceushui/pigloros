//! The files that hand over what one service's command needs from the other.

use std::fmt;

use pos_core::{
    EntityId, ResidentDestructionReasonV1, ResidentKeyAssignmentV1, ResidentKeyRowV1,
    ResidentKeyStateV1, ResidentNotedFileV1, ResidentRetentionEndV1, ResidentRoleV1,
    ResidentStartFactsV1, WallTime,
};

use super::{document, read_noted, read_room, read_time, write_noted, written};
use crate::resident::key_file::{read_ids, write_ids, write_optional};
use crate::resident::{
    ascending, encoded, read_id, read_list, read_magic, require, Cbor, Out, ResidentErrorV1,
};

const SWITCH_ON_MAGIC: [u8; 4] = *b"RSO1";
const FACTS_MAGIC: [u8; 4] = *b"RIF1";
const LOST_MAGIC: [u8; 4] = *b"RLK1";

/// `RSO1`, what the store says before the provenance keys are switched on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentSwitchOnFactsV1 {
    /// Whether the store has an erasure identity.
    pub erasure_identity: bool,
    /// Whether the store has noted a key file of the inference service.
    pub file_noted: bool,
    /// Whether any row of the inference service's keys is active.
    pub active_row: bool,
}

impl ResidentSwitchOnFactsV1 {
    #[must_use]
    pub fn to_bytes(self) -> Vec<u8> {
        encoded(|out| {
            out.magic(5, SWITCH_ON_MAGIC);
            out.boolean(self.erasure_identity);
            out.boolean(self.file_noted);
            out.boolean(self.active_row);
        })
        .to_vec()
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for no bytes and for more
    /// than 65 MiB, and [`ResidentErrorV1::InvalidEncoding`] for another
    /// layout.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        document(bytes, |reader| {
            read_magic(reader, 5, SWITCH_ON_MAGIC)?;
            Ok(Self {
                erasure_identity: reader.boolean()?,
                file_noted: reader.boolean()?,
                active_row: reader.boolean()?,
            })
        })
    }
}

/// `RIF1`, what the store knows for the key file of the inference service.
///
/// That holder's start, confirming a database and starting again judge a store
/// by this alone. Erasures, ended permissions and person rows are judged by
/// the Gateway's own start and have no place here.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentInferenceFactsV1 {
    /// The rows of the provenance keys in every state, ascending by key id.
    pub keys: Vec<ResidentKeyRowV1>,
    /// The rooms whose retention has ended and when, ascending by room.
    pub retentions: Vec<(EntityId, WallTime)>,
    /// The noted files, the last noted one first.
    pub files: Vec<ResidentNotedFileV1>,
    /// The store's highest time.
    pub highest_time: WallTime,
}

/// The debug form counts each list and shows no id.
impl fmt::Debug for ResidentInferenceFactsV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentInferenceFactsV1")
            .field("keys", &self.keys.len())
            .field("retentions", &self.retentions.len())
            .field("files", &self.files.len())
            .finish_non_exhaustive()
    }
}

impl ResidentInferenceFactsV1 {
    /// The part of the store's facts that the inference service is judged by.
    /// The store was asked for the facts of that holder.
    #[must_use]
    pub fn of(store: &ResidentStartFactsV1) -> Self {
        Self {
            keys: store.keys.clone(),
            retentions: store
                .retentions
                .iter()
                .map(|ending| (ending.room, ending.time))
                .collect(),
            files: store.files.clone(),
            highest_time: store.highest_time,
        }
    }

    /// The facts as the start check takes them, with nothing in the lists that
    /// have no place here. The endings name no keys: the check reads those of
    /// the rows.
    #[must_use]
    pub fn into_start_facts(self) -> ResidentStartFactsV1 {
        ResidentStartFactsV1 {
            keys: self.keys,
            person_records: Vec::new(),
            files: self.files,
            erasures: Vec::new(),
            ended_grants: Vec::new(),
            retentions: self
                .retentions
                .into_iter()
                .map(|(room, time)| ResidentRetentionEndV1 {
                    room,
                    time,
                    keys: Vec::new(),
                })
                .collect(),
            log_grants: Vec::new(),
            withdrawn: Vec::new(),
            repeats: Vec::new(),
            highest_time: self.highest_time,
            principal_actors: Vec::new(),
        }
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] above 65 MiB and
    /// [`ResidentErrorV1::InvalidField`] for a row of another role or with a
    /// reason other than the end of its room's retention, and for what
    /// [`Self::from_bytes`] refuses.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ResidentErrorV1> {
        // The layout has no place for another role or reason, so the reader
        // couldn't tell.
        require(self.keys.iter().all(is_provenance_row))
            .and_then(|()| written(|out| self.write(out), Self::from_bytes))
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for no bytes and for more
    /// than 65 MiB, [`ResidentErrorV1::InvalidEncoding`] for another layout,
    /// and [`ResidentErrorV1::InvalidField`] for an id of zeros, a noted
    /// number of zero, an unknown state, and rows or rooms that don't ascend.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        document(bytes, Self::read)
    }

    fn write(&self, out: &mut Out) {
        out.magic(6, FACTS_MAGIC);
        out.array(self.keys.len());
        for row in &self.keys {
            write_row(out, row);
        }
        out.array(self.retentions.len());
        for (room, time) in &self.retentions {
            out.array(2);
            out.byte_string(&room.inner().to_bytes());
            out.unsigned(time.as_micros());
        }
        out.array(self.files.len());
        for file in &self.files {
            write_noted(out, file);
        }
        out.unsigned(self.highest_time.as_micros());
    }

    fn read(reader: &mut Cbor<'_>) -> Result<Self, ResidentErrorV1> {
        read_magic(reader, 6, FACTS_MAGIC)?;
        let facts = Self {
            keys: read_list(reader, usize::MAX, read_row)?,
            retentions: read_list(reader, usize::MAX, |reader| {
                reader.fixed_array(2)?;
                Ok((read_room(reader)?, read_time(reader)?))
            })?,
            files: read_list(reader, usize::MAX, read_noted)?,
            highest_time: read_time(reader)?,
        };
        require(
            ascending(facts.keys.iter().map(|row| row.key_id))
                && ascending(facts.retentions.iter().map(|(room, _)| room)),
        )
        .map(|()| facts)
    }
}

/// Whether a row is of a provenance key and its reason, if it has one, is the
/// end of its room's retention.
fn is_provenance_row(row: &ResidentKeyRowV1) -> bool {
    let ended = row
        .assignment
        .room()
        .map(ResidentDestructionReasonV1::RetentionEnding);
    row.assignment.role() == ResidentRoleV1::Provenance
        && (row.reason.is_none() || row.reason == ended)
}

const fn state_code(state: ResidentKeyStateV1) -> u64 {
    match state {
        ResidentKeyStateV1::Active => 0,
        ResidentKeyStateV1::DestructionPending => 1,
        ResidentKeyStateV1::Destroyed => 2,
    }
}

const fn state_of(code: u64) -> Result<ResidentKeyStateV1, ResidentErrorV1> {
    match code {
        0 => Ok(ResidentKeyStateV1::Active),
        1 => Ok(ResidentKeyStateV1::DestructionPending),
        2 => Ok(ResidentKeyStateV1::Destroyed),
        _ => Err(ResidentErrorV1::InvalidField),
    }
}

/// Writes the row of a provenance key. Of its reason only that there is one:
/// [`is_provenance_row`] has allowed no other.
fn write_row(out: &mut Out, row: &ResidentKeyRowV1) {
    out.array(7);
    out.byte_string(&row.key_id);
    write_optional(out, row.assignment.room().as_ref(), |out, room| {
        out.byte_string(&room.inner().to_bytes());
    });
    out.boolean(row.kept_out_of_copy);
    out.unsigned(state_code(row.state));
    out.boolean(row.lost);
    out.boolean(row.reason.is_some());
    out.unsigned(row.highest_time_read.as_micros());
}

fn read_row(reader: &mut Cbor<'_>) -> Result<ResidentKeyRowV1, ResidentErrorV1> {
    reader.fixed_array(7)?;
    let key_id = read_id(reader)?;
    let room = read_room(reader)?;
    Ok(ResidentKeyRowV1 {
        key_id,
        assignment: ResidentKeyAssignmentV1::Provenance { room },
        kept_out_of_copy: reader.boolean()?,
        state: state_of(reader.unsigned()?)?,
        lost: reader.boolean()?,
        reason: reader
            .boolean()?
            .then_some(ResidentDestructionReasonV1::RetentionEnding(room)),
        highest_time_read: read_time(reader)?,
    })
}

/// `RLK1`, the provenance keys that starting again found lost, which a Gateway
/// command records.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentLostKeysV1 {
    /// In any order; they are sorted as they are written.
    pub key_ids: Vec<[u8; 16]>,
}

/// The debug form counts the keys and shows no id.
impl fmt::Debug for ResidentLostKeysV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentLostKeysV1")
            .field("key_ids", &self.key_ids.len())
            .finish()
    }
}

impl ResidentLostKeysV1 {
    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] above 65 MiB and
    /// [`ResidentErrorV1::InvalidField`] for an id of zeros and one that
    /// stands twice.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ResidentErrorV1> {
        written(
            |out| {
                out.magic(3, LOST_MAGIC);
                write_ids(out, &self.key_ids);
            },
            Self::from_bytes,
        )
    }

    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for no bytes and for more
    /// than 65 MiB, [`ResidentErrorV1::InvalidEncoding`] for another layout,
    /// and [`ResidentErrorV1::InvalidField`] for an id of zeros and ids that
    /// don't ascend.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        document(bytes, |reader| {
            read_magic(reader, 3, LOST_MAGIC)?;
            let key_ids = read_ids(reader)?;
            require(ascending(&key_ids)).map(|()| Self { key_ids })
        })
    }
}
