//! Host-owned records about resident keys and their store port.
//!
//! A record holds an assignment, a note or a time, never a key. The records
//! live outside every Timeline, so no export reads them.

use std::{fmt, num::NonZeroU64};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::{
    AppendDedupScope, ConsentAppendPermit, CoreError, EntityId, ErasureReferenceV1, Event,
    EventDraft, EventId, GatewayRevisionKeyV1, Hash, KeyDestructionRequestV1, KeyIdentityV1,
    TimelineId, WallTime,
};

/// Why a read or write of the resident key records was refused.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentKeyStoreErrorV1 {
    #[error("resident key id or file id is zero")]
    ZeroId,
    #[error("resident key row or note differs from the stored one")]
    Conflict,
    #[error("a person key row changes only with the key registry")]
    NeedsKeyRegistry,
    #[error("the resident key is not a person key")]
    NotPersonKey,
    #[error("the person already has a key that isn't destroyed")]
    PersonHasKey,
    #[error("resident key row is not stored")]
    NotFound,
    #[error("resident key state cannot move backwards")]
    BackwardState,
    #[error("resident key row is erased only once destroyed")]
    NotDestroyed,
    #[error("resident key file number cannot go down")]
    NumberLowered,
    #[error("no later erasure with a receipt has repeated the noted one")]
    NotRepeated,
    #[error("the room's retention has ended")]
    RetentionEnded,
    #[error("no recorded reason covers the key's destruction")]
    NoDestructionReason,
    #[error("the grant's permission has ended")]
    GrantEnded,
    #[error("the grant already has a memory key that is not destroyed")]
    GrantHasKey,
    #[error("the room already has a provenance key that is not destroyed")]
    RoomHasKey,
    #[error("the person was erased after the given time was read")]
    ErasedSince,
    #[error("the given time is above the store's highest time")]
    TimeNotRead,
    #[error("stored resident key record is damaged")]
    Damaged,
    #[error("resident key records are unavailable")]
    Unavailable,
}

/// Refuse a key id or file id of sixteen zero bytes.
///
/// # Errors
/// Returns [`ResidentKeyStoreErrorV1::ZeroId`] for such an id.
pub fn ensure_resident_id_v1(id: [u8; 16]) -> Result<(), ResidentKeyStoreErrorV1> {
    if id == [0; 16] {
        Err(ResidentKeyStoreErrorV1::ZeroId)
    } else {
        Ok(())
    }
}

/// The service that holds a key file.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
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

    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Gateway),
            1 => Some(Self::Inference),
            _ => None,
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

    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Provenance),
            1 => Some(Self::RoomSpeech),
            2 => Some(Self::PersonSpeech),
            3 => Some(Self::Memory),
            4 => Some(Self::PersonData),
            _ => None,
        }
    }
}

/// Refuse a person key, whose row changes only with its key registry record.
///
/// # Errors
/// Returns [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for that role.
pub fn ensure_standalone_resident_role_v1(
    role: ResidentRoleV1,
) -> Result<(), ResidentKeyStoreErrorV1> {
    if role == ResidentRoleV1::PersonData {
        Err(ResidentKeyStoreErrorV1::NeedsKeyRegistry)
    } else {
        Ok(())
    }
}

/// Why a permission ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ResidentEndCauseV1 {
    Revoked,
    RanOut,
}

impl ResidentEndCauseV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Revoked => 0,
            Self::RanOut => 1,
        }
    }

    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Revoked),
            1 => Some(Self::RanOut),
            _ => None,
        }
    }
}

/// The class of an erasure request that the deletion log can record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ResidentErasureClassV1 {
    PrivateSubjectData,
    ConsentedSharedData,
}

impl ResidentErasureClassV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PrivateSubjectData => 0,
            Self::ConsentedSharedData => 1,
        }
    }

    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::PrivateSubjectData),
            1 => Some(Self::ConsentedSharedData),
            _ => None,
        }
    }
}

/// The Event reference of a grant.
#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ResidentGrantRefV1 {
    pub timeline: TimelineId,
    pub event: EventId,
}

/// The debug form names no Timeline and no Event.
impl fmt::Debug for ResidentGrantRefV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentGrantRefV1")
            .finish_non_exhaustive()
    }
}

/// What a key is assigned to.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub enum ResidentKeyAssignmentV1 {
    Provenance {
        room: EntityId,
    },
    RoomSpeech {
        room: EntityId,
    },
    PersonSpeech {
        room: EntityId,
        person: EntityId,
    },
    Memory {
        room: EntityId,
        person: EntityId,
        grant: ResidentGrantRefV1,
        grant_digest: Hash,
    },
    PersonData {
        person: EntityId,
        /// The epoch of the key in the key registry. The person and the epoch
        /// name one row and one registry record.
        epoch: u64,
    },
}

impl ResidentKeyAssignmentV1 {
    #[must_use]
    pub const fn role(self) -> ResidentRoleV1 {
        match self {
            Self::Provenance { .. } => ResidentRoleV1::Provenance,
            Self::RoomSpeech { .. } => ResidentRoleV1::RoomSpeech,
            Self::PersonSpeech { .. } => ResidentRoleV1::PersonSpeech,
            Self::Memory { .. } => ResidentRoleV1::Memory,
            Self::PersonData { .. } => ResidentRoleV1::PersonData,
        }
    }

    /// The service whose key file has the key: the role decides it.
    #[must_use]
    pub const fn holder(self) -> ResidentHolderV1 {
        match self {
            Self::Provenance { .. } => ResidentHolderV1::Inference,
            _ => ResidentHolderV1::Gateway,
        }
    }

    #[must_use]
    pub const fn room(self) -> Option<EntityId> {
        match self {
            Self::Provenance { room }
            | Self::RoomSpeech { room }
            | Self::PersonSpeech { room, .. }
            | Self::Memory { room, .. } => Some(room),
            Self::PersonData { .. } => None,
        }
    }

    #[must_use]
    pub const fn person(self) -> Option<EntityId> {
        match self {
            Self::PersonSpeech { person, .. }
            | Self::Memory { person, .. }
            | Self::PersonData { person, .. } => Some(person),
            Self::Provenance { .. } | Self::RoomSpeech { .. } => None,
        }
    }

    /// The grant that a memory key serves and its digest.
    #[must_use]
    pub const fn grant(self) -> Option<(ResidentGrantRefV1, Hash)> {
        match self {
            Self::Memory {
                grant,
                grant_digest,
                ..
            } => Some((grant, grant_digest)),
            _ => None,
        }
    }
}

/// The debug form shows the role and no id.
impl fmt::Debug for ResidentKeyAssignmentV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentKeyAssignmentV1")
            .field("role", &self.role())
            .finish_non_exhaustive()
    }
}

/// The state of a key row. It only moves towards `Destroyed`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum ResidentKeyStateV1 {
    Active,
    DestructionPending,
    Destroyed,
}

/// The recorded reason that a key is destroyed for.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub enum ResidentDestructionReasonV1 {
    /// A frozen erasure of the row's person, by its request.
    Erasure(ErasureReferenceV1),
    /// The noted ending of the grant that the row serves.
    GrantEnding(ResidentGrantRefV1),
    /// The noted end of the retention of the row's room.
    RetentionEnding(EntityId),
    /// The deletion log names the row's person key: the digest of that entry,
    /// which is the authorization of the key registry record.
    LogEntry(Hash),
}

impl ResidentDestructionReasonV1 {
    const fn kind(self) -> &'static str {
        match self {
            Self::Erasure(_) => "Erasure(..)",
            Self::GrantEnding(_) => "GrantEnding(..)",
            Self::RetentionEnding(_) => "RetentionEnding(..)",
            Self::LogEntry(_) => "LogEntry(..)",
        }
    }
}

/// The debug form names the kind of reason and no id.
impl fmt::Debug for ResidentDestructionReasonV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.kind())
    }
}

/// Why a person key is destroyed, with the authorization that the key registry
/// records for it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ResidentPersonDestructionV1 {
    /// A frozen erasure of the person, by its request, under the authorization
    /// of the erasure's step.
    Erasure {
        request: ErasureReferenceV1,
        authorization: Hash,
    },
    /// The deletion log names the key: the digest of that entry.
    LogEntry(Hash),
}

/// The debug form names the kind of reason and no id or digest.
impl fmt::Debug for ResidentPersonDestructionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Erasure { .. } => "Erasure(..)",
            Self::LogEntry(_) => "LogEntry(..)",
        })
    }
}

impl ResidentPersonDestructionV1 {
    /// The reason that the key's row records.
    #[must_use]
    pub const fn reason(self) -> ResidentDestructionReasonV1 {
        match self {
            Self::Erasure { request, .. } => ResidentDestructionReasonV1::Erasure(request),
            Self::LogEntry(digest) => ResidentDestructionReasonV1::LogEntry(digest),
        }
    }

    /// The authorization that the key registry records.
    #[must_use]
    pub const fn authorization(self) -> Hash {
        match self {
            Self::Erasure { authorization, .. } => authorization,
            Self::LogEntry(digest) => digest,
        }
    }
}

/// The state of a person key's registry record.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ResidentPersonRecordStateV1 {
    Active,
    /// Its destruction has begun under this authorization.
    DestructionPending(Hash),
    Destroyed,
}

/// The debug form holds no authorization digest.
impl fmt::Debug for ResidentPersonRecordStateV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Active => "Active",
            Self::DestructionPending(_) => "DestructionPending(..)",
            Self::Destroyed => "Destroyed",
        })
    }
}

impl ResidentPersonRecordStateV1 {
    /// The state that the key's row has to be in.
    #[must_use]
    pub const fn key_state(self) -> ResidentKeyStateV1 {
        match self {
            Self::Active => ResidentKeyStateV1::Active,
            Self::DestructionPending(_) => ResidentKeyStateV1::DestructionPending,
            Self::Destroyed => ResidentKeyStateV1::Destroyed,
        }
    }
}

/// One key registry record of a person key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentPersonRecordV1 {
    /// None if the record's owner names no person.
    pub person: Option<EntityId>,
    pub epoch: u64,
    pub state: ResidentPersonRecordStateV1,
}

/// The debug form names no person.
impl fmt::Debug for ResidentPersonRecordV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentPersonRecordV1")
            .field("epoch", &self.epoch)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The one row of one key.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentKeyRowV1 {
    pub key_id: [u8; 16],
    pub assignment: ResidentKeyAssignmentV1,
    /// Whether the key stays out of the holder's copy.
    pub kept_out_of_copy: bool,
    pub state: ResidentKeyStateV1,
    /// Whether the key was lost rather than destroyed on purpose.
    pub lost: bool,
    /// Why the row was made `destruction-pending`, also once it is destroyed.
    /// A row that never was pending has none.
    pub reason: Option<ResidentDestructionReasonV1>,
    /// The store's highest time that the caller read before it assigned the
    /// key. An erasure covers the key only if it froze at a higher one.
    pub highest_time_read: WallTime,
}

/// The debug form shows the role and the state and no id.
impl fmt::Debug for ResidentKeyRowV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentKeyRowV1")
            .field("role", &self.assignment.role())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// A key file id that the store has noted for a holder.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentNotedFileV1 {
    pub file_id: [u8; 16],
    /// The highest number noted under this file id, if any was.
    pub number: Option<NonZeroU64>,
}

/// The debug form shows the number and no id.
impl fmt::Debug for ResidentNotedFileV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentNotedFileV1")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

/// An erasure whose log entry a confirmed copy holds.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentLoggedErasureV1 {
    pub request: ErasureReferenceV1,
    pub person: EntityId,
    /// The time of the erasure's entry in the log.
    pub time: WallTime,
}

/// The debug form names no one.
impl fmt::Debug for ResidentLoggedErasureV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentLoggedErasureV1")
            .finish_non_exhaustive()
    }
}

/// A holder's key file as noted, with what its confirmed copy holds.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentFileNoteV1 {
    /// The file id and the number of the last confirmed copy.
    pub file: ResidentNotedFileV1,
    pub logged_erasures: Vec<ResidentLoggedErasureV1>,
    /// The grants whose ends the confirmed copy holds.
    pub logged_grants: Vec<ResidentGrantRefV1>,
}

/// The debug form counts the logged entries and shows no id.
impl fmt::Debug for ResidentFileNoteV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentFileNoteV1")
            .field("number", &self.file.number)
            .field("logged_erasures", &self.logged_erasures.len())
            .field("logged_grants", &self.logged_grants.len())
            .finish_non_exhaustive()
    }
}

/// A permission that the log ends and whose grant the store does not hold.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentWithdrawnV1 {
    pub room: EntityId,
    pub person: EntityId,
    pub grant: ResidentGrantRefV1,
    pub grant_digest: Hash,
    /// The time of the permission's entry in the log.
    pub time: WallTime,
}

/// The debug form names no one.
impl fmt::Debug for ResidentWithdrawnV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentWithdrawnV1")
            .finish_non_exhaustive()
    }
}

/// What names one erasure request.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentErasureIdentityV1 {
    pub request: ErasureReferenceV1,
    pub erasure_id: Ulid,
    pub person: EntityId,
    pub class: ResidentErasureClassV1,
}

/// The debug form shows the class and no id.
impl fmt::Debug for ResidentErasureIdentityV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentErasureIdentityV1")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// An erasure that the store holds as frozen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentStoredErasureV1 {
    pub identity: ResidentErasureIdentityV1,
    /// The time of the freeze; none for a freeze that no time was noted for.
    pub time: Option<WallTime>,
    /// Whether it has its first receipt.
    pub receipt: bool,
    /// Whether it is noted as logged.
    pub logged: bool,
}

/// An erasure of the log that has to be asked for again.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentRepeatNoteV1 {
    pub identity: ResidentErasureIdentityV1,
    /// The time of the erasure's entry in the log.
    pub time: WallTime,
}

/// A noted erasure to be repeated, as the store keeps it.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentRepeatV1 {
    pub note: ResidentRepeatNoteV1,
    /// The erasures of that person and class that were frozen at the note.
    pub frozen_then: Vec<ErasureReferenceV1>,
}

/// The debug form counts the earlier erasures and shows no id.
impl fmt::Debug for ResidentRepeatV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentRepeatV1")
            .field("note", &self.note)
            .field("frozen_then", &self.frozen_then.len())
            .finish_non_exhaustive()
    }
}

/// A `remember` grant whose end the store noted.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentEndedGrantV1 {
    pub grant: ResidentGrantRefV1,
    pub room: EntityId,
    pub person: EntityId,
    pub grant_digest: Hash,
    pub cause: ResidentEndCauseV1,
    pub time: WallTime,
    /// Whether the end is noted as logged.
    pub logged: bool,
}

/// The debug form shows the cause and no id.
impl fmt::Debug for ResidentEndedGrantV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentEndedGrantV1")
            .field("cause", &self.cause)
            .field("logged", &self.logged)
            .finish_non_exhaustive()
    }
}

/// The end of a room's retention.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResidentRetentionEndV1 {
    pub room: EntityId,
    pub time: WallTime,
    /// The keys that the end of the retention destroys, ascending. A key that
    /// was pending for another reason is among them, and its log entry is that
    /// reason's.
    pub keys: Vec<[u8; 16]>,
}

/// The debug form counts the keys and shows no id.
impl fmt::Debug for ResidentRetentionEndV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentRetentionEndV1")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// A grant that the deletion log names.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentLogGrantV1 {
    pub grant: ResidentGrantRefV1,
    pub digest: Hash,
}

/// The debug form names no grant and no digest.
impl fmt::Debug for ResidentLogGrantV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentLogGrantV1")
            .finish_non_exhaustive()
    }
}

/// How the store holds a grant that the log names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentGrantStandingV1 {
    /// The store has no grant Event with that reference and digest.
    NotHeld,
    /// The store shows the permission as given.
    Given,
    Ended,
}

/// What a start check asks the store.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentStartQueryV1 {
    pub holder: ResidentHolderV1,
    pub log_grants: Vec<ResidentLogGrantV1>,
    /// The Local Principal's root grant, if the host has one.
    pub principal_grant: Option<Hash>,
}

/// The debug form counts the grants and shows no id or digest.
impl fmt::Debug for ResidentStartQueryV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStartQueryV1")
            .field("holder", &self.holder)
            .field("log_grants", &self.log_grants.len())
            .field("principal_grant", &self.principal_grant.is_some())
            .finish_non_exhaustive()
    }
}

/// What the store knows for the start check of one holder's key file.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentStartFactsV1 {
    /// The rows of the holder's keys in every state, ascending by key id.
    pub keys: Vec<ResidentKeyRowV1>,
    /// The key registry record of each person key, for the Gateway's holder:
    /// each has to have its row, and each person key row its record.
    pub person_records: Vec<ResidentPersonRecordV1>,
    /// The holder's noted files, the last noted one first.
    pub files: Vec<ResidentNotedFileV1>,
    /// Every frozen erasure.
    pub erasures: Vec<ResidentStoredErasureV1>,
    pub ended_grants: Vec<ResidentEndedGrantV1>,
    pub retentions: Vec<ResidentRetentionEndV1>,
    /// One standing for each grant of the query, in its order.
    pub log_grants: Vec<ResidentGrantStandingV1>,
    pub withdrawn: Vec<ResidentWithdrawnV1>,
    pub repeats: Vec<ResidentRepeatV1>,
    pub highest_time: WallTime,
    /// The persons that the Local Principal record names.
    pub principal_actors: Vec<EntityId>,
}

/// The debug form counts each list and shows no id.
impl fmt::Debug for ResidentStartFactsV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStartFactsV1")
            .field("keys", &self.keys.len())
            .field("person_records", &self.person_records.len())
            .field("files", &self.files.len())
            .field("erasures", &self.erasures.len())
            .field("ended_grants", &self.ended_grants.len())
            .field("retentions", &self.retentions.len())
            .field("log_grants", &self.log_grants.len())
            .field("withdrawn", &self.withdrawn.len())
            .field("repeats", &self.repeats.len())
            .field("principal_actors", &self.principal_actors.len())
            .finish_non_exhaustive()
    }
}

/// The store actions of one start check.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentStartActionsV1 {
    pub holder: ResidentHolderV1,
    /// The greatest time in the key file's log, or zero.
    pub highest_time: WallTime,
    /// Keys whose rows become `destroyed`, from any state. The key file's
    /// deletion log is the reason, so the store asks for no recorded one.
    pub destroyed: Vec<[u8; 16]>,
    /// Keys to record as lost.
    pub lost: Vec<[u8; 16]>,
    pub withdrawn: Vec<ResidentWithdrawnV1>,
    pub repeats: Vec<ResidentRepeatNoteV1>,
    pub file: ResidentFileNoteV1,
}

/// The debug form counts each list and shows no id.
impl fmt::Debug for ResidentStartActionsV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStartActionsV1")
            .field("holder", &self.holder)
            .field("destroyed", &self.destroyed.len())
            .field("lost", &self.lost.len())
            .field("withdrawn", &self.withdrawn.len())
            .field("repeats", &self.repeats.len())
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

/// A record that a store adapter keeps as CBOR.
pub trait ResidentRecordV1: DeserializeOwned + Serialize {}

impl<T: ResidentRecordV1> ResidentRecordV1 for Vec<T> {}
impl ResidentRecordV1 for WallTime {}
impl ResidentRecordV1 for ResidentGrantRefV1 {}
impl ResidentRecordV1 for ResidentKeyRowV1 {}
impl ResidentRecordV1 for ResidentNotedFileV1 {}
impl ResidentRecordV1 for ResidentLoggedErasureV1 {}
impl ResidentRecordV1 for ResidentWithdrawnV1 {}
impl ResidentRecordV1 for ResidentRepeatV1 {}
impl ResidentRecordV1 for ResidentEndedGrantV1 {}
impl ResidentRecordV1 for ResidentRetentionEndV1 {}

/// The host's records about resident keys. No record holds key material.
///
/// Every method is one transaction, and a write is durable when it returns.
/// Every method can return [`ResidentKeyStoreErrorV1::Damaged`] for a stored
/// record that does not decode and [`ResidentKeyStoreErrorV1::Unavailable`]
/// if the store cannot read or write.
pub trait ResidentKeyStorePortV1 {
    /// Store the row of a newly assigned key, which is active.
    ///
    /// `highest_time_read` is [`Self::resident_highest_time`] as the caller
    /// read it before it checked the person and before it read anything that
    /// the key will protect. A person's key is refused if a frozen erasure of
    /// their private data has a higher time, with or without its receipt. The
    /// check of the person stays the caller's: the store can't verify it or
    /// the order of the read.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::ZeroId`] for a key id of zeros,
    /// [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key, which
    /// [`Self::assign_resident_person_key`] assigns,
    /// [`ResidentKeyStoreErrorV1::Conflict`] for a key id that was accepted
    /// before, also if its row is erased since,
    /// [`ResidentKeyStoreErrorV1::RetentionEnded`] for a room whose retention
    /// ending is noted, [`ResidentKeyStoreErrorV1::GrantEnded`] for a memory
    /// key of a grant whose ending is noted,
    /// [`ResidentKeyStoreErrorV1::GrantHasKey`] for a memory key of a grant,
    /// by its reference, that has a key that is not destroyed,
    /// [`ResidentKeyStoreErrorV1::RoomHasKey`] for a provenance key of a room
    /// that has one that is not destroyed, which the caller uses instead,
    /// [`ResidentKeyStoreErrorV1::TimeNotRead`] for a time above the store's
    /// highest one and [`ResidentKeyStoreErrorV1::ErasedSince`] for a person
    /// erased since that time.
    fn assign_resident_key(
        &mut self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
        highest_time_read: WallTime,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Make a key `destruction-pending` for a reason that the store has
    /// recorded, and keep that reason in its row.
    ///
    /// An erasure covers a key if it is frozen, of private subject data, of
    /// the row's person and has a time above the row's. A grant ending covers the key that serves the grant,
    /// and the end of a room's retention the keys of the room. A row has one
    /// reason: naming it again changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key,
    /// [`ResidentKeyStoreErrorV1::Conflict`] for a row with another reason,
    /// [`ResidentKeyStoreErrorV1::BackwardState`] for a row that was destroyed
    /// without one and [`ResidentKeyStoreErrorV1::NoDestructionReason`] if the
    /// store has not recorded the named reason or it does not cover the key.
    fn begin_resident_key_destruction(
        &mut self,
        key_id: [u8; 16],
        reason: ResidentDestructionReasonV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Record a `destruction-pending` key as `destroyed`. A destroyed key
    /// stays as it is.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key and
    /// [`ResidentKeyStoreErrorV1::NoDestructionReason`] for an active key.
    fn finish_resident_key_destruction(
        &mut self,
        key_id: [u8; 16],
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Record a key as lost and its row as `destroyed`.
    ///
    /// A lost key is gone already, so it needs no reason. Recording it again
    /// changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key and
    /// [`ResidentKeyStoreErrorV1::BackwardState`] for a row that was destroyed
    /// on purpose.
    fn record_resident_key_lost(&mut self, key_id: [u8; 16])
        -> Result<(), ResidentKeyStoreErrorV1>;

    /// Erase the row of a destroyed key. A missing row stays missing.
    ///
    /// The store goes on knowing that the key id was accepted. A person key's
    /// row stays as long as its key registry record.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key
    /// and [`ResidentKeyStoreErrorV1::NotDestroyed`] for a row in another
    /// state.
    fn erase_resident_key(&mut self, key_id: [u8; 16]) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Store the row of a newly assigned person key together with its key
    /// registry record, and return the key's epoch.
    ///
    /// The epoch is the next one of the person in the key registry, and
    /// `material_digest` is the key's fingerprint there. A person key is never
    /// kept out of the copy. `highest_time_read` is as for
    /// [`Self::assign_resident_key`].
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::ZeroId`] for a key id or person of
    /// zeros, [`ResidentKeyStoreErrorV1::Conflict`] for a key id that was
    /// accepted before or a fingerprint that the registry has,
    /// [`ResidentKeyStoreErrorV1::TimeNotRead`] and
    /// [`ResidentKeyStoreErrorV1::ErasedSince`] as for a room's key and
    /// [`ResidentKeyStoreErrorV1::PersonHasKey`] while a key of the person
    /// isn't destroyed, also one that is pending.
    fn assign_resident_person_key(
        &mut self,
        key_id: [u8; 16],
        person: EntityId,
        material_digest: Hash,
        highest_time_read: WallTime,
    ) -> Result<u64, ResidentKeyStoreErrorV1>;

    /// Make a person key and its registry record `destruction-pending`, and
    /// keep the reason in the row.
    ///
    /// An erasure has to cover the key as it covers a room's. The store can't
    /// read the deletion log, so it takes the digest of a log entry as it is
    /// and records it as the authorization. Naming the same reason and
    /// authorization again changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NotPersonKey`] for another key,
    /// [`ResidentKeyStoreErrorV1::Damaged`] if the row and the record differ,
    /// [`ResidentKeyStoreErrorV1::Conflict`] for a row with another reason or
    /// a record with another authorization,
    /// [`ResidentKeyStoreErrorV1::BackwardState`] for a row that was destroyed
    /// without a reason and [`ResidentKeyStoreErrorV1::NoDestructionReason`]
    /// for an erasure that does not cover the key.
    fn begin_resident_person_key_destruction(
        &mut self,
        key_id: [u8; 16],
        destruction: ResidentPersonDestructionV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Record a `destruction-pending` person key and its registry record as
    /// `destroyed`, under the authorization that the record has. A destroyed
    /// key stays as it is.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NotPersonKey`] for another key,
    /// [`ResidentKeyStoreErrorV1::Damaged`] if the row and the record differ
    /// and [`ResidentKeyStoreErrorV1::NoDestructionReason`] for an active key.
    fn finish_resident_person_key_destruction(
        &mut self,
        key_id: [u8; 16],
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Record a person key as lost, and its row and registry record as
    /// `destroyed`.
    ///
    /// The record goes through both steps of a destruction, under the digest
    /// of the lost key, or under the authorization that a pending record
    /// already has. In the same transaction the person's revision rows become
    /// tombstones and their export seals lose their content, because no key
    /// may open either; the answer is how many revision rows did. Recording
    /// it again changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NotPersonKey`] for another key,
    /// [`ResidentKeyStoreErrorV1::Damaged`] if the row and the record differ
    /// and [`ResidentKeyStoreErrorV1::BackwardState`] for a row that was
    /// destroyed on purpose.
    fn record_resident_person_key_lost(
        &mut self,
        key_id: [u8; 16],
    ) -> Result<usize, ResidentKeyStoreErrorV1>;

    /// Turn the revision rows of a person key's person into tombstones, take
    /// the content of their export seals, and answer how many revision rows
    /// there were.
    ///
    /// For a key that no key file has any more but that is destroyed later, by
    /// its own authorization: the key's row and its registry record stay as
    /// they are. The tombstones and erased seals are those of
    /// [`Self::record_resident_person_key_lost`], in one transaction.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NotPersonKey`] for another key,
    /// [`ResidentKeyStoreErrorV1::Damaged`] if the row and the record differ
    /// and [`ResidentKeyStoreErrorV1::BackwardState`] for a destroyed key,
    /// whose person may have rows under a later one.
    fn tombstone_resident_person_revisions(
        &mut self,
        key_id: [u8; 16],
    ) -> Result<usize, ResidentKeyStoreErrorV1>;

    /// The row of one key.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_key(
        &self,
        key_id: [u8; 16],
    ) -> Result<Option<ResidentKeyRowV1>, ResidentKeyStoreErrorV1>;

    /// The rows of one holder's keys in `state`, ascending by key id.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_keys(
        &self,
        holder: ResidentHolderV1,
        state: ResidentKeyStateV1,
    ) -> Result<Vec<ResidentKeyRowV1>, ResidentKeyStoreErrorV1>;

    /// Note a holder's key file id as the last one, with its confirmed number,
    /// and the erasures and grants that are now logged.
    ///
    /// Without a number, one noted before is kept. Each logged erasure takes
    /// away the withdrawal notes of its person that are earlier than the
    /// higher of its two times.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::ZeroId`] for a file id of zeros and
    /// [`ResidentKeyStoreErrorV1::NumberLowered`] for a number below the one
    /// noted under this file id.
    fn note_resident_key_file(
        &mut self,
        holder: ResidentHolderV1,
        note: &ResidentFileNoteV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Every file id noted for a holder, the last noted one first.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_key_files(
        &self,
        holder: ResidentHolderV1,
    ) -> Result<Vec<ResidentNotedFileV1>, ResidentKeyStoreErrorV1>;

    /// The highest time of the store: every freeze and ending that it has
    /// noted is at or below it.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_highest_time(&self) -> Result<WallTime, ResidentKeyStoreErrorV1>;

    /// The time noted for the freeze of `request`, if one is noted.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_freeze_time(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<WallTime>, ResidentKeyStoreErrorV1>;

    /// Raise the highest time to `time`. It never goes down.
    ///
    /// # Errors
    /// Returns the errors of any write.
    fn raise_resident_highest_time(
        &mut self,
        time: WallTime,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Note a withdrawn permission. Noting it again changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::Conflict`] if the grant has another
    /// note.
    fn note_resident_withdrawal(
        &mut self,
        withdrawn: &ResidentWithdrawnV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Note an erasure to be repeated, with the erasures of its person and
    /// class that are frozen now. Noting it again changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::Conflict`] if the request has another
    /// note.
    fn note_resident_erasure_to_repeat(
        &mut self,
        note: &ResidentRepeatNoteV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Take away the note of an erasure to be repeated, once another has
    /// repeated it. A missing note stays missing.
    ///
    /// Another erasure repeats it if it is of the same person and class, has
    /// its first receipt, and was not frozen when the note was written or
    /// froze at a time above the logged one.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotRepeated`] while no erasure does.
    fn end_resident_erasure_to_repeat(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// End a room's retention: its active rows become `destruction-pending`
    /// for that end, and the time of the ending is noted with the ids of its
    /// keys that are not destroyed. A row that is pending keeps its reason.
    ///
    /// A room whose ending is noted keeps the first one. The ending of a room
    /// without such a key is noted with no key id, so that no key is assigned
    /// to it later.
    ///
    /// # Errors
    /// Returns the errors of any write.
    fn end_resident_room_retention(
        &mut self,
        room: EntityId,
    ) -> Result<ResidentRetentionEndV1, ResidentKeyStoreErrorV1>;

    /// Append the `consent.revoked.v1` that ends a `remember` grant and note
    /// that ending, in one transaction.
    ///
    /// The note keeps `room`, `cause`, the subject of the revocation, the
    /// digest of the grant and the time, for the log entry of a grant that has
    /// no key. A grant whose ending is noted keeps the first one.
    ///
    /// The append is that of
    /// [`EventStore::append_unshared_consent_revocation`](crate::EventStore),
    /// with its checks.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] if the draft names no grant on the
    /// Timeline or the ending cannot be noted, and the errors of the append,
    /// also for a commit that fails.
    fn append_resident_grant_ending(
        &mut self,
        timeline: TimelineId,
        draft: &EventDraft,
        room: EntityId,
        cause: ResidentEndCauseV1,
        permit: ConsentAppendPermit,
        cleanup_scope: AppendDedupScope,
    ) -> Result<Vec<Event>, CoreError>;

    /// The frozen erasure of the ERQ1 request `request`; `None` for a
    /// request that the store doesn't hold as frozen.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_stored_erasure(
        &self,
        request: ErasureReferenceV1,
    ) -> Result<Option<ResidentStoredErasureV1>, ResidentKeyStoreErrorV1>;

    /// What the store knows for one holder's start check.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_start_facts(
        &self,
        query: &ResidentStartQueryV1,
    ) -> Result<ResidentStartFactsV1, ResidentKeyStoreErrorV1>;

    /// Carry out the store actions of a start check, all or none. The highest
    /// time is raised first.
    ///
    /// # Errors
    /// Returns the errors of the single writes that it is made of.
    fn apply_resident_start(
        &mut self,
        actions: &ResidentStartActionsV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;
}

/// What the key file step of a person key's destruction needs.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentPersonKeyRemovalV1 {
    pub key_id: [u8; 16],
    pub person: EntityId,
    /// The erasure that the row's reason names, with the time of its freeze.
    /// None if the reason is a log entry, which named the key before. A step
    /// that succeeds then promises only that the key is out of the file and
    /// out of memory.
    pub erasure: Option<(ResidentErasureIdentityV1, WallTime)>,
}

/// The debug form names no key, person or erasure.
impl fmt::Debug for ResidentPersonKeyRemovalV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentPersonKeyRemovalV1")
            .finish_non_exhaustive()
    }
}

/// A person key whose destruction has begun for an erasure's step.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentPersonErasureStepV1 {
    pub removal: ResidentPersonKeyRemovalV1,
    /// The destruction that the key's registry record is pending under.
    pub destruction: KeyDestructionRequestV1,
}

/// The debug form names no key or person.
impl fmt::Debug for ResidentPersonErasureStepV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentPersonErasureStepV1")
            .finish_non_exhaustive()
    }
}

/// The person key rows as the erasure step of the key registry uses them.
pub trait ResidentPersonErasurePortV1 {
    /// The row of the person key that is registered as `identity`; none if
    /// the store has no such row.
    ///
    /// # Errors
    /// Returns the errors of any read.
    fn resident_person_key(
        &self,
        identity: KeyIdentityV1,
    ) -> Result<Option<ResidentKeyRowV1>, ResidentKeyStoreErrorV1>;

    /// Make the row and the registry record of that key
    /// `destruction-pending` for the frozen erasure `request` under
    /// `authorization`, in one transaction. A key that is already pending is
    /// not begun again: it keeps its reason and the authorization of its
    /// record, which the answer names. So a repeat changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row, and the
    /// errors of
    /// [`ResidentKeyStorePortV1::begin_resident_person_key_destruction`];
    /// [`ResidentKeyStoreErrorV1::BackwardState`] for a destroyed key.
    fn begin_resident_person_erasure(
        &mut self,
        identity: KeyIdentityV1,
        request: ErasureReferenceV1,
        authorization: Hash,
    ) -> Result<ResidentPersonErasureStepV1, ResidentKeyStoreErrorV1>;
}

/// Why the key file step of a person key's destruction did not succeed. The
/// key stays `destruction-pending`, and the step can be run again.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentKeyRemovalErrorV1 {
    /// The deletion is not final, and only dropped log entries help.
    #[error("the deletion log entry does not fit the key file")]
    DoesNotFit,
    /// The write failed or its outcome is unknown. Try again.
    #[error("the key file is unavailable")]
    Unavailable,
}

/// The kind code of an export seal's person row, which is no revision code.
pub const EXPORT_SEAL_PERSON_ROW_KIND_V1: u8 = 3;

/// What one person row holds, as the row names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonRowKeyV1 {
    /// A Preference or `OptionSpec` revision.
    Revision(GatewayRevisionKeyV1),
    /// The export seal of this ID.
    ExportSeal([u8; 16]),
}

impl PersonRowKeyV1 {
    /// The row's kind code: the revision's family, or 3 for an export seal.
    #[must_use]
    pub const fn kind_code(self) -> u8 {
        match self {
            Self::Revision(key) => key.kind().code(),
            Self::ExportSeal(_) => EXPORT_SEAL_PERSON_ROW_KIND_V1,
        }
    }

    /// The revision's resource ID, or the seal's ID.
    #[must_use]
    pub const fn resource_id(self) -> [u8; 16] {
        match self {
            Self::Revision(key) => key.resource_id(),
            Self::ExportSeal(seal_id) => seal_id,
        }
    }

    /// The revision number, which is 1 for an export seal.
    #[must_use]
    pub const fn revision(self) -> NonZeroU64 {
        match self {
            Self::Revision(key) => key.revision(),
            Self::ExportSeal(_) => NonZeroU64::MIN,
        }
    }
}

impl From<GatewayRevisionKeyV1> for PersonRowKeyV1 {
    fn from(key: GatewayRevisionKeyV1) -> Self {
        Self::Revision(key)
    }
}

/// The person key of one stored row and what the row holds.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ResidentPersonRowKeyV1 {
    pub key_id: [u8; 16],
    pub person: EntityId,
    pub epoch: u64,
    pub revision: PersonRowKeyV1,
}

/// The debug form shows the epoch and no id.
impl fmt::Debug for ResidentPersonRowKeyV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentPersonRowKeyV1")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Why the holder of the key file did not seal or open a person row.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentPersonRowErrorV1 {
    /// The row or its content doesn't fit its key and revision.
    #[error("the person row is refused under its key")]
    Refused,
    /// The holder can't use the key now.
    #[error("the key file is unavailable")]
    Unavailable,
}

/// The work of the key file's holder with person keys: the key file step of a
/// destruction, and the rows that are encrypted under them.
///
/// The host calls each method inside one store command. An implementation
/// must not call the store or the erasure gate, or wait for anyone who does,
/// and nobody may hold the key file holder's lock across a store command.
pub trait ResidentKeyFilePortV1: Send + Sync {
    /// Write the key file without the key and with its log entry, and wipe
    /// the key from memory.
    ///
    /// Success promises that the key is durably out of the key file and wiped
    /// from memory. For a removal that names an erasure it also promises that
    /// the erasure's entry is durably in the log. It never promises that the
    /// copy is confirmed. A repeat succeeds the same way, also for a key that
    /// the file no longer holds.
    ///
    /// The host calls this with the erasure fence held.
    ///
    /// # Errors
    /// Returns [`ResidentKeyRemovalErrorV1`].
    fn remove_person_key(
        &self,
        removal: &ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1>;

    /// Encrypt `content` as the `PersonRowV1` of `row`.
    ///
    /// # Errors
    /// Returns [`ResidentPersonRowErrorV1`].
    fn seal_person_row(
        &self,
        row: &ResidentPersonRowKeyV1,
        content: &[u8],
    ) -> Result<Vec<u8>, ResidentPersonRowErrorV1>;

    /// Decrypt the stored `PersonRowV1` bytes `sealed` of `row`.
    ///
    /// # Errors
    /// Returns [`ResidentPersonRowErrorV1`]; no plaintext is released then.
    fn open_person_row(
        &self,
        row: &ResidentPersonRowKeyV1,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ResidentPersonRowErrorV1>;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::GatewayRevisionKindV1;

    #[test]
    fn a_person_row_names_a_revision_or_an_export_seal() {
        let number = NonZeroU64::MIN.saturating_add(8);
        for (family, code) in [
            (GatewayRevisionKindV1::Preference, 1),
            (GatewayRevisionKindV1::OptionSpec, 2),
        ] {
            let revision = GatewayRevisionKeyV1::new(family, [4; 16], number);
            let row = PersonRowKeyV1::from(revision);
            assert_eq!(row, PersonRowKeyV1::Revision(revision));
            assert_eq!(row.kind_code(), code);
            assert_eq!(row.resource_id(), [4; 16]);
            assert_eq!(row.revision(), number);
        }
        let seal = PersonRowKeyV1::ExportSeal([5; 16]);
        assert_eq!(seal.kind_code(), 3);
        assert_eq!(seal.resource_id(), [5; 16]);
        assert_eq!(seal.revision(), NonZeroU64::MIN);
    }
}
