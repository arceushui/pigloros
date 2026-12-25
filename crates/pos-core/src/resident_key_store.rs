//! Host-owned rows about resident keys and their store port.
//!
//! A row holds an assignment or a noted file id, never a key. The rows live
//! outside every Timeline, so no export reads them.

use std::num::NonZeroU64;

use thiserror::Error;

use crate::{EntityId, EventId, Hash, TimelineId};

/// Why a read or write of the resident key rows was refused.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentKeyStoreErrorV1 {
    #[error("resident key id or file id is zero")]
    ZeroId,
    #[error("resident key id has a row already")]
    Conflict,
    #[error("a person key row changes only with the key registry")]
    NeedsKeyRegistry,
    #[error("resident key row is not stored")]
    NotFound,
    #[error("resident key state cannot move backwards")]
    BackwardState,
    #[error("resident key row is erased only once destroyed")]
    NotDestroyed,
    #[error("resident key file number cannot go down")]
    NumberLowered,
    #[error("stored resident key row is damaged")]
    Damaged,
    #[error("resident key rows are unavailable")]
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentEndCauseV1 {
    Revoked,
    RanOut,
}

/// The class of an erasure request that the deletion log can record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentErasureClassV1 {
    PrivateSubjectData,
    ConsentedSharedData,
}

/// The Event reference of a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentGrantRefV1 {
    pub timeline: TimelineId,
    pub event: EventId,
}

/// What a key is assigned to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
            | Self::PersonData { person } => Some(person),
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

/// The state of a key row. It only moves towards `Destroyed`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ResidentKeyStateV1 {
    Active,
    DestructionPending,
    Destroyed,
}

/// The one row of one key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentKeyRowV1 {
    pub key_id: [u8; 16],
    pub assignment: ResidentKeyAssignmentV1,
    /// Whether the key stays out of the holder's copy.
    pub kept_out_of_copy: bool,
    pub state: ResidentKeyStateV1,
}

/// A key file id that the store has noted for a holder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentNotedFileV1 {
    pub file_id: [u8; 16],
    /// The highest number noted under this file id, if any was.
    pub number: Option<NonZeroU64>,
}

/// The host's rows about resident keys. No row holds key material.
///
/// Every write is durable when it returns.
pub trait ResidentKeyStorePortV1 {
    /// Store the row of a newly assigned key, which is active.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::ZeroId`] for a key id of zeros,
    /// [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key,
    /// [`ResidentKeyStoreErrorV1::Conflict`] for a key id that has a row, and
    /// [`ResidentKeyStoreErrorV1::Unavailable`] if the store cannot write.
    fn assign_resident_key(
        &mut self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Move a key's state forward. Naming its present state changes nothing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotFound`] without a row,
    /// [`ResidentKeyStoreErrorV1::NeedsKeyRegistry`] for a person key,
    /// [`ResidentKeyStoreErrorV1::BackwardState`] for an earlier state, and
    /// [`ResidentKeyStoreErrorV1::Unavailable`] if the store cannot write.
    fn advance_resident_key(
        &mut self,
        key_id: [u8; 16],
        state: ResidentKeyStateV1,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Erase the row of a destroyed key. A missing row stays missing.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::NotDestroyed`] for a row in another
    /// state, and [`ResidentKeyStoreErrorV1::Unavailable`] if the store cannot
    /// write.
    fn erase_resident_key(&mut self, key_id: [u8; 16]) -> Result<(), ResidentKeyStoreErrorV1>;

    /// The row of one key.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::Damaged`] for a row that does not decode
    /// and [`ResidentKeyStoreErrorV1::Unavailable`] if the store cannot read.
    fn resident_key(
        &self,
        key_id: [u8; 16],
    ) -> Result<Option<ResidentKeyRowV1>, ResidentKeyStoreErrorV1>;

    /// The rows of one holder's keys in `state`, ascending by key id.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::Damaged`] if any key row does not decode
    /// and [`ResidentKeyStoreErrorV1::Unavailable`] if the store cannot read.
    fn resident_keys(
        &self,
        holder: ResidentHolderV1,
        state: ResidentKeyStateV1,
    ) -> Result<Vec<ResidentKeyRowV1>, ResidentKeyStoreErrorV1>;

    /// Note a holder's key file id as the last one, with its confirmed number.
    ///
    /// The number is that of the last confirmed copy. Without one, a number
    /// noted before is kept.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::ZeroId`] for a file id of zeros,
    /// [`ResidentKeyStoreErrorV1::NumberLowered`] for a number below the one noted
    /// under this file id, and [`ResidentKeyStoreErrorV1::Unavailable`] if the
    /// store cannot write.
    fn note_resident_key_file(
        &mut self,
        holder: ResidentHolderV1,
        file_id: [u8; 16],
        number: Option<NonZeroU64>,
    ) -> Result<(), ResidentKeyStoreErrorV1>;

    /// Every file id noted for a holder, the last noted one first.
    ///
    /// # Errors
    /// Returns [`ResidentKeyStoreErrorV1::Damaged`] for a row that does not decode
    /// and [`ResidentKeyStoreErrorV1::Unavailable`] if the store cannot read.
    fn resident_key_files(
        &self,
        holder: ResidentHolderV1,
    ) -> Result<Vec<ResidentNotedFileV1>, ResidentKeyStoreErrorV1>;
}
