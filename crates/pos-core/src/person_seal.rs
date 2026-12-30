//! The port through which a store encrypts what people do under their own key.
//!
//! No key byte and no derived key crosses it: the service that holds the keys
//! takes plaintext and what it belongs to, and gives sealed bytes back.
//!
//! A store calls the port inside one of its own commands. Locks are taken in
//! one order, the store's and then the service's: an implementation never calls
//! the store or waits for anyone who does, and holds its own lock for one call
//! at the longest.

use std::rc::Rc;
use std::sync::Arc;
use std::{borrow::Borrow, fmt};

use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    CoreError, EntityId, EventId, Kind, ResidentKeyAssignmentV1, ResidentKeyRowV1,
    ResidentKeyStateV1, SchemaVersion, Seq, TimelineId,
};

/// Why the key service did not seal or open.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PersonSealErrorV1 {
    /// The key is pending, destroyed or lost.
    #[error("the person key is not active")]
    KeyNotActive,
    /// The service can't use the key now.
    #[error("the person key service is unavailable")]
    Unavailable,
    /// The bytes or their context don't fit the key; nothing is released.
    #[error("refused under the person key")]
    Refused,
}

/// The salt of one person record, stored in clear with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersonRecordSaltV1([u8; 32]);

impl PersonRecordSaltV1 {
    /// A new salt from the random generator that `fill` reads.
    ///
    /// # Errors
    /// Returns the error of `fill`.
    pub fn drawn<E>(fill: fn(&mut [u8]) -> Result<(), E>) -> Result<Self, E> {
        let mut bytes = [0; 32];
        fill(&mut bytes).map(|()| Self(bytes))
    }

    /// The salt that a stored record holds. A test-support store also builds
    /// the salt that it computes from a row's identity this way.
    #[must_use]
    pub const fn from_stored_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes to store and to encode.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8; 32]> for PersonRecordSaltV1 {
    fn borrow(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The person key that something is stored under, without any key byte.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PersonKeyRefV1 {
    pub key_id: [u8; 16],
    pub person: EntityId,
    pub epoch: u64,
}

/// The debug form shows the epoch and no id.
impl fmt::Debug for PersonKeyRefV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersonKeyRefV1")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The key that a store's key row names, if the row lets it be used.
///
/// # Errors
/// Returns [`PersonSealErrorV1::Refused`] for a row that isn't a key of
/// `person`, or of `epoch` if one is given, and
/// [`PersonSealErrorV1::KeyNotActive`] for a key that isn't active.
pub fn person_key_of_row_v1(
    person: EntityId,
    epoch: Option<u64>,
    row: &ResidentKeyRowV1,
) -> Result<PersonKeyRefV1, PersonSealErrorV1> {
    match row.assignment {
        ResidentKeyAssignmentV1::PersonData {
            person: of,
            epoch: at,
        } if of == person && epoch.is_none_or(|wanted| wanted == at) => {
            if row.state == ResidentKeyStateV1::Active {
                Ok(PersonKeyRefV1 {
                    key_id: row.key_id,
                    person,
                    epoch: at,
                })
            } else {
                Err(PersonSealErrorV1::KeyNotActive)
            }
        }
        _ => Err(PersonSealErrorV1::Refused),
    }
}

/// What the payload of one stored Event is bound to, besides its key.
#[derive(Clone, Copy, Debug)]
pub struct PersonEventHeaderV1<'a> {
    pub timeline: TimelineId,
    pub seq: Seq,
    pub event: EventId,
    pub entity: EntityId,
    pub event_type: &'a Kind,
    pub schema_version: SchemaVersion,
}

/// One column of a row's primary key, as the store holds it.
#[derive(Clone, Copy, Debug)]
pub enum PersonKeyColumnV1<'a> {
    Integer(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

/// Which row one row record belongs to.
#[derive(Clone, Copy, Debug)]
pub struct PersonRecordRefV1<'a> {
    pub timeline: TimelineId,
    pub table: &'a str,
    /// The primary-key columns in the order of the schema.
    pub row_key: &'a [PersonKeyColumnV1<'a>],
}

/// A group of digest columns in which equal digests are stored as equal bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonColumnV1 {
    /// Dependency node digests of one Timeline.
    Node(TimelineId),
    /// Result artifact digests of one Timeline.
    Artifact(TimelineId),
    /// Location message fingerprints, on whichever Timeline of the person.
    Location,
}

/// The Tick's record whose node and edge rows are sealed under one derivation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersonTickRefV1 {
    pub timeline: TimelineId,
    pub generation: u64,
    pub tick: u64,
}

/// The table of one row of a Tick's record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonTickTableV1 {
    Nodes,
    Edges,
}

/// One row of a Tick's record.
#[derive(Clone, Copy, Debug)]
pub struct PersonTickRowRefV1<'a> {
    pub table: PersonTickTableV1,
    /// The primary-key columns in the order of the schema.
    pub row_key: &'a [PersonKeyColumnV1<'a>],
    /// The row's place in the record, counted in the order of its table.
    pub position: u64,
}

/// The service that holds the person keys.
pub trait PersonSealPortV1: Send + Sync {
    /// The key of `person`'s data: of `epoch`, or without one the key that new
    /// things of the person are written under.
    ///
    /// `row` is what the store's key rows say: the row of the person and epoch,
    /// or without an epoch the person's row of the highest epoch. The service
    /// doesn't read the store itself.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn person_key(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        row: Option<&ResidentKeyRowV1>,
    ) -> Result<PersonKeyRefV1, PersonSealErrorV1>;

    /// Lend `key` to one store command, which drops the session when it ends.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn lend(&self, key: &PersonKeyRefV1)
        -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1>;
}

/// One person key, lent to one store command.
///
/// Whatever the session derives from the key lives no longer than it does.
pub trait PersonSealSessionV1 {
    /// Seal the payload of an Event.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn seal_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1>;

    /// Open the stored payload of an Event that must be of this session's key.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn open_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1>;

    /// Seal all random-salt values of one row as one record, with a new salt at
    /// each call.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn seal_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1>;

    /// Open a row record.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn open_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1>;

    /// Encrypt a digest of a joined or searched column: equal digests give
    /// equal bytes, so a search encrypts what it looks for.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn seal_column(
        &self,
        column: PersonColumnV1,
        digest: &[u8; 32],
    ) -> Result<[u8; 48], PersonSealErrorV1>;

    /// Decrypt what [`Self::seal_column`] made.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn open_column(
        &self,
        column: PersonColumnV1,
        sealed: &[u8],
    ) -> Result<[u8; 32], PersonSealErrorV1>;

    /// The keyed digest that stands for the plain digest of a room request.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn room_request_mac(&self, digest: &[u8; 32]) -> Result<[u8; 32], PersonSealErrorV1>;

    /// Begin to seal the rows of one Tick's record, under a salt that the call
    /// draws.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn seal_tick(
        &self,
        tick: &PersonTickRefV1,
    ) -> Result<Box<dyn PersonTickWriterV1 + '_>, PersonSealErrorV1>;

    /// Begin to open the rows of one Tick's record under its stored salt. The
    /// reader keeps the session alive, so what it derives here once for all
    /// rows of the record lives no longer than the session.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn open_tick(
        self: Rc<Self>,
        tick: &PersonTickRefV1,
        salt: &PersonRecordSaltV1,
    ) -> Result<Box<dyn PersonTickReaderV1>, PersonSealErrorV1>;
}

/// The rows of one Tick's record that are being written.
pub trait PersonTickWriterV1 {
    /// The salt to store with the record.
    fn salt(&self) -> PersonRecordSaltV1;

    /// Seal one row. A table's positions must ascend.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1::Refused`] for a position that doesn't, and
    /// the other [`PersonSealErrorV1`].
    fn seal(
        &mut self,
        row: &PersonTickRowRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1>;
}

/// The rows of one Tick's record that are being read.
pub trait PersonTickReaderV1 {
    /// Open one row.
    ///
    /// # Errors
    /// Returns [`PersonSealErrorV1`].
    fn open(
        &self,
        row: &PersonTickRowRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1>;
}

/// How a host that serves people sets up its store.
pub trait ServedPersonKeysPortV1 {
    /// Set the service that holds person keys, none on a host without a key
    /// file, before the store serves its first command. A served host makes
    /// this call also without a service.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the store can't be set up for serving.
    fn serve_person_keys(
        &mut self,
        service: Option<Arc<dyn PersonSealPortV1>>,
    ) -> Result<(), CoreError>;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::WallTime;

    fn row(assignment: ResidentKeyAssignmentV1, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
        ResidentKeyRowV1 {
            key_id: [7; 16],
            assignment,
            kept_out_of_copy: false,
            state,
            lost: false,
            reason: None,
            highest_time_read: WallTime::from_micros(1),
        }
    }

    #[test]
    fn a_key_row_gives_its_key_only_while_it_is_active_and_fits() {
        let person = EntityId::new();
        let assignment = ResidentKeyAssignmentV1::PersonData { person, epoch: 3 };
        let active = row(assignment, ResidentKeyStateV1::Active);
        let key = PersonKeyRefV1 {
            key_id: [7; 16],
            person,
            epoch: 3,
        };
        assert_eq!(person_key_of_row_v1(person, None, &active), Ok(key));
        assert_eq!(person_key_of_row_v1(person, Some(3), &active), Ok(key));

        for state in [
            ResidentKeyStateV1::DestructionPending,
            ResidentKeyStateV1::Destroyed,
        ] {
            assert_eq!(
                person_key_of_row_v1(person, None, &row(assignment, state)),
                Err(PersonSealErrorV1::KeyNotActive)
            );
        }

        let room = ResidentKeyAssignmentV1::RoomSpeech { room: person };
        for (of, epoch, assignment) in [
            (EntityId::new(), None, assignment),
            (person, Some(2), assignment),
            (person, None, room),
        ] {
            let stored = row(assignment, ResidentKeyStateV1::Active);
            assert_eq!(
                person_key_of_row_v1(of, epoch, &stored),
                Err(PersonSealErrorV1::Refused)
            );
        }
    }

    #[test]
    fn a_record_salt_keeps_the_bytes_that_it_was_built_from() {
        let stored = PersonRecordSaltV1::from_stored_bytes([0x50; 32]);
        assert_eq!(stored.as_slice(), [0x50; 32]);
        let borrowed: &[u8; 32] = stored.borrow();
        assert_eq!(borrowed, &[0x50; 32]);
        let drawn = PersonRecordSaltV1::drawn(|bytes| {
            bytes.fill(0x50);
            Ok::<(), ()>(())
        });
        assert_eq!(drawn, Ok(stored));
        assert_eq!(PersonRecordSaltV1::drawn(|_| Err(7)), Err(7));
    }

    #[test]
    fn the_debug_form_of_a_key_reference_names_no_id() {
        let key = PersonKeyRefV1 {
            key_id: [7; 16],
            person: EntityId::new(),
            epoch: 9,
        };
        assert_eq!(format!("{key:?}"), "PersonKeyRefV1 { epoch: 9, .. }");
    }
}
