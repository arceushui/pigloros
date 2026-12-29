//! One person key lent for the sealing and opening of one store command, over
//! the forms of [`crate::person_event`].

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use pos_core::{
    EntityId, PersonColumnV1, PersonEventHeaderV1, PersonKeyColumnV1, PersonRecordRefV1,
    PersonRecordSaltV1, PersonSealErrorV1, PersonSealSessionV1, PersonTickReaderV1,
    PersonTickRefV1, PersonTickRowRefV1, PersonTickTableV1, PersonTickWriterV1,
};
use zeroize::Zeroizing;

use crate::person_event::{
    open_person_column, person_room_request_mac, PersonColumnSealerV1, PersonColumnV1 as Column,
    PersonEventContextV1, PersonEventV1, PersonRowPlaceV1, PersonRowRecordV1, PersonTickOpenerV1,
    PersonTickSealerV1, PersonTickTableV1 as Table, PersonTickV1, SealedRowKeyColumnV1,
    SealedRowKeyV1,
};
use crate::person_record::{PersonKeyV1, PersonRecordErrorV1};
use crate::resident::keys::ResidentKeyV1;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

type SealEvent = fn(
    PersonKeyV1<'_>,
    &PersonEventContextV1<'_>,
    &[u8],
) -> Result<PersonEventV1, PersonRecordErrorV1>;
type SealRecord = fn(
    PersonKeyV1<'_>,
    &PersonRowPlaceV1<'_>,
    &[u8],
) -> Result<PersonRowRecordV1, PersonRecordErrorV1>;
type SealTick =
    fn(PersonKeyV1<'_>, PersonTickV1) -> Result<PersonTickSealerV1, PersonRecordErrorV1>;

/// Where a session takes the salts of what it seals.
#[derive(Clone, Copy, Debug)]
pub struct PersonSaltsV1 {
    event: SealEvent,
    record: SealRecord,
    tick: SealTick,
}

impl PersonSaltsV1 {
    /// Every write draws its salt from the operating system.
    pub const RANDOM: Self = Self {
        event: PersonEventV1::seal,
        record: PersonRowRecordV1::seal,
        tick: PersonTickSealerV1::new,
    };

    /// Salts computed from the identity of a row, so that two equal test runs
    /// store equal bytes.
    #[cfg(any(test, feature = "test-support"))]
    pub const FROM_ROW: Self = Self {
        event: PersonEventV1::seal_with_row_salt,
        record: PersonRowRecordV1::seal_with_row_salt,
        tick: PersonTickSealerV1::with_row_salt,
    };
}

/// A person data key with the person and epoch it belongs to, for one store
/// command. The key is wiped when the session is dropped.
pub struct PersonKeySessionV1 {
    key: ResidentKeyV1,
    person: EntityId,
    epoch: u64,
    salts: PersonSaltsV1,
    /// The sealer of the column sealed last. A command seals many values of
    /// one column in a row.
    column: RefCell<Option<(Column, PersonColumnSealerV1)>>,
}

impl fmt::Debug for PersonKeySessionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PersonKeySessionV1(<redacted>)")
    }
}

impl PersonKeySessionV1 {
    #[must_use]
    pub const fn new(
        key: ResidentKeyV1,
        person: EntityId,
        epoch: u64,
        salts: PersonSaltsV1,
    ) -> Self {
        Self {
            key,
            person,
            epoch,
            salts,
            column: RefCell::new(None),
        }
    }

    const fn key(&self) -> PersonKeyV1<'_> {
        PersonKeyV1 {
            key: &self.key,
            person: self.person,
            epoch: self.epoch,
        }
    }
}

/// What the store is told of bytes or a context that a form refuses.
const fn refusal(error: PersonRecordErrorV1) -> PersonSealErrorV1 {
    match error {
        PersonRecordErrorV1::EntropyUnavailable | PersonRecordErrorV1::EncryptionFailed => {
            PersonSealErrorV1::Unavailable
        }
        _ => PersonSealErrorV1::Refused,
    }
}

fn context<'a>(event: &PersonEventHeaderV1<'a>) -> PersonEventContextV1<'a> {
    PersonEventContextV1 {
        timeline: event.timeline,
        seq: event.seq,
        event_id: event.event,
        entity: event.entity,
        event_type: event.event_type.as_str(),
        schema_version: event.schema_version.as_u32(),
    }
}

fn row_key(columns: &[PersonKeyColumnV1<'_>]) -> SealedRowKeyV1 {
    let columns: Vec<SealedRowKeyColumnV1<'_>> = columns
        .iter()
        .map(|column| match *column {
            PersonKeyColumnV1::Integer(value) => SealedRowKeyColumnV1::Integer(value),
            PersonKeyColumnV1::Text(value) => SealedRowKeyColumnV1::Text(value),
            PersonKeyColumnV1::Blob(value) => SealedRowKeyColumnV1::Blob(value),
        })
        .collect();
    SealedRowKeyV1::new(&columns)
}

const fn column(column: PersonColumnV1) -> Column {
    match column {
        PersonColumnV1::Node(timeline) => Column::Node(timeline),
        PersonColumnV1::Artifact(timeline) => Column::Artifact(timeline),
        PersonColumnV1::Location => Column::Location,
    }
}

const fn tick_of(tick: &PersonTickRefV1) -> PersonTickV1 {
    PersonTickV1 {
        timeline: tick.timeline,
        generation: tick.generation,
        tick: tick.tick,
    }
}

const fn table(table: PersonTickTableV1) -> Table {
    match table {
        PersonTickTableV1::Nodes => Table::Nodes,
        PersonTickTableV1::Edges => Table::Edges,
    }
}

impl PersonSealSessionV1 for PersonKeySessionV1 {
    fn seal_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        (self.salts.event)(self.key(), &context(event), payload)
            .map(|sealed| sealed.as_bytes().to_vec())
            .map_err(refusal)
    }

    fn open_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        PersonEventV1::from_bytes(sealed)
            .and_then(|sealed| sealed.open(self.key(), &context(event)))
            .map_err(refusal)
    }

    fn seal_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        let row_key = row_key(record.row_key);
        let place = PersonRowPlaceV1 {
            timeline: record.timeline,
            table: record.table,
            row_key: &row_key,
        };
        (self.salts.record)(self.key(), &place, values)
            .map(|sealed| sealed.as_bytes().to_vec())
            .map_err(refusal)
    }

    fn open_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        let row_key = row_key(record.row_key);
        let place = PersonRowPlaceV1 {
            timeline: record.timeline,
            table: record.table,
            row_key: &row_key,
        };
        PersonRowRecordV1::from_bytes(sealed)
            .and_then(|sealed| sealed.open(self.key(), &place))
            .map_err(refusal)
    }

    fn seal_column(
        &self,
        of: PersonColumnV1,
        digest: &[u8; 32],
    ) -> Result<[u8; 48], PersonSealErrorV1> {
        let of = column(of);
        let mut last = self.column.borrow_mut();
        let sealer = match last.take().filter(|(sealed, _)| *sealed == of) {
            Some((_, sealer)) => Ok(sealer),
            None => PersonColumnSealerV1::new(self.key(), of),
        };
        sealer
            .and_then(|sealer| last.insert((of, sealer)).1.seal(digest))
            .map_err(refusal)
    }

    fn open_column(
        &self,
        of: PersonColumnV1,
        sealed: &[u8],
    ) -> Result<[u8; 32], PersonSealErrorV1> {
        open_person_column(self.key(), column(of), sealed).map_err(refusal)
    }

    fn room_request_mac(&self, digest: &[u8; 32]) -> Result<[u8; 32], PersonSealErrorV1> {
        person_room_request_mac(self.key(), digest).map_err(refusal)
    }

    fn seal_tick(
        &self,
        tick: &PersonTickRefV1,
    ) -> Result<Box<dyn PersonTickWriterV1 + '_>, PersonSealErrorV1> {
        (self.salts.tick)(self.key(), tick_of(tick))
            .map(|sealer| Box::new(TickWriterV1(sealer)) as Box<dyn PersonTickWriterV1>)
            .map_err(refusal)
    }

    fn open_tick(
        self: Rc<Self>,
        tick: &PersonTickRefV1,
        salt: &PersonRecordSaltV1,
    ) -> Result<Box<dyn PersonTickReaderV1>, PersonSealErrorV1> {
        PersonTickOpenerV1::new(self.key(), tick_of(tick), salt)
            .map(|opener| {
                Box::new(TickReaderV1 {
                    opener,
                    _session: self,
                }) as Box<dyn PersonTickReaderV1>
            })
            .map_err(refusal)
    }
}

struct TickWriterV1(PersonTickSealerV1);

impl PersonTickWriterV1 for TickWriterV1 {
    fn salt(&self) -> PersonRecordSaltV1 {
        self.0.salt()
    }

    fn seal(
        &mut self,
        row: &PersonTickRowRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        self.0
            .seal_row(
                table(row.table),
                &row_key(row.row_key),
                row.position,
                values,
            )
            .map_err(refusal)
    }
}

/// The opener of one record, with the session it was derived from.
struct TickReaderV1 {
    opener: PersonTickOpenerV1,
    _session: Rc<PersonKeySessionV1>,
}

impl PersonTickReaderV1 for TickReaderV1 {
    fn open(
        &self,
        row: &PersonTickRowRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        self.opener
            .open_row(
                table(row.table),
                &row_key(row.row_key),
                row.position,
                sealed,
            )
            .map_err(refusal)
    }
}
