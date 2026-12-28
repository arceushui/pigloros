//! The person key service of test builds: fixed keys and no key file.
//!
//! A store of a test build starts with it, so that a test can write to an owned
//! Timeline without a key file. A key is computed from its person and epoch,
//! and a salt from the identity of its row, so two equal runs store equal bytes
//! and two handles on one file open each other's rows. No shipped build has it.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::sync::Arc;

use pos_core::{
    person_key_of_row_v1, EntityId, PersonColumnV1, PersonEventHeaderV1, PersonKeyColumnV1,
    PersonKeyRefV1, PersonRecordRefV1, PersonSealErrorV1, PersonSealPortV1, PersonSealSessionV1,
    PersonTickReaderV1, PersonTickRefV1, PersonTickRowRefV1, PersonTickTableV1, PersonTickWriterV1,
    ResidentKeyRowV1,
};
use pos_crypto::person_event::{
    open_person_column, person_room_request_mac, seal_person_column, PersonColumnV1 as Column,
    PersonEventContextV1, PersonEventV1, PersonRowPlaceV1, PersonRowRecordV1, PersonTickOpenerV1,
    PersonTickSealerV1, PersonTickTableV1 as Table, PersonTickV1, SealedRowKeyColumnV1,
    SealedRowKeyV1,
};
use pos_crypto::person_record::{PersonKeyV1, PersonRecordErrorV1};
use pos_crypto::resident::keys::ResidentKeyV1;
use zeroize::Zeroizing;

const KEY_CONTEXT: &str = "PiglorOS.TestPersonKey.v1";
const KEY_ID_CONTEXT: &str = "PiglorOS.TestPersonKeyId.v1";

/// A service that has a key for every person and epoch.
///
/// A key row of the store still decides whether its key is active. Without one,
/// the key of the asked epoch, or of the first, is.
#[derive(Clone, Copy, Debug, Default)]
pub struct TestPersonKeyServiceV1;

/// The person-key service that a new store starts with in this build.
#[must_use]
pub fn initial_person_keys() -> Option<Arc<dyn PersonSealPortV1>> {
    Some(Arc::new(TestPersonKeyServiceV1))
}

fn derived(context: &str, person: EntityId, epoch: u64) -> [u8; 32] {
    let named = [
        person.inner().to_bytes().as_slice(),
        epoch.to_be_bytes().as_slice(),
    ]
    .concat();
    blake3::derive_key(context, &named)
}

fn key_id(person: EntityId, epoch: u64) -> [u8; 16] {
    let digest = derived(KEY_ID_CONTEXT, person, epoch);
    std::array::from_fn(|index| digest[index])
}

impl PersonSealPortV1 for TestPersonKeyServiceV1 {
    fn person_key(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        row: Option<&ResidentKeyRowV1>,
    ) -> Result<PersonKeyRefV1, PersonSealErrorV1> {
        row.map_or_else(
            || {
                let epoch = epoch.unwrap_or(1);
                Ok(PersonKeyRefV1 {
                    key_id: key_id(person, epoch),
                    person,
                    epoch,
                })
            },
            |row| person_key_of_row_v1(person, epoch, row),
        )
    }

    fn lend(
        &self,
        key: &PersonKeyRefV1,
    ) -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1> {
        let material = derived(KEY_CONTEXT, key.person, key.epoch);
        ResidentKeyV1::new(key_id(key.person, key.epoch), material)
            .map(|resident| {
                Box::new(TestSessionV1 {
                    key: resident,
                    person: key.person,
                    epoch: key.epoch,
                }) as Box<dyn PersonSealSessionV1>
            })
            .or(Err(PersonSealErrorV1::Unavailable))
    }
}

struct TestSessionV1 {
    key: ResidentKeyV1,
    person: EntityId,
    epoch: u64,
}

impl TestSessionV1 {
    const fn key(&self) -> PersonKeyV1<'_> {
        PersonKeyV1 {
            key: &self.key,
            person: self.person,
            epoch: self.epoch,
        }
    }
}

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

impl PersonSealSessionV1 for TestSessionV1 {
    fn seal_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        PersonEventV1::seal_with_row_salt(self.key(), &context(event), payload)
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
        PersonRowRecordV1::seal_with_row_salt(self.key(), &place, values)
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
        seal_person_column(self.key(), column(of), digest).map_err(refusal)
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
    ) -> Result<Box<dyn PersonTickWriterV1>, PersonSealErrorV1> {
        PersonTickSealerV1::with_row_salt(self.key(), tick_of(tick))
            .map(|sealer| Box::new(TickWriterV1(sealer)) as Box<dyn PersonTickWriterV1>)
            .map_err(refusal)
    }

    fn open_tick(
        &self,
        tick: &PersonTickRefV1,
        salt: &[u8; 32],
    ) -> Result<Box<dyn PersonTickReaderV1>, PersonSealErrorV1> {
        PersonTickOpenerV1::new(self.key(), tick_of(tick), salt)
            .map(|opener| Box::new(TickReaderV1(opener)) as Box<dyn PersonTickReaderV1>)
            .map_err(refusal)
    }
}

struct TickWriterV1(PersonTickSealerV1);

impl PersonTickWriterV1 for TickWriterV1 {
    fn salt(&self) -> [u8; 32] {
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

struct TickReaderV1(PersonTickOpenerV1);

impl PersonTickReaderV1 for TickReaderV1 {
    fn open(
        &self,
        row: &PersonTickRowRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        self.0
            .open_row(
                table(row.table),
                &row_key(row.row_key),
                row.position,
                sealed,
            )
            .map_err(refusal)
    }
}
