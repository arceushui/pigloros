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
    person_key_of_row_v1, EntityId, PersonKeyRefV1, PersonSealErrorV1, PersonSealPortV1,
    PersonSealSessionV1, ResidentKeyRowV1,
};
use pos_crypto::person_session::{PersonKeySessionV1, PersonSaltsV1};
use pos_crypto::resident::keys::ResidentKeyV1;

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
                let salts = PersonSaltsV1::FROM_ROW;
                let session = PersonKeySessionV1::new(resident, key.person, key.epoch, salts);
                Box::new(session) as Box<dyn PersonSealSessionV1>
            })
            .or(Err(PersonSealErrorV1::Unavailable))
    }
}
