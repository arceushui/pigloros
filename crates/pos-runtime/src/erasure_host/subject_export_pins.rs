//! What a Subject Export build pins about the keys of its rows: the person
//! each row is sealed under and whether that key is active. No content is
//! read or opened.

use pos_core::{
    EntityId, ErasureHostErrorV1, ExportSealErrorV1, ExportSealStateV1, GatewayRevisionErrorV1,
    GatewayRevisionKeyV1, GatewayRevisionStateV1, KeyIdentityV1, KeyRoleV1, ResidentKeyStateV1,
    TimelineId,
};
use pos_crypto::person_record::PersonRowV1;

use super::person_data::person_owner;
use super::{ErasureReadSenderV1, MapStoreErrorV1};

/// The person whose key a row is sealed under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExportPersonKeyV1 {
    /// The person.
    pub person: EntityId,
    /// Whether the key of the row's epoch is active.
    pub active: bool,
}

/// What is stored under one revision key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportRevisionRowV1 {
    /// No revision.
    Missing,
    /// The tombstone of an erased revision.
    Erased,
    /// A revision sealed under a person's key.
    Sealed(ExportPersonKeyV1),
}

impl ErasureReadSenderV1<'_> {
    /// The person key `timeline` is written under, none for a Timeline without
    /// one, also for a Timeline that an erasure has frozen.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn export_timeline_key(
        &mut self,
        timeline: TimelineId,
    ) -> Result<Option<ExportPersonKeyV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let permit = self.host.gate.host_timeline_read_permit();
        self.host
            .store
            .host_store()
            .timeline_person_key(&permit, timeline)
            .map_store_error()?
            .map(|at| {
                self.export_key_at(at.person, at.epoch)
                    .ok_or(ErasureHostErrorV1::AdapterFailure)
            })
            .transpose()
    }

    /// What is stored under the revision `key`.
    ///
    /// # Errors
    /// [`GatewayRevisionErrorV1::InvalidRecord`] for a row that does not
    /// decode, and [`GatewayRevisionErrorV1::Unavailable`] for a key that
    /// can't be looked up, else the errors of the store read.
    pub fn export_revision_row(
        &mut self,
        key: GatewayRevisionKeyV1,
    ) -> Result<ExportRevisionRowV1, GatewayRevisionErrorV1> {
        let stored = self
            .host
            .store
            .host_store_ref()
            .load_gateway_revision(key)?;
        match stored {
            None => Ok(ExportRevisionRowV1::Missing),
            Some(GatewayRevisionStateV1::Erased(_)) => Ok(ExportRevisionRowV1::Erased),
            Some(GatewayRevisionStateV1::Present(record)) => {
                PersonRowV1::from_bytes(record.content())
                    .or(Err(GatewayRevisionErrorV1::InvalidRecord))
                    .and_then(|row| {
                        self.export_key_at(record.tombstone().subject(), row.epoch())
                            .ok_or(GatewayRevisionErrorV1::Unavailable)
                    })
                    .map(ExportRevisionRowV1::Sealed)
            }
        }
    }

    /// The person key of the seal `seal_id` of `subject`, none for a seal
    /// that is absent or erased.
    ///
    /// # Errors
    /// [`ExportSealErrorV1::InvalidRecord`] for a row that does not decode,
    /// and [`ExportSealErrorV1::Unavailable`] for a key that can't be looked
    /// up, else the errors of the store read.
    pub fn export_seal_key(
        &mut self,
        seal_id: [u8; 16],
        subject: EntityId,
    ) -> Result<Option<ExportPersonKeyV1>, ExportSealErrorV1> {
        let stored = self
            .host
            .store
            .host_store_ref()
            .load_export_seal_of(seal_id, subject)?;
        let Some(ExportSealStateV1::Present(row)) = stored else {
            return Ok(None);
        };
        PersonRowV1::from_bytes(&row)
            .or(Err(ExportSealErrorV1::InvalidRecord))
            .and_then(|row| {
                self.export_key_at(subject, row.epoch())
                    .ok_or(ExportSealErrorV1::Unavailable)
            })
            .map(Some)
    }

    /// The key of `person`'s `epoch`, none when it can't be looked up. A key
    /// without a row is left to the read of the row under it, which refuses.
    fn export_key_at(&self, person: EntityId, epoch: u64) -> Option<ExportPersonKeyV1> {
        let identity = |owner| KeyIdentityV1::new(owner, KeyRoleV1::SubjectDataEncryption, epoch);
        person_owner(person)
            .and_then(|owner| {
                self.host
                    .store
                    .host_store_ref()
                    .resident_person_key(identity(owner))
                    .ok()
            })
            .map(|row| ExportPersonKeyV1 {
                person,
                active: row.is_none_or(|row| row.state == ResidentKeyStateV1::Active),
            })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
