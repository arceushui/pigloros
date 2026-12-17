#![cfg(any(test, feature = "test-support"))]

use std::collections::{BTreeMap, BTreeSet};

use pos_core::EntityId;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_bridge::{OwnerError, OwnerErrorKind};

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectKeyRegistration {
    pub owner_id: String,
    pub subject_id: EntityId,
    pub epoch: u64,
    pub root_material_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationError {
    Refused(OwnerError),
    Unconfirmed(OwnerError),
}

pub trait EnrollmentStore {
    /// # Errors
    /// Returns the store failure when the registry is fenced, unreadable, or malformed.
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError>;

    /// # Errors
    /// Returns the store failure when the root is fenced, missing, unreadable, or malformed.
    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError>;

    /// # Errors
    /// Returns the store failure; nothing is staged on error.
    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError>;

    /// # Errors
    /// Returns [`RegistrationError::Refused`] if the store refused before writing, or
    /// [`RegistrationError::Unconfirmed`] if the write outcome is unknown.
    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError>;

    /// # Errors
    /// Returns the store failure; the staging record remains for recovery.
    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError>;
}

impl<S: EnrollmentStore + ?Sized> EnrollmentStore for &mut S {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        (**self).registry_epoch_ceiling(owner_id, subject_id)
    }

    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError> {
        (**self).staged_epoch_ceiling(owner_id, epoch)
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        (**self).commit_staging_record(owner_id, subject_id, epoch)
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        (**self).register(registration)
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        (**self).delete_staging_record(owner_id, epoch)
    }
}

#[derive(Debug)]
pub struct VolatileEnrollmentStore {
    store_file_id: SubjectStoreFileIdV1,
    high_water: BTreeMap<String, u64>,
    fenced: BTreeSet<EntityId>,
    staging: BTreeMap<(String, u64), EntityId>,
    registrations: Vec<SubjectKeyRegistration>,
}

impl VolatileEnrollmentStore {
    #[must_use]
    pub const fn new(store_file_id: SubjectStoreFileIdV1) -> Self {
        Self {
            store_file_id,
            high_water: BTreeMap::new(),
            fenced: BTreeSet::new(),
            staging: BTreeMap::new(),
            registrations: Vec::new(),
        }
    }

    pub fn record_epoch(&mut self, owner_id: &str, epoch: u64) {
        let mark = self.high_water.entry(owner_id.to_owned()).or_default();
        *mark = epoch.max(*mark);
    }

    pub fn fence(&mut self, subject_id: EntityId) {
        self.fenced.insert(subject_id);
    }

    pub fn staging_records(&self) -> impl Iterator<Item = (&str, u64)> {
        self.staging
            .keys()
            .map(|(owner_id, epoch)| (owner_id.as_str(), *epoch))
    }

    #[must_use]
    pub fn registrations(&self) -> &[SubjectKeyRegistration] {
        &self.registrations
    }

    fn ceiling(&self, owner_id: &str) -> u64 {
        self.high_water.get(owner_id).copied().unwrap_or_default()
    }

    fn admit(&self, subject_id: EntityId) -> Result<(), OwnerError> {
        accept(!self.fenced.contains(&subject_id))
    }
}

impl EnrollmentStore for VolatileEnrollmentStore {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        self.admit(subject_id).map(|()| self.ceiling(owner_id))
    }

    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError> {
        self.staging
            .get(&(owner_id.to_owned(), epoch))
            .copied()
            .ok_or(REGISTRY)
            .and_then(|subject_id| self.admit(subject_id))
            .map(|()| self.ceiling(owner_id))
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        let key = (owner_id.to_owned(), epoch);
        accept(!self.staging.contains_key(&key)).map(|()| {
            self.staging.insert(key, subject_id);
            self.store_file_id
        })
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        let staged = (registration.owner_id.clone(), registration.epoch);
        self.admit(registration.subject_id)
            .and_then(|()| {
                accept(
                    registration.epoch > self.ceiling(&registration.owner_id)
                        && self.staging.contains_key(&staged),
                )
            })
            .map(|()| {
                self.staging.remove(&staged);
                self.record_epoch(&registration.owner_id, registration.epoch);
                self.registrations.push(registration.clone());
            })
            .map_err(RegistrationError::Unconfirmed)
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.staging.remove(&(owner_id.to_owned(), epoch));
        Ok(())
    }
}

fn accept(accepted: bool) -> Result<(), OwnerError> {
    accepted.then_some(()).ok_or(REGISTRY)
}
