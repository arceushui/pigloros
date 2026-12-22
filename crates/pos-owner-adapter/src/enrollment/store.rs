use pos_core::EntityId;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use pos_owner_bridge::OwnerError;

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
