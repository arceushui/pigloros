#![cfg(any(test, feature = "test-support"))]
//! The registry-only destruction of a subject key, for tests. It removes no
//! key file and writes no deletion receipt, so it is never part of a
//! production composition.

use pos_core::{deletion_receipt, error::CoreError, EventStore, KeyDestructionRequestV1};

use super::{identity_of, subject_owner};
use crate::sqlite::SqliteStore;

impl SqliteStore {
    /// Destroy the live `SubjectDataEncryption` key `(owner_id, epoch)`: begin
    /// its destruction and complete it in the same transaction, so that its
    /// registry record becomes a tombstone.
    ///
    /// # Errors
    /// Fails closed, with a fixed message, for an `owner_id` that is not a
    /// subject owner, a key that is not live, and every refusal of the
    /// registry's destruction steps.
    pub fn destroy_subject_key(&mut self, owner_id: &str, epoch: u64) -> Result<(), CoreError> {
        subject_owner(owner_id).and_then(|owner| {
            let digest = self.registered_subject_root_material_digest(owner_id, epoch)?;
            let request = KeyDestructionRequestV1::new(identity_of(owner, epoch), digest, digest);
            self.begin_key_registry_destruction(request).and_then(|_| {
                self.complete_key_registry_destruction(request, deletion_receipt(&request))
                    .map(drop)
            })
        })
    }
}
