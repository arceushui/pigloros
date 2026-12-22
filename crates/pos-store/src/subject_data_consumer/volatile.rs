#![cfg(any(test, feature = "test-support"))]
//! The volatile nonce ledger and the registry-only key destruction, both for
//! tests: neither is ever durable or part of a production composition.

use pos_core::{
    deletion_receipt, EventStore, Hash, KeyDestructionOutcomeV1, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRoleV1,
};
use pos_crypto::subject_key::SubjectKeyUseV1;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;

use super::{
    row_counter, SubjectDataConsumerErrorV1, SubjectKeyringV1, SubjectNonceReservationPortV1,
};

/// An in-memory SNL1 artifact advanced in place: structurally exact, never durable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolatileSubjectNonceLedgerV1 {
    ledger: SubjectNonceLedgerV1,
}

impl VolatileSubjectNonceLedgerV1 {
    /// Hold an already enrolled SNL1 artifact.
    #[must_use]
    pub const fn new(ledger: SubjectNonceLedgerV1) -> Self {
        Self { ledger }
    }

    /// The current SNL1 artifact, including every spent reservation.
    #[must_use]
    pub const fn ledger(&self) -> &SubjectNonceLedgerV1 {
        &self.ledger
    }
}

impl VolatileSubjectNonceLedgerV1 {
    fn reserve(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
        key_use: SubjectKeyUseV1,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        if identity.role != KeyRoleV1::SubjectDataEncryption {
            return Err(SubjectDataConsumerErrorV1::NonceReservationRefused);
        }
        let reserved = self
            .ledger
            .rows()
            .find(|row| {
                row.owner_id == identity.owner_id.as_str()
                    && row.epoch == identity.epoch
                    && row.root_material_digest == *root_material_digest.as_bytes()
            })
            .and_then(|row| {
                self.ledger
                    .advance_counter(row, key_use)
                    .ok()
                    .map(|next| (row_counter(row, key_use), next))
            });
        reserved
            .map(|(counter, next)| {
                self.ledger = next;
                counter
            })
            .ok_or(SubjectDataConsumerErrorV1::NonceReservationRefused)
    }
}

impl SubjectNonceReservationPortV1 for VolatileSubjectNonceLedgerV1 {
    fn reserve_data_counter(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        self.reserve(identity, root_material_digest, SubjectKeyUseV1::Data)
    }

    fn reserve_bootstrap_counter(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        self.reserve(identity, root_material_digest, SubjectKeyUseV1::Bootstrap)
    }
}

/// Record pending destruction, drop the keyring's root, then commit the
/// `Destroyed` tombstone with the request-bound deletion receipt.
///
/// Repeating the exact request is idempotent and resumes a pending request.
///
/// # Errors
/// Returns [`SubjectDataConsumerErrorV1::DestructionRefused`] when the request
/// names another owner or role, or when the registry refuses either phase. A
/// request refused before the pending state leaves the root unlocked.
pub fn destroy_subject_key<S: EventStore + ?Sized>(
    store: &mut S,
    keys: &mut SubjectKeyringV1,
    request: KeyDestructionRequestV1,
) -> Result<KeyDestructionOutcomeV1, SubjectDataConsumerErrorV1> {
    if request.identity != keys.key_identity(request.identity.epoch) {
        return Err(SubjectDataConsumerErrorV1::DestructionRefused);
    }
    store
        .begin_key_registry_destruction(request)
        .and_then(|_| {
            keys.lock(request.identity.epoch);
            store.complete_key_registry_destruction(request, deletion_receipt(&request))
        })
        .map(|(outcome, _)| outcome)
        .map_err(|_| SubjectDataConsumerErrorV1::DestructionRefused)
}
