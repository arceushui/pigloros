#![cfg(any(test, feature = "test-support"))]
//! Durable SNL1 subject-nonce reservation over checked ledger storage.
//!
//! [`DurableSubjectNonceReservationV1`] implements
//! [`SubjectNonceReservationPortV1`]. It reads the bounded ledger, strictly
//! decodes it, validates the exact `(owner, role, epoch,
//! root_material_digest, store_file_id)` row, advances the counter, durably
//! replaces the ledger with a readback, and returns the counter only after
//! the readback matches the replacement.
//!
//! [`SubjectNonceLedgerStorageV1`] owns the lifetime lock, directory
//! admission and byte replacement; this module never sees a path. The lock
//! stays held on every failure, so a refusal here never releases the ledger.
//!
//! Every failure refuses with the one fixed
//! [`SubjectDataConsumerErrorV1::NonceReservationRefused`] and keeps the lock.
//! After a write may have happened, the port never restores the old counter.
//! A later call re-reads the ledger and either finds the successor row and
//! returns the next counter, or finds the old row, whose counter was never
//! returned.
//!
//! Available in unit tests and with the `test-support` feature.

use pos_core::{Hash, KeyIdentityV1, KeyRoleV1};
use pos_crypto::subject_key::SubjectKeyUseV1;
use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use thiserror::Error;

use crate::subject_data_consumer::{
    row_counter, SubjectDataConsumerErrorV1, SubjectNonceReservationPortV1,
};

/// The checked ledger storage was unavailable, unsafe or uncertain.
///
/// The error carries no path, no OS diagnostic and no counter.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("subject nonce ledger storage was unavailable")]
pub struct SubjectNonceLedgerStorageErrorV1;

/// Bounded byte storage of the one SNL1 ledger, under the held E16 lock.
///
/// An implementation holds the lifetime lock for its whole life, including
/// after a failure. It must be the sole writer of the ledger for that time
/// (the E16 lock gives compare-and-swap exclusivity), so no other writer can
/// change the bytes between a read and the replacement. It neither parses,
/// validates nor reserves anything.
pub trait SubjectNonceLedgerStorageV1 {
    /// Read the existing ledger's bytes, at most 1 MiB.
    ///
    /// # Errors
    /// Returns [`SubjectNonceLedgerStorageErrorV1`] for a missing or unsafe
    /// ledger, contention, an oversized file or any I/O failure.
    fn read_ledger_bytes(&mut self) -> Result<Vec<u8>, SubjectNonceLedgerStorageErrorV1>;

    /// Durably replace the existing ledger's bytes.
    ///
    /// # Errors
    /// Returns [`SubjectNonceLedgerStorageErrorV1`] when the replacement failed
    /// or its outcome is unconfirmed; the caller then treats it as possibly
    /// committed.
    fn replace_ledger_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), SubjectNonceLedgerStorageErrorV1>;
}

/// The durable nonce reservation port over checked ledger storage.
#[derive(Debug)]
pub struct DurableSubjectNonceReservationV1<S> {
    storage: S,
    store_file_id: SubjectStoreFileIdV1,
}

impl<S: SubjectNonceLedgerStorageV1> DurableSubjectNonceReservationV1<S> {
    /// Bind the held ledger storage to its store-file identity.
    ///
    /// Only a row naming exactly `store_file_id` can reserve; any other row is
    /// decryption-only and is never rewritten.
    #[must_use]
    pub const fn new(storage: S, store_file_id: SubjectStoreFileIdV1) -> Self {
        Self {
            storage,
            store_file_id,
        }
    }

    /// The exact row, if any, and the candidate ledger that advances it.
    fn candidate(
        &mut self,
        identity: &KeyIdentityV1,
        root_material_digest: Hash,
        key_use: SubjectKeyUseV1,
    ) -> Option<(SubjectNonceLedgerRowV1, SubjectNonceLedgerV1)> {
        let expected_store = self.store_file_id;
        self.storage
            .read_ledger_bytes()
            .ok()
            .and_then(|bytes| SubjectNonceLedgerV1::from_bytes(&bytes).ok())
            .and_then(|ledger| {
                ledger
                    .rows()
                    .find(|row| {
                        row.owner_id == identity.owner_id.as_str()
                            && row.epoch == identity.epoch
                            && row.root_material_digest == *root_material_digest.as_bytes()
                            && row.store_file_id == expected_store
                    })
                    .and_then(|row| {
                        ledger
                            .advance_counter(row, key_use)
                            .ok()
                            .map(|next| (row.clone(), next))
                    })
            })
    }

    /// Replace the ledger and read it back; true only for an exact readback.
    fn commit(&mut self, next: &SubjectNonceLedgerV1) -> bool {
        self.storage.replace_ledger_bytes(next.as_bytes()).is_ok()
            && self
                .storage
                .read_ledger_bytes()
                .is_ok_and(|bytes| bytes == next.as_bytes())
    }
}

impl<S: SubjectNonceLedgerStorageV1> DurableSubjectNonceReservationV1<S> {
    fn reserve(
        &mut self,
        identity: KeyIdentityV1,
        root_material_digest: Hash,
        key_use: SubjectKeyUseV1,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        if identity.role != KeyRoleV1::SubjectDataEncryption {
            return Err(SubjectDataConsumerErrorV1::NonceReservationRefused);
        }
        let (row, next) = self
            .candidate(&identity, root_material_digest, key_use)
            .ok_or(SubjectDataConsumerErrorV1::NonceReservationRefused)?;
        if self.commit(&next) {
            Ok(row_counter(&row, key_use))
        } else {
            Err(SubjectDataConsumerErrorV1::NonceReservationRefused)
        }
    }
}

impl<S: SubjectNonceLedgerStorageV1> SubjectNonceReservationPortV1
    for DurableSubjectNonceReservationV1<S>
{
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
