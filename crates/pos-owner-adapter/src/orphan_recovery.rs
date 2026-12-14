#![cfg(any(test, feature = "test-support"))]
//! Orphan recovery at owner start.
//!
//! [`recover_orphans`] runs under the held owner lifetime lock, after nonce
//! ledger admission and before the destruction recovery. It is driven by this
//! store's `subject_key_staging` rows. The store deletes a foreign record, and
//! an own record whose identity the key registry holds, and returns the
//! orphans of this store. For each orphan the wrap and binding files
//! (canonical and `.tmp`) are deleted unless a nonce ledger row for
//! `(owner, epoch)` names another store, then the row is deleted when it names
//! this store, and the record is deleted last. A failure stops before the next
//! step, so the record survives every incomplete deletion for the next start.
//!
//! An attempt whose recorded root Timeline carries a B6 row is not an orphan
//! of this run: the store skips it, so its files, row and record stay for a
//! later start while the other attempts are recovered. The B6 read happens in
//! the store's recovery transaction; the later file, row and record deletion
//! happens outside it. A store with no key registry has no records, and
//! nothing is read or written for them.
//!
//! The `subject-keys.v1` inventory and the nonce ledger rows are then checked
//! against the key registry. An identity the registry holds live or
//! `DestructionPending` is left alone. A `Destroyed` tombstone with any
//! artifact or row refuses with
//! [`OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized`]. An identity the
//! registry does not hold, with no staging record, is retained untouched and
//! counted: it may belong to another store that shares the per-user directory.

use std::collections::BTreeSet;

use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use pos_owner_bridge::encryptor_lock::linux::{
    SubjectEncryptorLock, SubjectKeyArtifactKind, SubjectKeyArtifactName,
    SubjectOwnerExclusiveGuard,
};
use pos_owner_bridge::{OwnerError, OwnerErrorKind};
use pos_store::owner_store_binding::{ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1};
use pos_store::sqlite::owner_store_adapters::{
    delete_key_staging_record, key_lifecycle, recover_key_staging,
};
use pos_store::sqlite::subject_key_staging::{SubjectKeyLifecycleV1, SubjectKeyStagingRecordV1};

use crate::enrollment::{read_ledger, write_ledger};
use crate::inventory::Inventory;

const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const DURABLE_WRITE: OwnerError = OwnerError::new(OwnerErrorKind::DurableWrite);

/// Why orphan recovery refuses owner readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OrphanRecoveryErrorV1 {
    /// The key registry, the ledger, the inventory or a deletion refused. Nothing after the
    /// failing step ran.
    #[error("orphan recovery refused")]
    Refused(OwnerError),
    /// A `Destroyed` tombstone has a file or a nonce ledger row again, so something
    /// recreated key material after destruction. An operator must act.
    #[error("artifact inventory unrecognized")]
    ArtifactInventoryUnrecognized,
}

impl From<OwnerError> for OrphanRecoveryErrorV1 {
    fn from(error: OwnerError) -> Self {
        Self::Refused(error)
    }
}

/// What orphan recovery left in place.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OrphanRecoveryReportV1 {
    /// How many `(owner, epoch)` identities have a file or a nonce ledger row but no
    /// registry record and no staging record. They are retained untouched.
    pub retained_unregistered: usize,
}

/// Recover orphans over the bound `store` and the held `lock`.
///
/// # Errors
/// Returns `Refused` when the key registry cannot be read, the nonce ledger
/// does not decode,
/// the artifact inventory is unreadable or has an unrecognized entry, or a
/// deletion fails, and `ArtifactInventoryUnrecognized` when a tombstoned
/// identity has an artifact or row. Everything deleted before the refusal
/// stays deleted; each step is idempotent, so the next start repeats it.
pub fn recover_orphans(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
) -> Result<OrphanRecoveryReportV1, OrphanRecoveryErrorV1> {
    let file_id = store.store_file_id();
    run(store, recover_key_staging)
        .and_then(|orphans| {
            orphans
                .iter()
                .try_for_each(|record| discard(lock, store, file_id, record))
        })
        .map_err(OrphanRecoveryErrorV1::from)
        .and_then(|()| classify(lock, store))
}

fn run<T>(
    store: &mut QualifiedSqliteStoreV1,
    operation: impl FnOnce(
        &mut ProtectedStoreFileBindingV1<'_>,
    ) -> Result<T, pos_core::error::CoreError>,
) -> Result<T, OwnerError> {
    store
        .guarded(operation)
        .ok()
        .and_then(Result::ok)
        .ok_or(REGISTRY)
}

/// One own-store orphan, with the lock and the ledger it deletes under.
struct Discard<'a> {
    lock: &'a SubjectEncryptorLock,
    file_id: SubjectStoreFileIdV1,
    record: &'a SubjectKeyStagingRecordV1,
    owner: SubjectOwnerExclusiveGuard<'a>,
    names: [SubjectKeyArtifactName; 2],
    ledger: SubjectNonceLedgerV1,
}

fn discard(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    file_id: SubjectStoreFileIdV1,
    record: &SubjectKeyStagingRecordV1,
) -> Result<(), OwnerError> {
    Discard::open(lock, file_id, record)?.finish(store)
}

fn artifact_names(record: &SubjectKeyStagingRecordV1) -> Option<[SubjectKeyArtifactName; 2]> {
    let [wrap, binding] = [
        SubjectKeyArtifactKind::Wrap,
        SubjectKeyArtifactKind::Binding,
    ]
    .map(|kind| SubjectKeyArtifactName::new(kind, &record.owner_id, record.epoch));
    // Unreachable error: the store admits only valid owners and epochs.
    wrap.zip(binding).map(<[_; 2]>::from)
}

impl<'a> Discard<'a> {
    fn open(
        lock: &'a SubjectEncryptorLock,
        file_id: SubjectStoreFileIdV1,
        record: &'a SubjectKeyStagingRecordV1,
    ) -> Result<Self, OwnerError> {
        artifact_names(record)
            .zip(lock.try_lock_subject_owner_exclusive(&record.owner_id).ok())
            .zip(read_ledger(lock))
            .map(|((names, owner), ledger)| Self {
                lock,
                file_id,
                record,
                owner,
                names,
                ledger,
            })
            .ok_or(REGISTRY)
    }

    fn finish(&self, store: &mut QualifiedSqliteStoreV1) -> Result<(), OwnerError> {
        self.delete_files()
            .and_then(|()| self.delete_row())
            .and_then(|()| self.delete_record(store))
    }

    fn delete_record(&self, store: &mut QualifiedSqliteStoreV1) -> Result<(), OwnerError> {
        run(store, |binding| {
            delete_key_staging_record(binding, &self.record.owner_id, self.record.epoch)
        })
    }

    fn row(&self) -> Option<&SubjectNonceLedgerRowV1> {
        self.ledger
            .rows()
            .find(|row| row.owner_id == self.record.owner_id && row.epoch == self.record.epoch)
    }

    /// The files may serve another store when a nonce ledger row names it.
    fn delete_files(&self) -> Result<(), OwnerError> {
        if self
            .row()
            .is_some_and(|row| row.store_file_id != self.file_id)
        {
            return Ok(());
        }
        self.names
            .iter()
            .try_for_each(|name| self.lock.delete_subject_key_artifact(&self.owner, name))
            .or(Err(DURABLE_WRITE))
    }

    fn delete_row(&self) -> Result<(), OwnerError> {
        self.row()
            .filter(|row| row.store_file_id == self.file_id)
            .map_or(Ok(()), |row| self.write_without(row))
    }

    fn write_without(&self, row: &SubjectNonceLedgerRowV1) -> Result<(), OwnerError> {
        // Unreachable error: dropping one row of a valid nonce ledger leaves a
        // smaller ledger with unique identities in order.
        SubjectNonceLedgerV1::new(self.ledger.rows().filter(|other| *other != row).cloned())
            .or(Err(DURABLE_WRITE))
            .and_then(|smaller| write_ledger(self.lock, &smaller))
    }
}

/// Check every identity that a file or a nonce ledger row names against the
/// key registry.
fn classify(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
) -> Result<OrphanRecoveryReportV1, OrphanRecoveryErrorV1> {
    let named = identities(lock)?;
    let retained_unregistered = named.iter().try_fold(0, |retained, (owner_id, epoch)| {
        retain(store, retained, owner_id, *epoch)
    })?;
    Ok(OrphanRecoveryReportV1 {
        retained_unregistered,
    })
}

fn retain(
    store: &mut QualifiedSqliteStoreV1,
    retained: usize,
    owner_id: &str,
    epoch: u64,
) -> Result<usize, OrphanRecoveryErrorV1> {
    run(store, |binding| key_lifecycle(binding, owner_id, epoch))
        .map_err(OrphanRecoveryErrorV1::from)
        .and_then(|lifecycle| tally(retained, lifecycle))
}

fn identities(lock: &SubjectEncryptorLock) -> Result<BTreeSet<(String, u64)>, OwnerError> {
    read_ledger(lock).ok_or(REGISTRY).and_then(|ledger| {
        Inventory::read(lock).map(|inventory| {
            inventory
                .identities()
                .chain(ledger.rows().map(|row| (row.owner_id.clone(), row.epoch)))
                .collect()
        })
    })
}

const fn tally(
    retained: usize,
    lifecycle: SubjectKeyLifecycleV1,
) -> Result<usize, OrphanRecoveryErrorV1> {
    match lifecycle {
        SubjectKeyLifecycleV1::Live(_) | SubjectKeyLifecycleV1::DestructionPending => Ok(retained),
        SubjectKeyLifecycleV1::Absent => Ok(retained + 1),
        SubjectKeyLifecycleV1::Destroyed => {
            Err(OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized)
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
