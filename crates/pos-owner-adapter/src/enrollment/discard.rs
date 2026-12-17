#![cfg(any(test, feature = "test-support"))]

use pos_crypto::subject_nonce_ledger::{SubjectNonceLedgerV1, SubjectStoreFileIdV1};
use pos_owner_bridge::encryptor_lock::linux::{
    SubjectEncryptorLock, SubjectKeyArtifactName, SubjectOwnerExclusiveGuard,
};
use pos_owner_bridge::OwnerError;

use super::{read_ledger, write_ledger, EnrollmentStore, DURABLE_WRITE, REGISTRY};

pub(super) struct Attempt<'a> {
    pub(super) epoch: u64,
    pub(super) store_file_id: SubjectStoreFileIdV1,
    pub(super) names: &'a [SubjectKeyArtifactName; 2],
}

pub(super) fn discard_attempt(
    lock: &SubjectEncryptorLock,
    owner: &SubjectOwnerExclusiveGuard<'_>,
    store: &mut impl EnrollmentStore,
    attempt: &Attempt<'_>,
) -> Result<(), OwnerError> {
    let owner_id = owner.owner_id();
    // This read also refuses under an erasure fence, keeping every artifact
    // for orphan recovery at the next owner start.
    let ceiling = store.staged_epoch_ceiling(owner_id, attempt.epoch)?;
    let ledger = read_ledger(lock)
        .filter(|_| ceiling < attempt.epoch)
        .ok_or(REGISTRY)?;
    let row = ledger
        .rows()
        .find(|row| row.owner_id == owner_id && row.epoch == attempt.epoch);
    if !row.is_some_and(|row| row.store_file_id != attempt.store_file_id) {
        for name in attempt.names {
            lock.delete_subject_key_artifact(owner, name)
                .or(Err(DURABLE_WRITE))?;
        }
    }
    if let Some(row) = row.filter(|row| row.store_file_id == attempt.store_file_id) {
        SubjectNonceLedgerV1::new(ledger.rows().filter(|other| *other != row).cloned())
            // Unreachable error: dropping one row of a valid nonce ledger leaves a
            // smaller ledger with unique identities in the same order.
            .or(Err(DURABLE_WRITE))
            .and_then(|smaller| write_ledger(lock, &smaller))?;
    }
    store.delete_staging_record(owner_id, attempt.epoch)
}
