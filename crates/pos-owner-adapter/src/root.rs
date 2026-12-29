#![cfg(any(test, feature = "test-support"))]
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_core::owner_consent_permit::mint_owner_consent_permit;
use pos_core::{KeyRegistrationOutcomeV1, OwnerConsentPermitV1, StoreVersionRefusalV1};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_store::owner_store_binding::{
    OwnerStoreBindingErrorV1, OwnerStoreContextV1, QualifiedSqliteStoreV1,
};
use pos_store::owner_store_composition::{OwnerStoreCompositionErrorV1, OwnerStoreRootGuardV1};
use pos_store::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use pos_store::sqlite::owner_consent_append::bind_owner_consent_permit;
use pos_store::sqlite::owner_store_adapters::{
    key_registry_present, register_owner_signing_key, require_erasure_fence_table_ready,
};
use pos_store::sqlite::subject_append_receipts::SubjectAppendMacKeyV1;
use pos_store::subject_nonce_reservation::{
    DurableSubjectNonceReservationV1, SubjectNonceLedgerStorageErrorV1, SubjectNonceLedgerStorageV1,
};

use crate::destruction::{resume_destructions, DestructionFailureV1, DestructionReportV1};
use crate::enrollment::read_ledger;
use crate::orphan_recovery::recover_orphans;

const STATE_LEAF: &str = "pigloros";

mod signing_key;

#[derive(Clone, Copy, Debug)]
pub struct OwnerRootPathsV1<'a> {
    pub state_directory: &'a Path,
    pub database_directory: &'a Path,
    pub main_basename: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OwnerRootErrorV1 {
    #[error("owner store lock unavailable")]
    StoreLockUnavailable,
    #[error("erasure fence unreadable")]
    ErasureFenceUnreadable,
    #[error("owner interface unavailable")]
    InterfaceUnavailable,
    #[error("owner signing identity refused")]
    SigningIdentityRefused,
    #[error(transparent)]
    StoreVersion(StoreVersionRefusalV1),
}

#[derive(Debug)]
pub struct OwnerNonceLedgerV1<'lock> {
    lock: &'lock SubjectEncryptorLock,
}

impl SubjectNonceLedgerStorageV1 for OwnerNonceLedgerV1<'_> {
    fn read_ledger_bytes(&mut self) -> Result<Vec<u8>, SubjectNonceLedgerStorageErrorV1> {
        self.lock
            .read_nonce_ledger_bytes()
            .map_err(|_| SubjectNonceLedgerStorageErrorV1)
    }

    fn replace_ledger_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), SubjectNonceLedgerStorageErrorV1> {
        self.lock
            .replace_nonce_ledger_bytes(bytes)
            .map_err(|_| SubjectNonceLedgerStorageErrorV1)
    }
}

#[derive(Debug)]
pub struct OwnerRootSeamsV1<'root> {
    pub store: &'root mut QualifiedSqliteStoreV1,
    pub mac_key: &'root SubjectAppendMacKeyV1,
    pub permit: OwnerConsentPermitV1,
    pub nonces: DurableSubjectNonceReservationV1<OwnerNonceLedgerV1<'root>>,
    pub lock: &'root SubjectEncryptorLock,
}

#[derive(Debug)]
#[must_use = "the owner root holds the encryptor lock and the store"]
pub struct OwnerRootV1 {
    store: QualifiedSqliteStoreV1,
    mac_key: SubjectAppendMacKeyV1,
    permit: OwnerConsentPermitV1,
    state_leaf: PathBuf,
    // Declared last so the encryptor lock is released after the store.
    lock: SubjectEncryptorLock,
}

impl OwnerRootV1 {
    /// # Errors
    /// Returns `StoreVersion` for a database of another store version,
    /// `StoreLockUnavailable` if the store lock or qualified open otherwise fails,
    /// `ErasureFenceUnreadable` if the erasure fence table cannot be read, or
    /// `InterfaceUnavailable` if the encryptor lock, seams, or startup admission fails.
    pub fn compose(paths: &OwnerRootPathsV1<'_>) -> Result<Self, OwnerRootErrorV1> {
        let lock = SubjectEncryptorLock::acquire(paths.state_directory)
            .ok()
            .ok_or(OwnerRootErrorV1::InterfaceUnavailable)?;
        let mut store = open_store(paths)?;
        let bound = bind_seams(&mut store, paths.state_directory)
            .and_then(|sealed| admit_readiness(&mut store, &lock).map(|()| sealed));
        match bound {
            Ok((permit, mac_key)) => Ok(Self {
                store,
                mac_key,
                permit,
                state_leaf: paths.state_directory.join(STATE_LEAF),
                lock,
            }),
            Err(error) => {
                dispose(store);
                Err(error)
            }
        }
    }

    pub const fn lock(&self) -> &SubjectEncryptorLock {
        &self.lock
    }

    pub const fn seams(&mut self) -> OwnerRootSeamsV1<'_> {
        let nonces = DurableSubjectNonceReservationV1::new(
            OwnerNonceLedgerV1 { lock: &self.lock },
            self.store.store_file_id(),
        );
        OwnerRootSeamsV1 {
            store: &mut self.store,
            mac_key: &self.mac_key,
            permit: self.permit,
            nonces,
            lock: &self.lock,
        }
    }

    /// # Errors
    /// Returns `StoreLockUnavailable` if the store close cannot be proven.
    pub fn close(self) -> Result<(), OwnerRootErrorV1> {
        self.store
            .close()
            .ok()
            .ok_or(OwnerRootErrorV1::StoreLockUnavailable)
    }

    /// # Errors
    /// Returns `SigningIdentityRefused` if the registry refuses the epoch or key, or the mapped
    /// store error if the guarded operation did not run.
    pub fn register_signing_identity(
        &mut self,
        epoch: u64,
        signing: &SigningKeyMaterial,
    ) -> Result<KeyRegistrationOutcomeV1, OwnerRootErrorV1> {
        self.store
            .guarded(|binding| {
                register_owner_signing_key(
                    binding,
                    epoch,
                    signing.material_digest(),
                    signing.public_verification_key(),
                )
            })
            .map_err(OwnerStoreCompositionErrorV1::Store)
            .map_err(report)
            .and_then(|registered| {
                registered
                    .ok()
                    .ok_or(OwnerRootErrorV1::SigningIdentityRefused)
            })
    }
}

fn open_store(paths: &OwnerRootPathsV1<'_>) -> Result<QualifiedSqliteStoreV1, OwnerRootErrorV1> {
    OwnerStoreRootGuardV1::lock_lease_free(
        paths.database_directory,
        paths.main_basename,
        OwnerStoreModeLockKindV1::Shared,
    )
    .and_then(|guard| {
        guard
            .open(Arc::new(OwnerStoreContextV1::default()))
            .map_err(|refusal| refusal.error)
    })
    .map(|composed| composed.store)
    .map_err(report)
}

fn bind_seams(
    store: &mut QualifiedSqliteStoreV1,
    state_directory: &Path,
) -> Result<(OwnerConsentPermitV1, SubjectAppendMacKeyV1), OwnerRootErrorV1> {
    mint_owner_consent_permit()
        .ok()
        .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
        .and_then(|permit| {
            bind_owner_consent_permit(store, permit)
                .map(|()| permit)
                .map_err(OwnerStoreCompositionErrorV1::Store)
                .map_err(report)
        })
        .and_then(|permit| {
            SubjectAppendMacKeyV1::load_or_create(&state_directory.join(STATE_LEAF))
                .ok()
                .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
                .map(|mac_key| (permit, mac_key))
        })
}

fn admit_readiness(
    store: &mut QualifiedSqliteStoreV1,
    lock: &SubjectEncryptorLock,
) -> Result<(), OwnerRootErrorV1> {
    store
        .guarded(require_erasure_fence_table_ready)
        .map_err(OwnerStoreCompositionErrorV1::Store)
        .map_err(report)
        .and_then(|ready| ready.ok().ok_or(OwnerRootErrorV1::ErasureFenceUnreadable))
        .and_then(|()| admit_after_probe(store, lock))
}

fn admit_after_probe(
    store: &mut QualifiedSqliteStoreV1,
    lock: &SubjectEncryptorLock,
) -> Result<(), OwnerRootErrorV1> {
    admit_ledger(lock)
        .and_then(|()| recover_startup(store, lock))
        .and_then(|()| resume_startup(store, lock))
}

fn resume_startup(
    store: &mut QualifiedSqliteStoreV1,
    lock: &SubjectEncryptorLock,
) -> Result<(), OwnerRootErrorV1> {
    if registry_absent(store) {
        Ok(())
    } else {
        settle(resume_destructions(lock, store))
    }
}

fn registry_absent(store: &mut QualifiedSqliteStoreV1) -> bool {
    store
        .guarded(key_registry_present)
        .is_ok_and(|read| matches!(read, Ok(false)))
}

fn settle(
    outcome: Result<DestructionReportV1, DestructionFailureV1>,
) -> Result<(), OwnerRootErrorV1> {
    outcome
        .ok()
        .filter(|report| {
            !report
                .failed
                .iter()
                .any(|(_, failure)| matches!(failure, DestructionFailureV1::ContextQuarantined))
        })
        .map(drop)
        .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
}

fn admit_ledger(lock: &SubjectEncryptorLock) -> Result<(), OwnerRootErrorV1> {
    provision_ledger(lock).and_then(|()| {
        read_ledger(lock)
            .map(drop)
            .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
    })
}

fn provision_ledger(lock: &SubjectEncryptorLock) -> Result<(), OwnerRootErrorV1> {
    SubjectNonceLedgerV1::new(Vec::new())
        .ok()
        .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
        .and_then(|empty| {
            lock.provision_nonce_ledger_if_absent(empty.as_bytes())
                .is_ok()
                .then_some(())
                .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
        })
}

fn recover_startup(
    store: &mut QualifiedSqliteStoreV1,
    lock: &SubjectEncryptorLock,
) -> Result<(), OwnerRootErrorV1> {
    recover_orphans(lock, store)
        .map(drop)
        .map_err(|_| OwnerRootErrorV1::InterfaceUnavailable)
}

fn dispose(store: QualifiedSqliteStoreV1) {
    store.close().ok();
}

const fn report(error: OwnerStoreCompositionErrorV1) -> OwnerRootErrorV1 {
    match error {
        OwnerStoreCompositionErrorV1::StoreLockUnavailable
        | OwnerStoreCompositionErrorV1::Lease(_)
        | OwnerStoreCompositionErrorV1::Store(
            OwnerStoreBindingErrorV1::Unavailable
            | OwnerStoreBindingErrorV1::IdentityMismatch
            | OwnerStoreBindingErrorV1::Quarantined,
        ) => OwnerRootErrorV1::StoreLockUnavailable,
        OwnerStoreCompositionErrorV1::Store(
            refused @ (OwnerStoreBindingErrorV1::StoreVersion(_)
            | OwnerStoreBindingErrorV1::Admission(_)
            | OwnerStoreBindingErrorV1::ModeBinding(_)),
        ) => version_or_interface_report(refused),
    }
}

/// A refused store version keeps its cause; the rest is an unavailable interface.
const fn version_or_interface_report(error: OwnerStoreBindingErrorV1) -> OwnerRootErrorV1 {
    match error {
        OwnerStoreBindingErrorV1::StoreVersion(refusal) => OwnerRootErrorV1::StoreVersion(refusal),
        OwnerStoreBindingErrorV1::Admission(_)
        | OwnerStoreBindingErrorV1::ModeBinding(_)
        | OwnerStoreBindingErrorV1::Unavailable
        | OwnerStoreBindingErrorV1::IdentityMismatch
        | OwnerStoreBindingErrorV1::Quarantined => OwnerRootErrorV1::InterfaceUnavailable,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
