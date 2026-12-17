#![cfg(any(test, feature = "test-support"))]
//! The Linux owner root: the composition of the owner process over the
//! qualified owner store.
//!
//! [`OwnerRootV1::compose`] runs the startup steps in order, each nonblocking,
//! the first refusal being the result and no later step running:
//!
//! 1. the E16 lifetime encryptor lock;
//! 2. the pre-screen of the installed main candidate and the in-child Gateway
//!    mode lock, shared, held for the process lifetime;
//! 3. the full qualified open, with the one identity check against the
//!    pre-screen key and the mode attach, through the single composition
//!    guard. The owner is lease-free: it never takes the consent lease, the
//!    coordinator or the authority guard;
//! 4. the owner consent permit, minted and bound to the store, and the owner
//!    append-MAC key, loaded or created in the E16 state directory;
//! 5. the read-only B6 readiness check: the erasure fence table of the store
//!    must exist and be readable. No row is read; each command checks the rows
//!    of its own Timelines, and the owner never writes or reconciles them;
//! 6. SNL1 admission: the canonical empty ledger is created under the held
//!    lock only when the nonce ledger is absent, and the ledger then must
//!    decode and validate. A present ledger is never rewritten;
//! 7. orphan recovery: every unregistered attempt of this store is cleaned up,
//!    except an attempt whose recorded root Timeline carries a B6 row, which
//!    is left for a later start. A store with no key registry has no attempts,
//!    and compose creates none;
//! 8. destruction resume: every pending `SubjectDataEncryption` destruction is
//!    resumed, one identity at a time. A failure of one identity leaves it
//!    pending and blocks neither the invocation nor the other identities,
//!    unless its store context is quarantined. A pass that cannot enumerate
//!    the pending destructions, or that meets a quarantined store context for
//!    any identity, refuses readiness. A store with no key registry
//!    has nothing pending. The pass runs only after steps 1 to 7 succeeded; a
//!    refusal of any of them leaves every pending destruction untouched.
//!
//! A refusal after the store opened closes the store by managed disposal. The
//! owner reports a key mismatch, unproven disposal and any lock, pre-screen
//! or constructor refusal as [`OwnerRootErrorV1::StoreLockUnavailable`], an
//! unreadable fence table as [`OwnerRootErrorV1::ErasureFenceUnreadable`], and
//! an unbound mode binding, an unprovisionable or undecodable ledger and a
//! refused orphan recovery as [`OwnerRootErrorV1::InterfaceUnavailable`].
//!
//! [`OwnerRootV1::seams`] hands out the consumer seams: the qualified store,
//! the append-MAC key, the bound permit and the durable nonce reservation over
//! the held ledger lock. [`OwnerRootV1::register_signing_identity`] registers
//! the owner's own signing identity as the fixed owner id and role pair, which
//! the destruction resume of step 8 does not drive, and
//! [`OwnerRootV1::load_or_create_signing_identity`] keeps that key as a `0600`
//! file in the same state directory leaf and registers it.
//!
//! The root stays test-support gated, and the owner executable stays
//! unavailable, until owner activation.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_core::owner_consent_permit::mint_owner_consent_permit;
use pos_core::{KeyRegistrationOutcomeV1, OwnerConsentPermitV1};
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

/// The leaf of the E16 state directory that holds the lock, the ledger and the
/// append-MAC key.
const STATE_LEAF: &str = "pigloros";

mod signing_key;

/// Where the owner root finds its state and its store.
#[derive(Clone, Copy, Debug)]
pub struct OwnerRootPathsV1<'a> {
    /// The E16 state directory; the lock, ledger and key live in its leaf.
    pub state_directory: &'a Path,
    /// The directory of the installed store.
    pub database_directory: &'a Path,
    /// The basename of the installed store's main file.
    pub main_basename: &'a str,
}

/// Why the owner root refused, as the owner surface reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OwnerRootErrorV1 {
    /// The store's mode lock, pre-screen or qualified open refused, including
    /// an identity mismatch and a quarantined disposal.
    #[error("owner store lock unavailable")]
    StoreLockUnavailable,
    /// The erasure fence table of the store cannot be read.
    #[error("erasure fence unreadable")]
    ErasureFenceUnreadable,
    /// The E16 lock, the mode binding, the permit or the append-MAC key is
    /// unavailable.
    #[error("owner interface unavailable")]
    InterfaceUnavailable,
    /// The registry refused the owner's signing identity.
    #[error("owner signing identity refused")]
    SigningIdentityRefused,
}

/// The nonce ledger storage over the held E16 lock.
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

/// The consumer seams of a composed owner root.
#[derive(Debug)]
pub struct OwnerRootSeamsV1<'root> {
    /// The qualified owner store.
    pub store: &'root mut QualifiedSqliteStoreV1,
    /// The owner append-MAC key.
    pub mac_key: &'root SubjectAppendMacKeyV1,
    /// The owner consent permit the store has bound.
    pub permit: OwnerConsentPermitV1,
    /// The durable nonce reservation, bound to the proven store identity.
    pub nonces: DurableSubjectNonceReservationV1<OwnerNonceLedgerV1<'root>>,
    /// The held E16 encryptor lock, borrowed beside the store.
    pub lock: &'root SubjectEncryptorLock,
}

/// The composed owner process: its encryptor lock, qualified store, append-MAC
/// key and bound consent permit.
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
    /// Compose the owner root over the installed store at `paths`.
    ///
    /// # Errors
    /// Returns `InterfaceUnavailable` when the E16 lock, the mode binding, the
    /// permit or the append-MAC key is unavailable, and `StoreLockUnavailable`
    /// for every refusal of the mode lock, the pre-screen and the qualified
    /// open. A refusal after the store opened closes the store.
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

    /// The held E16 encryptor lock, for the owner adapters built on it.
    pub const fn lock(&self) -> &SubjectEncryptorLock {
        &self.lock
    }

    /// The consumer seams of this root.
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

    /// Close the store, then release the encryptor lock.
    ///
    /// # Errors
    /// Returns `StoreLockUnavailable` when the close is not proven; the
    /// connection is then retained until process exit.
    pub fn close(self) -> Result<(), OwnerRootErrorV1> {
        self.store
            .close()
            .ok()
            .ok_or(OwnerRootErrorV1::StoreLockUnavailable)
    }

    /// Register the owner's own signing identity at `epoch`, under the fixed
    /// owner id and role pair of the owner process.
    ///
    /// # Errors
    /// Returns `SigningIdentityRefused` when the registry refuses the epoch or
    /// the key, or when the commit outcome is unknown (registering the same
    /// key again is idempotent, so the caller may retry), and the report of
    /// the store's refusal when the guarded operation did not run.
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

/// Run the pre-screen, the mode lock and the qualified open of a lease-free
/// participant, and return the store.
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

/// Bind the owner consent permit and load or create the append-MAC key.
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

/// Run the read-only erasure fence table check, ledger admission, orphan
/// recovery and destruction resume.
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

/// Admit the ledger, recover the orphans of unregistered attempts, then resume
/// the pending destructions.
fn admit_after_probe(
    store: &mut QualifiedSqliteStoreV1,
    lock: &SubjectEncryptorLock,
) -> Result<(), OwnerRootErrorV1> {
    admit_ledger(lock)
        .and_then(|()| recover_startup(store, lock))
        .and_then(|()| resume_startup(store, lock))
}

/// Resume the pending destructions of a store that holds a key registry. An
/// identity that stays pending is seen as pending by the command; a pass that
/// cannot run refuses readiness.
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

/// Whether the store is known to hold no key registry, so nothing is pending.
fn registry_absent(store: &mut QualifiedSqliteStoreV1) -> bool {
    store
        .guarded(key_registry_present)
        .is_ok_and(|read| matches!(read, Ok(false)))
}

/// A pass that could not run, or that found the store context quarantined for
/// any identity, refuses readiness; any other failure of a single identity does
/// not.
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

/// Create the canonical empty ledger when it is absent, then require the
/// ledger to decode and validate.
fn admit_ledger(lock: &SubjectEncryptorLock) -> Result<(), OwnerRootErrorV1> {
    provision_ledger(lock).and_then(|()| {
        read_ledger(lock)
            .map(drop)
            .ok_or(OwnerRootErrorV1::InterfaceUnavailable)
    })
}

/// Create the empty ledger when it is absent.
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

/// Recover the orphans of unregistered attempts of this store.
fn recover_startup(
    store: &mut QualifiedSqliteStoreV1,
    lock: &SubjectEncryptorLock,
) -> Result<(), OwnerRootErrorV1> {
    recover_orphans(lock, store)
        .map(drop)
        .map_err(|_| OwnerRootErrorV1::InterfaceUnavailable)
}

/// Close a store the root will not keep. A close that is not proven leaves the
/// connection retained until process exit, and the refusal stands.
fn dispose(store: QualifiedSqliteStoreV1) {
    store.close().ok();
}

/// How the owner surface reports a composition refusal.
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
            OwnerStoreBindingErrorV1::Admission(_) | OwnerStoreBindingErrorV1::ModeBinding(_),
        ) => OwnerRootErrorV1::InterfaceUnavailable,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
