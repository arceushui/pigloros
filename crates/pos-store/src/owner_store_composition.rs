#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L4: the one composition module of the qualified owner store
//! (Redmine #1565).
//!
//! [`OwnerStoreRootGuardV1`] owns ADR-137 L4 steps 1 to 5 as ADR-137
//! Amendment 1 (change C) and ADR-123 Amendment 1 fix them:
//!
//! 1. the pre-screen of the main candidate, whose `(dev, ino)` is the guard's
//!    single key ([`OwnerStorePreScreenV1`]);
//! 2. the in-child Gateway mode lock on that key;
//! 3. for a lease holder (`serve`, Local Principal provisioning), the ADR-137
//!    L3 consent lease lock on that key;
//! 4. the full ADR-123 setup in `QualifiedSqliteStoreV1::open`, which takes
//!    the guard by reference and reads the key from it;
//! 5. the constructor's one identity check. On its `IdentityMismatch`, which
//!    follows proven disposal, a lease holder gets `LeaseIdentityMismatch`
//!    and a lease-free participant the fixed unavailable result, and the
//!    guard releases the lease and then the mode lock. When disposal is not
//!    proven the constructor's quarantine result is returned and the guard
//!    moves every lock witness into the process-lifetime retirement slot,
//!    releasing nothing.
//!
//! After a successful step 5 a lease holder commits the ADR-137 L5 generation
//! inside the qualified store's guarded `BEGIN IMMEDIATE`; the lock witnesses
//! then live in the retirement slot for the process lifetime. A refused L5
//! closes the store by managed disposal before the locks are released, and an
//! unproven close quarantines and retains them.
//!
//! Every step is nonblocking and the first refusal is the result: no later
//! step runs. Locks are released only in reverse order of acquisition, only
//! when no connection was opened or after proven disposal. A panic that
//! unwinds out of step 4, step 5, L5 or the managed close retires every lock
//! witness before the unwind resumes, because the constructor keeps an
//! opened connection while it unwinds (ADR-123 §6). Everything here stays
//! test-support gated until owner activation (#1438).

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;

use crate::owner_store_binding::{
    OwnerStoreBindingErrorV1, OwnerStoreContextV1, QualifiedSqliteStoreV1,
};
use crate::owner_store_mode_lock::{OwnerStoreModeLockKindV1, OwnerStoreModeLockV1};
use crate::owner_store_pre_screen::OwnerStorePreScreenV1;
use crate::sqlite::gateway_consent_lease::{
    acquire_gateway_consent_lease, commit_gateway_consent_lease_generation,
    ConsentLeaseGenerationV1, GatewayConsentLeaseErrorV1, GatewayConsentLeaseV1,
};

/// The process-lifetime retirement slot of the composition root (ADR-123 §1,
/// §6; ADR-137 L3). A guard moved here is never dropped, so its locks are
/// released only by process exit.
static RETIREMENT_SLOT: Mutex<Vec<OwnerStoreRootGuardV1>> = Mutex::new(Vec::new());

/// What [`OwnerStoreRootGuardV1::open`] does with the guard after steps 4, 5
/// and L5 returned.
enum DispositionV1 {
    /// No connection stays open: dropping the guard releases its locks.
    Release,
    /// A connection stays open or was quarantined: the guard is retired.
    Retire,
}

/// The guard's disposition and the composition result.
type ConcludedV1 = (
    DispositionV1,
    Result<OwnerStoreCompositionV1, OwnerStoreCompositionErrorV1>,
);

/// Why a composition step refused. Every variant is payload-free beyond the
/// closed refusal of the step that failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OwnerStoreCompositionErrorV1 {
    /// The in-child Gateway mode lock is held on the conflicting side, or the
    /// coordination child or its mode-lock entry is missing or unsafe
    /// (L4 step 2). No fallback lock is tried.
    #[error("protected store mode lock unavailable")]
    StoreLockUnavailable,
    /// A lease refusal: `LeaseHeld` or `LeaseUnavailable` at L4 step 3,
    /// `LeaseIdentityMismatch` at step 5, or an L5 generation refusal.
    #[error(transparent)]
    Lease(GatewayConsentLeaseErrorV1),
    /// A store refusal: the fixed unavailable result for a failed pre-screen
    /// (step 1) or a lease-free identity mismatch, every other constructor
    /// refusal, and the quarantine result `Quarantined`.
    #[error(transparent)]
    Store(OwnerStoreBindingErrorV1),
}

/// A composed qualified owner store whose lock witnesses live in the
/// retirement slot.
#[derive(Debug)]
#[must_use = "the composed store is the only handle to the bound connection"]
pub struct OwnerStoreCompositionV1 {
    /// The qualified store; its managed close is the caller's.
    pub store: QualifiedSqliteStoreV1,
    /// The committed ADR-137 L5 generation of a lease holder; `None` for a
    /// lease-free composition.
    pub generation: Option<ConsentLeaseGenerationV1>,
}

/// The root guard: the pre-screen key, the mode-lock witness and, in leased
/// composition, the lease witness (ADR-137 L4, Amendment 1).
///
/// Fields drop in declaration order, so releasing the guard releases the
/// lease, then the mode lock, then the pre-screen witnesses: the reverse of
/// acquisition.
#[must_use = "the guard holds the mode lock and any lease until it opens the store"]
pub struct OwnerStoreRootGuardV1 {
    lease: Option<GatewayConsentLeaseV1>,
    _mode_lock: OwnerStoreModeLockV1,
    pre_screen: OwnerStorePreScreenV1,
    directory: PathBuf,
    main_basename: String,
}

impl OwnerStoreRootGuardV1 {
    /// Run L4 steps 1 to 3 of a lease holder: pre-screen, the shared mode lock
    /// and the consent lease lock, all on the one pre-screen key.
    ///
    /// # Errors
    /// Returns `Store(Unavailable)` for a failed pre-screen,
    /// `StoreLockUnavailable` for a refused mode lock, and
    /// `Lease(LeaseHeld)` or `Lease(LeaseUnavailable)` for a refused lease;
    /// the mode lock is then released again.
    pub fn lock_leased(
        test_database_directory: &Path,
        main_basename: &str,
    ) -> Result<Self, OwnerStoreCompositionErrorV1> {
        Self::lock(
            test_database_directory,
            main_basename,
            OwnerStoreModeLockKindV1::Shared,
            true,
        )
    }

    /// Run L4 steps 1 and 2 of a lease-free participant (an offline writer or
    /// the owner): pre-screen and the mode lock of `kind`, with no lease.
    ///
    /// # Errors
    /// Returns `Store(Unavailable)` for a failed pre-screen and
    /// `StoreLockUnavailable` for a refused mode lock.
    pub fn lock_lease_free(
        test_database_directory: &Path,
        main_basename: &str,
        kind: OwnerStoreModeLockKindV1,
    ) -> Result<Self, OwnerStoreCompositionErrorV1> {
        Self::lock(test_database_directory, main_basename, kind, false)
    }

    /// Run L4 steps 4 and 5 and, for a lease holder, the L5 generation.
    ///
    /// # Errors
    /// Returns `Lease(LeaseIdentityMismatch)` (lease holder) or
    /// `Store(Unavailable)` (lease-free) after the constructor's
    /// proven-disposal `IdentityMismatch`, `Store` with every other
    /// constructor refusal, and `Lease` with an L5 refusal after the store
    /// was closed; the guard's locks are then released, the lease first. The
    /// quarantine result `Store(Quarantined)`, from the constructor or from an
    /// unproven close after a refused L5, retains every lock witness.
    ///
    /// # Panics
    /// Resumes a panic of steps 4, 5, L5 or the managed close after the
    /// guard was retired, so the unwind releases no lock.
    pub fn open(
        self,
        context: Arc<OwnerStoreContextV1>,
    ) -> Result<OwnerStoreCompositionV1, OwnerStoreCompositionErrorV1> {
        let concluded = catch_unwind(AssertUnwindSafe(|| {
            self.conclude(QualifiedSqliteStoreV1::open(context, &self))
        }));
        match concluded {
            Ok((DispositionV1::Release, result)) => result,
            Ok((DispositionV1::Retire, result)) => {
                retire(self);
                result
            }
            Err(unwind) => {
                retire(self);
                resume_unwind(unwind)
            }
        }
    }

    /// The single pre-screen key of this guard.
    pub(crate) const fn pre_screen_key(&self) -> SubjectStoreFileIdV1 {
        self.pre_screen.key()
    }

    /// The database directory the guard pre-screened.
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    /// The main basename the guard pre-screened.
    pub(crate) fn main_basename(&self) -> &str {
        &self.main_basename
    }

    fn lock(
        directory: &Path,
        main_basename: &str,
        kind: OwnerStoreModeLockKindV1,
        leased: bool,
    ) -> Result<Self, OwnerStoreCompositionErrorV1> {
        OwnerStorePreScreenV1::screen(directory, main_basename)
            .ok_or(OwnerStoreCompositionErrorV1::Store(
                OwnerStoreBindingErrorV1::Unavailable,
            ))
            .and_then(|pre_screen| {
                OwnerStoreModeLockV1::try_acquire(&pre_screen, kind)
                    .map_err(|_| OwnerStoreCompositionErrorV1::StoreLockUnavailable)
                    .and_then(|mode_lock| {
                        lease_when(leased, &pre_screen).map(|lease| Self {
                            lease,
                            _mode_lock: mode_lock,
                            pre_screen,
                            directory: directory.to_path_buf(),
                            main_basename: main_basename.to_owned(),
                        })
                    })
            })
    }

    /// Map the constructor's result. A refusal releases the locks; the
    /// quarantine result retires them instead.
    fn conclude(
        &self,
        opened: Result<QualifiedSqliteStoreV1, OwnerStoreBindingErrorV1>,
    ) -> ConcludedV1 {
        match opened {
            Ok(store) => self.commit(store),
            Err(OwnerStoreBindingErrorV1::Quarantined) => quarantined(),
            Err(OwnerStoreBindingErrorV1::IdentityMismatch) => {
                (DispositionV1::Release, Err(self.mismatch()))
            }
            Err(error) => (
                DispositionV1::Release,
                Err(OwnerStoreCompositionErrorV1::Store(error)),
            ),
        }
    }

    /// The L4 step-5 result after proven disposal; the guard then releases
    /// the lease and then the mode lock.
    const fn mismatch(&self) -> OwnerStoreCompositionErrorV1 {
        if self.lease.is_some() {
            OwnerStoreCompositionErrorV1::Lease(GatewayConsentLeaseErrorV1::LeaseIdentityMismatch)
        } else {
            OwnerStoreCompositionErrorV1::Store(OwnerStoreBindingErrorV1::Unavailable)
        }
    }

    /// Commit any L5 generation, then retire the locks for the process
    /// lifetime; a refusal disposes of the store first.
    fn commit(&self, mut store: QualifiedSqliteStoreV1) -> ConcludedV1 {
        match self.generation(&mut store) {
            Ok(generation) => (
                DispositionV1::Retire,
                Ok(OwnerStoreCompositionV1 { store, generation }),
            ),
            Err(error) => dispose(store, error),
        }
    }

    /// ADR-137 L5 inside one guarded `BEGIN IMMEDIATE`, for a lease holder.
    fn generation(
        &self,
        store: &mut QualifiedSqliteStoreV1,
    ) -> Result<Option<ConsentLeaseGenerationV1>, OwnerStoreCompositionErrorV1> {
        self.lease.as_ref().map_or(Ok(None), |lease| {
            store
                .guarded(|binding| commit_gateway_consent_lease_generation(lease, binding))
                .map_err(OwnerStoreCompositionErrorV1::Store)
                .and_then(|committed| {
                    committed
                        .map(Some)
                        .map_err(OwnerStoreCompositionErrorV1::Lease)
                })
        })
    }
}

/// Close the store by managed disposal. A proven close returns `error` and
/// releases the locks; otherwise the locks are retired and the quarantine
/// result is returned.
fn dispose(store: QualifiedSqliteStoreV1, error: OwnerStoreCompositionErrorV1) -> ConcludedV1 {
    if store.close().is_ok() {
        (DispositionV1::Release, Err(error))
    } else {
        quarantined()
    }
}

/// The quarantine result, which retires every lock witness.
const fn quarantined() -> ConcludedV1 {
    (
        DispositionV1::Retire,
        Err(OwnerStoreCompositionErrorV1::Store(
            OwnerStoreBindingErrorV1::Quarantined,
        )),
    )
}

/// L4 step 3 for a lease holder; nothing for a lease-free participant.
fn lease_when(
    leased: bool,
    pre_screen: &OwnerStorePreScreenV1,
) -> Result<Option<GatewayConsentLeaseV1>, OwnerStoreCompositionErrorV1> {
    if leased {
        acquire_gateway_consent_lease(pre_screen)
            .map(Some)
            .map_err(OwnerStoreCompositionErrorV1::Lease)
    } else {
        Ok(None)
    }
}

/// Move a guard into the retirement slot: its locks are never released.
fn retire(guard: OwnerStoreRootGuardV1) {
    RETIREMENT_SLOT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(guard);
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
