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
//! The guard counts toward a bounded retirement slot from its pre-screen
//! until it drops, so a process holds at most `RETIREMENT_CAPACITY` guards and
//! the slot cannot grow without bound; a full slot is the fixed unavailable
//! result before any lock is taken (ADR-123 §1).
//!
//! After a successful step 5 a lease holder commits the ADR-137 L5 generation
//! inside the qualified store's guarded `BEGIN IMMEDIATE`; the lock witnesses
//! then live in the retirement slot for the process lifetime. A refused L5
//! closes the store by managed disposal before the locks are released, and an
//! unproven close quarantines and retains them. An L5 that never started
//! (admission or the interlock refused before its transaction) and a close
//! refused by a busy admission (`OperationActive`) before any lower lock are
//! definite outcomes: the store and the guard come back in the refusal's
//! `unstarted` handle, whose `retry()` reruns L5 after an L5 that never started
//! and only the close after a refused L5, and nothing
//! is quarantined or dropped (ADR-137 driver 5). A close refused with
//! `ContextQuarantined` is permanent: the guard is retired and no handle is
//! returned.
//!
//! Every step is nonblocking and the first refusal is the result: no later step
//! runs. Locks are released only in reverse order of acquisition, only when no
//! connection was opened or after proven disposal. A panic that unwinds out of
//! step 4, step 5, L5 or the managed close retires every lock witness before the
//! unwind resumes, because the constructor keeps an opened connection while it
//! unwinds.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use pos_core::ConsentLeaseGenerationV1;
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use rustix::fd::OwnedFd;

use crate::owner_store_binding::{
    OwnerStoreBindingErrorV1, OwnerStoreCloseErrorV1, OwnerStoreContextV1, QualifiedSqliteStoreV1,
};
use crate::owner_store_mode_lock::{OwnerStoreModeLockKindV1, OwnerStoreModeLockV1};
use crate::owner_store_pre_screen::OwnerStorePreScreenV1;
use crate::sqlite::gateway_consent_lease::{
    acquire_gateway_consent_lease, commit_gateway_consent_lease_generation,
    GatewayConsentLeaseErrorV1, GatewayConsentLeaseV1,
};

/// How many root guards, live or retired, the process holds at most. A guard
/// is counted from its pre-screen until it is dropped; a retired guard is never
/// dropped, so the retirement slot cannot outgrow this bound (ADR-123 §1).
const RETIREMENT_CAPACITY: usize = 128;

/// The process-lifetime retirement slot of the composition root (ADR-123 §1,
/// §6; ADR-137 L3). A guard moved here is never dropped, so its locks are
/// released only by process exit.
static RETIREMENT_SLOT: RetirementSlotV1 = RetirementSlotV1::new(RETIREMENT_CAPACITY);

/// A bounded retirement slot: `held` counts every guard that was admitted and
/// not yet dropped, so the retired guards never exceed `capacity`.
struct RetirementSlotV1 {
    held: AtomicUsize,
    capacity: usize,
    retired: Mutex<Vec<OwnerStoreRootGuardV1>>,
}

impl RetirementSlotV1 {
    const fn new(capacity: usize) -> Self {
        Self {
            held: AtomicUsize::new(0),
            capacity,
            retired: Mutex::new(Vec::new()),
        }
    }

    /// Admit one more guard, or `None` while the slot is full.
    fn reserve(&'static self) -> Option<SlotReservationV1> {
        self.held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < self.capacity).then_some(held + 1)
            })
            .ok()
            .map(|_| SlotReservationV1 { slot: self })
    }

    fn push(&self, guard: OwnerStoreRootGuardV1) {
        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(guard);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn release_in(&self, directory: &Path) {
        let released = {
            let mut retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
            let (released, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut *retired)
                .into_iter()
                .partition(|guard| guard.directory == directory);
            *retired = kept;
            released
        };
        drop(released);
    }
}

#[cfg(any(test, feature = "test-support"))]
/// Drop the retired guards of `directory`, for test processes only.
///
/// Their locks and slot places are released, so a test process can open more
/// roots than the slot holds; otherwise a retired guard lives until process exit.
pub fn release_retired_roots_in(directory: &Path) {
    RETIREMENT_SLOT.release_in(directory);
}

#[cfg(any(test, feature = "test-support"))]
/// Close every native connection a test process parked instead of retaining
/// until exit, for test processes only.
pub use crate::sqlite::owner_store_binding::reclaim_retained_connections as reclaim_retained_connections_for_test;

/// One admitted place in the retirement slot, given back when the guard drops.
struct SlotReservationV1 {
    slot: &'static RetirementSlotV1,
}

impl Drop for SlotReservationV1 {
    fn drop(&mut self) {
        self.slot.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What [`OwnerStoreRootGuardV1::open`] does with the guard after steps 4, 5
/// and L5 returned.
enum DispositionV1 {
    /// No connection stays open: dropping the guard releases its locks.
    Release,
    /// A connection stays open or was quarantined: the guard is retired.
    Retire,
    /// The store is intact and L5 or its close never ran to a definite end:
    /// the guard and the store go back to the caller to retry.
    Resume(Box<QualifiedSqliteStoreV1>),
    /// L5 refused for good and the close met a busy admission: only the close
    /// is retried, and the refusal stays in force.
    ResumeClose(Box<QualifiedSqliteStoreV1>, OwnerStoreCompositionErrorV1),
}

/// What a retry of an [`OwnerStoreUnstartedV1`] runs on the kept store.
enum PendingV1 {
    /// L5 never ran to a definite end: run it again.
    Generation(Box<QualifiedSqliteStoreV1>),
    /// L5 refused for good: only close the store, then return this refusal.
    Close(Box<QualifiedSqliteStoreV1>, OwnerStoreCompositionErrorV1),
}

impl PendingV1 {
    fn into_store(self) -> QualifiedSqliteStoreV1 {
        match self {
            Self::Generation(store) | Self::Close(store, _) => *store,
        }
    }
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

/// Why [`OwnerStoreRootGuardV1::open`] refused, and the intact guard and store
/// when the refusal was definite and nothing ended (ADR-137 driver 5).
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct OwnerStoreOpenRefusalV1 {
    /// The closed refusal of the step that failed.
    pub error: OwnerStoreCompositionErrorV1,
    /// Set when L5 never started, or the close was refused before touching the
    /// connection: nothing was quarantined or dropped, so the caller retries.
    pub unstarted: Option<Box<OwnerStoreUnstartedV1>>,
}

impl OwnerStoreOpenRefusalV1 {
    const fn refused(error: OwnerStoreCompositionErrorV1) -> Self {
        Self {
            error,
            unstarted: None,
        }
    }
}

/// An opened store that L5 or its close left intact.
///
/// The guard still holds every lock and nothing was quarantined.
///
/// Dropping it closes the store by managed disposal. A proven close releases
/// the guard's locks and its slot reservation, lease first; a refused or
/// unproven close retires the guard, since the connection stays retained.
#[must_use = "the unstarted store is the only handle to the bound connection"]
pub struct OwnerStoreUnstartedV1 {
    pending: Option<(OwnerStoreRootGuardV1, PendingV1)>,
}

impl Drop for OwnerStoreUnstartedV1 {
    fn drop(&mut self) {
        if let Some((guard, pending)) = self.pending.take() {
            match catch_unwind(AssertUnwindSafe(|| pending.into_store().close())) {
                Ok(Ok(())) => drop(guard),
                Ok(Err(_)) => retire(guard),
                Err(unwind) => {
                    retire(guard);
                    // A second panic during unwinding would abort the process.
                    if !std::thread::panicking() {
                        resume_unwind(unwind)
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for OwnerStoreUnstartedV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OwnerStoreUnstartedV1")
            .finish_non_exhaustive()
    }
}

impl OwnerStoreUnstartedV1 {
    /// Run L5 again on the kept store, with the same outcomes as
    /// [`OwnerStoreRootGuardV1::open`]. After an L5 refusal whose close met a
    /// busy admission, only the close runs again and the original L5 refusal
    /// is returned; L5 is not re-run. A definite refusal that ended nothing
    /// leaves the store in this handle to retry again, so the refusal's own
    /// `unstarted` is always `None`; any other outcome ends the handle, and a
    /// further retry is the fixed unavailable result.
    ///
    /// # Errors
    /// Returns the L5 refusal.
    ///
    /// # Panics
    /// Resumes a panic of L5 or the managed close after the guard was retired.
    pub fn retry(&mut self) -> Result<OwnerStoreCompositionV1, OwnerStoreOpenRefusalV1> {
        let Some((guard, pending)) = self.pending.take() else {
            return Err(OwnerStoreOpenRefusalV1::refused(
                OwnerStoreCompositionErrorV1::Store(OwnerStoreBindingErrorV1::Unavailable),
            ));
        };
        let concluded = catch_unwind(AssertUnwindSafe(|| guard.resume(pending)));
        guard.finish(concluded).map_err(|mut refusal| {
            self.pending = refusal
                .unstarted
                .take()
                .and_then(|mut kept| kept.pending.take());
            refusal
        })
    }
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
    reservation: SlotReservationV1,
}

impl OwnerStoreRootGuardV1 {
    /// Run L4 steps 1 to 3 of a lease holder: pre-screen, the shared mode lock
    /// and the consent lease lock, all on the one pre-screen key.
    ///
    /// # Errors
    /// Returns `Store(Unavailable)` for a failed pre-screen or a full
    /// retirement slot, `StoreLockUnavailable` for a refused mode lock, and
    /// `Lease(LeaseHeld)` or `Lease(LeaseUnavailable)` for a refused lease;
    /// the mode lock is then released again.
    pub fn lock_leased(
        test_database_directory: &Path,
        main_basename: &str,
    ) -> Result<Self, OwnerStoreCompositionErrorV1> {
        Self::lock(
            &RETIREMENT_SLOT,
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
    /// Returns `Store(Unavailable)` for a failed pre-screen or a full
    /// retirement slot and `StoreLockUnavailable` for a refused mode lock.
    pub fn lock_lease_free(
        test_database_directory: &Path,
        main_basename: &str,
        kind: OwnerStoreModeLockKindV1,
    ) -> Result<Self, OwnerStoreCompositionErrorV1> {
        Self::lock(
            &RETIREMENT_SLOT,
            test_database_directory,
            main_basename,
            kind,
            false,
        )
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
    /// unproven close after a refused L5, retains every lock witness. An L5
    /// that never started (`Store(Unavailable)` or a busy `Store(Admission)`), or a
    /// close refused by a busy admission (`OperationActive`), is a definite
    /// refusal that keeps the store: the refusal's `unstarted` retries L5, or
    /// only the close after a refused L5, and nothing is quarantined. A close refused with `ContextQuarantined` retires
    /// the guard and returns no handle.
    ///
    /// # Panics
    /// Resumes a panic of steps 4, 5, L5 or the managed close after the
    /// guard was retired, so the unwind releases no lock.
    pub fn open(
        self,
        context: Arc<OwnerStoreContextV1>,
    ) -> Result<OwnerStoreCompositionV1, OwnerStoreOpenRefusalV1> {
        let concluded = catch_unwind(AssertUnwindSafe(|| {
            self.conclude(QualifiedSqliteStoreV1::open(context, &self))
        }));
        self.finish(concluded)
    }

    /// Dispose of the guard as the concluded step says.
    fn finish(
        self,
        concluded: std::thread::Result<ConcludedV1>,
    ) -> Result<OwnerStoreCompositionV1, OwnerStoreOpenRefusalV1> {
        match concluded {
            Ok((DispositionV1::Release, result)) => {
                result.map_err(OwnerStoreOpenRefusalV1::refused)
            }
            Ok((DispositionV1::Retire, result)) => {
                retire(self);
                result.map_err(OwnerStoreOpenRefusalV1::refused)
            }
            Ok((DispositionV1::Resume(store), result)) => {
                self.keep(PendingV1::Generation(store), result)
            }
            Ok((DispositionV1::ResumeClose(store, error), result)) => {
                self.keep(PendingV1::Close(store, error), result)
            }
            Err(unwind) => {
                retire(self);
                resume_unwind(unwind)
            }
        }
    }

    /// Hand the guard and the kept store back inside the refusal.
    fn keep(
        self,
        pending: PendingV1,
        result: Result<OwnerStoreCompositionV1, OwnerStoreCompositionErrorV1>,
    ) -> Result<OwnerStoreCompositionV1, OwnerStoreOpenRefusalV1> {
        result.map_err(|error| OwnerStoreOpenRefusalV1 {
            error,
            unstarted: Some(Box::new(OwnerStoreUnstartedV1 {
                pending: Some((self, pending)),
            })),
        })
    }

    /// Run what the kept store was waiting for.
    fn resume(&self, pending: PendingV1) -> ConcludedV1 {
        match pending {
            PendingV1::Generation(store) => self.commit(*store),
            PendingV1::Close(store, error) => dispose(*store, error),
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

    /// The directory descriptor the guard's pre-screen retains.
    pub(crate) const fn pre_screen_directory(&self) -> &OwnedFd {
        &self.pre_screen.namespace().directory
    }

    /// The main basename the guard pre-screened.
    pub(crate) fn main_basename(&self) -> &str {
        &self.main_basename
    }

    fn lock(
        slot: &'static RetirementSlotV1,
        directory: &Path,
        main_basename: &str,
        kind: OwnerStoreModeLockKindV1,
        leased: bool,
    ) -> Result<Self, OwnerStoreCompositionErrorV1> {
        let unavailable =
            OwnerStoreCompositionErrorV1::Store(OwnerStoreBindingErrorV1::Unavailable);
        slot.reserve().ok_or(unavailable).and_then(|reservation| {
            OwnerStorePreScreenV1::screen(directory, main_basename)
                .ok_or(unavailable)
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
                                reservation,
                            })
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
            Err(error) if never_started(error) => {
                (DispositionV1::Resume(Box::new(store)), Err(error))
            }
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

/// Whether `error` came from a guarded call that never began the L5
/// transaction: the interlock or a busy admission refused before it. A
/// quarantined context is permanent, so it is not retried.
const fn never_started(error: OwnerStoreCompositionErrorV1) -> bool {
    matches!(
        error,
        OwnerStoreCompositionErrorV1::Store(
            OwnerStoreBindingErrorV1::Unavailable
                | OwnerStoreBindingErrorV1::Admission(
                    SubjectFieldOwnerReadErrorV1::OperationActive
                )
        )
    )
}

/// Close the store by managed disposal. A proven close returns `error` and
/// releases the locks. A close refused by a busy admission, before any lower
/// lock, hands the untouched store back; a quarantined context retires the
/// guard with `error`; an unproven close retires the locks and returns
/// the quarantine result.
fn dispose(store: QualifiedSqliteStoreV1, error: OwnerStoreCompositionErrorV1) -> ConcludedV1 {
    match store.close() {
        Ok(()) => (DispositionV1::Release, Err(error)),
        Err(OwnerStoreCloseErrorV1::Refused {
            error: SubjectFieldOwnerReadErrorV1::OperationActive,
            store,
        }) => (DispositionV1::ResumeClose(store, error), Err(error)),
        Err(OwnerStoreCloseErrorV1::Refused { .. }) => (DispositionV1::Retire, Err(error)),
        Err(OwnerStoreCloseErrorV1::Quarantined) => quarantined(),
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

/// Take the locks and the lease of a lease holder and open the qualified
/// store with `context` (L4 steps 1 to 5 and the L5 generation).
///
/// A refusal that kept an unstarted store closes it when it is dropped here.
///
/// # Errors
/// Returns the closed refusal of the step that failed, as
/// [`OwnerStoreRootGuardV1::lock_leased`] and [`OwnerStoreRootGuardV1::open`]
/// do.
pub fn open_leased_owner_store_v1(
    test_database_directory: &Path,
    main_basename: &str,
    context: Arc<OwnerStoreContextV1>,
) -> Result<OwnerStoreCompositionV1, OwnerStoreCompositionErrorV1> {
    OwnerStoreRootGuardV1::lock_leased(test_database_directory, main_basename)?
        .open(context)
        .map_err(|refusal| refusal.error)
}

/// Move a guard into the retirement slot: its locks are never released.
fn retire(guard: OwnerStoreRootGuardV1) {
    let slot = guard.reservation.slot;
    slot.push(guard);
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
