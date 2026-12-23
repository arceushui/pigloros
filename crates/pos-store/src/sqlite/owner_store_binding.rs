#![cfg(any(test, feature = "test-support"))]
//! Native half of the ADR-123 qualified owner-store binding (Redmine #1547).
//!
//! `SqliteStore` keeps its connection private to this module tree, so the
//! qualified constructor, the guarded operation entry and managed disposal
//! live here; the filesystem screening, the diagnostic parser and the
//! process-lifetime context live in [`crate::owner_store_binding`].
//!
//! The native connection is owned through `ManuallyDrop` from the moment it
//! is opened and is never closed by a destructor, also while a panic unwinds
//! (ADR-123 §1, §6): only [`QualifiedSqliteStoreV1::close`] closes it, under
//! admission, the interlock and a witness recheck. A handle dropped without
//! it, a panic before a proved close, or a close that cannot be proved safe
//! retains the connection and its witnesses until process exit and keeps the
//! context's native slot occupied.
//!
//! The main file's identity is claimed in a process-wide registry from the
//! moment its connection opens: a second context, wrapper or alias is refused
//! as `Unavailable` before any native open while the connection is live or
//! retained (ADR-123 §1: one connection per process). Only a proved close or a
//! proved refusal disposal releases the claim, so a retained or dropped handle
//! keeps its file refused for the rest of the process. A panic during setup
//! leaves the retained connection's `BEGIN IMMEDIATE` write transaction open
//! until process exit: it keeps the `SQLite` write lock and blocks other
//! processes' writers, which is the retention ADR-123 §6 intends.
//!
//! The canonical directory path `SQLite` remembered at open must keep naming
//! the retained directory while the handle lives: `SQLite` removes `-wal` and
//! `-shm` by that path, so every guarded operation and the close require the
//! interlock (taken through the retained descriptor) and then that the
//! canonical path still names that directory, whatever the caller's own path
//! (possibly a symlink) names now; otherwise the context is quarantined and
//! the connection and claim are retained (ADR-123 §6). The open takes one
//! interlock on the caller's path, screens, proves the interlock's directory
//! object is the screened one and keeps that same interlock through the
//! recheck, the claim and the native open (ADR-123 §4).
//!
//! A failed diagnostic query (`sqlite_filestat` missing, over the length
//! limit or malformed) always retains and quarantines, never a clean
//! `Unavailable` with disposal: the connection's native owner is uncertain.
//! This is conservative and reachable only in test-support builds.
//!
//! The constructor takes the root guard of
//! [`crate::owner_store_composition`] by reference and reads the pre-screen
//! key from it; it takes no separate key argument. A proven identity that
//! differs from that key is checked once, right after the proof and before
//! the schema or mode binding is touched (ADR-137 L4 step 5). It returns the
//! payload-free `IdentityMismatch` only after proven disposal, otherwise the
//! quarantine result `Quarantined`; the composition maps both onto the lease
//! holders and the lease-free participants (ADR-123 Amendment 1 §5, ADR-137
//! Amendment 1 change C).
//!
//! Schema validation at the qualified open also checks the exact shapes of
//! the ADR-137 objects that only a writable open creates: the
//! `gateway_consent_lease` table, the `consent_revocation_journal` table, its
//! single-`Pending` index, `idx_events_entity_type`, the
//! `subject_data_append_receipts` table and the `subject_key_staging` table.
//! The store is never initialized, so a store without them fails closed.

use std::fmt;
#[cfg(not(any(test, feature = "test-support")))]
use std::mem::ManuallyDrop as Retained;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pos_core::{GatewayModeBindingErrorV1, GatewayModeBindingPortV1, GatewayModeBindingRecordV1};
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use rusqlite::limits::Limit;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use rustix::fd::OwnedFd;

use super::gateway_mode_binding::{sql_integer, SqlEpochV1};
use super::SqliteStore;
use crate::owner_store_admission::{OwnerStoreAdmissionV1, OwnerStoreOperationV1};
use crate::owner_store_binding::{
    claim_identity, is_claimed, release_identity, OwnerStoreBindingErrorV1, OwnerStoreContextV1,
    OwnerStoreWitnessesV1,
};
use crate::owner_store_composition::OwnerStoreRootGuardV1;
use crate::owner_store_interlock::{OwnerStoreFileInterlockV1, OwnerStoreOwnedFileInterlockV1};

#[cfg(any(test, feature = "test-support"))]
use self::retained::Retained;

/// The native string-length bound while the fixed diagnostic runs (ADR-123 §5).
const DIAGNOSTIC_LENGTH_LIMIT: i32 = 65_536;
const FILESTAT_SQL: &str = "SELECT sqlite_filestat('main')";
/// The persisted epoch, and whether it and every binding since the attached
/// epoch name the `profile_id` attached at open.
const FOLLOW_MODE_SQL: &str = "SELECT current.binding_epoch,
         current.binding_epoch >= ?1 AND current.profile_id = ?2
         AND (SELECT count(*) FROM gateway_mode_binding_history AS since
              WHERE since.binding_epoch BETWEEN ?1 AND current.binding_epoch
                AND since.profile_id = ?2)
             = current.binding_epoch - ?1 + 1
     FROM gateway_mode_binding AS current
     WHERE current.singleton = 1";

#[cfg(test)]
thread_local! {
    /// Test-only seam: the diagnostic's length-limit restore fails.
    static FAIL_LIMIT_RESTORE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test-only seam: the managed `Connection::close` fails.
    pub(crate) static FAIL_MANAGED_CLOSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test-only seam: the guarded `COMMIT` or `ROLLBACK` fails.
    static FAIL_TRANSACTION_FINISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test-only seam: setup panics after the connection opened.
    pub(crate) static PANIC_SETUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test-only seam: managed disposal panics before the connection closes.
    pub(crate) static PANIC_DISPOSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test-only seam: runs once after the interlock, before the screening.
    static AFTER_INTERLOCK: HookSlot =
        const { std::cell::RefCell::new(None) };
    /// Test-only seam: runs once after the screening, before the identity proof.
    static AFTER_SCREEN: HookSlot =
        const { std::cell::RefCell::new(None) };
    /// Test-only seam: how many native opens were attempted on this thread.
    static NATIVE_OPENS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
type HookSlot = std::cell::RefCell<Option<Box<dyn FnOnce()>>>;

#[cfg(test)]
fn run_hook(slot: &'static std::thread::LocalKey<HookSlot>) {
    if let Some(hook) = slot.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}

/// The qualified owner store: one managed native connection to an installed
/// store whose main file `SQLite` was proved to hold (ADR-123 §5).
///
/// It has no conversion from or to a raw handle, connection, integer pair or
/// trait object, and no `Deref` to a connection.
pub struct QualifiedSqliteStoreV1 {
    context: Arc<OwnerStoreContextV1>,
    main_basename: String,
    file_id: SubjectStoreFileIdV1,
    native: Retained<NativeOwnerV1>,
    mode_refused: bool,
}

/// What [`QualifiedSqliteStoreV1::follow_mode_binding`] found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerModeCheckV1 {
    /// The writer is attached to the persisted epoch.
    Current,
    /// The epoch had moved under the same `profile_id` and the writer
    /// re-attached.
    Reattached,
    /// The binding cannot be followed, or could not be checked.
    Refused,
}

/// Everything retained with the native connection. The store is never
/// dropped: only managed disposal takes the connection out.
struct NativeOwnerV1 {
    /// The canonical directory `SQLite` remembered at open. Every later
    /// interlock requires it to still name the retained directory (ADR-123
    /// §6): `SQLite` deletes `-wal` and `-shm` by the names it remembered.
    canonical_directory: PathBuf,
    store: Retained<SqliteStore>,
    witnesses: OwnerStoreWitnessesV1,
    native_witnesses: [OwnedFd; 3],
    /// The `profile_id` the writer attached to at open.
    attached_profile_id: String,
}

/// Why [`QualifiedSqliteStoreV1::close`] did not close the connection.
#[derive(Debug, thiserror::Error)]
pub enum OwnerStoreCloseErrorV1 {
    /// Shared admission refused before any lower lock. The connection was not
    /// touched and nothing was quarantined by this call: the handle is
    /// returned so disposal can be retried.
    #[error("owner store close refused by admission")]
    Refused {
        /// The admission refusal.
        error: SubjectFieldOwnerReadErrorV1,
        /// The untouched handle.
        store: Box<QualifiedSqliteStoreV1>,
    },
    /// A busy interlock, a changed witness or a failed close. The connection
    /// and witnesses stay retained until process exit and the context is
    /// quarantined (ADR-123 §6).
    #[error("protected owner store close quarantined")]
    Quarantined,
}

/// The borrowed binding that exists only inside a guarded operation.
pub struct ProtectedStoreFileBindingV1<'store> {
    store: &'store mut SqliteStore,
    file_id: SubjectStoreFileIdV1,
}

/// The admission and interlock of a span of store calls, held until
/// [`QualifiedSqliteStoreV1::end_span`]. Dropping it unfinished quarantines
/// the context.
#[derive(Debug)]
pub(super) struct OwnerStoreSpanV1 {
    held: OwnerStoreOwnedFileInterlockV1<OwnerStoreContextV1>,
    context: Arc<OwnerStoreContextV1>,
}

/// How a failed step ends: `Refuse` proved native closure or never opened
/// `SQLite`; `Retain` keeps the native owner and quarantines.
enum StepV1 {
    Refuse(OwnerStoreBindingErrorV1),
    Retain,
}

impl StepV1 {
    fn release_refused_slot(&self, context: &OwnerStoreContextV1) {
        if let Self::Refuse(_) = self {
            context.release_native_slot();
        }
    }
}

impl fmt::Debug for QualifiedSqliteStoreV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QualifiedSqliteStoreV1")
            .field("file_id", &self.file_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ProtectedStoreFileBindingV1<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtectedStoreFileBindingV1")
            .field("file_id", &self.file_id)
            .finish_non_exhaustive()
    }
}

impl ProtectedStoreFileBindingV1<'_> {
    /// The proven E16 identity of the bound main file. It grants no key,
    /// consent or append authority.
    #[must_use]
    pub const fn store_file_id(&self) -> SubjectStoreFileIdV1 {
        self.file_id
    }

    /// The bound store inside the guarded transaction.
    pub(super) const fn store(&mut self) -> &mut SqliteStore {
        &mut *self.store
    }
}

impl QualifiedSqliteStoreV1 {
    /// Bind the installed store that the root guard `witnesses` pre-screened
    /// (ADR-123 §4–§6, ADR-110 E20 LC1 step 5).
    ///
    /// `witnesses` holds the pre-screen key, its in-child Gateway mode lock
    /// and any consent lease; the constructor reads the directory, the main
    /// basename and the key from it by reference. The order is: shared
    /// admission, the context's native slot, the filesystem interlock,
    /// screening and empty-companion provisioning, the proof that the
    /// interlock's directory and main file are the screened ones, a read-write
    /// no-follow open on the `unix` VFS with `busy_timeout` 0, a WAL and UTF-8 check,
    /// then one setup `BEGIN IMMEDIATE` holding the native proof, schema
    /// validation (the store is never initialized) and the LC3 mode attach:
    /// `load_mode_binding`, then `attach_mode_binding` to that record's
    /// profile. The proven identity must equal the pre-screen key; that is
    /// checked once, right after the proof, before the schema or the mode
    /// binding.
    ///
    /// # Errors
    /// Returns `Admission` before any lower lock. A full native slot, an
    /// unavailable interlock, a refused screening or open, a failed check, a
    /// busy setup transaction or a failed schema validation return
    /// `Unavailable`; an identity that differs from the pre-screen key
    /// returns `IdentityMismatch`; an unbound or mismatched mode binding
    /// returns `ModeBinding`. In those cases the connection, if opened, was
    /// closed under the interlock after a witness recheck and its identity
    /// claim released. A failed native proof, a failed length-limit restore
    /// or an unproved close, also after a mismatch, returns `Quarantined`
    /// and retains the connection and its witnesses. A main file whose
    /// connection a quarantined or dropped handle retained, or that a live
    /// handle holds, is `Unavailable` to every other context in this process
    /// before any native open, and the live handle is unaffected.
    ///
    /// Only the composition module calls it, so the caller's root guard
    /// outlives every connection it opens (ADR-137 Amendment 1 L4).
    pub(crate) fn open(
        context: Arc<OwnerStoreContextV1>,
        witnesses: &OwnerStoreRootGuardV1,
    ) -> Result<Self, OwnerStoreBindingErrorV1> {
        let main_basename = witnesses.main_basename();
        let admitted = context
            .admission()
            .try_enter()
            .map_err(OwnerStoreBindingErrorV1::Admission)?;
        let outcome = if context.claim_native_slot() {
            bind(
                &admitted,
                witnesses.directory(),
                main_basename,
                witnesses.pre_screen_key(),
                witnesses.pre_screen_directory(),
            )
            .inspect_err(|step| step.release_refused_slot(&context))
        } else {
            Err(StepV1::Refuse(OwnerStoreBindingErrorV1::Unavailable))
        };
        conclude(admitted, outcome).map(|native| Self {
            file_id: native.witnesses.store_file_id(),
            context,
            main_basename: main_basename.to_owned(),
            native: Retained::new(native),
            mode_refused: false,
        })
    }

    /// The proven E16 identity of the bound main file,
    /// `SubjectStoreFileIdV1::Linux`.
    #[must_use]
    pub const fn store_file_id(&self) -> SubjectStoreFileIdV1 {
        self.file_id
    }

    /// Run one guarded operation in one `BEGIN IMMEDIATE` (ADR-123 §6).
    ///
    /// Shared admission, the filesystem interlock (taken through the retained
    /// directory descriptor, so a swapped path cannot redirect it) and a
    /// recheck of every retained witness precede the transaction; a fresh native proof follows
    /// it before `operation` runs. `Ok` from `operation` commits and `Err`
    /// rolls back; either is returned inside `Ok`. A panic in `operation`
    /// leaves the transaction open and the context quarantined; the handle
    /// keeps its claim on the main file.
    ///
    /// # Errors
    /// Returns `Admission` before any lower lock, `Unavailable` when the
    /// interlock or the transaction is busy, and `Quarantined` when the
    /// opened directory path no longer names the retained directory, a witness
    /// changed, the native proof failed or the transaction could not finish.
    pub fn guarded<T, E>(
        &mut self,
        operation: impl FnOnce(&mut ProtectedStoreFileBindingV1<'_>) -> Result<T, E>,
    ) -> Result<Result<T, E>, OwnerStoreBindingErrorV1> {
        let file_id = self.file_id;
        self.admitted(|native| run_guarded(native, file_id, operation))
    }

    /// Follow the persisted Gateway mode binding, in one guarded operation
    /// whose hold is released on return.
    ///
    /// A rotation keeps the `profile_id` and re-attaches the writer. A missing
    /// or unreadable binding, or another `profile_id` at any epoch since the
    /// attached one, refuses the handle: every later operation but
    /// [`Self::close`] returns `ModeBinding` until the store is opened again.
    /// A guarded operation that could not run is also `Refused`, without that
    /// lasting effect.
    pub fn follow_mode_binding(&mut self) -> OwnerModeCheckV1 {
        let profile_id = self.native.attached_profile_id.clone();
        match self.guarded(|binding| follow_mode(binding.store(), &profile_id)) {
            Ok(Ok(Some(false))) => OwnerModeCheckV1::Current,
            Ok(Ok(Some(true))) => OwnerModeCheckV1::Reattached,
            Ok(_) => {
                self.mode_refused = true;
                OwnerModeCheckV1::Refused
            }
            Err(_) => OwnerModeCheckV1::Refused,
        }
    }

    /// Whether an append by this writer would pass the commit's mode check
    /// now, for an operation that answers without committing.
    pub fn commit_mode_is_current(&mut self) -> bool {
        matches!(
            self.guarded(|binding| binding.store().empty_commit_mode_check()),
            Ok(Ok(()))
        )
    }

    /// Whether [`Self::follow_mode_binding`] refused the handle.
    #[must_use]
    pub const fn mode_refused(&self) -> bool {
        self.mode_refused
    }

    fn require_followed_mode(&self) -> Result<(), OwnerStoreBindingErrorV1> {
        (!self.mode_refused)
            .then_some(())
            .ok_or(OwnerStoreBindingErrorV1::ModeBinding(
                GatewayModeBindingErrorV1::Mismatch,
            ))
    }

    /// Take admission and the interlock and keep them until
    /// [`Self::end_span`], after the recheck and the fresh native proof, both
    /// outside any transaction. The operations run under the hold through
    /// [`Self::in_span`] and begin their own transactions.
    ///
    /// # Errors
    /// Returns `Admission` before any lower lock, `Unavailable` when the
    /// interlock is busy, and `Quarantined` when the path, a witness or the
    /// proof fails; the held guard is then dropped and the context
    /// quarantined.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn begin_span(&self) -> Result<OwnerStoreSpanV1, OwnerStoreBindingErrorV1> {
        let operation = self.require_followed_mode().and_then(|()| {
            OwnerStoreAdmissionV1::try_enter_owned(
                Arc::clone(&self.context),
                OwnerStoreContextV1::admission,
            )
            .map_err(OwnerStoreBindingErrorV1::Admission)
        })?;
        let native = &*self.native;
        let held = OwnerStoreOwnedFileInterlockV1::try_acquire(
            operation,
            &native.witnesses.retained_directory_path(),
            &self.main_basename,
        )
        .map_err(|_| OwnerStoreBindingErrorV1::Unavailable)?;
        native
            .witnesses
            .names_directory(&native.canonical_directory)
            .then_some(())
            .ok_or(StepV1::Retain)
            .and_then(|()| prove_outside_transaction(native))
            .map(|()| OwnerStoreSpanV1 {
                held,
                context: Arc::clone(&self.context),
            })
            .map_err(|_| OwnerStoreBindingErrorV1::Quarantined)
    }

    /// Run `operation` on the store under a span's hold, with no further
    /// admission, interlock or proof.
    ///
    /// # Errors
    /// Returns `Quarantined`, without running `operation`, for a span that
    /// another store began.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn in_span<T>(
        &mut self,
        span: &OwnerStoreSpanV1,
        operation: impl FnOnce(&mut SqliteStore) -> T,
    ) -> Result<T, OwnerStoreBindingErrorV1> {
        Arc::ptr_eq(&span.context, &self.context)
            .then(|| operation(&mut self.native.store))
            .ok_or(OwnerStoreBindingErrorV1::Quarantined)
    }

    /// Release a span's hold once the connection is outside a transaction
    /// and every witness still holds.
    ///
    /// # Errors
    /// Returns `Quarantined` when the connection is still in a transaction, a
    /// witness changed or another store began the span; the span is dropped
    /// and the context quarantined.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn end_span(&self, span: OwnerStoreSpanV1) -> Result<(), OwnerStoreBindingErrorV1> {
        let native = &*self.native;
        (Arc::ptr_eq(&span.context, &self.context)
            && native.store.conn.is_autocommit()
            && native.witnesses.recheck())
        .then(|| span.held.release_cleanly())
        .ok_or(OwnerStoreBindingErrorV1::Quarantined)
    }

    /// Admission, then the interlock through the retained directory
    /// descriptor, then the retained-directory check; `step` runs under that
    /// hold.
    fn admitted<T>(
        &mut self,
        step: impl FnOnce(&mut NativeOwnerV1) -> Result<T, StepV1>,
    ) -> Result<T, OwnerStoreBindingErrorV1> {
        let context = Arc::clone(&self.context);
        let admitted = self.require_followed_mode().and_then(|()| {
            context
                .admission()
                .try_enter()
                .map_err(OwnerStoreBindingErrorV1::Admission)
        })?;
        let native = &mut *self.native;
        let outcome = OwnerStoreFileInterlockV1::try_acquire(
            &admitted,
            &native.witnesses.retained_directory_path(),
            &self.main_basename,
        )
        .map_err(|_| StepV1::Refuse(OwnerStoreBindingErrorV1::Unavailable))
        .and_then(|interlock| require_namespace(interlock, native))
        .and_then(|_interlock| step(native));
        conclude(admitted, outcome)
    }

    /// Close the native connection under admission and the interlock after
    /// a recheck of every retained witness, then release the native slot and
    /// the process-wide claim on the main file.
    ///
    /// # Errors
    /// Returns `Refused` with the untouched handle when shared admission
    /// refuses before any lower lock. A busy interlock, a changed witness or
    /// a failed close returns `Quarantined` and retains the connection until process exit
    /// (ADR-123 §6). A panic before the close completes retains it too.
    pub fn close(self) -> Result<(), OwnerStoreCloseErrorV1> {
        let context = Arc::clone(&self.context);
        let admitted = match context.admission().try_enter() {
            Ok(admitted) => admitted,
            Err(error) => {
                return Err(OwnerStoreCloseErrorV1::Refused {
                    error,
                    store: Box::new(self),
                })
            }
        };
        let Self {
            main_basename,
            native,
            ..
        } = self;
        let directory = native.witnesses.retained_directory_path();
        let key = native.witnesses.registry_key();
        let outcome = OwnerStoreFileInterlockV1::try_acquire(&admitted, &directory, &main_basename)
            .map_err(|_| StepV1::Retain)
            .and_then(|interlock| require_namespace(interlock, &native))
            .and_then(|_interlock| {
                close_native(native)
                    .then(|| {
                        context.release_native_slot();
                        release_identity(key);
                    })
                    .ok_or(StepV1::Retain)
            });
        conclude(admitted, outcome).map_err(|_| OwnerStoreCloseErrorV1::Quarantined)
    }
}

/// Move the attached epoch to the persisted one of the same `profile_id` and
/// say whether it moved; `None` when the binding cannot be followed.
fn follow_mode(store: &mut SqliteStore, profile_id: &str) -> rusqlite::Result<Option<bool>> {
    let attached = store
        .mode_binding_epoch
        .map(|epoch| sql_integer(epoch.get()));
    store
        .conn
        .query_row(FOLLOW_MODE_SQL, params![attached, profile_id], |row| {
            row.get::<_, SqlEpochV1>(0).and_then(|epoch| {
                row.get::<_, bool>(1)
                    .map(|same_profile| same_profile.then_some(epoch.0))
            })
        })
        .optional()
        .map(|found| {
            found
                .flatten()
                .map(|epoch| store.mode_binding_epoch.replace(epoch) != Some(epoch))
        })
}

/// Keep a held interlock only while the canonical directory `SQLite`
/// remembered still names the retained directory. The interlock is taken
/// through the retained descriptor, but `SQLite` addresses `-wal` and `-shm`
/// by the remembered path, which a symlinked caller path can disagree with, so
/// after a swap its cleanup could delete another store's files: quarantine and
/// keep the claim instead (ADR-123 §6).
fn require_namespace<I>(interlock: I, native: &NativeOwnerV1) -> Result<I, StepV1> {
    native
        .witnesses
        .names_directory(&native.canonical_directory)
        .then_some(interlock)
        .ok_or(StepV1::Retain)
}

/// Dispose of the retained owner under the held interlock, which was taken
/// through the retained directory. The store stays inside `ManuallyDrop`
/// until `managed_close` owns the bare connection.
fn close_native(native: Retained<NativeOwnerV1>) -> bool {
    let NativeOwnerV1 {
        store,
        witnesses,
        native_witnesses,
        ..
    } = Retained::into_inner(native);
    dispose(store, witnesses, native_witnesses)
}

/// Finish an admitted step: proved outcomes restore idle admission, a
/// retained native owner quarantines it.
fn conclude<T>(
    admitted: OwnerStoreOperationV1<'_>,
    outcome: Result<T, StepV1>,
) -> Result<T, OwnerStoreBindingErrorV1> {
    match outcome {
        Ok(value) => {
            admitted.complete_cleanly();
            Ok(value)
        }
        Err(StepV1::Refuse(error)) => {
            admitted.complete_cleanly();
            Err(error)
        }
        Err(StepV1::Retain) => {
            drop(admitted);
            Err(OwnerStoreBindingErrorV1::Quarantined)
        }
    }
}

/// Take one interlock on the caller's path, screen and provision under it,
/// then prove the interlock's directory object and main file are the screened
/// ones and that the directory is the very object the root guard's pre-screen
/// holds, whose coordination child carries the mode lock and the lease: a path
/// swapped between the two lookups would otherwise provision
/// companions in another directory, or bind a file other than the one the
/// lock is keyed on, under this lock. Both proofs refuse before any claim or
/// native open. The same interlock stays held through
/// the setup (ADR-123 §4).
fn bind(
    admitted: &OwnerStoreOperationV1<'_>,
    directory: &Path,
    main_basename: &str,
    pre_screen_key: SubjectStoreFileIdV1,
    pre_screen_directory: &OwnedFd,
) -> Result<NativeOwnerV1, StepV1> {
    OwnerStoreFileInterlockV1::try_acquire(admitted, directory, main_basename)
        .ok()
        .and_then(|interlock| {
            #[cfg(test)]
            run_hook(&AFTER_INTERLOCK);
            let witnesses = OwnerStoreWitnessesV1::screen(directory, main_basename);
            #[cfg(test)]
            run_hook(&AFTER_SCREEN);
            witnesses
                .filter(|witnesses| {
                    witnesses.names_directory(&interlock.directory_path())
                        && witnesses.registry_key() == interlock.main_key()
                        && witnesses.is_directory(pre_screen_directory)
                })
                .map(|witnesses| (interlock, witnesses))
        })
        .ok_or(StepV1::Refuse(OwnerStoreBindingErrorV1::Unavailable))
        .and_then(|(_interlock, witnesses)| {
            setup(witnesses, directory, main_basename, pre_screen_key)
        })
}

/// Open and bind under the held interlock. The recheck proves the entries are
/// still the screened ones now that the lock is held. `is_claimed` and the
/// claim in `bind_native` are one atomic step only because that interlock is
/// held across both.
fn setup(
    witnesses: OwnerStoreWitnessesV1,
    directory: &Path,
    main_basename: &str,
    pre_screen_key: SubjectStoreFileIdV1,
) -> Result<NativeOwnerV1, StepV1> {
    Some(witnesses)
        .filter(OwnerStoreWitnessesV1::recheck)
        .filter(|witnesses| !is_claimed(witnesses.registry_key()))
        .and_then(|witnesses| {
            witnesses
                .sqlite_path(directory, main_basename)
                .and_then(|path| {
                    let mut canonical = path.clone();
                    canonical.pop();
                    open_native(&path).map(|store| (store, witnesses, canonical))
                })
        })
        .ok_or(StepV1::Refuse(OwnerStoreBindingErrorV1::Unavailable))
        .and_then(|(store, witnesses, canonical)| {
            bind_native(store, witnesses, canonical, pre_screen_key)
        })
}

/// Open the screened main file: read-write, no create, no URI, no symlink,
/// the standard `unix` VFS and no reservation connection. The store leaves
/// here already inside `ManuallyDrop`, so no unwind can run its destructor.
fn open_native(path: &Path) -> Option<Retained<SqliteStore>> {
    #[cfg(test)]
    NATIVE_OPENS.with(|opens| opens.set(opens.get() + 1));
    Connection::open_with_flags_and_vfs(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NOFOLLOW),
        c"unix",
    )
    .ok()
    .map(|conn| {
        conn.set_prepared_statement_cache_capacity(super::SQLITE_STATEMENT_CACHE_CAPACITY);
        Retained::new(SqliteStore::with_connection(
            conn,
            None,
            Box::new(pos_crypto::chain::Blake3Hasher),
            0,
        ))
    })
}

/// Claim the main file's identity, then configure, prove and attach inside the
/// setup transaction; dispose of the connection and release the claim on a
/// proved refusal. A retained connection keeps the claim. The identity check
/// follows the proof at once; a mismatch is a refusal like any other, so it
/// is `IdentityMismatch` only after proven disposal and otherwise retains.
fn bind_native(
    mut store: Retained<SqliteStore>,
    witnesses: OwnerStoreWitnessesV1,
    canonical_directory: PathBuf,
    pre_screen_key: SubjectStoreFileIdV1,
) -> Result<NativeOwnerV1, StepV1> {
    let file_id = witnesses.store_file_id();
    let key = witnesses.registry_key();
    // Atomic with the caller's `is_claimed` check only because the interlock
    // is held across both steps.
    claim_identity(key);
    let bound = configure(&store.conn)
        .then_some(())
        .ok_or(StepV1::Refuse(OwnerStoreBindingErrorV1::Unavailable))
        .and_then(|()| begin(&store.conn))
        .and_then(|()| prove_in_transaction(&store.conn, &witnesses))
        .and_then(|native_witnesses| {
            let attached = (file_id == pre_screen_key)
                .then_some(())
                .ok_or(OwnerStoreBindingErrorV1::IdentityMismatch)
                .and_then(|()| {
                    validate_and_attach(&mut ProtectedStoreFileBindingV1 {
                        store: &mut store,
                        file_id,
                    })
                });
            finish(&store.conn, attached.is_ok())
                .and_then(|()| attached.map_err(StepV1::Refuse))
                .map(|profile_id| (native_witnesses, profile_id))
        });
    match bound {
        Ok((native_witnesses, attached_profile_id)) => Ok(NativeOwnerV1 {
            canonical_directory,
            store,
            witnesses,
            native_witnesses,
            attached_profile_id,
        }),
        Err(StepV1::Refuse(error)) => Err(if dispose(store, witnesses, ()) {
            release_identity(key);
            StepV1::Refuse(error)
        } else {
            StepV1::Retain
        }),
        Err(StepV1::Retain) => {
            retain((store, witnesses));
            Err(StepV1::Retain)
        }
    }
}

/// `busy_timeout` 0, then require the existing WAL journal mode (never
/// changed to admit) and UTF-8.
fn configure(conn: &Connection) -> bool {
    conn.busy_timeout(Duration::ZERO).is_ok()
        && conn
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .is_ok_and(|mode| mode == "wal")
        && SqliteStore::require_utf8_encoding(conn).is_ok()
}

fn begin(conn: &Connection) -> Result<(), StepV1> {
    conn.execute_batch(super::immediate_begin_sql())
        .map_err(|_| StepV1::Refuse(OwnerStoreBindingErrorV1::Unavailable))
}

/// Capture and prove the native diagnostic inside the open transaction. A
/// failure rolls back and retains: the native owner is uncertain.
fn prove_in_transaction(
    conn: &Connection,
    witnesses: &OwnerStoreWitnessesV1,
) -> Result<[OwnedFd; 3], StepV1> {
    native_diagnostic(conn)
        .ok()
        .and_then(|filestat| witnesses.prove(&filestat))
        .ok_or_else(|| {
            drop(conn.execute_batch("ROLLBACK"));
            StepV1::Retain
        })
}

/// Run `sqlite_filestat('main')` under a 65,536-byte native length limit and
/// restore the previous limit before any other SQL. A failed restore
/// dominates the query result.
fn native_diagnostic(conn: &Connection) -> rusqlite::Result<String> {
    conn.limit(Limit::SQLITE_LIMIT_LENGTH).and_then(|saved| {
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, DIAGNOSTIC_LENGTH_LIMIT)
            .and_then(|_| {
                let captured = conn.query_row(FILESTAT_SQL, [], |row| row.get::<_, String>(0));
                restore_limit(conn, saved).and(captured)
            })
    })
}

fn restore_limit(conn: &Connection, saved: i32) -> rusqlite::Result<()> {
    #[cfg(test)]
    if FAIL_LIMIT_RESTORE.with(std::cell::Cell::get) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, saved)
        .map(|_| ())
}

/// Validate the existing schema without initializing it (ADR-123 §4),
/// including the ADR-137 objects only a writable open creates, then attach
/// the persisted mode binding to its own profile (ADR-110 E20 LC3).
fn validate_and_attach(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<String, OwnerStoreBindingErrorV1> {
    #[cfg(test)]
    assert!(!PANIC_SETUP.with(std::cell::Cell::get), "setup panic seam");
    binding
        .store()
        .finish_open(false, true)
        .and_then(|()| binding.store().validate_consent_revocation_journal_schema())
        .and_then(|()| binding.store().validate_gateway_consent_lease_schema())
        .and_then(|()| binding.store().validate_subject_append_receipts_schema())
        .and_then(|()| binding.store().validate_subject_key_staging_schema())
        .map_err(|_| OwnerStoreBindingErrorV1::Unavailable)
        .and_then(|()| {
            attach_owner_mode(binding.store())
                .map(|record| record.profile().profile_id().to_owned())
                .map_err(OwnerStoreBindingErrorV1::ModeBinding)
        })
}

fn attach_owner_mode(
    store: &mut SqliteStore,
) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
    store
        .load_mode_binding()
        .and_then(|record| record.ok_or(GatewayModeBindingErrorV1::Unbound))
        .and_then(|record| store.attach_mode_binding(record.profile()))
}

/// The guarded body under the held interlock.
fn run_guarded<T, E>(
    native: &mut NativeOwnerV1,
    file_id: SubjectStoreFileIdV1,
    operation: impl FnOnce(&mut ProtectedStoreFileBindingV1<'_>) -> Result<T, E>,
) -> Result<Result<T, E>, StepV1> {
    native
        .witnesses
        .recheck()
        .then_some(())
        .ok_or(StepV1::Retain)
        .and_then(|()| begin(&native.store.conn))
        .and_then(|()| prove_in_transaction(&native.store.conn, &native.witnesses).map(drop))
        .and_then(|()| {
            let result = operation(&mut ProtectedStoreFileBindingV1 {
                store: &mut native.store,
                file_id,
            });
            finish(&native.store.conn, result.is_ok()).map(|()| result)
        })
}

/// Recheck every retained witness and prove the native owner afresh, with no
/// transaction open. A failure retains and quarantines.
fn prove_outside_transaction(native: &NativeOwnerV1) -> Result<(), StepV1> {
    native
        .witnesses
        .recheck()
        .then_some(())
        .ok_or(StepV1::Retain)
        .and_then(|()| {
            native_diagnostic(&native.store.conn)
                .ok()
                .and_then(|filestat| native.witnesses.prove(&filestat))
                .map(drop)
                .ok_or(StepV1::Retain)
        })
}

/// `COMMIT` or `ROLLBACK`; an unproved finish retains and quarantines.
fn finish(conn: &Connection, commit: bool) -> Result<(), StepV1> {
    finish_sql(conn, if commit { "COMMIT" } else { "ROLLBACK" }).map_err(|_| StepV1::Retain)
}

fn finish_sql(conn: &Connection, sql: &str) -> rusqlite::Result<()> {
    #[cfg(test)]
    if FAIL_TRANSACTION_FINISH.with(std::cell::Cell::get) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    conn.execute_batch(sql)
}

/// Managed close (ADR-123 §6): close only after the retained witnesses
/// recheck; otherwise, or when the close fails, retain the connection, the
/// witnesses and `retained` until process exit. Returns whether it closed.
/// The store leaves `ManuallyDrop` only here, after the last step that could
/// unwind, so a panic never runs the connection's destructor.
fn dispose<R: 'static>(
    store: Retained<SqliteStore>,
    witnesses: OwnerStoreWitnessesV1,
    retained: R,
) -> bool {
    let safe = witnesses.recheck();
    #[cfg(test)]
    assert!(
        !PANIC_DISPOSE.with(std::cell::Cell::get),
        "dispose panic seam"
    );
    let SqliteStore { conn, .. } = Retained::into_inner(store);
    managed_close(conn, safe)
        .map_err(|failed| retain((failed, witnesses, retained)))
        .is_ok()
}

/// A failed close returns the still-open connection, boxed, so it stays
/// owned.
fn managed_close(conn: Connection, safe: bool) -> Result<(), Box<(Connection, rusqlite::Error)>> {
    #[cfg(test)]
    if FAIL_MANAGED_CLOSE.with(std::cell::Cell::get) {
        return Err(Box::new((conn, rusqlite::Error::InvalidQuery)));
    }
    if safe {
        conn.close().map_err(Box::new)
    } else {
        Err(Box::new((conn, rusqlite::Error::InvalidQuery)))
    }
}

/// Retain a native owner until process exit: no destructor runs, so
/// `SQLite` never checkpoints or deletes a companion outside the interlock.
#[cfg(not(any(test, feature = "test-support")))]
const fn retain<T>(value: T) -> Retained<T> {
    Retained::new(value)
}

/// Test builds hand the value to the reclaim list instead of leaking it, so
/// the fixture closes the connection after its assertions.
#[cfg(any(test, feature = "test-support"))]
fn retain<T: 'static>(value: T) -> Retained<T> {
    Retained::new(value)
}

/// Test-only stand-in for `ManuallyDrop` that parks dropped values.
///
/// Dropping it parks the value on a thread-local list, which the test fixture
/// reclaims once every assertion ran. Production keeps `ManuallyDrop` and
/// never runs the destructor.
#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod retained {
    use std::any::Any;
    use std::cell::RefCell;
    use std::ops::{Deref, DerefMut};

    thread_local! {
        static PARKED: RefCell<Vec<Box<dyn Any>>> = const { RefCell::new(Vec::new()) };
    }

    /// One value that is parked, not dropped, when this wrapper drops.
    pub(super) struct Retained<T: 'static>(Vec<T>);

    impl<T: 'static> Retained<T> {
        pub(super) fn new(value: T) -> Self {
            Self(vec![value])
        }

        pub(super) fn into_inner(mut this: Self) -> T {
            std::mem::take(&mut this.0).swap_remove(0)
        }
    }

    impl<T: 'static> Deref for Retained<T> {
        type Target = T;

        fn deref(&self) -> &T {
            &self.0[0]
        }
    }

    impl<T: 'static> DerefMut for Retained<T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.0[0]
        }
    }

    impl<T: 'static> Drop for Retained<T> {
        fn drop(&mut self) {
            for value in std::mem::take(&mut self.0) {
                PARKED
                    .try_with(|parked| parked.borrow_mut().push(Box::new(value)))
                    .unwrap_or(());
            }
        }
    }

    /// Really drop every parked value, closing its connection. Dropping one
    /// value can park another, so repeat until none remain.
    pub(in crate::sqlite) fn reclaim() {
        loop {
            let batch = PARKED
                .try_with(|parked| std::mem::take(&mut *parked.borrow_mut()))
                .unwrap_or_default();
            if batch.is_empty() {
                break;
            }
            drop(batch);
        }
    }
}

/// Close every connection a test build parked instead of retaining.
#[cfg(any(test, feature = "test-support"))]
pub fn reclaim_retained_connections() {
    retained::reclaim();
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::num::NonZeroU64;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::thread::LocalKey;

    use pos_core::{GatewayModeBindingHostV1, GatewayModeProfileRefV1};

    use super::*;
    use crate::owner_store_installation::install_owner_store_namespace_v1;
    use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const MAIN: &str = "store.db";
    const ACTIVE: OwnerStoreBindingErrorV1 =
        OwnerStoreBindingErrorV1::Admission(SubjectFieldOwnerReadErrorV1::OperationActive);
    const QUARANTINED: OwnerStoreBindingErrorV1 =
        OwnerStoreBindingErrorV1::Admission(SubjectFieldOwnerReadErrorV1::ContextQuarantined);

    struct Fixture {
        directory: tempfile::TempDir,
        key: SubjectStoreFileIdV1,
        guard: OwnerStoreRootGuardV1,
        context: Arc<OwnerStoreContextV1>,
    }

    impl Drop for Fixture {
        /// Close every connection the test retained or quarantined, after
        /// all assertions ran, and forget its claim so a reused inode is
        /// not seen as claimed by a later test.
        fn drop(&mut self) {
            super::retained::reclaim();
            if let SubjectStoreFileIdV1::Linux { device, inode } = self.key {
                release_identity([device, inode]);
            }
        }
    }

    impl Fixture {
        fn open(&self) -> Result<QualifiedSqliteStoreV1, OwnerStoreBindingErrorV1> {
            self.open_with(&self.guard)
        }

        fn open_with(
            &self,
            guard: &OwnerStoreRootGuardV1,
        ) -> Result<QualifiedSqliteStoreV1, OwnerStoreBindingErrorV1> {
            QualifiedSqliteStoreV1::open(Arc::clone(&self.context), guard)
        }

        /// Open through a brand-new context for the same file.
        fn open_fresh_context(&self) -> Result<QualifiedSqliteStoreV1, OwnerStoreBindingErrorV1> {
            QualifiedSqliteStoreV1::open(Arc::new(OwnerStoreContextV1::default()), &self.guard)
        }

        /// A fresh lease-free root guard on the file now at the main name.
        fn lock(&self) -> TestResult<OwnerStoreRootGuardV1> {
            Ok(lock_lease_free(self.directory.path())?)
        }

        /// A rename race after the pre-screen: move the main file away and
        /// install a new store, optionally bound, at its name. Returns the new
        /// main file's registry key.
        fn replace_main(&self, bind: bool) -> TestResult<[u64; 2]> {
            // The ordinary open refuses a protected directory, so the new
            // store is created elsewhere and renamed into place.
            let staging = private_directory()?;
            create_store(staging.path(), bind)?;
            std::fs::rename(self.path(""), self.path(".kept"))?;
            std::fs::rename(staging.path().join(MAIN), self.path(""))?;
            std::fs::set_permissions(self.path(""), std::fs::Permissions::from_mode(0o600))?;
            install_owner_store_namespace_v1(self.directory.path(), MAIN)?;
            let metadata = std::fs::metadata(self.path(""))?;
            Ok([metadata.dev(), metadata.ino()])
        }

        fn path(&self, suffix: &str) -> PathBuf {
            self.directory.path().join(format!("{MAIN}{suffix}"))
        }

        /// A second, unmanaged connection that holds the main file open.
        fn raw_reader(&self) -> TestResult<Connection> {
            let conn = Connection::open(self.path(""))?;
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })?;
            Ok(conn)
        }

        /// Replace the WAL entry with a new private file of the same name.
        fn replace_wal(&self) -> TestResult {
            std::fs::rename(self.path("-wal"), self.path("-moved"))?;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.path("-wal"))?;
            Ok(())
        }
    }

    const WRITER_PATH: &str = "PIGLOROS_TEST_MODE_WRITER_PATH";
    const WRITER_CHANGE: &str = "PIGLOROS_TEST_MODE_WRITER_CHANGE";

    /// Run `change` on the installed file in another process: the native
    /// proof refuses a second connection in this one.
    fn second_writer(fixture: &Fixture, change: &str) -> TestResult {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "sqlite::owner_store_binding::tests::second_writer_process",
            ])
            .env(WRITER_PATH, fixture.path(""))
            .env(WRITER_CHANGE, change)
            .status()?;
        assert!(status.success());
        Ok(())
    }

    /// The child of [`second_writer`]; does nothing in an ordinary run.
    #[test]
    fn second_writer_process() -> TestResult {
        std::env::var_os(WRITER_PATH)
            .zip(std::env::var(WRITER_CHANGE).ok())
            .map_or(Ok(()), |(path, change)| {
                write_as_second_process(Path::new(&path), &change)
            })
    }

    fn write_as_second_process(path: &Path, change: &str) -> TestResult {
        let mut writer = SqliteStore::with_connection(
            Connection::open(path)?,
            None,
            Box::new(pos_crypto::chain::Blake3Hasher),
            0,
        );
        let rotated = GatewayModeProfileRefV1::try_new("owner-store-binding-test", [8; 32])?;
        let other = GatewayModeProfileRefV1::try_new("owner-store-binding-other", [9; 32])?;
        let host = GatewayModeBindingHostV1::new();
        match change {
            "rotate" => {
                writer.rotate_mode(host.authorize_rotation(profile()?, rotated)?)?;
            }
            "migrate" => {
                writer.migrate_mode(host.authorize_migration(profile()?, other)?)?;
            }
            "migrate-back" => {
                writer.migrate_mode(host.authorize_migration(other, profile()?)?)?;
            }
            sql => writer.conn.execute_batch(sql)?,
        }
        Ok(())
    }

    fn commit_check(
        store: &mut QualifiedSqliteStoreV1,
    ) -> Result<Result<(), pos_core::error::CoreError>, OwnerStoreBindingErrorV1> {
        store.guarded(|binding| binding.store().empty_commit_mode_check())
    }

    const REFUSED: OwnerStoreBindingErrorV1 =
        OwnerStoreBindingErrorV1::ModeBinding(GatewayModeBindingErrorV1::Mismatch);

    #[test]
    fn a_rotation_is_followed_after_a_stale_refusal() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Current);
        second_writer(&fixture, "rotate")?;
        assert!(matches!(
            commit_check(&mut store),
            Ok(Err(pos_core::error::CoreError::ModeBindingStale))
        ));
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Reattached);
        assert!(!store.mode_refused());
        assert!(matches!(commit_check(&mut store), Ok(Ok(()))));
        store.close()?;
        Ok(())
    }

    /// Run `changes` in another process and require the handle to stay
    /// refused.
    fn assert_mode_refused(changes: &[&str]) -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        changes
            .iter()
            .try_for_each(|change| second_writer(&fixture, change))?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        assert!(store.mode_refused());
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        assert!(matches!(commit_check(&mut store), Err(REFUSED)));
        assert!(matches!(store.begin_span(), Err(REFUSED)));
        store.close()?;
        Ok(())
    }

    #[test]
    fn a_profile_change_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["migrate"])
    }

    #[test]
    fn a_return_to_the_attached_profile_still_refuses() -> TestResult {
        assert_mode_refused(&["migrate", "migrate-back"])
    }

    #[test]
    fn a_removed_binding_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["DELETE FROM gateway_mode_binding"])
    }

    #[test]
    fn an_epoch_behind_the_attached_one_refuses_the_handle() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        second_writer(&fixture, "rotate")?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Reattached);
        second_writer(
            &fixture,
            "UPDATE gateway_mode_binding SET binding_epoch = 1",
        )?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        assert!(store.mode_refused());
        store.close()?;
        Ok(())
    }

    #[test]
    fn a_history_rewritten_to_another_profile_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["UPDATE gateway_mode_binding SET profile_id = 'rewritten';
             UPDATE gateway_mode_binding_history SET profile_id = 'rewritten'"])
    }

    #[test]
    fn an_unreadable_history_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["DROP TABLE gateway_mode_binding_history"])
    }

    #[test]
    fn a_check_that_cannot_run_refuses_only_that_check() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let admitted = fixture
            .context
            .admission()
            .try_enter()
            .map_err(|error| format!("{error:?}"))?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        admitted.complete_cleanly();
        assert!(!store.mode_refused());
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Current);
        store.close()?;
        Ok(())
    }

    fn profile() -> TestResult<GatewayModeProfileRefV1> {
        Ok(GatewayModeProfileRefV1::try_new(
            "owner-store-binding-test",
            [7; 32],
        )?)
    }

    fn private_directory() -> std::io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    fn lock_lease_free(
        directory: &Path,
    ) -> Result<OwnerStoreRootGuardV1, crate::owner_store_composition::OwnerStoreCompositionErrorV1>
    {
        OwnerStoreRootGuardV1::lock_lease_free(directory, MAIN, OwnerStoreModeLockKindV1::Shared)
    }

    /// Create an ordinary store at the main name, optionally bound to the
    /// test profile, and close it.
    fn create_store(directory: &Path, bind: bool) -> TestResult {
        let path = directory.join(MAIN);
        let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
        if bind {
            store.bind_empty_store_mode(
                GatewayModeBindingHostV1::new().authorize_bind(profile()?),
            )?;
        }
        Ok(())
    }

    /// Make the closed store private, install it and record its identity.
    fn install(directory: tempfile::TempDir) -> TestResult<Fixture> {
        let path = directory.path().join(MAIN);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        install_owner_store_namespace_v1(directory.path(), MAIN)?;
        let metadata = std::fs::metadata(&path)?;
        Ok(Fixture {
            key: SubjectStoreFileIdV1::Linux {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            guard: lock_lease_free(directory.path())?,
            directory,
            context: Arc::new(OwnerStoreContextV1::default()),
        })
    }

    /// An ordinary store, optionally bound to the test profile, installed.
    fn installed(bind: bool) -> TestResult<Fixture> {
        let directory = private_directory()?;
        create_store(directory.path(), bind)?;
        install(directory)
    }

    /// A complete bound store whose `repair` statements ran after it closed.
    fn installed_repaired(repair: &str) -> TestResult<Fixture> {
        let directory = private_directory()?;
        create_store(directory.path(), true)?;
        Connection::open(directory.path().join(MAIN))?.execute_batch(repair)?;
        install(directory)
    }

    /// A complete bound store whose journal mode is `DELETE`, not WAL.
    fn installed_delete_journal() -> TestResult<Fixture> {
        let fixture = installed(true)?;
        Connection::open(fixture.path(""))?.query_row(
            "PRAGMA journal_mode = DELETE",
            [],
            |row| row.get::<_, String>(0),
        )?;
        Ok(fixture)
    }

    fn journal_mode(fixture: &Fixture) -> TestResult<String> {
        Ok(Connection::open(fixture.path(""))?
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))?)
    }

    /// A WAL database that is not a store: it has no store schema.
    fn installed_foreign() -> TestResult<Fixture> {
        let directory = private_directory()?;
        Connection::open(directory.path().join(MAIN))?
            .execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE unrelated (value INTEGER);")?;
        install(directory)
    }

    /// A complete bound store whose text encoding is UTF-16.
    fn installed_utf16() -> TestResult<Fixture> {
        let directory = private_directory()?;
        {
            let conn = Connection::open(directory.path().join(MAIN))?;
            conn.execute_batch("PRAGMA encoding = 'UTF-16le'")?;
            let mut store = SqliteStore::with_connection(
                conn,
                None,
                Box::new(pos_crypto::chain::Blake3Hasher),
                0,
            );
            store.finish_open(true, false)?;
            store.bind_empty_store_mode(
                GatewayModeBindingHostV1::new().authorize_bind(profile()?),
            )?;
        }
        install(directory)
    }

    fn closed(store: QualifiedSqliteStoreV1) -> TestResult {
        store.close().map_err(|error| format!("{error:?}").into())
    }

    /// Run `action` with `seam` set, catching an unwind it causes.
    fn with_panicking_seam<T>(
        seam: &'static LocalKey<Cell<bool>>,
        action: impl FnOnce() -> T,
    ) -> std::thread::Result<T> {
        with_seam(seam, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(action))
        })
    }

    fn with_seam<T>(seam: &'static LocalKey<Cell<bool>>, action: impl FnOnce() -> T) -> T {
        seam.with(|flag| flag.set(true));
        let result = action();
        seam.with(|flag| flag.set(false));
        result
    }

    fn table_names(conn: &Connection) -> rusqlite::Result<Vec<String>> {
        conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| row.get(0))
                    .and_then(Iterator::collect::<rusqlite::Result<Vec<String>>>)
            })
    }

    #[test]
    fn binds_proves_guards_and_closes_an_installed_store() -> TestResult {
        let fixture = installed(true)?;
        assert!(!fixture.path("-wal").exists());
        assert!(!fixture.path("-shm").exists());
        let mut store = fixture.open()?;
        assert_eq!(store.store_file_id(), fixture.key);
        assert!(format!("{store:?}").contains("QualifiedSqliteStoreV1"));
        for suffix in ["-wal", "-shm"] {
            let metadata = std::fs::symlink_metadata(fixture.path(suffix))?;
            assert!(metadata.is_file());
            assert_eq!(metadata.mode() & 0o7777, 0o600);
        }
        let default_length = Connection::open_in_memory()?.limit(Limit::SQLITE_LIMIT_LENGTH)?;
        let committed = store.guarded(|binding| {
            assert_eq!(binding.store_file_id(), fixture.key);
            assert!(format!("{binding:?}").contains("ProtectedStoreFileBindingV1"));
            let store = binding.store();
            assert_eq!(store.mode_binding_epoch, NonZeroU64::new(1));
            assert!(!store.conn.is_autocommit());
            assert_eq!(
                store.conn.limit(Limit::SQLITE_LIMIT_LENGTH).ok(),
                Some(default_length)
            );
            assert_eq!(
                store
                    .conn
                    .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
                    .ok(),
                Some(0)
            );
            store
                .conn
                .execute_batch("CREATE TABLE committed_probe (value INTEGER)")
                .map(|()| 7)
        })?;
        assert_eq!(committed?, 7);
        let rolled_back = store.guarded(|binding| {
            binding
                .store()
                .conn
                .execute_batch("CREATE TABLE rolled_back_probe (value INTEGER)")
                .and(Err::<(), _>(rusqlite::Error::InvalidQuery))
        })?;
        assert!(rolled_back.is_err());
        let tables = store.guarded(|binding| table_names(&binding.store().conn))??;
        assert!(tables.iter().any(|name| name == "committed_probe"));
        assert!(!tables.iter().any(|name| name == "rolled_back_probe"));
        closed(store)?;
        let reopened = fixture.open()?;
        assert_eq!(reopened.store_file_id(), fixture.key);
        closed(reopened)?;
        assert!(!fixture.path("-wal").exists());
        Ok(())
    }

    #[test]
    fn one_native_connection_per_context_and_admission_refuses_first() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        let active = fixture
            .context
            .admission()
            .try_enter()
            .map_err(|error| format!("{error:?}"))?;
        assert_eq!(fixture.open().err(), Some(ACTIVE));
        assert_eq!(store.guarded(|_| Ok::<(), ()>(())).err(), Some(ACTIVE));
        let Some(refused) = store.close().err() else {
            return Err("an active admission must refuse the close".into());
        };
        assert_eq!(
            refused.to_string(),
            "owner store close refused by admission"
        );
        assert!(std::error::Error::source(&refused).is_none());
        let OwnerStoreCloseErrorV1::Refused { error, store } = refused else {
            return Err("an active admission must refuse the close".into());
        };
        assert_eq!(OwnerStoreBindingErrorV1::Admission(error), ACTIVE);
        active.complete_cleanly();
        // The refused close returned the untouched handle, so the slot stays
        // full until it is closed; a transient refusal does not leak it.
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        closed(*store)?;
        closed(fixture.open()?)?;
        Ok(())
    }

    #[test]
    fn an_unbound_store_refuses_owner_readiness_and_closes() -> TestResult {
        let fixture = installed(false)?;
        let unbound = OwnerStoreBindingErrorV1::ModeBinding(GatewayModeBindingErrorV1::Unbound);
        assert_eq!(fixture.open().err(), Some(unbound));
        assert_eq!(fixture.open().err(), Some(unbound));
        Ok(())
    }

    #[test]
    fn a_proven_identity_other_than_the_pre_screen_key_is_a_disposed_mismatch() -> TestResult {
        let fixture = installed(true)?;
        let replaced = fixture.replace_main(true)?;
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::IdentityMismatch)
        );
        // Disposal released the slot and the claim, and admission is idle.
        assert!(!is_claimed(replaced));
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::IdentityMismatch)
        );
        let guard = fixture.lock()?;
        let reopened = fixture.open_with(&guard)?;
        assert_eq!(
            reopened.store_file_id(),
            SubjectStoreFileIdV1::Linux {
                device: replaced[0],
                inode: replaced[1],
            }
        );
        closed(reopened)?;
        Ok(())
    }

    #[test]
    fn the_key_mismatch_is_checked_before_the_mode_binding() -> TestResult {
        let fixture = installed(false)?;
        fixture.replace_main(false)?;
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::IdentityMismatch)
        );
        let guard = fixture.lock()?;
        assert_eq!(
            fixture.open_with(&guard).err(),
            Some(OwnerStoreBindingErrorV1::ModeBinding(
                GatewayModeBindingErrorV1::Unbound
            ))
        );
        Ok(())
    }

    #[test]
    fn the_qualified_open_validates_the_activation_schema_objects() -> TestResult {
        for repair in [
            "DROP TABLE gateway_consent_lease",
            "DROP TABLE gateway_consent_lease;
             CREATE TABLE gateway_consent_lease (
                 singleton INTEGER NOT NULL PRIMARY KEY,
                 format_version INTEGER NOT NULL,
                 generation INTEGER NOT NULL)",
            "DROP TABLE consent_revocation_journal",
            "DROP INDEX consent_revocation_single_pending",
            "DROP INDEX idx_events_entity_type",
            "DROP INDEX idx_events_entity_type;
             CREATE INDEX idx_events_entity_type ON events(timeline_id, entity_id)",
            "DROP TABLE subject_data_append_receipts",
            "DROP TABLE subject_data_append_receipts;
             CREATE TABLE subject_data_append_receipts (
                 operation_key BLOB NOT NULL PRIMARY KEY)",
            "DROP TABLE subject_key_staging",
            "DROP TABLE subject_key_staging;
             CREATE TABLE subject_key_staging (
                 owner_id TEXT NOT NULL,
                 epoch INTEGER NOT NULL,
                 store_file_id BLOB NOT NULL,
                 PRIMARY KEY (owner_id, epoch))",
        ] {
            let fixture = installed_repaired(repair)?;
            assert_eq!(
                fixture.open().err(),
                Some(OwnerStoreBindingErrorV1::Unavailable),
                "{repair}"
            );
            assert_eq!(
                fixture.open().err(),
                Some(OwnerStoreBindingErrorV1::Unavailable),
                "{repair}"
            );
        }
        closed(installed_repaired("PRAGMA user_version = 0")?.open()?)?;
        Ok(())
    }

    #[test]
    fn a_non_wal_main_file_is_refused_and_its_journal_mode_is_unchanged() -> TestResult {
        let fixture = installed_delete_journal()?;
        assert_eq!(journal_mode(&fixture)?, "delete");
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        assert_eq!(journal_mode(&fixture)?, "delete");
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn a_panic_during_setup_retains_the_open_connection() -> TestResult {
        let fixture = installed(true)?;
        assert!(with_panicking_seam(&PANIC_SETUP, || fixture.open()).is_err());
        // An unwinding setup must not run SQLite's destructor, which would
        // checkpoint and delete the WAL: the connection stays open.
        assert!(fixture.path("-wal").exists());
        assert!(!fixture.context.claim_native_slot());
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn a_panic_during_managed_close_retains_the_open_connection() -> TestResult {
        let fixture = installed(true)?;
        let store = fixture.open()?;
        assert!(with_panicking_seam(&PANIC_DISPOSE, || store.close()).is_err());
        assert!(fixture.path("-wal").exists());
        assert!(!fixture.context.claim_native_slot());
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn a_dropped_handle_keeps_its_file_unavailable_to_a_new_context() -> TestResult {
        let fixture = installed(true)?;
        drop(fixture.open()?);
        assert!(fixture.path("-wal").exists());
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn reclaiming_parked_connections_closes_them() -> TestResult {
        let fixture = installed(true)?;
        drop(fixture.open()?);
        assert!(fixture.path("-wal").exists());
        reclaim_retained_connections();
        assert!(!fixture.path("-wal").exists());
        Ok(())
    }

    #[test]
    fn a_failed_check_or_validation_refuses_after_closing_the_connection() -> TestResult {
        for fixture in [installed_foreign()?, installed_utf16()?] {
            assert_eq!(
                fixture.open().err(),
                Some(OwnerStoreBindingErrorV1::Unavailable)
            );
            assert_eq!(
                fixture.open().err(),
                Some(OwnerStoreBindingErrorV1::Unavailable)
            );
        }
        Ok(())
    }

    #[test]
    fn a_busy_setup_transaction_refuses_and_closes() -> TestResult {
        let fixture = installed(true)?;
        let busy = with_seam(&super::super::FAIL_BEGIN_IMMEDIATE, || fixture.open());
        assert_eq!(busy.err(), Some(OwnerStoreBindingErrorV1::Unavailable));
        closed(fixture.open()?)?;
        Ok(())
    }

    #[test]
    fn a_failed_native_proof_at_setup_retains_and_quarantines() -> TestResult {
        let fixture = installed(true)?;
        let _reader = fixture.raw_reader()?;
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn a_failed_limit_restore_quarantines() -> TestResult {
        let fixture = installed(true)?;
        let restored = with_seam(&FAIL_LIMIT_RESTORE, || fixture.open());
        assert_eq!(restored.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        Ok(())
    }

    #[test]
    fn a_mismatch_with_an_unproven_disposal_is_the_quarantine_result() -> TestResult {
        let fixture = installed(true)?;
        let replaced = fixture.replace_main(true)?;
        let disposed = with_seam(&FAIL_MANAGED_CLOSE, || fixture.open());
        assert_eq!(disposed.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        assert!(is_claimed(replaced));
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        assert_eq!(
            QualifiedSqliteStoreV1::open(
                Arc::new(OwnerStoreContextV1::default()),
                &fixture.lock()?
            )
            .err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        // This test's own quarantine took the claim; forget it so a reused
        // inode is not refused in a later test.
        release_identity(replaced);
        Ok(())
    }

    #[test]
    fn a_guarded_operation_refuses_a_busy_interlock_or_transaction_and_stays_idle() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let busy = with_seam(&super::super::FAIL_BEGIN_IMMEDIATE, || {
            store.guarded(|_| Ok::<(), ()>(()))
        });
        assert_eq!(busy.err(), Some(OwnerStoreBindingErrorV1::Unavailable));
        let other = OwnerStoreAdmissionV1::new();
        let operation = other.try_enter().map_err(|error| format!("{error:?}"))?;
        let interlock =
            OwnerStoreFileInterlockV1::try_acquire(&operation, fixture.directory.path(), MAIN)?;
        assert_eq!(
            store.guarded(|_| Ok::<(), ()>(())).err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        let other_context = Arc::new(OwnerStoreContextV1::default());
        assert_eq!(
            QualifiedSqliteStoreV1::open(Arc::clone(&other_context), &fixture.guard).err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        assert!(other_context.claim_native_slot());
        drop(interlock);
        assert_eq!(store.guarded(|_| Ok::<(), ()>(()))?, Ok(()));
        let interlock =
            OwnerStoreFileInterlockV1::try_acquire(&operation, fixture.directory.path(), MAIN)?;
        let quarantined = store.close().err();
        assert!(matches!(
            quarantined,
            Some(OwnerStoreCloseErrorV1::Quarantined)
        ));
        assert_eq!(
            quarantined.map(|error| error.to_string()),
            Some("protected owner store close quarantined".to_owned())
        );
        drop(interlock);
        operation.complete_cleanly();
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        Ok(())
    }

    #[test]
    fn an_operation_under_a_span_begins_its_own_transaction() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let span = store.begin_span()?;
        let created = store.in_span(&span, |inner| {
            assert!(inner.conn.is_autocommit());
            inner
                .conn
                .execute_batch("CREATE TABLE call_probe (value INTEGER)")
        })?;
        assert!(created.is_ok());
        store.end_span(span)?;
        let span = store.begin_span()?;
        let tables = store.in_span(&span, |inner| table_names(&inner.conn))??;
        assert!(tables.iter().any(|name| name == "call_probe"));
        store.end_span(span)?;
        assert_eq!(store.guarded(|_| Ok::<(), ()>(()))?, Ok(()));
        closed(store)?;
        Ok(())
    }

    #[test]
    fn a_span_holds_admission_and_the_interlock_until_it_ends() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let span = store.begin_span()?;
        assert!(format!("{span:?}").contains("OwnerStoreOwnedFileInterlockV1"));
        assert_eq!(store.begin_span().err(), Some(ACTIVE));
        let begun = store.in_span(&span, |inner| inner.conn.execute_batch("BEGIN IMMEDIATE"))?;
        assert!(begun.is_ok());
        let tables = store.in_span(&span, |inner| table_names(&inner.conn))??;
        assert!(!tables.is_empty());
        store.in_span(&span, |inner| inner.conn.execute_batch("ROLLBACK"))??;
        store.end_span(span)?;
        let again = store.begin_span()?;
        store.end_span(again)?;
        closed(store)?;
        Ok(())
    }

    #[test]
    fn a_span_ended_inside_a_transaction_or_dropped_quarantines() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let span = store.begin_span()?;
        store.in_span(&span, |inner| inner.conn.execute_batch("BEGIN IMMEDIATE"))??;
        assert_eq!(
            store.end_span(span).err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        assert_eq!(store.begin_span().err(), Some(QUARANTINED));
        let fixture = installed(true)?;
        let store = fixture.open()?;
        drop(store.begin_span()?);
        assert_eq!(store.begin_span().err(), Some(QUARANTINED));
        Ok(())
    }

    #[test]
    fn a_span_refuses_a_busy_interlock_and_quarantines_a_failed_proof_or_swap() -> TestResult {
        let fixture = installed(true)?;
        let store = fixture.open()?;
        let other = OwnerStoreAdmissionV1::new();
        let operation = other.try_enter().map_err(|error| format!("{error:?}"))?;
        let interlock =
            OwnerStoreFileInterlockV1::try_acquire(&operation, fixture.directory.path(), MAIN)?;
        assert_eq!(
            store.begin_span().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        drop(interlock);
        operation.complete_cleanly();
        let unproved = with_seam(&FAIL_LIMIT_RESTORE, || store.begin_span());
        assert_eq!(unproved.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        let fixture = installed(true)?;
        let store = fixture.open()?;
        let original = fixture.directory.path().to_path_buf();
        let moved = swap_in_decoy(&original)?;
        assert_eq!(
            store.begin_span().err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        assert_untouched_and_restore(&original, &moved)?;
        Ok(())
    }

    #[test]
    fn a_span_refuses_a_replaced_companion_at_its_begin_and_at_its_end() -> TestResult {
        let fixture = installed(true)?;
        let store = fixture.open()?;
        fixture.replace_wal()?;
        assert_eq!(
            store.begin_span().err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        let fixture = installed(true)?;
        let store = fixture.open()?;
        let span = store.begin_span()?;
        fixture.replace_wal()?;
        assert_eq!(
            store.end_span(span).err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        assert_eq!(store.begin_span().err(), Some(QUARANTINED));
        Ok(())
    }

    #[test]
    fn a_span_cannot_run_or_end_on_another_store() -> TestResult {
        let first = installed(true)?;
        let second = installed(true)?;
        let owner = first.open()?;
        let mut other = second.open()?;
        let span = owner.begin_span()?;
        let mut ran = false;
        let refused = other.in_span(&span, |_| ran = true);
        assert_eq!(refused.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        assert!(!ran);
        assert_eq!(
            other.end_span(span).err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        closed(other)?;
        Ok(())
    }

    #[test]
    fn a_changed_witness_quarantines_a_guarded_operation() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        fixture.replace_wal()?;
        assert_eq!(
            store.guarded(|_| Ok::<(), ()>(())).err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        assert_eq!(store.guarded(|_| Ok::<(), ()>(())).err(), Some(QUARANTINED));
        // The quarantined handle is still alive: only the process-wide claim
        // can refuse a fresh context (the replaced WAL screens fine).
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        assert!(matches!(
            store.close().err(),
            Some(OwnerStoreCloseErrorV1::Refused {
                error: SubjectFieldOwnerReadErrorV1::ContextQuarantined,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn a_changed_witness_retains_the_connection_at_close() -> TestResult {
        let fixture = installed(true)?;
        let store = fixture.open()?;
        fixture.replace_wal()?;
        assert!(matches!(
            store.close().err(),
            Some(OwnerStoreCloseErrorV1::Quarantined)
        ));
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn a_failed_fresh_proof_quarantines_a_guarded_operation() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let _reader = fixture.raw_reader()?;
        assert_eq!(
            store.guarded(|_| Ok::<(), ()>(())).err(),
            Some(OwnerStoreBindingErrorV1::Quarantined)
        );
        assert_eq!(store.guarded(|_| Ok::<(), ()>(())).err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn an_unproved_transaction_finish_quarantines() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let finished = with_seam(&FAIL_TRANSACTION_FINISH, || {
            store.guarded(|_| Ok::<(), ()>(()))
        });
        assert_eq!(finished.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        assert_eq!(store.guarded(|_| Ok::<(), ()>(())).err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn a_live_store_refuses_a_fresh_context_and_stays_usable() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        // A second native connection would have failed this fresh proof.
        assert_eq!(store.guarded(|_| Ok::<(), ()>(()))?, Ok(()));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        closed(store)?;
        closed(fixture.open_fresh_context()?)?;
        Ok(())
    }

    #[test]
    fn a_panic_in_a_guarded_operation_leaves_the_transaction_open_and_quarantines() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.guarded(|_| -> Result<(), ()> { std::panic::resume_unwind(Box::new("closure")) })
        }));
        assert!(unwound.is_err());
        assert!(!store.native.store.conn.is_autocommit());
        assert_eq!(store.guarded(|_| Ok::<(), ()>(())).err(), Some(QUARANTINED));
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        drop(store);
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    /// Rename the fixture directory away and put a decoy directory with
    /// non-empty `-wal` and `-shm` at its path. Returns the moved path.
    fn swap_in_decoy(original: &Path) -> TestResult<PathBuf> {
        let mut moved = original.to_path_buf().into_os_string();
        moved.push("-moved");
        let moved = PathBuf::from(moved);
        std::fs::rename(original, &moved)?;
        std::fs::create_dir(original)?;
        std::fs::set_permissions(original, std::fs::Permissions::from_mode(0o700))?;
        for name in [format!("{MAIN}-wal"), format!("{MAIN}-shm")] {
            std::fs::write(original.join(name), b"decoy")?;
        }
        Ok(moved)
    }

    /// Assert the decoy files survived and the real store's files stayed in
    /// the renamed directory, then put the real directory back.
    fn assert_untouched_and_restore(original: &Path, moved: &Path) -> TestResult {
        for name in [format!("{MAIN}-wal"), format!("{MAIN}-shm")] {
            assert_eq!(std::fs::read(original.join(&name))?, b"decoy");
            assert!(moved.join(&name).exists());
        }
        assert!(moved.join(MAIN).exists());
        std::fs::remove_dir_all(original)?;
        std::fs::rename(moved, original)?;
        Ok(())
    }

    #[test]
    fn guarded_after_a_path_swap_quarantines_and_leaves_the_decoy_untouched() -> TestResult {
        let fixture = installed(true)?;
        let mut store = fixture.open()?;
        let original = fixture.directory.path().to_path_buf();
        let moved = swap_in_decoy(&original)?;
        let operated = store.guarded(|_| Ok::<(), ()>(()));
        assert_eq!(operated.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        assert_eq!(store.guarded(|_| Ok::<(), ()>(())).err(), Some(QUARANTINED));
        assert_untouched_and_restore(&original, &moved)?;
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    #[test]
    fn close_after_a_path_swap_quarantines_and_leaves_the_decoy_untouched() -> TestResult {
        let fixture = installed(true)?;
        let store = fixture.open()?;
        let original = fixture.directory.path().to_path_buf();
        let moved = swap_in_decoy(&original)?;
        let closed_after_swap = store.close();
        assert!(matches!(
            closed_after_swap.err(),
            Some(OwnerStoreCloseErrorV1::Quarantined)
        ));
        assert_untouched_and_restore(&original, &moved)?;
        assert_eq!(
            fixture.open_fresh_context().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable)
        );
        Ok(())
    }

    /// Install a hook that swaps in a decoy directory and records the moved path.
    fn swap_at(
        slot: &'static std::thread::LocalKey<HookSlot>,
        original: &Path,
        decoy: fn(&Path) -> TestResult<PathBuf>,
    ) -> Rc<RefCell<Option<PathBuf>>> {
        let swapped = Rc::new(RefCell::new(None));
        let hook_swapped = Rc::clone(&swapped);
        let hook_original = original.to_path_buf();
        slot.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                *hook_swapped.borrow_mut() = decoy(&hook_original).ok();
            }));
        });
        swapped
    }

    /// Like `swap_in_decoy`, but the decoy also holds a private main file and
    /// private companions, so it passes the screening.
    fn swap_in_screenable_decoy(original: &Path) -> TestResult<PathBuf> {
        let moved = swap_in_decoy(original)?;
        for name in [
            MAIN.to_owned(),
            format!("{MAIN}-wal"),
            format!("{MAIN}-shm"),
        ] {
            std::fs::remove_file(original.join(&name)).ok();
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(original.join(&name))?;
        }
        Ok(moved)
    }

    fn restore(original: &Path, moved: &Path) -> TestResult {
        std::fs::remove_dir_all(original)?;
        std::fs::rename(moved, original)?;
        Ok(())
    }

    /// The identity proof still passes here (both descriptors name the real
    /// directory); the refusal comes from the canonical path check before the
    /// native open.
    #[test]
    fn a_path_swap_between_screening_and_the_native_open_is_refused_without_a_claim() -> TestResult
    {
        let fixture = installed(true)?;
        let original = fixture.directory.path().to_path_buf();
        let swapped = swap_at(&AFTER_SCREEN, &original, swap_in_decoy);
        let refused = fixture.open();
        let moved = swapped.borrow_mut().take().ok_or("hook did not run")?;
        restore(&original, &moved)?;
        assert_eq!(refused.err(), Some(OwnerStoreBindingErrorV1::Unavailable));
        closed(fixture.open()?)?;
        Ok(())
    }

    /// The swapped directory is screenable, so only the identity proof refuses it.
    #[test]
    fn a_path_swap_between_the_interlock_and_the_screening_is_refused_without_a_claim() -> TestResult
    {
        let fixture = installed(true)?;
        let original = fixture.directory.path().to_path_buf();
        let swapped = swap_at(&AFTER_INTERLOCK, &original, swap_in_screenable_decoy);
        let refused = fixture.open();
        let moved = swapped.borrow_mut().take().ok_or("hook did not run")?;
        restore(&original, &moved)?;
        assert_eq!(refused.err(), Some(OwnerStoreBindingErrorV1::Unavailable));
        closed(fixture.open()?)?;
        Ok(())
    }

    fn entry_names(directory: &Path) -> TestResult<Vec<String>> {
        let mut names = std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }

    /// The replacement main file is private, empty and singly linked, so the
    /// screening accepts it and, as ADR-123 section 4 orders it, provisions the
    /// missing empty `-wal` and `-shm` before the identity proof refuses: the
    /// interlock is keyed on the original inode, the replacement has another.
    /// Nothing removes those two companions; no claim and no native open
    /// happen, and a later clean open tolerates them.
    #[test]
    fn a_main_file_replaced_in_place_after_the_interlock_is_refused_before_any_claim() -> TestResult
    {
        let fixture = installed(true)?;
        let original = fixture.directory.path().to_path_buf();
        let before = entry_names(&original)?;
        let opens_before = NATIVE_OPENS.with(Cell::get);
        let kept = original.join(format!("{MAIN}.kept"));
        let hook_kept = kept.clone();
        let hook_main = original.join(MAIN);
        AFTER_INTERLOCK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::fs::rename(&hook_main, &hook_kept).ok();
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&hook_main)
                    .ok();
            }));
        });
        let refused = fixture.open();
        assert_eq!(refused.err(), Some(OwnerStoreBindingErrorV1::Unavailable));
        assert!(kept.exists());
        let replacement = std::fs::metadata(original.join(MAIN))?;
        assert!(!is_claimed([replacement.dev(), replacement.ino()]));
        assert_eq!(NATIVE_OPENS.with(Cell::get), opens_before);
        std::fs::remove_file(original.join(MAIN))?;
        std::fs::rename(&kept, original.join(MAIN))?;
        let mut provisioned = before;
        provisioned.extend([format!("{MAIN}-shm"), format!("{MAIN}-wal")]);
        provisioned.sort();
        assert_eq!(entry_names(&original)?, provisioned);
        for suffix in ["-shm", "-wal"] {
            let companion = std::fs::metadata(original.join(format!("{MAIN}{suffix}")))?;
            assert_eq!(companion.len(), 0);
            assert_eq!(companion.permissions().mode() & 0o777, 0o600);
        }
        closed(fixture.open()?)?;
        assert_eq!(NATIVE_OPENS.with(Cell::get), opens_before + 1);
        Ok(())
    }

    #[test]
    fn a_retargeted_symlink_cannot_hide_a_swapped_canonical_directory() -> TestResult {
        let fixture = installed(true)?;
        let real = fixture.directory.path().to_path_buf();
        let holder = tempfile::tempdir()?;
        let link = holder.path().join("link");
        std::os::unix::fs::symlink(&real, &link)?;
        let through_link =
            OwnerStoreRootGuardV1::lock_lease_free(&link, MAIN, OwnerStoreModeLockKindV1::Shared)?;
        let mut store = QualifiedSqliteStoreV1::open(Arc::clone(&fixture.context), &through_link)?;
        let moved = swap_in_decoy(&real)?;
        std::fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&moved, &link)?;
        let operated = store.guarded(|_| Ok::<(), ()>(()));
        assert_eq!(operated.err(), Some(OwnerStoreBindingErrorV1::Quarantined));
        assert_untouched_and_restore(&real, &moved)?;
        Ok(())
    }

    #[test]
    fn a_failed_managed_close_retains_and_quarantines() -> TestResult {
        let fixture = installed(true)?;
        let store = fixture.open()?;
        let result = with_seam(&FAIL_MANAGED_CLOSE, || store.close());
        assert!(matches!(
            result.err(),
            Some(OwnerStoreCloseErrorV1::Quarantined)
        ));
        assert_eq!(fixture.open().err(), Some(QUARANTINED));
        Ok(())
    }
}
