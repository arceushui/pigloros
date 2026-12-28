#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L4 composition: lock order, the carried key, the identity-mismatch
//! signal, quarantine retention and L5 (ADR-137 G3 L rules, ADR-123 Amendment
//! 1 hosted cases).

use std::cell::Cell;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::thread::LocalKey;

use pos_core::{
    ConsentLeaseGenerationV1, GatewayModeBindingErrorV1, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, StoreVersionRefusalV1,
};
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use rusqlite::Connection;

use super::{
    dispose, open_leased_owner_store_v1, release_retired_roots_in, DispositionV1,
    OwnerStoreCompositionErrorV1, OwnerStoreOpenRefusalV1, OwnerStoreRootGuardV1,
    OwnerStoreUnstartedV1, PendingV1, RetirementSlotV1, RETIREMENT_SLOT,
};
use crate::owner_store_admission::OwnerStoreAdmissionV1;
use crate::owner_store_binding::{
    is_claimed, release_identity, OwnerStoreBindingErrorV1, OwnerStoreContextV1,
    QualifiedSqliteStoreV1,
};
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_interlock::OwnerStoreFileInterlockV1;
use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1::{Exclusive, Shared};
use crate::sqlite::gateway_consent_lease::GatewayConsentLeaseErrorV1;
use crate::sqlite::owner_store_binding::{FAIL_MANAGED_CLOSE, PANIC_DISPOSE, PANIC_SETUP};
use crate::sqlite::SqliteStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Refusal = OwnerStoreCompositionErrorV1;

const MAIN: &str = "store.db";
const CHILD: &str = ".pigloros-store-namespace-v1";
const KEPT: &str = "store.db.kept";
const NO_SETUP: &str = "PRAGMA application_id = 0";
const LEASE_HELD: Refusal = Refusal::Lease(GatewayConsentLeaseErrorV1::LeaseHeld);
const UNAVAILABLE: Refusal = Refusal::Store(OwnerStoreBindingErrorV1::Unavailable);
const QUARANTINED: Refusal = Refusal::Store(OwnerStoreBindingErrorV1::Quarantined);

struct Fixture {
    directory: tempfile::TempDir,
    context: Arc<OwnerStoreContextV1>,
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

fn profile() -> TestResult<GatewayModeProfileRefV1> {
    Ok(GatewayModeProfileRefV1::try_new(
        "owner-store-composition-test",
        [9; 32],
    )?)
}

/// Create an ordinary store at `path`, optionally bound, and close it.
fn create_store(path: &Path, bind: bool) -> TestResult {
    let mut store = open_plain(path)?;
    if bind {
        bind_mode(&mut store)?;
    }
    Ok(())
}

/// A private directory holding a new bound store at `MAIN`.
fn stage_bound_store() -> TestResult<tempfile::TempDir> {
    let staging = private_directory()?;
    create_store(&staging.path().join(MAIN), true)?;
    Ok(staging)
}

fn open_plain(path: &Path) -> TestResult<SqliteStore> {
    Ok(SqliteStore::open(path.to_str().ok_or("path")?)?)
}

fn bind_mode(store: &mut SqliteStore) -> TestResult {
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile()?))?;
    Ok(())
}

fn run_setup(path: &Path, setup: &str) -> TestResult {
    Connection::open(path)?.execute_batch(setup)?;
    Ok(())
}

/// Make the store at `path` private and install the namespace around it.
fn install_private(directory: &Path, path: &Path) -> TestResult {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    install_owner_store_namespace_v1(directory, MAIN)?;
    Ok(())
}

/// Create a closed ordinary store at `MAIN`, optionally bound, run `setup` on
/// it, make it private and install it.
fn create_installed(directory: &Path, bind: bool, setup: &str) -> TestResult {
    let path = directory.join(MAIN);
    create_store(&path, bind)?;
    run_setup(&path, setup)?;
    install_private(directory, &path)
}

fn fixture(bind: bool, setup: &str) -> TestResult<Fixture> {
    let directory = private_directory()?;
    create_installed(directory.path(), bind, setup)?;
    Ok(Fixture {
        directory,
        context: Arc::new(OwnerStoreContextV1::default()),
    })
}

fn installed() -> TestResult<Fixture> {
    fixture(true, NO_SETUP)
}

/// The closed refusal of a failed open.
fn refusal<T>(result: Result<T, OwnerStoreOpenRefusalV1>) -> Option<Refusal> {
    result.err().map(|refused| refused.error)
}

fn with_failed_close<T>(action: impl FnOnce() -> T) -> T {
    FAIL_MANAGED_CLOSE.with(|flag| flag.set(true));
    let result = action();
    FAIL_MANAGED_CLOSE.with(|flag| flag.set(false));
    result
}

/// Run `action` with the panic `seam` set, catching the unwind it causes.
fn with_panic<T>(
    seam: &'static LocalKey<Cell<bool>>,
    action: impl FnOnce() -> T,
) -> std::thread::Result<T> {
    seam.with(|flag| flag.set(true));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(action));
    seam.with(|flag| flag.set(false));
    result
}

impl Fixture {
    fn path(&self) -> &Path {
        self.directory.path()
    }

    fn context(&self) -> Arc<OwnerStoreContextV1> {
        Arc::clone(&self.context)
    }

    fn leased(&self) -> Result<OwnerStoreRootGuardV1, Refusal> {
        OwnerStoreRootGuardV1::lock_leased(self.path(), MAIN)
    }

    fn lease_free(&self) -> Result<OwnerStoreRootGuardV1, Refusal> {
        OwnerStoreRootGuardV1::lock_lease_free(self.path(), MAIN, Shared)
    }

    /// Whether another participant can take the mode lock of `name`
    /// exclusively right now; the attempt is released again.
    fn exclusive(&self, name: &str) -> Result<(), Refusal> {
        OwnerStoreRootGuardV1::lock_lease_free(self.path(), name, Exclusive).map(drop)
    }

    /// Whether another lease holder can take the lease of `name` right now;
    /// the attempt is released again.
    fn lease_again(&self, name: &str) -> Result<(), Refusal> {
        OwnerStoreRootGuardV1::lock_leased(self.path(), name).map(drop)
    }

    /// The registry key of the file now at `name`.
    fn key(&self, name: &str) -> TestResult<[u64; 2]> {
        let metadata = std::fs::metadata(self.path().join(name))?;
        Ok([metadata.dev(), metadata.ino()])
    }

    /// A rename race after the guard's pre-screen: move the main file to
    /// `KEPT` and install a new bound store at `MAIN`. Returns its key.
    fn replace_main(&self) -> TestResult<[u64; 2]> {
        // The ordinary open refuses a protected directory, so the new store
        // is created elsewhere and renamed into place.
        let staging = stage_bound_store()?;
        self.swap_in(staging.path())?;
        self.key(MAIN)
    }

    /// Keep the main file as `KEPT`, move the staged one in and install it.
    fn swap_in(&self, staging: &Path) -> TestResult {
        std::fs::rename(self.path().join(MAIN), self.path().join(KEPT))?;
        std::fs::rename(staging.join(MAIN), self.path().join(MAIN))?;
        install_private(self.path(), &self.path().join(MAIN))
    }

    /// The stored lease generations, as text so no row is read as a number.
    fn stored_generations(&self) -> TestResult<String> {
        Ok(Connection::open(self.path().join(MAIN))?.query_row(
            "SELECT coalesce(group_concat(generation), '') FROM gateway_consent_lease",
            [],
            |row| row.get(0),
        )?)
    }
}

#[test]
fn a_leased_composition_commits_l5_and_retires_both_locks() -> TestResult {
    let fixture = installed()?;
    let guard = fixture.leased()?;
    let key = fixture.key(MAIN)?;
    let composed = guard.open(fixture.context())?;
    assert_eq!(
        composed.generation.map(ConsentLeaseGenerationV1::get),
        Some(1)
    );
    assert_eq!(
        composed.store.store_file_id(),
        SubjectStoreFileIdV1::Linux {
            device: key[0],
            inode: key[1],
        }
    );
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    composed.store.close()?;
    // The lock witnesses live for the process lifetime, beyond the store.
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert_eq!(fixture.stored_generations()?, "1");
    Ok(())
}

#[test]
fn a_leased_composition_increments_the_stored_generation() -> TestResult {
    let fixture = fixture(true, "INSERT INTO gateway_consent_lease VALUES (1, 1, 4)")?;
    let composed = fixture.leased()?.open(fixture.context())?;
    assert_eq!(
        composed.generation.map(ConsentLeaseGenerationV1::get),
        Some(5)
    );
    composed.store.close()?;
    assert_eq!(fixture.stored_generations()?, "5");
    Ok(())
}

#[test]
fn a_lease_free_composition_takes_no_lease_and_commits_nothing() -> TestResult {
    let fixture = installed()?;
    let composed = fixture.lease_free()?.open(fixture.context())?;
    assert_eq!(composed.generation, None);
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    composed.store.close()?;
    assert_eq!(fixture.stored_generations()?, "");
    Ok(())
}

#[test]
fn an_exclusive_mode_lock_excludes_every_other_participant() -> TestResult {
    let fixture = installed()?;
    let composed = OwnerStoreRootGuardV1::lock_lease_free(fixture.path(), MAIN, Exclusive)?
        .open(fixture.context())?;
    assert_eq!(fixture.leased().err(), Some(Refusal::StoreLockUnavailable));
    assert_eq!(
        fixture.lease_free().err(),
        Some(Refusal::StoreLockUnavailable)
    );
    composed.store.close()?;
    Ok(())
}

#[test]
fn a_failed_pre_screen_is_the_fixed_unavailable_result() -> TestResult {
    let fixture = installed()?;
    assert_eq!(
        OwnerStoreRootGuardV1::lock_leased(fixture.path(), "absent.db").err(),
        Some(UNAVAILABLE)
    );
    std::fs::set_permissions(
        fixture.path().join(MAIN),
        std::fs::Permissions::from_mode(0o644),
    )?;
    assert_eq!(fixture.lease_free().err(), Some(UNAVAILABLE));
    Ok(())
}

#[test]
fn an_uninstalled_store_refuses_at_the_mode_lock() -> TestResult {
    let directory = private_directory()?;
    let path = directory.path().join(MAIN);
    drop(SqliteStore::open(path.to_str().ok_or("path")?)?);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        OwnerStoreRootGuardV1::lock_leased(directory.path(), MAIN).err(),
        Some(Refusal::StoreLockUnavailable)
    );
    Ok(())
}

/// Remove the reserved entry of the coordination child whose name starts
/// with `prefix`.
fn remove_entry(fixture: &Fixture, prefix: &str) -> TestResult {
    let entry = std::fs::read_dir(fixture.path().join(CHILD))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(prefix))
        })
        .ok_or("reserved entry missing")?;
    Ok(std::fs::remove_file(entry)?)
}

#[test]
fn a_missing_lease_entry_refuses_and_releases_the_mode_lock() -> TestResult {
    let fixture = installed()?;
    remove_entry(&fixture, "gateway-consent-lease.v1.")?;
    assert_eq!(
        fixture.leased().err(),
        Some(Refusal::Lease(GatewayConsentLeaseErrorV1::LeaseUnavailable))
    );
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    Ok(())
}

#[test]
fn a_refused_mode_lock_wins_over_a_held_lease() -> TestResult {
    let fixture = installed()?;
    let holder = fixture.leased()?;
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    remove_entry(&fixture, "gateway-mode.v1.")?;
    assert_eq!(
        fixture.lease_again(MAIN),
        Err(Refusal::StoreLockUnavailable)
    );
    drop(holder);
    Ok(())
}

#[test]
fn a_leased_mismatch_releases_the_lease_then_the_mode_lock() -> TestResult {
    let fixture = installed()?;
    let guard = fixture.leased()?;
    let replaced = fixture.replace_main()?;
    assert_eq!(
        refusal(guard.open(fixture.context())),
        Some(Refusal::Lease(
            GatewayConsentLeaseErrorV1::LeaseIdentityMismatch
        ))
    );
    assert!(!is_claimed(replaced));
    assert_eq!(fixture.exclusive(KEPT), Ok(()));
    assert_eq!(fixture.lease_again(KEPT), Ok(()));
    // Admission is idle again and the replacement is unclaimed.
    let composed = fixture.leased()?.open(fixture.context())?;
    assert_eq!(
        composed.generation.map(ConsentLeaseGenerationV1::get),
        Some(1)
    );
    composed.store.close()?;
    Ok(())
}

#[test]
fn a_lease_free_mismatch_is_the_fixed_unavailable_result() -> TestResult {
    let fixture = installed()?;
    let guard = fixture.lease_free()?;
    fixture.replace_main()?;
    assert_eq!(refusal(guard.open(fixture.context())), Some(UNAVAILABLE));
    assert_eq!(fixture.exclusive(KEPT), Ok(()));
    Ok(())
}

#[test]
fn a_mismatch_with_an_unproven_disposal_retains_both_locks() -> TestResult {
    let fixture = installed()?;
    let guard = fixture.leased()?;
    let replaced = fixture.replace_main()?;
    let opened = with_failed_close(|| guard.open(fixture.context()));
    assert_eq!(refusal(opened), Some(QUARANTINED));
    assert_eq!(fixture.exclusive(KEPT), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(KEPT), Err(LEASE_HELD));
    assert!(is_claimed(replaced));
    // This test's own quarantine took the claim.
    release_identity(replaced);
    Ok(())
}

#[test]
fn a_lease_free_mismatch_with_an_unproven_disposal_keeps_the_mode_lock() -> TestResult {
    let fixture = installed()?;
    let guard = fixture.lease_free()?;
    let replaced = fixture.replace_main()?;
    let opened = with_failed_close(|| guard.open(fixture.context()));
    assert_eq!(refusal(opened), Some(QUARANTINED));
    assert_eq!(fixture.exclusive(KEPT), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(KEPT), Ok(()));
    release_identity(replaced);
    Ok(())
}

#[test]
fn a_store_of_another_version_keeps_its_refusal() -> TestResult {
    let fixture = fixture(true, "PRAGMA user_version = 3")?;
    assert_eq!(
        refusal(fixture.leased()?.open(fixture.context())),
        Some(Refusal::Store(OwnerStoreBindingErrorV1::StoreVersion(
            StoreVersionRefusalV1::Newer { found: 3 }
        )))
    );
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    Ok(())
}

#[test]
fn another_constructor_refusal_releases_both_locks() -> TestResult {
    let fixture = fixture(false, NO_SETUP)?;
    assert_eq!(
        refusal(fixture.leased()?.open(fixture.context())),
        Some(Refusal::Store(OwnerStoreBindingErrorV1::ModeBinding(
            GatewayModeBindingErrorV1::Unbound
        )))
    );
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    Ok(())
}

const EXHAUSTED: &str = "INSERT INTO gateway_consent_lease VALUES (1, 1, 9223372036854775807)";

#[test]
fn a_refused_l5_closes_the_store_and_releases_both_locks() -> TestResult {
    let fixture = fixture(true, EXHAUSTED)?;
    assert_eq!(
        refusal(fixture.leased()?.open(fixture.context())),
        Some(Refusal::Lease(
            GatewayConsentLeaseErrorV1::GenerationExhausted
        ))
    );
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    // The proven close released the slot, the claim and admission.
    let composed = fixture.lease_free()?.open(fixture.context())?;
    composed.store.close()?;
    assert_eq!(fixture.stored_generations()?, "9223372036854775807");
    Ok(())
}

#[test]
fn a_refused_l5_with_an_unproven_close_retains_both_locks() -> TestResult {
    let fixture = fixture(true, EXHAUSTED)?;
    let key = fixture.key(MAIN)?;
    let guard = fixture.leased()?;
    let opened = with_failed_close(|| guard.open(fixture.context()));
    assert_eq!(refusal(opened), Some(QUARANTINED));
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

#[test]
fn a_panic_during_setup_retires_both_locks_and_keeps_the_connection() -> TestResult {
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let guard = fixture.leased()?;
    assert!(with_panic(&PANIC_SETUP, || guard.open(fixture.context())).is_err());
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    // The unwound constructor kept the connection open: its WAL remains and
    // the file stays claimed.
    assert!(fixture.path().join("store.db-wal").exists());
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

#[test]
fn a_panic_during_the_close_after_a_refused_l5_retires_both_locks() -> TestResult {
    let fixture = fixture(true, EXHAUSTED)?;
    let key = fixture.key(MAIN)?;
    let guard = fixture.leased()?;
    assert!(with_panic(&PANIC_DISPOSE, || guard.open(fixture.context())).is_err());
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert!(fixture.path().join("store.db-wal").exists());
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

#[test]
fn every_refusal_has_a_fixed_text() {
    for (refusal, text) in [
        (
            Refusal::StoreLockUnavailable,
            "protected store mode lock unavailable",
        ),
        (LEASE_HELD, "gateway consent lease held"),
        (QUARANTINED, "protected owner store quarantined"),
    ] {
        assert_eq!(refusal.to_string(), text);
    }
}

const BUSY: Refusal = Refusal::Store(OwnerStoreBindingErrorV1::Admission(
    SubjectFieldOwnerReadErrorV1::OperationActive,
));

/// Conclude L5 of `store` as the module does and return the refusal.
fn conclude_refused(
    guard: OwnerStoreRootGuardV1,
    store: QualifiedSqliteStoreV1,
) -> TestResult<OwnerStoreOpenRefusalV1> {
    let concluded = guard.commit(store);
    Ok(guard
        .finish(Ok(concluded))
        .err()
        .ok_or("the open succeeded")?)
}

/// A leased guard and the store opened under it.
fn open_leased(fixture: &Fixture) -> TestResult<(OwnerStoreRootGuardV1, QualifiedSqliteStoreV1)> {
    let guard = fixture.leased()?;
    let store = QualifiedSqliteStoreV1::open(fixture.context(), &guard)?;
    Ok((guard, store))
}

/// Conclude L5 while another operation holds the admission.
fn conclude_while_busy(
    fixture: &Fixture,
    guard: OwnerStoreRootGuardV1,
    store: QualifiedSqliteStoreV1,
) -> TestResult<OwnerStoreOpenRefusalV1> {
    let context = fixture.context();
    let operation = context
        .admission()
        .try_enter()
        .map_err(|error| format!("{error:?}"))?;
    let refused = conclude_refused(guard, store);
    operation.complete_cleanly();
    refused
}

/// A leased store whose L5 met a busy admission, so it never started.
fn busy_unstarted(fixture: &Fixture) -> TestResult<Box<OwnerStoreUnstartedV1>> {
    let (guard, store) = open_leased(fixture)?;
    let refused = conclude_while_busy(fixture, guard, store)?;
    assert_eq!(refused.error, BUSY);
    Ok(refused.unstarted.ok_or("the store was not kept")?)
}

#[test]
fn an_l5_blocked_by_the_interlock_keeps_the_store_and_the_locks_and_retries() -> TestResult {
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let guard = fixture.leased()?;
    let store = QualifiedSqliteStoreV1::open(fixture.context(), &guard)?;
    let other = OwnerStoreAdmissionV1::new();
    let operation = other.try_enter().map_err(|error| format!("{error:?}"))?;
    let interlock = OwnerStoreFileInterlockV1::try_acquire(&operation, fixture.path(), MAIN)?;
    let refused = conclude_refused(guard, store)?;
    assert_eq!(refused.error, UNAVAILABLE);
    assert_eq!(refused.to_string(), "protected owner store unavailable");
    let mut unstarted = refused.unstarted.ok_or("the store was not kept")?;
    assert_eq!(format!("{unstarted:?}"), "OwnerStoreUnstartedV1 { .. }");
    // A retry under the same busy interlock keeps the store in the handle.
    let again = unstarted.retry().err().ok_or("the retry succeeded")?;
    assert_eq!(again.error, UNAVAILABLE);
    assert!(again.unstarted.is_none());
    drop(interlock);
    operation.complete_cleanly();
    // Nothing was quarantined or released: the claim and both locks remain.
    assert!(is_claimed(key));
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    let composed = unstarted.retry()?;
    assert_eq!(
        composed.generation.map(ConsentLeaseGenerationV1::get),
        Some(1)
    );
    composed.store.close()?;
    assert_eq!(fixture.stored_generations()?, "1");
    Ok(())
}

#[test]
fn an_l5_refused_by_admission_keeps_the_store_and_retries() -> TestResult {
    let fixture = installed()?;
    let mut unstarted = busy_unstarted(&fixture)?;
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    let composed = unstarted.retry()?;
    assert_eq!(
        composed.generation.map(ConsentLeaseGenerationV1::get),
        Some(1)
    );
    composed.store.close()?;
    Ok(())
}

#[test]
fn dropping_an_unstarted_store_closes_it_and_releases_everything() -> TestResult {
    static SLOT: RetirementSlotV1 = RetirementSlotV1::new(1);
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let guard = OwnerStoreRootGuardV1::lock(&SLOT, fixture.path(), MAIN, Shared, false)?;
    let store = QualifiedSqliteStoreV1::open(fixture.context(), &guard)?;
    let unstarted = OwnerStoreUnstartedV1 {
        pending: Some((guard, PendingV1::Generation(Box::new(store)))),
    };
    assert_eq!(
        OwnerStoreRootGuardV1::lock(&SLOT, fixture.path(), MAIN, Shared, false).err(),
        Some(UNAVAILABLE)
    );
    drop(unstarted);
    // The reservation, the claim and both locks were released.
    assert!(!is_claimed(key));
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    let again = OwnerStoreRootGuardV1::lock(&SLOT, fixture.path(), MAIN, Shared, false)?;
    drop(again);
    let composed = fixture.leased()?.open(fixture.context())?;
    composed.store.close()?;
    Ok(())
}

#[test]
fn dropping_an_unstarted_store_whose_close_is_refused_retires_the_locks() -> TestResult {
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let context = fixture.context();
    let unstarted = busy_unstarted(&fixture)?;
    let operation = context
        .admission()
        .try_enter()
        .map_err(|error| format!("{error:?}"))?;
    drop(unstarted);
    operation.complete_cleanly();
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

#[test]
fn a_panic_while_dropping_an_unstarted_store_retires_the_locks() -> TestResult {
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let unstarted = busy_unstarted(&fixture)?;
    assert!(with_panic(&PANIC_DISPOSE, || drop(unstarted)).is_err());
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

struct DropsUnstarted(Option<Box<OwnerStoreUnstartedV1>>);

impl Drop for DropsUnstarted {
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

#[test]
fn a_close_panic_while_already_unwinding_is_swallowed_and_retires_the_locks() -> TestResult {
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let unstarted = busy_unstarted(&fixture)?;
    let outcome = with_panic(&PANIC_DISPOSE, move || {
        let _held = DropsUnstarted(Some(unstarted));
        std::panic::resume_unwind(Box::new("outer panic"));
    });
    assert!(outcome.is_err());
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

#[test]
fn a_quarantined_context_is_permanent_and_retires_without_a_handle() -> TestResult {
    let fixture = installed()?;
    let key = fixture.key(MAIN)?;
    let guard = fixture.leased()?;
    let context = fixture.context();
    let store = QualifiedSqliteStoreV1::open(Arc::clone(&context), &guard)?;
    // An armed operation dropped without finishing quarantines the context.
    drop(
        context
            .admission()
            .try_enter()
            .map_err(|error| format!("{error:?}"))?,
    );
    let refused = conclude_refused(guard, store)?;
    assert_eq!(
        refused.error,
        Refusal::Store(OwnerStoreBindingErrorV1::Admission(
            SubjectFieldOwnerReadErrorV1::ContextQuarantined
        ))
    );
    assert!(refused.unstarted.is_none());
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    assert!(is_claimed(key));
    release_identity(key);
    Ok(())
}

#[test]
fn a_close_refused_by_admission_keeps_the_store_and_retries_the_close() -> TestResult {
    let fixture = fixture(true, EXHAUSTED)?;
    let guard = fixture.leased()?;
    let context = fixture.context();
    let store = QualifiedSqliteStoreV1::open(Arc::clone(&context), &guard)?;
    let operation = context
        .admission()
        .try_enter()
        .map_err(|error| format!("{error:?}"))?;
    let exhausted = Refusal::Lease(GatewayConsentLeaseErrorV1::GenerationExhausted);
    let concluded = dispose(store, exhausted);
    assert!(matches!(concluded.0, DispositionV1::ResumeClose(..)));
    operation.complete_cleanly();
    let refused = guard
        .finish(Ok(concluded))
        .err()
        .ok_or("the open succeeded")?;
    assert_eq!(refused.error, exhausted);
    let mut unstarted = refused.unstarted.ok_or("the store was not kept")?;
    assert_eq!(fixture.lease_again(MAIN), Err(LEASE_HELD));
    // The retry only closes the store and returns the original refusal.
    let closed = unstarted.retry().err().ok_or("the retry succeeded")?;
    assert_eq!(closed.error, exhausted);
    assert!(closed.unstarted.is_none());
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    // An ended handle has nothing left to retry.
    let spent = unstarted.retry().err().ok_or("the retry succeeded")?;
    assert_eq!(spent.error, UNAVAILABLE);
    assert!(spent.unstarted.is_none());
    Ok(())
}

#[test]
fn a_retry_after_a_busy_close_never_reruns_a_refused_l5() -> TestResult {
    let fixture = fixture(true, EXHAUSTED)?;
    let guard = fixture.leased()?;
    let context = fixture.context();
    let store = QualifiedSqliteStoreV1::open(Arc::clone(&context), &guard)?;
    let operation = context
        .admission()
        .try_enter()
        .map_err(|error| format!("{error:?}"))?;
    let exhausted = Refusal::Lease(GatewayConsentLeaseErrorV1::GenerationExhausted);
    let concluded = dispose(store, exhausted);
    operation.complete_cleanly();
    let refused = guard
        .finish(Ok(concluded))
        .err()
        .ok_or("the open succeeded")?;
    let mut unstarted = refused.unstarted.ok_or("the store was not kept")?;
    // L5 would now commit a generation if it ran again.
    Connection::open(fixture.path().join(MAIN))?
        .execute("UPDATE gateway_consent_lease SET generation = 1", [])?;
    let closed = unstarted.retry().err().ok_or("the retry succeeded")?;
    assert_eq!(closed.error, exhausted);
    assert!(closed.unstarted.is_none());
    assert_eq!(fixture.stored_generations()?, "1");
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    Ok(())
}

#[test]
fn a_directory_repointed_after_the_pre_screen_is_refused_and_opens_nothing() -> TestResult {
    let fixture = installed()?;
    let other = installed()?;
    let other_key = other.key(MAIN)?;
    let holder = private_directory()?;
    let link = holder.path().join("link");
    std::os::unix::fs::symlink(fixture.path(), &link)?;
    let guard = OwnerStoreRootGuardV1::lock_leased(&link, MAIN)?;
    std::fs::remove_file(&link)?;
    std::os::unix::fs::symlink(other.path(), &link)?;
    assert_eq!(refusal(guard.open(fixture.context())), Some(UNAVAILABLE));
    assert!(!is_claimed(other_key));
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    assert_eq!(fixture.lease_again(MAIN), Ok(()));
    assert_eq!(other.exclusive(MAIN), Ok(()));
    // Admission and the native slot are idle again.
    let composed = fixture.leased()?.open(fixture.context())?;
    composed.store.close()?;
    Ok(())
}

#[test]
fn the_retirement_slot_is_bounded_and_returns_a_dropped_guards_place() -> TestResult {
    static SLOT: RetirementSlotV1 = RetirementSlotV1::new(2);
    let fixture = installed()?;
    let lock = || OwnerStoreRootGuardV1::lock(&SLOT, fixture.path(), MAIN, Shared, false);
    let first = lock()?;
    let second = lock()?;
    assert_eq!(lock().err(), Some(UNAVAILABLE));
    drop(first);
    let third = lock()?;
    assert_eq!(lock().err(), Some(UNAVAILABLE));
    drop((second, third));
    assert_eq!(RETIREMENT_SLOT.capacity, 128);
    Ok(())
}

fn run_time_slot() -> &'static RetirementSlotV1 {
    static SLOT: std::sync::OnceLock<RetirementSlotV1> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| RetirementSlotV1::new(1))
}

#[test]
fn a_slot_built_at_run_time_refuses_when_full() {
    let slot = run_time_slot();
    let held = slot.reserve();
    let refused_when_full = slot.reserve().is_none();
    let held_one = held.is_some();
    drop(held);
    assert_eq!(
        (held_one, refused_when_full, slot.reserve().is_some()),
        (true, true, true)
    );
}

#[test]
fn a_retired_guard_keeps_its_place_in_the_slot() -> TestResult {
    static SLOT: RetirementSlotV1 = RetirementSlotV1::new(1);
    let fixture = installed()?;
    let lock = || OwnerStoreRootGuardV1::lock(&SLOT, fixture.path(), MAIN, Shared, false);
    let composed = lock()?.open(fixture.context())?;
    composed.store.close()?;
    assert_eq!(lock().err(), Some(UNAVAILABLE));
    Ok(())
}

#[test]
fn releasing_the_retired_roots_of_a_directory_frees_its_locks_and_places() -> TestResult {
    static SLOT: RetirementSlotV1 = RetirementSlotV1::new(2);
    let fixtures = [installed()?, installed()?];
    let lock =
        |fixture: &Fixture| OwnerStoreRootGuardV1::lock(&SLOT, fixture.path(), MAIN, Shared, false);
    for fixture in &fixtures {
        lock(fixture)?.open(fixture.context())?.store.close()?;
    }
    assert_eq!(lock(&fixtures[0]).err(), Some(UNAVAILABLE));
    SLOT.release_in(fixtures[0].path());
    let again = lock(&fixtures[0])?;
    assert_eq!(lock(&fixtures[1]).err(), Some(UNAVAILABLE));
    drop(again);
    Ok(())
}

#[test]
fn releasing_through_the_process_slot_lets_the_directory_lock_exclusively() -> TestResult {
    let fixture = installed()?;
    OwnerStoreRootGuardV1::lock_lease_free(fixture.path(), MAIN, Shared)?
        .open(fixture.context())?
        .store
        .close()?;
    assert_eq!(fixture.exclusive(MAIN), Err(Refusal::StoreLockUnavailable));
    release_retired_roots_in(fixture.path());
    assert_eq!(fixture.exclusive(MAIN), Ok(()));
    Ok(())
}

#[test]
fn the_leased_open_commits_the_generation_and_refuses_a_held_lease() -> TestResult {
    let fixture = installed()?;
    let composed = open_leased_owner_store_v1(fixture.path(), MAIN, fixture.context())?;
    assert_eq!(
        composed.generation.map(ConsentLeaseGenerationV1::get),
        Some(1)
    );
    composed.store.close()?;
    assert_eq!(
        open_leased_owner_store_v1(fixture.path(), MAIN, fixture.context()).err(),
        Some(LEASE_HELD)
    );
    release_retired_roots_in(fixture.path());
    Ok(())
}
