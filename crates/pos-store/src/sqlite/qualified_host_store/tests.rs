#![cfg(any(test, feature = "test-support"))]
//! The host store view over an installed store: guarded calls, refusals,
//! spans, quarantine and the managed close.

use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pos_core::{
    ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentLeaseGenerationV1, CoreError, ErasureErrorV1, ErasureInventoryPersistencePortV1,
    EventStore, GatewayModeBindingHostV1, GatewayModeBindingPortV1, GatewayModeProfileRefV1,
};

use super::{QualifiedHostStoreV1, Refusal, StoreRefusalV1, StoreRetainedV1, BACKOFF_MILLIS};
use crate::owner_store_admission::OwnerStoreAdmissionV1;
use crate::owner_store_binding::{release_identity, OwnerStoreContextV1};
use crate::owner_store_composition::{release_retired_roots_in, OwnerStoreRootGuardV1};
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_interlock::OwnerStoreFileInterlockV1;
use crate::sqlite::SqliteStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";

struct Fixture {
    directory: tempfile::TempDir,
    key: [u64; 2],
    sleeps: Arc<Mutex<Vec<Duration>>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        release_retired_roots_in(self.directory.path());
        release_identity(self.key);
    }
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let path = directory.path().join(MAIN);
        let profile = GatewayModeProfileRefV1::try_new("qualified-host-store-test", [9; 32])?;
        SqliteStore::open(path.to_str().ok_or("path")?)?
            .bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        install_owner_store_namespace_v1(directory.path(), MAIN)?;
        let metadata = std::fs::metadata(&path)?;
        let key = std::os::unix::fs::MetadataExt::dev(&metadata);
        let inode = std::os::unix::fs::MetadataExt::ino(&metadata);
        Ok(Self {
            directory,
            key: [key, inode],
            sleeps: Arc::default(),
        })
    }

    fn view(&self) -> TestResult<(QualifiedHostStoreV1, Option<ConsentLeaseGenerationV1>)> {
        let composed = OwnerStoreRootGuardV1::lock_leased(self.directory.path(), MAIN)?
            .open(Arc::new(OwnerStoreContextV1::default()))?;
        let sleeps = Arc::clone(&self.sleeps);
        let view = QualifiedHostStoreV1::new(composed.store, move |wait| {
            if let Ok(mut slept) = sleeps.lock() {
                slept.push(wait);
            }
        });
        Ok((view, composed.generation))
    }

    fn slept(&self) -> Vec<Duration> {
        self.sleeps
            .lock()
            .map_or_else(|_| Vec::new(), |slept| slept.clone())
    }

    /// Run `action` while another participant holds the interlock.
    fn while_busy<T>(&self, action: impl FnOnce() -> T) -> TestResult<T> {
        let other = OwnerStoreAdmissionV1::new();
        let operation = other.try_enter().map_err(|error| format!("{error:?}"))?;
        let interlock =
            OwnerStoreFileInterlockV1::try_acquire(&operation, self.directory.path(), MAIN)?;
        let value = action();
        drop(interlock);
        operation.complete_cleanly();
        Ok(value)
    }

    fn replace_wal(&self) -> TestResult {
        let wal = self.directory.path().join(format!("{MAIN}-wal"));
        std::fs::rename(&wal, self.directory.path().join("moved"))?;
        std::fs::File::create_new(&wal)?;
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
}

fn backoff() -> Vec<Duration> {
    BACKOFF_MILLIS
        .iter()
        .copied()
        .map(Duration::from_millis)
        .collect()
}

fn authority() -> ConsentAuthority {
    ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
}

#[test]
fn each_call_is_one_guarded_operation_that_leaves_the_view_idle() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, _) = fixture.view()?;
    view.create_timeline("alpha")?;
    assert_eq!(view.list_timelines()?.len(), 1);
    assert_eq!(view.take_store_refusal(), None);
    assert!(fixture.slept().is_empty());
    view.close()?;
    Ok(())
}

#[test]
fn a_busy_hold_is_retried_on_the_backoff_schedule_then_refused_as_busy() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let refused = fixture.while_busy(|| view.list_timelines())?;
    assert!(matches!(refused, Err(CoreError::StoreBusy)));
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::Busy));
    assert_eq!(view.take_store_refusal(), None);
    assert_eq!(fixture.slept(), backoff());
    assert!(view.list_timelines().is_ok());
    view.close()?;
    Ok(())
}

#[test]
fn a_busy_call_reports_the_error_of_its_port() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let refused = fixture.while_busy(|| view.redaction_generation())?;
    assert_eq!(refused.err(), Some(ErasureErrorV1::ReceiptCommitFailed));
    view.close()?;
    Ok(())
}

#[test]
fn a_changed_witness_quarantines_the_view_for_good() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    fixture.replace_wal()?;
    let quarantined = || {
        matches!(
            view.list_timelines(),
            Err(CoreError::ConsentAuthority(
                ConsentAuthorityErrorV1::Quarantined
            ))
        )
    };
    assert!(quarantined());
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::Quarantined));
    assert!(quarantined());
    assert_eq!(view.close().err(), Some(StoreRetainedV1));
    Ok(())
}

#[test]
fn a_consent_snapshot_holds_the_guard_from_begin_to_end() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = authority();
    let mut no_sleep = |_: Duration| {};
    view.begin_consent_snapshot(&authority, &mut no_sleep)?;
    assert!(view.list_timelines().is_ok());
    view.require_consent_in_open_transaction(&authority)?;
    let other = OwnerStoreAdmissionV1::new();
    let operation = other.try_enter().map_err(|error| format!("{error:?}"))?;
    assert!(
        OwnerStoreFileInterlockV1::try_acquire(&operation, fixture.directory.path(), MAIN).is_err()
    );
    operation.complete_cleanly();
    view.end_consent_snapshot(&authority)?;
    assert_eq!(fixture.while_busy(|| ())?, ());
    view.close()?;
    Ok(())
}

#[test]
fn closing_with_an_open_span_retains_the_connection() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = authority();
    view.begin_consent_snapshot(&authority, &mut |_| {})?;
    assert_eq!(view.close().err(), Some(StoreRetainedV1));
    Ok(())
}

#[test]
fn a_snapshot_read_sees_the_store_and_a_busy_one_never_runs_the_read() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, _) = fixture.view()?;
    view.create_timeline("alpha")?;
    let authority = authority();
    let mut seen = Vec::new();
    view.in_consent_snapshot(&authority, &mut |_| {}, &mut |store| {
        seen.push(store.list_timelines().map(|rows| rows.len()).ok());
    })?;
    assert_eq!(seen, [Some(1)]);
    let busy =
        fixture.while_busy(|| view.in_consent_snapshot(&authority, &mut |_| {}, &mut |_| {}))?;
    assert_eq!(busy, Err(ConsentAuthorityErrorV1::Busy));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    view.close()?;
    Ok(())
}

#[test]
fn a_quarantined_call_quarantines_the_authority_that_asked() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    fixture.replace_wal()?;
    let authority = authority();
    let refused = view.begin_consent_snapshot(&authority, &mut |_| {});
    assert_eq!(refused, Err(ConsentAuthorityErrorV1::Quarantined));
    assert!(matches!(
        authority.state(),
        ConsentAuthorityStateV1::Quarantined(_)
    ));
    Ok(())
}

#[test]
fn the_journal_retries_its_hold_on_the_callers_schedule() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("leased composition carries a generation")?;
    let mut slept = Vec::new();
    let refused = fixture.while_busy(|| {
        view.verify_consent_revocation_journal(generation, &mut |wait| slept.push(wait))
    })?;
    assert_eq!(refused, Err(Refusal::RetryBoundExhausted));
    assert_eq!(slept, backoff());
    assert!(fixture.slept().is_empty());
    assert_eq!(
        view.verify_consent_revocation_journal(generation, &mut |_| {}),
        Ok(())
    );
    assert_eq!(
        view.restamp_pending_consent_revocation(generation, &mut |_| {})
            .map(|row| row.is_none()),
        Ok(true)
    );
    view.close()?;
    Ok(())
}

#[test]
fn a_scheduled_refusal_reaches_a_call_inside_a_longer_command() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    view.refuse_from_call_for_test(2, StoreRefusalV1::Busy);
    assert!(view.list_timelines().is_ok());
    assert!(matches!(view.list_timelines(), Err(CoreError::StoreBusy)));
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::Busy));
    assert!(fixture.slept().is_empty());
    view.close()?;
    Ok(())
}

#[test]
fn a_panic_inside_a_call_poisons_the_view_and_it_never_recovers() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = authority();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        view.in_consent_snapshot(&authority, &mut |_| {}, &mut |_| {
            std::panic::resume_unwind(Box::new("read panicked"))
        })
    }));
    assert!(unwound.is_err());
    assert!(matches!(
        view.list_timelines(),
        Err(CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::Quarantined
        ))
    ));
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::Quarantined));
    view.refuse_from_call_for_test(1, StoreRefusalV1::Busy);
    assert_eq!(view.close().err(), Some(StoreRetainedV1));
    Ok(())
}
