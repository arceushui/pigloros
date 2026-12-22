#![cfg(any(test, feature = "test-support"))]
//! The host store view over an installed store: guarded calls, refusals,
//! spans, quarantine and the managed close.

use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pos_core::trusted_clock::{GuardMonotonicSourceV1, ScriptedGuardMonotonicSourceV1};
use pos_core::{
    AppendDedupScope, CanonicalBytes, ConsentAuthority, ConsentAuthorityErrorV1,
    ConsentAuthorityOriginV1, ConsentAuthorityStateV1, ConsentLeaseGenerationV1,
    ConsentQuarantineCauseV1, CoreError, EntityId, ErasureErrorV1,
    ErasureInventoryPersistencePortV1, ErasureProtectedEffectDispositionV1,
    ErasureProtectedEffectIntervalV1, ErasureVerifiedEmptyInventoryQueryV1,
    ErasureVerifiedInventoryQueryV1, EventDraft, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, Hash, KeyIdentityV1, KeyRoleV1, Kind,
    PublicKey, TimelineId, ERASURE_MAX_INVENTORY_REQUESTS,
};

use super::{
    QualifiedHostStoreV1, Refusal, RefusedV1, StoreRefusalV1, StoreRetainedV1, BACKOFF_MILLIS,
};
use crate::fork_replay::ForkReplayAuthorityReadPortV1;
use crate::owner_store_admission::OwnerStoreAdmissionV1;
use crate::owner_store_binding::{release_identity, OwnerStoreContextV1};
use crate::owner_store_composition::{release_retired_roots_in, OwnerStoreRootGuardV1};
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_interlock::OwnerStoreFileInterlockV1;
#[cfg(target_os = "linux")]
use crate::plugin_trust_registry::PluginTrustPolicyRegistryErrorV1;
use crate::sqlite::consent_revocation_signing::ConsentRevocationSigningV1;
use crate::sqlite::consent_revocation_types::{
    ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1, ConsentRevocationRequestV1,
};
use crate::sqlite::consent_revocation_writers::ConsentRevocationAppendRequestV1;
use crate::sqlite::erasure_fence_ready::{ErasureFenceNotReadyV1, ErasureFenceReadyV1};
use crate::sqlite::SqliteStore;
use crate::{ForkReplayReadBudgetV1, ForkReplayReadLimitsV1};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";

fn private_directory() -> TestResult<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn create_bound_store(directory: &Path) -> TestResult<PathBuf> {
    let path = directory.join(MAIN);
    bind_profile(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

fn bind_profile(path: &Path) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("qualified-host-store-test", [9; 32])?;
    let text = path.to_str().ok_or("path")?;
    SqliteStore::open(text)?
        .bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    Ok(())
}

fn prepared_store(directory: &Path, plant: fn(&Path) -> TestResult) -> TestResult<PathBuf> {
    let path = create_bound_store(directory)?;
    plant(&path)?;
    install_owner_store_namespace_v1(directory, MAIN)?;
    Ok(path)
}

fn planted_timeline() -> TimelineId {
    TimelineId::from_ulid(ulid::Ulid::from_bytes([0x5a; 16]))
}

fn plant_pending_row(path: &Path) -> TestResult {
    let text = path.to_str().ok_or("path")?;
    let store = SqliteStore::open(text)?;
    store.plant_consent_lease_generation_for_test(1)?;
    store.conn.execute(
        "INSERT INTO consent_revocation_journal
         (journal_seq, operation_id, generation, timeline_id, subject_id, grantee_id,
          grant_seq, requested_fence, binding_digest, state)
         VALUES (1, zeroblob(16), 1, ?1, ?2, ?3, 1, 2, zeroblob(32), 1)",
        rusqlite::params![
            planted_timeline().to_string(),
            EntityId::new().to_string(),
            EntityId::new().to_string()
        ],
    )?;
    Ok(())
}

fn identity_of(path: &Path) -> TestResult<[u64; 2]> {
    let metadata = std::fs::metadata(path)?;
    Ok([
        std::os::unix::fs::MetadataExt::dev(&metadata),
        std::os::unix::fs::MetadataExt::ino(&metadata),
    ])
}

struct Fixture {
    directory: tempfile::TempDir,
    key: [u64; 2],
    sleeps: Arc<Mutex<Vec<Duration>>>,
    /// The generation of the latest [`Fixture::view`].
    composed: Cell<Option<ConsentLeaseGenerationV1>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        release_retired_roots_in(self.directory.path());
        release_identity(self.key);
    }
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::build(|_| Ok(()))
    }

    fn with_pending_row() -> TestResult<Self> {
        Self::build(plant_pending_row)
    }

    fn build(plant: fn(&Path) -> TestResult) -> TestResult<Self> {
        let directory = private_directory()?;
        let path = prepared_store(directory.path(), plant)?;
        Ok(Self {
            key: identity_of(&path)?,
            directory,
            sleeps: Arc::default(),
            composed: Cell::default(),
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
        self.composed.set(composed.generation);
        Ok((view, composed.generation))
    }

    /// A serving authority of the latest view's lease generation.
    fn authority(&self) -> ConsentAuthority {
        self.composed.get().map_or_else(unshared_authority, |held| {
            ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(held))
        })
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

fn unshared_authority() -> ConsentAuthority {
    ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
}

#[test]
fn each_call_is_one_guarded_operation_that_leaves_the_view_idle() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, _) = fixture.view()?;
    assert!(view.list_timelines()?.is_empty());
    view.create_timeline("alpha")?;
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
    assert!(fixture.slept().is_empty());
    assert_eq!(view.close().err(), Some(StoreRetainedV1));
    Ok(())
}

#[test]
fn a_consent_snapshot_holds_the_guard_from_begin_to_end() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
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
    view.close()?;
    Ok(())
}

#[test]
fn closing_with_an_open_span_retains_the_connection() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
    view.begin_consent_snapshot(&authority, &mut |_| {})?;
    assert_eq!(view.close().err(), Some(StoreRetainedV1));
    Ok(())
}

#[test]
fn a_snapshot_read_sees_the_store_and_a_busy_one_never_runs_the_read() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
    let mut seen = Vec::new();
    view.in_consent_snapshot(&authority, &mut |_| {}, &mut |store| {
        seen.push(store.list_timelines().map(|rows| rows.len()).ok());
    })?;
    assert_eq!(seen, [Some(0)]);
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
    let authority = fixture.authority();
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
fn the_journal_timelines_are_listed_on_the_callers_schedule() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("leased composition carries a generation")?;
    let mut slept = Vec::new();
    let refused = fixture.while_busy(|| {
        view.consent_revocation_journal_timelines(generation, &mut |wait| slept.push(wait))
    })?;
    assert_eq!(refused, Err(Refusal::RetryBoundExhausted));
    assert_eq!(slept, backoff());
    assert_eq!(
        view.consent_revocation_journal_timelines(generation, &mut |_| {}),
        Ok(Vec::new())
    );
    view.close()?;
    Ok(())
}

#[test]
fn the_timeline_a_journal_row_names_is_listed() -> TestResult {
    let fixture = Fixture::with_pending_row()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("leased composition carries a generation")?;
    let listed = view.consent_revocation_journal_timelines(generation, &mut |_| {})?;
    assert_eq!(listed, vec![planted_timeline()]);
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
    let authority = fixture.authority();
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

#[test]
fn a_protected_effect_interval_keeps_one_hold_from_begin_to_finish() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let interval = view.begin_protected_effect_interval()?;
    assert_eq!(interval, ErasureProtectedEffectIntervalV1::Owned);
    let nested = view.begin_protected_effect_interval()?;
    assert_eq!(nested, ErasureProtectedEffectIntervalV1::Unowned);
    view.finish_protected_effect_interval(nested, ErasureProtectedEffectDispositionV1::Rollback)?;
    view.finish_protected_effect_interval(interval, ErasureProtectedEffectDispositionV1::Rollback)?;
    view.close()?;
    Ok(())
}

#[test]
fn a_fork_replay_read_interval_keeps_one_hold_until_it_is_finished() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let limits = ForkReplayReadLimitsV1::new(1, 1, 1, 1, 1_000_000)?;
    let mut clock = ScriptedGuardMonotonicSourceV1::new([Duration::ZERO]);
    let start = clock.mark();
    let mut budget = ForkReplayReadBudgetV1::new(limits, start, &mut clock)?;
    let interval = view.begin_fork_replay_read_interval(&mut budget)?;
    assert_eq!(interval, ErasureProtectedEffectIntervalV1::Owned);
    view.finish_protected_effect_interval(interval, ErasureProtectedEffectDispositionV1::Rollback)?;
    view.close()?;
    Ok(())
}

#[test]
fn a_shared_call_with_arguments_and_a_quarantined_authority_are_delegated() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    assert!(matches!(
        view.get_timeline(TimelineId::new()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    let quarantined = fixture.authority();
    quarantined.quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        view.in_consent_snapshot(&quarantined, &mut |_| {}, &mut |_| {}),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert!(format!("{view:?}").contains("QualifiedHostStoreV1"));
    view.close()?;
    Ok(())
}

#[test]
fn ending_a_snapshot_that_was_never_begun_waits_on_the_views_own_sleeper() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
    let refused = fixture.while_busy(|| view.end_consent_snapshot(&authority))?;
    assert_eq!(refused, Err(ConsentAuthorityErrorV1::Busy));
    assert_eq!(fixture.slept(), backoff());
    view.close()?;
    Ok(())
}

#[test]
fn the_fence_ports_and_the_journal_writers_reach_the_store() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, generation) = fixture.view()?;
    let generation = generation.ok_or("leased composition carries a generation")?;
    let snapshot = view.complete_erasure_inventory_snapshot(ERASURE_MAX_INVENTORY_REQUESTS)?;
    let inventory = ErasureVerifiedEmptyInventoryQueryV1::new(snapshot)
        .verified_inventory(ERASURE_MAX_INVENTORY_REQUESTS)?;
    assert_eq!(
        view.reconcile_fence_rows_for_ready(&inventory),
        Ok(ErasureFenceReadyV1::Reconciled)
    );
    let frozen = TimelineId::new();
    view.plant_fence_row_for_test(frozen, 2)?;
    assert!(view.timeline_has_fence_rows(frozen)?);
    let malformed = TimelineId::new();
    view.plant_malformed_fence_row_for_test(malformed, 9)?;
    assert!(view.timeline_has_fence_rows(malformed).is_err());
    let request = ConsentRevocationRequestV1 {
        timeline: TimelineId::new(),
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        grant_seq: 1,
    };
    let absent = ConsentRevocationPublishedStateV1::Absent;
    assert!(view
        .begin_consent_revocation_intent(&request, generation, absent, &mut |_| {})
        .is_err());
    let sign = |_: &mut pos_core::KeyRegistryStateV1,
                _: &pos_core::TimelineEventEnvelopeV1,
                _: &CanonicalBytes| Err(CoreError::Storage("unused".to_owned()));
    let signing = ConsentRevocationSigningV1 {
        identity: KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1),
        material_digest: Hash::from_bytes([1; 32]),
        public_verification_key: PublicKey::from_bytes([2; 32]),
        sign: &sign,
    };
    let append = ConsentRevocationAppendRequestV1 {
        timeline: TimelineId::new(),
        draft: EventDraft::new(
            EntityId::new(),
            Kind::new("consent.revoked.v1"),
            CanonicalBytes::from_vec(Vec::new()),
        ),
        permit: fixture.authority().serving_append_permit()?,
        cleanup_scope: AppendDedupScope::from_keyed_hash([0; 32]),
        operation_id: ConsentRevocationOperationIdV1::fresh(),
    };
    assert!(view
        .append_consent_revocation(&append, &signing, generation, &mut |_| {})
        .is_err());
    view.close()?;
    Ok(())
}

#[test]
fn an_interval_refused_while_the_interlock_is_held_elsewhere_waits_and_refuses() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
    let begun = fixture.while_busy(|| view.begin_protected_effect_interval())?;
    assert_eq!(begun, Err(ErasureErrorV1::ReceiptCommitFailed));
    let finished = fixture.while_busy(|| {
        view.finish_protected_effect_interval(
            ErasureProtectedEffectIntervalV1::Unowned,
            ErasureProtectedEffectDispositionV1::Rollback,
        )
    })?;
    assert_eq!(finished, Err(ErasureErrorV1::ReceiptCommitFailed));
    let required = fixture.while_busy(|| view.require_consent_in_open_transaction(&authority))?;
    assert_eq!(required, Err(ConsentAuthorityErrorV1::Busy));
    assert_eq!(fixture.slept().len(), 3 * BACKOFF_MILLIS.len());
    view.close()?;
    Ok(())
}

#[test]
fn a_refused_interval_open_releases_its_hold() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let limits = ForkReplayReadLimitsV1::new(1, 1, 1, 1, 1_000_000)?;
    let mut clock = ScriptedGuardMonotonicSourceV1::new([
        Duration::ZERO,
        Duration::ZERO,
        Duration::from_secs(2),
    ]);
    let start = clock.mark();
    let mut budget = ForkReplayReadBudgetV1::new(limits, start, &mut clock)?;
    assert!(view.begin_fork_replay_read_interval(&mut budget).is_err());
    assert!(fixture.while_busy(|| ()).is_ok());
    view.close()?;
    Ok(())
}

#[test]
fn a_pending_journal_row_is_restamped_to_the_lease_generation() -> TestResult {
    let fixture = Fixture::with_pending_row()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("leased composition carries a generation")?;
    let restamped = view.restamp_pending_consent_revocation(generation, &mut |_| {})?;
    assert_eq!(restamped.map(|(_, _, fence)| fence), Some(2));
    view.close()?;
    Ok(())
}

fn held_elsewhere(fixture: &Fixture) -> bool {
    fixture.while_busy(|| ()).is_err()
}

fn interval_refusal() -> ErasureErrorV1 {
    ErasureErrorV1::refused(StoreRefusalV1::WrongSpan)
}

fn refused_while_snapshot_is_open(view: &QualifiedHostStoreV1) {
    assert_eq!(
        view.begin_protected_effect_interval(),
        Err(interval_refusal())
    );
    assert_eq!(
        view.finish_protected_effect_interval(
            ErasureProtectedEffectIntervalV1::Owned,
            ErasureProtectedEffectDispositionV1::Rollback,
        ),
        Err(interval_refusal())
    );
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::WrongSpan));
}

fn refused_while_interval_is_open(view: &QualifiedHostStoreV1, asking: &ConsentAuthority) {
    assert_eq!(
        view.begin_consent_snapshot(asking, &mut |_| {}),
        Err(ConsentAuthorityErrorV1::Busy)
    );
    assert_eq!(
        view.end_consent_snapshot(asking),
        Err(ConsentAuthorityErrorV1::Busy)
    );
    assert!(asking.require_serving().is_ok());
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::WrongSpan));
}

#[test]
fn a_nested_snapshot_is_refused_and_leaves_the_interval_span_intact() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let interval = view.begin_protected_effect_interval()?;
    assert_eq!(interval, ErasureProtectedEffectIntervalV1::Owned);
    assert!(held_elsewhere(&fixture));
    refused_while_interval_is_open(&view, &fixture.authority());
    assert!(held_elsewhere(&fixture));
    view.finish_protected_effect_interval(interval, ErasureProtectedEffectDispositionV1::Rollback)?;
    assert!(!held_elsewhere(&fixture));
    view.close()?;
    Ok(())
}

#[test]
fn a_nested_interval_call_is_refused_and_leaves_the_snapshot_span_intact() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let outer = fixture.authority();
    view.begin_consent_snapshot(&outer, &mut |_| {})?;
    refused_while_snapshot_is_open(&view);
    assert!(held_elsewhere(&fixture));
    view.end_consent_snapshot(&outer)?;
    assert!(!held_elsewhere(&fixture));
    view.close()?;
    Ok(())
}

#[test]
fn the_span_kind_follows_the_span_that_is_open() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let outer = fixture.authority();
    view.begin_consent_snapshot(&outer, &mut |_| {})?;
    view.end_consent_snapshot(&outer)?;
    let interval = view.begin_protected_effect_interval()?;
    refused_while_interval_is_open(&view, &fixture.authority());
    view.finish_protected_effect_interval(interval, ErasureProtectedEffectDispositionV1::Rollback)?;
    view.begin_consent_snapshot(&outer, &mut |_| {})?;
    refused_while_snapshot_is_open(&view);
    view.end_consent_snapshot(&outer)?;
    assert!(!held_elsewhere(&fixture));
    view.close()?;
    Ok(())
}

#[test]
fn a_snapshot_begun_under_an_interval_with_a_quarantined_authority_is_refused() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let interval = view.begin_protected_effect_interval()?;
    let quarantined = fixture.authority();
    quarantined.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        view.begin_consent_snapshot(&quarantined, &mut |_| {}),
        Err(ConsentAuthorityErrorV1::Busy)
    );
    assert!(held_elsewhere(&fixture));
    view.finish_protected_effect_interval(interval, ErasureProtectedEffectDispositionV1::Rollback)?;
    assert!(!held_elsewhere(&fixture));
    view.close()?;
    Ok(())
}

#[test]
fn ending_a_snapshot_for_a_quarantined_authority_releases_the_hold_anyway() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
    view.begin_consent_snapshot(&authority, &mut |_| {})?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        view.end_consent_snapshot(&authority),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert!(!held_elsewhere(&fixture));
    view.close().ok();
    Ok(())
}

#[test]
fn a_scheduled_refusal_keeps_refusing_every_later_call() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    view.refuse_from_call_for_test(2, StoreRefusalV1::Busy);
    assert!(view.list_timelines().is_ok());
    for _ in 0..3 {
        assert!(matches!(view.list_timelines(), Err(CoreError::StoreBusy)));
    }
    view.close()?;
    Ok(())
}

#[test]
fn a_later_success_clears_an_unreported_refusal() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let refused = fixture.while_busy(|| view.list_timelines())?;
    assert!(matches!(refused, Err(CoreError::StoreBusy)));
    assert!(view.list_timelines().is_ok());
    assert_eq!(view.take_store_refusal(), None);
    view.close()?;
    Ok(())
}

#[test]
fn a_panic_under_an_open_span_quarantines_and_retains_the_connection() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let authority = fixture.authority();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        view.in_consent_snapshot(&authority, &mut |_| {}, &mut |_| {
            std::panic::resume_unwind(Box::new("read panicked"))
        })
    }));
    assert!(unwound.is_err());
    assert!(!held_elsewhere(&fixture));
    assert_eq!(
        view.begin_consent_snapshot(&fixture.authority(), &mut |_| {}),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::Quarantined));
    assert_eq!(view.close().err(), Some(StoreRetainedV1));
    assert!(!held_elsewhere(&fixture));
    Ok(())
}

#[test]
fn a_same_kind_nested_snapshot_begin_leaves_the_span_open_until_its_end() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let outer = fixture.authority();
    view.begin_consent_snapshot(&outer, &mut |_| {})?;
    assert!(held_elsewhere(&fixture));
    assert_eq!(
        view.begin_consent_snapshot(&outer, &mut |_| {}),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert_eq!(view.take_store_refusal(), None);
    assert_eq!(
        outer.require_serving(),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert!(held_elsewhere(&fixture));
    assert_eq!(
        view.end_consent_snapshot(&outer),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert!(!held_elsewhere(&fixture));
    view.close()?;
    Ok(())
}

#[test]
fn a_snapshot_read_under_an_interval_is_refused_without_running() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let asking = fixture.authority();
    let interval = view.begin_protected_effect_interval()?;
    let mut ran = false;
    assert_eq!(
        view.in_consent_snapshot(&asking, &mut |_| {}, &mut |_| ran = true),
        Err(ConsentAuthorityErrorV1::Busy)
    );
    assert!(!ran);
    assert!(asking.require_serving().is_ok());
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::WrongSpan));
    assert!(held_elsewhere(&fixture));
    view.finish_protected_effect_interval(interval, ErasureProtectedEffectDispositionV1::Rollback)?;
    assert!(!held_elsewhere(&fixture));
    view.close()?;
    Ok(())
}

fn pinned<T: RefusedV1 + std::fmt::Debug>(kind: StoreRefusalV1, expected: &T) -> (String, String) {
    (format!("{:?}", T::refused(kind)), format!("{expected:?}"))
}

fn both<T: RefusedV1 + std::fmt::Debug>(busy: &T, quarantined: &T) -> Vec<(String, String)> {
    vec![
        pinned::<T>(StoreRefusalV1::Busy, busy),
        pinned::<T>(StoreRefusalV1::WrongSpan, busy),
        pinned::<T>(StoreRefusalV1::Quarantined, quarantined),
    ]
}

fn pinned_mappings() -> Vec<(String, String)> {
    use crate::{
        ClassifiedCounterfactualErrorV1 as Classified,
        ForkAdmissionAuthorityErrorV1 as AdmissionAuthority,
        ForkDeliveryJournalErrorV1 as Delivery, ForkEventAuthorityErrorV1 as EventAuthority,
        ForkReplayAuthorityReadErrorV1 as ReplayRead,
        ForkReplayLineageReadErrorV1 as ReplayLineage,
    };
    use pos_core::{
        AdapterRecordingStoreErrorV1 as Adapter,
        ArtifactRegistrationPersistenceErrorV1 as Artifact,
        AuthorityPersistenceErrorV1 as Authority, CounterfactualStoreErrorV1 as Counterfactual,
        ForkAdmissionErrorV1 as Admission, GatewayModeBindingErrorV1 as Mode,
        GatewayRevisionErrorV1 as Revision,
    };
    let classified = Classified::Store(Counterfactual::StorageFailure);
    [
        both(
            &ErasureErrorV1::ReceiptCommitFailed,
            &ErasureErrorV1::ReceiptCommitFailed,
        ),
        both(
            &Delivery::StorageIndeterminate,
            &Delivery::StorageIndeterminate,
        ),
        both(
            &EventAuthority::StorageIndeterminate,
            &EventAuthority::StorageIndeterminate,
        ),
        both(
            &AdmissionAuthority::StorageIndeterminate,
            &AdmissionAuthority::StorageIndeterminate,
        ),
        both(
            &Admission::StorageIndeterminate,
            &Admission::StorageIndeterminate,
        ),
        both(&Mode::Unavailable, &Mode::Unavailable),
        both(&Revision::Unavailable, &Revision::Unavailable),
        both(&Authority::Unavailable, &Authority::Unavailable),
        both(&Adapter::StorageFailure, &Adapter::StorageFailure),
        both(&Artifact::StorageFailure, &Artifact::StorageFailure),
        both(
            &Counterfactual::StorageFailure,
            &Counterfactual::StorageFailure,
        ),
        both(&classified, &classified),
        both(&ErasureFenceNotReadyV1, &ErasureFenceNotReadyV1),
        both(
            &ReplayLineage::Read(ReplayRead::Unavailable),
            &ReplayLineage::Read(ReplayRead::StorageUnavailable),
        ),
        both(&ReplayRead::Unavailable, &ReplayRead::StorageUnavailable),
        both(
            &PluginTrustPolicyRegistryErrorV1::StorageBusy,
            &PluginTrustPolicyRegistryErrorV1::StorePoisoned,
        ),
        both(
            &Refusal::RetryBoundExhausted,
            &Refusal::Authority(
                super::super::consent_revocation_types::ConsentAuthorityErrorV1::Quarantined,
            ),
        ),
        both(
            &CoreError::StoreBusy,
            &CoreError::ConsentAuthority(ConsentAuthorityErrorV1::Quarantined),
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[test]
fn every_port_error_type_maps_each_refusal_kind_as_pinned() {
    for (mapped, pinned) in pinned_mappings() {
        assert_eq!(mapped, pinned);
    }
}

fn with_store<T>(
    view: &QualifiedHostStoreV1,
    operation: impl FnOnce(&mut SqliteStore) -> T,
) -> TestResult<T> {
    let mut state = view.state.lock().map_err(|_| "view lock")?;
    let held = state.store.begin_span().map_err(|e| format!("{e:?}"))?;
    let value = state
        .store
        .in_span(&held, operation)
        .map_err(|e| format!("{e:?}"));
    let ended = state.store.end_span(held).map_err(|e| format!("{e:?}"));
    drop(state);
    ended?;
    Ok(value?)
}

fn set_inventory_baseline(
    view: &QualifiedHostStoreV1,
    bound: bool,
    baseline: Option<i64>,
) -> TestResult {
    with_store(view, |store| {
        store.erasure_gate_bound = bound;
        store.erasure_inventory_data_version = match baseline {
            Some(version) => version,
            None => crate::sqlite::sqlite_data_version(&store.conn).unwrap_or(-1),
        };
    })
}

fn refuse_counter_reads(view: &QualifiedHostStoreV1, refuse: bool) -> TestResult {
    with_store(view, |store| {
        store.conn.authorizer(
            refuse.then_some(
                |context: rusqlite::hooks::AuthContext<'_>| match context.action {
                    rusqlite::hooks::AuthAction::Pragma {
                        pragma_name: "data_version",
                        ..
                    } => rusqlite::hooks::Authorization::Deny,
                    _ => rusqlite::hooks::Authorization::Allow,
                },
            ),
        )
    })??;
    Ok(())
}

#[test]
fn a_store_without_an_installed_baseline_never_reports_it_moved() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    set_inventory_baseline(&view, false, Some(-1))?;
    assert_eq!(view.inventory_baseline_moved(), Ok(false));
    view.close()?;
    Ok(())
}

#[test]
fn the_baseline_question_compares_the_change_counter_with_the_saved_one() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    set_inventory_baseline(&view, true, None)?;
    assert_eq!(view.inventory_baseline_moved(), Ok(false));
    set_inventory_baseline(&view, true, Some(-1))?;
    assert_eq!(view.inventory_baseline_moved(), Ok(true));
    assert_eq!(view.take_store_refusal(), None);
    assert!(fixture.slept().is_empty());
    view.close()?;
    Ok(())
}

#[test]
fn the_baseline_question_is_refused_as_busy_after_the_backoff_schedule() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let refused = fixture.while_busy(|| view.inventory_baseline_moved())?;
    assert_eq!(refused, Err(StoreRefusalV1::Busy));
    assert_eq!(view.take_store_refusal(), Some(StoreRefusalV1::Busy));
    assert_eq!(fixture.slept(), backoff());
    assert_eq!(view.inventory_baseline_moved(), Ok(false));
    view.close()?;
    Ok(())
}

#[test]
fn the_baseline_question_of_a_quarantined_view_is_quarantined() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    fixture.replace_wal()?;
    assert_eq!(
        view.inventory_baseline_moved(),
        Err(StoreRefusalV1::Quarantined)
    );
    Ok(())
}

#[test]
fn the_baseline_question_refuses_a_counter_it_cannot_read() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    set_inventory_baseline(&view, true, Some(-1))?;
    refuse_counter_reads(&view, true)?;
    assert_eq!(
        view.inventory_baseline_moved(),
        Err(StoreRefusalV1::Quarantined)
    );
    refuse_counter_reads(&view, false)?;
    assert_eq!(view.inventory_baseline_moved(), Ok(true));
    view.close()?;
    Ok(())
}

#[test]
fn an_owner_store_refuses_an_unshared_authority_everywhere() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, _) = fixture.view()?;
    let unshared = unshared_authority();
    let permit = unshared.serving_append_permit()?;
    let refused = view
        .bind_consent_authority(permit)
        .err()
        .ok_or("an unshared permit was bound")?;
    assert!(refused.to_string().contains("only a leased consent permit"));
    assert!(view
        .append_unshared_consent_revocation(
            TimelineId::new(),
            &[EventDraft::new(
                EntityId::new(),
                Kind::new("consent.revoked.v1"),
                CanonicalBytes::from_vec(Vec::new()),
            )],
            permit,
            AppendDedupScope::from_keyed_hash([0; 32]),
        )
        .is_err());
    // Nothing is bound, and the snapshot still refuses and quarantines.
    assert!(view
        .in_consent_snapshot(&unshared, &mut |_| {}, &mut |_| {})
        .is_err());
    assert!(matches!(
        unshared.state(),
        ConsentAuthorityStateV1::Quarantined(_)
    ));
    let leased = fixture.authority();
    view.bind_consent_authority(leased.serving_append_permit()?)?;
    view.close()?;
    Ok(())
}

#[test]
fn an_unshared_authority_opens_no_snapshot_on_an_owner_store() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let unshared = unshared_authority();
    assert_eq!(
        view.begin_consent_snapshot(&unshared, &mut |_| {}),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    view.close()?;
    Ok(())
}

#[test]
fn an_unshared_authority_does_not_end_a_leased_snapshot() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let leased = fixture.authority();
    view.begin_consent_snapshot(&leased, &mut |_| {})?;
    let unshared = unshared_authority();
    assert_eq!(
        view.end_consent_snapshot(&unshared),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert!(unshared.require_serving().is_err());
    // The leased snapshot is still open, and a quarantined holder can close it.
    view.require_consent_in_open_transaction(&leased)?;
    leased.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        view.end_consent_snapshot(&leased),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    view.close()?;
    Ok(())
}
