#![cfg(any(test, feature = "test-support"))]
//! The host's store ports over the qualified owner-store connection.
//!
//! Each port call is one guarded operation: admission, the interlock through
//! the retained directory, the witness and canonical-directory recheck and a
//! fresh native proof, then the store method, which begins its own
//! transaction, then release. A call that cannot take the hold is refused
//! before its operation began.
//!
//! A consent snapshot or a protected-effect interval spans several calls, so
//! its begin call keeps one admission and one interlock until its end call.
//! A span that is abandoned, or still open when the store is closed,
//! quarantines the context. No reference to the connection leaves a call.

use std::convert::Infallible;
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use pos_core::{
    ConsentAuthority, ConsentAuthorityErrorV1, ConsentLeaseGenerationV1, ConsentQuarantineCauseV1,
    CoreError, ErasureVerifiedInventoryV1, EventStore, TimelineId,
};

use super::consent_authority_fence::{
    begin_consent_snapshot, end_consent_snapshot, read_in_consent_snapshot,
    require_consent_in_open_transaction, ConsentSnapshotErrorV1,
};
use super::consent_revocation_signing::ConsentRevocationSigningV1;
use super::consent_revocation_types::{
    ConsentRevocationAppendV1, ConsentRevocationIntentV1,
    ConsentRevocationJournalErrorV1 as Refusal, ConsentRevocationPublishedStateV1,
    ConsentRevocationRequestV1,
};
use super::consent_revocation_writers::{
    ConsentRevocationAppendRequestV1, RestampedPendingV1, BACKOFF_MILLIS,
};
use super::erasure_fence_ready::{ErasureFenceNotReadyV1, ErasureFenceReadyV1};
use super::owner_store_binding::{OwnerStoreSpanV1, QualifiedSqliteStoreV1};
use super::SqliteStore;
use crate::factual_segment_plan::SegmentRolloverV1;
use crate::owner_store_binding::OwnerStoreBindingErrorV1;
#[cfg(target_os = "linux")]
use crate::plugin_trust_registry::PluginTrustPolicyRegistryErrorV1;
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;

mod delegations;
mod inventory_baseline;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Why a call was refused before its operation began.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreRefusalV1 {
    /// Admission or the interlock was held by another participant.
    Busy,
    /// The context is quarantined or was quarantined by this call.
    Quarantined,
    /// The call belongs to another span kind than the span that is open: it
    /// was refused before it ran, nothing was written and the span is intact.
    WrongSpan,
}

/// The connection was not closed: it stays retained until process exit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("qualified host store retained")]
pub struct StoreRetainedV1;

/// What a port error type says for a call refused before its operation began.
trait RefusedV1 {
    fn refused(kind: StoreRefusalV1) -> Self;
}

/// The host store ports over one qualified connection.
///
/// The host is single-threaded: a call from another thread joins the span an
/// earlier call left open. The view lock is held while a call sleeps or runs
/// a caller's closure, so re-entering the view from either deadlocks. The
/// fresh native proof is taken once, when a span begins; ending a span only
/// rechecks the retained witnesses.
pub struct QualifiedHostStoreV1 {
    state: Mutex<ViewStateV1>,
    sleep: Box<dyn Fn(Duration) + Send + Sync>,
}

/// What opened the span that is held across calls, so that only the matching
/// end call releases it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SpanKindV1 {
    Interval,
    Snapshot,
}

struct ViewStateV1 {
    store: QualifiedSqliteStoreV1,
    span: Option<OwnerStoreSpanV1>,
    span_kind: SpanKindV1,
    refusal: Option<StoreRefusalV1>,
    schedule: RefusalScheduleV1,
}

/// Refuses every guard acquisition from the configured one on, for tests that
/// must reach a call inside a longer host command.
#[derive(Default)]
struct RefusalScheduleV1 {
    from_call: Option<(u32, StoreRefusalV1)>,
    calls: u32,
}

impl RefusalScheduleV1 {
    fn next(&mut self) -> Option<StoreRefusalV1> {
        self.calls = self.calls.saturating_add(1);
        self.from_call
            .filter(|(from, _)| self.calls >= *from)
            .map(|(_, kind)| kind)
    }
}

impl fmt::Debug for QualifiedHostStoreV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QualifiedHostStoreV1")
            .finish_non_exhaustive()
    }
}

const fn refusal_of(error: OwnerStoreBindingErrorV1) -> StoreRefusalV1 {
    match error {
        OwnerStoreBindingErrorV1::Unavailable
        | OwnerStoreBindingErrorV1::Admission(SubjectFieldOwnerReadErrorV1::OperationActive) => {
            StoreRefusalV1::Busy
        }
        _ => StoreRefusalV1::Quarantined,
    }
}

impl ViewStateV1 {
    /// Take the hold of one call, retrying a busy hold on the backoff
    /// schedule. The span guard of the call is not held while sleeping.
    fn acquire(
        &mut self,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<OwnerStoreSpanV1, StoreRefusalV1> {
        if let Some(kind) = self.schedule.next() {
            return Err(kind);
        }
        let mut outcome = self.store.begin_span().map_err(refusal_of);
        for millis in BACKOFF_MILLIS {
            if outcome.as_ref().err() != Some(&StoreRefusalV1::Busy) {
                break;
            }
            sleep(Duration::from_millis(millis));
            outcome = self.store.begin_span().map_err(refusal_of);
        }
        outcome
    }

    fn release<T>(&self, held: OwnerStoreSpanV1, value: T) -> Result<T, StoreRefusalV1> {
        self.store
            .end_span(held)
            .map(|()| value)
            .map_err(|_| StoreRefusalV1::Quarantined)
    }

    /// Run `operation` under the open span, or under a hold taken for this
    /// call alone.
    fn run<T>(
        &mut self,
        sleep: &mut dyn FnMut(Duration),
        operation: impl FnOnce(&mut SqliteStore, &mut dyn FnMut(Duration)) -> T,
    ) -> Result<T, StoreRefusalV1> {
        if let Some(open) = &self.span {
            return self
                .store
                .in_span(open, |inner| operation(inner, sleep))
                .map_err(refusal_of);
        }
        let held = self.acquire(sleep)?;
        self.store
            .in_span(&held, |inner| operation(inner, sleep))
            .map_err(refusal_of)
            .and_then(|value| self.release(held, value))
    }

    /// Like [`Self::run`], but a span opened by another kind refuses the call
    /// as `WrongSpan` before it runs: nothing is written and the span stays
    /// intact.
    fn run_as<T>(
        &mut self,
        kind: SpanKindV1,
        sleep: &mut dyn FnMut(Duration),
        operation: impl FnOnce(&mut SqliteStore, &mut dyn FnMut(Duration)) -> T,
    ) -> Result<T, StoreRefusalV1> {
        if self.span.is_some() && self.span_kind != kind {
            return Err(StoreRefusalV1::WrongSpan);
        }
        self.run(sleep, operation)
    }

    /// Like [`Self::run`], and keep the hold open as the span when `keeps`
    /// says the operation began a transaction that a later call ends.
    fn run_opening<T>(
        &mut self,
        kind: SpanKindV1,
        sleep: &mut dyn FnMut(Duration),
        operation: impl FnOnce(&mut SqliteStore, &mut dyn FnMut(Duration)) -> T,
        keeps: impl FnOnce(&T) -> bool,
    ) -> Result<T, StoreRefusalV1> {
        if self.span.is_some() {
            return self.run_as(kind, sleep, operation);
        }
        let held = self.acquire(sleep)?;
        self.store
            .in_span(&held, |inner| operation(inner, sleep))
            .map_err(refusal_of)
            .and_then(|value| {
                if keeps(&value) {
                    self.span = Some(held);
                    self.span_kind = kind;
                    Ok(value)
                } else {
                    self.release(held, value)
                }
            })
    }

    /// Like [`Self::run`], and release the open span afterwards when `ends`.
    /// A span opened by another kind refuses the call as `WrongSpan` before it
    /// runs: nothing is written and the open span stays intact.
    fn run_closing<T>(
        &mut self,
        kind: SpanKindV1,
        sleep: &mut dyn FnMut(Duration),
        operation: impl FnOnce(&mut SqliteStore, &mut dyn FnMut(Duration)) -> T,
        ends: bool,
    ) -> Result<T, StoreRefusalV1> {
        let value = self.run_as(kind, sleep, operation)?;
        match self.span.take_if(|_| ends) {
            Some(open) => self.release(open, value),
            None => Ok(value),
        }
    }

    fn close(self) -> Result<(), StoreRetainedV1> {
        let Self { store, span, .. } = self;
        if span.is_some() {
            // The span holds the admission and the interlock the store's own
            // drop quarantines under, so it goes first.
            drop(span);
            drop(store);
            return Err(StoreRetainedV1);
        }
        store.close().map_err(|_| StoreRetainedV1)
    }
}

impl QualifiedHostStoreV1 {
    /// Own the qualified connection. `sleep` waits between attempts to take
    /// the hold of a call that has no sleeper of its own.
    #[must_use]
    pub fn new(
        store: QualifiedSqliteStoreV1,
        sleep: impl Fn(Duration) + Send + Sync + 'static,
    ) -> Self {
        Self {
            state: Mutex::new(ViewStateV1 {
                store,
                span: None,
                span_kind: SpanKindV1::Interval,
                refusal: None,
                schedule: RefusalScheduleV1::default(),
            }),
            sleep: Box::new(sleep),
        }
    }

    /// Open later admissions with `rollover` for factual dependency segments.
    #[must_use]
    pub fn with_segment_rollover(mut self, rollover: SegmentRolloverV1) -> Self {
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.store.set_segment_rollover(rollover);
        self
    }

    /// The chosen segment rollover, for a test of the host's choice.
    #[doc(hidden)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub fn segment_rollover_for_test(&self) -> SegmentRolloverV1 {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.store.segment_rollover_for_test()
    }

    /// Refuse every guard acquisition from the `from_call`th one on with
    /// `kind`, for tests that must reach a call inside a longer command.
    #[doc(hidden)]
    pub fn refuse_from_call_for_test(&self, from_call: u32, kind: StoreRefusalV1) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.schedule.from_call = Some((from_call, kind));
    }

    /// The refusal of the last call, if that call was refused before its
    /// operation began. A poisoned lock reports `Quarantined`.
    #[must_use]
    pub fn take_store_refusal(&self) -> Option<StoreRefusalV1> {
        self.state
            .lock()
            .map_or(Some(StoreRefusalV1::Quarantined), |mut state| {
                state.refusal.take()
            })
    }

    /// Close the connection under one managed close, after a clean drain.
    ///
    /// # Errors
    /// Returns [`StoreRetainedV1`] when a span is still open, the lock was
    /// poisoned, or the managed close was refused or quarantined; the
    /// connection then stays retained until process exit.
    pub fn close(self) -> Result<(), StoreRetainedV1> {
        self.state
            .into_inner()
            .map_err(|_| StoreRetainedV1)
            .and_then(ViewStateV1::close)
    }

    fn locked<T>(
        &self,
        step: impl FnOnce(&mut ViewStateV1) -> Result<T, StoreRefusalV1>,
    ) -> Result<T, StoreRefusalV1> {
        self.state
            .lock()
            .map_err(|_| StoreRefusalV1::Quarantined)
            .and_then(|mut state| {
                let outcome = step(&mut state);
                state.refusal = outcome.as_ref().err().copied();
                outcome
            })
    }

    fn call_with<T, E: RefusedV1>(
        &self,
        sleep: &mut dyn FnMut(Duration),
        operation: impl FnOnce(&mut SqliteStore, &mut dyn FnMut(Duration)) -> Result<T, E>,
    ) -> Result<T, E> {
        self.locked(|state| state.run(sleep, operation))
            .unwrap_or_else(|kind| Err(E::refused(kind)))
    }

    fn call<T, E: RefusedV1>(
        &self,
        operation: impl FnOnce(&mut SqliteStore) -> Result<T, E>,
    ) -> Result<T, E> {
        self.call_with(&mut |wait| (self.sleep)(wait), |store, _| operation(store))
    }

    fn opening<T, E: RefusedV1>(
        &self,
        kind: SpanKindV1,
        operation: impl FnOnce(&mut SqliteStore) -> Result<T, E>,
        keeps: impl FnOnce(&Result<T, E>) -> bool,
    ) -> Result<T, E> {
        self.locked(|state| {
            state.run_opening(
                kind,
                &mut |wait| (self.sleep)(wait),
                |store, _| operation(store),
                keeps,
            )
        })
        .unwrap_or_else(|kind| Err(E::refused(kind)))
    }

    fn closing<T, E: RefusedV1>(
        &self,
        kind: SpanKindV1,
        operation: impl FnOnce(&mut SqliteStore) -> Result<T, E>,
        ends: bool,
    ) -> Result<T, E> {
        self.locked(|state| {
            state.run_closing(
                kind,
                &mut |wait| (self.sleep)(wait),
                |store, _| operation(store),
                ends,
            )
        })
        .unwrap_or_else(|kind| Err(E::refused(kind)))
    }
}

fn authority_refusal(
    authority: &ConsentAuthority,
    kind: StoreRefusalV1,
) -> ConsentAuthorityErrorV1 {
    match kind {
        StoreRefusalV1::Busy | StoreRefusalV1::WrongSpan => ConsentAuthorityErrorV1::Busy,
        StoreRefusalV1::Quarantined => {
            authority.quarantine(ConsentQuarantineCauseV1::Unknown);
            ConsentAuthorityErrorV1::Quarantined
        }
    }
}

impl QualifiedHostStoreV1 {
    /// Run `read` once in the authority's fenced consent snapshot, or refuse
    /// without running it. An open protected-effect interval refuses the call
    /// as `Busy`.
    ///
    /// # Errors
    /// Returns the refusals of the fenced snapshot, and `Busy` or
    /// `Quarantined` for a call refused before it began.
    pub fn in_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
        read: &mut dyn FnMut(&dyn EventStore),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        self.locked(|state| {
            state.run_as(SpanKindV1::Snapshot, sleep, |store, sleep| {
                let store: &SqliteStore = store;
                read_in_consent_snapshot(store, authority, sleep, |_| {
                    read(store);
                    Ok::<(), Infallible>(())
                })
                .map_err(|refused| match refused {
                    ConsentSnapshotErrorV1::Authority(refusal) => refusal,
                    ConsentSnapshotErrorV1::Read(never) => match never {},
                })
            })
        })
        .map_err(|kind| authority_refusal(authority, kind))
        .and_then(|outcome| outcome)
    }

    /// Open the fenced consent snapshot and keep it open, with the hold that
    /// protects it, until [`Self::end_consent_snapshot`].
    ///
    /// # Errors
    /// Returns the refusals of the fenced snapshot, and `Busy` or
    /// `Quarantined` for a call refused before it began.
    pub fn begin_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        self.locked(|state| {
            state.run_opening(
                SpanKindV1::Snapshot,
                sleep,
                |store, sleep| begin_consent_snapshot(store, authority, sleep),
                Result::is_ok,
            )
        })
        .map_err(|kind| authority_refusal(authority, kind))
        .and_then(|outcome| outcome)
    }

    /// Close the snapshot opened by [`Self::begin_consent_snapshot`] and
    /// release its hold.
    ///
    /// # Errors
    /// Returns `Quarantined` when the authority was quarantined during the
    /// read, and `Busy` or `Quarantined` for a call refused before it began.
    pub fn end_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        self.locked(|state| {
            state.run_closing(
                SpanKindV1::Snapshot,
                &mut |wait| (self.sleep)(wait),
                |store, _| end_consent_snapshot(store, authority),
                true,
            )
        })
        .map_err(|kind| authority_refusal(authority, kind))
        .and_then(|outcome| outcome)
    }

    /// Fence the authority on the transaction that is already open.
    ///
    /// # Errors
    /// Returns the refusals of the fenced snapshot, and `Busy` or
    /// `Quarantined` for a call refused before it began.
    pub fn require_consent_in_open_transaction(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        self.locked(|state| {
            state.run(&mut |wait| (self.sleep)(wait), |store, _| {
                require_consent_in_open_transaction(store, authority)
            })
        })
        .map_err(|kind| authority_refusal(authority, kind))
        .and_then(|outcome| outcome)
    }

    /// Repair the fence rows to match the verified inventory.
    ///
    /// # Errors
    /// Returns `ErasureFenceNotReadyV1` when the rows cannot be reconciled or
    /// the call was refused before it began.
    pub fn reconcile_fence_rows_for_ready(
        &self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1> {
        self.call(|store| store.reconcile_erasure_fence_rows_for_ready(inventory))
    }

    /// Whether the exact Timeline has a verified fence row.
    ///
    /// # Errors
    /// Returns the store's error, and `StoreBusy` for a call refused before it began.
    pub fn timeline_has_fence_rows(&self, timeline: TimelineId) -> Result<bool, CoreError> {
        self.call(|store| store.timeline_has_erasure_fence_rows(timeline))
    }

    /// Plant one valid fence row of the exact Timeline for a test.
    ///
    /// # Errors
    /// Returns the store's error, and `StoreBusy` for a call refused before it began.
    pub fn plant_fence_row_for_test(
        &self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), CoreError> {
        self.call(|store| store.plant_erasure_fence_row_for_test(timeline, lifecycle_code))
    }

    /// Plant one malformed fence row of the exact Timeline for a test.
    ///
    /// # Errors
    /// Returns the store's error, and `StoreBusy` for a call refused before it began.
    pub fn plant_malformed_fence_row_for_test(
        &self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), CoreError> {
        self.call(|store| {
            store.plant_malformed_erasure_fence_row_for_test(timeline, lifecycle_code)
        })
    }

    /// Record the intent to revoke consent.
    ///
    /// # Errors
    /// Returns the journal's refusals; a call that could not take its hold on
    /// the backoff schedule is `RetryBoundExhausted`.
    pub fn begin_consent_revocation_intent(
        &self,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
        published: ConsentRevocationPublishedStateV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        self.call_with(sleep, |store, sleep| {
            store.begin_consent_revocation_intent(request, generation, published, sleep)
        })
    }

    /// Append the revocation Event for a journal row.
    ///
    /// # Errors
    /// As [`Self::begin_consent_revocation_intent`].
    pub fn append_consent_revocation(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationAppendV1, Refusal> {
        self.call_with(sleep, |store, sleep| {
            store.append_consent_revocation(request, signing, generation, sleep)
        })
    }

    /// Re-stamp the `Pending` row to `generation` and return it.
    ///
    /// # Errors
    /// As [`Self::begin_consent_revocation_intent`].
    pub fn restamp_pending_consent_revocation(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Option<RestampedPendingV1>, Refusal> {
        self.call_with(sleep, |store, sleep| {
            store.restamp_pending_consent_revocation(generation, sleep)
        })
    }

    /// Verify every `Committed` row and reject extra rows.
    ///
    /// # Errors
    /// As [`Self::begin_consent_revocation_intent`].
    pub fn verify_consent_revocation_journal(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), Refusal> {
        self.call_with(sleep, |store, sleep| {
            store.verify_consent_revocation_journal(generation, sleep)
        })
    }

    /// The Timelines the journal rows name, except frozen ones, each once.
    ///
    /// # Errors
    /// As [`Self::begin_consent_revocation_intent`].
    pub fn consent_revocation_journal_timelines(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Vec<TimelineId>, Refusal> {
        self.call_with(sleep, |store, sleep| {
            store.consent_revocation_journal_timelines(generation, sleep)
        })
    }
}

/// The value a port error type takes when both refusal kinds read the same.
macro_rules! refused_alike {
    ($($ty:ty => $value:expr_2021;)*) => {$(
        impl RefusedV1 for $ty {
            fn refused(_: StoreRefusalV1) -> Self {
                $value
            }
        }
    )*};
}

/// The value a port error type takes for each refusal kind.
macro_rules! refused_by_kind {
    ($($ty:ty => $busy:expr_2021, $quarantined:expr_2021;)*) => {$(
        impl RefusedV1 for $ty {
            fn refused(kind: StoreRefusalV1) -> Self {
                match kind {
                    StoreRefusalV1::Busy | StoreRefusalV1::WrongSpan => $busy,
                    StoreRefusalV1::Quarantined => $quarantined,
                }
            }
        }
    )*};
}

refused_alike! {
    pos_core::ErasureErrorV1 => pos_core::ErasureErrorV1::ReceiptCommitFailed;
    crate::ForkDeliveryJournalErrorV1 => crate::ForkDeliveryJournalErrorV1::StorageIndeterminate;
    crate::ForkEventAuthorityErrorV1 => crate::ForkEventAuthorityErrorV1::StorageIndeterminate;
    crate::ForkAdmissionAuthorityErrorV1 => crate::ForkAdmissionAuthorityErrorV1::StorageIndeterminate;
    pos_core::ForkAdmissionErrorV1 => pos_core::ForkAdmissionErrorV1::StorageIndeterminate;
    pos_core::GatewayModeBindingErrorV1 => pos_core::GatewayModeBindingErrorV1::Unavailable;
    pos_core::GatewayRevisionErrorV1 => pos_core::GatewayRevisionErrorV1::Unavailable;
    pos_core::ExportSealErrorV1 => pos_core::ExportSealErrorV1::Unavailable;
    pos_core::ResidentKeyStoreErrorV1 => pos_core::ResidentKeyStoreErrorV1::Unavailable;
    pos_core::AuthorityPersistenceErrorV1 => pos_core::AuthorityPersistenceErrorV1::Unavailable;
    pos_core::AdapterRecordingStoreErrorV1 => pos_core::AdapterRecordingStoreErrorV1::StorageFailure;
    pos_core::ArtifactRegistrationPersistenceErrorV1 => pos_core::ArtifactRegistrationPersistenceErrorV1::StorageFailure;
    pos_core::CounterfactualStoreErrorV1 => pos_core::CounterfactualStoreErrorV1::StorageFailure;
    crate::ClassifiedCounterfactualErrorV1 => crate::ClassifiedCounterfactualErrorV1::Store(pos_core::CounterfactualStoreErrorV1::StorageFailure);
    ErasureFenceNotReadyV1 => ErasureFenceNotReadyV1;
}

refused_by_kind! {
    CoreError => CoreError::StoreBusy, CoreError::ConsentAuthority(ConsentAuthorityErrorV1::Quarantined);
    Refusal => Refusal::RetryBoundExhausted, Refusal::Authority(super::consent_revocation_types::ConsentAuthorityErrorV1::Quarantined);
    PluginTrustPolicyRegistryErrorV1 => PluginTrustPolicyRegistryErrorV1::StorageBusy, PluginTrustPolicyRegistryErrorV1::StorePoisoned;
    crate::ForkReplayLineageReadErrorV1 => crate::ForkReplayLineageReadErrorV1::Read(crate::ForkReplayAuthorityReadErrorV1::Unavailable), crate::ForkReplayLineageReadErrorV1::Read(crate::ForkReplayAuthorityReadErrorV1::StorageUnavailable);
    crate::ForkReplayAuthorityReadErrorV1 => crate::ForkReplayAuthorityReadErrorV1::Unavailable, crate::ForkReplayAuthorityReadErrorV1::StorageUnavailable;
}
