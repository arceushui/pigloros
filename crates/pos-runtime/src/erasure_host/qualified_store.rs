//! The host over the qualified owner-store view, and the managed close.

use super::{ErasureExecutionHostV1, ErasureHostErrorV1, ErasureReadSenderV1};
#[cfg(any(test, feature = "test-support"))]
use pos_store::factual_segment_plan::SegmentRolloverV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use super::{
    consent_revocation::{ConsentRevocationJournalPortV1, ConsentRevocationJournalStoreV1},
    consent_snapshot::ConsentSnapshotPortV1,
    fence_ready::ErasureFenceReadyPortV1,
    ErasureCoordinatorCompositionV1,
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use pos_core::{
    store::EventStore, ConsentAuthority, ConsentAuthorityErrorV1, ConsentLeaseGenerationV1,
    CoreError, ErasureRecoveryLimitsV1, ErasureVerifiedInventoryV1, TimelineId,
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use pos_store::sqlite::{
    consent_revocation_signing::ConsentRevocationSigningV1,
    consent_revocation_types::{
        ConsentRevocationAppendV1, ConsentRevocationIntentV1,
        ConsentRevocationJournalErrorV1 as Refusal, ConsentRevocationPublishedStateV1,
        ConsentRevocationRequestV1,
    },
    consent_revocation_writers::{ConsentRevocationAppendRequestV1, RestampedPendingV1},
    erasure_fence_ready::{ErasureFenceNotReadyV1, ErasureFenceReadyV1},
    qualified_host_store::{QualifiedHostStoreV1, StoreRefusalV1, StoreRetainedV1},
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use std::time::Duration;

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Why the store behind a host could not be closed; the connection stays
/// retained until the process exits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErasureHostCloseErrorV1 {
    /// The managed close was refused, or the store was quarantined or still
    /// held a span.
    Retained,
}

/// What the host asks of a store that can refuse a call before it began.
pub(super) trait QualifiedStorePortV1 {
    /// Whether another participant committed since the host's inventory was
    /// installed. A store with no other participant answers `false`. A call
    /// refused as busy is `RecoveryUnavailable`; any other refusal is an
    /// untrusted store.
    fn inventory_baseline_moved(&self) -> Result<bool, ErasureHostErrorV1>;

    /// Whether the last call was refused before its operation began because
    /// the store was held by another participant. Reading it clears it.
    fn take_store_busy(&self) -> bool;

    /// Whether this is the view of an installed owner store.
    fn is_owner_store(&self) -> bool;

    /// The store's segment rollover, for a test of the host's choice.
    #[cfg(any(test, feature = "test-support"))]
    fn segment_rollover(&self) -> SegmentRolloverV1;

    /// Close the connection after a clean drain.
    fn close_store(self: Box<Self>) -> Result<(), ErasureHostCloseErrorV1>;
}

#[cfg(any(test, feature = "test-support"))]
impl ErasureExecutionHostV1 {
    /// The segment rollover of the store behind the host, for a test of a
    /// composition's choice.
    #[must_use]
    pub fn segment_rollover_for_test(&self) -> SegmentRolloverV1 {
        self.store.host_store_ref().segment_rollover()
    }
}

impl QualifiedStorePortV1 for SqliteStore {
    fn inventory_baseline_moved(&self) -> Result<bool, ErasureHostErrorV1> {
        Ok(false)
    }

    fn take_store_busy(&self) -> bool {
        false
    }

    fn is_owner_store(&self) -> bool {
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    fn segment_rollover(&self) -> SegmentRolloverV1 {
        self.segment_rollover_for_test()
    }

    fn close_store(self: Box<Self>) -> Result<(), ErasureHostCloseErrorV1> {
        Ok(())
    }
}

impl QualifiedStorePortV1 for MemoryStore {
    fn inventory_baseline_moved(&self) -> Result<bool, ErasureHostErrorV1> {
        Ok(false)
    }

    fn take_store_busy(&self) -> bool {
        false
    }

    fn is_owner_store(&self) -> bool {
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    fn segment_rollover(&self) -> SegmentRolloverV1 {
        self.segment_rollover_for_test()
    }

    fn close_store(self: Box<Self>) -> Result<(), ErasureHostCloseErrorV1> {
        Ok(())
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl QualifiedStorePortV1 for QualifiedHostStoreV1 {
    fn inventory_baseline_moved(&self) -> Result<bool, ErasureHostErrorV1> {
        Self::inventory_baseline_moved(self).map_err(|refusal| match refusal {
            StoreRefusalV1::Busy => ErasureHostErrorV1::RecoveryUnavailable,
            StoreRefusalV1::Quarantined | StoreRefusalV1::WrongSpan => {
                ErasureHostErrorV1::AdapterFailure
            }
        })
    }

    fn take_store_busy(&self) -> bool {
        matches!(
            self.take_store_refusal(),
            Some(StoreRefusalV1::Busy | StoreRefusalV1::WrongSpan)
        )
    }

    fn is_owner_store(&self) -> bool {
        true
    }

    fn segment_rollover(&self) -> SegmentRolloverV1 {
        self.segment_rollover_for_test()
    }

    fn close_store(self: Box<Self>) -> Result<(), ErasureHostCloseErrorV1> {
        (*self)
            .close()
            .map_err(|StoreRetainedV1| ErasureHostCloseErrorV1::Retained)
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl ErasureFenceReadyPortV1 for QualifiedHostStoreV1 {
    fn reconcile_fence_rows_for_ready(
        &mut self,
        inventory: &ErasureVerifiedInventoryV1,
    ) -> Result<ErasureFenceReadyV1, ErasureFenceNotReadyV1> {
        Self::reconcile_fence_rows_for_ready(self, inventory)
    }

    fn timeline_has_fence_rows(&self, timeline: TimelineId) -> Result<bool, CoreError> {
        Self::timeline_has_fence_rows(self, timeline)
    }

    fn plant_fence_row_for_test(
        &self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), CoreError> {
        Self::plant_fence_row_for_test(self, timeline, lifecycle_code)
    }

    fn plant_malformed_fence_row_for_test(
        &self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), CoreError> {
        Self::plant_malformed_fence_row_for_test(self, timeline, lifecycle_code)
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl ConsentSnapshotPortV1 for QualifiedHostStoreV1 {
    fn in_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
        read: &mut dyn FnMut(&dyn EventStore),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        Self::in_consent_snapshot(self, authority, sleep, read)
    }

    fn begin_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), ConsentAuthorityErrorV1> {
        Self::begin_consent_snapshot(self, authority, sleep)
    }

    fn end_consent_snapshot(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        Self::end_consent_snapshot(self, authority)
    }

    fn require_consent_in_open_transaction(
        &self,
        authority: &ConsentAuthority,
    ) -> Result<(), ConsentAuthorityErrorV1> {
        Self::require_consent_in_open_transaction(self, authority)
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl ConsentRevocationJournalStoreV1 for QualifiedHostStoreV1 {
    fn begin_consent_revocation_intent(
        &self,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
        published: ConsentRevocationPublishedStateV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        Self::begin_consent_revocation_intent(self, request, generation, published, sleep)
    }

    fn append_consent_revocation(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationAppendV1, Refusal> {
        Self::append_consent_revocation(self, request, signing, generation, sleep)
    }

    fn restamp_pending_consent_revocation(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Option<RestampedPendingV1>, Refusal> {
        Self::restamp_pending_consent_revocation(self, generation, sleep)
    }

    fn verify_consent_revocation_journal(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), Refusal> {
        Self::verify_consent_revocation_journal(self, generation, sleep)
    }

    fn consent_revocation_journal_timelines(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Vec<TimelineId>, Refusal> {
        Self::consent_revocation_journal_timelines(self, generation, sleep)
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl ConsentRevocationJournalPortV1 for QualifiedHostStoreV1 {
    fn consent_journal_store(&self) -> Option<&dyn ConsentRevocationJournalStoreV1> {
        Some(self)
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl ErasureExecutionHostV1 {
    /// Recover a host over the qualified owner-store view, with an explicit
    /// authority composition.
    ///
    /// # Errors
    /// Returns a closed adapter or recovery error before host publication.
    pub fn open_qualified_with_authority(
        store: QualifiedHostStoreV1,
        composition: &ErasureCoordinatorCompositionV1,
        limits: ErasureRecoveryLimitsV1,
    ) -> Result<Self, ErasureHostErrorV1> {
        let store = store.with_segment_rollover(composition.segment_rollover);
        Self::recover_with_composition(Box::new(store), composition, limits)
    }
}

impl ErasureReadSenderV1<'_> {
    /// Whether the host's store is the view of an installed owner store,
    /// whose consent grants the owner process signs.
    #[must_use]
    pub fn reads_owner_store(&self) -> bool {
        self.host.store.host_store_ref().is_owner_store()
    }
}

impl ErasureExecutionHostV1 {
    /// Close the store behind the host after a clean drain.
    ///
    /// # Errors
    /// Returns [`ErasureHostCloseErrorV1::Retained`] when the managed close
    /// was refused; the connection stays retained until the process exits.
    pub fn close(self) -> Result<(), ErasureHostCloseErrorV1> {
        self.store.close()
    }
}
