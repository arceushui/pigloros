//! The store side of the Gateway's consent revocation journal.

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
mod journal;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use journal::{
    ConsentRevocationJournalV1, GatewayRevocationSignerErrorV1, GatewayRevocationSignerV1,
};

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use pos_core::{ConsentLeaseGenerationV1, TimelineId};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use pos_store::sqlite::{
    consent_revocation_signing::ConsentRevocationSigningV1,
    consent_revocation_types::{
        ConsentRevocationIntentV1, ConsentRevocationJournalErrorV1 as Refusal,
        ConsentRevocationPublishedStateV1, ConsentRevocationRequestV1,
    },
    consent_revocation_writers::{
        ConsentRevocationAppendRequestV1, ConsentRevocationAppendedV1, RestampedPendingV1,
    },
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
use std::time::Duration;

/// The journal writers a journal-bearing store offers the host.
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub(super) trait ConsentRevocationJournalStoreV1 {
    /// Record the durable intent to revoke one session.
    fn begin_consent_revocation_intent(
        &self,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
        published: ConsentRevocationPublishedStateV1,
        expected_fence: Option<u64>,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationIntentV1, Refusal>;

    /// Append the revocation Event for a journal row.
    fn append_consent_revocation(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationAppendedV1, Refusal>;

    /// Re-stamp the `Pending` row to `generation` and return it.
    fn restamp_pending_consent_revocation(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Option<RestampedPendingV1>, Refusal>;

    /// Verify every `Committed` row and reject extra rows.
    fn verify_consent_revocation_journal(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<(), Refusal>;

    /// The Timelines the journal rows name, except frozen ones, each once.
    fn consent_revocation_journal_timelines(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Vec<TimelineId>, Refusal>;
}

/// The store side of the revocation journal.
pub(super) trait ConsentRevocationJournalPortV1 {
    /// The journal-bearing store, or `None` for an adapter that has no journal.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn consent_journal_store(&self) -> Option<&dyn ConsentRevocationJournalStoreV1>;
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl ConsentRevocationJournalStoreV1 for pos_store::sqlite::SqliteStore {
    fn begin_consent_revocation_intent(
        &self,
        request: &ConsentRevocationRequestV1,
        generation: ConsentLeaseGenerationV1,
        published: ConsentRevocationPublishedStateV1,
        expected_fence: Option<u64>,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        Self::begin_consent_revocation_intent(
            self,
            request,
            generation,
            published,
            expected_fence,
            sleep,
        )
    }

    fn append_consent_revocation(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        signing: &ConsentRevocationSigningV1<'_>,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<ConsentRevocationAppendedV1, Refusal> {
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

impl ConsentRevocationJournalPortV1 for pos_store::sqlite::SqliteStore {
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn consent_journal_store(&self) -> Option<&dyn ConsentRevocationJournalStoreV1> {
        Some(self)
    }
}

impl ConsentRevocationJournalPortV1 for pos_store::memory::MemoryStore {
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    fn consent_journal_store(&self) -> Option<&dyn ConsentRevocationJournalStoreV1> {
        None
    }
}
