#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The ADR-121 owner field-read port over the qualified owner store (#1557).
//!
//! [`OwnerSubjectFieldReaderV1`] implements
//! [`SubjectFieldOwnerReadPortV1`] over a [`QualifiedSqliteStoreV1`]. One call
//! runs, in order, under the store's shared admission and its one guarded
//! `BEGIN IMMEDIATE` (ADR-123 §6):
//!
//! 1. the exact-Timeline ADR-097 B6 fence check
//!    ([`require_no_erasure_fence_rows`]); a row that is present, unreadable
//!    or malformed refuses with `ErasureFenced` before any Event is read or
//!    any key is touched;
//! 2. the latest committed `subject.data.v1` Event of the subject and the
//!    requested field tag in Timeline Order, without fallback (the
//!    one tag-aware lookup the owner append also uses, one query per
//!    segment of the stitched Fork chain, newest segment first, through
//!    `idx_events_entity_type`, never a scan); an Event of another field is
//!    skipped, and a candidate that does not parse is handed on to
//!    `deliver_latest`, which answers the payload-free `Integrity`;
//! 3. the key registry, read inside the same transaction, then key
//!    verification, decryption and validation by the consumer's
//!    `deliver_latest`, against that held registry.
//!
//! The outcome is delivered exactly once, adapter staging is wiped, and the
//! transaction is then rolled back explicitly: the read never commits. A
//! panic anywhere in the delivery step (`deliver_latest`, including the
//! callback) is caught only to finish the transaction, and the original panic
//! is resumed afterwards.
//!
//! The lookup names `idx_events_entity_type` with `INDEXED BY`, so a store
//! without that index refuses with `ReadUnavailableBeforeDelivery` instead of
//! scanning. This module neither creates nor validates the index: the
//! revocation journal slice (#1553) owns it in the production schema, and the
//! qualified constructor never initializes a schema (ADR-123 §4). Only the
//! exact Timeline's B6 row is consulted: no Fork ancestor or descendant is, so
//! a frozen ancestor segment stays readable. A failed B6 read, a malformed row
//! or a present row refuses as fenced. A connection without a write
//! transaction, which `guarded` never gives, is an infrastructure failure and
//! refuses as unavailable.
//!
//! Everything here stays test-support gated until owner activation (#1438).

use std::any::Any;
use std::convert::Infallible;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

use pos_core::ids::TimelineId;
use pos_core::{
    EntityId, Event, Hash, KeyIdentityV1, KeyRegistryErrorV1,
    KeyRegistryHistoricalDecryptionPortV1, KeyRegistryStateV1,
};
use pos_crypto::subject_field_read::{
    SubjectFieldOwnerReadErrorV1, SubjectFieldOwnerReadPortV1, SubjectFieldReadCallbackErrorV1,
    SubjectFieldReadResultV1, SubjectFieldSelectorV1,
};

use super::erasure_fence_rows::{require_no_erasure_fence_rows, ErasureFenceRefusalV1};
use super::owner_subject_field_lookup::latest_subject_field_event;
use super::{sqlite_load_key_registry, SqliteStore};
use crate::owner_store_binding::{OwnerStoreBindingErrorV1, QualifiedSqliteStoreV1};
use crate::subject_data_consumer::{
    owner_read::deliver_latest, SubjectKeyringV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
};

/// A caught callback unwind payload, resumed after the transaction finished.
type PanicPayload = Box<dyn Any + Send>;

/// How the in-transaction read ended, before the transaction finished.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadEndV1 {
    /// The exact-Timeline B6 check refused: a row was present, unreadable or malformed.
    Fenced,
    /// A non-erasure infrastructure failure came before any outcome existed.
    Unavailable,
    /// One outcome was delivered and the callback returned success.
    Delivered,
    /// One outcome was delivered and the callback returned `Failed`.
    CallbackFailed,
}

/// The ADR-121 owner field-read port of one qualified owner store.
///
/// It borrows the store, so the same store keeps serving its other guarded
/// operations, and one subject's keyring. A keyring reads only its own
/// subject; any other `subject_id` delivers `Integrity`.
#[derive(Debug)]
pub struct OwnerSubjectFieldReaderV1<'bound> {
    store: &'bound mut QualifiedSqliteStoreV1,
    keys: &'bound SubjectKeyringV1,
}

impl<'bound> OwnerSubjectFieldReaderV1<'bound> {
    /// Bind the qualified store and the keyring of the subject it may read.
    #[must_use]
    pub const fn new(
        store: &'bound mut QualifiedSqliteStoreV1,
        keys: &'bound SubjectKeyringV1,
    ) -> Self {
        Self { store, keys }
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only seam: end the guarded transaction early so its finish fails.
    static END_TRANSACTION_EARLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl SubjectFieldOwnerReadPortV1 for OwnerSubjectFieldReaderV1<'_> {
    fn with_subject_field_read(
        &mut self,
        timeline_id: TimelineId,
        subject_id: EntityId,
        field: SubjectFieldSelectorV1,
        deliver: &mut dyn FnMut(
            SubjectFieldReadResultV1,
        ) -> Result<(), SubjectFieldReadCallbackErrorV1>,
    ) -> Result<(), SubjectFieldOwnerReadErrorV1> {
        let keys = self.keys;
        let mut outcome: Result<ReadEndV1, PanicPayload> = Ok(ReadEndV1::Unavailable);
        // The operation always fails on purpose: `guarded` then rolls back, and
        // a read never commits. `Infallible` states that it cannot succeed.
        let finish = self.store.guarded(|binding| {
            outcome = read_in_transaction(
                binding.store(),
                keys,
                (timeline_id, subject_id),
                field,
                deliver,
            );
            #[cfg(test)]
            if END_TRANSACTION_EARLY.with(std::cell::Cell::get) {
                binding.store().conn.execute_batch("COMMIT").unwrap_or(());
            }
            Err::<Infallible, ()>(())
        });
        // The callback's panic is resumed only after the transaction finished
        // (ADR-121 §6); a failed finish stays observable as a quarantine.
        match outcome {
            Ok(end) => outer_result(finish, end),
            Err(payload) => resume_unwind(payload),
        }
    }
}

/// Map the guarded operation's result and how the read ended to ADR-121 §5.
const fn outer_result(
    finish: Result<Result<Infallible, ()>, OwnerStoreBindingErrorV1>,
    end: ReadEndV1,
) -> Result<(), SubjectFieldOwnerReadErrorV1> {
    use SubjectFieldOwnerReadErrorV1 as Refusal;
    match (finish, end) {
        (Err(OwnerStoreBindingErrorV1::Admission(refusal)), _) => Err(refusal),
        (
            Err(
                OwnerStoreBindingErrorV1::Unavailable
                | OwnerStoreBindingErrorV1::ModeBinding(_)
                // Only the constructor returns the next two; `guarded` never
                // does, so they are listed for exhaustiveness alone.
                | OwnerStoreBindingErrorV1::StoreVersion(_)
                | OwnerStoreBindingErrorV1::IdentityMismatch,
            ),
            _,
        )
        | (Ok(_), ReadEndV1::Unavailable) => Err(Refusal::ReadUnavailableBeforeDelivery),
        (Err(OwnerStoreBindingErrorV1::Quarantined), ReadEndV1::Fenced) => {
            Err(Refusal::ErasureFencedTransactionFinishFailed)
        }
        // No outcome existed before the unproved rollback, so none was delivered.
        // This also covers `Quarantined` from `guarded` before the operation
        // ran (witness recheck or native proof failed before BEGIN): no closed
        // ADR-121 result fits that case better.
        (Err(OwnerStoreBindingErrorV1::Quarantined), ReadEndV1::Unavailable) => {
            Err(Refusal::TransactionFinishFailedBeforeDelivery)
        }
        (
            Err(OwnerStoreBindingErrorV1::Quarantined),
            ReadEndV1::Delivered | ReadEndV1::CallbackFailed,
        ) => Err(Refusal::TransactionFinishFailedAfterDelivery),
        (Ok(_), ReadEndV1::Fenced) => Err(Refusal::ErasureFenced),
        (Ok(_), ReadEndV1::CallbackFailed) => Err(Refusal::CallbackFailed),
        (Ok(_), ReadEndV1::Delivered) => Ok(()),
    }
}

/// The body inside the guarded `BEGIN IMMEDIATE`, in ADR-121 §3 order.
fn read_in_transaction(
    store: &SqliteStore,
    keys: &SubjectKeyringV1,
    (timeline_id, subject_id): (TimelineId, EntityId),
    field: SubjectFieldSelectorV1,
    deliver: &mut dyn FnMut(
        SubjectFieldReadResultV1,
    ) -> Result<(), SubjectFieldReadCallbackErrorV1>,
) -> Result<ReadEndV1, PanicPayload> {
    // The closed selector has exactly one accepted field; a second variant
    // must not compile here until its tag is bound.
    let SubjectFieldSelectorV1::PersonaPreferenceWeights = field;
    let conn = &store.conn;
    require_no_erasure_fence_rows(conn, timeline_id)
        .map_err(|refusal| match refusal {
            ErasureFenceRefusalV1::NotWriteTransaction => ReadEndV1::Unavailable,
            ErasureFenceRefusalV1::Fenced
            | ErasureFenceRefusalV1::Unreadable
            | ErasureFenceRefusalV1::Malformed => ReadEndV1::Fenced,
        })
        .and_then(|()| {
            reader_latest(conn, keys, (timeline_id, subject_id))
                .and_then(|latest| {
                    sqlite_load_key_registry(conn)
                        .map_err(drop)
                        .map(|registry| (latest, registry))
                })
                .map_err(|()| ReadEndV1::Unavailable)
        })
        .map_or_else(Ok, |(latest, registry)| {
            deliver_once(keys, registry.as_ref(), (subject_id, latest), deliver)
        })
}

/// The latest Event of the requested field, handed on even when its payload is corrupt.
///
/// A keyring reads only its own subject, so another subject's requester skips
/// the lookup and always meets `Integrity` in `deliver_latest`, whatever the
/// store holds (the context check comes first). An unparsable candidate is handed
/// on too: `deliver_latest` answers it with the payload-free `Integrity`.
fn reader_latest(
    conn: &rusqlite::Connection,
    keys: &SubjectKeyringV1,
    (timeline_id, subject_id): (TimelineId, EntityId),
) -> Result<Option<Event>, ()> {
    if keys.reads_subject(subject_id) {
        latest_subject_field_event(
            conn,
            (timeline_id, subject_id),
            PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
        )
        .map(|latest| latest.map(|hit| hit.event))
    } else {
        Ok(None)
    }
}

/// Deliver the latest Event's outcome once, catching an unwind of the whole delivery step.
fn deliver_once(
    keys: &SubjectKeyringV1,
    registry: Option<&KeyRegistryStateV1>,
    (subject_id, latest): (EntityId, Option<Event>),
    deliver: &mut dyn FnMut(
        SubjectFieldReadResultV1,
    ) -> Result<(), SubjectFieldReadCallbackErrorV1>,
) -> Result<ReadEndV1, PanicPayload> {
    // A missing registry never reaches the shim: `deliver_latest` delivers
    // `Integrity` first, because no Event verifies without one.
    let mut held = HeldRegistryV1(registry.cloned().unwrap_or_else(KeyRegistryStateV1::new));
    catch_unwind(AssertUnwindSafe(|| {
        deliver_latest(
            &mut held,
            keys,
            registry,
            (subject_id, latest.as_ref()),
            PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
            deliver,
        )
    }))
    .map(|delivered| match delivered {
        Ok(()) => ReadEndV1::Delivered,
        Err(SubjectFieldReadCallbackErrorV1::Failed) => ReadEndV1::CallbackFailed,
    })
}

/// The key registry as read inside the guarded transaction.
///
/// The transaction holds the `SQLite` write lock, so no rotation or
/// destruction commits while the callback runs. The store's own
/// authorization opens a second transaction, which cannot nest here.
struct HeldRegistryV1(KeyRegistryStateV1);

impl KeyRegistryHistoricalDecryptionPortV1 for HeldRegistryV1 {
    fn with_decryption_authorization<T, F>(
        &mut self,
        identity: KeyIdentityV1,
        private_material_digest: Hash,
        operation: F,
    ) -> Result<T, KeyRegistryErrorV1>
    where
        F: FnOnce() -> T,
    {
        self.0
            .with_decryption_authorization(identity, private_material_digest, operation)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
