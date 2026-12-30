#![cfg(any(test, feature = "test-support"))]
//! Receipt, key-staging and lease-fence operations over the qualified owner
//! store.
//!
//! Every function takes the binding of an already-open guarded transaction,
//! the one `QualifiedSqliteStoreV1::guarded` hands to its operation, and runs
//! on that transaction's connection. Admission, the filesystem interlock, the
//! witness recheck and the native proof therefore ran before the operation
//! starts, and the operation commits or rolls back with the guarded
//! transaction: nothing here begins or ends a transaction of its own, and none
//! of it needs an ordinary store handle that bypasses the qualified open.
//!
//! The functions add no checks beyond the ones the operations carry. The
//! receipt functions still require an open transaction, and the staging
//! functions run in a savepoint of the guarded transaction, so a failed step
//! undoes only itself and an `Err` from the caller's operation undoes all of
//! it. Everything here stays test-support gated until owner activation.

use pos_core::{
    error::CoreError, ids::TimelineId, ConsentLeaseGenerationV1, EntityId, EventId, EventStore,
    Hash, KeyDestructionOutcomeV1, KeyDestructionRequestV1, KeyIdentityV1,
    KeyRegistrationOutcomeV1, PublicKey,
};

use super::erasure_fence_rows::{
    require_erasure_fence_rows_readable, require_erasure_fence_table_readable,
    ErasureFenceRefusalV1,
};
use super::gateway_consent_lease::{
    require_current_consent_lease_generation, GatewayConsentLeaseErrorV1,
};
use super::owner_store_binding::ProtectedStoreFileBindingV1;
use super::owner_subject_field_lookup::latest_subject_field_event;
use super::subject_append_receipts::{
    insert_subject_append_receipt, lookup_subject_append_receipt, SubjectAppendReceiptLookupV1,
    SubjectAppendReceiptRefusalV1, SubjectAppendReceiptV1,
};
use super::subject_key_deletion::{SubjectKeyDeletionArtifactV1, SubjectKeyDeletionRowV1};
use super::subject_key_staging::{
    destroy::authorization_digest, SubjectKeyLifecycleV1, SubjectKeyStagingIdentityV1,
    SubjectKeyStagingRecordV1,
};

const SUBJECT_TIMELINE_REFUSED: &str = "subject timeline lookup was refused";
const SUBJECT_FIELD_REFUSED: &str = "subject field lookup was refused";
const TIMELINE_READ_REFUSED: &str = "timeline lookup was refused";
const TIMELINE_WRITE_REFUSED: &str = "timeline write was refused";

/// Look up the receipt of `operation_key` against the request's digest.
///
/// # Errors
/// Returns the refusal of the receipt lookup: `Unreadable` when the table
/// cannot be read and `Malformed` when a matching row does not parse.
pub fn lookup_append_receipt(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    operation_key: &[u8; 32],
    request_digest: &[u8; 32],
) -> Result<SubjectAppendReceiptLookupV1, SubjectAppendReceiptRefusalV1> {
    lookup_subject_append_receipt(&binding.store().conn, operation_key, request_digest)
}

/// Insert the receipt of an append committed in this transaction.
///
/// # Errors
/// Returns the refusal of the receipt insert: `InvalidRequest` for a nil
/// subject and `NotStored` when the insert fails.
pub fn insert_append_receipt(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    receipt: &SubjectAppendReceiptV1,
) -> Result<(), SubjectAppendReceiptRefusalV1> {
    insert_subject_append_receipt(&binding.store().conn, receipt)
}

/// The root Timeline the store records as owned by `subject`.
///
/// The contract is exactly one: the accepted design speaks of the subject's
/// Timeline in the singular and does not say how to choose among several, so a
/// subject that owns more than one root, whether created by the Gateway or
/// imported, is refused rather than guessed at. Forks are owned too but are
/// ignored; the enrollment fence is therefore checked on the root only. The
/// read needs no host permit and changes nothing.
///
/// # Errors
/// Fails closed with a fixed refusal when the subject owns no root Timeline,
/// owns more than one, or the rows cannot be read or do not parse.
pub fn subject_root_timeline(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    subject: EntityId,
) -> Result<TimelineId, CoreError> {
    let refused = || CoreError::Storage(SUBJECT_TIMELINE_REFUSED.to_owned());
    binding
        .store()
        .conn
        .prepare(
            "SELECT o.timeline_id FROM timeline_owners o \
             JOIN timelines t ON t.id = o.timeline_id \
             WHERE o.owner_id = ?1 AND t.parent_id IS NULL LIMIT 2",
        )
        .and_then(|mut statement| {
            statement
                .query_map([subject.to_string()], |row| row.get::<_, String>(0))
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        })
        .ok()
        .and_then(|rows| <[String; 1]>::try_from(rows).ok())
        .and_then(|[id]| id.parse::<ulid::Ulid>().ok())
        .map(TimelineId::from_ulid)
        .ok_or_else(refused)
}

/// Add a root Timeline owned by `subject`, as a concurrent Gateway writer would.
///
/// Test support for the enrollment steps that race a second root; the owner
/// never creates Timelines.
///
/// # Errors
/// Fails closed with the Timeline write refusal when a row cannot be written.
pub fn add_owned_root_timeline(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    subject: EntityId,
) -> Result<TimelineId, CoreError> {
    let timeline = TimelineId::new();
    let store = binding.store();
    store
        .sealer()
        .sqlite_new_epoch(&store.conn, subject)
        .and_then(|epoch| {
            insert_owned_root(
                &mut store.conn,
                &timeline.to_string(),
                &subject.to_string(),
                i64::try_from(epoch).unwrap_or(i64::MAX),
            )
            .map(|()| timeline)
            .map_err(|_| CoreError::Storage(TIMELINE_WRITE_REFUSED.to_owned()))
        })
}

/// Both rows of an owned root in one savepoint, so a failure leaves neither.
fn insert_owned_root(
    conn: &mut rusqlite::Connection,
    id: &str,
    owner: &str,
    epoch: i64,
) -> rusqlite::Result<()> {
    conn.savepoint().and_then(|savepoint| {
        savepoint
            .execute(
                "INSERT INTO timelines (id, mode, parent_id, chain_head)
                 VALUES (?1, 'live', NULL, x'00')",
                [id],
            )
            .and_then(|_| {
                savepoint.execute(
                    "INSERT INTO timeline_owners (timeline_id, owner_id, key_epoch)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, owner, epoch],
                )
            })
            .and_then(|_| savepoint.commit())
    })
}

/// Whether the store holds `timeline`.
///
/// The owner store has no erasure gate, so the read is a plain row lookup
/// that needs no host permit and changes nothing.
///
/// # Errors
/// Fails closed with the Timeline read refusal when the lookup fails.
pub fn timeline_exists(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    timeline: TimelineId,
) -> Result<bool, CoreError> {
    binding
        .store()
        .conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM timelines WHERE id = ?1)",
            [timeline.to_string()],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|_| CoreError::Storage(TIMELINE_READ_REFUSED.to_owned()))
}

/// The Event of the latest committed value of the subject's field on `timeline`.
///
/// It is the lookup the owner append and the owner field read use, over the
/// stitched Fork chain, and its result is the predecessor an owner append of
/// the field must name. `None` means the field has no value yet.
///
/// # Errors
/// Fails closed with a fixed refusal when the chain or a candidate row cannot
/// be read, or when the newest candidate is not a parsable value, because the
/// latest value is then unknown.
pub fn latest_subject_field_event_id(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    timeline: TimelineId,
    subject: EntityId,
    field_tag: &str,
) -> Result<Option<EventId>, CoreError> {
    latest_subject_field_event(binding.store(), (timeline, subject), field_tag)
        .ok()
        .and_then(|found| match found {
            None => Some(None),
            Some(hit) => hit.parsed.then_some(Some(hit.event.id)),
        })
        .ok_or_else(|| CoreError::Storage(SUBJECT_FIELD_REFUSED.to_owned()))
}

/// The highest epoch the registry holds for the subject owner, or zero.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner, a fence on
/// `timeline`, an absent registry or a failed read.
pub fn staging_epoch_ceiling(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    timeline: TimelineId,
) -> Result<u64, CoreError> {
    binding
        .store()
        .subject_registry_epoch_ceiling(owner_id, timeline)
}

/// The highest epoch the registry holds for the subject owner, or zero, read
/// for the root Timeline that this store's own staging record of
/// `(owner_id, epoch)` names.
///
/// P5 reads it instead of the subject's one-root lookup, so it works while the
/// subject owns several roots.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or epoch, a
/// missing record, a fence on the recorded root, an absent registry or a
/// failed read.
pub fn staged_epoch_ceiling(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
) -> Result<u64, CoreError> {
    let store_file_id = binding.store_file_id().snl1_encoding();
    binding
        .store()
        .staged_registry_epoch_ceiling(&SubjectKeyStagingIdentityV1::new(
            owner_id,
            epoch,
            &store_file_id,
        ))
}

/// Stage the key `(owner_id, epoch)` for the bound store.
///
/// The record names the store file identity the binding proved and the root
/// Timeline of the subject.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or epoch, a
/// record that already exists or a failed write.
pub fn commit_key_staging_record(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
    root: TimelineId,
) -> Result<(), CoreError> {
    let store_file_id = binding.store_file_id().snl1_encoding();
    binding.store().commit_subject_key_staging_record(
        &SubjectKeyStagingIdentityV1::new(owner_id, epoch, &store_file_id),
        root,
    )
}

/// Register and activate a staged key and delete its staging record.
///
/// The staging record must name the store file identity the binding proved.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or epoch, a
/// fence on `timeline`, an epoch at or below the high-water mark, a missing or
/// foreign record or a failed write.
pub fn register_staged_key(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
    timeline: TimelineId,
    root_material_digest: Hash,
) -> Result<(), CoreError> {
    let store_file_id = binding.store_file_id().snl1_encoding();
    binding.store().register_subject_key(
        &SubjectKeyStagingIdentityV1::new(owner_id, epoch, &store_file_id),
        timeline,
        root_material_digest,
    )
}

/// Delete this store's own staging record of `(owner_id, epoch)`; a missing
/// record and a record of another store both leave the table unchanged.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or epoch or a
/// failed write.
pub fn delete_key_staging_record(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
) -> Result<(), CoreError> {
    let store_file_id = binding.store_file_id().snl1_encoding();
    binding
        .store()
        .delete_subject_key_staging_record(&SubjectKeyStagingIdentityV1::new(
            owner_id,
            epoch,
            &store_file_id,
        ))
}

/// Read every staging record without changing the table.
///
/// # Errors
/// Fails closed with the staging refusal for an absent registry, a table that
/// does not parse or a failed read.
pub fn read_key_staging_records(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<Vec<SubjectKeyStagingRecordV1>, CoreError> {
    binding.store().read_subject_key_staging_records()
}

/// Delete the staging records that need no file work and return the orphans
/// of the store the binding proved.
///
/// # Errors
/// Fails closed with the staging refusal for an absent registry, a row that
/// does not parse or a failed write.
pub fn recover_key_staging(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<Vec<SubjectKeyStagingRecordV1>, CoreError> {
    let store_file_id = binding.store_file_id().snl1_encoding();
    binding.store().recover_subject_key_staging(&store_file_id)
}

/// The lifecycle of the subject key `(owner_id, epoch)`.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or epoch, an
/// absent registry or a failed read.
pub fn key_lifecycle(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
) -> Result<SubjectKeyLifecycleV1, CoreError> {
    binding.store().subject_key_lifecycle(owner_id, epoch)
}

/// Whether the owner holds a subject key that is active, retained or pending
/// destruction.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner, an absent
/// registry or a failed read.
pub fn subject_holds_live_key(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
) -> Result<bool, CoreError> {
    binding.store().subject_holds_live_key(owner_id)
}

/// Destroy the owner's live subject key at `epoch` inside the guarded
/// transaction.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner or a key that is
/// not live, and with the registry's refusal of the destruction steps.
pub fn destroy_subject_key(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
) -> Result<(), CoreError> {
    binding.store().destroy_subject_key(owner_id, epoch)
}

/// The epoch of the owner's active subject key, if it has one.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner, an absent
/// registry or a failed read.
pub fn subject_active_epoch(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
) -> Result<Option<u64>, CoreError> {
    binding.store().subject_active_epoch(owner_id)
}

/// The fixed storage message of a destroy marking that found a pending request
/// recorded under another authorization.
pub const DESTROY_AUTHORIZATION_CONFLICT: &str =
    "subject key destruction is pending under another authorization";

/// The authorization digest the owner destroy marking records for the key of
/// `identity` whose private material has `material_digest`.
#[must_use]
pub fn destroy_authorization_digest(identity: &KeyIdentityV1, material_digest: &Hash) -> Hash {
    authorization_digest(identity, material_digest)
}

/// Move every live subject key of the owner to `DestructionPending` inside the
/// guarded transaction, and return the request of each in ascending epoch
/// order.
///
/// # Errors
/// Fails closed with the staging refusal for an invalid owner, an owner with
/// no live key, an absent registry or a failed write, and with
/// [`DESTROY_AUTHORIZATION_CONFLICT`] for a pending request of another
/// authorization.
pub fn begin_subject_destructions(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
) -> Result<Vec<KeyDestructionRequestV1>, CoreError> {
    binding.store().begin_subject_key_destructions(owner_id)
}

/// Require that the B6 fence rows of `timeline` can be read, whatever
/// well-formed row they hold.
///
/// # Errors
/// Returns `Unreadable` when the rows cannot be read and `Malformed` when a
/// row does not parse.
pub fn require_destroy_fence_readable(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    timeline: TimelineId,
) -> Result<(), ErasureFenceRefusalV1> {
    require_erasure_fence_rows_readable(&binding.store().conn, timeline)
}

/// The root fingerprint of a registered, live subject key.
///
/// # Errors
/// Fails closed with the staging refusal for a key that is not live and for
/// every refusal of [`key_lifecycle`].
pub fn registered_key_root_digest(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: u64,
) -> Result<Hash, CoreError> {
    binding
        .store()
        .registered_subject_root_material_digest(owner_id, epoch)
}

/// Whether the store holds a key registry.
///
/// # Errors
/// Fails closed for a registry that cannot be read.
pub fn key_registry_present(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<bool, CoreError> {
    binding
        .store()
        .load_key_registry()
        .map(|registry| registry.is_some())
}

/// Every subject key destruction that startup recovery resumes.
///
/// # Errors
/// Fails closed with the staging refusal for an absent registry or a failed
/// read.
pub fn pending_key_destructions(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<Vec<KeyDestructionRequestV1>, CoreError> {
    binding.store().pending_subject_key_destructions()
}

/// Commit the `Started` receipt of one artifact of `request`.
///
/// # Errors
/// Fails closed with the receipt store's refusal for a request that is not
/// pending, a row of another identity or a failed write.
pub fn record_key_deletion_started(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    request: &KeyDestructionRequestV1,
    artifact: SubjectKeyDeletionArtifactV1,
    artifact_identity: &[u8],
) -> Result<(), CoreError> {
    binding
        .store()
        .record_subject_key_deletion_started(request, artifact, artifact_identity)
}

/// Commit `Confirmed` on a started receipt and return its receipt digest.
///
/// # Errors
/// Fails closed with the receipt store's refusal for a request that is not
/// pending, a row that was never started or is confirmed with other evidence,
/// or a failed write.
pub fn confirm_key_deletion(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    request: &KeyDestructionRequestV1,
    artifact: SubjectKeyDeletionArtifactV1,
    artifact_identity: &[u8],
    absence_evidence: &[u8],
) -> Result<Hash, CoreError> {
    binding.store().confirm_subject_key_deletion(
        request,
        artifact,
        artifact_identity,
        absence_evidence,
    )
}

/// Read every receipt row of `request`.
///
/// # Errors
/// Fails closed with the receipt store's refusal for an unreadable or
/// malformed table.
pub fn key_deletion_receipts(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    request: &KeyDestructionRequestV1,
) -> Result<Vec<SubjectKeyDeletionRowV1>, CoreError> {
    binding.store().subject_key_deletion_receipts(request)
}

/// Finalize the destruction of `request` once every receipt is confirmed.
///
/// # Errors
/// Fails closed with the receipt store's refusal for a request that is not
/// pending, a receipt that is missing or not confirmed, or a failed write.
pub fn complete_key_destruction(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    request: KeyDestructionRequestV1,
) -> Result<KeyDestructionOutcomeV1, CoreError> {
    binding
        .store()
        .complete_subject_key_destruction_with_receipts(request)
        .map(|(outcome, _)| outcome)
}

/// Register the owner's own signing identity, the fixed owner id and role, at
/// `epoch`.
///
/// # Errors
/// Fails closed with the staging refusal for epoch zero, an epoch below the
/// highest registered one, a different key at a registered epoch, reserved
/// material or a failed write.
pub fn register_owner_signing_key(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    epoch: u64,
    private_material_digest: Hash,
    public_verification_key: PublicKey,
) -> Result<KeyRegistrationOutcomeV1, CoreError> {
    binding.store().register_owner_signing_key(
        epoch,
        private_material_digest,
        public_verification_key,
    )
}

/// Whether the registry holds any epoch of the owner's own signing identity.
///
/// # Errors
/// Returns the registry read's failure.
pub fn owner_signing_identity_registered(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<bool, CoreError> {
    binding.store().owner_signing_identity_registered()
}

/// Require that the B6 erasure fence table of the store exists and can be
/// queried. No row is read: the owner never writes or reconciles fence rows.
///
/// # Errors
/// Returns `Unreadable` when the table or one of its columns cannot be read.
pub fn require_erasure_fence_table_ready(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
) -> Result<(), ErasureFenceRefusalV1> {
    require_erasure_fence_table_readable(&binding.store().conn)
}

/// Require that the store still holds the lease generation `expected`.
///
/// # Errors
/// Returns `LeaseFenced` when the stored generation differs, the row is
/// missing or corrupt, or the read fails.
pub fn require_lease_generation(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    expected: ConsentLeaseGenerationV1,
) -> Result<(), GatewayConsentLeaseErrorV1> {
    require_current_consent_lease_generation(&binding.store().conn, expected)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
