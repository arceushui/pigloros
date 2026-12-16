#![cfg(any(test, feature = "test-support"))]
//! The qualified-store adapters: receipts, key staging and the lease fence run
//! inside one guarded transaction, commit and roll back with it, and the
//! qualified open refuses a store whose receipt or staging table has the wrong
//! shape.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use pos_core::{
    error::CoreError,
    ids::{EntityId, EventId, TimelineId},
    EventStore, GatewayModeBindingHostV1, GatewayModeBindingPortV1, GatewayModeProfileRefV1, Hash,
    KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1,
    OwnerIdV1, PublicKey,
};
use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;
use rusqlite::Connection;

use super::*;
use crate::owner_store_binding::{
    release_identity, OwnerStoreBindingErrorV1, OwnerStoreContextV1, QualifiedSqliteStoreV1,
};
use crate::owner_store_composition::OwnerStoreRootGuardV1;
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use crate::sqlite::SqliteStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";
const OTHER_STORE: [u8; 20] = [8; 20];
const KEY_A: [u8; 32] = [0x11; 32];
const DIGEST_A: [u8; 32] = [0x44; 32];
const DIGEST_B: [u8; 32] = [0x55; 32];
const REFUSED: &str = "subject key staging was refused";

fn owner(number: u128) -> String {
    format!("subject:{number:032x}")
}

fn digest(seed: u8) -> Hash {
    Hash::from_bytes([seed; 32])
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

fn subject_identity(number: u128, epoch: u64) -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(owner(number))?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

fn profile_ref() -> TestResult<GatewayModeProfileRefV1> {
    Ok(GatewayModeProfileRefV1::try_new(
        "owner-store-adapters-test",
        [7; 32],
    )?)
}

fn bound_store(directory: &Path) -> TestResult<SqliteStore> {
    let path = directory.join(MAIN);
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile_ref()?))?;
    Ok(store)
}

fn pending_registry(identity: KeyIdentityV1) -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(identity, digest(9), None))?;
    registry.register_key(KeyRegistrationV1::new(
        subject_identity(2, 1)?,
        digest(8),
        None,
    ))?;
    Ok(registry)
}

fn register_pending_destruction(store: &mut SqliteStore, identity: KeyIdentityV1) -> TestResult {
    store.save_key_registry(&pending_registry(identity)?)?;
    store.begin_key_registry_destruction(KeyDestructionRequestV1::new(
        identity,
        digest(9),
        digest(200),
    ))?;
    Ok(())
}

/// An ordinary store bound to a profile whose registry holds subject 1's
/// epoch 1 with its destruction pending.
fn create_store(directory: &Path) -> TestResult {
    let mut store = bound_store(directory)?;
    register_pending_destruction(&mut store, subject_identity(1, 1)?)
}

struct Fixture {
    /// Keeps the store directory alive until the fixture drops.
    _directory: tempfile::TempDir,
    key: SubjectStoreFileIdV1,
    guard: OwnerStoreRootGuardV1,
    context: Arc<OwnerStoreContextV1>,
}

impl Drop for Fixture {
    /// Close every connection a test retained after its assertions and forget
    /// the claim, so a reused inode is not seen as claimed by a later test.
    fn drop(&mut self) {
        crate::sqlite::owner_store_binding::retained::reclaim();
        if let SubjectStoreFileIdV1::Linux { device, inode } = self.key {
            release_identity([device, inode]);
        }
    }
}

impl Fixture {
    fn open(&self) -> Result<QualifiedSqliteStoreV1, OwnerStoreBindingErrorV1> {
        QualifiedSqliteStoreV1::open(Arc::clone(&self.context), &self.guard)
    }
}

fn apply_repair(directory: &Path, repair: &str) -> TestResult {
    Connection::open(directory.join(MAIN))?.execute_batch(repair)?;
    Ok(())
}

fn repaired_directory(repair: &str) -> TestResult<tempfile::TempDir> {
    let directory = private_directory()?;
    create_store(directory.path())?;
    apply_repair(directory.path(), repair)?;
    Ok(directory)
}

fn install_private(directory: &Path) -> TestResult<SubjectStoreFileIdV1> {
    let path = directory.join(MAIN);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    install_owner_store_namespace_v1(directory, MAIN)?;
    let metadata = std::fs::metadata(&path)?;
    Ok(SubjectStoreFileIdV1::Linux {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

/// An installed store whose `repair` statements ran on the closed file.
fn installed(repair: &str) -> TestResult<Fixture> {
    let directory = repaired_directory(repair)?;
    let key = install_private(directory.path())?;
    Ok(Fixture {
        key,
        guard: OwnerStoreRootGuardV1::lock_lease_free(
            directory.path(),
            MAIN,
            OwnerStoreModeLockKindV1::Shared,
        )?,
        _directory: directory,
        context: Arc::new(OwnerStoreContextV1::default()),
    })
}

/// An installed, unmodified store and its open qualified handle.
fn opened() -> TestResult<(Fixture, QualifiedSqliteStoreV1)> {
    let fixture = installed("PRAGMA user_version = 0")?;
    let store = fixture.open()?;
    Ok((fixture, store))
}

fn closed(store: QualifiedSqliteStoreV1) -> TestResult {
    store.close().map_err(|error| format!("{error:?}").into())
}

fn receipt(operation_key: [u8; 32], request_digest: [u8; 32]) -> SubjectAppendReceiptV1 {
    SubjectAppendReceiptV1 {
        operation_key,
        subject: EntityId::new(),
        request_digest,
        event_id: EventId::new(),
    }
}

fn insert_foreign_staging(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    owner_id: &str,
    epoch: i64,
) -> TestResult {
    binding.store().conn.execute(
        "INSERT INTO subject_key_staging (owner_id, epoch, store_file_id, root_timeline_id)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            owner_id,
            epoch,
            OTHER_STORE.to_vec(),
            TimelineId::new().to_string()
        ],
    )?;
    Ok(())
}

fn assert_refused<T: std::fmt::Debug>(result: &Result<T, CoreError>) {
    assert!(
        matches!(result, Err(CoreError::Storage(text)) if text == REFUSED),
        "{result:?}"
    );
}

fn staged_ids(records: &[SubjectKeyStagingRecordV1]) -> Vec<(String, u64)> {
    records
        .iter()
        .map(|record| (record.owner_id.clone(), record.epoch))
        .collect()
}

#[test]
fn receipts_are_looked_up_and_inserted_inside_the_guarded_transaction() -> TestResult {
    let (fixture, mut store) = opened()?;
    let stored = receipt(KEY_A, DIGEST_A);
    store.guarded(|binding| {
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
            Ok(SubjectAppendReceiptLookupV1::Absent)
        );
        insert_append_receipt(binding, &stored)?;
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
            Ok(SubjectAppendReceiptLookupV1::Duplicate(stored.event_id))
        );
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_B),
            Ok(SubjectAppendReceiptLookupV1::OperationConflict)
        );
        Ok::<_, SubjectAppendReceiptRefusalV1>(())
    })??;
    // The next guarded transaction sees the committed receipt.
    store.guarded(|binding| {
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
            Ok(SubjectAppendReceiptLookupV1::Duplicate(stored.event_id))
        );
        // A second insert of the same key is refused, never replaced.
        assert_eq!(
            insert_append_receipt(binding, &receipt(KEY_A, DIGEST_B)),
            Err(SubjectAppendReceiptRefusalV1::NotStored)
        );
        Ok::<_, SubjectAppendReceiptRefusalV1>(())
    })??;
    closed(store)?;
    drop(fixture);
    Ok(())
}

#[test]
fn a_malformed_stored_receipt_is_refused_by_the_lookup() -> TestResult {
    let (_fixture, mut store) = opened()?;
    store.guarded(|binding| {
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
            Ok(SubjectAppendReceiptLookupV1::Absent),
            "control: no row yet"
        );
        binding.store().conn.execute(
            "INSERT INTO subject_data_append_receipts
             (operation_key, subject_owner_id, request_digest, event_id)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![KEY_A.to_vec(), owner(3), DIGEST_A.to_vec(), "U".repeat(26)],
        )?;
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
            Err(SubjectAppendReceiptRefusalV1::Malformed)
        );
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_B),
            Ok(SubjectAppendReceiptLookupV1::OperationConflict),
            "a differing digest conflicts before the event text is read"
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn a_receipt_rolls_back_with_a_refused_guarded_operation() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let refused = store.guarded(|binding| {
        insert_append_receipt(binding, &receipt(KEY_A, DIGEST_A))?;
        assert!(
            matches!(
                lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
                Ok(SubjectAppendReceiptLookupV1::Duplicate(_))
            ),
            "control: the insert took effect inside the transaction"
        );
        Err::<(), _>(SubjectAppendReceiptRefusalV1::NotStored)
    })?;
    assert_eq!(refused, Err(SubjectAppendReceiptRefusalV1::NotStored));
    store.guarded(|binding| {
        assert_eq!(
            lookup_append_receipt(binding, &KEY_A, &DIGEST_A),
            Ok(SubjectAppendReceiptLookupV1::Absent),
            "an Err from the operation rolled the insert back"
        );
        Ok::<_, SubjectAppendReceiptRefusalV1>(())
    })??;
    Ok(())
}

#[test]
fn key_staging_runs_the_enrollment_steps_in_guarded_transactions() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let timeline = TimelineId::new();
    let subject = owner(3);
    store.guarded(|binding| {
        // The registry holds subject 1's epoch 1, but subject 3 is unknown.
        assert_eq!(staging_epoch_ceiling(binding, &owner(1), timeline)?, 1);
        assert_eq!(staging_epoch_ceiling(binding, &subject, timeline)?, 0);
        assert!(subject_holds_live_key(binding, &owner(1))?);
        assert!(subject_holds_live_key(binding, &owner(2))?);
        assert!(!subject_holds_live_key(binding, &subject)?);
        assert_eq!(subject_active_epoch(binding, &owner(2))?, Some(1));
        assert_eq!(subject_active_epoch(binding, &subject)?, None);
        commit_key_staging_record(binding, &subject, 4, timeline)?;
        assert_eq!(
            staged_ids(&read_key_staging_records(binding)?),
            vec![(subject.clone(), 4)]
        );
        Ok::<_, CoreError>(())
    })??;
    store.guarded(|binding| {
        assert_eq!(
            key_lifecycle(binding, &subject, 4)?,
            SubjectKeyLifecycleV1::Absent
        );
        register_staged_key(binding, &subject, 4, timeline, digest(7))?;
        assert!(subject_holds_live_key(binding, &subject)?);
        assert_eq!(subject_active_epoch(binding, &subject)?, Some(4));
        assert_eq!(
            key_lifecycle(binding, &subject, 4)?,
            SubjectKeyLifecycleV1::Live(digest(7))
        );
        assert_eq!(registered_key_root_digest(binding, &subject, 4)?, digest(7));
        assert_eq!(staging_epoch_ceiling(binding, &subject, timeline)?, 4);
        assert!(read_key_staging_records(binding)?.is_empty());
        Ok::<_, CoreError>(())
    })??;
    // Registration committed with the guarded transaction.
    store.guarded(|binding| {
        assert_eq!(registered_key_root_digest(binding, &subject, 4)?, digest(7));
        Ok::<_, CoreError>(())
    })??;
    store.guarded(|binding| {
        destroy_subject_key(binding, &subject, 4)?;
        assert_eq!(subject_active_epoch(binding, &subject)?, None);
        assert_eq!(
            key_lifecycle(binding, &subject, 4)?,
            SubjectKeyLifecycleV1::Destroyed
        );
        assert!(!subject_holds_live_key(binding, &subject)?);
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

#[test]
fn a_staged_record_names_the_store_the_binding_proved() -> TestResult {
    let (fixture, mut store) = opened()?;
    let subject = owner(3);
    let timeline = TimelineId::new();
    store.guarded(|binding| {
        commit_key_staging_record(binding, &subject, 2, timeline)?;
        let records = read_key_staging_records(binding)?;
        let [record] = records.as_slice() else {
            return Err("one staged record".into());
        };
        assert_eq!(record.store_file_id, fixture.key.snl1_encoding());
        assert_ne!(record.store_file_id, OTHER_STORE.to_vec());
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn the_store_file_encoding_is_the_one_the_ledger_rows_carry() -> TestResult {
    let id = SubjectStoreFileIdV1::Linux {
        device: 5,
        inode: 300,
    };
    let ledger = pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1::new([
        pos_crypto::subject_nonce_ledger::SubjectNonceLedgerRowV1 {
            owner_id: owner(3),
            epoch: 1,
            root_material_digest: [1; 32],
            store_file_id: id,
            data_next: 1,
            bootstrap_next: 1,
        },
    ])?;
    let encoding = id.snl1_encoding();
    assert_eq!(encoding.len(), 1 + 1 + 1 + 3);
    assert!(ledger
        .as_bytes()
        .windows(encoding.len())
        .any(|window| window == encoding.as_slice()));
    for other in [
        SubjectStoreFileIdV1::Linux {
            device: 6,
            inode: 300,
        },
        SubjectStoreFileIdV1::Linux {
            device: 5,
            inode: 301,
        },
    ] {
        let other_encoding = other.snl1_encoding();
        assert_eq!(other_encoding.len(), encoding.len());
        assert_ne!(other_encoding, encoding);
        assert!(!ledger
            .as_bytes()
            .windows(other_encoding.len())
            .any(|window| window == other_encoding.as_slice()));
    }
    Ok(())
}

#[test]
fn the_staged_ceiling_reads_the_recorded_root_in_a_guarded_transaction() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = owner(1);
    let timeline = TimelineId::new();
    store.guarded(|binding| {
        assert_refused(&staged_epoch_ceiling(binding, &subject, 2));
        commit_key_staging_record(binding, &subject, 2, timeline)?;
        assert_eq!(staged_epoch_ceiling(binding, &subject, 2)?, 1);
        assert_refused(&staged_epoch_ceiling(binding, &subject, 3));
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

#[test]
fn key_staging_refusals_carry_through_the_adapters() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = owner(3);
    let timeline = TimelineId::new();
    store.guarded(|binding| {
        commit_key_staging_record(binding, &subject, 2, timeline)?;
        assert_refused(&commit_key_staging_record(binding, &subject, 2, timeline));
        assert_refused(&register_staged_key(
            binding,
            &subject,
            9,
            TimelineId::new(),
            digest(7),
        ));
        assert_refused(&registered_key_root_digest(binding, &subject, 2));
        assert_refused(&commit_key_staging_record(
            binding,
            "subject:x",
            5,
            timeline,
        ));
        Ok::<_, CoreError>(())
    })??;
    store.guarded(|binding| {
        assert_eq!(
            staged_ids(&read_key_staging_records(binding)?),
            vec![(subject.clone(), 2)],
            "the failed steps undid only themselves"
        );
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

#[test]
fn a_staged_record_rolls_back_with_a_refused_guarded_operation() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = owner(3);
    let timeline = TimelineId::new();
    let refused = store.guarded(|binding| {
        commit_key_staging_record(binding, &subject, 2, timeline)?;
        Err::<(), _>(CoreError::Storage("refuse".to_owned()))
    })?;
    assert!(matches!(&refused, Err(CoreError::Storage(text)) if text == "refuse"));
    store.guarded(|binding| {
        assert!(read_key_staging_records(binding)?.is_empty());
        commit_key_staging_record(binding, &subject, 2, timeline)?;
        Ok::<_, CoreError>(())
    })??;
    store.guarded(|binding| {
        assert_eq!(
            staged_ids(&read_key_staging_records(binding)?),
            vec![(subject.clone(), 2)],
            "the same operation, returning Ok, committed"
        );
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

#[test]
fn a_staged_record_is_deleted_and_recovery_keeps_only_its_own_orphans() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = owner(3);
    let timeline = TimelineId::new();
    store.guarded(|binding| {
        commit_key_staging_record(binding, &subject, 2, timeline)?;
        insert_foreign_staging(binding, &subject, 3)?;
        commit_key_staging_record(binding, &subject, 4, timeline)?;
        assert_eq!(read_key_staging_records(binding)?.len(), 3);
        delete_key_staging_record(binding, &subject, 4)?;
        assert_eq!(read_key_staging_records(binding)?.len(), 2);
        // A record of another store is left alone by a delete.
        delete_key_staging_record(binding, &subject, 3)?;
        assert_eq!(read_key_staging_records(binding)?.len(), 2);
        let orphans = recover_key_staging(binding)?;
        assert_eq!(staged_ids(&orphans), vec![(subject.clone(), 2)]);
        assert_eq!(
            staged_ids(&read_key_staging_records(binding)?),
            vec![(subject.clone(), 2)],
            "the foreign record was deleted and the orphan kept"
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn the_registry_is_present_absent_or_unreadable() -> TestResult {
    let (_fixture, mut store) = opened()?;
    assert!(store.guarded(key_registry_present)??);
    closed(store)?;
    let fixture = installed("DELETE FROM key_registry")?;
    let mut store = fixture.open()?;
    assert!(!store.guarded(key_registry_present)??);
    closed(store)?;
    let fixture = installed("UPDATE key_registry SET state_cbor = X'00'")?;
    let mut store = fixture.open()?;
    assert!(store.guarded(key_registry_present)?.is_err());
    closed(store)
}

#[test]
fn pending_destructions_list_the_registry_requests() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let pending = store.guarded(pending_key_destructions)??;
    assert_eq!(
        pending,
        PendingKeyDestructionsV1 {
            subject_keys: vec![KeyDestructionRequestV1::new(
                subject_identity(1, 1)?,
                digest(9),
                digest(200)
            )],
            signing_keys: Vec::new(),
        }
    );
    Ok(())
}

#[test]
fn the_destroy_marking_marks_the_owners_keys_in_the_guarded_transaction() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let requests = store.guarded(|binding| begin_subject_destructions(binding, &owner(2)))??;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].identity, subject_identity(2, 1)?);
    assert_eq!(requests[0].expected_material_digest, digest(8));
    assert_eq!(
        requests[0].authorization_digest,
        destroy_authorization_digest(&requests[0].identity, &requests[0].expected_material_digest)
    );
    let pending = store.guarded(pending_key_destructions)??;
    assert_eq!(pending.subject_keys.len(), 2);
    Ok(())
}

#[test]
fn a_refused_destroy_marking_or_guarded_operation_marks_nothing() -> TestResult {
    let (_fixture, mut store) = opened()?;
    assert_refused(&store.guarded(|binding| begin_subject_destructions(binding, &owner(9)))?);
    let rolled_back: Result<(), &str> = store.guarded(|binding| {
        begin_subject_destructions(binding, &owner(2)).map_err(|_| "refused")?;
        Err("undo")
    })?;
    assert_eq!(rolled_back, Err("undo"));
    let pending = store.guarded(pending_key_destructions)??;
    assert_eq!(pending.subject_keys.len(), 1);
    Ok(())
}

#[test]
fn the_destroy_fence_read_passes_a_valid_row_and_refuses_the_rest() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let timeline = TimelineId::new();
    let insert = "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
         VALUES (?1, ?2, ?3)";
    let readings = store.guarded(|binding| {
        let none = require_destroy_fence_readable(binding, timeline);
        binding.store().conn.execute(
            insert,
            rusqlite::params![timeline.to_string(), [4_u8; 32].as_slice(), 3],
        )?;
        let valid = require_destroy_fence_readable(binding, timeline);
        binding
            .store()
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = ON")?;
        let other = TimelineId::new();
        binding.store().conn.execute(
            insert,
            rusqlite::params![other.to_string(), [5_u8; 32].as_slice(), 0],
        )?;
        let malformed = require_destroy_fence_readable(binding, other);
        binding
            .store()
            .conn
            .execute_batch("DROP TABLE erasure_fence_rows")?;
        let unreadable = require_destroy_fence_readable(binding, timeline);
        Ok::<_, rusqlite::Error>((none, valid, malformed, unreadable))
    })??;
    assert_eq!(
        readings,
        (
            Ok(()),
            Ok(()),
            Err(ErasureFenceRefusalV1::Malformed),
            Err(ErasureFenceRefusalV1::Unreadable)
        )
    );
    Ok(())
}

#[test]
fn deletion_receipts_are_recorded_confirmed_and_finalized_in_guarded_transactions() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let request = KeyDestructionRequestV1::new(subject_identity(1, 1)?, digest(9), digest(200));
    assert!(store
        .guarded(|binding| key_deletion_receipts(binding, &request))??
        .is_empty());
    let kinds = [
        SubjectKeyDeletionArtifactV1::Wrap,
        SubjectKeyDeletionArtifactV1::Binding,
        SubjectKeyDeletionArtifactV1::Snl1Row,
    ];
    for (index, kind) in kinds.into_iter().enumerate() {
        store.guarded(|binding| record_key_deletion_started(binding, &request, kind, &[1]))??;
        assert_eq!(
            store
                .guarded(|binding| key_deletion_receipts(binding, &request))??
                .len(),
            index + 1
        );
        store
            .guarded(|binding| confirm_key_deletion(binding, &request, kind, &[1], b"ENOENT"))??;
    }

    let outcome = store.guarded(|binding| complete_key_destruction(binding, request))??;

    assert!(matches!(outcome, KeyDestructionOutcomeV1::Destroyed(_)));
    Ok(())
}

#[test]
fn the_owner_signing_identity_registers_in_the_guarded_transaction() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let key = Hash::from_bytes(*blake3::hash(b"owner signing material").as_bytes());
    let public = PublicKey::from_bytes(*blake3::hash(b"owner signing public key").as_bytes());
    assert!(!store.guarded(owner_signing_identity_registered)??);
    let registered =
        store.guarded(|binding| register_owner_signing_key(binding, 1, key, public))??;
    assert_eq!(registered, KeyRegistrationOutcomeV1::Registered);
    assert!(store.guarded(owner_signing_identity_registered)??);
    let replayed =
        store.guarded(|binding| register_owner_signing_key(binding, 1, key, public))??;
    assert_eq!(replayed, KeyRegistrationOutcomeV1::AlreadyRegistered);
    let stale = store.guarded(|binding| register_owner_signing_key(binding, 0, key, public))?;
    assert_refused(&stale);
    Ok(())
}

#[test]
fn the_lease_fence_holds_exactly_the_stored_generation() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let generation = |value| ConsentLeaseGenerationV1::new(value).ok_or("generation");
    store.guarded(|binding| {
        assert_eq!(
            require_lease_generation(binding, generation(4)?),
            Err(GatewayConsentLeaseErrorV1::LeaseFenced),
            "no generation row is stored yet"
        );
        binding.store().conn.execute_batch(
            "INSERT INTO gateway_consent_lease (singleton, format_version, generation)
             VALUES (1, 1, 4)",
        )?;
        assert_eq!(require_lease_generation(binding, generation(4)?), Ok(()));
        assert_eq!(
            require_lease_generation(binding, generation(5)?),
            Err(GatewayConsentLeaseErrorV1::LeaseFenced)
        );
        assert_eq!(
            require_lease_generation(binding, generation(3)?),
            Err(GatewayConsentLeaseErrorV1::LeaseFenced)
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn the_fence_table_probe_runs_in_the_guarded_transaction() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let ready = store.guarded(require_erasure_fence_table_ready)?;
    assert_eq!(ready, Ok(()));
    let unreadable = store.guarded(|binding| {
        binding
            .store()
            .conn
            .execute_batch("DROP TABLE erasure_fence_rows")?;
        Ok::<_, rusqlite::Error>(require_erasure_fence_table_ready(binding))
    })??;
    assert_eq!(unreadable, Err(ErasureFenceRefusalV1::Unreadable));
    closed(store)
}

#[test]
fn the_qualified_open_validates_the_receipt_and_staging_tables() -> TestResult {
    for repair in [
        "DROP TABLE subject_data_append_receipts",
        "DROP TABLE subject_data_append_receipts;
         CREATE TABLE subject_data_append_receipts (
             operation_key BLOB NOT NULL PRIMARY KEY,
             subject_owner_id TEXT NOT NULL,
             request_digest BLOB NOT NULL,
             event_id TEXT NOT NULL,
             expires_at INTEGER NOT NULL)",
        "DROP TABLE subject_key_staging",
        "DROP TABLE subject_key_staging;
         CREATE TABLE subject_key_staging (
             owner_id TEXT NOT NULL,
             epoch INTEGER NOT NULL,
             store_file_id BLOB NOT NULL,
             PRIMARY KEY (owner_id, epoch))",
    ] {
        let fixture = installed(repair)?;
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable),
            "{repair}"
        );
        assert_eq!(
            fixture.open().err(),
            Some(OwnerStoreBindingErrorV1::Unavailable),
            "the refusal disposed of its connection: {repair}"
        );
    }
    closed(installed("PRAGMA user_version = 0")?.open()?)?;
    Ok(())
}

fn seed_owned_timeline(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    id: &str,
    parent: Option<&str>,
    owner: &str,
) -> TestResult {
    let conn = &binding.store().conn;
    conn.execute(
        "INSERT INTO timelines (id, mode, parent_id, chain_head) VALUES (?1, 'live', ?2, x'00')",
        rusqlite::params![id, parent],
    )?;
    conn.execute(
        "INSERT INTO timeline_owners (timeline_id, owner_id) VALUES (?1, ?2)",
        rusqlite::params![id, owner],
    )?;
    Ok(())
}

fn assert_subject_timeline_refused(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    subject: EntityId,
) {
    assert!(
        matches!(
            subject_root_timeline(binding, subject),
            Err(CoreError::Storage(text)) if text == "subject timeline lookup was refused"
        ),
        "{subject:?}"
    );
}

#[test]
fn the_subject_root_timeline_is_read_inside_the_guarded_transaction() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = EntityId::new();
    let other = EntityId::new();
    let root = TimelineId::new();
    store.guarded(|binding| {
        seed_owned_timeline(binding, &root.to_string(), None, &subject.to_string())?;
        seed_owned_timeline(
            binding,
            &TimelineId::new().to_string(),
            Some(&root.to_string()),
            &subject.to_string(),
        )?;
        seed_owned_timeline(
            binding,
            &TimelineId::new().to_string(),
            None,
            &other.to_string(),
        )?;
        assert_eq!(subject_root_timeline(binding, subject)?, root);
        assert_subject_timeline_refused(binding, EntityId::new());
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    store.guarded(|binding| {
        assert_eq!(subject_root_timeline(binding, subject)?, root);
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

fn timeline_count(binding: &mut ProtectedStoreFileBindingV1<'_>) -> Result<i64, CoreError> {
    binding
        .store()
        .conn
        .query_row("SELECT count(*) FROM timelines", [], |row| row.get(0))
        .map_err(|_| CoreError::Storage("count refused".to_owned()))
}

#[test]
fn an_added_root_makes_the_subjects_root_lookup_refuse() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = EntityId::new();
    store.guarded(|binding| {
        let first = add_owned_root_timeline(binding, subject)?;
        assert_eq!(subject_root_timeline(binding, subject)?, first);
        let second = add_owned_root_timeline(binding, subject)?;
        assert_ne!(first, second);
        assert_subject_timeline_refused(binding, subject);
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

#[test]
fn a_failed_root_add_leaves_no_timeline_row_behind() -> TestResult {
    let (_fixture, mut store) = opened()?;
    store.guarded(|binding| {
        let before = timeline_count(binding)?;
        binding
            .store()
            .conn
            .execute_batch("DROP TABLE timeline_owners")
            .map_err(|_| CoreError::Storage("drop refused".to_owned()))?;
        assert!(matches!(
            add_owned_root_timeline(binding, EntityId::new()),
            Err(CoreError::Storage(text)) if text == "timeline write was refused"
        ));
        assert_eq!(timeline_count(binding)?, before);
        Ok::<_, CoreError>(())
    })??;
    Ok(())
}

#[test]
fn a_timeline_exists_when_the_store_holds_it() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let root = TimelineId::new();
    store.guarded(|binding| {
        let owner = EntityId::new().to_string();
        seed_owned_timeline(binding, &root.to_string(), None, &owner)?;
        assert!(timeline_exists(binding, root)?);
        assert!(!timeline_exists(binding, TimelineId::new())?);
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn an_unreadable_timeline_table_refuses_the_existence_lookup() -> TestResult {
    let (_fixture, mut store) = opened()?;
    store.guarded(|binding| {
        binding.store().conn.execute_batch("DROP TABLE timelines")?;
        assert!(matches!(
            timeline_exists(binding, TimelineId::new()),
            Err(CoreError::Storage(text)) if text == "timeline lookup was refused"
        ));
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn a_subject_owning_a_second_imported_style_root_is_refused() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = EntityId::new();
    store.guarded(|binding| {
        for _ in 0..2 {
            seed_owned_timeline(
                binding,
                &TimelineId::new().to_string(),
                None,
                &subject.to_string(),
            )?;
        }
        assert_subject_timeline_refused(binding, subject);
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}

#[test]
fn an_unparsable_or_unreadable_timeline_row_is_refused() -> TestResult {
    let (_fixture, mut store) = opened()?;
    let subject = EntityId::new();
    store.guarded(|binding| {
        seed_owned_timeline(binding, "not-a-timeline-id", None, &subject.to_string())?;
        assert_subject_timeline_refused(binding, subject);
        binding
            .store()
            .conn
            .execute_batch("DROP TABLE timeline_owners")?;
        assert_subject_timeline_refused(binding, subject);
        Ok::<_, Box<dyn std::error::Error>>(())
    })??;
    Ok(())
}
