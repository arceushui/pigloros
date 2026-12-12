#![cfg(any(test, feature = "test-support"))]
//! The matrix's durable store wrapper keeps what the traits leave out of
//! their calls (the bound file identity and the subject's Timeline) and
//! refuses what the durable store refuses.

use pos_crypto::subject_nonce_ledger::{SubjectNonceLedgerRowV1, SubjectNonceLedgerV1};
use pos_owner_adapter::enrollment::{EnrollmentStore, RegistrationError, SubjectKeyRegistration};
use pos_owner_adapter::unlock::UnlockStore;

use super::{
    entity, owner, timeline, DurableEnrollmentStore, Registered, Sandbox, SubjectId, TestResult,
    FILE, OTHER, REGISTRY, SUBJECT,
};

const DIGEST: [u8; 32] = [3; 32];
const UNCONFIRMED: RegistrationError = RegistrationError::Unconfirmed(REGISTRY);

fn store(subjects: &[SubjectId]) -> TestResult<DurableEnrollmentStore> {
    Ok(DurableEnrollmentStore::new(
        FILE,
        subjects
            .iter()
            .map(|subject| (entity(*subject), timeline(*subject))),
    )?)
}

fn registration(epoch: u64) -> SubjectKeyRegistration {
    SubjectKeyRegistration {
        owner_id: owner(SUBJECT),
        subject_id: entity(SUBJECT),
        epoch,
        root_material_digest: DIGEST,
    }
}

#[test]
fn the_store_file_bytes_are_the_snl1_encoding_of_the_file_identity() -> TestResult {
    let ledger = SubjectNonceLedgerV1::new(vec![SubjectNonceLedgerRowV1 {
        owner_id: owner(SUBJECT),
        epoch: 1,
        root_material_digest: DIGEST,
        store_file_id: FILE.id,
        data_next: 1,
        bootstrap_next: 1,
    }])?;
    assert!(ledger
        .as_bytes()
        .windows(FILE.bytes.len())
        .any(|window| window == FILE.bytes.as_slice()));
    Ok(())
}

#[test]
fn a_subject_without_a_timeline_is_refused_by_every_read_of_the_registry() -> TestResult {
    let mut store = store(&[OTHER])?;
    assert_eq!(
        store.registry_epoch_ceiling(&owner(SUBJECT), entity(SUBJECT)),
        Err(REGISTRY)
    );
    assert_eq!(store.register(&registration(1)), Err(UNCONFIRMED));
    assert_eq!(
        store.registered_root_material_digest(&owner(SUBJECT), entity(SUBJECT), 1),
        Err(REGISTRY)
    );
    Ok(())
}

#[test]
fn a_staging_record_names_the_bound_file_and_is_deleted_idempotently() -> TestResult {
    let mut store = store(&[SUBJECT])?;
    assert_eq!(
        store.commit_staging_record(&owner(SUBJECT), entity(SUBJECT), 1),
        Ok(FILE.id)
    );
    assert_eq!(
        store.commit_staging_record(&owner(SUBJECT), entity(SUBJECT), 1),
        Err(REGISTRY)
    );
    assert_eq!(store.staging_records()?, [(owner(SUBJECT), 1)]);
    assert_eq!(store.delete_staging_record(&owner(SUBJECT), 1), Ok(()));
    assert_eq!(store.delete_staging_record(&owner(SUBJECT), 1), Ok(()));
    assert!(store.staging_records()?.is_empty());
    Ok(())
}

#[test]
fn the_staged_ceiling_reads_the_record_of_the_bound_store() -> TestResult {
    let mut store = store(&[SUBJECT])?;
    assert_eq!(
        store.staged_epoch_ceiling(&owner(SUBJECT), 1),
        Err(REGISTRY)
    );
    assert_eq!(
        store.commit_staging_record(&owner(SUBJECT), entity(SUBJECT), 1),
        Ok(FILE.id)
    );
    assert_eq!(store.staged_epoch_ceiling(&owner(SUBJECT), 1), Ok(0));
    assert_eq!(
        store.staged_epoch_ceiling(&owner(SUBJECT), 2),
        Err(REGISTRY)
    );
    Ok(())
}

#[test]
fn registering_consumes_the_record_and_raises_the_ceiling() -> TestResult {
    let mut store = store(&[SUBJECT])?;
    let subject = entity(SUBJECT);
    assert_eq!(
        store.registry_epoch_ceiling(&owner(SUBJECT), subject),
        Ok(0)
    );
    assert_eq!(store.register(&registration(1)), Err(UNCONFIRMED));
    assert_eq!(
        store.commit_staging_record(&owner(SUBJECT), entity(SUBJECT), 1),
        Ok(FILE.id)
    );
    assert_eq!(store.register(&registration(1)), Ok(()));
    assert!(store.staging_records()?.is_empty());
    assert_eq!(
        store.registrations()?,
        [Registered {
            owner_id: owner(SUBJECT),
            epoch: 1,
            root_material_digest: DIGEST,
        }]
    );
    assert_eq!(
        store.registry_epoch_ceiling(&owner(SUBJECT), subject),
        Ok(1)
    );
    assert_eq!(
        store.registered_root_material_digest(&owner(SUBJECT), subject, 1),
        Ok(DIGEST)
    );
    assert_eq!(
        store.registered_root_material_digest(&owner(SUBJECT), subject, 2),
        Err(REGISTRY)
    );
    Ok(())
}

#[test]
fn a_reopened_store_keeps_its_staging_record_and_registration() -> TestResult {
    let sandbox = Sandbox::new()?;
    let path = sandbox.0.join("owner.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let timelines = [(entity(SUBJECT), timeline(SUBJECT))];
    let mut first = DurableEnrollmentStore::create(path, FILE, timelines)?;
    assert_eq!(
        first.commit_staging_record(&owner(SUBJECT), entity(SUBJECT), 1),
        Ok(FILE.id)
    );
    drop(first);

    // A restart after P3 step 3 finds the record and no registration.
    let mut second = DurableEnrollmentStore::reopen(path, FILE, timelines)?;
    assert_eq!(second.staging_records()?, [(owner(SUBJECT), 1)]);
    assert!(second.registrations()?.is_empty());
    assert_eq!(second.register(&registration(1)), Ok(()));
    drop(second);

    // A restart after step 6 finds the registration and no record.
    let mut third = DurableEnrollmentStore::reopen(path, FILE, timelines)?;
    assert!(third.staging_records()?.is_empty());
    assert_eq!(
        third.registered_root_material_digest(&owner(SUBJECT), entity(SUBJECT), 1),
        Ok(DIGEST)
    );
    assert_eq!(
        third.registry_epoch_ceiling(&owner(SUBJECT), entity(SUBJECT)),
        Ok(1)
    );
    Ok(())
}

#[test]
fn a_registered_owner_cannot_read_another_subjects_fingerprint() -> TestResult {
    let mut store = store(&[SUBJECT, OTHER])?;
    assert_eq!(
        store.commit_staging_record(&owner(SUBJECT), entity(SUBJECT), 1),
        Ok(FILE.id)
    );
    assert_eq!(store.register(&registration(1)), Ok(()));
    assert_eq!(
        store.registered_root_material_digest(&owner(SUBJECT), entity(OTHER), 1),
        Err(REGISTRY)
    );
    Ok(())
}

#[test]
fn the_nil_subject_has_no_owner_and_is_refused_by_the_registry() -> TestResult {
    let mut store = store(&[SUBJECT])?;
    assert_eq!(
        store.registered_root_material_digest(
            &owner(SUBJECT),
            pos_core::EntityId::from_ulid(ulid::Ulid::nil()),
            1
        ),
        Err(REGISTRY)
    );
    Ok(())
}
