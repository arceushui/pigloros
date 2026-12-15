use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use pos_core::{
    ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, KeyRegistryStateV1, TimelineMeta,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::owner_store_adapters::commit_key_staging_record;

use pos_store::sqlite::SqliteStore;

use super::*;
use crate::root::{OwnerRootPathsV1, OwnerRootV1};

mod race;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";
const DIGEST: [u8; 32] = [7; 32];
const DEFINITE: RegistrationError = RegistrationError::Refused(REGISTRY);
const UNCONFIRMED: RegistrationError = RegistrationError::Unconfirmed(REGISTRY);

struct Fixture {
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

impl Fixture {
    fn paths(&self) -> OwnerRootPathsV1<'_> {
        OwnerRootPathsV1 {
            state_directory: self.state.path(),
            database_directory: self.database.path(),
            main_basename: MAIN,
        }
    }
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn open_path(path: &Path) -> TestResult<SqliteStore> {
    Ok(SqliteStore::open(path.to_str().ok_or("path")?)?)
}

fn bind_mode(store: &mut SqliteStore) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("stores-test", [3; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    Ok(())
}

fn seed_timelines(store: &mut SqliteStore, owners: &[EntityId]) -> TestResult {
    for owner in owners {
        store.create_timeline_with_meta(TimelineMeta::root_owned("subject", *owner))?;
    }
    Ok(())
}

fn prepare_store(store: &mut SqliteStore) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    bind_mode(store)
}

fn seed_store(store: &mut SqliteStore, owners: &[EntityId]) -> TestResult {
    prepare_store(store)?;
    seed_timelines(store, owners)
}

fn create_store(path: &Path, owners: &[EntityId]) -> TestResult {
    let mut store = open_path(path)?;
    seed_store(&mut store, owners)?;
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

/// An installed store, bound to a mode, with an empty P1 registry and one
/// root Timeline for each of `owners`.
fn installed(owners: &[EntityId]) -> TestResult<Fixture> {
    let fixture = Fixture {
        state: private_directory()?,
        database: private_directory()?,
    };
    create_store(&fixture.database.path().join(MAIN), owners)?;
    install_owner_store_namespace_v1(fixture.database.path(), MAIN)?;
    Ok(fixture)
}

fn registration(subject_id: EntityId, epoch: u64) -> TestResult<SubjectKeyRegistration> {
    Ok(SubjectKeyRegistration {
        owner_id: subject_owner_id(subject_id)?.as_str().to_owned(),
        subject_id,
        epoch,
        root_material_digest: DIGEST,
    })
}

#[test]
fn enrollment_stages_registers_and_unlock_reads_the_registered_root() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let file_id = root.seams().store.store_file_id();
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert_eq!(
        stores.commit_staging_record(owner_id, subject, 1),
        Ok(file_id)
    );
    assert_eq!(
        stores.commit_staging_record(owner_id, subject, 1),
        Err(REGISTRY)
    );
    assert_eq!(stores.staged_epoch_ceiling(owner_id, 1), Ok(0));
    assert_eq!(stores.register(&request), Ok(()));
    assert_eq!(stores.register(&request), Err(UNCONFIRMED));
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(1));
    assert_eq!(
        stores.registered_root_material_digest(owner_id, subject, 1),
        Ok(DIGEST)
    );
    assert_eq!(
        stores.registered_root_material_digest(owner_id, subject, 2),
        Err(REGISTRY)
    );
    root.close()?;
    assert_eq!(OwnerRootV1::compose(&fixture.paths())?.close(), Ok(()));
    Ok(())
}

#[test]
fn unlock_reads_the_registered_root_through_a_fresh_store_handle() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    let mut enrolling = QualifiedOwnerStores::new(root.seams().store);
    assert_eq!(enrolling.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert!(enrolling
        .commit_staging_record(owner_id, subject, 1)
        .is_ok());
    assert_eq!(enrolling.register(&request), Ok(()));
    let mut unlocking = QualifiedOwnerStores::new(root.seams().store);
    assert_eq!(
        unlocking.registered_root_material_digest(owner_id, subject, 1),
        Ok(DIGEST)
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_deleted_staging_record_cannot_register_and_deleting_twice_succeeds() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert!(stores.commit_staging_record(owner_id, subject, 1).is_ok());
    assert_eq!(stores.delete_staging_record(owner_id, 1), Ok(()));
    assert_eq!(stores.delete_staging_record(owner_id, 1), Ok(()));
    assert_eq!(stores.staged_epoch_ceiling(owner_id, 1), Err(REGISTRY));
    assert_eq!(stores.register(&request), Err(UNCONFIRMED));
    assert_eq!(
        stores.delete_staging_record("not-a-subject", 1),
        Err(REGISTRY)
    );
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    root.close()?;
    Ok(())
}

#[test]
fn a_subject_without_a_timeline_refuses_enrollment() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    assert_eq!(
        stores.registry_epoch_ceiling(owner_id, subject),
        Err(REGISTRY)
    );
    assert_eq!(
        stores.commit_staging_record(owner_id, subject, 1),
        Err(REGISTRY)
    );
    assert_eq!(stores.register(&request), Err(DEFINITE));
    root.close()?;
    Ok(())
}

#[test]
fn a_subject_owning_a_second_imported_style_root_refuses_enrollment() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject, subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    assert_eq!(
        stores.registry_epoch_ceiling(&request.owner_id, subject),
        Err(REGISTRY)
    );
    assert_eq!(
        stores.commit_staging_record(&request.owner_id, subject, 1),
        Err(REGISTRY)
    );
    assert_eq!(stores.register(&request), Err(DEFINITE));
    root.close()?;
    Ok(())
}

#[test]
fn registration_needs_the_root_that_the_epoch_step_resolved() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    assert_eq!(
        stores.commit_staging_record(owner_id, subject, 1),
        Err(REGISTRY)
    );
    assert_eq!(stores.register(&request), Err(DEFINITE));
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert!(stores.commit_staging_record(owner_id, subject, 1).is_ok());
    assert_eq!(stores.register(&request), Ok(()));
    root.close()?;
    Ok(())
}

#[test]
fn a_refused_epoch_step_forgets_the_root_it_resolved_before() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert!(stores.commit_staging_record(owner_id, subject, 1).is_ok());
    assert_eq!(
        stores.registry_epoch_ceiling(owner_id, EntityId::new()),
        Err(REGISTRY)
    );
    assert_eq!(stores.register(&request), Err(DEFINITE));
    root.close()?;
    Ok(())
}

#[test]
fn a_root_that_changed_since_the_epoch_step_refuses_before_any_write() -> TestResult {
    let subject = EntityId::new();
    let moved = EntityId::new();
    let several = EntityId::new();
    let fixture = installed(&[subject, moved, several, several])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    let owner_id = request.owner_id.as_str();
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert_eq!(
        stores.commit_staging_record(owner_id, moved, 1),
        Err(REGISTRY)
    );
    assert!(stores.commit_staging_record(owner_id, subject, 1).is_ok());
    for other in [moved, several] {
        let changed = SubjectKeyRegistration {
            subject_id: other,
            ..request.clone()
        };
        assert_eq!(stores.register(&changed), Err(DEFINITE));
    }
    assert_eq!(stores.staged_epoch_ceiling(owner_id, 1), Ok(0));
    assert_eq!(stores.register(&request), Ok(()));
    root.close()?;
    Ok(())
}

#[test]
fn a_first_enrollment_registers_only_while_the_owner_holds_no_live_key() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let first = registration(subject, 1)?;
    let second = registration(subject, 2)?;
    let third = SubjectKeyRegistration {
        root_material_digest: [8; 32],
        ..registration(subject, 3)?
    };
    let owner_id = first.owner_id.as_str();
    let mut stores = QualifiedOwnerStores::first_enrollment(root.seams().store);
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(0));
    assert!(stores.commit_staging_record(owner_id, subject, 1).is_ok());
    assert_eq!(stores.register(&first), Ok(()));
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(1));
    assert!(stores.commit_staging_record(owner_id, subject, 2).is_ok());
    assert_eq!(stores.register(&second), Err(DEFINITE));
    assert_eq!(stores.registry_epoch_ceiling(owner_id, subject), Ok(1));
    assert_eq!(stores.staged_epoch_ceiling(owner_id, 2), Ok(1));
    let mut additional = QualifiedOwnerStores::new(root.seams().store);
    assert_eq!(additional.registry_epoch_ceiling(owner_id, subject), Ok(1));
    assert!(additional
        .commit_staging_record(owner_id, subject, 3)
        .is_ok());
    assert_eq!(additional.register(&third), Ok(()));
    root.close()?;
    Ok(())
}

#[test]
fn p5_reads_the_recorded_root_while_the_subject_owns_several_roots() -> TestResult {
    let subject = EntityId::new();
    let fixture = installed(&[subject, subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let owner_id = subject_owner_id(subject)?.as_str().to_owned();
    assert_eq!(
        stores.registry_epoch_ceiling(&owner_id, subject),
        Err(REGISTRY)
    );
    stores
        .store
        .guarded(|binding| commit_key_staging_record(binding, &owner_id, 1, TimelineId::new()))
        .map_err(|_| "guard")??;
    assert_eq!(stores.staged_epoch_ceiling(&owner_id, 1), Ok(0));
    assert_eq!(stores.delete_staging_record(&owner_id, 1), Ok(()));
    assert_eq!(stores.staged_epoch_ceiling(&owner_id, 1), Err(REGISTRY));
    root.close()?;
    Ok(())
}

#[test]
fn registration_refuses_a_root_other_than_the_one_resolved_first() {
    let first = TimelineId::new();
    assert!(same_root(Some(first), first).is_ok());
    assert!(same_root(Some(first), TimelineId::new()).is_err());
    assert!(same_root(None, first).is_err());
}

#[test]
fn unlock_refuses_an_owner_id_that_is_not_the_subjects() -> TestResult {
    let subject = EntityId::new();
    let other = EntityId::new();
    let fixture = installed(&[subject, other])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let mut stores = QualifiedOwnerStores::new(root.seams().store);
    let request = registration(subject, 1)?;
    assert_eq!(
        stores.registry_epoch_ceiling(&request.owner_id, subject),
        Ok(0)
    );
    assert!(stores
        .commit_staging_record(&request.owner_id, subject, 1)
        .is_ok());
    assert_eq!(stores.register(&request), Ok(()));
    assert_eq!(
        stores.registered_root_material_digest(&request.owner_id, other, 1),
        Err(REGISTRY)
    );
    assert_eq!(
        stores.registered_root_material_digest(&request.owner_id, subject, 1),
        Ok(DIGEST)
    );
    root.close()?;
    Ok(())
}
