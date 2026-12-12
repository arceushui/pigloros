use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use pos_core::{
    ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, KeyRegistryStateV1, TimelineMeta,
};
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::fake::honest::{HonestConfig, HonestPage};
use pos_owner_bridge::fake::host::{FakeLoopback, FakeStore};
use pos_owner_bridge::fake::stepper::FakeHost;
use pos_owner_bridge::fake::surface::{FakeSurface, SurfaceConfig};
use pos_owner_bridge::{BridgeConfig, BridgeError, OwnerBridge};
use pos_owner_bridge_codec::SubjectId;
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::owner_store_adapters::{
    add_owned_root_timeline, commit_key_staging_record, key_lifecycle, read_key_staging_records,
};
use pos_store::sqlite::subject_key_staging::SubjectKeyLifecycleV1;
use ulid::Ulid;

use crate::enrollment::OwnerEnrollmentAdapter;
use pos_store::sqlite::SqliteStore;

use super::*;
use crate::root::{OwnerRootPathsV1, OwnerRootV1};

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

const CREDENTIAL_ID: [u8; 2] = [0x80, 0x81];

/// The qualified stores, with a second owned root added for the subject right
/// after the staging record commits, as a concurrent Gateway writer would.
struct RacingStores<'a> {
    inner: QualifiedOwnerStores<'a>,
}

impl EnrollmentStore for RacingStores<'_> {
    fn registry_epoch_ceiling(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
    ) -> Result<u64, OwnerError> {
        self.inner.registry_epoch_ceiling(owner_id, subject_id)
    }

    fn staged_epoch_ceiling(&mut self, owner_id: &str, epoch: u64) -> Result<u64, OwnerError> {
        self.inner.staged_epoch_ceiling(owner_id, epoch)
    }

    fn commit_staging_record(
        &mut self,
        owner_id: &str,
        subject_id: EntityId,
        epoch: u64,
    ) -> Result<SubjectStoreFileIdV1, OwnerError> {
        self.inner
            .commit_staging_record(owner_id, subject_id, epoch)
            .and_then(|file_id| add_root(self.inner.store, subject_id).map(|()| file_id))
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        self.inner.register(registration)
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.inner.delete_staging_record(owner_id, epoch)
    }
}

fn add_root(store: &mut QualifiedSqliteStoreV1, subject: EntityId) -> Result<(), OwnerError> {
    store
        .guarded(|binding| add_owned_root_timeline(binding, subject))
        .ok()
        .and_then(Result::ok)
        .ok_or(REGISTRY)
        .map(|_timeline| ())
}

fn honest_bridge() -> TestResult<OwnerBridge<FakeHost, FakeRandom, FakeClock>> {
    let clock = FakeClock::start();
    let loopback = FakeLoopback::default();
    let page = HonestPage::new(HonestConfig::standard(&CREDENTIAL_ID))
        .ok()
        .ok_or("the fixture page refused its configuration")?;
    let surface = FakeSurface::new(
        clock.clone(),
        loopback.clone(),
        Box::new(page),
        SurfaceConfig::default(),
    );
    let host = FakeHost::new(clock.clone(), surface, loopback, FakeStore::default());
    Ok(OwnerBridge::new(
        host,
        FakeRandom::seeded(1),
        clock,
        BridgeConfig::default(),
    ))
}

fn racing_enrollment(
    root: &mut OwnerRootV1,
    subject_id: SubjectId,
) -> TestResult<Result<(), BridgeError>> {
    let seams = root.seams();
    if crate::enrollment::read_ledger(seams.lock).is_none() {
        crate::enrollment::write_ledger(seams.lock, &SubjectNonceLedgerV1::new(Vec::new())?)
            .map_err(|_| "ledger")?;
    }
    let stores = RacingStores {
        inner: QualifiedOwnerStores::new(seams.store),
    };
    let mut adapter =
        OwnerEnrollmentAdapter::open(seams.lock, subject_id, None, stores, FakeRandom::seeded(5))?;
    let context = adapter.context().clone();
    let outcome = honest_bridge()?.enroll(&context, &mut adapter);
    Ok(outcome)
}

/// The artifact count, SNL1 row count and staging record count that remain,
/// and the lifecycle of the enrolled epoch.
fn leftovers(
    root: &mut OwnerRootV1,
    owner_id: &str,
) -> TestResult<(usize, usize, usize, SubjectKeyLifecycleV1)> {
    let seams = root.seams();
    let artifacts = seams.lock.list_and_read_subject_key_artifacts()?.len();
    let rows = crate::enrollment::read_ledger(seams.lock)
        .ok_or("ledger")?
        .rows()
        .count();
    let (records, lifecycle) = seams
        .store
        .guarded(|binding| {
            Ok::<_, CoreError>((
                read_key_staging_records(binding)?.len(),
                key_lifecycle(binding, owner_id, 1)?,
            ))
        })
        .map_err(|_| "guard")??;
    Ok((artifacts, rows, records, lifecycle))
}

#[test]
fn a_second_root_between_steps_2_and_6_is_refused_and_p5_removes_the_attempt() -> TestResult {
    let subject_id = SubjectId::from_bytes([0x10; 16]);
    let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
    let owner_id = subject_owner_id(subject)?.as_str().to_owned();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    assert_eq!(
        racing_enrollment(&mut root, subject_id)?,
        Err(BridgeError::Owner(REGISTRY))
    );
    assert_eq!(
        leftovers(&mut root, &owner_id)?,
        (0, 0, 0, SubjectKeyLifecycleV1::Absent)
    );
    root.close()?;
    Ok(())
}
