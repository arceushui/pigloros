#![cfg(any(test, feature = "test-support"))]

use std::cell::{Cell, RefCell};
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use pos_core::{
    EntityId, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, KeyIdentityV1, KeyRegistryStateV1,
    KeyRoleV1, PublicKey, TimelineMeta,
};
use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_owner_bridge::encryptor_lock::state_dir::OwnerStateBase;
use pos_owner_bridge::fake::buffers::Buffers;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::fake::honest::{CreatePrf, HonestConfig, HonestPage};
use pos_owner_bridge::fake::host::{FakeLoopback, FakeStore};
use pos_owner_bridge::fake::stepper::FakeHost;
use pos_owner_bridge::fake::surface::{FakeSurface, HookPhase, HostOp, PageModel, SurfaceConfig};
use pos_owner_bridge::{BridgeConfig, OwnerError, OwnerErrorKind};
use pos_store::owner_store_admission::OwnerStoreAdmissionV1;
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::owner_store_interlock::OwnerStoreFileInterlockV1;
use pos_store::sqlite::SqliteStore;
use pos_store::subject_data_consumer::SubjectKeyringV1;

use super::*;
use crate::root::{OwnerRootPathsV1, OwnerRootV1};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Bridge = OwnerBridge<FakeHost, FakeRandom, FakeClock>;

const MAIN: &str = "store.db";
const FIRST: [u8; 2] = [0x80, 0x81];
const SECOND: [u8; 2] = [0x82, 0x83];
const THIRD: [u8; 2] = [0x84, 0x85];
const ROTATE: Enrollment = Enrollment::Rotation { active_epoch: 1 };
const REGISTRY: BridgeError = BridgeError::Owner(OwnerError::new(OwnerErrorKind::Registry));
const WRAP: BridgeError = BridgeError::Owner(OwnerError::new(OwnerErrorKind::Wrap));

struct Fixture {
    subject: EntityId,
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let fixture = Self::empty()?;
        fixture.provision()?;
        Ok(fixture)
    }

    fn empty() -> TestResult<Self> {
        Ok(Self {
            subject: EntityId::new(),
            state: private_directory()?,
            database: private_directory()?,
        })
    }

    fn provision(&self) -> TestResult {
        create_store(&self.database.path().join(MAIN), self.subject)?;
        install_owner_store_namespace_v1(self.database.path(), MAIN)?;
        DirBuilder::new().mode(0o700).create(self.leaf())?;
        self.write_empty_ledger()
    }

    fn write_empty_ledger(&self) -> TestResult {
        self.write_ledger(SubjectNonceLedgerV1::new(Vec::new())?.as_bytes())
    }

    fn paths(&self) -> OwnerRootPathsV1<'_> {
        OwnerRootPathsV1 {
            state_base: OwnerStateBase::Directory(self.state.path().to_path_buf()),
            database_directory: self.database.path(),
            main_basename: MAIN,
        }
    }

    fn leaf(&self) -> std::path::PathBuf {
        self.state.path().join("pigloros")
    }

    fn write_ledger(&self, bytes: &[u8]) -> TestResult {
        let path = self.leaf().join("subject-nonce-ledger.v1");
        fs::write(&path, bytes)?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn subject_id(&self) -> SubjectId {
        SubjectId::from_bytes(self.subject.inner().to_bytes())
    }

    fn artifacts(&self) -> usize {
        fs::read_dir(self.leaf().join("subject-keys.v1")).map_or(0, Iterator::count)
    }
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn open_new(path: &Path) -> TestResult<SqliteStore> {
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    Ok(store)
}

fn bind_mode(store: &mut SqliteStore) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("ceremony-test", [3; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    Ok(())
}

fn create_store(path: &Path, subject: EntityId) -> TestResult {
    let mut store = open_new(path)?;
    bind_mode(&mut store)?;
    store.create_timeline_with_meta(TimelineMeta::root_owned("subject", subject))?;
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

fn built(credential: &[u8], start_counter: u32) -> Result<Bridge, BridgeError> {
    built_over(credential, (start_counter, CreatePrf::Returned), |page| {
        Box::new(page)
    })
}

fn built_over(
    credential: &[u8],
    (start_counter, create_prf): (u32, CreatePrf),
    wrap: impl FnOnce(HonestPage) -> Box<dyn PageModel>,
) -> Result<Bridge, BridgeError> {
    let clock = FakeClock::start();
    let loopback = FakeLoopback::default();
    let mut config = HonestConfig::standard(credential);
    config.start_counter = start_counter;
    config.create_prf = create_prf;
    let page = HonestPage::new(config).ok().ok_or(REGISTRY)?;
    let surface = FakeSurface::new(
        clock.clone(),
        loopback.clone(),
        wrap(page),
        SurfaceConfig::default(),
    );
    Ok(OwnerBridge::new(
        FakeHost::new(clock.clone(), surface, loopback, FakeStore::default()),
        FakeRandom::seeded(1),
        clock,
        BridgeConfig::default(),
    ))
}

fn enroll(
    seams: &mut OwnerRootSeamsV1<'_>,
    (subject, enrollment): (SubjectId, Enrollment),
    credential: &[u8],
) -> Result<(), BridgeError> {
    enroll_subject(
        seams,
        subject,
        enrollment,
        FakeRandom::seeded(u64::from(credential[0])),
        || built(credential, 0),
    )
}

fn keyring(subject: EntityId) -> TestResult<SubjectKeyringV1> {
    Ok(SubjectKeyringV1::new(
        subject,
        KeyIdentityV1::new("piglor-owner", KeyRoleV1::TimelineIntegritySigning, 1),
        PublicKey::from_bytes([9; 32]),
    )?)
}

fn with_root(
    fixture: &Fixture,
    body: impl FnOnce(&mut OwnerRootSeamsV1<'_>) -> TestResult,
) -> TestResult {
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let outcome = body(&mut root.seams());
    root.close()?;
    outcome
}

#[test]
fn an_enrollment_takes_the_next_epoch_and_stores_its_artifacts() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        assert_eq!(fixture.artifacts(), 0);
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        assert_eq!(fixture.artifacts(), 2);
        assert_eq!(enroll(seams, (subject, ROTATE), &SECOND), Ok(()));
        assert_eq!(fixture.artifacts(), 4);
        Ok(())
    })
}

#[test]
fn a_rotation_of_an_epoch_that_is_not_active_is_refused() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        let stale = Enrollment::Rotation { active_epoch: 2 };
        assert_eq!(enroll(seams, (subject, stale), &FIRST), Err(REGISTRY));
        assert_eq!(fixture.artifacts(), 0);
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        assert_eq!(enroll(seams, (subject, stale), &SECOND), Err(REGISTRY));
        assert_eq!(fixture.artifacts(), 2);
        assert_eq!(enroll(seams, (subject, ROTATE), &SECOND), Ok(()));
        assert_eq!(enroll(seams, (subject, ROTATE), &THIRD), Err(REGISTRY));
        assert_eq!(fixture.artifacts(), 4);
        Ok(())
    })
}

#[test]
fn a_first_enrollment_of_an_enrolled_subject_is_refused_and_leaves_its_key() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        assert_eq!(fixture.artifacts(), 2);
        assert_eq!(
            enroll(seams, (subject, Enrollment::First), &SECOND),
            Err(REGISTRY)
        );
        assert_eq!(fixture.artifacts(), 2);
        assert_eq!(enroll(seams, (subject, ROTATE), &SECOND), Ok(()));
        assert_eq!(fixture.artifacts(), 4);
        Ok(())
    })
}

#[test]
fn a_failing_bridge_builder_enrolls_nothing() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        let calls = Cell::new(0);
        let refused = enroll_subject(
            seams,
            subject,
            Enrollment::First,
            FakeRandom::seeded(5),
            || {
                calls.set(calls.get() + 1);
                Err::<Bridge, _>(WRAP)
            },
        );
        assert_eq!(refused, Err(WRAP));
        assert_eq!(calls.get(), 1);
        assert_eq!(fixture.artifacts(), 0);
        Ok(())
    })
}

#[test]
fn the_bridge_is_not_built_when_an_enrollment_does_not_open() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        fixture.write_ledger(b"not a ledger")?;
        let calls = Cell::new(0);
        let refused = enroll_subject(
            seams,
            subject,
            Enrollment::First,
            FakeRandom::seeded(5),
            || {
                calls.set(calls.get() + 1);
                built(&FIRST, 0)
            },
        );
        assert_eq!(refused, Err(REGISTRY));
        assert_eq!(calls.get(), 0);
        Ok(())
    })
}

#[test]
fn an_unlock_returns_the_enrolled_root_for_its_epoch() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        let entry = unlock_subject(seams, subject, 1, || built(&FIRST, 1))?;
        assert_eq!(entry.wrap().params().epoch, 1);
        let mut keys = keyring(fixture.subject)?;
        assert_eq!(entry.install_into(&mut keys), Ok(keys.key_identity(1)));
        Ok(())
    })
}

#[test]
fn an_unlock_refuses_an_epoch_that_was_not_enrolled_without_building_the_bridge() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        let calls = Cell::new(0);
        let build = || {
            calls.set(calls.get() + 1);
            built(&FIRST, 1)
        };
        assert_eq!(
            unlock_subject(seams, subject, 1, build).err(),
            Some(REGISTRY)
        );
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        assert_eq!(
            unlock_subject(seams, subject, 2, build).err(),
            Some(REGISTRY)
        );
        assert_eq!(calls.get(), 0);
        Ok(())
    })
}

#[test]
fn an_unlock_with_a_failing_bridge_builder_returns_no_root() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        let calls = Cell::new(0);
        let refused = unlock_subject(seams, subject, 1, || {
            calls.set(calls.get() + 1);
            Err::<Bridge, _>(WRAP)
        });
        assert_eq!(refused.err(), Some(WRAP));
        assert_eq!(calls.get(), 1);
        assert_eq!(fixture.artifacts(), 2);
        Ok(())
    })
}

#[test]
fn an_unlock_whose_authenticator_counter_does_not_advance_returns_no_root() -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        assert_eq!(enroll(seams, (subject, Enrollment::First), &FIRST), Ok(()));
        let calls = Cell::new(0);
        let stale = unlock_subject(seams, subject, 1, || {
            calls.set(calls.get() + 1);
            built(&FIRST, 0)
        });
        assert!(stale.is_err());
        assert_eq!(calls.get(), 1);
        let current = unlock_subject(seams, subject, 1, || built(&FIRST, 1));
        assert!(current.is_ok());
        Ok(())
    })
}

/// Whether another participant could take the filesystem interlock of the
/// store in `database` now.
fn interlock_free(database: &Path) -> bool {
    let admission = OwnerStoreAdmissionV1::new();
    admission.try_enter().is_ok_and(|operation| {
        let free = OwnerStoreFileInterlockV1::try_acquire(&operation, database, MAIN)
            .map(drop)
            .is_ok();
        operation.complete_cleanly();
        free
    })
}

/// An honest page that records, at every message the host posts to it,
/// whether the interlock is free.
struct ProbedPage {
    page: HonestPage,
    database: PathBuf,
    seen: Rc<RefCell<Vec<bool>>>,
}

impl PageModel for ProbedPage {
    fn on_script_start(&mut self, buffers: &mut Buffers, at: Duration) {
        self.page.on_script_start(buffers, at);
    }

    fn on_post(&mut self, buffers: &mut Buffers, now: Duration, pair: usize) {
        self.seen.borrow_mut().push(interlock_free(&self.database));
        self.page.on_post(buffers, now, pair);
    }

    fn advance(&mut self, buffers: &mut Buffers, now: Duration) {
        self.page.advance(buffers, now);
    }

    fn next_activity(&self) -> Option<Duration> {
        self.page.next_activity()
    }

    fn on_host_op(&mut self, buffers: &mut Buffers, now: Duration, op: HostOp, phase: HookPhase) {
        self.page.on_host_op(buffers, now, op, phase);
    }
}

fn probed(
    fixture: &Fixture,
    mode: (u32, CreatePrf),
    seen: &Rc<RefCell<Vec<bool>>>,
) -> Result<Bridge, BridgeError> {
    let (database, seen) = (fixture.database.path().to_path_buf(), Rc::clone(seen));
    built_over(&FIRST, mode, move |page| {
        Box::new(ProbedPage {
            page,
            database,
            seen,
        })
    })
}

/// What the host posts in `ceremonies` ceremonies, all with the interlock free.
///
/// Each ceremony takes two posts: the page listens only some time after its
/// script starts, so the first post is lost and the host posts again when the
/// receipt window passes.
fn free_posts(ceremonies: usize) -> Vec<bool> {
    vec![true; ceremonies * 2]
}

/// Enroll and then unlock under `create_prf`. The enrollment takes
/// `enrolling` ceremonies and leaves the signature counter at
/// `stored_counter`; the unlock takes one.
fn assert_ceremonies_hold_no_interlock(
    create_prf: CreatePrf,
    (enrolling, stored_counter): (usize, u32),
) -> TestResult {
    let fixture = Fixture::new()?;
    let subject = fixture.subject_id();
    with_root(&fixture, |seams| {
        let enrolled = Rc::new(RefCell::new(Vec::new()));
        enroll_subject(
            seams,
            subject,
            Enrollment::First,
            FakeRandom::seeded(u64::from(FIRST[0])),
            || probed(&fixture, (0, create_prf), &enrolled),
        )?;
        let unlocked = Rc::new(RefCell::new(Vec::new()));
        unlock_subject(seams, subject, 1, || {
            probed(&fixture, (stored_counter, create_prf), &unlocked)
        })?;
        assert_eq!(*enrolled.borrow(), free_posts(enrolling));
        assert_eq!(*unlocked.borrow(), free_posts(1));
        Ok(())
    })
}

#[test]
fn the_probe_sees_a_held_interlock() -> TestResult {
    let fixture = Fixture::new()?;
    let database = fixture.database.path();
    let admission = OwnerStoreAdmissionV1::new();
    let operation = admission.try_enter().ok().ok_or("admission refused")?;
    let held = OwnerStoreFileInterlockV1::try_acquire(&operation, database, MAIN)?;
    assert!(!interlock_free(database));
    drop(held);
    operation.complete_cleanly();
    assert!(interlock_free(database));
    Ok(())
}

#[test]
fn no_ceremony_message_is_exchanged_while_the_owner_holds_the_interlock() -> TestResult {
    // Creation, then the confirmation assertion.
    assert_ceremonies_hold_no_interlock(CreatePrf::Returned, (2, 1))
}

/// The path of an authenticator that only enables the PRF at creation: the
/// enrollment takes an assertion to read it before the confirmation one.
#[test]
fn no_source_assertion_message_is_exchanged_while_the_owner_holds_the_interlock() -> TestResult {
    assert_ceremonies_hold_no_interlock(CreatePrf::EnabledOnly, (3, 2))
}
