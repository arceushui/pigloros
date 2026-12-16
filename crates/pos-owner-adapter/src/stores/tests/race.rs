#![cfg(any(test, feature = "test-support"))]
//! Enrollment through the qualified stores while a second root appears.

use std::cell::Cell;

use pos_crypto::subject_nonce_ledger::SubjectNonceLedgerV1;
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::fake::honest::{HonestConfig, HonestPage};
use pos_owner_bridge::fake::host::{FakeLoopback, FakeStore};
use pos_owner_bridge::fake::stepper::FakeHost;
use pos_owner_bridge::fake::surface::{FakeSurface, SurfaceConfig};
use pos_owner_bridge::{BridgeConfig, BridgeError, OwnerBridge};
use pos_owner_bridge_codec::SubjectId;
use pos_store::sqlite::owner_store_adapters::{
    add_owned_root_timeline, commit_key_staging_record, destroy_subject_key, key_lifecycle,
    read_key_staging_records, register_staged_key, subject_root_timeline,
};
use pos_store::sqlite::subject_key_staging::SubjectKeyLifecycleV1;
use ulid::Ulid;

use super::*;
use crate::enrollment::OwnerEnrollmentAdapter;

const CREDENTIAL_ID: [u8; 2] = [0x80, 0x81];
const OTHER_CREDENTIAL_ID: [u8; 2] = [0x82, 0x83];

/// A change that a concurrent writer makes to the store; it returns whether
/// the change applied.
type Race = fn(&mut QualifiedSqliteStoreV1, EntityId) -> bool;

/// The qualified stores, with `race` applied for the subject right after the
/// staging record commits, as a concurrent Gateway writer would. `injected`
/// records whether the change applied.
struct RacingStores<'a> {
    inner: QualifiedOwnerStores<'a>,
    race: Option<Race>,
    injected: &'a Cell<bool>,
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
            .inspect(|_| {
                if let Some(race) = self.race {
                    self.injected.set(race(self.inner.store, subject_id));
                }
            })
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        self.inner.register(registration)
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.inner.delete_staging_record(owner_id, epoch)
    }
}

fn applied<T>(
    store: &mut QualifiedSqliteStoreV1,
    change: impl FnOnce(&mut ProtectedStoreFileBindingV1<'_>) -> Result<T, CoreError>,
) -> bool {
    store.guarded(change).ok().and_then(Result::ok).is_some()
}

fn add_root(store: &mut QualifiedSqliteStoreV1, subject: EntityId) -> bool {
    applied(store, |binding| add_owned_root_timeline(binding, subject))
}

fn destroy_first_key(store: &mut QualifiedSqliteStoreV1, subject: EntityId) -> bool {
    subject_owner_id(subject).is_ok_and(|owner| {
        applied(store, |binding| {
            destroy_subject_key(binding, owner.as_str(), 1)
        })
    })
}

/// A concurrent enrollment or rotation that registers `EPOCH` for the subject.
fn register_epoch<const EPOCH: u64>(store: &mut QualifiedSqliteStoreV1, subject: EntityId) -> bool {
    subject_owner_id(subject).is_ok_and(|owner| {
        applied(store, |binding| {
            let owner_id = owner.as_str();
            let digest = Hash::from_bytes([9; 32]);
            let timeline = subject_root_timeline(binding, subject)?;
            commit_key_staging_record(binding, owner_id, EPOCH, timeline)?;
            register_staged_key(binding, owner_id, EPOCH, timeline, digest)
        })
    })
}

fn honest_bridge(credential: &[u8]) -> TestResult<OwnerBridge<FakeHost, FakeRandom, FakeClock>> {
    let clock = FakeClock::start();
    let loopback = FakeLoopback::default();
    let page = HonestPage::new(HonestConfig::standard(credential))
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

fn reset_ledger(lock: &SubjectEncryptorLock) -> TestResult {
    crate::enrollment::write_ledger(lock, &SubjectNonceLedgerV1::new(Vec::new())?)
        .map_err(|_| "ledger".into())
}

/// One enrollment ceremony: what it requires, the credential it enrolls and
/// the seed of its randomness.
#[derive(Clone, Copy)]
struct Attempt {
    enrollment: Enrollment,
    credential: [u8; 2],
    seed: u64,
}

const FIRST: Attempt = Attempt {
    enrollment: Enrollment::First,
    credential: CREDENTIAL_ID,
    seed: 5,
};

const ROTATION: Attempt = Attempt {
    enrollment: Enrollment::Rotation { active_epoch: 1 },
    credential: OTHER_CREDENTIAL_ID,
    seed: 6,
};

fn enroll_over(
    lock: &SubjectEncryptorLock,
    stores: RacingStores<'_>,
    (subject_id, attempt): (SubjectId, Attempt),
) -> TestResult<Result<(), BridgeError>> {
    let random = FakeRandom::seeded(attempt.seed);
    let mut adapter = OwnerEnrollmentAdapter::open(lock, subject_id, None, stores, random)?;
    let context = adapter.context().clone();
    let outcome = honest_bridge(&attempt.credential)?.enroll(&context, &mut adapter);
    Ok(outcome)
}

fn racing_enrollment(
    root: &mut OwnerRootV1,
    (subject_id, attempt): (SubjectId, Attempt),
    race: Option<Race>,
) -> TestResult<(Result<(), BridgeError>, bool)> {
    let seams = root.seams();
    let injected = Cell::new(false);
    let stores = RacingStores {
        inner: QualifiedOwnerStores::for_enrollment(seams.store, attempt.enrollment),
        race,
        injected: &injected,
    };
    let outcome = enroll_over(seams.lock, stores, (subject_id, attempt))?;
    Ok((outcome, injected.get()))
}

fn artifact_count(lock: &SubjectEncryptorLock) -> TestResult<usize> {
    Ok(lock.list_and_read_subject_key_artifacts()?.len())
}

fn ledger_rows(lock: &SubjectEncryptorLock) -> TestResult<usize> {
    Ok(crate::enrollment::read_ledger(lock)
        .ok_or("ledger")?
        .rows()
        .count())
}

fn staged_state(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    (owner_id, epoch): (&str, u64),
) -> Result<(usize, SubjectKeyLifecycleV1), CoreError> {
    read_key_staging_records(binding).and_then(|records| {
        key_lifecycle(binding, owner_id, epoch).map(|lifecycle| (records.len(), lifecycle))
    })
}

fn store_state(
    store: &mut QualifiedSqliteStoreV1,
    key: (&str, u64),
) -> TestResult<(usize, SubjectKeyLifecycleV1)> {
    Ok(store
        .guarded(|binding| staged_state(binding, key))
        .ok()
        .and_then(Result::ok)
        .ok_or("guard")?)
}

/// The artifact count, SNL1 row count and staging record count that remain,
/// and the lifecycle of the enrolled epoch.
fn leftovers(
    root: &mut OwnerRootV1,
    owner_id: &str,
) -> TestResult<(usize, usize, usize, SubjectKeyLifecycleV1)> {
    let seams = root.seams();
    let (records, lifecycle) = store_state(seams.store, (owner_id, 1))?;
    Ok((
        artifact_count(seams.lock)?,
        ledger_rows(seams.lock)?,
        records,
        lifecycle,
    ))
}

#[test]
fn a_second_root_between_steps_2_and_6_is_refused_and_p5_removes_the_attempt() -> TestResult {
    let subject_id = SubjectId::from_bytes([0x10; 16]);
    let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
    let owner_id = subject_owner_id(subject)?.as_str().to_owned();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    reset_ledger(root.seams().lock)?;
    assert_eq!(
        racing_enrollment(&mut root, (subject_id, FIRST), Some(add_root))?,
        (Err(BridgeError::Owner(REGISTRY)), true)
    );
    assert_eq!(
        leftovers(&mut root, &owner_id)?,
        (0, 0, 0, SubjectKeyLifecycleV1::Absent)
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_rotated_key_destroyed_between_steps_2_and_6_is_refused_and_p5_removes_the_attempt(
) -> TestResult {
    let subject_id = SubjectId::from_bytes([0x11; 16]);
    let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
    let owner_id = subject_owner_id(subject)?.as_str().to_owned();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    reset_ledger(root.seams().lock)?;
    assert_eq!(
        racing_enrollment(&mut root, (subject_id, FIRST), None)?,
        (Ok(()), false)
    );
    assert_eq!(
        racing_enrollment(&mut root, (subject_id, ROTATION), Some(destroy_first_key))?,
        (Err(BridgeError::Owner(REGISTRY)), true)
    );
    assert_eq!(
        leftovers(&mut root, &owner_id)?,
        (2, 1, 0, SubjectKeyLifecycleV1::Destroyed)
    );
    assert_eq!(
        store_state(root.seams().store, (&owner_id, 2))?,
        (0, SubjectKeyLifecycleV1::Absent)
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_concurrent_enrollment_between_steps_2_and_6_is_refused_and_p5_keeps_the_attempt() -> TestResult
{
    let subject_id = SubjectId::from_bytes([0x12; 16]);
    let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
    let owner_id = subject_owner_id(subject)?.as_str().to_owned();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    reset_ledger(root.seams().lock)?;
    assert_eq!(
        racing_enrollment(&mut root, (subject_id, FIRST), Some(register_epoch::<2>))?,
        (Err(BridgeError::Owner(REGISTRY)), true)
    );
    assert_eq!(
        leftovers(&mut root, &owner_id)?,
        (2, 1, 1, SubjectKeyLifecycleV1::Absent)
    );
    assert_eq!(
        store_state(root.seams().store, (&owner_id, 2))?.1,
        SubjectKeyLifecycleV1::Live(Hash::from_bytes([9; 32]))
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_concurrent_rotation_between_steps_2_and_6_is_refused_and_p5_keeps_the_attempt() -> TestResult {
    let subject_id = SubjectId::from_bytes([0x13; 16]);
    let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
    let owner_id = subject_owner_id(subject)?.as_str().to_owned();
    let fixture = installed(&[subject])?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    reset_ledger(root.seams().lock)?;
    assert_eq!(
        racing_enrollment(&mut root, (subject_id, FIRST), None)?,
        (Ok(()), false)
    );
    assert_eq!(
        racing_enrollment(&mut root, (subject_id, ROTATION), Some(register_epoch::<3>))?,
        (Err(BridgeError::Owner(REGISTRY)), true)
    );
    let (artifacts, rows, records, first) = leftovers(&mut root, &owner_id)?;
    assert_eq!((artifacts, rows, records), (4, 2, 1));
    assert!(matches!(first, SubjectKeyLifecycleV1::Live(_)));
    assert_eq!(
        store_state(root.seams().store, (&owner_id, 3))?.1,
        SubjectKeyLifecycleV1::Live(Hash::from_bytes([9; 32]))
    );
    root.close()?;
    Ok(())
}
