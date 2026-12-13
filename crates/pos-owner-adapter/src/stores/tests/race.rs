#![cfg(any(test, feature = "test-support"))]
//! Enrollment through the qualified stores while a second root appears.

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
    add_owned_root_timeline, key_lifecycle, read_key_staging_records,
};
use pos_store::sqlite::subject_key_staging::SubjectKeyLifecycleV1;
use ulid::Ulid;

use super::*;
use crate::enrollment::OwnerEnrollmentAdapter;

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

fn reset_ledger(lock: &SubjectEncryptorLock) -> TestResult {
    crate::enrollment::write_ledger(lock, &SubjectNonceLedgerV1::new(Vec::new())?)
        .map_err(|_| "ledger".into())
}

fn enroll_over(
    lock: &SubjectEncryptorLock,
    stores: RacingStores<'_>,
    subject_id: SubjectId,
) -> TestResult<Result<(), BridgeError>> {
    let mut adapter =
        OwnerEnrollmentAdapter::open(lock, subject_id, None, stores, FakeRandom::seeded(5))?;
    let context = adapter.context().clone();
    let outcome = honest_bridge()?.enroll(&context, &mut adapter);
    Ok(outcome)
}

fn racing_enrollment(
    root: &mut OwnerRootV1,
    subject_id: SubjectId,
) -> TestResult<Result<(), BridgeError>> {
    let seams = root.seams();
    reset_ledger(seams.lock)?;
    let stores = RacingStores {
        inner: QualifiedOwnerStores::new(seams.store),
    };
    enroll_over(seams.lock, stores, subject_id)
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
    owner_id: &str,
) -> Result<(usize, SubjectKeyLifecycleV1), CoreError> {
    read_key_staging_records(binding).and_then(|records| {
        key_lifecycle(binding, owner_id, 1).map(|lifecycle| (records.len(), lifecycle))
    })
}

fn store_state(
    store: &mut QualifiedSqliteStoreV1,
    owner_id: &str,
) -> TestResult<(usize, SubjectKeyLifecycleV1)> {
    Ok(store
        .guarded(|binding| staged_state(binding, owner_id))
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
    let (records, lifecycle) = store_state(seams.store, owner_id)?;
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
