#![cfg(any(test, feature = "test-support"))]
#![cfg(feature = "test-support")]
#![cfg(target_os = "linux")]

mod already_bound;
mod durable_store;
mod durable_store_wrapper;
mod missing_prf;
mod persist_failure;
mod rng_failure;
mod swapped_wraps;
mod tampered_wrap;
mod wrong_identity;
mod wrong_prf;

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pos_core::{ids::TimelineId, EntityId};
use pos_crypto::subject_key::{subject_owner_id, SubjectKeyWrapV1};
use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use pos_owner_adapter::enrollment::{
    EnrollmentStore, OwnerEnrollmentAdapter, RegistrationError, SubjectKeyRegistration,
};
use pos_owner_adapter::unlock::{OwnerUnlockAdapter, SubjectKeyringEntry, UnlockStore};
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_owner_bridge::fake::clock::{FakeClock, FakeRandom};
use pos_owner_bridge::fake::honest::{HonestConfig, HonestPage};
use pos_owner_bridge::fake::host::{FakeLoopback, FakeStore};
use pos_owner_bridge::fake::stepper::FakeHost;
use pos_owner_bridge::fake::surface::{FakeSurface, SurfaceConfig};
use pos_owner_bridge::{
    BridgeConfig, BridgeError, EnrollmentContext, OwnerBridge, OwnerError, OwnerErrorKind,
    RejectedCode, UnavailableCode,
};
use pos_owner_bridge_codec::{
    decode_subject_credential_binding, SubjectCredentialBindingV1, SubjectId,
};
use pos_store::sqlite::SqliteStore;
use sha2::{Digest, Sha256};
use ulid::Ulid;

fn derived<const N: usize>(label: &str) -> [u8; N] {
    std::array::from_fn(|index| {
        let mut hasher = Sha256::new();
        hasher.update(label.as_bytes());
        hasher.update([u8::try_from(index / 32).unwrap_or(u8::MAX)]);
        hasher.finalize()[index % 32]
    })
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Bridge = OwnerBridge<FakeHost, FakeRandom, FakeClock>;
type Enrolled = Result<(), BridgeError>;
type Unlocked = Result<SubjectKeyringEntry, BridgeError>;

const SUBJECT: SubjectId = SubjectId::from_bytes([0x10; 16]);
const OTHER: SubjectId = SubjectId::from_bytes([0x20; 16]);
const CREDENTIAL_ID: [u8; 2] = [0x80, 0x81];
const OTHER_CREDENTIAL_ID: [u8; 2] = [0x90, 0x91];
#[derive(Clone, Copy)]
struct BoundStoreFile {
    id: SubjectStoreFileIdV1,
    bytes: [u8; 4],
}

const FILE: BoundStoreFile = BoundStoreFile {
    id: SubjectStoreFileIdV1::Linux {
        device: 7,
        inode: 9,
    },
    bytes: [0x83, 0x01, 0x07, 0x09],
};
const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const DURABLE_WRITE: OwnerError = OwnerError::new(OwnerErrorKind::DurableWrite);
const REGISTRY_REFUSED: BridgeError = BridgeError::Owner(REGISTRY);
const WRAP_REFUSED: BridgeError = BridgeError::Owner(OwnerError::new(OwnerErrorKind::Wrap));
const WRITE_REFUSED: BridgeError = BridgeError::Owner(DURABLE_WRITE);
const ALREADY_BOUND: BridgeError = BridgeError::Rejected(RejectedCode::CredentialAlreadyBound);
const PRF_UNSUPPORTED: BridgeError = BridgeError::Unavailable(UnavailableCode::PrfUnsupported);
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq)]
struct Registered {
    owner_id: String,
    epoch: u64,
    root_material_digest: [u8; 32],
}

struct DurableEnrollmentStore {
    store: SqliteStore,
    file: BoundStoreFile,
    timelines: BTreeMap<EntityId, TimelineId>,
}

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> TestResult<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pigloros-owner-matrix-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes).and_then(|()| fs::set_permissions(path, Permissions::from_mode(0o600)))
}

const fn entity(subject: SubjectId) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes(*subject.as_bytes()))
}

const fn timeline(subject: SubjectId) -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes(*subject.as_bytes()))
}

fn owner(subject: SubjectId) -> String {
    subject_owner_id(entity(subject)).unwrap_or_default()
}

fn wrap_name(subject: SubjectId, epoch: u64) -> String {
    format!(
        "wrap.{}.{epoch}.skw1",
        owner(subject).replace("subject:", "")
    )
}

fn binding_name(subject: SubjectId, epoch: u64) -> String {
    format!(
        "binding.{}.{epoch}.scb1",
        owner(subject).replace("subject:", "")
    )
}

fn artifact_names(subjects: &[SubjectId]) -> Vec<String> {
    let mut names: Vec<String> = subjects
        .iter()
        .flat_map(|subject| [wrap_name(*subject, 1), binding_name(*subject, 1)])
        .collect();
    names.sort();
    names
}

fn credential(subject: SubjectId) -> [u8; 2] {
    if subject == SUBJECT {
        CREDENTIAL_ID
    } else {
        OTHER_CREDENTIAL_ID
    }
}

fn page(subject: SubjectId) -> HonestConfig {
    HonestConfig::standard(&credential(subject))
}

fn bridge(page: HonestConfig) -> TestResult<Bridge> {
    let clock = FakeClock::start();
    let loopback = FakeLoopback::default();
    let page = HonestPage::new(page)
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

fn replaced(bytes: &[u8], field: &[u8], replacement: &[u8]) -> TestResult<Vec<u8>> {
    let start = bytes
        .windows(field.len())
        .position(|window| window == field)
        .ok_or("the field is not in the record")?;
    Ok([&bytes[..start], replacement, &bytes[start + field.len()..]].concat())
}

fn inverted(bytes: &[u8], field: &[u8]) -> TestResult<Vec<u8>> {
    let flipped: Vec<u8> = field.iter().map(|byte| !byte).collect();
    replaced(bytes, field, &flipped)
}

fn sign_count(bytes: &[u8]) -> Option<u32> {
    decode_subject_credential_binding(bytes)
        .ok()
        .map(SubjectCredentialBindingV1::sign_count)
}

fn unlock_run(
    lock: &SubjectEncryptorLock,
    store: &mut impl UnlockStore,
    subject: SubjectId,
    epoch: u64,
    page: HonestConfig,
) -> TestResult<Unlocked> {
    let mut adapter = match OwnerUnlockAdapter::open(lock, subject, epoch, store) {
        Ok(adapter) => adapter,
        Err(error) => return Ok(Err(error)),
    };
    let request = adapter.request();
    let binding = request.binding()?;
    let outcome = bridge(page)?.unlock(&binding, request.prf_input(), &mut adapter);
    Ok(outcome)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Fail {
    Staging,
    BlockedWrap,
    Register,
}

struct Faulty<'a> {
    inner: &'a mut DurableEnrollmentStore,
    fail: Fail,
    blocker: PathBuf,
}

impl EnrollmentStore for Faulty<'_> {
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
        match self.fail {
            Fail::Staging => Err(DURABLE_WRITE),
            Fail::BlockedWrap => write_private(&self.blocker, b"present")
                .or(Err(REGISTRY))
                .and_then(|()| {
                    self.inner
                        .commit_staging_record(owner_id, subject_id, epoch)
                }),
            Fail::Register => self
                .inner
                .commit_staging_record(owner_id, subject_id, epoch),
        }
    }

    fn register(&mut self, registration: &SubjectKeyRegistration) -> Result<(), RegistrationError> {
        if self.fail == Fail::Register {
            Err(RegistrationError::Unconfirmed(DURABLE_WRITE))
        } else {
            self.inner.register(registration)
        }
    }

    fn delete_staging_record(&mut self, owner_id: &str, epoch: u64) -> Result<(), OwnerError> {
        self.inner.delete_staging_record(owner_id, epoch)
    }
}

struct Fixture {
    lock: SubjectEncryptorLock,
    store: DurableEnrollmentStore,
    sandbox: Sandbox,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let sandbox = Sandbox::new()?;
        let lock = SubjectEncryptorLock::acquire(&sandbox.0)?;
        let ledger = SubjectNonceLedgerV1::new(Vec::new())?;
        write_private(
            &sandbox.0.join("pigloros/subject-nonce-ledger.v1"),
            ledger.as_bytes(),
        )?;
        Ok(Self {
            lock,
            store: DurableEnrollmentStore::new(
                FILE,
                [SUBJECT, OTHER].map(|subject| (entity(subject), timeline(subject))),
            )?,
            sandbox,
        })
    }

    fn enrolled(subjects: &[SubjectId]) -> TestResult<Self> {
        let mut fixture = Self::new()?;
        for subject in subjects {
            fixture.enroll(*subject, page(*subject))??;
        }
        Ok(fixture)
    }

    fn keys(&self) -> PathBuf {
        self.sandbox.0.join("pigloros/subject-keys.v1")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.keys().join(name)
    }

    fn read(&self, name: &str) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.path(name))?)
    }

    fn put(&self, name: &str, bytes: &[u8]) -> TestResult {
        Ok(write_private(&self.path(name), bytes)?)
    }

    fn names(&self) -> TestResult<Vec<String>> {
        let mut names = fs::read_dir(self.keys())?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    fn ledger_rows(&self) -> TestResult<Vec<SubjectNonceLedgerRowV1>> {
        let path = self.sandbox.0.join("pigloros/subject-nonce-ledger.v1");
        let ledger = SubjectNonceLedgerV1::from_bytes(&fs::read(path)?)?;
        Ok(ledger.rows().cloned().collect())
    }

    fn wrap(&self, subject: SubjectId, epoch: u64) -> TestResult<SubjectKeyWrapV1> {
        Ok(SubjectKeyWrapV1::from_bytes(
            &self.read(&wrap_name(subject, epoch))?,
        )?)
    }

    fn digest(&self, subject: SubjectId, epoch: u64) -> TestResult<[u8; 32]> {
        let owner_id = owner(subject);
        self.store
            .registrations()?
            .into_iter()
            .find(|registered| registered.owner_id == owner_id && registered.epoch == epoch)
            .map(|registered| registered.root_material_digest)
            .ok_or_else(|| "no registration of that identity".into())
    }

    fn staged(&self) -> TestResult<Vec<(String, u64)>> {
        Ok(self.store.staging_records()?)
    }

    fn stored_count(&self, subject: SubjectId, epoch: u64) -> u32 {
        self.read(&binding_name(subject, epoch))
            .ok()
            .and_then(|bytes| sign_count(&bytes))
            .unwrap_or_default()
    }

    fn enroll_as(
        &mut self,
        subject: SubjectId,
        page: HonestConfig,
        random: FakeRandom,
        edit: impl FnOnce(&mut EnrollmentContext),
    ) -> TestResult<Enrolled> {
        let opened =
            OwnerEnrollmentAdapter::open(&self.lock, subject, None, &mut self.store, random);
        let mut adapter = match opened {
            Ok(adapter) => adapter,
            Err(error) => return Ok(Err(error)),
        };
        let mut context = adapter.context().clone();
        edit(&mut context);
        let outcome = bridge(page)?.enroll(&context, &mut adapter);
        Ok(outcome)
    }

    fn enroll(&mut self, subject: SubjectId, page: HonestConfig) -> TestResult<Enrolled> {
        let seed = u64::from(subject.as_bytes()[0]);
        self.enroll_as(subject, page, FakeRandom::seeded(seed), |_| ())
    }

    fn enroll_faulty(&mut self, subject: SubjectId, fail: Fail) -> TestResult<Enrolled> {
        let blocker = self.path(&wrap_name(subject, 1));
        let store = Faulty {
            inner: &mut self.store,
            fail,
            blocker,
        };
        let opened =
            OwnerEnrollmentAdapter::open(&self.lock, subject, None, store, FakeRandom::seeded(5));
        let mut adapter = match opened {
            Ok(adapter) => adapter,
            Err(error) => return Ok(Err(error)),
        };
        let context = adapter.context().clone();
        let outcome = bridge(page(subject))?.enroll(&context, &mut adapter);
        Ok(outcome)
    }

    fn unlock(
        &mut self,
        subject: SubjectId,
        epoch: u64,
        page: HonestConfig,
    ) -> TestResult<Unlocked> {
        let page = HonestConfig {
            start_counter: self.stored_count(subject, epoch),
            ..page
        };
        unlock_run(&self.lock, &mut self.store, subject, epoch, page)
    }

    fn unlock_against(
        &self,
        store: &mut impl UnlockStore,
        subject: SubjectId,
        epoch: u64,
    ) -> TestResult<Unlocked> {
        let page = HonestConfig {
            start_counter: self.stored_count(subject, epoch),
            ..page(subject)
        };
        unlock_run(&self.lock, store, subject, epoch, page)
    }
}
