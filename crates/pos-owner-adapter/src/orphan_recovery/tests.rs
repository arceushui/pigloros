use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_core::EntityId;
use pos_core::{
    deletion_receipt, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, Hash, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, TimelineMeta,
};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::owner_store_adapters::read_key_staging_records;
use pos_store::sqlite::subject_key_staging::SubjectKeyStagingIdentityV1;
use pos_store::sqlite::SqliteStore;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::*;
use crate::enrollment::EnrollmentStore;
use crate::root::{OwnerRootPathsV1, OwnerRootV1};
use crate::stores::QualifiedOwnerStores;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";
const LEDGER: &str = "subject-nonce-ledger.v1";
const KEYS: &str = "subject-keys.v1";
const OTHER_STORE: SubjectStoreFileIdV1 = SubjectStoreFileIdV1::Linux {
    device: 4_000_000,
    inode: 4_000_001,
};

fn derived<const N: usize>(label: &str) -> [u8; N] {
    std::array::from_fn(|index| {
        let mut hasher = Sha256::new();
        hasher.update(label.as_bytes());
        hasher.update([u8::try_from(index / 32).unwrap_or(u8::MAX)]);
        hasher.finalize()[index % 32]
    })
}

const fn subject(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

fn owner(byte: u8) -> TestResult<String> {
    Ok(subject_owner_id(subject(byte))?)
}

fn hex(byte: u8) -> TestResult<String> {
    Ok(owner(byte)?.replace("subject:", ""))
}

fn digest(seed: u8) -> Hash {
    Hash::from_bytes([seed; 32])
}

fn identity(byte: u8, epoch: u64) -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(owner(byte)?)?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

fn registry_of(store: &SqliteStore) -> TestResult<KeyRegistryStateV1> {
    Ok(store.load_key_registry()?.ok_or("no registry")?)
}

fn registration(byte: u8, epoch: u64) -> TestResult<KeyRegistrationV1> {
    Ok(KeyRegistrationV1::new(
        identity(byte, epoch)?,
        digest(byte),
        None,
    ))
}

fn registered(store: &SqliteStore, byte: u8, epoch: u64) -> TestResult<KeyRegistryStateV1> {
    let mut registry = registry_of(store)?;
    registry.register_key(registration(byte, epoch)?)?;
    Ok(registry)
}

fn register(store: &mut SqliteStore, byte: u8, epoch: u64) -> TestResult {
    store.save_key_registry(&registered(store, byte, epoch)?)?;
    Ok(())
}

fn begin_destruction(
    store: &mut SqliteStore,
    byte: u8,
    epoch: u64,
) -> TestResult<KeyDestructionRequestV1> {
    register(store, byte, epoch)?;
    let request = KeyDestructionRequestV1::new(identity(byte, epoch)?, digest(byte), digest(200));
    store.begin_key_registry_destruction(request)?;
    Ok(request)
}

fn destroy(store: &mut SqliteStore, byte: u8, epoch: u64) -> TestResult {
    let request = begin_destruction(store, byte, epoch)?;
    store.complete_key_registry_destruction(request, deletion_receipt(&request))?;
    Ok(())
}

fn foreign_record(store: &SqliteStore, byte: u8, epoch: u64) -> TestResult {
    let encoding = OTHER_STORE.snl1_encoding();
    store.commit_subject_key_staging_record(&SubjectKeyStagingIdentityV1::new(
        &owner(byte)?,
        epoch,
        &encoding,
    ))?;
    Ok(())
}

struct World {
    root: ClosingRoot,
    state: tempfile::TempDir,
    _database: tempfile::TempDir,
}

struct ClosingRoot(Vec<OwnerRootV1>);

impl std::ops::Deref for ClosingRoot {
    type Target = OwnerRootV1;

    fn deref(&self) -> &OwnerRootV1 {
        &self.0[0]
    }
}

impl std::ops::DerefMut for ClosingRoot {
    fn deref_mut(&mut self) -> &mut OwnerRootV1 {
        &mut self.0[0]
    }
}

impl Drop for ClosingRoot {
    fn drop(&mut self) {
        for root in std::mem::take(&mut self.0) {
            root.close().ok();
        }
    }
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
}

fn open_raw(path: &Path) -> TestResult<SqliteStore> {
    Ok(SqliteStore::open(path.to_str().ok_or("path")?)?)
}

fn prepare(store: &mut SqliteStore, registry: bool) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    if registry {
        store.save_key_registry(&KeyRegistryStateV1::new())?;
    }
    Ok(())
}

fn bind_mode_and_root(store: &mut SqliteStore) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("orphan-recovery-test", [3; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    store.create_timeline_with_meta(TimelineMeta::root_owned("subject", subject(1)))?;
    Ok(())
}

fn fresh(path: &Path, registry: bool) -> TestResult<SqliteStore> {
    let mut store = open_raw(path)?;
    prepare(&mut store, registry)?;
    bind_mode_and_root(&mut store)?;
    Ok(store)
}

fn create_store(
    path: &Path,
    registry: bool,
    seed: impl FnOnce(&mut SqliteStore) -> TestResult,
) -> TestResult {
    let mut store = fresh(path, registry)?;
    seed(&mut store)?;
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

fn database(
    registry: bool,
    seed: impl FnOnce(&mut SqliteStore) -> TestResult,
) -> TestResult<tempfile::TempDir> {
    let directory = private_directory()?;
    create_store(&directory.path().join(MAIN), registry, seed)?;
    install_owner_store_namespace_v1(directory.path(), MAIN)?;
    Ok(directory)
}

impl World {
    fn open(registry: bool, seed: impl FnOnce(&mut SqliteStore) -> TestResult) -> TestResult<Self> {
        let state = private_directory()?;
        let database = database(registry, seed)?;
        let root = OwnerRootV1::compose(&OwnerRootPathsV1 {
            state_directory: state.path(),
            database_directory: database.path(),
            main_basename: MAIN,
        })?;
        Ok(Self {
            state,
            _database: database,
            root: ClosingRoot(vec![root]),
        })
    }

    fn new(seed: impl FnOnce(&mut SqliteStore) -> TestResult) -> TestResult<Self> {
        Self::open(true, seed)
    }

    fn leaf(&self) -> PathBuf {
        self.state.path().join("pigloros")
    }

    fn recover(&mut self) -> Result<OrphanRecoveryReportV1, OrphanRecoveryErrorV1> {
        let seams = self.root.seams();
        recover_orphans(seams.lock, seams.store)
    }

    fn file_id(&mut self) -> SubjectStoreFileIdV1 {
        self.root.seams().store.store_file_id()
    }

    fn set_ledger(&self, rows: Vec<SubjectNonceLedgerRowV1>) -> TestResult {
        let path = self.leaf().join(LEDGER);
        fs::write(&path, SubjectNonceLedgerV1::new(rows)?.as_bytes())?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn ledger_epochs(&self) -> TestResult<Vec<u64>> {
        let ledger = SubjectNonceLedgerV1::from_bytes(&fs::read(self.leaf().join(LEDGER))?)?;
        Ok(ledger.rows().map(|row| row.epoch).collect())
    }

    fn stage(
        &mut self,
        kind: SubjectKeyArtifactKind,
        byte: u8,
        epoch: u64,
        bytes: &[u8],
    ) -> TestResult {
        let name = SubjectKeyArtifactName::new(kind, &owner(byte)?, epoch).ok_or("name")?;
        self.root
            .seams()
            .lock
            .stage_subject_key_artifact(&name, bytes)
            .map_err(|_| "stage")?;
        Ok(())
    }

    fn stage_wrap(&mut self, byte: u8, epoch: u64) -> TestResult {
        self.stage(
            SubjectKeyArtifactKind::Wrap,
            byte,
            epoch,
            &wrap_bytes(byte, epoch)?,
        )
    }

    fn stage_garbage(&mut self, byte: u8, epoch: u64) -> TestResult {
        self.stage(SubjectKeyArtifactKind::Wrap, byte, epoch, b"not a wrap")?;
        self.stage(
            SubjectKeyArtifactKind::Binding,
            byte,
            epoch,
            b"not a binding",
        )
    }

    fn files(&self) -> TestResult<Vec<String>> {
        let mut names = fs::read_dir(self.leaf().join(KEYS))?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }

    fn records(&mut self) -> TestResult<Vec<(String, u64)>> {
        let records = self
            .root
            .seams()
            .store
            .guarded(read_key_staging_records)
            .map_err(|_| "guard")??;
        Ok(records
            .into_iter()
            .map(|record| (record.owner_id, record.epoch))
            .collect())
    }

    fn own_record(&mut self, byte: u8, epoch: u64) -> TestResult {
        QualifiedOwnerStores::new(self.root.seams().store)
            .commit_staging_record(&owner(byte)?, epoch)
            .map_err(|_| "record")?;
        Ok(())
    }
}

fn wrap_bytes(byte: u8, epoch: u64) -> TestResult<Vec<u8>> {
    let params = SubjectKeyWrapParamsV1 {
        subject_id: subject(byte),
        epoch,
        rp_id: "localhost".to_owned(),
        credential_id: vec![0x80, 0x81],
        prf_input: derived("prf input"),
        wrap_salt: derived("wrap salt"),
        subkey_salt: derived("subkey salt"),
        wrap_nonce: derived("wrap nonce"),
    };
    let root = SubjectRootKeyV1::from_bytes(derived("root"));
    let prf = SubjectPrfOutputV1::from_bytes(derived("prf output"));
    Ok(SubjectKeyWrapV1::seal(params, &root, &prf)?.to_bytes())
}

fn row(
    byte: u8,
    epoch: u64,
    store_file_id: SubjectStoreFileIdV1,
) -> TestResult<SubjectNonceLedgerRowV1> {
    Ok(SubjectNonceLedgerRowV1 {
        owner_id: owner(byte)?,
        epoch,
        root_material_digest: derived("row root"),
        store_file_id,
        data_next: 1,
        bootstrap_next: 1,
    })
}

fn retained(count: usize) -> OrphanRecoveryReportV1 {
    OrphanRecoveryReportV1 {
        retained_unregistered: count,
    }
}

#[test]
fn an_orphan_of_this_store_loses_its_files_row_and_record() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, own)?, row(2, 2, own)?])?;
    world.stage_garbage(2, 1)?;
    fs::write(
        world
            .leaf()
            .join(KEYS)
            .join(format!("wrap.{}.1.skw1.tmp", hex(2)?)),
        b"x",
    )?;
    fs::set_permissions(
        world
            .leaf()
            .join(KEYS)
            .join(format!("wrap.{}.1.skw1.tmp", hex(2)?)),
        Permissions::from_mode(0o600),
    )?;
    world.own_record(2, 1)?;
    assert_eq!(world.recover(), Ok(retained(1)));
    assert_eq!(world.files()?, Vec::<String>::new());
    assert_eq!(world.ledger_epochs()?, [2]);
    assert_eq!(world.records()?, []);
    assert_eq!(world.recover(), Ok(retained(1)));
    Ok(())
}

#[test]
fn an_orphan_with_another_stores_row_keeps_its_files_and_the_row() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    world.set_ledger(vec![row(2, 1, OTHER_STORE)?])?;
    world.stage_wrap(2, 1)?;
    world.own_record(2, 1)?;
    assert_eq!(world.recover(), Ok(retained(1)));
    assert_eq!(world.files()?, [format!("wrap.{}.1.skw1", hex(2)?)]);
    assert_eq!(world.ledger_epochs()?, [1]);
    assert_eq!(world.records()?, []);
    Ok(())
}

#[test]
fn another_epochs_foreign_row_does_not_shield_this_orphan() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, OTHER_STORE)?, row(2, 2, own)?])?;
    world.stage_garbage(2, 2)?;
    world.own_record(2, 2)?;
    assert_eq!(world.recover(), Ok(retained(1)));
    assert_eq!(world.files()?, Vec::<String>::new());
    assert_eq!(world.ledger_epochs()?, [1]);
    assert_eq!(world.records()?, []);
    Ok(())
}

#[test]
fn a_foreign_record_is_deleted_and_nothing_else_is() -> TestResult {
    let mut world = World::new(|store| foreign_record(store, 2, 1))?;
    world.set_ledger(vec![row(2, 1, OTHER_STORE)?])?;
    world.stage_wrap(2, 1)?;
    assert_eq!(world.records()?.len(), 1);
    assert_eq!(world.recover(), Ok(retained(1)));
    assert_eq!(world.records()?, []);
    assert_eq!(world.files()?, [format!("wrap.{}.1.skw1", hex(2)?)]);
    assert_eq!(world.ledger_epochs()?, [1]);
    Ok(())
}

#[test]
fn live_and_pending_identities_keep_their_artifacts_and_are_not_counted() -> TestResult {
    let mut world = World::new(|store| {
        register(store, 2, 1)?;
        begin_destruction(store, 3, 1).map(drop)
    })?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, own)?, row(3, 1, own)?])?;
    world.stage_wrap(2, 1)?;
    world.stage_wrap(3, 1)?;
    assert_eq!(world.recover(), Ok(retained(0)));
    assert_eq!(world.files()?.len(), 2);
    assert_eq!(world.ledger_epochs()?, [1, 1]);
    Ok(())
}

#[test]
fn an_unregistered_identity_without_a_record_is_retained_and_counted() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, own)?])?;
    world.stage_wrap(3, 1)?;
    assert_eq!(world.recover(), Ok(retained(2)));
    assert_eq!(world.files()?.len(), 1);
    assert_eq!(world.ledger_epochs()?, [1]);
    Ok(())
}

#[test]
fn a_resurrected_artifact_of_a_tombstone_fails_closed() -> TestResult {
    let mut world = World::new(|store| destroy(store, 2, 1))?;
    world.set_ledger(vec![])?;
    world.stage_wrap(2, 1)?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized)
    );
    Ok(())
}

#[test]
fn a_resurrected_row_of_a_tombstone_fails_closed() -> TestResult {
    let mut world = World::new(|store| destroy(store, 2, 1))?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, own)?])?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized)
    );
    Ok(())
}

#[test]
fn an_empty_world_recovers_to_nothing() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    world.set_ledger(vec![])?;
    assert_eq!(world.recover(), Ok(retained(0)));
    Ok(())
}

#[test]
fn an_unreadable_ledger_refuses_and_deletes_nothing() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    world.stage_garbage(2, 1)?;
    world.own_record(2, 1)?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    assert_eq!(world.files()?.len(), 2);
    assert_eq!(world.records()?.len(), 1);
    Ok(())
}

#[test]
fn an_unreadable_registry_refuses_and_deletes_nothing() -> TestResult {
    let mut world = World::open(false, |_| Ok(()))?;
    world.set_ledger(vec![])?;
    world.stage_garbage(2, 1)?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    assert_eq!(world.files()?.len(), 2);
    Ok(())
}

#[test]
fn an_unrecognized_reserved_file_refuses_readiness() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    world.set_ledger(vec![])?;
    world.stage_garbage(2, 1)?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    Ok(())
}

#[test]
fn a_held_owner_lock_refuses_before_any_deletion() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, own)?])?;
    world.stage_garbage(2, 1)?;
    world.own_record(2, 1)?;
    let seams = world.root.seams();
    let guard = seams
        .lock
        .try_lock_subject_owner_exclusive(&owner(2)?)
        .map_err(|_| "lock")?;
    assert_eq!(
        recover_orphans(seams.lock, seams.store),
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    drop(guard);
    assert_eq!(world.files()?.len(), 2);
    assert_eq!(world.records()?.len(), 1);
    assert_eq!(world.recover(), Ok(retained(0)));
    Ok(())
}

#[test]
fn a_failed_file_deletion_keeps_the_row_and_the_record() -> TestResult {
    let mut world = World::new(|_| Ok(()))?;
    let own = world.file_id();
    world.set_ledger(vec![row(2, 1, own)?])?;
    world.stage_garbage(2, 1)?;
    world.own_record(2, 1)?;
    fs::set_permissions(
        world
            .leaf()
            .join(KEYS)
            .join(format!("wrap.{}.1.skw1", hex(2)?)),
        Permissions::from_mode(0o644),
    )?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(DURABLE_WRITE))
    );
    assert_eq!(world.ledger_epochs()?, [1]);
    assert_eq!(world.records()?.len(), 1);
    Ok(())
}

#[test]
fn the_error_texts_are_fixed() {
    assert_eq!(
        OrphanRecoveryErrorV1::Refused(REGISTRY).to_string(),
        "orphan recovery refused"
    );
    assert_eq!(
        OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized.to_string(),
        "artifact inventory unrecognized"
    );
}
