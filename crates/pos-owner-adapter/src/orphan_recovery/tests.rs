#![cfg(any(test, feature = "test-support"))]
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_core::{
    deletion_receipt, ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, Hash, KeyDestructionRequestV1,
    KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, TimelineMeta,
};
use pos_core::{EntityId, TimelineId};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::owner_store_adapters::{
    commit_key_staging_record, read_key_staging_records,
};
use pos_store::sqlite::subject_key_deletion::subject_key_destruction_request_digest;
use pos_store::sqlite::SqliteStore;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::*;
use crate::root::{OwnerRootErrorV1, OwnerRootPathsV1, OwnerRootV1};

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

fn guarded_commit(
    store: &mut QualifiedSqliteStoreV1,
    owner_id: &str,
    epoch: u64,
) -> Result<Result<(), pos_core::error::CoreError>, &'static str> {
    store
        .guarded(|binding| commit_key_staging_record(binding, owner_id, epoch, TimelineId::new()))
        .map_err(|_| "guard")
}

fn stage_record_at(
    store: &mut QualifiedSqliteStoreV1,
    owner_id: &str,
    epoch: u64,
    root: TimelineId,
) -> TestResult {
    let committed = store
        .guarded(|binding| commit_key_staging_record(binding, owner_id, epoch, root))
        .map_err(|_| "guard")?;
    Ok(committed?)
}

fn stage_record(store: &mut QualifiedSqliteStoreV1, owner_id: &str, epoch: u64) -> TestResult {
    Ok(guarded_commit(store, owner_id, epoch)??)
}

struct World {
    root: ClosingRoot,
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

struct ClosingRoot(Vec<OwnerRootV1>);

impl ClosingRoot {
    /// The single composed root, held in a vector so that `Drop` can move it
    /// into `close`.
    fn root(&mut self) -> &mut OwnerRootV1 {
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
            database,
            root: ClosingRoot(vec![root]),
        })
    }

    fn leaf(&self) -> PathBuf {
        self.state.path().join("pigloros")
    }

    fn paths(&self) -> OwnerRootPathsV1<'_> {
        OwnerRootPathsV1 {
            state_directory: self.state.path(),
            database_directory: self.database.path(),
            main_basename: MAIN,
        }
    }

    fn raw_connection(&self) -> TestResult<rusqlite::Connection> {
        let connection = rusqlite::Connection::open(self.database.path().join(MAIN))?;
        connection.busy_timeout(std::time::Duration::from_millis(200))?;
        Ok(connection)
    }

    fn close_roots(&mut self) -> TestResult {
        for root in std::mem::take(&mut self.root.0) {
            root.close()?;
        }
        Ok(())
    }

    /// Compose again, keeping the root when it composes.
    fn compose_again(&mut self) -> Option<OwnerRootErrorV1> {
        OwnerRootV1::compose(&self.paths())
            .map(|root| self.root.0.push(root))
            .err()
    }

    /// Close the root, run `sql` over the closed store, and compose again.
    fn restart_after(&mut self, sql: &str) -> TestResult<Option<OwnerRootErrorV1>> {
        self.close_roots()?;
        self.raw_connection()?.execute_batch(sql)?;
        Ok(self.compose_again())
    }

    fn restart(&mut self) -> TestResult<Option<OwnerRootErrorV1>> {
        self.restart_after("")
    }

    fn own_record_at(&mut self, byte: u8, epoch: u64, root: TimelineId) -> TestResult {
        stage_record_at(self.root.root().seams().store, &owner(byte)?, epoch, root)
    }

    fn recover(&mut self) -> Result<OrphanRecoveryReportV1, OrphanRecoveryErrorV1> {
        let seams = self.root.root().seams();
        recover_orphans(seams.lock, seams.store)
    }

    fn file_id(&mut self) -> SubjectStoreFileIdV1 {
        self.root.root().seams().store.store_file_id()
    }

    fn set_ledger(&self, rows: Vec<SubjectNonceLedgerRowV1>) -> TestResult {
        let path = self.leaf().join(LEDGER);
        fs::write(&path, SubjectNonceLedgerV1::new(rows)?.as_bytes())?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn corrupt_ledger(&self) -> TestResult {
        fs::write(self.leaf().join(LEDGER), b"not a ledger")?;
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
        let name = artifact_name(kind, byte, epoch)?;
        self.root
            .root()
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

    fn wrap_path(&self, byte: u8, epoch: u64, suffix: &str) -> TestResult<PathBuf> {
        Ok(self
            .leaf()
            .join(KEYS)
            .join(format!("wrap.{}.{epoch}.skw1{suffix}", hex(byte)?)))
    }

    fn stage_tmp(&self, byte: u8, epoch: u64) -> TestResult {
        let path = self.wrap_path(byte, epoch, ".tmp")?;
        fs::write(&path, b"x")?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn loosen(&self, byte: u8, epoch: u64) -> TestResult {
        fs::set_permissions(
            self.wrap_path(byte, epoch, "")?,
            Permissions::from_mode(0o644),
        )?;
        Ok(())
    }

    fn files(&self) -> TestResult<Vec<String>> {
        let mut names = fs::read_dir(self.leaf().join(KEYS))?
            .map(file_name)
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }

    fn staging_rows(&mut self) -> TestResult<Vec<SubjectKeyStagingRecordV1>> {
        Ok(self
            .root
            .root()
            .seams()
            .store
            .guarded(read_key_staging_records)
            .map_err(|_| "guard")??)
    }

    fn record_count(&mut self) -> TestResult<usize> {
        Ok(self.staging_rows()?.len())
    }

    fn own_record(&mut self, byte: u8, epoch: u64) -> TestResult {
        stage_record(self.root.root().seams().store, &owner(byte)?, epoch)
    }

    fn expect_counts(&mut self, files: usize, records: usize) -> TestResult {
        assert_eq!(self.files()?.len(), files);
        assert_eq!(self.record_count()?, records);
        Ok(())
    }

    fn expect_state(&mut self, files: usize, records: usize, epochs: &[u64]) -> TestResult {
        self.expect_counts(files, records)?;
        assert_eq!(self.ledger_epochs()?, epochs);
        Ok(())
    }

    fn recover_while_locked(&mut self, byte: u8) -> TestResult<RecoveryResult> {
        let seams = self.root.root().seams();
        let guard = seams
            .lock
            .try_lock_subject_owner_exclusive(&owner(byte)?)
            .map_err(|_| "lock")?;
        let result = recover_orphans(seams.lock, seams.store);
        drop(guard);
        Ok(result)
    }

    fn ledger_rows(&mut self, spec: &[LedgerSpec]) -> TestResult<Vec<SubjectNonceLedgerRowV1>> {
        let own = self.file_id();
        spec.iter()
            .map(|&(byte, epoch, ours)| row(byte, epoch, if ours { own } else { OTHER_STORE }))
            .collect()
    }

    fn with_ledger(mut self, spec: Option<&[LedgerSpec]>) -> TestResult<Self> {
        if let Some(spec) = spec {
            let rows = self.ledger_rows(spec)?;
            self.set_ledger(rows)?;
        }
        Ok(self)
    }

    fn with_wraps(mut self, wraps: &[Identity]) -> TestResult<Self> {
        wraps
            .iter()
            .try_for_each(|&(byte, epoch)| self.stage_wrap(byte, epoch))?;
        Ok(self)
    }

    fn with_garbage(mut self, garbage: &[Identity]) -> TestResult<Self> {
        garbage
            .iter()
            .try_for_each(|&(byte, epoch)| self.stage_garbage(byte, epoch))?;
        Ok(self)
    }

    fn with_tmp(self, tmp: &[Identity]) -> TestResult<Self> {
        tmp.iter()
            .try_for_each(|&(byte, epoch)| self.stage_tmp(byte, epoch))?;
        Ok(self)
    }

    fn with_records(mut self, records: &[Identity]) -> TestResult<Self> {
        records
            .iter()
            .try_for_each(|&(byte, epoch)| self.own_record(byte, epoch))?;
        Ok(self)
    }
}

type Identity = (u8, u64);
type LedgerSpec = (u8, u64, bool);
type RecoveryResult = Result<OrphanRecoveryReportV1, OrphanRecoveryErrorV1>;

const OWN: bool = true;
const FOREIGN: bool = false;

fn artifact_name(
    kind: SubjectKeyArtifactKind,
    byte: u8,
    epoch: u64,
) -> TestResult<SubjectKeyArtifactName> {
    SubjectKeyArtifactName::new(kind, &owner(byte)?, epoch).ok_or_else(|| "name".into())
}

fn file_name(entry: std::io::Result<fs::DirEntry>) -> std::io::Result<String> {
    entry.map(|entry| entry.file_name().to_string_lossy().into_owned())
}

struct Scene {
    seed: Option<fn(&mut SqliteStore) -> TestResult>,
    registry: bool,
    rows: Option<&'static [LedgerSpec]>,
    wraps: &'static [Identity],
    garbage: &'static [Identity],
    tmp: &'static [Identity],
    records: &'static [Identity],
}

impl Scene {
    const EMPTY: Self = Self {
        seed: None,
        registry: true,
        rows: None,
        wraps: &[],
        garbage: &[],
        tmp: &[],
        records: &[],
    };

    fn base(&self) -> TestResult<World> {
        World::open(self.registry, |store| {
            self.seed.map_or(Ok(()), |seed| seed(store))
        })?
        .with_ledger(self.rows)
    }

    fn staged(&self) -> TestResult<World> {
        self.base()?
            .with_wraps(self.wraps)?
            .with_garbage(self.garbage)
    }

    fn build(&self) -> TestResult<World> {
        self.staged()?
            .with_tmp(self.tmp)?
            .with_records(self.records)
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
    let mut world = Scene {
        rows: Some(&[(2, 1, OWN), (2, 2, OWN)]),
        garbage: &[(2, 1)],
        tmp: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.recover(), Ok(retained(1)));
    world.expect_state(0, 0, &[2])?;
    assert_eq!(world.recover(), Ok(retained(1)));
    Ok(())
}

#[test]
fn an_orphan_is_recovered_while_its_subject_owns_several_roots() -> TestResult {
    let mut world = Scene {
        seed: Some(|store| {
            for _ in 0..2 {
                store.create_timeline_with_meta(TimelineMeta::root_owned("subject", subject(2)))?;
            }
            Ok(())
        }),
        rows: Some(&[(2, 1, OWN), (2, 2, OWN)]),
        garbage: &[(2, 1)],
        tmp: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.recover(), Ok(retained(1)));
    world.expect_state(0, 0, &[2])
}

#[test]
fn an_orphan_with_another_stores_row_keeps_its_files_and_the_row() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, FOREIGN)]),
        wraps: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.recover(), Ok(retained(1)));
    world.expect_state(1, 0, &[1])
}

#[test]
fn another_epochs_foreign_row_does_not_shield_this_orphan() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, FOREIGN), (2, 2, OWN)]),
        garbage: &[(2, 2)],
        records: &[(2, 2)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.recover(), Ok(retained(1)));
    world.expect_state(0, 0, &[1])
}

const FOREIGN_INSERT: &str = "INSERT INTO subject_key_staging \
    (owner_id, epoch, store_file_id, root_timeline_id) VALUES";

fn foreign_insert(owner_id: &str, root: &str) -> String {
    format!("{FOREIGN_INSERT} ('{owner_id}', 1, X'01', '{root}');")
}

#[test]
fn a_foreign_record_is_deleted_at_start_and_nothing_else_is() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, FOREIGN)]),
        wraps: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    let sql = foreign_insert(&owner(2)?, &TimelineId::new().to_string());
    assert_eq!(world.restart_after(&sql)?, None);
    assert_eq!(world.record_count()?, 0);
    assert_eq!(world.recover(), Ok(retained(1)));
    world.expect_state(1, 0, &[1])
}

fn seed_live_and_registered(store: &mut SqliteStore) -> TestResult {
    register(store, 2, 1)?;
    register(store, 3, 1)
}

/// The registry state in which `(3, 1)` is pending beside the live `(2, 1)`.
fn live_and_pending_state() -> TestResult<Vec<u8>> {
    let directory = private_directory()?;
    let path = directory.path().join(MAIN);
    create_store(&path, true, |store| {
        register(store, 2, 1)?;
        begin_destruction(store, 3, 1).map(drop)
    })?;
    Ok(rusqlite::Connection::open(path)?.query_row(
        "SELECT state_cbor FROM key_registry WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?)
}

fn pend_raw(connection: &rusqlite::Connection) -> TestResult {
    connection.execute(
        "UPDATE key_registry SET state_cbor = ?1 WHERE singleton = 1",
        [live_and_pending_state()?],
    )?;
    Ok(())
}

fn start_raw(connection: &rusqlite::Connection) -> TestResult {
    let request = KeyDestructionRequestV1::new(identity(3, 1)?, digest(3), digest(200));
    connection.execute(
        "INSERT INTO subject_key_deletion_receipts \
         (request_digest, owner_id, epoch, artifact, artifact_identity, state, receipt_digest) \
         VALUES (?1, ?2, 1, 1, X'090909', 1, NULL)",
        rusqlite::params![
            subject_key_destruction_request_digest(&request)
                .as_bytes()
                .as_slice(),
            owner(3)?
        ],
    )?;
    Ok(())
}

#[test]
fn live_and_pending_identities_keep_their_artifacts_and_are_not_counted() -> TestResult {
    let mut world = Scene {
        seed: Some(seed_live_and_registered),
        rows: Some(&[(2, 1, OWN), (3, 1, OWN)]),
        wraps: &[(2, 1), (3, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    // A receipt for another file identity keeps the pending identity from
    // being resumed by the compose that follows, so its files stay in place.
    world.close_roots()?;
    pend_raw(&world.raw_connection()?)?;
    start_raw(&world.raw_connection()?)?;
    assert_eq!(world.compose_again(), None);
    assert_eq!(world.recover(), Ok(retained(0)));
    world.expect_state(2, 0, &[1, 1])
}

#[test]
fn an_unregistered_identity_without_a_record_is_retained_and_counted() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, OWN)]),
        wraps: &[(3, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.recover(), Ok(retained(2)));
    world.expect_state(1, 0, &[1])
}

#[test]
fn a_resurrected_artifact_of_a_tombstone_fails_closed() -> TestResult {
    let mut world = Scene {
        seed: Some(|store| destroy(store, 2, 1)),
        rows: Some(&[]),
        wraps: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized)
    );
    Ok(())
}

#[test]
fn a_resurrected_row_of_a_tombstone_fails_closed() -> TestResult {
    let mut world = Scene {
        seed: Some(|store| destroy(store, 2, 1)),
        rows: Some(&[(2, 1, OWN)]),
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::ArtifactInventoryUnrecognized)
    );
    Ok(())
}

#[test]
fn an_empty_world_recovers_to_nothing() -> TestResult {
    let mut world = Scene {
        rows: Some(&[]),
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.recover(), Ok(retained(0)));
    Ok(())
}

#[test]
fn an_unreadable_ledger_refuses_and_deletes_nothing() -> TestResult {
    let mut world = Scene {
        garbage: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    world.corrupt_ledger()?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    world.expect_counts(2, 1)
}

#[test]
fn the_next_start_recovers_an_orphan_of_this_store() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, OWN), (2, 2, OWN)]),
        wraps: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(world.restart()?, None);
    world.expect_state(0, 0, &[2])
}

fn fence_sql(timeline: TimelineId, code: u8, malformed: bool) -> String {
    let pragma = if malformed {
        "PRAGMA ignore_check_constraints = ON;"
    } else {
        ""
    };
    format!(
        "{pragma} INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code) \
         VALUES ('{timeline}', zeroblob(32), {code});"
    )
}

#[test]
fn a_fenced_recorded_root_keeps_its_attempt_and_readiness_stays_ready() -> TestResult {
    for (code, malformed) in [(2, false), (9, true)] {
        let case = format!("code {code}, malformed {malformed}");
        let mut world = Scene {
            rows: Some(&[(2, 1, OWN), (3, 1, OWN)]),
            wraps: &[(2, 1), (3, 1)],
            ..Scene::EMPTY
        }
        .build()?;
        let fenced = TimelineId::new();
        world.own_record_at(2, 1, fenced)?;
        world.own_record(3, 1)?;
        assert_eq!(
            world.restart_after(&fence_sql(fenced, code, malformed))?,
            None,
            "{case}"
        );
        world.expect_state(1, 1, &[1])?;
        assert_eq!(world.staging_rows()?[0].owner_id, owner(2)?, "{case}");
        assert_eq!(world.recover(), Ok(retained(1)), "{case}");
        world.expect_state(1, 1, &[1])?;
    }
    Ok(())
}

const UNPARSABLE_ROOT: &str = "ZZZZZZZZZZZZZZZZZZZZZZZZZZ";

fn raw_record_count(world: &World) -> TestResult<i64> {
    Ok(world.raw_connection()?.query_row(
        "SELECT count(*) FROM subject_key_staging",
        [],
        |row| row.get(0),
    )?)
}

/// The files, the ledger epochs and the staging rows left in the world.
fn what_is_left(world: &World) -> TestResult<(usize, Vec<u64>, i64)> {
    Ok((
        world.files()?.len(),
        world.ledger_epochs()?,
        raw_record_count(world)?,
    ))
}

fn assert_unparsable_root_refuses(sql: &str) -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, OWN)]),
        wraps: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(
        world.restart_after(sql)?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert_eq!(what_is_left(&world)?, (1, vec![1], 1));
    Ok(())
}

#[test]
fn an_unparsable_recorded_root_refuses_readiness_and_deletes_nothing() -> TestResult {
    assert_unparsable_root_refuses(&format!(
        "PRAGMA ignore_check_constraints = ON; \
         UPDATE subject_key_staging SET root_timeline_id = '{UNPARSABLE_ROOT}';"
    ))
}

#[test]
fn an_unparsable_root_of_a_foreign_record_refuses_readiness_and_deletes_nothing() -> TestResult {
    let foreign = owner(3)?;
    assert_unparsable_root_refuses(&format!(
        "PRAGMA ignore_check_constraints = ON; DELETE FROM subject_key_staging; {}",
        foreign_insert(&foreign, UNPARSABLE_ROOT)
    ))
}

#[test]
fn a_recovery_refusal_at_start_refuses_readiness_and_releases_the_lock() -> TestResult {
    let mut world = Scene {
        rows: Some(&[]),
        garbage: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(
        world.restart()?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert!(SubjectEncryptorLock::acquire(world.state.path()).is_ok());
    Ok(())
}

#[test]
fn an_unrecognized_reserved_file_refuses_readiness() -> TestResult {
    let mut world = Scene {
        rows: Some(&[]),
        garbage: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    Ok(())
}

#[test]
fn a_held_owner_lock_refuses_before_any_deletion() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, OWN)]),
        garbage: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    assert_eq!(
        world.recover_while_locked(2)?,
        Err(OrphanRecoveryErrorV1::Refused(REGISTRY))
    );
    world.expect_counts(2, 1)?;
    assert_eq!(world.recover(), Ok(retained(0)));
    Ok(())
}

#[test]
fn a_failed_file_deletion_keeps_the_row_and_the_record() -> TestResult {
    let mut world = Scene {
        rows: Some(&[(2, 1, OWN)]),
        garbage: &[(2, 1)],
        records: &[(2, 1)],
        ..Scene::EMPTY
    }
    .build()?;
    world.loosen(2, 1)?;
    assert_eq!(
        world.recover(),
        Err(OrphanRecoveryErrorV1::Refused(DURABLE_WRITE))
    );
    world.expect_state(2, 1, &[1])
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
