#![cfg(any(test, feature = "test-support"))]
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_core::EntityId;
use pos_core::{
    ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, Hash, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1,
    TimelineMeta,
};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1,
};
use pos_crypto::subject_nonce_ledger::{absent_at_start_evidence, AbsentArtifactKindV1};
use pos_owner_bridge_codec::{
    encode_subject_credential_binding, CoseEs256PublicKey, OwnerUserHandle,
    SubjectCredentialBindingInputV1, SubjectCredentialBindingV1, SubjectId, TransportCodes,
    MAX_SUBJECT_CREDENTIAL_BINDING_BYTES,
};
use pos_store::owner_store_binding::OwnerStoreContextV1;
use pos_store::owner_store_composition::{release_retired_roots_in, OwnerStoreRootGuardV1};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use pos_store::sqlite::owner_store_adapters::{
    confirm_key_deletion, key_lifecycle, record_key_deletion_started,
};
use pos_store::sqlite::subject_key_deletion::{
    subject_key_deletion_receipt_digest, subject_key_destruction_request_digest,
};
use pos_store::sqlite::subject_key_staging::SubjectKeyLifecycleV1;
use pos_store::sqlite::SqliteStore;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::*;
use crate::root::{OwnerRootErrorV1, OwnerRootPathsV1, OwnerRootV1};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";
const LEDGER: &str = "subject-nonce-ledger.v1";
const KEYS: &str = "subject-keys.v1";
const COSE_KEY: &str = "a50102032620012158206b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2962258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const FAKE_IDENTITY: [u8; 3] = [9, 9, 9];
const FULL_SCHEDULE: [Duration; 7] = [
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(160),
    Duration::from_millis(320),
    Duration::from_millis(640),
];

fn derived<const N: usize>(label: &str) -> [u8; N] {
    std::array::from_fn(|index| {
        let mut hasher = Sha256::new();
        hasher.update(label.as_bytes());
        hasher.update([u8::try_from(index / 32).unwrap_or(u8::MAX)]);
        hasher.finalize()[index % 32]
    })
}

fn absent(byte: u8, epoch: u64, kind: AbsentArtifactKindV1) -> TestResult<Vec<u8>> {
    Ok(absent_at_start_evidence(&owner(byte)?, epoch, kind))
}

fn sha(bytes: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    digest.to_vec()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap_or(0))
        .collect()
}

const fn subject(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

fn owner(byte: u8) -> TestResult<String> {
    Ok(subject_owner_id(subject(byte))?)
}

fn hex_owner(byte: u8) -> TestResult<String> {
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

fn request(byte: u8, epoch: u64) -> TestResult<KeyDestructionRequestV1> {
    Ok(KeyDestructionRequestV1::new(
        identity(byte, epoch)?,
        digest(byte),
        digest(200),
    ))
}

fn registry_with(store: &SqliteStore, byte: u8, epoch: u64) -> TestResult<KeyRegistryStateV1> {
    let mut registry = store.load_key_registry()?.ok_or("no registry")?;
    registry.register_key(KeyRegistrationV1::new(
        identity(byte, epoch)?,
        digest(byte),
        None,
    ))?;
    Ok(registry)
}

fn pend(store: &mut SqliteStore, byte: u8, epoch: u64) -> TestResult {
    store.save_key_registry(&registry_with(store, byte, epoch)?)?;
    store.begin_key_registry_destruction(request(byte, epoch)?)?;
    Ok(())
}

fn registry_holding(
    store: &SqliteStore,
    identity: KeyIdentityV1,
    seed: u8,
) -> TestResult<KeyRegistryStateV1> {
    let mut registry = store.load_key_registry()?.ok_or("no registry")?;
    registry.register_key(KeyRegistrationV1::new(identity, digest(seed), None))?;
    Ok(registry)
}

/// A pending epoch-one record of an owner id that the generic registry path
/// accepts whatever its form.
fn pend_owner(store: &mut SqliteStore, owner_id: &str, seed: u8) -> TestResult {
    let identity = KeyIdentityV1::new(
        OwnerIdV1::new(owner_id)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    );
    store.save_key_registry(&registry_holding(store, identity, seed)?)?;
    store.begin_key_registry_destruction(KeyDestructionRequestV1::new(
        identity,
        digest(seed),
        digest(200),
    ))?;
    Ok(())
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

fn binding_of(owner: &str, byte: u8, epoch: u64) -> TestResult<Vec<u8>> {
    let public_key = CoseEs256PublicKey::from_canonical_encoding(&hex(COSE_KEY))
        .ok()
        .ok_or("key")?;
    let transports = TransportCodes::new(&[0]).ok().ok_or("transports")?;
    let binding = SubjectCredentialBindingV1::new(SubjectCredentialBindingInputV1 {
        owner_id: owner,
        subject_id: SubjectId::from_bytes([byte; 16]),
        epoch,
        credential_id: &[0x80, 0x81],
        user_handle: OwnerUserHandle::from_bytes([7; 32]),
        public_key,
        backup_eligible: false,
        backup_state: false,
        sign_count: 0,
        transports,
    })
    .ok()
    .ok_or("binding")?;
    let mut buffer = [0_u8; MAX_SUBJECT_CREDENTIAL_BINDING_BYTES];
    let length = encode_subject_credential_binding(&binding, &mut buffer)
        .ok()
        .ok_or("encode")?;
    Ok(buffer[..length].to_vec())
}

fn binding_bytes(byte: u8, epoch: u64) -> TestResult<Vec<u8>> {
    binding_of(&owner(byte)?, byte, epoch)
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

fn file_id_of(path: &Path) -> TestResult<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    Ok(SubjectStoreFileIdV1::Linux {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
    .snl1_encoding())
}

fn confirmed(
    request: &KeyDestructionRequestV1,
    artifact: SubjectKeyDeletionArtifactV1,
    artifact_identity: &[u8],
    evidence: &[u8],
) -> SubjectKeyDeletionRowV1 {
    SubjectKeyDeletionRowV1 {
        artifact,
        artifact_identity: artifact_identity.to_vec(),
        state: SubjectKeyDeletionStateV1::Confirmed(subject_key_deletion_receipt_digest(
            &subject_key_destruction_request_digest(request),
            artifact,
            artifact_identity,
            evidence,
        )),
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

fn prepare_store(store: &mut SqliteStore) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&KeyRegistryStateV1::new())?;
    Ok(())
}

fn bind_store(store: &mut SqliteStore) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("destruction-test", [3; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    store.create_timeline_with_meta(TimelineMeta::root_owned("subject", subject(1)))?;
    Ok(())
}

fn open_prepared(path: &Path) -> TestResult<SqliteStore> {
    let mut store = open_raw(path)?;
    prepare_store(&mut store)?;
    bind_store(&mut store)?;
    Ok(store)
}

fn create_store(path: &Path, seed: impl FnOnce(&mut SqliteStore) -> TestResult) -> TestResult {
    let mut store = open_prepared(path)?;
    seed(&mut store)?;
    drop(store);
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(())
}

fn installed_store(
    seed: impl FnOnce(&mut SqliteStore) -> TestResult,
) -> TestResult<tempfile::TempDir> {
    let database = private_directory()?;
    create_store(&database.path().join(MAIN), seed)?;
    install_owner_store_namespace_v1(database.path(), MAIN)?;
    Ok(database)
}

/// The store and the lock a root composes, without the startup steps, so
/// that a test builds a state that the destruction resume has not touched.
struct Parts {
    store: QualifiedSqliteStoreV1,
    lock: SubjectEncryptorLock,
}

struct PartSeams<'a> {
    store: &'a mut QualifiedSqliteStoreV1,
    lock: &'a SubjectEncryptorLock,
}

impl Parts {
    fn seams(&mut self) -> PartSeams<'_> {
        PartSeams {
            store: &mut self.store,
            lock: &self.lock,
        }
    }
}

fn open_store(database: &Path) -> TestResult<QualifiedSqliteStoreV1> {
    let guard =
        OwnerStoreRootGuardV1::lock_lease_free(database, MAIN, OwnerStoreModeLockKindV1::Shared)
            .ok()
            .ok_or("guard")?;
    let composed = guard
        .open(Arc::new(OwnerStoreContextV1::default()))
        .ok()
        .ok_or("store")?;
    Ok(composed.store)
}

/// The empty ledger and the key directory that compose leaves behind.
fn prepare_state(lock: &SubjectEncryptorLock) -> TestResult {
    let empty = SubjectNonceLedgerV1::new(Vec::new())?;
    lock.provision_nonce_ledger_if_absent(empty.as_bytes())
        .ok()
        .ok_or("ledger")?;
    lock.list_and_read_subject_key_artifacts()
        .ok()
        .ok_or("keys")?;
    Ok(())
}

fn open_parts(state: &Path, database: &Path) -> TestResult<Parts> {
    let lock = SubjectEncryptorLock::acquire(state).ok().ok_or("lock")?;
    let store = open_store(database)?;
    prepare_state(&lock)?;
    Ok(Parts { store, lock })
}

/// The parts of one test and the directory whose retired guards the test
/// gives back, so tests sharing a process never exhaust the retirement slot.
struct ClosingRoot(Vec<Parts>, PathBuf);

impl Drop for ClosingRoot {
    fn drop(&mut self) {
        for parts in std::mem::take(&mut self.0) {
            parts.store.close().ok();
        }
        release_retired_roots_in(&self.1);
    }
}

struct World {
    root: ClosingRoot,
    state: tempfile::TempDir,
    database: tempfile::TempDir,
}

impl World {
    fn open(seed: impl FnOnce(&mut SqliteStore) -> TestResult) -> TestResult<Self> {
        let state = private_directory()?;
        let database = installed_store(seed)?;
        let parts = open_parts(state.path(), database.path())?;
        Ok(Self {
            root: ClosingRoot(vec![parts], database.path().to_path_buf()),
            state,
            database,
        })
    }

    fn root(&mut self) -> &mut Parts {
        &mut self.root.0[0]
    }

    fn close_parts(&mut self) -> TestResult {
        for parts in std::mem::take(&mut self.root.0) {
            parts.store.close().ok().ok_or("close")?;
        }
        Ok(())
    }

    fn compose_and_close(&self) -> Option<OwnerRootErrorV1> {
        let composed = OwnerRootV1::compose(&OwnerRootPathsV1 {
            state_directory: self.state.path(),
            database_directory: self.database.path(),
            main_basename: MAIN,
        });
        composed.map_or_else(Some, |root| root.close().err())
    }

    /// Close the parts, run `sql` over the closed store, compose the owner
    /// root as the next invocation does, close it, and open the parts again.
    fn restart_after(&mut self, sql: &str) -> TestResult<Option<OwnerRootErrorV1>> {
        self.close_parts()?;
        self.raw_connection()?.execute_batch(sql)?;
        let refusal = self.compose_and_close();
        let parts = open_parts(self.state.path(), self.database.path())?;
        self.root.0.push(parts);
        Ok(refusal)
    }

    fn restart(&mut self) -> TestResult<Option<OwnerRootErrorV1>> {
        self.restart_after("")
    }

    fn registry_state(&self) -> TestResult<Vec<u8>> {
        Ok(self.raw_connection()?.query_row(
            "SELECT state_cbor FROM key_registry WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?)
    }

    fn leaf(&self) -> PathBuf {
        self.state.path().join("pigloros")
    }

    fn raw_connection(&self) -> TestResult<rusqlite::Connection> {
        Ok(rusqlite::Connection::open(self.database.path().join(MAIN))?)
    }

    fn file_id(&mut self) -> SubjectStoreFileIdV1 {
        self.root().seams().store.store_file_id()
    }

    fn set_ledger_bytes(&self, bytes: &[u8]) -> TestResult {
        let path = self.leaf().join(LEDGER);
        fs::write(&path, bytes)?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn set_ledger(&mut self, rows: &[(u8, u64)]) -> TestResult {
        let own = self.file_id();
        let rows = rows
            .iter()
            .map(|&(byte, epoch)| row(byte, epoch, own))
            .collect::<TestResult<Vec<_>>>()?;
        self.set_ledger_bytes(SubjectNonceLedgerV1::new(rows)?.as_bytes())
    }

    fn ledger_bytes(&self) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.leaf().join(LEDGER))?)
    }

    fn ledger_epochs(&self) -> TestResult<Vec<u64>> {
        let ledger = SubjectNonceLedgerV1::from_bytes(&self.ledger_bytes()?)?;
        Ok(ledger.rows().map(|row| row.epoch).collect())
    }

    fn path(&self, wrap: bool, byte: u8, epoch: u64, suffix: &str) -> TestResult<PathBuf> {
        let (kind, extension) = if wrap {
            ("wrap", "skw1")
        } else {
            ("binding", "scb1")
        };
        Ok(self.leaf().join(KEYS).join(format!(
            "{kind}.{}.{epoch}.{extension}{suffix}",
            hex_owner(byte)?
        )))
    }

    fn stage(
        &mut self,
        kind: SubjectKeyArtifactKind,
        byte: u8,
        epoch: u64,
        bytes: &[u8],
    ) -> TestResult {
        let name = SubjectKeyArtifactName::new(kind, &owner(byte)?, epoch).ok_or("name")?;
        self.root()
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

    fn stage_binding(&mut self, byte: u8, epoch: u64) -> TestResult {
        self.stage(
            SubjectKeyArtifactKind::Binding,
            byte,
            epoch,
            &binding_bytes(byte, epoch)?,
        )
    }

    /// The wrap and the binding of the identity.
    fn stage_all(&mut self, byte: u8, epoch: u64) -> TestResult {
        self.stage_wrap(byte, epoch)?;
        self.stage_binding(byte, epoch)
    }

    fn stage_temporary_wrap(&self, byte: u8, epoch: u64) -> TestResult<Vec<u8>> {
        let path = self.path(true, byte, epoch, ".tmp")?;
        fs::write(&path, wrap_bytes(byte, epoch)?)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        file_id_of(&path)
    }

    fn files(&self) -> TestResult<Vec<String>> {
        let mut names = fs::read_dir(self.leaf().join(KEYS))?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        names.sort();
        Ok(names)
    }

    fn run(&mut self) -> Outcome<DestructionReportV1> {
        let seams = self.root().seams();
        resume_destructions(seams.lock, seams.store)
    }

    fn receipts(&mut self, byte: u8, epoch: u64) -> TestResult<Vec<SubjectKeyDeletionRowV1>> {
        let request = request(byte, epoch)?;
        Ok(self
            .root()
            .seams()
            .store
            .guarded(|binding| {
                pos_store::sqlite::owner_store_adapters::key_deletion_receipts(binding, &request)
            })
            .map_err(|_| "guard")??)
    }

    fn start(
        &mut self,
        (byte, epoch): (u8, u64),
        artifact: SubjectKeyDeletionArtifactV1,
        artifact_identity: &[u8],
    ) -> TestResult {
        let request = request(byte, epoch)?;
        self.root()
            .seams()
            .store
            .guarded(|binding| {
                record_key_deletion_started(binding, &request, artifact, artifact_identity)
            })
            .map_err(|_| "guard")??;
        Ok(())
    }

    fn confirm(
        &mut self,
        (byte, epoch): (u8, u64),
        artifact: SubjectKeyDeletionArtifactV1,
        artifact_identity: &[u8],
    ) -> TestResult {
        let request = request(byte, epoch)?;
        self.root()
            .seams()
            .store
            .guarded(|binding| {
                confirm_key_deletion(binding, &request, artifact, artifact_identity, b"earlier")
            })
            .map_err(|_| "guard")??;
        Ok(())
    }

    fn lifecycle(&mut self, byte: u8, epoch: u64) -> TestResult<SubjectKeyLifecycleV1> {
        let owner = owner(byte)?;
        Ok(self
            .root()
            .seams()
            .store
            .guarded(|binding| key_lifecycle(binding, &owner, epoch))
            .map_err(|_| "guard")??)
    }

    fn expect_destroyed(&mut self, byte: u8, epoch: u64) -> TestResult {
        assert_eq!(
            self.lifecycle(byte, epoch)?,
            SubjectKeyLifecycleV1::Destroyed
        );
        Ok(())
    }

    fn expect_pending(&mut self, byte: u8, epoch: u64) -> TestResult {
        assert_eq!(
            self.lifecycle(byte, epoch)?,
            SubjectKeyLifecycleV1::DestructionPending
        );
        Ok(())
    }
}

fn destroyed(identities: &[(u8, u64)]) -> TestResult<Outcome<DestructionReportV1>> {
    Ok(Ok(DestructionReportV1 {
        destroyed: identities
            .iter()
            .map(|&(byte, epoch)| identity(byte, epoch))
            .collect::<TestResult<Vec<_>>>()?,
        failed: Vec::new(),
    }))
}

fn failed(
    byte: u8,
    epoch: u64,
    failure: DestructionFailureV1,
) -> TestResult<Outcome<DestructionReportV1>> {
    Ok(Ok(DestructionReportV1 {
        destroyed: Vec::new(),
        failed: vec![(identity(byte, epoch)?, failure)],
    }))
}

fn pending_one() -> TestResult<World> {
    World::open(|store| pend(store, 1, 1))
}

const WRAP: SubjectKeyDeletionArtifactV1 = SubjectKeyDeletionArtifactV1::Wrap;
const BINDING: SubjectKeyDeletionArtifactV1 = SubjectKeyDeletionArtifactV1::Binding;
const SNL1: SubjectKeyDeletionArtifactV1 = SubjectKeyDeletionArtifactV1::Snl1Row;

fn empty_ledger_evidence() -> TestResult<Vec<u8>> {
    Ok(sha(SubjectNonceLedgerV1::new(Vec::new())?.as_bytes()))
}

#[test]
fn destroys_a_pending_identity_with_a_receipt_for_every_artifact() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    let wrap = file_id_of(&world.path(true, 1, 1, "")?)?;
    let binding = file_id_of(&world.path(false, 1, 1, "")?)?;
    let key = row(1, 1, world.file_id())?.identity_key();

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let request = request(1, 1)?;
    assert_eq!(
        world.receipts(1, 1)?,
        vec![
            confirmed(&request, WRAP, &wrap, b"ENOENT"),
            confirmed(&request, BINDING, &binding, b"ENOENT"),
            confirmed(&request, SNL1, &key, &empty_ledger_evidence()?),
        ]
    );
    assert!(world.files()?.is_empty());
    assert!(world.ledger_epochs()?.is_empty());
    world.expect_destroyed(1, 1)
}

#[test]
fn an_identity_of_a_later_epoch_is_destroyed_without_touching_its_neighbours() -> TestResult {
    let mut world = World::open(|store| pend(store, 1, 2))?;
    world.stage_all(1, 2)?;
    world.stage_wrap(1, 1)?;
    world.stage_wrap(2, 2)?;
    world.set_ledger(&[(1, 1), (1, 2), (2, 2)])?;

    assert_eq!(world.run(), destroyed(&[(1, 2)])?);

    assert_eq!(world.files()?.len(), 2);
    assert_eq!(world.ledger_epochs()?, vec![1, 2]);
    world.expect_destroyed(1, 2)
}

#[test]
fn a_repeated_pass_changes_nothing() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    assert_eq!(world.run(), destroyed(&[(1, 1)])?);
    let receipts = world.receipts(1, 1)?;

    assert_eq!(world.run(), Ok(DestructionReportV1::default()));

    assert_eq!(world.receipts(1, 1)?, receipts);
    world.expect_destroyed(1, 1)
}

#[test]
fn an_identity_without_artifacts_records_absent_at_start_receipts() -> TestResult {
    let mut world = pending_one()?;
    fs::create_dir_all(world.leaf().join(KEYS))?;
    fs::write(world.leaf().join(KEYS).join("notes.txt"), b"unrelated")?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let request = request(1, 1)?;
    let marker = ABSENT_AT_START_IDENTITY;
    assert_eq!(
        world.receipts(1, 1)?,
        vec![
            confirmed(
                &request,
                WRAP,
                &marker,
                &absent(1, 1, AbsentArtifactKindV1::Wrap)?
            ),
            confirmed(
                &request,
                BINDING,
                &marker,
                &absent(1, 1, AbsentArtifactKindV1::Binding)?
            ),
            confirmed(
                &request,
                SNL1,
                &marker,
                &absent(1, 1, AbsentArtifactKindV1::Snl1Row)?
            ),
        ]
    );
    assert_eq!(world.files()?, vec!["notes.txt".to_owned()]);
    world.expect_destroyed(1, 1)
}

#[test]
fn a_resumed_absent_at_start_receipt_carries_the_same_evidence() -> TestResult {
    let mut world = pending_one()?;
    world.start((1, 1), WRAP, &ABSENT_AT_START_IDENTITY)?;
    world.set_ledger(&[(2, 1)])?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let wraps: Vec<_> = world
        .receipts(1, 1)?
        .into_iter()
        .filter(|row| row.artifact == WRAP)
        .collect();
    assert_eq!(
        wraps,
        vec![confirmed(
            &request(1, 1)?,
            WRAP,
            &ABSENT_AT_START_IDENTITY,
            &absent(1, 1, AbsentArtifactKindV1::Wrap)?
        )]
    );
    Ok(())
}

#[test]
fn a_failing_identity_blocks_neither_the_pass_nor_another_identity() -> TestResult {
    let mut world = World::open(|store| {
        pend(store, 1, 1)?;
        pend(store, 2, 1)
    })?;
    world.stage_wrap(1, 1)?;
    world.start((1, 1), WRAP, &FAKE_IDENTITY)?;
    world.stage_all(2, 1)?;
    world.set_ledger(&[(2, 1)])?;

    let report = world.run();

    assert_eq!(
        report,
        Ok(DestructionReportV1 {
            destroyed: vec![identity(2, 1)?],
            failed: vec![(
                identity(1, 1)?,
                DestructionFailureV1::ArtifactIdentityMismatch
            )],
        })
    );
    world.expect_pending(1, 1)?;
    world.expect_destroyed(2, 1)?;
    assert_eq!(world.files()?.len(), 1);
    Ok(())
}

#[test]
fn resumes_after_a_started_receipt_whose_file_is_still_present() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    let wrap = file_id_of(&world.path(true, 1, 1, "")?)?;
    world.start((1, 1), WRAP, &wrap)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let rows = world.receipts(1, 1)?;
    assert_eq!(
        rows.iter()
            .filter(|row| row.artifact == WRAP)
            .collect::<Vec<_>>(),
        vec![&confirmed(&request(1, 1)?, WRAP, &wrap, b"ENOENT")]
    );
    world.expect_destroyed(1, 1)
}

#[test]
fn confirms_a_started_receipt_whose_file_is_already_gone() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    let wrap = file_id_of(&world.path(true, 1, 1, "")?)?;
    world.start((1, 1), WRAP, &wrap)?;
    fs::remove_file(world.path(true, 1, 1, "")?)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let rows = world.receipts(1, 1)?;
    assert_eq!(
        rows.iter()
            .filter(|row| row.artifact == WRAP)
            .collect::<Vec<_>>(),
        vec![&confirmed(&request(1, 1)?, WRAP, &wrap, b"ENOENT")]
    );
    world.expect_destroyed(1, 1)
}

#[test]
fn records_the_missing_started_receipt_of_a_second_file_of_one_kind() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    let canonical = file_id_of(&world.path(true, 1, 1, "")?)?;
    let temporary = world.stage_temporary_wrap(1, 1)?;
    world.start((1, 1), WRAP, &canonical)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let request = request(1, 1)?;
    let mut expected = vec![
        confirmed(&request, WRAP, &canonical, b"ENOENT"),
        confirmed(&request, WRAP, &temporary, b"ENOENT"),
    ];
    expected.sort_by(|left, right| left.artifact_identity.cmp(&right.artifact_identity));
    let wraps: Vec<_> = world
        .receipts(1, 1)?
        .into_iter()
        .filter(|row| row.artifact == WRAP)
        .collect();
    assert_eq!(wraps, expected);
    assert!(world.files()?.is_empty());
    Ok(())
}

#[test]
fn a_file_under_another_identity_than_recorded_is_never_deleted() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.start((1, 1), WRAP, &FAKE_IDENTITY)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactIdentityMismatch)?
    );

    assert_eq!(world.files()?.len(), 2);
    world.expect_pending(1, 1)
}

#[test]
fn a_file_that_appeared_after_an_absent_at_start_receipt_fails_closed() -> TestResult {
    let mut world = pending_one()?;
    world.start((1, 1), WRAP, &ABSENT_AT_START_IDENTITY)?;
    world.stage_wrap(1, 1)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactIdentityMismatch)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn resumes_a_ledger_replacement_that_already_happened() -> TestResult {
    let mut world = pending_one()?;
    world.set_ledger(&[(2, 1)])?;
    let key = row(1, 1, world.file_id())?.identity_key();
    world.start((1, 1), SNL1, &key)?;
    let ledger_file = world.leaf().join(LEDGER);
    let before = file_id_of(&ledger_file)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert_ne!(file_id_of(&ledger_file)?, before);
    assert_eq!(world.ledger_epochs()?, vec![1]);
    let rows = world.receipts(1, 1)?;
    assert_eq!(
        rows.iter()
            .filter(|row| row.artifact == SNL1)
            .collect::<Vec<_>>(),
        vec![&confirmed(
            &request(1, 1)?,
            SNL1,
            &key,
            &sha(&world.ledger_bytes()?)
        )]
    );
    world.expect_destroyed(1, 1)
}

#[test]
fn resumes_a_ledger_replacement_that_has_not_happened() -> TestResult {
    let mut world = pending_one()?;
    world.set_ledger(&[(1, 1)])?;
    let key = row(1, 1, world.file_id())?.identity_key();
    world.start((1, 1), SNL1, &key)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert!(world.ledger_epochs()?.is_empty());
    let rows = world.receipts(1, 1)?;
    assert_eq!(
        rows.iter()
            .filter(|row| row.artifact == SNL1)
            .collect::<Vec<_>>(),
        vec![&confirmed(
            &request(1, 1)?,
            SNL1,
            &key,
            &empty_ledger_evidence()?
        )]
    );
    Ok(())
}

#[test]
fn a_ledger_row_that_appeared_after_an_absent_at_start_receipt_fails_closed() -> TestResult {
    let mut world = pending_one()?;
    world.start((1, 1), SNL1, &ABSENT_AT_START_IDENTITY)?;
    world.set_ledger(&[(1, 1)])?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactIdentityMismatch)?
    );

    assert_eq!(world.ledger_epochs()?, vec![1]);
    world.expect_pending(1, 1)
}

#[test]
fn a_ledger_that_does_not_decode_keeps_the_identity_pending_after_the_files() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger_bytes(b"not a ledger")?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );

    assert!(world.files()?.is_empty());
    world.expect_pending(1, 1)?;
    world.set_ledger(&[])?;
    assert_eq!(world.run(), destroyed(&[(1, 1)])?);
    world.expect_destroyed(1, 1)
}

#[test]
fn an_entry_that_is_not_a_regular_file_refuses_the_inventory() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    fs::create_dir(world.path(true, 1, 1, ".tmp")?)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?.len(), 3);
    world.expect_pending(1, 1)
}

#[test]
fn a_reserved_name_that_parses_as_neither_codec_refuses_its_identity() -> TestResult {
    let mut world = pending_one()?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, b"garbage")?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    world.expect_pending(1, 1)
}

#[test]
fn entries_that_name_another_identity_or_none_never_fail_this_one() -> TestResult {
    let mut world = World::open(|store| {
        pend(store, 1, 1)?;
        pend(store, 2, 1)
    })?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    let keys = world.leaf().join(KEYS);
    fs::create_dir(keys.join("directory"))?;
    fs::create_dir(world.path(true, 3, 1, "")?)?;
    fs::write(world.path(false, 2, 1, "")?, b"garbage")?;

    let report = world.run();

    assert_eq!(
        report,
        Ok(DestructionReportV1 {
            destroyed: vec![identity(1, 1)?],
            failed: vec![(
                identity(2, 1)?,
                DestructionFailureV1::ArtifactInventoryUnrecognized
            )],
        })
    );
    world.expect_destroyed(1, 1)?;
    world.expect_pending(2, 1)
}

#[test]
fn a_directory_that_cannot_be_listed_keeps_the_identity_pending_for_a_retry() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    let keys = world.leaf().join(KEYS);
    fs::set_permissions(&keys, Permissions::from_mode(0o755))?;

    let outcome = world.run();
    fs::set_permissions(&keys, Permissions::from_mode(0o700))?;

    assert_eq!(
        outcome,
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );
    assert_eq!(world.files()?.len(), 2);
    world.expect_pending(1, 1)
}

#[test]
fn a_file_of_the_identity_under_an_unreserved_name_is_deleted_like_the_others() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    let loose = world.leaf().join(KEYS).join("loose");
    fs::write(&loose, wrap_bytes(1, 1)?)?;
    fs::set_permissions(&loose, Permissions::from_mode(0o600))?;
    let loose_id = file_id_of(&loose)?;
    let wrap = file_id_of(&world.path(true, 1, 1, "")?)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let request = request(1, 1)?;
    let mut expected = vec![
        confirmed(&request, WRAP, &loose_id, b"ENOENT"),
        confirmed(&request, WRAP, &wrap, b"ENOENT"),
    ];
    expected.sort_by(|left, right| left.artifact_identity.cmp(&right.artifact_identity));
    let wraps: Vec<_> = world
        .receipts(1, 1)?
        .into_iter()
        .filter(|row| row.artifact == WRAP)
        .collect();
    assert_eq!(wraps, expected);
    assert!(world.files()?.is_empty());
    world.expect_destroyed(1, 1)
}

#[test]
fn a_reserved_name_holding_another_identity_refuses_the_inventory() -> TestResult {
    let mut world = pending_one()?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, &wrap_bytes(2, 1)?)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn a_file_of_the_identity_under_the_name_of_another_epoch_is_deleted() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 2, &wrap_bytes(1, 1)?)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert!(world.files()?.is_empty());
    world.expect_destroyed(1, 1)
}

#[test]
fn a_reserved_name_of_the_other_kind_holding_the_identity_refuses_the_inventory() -> TestResult {
    let mut world = pending_one()?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, &binding_bytes(1, 1)?)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn a_reserved_name_of_the_other_kind_refuses_once_its_own_kind_is_confirmed() -> TestResult {
    let mut world = pending_one()?;
    world.start((1, 1), WRAP, &ABSENT_AT_START_IDENTITY)?;
    world.confirm((1, 1), WRAP, &ABSENT_AT_START_IDENTITY)?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, &binding_bytes(1, 1)?)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn reserved_names_of_another_owner_or_epoch_holding_the_identity_are_deleted() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    world.stage(SubjectKeyArtifactKind::Wrap, 2, 1, &binding_bytes(1, 1)?)?;
    world.stage(SubjectKeyArtifactKind::Binding, 1, 2, &wrap_bytes(1, 1)?)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert!(world.files()?.is_empty());
    world.expect_destroyed(1, 1)
}

#[test]
fn a_reserved_file_that_is_not_private_is_a_definite_failure() -> TestResult {
    let mut world = pending_one()?;
    world.stage_wrap(1, 1)?;
    let wrap = world.path(true, 1, 1, "")?;
    fs::set_permissions(&wrap, Permissions::from_mode(0o644))?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    fs::set_permissions(&wrap, Permissions::from_mode(0o600))?;
    fs::hard_link(&wrap, world.state.path().join("link"))?;
    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn a_file_that_another_holder_locks_is_retried_later() -> TestResult {
    let mut world = pending_one()?;
    world.stage_wrap(1, 1)?;
    let holder = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(world.path(true, 1, 1, "")?)?;
    holder.try_lock()?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );

    drop(holder);
    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn an_identity_that_can_name_no_key_file_is_a_definite_failure() -> TestResult {
    let nil = "subject:00000000000000000000000000000000";
    let mut world = World::open(|store| {
        pend(store, 1, 1)?;
        pend_owner(store, nil, 7)?;
        pend_owner(store, "plain", 8)
    })?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;

    let report = world.run()?;

    assert_eq!(report.destroyed, vec![identity(1, 1)?]);
    assert_eq!(report.failed.len(), 2);
    assert!(report
        .failed
        .iter()
        .all(|(_, failure)| *failure == DestructionFailureV1::ArtifactInventoryUnrecognized));
    Ok(())
}

#[test]
fn a_first_run_without_a_ledger_row_leaves_the_ledger_untouched() -> TestResult {
    let mut world = pending_one()?;
    world.set_ledger(&[(2, 1)])?;
    let ledger = world.leaf().join(LEDGER);
    let (id, bytes) = (file_id_of(&ledger)?, world.ledger_bytes()?);

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert_eq!(file_id_of(&ledger)?, id);
    assert_eq!(world.ledger_bytes()?, bytes);
    world.expect_destroyed(1, 1)
}

#[test]
fn a_resumed_absent_at_start_ledger_receipt_leaves_the_ledger_untouched() -> TestResult {
    let mut world = pending_one()?;
    world.start((1, 1), SNL1, &ABSENT_AT_START_IDENTITY)?;
    world.set_ledger(&[(2, 1)])?;
    let ledger = world.leaf().join(LEDGER);
    let (id, bytes) = (file_id_of(&ledger)?, world.ledger_bytes()?);

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert_eq!(file_id_of(&ledger)?, id);
    assert_eq!(world.ledger_bytes()?, bytes);
    world.expect_destroyed(1, 1)
}

#[test]
fn a_file_of_the_identity_that_is_not_private_under_an_unreserved_name_is_a_definite_failure(
) -> TestResult {
    let mut world = pending_one()?;
    world.set_ledger(&[(1, 1)])?;
    let loose = world.leaf().join(KEYS).join("loose");
    fs::write(&loose, wrap_bytes(1, 1)?)?;
    fs::set_permissions(&loose, Permissions::from_mode(0o644))?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?, vec!["loose".to_owned()]);
    world.expect_pending(1, 1)
}

#[test]
fn resumes_when_one_of_two_started_unreserved_files_was_already_unlinked() -> TestResult {
    let mut world = pending_one()?;
    world.set_ledger(&[(1, 1)])?;
    let first = world.leaf().join(KEYS).join("first");
    let second = world.leaf().join(KEYS).join("second");
    for loose in [&first, &second] {
        fs::write(loose, wrap_bytes(1, 1)?)?;
        fs::set_permissions(loose, Permissions::from_mode(0o600))?;
    }
    let (first_id, second_id) = (file_id_of(&first)?, file_id_of(&second)?);
    world.start((1, 1), WRAP, &first_id)?;
    world.start((1, 1), WRAP, &second_id)?;
    fs::remove_file(&first)?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    let request = request(1, 1)?;
    let mut expected = vec![
        confirmed(&request, WRAP, &first_id, b"ENOENT"),
        confirmed(&request, WRAP, &second_id, b"ENOENT"),
    ];
    expected.sort_by(|left, right| left.artifact_identity.cmp(&right.artifact_identity));
    let wraps: Vec<_> = world
        .receipts(1, 1)?
        .into_iter()
        .filter(|row| row.artifact == WRAP)
        .collect();
    assert_eq!(wraps, expected);
    assert!(world.files()?.is_empty());
    world.expect_destroyed(1, 1)
}

#[test]
fn an_identity_of_epoch_zero_can_name_no_key_file() -> TestResult {
    assert_eq!(names_of(&request(1, 0)?).err(), Some(UNRECOGNIZED));
    Ok(())
}

#[test]
fn a_matched_file_that_is_not_the_observed_file_is_not_unchanged() {
    let observed = [SubjectKeyArtifactObservation {
        name: b"loose".to_vec(),
        file_id: [1, 2],
    }];
    let matched = |kind, name: &[u8], file_id| vec![(kind, name.to_vec(), file_id)];
    let wrap = SubjectKeyArtifactKind::Wrap;

    assert!(unchanged(&matched(wrap, b"loose", [1, 2]), wrap, &observed));
    assert!(!unchanged(
        &matched(wrap, b"loose", [1, 3]),
        wrap,
        &observed
    ));
    assert!(!unchanged(
        &matched(wrap, b"loose", [3, 2]),
        wrap,
        &observed
    ));
    assert!(unchanged(&matched(wrap, b"other", [9, 9]), wrap, &observed));
    assert!(unchanged(
        &matched(SubjectKeyArtifactKind::Binding, b"loose", [9, 9]),
        wrap,
        &observed
    ));
}

#[test]
fn a_directory_over_the_entry_bound_keeps_the_identity_pending_for_a_retry() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    let keys = world.leaf().join(KEYS);
    for index in 0..4_096 {
        fs::write(keys.join(format!("entry-{index}")), b"")?;
    }

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );

    assert_eq!(world.files()?.len(), 4_098);
    world.expect_pending(1, 1)
}

#[test]
fn an_unrelated_entry_does_not_block_a_fully_confirmed_identity() -> TestResult {
    let mut world = pending_one()?;
    for kind in [WRAP, BINDING] {
        world.start((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
        world.confirm((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
    }
    fs::create_dir_all(world.leaf().join(KEYS).join("directory"))?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    world.expect_destroyed(1, 1)
}

#[test]
fn a_confirmed_ledger_row_is_not_replaced_again() -> TestResult {
    let mut world = pending_one()?;
    let key = row(1, 1, world.file_id())?.identity_key();
    world.start((1, 1), SNL1, &key)?;
    world.confirm((1, 1), SNL1, &key)?;
    world.set_ledger(&[(2, 1)])?;
    let before = world.ledger_bytes()?;

    assert_eq!(world.run(), destroyed(&[(1, 1)])?);

    assert_eq!(world.ledger_bytes()?, before);
    world.expect_destroyed(1, 1)
}

#[test]
fn a_file_that_reappears_after_every_kind_was_confirmed_blocks_the_tombstone() -> TestResult {
    let mut world = pending_one()?;
    for kind in [WRAP, BINDING] {
        world.start((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
        world.confirm((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
    }
    world.stage_wrap(1, 1)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactIdentityMismatch)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn a_wrap_that_reappears_while_the_binding_is_deleted_blocks_the_tombstone() -> TestResult {
    let mut world = pending_one()?;
    world.start((1, 1), WRAP, &ABSENT_AT_START_IDENTITY)?;
    world.confirm((1, 1), WRAP, &ABSENT_AT_START_IDENTITY)?;
    world.stage_all(1, 1)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactIdentityMismatch)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn a_ledger_row_that_reappears_after_its_receipt_was_confirmed_blocks_the_tombstone() -> TestResult
{
    let mut world = pending_one()?;
    for kind in [WRAP, BINDING] {
        world.start((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
        world.confirm((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
    }
    world.start((1, 1), SNL1, &ABSENT_AT_START_IDENTITY)?;
    world.confirm((1, 1), SNL1, &ABSENT_AT_START_IDENTITY)?;
    world.set_ledger(&[(1, 1)])?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactIdentityMismatch)?
    );

    assert_eq!(world.ledger_epochs()?, vec![1]);
    world.expect_pending(1, 1)
}

/// An identity whose three receipts are all confirmed, so the final check is
/// the only thing between it and the tombstone.
fn all_confirmed() -> TestResult<World> {
    let mut world = pending_one()?;
    for kind in [WRAP, BINDING, SNL1] {
        world.start((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
        world.confirm((1, 1), kind, &ABSENT_AT_START_IDENTITY)?;
    }
    Ok(world)
}

#[test]
fn a_directory_that_cannot_be_listed_blocks_a_fully_confirmed_identity() -> TestResult {
    let mut world = all_confirmed()?;
    let keys = world.leaf().join(KEYS);
    fs::set_permissions(&keys, Permissions::from_mode(0o755))?;

    let outcome = world.run();
    fs::set_permissions(&keys, Permissions::from_mode(0o700))?;

    assert_eq!(
        outcome,
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );
    world.expect_pending(1, 1)
}

#[test]
fn an_unrecognized_entry_blocks_a_fully_confirmed_identity() -> TestResult {
    let mut world = all_confirmed()?;
    fs::create_dir(world.path(true, 1, 1, ".tmp")?)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    world.expect_pending(1, 1)
}

#[test]
fn a_reserved_name_holding_another_identity_blocks_a_fully_confirmed_identity() -> TestResult {
    let mut world = all_confirmed()?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, &wrap_bytes(2, 1)?)?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::ArtifactInventoryUnrecognized)?
    );

    assert_eq!(world.files()?.len(), 1);
    world.expect_pending(1, 1)
}

#[test]
fn an_unreadable_ledger_blocks_a_fully_confirmed_identity() -> TestResult {
    let mut world = all_confirmed()?;
    world.set_ledger_bytes(b"not a ledger")?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );

    world.expect_pending(1, 1)
}

#[test]
fn a_missing_ledger_blocks_a_fully_confirmed_identity() -> TestResult {
    let mut world = all_confirmed()?;
    fs::remove_file(world.leaf().join(LEDGER))?;

    assert_eq!(
        world.run(),
        failed(1, 1, DestructionFailureV1::DestructionRetryLater)?
    );

    world.expect_pending(1, 1)
}

#[test]
fn a_refused_started_receipt_leaves_every_file_in_place() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(9, 1)?;
    let seams = world.root().seams();
    let guard = seams
        .lock
        .try_lock_subject_owner_exclusive(&owner(9)?)
        .map_err(|_| "lock")?;

    assert_eq!(
        destroy_identity(seams.lock, &guard, seams.store, request(9, 1)?),
        Err(DestructionFailureV1::DestructionRetryLater)
    );

    drop(guard);
    assert_eq!(world.files()?.len(), 2);
    Ok(())
}

#[test]
fn a_store_that_stays_busy_exhausts_the_schedule() -> TestResult {
    let mut world = pending_one()?;
    let connection = world.raw_connection()?;
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let mut sleeps = Vec::new();
    let result = {
        let seams = world.root().seams();
        resume_with(seams.lock, seams.store, &mut |delay| sleeps.push(delay))
    };

    assert_eq!(sleeps, FULL_SCHEDULE.to_vec());
    assert_eq!(result, Err(DestructionFailureV1::DestructionRetryLater));
    drop(connection);
    Ok(())
}

#[test]
fn a_quarantined_context_ends_the_pass_and_a_definite_failure_does_not() -> TestResult {
    let ids = [
        identity(1, 1)?,
        identity(1, 2)?,
        identity(1, 3)?,
        identity(1, 4)?,
    ];
    let results: [Outcome; 4] = [
        Ok(()),
        Err(DestructionFailureV1::DestructionRetryLater),
        Err(DestructionFailureV1::ContextQuarantined),
        Ok(()),
    ];
    let attempted = std::cell::Cell::new(0);
    let report = report_of(
        ids.into_iter()
            .zip(results)
            .inspect(|_| attempted.set(attempted.get() + 1)),
    );

    assert_eq!(attempted.get(), 3);
    assert_eq!(
        report,
        DestructionReportV1 {
            destroyed: vec![ids[0]],
            failed: vec![
                (ids[1], DestructionFailureV1::DestructionRetryLater),
                (ids[2], DestructionFailureV1::ContextQuarantined),
            ],
        }
    );
    Ok(())
}

#[test]
fn a_quarantine_met_while_resuming_leaves_the_later_identities_unattempted() -> TestResult {
    let requests = [request(1, 1)?, request(1, 2)?, request(1, 3)?];
    let mut attempted = Vec::new();
    let report = resume_each(requests.to_vec(), |request| {
        attempted.push(request.identity);
        match request.identity.epoch {
            2 => Err(DestructionFailureV1::ContextQuarantined),
            _ => Ok(()),
        }
    });

    assert_eq!(attempted, vec![requests[0].identity, requests[1].identity]);
    assert_eq!(report.destroyed, vec![requests[0].identity]);
    assert_eq!(
        report.failed,
        vec![(
            requests[1].identity,
            DestructionFailureV1::ContextQuarantined
        )]
    );
    Ok(())
}

#[test]
fn only_a_quarantined_context_ends_the_attempt_and_every_other_refusal_is_retried() {
    let quarantined = Step::Fail(DestructionFailureV1::ContextQuarantined);
    assert_eq!(refusal(OwnerStoreBindingErrorV1::Unavailable), Step::Busy);
    assert_eq!(
        refusal(OwnerStoreBindingErrorV1::Admission(
            pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1::OperationActive
        )),
        Step::Busy
    );
    assert_eq!(refusal(OwnerStoreBindingErrorV1::Quarantined), quarantined);
    assert_eq!(
        refusal(OwnerStoreBindingErrorV1::Admission(
            pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1::ContextQuarantined
        )),
        quarantined
    );
}

#[test]
fn an_owner_whose_lock_is_held_stays_pending_while_another_completes() -> TestResult {
    let mut world = World::open(|store| {
        pend(store, 1, 1)?;
        pend(store, 2, 1)
    })?;
    world.set_ledger(&[(2, 1)])?;
    let seams = world.root().seams();
    let held = seams.lock.try_lock_subject_owner_exclusive(&owner(1)?);
    assert!(held.is_ok());

    let report = resume_destructions(seams.lock, seams.store);

    assert_eq!(
        report,
        Ok(DestructionReportV1 {
            destroyed: vec![identity(2, 1)?],
            failed: vec![(identity(1, 1)?, DestructionFailureV1::DestructionRetryLater)],
        })
    );
    Ok(())
}

#[test]
fn destroys_one_request_under_the_callers_exclusive_lock() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;
    {
        let seams = world.root().seams();
        let guard = seams
            .lock
            .try_lock_subject_owner_exclusive(&owner(1)?)
            .map_err(|_| "lock")?;
        assert_eq!(
            destroy_identity(seams.lock, &guard, seams.store, request(1, 1)?),
            Ok(())
        );
    }
    assert!(world.files()?.is_empty());
    world.expect_destroyed(1, 1)
}

#[test]
fn refuses_a_request_the_registry_does_not_hold_as_pending() -> TestResult {
    let mut world = pending_one()?;
    let seams = world.root().seams();
    let guard = seams
        .lock
        .try_lock_subject_owner_exclusive(&owner(9)?)
        .map_err(|_| "lock")?;

    assert_eq!(
        destroy_identity(seams.lock, &guard, seams.store, request(9, 1)?),
        Err(DestructionFailureV1::DestructionRetryLater)
    );
    Ok(())
}

#[test]
fn failures_print_their_fixed_text() {
    assert_eq!(
        DestructionFailureV1::ArtifactIdentityMismatch.to_string(),
        "artifact identity mismatch"
    );
    assert_eq!(
        DestructionFailureV1::ArtifactInventoryUnrecognized.to_string(),
        "artifact inventory unrecognized"
    );
    assert_eq!(
        DestructionFailureV1::DestructionRetryLater.to_string(),
        "destruction pending, retry later"
    );
    assert_eq!(
        DestructionFailureV1::ContextQuarantined.to_string(),
        "owner store context quarantined"
    );
    assert_eq!(
        DestructionFailureV1::AuthorizationConflict.to_string(),
        "destruction pending under another authorization"
    );
}

fn two_epochs() -> TestResult<World> {
    World::open(|store| {
        let mut registry = store.load_key_registry()?.ok_or("no registry")?;
        for (epoch, seed) in [(1, 1), (2, 2)] {
            registry.register_key(KeyRegistrationV1::new(
                identity(1, epoch)?,
                digest(seed),
                None,
            ))?;
        }
        store.save_key_registry(&registry)?;
        Ok(())
    })
}

fn destroy_owner_of(world: &mut World, byte: u8) -> TestResult<Outcome<DestructionReportV1>> {
    let id = owner(byte)?;
    let seams = world.root().seams();
    Ok(destroy_owner(seams.lock, seams.store, &id))
}

fn pending_requests(world: &mut World) -> TestResult<Vec<KeyDestructionRequestV1>> {
    Ok(world
        .root()
        .seams()
        .store
        .guarded(pending_key_destructions)
        .map_err(|_| "guard")??)
}

#[test]
fn destroys_every_epoch_of_the_owner_in_ascending_order_and_no_other() -> TestResult {
    let mut world = two_epochs()?;
    world.stage_all(1, 1)?;
    world.stage_all(1, 2)?;
    world.stage_wrap(2, 1)?;
    world.set_ledger(&[(1, 1), (1, 2), (2, 1)])?;

    assert_eq!(
        destroy_owner_of(&mut world, 1)?,
        destroyed(&[(1, 1), (1, 2)])?
    );

    assert_eq!(world.files()?.len(), 1);
    assert_eq!(world.ledger_epochs()?, vec![1]);
    world.expect_destroyed(1, 1)?;
    world.expect_destroyed(1, 2)?;
    assert!(pending_requests(&mut world)?.is_empty());
    Ok(())
}

#[test]
fn a_pending_request_of_another_authorization_is_a_conflict_that_marks_nothing() -> TestResult {
    let foreign = KeyDestructionRequestV1::new(identity(1, 2)?, digest(2), digest(200));
    let mut world = World::open(|store| {
        let mut registry = store.load_key_registry()?.ok_or("no registry")?;
        for (epoch, seed) in [(1, 1), (2, 2)] {
            registry.register_key(KeyRegistrationV1::new(
                identity(1, epoch)?,
                digest(seed),
                None,
            ))?;
        }
        store.save_key_registry(&registry)?;
        store.begin_key_registry_destruction(foreign)?;
        Ok(())
    })?;

    assert_eq!(
        destroy_owner_of(&mut world, 1)?,
        Err(DestructionFailureV1::AuthorizationConflict)
    );

    assert_eq!(pending_requests(&mut world)?, vec![foreign]);
    Ok(())
}

#[test]
fn a_definite_failure_of_one_epoch_still_destroys_the_next() -> TestResult {
    let mut world = two_epochs()?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, b"garbage")?;
    world.stage_all(1, 2)?;
    world.set_ledger(&[(1, 2)])?;

    assert_eq!(
        destroy_owner_of(&mut world, 1)?,
        Ok(DestructionReportV1 {
            destroyed: vec![identity(1, 2)?],
            failed: vec![(
                identity(1, 1)?,
                DestructionFailureV1::ArtifactInventoryUnrecognized
            )],
        })
    );

    world.expect_pending(1, 1)?;
    world.expect_destroyed(1, 2)?;
    let pending = pending_requests(&mut world)?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].identity, identity(1, 1)?);
    assert_eq!(pending[0].expected_material_digest, digest(1));
    Ok(())
}

#[test]
fn a_rerun_finishes_the_pending_epochs_and_a_third_run_has_nothing_to_mark() -> TestResult {
    let mut world = two_epochs()?;
    world.stage(SubjectKeyArtifactKind::Wrap, 1, 1, b"garbage")?;
    world.stage_all(1, 2)?;
    world.set_ledger(&[(1, 2)])?;
    assert!(destroy_owner_of(&mut world, 1)?.is_ok());
    let before = pending_requests(&mut world)?;
    fs::remove_file(world.path(true, 1, 1, "")?)?;

    assert_eq!(destroy_owner_of(&mut world, 1)?, destroyed(&[(1, 1)])?);

    assert_eq!(before.len(), 1);
    assert!(pending_requests(&mut world)?.is_empty());
    world.expect_destroyed(1, 1)?;
    assert_eq!(
        destroy_owner_of(&mut world, 1)?,
        Err(DestructionFailureV1::DestructionRetryLater)
    );
    Ok(())
}

#[test]
fn an_owner_lock_held_elsewhere_marks_nothing() -> TestResult {
    let mut world = two_epochs()?;
    let id = owner(1)?;
    {
        let seams = world.root().seams();
        let held = seams.lock.try_lock_subject_owner_shared(&id);
        assert!(held.is_ok());
        assert_eq!(
            destroy_owner(seams.lock, seams.store, &id),
            Err(DestructionFailureV1::DestructionRetryLater)
        );
    }
    assert!(pending_requests(&mut world)?.is_empty());
    assert_eq!(
        world.lifecycle(1, 1)?,
        SubjectKeyLifecycleV1::Live(digest(1))
    );
    Ok(())
}

#[test]
fn a_store_that_stays_busy_keeps_the_marking_on_the_schedule() -> TestResult {
    let mut world = two_epochs()?;
    let connection = world.raw_connection()?;
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let id = owner(1)?;
    let mut sleeps = Vec::new();
    let result = {
        let seams = world.root().seams();
        destroy_owner_with(seams.lock, seams.store, &id, &mut |delay| {
            sleeps.push(delay);
        })
    };

    assert_eq!(sleeps, FULL_SCHEDULE.to_vec());
    assert_eq!(result, Err(DestructionFailureV1::DestructionRetryLater));
    let mut again = Vec::new();
    let second = {
        let seams = world.root().seams();
        destroy_owner_with(seams.lock, seams.store, &id, &mut |delay| {
            again.push(delay);
        })
    };
    assert_eq!(again, FULL_SCHEDULE.to_vec());
    assert_eq!(second, Err(DestructionFailureV1::DestructionRetryLater));
    drop(connection);
    Ok(())
}

mod startup;
