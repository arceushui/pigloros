#![cfg(any(test, feature = "test-support"))]
//! The owner write API over a qualified store: the tag refusal before any
//! reservation, the A5 gate order, the receipt and predecessor outcomes, the
//! Fork-inherited predecessor, restart with the same or a regenerated MAC key,
//! and the indeterminate commit with its recovery.

use std::cell::RefCell;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::Arc;

use pos_core::{
    ErasureContainmentGateV1, EventStore, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, KeyRegistrationV1, KeyRoleV1, OwnerIdV1, WallTime,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_data::{subject_data_public_header, SubjectDataV1};
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1,
    SubjectPrfOutputV1, SubjectRootKeyV1, SubjectSubkeyV1,
};
use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use ulid::Ulid;

use super::*;
use crate::owner_store_binding::{release_identity, OwnerStoreContextV1};
use crate::owner_store_composition::OwnerStoreRootGuardV1;
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use crate::sqlite::owner_subject_seed::{OwnerSeedWriterV1, SeedAppendV1};
use crate::sqlite::subject_append_receipts::{
    purge_expired_subject_append_receipts, SubjectAppendMacKeyV1, APPEND_MAC_KEY_FILE_NAME,
};
use crate::subject_data_consumer::owner_write::{
    append_owner_subject_field, bind_refusal, operation_key, OwnerSubjectFieldAppendV1,
};
use crate::subject_data_consumer::{
    SubjectDataConsumerErrorV1 as Refusal, SubjectKeyringV1, SubjectNonceReservationPortV1,
    VolatileSubjectNonceLedgerV1, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG as TAG,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Outcome = Result<SubjectDataAppendOutcomeV1, Refusal>;

const MAIN: &str = "store.db";
const SUBJECT: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x22; 16]));
const DATA_EVENTS: &str = "SELECT count(*) FROM events WHERE event_type = 'subject.data.v1'";
const RECEIPTS: &str = "SELECT count(*) FROM subject_data_append_receipts";
const REFUSE_RECEIPTS: &str = "CREATE TRIGGER refuse_receipts
    BEFORE INSERT ON subject_data_append_receipts
    BEGIN SELECT RAISE(ABORT, 'refused'); END";

/// Distinct, non-repeating bytes for one seed.
fn pattern<const N: usize>(seed: u8) -> [u8; N] {
    let mut next = seed;
    std::array::from_fn(|_| {
        next = next.wrapping_mul(31).wrapping_add(17);
        next
    })
}

/// The accepted ADR-097 B4 plaintext `{name: [0.5, 1.0]}` for a short name.
fn weight_set(name: &str) -> Vec<u8> {
    let mut bytes = vec![0xa1, 0x60 + u8::try_from(name.len()).unwrap_or(u8::MAX)];
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(&[0x82, 0xf9, 0x38, 0x00, 0xf9, 0x3c, 0x00]);
    bytes
}

fn signing(owner: &'static str, epoch: u64) -> (SigningKeyMaterial, KeyIdentityV1) {
    let (key, _) = generate_keypair();
    (
        SigningKeyMaterial::new(key),
        KeyIdentityV1::new(owner, KeyRoleV1::TimelineIntegritySigning, epoch),
    )
}

fn private_directory() -> TestResult<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn open_store(directory: &tempfile::TempDir) -> TestResult<SqliteStore> {
    let path = directory.path().join(MAIN);
    Ok(SqliteStore::open(path.to_str().ok_or("path")?)?)
}

fn mode_profile() -> TestResult<GatewayModeProfileRefV1> {
    let profile = GatewayModeProfileRefV1::try_new("owner-subject-append-test", [7; 32])?;
    Ok(profile)
}

fn bind_mode(store: &mut SqliteStore) -> TestResult {
    let profile = mode_profile()?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    Ok(())
}

fn bind_gate(store: &mut SqliteStore) -> TestResult {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(())
}

fn open_bound_store(directory: &tempfile::TempDir) -> TestResult<SqliteStore> {
    let mut store = open_store(directory)?;
    bind_mode(&mut store)?;
    bind_gate(&mut store)?;
    Ok(store)
}

/// Open a store whose mode binding an earlier handle already committed.
fn reopen_bound_store(directory: &tempfile::TempDir) -> TestResult<SqliteStore> {
    let mut store = open_store(directory)?;
    store.attach_mode_binding(&mode_profile()?)?;
    bind_gate(&mut store)?;
    Ok(store)
}

fn subject_wrap(subject: EntityId) -> TestResult<SubjectKeyWrapV1> {
    Ok(SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: subject,
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: pattern::<16>(0x12).to_vec(),
            prf_input: pattern(0x13),
            wrap_salt: pattern(0x14),
            subkey_salt: pattern(0x15),
            wrap_nonce: pattern(0x16),
        },
        &SubjectRootKeyV1::from_bytes(pattern(0x10)),
        &SubjectPrfOutputV1::from_bytes(pattern(0x11)),
    )?)
}

fn root_digest() -> pos_core::Hash {
    SubjectRootKeyV1::from_bytes(pattern(0x10)).material_digest()
}

fn register_signing(
    registry: &mut KeyRegistryStateV1,
    (material, identity): &(SigningKeyMaterial, KeyIdentityV1),
) -> TestResult {
    registry.register_key_for_fixture(KeyRegistrationV1::new(
        *identity,
        material.material_digest(),
        Some(material.public_verification_key()),
    ))?;
    Ok(())
}

fn register_encryption(registry: &mut KeyRegistryStateV1) -> TestResult {
    let encryption = KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(SUBJECT)?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    );
    registry.register_key(KeyRegistrationV1::new(encryption, root_digest(), None))?;
    Ok(())
}

fn unlocked_keyring(
    (material, identity): &(SigningKeyMaterial, KeyIdentityV1),
) -> TestResult<SubjectKeyringV1> {
    let mut keys = SubjectKeyringV1::new(SUBJECT, *identity, material.public_verification_key())?;
    keys.unlock(
        subject_wrap(SUBJECT)?,
        &SubjectPrfOutputV1::from_bytes(pattern(0x11)),
    )?;
    Ok(keys)
}

fn nonce_ledger() -> TestResult<VolatileSubjectNonceLedgerV1> {
    Ok(VolatileSubjectNonceLedgerV1::new(
        SubjectNonceLedgerV1::new([SubjectNonceLedgerRowV1 {
            owner_id: subject_owner_id(SUBJECT)?,
            epoch: 1,
            root_material_digest: *root_digest().as_bytes(),
            store_file_id: SubjectStoreFileIdV1::Linux {
                device: 0,
                inode: 0,
            },
            data_next: 1,
            bootstrap_next: 1,
        }])?,
    ))
}

/// An ordinary writable store before it is closed and installed as an owner store.
///
/// The registry holds the owner identity, a Gateway identity whose material
/// the test keeps, and the subject's encryption key.
struct Seed {
    store: SqliteStore,
    directory: tempfile::TempDir,
    timeline: TimelineId,
    owner: (SigningKeyMaterial, KeyIdentityV1),
    gateway: (SigningKeyMaterial, KeyIdentityV1),
    keys: SubjectKeyringV1,
    nonces: VolatileSubjectNonceLedgerV1,
    writer: OwnerSeedWriterV1,
}

fn seeded_registry(
    owner: &(SigningKeyMaterial, KeyIdentityV1),
    gateway: &(SigningKeyMaterial, KeyIdentityV1),
) -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    register_signing(&mut registry, owner)?;
    register_signing(&mut registry, gateway)?;
    register_encryption(&mut registry)?;
    Ok(registry)
}

fn save_registry(
    store: &mut SqliteStore,
    owner: &(SigningKeyMaterial, KeyIdentityV1),
    gateway: &(SigningKeyMaterial, KeyIdentityV1),
) -> TestResult {
    store.save_key_registry(&seeded_registry(owner, gateway)?)?;
    Ok(())
}

fn seed_timeline(store: &mut SqliteStore) -> TestResult<TimelineId> {
    Ok(store.create_timeline("subject-data")?.id())
}

type Identity = (SigningKeyMaterial, KeyIdentityV1);

fn seeded_store(
    directory: &tempfile::TempDir,
) -> TestResult<(SqliteStore, TimelineId, Identity, Identity)> {
    let mut store = open_bound_store(directory)?;
    let owner = signing("piglor-owner", 1);
    let gateway = signing("timeline-owner", 1);
    save_registry(&mut store, &owner, &gateway)?;
    let timeline = seed_timeline(&mut store)?;
    Ok((store, timeline, owner, gateway))
}

fn seed_state(
    owner: &Identity,
) -> TestResult<(
    SubjectKeyringV1,
    VolatileSubjectNonceLedgerV1,
    OwnerSeedWriterV1,
)> {
    Ok((
        unlocked_keyring(owner)?,
        nonce_ledger()?,
        OwnerSeedWriterV1::new()?,
    ))
}

impl Seed {
    fn assemble(
        directory: tempfile::TempDir,
        (store, timeline, owner, gateway): (SqliteStore, TimelineId, Identity, Identity),
    ) -> TestResult<Self> {
        let (keys, nonces, writer) = seed_state(&owner)?;
        Ok(Self {
            store,
            directory,
            timeline,
            owner,
            gateway,
            keys,
            nonces,
            writer,
        })
    }
}

fn seed() -> TestResult<Seed> {
    let directory = private_directory()?;
    let parts = seeded_store(&directory)?;
    Seed::assemble(directory, parts)
}

fn data_subkey(subject: EntityId) -> TestResult<SubjectSubkeyV1> {
    subject_wrap(subject)?
        .derive_subkey(
            &SubjectRootKeyV1::from_bytes(pattern(0x10)),
            SubjectKeyUseV1::Data,
        )
        .map_err(|error| format!("{error:?}").into())
}

fn other_field_input(
    timeline: TimelineId,
    identity: KeyIdentityV1,
) -> TimelineEventEnvelopeInputV1 {
    TimelineEventEnvelopeInputV1 {
        identity,
        origin_timeline_id: timeline,
        event_id: EventId::new(),
        origin_logical_seq: Seq::from_u64(9),
        entity_id: SUBJECT,
        event_type: Kind::new(SUBJECT_DATA_EVENT_TYPE),
        schema_version: 1,
        wall_time: WallTime::from_micros(1),
        causation_id: None,
        correlation_id: None,
    }
}

/// An SDP1 payload sealing `sealed`, as a clear `subject.data.v1` row would carry it.
fn raw_payload(
    timeline: TimelineId,
    identity: KeyIdentityV1,
    sealed: (EntityId, &str),
) -> TestResult<Vec<u8>> {
    let input = other_field_input(timeline, identity);
    let data = SubjectDataV1::new(sealed_ciphertext(&input, sealed)?)
        .map_err(|error| format!("{error:?}"))?;
    Ok(data.as_bytes().to_vec())
}

/// An SDP1 payload of the subject for a field other than the registered one.
fn other_field_payload(timeline: TimelineId, identity: KeyIdentityV1) -> TestResult<Vec<u8>> {
    raw_payload(timeline, identity, (SUBJECT, "other.field"))
}

/// Install the owner-store namespace and name the installed file.
fn install_namespace(directory: &tempfile::TempDir) -> TestResult<SubjectStoreFileIdV1> {
    let path = directory.path().join(MAIN);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    install_owner_store_namespace_v1(directory.path(), MAIN)?;
    let metadata = std::fs::metadata(&path)?;
    Ok(SubjectStoreFileIdV1::Linux {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

impl Seed {
    /// Commit one value through the owner write API, then reopen the ordinary store.
    fn append(&mut self, timeline: TimelineId, name: &str) -> TestResult<Event> {
        // The owner store cannot be installed while the ordinary one is open.
        let ordinary = std::mem::replace(&mut self.store, SqliteStore::open_in_memory()?);
        drop(ordinary);
        let event = self.writer.append(SeedAppendV1 {
            directory: self.directory.path(),
            main: MAIN,
            keys: &mut self.keys,
            nonces: &mut self.nonces,
            signing: &self.owner.0,
            timeline,
            plaintext: &weight_set(name),
        });
        self.store = reopen_bound_store(&self.directory)?;
        event
    }

    /// A clear `subject.data.v1` Event of the subject with `payload`.
    fn append_raw(&mut self, timeline: TimelineId, payload: Vec<u8>) -> TestResult {
        self.store.append(
            timeline,
            &[EventDraft::new(
                SUBJECT,
                Kind::new(SUBJECT_DATA_EVENT_TYPE),
                CanonicalBytes::from_vec(payload),
            )],
        )?;
        Ok(())
    }

    fn fork(&mut self, parent: TimelineId, at: u64, name: &str) -> TestResult<TimelineId> {
        let child = self.store.fork(parent, Seq::from_u64(at), name)?.id();
        self.writer.forked(parent, child);
        Ok(child)
    }

    /// Close the ordinary store, install the namespace and keep the seeding MAC key.
    fn install(self) -> TestResult<World> {
        let Self {
            store,
            directory,
            timeline,
            owner,
            gateway,
            keys,
            nonces,
            writer,
        } = self;
        drop(store);
        let key = install_namespace(&directory)?;
        let (state, mac_key) = writer.into_state();
        Ok(World {
            mac_key,
            key,
            state,
            directory,
            context: Arc::new(OwnerStoreContextV1::default()),
            guards: RefCell::new(Vec::new()),
            timeline,
            owner,
            gateway,
            keys,
            nonces,
        })
    }
}

/// An installed owner store with the owner's keyring, nonce ledger and MAC key.
struct World {
    directory: tempfile::TempDir,
    state: tempfile::TempDir,
    key: SubjectStoreFileIdV1,
    context: Arc<OwnerStoreContextV1>,
    /// The root guards of every open, which outlive its connection.
    guards: RefCell<Vec<OwnerStoreRootGuardV1>>,
    timeline: TimelineId,
    owner: (SigningKeyMaterial, KeyIdentityV1),
    gateway: (SigningKeyMaterial, KeyIdentityV1),
    keys: SubjectKeyringV1,
    nonces: VolatileSubjectNonceLedgerV1,
    mac_key: SubjectAppendMacKeyV1,
}

/// One append request of a test.
#[derive(Clone, Copy)]
struct Write<'a> {
    timeline: TimelineId,
    epoch: u64,
    tag: &'a str,
    plaintext: &'a [u8],
    retry: u8,
    predecessor: Option<EventId>,
}

const fn write(
    timeline: TimelineId,
    plaintext: &[u8],
    retry: u8,
    predecessor: Option<EventId>,
) -> Write<'_> {
    Write {
        timeline,
        epoch: 1,
        tag: TAG,
        plaintext,
        retry,
        predecessor,
    }
}

/// The owner's write-side state, borrowed apart from the store.
struct Writer<'a> {
    keys: &'a mut SubjectKeyringV1,
    nonces: &'a mut dyn SubjectNonceReservationPortV1,
    mac_key: &'a SubjectAppendMacKeyV1,
    signing: &'a SigningKeyMaterial,
}

fn append_as(
    store: &mut QualifiedSqliteStoreV1,
    Writer {
        keys,
        nonces,
        mac_key,
        signing,
    }: Writer<'_>,
    request: &Write<'_>,
) -> Outcome {
    append_owner_subject_field(
        store,
        keys,
        nonces,
        mac_key,
        &OwnerSubjectFieldAppendV1 {
            timeline_id: request.timeline,
            epoch: request.epoch,
            field_tag: request.tag,
            plaintext: request.plaintext,
            retry_identity: &[request.retry; 32],
            expected_predecessor: request.predecessor,
            signing,
        },
    )
}

impl World {
    fn open(&self) -> TestResult<QualifiedSqliteStoreV1> {
        let guard = OwnerStoreRootGuardV1::lock_lease_free(
            self.directory.path(),
            MAIN,
            OwnerStoreModeLockKindV1::Shared,
        )?;
        let store = QualifiedSqliteStoreV1::open(Arc::clone(&self.context), &guard)?;
        self.guards.borrow_mut().push(guard);
        Ok(store)
    }

    fn append(&mut self, store: &mut QualifiedSqliteStoreV1, request: &Write<'_>) -> Outcome {
        let writer = Writer {
            keys: &mut self.keys,
            nonces: &mut self.nonces,
            mac_key: &self.mac_key,
            signing: &self.owner.0,
        };
        append_as(store, writer, request)
    }

    fn append_with(
        &mut self,
        store: &mut QualifiedSqliteStoreV1,
        nonces: &mut dyn SubjectNonceReservationPortV1,
        request: &Write<'_>,
    ) -> Outcome {
        let writer = Writer {
            keys: &mut self.keys,
            nonces,
            mac_key: &self.mac_key,
            signing: &self.owner.0,
        };
        append_as(store, writer, request)
    }

    /// The next data counter the volatile ledger hands out.
    fn data_next(&self) -> u64 {
        self.nonces
            .ledger()
            .rows()
            .next()
            .map_or(0, |row| row.data_next)
    }

    /// A process restart: a new context, the same store file and the MAC key reloaded.
    fn restart(&mut self) -> TestResult {
        self.context = Arc::new(OwnerStoreContextV1::default());
        self.mac_key = SubjectAppendMacKeyV1::load_or_create(self.state.path())?;
        Ok(())
    }

    /// Close every connection a quarantined context retained and release this
    /// test's own claim on the store file, as a process restart would.
    fn forget_claim(&self) {
        crate::sqlite::owner_store_binding::retained::reclaim();
        if let SubjectStoreFileIdV1::Linux { device, inode } = self.key {
            release_identity([device, inode]);
        }
    }
}

/// Change the store through its own guarded transaction and commit.
fn exec(store: &mut QualifiedSqliteStoreV1, sql: &str) -> TestResult {
    store.guarded(|binding| binding.store().conn.execute_batch(sql))??;
    Ok(())
}

fn count(store: &mut QualifiedSqliteStoreV1, sql: &str) -> TestResult<i64> {
    Ok(store.guarded(|binding| {
        binding
            .store()
            .conn
            .query_row(sql, [], |row| row.get::<_, i64>(0))
    })??)
}

/// Insert one ADR-097 B6 fence row for `timeline`.
fn fence(store: &mut QualifiedSqliteStoreV1, timeline: TimelineId) -> TestResult {
    exec(
        store,
        &format!(
            "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
             VALUES ('{timeline}', x'{}', 2)",
            "09".repeat(32)
        ),
    )
}

fn closed(store: QualifiedSqliteStoreV1) -> TestResult {
    store.close().map_err(|error| format!("{error:?}").into())
}

fn committed(outcome: Outcome) -> TestResult<Event> {
    match outcome {
        Ok(SubjectDataAppendOutcomeV1::Committed(event)) => Ok(event),
        other => Err(format!("expected a commit, got {other:?}").into()),
    }
}

fn duplicate(outcome: Outcome) -> TestResult<Event> {
    match outcome {
        Ok(SubjectDataAppendOutcomeV1::Duplicate(event)) => Ok(event),
        other => Err(format!("expected a duplicate, got {other:?}").into()),
    }
}

/// Run `action` with the transaction-ending seam set; it resets on every exit.
fn with_early_end<T>(action: impl FnOnce() -> T) -> T {
    END_TRANSACTION_EARLY.with(|flag| flag.set(true));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(action));
    END_TRANSACTION_EARLY.with(|flag| flag.set(false));
    result.unwrap_or_else(|payload| std::panic::resume_unwind(payload))
}

/// A reservation port that always answers the same counter.
struct FixedCounter(u64);

impl SubjectNonceReservationPortV1 for FixedCounter {
    fn reserve_data_counter(
        &mut self,
        _identity: KeyIdentityV1,
        _root_material_digest: pos_core::Hash,
    ) -> Result<u64, Refusal> {
        Ok(self.0)
    }

    fn reserve_bootstrap_counter(
        &mut self,
        _identity: KeyIdentityV1,
        _root_material_digest: pos_core::Hash,
    ) -> Result<u64, Refusal> {
        Err(Refusal::NonceReservationRefused)
    }
}

#[test]
fn a_commit_then_a_retry_is_a_duplicate_and_a_changed_request_conflicts() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let (first, second) = (weight_set("first"), weight_set("second"));

    let event = committed(world.append(&mut store, &write(timeline, &first, 1, None)))?;
    assert_eq!(event.event_type.as_str(), SUBJECT_DATA_EVENT_TYPE);
    assert_eq!((world.data_next(), count(&mut store, RECEIPTS)?), (2, 1));

    // The same request again: its stored Event, no new Event, the counter spent.
    let again = duplicate(world.append(&mut store, &write(timeline, &first, 1, None)))?;
    assert_eq!((again.id, again.payload), (event.id, event.payload));
    assert_eq!(world.data_next(), 3);
    assert_eq!(count(&mut store, DATA_EVENTS)?, 1);

    // The same retry identity with another value conflicts with its receipt.
    assert_eq!(
        world.append(&mut store, &write(timeline, &second, 1, None)),
        Err(Refusal::OperationConflict)
    );
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (4, 1));
    closed(store)
}

#[test]
fn only_the_latest_value_is_an_accepted_predecessor() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let (first, second, third) = (
        weight_set("first"),
        weight_set("second"),
        weight_set("third"),
    );
    let event = committed(world.append(&mut store, &write(timeline, &first, 1, None)))?;

    assert_eq!(
        world.append(&mut store, &write(timeline, &second, 2, None)),
        Err(Refusal::PredecessorChanged)
    );
    assert_eq!(world.data_next(), 3);
    let next = committed(world.append(&mut store, &write(timeline, &second, 2, Some(event.id))))?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &third, 3, Some(event.id))),
        Err(Refusal::PredecessorChanged)
    );
    committed(world.append(&mut store, &write(timeline, &third, 3, Some(next.id))))?;
    assert_eq!(
        (
            count(&mut store, DATA_EVENTS)?,
            count(&mut store, RECEIPTS)?
        ),
        (3, 3)
    );
    closed(store)
}

#[test]
fn a_retry_after_the_receipt_was_purged_sees_its_own_event_as_predecessor() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    committed(world.append(&mut store, &write(timeline, &first, 1, None)))?;
    let purged = store.guarded(|binding| {
        purge_expired_subject_append_receipts(
            &binding.store().conn,
            WallTime::from_micros(u64::MAX),
        )
    })??;
    assert_eq!(purged, 1);
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::PredecessorChanged)
    );
    assert_eq!(count(&mut store, DATA_EVENTS)?, 1);
    closed(store)
}

#[test]
fn a_restart_with_the_same_key_is_a_duplicate_and_a_regenerated_key_conflicts() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    let event = committed(world.append(&mut store, &write(timeline, &first, 1, None)))?;
    closed(store)?;

    world.restart()?;
    let mut store = world.open()?;
    let again = duplicate(world.append(&mut store, &write(timeline, &first, 1, None)))?;
    assert_eq!(again.id, event.id);
    closed(store)?;

    std::fs::remove_file(world.state.path().join(APPEND_MAC_KEY_FILE_NAME))?;
    world.restart()?;
    let mut store = world.open()?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::OperationConflict)
    );
    assert_eq!(count(&mut store, DATA_EVENTS)?, 1);
    closed(store)
}

#[test]
fn the_predecessor_follows_the_stitched_fork_chain() -> TestResult {
    let mut seed = seed()?;
    let parent = seed.timeline;
    let inherited = seed.append(parent, "first")?;
    let child = seed.fork(parent, 1, "child")?;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let second = weight_set("second");

    assert_eq!(
        world.append(&mut store, &write(child, &second, 1, None)),
        Err(Refusal::PredecessorChanged)
    );
    let own = committed(world.append(&mut store, &write(child, &second, 1, Some(inherited.id))))?;
    // The child's own value is now the latest there; the parent still has its own.
    assert_eq!(
        world.append(&mut store, &write(child, &second, 2, Some(inherited.id))),
        Err(Refusal::PredecessorChanged)
    );
    let own2 = committed(world.append(&mut store, &write(child, &second, 2, Some(own.id))))?;
    let post_fork =
        committed(world.append(&mut store, &write(parent, &second, 3, Some(inherited.id))))?;
    // The parent's post-fork Event lies beyond the Fork point, so the child's
    // chain does not see it: the child's own latest value stays the predecessor.
    assert_eq!(
        world.append(&mut store, &write(child, &second, 4, Some(post_fork.id))),
        Err(Refusal::PredecessorChanged)
    );
    committed(world.append(&mut store, &write(child, &second, 4, Some(own2.id))))?;
    closed(store)
}

#[test]
fn another_fields_value_is_skipped_and_an_unparsable_candidate_refuses() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    let first = seed.append(timeline, "first")?;
    let identity = seed.owner.1;
    seed.append_raw(timeline, other_field_payload(timeline, identity)?)?;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let second = weight_set("second");
    committed(world.append(&mut store, &write(timeline, &second, 1, Some(first.id))))?;
    closed(store)?;

    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    seed.append_raw(timeline, b"not an SDP1 payload".to_vec())?;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &second, 1, None)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(world.data_next(), 3);
    closed(store)
}

#[test]
fn another_fields_events_are_skipped_in_every_segment_of_the_fork_chain() -> TestResult {
    let mut seed = seed()?;
    let parent = seed.timeline;
    let first = seed.append(parent, "first")?;
    let identity = seed.owner.1;
    seed.append_raw(parent, other_field_payload(parent, identity)?)?;
    let child = seed.fork(parent, 2, "child")?;
    seed.append_raw(child, other_field_payload(child, identity)?)?;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let second = weight_set("second");
    assert_eq!(
        world.append(&mut store, &write(child, &second, 1, None)),
        Err(Refusal::PredecessorChanged)
    );
    committed(world.append(&mut store, &write(child, &second, 1, Some(first.id))))?;
    closed(store)
}

#[test]
fn a_refused_tag_or_plaintext_spends_no_counter() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    let long = "a".repeat(129);
    for tag in ["", "persona.préférence", long.as_str(), "other.field"] {
        let request = Write {
            tag,
            ..write(timeline, &first, 1, None)
        };
        assert_eq!(
            world.append(&mut store, &request),
            Err(Refusal::InvalidFieldTag)
        );
    }
    assert_eq!(
        world.append(&mut store, &write(timeline, b"\x00", 1, None)),
        Err(Refusal::InvalidPlaintext)
    );
    let locked = Write {
        epoch: 2,
        ..write(timeline, &first, 1, None)
    };
    assert_eq!(world.append(&mut store, &locked), Err(Refusal::KeyLocked));
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (1, 0));
    closed(store)
}

#[test]
fn an_unreadable_or_inactive_registry_spends_no_counter() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");

    let context = Arc::clone(&world.context);
    let active = context
        .admission()
        .try_enter()
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::RegistryUnavailable)
    );
    active.complete_cleanly();

    exec(&mut store, "DELETE FROM key_registry")?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::KeyNotActive)
    );
    assert_eq!(world.data_next(), 1);
    closed(store)
}

type RegistryOf = fn(&Seed) -> TestResult<KeyRegistryStateV1>;

fn signing_only_registry(seed: &Seed) -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    register_signing(&mut registry, &seed.owner)?;
    register_signing(&mut registry, &seed.gateway)?;
    Ok(registry)
}

fn other_root_registry(seed: &Seed) -> TestResult<KeyRegistryStateV1> {
    let mut registry = signing_only_registry(seed)?;
    let encryption = KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(SUBJECT)?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    );
    let other_root = pos_core::Hash::from_bytes([0x66; 32]);
    registry.register_key(KeyRegistrationV1::new(encryption, other_root, None))?;
    Ok(registry)
}

fn encryption_only_registry(_: &Seed) -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    register_encryption(&mut registry)?;
    Ok(registry)
}

fn other_material_registry(seed: &Seed) -> TestResult<KeyRegistryStateV1> {
    let (key, _) = generate_keypair();
    let other = (SigningKeyMaterial::new(key), seed.owner.1);
    seeded_registry(&other, &seed.gateway)
}

fn replace_registry(seed: &mut Seed, registry_of: RegistryOf) -> TestResult {
    let registry = registry_of(seed)?;
    seed.store.conn.execute_batch("DELETE FROM key_registry")?;
    seed.store.save_key_registry(&registry)?;
    Ok(())
}

fn assert_refused_as(
    world: &mut World,
    store: &mut QualifiedSqliteStoreV1,
    (refusal, data_next): (Refusal, u64),
) -> TestResult {
    let first = weight_set("first");
    let request = write(world.timeline, &first, 1, None);
    assert_eq!(world.append(store, &request), Err(refusal));
    assert_eq!(
        (world.data_next(), count(store, DATA_EVENTS)?),
        (data_next, 0)
    );
    Ok(())
}

fn installed_with(registry_of: RegistryOf) -> TestResult<(World, QualifiedSqliteStoreV1)> {
    let mut seed = seed()?;
    replace_registry(&mut seed, registry_of)?;
    let world = seed.install()?;
    let store = world.open()?;
    Ok((world, store))
}

fn refused_as(registry_of: RegistryOf, expected: (Refusal, u64)) -> TestResult {
    let (mut world, mut store) = installed_with(registry_of)?;
    assert_refused_as(&mut world, &mut store, expected)?;
    closed(store)
}

fn refused_as_not_active(registry_of: RegistryOf) -> TestResult {
    refused_as(registry_of, (Refusal::KeyNotActive, 1))
}

fn full_registry(seed: &Seed) -> TestResult<KeyRegistryStateV1> {
    seeded_registry(&seed.owner, &seed.gateway)
}

fn commits_with_registry(registry_of: RegistryOf) -> TestResult {
    let (mut world, mut store) = installed_with(registry_of)?;
    let first = weight_set("first");
    let request = write(world.timeline, &first, 1, None);
    committed(world.append(&mut store, &request))?;
    closed(store)
}

#[test]
fn a_registry_without_this_epochs_exact_keys_refuses_and_appends_nothing() -> TestResult {
    commits_with_registry(full_registry)?;
    refused_as_not_active(signing_only_registry)?;
    refused_as_not_active(other_root_registry)?;
    refused_as(encryption_only_registry, (Refusal::AppendRefused, 2))?;
    refused_as(other_material_registry, (Refusal::AppendRefused, 2))
}

#[test]
fn a_counter_not_above_the_last_one_is_refused_and_an_unusable_one_appends_nothing() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let (first, second) = (weight_set("first"), weight_set("second"));
    let mut fixed = FixedCounter(5);
    let event =
        committed(world.append_with(&mut store, &mut fixed, &write(timeline, &first, 1, None)))?;
    assert_eq!(
        world.append_with(
            &mut store,
            &mut fixed,
            &write(timeline, &second, 2, Some(event.id))
        ),
        Err(Refusal::NonceReservationRefused)
    );
    let mut exhausted = FixedCounter(u64::MAX);
    assert_eq!(
        world.append_with(
            &mut store,
            &mut exhausted,
            &write(timeline, &second, 2, Some(event.id))
        ),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(count(&mut store, DATA_EVENTS)?, 1);
    closed(store)
}

#[test]
fn an_exact_timeline_fence_row_refuses_and_spends_the_counter() -> TestResult {
    let mut seed = seed()?;
    let other = seed.store.create_timeline("other")?.id();
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    fence(&mut store, timeline)?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (2, 0));
    committed(world.append(&mut store, &write(other, &first, 2, None)))?;
    closed(store)
}

#[test]
fn only_the_registered_owner_process_identity_signs() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");

    // A registered, active Gateway identity would pass every later gate.
    let mut gateway_keys = unlocked_keyring(&world.gateway)?;
    let writer = Writer {
        keys: &mut gateway_keys,
        nonces: &mut world.nonces,
        mac_key: &world.mac_key,
        signing: &world.gateway.0,
    };
    assert_eq!(
        append_as(&mut store, writer, &write(timeline, &first, 1, None)),
        Err(Refusal::AppendRefused)
    );

    // The owner id at an unregistered epoch passes gate 3 and fails authorization.
    let unregistered = signing("piglor-owner", 2);
    let mut unregistered_keys = unlocked_keyring(&unregistered)?;
    let writer = Writer {
        keys: &mut unregistered_keys,
        nonces: &mut world.nonces,
        mac_key: &world.mac_key,
        signing: &unregistered.0,
    };
    assert_eq!(
        append_as(&mut store, writer, &write(timeline, &first, 2, None)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (3, 0));
    closed(store)
}

#[test]
fn a_receipt_naming_a_missing_event_or_a_refused_receipt_insert_appends_nothing() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");

    let request_mac = world.mac_key.request_mac(TAG, &first)?;
    let request_digest = subject_append_request_digest(SUBJECT, timeline, TAG, None, &request_mac)?;
    store.guarded(|binding| {
        insert_subject_append_receipt(
            &binding.store().conn,
            &SubjectAppendReceiptV1 {
                operation_key: operation_key(SUBJECT, &[1; 32]),
                subject: SUBJECT,
                request_digest,
                event_id: EventId::new(),
            },
            WallTime::from_micros(1),
        )
    })??;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::AppendRefused)
    );

    exec(&mut store, REFUSE_RECEIPTS)?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 2, None)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (3, 0));
    closed(store)
}

#[test]
fn a_missing_index_or_timeline_refuses_and_never_scans() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    assert_eq!(
        world.append(&mut store, &write(TimelineId::new(), &first, 1, None)),
        Err(Refusal::AppendRefused)
    );
    exec(&mut store, "DROP INDEX idx_events_entity_type")?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 2, None)),
        Err(Refusal::AppendRefused)
    );
    exec(
        &mut store,
        "CREATE INDEX idx_events_entity_type ON events(timeline_id, entity_id, event_type, seq)",
    )?;
    committed(world.append(&mut store, &write(timeline, &first, 3, None)))?;
    closed(store)
}

#[test]
fn an_unproved_commit_is_indeterminate_and_a_restarted_owner_recovers_it() -> TestResult {
    let mut world = seed()?.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    assert_eq!(
        with_early_end(|| world.append(&mut store, &write(timeline, &first, 1, None))),
        Err(Refusal::AppendIndeterminate)
    );
    // The context is quarantined: nothing more reads or writes through it.
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::RegistryUnavailable)
    );
    drop(store);

    world.forget_claim();
    world.restart()?;
    let mut store = world.open()?;
    let recovered = duplicate(world.append(&mut store, &write(timeline, &first, 1, None)))?;
    assert_eq!(recovered.event_type.as_str(), SUBJECT_DATA_EVENT_TYPE);
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (3, 1));
    closed(store)
}

#[test]
fn a_refused_or_unproved_guarded_operation_maps_to_refused_or_indeterminate() {
    assert_eq!(
        transaction_result(Err(OwnerStoreBindingErrorV1::Quarantined)),
        Err(Refusal::AppendIndeterminate)
    );
    assert_eq!(
        transaction_result(Err(OwnerStoreBindingErrorV1::Unavailable)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(
        transaction_result(Err(OwnerStoreBindingErrorV1::Admission(
            SubjectFieldOwnerReadErrorV1::OperationActive
        ))),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(
        transaction_result(Ok(Err(Refusal::PredecessorChanged))),
        Err(Refusal::PredecessorChanged)
    );
}

#[test]
fn a_registry_that_changed_since_the_reservation_refuses() -> TestResult {
    let directory = private_directory()?;
    let mut store = open_bound_store(&directory)?;
    let owner = signing("piglor-owner", 1);
    let gateway = signing("timeline-owner", 1);
    let registry = seeded_registry(&owner, &gateway)?;
    store.save_key_registry(&registry)?;
    store.conn.execute_batch("BEGIN IMMEDIATE")?;
    assert_eq!(reread_registry(&store.conn, &registry), Ok(registry));
    assert_eq!(
        reread_registry(&store.conn, &KeyRegistryStateV1::new()),
        Err(Refusal::AppendRefused)
    );
    store.conn.execute_batch("DELETE FROM key_registry")?;
    assert_eq!(
        reread_registry(&store.conn, &KeyRegistryStateV1::new()),
        Err(Refusal::AppendRefused)
    );
    store.conn.execute_batch("ROLLBACK")?;
    Ok(())
}

#[test]
fn the_operation_key_binds_the_subject_and_the_retry_identity() {
    let other = EntityId::from_ulid(Ulid::from_bytes([0x33; 16]));
    let key = operation_key(SUBJECT, &[1; 32]);
    assert_eq!(key, operation_key(SUBJECT, &[1; 32]));
    assert_ne!(key, operation_key(SUBJECT, &[2; 32]));
    assert_ne!(key, operation_key(other, &[1; 32]));
}

#[test]
fn a_timeline_holding_geographic_evidence_refuses_and_spends_the_counter() -> TestResult {
    let mut seed = seed()?;
    let other = seed.store.create_timeline("other")?.id();
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let timeline = world.timeline;
    let first = weight_set("first");
    exec(
        &mut store,
        &format!(
            "INSERT INTO geographic_presence (timeline_id, has_evidence) VALUES ('{timeline}', 1)"
        ),
    )?;
    assert_eq!(
        world.append(&mut store, &write(timeline, &first, 1, None)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!((world.data_next(), count(&mut store, DATA_EVENTS)?), (2, 0));
    committed(world.append(&mut store, &write(other, &first, 2, None)))?;
    closed(store)
}

#[test]
fn a_refused_bind_names_the_subject_and_a_nil_subject_cannot_bind() {
    let operation = SubjectDataOperationIdV1 {
        operation_key: [1; 32],
        request_mac: [2; 32],
    };
    let nil = EntityId::from_ulid(Ulid::from_bytes([0; 16]));
    let refusal =
        OwnerSubjectAppendRequestV1::bind((TimelineId::new(), nil), TAG, None, operation).err();
    assert_eq!(refusal, Some(SubjectAppendReceiptRefusalV1::InvalidRequest));
    assert_eq!(
        bind_refusal(SubjectAppendReceiptRefusalV1::InvalidRequest),
        Refusal::InvalidSubject
    );
}

const OTHER_SUBJECT: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x33; 16]));

/// The ciphertext of `tag` sealed for `subject` in the finalized context.
fn sealed_ciphertext(
    input: &TimelineEventEnvelopeInputV1,
    (subject, tag): (EntityId, &str),
) -> TestResult<SubjectCiphertextV1> {
    let header = subject_data_public_header(subject, tag).map_err(|error| format!("{error:?}"))?;
    let event = TimelineEventEnvelopeInputV1 {
        entity_id: subject,
        ..input.clone()
    };
    SubjectCiphertextV1::encrypt(&data_subkey(subject)?, 9, &event, &header, tag, b"value")
        .map_err(|error| format!("{error:?}").into())
}

/// An SDP1 payload of the given subject and field tag for the finalized context.
fn sealed_payload(
    input: &TimelineEventEnvelopeInputV1,
    sealed: (EntityId, &str),
) -> Option<CanonicalBytes> {
    sealed_ciphertext(input, sealed)
        .ok()
        .and_then(|ciphertext| SubjectDataV1::new(ciphertext).ok())
        .map(|data| CanonicalBytes::from_vec(data.as_bytes().to_vec()))
}

/// The signing callback of the owner: a real signature by the registered role.
fn real_sign(
    signing: &SigningKeyMaterial,
    authorized: &mut KeyRegistryStateV1,
    envelope: &TimelineEventEnvelopeV1,
    payload: &CanonicalBytes,
) -> Option<Signature> {
    sign_timeline_event_for_registered_role(authorized, signing, envelope, payload).ok()
}

fn owner_authority(world: &World, registry: KeyRegistryStateV1) -> OwnerAppendAuthorityV1 {
    OwnerAppendAuthorityV1 {
        registry,
        authorization: PreparedSubjectAppendAuthorizationV1 {
            encryption_identity: world.keys.key_identity(1),
            encryption_material_digest: root_digest(),
            signing_identity: world.owner.1,
            signing_material_digest: world.owner.0.material_digest(),
            signing_public_key: world.owner.0.public_verification_key(),
        },
    }
}

/// Append a request for `SUBJECT` and `TAG` whose callback seals the given subject and tag.
fn append_sealed(
    world: &World,
    store: &mut QualifiedSqliteStoreV1,
    sealed: (EntityId, &str),
    signing_identity: KeyIdentityV1,
) -> TestResult<Outcome> {
    let registry = read_owner_key_registry(store)?.ok_or("registry")?;
    let mut authority = owner_authority(world, registry);
    authority.authorization.signing_identity = signing_identity;
    let operation = SubjectDataOperationIdV1 {
        operation_key: [1; 32],
        request_mac: [2; 32],
    };
    let request =
        OwnerSubjectAppendRequestV1::bind((world.timeline, SUBJECT), TAG, None, operation)?;
    let mut prepare_payload = |input: &TimelineEventEnvelopeInputV1| sealed_payload(input, sealed);
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes| {
        real_sign(&world.owner.0, authorized, envelope, payload)
    };
    Ok(append_owner_subject_data(
        store,
        &request,
        &authority,
        OwnerAppendCallbacksV1 {
            prepare_payload: &mut prepare_payload,
            sign: &mut sign,
        },
    ))
}

/// Append with a signing digest the registry does not hold; returns the outcome
/// and how many times the encryption and signing callbacks ran.
fn append_with_unregistered_signing_digest(
    world: &World,
    store: &mut QualifiedSqliteStoreV1,
) -> TestResult<(Outcome, (u32, u32))> {
    let registry = read_owner_key_registry(store)?.ok_or("registry")?;
    let mut authority = owner_authority(world, registry);
    authority.authorization.signing_material_digest = pos_core::Hash::from_bytes([0x77; 32]);
    let operation = SubjectDataOperationIdV1 {
        operation_key: [1; 32],
        request_mac: [2; 32],
    };
    let request =
        OwnerSubjectAppendRequestV1::bind((world.timeline, SUBJECT), TAG, None, operation)?;
    let calls = (std::cell::Cell::new(0_u32), std::cell::Cell::new(0_u32));
    let mut prepare_payload = |input: &TimelineEventEnvelopeInputV1| {
        calls.0.set(calls.0.get() + 1);
        sealed_payload(input, (SUBJECT, TAG))
    };
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes| {
        calls.1.set(calls.1.get() + 1);
        real_sign(&world.owner.0, authorized, envelope, payload)
    };
    let outcome = append_owner_subject_data(
        store,
        &request,
        &authority,
        OwnerAppendCallbacksV1 {
            prepare_payload: &mut prepare_payload,
            sign: &mut sign,
        },
    );
    Ok((outcome, (calls.0.get(), calls.1.get())))
}

#[test]
fn a_signing_digest_the_registry_does_not_hold_refuses_before_any_crypto_callback() -> TestResult {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    let (outcome, calls) = append_with_unregistered_signing_digest(&world, &mut store)?;
    assert_eq!(outcome.err(), Some(Refusal::AppendRefused));
    assert_eq!(calls, (0, 0));
    assert_eq!(count(&mut store, DATA_EVENTS)?, 0);
    closed(store)
}

fn seed_with_first() -> TestResult<(Seed, Event)> {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    let first = seed.append(timeline, "first")?;
    Ok((seed, first))
}

/// A `subject.data.v1` row of the other subject for the registered field.
fn append_other_subject_row(seed: &mut Seed) -> TestResult<Event> {
    let timeline = seed.timeline;
    let input = other_field_input(timeline, seed.owner.1);
    let payload = sealed_payload(&input, (OTHER_SUBJECT, TAG)).ok_or("payload")?;
    let mut events = seed.store.append(
        timeline,
        &[EventDraft::new(
            OTHER_SUBJECT,
            Kind::new(SUBJECT_DATA_EVENT_TYPE),
            payload,
        )],
    )?;
    Ok(events.pop().ok_or("event")?)
}

#[test]
fn another_subjects_value_of_the_same_field_is_never_the_predecessor() -> TestResult {
    let (mut seed, first) = seed_with_first()?;
    let timeline = seed.timeline;
    append_other_subject_row(&mut seed)?;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let second = weight_set("second");
    assert_eq!(
        world.append(&mut store, &write(timeline, &second, 1, None)),
        Err(Refusal::PredecessorChanged)
    );
    committed(world.append(&mut store, &write(timeline, &second, 1, Some(first.id))))?;
    closed(store)
}

fn installed_with_other_subject_row_only() -> TestResult<(World, Event)> {
    let mut seed = seed()?;
    let other = append_other_subject_row(&mut seed)?;
    Ok((seed.install()?, other))
}

#[test]
fn another_subjects_value_alone_leaves_the_field_empty() -> TestResult {
    let (mut world, other) = installed_with_other_subject_row_only()?;
    let timeline = world.timeline;
    let mut store = world.open()?;
    let second = weight_set("second");
    assert_eq!(
        world.append(&mut store, &write(timeline, &second, 1, Some(other.id))),
        Err(Refusal::PredecessorChanged)
    );
    committed(world.append(&mut store, &write(timeline, &second, 1, None)))?;
    closed(store)
}

fn seed_with_raw_row(sealed: (EntityId, &str)) -> TestResult<(Seed, Event)> {
    let (mut seed, first) = seed_with_first()?;
    let timeline = seed.timeline;
    let payload = raw_payload(timeline, seed.owner.1, sealed)?;
    seed.append_raw(timeline, payload)?;
    Ok((seed, first))
}

/// The outcomes of appending without a predecessor and then after the first value.
fn outcomes_after_raw_row(sealed: (EntityId, &str)) -> TestResult<(Outcome, Outcome)> {
    let (seed, first) = seed_with_raw_row(sealed)?;
    let timeline = seed.timeline;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    let second = weight_set("second");
    let without = world.append(&mut store, &write(timeline, &second, 1, None));
    let after_first = world.append(&mut store, &write(timeline, &second, 2, Some(first.id)));
    closed(store).map(|()| (without, after_first))
}

fn assert_foreign_row_refuses(tag: &str) -> TestResult {
    let (without, after_first) = outcomes_after_raw_row((OTHER_SUBJECT, tag))?;
    assert_eq!(without, Err(Refusal::AppendRefused));
    assert_eq!(after_first, Err(Refusal::AppendRefused));
    Ok(())
}

fn assert_own_other_field_row_is_skipped() -> TestResult {
    let (without, after_first) = outcomes_after_raw_row((SUBJECT, "other.field"))?;
    assert_eq!(without, Err(Refusal::PredecessorChanged));
    assert!(after_first.is_ok());
    Ok(())
}

#[test]
fn a_row_sealed_for_another_subject_with_the_same_tag_refuses_the_append() -> TestResult {
    assert_foreign_row_refuses(TAG)?;
    assert_own_other_field_row_is_skipped()
}

#[test]
fn a_row_sealed_for_another_subject_with_another_tag_refuses_the_append() -> TestResult {
    assert_foreign_row_refuses("other.field")?;
    assert_own_other_field_row_is_skipped()
}

#[test]
fn a_payload_sealing_the_requested_subject_and_tag_commits() -> TestResult {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    committed(append_sealed(
        &world,
        &mut store,
        (SUBJECT, TAG),
        world.owner.1,
    )?)?;
    assert_eq!(count(&mut store, DATA_EVENTS)?, 1);
    closed(store)
}

#[test]
fn a_payload_sealing_another_field_tag_is_refused() -> TestResult {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    let outcome = append_sealed(&world, &mut store, (SUBJECT, "other.field"), world.owner.1)?;
    assert_eq!(outcome.err(), Some(Refusal::AppendRefused));
    assert_eq!(count(&mut store, DATA_EVENTS)?, 0);
    closed(store)
}

#[test]
fn a_payload_sealing_another_subject_is_refused() -> TestResult {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    let outcome = append_sealed(&world, &mut store, (OTHER_SUBJECT, TAG), world.owner.1)?;
    assert_eq!(outcome.err(), Some(Refusal::AppendRefused));
    assert_eq!(count(&mut store, DATA_EVENTS)?, 0);
    closed(store)
}

#[test]
fn a_registered_owner_identity_with_another_role_cannot_append() -> TestResult {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    let identity = KeyIdentityV1::new("piglor-owner", KeyRoleV1::SubjectAttributionSigning, 1);
    let outcome = append_sealed(&world, &mut store, (SUBJECT, TAG), identity)?;
    assert_eq!(outcome.err(), Some(Refusal::AppendRefused));
    assert_eq!(count(&mut store, DATA_EVENTS)?, 0);
    closed(store)
}

#[test]
fn only_the_owner_id_with_the_signing_role_passes_gate_three() {
    let signing = KeyRoleV1::TimelineIntegritySigning;
    assert_eq!(
        require_owner_signing_identity(KeyIdentityV1::new("piglor-owner", signing, 7)),
        Ok(())
    );
    let other_role = KeyIdentityV1::new("piglor-owner", KeyRoleV1::SubjectAttributionSigning, 1);
    assert_eq!(
        require_owner_signing_identity(other_role),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(
        require_owner_signing_identity(KeyIdentityV1::new("another-owner", signing, 1)),
        Err(Refusal::AppendRefused)
    );
}

#[test]
fn a_found_row_whose_event_cannot_be_read_refuses_instead_of_accepting_an_older_predecessor(
) -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    let first = seed.append(timeline, "first")?;
    seed.append(timeline, "second")?;
    let mut world = seed.install()?;
    let mut store = world.open()?;
    exec(
        &mut store,
        &format!(
            "UPDATE events SET payload_hash = x'00' WHERE timeline_id = '{timeline}' AND seq = 2"
        ),
    )?;
    let third = weight_set("third");
    assert_eq!(
        world.append(&mut store, &write(timeline, &third, 1, Some(first.id))),
        Err(Refusal::AppendRefused)
    );
    closed(store)
}

fn corrupt_event(store: &mut QualifiedSqliteStoreV1, timeline: TimelineId, n: u64) -> TestResult {
    exec(
        store,
        &format!(
            "UPDATE events SET payload_hash = x'00' WHERE timeline_id = '{timeline}' AND seq = {n}"
        ),
    )
}

fn installed_forked_with_child_value() -> TestResult<(World, TimelineId, Event)> {
    let (mut seed, first) = seed_with_first()?;
    let parent = seed.timeline;
    let child = seed.fork(parent, 1, "child")?;
    seed.append(child, "second")?;
    Ok((seed.install()?, child, first))
}

#[test]
fn an_unreadable_row_in_a_child_segment_never_falls_back_to_the_parents_value() -> TestResult {
    let (mut world, child, first) = installed_forked_with_child_value()?;
    let mut store = world.open()?;
    let third = weight_set("third");
    assert_eq!(
        world.append(&mut store, &write(child, &third, 1, Some(first.id))),
        Err(Refusal::PredecessorChanged)
    );
    corrupt_event(&mut store, child, 1)?;
    assert_eq!(
        world.append(&mut store, &write(child, &third, 2, Some(first.id))),
        Err(Refusal::AppendRefused)
    );
    closed(store)
}
