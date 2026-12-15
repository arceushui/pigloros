#![cfg(any(test, feature = "test-support"))]
//! The owner field-read port over a qualified store: B6 first, the indexed
//! latest lookup over the stitched Fork chain, exactly one delivery, and the
//! closed outer results of ADR-121 §5.

use std::cell::RefCell;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::Arc;

use pos_core::clock::Seq;
use pos_core::{deletion_receipt, KeyDestructionRequestV1};
use pos_core::{
    CanonicalBytes, CoreError, ErasureContainmentGateV1, EventDraft, EventId, EventStore,
    FieldStateV1, GatewayModeBindingHostV1, GatewayModeBindingPortV1, GatewayModeProfileRefV1,
    KeyRegistrationV1, KeyRoleV1, Kind, OwnerIdV1, PreparedSubjectAppendAuthorizationV1, PublicKey,
    Signature, TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, WallTime,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_data::{
    subject_data_public_header, SubjectDataV1, SUBJECT_DATA_EVENT_TYPE,
};
use pos_crypto::subject_field_read::SubjectFieldReadError;
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1,
    SubjectPrfOutputV1, SubjectRootKeyV1, SubjectSubkeyV1,
};
use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use rusqlite::Connection;
use ulid::Ulid;

use super::*;
use crate::owner_store_admission::OwnerStoreAdmissionV1;
use crate::owner_store_binding::{release_identity, OwnerStoreContextV1};
use crate::owner_store_composition::OwnerStoreRootGuardV1;
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_interlock::OwnerStoreFileInterlockV1;
use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use crate::sqlite::owner_key_destruction_support::record_key_destruction;
use crate::sqlite::owner_store_adapters::latest_subject_field_event_id;
use crate::sqlite::owner_subject_append::{
    append_owner_subject_data, read_owner_key_registry, OwnerAppendAuthorityV1,
    OwnerAppendCallbacksV1, OwnerSubjectAppendRequestV1,
};
use crate::sqlite::owner_subject_field_epoch::latest_subject_field_epoch;
use crate::sqlite::owner_subject_seed::{OwnerSeedWriterV1, SeedAppendV1};
use crate::subject_data_consumer::owner_write::{
    SubjectDataAppendOutcomeV1, SubjectDataOperationIdV1,
};
use crate::subject_data_consumer::{SubjectDataConsumerErrorV1, VolatileSubjectNonceLedgerV1};

/// The ADR-137 A3 lookup index, copied from the revocation journal slice
/// (#1553), which owns it in the production schema.
const EVENTS_INDEX_SQL: &str = "CREATE INDEX IF NOT EXISTS idx_events_entity_type
    ON events(timeline_id, entity_id, event_type, seq)";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Outcome = (
    Result<(), SubjectFieldOwnerReadErrorV1>,
    Vec<SubjectFieldReadResultV1>,
);

const MAIN: &str = "store.db";
const TAG: &str = PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG;
const SUBJECT: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x22; 16]));
const OTHER: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x33; 16]));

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

fn present(name: &str) -> Outcome {
    (
        Ok(()),
        vec![Ok(FieldStateV1::Present(CanonicalBytes::from_vec(
            weight_set(name),
        )))],
    )
}

fn field(result: SubjectFieldReadResultV1) -> Outcome {
    (Ok(()), vec![result])
}

const fn refused(error: SubjectFieldOwnerReadErrorV1) -> Outcome {
    (Err(error), Vec::new())
}

fn signing(owner: &'static str) -> (SigningKeyMaterial, KeyIdentityV1) {
    let (key, _) = generate_keypair();
    (
        SigningKeyMaterial::new(key),
        KeyIdentityV1::new(owner, KeyRoleV1::TimelineIntegritySigning, 1),
    )
}

/// An ordinary writable store holding the subject's committed data, before it
/// is closed and installed as an owner store.
struct Seed {
    store: SqliteStore,
    directory: tempfile::TempDir,
    timeline: TimelineId,
    owner: SigningKeyMaterial,
    owner_identity: KeyIdentityV1,
    keys: SubjectKeyringV1,
    nonces: VolatileSubjectNonceLedgerV1,
    writer: OwnerSeedWriterV1,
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
    let profile = GatewayModeProfileRefV1::try_new("owner-subject-field-read-test", [7; 32])?;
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
    subject_wrap_at(subject, 1)
}

fn subject_wrap_at(subject: EntityId, epoch: u64) -> TestResult<SubjectKeyWrapV1> {
    Ok(SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: subject,
            epoch,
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

fn root_digest() -> Hash {
    SubjectRootKeyV1::from_bytes(pattern(0x10)).material_digest()
}

fn register_signing(
    registry: &mut KeyRegistryStateV1,
    identity: KeyIdentityV1,
    material: &SigningKeyMaterial,
) -> TestResult {
    registry.register_key_for_fixture(KeyRegistrationV1::new(
        identity,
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

fn unlocked_keyring(identity: KeyIdentityV1, public: PublicKey) -> TestResult<SubjectKeyringV1> {
    let mut keys = SubjectKeyringV1::new(SUBJECT, identity, public)?;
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

fn register_gateway_and_encryption(registry: &mut KeyRegistryStateV1) -> TestResult {
    let (gateway, gateway_identity) = signing("timeline-owner");
    register_signing(registry, gateway_identity, &gateway)?;
    register_encryption(registry)
}

fn seeded_registry() -> TestResult<(KeyRegistryStateV1, SigningKeyMaterial, KeyIdentityV1)> {
    let (owner, owner_identity) = signing("piglor-owner");
    let mut registry = KeyRegistryStateV1::new();
    register_signing(&mut registry, owner_identity, &owner)?;
    register_gateway_and_encryption(&mut registry)?;
    Ok((registry, owner, owner_identity))
}

fn save_registry_and_timeline(
    store: &mut SqliteStore,
    registry: &KeyRegistryStateV1,
) -> TestResult<TimelineId> {
    store.save_key_registry(registry)?;
    Ok(store.create_timeline("subject-data")?.id())
}

fn seeded_store(
    directory: &tempfile::TempDir,
) -> TestResult<(SqliteStore, TimelineId, SigningKeyMaterial, KeyIdentityV1)> {
    let mut store = open_bound_store(directory)?;
    let (registry, owner, identity) = seeded_registry()?;
    let timeline = save_registry_and_timeline(&mut store, &registry)?;
    Ok((store, timeline, owner, identity))
}

fn seed_keys(
    owner: &SigningKeyMaterial,
    identity: KeyIdentityV1,
) -> TestResult<(SubjectKeyringV1, VolatileSubjectNonceLedgerV1)> {
    Ok((
        unlocked_keyring(identity, owner.public_verification_key())?,
        nonce_ledger()?,
    ))
}

fn seed() -> TestResult<Seed> {
    let directory = private_directory()?;
    let (store, timeline, owner, owner_identity) = seeded_store(&directory)?;
    let (keys, nonces) = seed_keys(&owner, owner_identity)?;
    Ok(Seed {
        store,
        directory,
        timeline,
        owner,
        owner_identity,
        keys,
        nonces,
        writer: OwnerSeedWriterV1::new()?,
    })
}

/// Create the lookup index on a raw connection and make the file owner-only.
fn index_and_restrict(path: &std::path::Path) -> TestResult {
    Connection::open(path)?.execute_batch(EVENTS_INDEX_SQL)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn file_identity(path: &std::path::Path) -> TestResult<SubjectStoreFileIdV1> {
    let metadata = std::fs::metadata(path)?;
    Ok(SubjectStoreFileIdV1::Linux {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn data_subkey(subject: EntityId) -> TestResult<SubjectSubkeyV1> {
    subject_wrap(subject)?
        .derive_subkey(
            &SubjectRootKeyV1::from_bytes(pattern(0x10)),
            SubjectKeyUseV1::Data,
        )
        .map_err(|error| format!("{error:?}").into())
}

fn epoch_subkey(epoch: u64) -> TestResult<SubjectSubkeyV1> {
    subject_wrap_at(SUBJECT, epoch)?
        .derive_subkey(
            &SubjectRootKeyV1::from_bytes(pattern(0x10)),
            SubjectKeyUseV1::Data,
        )
        .map_err(|error| format!("{error:?}").into())
}

/// A well-formed value of the registered field sealed under data key `epoch`.
fn epoch_payload(timeline: TimelineId, identity: KeyIdentityV1, epoch: u64) -> TestResult<Vec<u8>> {
    let input = other_field_input(timeline, identity);
    let header = subject_data_public_header(SUBJECT, TAG).map_err(|error| format!("{error:?}"))?;
    let ciphertext = SubjectCiphertextV1::encrypt(
        &epoch_subkey(epoch)?,
        9,
        &input,
        &header,
        TAG,
        &weight_set("epoch"),
    )
    .map_err(|error| format!("{error:?}"))?;
    let data = SubjectDataV1::new(ciphertext).map_err(|error| format!("{error:?}"))?;
    Ok(data.as_bytes().to_vec())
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

/// A well-formed value of the registered field, sealed under the subject's
/// key but never signed.
fn own_field_payload(timeline: TimelineId, identity: KeyIdentityV1) -> TestResult<Vec<u8>> {
    let input = other_field_input(timeline, identity);
    let header = subject_data_public_header(SUBJECT, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG)
        .map_err(|error| format!("{error:?}"))?;
    let ciphertext = SubjectCiphertextV1::encrypt(
        &data_subkey(SUBJECT)?,
        9,
        &input,
        &header,
        PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG,
        &weight_set("unsigned"),
    )
    .map_err(|error| format!("{error:?}"))?;
    let data = SubjectDataV1::new(ciphertext).map_err(|error| format!("{error:?}"))?;
    Ok(data.as_bytes().to_vec())
}

/// The Event `plaintext` seals for the subject, whatever the plaintext is.
fn sealed_payload(
    input: &TimelineEventEnvelopeInputV1,
    plaintext: &[u8],
) -> Option<CanonicalBytes> {
    subject_data_public_header(SUBJECT, TAG)
        .ok()
        .zip(data_subkey(SUBJECT).ok())
        .and_then(|(header, subkey)| {
            SubjectCiphertextV1::encrypt(&subkey, 9, input, &header, TAG, plaintext).ok()
        })
        .and_then(|ciphertext| SubjectDataV1::new(ciphertext).ok())
        .map(|data| CanonicalBytes::from_vec(data.as_bytes().to_vec()))
}

fn committed_id(
    outcome: Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1>,
) -> TestResult<EventId> {
    match outcome {
        Ok(SubjectDataAppendOutcomeV1::Committed(event)) => Ok(event.id),
        other => Err(format!("expected a commit, got {other:?}").into()),
    }
}

/// A keyring for the subject whose root bytes are the pattern of `root`, wrapped
/// under its own salts.
fn rewrapped_keyring(world: &World, root: u8) -> TestResult<SubjectKeyringV1> {
    let prf = SubjectPrfOutputV1::from_bytes(pattern(0x71));
    let wrap = SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: SUBJECT,
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: pattern::<16>(0x72).to_vec(),
            prf_input: pattern(0x73),
            wrap_salt: pattern(0x74),
            subkey_salt: pattern(0x75),
            wrap_nonce: pattern(0x76),
        },
        &SubjectRootKeyV1::from_bytes(pattern(root)),
        &prf,
    )?;
    let mut keys = world.locked_keys()?;
    keys.unlock(wrap, &prf)?;
    Ok(keys)
}

/// A keyring with the subject's real root, pinned to another signing key.
fn repinned_keyring(world: &World) -> TestResult<SubjectKeyringV1> {
    let (other, _) = signing("another-signer");
    let mut keys = SubjectKeyringV1::new(
        SUBJECT,
        world.owner_identity,
        other.public_verification_key(),
    )?;
    keys.unlock(
        subject_wrap(SUBJECT)?,
        &SubjectPrfOutputV1::from_bytes(pattern(0x11)),
    )?;
    Ok(keys)
}

impl Seed {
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

    /// A signed `subject.data.v1` Event of the subject whose ciphertext names `OTHER`.
    fn append_signed_foreign_ciphertext(&mut self, timeline: TimelineId) -> TestResult {
        let registry = self.store.load_key_registry()?.ok_or("registry")?;
        let raw = raw_payload(timeline, self.owner_identity, (OTHER, TAG))?;
        let payload = CanonicalBytes::from_vec(raw);
        let owner = &self.owner;
        let mut sign = |authorized: &mut KeyRegistryStateV1,
                        envelope: &TimelineEventEnvelopeV1,
                        body: &CanonicalBytes|
         -> Result<Signature, CoreError> {
            sign_timeline_event_for_registered_role(authorized, owner, envelope, body)
                .ok()
                .ok_or(CoreError::Storage(String::new()))
        };
        self.store.append_timeline_signed_authorized(
            timeline,
            &registry,
            EventDraft::new(SUBJECT, Kind::new(SUBJECT_DATA_EVENT_TYPE), payload),
            self.owner_identity,
            owner.material_digest(),
            owner.public_verification_key(),
            &mut sign,
        )?;
        Ok(())
    }

    /// An Event of the subject for another field, newer than everything so far.
    fn append_other_field(&mut self, timeline: TimelineId) -> TestResult {
        let identity = self.owner_identity;
        self.append_raw(timeline, other_field_payload(timeline, identity)?)
    }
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
            signing: &self.owner,
            timeline,
            plaintext: &weight_set(name),
        });
        self.store = reopen_bound_store(&self.directory)?;
        event
    }

    /// A clear Event that is not the subject's field value: another type of
    /// this subject, and another subject's Event of any type.
    fn append_noise(&mut self, timeline: TimelineId) -> TestResult {
        self.store.append(
            timeline,
            &[
                EventDraft::new(
                    SUBJECT,
                    Kind::new("timeline.note.v1"),
                    CanonicalBytes::from_static(b"clear note"),
                ),
                EventDraft::new(
                    OTHER,
                    Kind::new("timeline.note.v1"),
                    CanonicalBytes::from_static(b"another subject"),
                ),
            ],
        )?;
        Ok(())
    }

    /// Another subject's `subject.data.v1` Event, newer than everything so far.
    fn append_other_subject_data(&mut self, timeline: TimelineId) -> TestResult {
        self.store.append(
            timeline,
            &[EventDraft::new(
                OTHER,
                Kind::new(SUBJECT_DATA_EVENT_TYPE),
                CanonicalBytes::from_static(b"another subject's data"),
            )],
        )?;
        Ok(())
    }

    /// Replace the committed registry with `change` applied to it.
    fn change_registry(
        &mut self,
        change: impl FnOnce(&mut KeyRegistryStateV1) -> Result<(), KeyRegistryErrorV1>,
    ) -> TestResult {
        let mut registry = self.store.load_key_registry()?.ok_or("registry")?;
        change(&mut registry)?;
        self.store.save_key_registry(&registry)?;
        Ok(())
    }

    fn fork(&mut self, parent: TimelineId, at: u64, name: &str) -> TestResult<TimelineId> {
        let child = self.store.fork(parent, Seq::from_u64(at), name)?.id();
        self.writer.forked(parent, child);
        Ok(child)
    }

    /// Close the ordinary store, create the lookup index on a raw connection and install the namespace.
    fn install(self) -> TestResult<World> {
        let Self {
            store,
            directory,
            timeline,
            keys,
            owner_identity,
            owner,
            ..
        } = self;
        drop(store);
        let path = directory.path().join(MAIN);
        index_and_restrict(&path)?;
        install_owner_store_namespace_v1(directory.path(), MAIN)?;
        Ok(World {
            key: file_identity(&path)?,
            directory,
            context: Arc::new(OwnerStoreContextV1::default()),
            guards: RefCell::new(Vec::new()),
            timeline,
            keys,
            owner_identity,
            owner,
        })
    }
}

/// An installed owner store: closed on disk, ready to be qualified.
struct World {
    directory: tempfile::TempDir,
    key: SubjectStoreFileIdV1,
    context: Arc<OwnerStoreContextV1>,
    /// The root guards of every open, which outlive its connection.
    guards: RefCell<Vec<OwnerStoreRootGuardV1>>,
    timeline: TimelineId,
    keys: SubjectKeyringV1,
    owner_identity: KeyIdentityV1,
    owner: SigningKeyMaterial,
}

impl Drop for World {
    /// Close every connection a test retained or quarantined, after its
    /// assertions, and forget the claim so a reused inode is not seen as claimed.
    fn drop(&mut self) {
        crate::sqlite::owner_store_binding::retained::reclaim();
        if let SubjectStoreFileIdV1::Linux { device, inode } = self.key {
            release_identity([device, inode]);
        }
    }
}

impl World {
    fn open(&self) -> TestResult<QualifiedSqliteStoreV1> {
        let (store, guard) = self.open_guarded()?;
        self.guards.borrow_mut().push(guard);
        Ok(store)
    }

    /// A store opened under a fresh shared lease-free root guard.
    fn open_guarded(&self) -> TestResult<(QualifiedSqliteStoreV1, OwnerStoreRootGuardV1)> {
        let guard = OwnerStoreRootGuardV1::lock_lease_free(
            self.directory.path(),
            MAIN,
            OwnerStoreModeLockKindV1::Shared,
        )?;
        let store = QualifiedSqliteStoreV1::open(Arc::clone(&self.context), &guard)?;
        Ok((store, guard))
    }

    fn locked_keys(&self) -> TestResult<SubjectKeyringV1> {
        Ok(SubjectKeyringV1::new(
            SUBJECT,
            self.owner_identity,
            self.owner.public_verification_key(),
        )?)
    }

    fn append_authority(
        &self,
        store: &mut QualifiedSqliteStoreV1,
    ) -> TestResult<OwnerAppendAuthorityV1> {
        let registry = read_owner_key_registry(store)?.ok_or("registry")?;
        Ok(OwnerAppendAuthorityV1 {
            registry,
            authorization: PreparedSubjectAppendAuthorizationV1 {
                encryption_identity: self.keys.key_identity(1),
                encryption_material_digest: root_digest(),
                signing_identity: self.owner_identity,
                signing_material_digest: self.owner.material_digest(),
                signing_public_key: self.owner.public_verification_key(),
            },
        })
    }

    /// The first value of the subject, sealed from `plaintext` whether or not it is
    /// a valid weight set, and signed by the owner.
    fn append_signed(
        &self,
        store: &mut QualifiedSqliteStoreV1,
        plaintext: &[u8],
    ) -> TestResult<EventId> {
        let authority = self.append_authority(store)?;
        let operation = SubjectDataOperationIdV1 {
            operation_key: [1; 32],
            request_mac: [2; 32],
        };
        let request =
            OwnerSubjectAppendRequestV1::bind((self.timeline, SUBJECT), TAG, None, operation)?;
        let mut prepare = |input: &TimelineEventEnvelopeInputV1| sealed_payload(input, plaintext);
        let mut sign = |authorized: &mut KeyRegistryStateV1,
                        envelope: &TimelineEventEnvelopeV1,
                        body: &CanonicalBytes| {
            sign_timeline_event_for_registered_role(authorized, &self.owner, envelope, body).ok()
        };
        committed_id(append_owner_subject_data(
            store,
            &request,
            &authority,
            OwnerAppendCallbacksV1 {
                prepare_payload: &mut prepare,
                sign: &mut sign,
            },
        ))
    }

    fn read(&self, store: &mut QualifiedSqliteStoreV1, timeline: TimelineId) -> Outcome {
        read_as(store, &self.keys, timeline, SUBJECT)
    }
}

/// Change the store through its own guarded transaction and commit.
///
/// A second connection that writes the file moves the WAL companion's native
/// witness, so the next guarded operation would quarantine (ADR-123 §6).
fn exec(store: &mut QualifiedSqliteStoreV1, sql: &str) -> TestResult {
    store.guarded(|binding| binding.store().conn.execute_batch(sql))??;
    Ok(())
}

/// Insert one ADR-097 B6 fence row for `timeline`.
fn fence(store: &mut QualifiedSqliteStoreV1, timeline: TimelineId, lifecycle: i64) -> TestResult {
    exec(
        store,
        &format!(
            "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
             VALUES ('{timeline}', x'{}', {lifecycle})",
            "09".repeat(32)
        ),
    )
}

fn read_as(
    store: &mut QualifiedSqliteStoreV1,
    keys: &SubjectKeyringV1,
    timeline: TimelineId,
    subject: EntityId,
) -> Outcome {
    let mut delivered = Vec::new();
    let outcome = OwnerSubjectFieldReaderV1::new(store, keys).with_subject_field_read(
        timeline,
        subject,
        SubjectFieldSelectorV1::PersonaPreferenceWeights,
        &mut |result| {
            delivered.push(result);
            Ok(())
        },
    );
    (outcome, delivered)
}

fn closed(store: QualifiedSqliteStoreV1) -> TestResult {
    store.close().map_err(|error| format!("{error:?}").into())
}

/// Run `action` with the transaction-ending seam set.
fn with_early_end<T>(action: impl FnOnce() -> T) -> T {
    /// Resets the seam on every exit, including a panicking `action`.
    struct ResetEarlyEnd;
    impl Drop for ResetEarlyEnd {
        fn drop(&mut self) {
            END_TRANSACTION_EARLY.with(|flag| flag.set(false));
        }
    }
    let _reset = ResetEarlyEnd;
    END_TRANSACTION_EARLY.with(|flag| flag.set(true));
    action()
}

#[test]
fn delivers_the_latest_value_once_and_leaves_the_store_idle() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    seed.append_noise(timeline)?;
    seed.append(timeline, "second")?;
    seed.append_noise(timeline)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, world.timeline), present("second"));
    assert_eq!(world.read(&mut store, world.timeline), present("second"));
    closed(store)
}

#[test]
fn another_subject_or_no_value_or_a_locked_key_delivers_its_own_outcome() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append_noise(timeline)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        field(Err(SubjectFieldReadError::NoValue))
    );
    closed(store)?;

    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        read_as(&mut store, &world.keys, world.timeline, OTHER),
        field(Err(SubjectFieldReadError::Integrity))
    );
    assert_eq!(
        read_as(&mut store, &world.locked_keys()?, world.timeline, SUBJECT),
        field(Err(SubjectFieldReadError::KeyUnavailable))
    );
    closed(store)
}

#[test]
fn the_latest_value_follows_the_stitched_fork_chain() -> TestResult {
    let mut seed = seed()?;
    let parent = seed.timeline;
    seed.append(parent, "first")?;
    let child = seed.fork(parent, 1, "child")?;
    let sibling = seed.fork(parent, 1, "sibling")?;
    seed.append_noise(child)?;
    seed.append(child, "second")?;
    let grandchild = seed.fork(child, 4, "grandchild")?;
    seed.append(parent, "third")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, parent), present("third"));
    assert_eq!(world.read(&mut store, child), present("second"));
    assert_eq!(world.read(&mut store, grandchild), present("second"));
    assert_eq!(world.read(&mut store, sibling), present("first"));

    // Only the exact Timeline is fenced: no Fork ancestor or descendant is.
    fence(&mut store, parent, 2)?;
    assert_eq!(
        world.read(&mut store, parent),
        refused(SubjectFieldOwnerReadErrorV1::ErasureFenced)
    );
    assert_eq!(world.read(&mut store, child), present("second"));
    assert_eq!(world.read(&mut store, grandchild), present("second"));
    closed(store)
}

#[test]
fn an_exact_timeline_fence_row_refuses_before_any_delivery() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    let fenced = refused(SubjectFieldOwnerReadErrorV1::ErasureFenced);

    fence(&mut store, TimelineId::new(), 3)?;
    assert_eq!(world.read(&mut store, world.timeline), present("first"));

    fence(&mut store, world.timeline, 2)?;
    assert_eq!(world.read(&mut store, world.timeline), fenced);
    exec(&mut store, "DELETE FROM erasure_fence_rows")?;
    assert_eq!(world.read(&mut store, world.timeline), present("first"));

    // A row the check cannot parse still refuses.
    exec(&mut store, "PRAGMA ignore_check_constraints = ON")?;
    fence(&mut store, world.timeline, 9)?;
    assert_eq!(world.read(&mut store, world.timeline), fenced);
    exec(&mut store, "DELETE FROM erasure_fence_rows")?;

    // An unreadable table refuses too.
    exec(&mut store, "DROP TABLE erasure_fence_rows")?;
    assert_eq!(world.read(&mut store, world.timeline), fenced);
    closed(store)
}

#[test]
fn a_callback_failure_or_panic_finishes_the_transaction_and_keeps_the_store_usable() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    let mut calls = 0;
    let failed = OwnerSubjectFieldReaderV1::new(&mut store, &world.keys).with_subject_field_read(
        world.timeline,
        SUBJECT,
        SubjectFieldSelectorV1::PersonaPreferenceWeights,
        &mut |_| {
            calls += 1;
            Err(SubjectFieldReadCallbackErrorV1::Failed)
        },
    );
    assert_eq!(
        (failed, calls),
        (Err(SubjectFieldOwnerReadErrorV1::CallbackFailed), 1)
    );

    let mut port = OwnerSubjectFieldReaderV1::new(&mut store, &world.keys);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        port.with_subject_field_read(
            world.timeline,
            SUBJECT,
            SubjectFieldSelectorV1::PersonaPreferenceWeights,
            &mut |_| std::panic::resume_unwind(Box::new("callback unwind")),
        )
    }));
    assert_eq!(
        unwound
            .err()
            .and_then(|payload| payload.downcast_ref::<&str>().copied()),
        Some("callback unwind")
    );
    assert_eq!(world.read(&mut store, world.timeline), present("first"));
    closed(store)
}

#[test]
fn shared_admission_and_a_busy_interlock_refuse_before_any_delivery() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;

    let active = world
        .context
        .admission()
        .try_enter()
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        refused(SubjectFieldOwnerReadErrorV1::OperationActive)
    );
    active.complete_cleanly();

    let other = OwnerStoreAdmissionV1::new();
    let operation = other.try_enter().map_err(|error| format!("{error:?}"))?;
    let interlock =
        OwnerStoreFileInterlockV1::try_acquire(&operation, world.directory.path(), MAIN)?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        refused(SubjectFieldOwnerReadErrorV1::ReadUnavailableBeforeDelivery)
    );
    drop(interlock);
    operation.complete_cleanly();
    assert_eq!(world.read(&mut store, world.timeline), present("first"));

    drop(
        world
            .context
            .admission()
            .try_enter()
            .map_err(|error| format!("{error:?}"))?,
    );
    assert_eq!(
        world.read(&mut store, world.timeline),
        refused(SubjectFieldOwnerReadErrorV1::ContextQuarantined)
    );
    Ok(())
}

#[test]
fn a_missing_index_or_timeline_refuses_as_unavailable_and_never_scans() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    let unavailable = refused(SubjectFieldOwnerReadErrorV1::ReadUnavailableBeforeDelivery);

    assert_eq!(world.read(&mut store, TimelineId::new()), unavailable);
    exec(&mut store, "DROP INDEX idx_events_entity_type")?;
    assert_eq!(world.read(&mut store, world.timeline), unavailable);
    exec(&mut store, EVENTS_INDEX_SQL)?;
    assert_eq!(world.read(&mut store, world.timeline), present("first"));
    closed(store)
}

#[test]
fn an_unproved_rollback_quarantines_with_the_classification_of_how_the_read_ended() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        with_early_end(|| world.read(&mut store, world.timeline)),
        (
            Err(SubjectFieldOwnerReadErrorV1::TransactionFinishFailedAfterDelivery),
            vec![Ok(FieldStateV1::Present(CanonicalBytes::from_vec(
                weight_set("first")
            )))]
        )
    );
    assert_eq!(
        world.read(&mut store, world.timeline),
        refused(SubjectFieldOwnerReadErrorV1::ContextQuarantined)
    );

    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    fence(&mut store, world.timeline, 2)?;
    assert_eq!(
        with_early_end(|| world.read(&mut store, world.timeline)),
        refused(SubjectFieldOwnerReadErrorV1::ErasureFencedTransactionFinishFailed)
    );

    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    exec(&mut store, "DROP INDEX idx_events_entity_type")?;
    assert_eq!(
        with_early_end(|| world.read(&mut store, world.timeline)),
        refused(SubjectFieldOwnerReadErrorV1::TransactionFinishFailedBeforeDelivery)
    );
    Ok(())
}

/// The destruction request of the subject's encryption key.
fn destruction_request() -> TestResult<KeyDestructionRequestV1> {
    Ok(KeyDestructionRequestV1::new(
        KeyIdentityV1::new(
            OwnerIdV1::new(subject_owner_id(SUBJECT)?)?,
            KeyRoleV1::SubjectDataEncryption,
            1,
        ),
        SubjectRootKeyV1::from_bytes(pattern(0x10)).material_digest(),
        Hash::from_bytes([0x44; 32]),
    ))
}

#[test]
fn a_registry_that_denies_decryption_wins_over_an_unlocked_keyring() -> TestResult {
    // Pending destruction: the keyring still holds the root, the registry
    // refuses, and no plaintext reaches the callback.
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let request = destruction_request()?;
    seed.change_registry(|registry| registry.begin_key_destruction(request).map(|_| ()))?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        field(Err(SubjectFieldReadError::KeyUnavailable))
    );
    closed(store)?;

    // Committed destruction: the value reads as redacted, never as plaintext.
    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    // A replacement may only finish a destruction that is already durably
    // pending, so the two steps are two commits.
    seed.change_registry(|registry| registry.begin_key_destruction(request).map(|_| ()))?;
    seed.change_registry(|registry| {
        registry
            .complete_key_destruction(request, deletion_receipt(&request))
            .map(|_| ())
    })?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        field(Ok(FieldStateV1::RedactedDestroyed))
    );
    assert_eq!(
        read_as(&mut store, &world.locked_keys()?, world.timeline, SUBJECT),
        field(Ok(FieldStateV1::RedactedDestroyed))
    );
    closed(store)?;

    // No registry at all: nothing verifies, so the outcome is `Integrity`.
    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    exec(&mut store, "DELETE FROM key_registry")?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        field(Err(SubjectFieldReadError::Integrity))
    );
    closed(store)
}

#[test]
fn another_subjects_data_event_never_answers_this_subjects_read() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    seed.append_other_subject_data(timeline)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, world.timeline), present("first"));
    assert_eq!(
        read_as(&mut store, &world.keys, world.timeline, OTHER),
        field(Err(SubjectFieldReadError::Integrity))
    );
    closed(store)
}

#[test]
fn a_failing_callback_with_an_unproved_rollback_is_a_finish_failure_after_delivery() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    let mut calls = 0;
    let outcome = with_early_end(|| {
        OwnerSubjectFieldReaderV1::new(&mut store, &world.keys).with_subject_field_read(
            world.timeline,
            SUBJECT,
            SubjectFieldSelectorV1::PersonaPreferenceWeights,
            &mut |_| {
                calls += 1;
                Err(SubjectFieldReadCallbackErrorV1::Failed)
            },
        )
    });
    assert_eq!(
        (outcome, calls),
        (
            Err(SubjectFieldOwnerReadErrorV1::TransactionFinishFailedAfterDelivery),
            1
        )
    );
    Ok(())
}

#[test]
fn a_connection_without_a_write_transaction_is_unavailable_not_fenced() -> TestResult {
    let seed = seed()?;
    let mut calls = 0;
    let end = read_in_transaction(
        &seed.store,
        &seed.keys,
        (seed.timeline, SUBJECT),
        SubjectFieldSelectorV1::PersonaPreferenceWeights,
        &mut |_| {
            calls += 1;
            Ok(())
        },
    );
    assert!(matches!(end, Ok(ReadEndV1::Unavailable)));
    assert_eq!(calls, 0);
    Ok(())
}

#[test]
fn another_fields_newer_event_is_skipped_in_its_segment_and_across_the_fork_chain() -> TestResult {
    let mut seed = seed()?;
    let parent = seed.timeline;
    seed.append(parent, "first")?;
    seed.append_other_field(parent)?;
    let child = seed.fork(parent, 2, "child")?;
    seed.append_other_field(child)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, parent), present("first"));
    assert_eq!(world.read(&mut store, child), present("first"));
    closed(store)
}

#[test]
fn only_another_fields_events_deliver_no_value() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append_other_field(timeline)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        field(Err(SubjectFieldReadError::NoValue))
    );
    closed(store)
}

#[test]
fn an_unparsable_latest_candidate_delivers_integrity_not_a_retry() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    seed.append_raw(timeline, b"not an SDP1 payload".to_vec())?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        world.read(&mut store, world.timeline),
        field(Err(SubjectFieldReadError::Integrity))
    );
    closed(store)
}

#[test]
fn a_latest_value_this_keyring_cannot_verify_or_open_meets_integrity() -> TestResult {
    let integrity = || field(Err(SubjectFieldReadError::Integrity));
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    // The matching keyring reads the value; a root the registry never
    // registered is denied, and a keyring pinned to another signing key trusts
    // no Event.
    assert_eq!(world.read(&mut store, timeline), present("first"));
    assert_eq!(
        read_as(
            &mut store,
            &rewrapped_keyring(&world, 0x70)?,
            timeline,
            SUBJECT
        ),
        integrity()
    );
    assert_eq!(
        read_as(&mut store, &repinned_keyring(&world)?, timeline, SUBJECT),
        integrity()
    );
    closed(store)?;

    // A well-formed value newer than the signed one, but never signed.
    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let identity = seed.owner_identity;
    seed.append_raw(timeline, own_field_payload(timeline, identity)?)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, timeline), integrity());
    closed(store)
}

fn seed_with_other_subject_row() -> TestResult<Seed> {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    seed.append_other_subject_data(timeline)?;
    Ok(seed)
}

fn corrupt_event(store: &mut QualifiedSqliteStoreV1, timeline: TimelineId, n: u64) -> TestResult {
    let sql = format!(
        "UPDATE events SET payload_hash = x'00' WHERE timeline_id = '{timeline}' AND seq = {n}"
    );
    let changed = store.guarded(|binding| binding.store().conn.execute(&sql, []))??;
    assert_eq!(changed, 1);
    Ok(())
}

#[test]
fn another_subjects_requester_meets_integrity_whatever_the_subjects_events_are() -> TestResult {
    let world = seed_with_other_subject_row()?.install()?;
    let mut store = world.open()?;
    corrupt_event(&mut store, world.timeline, 2)?;
    assert_eq!(world.read(&mut store, world.timeline), present("first"));
    assert_eq!(
        read_as(&mut store, &world.keys, world.timeline, OTHER),
        field(Err(SubjectFieldReadError::Integrity))
    );
    closed(store)
}

#[test]
fn a_found_row_whose_event_cannot_be_read_refuses_and_never_falls_back_to_an_older_value(
) -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    seed.append(timeline, "second")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    exec(
        &mut store,
        &format!(
            "UPDATE events SET payload_hash = x'00' WHERE timeline_id = '{timeline}' AND seq = 2"
        ),
    )?;
    assert_eq!(
        world.read(&mut store, timeline),
        refused(SubjectFieldOwnerReadErrorV1::ReadUnavailableBeforeDelivery)
    );
    closed(store)
}

#[test]
fn another_subjects_requester_meets_integrity_even_when_the_lookup_would_fail() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    exec(&mut store, "DROP INDEX idx_events_entity_type")?;
    assert_eq!(
        read_as(&mut store, &world.keys, timeline, SUBJECT),
        refused(SubjectFieldOwnerReadErrorV1::ReadUnavailableBeforeDelivery)
    );
    assert_eq!(
        read_as(&mut store, &world.keys, timeline, OTHER),
        field(Err(SubjectFieldReadError::Integrity))
    );
    closed(store)
}

fn integrity() -> Outcome {
    field(Err(SubjectFieldReadError::Integrity))
}

fn seed_with_first() -> TestResult<Seed> {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    seed.append(timeline, "first")?;
    Ok(seed)
}

fn installed_with_row(sealed: (EntityId, &str)) -> TestResult<World> {
    let mut seed = seed_with_first()?;
    let timeline = seed.timeline;
    seed.append_raw(
        timeline,
        raw_payload(timeline, seed.owner_identity, sealed)?,
    )?;
    seed.install()
}

fn read_after_row(sealed: (EntityId, &str)) -> TestResult<Outcome> {
    let world = installed_with_row(sealed)?;
    let mut store = world.open()?;
    let outcome = world.read(&mut store, world.timeline);
    closed(store).map(|()| outcome)
}

#[test]
fn a_row_sealed_for_another_subject_with_the_same_tag_delivers_integrity() -> TestResult {
    let sealed = (OTHER, PERSONA_PREFERENCE_WEIGHTS_FIELD_TAG);
    assert_eq!(read_after_row(sealed)?, integrity());
    assert_eq!(read_after_row((SUBJECT, "other.field"))?, present("first"));
    Ok(())
}

#[test]
fn a_row_sealed_for_another_subject_with_another_tag_delivers_integrity() -> TestResult {
    assert_eq!(read_after_row((OTHER, "other.field"))?, integrity());
    assert_eq!(read_after_row((SUBJECT, "other.field"))?, present("first"));
    Ok(())
}

fn installed_forked_with_child_value() -> TestResult<(World, TimelineId)> {
    let mut seed = seed_with_first()?;
    let parent = seed.timeline;
    let child = seed.fork(parent, 1, "child")?;
    seed.append(child, "second")?;
    Ok((seed.install()?, child))
}

#[test]
fn an_unreadable_row_in_a_child_segment_never_falls_back_to_the_parents_value() -> TestResult {
    let (world, child) = installed_forked_with_child_value()?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, child), present("second"));
    corrupt_event(&mut store, child, 1)?;
    assert_eq!(
        world.read(&mut store, child),
        refused(SubjectFieldOwnerReadErrorV1::ReadUnavailableBeforeDelivery)
    );
    closed(store)
}

fn seeded_world(names: &[&str]) -> TestResult<World> {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    for name in names {
        seed.append(timeline, name)?;
    }
    seed.install()
}

fn world_with_signed(plaintext: &[u8]) -> TestResult<(World, QualifiedSqliteStoreV1)> {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    world.append_signed(&mut store, plaintext)?;
    Ok((world, store))
}

#[test]
fn a_keyring_whose_subkey_cannot_open_the_value_meets_integrity() -> TestResult {
    let world = seeded_world(&["first"])?;
    let mut store = world.open()?;
    assert_eq!(world.read(&mut store, world.timeline), present("first"));
    // The same root, so the registry authorizes it, wrapped under other salts.
    let keys = rewrapped_keyring(&world, 0x10)?;
    assert_eq!(
        read_as(&mut store, &keys, world.timeline, SUBJECT),
        integrity()
    );
    Ok(())
}

#[test]
fn a_signed_value_reads_back_only_when_its_plaintext_is_a_weight_set() -> TestResult {
    let (world, mut store) = world_with_signed(&weight_set("signed"))?;
    assert_eq!(world.read(&mut store, world.timeline), present("signed"));
    let (world, mut store) = world_with_signed(b"not a weight set")?;
    assert_eq!(world.read(&mut store, world.timeline), integrity());
    Ok(())
}

#[test]
fn a_foreign_ciphertext_under_an_own_event_meets_integrity_before_key_state() -> TestResult {
    let mut seed = seed()?;
    let parent = seed.timeline;
    seed.append(parent, "first")?;
    let child = seed.fork(parent, 1, "child")?;
    seed.append_signed_foreign_ciphertext(child)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    let locked = world.locked_keys()?;
    assert_eq!(world.read(&mut store, parent), present("first"));
    assert_eq!(
        read_as(&mut store, &locked, parent, SUBJECT),
        field(Err(SubjectFieldReadError::KeyUnavailable))
    );
    assert_eq!(world.read(&mut store, child), integrity());
    assert_eq!(read_as(&mut store, &locked, child, SUBJECT), integrity());
    Ok(())
}

const FIELD_REFUSED: &str = "storage error: subject field lookup was refused";

fn latest_id(
    store: &mut QualifiedSqliteStoreV1,
    timeline: TimelineId,
    (subject, tag): (EntityId, &str),
) -> TestResult<Result<Option<EventId>, String>> {
    let found =
        store.guarded(|binding| latest_subject_field_event_id(binding, timeline, subject, tag))?;
    Ok(found.map_err(|error| error.to_string()))
}

fn refused_field() -> Result<Option<EventId>, String> {
    Err(FIELD_REFUSED.to_owned())
}

#[test]
fn the_latest_event_id_follows_no_value_one_value_and_a_replacing_value() -> TestResult {
    let seed = seed()?;
    let timeline = seed.timeline;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(latest_id(&mut store, timeline, (SUBJECT, TAG))?, Ok(None));
    closed(store)?;

    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    let first = seed.append(timeline, "first")?.id;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        latest_id(&mut store, timeline, (SUBJECT, TAG))?,
        Ok(Some(first))
    );
    closed(store)?;

    let mut seed = self::seed()?;
    let timeline = seed.timeline;
    let first = seed.append(timeline, "first")?.id;
    seed.append_noise(timeline)?;
    let second = seed.append(timeline, "second")?.id;
    assert_ne!(first, second);
    let child = seed.fork(timeline, 4, "child")?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        latest_id(&mut store, timeline, (SUBJECT, TAG))?,
        Ok(Some(second))
    );
    assert_eq!(
        latest_id(&mut store, child, (SUBJECT, TAG))?,
        Ok(Some(second))
    );
    closed(store)
}

#[test]
fn the_latest_event_id_is_that_of_the_asked_field_and_subject_only() -> TestResult {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    let first = seed.append(timeline, "first")?.id;
    seed.append_other_field(timeline)?;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(
        latest_id(&mut store, timeline, (SUBJECT, TAG))?,
        Ok(Some(first))
    );
    assert_eq!(latest_id(&mut store, timeline, (OTHER, TAG))?, Ok(None));
    assert!(matches!(
        latest_id(&mut store, timeline, (SUBJECT, "other.field"))?,
        Ok(Some(_))
    ));
    closed(store)
}

#[test]
fn an_unparsable_or_unreadable_latest_value_refuses_the_event_id() -> TestResult {
    let world = seed_with_other_subject_row()?.install()?;
    let mut store = world.open()?;
    assert_eq!(
        latest_id(&mut store, world.timeline, (OTHER, TAG))?,
        refused_field()
    );
    corrupt_event(&mut store, world.timeline, 1)?;
    assert_eq!(
        latest_id(&mut store, world.timeline, (SUBJECT, TAG))?,
        refused_field()
    );
    closed(store)?;

    let world = seed_with_first()?.install()?;
    let mut store = world.open()?;
    exec(&mut store, "DROP INDEX idx_events_entity_type")?;
    assert_eq!(
        latest_id(&mut store, world.timeline, (SUBJECT, TAG))?,
        refused_field()
    );
    closed(store)
}

fn latest_epoch(
    store: &mut QualifiedSqliteStoreV1,
    timeline: TimelineId,
) -> TestResult<Result<Option<u64>, String>> {
    let found =
        store.guarded(|binding| latest_subject_field_epoch(binding, timeline, SUBJECT, TAG))?;
    Ok(found.map_err(|error| error.to_string()))
}

fn installed_with_epoch(epoch: u64) -> TestResult<World> {
    let mut seed = seed()?;
    let timeline = seed.timeline;
    let identity = seed.owner_identity;
    seed.append_raw(timeline, epoch_payload(timeline, identity, epoch)?)?;
    seed.install()
}

#[test]
fn a_field_without_a_value_has_no_header_epoch() -> TestResult {
    let seed = seed()?;
    let timeline = seed.timeline;
    let world = seed.install()?;
    let mut store = world.open()?;
    assert_eq!(latest_epoch(&mut store, timeline)?, Ok(None));
    closed(store)
}

#[test]
fn the_header_epoch_is_the_one_the_latest_value_names() -> TestResult {
    for epoch in [2, 5] {
        let world = installed_with_epoch(epoch)?;
        let mut store = world.open()?;
        assert_eq!(latest_epoch(&mut store, world.timeline)?, Ok(Some(epoch)));
        closed(store)?;
    }
    Ok(())
}

fn data_key(epoch: u64) -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(SUBJECT)?)?,
        KeyRoleV1::SubjectDataEncryption,
        epoch,
    ))
}

/// Whether the registry shows the key as pending and as destroyed after the record.
fn recorded(
    store: &mut QualifiedSqliteStoreV1,
    identity: KeyIdentityV1,
    finish: bool,
) -> TestResult<(bool, bool)> {
    store.guarded(|binding| record_key_destruction(binding, identity, finish))??;
    let registry = read_owner_key_registry(store)?.ok_or("registry")?;
    let pending = registry
        .pending_destruction_requests()
        .any(|request| request.identity == identity);
    Ok((pending, registry.tombstone(identity).is_some()))
}

#[test]
fn a_recorded_destruction_is_pending_and_then_destroyed_in_the_registry() -> TestResult {
    let world = seed()?.install()?;
    let mut store = world.open()?;
    let identity = data_key(1)?;
    assert_eq!(recorded(&mut store, identity, false)?, (true, false));
    assert!(recorded(&mut store, identity, true)?.1);
    assert!(recorded(&mut store, data_key(9)?, false).is_err());
    closed(store)
}
