#![cfg(any(test, feature = "test-support"))]
//! The owner consent grant append over a qualified owner store: the permit
//! gate, the receipt outcomes, the sequence the grant is committed at, the
//! payload check and the refusals before any reservation.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use pos_core::owner_consent_permit::mint_owner_consent_permit;
use pos_core::{
    ConsentAuthority, ConsentAuthorityOriginV1, ConsentGrantPolicyV1, ErasureContainmentGateV1,
    EventId, FixedAdmissionClock, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeProfileRefV1, KeyIdentityV1, KeyRegistrationV1, KeyRoleV1, OwnerIdV1,
    PreparedSubjectAppendAuthorizationV1, Seq, Signature, TimelineEventEnvelopeV1, TimelineId,
    WallTime,
};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
    ConsentPurposeCiphertextV1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::person_record::PersonKeyV1;
use pos_crypto::resident::keys::ResidentKeyV1;
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::{
    SubjectCiphertextErrorV1, SubjectCiphertextV1, SubjectCiphertextV2, MAX_SUBJECT_NONCE_COUNTER,
};
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1,
    SubjectPrfOutputV1, SubjectRootKeyV1, SubjectSubkeyV1,
};
use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use ulid::Ulid;

use super::*;
use crate::owner_store_binding::OwnerStoreContextV1;
use crate::owner_store_composition::OwnerStoreRootGuardV1;
use crate::owner_store_installation::install_owner_store_namespace_v1;
use crate::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use crate::sqlite::owner_subject_append::{read_owner_key_registry, OwnerSubjectAppendRequestV1};
use crate::sqlite::subject_append_receipts::{
    subject_append_request_digest, SubjectAppendMacKeyV1, APPEND_MAC_KEY_FILE_NAME,
};
use crate::subject_data_consumer::owner_consent_write::{
    append_owner_consent_grant, ConsentGrantTermsV1, OwnerConsentGrantAppendV1,
};
use crate::subject_data_consumer::owner_write::{operation_key, SubjectDataOperationIdV1};
use crate::subject_data_consumer::{
    SubjectKeyringV1, SubjectNonceReservationPortV1, VolatileSubjectNonceLedgerV1,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Outcome = Result<SubjectDataAppendOutcomeV1, SubjectDataConsumerErrorV1>;
type Identity = (SigningKeyMaterial, KeyIdentityV1);
type Refusal = SubjectDataConsumerErrorV1;

const MAIN: &str = "store.db";
const SUBJECT: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x22; 16]));
const GRANTEE: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x33; 16]));
const OTHER: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x44; 16]));
const DOCUMENT: &[u8] = b"grants = []\n";
const GRANT_EVENTS: &str = "SELECT count(*) FROM events WHERE event_type = 'consent.granted.v1'";
const RECEIPTS: &str = "SELECT count(*) FROM subject_data_append_receipts";
const RECEIPT_COLUMNS: &str =
    "SELECT count(*) FROM pragma_table_info('subject_data_append_receipts')";
const RECEIPT_EXPIRY_COLUMNS: &str = "SELECT count(*) \
     FROM pragma_table_info('subject_data_append_receipts') WHERE name = 'expires_at'";
const BOOTSTRAP_START: u64 = 5;
const REQUEST_MAC: [u8; 32] = [
    0xd6, 0x06, 0xc7, 0x8e, 0x08, 0xc5, 0xe9, 0xc9, 0xc6, 0xdc, 0xa0, 0xca, 0xcc, 0x15, 0xaa, 0xa1,
    0x43, 0x5c, 0xf5, 0x11, 0xa9, 0xe7, 0xba, 0x00, 0x74, 0xf5, 0x33, 0x87, 0x1e, 0x8c, 0xf6, 0x11,
];
const OPERATION_KEY: [u8; 32] = [
    0x9e, 0x11, 0x02, 0x36, 0xfe, 0xb9, 0x40, 0x36, 0x6b, 0x2e, 0x73, 0xef, 0xed, 0x4e, 0x95, 0x84,
    0xe0, 0xdd, 0x22, 0x48, 0xfc, 0x12, 0xf7, 0x5a, 0xe3, 0x69, 0x07, 0x29, 0x36, 0xa9, 0x8f, 0xd3,
];

/// Distinct, non-repeating bytes for one seed.
fn pattern<const N: usize>(seed: u8) -> [u8; N] {
    let mut next = seed;
    std::array::from_fn(|_| {
        next = next.wrapping_mul(31).wrapping_add(17);
        next
    })
}

fn private_directory() -> TestResult<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?)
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

fn root_digest() -> pos_core::Hash {
    SubjectRootKeyV1::from_bytes(pattern(0x10)).material_digest()
}

fn other_root_digest() -> pos_core::Hash {
    SubjectRootKeyV1::from_bytes(pattern(0x50)).material_digest()
}

fn encryption_identity_of(subject: EntityId) -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(subject)?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    ))
}

fn encryption_identity() -> TestResult<KeyIdentityV1> {
    encryption_identity_of(SUBJECT)
}

fn signing(owner: &'static str) -> Identity {
    let (key, _) = generate_keypair();
    (
        SigningKeyMaterial::new(key),
        KeyIdentityV1::new(owner, KeyRoleV1::TimelineIntegritySigning, 1),
    )
}

fn owner_registration(owner: &Identity) -> KeyRegistrationV1 {
    KeyRegistrationV1::new(
        owner.1,
        owner.0.material_digest(),
        Some(owner.0.public_verification_key()),
    )
}

fn other_registration() -> TestResult<KeyRegistrationV1> {
    Ok(KeyRegistrationV1::new(
        encryption_identity_of(OTHER)?,
        other_root_digest(),
        None,
    ))
}

fn subject_registration() -> TestResult<KeyRegistrationV1> {
    Ok(KeyRegistrationV1::new(
        encryption_identity()?,
        root_digest(),
        None,
    ))
}

fn registry_with(registrations: Vec<KeyRegistrationV1>) -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    for registration in registrations {
        registry.register_key_for_fixture(registration)?;
    }
    Ok(registry)
}

/// The registry always holds the other subject's encryption key; the subject's own only on request.
fn registry_for(owner: &Identity, with_subject_key: bool) -> TestResult<KeyRegistryStateV1> {
    let mut registrations = vec![owner_registration(owner), other_registration()?];
    registrations.extend(with_subject_key.then(subject_registration).transpose()?);
    registry_with(registrations)
}

fn bind_test_mode(store: &mut SqliteStore) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("owner-consent-append-test", [7; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(())
}

fn open_bound(path: &str) -> TestResult<SqliteStore> {
    let mut store = SqliteStore::open(path)?;
    bind_test_mode(&mut store)?;
    Ok(store)
}

fn seeded_store(path: &str, registry: &KeyRegistryStateV1) -> TestResult<TimelineId> {
    let mut store = open_bound(path)?;
    store.save_key_registry(registry)?;
    Ok(store.create_timeline("consent")?.id())
}

fn seeded_main(
    directory: &std::path::Path,
    registry: &KeyRegistryStateV1,
) -> TestResult<TimelineId> {
    let path = directory.join(MAIN);
    let timeline = seeded_store(path.to_str().ok_or("path")?, registry)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(timeline)
}

/// An ordinary store holding the registry and one Timeline, closed and installed as an owner store.
fn installed_directory(
    owner: &Identity,
    with_subject_key: bool,
) -> TestResult<(tempfile::TempDir, TimelineId)> {
    let directory = private_directory()?;
    let registry = registry_for(owner, with_subject_key)?;
    let timeline = seeded_main(directory.path(), &registry)?;
    install_owner_store_namespace_v1(directory.path(), MAIN)?;
    Ok((directory, timeline))
}

/// The owner's write-side state, apart from the store and the owner's signing identity.
struct Writer {
    keys: SubjectKeyringV1,
    nonces: VolatileSubjectNonceLedgerV1,
    mac_key: SubjectAppendMacKeyV1,
}

struct World {
    directory: tempfile::TempDir,
    _state: tempfile::TempDir,
    /// The root guards of every open, which outlive its connection.
    guards: RefCell<Vec<OwnerStoreRootGuardV1>>,
    timeline: TimelineId,
    owner: Identity,
    permit: pos_core::OwnerConsentPermitV1,
    writer: Writer,
}

fn world_as(owner_name: &'static str) -> TestResult<World> {
    world_with(owner_name, true)
}

fn write_mac_key(state: &std::path::Path) -> TestResult {
    let key_path = state.join(APPEND_MAC_KEY_FILE_NAME);
    std::fs::write(&key_path, [7; 32])?;
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn unlocked_keyring(owner: &Identity) -> TestResult<SubjectKeyringV1> {
    let mut keys = SubjectKeyringV1::new(SUBJECT, owner.1, owner.0.public_verification_key())?;
    keys.unlock(
        subject_wrap(SUBJECT)?,
        &SubjectPrfOutputV1::from_bytes(pattern(0x11)),
    )?;
    Ok(keys)
}

fn fresh_nonces() -> TestResult<VolatileSubjectNonceLedgerV1> {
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
            bootstrap_next: BOOTSTRAP_START,
        }])?,
    ))
}

fn mac_key_in(state: &std::path::Path) -> TestResult<SubjectAppendMacKeyV1> {
    write_mac_key(state)?;
    Ok(SubjectAppendMacKeyV1::load_or_create(state)?)
}

fn keyring_and_nonces(
    owner: &Identity,
) -> TestResult<(SubjectKeyringV1, VolatileSubjectNonceLedgerV1)> {
    Ok((unlocked_keyring(owner)?, fresh_nonces()?))
}

fn writer_state(owner: &Identity) -> TestResult<(tempfile::TempDir, Writer)> {
    let state = private_directory()?;
    let mac_key = mac_key_in(state.path())?;
    let (keys, nonces) = keyring_and_nonces(owner)?;
    Ok((
        state,
        Writer {
            keys,
            nonces,
            mac_key,
        },
    ))
}

fn world_with(owner_name: &'static str, with_subject_key: bool) -> TestResult<World> {
    let owner = signing(owner_name);
    let (directory, timeline) = installed_directory(&owner, with_subject_key)?;
    let (state, writer) = writer_state(&owner)?;
    Ok(World {
        guards: RefCell::new(Vec::new()),
        directory,
        timeline,
        owner,
        permit: mint_owner_consent_permit()?,
        writer,
        _state: state,
    })
}

fn world() -> TestResult<World> {
    world_as("piglor-owner")
}

impl World {
    /// Open the owner store with the owner permit bound.
    fn open(&self) -> TestResult<QualifiedSqliteStoreV1> {
        let mut store = self.open_unbound()?;
        bind_owner_consent_permit(&mut store, self.permit)?;
        Ok(store)
    }

    fn open_unbound(&self) -> TestResult<QualifiedSqliteStoreV1> {
        let guard = OwnerStoreRootGuardV1::lock_lease_free(
            self.directory.path(),
            MAIN,
            OwnerStoreModeLockKindV1::Shared,
        )?;
        let store = QualifiedSqliteStoreV1::open(Arc::new(OwnerStoreContextV1::default()), &guard)?;
        self.guards.borrow_mut().push(guard);
        Ok(store)
    }

    fn bootstrap_next(&self) -> u64 {
        self.writer
            .nonces
            .ledger()
            .rows()
            .next()
            .map_or(0, |row| row.bootstrap_next)
    }

    fn data_next(&self) -> u64 {
        self.writer
            .nonces
            .ledger()
            .rows()
            .next()
            .map_or(0, |row| row.data_next)
    }
}

const fn terms() -> ConsentGrantTermsV1 {
    ConsentGrantTermsV1 {
        grantee_id: GRANTEE,
        modalities: 3,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: true,
        retention_days: 30,
        expiry_secs: 3600,
    }
}

/// One grant request of a test.
#[derive(Clone, Copy)]
struct Grant<'a> {
    terms: ConsentGrantTermsV1,
    purpose: &'a str,
    ordinal: u32,
    document: &'a [u8],
}

const fn grant(ordinal: u32) -> Grant<'static> {
    Grant {
        terms: terms(),
        purpose: "demo",
        ordinal,
        document: DOCUMENT,
    }
}

fn append(world: &mut World, store: &mut QualifiedSqliteStoreV1, grant: &Grant<'_>) -> Outcome {
    append_with(world_parts(world), store, grant)
}

/// The borrowed pieces of a world a request needs.
struct Parts<'a> {
    keys: &'a mut SubjectKeyringV1,
    nonces: &'a mut dyn SubjectNonceReservationPortV1,
    mac_key: &'a SubjectAppendMacKeyV1,
    owner: &'a Identity,
    timeline: TimelineId,
    permit: pos_core::OwnerConsentPermitV1,
}

fn world_parts(world: &mut World) -> Parts<'_> {
    let World {
        writer: Writer {
            keys,
            nonces,
            mac_key,
        },
        owner,
        timeline,
        permit,
        ..
    } = world;
    Parts {
        keys,
        nonces,
        mac_key,
        owner,
        timeline: *timeline,
        permit: *permit,
    }
}

/// The pieces of a world with the nonce port chosen by the caller.
fn parts_with<'a>(
    world: &'a mut World,
    nonces: &'a mut dyn SubjectNonceReservationPortV1,
) -> Parts<'a> {
    Parts {
        nonces,
        ..world_parts(world)
    }
}

fn append_with(parts: Parts<'_>, store: &mut QualifiedSqliteStoreV1, grant: &Grant<'_>) -> Outcome {
    let Parts {
        keys,
        nonces,
        mac_key,
        owner,
        timeline,
        permit,
    } = parts;
    append_owner_consent_grant(
        store,
        keys,
        nonces,
        mac_key,
        &OwnerConsentGrantAppendV1 {
            timeline_id: timeline,
            epoch: 1,
            terms: grant.terms,
            purpose: grant.purpose,
            grant_ordinal: grant.ordinal,
            document: grant.document,
            permit,
            signing: &owner.0,
        },
    )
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

fn closed(store: QualifiedSqliteStoreV1) -> TestResult {
    store.close().map_err(|error| format!("{error:?}").into())
}

/// The finalized context a stored grant was sealed in.
fn context_of(event: &Event) -> TestResult<TimelineEventEnvelopeInputV1> {
    let origin = event.origin.ok_or("origin")?;
    Ok(TimelineEventEnvelopeInputV1 {
        identity: event.signature_identity.ok_or("identity")?,
        origin_timeline_id: origin.origin_timeline_id,
        event_id: event.id,
        origin_logical_seq: origin.origin_logical_seq,
        entity_id: event.entity,
        event_type: event.event_type.clone(),
        schema_version: event.schema_version.as_u32(),
        wall_time: event.wall_time,
        causation_id: event.causation_id,
        correlation_id: event.correlation_id,
    })
}

/// The purpose of a grant that an owner signing store wrote.
fn owner_purpose(payload: &ConsentGrantPayloadV1) -> TestResult<&SubjectCiphertextV1> {
    match payload.encrypted_purpose() {
        ConsentPurposeCiphertextV1::Owner(purpose) => Ok(purpose),
        other @ ConsentPurposeCiphertextV1::Person(_) => {
            Err(format!("expected an owner purpose, got {other:?}").into())
        }
    }
}

#[test]
fn a_grant_commits_at_its_own_sequence_and_seals_the_purpose() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let first = committed(append(&mut world, &mut store, &grant(0)))?;
    let second = committed(append(&mut world, &mut store, &grant(1)))?;
    for (event, sequence) in [(&first, 1), (&second, 2)] {
        assert_eq!(event.event_type.as_str(), "consent.granted.v1");
        assert_eq!(event.entity, SUBJECT);
        assert_eq!(event.seq, Seq::from_u64(sequence));
        let origin = event.origin.ok_or("origin")?;
        assert_eq!(origin.origin_logical_seq, Seq::from_u64(sequence));
        assert_eq!(origin.origin_timeline_id, world.timeline);
        assert_eq!(event.signature_identity, Some(world.owner.1));
        let payload = ConsentGrantPayloadV1::from_bytes(event.payload.as_slice())?;
        let policy = payload.policy();
        assert_eq!(policy.grant_seq, sequence);
        assert_eq!((policy.subject_id, policy.grantee_id), (SUBJECT, GRANTEE));
        assert_eq!((policy.modalities, policy.min_geo_resolution), (3, 1));
        assert_eq!(
            (policy.fork_permitted, policy.export_permitted),
            (false, true)
        );
        assert_eq!((policy.retention_days, policy.expiry_secs), (30, 3600));
        let purpose = consent_purpose_plaintext("demo")?;
        assert_eq!(
            policy.purpose_digest,
            consent_purpose_digest(SUBJECT, GRANTEE, &purpose)
        );
        // The purpose opens only under the bootstrap subkey of the stored context.
        let subkey = subject_wrap(SUBJECT)?.derive_subkey(
            &SubjectRootKeyV1::from_bytes(pattern(0x10)),
            SubjectKeyUseV1::Bootstrap,
        )?;
        let sealed = owner_purpose(&payload)?;
        let plaintext = sealed.decrypt(
            &subkey,
            &context_of(event)?,
            &payload.public_header(),
            "purpose",
        )?;
        assert_eq!(*plaintext, purpose);
        let data_subkey = subject_wrap(SUBJECT)?.derive_subkey(
            &SubjectRootKeyV1::from_bytes(pattern(0x10)),
            SubjectKeyUseV1::Data,
        )?;
        let refused = sealed.decrypt(
            &data_subkey,
            &context_of(event)?,
            &payload.public_header(),
            "purpose",
        );
        assert_eq!(
            refused.err(),
            Some(SubjectCiphertextErrorV1::ContextMismatch { ordinal: 6 })
        );
    }
    let first_grant = ConsentGrantPayloadV1::from_bytes(first.payload.as_slice())?;
    assert_eq!(owner_purpose(&first_grant)?.counter(), BOOTSTRAP_START);
    let second_grant = ConsentGrantPayloadV1::from_bytes(second.payload.as_slice())?;
    assert_eq!(owner_purpose(&second_grant)?.counter(), BOOTSTRAP_START + 1);
    // Bootstrap counters were spent, data counters were not.
    assert_eq!(
        (world.bootstrap_next(), world.data_next()),
        (BOOTSTRAP_START + 2, 1)
    );
    assert_eq!(
        (
            count(&mut store, GRANT_EVENTS)?,
            count(&mut store, RECEIPTS)?
        ),
        (2, 2)
    );
    closed(store)
}

#[test]
fn the_same_request_twice_is_a_duplicate_and_spends_a_counter() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let event = committed(append(&mut world, &mut store, &grant(0)))?;
    let again = duplicate(append(&mut world, &mut store, &grant(0)))?;
    assert_eq!((again.id, again.payload), (event.id, event.payload));
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START + 2);
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    closed(store)
}

fn three_grants() -> [Grant<'static>; 3] {
    let mut other_grantee = terms();
    other_grantee.grantee_id = OTHER;
    [
        grant(0),
        grant(1),
        Grant {
            terms: other_grantee,
            ..grant(0)
        },
    ]
}

fn assert_receipt_schema(store: &mut QualifiedSqliteStoreV1) -> TestResult {
    assert_eq!(count(store, RECEIPT_COLUMNS)?, 4);
    assert_eq!(count(store, RECEIPT_EXPIRY_COLUMNS)?, 0);
    Ok(())
}

fn commit_each(
    world: &mut World,
    store: &mut QualifiedSqliteStoreV1,
    grants: &[Grant<'_>],
) -> TestResult<Vec<EventId>> {
    let mut ids = Vec::new();
    for request in grants {
        ids.push(committed(append(world, store, request))?.id);
    }
    Ok(ids)
}

fn advance_clock(store: &mut QualifiedSqliteStoreV1, micros: u64) -> TestResult {
    let later = WallTime::from_micros(WallTime::now().as_micros() + micros);
    store.guarded(|binding| {
        binding.store().clock = Box::new(FixedAdmissionClock(later));
        Ok::<(), std::convert::Infallible>(())
    })??;
    Ok(())
}

#[test]
fn the_receipt_table_has_no_expiry_column() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    commit_each(&mut world, &mut store, &three_grants())?;
    assert_eq!(count(&mut store, RECEIPTS)?, 3);
    assert_receipt_schema(&mut store)?;
    closed(store)
}

#[test]
fn a_rerun_of_the_same_grants_after_more_than_seven_days_is_a_duplicate_for_every_grant(
) -> TestResult {
    const EIGHT_DAYS_MICROS: u64 = 8 * 24 * 60 * 60 * 1_000_000;
    let mut world = world()?;
    let mut store = world.open()?;
    let grants = three_grants();
    let ids = commit_each(&mut world, &mut store, &grants)?;
    advance_clock(&mut store, EIGHT_DAYS_MICROS)?;
    for (request, id) in grants.iter().zip(&ids) {
        assert_eq!(duplicate(append(&mut world, &mut store, request))?.id, *id);
    }
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 3);
    assert_eq!(count(&mut store, RECEIPTS)?, 3);
    closed(store)
}

#[test]
fn one_retry_identity_with_two_policies_conflicts_and_a_new_identity_commits() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    committed(append(&mut world, &mut store, &grant(0)))?;
    let mut modality = terms();
    modality.modalities = 7;
    let mut expiry = terms();
    expiry.expiry_secs = 3601;
    let conflicting = [
        Grant {
            terms: modality,
            ..grant(0)
        },
        Grant {
            terms: expiry,
            ..grant(0)
        },
        Grant {
            purpose: "demp",
            ..grant(0)
        },
    ];
    for changed in &conflicting {
        assert_eq!(
            append(&mut world, &mut store, changed),
            Err(Refusal::OperationConflict)
        );
    }
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    // A different grantee, ordinal or document is a new request and commits.
    let mut other_grantee = terms();
    other_grantee.grantee_id = OTHER;
    for new_request in [
        Grant {
            terms: other_grantee,
            ..grant(0)
        },
        grant(1),
        Grant {
            document: b"grants = [1]\n",
            ..grant(0)
        },
    ] {
        committed(append(&mut world, &mut store, &new_request))?;
    }
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 4);
    closed(store)
}

#[test]
fn the_receipt_stores_the_golden_operation_key_and_the_request_digest_of_the_golden_mac(
) -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let ordinal_two = grant(2);
    committed(append(&mut world, &mut store, &ordinal_two))?;
    let row = store.guarded(|binding| {
        binding.store().conn.query_row(
            "SELECT operation_key, request_digest FROM subject_data_append_receipts",
            [],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
    })??;
    assert_eq!(row.0, OPERATION_KEY);
    let digest = subject_append_request_digest(
        SUBJECT,
        world.timeline,
        "consent.granted.v1",
        None,
        &REQUEST_MAC,
    )?;
    assert_eq!(row.1, digest);
    closed(store)
}

#[test]
fn the_permit_gate_refuses_an_unbound_a_foreign_and_a_gateway_bound_store() -> TestResult {
    let mut world = world()?;
    // A store with no owner permit bound refuses; the bound store commits.
    let mut unbound = world.open_unbound()?;
    assert_eq!(
        append(&mut world, &mut unbound, &grant(0)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(count(&mut unbound, GRANT_EVENTS)?, 0);
    // A store that binds a different owner permit refuses the presented one.
    bind_owner_consent_permit(&mut unbound, mint_owner_consent_permit()?)?;
    assert_eq!(
        append(&mut world, &mut unbound, &grant(0)),
        Err(Refusal::AppendRefused)
    );
    closed(unbound)?;
    // A store that binds the Gateway permit instead refuses every grant.
    let mut gateway = world.open_unbound()?;
    let consent_permit =
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()?;
    gateway.guarded(|binding| binding.store().bind_consent_authority(consent_permit))??;
    assert_eq!(
        append(&mut world, &mut gateway, &grant(0)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(
        bind_owner_consent_permit(&mut gateway, world.permit).err(),
        Some(OwnerStoreBindingErrorV1::Unavailable)
    );
    closed(gateway)?;
    let mut bound = world.open()?;
    committed(append(&mut world, &mut bound, &grant(0)))?;
    // Binding the same permit again is accepted and a different one is not.
    bind_owner_consent_permit(&mut bound, world.permit)?;
    assert_eq!(
        bind_owner_consent_permit(&mut bound, mint_owner_consent_permit()?).err(),
        Some(OwnerStoreBindingErrorV1::Unavailable)
    );
    closed(bound)
}

#[test]
fn a_timeline_holding_geographic_evidence_refuses_and_a_clean_one_commits() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    committed(append(&mut world, &mut store, &grant(0)))?;
    let timeline = world.timeline;
    exec(
        &mut store,
        &format!(
            "INSERT INTO geographic_presence (timeline_id, has_evidence) VALUES ('{timeline}', 1)"
        ),
    )?;
    assert_eq!(
        append(&mut world, &mut store, &grant(1)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    closed(store)
}

#[test]
fn a_timeline_holding_a_fence_row_refuses_and_a_clean_one_commits() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    committed(append(&mut world, &mut store, &grant(0)))?;
    let timeline = world.timeline;
    exec(
        &mut store,
        &format!(
            "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
             VALUES ('{timeline}', x'{}', 2)",
            "09".repeat(32)
        ),
    )?;
    assert_eq!(
        append(&mut world, &mut store, &grant(1)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    closed(store)
}

#[test]
fn only_the_owner_process_identity_signs_a_grant() -> TestResult {
    for (name, signs) in [("piglor-owner", true), ("timeline-owner", false)] {
        let mut world = world_as(name)?;
        let mut store = world.open()?;
        let outcome = append(&mut world, &mut store, &grant(0));
        if signs {
            committed(outcome)?;
        } else {
            assert_eq!(outcome, Err(Refusal::AppendRefused));
            assert_eq!(count(&mut store, GRANT_EVENTS)?, 0);
        }
        closed(store)?;
    }
    Ok(())
}

#[test]
fn a_refused_policy_or_a_locked_epoch_spends_no_counter() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let long_purpose = "p".repeat(129);
    let mut bad_modalities = terms();
    bad_modalities.modalities = 16;
    let mut bad_floor = terms();
    bad_floor.min_geo_resolution = 2;
    let mut nil_grantee = terms();
    nil_grantee.grantee_id = EntityId::from_ulid(Ulid::nil());
    for refused in [
        Grant {
            purpose: &long_purpose,
            ..grant(0)
        },
        Grant {
            terms: bad_modalities,
            ..grant(0)
        },
        Grant {
            terms: bad_floor,
            ..grant(0)
        },
        Grant {
            terms: nil_grantee,
            ..grant(0)
        },
    ] {
        assert_eq!(
            append(&mut world, &mut store, &refused),
            Err(Refusal::InvalidConsentPolicy)
        );
    }
    // The longest purpose is accepted.
    let longest = "p".repeat(128);
    let accepted = Grant {
        purpose: &longest,
        ..grant(0)
    };
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START);
    committed(append(&mut world, &mut store, &accepted))?;
    // An epoch that is not unlocked refuses before the reservation.
    world.writer.keys.lock(1);
    assert_eq!(
        append(&mut world, &mut store, &grant(1)),
        Err(Refusal::KeyLocked)
    );
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START + 1);
    closed(store)
}

/// A reservation port that always answers the same bootstrap counter.
struct FixedCounter(u64);

impl SubjectNonceReservationPortV1 for FixedCounter {
    fn reserve_data_counter(
        &mut self,
        _identity: KeyIdentityV1,
        _root_material_digest: pos_core::Hash,
    ) -> Result<u64, Refusal> {
        Err(Refusal::NonceReservationRefused)
    }

    fn reserve_bootstrap_counter(
        &mut self,
        _identity: KeyIdentityV1,
        _root_material_digest: pos_core::Hash,
    ) -> Result<u64, Refusal> {
        Ok(self.0)
    }
}

#[test]
fn a_counter_not_above_the_last_one_used_is_refused() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let mut port = FixedCounter(0);
    let steps = [
        (0, false, 1),
        (7, true, 1),
        (6, false, 2),
        (7, false, 2),
        (8, true, 2),
    ];
    for (counter, commits, ordinal) in steps {
        port.0 = counter;
        let outcome = append_with(
            parts_with(&mut world, &mut port),
            &mut store,
            &grant(ordinal),
        );
        if commits {
            committed(outcome)?;
        } else {
            assert_eq!(outcome, Err(Refusal::NonceReservationRefused));
        }
    }
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 2);
    closed(store)
}

#[test]
fn a_counter_above_the_sealing_bound_is_refused_after_the_reservation() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let mut port = FixedCounter(MAX_SUBJECT_NONCE_COUNTER);
    let first = append_with(parts_with(&mut world, &mut port), &mut store, &grant(0));
    committed(first)?;
    port.0 = MAX_SUBJECT_NONCE_COUNTER + 1;
    assert_eq!(
        append_with(parts_with(&mut world, &mut port), &mut store, &grant(1)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    closed(store)
}

/// A reservation port that refuses every counter.
struct Refusing;

impl SubjectNonceReservationPortV1 for Refusing {
    fn reserve_data_counter(
        &mut self,
        _identity: KeyIdentityV1,
        _root_material_digest: pos_core::Hash,
    ) -> Result<u64, Refusal> {
        Err(Refusal::NonceReservationRefused)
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
fn a_refused_reservation_commits_nothing() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let outcome = append_with(parts_with(&mut world, &mut Refusing), &mut store, &grant(0));
    assert_eq!(outcome, Err(Refusal::NonceReservationRefused));
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 0);
    committed(append(&mut world, &mut store, &grant(0)))?;
    closed(store)
}

#[test]
fn the_volatile_ledger_reserves_only_for_the_encryption_role() -> TestResult {
    let mut world = world()?;
    let signing_role = KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(SUBJECT)?)?,
        KeyRoleV1::TimelineIntegritySigning,
        1,
    );
    assert_eq!(
        world
            .writer
            .nonces
            .reserve_bootstrap_counter(signing_role, root_digest()),
        Err(Refusal::NonceReservationRefused)
    );
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START);
    assert_eq!(
        world
            .writer
            .nonces
            .reserve_bootstrap_counter(encryption_identity()?, root_digest()),
        Ok(BOOTSTRAP_START)
    );
    Ok(())
}

#[test]
fn a_key_that_is_not_the_active_epoch_refuses_before_any_reservation() -> TestResult {
    let mut world = world_with("piglor-owner", false)?;
    let mut store = world.open()?;
    assert_eq!(
        append(&mut world, &mut store, &grant(0)),
        Err(Refusal::KeyNotActive)
    );
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START);
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 0);
    closed(store)?;
    let mut keyed = world_with("piglor-owner", true)?;
    let mut keyed_store = keyed.open()?;
    committed(append(&mut keyed, &mut keyed_store, &grant(0)))?;
    closed(keyed_store)
}

#[test]
fn an_unreadable_registry_refuses_before_any_reservation() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    exec(
        &mut store,
        "UPDATE key_registry SET state_cbor = x'ff' WHERE singleton = 1",
    )?;
    assert_eq!(
        append(&mut world, &mut store, &grant(0)),
        Err(Refusal::RegistryUnavailable)
    );
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START);
    closed(store)?;
    let mut sound = world_as("piglor-owner")?;
    let mut sound_store = sound.open()?;
    committed(append(&mut sound, &mut sound_store, &grant(0)))?;
    closed(sound_store)
}

#[test]
fn signing_material_that_is_not_the_pinned_anchor_refuses_before_any_reservation() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let stranger = signing("piglor-owner");
    let parts = Parts {
        owner: &stranger,
        ..world_parts(&mut world)
    };
    assert_eq!(
        append_with(parts, &mut store, &grant(0)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START);
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 0);
    committed(append(&mut world, &mut store, &grant(0)))?;
    closed(store)
}

#[test]
fn a_grant_to_a_timeline_that_does_not_exist_refuses_and_spends_its_counter() -> TestResult {
    let mut world = world()?;
    let mut store = world.open()?;
    let parts = Parts {
        timeline: TimelineId::new(),
        ..world_parts(&mut world)
    };
    assert_eq!(
        append_with(parts, &mut store, &grant(0)),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(world.bootstrap_next(), BOOTSTRAP_START + 1);
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 0);
    committed(append(&mut world, &mut store, &grant(0)))?;
    closed(store)
}

/// The clear fields and sealing context a callback forges.
#[derive(Clone, Copy)]
struct Forged {
    subject: EntityId,
    grantee: EntityId,
    epoch: u64,
    edit: fn(&mut TimelineEventEnvelopeInputV1),
}

const FAITHFUL: Forged = Forged {
    subject: SUBJECT,
    grantee: GRANTEE,
    epoch: 1,
    edit: |_| {},
};

/// What the payload callback answers.
#[derive(Clone, Copy)]
enum Payload {
    Grant(Forged),
    PersonKeyGrant,
    Garbage,
    Nothing,
}

/// What the signing callback answers.
#[derive(Clone, Copy)]
enum Signer {
    Owner,
    Nothing,
    Garbage,
}

fn forged(
    input: &TimelineEventEnvelopeInputV1,
    payload: Payload,
) -> TestResult<Option<CanonicalBytes>> {
    match payload {
        Payload::Grant(grant) => grant_payload(input, grant).map(Some),
        Payload::PersonKeyGrant => person_key_grant_payload(input).map(Some),
        Payload::Garbage => Ok(Some(CanonicalBytes::from_vec(vec![1, 2, 3]))),
        Payload::Nothing => Ok(None),
    }
}

fn grant_policy(
    context: &TimelineEventEnvelopeInputV1,
    forged: &Forged,
    purpose: &[u8],
) -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: forged.subject,
        grantee_id: forged.grantee,
        purpose_digest: consent_purpose_digest(forged.subject, forged.grantee, purpose),
        modalities: 3,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: true,
        retention_days: 30,
        expiry_secs: 3600,
        grant_seq: context.origin_logical_seq.as_u64(),
    }
}

fn bootstrap_subkey(subject: EntityId, epoch: u64) -> TestResult<SubjectSubkeyV1> {
    Ok(subject_wrap_at(subject, epoch)?.derive_subkey(
        &SubjectRootKeyV1::from_bytes(pattern(0x10)),
        SubjectKeyUseV1::Bootstrap,
    )?)
}

fn grant_ciphertext(
    context: &TimelineEventEnvelopeInputV1,
    policy: &ConsentGrantPolicyV1,
    (epoch, purpose): (u64, &[u8]),
) -> TestResult<SubjectCiphertextV1> {
    Ok(SubjectCiphertextV1::encrypt(
        &bootstrap_subkey(policy.subject_id, epoch)?,
        1,
        context,
        &consent_policy_public_header(policy)?,
        "purpose",
        purpose,
    )?)
}

fn grant_payload(
    input: &TimelineEventEnvelopeInputV1,
    forged: Forged,
) -> TestResult<CanonicalBytes> {
    let mut context = input.clone();
    context.entity_id = forged.subject;
    (forged.edit)(&mut context);
    let purpose = consent_purpose_plaintext("demo")?;
    let policy = grant_policy(&context, &forged, &purpose);
    let ciphertext = grant_ciphertext(&context, &policy, (forged.epoch, &purpose))?;
    let sealed = ConsentPurposeCiphertextV1::Owner(ciphertext);
    let grant = ConsentGrantPayloadV1::new(policy, sealed)?;
    Ok(CanonicalBytes::from_vec(grant.as_bytes().to_vec()))
}

/// A faithful grant but for its purpose, which is under a host-held person
/// key.
fn person_key_grant_payload(input: &TimelineEventEnvelopeInputV1) -> TestResult<CanonicalBytes> {
    let purpose = consent_purpose_plaintext("demo")?;
    let policy = grant_policy(input, &FAITHFUL, &purpose);
    let key = ResidentKeyV1::new([7; 16], [8; 32])?;
    let sealed = SubjectCiphertextV2::encrypt(
        PersonKeyV1 {
            key: &key,
            person: SUBJECT,
            epoch: 1,
        },
        SubjectKeyUseV1::Bootstrap,
        input,
        &consent_policy_public_header(&policy)?,
        "purpose",
        &purpose,
    )?;
    let grant = ConsentGrantPayloadV1::new(policy, ConsentPurposeCiphertextV1::Person(sealed))?;
    Ok(CanonicalBytes::from_vec(grant.as_bytes().to_vec()))
}

fn authority(
    store: &mut QualifiedSqliteStoreV1,
    owner: &Identity,
) -> TestResult<OwnerAppendAuthorityV1> {
    Ok(OwnerAppendAuthorityV1 {
        registry: read_owner_key_registry(store)?.ok_or("registry")?,
        authorization: PreparedSubjectAppendAuthorizationV1 {
            encryption_identity: encryption_identity()?,
            encryption_material_digest: root_digest(),
            signing_identity: owner.1,
            signing_material_digest: owner.0.material_digest(),
            signing_public_key: owner.0.public_verification_key(),
        },
    })
}

/// One direct call of the transaction: the request, the authority and the two callbacks' answers.
struct Attempt {
    request: OwnerSubjectAppendRequestV1<'static>,
    authority: OwnerAppendAuthorityV1,
    payload: Payload,
    signer: Signer,
}

fn request_of(
    world: &World,
    (field_tag, predecessor): (&'static str, Option<EventId>),
    retry: u8,
) -> TestResult<OwnerSubjectAppendRequestV1<'static>> {
    OwnerSubjectAppendRequestV1::bind(
        (world.timeline, SUBJECT),
        field_tag,
        predecessor,
        SubjectDataOperationIdV1 {
            operation_key: operation_key(SUBJECT, &[retry; 32]),
            request_mac: [retry; 32],
        },
    )
    .map_err(|_| "bind".into())
}

/// A faithful attempt with its own retry identity.
fn attempt(world: &World, store: &mut QualifiedSqliteStoreV1, retry: u8) -> TestResult<Attempt> {
    Ok(Attempt {
        request: request_of(world, ("consent.granted.v1", None), retry)?,
        authority: authority(store, &world.owner)?,
        payload: Payload::Grant(FAITHFUL),
        signer: Signer::Owner,
    })
}

fn owner_signature(
    world: &World,
    authorized: &mut KeyRegistryStateV1,
    envelope: &TimelineEventEnvelopeV1,
    payload: &CanonicalBytes,
) -> Option<Signature> {
    sign_timeline_event_for_registered_role(authorized, &world.owner.0, envelope, payload).ok()
}

fn run(world: &World, store: &mut QualifiedSqliteStoreV1, attempt: &Attempt) -> Outcome {
    run_for(GRANTEE, world, store, attempt)
}

fn run_for(
    grantee: EntityId,
    world: &World,
    store: &mut QualifiedSqliteStoreV1,
    attempt: &Attempt,
) -> Outcome {
    let mut prepare_payload =
        |input: &TimelineEventEnvelopeInputV1| forged(input, attempt.payload).ok().flatten();
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes|
     -> Option<Signature> {
        match attempt.signer {
            Signer::Owner => owner_signature(world, authorized, envelope, payload),
            Signer::Nothing => None,
            Signer::Garbage => Some(Signature::from_bytes([0; 64])),
        }
    };
    append_owner_consent_data(
        store,
        &attempt.request,
        &OwnerConsentGateV1 {
            grantee,
            permit: world.permit,
        },
        &attempt.authority,
        OwnerAppendCallbacksV1 {
            prepare_payload: &mut prepare_payload,
            sign: &mut sign,
        },
    )
}

/// Refuse every changed attempt, then commit the faithful one.
fn refuses_then_commits(
    world: &World,
    store: &mut QualifiedSqliteStoreV1,
    changed: &[Attempt],
) -> TestResult {
    for (index, bad) in changed.iter().enumerate() {
        assert_eq!(
            run(world, store, bad),
            Err(Refusal::AppendRefused),
            "attempt {index}"
        );
    }
    assert_eq!(count(store, GRANT_EVENTS)?, 0);
    let faithful = attempt(world, store, 99)?;
    committed(run(world, store, &faithful))?;
    assert_eq!(count(store, GRANT_EVENTS)?, 1);
    Ok(())
}

fn with_payload(
    world: &World,
    store: &mut QualifiedSqliteStoreV1,
    (retry, payload): (u8, Payload),
) -> TestResult<Attempt> {
    Ok(Attempt {
        payload,
        ..attempt(world, store, retry)?
    })
}

#[test]
fn a_duplicate_receipt_answers_only_the_grantee_the_stored_grant_names() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    let first = attempt(&world, &mut store, 1)?;
    let event = committed(run(&world, &mut store, &first))?;
    assert_eq!(duplicate(run(&world, &mut store, &first))?.id, event.id);
    assert_eq!(
        run_for(OTHER, &world, &mut store, &first),
        Err(Refusal::AppendRefused)
    );
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    closed(store)
}

#[test]
fn only_a_payload_of_this_subject_and_grantee_in_the_events_context_commits() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    let forgeries = [
        Payload::Grant(Forged {
            grantee: OTHER,
            ..FAITHFUL
        }),
        Payload::Grant(Forged {
            edit: |context| context.origin_logical_seq = Seq::from_u64(99),
            ..FAITHFUL
        }),
        Payload::Grant(Forged {
            subject: OTHER,
            ..FAITHFUL
        }),
        Payload::Grant(Forged {
            edit: |context| context.origin_timeline_id = TimelineId::new(),
            ..FAITHFUL
        }),
        Payload::Grant(Forged {
            edit: |context| context.event_id = EventId::new(),
            ..FAITHFUL
        }),
        Payload::Grant(Forged {
            epoch: 2,
            ..FAITHFUL
        }),
        Payload::PersonKeyGrant,
        Payload::Garbage,
        Payload::Nothing,
    ];
    let mut changed = Vec::new();
    for (retry, payload) in (1..).zip(forgeries) {
        changed.push(with_payload(&world, &mut store, (retry, payload))?);
    }
    refuses_then_commits(&world, &mut store, &changed)?;
    closed(store)
}

#[test]
fn a_signature_that_is_missing_or_invalid_refuses() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    let mut changed = Vec::new();
    for (retry, signer) in [(1, Signer::Nothing), (2, Signer::Garbage)] {
        changed.push(Attempt {
            signer,
            ..attempt(&world, &mut store, retry)?
        });
    }
    refuses_then_commits(&world, &mut store, &changed)?;
    closed(store)
}

#[test]
fn a_registry_that_differs_from_the_one_read_before_the_reservation_refuses() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    let stale = Attempt {
        authority: OwnerAppendAuthorityV1 {
            registry: KeyRegistryStateV1::new(),
            ..authority(&mut store, &world.owner)?
        },
        ..attempt(&world, &mut store, 1)?
    };
    refuses_then_commits(&world, &mut store, &[stale])?;
    closed(store)
}

#[test]
fn an_encryption_identity_of_another_subject_refuses() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    let mut foreign = authority(&mut store, &world.owner)?;
    foreign.authorization.encryption_identity = encryption_identity_of(OTHER)?;
    foreign.authorization.encryption_material_digest = other_root_digest();
    let changed = Attempt {
        authority: foreign,
        ..attempt(&world, &mut store, 1)?
    };
    refuses_then_commits(&world, &mut store, &[changed])?;
    closed(store)
}

#[test]
fn only_a_first_grant_request_is_accepted() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    let mut changed = Vec::new();
    for (retry, shape) in [
        (1, ("persona.preference_weights", None)),
        (2, ("consent.granted.v1", Some(EventId::new()))),
    ] {
        changed.push(Attempt {
            request: request_of(&world, shape, retry)?,
            ..attempt(&world, &mut store, retry)?
        });
    }
    refuses_then_commits(&world, &mut store, &changed)?;
    closed(store)
}
