#![cfg(any(test, feature = "test-support"))]
//! The owner consent grant append over a qualified owner store: the permit
//! gate, the receipt outcomes, the sequence the grant is committed at, the
//! payload check and the refusals before any reservation.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use pos_core::owner_consent_v2_permit::mint_owner_consent_v2_permit;
use pos_core::{
    ConsentAuthority, ConsentPolicyV2, ErasureContainmentGateV1, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1, KeyIdentityV1, KeyRegistrationV1, KeyRoleV1,
    OwnerIdV1, PreparedSubjectAppendAuthorizationV1, Seq, TimelineEventEnvelopeV1, TimelineId,
};
use pos_crypto::consent_v2::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1,
    SubjectPrfOutputV1, SubjectRootKeyV1,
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

fn encryption_identity() -> TestResult<KeyIdentityV1> {
    Ok(KeyIdentityV1::new(
        OwnerIdV1::new(subject_owner_id(SUBJECT)?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    ))
}

fn signing(owner: &'static str) -> Identity {
    let (key, _) = generate_keypair();
    (
        SigningKeyMaterial::new(key),
        KeyIdentityV1::new(owner, KeyRoleV1::TimelineIntegritySigning, 1),
    )
}

/// An ordinary store holding the registry and one Timeline, closed and installed as an owner store.
fn installed_directory(owner: &Identity) -> TestResult<(tempfile::TempDir, TimelineId)> {
    let directory = private_directory()?;
    let path = directory.path().join(MAIN);
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    let profile = GatewayModeProfileRefV1::try_new("owner-consent-append-test", [7; 32])?;
    store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(
        owner.1,
        owner.0.material_digest(),
        Some(owner.0.public_verification_key()),
    ))?;
    registry.register_key(KeyRegistrationV1::new(
        encryption_identity()?,
        root_digest(),
        None,
    ))?;
    store.save_key_registry(&registry)?;
    let timeline = store.create_timeline("consent")?.id();
    drop(store);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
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
    permit: pos_core::OwnerConsentV2PermitV1,
    writer: Writer,
}

fn world_as(owner_name: &'static str) -> TestResult<World> {
    let owner = signing(owner_name);
    let (directory, timeline) = installed_directory(&owner)?;
    let state = private_directory()?;
    let key_path = state.path().join(APPEND_MAC_KEY_FILE_NAME);
    std::fs::write(&key_path, [7; 32])?;
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    let mut keys = SubjectKeyringV1::new(SUBJECT, owner.1, owner.0.public_verification_key())?;
    keys.unlock(
        subject_wrap(SUBJECT)?,
        &SubjectPrfOutputV1::from_bytes(pattern(0x11)),
    )?;
    let nonces =
        VolatileSubjectNonceLedgerV1::new(SubjectNonceLedgerV1::new([SubjectNonceLedgerRowV1 {
            owner_id: subject_owner_id(SUBJECT)?,
            epoch: 1,
            root_material_digest: *root_digest().as_bytes(),
            store_file_id: SubjectStoreFileIdV1::Linux {
                device: 0,
                inode: 0,
            },
            data_next: 1,
            bootstrap_next: BOOTSTRAP_START,
        }])?);
    Ok(World {
        guards: RefCell::new(Vec::new()),
        directory,
        timeline,
        owner,
        permit: mint_owner_consent_v2_permit()?,
        writer: Writer {
            keys,
            nonces,
            mac_key: SubjectAppendMacKeyV1::load_or_create(state.path())?,
        },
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
    permit: pos_core::OwnerConsentV2PermitV1,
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
        let payload = ConsentGrantedV2::from_bytes(event.payload.as_slice())?;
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
        let plaintext = payload.encrypted_purpose().decrypt(
            &subkey,
            &context_of(event)?,
            &payload.public_header(),
            "purpose",
        )?;
        assert_eq!(*plaintext, purpose);
    }
    assert_eq!(
        ConsentGrantedV2::from_bytes(first.payload.as_slice())?
            .encrypted_purpose()
            .counter(),
        BOOTSTRAP_START
    );
    assert_eq!(
        ConsentGrantedV2::from_bytes(second.payload.as_slice())?
            .encrypted_purpose()
            .counter(),
        BOOTSTRAP_START + 1
    );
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
    bind_owner_consent_permit(&mut unbound, mint_owner_consent_v2_permit()?)?;
    assert_eq!(
        append(&mut world, &mut unbound, &grant(0)),
        Err(Refusal::AppendRefused)
    );
    closed(unbound)?;
    // A store that binds the Gateway permit instead refuses every grant.
    let mut gateway = world.open_unbound()?;
    let consent_permit = ConsentAuthority::new().append_permit();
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
        bind_owner_consent_permit(&mut bound, mint_owner_consent_v2_permit()?).err(),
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
    let mut port = FixedCounter(7);
    let first = append_with(parts_with(&mut world, &mut port), &mut store, &grant(0));
    committed(first)?;
    let again = append_with(parts_with(&mut world, &mut port), &mut store, &grant(1));
    assert_eq!(again, Err(Refusal::NonceReservationRefused));
    port.0 = 8;
    let next = append_with(parts_with(&mut world, &mut port), &mut store, &grant(1));
    committed(next)?;
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 2);
    closed(store)
}

/// How a callback's payload differs from the grant the request names.
#[derive(Clone, Copy)]
enum Forgery {
    Faithful,
    OtherGrantee,
    OtherSequence,
    OtherSubject,
    NotAGrant,
    Nothing,
}

fn forged(
    input: &TimelineEventEnvelopeInputV1,
    forgery: Forgery,
) -> TestResult<Option<CanonicalBytes>> {
    let (mut context, mut subject, mut grantee) = (input.clone(), SUBJECT, GRANTEE);
    match forgery {
        Forgery::Faithful => {}
        Forgery::OtherGrantee => grantee = OTHER,
        Forgery::OtherSequence => context.origin_logical_seq = Seq::from_u64(99),
        Forgery::OtherSubject => {
            subject = OTHER;
            context.entity_id = OTHER;
        }
        Forgery::NotAGrant => return Ok(Some(CanonicalBytes::from_vec(vec![1, 2, 3]))),
        Forgery::Nothing => return Ok(None),
    }
    let purpose = consent_purpose_plaintext("demo")?;
    let policy = ConsentPolicyV2 {
        subject_id: subject,
        grantee_id: grantee,
        purpose_digest: consent_purpose_digest(subject, grantee, &purpose),
        modalities: 3,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: true,
        retention_days: 30,
        expiry_secs: 3600,
        grant_seq: context.origin_logical_seq.as_u64(),
    };
    let subkey = subject_wrap(subject)?.derive_subkey(
        &SubjectRootKeyV1::from_bytes(pattern(0x10)),
        SubjectKeyUseV1::Bootstrap,
    )?;
    let ciphertext = SubjectCiphertextV1::encrypt(
        &subkey,
        1,
        &context,
        &consent_policy_public_header(&policy)?,
        "purpose",
        &purpose,
    )?;
    let grant = ConsentGrantedV2::new(policy, ciphertext)?;
    Ok(Some(CanonicalBytes::from_vec(grant.as_bytes().to_vec())))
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

/// Run the transaction with a callback that prepares a `forgery` and the real signer.
fn append_forged(
    world: &World,
    store: &mut QualifiedSqliteStoreV1,
    (forgery, retry): (Forgery, u8),
) -> Outcome {
    let request = OwnerSubjectAppendRequestV1::bind(
        (world.timeline, SUBJECT),
        "consent.granted.v1",
        None,
        SubjectDataOperationIdV1 {
            operation_key: operation_key(SUBJECT, &[retry; 32]),
            request_mac: [retry; 32],
        },
    )
    .map_err(|_| Refusal::InvalidSubject)?;
    let authority = authority(store, &world.owner).map_err(|_| Refusal::RegistryUnavailable)?;
    let mut prepare_payload =
        |input: &TimelineEventEnvelopeInputV1| forged(input, forgery).ok().flatten();
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    payload: &CanonicalBytes|
     -> Option<pos_core::Signature> {
        sign_timeline_event_for_registered_role(authorized, &world.owner.0, envelope, payload).ok()
    };
    append_owner_consent_data(
        store,
        &request,
        &OwnerConsentGateV1 {
            grantee: GRANTEE,
            permit: world.permit,
        },
        &authority,
        OwnerAppendCallbacksV1 {
            prepare_payload: &mut prepare_payload,
            sign: &mut sign,
        },
    )
}

#[test]
fn only_a_payload_of_this_subject_and_grantee_at_the_events_sequence_commits() -> TestResult {
    let world = world()?;
    let mut store = world.open()?;
    for (retry, forgery) in [
        (1, Forgery::OtherGrantee),
        (2, Forgery::OtherSequence),
        (3, Forgery::OtherSubject),
        (4, Forgery::NotAGrant),
        (5, Forgery::Nothing),
    ] {
        assert_eq!(
            append_forged(&world, &mut store, (forgery, retry)),
            Err(Refusal::AppendRefused),
            "forgery {retry}"
        );
    }
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 0);
    committed(append_forged(&world, &mut store, (Forgery::Faithful, 6)))?;
    assert_eq!(count(&mut store, GRANT_EVENTS)?, 1);
    closed(store)
}
