//! The consent grant append of an ordinary store: the same gates on
//! `MemoryStore` and `SqliteStore`, and nothing written when one refuses.
#![cfg(feature = "sqlite")]

use std::{sync::Arc, time::Duration};

use ciborium::Value;
use pos_core::{
    CanonicalBytes, ConsentGrantAppendPortV1, ConsentGrantAppendV1, ConsentGrantPolicyV1,
    CoreError, EntityId, ErasureContainmentGateV1, Event, EventDraft, EventStore, Hash,
    KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, ResidentKeyStorePortV1,
    ResidentPersonDestructionV1, SeqRange, Signature, TimelineEventEnvelopeInputV1,
    TimelineEventEnvelopeV1, TimelineId, WallTime,
};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
    ConsentGrantPayloadV1, ConsentPurposeCiphertextV1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::person_record::PersonKeyV1;
use pos_crypto::resident::keys::ResidentKeyV1;
use pos_crypto::signing::generate_keypair;
use pos_crypto::subject_ciphertext::{SubjectCiphertextV1, SubjectCiphertextV2};
use pos_crypto::subject_key::SubjectKeyUseV1;
use pos_store::memory::MemoryStore;
use pos_store::sqlite::{SqliteStore, SqliteStoreOpenOptionsV1};
use rusqlite::Connection;
use tempfile::tempdir;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

trait Store: EventStore + ResidentKeyStorePortV1 + ConsentGrantAppendPortV1 {}

impl<T: EventStore + ResidentKeyStorePortV1 + ConsentGrantAppendPortV1> Store for T {}

const KEY_ID: [u8; 16] = [0x7a; 16];
const PERSON: EntityId = entity(0x66);
const GRANTEE: EntityId = entity(0x44);
const OTHER: EntityId = entity(0x55);

const fn entity(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

/// What the payload callback answers.
#[derive(Clone, Copy)]
enum Payload {
    Faithful,
    OtherSubject,
    OtherEpoch,
    OtherTimeline,
    OtherEvent,
    OtherSequence,
    OwnerPurpose,
    Garbage,
    Refused,
}

/// What the signing callback answers.
#[derive(Clone, Copy)]
enum Signing {
    Signer,
    Garbage,
    Refused,
}

/// A store with a registered signer, one person key and an empty consent
/// Timeline.
struct World<S> {
    store: S,
    timeline: TimelineId,
    signer: KeyIdentityV1,
    material: SigningKeyMaterial,
    person_key: ResidentKeyV1,
}

/// One append's clear request.
#[derive(Clone, Copy)]
struct Request {
    timeline: TimelineId,
    signer: KeyIdentityV1,
    grantor: EntityId,
    epoch: u64,
}

fn signer_identity(epoch: u64) -> KeyIdentityV1 {
    KeyIdentityV1::new("piglor-gateway", KeyRoleV1::TimelineIntegritySigning, epoch)
}

fn world<S: Store>(mut store: S) -> TestResult<World<S>> {
    let (secret, _) = generate_keypair();
    let material = SigningKeyMaterial::new(secret);
    let signer = signer_identity(1);
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(
        signer,
        material.material_digest(),
        Some(material.public_verification_key()),
    ))?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.save_key_registry(&registry)?;
    let person_key = ResidentKeyV1::new(KEY_ID, [9; 32])?;
    let epoch = store.assign_resident_person_key(
        KEY_ID,
        PERSON,
        person_key.material_digest(),
        WallTime::from_micros(0),
    )?;
    assert_eq!(epoch, 1);
    let timeline = store.create_timeline("consent")?.id();
    Ok(World {
        store,
        timeline,
        signer,
        material,
        person_key,
    })
}

fn sealed(
    person_key: &ResidentKeyV1,
    input: &TimelineEventEnvelopeInputV1,
    policy: &ConsentGrantPolicyV1,
    epoch: u64,
) -> TestResult<SubjectCiphertextV2> {
    Ok(SubjectCiphertextV2::encrypt(
        PersonKeyV1 {
            key: person_key,
            person: input.entity_id,
            epoch,
        },
        SubjectKeyUseV1::Bootstrap,
        input,
        &consent_policy_public_header(policy)?,
        "purpose",
        &consent_purpose_plaintext("demo")?,
    )?)
}

/// The same fields in the layout of an owner signing store's purpose.
fn owner_form(person_form: &SubjectCiphertextV2) -> TestResult<ConsentPurposeCiphertextV1> {
    let mut values: Vec<Value> = ciborium::de::from_reader(person_form.as_bytes())?;
    values[0] = Value::Bytes(b"SDC1".to_vec());
    values[1] = Value::Integer(1.into());
    let mut counter = vec![0; 12];
    counter[11] = 1;
    values[14] = Value::Bytes(counter);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&values, &mut bytes)?;
    Ok(ConsentPurposeCiphertextV1::Owner(
        SubjectCiphertextV1::from_bytes(&bytes)?,
    ))
}

fn payload(
    person_key: &ResidentKeyV1,
    input: &TimelineEventEnvelopeInputV1,
    form: Payload,
) -> TestResult<CanonicalBytes> {
    let mut context = input.clone();
    let mut epoch = 1;
    match form {
        Payload::OtherSubject => context.entity_id = OTHER,
        Payload::OtherEpoch => epoch = 2,
        Payload::OtherTimeline => context.origin_timeline_id = TimelineId::new(),
        Payload::OtherEvent => context.event_id = pos_core::EventId::new(),
        Payload::OtherSequence => context.origin_logical_seq = pos_core::Seq::from_u64(99),
        Payload::Garbage => return Ok(CanonicalBytes::from_vec(vec![1, 2, 3])),
        Payload::Refused => return Err("no payload".into()),
        Payload::Faithful | Payload::OwnerPurpose => {}
    }
    let subject = context.entity_id;
    let purpose = consent_purpose_plaintext("demo")?;
    let policy = ConsentGrantPolicyV1 {
        subject_id: subject,
        grantee_id: GRANTEE,
        purpose_digest: consent_purpose_digest(subject, GRANTEE, &purpose),
        modalities: 1,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 0,
        expiry_secs: 0,
        grant_seq: context.origin_logical_seq.as_u64(),
    };
    let ciphertext = sealed(person_key, &context, &policy, epoch)?;
    let purpose = if matches!(form, Payload::OwnerPurpose) {
        owner_form(&ciphertext)?
    } else {
        ConsentPurposeCiphertextV1::Person(ciphertext)
    };
    let grant = ConsentGrantPayloadV1::new(policy, purpose)?;
    Ok(CanonicalBytes::from_vec(grant.as_bytes().to_vec()))
}

const fn faithful<S>(world: &World<S>) -> Request {
    Request {
        timeline: world.timeline,
        signer: world.signer,
        grantor: PERSON,
        epoch: 1,
    }
}

/// Append `request` as a caller that read the registry `expected`.
fn append_against<S: Store>(
    world: &mut World<S>,
    request: Request,
    expected: &KeyRegistryStateV1,
    (form, signing): (Payload, Signing),
) -> Result<Event, CoreError> {
    let grant = ConsentGrantAppendV1 {
        timeline: request.timeline,
        expected_registry: expected,
        signer: request.signer,
        grantor: request.grantor,
        person_key_epoch: request.epoch,
    };
    let person_key = &world.person_key;
    let material = &world.material;
    let mut build = |input: &TimelineEventEnvelopeInputV1| {
        payload(person_key, input, form).map_err(|error| CoreError::Storage(error.to_string()))
    };
    let mut sign = |authorized: &mut KeyRegistryStateV1,
                    envelope: &TimelineEventEnvelopeV1,
                    body: &CanonicalBytes| {
        match signing {
            Signing::Signer => {
                sign_timeline_event_for_registered_role(authorized, material, envelope, body)
                    .map_err(|error| CoreError::Storage(error.to_string()))
            }
            Signing::Garbage => Ok(Signature::from_bytes([0; 64])),
            Signing::Refused => Err(CoreError::Storage("no signature".to_owned())),
        }
    };
    world
        .store
        .append_consent_grant(&grant, &mut build, &mut sign)
}

fn append<S: Store>(
    world: &mut World<S>,
    request: Request,
    answers: (Payload, Signing),
) -> TestResult<Result<Event, CoreError>> {
    let stored = world.store.load_key_registry()?.ok_or("registry")?;
    Ok(append_against(world, request, &stored, answers))
}

const ANSWERS: (Payload, Signing) = (Payload::Faithful, Signing::Signer);

fn head<S: Store>(world: &World<S>) -> TestResult<u64> {
    Ok(world.store.logical_head(world.timeline)?.as_u64())
}

/// Every refusal of a callback or of the request leaves the Timeline empty.
fn refusals<S: Store>(world: &mut World<S>) -> TestResult {
    let request = faithful(world);
    for answers in [
        (Payload::OtherSubject, Signing::Signer),
        (Payload::OtherEpoch, Signing::Signer),
        (Payload::OtherTimeline, Signing::Signer),
        (Payload::OtherEvent, Signing::Signer),
        (Payload::OtherSequence, Signing::Signer),
        (Payload::OwnerPurpose, Signing::Signer),
        (Payload::Garbage, Signing::Signer),
        (Payload::Refused, Signing::Signer),
        (Payload::Faithful, Signing::Garbage),
        (Payload::Faithful, Signing::Refused),
    ] {
        assert!(append(world, request, answers)?.is_err());
    }
    for changed in [
        Request {
            grantor: OTHER,
            ..request
        },
        Request {
            grantor: EntityId::from_ulid(Ulid::nil()),
            ..request
        },
        Request {
            epoch: 2,
            ..request
        },
        Request {
            timeline: TimelineId::new(),
            ..request
        },
        Request {
            signer: signer_identity(7),
            ..request
        },
    ] {
        assert!(append(world, changed, ANSWERS)?.is_err());
    }
    let stale = KeyRegistryStateV1::new();
    assert!(append_against(world, request, &stale, ANSWERS).is_err());
    assert_eq!(head(world)?, 0);
    Ok(())
}

/// Two grants, then the gates that the stored state closes.
fn appends_and_closed_gates<S: Store>(world: &mut World<S>) -> TestResult {
    let request = faithful(world);
    for sequence in [1, 2] {
        let event = append(world, request, ANSWERS)??;
        assert_eq!(event.seq.as_u64(), sequence);
        assert_eq!(event.entity, PERSON);
        assert_eq!(event.event_type.as_str(), "consent.granted.v1");
        assert_eq!(event.signature_identity, Some(world.signer));
        assert!(event.signature.is_some());
    }
    let stored = world.store.read(world.timeline, SeqRange::all())?;
    assert_eq!(stored.len(), 2);

    let branch = world.store.fork(world.timeline, stored[1].seq, "branch")?;
    let on_fork = Request {
        timeline: branch.id(),
        ..request
    };
    assert!(append(world, on_fork, ANSWERS)?.is_err());

    let other = world.store.create_timeline("world")?.id();
    let note = EventDraft::new(
        PERSON,
        Kind::new("world.note.v1"),
        CanonicalBytes::from_vec(b"note".to_vec()),
    );
    world.store.append(other, &[note])?;
    let on_world = Request {
        timeline: other,
        ..request
    };
    assert!(append(world, on_world, ANSWERS)?.is_err());
    assert_eq!(world.store.logical_head(other)?.as_u64(), 1);

    // A signer of an older epoch is registered but no longer signs.
    let (secret, _) = generate_keypair();
    let newer = SigningKeyMaterial::new(secret);
    let mut registry = world.store.load_key_registry()?.ok_or("registry")?;
    registry.register_key(KeyRegistrationV1::new(
        signer_identity(2),
        newer.material_digest(),
        Some(newer.public_verification_key()),
    ))?;
    world.store.save_key_registry(&registry)?;
    assert!(append(world, request, ANSWERS)?.is_err());
    world.material = newer;
    let request = Request {
        signer: signer_identity(2),
        ..request
    };
    append(world, request, ANSWERS)??;

    // A person key that waits to be destroyed encrypts nothing more.
    let entry = Hash::from_bytes([3; 32]);
    world.store.begin_resident_person_key_destruction(
        KEY_ID,
        ResidentPersonDestructionV1::LogEntry(entry),
    )?;
    assert!(append(world, request, ANSWERS)?.is_err());
    assert_eq!(head(world)?, 3);
    Ok(())
}

#[test]
fn every_refusal_leaves_the_timeline_empty() -> TestResult {
    refusals(&mut world(MemoryStore::new())?)?;
    refusals(&mut world(SqliteStore::open_in_memory()?)?)?;
    Ok(())
}

#[test]
fn grants_append_until_a_gate_of_the_stored_state_closes() -> TestResult {
    appends_and_closed_gates(&mut world(MemoryStore::new())?)?;
    appends_and_closed_gates(&mut world(SqliteStore::open_in_memory()?)?)?;
    Ok(())
}

/// The append to a `SQLite` store that stays open while another connection
/// runs `damage` on its file.
fn damaged(damage: &str) -> TestResult<Result<Event, CoreError>> {
    let directory = tempdir()?;
    let path = directory.path().join("grants.db");
    let store = SqliteStore::open(path.to_str().ok_or("non-UTF-8 path")?)?;
    let mut world = world(store)?;
    let request = faithful(&world);
    let registry = world.store.load_key_registry()?.ok_or("registry")?;
    Connection::open(&path)?.execute_batch(damage)?;
    Ok(append_against(&mut world, request, &registry, ANSWERS))
}

/// The append to a `SQLite` store that is closed while `damage` runs on its
/// file, and opened again.
fn reopened(damage: &str) -> TestResult<Result<Event, CoreError>> {
    let directory = tempdir()?;
    let path = directory.path().join("grants.db");
    let file = path.to_str().ok_or("non-UTF-8 path")?;
    let mut world = world(SqliteStore::open(file)?)?;
    let request = faithful(&world);
    drop(world.store);
    Connection::open(&path)?.execute_batch(damage)?;
    world.store = SqliteStore::open(file)?;
    world
        .store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    append(&mut world, request, ANSWERS)
}

fn refusal(appended: Result<Event, CoreError>) -> TestResult<String> {
    appended
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| "the append was not refused".into())
}

#[test]
fn a_store_that_cannot_be_read_or_written_appends_nothing() -> TestResult {
    // Both tables are read before any Timeline, so the missing one refuses.
    let why = refusal(damaged("DROP TABLE key_registry")?)?;
    assert!(why.contains("no such table: key_registry"), "{why}");
    assert_eq!(
        refusal(damaged("DROP TABLE resident_records")?)?,
        "storage error: resident key records are unavailable"
    );
    // The store doesn't open without these tables, and an open one refuses to
    // read a Timeline from a file that another connection changed.
    for damage in ["DROP TABLE timelines", "DROP TABLE events"] {
        assert!(damaged(damage)?.is_err(), "{damage}");
    }
    // Opened again without damage, the store appends.
    reopened("")??;
    // A registry entry whose person key has no row.
    assert_eq!(
        refusal(reopened("DELETE FROM resident_records WHERE kind = 0")?)?,
        "storage error: the consent grant append is refused"
    );
    assert_eq!(
        refusal(reopened(
            "CREATE TRIGGER stop BEFORE INSERT ON events \
             BEGIN SELECT RAISE(ABORT, 'stopped by the trigger'); END",
        )?)?,
        "storage error: stopped by the trigger"
    );
    Ok(())
}

#[test]
fn a_store_whose_writer_lock_is_held_appends_nothing() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("grants.db");
    let options = SqliteStoreOpenOptionsV1 {
        busy_timeout: Duration::from_millis(50),
    };
    let store = SqliteStore::open_with_options(path.to_str().ok_or("non-UTF-8 path")?, options)?;
    let mut world = world(store)?;
    let request = faithful(&world);
    let holder = Connection::open(&path)?;
    holder.execute_batch("BEGIN IMMEDIATE")?;
    assert!(append(&mut world, request, ANSWERS)?.is_err());
    holder.execute_batch("ROLLBACK")?;
    append(&mut world, request, ANSWERS)??;
    Ok(())
}
