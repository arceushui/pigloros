#![cfg(feature = "sqlite")]

use pos_core::{
    CoreError, EntityId, ErasureContainmentGateV1, Event, EventDraft, EventId, EventStore, Hash,
    KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Seq,
    TimelineId,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore};
use rusqlite::params;
use std::{cell::Cell, sync::Arc};

#[cfg_attr(coverage_nightly, coverage(off))]
fn replace_first_integer(value: &mut ciborium::value::Value) -> bool {
    match value {
        ciborium::value::Value::Integer(integer) => {
            if u64::try_from(*integer).ok() == Some(1) {
                *integer = 0.into();
                true
            } else {
                false
            }
        }
        ciborium::value::Value::Array(values) => values.iter_mut().any(replace_first_integer),
        ciborium::value::Value::Map(entries) => entries
            .iter_mut()
            .any(|(key, value)| replace_first_integer(key) || replace_first_integer(value)),
        ciborium::value::Value::Tag(_, value) => replace_first_integer(value),
        _ => false,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn replace_first_bytes(value: &mut ciborium::value::Value, from: &[u8; 32], to: [u8; 32]) -> bool {
    match value {
        ciborium::value::Value::Bytes(bytes) if bytes.as_slice() == from => {
            *value = ciborium::value::Value::Bytes(to.to_vec());
            true
        }
        ciborium::value::Value::Array(values) => values
            .iter_mut()
            .any(|value| replace_first_bytes(value, from, to)),
        ciborium::value::Value::Map(entries) => entries.iter_mut().any(|(key, value)| {
            replace_first_bytes(key, from, to) || replace_first_bytes(value, from, to)
        }),
        ciborium::value::Value::Tag(_, value) => replace_first_bytes(value, from, to),
        _ => false,
    }
}

fn registry() -> Result<(KeyRegistryStateV1, KeyIdentityV1, Hash), Box<dyn std::error::Error>> {
    let identity = KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let material_digest = Hash::from_bytes([3; 32]);
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(
        identity,
        material_digest,
        Some(pos_core::PublicKey::from_bytes([4; 32])),
    ))?;
    Ok((registry, identity, material_digest))
}

fn destroy_store<S: EventStore>(
    store: &mut S,
    request: KeyDestructionRequestV1,
) -> Result<(pos_core::KeyDestructionOutcomeV1, KeyRegistryStateV1), CoreError> {
    store.begin_key_registry_destruction(request)?;
    store.complete_key_registry_destruction(request, pos_core::deletion_receipt(&request))
}

fn bind_test_erasure_gate<S: EventStore + ?Sized>(store: &mut S) -> Result<(), CoreError> {
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
}

fn seed_event(store: &mut SqliteStore, timeline: TimelineId) -> Result<Event, CoreError> {
    store
        .append(
            timeline,
            &[EventDraft::new(
                EntityId::new(),
                pos_core::Kind::new("registry.seed"),
                pos_core::CanonicalBytes::from_static(b"seed"),
            )],
        )?
        .into_iter()
        .next()
        .ok_or_else(|| CoreError::Storage("seed append returned no event".to_owned()))
}

#[test]
fn memory_key_registry_public_contract_covers_transaction_boundaries(
) -> Result<(), Box<dyn std::error::Error>> {
    let (registry, identity, material_digest) = registry()?;
    let mut store = MemoryStore::new();
    bind_test_erasure_gate(&mut store)?;
    let request =
        KeyDestructionRequestV1::new(identity, material_digest, Hash::from_bytes([2; 32]));
    let mut rejecting_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        Err::<Event, _>(CoreError::Storage("callback rejected event".to_owned()))
    };
    assert!(store
        .append_signed_authorized(TimelineId::new(), &registry, &mut rejecting_callback)
        .is_err_and(|error| error.to_string().contains("key registry is unavailable")));
    assert!(store
        .begin_key_registry_destruction(request)
        .is_err_and(|error| error.to_string().contains("key registry is unavailable")));
    assert!(store
        .complete_key_registry_destruction(request, pos_core::deletion_receipt(&request))
        .is_err_and(|error| error.to_string().contains("key registry is unavailable")));

    store.save_key_registry(&registry)?;
    let timeline = store.create_timeline("memory-registry-contract")?;
    let mut seed = store
        .append(
            timeline.id(),
            &[EventDraft::new(
                EntityId::new(),
                pos_core::Kind::new("registry.seed"),
                pos_core::CanonicalBytes::from_static(b"seed"),
            )],
        )?
        .into_iter()
        .next()
        .ok_or_else(|| CoreError::Storage("seed append returned no event".to_owned()))?;
    assert!(store
        .append_signed_authorized(
            timeline.id(),
            &KeyRegistryStateV1::new(),
            &mut rejecting_callback,
        )
        .is_err_and(|error| error
            .to_string()
            .contains("key registry changed during signing")));
    assert!(store
        .append_signed_authorized(TimelineId::new(), &registry, &mut rejecting_callback)
        .is_err_and(|error| error.to_string().contains("timeline not found")));
    assert!(store
        .append_signed_authorized(timeline.id(), &registry, &mut rejecting_callback)
        .is_err_and(|error| error.to_string().contains("callback rejected event")));
    seed.id = EventId::new();
    seed.origin = None;
    let mut success = move |_registry: &KeyRegistryStateV1, seq: Seq| {
        seed.seq = seq;
        Ok::<Event, CoreError>(seed.clone())
    };
    store.append_signed_authorized(timeline.id(), &registry, &mut success)?;
    assert!(store
        .append_signed_authorized(timeline.id(), &registry, &mut success)
        .is_err());

    let invalid_request = KeyDestructionRequestV1::new(
        identity,
        Hash::from_bytes([9; 32]),
        Hash::from_bytes([2; 32]),
    );
    assert!(store
        .begin_key_registry_destruction(invalid_request)
        .is_err_and(|error| error.to_string().contains("key destruction:")));
    let (_, pending) = store.begin_key_registry_destruction(request)?;
    assert_ne!(pending, registry);
    assert!(store
        .complete_key_registry_destruction(request, Hash::from_bytes([9; 32]))
        .is_err_and(|error| error.to_string().contains("key destruction:")));
    let (_, destroyed) =
        store.complete_key_registry_destruction(request, pos_core::deletion_receipt(&request))?;
    assert!(destroyed.tombstone(identity).is_some());
    assert_eq!(store.load_key_registry()?, Some(destroyed));
    Ok(())
}

#[test]
fn generic_timeline_clone_clears_source_signature_identity(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut source = MemoryStore::new();
    bind_test_erasure_gate(&mut source)?;
    let timeline = source.create_timeline("signed-source")?;
    let mut event = source
        .append(
            timeline.id(),
            &[EventDraft::new(
                EntityId::new(),
                pos_core::Kind::new("clone.test"),
                pos_core::CanonicalBytes::from_static(b"payload"),
            )],
        )?
        .into_iter()
        .next()
        .ok_or_else(|| CoreError::Storage("source event missing".to_owned()))?;
    event.signature = Some(pos_core::Signature::from_bytes([7; 64]));
    event.signature_identity = Some(KeyIdentityV1::new(
        "clone-owner",
        KeyRoleV1::TimelineIntegritySigning,
        1,
    ));
    let export = pos_core::store::TimelineExport {
        timeline: timeline.clone(),
        events: vec![event.clone()],
        parent_fork_hash: None,
    };
    let mut destination = MemoryStore::new();
    bind_test_erasure_gate(&mut destination)?;
    let clone = pos_core::store::import_timeline(&mut destination, export)?;
    assert_ne!(clone.id(), timeline.id());
    let cloned_events = destination.read(clone.id(), pos_core::SeqRange::all())?;
    let cloned = cloned_events
        .first()
        .ok_or_else(|| CoreError::Storage("cloned event missing".to_owned()))?;
    assert_ne!(cloned.id, event.id);
    assert_eq!(cloned.payload, event.payload);
    assert!(cloned.signature.is_none());
    assert!(cloned.signature_identity.is_none());
    Ok(())
}

struct RotatedImportFixture {
    registry: KeyRegistryStateV1,
    export: pos_core::store::TimelineExport,
    first_identity: KeyIdentityV1,
    first_key: pos_core::PublicKey,
    second_identity: KeyIdentityV1,
    second_key: pos_core::PublicKey,
}

impl RotatedImportFixture {
    const fn anchors(&self) -> [(KeyIdentityV1, pos_core::PublicKey); 2] {
        [
            (self.first_identity, self.first_key),
            (self.second_identity, self.second_key),
        ]
    }
}

fn rotated_import_fixture() -> Result<RotatedImportFixture, Box<dyn std::error::Error>> {
    let (_, first_verifier) = pos_crypto::signing::generate_keypair();
    let (_, second_verifier) = pos_crypto::signing::generate_keypair();
    let first_key = pos_crypto::signing::public_key_from_verifying_key(&first_verifier);
    let second_key = pos_crypto::signing::public_key_from_verifying_key(&second_verifier);
    let first = KeyIdentityV1::new("rotated-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let second = KeyIdentityV1::new("rotated-owner", KeyRoleV1::TimelineIntegritySigning, 2);
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(
        first,
        Hash::from_bytes([41; 32]),
        Some(first_key),
    ))?;
    registry.register_key(KeyRegistrationV1::new(
        second,
        Hash::from_bytes([42; 32]),
        Some(second_key),
    ))?;
    let destruction = KeyDestructionRequestV1::new(
        first,
        Hash::from_bytes([41; 32]),
        Hash::from_bytes([43; 32]),
    );
    registry.begin_key_destruction(destruction)?;
    registry.complete_key_destruction(destruction, pos_core::deletion_receipt(&destruction))?;

    let mut source = MemoryStore::new();
    bind_test_erasure_gate(&mut source)?;
    let timeline = source.create_timeline("rotated-import")?;
    let drafts = [
        EventDraft::new(
            EntityId::new(),
            pos_core::Kind::new("rotation.first"),
            pos_core::CanonicalBytes::from_static(b"first"),
        ),
        EventDraft::new(
            EntityId::new(),
            pos_core::Kind::new("rotation.second"),
            pos_core::CanonicalBytes::from_static(b"second"),
        ),
    ];
    let mut events = source.append(timeline.id(), &drafts)?;
    for (event, (identity, signature)) in events.iter_mut().zip([
        (first, pos_core::Signature::from_bytes([51; 64])),
        (second, pos_core::Signature::from_bytes([52; 64])),
    ]) {
        event.signature_identity = Some(identity);
        event.signature = Some(signature);
    }
    let timeline = source
        .get_timeline(timeline.id())?
        .ok_or_else(|| CoreError::Storage("source timeline missing".to_owned()))?;
    Ok(RotatedImportFixture {
        registry,
        export: pos_core::store::TimelineExport {
            timeline,
            events,
            parent_fork_hash: None,
        },
        first_identity: first,
        first_key,
        second_identity: second,
        second_key,
    })
}

#[test]
fn import_anchor_resolution_covers_rotated_identity_and_tombstone(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = rotated_import_fixture()?;
    let anchors = fixture.anchors();
    let mut destination = MemoryStore::new();
    bind_test_erasure_gate(&mut destination)?;
    destination.save_key_registry(&fixture.registry)?;
    let public_keys =
        pos_store::resolve_timeline_import_public_keys_v1(&destination, &fixture.export, &anchors)?;
    assert_eq!(public_keys, vec![fixture.first_key, fixture.second_key]);
    assert!(destination.list_timelines()?.is_empty());
    assert!(fixture.registry.tombstone(fixture.first_identity).is_some());
    Ok(())
}

#[test]
fn import_anchor_resolution_rejects_missing_duplicate_and_mismatched_anchors(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = rotated_import_fixture()?;
    let anchors = fixture.anchors();
    let first_anchor = (fixture.first_identity, fixture.first_key);
    let second_anchor = (fixture.second_identity, fixture.second_key);
    let wrong_owner = KeyIdentityV1::new("other-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let rejected = [
        vec![second_anchor],
        vec![first_anchor, first_anchor, second_anchor],
        vec![(wrong_owner, fixture.first_key), second_anchor],
        vec![(fixture.first_identity, fixture.second_key), second_anchor],
    ];
    for trust_set in rejected {
        let mut destination = MemoryStore::new();
        bind_test_erasure_gate(&mut destination)?;
        destination.save_key_registry(&fixture.registry)?;
        assert!(pos_store::resolve_timeline_import_public_keys_v1(
            &destination,
            &fixture.export,
            &trust_set,
        )
        .is_err_and(|error| error.to_string() == "signature verification failed"));
        assert!(destination.list_timelines()?.is_empty());
    }

    let mut missing_registration = MemoryStore::new();
    bind_test_erasure_gate(&mut missing_registration)?;
    missing_registration.save_key_registry(&KeyRegistryStateV1::new())?;
    assert!(pos_store::resolve_timeline_import_public_keys_v1(
        &missing_registration,
        &fixture.export,
        &anchors,
    )
    .is_err_and(|error| error.to_string() == "signature verification failed"));
    assert!(missing_registration.list_timelines()?.is_empty());
    Ok(())
}

#[test]
fn sqlite_key_registry_public_contract_covers_persistence_and_authorization(
) -> Result<(), Box<dyn std::error::Error>> {
    let (registry, identity, material_digest) = registry()?;
    let mut store = SqliteStore::open_in_memory()?;
    bind_test_erasure_gate(&mut store)?;
    assert!(store.load_key_registry()?.is_none());
    store.save_key_registry(&registry)?;
    assert_eq!(store.load_key_registry()?, Some(registry.clone()));

    let timeline = store.create_timeline("registry-contract")?;
    let mut event = seed_event(&mut store, timeline.id())?;
    event.id = EventId::new();
    event.origin = None;
    let mut callback = move |_registry: &KeyRegistryStateV1, seq: Seq| {
        event.seq = seq;
        Ok::<Event, CoreError>(event.clone())
    };
    store.append_signed_authorized(timeline.id(), &registry, &mut callback)?;
    assert_eq!(
        store.read(timeline.id(), pos_core::SeqRange::all())?.len(),
        2
    );

    let mismatch_callback_called = Cell::new(false);
    let mut mismatch_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        mismatch_callback_called.set(true);
        Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
    };
    assert!(matches!(
        store.append_signed_authorized(
            timeline.id(),
            &KeyRegistryStateV1::new(),
            &mut mismatch_callback,
        ),
        Err(CoreError::Storage(message)) if message.contains("changed during signing")
    ));
    assert!(!mismatch_callback_called.get());

    let mut missing_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
    };
    assert!(matches!(
        store.append_signed_authorized(TimelineId::new(), &registry, &mut missing_callback,),
        Err(CoreError::TimelineNotFound(_))
    ));

    let mut callback_failure = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        Err::<Event, _>(CoreError::Storage("callback failed".to_owned()))
    };
    assert!(matches!(
        store.append_signed_authorized(timeline.id(), &registry, &mut callback_failure),
        Err(CoreError::Storage(_))
    ));

    let invalid_request = KeyDestructionRequestV1::new(
        identity,
        Hash::from_bytes([9; 32]),
        Hash::from_bytes([2; 32]),
    );
    assert!(matches!(
        store.begin_key_registry_destruction(invalid_request),
        Err(CoreError::Storage(_))
    ));

    let valid_request =
        KeyDestructionRequestV1::new(identity, material_digest, Hash::from_bytes([2; 32]));
    let (_, destroyed) = destroy_store(&mut store, valid_request)?;
    assert!(destroyed.key_record(identity).is_some());
    let (already_destroyed, same_state) = destroy_store(&mut store, valid_request)?;
    assert!(matches!(
        already_destroyed,
        pos_core::KeyDestructionOutcomeV1::AlreadyDestroyed(_)
    ));
    assert_eq!(same_state, destroyed);

    let mut restored = KeyRegistryStateV1::new();
    restored.register_key(KeyRegistrationV1::new(
        identity,
        material_digest,
        Some(pos_core::PublicKey::from_bytes([4; 32])),
    ))?;
    assert!(matches!(
        store.save_key_registry(&restored),
        Err(CoreError::Serialization(_))
    ));

    let mut encoded = Vec::new();
    ciborium::into_writer(&destroyed, &mut encoded)?;
    let mut value: ciborium::value::Value = ciborium::from_reader(encoded.as_slice())?;
    assert!(replace_first_bytes(&mut value, &[3; 32], [9; 32]));
    let mut changed_encoded = Vec::new();
    ciborium::into_writer(&value, &mut changed_encoded)?;
    let changed_tombstone: KeyRegistryStateV1 = ciborium::from_reader(changed_encoded.as_slice())?;
    assert!(matches!(
        store.save_key_registry(&changed_tombstone),
        Err(CoreError::Serialization(_))
    ));
    assert!(matches!(
        store.save_key_registry(&KeyRegistryStateV1::new()),
        Err(CoreError::Serialization(_))
    ));
    assert_eq!(store.load_key_registry()?, Some(destroyed));
    Ok(())
}

#[test]
fn sqlite_key_registry_initialization_public_contract_covers_reuse_and_creation(
) -> Result<(), Box<dyn std::error::Error>> {
    let empty = KeyRegistryStateV1::new();
    let mut store = SqliteStore::open_in_memory()?;
    bind_test_erasure_gate(&mut store)?;
    let created = store.initialize_timeline_with_key_registry("ledger", &empty)?;
    assert_eq!(created.meta.name.as_deref(), Some("ledger"));
    assert_eq!(store.load_key_registry()?, Some(empty.clone()));

    let reused = store.initialize_timeline_with_key_registry("ledger", &empty)?;
    assert_eq!(reused.id(), created.id());

    let (registry, _, _) = registry()?;
    let mut persisted = SqliteStore::open_in_memory()?;
    bind_test_erasure_gate(&mut persisted)?;
    persisted.save_key_registry(&registry)?;
    let created_with_registry =
        persisted.initialize_timeline_with_key_registry("ledger", &registry)?;
    assert_eq!(created_with_registry.meta.name.as_deref(), Some("ledger"));

    let mut mismatch = SqliteStore::open_in_memory()?;
    bind_test_erasure_gate(&mut mismatch)?;
    mismatch.save_key_registry(&registry)?;
    let mismatch_error = mismatch
        .initialize_timeline_with_key_registry("ledger", &empty)
        .err()
        .ok_or("registry mismatch was accepted")?;
    assert!(mismatch_error
        .to_string()
        .contains("changed during ledger initialization"));
    assert!(mismatch.list_timelines()?.is_empty());
    Ok(())
}

#[test]
fn sqlite_key_registry_signing_and_destruction_are_ordered_across_handles(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let (registry, identity, material_digest) = registry()?;
    let mut setup = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut setup)?;
    setup.save_key_registry(&registry)?;
    let timeline = setup.create_timeline("registry-ordering")?;
    let timeline_id = timeline.id();
    let mut event = seed_event(&mut setup, timeline_id)?;
    event.id = EventId::new();
    event.origin = None;
    drop(setup);

    let mut signing_store = SqliteStore::open(path)?;
    let mut destruction_store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut signing_store)?;
    bind_test_erasure_gate(&mut destruction_store)?;
    let destruction_request =
        KeyDestructionRequestV1::new(identity, material_digest, Hash::from_bytes([7; 32]));
    let (callback_entered_tx, callback_entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (destruction_done_tx, destruction_done_rx) = std::sync::mpsc::channel();
    let live_registry = registry.clone();

    let (sign_result, destroy_result, destruction_waited) = std::thread::scope(|scope| {
        let sign_handle = scope.spawn(move || {
            let mut callback_event = event;
            let mut callback = move |_registry: &KeyRegistryStateV1, seq: Seq| {
                callback_entered_tx
                    .send(())
                    .map_err(|_| CoreError::Storage("signing callback signal failed".to_owned()))?;
                release_rx.recv().map_err(|_| {
                    CoreError::Storage("signing callback release failed".to_owned())
                })?;
                callback_event.seq = seq;
                Ok::<Event, CoreError>(callback_event.clone())
            };
            signing_store.append_signed_authorized(timeline_id, &live_registry, &mut callback)
        });
        if let Err(error) = callback_entered_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            let release_failed = release_tx.send(()).is_err();
            return Err(format!(
                "signing callback was not entered: {error}; release failed: {release_failed}"
            )
            .into());
        }

        let destroy_handle = scope.spawn(move || {
            let result = destroy_store(&mut destruction_store, destruction_request);
            destruction_done_tx.send(()).map_err(|_| {
                CoreError::Storage("destruction completion signal failed".to_owned())
            })?;
            result
        });
        let destruction_waited = matches!(
            destruction_done_rx.recv_timeout(std::time::Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        release_tx.send(())?;
        let sign_result = sign_handle
            .join()
            .map_err(|_| std::io::Error::other("signing thread panicked"))?;
        let destroy_result = destroy_handle
            .join()
            .map_err(|_| std::io::Error::other("destruction thread panicked"))?;
        Ok::<_, Box<dyn std::error::Error>>((sign_result, destroy_result, destruction_waited))
    })?;

    assert!(destruction_waited);
    assert!(sign_result.is_ok());
    assert!(matches!(
        destroy_result,
        Err(CoreError::ErasureContainmentUnavailable)
    ));

    let mut resumed_destruction_store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut resumed_destruction_store)?;
    destroy_store(&mut resumed_destruction_store, destruction_request)?;

    let mut late_signing_store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut late_signing_store)?;
    let mut callback_called = false;
    let mut late_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        callback_called = true;
        Err::<Event, _>(CoreError::Storage(
            "destroyed signing key callback must not run".to_owned(),
        ))
    };
    assert!(late_signing_store
        .append_signed_authorized(timeline_id, &registry, &mut late_callback)
        .is_err());
    assert!(!callback_called);
    assert_eq!(
        late_signing_store
            .read(timeline_id, pos_core::SeqRange::all())?
            .len(),
        2
    );
    assert!(late_signing_store
        .load_key_registry()?
        .and_then(|value| value.tombstone(identity))
        .is_some());
    Ok(())
}

#[test]
fn sqlite_key_registry_load_rejects_malformed_persisted_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let (registry, _, _) = registry()?;
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    store.save_key_registry(&registry)?;
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE key_registry SET state_cbor = X'01' WHERE singleton = 1",
        [],
    )?;
    drop(connection);

    let store = SqliteStore::open(path)?;
    assert!(matches!(
        store.load_key_registry(),
        Err(CoreError::Serialization(_))
    ));
    Ok(())
}

#[test]
fn sqlite_key_registry_initialization_rejects_malformed_persisted_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let (registry, _, _) = registry()?;
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    store.save_key_registry(&registry)?;
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE key_registry SET state_cbor = X'01' WHERE singleton = 1",
        [],
    )?;
    drop(connection);

    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    assert!(matches!(
        store.initialize_timeline_with_key_registry("ledger", &registry),
        Err(CoreError::Serialization(_))
    ));
    Ok(())
}

#[test]
fn sqlite_key_registry_mutations_reject_read_only_transactions(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let mut store = SqliteStore::open(path)?;
    let registry = KeyRegistryStateV1::new();
    store.initialize_timeline_with_key_registry("ledger", &registry)?;
    drop(store);

    let mut read_only = SqliteStore::open_read_only(path)?;
    bind_test_erasure_gate(&mut read_only)?;
    assert!(matches!(
        read_only.save_key_registry(&registry),
        Err(CoreError::Storage(_))
    ));
    assert!(matches!(
        read_only.initialize_timeline_with_key_registry("another", &registry),
        Err(CoreError::Storage(_))
    ));
    Ok(())
}

#[test]
fn sqlite_key_registry_all_mutating_boundaries_reject_read_only_transactions(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let (registry, identity, material_digest) = registry()?;
    let mut setup = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut setup)?;
    let timeline = setup.initialize_timeline_with_key_registry("ledger", &registry)?;
    drop(setup);

    let mut read_only = SqliteStore::open_read_only(path)?;
    bind_test_erasure_gate(&mut read_only)?;
    assert!(matches!(
        read_only.initialize_timeline_with_key_registry("another", &registry),
        Err(CoreError::Storage(_))
    ));
    let mut callback = |_: &KeyRegistryStateV1, _: Seq| {
        Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
    };
    assert!(matches!(
        read_only.append_signed_authorized(timeline.id(), &registry, &mut callback),
        Err(CoreError::Storage(_))
    ));
    let request =
        KeyDestructionRequestV1::new(identity, material_digest, Hash::from_bytes([8; 32]));
    assert!(matches!(
        read_only.begin_key_registry_destruction(request),
        Err(CoreError::Storage(_))
    ));
    assert!(matches!(
        read_only.complete_key_registry_destruction(request, pos_core::deletion_receipt(&request)),
        Err(CoreError::Storage(_))
    ));
    Ok(())
}

#[test]
fn sqlite_read_only_open_rejects_missing_signature_or_origin_columns(
) -> Result<(), Box<dyn std::error::Error>> {
    for schema in [
        "CREATE TABLE events (id INTEGER PRIMARY KEY);",
        "CREATE TABLE events (id INTEGER PRIMARY KEY, signature_role INTEGER);",
        "CREATE TABLE events (id INTEGER PRIMARY KEY, signature_owner_id TEXT, signature_role INTEGER, signature_epoch INTEGER);",
        "CREATE TABLE events (id INTEGER PRIMARY KEY, signature_owner_id TEXT, signature_role INTEGER, signature_epoch INTEGER, origin_timeline_id TEXT);",
    ] {
        let database = tempfile::NamedTempFile::new()?;
        let path = database
            .path()
            .to_str()
            .ok_or("temporary database path is not UTF-8")?;
        let connection = rusqlite::Connection::open(path)?;
        connection.execute_batch(schema)?;
        connection.execute_batch("PRAGMA user_version = 1")?;
        drop(connection);
        assert!(matches!(
            SqliteStore::open_read_only(path),
            Err(CoreError::Storage(_))
        ));
    }
    Ok(())
}

#[test]
fn sqlite_key_registry_rejects_a_decodable_invalid_snapshot(
) -> Result<(), Box<dyn std::error::Error>> {
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let (registry, _, _) = registry()?;
    let mut encoded = Vec::new();
    ciborium::into_writer(&registry, &mut encoded)?;
    let mut value: ciborium::value::Value = ciborium::from_reader(encoded.as_slice())?;
    assert!(replace_first_integer(&mut value));
    let mut invalid_encoded = Vec::new();
    ciborium::into_writer(&value, &mut invalid_encoded)?;
    let invalid: KeyRegistryStateV1 = ciborium::from_reader(invalid_encoded.as_slice())?;
    assert!(invalid.validate().is_err());

    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    store.save_key_registry(&registry)?;
    assert!(matches!(
        store.save_key_registry(&invalid),
        Err(CoreError::Serialization(_))
    ));
    drop(store);

    let connection = rusqlite::Connection::open(path)?;
    let updated = connection.execute(
        "UPDATE key_registry SET state_cbor = ?1 WHERE singleton = 1",
        params![invalid_encoded],
    )?;
    assert_eq!(updated, 1);
    drop(connection);

    let store = SqliteStore::open(path)?;
    assert!(matches!(
        store.load_key_registry(),
        Err(CoreError::Serialization(_))
    ));
    Ok(())
}

#[test]
fn sqlite_public_read_rejects_invalid_signature_identity() -> Result<(), Box<dyn std::error::Error>>
{
    let database = tempfile::NamedTempFile::new()?;
    let path = database
        .path()
        .to_str()
        .ok_or("temporary database path is not UTF-8")?;
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    let timeline = store.create_timeline("invalid-signature-identity")?;
    seed_event(&mut store, timeline.id())?;
    drop(store);

    for (role, epoch) in [(-1_i64, 1_i64), (99, 1), (1, -1)] {
        let connection = rusqlite::Connection::open(path)?;
        connection.execute(
            "UPDATE events SET signature_role = ?1, signature_epoch = ?2
             WHERE timeline_id = ?3",
            params![role, epoch, timeline.id().to_string()],
        )?;
        drop(connection);

        let mut store = SqliteStore::open(path)?;
        bind_test_erasure_gate(&mut store)?;
        assert!(matches!(
            store.read(timeline.id(), pos_core::SeqRange::all()),
            Err(CoreError::Serialization(_))
        ));
    }

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE events SET signature_role = NULL, signature_epoch = 1
         WHERE timeline_id = ?1",
        params![timeline.id().to_string()],
    )?;
    drop(connection);
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::Serialization(_))
    ));

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE events SET signature_role = X'0102', signature_epoch = 1
         WHERE timeline_id = ?1",
        params![timeline.id().to_string()],
    )?;
    drop(connection);
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::Storage(_))
    ));

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE events SET signature_role = 1, signature_epoch = X'0102'
         WHERE timeline_id = ?1",
        params![timeline.id().to_string()],
    )?;
    drop(connection);
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::Storage(_))
    ));

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE events SET signature_owner_id = X'0102', signature_role = 1,
         signature_epoch = 1 WHERE timeline_id = ?1",
        params![timeline.id().to_string()],
    )?;
    drop(connection);
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::Storage(_))
    ));

    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE events SET signature_owner_id = '', signature_role = 1,
         signature_epoch = 1 WHERE timeline_id = ?1",
        params![timeline.id().to_string()],
    )?;
    drop(connection);
    let mut store = SqliteStore::open(path)?;
    bind_test_erasure_gate(&mut store)?;
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::Serialization(_))
    ));
    Ok(())
}

#[test]
fn sqlite_key_registry_requires_a_persisted_snapshot_for_authorization(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut store = SqliteStore::open_in_memory()?;
    bind_test_erasure_gate(&mut store)?;
    let timeline = store.create_timeline("missing-registry")?;
    let mut callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
    };

    assert!(matches!(
        store.append_signed_authorized(timeline.id(), &KeyRegistryStateV1::new(), &mut callback),
        Err(CoreError::Storage(message)) if message.contains("durable key registry")
    ));
    assert!(matches!(
        store.begin_key_registry_destruction(KeyDestructionRequestV1::new(
            KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1),
            Hash::from_bytes([1; 32]),
            Hash::from_bytes([2; 32]),
        )),
        Err(CoreError::Storage(message)) if message.contains("durable key registry")
    ));
    let request = KeyDestructionRequestV1::new(
        KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1),
        Hash::from_bytes([1; 32]),
        Hash::from_bytes([2; 32]),
    );
    assert!(matches!(
        store.complete_key_registry_destruction(request, pos_core::deletion_receipt(&request)),
        Err(CoreError::Storage(message)) if message.contains("durable key registry")
    ));
    Ok(())
}

#[test]
fn memory_key_registry_public_contract_covers_persistence_and_authorization(
) -> Result<(), Box<dyn std::error::Error>> {
    let (registry, identity, material_digest) = registry()?;
    let mut store = MemoryStore::new();
    bind_test_erasure_gate(&mut store)?;
    assert_eq!(store.load_key_registry()?, None);
    store.save_key_registry(&registry)?;
    assert_eq!(store.load_key_registry()?, Some(registry.clone()));

    let timeline = store.create_timeline("memory-registry")?;
    let mut event = store
        .append(
            timeline.id(),
            &[EventDraft::new(
                EntityId::new(),
                pos_core::Kind::new("registry.memory-seed"),
                pos_core::CanonicalBytes::from_static(b"seed"),
            )],
        )?
        .into_iter()
        .next()
        .ok_or("memory seed append returned no event")?;
    event.id = EventId::new();
    event.origin = None;
    let mut callback = move |_registry: &KeyRegistryStateV1, seq: Seq| {
        event.seq = seq;
        Ok::<Event, CoreError>(event.clone())
    };
    store.append_signed_authorized(timeline.id(), &registry, &mut callback)?;

    let mut mismatch_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
    };
    assert!(matches!(
        store.append_signed_authorized(
            timeline.id(),
            &KeyRegistryStateV1::new(),
            &mut mismatch_callback,
        ),
        Err(CoreError::Storage(message)) if message.contains("changed during signing")
    ));

    let mut missing_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
        Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
    };
    assert!(matches!(
        store.append_signed_authorized(TimelineId::new(), &registry, &mut missing_callback),
        Err(CoreError::TimelineNotFound(_))
    ));

    let (_, destroyed) = destroy_store(
        &mut store,
        KeyDestructionRequestV1::new(identity, material_digest, Hash::from_bytes([8; 32])),
    )?;
    let request =
        KeyDestructionRequestV1::new(identity, material_digest, Hash::from_bytes([8; 32]));
    let (already_destroyed, same_state) = destroy_store(&mut store, request)?;
    assert!(matches!(
        already_destroyed,
        pos_core::KeyDestructionOutcomeV1::AlreadyDestroyed(_)
    ));
    assert_eq!(same_state, destroyed);
    assert_eq!(
        destroyed
            .key_record(identity)
            .and_then(|record| record.private_material_digest),
        None
    );
    let mut restored = KeyRegistryStateV1::new();
    restored.register_key(KeyRegistrationV1::new(
        identity,
        material_digest,
        Some(pos_core::PublicKey::from_bytes([4; 32])),
    ))?;
    assert!(matches!(
        store.save_key_registry(&restored),
        Err(CoreError::Serialization(_))
    ));
    assert_eq!(store.load_key_registry()?, Some(destroyed));
    Ok(())
}

fn assert_owner_scoped_registry_isolation<S: EventStore>(
    store: &mut S,
) -> Result<(), Box<dyn std::error::Error>> {
    bind_test_erasure_gate(store)?;
    let first = KeyIdentityV1::new("first-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let rotated = KeyIdentityV1::new("first-owner", KeyRoleV1::TimelineIntegritySigning, 2);
    let second = KeyIdentityV1::new("second-owner", KeyRoleV1::TimelineIntegritySigning, 1);
    let mut registry = KeyRegistryStateV1::new();
    for (identity, material, public_key) in [(first, 11, 12), (second, 13, 14)] {
        registry.register_key(KeyRegistrationV1::new(
            identity,
            Hash::from_bytes([material; 32]),
            Some(pos_core::PublicKey::from_bytes([public_key; 32])),
        ))?;
    }
    store.save_key_registry(&registry)?;
    assert_eq!(store.load_key_registry()?, Some(registry.clone()));

    registry.register_key(KeyRegistrationV1::new(
        rotated,
        Hash::from_bytes([15; 32]),
        Some(pos_core::PublicKey::from_bytes([16; 32])),
    ))?;
    assert_eq!(
        registry
            .active_key(&second.owner_id, second.role)
            .map(|key| key.identity),
        Some(second)
    );
    store.save_key_registry(&registry)?;
    let request = KeyDestructionRequestV1::new(
        rotated,
        Hash::from_bytes([15; 32]),
        Hash::from_bytes([17; 32]),
    );
    let (_, mut persisted) = destroy_store(store, request)?;
    assert_eq!(store.load_key_registry()?, Some(persisted.clone()));
    assert!(persisted.active_key(&first.owner_id, first.role).is_none());
    assert_eq!(
        persisted
            .active_key(&second.owner_id, second.role)
            .map(|key| key.identity),
        Some(second)
    );
    assert_eq!(
        persisted.with_signing_authorization(
            rotated,
            Hash::from_bytes([15; 32]),
            pos_core::PublicKey::from_bytes([16; 32]),
            || "must not authorize",
        ),
        Err(pos_core::KeyRegistryErrorV1::Destroyed)
    );
    assert_eq!(
        persisted.with_signing_authorization(
            second,
            Hash::from_bytes([13; 32]),
            pos_core::PublicKey::from_bytes([14; 32]),
            || "authorized",
        ),
        Ok("authorized")
    );
    assert_eq!(
        persisted.register_key(KeyRegistrationV1::new(
            first,
            Hash::from_bytes([18; 32]),
            Some(pos_core::PublicKey::from_bytes([19; 32])),
        )),
        Err(pos_core::KeyRegistryErrorV1::StaleEpoch {
            role: first.role,
            requested: first.epoch,
            active: rotated.epoch,
        })
    );
    Ok(())
}

#[test]
fn owner_scoped_registry_isolation_survives_memory_persistence(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_owner_scoped_registry_isolation(&mut MemoryStore::new())
}

#[test]
fn owner_scoped_registry_isolation_survives_sqlite_persistence(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_owner_scoped_registry_isolation(&mut SqliteStore::open_in_memory()?)
}
