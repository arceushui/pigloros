use super::{
    ConsentRevocationJournalV1, GatewayRevocationSignerErrorV1, GatewayRevocationSignerV1,
};
use crate::ErasureExecutionHostV1;
use pos_core::{
    AppendDedupScope, CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1,
    ConsentLeaseGenerationV1, CoreError, EntityId, ErasureHostErrorV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1, EventDraft, EventId, Hash, KeyDestructionRequestV1, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryErrorV1, KeyRegistryStateV1, KeyRoleV1, Kind, PublicKey, Seq,
    TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, TimelineId, WallTime,
};
use pos_crypto::key_roles::{verify_timeline_event_for_role, SigningKeyMaterial};
use pos_store::sqlite::consent_revocation_coordinator::PendingConsentRevocationV1;
use pos_store::sqlite::consent_revocation_types::{
    ConsentAuthorityErrorV1, ConsentRevocationJournalErrorV1 as Refusal,
    ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1, ConsentRevocationRequestV1,
};
use pos_store::sqlite::consent_revocation_writers::ConsentRevocationAppendRequestV1;
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use std::time::Duration;

const FENCED: Refusal = Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced);
const PLANTED: [u8; 16] = [7; 16];

fn no_sleep(_: Duration) {}

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn some<T>(value: Option<T>) -> T {
    value.unwrap_or_else(|| std::panic::resume_unwind(Box::new("missing value")))
}

fn generation(value: u64) -> ConsentLeaseGenerationV1 {
    some(ConsentLeaseGenerationV1::new(value))
}

fn request() -> ConsentRevocationRequestV1 {
    ConsentRevocationRequestV1 {
        timeline: TimelineId::new(),
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        grant_seq: 1,
    }
}

fn path_of(directory: &tempfile::TempDir) -> String {
    some(
        directory
            .path()
            .join("journal.sqlite")
            .to_str()
            .map(str::to_owned),
    )
}

fn planted_store() -> (tempfile::TempDir, String) {
    let directory = ok(tempfile::tempdir());
    let path = path_of(&directory);
    ok(ok(SqliteStore::open(&path)).plant_consent_lease_generation_for_test(3));
    (directory, path)
}

fn plant_pending(path: &str, request: &ConsentRevocationRequestV1) {
    ok(ok(rusqlite::Connection::open(path)).execute(
        "INSERT INTO consent_revocation_journal
         (journal_seq, operation_id, generation, timeline_id, subject_id, grantee_id,
          grant_seq, requested_fence, binding_digest, state)
         VALUES (1, ?1, 2, ?2, ?3, ?4, 1, 2, zeroblob(32), 1)",
        rusqlite::params![
            PLANTED.as_slice(),
            request.timeline.to_string(),
            request.subject_id.to_string(),
            request.grantee_id.to_string()
        ],
    ));
}

fn prepared(pending: Option<&ConsentRevocationRequestV1>) -> (tempfile::TempDir, String) {
    let (directory, path) = planted_store();
    if let Some(request) = pending {
        plant_pending(&path, request);
    }
    (directory, path)
}

fn sqlite_host(path: String) -> ErasureExecutionHostV1 {
    ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

fn journal_of(host: &mut ErasureExecutionHostV1) -> ConsentRevocationJournalV1<'_> {
    some(ok(ok(host.command_sender()).consent_revocation_journal()))
}

fn signer() -> GatewayRevocationSignerV1 {
    GatewayRevocationSignerV1::new(
        KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1),
        Hash::from_bytes([1; 32]),
        PublicKey::from_bytes([2; 32]),
        |_, _, _| Err(CoreError::Storage("unused".to_owned())),
    )
}

fn append_request() -> ConsentRevocationAppendRequestV1 {
    ConsentRevocationAppendRequestV1 {
        timeline: TimelineId::new(),
        draft: EventDraft::new(
            EntityId::new(),
            Kind::new("consent.revoked.v1"),
            CanonicalBytes::from_vec(Vec::new()),
        ),
        permit: ok(
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()
        ),
        cleanup_scope: AppendDedupScope::from_keyed_hash([0; 32]),
        operation_id: ConsentRevocationOperationIdV1::fresh(),
    }
}

#[test]
fn a_memory_store_has_no_journal() {
    let mut host = ok(ErasureExecutionHostV1::recover_verified_empty(
        Box::new(MemoryStore::new().without_erasure_gate()),
        4,
    ));
    let journal = ok(ok(host.command_sender()).consent_revocation_journal());
    assert!(journal.is_none());
}

#[test]
fn a_stale_sender_has_no_journal() {
    let (_directory, path) = prepared(None);
    let mut host = sqlite_host(path);
    let mut sender = ok(host.command_sender());
    sender.generation = ErasureReferenceV1::from_digest([1; 32]);
    assert_eq!(
        sender.consent_revocation_journal().err(),
        Some(ErasureHostErrorV1::StaleGeneration)
    );
}

#[test]
fn the_sqlite_journal_fences_the_intent_and_the_readback_by_generation() {
    let (_directory, path) = prepared(None);
    let mut host = sqlite_host(path);
    let journal = journal_of(&mut host);
    let absent = ConsentRevocationPublishedStateV1::Absent;
    assert_eq!(journal.verify(generation(3), &mut no_sleep), Ok(()));
    assert_eq!(journal.verify(generation(4), &mut no_sleep), Err(FENCED));
    assert_eq!(
        journal.begin_intent(&request(), generation(3), absent, None, &mut no_sleep),
        Err(Refusal::NoConsent)
    );
    assert_eq!(
        journal.begin_intent(&request(), generation(4), absent, None, &mut no_sleep),
        Err(FENCED)
    );
}

#[test]
fn restamping_returns_the_planted_pending_operation_and_fences_the_generation() {
    let planted = request();
    let (_directory, path) = prepared(Some(&planted));
    let mut host = sqlite_host(path);
    let journal = journal_of(&mut host);
    let operation = ConsentRevocationOperationIdV1::from_bytes(PLANTED);
    assert_eq!(
        journal.restamp_pending(generation(4), &mut no_sleep),
        Err(FENCED)
    );
    let restamped = journal.restamp_pending(generation(3), &mut no_sleep);
    assert_eq!(
        restamped,
        Ok(Some(PendingConsentRevocationV1 {
            operation_id: operation,
            request: planted,
            requested_fence: 2,
        }))
    );
}

#[test]
fn an_append_needs_the_installed_signer_before_it_reaches_the_store() {
    let (_directory, path) = prepared(None);
    let mut host = sqlite_host(path);
    let unsigned = journal_of(&mut host).append(&append_request(), generation(3), &mut no_sleep);
    assert_eq!(unsigned, Err(Refusal::SigningIdentityUnavailable));
    host.install_consent_revocation_signer(signer());
    let signed = journal_of(&mut host).append(&append_request(), generation(3), &mut no_sleep);
    assert_eq!(signed, Err(FENCED));
}

fn derived<const N: usize>(label: &str) -> [u8; N] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(label.as_bytes());
    hasher.update(&0_u64.to_le_bytes());
    let mut bytes = [0; N];
    hasher.finalize_xof().fill(&mut bytes);
    bytes
}

fn gateway_identity() -> KeyIdentityV1 {
    KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1)
}

fn registry_of(seed: &[u8; 32]) -> KeyRegistryStateV1 {
    let material = SigningKeyMaterial::from_seed(seed);
    let mut registry = KeyRegistryStateV1::new();
    ok(registry.register_key(KeyRegistrationV1::new(
        gateway_identity(),
        material.material_digest(),
        Some(material.public_verification_key()),
    )));
    registry
}

fn envelope(payload: &CanonicalBytes) -> TimelineEventEnvelopeV1 {
    ok(TimelineEventEnvelopeV1::new(
        TimelineEventEnvelopeInputV1 {
            identity: gateway_identity(),
            origin_timeline_id: TimelineId::new(),
            event_id: EventId::new(),
            origin_logical_seq: Seq::from_u64(1),
            entity_id: EntityId::new(),
            event_type: Kind::new("consent.revoked.v1"),
            schema_version: 1,
            wall_time: WallTime::from_micros(1),
            causation_id: None,
            correlation_id: None,
        },
        payload,
    ))
}

#[test]
fn a_seed_must_be_exactly_32_bytes() {
    let seed = derived::<33>("revocation seed length");
    let registry = registry_of(&derived::<32>("revocation seed length"));
    for length in [0, 31, 33] {
        assert_eq!(
            GatewayRevocationSignerV1::from_registered_seed(
                gateway_identity(),
                &seed[..length],
                &registry
            )
            .err(),
            Some(GatewayRevocationSignerErrorV1::SeedLength),
            "{length}"
        );
    }
}

#[test]
fn the_registry_must_hold_the_seeds_key_for_the_identity() {
    let seed = derived::<32>("revocation registered seed");
    let build = |registry: &KeyRegistryStateV1| {
        GatewayRevocationSignerV1::from_registered_seed(gateway_identity(), &seed, registry).err()
    };
    assert_eq!(
        build(&KeyRegistryStateV1::new()),
        Some(GatewayRevocationSignerErrorV1::Registry(
            KeyRegistryErrorV1::NotFound
        ))
    );
    assert_eq!(
        build(&registry_of(&derived::<32>("revocation other seed"))),
        Some(GatewayRevocationSignerErrorV1::Registry(
            KeyRegistryErrorV1::SigningKeyMismatch
        ))
    );
    assert!(build(&registry_of(&seed)).is_none());
    assert_eq!(
        GatewayRevocationSignerErrorV1::SeedLength.to_string(),
        "the revocation signing seed is not 32 bytes"
    );
}

#[test]
fn the_built_signer_signs_for_the_registered_identity_only() {
    let seed = derived::<32>("revocation signing seed");
    let mut registry = registry_of(&seed);
    let signer = ok(GatewayRevocationSignerV1::from_registered_seed(
        gateway_identity(),
        &seed,
        &registry,
    ));
    let payload = CanonicalBytes::from_static(b"revocation payload");
    let envelope = envelope(&payload);
    let signature = ok((signer.sign)(&mut registry, &envelope, &payload));
    let material = SigningKeyMaterial::from_seed(&seed);
    let public = some(
        ed25519_dalek::VerifyingKey::from_bytes(material.public_verification_key().as_bytes()).ok(),
    );
    assert_eq!(
        verify_timeline_event_for_role(
            &public,
            gateway_identity(),
            &envelope,
            &payload,
            &signature
        ),
        Ok(())
    );
    let mut unregistered = KeyRegistryStateV1::new();
    assert!(matches!(
        (signer.sign)(&mut unregistered, &envelope, &payload),
        Err(CoreError::Storage(_))
    ));
}

fn register(registry: &mut KeyRegistryStateV1, identity: KeyIdentityV1, seed: &[u8; 32]) {
    let material = SigningKeyMaterial::from_seed(seed);
    ok(registry.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(material.public_verification_key()),
    )));
}

fn destruction(seed: &[u8; 32]) -> KeyDestructionRequestV1 {
    KeyDestructionRequestV1 {
        identity: gateway_identity(),
        expected_material_digest: SigningKeyMaterial::from_seed(seed).material_digest(),
        authorization_digest: Hash::from_bytes(derived::<32>("revocation destruction auth")),
    }
}

fn refusal_of(
    identity: KeyIdentityV1,
    seed: &[u8; 32],
    registry: &KeyRegistryStateV1,
) -> Option<KeyRegistryErrorV1> {
    match GatewayRevocationSignerV1::from_registered_seed(identity, seed, registry).err() {
        Some(GatewayRevocationSignerErrorV1::Registry(error)) => Some(error),
        _ => None,
    }
}

#[test]
fn a_higher_active_epoch_refuses_the_lower_epoch_signer() {
    let first = derived::<32>("revocation epoch one");
    let second = derived::<32>("revocation epoch two");
    let mut registry = registry_of(&first);
    register(
        &mut registry,
        KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 2),
        &second,
    );
    assert_eq!(
        refusal_of(gateway_identity(), &first, &registry),
        Some(KeyRegistryErrorV1::InactiveKey)
    );
}

#[test]
fn a_pending_or_destroyed_identity_refuses_the_signer() {
    let seed = derived::<32>("revocation destroyed seed");
    let mut registry = registry_of(&seed);
    let request = destruction(&seed);
    ok(registry.begin_key_destruction(request));
    assert_eq!(
        refusal_of(gateway_identity(), &seed, &registry),
        Some(KeyRegistryErrorV1::DestructionPending)
    );
    ok(registry.complete_key_destruction(request, pos_core::deletion_receipt(&request)));
    assert_eq!(
        refusal_of(gateway_identity(), &seed, &registry),
        Some(KeyRegistryErrorV1::Destroyed)
    );
}

#[test]
fn only_a_signing_role_at_a_positive_epoch_can_build_the_signer() {
    let seed = derived::<32>("revocation role seed");
    let registry = registry_of(&seed);
    assert_eq!(
        refusal_of(
            KeyIdentityV1::new("gateway", KeyRoleV1::SubjectDataEncryption, 1),
            &seed,
            &registry
        ),
        Some(KeyRegistryErrorV1::SigningRoleRequired)
    );
    assert_eq!(
        refusal_of(
            KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 0),
            &seed,
            &registry
        ),
        Some(KeyRegistryErrorV1::InvalidEpoch)
    );
}

#[test]
fn the_sqlite_journal_lists_the_timelines_its_rows_name_and_fences_the_generation() {
    let planted = request();
    let (_directory, path) = prepared(Some(&planted));
    let mut host = sqlite_host(path);
    let journal = journal_of(&mut host);
    assert_eq!(journal.timelines(generation(4), &mut no_sleep), Err(FENCED));
    assert_eq!(
        journal.timelines(generation(3), &mut no_sleep),
        Ok(vec![planted.timeline])
    );
}
