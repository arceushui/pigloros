#![cfg(any(test, feature = "test-support"))]
//! A Gateway revocation on the installed store, with an owner grant committed
//! by a second process between its intent and its append.
//!
//! The second process is this test binary, re-executed with a grantee in its
//! environment and an exact filter for `child_entry`. It appends one grant
//! through the owner's consent write API, closes its store and exits.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use pos_core::owner_consent_permit::mint_owner_consent_permit;
use pos_core::{
    AppendDedupScope, CanonicalBytes, ConsentAppendPermit, ConsentAuthority,
    ConsentAuthorityOriginV1, ConsentLeaseGenerationV1, ConsentRevokedV1, EntityId,
    ErasureContainmentGateV1, Event, EventDraft, EventStore, Hash, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, OwnerIdV1, Seq, SeqRange, TimelineId,
    TimelineMeta, TimelineMode, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1,
};
use pos_store::sqlite::consent_revocation_types::{
    ConsentRevocationAppendV1, ConsentRevocationIntentV1, ConsentRevocationOperationIdV1,
    ConsentRevocationPublishedStateV1, ConsentRevocationReceiptV1, ConsentRevocationRequestV1,
};
use pos_store::sqlite::consent_revocation_writers::ConsentRevocationAppendRequestV1;
use pos_store::sqlite::owner_consent_append::bind_owner_consent_permit;
use pos_store::sqlite::subject_append_receipts::SubjectAppendMacKeyV1;
use pos_store::sqlite::SqliteStore;
use pos_store::subject_data_consumer::owner_consent_write::{
    append_owner_consent_grant, ConsentGrantTermsV1, OwnerConsentGrantAppendV1,
};
use pos_store::subject_data_consumer::{
    SubjectDataConsumerErrorV1, SubjectKeyringV1, SubjectNonceReservationPortV1,
};
use ulid::Ulid;

use super::second_writer::{derived, open_store, refused};
use super::{no_sleep, open, private_directory, Fixture, TestResult};
use crate::erasure_host::ErasureExecutionHostV1;
use crate::GatewayRevocationSignerV1;

const GRANTEE: &str = "PIGLOROS_REVOCATION_RACE_GRANTEE";
const DIRECTORY: &str = "PIGLOROS_REVOCATION_RACE_DIRECTORY";

const fn subject() -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([0x22; 16]))
}

const fn consent_timeline() -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes([0x44; 16]))
}

fn signing(label: &str) -> SigningKeyMaterial {
    SigningKeyMaterial::from_seed(&derived::<32>(label))
}

fn owner_signing() -> SigningKeyMaterial {
    signing("race-owner-signer")
}

fn owner_identity() -> KeyIdentityV1 {
    KeyIdentityV1::new("piglor-owner", KeyRoleV1::TimelineIntegritySigning, 1)
}

fn gateway_identity() -> KeyIdentityV1 {
    KeyIdentityV1::new("piglor-gateway", KeyRoleV1::TimelineIntegritySigning, 1)
}

fn subject_root() -> SubjectRootKeyV1 {
    SubjectRootKeyV1::from_bytes(derived("race-subject-root"))
}

fn signer_registration(identity: KeyIdentityV1, key: &SigningKeyMaterial) -> KeyRegistrationV1 {
    KeyRegistrationV1::new(
        identity,
        key.material_digest(),
        Some(key.public_verification_key()),
    )
}

fn registry() -> TestResult<KeyRegistryStateV1> {
    let mut registry = KeyRegistryStateV1::new();
    registry.register_owner_process_key(signer_registration(owner_identity(), &owner_signing()))?;
    registry.register_key(signer_registration(
        gateway_identity(),
        &signing("race-gateway-signer"),
    ))?;
    let encryption = KeyIdentityV1::from_parts(
        OwnerIdV1::new(subject_owner_id(subject())?)?,
        KeyRoleV1::SubjectDataEncryption,
        1,
    );
    registry.register_key(KeyRegistrationV1::new(
        encryption,
        subject_root().material_digest(),
        None,
    ))?;
    Ok(registry)
}

/// The consent Timeline and the keys of both processes, planted before the
/// store is installed.
fn plant_consent_store(path: &Path) -> TestResult {
    let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    store.create_timeline_with_meta(TimelineMeta {
        id: consent_timeline(),
        mode: TimelineMode::Live,
        name: Some("consents".to_owned()),
        owner: None,
        fork_point: None,
    })?;
    store.save_key_registry(&registry()?)?;
    Ok(())
}

/// The owner process's nonce reservations, one counter above the last.
struct Counters(u64);

impl Counters {
    const fn next(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }
}

impl SubjectNonceReservationPortV1 for Counters {
    fn reserve_data_counter(
        &mut self,
        _: KeyIdentityV1,
        _: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        Ok(self.next())
    }

    fn reserve_bootstrap_counter(
        &mut self,
        _: KeyIdentityV1,
        _: Hash,
    ) -> Result<u64, SubjectDataConsumerErrorV1> {
        Ok(self.next())
    }
}

/// The owner's keyring with the subject's root unlocked.
fn unlocked_keyring() -> TestResult<SubjectKeyringV1> {
    let root = subject_root();
    let wrap = SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: subject(),
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: vec![0x80, 0x81],
            prf_input: derived("race-prf-input"),
            wrap_salt: derived("race-wrap-salt"),
            subkey_salt: derived("race-subkey-salt"),
            wrap_nonce: derived("race-wrap-nonce"),
        },
        &root,
        &SubjectPrfOutputV1::from_bytes(derived("race-prf-output")),
    )?;
    let mut keys = SubjectKeyringV1::new(
        subject(),
        owner_identity(),
        owner_signing().public_verification_key(),
    )?;
    keys.install_opened(wrap, root)?;
    Ok(keys)
}

fn append_grant(directory: &Path, grantee: EntityId) -> TestResult {
    let mut store = open_store(directory)?;
    let permit = mint_owner_consent_permit()?;
    bind_owner_consent_permit(&mut store, permit).map_err(refused)?;
    let state = private_directory()?;
    let mac_key = SubjectAppendMacKeyV1::load_or_create(state.path())?;
    let document = grantee.inner().to_bytes();
    append_owner_consent_grant(
        &mut store,
        &mut unlocked_keyring()?,
        &mut Counters(0),
        &mac_key,
        &OwnerConsentGrantAppendV1 {
            timeline_id: consent_timeline(),
            epoch: 1,
            terms: ConsentGrantTermsV1 {
                grantee_id: grantee,
                modalities: 0,
                min_geo_resolution: 0,
                fork_permitted: false,
                export_permitted: true,
                retention_days: 0,
                expiry_secs: 0,
            },
            purpose: "operation",
            grant_ordinal: 0,
            document: &document,
            permit,
            signing: &owner_signing(),
        },
    )?;
    store.close().map_err(refused)?;
    Ok(())
}

/// The child half: a normal run of the test binary has no grantee and passes
/// at once.
#[test]
fn child_entry() -> TestResult {
    let Ok(grantee) = std::env::var(GRANTEE) else {
        return Ok(());
    };
    append_grant(
        &PathBuf::from(std::env::var(DIRECTORY)?),
        EntityId::from_ulid(Ulid::from_string(&grantee)?),
    )
}

fn grant_in_second_process(directory: &Path, grantee: EntityId) -> TestResult {
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "erasure_host::qualified_store::tests::revocation_race::child_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(GRANTEE, grantee.inner().to_string())
        .env(DIRECTORY, directory)
        .stdin(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("the second process grant failed: {status}").into())
    }
}

/// What every journal write of the Gateway shares.
#[derive(Clone, Copy)]
struct SessionV1 {
    request: ConsentRevocationRequestV1,
    permit: ConsentAppendPermit,
    generation: ConsentLeaseGenerationV1,
}

/// Append the session's revocation at `fence` for one journal operation.
fn append_revocation(
    host: &mut ErasureExecutionHostV1,
    session: SessionV1,
    (operation_id, fence): (ConsentRevocationOperationIdV1, u64),
) -> TestResult<ConsentRevocationAppendV1> {
    let request = session.request;
    let append = ConsentRevocationAppendRequestV1 {
        timeline: request.timeline,
        draft: EventDraft::new(
            request.subject_id,
            Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
            revocation(&request, fence)?,
        ),
        permit: session.permit,
        cleanup_scope: AppendDedupScope::from_keyed_hash(derived("race-cleanup")),
        operation_id,
    };
    let journal = host
        .command_sender()?
        .consent_revocation_journal()?
        .ok_or("the view carries a journal")?;
    Ok(journal
        .append(&append, session.generation, &mut no_sleep)
        .map_err(refused)?)
}

fn revocation(request: &ConsentRevocationRequestV1, fence: u64) -> TestResult<CanonicalBytes> {
    Ok(ConsentRevokedV1 {
        subject_id: request.subject_id,
        grantee_id: request.grantee_id,
        grant_seq: request.grant_seq,
        fence_seq: fence,
    }
    .encode()?)
}

/// The session's consent Timeline, read through the host.
fn consent_events(
    host: &mut ErasureExecutionHostV1,
    authority: &ConsentAuthority,
) -> TestResult<Vec<Event>> {
    let range = SeqRange {
        from: Seq::ZERO,
        to: None,
    };
    Ok(host
        .read_sender()?
        .read_in_consent_snapshot(authority, &mut no_sleep, |store| {
            store.read(consent_timeline(), range)
        })
        .map_err(refused)?)
}

#[test]
fn a_revocation_racing_a_second_process_grant_commits_on_the_successor_fence() -> TestResult {
    let fixture = Fixture::build(plant_consent_store)?;
    let directory = fixture.directory.path();
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let mut host = open(view)?;
    host.install_consent_revocation_signer(GatewayRevocationSignerV1::from_registered_seed(
        gateway_identity(),
        &derived::<32>("race-gateway-signer"),
        &registry()?,
    )?);
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(generation));
    let permit = authority.serving_append_permit()?;
    host.bind_consent_authority(permit)?;

    let grantee = EntityId::new();
    grant_in_second_process(directory, grantee)?;
    let session = SessionV1 {
        request: ConsentRevocationRequestV1 {
            timeline: consent_timeline(),
            subject_id: subject(),
            grantee_id: grantee,
            grant_seq: 1,
        },
        permit,
        generation,
    };
    let intent = host
        .command_sender()?
        .consent_revocation_journal()?
        .ok_or("the view carries a journal")?
        .begin_intent(
            &session.request,
            generation,
            ConsentRevocationPublishedStateV1::Active,
            &mut no_sleep,
        )
        .map_err(refused)?;
    let ConsentRevocationIntentV1::Recorded {
        operation_id,
        requested_fence,
    } = intent
    else {
        return Err(format!("expected a recorded intent, got {intent:?}").into());
    };
    assert_eq!(requested_fence, 2);

    grant_in_second_process(directory, EntityId::new())?;
    let moved = append_revocation(&mut host, session, (operation_id, requested_fence))?;
    let ConsentRevocationAppendV1::CoordinateChanged {
        successor,
        requested_fence: successor_fence,
    } = moved
    else {
        return Err(format!("expected a moved coordinate, got {moved:?}").into());
    };
    assert_eq!(successor_fence, 3);
    assert_ne!(successor, operation_id);

    let committed = append_revocation(&mut host, session, (successor, successor_fence))?;
    let ConsentRevocationAppendV1::Receipt(ConsentRevocationReceiptV1::Committed { event_id }) =
        committed
    else {
        return Err(format!("expected a committed revocation, got {committed:?}").into());
    };

    let events = consent_events(&mut host, &authority)?;
    let sequences: Vec<u64> = events.iter().map(|event| event.seq.as_u64()).collect();
    assert_eq!(sequences, [1, 2, successor_fence]);
    let revoked = events.last().ok_or("no revocation")?;
    assert_eq!(revoked.id, event_id);
    assert_eq!(revoked.event_type, Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1));
    assert_eq!(
        revoked.payload,
        revocation(&session.request, successor_fence)?
    );
    let journal = host
        .command_sender()?
        .consent_revocation_journal()?
        .ok_or("the view carries a journal")?;
    assert_eq!(journal.verify(generation, &mut no_sleep), Ok(()));
    host.close().map_err(|_| "close")?;
    Ok(())
}
