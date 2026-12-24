#![cfg(any(test, feature = "test-support"))]
//! I2, I3, I4, I6 and I9 over an in-memory and a file store.

use std::sync::Arc;
use std::time::{Duration, Instant};

use pos_core::{
    clock::WallTime, AppendDedupScope, CanonicalBytes, ConsentAppendPermit, ConsentAuthority,
    ConsentAuthorityOriginV1, ConsentGrantPolicyV1, ConsentLeaseGenerationV1, ConsentRevokedV1,
    CoreError, EntityId, ErasureContainmentGateV1, EventDraft, EventId, EventStore, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind, Seq, Signature,
    TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1, TimelineId,
    EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_plaintext, ConsentGrantPayloadV1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use pos_crypto::subject_key::{
    SubjectKeyUseV1, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1, SubjectSubkeyV1,
};

use super::{
    fenced, gate_refusal, run_transaction, with_begin_retry, Attempt,
    ConsentRevocationAppendRequestV1, Refusal, BACKOFF_MILLIS,
};
use crate::sqlite::consent_revocation_checks::revocation_binding;
use crate::sqlite::consent_revocation_signing::ConsentRevocationSigningV1;
use crate::sqlite::consent_revocation_types::{
    ConsentAuthorityErrorV1, ConsentRevocationAbortV1, ConsentRevocationAppendV1,
    ConsentRevocationIntentV1, ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1,
    ConsentRevocationReceiptV1, ConsentRevocationRequestV1 as Request,
};
use crate::sqlite::{SqliteStore, SqliteStoreOpenOptionsV1, SQLITE_BUSY_TIMEOUT};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Outcome = Result<ConsentRevocationAppendV1, Refusal>;
type Operation = ConsentRevocationOperationIdV1;
type Rows = Vec<(i64, Option<i64>)>;
type Failure = Box<dyn std::error::Error>;

const LEASED: Refusal = Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced);

fn generation(value: u64) -> Result<ConsentLeaseGenerationV1, Failure> {
    ConsentLeaseGenerationV1::new(value).ok_or_else(|| "a zero generation".into())
}

fn no_sleep(_: Duration) {}

fn millis(values: &[u64]) -> Vec<Duration> {
    values.iter().map(|v| Duration::from_millis(*v)).collect()
}

fn grant_policy(subject: EntityId, grantee: EntityId, grant_seq: u64) -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: subject,
        grantee_id: grantee,
        purpose_digest: [5; 32],
        modalities: pos_core::MODALITY_LOCATION,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 1,
        expiry_secs: 0,
        grant_seq,
    }
}

fn subject_wrap(subject: EntityId, root: &SubjectRootKeyV1) -> Result<SubjectKeyWrapV1, Failure> {
    Ok(SubjectKeyWrapV1::seal(
        SubjectKeyWrapParamsV1 {
            subject_id: subject,
            epoch: 1,
            rp_id: "localhost".to_owned(),
            credential_id: vec![9; 16],
            prf_input: seed(subject, "prf-input"),
            wrap_salt: seed(subject, "wrap-salt"),
            subkey_salt: seed(subject, "subkey-salt"),
            wrap_nonce: seed(subject, "wrap-nonce"),
        },
        root,
        &SubjectPrfOutputV1::from_bytes(seed(subject, "prf-output")),
    )?)
}

fn seed<const N: usize>(subject_id: EntityId, label: &str) -> [u8; N] {
    let digest = blake3::Hasher::new()
        .update(&subject_id.inner().to_bytes())
        .update(label.as_bytes())
        .finalize();
    std::array::from_fn(|i| digest.as_bytes()[i])
}

fn grant_envelope(policy: &ConsentGrantPolicyV1) -> TimelineEventEnvelopeInputV1 {
    TimelineEventEnvelopeInputV1 {
        identity: KeyIdentityV1::new("owner", KeyRoleV1::TimelineIntegritySigning, 1),
        origin_timeline_id: TimelineId::new(),
        event_id: EventId::new(),
        origin_logical_seq: Seq::from_u64(policy.grant_seq),
        entity_id: policy.subject_id,
        event_type: Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
        schema_version: 1,
        wall_time: WallTime::from_micros(1),
        causation_id: None,
        correlation_id: None,
    }
}

fn grant_subkey(subject: EntityId) -> Result<SubjectSubkeyV1, Failure> {
    let root = SubjectRootKeyV1::from_bytes(seed(subject, "root"));
    Ok(subject_wrap(subject, &root)?.derive_subkey(&root, SubjectKeyUseV1::Bootstrap)?)
}

fn grant_ciphertext(policy: &ConsentGrantPolicyV1) -> Result<SubjectCiphertextV1, Failure> {
    Ok(SubjectCiphertextV1::encrypt(
        &grant_subkey(policy.subject_id)?,
        1,
        &grant_envelope(policy),
        &consent_policy_public_header(policy)?,
        "purpose",
        &consent_purpose_plaintext("journal")?,
    )?)
}

/// Insert one grant Event row and move the Timeline head to it.
fn insert_grant_row(
    transaction: &rusqlite::Transaction<'_>,
    (timeline, seq): (TimelineId, i64),
    (subject, payload): (EntityId, &[u8]),
) -> Result<(), Failure> {
    transaction.execute(
        "INSERT INTO events (timeline_id, seq, event_id, entity_id, event_type, payload,
             wall_time, schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, zeroblob(32), ?1, ?2)",
        rusqlite::params![
            timeline.to_string(),
            seq,
            EventId::new().to_string(),
            subject.to_string(),
            EVENT_TYPE_CONSENT_GRANTED_V1,
            payload
        ],
    )?;
    transaction.execute(
        "UPDATE timelines SET head_seq = ?2 WHERE id = ?1",
        rusqlite::params![timeline.to_string(), seq],
    )?;
    Ok(())
}

fn grant_payload(subject: EntityId, grantee: EntityId, grant_seq: u64) -> Result<Vec<u8>, Failure> {
    let policy = grant_policy(subject, grantee, grant_seq);
    let ciphertext = grant_ciphertext(&policy)?;
    Ok(ConsentGrantPayloadV1::new(policy, ciphertext)?
        .as_bytes()
        .to_vec())
}

fn grant_draft(
    subject: EntityId,
    grantee: EntityId,
    grant_seq: u64,
) -> Result<EventDraft, Failure> {
    Ok(EventDraft::new(
        subject,
        Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
        CanonicalBytes::from_vec(grant_payload(subject, grantee, grant_seq)?),
    ))
}

fn revocation_draft(request: &Request, fence: u64) -> Result<EventDraft, Failure> {
    let revocation = ConsentRevokedV1 {
        subject_id: request.subject_id,
        grantee_id: request.grantee_id,
        grant_seq: request.grant_seq,
        fence_seq: fence,
    };
    Ok(EventDraft::new(
        request.subject_id,
        Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
        revocation.encode()?,
    ))
}

/// Store `value` as the lease generation row, as a lease holder's commit does.
fn commit_generation(store: &SqliteStore, value: u64) -> Result<ConsentLeaseGenerationV1, Failure> {
    let committed = generation(value)?;
    store.conn.execute(
        "INSERT INTO gateway_consent_lease (singleton, format_version, generation)
         VALUES (1, 1, ?1)
         ON CONFLICT (singleton) DO UPDATE SET generation = excluded.generation",
        [i64::try_from(committed.get())?],
    )?;
    Ok(committed)
}

/// Sign as the registered role, reporting a refusal as a store error.
fn sign_with(
    material: &SigningKeyMaterial,
    registry: &mut KeyRegistryStateV1,
    envelope: &TimelineEventEnvelopeV1,
    payload: &CanonicalBytes,
) -> Result<Signature, CoreError> {
    sign_timeline_event_for_registered_role(registry, material, envelope, payload)
        .map_err(|error| CoreError::Storage(error.to_string()))
}

struct World {
    store: SqliteStore,
    permit: ConsentAppendPermit,
    material: SigningKeyMaterial,
    identity: KeyIdentityV1,
    subject: EntityId,
    grantee: EntityId,
    timeline: TimelineId,
    g1: ConsentLeaseGenerationV1,
    g2: ConsentLeaseGenerationV1,
}

impl World {
    fn new() -> Result<Self, Failure> {
        Self::from_store(SqliteStore::open_in_memory()?)
    }

    fn lease_and_timeline(
        store: &mut SqliteStore,
    ) -> Result<
        (
            ConsentLeaseGenerationV1,
            ConsentLeaseGenerationV1,
            TimelineId,
        ),
        Failure,
    > {
        Ok((
            commit_generation(store, 1)?,
            generation(2)?,
            Self::journal_timeline(store)?,
        ))
    }

    fn from_store(mut store: SqliteStore) -> Result<Self, Failure> {
        let (permit, material, identity) = Self::prepare(&mut store)?;
        let (g1, g2, timeline) = Self::lease_and_timeline(&mut store)?;
        Ok(Self {
            store,
            permit,
            material,
            identity,
            subject: EntityId::new(),
            grantee: EntityId::new(),
            timeline,
            g1,
            g2,
        })
    }

    fn prepare(
        store: &mut SqliteStore,
    ) -> Result<(ConsentAppendPermit, SigningKeyMaterial, KeyIdentityV1), Failure> {
        let permit = Self::bind(store)?;
        let (material, identity) = Self::register_signer(store)?;
        Ok((permit, material, identity))
    }

    fn bind(store: &mut SqliteStore) -> Result<ConsentAppendPermit, Failure> {
        let (_authority, permit) = ConsentAuthority::new_with_permit();
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        store.bind_consent_authority(permit)?;
        Ok(permit)
    }

    fn register_signer(
        store: &mut SqliteStore,
    ) -> Result<(SigningKeyMaterial, KeyIdentityV1), Failure> {
        let (key, _) = pos_crypto::signing::generate_keypair();
        let material = SigningKeyMaterial::new(key);
        let identity = KeyIdentityV1::new("gateway-signer", KeyRoleV1::TimelineIntegritySigning, 1);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
        store.save_key_registry(&registry)?;
        Ok((material, identity))
    }

    fn journal_timeline(store: &mut SqliteStore) -> Result<TimelineId, Failure> {
        Ok(store.create_timeline("journal")?.id())
    }

    fn head(&self, timeline: TimelineId) -> Result<u64, Failure> {
        Ok(SqliteStore::logical_head_unchecked_on(&self.store.conn, timeline)?.as_u64())
    }

    /// Store one encrypted grant for `grantee` at the next sequence of `timeline`.
    fn grant_to(&mut self, timeline: TimelineId, grantee: EntityId) -> Result<u64, Failure> {
        let seq = self.head(timeline)? + 1;
        let payload = grant_payload(self.subject, grantee, seq)?;
        self.write_grant(timeline, seq, &payload)?;
        Ok(seq)
    }

    fn write_grant(
        &mut self,
        timeline: TimelineId,
        seq: u64,
        payload: &[u8],
    ) -> Result<(), Failure> {
        let stored = i64::try_from(seq)?;
        let transaction = self.store.conn.transaction()?;
        insert_grant_row(&transaction, (timeline, stored), (self.subject, payload))?;
        Ok(transaction.commit()?)
    }

    fn grant(&mut self) -> Result<u64, Failure> {
        self.grant_to(self.timeline, self.grantee)
    }

    fn request_on(&self, timeline: TimelineId, grant_seq: u64) -> Request {
        Request {
            timeline,
            subject_id: self.subject,
            grantee_id: self.grantee,
            grant_seq,
        }
    }

    fn request(&self, grant_seq: u64) -> Request {
        self.request_on(self.timeline, grant_seq)
    }

    fn state_intent(
        &self,
        request: &Request,
        published: ConsentRevocationPublishedStateV1,
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        self.store
            .begin_consent_revocation_intent(request, self.g1, published, None, &mut no_sleep)
    }

    fn intent(&self, request: &Request) -> Result<(Operation, u64), Refusal> {
        match self.state_intent(request, ConsentRevocationPublishedStateV1::Active)? {
            ConsentRevocationIntentV1::Recorded {
                operation_id,
                requested_fence,
            } => Ok((operation_id, requested_fence)),
            ConsentRevocationIntentV1::AlreadyRevoked => Err(Refusal::Corrupt),
        }
    }

    fn append_request(
        &self,
        request: &Request,
        operation_id: Operation,
        fence: u64,
    ) -> Result<ConsentRevocationAppendRequestV1, Failure> {
        Ok(ConsentRevocationAppendRequestV1 {
            timeline: request.timeline,
            draft: revocation_draft(request, fence)?,
            permit: self.permit,
            cleanup_scope: AppendDedupScope::from_keyed_hash([9; 32]),
            operation_id,
        })
    }

    fn sign(
        &self,
        registry: &mut KeyRegistryStateV1,
        envelope: &TimelineEventEnvelopeV1,
        payload: &CanonicalBytes,
    ) -> Result<Signature, CoreError> {
        sign_with(&self.material, registry, envelope, payload)
    }

    fn append_slept(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Outcome {
        let sign =
            |registry: &mut KeyRegistryStateV1,
             envelope: &TimelineEventEnvelopeV1,
             payload: &CanonicalBytes| self.sign(registry, envelope, payload);
        let signing = ConsentRevocationSigningV1 {
            identity: self.identity,
            material_digest: self.material.material_digest(),
            public_verification_key: self.material.public_verification_key(),
            sign: &sign,
        };
        self.store
            .append_consent_revocation(request, &signing, generation, sleep)
            .map(|(appended, _)| appended)
    }

    fn append_body_once(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        generation: ConsentLeaseGenerationV1,
    ) -> Result<(), Attempt> {
        let sign =
            |registry: &mut KeyRegistryStateV1,
             envelope: &TimelineEventEnvelopeV1,
             payload: &CanonicalBytes| self.sign(registry, envelope, payload);
        let signing = ConsentRevocationSigningV1 {
            identity: self.identity,
            material_digest: self.material.material_digest(),
            public_verification_key: self.material.public_verification_key(),
            sign: &sign,
        };
        run_transaction(&self.store.conn, |conn| {
            self.store.append_body(conn, request, &signing, generation)
        })
        .map(|_| ())
    }

    fn append_as(
        &self,
        request: &ConsentRevocationAppendRequestV1,
        generation: ConsentLeaseGenerationV1,
    ) -> Outcome {
        self.append_slept(request, generation, &mut no_sleep)
    }

    fn append(
        &self,
        request: &Request,
        operation_id: Operation,
        fence: u64,
    ) -> Result<Outcome, Failure> {
        let append = self.append_request(request, operation_id, fence)?;
        Ok(self.append_as(&append, self.g1))
    }

    fn revoke(&self, request: &Request) -> Result<Outcome, Failure> {
        let (operation_id, fence) = self.intent(request)?;
        self.append(request, operation_id, fence)
    }

    /// A `Pending` row for a fresh grant and the append that completes it.
    fn pending_append(&mut self) -> Result<ConsentRevocationAppendRequestV1, Failure> {
        let grant_seq = self.grant()?;
        let request = self.request(grant_seq);
        let (operation_id, fence) = self.intent(&request)?;
        self.append_request(&request, operation_id, fence)
    }

    /// Assert that no append wrote anything: one `Pending` row and no revocation Event.
    fn assert_untouched(&self) -> TestResult {
        assert_eq!(self.rows()?, vec![(1, None)]);
        assert_eq!(self.revoked_events()?, 0);
        Ok(())
    }

    fn rows(&self) -> Result<Rows, Failure> {
        let mut statement = self.store.conn.prepare(
            "SELECT state, abort_reason FROM consent_revocation_journal ORDER BY journal_seq",
        )?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn count(&self, sql: &str) -> Result<i64, Failure> {
        Ok(self.store.conn.query_row(sql, [], |row| row.get(0))?)
    }

    fn revoked_events(&self) -> Result<i64, Failure> {
        self.count("SELECT count(*) FROM events WHERE event_type = 'consent.revoked.v1'")
    }

    fn committed(outcome: &Outcome) -> bool {
        matches!(
            outcome,
            Ok(ConsentRevocationAppendV1::Receipt(
                ConsentRevocationReceiptV1::Committed { .. }
            ))
        )
    }
}

const RESOLVED: Outcome = Ok(ConsentRevocationAppendV1::Receipt(
    ConsentRevocationReceiptV1::Aborted(ConsentRevocationAbortV1::SessionResolved),
));

#[test]
fn the_backoff_schedule_sleeps_before_attempts_two_to_eight() {
    assert_eq!(BACKOFF_MILLIS, [10, 20, 40, 80, 160, 320, 640]);
    let mut slept = Vec::new();
    let mut attempts = 0_u32;
    let result = with_begin_retry(&mut |delay| slept.push(delay), || {
        attempts += 1;
        Err::<(), _>(Attempt::NeverBegan)
    });
    assert_eq!(result, Err(Refusal::RetryBoundExhausted));
    assert_eq!(attempts, 8);
    assert_eq!(slept, millis(&BACKOFF_MILLIS));
}

#[test]
fn a_retry_stops_at_the_first_attempt_that_began() {
    let mut slept = Vec::new();
    let mut attempts = 0_u32;
    let result = with_begin_retry(&mut |delay| slept.push(delay), || {
        attempts += 1;
        if attempts < 3 {
            Err(Attempt::NeverBegan)
        } else {
            Ok(attempts)
        }
    });
    assert_eq!(result, Ok(3));
    assert_eq!(slept, millis(&[10, 20]));
}

#[test]
fn a_failed_attempt_is_not_retried() {
    let mut slept = Vec::new();
    let result = with_begin_retry(&mut |delay| slept.push(delay), || {
        Err::<(), _>(Attempt::Failed(Refusal::Corrupt))
    });
    assert_eq!(result, Err(Refusal::Corrupt));
    assert!(slept.is_empty());
}

#[test]
fn a_transaction_that_cannot_commit_or_roll_back_is_indeterminate() -> TestResult {
    let world = World::new()?;
    let commit = run_transaction(&world.store.conn, |conn| {
        conn.execute_batch("COMMIT").map_err(Refusal::from)
    });
    assert_eq!(commit, Err(Attempt::Failed(Refusal::Indeterminate)));
    let rollback = run_transaction(&world.store.conn, |conn| {
        conn.execute_batch("ROLLBACK")
            .map_err(Refusal::from)
            .and(Err::<(), _>(Refusal::NoConsent))
    });
    assert_eq!(rollback, Err(Attempt::Failed(Refusal::Indeterminate)));
    Ok(())
}

#[test]
fn a_begin_that_fails_for_another_reason_never_retries() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    world.store.conn.execute_batch("BEGIN")?;
    let request = world.request(grant_seq);
    assert_eq!(
        world
            .state_intent(&request, ConsentRevocationPublishedStateV1::Active)
            .err(),
        Some(Refusal::Indeterminate)
    );
    world.store.conn.execute_batch("ROLLBACK")?;
    assert!(world
        .state_intent(&request, ConsentRevocationPublishedStateV1::Active)
        .is_ok());
    Ok(())
}

#[test]
fn an_expected_fence_other_than_the_next_one_writes_nothing() -> TestResult {
    let mut world = World::new()?;
    world.grant()?;
    let request = world.request(1);
    let begin = |fence| {
        world.store.begin_consent_revocation_intent(
            &request,
            world.g1,
            ConsentRevocationPublishedStateV1::Active,
            Some(fence),
            &mut no_sleep,
        )
    };

    assert_eq!(begin(999), Err(Refusal::FenceMismatch));
    assert_eq!(world.rows()?, Vec::new());
    assert!(matches!(
        begin(2),
        Ok(ConsentRevocationIntentV1::Recorded {
            requested_fence: 2,
            ..
        })
    ));
    Ok(())
}

#[test]
fn contention_exhausts_the_schedule_and_a_release_ends_it() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("journal.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let options = SqliteStoreOpenOptionsV1 {
        busy_timeout: Duration::ZERO,
    };
    let mut world = World::from_store(SqliteStore::open_with_options(path, options)?)?;
    world.grant()?;
    let request = world.request(1);
    let other = rusqlite::Connection::open(path)?;
    other.execute_batch("BEGIN IMMEDIATE")?;

    let mut slept = Vec::new();
    let exhausted = world.store.begin_consent_revocation_intent(
        &request,
        world.g1,
        ConsentRevocationPublishedStateV1::Active,
        None,
        &mut |delay| slept.push(delay),
    );
    assert_eq!(exhausted, Err(Refusal::RetryBoundExhausted));
    assert_eq!(slept, millis(&BACKOFF_MILLIS));
    assert_eq!(world.rows()?, Vec::new());

    let mut slept = Vec::new();
    let recorded = world.store.begin_consent_revocation_intent(
        &request,
        world.g1,
        ConsentRevocationPublishedStateV1::Active,
        None,
        &mut |delay| {
            slept.push(delay);
            if slept.len() == 2 {
                other.execute_batch("ROLLBACK").ok();
            }
        },
    );
    assert!(matches!(
        recorded,
        Ok(ConsentRevocationIntentV1::Recorded { .. })
    ));
    assert_eq!(slept, millis(&[10, 20]));
    Ok(())
}

#[test]
fn an_intent_records_one_pending_row_at_the_next_fence() -> TestResult {
    let mut world = World::new()?;
    world.grant()?;
    world.grant()?;
    let request = world.request(1);
    let (operation_id, fence) = world.intent(&request)?;
    assert_eq!(fence, 3);
    assert_eq!(world.rows()?, vec![(1, None)]);
    let binding = revocation_binding(&request, 3)?;
    let stored: (Vec<u8>, i64, i64, Vec<u8>, String) = world.store.conn.query_row(
        "SELECT operation_id, generation, requested_fence, binding_digest, timeline_id
         FROM consent_revocation_journal",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        },
    )?;
    assert_eq!(stored.0, operation_id.as_bytes().to_vec());
    assert_eq!((stored.1, stored.2), (1, 3));
    assert_eq!(stored.3, binding.digest.to_vec());
    assert_eq!(stored.4, world.timeline.to_string());
    Ok(())
}

#[test]
fn the_published_state_decides_before_any_write() -> TestResult {
    let mut world = World::new()?;
    world.grant()?;
    let request = world.request(1);
    let absent = world.state_intent(&request, ConsentRevocationPublishedStateV1::Absent);
    assert_eq!(absent, Err(Refusal::NoConsent));
    let revoked = world.state_intent(&request, ConsentRevocationPublishedStateV1::Revoked);
    assert_eq!(revoked, Ok(ConsentRevocationIntentV1::AlreadyRevoked));
    assert_eq!(world.rows()?, Vec::new());
    let frozen = world.state_intent(&request, ConsentRevocationPublishedStateV1::Frozen);
    assert!(matches!(
        frozen,
        Ok(ConsentRevocationIntentV1::Recorded { .. })
    ));
    assert_eq!(world.rows()?.len(), 1);
    Ok(())
}

#[test]
fn a_second_pending_row_is_journal_busy_and_changes_nothing() -> TestResult {
    let mut world = World::new()?;
    world.grant()?;
    let request = world.request(1);
    world.intent(&request)?;
    assert_eq!(world.intent(&request).err(), Some(Refusal::JournalBusy));
    assert_eq!(world.rows()?, vec![(1, None)]);
    Ok(())
}

#[test]
fn a_grant_beyond_the_head_or_at_zero_is_no_consent() -> TestResult {
    let mut world = World::new()?;
    world.grant()?;
    assert_eq!(
        world.intent(&world.request(0)).err(),
        Some(Refusal::NoConsent)
    );
    assert_eq!(
        world.intent(&world.request(2)).err(),
        Some(Refusal::NoConsent)
    );
    assert_eq!(world.rows()?, Vec::new());
    assert!(world.intent(&world.request(1)).is_ok());
    Ok(())
}

#[test]
fn an_intent_with_a_foreign_generation_is_fenced() -> TestResult {
    let mut world = World::new()?;
    world.grant()?;
    let request = world.request(1);
    let fenced = world.store.begin_consent_revocation_intent(
        &request,
        world.g2,
        ConsentRevocationPublishedStateV1::Active,
        None,
        &mut no_sleep,
    );
    assert_eq!(fenced, Err(LEASED));
    assert_eq!(world.rows()?, Vec::new());
    assert!(world.intent(&request).is_ok());
    Ok(())
}

#[test]
fn a_revocation_commits_one_event_beyond_the_grant_ceiling() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let outcome = world.append(&request, operation_id, fence)?;
    assert!(World::committed(&outcome));
    assert_eq!(world.revoked_events()?, 1);
    assert_eq!(world.count("SELECT count(*) FROM events")?, 2);
    assert_eq!(world.rows()?, vec![(2, None)]);
    let stored: (String, String) = world.store.conn.query_row(
        "SELECT event_id, (SELECT event_id FROM events WHERE event_type = 'consent.revoked.v1')
         FROM consent_revocation_journal",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(stored.0, stored.1);
    assert_eq!(
        world.count("SELECT count(*) FROM pending_append_identity_cleanup")?,
        1
    );
    Ok(())
}

#[test]
fn a_repeated_append_returns_the_receipt_without_a_second_event() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let first = world.append(&request, operation_id, fence)?;
    let second = world.append(&request, operation_id, fence)?;
    assert!(World::committed(&first));
    assert_eq!(first, second);
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn an_unknown_operation_appends_nothing() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let unknown = Operation::fresh();
    assert_eq!(
        world.append(&request, unknown, 2)?,
        Err(Refusal::UnknownOperation)
    );
    assert_eq!(world.revoked_events()?, 0);
    let (operation_id, fence) = world.intent(&request)?;
    assert!(World::committed(&world.append(
        &request,
        operation_id,
        fence
    )?));
    Ok(())
}

#[test]
fn a_moved_head_aborts_the_row_and_returns_a_successor() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    world.grant_to(world.timeline, EntityId::new())?;
    let outcome = world.append(&request, operation_id, fence)?;
    let Ok(ConsentRevocationAppendV1::CoordinateChanged {
        successor,
        requested_fence,
    }) = outcome
    else {
        return Err("no successor".into());
    };
    assert_eq!(requested_fence, fence + 1);
    assert_eq!(world.rows()?, vec![(3, Some(1)), (1, None)]);
    assert_eq!(world.revoked_events()?, 0);
    let again = world.append(&request, operation_id, fence)?;
    assert_eq!(
        again,
        Ok(ConsentRevocationAppendV1::Receipt(
            ConsentRevocationReceiptV1::Aborted(ConsentRevocationAbortV1::CoordinateChanged)
        ))
    );
    let next = world.append(&request, successor, fence + 1)?;
    assert!(World::committed(&next));
    assert_eq!(world.rows()?, vec![(3, Some(1)), (2, None)]);
    Ok(())
}

#[test]
fn a_successor_compacts_the_other_terminal_rows() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let second = world.grant()?;
    assert!(World::committed(&world.revoke(&world.request(first))?));
    let request = world.request(second);
    let (operation_id, fence) = world.intent(&request)?;
    assert_eq!(world.rows()?, vec![(2, None), (1, None)]);
    world.grant_to(world.timeline, EntityId::new())?;
    world.append(&request, operation_id, fence)??;
    assert_eq!(world.rows()?, vec![(3, Some(1)), (1, None)]);
    let seqs = world.count("SELECT max(journal_seq) FROM consent_revocation_journal")?;
    assert_eq!(seqs, 3);
    Ok(())
}

#[test]
fn a_binding_digest_that_does_not_match_its_row_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let genuine = revocation_binding(&request, fence)?.digest;
    // Raw SQL: the digest is derived from the row, so no valid sequence stores a wrong one.
    world.store.conn.execute(
        "UPDATE consent_revocation_journal SET binding_digest = zeroblob(32)",
        [],
    )?;
    let outcome = world.append(&request, operation_id, fence)?;
    assert_eq!(outcome, Err(Refusal::Corrupt));
    assert_eq!(world.rows()?, vec![(1, None)]);
    assert_eq!(world.revoked_events()?, 0);
    world.store.conn.execute(
        "UPDATE consent_revocation_journal SET binding_digest = ?1",
        [genuine.as_slice()],
    )?;
    assert!(World::committed(&world.append(
        &request,
        operation_id,
        fence
    )?));
    Ok(())
}

#[test]
fn a_row_whose_request_was_altered_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    // Raw SQL: the writers never change a stored request.
    world.store.conn.execute(
        "UPDATE consent_revocation_journal SET grantee_id = ?1",
        [EntityId::new().to_string()],
    )?;
    let outcome = world.append(&request, operation_id, fence)?;
    assert_eq!(outcome, Err(Refusal::Corrupt));
    assert_eq!(world.rows()?, vec![(1, None)]);
    world.store.conn.execute(
        "UPDATE consent_revocation_journal SET grantee_id = ?1",
        [world.grantee.to_string()],
    )?;
    assert!(World::committed(&world.append(
        &request,
        operation_id,
        fence
    )?));
    Ok(())
}

fn assert_clean_world_commits() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    assert!(World::committed(&world.revoke(&world.request(grant_seq))?));
    Ok(())
}

fn out_of_range(assignment: &str) -> Result<Outcome, Failure> {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    // Raw SQL: the table `CHECK`s refuse these values, so only a damaged file holds them.
    world.store.conn.execute_batch(&format!(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE consent_revocation_journal SET {assignment};
         PRAGMA ignore_check_constraints = OFF;"
    ))?;
    world.append(&request, operation_id, fence)
}

#[test]
fn a_stored_value_out_of_range_is_corrupt() -> TestResult {
    assert!(World::committed(&out_of_range("state = state")?));
    for assignment in [
        "generation = -1",
        "generation = 0",
        "grant_seq = -1",
        "grant_seq = 0",
        "requested_fence = -2",
        "requested_fence = 0",
        "binding_digest = zeroblob(31)",
    ] {
        assert_eq!(
            out_of_range(assignment)?,
            Err(Refusal::Corrupt),
            "{assignment}"
        );
    }
    Ok(())
}

#[test]
fn a_head_beyond_the_signed_integer_cannot_take_a_fence() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "child")?
        .id();
    let request = world.request_on(child, first);
    assert_eq!(world.intent(&request)?.1, 2);
    world
        .store
        .conn
        .execute("DELETE FROM consent_revocation_journal", [])?;
    // Raw SQL: a Fork point this large needs a parent that no store could hold.
    world.store.conn.execute(
        "UPDATE timelines SET fork_seq = 9223372036854775807, head_seq = 1 WHERE id = ?1",
        [child.to_string()],
    )?;
    assert_eq!(world.intent(&request).err(), Some(Refusal::Corrupt));
    assert_eq!(world.rows()?, Vec::new());
    Ok(())
}

#[test]
fn an_intent_compacts_the_older_terminal_rows() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let second = world.grant()?;
    let third = world.grant()?;
    assert!(World::committed(&world.revoke(&world.request(first))?));
    assert!(World::committed(&world.revoke(&world.request(second))?));
    let both = world.count("SELECT count(*) FROM consent_revocation_journal WHERE state = 2")?;
    assert_eq!(both, 2);
    world.intent(&world.request(third))?;
    assert_eq!(world.rows()?, vec![(2, None), (1, None)]);
    let oldest = world.count("SELECT min(journal_seq) FROM consent_revocation_journal")?;
    assert_eq!(oldest, 2);
    Ok(())
}

#[test]
fn a_grant_naming_another_grantee_is_no_consent_and_resolves_the_row() -> TestResult {
    let mut world = World::new()?;
    world.grant_to(world.timeline, EntityId::new())?;
    let request = world.request(1);
    let (operation_id, fence) = world.intent(&request)?;
    let outcome = world.append(&request, operation_id, fence)?;
    assert_eq!(outcome, Err(Refusal::NoConsent));
    assert_eq!(world.append(&request, operation_id, fence)?, RESOLVED);
    assert_eq!(world.rows()?, vec![(3, Some(2))]);
    assert_eq!(world.revoked_events()?, 0);
    Ok(())
}

#[test]
fn an_existing_revocation_resolves_the_session_without_an_event() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    assert!(World::committed(&world.revoke(&request)?));
    let (operation_id, fence) = world.intent(&request)?;
    assert_eq!(world.append(&request, operation_id, fence)?, RESOLVED);
    assert_eq!(world.append(&request, operation_id, fence)?, RESOLVED);
    assert_eq!(world.revoked_events()?, 1);
    assert_eq!(world.rows()?, vec![(2, None), (3, Some(2))]);
    Ok(())
}

#[test]
fn a_row_of_another_generation_or_a_stale_lease_is_fenced() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let append = world.append_request(&request, operation_id, fence)?;
    assert_eq!(world.append_as(&append, world.g2), Err(LEASED));
    // A second commit moves the stored generation to 2; the row stays at 1 until then.
    assert_eq!(commit_generation(&world.store, 2)?, world.g2);
    assert_eq!(world.append_as(&append, world.g2), Err(LEASED));
    assert_eq!(world.append_as(&append, world.g1), Err(LEASED));
    assert_eq!(world.revoked_events()?, 0);
    assert_eq!(restamped(&world), Ok(Some(operation_id)));
    assert!(World::committed(&world.append_as(&append, world.g2)));
    Ok(())
}

#[test]
fn only_the_bound_permit_appends() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let mut append = world.append_request(&request, operation_id, fence)?;
    append.permit =
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()?;
    assert_eq!(world.append_as(&append, world.g1), Err(LEASED));
    let unbound = World::new()?;
    let mut foreign = world.append_request(&request, operation_id, fence)?;
    foreign.permit = unbound.permit;
    assert_eq!(
        unbound.append_as(&foreign, unbound.g1),
        Err(Refusal::UnknownOperation)
    );
    assert!(World::committed(&world.append(
        &request,
        operation_id,
        fence
    )?));
    Ok(())
}

#[test]
fn a_draft_that_is_not_the_rows_revocation_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let mut wrong_type = world.append_request(&request, operation_id, fence)?;
    wrong_type.draft = grant_draft(world.subject, world.grantee, 2)?;
    assert_eq!(
        world.append_as(&wrong_type, world.g1),
        Err(Refusal::Corrupt)
    );
    let mut wrong_fence = world.append_request(&request, operation_id, fence)?;
    wrong_fence.draft = revocation_draft(&request, fence + 5)?;
    assert_eq!(
        world.append_as(&wrong_fence, world.g1),
        Err(Refusal::Corrupt)
    );
    let mut wrong_entity = world.append_request(&request, operation_id, fence)?;
    wrong_entity.draft.entity = EntityId::new();
    assert_eq!(
        world.append_as(&wrong_entity, world.g1),
        Err(Refusal::Corrupt)
    );
    assert_eq!(world.revoked_events()?, 0);
    assert_eq!(world.rows()?, vec![(1, None)]);
    assert!(World::committed(&world.append(
        &request,
        operation_id,
        fence
    )?));
    Ok(())
}

#[test]
fn a_row_of_another_timeline_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let other = world.store.create_timeline("other")?.id();
    let elsewhere = world.request_on(other, grant_seq);
    let append = world.append_request(&elsewhere, operation_id, fence)?;
    assert_eq!(world.append_as(&append, world.g1), Err(Refusal::Corrupt));
    assert!(World::committed(&world.append(
        &request,
        operation_id,
        fence
    )?));
    Ok(())
}

#[test]
fn a_terminal_receipt_is_not_returned_for_another_timeline() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let first = world.append(&request, operation_id, fence)?;
    assert!(World::committed(&first));
    let other = world.store.create_timeline("other")?.id();
    let elsewhere = world.request_on(other, grant_seq);
    let append = world.append_request(&elsewhere, operation_id, fence)?;
    assert_eq!(world.append_as(&append, world.g1), Err(Refusal::Corrupt));
    assert_eq!(world.append(&request, operation_id, fence)?, first);
    Ok(())
}

#[test]
fn unavailable_containment_is_retried_on_the_schedule_and_never_indeterminate() -> TestResult {
    let mut world = World::new()?;
    let append = world.pending_append()?;
    world.store = world.store.without_erasure_gate();
    let mut sleeps = Vec::new();
    let outcome = world.append_slept(&append, world.g1, &mut |delay| sleeps.push(delay));
    assert_eq!(outcome, Err(Refusal::RetryBoundExhausted));
    assert_eq!(sleeps, millis(&BACKOFF_MILLIS));
    world.assert_untouched()?;
    let mut gated = World::new()?;
    let gated_seq = gated.grant()?;
    assert!(World::committed(&gated.revoke(&gated.request(gated_seq))?));
    Ok(())
}

#[test]
fn a_data_version_that_moved_inside_the_transaction_never_began() -> TestResult {
    let mut world = World::new()?;
    let append = world.pending_append()?;
    world.store.erasure_inventory_data_version += 1;
    let stale = world.append_body_once(&append, world.g1);
    assert_eq!(stale, Err(Attempt::NeverBegan));
    world.assert_untouched()?;
    world.store.erasure_inventory_data_version -= 1;
    assert_eq!(world.append_body_once(&append, world.g1), Ok(()));
    assert_eq!(world.rows()?, vec![(2, None)]);
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn a_gate_refusal_other_than_unavailable_state_is_indeterminate() {
    assert_eq!(
        gate_refusal(pos_core::CoreError::ErasureContainmentUnavailable),
        Attempt::NeverBegan
    );
    assert_eq!(
        gate_refusal(pos_core::CoreError::ErasureAccessFrozen),
        Attempt::Failed(Refusal::Indeterminate)
    );
}

#[test]
fn a_fence_keeps_the_value_of_an_effect_that_made_containment_unavailable() {
    let gate = ErasureContainmentGateV1::new_test_open();
    let outcome = fenced(&gate, TimelineId::new(), || {
        gate.poison();
        7
    });
    assert_eq!(outcome, Ok(7));
    assert_eq!(
        fenced(&gate, TimelineId::new(), || 8),
        Err(Attempt::NeverBegan)
    );
}

#[test]
fn a_terminal_row_that_contradicts_its_state_is_corrupt() -> TestResult {
    assert_clean_world_commits()?;
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    // Raw SQL: the writers only commit a row together with its Event id.
    world.store.conn.execute_batch(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE consent_revocation_journal SET state = 2;
         PRAGMA ignore_check_constraints = OFF;",
    )?;
    assert_eq!(
        world.append(&request, operation_id, fence)?,
        Err(Refusal::Corrupt)
    );
    Ok(())
}

fn corrupt_column(column: &str) -> Result<Outcome, Box<dyn std::error::Error>> {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    // Raw SQL: the writers only store ULIDs in these columns.
    world.store.conn.execute_batch(&format!(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE consent_revocation_journal SET {column} = 'not-a-ulid';
         PRAGMA ignore_check_constraints = OFF;"
    ))?;
    world.append(&request, operation_id, fence)
}

#[test]
fn an_identity_column_that_is_not_a_ulid_is_corrupt() -> TestResult {
    assert_clean_world_commits()?;
    for column in ["timeline_id", "subject_id", "grantee_id", "event_id"] {
        assert_eq!(corrupt_column(column)?, Err(Refusal::Corrupt), "{column}");
    }
    Ok(())
}

#[test]
fn an_inherited_grant_is_revoked_on_the_fork_child() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    world.grant_to(world.timeline, EntityId::new())?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(2), "child")?
        .id();
    let request = world.request_on(child, first);
    let (operation_id, fence) = world.intent(&request)?;
    assert_eq!(fence, 3);
    let outcome = world.append(&request, operation_id, fence)?;
    assert!(World::committed(&outcome));
    assert_eq!(world.head(child)?, 3);
    assert_eq!(world.head(world.timeline)?, 2);
    Ok(())
}

#[test]
fn an_admitted_fork_is_refused_before_any_row_is_written() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "child")?
        .id();
    // Raw SQL: admission needs classified authority that this slice does not have.
    world.store.conn.execute(
        "INSERT INTO fork_admissions (child_id, far1_cbor) VALUES (?1, x'00')",
        [child.to_string()],
    )?;
    let request = world.request_on(child, first);
    for published in [
        ConsentRevocationPublishedStateV1::Active,
        ConsentRevocationPublishedStateV1::Frozen,
    ] {
        assert_eq!(
            world.state_intent(&request, published),
            Err(Refusal::AdmittedFork)
        );
    }
    assert_eq!(world.rows()?, Vec::new());
    assert_eq!(world.revoked_events()?, 0);
    let other = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "other")?
        .id();
    let control = world.request_on(other, first);
    assert!(world
        .state_intent(&control, ConsentRevocationPublishedStateV1::Active)
        .is_ok());
    Ok(())
}

#[test]
fn the_published_state_decides_before_the_admitted_fork_check() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "child")?
        .id();
    world.store.conn.execute(
        "INSERT INTO fork_admissions (child_id, far1_cbor) VALUES (?1, x'00')",
        [child.to_string()],
    )?;
    let request = world.request_on(child, first);
    assert_eq!(
        world.state_intent(&request, ConsentRevocationPublishedStateV1::Absent),
        Err(Refusal::NoConsent)
    );
    assert_eq!(
        world.state_intent(&request, ConsentRevocationPublishedStateV1::Revoked),
        Ok(ConsentRevocationIntentV1::AlreadyRevoked)
    );
    assert_eq!(world.rows()?, Vec::new());
    assert_eq!(world.revoked_events()?, 0);
    Ok(())
}

#[test]
fn a_revocation_in_the_inherited_prefix_resolves_the_child() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let parent = world.request(first);
    assert!(World::committed(&world.revoke(&parent)?));
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(2), "child")?
        .id();
    let request = world.request_on(child, first);
    assert_eq!(world.revoke(&request)?, RESOLVED);
    assert_eq!(world.head(child)?, 2);
    Ok(())
}

#[test]
fn a_parent_revocation_after_the_fork_point_does_not_count() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "child")?
        .id();
    let parent = world.request(first);
    assert!(World::committed(&world.revoke(&parent)?));
    let request = world.request_on(child, first);
    assert!(World::committed(&world.revoke(&request)?));
    assert_eq!(world.head(child)?, 2);
    Ok(())
}

#[test]
fn a_grant_two_forks_up_is_found() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "child")?
        .id();
    let grandchild = world
        .store
        .fork(child, Seq::from_u64(1), "grandchild")?
        .id();
    let request = world.request_on(grandchild, first);
    assert!(World::committed(&world.revoke(&request)?));
    assert_eq!(world.head(grandchild)?, 2);
    Ok(())
}

#[test]
fn a_fork_point_beyond_its_parent_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "child")?
        .id();
    let control = world
        .store
        .fork(world.timeline, Seq::from_u64(1), "control")?
        .id();
    let control_request = world.request_on(control, first);
    assert!(World::committed(&world.revoke(&control_request)?));
    // Raw SQL: `fork` refuses a fork point beyond the parent head.
    world.store.conn.execute(
        "UPDATE timelines SET fork_seq = 5 WHERE id = ?1",
        [child.to_string()],
    )?;
    let request = world.request_on(child, first);
    assert_eq!(world.revoke(&request)?, Err(Refusal::Corrupt));
    Ok(())
}

#[test]
fn an_undecodable_stored_grant_or_revocation_is_corrupt() -> TestResult {
    assert_clean_world_commits()?;
    let mut world = World::new()?;
    let first = world.grant()?;
    let request = world.request(first);
    let (operation_id, fence) = world.intent(&request)?;
    // Raw SQL: the append path only stores canonical grants.
    world
        .store
        .conn
        .execute("UPDATE events SET payload = x'00' WHERE seq = 1", [])?;
    assert_eq!(
        world.append(&request, operation_id, fence)?,
        Err(Refusal::Corrupt)
    );
    assert_eq!(world.rows()?, vec![(1, None)]);
    Ok(())
}

#[test]
fn an_undecodable_stored_revocation_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let request = world.request(first);
    assert!(World::committed(&world.revoke(&request)?));
    // Raw SQL: the append path only stores canonical revocations.
    world.store.conn.execute(
        "UPDATE events SET payload = x'00' WHERE event_type = 'consent.revoked.v1'",
        [],
    )?;
    assert_eq!(world.revoke(&request)?, Err(Refusal::Corrupt));
    Ok(())
}

fn restamped(world: &World) -> Result<Option<Operation>, Refusal> {
    restamped_row(world).map(|row| row.map(|(operation_id, _, _)| operation_id))
}

fn restamped_row(world: &World) -> Result<Option<super::RestampedPendingV1>, Refusal> {
    world
        .store
        .restamp_pending_consent_revocation(world.g2, &mut no_sleep)
}

/// A second generation commit, as a restarted Gateway performs it.
fn bump_lease(world: &World) -> Result<(), Failure> {
    assert_eq!(commit_generation(&world.store, 2)?, world.g2);
    Ok(())
}

#[test]
fn a_restart_restamps_the_pending_row_and_it_then_commits() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    bump_lease(&world)?;
    assert_eq!(restamped(&world), Ok(Some(operation_id)));
    let stamped = world.count("SELECT generation FROM consent_revocation_journal")?;
    assert_eq!(stamped, 2);
    let append = world.append_request(&request, operation_id, fence)?;
    let outcome = world.append_as(&append, world.g2);
    assert!(World::committed(&outcome));
    Ok(())
}

#[test]
fn a_journal_of_one_committed_and_one_pending_row_restamps() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let second = world.grant()?;
    assert!(World::committed(&world.revoke(&world.request(first))?));
    let (operation_id, _) = world.intent(&world.request(second))?;
    assert_eq!(world.rows()?, vec![(2, None), (1, None)]);
    bump_lease(&world)?;
    assert_eq!(restamped(&world), Ok(Some(operation_id)));
    Ok(())
}

#[test]
fn restamping_without_a_pending_row_finds_none() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    assert!(World::committed(&world.revoke(&world.request(grant_seq))?));
    bump_lease(&world)?;
    assert_eq!(restamped(&world), Ok(None));
    Ok(())
}

#[test]
fn restamping_needs_the_current_lease_generation() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let (operation_id, _) = world.intent(&world.request(grant_seq))?;
    assert_eq!(restamped(&world), Err(LEASED));
    assert_eq!(
        world.count("SELECT generation FROM consent_revocation_journal")?,
        1
    );
    bump_lease(&world)?;
    assert_eq!(restamped(&world), Ok(Some(operation_id)));
    Ok(())
}

fn pending_world() -> Result<World, Failure> {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    world.intent(&world.request(grant_seq))?;
    bump_lease(&world)?;
    Ok(world)
}

fn damage_journal(world: &World, assignment: &str) -> Result<(), Failure> {
    // Raw SQL: the table `CHECK`s refuse these values, so only a damaged file holds them.
    world.store.conn.execute_batch(&format!(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE consent_revocation_journal SET {assignment};
         PRAGMA ignore_check_constraints = OFF;"
    ))?;
    Ok(())
}

fn restamp_after(assignment: &str) -> Result<Result<Option<Operation>, Refusal>, Failure> {
    let world = pending_world()?;
    damage_journal(&world, assignment)?;
    Ok(restamped(&world))
}

#[test]
fn a_pending_row_without_a_generation_is_never_restamped() -> TestResult {
    assert!(matches!(
        restamp_after("generation = generation")?,
        Ok(Some(_))
    ));
    for assignment in ["generation = 0", "generation = -1"] {
        assert_eq!(
            restamp_after(assignment)?,
            Err(Refusal::Corrupt),
            "{assignment}"
        );
    }
    Ok(())
}

#[test]
fn a_row_from_a_later_generation_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let (operation_id, _) = world.intent(&world.request(grant_seq))?;
    bump_lease(&world)?;
    // Raw SQL: a row never outruns the stored lease generation.
    world
        .store
        .conn
        .execute("UPDATE consent_revocation_journal SET generation = 3", [])?;
    assert_eq!(restamped(&world), Err(Refusal::Corrupt));
    world
        .store
        .conn
        .execute("UPDATE consent_revocation_journal SET generation = 2", [])?;
    assert_eq!(restamped(&world), Ok(Some(operation_id)));
    Ok(())
}

fn insert_terminal_row(world: &World, journal_seq: i64) -> Result<(), Failure> {
    // Raw SQL: compaction keeps the journal at two rows, so no valid sequence stores three.
    world.store.conn.execute(
        "INSERT INTO consent_revocation_journal
             (journal_seq, operation_id, generation, timeline_id, subject_id, grantee_id,
              grant_seq, requested_fence, binding_digest, state, abort_reason)
         VALUES (?1, randomblob(16), 1, 't', 's', 'g', 1, 2, zeroblob(32), 3, 2)",
        [journal_seq],
    )?;
    Ok(())
}

#[test]
fn a_journal_of_three_rows_is_corrupt() -> TestResult {
    let world = World::new()?;
    bump_lease(&world)?;
    for journal_seq in 1..=2 {
        insert_terminal_row(&world, journal_seq)?;
    }
    assert_eq!(restamped(&world), Ok(None));
    insert_terminal_row(&world, 3)?;
    assert_eq!(restamped(&world), Err(Refusal::Corrupt));
    Ok(())
}

#[test]
fn a_pending_row_with_a_short_operation_id_is_corrupt_on_restamp() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let (operation_id, _) = world.intent(&world.request(grant_seq))?;
    bump_lease(&world)?;
    assert_eq!(restamped(&world), Ok(Some(operation_id)));
    // Raw SQL: the table `CHECK` fixes the identity length, so only a damaged file breaks it.
    world.store.conn.execute_batch(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE consent_revocation_journal SET operation_id = zeroblob(15);
         PRAGMA ignore_check_constraints = OFF;",
    )?;
    assert_eq!(restamped(&world), Err(Refusal::Corrupt));
    Ok(())
}

#[test]
fn two_revocations_of_one_subject_still_resolve_the_matching_session() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let other_grantee = EntityId::new();
    let second = world.grant_to(world.timeline, other_grantee)?;
    let matching = world.request(first);
    let other = Request {
        grantee_id: other_grantee,
        ..world.request(second)
    };
    assert!(World::committed(&world.revoke(&matching)?));
    assert!(World::committed(&world.revoke(&other)?));
    assert_eq!(world.revoke(&matching)?, RESOLVED);
    assert_eq!(world.revoke(&other)?, RESOLVED);
    assert_eq!(world.revoked_events()?, 2);
    Ok(())
}

fn default_busy_timeout_millis() -> Result<i64, Failure> {
    Ok(i64::try_from(SQLITE_BUSY_TIMEOUT.as_millis())?)
}

fn busy_timeout_millis(world: &World) -> Result<i64, Failure> {
    world.count("PRAGMA busy_timeout")
}

#[test]
fn a_default_store_returns_busy_at_once_and_keeps_its_timeout() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("journal.sqlite3");
    let path = path.to_str().ok_or("non-UTF-8 path")?;
    let mut world = World::from_store(SqliteStore::open(path)?)?;
    world.grant()?;
    assert_eq!(busy_timeout_millis(&world)?, default_busy_timeout_millis()?);
    let request = world.request(1);
    let other = rusqlite::Connection::open(path)?;
    other.execute_batch("BEGIN IMMEDIATE")?;

    let started = Instant::now();
    let mut slept = Vec::new();
    let exhausted = world.store.begin_consent_revocation_intent(
        &request,
        world.g1,
        ConsentRevocationPublishedStateV1::Active,
        None,
        &mut |delay| slept.push(delay),
    );
    // Eight waits of the 4 s store timeout would take 32 s; the schedule alone takes no time here.
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(exhausted, Err(Refusal::RetryBoundExhausted));
    assert_eq!(slept, millis(&BACKOFF_MILLIS));
    assert_eq!(busy_timeout_millis(&world)?, default_busy_timeout_millis()?);

    other.execute_batch("ROLLBACK")?;
    assert!(matches!(
        world.state_intent(&request, ConsentRevocationPublishedStateV1::Active),
        Ok(ConsentRevocationIntentV1::Recorded { .. })
    ));
    assert_eq!(busy_timeout_millis(&world)?, default_busy_timeout_millis()?);
    Ok(())
}

mod frozen;
mod inventory;
mod pending;
mod signing;
