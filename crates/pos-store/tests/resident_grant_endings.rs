//! The end of a `remember` grant and what a start's facts say about the grants
//! and persons it names, on both adapters.
#![cfg(all(feature = "sqlite", feature = "test-support"))]

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use pos_core::{
    AdmissionClock, AppendDedupScope, AuthorityGranteeV1, AuthorityPersistenceHostV1,
    AuthorityPersistencePortV1, AuthorityRegistrySnapshotV1, AuthorityRoleV1, CanonicalBytes,
    CapabilityGrantDraftV1, CapabilityGrantV1, CapabilityScopeDraftV1, CapabilityScopeV1,
    ConsentAppendPermit, ConsentAppendRefusalV1, ConsentAuthority, ConsentAuthorityOriginV1,
    ConsentRevokedV1, CoreError, EntityId, ErasureContainmentGateV1, Event, EventDraft, EventId,
    EventStore, Hash, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1, Kind,
    PrincipalRefV1, ResidentDestructionReasonV1, ResidentEndCauseV1, ResidentEndedGrantV1,
    ResidentFileNoteV1, ResidentGrantRefV1, ResidentGrantStandingV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentLogGrantV1,
    ResidentNotedFileV1, ResidentStartFactsV1, ResidentStartQueryV1, Seq, TimelineEventEnvelopeV1,
    TimelineId, WallTime, EVENT_TYPE_CONSENT_GRANTED_V1, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_crypto::{
    key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial},
    signing::generate_keypair,
};
use pos_store::{consent_seed::ConsentSeedingStoreV1, memory::MemoryStore, sqlite::SqliteStore};
use ulid::Ulid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

trait Store: ConsentSeedingStoreV1 + ResidentKeyStorePortV1 + EventStore {}

impl<T: ConsentSeedingStoreV1 + ResidentKeyStorePortV1 + EventStore> Store for T {}

/// The time that every store's clock reads.
const NOW: u64 = 5_000;

/// The room of the ended grant.
const ROOM: EntityId = EntityId::from_ulid(Ulid::from_bytes([7; 16]));

struct FixedClock(Arc<AtomicU64>);

impl AdmissionClock for FixedClock {
    fn now(&mut self) -> Result<WallTime, CoreError> {
        Ok(WallTime::from_micros(self.0.load(Ordering::SeqCst)))
    }
}

/// A store with one consent Timeline that holds one grant.
struct Seeded {
    name: &'static str,
    store: Box<dyn Store>,
    clock: Arc<AtomicU64>,
    timeline: TimelineId,
    subject: EntityId,
    grant: Event,
    permit: ConsentAppendPermit,
}

impl Seeded {
    fn new(
        name: &'static str,
        mut store: Box<dyn Store>,
        clock: Arc<AtomicU64>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (secret, _) = generate_keypair();
        let material = SigningKeyMaterial::new(secret);
        let identity = KeyIdentityV1::new("seed-owner", KeyRoleV1::TimelineIntegritySigning, 1);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        store.save_key_registry(&registry)?;
        let timeline = store.create_timeline("consent")?.id();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let permit = authority.serving_append_permit()?;
        store.bind_consent_authority(permit)?;
        let subject = EntityId::new();
        let draft = EventDraft::new(
            subject,
            Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
            CanonicalBytes::from_vec(b"remember".to_vec()),
        );
        let mut sign = |authorized: &mut KeyRegistryStateV1,
                        envelope: &TimelineEventEnvelopeV1,
                        payload: &CanonicalBytes| {
            sign_timeline_event_for_registered_role(authorized, &material, envelope, payload)
                .map_err(|error| CoreError::Storage(error.to_string()))
        };
        let grant = store.seed_timeline_signed_authorized(
            timeline,
            &registry,
            draft,
            identity,
            material.material_digest(),
            material.public_verification_key(),
            &mut sign,
        )?;
        Ok(Self {
            name,
            store,
            clock,
            timeline,
            subject,
            grant,
            permit,
        })
    }

    fn revocation(&self, grant_seq: u64, fence_seq: u64) -> Result<EventDraft, CoreError> {
        let revocation = ConsentRevokedV1 {
            subject_id: self.subject,
            grantee_id: self.subject,
            grant_seq,
            fence_seq,
        };
        revocation
            .encode()
            .map(|payload| {
                EventDraft::new(
                    self.subject,
                    Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
                    payload,
                )
            })
            .map_err(|error| CoreError::Storage(error.to_string()))
    }

    fn end(&mut self, draft: &EventDraft) -> Result<Vec<Event>, CoreError> {
        self.end_as(draft, ROOM, ResidentEndCauseV1::Revoked)
    }

    fn end_as(
        &mut self,
        draft: &EventDraft,
        room: EntityId,
        cause: ResidentEndCauseV1,
    ) -> Result<Vec<Event>, CoreError> {
        self.store.append_resident_grant_ending(
            self.timeline,
            draft,
            room,
            cause,
            self.permit,
            AppendDedupScope::from_keyed_hash([6; 32]),
        )
    }

    const fn grant_ref(&self) -> ResidentGrantRefV1 {
        ResidentGrantRefV1 {
            timeline: self.timeline,
            event: self.grant.id,
        }
    }

    const fn log_grant(&self) -> ResidentLogGrantV1 {
        ResidentLogGrantV1 {
            grant: self.grant_ref(),
            digest: self.grant.payload_hash,
        }
    }

    fn facts(
        &self,
        log_grants: Vec<ResidentLogGrantV1>,
    ) -> Result<ResidentStartFactsV1, Box<dyn std::error::Error>> {
        Ok(self.store.resident_start_facts(&ResidentStartQueryV1 {
            holder: ResidentHolderV1::Gateway,
            log_grants,
            principal_grant: None,
        })?)
    }

    fn standing(&self) -> Result<Vec<ResidentGrantStandingV1>, Box<dyn std::error::Error>> {
        Ok(self.facts(vec![self.log_grant()])?.log_grants)
    }
}

fn seeded() -> Result<Vec<Seeded>, Box<dyn std::error::Error>> {
    let memory_clock = Arc::new(AtomicU64::new(NOW));
    let sqlite_clock = Arc::new(AtomicU64::new(NOW));
    let memory = MemoryStore::with_clock(Box::new(FixedClock(Arc::clone(&memory_clock))));
    let sqlite =
        SqliteStore::open_with_clock(":memory:", Box::new(FixedClock(Arc::clone(&sqlite_clock))))?;
    Ok(vec![
        Seeded::new("memory", Box::new(memory), memory_clock)?,
        Seeded::new("sqlite", Box::new(sqlite), sqlite_clock)?,
    ])
}

#[test]
fn an_ending_is_appended_and_timed_together() -> TestResult {
    for mut fixture in seeded()? {
        let name = fixture.name;
        assert_eq!(
            fixture.standing()?,
            [ResidentGrantStandingV1::Given],
            "{name}"
        );
        let seq = fixture.grant.seq.as_u64();
        let events = fixture.end(&fixture.revocation(seq, seq + 1)?)?;
        assert_eq!(events.len(), 1, "{name}");
        let ended = ResidentEndedGrantV1 {
            grant: fixture.grant_ref(),
            room: ROOM,
            person: fixture.subject,
            grant_digest: fixture.grant.payload_hash,
            cause: ResidentEndCauseV1::Revoked,
            time: WallTime::from_micros(NOW),
            logged: false,
        };
        let facts = fixture.facts(vec![fixture.log_grant()])?;
        assert_eq!(facts.ended_grants, [ended], "{name}");
        assert_eq!(facts.log_grants, [ResidentGrantStandingV1::Ended], "{name}");
        assert_eq!(facts.highest_time, ended.time, "{name}");

        // A second revocation of the grant keeps the first note.
        fixture.clock.store(NOW + 1_000, Ordering::SeqCst);
        let again = fixture.revocation(seq, seq + 2)?;
        fixture.end_as(&again, EntityId::new(), ResidentEndCauseV1::RanOut)?;
        assert_eq!(fixture.facts(Vec::new())?.ended_grants, [ended], "{name}");

        fixture.store.note_resident_key_file(
            ResidentHolderV1::Gateway,
            &ResidentFileNoteV1 {
                file: ResidentNotedFileV1 {
                    file_id: [1; 16],
                    number: None,
                },
                logged_erasures: Vec::new(),
                logged_grants: vec![fixture.grant_ref()],
            },
        )?;
        assert_eq!(
            fixture.facts(Vec::new())?.ended_grants,
            [ResidentEndedGrantV1 {
                logged: true,
                ..ended
            }],
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn an_ending_keeps_the_cause_that_the_caller_names() -> TestResult {
    for mut fixture in seeded()? {
        let name = fixture.name;
        let seq = fixture.grant.seq.as_u64();
        let draft = fixture.revocation(seq, seq + 1)?;
        fixture.end_as(&draft, ROOM, ResidentEndCauseV1::RanOut)?;
        let causes: Vec<_> = fixture
            .facts(Vec::new())?
            .ended_grants
            .iter()
            .map(|ended| ended.cause)
            .collect();
        assert_eq!(causes, [ResidentEndCauseV1::RanOut], "{name}");
    }
    Ok(())
}

#[test]
fn a_noted_grant_ending_is_a_reason_for_the_keys_of_that_grant() -> TestResult {
    for mut fixture in seeded()? {
        let name = fixture.name;
        let (subject, grant) = (fixture.subject, fixture.grant_ref());
        let digest = fixture.grant.payload_hash;
        let other = ResidentGrantRefV1 {
            event: EventId::new(),
            ..grant
        };
        let memory = |grant, grant_digest| ResidentKeyAssignmentV1::Memory {
            room: ROOM,
            person: subject,
            grant,
            grant_digest,
        };
        let speech = ResidentKeyAssignmentV1::PersonSpeech {
            room: ROOM,
            person: subject,
        };
        for (key, assignment) in [
            (1, memory(grant, digest)),
            (3, memory(other, digest)),
            (4, speech),
        ] {
            fixture.store.assign_resident_key(
                [key; 16],
                assignment,
                false,
                WallTime::from_micros(0),
            )?;
        }
        let ended = ResidentDestructionReasonV1::GrantEnding(grant);
        let unnoted = ResidentDestructionReasonV1::GrantEnding(other);
        let refused = Err(ResidentKeyStoreErrorV1::NoDestructionReason);
        assert_eq!(
            fixture.store.begin_resident_key_destruction([1; 16], ended),
            refused,
            "{name}"
        );
        let seq = fixture.grant.seq.as_u64();
        fixture.end(&fixture.revocation(seq, seq + 1)?)?;
        for (key, reason) in [(3, ended), (3, unnoted), (4, ended), (1, unnoted)] {
            assert_eq!(
                fixture
                    .store
                    .begin_resident_key_destruction([key; 16], reason),
                refused,
                "{name} {key}"
            );
        }
        fixture
            .store
            .begin_resident_key_destruction([1; 16], ended)?;
        fixture.store.finish_resident_key_destruction([1; 16])?;
        let row = fixture.store.resident_key([1; 16])?.ok_or("no row")?;
        assert_eq!(row.reason, Some(ended), "{name}");
    }
    Ok(())
}

#[test]
fn a_noted_ending_is_no_reason_for_a_key_with_another_digest() -> TestResult {
    for mut fixture in seeded()? {
        let grant = fixture.grant_ref();
        let other_digest = ResidentKeyAssignmentV1::Memory {
            room: ROOM,
            person: fixture.subject,
            grant,
            grant_digest: Hash::from_bytes([9; 32]),
        };
        let read = WallTime::from_micros(0);
        fixture
            .store
            .assign_resident_key([2; 16], other_digest, false, read)?;
        let seq = fixture.grant.seq.as_u64();
        fixture.end(&fixture.revocation(seq, seq + 1)?)?;
        let ended = ResidentDestructionReasonV1::GrantEnding(grant);
        assert_eq!(
            fixture.store.begin_resident_key_destruction([2; 16], ended),
            Err(ResidentKeyStoreErrorV1::NoDestructionReason),
            "{}",
            fixture.name
        );
    }
    Ok(())
}

#[test]
fn an_ended_grant_takes_no_new_key() -> TestResult {
    for mut fixture in seeded()? {
        let name = fixture.name;
        let (subject, grant) = (fixture.subject, fixture.grant_ref());
        let digest = fixture.grant.payload_hash;
        let memory = |grant, grant_digest| ResidentKeyAssignmentV1::Memory {
            room: ROOM,
            person: subject,
            grant,
            grant_digest,
        };
        let other = ResidentGrantRefV1 {
            event: EventId::new(),
            ..grant
        };
        let seq = fixture.grant.seq.as_u64();
        fixture.end(&fixture.revocation(seq, seq + 1)?)?;
        // Whatever digest is named; another grant and a key that serves none
        // are still taken.
        let read = fixture.store.resident_highest_time()?;
        let refused = Err(ResidentKeyStoreErrorV1::GrantEnded);
        let speech = ResidentKeyAssignmentV1::PersonSpeech {
            room: ROOM,
            person: subject,
        };
        for (key, assignment, expected) in [
            (1, memory(grant, digest), refused),
            (2, memory(grant, Hash::from_bytes([9; 32])), refused),
            (3, memory(other, digest), Ok(())),
            (4, speech, Ok(())),
        ] {
            let assigned = fixture
                .store
                .assign_resident_key([key; 16], assignment, false, read);
            assert_eq!(assigned, expected, "{name} {key}");
        }
        // Also once the log entry of the end is noted.
        let logged = ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id: [1; 16],
                number: None,
            },
            logged_erasures: Vec::new(),
            logged_grants: vec![grant],
        };
        fixture
            .store
            .note_resident_key_file(ResidentHolderV1::Gateway, &logged)?;
        let assigned =
            fixture
                .store
                .assign_resident_key([5; 16], memory(grant, digest), false, read);
        assert_eq!(assigned, refused, "{name}");
    }
    Ok(())
}

#[test]
fn a_refused_ending_notes_nothing() -> TestResult {
    for mut fixture in seeded()? {
        let name = fixture.name;
        let seq = fixture.grant.seq.as_u64();
        let unreadable = EventDraft::new(
            fixture.subject,
            Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
            CanonicalBytes::from_vec(vec![0xff]),
        );
        let no_grant = fixture.revocation(seq + 7, seq + 1)?;
        for draft in [unreadable, no_grant] {
            assert!(
                matches!(fixture.end(&draft), Err(CoreError::Storage(_))),
                "{name}"
            );
        }
        fixture.permit =
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()?;
        let draft = fixture.revocation(seq, seq + 1)?;
        assert!(
            matches!(
                fixture.end(&draft),
                Err(CoreError::ConsentAppendRefused(
                    ConsentAppendRefusalV1::PermitMismatch
                ))
            ),
            "{name}"
        );
        let held = fixture.timeline;
        fixture.timeline = TimelineId::new();
        let unknown = fixture.revocation(seq, seq + 1)?;
        assert!(fixture.end(&unknown).is_err(), "{name}");
        fixture.timeline = held;
        let facts = fixture.facts(vec![fixture.log_grant()])?;
        assert_eq!(facts.ended_grants, [], "{name}");
        assert_eq!(facts.highest_time, WallTime::from_micros(0), "{name}");
        assert_eq!(facts.log_grants, [ResidentGrantStandingV1::Given], "{name}");
    }
    Ok(())
}

/// Open the store file in `directory`.
fn open_in(
    directory: &tempfile::TempDir,
    clock: &Arc<AtomicU64>,
) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let path = directory.path().join("resident.sqlite3");
    let location = path.to_str().ok_or("non-UTF-8 path")?;
    let clock = Box::new(FixedClock(Arc::clone(clock)));
    Ok(SqliteStore::open_with_clock(location, clock)?)
}

/// A `SQLite` fixture in a file, so a second connection can damage it.
fn seeded_in(directory: &tempfile::TempDir) -> Result<Seeded, Box<dyn std::error::Error>> {
    let clock = Arc::new(AtomicU64::new(NOW));
    let store = open_in(directory, &clock)?;
    Seeded::new("sqlite file", Box::new(store), clock)
}

/// Replace the fixture's store by one opened now. A store appends nothing once
/// another connection has written to its file, so only a store opened after
/// that write gets as far as the damaged record.
fn reopen(fixture: &mut Seeded, directory: &tempfile::TempDir) -> TestResult {
    let mut store = open_in(directory, &fixture.clock)?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    fixture.permit = authority.serving_append_permit()?;
    store.bind_consent_authority(fixture.permit)?;
    fixture.store = Box::new(store);
    Ok(())
}

/// The record key of the fixture's grant, as a `SQLite` blob literal.
fn grant_blob(fixture: &Seeded) -> String {
    let grant = fixture.grant_ref();
    let timeline = u128::from_be_bytes(grant.timeline.inner().to_bytes());
    let event = u128::from_be_bytes(grant.event.inner().to_bytes());
    format!("x'{timeline:032x}{event:032x}'")
}

#[test]
fn an_ending_that_cannot_be_read_or_noted_is_not_appended() -> TestResult {
    // The record kind of the ended grants is 4.
    let cases = [
        (
            "INSERT INTO resident_records VALUES (4, GRANT, 'text')",
            "DELETE FROM resident_records WHERE kind = 4",
            "stored resident key record is damaged",
        ),
        (
            "CREATE TRIGGER deny BEFORE INSERT ON resident_records
             WHEN NEW.kind = 4 BEGIN SELECT RAISE(ABORT, 'denied'); END",
            "DROP TRIGGER deny",
            "resident key records are unavailable",
        ),
    ];
    for (damage, repair, refusal) in cases {
        let directory = tempfile::tempdir()?;
        let mut fixture = seeded_in(&directory)?;
        let seq = fixture.grant.seq.as_u64();
        let draft = fixture.revocation(seq, seq + 1)?;
        let raw = rusqlite::Connection::open(directory.path().join("resident.sqlite3"))?;
        raw.execute_batch(&damage.replace("GRANT", &grant_blob(&fixture)))?;
        reopen(&mut fixture, &directory)?;
        let ended = fixture.end(&draft);
        assert!(
            matches!(&ended, Err(CoreError::Storage(message)) if message == refusal),
            "{damage}: {ended:?}"
        );
        raw.execute_batch(repair)?;
        let facts = fixture.facts(vec![fixture.log_grant()])?;
        assert_eq!(facts.ended_grants, [], "{damage}");
        assert_eq!(
            facts.log_grants,
            [ResidentGrantStandingV1::Given],
            "{damage}"
        );
        // The same ending is appended once the damage is gone.
        reopen(&mut fixture, &directory)?;
        assert_eq!(fixture.end(&draft)?.len(), 1, "{damage}");
    }
    Ok(())
}

#[test]
fn an_unreadable_logged_note_of_an_ending_is_damage() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut fixture = seeded_in(&directory)?;
    let seq = fixture.grant.seq.as_u64();
    fixture.end(&fixture.revocation(seq, seq + 1)?)?;
    let raw = rusqlite::Connection::open(directory.path().join("resident.sqlite3"))?;
    // The record kind of the logged grants is 7.
    let grant = grant_blob(&fixture);
    raw.execute_batch(&format!(
        "INSERT INTO resident_records VALUES (7, {grant}, 'text')"
    ))?;
    let query = ResidentStartQueryV1 {
        holder: ResidentHolderV1::Gateway,
        log_grants: Vec::new(),
        principal_grant: None,
    };
    assert_eq!(
        fixture.store.resident_start_facts(&query),
        Err(ResidentKeyStoreErrorV1::Damaged)
    );
    Ok(())
}

#[test]
fn a_revocation_without_a_noted_time_still_ends_the_grant() -> TestResult {
    for mut fixture in seeded()? {
        let seq = fixture.grant.seq.as_u64();
        let draft = fixture.revocation(seq, seq + 1)?;
        fixture.store.append_unshared_consent_revocation(
            fixture.timeline,
            &[draft],
            fixture.permit,
            AppendDedupScope::from_keyed_hash([6; 32]),
        )?;
        let facts = fixture.facts(vec![fixture.log_grant()])?;
        assert_eq!(
            facts.log_grants,
            [ResidentGrantStandingV1::Ended],
            "{}",
            fixture.name
        );
        assert_eq!(facts.ended_grants, [], "{}", fixture.name);
    }
    Ok(())
}

#[test]
fn a_revocation_of_another_grant_leaves_the_grant_given() -> TestResult {
    for mut fixture in seeded()? {
        let name = fixture.name;
        let seq = fixture.grant.seq.as_u64();
        let other = fixture.revocation(seq + 7, seq + 1)?;
        fixture.store.append_unshared_consent_revocation(
            fixture.timeline,
            std::slice::from_ref(&other),
            fixture.permit,
            AppendDedupScope::from_keyed_hash([6; 32]),
        )?;
        assert_eq!(
            fixture.standing()?,
            [ResidentGrantStandingV1::Given],
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_grant_is_held_only_by_its_reference_and_digest() -> TestResult {
    for fixture in seeded()? {
        let held = fixture.log_grant();
        let other_digest = ResidentLogGrantV1 {
            digest: Hash::from_bytes([9; 32]),
            ..held
        };
        let other_event = ResidentLogGrantV1 {
            grant: ResidentGrantRefV1 {
                event: pos_core::EventId::new(),
                ..held.grant
            },
            ..held
        };
        let other_timeline = ResidentLogGrantV1 {
            grant: ResidentGrantRefV1 {
                timeline: TimelineId::new(),
                ..held.grant
            },
            ..held
        };
        let standing = fixture
            .facts(vec![other_digest, held, other_event, other_timeline])?
            .log_grants;
        let not_held = ResidentGrantStandingV1::NotHeld;
        assert_eq!(
            standing,
            [not_held, ResidentGrantStandingV1::Given, not_held, not_held],
            "{}",
            fixture.name
        );
    }
    Ok(())
}

/// A root grant that names two actors, issued to `store`.
fn issue_root_grant(store: &mut dyn AuthorityPersistencePortV1) -> TestResult {
    let hash = |byte| Hash::from_bytes([byte; 32]);
    let entity = |value: u128| EntityId::from_ulid(Ulid::from(value));
    let scope = CapabilityScopeV1::try_from_draft(CapabilityScopeDraftV1 {
        resources: vec!["profile".to_owned()],
        actions: vec!["read".to_owned()],
        purposes: vec!["planning".to_owned()],
        audiences: vec!["local-host".to_owned()],
        actor_entity_ids: vec![entity(10), entity(11)],
        subject_ids: vec![entity(50)],
        participant_ids: vec![entity(20)],
        plugin_id: None,
        principal_roles: vec![AuthorityRoleV1::Actor],
        max_uses: 10,
        budget: 100,
        environment_constraints: vec!["local-only".to_owned()],
    })?;
    let grant = CapabilityGrantV1::try_from_draft(CapabilityGrantDraftV1 {
        grant_id: hash(1),
        grantor: PrincipalRefV1::try_new([1; 16], "local.test")?,
        grantee: AuthorityGranteeV1::Principal(PrincipalRefV1::try_new([2; 16], "local.test")?),
        trust_domain: "local.test".to_owned(),
        scope,
        valid_from_position: Seq::from_u64(1),
        valid_until_position: Seq::from_u64(100),
        parent_grant_id: None,
        delegation_depth: 0,
        max_delegation_depth: 0,
        permitted_delegate_classes: Vec::new(),
        consent_references: vec![hash(8)],
        policy_revision: hash(9),
        issuance_timeline: TimelineId::from_ulid(Ulid::from(30_u128)),
        issuance_seq: Seq::from_u64(1),
        revocation_epoch: 0,
        revocation_fence: None,
        authority_registry_digest: hash(7),
    })?;
    let registry = AuthorityRegistrySnapshotV1::try_new(
        &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        hash(7),
        vec![hash(200)],
        vec![grant.binding_digest()?],
        Vec::new(),
    )?;
    let host = AuthorityPersistenceHostV1::new(&registry);
    store.bind_authority_persistence(host.persistence_binding())?;
    store.issue_capability_grant(host.authorize_grant(&grant)?, &grant)?;
    Ok(())
}

#[test]
fn the_facts_name_the_persons_of_the_local_principal() -> TestResult {
    let mut memory = MemoryStore::new();
    let mut sqlite = SqliteStore::open_in_memory()?;
    issue_root_grant(&mut memory)?;
    issue_root_grant(&mut sqlite)?;
    let stores: [&dyn ResidentKeyStorePortV1; 2] = [&memory, &sqlite];
    for store in stores {
        let actors = |grant| {
            store.resident_start_facts(&ResidentStartQueryV1 {
                holder: ResidentHolderV1::Gateway,
                log_grants: Vec::new(),
                principal_grant: Some(Hash::from_bytes([grant; 32])),
            })
        };
        let named = [10_u128, 11].map(|value| EntityId::from_ulid(Ulid::from(value)));
        assert_eq!(actors(1)?.principal_actors, named);
        assert_eq!(actors(2)?.principal_actors, []);
    }
    Ok(())
}
