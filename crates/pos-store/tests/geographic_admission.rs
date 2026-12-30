use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use crate::failing_keys::{fails_whole, fails_whole_with, KeyedStoreV1};
use pos_core::{
    geo_admission::{
        GeoLocationAdmissionFenceV1, GeoLocationAdmissionInputV1, GeoLocationAdmissionLinkV1,
        GeoLocationAdmissionRequestV1, GeoLocationAdmissionStore, GeoLocationReplayEvidenceV1,
        GeoLocationReplayVerifier,
    },
    AdmissionClock, CanonicalBytes, CoreError, EntityId, ErasureContainmentGateV1, EventStore,
    OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStore, PersonKeyColumnV1, PersonRecordRefV1,
    PersonSealErrorV1, Seq, Timeline, TimelineId, TimelineMeta, WallTime,
    APPEND_IDENTITY_RETENTION_MICROS,
};
use pos_store::memory::MemoryStore;
use pos_store::person_seal::PersonSealerV1;
use pos_store::person_seal_test_support::initial_person_keys;
use pos_store::sqlite::SqliteStore;

trait TestValueExt<T> {
    fn test_ok(self) -> T;
}

impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
    fn test_ok(self) -> T {
        self.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!(
                "unexpected admission fixture error: {error:?}"
            )))
        })
    }
}

impl<T> TestValueExt<T> for Option<T> {
    fn test_ok(self) -> T {
        self.unwrap_or_else(|| {
            std::panic::resume_unwind(Box::new("missing admission fixture value"))
        })
    }
}

trait TestErrorExt<T, E> {
    fn test_err(self) -> E;
}

impl<T: std::fmt::Debug, E> TestErrorExt<T, E> for Result<T, E> {
    fn test_err(self) -> E {
        match self {
            Ok(value) => std::panic::resume_unwind(Box::new(format!(
                "unexpected successful admission fixture value: {value:?}"
            ))),
            Err(error) => error,
        }
    }
}

/// A Timeline owned by `owner`, the only kind that takes their evidence.
fn owned_timeline<S: EventStore>(store: &mut S, name: &str, owner: EntityId) -> Timeline {
    store
        .create_timeline_with_meta(TimelineMeta::root_owned(name, owner))
        .test_ok()
}

/// `SQLite` creates an owned Timeline only behind a bound erasure gate.
fn gated(mut store: SqliteStore) -> SqliteStore {
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    store
}

/// Writes the owned Timeline through its own handle, so that a handle under
/// test can stay unbound while another connection changes the file.
fn owned_timeline_at(path: &str, name: &str, owner: EntityId) -> Timeline {
    owned_timeline(&mut gated(SqliteStore::open(path).test_ok()), name, owner)
}

fn request(
    timeline: TimelineId,
    entity: EntityId,
    dedup: ([u8; 32], [u8; 32]),
) -> GeoLocationAdmissionRequestV1 {
    request_with_epoch(timeline, entity, 10, dedup)
}

fn request_with_epoch(
    timeline: TimelineId,
    entity: EntityId,
    admission_epoch: u64,
    dedup: ([u8; 32], [u8; 32]),
) -> GeoLocationAdmissionRequestV1 {
    request_with_admission_state(
        timeline,
        entity,
        AdmissionState {
            policy: (1, false, admission_epoch),
            ..initial_admission_state()
        },
        dedup,
    )
}

#[derive(Clone, Copy)]
struct AdmissionState {
    binding_revision: u64,
    consent: ([u8; 32], u64, [u8; 32]),
    policy: (u32, bool, u64),
}

fn request_with_admission_state(
    timeline: TimelineId,
    entity: EntityId,
    state: AdmissionState,
    dedup: ([u8; 32], [u8; 32]),
) -> GeoLocationAdmissionRequestV1 {
    GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
        timeline,
        entity,
        CanonicalBytes::from_static(b"existing-v1-geo-location-payload"),
        state.binding_revision,
        state.consent,
        state.policy,
        dedup,
    ))
}

const fn initial_admission_state() -> AdmissionState {
    AdmissionState {
        binding_revision: 7,
        consent: ([1; 32], 8, [2; 32]),
        policy: (1, false, 10),
    }
}

fn pair_state<S>(store: &mut S, timeline: TimelineId, entity: EntityId, state: AdmissionState)
where
    S: OwnTracksEnrollmentStore,
{
    let epoch = state.policy.2.checked_sub(1).test_ok();
    store
        .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
            timeline,
            entity,
            GeoLocationAdmissionFenceV1::new(
                state.binding_revision,
                state.consent,
                (state.policy.0, state.policy.1, epoch),
            ),
            [42; 32],
        ))
        .test_ok();
}

fn replace_state<S>(store: &mut S, timeline: TimelineId, entity: EntityId, state: AdmissionState)
where
    S: OwnTracksEnrollmentStore,
{
    store.revoke_owntracks_enrollment().test_ok();
    pair_state(store, timeline, entity, state);
}

fn assert_admission_contract<S>(store: &mut S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore,
{
    let unfenced_timeline = store.create_timeline("unfenced-geo-admission").test_ok();
    let unfenced_entity = EntityId::new();
    let missing_fence = store
        .admit_geo_location(request(
            unfenced_timeline.id(),
            unfenced_entity,
            ([3; 32], [3; 32]),
        ))
        .test_err();
    assert!(matches!(
        missing_fence,
        pos_core::CoreError::GeographicAdmissionValidationFailed
    ));
    assert!(store
        .read(unfenced_timeline.id(), pos_core::SeqRange::all())
        .test_ok()
        .is_empty());

    let entity = EntityId::new();
    let timeline = owned_timeline(store, "geo-admission", entity);
    pair_state(store, timeline.id(), entity, initial_admission_state());

    let accepted = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_ok();
    assert!(accepted.is_accepted());
    assert!(store
        .read(timeline.id(), pos_core::SeqRange::all())
        .is_err());

    let duplicate = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_ok();
    assert!(duplicate.is_duplicate());
    assert_eq!(duplicate.event_id(), accepted.event_id());

    let conflict = store
        .admit_geo_location(request(timeline.id(), entity, ([6; 32], [5; 32])))
        .test_ok();
    assert!(conflict.is_conflict());

    store.revoke_owntracks_enrollment().test_ok();
    let denied = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_err();
    assert!(matches!(
        denied,
        pos_core::CoreError::GeographicAdmissionValidationFailed
    ));
    assert!(store
        .read(timeline.id(), pos_core::SeqRange::all())
        .is_err());
}

struct SequenceClock(VecDeque<WallTime>);

impl SequenceClock {
    fn new(values: impl IntoIterator<Item = WallTime>) -> Self {
        Self(values.into_iter().collect())
    }
}

impl AdmissionClock for SequenceClock {
    fn now(&mut self) -> Result<WallTime, CoreError> {
        self.0
            .pop_front()
            .ok_or_else(|| CoreError::Storage("test clock exhausted".to_owned()))
    }
}

struct FenceReplacingClock {
    store: SqliteStore,
    timeline: TimelineId,
    entity: EntityId,
    replacement: AdmissionState,
    replaced: Arc<AtomicBool>,
}

impl FenceReplacingClock {
    fn new(
        path: &str,
        timeline: TimelineId,
        entity: EntityId,
        replacement: AdmissionState,
        replaced: Arc<AtomicBool>,
    ) -> Self {
        Self {
            store: SqliteStore::open(path).test_ok(),
            timeline,
            entity,
            replacement,
            replaced,
        }
    }
}

impl AdmissionClock for FenceReplacingClock {
    fn now(&mut self) -> Result<WallTime, CoreError> {
        if !self.replaced.load(Ordering::Relaxed) {
            self.store.revoke_owntracks_enrollment()?;
            pair_state(
                &mut self.store,
                self.timeline,
                self.entity,
                self.replacement,
            );
            self.replaced.store(true, Ordering::Relaxed);
        }
        Ok(WallTime::from_micros(1))
    }
}

struct CountingFixedClock(Arc<AtomicBool>);

impl AdmissionClock for CountingFixedClock {
    fn now(&mut self) -> Result<WallTime, CoreError> {
        self.0.store(true, Ordering::Relaxed);
        Ok(WallTime::from_micros(1))
    }
}

fn assert_expired_dedup_allows_one_new_admission<S>(store: &mut S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore,
{
    let entity = EntityId::new();
    let timeline = owned_timeline(store, "dedup-expiry", entity);
    pair_state(store, timeline.id(), entity, initial_admission_state());
    let first = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_ok();
    let after_expiry = store
        .admit_geo_location(request(timeline.id(), entity, ([6; 32], [5; 32])))
        .test_ok();
    assert!(first.is_accepted());
    assert!(after_expiry.is_accepted());
    assert_ne!(first.event_id(), after_expiry.event_id());
}

fn assert_replaced_fence_rejects_stale_epoch<S>(store: &mut S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore,
{
    let entity = EntityId::new();
    let timeline = owned_timeline(store, "re-pair", entity);
    pair_state(store, timeline.id(), entity, initial_admission_state());
    let stale = request(timeline.id(), entity, ([4; 32], [5; 32]));
    replace_state(
        store,
        timeline.id(),
        entity,
        AdmissionState {
            policy: (1, false, 12),
            ..initial_admission_state()
        },
    );

    assert!(matches!(
        store.admit_geo_location(stale),
        Err(pos_core::CoreError::GeographicAdmissionValidationFailed)
    ));
    assert!(store
        .admit_geo_location(request_with_epoch(
            timeline.id(),
            entity,
            12,
            ([4; 32], [5; 32]),
        ))
        .test_ok()
        .is_accepted());
}

fn assert_each_reconsent_field_rejects_stale_admission<S>(store: &mut S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore,
{
    let initial = initial_admission_state();
    let replacements = [
        AdmissionState {
            binding_revision: 12,
            ..initial
        },
        AdmissionState {
            consent: ([3; 32], 8, [2; 32]),
            ..initial
        },
        AdmissionState {
            consent: ([1; 32], 11, [2; 32]),
            ..initial
        },
        AdmissionState {
            consent: ([1; 32], 8, [4; 32]),
            ..initial
        },
        AdmissionState {
            policy: (2, false, 9),
            ..initial
        },
        AdmissionState {
            policy: (1, false, 10),
            ..initial
        },
    ];
    let replacement_dedups = [
        ([6; 32], [7; 32]),
        ([8; 32], [9; 32]),
        ([10; 32], [11; 32]),
        ([12; 32], [13; 32]),
        ([14; 32], [15; 32]),
        ([16; 32], [17; 32]),
    ];

    for (index, (replacement, dedup)) in
        replacements.into_iter().zip(replacement_dedups).enumerate()
    {
        let entity = EntityId::new();
        let timeline = owned_timeline(store, "re-consent-field", entity);
        pair_state(store, timeline.id(), entity, initial);
        let stale =
            request_with_admission_state(timeline.id(), entity, initial, ([4; 32], [5; 32]));
        let replacement = AdmissionState {
            policy: (
                replacement.policy.0,
                replacement.policy.1,
                12 + u64::try_from(index).test_ok() * 4,
            ),
            ..replacement
        };
        replace_state(store, timeline.id(), entity, replacement);

        assert!(matches!(
            store.admit_geo_location(stale),
            Err(CoreError::GeographicAdmissionValidationFailed)
        ));
        assert!(store
            .admit_geo_location(request_with_admission_state(
                timeline.id(),
                entity,
                replacement,
                dedup,
            ))
            .test_ok()
            .is_accepted());
        store.revoke_owntracks_enrollment().test_ok();
    }
}

fn pair_at_epoch<S>(store: &mut S, timeline: TimelineId, entity: EntityId, epoch: u64)
where
    S: OwnTracksEnrollmentStore,
{
    let state = AdmissionState {
        policy: (1, false, epoch),
        ..initial_admission_state()
    };
    pair_state(store, timeline, entity, state);
}

/// Another person's Timeline and an ownerless one are refused, keep no Event or
/// retry record, and stay readable.
fn assert_only_the_owner_is_admitted<S>(store: &mut S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore,
{
    let person = EntityId::new();
    let dedup = ([4; 32], [5; 32]);
    let another = owned_timeline(store, "another-persons-location", EntityId::new());
    let ownerless = store.create_timeline("ownerless-location").test_ok();
    // Each new pairing raises the admission epoch by two.
    for (timeline, epoch) in [(another, 10), (ownerless, 12)] {
        pair_at_epoch(store, timeline.id(), person, epoch);
        assert!(matches!(
            store.admit_geo_location(request_with_epoch(timeline.id(), person, epoch, dedup)),
            Err(CoreError::GeographicAdmissionValidationFailed)
        ));
        assert!(store
            .read(timeline.id(), pos_core::SeqRange::all())
            .test_ok()
            .is_empty());
        assert_eq!(
            store.get_timeline(timeline.id()).test_ok(),
            Some(timeline.clone())
        );
        store.revoke_owntracks_enrollment().test_ok();
    }

    let own = owned_timeline(store, "own-location", person);
    pair_at_epoch(store, own.id(), person, 14);
    assert!(store
        .admit_geo_location(request_with_epoch(own.id(), person, 14, dedup))
        .test_ok()
        .is_accepted());
}

/// A frozen Timeline takes no location, and only its owner learns that it is
/// frozen.
fn assert_a_frozen_timeline_takes_no_location<S>(store: &mut S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore,
{
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    store.bind_erasure_gate(Arc::clone(&gate)).test_ok();
    let person = EntityId::new();
    let own = owned_timeline(store, "frozen-geo", person);
    pair_state(store, own.id(), person, initial_admission_state());
    assert_eq!(
        store.location_writer_head(own.id(), person).test_ok(),
        Seq::ZERO
    );

    gate.freeze_timeline_for_test(own.id());
    for refusal in [
        store
            .admit_geo_location(request(own.id(), person, ([4; 32], [5; 32])))
            .test_err(),
        store.location_writer_head(own.id(), person).test_err(),
    ] {
        assert!(matches!(refusal, CoreError::ErasureAccessFrozen));
    }
    assert!(matches!(
        store.location_writer_head(own.id(), EntityId::new()),
        Err(CoreError::GeographicAdmissionValidationFailed)
    ));
    assert_eq!(store.protected_logical_head(own.id()).test_ok(), Seq::ZERO);
}

#[test]
fn memory_admission_refuses_a_frozen_timeline() {
    assert_a_frozen_timeline_takes_no_location(&mut MemoryStore::new());
}

#[test]
fn sqlite_admission_refuses_a_frozen_timeline() {
    assert_a_frozen_timeline_takes_no_location(&mut SqliteStore::open_in_memory().test_ok());
}

/// A store no host has bound keeps the gate that refuses.
fn assert_the_default_gate_refuses_a_location<S: GeoLocationAdmissionStore>(
    store: &mut S,
    timeline: TimelineId,
    owner: EntityId,
) {
    assert!(matches!(
        store.location_writer_head(timeline, owner).test_err(),
        CoreError::ErasureContainmentUnavailable
    ));
    assert!(matches!(
        store
            .admit_geo_location(request(timeline, owner, ([4; 32], [5; 32])))
            .test_err(),
        CoreError::ErasureContainmentUnavailable
    ));
}

#[test]
fn memory_admission_refuses_a_store_with_its_default_gate() {
    let mut store = MemoryStore::new();
    let owner = EntityId::new();
    let timeline = owned_timeline(&mut store, "default-gate", owner);
    assert_the_default_gate_refuses_a_location(&mut store, timeline.id(), owner);
}

#[test]
fn sqlite_admission_refuses_a_store_with_its_default_gate() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let owner = EntityId::new();
    let timeline = owned_timeline_at(path, "default-gate", owner);
    let mut store = SqliteStore::open(path).test_ok();
    assert_the_default_gate_refuses_a_location(&mut store, timeline.id(), owner);
}

#[test]
fn memory_admission_refuses_anyone_but_the_owner() {
    let mut store = MemoryStore::default();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    assert_only_the_owner_is_admitted(&mut store);
}

#[test]
fn sqlite_admission_refuses_anyone_but_the_owner() {
    assert_only_the_owner_is_admitted(&mut gated(SqliteStore::open_in_memory().test_ok()));
}

#[test]
fn memory_admission_is_atomic_and_revalidates_before_deduplication() {
    let mut store = MemoryStore::default();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    assert_admission_contract(&mut store);
}

#[test]
fn sqlite_admission_is_atomic_and_revalidates_before_deduplication() {
    let mut store = SqliteStore::open_in_memory().test_ok();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    assert_admission_contract(&mut store);
}

#[test]
fn sqlite_rejects_a_missing_fence_before_consulting_the_admission_clock() {
    let called = Arc::new(AtomicBool::new(false));
    let mut store = SqliteStore::open_with_clock(
        ":memory:",
        Box::new(CountingFixedClock(Arc::clone(&called))),
    )
    .test_ok()
    .with_unbound_open_gate_for_test();
    let timeline = store
        .create_timeline("missing-fence-before-clock")
        .test_ok();

    assert!(matches!(
        store.admit_geo_location(request(timeline.id(), EntityId::new(), ([4; 32], [5; 32]))),
        Err(CoreError::GeographicAdmissionValidationFailed)
    ));
    assert!(!called.load(Ordering::Relaxed));
}

#[test]
fn sqlite_rejects_a_withdrawn_request_before_writing_an_event() {
    let mut store = SqliteStore::open_in_memory().test_ok();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline(&mut store, "withdrawn-request", entity);
    let withdrawn = AdmissionState {
        policy: (1, true, 10),
        ..initial_admission_state()
    };

    assert!(matches!(
        store.admit_geo_location(request_with_admission_state(
            timeline.id(),
            entity,
            withdrawn,
            ([4; 32], [5; 32]),
        )),
        Err(CoreError::GeographicAdmissionValidationFailed)
    ));
    assert!(store
        .read(timeline.id(), pos_core::SeqRange::all())
        .test_ok()
        .is_empty());
}

#[test]
fn sqlite_refuses_to_pair_an_unknown_timeline() {
    let mut store = SqliteStore::open_in_memory().test_ok();
    let timeline = TimelineId::new();

    assert!(matches!(
        store.pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
            timeline,
            EntityId::new(),
            GeoLocationAdmissionFenceV1::new(7, ([1; 32], 8, [2; 32]), (1, false, 9)),
            [42; 32],
        )),
        Err(CoreError::TimelineNotFound(id)) if id == timeline
    ));
}

#[test]
fn sqlite_rechecks_a_revoked_fence_before_committing_geographic_admission() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let mut setup = SqliteStore::open(path).test_ok();
    setup
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline(&mut setup, "recheck-revoked-fence", entity);
    let original_timeline = timeline.clone();
    let revoked = Arc::new(AtomicBool::new(false));
    pair_state(&mut setup, timeline.id(), entity, initial_admission_state());
    drop(setup);

    let mut store = SqliteStore::open_with_clock(
        path,
        Box::new(FenceReplacingClock::new(
            path,
            timeline.id(),
            entity,
            AdmissionState {
                policy: (1, false, 12),
                ..initial_admission_state()
            },
            Arc::clone(&revoked),
        )),
    )
    .test_ok();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let error = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_err();
    assert!(matches!(
        error,
        CoreError::GeographicAdmissionValidationFailed
    ));
    assert!(revoked.load(Ordering::Relaxed));

    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        store.get_timeline(timeline.id()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    let mut reopened = SqliteStore::open(path).test_ok();
    reopened
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    assert!(reopened
        .read(timeline.id(), pos_core::SeqRange::all())
        .test_ok()
        .is_empty());
    assert_eq!(
        reopened.get_timeline(timeline.id()).test_ok(),
        Some(original_timeline)
    );
    assert!(matches!(
        reopened.admit_geo_location(request(timeline.id(), entity, ([6; 32], [7; 32]))),
        Err(CoreError::GeographicAdmissionValidationFailed)
    ));
}

#[test]
fn sqlite_rechecks_a_reconsented_fence_before_committing_geographic_admission() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let mut setup = SqliteStore::open(path).test_ok();
    setup
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline(&mut setup, "recheck-reconsented-fence", entity);
    let original_timeline = timeline.clone();
    let replaced = Arc::new(AtomicBool::new(false));
    pair_state(&mut setup, timeline.id(), entity, initial_admission_state());
    drop(setup);

    let replacement = AdmissionState {
        binding_revision: 12,
        consent: ([3; 32], 11, [4; 32]),
        policy: (2, false, 10),
    };
    let mut store = SqliteStore::open_with_clock(
        path,
        Box::new(FenceReplacingClock::new(
            path,
            timeline.id(),
            entity,
            replacement,
            Arc::clone(&replaced),
        )),
    )
    .test_ok();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    assert!(matches!(
        store.admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32]))),
        Err(CoreError::GeographicAdmissionValidationFailed)
    ));
    assert!(replaced.load(Ordering::Relaxed));
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    assert!(matches!(
        store.get_timeline(timeline.id()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));
    let mut reopened = SqliteStore::open(path).test_ok();
    reopened
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    assert!(reopened
        .read(timeline.id(), pos_core::SeqRange::all())
        .test_ok()
        .is_empty());
    assert_eq!(
        reopened.get_timeline(timeline.id()).test_ok(),
        Some(original_timeline)
    );
}

#[test]
fn memory_expired_geographic_dedup_allows_one_new_admission() {
    let mut store = MemoryStore::with_clock(Box::new(SequenceClock::new([
        WallTime::from_micros(1),
        WallTime::from_micros(APPEND_IDENTITY_RETENTION_MICROS.saturating_add(2)),
    ])))
    .with_unbound_open_gate_for_test();
    assert_expired_dedup_allows_one_new_admission(&mut store);
}

#[test]
fn sqlite_expired_geographic_dedup_allows_one_new_admission() {
    let mut store = gated(
        SqliteStore::open_with_clock(
            ":memory:",
            Box::new(SequenceClock::new([
                WallTime::from_micros(1),
                WallTime::from_micros(APPEND_IDENTITY_RETENTION_MICROS.saturating_add(2)),
            ])),
        )
        .test_ok(),
    );
    assert_expired_dedup_allows_one_new_admission(&mut store);
}

/// An identity has expired at the very moment of its expiry.
fn expiry_moment_clock() -> SequenceClock {
    SequenceClock::new([
        WallTime::from_micros(1),
        WallTime::from_micros(APPEND_IDENTITY_RETENTION_MICROS.saturating_add(1)),
    ])
}

#[test]
fn memory_geographic_dedup_has_expired_at_its_expiry_moment() {
    let clock = Box::new(expiry_moment_clock());
    let mut store = MemoryStore::with_clock(clock).with_unbound_open_gate_for_test();
    assert_expired_dedup_allows_one_new_admission(&mut store);
}

#[test]
fn sqlite_geographic_dedup_has_expired_at_its_expiry_moment() {
    let clock = Box::new(expiry_moment_clock());
    let store = SqliteStore::open_with_clock(":memory:", clock);
    assert_expired_dedup_allows_one_new_admission(&mut gated(store.test_ok()));
}

#[test]
fn memory_replaced_geographic_fence_rejects_stale_epoch() {
    assert_replaced_fence_rejects_stale_epoch(
        &mut MemoryStore::default().with_unbound_open_gate_for_test(),
    );
}

#[test]
fn sqlite_replaced_geographic_fence_rejects_stale_epoch() {
    assert_replaced_fence_rejects_stale_epoch(&mut gated(SqliteStore::open_in_memory().test_ok()));
}

#[test]
fn memory_reconsent_fields_reject_stale_admission() {
    assert_each_reconsent_field_rejects_stale_admission(
        &mut MemoryStore::default().with_unbound_open_gate_for_test(),
    );
}

#[test]
fn sqlite_reconsent_fields_reject_stale_admission() {
    assert_each_reconsent_field_rejects_stale_admission(&mut gated(
        SqliteStore::open_in_memory().test_ok(),
    ));
}

#[test]
fn sqlite_rejects_invalid_or_unreadable_geographic_dedup_records() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline_at(path, "dedup-corruption", entity);
    let mut store = SqliteStore::open(path)
        .test_ok()
        .with_unbound_open_gate_for_test();
    let admission = request(timeline.id(), entity, ([4; 32], [5; 32]));
    pair_state(&mut store, timeline.id(), entity, initial_admission_state());
    assert!(store
        .admit_geo_location(admission.clone())
        .test_ok()
        .is_accepted());
    let inspection = rusqlite::Connection::open(path).test_ok();
    // A sealed intent of one byte, under the Timeline's own key: the record
    // of one value is a CBOR array that holds one byte string.
    let fingerprint: Vec<u8> = inspection
        .query_row(
            "SELECT fingerprint FROM geographic_admission_dedup",
            [],
            |row| row.get(0),
        )
        .test_ok();
    let key = PersonSealerV1::new(initial_person_keys())
        .sqlite_timeline_key(&inspection, timeline.id())
        .test_ok();
    let row_key = [PersonKeyColumnV1::Blob(&fingerprint)];
    let record = PersonRecordRefV1 {
        timeline: timeline.id(),
        table: "geographic_admission_dedup",
        row_key: &row_key,
    };
    let short = key.seal_record(&record, &[0x81, 0x41, 0x01]).test_ok();
    inspection
        .execute(
            "UPDATE geographic_admission_dedup SET sealed = ?1",
            rusqlite::params![short],
        )
        .test_ok();
    assert!(store
        .admit_geo_location(admission.clone())
        .test_err()
        .to_string()
        .contains("invalid intent length"));
    inspection
        .execute_batch("DROP TABLE geographic_admission_dedup")
        .test_ok();
    assert!(store
        .admit_geo_location(admission)
        .test_err()
        .to_string()
        .contains("no such table"));
}

#[test]
fn sqlite_admission_rolls_back_every_artifact_when_link_write_fails() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let mut store = SqliteStore::open(path).test_ok();
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline(&mut store, "rollback-geo-admission", entity);
    pair_state(&mut store, timeline.id(), entity, initial_admission_state());
    let inspection = rusqlite::Connection::open(path).test_ok();
    inspection
        .execute_batch(
            "CREATE TRIGGER deny_geo_link BEFORE INSERT ON geographic_admission_links
             BEGIN SELECT RAISE(ABORT, 'deny geo link'); END;",
        )
        .test_ok();

    assert!(store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .is_err());
    assert!(matches!(
        store.read(timeline.id(), pos_core::SeqRange::all()),
        Err(CoreError::ErasureContainmentUnavailable)
    ));

    for table in [
        "events",
        "geographic_admission_snapshots",
        "geographic_admission_links",
        "geographic_presence",
        "geographic_admission_dedup",
    ] {
        let count: i64 = inspection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .test_ok();
        assert_eq!(count, 0, "{table} must roll back with the admission");
    }
    let head: i64 = inspection
        .query_row(
            "SELECT head_seq FROM timelines WHERE id = ?1",
            [timeline.id().to_string()],
            |row| row.get(0),
        )
        .test_ok();
    assert_eq!(head, 0);
}

#[test]
fn sqlite_rejects_a_preexisting_unlinked_geographic_marker_before_deduplication() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline_at(path, "unlinked-geographic-state", entity);
    let mut store = SqliteStore::open(path)
        .test_ok()
        .with_unbound_open_gate_for_test();
    pair_state(&mut store, timeline.id(), entity, initial_admission_state());
    rusqlite::Connection::open(path)
        .test_ok()
        .execute(
            "INSERT INTO geographic_presence (timeline_id, has_evidence) VALUES (?1, 1)",
            [timeline.id().to_string()],
        )
        .test_ok();

    let error = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_err();
    assert!(matches!(
        error,
        pos_core::CoreError::GeographicAdmissionValidationFailed
    ));
}

#[test]
fn sqlite_rejects_an_orphaned_geographic_snapshot_before_deduplication() {
    let database = tempfile::NamedTempFile::new().test_ok();
    let path = database.path().to_str().test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline_at(path, "orphaned-geographic-snapshot", entity);
    let mut store = SqliteStore::open(path)
        .test_ok()
        .with_unbound_open_gate_for_test();
    pair_state(&mut store, timeline.id(), entity, initial_admission_state());
    rusqlite::Connection::open(path)
        .test_ok()
        .execute(
            "INSERT INTO geographic_admission_snapshots (event_id, snapshot_cbor) VALUES (?1, ?2)",
            ["orphaned-event", "orphaned-snapshot"],
        )
        .test_ok();

    let error = store
        .admit_geo_location(request(timeline.id(), entity, ([4; 32], [5; 32])))
        .test_err();
    assert!(matches!(
        error,
        pos_core::CoreError::GeographicAdmissionValidationFailed
    ));
}

/// A key service that stops at any step of an admission, or of its repeat,
/// leaves the Timeline as it was.
fn assert_admissions_fail_whole<S>(mut store: S)
where
    S: EventStore + GeoLocationAdmissionStore + OwnTracksEnrollmentStore + KeyedStoreV1,
{
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline(&mut store, "stopping-keys", entity).id();
    pair_state(&mut store, timeline, entity, initial_admission_state());
    let head = |store: &S| -> Result<Seq, Box<dyn std::error::Error>> {
        Ok(store.protected_logical_head(timeline)?)
    };
    let admit =
        |store: &mut S| store.admit_geo_location(request(timeline, entity, ([4; 32], [5; 32])));
    for expected in [Seq::from_u64(1), Seq::from_u64(1)] {
        let (_, refused) = fails_whole(&mut store, head, admit).test_ok();
        assert!(!refused.is_empty());
        assert_eq!(head(&store).test_ok(), expected);
    }
}

#[test]
fn a_memory_admission_fails_whole_when_the_key_service_stops() {
    assert_admissions_fail_whole(MemoryStore::new());
}

#[test]
fn a_sqlite_admission_fails_whole_when_the_key_service_stops() {
    assert_admissions_fail_whole(SqliteStore::open_in_memory().test_ok());
}

/// A key that is destroyed, or a service that is down, at any step of a replay
/// check is answered as such and never as bad evidence. Sealed bytes that the
/// key refuses to open are bad evidence.
fn assert_replay_checks_report_key_failures<S>(mut store: S)
where
    S: EventStore
        + GeoLocationAdmissionStore
        + GeoLocationReplayVerifier
        + OwnTracksEnrollmentStore
        + KeyedStoreV1,
{
    store
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
        .test_ok();
    let entity = EntityId::new();
    let timeline = owned_timeline(&mut store, "replay-keys", entity).id();
    pair_state(&mut store, timeline, entity, initial_admission_state());
    let admitted = request(timeline, entity, ([4; 32], [5; 32]));
    let snapshot = admitted.snapshot().clone();
    let payload_hash = pos_crypto::chain::hash_payload(admitted.payload());
    let accepted = store.admit_geo_location(admitted).test_ok();
    let event = accepted.event_id().test_ok();
    let seq = accepted.event_seq().test_ok();
    let link = GeoLocationAdmissionLinkV1::for_snapshot(timeline, event, seq, &snapshot);
    let evidence = GeoLocationReplayEvidenceV1::new(
        timeline,
        event,
        seq,
        payload_hash,
        pos_crypto::chain::hash_payload(link.snapshot_cbor()),
    );
    let head = |store: &S| -> Result<Seq, Box<dyn std::error::Error>> {
        Ok(store.protected_logical_head(timeline)?)
    };
    for (failure, expected) in [
        (
            PersonSealErrorV1::Unavailable,
            CoreError::ErasureContainmentUnavailable,
        ),
        (
            PersonSealErrorV1::KeyNotActive,
            CoreError::ErasureAccessFrozen,
        ),
    ] {
        let verify = |store: &mut S| store.verify_v1_event_snapshot_link(evidence);
        let ((), refused) = fails_whole_with(&mut store, failure, head, verify).test_ok();
        assert!(!refused.is_empty());
        for error in &refused {
            assert_eq!(
                std::mem::discriminant(error),
                std::mem::discriminant(&expected),
                "{error:?}"
            );
        }
    }
    // The last use of the key opens the Event.
    let verify = |store: &mut S| store.verify_v1_event_snapshot_link(evidence);
    let refusal = PersonSealErrorV1::Refused;
    let ((), refused) = fails_whole_with(&mut store, refusal, head, verify).test_ok();
    assert!(matches!(
        refused.last(),
        Some(CoreError::GeographicAdmissionValidationFailed)
    ));
}

#[test]
fn a_memory_replay_check_reports_a_key_failure() {
    assert_replay_checks_report_key_failures(MemoryStore::new());
}

#[test]
fn a_sqlite_replay_check_reports_a_key_failure() {
    assert_replay_checks_report_key_failures(SqliteStore::open_in_memory().test_ok());
}
