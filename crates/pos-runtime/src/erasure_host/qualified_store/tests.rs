#![cfg(any(test, feature = "test-support"))]
//! The host over the qualified owner-store view: commands, the consent
//! seams, refusals before an operation began, and the managed close.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pos_core::{
    AppendDedupScope, CanonicalBytes, CoreError, EntityId, EventDraft, Hash, KeyIdentityV1,
    KeyRegistryStateV1, KeyRoleV1, Kind, PublicKey, ResidentKeyStorePortV1,
    TimelineEventEnvelopeV1, TimelineId, TimelineMeta, WallTime,
};
use pos_core::{
    ConsentAuthority, ConsentAuthorityOriginV1, ConsentLeaseGenerationV1, ErasureHostErrorV1,
    ErasureProtectedOperationV1, ErasureRecoveryLimitsV1, EventStore, GatewayModeBindingHostV1,
    GatewayModeBindingPortV1, GatewayModeProfileRefV1,
};
use pos_store::factual_segment_plan::SegmentRolloverV1;
use pos_store::memory::MemoryStore;
use pos_store::owner_store_binding::{release_claimed_identity_for_test, OwnerStoreContextV1};
use pos_store::owner_store_composition::{
    reclaim_retained_connections_for_test, release_retired_roots_in, OwnerStoreRootGuardV1,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
use pos_store::sqlite::qualified_host_store::{QualifiedHostStoreV1, StoreRefusalV1};
use pos_store::sqlite::{
    consent_revocation_signing::ConsentRevocationSigningV1,
    consent_revocation_types::{
        ConsentRevocationOperationIdV1, ConsentRevocationPublishedStateV1,
        ConsentRevocationRequestV1,
    },
    consent_revocation_writers::ConsentRevocationAppendRequestV1,
    SqliteStore,
};
use pos_store::StoreConfig;

use super::super::person_data::PersonDataStoreV1;
use super::super::{
    consent_revocation::ConsentRevocationJournalStoreV1, consent_snapshot::ConsentSnapshotPortV1,
    fence_ready::ErasureFenceReadyPortV1, ErasureCoordinatorCompositionV1, ErasureExecutionHostV1,
    ErasureHostCloseErrorV1, ErasureHostStatusV1, PersonDataSupportV1,
};
use super::QualifiedStorePortV1;

mod second_writer;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";

fn private_directory() -> TestResult<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn prepared_store(directory: &Path, plant: fn(&Path) -> TestResult) -> TestResult {
    let path = directory.join(MAIN);
    bind_profile(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    plant(&path)?;
    install_owner_store_namespace_v1(directory, MAIN)?;
    Ok(())
}

fn bind_profile(path: &Path) -> TestResult {
    let profile = GatewayModeProfileRefV1::try_new("qualified-store-test", [9; 32])?;
    let text = path.to_str().ok_or("path")?;
    SqliteStore::open(text)?
        .bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile))?;
    Ok(())
}

fn plant_pending_row(path: &Path) -> TestResult {
    plant_lease_generation(path)?;
    insert_pending_row(path)
}

fn plant_lease_generation(path: &Path) -> TestResult {
    let text = path.to_str().ok_or("path")?;
    SqliteStore::open(text)?.plant_consent_lease_generation_for_test(1)?;
    Ok(())
}

fn planted_timeline() -> TimelineId {
    TimelineId::from_ulid(ulid::Ulid::from_bytes([0x5a; 16]))
}

fn insert_pending_row(path: &Path) -> TestResult {
    rusqlite::Connection::open(path)?.execute(
        "INSERT INTO consent_revocation_journal
         (journal_seq, operation_id, generation, timeline_id, subject_id, grantee_id,
          grant_seq, requested_fence, binding_digest, state)
         VALUES (1, zeroblob(16), 1, ?1, ?2, ?3, 1, 2, zeroblob(32), 1)",
        rusqlite::params![
            planted_timeline().to_string(),
            EntityId::new().to_string(),
            EntityId::new().to_string()
        ],
    )?;
    Ok(())
}

static OCCUPIED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
static VACATED: std::sync::Condvar = std::sync::Condvar::new();

fn occupy() {
    let mut occupied = OCCUPIED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while *occupied {
        occupied = VACATED
            .wait(occupied)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    *occupied = true;
}

fn vacate() {
    *OCCUPIED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
    VACATED.notify_one();
}

struct Fixture {
    directory: tempfile::TempDir,
    key: [u64; 2],
}

fn identity_of(path: &Path) -> TestResult<[u64; 2]> {
    let metadata = std::fs::metadata(path)?;
    Ok([
        std::os::unix::fs::MetadataExt::dev(&metadata),
        std::os::unix::fs::MetadataExt::ino(&metadata),
    ])
}

impl Drop for Fixture {
    fn drop(&mut self) {
        reclaim_retained_connections_for_test();
        release_retired_roots_in(self.directory.path());
        release_claimed_identity_for_test(self.key);
        vacate();
    }
}

impl Fixture {
    fn new() -> TestResult<Self> {
        Self::build(|_| Ok(()))
    }

    fn with_pending_row() -> TestResult<Self> {
        Self::build(plant_pending_row)
    }

    fn build(plant: fn(&Path) -> TestResult) -> TestResult<Self> {
        occupy();
        let built = private_directory().and_then(|directory| {
            prepared_store(directory.path(), plant)?;
            let key = identity_of(&directory.path().join(MAIN))?;
            Ok(Self { directory, key })
        });
        if built.is_err() {
            vacate();
        }
        built
    }

    fn view(&self) -> TestResult<(QualifiedHostStoreV1, Option<ConsentLeaseGenerationV1>)> {
        compose(self.directory.path())
    }
}

fn compose(
    directory: &Path,
) -> TestResult<(QualifiedHostStoreV1, Option<ConsentLeaseGenerationV1>)> {
    let composed = OwnerStoreRootGuardV1::lock_leased(directory, MAIN)?
        .open(Arc::new(OwnerStoreContextV1::default()))?;
    Ok((
        QualifiedHostStoreV1::new(composed.store, |_| {}),
        composed.generation,
    ))
}

fn open(view: QualifiedHostStoreV1) -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::open_qualified_with_authority(
        view,
        &ErasureCoordinatorCompositionV1::closed(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
}

fn no_sleep(_: Duration) {}

#[test]
fn a_host_over_the_view_serves_its_seams_and_closes() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let mut host = open(view)?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    // The view takes no person key service, so it takes no person's data.
    assert_eq!(host.person_data_support(), PersonDataSupportV1::Refused);
    let timeline = host.command_sender()?.create_timeline("alpha")?;
    let id = timeline.id();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    {
        let mut sender = host.read_sender()?;
        assert!(sender.reads_owner_store());
        let seen = sender.read_in_consent_snapshot(&authority, &mut no_sleep, |store| {
            store.list_timelines().map(|rows| rows.len())
        });
        assert!(matches!(seen, Ok(1)));
        assert_eq!(sender.recorded_timeline_owner(id), Ok(None));
    }
    assert_eq!(
        host.room_request_mac(EntityId::new(), None, &[7; 32]),
        Err(ErasureHostErrorV1::AdapterFailure)
    );
    {
        let mut sender = host.command_sender()?;
        let mut ran = false;
        sender.with_protected_effect_fence(id, ErasureProtectedOperationV1::Read, &mut |_| {
            ran = true;
        })?;
        assert!(ran);
    }
    let journal = host
        .command_sender()?
        .consent_revocation_journal()?
        .ok_or("the view carries a journal")?;
    assert_eq!(journal.verify(generation, &mut no_sleep), Ok(()));
    host.close().map_err(|_| "close")?;
    release_retired_roots_in(fixture.directory.path());
    let (view, _) = fixture.view()?;
    let host = open(view)?;
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    host.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn a_host_refused_before_a_call_began_stays_ready_where_it_can() -> TestResult {
    let mut never_began = 0;
    let mut poisoned = 0;
    for from_call in 1..=40 {
        let fixture = Fixture::new()?;
        let (view, _) = fixture.view()?;
        view.refuse_from_call_for_test(from_call, StoreRefusalV1::Busy);
        let Ok(mut host) = open(view) else {
            continue;
        };
        let outcome = host
            .command_sender()
            .and_then(|mut sender| sender.create_timeline("alpha"));
        let status = host.status();
        let fenced = host.command_sender().and_then(|mut sender| {
            sender.with_protected_effect_fence(
                pos_core::TimelineId::new(),
                ErasureProtectedOperationV1::Read,
                &mut |_| {},
            )
        });
        match (outcome, status, fenced) {
            (Err(ErasureHostErrorV1::RecoveryUnavailable), ErasureHostStatusV1::Ready, _)
            | (_, ErasureHostStatusV1::Ready, Err(ErasureHostErrorV1::RecoveryUnavailable)) => {
                never_began += 1;
            }
            (_, ErasureHostStatusV1::Poisoned, _) => poisoned += 1,
            _ => {}
        }
        host.close().ok();
    }
    assert!(never_began > 0);
    assert!(poisoned > 0);
    Ok(())
}

#[test]
fn a_quarantined_view_leaves_the_connection_retained_at_close() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let mut host = open(view)?;
    let wal = fixture.directory.path().join(format!("{MAIN}-wal"));
    std::fs::rename(&wal, fixture.directory.path().join("moved"))?;
    std::fs::File::create_new(&wal)?;
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600))?;
    assert!(host
        .command_sender()
        .and_then(|mut sender| sender.create_timeline("alpha"))
        .is_err());
    assert_eq!(host.close(), Err(ErasureHostCloseErrorV1::Retained));
    Ok(())
}

#[test]
fn a_standard_host_closes_over_either_store() -> TestResult {
    let memory = ErasureExecutionHostV1::recover_verified_empty(
        Box::new(MemoryStore::new().without_erasure_gate()),
        4,
    )?;
    memory.close().map_err(|_| "close")?;
    let directory = tempfile::tempdir()?;
    let path = directory
        .path()
        .join("standard.sqlite")
        .to_str()
        .map(str::to_owned)
        .ok_or("path")?;
    let sqlite = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    sqlite.close().map_err(|_| "close")?;
    let gateway = ErasureExecutionHostV1::open_gateway_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    gateway.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn the_view_serves_the_fence_and_snapshot_ports_directly() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let frozen = TimelineId::new();
    ErasureFenceReadyPortV1::plant_fence_row_for_test(&view, frozen, 2)?;
    assert!(ErasureFenceReadyPortV1::timeline_has_fence_rows(
        &view, frozen
    )?);
    let malformed = TimelineId::new();
    ErasureFenceReadyPortV1::plant_malformed_fence_row_for_test(&view, malformed, 9)?;
    assert!(ErasureFenceReadyPortV1::timeline_has_fence_rows(&view, malformed).is_err());
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    ConsentSnapshotPortV1::begin_consent_snapshot(&view, &authority, &mut no_sleep)?;
    ConsentSnapshotPortV1::require_consent_in_open_transaction(&view, &authority)?;
    ConsentSnapshotPortV1::end_consent_snapshot(&view, &authority)?;
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn the_view_serves_the_journal_writers_directly() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let request = ConsentRevocationRequestV1 {
        timeline: TimelineId::new(),
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        grant_seq: 1,
    };
    let absent = ConsentRevocationPublishedStateV1::Absent;
    assert!(
        ConsentRevocationJournalStoreV1::begin_consent_revocation_intent(
            &view,
            &request,
            generation,
            absent,
            &mut no_sleep,
        )
        .is_err()
    );
    let sign = |_: &mut KeyRegistryStateV1, _: &TimelineEventEnvelopeV1, _: &CanonicalBytes| {
        Err(CoreError::Storage("unused".to_owned()))
    };
    let signing = ConsentRevocationSigningV1 {
        identity: KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1),
        material_digest: Hash::from_bytes([1; 32]),
        public_verification_key: PublicKey::from_bytes([2; 32]),
        sign: &sign,
    };
    let append = ConsentRevocationAppendRequestV1 {
        timeline: TimelineId::new(),
        draft: EventDraft::new(
            EntityId::new(),
            Kind::new("consent.revoked.v1"),
            CanonicalBytes::from_vec(Vec::new()),
        ),
        permit: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
            .serving_append_permit()?,
        cleanup_scope: AppendDedupScope::from_keyed_hash([0; 32]),
        operation_id: ConsentRevocationOperationIdV1::fresh(),
    };
    assert!(ConsentRevocationJournalStoreV1::append_consent_revocation(
        &view,
        &append,
        &signing,
        generation,
        &mut no_sleep,
    )
    .is_err());
    assert!(
        ConsentRevocationJournalStoreV1::restamp_pending_consent_revocation(
            &view,
            generation,
            &mut no_sleep
        )?
        .is_none()
    );
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn a_busy_refusal_is_reported_once_and_a_quarantine_never() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    view.refuse_from_call_for_test(1, StoreRefusalV1::Busy);
    assert!(view.list_timelines().is_err());
    assert!(QualifiedStorePortV1::take_store_busy(&view));
    assert!(!QualifiedStorePortV1::take_store_busy(&view));
    view.refuse_from_call_for_test(1, StoreRefusalV1::WrongSpan);
    assert!(view.list_timelines().is_err());
    assert!(QualifiedStorePortV1::take_store_busy(&view));
    view.refuse_from_call_for_test(1, StoreRefusalV1::Quarantined);
    assert!(view.list_timelines().is_err());
    assert!(!QualifiedStorePortV1::take_store_busy(&view));
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn a_consent_fence_outside_an_open_transaction_is_refused() -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(generation));
    assert!(ConsentSnapshotPortV1::require_consent_in_open_transaction(&view, &authority).is_err());
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn the_journal_port_restamps_a_pending_row_and_fences_a_stale_generation() -> TestResult {
    let fixture = Fixture::with_pending_row()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let later = ConsentLeaseGenerationV1::new(generation.get() + 1).ok_or("generation")?;
    assert!(
        ConsentRevocationJournalStoreV1::verify_consent_revocation_journal(
            &view,
            later,
            &mut no_sleep
        )
        .is_err()
    );
    let restamped = ConsentRevocationJournalStoreV1::restamp_pending_consent_revocation(
        &view,
        generation,
        &mut no_sleep,
    )?;
    assert_eq!(restamped.map(|(_, _, fence)| fence), Some(2));
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn the_journal_port_lists_the_row_timelines_and_fences_a_stale_generation() -> TestResult {
    let fixture = Fixture::with_pending_row()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let later = ConsentLeaseGenerationV1::new(generation.get() + 1).ok_or("generation")?;
    assert!(
        ConsentRevocationJournalStoreV1::consent_revocation_journal_timelines(
            &view,
            later,
            &mut no_sleep
        )
        .is_err()
    );
    let listed = ConsentRevocationJournalStoreV1::consent_revocation_journal_timelines(
        &view,
        generation,
        &mut no_sleep,
    )?;
    assert_eq!(listed, vec![planted_timeline()]);
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn an_owner_store_view_takes_no_person_key_service() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, _) = fixture.view()?;
    view.hand_person_keys(None)?;
    let refused = view.hand_person_keys(pos_store::person_seal_test_support::initial_person_keys());
    assert!(
        matches!(&refused, Err(CoreError::Storage(why))
            if why == "the owner store view takes no person key service"),
        "{refused:?}"
    );
    let page = PersonDataStoreV1::stored_rows_page(&view, TimelineId::new(), None, 1, 1)?;
    assert_eq!(page.next, None);
    assert!(!page.clear);
    assert!(page.keys.is_empty());
    assert!(PersonDataStoreV1::person_key_epochs(&view)?.is_empty());
    // A permit of another gate reads no names.
    let permit = pos_core::ErasureContainmentGateV1::new_test_open().host_timeline_read_permit();
    assert!(PersonDataStoreV1::timeline_ids_with_name_prefix(&view, &permit, "kind/").is_err());
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn an_owner_store_view_answers_what_a_person_has() -> TestResult {
    let fixture = Fixture::new()?;
    let (mut view, _) = fixture.view()?;
    let gate = Arc::new(pos_core::ErasureContainmentGateV1::new_test_open());
    view.bind_erasure_gate(Arc::clone(&gate))?;
    let person = EntityId::new();
    let meta = TimelineMeta::root_owned("owned", person);
    let owned = view.create_timeline_with_meta(meta)?.id();
    let digest = Hash::from_bytes([1; 32]);
    view.assign_resident_person_key([1; 16], person, digest, WallTime::from_micros(0))?;
    assert_eq!(
        PersonDataStoreV1::person_key_epochs(&view)?,
        BTreeMap::from([(person, 1)])
    );
    let permit = gate.host_timeline_read_permit();
    assert_eq!(
        PersonDataStoreV1::recorded_timeline_owner(&view, &permit, owned)?,
        Some(person)
    );
    let key = PersonDataStoreV1::timeline_person_key(&view, &permit, owned)?;
    assert_eq!(key.map(|key| (key.person, key.epoch)), Some((person, 1)));
    view.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn a_host_over_the_view_takes_the_composition_segment_rollover() -> TestResult {
    let fixture = Fixture::new()?;
    for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
        let (view, _) = fixture.view()?;
        let composition = ErasureCoordinatorCompositionV1::closed().with_segment_rollover(rollover);
        let host = ErasureExecutionHostV1::open_qualified_with_authority(
            view,
            &composition,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        assert_eq!(host.segment_rollover_for_test(), rollover);
        host.close().map_err(|_| "close")?;
        release_retired_roots_in(fixture.directory.path());
    }
    Ok(())
}
