#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L6, L8, L9: the leased read snapshot and the leased binding.

use std::cell::{Cell, RefCell};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::Duration;

use pos_core::{
    ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1,
    ConsentAuthorityStateV1, ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, CoreError,
};

use super::{
    begin_consent_snapshot, end_consent_snapshot, read_in_consent_snapshot,
    require_consent_in_open_transaction, ConsentSnapshotErrorV1,
};
use crate::sqlite::SqliteStore;

const QUARANTINED: ConsentAuthorityStateV1 =
    ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown);

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Refused<E> = ConsentSnapshotErrorV1<E>;

fn no_sleep(_: Duration) {}

fn leased(generation: u64) -> Result<ConsentAuthority, Box<dyn std::error::Error>> {
    let generation = ConsentLeaseGenerationV1::new(generation).ok_or("zero generation")?;
    Ok(ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(
        generation,
    )))
}

/// An in-memory store whose generation row holds `generation`.
fn store_at(generation: i64) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let store = SqliteStore::open_in_memory()?;
    seed_lease(&store, generation)?;
    Ok(store)
}

/// Run a read that records whether it ran and whether it saw a transaction.
fn probe(
    store: &SqliteStore,
    authority: &ConsentAuthority,
) -> (Result<u8, Refused<&'static str>>, bool, bool) {
    let ran = Cell::new(false);
    let in_transaction = Cell::new(false);
    let result = read_in_consent_snapshot(store, authority, &mut no_sleep, |conn| {
        ran.set(true);
        in_transaction.set(!conn.is_autocommit());
        Ok(7)
    });
    (result, ran.get(), in_transaction.get())
}

#[test]
fn a_current_generation_reads_inside_one_snapshot() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    Ok(())
}

#[test]
fn a_different_generation_quarantines_before_the_read() -> TestResult {
    for stored in [2, 4] {
        let store = store_at(stored)?;
        let authority = leased(3)?;
        assert_eq!(
            probe(&store, &authority),
            (
                Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced)),
                false,
                false
            )
        );
        assert!(store.conn.is_autocommit());
        assert_eq!(authority.state(), QUARANTINED);
    }
    Ok(())
}

#[test]
fn a_missing_row_quarantines() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let authority = leased(1)?;
    assert_eq!(
        probe(&store, &authority).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn an_unreadable_generation_quarantines() -> TestResult {
    let store = store_at(3)?;
    store.conn.execute("DROP TABLE gateway_consent_lease", [])?;
    let authority = leased(3)?;
    assert_eq!(
        probe(&store, &authority).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_quarantined_authority_never_reaches_the_store() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        probe(&store, &authority),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined)),
            false,
            false
        )
    );
    Ok(())
}

#[test]
fn a_fenced_authority_stays_quarantined_when_the_row_is_repaired() -> TestResult {
    let store = store_at(2)?;
    let authority = leased(3)?;
    assert_eq!(
        probe(&store, &authority).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
    store
        .conn
        .execute("UPDATE gateway_consent_lease SET generation = 3", [])?;
    assert_eq!(
        probe(&store, &authority).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined))
    );
    Ok(())
}

#[test]
fn an_unshared_authority_reads_without_a_fence() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

/// A file store in rollback-journal mode, so a second connection can lock readers out.
///
/// `DELETE` mode is used only to force a `BUSY`; production runs WAL, where a
/// second connection's exclusive lock does not block readers. The test using
/// this store proves the error classification, not that `Busy` occurs under WAL.
fn file_store(
    generation: i64,
) -> Result<(tempfile::TempDir, String, SqliteStore), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = path_in(&directory)?;
    let store = SqliteStore::open(&path)?;
    configure(&store, generation)?;
    Ok((directory, path, store))
}

fn configure(store: &SqliteStore, generation: i64) -> TestResult {
    seed_lease(store, generation)?;
    force_delete_journal(store)?;
    store.conn.busy_timeout(std::time::Duration::ZERO)?;
    Ok(())
}

fn path_in(directory: &tempfile::TempDir) -> Result<String, Box<dyn std::error::Error>> {
    let path = directory.path().join("fence.db");
    Ok(path.to_str().ok_or("non-UTF-8 path")?.to_owned())
}

fn seed_lease(store: &SqliteStore, generation: i64) -> TestResult {
    store.conn.execute(
        "INSERT INTO gateway_consent_lease (singleton, format_version, generation, lease_instance)
         VALUES (1, 2, ?1, zeroblob(16))",
        [generation],
    )?;
    Ok(())
}

fn force_delete_journal(store: &SqliteStore) -> TestResult {
    let mode = store
        .conn
        .query_row("PRAGMA journal_mode=DELETE", [], |row| {
            row.get::<_, String>(0)
        })?;
    assert_eq!(mode, "delete", "the journal mode switch was ignored");
    Ok(())
}

fn hold_exclusive(path: &str) -> Result<rusqlite::Connection, Box<dyn std::error::Error>> {
    let holder = rusqlite::Connection::open(path)?;
    holder.execute_batch("BEGIN EXCLUSIVE")?;
    Ok(holder)
}

fn deny_pragmas(conn: &mut rusqlite::Connection) -> TestResult {
    conn.authorizer(Some(|context: rusqlite::hooks::AuthContext<'_>| {
        if matches!(context.action, rusqlite::hooks::AuthAction::Pragma { .. }) {
            rusqlite::hooks::Authorization::Deny
        } else {
            rusqlite::hooks::Authorization::Allow
        }
    }))?;
    Ok(())
}

#[test]
fn contention_at_the_first_read_is_busy_and_the_authority_keeps_serving() -> TestResult {
    let (_directory, path, store) = file_store(3)?;
    let authority = leased(3)?;
    let holder = hold_exclusive(&path)?;
    assert_eq!(
        probe(&store, &authority),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Busy)),
            false,
            false
        )
    );
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    holder.execute_batch("ROLLBACK")?;
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    Ok(())
}

type Held = (Result<u8, Refused<&'static str>>, Vec<Duration>);

const SCHEDULE: [u64; 7] = [10, 20, 40, 80, 160, 320, 640];

/// Probe while `holder` locks the store, recording each sleep; `release_after`
/// sleeps release the lock.
fn probe_while_held(
    store: &SqliteStore,
    authority: &ConsentAuthority,
    holder: rusqlite::Connection,
    release_after: usize,
) -> Held {
    let holder = RefCell::new(Some(holder));
    let mut slept = Vec::new();
    let result = read_in_consent_snapshot(
        store,
        authority,
        &mut |pause| {
            slept.push(pause);
            if slept.len() == release_after {
                if let Some(held) = holder.borrow_mut().take() {
                    drop(held);
                }
            }
        },
        |_| Ok(7),
    );
    (result, slept)
}

#[test]
fn contention_is_retried_on_the_fixed_schedule_before_busy() -> TestResult {
    let (_directory, path, store) = file_store(3)?;
    let authority = leased(3)?;
    let (result, slept) = probe_while_held(&store, &authority, hold_exclusive(&path)?, usize::MAX);
    assert_eq!(
        result,
        Err(Refused::Authority(ConsentAuthorityErrorV1::Busy))
    );
    assert_eq!(slept, SCHEDULE.map(Duration::from_millis).to_vec());
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn a_snapshot_that_starts_on_a_later_attempt_reads_and_stops_sleeping() -> TestResult {
    let (_directory, path, store) = file_store(3)?;
    let authority = leased(3)?;
    let (result, slept) = probe_while_held(&store, &authority, hold_exclusive(&path)?, 3);
    assert_eq!(result, Ok(7));
    assert_eq!(slept, [10, 20, 40].map(Duration::from_millis).to_vec());
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn an_uncontended_snapshot_never_sleeps() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let mut slept = 0_u8;
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, &mut |_| slept += 1, |_| Ok(7));
    assert_eq!(result, Ok(7));
    assert_eq!(slept, 0);
    Ok(())
}

#[test]
fn a_failure_that_is_not_contention_is_not_retried() -> TestResult {
    let mut store = store_at(3)?;
    let authority = leased(3)?;
    deny_pragmas(&mut store.conn)?;
    let mut slept = 0_u8;
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, &mut |_| slept += 1, |_| Ok(7));
    assert_eq!(
        result,
        Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined))
    );
    assert_eq!(slept, 0);
    Ok(())
}

#[test]
fn a_transaction_already_open_quarantines_and_is_left_alone() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    store.conn.execute_batch("BEGIN")?;
    assert_eq!(
        probe(&store, &authority),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined)),
            false,
            false
        )
    );
    assert!(!store.conn.is_autocommit());
    assert_eq!(authority.state(), QUARANTINED);
    store.conn.execute_batch("ROLLBACK")?;
    Ok(())
}

#[test]
fn a_snapshot_read_that_fails_without_contention_quarantines() -> TestResult {
    let mut store = store_at(3)?;
    let authority = leased(3)?;
    deny_pragmas(&mut store.conn)?;
    assert_eq!(
        probe(&store, &authority),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined)),
            false,
            false
        )
    );
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_quarantine_during_the_read_refuses_its_value() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let clone = authority.clone();
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, &mut no_sleep, |_| {
            clone.quarantine(ConsentQuarantineCauseV1::Unknown);
            Ok(1)
        });
    assert_eq!(
        result,
        Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined))
    );
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_quarantine_during_a_failing_read_reports_the_quarantine() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let clone = authority.clone();
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, &mut no_sleep, |_| {
            clone.quarantine(ConsentQuarantineCauseV1::Unknown);
            Err("read failed")
        });
    assert_eq!(
        result,
        Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined))
    );
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn a_bound_permit_refuses_an_unshared_authority() -> TestResult {
    let mut store = store_at(3)?;
    store.bind_leased_consent_authority(leased(3)?.serving_append_permit()?)?;
    let unshared = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    assert_eq!(
        probe(&store, &unshared),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced)),
            false,
            false
        )
    );
    assert_eq!(unshared.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_bound_permit_refuses_another_leased_authority_of_the_same_generation() -> TestResult {
    let mut store = store_at(3)?;
    let bound = leased(3)?;
    store.bind_leased_consent_authority(bound.serving_append_permit()?)?;
    let other = leased(3)?;
    assert_eq!(
        probe(&store, &other),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced)),
            false,
            false
        )
    );
    assert_eq!(other.state(), QUARANTINED);
    assert_eq!(probe(&store, &bound), (Ok(7), true, true));
    assert_eq!(bound.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn a_failing_read_is_returned_and_the_snapshot_is_closed() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, &mut no_sleep, |_| Err("read failed"));
    assert_eq!(result, Err(Refused::Read("read failed")));
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn the_leased_binding_refuses_an_unshared_permit_without_effect() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    let unshared =
        ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).serving_append_permit()?;
    let refused = store.bind_leased_consent_authority(unshared);
    assert!(matches!(
        refused,
        Err(CoreError::Storage(message)) if message == crate::UNLEASED_PERMIT_REFUSAL
    ));
    let permit = leased(5)?.serving_append_permit()?;
    assert!(store.bind_leased_consent_authority(permit).is_ok());
    Ok(())
}

#[test]
fn the_leased_binding_accepts_the_same_permit_and_refuses_another() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    let permit = leased(5)?.serving_append_permit()?;
    assert!(store.bind_leased_consent_authority(permit).is_ok());
    assert!(store.bind_leased_consent_authority(permit).is_ok());
    let other = leased(5)?.serving_append_permit()?;
    assert!(store.bind_leased_consent_authority(other).is_err());
    Ok(())
}

#[test]
fn a_panicking_read_still_closes_the_snapshot() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        read_in_consent_snapshot::<u8, &str>(&store, &authority, &mut no_sleep, |_| {
            resume_unwind(Box::new("read panicked"))
        })
        .is_ok()
    }));
    assert!(outcome.is_err());
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    Ok(())
}

#[test]
fn a_rollback_that_fails_quarantines_the_authority() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, &mut no_sleep, |conn| {
            conn.execute_batch("COMMIT")
                .map(|()| 1)
                .map_err(|_| "commit failed")
        });
    assert_eq!(
        result,
        Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined))
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_stored_value_that_is_not_one_valid_row_fences() -> TestResult {
    // The real table's CHECKs refuse a text generation, so this table has none
    // and holds the text 'not an integer', which READ_GENERATION_SQL maps to -1.
    // The empty-table case is covered by a_missing_row_quarantines.
    let store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch(
        "DROP TABLE gateway_consent_lease;
         CREATE TABLE gateway_consent_lease
             (singleton, format_version, generation, lease_instance);
         INSERT INTO gateway_consent_lease VALUES (1, 2, 'not an integer', zeroblob(16));",
    )?;
    let authority = leased(1)?;
    assert_eq!(
        probe(&store, &authority).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn generations_at_the_signed_boundary_compare_exactly() -> TestResult {
    let store = store_at(i64::MAX)?;
    let at_max = leased(i64::MAX.unsigned_abs())?;
    assert_eq!(probe(&store, &at_max), (Ok(7), true, true));
    for request in [i64::MAX.unsigned_abs() + 1, u64::MAX] {
        let authority = leased(request)?;
        assert_eq!(
            probe(&store, &authority),
            (
                Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced)),
                false,
                false
            )
        );
        assert_eq!(authority.state(), QUARANTINED);
    }
    Ok(())
}

#[test]
fn a_planted_lease_generation_fences_a_snapshot_and_plants_once() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    store.plant_consent_lease_generation_for_test(3)?;
    assert!(store.plant_consent_lease_generation_for_test(3).is_err());
    assert_eq!(probe(&store, &leased(3)?).0, Ok(7));
    assert_eq!(
        probe(&store, &leased(4)?).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
    Ok(())
}

#[test]
fn an_unreadable_timeline_name_fails_the_timeline_metadata_read_only() -> TestResult {
    use pos_core::store::EventStore;
    use pos_core::{CoreError, ErasureContainmentGateV1};
    let mut store = SqliteStore::open_in_memory()?;
    store.bind_erasure_gate(std::sync::Arc::new(
        ErasureContainmentGateV1::new_test_open(),
    ))?;
    let timeline = store.create_timeline("named")?.id();
    assert!(store.get_timeline(timeline)?.is_some());
    store.plant_unreadable_timeline_name_for_test(timeline)?;
    let failed = store.get_timeline(timeline);
    assert!(
        matches!(failed, Err(CoreError::Storage(message)) if message.contains("Invalid column type"))
    );
    Ok(())
}

fn begin(store: &SqliteStore, authority: &ConsentAuthority) -> Result<(), ConsentAuthorityErrorV1> {
    begin_consent_snapshot(store, authority, &mut no_sleep)
}

#[test]
fn an_opened_snapshot_stays_open_until_it_is_ended() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    assert_eq!(begin(&store, &authority), Ok(()));
    assert!(!store.conn.is_autocommit());
    assert_eq!(end_consent_snapshot(&store, &authority), Ok(()));
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn an_opened_snapshot_is_refused_for_a_different_generation() -> TestResult {
    let store = store_at(2)?;
    let authority = leased(3)?;
    assert_eq!(
        begin(&store, &authority),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn an_opened_snapshot_is_refused_for_a_quarantined_authority() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        begin(&store, &authority),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert!(store.conn.is_autocommit());
    Ok(())
}

fn store_bound_to_a_leased_authority(
    generation: i64,
) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let mut store = store_at(generation)?;
    store.bind_leased_consent_authority(bound_permit(generation)?)?;
    Ok(store)
}

fn bound_permit(generation: i64) -> Result<ConsentAppendPermit, Box<dyn std::error::Error>> {
    Ok(leased(u64::try_from(generation)?)?.serving_append_permit()?)
}

#[test]
fn an_opened_snapshot_is_refused_for_a_permit_other_than_the_bound_one() -> TestResult {
    let store = store_bound_to_a_leased_authority(3)?;
    let other = leased(3)?;
    assert_eq!(
        begin(&store, &other),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert!(store.conn.is_autocommit());
    assert_eq!(other.state(), QUARANTINED);
    Ok(())
}

#[test]
fn contention_refuses_an_opened_snapshot_as_busy_and_leaves_it_serving() -> TestResult {
    let (_directory, path, store) = file_store(3)?;
    let authority = leased(3)?;
    let holder = hold_exclusive(&path)?;
    assert_eq!(
        begin(&store, &authority),
        Err(ConsentAuthorityErrorV1::Busy)
    );
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    holder.execute_batch("ROLLBACK")?;
    assert_eq!(begin(&store, &authority), Ok(()));
    assert_eq!(end_consent_snapshot(&store, &authority), Ok(()));
    Ok(())
}

#[test]
fn an_owner_store_refuses_an_unshared_end_and_keeps_the_transaction() -> TestResult {
    let mut store = store_at(3)?;
    let authority = leased(3)?;
    assert_eq!(begin(&store, &authority), Ok(()));
    store.consent_permits.require_leased_gateway();
    let unshared = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    assert_eq!(
        end_consent_snapshot(&store, &unshared),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(unshared.state(), QUARANTINED);
    assert!(!store.conn.is_autocommit());
    assert_eq!(end_consent_snapshot(&store, &authority), Ok(()));
    Ok(())
}

#[test]
fn ending_a_snapshot_reports_a_quarantine_that_happened_during_the_read() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    assert_eq!(begin(&store, &authority), Ok(()));
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        end_consent_snapshot(&store, &authority),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert!(store.conn.is_autocommit());
    Ok(())
}

#[test]
fn ending_a_snapshot_whose_rollback_fails_quarantines_the_authority() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    assert_eq!(begin(&store, &authority), Ok(()));
    store.conn.execute_batch("COMMIT")?;
    assert_eq!(
        end_consent_snapshot(&store, &authority),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

fn open_transaction(store: &SqliteStore) -> TestResult {
    store.conn.execute_batch("BEGIN")?;
    Ok(())
}

fn require(
    store: &SqliteStore,
    authority: &ConsentAuthority,
) -> Result<(), ConsentAuthorityErrorV1> {
    require_consent_in_open_transaction(store, authority)
}

#[test]
fn an_open_transaction_is_fenced_at_the_stored_generation_and_stays_open() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    open_transaction(&store)?;
    assert_eq!(require(&store, &authority), Ok(()));
    assert!(!store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn an_open_transaction_sees_a_generation_changed_inside_it() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    open_transaction(&store)?;
    assert_eq!(require(&store, &authority), Ok(()));
    store
        .conn
        .execute("UPDATE gateway_consent_lease SET generation = 4", [])?;
    assert_eq!(
        require(&store, &authority),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn an_open_transaction_is_refused_for_another_generation() -> TestResult {
    let store = store_at(2)?;
    let authority = leased(3)?;
    open_transaction(&store)?;
    assert_eq!(
        require(&store, &authority),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn an_open_transaction_is_refused_for_a_permit_other_than_the_bound_one() -> TestResult {
    let store = store_bound_to_a_leased_authority(3)?;
    let other = leased(3)?;
    open_transaction(&store)?;
    assert_eq!(
        require(&store, &other),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(other.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_connection_outside_a_transaction_fences_a_leased_authority() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    assert_eq!(
        require(&store, &authority),
        Err(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_quarantined_authority_is_refused_in_an_open_transaction() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    open_transaction(&store)?;
    assert_eq!(
        require(&store, &authority),
        Err(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}

#[test]
fn an_unshared_authority_is_served_in_an_open_transaction() -> TestResult {
    let store = store_at(3)?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    open_transaction(&store)?;
    assert_eq!(require(&store, &authority), Ok(()));
    Ok(())
}
