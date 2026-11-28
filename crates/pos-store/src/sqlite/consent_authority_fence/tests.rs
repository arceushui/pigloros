#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L6, L8, L9: the leased read snapshot and the leased binding.

use std::cell::Cell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

use pos_core::{
    ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentLeaseGenerationV1,
};

use super::{read_in_consent_snapshot, ConsentSnapshotErrorV1};
use crate::sqlite::SqliteStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Refused<E> = ConsentSnapshotErrorV1<E>;

fn leased(generation: u64) -> Result<ConsentAuthority, Box<dyn std::error::Error>> {
    let generation = ConsentLeaseGenerationV1::new(generation).ok_or("zero generation")?;
    Ok(ConsentAuthority::with_origin(
        ConsentAuthorityOriginV1::Leased(generation),
    ))
}

/// An in-memory store whose generation row holds `generation`.
fn store_at(generation: i64) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let store = SqliteStore::open_in_memory()?;
    store.conn.execute(
        "INSERT INTO gateway_consent_lease (singleton, format_version, generation)
         VALUES (1, 1, ?1)",
        [generation],
    )?;
    Ok(store)
}

/// Run a read that records whether it ran and whether it saw a transaction.
fn probe(
    store: &SqliteStore,
    authority: &ConsentAuthority,
) -> (Result<u8, Refused<&'static str>>, bool, bool) {
    let ran = Cell::new(false);
    let in_transaction = Cell::new(false);
    let result = read_in_consent_snapshot(store, authority, |conn| {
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
        assert_eq!(authority.state(), ConsentAuthorityStateV1::Quarantined);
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
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Quarantined);
    Ok(())
}

#[test]
fn a_quarantined_authority_never_reaches_the_store() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    authority.quarantine();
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
    let authority = ConsentAuthority::new();
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn a_snapshot_that_cannot_start_is_busy_and_retryable() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    store.conn.execute_batch("BEGIN")?;
    assert_eq!(
        probe(&store, &authority),
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Busy)),
            false,
            false
        )
    );
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    store.conn.execute_batch("ROLLBACK")?;
    assert_eq!(probe(&store, &authority), (Ok(7), true, true));
    Ok(())
}

#[test]
fn a_failing_read_is_returned_and_the_snapshot_is_closed() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let result: Result<u8, Refused<&str>> =
        read_in_consent_snapshot(&store, &authority, |_| Err("read failed"));
    assert_eq!(result, Err(Refused::Read("read failed")));
    assert!(store.conn.is_autocommit());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn the_leased_binding_refuses_an_unshared_permit_without_effect() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    let unshared = ConsentAuthority::new().append_permit();
    assert!(store.bind_leased_consent_authority(unshared).is_err());
    let permit = leased(5)?.append_permit();
    assert!(store.bind_leased_consent_authority(permit).is_ok());
    Ok(())
}

#[test]
fn the_leased_binding_accepts_the_same_permit_and_refuses_another() -> TestResult {
    let mut store = SqliteStore::open_in_memory()?;
    let permit = leased(5)?.append_permit();
    assert!(store.bind_leased_consent_authority(permit).is_ok());
    assert!(store.bind_leased_consent_authority(permit).is_ok());
    let other = leased(5)?.append_permit();
    assert!(store.bind_leased_consent_authority(other).is_err());
    Ok(())
}

#[test]
fn a_panicking_read_still_closes_the_snapshot() -> TestResult {
    let store = store_at(3)?;
    let authority = leased(3)?;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        read_in_consent_snapshot::<u8, &str>(&store, &authority, |_| {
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
    let result: Result<u8, Refused<&str>> = read_in_consent_snapshot(&store, &authority, |conn| {
        conn.execute_batch("COMMIT")
            .map(|()| 1)
            .map_err(|_| "commit failed")
    });
    assert_eq!(result, Ok(1));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Quarantined);
    Ok(())
}

#[test]
fn a_stored_value_that_is_not_one_valid_row_fences() -> TestResult {
    // Stored code 0 is the empty table; stored code -1 is a row the table
    // checks would normally refuse, so it is arranged in a table without them.
    let store = SqliteStore::open_in_memory()?;
    store.conn.execute_batch(
        "DROP TABLE gateway_consent_lease;
         CREATE TABLE gateway_consent_lease (singleton, format_version, generation);
         INSERT INTO gateway_consent_lease VALUES (1, 1, 'not an integer');",
    )?;
    let authority = leased(1)?;
    assert_eq!(
        probe(&store, &authority).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Quarantined);
    store
        .conn
        .execute("DELETE FROM gateway_consent_lease", [])?;
    let empty = leased(1)?;
    assert_eq!(
        probe(&store, &empty).0,
        Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced))
    );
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
        assert_eq!(authority.state(), ConsentAuthorityStateV1::Quarantined);
    }
    Ok(())
}
