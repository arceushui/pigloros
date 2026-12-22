#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L6, L8, L9: the leased consent authority at the store boundary.
//!
//! [`read_in_consent_snapshot`] runs a read, such as a token issuance, inside
//! one deferred read transaction. A schema read starts the snapshot, then the
//! L6 store fence ([`require_current_consent_lease_generation`]) runs as the
//! first data read, so the generation is read in the same snapshot as the data
//! it guards. A fence refusal quarantines the
//! authority. A snapshot that cannot start because of contention at the first
//! read, such as WAL recovery or a checkpoint restart, is retried on the
//! backoff schedule; when all eight attempts met contention it returns `Busy`
//! and leaves the authority serving. A transaction already open on the
//! connection, or any other failure to start, quarantines.
//! A quarantined authority never reaches the store.
//!
//! [`SqliteStore::bind_leased_consent_authority`] is the profile-composition
//! binding: it accepts only a permit whose origin is `Leased`.
//!
//! Everything here stays test-support gated until owner activation (#1438).

use std::time::Duration;

use pos_core::{
    ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1,
    ConsentQuarantineCauseV1, CoreError,
};
use rusqlite::{Connection, ErrorCode};

use super::consent_revocation_writers::BACKOFF_MILLIS;
use super::gateway_consent_lease::require_current_consent_lease_generation;
use super::SqliteStore;

/// Why a read inside the consent snapshot did not produce its value.
#[derive(Debug, Eq, PartialEq)]
pub enum ConsentSnapshotErrorV1<E> {
    /// The authority refused before the read ran.
    Authority(ConsentAuthorityErrorV1),
    /// The read ran inside the fenced snapshot and failed.
    Read(E),
}

/// Run `read` in a fenced read snapshot of `store` (ADR-137 L6, L9).
///
/// A snapshot that cannot start because of contention is retried on the
/// backoff schedule: the first attempt runs at once and attempts 2 to 8 follow a
/// `sleep` of 10, 20, 40, 80, 160, 320 and 640 milliseconds.
///
/// When the store has a bound Gateway consent permit, the authority's permit
/// must equal it, else the authority is quarantined and refused as
/// `LeaseFenced`. A `Leased` authority then re-reads
/// `gateway_consent_lease.generation` and requires it to equal its own; an
/// `Unshared` authority has no generation and is not fenced. The snapshot is
/// always closed again by rolling back; it never commits. `read` holds the raw connection but MUST NOT end the transaction:
/// if it does, the snapshot guard's rollback fails and the authority is
/// quarantined.
///
/// # Errors
/// Returns [`ConsentAuthorityErrorV1::Quarantined`] for a quarantined
/// authority (also when it is quarantined during the read or by the closing
/// rollback, so a quarantined authority never hands out a value, even when
/// the read itself failed),
/// [`ConsentAuthorityErrorV1::Busy`] when all eight snapshot attempts met
/// contention at the first read, such as WAL recovery or a checkpoint restart
/// (the authority stays serving),
/// [`ConsentAuthorityErrorV1::Quarantined`] too when a transaction is already
/// open on the connection, and [`ConsentAuthorityErrorV1::LeaseFenced`]
/// when the authority's permit differs from the permit bound on the store,
/// the generation differs, the row is missing or corrupt, or its read fails;
/// the authority is then quarantined. A failing `read` is returned as
/// [`ConsentSnapshotErrorV1::Read`].
pub fn read_in_consent_snapshot<T, E>(
    store: &SqliteStore,
    authority: &ConsentAuthority,
    sleep: &mut dyn FnMut(Duration),
    read: impl FnOnce(&Connection) -> Result<T, E>,
) -> Result<T, ConsentSnapshotErrorV1<E>> {
    let result = authority
        .serving_append_permit()
        .and_then(|permit| require_bound_permit(store, authority, permit))
        .map_err(ConsentSnapshotErrorV1::Authority)
        .and_then(|()| run_snapshot(&store.conn, authority, sleep, read));
    recheck_serving(authority, result)
}

/// Open the fenced consent snapshot of `store` and leave it open.
///
/// The checks and the backoff are those of [`read_in_consent_snapshot`]. The
/// caller reads on the store's connection, then closes the snapshot with
/// [`end_consent_snapshot`]; the open snapshot holds no borrow of the store.
/// A read that never reaches [`end_consent_snapshot`] leaves the transaction
/// open, and the next snapshot on the connection quarantines the authority.
///
/// # Errors
/// The refusals of [`read_in_consent_snapshot`] before its read runs.
pub fn begin_consent_snapshot(
    store: &SqliteStore,
    authority: &ConsentAuthority,
    sleep: &mut dyn FnMut(Duration),
) -> Result<(), ConsentAuthorityErrorV1> {
    authority
        .serving_append_permit()
        .and_then(|permit| require_bound_permit(store, authority, permit))
        .and_then(|()| open_snapshot(&store.conn, authority, sleep))
        .and_then(|snapshot| fence(&store.conn, authority).map(|()| snapshot.keep_open()))
}

/// Close the snapshot opened by [`begin_consent_snapshot`] by rolling it back.
///
/// A quarantined leased authority still closes its snapshot.
///
/// # Errors
/// [`ConsentAuthorityErrorV1::Quarantined`] when the authority was quarantined
/// during the read or by the closing rollback, and
/// [`ConsentAuthorityErrorV1::LeaseFenced`] for an unshared authority on an
/// owner store; it is quarantined and the open transaction is left alone.
pub fn end_consent_snapshot(
    store: &SqliteStore,
    authority: &ConsentAuthority,
) -> Result<(), ConsentAuthorityErrorV1> {
    if !store.consent_permits.accepts(authority.origin()) {
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        return Err(ConsentAuthorityErrorV1::LeaseFenced);
    }
    drop(SnapshotGuard {
        conn: &store.conn,
        authority,
    });
    authority.require_serving()
}

/// Fence `authority` inside a read transaction the caller already holds on the
/// store's connection, such as a protected effect interval.
///
/// The checks are those of [`read_in_consent_snapshot`] without opening or
/// closing a transaction: the generation row is read on the open transaction,
/// so it shares its snapshot with the data read after it.
///
/// # Errors
/// The refusals of [`read_in_consent_snapshot`] except `Busy`; a connection
/// in autocommit mode is a refusal as `LeaseFenced` for a leased authority.
pub fn require_consent_in_open_transaction(
    store: &SqliteStore,
    authority: &ConsentAuthority,
) -> Result<(), ConsentAuthorityErrorV1> {
    authority
        .serving_append_permit()
        .and_then(|permit| require_bound_permit(store, authority, permit))
        .and_then(|()| fence(&store.conn, authority))
}

/// L8: an authority quarantined during the read, or by a failed rollback,
/// never hands out the value, and a failed read reports the quarantine too.
/// A refusal that already came from the authority is returned unchanged.
fn recheck_serving<T, E>(
    authority: &ConsentAuthority,
    result: Result<T, ConsentSnapshotErrorV1<E>>,
) -> Result<T, ConsentSnapshotErrorV1<E>> {
    if matches!(result, Ok(_) | Err(ConsentSnapshotErrorV1::Read(_))) {
        authority
            .require_serving()
            .map_err(ConsentSnapshotErrorV1::Authority)
            .and(result)
    } else {
        result
    }
}

/// Require the authority's permit to be the permit bound on the store, if one is
/// bound, and leased on an owner store.
///
/// A mismatch (an unshared authority, or another leased one) is a fence
/// refusal: the authority is quarantined and `LeaseFenced` is returned, as for
/// a generation mismatch. Another store with no bound gateway permit accepts any.
fn require_bound_permit(
    store: &SqliteStore,
    authority: &ConsentAuthority,
    permit: ConsentAppendPermit,
) -> Result<(), ConsentAuthorityErrorV1> {
    let permits = &store.consent_permits;
    if permits.accepts(permit.origin()) && permits.gateway().is_none_or(|bound| bound == permit) {
        return Ok(());
    }
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    Err(ConsentAuthorityErrorV1::LeaseFenced)
}

/// Open the snapshot, fence it and run `read`; the snapshot is closed on return.
fn run_snapshot<T, E>(
    conn: &Connection,
    authority: &ConsentAuthority,
    sleep: &mut dyn FnMut(Duration),
    read: impl FnOnce(&Connection) -> Result<T, E>,
) -> Result<T, ConsentSnapshotErrorV1<E>> {
    let _snapshot =
        open_snapshot(conn, authority, sleep).map_err(ConsentSnapshotErrorV1::Authority)?;
    fence(conn, authority)
        .map_err(ConsentSnapshotErrorV1::Authority)
        .and_then(|()| read(conn).map_err(ConsentSnapshotErrorV1::Read))
}

/// Open the snapshot, repeating an attempt that met contention on the backoff schedule.
fn open_snapshot<'a>(
    conn: &'a Connection,
    authority: &'a ConsentAuthority,
    sleep: &mut dyn FnMut(Duration),
) -> Result<SnapshotGuard<'a>, ConsentAuthorityErrorV1> {
    let mut opened = begin_snapshot(conn, authority);
    for millis in BACKOFF_MILLIS {
        if !matches!(opened, Err(ConsentAuthorityErrorV1::Busy)) {
            break;
        }
        sleep(Duration::from_millis(millis));
        opened = begin_snapshot(conn, authority);
    }
    opened
}

/// One snapshot attempt; a failed attempt closes its transaction again.
fn begin_snapshot<'a>(
    conn: &'a Connection,
    authority: &'a ConsentAuthority,
) -> Result<SnapshotGuard<'a>, ConsentAuthorityErrorV1> {
    conn.execute_batch("BEGIN").map_err(|_| {
        // A transaction already open on the connection is a programming error:
        // fail closed. The caller's transaction is left untouched.
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        ConsentAuthorityErrorV1::Quarantined
    })?;
    let snapshot = SnapshotGuard { conn, authority };
    start_snapshot(conn, authority).map(|()| snapshot)
}

/// Begin the read snapshot for real.
///
/// A plain `BEGIN` takes no lock, so the snapshot starts at the first read. A
/// schema read forces it: contention there (`SQLITE_BUSY` or `SQLITE_LOCKED`)
/// is `Busy` and leaves the authority serving; any other failure is not
/// contention, so the authority is quarantined.
fn start_snapshot(
    conn: &Connection,
    authority: &ConsentAuthority,
) -> Result<(), ConsentAuthorityErrorV1> {
    conn.query_row("PRAGMA schema_version", [], |_| Ok(()))
        .map_err(|error| {
            if held_by_another_connection(&error) {
                ConsentAuthorityErrorV1::Busy
            } else {
                authority.quarantine(ConsentQuarantineCauseV1::Unknown);
                ConsentAuthorityErrorV1::Quarantined
            }
        })
}

/// Whether another connection holding the store caused the failure.
fn held_by_another_connection(error: &rusqlite::Error) -> bool {
    error
        .sqlite_error_code()
        .is_some_and(|code| code == ErrorCode::DatabaseBusy || code == ErrorCode::DatabaseLocked)
}

/// Closes the read snapshot on every exit, including a panic in the read.
///
/// A rollback that fails leaves the connection in an unknown state, so the
/// authority is quarantined rather than left to report `Busy` forever.
struct SnapshotGuard<'a> {
    conn: &'a Connection,
    authority: &'a ConsentAuthority,
}

impl SnapshotGuard<'_> {
    /// Leave the transaction open: the caller closes it later.
    const fn keep_open(self) {
        let _kept = std::mem::ManuallyDrop::new(self);
    }
}

impl Drop for SnapshotGuard<'_> {
    fn drop(&mut self) {
        if self.conn.execute_batch("ROLLBACK").is_err() {
            self.authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        }
    }
}

/// Require the store generation of a leased authority, quarantining on refusal.
fn fence(conn: &Connection, authority: &ConsentAuthority) -> Result<(), ConsentAuthorityErrorV1> {
    authority
        .origin()
        .generation()
        .map_or(Ok(()), |generation| {
            require_current_consent_lease_generation(conn, generation).map_err(|_| {
                authority.quarantine(ConsentQuarantineCauseV1::Unknown);
                ConsentAuthorityErrorV1::LeaseFenced
            })
        })
}

impl SqliteStore {
    /// Bind the Gateway consent permit of a profile composition (ADR-137 L8).
    ///
    /// Only a permit whose origin is `Leased` is bound; an `Unshared` permit is
    /// refused with no effect. The binding rules of the plain trait method
    /// otherwise apply: the same permit again is accepted and a different one
    /// is refused.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] for an unshared permit, a different
    /// permit, or when an owner permit is already bound.
    pub fn bind_leased_consent_authority(
        &mut self,
        permit: ConsentAppendPermit,
    ) -> Result<(), CoreError> {
        match permit.origin() {
            ConsentAuthorityOriginV1::Unshared => Err(CoreError::Storage(
                "profile composition binds only a leased consent permit".to_owned(),
            )),
            ConsentAuthorityOriginV1::Leased(_) => self.consent_permits.bind_gateway(permit),
        }
    }

    /// Make the name of `timeline` unreadable as text on the store's own
    /// connection, so a Timeline metadata read fails, for tests.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the row cannot be written.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn plant_unreadable_timeline_name_for_test(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<(), CoreError> {
        self.conn
            .execute(
                "UPDATE timelines SET name = X'FF' WHERE id = ?1",
                [timeline.to_string()],
            )
            .map(drop)
            .map_err(Self::into_storage_error)
    }

    /// Plant the lease generation row on the store's own connection, for tests.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the row cannot be written, such as
    /// when one is already planted.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn plant_consent_lease_generation_for_test(
        &self,
        generation: u32,
    ) -> Result<(), CoreError> {
        self.conn
            .execute(
                "INSERT INTO gateway_consent_lease
                     (singleton, format_version, generation, lease_instance)
                 VALUES (1, 2, ?1, zeroblob(16))",
                [i64::from(generation)],
            )
            .map(drop)
            .map_err(Self::into_storage_error)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
