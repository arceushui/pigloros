//! `SQLite` adapter for the host-owned resident key records.
//!
//! One table sits beside the other host-owned records. A port write is one
//! immediate transaction under `synchronous=FULL`.

use pos_core::{
    error::CoreError, AppendDedupScope, ConsentAppendPermit, EntityId, ErasureErrorV1,
    ErasureReferenceV1, Event, EventDraft, EventStore, PreparedErasureCasV1, ResidentEndCauseV1,
    ResidentKeyStoreErrorV1, SeqRange, TimelineId, WallTime,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    finish_transaction, immediate_begin_sql, SqliteSchemaColumn, SqliteSchemaTable, SqliteStore,
};
use crate::resident_keys::{ResidentHostV1, ResidentRecordsV1};

const fn column(name: &'static str, kind: &'static str, primary_key: bool) -> SqliteSchemaColumn {
    SqliteSchemaColumn {
        name,
        kind,
        not_null: true,
        primary_key,
    }
}

/// The resident key record table, created and validated exactly.
pub(super) const RESIDENT_KEY_SCHEMA_TABLES: &[SqliteSchemaTable] = &[SqliteSchemaTable {
    name: "resident_records",
    columns_query: "PRAGMA table_info(resident_records)",
    columns: &[
        column("kind", "INTEGER", true),
        column("record_key", "BLOB", true),
        column("record", "BLOB", false),
    ],
    constraints: &["CHECK (kind BETWEEN 0 AND 9)"],
}];

/// A column of the wrong type is damage, anything else unavailability.
const fn storage_error(error: &rusqlite::Error) -> ResidentKeyStoreErrorV1 {
    match error {
        rusqlite::Error::InvalidColumnType(..) => ResidentKeyStoreErrorV1::Damaged,
        _ => ResidentKeyStoreErrorV1::Unavailable,
    }
}

fn core_storage(error: &rusqlite::Error) -> CoreError {
    CoreError::Storage(error.to_string())
}

/// The records on one connection, inside whatever transaction it holds.
pub(super) struct SqliteResidentRecords<'a>(pub(super) &'a Connection);

impl ResidentRecordsV1 for SqliteResidentRecords<'_> {
    fn value(&self, kind: u8, key: &[u8]) -> Result<Option<Vec<u8>>, ResidentKeyStoreErrorV1> {
        self.0
            .query_row(
                "SELECT record FROM resident_records WHERE kind = ?1 AND record_key = ?2",
                params![kind, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| storage_error(&error))
    }

    fn values(&self, kind: u8) -> Result<Vec<Vec<u8>>, ResidentKeyStoreErrorV1> {
        self.0
            .prepare("SELECT record FROM resident_records WHERE kind = ?1 ORDER BY record_key")
            .and_then(|mut statement| {
                statement
                    .query_map(params![kind], |row| row.get(0))
                    .and_then(Iterator::collect)
            })
            .map_err(|error| storage_error(&error))
    }

    fn put(&mut self, kind: u8, key: &[u8], value: &[u8]) -> Result<(), ResidentKeyStoreErrorV1> {
        self.0
            .execute(
                "INSERT INTO resident_records (kind, record_key, record) VALUES (?1, ?2, ?3)
                 ON CONFLICT(kind, record_key) DO UPDATE SET record = excluded.record",
                params![kind, key, value],
            )
            .map(drop)
            .map_err(|error| storage_error(&error))
    }

    fn remove(&mut self, kind: u8, key: &[u8]) -> Result<(), ResidentKeyStoreErrorV1> {
        self.0
            .execute(
                "DELETE FROM resident_records WHERE kind = ?1 AND record_key = ?2",
                params![kind, key],
            )
            .map(drop)
            .map_err(|error| storage_error(&error))
    }
}

impl ResidentHostV1 for SqliteStore {
    fn erasure_requests(&self) -> Result<Vec<ErasureReferenceV1>, ResidentKeyStoreErrorV1> {
        self.conn
            .prepare("SELECT request_digest FROM erasure_records ORDER BY request_digest")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| row.get(0).map(ErasureReferenceV1::from_digest))
                    .and_then(Iterator::collect)
            })
            .map_err(|error| storage_error(&error))
    }

    fn timeline_events(&self, timeline: TimelineId) -> Result<Vec<Event>, CoreError> {
        Self::read_unchecked_on(&self.conn, timeline, SeqRange::all())
    }
}

/// Run `effect` in one immediate transaction under `synchronous=FULL`, then
/// restore `NORMAL`.
///
/// A failed restore is not reported: the write is already durable.
fn durably<T, E>(
    store: &mut SqliteStore,
    failed: fn(&rusqlite::Error) -> E,
    effect: impl FnOnce(&mut SqliteStore) -> Result<T, E>,
) -> Result<T, E> {
    let written = store
        .conn
        .execute_batch("PRAGMA synchronous=FULL")
        .and_then(|()| store.conn.execute_batch(immediate_begin_sql()))
        .map_err(|error| failed(&error))
        .and_then(|()| {
            let result = effect(store);
            finish_transaction(
                &store.conn,
                result,
                |error, _| failed(&error),
                |error, _| error,
            )
        });
    drop(store.conn.execute_batch("PRAGMA synchronous=NORMAL"));
    written
}

impl SqliteStore {
    pub(super) fn validate_resident_key_schema(&self) -> Result<(), CoreError> {
        RESIDENT_KEY_SCHEMA_TABLES
            .iter()
            .try_for_each(|table| self.validate_sqlite_schema_table(table))
    }

    /// Read in one savepoint, which also nests in a caller's transaction.
    fn resident_read<T>(
        &self,
        read: impl FnOnce(&SqliteResidentRecords<'_>, &Self) -> Result<T, ResidentKeyStoreErrorV1>,
    ) -> Result<T, ResidentKeyStoreErrorV1> {
        self.conn
            .execute_batch("SAVEPOINT resident_read")
            .map_err(|error| storage_error(&error))?;
        let result = read(&SqliteResidentRecords(&self.conn), self);
        drop(self.conn.execute_batch("RELEASE resident_read"));
        result
    }

    fn resident_write<T>(
        &mut self,
        write: impl FnOnce(&mut SqliteResidentRecords<'_>, &Self) -> Result<T, ResidentKeyStoreErrorV1>,
    ) -> Result<T, ResidentKeyStoreErrorV1> {
        durably(self, storage_error, |store| {
            write(&mut SqliteResidentRecords(&store.conn), store)
        })
    }

    fn resident_reading(&mut self) -> Option<WallTime> {
        self.clock.now().ok()
    }

    /// Note the freeze time in the transaction that `mutation` runs in.
    pub(super) fn note_resident_freeze_time(
        &mut self,
        mutation: &PreparedErasureCasV1,
    ) -> Result<(), ErasureErrorV1> {
        if !crate::resident_keys::freezes(mutation) {
            return Ok(());
        }
        let clock = &mut self.clock;
        crate::resident_keys::note_freeze(
            &mut SqliteResidentRecords(&self.conn),
            mutation.request(),
            || clock.now().ok(),
        )
        .map_err(|_| ErasureErrorV1::ReceiptCommitFailed)
    }

    fn append_resident_ending(
        &mut self,
        timeline: TimelineId,
        draft: &EventDraft,
        room: EntityId,
        cause: ResidentEndCauseV1,
        permit: ConsentAppendPermit,
        cleanup_scope: AppendDedupScope,
    ) -> Result<Vec<Event>, CoreError> {
        let reading = self.resident_reading();
        durably(self, core_storage, |store| {
            crate::resident_keys::note_grant_ending(
                &mut SqliteResidentRecords(&store.conn),
                store,
                timeline,
                draft,
                room,
                cause,
                reading,
            )?;
            store.append_unshared_consent_revocation(
                timeline,
                std::slice::from_ref(draft),
                permit,
                cleanup_scope,
            )
        })
    }
}

crate::resident_keys::resident_key_store_port!(SqliteStore);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
