//! `SQLite` adapter for the host-owned resident key records.
//!
//! One table sits beside the other host-owned records. A port write is one
//! immediate transaction under `synchronous=FULL`.

use std::collections::BTreeMap;

use pos_core::{
    error::CoreError, AppendDedupScope, ConsentAppendPermit, EntityId, ErasureErrorV1,
    ErasureProtectedOperationV1, ErasureReferenceV1, Event, EventDraft, EventStore, KeyIdentityV1,
    KeyRegistryStateV1, PreparedErasureCasV1, ResidentEndCauseV1, ResidentKeyRowV1,
    ResidentKeyStoreErrorV1, SeqRange, StoredErasureManifestV1, TimelineId, WallTime,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    consent_commit_failure, export_seal::erase_subject_seals, finish_immediate_transaction_with,
    finish_transaction, immediate_begin_sql, SqliteSchemaColumn, SqliteSchemaTable, SqliteStore,
};
use crate::resident_keys::person::{
    complete_row, ensure_no_row, registry_failure, stored_registry, ResidentRegistryV1,
};
use crate::resident_keys::{person_epochs, person_row, ResidentHostV1, ResidentRecordsV1};

/// The resident key record table, created and validated exactly.
pub(super) const RESIDENT_KEY_SCHEMA_TABLES: &[SqliteSchemaTable] = &[SqliteSchemaTable {
    name: "resident_records",
    columns_query: "PRAGMA table_info(resident_records)",
    columns: &[
        SqliteSchemaColumn {
            name: "kind",
            kind: "INTEGER",
            not_null: true,
            primary_key: true,
        },
        SqliteSchemaColumn {
            name: "record_key",
            kind: "BLOB",
            not_null: true,
            primary_key: true,
        },
        SqliteSchemaColumn {
            name: "record",
            kind: "BLOB",
            not_null: true,
            primary_key: false,
        },
    ],
    constraints: &["CHECK (kind BETWEEN 0 AND 11)"],
}];

/// A column of the wrong type or length is damage, anything else
/// unavailability.
const fn storage_error(error: &rusqlite::Error) -> ResidentKeyStoreErrorV1 {
    match error {
        rusqlite::Error::InvalidColumnType(..) | rusqlite::Error::FromSqlConversionFailure(..) => {
            ResidentKeyStoreErrorV1::Damaged
        }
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

    fn entries(&self, kind: u8) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ResidentKeyStoreErrorV1> {
        self.0
            .prepare(
                "SELECT record_key, record FROM resident_records
                 WHERE kind = ?1 ORDER BY record_key",
            )
            .and_then(|mut statement| {
                statement
                    .query_map(params![kind], |row| <(Vec<u8>, Vec<u8>)>::try_from(row))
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
    fn erasure_manifests(
        &self,
    ) -> Result<Vec<(ErasureReferenceV1, StoredErasureManifestV1)>, ResidentKeyStoreErrorV1> {
        self.conn
            .prepare(
                "SELECT request_digest, manifest_digest, manifest_cbor FROM erasure_records
                 ORDER BY request_digest",
            )
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| {
                        <([u8; 32], [u8; 32], Vec<u8>)>::try_from(row).map(stored_manifest)
                    })
                    .and_then(Iterator::collect)
            })
            .map_err(|error| storage_error(&error))
    }

    fn timeline_events(&self, timeline: TimelineId) -> Result<Vec<Event>, CoreError> {
        Self::read_opened_on(
            &self.conn,
            &self.sealer(),
            self.hasher.as_ref(),
            timeline,
            SeqRange::all(),
        )
    }
}

fn stored_manifest(
    (request, digest, bytes): ([u8; 32], [u8; 32], Vec<u8>),
) -> (ErasureReferenceV1, StoredErasureManifestV1) {
    let digest = ErasureReferenceV1::from_digest(digest);
    (
        ErasureReferenceV1::from_digest(request),
        StoredErasureManifestV1::from_stored(digest, bytes),
    )
}

/// The registry on the connection of one port write.
struct SqliteResidentRegistry<'a>(&'a SqliteStore);

impl ResidentRegistryV1 for SqliteResidentRegistry<'_> {
    fn registry(&self) -> Result<KeyRegistryStateV1, ResidentKeyStoreErrorV1> {
        stored_registry(self.0)
    }

    fn replace_registry(
        &mut self,
        next: &KeyRegistryStateV1,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        self.0
            .validate_erasure_inventory_data_version()
            .and_then(|()| self.0.save_key_registry_in_transaction(next))
            .map_err(|error| registry_failure(&error))
    }
}

/// End the transaction of a port write.
fn finish_record_write<T>(
    conn: &Connection,
    result: Result<T, ResidentKeyStoreErrorV1>,
) -> Result<T, ResidentKeyStoreErrorV1> {
    finish_transaction(
        conn,
        result,
        |error, _| storage_error(&error),
        |error, _| error,
    )
}

/// End the transaction of a grant ending, with the errors of a consent append.
fn finish_grant_ending<T>(conn: &Connection, result: Result<T, CoreError>) -> Result<T, CoreError> {
    finish_immediate_transaction_with(conn, result, consent_commit_failure)
}

/// Run `effect` in one immediate transaction under `synchronous=FULL`, let
/// `finish` end it, then restore `NORMAL`.
///
/// A failed restore is not reported: the write is already durable.
fn durably<T, E>(
    store: &mut SqliteStore,
    failed: fn(&rusqlite::Error) -> E,
    finish: fn(&Connection, Result<T, E>) -> Result<T, E>,
    effect: impl FnOnce(&mut SqliteStore) -> Result<T, E>,
) -> Result<T, E> {
    let written = store
        .conn
        .execute_batch("PRAGMA synchronous=FULL")
        .and_then(|()| store.conn.execute_batch(immediate_begin_sql()))
        .map_err(|error| failed(&error))
        .and_then(|()| {
            let result = effect(store);
            finish(&store.conn, result)
        });
    drop(store.conn.execute_batch("PRAGMA synchronous=NORMAL"));
    written
}

impl SqliteStore {
    /// The key row of a person on `conn`, inside whatever transaction it holds.
    pub(crate) fn person_key_row_on(
        conn: &Connection,
        person: EntityId,
        epoch: Option<u64>,
    ) -> Result<Option<ResidentKeyRowV1>, CoreError> {
        person_row(&SqliteResidentRecords(conn), person, epoch)
            .map_err(|error| CoreError::Storage(error.to_string()))
    }

    /// The highest data key epoch of every person that has a key row.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] for key records that can't be read.
    pub fn person_key_epochs(&self) -> Result<BTreeMap<EntityId, u64>, CoreError> {
        person_epochs(&SqliteResidentRecords(&self.conn))
            .map_err(|error| CoreError::Storage(error.to_string()))
    }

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
        durably(self, storage_error, finish_record_write, |store| {
            write(&mut SqliteResidentRecords(&store.conn), store)
        })
    }

    /// As [`Self::resident_write`], with the key registry in the transaction.
    fn resident_person_write<T>(
        &mut self,
        write: impl FnOnce(
            &mut SqliteResidentRecords<'_>,
            &mut SqliteResidentRegistry<'_>,
            &Self,
        ) -> Result<T, ResidentKeyStoreErrorV1>,
    ) -> Result<T, ResidentKeyStoreErrorV1> {
        self.resident_write(|records, store| {
            write(records, &mut SqliteResidentRegistry(store), store)
        })
    }

    /// Turn every revision of the person that `choose` answers into its
    /// tombstone and take the content of their export seals in the same
    /// transaction, under `secure_delete`, and answer how many revisions
    /// there were.
    fn tombstone_person_revisions(
        &mut self,
        choose: impl FnOnce(
            &mut SqliteResidentRecords<'_>,
            &mut SqliteResidentRegistry<'_>,
        ) -> Result<Option<EntityId>, ResidentKeyStoreErrorV1>,
    ) -> Result<usize, ResidentKeyStoreErrorV1> {
        self.erasing_securely(|store| {
            store
                .conn
                .execute_batch("PRAGMA secure_delete=ON")
                .or(Err(ResidentKeyStoreErrorV1::Unavailable))
                .and_then(|()| {
                    store.resident_person_write(|records, registry, store| {
                        choose(records, registry).and_then(|person| {
                            person.map_or(Ok(0), |person| {
                                store
                                    .tombstone_subject_revisions(person)
                                    .and_then(|revisions| {
                                        erase_subject_seals(&store.conn, person).map(|_| revisions)
                                    })
                                    .map_err(|error| storage_error(&error))
                            })
                        })
                    })
                })
        })
    }

    fn resident_reading(&mut self) -> Option<WallTime> {
        self.clock.now().ok()
    }

    /// Refuses a change of the record alone for a person key that has a row.
    pub(super) fn ensure_no_resident_person_row(
        &self,
        identity: KeyIdentityV1,
    ) -> Result<(), CoreError> {
        ensure_no_row(&SqliteResidentRecords(&self.conn), identity)
    }

    /// Record a person key's row as destroyed in the caller's transaction.
    pub(super) fn complete_resident_person_row(
        &self,
        identity: KeyIdentityV1,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        complete_row(&mut SqliteResidentRecords(&self.conn), identity)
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
        // The gate fence is taken before `BEGIN IMMEDIATE`.
        self.with_erasure_fence(timeline, ErasureProtectedOperationV1::Append, |store| {
            durably(store, core_storage, finish_grant_ending, |store| {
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
        })
    }
}

crate::resident_keys::resident_key_store_port!(SqliteStore);

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
