//! `SQLite` adapter for Gateway-managed revisions (#304).
//!
//! Three tables sit beside the Gateway mode binding: the stored revisions
//! with their content, the payload-free tombstones erasure leaves, and the
//! idempotency records. A commit is one `BEGIN IMMEDIATE` transaction under
//! `synchronous=FULL` that reads the idempotency record, the persisted mode
//! binding and the resource head, and writes the revision row with the
//! binding it was produced under and its idempotency record together.
//!
//! Erasure deletes the revision row in one such transaction under
//! `secure_delete`, so `SQLite` overwrites the freed content, inserts the
//! tombstone and rewrites the request digest of its idempotency record, which
//! is derived from the content, to a constant; the connection's earlier
//! `secure_delete` setting is restored afterwards. It then asks for a
//! truncating WAL checkpoint so no committed page image of the content stays
//! in the write-ahead log. Its completion
//! evidence and erasure-inventory registration belong to the subject erasure
//! workflow (#309).
//!
//! A `subject` index on the revision table and on the tombstone table serves
//! the enumeration of one subject's keys and the per-subject limit, which a
//! fresh commit checks inside its own transaction.

use pos_core::{
    admit_gateway_revision_v1, ensure_gateway_revision_capacity_v1,
    gateway_revision_erasure_keys_v1, gateway_revision_mode_v1, replay_gateway_revision_v1,
    CoreError, EntityId, GatewayModeBindingRecordV1, GatewayModeProfileRefV1,
    GatewayRevisionCommitV1, GatewayRevisionDraftV1, GatewayRevisionErasurePermitV1,
    GatewayRevisionErrorV1, GatewayRevisionKeyV1, GatewayRevisionKindV1, GatewayRevisionPortV1,
    GatewayRevisionRecordV1, GatewayRevisionStateV1, GatewayRevisionTombstoneV1,
    ERASED_GATEWAY_REVISION_REQUEST_DIGEST,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::num::NonZeroU64;

use crate::resident_keys::person::ensure_sealed_revision;

use super::{
    gateway_mode_binding::{read_binding, sql_integer, SqlEpochV1},
    normalize_schema_sql, sqlite_load_key_registry, SqliteSchemaColumn, SqliteSchemaTable,
    SqliteStore,
};

/// One subject index: its name, its table and its idempotent `CREATE`
/// statement.
struct SubjectIndexV1 {
    name: &'static str,
    create: &'static str,
}

/// The `subject` index of each revision table and of the export seal table,
/// which the enumeration and the per-subject limit read.
const GATEWAY_REVISION_SUBJECT_INDEXES: [SubjectIndexV1; 3] = [
    SubjectIndexV1 {
        name: "idx_gateway_revisions_subject",
        create: "CREATE INDEX IF NOT EXISTS idx_gateway_revisions_subject
    ON gateway_revisions(subject)",
    },
    SubjectIndexV1 {
        name: "idx_gateway_revision_tombstones_subject",
        create: "CREATE INDEX IF NOT EXISTS idx_gateway_revision_tombstones_subject
    ON gateway_revision_tombstones(subject)",
    },
    SubjectIndexV1 {
        name: "idx_gateway_export_seals_subject",
        create: "CREATE INDEX IF NOT EXISTS idx_gateway_export_seals_subject
    ON gateway_export_seals(subject)",
    },
];

/// The three revision tables and the export seal table, created and validated
/// exactly.
pub(super) const GATEWAY_REVISION_SCHEMA_TABLES: &[SqliteSchemaTable] = &[
    SqliteSchemaTable {
        name: "gateway_revisions",
        columns_query: "PRAGMA table_info(gateway_revisions)",
        columns: &[
            SqliteSchemaColumn {
                name: "kind",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "resource_id",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "revision",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "subject",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "digest",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "principal_id",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "mode_profile_id",
                kind: "TEXT",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "mode_profile_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "binding_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "content",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (kind IN (1, 2))",
            "CHECK (length(resource_id) = 16)",
            "CHECK (revision >= 1)",
            "CHECK (length(subject) = 16)",
            "CHECK (length(digest) = 32)",
            "CHECK (length(principal_id) = 16)",
            "CHECK (length(mode_profile_digest) = 32)",
            "CHECK (binding_epoch >= 1)",
            "CHECK (length(content) BETWEEN 1 AND 65536)",
        ],
    },
    SqliteSchemaTable {
        name: "gateway_revision_tombstones",
        columns_query: "PRAGMA table_info(gateway_revision_tombstones)",
        columns: &[
            SqliteSchemaColumn {
                name: "kind",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "resource_id",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "revision",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "subject",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "digest",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (kind IN (1, 2))",
            "CHECK (length(resource_id) = 16)",
            "CHECK (revision >= 1)",
            "CHECK (length(subject) = 16)",
            "CHECK (length(digest) = 32)",
        ],
    },
    SqliteSchemaTable {
        name: "gateway_revision_requests",
        columns_query: "PRAGMA table_info(gateway_revision_requests)",
        columns: &[
            SqliteSchemaColumn {
                name: "principal_id",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "kind",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "key_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "resource_id",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "revision",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "request_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (length(principal_id) = 16)",
            "CHECK (kind IN (1, 2))",
            "CHECK (length(key_digest) = 32)",
            "CHECK (length(resource_id) = 16)",
            "CHECK (revision >= 1)",
            "CHECK (length(request_digest) = 32)",
        ],
    },
    SqliteSchemaTable {
        name: "gateway_export_seals",
        columns_query: "PRAGMA table_info(gateway_export_seals)",
        columns: &[
            SqliteSchemaColumn {
                name: "seal_id",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "subject",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "content",
                kind: "BLOB",
                not_null: false,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (length(seal_id) = 16)",
            "CHECK (length(subject) = 16)",
            "CHECK (content IS NULL OR length(content) BETWEEN 1 AND 4194304)",
        ],
    },
];

/// One step inside a revision transaction: an adapter failure, or the
/// port's own answer.
type RevisionStep<T> = rusqlite::Result<Result<T, GatewayRevisionErrorV1>>;

/// The raw columns of one stored revision: subject, digest, Principal, mode
/// profile ID and digest, binding epoch and content.
type RevisionRowV1 = (
    [u8; 16],
    [u8; 32],
    [u8; 16],
    String,
    [u8; 32],
    SqlEpochV1,
    Vec<u8>,
);

/// The raw columns of one idempotency record: resource, revision and
/// request digest.
type RequestRowV1 = ([u8; 16], SqlEpochV1, [u8; 32]);

/// Collapse an adapter failure into the port's closed unavailable error.
fn settle<T>(step: RevisionStep<T>) -> Result<T, GatewayRevisionErrorV1> {
    step.map_err(|_| GatewayRevisionErrorV1::Unavailable)
        .and_then(std::convert::identity)
}

const fn subject_of(bytes: [u8; 16]) -> EntityId {
    EntityId::from_ulid(ulid::Ulid::from_bytes(bytes))
}

const fn tombstone_of(
    key: GatewayRevisionKeyV1,
    subject: [u8; 16],
    digest: [u8; 32],
) -> GatewayRevisionTombstoneV1 {
    GatewayRevisionTombstoneV1::new(key, subject_of(subject), digest)
}

/// The stored revision of one decoded row; a mode profile reference that
/// is not canonical is an invalid record.
fn present_state(
    key: GatewayRevisionKeyV1,
    row: RevisionRowV1,
) -> Result<GatewayRevisionStateV1, GatewayRevisionErrorV1> {
    let (subject, digest, principal_id, profile_id, profile_digest, epoch, content) = row;
    GatewayModeProfileRefV1::try_new(&profile_id, profile_digest)
        .ok()
        .map(|profile| {
            GatewayRevisionStateV1::Present(GatewayRevisionRecordV1::new(
                tombstone_of(key, subject, digest),
                principal_id,
                GatewayModeBindingRecordV1::new(profile, epoch.0),
                content,
            ))
        })
        .ok_or(GatewayRevisionErrorV1::InvalidRecord)
}

fn key_params(key: GatewayRevisionKeyV1) -> (u8, [u8; 16], i64) {
    (
        key.kind().code(),
        key.resource_id(),
        sql_integer(key.revision().get()),
    )
}

fn read_tombstone(
    conn: &Connection,
    key: GatewayRevisionKeyV1,
) -> rusqlite::Result<Option<GatewayRevisionStateV1>> {
    let (kind, resource_id, revision) = key_params(key);
    conn.query_row(
        "SELECT subject, digest FROM gateway_revision_tombstones
         WHERE kind = ?1 AND resource_id = ?2 AND revision = ?3",
        params![kind, resource_id, revision],
        |row| <([u8; 16], [u8; 32])>::try_from(row),
    )
    .optional()
    .map(|row| {
        row.map(|(subject, digest)| {
            GatewayRevisionStateV1::Erased(tombstone_of(key, subject, digest))
        })
    })
}

/// The state of revision `key`: its stored row, else its tombstone.
fn read_state(
    conn: &Connection,
    key: GatewayRevisionKeyV1,
) -> RevisionStep<Option<GatewayRevisionStateV1>> {
    let (kind, resource_id, revision) = key_params(key);
    conn.query_row(
        "SELECT subject, digest, principal_id, mode_profile_id, mode_profile_digest,
                binding_epoch, content
         FROM gateway_revisions WHERE kind = ?1 AND resource_id = ?2 AND revision = ?3",
        params![kind, resource_id, revision],
        |row| <RevisionRowV1>::try_from(row),
    )
    .optional()
    .and_then(|row| {
        row.map_or_else(
            || read_tombstone(conn, key).map(Ok),
            |row| Ok(present_state(key, row).map(Some)),
        )
    })
}

/// The highest revision of the draft's resource, stored or erased.
fn read_head(
    conn: &Connection,
    draft: &GatewayRevisionDraftV1,
) -> rusqlite::Result<Option<NonZeroU64>> {
    conn.query_row(
        "SELECT MAX(revision) FROM (
             SELECT revision FROM gateway_revisions WHERE kind = ?1 AND resource_id = ?2
             UNION ALL
             SELECT revision FROM gateway_revision_tombstones
             WHERE kind = ?1 AND resource_id = ?2
         )",
        params![draft.idempotency().kind().code(), draft.resource_id()],
        |row| row.get::<_, Option<SqlEpochV1>>(0),
    )
    .map(|head| head.map(|head| head.0))
}

fn read_request(
    conn: &Connection,
    draft: &GatewayRevisionDraftV1,
) -> rusqlite::Result<Option<RequestRowV1>> {
    let request = draft.idempotency();
    conn.query_row(
        "SELECT resource_id, revision, request_digest FROM gateway_revision_requests
         WHERE principal_id = ?1 AND kind = ?2 AND key_digest = ?3",
        params![
            request.principal_id(),
            request.kind().code(),
            request.key_digest()
        ],
        |row| <RequestRowV1>::try_from(row),
    )
    .optional()
}

/// The answer to a retry of a stored request.
fn replay(
    conn: &Connection,
    stored: RequestRowV1,
    draft: &GatewayRevisionDraftV1,
) -> RevisionStep<GatewayRevisionCommitV1> {
    let (resource_id, revision, request_digest) = stored;
    let key = GatewayRevisionKeyV1::new(draft.idempotency().kind(), resource_id, revision.0);
    read_state(conn, key).map(|state| {
        state.and_then(|state| replay_gateway_revision_v1(state, request_digest, draft))
    })
}

fn insert_record(
    conn: &Connection,
    draft: &GatewayRevisionDraftV1,
    record: &GatewayRevisionRecordV1,
) -> rusqlite::Result<()> {
    let tombstone = record.tombstone();
    let (kind, resource_id, revision) = key_params(tombstone.key());
    let mode = record.mode();
    conn.execute(
        "INSERT INTO gateway_revisions
         (kind, resource_id, revision, subject, digest, principal_id, mode_profile_id,
          mode_profile_digest, binding_epoch, content)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            kind,
            resource_id,
            revision,
            tombstone.subject().inner().to_bytes(),
            tombstone.digest(),
            record.principal_id(),
            mode.profile().profile_id(),
            mode.profile().profile_digest(),
            sql_integer(mode.binding_epoch().get()),
            record.content()
        ],
    )
    .and_then(|_| {
        let request = draft.idempotency();
        conn.execute(
            "INSERT INTO gateway_revision_requests
             (principal_id, kind, key_digest, resource_id, revision, request_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                request.principal_id(),
                kind,
                request.key_digest(),
                resource_id,
                revision,
                request.request_digest()
            ],
        )
    })
    .map(drop)
}

/// The number of revision keys of `subject`, stored and erased.
fn subject_key_count(conn: &Connection, subject: EntityId) -> rusqlite::Result<usize> {
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM gateway_revisions WHERE subject = ?1)
              + (SELECT COUNT(*) FROM gateway_revision_tombstones WHERE subject = ?1)",
        params![subject.inner().to_bytes()],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| usize::try_from(count).unwrap_or(usize::MAX))
}

/// Record `draft` as a new revision of a subject that is below its limit.
fn insert_within_limit(
    conn: &Connection,
    draft: &GatewayRevisionDraftV1,
    mode: GatewayModeBindingRecordV1,
) -> RevisionStep<GatewayRevisionCommitV1> {
    subject_key_count(conn, draft.subject()).and_then(|count| {
        match ensure_gateway_revision_capacity_v1(count) {
            Ok(()) => {
                let record = draft.to_record(mode);
                insert_record(conn, draft, &record)
                    .map(|()| Ok(GatewayRevisionCommitV1::Committed(record)))
            }
            Err(error) => Ok(Err(error)),
        }
    })
}

/// Refuses content that isn't a row of `draft` under an active person key,
/// as the registry of the open transaction holds it.
fn sealed_under(
    conn: &Connection,
    draft: &GatewayRevisionDraftV1,
    parent: Option<&GatewayRevisionStateV1>,
) -> Result<(), GatewayRevisionErrorV1> {
    sqlite_load_key_registry(conn)
        .or(Err(GatewayRevisionErrorV1::Unavailable))
        .and_then(|registry| ensure_sealed_revision(&registry.unwrap_or_default(), draft, parent))
}

/// Admit a fresh request under the persisted binding and record it.
fn admit(
    conn: &Connection,
    attached: Option<NonZeroU64>,
    draft: &GatewayRevisionDraftV1,
) -> RevisionStep<GatewayRevisionCommitV1> {
    let binding = read_binding(conn).map(|binding| binding.ok().flatten());
    binding.and_then(
        |binding| match gateway_revision_mode_v1(binding, attached) {
            Ok(mode) => {
                let parent = draft
                    .parent_key()
                    .map_or(Ok(Ok(None)), |key| read_state(conn, key));
                parent.and_then(|parent| {
                    read_head(conn, draft).and_then(|head| {
                        match parent.and_then(|parent| {
                            admit_gateway_revision_v1(draft, parent.as_ref(), head)
                                .and_then(|()| sealed_under(conn, draft, parent.as_ref()))
                        }) {
                            Ok(()) => insert_within_limit(conn, draft, mode),
                            Err(error) => Ok(Err(error)),
                        }
                    })
                })
            }
            Err(error) => Ok(Err(error)),
        },
    )
}

fn commit_in_transaction(
    conn: &Connection,
    attached: Option<NonZeroU64>,
    draft: &GatewayRevisionDraftV1,
) -> RevisionStep<GatewayRevisionCommitV1> {
    read_request(conn, draft).and_then(|stored| {
        stored.map_or_else(
            || admit(conn, attached, draft),
            |stored| replay(conn, stored, draft),
        )
    })
}

fn erase_in_transaction(
    conn: &Connection,
    key: GatewayRevisionKeyV1,
) -> RevisionStep<Option<GatewayRevisionTombstoneV1>> {
    read_state(conn, key).and_then(|state| match state {
        Ok(Some(GatewayRevisionStateV1::Present(record))) => {
            let tombstone = *record.tombstone();
            let (kind, resource_id, revision) = key_params(key);
            conn.execute(
                "DELETE FROM gateway_revisions
                 WHERE kind = ?1 AND resource_id = ?2 AND revision = ?3",
                params![kind, resource_id, revision],
            )
            .and_then(|_| {
                conn.execute(
                    "INSERT INTO gateway_revision_tombstones
                     (kind, resource_id, revision, subject, digest)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        kind,
                        resource_id,
                        revision,
                        tombstone.subject().inner().to_bytes(),
                        tombstone.digest()
                    ],
                )
            })
            .and_then(|_| {
                conn.execute(
                    "UPDATE gateway_revision_requests SET request_digest = ?4
                     WHERE kind = ?1 AND resource_id = ?2 AND revision = ?3",
                    params![
                        kind,
                        resource_id,
                        revision,
                        ERASED_GATEWAY_REVISION_REQUEST_DIGEST
                    ],
                )
            })
            .map(|_| Ok(Some(tombstone)))
        }
        other => Ok(other.map(|state| state.map(|state| *state.tombstone()))),
    })
}

/// Erase every revision of `keys` in the open transaction, in order.
pub(super) fn erase_all_in_transaction(
    conn: &Connection,
    keys: &[GatewayRevisionKeyV1],
) -> RevisionStep<Vec<Option<GatewayRevisionTombstoneV1>>> {
    let mut erased = Vec::with_capacity(keys.len());
    for key in keys {
        match erase_in_transaction(conn, *key)? {
            Ok(tombstone) => erased.push(tombstone),
            Err(error) => return Ok(Err(error)),
        }
    }
    Ok(Ok(erased))
}

/// The revision family of a stored kind code; the table's `CHECK` admits
/// only the two codes.
const fn kind_of(code: u8) -> GatewayRevisionKindV1 {
    if code == GatewayRevisionKindV1::Preference.code() {
        GatewayRevisionKindV1::Preference
    } else {
        GatewayRevisionKindV1::OptionSpec
    }
}

/// The key of one stored row: kind code, resource ID and revision.
const fn key_of((kind, resource_id, revision): (u8, [u8; 16], SqlEpochV1)) -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(kind_of(kind), resource_id, revision.0)
}

/// The keys of the revisions of `subject`, stored and erased, in key order,
/// at most `limit` of them.
fn read_subject_keys(
    conn: &Connection,
    subject: EntityId,
    limit: usize,
) -> rusqlite::Result<Vec<GatewayRevisionKeyV1>> {
    let mut statement = conn.prepare(
        "SELECT kind, resource_id, revision FROM gateway_revisions WHERE subject = ?1
         UNION ALL
         SELECT kind, resource_id, revision FROM gateway_revision_tombstones WHERE subject = ?1
         ORDER BY 1, 2, 3 LIMIT ?2",
    )?;
    let rows = statement.query_map(
        params![
            subject.inner().to_bytes(),
            i64::try_from(limit).unwrap_or(i64::MAX)
        ],
        |row| <(u8, [u8; 16], SqlEpochV1)>::try_from(row),
    )?;
    rows.map(|row| row.map(key_of)).collect()
}

/// Commit a successful step, roll back any other.
///
/// A `COMMIT` that fails, for example on a deferred constraint, leaves the
/// transaction open, so it is rolled back before the failure is returned.
fn finish<T, E>(
    conn: &Connection,
    step: rusqlite::Result<Result<T, E>>,
) -> rusqlite::Result<Result<T, E>> {
    let commit = step.as_ref().is_ok_and(Result::is_ok);
    conn.execute_batch(if commit { "COMMIT" } else { "ROLLBACK" })
        .inspect_err(|_| drop(conn.execute_batch("ROLLBACK")))
        .and(step)
}

/// Run one change as a `BEGIN IMMEDIATE` transaction under
/// `synchronous=FULL` (after `prelude`), then restore the store's
/// `synchronous=NORMAL`.
pub(super) fn durable_transaction<T, E>(
    conn: &Connection,
    prelude: &str,
    body: impl FnOnce(&Connection) -> rusqlite::Result<Result<T, E>>,
) -> rusqlite::Result<Result<T, E>> {
    let step = conn
        .execute_batch(prelude)
        .and_then(|()| conn.execute_batch("PRAGMA synchronous=FULL; BEGIN IMMEDIATE"))
        .and_then(|()| finish(conn, body(conn)));
    drop(conn.execute_batch("PRAGMA synchronous=NORMAL"));
    step
}

/// [`durable_transaction`] for one revision change.
fn revision_transaction<T>(
    conn: &Connection,
    prelude: &str,
    body: impl FnOnce(&Connection) -> RevisionStep<T>,
) -> Result<T, GatewayRevisionErrorV1> {
    settle(durable_transaction(conn, prelude, body))
}

/// The refusal for a subject index that is missing or has other text.
fn incompatible_index(index: &SubjectIndexV1) -> CoreError {
    CoreError::Storage(format!(
        "SQLite index {} is missing or has an incompatible schema",
        index.name
    ))
}

impl SqliteStore {
    fn validate_gateway_revision_tables(&self) -> Result<(), CoreError> {
        GATEWAY_REVISION_SCHEMA_TABLES
            .iter()
            .try_for_each(|table| self.validate_sqlite_schema_table(table))
    }

    fn validate_gateway_revision_index(&self, index: &SubjectIndexV1) -> Result<(), CoreError> {
        self.conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                params![index.name],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Self::into_storage_error)
            .and_then(|sql| {
                let expected = normalize_schema_sql(index.create).replacen("ifnotexists", "", 1);
                sql.is_some_and(|sql| normalize_schema_sql(&sql) == expected)
                    .then_some(())
                    .ok_or_else(|| incompatible_index(index))
            })
    }

    /// Validate the revision tables, then create the subject indexes.
    pub(super) fn prepare_gateway_revision_indexes(&self) -> Result<(), CoreError> {
        self.validate_gateway_revision_tables().and_then(|()| {
            self.conn
                .execute_batch(
                    &GATEWAY_REVISION_SUBJECT_INDEXES
                        .iter()
                        .map(|index| index.create)
                        .collect::<Vec<_>>()
                        .join(";\n"),
                )
                .map_err(Self::into_storage_error)
        })
    }

    pub(super) fn validate_gateway_revision_schema(&self) -> Result<(), CoreError> {
        self.validate_gateway_revision_tables().and_then(|()| {
            GATEWAY_REVISION_SUBJECT_INDEXES
                .iter()
                .try_for_each(|index| self.validate_gateway_revision_index(index))
        })
    }

    /// Run `erase`, which turns `secure_delete` on, then truncate the
    /// write-ahead log and restore the connection's setting.
    pub(super) fn erasing_securely<T>(&mut self, erase: impl FnOnce(&mut Self) -> T) -> T {
        let previous = self
            .conn
            .query_row("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0);
        let erased = erase(self);
        drop(
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())),
        );
        drop(
            self.conn
                .execute_batch(&format!("PRAGMA secure_delete={previous}")),
        );
        erased
    }

    /// Erase `keys` in one `BEGIN IMMEDIATE` transaction under
    /// `secure_delete`, then restore the connection's setting and truncate
    /// the write-ahead log.
    fn erase_revision_keys(
        &mut self,
        keys: &[GatewayRevisionKeyV1],
    ) -> Result<Vec<Option<GatewayRevisionTombstoneV1>>, GatewayRevisionErrorV1> {
        self.erasing_securely(|store| {
            revision_transaction(&store.conn, "PRAGMA secure_delete=ON", |conn| {
                erase_all_in_transaction(conn, keys)
            })
        })
    }

    /// Turn every stored revision of `subject` into its tombstone inside the
    /// caller's transaction, and answer how many there were.
    pub(super) fn tombstone_subject_revisions(&self, subject: EntityId) -> rusqlite::Result<usize> {
        let subject = subject.inner().to_bytes();
        self.conn
            .execute(
                "INSERT INTO gateway_revision_tombstones
                 (kind, resource_id, revision, subject, digest)
                 SELECT kind, resource_id, revision, subject, digest
                 FROM gateway_revisions WHERE subject = ?1",
                params![subject],
            )
            .and_then(|_| {
                self.conn.execute(
                    "UPDATE gateway_revision_requests SET request_digest = ?2
                     WHERE (kind, resource_id, revision) IN
                         (SELECT kind, resource_id, revision
                          FROM gateway_revisions WHERE subject = ?1)",
                    params![subject, ERASED_GATEWAY_REVISION_REQUEST_DIGEST],
                )
            })
            .and_then(|_| {
                self.conn.execute(
                    "DELETE FROM gateway_revisions WHERE subject = ?1",
                    params![subject],
                )
            })
    }
}

impl GatewayRevisionPortV1 for SqliteStore {
    fn commit_gateway_revision(
        &mut self,
        draft: GatewayRevisionDraftV1,
    ) -> Result<GatewayRevisionCommitV1, GatewayRevisionErrorV1> {
        let attached = self.mode_binding_epoch;
        revision_transaction(&self.conn, "", |conn| {
            commit_in_transaction(conn, attached, &draft)
        })
    }

    fn gateway_revision_of_request(
        &mut self,
        draft: &GatewayRevisionDraftV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        settle(read_request(&self.conn, draft).and_then(|stored| {
            stored.map_or(Ok(Ok(None)), |(resource_id, revision, _)| {
                let kind = draft.idempotency().kind();
                let key = GatewayRevisionKeyV1::new(kind, resource_id, revision.0);
                read_state(&self.conn, key).map(|state| {
                    state.and_then(|state| {
                        state.ok_or(GatewayRevisionErrorV1::InvalidRecord).map(Some)
                    })
                })
            })
        }))
    }

    fn load_gateway_revision(
        &self,
        key: GatewayRevisionKeyV1,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        settle(read_state(&self.conn, key))
    }

    fn load_gateway_revision_of(
        &self,
        key: GatewayRevisionKeyV1,
        subject: EntityId,
    ) -> Result<Option<GatewayRevisionStateV1>, GatewayRevisionErrorV1> {
        self.load_gateway_revision(key)
            .map(|state| state.filter(|state| state.tombstone().subject() == subject))
    }

    fn gateway_revisions_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<GatewayRevisionKeyV1>, GatewayRevisionErrorV1> {
        read_subject_keys(&self.conn, subject, maximum.saturating_add(1))
            .map_err(|_| GatewayRevisionErrorV1::Unavailable)
    }

    fn erase_gateway_revision(
        &mut self,
        permit: GatewayRevisionErasurePermitV1,
    ) -> Result<Option<GatewayRevisionTombstoneV1>, GatewayRevisionErrorV1> {
        self.erase_revision_keys(&[permit.key()])
            .map(|mut erased| erased.pop().flatten())
    }

    fn erase_gateway_revisions(
        &mut self,
        permits: Vec<GatewayRevisionErasurePermitV1>,
    ) -> Result<Vec<Option<GatewayRevisionTombstoneV1>>, GatewayRevisionErrorV1> {
        gateway_revision_erasure_keys_v1(&permits).and_then(|keys| self.erase_revision_keys(&keys))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::{GatewayRevisionErasureHostV1, GatewayRevisionKindV1};

    #[test]
    fn erasure_restores_the_connection_secure_delete_setting() {
        fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
            result.unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
            })
        }
        let mut store = ok(SqliteStore::open_in_memory());
        let profile = ok(GatewayModeProfileRefV1::try_new(
            "gateway-mode-local-v1",
            [7; 32],
        ));
        ok(pos_core::GatewayModeBindingPortV1::bind_empty_store_mode(
            &mut store,
            pos_core::GatewayModeBindingHostV1::new().authorize_bind(profile),
        ));
        let subject = EntityId::new();
        let read = ok(pos_core::ResidentKeyStorePortV1::resident_highest_time(
            &store,
        ));
        let epoch = ok(
            pos_core::ResidentKeyStorePortV1::assign_resident_person_key(
                &mut store,
                [8; 16],
                subject,
                pos_core::Hash::from_bytes([8; 32]),
                read,
            ),
        );
        let draft = ok(GatewayRevisionDraftV1::try_new(
            pos_core::GatewayRevisionIdempotencyV1::new(
                [1; 16],
                GatewayRevisionKindV1::Preference,
                [2; 32],
                [3; 32],
            ),
            [4; 16],
            None,
            subject,
            [5; 32],
            vec![6],
        ));
        let key = draft.key();
        let material = ok(pos_crypto::resident::keys::ResidentKeyV1::new(
            [8; 16], [9; 32],
        ));
        let row = ok(pos_crypto::person_record::PersonRowV1::encrypt(
            pos_crypto::person_record::PersonKeyV1 {
                key: &material,
                person: subject,
                epoch,
            },
            key,
            draft.content(),
        ));
        let draft = ok(draft.with_content(row.as_bytes().to_vec()));
        ok(store.commit_gateway_revision(draft));
        let setting = |store: &SqliteStore| {
            ok(store
                .conn
                .query_row("PRAGMA secure_delete", [], |row| row.get::<_, i64>(0)))
        };
        ok(store.conn.execute_batch("PRAGMA secure_delete=0"));
        assert_eq!(setting(&store), 0);
        let erased = ok(store
            .erase_gateway_revision(GatewayRevisionErasureHostV1::new().authorize_erasure(key)));
        assert!(erased.is_some());
        assert_eq!(setting(&store), 0);
    }
}
