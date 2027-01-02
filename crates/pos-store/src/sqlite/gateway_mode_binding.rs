//! `SQLite` adapter for the persistent Gateway execution-mode binding
//! (ADR-134 §8).
//!
//! Three tables sit beside `authority_state` and `authority_denials`:
//! the singleton current binding, its immutable history (one row per epoch)
//! and the permanent commit-epoch evidence of every Event range committed on
//! a bound store. Each binding change is one `BEGIN IMMEDIATE` transaction
//! committed under `synchronous=FULL`.
//!
//! [`record_commit_epoch_in_transaction`] is the adapter's one append choke
//! point: every production `INSERT INTO events` path calls it inside the
//! transaction that inserts the Event rows, with the epoch attached to the
//! writing adapter instance.

use std::{collections::BTreeSet, num::NonZeroU64};

use pos_core::{
    commit_epoch_for_append_v1, error::CoreError, GatewayModeBindPermitV1,
    GatewayModeBindingErrorV1, GatewayModeBindingHistoryEntryV1, GatewayModeBindingKindV1,
    GatewayModeBindingPortV1, GatewayModeBindingRecordV1, GatewayModeMigrationPermitV1,
    GatewayModeProfileRefV1, GatewayModeRotationPermitV1, Seq, TimelineId,
};
use rusqlite::{
    params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
    Connection, OptionalExtension,
};

use super::{SqliteSchemaColumn, SqliteSchemaTable, SqliteStore};

/// The three mode-binding tables, created and validated exactly.
pub(super) const GATEWAY_MODE_SCHEMA_TABLES: &[SqliteSchemaTable] = &[
    SqliteSchemaTable {
        name: "gateway_mode_binding",
        columns_query: "PRAGMA table_info(gateway_mode_binding)",
        columns: &[
            SqliteSchemaColumn {
                name: "singleton",
                kind: "INTEGER",
                not_null: false,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "binding_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "profile_id",
                kind: "TEXT",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "profile_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (singleton = 1)",
            "CHECK (binding_epoch >= 1)",
            "CHECK (length(profile_digest) = 32)",
        ],
    },
    SqliteSchemaTable {
        name: "gateway_mode_binding_history",
        columns_query: "PRAGMA table_info(gateway_mode_binding_history)",
        columns: &[
            SqliteSchemaColumn {
                name: "binding_epoch",
                kind: "INTEGER",
                not_null: false,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "profile_id",
                kind: "TEXT",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "profile_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "kind",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (length(profile_digest) = 32)",
            "CHECK (kind IN (1, 2, 3))",
        ],
    },
    SqliteSchemaTable {
        name: "gateway_mode_commit_epochs",
        columns_query: "PRAGMA table_info(gateway_mode_commit_epochs)",
        columns: &[
            SqliteSchemaColumn {
                name: "timeline_id",
                kind: "TEXT",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "first_local_seq",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "last_local_seq",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "binding_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &[
            "CHECK (last_local_seq >= first_local_seq)",
            "CHECK (binding_epoch >= 1)",
        ],
    },
];

/// Records whose presence makes a store populated: Events and Timelines,
/// authority grants and denial evidence, the `OwnTracks` enrollment, and
/// Fork-admission authority, admissions and Principal-owner bindings. Tables
/// that a fresh open or erasure recovery fills (for example the Fork delivery
/// fence counter) are deliberately absent.
const POPULATED_STORE_SQL: &str = "SELECT EXISTS (SELECT 1 FROM timelines)
     OR EXISTS (SELECT 1 FROM authority_state)
     OR EXISTS (SELECT 1 FROM authority_denials)
     OR EXISTS (SELECT 1 FROM owntracks_enrollment)
     OR EXISTS (SELECT 1 FROM fork_admission_authority)
     OR EXISTS (SELECT 1 FROM fork_admissions)
     OR EXISTS (SELECT 1 FROM fork_principal_owner_bindings)";

/// A stored binding epoch: an `SQLite` integer of at least 1.
pub(super) struct SqlEpochV1(pub(super) NonZeroU64);

impl FromSql for SqlEpochV1 {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        i64::column_result(value).and_then(|stored| {
            u64::try_from(stored)
                .ok()
                .and_then(NonZeroU64::new)
                .map(Self)
                .ok_or(FromSqlError::OutOfRange(stored))
        })
    }
}

/// The `SQLite` integer of a `u64` value; values beyond `i64::MAX` saturate
/// and are refused by the column checks or later reads.
pub(super) fn sql_integer(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// One raw `gateway_mode_binding` or history row before identifier checks.
struct BindingRowV1 {
    epoch: NonZeroU64,
    profile_id: String,
    profile_digest: [u8; 32],
}

impl BindingRowV1 {
    fn record(self) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        GatewayModeProfileRefV1::try_new(&self.profile_id, self.profile_digest)
            .map(|profile| GatewayModeBindingRecordV1::new(profile, self.epoch))
    }
}

pub(super) type BindingStep<T> = rusqlite::Result<Result<T, GatewayModeBindingErrorV1>>;

/// Collapse an adapter failure into the port's closed unavailable error.
fn settle<T>(step: BindingStep<T>) -> Result<T, GatewayModeBindingErrorV1> {
    step.map_err(|_| GatewayModeBindingErrorV1::Unavailable)
        .and_then(std::convert::identity)
}

/// Decode columns 0 to 2 of a binding or history row.
fn binding_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BindingRowV1> {
    row.get::<_, SqlEpochV1>(0).and_then(|epoch| {
        row.get(1).and_then(|profile_id| {
            row.get(2).map(|profile_digest| BindingRowV1 {
                epoch: epoch.0,
                profile_id,
                profile_digest,
            })
        })
    })
}

fn read_binding_row(conn: &Connection) -> rusqlite::Result<Option<BindingRowV1>> {
    conn.query_row(
        "SELECT binding_epoch, profile_id, profile_digest FROM gateway_mode_binding
         WHERE singleton = 1",
        [],
        binding_row,
    )
    .optional()
}

pub(super) fn read_binding(conn: &Connection) -> BindingStep<Option<GatewayModeBindingRecordV1>> {
    read_binding_row(conn).map(|row| row.map(BindingRowV1::record).transpose())
}

fn store_is_populated(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(POPULATED_STORE_SQL, [], |row| row.get(0))
}

/// Replace the current binding and append its history row.
fn write_binding(
    conn: &Connection,
    profile: &GatewayModeProfileRefV1,
    epoch: NonZeroU64,
    kind: GatewayModeBindingKindV1,
) -> rusqlite::Result<GatewayModeBindingRecordV1> {
    let digest = profile.profile_digest();
    conn.execute(
        "INSERT INTO gateway_mode_binding (singleton, binding_epoch, profile_id, profile_digest)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(singleton) DO UPDATE SET
             binding_epoch = excluded.binding_epoch,
             profile_id = excluded.profile_id,
             profile_digest = excluded.profile_digest",
        params![sql_integer(epoch.get()), profile.profile_id(), digest],
    )
    .and_then(|_| {
        conn.execute(
            "INSERT INTO gateway_mode_binding_history
             (binding_epoch, profile_id, profile_digest, kind)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                sql_integer(epoch.get()),
                profile.profile_id(),
                digest,
                kind.code()
            ],
        )
    })
    .map(|_| GatewayModeBindingRecordV1::new(profile.clone(), epoch))
}

fn bind_in_transaction(
    conn: &Connection,
    to: &GatewayModeProfileRefV1,
) -> BindingStep<GatewayModeBindingRecordV1> {
    read_binding_row(conn)
        .and_then(|bound| store_is_populated(conn).map(|populated| (bound.is_some(), populated)))
        .and_then(|state| match state {
            (true, _) => Ok(Err(GatewayModeBindingErrorV1::AlreadyBound)),
            (false, true) => Ok(Err(GatewayModeBindingErrorV1::PopulatedUnbound)),
            (false, false) => {
                write_binding(conn, to, NonZeroU64::MIN, GatewayModeBindingKindV1::Bind).map(Ok)
            }
        })
}

fn change_in_transaction(
    conn: &Connection,
    from: &GatewayModeProfileRefV1,
    to: &GatewayModeProfileRefV1,
    kind: GatewayModeBindingKindV1,
) -> BindingStep<GatewayModeBindingRecordV1> {
    read_binding(conn).and_then(|current| {
        match current.and_then(|current| current.ok_or(GatewayModeBindingErrorV1::Unbound)) {
            Ok(current) if current.profile() == from => {
                write_binding(conn, to, current.binding_epoch().saturating_add(1), kind).map(Ok)
            }
            Ok(_) => Ok(Err(GatewayModeBindingErrorV1::Mismatch)),
            Err(error) => Ok(Err(error)),
        }
    })
}

/// Commit a successful step, roll back any other.
///
/// A `COMMIT` that fails, for example on a deferred constraint, leaves the
/// transaction open, so it is rolled back before the failure is returned.
fn finish_binding_transaction<T>(conn: &Connection, step: BindingStep<T>) -> BindingStep<T> {
    let commit = step.as_ref().is_ok_and(Result::is_ok);
    conn.execute_batch(if commit { "COMMIT" } else { "ROLLBACK" })
        .inspect_err(|_| drop(conn.execute_batch("ROLLBACK")))
        .and(step)
}

/// Run one binding change as a `BEGIN IMMEDIATE` transaction under
/// `synchronous=FULL`, then restore the store's `synchronous=NORMAL`.
fn binding_transaction(
    conn: &Connection,
    body: impl FnOnce(&Connection) -> BindingStep<GatewayModeBindingRecordV1>,
) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
    let step = conn
        .execute_batch("PRAGMA synchronous=FULL; BEGIN IMMEDIATE")
        .and_then(|()| finish_binding_transaction(conn, body(conn)));
    drop(conn.execute_batch("PRAGMA synchronous=NORMAL"));
    settle(step)
}

/// The epoch recorded for the commit that wrote segment-local `local_seq`.
pub(super) fn commit_epoch_at(
    conn: &Connection,
    timeline: TimelineId,
    local_seq: u64,
) -> Result<Option<NonZeroU64>, CoreError> {
    conn.query_row(
        "SELECT binding_epoch FROM (
             SELECT binding_epoch, last_local_seq FROM gateway_mode_commit_epochs
             WHERE timeline_id = ?1 AND first_local_seq <= ?2
             ORDER BY first_local_seq DESC LIMIT 1
         ) WHERE last_local_seq >= ?2",
        params![timeline.to_string(), sql_integer(local_seq)],
        |row| row.get::<_, SqlEpochV1>(0).map(|epoch| epoch.0),
    )
    .optional()
    .map_err(|error| CoreError::Storage(error.to_string()))
}

/// The distinct epochs of the commit ranges that overlap segment-local
/// `first` to `last`, found from the range that may cover `first` on.
fn commit_epochs_between(
    conn: &Connection,
    timeline: TimelineId,
    first: u64,
    last: u64,
) -> rusqlite::Result<BTreeSet<NonZeroU64>> {
    const SQL: &str = "SELECT DISTINCT binding_epoch FROM gateway_mode_commit_epochs
         WHERE timeline_id = ?1 AND first_local_seq <= ?3 AND last_local_seq >= ?2
           AND first_local_seq >= IFNULL((
               SELECT MAX(first_local_seq) FROM gateway_mode_commit_epochs
               WHERE timeline_id = ?1 AND first_local_seq <= ?2), ?2)";
    let range = [sql_integer(first), sql_integer(last)];
    conn.prepare_cached(SQL).and_then(|mut statement| {
        statement
            .query_map(params![timeline.to_string(), range[0], range[1]], |row| {
                row.get::<_, SqlEpochV1>(0).map(|epoch| epoch.0)
            })
            .and_then(Iterator::collect)
    })
}

/// The store's persisted binding epoch, or `None` for an unbound store.
fn persisted_epoch(conn: &Connection) -> rusqlite::Result<Option<NonZeroU64>> {
    conn.query_row(
        "SELECT binding_epoch FROM gateway_mode_binding WHERE singleton = 1",
        [],
        |row| row.get::<_, SqlEpochV1>(0).map(|epoch| epoch.0),
    )
    .optional()
}

/// The append choke point: compare the writer's attached epoch with the
/// persisted one and record the committed range under it, inside the
/// transaction that inserts the Event rows.
///
/// # Errors
/// Returns [`CoreError::ModeBindingStale`] when the store is bound and the
/// writer is unattached or attached to another epoch, or the writer is
/// attached and the store is unbound; the caller's transaction then commits
/// nothing. Returns a storage error when the evidence cannot be read or
/// written.
pub(super) fn record_commit_epoch_in_transaction(
    conn: &Connection,
    attached: Option<NonZeroU64>,
    timeline: TimelineId,
    first_local_seq: Seq,
    last_local_seq: Seq,
) -> Result<(), CoreError> {
    persisted_epoch(conn)
        .map_err(|error| CoreError::Storage(error.to_string()))
        .and_then(|persisted| commit_epoch_for_append_v1(persisted, attached))
        .and_then(|epoch| {
            epoch.map_or(Ok(()), |epoch| {
                conn.execute(
                    "INSERT INTO gateway_mode_commit_epochs
                 (timeline_id, first_local_seq, last_local_seq, binding_epoch)
                 VALUES (?1, ?2, ?3, ?4)",
                    params![
                        timeline.to_string(),
                        sql_integer(first_local_seq.as_u64()),
                        sql_integer(last_local_seq.as_u64()),
                        sql_integer(epoch.get())
                    ],
                )
                .map(drop)
                .map_err(|error| CoreError::Storage(error.to_string()))
            })
        })
}

impl SqliteStore {
    pub(super) fn validate_gateway_mode_schema(&self) -> Result<(), CoreError> {
        GATEWAY_MODE_SCHEMA_TABLES
            .iter()
            .try_for_each(|table| self.validate_sqlite_schema_table(table))
    }

    fn attach_record(
        &mut self,
        record: Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1>,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        record.inspect(|record| self.mode_binding_epoch = Some(record.binding_epoch()))
    }

    /// The choke-point compare of a commit that writes no Event: an empty
    /// `append_committed` or import still refuses a stale or unattached
    /// writer on a bound store (ADR-134 §8).
    pub(super) fn empty_commit_mode_check(&self) -> Result<(), CoreError> {
        persisted_epoch(&self.conn)
            .map_err(|error| CoreError::Storage(error.to_string()))
            .and_then(|persisted| commit_epoch_for_append_v1(persisted, self.mode_binding_epoch))
            .map(drop)
    }

    /// Name a containment refusal of a writer whose attached epoch is not the
    /// store's persisted epoch (ADR-134 §8).
    ///
    /// Another process that changed the store also moves its data version,
    /// so the erasure check refuses a stale writer before the append choke
    /// point; this keeps that refusal `ModeBindingStale`. When the epochs
    /// agree, or the binding cannot be read, the original refusal stands.
    pub(super) fn stale_binding_refusal(&self, refusal: CoreError) -> CoreError {
        persisted_epoch(&self.conn)
            .ok()
            .and_then(|persisted| {
                commit_epoch_for_append_v1(persisted, self.mode_binding_epoch).err()
            })
            .unwrap_or(refusal)
    }
}

impl GatewayModeBindingPortV1 for SqliteStore {
    fn bind_empty_store_mode(
        &mut self,
        permit: GatewayModeBindPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        let bound = binding_transaction(&self.conn, |conn| bind_in_transaction(conn, permit.to()));
        self.attach_record(bound)
    }

    fn attach_mode_binding(
        &mut self,
        expected: &GatewayModeProfileRefV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        let current = settle(read_binding(&self.conn))
            .and_then(|current| crate::expected_mode_binding(current, expected));
        self.attach_record(current)
    }

    fn rotate_mode(
        &mut self,
        permit: GatewayModeRotationPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        let rotated = binding_transaction(&self.conn, |conn| {
            change_in_transaction(
                conn,
                permit.from(),
                permit.to(),
                GatewayModeBindingKindV1::Rotate,
            )
        });
        self.attach_record(rotated)
    }

    fn migrate_mode(
        &mut self,
        permit: GatewayModeMigrationPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        let migrated = binding_transaction(&self.conn, |conn| {
            change_in_transaction(
                conn,
                permit.from(),
                permit.to(),
                GatewayModeBindingKindV1::Migrate,
            )
        });
        self.attach_record(migrated)
    }

    fn load_mode_binding(
        &self,
    ) -> Result<Option<GatewayModeBindingRecordV1>, GatewayModeBindingErrorV1> {
        settle(read_binding(&self.conn))
    }

    fn load_mode_binding_history(
        &self,
    ) -> Result<Vec<GatewayModeBindingHistoryEntryV1>, GatewayModeBindingErrorV1> {
        let rows = self
            .conn
            .prepare(
                "SELECT binding_epoch, profile_id, profile_digest, kind
                 FROM gateway_mode_binding_history ORDER BY binding_epoch",
            )
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| {
                        binding_row(row)
                            .and_then(|binding| row.get::<_, u8>(3).map(|kind| (binding, kind)))
                    })
                    .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            });
        settle(rows.map(|rows| {
            rows.into_iter()
                .map(|(row, kind)| {
                    GatewayModeBindingKindV1::from_code(kind).and_then(|kind| {
                        row.record()
                            .map(|record| GatewayModeBindingHistoryEntryV1::new(record, kind))
                    })
                })
                .collect()
        }))
    }

    fn load_commit_epoch(
        &self,
        timeline: TimelineId,
        local_seq: Seq,
    ) -> Result<Option<NonZeroU64>, GatewayModeBindingErrorV1> {
        commit_epoch_at(&self.conn, timeline, local_seq.as_u64())
            .map_err(|_| GatewayModeBindingErrorV1::Unavailable)
    }

    fn load_commit_epochs(
        &self,
        timeline: TimelineId,
        first: Seq,
        last: Seq,
    ) -> Result<BTreeSet<NonZeroU64>, GatewayModeBindingErrorV1> {
        commit_epochs_between(&self.conn, timeline, first.as_u64(), last.as_u64())
            .map_err(|_| GatewayModeBindingErrorV1::Unavailable)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::Arc;

    use pos_core::{
        CanonicalBytes, EntityId, ErasureContainmentGateV1, EventDraft, EventStore,
        GatewayModeBindingHostV1, Kind, SeqRange,
    };

    use super::*;

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
        })
    }

    fn store() -> SqliteStore {
        let mut store = ok(SqliteStore::open_in_memory());
        ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
        store
    }

    fn bound_store() -> (SqliteStore, TimelineId) {
        let mut store = store();
        let profile = ok(GatewayModeProfileRefV1::try_new(
            "gateway-mode-local-v1",
            [1; 32],
        ));
        ok(store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile)));
        let timeline = ok(store.create_timeline("bound")).id();
        (store, timeline)
    }

    fn append(store: &mut SqliteStore, timeline: TimelineId) -> Result<(), CoreError> {
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("gateway.mode.test"),
            CanonicalBytes::from_vec(vec![1]),
        );
        store.append(timeline, &[draft]).map(drop)
    }

    fn event_count(store: &SqliteStore, timeline: TimelineId) -> usize {
        ok(store.read(timeline, SeqRange::all())).len()
    }

    #[test]
    fn a_writer_attached_to_another_epoch_commits_nothing() {
        let (mut store, timeline) = bound_store();
        for attached in [None, NonZeroU64::new(2)] {
            store.mode_binding_epoch = attached;
            assert!(matches!(
                append(&mut store, timeline),
                Err(CoreError::ModeBindingStale)
            ));
            assert_eq!(event_count(&store, timeline), 0);
        }
        store.mode_binding_epoch = NonZeroU64::new(1);
        ok(append(&mut store, timeline));
        assert_eq!(
            ok(store.load_commit_epoch(timeline, Seq::from_u64(1))),
            NonZeroU64::new(1)
        );
    }

    #[test]
    fn an_attached_writer_on_an_unbound_store_commits_nothing() {
        let mut store = store();
        let timeline = ok(store.create_timeline("unbound")).id();
        store.mode_binding_epoch = NonZeroU64::new(1);
        assert!(matches!(
            append(&mut store, timeline),
            Err(CoreError::ModeBindingStale)
        ));
        assert_eq!(event_count(&store, timeline), 0);
    }

    #[test]
    fn an_unreadable_binding_fails_the_append_closed() {
        let (mut store, timeline) = bound_store();
        ok(store.conn.execute_batch("DROP TABLE gateway_mode_binding"));
        assert!(matches!(
            append(&mut store, timeline),
            Err(CoreError::Storage(_))
        ));
        assert!(matches!(
            store.append_committed(timeline, &[]),
            Err(CoreError::Storage(_))
        ));
        assert_eq!(event_count(&store, timeline), 0);
        // An unreadable binding keeps the original containment refusal.
        assert!(matches!(
            store.stale_binding_refusal(CoreError::ErasureContainmentUnavailable),
            CoreError::ErasureContainmentUnavailable
        ));
    }

    #[test]
    fn an_empty_commit_refuses_a_stale_or_unattached_writer() {
        let (mut store, timeline) = bound_store();
        for attached in [None, NonZeroU64::new(2)] {
            store.mode_binding_epoch = attached;
            assert!(matches!(
                store.append_committed(timeline, &[]),
                Err(CoreError::ModeBindingStale)
            ));
        }
        store.mode_binding_epoch = NonZeroU64::new(1);
        ok(store.append_committed(timeline, &[]));
        assert_eq!(event_count(&store, timeline), 0);
    }

    #[test]
    fn a_containment_refusal_names_a_stale_binding_only_when_stale() {
        let (mut bound, _) = bound_store();
        assert!(matches!(
            bound.stale_binding_refusal(CoreError::ErasureContainmentUnavailable),
            CoreError::ErasureContainmentUnavailable
        ));
        for attached in [None, NonZeroU64::new(2)] {
            bound.mode_binding_epoch = attached;
            assert!(matches!(
                bound.stale_binding_refusal(CoreError::ErasureContainmentUnavailable),
                CoreError::ModeBindingStale
            ));
        }
        let mut unbound = store();
        assert!(matches!(
            unbound.stale_binding_refusal(CoreError::ErasureContainmentUnavailable),
            CoreError::ErasureContainmentUnavailable
        ));
        unbound.mode_binding_epoch = NonZeroU64::new(1);
        assert!(matches!(
            unbound.stale_binding_refusal(CoreError::ErasureContainmentUnavailable),
            CoreError::ModeBindingStale
        ));
    }
}
