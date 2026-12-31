//! `SQLite` adapter and additive schema for the ADR-064 counterfactual
//! storage port.
//!
//! [`CounterfactualStorePortV1::commit_counterfactual_invalidation`] runs in
//! one `BEGIN IMMEDIATE` transaction: it reads the persisted
//! [`CounterfactualBasisV1`], and either reports the first conflict or appends
//! the first recomputation Tick's Events to the Fork Timeline, builds the
//! receipt from the staged head, records the receipt and the exact
//! `RCF1`/`SIV1` bytes under the new generation, quarantines the
//! invalid-artifact index and the eviction set, and advances the Fork
//! generation.
//! [`CounterfactualStorePortV1::append_counterfactual_tick`] runs the same
//! recheck and appends one later Tick in its own `BEGIN IMMEDIATE`
//! transaction. Any failure or rejection rolls the whole transaction back.
//!
//! # Schema
//!
//! Four additive tables (`counterfactual_forks`, `counterfactual_generations`,
//! `counterfactual_quarantine`, `counterfactual_artifacts`), nine dependency
//! record tables (`counterfactual_dependency_records`,
//! `counterfactual_dependency_nodes`, `counterfactual_dependency_edge_blocks`,
//! `counterfactual_dependency_commit_ranges`,
//! `counterfactual_dependency_event_nodes`,
//! `counterfactual_dependency_fold_heads`,
//! `counterfactual_dependency_segment_seals`,
//! `counterfactual_dependency_segment_frontiers`,
//! `counterfactual_dependency_record_chain`, see the `dependency` module), two
//! purge tables (`counterfactual_fork_tombstones`,
//! `counterfactual_purge_fence`), three lookup indexes, and forty-six guard
//! triggers (fifteen on the storage and purge tables, thirty-one on the
//! dependency tables) are created with `IF NOT EXISTS` by every writable
//! open, so creation is additive and idempotent. This is the current
//! normative version of the schema: a file
//! written by an earlier build, whose delete guards lack the purge-marker
//! condition, fails the exact validation below with a storage error and must
//! be recreated. A writable open of such a file still creates the tables,
//! indexes, and triggers it lacks before validation fails, so a rejected file
//! may gain those additive objects; its old delete guards stay and every later
//! open still fails. A file with the exact storage schema that only lacks the
//! dependency tables gains them empty on a writable open (there is nothing to
//! migrate, and no migration exists), and a read-only open of it fails the
//! validation with a missing-table error. A read-only open of a file written
//! by the previous schema and never opened writably since therefore refuses to
//! open until one writable open adds the dependency tables, which is
//! acceptable under the no-migration, replacement-first rule.
//! Every open validates the exact table shapes, the indexes, and the trigger
//! bodies, and fails closed with a storage error on any drift. A read-only
//! open of a file written before this schema, which has no counterfactual
//! table, index, or trigger at all, accepts the file as holding no
//! counterfactual state: every Fork port read reports `ForkNotFound`, and a
//! factual prefix read is a storage fault (see the `dependency` module). Any
//! counterfactual object that is present must still be complete and exact.
//! The triggers make the database itself refuse to decrease a Fork
//! generation, and, outside a purge, to delete a Fork row, a quarantine row,
//! a recorded generation, an artifact, or a dependency row (see the Timeline
//! deletion decision below). They also refuse to rewrite a
//! quarantine row, a recorded generation, an artifact, or a dependency row.
//! The four tables with a stored history (Forks, quarantine, generations,
//! artifacts) and the nine dependency tables each refuse an insert that
//! repeats a key, before conflict resolution, so
//! `INSERT OR REPLACE`, `REPLACE INTO`, and an upsert cannot delete and
//! rewrite a row past the delete and update guards. The tombstone table
//! instead refuses an insert that would lower an existing floor, and the
//! purge-fence table has no guard. A rolled-back coordinator version
//! therefore cannot reactivate an invalidated artifact, and the prior `RCF1`,
//! `SIV1`, and artifact bytes stay immutable for audit.
//!
//! # ADR gap decisions
//!
//! These mirror the `MemoryStore` adapter so the coordinator treats both
//! backends identically.
//!
//! - **Host-published facts.** ADR-064 names the facts rechecked at commit
//!   but no store for them. The Fork Logical Head is read live from the Event
//!   Store (inherited prefix plus the Fork's own Events). The admitted plan
//!   digest, the dependency-graph digest, and the trust, revocation, and
//!   erasure epochs are published per Fork by the host with
//!   [`CounterfactualStorePortV1::publish_counterfactual_facts`]; the first
//!   publication inserts the Fork's row at generation `0`, and a
//!   republication updates only the facts, never the generation or the stored
//!   artifacts.
//! - **Readable artifacts.** The committed `RCF1` and `SIV1` bytes become
//!   readable by their self-digests at the new generation. Every writing
//!   generation records its own `counterfactual_artifacts` row, so the
//!   latest generation that wrote a digest is its highest row. Staging later
//!   recomputed outputs is owned by the coordinator slices, not this adapter.
//! - **Quarantine by generation.** The invalid-artifact index (kind `0`) and
//!   the cache/checkpoint eviction set (kind `1`) are both stored exactly,
//!   keyed by the generation that committed them. A digest is quarantined
//!   through its highest such generation minus one, the
//!   [`CounterfactualInvalidationCommandV1::quarantines_through`] of that
//!   invalidation, and every read resolves the stored state with
//!   [`ForkGenerationV1::resolve_read`]: quarantined bytes written at or
//!   before that generation stay retained for audit only, while the same
//!   bytes written again by a later generation are readable there. A
//!   quarantined digest this store holds no bytes for reads as absent.
//! - **Recovery read.** The invalidation records its receipt's
//!   [`CounterfactualGenerationRecordV1`] in the same transaction, in its
//!   `counterfactual_generations` row: the first Tick's head and the facts
//!   are copied from the persisted Fork row the basis was rechecked against,
//!   which equal the receipt's. The declared-observation digest is bound from
//!   the command, not copied from the Fork row. The
//!   [`CounterfactualStorePortV1::committed_generation_receipt`] read
//!   rebuilds the receipt from that row; a generation above `i64::MAX`
//!   cannot have committed and reads as `None`. On a deleted or unpublished
//!   Fork it returns `ForkNotFound`, never `Ok(None)`, even when the deleted
//!   Fork committed that generation, so a recovering caller cannot mistake a
//!   deleted Fork for "nothing committed", matching the `MemoryStore` adapter.
//! - **Outcome unknown.** A write whose commit or rollback failed is
//!   `CoreError::StorageOutcomeUnknown`, reported through the crate's shared
//!   `CounterfactualStoreErrorV1::from` as `OutcomeUnknown`; a rejection never hides
//!   it. When that write leaves the connection still inside a transaction
//!   (one the failed write may have left open, or the host's outer
//!   transaction holding the write's unreleased savepoint), it marks the
//!   store's connection in doubt, and while the mark is set and the
//!   connection is still inside a transaction every port read is refused
//!   with `StorageFailure`, so a recovery read never answers from unsettled
//!   state. The mark is cleared once the connection is seen in autocommit
//!   again, by the next port read or by the host beginning a new
//!   protected-effect interval; the recovery read then answers from settled
//!   state. An unknown outcome reported with the connection already back in
//!   autocommit left nothing open and never sets the mark, so a host that
//!   later opens a transaction by any means is answered normally.
//! - **Reads inside a host transaction.** Outside that in-doubt state, a
//!   port read on a connection already inside a transaction (the host's
//!   protected-effect interval runs `BEGIN IMMEDIATE` on this connection)
//!   runs inside a savepoint of that transaction, exactly as the writes do,
//!   so it sees the interval's own earlier, not yet committed writes at one
//!   read point.
//! - **Epoch monotonicity.** The store does not require a republished trust,
//!   revocation, or erasure epoch to be at least the previously published
//!   one; keeping the published epochs monotonic is a host obligation.
//! - **Recheck order.** The basis is rechecked before any Tick is appended,
//!   so a stale invalidation or later Tick reports its conflict even when its
//!   drafts could not be appended, matching the `MemoryStore` adapter.
//! - **Tick admission.** The first and every later recomputation Tick apply
//!   the generic append guard `ensure_non_geographic_drafts` before any
//!   write; a rejected draft is concealed as `ForkNotFound` and commits
//!   nothing.
//! - **Containment.** The invalidation commit and later Tick appends add
//!   Events, so they run under the ADR-060 erasure write fence and, like every
//!   generic Fork append, are rejected on an ADR-099 admitted Fork whose
//!   appends are reserved for the classified append authority. The
//!   generation, basis, and artifact reads are derived from the Fork
//!   Timeline, so they run under the ADR-060 erasure read fence like every
//!   other `SQLite` Timeline read, and fail closed without a bound erasure
//!   gate. Publishing facts writes host-owned facts only, touches no Timeline
//!   Event or derived artifact, and is not fenced.
//! - **Concurrency.** Every port read runs its statements (Fork visibility,
//!   the counterfactual rows, and the live Fork head) inside one deferred
//!   read transaction, or one savepoint of an enclosing transaction, so they
//!   observe one consistent read point even when another connection commits
//!   to the same file. A read transaction whose `COMMIT` fails is rolled back
//!   so the connection is never left inside it. Every write runs in its
//!   `BEGIN IMMEDIATE` transaction and first compares `PRAGMA data_version`
//!   with the bound erasure inventory, because another connection may have
//!   changed the file; the single-handle `MemoryStore` has no equivalent
//!   check.
//! - **Timeline deletion.** The generic `delete_timeline` purges the deleted
//!   Fork's counterfactual rows in its own transaction, after its other
//!   per-Timeline cleanup and before the Timeline row goes. The purge first
//!   inserts a marker row for that Fork into `counterfactual_purge_fence`,
//!   deletes the Timeline's dependency edge, node, record, commit range,
//!   Event node, and fold head rows (a Fork's generations' and a Timeline's
//!   committed prefix), the Fork's artifact, quarantine, generation, and Fork
//!   rows, upserts one `counterfactual_fork_tombstones` row holding only the
//!   Fork's last generation, and deletes the marker. Only the ten delete
//!   guards honor a marker, and only for the marked Timeline, so any other
//!   delete still aborts. The marker is an accident guard for the generic delete
//!   path, not an authorization boundary: a client with write access to the
//!   database file can already drop the triggers, and the marker table has no
//!   guard of its own. The tombstone is a generation floor: its own guards
//!   refuse a delete and any change that lowers it, while raising it (an
//!   update or a replacing insert) is allowed; the replacing insert passes
//!   only because `recursive_triggers` is off, so the replaced row fires no
//!   delete guard. No port read touches the tombstone, so every read of a
//!   deleted Fork stays `ForkNotFound`, matching the `MemoryStore` adapter.
//!   A Timeline later created with the ID of a deleted generic Fork (an
//!   identity-preserving import) is seeded at the floor when its facts are
//!   published, so its generation never decreases. An admitted (ADR-099) Fork
//!   is never deleted (ADR-099 revision 13): the delete refuses it before
//!   this purge runs, so it never gets a tombstone and its ID is never
//!   re-created. A marker only exists inside the purge transaction, so a
//!   rollback or crash leaves none, and an open that finds one fails closed.
//!   Files created by an earlier build before this schema version must be
//!   recreated: their old delete guards fail the exact validation. **ADR-060
//!   clarification:** the counterfactual rows are derived state of the Fork
//!   Timeline, not erasure evidence, so purging them in the generic
//!   `delete_timeline` is derived-state cleanup. It clears no erasure
//!   evidence, fence, or inventory, and the purge touches none of them. The
//!   tombstone stores only the Fork id and a generation number; if ADR-060 or
//!   ADR-064 ever treat Fork ids as erasable, the tombstone table needs its
//!   own erasure path.
//! - **Errors.** A missing, deleted, non-Fork, unpublished, or protected
//!   Timeline, and a Tick draft the generic append guard rejects, is
//!   `ForkNotFound`; a staged head that did not advance is `CorruptState`;
//!   every other backend failure, including a containment denial, is
//!   `StorageFailure`. Every rejection, including one decided after a write,
//!   rolls the transaction back, so it commits nothing.
//! - **Dependency record.** The `_with_dependencies` write methods and the
//!   dependency read methods of the ADR-064 record contract run through the
//!   same transaction, in-doubt, fence, and read-scope helpers; the `dependency`
//!   module documents their tables and decisions.
//! - **Classified Forks.** The ADR-099 revision 12 classified commit and
//!   append run the same recording write path with a live-session check, a
//!   local-`FAR1` Fork resolution, and a host-internal classified Event step
//!   injected; the `classified` module documents them.
//! - **`SQLite`-only differences.** `SQLite` stores signed 64-bit integers:
//!   a generation, epoch, or Tick above `i64::MAX` is `FieldOutOfBounds`
//!   before any transaction, and a persisted value outside its range is
//!   `CorruptState`. The read-only handling of a pre-schema file above has
//!   no in-memory counterpart.

use pos_core::{
    CoreError, CounterfactualBasisV1, CounterfactualFactsV1, CounterfactualGenerationReceiptV1,
    CounterfactualGenerationRecordV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    CounterfactualTickOutcomeV1, ErasureProtectedOperationV1, ForkGenerationV1, Hash,
    PersonColumnV1, PersonKeyColumnV1, PersonRecordRefV1, PipelineDraftBatchV1, Seq,
    StoredCounterfactualArtifactV1, TimelineId,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    begin_immediate_scope, finish_immediate_scope, normalize_schema_sql, seq_as_i64,
    sqlite_schema_ddl, SqliteSchemaColumn, SqliteSchemaTable, SqliteStore,
};
use crate::person_seal::{PersonSealerV1, PersonStoreKeyV1};
use crate::COUNTERFACTUAL_SEAL;
use sealed_row::{key_columns, open_values, seal_values, stored_row_key, KeyColumnsV1};

mod classified;
mod dependency;
pub(super) mod sealed_row;

type StoreError = CounterfactualStoreErrorV1;

/// A storage step whose inner result carries a closed port rejection, by
/// default the counterfactual port's own.
type Staged<T, E = StoreError> = Result<Result<T, E>, CoreError>;

/// Quarantine kind of an invalid-artifact index member.
const INVALID_ARTIFACT_KIND: i64 = 0;
/// Quarantine kind of a cache/checkpoint eviction set member.
const EVICTION_KIND: i64 = 1;

/// Additive tables owned by the counterfactual adapter.
const COUNTERFACTUAL_SCHEMA_TABLES: &[SqliteSchemaTable] = &[
    SqliteSchemaTable {
        name: "counterfactual_forks",
        columns_query: "PRAGMA table_info(counterfactual_forks)",
        columns: &[
            SqliteSchemaColumn {
                name: "fork_id",
                kind: "TEXT",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "generation",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "trust_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "revocation_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "erasure_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "sealed",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            optional_column!("key_person", "TEXT"),
            optional_column!("key_epoch", "INTEGER"),
        ],
        constraints: &[
            "CHECK (generation >= 0)",
            "CHECK (trust_epoch >= 0)",
            "CHECK (revocation_epoch >= 0)",
            "CHECK (erasure_epoch >= 0)",
        ],
    },
    SqliteSchemaTable {
        name: "counterfactual_generations",
        columns_query: "PRAGMA table_info(counterfactual_generations)",
        columns: &[
            SqliteSchemaColumn {
                name: "fork_id",
                kind: "TEXT",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "generation",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "first_tick",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "first_tick_head",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "trust_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "revocation_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "erasure_epoch",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
            SqliteSchemaColumn {
                name: "sealed",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            optional_column!("key_person", "TEXT"),
            optional_column!("key_epoch", "INTEGER"),
        ],
        constraints: &[
            "CHECK (generation >= 1)",
            "CHECK (first_tick >= 0)",
            "CHECK (first_tick_head >= 1)",
            "CHECK (trust_epoch >= 0)",
            "CHECK (revocation_epoch >= 0)",
            "CHECK (erasure_epoch >= 0)",
        ],
    },
    SqliteSchemaTable {
        name: "counterfactual_quarantine",
        columns_query: "PRAGMA table_info(counterfactual_quarantine)",
        columns: &[
            SqliteSchemaColumn {
                name: "fork_id",
                kind: "TEXT",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "generation",
                kind: "INTEGER",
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
                name: "artifact_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            optional_column!("key_person", "TEXT"),
            optional_column!("key_epoch", "INTEGER"),
        ],
        constraints: &[
            "CHECK (generation >= 1)",
            "CHECK (kind IN (0, 1))",
            "CHECK (length(artifact_digest) IN (32, 48))",
        ],
    },
    SqliteSchemaTable {
        name: "counterfactual_artifacts",
        columns_query: "PRAGMA table_info(counterfactual_artifacts)",
        columns: &[
            SqliteSchemaColumn {
                name: "fork_id",
                kind: "TEXT",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "artifact_digest",
                kind: "BLOB",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "generation",
                kind: "INTEGER",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "sealed",
                kind: "BLOB",
                not_null: true,
                primary_key: false,
            },
            optional_column!("key_person", "TEXT"),
            optional_column!("key_epoch", "INTEGER"),
        ],
        constraints: &[
            "CHECK (length(artifact_digest) IN (32, 48))",
            "CHECK (generation >= 1)",
        ],
    },
    SqliteSchemaTable {
        name: "counterfactual_fork_tombstones",
        columns_query: "PRAGMA table_info(counterfactual_fork_tombstones)",
        columns: &[
            SqliteSchemaColumn {
                name: "fork_id",
                kind: "TEXT",
                not_null: true,
                primary_key: true,
            },
            SqliteSchemaColumn {
                name: "generation_floor",
                kind: "INTEGER",
                not_null: true,
                primary_key: false,
            },
        ],
        constraints: &["CHECK (generation_floor >= 0)"],
    },
    SqliteSchemaTable {
        name: "counterfactual_purge_fence",
        columns_query: "PRAGMA table_info(counterfactual_purge_fence)",
        columns: &[SqliteSchemaColumn {
            name: "fork_id",
            kind: "TEXT",
            not_null: true,
            primary_key: true,
        }],
        constraints: &[],
    },
    dependency::RECORDS_TABLE,
    dependency::NODES_TABLE,
    dependency::EDGE_BLOCKS_TABLE,
    dependency::COMMIT_RANGES_TABLE,
    dependency::EVENT_NODES_TABLE,
    dependency::FOLD_HEADS_TABLE,
    dependency::SEGMENT_SEALS_TABLE,
    dependency::SEGMENT_FRONTIERS_TABLE,
    dependency::RECORD_CHAIN_TABLE,
];

/// One named index or trigger and the exact body every open requires after
/// `CREATE <kind> <name>`.
struct CounterfactualSchemaObjectV1 {
    kind: &'static str,
    name: &'static str,
    body: &'static str,
}

// The `WHEN NOT EXISTS (... counterfactual_purge_fence ...)` clause is
// repeated in four trigger bodies here and in nine in the `dependency`
// module, thirteen copies in all, on purpose: the exact-body validation
// compares literal text, so the thirteen copies must stay identical.
/// The quarantine lookup index and the guards that keep generations
/// monotonic, quarantine permanent, and recorded bytes immutable, followed by
/// the thirty-one guards and the two indexes of the dependency tables from the
/// `dependency` module.
const COUNTERFACTUAL_SCHEMA_OBJECTS: &[CounterfactualSchemaObjectV1] = &[
    CounterfactualSchemaObjectV1 {
        kind: "index",
        name: "idx_counterfactual_quarantine_artifact",
        body: "ON counterfactual_quarantine(fork_id, artifact_digest)",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_forks_generation_monotonic",
        body: "BEFORE UPDATE ON counterfactual_forks
               WHEN NEW.generation < OLD.generation OR NEW.fork_id IS NOT OLD.fork_id
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation cannot decrease'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_forks_retained",
        body: "BEFORE DELETE ON counterfactual_forks
               WHEN NOT EXISTS (
                   SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.fork_id
               )
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation is retained'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_quarantine_retained",
        body: "BEFORE DELETE ON counterfactual_quarantine
               WHEN NOT EXISTS (
                   SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.fork_id
               )
               BEGIN SELECT RAISE(ABORT, 'quarantined artifact cannot be reactivated'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_quarantine_immutable",
        body: "BEFORE UPDATE ON counterfactual_quarantine
               BEGIN SELECT RAISE(ABORT, 'quarantined artifact cannot be reactivated'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_generations_retained",
        body: "BEFORE DELETE ON counterfactual_generations
               WHEN NOT EXISTS (
                   SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.fork_id
               )
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation record is retained'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_generations_immutable",
        body: "BEFORE UPDATE ON counterfactual_generations
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation record is immutable'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_artifacts_retained",
        body: "BEFORE DELETE ON counterfactual_artifacts
               WHEN NOT EXISTS (
                   SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.fork_id
               )
               BEGIN SELECT RAISE(ABORT, 'counterfactual artifact is retained'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_artifacts_immutable",
        body: "BEFORE UPDATE ON counterfactual_artifacts
               BEGIN SELECT RAISE(ABORT, 'counterfactual artifact is immutable'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_forks_not_replaced",
        body: "BEFORE INSERT ON counterfactual_forks
               WHEN EXISTS (SELECT 1 FROM counterfactual_forks WHERE fork_id = NEW.fork_id)
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation is retained'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_quarantine_not_replaced",
        body: "BEFORE INSERT ON counterfactual_quarantine
               WHEN EXISTS (
                   SELECT 1 FROM counterfactual_quarantine
                   WHERE fork_id = NEW.fork_id AND generation = NEW.generation
                     AND kind = NEW.kind AND artifact_digest = NEW.artifact_digest
               )
               BEGIN SELECT RAISE(ABORT, 'quarantined artifact cannot be reactivated'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_generations_not_replaced",
        body: "BEFORE INSERT ON counterfactual_generations
               WHEN EXISTS (
                   SELECT 1 FROM counterfactual_generations
                   WHERE fork_id = NEW.fork_id AND generation = NEW.generation
               )
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation record is immutable'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_artifacts_not_replaced",
        body: "BEFORE INSERT ON counterfactual_artifacts
               WHEN EXISTS (
                   SELECT 1 FROM counterfactual_artifacts
                   WHERE fork_id = NEW.fork_id AND artifact_digest = NEW.artifact_digest
                     AND generation = NEW.generation
               )
               BEGIN SELECT RAISE(ABORT, 'counterfactual artifact is immutable'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_fork_tombstones_retained",
        body: "BEFORE DELETE ON counterfactual_fork_tombstones
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation floor is retained'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_fork_tombstones_floor_monotonic",
        body: "BEFORE UPDATE ON counterfactual_fork_tombstones
               WHEN NEW.generation_floor < OLD.generation_floor
                 OR NEW.fork_id IS NOT OLD.fork_id
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation floor cannot decrease'); END",
    },
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_fork_tombstones_floor_kept",
        body: "BEFORE INSERT ON counterfactual_fork_tombstones
               WHEN EXISTS (
                   SELECT 1 FROM counterfactual_fork_tombstones
                   WHERE fork_id = NEW.fork_id AND generation_floor > NEW.generation_floor
               )
               BEGIN SELECT RAISE(ABORT, 'counterfactual generation floor cannot decrease'); END",
    },
    dependency::RECORDS_RETAINED,
    dependency::RECORDS_IMMUTABLE,
    dependency::RECORDS_MONOTONIC,
    dependency::NODES_RETAINED,
    dependency::NODES_IMMUTABLE,
    dependency::NODES_DIGEST_NOT_REPLACED,
    dependency::NODES_KEY_NOT_REPLACED,
    dependency::EDGE_BLOCKS_RETAINED,
    dependency::EDGE_BLOCKS_IMMUTABLE,
    dependency::EDGE_BLOCKS_NOT_REPLACED,
    dependency::RANGES_RETAINED,
    dependency::RANGES_IMMUTABLE,
    dependency::RANGES_NOT_REPLACED,
    dependency::BINDINGS_RETAINED,
    dependency::BINDINGS_IMMUTABLE,
    dependency::BINDINGS_SEQ_NOT_REPLACED,
    dependency::BINDINGS_DIGEST_NOT_REPLACED,
    dependency::FOLD_HEADS_RETAINED,
    dependency::FOLD_HEADS_IMMUTABLE,
    dependency::FOLD_HEADS_NOT_REPLACED,
    dependency::SEALS_RETAINED,
    dependency::SEALS_IMMUTABLE,
    dependency::SEALS_INDEX_NOT_REPLACED,
    dependency::SEALS_TICK_NOT_REPLACED,
    dependency::FRONTIERS_RETAINED,
    dependency::FRONTIERS_IMMUTABLE,
    dependency::FRONTIERS_INDEX_NOT_REPLACED,
    dependency::FRONTIERS_TICK_NOT_REPLACED,
    dependency::CHAIN_RETAINED,
    dependency::CHAIN_IMMUTABLE,
    dependency::CHAIN_NOT_REPLACED,
    dependency::RANGES_BY_LAST_SEQ,
    dependency::NODES_BY_OWNER,
];

/// Statements that purge one Fork's counterfactual state, each bound to the
/// Fork id as `?1`. The marker row relaxes the delete guards for that
/// Timeline only (the Fork's own, or a parent Timeline's id); the tombstone
/// keeps the Fork's last generation as a floor; the marker is removed before
/// the enclosing transaction commits. The dependency tables are keyed by the
/// Timeline ID, which is the Fork's own for its generations' rows and a
/// parent Timeline's for its committed prefix.
const PURGE_COUNTERFACTUAL_STATEMENTS: [&str; 16] = [
    "INSERT INTO counterfactual_purge_fence (fork_id) VALUES (?1)",
    "DELETE FROM counterfactual_dependency_edge_blocks WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_nodes WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_records WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_event_nodes WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_commit_ranges WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_fold_heads WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_segment_seals WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_segment_frontiers WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_dependency_record_chain WHERE timeline_id = ?1",
    "DELETE FROM counterfactual_artifacts WHERE fork_id = ?1",
    "DELETE FROM counterfactual_quarantine WHERE fork_id = ?1",
    "DELETE FROM counterfactual_generations WHERE fork_id = ?1",
    "INSERT INTO counterfactual_fork_tombstones (fork_id, generation_floor)
     SELECT fork_id, generation FROM counterfactual_forks WHERE fork_id = ?1
     ON CONFLICT (fork_id) DO UPDATE SET generation_floor = excluded.generation_floor",
    "DELETE FROM counterfactual_forks WHERE fork_id = ?1",
    "DELETE FROM counterfactual_purge_fence WHERE fork_id = ?1",
];

/// The normalized statement `sqlite_master` keeps for `object`: without
/// `IF NOT EXISTS`.
fn expected_schema_sql(object: &CounterfactualSchemaObjectV1) -> String {
    normalize_schema_sql(&format!(
        "CREATE {} {} {}",
        object.kind, object.name, object.body
    ))
}

/// Whether the stored statement of an object equals the one `object` expects.
fn stored_matches(sql: Option<String>, object: &CounterfactualSchemaObjectV1) -> bool {
    sql.is_some_and(|sql| normalize_schema_sql(&sql) == expected_schema_sql(object))
}

/// Whether any counterfactual table, or any index or trigger on one, exists.
const COUNTERFACTUAL_SCHEMA_PRESENT_SQL: &str = "SELECT EXISTS (
     SELECT 1 FROM sqlite_master WHERE tbl_name LIKE 'counterfactual!_%' ESCAPE '!'
 )";

/// Decoded `counterfactual_forks` row.
#[derive(Clone, Copy)]
struct ForkStateV1 {
    generation: u64,
    facts: CounterfactualFactsV1,
}

impl ForkStateV1 {
    /// The persisted basis at the Fork's live Logical Head.
    const fn basis(self, fork_logical_head: Seq) -> CounterfactualBasisV1 {
        CounterfactualBasisV1 {
            fork_logical_head,
            generation: self.generation,
            facts: self.facts,
        }
    }
}

/// Raw `counterfactual_forks` columns: the generation and the trust,
/// revocation, and erasure epochs, then the sealed record and its key columns.
type ForkStateRowV1 = (i64, i64, i64, i64, Vec<u8>, Option<String>, Option<i64>);

/// Raw current generation, quarantined-through generation, and the latest
/// writing generation and bytes of one artifact lookup.
type StoredArtifactRowV1 = (i64, Option<i64>, Option<i64>, Option<Vec<u8>>);

/// [`StoredArtifactRowV1`] as stored: the bytes are still a sealed record with
/// its key columns.
type SealedArtifactRowV1 = (
    i64,
    Option<i64>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<String>,
    Option<i64>,
);

/// Receipt columns of one generation: frontier digest, invalidation digest,
/// first Tick, first Tick head, plan digest, dependency-graph digest, the
/// trust, revocation, and erasure epochs, and the declared-observation digest.
type GenerationRecordRowV1 = (
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    i64,
    Vec<u8>,
);

/// Raw `counterfactual_generations` columns: the first Tick and its head, the
/// trust, revocation, and erasure epochs, then the sealed record and its key
/// columns.
type SealedGenerationRowV1 = (
    i64,
    i64,
    i64,
    i64,
    i64,
    Vec<u8>,
    Option<String>,
    Option<i64>,
);

/// The tables of this module whose rows are sealed as one record.
const FORKS_TABLE_NAME: &str = "counterfactual_forks";
const GENERATIONS_TABLE_NAME: &str = "counterfactual_generations";
const ARTIFACTS_TABLE_NAME: &str = "counterfactual_artifacts";

fn decode_fork_state(
    numbers: [i64; 4],
    plan_digest: Vec<u8>,
    dependency_graph_digest: Vec<u8>,
) -> Result<ForkStateV1, StoreError> {
    let [generation, trust, revocation, erasure] = numbers;
    Ok(ForkStateV1 {
        generation: stored_u64(generation)?,
        facts: CounterfactualFactsV1 {
            plan_digest: stored_hash(plan_digest)?,
            dependency_graph_digest: stored_hash(dependency_graph_digest)?,
            trust_epoch: stored_u64(trust)?,
            revocation_epoch: stored_u64(revocation)?,
            erasure_epoch: stored_u64(erasure)?,
        },
    })
}

/// A persisted integer outside `u64` is corrupt state, never a clamp.
fn stored_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).or(Err(StoreError::CorruptState))
}

fn stored_hash(bytes: Vec<u8>) -> Result<Hash, StoreError> {
    <[u8; 32]>::try_from(bytes)
        .map(Hash::from_bytes)
        .or(Err(StoreError::CorruptState))
}

/// `SQLite` stores signed 64-bit integers; a larger value cannot be stored.
fn sql_integer(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).or(Err(StoreError::FieldOutOfBounds))
}

/// Decode one artifact lookup into the current generation and the stored
/// state [`ForkGenerationV1::resolve_read`] resolves.
fn decode_artifact_state(
    row: StoredArtifactRowV1,
) -> Result<(u64, StoredCounterfactualArtifactV1), StoreError> {
    let (generation, quarantined_through, written_generation, bytes) = row;
    let stored = match (
        written_generation.map(stored_u64),
        quarantined_through.map(stored_u64).transpose(),
        bytes,
    ) {
        (Some(Ok(written_generation)), Ok(quarantined_through), Some(bytes)) => {
            Ok(StoredCounterfactualArtifactV1::Stored {
                bytes,
                written_generation,
                quarantined_through,
            })
        }
        (None, Ok(_), None) => Ok(StoredCounterfactualArtifactV1::Absent),
        _ => Err(StoreError::CorruptState),
    };
    stored_u64(generation).and_then(|generation| stored.map(|stored| (generation, stored)))
}

/// Decode one persisted receipt record of generation `at`.
fn decode_generation_record(
    at: ForkGenerationV1,
    row: GenerationRecordRowV1,
) -> Result<CounterfactualGenerationRecordV1, StoreError> {
    match (
        [row.0, row.1, row.4, row.5, row.9].map(stored_hash),
        [row.2, row.3, row.6, row.7, row.8].map(stored_u64),
    ) {
        (
            [Ok(frontier), Ok(invalidation), Ok(plan), Ok(graph), Ok(observation)],
            [Ok(tick), Ok(head), Ok(trust), Ok(revocation), Ok(erasure)],
        ) => Ok(CounterfactualGenerationRecordV1 {
            generation: at,
            frontier_digest: frontier,
            invalidation_digest: invalidation,
            first_tick: tick,
            first_tick_head: Seq::from_u64(head),
            facts: CounterfactualFactsV1 {
                plan_digest: plan,
                dependency_graph_digest: graph,
                trust_epoch: trust,
                revocation_epoch: revocation,
                erasure_epoch: erasure,
            },
            declared_observation_digest: observation,
        }),
        _ => Err(StoreError::CorruptState),
    }
}

fn settle<T, E: From<StoreError>>(staged: Staged<T, E>) -> Result<T, E> {
    staged.unwrap_or_else(|error| Err(pos_core::CounterfactualStoreErrorV1::from(&error).into()))
}

/// Statements that open, release, and abandon one port read: a deferred read
/// transaction, or a savepoint of an enclosing transaction.
struct ReadScopeSqlV1 {
    begin: &'static str,
    release: &'static str,
    abandon: &'static str,
}

const READ_TRANSACTION: ReadScopeSqlV1 = ReadScopeSqlV1 {
    begin: "BEGIN DEFERRED",
    release: "COMMIT",
    abandon: "ROLLBACK",
};

const READ_SAVEPOINT: ReadScopeSqlV1 = ReadScopeSqlV1 {
    begin: "SAVEPOINT pigloros_counterfactual_read",
    release: "RELEASE SAVEPOINT pigloros_counterfactual_read",
    abandon: concat!(
        "ROLLBACK TO SAVEPOINT pigloros_counterfactual_read;",
        "RELEASE SAVEPOINT pigloros_counterfactual_read",
    ),
};

/// Run `next` only when the previous staged step accepted.
fn then_staged<T, U, E>(
    staged: Staged<T, E>,
    next: impl FnOnce(T) -> Staged<U, E>,
) -> Staged<U, E> {
    staged.and_then(|accepted| accepted.map_or_else(|rejected| Ok(Err(rejected)), next))
}

/// Lift a step rejected with the port's own error into a wider rejection.
fn lift<T, E: From<StoreError>>(staged: Staged<T>) -> Staged<T, E> {
    staged.map(|accepted| accepted.map_err(E::from))
}

fn read_fork_state(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
) -> Staged<ForkStateV1> {
    conn.query_row(
        "SELECT generation, trust_epoch, revocation_epoch, erasure_epoch,
                sealed, key_person, key_epoch
         FROM counterfactual_forks WHERE fork_id = ?1",
        params![fork.to_string()],
        |row| <ForkStateRowV1>::try_from(row),
    )
    .optional()
    .map_err(SqliteStore::into_storage_error)
    .and_then(|row| {
        row.map_or(Ok(Err(StoreError::ForkNotFound)), |row| {
            open_fork_state(conn, sealer, fork, row)
        })
    })
}

fn open_fork_state(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
    row: ForkStateRowV1,
) -> Staged<ForkStateV1> {
    let (generation, trust, revocation, erasure, stored, person, epoch) = row;
    let id = fork.to_string();
    let row_key = [PersonKeyColumnV1::Text(&id)];
    let record = PersonRecordRefV1 {
        timeline: fork,
        table: FORKS_TABLE_NAME,
        row_key: &row_key,
    };
    stored_row_key(sealer, conn, fork, &(person, epoch)).map(|key| {
        open_values::<2>(&key, &record, &stored).and_then(|[plan, graph]| {
            let numbers = [generation, trust, revocation, erasure];
            decode_fork_state(numbers, plan, graph)
        })
    })
}

fn read_artifact_state(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
    artifact_digest: Hash,
) -> Staged<(u64, StoredCounterfactualArtifactV1)> {
    sealer
        .sqlite_timeline_key(conn, fork)
        .and_then(|key| key.seal_column(PersonColumnV1::Artifact(fork), artifact_digest.as_bytes()))
        .and_then(|digest| require_quarantine_keys(conn, sealer, fork, &digest).map(|()| digest))
        .and_then(|digest| {
            conn.query_row(
                "SELECT forks.generation,
                        (
                            SELECT MAX(quarantine.generation) - 1
                            FROM counterfactual_quarantine AS quarantine
                            WHERE quarantine.fork_id = forks.fork_id
                              AND quarantine.artifact_digest = ?2
                        ),
                        latest.generation,
                        latest.sealed, latest.key_person, latest.key_epoch
                 FROM counterfactual_forks AS forks
                 LEFT JOIN (
                     SELECT generation, sealed, key_person, key_epoch
                     FROM counterfactual_artifacts
                     WHERE fork_id = ?1 AND artifact_digest = ?2
                     ORDER BY generation DESC LIMIT 1
                 ) AS latest ON 1
                 WHERE forks.fork_id = ?1",
                params![fork.to_string(), digest],
                |row| <SealedArtifactRowV1>::try_from(row),
            )
            .optional()
            .map_err(SqliteStore::into_storage_error)
            .and_then(|row| {
                row.map_or(Ok(Err(StoreError::ForkNotFound)), |row| {
                    open_artifact_state(conn, sealer, fork, &digest, row)
                })
            })
        })
}

/// Every quarantine row of the artifact whose stored digest is `digest` names
/// the Fork's key.
fn require_quarantine_keys(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
    digest: &[u8],
) -> Result<(), CoreError> {
    conn.prepare_cached(
        "SELECT DISTINCT key_person, key_epoch FROM counterfactual_quarantine
         WHERE fork_id = ?1 AND artifact_digest = ?2",
    )
    .and_then(|mut statement| {
        statement
            .query_map(params![fork.to_string(), digest], |row| {
                <KeyColumnsV1>::try_from(row)
            })
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
    })
    .map_err(SqliteStore::into_storage_error)
    .and_then(|named| {
        named
            .iter()
            .try_for_each(|columns| stored_row_key(sealer, conn, fork, columns).map(drop))
    })
}

/// Open the latest bytes of the artifact whose stored digest is `digest`.
fn open_artifact_state(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
    digest: &[u8],
    row: SealedArtifactRowV1,
) -> Staged<(u64, StoredCounterfactualArtifactV1)> {
    let (generation, quarantined_through, written, stored, person, epoch) = row;
    let id = fork.to_string();
    let bytes: Staged<Option<Vec<u8>>> =
        written
            .zip(stored)
            .map_or(Ok(Ok(None)), |(written, stored)| {
                let row_key = [
                    PersonKeyColumnV1::Text(&id),
                    PersonKeyColumnV1::Blob(digest),
                    PersonKeyColumnV1::Integer(written),
                ];
                let record = PersonRecordRefV1 {
                    timeline: fork,
                    table: ARTIFACTS_TABLE_NAME,
                    row_key: &row_key,
                };
                stored_row_key(sealer, conn, fork, &(person, epoch))
                    .map(|key| open_values::<1>(&key, &record, &stored).map(|[bytes]| Some(bytes)))
            });
    then_staged(bytes, |bytes| {
        Ok(decode_artifact_state((
            generation,
            quarantined_through,
            written,
            bytes,
        )))
    })
}

fn read_generation_record(
    conn: &Connection,
    sealer: &PersonSealerV1,
    at: ForkGenerationV1,
) -> Staged<Option<CounterfactualGenerationRecordV1>> {
    let Ok(generation) = i64::try_from(at.generation) else {
        return Ok(Ok(None));
    };
    conn.query_row(
        "SELECT first_tick, first_tick_head,
                trust_epoch, revocation_epoch, erasure_epoch,
                sealed, key_person, key_epoch
         FROM counterfactual_generations WHERE fork_id = ?1 AND generation = ?2",
        params![at.fork.to_string(), generation],
        |row| <SealedGenerationRowV1>::try_from(row),
    )
    .optional()
    .map_err(SqliteStore::into_storage_error)
    .and_then(|row| {
        row.map_or(Ok(Ok(None)), |row| {
            open_generation_record(conn, sealer, at, generation, row)
        })
    })
}

fn open_generation_record(
    conn: &Connection,
    sealer: &PersonSealerV1,
    at: ForkGenerationV1,
    generation: i64,
    row: SealedGenerationRowV1,
) -> Staged<Option<CounterfactualGenerationRecordV1>> {
    let (first_tick, head, trust, revocation, erasure, stored, person, epoch) = row;
    let id = at.fork.to_string();
    let row_key = [
        PersonKeyColumnV1::Text(&id),
        PersonKeyColumnV1::Integer(generation),
    ];
    let record = PersonRecordRefV1 {
        timeline: at.fork,
        table: GENERATIONS_TABLE_NAME,
        row_key: &row_key,
    };
    stored_row_key(sealer, conn, at.fork, &(person, epoch)).map(|key| {
        open_values::<7>(&key, &record, &stored).and_then(|values| {
            let [frontier, _, invalidation, _, plan, graph, observation] = values;
            let columns = (
                frontier,
                invalidation,
                first_tick,
                head,
                plan,
                graph,
                trust,
                revocation,
                erasure,
                observation,
            );
            decode_generation_record(at, columns).map(Some)
        })
    })
}

/// The highest record Tick of one generation, else its first Tick.
const LAST_TICK_SQL: &str = "SELECT COALESCE(
         (SELECT max(record_tick) FROM counterfactual_dependency_records
          WHERE timeline_id = ?1 AND generation = ?2),
         first_tick)
     FROM counterfactual_generations WHERE fork_id = ?1 AND generation = ?2";

/// Read the last committed Tick of generation `at`; `None` when no
/// invalidation committed it.
fn read_last_tick(conn: &Connection, at: ForkGenerationV1) -> Staged<Option<u64>> {
    then_staged(Ok(sql_integer(at.generation)), |generation| {
        conn.query_row(
            LAST_TICK_SQL,
            params![at.fork.to_string(), generation],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(SqliteStore::into_storage_error)
        .map(|tick| tick.map(stored_u64).transpose())
    })
}

/// Read whether the Fork is published and the generation a publication
/// continues at: its committed generation, else the floor a purge of an
/// earlier Fork with this id left, else `0`.
fn publication_state(conn: &Connection, fork: TimelineId) -> Staged<(bool, u64)> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM counterfactual_forks WHERE fork_id = ?1),
                COALESCE(
                    (SELECT generation FROM counterfactual_forks WHERE fork_id = ?1),
                    (SELECT generation_floor FROM counterfactual_fork_tombstones
                     WHERE fork_id = ?1),
                    0
                )",
        params![fork.to_string()],
        |row| <(bool, i64)>::try_from(row),
    )
    .map_err(SqliteStore::into_storage_error)
    .map(|(published, stored)| stored_u64(stored).map(|generation| (published, generation)))
}

/// Purge every counterfactual row of one deleted Fork inside the caller's
/// delete transaction, keeping only its last generation as a tombstone floor.
pub(super) fn purge_counterfactual_state(conn: &Connection, fork: &str) -> Result<(), CoreError> {
    PURGE_COUNTERFACTUAL_STATEMENTS
        .iter()
        .try_for_each(|sql| conn.execute(sql, params![fork]).map(|_| ()))
        .map_err(SqliteStore::into_storage_error)
}

/// Insert the first publication at the generation its Fork id resumes at
/// (`0`, or the tombstone floor), or update only the facts of a published
/// Fork. Publication never inserts over an existing row, so the insert guard
/// can refuse every conflicting insert.
fn write_fork_facts(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
    facts: &CounterfactualFactsV1,
    epochs: [i64; 3],
    published: bool,
) -> Result<(), CoreError> {
    let sql = if published {
        "UPDATE counterfactual_forks SET
             trust_epoch = ?2, revocation_epoch = ?3, erasure_epoch = ?4,
             sealed = ?5, key_person = ?6, key_epoch = ?7
         WHERE fork_id = ?1"
    } else {
        "INSERT INTO counterfactual_forks
         (fork_id, generation, trust_epoch, revocation_epoch, erasure_epoch,
          sealed, key_person, key_epoch)
         SELECT ?1, COALESCE(
                    (SELECT generation_floor FROM counterfactual_fork_tombstones
                     WHERE fork_id = ?1),
                    0
                ), ?2, ?3, ?4, ?5, ?6, ?7"
    };
    let id = fork.to_string();
    let row_key = [PersonKeyColumnV1::Text(&id)];
    let record = PersonRecordRefV1 {
        timeline: fork,
        table: FORKS_TABLE_NAME,
        row_key: &row_key,
    };
    let values: [&[u8]; 2] = [
        facts.plan_digest.as_bytes(),
        facts.dependency_graph_digest.as_bytes(),
    ];
    sealer
        .sqlite_timeline_key(conn, fork)
        .and_then(|key| {
            seal_values(&key, &record, &values).map(|sealed| (sealed, key_columns(&key)))
        })
        .and_then(|(sealed, (person, epoch))| {
            conn.execute(
                sql,
                params![id, epochs[0], epochs[1], epochs[2], sealed, person, epoch],
            )
            .map(|_| ())
            .map_err(SqliteStore::into_storage_error)
        })
}

/// Record the receipt and the exact `RCF1`/`SIV1` bytes, make the bytes
/// readable by their digests at this generation, and advance the Fork
/// generation.
///
/// The receipt's facts are the command's expected facts, which the recheck
/// found equal to the persisted Fork row; the row's epochs are copied, and its
/// digests are sealed again for the new row.
fn insert_generation(
    conn: &Connection,
    sealer: &PersonSealerV1,
    command: &CounterfactualInvalidationCommandV1,
    generation: i64,
    first_tick: i64,
    first_tick_head: Seq,
) -> Result<(), CoreError> {
    let fork = command.fork();
    sealer
        .sqlite_timeline_key(conn, fork)
        .and_then(|key| {
            let head = seq_as_i64(first_tick_head);
            insert_generation_row(conn, &key, command, generation, first_tick, head)
                .and_then(|()| insert_generation_artifacts(conn, &key, command, generation))
        })
        .and_then(|()| {
            conn.execute(
                "UPDATE counterfactual_forks SET generation = ?2 WHERE fork_id = ?1",
                params![fork.to_string(), generation],
            )
            .map(|_| ())
            .map_err(SqliteStore::into_storage_error)
        })
}

fn insert_generation_row(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    command: &CounterfactualInvalidationCommandV1,
    generation: i64,
    first_tick: i64,
    first_tick_head: i64,
) -> Result<(), CoreError> {
    let fork = command.fork();
    let id = fork.to_string();
    let facts = command.expected_basis().facts;
    let row_key = [
        PersonKeyColumnV1::Text(&id),
        PersonKeyColumnV1::Integer(generation),
    ];
    let record = PersonRecordRefV1 {
        timeline: fork,
        table: GENERATIONS_TABLE_NAME,
        row_key: &row_key,
    };
    let frontier_digest = command.frontier().digest();
    let invalidation_digest = command.invalidation().digest();
    let observation = command.declared_observation_digest();
    let values: [&[u8]; 7] = [
        frontier_digest.as_bytes(),
        command.frontier().as_bytes(),
        invalidation_digest.as_bytes(),
        command.invalidation().as_bytes(),
        facts.plan_digest.as_bytes(),
        facts.dependency_graph_digest.as_bytes(),
        observation.as_bytes(),
    ];
    let (person, epoch) = key_columns(key);
    seal_values(key, &record, &values).and_then(|sealed| {
        conn.execute(
            "INSERT INTO counterfactual_generations
             (fork_id, generation, first_tick, first_tick_head,
              trust_epoch, revocation_epoch, erasure_epoch,
              sealed, key_person, key_epoch)
             SELECT ?1, ?2, ?3, ?4,
                    trust_epoch, revocation_epoch, erasure_epoch, ?5, ?6, ?7
             FROM counterfactual_forks WHERE fork_id = ?1",
            params![
                id,
                generation,
                first_tick,
                first_tick_head,
                sealed,
                person,
                epoch
            ],
        )
        .map(|_| ())
        .map_err(SqliteStore::into_storage_error)
    })
}

/// Make the frontier and invalidation bytes readable by their digests.
fn insert_generation_artifacts(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    command: &CounterfactualInvalidationCommandV1,
    generation: i64,
) -> Result<(), CoreError> {
    let fork = command.fork();
    let id = fork.to_string();
    let (person, epoch): KeyColumnsV1 = key_columns(key);
    [
        (command.frontier().digest(), command.frontier().as_bytes()),
        (
            command.invalidation().digest(),
            command.invalidation().as_bytes(),
        ),
    ]
    .iter()
    .try_for_each(|(digest, bytes)| {
        key.seal_column(PersonColumnV1::Artifact(fork), digest.as_bytes())
            .and_then(|stored| {
                let row_key = [
                    PersonKeyColumnV1::Text(&id),
                    PersonKeyColumnV1::Blob(&stored),
                    PersonKeyColumnV1::Integer(generation),
                ];
                let record = PersonRecordRefV1 {
                    timeline: fork,
                    table: ARTIFACTS_TABLE_NAME,
                    row_key: &row_key,
                };
                seal_values(key, &record, &[bytes]).and_then(|sealed| {
                    conn.execute(
                        "INSERT INTO counterfactual_artifacts
                         (fork_id, artifact_digest, generation, sealed,
                          key_person, key_epoch)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![id, stored, generation, sealed, person, epoch],
                    )
                    .map(|_| ())
                    .map_err(SqliteStore::into_storage_error)
                })
            })
    })
}

fn insert_quarantine(
    conn: &Connection,
    sealer: &PersonSealerV1,
    fork: TimelineId,
    generation: i64,
    kind: i64,
    digests: &[Hash],
) -> Result<(), CoreError> {
    let id = fork.to_string();
    sealer.sqlite_timeline_key(conn, fork).and_then(|key| {
        let (person, epoch) = key_columns(&key);
        digests.iter().try_for_each(|digest| {
            key.seal_column(PersonColumnV1::Artifact(fork), digest.as_bytes())
                .and_then(|stored| {
                    conn.prepare_cached(
                        "INSERT INTO counterfactual_quarantine
                         (fork_id, generation, kind, artifact_digest, key_person, key_epoch)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .and_then(|mut statement| {
                        statement.execute(params![id, generation, kind, stored, person, epoch])
                    })
                    .map(|_| ())
                    .map_err(SqliteStore::into_storage_error)
                })
        })
    })
}

impl SqliteStore {
    /// Create the additive counterfactual tables, index, and guard
    /// triggers, then validate their exact shape.
    pub(super) fn prepare_counterfactual_schema(&self) -> Result<(), CoreError> {
        let objects = COUNTERFACTUAL_SCHEMA_OBJECTS
            .iter()
            .map(|object| {
                format!(
                    "CREATE {} IF NOT EXISTS {} {};",
                    object.kind, object.name, object.body
                )
            })
            .collect::<Vec<_>>()
            .concat();
        self.conn
            .execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 {}
                 {objects}
                 COMMIT;",
                sqlite_schema_ddl(COUNTERFACTUAL_SCHEMA_TABLES)
            ))
            .map_err(Self::into_storage_error)
            .and_then(|()| self.validate_counterfactual_schema())
    }

    /// Validate the counterfactual tables, index, and triggers without
    /// creating them, and refuse a file holding a purge marker: a marker only
    /// exists inside the purge transaction, so a surviving one is corruption.
    fn validate_counterfactual_schema(&self) -> Result<(), CoreError> {
        COUNTERFACTUAL_SCHEMA_TABLES
            .iter()
            .try_for_each(|table| self.validate_sqlite_schema_table(table))
            .and_then(|()| {
                COUNTERFACTUAL_SCHEMA_OBJECTS
                    .iter()
                    .try_for_each(|object| self.validate_counterfactual_schema_object(object))
            })
            .and_then(|()| {
                self.conn
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM counterfactual_purge_fence)",
                        [],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(Self::into_storage_error)
            })
            .and_then(|pending| {
                if pending {
                    Err(CoreError::Storage(
                        "SQLite counterfactual purge marker survived a transaction".to_owned(),
                    ))
                } else {
                    Ok(())
                }
            })
    }

    /// Read-only validation: a file without any counterfactual object holds
    /// no counterfactual state; any present object must be complete and exact.
    pub(super) fn validate_present_counterfactual_schema(&self) -> Result<(), CoreError> {
        counterfactual_schema_present(&self.conn).and_then(|present| {
            if present {
                self.validate_counterfactual_schema()
            } else {
                Ok(())
            }
        })
    }

    /// The stored statement of one index or trigger, if it exists.
    fn stored_schema_sql(
        &self,
        object: &CounterfactualSchemaObjectV1,
    ) -> Result<Option<String>, CoreError> {
        self.conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = ?1 AND name = ?2",
                params![object.kind, object.name],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Self::into_storage_error)
    }

    /// Require one index or trigger with its exact body.
    fn validate_counterfactual_schema_object(
        &self,
        object: &CounterfactualSchemaObjectV1,
    ) -> Result<(), CoreError> {
        self.stored_schema_sql(object).and_then(|sql| {
            if stored_matches(sql, object) {
                Ok(())
            } else {
                Err(CoreError::Storage(format!(
                    "SQLite {} {} has an incompatible schema",
                    object.name, object.kind
                )))
            }
        })
    }

    /// Run `work` in one immediate transaction under the bound erasure
    /// inventory. A closed rejection rolls the transaction back exactly like
    /// a storage error, so a rejection decided after a write (a staged head
    /// that did not advance) commits nothing either. If the rollback itself
    /// fails, the unknown outcome wins over the rejection.
    fn in_counterfactual_scope<T, E>(
        &self,
        work: impl FnOnce(&Self) -> Staged<T, E>,
    ) -> Staged<T, E> {
        let mut rejection = None;
        begin_immediate_scope(&self.conn)
            .and_then(|scope| {
                let result = self
                    .validate_erasure_inventory_data_version()
                    .and_then(|()| work(self))
                    .and_then(|staged| {
                        staged.map_err(|rejected| {
                            rejection = Some(rejected);
                            CoreError::Storage("counterfactual rejection rolled back".to_owned())
                        })
                    });
                finish_immediate_scope(&self.conn, scope, result)
            })
            .map(Ok)
            .or_else(|error| {
                // Only a failed rollback leaves the outcome unknown, and it
                // then wins over the rejection.
                let outcome_known = !matches!(error, CoreError::StorageOutcomeUnknown(_));
                rejection
                    .filter(|_| outcome_known)
                    .map_or(Err(error), |rejected| Ok(Err(rejected)))
            })
    }

    /// Clear the in-doubt mark once the connection is back in autocommit:
    /// the transaction an in-doubt write could have left open has settled.
    pub(super) fn settle_counterfactual_doubt(&self) {
        self.counterfactual_write_in_doubt
            .set(self.counterfactual_write_in_doubt.get() && !self.conn.is_autocommit());
    }

    /// Settle a write's result; an unknown outcome reported while the
    /// connection is still inside a transaction marks it in doubt until it is
    /// next seen in autocommit. One reported back in autocommit has nothing
    /// left open, so it is settled at once.
    fn settle_write<T, E: From<StoreError>>(&self, staged: Staged<T, E>) -> Result<T, E> {
        // Inner rejections never carry `OutcomeUnknown`: only
        // `CounterfactualStoreErrorV1::from` maps `StorageOutcomeUnknown` onto it, so
        // the in-doubt mark keys on the outer storage error.
        let unknown = matches!(staged, Err(CoreError::StorageOutcomeUnknown(_)));
        self.counterfactual_write_in_doubt.set(
            (self.counterfactual_write_in_doubt.get() || unknown) && !self.conn.is_autocommit(),
        );
        settle(staged)
    }

    /// Run a multi-statement port read at one consistent read point: one
    /// deferred read transaction, or, inside an enclosing transaction such as
    /// the host's protected-effect interval, one savepoint of it. While an
    /// in-doubt write may have left that enclosing transaction holding
    /// unsettled state, the read is refused rather than answered from it. A
    /// scope that cannot be released is abandoned, so a failed read never
    /// leaves the connection inside its transaction.
    fn in_counterfactual_read<T>(&self, work: impl FnOnce(&Self) -> Staged<T>) -> Staged<T> {
        self.settle_counterfactual_doubt();
        if self.counterfactual_write_in_doubt.get() {
            return Err(CoreError::Storage(
                "counterfactual read refused while an in-doubt write is unsettled".to_owned(),
            ));
        }
        let scope = if self.conn.is_autocommit() {
            &READ_TRANSACTION
        } else {
            &READ_SAVEPOINT
        };
        self.conn
            .execute_batch(scope.begin)
            .map_err(Self::into_storage_error)
            .and_then(|()| {
                let result = work(self);
                self.conn
                    .execute_batch(scope.release)
                    .map_err(|error| {
                        drop(self.conn.execute_batch(scope.abandon));
                        Self::into_storage_error(error)
                    })
                    .and(result)
            })
    }

    /// Require a visible Fork with counterfactual tables; a root Timeline is
    /// not a Fork, and a pre-schema read-only file holds no counterfactual
    /// state.
    fn visible_counterfactual_fork(&self, fork: TimelineId) -> Staged<()> {
        self.ensure_generic_timeline_visibility(fork)
            .and_then(|()| Self::fork_chain_on(&self.conn, fork))
            .and_then(|chain| {
                counterfactual_schema_present(&self.conn).map(|present| {
                    if present && chain.len() > 1 {
                        Ok(())
                    } else {
                        Err(StoreError::ForkNotFound)
                    }
                })
            })
    }

    /// Read the persisted basis: the Fork's live Logical Head, committed
    /// generation, and published facts.
    fn persisted_counterfactual_basis(&self, fork: TimelineId) -> Staged<CounterfactualBasisV1> {
        then_staged(self.visible_counterfactual_fork(fork), |()| {
            then_staged(read_fork_state(&self.conn, &self.sealer(), fork), |state| {
                Self::logical_head_unchecked_on(&self.conn, fork).map(|head| Ok(state.basis(head)))
            })
        })
    }

    /// Read the persisted basis a write is rechecked against; an admitted
    /// Fork's appends are reserved for its classified append authority.
    fn writable_counterfactual_basis(&self, fork: TimelineId) -> Staged<CounterfactualBasisV1> {
        self.ensure_generic_fork_append_is_rejected(fork)
            .and_then(|()| self.persisted_counterfactual_basis(fork))
    }

    /// Append one recomputation Tick under the generic append guard and
    /// return the Fork Logical Head after it: the Event-append step of a
    /// generic Fork's invalidation and later Ticks.
    fn append_tick_in_transaction(
        &self,
        fork: TimelineId,
        drafts: &PipelineDraftBatchV1,
    ) -> Staged<Seq> {
        crate::ensure_non_geographic_drafts(drafts.drafts(), fork)
            .and_then(|()| {
                drafts.drafts().iter().try_for_each(|draft| {
                    Self::append_one_in_transaction(
                        &self.conn,
                        self.hasher.as_ref(),
                        self.mode_binding_epoch,
                        &self.sealer(),
                        fork,
                        draft.clone(),
                    )
                    .map(drop)
                })
            })
            .and_then(|()| Self::logical_head_unchecked_on(&self.conn, fork))
            .map(Ok)
    }

    /// Append the first Tick through the caller's Event-append `step` and
    /// build the receipt from its head, then record the generation and
    /// quarantine.
    fn write_counterfactual_generation<E: From<StoreError>>(
        &self,
        command: &CounterfactualInvalidationCommandV1,
        generation: i64,
        first_tick: i64,
        step: impl Fn(&Self, TimelineId, &PipelineDraftBatchV1) -> Staged<Seq, E>,
    ) -> Staged<CounterfactualInvalidationOutcomeV1, E> {
        let fork = command.fork();
        let appended = step(self, fork, command.first_tick_drafts());
        let staged = then_staged(appended, |head| {
            lift(Ok(command.committed_receipt(&COUNTERFACTUAL_SEAL, head)))
        });
        then_staged(staged, |receipt| {
            let sealer = self.sealer();
            insert_generation(
                &self.conn,
                &sealer,
                command,
                generation,
                first_tick,
                receipt.first_tick_head(),
            )
            .and_then(|()| {
                insert_quarantine(
                    &self.conn,
                    &sealer,
                    fork,
                    generation,
                    INVALID_ARTIFACT_KIND,
                    command.invalid_artifacts(),
                )
            })
            .and_then(|()| {
                insert_quarantine(
                    &self.conn,
                    &sealer,
                    fork,
                    generation,
                    EVICTION_KIND,
                    command.evictions(),
                )
            })
            .map(|()| {
                Ok(CounterfactualInvalidationOutcomeV1::Committed(Box::new(
                    receipt,
                )))
            })
        })
    }
}

/// Whether this database holds any counterfactual table, index, or trigger.
fn counterfactual_schema_present(conn: &Connection) -> Result<bool, CoreError> {
    conn.query_row(COUNTERFACTUAL_SCHEMA_PRESENT_SQL, [], |row| {
        row.get::<_, bool>(0)
    })
    .map_err(SqliteStore::into_storage_error)
}

impl CounterfactualStorePortV1 for SqliteStore {
    fn publish_counterfactual_facts(
        &mut self,
        fork: TimelineId,
        facts: CounterfactualFactsV1,
    ) -> Result<ForkGenerationV1, StoreError> {
        let epochs = sql_integer(facts.trust_epoch).and_then(|trust| {
            sql_integer(facts.revocation_epoch).and_then(|revocation| {
                sql_integer(facts.erasure_epoch).map(|erasure| [trust, revocation, erasure])
            })
        })?;
        self.settle_write(self.in_counterfactual_scope(|store| {
            then_staged(store.visible_counterfactual_fork(fork), |()| {
                then_staged(
                    publication_state(&store.conn, fork),
                    |(published, generation)| {
                        let sealer = store.sealer();
                        write_fork_facts(&store.conn, &sealer, fork, &facts, epochs, published)
                            .map(|()| Ok(ForkGenerationV1 { fork, generation }))
                    },
                )
            })
        }))
    }

    fn commit_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, StoreError> {
        self.commit_invalidation_recording(
            command,
            None,
            Self::writable_counterfactual_basis,
            Self::append_tick_in_transaction,
        )
    }

    fn append_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
    ) -> Result<CounterfactualTickOutcomeV1, StoreError> {
        self.append_tick_recording(
            fork,
            expected,
            drafts,
            None,
            Self::writable_counterfactual_basis,
            Self::append_tick_in_transaction,
        )
    }

    fn current_fork_generation(&self, fork: TimelineId) -> Result<ForkGenerationV1, StoreError> {
        settle(
            self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
                store.in_counterfactual_read(|store| {
                    then_staged(store.visible_counterfactual_fork(fork), |()| {
                        read_fork_state(&store.conn, &store.sealer(), fork)
                    })
                })
            }),
        )
        .map(|state| ForkGenerationV1 {
            fork,
            generation: state.generation,
        })
    }

    fn current_counterfactual_basis(
        &self,
        fork: TimelineId,
    ) -> Result<CounterfactualBasisV1, StoreError> {
        settle(
            self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
                store.in_counterfactual_read(|store| store.persisted_counterfactual_basis(fork))
            }),
        )
    }

    fn committed_generation_receipt(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<CounterfactualGenerationReceiptV1>, StoreError> {
        let fork = at.fork;
        settle(
            self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
                store.in_counterfactual_read(|store| {
                    then_staged(store.visible_counterfactual_fork(fork), |()| {
                        let sealer = store.sealer();
                        then_staged(read_fork_state(&store.conn, &sealer, fork), |_| {
                            read_generation_record(&store.conn, &sealer, at)
                        })
                    })
                })
            }),
        )
        .and_then(|record| {
            record
                .map(|record| {
                    CounterfactualGenerationReceiptV1::from_record(&COUNTERFACTUAL_SEAL, record)
                })
                .transpose()
        })
    }

    fn last_committed_tick(&self, at: ForkGenerationV1) -> Result<Option<u64>, StoreError> {
        let fork = at.fork;
        settle(
            self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
                store.in_counterfactual_read(|store| {
                    then_staged(store.visible_counterfactual_fork(fork), |()| {
                        let state = read_fork_state(&store.conn, &store.sealer(), fork);
                        then_staged(state, |state| {
                            if state.generation == at.generation {
                                read_last_tick(&store.conn, at)
                            } else {
                                Ok(Err(StoreError::MixedForkGeneration))
                            }
                        })
                    })
                })
            }),
        )
    }

    fn read_generation_artifact(
        &self,
        at: ForkGenerationV1,
        artifact_digest: Hash,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let fork = at.fork;
        settle(
            self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
                store.in_counterfactual_read(|store| {
                    then_staged(store.visible_counterfactual_fork(fork), |()| {
                        let sealer = store.sealer();
                        read_artifact_state(&store.conn, &sealer, fork, artifact_digest)
                    })
                })
            }),
        )
        .and_then(|(current, stored)| at.resolve_read(current, stored))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pos_core::counterfactual_store::test_fixtures::{
        frontier_frame, hash_field, id_field, invalidation_frame, invalidation_middle, uint,
    };
    use pos_core::{
        CanonicalBytes, CounterfactualInvalidationInputV1, EntityId, ErasureContainmentGateV1,
        ErasureInventoryPersistencePortV1, ErasureProtectedEffectDispositionV1, EventDraft,
        EventStore, Kind, RecomputationFrontierBytesV1, SuffixInvalidationBytesV1,
    };

    use super::*;

    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
        })
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn drafts() -> PipelineDraftBatchV1 {
        ok(PipelineDraftBatchV1::try_new(vec![EventDraft::new(
            EntityId::new(),
            Kind::new("counterfactual.tick"),
            CanonicalBytes::from_vec(vec![1]),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) const fn facts() -> CounterfactualFactsV1 {
        CounterfactualFactsV1 {
            plan_digest: Hash::from_bytes([5; 32]),
            dependency_graph_digest: Hash::from_bytes([3; 32]),
            trust_epoch: 0,
            revocation_epoch: 0,
            erasure_epoch: 0,
        }
    }

    /// The invalidation of generation 0 of `fork`, whose head is Seq 1.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn command(fork: TimelineId) -> CounterfactualInvalidationCommandV1 {
        let frontier = ok(RecomputationFrontierBytesV1::try_from_canonical(
            frontier_frame(
                &[
                    id_field([1; 16]),
                    hash_field(facts().plan_digest),
                    hash_field(Hash::from_bytes([2; 32])),
                    hash_field(facts().dependency_graph_digest),
                    vec![0x01],
                ]
                .concat(),
                0,
            ),
        ));
        let invalidation = ok(SuffixInvalidationBytesV1::try_from_canonical(
            invalidation_frame(
                &[
                    id_field([4; 16]),
                    hash_field(facts().plan_digest),
                    id_field(fork.inner().to_bytes()),
                    uint(0),
                    uint(1),
                    hash_field(frontier.digest()),
                    invalidation_middle(),
                    vec![0x83],
                    id_field(fork.inner().to_bytes()),
                    uint(1),
                    uint(1),
                ]
                .concat(),
                0,
            ),
        ));
        ok(CounterfactualInvalidationCommandV1::try_new(
            CounterfactualInvalidationInputV1 {
                fork,
                fork_logical_head: Seq::from_u64(1),
                trust_epoch: 0,
                revocation_epoch: 0,
                erasure_epoch: 0,
                frontier,
                invalidation,
                invalid_artifacts: vec![Hash::from_bytes([9; 32])],
                evictions: Vec::new(),
                first_tick: 1,
                first_tick_drafts: drafts(),
                declared_observation_digest: Hash::from_bytes([9; 32]),
            },
        ))
    }

    /// An in-memory store with a published Fork at logical Seq 1.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn published_store() -> (SqliteStore, TimelineId) {
        publish_fork(super::super::tests::new_store())
    }

    /// A writable store on the file at `path`, bound to an open gate.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn open_file_store(path: &str) -> SqliteStore {
        let mut store = ok(SqliteStore::open(path));
        ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
        store
    }

    /// Create a root with one Event and a Fork at logical Seq 1 on `store`,
    /// and publish the Fork's facts.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn publish_fork(mut store: SqliteStore) -> (SqliteStore, TimelineId) {
        let root = ok(store.create_timeline("counterfactual-root")).id();
        ok(store.append(root, drafts().drafts()));
        let fork = ok(store.fork(root, Seq::from_u64(1), "counterfactual-fork")).id();
        ok(store.publish_counterfactual_facts(fork, facts()));
        (store, fork)
    }

    /// Make the next commit fail and its rollback fail too, so every write
    /// reports an unknown outcome although nothing committed.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn fail_commits(store: &mut SqliteStore, fail: bool) {
        if fail {
            ok(store.conn.commit_hook(Some(|| true)));
        } else {
            ok(store.conn.commit_hook::<fn() -> bool>(None));
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn an_in_doubt_invalidation_is_outcome_unknown_and_recoverable() {
        let (mut store, fork) = published_store();
        let command = command(fork);
        let next = command.new_generation();

        fail_commits(&mut store, true);
        let in_doubt = store.commit_counterfactual_invalidation(&command);
        fail_commits(&mut store, false);

        assert_eq!(in_doubt, Err(StoreError::OutcomeUnknown));
        // The recovery read finds nothing committed at the new generation, so
        // the same command is retried.
        assert_eq!(store.committed_generation_receipt(next), Ok(None));
        assert_eq!(
            store.current_counterfactual_basis(fork),
            Ok(command.expected_basis())
        );
        let receipt = ok(command.committed_receipt(&COUNTERFACTUAL_SEAL, Seq::from_u64(2)));
        assert_eq!(
            store.commit_counterfactual_invalidation(&command),
            Ok(CounterfactualInvalidationOutcomeV1::Committed(Box::new(
                receipt
            )))
        );
        assert_eq!(store.committed_generation_receipt(next), Ok(Some(receipt)));
        assert!(receipt.matches_invalidation(command.invalidation()));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn in_doubt_ticks_and_publications_are_outcome_unknown() {
        let (mut store, fork) = published_store();
        let receipt = match ok(store.commit_counterfactual_invalidation(&command(fork))) {
            CounterfactualInvalidationOutcomeV1::Committed(receipt) => receipt,
            other @ CounterfactualInvalidationOutcomeV1::InvalidationConflict(_) => {
                std::panic::resume_unwind(Box::new(format!("expected a commit, got {other:?}")))
            }
        };
        let expected = receipt.tick_basis(receipt.first_tick_head());

        fail_commits(&mut store, true);
        let tick = store.append_counterfactual_tick(fork, &expected, &drafts());
        let publication = store.publish_counterfactual_facts(fork, facts());
        fail_commits(&mut store, false);

        assert_eq!(tick, Err(StoreError::OutcomeUnknown));
        assert_eq!(publication, Err(StoreError::OutcomeUnknown));
        // An unmoved basis proves the in-doubt Tick did not commit.
        let persisted = ok(store.current_counterfactual_basis(fork));
        assert_eq!(expected.first_conflict(&persisted), None);
        assert_eq!(
            store.append_counterfactual_tick(fork, &expected, &drafts()),
            Ok(CounterfactualTickOutcomeV1::Committed {
                head: Seq::from_u64(3)
            })
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reads_run_in_one_transaction_or_one_savepoint() {
        let (store, fork) = published_store();
        let observed = store.in_counterfactual_read(|store| Ok(Ok(store.conn.is_autocommit())));
        assert!(matches!(observed, Ok(Ok(false))));
        assert!(store.conn.is_autocommit());

        // Inside an enclosing transaction the read is one savepoint of it.
        assert!(store.conn.execute_batch("BEGIN").is_ok());
        let nested = store.in_counterfactual_read(|store| {
            Ok(Ok(store
                .conn
                .execute_batch("ROLLBACK TO SAVEPOINT pigloros_counterfactual_read")
                .is_ok()))
        });
        assert!(matches!(nested, Ok(Ok(true))));
        assert!(!store.conn.is_autocommit());
        assert_eq!(
            store.current_fork_generation(fork),
            Ok(ForkGenerationV1 {
                fork,
                generation: 0
            })
        );
        assert!(store.conn.execute_batch("ROLLBACK").is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reads_inside_a_protected_effect_interval_see_its_writes() {
        let (mut store, fork) = published_store();
        let command = command(fork);
        let next = command.new_generation();
        let before = ok(store.current_counterfactual_basis(fork));
        let interval = ok(store.begin_protected_effect_interval());
        assert!(!store.conn.is_autocommit());
        assert_eq!(store.current_counterfactual_basis(fork), Ok(before));

        let receipt = ok(command.committed_receipt(&COUNTERFACTUAL_SEAL, Seq::from_u64(2)));
        assert_eq!(
            store.commit_counterfactual_invalidation(&command),
            Ok(CounterfactualInvalidationOutcomeV1::Committed(Box::new(
                receipt
            )))
        );
        assert_eq!(store.current_fork_generation(fork), Ok(next));
        assert_eq!(
            store.current_counterfactual_basis(fork),
            Ok(receipt.tick_basis(receipt.first_tick_head()))
        );
        assert_eq!(store.committed_generation_receipt(next), Ok(Some(receipt)));
        assert_eq!(
            store.read_generation_artifact(next, command.invalidation().digest()),
            Ok(Some(command.invalidation().as_bytes().to_vec()))
        );
        assert!(!store.conn.is_autocommit());

        ok(store.finish_protected_effect_interval(
            interval,
            ErasureProtectedEffectDispositionV1::Rollback,
        ));
        assert_eq!(store.current_counterfactual_basis(fork), Ok(before));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reads_after_an_in_doubt_write_wait_until_it_settles() {
        let (store, fork) = published_store();
        let settled = ForkGenerationV1 {
            fork,
            generation: 0,
        };
        let unknown = || CoreError::StorageOutcomeUnknown("in doubt".to_owned());

        // A known failure leaves reads inside the transaction available.
        assert!(store.conn.execute_batch("BEGIN").is_ok());
        assert_eq!(
            store.settle_write::<(), StoreError>(Err(CoreError::Storage("known".to_owned()))),
            Err(StoreError::StorageFailure)
        );
        assert_eq!(store.current_fork_generation(fork), Ok(settled));

        // An unknown outcome refuses every read until the transaction settles.
        assert_eq!(
            store.settle_write::<(), StoreError>(Err(unknown())),
            Err(StoreError::OutcomeUnknown)
        );
        assert_eq!(
            store.current_fork_generation(fork),
            Err(StoreError::StorageFailure)
        );
        assert!(matches!(
            store.in_counterfactual_read(|_| Ok(Ok(()))),
            Err(CoreError::Storage(_))
        ));
        assert!(store.conn.execute_batch("ROLLBACK").is_ok());

        // Beginning a new protected-effect interval observes the settled
        // connection, so reads inside it are answered again.
        let interval = ok(store.begin_protected_effect_interval());
        assert_eq!(store.current_fork_generation(fork), Ok(settled));
        ok(store.finish_protected_effect_interval(
            interval,
            ErasureProtectedEffectDispositionV1::Rollback,
        ));

        // An unknown outcome that left the connection in autocommit never
        // marks it in doubt, so reads in a transaction the host opens by
        // other means than a protected-effect interval are answered.
        assert_eq!(
            store.settle_write::<(), StoreError>(Err(unknown())),
            Err(StoreError::OutcomeUnknown)
        );
        assert!(!store.counterfactual_write_in_doubt.get());
        assert!(store.conn.execute_batch("BEGIN").is_ok());
        assert_eq!(store.current_fork_generation(fork), Ok(settled));
        assert!(store.conn.execute_batch("ROLLBACK").is_ok());
        assert_eq!(store.current_fork_generation(fork), Ok(settled));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_failed_read_commit_leaves_the_connection_in_autocommit() {
        let store = super::super::tests::new_store();
        assert!(store
            .conn
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TEMP TABLE read_parent (id INTEGER PRIMARY KEY);
                 CREATE TEMP TABLE read_child (
                     parent INTEGER REFERENCES read_parent (id) DEFERRABLE INITIALLY DEFERRED
                 );"
            )
            .is_ok());
        // A deferred foreign-key violation fails the read's COMMIT and keeps
        // its transaction open until the read abandons it.
        let failed = store.in_counterfactual_read(|store| {
            Ok(Ok(store
                .conn
                .execute_batch("INSERT INTO read_child VALUES (1)")
                .is_ok()))
        });
        assert!(matches!(failed, Err(CoreError::Storage(_))));
        assert!(store.conn.is_autocommit());
        let children = store
            .conn
            .query_row("SELECT count(*) FROM read_child", [], |row| {
                row.get::<_, i64>(0)
            });
        assert!(matches!(children, Ok(0)));
    }

    /// A rejection is reported only while its rollback is guaranteed: once
    /// the rollback itself fails, the unknown outcome wins.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_failed_rollback_wins_over_a_rejection() {
        let store = super::super::tests::new_store();
        // An open transaction makes the counterfactual scope a savepoint.
        assert!(store.conn.execute_batch("BEGIN").is_ok());
        let rejected =
            store.in_counterfactual_scope(|_| Ok(Err::<(), _>(StoreError::CorruptState)));
        assert!(matches!(rejected, Ok(Err(StoreError::CorruptState))));
        // Releasing the savepoint inside the scope makes its rollback fail.
        let unknown = store.in_counterfactual_scope(|store| {
            assert!(store
                .conn
                .execute_batch("RELEASE SAVEPOINT pigloros_protected_effect")
                .is_ok());
            Ok(Err::<(), _>(StoreError::CorruptState))
        });
        assert!(matches!(unknown, Err(CoreError::StorageOutcomeUnknown(_))));
        assert!(store.conn.execute_batch("ROLLBACK").is_ok());
    }
}
