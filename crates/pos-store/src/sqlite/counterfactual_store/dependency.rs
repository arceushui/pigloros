//! `SQLite` rows and ports of the ADR-064 dependency record.
//!
//! The recording methods of [`CounterfactualDependencyRecordingPortV1`] run
//! the storage port's own write path and insert the record's rows inside the
//! same `BEGIN IMMEDIATE` transaction, so a stale, conflicting, rejected, or
//! failed commit records nothing. The read methods of
//! [`CounterfactualDependencyReadPortV1`] page the rows with keyset queries.
//!
//! # Schema
//!
//! Six additive tables, two indexes, and twenty guard triggers, created and
//! validated like the rest of the counterfactual schema:
//!
//! - `counterfactual_dependency_records` holds one row per recorded Tick
//!   record: its set, its Tick (persisted apart from the node Ticks), and the
//!   node, edge, and declared-input counts of the record. Summing these rows
//!   gives the stored counts of a set, so the capacity check sums one summary
//!   row per recorded Tick of the set instead of counting every node and edge.
//! - `counterfactual_dependency_nodes` holds the nodes, keyed by their set and
//!   position key `(tick, scheduler_position, owner_id, output_ordinal)`, with
//!   a second unique key on the set and artifact digest. The primary key
//!   index is the canonical read order, so rows are served ordered by
//!   position key across records, never by insertion order. A node stores its
//!   class code, origin code, schema ID, artifact digest, the declared input
//!   digests as one blob of concatenated 32-byte digests, and its provenance
//!   digest.
//! - `counterfactual_dependency_edges` holds the edges keyed by their set,
//!   consumer position key, and source digest (the `IDP1` edge-list order). An
//!   edge stores the exact `IDP1` bytes and the consumer's schema ID and
//!   artifact digest, which are not part of the key; a read re-validates the
//!   bytes against them with `DependencyEdgeRecordV1::try_from_canonical`.
//! - `counterfactual_dependency_commit_ranges` holds, per Timeline, one row per
//!   committed factual Tick of the Timeline's own set: the Tick and the
//!   first and last `seq` it owns. Its primary key is `(timeline_id, tick)`,
//!   and the index `counterfactual_dependency_commit_ranges_by_last_seq` on
//!   `(timeline_id, last_seq)` serves the head and cut reads.
//! - `counterfactual_dependency_event_nodes` holds, per Timeline, the node
//!   each committed `seq` is bound to: the Tick that recorded it and the node's
//!   artifact digest. Its primary key is `(timeline_id, seq)`, and a second
//!   unique key on the Timeline and artifact digest serves the bound `seq` of
//!   a digest lookup.
//! - `counterfactual_dependency_fold_heads` holds, per Timeline, one row per
//!   scheduled Tick of the Timeline's own set (ADR-064 R4.4): the Tick, the
//!   scanned-through `seq`, and the head artifact digest (32 zero bytes when
//!   there is no head). Its primary key is `(timeline_id, tick)` and serves
//!   the cursor read. The pipeline commit inserts one row with every
//!   scheduled Tick, in the Tick's transaction; a human Tick and a seeded
//!   Tick insert none.
//! - The index `counterfactual_dependency_nodes_by_owner` on the nodes table,
//!   over `(timeline_id, generation, owner_id, tick)`, serves the latest step
//!   node of an owner. Both index names carry no `idx_` prefix, on purpose:
//!   they follow the module's trigger naming,
//!   `counterfactual_dependency_<table>_<what>`.
//!
//! A set is addressed by a Timeline ID and a generation key. A Fork
//! generation's provisional rows use the generation itself (at least `1`); the
//! committed prefix of a Timeline uses the reserved key `-1`. No write path
//! records a prefix yet (#554), so those rows exist only when the
//! `test-support` seeding function installs them, and the tables keep and
//! serve them. The keys can never meet: a check ties the origin code to the
//! key, and generation `0` holds no rows.
//!
//! The six tables refuse an update, refuse a delete outside the marked #530
//! purge (the same `counterfactual_purge_fence` condition as the four delete
//! guards of the storage tables), and refuse an insert that repeats a key.
//! The record Tick guard also refuses an insert that is not above every Tick
//! already recorded in its set, so the database enforces what the adapter
//! checks. A node has two unique keys and one insert guard for each, a single
//! condition per guard so each lookup is one index probe; together they stop
//! `INSERT OR REPLACE` from deleting and rewriting a node past the other
//! guards.
//!
//! # Decisions
//!
//! - **Order of checks.** Both writes take the erasure fence, then refuse an
//!   admitted Fork and look the Fork up, like the in-memory adapter: a record
//!   on an unknown, protected, or admitted Fork gets the Fork's error, never
//!   `BindingMismatch`. An invalidation then checks its record before the
//!   basis, like the contract's reference model: a record that is not
//!   provisional or not at the command's first Tick is `BindingMismatch` even
//!   when the basis is stale. A later Tick rechecks the basis first and
//!   reports `Stale` before it checks the record; then it checks, in order,
//!   provisional, record Tick, node collisions, and set capacity, all before
//!   the Tick's drafts are appended.
//! - **One write path.** The plain and the recording write of each operation
//!   run the same helper, which takes the record as an `Option`, so a plain
//!   write records nothing and cannot drift from the recording one.
//! - **First record of a generation.** The record of an invalidation opens an
//!   empty set at the command's first Tick, so it needs no Tick, collision, or
//!   capacity check: a record is bounded far below the set bounds.
//! - **Record Tick.** It must be above the highest Tick recorded in the set,
//!   or, while the set has no record, not below the first Tick persisted in
//!   the generation's receipt row. A generation with no receipt row (a
//!   generic Fork id re-created after a purge resumes at its floor without an
//!   invalidation) has no first Tick, so a later Tick with a record is
//!   `BindingMismatch`.
//! - **Capacity.** The check sums the stored counts of the set's record rows
//!   and trusts them; it does not recount the node and edge rows. That is the
//!   accepted trust boundary: this adapter alone writes the counts, in the
//!   same transaction as the rows they describe, and the immutability guard
//!   keeps them from changing. A count that drifted low (only possible by
//!   editing the file with the guards dropped) lets a record in that the real
//!   rows would exceed; a negative or invalid count is `CorruptState`.
//! - **Collisions.** One indexed lookup per node finds a position key or an
//!   artifact digest the set already holds, `DuplicateIdentity`; the unique
//!   keys and the insert guard are the backstop.
//! - **Reads.** A parent-prefix read needs a visible parent Timeline and runs
//!   under the parent's own erasure read fence and its inherited scopes. A
//!   Fork read needs a published Fork and runs under the Fork's fence. Both
//!   resolve through the read scope the storage reads use, so they see the
//!   host's savepoint and refuse an unsettled in-doubt write. A stored row
//!   that fails re-validation, or lies outside the requested scope, is
//!   `CorruptState`.
//! - **Factual prefix reads.** [`FactualPrefixReadPortV1`] runs under the
//!   Timeline's own erasure read fence and its inherited scopes, at one read
//!   point. It stitches the Timeline's own committed prefix set with every
//!   ancestor's set through that ancestor's cut, as the Memory adapter does:
//!   an ancestor's Ticks are visible when they end at or before the fork
//!   point `seq`, a lookup that finds nothing continues in the next older
//!   set, and a `seq` inside a Tick is a mid-Tick cut. A parent-prefix page
//!   read stitches the same way, each ancestor serving only its visible
//!   Ticks. An unknown or concealed Timeline, or one whose ancestor was
//!   deleted, is `TimelineNotFound`. A stored row that fails re-validation
//!   is a storage fault, and so is any read of a pre-schema read-only file,
//!   which holds none of the tables, even a read with nothing to look up.
//!   The set counts are the sums of the Timeline's own record rows.
//! - **Fold reads (ADR-064 R4).** They run under the same fence and read
//!   point. The fold cursor is the latest fold-head row of the nearest
//!   segment that holds one at or below its visible Tick (an ancestor's cut
//!   Tick), with the node its head digest names resolved through the
//!   segments like a digest lookup; a head of 32 zero bytes names none, and
//!   one that names no visible node is a storage fault. The fold window reads
//!   the newest at most 65,537 Events of the logical range through the
//!   ancestry segments, one indexed statement per segment, newest first, until
//!   the limit is reached, taking the `seq`, type, and payload hash but never
//!   the payload, and keeps the newest 65,536 with their Event bindings,
//!   resolved like `nodes_for_committed_events`.
//! - **Install path.** One insert function records a committed Tick: its
//!   record, nodes, and edges under the prefix key, its commit range, and its
//!   Event bindings. The pipeline commit calls it inside its own transaction,
//!   after it has checked the Tick declaration against the Timeline's prefix
//!   and appended the Events; `seed_factual_prefix` (`test-support` only)
//!   calls it, in one transaction, for seeded Ticks.
//! - **Event binding digest key.** This is a decision beyond the ADR's list of
//!   tables, keys, and guards: `counterfactual_dependency_event_nodes` has
//!   `UNIQUE (timeline_id, artifact_digest)` and the `digest_not_replaced`
//!   guard trigger. The lookup of the `seq` a digest is bound to needs that
//!   index, and the key mirrors the in-memory adapter's single-valued
//!   `bound_seqs`, which holds at most one `seq` per digest. One digest binds
//!   at most one `seq` (R3.7.2(iv)). The adapters differ only at the seeding
//!   seam: the in-memory seam overwrites a repeated digest silently, while this
//!   one aborts the whole seeding call. Both are test seams; the pipeline
//!   commit refuses a repeated digest before it writes any binding.
//! - **Commit range order.** The head and split reads assume that the commit
//!   ranges of a Timeline are disjoint and ascend with their Ticks. The schema
//!   guards the Tick order of the records but not the `seq` order of the
//!   ranges: the single writer is the trust boundary, and the #554 admission
//!   enforces the order before it installs a Tick.
//! - **Batched reads.** `nodes_for_committed_events` and `nodes_by_digest` walk
//!   the ancestry once and run one statement per segment for the whole request
//!   (R3.7.6), binding the requested `seq`s or digests as one JSON array that
//!   `json_each` joins. A request resolves in the nearest segment that holds
//!   it, so a segment only gets the requests the newer segments left open. An
//!   empty request runs no lookup statement (the schema probe and the ancestry
//!   walk still run); a request costs the ancestry-walk statements plus at most
//!   one lookup statement per segment.
//! - **`SQLite`-only differences.** `SQLite` stores signed 64-bit integers, so:
//!   a record Tick above `i64::MAX` is `FieldOutOfBounds` before any fence,
//!   Fork lookup, or transaction, and a first Tick above it is rejected the
//!   same way; a cursor Tick above it is `BindingMismatch` before any fence
//!   or Fork lookup; a parent-prefix `through_tick` above it selects every
//!   row; and the rows of an older generation are retained but unreachable
//!   (a read names the current generation only), where the in-memory adapter
//!   keeps only the current generation's set. One more difference is not
//!   about integers: a parent-prefix read of an existing Timeline on a
//!   pre-schema read-only file is `ForkNotFound`, not an empty page, because
//!   the tables do not exist there and cannot be created, so the read fails
//!   closed as not found.
//! - **Deletion.** The marked purge of a deleted Timeline also deletes its
//!   edges, nodes, records, commit ranges, Event bindings, and fold heads,
//!   whether they are its Fork generations' or its own committed prefix. A
//!   re-created generic Fork's Timeline ID starts with empty sets. An
//!   admitted (ADR-099) Fork is never deleted (ADR-099 revision 13), so its
//!   sets are never purged.
//! - **Existing files.** The tables are additive and created with
//!   `IF NOT EXISTS`; a writable open of a file with the storage tables but
//!   without these creates them empty, and a read-only open of such a file
//!   fails the exact validation. There is no migration. Operationally, a file
//!   written by the #337 storage schema and never opened writably since
//!   refuses a read-only open until one writable open adds the new tables;
//!   that is acceptable under the no-migration, replacement-first rule.

use pos_core::counterfactual_dependency::encode_row_values_v1;
#[cfg(any(test, feature = "test-support"))]
use pos_core::counterfactual_store::test_fixtures::SeededFactualTickV1;
use pos_core::factual_dependency::BoundFactualNodeV1;
use pos_core::{
    CoreError, CounterfactualBasisV1, CounterfactualDependencyErrorV1 as DepError,
    CounterfactualDependencyReadPortV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualInvalidationCommandV1, CounterfactualInvalidationOutcomeV1,
    CounterfactualTickOutcomeV1, DependencyEdgeRecordV1, DependencyNodeCoordinateV1,
    DependencyNodeRecordV1, DependencyPageCursorV1, DependencyPageRequestV1, DependencyPageV1,
    DependencyPagedRowV1, DependencyReadScopeV1, ErasureProtectedOperationV1, Event, FactualCutV1,
    FactualFoldCursorV1, FactualFoldWindowV1, FactualHeadV1, FactualOwnerIdV1,
    FactualPrefixReadPortV1, Hash, Hasher, Kind, PersonColumnV1, PersonKeyColumnV1,
    PersonRecordRefV1, PersonRecordSaltV1, PersonTickRefV1, PersonTickRowRefV1, PersonTickTableV1,
    PipelineAdmissionBasisV1, PipelineDraftBatchV1, RecordedDependencyClassV1,
    RecordedNodeOriginV1, RecordedSetCountsV1, Seq, SeqRange, TickDependencyRecordV1, TimelineId,
};
use rusqlite::{params, Connection, OptionalExtension, Params, Row};

use super::sealed_row::{
    key_columns, open_tick_values, open_values, seal_values, tick_generation, KeyColumnsV1,
    OpenTickV1, SealedReadV1,
};
use super::{
    counterfactual_schema_present, lift, read_fork_state, settle, sql_integer, stored_hash,
    stored_u64, then_staged, CounterfactualSchemaObjectV1, Staged, StoreError,
};
use crate::factual_tick_plan::{
    fold_cursor_of, fold_window_of, plan_tick, FactualInstallV1, FoldEntryV1, PlannedTickV1,
    TickPrefixV1, FOLD_READ_LIMIT,
};
use crate::person_seal::{PersonSealerV1, PersonStoreKeyV1, PersonStoreTickSealerV1};
use crate::sqlite::{seq_as_i64, SqliteSchemaColumn, SqliteSchemaTable, SqliteStore};
use crate::COUNTERFACTUAL_SEAL;

/// The generation key of a parent Timeline's committed prefix.
const PREFIX_GENERATION: i64 = -1;

/// The table that a fold head's sealed column belongs to.
const FOLD_HEADS_TABLE_NAME: &str = "counterfactual_dependency_fold_heads";

/// Bytes of one stored digest.
const HASH_BYTES: usize = 32;

/// The generation key rule every table shares.
const GENERATION_CHECK: &str = "CHECK (generation = -1 OR generation >= 1)";

/// A primary-key column of a schema constant. A macro, not a function: the
/// schema constants are built at compile time, so a function body would never
/// run and would show as uncovered code.
macro_rules! key_column {
    ($name:literal, $kind:literal) => {
        SqliteSchemaColumn {
            name: $name,
            kind: $kind,
            not_null: true,
            primary_key: true,
        }
    };
}

/// A non-key column of a schema constant (see `key_column`).
macro_rules! data_column {
    ($name:literal, $kind:literal) => {
        SqliteSchemaColumn {
            name: $name,
            kind: $kind,
            not_null: true,
            primary_key: false,
        }
    };
}

/// Tick records: the Tick persisted apart from the node Ticks, and the counts
/// the capacity check sums.
pub(super) const RECORDS_TABLE: SqliteSchemaTable = SqliteSchemaTable {
    name: "counterfactual_dependency_records",
    columns_query: "PRAGMA table_info(counterfactual_dependency_records)",
    columns: &[
        key_column!("timeline_id", "TEXT"),
        key_column!("generation", "INTEGER"),
        key_column!("record_tick", "INTEGER"),
        data_column!("node_count", "INTEGER"),
        data_column!("edge_count", "INTEGER"),
        data_column!("input_count", "INTEGER"),
        optional_column!("salt", "BLOB"),
        optional_column!("key_person", "TEXT"),
        optional_column!("key_epoch", "INTEGER"),
    ],
    constraints: &[
        GENERATION_CHECK,
        "CHECK (record_tick >= 0)",
        "CHECK (node_count >= 0)",
        "CHECK (edge_count >= 0)",
        "CHECK (input_count >= 0)",
    ],
};

/// Nodes keyed by their set and position key, unique by artifact digest.
pub(super) const NODES_TABLE: SqliteSchemaTable = SqliteSchemaTable {
    name: "counterfactual_dependency_nodes",
    columns_query: "PRAGMA table_info(counterfactual_dependency_nodes)",
    columns: &[
        key_column!("timeline_id", "TEXT"),
        key_column!("generation", "INTEGER"),
        key_column!("tick", "INTEGER"),
        key_column!("scheduler_position", "INTEGER"),
        key_column!("owner_id", "TEXT"),
        key_column!("output_ordinal", "INTEGER"),
        data_column!("schema_id", "INTEGER"),
        data_column!("artifact_digest", "BLOB"),
        data_column!("class", "INTEGER"),
        data_column!("origin", "INTEGER"),
        data_column!("sealed", "BLOB"),
        data_column!("record_tick", "INTEGER"),
        data_column!("record_position", "INTEGER"),
    ],
    constraints: &[
        GENERATION_CHECK,
        "CHECK ((generation = -1) = (origin = 0))",
        "CHECK (tick >= 0)",
        "CHECK (scheduler_position BETWEEN 0 AND 4294967295)",
        "CHECK (length(CAST(owner_id AS BLOB)) BETWEEN 1 AND 128)",
        "CHECK (output_ordinal BETWEEN 0 AND 4294967295)",
        "CHECK (schema_id BETWEEN 1 AND 4294967295)",
        "CHECK (length(artifact_digest) IN (32, 48))",
        "CHECK (class BETWEEN 0 AND 4)",
        "CHECK (origin IN (0, 1))",
        "CHECK (record_tick >= 0)",
        "CHECK (record_position >= 0)",
        "UNIQUE (timeline_id, generation, artifact_digest)",
    ],
};

/// Edges keyed by their set, consumer position key, and source digest.
pub(super) const EDGES_TABLE: SqliteSchemaTable = SqliteSchemaTable {
    name: "counterfactual_dependency_edges",
    columns_query: "PRAGMA table_info(counterfactual_dependency_edges)",
    columns: &[
        key_column!("timeline_id", "TEXT"),
        key_column!("generation", "INTEGER"),
        key_column!("tick", "INTEGER"),
        key_column!("scheduler_position", "INTEGER"),
        key_column!("owner_id", "TEXT"),
        key_column!("output_ordinal", "INTEGER"),
        key_column!("source_digest", "BLOB"),
        data_column!("consumer_schema_id", "INTEGER"),
        data_column!("sealed", "BLOB"),
        data_column!("record_tick", "INTEGER"),
        data_column!("record_position", "INTEGER"),
    ],
    constraints: &[
        GENERATION_CHECK,
        "CHECK (tick >= 0)",
        "CHECK (scheduler_position BETWEEN 0 AND 4294967295)",
        "CHECK (length(CAST(owner_id AS BLOB)) BETWEEN 1 AND 128)",
        "CHECK (output_ordinal BETWEEN 0 AND 4294967295)",
        "CHECK (length(source_digest) IN (32, 48))",
        "CHECK (consumer_schema_id BETWEEN 1 AND 4294967295)",
        "CHECK (record_tick >= 0)",
        "CHECK (record_position >= 0)",
    ],
};

/// Commit ranges: the Tick and the `seq` range of each committed factual Tick
/// of a Timeline's own set.
pub(super) const COMMIT_RANGES_TABLE: SqliteSchemaTable = SqliteSchemaTable {
    name: "counterfactual_dependency_commit_ranges",
    columns_query: "PRAGMA table_info(counterfactual_dependency_commit_ranges)",
    columns: &[
        key_column!("timeline_id", "TEXT"),
        key_column!("tick", "INTEGER"),
        data_column!("first_seq", "INTEGER"),
        data_column!("last_seq", "INTEGER"),
    ],
    constraints: &[
        "CHECK (tick >= 1)",
        "CHECK (first_seq >= 1)",
        "CHECK (last_seq >= first_seq)",
    ],
};

/// Event bindings: the Tick that recorded the node of a committed `seq` and
/// the node's artifact digest, unique per Timeline.
pub(super) const EVENT_NODES_TABLE: SqliteSchemaTable = SqliteSchemaTable {
    name: "counterfactual_dependency_event_nodes",
    columns_query: "PRAGMA table_info(counterfactual_dependency_event_nodes)",
    columns: &[
        key_column!("timeline_id", "TEXT"),
        key_column!("seq", "INTEGER"),
        data_column!("tick", "INTEGER"),
        data_column!("artifact_digest", "BLOB"),
        optional_column!("key_person", "TEXT"),
        optional_column!("key_epoch", "INTEGER"),
    ],
    constraints: &[
        "CHECK (seq >= 1)",
        "CHECK (tick >= 1)",
        "CHECK (length(artifact_digest) IN (32, 48))",
        "UNIQUE (timeline_id, artifact_digest)",
    ],
};

/// Fold heads (ADR-064 R4.4): per Timeline, the fold cursor and the head
/// artifact digest each scheduled Tick of its own set wrote.
pub(super) const FOLD_HEADS_TABLE: SqliteSchemaTable = SqliteSchemaTable {
    name: "counterfactual_dependency_fold_heads",
    columns_query: "PRAGMA table_info(counterfactual_dependency_fold_heads)",
    columns: &[
        key_column!("timeline_id", "TEXT"),
        key_column!("tick", "INTEGER"),
        data_column!("scanned_through", "INTEGER"),
        data_column!("sealed", "BLOB"),
        optional_column!("key_person", "TEXT"),
        optional_column!("key_epoch", "INTEGER"),
    ],
    constraints: &["CHECK (tick >= 1)", "CHECK (scanned_through >= 0)"],
};

// The `WHEN NOT EXISTS (... counterfactual_purge_fence ...)` clause is
// repeated in six trigger bodies here and in four in the parent module, ten
// copies in all, on purpose: the exact-body validation compares literal text,
// so the ten copies must stay identical.
pub(super) const RECORDS_RETAINED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_records_retained",
    body: "BEFORE DELETE ON counterfactual_dependency_records
           WHEN NOT EXISTS (
               SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.timeline_id
           )
           BEGIN SELECT RAISE(ABORT, 'dependency record is retained'); END",
};

pub(super) const RECORDS_IMMUTABLE: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_records_immutable",
    body: "BEFORE UPDATE ON counterfactual_dependency_records
           BEGIN SELECT RAISE(ABORT, 'dependency record is immutable'); END",
};

/// A record Tick must be above every Tick of its set; an equal Tick is the
/// replaced row of an upsert and is refused too.
pub(super) const RECORDS_MONOTONIC: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_records_monotonic",
    body: "BEFORE INSERT ON counterfactual_dependency_records
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_records
               WHERE timeline_id = NEW.timeline_id AND generation = NEW.generation
                 AND record_tick >= NEW.record_tick
           )
           BEGIN SELECT RAISE(ABORT, 'dependency record Tick must increase'); END",
};

pub(super) const NODES_RETAINED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_nodes_retained",
    body: "BEFORE DELETE ON counterfactual_dependency_nodes
           WHEN NOT EXISTS (
               SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.timeline_id
           )
           BEGIN SELECT RAISE(ABORT, 'dependency node is retained'); END",
};

pub(super) const NODES_IMMUTABLE: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_nodes_immutable",
    body: "BEFORE UPDATE ON counterfactual_dependency_nodes
           BEGIN SELECT RAISE(ABORT, 'dependency node is immutable'); END",
};

/// Guards the artifact digest key of a node, so a replacing insert deletes no
/// node that holds the digest.
pub(super) const NODES_DIGEST_NOT_REPLACED: CounterfactualSchemaObjectV1 =
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_dependency_nodes_digest_not_replaced",
        body: "BEFORE INSERT ON counterfactual_dependency_nodes
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_nodes
               WHERE timeline_id = NEW.timeline_id AND generation = NEW.generation
                 AND artifact_digest = NEW.artifact_digest
           )
           BEGIN SELECT RAISE(ABORT, 'dependency node digest is already recorded'); END",
    };

/// Guards the position key of a node, so a replacing insert deletes no node
/// that holds the key. One condition per trigger keeps each lookup on one
/// index.
pub(super) const NODES_KEY_NOT_REPLACED: CounterfactualSchemaObjectV1 =
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_dependency_nodes_key_not_replaced",
        body: "BEFORE INSERT ON counterfactual_dependency_nodes
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_nodes
               WHERE timeline_id = NEW.timeline_id AND generation = NEW.generation
                 AND tick = NEW.tick AND scheduler_position = NEW.scheduler_position
                 AND owner_id = NEW.owner_id AND output_ordinal = NEW.output_ordinal
           )
           BEGIN SELECT RAISE(ABORT, 'dependency node key is already recorded'); END",
    };

pub(super) const EDGES_RETAINED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_edges_retained",
    body: "BEFORE DELETE ON counterfactual_dependency_edges
           WHEN NOT EXISTS (
               SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.timeline_id
           )
           BEGIN SELECT RAISE(ABORT, 'dependency edge is retained'); END",
};

pub(super) const EDGES_IMMUTABLE: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_edges_immutable",
    body: "BEFORE UPDATE ON counterfactual_dependency_edges
           BEGIN SELECT RAISE(ABORT, 'dependency edge is immutable'); END",
};

pub(super) const EDGES_NOT_REPLACED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_edges_not_replaced",
    body: "BEFORE INSERT ON counterfactual_dependency_edges
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_edges
               WHERE timeline_id = NEW.timeline_id AND generation = NEW.generation
                 AND tick = NEW.tick AND scheduler_position = NEW.scheduler_position
                 AND owner_id = NEW.owner_id AND output_ordinal = NEW.output_ordinal
                 AND source_digest = NEW.source_digest
           )
           BEGIN SELECT RAISE(ABORT, 'dependency edge is already recorded'); END",
};

pub(super) const RANGES_RETAINED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_commit_ranges_retained",
    body: "BEFORE DELETE ON counterfactual_dependency_commit_ranges
           WHEN NOT EXISTS (
               SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.timeline_id
           )
           BEGIN SELECT RAISE(ABORT, 'dependency commit range is retained'); END",
};

pub(super) const RANGES_IMMUTABLE: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_commit_ranges_immutable",
    body: "BEFORE UPDATE ON counterfactual_dependency_commit_ranges
           BEGIN SELECT RAISE(ABORT, 'dependency commit range is immutable'); END",
};

pub(super) const RANGES_NOT_REPLACED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_commit_ranges_not_replaced",
    body: "BEFORE INSERT ON counterfactual_dependency_commit_ranges
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_commit_ranges
               WHERE timeline_id = NEW.timeline_id AND tick = NEW.tick
           )
           BEGIN SELECT RAISE(ABORT, 'dependency commit range is already recorded'); END",
};

pub(super) const BINDINGS_RETAINED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_event_nodes_retained",
    body: "BEFORE DELETE ON counterfactual_dependency_event_nodes
           WHEN NOT EXISTS (
               SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.timeline_id
           )
           BEGIN SELECT RAISE(ABORT, 'dependency event node is retained'); END",
};

pub(super) const BINDINGS_IMMUTABLE: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_event_nodes_immutable",
    body: "BEFORE UPDATE ON counterfactual_dependency_event_nodes
           BEGIN SELECT RAISE(ABORT, 'dependency event node is immutable'); END",
};

/// Guards the `seq` key of a binding, so a replacing insert deletes no binding
/// that holds the `seq`.
pub(super) const BINDINGS_SEQ_NOT_REPLACED: CounterfactualSchemaObjectV1 =
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_dependency_event_nodes_seq_not_replaced",
        body: "BEFORE INSERT ON counterfactual_dependency_event_nodes
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_event_nodes
               WHERE timeline_id = NEW.timeline_id AND seq = NEW.seq
           )
           BEGIN SELECT RAISE(ABORT, 'dependency event node is already recorded'); END",
    };

/// Guards the artifact digest key of a binding, so a replacing insert deletes
/// no binding that holds the digest.
pub(super) const BINDINGS_DIGEST_NOT_REPLACED: CounterfactualSchemaObjectV1 =
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_dependency_event_nodes_digest_not_replaced",
        body: "BEFORE INSERT ON counterfactual_dependency_event_nodes
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_event_nodes
               WHERE timeline_id = NEW.timeline_id AND artifact_digest = NEW.artifact_digest
           )
           BEGIN SELECT RAISE(ABORT, 'dependency event node digest is already recorded'); END",
    };

pub(super) const FOLD_HEADS_RETAINED: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "trigger",
    name: "counterfactual_dependency_fold_heads_retained",
    body: "BEFORE DELETE ON counterfactual_dependency_fold_heads
           WHEN NOT EXISTS (
               SELECT 1 FROM counterfactual_purge_fence WHERE fork_id = OLD.timeline_id
           )
           BEGIN SELECT RAISE(ABORT, 'dependency fold head is retained'); END",
};

pub(super) const FOLD_HEADS_IMMUTABLE: CounterfactualSchemaObjectV1 =
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_dependency_fold_heads_immutable",
        body: "BEFORE UPDATE ON counterfactual_dependency_fold_heads
           BEGIN SELECT RAISE(ABORT, 'dependency fold head is immutable'); END",
    };

/// Guards the Tick key of a fold head, so a replacing insert deletes no fold
/// head that holds the key.
pub(super) const FOLD_HEADS_NOT_REPLACED: CounterfactualSchemaObjectV1 =
    CounterfactualSchemaObjectV1 {
        kind: "trigger",
        name: "counterfactual_dependency_fold_heads_not_replaced",
        body: "BEFORE INSERT ON counterfactual_dependency_fold_heads
           WHEN EXISTS (
               SELECT 1 FROM counterfactual_dependency_fold_heads
               WHERE timeline_id = NEW.timeline_id AND tick = NEW.tick
           )
           BEGIN SELECT RAISE(ABORT, 'dependency fold head is already recorded'); END",
    };

/// Serves the head and cut reads: the commit ranges of a Timeline by last `seq`.
pub(super) const RANGES_BY_LAST_SEQ: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "index",
    name: "counterfactual_dependency_commit_ranges_by_last_seq",
    body: "ON counterfactual_dependency_commit_ranges(timeline_id, last_seq)",
};

/// Serves the latest step node of an owner.
pub(super) const NODES_BY_OWNER: CounterfactualSchemaObjectV1 = CounterfactualSchemaObjectV1 {
    kind: "index",
    name: "counterfactual_dependency_nodes_by_owner",
    body: "ON counterfactual_dependency_nodes(timeline_id, generation, owner_id, tick)",
};

/// One recorded set: the Timeline that owns it and its generation key.
struct DependencySetV1 {
    owner: TimelineId,
    timeline: String,
    generation: i64,
}

/// The key a page resumes after: Tick, scheduler position, owner, output
/// ordinal, and the edge source digest (none for a node cursor).
type CursorKeyV1 = (i64, i64, String, i64, Option<Hash>);

impl DependencySetV1 {
    fn new(timeline: TimelineId, generation: i64) -> Self {
        Self {
            owner: timeline,
            timeline: timeline.to_string(),
            generation,
        }
    }

    /// The row key of a node of this set: its primary key columns. An edge
    /// row's key adds its stored source digest.
    fn row_key<'a>(
        &'a self,
        tick: i64,
        position: i64,
        owner: &'a str,
        ordinal: i64,
    ) -> [PersonKeyColumnV1<'a>; 6] {
        [
            PersonKeyColumnV1::Text(&self.timeline),
            PersonKeyColumnV1::Integer(self.generation),
            PersonKeyColumnV1::Integer(tick),
            PersonKeyColumnV1::Integer(position),
            PersonKeyColumnV1::Text(owner),
            PersonKeyColumnV1::Integer(ordinal),
        ]
    }
}

/// One page read: its set and its window.
struct PageQueryV1<'a> {
    set: &'a DependencySetV1,
    window: PageWindowV1<'a>,
}

/// Raw node columns after the set, in the node SELECT column order: position
/// key, schema ID, sealed artifact digest, class code, origin code, the sealed
/// input and provenance digests, and the Tick and position of the row in its
/// record.
type NodeRowV1 = (
    i64,
    i64,
    String,
    i64,
    i64,
    Vec<u8>,
    i64,
    i64,
    Vec<u8>,
    i64,
    i64,
);

/// Raw edge columns after the set, in the edge SELECT column order: position
/// key, sealed source digest, the consumer's schema ID, the sealed consumer
/// digest and `IDP1` bytes, and the Tick and position of the row in its record.
type EdgeRowV1 = (i64, i64, String, i64, Vec<u8>, i64, Vec<u8>, i64, i64);

/// Raw set aggregates, in the `SET_STATE_SQL` column order: recorded node,
/// edge, and declared-input totals, the highest record Tick, and the
/// generation's first Tick.
type SetStateRowV1 = (i64, i64, i64, Option<i64>, Option<i64>);

/// One page window: the last Tick it may return, the key it resumes after,
/// and the most rows it may return (one more than the page limit for a whole
/// page).
struct PageWindowV1<'a> {
    tick_bound: i64,
    after: &'a CursorKeyV1,
    row_limit: i64,
}

/// Reads one kind of row for a page query.
type PageRowsFnV1<T> = fn(&SealedReadV1<'_>, &PageQueryV1<'_>) -> Staged<Vec<T>>;

/// The set aggregates a record is admitted against.
struct SetStateV1 {
    counts: RecordedSetCountsV1,
    last_tick: Option<u64>,
    first_tick: Option<u64>,
}

impl SetStateV1 {
    /// A record Tick must be above the highest recorded Tick, or, while the
    /// set has no record, not below the generation's first Tick.
    fn admit_tick(&self, tick: u64) -> Result<(), StoreError> {
        let admitted = self.last_tick.map_or_else(
            || self.first_tick.is_some_and(|first| tick >= first),
            |last| tick > last,
        );
        admitted.then_some(()).ok_or(StoreError::BindingMismatch)
    }
}

/// A Tick bound that fits `SQLite` or selects every row: a record Tick is
/// checked to fit before it is written, and the other callers only compare.
// The saturation is never reached when writing: node Ticks never exceed the
// record Tick, and the record Tick passed `sql_integer` up front.
fn sql_tick(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// A row count of one record, which is bounded far below `i64::MAX`.
// The saturation is never reached: counts are bounded by the per-record caps
// and the page limit.
fn sql_count(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// Narrow a stored integer to `u32`; out of range is corrupt.
fn stored_u32(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).or(Err(StoreError::CorruptState))
}

/// Widen a stored non-negative integer to `usize`; a negative is corrupt.
fn stored_count(value: i64) -> Result<usize, StoreError> {
    usize::try_from(value).or(Err(StoreError::CorruptState))
}

/// Split a blob of concatenated digests; a trailing partial digest is corrupt.
fn stored_hashes(bytes: &[u8]) -> Result<Vec<Hash>, StoreError> {
    bytes
        .chunks(HASH_BYTES)
        .map(|chunk| stored_hash(chunk.to_vec()))
        .collect()
}

/// Decode a stored class code, or fail as a corrupt read-back.
fn stored_class(code: i64) -> Result<RecordedDependencyClassV1, StoreError> {
    stored_u64(code).and_then(|code| {
        RecordedDependencyClassV1::from_code(code).or(Err(DepError::READ_BACK_FAULT))
    })
}

/// Decode a stored origin code, or fail as a corrupt read-back.
fn stored_origin(code: i64) -> Result<RecordedNodeOriginV1, StoreError> {
    stored_u64(code)
        .and_then(|code| RecordedNodeOriginV1::from_code(code).or(Err(DepError::READ_BACK_FAULT)))
}

/// Open and decode one stored node; a row that fails the contract's checks is
/// corrupt.
fn decode_node(
    read: &SealedReadV1<'_>,
    set: &DependencySetV1,
    row: NodeRowV1,
) -> Staged<DependencyNodeRecordV1> {
    let tick = read.tick(set.owner, set.generation, row.9);
    then_staged(tick, |tick| Ok(open_node(&tick, set, row)))
}

fn open_node(
    record: &OpenTickV1,
    set: &DependencySetV1,
    row: NodeRowV1,
) -> Result<DependencyNodeRecordV1, StoreError> {
    // Destructure in the `NodeRowV1` column order.
    let (tick, position, owner, ordinal, schema, digest, class, origin, sealed, _, place) = row;
    let digest = record
        .key
        .open_column(PersonColumnV1::Node(set.owner), &digest)
        .or(Err(StoreError::CorruptState));
    let values = stored_u64(place).and_then(|place| {
        let row_key = set.row_key(tick, position, &owner, ordinal);
        let row = PersonTickRowRefV1 {
            table: PersonTickTableV1::Nodes,
            row_key: &row_key,
            position: place,
        };
        open_tick_values::<2>(record, &row, &sealed)
    });
    let opened = digest.and_then(|digest| values.map(|values| (digest, values)));
    opened.and_then(|(digest, [inputs, provenance])| {
        match (
            stored_u64(tick),
            [position, ordinal, schema].map(stored_u32),
            stored_hash(provenance),
            stored_hashes(&inputs),
            stored_class(class),
            stored_origin(origin),
        ) {
            (
                Ok(tick),
                [Ok(position), Ok(ordinal), Ok(schema)],
                Ok(provenance),
                Ok(inputs),
                Ok(class),
                Ok(origin),
            ) => {
                DependencyNodeCoordinateV1::try_new(tick, position, owner, ordinal, schema, digest)
                    .and_then(|coordinate| {
                        DependencyNodeRecordV1::try_new(
                            coordinate, class, origin, inputs, provenance,
                        )
                    })
                    .or(Err(DepError::READ_BACK_FAULT))
            }
            _ => Err(DepError::READ_BACK_FAULT),
        }
    })
}

/// Open and decode one stored edge, re-validating its `IDP1` bytes against its
/// key.
fn decode_edge(
    read: &SealedReadV1<'_>,
    set: &DependencySetV1,
    row: EdgeRowV1,
) -> Staged<DependencyEdgeRecordV1> {
    let tick = read.tick(set.owner, set.generation, row.7);
    then_staged(tick, |tick| open_edge(&tick, set, row))
}

/// An edge row's key: its consumer's, then its sealed source digest.
fn edge_row_key<'a>(
    consumer: [PersonKeyColumnV1<'a>; 6],
    source: &'a [u8],
) -> [PersonKeyColumnV1<'a>; 7] {
    let source = PersonKeyColumnV1::Blob(source);
    std::array::from_fn(|column| consumer.get(column).copied().unwrap_or(source))
}

/// An edge's source digest is the one its bytes carry; the stored source
/// column must be that digest sealed.
fn open_edge(
    record: &OpenTickV1,
    set: &DependencySetV1,
    row: EdgeRowV1,
) -> Staged<DependencyEdgeRecordV1> {
    // Destructure in the `EdgeRowV1` column order.
    let (tick, position, owner, ordinal, source, schema, sealed, _, place) = row;
    let values = stored_u64(place).and_then(|place| {
        let consumer = set.row_key(tick, position, &owner, ordinal);
        let row_key = edge_row_key(consumer, &source);
        let row = PersonTickRowRefV1 {
            table: PersonTickTableV1::Edges,
            row_key: &row_key,
            position: place,
        };
        open_tick_values::<2>(record, &row, &sealed)
    });
    let edge = values.and_then(|[consumer, bytes]| {
        match (
            stored_u64(tick),
            [position, ordinal, schema].map(stored_u32),
            stored_hash(consumer),
        ) {
            (Ok(tick), [Ok(position), Ok(ordinal), Ok(schema)], Ok(consumer)) => {
                DependencyNodeCoordinateV1::try_new(
                    tick, position, owner, ordinal, schema, consumer,
                )
                .and_then(|coordinate| {
                    DependencyEdgeRecordV1::try_from_consumer_bytes(bytes, coordinate)
                })
                .or(Err(DepError::READ_BACK_FAULT))
            }
            _ => Err(DepError::READ_BACK_FAULT),
        }
    });
    then_staged(Ok(edge), |edge| {
        let column = PersonColumnV1::Node(set.owner);
        record
            .key
            .seal_column(column, edge.source_digest().as_bytes())
            .map(|sealed| {
                (sealed == source)
                    .then_some(edge)
                    .ok_or(DepError::READ_BACK_FAULT)
            })
    })
}

/// Decode the stored set aggregates; a negative or out-of-range value is corrupt.
fn decode_set_state(row: SetStateRowV1) -> Result<SetStateV1, StoreError> {
    // Destructure in the `SetStateRowV1` column order.
    let (nodes, edges, inputs, last, first) = row;
    match (
        [nodes, edges, inputs].map(stored_count),
        last.map(stored_u64).transpose(),
        first.map(stored_u64).transpose(),
    ) {
        ([Ok(nodes), Ok(edges), Ok(inputs)], Ok(last_tick), Ok(first_tick)) => Ok(SetStateV1 {
            counts: RecordedSetCountsV1 {
                nodes,
                edges,
                inputs,
            },
            last_tick,
            first_tick,
        }),
        _ => Err(StoreError::CorruptState),
    }
}

/// The key a page resumes after; every stored key is above the start key.
fn cursor_key(after: Option<&DependencyPageCursorV1>) -> Result<CursorKeyV1, StoreError> {
    after.map_or_else(
        || Ok((-1, 0, String::new(), 0, None)),
        |cursor| {
            sql_integer(cursor.tick())
                .or(Err(StoreError::BindingMismatch))
                .map(|tick| {
                    (
                        tick,
                        i64::from(cursor.scheduler_position()),
                        cursor.owner_id().to_owned(),
                        i64::from(cursor.output_ordinal()),
                        cursor.source_digest(),
                    )
                })
        },
    )
}

/// Keyset page of a set's nodes in canonical position-key order.
const NODE_PAGE_SQL: &str = "SELECT tick, scheduler_position, owner_id, output_ordinal,
            schema_id, artifact_digest, class, origin, sealed, record_tick, record_position
     FROM counterfactual_dependency_nodes
     WHERE timeline_id = ?1 AND generation = ?2 AND tick <= ?3
       AND (tick, scheduler_position, owner_id, output_ordinal) > (?4, ?5, ?6, ?7)
     ORDER BY tick, scheduler_position, owner_id, output_ordinal
     LIMIT ?8";

/// Keyset page of a set's edges by consumer node, each node's in the order of
/// its record, which is the order of the source digests.
const EDGE_PAGE_SQL: &str = "SELECT tick, scheduler_position, owner_id, output_ordinal,
            source_digest, consumer_schema_id, sealed, record_tick, record_position
     FROM counterfactual_dependency_edges
     WHERE timeline_id = ?1 AND generation = ?2 AND tick <= ?3
       AND (tick, scheduler_position, owner_id, output_ordinal, record_position)
           > (?4, ?5, ?6, ?7, ?8)
     ORDER BY tick, scheduler_position, owner_id, output_ordinal, record_position
     LIMIT ?9";

/// The record position of one consumer node's edge with a sealed source digest.
const EDGE_POSITION_SQL: &str = "SELECT record_position
     FROM counterfactual_dependency_edges
     WHERE timeline_id = ?1 AND generation = ?2 AND tick = ?3 AND scheduler_position = ?4
       AND owner_id = ?5 AND output_ordinal = ?6 AND source_digest = ?7";

/// The edges of one consumer node.
const NODE_EDGES_SQL: &str = "SELECT tick, scheduler_position, owner_id, output_ordinal,
            source_digest, consumer_schema_id, sealed, record_tick, record_position
     FROM counterfactual_dependency_edges
     WHERE timeline_id = ?1 AND generation = ?2 AND tick = ?3 AND scheduler_position = ?4
       AND owner_id = ?5 AND output_ordinal = ?6";

/// Collect the decoded rows of one page, or the first fault or rejection.
fn decoded<R, T>(rows: Vec<R>, decode: impl Fn(R) -> Staged<T>) -> Staged<Vec<T>> {
    let start: Staged<Vec<T>> = Ok(Ok(Vec::with_capacity(rows.len())));
    rows.into_iter().fold(start, |held, row| {
        then_staged(held, |mut found| {
            then_staged(decode(row), |item| {
                found.push(item);
                Ok(Ok(found))
            })
        })
    })
}

/// Read and decode one page of node rows after the cursor.
fn node_rows(
    read: &SealedReadV1<'_>,
    query: &PageQueryV1<'_>,
) -> Staged<Vec<DependencyNodeRecordV1>> {
    let (tick, position, owner, ordinal, _) = query.window.after;
    let values = params![
        query.set.timeline,
        query.set.generation,
        query.window.tick_bound,
        tick,
        position,
        owner,
        ordinal,
        query.window.row_limit
    ];
    all_rows(read.conn, NODE_PAGE_SQL, values, node_row)
        .and_then(|raw| decoded(raw, |row| decode_node(read, query.set, row)))
}

/// Read and decode one page of edge rows after the cursor.
fn edge_rows(
    read: &SealedReadV1<'_>,
    query: &PageQueryV1<'_>,
) -> Staged<Vec<DependencyEdgeRecordV1>> {
    let (tick, position, owner, ordinal, _) = query.window.after;
    then_staged(cursor_position(read, query), |after| {
        let values = params![
            query.set.timeline,
            query.set.generation,
            query.window.tick_bound,
            tick,
            position,
            owner,
            ordinal,
            after,
            query.window.row_limit
        ];
        all_rows(read.conn, EDGE_PAGE_SQL, values, edge_row)
            .and_then(|raw| decoded(raw, |row| decode_edge(read, query.set, row)))
    })
}

/// The record position that an edge page resumes after in the cursor's
/// consumer node. Without a cursor there is no such node, and the position is
/// not used.
///
/// The digest is found by its sealed form. A set whose node has no edge with
/// it opens the edges of that one node and resumes after the last one with a
/// smaller source digest.
fn cursor_position(read: &SealedReadV1<'_>, query: &PageQueryV1<'_>) -> Staged<i64> {
    let (tick, position, owner, ordinal, source) = query.window.after;
    let set = query.set;
    source.map_or(Ok(Ok(0)), |source| {
        let column = PersonColumnV1::Node(set.owner);
        let found = read
            .timeline_key(set.owner)
            .and_then(|key| key.seal_column(column, source.as_bytes()))
            .and_then(|sealed| {
                let values = params![
                    set.timeline,
                    set.generation,
                    tick,
                    position,
                    owner,
                    ordinal,
                    sealed
                ];
                optional_row(read.conn, EDGE_POSITION_SQL, values, first_column)
            });
        found.and_then(|found| {
            found.map_or_else(
                || last_smaller_position(read, query, source),
                |place| Ok(Ok(place)),
            )
        })
    })
}

/// The position of the last edge of the cursor's consumer node whose source
/// digest is below `source`; -1 if there is none.
fn last_smaller_position(
    read: &SealedReadV1<'_>,
    query: &PageQueryV1<'_>,
    source: Hash,
) -> Staged<i64> {
    let (tick, position, owner, ordinal, _) = query.window.after;
    let set = query.set;
    let values = params![set.timeline, set.generation, tick, position, owner, ordinal];
    all_rows(read.conn, NODE_EDGES_SQL, values, edge_row).and_then(|raw| {
        let edges = decoded(raw, |row| {
            let place = row.8;
            then_staged(decode_edge(read, set, row), |edge| {
                Ok(Ok((edge.source_digest(), place)))
            })
        });
        then_staged(edges, |edges| {
            let smaller = edges
                .into_iter()
                .filter(|(digest, _)| (..source).contains(digest));
            Ok(Ok(smaller.map(|(_, place)| place).max().unwrap_or(-1)))
        })
    })
}

/// Read the rows of every segment, in ancestry order, up to the window's row
/// limit in all; each segment serves only the Ticks it may show, and a window
/// already full skips the remaining segments.
fn window_rows<T>(
    read: &SealedReadV1<'_>,
    rows: PageRowsFnV1<T>,
    segments: &[SegmentV1],
    window: &PageWindowV1<'_>,
) -> Staged<Vec<T>> {
    let start: Staged<Vec<T>> = Ok(Ok(Vec::new()));
    segments.iter().fold(start, |held, segment| {
        then_staged(held, |mut found| {
            let row_limit = window.row_limit - sql_count(found.len());
            if row_limit <= 0 {
                return Ok(Ok(found));
            }
            let query = PageQueryV1 {
                set: &segment.set,
                window: PageWindowV1 {
                    tick_bound: window.tick_bound.min(segment.tick_bound),
                    after: window.after,
                    row_limit,
                },
            };
            then_staged(rows(read, &query), |more| {
                found.extend(more);
                Ok(Ok(found))
            })
        })
    })
}

/// Build the page of the fetched rows, which are after the request cursor and
/// one more than the limit at most. A cursor of the other row kind is the
/// caller's fault; a stored row that fails the page checks is corrupt state.
fn build_page<T: DependencyPagedRowV1 + Clone>(
    request: &DependencyPageRequestV1,
    rows: &[T],
) -> Result<DependencyPageV1<T>, StoreError> {
    // The rebuild clones the page, at most `MAX_DEPENDENCY_PAGE_ROWS_V1` rows:
    // that bound is the accepted price of telling a caller's fault from a
    // stored-row fault, since `try_new` is the only constructor that re-checks
    // the rows.
    DependencyPageV1::from_ordered(request, rows)
        .map_err(StoreError::from)
        .and_then(|page| {
            DependencyPageV1::try_new(request, page.items().to_vec(), page.next().cloned())
                .or(Err(DepError::READ_BACK_FAULT))
        })
}

/// The Timeline whose erasure read fence serves a scope.
const fn fence_timeline(scope: DependencyReadScopeV1) -> TimelineId {
    match scope {
        DependencyReadScopeV1::ParentPrefix { timeline, .. } => timeline,
        DependencyReadScopeV1::ForkGeneration(at) => at.fork,
    }
}

/// Aggregate the record rows of a set and read the generation's first Tick.
const SET_STATE_SQL: &str = "SELECT COALESCE(SUM(node_count), 0), COALESCE(SUM(edge_count), 0),
            COALESCE(SUM(input_count), 0), MAX(record_tick),
            (SELECT first_tick FROM counterfactual_generations
             WHERE fork_id = ?1 AND generation = ?2)
     FROM counterfactual_dependency_records WHERE timeline_id = ?1 AND generation = ?2";

/// Read the stored counts, highest record Tick, and first Tick of a set.
fn read_set_state(conn: &Connection, set: &DependencySetV1) -> Staged<SetStateV1> {
    conn.query_row(
        SET_STATE_SQL,
        params![set.timeline, set.generation],
        |row| <SetStateRowV1>::try_from(row),
    )
    .map_err(SqliteStore::into_storage_error)
    .map(decode_set_state)
}

/// The edges that the set's records through one Tick count.
const EDGE_SUM_SQL: &str = "SELECT COALESCE(SUM(edge_count), 0)
     FROM counterfactual_dependency_records
     WHERE timeline_id = ?1 AND generation = ?2 AND record_tick <= ?3";

/// The sum of the edge counts of every segment, each through the Tick it may
/// show.
fn sum_edge_counts(conn: &Connection, segments: &[SegmentV1], tick_bound: i64) -> Staged<u64> {
    let start: Staged<u64> = Ok(Ok(0));
    segments.iter().fold(start, |held, segment| {
        then_staged(held, |sum| {
            conn.query_row(
                EDGE_SUM_SQL,
                params![
                    segment.set.timeline,
                    segment.set.generation,
                    tick_bound.min(segment.tick_bound)
                ],
                |row| row.get::<_, i64>(0),
            )
            .map_err(SqliteStore::into_storage_error)
            .map(|count| stored_u64(count).map(|count| sum.saturating_add(count)))
        })
    })
}

/// Whether a node's artifact digest or position key is already in the set.
const COLLISION_SQL: &str = "SELECT EXISTS (
         SELECT 1 FROM counterfactual_dependency_nodes
         WHERE timeline_id = ?1 AND generation = ?2 AND artifact_digest = ?3
     ) OR EXISTS (
         SELECT 1 FROM counterfactual_dependency_nodes
         WHERE timeline_id = ?1 AND generation = ?2 AND tick = ?4
           AND scheduler_position = ?5 AND owner_id = ?6 AND output_ordinal = ?7
     )";

/// Whether any node of the record repeats a position key or an artifact
/// digest the set already holds; `key` seals the digests of the set's Timeline.
fn nodes_collide(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    set: &DependencySetV1,
    record: &TickDependencyRecordV1,
) -> Result<bool, CoreError> {
    let column = PersonColumnV1::Node(set.owner);
    conn.prepare_cached(COLLISION_SQL)
        .map_err(SqliteStore::into_storage_error)
        .and_then(|mut statement| {
            record.nodes().iter().try_fold(false, |found, node| {
                if found {
                    return Ok(true);
                }
                let coordinate = node.coordinate();
                key.seal_column(column, coordinate.artifact_digest().as_bytes())
                    .and_then(|digest| {
                        statement
                            .query_row(
                                params![
                                    set.timeline,
                                    set.generation,
                                    digest,
                                    sql_tick(coordinate.tick()),
                                    i64::from(coordinate.scheduler_position()),
                                    coordinate.owner_id(),
                                    i64::from(coordinate.output_ordinal())
                                ],
                                |row| row.get::<_, bool>(0),
                            )
                            .map_err(SqliteStore::into_storage_error)
                    })
            })
        })
}

/// Admit the record of a later Tick, if any: a plain Tick has none.
fn admit_later_record(
    conn: &Connection,
    sealer: &PersonSealerV1,
    set: &DependencySetV1,
    record: Option<&TickDependencyRecordV1>,
) -> Staged<()> {
    record.map_or(Ok(Ok(())), |record| {
        sealer
            .sqlite_timeline_key(conn, set.owner)
            .and_then(|key| admit_recorded_tick(conn, &key, set, record))
    })
}

/// Admit a record of a later Tick against the stored set: provisional, its
/// Tick, no repeated position key or digest, and the set bounds.
fn admit_recorded_tick(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    set: &DependencySetV1,
    record: &TickDependencyRecordV1,
) -> Staged<()> {
    then_staged(Ok(record.ensure_provisional()), |()| {
        then_staged(read_set_state(conn, set), |state| {
            then_staged(Ok(state.admit_tick(record.tick())), |()| {
                nodes_collide(conn, key, set, record).map(|collides| {
                    if collides {
                        Err(StoreError::DuplicateIdentity)
                    } else {
                        record
                            .ensure_set_capacity(state.counts)
                            .map_err(StoreError::from)
                    }
                })
            })
        })
    })
}

/// Admit the record of an invalidation, if any: provisional and at the first
/// Tick. It opens an empty set and is bounded far below the set bounds.
fn admit_first_record(
    record: Option<&TickDependencyRecordV1>,
    first_tick: u64,
) -> Result<(), StoreError> {
    record.map_or(Ok(()), |record| {
        record.ensure_provisional().and_then(|()| {
            (record.tick() == first_tick)
                .then_some(())
                .ok_or(StoreError::BindingMismatch)
        })
    })
}

/// Insert the record's summary row for the set and Tick, with the salt and key
/// that open its node and edge rows.
fn insert_record_row(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    set: &DependencySetV1,
    tick: i64,
    record: &TickDependencyRecordV1,
    salt: Option<PersonRecordSaltV1>,
) -> Result<(), CoreError> {
    let (person, epoch) = key_columns(key);
    conn.execute(
        "INSERT INTO counterfactual_dependency_records
         (timeline_id, generation, record_tick, node_count, edge_count, input_count,
          salt, key_person, key_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            set.timeline,
            set.generation,
            tick,
            sql_count(record.nodes().len()),
            sql_count(record.edges().len()),
            sql_count(record.declared_input_count()),
            salt.map(|salt| salt.as_slice().to_vec()),
            person,
            epoch
        ],
    )
    .map(|_| ())
    .map_err(SqliteStore::into_storage_error)
}

/// The declared input digests of a node as one blob of 32-byte digests.
fn input_blob(node: &DependencyNodeRecordV1) -> Vec<u8> {
    node.input_digests()
        .iter()
        .flat_map(|digest| *digest.as_bytes())
        .collect()
}

/// What one record's rows are sealed with and where they are written.
struct RecordWriteV1<'a> {
    conn: &'a Connection,
    key: &'a PersonStoreKeyV1,
    set: &'a DependencySetV1,
    record_tick: i64,
}

/// Insert every node of the record under the set, in the record's order.
fn insert_nodes(
    write: &RecordWriteV1<'_>,
    rows: &mut PersonStoreTickSealerV1,
    record: &TickDependencyRecordV1,
) -> Result<(), CoreError> {
    let set = write.set;
    write
        .conn
        .prepare_cached(
            "INSERT INTO counterfactual_dependency_nodes
             (timeline_id, generation, tick, scheduler_position, owner_id, output_ordinal,
              schema_id, artifact_digest, class, origin, sealed, record_tick, record_position)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )
        .map_err(SqliteStore::into_storage_error)
        .and_then(|mut statement| {
            (0_u64..).zip(record.nodes()).try_for_each(|(place, node)| {
                let coordinate = node.coordinate();
                let tick = sql_tick(coordinate.tick());
                let position = i64::from(coordinate.scheduler_position());
                let owner = coordinate.owner_id();
                let ordinal = i64::from(coordinate.output_ordinal());
                let row_key = set.row_key(tick, position, owner, ordinal);
                let row = PersonTickRowRefV1 {
                    table: PersonTickTableV1::Nodes,
                    row_key: &row_key,
                    position: place,
                };
                let inputs = input_blob(node);
                let provenance = node.provenance_digest();
                let values = encode_row_values_v1(&[&inputs, provenance.as_bytes()]);
                let column = PersonColumnV1::Node(set.owner);
                write
                    .key
                    .seal_column(column, coordinate.artifact_digest().as_bytes())
                    .and_then(|digest| {
                        rows.seal(&row, &values).and_then(|sealed| {
                            statement
                                .execute(params![
                                    set.timeline,
                                    set.generation,
                                    tick,
                                    position,
                                    owner,
                                    ordinal,
                                    i64::from(coordinate.schema_id()),
                                    digest,
                                    i64::from(node.class().code()),
                                    i64::from(node.origin().code()),
                                    sealed,
                                    write.record_tick,
                                    stored_place(place)
                                ])
                                .map(|_| ())
                                .map_err(SqliteStore::into_storage_error)
                        })
                    })
            })
        })
}

/// A position in a record as stored.
// The saturation is never reached: positions are bounded by the per-record caps.
fn stored_place(place: u64) -> i64 {
    i64::try_from(place).unwrap_or(i64::MAX)
}

/// Insert every edge of the record under the set, in the record's order.
fn insert_edges(
    write: &RecordWriteV1<'_>,
    rows: &mut PersonStoreTickSealerV1,
    record: &TickDependencyRecordV1,
) -> Result<(), CoreError> {
    let set = write.set;
    write
        .conn
        .prepare_cached(
            "INSERT INTO counterfactual_dependency_edges
             (timeline_id, generation, tick, scheduler_position, owner_id, output_ordinal,
              source_digest, consumer_schema_id, sealed, record_tick, record_position)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .map_err(SqliteStore::into_storage_error)
        .and_then(|mut statement| {
            (0_u64..).zip(record.edges()).try_for_each(|(place, edge)| {
                let consumer = edge.consumer();
                let tick = sql_tick(consumer.tick());
                let position = i64::from(consumer.scheduler_position());
                let owner = consumer.owner_id();
                let ordinal = i64::from(consumer.output_ordinal());
                let column = PersonColumnV1::Node(set.owner);
                write
                    .key
                    .seal_column(column, edge.source_digest().as_bytes())
                    .and_then(|source| {
                        let key_of_consumer = set.row_key(tick, position, owner, ordinal);
                        let row_key = edge_row_key(key_of_consumer, &source);
                        let row = PersonTickRowRefV1 {
                            table: PersonTickTableV1::Edges,
                            row_key: &row_key,
                            position: place,
                        };
                        let digest = consumer.artifact_digest();
                        let values = encode_row_values_v1(&[digest.as_bytes(), edge.as_bytes()]);
                        rows.seal(&row, &values).and_then(|sealed| {
                            statement
                                .execute(params![
                                    set.timeline,
                                    set.generation,
                                    tick,
                                    position,
                                    owner,
                                    ordinal,
                                    source,
                                    i64::from(consumer.schema_id()),
                                    sealed,
                                    write.record_tick,
                                    stored_place(place)
                                ])
                                .map(|_| ())
                                .map_err(SqliteStore::into_storage_error)
                        })
                    })
            })
        })
}

/// Insert the record, its nodes, and its edges into the open transaction,
/// under the key of the set's Timeline.
fn insert_dependency_record(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    set: &DependencySetV1,
    tick: i64,
    record: &TickDependencyRecordV1,
) -> Result<(), CoreError> {
    let tick_ref = PersonTickRefV1 {
        timeline: set.owner,
        generation: tick_generation(set.generation),
        tick: record.tick(),
    };
    let write = RecordWriteV1 {
        conn,
        key,
        set,
        record_tick: tick,
    };
    key.seal_tick(&tick_ref).and_then(|mut rows| {
        insert_record_row(conn, key, set, tick, record, rows.salt())
            .and_then(|()| insert_nodes(&write, &mut rows, record))
            .and_then(|()| insert_edges(&write, &mut rows, record))
    })
}

impl SqliteStore {
    /// Resolve a read scope to its segments, oldest first: a visible
    /// Timeline's committed prefix stitched with every ancestor's through its
    /// cut, or a published Fork's committed generation. A parent that exists
    /// on a pre-schema read-only file is `ForkNotFound`.
    fn dependency_segments(&self, scope: DependencyReadScopeV1) -> Staged<Vec<SegmentV1>> {
        match scope {
            DependencyReadScopeV1::ParentPrefix { timeline, .. } => {
                let path = self.factual_path(timeline);
                path.map(|found| found.ok_or(StoreError::ForkNotFound))
            }
            DependencyReadScopeV1::ForkGeneration(at) => {
                then_staged(self.visible_counterfactual_fork(at.fork), |()| {
                    let state = read_fork_state(&self.conn, &self.sealer(), at.fork);
                    then_staged(state, |state| {
                        let set = DependencySetV1::new(at.fork, sql_tick(at.generation));
                        let current = scope.ensure_current(state.generation);
                        Ok(current.map(|()| vec![whole_segment(set)]))
                    })
                })
            }
        }
    }

    /// Serve one page of one row kind under the scope's erasure read fence,
    /// at one read point.
    fn read_dependency_page<T: DependencyPagedRowV1 + Clone>(
        &self,
        request: &DependencyPageRequestV1,
        rows: PageRowsFnV1<T>,
    ) -> Result<DependencyPageV1<T>, StoreError> {
        cursor_key(request.after())
            .and_then(|after| {
                let scope = request.scope();
                let window = PageWindowV1 {
                    tick_bound: scope.through_tick().map_or(i64::MAX, sql_tick),
                    after: &after,
                    row_limit: sql_count(request.limit().saturating_add(1)),
                };
                let fence = fence_timeline(scope);
                let fenced = self.with_erasure_read_fence(fence, READ_OPERATION, |store| {
                    store.in_counterfactual_read(|store| {
                        then_staged(store.dependency_segments(scope), |segments| {
                            let read = SealedReadV1::new(&store.conn, store.sealer());
                            window_rows(&read, rows, &segments, &window)
                        })
                    })
                });
                settle(fenced)
            })
            .and_then(|fetched| build_page(request, &fetched))
    }

    /// Write the invalidation's generation and insert its first record, if
    /// any, in the open transaction.
    ///
    /// The first record skips the collision and capacity checks. That is safe
    /// because `TickDependencyRecordV1::try_new` already enforces the
    /// per-record node, edge, input, and byte caps, which are far below the
    /// set bounds, and the generation's set starts empty.
    fn write_recorded_generation<E: From<StoreError>>(
        &self,
        command: &CounterfactualInvalidationCommandV1,
        set: &DependencySetV1,
        first_tick: i64,
        record: Option<&TickDependencyRecordV1>,
        step: impl Fn(&Self, TimelineId, &PipelineDraftBatchV1) -> Staged<Seq, E>,
    ) -> Staged<CounterfactualInvalidationOutcomeV1, E> {
        let written =
            self.write_counterfactual_generation(command, set.generation, first_tick, step);
        then_staged(written, |outcome| {
            record
                .map_or(Ok(()), |record| {
                    self.sealer()
                        .sqlite_timeline_key(&self.conn, command.fork())
                        .and_then(|key| {
                            insert_dependency_record(&self.conn, &key, set, first_tick, record)
                        })
                })
                .map(|()| Ok(outcome))
        })
    }

    /// Append one later Tick through the caller's Event-append `step` and
    /// insert its record, if any, in the open transaction. The outcome is
    /// built from the staged head; a head that did not advance rolls back.
    fn append_recorded_tick<E: From<StoreError>>(
        &self,
        fork: TimelineId,
        persisted: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: Option<&TickDependencyRecordV1>,
        step: impl Fn(&Self, TimelineId, &PipelineDraftBatchV1) -> Staged<Seq, E>,
    ) -> Staged<CounterfactualTickOutcomeV1, E> {
        let set = DependencySetV1::new(fork, sql_tick(persisted.generation));
        let sealer = self.sealer();
        let admitted = lift(admit_later_record(&self.conn, &sealer, &set, record));
        then_staged(admitted, |()| {
            let appended = then_staged(step(self, fork, drafts), |head| {
                lift(Ok(persisted.committed_tick(&COUNTERFACTUAL_SEAL, head)))
            });
            then_staged(appended, |outcome| {
                record
                    .map_or(Ok(()), |record| {
                        let tick = sql_tick(record.tick());
                        self.sealer()
                            .sqlite_timeline_key(&self.conn, fork)
                            .and_then(|key| {
                                insert_dependency_record(&self.conn, &key, &set, tick, record)
                            })
                    })
                    .map(|()| Ok(outcome))
            })
        })
    }

    /// The one write path of an invalidation, plain (`record` is `None`) or
    /// recording. After the fence and the caller's `basis` read (the
    /// admitted-Fork guard and the Fork lookup), a record is checked before the
    /// basis comparison, so a misplaced record wins over a stale basis. The
    /// first Tick's Events are appended by the caller's `step`.
    pub(super) fn commit_invalidation_recording<E: From<StoreError>>(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: Option<&TickDependencyRecordV1>,
        basis: impl Fn(&Self, TimelineId) -> Staged<CounterfactualBasisV1, E>,
        step: impl Fn(&Self, TimelineId, &PipelineDraftBatchV1) -> Staged<Seq, E>,
    ) -> Result<CounterfactualInvalidationOutcomeV1, E> {
        let fork = command.fork();
        let generation = sql_integer(command.new_generation().generation)?;
        let first_tick = sql_integer(command.first_tick())?;
        let set = DependencySetV1::new(fork, generation);
        let staged = self.with_erasure_fence(fork, ErasureProtectedOperationV1::Append, |store| {
            store.in_counterfactual_scope(|store| {
                then_staged(basis(store, fork), |persisted| {
                    let admitted = lift(Ok(admit_first_record(record, command.first_tick())));
                    then_staged(admitted, |()| {
                        command
                            .expected_basis()
                            .first_conflict(&persisted)
                            .map_or_else(
                                || {
                                    store.write_recorded_generation(
                                        command, &set, first_tick, record, &step,
                                    )
                                },
                                |conflict| {
                                    Ok(Ok(
                                        CounterfactualInvalidationOutcomeV1::InvalidationConflict(
                                            conflict,
                                        ),
                                    ))
                                },
                            )
                    })
                })
            })
        });
        self.settle_write(staged)
    }

    /// The one write path of a later Tick, plain (`record` is `None`) or
    /// recording. A record's Tick must fit `SQLite` before any fence; the
    /// basis is read by the caller's `basis` and the Events are appended by
    /// its `step`.
    pub(super) fn append_tick_recording<E: From<StoreError>>(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: Option<&TickDependencyRecordV1>,
        basis: impl Fn(&Self, TimelineId) -> Staged<CounterfactualBasisV1, E>,
        step: impl Fn(&Self, TimelineId, &PipelineDraftBatchV1) -> Staged<Seq, E>,
    ) -> Result<CounterfactualTickOutcomeV1, E> {
        record
            .map_or(Ok(()), |record| sql_integer(record.tick()).map(|_| ()))
            .map_err(E::from)
            .and_then(|()| {
                let staged =
                    self.with_erasure_fence(fork, ErasureProtectedOperationV1::Append, |store| {
                        store.in_counterfactual_scope(|store| {
                            then_staged(basis(store, fork), |persisted| {
                                expected.first_conflict(&persisted).map_or_else(
                                    || {
                                        store.append_recorded_tick(
                                            fork, &persisted, drafts, record, &step,
                                        )
                                    },
                                    |conflict| Ok(Ok(CounterfactualTickOutcomeV1::Stale(conflict))),
                                )
                            })
                        })
                    });
                self.settle_write(staged)
            })
    }
}

impl CounterfactualDependencyReadPortV1 for SqliteStore {
    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, StoreError> {
        self.read_dependency_page(request, node_rows)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, StoreError> {
        self.read_dependency_page(request, edge_rows)
    }

    fn count_dependency_edges(&self, scope: DependencyReadScopeV1) -> Result<u64, StoreError> {
        let tick_bound = scope.through_tick().map_or(i64::MAX, sql_tick);
        let fence = fence_timeline(scope);
        let fenced = self.with_erasure_read_fence(fence, READ_OPERATION, |store| {
            store.in_counterfactual_read(|store| {
                then_staged(store.dependency_segments(scope), |segments| {
                    sum_edge_counts(&store.conn, &segments, tick_bound)
                })
            })
        });
        settle(fenced)
    }
}

impl CounterfactualDependencyRecordingPortV1 for SqliteStore {
    fn commit_counterfactual_invalidation_with_dependencies(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, StoreError> {
        self.commit_invalidation_recording(
            command,
            Some(record),
            Self::writable_counterfactual_basis,
            Self::append_tick_in_transaction,
        )
    }

    fn append_counterfactual_tick_with_dependencies(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, StoreError> {
        self.append_tick_recording(
            fork,
            expected,
            drafts,
            Some(record),
            Self::writable_counterfactual_basis,
            Self::append_tick_in_transaction,
        )
    }
}

/// The erasure operation of every read of this module.
const READ_OPERATION: ErasureProtectedOperationV1 = ErasureProtectedOperationV1::Read;

/// The head of a Timeline without a recorded Tick.
const NO_HEAD: FactualHeadV1 = FactualHeadV1 {
    tick: 0,
    last_seq: Seq::ZERO,
};

/// One segment of a Timeline's fork ancestry, as far as it is visible.
struct SegmentV1 {
    /// The segment's recorded set.
    set: DependencySetV1,
    /// Last `seq` a Tick of the segment may end on to be visible.
    last_seq_limit: i64,
    /// Highest Tick of the segment that is visible.
    tick_bound: i64,
}

/// At most one node, or the store's fault.
type NodeLookupV1 = Result<Option<DependencyNodeRecordV1>, CoreError>;

/// One entry per requested `seq`, or the store's fault.
type NodeListV1 = Result<Vec<Option<DependencyNodeRecordV1>>, CoreError>;

/// One entry per requested digest, or the store's fault.
type BoundListV1 = Result<Vec<Option<BoundFactualNodeV1>>, CoreError>;

/// A node row with its request index and the `seq` and key columns of its
/// Event binding, if it is bound.
type BoundRowV1 = (usize, NodeRowV1, Option<(i64, KeyColumnsV1)>);

/// Reads one row of a statement.
type RowReaderV1<T> = fn(&Row<'_>) -> rusqlite::Result<T>;

/// The Tick and last `seq` of the highest commit range that ends at or before
/// a limit. Commit ranges are disjoint and ascend (see the module docs), so the
/// range with the highest last `seq` is the range of the highest Tick.
const HEAD_SQL: &str = "SELECT tick, last_seq FROM counterfactual_dependency_commit_ranges
     WHERE timeline_id = ?1 AND last_seq <= ?2
     ORDER BY last_seq DESC LIMIT 1";

/// The Tick that a `seq` splits (it relies on the order of `HEAD_SQL`): the
/// first commit range that ends after the `seq` (`?2`), if it starts at or
/// before it and ends within the limit (`?3`).
const SPLIT_SQL: &str = "SELECT tick FROM (
         SELECT tick, first_seq, last_seq FROM counterfactual_dependency_commit_ranges
         WHERE timeline_id = ?1 AND last_seq > ?2
         ORDER BY last_seq LIMIT 1
     ) WHERE first_seq <= ?2 AND last_seq <= ?3";

/// The nodes bound to the committed `seq`s of a JSON array (`?1`) in the
/// prefix set of a Timeline (`?2`), if the Tick is at or below the bound
/// (`?3`) and the node is in the set of generation `?4`. The last column is the
/// array index of the request, so one statement serves a whole request;
/// duplicates in the array each yield their own row. The first join is a
/// `CROSS JOIN` only to force the join order: `SQLite` never reorders it, so
/// `json_each` stays the outer loop and the tables are probed by index. With an
/// `ON` clause it is still an inner join.
const EVENT_NODES_SQL: &str = "SELECT n.tick, n.scheduler_position, n.owner_id,
            n.output_ordinal, n.schema_id, n.artifact_digest, n.class, n.origin,
            n.sealed, n.record_tick, n.record_position, j.key, e.key_person, e.key_epoch
     FROM json_each(?1) AS j
     CROSS JOIN counterfactual_dependency_event_nodes AS e
       ON e.timeline_id = ?2 AND e.seq = j.value AND e.tick <= ?3
     JOIN counterfactual_dependency_nodes AS n
       ON n.timeline_id = e.timeline_id AND n.generation = ?4
      AND n.artifact_digest = e.artifact_digest";

/// The nodes with the sealed artifact digests of a JSON array of lowercase hex
/// texts (`?1`) in the prefix set of generation `?4` of a Timeline (`?2`), if their
/// Tick is at or below the bound (`?3`). The last columns are the array index
/// of the request and the `seq` the digest is bound to, if any (the binding
/// is not filtered by Tick, as in the in-memory adapter). The first join is a
/// `CROSS JOIN` to force `json_each` as the outer loop, as in the event
/// statement. It needs `SQLite` 3.41+ (`unhex`); the crate uses the bundled
/// build.
const DIGEST_NODES_SQL: &str = "SELECT n.tick, n.scheduler_position, n.owner_id,
            n.output_ordinal, n.schema_id, n.artifact_digest, n.class, n.origin,
            n.sealed, n.record_tick, n.record_position, j.key, b.seq,
            b.key_person, b.key_epoch
     FROM json_each(?1) AS j
     CROSS JOIN counterfactual_dependency_nodes AS n
       ON n.timeline_id = ?2 AND n.generation = ?4
      AND n.artifact_digest = unhex(j.value) AND n.tick <= ?3
     LEFT JOIN counterfactual_dependency_event_nodes AS b
       ON b.timeline_id = n.timeline_id AND b.artifact_digest = n.artifact_digest";

/// The latest step node (output ordinal zero) of an owner (`?3`) in the prefix
/// set (`?2`) at or below the bound (`?4`).
///
/// `ORDER BY tick DESC, scheduler_position DESC` equals the in-memory
/// adapter's last write wins over the canonical node order. If slice 8 adds a
/// `scheduler_position >= 1` filter to the step lookup, it must be applied to
/// both adapters.
const STEP_NODE_SQL: &str = "SELECT tick, scheduler_position, owner_id, output_ordinal,
            schema_id, artifact_digest, class, origin, sealed, record_tick, record_position
     FROM counterfactual_dependency_nodes
     WHERE timeline_id = ?1 AND generation = ?2 AND owner_id = ?3
       AND output_ordinal = 0 AND tick <= ?4
     ORDER BY tick DESC, scheduler_position DESC LIMIT 1";

/// The latest fold-head row of a Timeline's own set (`?1`) at or below the
/// bound (`?2`): its Tick, scanned-through `seq`, and sealed head digest with
/// its key columns. The primary key serves it.
const FOLD_HEAD_SQL: &str = "SELECT tick, scanned_through, sealed, key_person, key_epoch
     FROM counterfactual_dependency_fold_heads
     WHERE timeline_id = ?1 AND tick <= ?2
     ORDER BY tick DESC LIMIT 1";

/// The newest own Events of a Timeline (`?1`) in the local `seq` range
/// (`?2`, `?3`], at most `?4` of them, newest first: the `seq`, the type,
/// the stored hash of the payload, never the payload, and the key columns. An
/// Event under a person key keeps the hash of its opened payload in `sealed`.
/// The primary key serves it.
const FOLD_EVENTS_SQL: &str = "SELECT seq, event_type, COALESCE(sealed, payload_hash),
            key_person, key_epoch
     FROM events
     WHERE timeline_id = ?1 AND seq > ?2 AND seq <= ?3
     ORDER BY seq DESC LIMIT ?4";

/// The message of a factual read on a file without the counterfactual schema.
const SCHEMA_ABSENT: &str = "factual prefix read needs the counterfactual schema";

/// The error of a closed rejection in a factual read: a stored row that fails
/// the contract's checks is corrupt, and any other rejection is a failed read.
///
/// The text is diagnostic only: `CoreError::Storage` carries no code, so a
/// caller must not match on it, and the wording may change.
fn factual_fault(error: StoreError) -> CoreError {
    CoreError::Storage(match error {
        StoreError::CorruptState => "factual prefix row is corrupt".to_owned(),
        other => format!("factual prefix read failed: {other:?}"),
    })
}

/// Settle a staged read: a closed rejection becomes a storage fault.
fn settle_factual<T>(staged: Staged<T>) -> Result<T, CoreError> {
    staged.and_then(|inner| inner.map_err(factual_fault))
}

/// The fault of a factual read on a file without the counterfactual schema.
fn schema_absent() -> CoreError {
    CoreError::Storage(SCHEMA_ABSENT.to_owned())
}

/// The segments of a file that holds the schema, or its fault.
fn schema_required(path: Option<Vec<SegmentV1>>) -> Result<Vec<SegmentV1>, CoreError> {
    path.ok_or_else(schema_absent)
}

/// Whether the file holds the counterfactual schema, as a fault if not.
fn require_schema(conn: &Connection) -> Result<(), CoreError> {
    counterfactual_schema_present(conn)
        .and_then(|present| present.then_some(()).ok_or_else(schema_absent))
}

/// Narrow a stored integer to `u64`; a negative is a corrupt row.
fn stored_unsigned(value: i64) -> Result<u64, CoreError> {
    stored_u64(value).map_err(factual_fault)
}

/// The first column of a row.
fn first_column(row: &Row<'_>) -> rusqlite::Result<i64> {
    row.get(0)
}

/// The Tick and last `seq` columns of a commit range row.
fn head_row(row: &Row<'_>) -> rusqlite::Result<(i64, i64)> {
    <(i64, i64)>::try_from(row)
}

/// The columns of a node row.
fn node_row(row: &Row<'_>) -> rusqlite::Result<NodeRowV1> {
    <NodeRowV1>::try_from(row)
}

/// The columns of an edge row.
fn edge_row(row: &Row<'_>) -> rusqlite::Result<EdgeRowV1> {
    <EdgeRowV1>::try_from(row)
}

/// Decode a stored node; a row that fails the contract's checks is corrupt.
fn decode_factual_node(
    read: &SealedReadV1<'_>,
    set: &DependencySetV1,
    row: NodeRowV1,
) -> Result<DependencyNodeRecordV1, CoreError> {
    settle_factual(decode_node(read, set, row))
}

/// Read at most one row of a statement.
fn optional_row<T>(
    conn: &Connection,
    sql: &str,
    query: impl Params,
    read: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Option<T>, CoreError> {
    let mut statement = conn
        .prepare_cached(sql)
        .map_err(SqliteStore::into_storage_error)?;
    statement
        .query_row(query, read)
        .optional()
        .map_err(SqliteStore::into_storage_error)
}

/// Read every row of a statement.
fn all_rows<T>(
    conn: &Connection,
    sql: &str,
    query: impl Params,
    read: RowReaderV1<T>,
) -> Result<Vec<T>, CoreError> {
    let mut statement = conn
        .prepare_cached(sql)
        .map_err(SqliteStore::into_storage_error)?;
    let rows = statement
        .query_map(query, read)
        .and_then(|mapped| mapped.collect::<rusqlite::Result<Vec<T>>>());
    rows.map_err(SqliteStore::into_storage_error)
}

/// Read and decode at most one node of a set.
fn node_lookup(
    read: &SealedReadV1<'_>,
    set: &DependencySetV1,
    sql: &str,
    query: impl Params,
) -> NodeLookupV1 {
    optional_row(read.conn, sql, query, node_row).and_then(|row| {
        row.map(|row| decode_factual_node(read, set, row))
            .transpose()
    })
}

/// The first result `find` yields over the segments, in the order given.
fn first_found<'a, T>(
    mut path: impl Iterator<Item = &'a SegmentV1>,
    find: impl Fn(&SegmentV1) -> Result<Option<T>, CoreError>,
) -> Result<Option<T>, CoreError> {
    path.try_fold(None, |found, segment| {
        found.map_or_else(|| find(segment), |done| Ok(Some(done)))
    })
}

/// The hits of one batched statement: the position in the pending requests
/// and the hit. The slot is a position in the pending list, not a request
/// index.
type HitsV1<R> = Result<Vec<(usize, R)>, CoreError>;

/// Resolve `count` requests over the segments, newest first, with one batched
/// statement per segment that still has an unresolved request: `fetch` gets the
/// segment and the indexes of the unresolved requests, in request order, and
/// returns the hits keyed by position in that list. A request resolves in the
/// nearest segment that holds it; a request nobody holds stays `None`.
fn resolve_batch<R>(
    path: &[SegmentV1],
    count: usize,
    fetch: impl Fn(&SegmentV1, &[usize]) -> HitsV1<R>,
) -> Result<Vec<Option<R>>, CoreError> {
    let mut found: Vec<Option<R>> = Vec::new();
    found.resize_with(count, || None);
    let mut pending: Vec<usize> = (0..count).collect();
    for segment in path.iter().rev() {
        if pending.is_empty() {
            break;
        }
        for (slot, hit) in fetch(segment, &pending)? {
            found[pending[slot]] = Some(hit);
        }
        pending.retain(|index| found[*index].is_none());
    }
    Ok(found)
}

/// A JSON array of the texts, which are already JSON values.
fn json_array(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

/// The digits of a hex text.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The JSON text of a stored digest: its lowercase hex in quotes.
fn digest_json(digest: &[u8]) -> String {
    let digits = digest.iter().flat_map(|byte| {
        let value = usize::from(*byte);
        [HEX_DIGITS[value >> 4], HEX_DIGITS[value & 15]]
    });
    format!("\"{}\"", digits.map(char::from).collect::<String>())
}

/// The highest commit range of the Timeline's own set that ends at or before
/// `limit`, as its Tick and last `seq`.
fn head_through(
    conn: &Connection,
    timeline: &str,
    limit: i64,
) -> Result<Option<(i64, i64)>, CoreError> {
    optional_row(conn, HEAD_SQL, params![timeline, limit], head_row)
}

/// The visible head of a segment at or before `at`.
fn segment_head(
    conn: &Connection,
    segment: &SegmentV1,
    at: i64,
) -> Result<Option<FactualHeadV1>, CoreError> {
    let upto = at.min(segment.last_seq_limit);
    let found = head_through(conn, &segment.set.timeline, upto);
    found.and_then(|row| row.map(head_of).transpose())
}

/// The Tick the point `at` splits in a segment, if the Tick is visible.
fn segment_split(
    conn: &Connection,
    segment: &SegmentV1,
    at: i64,
) -> Result<Option<u64>, CoreError> {
    let found = optional_row(
        conn,
        SPLIT_SQL,
        params![segment.set.timeline, at, segment.last_seq_limit],
        first_column,
    );
    found.and_then(|row| row.map(stored_unsigned).transpose())
}

/// Decode the Tick and last `seq` of a commit range.
fn head_of(row: (i64, i64)) -> Result<FactualHeadV1, CoreError> {
    let (tick, last) = row;
    let last_seq = stored_seq(last);
    stored_unsigned(tick).and_then(|found| {
        last_seq.map(|seq| FactualHeadV1 {
            tick: found,
            last_seq: seq,
        })
    })
}

/// A segment of an ancestor, visible through its cut.
fn ancestor_segment(
    conn: &Connection,
    ancestor: TimelineId,
    cut: Seq,
) -> Result<SegmentV1, CoreError> {
    let set = DependencySetV1::new(ancestor, PREFIX_GENERATION);
    let last_seq_limit = seq_as_i64(cut);
    let head = head_through(conn, &set.timeline, last_seq_limit);
    head.map(|found| SegmentV1 {
        tick_bound: found.map_or(0, |(tick, _)| tick),
        set,
        last_seq_limit,
    })
}

/// A set that is fully visible.
const fn whole_segment(set: DependencySetV1) -> SegmentV1 {
    SegmentV1 {
        set,
        last_seq_limit: i64::MAX,
        tick_bound: i64::MAX,
    }
}

/// The ancestors' segments, then the Timeline's own, which is fully visible.
fn with_leaf(mut path: Vec<SegmentV1>, timeline: TimelineId) -> Vec<SegmentV1> {
    let own = DependencySetV1::new(timeline, PREFIX_GENERATION);
    path.push(whole_segment(own));
    path
}

/// The segments of a Timeline's ancestry, oldest first, from its fork chain.
fn path_of(
    conn: &Connection,
    timeline: TimelineId,
    chain: &[(TimelineId, Seq)],
) -> Result<Vec<SegmentV1>, CoreError> {
    chain
        .iter()
        .zip(chain.iter().skip(1))
        .map(|(up, down)| ancestor_segment(conn, up.0, down.1))
        .collect::<Result<Vec<_>, CoreError>>()
        .map(|ancestors| with_leaf(ancestors, timeline))
}

/// The head of the Timeline's factual history.
fn last_head(conn: &Connection, path: &[SegmentV1]) -> Result<FactualHeadV1, CoreError> {
    let head = |segment: &SegmentV1| segment_head(conn, segment, i64::MAX);
    first_found(path.iter().rev(), head).map(|found| found.unwrap_or(NO_HEAD))
}

/// Where a cut at `seq` falls in the visible Ticks.
fn cut_at(conn: &Connection, path: &[SegmentV1], seq: Seq) -> Result<FactualCutV1, CoreError> {
    let point = seq_as_i64(seq);
    let head = |segment: &SegmentV1| segment_head(conn, segment, point);
    let split = |segment: &SegmentV1| segment_split(conn, segment, point);
    let ended = first_found(path.iter().rev(), head);
    let inside = first_found(path.iter(), split);
    ended.and_then(|top| inside.map(|mid| cut_of(top, mid)))
}

/// The cut after the highest Tick that ends before it and the Tick it splits.
fn cut_of(ended: Option<FactualHeadV1>, split: Option<u64>) -> FactualCutV1 {
    let cut_tick = ended.map_or(0, |found| found.tick);
    let mid = |split_tick| FactualCutV1::MidTick {
        cut_tick,
        split_tick,
    };
    split.map_or(FactualCutV1::Boundary { cut_tick }, mid)
}

/// The latest step node of an owner in a segment.
fn step_node(read: &SealedReadV1<'_>, segment: &SegmentV1, owner: &str) -> NodeLookupV1 {
    let timeline = &segment.set.timeline;
    node_lookup(
        read,
        &segment.set,
        STEP_NODE_SQL,
        params![timeline, PREFIX_GENERATION, owner, segment.tick_bound],
    )
}

/// Decode a stored `seq`.
fn stored_seq(value: i64) -> Result<Seq, CoreError> {
    stored_unsigned(value).map(Seq::from_u64)
}

/// A node row with its request index (the column after the node columns).
fn indexed_node_row(row: &Row<'_>) -> rusqlite::Result<(usize, NodeRowV1)> {
    // `usize` is not `FromSql`; the index is a position in a request, far
    // below `u32::MAX`. `u32` widens to `usize` on every supported target
    // (all have at least 32-bit pointers), so the cast never truncates and
    // no truncation lint applies.
    row.get::<_, u32>(11)
        .and_then(|slot| node_row(row).map(|node| (slot as usize, node)))
}

/// The key columns of the Event binding that a statement joined, from
/// `first`.
fn binding_key(row: &Row<'_>, first: usize) -> rusqlite::Result<KeyColumnsV1> {
    row.get(first)
        .and_then(|person| row.get(first + 1).map(|epoch| (person, epoch)))
}

/// A node row with its request index and the key columns of its binding.
fn event_node_row(row: &Row<'_>) -> rusqlite::Result<(usize, NodeRowV1, KeyColumnsV1)> {
    indexed_node_row(row)
        .and_then(|(slot, node)| binding_key(row, 12).map(|named| (slot, node, named)))
}

/// A node row with its request index and, if it is bound, the `seq` and the
/// key columns of its binding.
fn bound_node_row(row: &Row<'_>) -> rusqlite::Result<BoundRowV1> {
    indexed_node_row(row).and_then(|(slot, node)| {
        row.get::<_, Option<i64>>(12).and_then(|seq| {
            binding_key(row, 13).map(|named| (slot, node, seq.map(|seq| (seq, named))))
        })
    })
}

/// The nodes bound to the requested `seq`s in a segment, by one statement.
fn event_batch(
    read: &SealedReadV1<'_>,
    segment: &SegmentV1,
    seqs: &[Seq],
    pending: &[usize],
) -> HitsV1<DependencyNodeRecordV1> {
    let texts = pending
        .iter()
        .map(|index| seq_as_i64(seqs[*index]).to_string());
    let list = json_array(texts);
    let (timeline, bound) = (&segment.set.timeline, segment.tick_bound);
    let query = (list, timeline, bound, PREFIX_GENERATION);
    all_rows(read.conn, EVENT_NODES_SQL, query, event_node_row).and_then(|stored| {
        stored
            .into_iter()
            .map(|(slot, row, named)| {
                read.row_key(segment.set.owner, &named)
                    .and_then(|_| decode_factual_node(read, &segment.set, row))
                    .map(|node| (slot, node))
            })
            .collect()
    })
}

/// The nodes with the requested digests in a segment, with their bound
/// `seq`s, by one statement. The digests are searched as the segment's
/// Timeline seals them.
fn digest_batch(
    read: &SealedReadV1<'_>,
    segment: &SegmentV1,
    digests: &[Hash],
    pending: &[usize],
) -> HitsV1<BoundFactualNodeV1> {
    let column = PersonColumnV1::Node(segment.set.owner);
    let texts = read.timeline_key(segment.set.owner).and_then(|key| {
        pending
            .iter()
            .map(|index| {
                key.seal_column(column, digests[*index].as_bytes())
                    .map(|sealed| digest_json(&sealed))
            })
            .collect::<Result<Vec<_>, CoreError>>()
    });
    let (timeline, bound) = (&segment.set.timeline, segment.tick_bound);
    let stored = texts.and_then(|texts| {
        let list = json_array(texts.into_iter());
        let query = (list, timeline, bound, PREFIX_GENERATION);
        all_rows(read.conn, DIGEST_NODES_SQL, query, bound_node_row)
    });
    stored.and_then(|stored| {
        stored
            .into_iter()
            .map(|(slot, row, binding)| {
                let node = decode_factual_node(read, &segment.set, row);
                let bound_at = binding
                    .map(|(seq, named)| {
                        read.row_key(segment.set.owner, &named)
                            .and_then(|_| stored_seq(seq))
                    })
                    .transpose();
                node.and_then(|held| bound_at.map(|at| (slot, (held, at))))
            })
            .collect()
    })
}

/// The node of each committed `seq`: the nearest segment that binds it wins.
fn event_nodes(read: &SealedReadV1<'_>, path: &[SegmentV1], seqs: &[Seq]) -> NodeListV1 {
    resolve_batch(path, seqs.len(), |segment, pending| {
        event_batch(read, segment, seqs, pending)
    })
}

/// The node of each artifact digest, with its bound `seq`: the nearest segment
/// that holds the digest wins.
fn digest_nodes(read: &SealedReadV1<'_>, path: &[SegmentV1], digests: &[Hash]) -> BoundListV1 {
    resolve_batch(path, digests.len(), |segment, pending| {
        digest_batch(read, segment, digests, pending)
    })
}

/// The latest step node of an owner, searching from the newest segment.
fn last_step(
    read: &SealedReadV1<'_>,
    path: &[SegmentV1],
    owner: &FactualOwnerIdV1,
) -> NodeLookupV1 {
    let find = |segment: &SegmentV1| step_node(read, segment, owner.as_str());
    first_found(path.iter().rev(), find)
}

/// The Tick, scanned-through `seq`, sealed head digest, and key columns of a
/// fold-head row.
type FoldHeadRowV1 = (i64, i64, Vec<u8>, Option<String>, Option<i64>);

/// The columns of a fold-head row.
fn fold_head_row(row: &Row<'_>) -> rusqlite::Result<FoldHeadRowV1> {
    <FoldHeadRowV1>::try_from(row)
}

/// Open and decode a fold-head row of a segment.
fn fold_head_of(
    read: &SealedReadV1<'_>,
    segment: &SegmentV1,
    row: FoldHeadRowV1,
) -> Result<(Seq, Hash), CoreError> {
    let (tick, scanned, sealed, person, epoch) = row;
    let row_key = [
        PersonKeyColumnV1::Text(&segment.set.timeline),
        PersonKeyColumnV1::Integer(tick),
    ];
    let record = PersonRecordRefV1 {
        timeline: segment.set.owner,
        table: FOLD_HEADS_TABLE_NAME,
        row_key: &row_key,
    };
    let head = read
        .row_key(segment.set.owner, &(person, epoch))
        .and_then(|key| {
            open_values::<1>(&key, &record, &sealed)
                .and_then(|[digest]| stored_hash(digest))
                .map_err(factual_fault)
        });
    stored_seq(scanned).and_then(|through| head.map(|found| (through, found)))
}

/// The latest fold-head row of a segment at or below its visible Tick.
fn segment_fold_head(
    read: &SealedReadV1<'_>,
    segment: &SegmentV1,
) -> Result<Option<(Seq, Hash)>, CoreError> {
    let query = (&segment.set.timeline, segment.tick_bound);
    let found = optional_row(read.conn, FOLD_HEAD_SQL, query, fold_head_row);
    found.and_then(|row| row.map(|row| fold_head_of(read, segment, row)).transpose())
}

/// The node of the first hit of a digest lookup.
fn first_hit(hits: Vec<Option<BoundFactualNodeV1>>) -> Option<DependencyNodeRecordV1> {
    hits.into_iter().flatten().next().map(|bound| bound.0)
}

/// The node with the artifact digest, the nearest segment first.
fn node_with_digest(read: &SealedReadV1<'_>, path: &[SegmentV1], digest: &Hash) -> NodeLookupV1 {
    digest_nodes(read, path, std::slice::from_ref(digest)).map(first_hit)
}

/// The fold cursor: the latest fold-head row of the nearest segment that
/// holds one at or below its visible Tick, and the node its head names.
fn fold_cursor_at(
    read: &SealedReadV1<'_>,
    path: &[SegmentV1],
) -> Result<Option<FactualFoldCursorV1>, CoreError> {
    let fold_head = |segment: &SegmentV1| segment_fold_head(read, segment);
    let latest = first_found(path.iter().rev(), fold_head);
    let lookup = |digest: &Hash| node_with_digest(read, path, digest);
    latest.and_then(|found| fold_cursor_of(found, lookup))
}

/// The local `seq`, type, stored payload hash, and key columns of an Event row.
type FoldRowV1 = (i64, String, Vec<u8>, Option<String>, Option<i64>);

/// The columns of an Event row a fold read takes.
fn fold_row(row: &Row<'_>) -> rusqlite::Result<FoldRowV1> {
    <FoldRowV1>::try_from(row)
}

/// Open and decode an Event row of a segment's Timeline, which inherits
/// `prefix` Events.
fn fold_entry(
    read: &SealedReadV1<'_>,
    timeline: TimelineId,
    prefix: i64,
    row: FoldRowV1,
) -> Result<FoldEntryV1, CoreError> {
    let (local, event_type, stored, person, epoch) = row;
    let columns: KeyColumnsV1 = (person, epoch);
    let payload_hash = stored_seq(local).and_then(|at| {
        read.row_key(timeline, &columns)
            .and_then(|key| key.open_event_hash(timeline, at, &stored))
    });
    let seq = stored_seq(prefix.saturating_add(local));
    seq.and_then(|at| payload_hash.map(|hash| (at, Kind::new(event_type), hash)))
}

/// The newest own Events of the segment at `index` of a Timeline's ancestry
/// in the logical range `(after, through]`, at most `room`, newest first. A
/// segment's Timeline holds its own Events above the previous segment's
/// limit, its fork point, and shows them through its own limit.
fn segment_fold_events(
    read: &SealedReadV1<'_>,
    path: &[SegmentV1],
    index: usize,
    range: (Seq, Seq),
    room: usize,
) -> Result<Vec<FoldEntryV1>, CoreError> {
    let segment = &path[index];
    let above = index.checked_sub(1);
    let prefix = above.map_or(0, |parent| path[parent].last_seq_limit);
    let low = seq_as_i64(range.0).saturating_sub(prefix);
    let through = seq_as_i64(range.1).min(segment.last_seq_limit);
    let high = through.saturating_sub(prefix);
    let query = (&segment.set.timeline, low, high, sql_count(room));
    let rows = all_rows(read.conn, FOLD_EVENTS_SQL, query, fold_row);
    let decode = |row| fold_entry(read, segment.set.owner, prefix, row);
    rows.and_then(|found| found.into_iter().map(decode).collect())
}

/// The newest Events of the logical range `(after, through]` of a Timeline's
/// ancestry, at most [`FOLD_READ_LIMIT`], newest first: the segments are read
/// from the Timeline itself up through its ancestors, and no older segment is
/// read once the limit is reached.
fn newest_fold_events(
    read: &SealedReadV1<'_>,
    path: &[SegmentV1],
    range: (Seq, Seq),
) -> Result<Vec<FoldEntryV1>, CoreError> {
    let mut newest = Vec::new();
    for index in (0..path.len()).rev() {
        let room = FOLD_READ_LIMIT.saturating_sub(newest.len());
        if room == 0 {
            break;
        }
        newest.extend(segment_fold_events(read, path, index, range, room)?);
    }
    Ok(newest)
}

/// The fold window of `(after, through]`: the newest Events of the
/// Timeline's logical history, read through its ancestry segments, with their
/// nodes resolved through the same segments.
fn fold_window_at(
    read: &SealedReadV1<'_>,
    path: &[SegmentV1],
    range: (Seq, Seq),
) -> Result<FactualFoldWindowV1, CoreError> {
    let newest = newest_fold_events(read, path, range);
    newest.and_then(|found| fold_window_of(found, |seqs| event_nodes(read, path, seqs)))
}

/// The stored row counts of the Timeline's own committed prefix set.
fn prefix_counts(
    conn: &Connection,
    timeline: TimelineId,
) -> Result<RecordedSetCountsV1, CoreError> {
    let set = DependencySetV1::new(timeline, PREFIX_GENERATION);
    let state = settle_factual(read_set_state(conn, &set));
    state.map(|read| read.counts)
}

impl SqliteStore {
    /// The Timeline's fork chain, once it is visible and readable under its
    /// own and its ancestors' erasure scopes. It reads no table.
    fn factual_chain(&self, timeline: TimelineId) -> Result<Vec<(TimelineId, Seq)>, CoreError> {
        self.ensure_generic_timeline_visibility(timeline)
            .and_then(|()| self.authorized_fork_chain(timeline, READ_OPERATION))
    }

    /// The Timeline's ancestry as segments, once it is visible and readable
    /// under its own and its ancestors' erasure scopes; `None` when the file
    /// holds no counterfactual schema, so no table can be read.
    fn factual_path(&self, timeline: TimelineId) -> Result<Option<Vec<SegmentV1>>, CoreError> {
        self.factual_chain(timeline).and_then(|chain| {
            counterfactual_schema_present(&self.conn).and_then(|present| {
                present
                    .then(|| path_of(&self.conn, timeline, &chain))
                    .transpose()
            })
        })
    }

    /// Run a factual read under the Timeline's erasure read fence, at one
    /// read point. The read itself checks visibility and the inherited scopes.
    fn read_fenced<T>(
        &self,
        timeline: TimelineId,
        read: impl Fn(&Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let fenced = self.with_erasure_read_fence(timeline, READ_OPERATION, |store| {
            store.in_counterfactual_read(|held| read(held).map(Ok))
        });
        settle_factual(fenced)
    }

    /// Run a factual read over the Timeline's ancestry segments. A file
    /// without the counterfactual schema is a storage fault, even for a read
    /// with nothing to look up.
    fn read_factual<T>(
        &self,
        timeline: TimelineId,
        read: impl Fn(&SealedReadV1<'_>, &[SegmentV1]) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.read_fenced(timeline, |held| {
            let path = held.factual_path(timeline).and_then(schema_required);
            path.and_then(|found| read(&SealedReadV1::new(&held.conn, held.sealer()), &found))
        })
    }

    /// The fold window of `(after, through]`, under the Timeline's read
    /// fence.
    fn read_fold_window(
        &self,
        timeline: TimelineId,
        range: (Seq, Seq),
    ) -> Result<FactualFoldWindowV1, CoreError> {
        self.read_factual(timeline, |read, path| fold_window_at(read, path, range))
    }

    /// The stored counts of the Timeline's own prefix set. It needs the
    /// visibility and the authorization of the whole ancestry, but not the
    /// segments, which the counts ignore.
    fn read_prefix_counts(&self, timeline: TimelineId) -> Result<RecordedSetCountsV1, CoreError> {
        self.read_fenced(timeline, |held| {
            let chain = held.factual_chain(timeline);
            chain
                .and_then(|_| require_schema(&held.conn))
                .and_then(|()| prefix_counts(&held.conn, timeline))
        })
    }
}

impl FactualPrefixReadPortV1 for SqliteStore {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<FactualHeadV1, CoreError> {
        self.read_factual(timeline, |read, path| last_head(read.conn, path))
    }

    fn cut_tick_at(&self, timeline: TimelineId, seq: Seq) -> Result<FactualCutV1, CoreError> {
        self.read_factual(timeline, |read, path| cut_at(read.conn, path, seq))
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
        self.read_factual(timeline, |read, path| event_nodes(read, path, seqs))
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
        self.read_factual(timeline, |read, path| digest_nodes(read, path, digests))
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
        self.read_factual(timeline, |read, path| last_step(read, path, owner))
    }

    fn factual_set_counts(&self, timeline: TimelineId) -> Result<RecordedSetCountsV1, CoreError> {
        self.read_prefix_counts(timeline)
    }

    fn fold_cursor(&self, timeline: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        self.read_factual(timeline, fold_cursor_at)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<FactualFoldWindowV1, CoreError> {
        self.read_fold_window(timeline, (after, through))
    }
}

const INSERT_RANGE_SQL: &str = "INSERT INTO counterfactual_dependency_commit_ranges
     (timeline_id, tick, first_seq, last_seq) VALUES (?1, ?2, ?3, ?4)";

const INSERT_BINDING_SQL: &str = "INSERT INTO counterfactual_dependency_event_nodes
     (timeline_id, seq, tick, artifact_digest, key_person, key_epoch)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

const INSERT_FOLD_HEAD_SQL: &str = "INSERT INTO counterfactual_dependency_fold_heads
     (timeline_id, tick, scanned_through, sealed, key_person, key_epoch)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

/// Insert the commit range of a Tick.
fn insert_commit_range(
    conn: &Connection,
    timeline: &str,
    tick: i64,
    range: (Seq, Seq),
) -> Result<(), CoreError> {
    let first = seq_as_i64(range.0);
    let last = seq_as_i64(range.1);
    conn.execute(INSERT_RANGE_SQL, params![timeline, tick, first, last])
        .map(|_| ())
        .map_err(SqliteStore::into_storage_error)
}

/// Insert the Event bindings of a Tick of a set, under the set's `key`.
fn insert_event_nodes(
    conn: &Connection,
    key: &PersonStoreKeyV1,
    set: &DependencySetV1,
    tick: i64,
    bindings: &[(Seq, Hash)],
) -> Result<(), CoreError> {
    let (person, epoch) = key_columns(key);
    let column = PersonColumnV1::Node(set.owner);
    conn.prepare_cached(INSERT_BINDING_SQL)
        .map_err(SqliteStore::into_storage_error)
        .and_then(|mut statement| {
            bindings.iter().try_for_each(|(seq, digest)| {
                key.seal_column(column, digest.as_bytes())
                    .and_then(|sealed| {
                        statement
                            .execute(params![
                                set.timeline,
                                seq_as_i64(*seq),
                                tick,
                                sealed,
                                person,
                                epoch
                            ])
                            .map(|_| ())
                            .map_err(SqliteStore::into_storage_error)
                    })
            })
        })
}

/// Insert the fold-head row of a scheduled Tick: its scanned-through `seq`
/// and head artifact digest.
fn insert_fold_head(
    conn: &Connection,
    sealer: &PersonSealerV1,
    timeline: TimelineId,
    tick: u64,
    row: (Seq, Hash),
) -> Result<(), CoreError> {
    let (scanned, head) = row;
    let id = timeline.to_string();
    let tick = sql_tick(tick);
    let row_key = [
        PersonKeyColumnV1::Text(&id),
        PersonKeyColumnV1::Integer(tick),
    ];
    let record = PersonRecordRefV1 {
        timeline,
        table: FOLD_HEADS_TABLE_NAME,
        row_key: &row_key,
    };
    sealer
        .sqlite_timeline_key(conn, timeline)
        .and_then(|key| {
            seal_values(&key, &record, &[head.as_bytes()]).map(|sealed| (sealed, key_columns(&key)))
        })
        .and_then(|(sealed, (person, epoch))| {
            let values = params![id, tick, seq_as_i64(scanned), sealed, person, epoch];
            conn.execute(INSERT_FOLD_HEAD_SQL, values)
                .map(|_| ())
                .map_err(SqliteStore::into_storage_error)
        })
}

/// Install a checked Tick through the one install path, then the fold-head
/// row of a scheduled Tick (ADR-064 R4.3), in the caller's transaction.
fn install_planned_rows(
    conn: &Connection,
    sealer: &PersonSealerV1,
    timeline: TimelineId,
    record: &TickDependencyRecordV1,
    planned: &FactualInstallV1,
) -> Result<(), CoreError> {
    let range = (planned.first_seq, planned.last_seq);
    let tick = record.tick();
    let insert = |row| insert_fold_head(conn, sealer, timeline, tick, row);
    install_factual_tick(conn, sealer, timeline, record, range, &planned.event_nodes)
        .and_then(|()| planned.fold_head.map_or(Ok(()), insert))
}

/// Install one committed Tick of the Timeline's prefix set: its record,
/// nodes, and edges, its commit range, and its Event bindings.
///
/// The one insert path of a committed prefix: the pipeline commit calls it
/// with the Events, and the `test-support` seeding function calls it for
/// seeded Ticks.
fn install_factual_tick(
    conn: &Connection,
    sealer: &PersonSealerV1,
    timeline: TimelineId,
    record: &TickDependencyRecordV1,
    range: (Seq, Seq),
    bindings: &[(Seq, Hash)],
) -> Result<(), CoreError> {
    let set = DependencySetV1::new(timeline, PREFIX_GENERATION);
    let tick = sql_tick(record.tick());
    sealer.sqlite_timeline_key(conn, timeline).and_then(|key| {
        insert_dependency_record(conn, &key, &set, tick, record)
            .and_then(|()| insert_commit_range(conn, &set.timeline, tick, range))
            .and_then(|()| insert_event_nodes(conn, &key, &set, tick, bindings))
    })
}

/// The Timeline's visible committed prefix, as the Tick checks read it inside
/// the commit's transaction.
struct SqlitePrefixV1<'a> {
    read: SealedReadV1<'a>,
    /// What opens the Events of the Timeline's history.
    sealer: PersonSealerV1,
    hasher: &'a dyn Hasher,
    timeline: TimelineId,
    /// The Timeline's ancestry, oldest first and its own set last.
    path: Vec<SegmentV1>,
}

impl TickPrefixV1 for SqlitePrefixV1<'_> {
    fn last_tick(&self) -> Result<u64, CoreError> {
        last_head(self.read.conn, &self.path).map(|head| head.tick)
    }

    fn events_in(&self, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        SqliteStore::read_opened_on(
            self.read.conn,
            &self.sealer,
            self.hasher,
            self.timeline,
            range,
        )
    }

    fn any_bound(&self, seqs: &[Seq]) -> Result<bool, CoreError> {
        event_nodes(&self.read, &self.path, seqs).map(|found| found.iter().any(Option::is_some))
    }

    fn records_any(&self, record: &TickDependencyRecordV1) -> Result<bool, CoreError> {
        let set = DependencySetV1::new(self.timeline, PREFIX_GENERATION);
        self.read
            .timeline_key(self.timeline)
            .and_then(|key| nodes_collide(self.read.conn, &key, &set, record))
    }

    fn counts(&self) -> Result<RecordedSetCountsV1, CoreError> {
        prefix_counts(self.read.conn, self.timeline)
    }

    fn sources_below(&self, digests: &[Hash], tick: u64) -> Result<bool, CoreError> {
        digest_nodes(&self.read, &self.path, digests).map(|found| {
            found.iter().all(|hit| {
                hit.as_ref()
                    .is_some_and(|(node, _)| node.coordinate().tick() < tick)
            })
        })
    }

    fn fold_cursor(&self) -> Result<Option<FactualFoldCursorV1>, CoreError> {
        fold_cursor_at(&self.read, &self.path)
    }

    fn fold_window(&self, after: Seq, through: Seq) -> Result<FactualFoldWindowV1, CoreError> {
        fold_window_at(&self.read, &self.path, (after, through))
    }
}

impl SqliteStore {
    /// Check the factual Tick declaration of `basis` against the Timeline's
    /// visible committed prefix (R3.7.2), before any Event is appended, and
    /// prepare the rows the commit installs. `chain` is the Timeline's fork
    /// chain the caller has read. It reads inside the caller's transaction and
    /// writes nothing.
    pub(in crate::sqlite) fn plan_factual_tick(
        &self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        grant: Hash,
        first_seq: Seq,
        chain: &[(TimelineId, Seq)],
    ) -> Result<PlannedTickV1, CoreError> {
        path_of(&self.conn, timeline, chain).and_then(|path| {
            let prefix = SqlitePrefixV1 {
                read: SealedReadV1::new(&self.conn, self.sealer()),
                sealer: self.sealer(),
                hasher: self.hasher.as_ref(),
                timeline,
                path,
            };
            plan_tick(&prefix, timeline, basis, grant, first_seq)
        })
    }

    /// Install a checked Tick: its rows, commit range and Event bindings, and
    /// the fold-head row of a scheduled Tick (ADR-064 R4.3), in the caller's
    /// transaction.
    pub(in crate::sqlite) fn install_planned_factual_tick(
        &self,
        timeline: TimelineId,
        record: &TickDependencyRecordV1,
        planned: &FactualInstallV1,
    ) -> Result<(), CoreError> {
        install_planned_rows(&self.conn, &self.sealer(), timeline, record, planned)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SqliteStore {
    /// Seed committed factual Ticks into a Timeline's committed prefix set,
    /// through the install path the pipeline commit uses, in one transaction.
    ///
    /// Test seam only. Unlike the in-memory seam, which checks nothing about
    /// the Ticks it is given, this one is validated by the schema's `CHECK`
    /// constraints and guard triggers: a prefix node needs the `Committed`
    /// origin (generation `-1` requires origin code `0`), a record Tick must
    /// be above every Tick already recorded, a commit range must satisfy its
    /// `CHECK`s, and the duplicate-key triggers refuse a repeated key or
    /// artifact digest. A refused Tick rolls back the whole seeding call.
    ///
    /// # Errors
    /// Returns `TimelineNotFound` for an unknown Timeline, or the store's
    /// error when a row cannot be inserted.
    #[doc(hidden)]
    pub fn seed_factual_prefix(
        &mut self,
        timeline: TimelineId,
        ticks: &[SeededFactualTickV1],
    ) -> Result<(), CoreError> {
        let sealer = self.sealer();
        self.ensure_timeline_exists(timeline).and_then(|()| {
            self.conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(Self::into_storage_error)
                .and_then(|tx| {
                    ticks
                        .iter()
                        .try_for_each(|held| {
                            let range = (held.first_seq, held.last_seq);
                            let bindings = &held.event_nodes;
                            let record = &held.record;
                            install_factual_tick(&tx, &sealer, timeline, record, range, bindings)
                        })
                        .and_then(|()| tx.commit().map_err(Self::into_storage_error))
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use pos_core::counterfactual_store::test_fixtures::{
        collect_rows, coord, edge_row, fork_scope, hash, node_row, record_of, request,
    };
    use pos_core::{CounterfactualStorePortV1, Seq, MAX_DEPENDENCY_OWNER_ID_BYTES_V1};

    use super::super::tests::{
        command, drafts, fail_commits, ok, open_file_store, publish_fork, published_store,
    };
    use super::*;

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn one_node_record(tick: u64, digest: u8) -> TickDependencyRecordV1 {
        let coordinate = ok(DependencyNodeCoordinateV1::try_new(
            tick,
            0,
            "a".to_owned(),
            0,
            7,
            Hash::from_bytes([digest; 32]),
        ));
        let node = ok(DependencyNodeRecordV1::try_new(
            coordinate,
            RecordedDependencyClassV1::EndogenousRecomputed,
            RecordedNodeOriginV1::Provisional,
            Vec::new(),
            Hash::from_bytes([9; 32]),
        ));
        ok(TickDependencyRecordV1::try_new(
            tick,
            RecordedNodeOriginV1::Provisional,
            vec![node],
            Vec::new(),
        ))
    }

    /// Rows of the record, node, and edge tables, which a recording write
    /// fills; the commit range and Event binding tables are not counted.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn recorded(store: &SqliteStore) -> i64 {
        ok(store.conn.query_row(
            "SELECT (SELECT count(*) FROM counterfactual_dependency_records)
                  + (SELECT count(*) FROM counterfactual_dependency_nodes)
                  + (SELECT count(*) FROM counterfactual_dependency_edges)",
            [],
            |row| row.get::<_, i64>(0),
        ))
    }

    /// Rows an invalidation writes beside the Events: generations, quarantine,
    /// and artifacts.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn written(store: &SqliteStore) -> i64 {
        ok(store.conn.query_row(
            "SELECT (SELECT count(*) FROM counterfactual_generations)
                  + (SELECT count(*) FROM counterfactual_quarantine)
                  + (SELECT count(*) FROM counterfactual_artifacts)",
            [],
            |row| row.get::<_, i64>(0),
        ))
    }

    /// An in-doubt invalidation with a record is `OutcomeUnknown`, records
    /// nothing, and the same command and record commit on the retry.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn an_in_doubt_invalidation_with_dependencies_records_nothing() {
        let (mut store, fork) = published_store();
        let command = command(fork);
        let record = one_node_record(1, 1);

        fail_commits(&mut store, true);
        let in_doubt =
            store.commit_counterfactual_invalidation_with_dependencies(&command, &record);
        fail_commits(&mut store, false);

        assert_eq!(in_doubt, Err(StoreError::OutcomeUnknown));
        assert_eq!(recorded(&store), 0);
        assert_eq!(
            store.committed_generation_receipt(command.new_generation()),
            Ok(None)
        );
        assert!(matches!(
            store.commit_counterfactual_invalidation_with_dependencies(&command, &record),
            Ok(CounterfactualInvalidationOutcomeV1::Committed(_))
        ));
        assert_eq!(recorded(&store), 2);
    }

    /// An in-doubt later Tick with a record is `OutcomeUnknown` and records
    /// nothing; the unmoved basis proves it and the retry commits.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn an_in_doubt_tick_with_dependencies_records_nothing() {
        let (mut store, fork) = published_store();
        ok(store.commit_counterfactual_invalidation_with_dependencies(
            &command(fork),
            &one_node_record(1, 1),
        ));
        let expected = ok(store.current_counterfactual_basis(fork));
        let record = one_node_record(2, 2);

        fail_commits(&mut store, true);
        let in_doubt =
            store.append_counterfactual_tick_with_dependencies(fork, &expected, &drafts(), &record);
        fail_commits(&mut store, false);

        assert_eq!(in_doubt, Err(StoreError::OutcomeUnknown));
        assert_eq!(recorded(&store), 2);
        assert_eq!(store.current_counterfactual_basis(fork), Ok(expected));
        assert_eq!(
            store
                .append_counterfactual_tick_with_dependencies(fork, &expected, &drafts(), &record,),
            Ok(CounterfactualTickOutcomeV1::Committed {
                head: Seq::from_u64(3)
            })
        );
        assert_eq!(recorded(&store), 4);
    }

    /// A file-backed in-doubt write leaves no partial row once the file is
    /// reopened, and the retry of the same command and record commits.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_file_backed_in_doubt_write_leaves_no_partial_rows_after_reopen() {
        let directory = ok(tempfile::tempdir());
        let path = directory
            .path()
            .join("in-doubt.db")
            .to_string_lossy()
            .into_owned();
        let (mut store, fork) = publish_fork(open_file_store(&path));
        let command = command(fork);
        let record = one_node_record(1, 1);

        fail_commits(&mut store, true);
        let in_doubt =
            store.commit_counterfactual_invalidation_with_dependencies(&command, &record);
        fail_commits(&mut store, false);
        assert_eq!(in_doubt, Err(StoreError::OutcomeUnknown));
        drop(store);

        let mut reopened = open_file_store(&path);
        assert_eq!([recorded(&reopened), written(&reopened)], [0, 0]);
        assert_eq!(
            reopened.committed_generation_receipt(command.new_generation()),
            Ok(None)
        );
        assert!(matches!(
            reopened.commit_counterfactual_invalidation_with_dependencies(&command, &record),
            Ok(CounterfactualInvalidationOutcomeV1::Committed(_))
        ));
        assert_eq!(recorded(&reopened), 2);
        let expected = ok(reopened.current_counterfactual_basis(fork));
        let later = one_node_record(2, 2);

        fail_commits(&mut reopened, true);
        let tick_in_doubt = reopened.append_counterfactual_tick_with_dependencies(
            fork,
            &expected,
            &drafts(),
            &later,
        );
        fail_commits(&mut reopened, false);
        assert_eq!(tick_in_doubt, Err(StoreError::OutcomeUnknown));
        drop(reopened);

        let mut again = open_file_store(&path);
        assert_eq!(recorded(&again), 2);
        assert_eq!(again.current_counterfactual_basis(fork), Ok(expected));
        assert_eq!(
            again.append_counterfactual_tick_with_dependencies(fork, &expected, &drafts(), &later,),
            Ok(CounterfactualTickOutcomeV1::Committed {
                head: Seq::from_u64(3)
            })
        );
        assert_eq!(recorded(&again), 4);
    }

    /// The text of a storage fault, or a marker for any other outcome.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fault_text<T>(result: Result<T, CoreError>) -> String {
        match result {
            Err(CoreError::Storage(text)) => text,
            _ => "not a storage fault".to_owned(),
        }
    }

    /// A corrupt row keeps its own message; any other rejection reads as a
    /// failed read, never as a corrupt row.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_factual_fault_names_corruption_only_for_corrupt_state() {
        assert_eq!(
            fault_text::<()>(Err(factual_fault(StoreError::CorruptState))),
            "factual prefix row is corrupt"
        );
        assert_eq!(
            fault_text::<()>(Err(factual_fault(StoreError::ForkNotFound))),
            "factual prefix read failed: ForkNotFound"
        );
        let settled = settle_factual::<()>(Ok(Err(StoreError::BindingMismatch)));
        assert_eq!(
            fault_text(settled),
            "factual prefix read failed: BindingMismatch"
        );
    }

    /// A file without the counterfactual schema is a fault with its own text.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_missing_schema_is_a_storage_fault() {
        assert_eq!(fault_text::<()>(Err(schema_absent())), SCHEMA_ABSENT);
        assert!(schema_required(Some(Vec::new())).is_ok());
        assert_eq!(fault_text(schema_required(None)), SCHEMA_ABSENT);
    }

    /// The `CHECK` text repeats the contract's bounds as literals; each must
    /// appear in it and equal the `pos-core` constant. No column holds the
    /// values that are sealed.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn the_check_literals_equal_the_contract_bounds() {
        let owner = MAX_DEPENDENCY_OWNER_ID_BYTES_V1;
        let word = u32::MAX;
        let node_text = NODES_TABLE.constraints.join("\n");
        let edge_text = EDGES_TABLE.constraints.join("\n");
        let checks = [
            (&node_text, format!("BETWEEN 1 AND {owner})")),
            (
                &node_text,
                format!("scheduler_position BETWEEN 0 AND {word})"),
            ),
            (&node_text, format!("output_ordinal BETWEEN 0 AND {word})")),
            (&node_text, format!("schema_id BETWEEN 1 AND {word})")),
            (&edge_text, format!("BETWEEN 1 AND {owner})")),
            (
                &edge_text,
                format!("scheduler_position BETWEEN 0 AND {word})"),
            ),
            (&edge_text, format!("output_ordinal BETWEEN 0 AND {word})")),
            (
                &edge_text,
                format!("consumer_schema_id BETWEEN 1 AND {word})"),
            ),
        ];
        for (text, needle) in &checks {
            assert!(text.contains(needle.as_str()), "{needle}");
        }
        let clear = [
            "input_digests",
            "provenance_digest",
            "consumer_digest",
            "edge_bytes",
            "head_artifact_digest",
        ];
        let tables = [NODES_TABLE, EDGES_TABLE, FOLD_HEADS_TABLE];
        for column in tables.iter().flat_map(|table| table.columns) {
            assert!(!clear.contains(&column.name), "{}", column.name);
        }
    }

    /// Consumer `a` with three edges and consumer `b` with one, at Tick 1.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn two_consumers() -> TickDependencyRecordV1 {
        let a = coord(1, "a", 1);
        let b = coord(1, "b", 2);
        let nodes = vec![
            node_row(
                a.clone(),
                RecordedNodeOriginV1::Provisional,
                vec![hash(10), hash(20), hash(30)],
            ),
            node_row(b.clone(), RecordedNodeOriginV1::Provisional, vec![hash(40)]),
        ];
        let edges = vec![
            edge_row(&a, &coord(0, "s", 10)),
            edge_row(&a, &coord(0, "t", 20)),
            edge_row(&a, &coord(0, "u", 30)),
            edge_row(&b, &coord(0, "v", 40)),
        ];
        record_of(1, nodes, edges)
    }

    /// The source digests of the edges after a cursor at Tick 1.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn sources_after(store: &SqliteStore, fork: TimelineId, owner: &str, source: u8) -> Vec<Hash> {
        let cursor = ok(DependencyPageCursorV1::try_new(
            1,
            0,
            owner.to_owned(),
            0,
            Some(hash(source)),
        ));
        let page = ok(store.read_dependency_edges(&request(fork_scope(fork, 1), Some(cursor), 8)));
        page.items()
            .iter()
            .map(DependencyEdgeRecordV1::source_digest)
            .collect()
    }

    /// Edge pages follow the record: by consumer node, then in the node's
    /// order, also when a page ends inside a node, and a cursor resumes after
    /// its digest whether or not an edge has it.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn edge_pages_resume_by_record_position() {
        let (mut store, fork) = published_store();
        ok(store.commit_counterfactual_invalidation_with_dependencies(
            &command(fork),
            &two_consumers(),
        ));
        let record = two_consumers();
        let scope = fork_scope(fork, 1);
        for limit in [1, 2, 8] {
            let edges = ok(collect_rows(scope, limit, |page| {
                store.read_dependency_edges(page)
            }));
            assert_eq!(edges, record.edges(), "{limit}");
        }
        let nodes = ok(collect_rows(scope, 1, |page| {
            store.read_dependency_nodes(page)
        }));
        assert_eq!(nodes, record.nodes());
        assert_eq!(ok(store.count_dependency_edges(scope)), 4);
        let all = [hash(10), hash(20), hash(30), hash(40)];
        // A digest that an edge has, one between two edges, one below and one
        // above them all, and a node that the set doesn't have.
        assert_eq!(sources_after(&store, fork, "a", 10), all[1..]);
        assert_eq!(sources_after(&store, fork, "a", 25), all[2..]);
        assert_eq!(sources_after(&store, fork, "a", 5), all);
        assert_eq!(sources_after(&store, fork, "a", 35), all[3..]);
        assert_eq!(sources_after(&store, fork, "aa", 5), all[3..]);
    }

    /// A node or edge row that doesn't open, that no record holds, or whose
    /// source column isn't its sealed source digest, is corrupt.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_row_that_does_not_open_is_corrupt_state() {
        for (table, assignment) in [
            ("nodes", "record_tick = 9"),
            ("nodes", "record_position = -1"),
            ("nodes", "artifact_digest = X'00' WHERE owner_id = 'a'"),
            ("nodes", "sealed = X'00'"),
            ("edges", "record_tick = 9"),
            ("edges", "record_position = -1"),
            ("edges", "source_digest = randomblob(32)"),
            ("edges", "sealed = X'00'"),
        ] {
            let (mut store, fork) = published_store();
            ok(store.commit_counterfactual_invalidation_with_dependencies(
                &command(fork),
                &two_consumers(),
            ));
            ok(store.conn.execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 DROP TRIGGER counterfactual_dependency_{table}_immutable;
                 UPDATE counterfactual_dependency_{table} SET {assignment};"
            )));
            let page = request(fork_scope(fork, 1), None, 8);
            let found = if table == "nodes" {
                store.read_dependency_nodes(&page).err()
            } else {
                store.read_dependency_edges(&page).err()
            };
            assert_eq!(
                found,
                Some(StoreError::CorruptState),
                "{table} {assignment}"
            );
        }
    }
}
