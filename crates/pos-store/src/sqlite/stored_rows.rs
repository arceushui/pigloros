//! The stored form of a Timeline's rows in `SQLite`.
//!
//! The node and edge rows of the dependency graph are not read: those tables
//! have no column for content in clear, and each Tick's row in the records
//! table names their key and holds their salt.

use pos_core::{CoreError, TimelineId};
use pos_crypto::person_event::PersonRowRecordV1;
use rusqlite::{params, params_from_iter, types::Value, Connection, OptionalExtension};

use super::{parse_entity_id, person_tables, SqliteStore};
use crate::stored_rows::{cursor_error, StoredRowsFillV1, StoredRowsPageV1};

/// The length of a column that is sealed to a fixed length.
const FIXED_COLUMN_BYTES: usize = 48;

/// The rows that one listed table holds of a Timeline.
struct SealedRowsV1 {
    table: &'static str,
    /// Selects of a row: the sealed payload, the row record, the column of
    /// fixed length, whether a column is in clear or missing, and the key
    /// columns.
    columns: &'static str,
    /// Holds for the rows of Timeline `?1`.
    of_timeline: &'static str,
}

macro_rules! sealed_rows {
    ($table:literal, $of_timeline:literal, $event:literal, $record:literal, $fixed:literal, $clear:literal) => {
        SealedRowsV1 {
            table: $table,
            columns: concat!(
                $event,
                ", ",
                $record,
                ", ",
                $fixed,
                ", key_person IS NULL OR key_epoch IS NULL",
                $clear,
                ", key_person, key_epoch"
            ),
            of_timeline: $of_timeline,
        }
    };
}

/// Every table with a sealed column of a Timeline.
const SEALED_ROWS: &[SealedRowsV1] = &[
    sealed_rows!(
        "events",
        "timeline_id = ?1",
        "payload",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "pipeline_admission_receipts",
        "timeline_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_forks",
        "fork_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_generations",
        "fork_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_artifacts",
        "fork_id = ?1",
        "NULL",
        "sealed",
        "artifact_digest",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_quarantine",
        "fork_id = ?1",
        "NULL",
        "NULL",
        "artifact_digest",
        ""
    ),
    sealed_rows!(
        "counterfactual_dependency_records",
        "timeline_id = ?1",
        "NULL",
        "NULL",
        "NULL",
        " OR salt IS NULL"
    ),
    sealed_rows!(
        "counterfactual_dependency_event_nodes",
        "timeline_id = ?1",
        "NULL",
        "NULL",
        "artifact_digest",
        ""
    ),
    sealed_rows!(
        "counterfactual_dependency_fold_heads",
        "timeline_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_dependency_segment_seals",
        "timeline_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_dependency_segment_frontiers",
        "timeline_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "counterfactual_dependency_record_chain",
        "timeline_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL"
    ),
    sealed_rows!(
        "fork_append_operations",
        "child_id = ?1",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL OR fop1_cbor IS NOT NULL"
    ),
    sealed_rows!(
        "fork_intervention_admissions",
        "event_id IN (SELECT event_id FROM events WHERE timeline_id = ?1)",
        "NULL",
        "sealed",
        "NULL",
        " OR sealed IS NULL OR fia1_cbor IS NOT NULL"
    ),
    sealed_rows!(
        "geographic_admission_dedup",
        "timeline_id = ?1",
        "NULL",
        "sealed",
        "fingerprint",
        " OR sealed IS NULL OR intent IS NOT NULL"
    ),
];

/// The raw columns of one row of [`SEALED_ROWS`].
type StoredRowV1 = (
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    bool,
    Option<String>,
    Option<i64>,
);

/// The number of columns of a [`StoredRowV1`], after which a page's query
/// selects the row's primary key.
const ROW_COLUMNS: usize = 6;

/// The primary key columns of a table, in key order. Pages resume by them,
/// since a rowid can change under a reader.
const KEY_COLUMNS_SQL: &str = "SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk";

/// The kinds of a primary key value in a cursor.
const INTEGER_KEY: u8 = 0;
const TEXT_KEY: u8 = 1;
const BLOB_KEY: u8 = 2;
/// The kind of a value that no primary key holds.
const UNUSABLE_KEY: u8 = u8::MAX;

/// The columns that name the Timeline of a row of a table that isn't written at
/// launch.
const TIMELINE_COLUMN_SQL: &str = "SELECT name FROM pragma_table_info(?1)
     WHERE name IN ('timeline_id', 'child_id', 'root_timeline_id')";

/// Where a page starts: the place of a table in [`SEALED_ROWS`] and the primary
/// key of the last row read of it, none before its first row.
type PageStartV1 = (usize, Option<Vec<Value>>);

fn decode_key(mut bytes: &[u8]) -> Option<Vec<Value>> {
    let mut key = Vec::new();
    while let Some((&kind, rest)) = bytes.split_first() {
        let (length, rest) = rest.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        let (value, rest) = rest.split_at_checked(length)?;
        let value = value.to_vec();
        bytes = rest;
        key.push(match kind {
            INTEGER_KEY => Value::Integer(i64::from_be_bytes(value.try_into().ok()?)),
            TEXT_KEY => Value::Text(String::from_utf8(value).ok()?),
            BLOB_KEY => Value::Blob(value),
            _ => return None,
        });
    }
    Some(key)
}

fn page_start(after: Option<&[u8]>) -> Result<PageStartV1, CoreError> {
    after.map_or(Ok((0, None)), |cursor| {
        cursor
            .split_first()
            .and_then(|(table, key)| {
                decode_key(key).map(|key| {
                    let key = (!key.is_empty()).then_some(key);
                    (usize::from(*table), key)
                })
            })
            .ok_or_else(cursor_error)
    })
}

fn page_cursor(table: usize, after: Option<&[Value]>) -> Vec<u8> {
    let mut cursor = vec![u8::try_from(table).unwrap_or(u8::MAX)];
    for value in after.into_iter().flatten() {
        let (kind, bytes) = match value {
            Value::Integer(integer) => (INTEGER_KEY, integer.to_be_bytes().to_vec()),
            Value::Text(text) => (TEXT_KEY, text.as_bytes().to_vec()),
            Value::Blob(blob) => (BLOB_KEY, blob.clone()),
            Value::Null | Value::Real(_) => (UNUSABLE_KEY, Vec::new()),
        };
        cursor.push(kind);
        let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        cursor.extend_from_slice(&length.to_be_bytes());
        cursor.extend_from_slice(&bytes);
    }
    cursor
}

/// Selects the rows of `source` in the order of its primary key `key`, from
/// the first or from after the key bound at `?2` onwards.
fn page_sql(source: &SealedRowsV1, key: &[String], resumed: bool) -> String {
    let order = key.join(", ");
    let marks = (2..)
        .take(key.len())
        .map(|place| format!("?{place}"))
        .collect::<Vec<_>>()
        .join(", ");
    let resume = if resumed {
        format!(" AND ({order}) > ({marks})")
    } else {
        String::new()
    };
    format!(
        "SELECT {}, {order} FROM {} WHERE {}{resume} ORDER BY {order}",
        source.columns, source.table, source.of_timeline
    )
}

fn key_columns(conn: &Connection, table: &str) -> Result<Vec<String>, rusqlite::Error> {
    conn.prepare(KEY_COLUMNS_SQL).and_then(|mut statement| {
        statement
            .query_map([table], |row| row.get(0))
            .and_then(Iterator::collect)
    })
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )
}

/// Note what one row holds.
fn note_row(fill: &mut StoredRowsFillV1, row: StoredRowV1) {
    let (event, record, fixed, clear, person, epoch) = row;
    fill.note_clear(
        clear
            || record.is_some_and(|record| PersonRowRecordV1::from_bytes(&record).is_err())
            || fixed.is_some_and(|fixed| fixed.len() != FIXED_COLUMN_BYTES),
    );
    if let Some(payload) = event {
        fill.note_event(&payload);
    }
    let key = person
        .and_then(|person| parse_entity_id(&person).ok())
        .zip(epoch.and_then(|epoch| u64::try_from(epoch).ok()));
    match key {
        Some((person, epoch)) => fill.note_key(person, epoch),
        None => fill.note_clear(true),
    }
}

/// Fill the page from `start`, and say where the next one begins.
fn fill_page(
    conn: &Connection,
    timeline: TimelineId,
    start: PageStartV1,
    fill: &mut StoredRowsFillV1,
) -> Result<Option<Vec<u8>>, rusqlite::Error> {
    let (mut table, mut after) = start;
    while let Some(source) = SEALED_ROWS.get(table) {
        if table_exists(conn, source.table)? {
            let key = key_columns(conn, source.table)?;
            let mut statement = conn.prepare(&page_sql(source, &key, after.is_some()))?;
            let timeline = Value::Text(timeline.to_string());
            let bound = std::iter::once(timeline).chain(after.clone().into_iter().flatten());
            let mut rows = statement.query(params_from_iter(bound))?;
            while let Some(row) = rows.next()? {
                let stored = StoredRowV1::try_from(row)?;
                let size = [&stored.0, &stored.1, &stored.2]
                    .into_iter()
                    .flatten()
                    .map(Vec::len)
                    .sum();
                if !fill.takes(size) {
                    return Ok(Some(page_cursor(table, after.as_deref())));
                }
                after = (ROW_COLUMNS..)
                    .take(key.len())
                    .map(|column| row.get(column))
                    .collect::<Result<Vec<_>, _>>()
                    .map(Some)?;
                note_row(fill, stored);
            }
        }
        table += 1;
        after = None;
    }
    Ok(None)
}

/// Whether `table` has a row of `timeline`, or any row if it names no Timeline.
fn table_has_row(
    conn: &Connection,
    table: &str,
    timeline: TimelineId,
) -> Result<bool, rusqlite::Error> {
    let quoted = table.replace('"', "\"\"");
    conn.query_row(TIMELINE_COLUMN_SQL, [table], |row| row.get::<_, String>(0))
        .optional()
        .and_then(|column| {
            column.map_or_else(
                || {
                    let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{quoted}\")");
                    conn.query_row(&sql, [], |row| row.get(0))
                },
                |column| {
                    let sql = format!(
                        "SELECT EXISTS(SELECT 1 FROM \"{quoted}\" WHERE {column} IN (?1, ?2))"
                    );
                    let id = timeline.inner().to_bytes();
                    let values = params![timeline.to_string(), id.as_slice()];
                    conn.query_row(&sql, values, |row| row.get(0))
                },
            )
        })
}

/// Whether a table that isn't written at launch holds a row that counts
/// against `timeline`.
fn unused_table_has_row(conn: &Connection, timeline: TimelineId) -> Result<bool, rusqlite::Error> {
    let mut statement = conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    tables
        .iter()
        .filter(|table| person_tables::is_unused(table))
        .try_fold(false, |found, table| {
            table_has_row(conn, table, timeline).map(|row| found || row)
        })
}

impl SqliteStore {
    /// Read the stored form of one page of the rows of `timeline`, from where
    /// `after` says, of at most `max_rows` rows or `max_bytes` bytes and at
    /// least one row. It takes no key, so it also reads an erased Timeline.
    ///
    /// The first page also looks at the tables that aren't written at launch:
    /// a row of the Timeline there, or any row of one that names no Timeline,
    /// counts as content in clear.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] for a cursor that no page named or rows
    /// that can't be read.
    pub fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError> {
        page_start(after).and_then(|start| {
            let mut fill = StoredRowsFillV1::new(max_rows, max_bytes);
            let first = if after.is_none() {
                unused_table_has_row(&self.conn, timeline)
            } else {
                Ok(false)
            };
            first
                .and_then(|unused| {
                    fill.note_clear(unused);
                    fill_page(&self.conn, timeline, start, &mut fill)
                })
                .map(|next| fill.finish(next))
                .map_err(|error| CoreError::Storage(error.to_string()))
        })
    }
}
