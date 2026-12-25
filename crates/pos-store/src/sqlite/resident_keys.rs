//! `SQLite` adapter for the host-owned resident key rows.
//!
//! Two tables sit beside the other host-owned records: one row per key, and
//! the key file ids noted for each holder. Every write is one statement, so it
//! is atomic on its own and joins a transaction that the caller already holds.
//! The port writes run under `synchronous=FULL`.

use std::num::NonZeroU64;

use pos_core::{
    ensure_resident_id_v1, ensure_standalone_resident_role_v1, error::CoreError, EntityId, EventId,
    Hash, ResidentGrantRefV1, ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyRowV1,
    ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentNotedFileV1,
    ResidentRoleV1, TimelineId,
};
use rusqlite::{params, Connection, Params, Row};
use ulid::Ulid;

use super::{SqliteSchemaColumn, SqliteSchemaTable, SqliteStore};

const fn key_column(name: &'static str, kind: &'static str) -> SqliteSchemaColumn {
    SqliteSchemaColumn {
        name,
        kind,
        not_null: true,
        primary_key: true,
    }
}

const fn required_column(name: &'static str, kind: &'static str) -> SqliteSchemaColumn {
    SqliteSchemaColumn {
        name,
        kind,
        not_null: true,
        primary_key: false,
    }
}

const fn optional_column(name: &'static str, kind: &'static str) -> SqliteSchemaColumn {
    SqliteSchemaColumn {
        name,
        kind,
        not_null: false,
        primary_key: false,
    }
}

/// The two resident key tables, created and validated exactly.
pub(super) const RESIDENT_KEY_SCHEMA_TABLES: &[SqliteSchemaTable] = &[
    SqliteSchemaTable {
        name: "resident_key_rows",
        columns_query: "PRAGMA table_info(resident_key_rows)",
        columns: &[
            key_column("key_id", "BLOB"),
            required_column("role", "INTEGER"),
            optional_column("room", "BLOB"),
            optional_column("person", "BLOB"),
            optional_column("grant_timeline", "BLOB"),
            optional_column("grant_event", "BLOB"),
            optional_column("grant_digest", "BLOB"),
            required_column("kept_out", "INTEGER"),
            required_column("state", "INTEGER"),
        ],
        constraints: &[
            "CHECK (length(key_id) = 16 AND key_id <> zeroblob(16))",
            "CHECK (role BETWEEN 0 AND 4)",
            "CHECK ((room IS NULL) = (role = 4))",
            "CHECK ((person IS NULL) = (role < 2))",
            "CHECK ((grant_timeline IS NULL) = (role <> 3))",
            "CHECK ((grant_event IS NULL) = (role <> 3))",
            "CHECK ((grant_digest IS NULL) = (role <> 3))",
            "CHECK (length(room) = 16)",
            "CHECK (length(person) = 16)",
            "CHECK (length(grant_timeline) = 16)",
            "CHECK (length(grant_event) = 16)",
            "CHECK (length(grant_digest) = 32)",
            "CHECK (kept_out IN (0, 1))",
            "CHECK (state IN (0, 1, 2))",
        ],
    },
    SqliteSchemaTable {
        name: "resident_key_files",
        columns_query: "PRAGMA table_info(resident_key_files)",
        columns: &[
            key_column("holder", "INTEGER"),
            key_column("file_id", "BLOB"),
            optional_column("number", "BLOB"),
            required_column("noted", "INTEGER"),
        ],
        constraints: &[
            "CHECK (holder IN (0, 1))",
            "CHECK (length(file_id) = 16 AND file_id <> zeroblob(16))",
            "CHECK (length(number) = 8 AND number <> zeroblob(8))",
            "UNIQUE (holder, noted)",
        ],
    },
];

const SELECT_KEYS: &str = "SELECT key_id, role, room, person, grant_timeline, grant_event,
    grant_digest, kept_out, state FROM resident_key_rows";

/// The raw columns of one key row, in the order of [`SELECT_KEYS`].
type KeyColumns = (
    [u8; 16],
    u8,
    Option<[u8; 16]>,
    Option<[u8; 16]>,
    Option<[u8; 16]>,
    Option<[u8; 16]>,
    Option<[u8; 32]>,
    u8,
    u8,
);

/// A column of the wrong type or size is damage, anything else unavailability.
const fn storage_error(error: &rusqlite::Error) -> ResidentKeyStoreErrorV1 {
    match error {
        rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::IntegralValueOutOfRange(..)
        | rusqlite::Error::InvalidColumnType(..) => ResidentKeyStoreErrorV1::Damaged,
        _ => ResidentKeyStoreErrorV1::Unavailable,
    }
}

/// Run one statement and return how many rows it changed.
fn execute(
    conn: &Connection,
    statement: &str,
    values: impl Params,
) -> Result<usize, ResidentKeyStoreErrorV1> {
    conn.execute(statement, values)
        .map_err(|error| storage_error(&error))
}

/// Read every row of `query`; one that does not decode is damaged.
fn read_all<T>(
    conn: &Connection,
    query: &str,
    values: impl Params,
    decode: fn(&Row<'_>) -> rusqlite::Result<Option<T>>,
) -> Result<Vec<T>, ResidentKeyStoreErrorV1> {
    conn.prepare(query)
        .and_then(|mut statement| {
            statement
                .query_map(values, decode)
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        })
        .map_err(|error| storage_error(&error))
        .and_then(|rows| {
            rows.into_iter()
                .map(|row| row.ok_or(ResidentKeyStoreErrorV1::Damaged))
                .collect()
        })
}

const fn entity_bytes(entity: EntityId) -> [u8; 16] {
    entity.inner().to_bytes()
}

const fn entity_of(bytes: [u8; 16]) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes(bytes))
}

const fn grant_ref(timeline: [u8; 16], event: [u8; 16]) -> ResidentGrantRefV1 {
    ResidentGrantRefV1 {
        timeline: TimelineId::from_ulid(Ulid::from_bytes(timeline)),
        event: EventId::from_ulid(Ulid::from_bytes(event)),
    }
}

const fn state_code(state: ResidentKeyStateV1) -> u8 {
    match state {
        ResidentKeyStateV1::Active => 0,
        ResidentKeyStateV1::DestructionPending => 1,
        ResidentKeyStateV1::Destroyed => 2,
    }
}

const fn state_of(code: u8) -> Option<ResidentKeyStateV1> {
    match code {
        0 => Some(ResidentKeyStateV1::Active),
        1 => Some(ResidentKeyStateV1::DestructionPending),
        2 => Some(ResidentKeyStateV1::Destroyed),
        _ => None,
    }
}

const fn flag_of(code: u8) -> Option<bool> {
    match code {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// The assignment of a row whose columns fit its role code.
fn assignment_of(columns: &KeyColumns) -> Option<ResidentKeyAssignmentV1> {
    let (_, code, room, person, timeline, event, digest, ..) = *columns;
    let role = ResidentRoleV1::from_code(u64::from(code))?;
    match (
        role,
        room.map(entity_of),
        person.map(entity_of),
        timeline,
        event,
        digest,
    ) {
        (ResidentRoleV1::Provenance, Some(room), None, None, None, None) => {
            Some(ResidentKeyAssignmentV1::Provenance { room })
        }
        (ResidentRoleV1::RoomSpeech, Some(room), None, None, None, None) => {
            Some(ResidentKeyAssignmentV1::RoomSpeech { room })
        }
        (ResidentRoleV1::PersonSpeech, Some(room), Some(person), None, None, None) => {
            Some(ResidentKeyAssignmentV1::PersonSpeech { room, person })
        }
        (
            ResidentRoleV1::Memory,
            Some(room),
            Some(person),
            Some(timeline),
            Some(event),
            Some(digest),
        ) => Some(ResidentKeyAssignmentV1::Memory {
            room,
            person,
            grant: grant_ref(timeline, event),
            grant_digest: Hash::from_bytes(digest),
        }),
        (ResidentRoleV1::PersonData, None, Some(person), None, None, None) => {
            Some(ResidentKeyAssignmentV1::PersonData { person })
        }
        _ => None,
    }
}

fn key_of(columns: KeyColumns) -> Option<ResidentKeyRowV1> {
    let (key_id, .., kept_out, state) = columns;
    Some(ResidentKeyRowV1 {
        key_id,
        assignment: assignment_of(&columns)?,
        kept_out_of_copy: flag_of(kept_out)?,
        state: state_of(state)?,
    })
}

fn key_row(row: &Row<'_>) -> rusqlite::Result<Option<ResidentKeyRowV1>> {
    <KeyColumns>::try_from(row).map(key_of)
}

fn read_key(
    conn: &Connection,
    key_id: [u8; 16],
) -> Result<Option<ResidentKeyRowV1>, ResidentKeyStoreErrorV1> {
    read_all(
        conn,
        &format!("{SELECT_KEYS} WHERE key_id = ?1"),
        params![key_id],
        key_row,
    )
    .map(|rows| rows.into_iter().next())
}

/// Store a new row.
pub(super) fn insert_key(
    conn: &Connection,
    row: &ResidentKeyRowV1,
) -> Result<(), ResidentKeyStoreErrorV1> {
    let assignment = row.assignment;
    let grant = assignment.grant();
    let changed = execute(
        conn,
        "INSERT INTO resident_key_rows
         (key_id, role, room, person, grant_timeline, grant_event, grant_digest, kept_out, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(key_id) DO NOTHING",
        params![
            row.key_id,
            assignment.role().code(),
            assignment.room().map(entity_bytes),
            assignment.person().map(entity_bytes),
            grant.map(|(grant, _)| grant.timeline.inner().to_bytes()),
            grant.map(|(grant, _)| grant.event.inner().to_bytes()),
            grant.map(|(_, digest)| *digest.as_bytes()),
            row.kept_out_of_copy,
            state_code(row.state)
        ],
    )?;
    if changed == 0 {
        return Err(ResidentKeyStoreErrorV1::Conflict);
    }
    Ok(())
}

/// Move a row's state forward.
pub(super) fn advance_key(
    conn: &Connection,
    key_id: [u8; 16],
    state: ResidentKeyStateV1,
) -> Result<(), ResidentKeyStoreErrorV1> {
    let changed = execute(
        conn,
        "UPDATE resident_key_rows SET state = ?2 WHERE key_id = ?1 AND state <= ?2",
        params![key_id, state_code(state)],
    )?;
    if changed == 0 {
        return Err(
            read_key(conn, key_id)?.map_or(ResidentKeyStoreErrorV1::NotFound, |_| {
                ResidentKeyStoreErrorV1::BackwardState
            }),
        );
    }
    Ok(())
}

/// Erase a destroyed key's row.
pub(super) fn erase_key(
    conn: &Connection,
    key_id: [u8; 16],
) -> Result<(), ResidentKeyStoreErrorV1> {
    let changed = execute(
        conn,
        "DELETE FROM resident_key_rows WHERE key_id = ?1 AND state = ?2",
        params![key_id, state_code(ResidentKeyStateV1::Destroyed)],
    )?;
    if changed == 0 && read_key(conn, key_id)?.is_some() {
        return Err(ResidentKeyStoreErrorV1::NotDestroyed);
    }
    Ok(())
}

/// Note a holder's file id as the last one, never lowering its number.
pub(super) fn note_file(
    conn: &Connection,
    holder: ResidentHolderV1,
    file_id: [u8; 16],
    number: Option<NonZeroU64>,
) -> Result<(), ResidentKeyStoreErrorV1> {
    let changed = execute(
        conn,
        "INSERT INTO resident_key_files (holder, file_id, number, noted)
         VALUES (?1, ?2, ?3,
             (SELECT COALESCE(MAX(noted), 0) + 1 FROM resident_key_files WHERE holder = ?1))
         ON CONFLICT(holder, file_id) DO UPDATE
         SET number = COALESCE(excluded.number, number), noted = excluded.noted
         WHERE excluded.number IS NULL OR number IS NULL OR excluded.number >= number",
        params![
            holder.code(),
            file_id,
            number.map(|number| number.get().to_be_bytes())
        ],
    )?;
    if changed == 0 {
        return Err(ResidentKeyStoreErrorV1::NumberLowered);
    }
    Ok(())
}

fn file_row(row: &Row<'_>) -> rusqlite::Result<Option<ResidentNotedFileV1>> {
    <([u8; 16], Option<[u8; 8]>)>::try_from(row).map(|(file_id, number)| {
        number
            .map_or(Some(None), |bytes| {
                NonZeroU64::new(u64::from_be_bytes(bytes)).map(Some)
            })
            .map(|number| ResidentNotedFileV1 { file_id, number })
    })
}

/// Run one write under `synchronous=FULL`, then restore `NORMAL`.
///
/// A failed restore is not reported: the write is already durable.
fn durably(
    conn: &Connection,
    write: impl FnOnce(&Connection) -> Result<(), ResidentKeyStoreErrorV1>,
) -> Result<(), ResidentKeyStoreErrorV1> {
    let written = conn
        .execute_batch("PRAGMA synchronous=FULL")
        .map_err(|error| storage_error(&error))
        .and_then(|()| write(conn));
    drop(conn.execute_batch("PRAGMA synchronous=NORMAL"));
    written
}

impl SqliteStore {
    pub(super) fn validate_resident_key_schema(&self) -> Result<(), CoreError> {
        RESIDENT_KEY_SCHEMA_TABLES
            .iter()
            .try_for_each(|table| self.validate_sqlite_schema_table(table))
    }
}

impl ResidentKeyStorePortV1 for SqliteStore {
    fn assign_resident_key(
        &mut self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        ensure_resident_id_v1(key_id)?;
        ensure_standalone_resident_role_v1(assignment.role())?;
        let row = ResidentKeyRowV1 {
            key_id,
            assignment,
            kept_out_of_copy,
            state: ResidentKeyStateV1::Active,
        };
        durably(&self.conn, |conn| insert_key(conn, &row))
    }

    fn advance_resident_key(
        &mut self,
        key_id: [u8; 16],
        state: ResidentKeyStateV1,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        if let Some(row) = read_key(&self.conn, key_id)? {
            ensure_standalone_resident_role_v1(row.assignment.role())?;
        }
        durably(&self.conn, |conn| advance_key(conn, key_id, state))
    }

    fn erase_resident_key(&mut self, key_id: [u8; 16]) -> Result<(), ResidentKeyStoreErrorV1> {
        durably(&self.conn, |conn| erase_key(conn, key_id))
    }

    fn resident_key(
        &self,
        key_id: [u8; 16],
    ) -> Result<Option<ResidentKeyRowV1>, ResidentKeyStoreErrorV1> {
        read_key(&self.conn, key_id)
    }

    /// Decode every row before filtering, so no damaged one is passed over.
    fn resident_keys(
        &self,
        holder: ResidentHolderV1,
        state: ResidentKeyStateV1,
    ) -> Result<Vec<ResidentKeyRowV1>, ResidentKeyStoreErrorV1> {
        read_all(
            &self.conn,
            &format!("{SELECT_KEYS} ORDER BY key_id"),
            [],
            key_row,
        )
        .map(|rows| {
            rows.into_iter()
                .filter(|row| row.assignment.holder() == holder && row.state == state)
                .collect()
        })
    }

    fn note_resident_key_file(
        &mut self,
        holder: ResidentHolderV1,
        file_id: [u8; 16],
        number: Option<NonZeroU64>,
    ) -> Result<(), ResidentKeyStoreErrorV1> {
        ensure_resident_id_v1(file_id)?;
        durably(&self.conn, |conn| note_file(conn, holder, file_id, number))
    }

    fn resident_key_files(
        &self,
        holder: ResidentHolderV1,
    ) -> Result<Vec<ResidentNotedFileV1>, ResidentKeyStoreErrorV1> {
        read_all(
            &self.conn,
            "SELECT file_id, number FROM resident_key_files WHERE holder = ?1
             ORDER BY noted DESC",
            params![holder.code()],
            file_row,
        )
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
