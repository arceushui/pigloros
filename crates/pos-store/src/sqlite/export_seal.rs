//! `SQLite` adapter for export seals.
//!
//! One table, created and validated with the revision tables. A commit is one
//! `BEGIN IMMEDIATE` transaction under `synchronous=FULL`. An erasure takes a
//! subject's revisions and seals in one such transaction under
//! `secure_delete`, sets each seal's content to null and then truncates the
//! write-ahead log, so no page image of the content stays behind.

use pos_core::{
    ensure_export_seal_capacity_v1, export_seal_erasure_ids_v1, gateway_revision_erasure_keys_v1,
    EntityId, ErasedSubjectContentV1, ExportSealDraftV1, ExportSealErasurePermitV1,
    ExportSealErrorV1, ExportSealPortV1, ExportSealStateV1, GatewayRevisionErasurePermitV1,
    GatewayRevisionKeyV1,
};
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use super::{
    gateway_revision::{durable_transaction, erase_all_in_transaction},
    sqlite_load_key_registry, SqliteStore,
};
use crate::resident_keys::person::ensure_sealed_export_seal;

/// One step inside a seal transaction: an adapter failure, or the port's own
/// answer.
type SealStep<T> = rusqlite::Result<Result<T, ExportSealErrorV1>>;

/// Collapse an adapter failure into the port's closed unavailable error.
fn settle<T>(step: SealStep<T>) -> Result<T, ExportSealErrorV1> {
    step.or(Err(ExportSealErrorV1::Unavailable))
        .and_then(std::convert::identity)
}

fn seal_exists(conn: &Connection, seal_id: [u8; 16]) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM gateway_export_seals WHERE seal_id = ?1)",
        params![seal_id],
        |row| row.get(0),
    )
}

fn seal_count(conn: &Connection, subject: EntityId) -> rusqlite::Result<usize> {
    conn.query_row(
        "SELECT COUNT(*) FROM gateway_export_seals WHERE subject = ?1",
        params![subject.inner().to_bytes()],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| usize::try_from(count).unwrap_or(usize::MAX))
}

/// Refuses content that isn't a row of `draft` under an active person key, as
/// the registry of the open transaction holds it.
fn sealed_under(conn: &Connection, draft: &ExportSealDraftV1) -> Result<(), ExportSealErrorV1> {
    sqlite_load_key_registry(conn)
        .or(Err(ExportSealErrorV1::Unavailable))
        .and_then(|registry| ensure_sealed_export_seal(&registry.unwrap_or_default(), draft))
}

/// Store `draft` for a subject that is below its limit.
fn insert_within_limit(conn: &Connection, draft: &ExportSealDraftV1) -> SealStep<()> {
    seal_count(conn, draft.subject()).and_then(|count| {
        match ensure_export_seal_capacity_v1(count) {
            Ok(()) => conn
                .execute(
                    "INSERT INTO gateway_export_seals (seal_id, subject, content)
                     VALUES (?1, ?2, ?3)",
                    params![
                        draft.seal_id(),
                        draft.subject().inner().to_bytes(),
                        draft.content()
                    ],
                )
                .map(|_| Ok(())),
            Err(error) => Ok(Err(error)),
        }
    })
}

/// Admit a new seal and store it.
fn admit(conn: &Connection, draft: &ExportSealDraftV1) -> SealStep<()> {
    seal_exists(conn, draft.seal_id()).and_then(|exists| {
        let admitted = if exists {
            Err(ExportSealErrorV1::SealExists)
        } else {
            sealed_under(conn, draft)
        };
        match admitted {
            Ok(()) => insert_within_limit(conn, draft),
            Err(error) => Ok(Err(error)),
        }
    })
}

/// Take the content of seal `seal_id`; whether the store holds the seal.
fn erase_seal(conn: &Connection, seal_id: [u8; 16]) -> rusqlite::Result<bool> {
    conn.execute(
        "UPDATE gateway_export_seals SET content = NULL WHERE seal_id = ?1",
        params![seal_id],
    )
    .map(|rows| rows > 0)
}

/// Take the content of every seal of `subject` in the caller's transaction.
pub(super) fn erase_subject_seals(conn: &Connection, subject: EntityId) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE gateway_export_seals SET content = NULL WHERE subject = ?1",
        params![subject.inner().to_bytes()],
    )
}

/// Erase `keys` and the content of `seal_ids` in the open transaction.
fn erase_in_transaction(
    conn: &Connection,
    keys: &[GatewayRevisionKeyV1],
    seal_ids: &[[u8; 16]],
) -> SealStep<ErasedSubjectContentV1> {
    erase_all_in_transaction(conn, keys).and_then(|erased| match erased {
        Ok(revisions) => seal_ids
            .iter()
            .map(|seal_id| erase_seal(conn, *seal_id))
            .collect::<rusqlite::Result<Vec<_>>>()
            .map(|seals| Ok(ErasedSubjectContentV1 { revisions, seals })),
        Err(error) => Ok(Err(error.into())),
    })
}

/// The state of a stored content column.
fn state_of(content: Option<Vec<u8>>) -> ExportSealStateV1 {
    content.map_or(ExportSealStateV1::Erased, |content| {
        ExportSealStateV1::Present(Zeroizing::new(content))
    })
}

/// The IDs of the seals of `subject`, ascending, at most `limit` of them.
fn read_subject_seals(
    conn: &Connection,
    subject: EntityId,
    limit: usize,
) -> rusqlite::Result<Vec<[u8; 16]>> {
    conn.prepare(
        "SELECT seal_id FROM gateway_export_seals WHERE subject = ?1
         ORDER BY seal_id LIMIT ?2",
    )
    .and_then(|mut statement| {
        statement
            .query_map(
                params![
                    subject.inner().to_bytes(),
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |row| row.get::<_, [u8; 16]>(0),
            )
            .and_then(Iterator::collect)
    })
}

impl ExportSealPortV1 for SqliteStore {
    fn commit_export_seal(&mut self, draft: ExportSealDraftV1) -> Result<(), ExportSealErrorV1> {
        settle(durable_transaction(&self.conn, "", |conn| {
            admit(conn, &draft)
        }))
    }

    fn load_export_seal_of(
        &self,
        seal_id: [u8; 16],
        subject: EntityId,
    ) -> Result<Option<ExportSealStateV1>, ExportSealErrorV1> {
        self.conn
            .query_row(
                "SELECT content FROM gateway_export_seals WHERE seal_id = ?1 AND subject = ?2",
                params![seal_id, subject.inner().to_bytes()],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()
            .map(|found| found.map(state_of))
            .or(Err(ExportSealErrorV1::Unavailable))
    }

    fn export_seals_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<[u8; 16]>, ExportSealErrorV1> {
        read_subject_seals(&self.conn, subject, maximum.saturating_add(1))
            .or(Err(ExportSealErrorV1::Unavailable))
    }

    fn erase_subject_content(
        &mut self,
        revisions: Vec<GatewayRevisionErasurePermitV1>,
        seals: Vec<ExportSealErasurePermitV1>,
    ) -> Result<ErasedSubjectContentV1, ExportSealErrorV1> {
        gateway_revision_erasure_keys_v1(&revisions)
            .map_err(ExportSealErrorV1::from)
            .and_then(|keys| export_seal_erasure_ids_v1(&seals).map(|ids| (keys, ids)))
            .and_then(|(keys, ids)| {
                self.erasing_securely(|store| {
                    settle(durable_transaction(
                        &store.conn,
                        "PRAGMA secure_delete=ON",
                        |conn| erase_in_transaction(conn, &keys, &ids),
                    ))
                })
            })
    }
}
