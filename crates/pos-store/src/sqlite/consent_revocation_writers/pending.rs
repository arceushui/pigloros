#![cfg(any(test, feature = "test-support"))]
//! The `Pending` row a restamp returned, read in the restamp's own transaction.

use super::{
    load_row, restamp_pending, run_transaction, with_begin_retry, ConsentLeaseGenerationV1,
    ConsentRevocationOperationIdV1, Refusal, SqliteStore, STATE_PENDING,
};
use crate::sqlite::consent_revocation_coordinator::PendingConsentRevocationV1;
use rusqlite::Connection;
use std::time::Duration;

fn pending_of(
    conn: &Connection,
    operation_id: ConsentRevocationOperationIdV1,
) -> Result<PendingConsentRevocationV1, Refusal> {
    load_row(conn, operation_id)
        .and_then(|row| {
            row.filter(|row| row.state == STATE_PENDING)
                .ok_or(Refusal::UnknownOperation)
        })
        .map(|row| PendingConsentRevocationV1 {
            operation_id,
            request: row.request,
            requested_fence: row.requested_fence,
        })
}

fn restamp_pending_row(
    conn: &Connection,
    generation: ConsentLeaseGenerationV1,
) -> Result<Option<PendingConsentRevocationV1>, Refusal> {
    restamp_pending(conn, generation).and_then(|operation| {
        operation
            .map(|operation_id| pending_of(conn, operation_id))
            .transpose()
    })
}

impl SqliteStore {
    /// I5 steps 4 and 5 with the re-stamped `Pending` row it names, in one transaction.
    ///
    /// The lease generation fence, the row check and the read of the row share
    /// the transaction, and a transaction that never began is retried on the
    /// I4 schedule with `sleep`.
    ///
    /// # Errors
    /// Returns what [`SqliteStore::restamp_pending_consent_revocation`] returns.
    pub fn restamp_pending_consent_revocation_row(
        &self,
        generation: ConsentLeaseGenerationV1,
        sleep: &mut dyn FnMut(Duration),
    ) -> Result<Option<PendingConsentRevocationV1>, Refusal> {
        with_begin_retry(sleep, || {
            run_transaction(&self.conn, |conn| restamp_pending_row(conn, generation))
        })
    }
}
