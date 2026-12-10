#![cfg(any(test, feature = "test-support"))]
//! The `Pending` row a restamp returned.

use super::{
    load_row, ConsentRevocationOperationIdV1, ConsentRevocationRequestV1, Refusal, SqliteStore,
    STATE_PENDING,
};

impl SqliteStore {
    /// The session and requested fence of the `Pending` row `operation_id`.
    ///
    /// # Errors
    /// Returns `UnknownOperation` when no `Pending` row carries the identity,
    /// `Corrupt` for a row that does not decode and `Indeterminate` when the
    /// read fails.
    pub fn pending_consent_revocation(
        &self,
        operation_id: ConsentRevocationOperationIdV1,
    ) -> Result<(ConsentRevocationRequestV1, u64), Refusal> {
        load_row(&self.conn, operation_id)
            .and_then(|row| {
                row.filter(|row| row.state == STATE_PENDING)
                    .ok_or(Refusal::UnknownOperation)
            })
            .map(|row| (row.request, row.requested_fence))
    }
}
