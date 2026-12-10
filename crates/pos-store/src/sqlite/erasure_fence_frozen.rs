#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The exact-Timeline read of the B6 erasure fence rows for the Gateway's
//! consent catch-up.
//!
//! A Timeline is frozen when a well-formed row exists for it. The table is
//! created only in Linux test-support builds, so the read is compiled only
//! there.

use pos_core::{error::CoreError, ids::TimelineId};
use rusqlite::params;

use super::SqliteStore;
use crate::sqlite::erasure_fence_rows::row_parses_sql;

const FROZEN_ROWS_SQL: &str = concat!(
    "SELECT count(*), COALESCE(SUM(",
    row_parses_sql!(),
    "), 0) FROM erasure_fence_rows WHERE timeline_id = ?1"
);

#[cfg(any(test, feature = "test-support"))]
const INSERT_ROW_SQL: &str = "INSERT INTO erasure_fence_rows \
    (timeline_id, erasure_request_id, lifecycle_code) VALUES (?1, ?2, ?3)";

impl SqliteStore {
    /// Whether the exact `timeline` has a B6 fence row, that is, is frozen.
    ///
    /// The lookup matches the canonical upper-case Timeline id text, so a
    /// stored id of any other form is never found and reads as not frozen.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the rows cannot be read or a row
    /// of the Timeline does not parse.
    pub fn timeline_has_erasure_fence_rows(&self, timeline: TimelineId) -> Result<bool, CoreError> {
        self.conn
            .query_row(FROZEN_ROWS_SQL, params![timeline.to_string()], |row| {
                row.get::<_, i64>(0)
                    .and_then(|rows| row.get::<_, i64>(1).map(|well_formed| (rows, well_formed)))
            })
            .map_err(|_| CoreError::Storage("erasure fence rows are unreadable".to_owned()))
            .and_then(|(rows, well_formed)| {
                if rows == well_formed {
                    Ok(rows > 0)
                } else {
                    Err(CoreError::Storage(
                        "erasure fence row is malformed".to_owned(),
                    ))
                }
            })
    }

    /// Plant one valid fence row of the exact `timeline` on this store's own
    /// connection, so the store's inventory data version stays unchanged.
    /// The table's check constraints apply.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the row cannot be written.
    #[cfg(any(test, feature = "test-support"))]
    pub fn plant_erasure_fence_row_for_test(
        &self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), CoreError> {
        self.conn
            .execute(
                INSERT_ROW_SQL,
                params![timeline.to_string(), [7_u8; 32].as_slice(), lifecycle_code],
            )
            .map(drop)
            .map_err(Self::into_storage_error)
    }

    /// Plant one malformed fence row of the exact `timeline`: the check
    /// constraints are relaxed for the insert and always restored.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the row cannot be written.
    #[cfg(any(test, feature = "test-support"))]
    pub fn plant_malformed_erasure_fence_row_for_test(
        &self,
        timeline: TimelineId,
        lifecycle_code: i64,
    ) -> Result<(), CoreError> {
        let relaxed = self
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = ON;");
        let planted = relaxed.and_then(|()| {
            self.conn
                .execute(
                    INSERT_ROW_SQL,
                    params![timeline.to_string(), [7_u8; 32].as_slice(), lifecycle_code],
                )
                .map(drop)
        });
        let reset = self
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = OFF;");
        planted.and(reset).map_err(Self::into_storage_error)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
