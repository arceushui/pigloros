//! The exact-Timeline read of the B6 erasure fence rows for the Gateway's
//! consent catch-up.
//!
//! A Timeline is frozen when a well-formed row exists for it. The table is
//! created only in test-support builds, so any other build cannot read it and
//! the read fails closed.

use pos_core::{error::CoreError, ids::TimelineId};
use rusqlite::params;

use super::SqliteStore;

const FROZEN_ROWS_SQL: &str = "SELECT count(*), COALESCE(SUM(
        typeof(erasure_request_id) = 'blob'
        AND length(erasure_request_id) = 32
        AND typeof(lifecycle_code) = 'integer'
        AND lifecycle_code IN (2, 3, 4, 5, 6)), 0)
    FROM erasure_fence_rows WHERE timeline_id = ?1";

impl SqliteStore {
    /// Whether the exact `timeline` has a B6 fence row, that is, is frozen.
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
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
