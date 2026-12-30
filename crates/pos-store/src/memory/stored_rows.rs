//! The stored form of a Timeline's Events in a Memory store.

use pos_core::{CoreError, TimelineId};

use super::MemoryStore;
use crate::stored_rows::{cursor_error, StoredRowsFillV1, StoredRowsPageV1};

impl MemoryStore {
    /// Read the stored form of one page of the Events of `timeline`, from where
    /// `after` says, of at most `max_rows` rows or `max_bytes` bytes and at
    /// least one row. A Memory store keeps no database, so its Events are the
    /// only rows that are read.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] for a cursor that no page named.
    pub fn stored_rows_page(
        &self,
        timeline: TimelineId,
        after: Option<&[u8]>,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<StoredRowsPageV1, CoreError> {
        after
            .map_or(Ok([0; 8]), <[u8; 8]>::try_from)
            .map_err(|_| cursor_error())
            .map(|from| {
                let from = usize::try_from(u64::from_be_bytes(from)).unwrap_or(usize::MAX);
                let events = self
                    .timelines
                    .get(&timeline)
                    .map_or(&[][..], |state| state.events.as_slice());
                let mut fill = StoredRowsFillV1::new(max_rows, max_bytes);
                let next = events
                    .iter()
                    .enumerate()
                    .skip(from)
                    .find_map(|(at, event)| {
                        if fill.takes(event.payload.len()) {
                            fill.note_event(event.payload.as_slice());
                            None
                        } else {
                            Some(u64::try_from(at).unwrap_or(u64::MAX).to_be_bytes().to_vec())
                        }
                    });
                fill.finish(next)
            })
    }
}
