//! `SQLite` adapter of the consent grant append: one immediate transaction.

use std::slice;

use pos_core::{
    ConsentGrantAppendPortV1, ConsentGrantAppendV1, ConsentGrantBuildV1, ConsentGrantSignV1,
    CoreError, Event,
};

use super::resident_keys::SqliteResidentRecords;
use super::{finish_immediate_transaction, immediate_begin_sql, SqliteStore};
use crate::consent_grant_append::{signed_grant, ConsentAppendScreenV1};

impl ConsentGrantAppendPortV1 for SqliteStore {
    fn append_consent_grant(
        &mut self,
        grant: &ConsentGrantAppendV1<'_>,
        build: &mut ConsentGrantBuildV1<'_>,
        sign: &mut ConsentGrantSignV1<'_>,
    ) -> Result<Event, CoreError> {
        self.conn
            .execute_batch(immediate_begin_sql())
            .map_err(Self::into_storage_error)?;
        let records = SqliteResidentRecords(&self.conn);
        let appended = signed_grant(self, &records, self.hasher.as_ref(), grant, build, sign)
            .and_then(|event| {
                self.append_committed_screened::<ConsentAppendScreenV1>(
                    grant.timeline,
                    slice::from_ref(&event),
                )
                .map(|()| event)
            });
        finish_immediate_transaction(&self.conn, appended)
    }
}
