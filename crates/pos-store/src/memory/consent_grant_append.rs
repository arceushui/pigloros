//! `MemoryStore` adapter of the consent grant append.

use std::slice;

use pos_core::{
    ConsentGrantAppendPortV1, ConsentGrantAppendV1, ConsentGrantBuildV1, ConsentGrantSignV1,
    CoreError, Event,
};

use super::MemoryStore;
use crate::consent_grant_append::{signed_grant, ConsentAppendScreenV1};

impl ConsentGrantAppendPortV1 for MemoryStore {
    fn append_consent_grant(
        &mut self,
        grant: &ConsentGrantAppendV1<'_>,
        build: &mut ConsentGrantBuildV1<'_>,
        sign: &mut ConsentGrantSignV1<'_>,
    ) -> Result<Event, CoreError> {
        let hasher = self.hasher.as_ref();
        let event = signed_grant(self, &self.resident_records, hasher, grant, build, sign)?;
        self.append_committed_screened::<ConsentAppendScreenV1>(
            grant.timeline,
            slice::from_ref(&event),
        )
        .map(|()| event)
    }
}
