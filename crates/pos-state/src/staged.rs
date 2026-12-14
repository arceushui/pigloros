use pos_core::{
    staged_install::ProjectionSourceV1, ConsentRevokedV1, EntityId, Event, State,
    EVENT_TYPE_CONSENT_REVOKED_V1,
};

use crate::{ProjectionCandidateErrorV1, RecordedConsumerV1, StagedSlotV1};

pub struct StagedProjectionV1 {
    pub(super) consumers: Vec<RecordedConsumerV1>,
    pub(super) source: ProjectionSourceV1,
    pub(super) slots: Vec<StagedSlotV1>,
    pub(super) revocations: Vec<EntityId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallErrorV1 {
    SourceMismatch,
    SlotMismatch,
}

impl StagedProjectionV1 {
    #[must_use]
    pub fn consumers(&self) -> &[RecordedConsumerV1] {
        &self.consumers
    }

    #[must_use]
    pub const fn source(&self) -> ProjectionSourceV1 {
        self.source
    }

    #[must_use]
    pub fn revoked_subjects(&self) -> &[EntityId] {
        &self.revocations
    }

    /// # Errors
    /// Returns [`ProjectionCandidateErrorV1::ConsumerSetMismatch`] when the
    /// two results were folded for different consumer sets.
    pub fn diverged_entities(
        &self,
        other: &Self,
    ) -> Result<Vec<EntityId>, ProjectionCandidateErrorV1> {
        let pairs = self
            .slots
            .iter()
            .map(|mine| {
                other
                    .slots
                    .iter()
                    .find(|theirs| theirs.plugin_id == mine.plugin_id)
                    .map(|theirs| (&mine.registry, &theirs.registry))
            })
            .collect::<Option<Vec<_>>>()
            .filter(|pairs| pairs.len() == other.slots.len())
            .ok_or(ProjectionCandidateErrorV1::ConsumerSetMismatch)?;
        let empty = State::new();
        let mut diverged: Vec<EntityId> = pairs
            .into_iter()
            .flat_map(|(mine, theirs)| {
                let empty = &empty;
                mine.entity_ids()
                    .chain(theirs.entity_ids())
                    .filter(move |entity| {
                        mine.get(entity).unwrap_or(empty) != theirs.get(entity).unwrap_or(empty)
                    })
            })
            .collect();
        diverged.sort_unstable_by_key(|entity| entity.inner().to_bytes());
        diverged.dedup();
        Ok(diverged)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RevokedSubjectsV1 {
    subjects: Vec<EntityId>,
}

impl RevokedSubjectsV1 {
    #[must_use]
    pub fn from_verified_events(events: &[Event]) -> Self {
        let subjects = events
            .iter()
            .filter(|event| event.event_type.as_str() == EVENT_TYPE_CONSENT_REVOKED_V1)
            .filter_map(|event| ConsentRevokedV1::decode(&event.payload).ok())
            .map(|revocation| revocation.subject_id)
            .collect();
        Self { subjects }
    }

    #[must_use]
    pub fn subjects(&self) -> &[EntityId] {
        &self.subjects
    }
}
