use std::{collections::HashMap, convert::Infallible, time::Duration};

use pos_core::{
    staged_install::ProjectionSourceV1, EntityId, Event, Hash, PluginId, Reducer, State,
    StateRegistry,
};

use crate::{staged::StagedProjectionV1, ProjectionObservationPolicyV1, StagedSlotV1};

pub const MAX_STAGED_OUTPUT_BYTES_V1: u64 = 64 * 1024 * 1024;
pub const MAX_STAGED_ENTITIES_PER_CONSUMER_V1: usize = 65_536;
pub const MAX_STAGED_CONSUMERS_V1: usize = 64;

const ENTITY_ID_BYTES: u64 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordedConsumerV1 {
    plugin_id: PluginId,
    reducer_identity: Hash,
}

impl RecordedConsumerV1 {
    #[must_use]
    pub const fn new(plugin_id: PluginId, reducer_identity: Hash) -> Self {
        Self {
            plugin_id,
            reducer_identity,
        }
    }

    #[must_use]
    pub const fn plugin_id(&self) -> PluginId {
        self.plugin_id
    }

    #[must_use]
    pub const fn reducer_identity(&self) -> Hash {
        self.reducer_identity
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionCandidateErrorV1 {
    NotAdmitted,
    ConsumerSetMismatch,
    PluginMismatch,
    SourceMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialStateV1 {
    Empty,
}

pub trait ProtectedProjectionProviderV1 {
    /// # Errors
    /// Returns [`ProjectionCandidateErrorV1::NotAdmitted`] or
    /// [`ProjectionCandidateErrorV1::ConsumerSetMismatch`] before any reducer
    /// is built.
    fn candidate_builds(
        &self,
        recorded_consumers: &[RecordedConsumerV1],
    ) -> Result<Vec<CandidateBuildV1<'_>>, ProjectionCandidateErrorV1>;

    /// # Errors
    /// Returns the errors of [`Self::candidate_builds`],
    /// [`ProjectionCandidateErrorV1::PluginMismatch`] when an admitted
    /// factory builds no reducer or another Plugin, or
    /// [`ProjectionCandidateErrorV1::SourceMismatch`] for an unbound source.
    fn open_candidate(
        &self,
        recorded_consumers: &[RecordedConsumerV1],
        initial_state: InitialStateV1,
        source: ProjectionSourceV1,
    ) -> Result<DetachedProjectionCandidateV1, ProjectionCandidateErrorV1> {
        let reducers = self
            .candidate_builds(recorded_consumers)?
            .into_iter()
            .map(CandidateBuildV1::build)
            .collect::<Result<Vec<_>, _>>()?;
        DetachedProjectionCandidateV1::from_reducers(reducers, initial_state, source)
    }
}

type CandidateBuilderV1<'p> =
    Box<dyn FnOnce() -> Result<CandidateReducerV1, ProjectionCandidateErrorV1> + 'p>;

pub struct CandidateBuildV1<'p> {
    bounds: CandidateBoundsV1,
    build: CandidateBuilderV1<'p>,
}

impl<'p> CandidateBuildV1<'p> {
    #[must_use]
    pub fn new(
        bounds: CandidateBoundsV1,
        build: impl FnOnce() -> Result<CandidateReducerV1, ProjectionCandidateErrorV1> + 'p,
    ) -> Self {
        Self {
            bounds,
            build: Box::new(build),
        }
    }

    #[must_use]
    pub const fn bounds(&self) -> CandidateBoundsV1 {
        self.bounds
    }

    /// # Errors
    /// Returns [`ProjectionCandidateErrorV1::PluginMismatch`] when the
    /// factory builds no reducer or a Plugin other than the recorded one.
    pub fn build(self) -> Result<CandidateReducerV1, ProjectionCandidateErrorV1> {
        let Self { bounds, build } = self;
        build().map(|reducer| CandidateReducerV1 { bounds, ..reducer })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateBoundsV1 {
    pub callback_bound: Duration,
    pub growth_per_payload_byte: u64,
    pub growth_constant_bytes: u64,
}

impl CandidateBoundsV1 {
    const fn growth(&self, event: &Event) -> u64 {
        self.growth_per_payload_byte
            .saturating_mul(event.payload.len() as u64)
            .saturating_add(self.growth_constant_bytes)
    }
}

pub struct CandidateReducerV1 {
    pub consumer: RecordedConsumerV1,
    pub name: &'static str,
    pub reducer: Box<dyn Reducer>,
    pub bounds: CandidateBoundsV1,
    pub observation_policy: Option<ProjectionObservationPolicyV1>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StagedLimitErrorV1 {
    StagedOutputExceeded,
    EntityLimitExceeded,
    GrowthBoundExceeded,
}

#[derive(Clone, Copy, Debug, Default)]
struct EntityAccountV1 {
    measured: u64,
    declared: u64,
}

#[derive(Debug, Default)]
pub struct StagedAccountingV1 {
    upper: u64,
    exact: u64,
    exact_passes: u32,
    current: bool,
    entities: HashMap<(usize, EntityId), EntityAccountV1>,
}

impl StagedAccountingV1 {
    #[must_use]
    pub const fn upper_bound(&self) -> u64 {
        self.upper
    }

    #[must_use]
    pub const fn last_exact(&self) -> u64 {
        self.exact
    }

    #[must_use]
    pub const fn exact_passes(&self) -> u32 {
        self.exact_passes
    }

    fn record(&mut self, key: (usize, EntityId), initial: Option<u64>, growth: u64) {
        self.current = false;
        let initial = initial.unwrap_or(0);
        let account = self.entities.entry(key).or_default();
        account.measured = account.measured.saturating_add(initial);
        account.declared = account.declared.saturating_add(growth);
        self.upper = self.upper.saturating_add(initial).saturating_add(growth);
    }

    fn forget(&mut self, slots: usize, subject: EntityId) {
        for ordinal in 0..slots {
            self.entities.remove(&(ordinal, subject));
        }
        self.current = false;
    }

    fn exact_pass<'r>(
        &mut self,
        registries: impl Iterator<Item = &'r StateRegistry>,
    ) -> Result<(), StagedLimitErrorV1> {
        self.exact_passes = self.exact_passes.saturating_add(1);
        let mut total: u64 = 0;
        for (ordinal, registry) in registries.enumerate() {
            for (entity, state) in registry.entries() {
                let size = staged_state_bytes(state);
                let account = self.entities.entry((ordinal, *entity)).or_default();
                if size > account.measured.saturating_add(account.declared) {
                    return Err(StagedLimitErrorV1::GrowthBoundExceeded);
                }
                *account = EntityAccountV1 {
                    measured: size,
                    declared: 0,
                };
                total = total.saturating_add(size);
            }
        }
        self.exact = total;
        self.upper = total;
        if total > MAX_STAGED_OUTPUT_BYTES_V1 {
            return Err(StagedLimitErrorV1::StagedOutputExceeded);
        }
        self.current = true;
        Ok(())
    }
}

fn staged_state_bytes(state: &State) -> u64 {
    state
        .fields
        .iter()
        .map(|(key, value)| (key.len() + value.to_string().len()) as u64)
        .fold(ENTITY_ID_BYTES, u64::saturating_add)
}

struct CandidateSlotV1 {
    consumer: RecordedConsumerV1,
    name: &'static str,
    bounds: CandidateBoundsV1,
    inner: crate::Slot,
}

pub struct CandidateTurnV1<'t> {
    ordinal: usize,
    event: &'t Event,
    slot: &'t mut CandidateSlotV1,
    accounting: &'t mut StagedAccountingV1,
    initial: Option<u64>,
}

impl CandidateTurnV1<'_> {
    #[must_use]
    pub const fn ordinal(&self) -> usize {
        self.ordinal
    }

    #[must_use]
    pub const fn bounds(&self) -> CandidateBoundsV1 {
        self.slot.bounds
    }

    pub fn apply(&mut self) {
        let initial = &mut self.initial;
        self.slot
            .inner
            .fold_observing_initial(self.event, &mut |state| {
                *initial = Some(staged_state_bytes(state));
            });
    }

    /// # Errors
    /// Returns [`StagedLimitErrorV1::EntityLimitExceeded`] when the consumer
    /// holds more than [`MAX_STAGED_ENTITIES_PER_CONSUMER_V1`] entities.
    pub fn account(&mut self) -> Result<(), StagedLimitErrorV1> {
        if self.slot.inner.registry.len() > MAX_STAGED_ENTITIES_PER_CONSUMER_V1 {
            return Err(StagedLimitErrorV1::EntityLimitExceeded);
        }
        let entity = self.event.entity;
        if self.slot.inner.registry.get(&entity).is_some() {
            let growth = self.slot.bounds.growth(self.event);
            self.accounting
                .record((self.ordinal, entity), self.initial.take(), growth);
        }
        Ok(())
    }
}

pub struct DetachedProjectionCandidateV1 {
    slots: Vec<CandidateSlotV1>,
    source: ProjectionSourceV1,
    accounting: StagedAccountingV1,
    revocations: Vec<EntityId>,
}

impl DetachedProjectionCandidateV1 {
    /// # Errors
    /// Returns [`ProjectionCandidateErrorV1::SourceMismatch`] for a source
    /// that is not bound to one Timeline, or
    /// [`ProjectionCandidateErrorV1::ConsumerSetMismatch`] when two entries
    /// name the same Plugin.
    pub fn from_reducers(
        reducers: Vec<CandidateReducerV1>,
        initial_state: InitialStateV1,
        source: ProjectionSourceV1,
    ) -> Result<Self, ProjectionCandidateErrorV1> {
        let InitialStateV1::Empty = initial_state;
        if source.timeline().is_none() {
            return Err(ProjectionCandidateErrorV1::SourceMismatch);
        }
        let slots: Vec<CandidateSlotV1> = reducers
            .into_iter()
            .map(|reducer| CandidateSlotV1 {
                consumer: reducer.consumer,
                name: reducer.name,
                bounds: reducer.bounds,
                inner: crate::Slot {
                    plugin_id: Some(reducer.consumer.plugin_id),
                    reducer: reducer.reducer,
                    registry: StateRegistry::new(),
                    observation_policy: reducer.observation_policy,
                },
            })
            .collect();
        let repeated = slots.iter().enumerate().any(|(index, slot)| {
            slots[..index]
                .iter()
                .any(|earlier| earlier.consumer.plugin_id == slot.consumer.plugin_id)
        });
        let candidate = Self {
            slots,
            source,
            accounting: StagedAccountingV1::default(),
            revocations: Vec::new(),
        };
        (!repeated)
            .then_some(candidate)
            .ok_or(ProjectionCandidateErrorV1::ConsumerSetMismatch)
    }

    #[must_use]
    pub fn consumers(&self) -> Vec<RecordedConsumerV1> {
        self.slots.iter().map(|slot| slot.consumer).collect()
    }

    #[must_use]
    pub const fn source(&self) -> ProjectionSourceV1 {
        self.source
    }

    #[must_use]
    pub const fn accounting(&self) -> &StagedAccountingV1 {
        &self.accounting
    }

    #[must_use]
    pub fn revocations(&self) -> &[EntityId] {
        &self.revocations
    }

    pub fn fold_events(&mut self, events: &[Event]) {
        for event in events {
            let Ok(()) = self.fold_event_with(event, |mut turn| {
                turn.apply();
                Ok::<(), Infallible>(())
            });
        }
    }

    /// # Errors
    /// Returns the first error of `offer`; the candidate must then be
    /// discarded.
    pub fn fold_event_with<E>(
        &mut self,
        event: &Event,
        mut offer: impl FnMut(CandidateTurnV1<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let accounting = &mut self.accounting;
        let revocation = crate::fold_bound_event(
            self.slots.iter_mut().enumerate(),
            event,
            |(ordinal, slot)| {
                offer(CandidateTurnV1 {
                    ordinal,
                    event,
                    slot,
                    accounting: &mut *accounting,
                    initial: None,
                })
            },
        )?;
        if let Some(revocation) = revocation {
            for slot in &mut self.slots {
                slot.inner.registry.remove(&revocation.subject_id);
            }
            self.accounting
                .forget(self.slots.len(), revocation.subject_id);
            self.revocations.push(revocation.subject_id);
        }
        Ok(())
    }

    #[must_use]
    pub const fn exact_pass_due(&self) -> bool {
        self.accounting.upper > MAX_STAGED_OUTPUT_BYTES_V1
    }

    /// # Errors
    /// Returns [`StagedLimitErrorV1::GrowthBoundExceeded`] for an entity that
    /// grew by more than its declared bounds since the previous pass, or
    /// [`StagedLimitErrorV1::StagedOutputExceeded`] when the exact staged size
    /// exceeds [`MAX_STAGED_OUTPUT_BYTES_V1`].
    pub fn exact_pass(&mut self) -> Result<(), StagedLimitErrorV1> {
        self.accounting
            .exact_pass(self.slots.iter().map(|slot| &slot.inner.registry))
    }

    pub fn take_staged(&mut self) -> Option<StagedProjectionV1> {
        if !self.accounting.current {
            return None;
        }
        self.accounting.current = false;
        let consumers = self.consumers();
        let slots = self
            .slots
            .iter_mut()
            .map(|slot| StagedSlotV1 {
                plugin_id: slot.consumer.plugin_id,
                name: slot.name,
                observation_policy: slot.inner.observation_policy.take(),
                registry: std::mem::take(&mut slot.inner.registry),
            })
            .collect();
        Some(StagedProjectionV1 {
            consumers,
            source: self.source,
            slots,
            revocations: std::mem::take(&mut self.revocations),
        })
    }

    #[must_use]
    pub fn state_for(&self, plugin_id: PluginId, entity: &EntityId) -> Option<&State> {
        self.slots
            .iter()
            .find(|slot| slot.consumer.plugin_id == plugin_id)
            .and_then(|slot| slot.inner.registry.get(entity))
    }
}
