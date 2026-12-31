//! The read of the measured values from the Forks of an Ensemble's completed
//! members, in bounded chunks.
//!
//! A member's value is the last world observation of the measured entity on
//! the member's Timeline through the last Event of its horizon Tick, which is
//! the head of its Fork.

use std::{collections::BTreeSet, time::Instant};

use pos_core::{
    store::{EventReadBounds, SeqRange},
    ConsentAuthorityErrorV1, CoreError, EntityId, Event, ForkGenerationV1, Seq, TimelineId,
};
use pos_plugin_world::{WorldObservationV1, WorldReducer};
use pos_runtime::counterfactual::coordinator::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1;
use pos_state::{ProjectionFoldV1, ProjectionPageLimitV1};

use super::{
    claim_run::WriteRefusalV1,
    held_member::on_fork,
    measure::{measure_micro_v1, observed_value},
    member_fork::host_poisoned,
    records::{MeasureRequestV1, MeasureValueV1, MemberResultV1, UnavailableV1},
};
use crate::{
    executor::StoreExecutorError,
    projection::{fold_chunks, ProjectionBudgetsV1, MAX_EVENT_BYTES},
    Gateway, GatewayError, MAX_EVENT_PAYLOAD_BYTES, MAX_EVENT_TYPE_BYTES, MAX_FORK_DEPTH,
};

/// The most Events one chunk holds.
const CHUNK_EVENTS: u64 = 51;
/// The most time one chunk takes.
const CHUNK_MICROS: u64 = 4_000_000;
/// The most repeats of one chunk in one pass.
const CHUNK_REPEATS: u32 = 3;

/// Why a member's values were not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadStopV1 {
    /// A failure that may pass outlasted its repeats.
    Unread,
    /// The mode binding moved.
    Stale,
    /// Nothing can be read or written until the process restarts.
    Held,
    /// A Timeline the read needs is erased.
    Erased,
    /// The store did not answer what it recorded.
    Inconsistent,
}

/// What a failed store call asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultV1 {
    Repeat,
    /// A host that is poisoned holds; any other repeats.
    Probe,
    Stop(ReadStopV1),
}

const fn fault_of(error: &StoreExecutorError) -> FaultV1 {
    match error {
        StoreExecutorError::Closed | StoreExecutorError::Unhealthy => {
            FaultV1::Stop(ReadStopV1::Held)
        }
        StoreExecutorError::Store(error) => core_fault(error),
        StoreExecutorError::Saturated
        | StoreExecutorError::DeadlineExceeded
        | StoreExecutorError::StaleGeneration => FaultV1::Repeat,
    }
}

const fn core_fault(error: &CoreError) -> FaultV1 {
    match error {
        CoreError::ErasureAccessFrozen => FaultV1::Stop(ReadStopV1::Erased),
        CoreError::ModeBindingStale => FaultV1::Stop(ReadStopV1::Stale),
        CoreError::ErasureContainmentUnavailable => FaultV1::Probe,
        CoreError::ConsentAuthority(
            ConsentAuthorityErrorV1::LeaseFenced | ConsentAuthorityErrorV1::Quarantined,
        ) => FaultV1::Stop(ReadStopV1::Held),
        _ => FaultV1::Repeat,
    }
}

/// What a store command on a Fork answered.
type ForkRanV1<R, E> = Result<Option<Result<Result<R, E>, WriteRefusalV1>>, StoreExecutorError>;

/// The receipt a store command read, or what its failure asks for.
fn receipt_of<R, E>(ran: ForkRanV1<R, E>) -> Result<R, FaultV1> {
    match ran {
        Ok(Some(Ok(Ok(receipt)))) => Ok(receipt),
        Ok(Some(Err(WriteRefusalV1::Erased))) => Err(FaultV1::Stop(ReadStopV1::Erased)),
        Ok(Some(Err(WriteRefusalV1::Stale))) => Err(FaultV1::Stop(ReadStopV1::Stale)),
        Err(error) => Err(fault_of(&error)),
        Ok(_) => Err(FaultV1::Repeat),
    }
}

/// Where a member's horizon Tick is on its Fork.
#[derive(Clone, Copy, Debug)]
struct ForkTicksV1 {
    /// The Fork's last Event.
    head: Seq,
    /// The parent cut.
    cut: u64,
    /// The last Event of the first recomputed Tick.
    first_tick_head: u64,
    /// Whether the first recomputed Tick is the horizon Tick.
    single: bool,
}

impl ForkTicksV1 {
    /// The ticks of a Fork from its first recomputed Tick and that Tick's
    /// last Event.
    fn of(
        head: Seq,
        cut: u64,
        (first_tick, first_tick_head): (u64, Seq),
        committed_through_tick: Option<u64>,
    ) -> Self {
        Self {
            head,
            cut,
            first_tick_head: first_tick_head.as_u64(),
            single: committed_through_tick == Some(first_tick),
        }
    }
}

/// The last Event of the chunk from `from`, at most the head.
fn chunk_end(from: u64, head: u64) -> u64 {
    head.min(from + (CHUNK_EVENTS - 1))
}

/// The fold of one member's chunks.
struct MemberFoldV1<'a> {
    measures: &'a [MeasureRequestV1],
    entities: BTreeSet<EntityId>,
    ticks: ForkTicksV1,
    fold: ProjectionFoldV1,
    checkpoints: Vec<u64>,
    last_seq: u64,
}

impl<'a> MemberFoldV1<'a> {
    fn new(measures: &'a [MeasureRequestV1], ticks: ForkTicksV1) -> Self {
        Self {
            measures,
            entities: measures
                .iter()
                .map(|measure| EntityId::from_ulid(measure.entity_id))
                .collect(),
            ticks,
            fold: ProjectionFoldV1::for_projection_cut_v1(Box::new(WorldReducer), ticks.head),
            checkpoints: Vec::new(),
            last_seq: 0,
        }
    }

    /// Fold one chunk, keeping the measured entities' Events.
    fn chunk(&mut self, events: Vec<Event>) -> Result<(), ReadStopV1> {
        let mut measured = Vec::new();
        for event in events {
            let seq = event.seq.as_u64();
            if seq <= self.last_seq {
                return Err(ReadStopV1::Inconsistent);
            }
            self.last_seq = seq;
            if event.event_type.as_str() == COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1 {
                self.checkpoints.push(seq);
            }
            if self.entities.contains(&event.entity) {
                measured.push(event);
            }
        }
        self.fold
            .fold_projection_chunk_v1(&measured)
            .map_err(|_| ReadStopV1::Inconsistent)
    }

    /// The last Event before the horizon Tick's first. Each Tick after the
    /// first ends on its checkpoint.
    fn before_horizon(&self) -> u64 {
        if self.ticks.single {
            return self.ticks.cut;
        }
        self.checkpoints
            .len()
            .checked_sub(2)
            .and_then(|index| self.checkpoints.get(index).copied())
            .unwrap_or_default()
            // With fewer than two later checkpoints, the first Tick's end.
            .max(self.ticks.first_tick_head)
    }

    fn values(&self) -> Vec<MeasureValueV1> {
        let entries = ProjectionPageLimitV1::from_entry_count_v1(self.entities.len())
            .map_or_else(Vec::new, |limit| {
                self.fold.projection_page_v1(None, limit).entries
            });
        let before = self.before_horizon();
        self.measures
            .iter()
            .map(|measure| {
                let entity = EntityId::from_ulid(measure.entity_id);
                entries
                    .iter()
                    .find(|entry| entry.entity_id == entity)
                    .and_then(|entry| {
                        let last = &entry.last_projected;
                        WorldObservationV1::decode(&last.payload)
                            .ok()
                            .and_then(|seen| observed_value(&seen, &measure.field))
                            .map(|value| measured_value(value, last.seq.as_u64(), before))
                    })
                    .unwrap_or(MeasureValueV1::Unavailable(UnavailableV1::EntityAbsent))
            })
            .collect()
    }
}

/// The stored form of an observed value.
fn measured_value(value: f32, observed_seq: u64, before_horizon: u64) -> MeasureValueV1 {
    measure_micro_v1(value).map_or(
        MeasureValueV1::Unavailable(UnavailableV1::OutOfRange),
        |value_micro| MeasureValueV1::Observed {
            value_micro,
            observed_seq,
            observed_in_horizon_tick: observed_seq > before_horizon,
        },
    )
}

impl Gateway {
    /// The index of the first measure whose entity has no world observation
    /// on the parent Timeline through the cut, read in chunks under
    /// `budgets`.
    ///
    /// # Errors
    /// The failure of the read.
    pub(crate) async fn unobserved_measure(
        &self,
        measures: &[MeasureRequestV1],
        timeline: TimelineId,
        cut: Seq,
        budgets: ProjectionBudgetsV1,
    ) -> Result<Option<usize>, GatewayError> {
        if measures.is_empty() {
            return Ok(None);
        }
        let entities: BTreeSet<_> = measures
            .iter()
            .map(|measure| EntityId::from_ulid(measure.entity_id))
            .collect();
        let fold = fold_chunks(cut, budgets, Instant::now(), |range, bounds| {
            let chunk = self.projection_chunk(timeline, range, bounds, budgets.time);
            let entities = &entities;
            async move {
                chunk.await.map(|mut events| {
                    events.retain(|event| entities.contains(&event.entity));
                    events
                })
            }
        })
        .await?;
        let observed = ProjectionPageLimitV1::from_entry_count_v1(entities.len())
            .map_or_else(Vec::new, |limit| {
                fold.projection_page_v1(None, limit).entries
            });
        Ok(measures.iter().position(|measure| {
            let entity = EntityId::from_ulid(measure.entity_id);
            !observed.iter().any(|entry| {
                entry.entity_id == entity
                    && WorldObservationV1::decode(&entry.last_projected.payload).is_ok()
            })
        }))
    }

    /// Whether a failed call is repeated; the stop it ends in otherwise.
    async fn repeats_read(&self, fault: FaultV1, repeats: &mut u32) -> Result<(), ReadStopV1> {
        match fault {
            FaultV1::Stop(stop) => return Err(stop),
            FaultV1::Probe => {
                let poisoned = self.store.run_on_host(host_poisoned).await;
                if poisoned.ok().flatten() != Some(false) {
                    return Err(ReadStopV1::Held);
                }
            }
            FaultV1::Repeat => {}
        }
        *repeats += 1;
        if *repeats > CHUNK_REPEATS {
            return Err(ReadStopV1::Unread);
        }
        Ok(())
    }

    /// One chunk of a member's Timeline, repeated while it may still pass.
    async fn measure_chunk(
        &self,
        timeline: TimelineId,
        range: SeqRange,
    ) -> Result<Vec<Event>, ReadStopV1> {
        let events = usize::try_from(CHUNK_EVENTS).unwrap_or(usize::MAX);
        let bounds = EventReadBounds::new_with_total_bytes_and_elapsed(
            MAX_EVENT_PAYLOAD_BYTES,
            MAX_EVENT_TYPE_BYTES,
            MAX_FORK_DEPTH,
            events,
            events.saturating_mul(MAX_EVENT_BYTES),
            CHUNK_MICROS,
        );
        let mut repeats = 0;
        loop {
            let read = self.store.read_page(timeline, range, bounds, None).await;
            match read {
                Ok(page) => return Ok(page.events),
                Err(error) => self.repeats_read(fault_of(&error), &mut repeats).await?,
            }
        }
    }

    /// The Fork's head and the bounds of its first and horizon Ticks.
    async fn fork_ticks(
        &self,
        child: TimelineId,
        result: &MemberResultV1,
        cut: u64,
    ) -> Result<ForkTicksV1, ReadStopV1> {
        let mut repeats = 0;
        let head = loop {
            match self.store.projection_head(child, true).await {
                Ok(head) => break head,
                Err(error) => self.repeats_read(fault_of(&error), &mut repeats).await?,
            }
        };
        let generation = result.fork_generation.unwrap_or_default();
        let at = ForkGenerationV1 {
            fork: child,
            generation,
        };
        let mut repeats = 0;
        let receipt = loop {
            let ran = self
                .store
                .run_on_host(move |host| {
                    on_fork(host, child, |ports| ports.committed_generation_receipt(at))
                })
                .await;
            match receipt_of(ran) {
                Ok(receipt) => break receipt,
                Err(fault) => self.repeats_read(fault, &mut repeats).await?,
            }
        };
        head.zip(receipt)
            .map(|((head, _), receipt)| {
                let first = (receipt.first_tick(), receipt.first_tick_head());
                ForkTicksV1::of(head, cut, first, result.committed_through_tick)
            })
            .ok_or(ReadStopV1::Inconsistent)
    }

    /// The measured values of one completed member, in measure order; `cut`
    /// is the parent cut its Fork starts from.
    ///
    /// # Errors
    /// Why the Fork was not read.
    pub(crate) async fn member_values(
        &self,
        result: &MemberResultV1,
        measures: &[MeasureRequestV1],
        cut: u64,
    ) -> Result<Vec<MeasureValueV1>, ReadStopV1> {
        let child = result
            .timeline_id
            .map(TimelineId::from_ulid)
            .ok_or(ReadStopV1::Inconsistent)?;
        let ticks = self.fork_ticks(child, result, cut).await?;
        let mut fold = MemberFoldV1::new(measures, ticks);
        let head = ticks.head.as_u64();
        let mut from = 1;
        while from <= head {
            let to = chunk_end(from, head);
            let range = SeqRange {
                from: Seq::from_u64(from),
                to: Some(Seq::from_u64(to)),
            };
            fold.chunk(self.measure_chunk(child, range).await?)?;
            from = to + 1;
        }
        Ok(fold.values())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
