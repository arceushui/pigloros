//! The worker side of the verified consent history read.

use super::{
    host_error_to_core, send_store_result, ExecutorState, ExecutorStore, StoreExecutorError,
    WorkerCommandV1,
};
use crate::consent_read::{verified_history, ConsentHistoryItem};
use pos_core::{
    store::{EventReadBounds, SeqRange},
    CoreError, Seq, TimelineId,
};
use pos_runtime::{ErasureExecutionHostV1, ErasureReadSenderV1};
use tokio::sync::oneshot;

#[cfg(test)]
use pos_core::store::EventStore;
#[cfg(test)]
use pos_store::verify_signed_timeline_range_v1;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// What the consent catch-up read of one Timeline found.
pub(crate) enum ConsentCatchUp {
    /// The verified history.
    History(Vec<ConsentHistoryItem>),
    /// The Timeline is frozen by a verified fence row, so it is not read and no
    /// consent state is restored from it.
    Frozen,
}

impl ConsentCatchUp {
    /// The history, or `None` for a frozen Timeline.
    pub(crate) fn history(&self) -> Option<&[ConsentHistoryItem]> {
        match self {
            Self::History(items) => Some(items),
            Self::Frozen => None,
        }
    }

    /// The history, or the frozen refusal for a caller that cannot skip.
    pub(crate) fn into_history(self) -> Result<Vec<ConsentHistoryItem>, CoreError> {
        match self {
            Self::History(items) => Ok(items),
            Self::Frozen => Err(CoreError::ErasureAccessFrozen),
        }
    }
}

pub(super) struct ConsentHistoryCommand {
    pub(super) timeline: TimelineId,
    pub(super) bounds: EventReadBounds,
    pub(super) reply: oneshot::Sender<Result<ConsentCatchUp, StoreExecutorError>>,
}

impl WorkerCommandV1 for ConsentHistoryCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            timeline,
            bounds,
            reply,
        } = *self;
        let history = match &mut state.store {
            ExecutorStore::Host(host, _) => host_catch_up(host, timeline, bounds),
            #[cfg(test)]
            ExecutorStore::Generic(store) => {
                store_history(store.as_mut(), timeline, bounds).map(ConsentCatchUp::History)
            }
            #[cfg(test)]
            ExecutorStore::Gateway(store) => {
                store_history(store.event_store(), timeline, bounds).map(ConsentCatchUp::History)
            }
        };
        send_store_result(reply, history);
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

const HISTORY_RANGE: SeqRange = SeqRange::from_seq(Seq::from_u64(1));

pub(super) fn host_history(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<Vec<ConsentHistoryItem>, CoreError> {
    host_catch_up(host, timeline, bounds).and_then(ConsentCatchUp::into_history)
}

/// The history of `timeline`, or `Frozen` when a verified fence row freezes it.
///
/// A frozen refusal without such a row stays a refusal.
fn host_catch_up(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<ConsentCatchUp, CoreError> {
    host.read_sender()
        .map_err(host_error_to_core)
        .and_then(
            |mut sender| match sender_history(&mut sender, timeline, bounds) {
                Err(CoreError::ErasureAccessFrozen) => frozen_catch_up(&mut sender, timeline),
                history => history.map(ConsentCatchUp::History),
            },
        )
}

fn frozen_catch_up(
    sender: &mut ErasureReadSenderV1<'_>,
    timeline: TimelineId,
) -> Result<ConsentCatchUp, CoreError> {
    sender
        .timeline_has_fence_rows(timeline)
        .map_err(host_error_to_core)
        .and_then(|frozen| {
            if frozen {
                Ok(ConsentCatchUp::Frozen)
            } else {
                Err(CoreError::ErasureAccessFrozen)
            }
        })
}

fn sender_history(
    sender: &mut ErasureReadSenderV1<'_>,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<Vec<ConsentHistoryItem>, CoreError> {
    sender
        .read_bounded(timeline, HISTORY_RANGE, bounds)
        .map_err(host_error_to_core)
        .and_then(|events| {
            let registry = sender.key_registry().map_err(host_error_to_core);
            registry.map(|registry| (events, registry))
        })
        .and_then(|(events, registry)| {
            verified_history(events, registry.as_ref(), |range, events, anchors| {
                sender
                    .verify_signed_timeline_range(timeline, range, events, anchors, None)
                    .map_err(host_error_to_core)
            })
        })
}

#[cfg(test)]
fn store_history(
    store: &dyn EventStore,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<Vec<ConsentHistoryItem>, CoreError> {
    store
        .read_bounded(timeline, HISTORY_RANGE, bounds)
        .and_then(|events| store.load_key_registry().map(|registry| (events, registry)))
        .and_then(|(events, registry)| {
            verified_history(events, registry.as_ref(), |range, events, anchors| {
                verify_signed_timeline_range_v1(store, timeline, range, events, anchors, None)
            })
        })
}
