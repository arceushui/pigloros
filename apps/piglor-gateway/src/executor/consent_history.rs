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

/// What the consent catch-up read of one Timeline found: the verified history,
/// or `None` when a verified fence row freezes the Timeline, so it is not read
/// and no consent state is restored from it.
pub(crate) type ConsentCatchUp = Option<Vec<ConsentHistoryItem>>;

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
                store_history(store.as_mut(), timeline, bounds).map(Some)
            }
            #[cfg(test)]
            ExecutorStore::Gateway(store) => {
                store_history(store.event_store(), timeline, bounds).map(Some)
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
    host_catch_up(host, timeline, bounds)
        .and_then(|read| read.ok_or(CoreError::ErasureAccessFrozen))
}

/// The history of `timeline`, or `None` when a verified fence row freezes it.
///
/// A frozen refusal without such a row stays a refusal, and so does every
/// frozen refusal in a build that cannot read the rows.
fn host_catch_up(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<ConsentCatchUp, CoreError> {
    host.read_sender()
        .map_err(host_error_to_core)
        .and_then(
            |mut sender| match sender_history(&mut sender, timeline, bounds) {
                #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
                Err(CoreError::ErasureAccessFrozen) => frozen_catch_up(&mut sender, timeline),
                history => history.map(Some),
            },
        )
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
fn frozen_catch_up(
    sender: &mut ErasureReadSenderV1<'_>,
    timeline: TimelineId,
) -> Result<ConsentCatchUp, CoreError> {
    sender
        .timeline_has_fence_rows(timeline)
        .map_err(host_error_to_core)
        .and_then(|frozen| {
            if frozen {
                Ok(None)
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
