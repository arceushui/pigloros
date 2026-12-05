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

pub(super) struct ConsentHistoryCommand {
    pub(super) timeline: TimelineId,
    pub(super) bounds: EventReadBounds,
    pub(super) reply: oneshot::Sender<Result<Vec<ConsentHistoryItem>, StoreExecutorError>>,
}

impl WorkerCommandV1 for ConsentHistoryCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            timeline,
            bounds,
            reply,
        } = *self;
        let history = match &mut state.store {
            ExecutorStore::Host(host, _) => host_history(host, timeline, bounds),
            #[cfg(test)]
            ExecutorStore::Generic(store) => store_history(store.as_mut(), timeline, bounds),
            #[cfg(test)]
            ExecutorStore::Gateway(store) => store_history(store.event_store(), timeline, bounds),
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
    host.read_sender()
        .map_err(host_error_to_core)
        .and_then(|mut sender| sender_history(&mut sender, timeline, bounds))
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
