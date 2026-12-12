//! The worker side of the verified consent history read.

use super::{
    host_error_to_core, send_store_result, ExecutorState, ExecutorStore, StoreExecutorError,
    WorkerCommandV1,
};
use crate::consent_read::{verified_history, ConsentHistoryItem};
use pos_core::{
    store::{EventReadBounds, EventStore, SeqRange},
    ConsentAuthority, CoreError, ErasureHostErrorV1, Seq, TimelineId,
};
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1, ErasureReadSenderV1};
use pos_store::verify_signed_timeline_range_v1;
use tokio::sync::oneshot;

#[cfg(test)]
use std::convert::identity;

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
    pub(super) authority: Option<ConsentAuthority>,
    pub(super) reply: oneshot::Sender<Result<ConsentCatchUp, StoreExecutorError>>,
}

impl WorkerCommandV1 for ConsentHistoryCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            timeline,
            bounds,
            authority,
            reply,
        } = *self;
        let history = match &mut state.store {
            ExecutorStore::Host(host, _) => {
                host_catch_up(host, authority.as_ref(), timeline, bounds)
            }
            #[cfg(test)]
            ExecutorStore::Generic(store) => {
                store_history(store.as_mut(), timeline, bounds, identity).map(Some)
            }
            #[cfg(test)]
            ExecutorStore::Gateway(store) => {
                store_history(store.event_store(), timeline, bounds, identity).map(Some)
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
    host_catch_up(host, None, timeline, bounds)
        .and_then(|read| read.ok_or(CoreError::ErasureAccessFrozen))
}

/// The history of `timeline`, or `None` when a verified fence row freezes it.
///
/// With an `authority` the read runs inside its fenced snapshot. A frozen
/// refusal without a fence row stays a refusal, and so does a row that cannot
/// be read and every frozen refusal in a build that cannot read the rows.
pub(super) fn host_catch_up(
    host: &mut ErasureExecutionHostV1,
    authority: Option<&ConsentAuthority>,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<ConsentCatchUp, CoreError> {
    host.read_sender()
        .map_err(host_error_to_core)
        .and_then(
            |mut sender| match catch_up_history(&mut sender, authority, timeline, bounds) {
                #[cfg(all(target_os = "linux", test))]
                Err(CoreError::ErasureAccessFrozen) => frozen_catch_up(&mut sender, timeline),
                history => history.map(Some),
            },
        )
}

#[cfg(all(target_os = "linux", test))]
fn frozen_catch_up(
    sender: &mut ErasureReadSenderV1<'_>,
    timeline: TimelineId,
) -> Result<ConsentCatchUp, CoreError> {
    sender
        .timeline_has_fence_rows(timeline)
        .map_err(|_| CoreError::ErasureAccessFrozen)
        .and_then(|frozen| {
            if frozen {
                Ok(None)
            } else {
                Err(CoreError::ErasureAccessFrozen)
            }
        })
}

fn catch_up_history(
    sender: &mut ErasureReadSenderV1<'_>,
    authority: Option<&ConsentAuthority>,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<Vec<ConsentHistoryItem>, CoreError> {
    match authority {
        Some(authority) => snapshot_history(sender, authority, timeline, bounds),
        None => sender_history(sender, timeline, bounds),
    }
}

/// Runs the history read inside the authority's fenced snapshot. A contended
/// snapshot sleeps on the worker thread for up to about 1.3 s in total before
/// it reports `Busy`, which can outlast the command deadline.
fn snapshot_history(
    sender: &mut ErasureReadSenderV1<'_>,
    authority: &ConsentAuthority,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<Vec<ConsentHistoryItem>, CoreError> {
    sender
        .read_in_consent_snapshot(authority, &mut std::thread::sleep, |store| {
            store_history(store, timeline, bounds, |error| contained(&error))
        })
        .map_err(snapshot_error_to_core)
}

fn contained(error: &CoreError) -> CoreError {
    host_error_to_core(ErasureHostErrorV1::from(error))
}

fn snapshot_error_to_core(error: ConsentSnapshotReadErrorV1<CoreError>) -> CoreError {
    match error {
        ConsentSnapshotReadErrorV1::Host(error) => host_error_to_core(error),
        ConsentSnapshotReadErrorV1::Authority(refusal) => CoreError::ConsentAuthority(refusal),
        ConsentSnapshotReadErrorV1::Read(error) => error,
    }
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

fn store_history(
    store: &dyn EventStore,
    timeline: TimelineId,
    bounds: EventReadBounds,
    map: impl Fn(CoreError) -> CoreError + Copy,
) -> Result<Vec<ConsentHistoryItem>, CoreError> {
    store
        .read_bounded(timeline, HISTORY_RANGE, bounds)
        .and_then(|events| store.load_key_registry().map(|registry| (events, registry)))
        .map_err(map)
        .and_then(|(events, registry)| {
            verified_history(events, registry.as_ref(), |range, events, anchors| {
                verify_signed_timeline_range_v1(store, timeline, range, events, anchors, None)
                    .map_err(map)
            })
        })
}
