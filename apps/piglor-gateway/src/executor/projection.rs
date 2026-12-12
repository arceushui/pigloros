//! The Projection store command.
//!
//! A Projection cut is folded from the committed prefix of a root Timeline.
//! The one command here classifies the Timeline and answers its head, so the
//! fold knows whether the cut exists before it reads any Event.

use std::{sync::Arc, time::Instant};

use pos_core::{Seq, Timeline, TimelineId};
use pos_runtime::ConsentSnapshotReadErrorV1;
use pos_runtime::ErasureExecutionHostV1;
use tokio::sync::oneshot;

use super::consent_read::{core_error, FencedReadV1};
use super::{
    await_command_result, CommandLifecycle, ExecutorState, ExecutorStore, StoreExecutor,
    StoreExecutorError, WorkerCommandV1,
};

type HeadResultV1 = FencedReadV1<Option<Seq>>;

/// One head lookup and its reply, run as a Write-class command so it is
/// linearised with every other store write. Only the test-only `Generic`
/// and `Gateway` stores lack an erasure host; they answer as an unrecovered
/// host.
struct ProjectionHeadCommandV1 {
    timeline: TimelineId,
    reply: oneshot::Sender<Result<HeadResultV1, StoreExecutorError>>,
}

impl WorkerCommandV1 for ProjectionHeadCommandV1 {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self { timeline, reply } = *self;
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => root_head(host, timeline),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => Err(
                ConsentSnapshotReadErrorV1::Host(pos_core::ErasureHostErrorV1::RecoveryUnavailable),
            ),
        };
        drop(reply.send(Ok(result)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

/// The head of the root Timeline `timeline`; `None` for a Timeline the store
/// does not record and for a Fork. The inventory is asked first: the erasure
/// read fence cannot classify a Timeline the store does not record.
fn root_head(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> HeadResultV1 {
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(timeline))
        .map_err(ConsentSnapshotReadErrorV1::Host)
        .and_then(|recorded| {
            if recorded {
                host.read_fenced(|reads| reads.timeline(timeline))
                    .map(|found| found.as_ref().and_then(segment_head))
            } else {
                Ok(None)
            }
        })
}

/// The head of `timeline` unless it is a Fork.
pub(crate) fn segment_head(timeline: &Timeline) -> Option<Seq> {
    timeline.meta.fork_point.is_none().then_some(timeline.head)
}

impl StoreExecutor {
    /// The head of the root Timeline `timeline`, `None` when it is unknown or
    /// a Fork.
    ///
    /// # Errors
    /// A frozen Timeline is `ErasureAccessFrozen`; a host that cannot answer
    /// is the executor's failure.
    pub(crate) async fn projection_head(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<Seq>, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            ProjectionHeadCommandV1 { timeline, reply }
        )))
        .and_then(|head| head.map_err(|error| StoreExecutorError::Store(core_error(error))))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_tests;
