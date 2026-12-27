//! The Projection store command.
//!
//! A Projection cut is folded from the committed prefix of a root Timeline.
//! The one command here classifies the Timeline and answers its head, so the
//! fold knows whether the cut exists before it reads any Event.

use std::{sync::Arc, time::Instant};

use pos_core::{
    CounterfactualStoreErrorV1, ErasureHostErrorV1, ForkGenerationV1, Seq, Timeline, TimelineId,
};
use pos_runtime::ConsentSnapshotReadErrorV1;
use pos_runtime::ErasureExecutionHostV1;
use tokio::sync::oneshot;

use super::consent_read::{core_error, FencedReadV1};
use super::{
    await_command_result, CommandLifecycle, ExecutorState, ExecutorStore, StoreExecutor,
    StoreExecutorError, WorkerCommandV1,
};

/// The head of a Projectable Timeline and the generation it is at.
type ProjectionHeadV1 = (Seq, u64);

type HeadResultV1 = FencedReadV1<Option<ProjectionHeadV1>>;

/// One head lookup and its reply, run as a Write-class command so it is
/// linearised with every other store write. Only the test-only `Generic`
/// and `Gateway` stores lack an erasure host; they answer as an unrecovered
/// host.
struct ProjectionHeadCommandV1 {
    timeline: TimelineId,
    /// Whether the Timeline is a counterfactual Fork the caller may project.
    fork: bool,
    reply: oneshot::Sender<Result<HeadResultV1, StoreExecutorError>>,
}

impl WorkerCommandV1 for ProjectionHeadCommandV1 {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            timeline,
            fork,
            reply,
        } = *self;
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => head_of(host, timeline, fork),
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
fn head_of(host: &mut ErasureExecutionHostV1, timeline: TimelineId, fork: bool) -> HeadResultV1 {
    if fork {
        fork_head(host, timeline)
            .map(Some)
            .map_err(ConsentSnapshotReadErrorV1::Host)
    } else {
        root_head(host, timeline).map(|head| head.map(|seq| (seq, 0)))
    }
}

/// The Logical Head of the counterfactual Fork `timeline` and its committed
/// generation, so its inherited prefix is counted.
pub(crate) fn fork_head(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> Result<ProjectionHeadV1, ErasureHostErrorV1> {
    let mut commands = host.command_sender()?;
    let head = commands.logical_head(timeline)?;
    commands
        .with_counterfactual_store(timeline, |ports| ports.current_fork_generation(timeline))
        .and_then(generation_of)
        .map(|generation| (head, generation))
}

/// The committed generation a store read names, 0 when nothing committed.
const fn generation_of(
    read: Result<ForkGenerationV1, CounterfactualStoreErrorV1>,
) -> Result<u64, ErasureHostErrorV1> {
    match read {
        Ok(at) => Ok(at.generation),
        Err(CounterfactualStoreErrorV1::ForkNotFound) => Ok(0),
        Err(_) => Err(ErasureHostErrorV1::RecoveryUnavailable),
    }
}

/// The head of the root Timeline `timeline`; a Fork has none here.
fn root_head(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> FencedReadV1<Option<Seq>> {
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
        fork: bool,
    ) -> Result<Option<ProjectionHeadV1>, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            ProjectionHeadCommandV1 {
                timeline,
                fork,
                reply,
            }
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
