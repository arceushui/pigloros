//! The Projection head classification: a root answers its head, a Fork none.

use std::collections::HashMap;

use pos_core::{
    CounterfactualStoreErrorV1, ErasureHostErrorV1, ForkGenerationV1, Seq, Timeline, TimelineId,
    TimelineMeta,
};
use pos_runtime::ConsentSnapshotReadErrorV1;
use pos_store::memory::MemoryStore;
use tokio::sync::oneshot;

use super::{generation_of, segment_head, ProjectionHeadCommandV1};
use crate::executor::{
    ExecutorState, ExecutorStore, OwnTracksRateLimiter, StoreExecutorError, WorkerCommandV1,
};

#[test]
fn a_root_answers_its_head() {
    let mut root = Timeline::new(TimelineMeta::root("root"));
    root.head = Seq::from_u64(7);
    assert_eq!(segment_head(&root), Some(Seq::from_u64(7)));
}

#[test]
fn a_fork_answers_no_head() {
    let parent = Timeline::new(TimelineMeta::root("parent"));
    let meta = TimelineMeta::forked_from(parent.id(), Seq::from_u64(1), "fork");
    assert_eq!(segment_head(&Timeline::new(meta)), None);
}

#[test]
fn a_store_without_a_host_answers_as_an_unrecovered_host() {
    let (reply, receiver) = oneshot::channel();
    let mut state = ExecutorState {
        store: ExecutorStore::Generic(Box::new(MemoryStore::new())),
        owntracks_owner_key: None,
        owntracks_rate_limiter: OwnTracksRateLimiter {
            buckets: HashMap::new(),
        },
    };
    let command = Box::new(ProjectionHeadCommandV1 {
        timeline: TimelineId::new(),
        fork: false,
        reply,
    });
    command.run_on_worker(&mut state);
    assert!(matches!(
        receiver.blocking_recv(),
        Ok(Ok(Err(ConsentSnapshotReadErrorV1::Host(
            ErasureHostErrorV1::RecoveryUnavailable
        ))))
    ));
}

#[test]
fn an_expired_head_command_answers_the_deadline() {
    let (reply, receiver) = oneshot::channel();
    Box::new(ProjectionHeadCommandV1 {
        timeline: TimelineId::new(),
        fork: false,
        reply,
    })
    .expire_unrun();
    assert!(matches!(
        receiver.blocking_recv(),
        Ok(Err(StoreExecutorError::DeadlineExceeded))
    ));
}

#[test]
fn a_generation_read_names_the_committed_generation() {
    let fork = TimelineId::new();
    let at = ForkGenerationV1 {
        fork,
        generation: 3,
    };
    assert_eq!(generation_of(Ok(at)), Ok(3));
    let never = CounterfactualStoreErrorV1::ForkNotFound;
    assert_eq!(generation_of(Err(never)), Ok(0));
    assert_eq!(
        generation_of(Err(CounterfactualStoreErrorV1::StorageFailure)),
        Err(ErasureHostErrorV1::RecoveryUnavailable)
    );
}
