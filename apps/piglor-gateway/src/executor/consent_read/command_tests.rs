//! The executor read commands run inside the fenced consent snapshot.

use std::collections::HashMap;

use pos_core::{
    store::{EventReadBounds, SeqRange},
    ErasureRecoveryLimitsV1, TimelineId,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::StoreConfig;
use tokio::sync::oneshot;

use super::fixtures::{
    error_text, memory_outcomes, refusal_text, seed_root, sqlite_outcomes, TestResult,
    MEMORY_OUTCOMES, SQLITE_OUTCOMES,
};
use crate::executor::{
    execute_read_page_command, execute_root_count_command, refused_action_fence,
    ActionCommandError, ExecutorState, ExecutorStore, OwnTracksRateLimiter, StoreExecutorError,
};

fn run_in_state(
    host: &mut ErasureExecutionHostV1,
    run: impl FnOnce(&mut ExecutorState) -> String,
) -> String {
    let placeholder = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    );
    placeholder.map_or_else(
        |error| format!("{error:?}"),
        |placeholder| {
            let taken = std::mem::replace(host, placeholder);
            let mut state = ExecutorState {
                store: ExecutorStore::Host(Box::new(taken), None),
                owntracks_owner_key: None,
                owntracks_rate_limiter: OwnTracksRateLimiter {
                    buckets: HashMap::new(),
                },
            };
            let text = run(&mut state);
            if let ExecutorStore::Host(taken, _) = state.store {
                *host = *taken;
            }
            text
        },
    )
}

fn reply_text<T>(mut receiver: oneshot::Receiver<Result<T, StoreExecutorError>>) -> String {
    receiver.try_recv().map_or_else(
        |error| format!("{error:?}"),
        |reply| error_text(reply.map(drop)),
    )
}

fn page_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    run_in_state(host, |state| {
        let (reply, receiver) = oneshot::channel();
        let bounds = EventReadBounds::new(64, 16, 0, usize::MAX);
        execute_read_page_command(state, timeline, SeqRange::all(), bounds, None, reply);
        reply_text(receiver)
    })
}

#[test]
fn a_read_page_runs_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| page_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn count_text(host: &mut ErasureExecutionHostV1) -> String {
    run_in_state(host, |state| {
        let (reply, receiver) = oneshot::channel();
        execute_root_count_command(state, 16, &[], reply);
        reply_text(receiver)
    })
}

#[test]
fn the_root_count_command_runs_inside_the_snapshot() -> TestResult {
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, TimelineId::new());
    assert_eq!(sqlite_outcomes(&seed, &count_text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &count_text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn fence_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    refusal_text(refused_action_fence(
        host,
        timeline,
        ActionCommandError::unavailable(),
    ))
}

#[test]
fn a_refused_action_fence_reads_its_timelines_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| fence_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn fence_answer(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    error_text(refused_action_fence(
        host,
        timeline,
        ActionCommandError::unavailable(),
    ))
}

#[test]
fn a_refused_action_fence_keeps_its_refusal_for_a_recorded_timeline_only() -> TestResult {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let recorded = TimelineId::new();
    seed_root(&mut host, recorded)?;
    let kept = fence_answer(&mut host, recorded);
    assert!(kept.contains("HostContract"), "{kept}");
    let unknown = fence_answer(&mut host, TimelineId::new());
    assert!(unknown.contains("TimelineNotFound"), "{unknown}");
    Ok(())
}

fn head_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    run_in_state(host, |state| {
        error_text(state.store.protected_logical_head(timeline))
    })
}

#[test]
fn the_protected_logical_head_runs_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| head_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

#[test]
fn an_unfenced_host_still_answers_the_protected_logical_head() -> TestResult {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let timeline = TimelineId::new();
    seed_root(&mut host, timeline)?;
    let expected = host
        .read_sender()?
        .protected_logical_head(timeline)?
        .as_u64()
        .to_string();
    let head = run_in_state(&mut host, |state| {
        state.store.protected_logical_head(timeline).map_or_else(
            |error| format!("{error:?}"),
            |head| head.as_u64().to_string(),
        )
    });
    assert_eq!(head, expected);
    Ok(())
}
