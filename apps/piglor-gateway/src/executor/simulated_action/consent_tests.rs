//! The simulated action reads run inside the fenced consent snapshot.

use super::*;
use crate::executor::consent_read::fixtures::{
    error_text, memory_outcomes, no_prepare, refusal_text, seed_root, sqlite_outcomes, TestResult,
    MEMORY_OUTCOMES, SQLITE_OUTCOMES,
};

fn shaped_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    refusal_text(shaped_factual(host, timeline, EntityId::new()))
}

#[test]
fn the_factual_shape_is_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| shaped_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn last_action_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    let read = last_simulated_action(host, timeline, EntityId::new(), &mut || Duration::ZERO);
    refusal_text(read)
}

#[test]
fn the_last_action_is_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| last_action_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn scan_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    let read = scan_backwards(
        host,
        (timeline, EntityId::new()),
        Seq::from_u64(1),
        &mut || Duration::ZERO,
    );
    error_text(read)
}

#[test]
fn the_backward_scan_reads_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| scan_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn headroom_text(host: &mut ErasureExecutionHostV1) -> String {
    let limits = SimulatedLimitsV1 {
        max_events: 16,
        max_roots: 16,
        host_roots: Vec::new(),
        quota: Arc::default(),
    };
    error_text(require_factual_root_headroom(host, &limits))
}

#[test]
fn the_root_headroom_is_read_inside_the_snapshot() -> TestResult {
    assert_eq!(
        sqlite_outcomes(&no_prepare, &headroom_text)?,
        SQLITE_OUTCOMES
    );
    assert_eq!(
        memory_outcomes(&no_prepare, &headroom_text)?,
        MEMORY_OUTCOMES
    );
    Ok(())
}
