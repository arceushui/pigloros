//! The projection head reads inside the fenced consent snapshot.

use super::*;
use crate::executor::consent_read::{
    core_error,
    fixtures::{
        error_text, memory_outcomes, seed_root, sqlite_outcomes, TestResult, MEMORY_OUTCOMES,
        SQLITE_OUTCOMES,
    },
};

fn head_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    error_text(root_head(host, timeline).map_err(core_error))
}

#[test]
fn the_root_head_is_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| head_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}
