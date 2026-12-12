//! The preview scan reads inside the fenced consent snapshot.

use super::*;
use crate::executor::consent_read::fixtures::{
    error_text, memory_outcomes, seed_root, sqlite_outcomes, TestResult, MEMORY_OUTCOMES,
    SQLITE_OUTCOMES,
};

fn seed_previews(host: &mut ErasureExecutionHostV1) -> TestResult {
    seed_root(host, decision_previews_timeline())
}

fn scan_text(host: &mut ErasureExecutionHostV1) -> String {
    error_text(scan(host))
}

#[test]
fn the_preview_scan_reads_inside_the_snapshot() -> TestResult {
    assert_eq!(
        sqlite_outcomes(&seed_previews, &scan_text)?,
        SQLITE_OUTCOMES
    );
    assert_eq!(
        memory_outcomes(&seed_previews, &scan_text)?,
        MEMORY_OUTCOMES
    );
    Ok(())
}
