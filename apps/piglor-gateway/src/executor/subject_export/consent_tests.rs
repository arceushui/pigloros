//! The export reads run inside the fenced consent snapshot.

use super::tests::{fresh_export_commit, EVENTS, PRINCIPAL};
use super::*;
use crate::executor::consent_read::fixtures::{
    error_text, host_at_redaction_generation, memory_outcomes, no_prepare, refusal_text, seed_root,
    sqlite_outcomes, TestResult, MEMORY_OUTCOMES, SQLITE_OUTCOMES,
};

fn seed_exports(host: &mut ErasureExecutionHostV1) -> TestResult {
    seed_root(host, subject_exports_timeline())
}

fn scan_text(host: &mut ErasureExecutionHostV1) -> String {
    error_text(export_scan_events(host, true))
}

#[test]
fn the_export_scan_reads_inside_the_snapshot() -> TestResult {
    assert_eq!(sqlite_outcomes(&seed_exports, &scan_text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed_exports, &scan_text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn cut_text(host: &mut ErasureExecutionHostV1) -> String {
    let commit = fresh_export_commit(EntityId::new(), "cut", EVENTS);
    error_text(export_cut(host, &commit, &[], &ExportLimitsV1::SERVED))
}

#[test]
fn the_export_scope_reads_inside_the_snapshot() -> TestResult {
    assert_eq!(sqlite_outcomes(&no_prepare, &cut_text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&no_prepare, &cut_text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn cut_timeline_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    let row = HostTimelineScopeRowV1 {
        id: timeline,
        owner: None,
        fork_point: None,
        frozen: false,
        withheld: false,
    };
    error_text(export_cut_timeline(host, &row))
}

#[test]
fn an_export_cut_timeline_reads_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| cut_timeline_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn stored_text(host: &mut ErasureExecutionHostV1) -> String {
    refusal_text(stored_subject_export(
        host,
        EventId::new(),
        PRINCIPAL,
        EntityId::new(),
    ))
}

#[test]
fn a_stored_export_is_looked_up_inside_the_snapshot() -> TestResult {
    assert_eq!(
        sqlite_outcomes(&seed_exports, &stored_text)?,
        SQLITE_OUTCOMES
    );
    assert_eq!(
        memory_outcomes(&seed_exports, &stored_text)?,
        MEMORY_OUTCOMES
    );
    Ok(())
}

fn generation_text(host: &mut ErasureExecutionHostV1) -> String {
    error_text(export_generation(host))
}

#[test]
fn the_redaction_generation_is_read_inside_the_snapshot() -> TestResult {
    assert_eq!(
        sqlite_outcomes(&no_prepare, &generation_text)?,
        SQLITE_OUTCOMES
    );
    assert_eq!(
        memory_outcomes(&no_prepare, &generation_text)?,
        MEMORY_OUTCOMES
    );
    Ok(())
}

#[test]
fn the_redaction_generation_is_the_stored_one() -> TestResult {
    let (mut host, _directory) = host_at_redaction_generation(5)?;
    assert_eq!(export_generation(&mut host).ok(), Some(5));
    Ok(())
}

fn pinned_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    let pinned = ExportClaimTimelineV1 {
        timeline_id: timeline,
        local_head: 1,
        available_at_creation: true,
    };
    let limits = ExportLimitsV1::SERVED;
    let mut budget = export_budget(&limits, Instant::now());
    let roots = ResultsRootsV1::default();
    refusal_text(pinned_timeline_member(
        host,
        ExportSubjectV1 {
            actor: EntityId::new(),
            roots: &roots,
        },
        &pinned,
        &mut budget,
        &limits,
    ))
}

#[test]
fn a_pinned_timeline_member_is_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| pinned_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn recorded_meta(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> Option<TimelineMeta> {
    let recorded = host.read_sender().ok()?.timeline(timeline).ok()?;
    recorded.map(|recorded| recorded.meta)
}

fn member_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    let limits = ExportLimitsV1::SERVED;
    let mut budget = export_budget(&limits, Instant::now());
    recorded_meta(host, timeline).map_or_else(
        || "unrecorded".to_owned(),
        |meta| {
            let roots = ResultsRootsV1::default();
            error_text(build_timeline_member(
                host,
                ExportSubjectV1 {
                    actor: EntityId::new(),
                    roots: &roots,
                },
                &meta,
                0,
                &mut budget,
                &limits,
            ))
        },
    )
}

#[test]
fn a_member_read_checks_the_authority_inside_its_interval() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| member_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}
