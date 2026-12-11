//! The export reads run inside the fenced consent snapshot.

use std::cell::Cell;

use pos_core::{
    ConsentAuthority, ConsentAuthorityOriginV1, ConsentQuarantineCauseV1, ErasureRecoveryLimitsV1,
};
use pos_store::StoreConfig;

use super::tests::{fresh_export_commit, EVENTS, PRINCIPAL};
use super::*;
use crate::executor::consent_read::fixtures::{
    error_text, memory_outcomes, no_prepare, refusal_text, seed_root, sqlite_outcomes, TestResult,
    MEMORY_OUTCOMES, SQLITE_OUTCOMES,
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

fn pinned_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    let pinned = ExportClaimTimelineV1 {
        timeline_id: timeline,
        local_head: 1,
        available_at_creation: true,
    };
    let limits = ExportLimitsV1::SERVED;
    let mut budget = export_budget(&limits, Instant::now());
    refusal_text(pinned_timeline_member(
        host,
        EntityId::new(),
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

fn member_text(host: &mut ErasureExecutionHostV1) -> String {
    let limits = ExportLimitsV1::SERVED;
    let mut budget = export_budget(&limits, Instant::now());
    let meta = TimelineMeta::root("member");
    refusal_text(build_timeline_member(
        host,
        EntityId::new(),
        &meta,
        0,
        &mut budget,
        &limits,
    ))
}

#[test]
fn a_member_read_is_fenced_in_every_store() -> TestResult {
    assert_eq!(sqlite_outcomes(&no_prepare, &member_text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&no_prepare, &member_text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn fence_text(host: &mut ErasureExecutionHostV1) -> String {
    error_text(fence_export_member(host))
}

#[test]
fn the_member_fence_is_an_empty_snapshot() -> TestResult {
    assert_eq!(sqlite_outcomes(&no_prepare, &fence_text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&no_prepare, &fence_text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn serving_memory_host() -> TestResult<(ErasureExecutionHostV1, ConsentAuthority)> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    host.bind_consent_read_authority(authority.clone());
    Ok((host, authority))
}

#[test]
fn a_member_read_inside_a_serving_authority_is_returned() -> TestResult {
    let (mut host, _authority) = serving_memory_host()?;
    assert_eq!(fenced_member_read(&mut host, |_| Ok(7_u8)), Ok(7));
    Ok(())
}

#[test]
fn a_member_read_is_not_run_for_a_quarantined_authority() -> TestResult {
    let (mut host, authority) = serving_memory_host()?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    let ran = Cell::new(false);
    let read = fenced_member_read(&mut host, |_| {
        ran.set(true);
        Ok(7_u8)
    });
    assert_eq!(
        read,
        Err(ExportBuildErrorV1::Consent(
            ConsentAuthorityErrorV1::Quarantined
        ))
    );
    assert!(!ran.get());
    Ok(())
}

#[test]
fn a_member_read_that_ends_quarantined_withholds_its_bytes() -> TestResult {
    let (mut host, authority) = serving_memory_host()?;
    let read = fenced_member_read(&mut host, |_| {
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        Ok(7_u8)
    });
    assert_eq!(
        read,
        Err(ExportBuildErrorV1::Consent(
            ConsentAuthorityErrorV1::Quarantined
        ))
    );
    Ok(())
}
