//! The room reads run inside the fenced consent snapshot.

use super::*;
use crate::executor::consent_read::fixtures::{
    error_text, memory_outcomes, seed_root, sqlite_outcomes, TestResult, MEMORY_OUTCOMES,
    SQLITE_OUTCOMES,
};

fn host_timelines_text(host: &mut ErasureExecutionHostV1) -> String {
    error_text(host_timelines::<RoomStoreErrorV1>(host))
}

#[test]
fn the_host_timelines_are_read_inside_the_snapshot() -> TestResult {
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, TimelineId::new());
    assert_eq!(
        sqlite_outcomes(&seed, &host_timelines_text)?,
        SQLITE_OUTCOMES
    );
    assert_eq!(
        memory_outcomes(&seed, &host_timelines_text)?,
        MEMORY_OUTCOMES
    );
    Ok(())
}

#[test]
fn a_room_timeline_is_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| error_text(read_all(host, timeline));
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

#[test]
fn room_events_are_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| {
        error_text(read_events::<RoomStoreErrorV1>(host, timeline, "seed", 64))
    };
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn root_count_text(host: &mut ErasureExecutionHostV1) -> String {
    let admission = RoomAdmissionV1 {
        actor: None,
        catalogue: crate::scenario_room::room_catalogue(),
        governance_record: None,
        max_events: 16,
        max_timelines: 16,
        host_timelines: crate::host_timelines::HostTimelinesV1::new(None),
    };
    error_text(root_count(host, &admission))
}

#[test]
fn the_root_count_is_read_inside_the_snapshot() -> TestResult {
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, TimelineId::new());
    assert_eq!(sqlite_outcomes(&seed, &root_count_text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &root_count_text)?, MEMORY_OUTCOMES);
    Ok(())
}

fn generation_text(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> String {
    error_text(event_generation(host, timeline, Seq::from_u64(1)))
}

#[test]
fn an_event_generation_is_read_inside_the_snapshot() -> TestResult {
    let timeline = TimelineId::new();
    let seed = |host: &mut ErasureExecutionHostV1| seed_root(host, timeline);
    let text = |host: &mut ErasureExecutionHostV1| generation_text(host, timeline);
    assert_eq!(sqlite_outcomes(&seed, &text)?, SQLITE_OUTCOMES);
    assert_eq!(memory_outcomes(&seed, &text)?, MEMORY_OUTCOMES);
    Ok(())
}
