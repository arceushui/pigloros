#![cfg(any(test, feature = "test-support"))]
//! The revocation writers on a frozen Timeline.

use pos_core::{AppendDedupScope, CoreError, EventDraft, EventStore, Kind, SeqRange, TimelineId};
use rusqlite::types::Value;

use super::{
    revocation_draft, ConsentRevocationAppendV1, ConsentRevocationPublishedStateV1, EntityId,
    Failure, Refusal, Seq, TestResult, World, RESOLVED,
};

type TableRows = Vec<Vec<Value>>;

impl World {
    fn freeze_gate(&self, timeline: TimelineId) -> TestResult {
        let gate = self.store.erasure_gate.clone().ok_or("no gate")?;
        gate.freeze_timeline_for_test(timeline);
        Ok(())
    }

    fn fork_at(&mut self, seq: u64) -> Result<TimelineId, Failure> {
        Ok(self
            .store
            .fork(self.timeline, Seq::from_u64(seq), "child")?
            .id())
    }

    /// Every row of every erasure table.
    fn erasure_rows(&self) -> Result<Vec<(String, TableRows)>, Failure> {
        let mut statement = self.store.conn.prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name LIKE '%erasure%' ORDER BY name",
        )?;
        let names = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        names
            .into_iter()
            .map(|name| self.table_rows(&name).map(|rows| (name, rows)))
            .collect()
    }

    fn table_rows(&self, name: &str) -> Result<TableRows, Failure> {
        let mut statement = self.store.conn.prepare(&format!("SELECT * FROM {name}"))?;
        let columns = statement.column_count();
        let rows =
            statement.query_map([], |row| (0..columns).map(|index| row.get(index)).collect())?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[test]
fn a_revocation_requested_after_the_freeze_commits_one_event() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    world.freeze_gate(world.timeline)?;
    let absent = world.request(grant_seq + 1);
    assert_eq!(
        world.state_intent(&absent, ConsentRevocationPublishedStateV1::Frozen),
        Err(Refusal::NoConsent)
    );
    assert!(World::committed(&world.revoke(&request)?));
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn a_revocation_committed_before_the_freeze_is_not_appended_again() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    let first = world.append(&request, operation_id, fence)?;
    assert!(World::committed(&first));
    world.freeze_gate(world.timeline)?;
    assert_eq!(world.append(&request, operation_id, fence)?, first);
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn a_frozen_timeline_refuses_reads_appends_and_the_unshared_revocation() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let revocation = revocation_draft(&request, grant_seq + 1)?;
    let other = EventDraft::new(
        world.subject,
        Kind::new("world.observation.v1"),
        revocation.payload.clone(),
    );
    world.freeze_gate(world.timeline)?;
    assert!(matches!(
        world.store.read(world.timeline, SeqRange::all()),
        Err(CoreError::ErasureAccessFrozen)
    ));
    assert!(matches!(
        world.store.append(world.timeline, &[other]),
        Err(CoreError::ErasureAccessFrozen)
    ));
    assert!(matches!(
        world.store.append_unshared_consent_revocation(
            world.timeline,
            &[revocation],
            world.permit,
            AppendDedupScope::from_keyed_hash([9; 32]),
        ),
        Err(CoreError::ErasureAccessFrozen)
    ));
    assert_eq!(world.revoked_events()?, 0);
    Ok(())
}

#[test]
fn a_revocation_under_the_freeze_leaves_the_erasure_tables_unchanged() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    world
        .store
        .plant_erasure_fence_row_for_test(world.timeline, 2)?;
    world.freeze_gate(world.timeline)?;
    let before = world.erasure_rows()?;
    assert!(before.iter().any(|(_, rows)| !rows.is_empty()));
    assert!(World::committed(&world.revoke(&request)?));
    assert_eq!(world.erasure_rows()?, before);
    Ok(())
}

#[test]
fn a_pending_row_of_an_already_revoked_session_resolves_under_the_freeze() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    assert!(World::committed(&world.revoke(&request)?));
    let (operation_id, fence) = world.intent(&request)?;
    world.freeze_gate(world.timeline)?;
    assert_eq!(world.append(&request, operation_id, fence)?, RESOLVED);
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn a_moved_coordinate_revalidates_and_commits_under_the_freeze() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    world.grant_to(world.timeline, EntityId::new())?;
    world.freeze_gate(world.timeline)?;
    let Ok(ConsentRevocationAppendV1::CoordinateChanged {
        successor,
        requested_fence,
    }) = world.append(&request, operation_id, fence)?
    else {
        return Err("no successor".into());
    };
    assert_eq!(requested_fence, fence + 1);
    assert!(World::committed(&world.append(
        &request,
        successor,
        requested_fence
    )?));
    assert_eq!(world.revoked_events()?, 1);
    Ok(())
}

#[test]
fn an_inherited_grant_is_revoked_once_on_a_frozen_fork_child() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let child = world.fork_at(1)?;
    world.freeze_gate(world.timeline)?;
    world.freeze_gate(child)?;
    let request = world.request_on(child, first);
    assert!(World::committed(&world.revoke(&request)?));
    assert_eq!(world.revoke(&request)?, RESOLVED);
    assert_eq!(world.head(child)?, 2);
    assert_eq!(world.head(world.timeline)?, 1);
    Ok(())
}

#[test]
fn only_the_inherited_prefix_resolves_a_frozen_fork_child() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    let before_revocation = world.fork_at(1)?;
    assert!(World::committed(&world.revoke(&world.request(first))?));
    let after_revocation = world.fork_at(2)?;
    world.freeze_gate(before_revocation)?;
    world.freeze_gate(after_revocation)?;
    let resolved = world.request_on(after_revocation, first);
    assert_eq!(world.revoke(&resolved)?, RESOLVED);
    let revoked = world.request_on(before_revocation, first);
    assert!(World::committed(&world.revoke(&revoked)?));
    assert_eq!(world.revoked_events()?, 2);
    Ok(())
}
