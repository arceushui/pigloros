#![cfg(any(test, feature = "test-support"))]
//! ADR-137 I5 steps 3 and 4: the journal readback.

use pos_core::EventStore;

use super::{generation, no_sleep, EntityId, Failure, Refusal, Request, Seq, TestResult, World};

type Verdict = Result<(), Refusal>;

const JOURNAL: &str = "UPDATE consent_revocation_journal SET";
const OTHER_ULID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

impl World {
    fn verify(&self) -> Verdict {
        self.store
            .verify_consent_revocation_journal(self.g1, &mut no_sleep)
    }

    /// Run raw SQL with the table constraints off: the writers never store these rows.
    fn raw(&self, sql: &str) -> TestResult {
        self.store.conn.execute_batch(&format!(
            "PRAGMA ignore_check_constraints = ON; {sql}; PRAGMA ignore_check_constraints = OFF;"
        ))?;
        Ok(())
    }

    /// A world whose journal holds one `Committed` row.
    fn revoked() -> Result<(Self, Request), Failure> {
        let mut world = Self::new()?;
        let grant_seq = world.grant()?;
        let request = world.request(grant_seq);
        assert!(Self::committed(&world.revoke(&request)?));
        Ok((world, request))
    }

    fn freeze(&self, timeline: &str, lifecycle: i64) -> TestResult {
        self.raw(&format!(
            "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)
             VALUES ('{timeline}', zeroblob(32), {lifecycle})"
        ))
    }

    fn own_timeline(&self) -> String {
        self.timeline.to_string()
    }
}

fn damaged(sql: &str) -> Result<Verdict, Failure> {
    let (world, _) = World::revoked()?;
    world.raw(sql)?;
    Ok(world.verify())
}

#[test]
fn an_empty_journal_and_a_pending_row_verify() -> TestResult {
    let mut world = World::new()?;
    assert_eq!(world.verify(), Ok(()));
    let grant_seq = world.grant()?;
    world.intent(&world.request(grant_seq))?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_committed_row_is_verified_by_its_event() -> TestResult {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_committed_row_and_a_pending_row_verify_together() -> TestResult {
    let (mut world, _) = World::revoked()?;
    let second = world.grant()?;
    world.intent(&world.request(second))?;
    assert_eq!(world.rows()?.len(), 2);
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_committed_row_on_a_fork_child_is_verified_in_the_child_segment() -> TestResult {
    let mut world = World::new()?;
    let first = world.grant()?;
    world.grant_to(world.timeline, EntityId::new())?;
    let child = world
        .store
        .fork(world.timeline, Seq::from_u64(2), "child")?
        .id();
    assert!(World::committed(
        &world.revoke(&world.request_on(child, first))?
    ));
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_committed_row_its_event_does_not_confirm_is_an_incomplete_inventory() -> TestResult {
    let damages = [
        format!("{JOURNAL} event_id = '{OTHER_ULID}'"),
        format!("{JOURNAL} event_id = NULL"),
        format!("{JOURNAL} requested_fence = requested_fence + 1"),
        format!("{JOURNAL} binding_digest = zeroblob(32)"),
        format!("{JOURNAL} grant_seq = grant_seq + 1"),
        format!("{JOURNAL} grant_seq = 0"),
        format!("{JOURNAL} timeline_id = '{OTHER_ULID}'"),
        "UPDATE events SET event_type = 'consent.granted.v1' WHERE seq = 2".to_owned(),
        "UPDATE events SET payload = x'00' WHERE seq = 2".to_owned(),
        "DELETE FROM events WHERE seq = 2".to_owned(),
    ];
    for damage in damages {
        assert_eq!(
            damaged(&damage)?,
            Err(Refusal::InventoryIncomplete),
            "{damage}"
        );
    }
    Ok(())
}

#[test]
fn a_frozen_timeline_is_verified_by_its_b6_row_without_reading_the_event() -> TestResult {
    let (world, _) = World::revoked()?;
    world.raw(&format!("{JOURNAL} requested_fence = requested_fence + 1"))?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_b6_row_of_another_timeline_does_not_freeze_this_one() -> TestResult {
    let (world, _) = World::revoked()?;
    world.raw(&format!("{JOURNAL} requested_fence = requested_fence + 1"))?;
    world.freeze(OTHER_ULID, 2)?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    Ok(())
}

#[test]
fn a_b6_row_that_does_not_parse_fails_closed() -> TestResult {
    let (world, _) = World::revoked()?;
    world.freeze(&world.own_timeline(), 9)?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    Ok(())
}

#[test]
fn a_row_of_a_newer_generation_is_corrupt() -> TestResult {
    assert_eq!(
        damaged(&format!("{JOURNAL} generation = 2"))?,
        Err(Refusal::Corrupt)
    );
    Ok(())
}

#[test]
fn a_third_row_is_corrupt() -> TestResult {
    let (world, _) = World::revoked()?;
    for offset in [10, 20] {
        world.raw(&format!(
            "INSERT INTO consent_revocation_journal (journal_seq, operation_id, generation,
                 timeline_id, subject_id, grantee_id, grant_seq, requested_fence,
                 binding_digest, state, abort_reason, event_id)
             SELECT journal_seq + {offset}, randomblob(16), generation, timeline_id,
                 subject_id, grantee_id, grant_seq, requested_fence, binding_digest, state,
                 abort_reason, event_id
             FROM consent_revocation_journal LIMIT 1"
        ))?;
    }
    assert_eq!(world.verify(), Err(Refusal::Corrupt));
    Ok(())
}

#[test]
fn a_terminal_row_that_contradicts_its_fields_is_corrupt() -> TestResult {
    assert_eq!(
        damaged(&format!("{JOURNAL} state = 3, abort_reason = 2"))?,
        Err(Refusal::Corrupt)
    );
    Ok(())
}

#[test]
fn a_row_that_does_not_decode_is_corrupt() -> TestResult {
    assert_eq!(
        damaged(&format!("{JOURNAL} subject_id = 'not-a-ulid'"))?,
        Err(Refusal::Corrupt)
    );
    Ok(())
}

#[test]
fn a_stale_generation_is_fenced() -> TestResult {
    let (world, _) = World::revoked()?;
    assert_eq!(
        world
            .store
            .verify_consent_revocation_journal(generation(2)?, &mut no_sleep),
        Err(super::LEASED)
    );
    Ok(())
}
