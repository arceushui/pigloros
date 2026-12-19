#![cfg(any(test, feature = "test-support"))]
//! The startup journal readback (steps 3 and 4).

use pos_core::EventStore;

use super::{
    commit_generation, generation, no_sleep, run_transaction, Attempt, EntityId, Failure, Refusal,
    Request, Seq, TestResult, TimelineId, World,
};

type Verdict = Result<(), Refusal>;

const JOURNAL: &str = "UPDATE consent_revocation_journal SET";
const OTHER_ULID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

impl World {
    fn verify(&self) -> Verdict {
        self.store
            .verify_consent_revocation_journal(self.g1, &mut no_sleep)
    }

    /// Run raw SQL with the table constraints off: the writers never store these rows.
    ///
    /// The pragma is restored in its own statement, which runs even when `sql` fails.
    fn raw(&self, sql: &str) -> TestResult {
        let ran = self
            .store
            .conn
            .execute_batch(&format!("PRAGMA ignore_check_constraints = ON; {sql}"));
        let restored = self
            .store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints = OFF");
        ran.and(restored)?;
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

    const FENCE_INSERT: &'static str =
        "INSERT INTO erasure_fence_rows (timeline_id, erasure_request_id, lifecycle_code)";

    /// A B6 row the table's own constraints accept (lifecycle codes 2 to 6).
    fn freeze(&self, timeline: &str, lifecycle: i64) -> TestResult {
        self.store.conn.execute_batch(&format!(
            "{} VALUES ('{timeline}', zeroblob(32), {lifecycle})",
            Self::FENCE_INSERT
        ))?;
        Ok(())
    }

    /// A B6 row no writer stores: the code lies outside the table's range.
    fn freeze_out_of_range(&self, timeline: &str, lifecycle: i64) -> TestResult {
        self.raw(&format!(
            "{} VALUES ('{timeline}', zeroblob(32), {lifecycle})",
            Self::FENCE_INSERT
        ))
    }

    fn journal_timelines(&self) -> Result<Vec<TimelineId>, Refusal> {
        self.store
            .consent_revocation_journal_timelines(self.g1, &mut no_sleep)
    }

    fn own_timeline(&self) -> String {
        self.timeline.to_string()
    }

    /// Move the `Committed` row's fence off its Event, so only a frozen verdict verifies it.
    fn move_fence(&self) -> TestResult {
        self.raw(&format!("{JOURNAL} requested_fence = requested_fence + 1"))
    }

    /// Damage the `Committed` row's Event, so only a frozen verdict verifies it.
    fn unconfirm_event(&self) -> TestResult {
        self.raw("UPDATE events SET payload = x'00' WHERE seq = 2")
    }

    /// Record a `Pending` row for a fresh grant.
    fn add_pending(&mut self) -> TestResult {
        let grant_seq = self.grant()?;
        self.intent(&self.request(grant_seq))?;
        Ok(())
    }

    /// A fork child of the journal Timeline and the first grant's sequence.
    fn fork_child(&mut self) -> Result<(TimelineId, u64), Failure> {
        let first = self.grant()?;
        self.grant_to(self.timeline, EntityId::new())?;
        let child = self
            .store
            .fork(self.timeline, Seq::from_u64(2), "child")?
            .id();
        Ok((child, first))
    }
}

/// The verdict for a `Committed` row whose Event does not confirm it and whose Timeline has a B6 row of `lifecycle`.
fn frozen_verdict(lifecycle: i64) -> Result<Verdict, Failure> {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    world.unconfirm_event()?;
    world.freeze(&world.own_timeline(), lifecycle)?;
    Ok(world.verify())
}

/// The verdict for an undamaged `Committed` row whose Timeline has a B6 row of a code outside the table's range.
fn malformed_verdict(lifecycle: i64) -> Result<Verdict, Failure> {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    world.freeze_out_of_range(&world.own_timeline(), lifecycle)?;
    Ok(world.verify())
}

/// The verdict for a pending row damaged by `sql`.
fn pending_damaged(sql: &str) -> Result<Verdict, Failure> {
    let mut world = World::new()?;
    world.add_pending()?;
    assert_eq!(world.verify(), Ok(()));
    world.raw(sql)?;
    Ok(world.verify())
}

fn damaged(sql: &str) -> Result<Verdict, Failure> {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    world.raw(sql)?;
    Ok(world.verify())
}

#[test]
fn an_empty_journal_and_a_pending_row_verify() -> TestResult {
    let mut world = World::new()?;
    assert_eq!(world.verify(), Ok(()));
    world.add_pending()?;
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
    world.add_pending()?;
    assert_eq!(world.rows()?.len(), 2);
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_committed_row_on_a_fork_child_is_verified_in_the_child_segment() -> TestResult {
    let mut world = World::new()?;
    let (child, first) = world.fork_child()?;
    assert!(World::committed(
        &world.revoke(&world.request_on(child, first))?
    ));
    assert_eq!(world.verify(), Ok(()));
    world.move_fence()?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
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
        format!("{JOURNAL} timeline_id = '{OTHER_ULID}'"),
        "UPDATE events SET event_type = 'consent.granted.v1' WHERE seq = 2".to_owned(),
        "UPDATE events SET payload = x'00' WHERE seq = 2".to_owned(),
        format!("UPDATE events SET entity_id = '{OTHER_ULID}' WHERE seq = 2"),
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
    world.unconfirm_event()?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn every_frozen_lifecycle_code_verifies() -> TestResult {
    for lifecycle in 2..=6 {
        assert_eq!(frozen_verdict(lifecycle)?, Ok(()), "{lifecycle}");
    }
    Ok(())
}

#[test]
fn a_b6_row_that_does_not_parse_fails_closed_for_an_undamaged_row() -> TestResult {
    for lifecycle in [1, 7, 9] {
        assert_eq!(
            malformed_verdict(lifecycle)?,
            Err(Refusal::InventoryIncomplete),
            "{lifecycle}"
        );
    }
    Ok(())
}

#[test]
fn a_b6_row_with_a_short_request_id_fails_closed_for_an_undamaged_row() -> TestResult {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    world.raw(&format!(
        "{} VALUES ('{}', zeroblob(16), 2)",
        World::FENCE_INSERT,
        world.own_timeline()
    ))?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    Ok(())
}

#[test]
fn a_malformed_b6_row_beside_a_valid_one_fails_closed() -> TestResult {
    let (world, _) = World::revoked()?;
    world.unconfirm_event()?;
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.verify(), Ok(()));
    world.raw(&format!(
        "{} VALUES ('{}', randomblob(32), 9)",
        World::FENCE_INSERT,
        world.own_timeline()
    ))?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    Ok(())
}

#[test]
fn a_b6_row_of_another_timeline_does_not_freeze_this_one() -> TestResult {
    let (world, _) = World::revoked()?;
    world.unconfirm_event()?;
    world.freeze(OTHER_ULID, 2)?;
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn a_timeline_the_gate_freezes_without_a_b6_row_is_an_incomplete_inventory() -> TestResult {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    let gate = world.store.erasure_gate.clone().ok_or("no gate")?;
    gate.freeze_timeline_for_test(world.timeline);
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    world.unconfirm_event()?;
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn an_abort_check_runs_under_the_gate_too() -> TestResult {
    let (world, _) = World::revoked()?;
    world.raw(&format!(
        "{JOURNAL} state = 3, event_id = NULL, abort_reason = 1;
         UPDATE events SET payload = x'00' WHERE seq = 2"
    ))?;
    assert_eq!(world.verify(), Ok(()));
    let gate = world.store.erasure_gate.clone().ok_or("no gate")?;
    gate.freeze_timeline_for_test(world.timeline);
    assert_eq!(world.verify(), Err(Refusal::InventoryIncomplete));
    Ok(())
}

#[test]
fn an_unbound_gate_never_begins_the_readback() -> TestResult {
    let (mut world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    world.store = world.store.without_erasure_gate();
    assert_eq!(world.verify(), Err(Refusal::RetryBoundExhausted));
    Ok(())
}

#[test]
fn a_data_version_that_moved_inside_the_transaction_never_begins_the_readback() -> TestResult {
    let (mut world, _) = World::revoked()?;
    let gate = world.store.validated_erasure_gate()?;
    let readback = |world: &World| {
        run_transaction(&world.store.conn, |conn| {
            world.store.readback(conn, &gate, world.g1)
        })
    };
    assert!(readback(&world).is_ok());
    world.store.erasure_inventory_data_version += 1;
    assert!(matches!(readback(&world), Err(Attempt::NeverBegan)));
    Ok(())
}

#[test]
fn a_row_of_an_earlier_generation_verifies_after_the_lease_moves_on() -> TestResult {
    let (world, _) = World::revoked()?;
    commit_generation(&world.store, 2)?;
    assert_eq!(
        world
            .store
            .verify_consent_revocation_journal(world.g2, &mut no_sleep),
        Ok(())
    );
    Ok(())
}

#[test]
fn a_pending_row_with_terminal_fields_is_corrupt() -> TestResult {
    let event = format!("{JOURNAL} event_id = '{OTHER_ULID}'");
    let abort = format!("{JOURNAL} abort_reason = 1");
    for damage in [event, abort] {
        assert_eq!(pending_damaged(&damage)?, Err(Refusal::Corrupt), "{damage}");
    }
    Ok(())
}

#[test]
fn a_second_pending_row_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    world.add_pending()?;
    assert_eq!(world.verify(), Ok(()));
    world.raw(
        "DROP INDEX consent_revocation_single_pending;
         INSERT INTO consent_revocation_journal (journal_seq, operation_id, generation,
             timeline_id, subject_id, grantee_id, grant_seq, requested_fence,
             binding_digest, state, abort_reason, event_id)
         SELECT journal_seq + 10, randomblob(16), generation, timeline_id,
             subject_id, grantee_id, grant_seq, requested_fence, binding_digest, state,
             abort_reason, event_id
         FROM consent_revocation_journal LIMIT 1",
    )?;
    assert_eq!(world.rows()?.len(), 2);
    assert_eq!(world.verify(), Err(Refusal::Corrupt));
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
fn step_3_runs_before_step_4_for_an_unverified_newer_row() -> TestResult {
    assert_eq!(
        damaged(&format!(
            "{JOURNAL} generation = 2, requested_fence = requested_fence + 1"
        ))?,
        Err(Refusal::InventoryIncomplete)
    );
    Ok(())
}

#[test]
fn an_aborted_row_whose_revocation_event_exists_is_corrupt() -> TestResult {
    let aborted = format!("{JOURNAL} state = 3, event_id = NULL, abort_reason = 1");
    assert_eq!(damaged(&aborted)?, Err(Refusal::Corrupt));
    Ok(())
}

#[test]
fn a_frozen_timeline_skips_the_abort_contradiction_event_read() -> TestResult {
    let (world, _) = World::revoked()?;
    world.raw(&format!(
        "{JOURNAL} state = 3, event_id = NULL, abort_reason = 1"
    ))?;
    assert_eq!(world.verify(), Err(Refusal::Corrupt));
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.verify(), Ok(()));
    Ok(())
}

#[test]
fn an_aborted_row_that_no_revocation_event_contradicts_verifies() -> TestResult {
    let aborted = format!("{JOURNAL} state = 3, event_id = NULL, abort_reason = 1");
    assert_eq!(damaged(&aborted)?, Err(Refusal::Corrupt));
    // The grant sits at the requested fence: another Event type.
    let other_event = "UPDATE events SET event_type = 'consent.granted.v1' WHERE seq = 2";
    // The revocation Event is there with a payload the row's binding does not match.
    let other_payload = "UPDATE events SET payload = x'00' WHERE seq = 2";
    // The head has not reached the requested fence.
    let no_event = "DELETE FROM events WHERE seq = 2";
    for event in [other_event, other_payload, no_event] {
        let damage = format!("{aborted}; {event}");
        assert_eq!(damaged(&damage)?, Ok(()), "{damage}");
    }
    Ok(())
}

const ZERO_DIGEST: &str = "UPDATE consent_revocation_journal SET binding_digest = zeroblob(32)";

/// The verdicts before and after the row's binding digest is zeroed.
fn zeroed_digest(world: &World) -> Result<(Verdict, Verdict), Failure> {
    let before = world.verify();
    world.raw(ZERO_DIGEST)?;
    Ok((before, world.verify()))
}

#[test]
fn a_frozen_committed_row_with_a_foreign_digest_is_corrupt() -> TestResult {
    let (world, _) = World::revoked()?;
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(zeroed_digest(&world)?, (Ok(()), Err(Refusal::Corrupt)));
    Ok(())
}

#[test]
fn an_aborted_row_with_a_foreign_digest_is_corrupt() -> TestResult {
    let aborted = format!(
        "{JOURNAL} state = 3, event_id = NULL, abort_reason = 1;
         UPDATE events SET payload = x'00' WHERE seq = 2"
    );
    let (world, _) = World::revoked()?;
    world.raw(&aborted)?;
    assert_eq!(zeroed_digest(&world)?, (Ok(()), Err(Refusal::Corrupt)));
    let (frozen, _) = World::revoked()?;
    frozen.raw(&aborted)?;
    frozen.freeze(&frozen.own_timeline(), 2)?;
    assert_eq!(zeroed_digest(&frozen)?, (Ok(()), Err(Refusal::Corrupt)));
    Ok(())
}

#[test]
fn a_pending_row_with_a_foreign_digest_is_corrupt() -> TestResult {
    let mut world = World::new()?;
    world.add_pending()?;
    assert_eq!(zeroed_digest(&world)?, (Ok(()), Err(Refusal::Corrupt)));
    Ok(())
}

#[test]
fn a_third_row_is_corrupt() -> TestResult {
    let (mut world, _) = World::revoked()?;
    world.add_pending()?;
    assert_eq!(world.verify(), Ok(()));
    world.raw(
        "INSERT INTO consent_revocation_journal (journal_seq, operation_id, generation,
             timeline_id, subject_id, grantee_id, grant_seq, requested_fence,
             binding_digest, state, abort_reason, event_id)
         SELECT journal_seq + 10, randomblob(16), generation, timeline_id,
             subject_id, grantee_id, grant_seq, requested_fence, binding_digest, state,
             abort_reason, event_id
         FROM consent_revocation_journal LIMIT 1",
    )?;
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
fn a_row_with_a_negative_value_or_a_short_digest_is_corrupt() -> TestResult {
    assert_eq!(damaged(&format!("{JOURNAL} state = state"))?, Ok(()));
    for assignment in [
        "generation = -1",
        "generation = 0",
        "grant_seq = -1",
        "grant_seq = 0",
        "requested_fence = -2",
        "requested_fence = 0",
        "binding_digest = zeroblob(31)",
    ] {
        assert_eq!(
            damaged(&format!("{JOURNAL} {assignment}"))?,
            Err(Refusal::Corrupt),
            "{assignment}"
        );
    }
    Ok(())
}

#[test]
fn a_stale_generation_is_fenced() -> TestResult {
    let (world, _) = World::revoked()?;
    assert_eq!(world.verify(), Ok(()));
    assert_eq!(
        world
            .store
            .verify_consent_revocation_journal(generation(2)?, &mut no_sleep),
        Err(super::LEASED)
    );
    Ok(())
}

#[test]
fn an_empty_journal_names_no_timeline() -> TestResult {
    let world = World::new()?;
    assert_eq!(world.journal_timelines(), Ok(Vec::new()));
    Ok(())
}

#[test]
fn rows_on_one_timeline_name_it_once() -> TestResult {
    let (mut world, _) = World::revoked()?;
    world.add_pending()?;
    assert_eq!(world.rows()?.len(), 2);
    assert_eq!(world.journal_timelines(), Ok(vec![world.timeline]));
    Ok(())
}

#[test]
fn rows_on_two_timelines_name_both_in_row_order() -> TestResult {
    let mut world = World::new()?;
    let (child, first) = world.fork_child()?;
    assert!(World::committed(
        &world.revoke(&world.request_on(child, first))?
    ));
    let grant_seq = world.grant()?;
    world.intent(&world.request(grant_seq))?;
    assert_eq!(world.journal_timelines(), Ok(vec![child, world.timeline]));
    Ok(())
}

#[test]
fn a_frozen_timeline_is_not_named() -> TestResult {
    let mut world = World::new()?;
    let (child, first) = world.fork_child()?;
    assert!(World::committed(
        &world.revoke(&world.request_on(child, first))?
    ));
    let grant_seq = world.grant()?;
    world.intent(&world.request(grant_seq))?;
    world.freeze(&child.to_string(), 2)?;
    assert_eq!(world.journal_timelines(), Ok(vec![world.timeline]));
    world.freeze(&world.own_timeline(), 2)?;
    assert_eq!(world.journal_timelines(), Ok(Vec::new()));
    Ok(())
}

#[test]
fn a_malformed_b6_row_fails_the_listing_closed() -> TestResult {
    let (world, _) = World::revoked()?;
    world.freeze_out_of_range(&world.own_timeline(), 7)?;
    assert_eq!(world.journal_timelines(), Err(Refusal::Corrupt));
    Ok(())
}

#[test]
fn a_stale_generation_is_fenced_from_the_listing() -> TestResult {
    let (world, _) = World::revoked()?;
    assert_eq!(
        world
            .store
            .consent_revocation_journal_timelines(generation(2)?, &mut no_sleep),
        Err(super::LEASED)
    );
    Ok(())
}

#[test]
fn a_third_row_fails_the_listing_closed() -> TestResult {
    let (mut world, _) = World::revoked()?;
    world.add_pending()?;
    assert_eq!(world.journal_timelines(), Ok(vec![world.timeline]));
    world.raw(
        "INSERT INTO consent_revocation_journal (journal_seq, operation_id, generation,
             timeline_id, subject_id, grantee_id, grant_seq, requested_fence,
             binding_digest, state, abort_reason, event_id)
         SELECT journal_seq + 10, randomblob(16), generation, timeline_id,
             subject_id, grantee_id, grant_seq, requested_fence, binding_digest, state,
             abort_reason, event_id
         FROM consent_revocation_journal LIMIT 1",
    )?;
    assert_eq!(world.journal_timelines(), Err(Refusal::Corrupt));
    Ok(())
}
