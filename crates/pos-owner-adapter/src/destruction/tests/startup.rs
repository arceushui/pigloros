#![cfg(any(test, feature = "test-support"))]
//! The destruction resume as the last startup step of the owner root.

use super::*;

#[test]
fn a_pending_destruction_is_resumed_to_completion_at_the_next_start() -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger(&[(1, 1)])?;

    assert_eq!(world.restart()?, None);

    world.expect_destroyed(1, 1)?;
    assert!(world.files()?.is_empty());
    assert_eq!(world.ledger_epochs()?, Vec::<u64>::new());
    Ok(())
}

#[test]
fn a_failing_identity_blocks_neither_the_start_nor_another_identity() -> TestResult {
    let mut world = World::open(|store| {
        pend(store, 1, 1)?;
        pend(store, 2, 1)
    })?;
    world.stage_wrap(1, 1)?;
    world.start((1, 1), WRAP, &FAKE_IDENTITY)?;
    world.stage_all(2, 1)?;
    world.set_ledger(&[(2, 1)])?;

    assert_eq!(world.restart()?, None);

    world.expect_pending(1, 1)?;
    world.expect_destroyed(2, 1)?;
    assert_eq!(world.files()?.len(), 1);
    Ok(())
}

fn refused_untouched(sql: &str, refusal: OwnerRootErrorV1) -> TestResult {
    let mut world = pending_one()?;
    world.stage_all(1, 1)?;
    world.set_ledger_bytes(b"not a ledger")?;
    let before = world.registry_state()?;

    assert_eq!(world.restart_after(sql)?, Some(refusal));

    assert_eq!(world.files()?.len(), 2);
    assert_eq!(world.ledger_bytes()?, b"not a ledger");
    assert_eq!(world.registry_state()?, before);
    Ok(())
}

#[test]
fn a_refused_ledger_admission_refuses_readiness_and_deletes_nothing() -> TestResult {
    refused_untouched("", OwnerRootErrorV1::InterfaceUnavailable)
}

#[test]
fn an_unreadable_fence_table_refuses_readiness_and_deletes_nothing() -> TestResult {
    refused_untouched(
        "DROP TABLE erasure_fence_rows",
        OwnerRootErrorV1::ErasureFenceUnreadable,
    )
}
