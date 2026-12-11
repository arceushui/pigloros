use super::{bump_lease, no_sleep, Failure, Refusal, TestResult, World, LEASED};
use crate::sqlite::consent_revocation_coordinator::PendingConsentRevocationV1 as Pending;

fn restamped_row(world: &World) -> Result<Option<Pending>, Refusal> {
    world
        .store
        .restamp_pending_consent_revocation_row(world.g2, &mut no_sleep)
}

fn pending_world() -> Result<(World, Pending), Failure> {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, requested_fence) = world.intent(&request)?;
    Ok((
        world,
        Pending {
            operation_id,
            request,
            requested_fence,
        },
    ))
}

#[test]
fn a_restart_gets_the_restamped_row_with_its_session_and_fence() -> TestResult {
    let (world, pending) = pending_world()?;
    bump_lease(&world)?;
    assert_eq!(restamped_row(&world), Ok(Some(pending)));
    Ok(())
}

#[test]
fn a_journal_without_a_pending_row_gives_none() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    assert!(World::committed(&world.revoke(&world.request(grant_seq))?));
    bump_lease(&world)?;
    assert_eq!(restamped_row(&world), Ok(None));
    Ok(())
}

#[test]
fn the_row_is_fenced_by_the_lease_generation() -> TestResult {
    let (world, _) = pending_world()?;
    assert_eq!(restamped_row(&world), Err(LEASED));
    Ok(())
}
