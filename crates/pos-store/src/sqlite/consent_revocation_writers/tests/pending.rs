use super::{Operation, Refusal, TestResult, World};

#[test]
fn the_pending_row_reports_its_session_and_fence() -> TestResult {
    let mut world = World::new()?;
    let grant_seq = world.grant()?;
    let request = world.request(grant_seq);
    let (operation_id, fence) = world.intent(&request)?;
    assert_eq!(
        world.store.pending_consent_revocation(operation_id),
        Ok((request, fence))
    );
    Ok(())
}

#[test]
fn an_unknown_or_finished_row_is_not_pending() -> TestResult {
    let mut world = World::new()?;
    let append = world.pending_append()?;
    let operation_id = append.operation_id;
    assert!(World::committed(&world.append_as(&append, world.g1)));
    assert_eq!(
        world.store.pending_consent_revocation(operation_id),
        Err(Refusal::UnknownOperation)
    );
    assert_eq!(
        world
            .store
            .pending_consent_revocation(Operation::from_bytes([9; 16])),
        Err(Refusal::UnknownOperation)
    );
    Ok(())
}
