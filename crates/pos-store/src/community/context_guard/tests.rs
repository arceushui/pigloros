//! The latch and the guard through the domain's public entry.

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;

use super::super::MemoryCommunityDomainV1;
use crate::memory::MemoryStore;
use crate::trusted_clock::MemoryTrustedClockAuthorityV1;

fn domain() -> Result<MemoryCommunityDomainV1, Error> {
    MemoryCommunityDomainV1::new(
        MemoryStore::new(),
        [1; 16],
        MemoryTrustedClockAuthorityV1::new(),
    )
}

#[test]
fn an_idle_context_admits_one_call_at_a_time() -> Result<(), Error> {
    let domain = domain()?;
    let first = domain.enter_context()?;
    assert_eq!(domain.enter_context().err(), Some(Error::OperationActive));
    drop(first);
    assert!(domain.enter_context().is_ok());
    Ok(())
}

#[test]
fn dropping_a_call_ends_it() -> Result<(), Error> {
    let domain = domain()?;
    drop(domain.enter_context()?);
    drop(domain.enter_context()?);
    assert!(domain.enter_context().is_ok());
    Ok(())
}

#[test]
fn a_latched_context_gives_17_to_every_later_call() -> Result<(), Error> {
    let domain = domain()?;
    domain.enter_context()?.latch();
    for _ in 0..2 {
        assert_eq!(domain.enter_context().err(), Some(Error::ContextClosed));
    }
    Ok(())
}

#[test]
fn the_latch_survives_the_drop_of_its_call() -> Result<(), Error> {
    let domain = domain()?;
    let call = domain.enter_context()?;
    call.latch();
    drop(call);
    assert_eq!(domain.enter_context().err(), Some(Error::ContextClosed));
    Ok(())
}

#[test]
fn closed_beats_active() -> Result<(), Error> {
    let domain = domain()?;
    let call = domain.enter_context()?;
    assert_eq!(domain.enter_context().err(), Some(Error::OperationActive));
    call.latch();
    assert_eq!(domain.enter_context().err(), Some(Error::ContextClosed));
    Ok(())
}

#[test]
fn a_latch_closes_only_its_own_context() -> Result<(), Error> {
    let (closed, open) = (domain()?, domain()?);
    closed.enter_context()?.latch();
    assert!(open.enter_context().is_ok());
    Ok(())
}

#[test]
fn a_call_that_claims_a_latched_idle_context_gives_17_and_leaves_it_idle() -> Result<(), Error> {
    let domain = domain()?;
    let call = domain.enter_context()?;
    call.latch();
    drop(call);
    for _ in 0..3 {
        assert_eq!(domain.enter_context().err(), Some(Error::ContextClosed));
    }
    Ok(())
}
