use super::super::{ErasureExecutionHostV1, ErasureHostErrorV1};
use pos_core::{ErasureReferenceV1, TimelineId};
use pos_store::memory::MemoryStore;

fn memory_host() -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::recover_verified_empty(
        Box::new(MemoryStore::new().without_erasure_gate()),
        4,
    )
}

#[test]
fn a_memory_store_has_no_fence_rows() -> Result<(), ErasureHostErrorV1> {
    let mut host = memory_host()?;
    let mut sender = host.read_sender()?;
    assert_eq!(sender.timeline_has_fence_rows(TimelineId::new()), Ok(false));
    Ok(())
}

#[test]
fn a_stale_sender_is_refused() -> Result<(), ErasureHostErrorV1> {
    let mut host = memory_host()?;
    let mut sender = host.read_sender()?;
    sender.generation = ErasureReferenceV1::from_digest([1; 32]);
    assert_eq!(
        sender.timeline_has_fence_rows(TimelineId::new()),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
    Ok(())
}

#[test]
fn planting_a_row_in_a_memory_store_is_accepted() -> Result<(), ErasureHostErrorV1> {
    let mut host = memory_host()?;
    host.plant_fence_row_for_test(TimelineId::new(), 2)?;
    host.plant_malformed_fence_row_for_test(TimelineId::new(), 9)
}
