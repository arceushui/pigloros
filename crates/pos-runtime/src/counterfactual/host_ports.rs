//! The ports the erasure host lends for one counterfactual command.

use pos_core::{
    CoreError, CounterfactualDependencyReadPortV1, CounterfactualStorePortV1, Event,
    EventReadBounds, EventStore, FactualPrefixReadPortV1, SeqRange, Timeline, TimelineId,
};
use pos_store::ClassifiedCounterfactualStorePortV1;

/// The two Event Store reads the counterfactual coordinator makes.
///
/// It carries no write, so a holder cannot append, fork, or create a Timeline.
pub trait CounterfactualEventReadPortV1 {
    /// Get a Timeline's metadata; `Ok(None)` when it does not exist.
    ///
    /// # Errors
    /// Returns the store's error, as [`EventStore::get_timeline`] does.
    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError>;

    /// Read the Events of `range` within `bounds`.
    ///
    /// # Errors
    /// Returns the store's error, as [`EventStore::read_bounded`] does.
    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError>;
}

impl<T: EventStore + ?Sized> CounterfactualEventReadPortV1 for T {
    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
        EventStore::get_timeline(self, id)
    }

    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        EventStore::read_bounded(self, timeline, range, bounds)
    }
}

/// The read that resolves the bytes of an Intervention value by its digest.
///
/// It carries no write and no way to enumerate the values a host holds.
pub trait CounterfactualInterventionValueReadPortV1 {
    /// The canonical value bytes whose digest is `value_digest`; `Ok(None)`
    /// when the host holds none.
    ///
    /// # Errors
    /// Returns the host's error when the read itself fails.
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError>;
}

/// Every port a counterfactual coordinator command needs, lent as one object.
pub trait CounterfactualHostPortsV1:
    Send
    + CounterfactualEventReadPortV1
    + CounterfactualStorePortV1
    + ClassifiedCounterfactualStorePortV1
    + FactualPrefixReadPortV1
    + CounterfactualDependencyReadPortV1
{
}

impl<T> CounterfactualHostPortsV1 for T where
    T: Send
        + CounterfactualEventReadPortV1
        + CounterfactualStorePortV1
        + ClassifiedCounterfactualStorePortV1
        + FactualPrefixReadPortV1
        + CounterfactualDependencyReadPortV1
{
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::Arc;

    use pos_core::{CanonicalBytes, EntityId, ErasureContainmentGateV1, Kind, Seq};
    use pos_store::memory::MemoryStore;
    use pos_store::sqlite::SqliteStore;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn seeded<S: EventStore>(mut store: S) -> Result<(S, TimelineId), CoreError> {
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store.create_timeline("read-port")?.id();
        let drafts: Vec<pos_core::EventDraft> = (1..=3_u8)
            .map(|value| {
                pos_core::EventDraft::new(
                    EntityId::new(),
                    Kind::new("read.port"),
                    CanonicalBytes::from_vec(vec![value]),
                )
            })
            .collect();
        store.append(timeline, &drafts)?;
        Ok((store, timeline))
    }

    fn assert_forwards<S: EventStore>(store: &S, timeline: TimelineId) {
        let bounds = EventReadBounds::new(1_024, 64, 8, 16);
        let range = SeqRange::from_seq(Seq::from_u64(1));
        let known = CounterfactualEventReadPortV1::get_timeline(store, timeline);
        assert_eq!(
            format!("{known:?}"),
            format!("{:?}", EventStore::get_timeline(store, timeline))
        );
        let found = known.ok().flatten().map(|found| found.id());
        assert_eq!(found, Some(timeline));
        let missing = CounterfactualEventReadPortV1::get_timeline(store, TimelineId::new());
        assert_eq!(missing.ok().map(|found| found.is_none()), Some(true));
        let read = CounterfactualEventReadPortV1::read_bounded(store, timeline, range, bounds);
        assert_eq!(
            format!("{read:?}"),
            format!(
                "{:?}",
                EventStore::read_bounded(store, timeline, range, bounds)
            )
        );
        let payloads = read.ok().map(|events| {
            events
                .iter()
                .map(|event| event.payload.as_slice().to_vec())
                .collect::<Vec<_>>()
        });
        assert_eq!(payloads, Some(vec![vec![1], vec![2], vec![3]]));
    }

    #[test]
    fn the_read_port_returns_what_the_memory_store_returns() -> TestResult {
        let (store, timeline) = seeded(MemoryStore::new())?;
        assert_forwards(&store, timeline);
        Ok(())
    }

    #[test]
    fn the_read_port_returns_what_the_sqlite_store_returns() -> TestResult {
        let (store, timeline) = seeded(SqliteStore::open_in_memory()?)?;
        assert_forwards(&store, timeline);
        Ok(())
    }

    struct OneValue([u8; 32], Vec<u8>);

    impl CounterfactualInterventionValueReadPortV1 for OneValue {
        fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
            Ok((*value_digest == self.0).then(|| self.1.clone()))
        }
    }

    #[test]
    fn the_value_read_port_is_callable_as_an_object() -> TestResult {
        let port: &dyn CounterfactualInterventionValueReadPortV1 = &OneValue([4; 32], vec![9, 1]);
        assert_eq!(port.value_bytes(&[4; 32])?, Some(vec![9, 1]));
        assert_eq!(port.value_bytes(&[5; 32])?, None);
        Ok(())
    }
}
