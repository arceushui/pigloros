//! The ports the erasure host lends for one counterfactual command.

use std::collections::HashSet;

use pos_core::{
    CoreError, CounterfactualDependencyReadPortV1, CounterfactualStorePortV1, Event,
    EventReadBounds, EventStore, FactualPrefixReadPortV1, SeqRange, Timeline, TimelineId,
    TimelineMeta,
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

/// The value port of a host that holds no Intervention value.
///
/// A Tick that delivers an Intervention through it is refused, so it serves a
/// caller whose stager declares no Intervention target.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NoInterventionValuesV1;

impl CounterfactualInterventionValueReadPortV1 for NoInterventionValuesV1 {
    fn value_bytes(&self, _value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(None)
    }
}

/// Return one Timeline's Fork ancestry over the read port, nearest first.
///
/// It follows [`TimelineMeta::fork_point`] parents from `timeline` to a root,
/// as `pos_core::fork_ancestry` does over a full Event Store.
///
/// # Errors
/// Returns [`CoreError::TimelineNotFound`] for an absent member,
/// [`CoreError::Storage`] when the parent links form a cycle, or the port's
/// own read error.
pub fn fork_ancestry_over<P: CounterfactualEventReadPortV1 + ?Sized>(
    port: &P,
    timeline: TimelineId,
) -> Result<Vec<TimelineMeta>, CoreError> {
    let mut ancestry: Vec<TimelineMeta> = Vec::new();
    let mut visited: HashSet<TimelineId> = HashSet::new();
    let mut next = Some(timeline);
    while let Some(member) = next {
        if !visited.insert(member) {
            return Err(CoreError::Storage(format!(
                "fork ancestry contains a cycle at timeline {member}"
            )));
        }
        let meta = port
            .get_timeline(member)
            .and_then(|found| found.ok_or(CoreError::TimelineNotFound(member)))?
            .meta;
        next = meta.fork_point.map(|(parent, _)| parent);
        ancestry.push(meta);
    }
    Ok(ancestry)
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

    struct Table(Vec<Timeline>);

    impl CounterfactualEventReadPortV1 for Table {
        fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            Ok(self.0.iter().find(|found| found.meta.id == id).cloned())
        }

        fn read_bounded(
            &self,
            _: TimelineId,
            _: SeqRange,
            _: EventReadBounds,
        ) -> Result<Vec<Event>, CoreError> {
            Err(CoreError::Storage("unused read".to_owned()))
        }
    }

    fn member(parent: Option<TimelineId>) -> Timeline {
        let mut meta = TimelineMeta::root("member");
        meta.fork_point = parent.map(|id| (id, Seq::from_u64(2)));
        Timeline::new(meta)
    }

    fn ids(ancestry: Result<Vec<TimelineMeta>, CoreError>) -> Option<Vec<TimelineId>> {
        ancestry
            .ok()
            .map(|chain| chain.iter().map(|meta| meta.id).collect())
    }

    #[test]
    fn a_fork_chain_is_listed_nearest_first() {
        let root = member(None);
        let middle = member(Some(root.meta.id));
        let leaf = member(Some(middle.meta.id));
        let want = vec![leaf.meta.id, middle.meta.id, root.meta.id];
        let table = Table(vec![root, middle, leaf.clone()]);
        assert_eq!(ids(fork_ancestry_over(&table, leaf.meta.id)), Some(want));
    }

    #[test]
    fn a_root_is_its_own_ancestry() {
        let root = member(None);
        let id = root.meta.id;
        assert_eq!(
            ids(fork_ancestry_over(&Table(vec![root]), id)),
            Some(vec![id])
        );
    }

    #[test]
    fn an_absent_member_is_not_found() {
        let leaf = member(Some(TimelineId::new()));
        let id = leaf.meta.id;
        let gone = leaf.meta.fork_point.map(|(parent, _)| parent);
        let error = fork_ancestry_over(&Table(vec![leaf]), id).err();
        assert_eq!(
            error.map(|found| found.to_string()),
            gone.map(|parent| CoreError::TimelineNotFound(parent).to_string())
        );
    }

    #[test]
    fn a_cycle_is_a_storage_error() {
        let mut first = member(None);
        let mut second = member(Some(first.meta.id));
        first.meta.fork_point = Some((second.meta.id, Seq::from_u64(1)));
        second.meta.fork_point = Some((first.meta.id, Seq::from_u64(1)));
        let id = first.meta.id;
        let error = fork_ancestry_over(&Table(vec![first, second]), id).err();
        assert_eq!(
            error.map(|found| found.to_string()),
            Some(
                CoreError::Storage(format!("fork ancestry contains a cycle at timeline {id}"))
                    .to_string()
            )
        );
    }

    #[test]
    fn a_failed_read_is_returned() {
        struct Failing;
        impl CounterfactualEventReadPortV1 for Failing {
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Err(CoreError::Storage("down".to_owned()))
            }
            fn read_bounded(
                &self,
                _: TimelineId,
                _: SeqRange,
                _: EventReadBounds,
            ) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("down".to_owned()))
            }
        }
        let error = fork_ancestry_over(&Failing, TimelineId::new()).err();
        assert_eq!(
            error.map(|found| found.to_string()),
            Some(CoreError::Storage("down".to_owned()).to_string())
        );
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
