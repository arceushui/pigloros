//! The sealed columns of the receipt and counterfactual rows in `SQLite`.
//!
//! A row keeps the columns that hold content in one column, `sealed`, and
//! names the key that seals it in `key_person` and `key_epoch`. A reader takes
//! the key from those two columns, and a writer from the row's Timeline.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash as StdHash;
use std::rc::Rc;

use pos_core::counterfactual_dependency::{decode_row_values_v1, encode_row_values_v1};
use pos_core::{
    CoreError, CounterfactualStoreErrorV1, PersonRecordRefV1, PersonTickRefV1, PersonTickRowRefV1,
    TimelineId,
};
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use super::Staged;
use crate::person_seal::{
    PersonKeyAtV1, PersonSealerV1, PersonStoreKeyV1, PersonStoreTickOpenerV1,
};
use crate::sqlite::{parse_entity_id, SqliteStore};

/// The `key_person` and `key_epoch` values of a row.
pub(in crate::sqlite) type KeyColumnsV1 = (Option<String>, Option<i64>);

/// The values that rows written under `key` get in `key_person` and
/// `key_epoch`.
pub(in crate::sqlite) fn key_columns(key: &PersonStoreKeyV1) -> KeyColumnsV1 {
    key.at()
        .map(|at| {
            let epoch = i64::try_from(at.epoch).unwrap_or(i64::MAX);
            (at.person.to_string(), epoch)
        })
        .unzip()
}

/// The key that the stored `key_person` and `key_epoch` values name.
fn stored_key_at(columns: &KeyColumnsV1) -> Result<Option<PersonKeyAtV1>, CoreError> {
    let unusable = || CoreError::Storage("a stored row's key columns are corrupt".to_owned());
    match columns {
        (None, None) => Ok(None),
        (Some(person), Some(epoch)) => parse_entity_id(person).and_then(|person| {
            u64::try_from(*epoch)
                .map(|epoch| Some(PersonKeyAtV1 { person, epoch }))
                .map_err(|_| unusable())
        }),
        _ => Err(unusable()),
    }
}

/// The key of a stored row of `timeline`. A row whose columns don't name the
/// Timeline's key is refused.
pub(in crate::sqlite) fn stored_row_key(
    sealer: &PersonSealerV1,
    conn: &Connection,
    timeline: TimelineId,
    columns: &KeyColumnsV1,
) -> Result<PersonStoreKeyV1, CoreError> {
    stored_key_at(columns).and_then(|at| sealer.sqlite_stored_key(conn, timeline, at))
}

/// Seal the values of one row as its record, with a new salt.
pub(in crate::sqlite) fn seal_values(
    key: &PersonStoreKeyV1,
    record: &PersonRecordRefV1<'_>,
    values: &[&[u8]],
) -> Result<Vec<u8>, CoreError> {
    key.seal_record(record, &encode_row_values_v1(values))
}

/// The `N` values that `opened` holds. Bytes that don't open under the row's
/// key, or that don't hold `N` values, are a corrupt row.
fn row_values<const N: usize>(
    opened: Result<Zeroizing<Vec<u8>>, CoreError>,
) -> Result<[Vec<u8>; N], CounterfactualStoreErrorV1> {
    opened
        .ok()
        .and_then(|values| decode_row_values_v1(&values))
        .ok_or(CounterfactualStoreErrorV1::CorruptState)
}

/// The `N` values of one row's record.
pub(in crate::sqlite) fn open_values<const N: usize>(
    key: &PersonStoreKeyV1,
    record: &PersonRecordRefV1<'_>,
    stored: &[u8],
) -> Result<[Vec<u8>; N], CounterfactualStoreErrorV1> {
    row_values(key.open_record(record, stored))
}

/// The `N` values of one node or edge row of a Tick's record.
pub(super) fn open_tick_values<const N: usize>(
    tick: &OpenTickV1,
    row: &PersonTickRowRefV1<'_>,
    stored: &[u8],
) -> Result<[Vec<u8>; N], CounterfactualStoreErrorV1> {
    row_values(tick.rows.open(row, stored))
}

/// The salt and key columns of one Tick's `_records` row.
const TICK_KEY_SQL: &str = "SELECT salt, key_person, key_epoch
     FROM counterfactual_dependency_records
     WHERE timeline_id = ?1 AND generation = ?2 AND record_tick = ?3";

/// The raw columns of [`TICK_KEY_SQL`].
type TickKeyRowV1 = (Option<Vec<u8>>, Option<String>, Option<i64>);

/// What opens the node and edge rows of one Tick's record.
pub(in crate::sqlite) struct OpenTickV1 {
    /// The key of the record's fixed columns.
    pub(in crate::sqlite) key: PersonStoreKeyV1,
    /// The opener of the record's sealed rows.
    pub(in crate::sqlite) rows: PersonStoreTickOpenerV1,
}

/// Values made once in a read and shared by it.
type CacheV1<K, V> = RefCell<HashMap<K, Rc<V>>>;

fn cached<K: Clone + Eq + StdHash, V, E>(
    cache: &CacheV1<K, V>,
    name: &K,
    make: impl FnOnce() -> Result<V, E>,
) -> Result<Rc<V>, E> {
    let held = cache.borrow().get(name).cloned();
    held.map_or_else(
        || {
            make().map(|value| {
                let value = Rc::new(value);
                cache.borrow_mut().insert(name.clone(), Rc::clone(&value));
                value
            })
        },
        Ok,
    )
}

/// What one store command opens rows with. Each key and each Tick's opener is
/// made once.
pub(in crate::sqlite) struct SealedReadV1<'a> {
    pub(in crate::sqlite) conn: &'a Connection,
    sealer: PersonSealerV1,
    row_keys: CacheV1<(TimelineId, KeyColumnsV1), PersonStoreKeyV1>,
    timeline_keys: CacheV1<TimelineId, PersonStoreKeyV1>,
    ticks: CacheV1<(TimelineId, i64, i64), OpenTickV1>,
}

impl<'a> SealedReadV1<'a> {
    pub(in crate::sqlite) fn new(conn: &'a Connection, sealer: PersonSealerV1) -> Self {
        Self {
            conn,
            sealer,
            row_keys: RefCell::default(),
            timeline_keys: RefCell::default(),
            ticks: RefCell::default(),
        }
    }

    /// The key of a stored row of `timeline` with these key columns.
    pub(in crate::sqlite) fn row_key(
        &self,
        timeline: TimelineId,
        columns: &KeyColumnsV1,
    ) -> Result<Rc<PersonStoreKeyV1>, CoreError> {
        cached(&self.row_keys, &(timeline, columns.clone()), || {
            stored_row_key(&self.sealer, self.conn, timeline, columns)
        })
    }

    /// The key that a Timeline's rows are written and searched under.
    pub(in crate::sqlite) fn timeline_key(
        &self,
        timeline: TimelineId,
    ) -> Result<Rc<PersonStoreKeyV1>, CoreError> {
        cached(&self.timeline_keys, &timeline, || {
            self.sealer.sqlite_timeline_key(self.conn, timeline)
        })
    }

    /// What opens the node and edge rows of the record of `record_tick`. A set
    /// without that record is corrupt.
    pub(in crate::sqlite) fn tick(
        &self,
        timeline: TimelineId,
        generation: i64,
        record_tick: i64,
    ) -> Staged<Rc<OpenTickV1>> {
        let name = (timeline, generation, record_tick);
        let held = self.ticks.borrow().get(&name).cloned();
        held.map_or_else(
            || {
                self.open_tick(timeline, generation, record_tick)
                    .map(|opened| {
                        opened.map(|tick| {
                            let tick = Rc::new(tick);
                            self.ticks.borrow_mut().insert(name, Rc::clone(&tick));
                            tick
                        })
                    })
            },
            |tick| Ok(Ok(tick)),
        )
    }

    fn open_tick(
        &self,
        timeline: TimelineId,
        generation: i64,
        record_tick: i64,
    ) -> Staged<OpenTickV1> {
        let found = self
            .conn
            .query_row(
                TICK_KEY_SQL,
                params![timeline.to_string(), generation, record_tick],
                |row| <TickKeyRowV1>::try_from(row),
            )
            .optional()
            .map_err(SqliteStore::into_storage_error);
        found.and_then(|row| {
            row.map_or(
                Ok(Err(CounterfactualStoreErrorV1::CorruptState)),
                |(salt, person, epoch)| {
                    let tick = PersonTickRefV1 {
                        timeline,
                        generation: tick_generation(generation),
                        tick: u64::try_from(record_tick).unwrap_or_default(),
                    };
                    let columns = (person, epoch);
                    stored_row_key(&self.sealer, self.conn, timeline, &columns).and_then(|key| {
                        key.open_tick(&tick, salt.as_deref())
                            .map(|rows| Ok(OpenTickV1 { key, rows }))
                    })
                },
            )
        })
    }
}

/// The generation that a Tick's rows are sealed under: a committed prefix,
/// which `SQLite` keeps as generation -1, is generation 0.
pub(in crate::sqlite) fn tick_generation(generation: i64) -> u64 {
    u64::try_from(generation).unwrap_or_default()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::Arc;

    use pos_core::counterfactual_store::test_fixtures::ok;
    use pos_core::{EntityId, ErasureContainmentGateV1, EventStore, TimelineMeta};

    use super::*;

    /// Every read of a counterfactual row takes its key here, so a row of an
    /// owned Timeline that names another key, or none, is refused.
    #[test]
    fn a_row_that_does_not_name_its_timelines_key_is_refused() {
        let mut store = ok(SqliteStore::open(":memory:"));
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        assert!(store.bind_erasure_gate(gate).is_ok());
        let person = EntityId::new();
        let meta = TimelineMeta::root_owned("owned", person);
        let owned = ok(store.create_timeline_with_meta(meta)).id();
        let read = SealedReadV1::new(&store.conn, store.sealer());
        let named = (Some(person.to_string()), Some(1));
        assert!(read.row_key(owned, &named).is_ok());
        assert!(read.row_key(TimelineId::new(), &(None, None)).is_ok());
        assert!(read.row_key(TimelineId::new(), &named).is_err());
        for columns in [
            (None, None),
            (Some(EntityId::new().to_string()), Some(1)),
            (Some(person.to_string()), Some(2)),
        ] {
            let refused = read.row_key(owned, &columns).map(drop);
            assert!(
                matches!(&refused, Err(CoreError::Storage(text))
                    if text == "a stored row does not name its Timeline's key"),
                "{columns:?} {refused:?}"
            );
        }
    }

    /// A row's key columns name the key it is written under, and only a whole,
    /// well-formed pair names one.
    #[test]
    fn key_columns_round_trip_and_refuse_a_partial_or_malformed_pair() {
        let store = ok(SqliteStore::open(":memory:"));
        let at = PersonKeyAtV1 {
            person: EntityId::new(),
            epoch: 3,
        };
        let key = ok(store.sealer().sqlite_row_key(&store.conn, Some(at)));
        let columns = key_columns(&key);
        assert_eq!(columns, (Some(at.person.to_string()), Some(3)));
        assert!(matches!(stored_key_at(&columns), Ok(Some(found)) if found == at));
        assert!(matches!(stored_key_at(&(None, None)), Ok(None)));
        let (person, epoch) = columns;
        for corrupt in [
            (person.clone(), None),
            (None, epoch),
            (Some("x".to_owned()), epoch),
            (person, Some(-1)),
        ] {
            assert!(stored_key_at(&corrupt).is_err(), "{corrupt:?}");
        }
    }
}
