//! A person-key service that stops in the middle of a store command.
//!
//! The unit tests and the public tests include this one file; the items are
//! public so that no test crate sees them as unused.

use std::error::Error;
use std::fmt::Debug;
use std::rc::Rc;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, PoisonError,
};

use pos_core::{
    EntityId, PersonColumnV1, PersonEventHeaderV1, PersonKeyColumnV1, PersonKeyRefV1,
    PersonRecordRefV1, PersonRecordSaltV1, PersonSealErrorV1, PersonSealPortV1,
    PersonSealSessionV1, PersonTickReaderV1, PersonTickRefV1, PersonTickWriterV1, ResidentKeyRowV1,
};
use pos_store::memory::MemoryStore;
use pos_store::person_seal_test_support::TestPersonKeyServiceV1;
#[cfg(feature = "sqlite")]
use pos_store::sqlite::SqliteStore;
use zeroize::Zeroizing;

/// How many uses of the key service a command is tried with, at most.
const MAX_KEY_USES: usize = 512;

/// One sealing of rows: a row record's table and the integer columns of its
/// key, or `tick` and the generation of a Tick's rows.
pub type SealingV1 = (String, Vec<i64>);

/// The uses that the service still answers.
#[derive(Clone)]
struct BudgetV1 {
    left: Arc<AtomicUsize>,
    failure: PersonSealErrorV1,
    sealings: Arc<Mutex<Vec<SealingV1>>>,
}

impl BudgetV1 {
    fn take(&self) -> Result<(), PersonSealErrorV1> {
        self.left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .map(drop)
            .or(Err(self.failure))
    }

    fn note(&self, table: &str, key: Vec<i64>) {
        let held = self.sealings.lock();
        let mut sealings = held.unwrap_or_else(PoisonError::into_inner);
        sealings.push((table.to_owned(), key));
    }
}

/// A key service that answers a number of uses, of itself and of the sessions
/// it lends, and then fails every one.
pub struct FailingKeysV1(BudgetV1);

impl FailingKeysV1 {
    #[must_use]
    pub fn new(uses: usize, failure: PersonSealErrorV1) -> Self {
        let left = Arc::new(AtomicUsize::new(uses));
        let sealings = Arc::default();
        Self(BudgetV1 {
            left,
            failure,
            sealings,
        })
    }

    /// What the sessions of this service were asked to seal.
    #[must_use]
    pub fn sealings(&self) -> Vec<SealingV1> {
        let held = self.0.sealings.lock();
        held.unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl PersonSealPortV1 for FailingKeysV1 {
    fn person_key(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        row: Option<&ResidentKeyRowV1>,
    ) -> Result<PersonKeyRefV1, PersonSealErrorV1> {
        self.0
            .take()
            .and_then(|()| TestPersonKeyServiceV1.person_key(person, epoch, row))
    }

    fn lend(
        &self,
        key: &PersonKeyRefV1,
    ) -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1> {
        self.0
            .take()
            .and_then(|()| TestPersonKeyServiceV1.lend(key))
            .map(|session| {
                let session = FailingSessionV1 {
                    budget: self.0.clone(),
                    session: Rc::from(session),
                };
                Box::new(session) as Box<dyn PersonSealSessionV1>
            })
    }
}

/// A lent key that the service can take back at any use.
struct FailingSessionV1 {
    budget: BudgetV1,
    session: Rc<dyn PersonSealSessionV1>,
}

impl PersonSealSessionV1 for FailingSessionV1 {
    fn seal_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| self.session.seal_event(event, payload))
    }

    fn open_event(
        &self,
        event: &PersonEventHeaderV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| self.session.open_event(event, sealed))
    }

    fn seal_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonSealErrorV1> {
        let key = record.row_key.iter().filter_map(|column| match column {
            PersonKeyColumnV1::Integer(value) => Some(*value),
            PersonKeyColumnV1::Text(_) | PersonKeyColumnV1::Blob(_) => None,
        });
        self.budget.note(record.table, key.collect());
        self.budget
            .take()
            .and_then(|()| self.session.seal_record(record, values))
    }

    fn open_record(
        &self,
        record: &PersonRecordRefV1<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| self.session.open_record(record, sealed))
    }

    fn seal_column(
        &self,
        column: PersonColumnV1,
        digest: &[u8; 32],
    ) -> Result<[u8; 48], PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| self.session.seal_column(column, digest))
    }

    fn open_column(
        &self,
        column: PersonColumnV1,
        sealed: &[u8],
    ) -> Result<[u8; 32], PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| self.session.open_column(column, sealed))
    }

    fn room_request_mac(&self, digest: &[u8; 32]) -> Result<[u8; 32], PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| self.session.room_request_mac(digest))
    }

    fn seal_tick(
        &self,
        tick: &PersonTickRefV1,
    ) -> Result<Box<dyn PersonTickWriterV1 + '_>, PersonSealErrorV1> {
        let generation = i64::try_from(tick.generation).unwrap_or(i64::MAX);
        self.budget.note("tick", vec![generation]);
        self.budget
            .take()
            .and_then(|()| self.session.seal_tick(tick))
    }

    fn open_tick(
        self: Rc<Self>,
        tick: &PersonTickRefV1,
        salt: &PersonRecordSaltV1,
    ) -> Result<Box<dyn PersonTickReaderV1>, PersonSealErrorV1> {
        self.budget
            .take()
            .and_then(|()| Rc::clone(&self.session).open_tick(tick, salt))
    }
}

/// A store whose person-key service a test can change between two commands.
pub trait KeyedStoreV1 {
    fn set_keys(&mut self, service: Arc<dyn PersonSealPortV1>);
}

impl KeyedStoreV1 for MemoryStore {
    fn set_keys(&mut self, service: Arc<dyn PersonSealPortV1>) {
        self.set_person_keys(Some(service));
    }
}

#[cfg(feature = "sqlite")]
impl KeyedStoreV1 for SqliteStore {
    fn set_keys(&mut self, service: Arc<dyn PersonSealPortV1>) {
        self.set_person_keys(Some(service));
    }
}

/// [`fails_whole_with`] for a key service that is down.
///
/// # Panics
/// Panics if a failed run changed what `seen` reads.
///
/// # Errors
/// Returns the store error of `seen`, or an error if `run` never succeeds.
pub fn fails_whole<S, O, T, E>(
    store: &mut S,
    seen: impl Fn(&S) -> Result<O, Box<dyn Error>>,
    run: impl FnMut(&mut S) -> Result<T, E>,
) -> Result<(T, Vec<E>), Box<dyn Error>>
where
    S: KeyedStoreV1,
    O: PartialEq + Debug,
    E: Debug,
{
    fails_whole_with(store, PersonSealErrorV1::Unavailable, seen, run)
}

/// Run `run` with the key service failing at each of its uses in turn.
///
/// The service fails from its first use on, then from its second, and so on,
/// until `run` needs no more than the service answers. Returns what the last
/// run answered and the errors of the failed ones.
///
/// # Panics
/// Panics if a failed run changed what `seen` reads.
///
/// # Errors
/// Returns the store error of `seen`, or an error if `run` never succeeds.
pub fn fails_whole_with<S, O, T, E>(
    store: &mut S,
    failure: PersonSealErrorV1,
    seen: impl Fn(&S) -> Result<O, Box<dyn Error>>,
    mut run: impl FnMut(&mut S) -> Result<T, E>,
) -> Result<(T, Vec<E>), Box<dyn Error>>
where
    S: KeyedStoreV1,
    O: PartialEq + Debug,
    E: Debug,
{
    let mut refused = Vec::new();
    for uses in 0..MAX_KEY_USES {
        let before = seen(store)?;
        let failing = FailingKeysV1::new(uses, failure);
        store.set_keys(Arc::new(failing));
        let outcome = run(store);
        store.set_keys(Arc::new(TestPersonKeyServiceV1));
        match outcome {
            Ok(value) => return Ok((value, refused)),
            Err(error) => {
                assert_eq!(seen(store)?, before, "after {uses} key uses: {error:?}");
                refused.push(error);
            }
        }
    }
    Err(format!("the command never succeeded: {:?}", refused.last()).into())
}
