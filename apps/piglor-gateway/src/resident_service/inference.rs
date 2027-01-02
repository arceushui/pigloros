//! The provenance keys of the rooms with model residents, which the inference
//! service holds: how they stand, which room has which, and the upkeep of the
//! connection with that service.
//!
//! The Gateway connects and the service listens. Nothing but rooms with model
//! residents waits for the service, and a host without it serves as before.

pub mod link;
pub mod wire;

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use pos_core::EntityId;
use pos_crypto::resident::channel::{ResidentChannelPlaceV1, ResidentChannelStateV1};
use pos_resident_keys::ResidentStartRefusalV1;
use thiserror::Error;
use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;

use super::start::announce;
use crate::executor::counterfactual::records::ClaimRecordV1;
use crate::executor::{StoreExecutor, WeakStoreExecutor};
use crate::Gateway;
use link::LinkV1;

/// Why no provenance key can be used now. Only rooms with model residents are
/// closed then.
///
/// No message names a room, a key or a path.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ProvenanceClosedV1 {
    /// Not installed, not running, or its last connection was lost.
    #[error("the inference service is away")]
    Away,
    #[error(
        "the inference service's socket isn't trusted: its directory and the process behind it \
         have to be that service's user's own"
    )]
    Distrusted,
    #[error("provenance keys aren't switched on")]
    NotSwitchedOn,
    #[error("{0}; the inference service's status says what to do")]
    Refused(ResidentStartRefusalV1),
}

/// How the provenance keys stand: what the service last said of them, or why
/// none can be used.
pub type ProvenanceStateV1 = Result<ResidentChannelStateV1, ProvenanceClosedV1>;

/// A room has no provenance key that can be used now.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("no provenance key can be given now; try again later")]
pub struct NoProvenanceKeyV1;

/// Where the inference service is, and how long the Gateway waits for it.
#[derive(Clone, Debug)]
pub(crate) struct InferencePlacesV1 {
    pub(crate) socket: PathBuf,
    /// The table in which the service's user is looked up.
    pub(crate) users: PathBuf,
    pub(crate) user: &'static str,
    /// For one answer. A start waits 10 seconds for a held key file and 30 for
    /// the second place.
    pub(crate) answer_limit: Duration,
    /// The pauses before the next try to connect: the first, which then
    /// doubles, and the longest.
    pub(crate) first_pause: Duration,
    pub(crate) longest_pause: Duration,
}

impl Default for InferencePlacesV1 {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/pigloros-inference/keys.sock"),
            users: PathBuf::from("/etc/passwd"),
            user: "pigloros-inference",
            answer_limit: Duration::from_mins(1),
            first_pause: Duration::from_secs(1),
            longest_pause: Duration::from_mins(1),
        }
    }
}

/// The id of a user in a table of the form of `/etc/passwd`.
pub(super) fn user_id(table: &str, user: &str) -> Option<u32> {
    table
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&user))
        .and_then(|fields| fields.get(2).and_then(|id| id.parse().ok()))
}

impl InferencePlacesV1 {
    /// The service's user, which has to own the socket's directory as the only
    /// one that can write there.
    pub(super) fn owner(&self) -> Result<u32, ProvenanceClosedV1> {
        let uid = fs::read(&self.users)
            .ok()
            .and_then(|table| user_id(&String::from_utf8_lossy(&table), self.user));
        let directory = self
            .socket
            .parent()
            .and_then(|path| fs::symlink_metadata(path).ok());
        let (uid, found) = uid.zip(directory).ok_or(ProvenanceClosedV1::Away)?;
        (found.is_dir() && found.uid() == uid && found.mode() & 0o022 == 0)
            .then_some(uid)
            .ok_or(ProvenanceClosedV1::Distrusted)
    }

    pub(super) fn next_pause(&self, pause: Duration) -> Duration {
        pause.saturating_mul(2).min(self.longest_pause)
    }
}

/// The Gateway's side of the provenance keys.
pub(crate) struct InferenceKeysV1 {
    places: InferencePlacesV1,
    /// The connection while its start is finished. Whoever uses it holds the
    /// lock and takes it out, so questions and assignments run one at a time,
    /// and one that is given up half-way ends the connection.
    link: tokio::sync::Mutex<Option<LinkV1>>,
    state: Mutex<ProvenanceStateV1>,
    wake: Notify,
}

impl fmt::Debug for InferenceKeysV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InferenceKeysV1")
            .finish_non_exhaustive()
    }
}

impl InferenceKeysV1 {
    pub(crate) fn new(places: InferencePlacesV1) -> Self {
        Self {
            places,
            link: tokio::sync::Mutex::new(None),
            state: Mutex::new(Err(ProvenanceClosedV1::Away)),
            wake: Notify::new(),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ProvenanceStateV1> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self) -> ProvenanceStateV1 {
        *self.lock_state()
    }

    fn set_state(&self, now: ProvenanceStateV1) {
        let before = std::mem::replace(&mut *self.lock_state(), now);
        announce(&mut io::stderr().lock(), news(before, now));
    }

    /// Connect and run the start, and say whether it is finished. No
    /// assignment is open then: the lost connection ended the last one.
    async fn start(&self, store: &StoreExecutor) -> bool {
        let started = LinkV1::start(&self.places, store).await;
        match started {
            Ok(link) => {
                *self.link.lock().await = Some(link);
                true
            }
            Err(closed) => {
                self.set_state(Err(closed));
                false
            }
        }
    }

    /// Keep the connection if it still answers, or else record why not.
    fn settle<T>(
        &self,
        held: &mut Option<LinkV1>,
        link: LinkV1,
        answered: Result<T, ProvenanceClosedV1>,
    ) -> Option<T> {
        if answered.is_ok() {
            *held = Some(link);
        }
        answered
            .inspect_err(|closed| self.set_state(Err(*closed)))
            .ok()
    }

    /// Finish what the store has pending and ask how the keys stand. False
    /// once the connection is lost.
    async fn sync(&self, store: &StoreExecutor) -> bool {
        let mut held = self.link.lock().await;
        let Some(mut link) = held.take() else {
            drop(held);
            self.set_state(Err(ProvenanceClosedV1::Away));
            return false;
        };
        let synced = link.sync(store).await;
        // The state is set before an assignment can take the connection.
        let state = self.settle(&mut held, link, synced);
        let answered = state.map(|state| self.set_state(told(state))).is_some();
        drop(held);
        answered
    }

    /// Sync at once, on every tick and after every change, until the
    /// connection is lost or the executor is no longer open. Whether it synced
    /// at all.
    async fn follow(&self, executor: &WeakStoreExecutor, every: Duration) -> bool {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut synced = false;
        loop {
            tokio::select! {
                _instant = tick.tick() => {}
                () = self.wake.notified() => {}
            }
            let Some(store) = open(executor) else {
                return synced;
            };
            if !self.sync(&store).await {
                return synced;
            }
            synced = true;
        }
    }

    /// The key of `room`, assigned now if it has none.
    async fn key_of(
        &self,
        store: &StoreExecutor,
        room: EntityId,
        kept_out_of_copy: bool,
    ) -> Option<[u8; 16]> {
        let mut held = self.link.lock().await;
        if matches!(self.state(), Err(ProvenanceClosedV1::Refused(_))) {
            return None;
        }
        let mut link = held.take()?;
        let assigned = link.assign(store, room, kept_out_of_copy).await;
        let key_id = self.settle(&mut held, link, assigned);
        drop(held);
        // The next sync follows at once, and a lost connection is made again.
        self.wake.notify_one();
        key_id.flatten()
    }
}

/// How the keys stand by what the service said of them. Rooms with model
/// residents close while its second place holds a copy that it may not
/// replace.
const fn told(state: ResidentChannelStateV1) -> ProvenanceStateV1 {
    match state.second_place {
        Some(ResidentChannelPlaceV1::NotOurs) => Err(ProvenanceClosedV1::Refused(
            ResidentStartRefusalV1::CopyNotOurs,
        )),
        _ => Ok(state),
    }
}

/// What to say of a new state: why the keys can't be used, once.
pub(super) fn news(before: ProvenanceStateV1, now: ProvenanceStateV1) -> Option<String> {
    now.err()
        .filter(|closed| before != Err(*closed))
        .map(|closed| format!("piglor-gateway provenance keys: {closed}"))
}

/// The executor while it is open.
fn open(executor: &WeakStoreExecutor) -> Option<StoreExecutor> {
    executor.upgrade().filter(StoreExecutor::is_ready)
}

/// Stay connected with the inference service until the executor is gone or no
/// longer open, syncing every `every`. After a failure it is tried again with
/// growing pauses, and the first is taken again once a sync has succeeded.
pub(crate) async fn keep_inference_keys(
    keys: Arc<InferenceKeysV1>,
    executor: WeakStoreExecutor,
    every: Duration,
) {
    let mut pause = keys.places.first_pause;
    let mut wait = Duration::ZERO;
    loop {
        tokio::time::sleep(wait).await;
        let Some(store) = open(&executor) else {
            break;
        };
        let started = keys.start(&store).await;
        drop(store);
        if started && keys.follow(&executor, every).await {
            pause = keys.places.first_pause;
        }
        wait = pause;
        pause = keys.places.next_pause(pause);
    }
}

impl Gateway {
    /// How the provenance keys stand. Only rooms with model residents are
    /// closed while this is an error.
    ///
    /// # Errors
    /// Returns why no provenance key can be used now.
    pub fn provenance_keys(&self) -> ProvenanceStateV1 {
        self.local_erasure_wake
            .get()
            .map_or(Err(ProvenanceClosedV1::Away), |trigger| {
                trigger.inference_keys().state()
            })
    }

    /// The id of the one provenance key of `room`, which is assigned now if the
    /// room has none. The inference service has confirmed that it is handed
    /// out.
    ///
    /// A key assigned with `kept_out_of_copy` stays out of the service's copy,
    /// for a room without a backup. A Fork or a member of an ensemble has no
    /// key of its own: see [`Self::member_provenance_key`].
    ///
    /// # Errors
    /// Returns [`NoProvenanceKeyV1`] while the service is away, has no key left
    /// or its start isn't finished, while the room's key waits to be destroyed,
    /// and for good once the room's retention has ended.
    pub async fn room_provenance_key(
        &self,
        room: EntityId,
        kept_out_of_copy: bool,
    ) -> Result<[u8; 16], NoProvenanceKeyV1> {
        let keys = self
            .local_erasure_wake
            .get()
            .ok_or(NoProvenanceKeyV1)?
            .inference_keys();
        keys.key_of(&self.store, room, kept_out_of_copy)
            .await
            .ok_or(NoProvenanceKeyV1)
    }

    /// [`Self::room_provenance_key`] for the members of `claim`, a Fork or an
    /// ensemble: the key of the room that they were made from. A key that the
    /// room still lacks is assigned to the room.
    ///
    /// # Errors
    /// As [`Self::room_provenance_key`].
    pub async fn member_provenance_key(
        &self,
        claim: &ClaimRecordV1,
        kept_out_of_copy: bool,
    ) -> Result<[u8; 16], NoProvenanceKeyV1> {
        let room = EntityId::from_ulid(claim.scenario_room.room_id);
        self.room_provenance_key(room, kept_out_of_copy).await
    }
}
