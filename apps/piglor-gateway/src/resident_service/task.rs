//! The upkeep of the key file while the Gateway serves: ready keys, copies,
//! the store's notes, the erasures to repeat and the status file.

use std::num::NonZeroU64;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use pos_core::{
    ResidentHolderV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentNotedFileV1,
    WallTime,
};
use pos_resident_keys::{ResidentCopiedV1, ResidentCopyJobV1, ResidentLookJobV1, ResidentLookV1};
use pos_runtime::LocalErasureSubmitErrorV1;
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;

use super::start::in_host_store;
use super::ResidentKeysV1;
use crate::executor::{StoreExecutor, WeakStoreExecutor};
use crate::resident_keys::status_file::ResidentErasureRefusalV1;

/// One step on the resident key rows as one store command; none if it didn't
/// succeed.
pub(super) async fn in_executor<T: Send + 'static>(
    store: &StoreExecutor,
    step: impl FnMut(&mut dyn ResidentKeyStorePortV1) -> Result<T, ResidentKeyStoreErrorV1>
        + Send
        + 'static,
) -> Option<T> {
    store
        .run_on_host(move |host| in_host_store(host, step).ok())
        .await
        .ok()
        .flatten()
        .flatten()
}

/// The number that the database has noted for the key file `file_id`.
pub(super) fn number_noted_for(
    noted: &[ResidentNotedFileV1],
    file_id: [u8; 16],
) -> Option<NonZeroU64> {
    noted
        .iter()
        .find(|file| file.file_id == file_id)
        .and_then(|file| file.number)
}

/// How long a start waits for the second place.
const START_LOOK_LIMIT: Duration = Duration::from_secs(30);

/// A job on the second place.
pub(crate) type PlaceJobV1 = Box<dyn FnOnce() + Send>;

/// How the jobs on the second place run, away from the async threads and from
/// every lock. Its disk can hang, so nothing waits for a job at shutdown, and
/// a start waits only so long.
#[derive(Clone, Copy)]
pub(crate) struct ResidentPlaceRunnerV1 {
    pub(crate) run: fn(PlaceJobV1),
    pub(crate) start_limit: Duration,
}

impl Default for ResidentPlaceRunnerV1 {
    fn default() -> Self {
        Self {
            run: detached,
            start_limit: START_LOOK_LIMIT,
        }
    }
}

/// Run `job` on a thread of its own. A thread that can't be made drops it,
/// which its caller reads as no answer.
pub(super) fn detached(job: PlaceJobV1) {
    thread::Builder::new()
        .name("piglor-resident-place".to_owned())
        .spawn(job)
        .ok();
}

impl ResidentPlaceRunnerV1 {
    /// What `job` answers within the start's limit.
    pub(super) fn waited<T: Send + 'static>(
        self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (sender, answer) = mpsc::channel();
        (self.run)(Box::new(move || {
            sender.send(job()).ok();
        }));
        answer.recv_timeout(self.start_limit).ok()
    }

    /// What `job` answers, however long it takes.
    async fn aside<T: Send + 'static>(self, job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (sender, answer) = oneshot::channel();
        (self.run)(Box::new(move || {
            sender.send(job()).ok();
        }));
        answer.await.ok()
    }
}

/// Look after the key file at once, on every tick and on every wake, until the
/// executor is gone or no longer open. A Gateway without resident keys has
/// nothing to look after. `worker` wakes the counterfactual worker.
pub(crate) async fn keep_resident_keys(
    keys: Option<Arc<ResidentKeysV1>>,
    executor: WeakStoreExecutor,
    every: Duration,
    worker: Arc<Notify>,
) {
    let Some(keys) = keys else {
        return;
    };
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut copying = JoinSet::new();
    loop {
        tokio::select! {
            _instant = tick.tick() => {}
            () = keys.wake.notified() => {}
        }
        let Some(store) = executor.upgrade().filter(StoreExecutor::is_ready) else {
            break;
        };
        // A copy has a task of its own, so a second place that hangs stops
        // nothing else.
        copying.try_join_next();
        if copying.is_empty() {
            copying.spawn(Arc::clone(&keys).copy());
        }
        keys.look_after(&store, &worker).await;
    }
}

/// What the status says of new erasure requests.
pub(super) const fn refusal_of(
    admission: Result<(), LocalErasureSubmitErrorV1>,
) -> Option<ResidentErasureRefusalV1> {
    match admission {
        Err(LocalErasureSubmitErrorV1::OperatorClosed) => {
            Some(ResidentErasureRefusalV1::OperatorClosed)
        }
        Err(LocalErasureSubmitErrorV1::AdmissionsClosed) => {
            Some(ResidentErasureRefusalV1::TrustExpired)
        }
        _ => None,
    }
}

impl ResidentKeysV1 {
    /// [`Self::settle`] as one command. A store that doesn't answer is asked
    /// again at the next wake.
    async fn settle_deletions(self: &Arc<Self>, store: &StoreExecutor) {
        let keys = Arc::clone(self);
        store.run_on_host(move |host| keys.settle(host)).await.ok();
    }

    async fn look_after(self: &Arc<Self>, store: &StoreExecutor, worker: &Notify) {
        self.tidy(store).await;
        self.settle_deletions(store).await;
        self.note_files(store).await;
        self.end_repeats(store, worker).await;
        self.read_admissions(store).await;
        self.on_file(|keys| keys.write_status(&keys.lock())).await;
    }

    /// Drop the log entries that are due and make the keys that are low.
    async fn tidy(self: &Arc<Self>, store: &StoreExecutor) {
        let noted = in_executor(store, |rows| {
            rows.resident_key_files(ResidentHolderV1::Gateway)
        })
        .await
        .unwrap_or_default();
        self.on_file(move |keys| {
            let mut running = keys.lock();
            let number = number_noted_for(&noted, running.file_id);
            // What fails here is tried again at the next wake.
            running
                .holder
                .drop_due_entries(WallTime::now(), number)
                .ok();
            running.holder.make_keys().ok();
        })
        .await;
    }

    /// Write and confirm a copy, if one is due.
    async fn copy(self: Arc<Self>) -> Option<()> {
        let job = self.due_look()?;
        let look = self.away(move || job.run()).await?;
        let job = self
            .on_file(move |keys| keys.take_look(&look))
            .await
            .flatten()?;
        let copied = self.away(move || job.run()).await?;
        self.on_file(move |keys| keys.confirm(&copied)).await
    }

    /// What a job of a copy answers on the second place.
    ///
    /// One that never answers counts as a failed copy, so it is tried again
    /// after a pause.
    async fn away<T: Send + 'static>(
        self: &Arc<Self>,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let answer = self.place.aside(job).await;
        if answer.is_none() {
            self.on_file(|keys| keys.lock().holder.copy_lost(WallTime::now()))
                .await;
        }
        answer
    }

    fn due_look(&self) -> Option<ResidentLookJobV1> {
        let now = WallTime::now();
        let mut running = self.lock();
        let next = running.holder.status().next_copy_try;
        let due = next.is_some_and(|time| time <= now);
        let job = due.then(|| running.holder.begin_look(now).ok()).flatten();
        drop(running);
        job
    }

    fn take_look(&self, look: &ResidentLookV1) -> Option<ResidentCopyJobV1> {
        let mut running = self.lock();
        // A look can find a copy that isn't ours, which holds back what was
        // final.
        self.remove_status();
        let job = running.holder.prepare_copy(look, WallTime::now());
        self.write_status(&running);
        drop(running);
        job.ok().flatten()
    }

    fn confirm(&self, copied: &ResidentCopiedV1) {
        let note = self.lock().holder.confirm(copied, WallTime::now()).ok();
        if let Some(note) = note {
            self.lock().notes.push(note);
            // The store notes it at once.
            self.wake.notify_one();
        }
    }

    pub(super) async fn note_files(&self, store: &StoreExecutor) {
        let mut notes = std::mem::take(&mut self.lock().notes).into_iter();
        while let Some(note) = notes.next() {
            let given = note.clone();
            let recorded = in_executor(store, move |rows| {
                rows.note_resident_key_file(ResidentHolderV1::Gateway, &given)
            })
            .await;
            if recorded.is_none() {
                // The store refuses a lower number after a higher one, so the
                // kept notes stay in order and before any newer one.
                let kept = std::iter::once(note).chain(notes);
                drop(self.lock().notes.splice(..0, kept));
                return;
            }
        }
    }

    /// End the notes of the erasures that have been repeated, and open the
    /// Gateway once none is left that someone here can ask for.
    async fn end_repeats(&self, store: &StoreExecutor, worker: &Notify) {
        let repeats = self.lock().repeats.clone();
        for request in repeats {
            let ended = in_executor(store, move |rows| {
                rows.end_resident_erasure_to_repeat(request)
            })
            .await;
            if ended.is_some() {
                self.lock().repeats.retain(|other| *other != request);
            }
        }
        let repeating = self.lock().awaits_repeat();
        self.set_repeating(repeating, worker);
    }

    /// Record whether an erasure still has to be repeated, and wake the
    /// counterfactual worker when the last one has been: it holds its claims
    /// until then.
    pub(super) fn set_repeating(&self, repeating: bool, worker: &Notify) {
        let closed = self.repeating.swap(repeating, Ordering::AcqRel);
        if closed && !repeating {
            worker.notify_one();
        }
    }

    pub(super) async fn read_admissions(&self, store: &StoreExecutor) {
        let admission = store
            .run_on_host(|host| {
                host.command_sender()
                    .map(|mut sender| sender.local_erasure_admission())
            })
            .await;
        if let Ok(Some(Ok(admission))) = admission {
            self.lock().erasures_refused = refusal_of(admission);
        }
    }
}
