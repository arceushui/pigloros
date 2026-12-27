//! The upkeep of the key file while the Gateway serves: ready keys, copies,
//! the store's notes, the erasures to repeat and the status file.

use std::num::NonZeroU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use pos_core::{
    ResidentHolderV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentNotedFileV1,
    WallTime,
};
use pos_resident_keys::{ResidentCopiedV1, ResidentCopyJobV1, ResidentLookJobV1, ResidentLookV1};
use pos_runtime::LocalErasureSubmitErrorV1;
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

/// Run a job away from the async threads and from every lock.
async fn aside<T: Send + 'static>(job: Option<impl FnOnce() -> T + Send + 'static>) -> Option<T> {
    tokio::task::spawn_blocking(job?).await.ok()
}

/// Look after the key file at once, on every tick and on every wake, until the
/// executor is gone or no longer open. A Gateway without resident keys has
/// nothing to look after.
pub(crate) async fn keep_resident_keys(
    keys: Option<Arc<ResidentKeysV1>>,
    executor: WeakStoreExecutor,
    every: Duration,
) {
    let Some(keys) = keys else {
        return;
    };
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _instant = tick.tick() => {}
            () = keys.wake.notified() => {}
        }
        let Some(store) = executor.upgrade().filter(StoreExecutor::is_ready) else {
            break;
        };
        keys.look_after(&store).await;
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
    async fn look_after(&self, store: &StoreExecutor) {
        self.tidy(store).await;
        self.copy().await;
        self.note_files(store).await;
        self.end_repeats(store).await;
        self.read_admissions(store).await;
        self.write_status(&self.lock());
    }

    /// Drop the log entries that are due and make the keys that are low.
    async fn tidy(&self, store: &StoreExecutor) {
        let noted = in_executor(store, |rows| {
            rows.resident_key_files(ResidentHolderV1::Gateway)
        })
        .await
        .unwrap_or_default();
        let mut running = self.lock();
        let number = number_noted_for(&noted, running.file_id);
        // What fails here is tried again at the next wake.
        running
            .holder
            .drop_due_entries(WallTime::now(), number)
            .ok();
        running.holder.make_keys().ok();
    }

    /// Write and confirm a copy, if one is due.
    async fn copy(&self) {
        let look = aside(self.due_look().map(|job| move || job.run())).await;
        let job = look.and_then(|look| self.take_look(&look));
        let copied = aside(job.map(|job| move || job.run())).await;
        if let Some(copied) = copied {
            self.confirm(&copied);
        }
    }

    fn due_look(&self) -> Option<ResidentLookJobV1> {
        let now = WallTime::now();
        let mut running = self.lock();
        let next = running.holder.status().next_copy_try;
        next.filter(|time| *time <= now)
            .and_then(|_| running.holder.begin_look(now).ok())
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
        let mut running = self.lock();
        let note = running.holder.confirm(copied, WallTime::now()).ok();
        running.notes.extend(note);
    }

    async fn note_files(&self, store: &StoreExecutor) {
        let notes = std::mem::take(&mut self.lock().notes);
        for note in notes {
            let given = note.clone();
            let noted = in_executor(store, move |rows| {
                rows.note_resident_key_file(ResidentHolderV1::Gateway, &given)
            })
            .await;
            if noted.is_none() {
                self.lock().notes.push(note);
            }
        }
    }

    /// End the notes of the erasures that have been repeated, and open the
    /// Gateway once none is left.
    async fn end_repeats(&self, store: &StoreExecutor) {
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
        let repeating = !self.lock().repeats.is_empty();
        self.repeating.store(repeating, Ordering::Release);
    }

    async fn read_admissions(&self, store: &StoreExecutor) {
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
