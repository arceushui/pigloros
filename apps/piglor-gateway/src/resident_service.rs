//! The resident key file that a serving Gateway holds: the start check, the
//! key file step of an erasure, person keys and the upkeep beside the erasure
//! driver.
//!
//! The lock of the key file is taken only around work on the file and is never
//! held across a store command, because the erasure host calls
//! [`ResidentKeyFilePortV1::remove_person_key`] inside one.

// Public so their crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` in lib.rs.
pub mod gate;
pub mod keys;
pub mod start;
pub mod task;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, MutexGuard, PoisonError};

use pos_core::{
    ErasureReferenceV1, ResidentFileNoteV1, ResidentKeyFilePortV1, ResidentKeyRemovalErrorV1,
    ResidentPersonKeyRemovalV1, WallTime,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_resident_keys::{ResidentKeyErrorV1, ResidentKeyHolder};
use tokio::sync::Notify;

use crate::resident_keys::status_file::{
    write_resident_status_file, ResidentErasureRefusalV1, ResidentRefusedKeysV1,
    ResidentRunningStatusV1, ResidentTpmBindingV1, RESIDENT_BINDING_NOTE, RESIDENT_STATUS_FILE,
};
use crate::resident_keys::RESIDENT_STATE_DIRECTORY;

pub(crate) use gate::{close_while_repeating, RepeatGateV1};
pub use keys::ResidentPersonKeyErrorV1;
pub(crate) use start::ResidentSourceV1;
pub use start::{prepare_resident_serve, ResidentServeErrorV1};
pub(crate) use task::keep_resident_keys;

/// Where a serving Gateway finds its key file and says how it stands.
#[derive(Clone, Debug)]
pub struct ResidentPathsV1 {
    pub state_directory: PathBuf,
    pub status_file: PathBuf,
    pub binding_note: PathBuf,
}

impl Default for ResidentPathsV1 {
    fn default() -> Self {
        Self {
            state_directory: PathBuf::from(RESIDENT_STATE_DIRECTORY),
            status_file: PathBuf::from(RESIDENT_STATUS_FILE),
            binding_note: PathBuf::from(RESIDENT_BINDING_NOTE),
        }
    }
}

/// A key that the key file refused to delete for an erasure.
#[derive(Clone, Copy)]
struct RefusedKeyV1 {
    /// The time of the erasure.
    since: WallTime,
    log_full: bool,
}

/// What the lock guards.
struct RunningV1 {
    holder: ResidentKeyHolder,
    file_id: [u8; 16],
    /// What the store has yet to note about the key file.
    notes: Vec<ResidentFileNoteV1>,
    refused: BTreeMap<[u8; 16], RefusedKeyV1>,
    /// The erasures still to be repeated, and those of them that the Local
    /// Principal can ask for.
    repeats: Vec<ErasureReferenceV1>,
    askable: Vec<ErasureReferenceV1>,
    erasures_refused: Option<ResidentErasureRefusalV1>,
}

/// The resident keys of one serving Gateway.
pub(crate) struct ResidentKeysV1 {
    running: Mutex<RunningV1>,
    /// Set while an erasure has to be repeated.
    repeating: AtomicBool,
    paths: ResidentPathsV1,
    /// The erasure bundle's last moment in Unix seconds, or zero.
    bundle_expiry: u64,
    wake: Notify,
}

impl fmt::Debug for ResidentKeysV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentKeysV1")
            .finish_non_exhaustive()
    }
}

impl ResidentKeysV1 {
    fn new(running: RunningV1, paths: ResidentPathsV1, bundle_expiry: u64) -> Self {
        Self {
            repeating: AtomicBool::new(!running.repeats.is_empty()),
            running: Mutex::new(running),
            paths,
            bundle_expiry,
            wake: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, RunningV1> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the status file away before a change that can make a deletion
    /// that it calls final not final.
    fn remove_status(&self) {
        fs::remove_file(&self.paths.status_file).ok();
    }

    /// Write the status file. A write that fails is made again at the next
    /// wake.
    fn write_status(&self, running: &RunningV1) {
        let status = ResidentRunningStatusV1 {
            written: WallTime::now(),
            erasures_to_repeat: running.repeats.len(),
            erasures_nobody_can_ask: running
                .repeats
                .iter()
                .filter(|request| !running.askable.contains(request))
                .count(),
            erasures_refused: running.erasures_refused,
            keys_refused: refused_keys(&running.refused, self.bundle_expiry),
        };
        write_resident_status_file(
            &self.paths.status_file,
            &running.holder.status(),
            ResidentTpmBindingV1::read(&self.paths.binding_note),
            &status,
        )
        .ok();
    }
}

/// What the status says of the keys that the key file refuses to delete.
fn refused_keys(
    refused: &BTreeMap<[u8; 16], RefusedKeyV1>,
    bundle_expiry: u64,
) -> Option<ResidentRefusedKeysV1> {
    refused
        .values()
        .map(|key| key.since)
        .min()
        .map(|since| ResidentRefusedKeysV1 {
            count: refused.len(),
            since,
            log_full: refused.values().any(|key| key.log_full),
            bundle_until: (bundle_expiry != 0)
                .then(|| WallTime::from_micros(bundle_expiry.saturating_mul(1_000_000))),
        })
}

/// A deletion of the log, with its time.
type Deletion = (ResidentDeletionV1, WallTime);

/// The deletion that takes a person key out of the key file: that of the
/// erasure the removal names, or else the one the log has for the key. None
/// for a key that the file holds no longer and the log doesn't name.
fn deletion_of(
    holder: &ResidentKeyHolder,
    removal: ResidentPersonKeyRemovalV1,
) -> Result<Option<Deletion>, ResidentKeyRemovalErrorV1> {
    if let Some((identity, time)) = removal.erasure {
        let deletion = ResidentDeletionV1::Erasure {
            person: removal.person,
            key_ids: vec![removal.key_id],
            erasure_id: identity.erasure_id,
            request_digest: identity.request,
            class: identity.class,
        };
        return Ok(Some((deletion, time)));
    }
    let facts = holder.facts();
    let logged = facts.log.iter().find(|fact| {
        matches!(&fact.entry.deletion, ResidentDeletionV1::Erasure { key_ids, .. } if key_ids.contains(&removal.key_id))
    });
    match logged {
        Some(fact) => Ok(Some((fact.entry.deletion.clone(), fact.entry.time))),
        None if facts.keys.iter().any(|key| key.key_id == removal.key_id) => {
            Err(ResidentKeyRemovalErrorV1::Unavailable)
        }
        None => Ok(None),
    }
}

/// What the store is told of a key file that refused to delete a key.
const fn removal_error(error: ResidentKeyErrorV1) -> ResidentKeyRemovalErrorV1 {
    match error {
        ResidentKeyErrorV1::DeletionDoesNotFit => ResidentKeyRemovalErrorV1::DoesNotFit,
        _ => ResidentKeyRemovalErrorV1::Unavailable,
    }
}

impl RunningV1 {
    fn remove(
        &mut self,
        removal: ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        let Some((deletion, time)) = deletion_of(&self.holder, removal)? else {
            return Ok(());
        };
        match self.holder.destroy(deletion, time, WallTime::now()) {
            Ok(note) => {
                self.refused.remove(&removal.key_id);
                self.notes.extend(note);
                Ok(())
            }
            Err(error) => {
                let why = removal_error(error);
                let log_full = why == ResidentKeyRemovalErrorV1::DoesNotFit;
                let refused = RefusedKeyV1 {
                    since: time,
                    log_full,
                };
                self.refused
                    .entry(removal.key_id)
                    .or_insert(refused)
                    .log_full = log_full;
                Err(why)
            }
        }
    }
}

impl ResidentKeyFilePortV1 for ResidentKeysV1 {
    fn remove_person_key(
        &self,
        removal: &ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        let mut running = self.lock();
        self.remove_status();
        let removed = running.remove(*removal);
        self.write_status(&running);
        drop(running);
        self.wake.notify_one();
        removed
    }
}
