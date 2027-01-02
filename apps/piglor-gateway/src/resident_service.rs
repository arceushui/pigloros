//! The resident key file that a serving Gateway holds: the start check, the
//! key file step of an erasure, person keys and the upkeep beside the erasure
//! driver.
//!
//! [`inference`] has the provenance keys, which another service holds.
//!
//! The lock of the key file is taken only around work on the file and is never
//! held across a store command, because the erasure host calls
//! [`ResidentKeyFilePortV1::remove_person_key`] inside one.

// Public so their crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` in lib.rs.
pub mod gate;
pub mod inference;
pub mod keys;
pub mod rooms;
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
    person_key_of_row_v1, EntityId, ErasureReferenceV1, PersonKeyRefV1, PersonSealErrorV1,
    PersonSealPortV1, PersonSealSessionV1, ResidentFileNoteV1, ResidentKeyFilePortV1,
    ResidentKeyRemovalErrorV1, ResidentKeyRowV1, ResidentPersonKeyRemovalV1,
    ResidentPersonRowErrorV1, ResidentPersonRowKeyV1, WallTime,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_resident_keys::{ResidentKeyErrorV1, ResidentKeyHolder};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::resident_keys::status_file::{
    write_resident_status_file, ResidentErasureRefusalV1, ResidentRefusedKeysV1,
    ResidentRunningStatusV1, ResidentTpmBindingV1, RESIDENT_BINDING_NOTE, RESIDENT_STATUS_FILE,
};
use crate::resident_keys::RESIDENT_STATE_DIRECTORY;

pub(crate) use gate::{close_while_repeating, RepeatGateV1};
pub(crate) use inference::{keep_inference_keys, InferenceKeysV1, InferencePlacesV1};
pub use inference::{NoProvenanceKeyV1, ProvenanceClosedV1, ProvenanceStateV1};
pub use keys::ResidentPersonKeyErrorV1;
pub use rooms::{ResidentRoomKeyEndV1, ResidentRoomKeyErrorV1};
pub(crate) use start::{notes_a_key_file, ResidentSourceV1};
pub use start::{prepare_resident_serve, ResidentServeErrorV1};
pub(crate) use task::{keep_resident_keys, ResidentPlaceRunnerV1};

/// Give `gateway` resident keys that give no person a key, since their key
/// file was never started. The returned directory must outlive the Gateway.
///
/// # Errors
/// The failure to create the key file, or a Gateway that already has its
/// erasure trigger.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn refuse_person_keys(
    gateway: &crate::Gateway,
) -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
    let config = start::key_config(directory.path().to_path_buf(), Vec::new(), None);
    let running = RunningV1 {
        holder: ResidentKeyHolder::create(config, Zeroizing::new([7; 32]), None)?,
        file_id: [0; 16],
        notes: Vec::new(),
        refused: BTreeMap::new(),
        repeats: Vec::new(),
        askable: Vec::new(),
        erasures_refused: None,
        log_full_at: None,
    };
    let keys = ResidentKeysV1::new(
        running,
        ResidentPathsV1::default(),
        0,
        ResidentPlaceRunnerV1::default(),
    );
    let keys = std::sync::Arc::new(keys);
    let trigger = crate::local_erasure_composition::LocalErasureTriggerV1::of_keys_for_test(keys);
    gateway
        .local_erasure_wake
        .set(trigger)
        .map_err(|_| "the Gateway has its erasure trigger")?;
    Ok(directory)
}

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
    /// How often the key file had been written when its log had no room for
    /// the key. None if it couldn't be written.
    no_room_at: Option<u64>,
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
    /// How often the key file had been written when its log had no room for
    /// an erasure without a key.
    log_full_at: Option<u64>,
}

/// The resident keys of one serving Gateway.
pub(crate) struct ResidentKeysV1 {
    running: Mutex<RunningV1>,
    /// Set while an erasure that someone here can ask for has to be repeated.
    ///
    /// Repeats are found only at a start and their list only shrinks, so an
    /// opened Gateway stays open.
    repeating: AtomicBool,
    paths: ResidentPathsV1,
    /// The erasure bundle's last moment in Unix seconds, or zero.
    bundle_expiry: u64,
    place: ResidentPlaceRunnerV1,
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
    fn new(
        running: RunningV1,
        paths: ResidentPathsV1,
        bundle_expiry: u64,
        place: ResidentPlaceRunnerV1,
    ) -> Self {
        Self {
            repeating: AtomicBool::new(running.awaits_repeat()),
            running: Mutex::new(running),
            paths,
            bundle_expiry,
            place,
            wake: Notify::new(),
        }
    }

    /// Look after the key file now.
    pub(crate) fn nudge(&self) {
        self.wake.notify_one();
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
            log_full: refused.values().any(|key| key.no_room_at.is_some()),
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
    /// Whether an erasure that someone here can ask for has to be repeated.
    /// The town never waits for one that nobody here can ask for.
    fn awaits_repeat(&self) -> bool {
        self.repeats
            .iter()
            .any(|request| self.askable.contains(request))
    }

    fn remove(
        &mut self,
        removal: ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        let now = WallTime::now();
        let (deletion, time) = match deletion_of(&self.holder, removal) {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(()),
            Err(why) => {
                self.refuse(removal.key_id, now, why);
                return Err(why);
            }
        };
        match self.holder.destroy(deletion, time, now) {
            Ok(note) => {
                self.refused.remove(&removal.key_id);
                self.notes.extend(note);
                Ok(())
            }
            Err(error) => {
                let why = removal_error(error);
                self.refuse(removal.key_id, time, why);
                Err(why)
            }
        }
    }

    /// Write the key file without `key_ids` and with the entry of their end.
    /// False if the file refused, which leaves the keys in it.
    fn delete(
        &mut self,
        deletion: ResidentDeletionV1,
        time: WallTime,
        key_ids: &[[u8; 16]],
        now: WallTime,
    ) -> bool {
        match self.holder.destroy(deletion, time, now) {
            Ok(note) => {
                for key_id in key_ids {
                    self.refused.remove(key_id);
                }
                self.notes.extend(note);
                true
            }
            Err(error) => {
                let why = removal_error(error);
                for key_id in key_ids {
                    self.refuse(*key_id, time, why);
                }
                false
            }
        }
    }

    /// Keep a refused key for the status, from the first refusal on.
    fn refuse(&mut self, key_id: [u8; 16], since: WallTime, why: ResidentKeyRemovalErrorV1) {
        let writes = self.holder.writes();
        let no_room_at = (why == ResidentKeyRemovalErrorV1::DoesNotFit).then_some(writes);
        self.refused
            .entry(key_id)
            .or_insert(RefusedKeyV1 { since, no_room_at })
            .no_room_at = no_room_at;
    }

    /// Whether the log had no room for this key in the key file as it still is.
    fn has_no_room(&self, key_id: [u8; 16]) -> bool {
        let at = self.refused.get(&key_id).and_then(|key| key.no_room_at);
        at == Some(self.holder.writes())
    }
}

impl ResidentKeyFilePortV1 for ResidentKeysV1 {
    fn remove_person_key(
        &self,
        removal: &ResidentPersonKeyRemovalV1,
    ) -> Result<(), ResidentKeyRemovalErrorV1> {
        let mut running = self.lock();
        // Only a write can make room, and a try copies and measures the file.
        if running.has_no_room(removal.key_id) {
            return Err(ResidentKeyRemovalErrorV1::DoesNotFit);
        }
        self.remove_status();
        let removed = running.remove(*removal);
        self.write_status(&running);
        drop(running);
        self.wake.notify_one();
        removed
    }

    fn seal_person_row(
        &self,
        row: &ResidentPersonRowKeyV1,
        content: &[u8],
    ) -> Result<Vec<u8>, ResidentPersonRowErrorV1> {
        let sealed = self.lock().holder.with_keys(&[row.key_id], |keys| {
            keys.seal_person_row(row.person, row.epoch, row.revision, content)
        });
        sealed
            .ok()
            .and_then(Result::ok)
            .map(|sealed| sealed.as_bytes().to_vec())
            .ok_or(ResidentPersonRowErrorV1::Unavailable)
    }

    fn open_person_row(
        &self,
        row: &ResidentPersonRowKeyV1,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ResidentPersonRowErrorV1> {
        let opened = self.lock().holder.with_keys(&[row.key_id], |keys| {
            keys.open_person_row(row.person, row.epoch, row.revision, sealed)
        });
        opened
            .or(Err(ResidentPersonRowErrorV1::Unavailable))
            .and_then(|content| content.or(Err(ResidentPersonRowErrorV1::Refused)))
    }
}

/// A key is usable only while the store's row of it is active, so a person
/// without a row has none.
impl PersonSealPortV1 for ResidentKeysV1 {
    fn person_key(
        &self,
        person: EntityId,
        epoch: Option<u64>,
        row: Option<&ResidentKeyRowV1>,
    ) -> Result<PersonKeyRefV1, PersonSealErrorV1> {
        row.ok_or(PersonSealErrorV1::KeyNotActive)
            .and_then(|row| person_key_of_row_v1(person, epoch, row))
    }

    fn lend(
        &self,
        key: &PersonKeyRefV1,
    ) -> Result<Box<dyn PersonSealSessionV1>, PersonSealErrorV1> {
        let lent = self.lock().holder.with_keys(&[key.key_id], |keys| {
            keys.person_session(key.person, key.epoch)
        });
        lent.ok()
            .and_then(Result::ok)
            .ok_or(PersonSealErrorV1::Unavailable)
    }
}
