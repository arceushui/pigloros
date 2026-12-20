use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use pos_owner_bridge_codec::{decode_cleanup_record, ImagePathSha256};

use crate::{
    folder_name, BridgeError, CleanupStore, ProbeResult, ProcessProbe, QuarantineCode,
    UnavailableCode,
};

pub(super) const PROBE_INTERVAL: Duration = Duration::from_secs(1);

pub(super) const PROBE_ATTEMPTS: u32 = 30;

const STALE: BridgeError = BridgeError::Quarantine(QuarantineCode::StaleProcessPresent);

#[derive(Debug)]
struct Entry {
    bytes: Vec<u8>,
    browser_pid: u32,
    creation_filetime: u64,
    image_path_sha256: ImagePathSha256,
    folder: String,
}

fn parse(bytes: Vec<u8>) -> Option<Entry> {
    let (browser_pid, creation_filetime, image_path_sha256, folder, id) = {
        let record = decode_cleanup_record(&bytes).ok()?;
        (
            record.browser_pid(),
            record.creation_filetime(),
            record.image_path_sha256(),
            record.folder_name().to_owned(),
            record.ceremony_id(),
        )
    };
    (folder == folder_name(&id)).then_some(Entry {
        bytes,
        browser_pid,
        creation_filetime,
        image_path_sha256,
        folder,
    })
}

#[derive(Debug, Default)]
struct Sweep {
    present: Vec<Entry>,
    deferred: usize,
}

fn clear(store: &mut dyn CleanupStore, entry: &Entry) -> bool {
    store.remove_folder(&entry.folder).is_ok() && store.delete_record(&entry.bytes).is_ok()
}

fn sweep(
    store: &mut dyn CleanupStore,
    probe: &mut dyn ProcessProbe,
    entries: Vec<Entry>,
) -> Result<Sweep, BridgeError> {
    entries
        .into_iter()
        .try_fold(Sweep::default(), |mut found, entry| {
            let verdict = probe.probe(
                entry.browser_pid,
                entry.creation_filetime,
                &entry.image_path_sha256,
            );
            match verdict {
                ProbeResult::Present => found.present.push(entry),
                ProbeResult::Absent => found.deferred += usize::from(!clear(store, &entry)),
                ProbeResult::Indeterminate => {
                    return Err(BridgeError::Unavailable(
                        UnavailableCode::InterfaceUnavailable,
                    ));
                }
            }
            Ok(found)
        })
}

#[derive(Debug)]
pub(super) struct Pending {
    present: Vec<Entry>,
    deferred: usize,
    repeats: u32,
    wake: Instant,
}

impl Pending {
    pub(super) const fn wake(&self) -> Instant {
        self.wake
    }
}

#[derive(Debug)]
pub(super) enum Progress {
    Done(usize),
    Waiting(Pending),
}

fn settle(present: Vec<Entry>, deferred: usize, repeats: u32, now: Instant) -> Progress {
    if present.is_empty() {
        Progress::Done(deferred)
    } else {
        Progress::Waiting(Pending {
            present,
            deferred,
            repeats,
            wake: now + PROBE_INTERVAL,
        })
    }
}

fn is_ceremony_folder(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn sweep_orphans(
    store: &mut dyn CleanupStore,
    folders: &[String],
    named: &BTreeSet<String>,
) -> usize {
    folders
        .iter()
        .filter(|name| is_ceremony_folder(name) && !named.contains(name.as_str()))
        .filter(|name| store.remove_folder(name).is_err())
        .count()
}

/// # Errors
///
/// Returns `Quarantine(StaleProcessPresent)` when a record is unreadable or names a repeated
/// folder, and `Unavailable(InterfaceUnavailable)` when records cannot be listed or a probe is
/// indeterminate.
pub(super) fn begin(
    store: &mut dyn CleanupStore,
    probe: &mut dyn ProcessProbe,
    now: Instant,
) -> Result<Progress, BridgeError> {
    let records = store.records().or(Err(BridgeError::Unavailable(
        UnavailableCode::InterfaceUnavailable,
    )))?;
    let mut named = BTreeSet::new();
    let entries = records
        .into_iter()
        .map(parse)
        .collect::<Option<Vec<Entry>>>()
        .filter(|entries| {
            entries
                .iter()
                .all(|entry| named.insert(entry.folder.clone()))
        })
        .ok_or(STALE)?;
    let orphans = store
        .folders()
        .map_or(1, |folders| sweep_orphans(store, &folders, &named));
    sweep(store, probe, entries)
        .map(|first| settle(first.present, first.deferred + orphans, 0, now))
}

/// # Errors
///
/// Returns `Quarantine(StaleProcessPresent)` once a recorded process is still present after
/// [`PROBE_ATTEMPTS`] repeats, or `Unavailable(InterfaceUnavailable)` as soon as a probe is
/// indeterminate.
pub(super) fn poll(
    pending: Pending,
    store: &mut dyn CleanupStore,
    probe: &mut dyn ProcessProbe,
    now: Instant,
) -> Result<Progress, BridgeError> {
    if now < pending.wake {
        return Ok(Progress::Waiting(pending));
    }
    sweep(store, probe, pending.present).and_then(|next| {
        let (deferred, repeats) = (pending.deferred + next.deferred, pending.repeats + 1);
        if !next.present.is_empty() && repeats >= PROBE_ATTEMPTS {
            return Err(STALE);
        }
        Ok(settle(next.present, deferred, repeats, now))
    })
}
