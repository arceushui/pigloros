//! One holder's key file: its lock, its one way to change and its keys.

mod copies;
mod files;
mod jobs;
mod place;

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU64;
use std::path::PathBuf;

use pos_core::{ResidentGrantRefV1, ResidentHolderV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::key_file::{
    ResidentBackupV1, ResidentDeletionV1, ResidentFirstHeldV1, ResidentHostPartV1,
    ResidentKeyEntryV1, ResidentKeyFileV1, ResidentLogEntryV1, ResidentSharedPartV1,
    MAX_RESIDENT_KEYS, MAX_RESIDENT_KEY_FILE_BYTES,
};
use pos_crypto::resident::keys::{
    ResidentCheckingKeyV1, ResidentKeyV1, ResidentRecoveryPublicKeyV1, ResidentSigningSeedV1,
};
use pos_crypto::resident::record::{
    open_resident_record_v1, seal_resident_record_v1, OpenedResidentRecordV1,
    ResidentRecordContextV1, SealedResidentRecordV1,
};
use pos_crypto::resident::ResidentErrorV1;
use rustix::fd::OwnedFd;
use zeroize::Zeroizing;

use crate::{
    named_keys, same_subject, ResidentFileActionsV1, ResidentFileFactsV1, ResidentKeyErrorV1,
    ResidentKeyFactV1, ResidentLogFactV1, ResidentStoreNoteV1,
};
use copies::Copies;
pub use copies::{ResidentReceiptStateV1, ResidentStatusV1};
use files::{Found, Hook, Step, Unfinished};
pub use jobs::{
    ResidentCopiedV1, ResidentCopyJobV1, ResidentCopyOutcomeV1, ResidentLookJobV1, ResidentLookV1,
    ResidentPlaceJobV1, ResidentPlaceSetUpV1,
};

/// The ready keys made at once for one role.
const BATCH: usize = 32;
/// More are made when at most this many of a role are left.
const LOW: usize = 16;
/// No new key is made if the key file would then be longer.
const MAX_BYTES_WITH_NEW_KEY: usize = 16_777_216;
/// No log entry is written past this size, unless the file doesn't get longer.
const MAX_BYTES_WITH_NEW_ENTRY: usize = 58_720_256;
/// How long an entry stays after a confirmed copy first held it: 365 days.
const KEPT_MICROS: u64 = 31_536_000_000_000;

type Result<T> = std::result::Result<T, ResidentKeyErrorV1>;

/// The source of random bytes.
type Fill = fn(&mut [u8]) -> std::result::Result<(), getrandom::Error>;

/// The names of one holder's files.
struct Names {
    file: &'static str,
    lock: &'static str,
    /// The copy and the mark, at the second place.
    copy: &'static str,
    mark: &'static str,
}

impl Names {
    const fn of(holder: ResidentHolderV1) -> &'static Self {
        match holder {
            ResidentHolderV1::Gateway => &Self {
                file: "resident-keys.v1",
                lock: "resident-keys.v1.lock",
                copy: "resident-keys.v1.copy",
                mark: "resident-keys.v1.place",
            },
            ResidentHolderV1::Inference => &Self {
                file: "provenance-keys.v1",
                lock: "provenance-keys.v1.lock",
                copy: "provenance-keys.v1.copy",
                mark: "provenance-keys.v1.place",
            },
        }
    }
}

/// What a holder is told about itself.
pub struct ResidentKeyConfigV1 {
    pub holder: ResidentHolderV1,
    /// An absolute path to a directory of the service user with mode `0700`.
    /// The crate never makes it.
    pub state_directory: PathBuf,
    /// The roles in use, for which ready keys are kept.
    pub roles: Vec<ResidentRoleV1>,
    /// An absolute path to the directory the copy is written to, if one has
    /// been named.
    pub second_place: Option<PathBuf>,
    /// Other directories whose file system the second place may not share,
    /// such as the store's.
    pub other_directories: Vec<PathBuf>,
}

/// How far a holder has come.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Opened,
    /// The first file step of a start is done.
    Starting,
    Started,
    /// A write left the content of the file unknown.
    Closed,
}

/// Why a write of the key file failed.
enum Failed {
    /// The file is as it was.
    BeforeRename,
    /// The file is either the old content or the new.
    Unknown,
}

/// One holder's key file, held under its lock. There is one for each file.
pub struct ResidentKeyHolder {
    config: ResidentKeyConfigV1,
    names: &'static Names,
    directory: OwnedFd,
    _lock: OwnedFd,
    file_key: Zeroizing<[u8; 32]>,
    content: ResidentKeyFileV1,
    phase: Phase,
    reserved: BTreeSet<[u8; 16]>,
    copies: Copies,
    fill: Fill,
    hook: Hook,
}

impl fmt::Debug for ResidentKeyHolder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentKeyHolder")
            .field("holder", &self.config.holder)
            .finish_non_exhaustive()
    }
}

/// Keys that are marked as handed out, lent to seal and open records. They
/// can't be taken out.
pub struct ResidentLentKeys {
    role: ResidentRoleV1,
    keys: Vec<ResidentKeyV1>,
}

impl fmt::Debug for ResidentLentKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentLentKeys")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl ResidentLentKeys {
    /// Seals a record under these keys.
    ///
    /// # Errors
    /// Returns the errors of [`seal_resident_record_v1`].
    pub fn seal(
        &self,
        record_type: u16,
        record_id: &[u8],
        plaintext: &[u8],
    ) -> std::result::Result<SealedResidentRecordV1, ResidentErrorV1> {
        seal_resident_record_v1(self.context(record_type, record_id), &self.keys, plaintext)
    }

    /// Opens a record that must have this type and id and these keys.
    ///
    /// # Errors
    /// Returns the errors of [`open_resident_record_v1`].
    pub fn open(
        &self,
        bytes: &[u8],
        record_type: u16,
        record_id: &[u8],
    ) -> std::result::Result<OpenedResidentRecordV1, ResidentErrorV1> {
        open_resident_record_v1(bytes, self.context(record_type, record_id), &self.keys)
    }

    const fn context<'a>(
        &self,
        record_type: u16,
        record_id: &'a [u8],
    ) -> ResidentRecordContextV1<'a> {
        ResidentRecordContextV1 {
            record_type,
            record_id,
            role: self.role,
        }
    }
}

impl ResidentKeyHolder {
    /// Writes a new key file with a new file id and number 1, with a backup
    /// if a public recovery key is given.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Exists`] if anything stands under the
    /// file's name, [`ResidentKeyErrorV1::Busy`] while another process holds
    /// the lock, [`ResidentKeyErrorV1::Unreadable`] for a state directory or
    /// lock file that can't be used, and the errors of a write.
    pub fn create(
        config: ResidentKeyConfigV1,
        file_key: Zeroizing<[u8; 32]>,
        recovery: Option<ResidentRecoveryPublicKeyV1>,
    ) -> Result<Self> {
        Self::create_with(config, file_key, recovery, getrandom::fill)
    }

    fn create_with(
        config: ResidentKeyConfigV1,
        file_key: Zeroizing<[u8; 32]>,
        recovery: Option<ResidentRecoveryPublicKeyV1>,
        fill: Fill,
    ) -> Result<Self> {
        let (directory, lock) = enter(&config)?;
        if !files::absent(&directory, Names::of(config.holder).file) {
            return Err(ResidentKeyErrorV1::Exists);
        }
        let content = new_content(config.holder, recovery, fill)?;
        let mut holder = Self::held(config, directory, lock, file_key, content.clone());
        holder.fill = fill;
        holder.persist(content).map(|()| holder)
    }

    /// Takes the lock, removes an unfinished file and reads the key file. The
    /// holder isn't started.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Missing`] without a key file,
    /// [`ResidentKeyErrorV1::Unreadable`] for one that can't be used and
    /// [`ResidentKeyErrorV1::Busy`] while another process holds the lock.
    pub fn open(config: ResidentKeyConfigV1, file_key: Zeroizing<[u8; 32]>) -> Result<Self> {
        let (directory, lock) = enter(&config)?;
        let name = Names::of(config.holder).file;
        files::remove(&directory, &files::unfinished(name))
            .map_err(|_| ResidentKeyErrorV1::Unreadable)?;
        let (_, content) = read_file(&directory, name, &file_key, config.holder)?;
        Ok(Self::held(config, directory, lock, file_key, content))
    }

    fn held(
        config: ResidentKeyConfigV1,
        directory: OwnedFd,
        lock: OwnedFd,
        file_key: Zeroizing<[u8; 32]>,
        content: ResidentKeyFileV1,
    ) -> Self {
        Self {
            names: Names::of(config.holder),
            config,
            directory,
            _lock: lock,
            file_key,
            content,
            phase: Phase::Opened,
            reserved: BTreeSet::new(),
            copies: Copies::default(),
            fill: getrandom::fill,
            hook: files::no_hook(),
        }
    }

    /// What the file says, without any key.
    #[must_use]
    pub fn facts(&self) -> ResidentFileFactsV1 {
        let shared = &self.content.shared;
        let host = &self.content.host;
        let handed_out: BTreeSet<&[u8; 16]> = host.handed_out.iter().collect();
        let keys = shared
            .keys
            .iter()
            .map(|entry| (entry, false))
            .chain(host.kept_out_keys.iter().map(|entry| (entry, true)))
            .map(|(entry, kept_out_of_copy)| ResidentKeyFactV1 {
                key_id: entry.key.id(),
                role: entry.role,
                handed_out: handed_out.contains(&entry.key.id()),
                kept_out_of_copy,
            })
            .collect();
        ResidentFileFactsV1 {
            holder: shared.holder,
            file_id: shared.file_id,
            number: shared.number,
            dropped_through: shared.dropped_through,
            just_restored: host.just_restored,
            keys,
            log: shared
                .log
                .iter()
                .map(|entry| ResidentLogFactV1 {
                    entry: entry.clone(),
                    held: self.is_held(entry.number),
                })
                .collect(),
            confirmed_number: host.confirmed_copy.map(|note| note.number),
            backup: host.backup.is_some(),
        }
    }

    /// The first file step of a start: the log entries that are missing, the
    /// keys to destroy and the marks, in one change.
    ///
    /// Returns the keys that stay, because the entry that names them doesn't
    /// fit. Their rows stay `destruction-pending`.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn begin_start(
        &mut self,
        actions: &ResidentFileActionsV1,
        now: WallTime,
    ) -> Result<Vec<[u8; 16]>> {
        self.not_closed()?;
        let number = self.content.shared.number + 1;
        let mut next = self.content.clone();
        let mut left = BTreeSet::new();
        for (deletion, time) in &actions.log {
            let mut trial = next.clone();
            record(&mut trial.shared.log, deletion.clone(), *time, number);
            forget(&mut trial, named_keys(deletion));
            if fits(&next, &trial) {
                next = trial;
            } else {
                left.extend(named_keys(deletion));
            }
        }
        let destroyed: Vec<[u8; 16]> = actions
            .destroy
            .iter()
            .copied()
            .filter(|id| !left.contains(id))
            .collect();
        forget(&mut next, &destroyed);
        for id in &actions.mark {
            if find(&next, *id).is_some() && !next.host.handed_out.contains(id) {
                next.host.handed_out.push(*id);
            }
        }
        self.hold_without_backup(&mut next, now);
        self.commit(next).map(|()| {
            self.phase = Phase::Starting;
            left.into_iter().collect()
        })
    }

    /// The last file step of a start: the mark *just restored* goes. Only
    /// now is the holder started. Call it when all store changes of the start
    /// have committed.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`] before [`Self::begin_start`],
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn finish_start(&mut self) -> Result<()> {
        self.not_closed()?;
        if self.phase != Phase::Starting {
            return Err(ResidentKeyErrorV1::NotStarted);
        }
        let mut next = self.content.clone();
        next.host.just_restored = false;
        self.commit(next).map(|()| {
            self.phase = Phase::Started;
            self.copies.due_now();
        })
    }

    /// Takes the public recovery key, makes the signing seed and the check
    /// code, and returns the checking key.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::BackupExists`] if there is a backup,
    /// [`ResidentKeyErrorV1::Closed`], [`ResidentKeyErrorV1::Entropy`] and the
    /// errors of a write.
    pub fn set_up_backup(
        &mut self,
        recovery: ResidentRecoveryPublicKeyV1,
    ) -> Result<ResidentCheckingKeyV1> {
        self.not_closed()?;
        if self.content.host.backup.is_some() {
            return Err(ResidentKeyErrorV1::BackupExists);
        }
        new_backup(recovery, self.fill).and_then(|(code, backup)| {
            let checking_key = backup.signing_seed.checking_key();
            let mut next = self.content.clone();
            next.shared.check_code = Some(code);
            next.host.backup = Some(backup);
            self.commit(next).map(|()| {
                self.copies.due_now();
                checking_key
            })
        })
    }

    /// Compares the check code that the operator read from a copy, and notes
    /// that it was entered.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NoBackup`] without a backup,
    /// [`ResidentKeyErrorV1::WrongCheckCode`] for another code,
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn enter_check_code(&mut self, code: [u8; 5]) -> Result<()> {
        self.not_closed()?;
        match self.content.shared.check_code {
            None => Err(ResidentKeyErrorV1::NoBackup),
            Some(own) if own != code => Err(ResidentKeyErrorV1::WrongCheckCode),
            Some(_) => {
                let mut next = self.content.clone();
                next.host.check_code_entered = true;
                self.commit(next)
            }
        }
    }

    /// Makes 32 ready keys for each role in use of which at most 16 are left,
    /// and returns how many it made. It makes none after a look that found a
    /// copy that isn't ours.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`], [`ResidentKeyErrorV1::Closed`],
    /// [`ResidentKeyErrorV1::Full`] if no new key fits,
    /// [`ResidentKeyErrorV1::Entropy`] and the errors of a write.
    pub fn make_keys(&mut self) -> Result<usize> {
        self.usable()?;
        let mut next = self.content.clone();
        let roles = if self.copies.foreign() {
            &[][..]
        } else {
            &self.config.roles[..]
        };
        for &role in roles {
            if self.unassigned(&next, role).len() <= LOW {
                for _ in 0..BATCH {
                    next.shared.keys.push(new_key(role, self.fill)?);
                }
            }
        }
        let made = next.shared.keys.len() - self.content.shared.keys.len();
        if made == 0 {
            return Ok(0);
        }
        self.commit(next).map(|()| {
            self.copies.due_now();
            made
        })
    }

    /// Makes, or finds, one key for a room without a backup and reserves it.
    /// It is never in the copy and doesn't wait for one.
    ///
    /// # Errors
    /// Returns the errors of [`Self::make_keys`].
    pub fn make_kept_out_key(&mut self, role: ResidentRoleV1) -> Result<[u8; 16]> {
        self.usable()?;
        let handed_out = &self.content.host.handed_out;
        let spare = self
            .content
            .host
            .kept_out_keys
            .iter()
            .filter(|entry| entry.role == role)
            .map(|entry| entry.key.id())
            .find(|id| !handed_out.contains(id) && !self.reserved.contains(id));
        let id = match spare {
            Some(id) => id,
            None => self.add_kept_out_key(role)?,
        };
        self.reserved.insert(id);
        Ok(id)
    }

    fn add_kept_out_key(&mut self, role: ResidentRoleV1) -> Result<[u8; 16]> {
        new_key(role, self.fill).and_then(|entry| {
            let id = entry.key.id();
            let mut next = self.content.clone();
            next.host.kept_out_keys.push(entry);
            self.commit(next).map(|()| id)
        })
    }

    /// Reserves a ready key of a role and returns its id, or nothing if none
    /// of that role is left.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`] and [`ResidentKeyErrorV1::Closed`].
    pub fn take_ready(&mut self, role: ResidentRoleV1) -> Result<Option<[u8; 16]>> {
        self.usable()?;
        let id = self.ready(role).first().copied();
        self.reserved.extend(id);
        Ok(id)
    }

    /// Ends a reservation. Do this only if the store surely refused the key,
    /// or shows no row with its id.
    pub fn give_back(&mut self, key_id: [u8; 16]) {
        self.reserved.remove(&key_id);
    }

    /// Marks a reserved key as handed out, after its assignment has committed
    /// in the store.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::UnknownKey`] for a key that isn't
    /// reserved, [`ResidentKeyErrorV1::NotStarted`],
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn mark_handed_out(&mut self, key_id: [u8; 16]) -> Result<()> {
        self.usable()?;
        if !self.reserved.contains(&key_id) {
            return Err(ResidentKeyErrorV1::UnknownKey);
        }
        let mut next = self.content.clone();
        next.host.handed_out.push(key_id);
        self.commit(next).map(|()| {
            self.reserved.remove(&key_id);
        })
    }

    /// Lends keys of one role that are marked as handed out.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::UnknownKey`] if a key isn't there or
    /// isn't marked, or the roles differ, [`ResidentKeyErrorV1::NotStarted`]
    /// and [`ResidentKeyErrorV1::Closed`].
    pub fn with_keys<T>(
        &self,
        key_ids: &[[u8; 16]],
        use_keys: impl FnOnce(&ResidentLentKeys) -> T,
    ) -> Result<T> {
        self.usable()?;
        let found: Vec<&ResidentKeyEntryV1> = key_ids
            .iter()
            .filter(|id| self.content.host.handed_out.contains(id))
            .filter_map(|id| find(&self.content, *id))
            .collect();
        match found.first().map(|entry| entry.role) {
            Some(role) if found.len() == key_ids.len() && found.iter().all(|e| e.role == role) => {
                Ok(use_keys(&ResidentLentKeys {
                    role,
                    keys: found.iter().map(|entry| entry.key.clone()).collect(),
                }))
            }
            _ => Err(ResidentKeyErrorV1::UnknownKey),
        }
    }

    /// Writes the file without the keys that a deletion names and with its log
    /// entry, in one change, and wipes the keys.
    ///
    /// `time` is the one the store recorded; an entry that the log already has
    /// keeps its own. Returns what the store must note if the entry is already
    /// held, so that the deletion is final.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::DeletionDoesNotFit`] past the size bound,
    /// which leaves the keys in place, [`ResidentKeyErrorV1::Refused`] for an
    /// entry that the file can't hold, [`ResidentKeyErrorV1::NotStarted`],
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn destroy(
        &mut self,
        deletion: ResidentDeletionV1,
        time: WallTime,
        now: WallTime,
    ) -> Result<Option<ResidentStoreNoteV1>> {
        self.usable()?;
        let keys = named_keys(&deletion).to_vec();
        let mut next = self.content.clone();
        let number = next.shared.number + 1;
        let told = record(&mut next.shared.log, deletion, time, number);
        forget(&mut next, &keys);
        self.hold_without_backup(&mut next, now);
        self.commit(next)?;
        self.copies.due_now();
        self.reserved.retain(|id| !keys.contains(id));
        Ok(self.is_held(told).then(|| self.store_note()))
    }

    /// Drops the log entries whose 365 days are over and whose number the
    /// store has noted for this file id, in the order of their numbers.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`], [`ResidentKeyErrorV1::Closed`]
    /// and the errors of a write.
    pub fn drop_due_entries(&mut self, now: WallTime, noted: Option<NonZeroU64>) -> Result<()> {
        self.usable()?;
        let noted = noted.map_or(0, NonZeroU64::get);
        let numbers: BTreeSet<u64> = self.content.shared.log.iter().map(|e| e.number).collect();
        let through = numbers
            .into_iter()
            .take_while(|number| *number <= noted && self.is_due(*number, now))
            .last();
        let Some(through) = through else {
            return Ok(());
        };
        let mut next = self.content.clone();
        next.shared.log.retain(|entry| entry.number > through);
        next.host.first_held.retain(|note| note.number > through);
        next.shared.dropped_through = through;
        self.commit(next)
    }

    const fn not_closed(&self) -> Result<()> {
        match self.phase {
            Phase::Closed => Err(ResidentKeyErrorV1::Closed),
            _ => Ok(()),
        }
    }

    const fn usable(&self) -> Result<()> {
        match self.phase {
            Phase::Started => Ok(()),
            Phase::Closed => Err(ResidentKeyErrorV1::Closed),
            _ => Err(ResidentKeyErrorV1::NotStarted),
        }
    }

    /// Whether a confirmed copy, or without a backup the file, holds the log
    /// entries of a number.
    fn is_held(&self, number: u64) -> bool {
        let notes = &self.content.host.first_held;
        notes.iter().any(|note| note.number == number)
    }

    fn is_due(&self, number: u64, now: WallTime) -> bool {
        self.content.host.first_held.iter().any(|note| {
            note.number == number
                && now.as_micros().saturating_sub(note.time.as_micros()) >= KEPT_MICROS
        })
    }

    /// Without a backup the file stands in for a confirmed copy, so a new
    /// entry is held as soon as it is written.
    fn hold_without_backup(&self, next: &mut ResidentKeyFileV1, now: WallTime) {
        let added = next.shared.log.len() > self.content.shared.log.len();
        if added && next.host.backup.is_none() {
            next.host.first_held.push(ResidentFirstHeldV1 {
                number: self.content.shared.number + 1,
                time: now,
            });
        }
    }

    /// The keys of a role that are neither handed out nor reserved.
    fn unassigned(&self, content: &ResidentKeyFileV1, role: ResidentRoleV1) -> Vec<[u8; 16]> {
        let handed_out: BTreeSet<&[u8; 16]> = content.host.handed_out.iter().collect();
        content
            .shared
            .keys
            .iter()
            .filter(|entry| entry.role == role)
            .map(|entry| entry.key.id())
            .filter(|id| !handed_out.contains(id) && !self.reserved.contains(id))
            .collect()
    }

    /// The keys of a role that may be assigned now: with a backup, those that
    /// a confirmed copy holds.
    fn ready(&self, role: ResidentRoleV1) -> Vec<[u8; 16]> {
        let host = &self.content.host;
        let held: BTreeSet<&[u8; 16]> = host.held_keys.iter().collect();
        let mut ready = self.unassigned(&self.content, role);
        ready.retain(|id| host.backup.is_none() || held.contains(id));
        ready
    }

    /// What the store must note about this file and its held entries.
    fn store_note(&self) -> ResidentStoreNoteV1 {
        let shared = &self.content.shared;
        let host = &self.content.host;
        let mut erasures = BTreeSet::new();
        let mut grants = Vec::new();
        for entry in shared.log.iter().filter(|e| self.is_held(e.number)) {
            match &entry.deletion {
                ResidentDeletionV1::Erasure { erasure_id, .. } => {
                    erasures.insert(erasure_id.to_bytes());
                }
                ResidentDeletionV1::PermissionEnded {
                    grant_timeline,
                    grant_event,
                    ..
                } => grants.push(ResidentGrantRefV1 {
                    timeline: *grant_timeline,
                    event: *grant_event,
                }),
                ResidentDeletionV1::RetentionEnded { .. } => {}
            }
        }
        let number = if host.backup.is_some() {
            host.confirmed_copy.map(|note| note.number)
        } else {
            Some(shared.number)
        };
        ResidentStoreNoteV1 {
            holder: shared.holder,
            file_id: shared.file_id,
            number: number.and_then(NonZeroU64::new),
            erasures: erasures.into_iter().collect(),
            grants,
        }
    }

    /// The one way to change the file: the number goes up by one if the part
    /// that the copy holds differs, the size bounds are checked and the whole
    /// content is written.
    fn commit(&mut self, mut next: ResidentKeyFileV1) -> Result<()> {
        if differs(&self.content.shared, &next.shared) {
            next.shared.number = self.content.shared.number + 1;
        }
        let keys = key_count(&next);
        if keys > key_count(&self.content) && !key_fits(keys, next.encoded_len()) {
            return Err(ResidentKeyErrorV1::Full);
        }
        if !fits(&self.content, &next) {
            return Err(ResidentKeyErrorV1::DeletionDoesNotFit);
        }
        self.persist(next)
    }

    /// Writes a content and takes it over once the directory is synced.
    fn persist(&mut self, next: ResidentKeyFileV1) -> Result<()> {
        let bytes = next
            .seal(&self.file_key)
            .map_err(|_| ResidentKeyErrorV1::Refused)?;
        match self.store(&bytes) {
            Ok(()) => {
                self.content = next;
                Ok(())
            }
            Err(Failed::BeforeRename) => Err(ResidentKeyErrorV1::NotWritten),
            Err(Failed::Unknown) => self.settle(&bytes),
        }
    }

    /// Settles a write whose outcome is unknown: reads the file, which is the
    /// old or the new content, and writes that whole content once more.
    fn settle(&mut self, wanted: &[u8]) -> Result<()> {
        let read = read_file(
            &self.directory,
            self.names.file,
            &self.file_key,
            self.config.holder,
        );
        let rewritten = read.ok().filter(|(bytes, _)| self.store(bytes).is_ok());
        if let Some((bytes, content)) = rewritten {
            self.content = content;
            (bytes == wanted)
                .then_some(())
                .ok_or(ResidentKeyErrorV1::NotWritten)
        } else {
            self.phase = Phase::Closed;
            Err(ResidentKeyErrorV1::Closed)
        }
    }

    fn store(&mut self, bytes: &[u8]) -> std::result::Result<(), Failed> {
        let name = self.names.file;
        let hook = &mut self.hook;
        Unfinished::create(&self.directory, name, hook)
            .and_then(|mut file| {
                file.fill(bytes, hook)
                    .and_then(|()| file.check_name())
                    .and_then(|()| hook(Step::Rechecked))
                    .map(|()| file)
            })
            .map_err(|_| Failed::BeforeRename)
            .and_then(|file| file.rename(name, hook).map_err(|_| Failed::Unknown))
    }
}

/// Opens the state directory and takes the lock of the key file.
fn enter(config: &ResidentKeyConfigV1) -> Result<(OwnedFd, OwnedFd)> {
    files::open_state_directory(&config.state_directory)
        .map_err(|_| ResidentKeyErrorV1::Unreadable)
        .and_then(|directory| {
            files::lock(&directory, Names::of(config.holder).lock).map(|lock| (directory, lock))
        })
}

fn read_file(
    directory: &OwnedFd,
    name: &str,
    file_key: &[u8; 32],
    holder: ResidentHolderV1,
) -> Result<(Vec<u8>, ResidentKeyFileV1)> {
    match files::read(directory, name, MAX_RESIDENT_KEY_FILE_BYTES) {
        Found::Nothing => Err(ResidentKeyErrorV1::Missing),
        Found::File {
            bytes,
            private: true,
        } => ResidentKeyFileV1::open(&bytes, file_key, holder)
            .map(|content| (bytes, content))
            .map_err(|_| ResidentKeyErrorV1::Unreadable),
        _ => Err(ResidentKeyErrorV1::Unreadable),
    }
}

fn random<const N: usize>(fill: Fill) -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    fill(bytes.as_mut_slice())
        .map(|()| bytes)
        .map_err(|_| ResidentKeyErrorV1::Entropy)
}

fn new_key(role: ResidentRoleV1, fill: Fill) -> Result<ResidentKeyEntryV1> {
    random::<16>(fill).and_then(|id| {
        random::<32>(fill)
            .and_then(|material| {
                ResidentKeyV1::new(*id, *material).map_err(|_| ResidentKeyErrorV1::Entropy)
            })
            .map(|key| ResidentKeyEntryV1 { role, key })
    })
}

/// A new check code and signing seed beside the public recovery key.
fn new_backup(
    recovery: ResidentRecoveryPublicKeyV1,
    fill: Fill,
) -> Result<([u8; 5], ResidentBackupV1)> {
    random::<5>(fill).and_then(|code| {
        random::<32>(fill).map(|seed| {
            let backup = ResidentBackupV1 {
                signing_seed: ResidentSigningSeedV1::from_bytes(*seed),
                recovery_public_key: recovery,
            };
            (*code, backup)
        })
    })
}

/// An empty key file with a new file id and number 1.
fn new_content(
    holder: ResidentHolderV1,
    recovery: Option<ResidentRecoveryPublicKeyV1>,
    fill: Fill,
) -> Result<ResidentKeyFileV1> {
    let backup = recovery.map(|key| new_backup(key, fill)).transpose()?;
    let (check_code, backup) = backup.unzip();
    random::<16>(fill).map(|file_id| ResidentKeyFileV1 {
        shared: ResidentSharedPartV1 {
            holder,
            file_id: *file_id,
            number: 1,
            keys: Vec::new(),
            log: Vec::new(),
            dropped_through: 0,
            check_code,
        },
        host: ResidentHostPartV1 {
            kept_out_keys: Vec::new(),
            handed_out: Vec::new(),
            confirmed_copy: None,
            begun_copies: Vec::new(),
            held_keys: Vec::new(),
            first_held: Vec::new(),
            check_code_entered: false,
            receipt: None,
            just_restored: false,
            backup,
        },
    })
}

/// Whether the part that the copy holds differs. Keys and entries are only
/// appended and removed, so their order tells nothing more.
fn differs(old: &ResidentSharedPartV1, new: &ResidentSharedPartV1) -> bool {
    let ids = |part: &ResidentSharedPartV1| -> Vec<[u8; 16]> {
        part.keys.iter().map(|entry| entry.key.id()).collect()
    };
    ids(old) != ids(new)
        || old.log != new.log
        || old.dropped_through != new.dropped_through
        || old.check_code != new.check_code
}

const fn key_count(content: &ResidentKeyFileV1) -> usize {
    content.shared.keys.len() + content.host.kept_out_keys.len()
}

const fn key_fits(keys: usize, bytes: usize) -> bool {
    keys <= MAX_RESIDENT_KEYS && bytes <= MAX_BYTES_WITH_NEW_KEY
}

const fn entry_fits(before: usize, after: usize) -> bool {
    after <= MAX_BYTES_WITH_NEW_ENTRY || after <= before
}

/// Whether a change of the log, if there is one, still fits.
fn fits(old: &ResidentKeyFileV1, new: &ResidentKeyFileV1) -> bool {
    new.shared.log.len() <= old.shared.log.len() || entry_fits(old.counted_len(), new.counted_len())
}

fn find(content: &ResidentKeyFileV1, key_id: [u8; 16]) -> Option<&ResidentKeyEntryV1> {
    content
        .shared
        .keys
        .iter()
        .chain(&content.host.kept_out_keys)
        .find(|entry| entry.key.id() == key_id)
}

/// Takes keys and their marks out of a content.
fn forget(content: &mut ResidentKeyFileV1, key_ids: &[[u8; 16]]) {
    let stays = |entry: &ResidentKeyEntryV1| !key_ids.contains(&entry.key.id());
    content.shared.keys.retain(stays);
    content.host.kept_out_keys.retain(stays);
    content.host.handed_out.retain(|id| !key_ids.contains(id));
    content.host.held_keys.retain(|id| !key_ids.contains(id));
}

/// Adds the entry of a deletion, unless the log tells of it already, and
/// returns the highest number under which the log tells of it.
///
/// An erasure or an ended retention that destroys keys in steps gets one entry
/// for each step, with only the keys of that step and the time of the first.
fn record(
    log: &mut Vec<ResidentLogEntryV1>,
    mut deletion: ResidentDeletionV1,
    mut time: WallTime,
    number: u64,
) -> u64 {
    let told: Vec<&ResidentLogEntryV1> = log
        .iter()
        .filter(|entry| same_subject(&entry.deletion, &deletion))
        .collect();
    let latest = told.iter().map(|entry| entry.number).max();
    if let Some((latest, first)) = latest.zip(told.first()) {
        time = first.time;
        let named: BTreeSet<[u8; 16]> = told
            .iter()
            .flat_map(|entry| named_keys(&entry.deletion))
            .copied()
            .collect();
        match &mut deletion {
            ResidentDeletionV1::PermissionEnded { .. } => return latest,
            ResidentDeletionV1::RetentionEnded { key_ids, .. }
            | ResidentDeletionV1::Erasure { key_ids, .. } => {
                key_ids.retain(|id| !named.contains(id));
                if key_ids.is_empty() {
                    return latest;
                }
            }
        }
    }
    log.push(ResidentLogEntryV1 {
        number,
        time,
        deletion,
    });
    number
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
