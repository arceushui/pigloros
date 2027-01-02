//! One holder's key file: its lock, its one way to change and its keys.

mod again;
mod copies;
mod files;
mod finish;
mod jobs;
mod leave;
mod place;
mod recovery;
mod restore;
mod restore_record;
mod standing;
mod unknown;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::SystemTime;

use pos_core::{
    EntityId, Hash, PersonRowKeyV1, PersonSealSessionV1, ResidentFileNoteV1, ResidentHolderV1,
    ResidentLoggedErasureV1, ResidentNotedFileV1, ResidentRoleV1, TimelineEventEnvelopeInputV1,
    WallTime,
};
use pos_crypto::person_record::{PersonKeyV1, PersonRecordErrorV1, PersonRowV1};
use pos_crypto::person_session::{PersonKeySessionV1, PersonSaltsV1};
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
use pos_crypto::subject_ciphertext::SubjectCiphertextV2;
use pos_crypto::subject_key::SubjectKeyUseV1;
use rustix::fd::OwnedFd;
use zeroize::Zeroizing;

use crate::{
    grant_of, named_keys, GrowingLog, ResidentFileFactsV1, ResidentFilePlanV1, ResidentKeyErrorV1,
    ResidentKeyFactV1, ResidentLogFactV1, ResidentStartLeftV1, ResidentStartPlanV1,
};
pub use again::{ResidentNewFileV1, ResidentStartedAgainV1};
use copies::Copies;
pub use copies::{ResidentNotOursHoldV1, ResidentReceiptStateV1, ResidentStatusV1};
use files::{Found, Hook, Step, Unfinished};
pub use finish::{ResidentFinishedRestoreV1, ResidentFinishedV1};
pub use jobs::{
    ResidentCopiedV1, ResidentCopyJobV1, ResidentCopyOutcomeV1, ResidentLookJobV1, ResidentLookV1,
    ResidentPlaceJobV1, ResidentPlaceSetUpV1,
};
use leave::Leave;
pub use place::ResidentPlaceMountV1;
pub use restore::{ResidentRestoreCheckV1, ResidentRestoreV1, ResidentRestoredV1};
pub use restore_record::ResidentRestoreNoteV1;

/// The ready keys made at once for one role.
const BATCH: usize = 32;
/// More are made when at most this many of a role are left.
const LOW: usize = 16;
/// No new key is made if the key file would then be longer.
const MAX_BYTES_WITH_NEW_KEY: usize = 16_777_216;
/// No log entry is written past this size, unless the file doesn't get longer.
const MAX_BYTES_WITH_NEW_ENTRY: usize = 58_720_256;
/// What the first confirmed copy of a new file with a backup adds to it at
/// most, besides the id of each key that the copy holds: its own notes, and a
/// note of a copy begun for each of many restarts before it is confirmed.
const FIRST_COPY_BYTES: usize = 4_096;
/// How long an entry stays after a confirmed copy first held it: 365 days.
const KEPT_MICROS: u64 = 31_536_000_000_000;

type Result<T> = std::result::Result<T, ResidentKeyErrorV1>;

/// The source of random bytes.
type Fill = fn(&mut [u8]) -> std::result::Result<(), getrandom::Error>;

/// The names of one holder's files.
struct Names {
    file: &'static str,
    lock: &'static str,
    /// The record of the last restore.
    record: &'static str,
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
                record: "resident-keys.v1.restored",
                copy: "resident-keys.v1.copy",
                mark: "resident-keys.v1.place",
            },
            ResidentHolderV1::Inference => &Self {
                file: "provenance-keys.v1",
                lock: "provenance-keys.v1.lock",
                record: "provenance-keys.v1.restored",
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

impl ResidentKeyConfigV1 {
    /// Whether anything stands under the key file's name, readable or not.
    /// Takes no lock and opens nothing.
    #[must_use]
    pub fn key_file_there(&self) -> bool {
        let path = self.state_directory.join(Names::of(self.holder).file);
        !fs::symlink_metadata(path).is_err_and(|error| error.kind() == ErrorKind::NotFound)
    }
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
    /// How often the file has been written since it was opened.
    writes: u64,
    phase: Phase,
    reserved: BTreeSet<[u8; 16]>,
    copies: Copies,
    fill: Fill,
    hook: Hook,
    /// Set while a content is written again, which keeps its time.
    written: Option<SystemTime>,
}

impl fmt::Debug for ResidentKeyHolder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentKeyHolder")
            .field("holder", &self.config.holder)
            .finish_non_exhaustive()
    }
}

/// What there is to say about a start that is finished.
#[must_use = "what a start has to say is lost unless the host says it"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentStartDoneV1 {
    /// Set to [`ResidentKeyErrorV1::RestoreNotFinished`] if the record of a
    /// restore couldn't get its name. The holder is started all the same.
    pub record: Option<ResidentKeyErrorV1>,
}

const CONSENT_PURPOSE_FIELD: &str = "purpose";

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

    /// Encrypts the content of a revision or export seal as the row of
    /// `person` at `epoch`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at 3 unless the lent
    /// keys are one person data key, and the errors of
    /// [`PersonRowV1::encrypt`].
    pub fn seal_person_row(
        &self,
        person: EntityId,
        epoch: u64,
        revision: impl Into<PersonRowKeyV1>,
        content: &[u8],
    ) -> std::result::Result<PersonRowV1, PersonRecordErrorV1> {
        self.person_key(person, epoch)
            .and_then(|key| PersonRowV1::encrypt(key, revision, content))
    }

    /// Opens the stored row of a revision or export seal of `person` at
    /// `epoch`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at 3 unless the lent
    /// keys are one person data key, and the errors of
    /// [`PersonRowV1::from_bytes`] and [`PersonRowV1::decrypt`].
    pub fn open_person_row(
        &self,
        person: EntityId,
        epoch: u64,
        revision: impl Into<PersonRowKeyV1>,
        row: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        self.person_key(person, epoch)
            .and_then(|key| PersonRowV1::from_bytes(row).and_then(|row| row.decrypt(key, revision)))
    }

    /// Encrypts the purpose of a consent grant that `event` records, under
    /// the person key of its entity at `epoch`.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at 3 unless the lent
    /// keys are one person data key, and the errors of
    /// [`SubjectCiphertextV2::encrypt`].
    pub fn seal_consent_purpose(
        &self,
        epoch: u64,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
        purpose: &[u8],
    ) -> std::result::Result<SubjectCiphertextV2, PersonRecordErrorV1> {
        self.person_key(event.entity_id, epoch).and_then(|key| {
            SubjectCiphertextV2::encrypt(
                key,
                SubjectKeyUseV1::Bootstrap,
                event,
                public_header,
                CONSENT_PURPOSE_FIELD,
                purpose,
            )
        })
    }

    /// Opens the purpose of the consent grant that `event` records.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at 3 unless the lent
    /// keys are one person data key, and the errors of
    /// [`SubjectCiphertextV2::decrypt`].
    pub fn open_consent_purpose(
        &self,
        sealed: &SubjectCiphertextV2,
        event: &TimelineEventEnvelopeInputV1,
        public_header: &[u8],
    ) -> std::result::Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        self.person_key(event.entity_id, sealed.epoch())
            .and_then(|key| {
                sealed.decrypt(
                    key,
                    SubjectKeyUseV1::Bootstrap,
                    event,
                    public_header,
                    CONSENT_PURPOSE_FIELD,
                )
            })
    }

    /// Lends the person data key of `person` at `epoch` to one store command,
    /// which drops the session when it ends.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::ContextMismatch`] at 3 unless the lent
    /// keys are one person data key.
    pub fn person_session(
        &self,
        person: EntityId,
        epoch: u64,
    ) -> std::result::Result<Box<dyn PersonSealSessionV1>, PersonRecordErrorV1> {
        self.person_key(person, epoch).map(|key| {
            let salts = PersonSaltsV1::RANDOM;
            let session = PersonKeySessionV1::new(key.key.clone(), person, epoch, salts);
            Box::new(session) as Box<dyn PersonSealSessionV1>
        })
    }

    fn person_key(
        &self,
        person: EntityId,
        epoch: u64,
    ) -> std::result::Result<PersonKeyV1<'_>, PersonRecordErrorV1> {
        match (self.role, self.keys.as_slice()) {
            (ResidentRoleV1::PersonData, [key]) => Ok(PersonKeyV1 { key, person, epoch }),
            _ => Err(PersonRecordErrorV1::ContextMismatch { ordinal: 3 }),
        }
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
            writes: 0,
            phase: Phase::Opened,
            reserved: BTreeSet::new(),
            copies: Copies::default(),
            fill: getrandom::fill,
            hook: files::no_hook(),
            written: None,
        }
    }

    /// The entries of the deletion log, in their order.
    #[must_use]
    pub const fn log(&self) -> &[ResidentLogEntryV1] {
        self.content.shared.log.as_slice()
    }

    /// How often the file has been written since it was opened.
    ///
    /// A change that was refused for its size has room only after another
    /// write.
    #[must_use]
    pub const fn writes(&self) -> u64 {
        self.writes
    }

    /// What the file says, without any key.
    #[must_use]
    pub fn facts(&self) -> ResidentFileFactsV1 {
        let shared = &self.content.shared;
        let host = &self.content.host;
        let handed_out: BTreeSet<&[u8; 16]> = host.handed_out.iter().collect();
        let held = self.first_held();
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
                    held: held.contains_key(&entry.number),
                })
                .collect(),
            confirmed_number: host.confirmed_copy.map(|note| note.number),
            stands_in: stands_in(&self.content),
            backup: host.backup.is_some(),
        }
    }

    /// The first file step of a start: [`Self::begin_file_start`] with the
    /// file part of a plan.
    ///
    /// Takes the plan and returns it for the store and the Gateway to apply,
    /// without the rows of keys that stay. Also returns what didn't fit. The
    /// rows of those keys stay `destruction-pending`.
    ///
    /// # Errors
    /// Returns the errors of [`Self::begin_file_start`].
    pub fn begin_start(
        &mut self,
        plan: ResidentStartPlanV1,
        now: WallTime,
    ) -> Result<(ResidentStartPlanV1, ResidentStartLeftV1)> {
        self.begin_file_start(&plan.file, now)
            .map(|left| (plan.without_kept_keys(&left.keys), left))
    }

    /// The first file step of a start, for a plan whose other parts are
    /// applied elsewhere: the log entries that are missing, the keys to destroy
    /// and the marks, in one change.
    ///
    /// Returns what didn't fit, for the operator to be told: the entries that
    /// aren't logged and the keys that stay because of them. Whoever applies
    /// the rest of the plan leaves out those keys with
    /// [`ResidentStartPlanV1::without_kept_keys`].
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::StalePlan`] if the file has another id or
    /// number than the plan was checked for, [`ResidentKeyErrorV1::Closed`] and
    /// the errors of a write.
    pub fn begin_file_start(
        &mut self,
        plan: &ResidentFilePlanV1,
        now: WallTime,
    ) -> Result<ResidentStartLeftV1> {
        let leave = self.accepted(plan)?;
        let actions = &plan.actions;
        let number = self.content.shared.number + 1;
        let mut next = self.content.clone();
        // The marks come first, so that an entry is measured with them.
        mark(&mut next, &actions.mark);
        let left = add_entries(&self.content, &mut next, &actions.log, number);
        let kept: BTreeSet<[u8; 16]> = left.keys.iter().copied().collect();
        let destroyed: Vec<[u8; 16]> = actions
            .destroy
            .iter()
            .copied()
            .filter(|id| !kept.contains(id))
            .collect();
        forget(&mut next, &destroyed);
        self.hold_as_stand_in(&mut next, now);
        self.commit(next, leave).map(|()| {
            self.phase = Phase::Starting;
            left
        })
    }

    /// The last file step of a start: the mark *just restored* goes. Only
    /// now is the holder started. Call it when all store changes of the start
    /// have committed. Before the mark goes, an unfinished restore record
    /// that belongs to the file gets its name, and any other is removed.
    /// Returns what there is to say about that.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`] before [`Self::begin_start`],
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn finish_start(&mut self) -> Result<ResidentStartDoneV1> {
        let leave = self.starting()?;
        let record = self.names.record;
        let named = restore_record::settle(&self.directory, record, &self.content, &mut self.hook);
        let mut next = self.content.clone();
        next.host.just_restored = false;
        self.commit(next, leave).map(|()| {
            self.phase = Phase::Started;
            self.copies.due_now();
            let record = named.err().map(|_| ResidentKeyErrorV1::RestoreNotFinished);
            ResidentStartDoneV1 { record }
        })
    }

    /// Takes the public recovery key, makes the signing seed and the check
    /// code, and returns the checking key. `noted` is what the store has noted
    /// of this holder's key files.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] while the key file is older than
    /// `noted` says, [`ResidentKeyErrorV1::BackupExists`] if there is a backup,
    /// [`ResidentKeyErrorV1::Closed`], [`ResidentKeyErrorV1::Entropy`] and the
    /// errors of a write.
    pub fn set_up_backup(
        &mut self,
        recovery: ResidentRecoveryPublicKeyV1,
        noted: &[ResidentNotedFileV1],
    ) -> Result<ResidentCheckingKeyV1> {
        let leave = self.not_older_than(noted)?;
        if self.content.host.backup.is_some() {
            return Err(ResidentKeyErrorV1::BackupExists);
        }
        new_backup(recovery, self.fill).and_then(|(code, backup)| {
            let checking_key = backup.signing_seed.checking_key();
            let mut next = self.content.clone();
            next.shared.check_code = Some(code);
            next.host.backup = Some(backup);
            self.commit(next, leave).map(|()| {
                self.copies.due_now();
                checking_key
            })
        })
    }

    /// Compares the check code that the operator read from a copy, and notes
    /// that it was entered. `noted` is what the store has noted of this
    /// holder's key files.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] while the key file is older than
    /// `noted` says, [`ResidentKeyErrorV1::NoBackup`] without a backup,
    /// [`ResidentKeyErrorV1::WrongCheckCode`] for another code,
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn enter_check_code(&mut self, code: [u8; 5], noted: &[ResidentNotedFileV1]) -> Result<()> {
        let leave = self.not_older_than(noted)?;
        match self.content.shared.check_code {
            None => Err(ResidentKeyErrorV1::NoBackup),
            Some(own) if own != code => Err(ResidentKeyErrorV1::WrongCheckCode),
            Some(_) => {
                let mut next = self.content.clone();
                next.host.check_code_entered = true;
                self.commit(next, leave)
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
        let leave = self.started()?;
        let roles = if self.copies.foreign() {
            &[][..]
        } else {
            &self.config.roles[..]
        };
        let low: Vec<ResidentRoleV1> = roles
            .iter()
            .copied()
            .filter(|role| self.unassigned(&self.content, *role).len() <= LOW)
            .collect();
        // The content is copied only when there is something to add to it.
        if low.is_empty() {
            return Ok(0);
        }
        let mut next = self.content.clone();
        for role in low {
            for _ in 0..BATCH {
                next.shared.keys.push(new_key(role, self.fill)?);
            }
        }
        let made = next.shared.keys.len() - self.content.shared.keys.len();
        self.commit(next, leave).map(|()| {
            self.copies.due_now();
            made
        })
    }

    /// Makes, or finds, one key for a room without a backup and reserves it.
    /// It is never in the copy and doesn't wait for one.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::CopyNotOurs`] after a look that found a
    /// copy that isn't ours, and the errors of [`Self::make_keys`].
    pub fn make_kept_out_key(&mut self, role: ResidentRoleV1) -> Result<[u8; 16]> {
        let leave = self.started()?;
        if self.copies.foreign() {
            return Err(ResidentKeyErrorV1::CopyNotOurs);
        }
        let handed_out: BTreeSet<&[u8; 16]> = self.content.host.handed_out.iter().collect();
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
            None => self.add_kept_out_key(role, leave)?,
        };
        self.reserved.insert(id);
        Ok(id)
    }

    fn add_kept_out_key(&mut self, role: ResidentRoleV1, leave: Leave) -> Result<[u8; 16]> {
        new_key(role, self.fill).and_then(|entry| {
            let id = entry.key.id();
            let mut next = self.content.clone();
            next.host.kept_out_keys.push(entry);
            self.commit(next, leave).map(|()| id)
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

    /// The fingerprint of a reserved key, with which the store assigns it.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::UnknownKey`] for a key that isn't
    /// reserved, [`ResidentKeyErrorV1::NotStarted`] and
    /// [`ResidentKeyErrorV1::Closed`].
    pub fn reserved_material_digest(&self, key_id: [u8; 16]) -> Result<Hash> {
        self.usable()?;
        self.reserved
            .get(&key_id)
            .and_then(|id| find(&self.content, *id))
            .map(|entry| entry.key.material_digest())
            .ok_or(ResidentKeyErrorV1::UnknownKey)
    }

    /// Marks a reserved key as handed out, after its assignment has committed
    /// in the store.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::UnknownKey`] for a key that isn't
    /// reserved, [`ResidentKeyErrorV1::NotStarted`],
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn mark_handed_out(&mut self, key_id: [u8; 16]) -> Result<()> {
        let leave = self.started()?;
        if !self.reserved.contains(&key_id) {
            return Err(ResidentKeyErrorV1::UnknownKey);
        }
        let mut next = self.content.clone();
        next.host.handed_out.push(key_id);
        self.commit(next, leave).map(|()| {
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
        self.lend(key_ids).map(|lent| use_keys(&lent))
    }

    /// The keys of [`Self::with_keys`], if they may be lent together.
    fn lend(&self, key_ids: &[[u8; 16]]) -> Result<ResidentLentKeys> {
        self.usable()?;
        let found: Vec<&ResidentKeyEntryV1> = key_ids
            .iter()
            .filter(|id| self.content.host.handed_out.contains(id))
            .filter_map(|id| find(&self.content, *id))
            .collect();
        match found.first().map(|entry| entry.role) {
            Some(role) if found.len() == key_ids.len() && found.iter().all(|e| e.role == role) => {
                Ok(ResidentLentKeys {
                    role,
                    keys: found.iter().map(|entry| entry.key.clone()).collect(),
                })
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
    /// entry that the file can't hold or that names a person's data key and
    /// isn't an erasure's, [`ResidentKeyErrorV1::NotStarted`],
    /// [`ResidentKeyErrorV1::Closed`] and the errors of a write.
    pub fn destroy(
        &mut self,
        deletion: ResidentDeletionV1,
        time: WallTime,
        now: WallTime,
    ) -> Result<Option<ResidentFileNoteV1>> {
        let keys = named_keys(&deletion).to_vec();
        let leave = self.may_destroy(&deletion, &keys)?;
        let mut next = self.content.clone();
        let number = next.shared.number + 1;
        let told = record(&mut next.shared.log, deletion, time, number);
        forget(&mut next, &keys);
        self.hold_as_stand_in(&mut next, now);
        self.commit(next, leave)?;
        self.copies.due_now();
        self.reserved.retain(|id| !keys.contains(id));
        let held = self.first_held().contains_key(&told);
        Ok(held.then(|| self.store_note()))
    }

    /// Only an erasure names a person's data key.
    fn may_destroy(&self, deletion: &ResidentDeletionV1, keys: &[[u8; 16]]) -> Result<Leave> {
        self.started().and_then(|leave| {
            let erasure = matches!(deletion, ResidentDeletionV1::Erasure { .. });
            if !erasure && self.names_person_data(keys) {
                Err(ResidentKeyErrorV1::Refused)
            } else {
                Ok(leave)
            }
        })
    }

    /// Whether one of these keys is in the file as a person's data key, which
    /// has no room and no permission.
    fn names_person_data(&self, key_ids: &[[u8; 16]]) -> bool {
        key_ids
            .iter()
            .filter_map(|id| find(&self.content, *id))
            .any(|entry| entry.role == ResidentRoleV1::PersonData)
    }

    /// Drops the log entries whose 365 days are over and whose number the
    /// store has noted for this file id, in the order of their numbers.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`], [`ResidentKeyErrorV1::Closed`]
    /// and the errors of a write.
    pub fn drop_due_entries(&mut self, now: WallTime, noted: Option<NonZeroU64>) -> Result<()> {
        let leave = self.started()?;
        let noted = noted.map_or(0, NonZeroU64::get);
        let numbers: BTreeSet<u64> = self.content.shared.log.iter().map(|e| e.number).collect();
        let held = self.first_held();
        let through = numbers
            .into_iter()
            .take_while(|number| {
                *number <= noted && held.get(number).is_some_and(|first| is_due(*first, now))
            })
            .last();
        let Some(through) = through else {
            return Ok(());
        };
        let mut next = self.content.clone();
        next.shared.log.retain(|entry| entry.number > through);
        next.host.first_held.retain(|note| note.number > through);
        next.shared.dropped_through = through;
        self.commit(next, leave)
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

    /// When a confirmed copy, or the file that stands in for one, first held
    /// each log number that it holds.
    fn first_held(&self) -> BTreeMap<u64, WallTime> {
        let notes = self.content.host.first_held.iter();
        notes.map(|note| (note.number, note.time)).collect()
    }

    /// While the file stands in for a confirmed copy, a new entry is held as
    /// soon as it is written, unless the last look found a copy that isn't
    /// ours.
    fn hold_as_stand_in(&self, next: &mut ResidentKeyFileV1, now: WallTime) {
        let added = next.shared.log.len() > self.content.shared.log.len();
        if added && stands_in(next) && !self.copies.foreign() {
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

    /// The keys of a role that may be assigned now: once a copy is begun,
    /// those that a confirmed copy holds.
    fn ready(&self, role: ResidentRoleV1) -> Vec<[u8; 16]> {
        let held: BTreeSet<&[u8; 16]> = self.content.host.held_keys.iter().collect();
        let stands_in = stands_in(&self.content);
        let mut ready = self.unassigned(&self.content, role);
        ready.retain(|id| stands_in || held.contains(id));
        ready
    }

    /// What the store must note about this file and its held entries.
    ///
    /// A host asks again once a start is finished, since the plan of a start
    /// is made before the entries that the start itself adds.
    #[must_use]
    pub fn store_note(&self) -> ResidentFileNoteV1 {
        let shared = &self.content.shared;
        let host = &self.content.host;
        let held = self.first_held();
        let held_entry = |number: u64| held.contains_key(&number);
        let mut logged_erasures: Vec<ResidentLoggedErasureV1> = Vec::new();
        let mut told = BTreeSet::new();
        for entry in shared.log.iter().filter(|e| held_entry(e.number)) {
            if let ResidentDeletionV1::Erasure {
                person,
                request_digest,
                ..
            } = &entry.deletion
            {
                if told.insert(*request_digest) {
                    logged_erasures.push(ResidentLoggedErasureV1 {
                        request: *request_digest,
                        person: *person,
                        time: entry.time,
                    });
                }
            }
        }
        let logged_grants = shared
            .log
            .iter()
            .filter(|entry| held_entry(entry.number))
            .filter_map(|entry| grant_of(&entry.deletion))
            .collect();
        let number = if stands_in(&self.content) {
            Some(shared.number)
        } else {
            host.confirmed_copy.map(|note| note.number)
        };
        ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id: shared.file_id,
                number: number.and_then(NonZeroU64::new),
            },
            logged_erasures,
            logged_grants,
        }
    }

    /// The one way to change the file: the number goes up by one if the part
    /// that the copy holds differs, the size bounds are checked and the whole
    /// content is written.
    fn commit(&mut self, mut next: ResidentKeyFileV1, _leave: Leave) -> Result<()> {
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

    /// Writes a content and takes it over once the directory is synced. A
    /// change of the file goes through [`Self::commit`]; only a whole file, a
    /// new one or the one that is there, is written with this directly.
    fn persist(&mut self, next: ResidentKeyFileV1) -> Result<()> {
        next.seal(&self.file_key)
            .map_err(unsealable)
            .and_then(|bytes| self.replace(next, &bytes))
    }

    /// The write of [`Self::persist`], for a content that is sealed already.
    fn replace(&mut self, next: ResidentKeyFileV1, bytes: &[u8]) -> Result<()> {
        match self.store(bytes) {
            Ok(()) => {
                self.take_over(next);
                Ok(())
            }
            Err(Failed::BeforeRename) => Err(ResidentKeyErrorV1::NotWritten),
            Err(Failed::Unknown) => self.settle(bytes),
        }
    }

    /// Takes over a content that has just been written.
    fn take_over(&mut self, content: ResidentKeyFileV1) {
        self.content = content;
        self.writes += 1;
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
            self.take_over(content);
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
        let written = self.written;
        let hook = &mut self.hook;
        Unfinished::create(&self.directory, name, hook)
            .and_then(|mut file| {
                file.fill(bytes, hook)
                    .and_then(|()| written.map_or(Ok(()), |time| file.date(time)))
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

/// Whether the key file stands in for the last confirmed copy: until the first
/// copy of a backup is begun.
const fn stands_in(content: &ResidentKeyFileV1) -> bool {
    content.host.confirmed_copy.is_none() && content.host.begun_copies.is_empty()
}

const fn is_due(first_held: WallTime, now: WallTime) -> bool {
    now.as_micros().saturating_sub(first_held.as_micros()) >= KEPT_MICROS
}

const fn key_count(content: &ResidentKeyFileV1) -> usize {
    content.shared.keys.len() + content.host.kept_out_keys.len()
}

const fn key_fits(keys: usize, bytes: usize) -> bool {
    keys <= MAX_RESIDENT_KEYS && bytes <= MAX_BYTES_WITH_NEW_KEY
}

/// Whether a new file with a backup, of this length before it notes the copy
/// that it begins and with this many keys for the copy, can still note its
/// first confirmed copy. Without that no deletion would ever be final.
const fn first_copy_fits(bytes: usize, keys: usize) -> bool {
    bytes + 17 * keys + FIRST_COPY_BYTES <= MAX_RESIDENT_KEY_FILE_BYTES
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
    let gone: BTreeSet<&[u8; 16]> = key_ids.iter().collect();
    let stays = |entry: &ResidentKeyEntryV1| !gone.contains(&entry.key.id());
    content.shared.keys.retain(stays);
    content.host.kept_out_keys.retain(stays);
    content.host.handed_out.retain(|id| !gone.contains(id));
    content.host.held_keys.retain(|id| !gone.contains(id));
}

/// Marks as handed out the keys that are there and not marked yet.
fn mark(content: &mut ResidentKeyFileV1, key_ids: &[[u8; 16]]) {
    let entries = content.shared.keys.iter();
    let there: BTreeSet<[u8; 16]> = entries
        .chain(&content.host.kept_out_keys)
        .map(|entry| entry.key.id())
        .collect();
    let mut marked: BTreeSet<[u8; 16]> = content.host.handed_out.iter().copied().collect();
    let unmarked = key_ids
        .iter()
        .copied()
        .filter(|id| there.contains(id) && marked.insert(*id));
    content.host.handed_out.extend(unmarked);
}

/// The error for a content that can't be sealed. Only a log too long for any
/// key file passes the size bound of a reader.
fn unsealable(error: ResidentErrorV1) -> ResidentKeyErrorV1 {
    if error == ResidentErrorV1::BoundsExceeded {
        ResidentKeyErrorV1::DeletionDoesNotFit
    } else {
        ResidentKeyErrorV1::Refused
    }
}

/// Adds the entry of a deletion to a log, and returns the highest number under
/// which the log tells of it.
fn record(
    log: &mut Vec<ResidentLogEntryV1>,
    deletion: ResidentDeletionV1,
    time: WallTime,
    number: u64,
) -> u64 {
    let mut growing = GrowingLog::new(std::mem::take(log));
    let told = growing.record(deletion, time, number);
    *log = growing.entries;
    told
}

/// Adds the entries of a start to `next` and takes out the keys that they
/// name. An entry that doesn't fit the file is left, and its keys with it.
fn add_entries(
    before: &ResidentKeyFileV1,
    next: &mut ResidentKeyFileV1,
    deletions: &[(ResidentDeletionV1, WallTime)],
    number: u64,
) -> ResidentStartLeftV1 {
    // With room for all entries beside every key, each one fits on its own, so
    // they are added at once.
    let mut all = next.clone();
    let mut log = GrowingLog::new(std::mem::take(&mut all.shared.log));
    for (deletion, time) in deletions {
        log.record(deletion.clone(), *time, number);
    }
    all.shared.log = log.entries;
    if all.counted_len() <= MAX_BYTES_WITH_NEW_ENTRY {
        let named: Vec<[u8; 16]> = deletions
            .iter()
            .flat_map(|(deletion, _)| named_keys(deletion))
            .copied()
            .collect();
        forget(&mut all, &named);
        *next = all;
        return ResidentStartLeftV1::default();
    }
    // Only a file at the limit gets here: each entry is tried on its own.
    let mut entries = Vec::new();
    for (deletion, time) in deletions {
        let mut trial = next.clone();
        record(&mut trial.shared.log, deletion.clone(), *time, number);
        forget(&mut trial, named_keys(deletion));
        if fits(before, &trial) {
            *next = trial;
        } else {
            entries.push(deletion.clone());
        }
    }
    ResidentStartLeftV1::of(entries)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
