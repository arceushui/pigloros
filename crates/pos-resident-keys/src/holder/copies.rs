//! The holder's side of the copy: looking, noting, confirming, setting up a
//! second place and when to try again.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Weak};

use pos_core::{ResidentFileNoteV1, ResidentNotedFileV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::copy::{resident_copy_digest_v1, seal_resident_copy_v1};
use pos_crypto::resident::key_file::{
    ResidentCopyNoteV1, ResidentFirstHeldV1, ResidentKeyFileV1, ResidentReceiptNoteV1,
};
use pos_crypto::resident::keys::ResidentCheckingKeyV1;
use pos_crypto::resident::text::ResidentReceiptTextV1;

use super::jobs::Token;
use super::leave::Leave;
use super::place::{Place, ResidentPlaceMountV1};
use super::restore_record::{self, ResidentRestoreNoteV1};
use super::{
    files, random, unsealable, Names, ResidentCopiedV1, ResidentCopyJobV1, ResidentCopyOutcomeV1,
    ResidentKeyConfigV1, ResidentKeyHolder, ResidentLookJobV1, ResidentLookV1, ResidentPlaceJobV1,
    ResidentPlaceSetUpV1, Result, MAX_BYTES_WITH_NEW_KEY,
};
use crate::{ResidentKeyErrorV1, ResidentPlaceAnswerV1};

/// The wait after a failed try: one minute, then twice as long each time.
const FIRST_WAIT_MICROS: u64 = 60_000_000;
/// The longest wait after a failed try.
const LONGEST_WAIT_MICROS: u64 = 3_600_000_000;
/// The wait after a copy that is confirmed.
const DAY_MICROS: u64 = 86_400_000_000;
/// What a copy may take beyond the length of its key file.
const COPY_OVERHEAD_BYTES: u64 = 65_792;

/// A sealed copy that is kept while the number stays.
pub(super) struct Sealed {
    note: ResidentCopyNoteV1,
    bytes: Arc<[u8]>,
    /// The keys that the copy holds.
    keys: Vec<[u8; 16]>,
    /// The jobs for these bytes that haven't said that they failed before the
    /// rename; none at all while no job was made and the note isn't written.
    jobs: Option<Vec<Weak<()>>>,
    /// The note of an earlier copy that never got to the second place.
    replaces: Option<ResidentCopyNoteV1>,
}

impl Sealed {
    /// The begun note that a copy of another number takes the place of. A copy
    /// that may have reached the second place keeps its note.
    fn stale_note(&self) -> Option<ResidentCopyNoteV1> {
        self.jobs
            .as_ref()
            .map_or(self.replaces, |open| open.is_empty().then_some(self.note))
    }

    /// Takes the report of a job that failed before its rename.
    fn stayed_away(&mut self, job: &Weak<()>) {
        if let Some(open) = &mut self.jobs {
            open.retain(|other| !other.ptr_eq(job));
        }
    }
}

/// What a holder remembers about its copy while it runs.
#[derive(Default)]
pub(super) struct Copies {
    /// The job that is out, and since when.
    out: Option<(Weak<()>, WallTime)>,
    sealed: Option<Sealed>,
    answer: Option<ResidentPlaceAnswerV1>,
    /// The last look that reached a copy found one that isn't ours. Only the
    /// answer of a later look lifts this.
    foreign: bool,
    /// The wait after the last try, in microseconds, if it failed.
    wait: u64,
    /// When the next try is due, in microseconds since 1970.
    due: u64,
}

impl Copies {
    pub(super) const fn foreign(&self) -> bool {
        self.foreign
    }

    fn take(&mut self, answer: ResidentPlaceAnswerV1) {
        self.answer = Some(answer);
        if answer != ResidentPlaceAnswerV1::Away {
            self.foreign = answer == ResidentPlaceAnswerV1::NotOurs;
        }
    }

    /// Makes a copy due now.
    pub(super) const fn due_now(&mut self) {
        self.due = 0;
    }

    /// Drops what was sealed of an earlier key file, keeps what was sealed of
    /// the new one and makes a copy of it due.
    pub(super) fn new_file(&mut self, first: Option<Sealed>) {
        self.sealed = first;
        self.due_now();
    }

    fn failed(&mut self, now: WallTime) {
        self.wait = self
            .wait
            .saturating_mul(2)
            .clamp(FIRST_WAIT_MICROS, LONGEST_WAIT_MICROS);
        self.due = now.as_micros().saturating_add(self.wait);
    }

    const fn succeeded(&mut self, now: WallTime) {
        self.wait = 0;
        self.due = now.as_micros().saturating_add(DAY_MICROS);
    }

    fn out_since(&self) -> Option<WallTime> {
        self.out
            .as_ref()
            .filter(|(job, _)| job.strong_count() > 0)
            .map(|(_, since)| *since)
    }

    /// The token of a new job, while no other is out.
    fn take_job(&mut self, now: WallTime) -> Result<Token> {
        if self.out_since().is_some() {
            return Err(ResidentKeyErrorV1::JobOut);
        }
        let token = Arc::new(());
        self.out = Some((Arc::downgrade(&token), now));
        Ok(token)
    }
}

/// The receipt of a holder's latest confirmed deletions.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ResidentReceiptStateV1 {
    /// No copy is confirmed.
    NoCopy,
    /// A copy is confirmed and there is no receipt, as after a restore: the
    /// next one comes with the next deletion.
    AfterNextDeletion,
    Latest(ResidentReceiptTextV1),
}

/// Whether a copy that isn't ours holds deletions and new keys back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentNotOursHoldV1 {
    Off,
    /// A look found a copy that isn't ours and none since found otherwise: no
    /// new deletion is final and no key is made.
    On,
}

/// What the operator is shown about a holder.
pub struct ResidentStatusV1 {
    pub file_number: u64,
    pub confirmed_number: Option<u64>,
    /// The ready keys of each role in use.
    pub ready: Vec<(ResidentRoleV1, usize)>,
    /// The log entries of deletions that aren't final.
    pub deletions_not_final: usize,
    pub receipt: ResidentReceiptStateV1,
    /// The key file has reached 16 MiB, past which no key is made.
    pub file_is_large: bool,
    /// The key that checks this holder's signature on a copy.
    pub checking_key: Option<ResidentCheckingKeyV1>,
    pub check_code_entered: bool,
    pub second_place_named: bool,
    /// What the last look found.
    pub last_answer: Option<ResidentPlaceAnswerV1>,
    pub not_ours_hold: ResidentNotOursHoldV1,
    /// When the next look is due.
    pub next_copy_try: Option<WallTime>,
    /// Since when a job is out.
    pub job_out_since: Option<WallTime>,
    /// The record of the last restore of this key file, if there is one.
    pub restore: Option<ResidentRestoreNoteV1>,
}

impl fmt::Debug for ResidentStatusV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentStatusV1")
            .field("file_number", &self.file_number)
            .field("confirmed_number", &self.confirmed_number)
            .field("deletions_not_final", &self.deletions_not_final)
            .field("last_answer", &self.last_answer)
            .field("not_ours_hold", &self.not_ours_hold)
            .finish_non_exhaustive()
    }
}

/// The second place that a holder is told of, if one is named.
pub(super) fn second_place(config: &ResidentKeyConfigV1) -> Option<Place> {
    config.second_place.as_ref().map(|path| Place {
        path: path.clone(),
        elsewhere: [PathBuf::from("/"), config.state_directory.clone()]
            .into_iter()
            .chain(config.other_directories.iter().cloned())
            .collect(),
        names: Names::of(config.holder),
    })
}

impl ResidentKeyConfigV1 {
    /// Makes the checks of setting the second place up that change nothing,
    /// and says what is mounted there and where. Both are what the process
    /// sees, which in a sandbox may differ from what the host sees.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::PlaceRefused`] without a second place,
    /// for one that can't be set up and if the mount table doesn't tell.
    pub fn second_place_mount(&self) -> Result<ResidentPlaceMountV1> {
        second_place(self)
            .and_then(|place| place.mount())
            .ok_or(ResidentKeyErrorV1::PlaceRefused)
    }
}

/// Seals the first copy of a new file and notes it there as begun. No job has
/// written it, so the note of a later number takes its place.
pub(super) fn begin_first_copy(content: &mut ResidentKeyFileV1) -> Result<Sealed> {
    seal_copy(content, None).map(|mut sealed| {
        sealed.jobs = Some(Vec::new());
        content.host.begun_copies.push(sealed.note);
        sealed
    })
}

fn seal_copy(content: &ResidentKeyFileV1, replaces: Option<ResidentCopyNoteV1>) -> Result<Sealed> {
    seal_resident_copy_v1(content)
        .map_err(unsealable)
        .map(|bytes| Sealed {
            note: ResidentCopyNoteV1 {
                number: content.shared.number,
                digest: resident_copy_digest_v1(&bytes),
            },
            bytes: bytes.into(),
            keys: content
                .shared
                .keys
                .iter()
                .map(|entry| entry.key.id())
                .collect(),
            jobs: None,
            replaces,
        })
}

impl ResidentKeyHolder {
    fn receipt(&self) -> ResidentReceiptStateV1 {
        let shared = &self.content.shared;
        let host = &self.content.host;
        let latest = host.receipt.map(|receipt| {
            ResidentReceiptStateV1::Latest(ResidentReceiptTextV1 {
                holder: shared.holder,
                file_id: shared.file_id,
                number: receipt.number,
                time: receipt.time,
            })
        });
        latest.unwrap_or_else(|| {
            host.confirmed_copy
                .map_or(ResidentReceiptStateV1::NoCopy, |_| {
                    ResidentReceiptStateV1::AfterNextDeletion
                })
        })
    }

    /// A job that looks at the second place. It can be asked for before the
    /// holder is started, for the start check.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Closed`],
    /// [`ResidentKeyErrorV1::NoBackup`] and [`ResidentKeyErrorV1::JobOut`].
    pub fn begin_look(&mut self, now: WallTime) -> Result<ResidentLookJobV1> {
        self.not_closed()?;
        let host = &self.content.host;
        let checking_key = host
            .backup
            .as_ref()
            .ok_or(ResidentKeyErrorV1::NoBackup)?
            .signing_seed
            .checking_key();
        let confirmed = host.confirmed_copy;
        let begun = host.begun_copies.clone();
        let needed = (self.content.encoded_len() as u64).saturating_add(COPY_OVERHEAD_BYTES);
        let token = self.copies.take_job(now)?;
        Ok(ResidentLookJobV1 {
            place: second_place(&self.config),
            holder: self.config.holder,
            file_id: self.content.shared.file_id,
            checking_key,
            confirmed,
            begun,
            needed,
            token,
        })
    }

    /// Notes what a look found. Give it every look, also one for which no copy
    /// is prepared: a copy that isn't ours counts from then on, see
    /// [`ResidentStatusV1::not_ours_hold`].
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Closed`].
    pub fn take_look(&mut self, look: &ResidentLookV1) -> Result<()> {
        self.not_closed().map(|()| self.copies.take(look.answer))
    }

    /// Takes a look as [`Self::take_look`] does. If a copy is to be written, it
    /// notes the copy's digest in the key file and returns the job that writes
    /// it.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`],
    /// [`ResidentKeyErrorV1::Closed`],
    /// [`ResidentKeyErrorV1::NotWritable`] for a place that is away, not ours
    /// or can't be written, [`ResidentKeyErrorV1::StaleLook`] if the notes on
    /// copies have changed, [`ResidentKeyErrorV1::JobOut`] and the errors of
    /// a write.
    pub fn prepare_copy(
        &mut self,
        look: &ResidentLookV1,
        now: WallTime,
    ) -> Result<Option<ResidentCopyJobV1>> {
        self.take_look(look)?;
        let leave = self.started()?;
        let Some(place) = look.writable.clone() else {
            self.copies.failed(now);
            return Err(ResidentKeyErrorV1::NotWritable);
        };
        let host = &self.content.host;
        if host.confirmed_copy != look.confirmed || host.begun_copies != look.begun {
            return Err(ResidentKeyErrorV1::StaleLook);
        }
        let number = self.content.shared.number;
        if matches!(look.answer, ResidentPlaceAnswerV1::Confirmed { .. })
            && look.confirmed.is_some_and(|note| note.number == number)
        {
            self.copies.succeeded(now);
            return Ok(None);
        }
        let token = self.copies.take_job(now)?;
        self.note_copy(place, look.seen, token, leave)
            .map(Some)
            .inspect_err(|_| self.copies.failed(now))
    }

    /// Seals a copy, or takes the sealed one of this number, notes its number
    /// and digest in the key file and returns the job that writes it.
    fn note_copy(
        &mut self,
        place: Place,
        seen: Option<[u8; 32]>,
        token: Token,
        leave: Leave,
    ) -> Result<ResidentCopyJobV1> {
        let number = self.content.shared.number;
        let mut sealed = match self.copies.sealed.take() {
            Some(sealed) if sealed.note.number == number => sealed,
            old => seal_copy(&self.content, old.and_then(|old| old.stale_note()))?,
        };
        let mut next = self.content.clone();
        let confirmed = next.host.confirmed_copy;
        let begun = &mut next.host.begun_copies;
        begun.retain(|note| Some(*note) != sealed.replaces);
        // The confirmed copy, written again, needs no note as begun.
        if confirmed != Some(sealed.note) && !begun.contains(&sealed.note) {
            begun.push(sealed.note);
        }
        let committed = self.commit(next, leave);
        if committed.is_ok() {
            let open = sealed.jobs.get_or_insert_with(Vec::new);
            open.push(Arc::downgrade(&token));
        }
        let job = ResidentCopyJobV1 {
            place,
            bytes: Arc::clone(&sealed.bytes),
            note: sealed.note,
            keys: sealed.keys.clone(),
            seen,
            token,
            hook: files::no_hook(),
        };
        self.copies.sealed = Some(sealed);
        committed.map(|()| job)
    }

    /// Counts a job of a copy that never answered as a failed copy.
    ///
    /// The copy is tried again after a pause.
    pub fn copy_lost(&mut self, now: WallTime) {
        self.copies.failed(now);
    }

    /// Notes a copy that is in place as confirmed, with what it holds, and
    /// returns what the store must now note.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::NotStarted`],
    /// [`ResidentKeyErrorV1::Closed`], [`ResidentKeyErrorV1::NotInPlace`]
    /// unless the copy is in place, [`ResidentKeyErrorV1::StaleLook`] for a
    /// copy that is noted neither as begun nor as the last confirmed one, and
    /// the errors of a write.
    pub fn confirm(
        &mut self,
        copied: &ResidentCopiedV1,
        now: WallTime,
    ) -> Result<ResidentFileNoteV1> {
        let leave = self.started()?;
        let note = copied.note;
        if copied.outcome != ResidentCopyOutcomeV1::InPlace {
            if copied.outcome == ResidentCopyOutcomeV1::NotInPlace {
                if let Some(sealed) = self.copies.sealed.as_mut() {
                    sealed.stayed_away(&copied.job);
                }
            }
            self.copies.failed(now);
            return Err(ResidentKeyErrorV1::NotInPlace);
        }
        let host = &self.content.host;
        if host.confirmed_copy != Some(note) && !host.begun_copies.contains(&note) {
            return Err(ResidentKeyErrorV1::StaleLook);
        }
        let mut next = self.content.clone();
        let first_copy = next.host.confirmed_copy.is_none();
        next.host.confirmed_copy = Some(note);
        next.host
            .begun_copies
            .retain(|begun| begun.number > note.number);
        let in_copy: BTreeSet<&[u8; 16]> = copied.keys.iter().collect();
        next.host.held_keys = next
            .shared
            .keys
            .iter()
            .map(|entry| entry.key.id())
            .filter(|id| in_copy.contains(id))
            .collect();
        let held = self.first_held();
        let newly: BTreeSet<u64> = next
            .shared
            .log
            .iter()
            .map(|entry| entry.number)
            .filter(|number| *number <= note.number && !held.contains_key(number))
            .collect();
        if first_copy || !newly.is_empty() {
            next.host.receipt = Some(ResidentReceiptNoteV1 {
                number: note.number,
                time: now,
            });
        }
        next.host.first_held.extend(
            newly
                .into_iter()
                .map(|number| ResidentFirstHeldV1 { number, time: now }),
        );
        self.commit(next, leave)
            .map(|()| {
                self.copies.succeeded(now);
                // A change since this copy was sealed still waits for one.
                if note.number < self.content.shared.number {
                    self.copies.due_now();
                }
                self.store_note()
            })
            .inspect_err(|_| self.copies.failed(now))
    }

    /// A job that checks the second place and writes its mark there. It and
    /// [`Self::add_second_place`] can be used before the holder is started.
    /// `noted` is what the store has noted of this holder's key files.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] while the key file is older than
    /// `noted` says, [`ResidentKeyErrorV1::Closed`],
    /// [`ResidentKeyErrorV1::NoBackup`], [`ResidentKeyErrorV1::PlaceRefused`]
    /// if no second place is named and [`ResidentKeyErrorV1::JobOut`].
    pub fn begin_add_place(
        &mut self,
        now: WallTime,
        noted: &[ResidentNotedFileV1],
    ) -> Result<ResidentPlaceJobV1> {
        self.not_older_than(noted)?;
        if self.content.host.backup.is_none() {
            return Err(ResidentKeyErrorV1::NoBackup);
        }
        let place = second_place(&self.config).ok_or(ResidentKeyErrorV1::PlaceRefused)?;
        self.copies.take_job(now).map(|token| ResidentPlaceJobV1 {
            place,
            token,
            hook: files::no_hook(),
        })
    }

    /// Makes a new check code for a second place that has been set up.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::Start`] while the key file is older than
    /// `noted` says, [`ResidentKeyErrorV1::Closed`],
    /// [`ResidentKeyErrorV1::PlaceRefused`] if the setting up failed,
    /// [`ResidentKeyErrorV1::Entropy`] and the errors of a write.
    pub fn add_second_place(
        &mut self,
        set_up: &ResidentPlaceSetUpV1,
        noted: &[ResidentNotedFileV1],
    ) -> Result<()> {
        let leave = self.not_older_than(noted)?;
        if !set_up.done {
            return Err(ResidentKeyErrorV1::PlaceRefused);
        }
        let mut next = self.content.clone();
        random::<5>(self.fill)
            .and_then(|code| {
                next.shared.check_code = Some(*code);
                next.host.check_code_entered = false;
                self.commit(next, leave)
            })
            .map(|()| {
                self.copies.answer = None;
                self.copies.wait = 0;
                self.copies.due_now();
            })
    }

    /// Where the holder stands. The restore record is read from disk each
    /// time.
    #[must_use]
    pub fn status(&self) -> ResidentStatusV1 {
        let shared = &self.content.shared;
        let host = &self.content.host;
        let held = self.first_held();
        ResidentStatusV1 {
            file_number: shared.number,
            confirmed_number: host.confirmed_copy.map(|note| note.number),
            ready: self
                .config
                .roles
                .iter()
                .map(|role| (*role, self.ready(*role).len()))
                .collect(),
            deletions_not_final: shared
                .log
                .iter()
                .filter(|entry| !held.contains_key(&entry.number))
                .count(),
            receipt: self.receipt(),
            file_is_large: self.content.encoded_len() >= MAX_BYTES_WITH_NEW_KEY,
            checking_key: host
                .backup
                .as_ref()
                .map(|backup| backup.signing_seed.checking_key()),
            check_code_entered: host.check_code_entered,
            second_place_named: self.config.second_place.is_some(),
            last_answer: self.copies.answer,
            not_ours_hold: if self.copies.foreign {
                ResidentNotOursHoldV1::On
            } else {
                ResidentNotOursHoldV1::Off
            },
            next_copy_try: host
                .backup
                .as_ref()
                .map(|_| WallTime::from_micros(self.copies.due)),
            job_out_since: self.copies.out_since(),
            restore: restore_record::note(&self.directory, self.names.record, &self.content),
        }
    }
}
