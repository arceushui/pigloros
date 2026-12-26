//! The jobs that touch the second place. Each owns what it needs and borrows
//! neither the holder nor a lock, so a disk that hangs holds up nothing else.

use std::io;
use std::sync::{Arc, Weak};

use pos_core::ResidentHolderV1;
use pos_crypto::resident::copy::{
    resident_copy_digest_v1, verify_resident_copy_v1, MAX_RESIDENT_COPY_BYTES,
};
use pos_crypto::resident::key_file::ResidentCopyNoteV1;
use pos_crypto::resident::keys::ResidentCheckingKeyV1;
use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags};
use rustix::io::Errno;

use super::files::{self, Found, Hook, Step, Unfinished};
use super::place::{Place, MARK};
use super::Failed;
use crate::ResidentPlaceAnswerV1;

/// Held by a job while it is out.
pub(super) type Token = Arc<()>;

/// A digest of a copy.
type Digest = [u8; 32];

/// A look at the second place, to be run away from every lock.
pub struct ResidentLookJobV1 {
    pub(super) place: Option<Place>,
    pub(super) holder: ResidentHolderV1,
    pub(super) file_id: [u8; 16],
    pub(super) checking_key: ResidentCheckingKeyV1,
    pub(super) confirmed: Option<ResidentCopyNoteV1>,
    pub(super) begun: Vec<ResidentCopyNoteV1>,
    /// The space a copy takes.
    pub(super) needed: u64,
    pub(super) token: Token,
}

/// What a look job found.
#[must_use = "give every look to the holder, with `take_look` or `prepare_copy`"]
pub struct ResidentLookV1 {
    pub(super) answer: ResidentPlaceAnswerV1,
    /// The digest of the copy that is there and may be replaced.
    pub(super) seen: Option<Digest>,
    /// The holder's notes on copies when the job was made.
    pub(super) confirmed: Option<ResidentCopyNoteV1>,
    pub(super) begun: Vec<ResidentCopyNoteV1>,
    /// The place, if a copy can be written there.
    pub(super) writable: Option<Place>,
}

impl ResidentLookV1 {
    /// The answer of the look, which the start check takes.
    #[must_use]
    pub const fn answer(&self) -> ResidentPlaceAnswerV1 {
        self.answer
    }
}

impl ResidentLookJobV1 {
    /// Looks at the second place. It reads the copy first, and a copy that
    /// the holder may not replace decides the answer.
    pub fn run(self) -> ResidentLookV1 {
        let (answer, seen, writable) = self.look();
        drop(self.token);
        ResidentLookV1 {
            answer,
            seen,
            confirmed: self.confirmed,
            begun: self.begun,
            writable,
        }
    }

    fn look(&self) -> (ResidentPlaceAnswerV1, Option<Digest>, Option<Place>) {
        const AWAY: (ResidentPlaceAnswerV1, Option<Digest>, Option<Place>) =
            (ResidentPlaceAnswerV1::Away, None, None);
        let opened = self
            .place
            .as_ref()
            .and_then(|place| place.open().ok().map(|directory| (place, directory)));
        let Some((place, directory)) = opened else {
            return AWAY;
        };
        let found = files::read(&directory, place.names.copy, MAX_RESIDENT_COPY_BYTES);
        let (seen, private) = match self.judge(found) {
            Ok(judged) => judged,
            Err(answer) => return (answer, None, None),
        };
        if !(private && place.usable(&directory) && place.marked(&directory)) {
            return AWAY;
        }
        let can_write = place.can_be_written(&directory, self.needed);
        let answer = match seen {
            None => ResidentPlaceAnswerV1::Empty {
                writable: can_write,
            },
            Some(digest) if self.confirmed.is_some_and(|note| note.digest == digest) => {
                ResidentPlaceAnswerV1::Confirmed {
                    writable: can_write,
                }
            }
            Some(_) => ResidentPlaceAnswerV1::Replaceable {
                writable: can_write,
            },
        };
        (answer, seen, can_write.then(|| place.clone()))
    }

    /// What stands where the copy goes: the digest of a copy that may be
    /// replaced and whether it is private, or the answer that it decides.
    pub(super) fn judge(
        &self,
        found: Found,
    ) -> Result<(Option<Digest>, bool), ResidentPlaceAnswerV1> {
        match found {
            Found::Unreadable => Err(ResidentPlaceAnswerV1::Away),
            Found::Other => Err(ResidentPlaceAnswerV1::NotOurs),
            Found::Nothing => Ok((None, true)),
            Found::File { bytes, private } => {
                let digest = resident_copy_digest_v1(&bytes);
                self.may_replace(digest, &bytes)
                    .then_some((Some(digest), private))
                    .ok_or(ResidentPlaceAnswerV1::NotOurs)
            }
        }
    }

    /// Whether the holder may replace a copy: it confirmed or began it, or it
    /// signed it under this file id with a number it has confirmed.
    fn may_replace(&self, digest: Digest, bytes: &[u8]) -> bool {
        let noted = self.confirmed.iter().chain(&self.begun);
        noted.map(|note| note.digest).any(|known| known == digest)
            || verify_resident_copy_v1(bytes, self.holder, self.checking_key).is_ok_and(|header| {
                header.file_id == self.file_id
                    && self
                        .confirmed
                        .is_some_and(|note| header.number <= note.number)
            })
    }
}

/// The writing of one copy, to be run away from every lock.
pub struct ResidentCopyJobV1 {
    pub(super) place: Place,
    pub(super) bytes: Arc<[u8]>,
    pub(super) note: ResidentCopyNoteV1,
    /// The keys that the copy holds.
    pub(super) keys: Vec<[u8; 16]>,
    /// The digest of the copy that the look job saw.
    pub(super) seen: Option<Digest>,
    pub(super) token: Token,
    pub(super) hook: Hook,
}

/// How the writing of a copy ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentCopyOutcomeV1 {
    /// The copy was read back under its final name.
    InPlace,
    /// It failed before the rename.
    NotInPlace,
    /// It failed at the rename or later.
    Unknown,
}

/// What a copy job did.
pub struct ResidentCopiedV1 {
    pub(super) outcome: ResidentCopyOutcomeV1,
    pub(super) note: ResidentCopyNoteV1,
    pub(super) keys: Vec<[u8; 16]>,
    /// Which job this was.
    pub(super) job: Weak<()>,
}

impl ResidentCopiedV1 {
    /// How the writing ended.
    #[must_use]
    pub const fn outcome(&self) -> ResidentCopyOutcomeV1 {
        self.outcome
    }
}

impl ResidentCopyJobV1 {
    /// Writes the copy beside the old one, renames it over the old one and
    /// reads it back.
    #[must_use]
    pub fn run(mut self) -> ResidentCopiedV1 {
        let outcome = match self.write() {
            Ok(()) => ResidentCopyOutcomeV1::InPlace,
            Err(Failed::BeforeRename) => ResidentCopyOutcomeV1::NotInPlace,
            Err(Failed::Unknown) => ResidentCopyOutcomeV1::Unknown,
        };
        let job = Arc::downgrade(&self.token);
        drop(self.token);
        ResidentCopiedV1 {
            outcome,
            note: self.note,
            keys: self.keys,
            job,
        }
    }

    fn write(&mut self) -> Result<(), Failed> {
        let place = &self.place;
        let name = place.names.copy;
        let bytes = &self.bytes;
        let seen = self.seen;
        let hook = &mut self.hook;
        let directory = open_usable(place).map_err(|_| Failed::BeforeRename)?;
        Unfinished::create(&directory, name, hook)
            .and_then(|mut file| {
                file.fill(bytes, hook)
                    .and_then(|()| {
                        let unfinished = files::unfinished(name);
                        files::enforce(
                            holds(&directory, &unfinished, bytes)
                                && unchanged(&directory, name, seen),
                        )
                    })
                    .and_then(|()| file.check_name())
                    .and_then(|()| hook(Step::Rechecked))
                    .map(|()| file)
            })
            .map_err(|_| Failed::BeforeRename)
            .and_then(|file| file.rename(name, hook).map_err(|_| Failed::Unknown))
            .and_then(|()| {
                holds(&directory, name, bytes)
                    .then_some(())
                    .ok_or(Failed::Unknown)
            })
    }
}

/// Opens a second place that passes every check that a look makes.
fn open_usable(place: &Place) -> io::Result<OwnedFd> {
    place.open().and_then(|directory| {
        files::enforce(place.usable(&directory) && place.marked(&directory)).map(|()| directory)
    })
}

/// Whether a file of exactly these bytes stands under a name.
fn holds(directory: &OwnedFd, name: &str, wanted: &[u8]) -> bool {
    matches!(
        files::read(directory, name, wanted.len()),
        Found::File { bytes, .. } if bytes == wanted
    )
}

/// Whether what stands where the copy goes is still what a look saw.
fn unchanged(directory: &OwnedFd, name: &str, seen: Option<Digest>) -> bool {
    match files::read(directory, name, MAX_RESIDENT_COPY_BYTES) {
        Found::Nothing => seen.is_none(),
        Found::File { bytes, .. } => seen == Some(resident_copy_digest_v1(&bytes)),
        Found::Other | Found::Unreadable => false,
    }
}

/// The setting up of a second place, to be run away from every lock.
pub struct ResidentPlaceJobV1 {
    pub(super) place: Place,
    pub(super) token: Token,
    pub(super) hook: Hook,
}

/// What the setting up of a second place did.
pub struct ResidentPlaceSetUpV1 {
    pub(super) done: bool,
}

impl ResidentPlaceJobV1 {
    /// Checks the directory and its file system and writes the mark there.
    #[must_use]
    pub fn run(mut self) -> ResidentPlaceSetUpV1 {
        let done = self.set_up().is_ok();
        drop(self.token);
        ResidentPlaceSetUpV1 { done }
    }

    fn set_up(&mut self) -> io::Result<()> {
        let place = &self.place;
        let hook = &mut self.hook;
        let directory = place.open()?;
        let names = place.names;
        files::enforce(
            place.usable(&directory)
                && private_or_absent(&directory, names.mark)
                && private_or_absent(&directory, names.copy),
        )?;
        // Twice, so that syncing and renaming over a file are both tried.
        (0..2).try_for_each(|_| write_mark(&directory, names.mark, hook))?;
        files::enforce(place.marked(&directory))
    }
}

fn write_mark(directory: &OwnedFd, name: &str, hook: &mut Hook) -> io::Result<()> {
    Unfinished::create(directory, name, hook).and_then(|mut file| {
        file.fill(MARK, hook)
            .and_then(|()| file.check_name())
            .and_then(|()| file.rename(name, hook))
    })
}

/// Whether nothing, or a private file, stands under a name.
fn private_or_absent(directory: &OwnedFd, name: &str) -> bool {
    fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_or_else(
        |error| error == Errno::NOENT,
        |stat| files::private_file(&stat),
    )
}
