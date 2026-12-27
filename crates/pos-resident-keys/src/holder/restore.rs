//! Restoring: a key file written from the copy at the second place.

use std::collections::BTreeSet;
use std::sync::Arc;

use pos_core::{ResidentNotedFileV1, WallTime};
use pos_crypto::resident::copy::{
    open_resident_copy_v1, resident_copy_digest_v1, verify_resident_copy_v1, ResidentCopyHeaderV1,
    MAX_RESIDENT_COPY_BYTES,
};
use pos_crypto::resident::key_file::{
    ResidentBackupV1, ResidentCopyNoteV1, ResidentFirstHeldV1, ResidentHostPartV1,
    ResidentKeyFileV1, ResidentReceiptNoteV1, ResidentSharedPartV1,
};
use pos_crypto::resident::keys::{
    ResidentCheckingKeyV1, ResidentRecoveryKeyV1, ResidentSigningSeedV1,
};
use pos_crypto::resident::restore_record::ResidentRestoreRecordV1;
use pos_crypto::resident::text::ResidentReceiptTextV1;
use rustix::fd::OwnedFd;
use rustix::fs;
use zeroize::Zeroizing;

use super::copies::second_place;
use super::files::{self, Found};
use super::place::Place;
use super::standing::{standing, Standing};
use super::{
    enter, random, restore_record, unsealable, Fill, Hook, ResidentKeyConfigV1, ResidentKeyHolder,
    ResidentPlaceJobV1, Result,
};
use crate::{noted_number, ResidentKeyErrorV1};

/// What a restore is checked against, besides the copy. None of it needs the
/// recovery key.
#[derive(Clone, Copy)]
pub struct ResidentRestoreV1<'a> {
    /// The new file key, under which the key file is written.
    pub new_file_key: &'a [u8; 32],
    /// The checking key that the holder showed.
    pub checking_key: ResidentCheckingKeyV1,
    /// The holder's latest receipt, or none if the operator says there is none.
    pub receipt: Option<ResidentReceiptTextV1>,
    /// What the store notes for this holder, the last noted file id first.
    pub noted: &'a [ResidentNotedFileV1],
    /// The file key that the host has now, if it has one that decrypts, with
    /// which a key file that is there is read.
    pub present_file_key: Option<&'a [u8; 32]>,
}

/// What a restore would cost, for the operator to agree to.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResidentRestoreCheckV1 {
    /// The keys of rooms without a backup that are lost with the key file
    /// that is there.
    pub kept_out_lost: usize,
    /// A key file that neither file key opens is replaced. Any keys kept out
    /// of the copy are lost with it, and their number isn't known.
    pub replaces_unreadable: bool,
}

/// What a restore did.
pub struct ResidentRestoredV1 {
    /// The new checking key, to be shown to the operator.
    pub checking_key: ResidentCheckingKeyV1,
    /// Whether the place that the copy was read from has its mark. Without it
    /// the place has to be set up again.
    pub place_marked: bool,
}

/// The copy at the second place, once only the recovery key can refuse it.
struct Admitted {
    place: Place,
    directory: OwnedFd,
    bytes: Vec<u8>,
    check: ResidentRestoreCheckV1,
}

impl ResidentRestoreV1<'_> {
    /// Fails if the receipt or the store tells of a later copy or of another
    /// file than the copy.
    fn allows(&self, copy: ResidentCopyHeaderV1) -> Result<()> {
        let tells_otherwise = |receipt: ResidentReceiptTextV1| {
            receipt.holder != copy.holder
                || receipt.file_id != copy.file_id
                || receipt.number > copy.number
        };
        let noted = noted_number(self.noted, copy.file_id);
        let another_last = self
            .noted
            .first()
            .is_some_and(|last| last.file_id != copy.file_id);
        if self.receipt.is_some_and(tells_otherwise) {
            Err(ResidentKeyErrorV1::ReceiptDiffers)
        } else if noted.is_some_and(|number| number > copy.number) {
            Err(ResidentKeyErrorV1::StoreNotesLater)
        } else if self.receipt.is_none() && another_last {
            Err(ResidentKeyErrorV1::StoreNotesAnotherFile)
        } else {
            Ok(())
        }
    }

    /// Looks at the key file that is there, reads the copy and makes every
    /// check that needs no recovery key.
    fn admit(&self, state: &OwnedFd, config: &ResidentKeyConfigV1) -> Result<Admitted> {
        let there = standing(
            state,
            config.holder,
            self.new_file_key,
            self.present_file_key,
        )?;
        let (present, replaces_unreadable) = match there {
            Standing::Nothing => (None, false),
            Standing::Unreadable => (None, true),
            Standing::New(_) => return Err(ResidentKeyErrorV1::KeyFileUnderNewKey),
            Standing::Present(file) => (Some(file), false),
        };
        let place = second_place(config).ok_or(ResidentKeyErrorV1::PlaceRefused)?;
        let (directory, bytes) = read_copy(&place)?;
        let header = verify_resident_copy_v1(&bytes, config.holder, self.checking_key)
            .map_err(ResidentKeyErrorV1::CopyNotOpened)?;
        let kept_out_lost = present.map_or(Ok(0), |file| lost_with(&file, header))?;
        let check = ResidentRestoreCheckV1 {
            kept_out_lost,
            replaces_unreadable,
        };
        self.allows(header).map(|()| Admitted {
            place,
            directory,
            bytes,
            check,
        })
    }
}

/// Fails for a readable key file that the copy may not replace, and counts
/// the keys kept out of the copy that are lost with one that it may.
fn lost_with(file: &ResidentKeyFileV1, copy: ResidentCopyHeaderV1) -> Result<usize> {
    if file.shared.file_id != copy.file_id {
        Err(ResidentKeyErrorV1::KeyFileOfAnotherId)
    } else if file.shared.number >= copy.number {
        Err(ResidentKeyErrorV1::KeyFileNotOlder)
    } else {
        Ok(file.host.kept_out_keys.len())
    }
}

impl ResidentKeyHolder {
    /// Makes the checks of [`Self::restore`] that need no recovery key,
    /// changes no file that holds anything, and says what would be lost. Ask
    /// this first, so that the operator can agree to the loss.
    ///
    /// # Errors
    /// Returns the errors of [`Self::restore`] other than those of the
    /// recovery key, of entropy and of a write.
    pub fn check_restore(
        config: &ResidentKeyConfigV1,
        given: &ResidentRestoreV1<'_>,
    ) -> Result<ResidentRestoreCheckV1> {
        enter(config)
            .and_then(|(state, _lock)| given.admit(&state, config).map(|admitted| admitted.check))
    }

    /// Writes the key file from the copy at the second place, under the new
    /// file key and with a new signing seed. Every key is marked as handed out, the
    /// copy is the last confirmed one, the check code isn't entered, there is
    /// no receipt and the file is marked as just restored. The record of the
    /// restore is written beside it, unfinished before the key file and under
    /// its name after it. Then writes the mark at the second place if it is
    /// missing there.
    ///
    /// Run [`Self::finish_earlier_run`] first. After a crash before the file
    /// was written, run the restore again. Keys of rooms without a backup are
    /// gone. `agreed` is what [`Self::check_restore`] answered and the
    /// operator agreed to.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::PlaceRefused`] for a second place that
    /// isn't named or isn't a private directory,
    /// [`ResidentKeyErrorV1::NoCopy`], [`ResidentKeyErrorV1::CopyNotOpened`],
    /// [`ResidentKeyErrorV1::KeyFileNotOlder`],
    /// [`ResidentKeyErrorV1::KeyFileOfAnotherId`],
    /// [`ResidentKeyErrorV1::KeyFileUnderNewKey`] for a file that an earlier
    /// run wrote, [`ResidentKeyErrorV1::KeyFileNotRead`],
    /// [`ResidentKeyErrorV1::KeyFileNotPrivate`],
    /// [`ResidentKeyErrorV1::KeyFileTooLarge`],
    /// [`ResidentKeyErrorV1::ReceiptDiffers`],
    /// [`ResidentKeyErrorV1::StoreNotesLater`],
    /// [`ResidentKeyErrorV1::StoreNotesAnotherFile`],
    /// [`ResidentKeyErrorV1::LossNotAgreed`] if what would be lost isn't what
    /// was agreed to,
    /// [`ResidentKeyErrorV1::Busy`], [`ResidentKeyErrorV1::Unreadable`] for a
    /// state directory or lock file that can't be used,
    /// [`ResidentKeyErrorV1::Entropy`], [`ResidentKeyErrorV1::Refused`] for a
    /// receipt with the number zero,
    /// [`ResidentKeyErrorV1::DeletionDoesNotFit`] for a copy whose content no
    /// key file can hold, and the errors of a write. The key file
    /// is as it was after each but a failed write and
    /// [`ResidentKeyErrorV1::RestoreNotFinished`], which says that it was
    /// written and its record wasn't finished.
    pub fn restore(
        config: ResidentKeyConfigV1,
        recovery_key: &ResidentRecoveryKeyV1,
        given: &ResidentRestoreV1<'_>,
        agreed: ResidentRestoreCheckV1,
        now: WallTime,
    ) -> Result<ResidentRestoredV1> {
        let fill = getrandom::fill;
        let hooks = [files::no_hook(), files::no_hook(), files::no_hook()];
        Self::restore_with(config, recovery_key, given, agreed, now, fill, hooks)
    }

    pub(super) fn restore_with(
        config: ResidentKeyConfigV1,
        recovery_key: &ResidentRecoveryKeyV1,
        given: &ResidentRestoreV1<'_>,
        agreed: ResidentRestoreCheckV1,
        now: WallTime,
        fill: Fill,
        [hook, record_hook, mark_hook]: [Hook; 3],
    ) -> Result<ResidentRestoredV1> {
        let (state, lock) = enter(&config)?;
        let admitted = given.admit(&state, &config)?;
        if admitted.check != agreed {
            return Err(ResidentKeyErrorV1::LossNotAgreed);
        }
        let bytes = &admitted.bytes;
        let shared = open_resident_copy_v1(bytes, config.holder, given.checking_key, recovery_key)
            .map_err(ResidentKeyErrorV1::CopyNotOpened)?;
        let copy = ResidentCopyNoteV1 {
            number: shared.number,
            digest: resident_copy_digest_v1(bytes),
        };
        random::<32>(fill).and_then(|seed| {
            let backup = ResidentBackupV1 {
                signing_seed: ResidentSigningSeedV1::from_bytes(*seed),
                recovery_public_key: recovery_key.public_key(),
            };
            let checking_key = backup.signing_seed.checking_key();
            let content = restored(shared, copy, backup, now);
            let key_id = recovery_key.public_key().id();
            record_of(&content.shared, key_id, given.receipt, now)
                .and_then(|record| {
                    let file_key = Zeroizing::new(*given.new_file_key);
                    let mut holder = Self::held(config, state, lock, file_key, content.clone());
                    holder.hook = hook;
                    holder.write_restored(content, &record, record_hook)
                })
                .map(|()| ResidentRestoredV1 {
                    checking_key,
                    place_marked: mark_place(admitted.place, &admitted.directory, mark_hook),
                })
        })
    }

    /// Writes the record of a restore unfinished, then the key file, then
    /// gives the record its name. A content that no key file can hold writes
    /// neither.
    pub(super) fn write_restored(
        &mut self,
        content: ResidentKeyFileV1,
        record: &[u8],
        mut hook: Hook,
    ) -> Result<()> {
        let name = self.names.record;
        content
            .seal(&self.file_key)
            .map_err(unsealable)
            .and_then(|bytes| {
                restore_record::begin(&self.directory, name, record, &mut hook)
                    .map_err(|_| ResidentKeyErrorV1::NotWritten)
                    .and_then(|()| self.replace(content, &bytes))
            })
            .and_then(|()| {
                files::keep(&self.directory, name, &mut hook)
                    .map_err(|_| ResidentKeyErrorV1::RestoreNotFinished)
            })
    }
}

/// The bytes of the record of a restore.
fn record_of(
    shared: &ResidentSharedPartV1,
    recovery_key_id: [u8; 32],
    receipt: Option<ResidentReceiptTextV1>,
    now: WallTime,
) -> Result<Vec<u8>> {
    ResidentRestoreRecordV1 {
        holder: shared.holder,
        file_id: shared.file_id,
        number: shared.number,
        time: now,
        recovery_key_id,
        receipt: receipt.map(|receipt| ResidentReceiptNoteV1 {
            number: receipt.number,
            time: receipt.time,
        }),
    }
    .to_bytes()
    .map_err(|_| ResidentKeyErrorV1::Refused)
}

/// The copy at a second place, and the open directory.
pub(super) fn read_copy(place: &Place) -> Result<(OwnedFd, Vec<u8>)> {
    let private = |directory: &OwnedFd| {
        fs::fstat(directory).is_ok_and(|stat| files::private_directory(&stat))
    };
    let directory = place
        .open()
        .ok()
        .filter(private)
        .ok_or(ResidentKeyErrorV1::PlaceRefused)?;
    match files::read(&directory, place.names.copy, MAX_RESIDENT_COPY_BYTES) {
        Found::File {
            bytes,
            private: true,
        } => Ok((directory, bytes)),
        _ => Err(ResidentKeyErrorV1::NoCopy),
    }
}

/// The key file that a copy gives. The confirmed copy holds every key and log
/// entry in it, and each entry's days count from now.
fn restored(
    shared: ResidentSharedPartV1,
    copy: ResidentCopyNoteV1,
    backup: ResidentBackupV1,
    now: WallTime,
) -> ResidentKeyFileV1 {
    let keys: Vec<[u8; 16]> = shared.keys.iter().map(|entry| entry.key.id()).collect();
    let numbers: BTreeSet<u64> = shared.log.iter().map(|entry| entry.number).collect();
    let host = ResidentHostPartV1 {
        kept_out_keys: Vec::new(),
        handed_out: keys.clone(),
        confirmed_copy: Some(copy),
        begun_copies: Vec::new(),
        held_keys: keys,
        first_held: numbers
            .into_iter()
            .map(|number| ResidentFirstHeldV1 { number, time: now })
            .collect(),
        check_code_entered: false,
        receipt: None,
        just_restored: true,
        backup: Some(backup),
    };
    ResidentKeyFileV1 { shared, host }
}

/// Writes the mark at the place, if it is missing and the place passes the
/// checks of setting one up, and says whether it is there.
pub(super) fn mark_place(place: Place, directory: &OwnedFd, hook: Hook) -> bool {
    place.marked(directory) || {
        let token = Arc::new(());
        ResidentPlaceJobV1 { place, token, hook }.run().done
    }
}
