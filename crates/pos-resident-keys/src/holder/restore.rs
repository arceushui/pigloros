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
    ResidentKeyFileV1, ResidentSharedPartV1,
};
use pos_crypto::resident::keys::{
    ResidentCheckingKeyV1, ResidentRecoveryKeyV1, ResidentSigningSeedV1,
};
use pos_crypto::resident::text::ResidentReceiptTextV1;
use rustix::fd::OwnedFd;
use rustix::fs;
use zeroize::Zeroizing;

use super::copies::second_place;
use super::files::{self, Found};
use super::place::Place;
use super::{
    enter, random, read_file, Fill, Hook, Names, ResidentKeyConfigV1, ResidentKeyHolder,
    ResidentPlaceJobV1, Result,
};
use crate::{noted_number, ResidentKeyErrorV1};

/// What a restore is checked against, besides the copy. None of it needs the
/// recovery key.
#[derive(Clone, Copy)]
pub struct ResidentRestoreV1<'a> {
    /// The checking key that the holder showed.
    pub checking_key: ResidentCheckingKeyV1,
    /// The holder's latest receipt, or none if the operator says there is none.
    pub receipt: Option<ResidentReceiptTextV1>,
    /// What the store notes for this holder, the last noted file id first.
    pub noted: &'a [ResidentNotedFileV1],
    /// The file key that the host has now, if it has one, with which a key
    /// file that is there is read.
    pub present_file_key: Option<&'a [u8; 32]>,
}

/// What a restore would cost, for the operator to agree to.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResidentRestoreCheckV1 {
    /// The keys of rooms without a backup that are lost with the key file
    /// that is there.
    pub kept_out_lost: usize,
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
    /// Fails for a readable key file that isn't older than the copy, and
    /// says what is lost with one that may be replaced.
    fn replaces(
        &self,
        state: &OwnedFd,
        copy: ResidentCopyHeaderV1,
    ) -> Result<ResidentRestoreCheckV1> {
        let name = Names::of(copy.holder).file;
        let present = self
            .present_file_key
            .and_then(|key| read_file(state, name, key, copy.holder).ok());
        present.map_or_else(
            || Ok(ResidentRestoreCheckV1::default()),
            |(_, file)| {
                if file.shared.file_id == copy.file_id && file.shared.number >= copy.number {
                    Err(ResidentKeyErrorV1::KeyFileNotOlder)
                } else {
                    Ok(ResidentRestoreCheckV1 {
                        kept_out_lost: file.host.kept_out_keys.len(),
                    })
                }
            },
        )
    }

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

    /// Reads the copy and makes every check that needs no recovery key.
    fn admit(&self, state: &OwnedFd, config: &ResidentKeyConfigV1) -> Result<Admitted> {
        let place = second_place(config).ok_or(ResidentKeyErrorV1::PlaceRefused)?;
        let (directory, bytes) = read_copy(&place)?;
        let header = verify_resident_copy_v1(&bytes, config.holder, self.checking_key)
            .map_err(ResidentKeyErrorV1::CopyNotOpened)?;
        let check = self.replaces(state, header)?;
        self.allows(header).map(|()| Admitted {
            place,
            directory,
            bytes,
            check,
        })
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

    /// Writes the key file from the copy at the second place, under a new file
    /// key and with a new signing seed. Every key is marked as handed out, the
    /// copy is the last confirmed one, the check code isn't entered, there is
    /// no receipt and the file is marked as just restored. Then writes the
    /// mark at the second place if it is missing there.
    ///
    /// Run it again after a crash. Keys of rooms without a backup are gone.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::PlaceRefused`] for a second place that
    /// isn't named or isn't a private directory,
    /// [`ResidentKeyErrorV1::NoCopy`], [`ResidentKeyErrorV1::CopyNotOpened`],
    /// [`ResidentKeyErrorV1::KeyFileNotOlder`],
    /// [`ResidentKeyErrorV1::ReceiptDiffers`],
    /// [`ResidentKeyErrorV1::StoreNotesLater`],
    /// [`ResidentKeyErrorV1::StoreNotesAnotherFile`],
    /// [`ResidentKeyErrorV1::Busy`], [`ResidentKeyErrorV1::Unreadable`] for a
    /// state directory or lock file that can't be used,
    /// [`ResidentKeyErrorV1::Entropy`] and the errors of a write. The key file
    /// is as it was after each but a failed write.
    pub fn restore(
        config: ResidentKeyConfigV1,
        file_key: Zeroizing<[u8; 32]>,
        recovery_key: &ResidentRecoveryKeyV1,
        given: &ResidentRestoreV1<'_>,
        now: WallTime,
    ) -> Result<ResidentRestoredV1> {
        let hooks = [files::no_hook(), files::no_hook()];
        Self::restore_with(
            config,
            file_key,
            recovery_key,
            given,
            now,
            getrandom::fill,
            hooks,
        )
    }

    pub(super) fn restore_with(
        config: ResidentKeyConfigV1,
        file_key: Zeroizing<[u8; 32]>,
        recovery_key: &ResidentRecoveryKeyV1,
        given: &ResidentRestoreV1<'_>,
        now: WallTime,
        fill: Fill,
        [hook, mark_hook]: [Hook; 2],
    ) -> Result<ResidentRestoredV1> {
        let (state, lock) = enter(&config)?;
        let admitted = given.admit(&state, &config)?;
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
            let mut holder = Self::held(config, state, lock, file_key, content.clone());
            holder.hook = hook;
            holder.persist(content).map(|()| ResidentRestoredV1 {
                checking_key,
                place_marked: mark_place(admitted.place, &admitted.directory, mark_hook),
            })
        })
    }
}

/// The copy at a second place, and the open directory.
fn read_copy(place: &Place) -> Result<(OwnedFd, Vec<u8>)> {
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
fn mark_place(place: Place, directory: &OwnedFd, hook: Hook) -> bool {
    place.marked(directory) || {
        let token = Arc::new(());
        ResidentPlaceJobV1 { place, token, hook }.run().done
    }
}
