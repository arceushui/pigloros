//! Finishing an earlier run that wrote the key file under the new file key
//! before the new credential was put in place.

use std::time::{SystemTime, UNIX_EPOCH};

use pos_core::WallTime;
use pos_crypto::resident::copy::resident_copy_digest_v1;
use pos_crypto::resident::key_file::ResidentCopyNoteV1;
use pos_crypto::resident::keys::ResidentCheckingKeyV1;
use zeroize::Zeroizing;

use super::copies::second_place;
use super::place::Place;
use super::restore::{mark_place, read_copy};
use super::restore_record;
use super::standing::{standing, Standing};
use super::{enter, files, Hook, Names, ResidentKeyConfigV1, ResidentKeyHolder, Result};
use crate::ResidentKeyErrorV1;

/// The key file that an earlier run wrote.
pub struct ResidentFinishedV1 {
    pub file_id: [u8; 16],
    pub number: u64,
    /// When the restore ran, as its record says. Without one, when the file
    /// was written by the run that made its content: finishing keeps that
    /// time. None if that can't be told.
    pub time: Option<WallTime>,
    /// The file's checking key, to be shown to the operator; none without a
    /// backup.
    pub checking_key: Option<ResidentCheckingKeyV1>,
    /// Set if a restore wrote the file, and not set if starting again or
    /// switching on did.
    pub restore: Option<ResidentFinishedRestoreV1>,
}

/// What there is to say about a finished restore.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentFinishedRestoreV1 {
    /// Whether the file was restored from the copy that is at the second place
    /// now; none if no copy can be read there.
    pub named_copy: Option<bool>,
    /// Whether that place has its mark now. This run writes it only if the copy
    /// there is the one that the file was restored from; a place without the
    /// mark has to be set up again.
    pub place_marked: bool,
}

impl ResidentKeyHolder {
    /// Finishes an earlier run if the key file opens with `new_file_key`:
    /// writes it once more, so that it is on disk, and after a restore gives
    /// its record its name and writes the mark at the second place if it is
    /// missing there and the copy there is the restored one. Returns `None`
    /// if no such file is there. Run this first with every new file key.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::KeyFileNotRead`],
    /// [`ResidentKeyErrorV1::KeyFileNotPrivate`] or
    /// [`ResidentKeyErrorV1::KeyFileTooLarge`] for a key file that can't be
    /// checked, [`ResidentKeyErrorV1::Busy`],
    /// [`ResidentKeyErrorV1::Unreadable`] for a state directory or lock file
    /// that can't be used, [`ResidentKeyErrorV1::RestoreNotFinished`] if the
    /// restore record can't get its name, and the errors of a write.
    pub fn finish_earlier_run(
        config: ResidentKeyConfigV1,
        new_file_key: &[u8; 32],
    ) -> Result<Option<ResidentFinishedV1>> {
        let hooks = [files::no_hook(), files::no_hook(), files::no_hook()];
        Self::finish_with(config, new_file_key, hooks)
    }

    pub(super) fn finish_with(
        config: ResidentKeyConfigV1,
        new_file_key: &[u8; 32],
        [hook, mut record_hook, mark_hook]: [Hook; 3],
    ) -> Result<Option<ResidentFinishedV1>> {
        let (state, lock) = enter(&config)?;
        let Standing::New(file) = standing(&state, config.holder, new_file_key, None)? else {
            return Ok(None);
        };
        let written = files::written_at(&state, Names::of(config.holder).file);
        let place = second_place(&config);
        let file_key = Zeroizing::new(*new_file_key);
        let mut holder = Self::held(config, state, lock, file_key, *file.clone());
        holder.hook = hook;
        holder.written = written;
        let record = holder.names.record;
        holder
            .persist(*file)
            .and_then(|()| {
                let (directory, content) = (&holder.directory, &holder.content);
                restore_record::finish(directory, record, content, &mut record_hook)
                    .map_err(|_| ResidentKeyErrorV1::RestoreNotFinished)
            })
            .map(|()| {
                let (shared, host) = (&holder.content.shared, &holder.content.host);
                let ran = restore_record::restored_at(&holder.directory, record, &holder.content);
                let restore = host
                    .just_restored
                    .then(|| finish_restore(place, host.confirmed_copy, mark_hook));
                Some(ResidentFinishedV1 {
                    file_id: shared.file_id,
                    number: shared.number,
                    time: ran.or_else(|| written.and_then(wall_time)),
                    checking_key: host
                        .backup
                        .as_ref()
                        .map(|backup| backup.signing_seed.checking_key()),
                    restore,
                })
            })
    }
}

fn wall_time(time: SystemTime) -> Option<WallTime> {
    let since = time.duration_since(UNIX_EPOCH).ok();
    let micros = since.and_then(|since| u64::try_from(since.as_micros()).ok());
    micros.map(WallTime::from_micros)
}

/// Compares the copy at the second place with the one that the restored file
/// confirmed, writes the mark there if it is that one, and says whether the
/// place has its mark.
fn finish_restore(
    place: Option<Place>,
    confirmed: Option<ResidentCopyNoteV1>,
    hook: Hook,
) -> ResidentFinishedRestoreV1 {
    let copy = place.as_ref().and_then(|place| read_copy(place).ok());
    let named_copy = copy.map(|(_, bytes)| {
        let digest = resident_copy_digest_v1(&bytes);
        confirmed.is_some_and(|note| note.digest == digest)
    });
    let place_marked = place.is_some_and(|place| {
        place.open().is_ok_and(|directory| {
            if named_copy == Some(true) {
                mark_place(place, &directory, hook)
            } else {
                place.marked(&directory)
            }
        })
    });
    ResidentFinishedRestoreV1 {
        named_copy,
        place_marked,
    }
}
