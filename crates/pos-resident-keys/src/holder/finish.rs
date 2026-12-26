//! Finishing an earlier run that wrote the key file under the new file key
//! before the new credential was put in place.

use pos_crypto::resident::copy::resident_copy_digest_v1;
use pos_crypto::resident::key_file::ResidentCopyNoteV1;
use pos_crypto::resident::keys::ResidentCheckingKeyV1;
use zeroize::Zeroizing;

use super::copies::second_place;
use super::place::Place;
use super::restore::{mark_place, read_copy};
use super::standing::{standing, Standing};
use super::{enter, files, Hook, ResidentKeyConfigV1, ResidentKeyHolder, Result};
#[cfg(doc)]
use crate::ResidentKeyErrorV1;

/// The key file that an earlier run wrote.
pub struct ResidentFinishedV1 {
    pub file_id: [u8; 16],
    pub number: u64,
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
    /// Whether that place has its mark; false if no copy can be read there.
    pub place_marked: bool,
}

impl ResidentKeyHolder {
    /// Finishes an earlier run if the key file opens with `new_file_key`:
    /// writes it once more, so that it is on disk, and after a restore writes
    /// the mark at the second place if it is missing. Returns `None` if no
    /// such file is there. Run this first with every new file key.
    ///
    /// # Errors
    /// Returns [`ResidentKeyErrorV1::KeyFileNotRead`],
    /// [`ResidentKeyErrorV1::KeyFileNotPrivate`] or
    /// [`ResidentKeyErrorV1::KeyFileTooLarge`] for a key file that can't be
    /// checked, [`ResidentKeyErrorV1::Busy`],
    /// [`ResidentKeyErrorV1::Unreadable`] for a state directory or lock file
    /// that can't be used, and the errors of a write.
    pub fn finish_earlier_run(
        config: ResidentKeyConfigV1,
        new_file_key: &[u8; 32],
    ) -> Result<Option<ResidentFinishedV1>> {
        Self::finish_with(config, new_file_key, [files::no_hook(), files::no_hook()])
    }

    pub(super) fn finish_with(
        config: ResidentKeyConfigV1,
        new_file_key: &[u8; 32],
        [hook, mark_hook]: [Hook; 2],
    ) -> Result<Option<ResidentFinishedV1>> {
        let (state, lock) = enter(&config)?;
        let Standing::New(file) = standing(&state, config.holder, new_file_key, None)? else {
            return Ok(None);
        };
        let place = second_place(&config);
        let file_key = Zeroizing::new(*new_file_key);
        let mut holder = Self::held(config, state, lock, file_key, *file.clone());
        holder.hook = hook;
        holder.persist(*file).map(|()| {
            let (shared, host) = (&holder.content.shared, &holder.content.host);
            let restore = host
                .just_restored
                .then(|| finish_restore(place, host.confirmed_copy, mark_hook));
            Some(ResidentFinishedV1 {
                file_id: shared.file_id,
                number: shared.number,
                checking_key: host
                    .backup
                    .as_ref()
                    .map(|backup| backup.signing_seed.checking_key()),
                restore,
            })
        })
    }
}

/// Compares the copy at the second place with the one that the restored file
/// confirmed, and writes the mark there.
fn finish_restore(
    place: Option<Place>,
    confirmed: Option<ResidentCopyNoteV1>,
    hook: Hook,
) -> ResidentFinishedRestoreV1 {
    let copy = place.and_then(|place| read_copy(&place).ok().map(|read| (place, read)));
    let named_copy = copy.as_ref().map(|(_, (_, bytes))| {
        let digest = resident_copy_digest_v1(bytes);
        confirmed.is_some_and(|note| note.digest == digest)
    });
    ResidentFinishedRestoreV1 {
        named_copy,
        place_marked: copy
            .is_some_and(|(place, (directory, _))| mark_place(place, &directory, hook)),
    }
}
