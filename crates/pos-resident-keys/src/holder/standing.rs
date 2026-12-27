//! What stands where the key file goes, before a new one is written there.

use pos_core::ResidentHolderV1;
use pos_crypto::resident::key_file::{ResidentKeyFileV1, MAX_RESIDENT_KEY_FILE_BYTES};
use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags};

use super::files::{self, Found};
use super::{Names, Result};
use crate::ResidentKeyErrorV1;

/// What a new key file would be written over. Only a whole private file of a
/// size that a key file can have is judged; anything else stops the caller,
/// as it may be a healthy file that only has to be put right.
pub(super) enum Standing {
    Nothing,
    /// Neither file key opens it.
    Unreadable,
    /// The new file key opens it: an earlier run wrote it.
    New(Box<ResidentKeyFileV1>),
    /// The file key that the host has now opens it.
    Present(Box<ResidentKeyFileV1>),
}

pub(super) fn standing(
    state: &OwnedFd,
    holder: ResidentHolderV1,
    new_key: &[u8; 32],
    present_key: Option<&[u8; 32]>,
) -> Result<Standing> {
    let name = Names::of(holder).file;
    let found = files::read(state, name, MAX_RESIDENT_KEY_FILE_BYTES);
    let private = fs::statat(state, name, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|stat| files::private_file(&stat));
    judge(found, private, holder, new_key, present_key)
}

/// `private` is whether the name is a private file, whatever its size.
pub(super) fn judge(
    found: Found,
    private: bool,
    holder: ResidentHolderV1,
    new_key: &[u8; 32],
    present_key: Option<&[u8; 32]>,
) -> Result<Standing> {
    match found {
        Found::Nothing => Ok(Standing::Nothing),
        Found::Unreadable => Err(ResidentKeyErrorV1::KeyFileNotRead),
        Found::File {
            bytes,
            private: true,
        } => {
            let open = |key| {
                ResidentKeyFileV1::open(&bytes, key, holder)
                    .ok()
                    .map(Box::new)
            };
            let present = || present_key.and_then(open).map(Standing::Present);
            let standing = open(new_key).map(Standing::New).or_else(present);
            Ok(standing.unwrap_or(Standing::Unreadable))
        }
        Found::File { .. } | Found::Other => Err(if private {
            ResidentKeyErrorV1::KeyFileTooLarge
        } else {
            ResidentKeyErrorV1::KeyFileNotPrivate
        }),
    }
}
