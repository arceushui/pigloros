//! The file key in a unit's systemd credential directory.

use std::path::Path;

use pos_local_erasure_loader::credentials::{CredentialDirectoryV1, CredentialErrorV1};
use zeroize::Zeroizing;

use super::ResidentCommandErrorV1;

const FILE_KEY_NAME: &str = "pigloros.resident-keys";
/// The file key that the host had before, which a unit that makes a new one
/// loads too.
const OLD_FILE_KEY_NAME: &str = "pigloros.resident-keys.old";
const FILE_KEY_BYTES: usize = 32;

pub(super) type FileKey = Zeroizing<[u8; FILE_KEY_BYTES]>;

/// The file key of the credential directory, or none if it holds no
/// credential. Any other credential there is refused, except the old file key
/// beside it if `old_allowed`.
pub(super) fn file_key(
    directory: &Path,
    old_allowed: bool,
) -> Result<Option<FileKey>, ResidentCommandErrorV1> {
    match CredentialDirectoryV1::open(directory, rustix::process::geteuid().as_raw()) {
        Err(CredentialErrorV1::Unavailable) => Ok(None),
        opened => opened
            .and_then(|directory| read(&directory, old_allowed))
            .map_err(|_| ResidentCommandErrorV1::CredentialRefused),
    }
}

fn read(
    directory: &CredentialDirectoryV1,
    old_allowed: bool,
) -> Result<Option<FileKey>, CredentialErrorV1> {
    directory.names().and_then(|names| {
        let expected = names == [FILE_KEY_NAME]
            || (old_allowed && names == [FILE_KEY_NAME, OLD_FILE_KEY_NAME]);
        if names.is_empty() {
            Ok(None)
        } else if expected {
            read_key(directory).map(Some)
        } else {
            Err(CredentialErrorV1::Invalid)
        }
    })
}

fn read_key(directory: &CredentialDirectoryV1) -> Result<FileKey, CredentialErrorV1> {
    directory
        .read(FILE_KEY_NAME, FILE_KEY_BYTES)
        .and_then(|bytes| {
            let mut key = Zeroizing::new([0; FILE_KEY_BYTES]);
            (bytes.len() == FILE_KEY_BYTES)
                .then(|| key.copy_from_slice(&bytes))
                .map(|()| key)
                .ok_or(CredentialErrorV1::Invalid)
        })
}
