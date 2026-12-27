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

pub(crate) type FileKey = Zeroizing<[u8; FILE_KEY_BYTES]>;

/// The file keys that a unit holds.
pub(super) struct FileKeys {
    /// The key of the unit's own name, under which the key file is written.
    pub(super) current: FileKey,
    /// The file key that the host had before, if the unit loads it too.
    pub(super) old: Option<FileKey>,
}

/// The file key of the credential directory, or none if it holds no
/// credential. Any other credential there is refused, except the old file key
/// beside it if `old_allowed`.
pub(super) fn file_key(
    directory: &Path,
    old_allowed: bool,
) -> Result<Option<FileKey>, ResidentCommandErrorV1> {
    file_keys(directory, old_allowed).map(|keys| keys.map(|keys| keys.current))
}

/// [`file_key`] with the old file key, if it is there.
pub(super) fn file_keys(
    directory: &Path,
    old_allowed: bool,
) -> Result<Option<FileKeys>, ResidentCommandErrorV1> {
    match CredentialDirectoryV1::open(directory, rustix::process::geteuid().as_raw()) {
        Err(CredentialErrorV1::Unavailable) => Ok(None),
        opened => opened
            .and_then(|directory| read(&directory, old_allowed))
            .map_err(|_| ResidentCommandErrorV1::CredentialRefused),
    }
}

/// The name of the file key's credential, if a serving unit's directory holds
/// it beside its other credentials.
pub(crate) fn served_credential_name(directory: &Path) -> Option<&'static str> {
    let held = directory.join(FILE_KEY_NAME).symlink_metadata();
    held.is_ok().then_some(FILE_KEY_NAME)
}

/// The file key of a serving unit's directory, which holds other credentials
/// too.
pub(crate) fn served_file_key(directory: &Path) -> Result<Option<FileKey>, CredentialErrorV1> {
    served_credential_name(directory)
        .map(|name| {
            CredentialDirectoryV1::open(directory, rustix::process::geteuid().as_raw())
                .and_then(|opened| read_key(&opened, name))
        })
        .transpose()
}

fn read(
    directory: &CredentialDirectoryV1,
    old_allowed: bool,
) -> Result<Option<FileKeys>, CredentialErrorV1> {
    directory.names().and_then(|names| {
        let expected = names == [FILE_KEY_NAME]
            || (old_allowed && names == [FILE_KEY_NAME, OLD_FILE_KEY_NAME]);
        if names.is_empty() {
            Ok(None)
        } else if expected {
            let old = names.get(1).map(|_| read_key(directory, OLD_FILE_KEY_NAME));
            read_key(directory, FILE_KEY_NAME)
                .and_then(|current| old.transpose().map(|old| Some(FileKeys { current, old })))
        } else {
            Err(CredentialErrorV1::Invalid)
        }
    })
}

fn read_key(directory: &CredentialDirectoryV1, name: &str) -> Result<FileKey, CredentialErrorV1> {
    directory.read(name, FILE_KEY_BYTES).and_then(|bytes| {
        let mut key = Zeroizing::new([0; FILE_KEY_BYTES]);
        (bytes.len() == FILE_KEY_BYTES)
            .then(|| key.copy_from_slice(&bytes))
            .map(|()| key)
            .ok_or(CredentialErrorV1::Invalid)
    })
}
