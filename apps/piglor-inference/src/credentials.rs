//! The file keys in a unit's systemd credential directory.

use std::path::Path;

use pos_local_erasure_loader::credentials::{CredentialDirectoryV1, CredentialErrorV1};
use rustix::process::geteuid;
use zeroize::Zeroizing;

use crate::command::PROVENANCE_KEYS_CREDENTIAL_NAME;

/// The file key that the host had before, which a unit that makes a new one
/// loads too.
const OLD_CREDENTIAL_NAME: &str = "pigloros.provenance-keys.old";

const FILE_KEY_BYTES: usize = 32;

pub(crate) type FileKeyV1 = Zeroizing<[u8; FILE_KEY_BYTES]>;

/// The file keys that a unit holds.
pub(crate) struct FileKeysV1 {
    /// The key of the credential's own name, under which the key file is
    /// written.
    pub(crate) current: FileKeyV1,
    /// The file key that the host had before, if the unit loads it too.
    pub(crate) old: Option<FileKeyV1>,
}

/// The file keys in a unit's credential directory, or none if it holds no
/// credential. Any other credential there is refused, except the old file key
/// if `old_allowed`.
pub(crate) fn file_keys(
    directory: Option<&Path>,
    old_allowed: bool,
) -> Result<Option<FileKeysV1>, CredentialErrorV1> {
    let Some(directory) = directory else {
        return Ok(None);
    };
    match CredentialDirectoryV1::open(directory, geteuid().as_raw()) {
        Err(CredentialErrorV1::Unavailable) => Ok(None),
        opened => opened.and_then(|directory| read_file_keys(&directory, old_allowed)),
    }
}

fn read_file_keys(
    directory: &CredentialDirectoryV1,
    old_allowed: bool,
) -> Result<Option<FileKeysV1>, CredentialErrorV1> {
    let names = directory.names()?;
    if names.is_empty() {
        return Ok(None);
    }
    let with_old = names == [PROVENANCE_KEYS_CREDENTIAL_NAME, OLD_CREDENTIAL_NAME];
    if names != [PROVENANCE_KEYS_CREDENTIAL_NAME] && !(old_allowed && with_old) {
        return Err(CredentialErrorV1::Invalid);
    }
    let old = with_old.then(|| read_file_key(directory, OLD_CREDENTIAL_NAME));
    read_file_key(directory, PROVENANCE_KEYS_CREDENTIAL_NAME)
        .and_then(|current| old.transpose().map(|old| Some(FileKeysV1 { current, old })))
}

fn read_file_key(
    directory: &CredentialDirectoryV1,
    name: &str,
) -> Result<FileKeyV1, CredentialErrorV1> {
    directory.read(name, FILE_KEY_BYTES).and_then(|bytes| {
        let mut key = Zeroizing::new([0; FILE_KEY_BYTES]);
        (bytes.len() == FILE_KEY_BYTES)
            .then(|| key.copy_from_slice(&bytes))
            .map(|()| key)
            .ok_or(CredentialErrorV1::Invalid)
    })
}
