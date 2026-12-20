#![cfg(any(test, feature = "test-support"))]

use rustix::fd::AsFd;
use rustix::fs::{self, FileType};

use super::{enforce, private_metadata};
use crate::{BridgeError, UnavailableCode};

/// # Errors
/// Returns `Unavailable(InterfaceUnavailable)` for an unsuitable file kind,
/// owner or mode, or any descriptor-metadata failure. No OS error escapes.
pub fn store_file_id(file: &impl AsFd) -> Result<[u64; 2], BridgeError> {
    fs::fstat(file)
        .and_then(|stat| {
            enforce(private_metadata(&stat, FileType::RegularFile, 0o600))
                .map(|()| [stat.st_dev, stat.st_ino])
        })
        .map_err(|_| BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable))
}
