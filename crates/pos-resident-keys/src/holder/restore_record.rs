//! The note that a restore leaves beside the key file: written under an
//! unfinished name before the key file and renamed after it. It proves
//! nothing, and no start depends on it.

use std::io;

use pos_core::WallTime;
use pos_crypto::resident::key_file::ResidentKeyFileV1;
use pos_crypto::resident::restore_record::{
    ResidentRestoreRecordV1, MAX_RESIDENT_RESTORE_RECORD_BYTES,
};
use rustix::fd::OwnedFd;
use rustix::fs;

use super::files::{self, Found, Hook, Unfinished};

/// What the status shows of the last restore.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentRestoreNoteV1 {
    /// There is a record, and it isn't a private file of the right form.
    Damaged,
    Restored {
        time: WallTime,
        /// The number of the copy that was restored.
        number: u64,
        without_receipt: bool,
        /// The backup still has the recovery key that the restore used, which
        /// has to be changed.
        change_recovery_key: bool,
    },
}

/// What stands under a record's name.
enum Kept {
    Nothing,
    Damaged,
    Record(ResidentRestoreRecordV1),
}

fn read(directory: &OwnedFd, name: &str) -> Kept {
    match files::read(directory, name, MAX_RESIDENT_RESTORE_RECORD_BYTES) {
        Found::Nothing => Kept::Nothing,
        Found::File {
            bytes,
            private: true,
        } => ResidentRestoreRecordV1::from_bytes(&bytes).map_or(Kept::Damaged, Kept::Record),
        _ => Kept::Damaged,
    }
}

/// Whether a record is of this key file at all.
fn of(record: &ResidentRestoreRecordV1, file: &ResidentKeyFileV1) -> bool {
    (record.holder, record.file_id) == (file.shared.holder, file.shared.file_id)
}

/// The record under a name, if the restore that it tells of wrote this key
/// file and no start has followed.
fn belonging(
    directory: &OwnedFd,
    name: &str,
    file: &ResidentKeyFileV1,
) -> Option<ResidentRestoreRecordV1> {
    let restored = |record: &ResidentRestoreRecordV1| {
        file.host.just_restored
            && of(record, file)
            && file
                .host
                .confirmed_copy
                .is_some_and(|copy| copy.number == record.number)
    };
    match read(directory, name) {
        Kept::Record(record) if restored(&record) => Some(record),
        _ => None,
    }
}

/// Writes the record under its unfinished name, in place of one that is
/// there, and syncs it and the directory.
pub(super) fn begin(
    directory: &OwnedFd,
    name: &str,
    bytes: &[u8],
    hook: &mut Hook,
) -> io::Result<()> {
    Unfinished::create(directory, name, hook)
        .and_then(|mut new| new.fill(bytes, hook))
        .and_then(|()| fs::fsync(directory).map_err(io::Error::from))
}

/// Gives an unfinished record that belongs to the key file its name.
pub(super) fn finish(
    directory: &OwnedFd,
    name: &str,
    file: &ResidentKeyFileV1,
    hook: &mut Hook,
) -> io::Result<()> {
    belonging(directory, &files::unfinished(name), file)
        .map_or(Ok(()), |_| files::keep(directory, name, hook))
}

/// What a start does before the mark *just restored* goes: an unfinished
/// record that belongs to the key file gets its name, and any other is
/// removed. Fails only if the one that belongs can't get its name, which
/// doesn't stop the start.
pub(super) fn settle(
    directory: &OwnedFd,
    name: &str,
    file: &ResidentKeyFileV1,
    hook: &mut Hook,
) -> io::Result<()> {
    let unfinished = files::unfinished(name);
    if belonging(directory, &unfinished, file).is_some() {
        files::keep(directory, name, hook)
    } else {
        // One that stays does no harm: it belongs to no later file.
        drop(files::remove(directory, &unfinished));
        Ok(())
    }
}

/// When the restore that wrote the key file ran, if its record says.
pub(super) fn restored_at(
    directory: &OwnedFd,
    name: &str,
    file: &ResidentKeyFileV1,
) -> Option<WallTime> {
    belonging(directory, name, file).map(|record| record.time)
}

/// What the status shows. A record of another file id counts as none.
pub(super) fn note(
    directory: &OwnedFd,
    name: &str,
    file: &ResidentKeyFileV1,
) -> Option<ResidentRestoreNoteV1> {
    match read(directory, name) {
        Kept::Nothing => None,
        Kept::Damaged => Some(ResidentRestoreNoteV1::Damaged),
        Kept::Record(record) => {
            of(&record, file).then(|| ResidentRestoreNoteV1::Restored {
                time: record.time,
                number: record.number,
                without_receipt: record.receipt.is_none(),
                change_recovery_key: file.host.backup.as_ref().is_some_and(|backup| {
                    backup.recovery_public_key.id() == record.recovery_key_id
                }),
            })
        }
    }
}
