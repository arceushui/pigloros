//! The one error of the holder. No message names a key, id, path or person.

use pos_crypto::resident::ResidentErrorV1;
use thiserror::Error;

use crate::ResidentStartRefusalV1;

/// Why an operation on a resident key file or its copy was refused.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentKeyErrorV1 {
    #[error("there is no resident key file")]
    Missing,
    #[error("the resident key file can't be read")]
    Unreadable,
    #[error("another process holds the resident key file")]
    Busy,
    #[error("there is a resident key file already")]
    Exists,
    #[error("the resident keys aren't started")]
    NotStarted,
    #[error("a failed write left the resident key file closed")]
    Closed,
    #[error("the resident key file wasn't changed")]
    NotWritten,
    #[error("no new resident key fits the key file")]
    Full,
    #[error("the deletion doesn't fit the key file")]
    DeletionDoesNotFit,
    #[error("the change breaks a rule of the key file")]
    Refused,
    #[error("entropy is unavailable")]
    Entropy,
    #[error("there is a backup already")]
    BackupExists,
    #[error("there is no backup")]
    NoBackup,
    #[error("the check code is another one")]
    WrongCheckCode,
    #[error("no such resident key")]
    UnknownKey,
    #[error("a job at the second place is still out")]
    JobOut,
    #[error("no copy can be written to the second place")]
    NotWritable,
    #[error("the notes on copies have changed since the look")]
    StaleLook,
    #[error("the key file has changed since the start was checked")]
    StalePlan,
    #[error("the copy isn't in place")]
    NotInPlace,
    #[error("the second place is refused")]
    PlaceRefused,
    #[error("the second place holds a copy that isn't ours to replace")]
    CopyNotOurs,
    /// A reason of the start check that also refuses starting again or
    /// confirming a database. Each operation says which it refuses for.
    #[error(transparent)]
    Start(#[from] ResidentStartRefusalV1),
    #[error("no private copy can be read at the second place")]
    NoCopy,
    #[error("the copy can't be opened: {0}")]
    CopyNotOpened(ResidentErrorV1),
    #[error("the receipt names another key file or a later copy")]
    ReceiptDiffers,
    #[error("the store notes a later copy of this key file")]
    StoreNotesLater,
    #[error("the store noted another key file last and there is no receipt")]
    StoreNotesAnotherFile,
    #[error("there is a readable key file that isn't older than the copy")]
    KeyFileNotOlder,
    #[error("there is a readable key file of another file id than the copy")]
    KeyFileOfAnotherId,
    #[error("the key file that is there opens with the new file key")]
    KeyFileUnderNewKey,
    #[error("the key file that is there couldn't be read")]
    KeyFileNotRead,
    #[error("the key file that is there isn't a private file with mode 0600 and one link")]
    KeyFileNotPrivate,
    #[error("the key file that is there is larger than a key file can be")]
    KeyFileTooLarge,
    #[error("what would be lost isn't what was agreed to")]
    LossNotAgreed,
    #[error("the resident key file is restored, but its restore record isn't finished")]
    RestoreNotFinished,
}
