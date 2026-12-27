//! The one error of the holder. No message names a key, id, path or person.

use thiserror::Error;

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
    #[error("the copy isn't in place")]
    NotInPlace,
    #[error("the second place is refused")]
    PlaceRefused,
    #[error("the second place holds a copy that isn't ours to replace")]
    CopyNotOurs,
}
