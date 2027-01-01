//! The refusals of the commands, and what each says to do next. No message
//! holds a key, a check code or an id.

use std::io;

use pos_resident_keys::{ResidentKeyErrorV1, ResidentRestoreCheckV1, ResidentStartRefusalV1};
use thiserror::Error;

use super::REFUSED_EXIT_CODE;

const USAGE: &str = "Usage: piglor-inference provenance-keys <command>. Paths are absolute. Run it through its script, which takes the Gateway's database in place of the facts.
  status
  switch-on <switch-on-facts>
  show-second-place <second-place>
  set-up-backup <recovery-public-key> <second-place> <source> <mount-point> <noted>...
  add-second-place <second-place> <source> <mount-point> <noted>...
  enter-check-code <check-code> <noted>...
  change-recovery-key <recovery-public-key> <noted>...
  confirm-database <facts> [<unknown-keys>]
  start-again <facts> [<unknown-keys>]
  start-again-without-old-file <facts> [<recovery-public-key>] [unreadable]
  restore <second-place> <checking-key> <receipt|none> [<kept-out-keys>|unreadable] <noted>...";

/// A refused or failed command. Only the refusal of a second place that isn't
/// the confirmed one names the disk and the mount point.
#[derive(Debug, Error)]
pub(super) enum OperatorErrorV1 {
    #[error("{}", USAGE)]
    Usage,
    #[error("The process can't be kept out of crash reports: {0}.")]
    Hardening(#[from] rustix::io::Errno),
    #[error(
        "That isn't a public recovery key. Give the pgpublic1 text that make-recovery-key showed."
    )]
    PublicKeyText,
    #[error("That isn't a check code of the inference service. Type the pgcheck1 text that open-copy showed for this service's copy.")]
    CheckCodeText,
    #[error("That isn't a checking key of the inference service. Give the pgsigner1 text that was shown when the backup was set up.")]
    CheckingKeyText,
    #[error("That isn't a receipt. Give the pgreceipt1 text that the status showed, or none if there is none.")]
    ReceiptText,
    #[error("Those aren't the noted key files of the inference service. Give every pgnoted1 text that the noted command shows now, and nothing else.")]
    NotedText,
    #[error("What the Gateway's database says can't be read. Run this again through the script.")]
    Facts,
    #[error("The provenance key credential is refused. It has to be the private 32-byte credential of this command's unit. Run the command through its script.")]
    Credential,
    #[error("There is no provenance key credential, so the key file can't be opened. If the keys were never switched on, switch them on first. If the credential is lost, restore the key file or start again.")]
    NoCredential,
    #[error("The unit has no new provenance key credential. Run the command through its script, which makes one.")]
    NoNewCredential,
    #[error("Refused, nothing was changed: the second place is {source_found}, mounted at {mount_point_found}, which isn't what you gave. Check that the right disk is mounted, then run this again with what show-second-place prints.")]
    PlaceDiffers {
        source_found: String,
        mount_point_found: String,
    },
    #[error("Refused, nothing was changed: the Gateway's database had a provenance key file, so the keys were switched on before. Restore that key file or start again. If the state directory is on a disk of its own, check that it is mounted.")]
    KeyFileNoted,
    #[error("Refused, nothing was changed: the Gateway's database has no erasure identity. Set up Local erasure first, then switch the keys on.")]
    NoErasureIdentity,
    #[error("Refused, nothing was changed: there is a provenance key file already, so the keys are switched on. The status shows what it holds. If it can't be read, restore it or start again.")]
    KeyFileThere,
    #[error("Refused, nothing was changed: the key file was just restored and that restore isn't finished. Run the restore again.")]
    RestoreUnfinished,
    #[error("{}", advice(*.0))]
    KeyFile(#[from] ResidentKeyErrorV1),
    #[error(
        "The backup is set up, but the second place isn't. {}\nChecking key: {checking_key}\nPut that right, then run show-second-place and add-second-place.",
        advice(*.cause)
    )]
    SetUpWithoutPlace {
        checking_key: String,
        cause: ResidentKeyErrorV1,
    },
    #[error("The key file is missing or can't be read. The state directory has to belong to the service user with mode 0700, and the key file and its lock file with mode 0600. If they do, or there is no key file, run start-again-without-old-file, which makes a new file key.")]
    NeedsNewKey,
    #[error("{}", loss_advice(*.0))]
    LossDiffers(ResidentRestoreCheckV1),
    #[error("The new key file is written, but the list of its lost keys couldn't be handed over. Don't start the services: run start-again, which names the same keys again. After start-again-without-old-file, run that once more first, which puts the new credential in place.")]
    NotHandedOver,
    #[error("{0}\nNothing was changed.")]
    Refused(Box<Self>),
    #[error("This command needs a terminal for its input and output. Run it at a terminal.")]
    NoTerminal,
    #[error("The terminal can't be used ({0}). Run the command again.")]
    Terminal(#[from] io::Error),
    #[error(
        "The copy at the second place can't be read any more. Check its disk, then run this again."
    )]
    CopyGone,
    #[error(
        "That isn't the recovery key of this copy. Find the right key and run the command again."
    )]
    WrongRecoveryKey,
}

impl OperatorErrorV1 {
    /// The process exit code of this refusal.
    pub(super) const fn exit_code(&self) -> u8 {
        match self {
            Self::NoErasureIdentity
            | Self::KeyFileNoted
            | Self::KeyFileThere
            | Self::Refused(_) => REFUSED_EXIT_CODE,
            _ => 1,
        }
    }

    /// Marks a refusal of a command with a new file key after which nothing
    /// was changed. Ask only once no earlier run is left to finish, so that
    /// the key file can't be under the new file key.
    pub(super) fn refused(self) -> Self {
        let changed_nothing = match &self {
            Self::KeyFile(error) => refuses(*error),
            Self::Facts
            | Self::NoTerminal
            | Self::Terminal(_)
            | Self::CopyGone
            | Self::WrongRecoveryKey
            | Self::LossDiffers(_) => true,
            _ => false,
        };
        if changed_nothing {
            Self::Refused(Box::new(self))
        } else {
            self
        }
    }
}

/// Whether the key crate answers this before it writes, about a key file that
/// it could check.
const fn refuses(error: ResidentKeyErrorV1) -> bool {
    matches!(
        error,
        ResidentKeyErrorV1::ReceiptDiffers
            | ResidentKeyErrorV1::StoreNotesLater
            | ResidentKeyErrorV1::StoreNotesAnotherFile
            | ResidentKeyErrorV1::KeyFileNotOlder
            | ResidentKeyErrorV1::KeyFileOfAnotherId
            | ResidentKeyErrorV1::NoCopy
            | ResidentKeyErrorV1::CopyNotOpened(_)
            | ResidentKeyErrorV1::PlaceRefused
            | ResidentKeyErrorV1::LossNotAgreed
            | ResidentKeyErrorV1::Exists
            | ResidentKeyErrorV1::Start(_)
            | ResidentKeyErrorV1::DeletionDoesNotFit
            | ResidentKeyErrorV1::Entropy
    )
}

/// What would be lost with the key file that is there, and how to accept it.
fn loss_advice(check: ResidentRestoreCheckV1) -> String {
    match (check.replaces_unreadable, check.kept_out_lost) {
        (true, _) => "The key file that is there can't be opened. If it is replaced, any keys of rooms without a backup that are only in it are lost, and their number isn't known. To accept that, run this again with unreadable: for a restore after the receipt, else at the end.".to_owned(),
        (false, 0) => "There is nothing to agree to: run this again without an agreement.".to_owned(),
        (false, lost) => format!("The key file that is there has {lost} keys of rooms without a backup, which would be lost. To accept that, run this again with {lost} after the receipt."),
    }
}

/// What a refusal of the key file means and what to do next.
fn advice(error: ResidentKeyErrorV1) -> String {
    let text = match error {
        ResidentKeyErrorV1::Missing => "There is no provenance key file. If the keys were never switched on, switch them on first. If the key file is lost, restore it or start again.",
        ResidentKeyErrorV1::Unreadable => "The key file can't be read. The state directory has to belong to the service user with mode 0700, the key file and its lock file with mode 0600, and the key file has to open with this host's credential. If a restore was begun, run it again. Otherwise put them right, restore the key file or start again.",
        ResidentKeyErrorV1::Busy => "The key file is in use. Stop the inference service and any other key command, then run this again.",
        ResidentKeyErrorV1::KeyFileNotRead => "The key file that is there couldn't be read. Nothing was changed. Check the disk, then run this again.",
        ResidentKeyErrorV1::KeyFileNotPrivate => "The key file that is there isn't a private file with mode 0600 and one link. Nothing was changed. Put it right, then run this again.",
        ResidentKeyErrorV1::KeyFileTooLarge => "The key file that is there is larger than a key file can be. Nothing was changed. Put the right file back, then run this again.",
        ResidentKeyErrorV1::NotWritten => "The key file couldn't be written. Check the disk and its free space, then run this again.",
        ResidentKeyErrorV1::Closed => "A write failed, so what the key file holds isn't known. Check the disk, then run this again.",
        ResidentKeyErrorV1::BackupExists => "There is a backup already. Use add-second-place for another directory, or change-recovery-key.",
        ResidentKeyErrorV1::NoBackup => "There is no backup. Set one up first with set-up-backup.",
        ResidentKeyErrorV1::WrongCheckCode => "That isn't the check code of this key file. Nothing was changed. Open the newest copy on the offline machine and enter the code it shows.",
        ResidentKeyErrorV1::PlaceRefused => "The second place is refused. It has to be a directory of the service user with mode 0700, on another file system than the root, the key file and the Gateway's state directory, and what it holds under the names of the copy and the mark has to be private files.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::KeyFileLostOrOld) => "The Gateway's database notes a later number for this key file than the file has, so the key file is old. Nothing was changed. Restore the key file, or start again.",
        ResidentKeyErrorV1::RestoreNotFinished => "The key file is written, but the record of its restore can't be finished. Check the disk, then run this again.",
        other => return recovery_advice(other),
    };
    text.to_owned()
}

/// The refusals of a restore, of starting again and of confirming a database.
fn recovery_advice(error: ResidentKeyErrorV1) -> String {
    let text = match error {
        ResidentKeyErrorV1::NoCopy => "No copy can be read at that directory. Give the second place that holds the copy, and check that its disk is mounted and that the copy is a private file of the service user.",
        ResidentKeyErrorV1::ReceiptDiffers => "The receipt names another key file or a later copy than the one there. Give the latest copy, or check the receipt.",
        ResidentKeyErrorV1::StoreNotesLater => "The Gateway's database notes a later copy of this key file than the one there. Give the latest copy.",
        ResidentKeyErrorV1::StoreNotesAnotherFile => "The Gateway's database noted another key file last. If this is the copy you mean, give its receipt.",
        ResidentKeyErrorV1::KeyFileNotOlder => "The key file that is there can be read and isn't older than the copy. To go back on purpose, or if a start is refused for this file, move it away by hand first.",
        ResidentKeyErrorV1::KeyFileOfAnotherId => "The key file that is there can be read and isn't the copy's: keys were written under a new file id since. To go back on purpose, move it away by hand first.",
        ResidentKeyErrorV1::DeletionDoesNotFit => "The deletion log is too long for a new key file.",
        ResidentKeyErrorV1::Exists => "The key file that is there opens with this host's credential. Use start-again.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::DatabaseTooOld) => "The Gateway's database is too old to know what to delete. Put back a newer database, then run this again.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::ResidentStoreDamaged) => "The Gateway's database is damaged: a provenance key waits to be destroyed and nothing says why. Put back a good copy of the database, then run this again.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::UnknownHandedOutKeys(unknown)) => return format!("The Gateway's database doesn't know {unknown} handed-out keys. If it is the right database, run this again with {unknown} at the end: those keys are then dropped."),
        ResidentKeyErrorV1::CopyNotOpened(cause) => return format!("The copy there can't be opened ({cause}). Give the checking key that was shown for this service's copy."),
        other => return format!("The key file operation was refused: {other}. Run this again."),
    };
    text.to_owned()
}
