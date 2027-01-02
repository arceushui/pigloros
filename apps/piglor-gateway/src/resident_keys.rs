//! `piglor-gateway resident-keys`: the operator's commands over the resident
//! key file.
//!
//! ```text
//! piglor-gateway resident-keys switch-on <database>
//! piglor-gateway resident-keys status
//! piglor-gateway resident-keys show-second-place <database> <second-place>
//! piglor-gateway resident-keys set-up-backup <database> <recovery-public-key> <second-place> <source> <mount-point>
//! piglor-gateway resident-keys add-second-place <database> <second-place> <source> <mount-point>
//! piglor-gateway resident-keys enter-check-code <database> <check-code>
//! piglor-gateway resident-keys change-recovery-key <database> <recovery-public-key>
//! piglor-gateway resident-keys confirm-database <database> [<unknown-keys>]
//! piglor-gateway resident-keys start-again <database> [<unknown-keys>]
//! piglor-gateway resident-keys start-again-without-old-file <database> [<recovery-public-key>] [unreadable]
//! piglor-gateway resident-keys restore <database> <second-place> <checking-key> <receipt|none> [<kept-out-keys>|unreadable]
//! piglor-gateway resident-keys make-recovery-key <public-key-file>
//! piglor-gateway resident-keys open-copy <copy-file> <checking-key>
//! ```
//!
//! The last two run on an offline machine, on a terminal. The others run on
//! the host, each under its own systemd unit, whose credential directory
//! holds the file key. `switch-on`, `restore` and
//! `start-again-without-old-file` write the key file under a new file key,
//! and may find the old one there too. They all take the key file's lock, so
//! all but `status` need the Gateway stopped. `restore` also needs a
//! terminal. No command shows a resident key, and the private recovery key is
//! only shown when it is made and only typed with the echo off.

mod credentials;
mod offline;
pub mod provenance;
mod recovery;
pub mod status_file;
mod stopped;

use std::fmt;
use std::path::{Path, PathBuf};

use pos_core::{ResidentHolderV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;
use pos_crypto::resident::text::{
    ResidentCheckCodeTextV1, ResidentReceiptTextV1, ResidentSignerTextV1,
};
use pos_crypto::resident::ResidentErrorV1;
use pos_local_erasure_loader::credentials::{CredentialDirectoryV1, CredentialErrorV1};
pub use pos_resident_keys::terminal;
use pos_resident_keys::{
    ResidentKeyErrorV1, ResidentPlaceMountV1, ResidentRestoreCheckV1, ResidentStartRefusalV1,
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::resident_keys::terminal::ResidentTerminalV1;

/// The roles of the Gateway's keys.
pub(crate) const ROLES: [ResidentRoleV1; 4] = [
    ResidentRoleV1::PersonData,
    ResidentRoleV1::RoomSpeech,
    ResidentRoleV1::PersonSpeech,
    ResidentRoleV1::Memory,
];

/// The name of the file key's credential, if a serving unit's directory holds
/// it beside its other credentials.
pub(crate) fn served_credential_name(directory: &Path) -> Option<&'static str> {
    let held = directory
        .join(credentials::FILE_KEY_NAME)
        .symlink_metadata();
    held.is_ok().then_some(credentials::FILE_KEY_NAME)
}

/// The file key of a serving unit's directory, which holds other credentials
/// too.
pub(crate) fn served_file_key(
    directory: &Path,
) -> Result<Option<Zeroizing<[u8; 32]>>, CredentialErrorV1> {
    served_credential_name(directory)
        .map(|name| {
            CredentialDirectoryV1::open(directory, rustix::process::geteuid().as_raw())
                .and_then(|opened| credentials::read_key(&opened, name))
        })
        .transpose()
}

/// Where the Gateway keeps its key file.
pub const RESIDENT_STATE_DIRECTORY: &str = "/var/lib/pigloros";

/// The exit code of a refused command that changed nothing and left the key
/// file not under the new file key, whose credential can be thrown away.
pub const RESIDENT_REFUSED_EXIT_CODE: u8 = 80;

/// The exit code of a command that finished an earlier run of another one and
/// didn't do what it was asked.
pub const RESIDENT_EARLIER_RUN_EXIT_CODE: u8 = 81;

const USAGE: &str = "Usage: piglor-gateway resident-keys <command>. Paths are absolute.
  switch-on <database>
  status
  show-second-place <database> <second-place>
  set-up-backup <database> <recovery-public-key> <second-place> <source> <mount-point>
  add-second-place <database> <second-place> <source> <mount-point>
  enter-check-code <database> <check-code>
  change-recovery-key <database> <recovery-public-key>
  confirm-database <database> [<unknown-keys>]
  start-again <database> [<unknown-keys>]
  start-again-without-old-file <database> [<recovery-public-key>] [unreadable]
  restore <database> <second-place> <checking-key> <receipt|none> [<kept-out-keys>|unreadable]
  make-recovery-key <public-key-file>   (on an offline machine)
  open-copy <copy-file> <checking-key>  (on an offline machine)";

/// A refused or failed command, whose message says what to do next.
///
/// No message holds a key, a check code or an id. Only the refusal of a second
/// place that isn't the confirmed one names the disk and the mount point.
#[derive(Debug, Error)]
pub enum ResidentCommandErrorV1 {
    #[error("{}", USAGE)]
    Usage,
    #[error("This command runs only under its own systemd unit, which gives it the resident key credential. Run it through its script.")]
    WrongUnit,
    #[error(
        "That isn't a public recovery key. Give the pgpublic1 text that make-recovery-key showed."
    )]
    PublicKeyText,
    #[error("That isn't a check code of the Gateway. Type the pgcheck1 text that open-copy showed for the Gateway's copy.")]
    CheckCodeText,
    #[error("That isn't a checking key. Give the pgsigner1 text that was shown when the backup was set up.")]
    CheckingKeyText,
    #[error("There is no resident key credential, so the key file can't be opened. If keys were never switched on, switch them on first. If the credential is lost, restore the key file or start again.")]
    NoCredential,
    #[error("The unit has no new resident key credential. Run the command through its script, which makes one.")]
    NoNewCredential,
    #[error("The resident key credential is refused. It has to be the private 32-byte credential of this command's unit. Run the command through its script.")]
    CredentialRefused,
    #[error("There is no database at that path. Give the path of the Gateway's database.")]
    NoDatabase,
    #[error("The database can't be used. Check that it is the Gateway's database, that it isn't damaged and that the Gateway is stopped, then run this again.")]
    Database,
    #[error(transparent)]
    StoreVersion(pos_core::StoreVersionRefusalV1),
    #[error("Refused, nothing was changed: the second place is {source_found}, mounted at {mount_point_found}, which isn't what you gave. Check that the right disk is mounted, then run this again with what show-second-place prints.")]
    PlaceDiffers {
        source_found: String,
        mount_point_found: String,
    },
    #[error("Refused, nothing was changed: this database had a key file, so keys were switched on before. Restore that key file or start again. If the state directory is on a disk of its own, check that it is mounted.")]
    KeyFileNoted,
    #[error("Refused, nothing was changed: the database has no erasure identity. Set up Local erasure first: run provision-local-erasure and have its bundle signed and installed. Then switch keys on.")]
    NoErasureIdentity,
    #[error("Refused, nothing was changed: there is a key file already, so keys are switched on. `resident-keys status` shows what it holds. If it can't be read, restore it or start again.")]
    KeyFileThere,
    #[error("Refused, nothing was changed: the key file was just restored and that restore isn't finished. Run the restore again.")]
    RestoreUnfinished,
    #[error("{}", advice(*.0))]
    KeyFile(#[from] ResidentKeyErrorV1),
    #[error(
        "The backup is set up, but the second place isn't. {}\nChecking key: {checking_key}\nPut that right, then run show-second-place and add-second-place.",
        place_advice(*.cause)
    )]
    SetUpWithoutPlace {
        checking_key: String,
        cause: ResidentKeyErrorV1,
    },
    #[error("The key file is in use and there is no status: the Gateway is starting or changing its key file, or another key command is running. Try again.")]
    NoStatus,
    #[error("The key file is in use and the status file can't be read. Try again.")]
    StatusDamaged,
    #[error("That isn't a receipt. Give the pgreceipt1 text that the status showed, or none if there is none.")]
    ReceiptText,
    #[error("The key file is missing or can't be read. The state directory has to belong to the service user with mode 0700, and the key file and its lock file with mode 0600. If they do, or there is no key file, run start-again-without-old-file, which makes a new file key.")]
    NeedsNewKey,
    #[error("{}", loss_advice(*.0))]
    LossDiffers(ResidentRestoreCheckV1),
    #[error("The new key file is written, but the database couldn't record the keys that it lacks. Don't start the Gateway: check the database, then run start-again, which records them and erases their revisions. After start-again-without-old-file, run that once more first, which puts the new credential in place.")]
    LostNotRecorded,
    #[error("{0}\nNothing was changed.")]
    Refused(Box<Self>),
    #[error("This command needs a terminal for its input and output. Run it at a terminal.")]
    NoTerminal,
    #[error("{}", terminal_advice(.0))]
    Terminal(#[from] std::io::Error),
    #[error("{0} No key was saved: discard anything you wrote down.")]
    KeyDiscarded(Box<Self>),
    #[error(
        "The public key file can't be written. Name a new file in a directory you can write to."
    )]
    PublicKeyFile,
    #[error("The recovery key wasn't typed back, so nothing was saved. Discard what you wrote down and run the command again; it makes a new key.")]
    NotTypedBack,
    #[error("The copy file can't be read. Give the path of the copy at the second place, {0}.")]
    CopyFile(&'static str),
    #[error("That file isn't a copy signed with that checking key. Give the copy at the second place and the checking key that was shown for it.")]
    NotThatCopy,
    #[error("That isn't the recovery key of this copy. Nothing was shown. Find the right key and run the command again.")]
    WrongRecoveryKey,
    #[error(
        "The copy can't be opened ({0}). Let the service that keeps these keys write a new copy, then open that one."
    )]
    CopyNotOpened(ResidentErrorV1),
    #[error("The system gave no random bytes. Run the command again.")]
    Entropy,
}

impl ResidentCommandErrorV1 {
    /// The process exit code of this refusal.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::NoErasureIdentity
            | Self::KeyFileNoted
            | Self::KeyFileThere
            | Self::Refused(_) => RESIDENT_REFUSED_EXIT_CODE,
            _ => 1,
        }
    }

    /// Marks a refusal of a command with a new file key after which nothing
    /// was changed. Ask only once no earlier run is left to finish, so that
    /// the key file can't be under the new file key.
    fn refused(self) -> Self {
        if self.changed_nothing() {
            Self::Refused(Box::new(self))
        } else {
            self
        }
    }

    /// Whether this is made before anything is written, with a key file, if
    /// there is one, that could be read.
    const fn changed_nothing(&self) -> bool {
        match self {
            Self::KeyFile(error) => refuses(*error),
            other => matches!(
                other,
                Self::NoDatabase
                    | Self::Database
                    | Self::StoreVersion(_)
                    | Self::NoTerminal
                    | Self::Terminal(_)
                    | Self::CopyFile(_)
                    | Self::NotThatCopy
                    | Self::WrongRecoveryKey
                    | Self::LossDiffers(_)
            ),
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
        (true, _) => "The key file that is there can't be opened. If it is replaced, any keys of rooms without a backup that are only in it are lost, and their number isn't known. To accept that, run this again with unreadable at the end.".to_owned(),
        (false, 0) => "There is nothing to agree to: run this again without an agreement at the end.".to_owned(),
        (false, lost) => format!("The key file that is there has {lost} keys of rooms without a backup, which would be lost. To accept that, run this again with {lost} at the end."),
    }
}

/// What a refusal of the key file means and what to do next.
fn advice(error: ResidentKeyErrorV1) -> String {
    let text = match error {
        ResidentKeyErrorV1::Missing => "There is no key file. If keys were never switched on, switch them on first. If the key file is lost, restore it or start again.",
        ResidentKeyErrorV1::Unreadable => "The key file can't be read. The state directory has to belong to the service user with mode 0700, the key file and its lock file with mode 0600, and the key file has to open with this host's credential. If a restore was begun, run it again. Otherwise put them right, restore the key file or start again.",
        ResidentKeyErrorV1::Busy => "The key file is in use. Stop the Gateway and any other key command, then run this again.",
        ResidentKeyErrorV1::KeyFileNotRead => "The key file that is there couldn't be read. Nothing was changed. Check the disk, then run this again.",
        ResidentKeyErrorV1::KeyFileNotPrivate => "The key file that is there isn't a private file with mode 0600 and one link. Nothing was changed. Put it right, then run this again.",
        ResidentKeyErrorV1::KeyFileTooLarge => "The key file that is there is larger than a key file can be. Nothing was changed. Put the right file back, then run this again.",
        ResidentKeyErrorV1::NotWritten => "The key file wasn't changed. Check the disk and its free space, then run this again.",
        ResidentKeyErrorV1::Closed => "A write failed, so what the key file holds isn't known. Check the disk, then run this again.",
        ResidentKeyErrorV1::Entropy => "The system gave no random bytes. Run this again.",
        ResidentKeyErrorV1::BackupExists => "There is a backup already. Use add-second-place for another directory, or change-recovery-key.",
        ResidentKeyErrorV1::NoBackup => "There is no backup. Set one up first with set-up-backup.",
        ResidentKeyErrorV1::WrongCheckCode => "That isn't the check code of this key file. Nothing was changed. Open the newest copy on the offline machine and enter the code it shows.",
        ResidentKeyErrorV1::PlaceRefused => "The second place is refused. It has to be a directory of the service user with mode 0700, on another file system than the root, the key file and the database, and what it holds under the names of the copy and the mark has to be private files.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::KeyFileLostOrOld) => "The database notes a later number for this key file than the file has, so the key file is old. Nothing was changed. Restore the key file, or start again.",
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
        ResidentKeyErrorV1::StoreNotesLater => "The database notes a later copy of this key file than the one there. Give the latest copy.",
        ResidentKeyErrorV1::StoreNotesAnotherFile => "The database noted another key file last. If this is the copy you mean, give its receipt.",
        ResidentKeyErrorV1::KeyFileNotOlder => "The key file that is there can be read and isn't older than the copy. To go back on purpose, or if a start is refused for this file, move it away by hand first.",
        ResidentKeyErrorV1::KeyFileOfAnotherId => "The key file that is there can be read and isn't the copy's: keys were written under a new file id since. To go back on purpose, move it away by hand first.",
        ResidentKeyErrorV1::DeletionDoesNotFit => "The deletion log is too long for a new key file.",
        ResidentKeyErrorV1::Exists => "The key file that is there opens with this host's credential. Use start-again.",
        ResidentKeyErrorV1::LossNotAgreed => "The key file that is there changed while you were asked. Run this again.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::DatabaseTooOld) => "The database is too old to know what to delete. Put back a newer database, then run this again.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::ResidentStoreDamaged) => "The database is damaged: its rows of keys contradict the key registry or the deletion log. Put back a good copy of the database, then run this again.",
        ResidentKeyErrorV1::Start(ResidentStartRefusalV1::UnknownHandedOutKeys(unknown)) => return format!("The database doesn't know {unknown} handed-out keys. If it is the right database, run this again with {unknown} at the end: those keys are then dropped."),
        ResidentKeyErrorV1::CopyNotOpened(cause) => return format!("The copy there can't be opened ({cause}). Give the checking key that was shown for this host's copy."),
        other => return format!("The key file operation was refused: {other}."),
    };
    text.to_owned()
}

/// Why the second place of a new backup isn't set up. The key file was
/// written before, so this can't say that it wasn't.
fn place_advice(cause: ResidentKeyErrorV1) -> String {
    match cause {
        ResidentKeyErrorV1::NotWritten => {
            "The key file couldn't be written again. Check the disk and its free space.".to_owned()
        }
        ResidentKeyErrorV1::Closed => {
            "A later write of the key file failed. Check the disk.".to_owned()
        }
        other => advice(other),
    }
}

/// What went wrong at the terminal, and what to do next.
fn terminal_advice(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => {
            "The input ended (Ctrl-D). Run the command again.".to_owned()
        }
        std::io::ErrorKind::Interrupted => {
            "Interrupted (Ctrl-C). Run the command again.".to_owned()
        }
        _ => format!("The terminal can't be used ({error}). Run the command again."),
    }
}

/// What a command that was not refused says, and its exit code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentOutcomeV1 {
    pub report: String,
    pub exit_code: u8,
}

impl ResidentOutcomeV1 {
    const fn done(report: String) -> Self {
        Self {
            report,
            exit_code: 0,
        }
    }
}

/// A command of a host that needs no terminal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentStoppedCommandV1 {
    SwitchOn {
        database: String,
    },
    Status,
    ShowSecondPlace {
        database: String,
        second_place: PathBuf,
    },
    /// A command of the backup or its proof.
    Backup(ResidentBackupCommandV1),
    /// A command for a lost or old key file or database.
    Recovery(ResidentRecoveryCommandV1),
}

/// A command of the backup or its proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentBackupCommandV1 {
    SetUp {
        database: String,
        recovery: ResidentRecoveryPublicKeyV1,
        second_place: PathBuf,
        /// What the operator confirmed is mounted there.
        mount: ResidentPlaceMountV1,
    },
    AddSecondPlace {
        database: String,
        second_place: PathBuf,
        mount: ResidentPlaceMountV1,
    },
    EnterCheckCode {
        database: String,
        check_code: ResidentCheckCodeTextV1,
    },
    ChangeRecoveryKey {
        database: String,
        recovery: ResidentRecoveryPublicKeyV1,
    },
}

/// A command for a lost or old key file or database.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentRecoveryCommandV1 {
    ConfirmDatabase {
        database: String,
        /// How many handed-out keys without a row the operator agreed to
        /// destroy.
        unknown_agreed: usize,
    },
    StartAgain {
        database: String,
        unknown_agreed: usize,
    },
    StartAgainWithoutOldFile {
        database: String,
        /// The public recovery key of the new backup, if it gets one.
        recovery: Option<ResidentRecoveryPublicKeyV1>,
        /// Whether the operator agreed to replace a key file that can't be
        /// opened.
        replace_unreadable: bool,
    },
}

/// Where a command of a host finds things.
#[derive(Clone, Copy, Debug)]
pub struct ResidentHostV1<'a> {
    /// The credential directory of the command's unit.
    pub credential_directory: &'a Path,
    /// The directory of the key file.
    pub state_directory: &'a Path,
    /// The status file of the running Gateway.
    pub status_file: &'a Path,
    /// The note of whether the credential was bound to a TPM.
    pub binding_note: &'a Path,
}

impl ResidentStoppedCommandV1 {
    /// Parses the arguments that follow `resident-keys`.
    ///
    /// # Errors
    /// Returns [`ResidentCommandErrorV1::Usage`] for an unknown command, a
    /// wrong argument count or a path that is not absolute, and the refusal of
    /// a text that is not of its kind.
    pub fn parse(arguments: &[String]) -> Result<Self, ResidentCommandErrorV1> {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        match *arguments.as_slice() {
            ["switch-on", database] => {
                let database = absolute(database)?;
                Ok(Self::SwitchOn { database })
            }
            ["status"] => Ok(Self::Status),
            ["show-second-place", database, second_place] => Ok(Self::ShowSecondPlace {
                database: absolute(database)?,
                second_place: absolute(second_place)?.into(),
            }),
            ["set-up-backup", database, recovery, second_place, source, mount_point] => {
                Ok(Self::Backup(ResidentBackupCommandV1::SetUp {
                    database: absolute(database)?,
                    recovery: public_key(recovery)?,
                    second_place: absolute(second_place)?.into(),
                    mount: place_mount(source, mount_point)?,
                }))
            }
            ["add-second-place", database, second_place, source, mount_point] => {
                Ok(Self::Backup(ResidentBackupCommandV1::AddSecondPlace {
                    database: absolute(database)?,
                    second_place: absolute(second_place)?.into(),
                    mount: place_mount(source, mount_point)?,
                }))
            }
            ["enter-check-code", database, code] => {
                Ok(Self::Backup(ResidentBackupCommandV1::EnterCheckCode {
                    database: absolute(database)?,
                    check_code: check_code(code)?,
                }))
            }
            ["change-recovery-key", database, recovery] => {
                Ok(Self::Backup(ResidentBackupCommandV1::ChangeRecoveryKey {
                    database: absolute(database)?,
                    recovery: public_key(recovery)?,
                }))
            }
            _ => recovery_command(&arguments).map(Self::Recovery),
        }
    }

    /// The credential directory of the systemd unit that runs the command.
    #[must_use]
    pub const fn credential_directory(&self) -> &'static str {
        match self {
            Self::SwitchOn { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-switch-on.service"
            }
            Self::Status => "/run/credentials/piglor-gateway-resident-keys-status.service",
            Self::ShowSecondPlace { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-show-second-place.service"
            }
            Self::Backup(command) => command.credential_directory(),
            Self::Recovery(command) => command.credential_directory(),
        }
    }

    /// Runs the command. `now` is the host's time.
    ///
    /// # Errors
    /// Returns a [`ResidentCommandErrorV1`] refusal.
    pub fn execute(
        &self,
        host: &ResidentHostV1<'_>,
        now: WallTime,
    ) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
        match self {
            Self::SwitchOn { database } => stopped::switch_on(host, database),
            Self::Status => stopped::status(host),
            Self::ShowSecondPlace {
                database,
                second_place,
            } => stopped::show_second_place(host, database, second_place),
            Self::Backup(command) => command.execute(host, now),
            Self::Recovery(command) => command.execute(host, now),
        }
    }
}

impl ResidentBackupCommandV1 {
    const fn credential_directory(&self) -> &'static str {
        match self {
            Self::SetUp { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-set-up-backup.service"
            }
            Self::AddSecondPlace { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-add-second-place.service"
            }
            Self::EnterCheckCode { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-enter-check-code.service"
            }
            Self::ChangeRecoveryKey { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-change-recovery-key.service"
            }
        }
    }

    fn execute(
        &self,
        host: &ResidentHostV1<'_>,
        now: WallTime,
    ) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
        match self {
            Self::SetUp {
                database,
                recovery,
                second_place,
                mount,
            } => stopped::set_up_backup(host, database, *recovery, second_place, mount, now),
            Self::AddSecondPlace {
                database,
                second_place,
                mount,
            } => stopped::add_second_place(host, database, second_place, mount, now),
            Self::EnterCheckCode {
                database,
                check_code,
            } => stopped::enter_check_code(host, database, check_code.check_code),
            Self::ChangeRecoveryKey { database, recovery } => {
                stopped::change_recovery_key(host, database, *recovery)
            }
        }
    }
}

impl ResidentRecoveryCommandV1 {
    const fn credential_directory(&self) -> &'static str {
        match self {
            Self::ConfirmDatabase { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-confirm-database.service"
            }
            Self::StartAgain { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-start-again.service"
            }
            Self::StartAgainWithoutOldFile { .. } => {
                "/run/credentials/piglor-gateway-resident-keys-start-again-without-old-file.service"
            }
        }
    }

    fn execute(
        &self,
        host: &ResidentHostV1<'_>,
        now: WallTime,
    ) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
        match self {
            Self::ConfirmDatabase {
                database,
                unknown_agreed,
            } => recovery::confirm_database(host, database, *unknown_agreed),
            Self::StartAgain {
                database,
                unknown_agreed,
            } => recovery::start_again(host, database, *unknown_agreed, now),
            Self::StartAgainWithoutOldFile {
                database,
                recovery,
                replace_unreadable,
            } => recovery::start_again_without_old_file(
                host,
                database,
                *recovery,
                *replace_unreadable,
                now,
            ),
        }
    }
}

/// The commands that recover from a lost or old key file or database.
fn recovery_command(words: &[&str]) -> Result<ResidentRecoveryCommandV1, ResidentCommandErrorV1> {
    use ResidentRecoveryCommandV1 as Command;
    match *words {
        ["confirm-database", database] => Ok(Command::ConfirmDatabase {
            database: absolute(database)?,
            unknown_agreed: 0,
        }),
        ["confirm-database", database, unknown] => Ok(Command::ConfirmDatabase {
            database: absolute(database)?,
            unknown_agreed: count(unknown)?,
        }),
        ["start-again", database] => Ok(Command::StartAgain {
            database: absolute(database)?,
            unknown_agreed: 0,
        }),
        ["start-again", database, unknown] => Ok(Command::StartAgain {
            database: absolute(database)?,
            unknown_agreed: count(unknown)?,
        }),
        ["start-again-without-old-file", database] => without_old_file(database, None, false),
        ["start-again-without-old-file", database, "unreadable"] => {
            without_old_file(database, None, true)
        }
        ["start-again-without-old-file", database, key] => {
            without_old_file(database, Some(key), false)
        }
        ["start-again-without-old-file", database, key, "unreadable"] => {
            without_old_file(database, Some(key), true)
        }
        _ => Err(ResidentCommandErrorV1::Usage),
    }
}

fn without_old_file(
    database: &str,
    recovery: Option<&str>,
    replace_unreadable: bool,
) -> Result<ResidentRecoveryCommandV1, ResidentCommandErrorV1> {
    Ok(ResidentRecoveryCommandV1::StartAgainWithoutOldFile {
        database: absolute(database)?,
        recovery: recovery.map(public_key).transpose()?,
        replace_unreadable,
    })
}

fn count(text: &str) -> Result<usize, ResidentCommandErrorV1> {
    text.parse().map_err(|_| ResidentCommandErrorV1::Usage)
}

/// Restoring the key file from the copy at the second place, which needs a
/// terminal for the private recovery key.
#[derive(Clone, Eq, PartialEq)]
pub struct ResidentRestoreCommandV1 {
    pub database: String,
    pub second_place: PathBuf,
    /// The checking key that the host showed.
    pub checking_key: ResidentSignerTextV1,
    /// The latest receipt, or none if the operator says there is none.
    pub receipt: Option<ResidentReceiptTextV1>,
    /// What the operator agreed to lose.
    pub agreed: ResidentRestoreCheckV1,
}

/// The debug form shows no path and no id.
impl fmt::Debug for ResidentRestoreCommandV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentRestoreCommandV1")
            .finish_non_exhaustive()
    }
}

impl ResidentRestoreCommandV1 {
    /// The credential directory of the systemd unit that runs the command.
    pub const CREDENTIAL_DIRECTORY: &'static str =
        "/run/credentials/piglor-gateway-resident-keys-restore.service";

    fn parse(words: &[&str]) -> Result<Self, ResidentCommandErrorV1> {
        match *words {
            ["restore", database, second_place, checking_key, receipt] => {
                Self::of(database, second_place, checking_key, receipt, None)
            }
            ["restore", database, second_place, checking_key, receipt, agreed] => {
                Self::of(database, second_place, checking_key, receipt, Some(agreed))
            }
            _ => Err(ResidentCommandErrorV1::Usage),
        }
    }

    fn of(
        database: &str,
        second_place: &str,
        checking_key: &str,
        receipt: &str,
        agreed: Option<&str>,
    ) -> Result<Self, ResidentCommandErrorV1> {
        Ok(Self {
            database: absolute(database)?,
            second_place: absolute(second_place)?.into(),
            checking_key: checking_key_of(checking_key)?,
            receipt: receipt_of(receipt)?,
            agreed: agreement(agreed)?,
        })
    }

    /// Runs the command. `terminal` is where the private recovery key is
    /// typed, and `now` is the host's time.
    ///
    /// # Errors
    /// Returns a [`ResidentCommandErrorV1`] refusal.
    pub fn execute(
        &self,
        host: &ResidentHostV1<'_>,
        terminal: Option<&mut impl ResidentTerminalV1>,
        now: WallTime,
    ) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
        let terminal: Option<&mut dyn ResidentTerminalV1> = terminal.map(|terminal| terminal as _);
        recovery::restore(host, self, terminal, now)
    }
}

fn checking_key_of(text: &str) -> Result<ResidentSignerTextV1, ResidentCommandErrorV1> {
    ResidentSignerTextV1::from_text(text)
        .ok()
        .filter(|signer| signer.holder == ResidentHolderV1::Gateway)
        .ok_or(ResidentCommandErrorV1::CheckingKeyText)
}

fn receipt_of(text: &str) -> Result<Option<ResidentReceiptTextV1>, ResidentCommandErrorV1> {
    if text == "none" {
        return Ok(None);
    }
    ResidentReceiptTextV1::from_text(text)
        .map(Some)
        .map_err(|_| ResidentCommandErrorV1::ReceiptText)
}

/// What the operator agreed to lose: nothing, a number of keys kept out of
/// the copy, or a key file that can't be opened.
fn agreement(text: Option<&str>) -> Result<ResidentRestoreCheckV1, ResidentCommandErrorV1> {
    let nothing = ResidentRestoreCheckV1::default();
    match text {
        None => Ok(nothing),
        Some("unreadable") => Ok(ResidentRestoreCheckV1 {
            replaces_unreadable: true,
            ..nothing
        }),
        Some(number) => count(number).map(|kept_out_lost| ResidentRestoreCheckV1 {
            kept_out_lost,
            ..nothing
        }),
    }
}

/// A command of an offline machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentOfflineCommandV1 {
    MakeRecoveryKey {
        public_key_file: PathBuf,
    },
    OpenCopy {
        copy: PathBuf,
        signer: ResidentSignerTextV1,
    },
}

impl ResidentOfflineCommandV1 {
    /// Runs the command on `terminal`, or refuses without one.
    ///
    /// # Errors
    /// Returns a [`ResidentCommandErrorV1`] refusal.
    pub fn execute(
        &self,
        terminal: Option<&mut impl ResidentTerminalV1>,
    ) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
        let terminal: &mut dyn ResidentTerminalV1 =
            terminal.ok_or(ResidentCommandErrorV1::NoTerminal)?;
        match self {
            Self::MakeRecoveryKey { public_key_file } => {
                offline::make_recovery_key(public_key_file, terminal)
            }
            Self::OpenCopy { copy, signer } => offline::open_copy(copy, *signer, terminal),
        }
    }
}

/// A command of a host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentHostCommandV1 {
    Stopped(ResidentStoppedCommandV1),
    /// Restoring, which also needs a terminal.
    Restore(ResidentRestoreCommandV1),
}

/// One parsed command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentKeyCommandV1 {
    Host(ResidentHostCommandV1),
    Offline(ResidentOfflineCommandV1),
}

impl ResidentKeyCommandV1 {
    /// Parses the arguments that follow `resident-keys`.
    ///
    /// # Errors
    /// Returns the errors of [`ResidentStoppedCommandV1::parse`], which also
    /// refuses a command of an offline machine with a wrong argument count.
    pub fn parse(arguments: &[String]) -> Result<Self, ResidentCommandErrorV1> {
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        match *words.as_slice() {
            ["make-recovery-key", file] => {
                let public_key_file = absolute(file)?.into();
                Ok(Self::Offline(ResidentOfflineCommandV1::MakeRecoveryKey {
                    public_key_file,
                }))
            }
            ["open-copy", copy, checking_key] => {
                Ok(Self::Offline(ResidentOfflineCommandV1::OpenCopy {
                    copy: absolute(copy)?.into(),
                    signer: ResidentSignerTextV1::from_text(checking_key)
                        .map_err(|_| ResidentCommandErrorV1::CheckingKeyText)?,
                }))
            }
            _ => host_command(arguments, &words).map(Self::Host),
        }
    }
}

fn host_command(
    arguments: &[String],
    words: &[&str],
) -> Result<ResidentHostCommandV1, ResidentCommandErrorV1> {
    match *words {
        ["restore", ..] => {
            ResidentRestoreCommandV1::parse(words).map(ResidentHostCommandV1::Restore)
        }
        _ => ResidentStoppedCommandV1::parse(arguments).map(ResidentHostCommandV1::Stopped),
    }
}

fn absolute(path: &str) -> Result<String, ResidentCommandErrorV1> {
    Path::new(path)
        .is_absolute()
        .then(|| path.to_owned())
        .ok_or(ResidentCommandErrorV1::Usage)
}

fn place_mount(
    source: &str,
    mount_point: &str,
) -> Result<ResidentPlaceMountV1, ResidentCommandErrorV1> {
    Ok(ResidentPlaceMountV1 {
        source: source.to_owned(),
        mount_point: absolute(mount_point)?,
    })
}

fn public_key(text: &str) -> Result<ResidentRecoveryPublicKeyV1, ResidentCommandErrorV1> {
    ResidentRecoveryPublicKeyV1::from_text(text).map_err(|_| ResidentCommandErrorV1::PublicKeyText)
}

fn check_code(text: &str) -> Result<ResidentCheckCodeTextV1, ResidentCommandErrorV1> {
    ResidentCheckCodeTextV1::from_text(text)
        .ok()
        .filter(|code| code.holder == ResidentHolderV1::Gateway)
        .ok_or(ResidentCommandErrorV1::CheckCodeText)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
