//! `piglor-gateway resident-keys`: the operator's commands over the resident
//! key file.
//!
//! ```text
//! piglor-gateway resident-keys switch-on <database>
//! piglor-gateway resident-keys status
//! piglor-gateway resident-keys set-up-backup <database> <recovery-public-key> <second-place>
//! piglor-gateway resident-keys add-second-place <database> <second-place>
//! piglor-gateway resident-keys enter-check-code <database> <check-code>
//! piglor-gateway resident-keys change-recovery-key <database> <recovery-public-key>
//! ```
//!
//! Each runs on the host, under its own systemd unit, whose credential
//! directory holds the file key; `switch-on` may also find the old file key
//! there. They take the key file's lock, so all but `status` need the Gateway
//! stopped. No command shows a resident key.

mod credentials;
pub mod status_file;
mod stopped;

use std::path::{Path, PathBuf};

use pos_core::{ResidentHolderV1, WallTime};
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;
use pos_crypto::resident::text::ResidentCheckCodeTextV1;
use pos_resident_keys::{ResidentKeyErrorV1, ResidentStartRefusalV1};
use thiserror::Error;

/// Where the Gateway keeps its key file.
pub const RESIDENT_STATE_DIRECTORY: &str = "/var/lib/pigloros";

/// The exit code of a refused switching on that changed nothing.
pub const RESIDENT_REFUSED_EXIT_CODE: u8 = 80;

/// The exit code of a switching on that finished an earlier starting again.
pub const RESIDENT_EARLIER_RUN_EXIT_CODE: u8 = 81;

const USAGE: &str = "Usage: piglor-gateway resident-keys <command>. Paths are absolute.
  switch-on <database>
  status
  set-up-backup <database> <recovery-public-key> <second-place>
  add-second-place <database> <second-place>
  enter-check-code <database> <check-code>
  change-recovery-key <database> <recovery-public-key>";

/// A refused or failed command. Each message says what to do next, and none
/// holds a key, a check code, a path or an id.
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
    #[error("There is no resident key credential, so the key file can't be opened. If keys were never switched on, switch them on first. If the credential is lost, restore the key file or start again.")]
    NoCredential,
    #[error("The resident key credential is refused. It has to be the private 32-byte credential of this command's unit. Run the command through its script.")]
    CredentialRefused,
    #[error("There is no database at that path. Give the path of the Gateway's database.")]
    NoDatabase,
    #[error("The database can't be used ({0}). Check that it is the Gateway's database and that the Gateway is stopped, then run this again.")]
    Database(String),
    #[error("Refused, nothing was changed: the database has no erasure identity. Set up Local erasure first: run provision-local-erasure and have its bundle signed and installed. Then switch keys on.")]
    NoErasureIdentity,
    #[error("Refused, nothing was changed: there is a key file already, so keys are switched on. `resident-keys status` shows what it holds. If it can't be read, restore it or start again.")]
    KeyFileThere,
    #[error("Refused, nothing was changed: the key file was just restored and that restore isn't finished. Run the restore again.")]
    RestoreUnfinished,
    #[error("{}", advice(*.0))]
    KeyFile(#[from] ResidentKeyErrorV1),
    #[error(
        "The backup is set up, but the second place isn't. {}\nChecking key: {checking_key}\nPut that right, then run add-second-place.",
        advice(*.cause)
    )]
    SetUpWithoutPlace {
        checking_key: String,
        cause: ResidentKeyErrorV1,
    },
    #[error("The key file is in use and there is no status: the Gateway is starting or changing its key file, or another key command is running. Try again.")]
    NoStatus,
    #[error("The key file is in use and the status file can't be read. Try again.")]
    StatusDamaged,
}

impl ResidentCommandErrorV1 {
    /// The process exit code of this refusal.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::NoErasureIdentity | Self::KeyFileThere => RESIDENT_REFUSED_EXIT_CODE,
            _ => 1,
        }
    }
}

/// What a refusal of the key file means and what to do next.
fn advice(error: ResidentKeyErrorV1) -> String {
    let text = match error {
        ResidentKeyErrorV1::Missing => "There is no key file. If keys were never switched on, switch them on first. If the key file is lost, restore it or start again.",
        ResidentKeyErrorV1::Unreadable => "The key file can't be read. It has to be a private file of the service user that opens with this host's credential. If a restore was begun, run it again. Otherwise put the file right, restore it or start again.",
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
        other => return format!("The key file operation was refused: {other}."),
    };
    text.to_owned()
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

/// A command of a host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentStoppedCommandV1 {
    SwitchOn {
        database: String,
    },
    Status,
    SetUpBackup {
        database: String,
        recovery: ResidentRecoveryPublicKeyV1,
        second_place: PathBuf,
    },
    AddSecondPlace {
        database: String,
        second_place: PathBuf,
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
            ["set-up-backup", database, recovery, second_place] => Ok(Self::SetUpBackup {
                database: absolute(database)?,
                recovery: public_key(recovery)?,
                second_place: absolute(second_place)?.into(),
            }),
            ["add-second-place", database, second_place] => Ok(Self::AddSecondPlace {
                database: absolute(database)?,
                second_place: absolute(second_place)?.into(),
            }),
            ["enter-check-code", database, code] => Ok(Self::EnterCheckCode {
                database: absolute(database)?,
                check_code: check_code(code)?,
            }),
            ["change-recovery-key", database, recovery] => Ok(Self::ChangeRecoveryKey {
                database: absolute(database)?,
                recovery: public_key(recovery)?,
            }),
            _ => Err(ResidentCommandErrorV1::Usage),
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
            Self::SetUpBackup { .. } => {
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
            Self::SetUpBackup {
                database,
                recovery,
                second_place,
            } => stopped::set_up_backup(host, database, *recovery, second_place, now),
            Self::AddSecondPlace {
                database,
                second_place,
            } => stopped::add_second_place(host, database, second_place, now),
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

fn absolute(path: &str) -> Result<String, ResidentCommandErrorV1> {
    Path::new(path)
        .is_absolute()
        .then(|| path.to_owned())
        .ok_or(ResidentCommandErrorV1::Usage)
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
