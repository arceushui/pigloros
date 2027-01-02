//! `piglor-inference provenance-keys`: the operator's commands over the
//! provenance key file.
//!
//! ```text
//! piglor-inference provenance-keys status
//! piglor-inference provenance-keys switch-on <switch-on-facts>
//! piglor-inference provenance-keys show-second-place <second-place>
//! piglor-inference provenance-keys set-up-backup <recovery-public-key> <second-place> <source> <mount-point> <noted>...
//! piglor-inference provenance-keys add-second-place <second-place> <source> <mount-point> <noted>...
//! piglor-inference provenance-keys enter-check-code <check-code> <noted>...
//! piglor-inference provenance-keys change-recovery-key <recovery-public-key> <noted>...
//! piglor-inference provenance-keys confirm-database <facts> [<unknown-keys>]
//! piglor-inference provenance-keys start-again <facts> [<unknown-keys>]
//! piglor-inference provenance-keys start-again-without-old-file <facts> [<recovery-public-key>] [unreadable]
//! piglor-inference provenance-keys restore <second-place> <checking-key> <receipt|none> [<kept-out-keys>|unreadable] <noted>...
//! ```
//!
//! Each runs under a systemd unit of its own, whose credential directory holds
//! the file key. `switch-on`, `restore` and `start-again-without-old-file`
//! write the key file under a new file key, and may find the old one there
//! too. This service can't read the Gateway's database: the facts are files
//! that `piglor-gateway provenance-keys` wrote, and a noted key file is the
//! text that it showed. Starting again writes the lost keys to standard output
//! for that program, and its report to standard error. No command shows a
//! provenance key.

mod backup;
mod handed;
mod parse;
mod recovery;
mod words;

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::process::ExitCode;

use pos_core::{ResidentHolderV1, ResidentNotedFileV1, WallTime};
use pos_crypto::resident::keys::{ResidentCheckingKeyV1, ResidentRecoveryPublicKeyV1};
use pos_crypto::resident::text::{ResidentCheckCodeTextV1, ResidentReceiptTextV1};
use pos_resident_keys::terminal::{ResidentTerminalV1, ResidentTtyV1};
use pos_resident_keys::{ResidentPlaceMountV1, ResidentRestoreCheckV1};

use crate::command::InferenceHostV1;
use crate::hardening::harden_process;
use words::OperatorErrorV1;

const INFERENCE: ResidentHolderV1 = ResidentHolderV1::Inference;

/// The exit code of a refused command that changed nothing and left the key
/// file not under the new file key, whose credential can be thrown away.
const REFUSED_EXIT_CODE: u8 = 80;

/// The exit code of a command that finished an earlier run of another one and
/// didn't do what it was asked.
const EARLIER_RUN_EXIT_CODE: u8 = 81;

type Result<T> = std::result::Result<T, OperatorErrorV1>;

/// What a command that was not refused says, and its exit code.
#[derive(Debug, Eq, PartialEq)]
struct OutcomeV1 {
    report: String,
    exit_code: u8,
    /// The list of lost keys, for the Gateway's program to record.
    lost: Option<Vec<u8>>,
}

impl OutcomeV1 {
    const fn with_code(report: String, exit_code: u8) -> Self {
        Self {
            report,
            exit_code,
            lost: None,
        }
    }

    const fn done(report: String) -> Self {
        Self::with_code(report, 0)
    }
}

/// One parsed command.
#[derive(Debug, Eq, PartialEq)]
enum CommandV1 {
    Status,
    SwitchOn {
        facts: PathBuf,
    },
    ShowSecondPlace {
        second_place: PathBuf,
    },
    SetUpBackup {
        recovery: ResidentRecoveryPublicKeyV1,
        place: PlaceV1,
        noted: Vec<ResidentNotedFileV1>,
    },
    AddSecondPlace {
        place: PlaceV1,
        noted: Vec<ResidentNotedFileV1>,
    },
    EnterCheckCode {
        check_code: ResidentCheckCodeTextV1,
        noted: Vec<ResidentNotedFileV1>,
    },
    ChangeRecoveryKey {
        recovery: ResidentRecoveryPublicKeyV1,
        noted: Vec<ResidentNotedFileV1>,
    },
    ConfirmDatabase {
        facts: PathBuf,
        /// How many handed-out keys without a row the operator agreed to
        /// destroy.
        unknown_agreed: usize,
    },
    StartAgain {
        facts: PathBuf,
        unknown_agreed: usize,
    },
    StartAgainWithoutOldFile {
        facts: PathBuf,
        /// The public recovery key of the new backup, if it gets one.
        recovery: Option<ResidentRecoveryPublicKeyV1>,
        /// Whether the operator agreed to replace a key file that can't be
        /// opened.
        replace_unreadable: bool,
    },
    Restore(RestoreV1),
}

/// A second place, and what the operator confirmed is mounted there.
#[derive(Debug, Eq, PartialEq)]
struct PlaceV1 {
    path: PathBuf,
    mount: ResidentPlaceMountV1,
}

/// What a restore is given.
#[derive(Debug, Eq, PartialEq)]
struct RestoreV1 {
    second_place: PathBuf,
    /// The checking key that the service showed.
    checking_key: ResidentCheckingKeyV1,
    /// The latest receipt, or none if the operator says there is none.
    receipt: Option<ResidentReceiptTextV1>,
    /// What the operator agreed to lose.
    agreed: ResidentRestoreCheckV1,
    noted: Vec<ResidentNotedFileV1>,
}

impl CommandV1 {
    fn execute(
        &self,
        host: &InferenceHostV1,
        terminal: Option<&mut dyn ResidentTerminalV1>,
        now: WallTime,
    ) -> Result<OutcomeV1> {
        match self {
            Self::Status => Ok(backup::status(host)),
            Self::SwitchOn { facts } => recovery::switch_on(host, facts),
            Self::ShowSecondPlace { second_place } => backup::show_second_place(host, second_place),
            Self::SetUpBackup {
                recovery,
                place,
                noted,
            } => backup::set_up_backup(host, *recovery, place, noted, now),
            Self::AddSecondPlace { place, noted } => {
                backup::add_second_place(host, place, noted, now)
            }
            Self::EnterCheckCode { check_code, noted } => {
                backup::enter_check_code(host, check_code.check_code, noted)
            }
            Self::ChangeRecoveryKey { recovery, noted } => {
                backup::change_recovery_key(host, *recovery, noted)
            }
            Self::ConfirmDatabase {
                facts,
                unknown_agreed,
            } => recovery::confirm_database(host, facts, *unknown_agreed),
            Self::StartAgain {
                facts,
                unknown_agreed,
            } => recovery::start_again(host, facts, *unknown_agreed, now),
            Self::StartAgainWithoutOldFile {
                facts,
                recovery,
                replace_unreadable,
            } => recovery::start_again_without_old_file(
                host,
                facts,
                *recovery,
                *replace_unreadable,
                now,
            ),
            Self::Restore(command) => recovery::restore(host, command, terminal, now),
        }
    }
}

/// Runs the command that follows `provenance-keys`, prints what it says and
/// returns its exit code.
#[must_use]
pub fn run(arguments: &[OsString], host: &InferenceHostV1) -> ExitCode {
    let mut terminal = ResidentTtyV1::new(io::stdin().as_fd(), io::stdout().as_fd());
    let terminal: Option<&mut dyn ResidentTerminalV1> =
        terminal.as_mut().map(|terminal| terminal as _);
    let outcome = execute(arguments, host, terminal, WallTime::now());
    let code = tell(outcome, &mut io::stdout().lock(), &mut io::stderr().lock());
    code.into()
}

/// The process is hardened before anything reads a credential.
fn execute(
    arguments: &[OsString],
    host: &InferenceHostV1,
    terminal: Option<&mut dyn ResidentTerminalV1>,
    now: WallTime,
) -> Result<OutcomeV1> {
    let words: Option<Vec<&str>> = arguments.iter().map(|word| word.to_str()).collect();
    let command = words
        .ok_or(OperatorErrorV1::Usage)
        .and_then(|words| parse::command(&words))?;
    harden_process()?;
    command.execute(host, terminal, now)
}

/// Prints an outcome. A list of lost keys has standard output for itself.
fn tell(outcome: Result<OutcomeV1>, output: &mut dyn Write, messages: &mut dyn Write) -> u8 {
    match outcome {
        Ok(OutcomeV1 {
            report,
            exit_code,
            lost: None,
        }) => {
            writeln!(output, "{report}").ok();
            exit_code
        }
        Ok(OutcomeV1 {
            report,
            exit_code,
            lost: Some(lost),
        }) => {
            writeln!(messages, "{report}").ok();
            let written = output.write_all(&lost).and_then(|()| output.flush());
            if written.is_ok() {
                exit_code
            } else {
                tell(Err(OperatorErrorV1::NotHandedOver), output, messages)
            }
        }
        Err(error) => {
            writeln!(messages, "Error: {error}").ok();
            error.exit_code()
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
