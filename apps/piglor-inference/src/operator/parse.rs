//! The arguments of a command.

use std::path::{Path, PathBuf};

use pos_crypto::resident::keys::{ResidentCheckingKeyV1, ResidentRecoveryPublicKeyV1};
use pos_crypto::resident::text::{
    ResidentCheckCodeTextV1, ResidentReceiptTextV1, ResidentSignerTextV1,
};
use pos_resident_keys::{ResidentPlaceMountV1, ResidentRestoreCheckV1};

use super::handed::noted_files;
use super::words::OperatorErrorV1;
use super::{CommandV1, PlaceV1, RestoreV1, Result, INFERENCE};

/// How the text of a noted key file begins.
const NOTED_PREFIX: &str = "pgnoted1";

/// The word with which the operator agrees to replace a key file that can't be
/// opened.
const UNREADABLE: &str = "unreadable";

/// Reads the arguments that follow `provenance-keys`.
pub(super) fn command(words: &[&str]) -> Result<CommandV1> {
    match *words {
        ["status"] => Ok(CommandV1::Status),
        ["switch-on", facts] => Ok(CommandV1::SwitchOn {
            facts: absolute(facts)?,
        }),
        ["show-second-place", second_place] => Ok(CommandV1::ShowSecondPlace {
            second_place: absolute(second_place)?,
        }),
        ["restore", second_place, checking_key, receipt, ref rest @ ..] => {
            restore(second_place, checking_key, receipt, rest).map(CommandV1::Restore)
        }
        _ => backup_command(words),
    }
}

/// The commands of the backup or its proof.
fn backup_command(words: &[&str]) -> Result<CommandV1> {
    match *words {
        ["set-up-backup", recovery, second_place, source, mount_point, ref noted @ ..] => {
            Ok(CommandV1::SetUpBackup {
                recovery: public_key(recovery)?,
                place: place(second_place, source, mount_point)?,
                noted: noted_files(noted)?,
            })
        }
        ["add-second-place", second_place, source, mount_point, ref noted @ ..] => {
            Ok(CommandV1::AddSecondPlace {
                place: place(second_place, source, mount_point)?,
                noted: noted_files(noted)?,
            })
        }
        ["enter-check-code", code, ref noted @ ..] => Ok(CommandV1::EnterCheckCode {
            check_code: check_code(code)?,
            noted: noted_files(noted)?,
        }),
        ["change-recovery-key", recovery, ref noted @ ..] => Ok(CommandV1::ChangeRecoveryKey {
            recovery: public_key(recovery)?,
            noted: noted_files(noted)?,
        }),
        _ => facts_command(words),
    }
}

/// The commands for a lost or old key file or database.
fn facts_command(words: &[&str]) -> Result<CommandV1> {
    match *words {
        ["confirm-database", facts, ref unknown @ ..] => Ok(CommandV1::ConfirmDatabase {
            facts: absolute(facts)?,
            unknown_agreed: agreed_unknown(unknown)?,
        }),
        ["start-again", facts, ref unknown @ ..] => Ok(CommandV1::StartAgain {
            facts: absolute(facts)?,
            unknown_agreed: agreed_unknown(unknown)?,
        }),
        ["start-again-without-old-file", facts, ref rest @ ..] => {
            let (recovery, replace_unreadable) = match *rest {
                [] => (None, false),
                [UNREADABLE] => (None, true),
                [recovery] => (Some(recovery), false),
                [recovery, UNREADABLE] => (Some(recovery), true),
                _ => return Err(OperatorErrorV1::Usage),
            };
            Ok(CommandV1::StartAgainWithoutOldFile {
                facts: absolute(facts)?,
                recovery: recovery.map(public_key).transpose()?,
                replace_unreadable,
            })
        }
        _ => Err(OperatorErrorV1::Usage),
    }
}

/// `rest` is what the operator agreed to lose, if they did, and then the noted
/// key files.
fn restore(
    second_place: &str,
    checking_key: &str,
    receipt: &str,
    rest: &[&str],
) -> Result<RestoreV1> {
    let (agreed, noted) = match *rest {
        [agreed, ref noted @ ..] if !agreed.starts_with(NOTED_PREFIX) => (Some(agreed), noted),
        ref noted => (None, noted),
    };
    Ok(RestoreV1 {
        second_place: absolute(second_place)?,
        checking_key: checking_key_of(checking_key)?,
        receipt: receipt_of(receipt)?,
        agreed: agreement(agreed)?,
        noted: noted_files(noted)?,
    })
}

fn absolute(path: &str) -> Result<PathBuf> {
    Path::new(path)
        .is_absolute()
        .then(|| path.into())
        .ok_or(OperatorErrorV1::Usage)
}

fn count(text: &str) -> Result<usize> {
    text.parse().map_err(|_| OperatorErrorV1::Usage)
}

/// The number of unknown keys that may be destroyed: none, if it isn't given.
fn agreed_unknown(words: &[&str]) -> Result<usize> {
    match *words {
        [] => Ok(0),
        [unknown] => count(unknown),
        _ => Err(OperatorErrorV1::Usage),
    }
}

fn place(second_place: &str, source: &str, mount_point: &str) -> Result<PlaceV1> {
    absolute(second_place).and_then(|path| {
        absolute(mount_point).map(|_| PlaceV1 {
            path,
            mount: ResidentPlaceMountV1 {
                source: source.to_owned(),
                mount_point: mount_point.to_owned(),
            },
        })
    })
}

fn public_key(text: &str) -> Result<ResidentRecoveryPublicKeyV1> {
    ResidentRecoveryPublicKeyV1::from_text(text).map_err(|_| OperatorErrorV1::PublicKeyText)
}

fn check_code(text: &str) -> Result<ResidentCheckCodeTextV1> {
    ResidentCheckCodeTextV1::from_text(text)
        .ok()
        .filter(|code| code.holder == INFERENCE)
        .ok_or(OperatorErrorV1::CheckCodeText)
}

fn checking_key_of(text: &str) -> Result<ResidentCheckingKeyV1> {
    ResidentSignerTextV1::from_text(text)
        .ok()
        .filter(|signer| signer.holder == INFERENCE)
        .map(|signer| signer.checking_key)
        .ok_or(OperatorErrorV1::CheckingKeyText)
}

fn receipt_of(text: &str) -> Result<Option<ResidentReceiptTextV1>> {
    if text == "none" {
        return Ok(None);
    }
    ResidentReceiptTextV1::from_text(text)
        .map(Some)
        .map_err(|_| OperatorErrorV1::ReceiptText)
}

/// What the operator agreed to lose: nothing, a number of keys kept out of
/// the copy, or a key file that can't be opened.
fn agreement(text: Option<&str>) -> Result<ResidentRestoreCheckV1> {
    let replaces_unreadable = text == Some(UNREADABLE);
    let number = text.filter(|_| !replaces_unreadable);
    number
        .map_or(Ok(0), count)
        .map(|kept_out_lost| ResidentRestoreCheckV1 {
            kept_out_lost,
            replaces_unreadable,
        })
}
