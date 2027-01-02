//! What the commands are given, and what each refusal says.

use pos_crypto::resident::text::{ResidentCheckCodeTextV1, ResidentReceiptTextV1};
use pos_crypto::resident::ResidentErrorV1;
use pos_resident_keys::{ResidentKeyErrorV1, ResidentStartRefusalV1};

use super::*;
use crate::operator::parse::command;

fn words_of(words: &[&str]) -> String {
    command(words)
        .err()
        .map_or_else(|| "taken".to_owned(), |error| error.to_string())
}

const fn noted_file(file_id: u8, number: u64) -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id: [file_id; 16],
        number: std::num::NonZeroU64::new(number),
    }
}

#[test]
fn a_command_has_its_arguments() {
    for words in [
        &[][..],
        &["other"],
        &["status", "more"],
        &["switch-on"],
        &["switch-on", "facts"],
        &["show-second-place", "place"],
        &["confirm-database"],
        &["confirm-database", "facts"],
        &["confirm-database", "/facts", "many"],
        &["confirm-database", "/facts", "1", "2"],
        &["start-again", "facts"],
        &["start-again", "/facts", "-1"],
        &["start-again-without-old-file", "facts"],
        &["start-again-without-old-file", "/facts", "key", "readable"],
        &["start-again-without-old-file", "/facts", "a", "b", "c"],
        &["restore", "/place", "key"],
    ] {
        let usage = words_of(words);
        assert!(
            usage.starts_with("Usage: piglor-inference provenance-keys <command>"),
            "{words:?}: {usage}"
        );
    }
}

#[test]
fn a_command_with_a_path_that_isnt_utf8_is_refused() -> TestResult {
    use std::os::unix::ffi::OsStringExt as _;
    let fixture = Fixture::new()?;
    let words = [OsString::from_vec(vec![0xff])];
    let refused = execute(&words, &fixture.host(), None, NOW);
    assert!(matches!(refused, Err(OperatorErrorV1::Usage)));
    Ok(())
}

#[test]
fn starting_again_takes_a_key_and_an_agreement_or_neither() -> TestResult {
    let key = ResidentRecoveryPairV1::generate()?.public_key;
    let text = key.to_text();
    for (rest, recovery, replace_unreadable) in [
        (&[][..], None, false),
        (&["unreadable"][..], None, true),
        (&[text.as_str()][..], Some(key), false),
        (&[text.as_str(), "unreadable"][..], Some(key), true),
    ] {
        let words = [&["start-again-without-old-file", "/facts"][..], rest].concat();
        assert_eq!(
            command(&words)?,
            CommandV1::StartAgainWithoutOldFile {
                facts: "/facts".into(),
                recovery,
                replace_unreadable,
            }
        );
    }
    Ok(())
}

#[test]
fn each_text_is_checked_for_its_kind_and_holder() -> TestResult {
    let noted = nothing_noted()?;
    let key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let gateway = ResidentHolderV1::Gateway;
    let check_code = [1; 5];
    let checking_key = ResidentSigningSeedV1::from_bytes([3; 32]).checking_key();
    let code_of = |holder| ResidentCheckCodeTextV1 { holder, check_code }.to_text();
    let signer_of = |holder| {
        ResidentSignerTextV1 {
            holder,
            checking_key,
        }
        .to_text()
    };
    let signer = signer_of(INFERENCE);
    assert_eq!(
        words_of(&["enter-check-code", &code_of(INFERENCE), &noted]),
        "taken"
    );
    for (words, refusal) in [
        (
            &["enter-check-code", &code_of(gateway), &noted][..],
            OperatorErrorV1::CheckCodeText,
        ),
        (
            &["enter-check-code", "code", &noted][..],
            OperatorErrorV1::CheckCodeText,
        ),
        (
            &["change-recovery-key", &signer, &noted][..],
            OperatorErrorV1::PublicKeyText,
        ),
        (
            &["set-up-backup", &signer, "/p", "s", "/m", &noted][..],
            OperatorErrorV1::PublicKeyText,
        ),
        (
            &["set-up-backup", &key, "p", "s", "/m", &noted][..],
            OperatorErrorV1::Usage,
        ),
        (
            &["add-second-place", "/p", "s", "m", &noted][..],
            OperatorErrorV1::Usage,
        ),
        (
            &["start-again-without-old-file", "/facts", "key"][..],
            OperatorErrorV1::PublicKeyText,
        ),
        (
            &["restore", "p", &signer, "none", &noted][..],
            OperatorErrorV1::Usage,
        ),
        (
            &["restore", "/p", &signer_of(gateway), "none", &noted][..],
            OperatorErrorV1::CheckingKeyText,
        ),
        (
            &["restore", "/p", &key, "none", &noted][..],
            OperatorErrorV1::CheckingKeyText,
        ),
        (
            &["restore", "/p", &signer, "nothing", &noted][..],
            OperatorErrorV1::ReceiptText,
        ),
        (
            &["restore", "/p", &signer, "none", "many", &noted][..],
            OperatorErrorV1::Usage,
        ),
        (
            &["restore", "/p", &signer, "none"][..],
            OperatorErrorV1::NotedText,
        ),
    ] {
        assert_eq!(words_of(words), refusal.to_string(), "{words:?}");
    }
    Ok(())
}

#[test]
fn a_restore_takes_what_it_is_given() -> TestResult {
    let checking_key = ResidentSigningSeedV1::from_bytes([3; 32]).checking_key();
    let signer = signer_text(&ResidentSigningSeedV1::from_bytes([3; 32]));
    let receipt = ResidentReceiptTextV1 {
        holder: INFERENCE,
        file_id: [6; 16],
        number: 3,
        time: NOW,
    };
    let noted = nothing_noted()?;
    let text = receipt.to_text()?;
    let lost = |kept_out_lost, replaces_unreadable| ResidentRestoreCheckV1 {
        kept_out_lost,
        replaces_unreadable,
    };
    for (rest, receipt, agreed) in [
        (&["none"][..], None, lost(0, false)),
        (&["none", "4"][..], None, lost(4, false)),
        (
            &[text.as_str(), "unreadable"][..],
            Some(receipt),
            lost(0, true),
        ),
    ] {
        let words = [&["restore", "/place", &signer][..], rest, &[noted.as_str()]].concat();
        assert_eq!(
            command(&words)?,
            CommandV1::Restore(RestoreV1 {
                second_place: "/place".into(),
                checking_key,
                receipt,
                agreed,
                noted: Vec::new(),
            })
        );
    }
    Ok(())
}

#[test]
fn the_noted_files_are_given_whole() -> TestResult {
    let key = ResidentRecoveryPairV1::generate()?.public_key;
    let text = key.to_text();
    let taken = |noted: &[String]| {
        let noted: Vec<&str> = noted.iter().map(String::as_str).collect();
        command(&[&["change-recovery-key", &text][..], &noted[..]].concat())
    };
    let nothing = nothing_noted()?;
    let last = noted_text(ResidentNotedV1::Last {
        file_id: [9; 16],
        number: 0,
    })?;
    let earlier = |file_id, number| {
        noted_text(ResidentNotedV1::Earlier {
            file_id: [file_id; 16],
            number,
        })
    };
    let (seven, eight) = (earlier(7, 2)?, earlier(8, 4)?);
    for (texts, noted) in [
        (vec![nothing.clone()], Vec::new()),
        (vec![last.clone()], vec![noted_file(9, 0)]),
        // The last noted file comes first, in whatever order they are typed.
        (
            vec![seven.clone(), last.clone(), eight],
            vec![noted_file(9, 0), noted_file(7, 2), noted_file(8, 4)],
        ),
    ] {
        let recovery = key;
        assert_eq!(
            taken(&texts)?,
            CommandV1::ChangeRecoveryKey { recovery, noted }
        );
    }

    let gateway = ResidentNotedTextV1 {
        holder: ResidentHolderV1::Gateway,
        noted: ResidentNotedV1::Nothing,
    }
    .to_text()?;
    for texts in [
        vec![],
        vec![gateway],
        vec!["pgnoted1".to_owned()],
        vec![seven],
        vec![last.clone(), last.clone()],
        vec![last, nothing.clone()],
        vec![nothing.clone(), nothing],
    ] {
        let refused = taken(&texts).err().ok_or("taken")?;
        assert!(matches!(refused, OperatorErrorV1::NotedText), "{texts:?}");
    }
    Ok(())
}

#[test]
fn every_refusal_of_the_key_file_says_what_to_do() {
    use ResidentKeyErrorV1 as Key;
    use ResidentStartRefusalV1 as Start;
    for (error, words) in [
        (Key::Unreadable, "The key file can't be read."),
        (
            Key::Busy,
            "The key file is in use. Stop the inference service",
        ),
        (
            Key::Closed,
            "A write failed, so what the key file holds isn't known.",
        ),
        (Key::BackupExists, "There is a backup already."),
        (
            Key::KeyFileNotRead,
            "The key file that is there couldn't be read.",
        ),
        (
            Key::KeyFileNotPrivate,
            "The key file that is there isn't a private file",
        ),
        (
            Key::KeyFileTooLarge,
            "The key file that is there is larger than a key file can be.",
        ),
        (
            Key::RestoreNotFinished,
            "The key file is written, but the record of its restore can't be finished.",
        ),
        (Key::ReceiptDiffers, "The receipt names another key file"),
        (
            Key::KeyFileNotOlder,
            "The key file that is there can be read and isn't older than the copy.",
        ),
        (
            Key::KeyFileOfAnotherId,
            "The key file that is there can be read and isn't the copy's",
        ),
        (
            Key::DeletionDoesNotFit,
            "The deletion log is too long for a new key file.",
        ),
        (
            Key::CopyNotOpened(ResidentErrorV1::InvalidText),
            "The copy there can't be opened (",
        ),
        (
            Key::Start(Start::KeysLost(2)),
            "The key file operation was refused: 2 active resident keys are lost. Run this again.",
        ),
    ] {
        let said = OperatorErrorV1::from(error).to_string();
        assert!(said.starts_with(words), "{said}");
    }
}

/// Only an answer that came before any write, about a key file that could be
/// checked, lets the script throw the new credential away.
#[test]
fn only_a_refusal_before_a_write_has_its_own_code() {
    use ResidentKeyErrorV1 as Key;
    let code = |error: OperatorErrorV1| error.refused().exit_code();
    for error in [
        Key::ReceiptDiffers,
        Key::StoreNotesLater,
        Key::StoreNotesAnotherFile,
        Key::KeyFileNotOlder,
        Key::KeyFileOfAnotherId,
        Key::NoCopy,
        Key::CopyNotOpened(ResidentErrorV1::InvalidText),
        Key::PlaceRefused,
        Key::LossNotAgreed,
        Key::Exists,
        Key::Start(ResidentStartRefusalV1::DatabaseTooOld),
        Key::DeletionDoesNotFit,
        Key::Entropy,
    ] {
        assert_eq!(code(error.into()), 80, "{error}");
        assert_eq!(OperatorErrorV1::from(error).exit_code(), 1, "{error}");
    }
    for error in [
        Key::Busy,
        Key::Unreadable,
        Key::KeyFileNotRead,
        Key::KeyFileNotPrivate,
        Key::KeyFileTooLarge,
        Key::KeyFileUnderNewKey,
        Key::NotWritten,
        Key::Closed,
        Key::RestoreNotFinished,
    ] {
        assert_eq!(code(error.into()), 1, "{error}");
    }
    assert_eq!(code(OperatorErrorV1::CopyGone), 80);
    assert_eq!(code(OperatorErrorV1::NotHandedOver), 1);
}
