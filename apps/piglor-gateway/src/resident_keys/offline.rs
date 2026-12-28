//! The commands of an offline machine.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::Path;

use pos_core::ResidentHolderV1;
use pos_crypto::resident::copy::{
    open_resident_copy_v1, verify_resident_copy_v1, MAX_RESIDENT_COPY_BYTES,
};
use pos_crypto::resident::keys::{
    ResidentRecoveryKeyV1, ResidentRecoveryPairV1, ResidentRecoveryPublicKeyV1,
};
use pos_crypto::resident::text::{ResidentCheckCodeTextV1, ResidentSignerTextV1};
use pos_crypto::resident::ResidentErrorV1;
use zeroize::Zeroizing;

use super::terminal::ResidentTerminalV1;
use super::{ResidentCommandErrorV1, ResidentOutcomeV1};

/// How often a private recovery key may be typed.
const ATTEMPTS: usize = 3;

/// Clears the screen and what has scrolled off it.
const CLEAR_SCREEN: &str = "\u{1b}[H\u{1b}[2J\u{1b}[3J";

/// Makes a recovery key pair, shows the private part once, has it typed back
/// and saves only the public part.
pub(super) fn make_recovery_key(
    public_key_file: &Path,
    terminal: &mut dyn ResidentTerminalV1,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    // The file is claimed first, so that a bad path is refused before the
    // operator has written a key down.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(public_key_file)
        .or(Err(ResidentCommandErrorV1::PublicKeyFile))?;
    let saved = show_and_check(terminal)
        .and_then(|public_key| save(file, public_key))
        .map_err(|error| {
            // This refusal says it already.
            if matches!(error, ResidentCommandErrorV1::NotTypedBack) {
                error
            } else {
                ResidentCommandErrorV1::KeyDiscarded(Box::new(error))
            }
        });
    if saved.is_err() {
        // What is left of a failed removal is an unfinished public key file.
        fs::remove_file(public_key_file).ok();
    }
    saved.map(|text| {
        ResidentOutcomeV1::done(format!(
            "The recovery key pair is made. The public recovery key, also written to the file you named:\n{text}\nTake the public key to the host and give it to set-up-backup or change-recovery-key. The private key stays off every host."
        ))
    })
}

fn show_and_check(
    terminal: &mut dyn ResidentTerminalV1,
) -> Result<ResidentRecoveryPublicKeyV1, ResidentCommandErrorV1> {
    ResidentRecoveryPairV1::generate()
        .or(Err(ResidentCommandErrorV1::Entropy))
        .and_then(|pair| {
            let public_key = pair.public_key;
            show_once(terminal, &pair)
                .map_err(ResidentCommandErrorV1::Terminal)
                .and_then(|()| typed_key(terminal, |key| key.public_key().id() == public_key.id()))
                .and_then(|typed| {
                    typed
                        .map(|_| public_key)
                        .ok_or(ResidentCommandErrorV1::NotTypedBack)
                })
        })
}

/// Shows the private key and clears it away once it is written down.
fn show_once(
    terminal: &mut dyn ResidentTerminalV1,
    pair: &ResidentRecoveryPairV1,
) -> io::Result<()> {
    terminal
        .show("This is the private recovery key. It opens the backup copies and it is shown only this once. Write it down, and keep it where no host and no database backup can reach it.")
        .and_then(|()| terminal.show(&grouped(&pair.private_text)))
        .and_then(|()| terminal.read_hidden("Press Enter when you have written it down. "))
        .and_then(|_| terminal.show(CLEAR_SCREEN))
}

/// The text in groups of five characters.
fn grouped(text: &str) -> Zeroizing<String> {
    let mut groups = Zeroizing::new(String::with_capacity(text.len().saturating_mul(2)));
    for (index, character) in text.chars().enumerate() {
        if index > 0 && index % 5 == 0 {
            groups.push(' ');
        }
        groups.push(character);
    }
    groups
}

/// Reads private recovery keys until one passes `accept`, at most three times.
fn typed_key(
    terminal: &mut dyn ResidentTerminalV1,
    accept: impl Fn(&ResidentRecoveryKeyV1) -> bool,
) -> Result<Option<ResidentRecoveryKeyV1>, ResidentCommandErrorV1> {
    for attempt in 1..=ATTEMPTS {
        let typed =
            terminal.read_hidden("Type the private recovery key (spaces don't matter): ")?;
        let mut text = Zeroizing::new(String::with_capacity(typed.len()));
        text.extend(typed.chars().filter(|character| !character.is_whitespace()));
        let key = ResidentRecoveryKeyV1::from_text(&text)
            .ok()
            .filter(|key| accept(key));
        if key.is_some() {
            return Ok(key);
        }
        if attempt < ATTEMPTS {
            terminal.show("That isn't it. Try again.")?;
        }
    }
    Ok(None)
}

/// Writes the public key to its file and returns its text.
fn save(
    mut file: File,
    public_key: ResidentRecoveryPublicKeyV1,
) -> Result<String, ResidentCommandErrorV1> {
    let text = public_key.to_text();
    file.write_all(format!("{text}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map(|()| text)
        .or(Err(ResidentCommandErrorV1::PublicKeyFile))
}

/// Opens a copy and shows its check code and no key.
pub(super) fn open_copy(
    copy: &Path,
    signer: ResidentSignerTextV1,
    terminal: &mut dyn ResidentTerminalV1,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let (copy_name, enter) = words_of(signer.holder);
    let bytes = read_copy(copy).or(Err(ResidentCommandErrorV1::CopyFile(copy_name)))?;
    let key = key_of_copy(&bytes, signer, terminal)?;
    open_resident_copy_v1(&bytes, signer.holder, signer.checking_key, &key)
        // A copy that opens has a check code.
        .and_then(|shared| shared.check_code.ok_or(ResidentErrorV1::InvalidField))
        .map(|check_code| check_code_report(signer.holder, check_code, enter))
        .map_err(ResidentCommandErrorV1::CopyNotOpened)
}

/// The private recovery key that the copy in the second place `directory` is
/// sealed to, typed at the terminal.
pub(super) fn key_of_place(
    directory: &Path,
    signer: ResidentSignerTextV1,
    terminal: &mut dyn ResidentTerminalV1,
) -> Result<ResidentRecoveryKeyV1, ResidentCommandErrorV1> {
    let (copy_name, _) = words_of(signer.holder);
    read_copy(&directory.join(copy_name))
        .or(Err(ResidentCommandErrorV1::CopyFile(copy_name)))
        .and_then(|bytes| key_of_copy(&bytes, signer, terminal))
}

/// The private key of a copy, typed at most three times. The copy is checked
/// before the key is asked for.
fn key_of_copy(
    bytes: &[u8],
    signer: ResidentSignerTextV1,
    terminal: &mut dyn ResidentTerminalV1,
) -> Result<ResidentRecoveryKeyV1, ResidentCommandErrorV1> {
    let header = verify_resident_copy_v1(bytes, signer.holder, signer.checking_key)
        .or(Err(ResidentCommandErrorV1::NotThatCopy))?;
    typed_key(terminal, |key| {
        key.public_key().id() == header.recovery_key_id
    })?
    .ok_or(ResidentCommandErrorV1::WrongRecoveryKey)
}

/// The name of a holder's copy, and how its check code is entered.
const fn words_of(holder: ResidentHolderV1) -> (&'static str, &'static str) {
    match holder {
        ResidentHolderV1::Gateway => ("resident-keys.v1.copy", "with enter-check-code"),
        ResidentHolderV1::Inference => (
            "provenance-keys.v1.copy",
            "with the inference service's command",
        ),
    }
}

fn check_code_report(
    holder: ResidentHolderV1,
    check_code: [u8; 5],
    enter: &str,
) -> ResidentOutcomeV1 {
    let text = ResidentCheckCodeTextV1 { holder, check_code }.to_text();
    ResidentOutcomeV1::done(format!(
        "Check code of this copy: {text}\nEnter it on the host {enter}. Only the newest copy holds the present code. No key was shown."
    ))
}

fn read_copy(path: &Path) -> io::Result<Vec<u8>> {
    // No more is read than the largest copy has.
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(MAX_RESIDENT_COPY_BYTES as u64)
                .read_to_end(&mut bytes)
        })
        .map(|_| bytes)
}
