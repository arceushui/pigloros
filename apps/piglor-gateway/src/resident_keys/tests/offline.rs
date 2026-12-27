//! Making a recovery key pair and opening a copy, on a scripted terminal.

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::Path;

use pos_core::ResidentHolderV1;
use pos_crypto::resident::copy::seal_resident_copy_v1;
use pos_crypto::resident::keys::{
    ResidentRecoveryKeyV1, ResidentRecoveryPairV1, ResidentRecoveryPublicKeyV1,
    ResidentSigningSeedV1,
};
use pos_crypto::resident::text::ResidentSignerTextV1;
use zeroize::Zeroizing;

use super::*;
use crate::resident_keys::terminal::ResidentTerminalV1;
use crate::resident_keys::{ResidentHostCommandV1, ResidentKeyCommandV1, ResidentOfflineCommandV1};

const TYPE_IT: &str = "Type the private recovery key (spaces don't matter): ";
const PRESS_ENTER: &str = "Press Enter when you have written it down. ";

/// What the operator types at a prompt.
pub(super) enum Typed {
    Line(String),
    /// The private key that was shown, as it was shown.
    Shown,
    Ends,
    Interrupts,
}

/// A terminal that keeps what it shows and types what a test says.
pub(super) struct Script {
    pub(super) shown: Vec<String>,
    typed: VecDeque<Typed>,
    broken: bool,
    /// How many texts are shown before the terminal is gone.
    shows: usize,
}

impl Script {
    pub(super) fn new(typed: impl IntoIterator<Item = Typed>) -> Self {
        Self {
            shown: Vec::new(),
            typed: typed.into_iter().collect(),
            broken: false,
            shows: usize::MAX,
        }
    }

    fn private_key(&self) -> &str {
        &self.shown[1]
    }
}

impl ResidentTerminalV1 for Script {
    fn show(&mut self, text: &str) -> io::Result<()> {
        if self.broken || self.shown.len() >= self.shows {
            return Err(io::Error::other("gone"));
        }
        self.shown.push(text.to_owned());
        Ok(())
    }

    fn read_hidden(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.shown.push(prompt.to_owned());
        match self.typed.pop_front() {
            Some(Typed::Line(line)) => Ok(Zeroizing::new(line)),
            Some(Typed::Shown) => Ok(Zeroizing::new(self.private_key().to_owned())),
            Some(Typed::Ends) | None => Err(io::ErrorKind::UnexpectedEof.into()),
            Some(Typed::Interrupts) => Err(io::ErrorKind::Interrupted.into()),
        }
    }
}

fn line(text: &str) -> Typed {
    Typed::Line(text.to_owned())
}

fn make(file: &Path, terminal: &mut Script) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    ResidentOfflineCommandV1::MakeRecoveryKey {
        public_key_file: file.to_path_buf(),
    }
    .execute(Some(terminal))
}

fn words<T>(result: Result<T, ResidentCommandErrorV1>) -> TestResult<String> {
    Ok(result.err().ok_or("not refused")?.to_string())
}

#[test]
fn a_key_pair_is_made_shown_once_and_typed_back() -> TestResult {
    let directory = private_directory()?;
    let file = directory.path().join("recovery.pub");
    let mut terminal = Script::new([line(""), line("pgrecovery1wrong"), Typed::Shown]);
    let outcome = make(&file, &mut terminal)?;
    assert_eq!(outcome.exit_code, 0);

    let private = terminal.private_key().to_owned();
    let groups: Vec<&str> = private.split(' ').collect();
    assert!(private.starts_with("pgrec overy 1"));
    assert!(groups[..groups.len() - 1]
        .iter()
        .all(|group| group.len() == 5));
    assert!((1..=5).contains(&groups[groups.len() - 1].len()));
    let key = ResidentRecoveryKeyV1::from_text(&private.replace(' ', ""))?;
    let public = key.public_key().to_text();
    assert_eq!(fs::read_to_string(&file)?, format!("{public}\n"));
    assert_eq!(
        outcome.report,
        format!(
            "The recovery key pair is made. The public recovery key, also written to the file you named:\n{public}\nTake the public key to the host and give it to set-up-backup or change-recovery-key. The private key stays off every host."
        )
    );
    assert_eq!(
        ResidentRecoveryPublicKeyV1::from_text(&public)?,
        key.public_key()
    );
    assert!(!outcome.report.contains("pgrecovery"));
    let around_the_key: Vec<&str> = terminal
        .shown
        .iter()
        .map(|text| if *text == private { "the key" } else { text })
        .collect();
    assert_eq!(
        around_the_key,
        [
            "This is the private recovery key. It opens the backup copies and it is shown only this once. Write it down, and keep it where no host and no database backup can reach it.",
            "the key",
            PRESS_ENTER,
            "\u{1b}[H\u{1b}[2J\u{1b}[3J",
            TYPE_IT,
            "That isn't it. Try again.",
            TYPE_IT,
        ]
    );
    Ok(())
}

#[test]
fn nothing_is_saved_without_the_key_typed_back() -> TestResult {
    let directory = private_directory()?;
    let file = directory.path().join("recovery.pub");
    let other = ResidentRecoveryPairV1::generate()?;
    let mut terminal = Script::new([
        line(""),
        line(""),
        line("nonsense"),
        line(&other.private_text),
    ]);
    assert_eq!(
        words(make(&file, &mut terminal))?,
        "The recovery key wasn't typed back, so nothing was saved. Discard what you wrote down and run the command again; it makes a new key."
    );
    assert!(!file.exists());
    assert_eq!(
        terminal.shown[4..],
        [
            TYPE_IT,
            "That isn't it. Try again.",
            TYPE_IT,
            "That isn't it. Try again.",
            TYPE_IT,
        ]
    );
    let discard = "No key was saved: discard anything you wrote down.";
    let ended = "The input ended (Ctrl-D). Run the command again.";
    let interrupted = "Interrupted (Ctrl-C). Run the command again.";
    for (typed, words_of_it) in [
        (vec![Typed::Ends], ended),
        (vec![line(""), Typed::Ends], ended),
        (vec![Typed::Interrupts], interrupted),
        (vec![line(""), Typed::Interrupts], interrupted),
    ] {
        let refused = words(make(&file, &mut Script::new(typed)))?;
        assert_eq!(refused, format!("{words_of_it} {discard}"));
        assert!(!file.exists());
    }
    // The terminal goes at once, and after the first wrong key.
    let gone = format!("The terminal can't be used (gone). Run the command again. {discard}");
    let mut broken = Script::new([]);
    broken.broken = true;
    assert_eq!(words(make(&file, &mut broken))?, gone);
    let mut breaks = Script::new([line(""), line("nonsense")]);
    breaks.shows = 5;
    assert_eq!(words(make(&file, &mut breaks))?, gone);
    assert!(!file.exists());
    Ok(())
}

/// A bad path is refused before a key is made or shown.
#[test]
fn the_public_key_file_has_to_be_new() -> TestResult {
    let directory = private_directory()?;
    let there = directory.path().join("there");
    fs::write(&there, "kept")?;
    let nowhere = directory.path().join("absent").join("key");
    for file in [there.as_path(), nowhere.as_path()] {
        let mut terminal = Script::new([]);
        assert_eq!(
            words(make(file, &mut terminal))?,
            "The public key file can't be written. Name a new file in a directory you can write to."
        );
        assert!(terminal.shown.is_empty());
    }
    assert_eq!(fs::read_to_string(&there)?, "kept");
    Ok(())
}

/// The whole proof of a backup: the copy that the key file makes is opened
/// with the recovery key, and its check code is entered on the host.
#[test]
fn a_copy_shows_its_check_code_and_no_key() -> TestResult {
    let place = place()?;
    let (fixture, pair) = Fixture::backed_up(&place)?;
    let copy = fixture.other.path().join("resident-keys.v1.copy");
    fs::write(&copy, seal_resident_copy_v1(&fixture.file()?)?)?;
    let command =
        ResidentKeyCommandV1::parse(&["open-copy".to_owned(), text(&copy)?, fixture.signer()?])?;
    let ResidentKeyCommandV1::Offline(command) = command else {
        return Err("a command of a host".into());
    };
    let spaced = format!(" {} ", pair.private_text.replacen('1', "1 ", 1));
    let mut terminal = Script::new([line("nonsense"), line(&spaced)]);
    let outcome = command.execute(Some(&mut terminal))?;
    let code = fixture.check_code()?;
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        outcome.report,
        format!(
            "Check code of this copy: {code}\nEnter it on the host with enter-check-code. Only the newest copy holds the present code. No key was shown."
        )
    );
    assert_eq!(
        terminal.shown,
        [TYPE_IT, "That isn't it. Try again.", TYPE_IT]
    );
    fixture.done(&["enter-check-code", &fixture.database()?, &code])?;

    let other = ResidentRecoveryPairV1::generate()?;
    let mut terminal = Script::new([
        line(&other.private_text),
        line(&other.private_text),
        line(&other.private_text),
    ]);
    assert_eq!(
        words(command.execute(Some(&mut terminal)))?,
        "That isn't the recovery key of this copy. Nothing was shown. Find the right key and run the command again."
    );
    assert_eq!(
        words(command.execute(Some(&mut Script::new([Typed::Ends]))))?,
        "The input ended (Ctrl-D). Run the command again."
    );
    let mut breaks = Script::new([line("nonsense")]);
    breaks.shows = 1;
    assert_eq!(
        words(command.execute(Some(&mut breaks)))?,
        "The terminal can't be used (gone). Run the command again."
    );
    Ok(())
}

/// The inference service's copy is opened with the same command, and says
/// where its code goes.
#[test]
fn a_copy_of_the_inference_service_names_it() -> TestResult {
    let place = place()?;
    let (fixture, pair) = Fixture::backed_up(&place)?;
    let mut file = fixture.file()?;
    file.shared.holder = ResidentHolderV1::Inference;
    let backup = file.host.backup.clone().ok_or("no backup")?;
    let code = file.shared.check_code.ok_or("no check code")?;
    let copy = fixture.other.path().join("provenance-keys.v1.copy");
    fs::write(&copy, seal_resident_copy_v1(&file)?)?;
    let command = ResidentOfflineCommandV1::OpenCopy {
        copy: copy.clone(),
        signer: ResidentSignerTextV1 {
            holder: ResidentHolderV1::Inference,
            checking_key: backup.signing_seed.checking_key(),
        },
    };
    let outcome = command.execute(Some(&mut Script::new([line(&pair.private_text)])))?;
    let code = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Inference,
        check_code: code,
    }
    .to_text();
    assert_eq!(
        outcome.report,
        format!(
            "Check code of this copy: {code}\nEnter it on the host with the inference service's command. Only the newest copy holds the present code. No key was shown."
        )
    );
    fs::remove_file(&copy)?;
    assert_eq!(
        words(command.execute(Some(&mut Script::new([]))))?,
        "The copy file can't be read. Give the path of the copy at the second place, provenance-keys.v1.copy."
    );
    Ok(())
}

/// The private key isn't asked for until the copy has passed its checks.
#[test]
fn another_file_is_not_opened() -> TestResult {
    let place = place()?;
    let (fixture, _) = Fixture::backed_up(&place)?;
    let copy = fixture.other.path().join("resident-keys.v1.copy");
    fs::write(&copy, seal_resident_copy_v1(&fixture.file()?)?)?;
    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key: ResidentSigningSeedV1::from_bytes([3; 32]).checking_key(),
    };
    let open = |copy: &Path, terminal: &mut Script| {
        ResidentOfflineCommandV1::OpenCopy {
            copy: copy.to_path_buf(),
            signer,
        }
        .execute(Some(terminal))
    };
    let mut terminal = Script::new([]);
    assert_eq!(
        words(open(&copy, &mut terminal))?,
        "That file isn't a copy signed with that checking key. Give the copy at the second place and the checking key that was shown for it."
    );
    let unreadable = "The copy file can't be read. Give the path of the copy at the second place, resident-keys.v1.copy.";
    assert_eq!(
        words(open(&fixture.other.path().join("absent"), &mut terminal))?,
        unreadable
    );
    assert_eq!(
        words(open(fixture.other.path(), &mut terminal))?,
        unreadable
    );
    assert!(terminal.shown.is_empty());
    Ok(())
}

fn parse(arguments: &[&str]) -> Result<ResidentKeyCommandV1, ResidentCommandErrorV1> {
    ResidentKeyCommandV1::parse(
        &arguments
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    )
}

#[test]
fn offline_arguments_are_checked_before_anything_is_touched() -> TestResult {
    let usage = ResidentCommandErrorV1::Usage.to_string();
    assert!(usage.ends_with("open-copy <copy-file> <checking-key>  (on an offline machine)"));
    for arguments in [
        &["make-recovery-key"][..],
        &["make-recovery-key", "relative"],
        &["open-copy", "/copy"],
        &["open-copy", "relative", "key"],
    ] {
        assert_eq!(words(parse(arguments))?, usage, "{arguments:?}");
    }
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    assert_eq!(
        words(parse(&["open-copy", "/copy", &public_key]))?,
        "That isn't a checking key. Give the pgsigner1 text that was shown when the backup was set up."
    );
    assert_eq!(
        parse(&["status"])?,
        ResidentKeyCommandV1::Host(ResidentHostCommandV1::Stopped(
            ResidentStoppedCommandV1::Status
        ))
    );
    Ok(())
}

#[test]
fn an_offline_command_needs_a_terminal() -> TestResult {
    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key: ResidentSigningSeedV1::from_bytes([3; 32]).checking_key(),
    };
    for command in [
        ResidentOfflineCommandV1::MakeRecoveryKey {
            public_key_file: "/nowhere/key".into(),
        },
        ResidentOfflineCommandV1::OpenCopy {
            copy: "/nowhere/copy".into(),
            signer,
        },
    ] {
        let refused = command
            .execute(None::<&mut Script>)
            .err()
            .ok_or("ran without a terminal")?;
        assert_eq!(
            refused.to_string(),
            "This command needs a terminal for its input and output. Run it at a terminal."
        );
        assert_eq!(refused.exit_code(), 1);
    }
    Ok(())
}
