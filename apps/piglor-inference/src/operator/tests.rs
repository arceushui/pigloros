//! The commands, over real key files and a second place on another file
//! system.

mod backup;
mod recovery;
mod words;

use std::error::Error;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use pos_core::{EntityId, ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1};
use pos_crypto::resident::channel::{ResidentInferenceFactsV1, ResidentSwitchOnFactsV1};
use pos_crypto::resident::key_file::ResidentKeyFileV1;
use pos_crypto::resident::keys::{ResidentRecoveryPairV1, ResidentSigningSeedV1};
use pos_crypto::resident::text::{ResidentNotedTextV1, ResidentNotedV1, ResidentSignerTextV1};
use tempfile::TempDir;
use ulid::Ulid;
use zeroize::Zeroizing;

use super::*;

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

const KEY: [u8; 32] = [0x9a; 32];
/// The new file key of a command that writes the key file under it.
const NEW: [u8; 32] = [0x5b; 32];
/// A file key that the host doesn't have.
const OTHER: [u8; 32] = [0x77; 32];
const CREDENTIAL: &str = "pigloros.provenance-keys";
const OLD_CREDENTIAL: &str = "pigloros.provenance-keys.old";
/// 2027-01-15 08:00:00 UTC.
const NOW: WallTime = WallTime::from_micros(1_800_000_000_000_000);
const TYPE_IT: &str = "Type the private recovery key (spaces don't matter): ";
const IN_PLACE: &str =
    "The new credential has to be put in place before the service starts; the script does that.";
const NO_PROVEN: &str = "No proven backup of the provenance key file. If the key file is lost, the records of rooms with model residents can't be checked any more.";

/// A terminal that keeps what it shows and types the given lines.
struct Script {
    shown: Vec<String>,
    typed: Vec<String>,
}

impl ResidentTerminalV1 for Script {
    fn show(&mut self, text: &str) -> io::Result<()> {
        self.shown.push(text.to_owned());
        Ok(())
    }

    fn read_hidden(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.shown.push(prompt.to_owned());
        let line = self.typed.pop().ok_or_else(|| io::Error::other("gone"))?;
        Ok(Zeroizing::new(line))
    }
}

fn directory_in(parent: &Path) -> io::Result<TempDir> {
    let directory = tempfile::tempdir_in(parent)?;
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    Ok(directory)
}

fn put(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    fs::remove_file(path).ok();
    fs::write(path, bytes)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

fn text(path: &Path) -> TestResult<String> {
    Ok(path.to_str().ok_or("a path that isn't UTF-8")?.to_owned())
}

/// The source and the mount point of `/dev/shm`, where the second place is.
fn shared_memory() -> TestResult<[String; 2]> {
    let table = fs::read_to_string("/proc/self/mountinfo")?;
    let source = table
        .lines()
        .rev()
        .filter_map(|line| line.split_once(" - "))
        .find(|(before, _)| before.split(' ').nth(4) == Some("/dev/shm"))
        .and_then(|(_, after)| after.split(' ').nth(1))
        .ok_or("no /dev/shm mount")?;
    Ok([source.to_owned(), "/dev/shm".to_owned()])
}

/// An active row of a provenance key.
const fn row(key_id: u8) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: [key_id; 16],
        assignment: ResidentKeyAssignmentV1::Provenance {
            room: EntityId::from_ulid(Ulid::from_bytes([key_id; 16])),
        },
        kept_out_of_copy: false,
        state: ResidentKeyStateV1::Active,
        lost: false,
        reason: None,
        highest_time_read: WallTime::from_micros(0),
    }
}

/// The directories and files of one host.
struct Fixture {
    state: TempDir,
    credentials: TempDir,
    gateway: TempDir,
    handed: TempDir,
    place: TempDir,
}

impl Fixture {
    /// A host with its credential and no key file.
    fn new() -> TestResult<Self> {
        let temporary = std::env::temp_dir();
        let fixture = Self {
            state: directory_in(&temporary)?,
            credentials: directory_in(&temporary)?,
            gateway: directory_in(&temporary)?,
            handed: directory_in(&temporary)?,
            place: directory_in(Path::new("/dev/shm"))?,
        };
        fixture.credential(CREDENTIAL, &KEY)?;
        Ok(fixture)
    }

    fn switched_on() -> TestResult<Self> {
        let fixture = Self::new()?;
        fixture.switch_on()?;
        Ok(fixture)
    }

    /// A host with a backup whose copy is at its second place.
    fn copied() -> TestResult<(Self, ResidentRecoveryPairV1)> {
        let fixture = Self::switched_on()?;
        let pair = ResidentRecoveryPairV1::generate()?;
        fixture.set_up_backup(&pair.public_key.to_text())?;
        fixture.put_copy(&fixture.file(&KEY)?)?;
        Ok((fixture, pair))
    }

    fn host(&self) -> InferenceHostV1 {
        InferenceHostV1 {
            credential_directory: Some(self.credentials.path().to_path_buf()),
            state_directory: self.state.path().to_path_buf(),
            gateway_state_directory: self.gateway.path().to_path_buf(),
            status_file: self.handed.path().join("status"),
            binding_note: self.handed.path().join("binding"),
            ..InferenceHostV1::from_environment()
        }
    }

    fn credential(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        put(&self.credentials.path().join(name), bytes, 0o400)
    }

    /// The credentials of a unit that makes a new file key.
    fn new_file_key(&self) -> io::Result<()> {
        self.credential(CREDENTIAL, &NEW)?;
        self.credential(OLD_CREDENTIAL, &KEY)
    }

    fn key_path(&self) -> PathBuf {
        self.state.path().join("provenance-keys.v1")
    }

    fn file(&self, key: &[u8; 32]) -> TestResult<ResidentKeyFileV1> {
        let bytes = fs::read(self.key_path())?;
        Ok(ResidentKeyFileV1::open(&bytes, key, INFERENCE)?)
    }

    fn write_file(&self, key: &[u8; 32], file: &ResidentKeyFileV1) -> TestResult {
        put(&self.key_path(), &file.seal(key)?, 0o600)?;
        Ok(())
    }

    fn put_copy(&self, file: &ResidentKeyFileV1) -> TestResult {
        let copy = pos_crypto::resident::copy::seal_resident_copy_v1(file)?;
        put(
            &self.place.path().join("provenance-keys.v1.copy"),
            &copy,
            0o600,
        )?;
        Ok(())
    }

    fn signer(&self, key: &[u8; 32]) -> TestResult<String> {
        let backup = self.file(key)?.host.backup.ok_or("no backup")?;
        Ok(signer_text(&backup.signing_seed))
    }

    /// The facts of a database before switching on.
    fn switch_on_facts(&self, facts: ResidentSwitchOnFactsV1) -> TestResult<String> {
        let path = self.handed.path().join("switch-on");
        fs::write(&path, facts.to_bytes())?;
        text(&path)
    }

    /// The facts of a database with these rows that notes no file.
    fn facts(&self, keys: Vec<ResidentKeyRowV1>) -> TestResult<String> {
        self.facts_of(&ResidentInferenceFactsV1 {
            keys,
            retentions: Vec::new(),
            files: Vec::new(),
            highest_time: WallTime::from_micros(0),
        })
    }

    fn facts_of(&self, facts: &ResidentInferenceFactsV1) -> TestResult<String> {
        let path = self.handed.path().join("facts");
        fs::write(&path, facts.to_bytes()?)?;
        text(&path)
    }

    fn run(&self, words: &[&str], typed: &[&str]) -> Result<OutcomeV1> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        let mut terminal = Script {
            shown: Vec::new(),
            typed: typed.iter().rev().map(ToString::to_string).collect(),
        };
        let outcome = execute(&words, &self.host(), Some(&mut terminal), NOW);
        assert_eq!(terminal.shown.is_empty(), typed.is_empty());
        outcome
    }

    /// The report of a command that succeeds with exit code 0.
    fn done(&self, words: &[&str]) -> TestResult<String> {
        let outcome = self.run(words, &[])?;
        assert_eq!(outcome.exit_code, 0);
        Ok(outcome.report)
    }

    /// The exit code and the words of a command that is refused.
    fn refused(&self, words: &[&str]) -> TestResult<(u8, String)> {
        let error = self.run(words, &[]).err().ok_or("not refused")?;
        Ok((error.exit_code(), error.to_string()))
    }

    fn switch_on(&self) -> TestResult<String> {
        let facts = self.switch_on_facts(READY)?;
        self.done(&["switch-on", &facts])
    }

    fn set_up_backup(&self, public_key: &str) -> TestResult<String> {
        let [source, mount_point] = shared_memory()?;
        let place = text(self.place.path())?;
        self.done(&[
            "set-up-backup",
            public_key,
            &place,
            &source,
            &mount_point,
            &nothing_noted()?,
        ])
    }
}

/// A database that the keys can be switched on for.
const READY: ResidentSwitchOnFactsV1 = ResidentSwitchOnFactsV1 {
    erasure_identity: true,
    file_noted: false,
    active_row: false,
};

fn signer_text(seed: &ResidentSigningSeedV1) -> String {
    ResidentSignerTextV1 {
        holder: INFERENCE,
        checking_key: seed.checking_key(),
    }
    .to_text()
}

fn noted_text(noted: ResidentNotedV1) -> TestResult<String> {
    let holder = INFERENCE;
    Ok(ResidentNotedTextV1 { holder, noted }.to_text()?)
}

fn nothing_noted() -> TestResult<String> {
    noted_text(ResidentNotedV1::Nothing)
}

fn file_id_text(file_id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(file_id))
}

#[test]
fn a_command_is_kept_out_of_crash_reports() -> TestResult {
    use rustix::process::{dumpable_behavior, DumpableBehavior};
    let fixture = Fixture::new()?;
    fixture.run(&["status"], &[])?;
    assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable));
    Ok(())
}

#[test]
fn an_outcome_goes_to_its_own_stream() {
    let told = |outcome| {
        let (mut output, mut messages) = (Vec::new(), Vec::new());
        let code = tell(outcome, &mut output, &mut messages);
        let messages = String::from_utf8_lossy(&messages).into_owned();
        (
            code,
            String::from_utf8_lossy(&output).into_owned(),
            messages,
        )
    };
    let said = |code, output: &str, messages: &str| (code, output.to_owned(), messages.to_owned());
    let report = || "report".to_owned();
    assert_eq!(
        told(Ok(OutcomeV1::with_code(report(), 81))),
        said(81, "report\n", "")
    );
    let lost = OutcomeV1 {
        lost: Some(b"list".to_vec()),
        ..OutcomeV1::done(report())
    };
    assert_eq!(told(Ok(lost)), said(0, "list", "report\n"));
    assert_eq!(
        told(Err(OperatorErrorV1::KeyFileThere)),
        said(
            80,
            "",
            "Error: Refused, nothing was changed: there is a provenance key file already, so the keys are switched on. The status shows what it holds. If it can't be read, restore it or start again.\n"
        )
    );
}

#[test]
fn a_list_that_cannot_be_handed_over_is_a_failure() {
    let lost = OutcomeV1 {
        lost: Some(b"list".to_vec()),
        ..OutcomeV1::done("report".to_owned())
    };
    let mut full: &mut [u8] = &mut [0; 2];
    let mut messages = Vec::new();
    assert_eq!(tell(Ok(lost), &mut full, &mut messages), 1);
    assert_eq!(
        String::from_utf8_lossy(&messages),
        format!("report\nError: {}\n", OperatorErrorV1::NotHandedOver)
    );
}
