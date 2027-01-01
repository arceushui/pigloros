//! The commands of a host, their arguments, and what they say.

mod offline;
mod provenance;
mod recovery;
mod status_file;

use std::fs::{self, File, Permissions};
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use pos_core::{
    EntityId, ErasureInventoryPersistencePortV1 as _, Hash, ResidentFileNoteV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyStorePortV1 as _, ResidentNotedFileV1, ResidentRoleV1,
    WallTime,
};
use pos_crypto::resident::key_file::{
    ResidentDeletionV1, ResidentKeyEntryV1, ResidentKeyFileV1, ResidentLogEntryV1,
};
use pos_crypto::resident::keys::{ResidentKeyV1, ResidentRecoveryPairV1};
use pos_crypto::resident::text::{ResidentCheckCodeTextV1, ResidentSignerTextV1};
use pos_resident_keys::{
    ResidentFinishedRestoreV1, ResidentFinishedV1, ResidentKeyConfigV1, ResidentKeyErrorV1,
    ResidentKeyHolder,
};
use pos_store::sqlite::SqliteStore;
use tempfile::TempDir;
use ulid::Ulid;
use zeroize::Zeroizing;

use super::status_file::{
    write_resident_status_file, ResidentRunningStatusV1, ResidentTpmBindingV1,
};
use super::stopped::{finished, open_database};
use super::{ResidentCommandErrorV1, ResidentHostV1, ResidentOutcomeV1, ResidentStoppedCommandV1};
use crate::mode_profile::{
    attach_offline_writer_v1, bind_test_store, GatewayModeProfileIdV1, GatewayModeStoreLockV1,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const KEY: [u8; 32] = [0x9a; 32];
const CREDENTIAL: &str = "pigloros.resident-keys";
const OLD_CREDENTIAL: &str = "pigloros.resident-keys.old";
/// 2027-01-15 08:00:00 UTC.
const NOW: u64 = 1_800_000_000_000_000;

fn private_directory() -> std::io::Result<TempDir> {
    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    Ok(directory)
}

/// A second place, on another file system than the other directories.
fn place() -> std::io::Result<TempDir> {
    let directory = tempfile::tempdir_in("/dev/shm")?;
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    Ok(directory)
}

/// The source and the mount point of `/dev/shm`, where the second places are.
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

fn put(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if path.exists() {
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
    }
    fs::write(path, bytes)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

fn text(path: &Path) -> TestResult<String> {
    Ok(path.to_str().ok_or("a path that isn't UTF-8")?.to_owned())
}

/// The directories and files of one host.
struct Fixture {
    state: TempDir,
    credentials: TempDir,
    other: TempDir,
}

impl Fixture {
    /// A host with its credential and a database that has no erasure identity.
    fn bare() -> TestResult<Self> {
        let fixture = Self {
            state: private_directory()?,
            credentials: private_directory()?,
            other: private_directory()?,
        };
        fixture.credential(CREDENTIAL, &KEY)?;
        let mut store = SqliteStore::open(&fixture.database()?)?;
        bind_test_store(&mut store, GatewayModeProfileIdV1::Local)?;
        Ok(fixture)
    }

    /// A host that Local erasure is set up on.
    fn new() -> TestResult<Self> {
        let fixture = Self::bare()?;
        fixture
            .store()?
            .init_erasure_store_identity(Hash::from_bytes([1; 32]))?;
        Ok(fixture)
    }

    /// A host whose keys are switched on.
    fn switched_on() -> TestResult<Self> {
        let fixture = Self::new()?;
        fixture.switch_on()?;
        Ok(fixture)
    }

    /// A host with a backup whose second place is set up.
    fn backed_up(place: &TempDir) -> TestResult<(Self, ResidentRecoveryPairV1)> {
        let fixture = Self::switched_on()?;
        let pair = ResidentRecoveryPairV1::generate()?;
        let public_key = pair.public_key.to_text();
        fixture.set_up_backup(&public_key, place.path())?;
        Ok((fixture, pair))
    }

    fn set_up_backup(&self, public_key: &str, place: &Path) -> TestResult<String> {
        let [source, mount_point] = shared_memory()?;
        self.done(&[
            "set-up-backup",
            &self.database()?,
            public_key,
            &text(place)?,
            &source,
            &mount_point,
        ])
    }

    /// `add-second-place` with what is mounted on `/dev/shm`.
    fn add_second_place(
        &self,
        place: &Path,
    ) -> TestResult<Result<ResidentOutcomeV1, ResidentCommandErrorV1>> {
        let [source, mount_point] = shared_memory()?;
        Ok(self.run(&[
            "add-second-place",
            &self.database()?,
            &text(place)?,
            &source,
            &mount_point,
        ]))
    }

    /// Notes in the database that it had a key file.
    fn note_a_key_file(&self) -> TestResult {
        self.store()?.note_resident_key_file(
            ResidentHolderV1::Gateway,
            &ResidentFileNoteV1 {
                file: ResidentNotedFileV1 {
                    file_id: [6; 16],
                    number: None,
                },
                logged_erasures: Vec::new(),
                logged_grants: Vec::new(),
            },
        )?;
        Ok(())
    }

    /// Stores a note of the Gateway's key files that can't be read.
    fn damage_the_noted_files(&self) -> TestResult {
        let database = rusqlite::Connection::open(self.database()?)?;
        database.execute(
            "INSERT INTO resident_records (kind, record_key, record) VALUES (1, x'00', x'ff')",
            [],
        )?;
        Ok(())
    }

    fn database(&self) -> TestResult<String> {
        text(&self.other.path().join("gateway.db"))
    }

    fn store(&self) -> TestResult<SqliteStore> {
        let mut store = SqliteStore::open(&self.database()?)?;
        attach_offline_writer_v1(&mut store)?;
        Ok(store)
    }

    fn credential(&self, name: &str, bytes: &[u8]) -> std::io::Result<()> {
        put(&self.credentials.path().join(name), bytes, 0o400)
    }

    fn key_path(&self) -> PathBuf {
        self.state.path().join("resident-keys.v1")
    }

    fn status_path(&self) -> PathBuf {
        self.other.path().join("resident-keys.status.v1")
    }

    fn note_path(&self) -> PathBuf {
        self.other.path().join("resident-keys.credential")
    }

    fn run(&self, arguments: &[&str]) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
        let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
        ResidentStoppedCommandV1::parse(&arguments)?.execute(
            &ResidentHostV1 {
                credential_directory: self.credentials.path(),
                state_directory: self.state.path(),
                status_file: &self.status_path(),
                binding_note: &self.note_path(),
            },
            WallTime::from_micros(NOW),
        )
    }

    /// The report of a command that succeeds with exit code 0.
    fn done(&self, arguments: &[&str]) -> TestResult<String> {
        let outcome = self.run(arguments)?;
        assert_eq!(outcome.exit_code, 0);
        Ok(outcome.report)
    }

    /// The exit code and the words of a command that is refused.
    fn refused(&self, arguments: &[&str]) -> TestResult<(u8, String)> {
        let error = self
            .run(arguments)
            .err()
            .ok_or("the command was not refused")?;
        Ok((error.exit_code(), error.to_string()))
    }

    fn switch_on(&self) -> TestResult<String> {
        self.done(&["switch-on", &self.database()?])
    }

    fn file(&self) -> TestResult<ResidentKeyFileV1> {
        Ok(ResidentKeyFileV1::open(
            &fs::read(self.key_path())?,
            &KEY,
            ResidentHolderV1::Gateway,
        )?)
    }

    fn write_file(&self, file: &ResidentKeyFileV1) -> TestResult {
        put(&self.key_path(), &file.seal(&KEY)?, 0o600)?;
        Ok(())
    }

    fn file_id(&self) -> TestResult<String> {
        Ok(format!(
            "{:032x}",
            u128::from_be_bytes(self.file()?.shared.file_id)
        ))
    }

    fn signer(&self) -> TestResult<String> {
        let backup = self.file()?.host.backup.ok_or("no backup")?;
        Ok(ResidentSignerTextV1 {
            holder: ResidentHolderV1::Gateway,
            checking_key: backup.signing_seed.checking_key(),
        }
        .to_text())
    }

    fn check_code(&self) -> TestResult<String> {
        let check_code = self.file()?.shared.check_code.ok_or("no check code")?;
        Ok(ResidentCheckCodeTextV1 {
            holder: ResidentHolderV1::Gateway,
            check_code,
        }
        .to_text())
    }

    /// Holds the key file's lock, as a running Gateway does.
    fn hold(&self) -> TestResult<ResidentKeyHolder> {
        let config = ResidentKeyConfigV1 {
            holder: ResidentHolderV1::Gateway,
            state_directory: self.state.path().to_path_buf(),
            roles: vec![ResidentRoleV1::Memory],
            second_place: None,
            other_directories: Vec::new(),
        };
        Ok(ResidentKeyHolder::open(config, Zeroizing::new(KEY))?)
    }
}

const SWITCHED_ON_TAIL: &str =
    "The new credential has to be put in place before the Gateway starts; the script does that.";

const NO_BACKUP_WARNING: &str = "No proven backup of the key file. If the key file is lost, everything people did on this host becomes unreadable for good.";

#[test]
fn switching_on_writes_the_first_key_file() -> TestResult {
    let fixture = Fixture::new()?;
    let report = fixture.switch_on()?;
    assert_eq!(
        report,
        format!(
            "Resident keys are switched on: the key file is written under the new file key.\nKey file: id {}, number 1.\n{SWITCHED_ON_TAIL}\n{NO_BACKUP_WARNING}",
            fixture.file_id()?
        )
    );
    // The file key, as hexadecimal digits.
    assert!(!report.contains(&"9a".repeat(8)));
    let file = fixture.file()?;
    assert!(file.shared.keys.is_empty());
    assert!(file.host.backup.is_none());
    assert_eq!(
        fs::metadata(fixture.key_path())?.permissions().mode() & 0o7777,
        0o600
    );
    Ok(())
}

/// The script was stopped before it put the credential in place, so it runs
/// the same step again with both credentials.
#[test]
fn a_second_run_finishes_the_first() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.credential(OLD_CREDENTIAL, &[1; 32])?;
    File::options()
        .write(true)
        .open(fixture.key_path())?
        .set_modified(UNIX_EPOCH + Duration::from_micros(NOW))?;
    let id = fixture.file_id()?;
    assert_eq!(
        fixture.switch_on()?,
        format!(
            "An earlier run had written the key file under the new file key. It is on disk now.\nKey file: id {id}, number 1, written 2027-01-15 08:00:00 UTC.\n{SWITCHED_ON_TAIL}\n{NO_BACKUP_WARNING}"
        )
    );
    Ok(())
}

/// A starting again can leave a file like a new one. The database still
/// assigns the keys that it lost.
#[test]
fn a_new_looking_file_of_a_database_that_assigns_keys_is_of_a_starting_again() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.store()?.assign_resident_key(
        [3; 16],
        ResidentKeyAssignmentV1::RoomSpeech {
            room: EntityId::from_ulid(Ulid::from_bytes([5; 16])),
        },
        false,
        WallTime::from_micros(0),
    )?;
    let outcome = fixture.run(&["switch-on", &fixture.database()?])?;
    assert_eq!(outcome.exit_code, 81);
    assert!(outcome
        .report
        .starts_with("An earlier starting again had written the key file"));
    Ok(())
}

/// What is said of a finished run comes from what the file says, whatever was
/// seen of it before.
#[test]
fn a_finished_restore_is_never_reported_as_switching_on() {
    let run = ResidentFinishedV1 {
        file_id: [0x11; 16],
        number: 4,
        time: None,
        checking_key: None,
        restore: Some(ResidentFinishedRestoreV1 {
            named_copy: None,
            place_marked: false,
        }),
    };
    let outcome = finished(&run, true);
    assert_eq!(outcome.exit_code, 81);
    assert_eq!(
        outcome.report,
        format!(
            "An earlier restore had written the key file under the new file key. It is on disk now.\nKey file: id {}, number 4, written at an unknown time.\n{SWITCHED_ON_TAIL}",
            "11".repeat(16)
        )
    );
}

/// An unmounted state directory has no key file. Writing a new one would
/// make the script replace the only credential.
#[test]
fn a_database_that_had_a_key_file_refuses_switching_on() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.note_a_key_file()?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            80,
            "Refused, nothing was changed: this database had a key file, so keys were switched on before. Restore that key file or start again. If the state directory is on a disk of its own, check that it is mounted.".to_owned()
        )
    );
    assert!(!fixture.key_path().exists());
    Ok(())
}

const UNUSABLE: &str = "The database can't be used. Check that it is the Gateway's database, that it isn't damaged and that the Gateway is stopped, then run this again.";

#[test]
fn a_damaged_database_is_refused() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.damage_the_noted_files()?;
    let database = fixture.database()?;
    let code = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Gateway,
        check_code: [1; 5],
    }
    .to_text();
    for arguments in [
        &["switch-on", &database][..],
        &["enter-check-code", &database, &code],
    ] {
        assert_eq!(fixture.refused(arguments)?, (1, UNUSABLE.to_owned()));
    }
    Ok(())
}

/// A file that an earlier starting again wrote isn't what was asked.
#[test]
fn a_file_of_an_earlier_starting_again_is_finished_with_exit_code_81() -> TestResult {
    let place = place()?;
    let (fixture, _) = Fixture::backed_up(&place)?;
    File::options()
        .write(true)
        .open(fixture.key_path())?
        .set_modified(UNIX_EPOCH + Duration::from_micros(NOW))?;
    let number = fixture.file()?.shared.number;
    let outcome = fixture.run(&["switch-on", &fixture.database()?])?;
    assert_eq!(outcome.exit_code, 81);
    assert_eq!(
        outcome.report,
        format!(
            "An earlier starting again had written the key file under the new file key. It is on disk now.\nKey file: id {}, number {number}, written 2027-01-15 08:00:00 UTC.\nChecking key: {}\nIf the next start is refused for lost keys, start again once more, which records them.\n{SWITCHED_ON_TAIL}",
            fixture.file_id()?,
            fixture.signer()?
        )
    );
    Ok(())
}

/// Only a file as switching on writes it counts as that run's own.
#[test]
fn a_file_with_anything_more_is_of_an_earlier_starting_again() -> TestResult {
    let place = place()?;
    let (backed_up, _) = Fixture::backed_up(&place)?;
    let backed_up = backed_up.file()?;
    let key = ResidentKeyEntryV1 {
        role: ResidentRoleV1::Memory,
        key: ResidentKeyV1::new([7; 16], [8; 32])?,
    };
    let entry = ResidentLogEntryV1 {
        number: 1,
        time: WallTime::from_micros(NOW),
        deletion: ResidentDeletionV1::RetentionEnded {
            room: EntityId::from_ulid(Ulid::from_bytes([5; 16])),
            key_ids: vec![[7; 16]],
        },
    };
    let changes: [&dyn Fn(&mut ResidentKeyFileV1); 4] = [
        &|file| file.shared.number = 2,
        &|file| file.shared.keys.push(key.clone()),
        &|file| file.shared.log.push(entry.clone()),
        &|file| {
            file.shared.check_code = backed_up.shared.check_code;
            file.host.backup.clone_from(&backed_up.host.backup);
        },
    ];
    for change in changes {
        let fixture = Fixture::switched_on()?;
        let mut file = fixture.file()?;
        change(&mut file);
        fixture.write_file(&file)?;
        let outcome = fixture.run(&["switch-on", &fixture.database()?])?;
        assert_eq!(outcome.exit_code, 81);
    }
    Ok(())
}

#[test]
fn a_restore_that_is_not_finished_refuses_switching_on() -> TestResult {
    let place = place()?;
    let (fixture, _) = Fixture::backed_up(&place)?;
    let mut file = fixture.file()?;
    file.host.just_restored = true;
    fixture.write_file(&file)?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            1,
            "Refused, nothing was changed: the key file was just restored and that restore isn't finished. Run the restore again.".to_owned()
        )
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

#[test]
fn switching_on_needs_an_erasure_identity() -> TestResult {
    let fixture = Fixture::bare()?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            80,
            "Refused, nothing was changed: the database has no erasure identity. Set up Local erasure first: run provision-local-erasure and have its bundle signed and installed. Then switch keys on.".to_owned()
        )
    );
    assert!(!fixture.key_path().exists());
    Ok(())
}

/// A healthy host's file is noted too. It is there, so it isn't called lost.
#[test]
fn a_noted_key_file_that_is_there_is_not_called_lost() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.note_a_key_file()?;
    let before = fs::read(fixture.key_path())?;
    fixture.credential(CREDENTIAL, &[2; 32])?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            80,
            "Refused, nothing was changed: there is a key file already, so keys are switched on. `resident-keys status` shows what it holds. If it can't be read, restore it or start again.".to_owned()
        )
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

#[test]
fn a_key_file_under_another_key_refuses_switching_on() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let before = fs::read(fixture.key_path())?;
    fixture.credential(CREDENTIAL, &[2; 32])?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            80,
            "Refused, nothing was changed: there is a key file already, so keys are switched on. `resident-keys status` shows what it holds. If it can't be read, restore it or start again.".to_owned()
        )
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

/// What the key file's state can't tell apart is left to the script, which
/// keeps both credentials.
#[test]
fn other_failures_of_switching_on_have_exit_code_1() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let holder = fixture.hold()?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            1,
            "The key file is in use. Stop the Gateway and any other key command, then run this again.".to_owned()
        )
    );
    drop(holder);
    fs::set_permissions(fixture.key_path(), Permissions::from_mode(0o644))?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            1,
            "The key file that is there isn't a private file with mode 0600 and one link. Nothing was changed. Put it right, then run this again.".to_owned()
        )
    );

    let fixture = Fixture::new()?;
    let absent = text(&fixture.other.path().join("absent.db"))?;
    assert_eq!(
        fixture.refused(&["switch-on", &absent])?,
        (
            1,
            "There is no database at that path. Give the path of the Gateway's database."
                .to_owned()
        )
    );
    assert!(!Path::new(&absent).exists());
    let unbound = text(&fixture.other.path().join("unbound.db"))?;
    drop(SqliteStore::open(&unbound)?);
    assert_eq!(
        fixture.refused(&["switch-on", &unbound])?,
        (1, UNUSABLE.to_owned())
    );
    assert!(!fixture.key_path().exists());
    // The key file can't be written.
    fs::create_dir(fixture.state.path().join("resident-keys.v1.new"))?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            1,
            "The key file wasn't changed. Check the disk and its free space, then run this again."
                .to_owned()
        )
    );
    Ok(())
}

#[test]
fn a_command_takes_only_the_credential_of_its_unit() -> TestResult {
    let refused = "The resident key credential is refused. It has to be the private 32-byte credential of this command's unit. Run the command through its script.";
    let fixture = Fixture::switched_on()?;
    fixture.credential(OLD_CREDENTIAL, &[1; 32])?;
    assert_eq!(fixture.refused(&["status"])?, (1, refused.to_owned()));
    fixture.credential("pigloros.other", &[1; 32])?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (1, refused.to_owned())
    );

    // Beside a new file key the old one is read too.
    let fixture = Fixture::new()?;
    fixture.credential(OLD_CREDENTIAL, &[1; 31])?;
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (1, refused.to_owned())
    );

    for wrong in [&KEY[..31], &[7; 33][..]] {
        let fixture = Fixture::new()?;
        fixture.credential(CREDENTIAL, wrong)?;
        assert_eq!(fixture.refused(&["status"])?, (1, refused.to_owned()));
    }
    let fixture = Fixture::new()?;
    fs::set_permissions(
        fixture.credentials.path().join(CREDENTIAL),
        Permissions::from_mode(0o444),
    )?;
    assert_eq!(fixture.refused(&["status"])?, (1, refused.to_owned()));
    Ok(())
}

#[test]
fn a_command_without_a_credential_says_so() -> TestResult {
    let missing = "There is no resident key credential, so the key file can't be opened. If keys were never switched on, switch them on first. If the credential is lost, restore the key file or start again.";
    let fixture = Fixture::new()?;
    fs::remove_file(fixture.credentials.path().join(CREDENTIAL))?;
    assert_eq!(fixture.refused(&["status"])?, (1, missing.to_owned()));
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    assert_eq!(
        fixture.refused(&["change-recovery-key", &fixture.database()?, &public_key])?,
        (1, missing.to_owned())
    );
    assert_eq!(
        fixture.refused(&["switch-on", &fixture.database()?])?,
        (
            1,
            "The unit has no new resident key credential. Run the command through its script, which makes one.".to_owned()
        )
    );
    fs::remove_dir(fixture.credentials.path())?;
    assert_eq!(fixture.refused(&["status"])?, (1, missing.to_owned()));
    Ok(())
}

const NEXT_DROP_IN: &str = "Next: name this directory to the Gateway in a drop-in of piglor-gateway.service, with its serve option and in ReadWritePaths.";

#[test]
fn setting_up_a_backup_gives_the_checking_key_and_sets_up_the_place() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let place = place()?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let report = fixture.set_up_backup(&public_key, place.path())?;
    assert_eq!(
        report,
        format!(
            "The backup is set up and the second place is ready.\nChecking key: {}\nKeep the checking key with the recovery key, away from the database backup.\n{NEXT_DROP_IN} Then start the Gateway, which writes the copy there. Then stop it, open the copy on the offline machine with open-copy, and enter its check code with enter-check-code.\n{NO_BACKUP_WARNING}",
            fixture.signer()?
        )
    );
    assert!(!report.contains(&fixture.check_code()?));
    assert!(place.path().join("resident-keys.v1.place").is_file());
    let [source, mount_point] = shared_memory()?;
    assert_eq!(
        fixture.refused(&[
            "set-up-backup",
            &fixture.database()?,
            &public_key,
            &text(place.path())?,
            &source,
            &mount_point,
        ])?,
        (
            1,
            "There is a backup already. Use add-second-place for another directory, or change-recovery-key.".to_owned()
        )
    );
    Ok(())
}

const REFUSED_PLACE: &str = "The second place is refused. It has to be a directory of the service user with mode 0700, on another file system than the root, the key file and the database, and what it holds under the names of the copy and the mark has to be private files.";

#[test]
fn what_is_mounted_at_a_second_place_is_shown_without_writing() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let place = place()?;
    let second = text(place.path())?;
    let before = fs::read(fixture.key_path())?;
    let [source, mount_point] = shared_memory()?;
    assert_eq!(
        fixture.done(&["show-second-place", &fixture.database()?, &second])?,
        format!(
            "The second place passes the checks that write nothing.\nSource: {source}\nMounted at: {mount_point}\nIf that is the disk you mean, give set-up-backup or add-second-place this source and this mount point after the directory."
        )
    );
    assert_eq!(fs::read_dir(place.path())?.count(), 0);
    assert_eq!(fs::read(fixture.key_path())?, before);
    let absent = text(&fixture.other.path().join("absent.db"))?;
    assert_eq!(
        fixture.refused(&["show-second-place", &absent, &second])?.0,
        1
    );
    Ok(())
}

/// The database's file system alone refuses the place, also when the given
/// path is a link from another one.
#[test]
fn a_second_place_beside_the_linked_database_is_refused() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let disk = place()?;
    let second = disk.path().join("second");
    fs::create_dir(&second)?;
    fs::set_permissions(&second, Permissions::from_mode(0o700))?;
    let second = text(&second)?;
    fixture.done(&["show-second-place", &fixture.database()?, &second])?;
    let real = disk.path().join("gateway.db");
    fs::copy(fixture.database()?, &real)?;
    let link = fixture.other.path().join("linked.db");
    std::os::unix::fs::symlink(&real, &link)?;
    assert_eq!(
        fixture.refused(&["show-second-place", &text(&link)?, &second])?,
        (1, REFUSED_PLACE.to_owned())
    );
    Ok(())
}

#[test]
fn a_refused_second_place_is_refused_before_anything_is_written() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let same_disk = private_directory()?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let database = fixture.database()?;
    let before = fs::read(fixture.key_path())?;
    let [source, mount_point] = shared_memory()?;
    let set_up = |place: &str, source: &str, mount_point: &str| {
        fixture.refused(&[
            "set-up-backup",
            &database,
            &public_key,
            place,
            source,
            mount_point,
        ])
    };
    assert_eq!(
        set_up(&text(same_disk.path())?, &source, &mount_point)?,
        (1, REFUSED_PLACE.to_owned())
    );
    let place = place()?;
    let second = text(place.path())?;
    let differs = format!(
        "Refused, nothing was changed: the second place is {source}, mounted at {mount_point}, which isn't what you gave. Check that the right disk is mounted, then run this again with what show-second-place prints."
    );
    for (given_source, given_mount_point) in [("other", "/dev/shm"), (source.as_str(), "/mnt")] {
        assert_eq!(
            set_up(&second, given_source, given_mount_point)?,
            (1, differs.clone())
        );
    }
    assert_eq!(fs::read(fixture.key_path())?, before);
    assert_eq!(fs::read_dir(place.path())?.count(), 0);
    Ok(())
}

#[test]
fn another_disk_than_the_confirmed_one_is_not_added() -> TestResult {
    let first = place()?;
    let (fixture, _) = Fixture::backed_up(&first)?;
    let second = place()?;
    let before = fs::read(fixture.key_path())?;
    let [source, mount_point] = shared_memory()?;
    assert_eq!(
        fixture.refused(&[
            "add-second-place",
            &fixture.database()?,
            &text(second.path())?,
            "other",
            &mount_point,
        ])?,
        (
            1,
            format!(
                "Refused, nothing was changed: the second place is {source}, mounted at {mount_point}, which isn't what you gave. Check that the right disk is mounted, then run this again with what show-second-place prints."
            )
        )
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    assert_eq!(fs::read_dir(second.path())?.count(), 0);
    Ok(())
}

#[test]
fn a_mark_that_cannot_be_written_leaves_the_backup_set_up() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let place = place()?;
    let second = text(place.path())?;
    let unfinished = place.path().join("resident-keys.v1.place.new");
    fs::create_dir(&unfinished)?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let [source, mount_point] = shared_memory()?;
    let (code, words) = fixture.refused(&[
        "set-up-backup",
        &fixture.database()?,
        &public_key,
        &second,
        &source,
        &mount_point,
    ])?;
    assert_eq!(code, 1);
    assert_eq!(
        words,
        format!(
            "The backup is set up, but the second place isn't. {REFUSED_PLACE}\nChecking key: {}\nPut that right, then run show-second-place and add-second-place.",
            fixture.signer()?
        )
    );
    let refused = fixture
        .add_second_place(place.path())?
        .err()
        .ok_or("set up over a directory")?;
    assert_eq!(refused.to_string(), REFUSED_PLACE);
    fs::remove_dir(&unfinished)?;
    let code_before = fixture.check_code()?;
    assert_eq!(
        fixture.add_second_place(place.path())??.report,
        format!(
            "The second place is ready. Copies hold a new check code, which isn't entered yet.\n{NEXT_DROP_IN} Then start the Gateway, which writes a copy there. Then stop it, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code.\n{NO_BACKUP_WARNING}"
        )
    );
    // Compared apart, so that a failure shows no code.
    let changed = fixture.check_code()? != code_before;
    assert!(changed);
    Ok(())
}

#[test]
fn the_check_code_of_the_key_file_is_entered() -> TestResult {
    let place = place()?;
    let (fixture, _) = Fixture::backed_up(&place)?;
    let right = fixture.check_code()?;
    let mut code = fixture.file()?.shared.check_code.ok_or("no check code")?;
    code[0] ^= 1;
    let wrong = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Gateway,
        check_code: code,
    }
    .to_text();
    assert_eq!(
        fixture.refused(&["enter-check-code", &fixture.database()?, &wrong])?,
        (
            1,
            "That isn't the check code of this key file. Nothing was changed. Open the newest copy on the offline machine and enter the code it shows.".to_owned()
        )
    );
    assert!(!fixture.file()?.host.check_code_entered);
    assert_eq!(
        fixture.done(&["enter-check-code", &fixture.database()?, &right])?,
        "The check code is entered: the copy with this recovery key and second place is proven."
    );
    assert!(fixture.file()?.host.check_code_entered);
    Ok(())
}

#[test]
fn a_key_file_older_than_the_database_says_is_not_changed() -> TestResult {
    let place = place()?;
    let (fixture, _) = Fixture::backed_up(&place)?;
    let file = fixture.file()?;
    fixture.store()?.note_resident_key_file(
        ResidentHolderV1::Gateway,
        &ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id: file.shared.file_id,
                number: NonZeroU64::new(file.shared.number + 1),
            },
            logged_erasures: Vec::new(),
            logged_grants: Vec::new(),
        },
    )?;
    let before = fs::read(fixture.key_path())?;
    let code = fixture.check_code()?;
    let database = fixture.database()?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let old = "The database notes a later number for this key file than the file has, so the key file is old. Nothing was changed. Restore the key file, or start again.";
    for arguments in [
        &["enter-check-code", &database, &code][..],
        &["change-recovery-key", &database, &public_key],
    ] {
        assert_eq!(fixture.refused(arguments)?, (1, old.to_owned()));
    }
    let refused = fixture
        .add_second_place(place.path())?
        .err()
        .ok_or("an old file was changed")?;
    assert_eq!(refused.to_string(), old);
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

#[test]
fn the_recovery_key_is_changed() -> TestResult {
    let place = place()?;
    let (fixture, pair) = Fixture::backed_up(&place)?;
    let database = fixture.database()?;
    assert_eq!(
        fixture.done(&["change-recovery-key", &database, &pair.public_key.to_text()])?,
        "That is the present recovery key. Nothing was changed."
    );
    let new = ResidentRecoveryPairV1::generate()?.public_key;
    assert_eq!(
        fixture.done(&["change-recovery-key", &database, &new.to_text()])?,
        format!("The recovery key is changed. Copies from now on are sealed to it and hold a new check code, which isn't entered yet.\nKeep the old private key until a new copy is proven, then destroy it.\nNext: start the Gateway, which writes a new copy. Then stop it, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code.\n{NO_BACKUP_WARNING}")
    );
    let backup = fixture.file()?.host.backup.ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, new);
    Ok(())
}

#[test]
fn backup_commands_need_a_backup_and_a_key_file() -> TestResult {
    let no_backup = "There is no backup. Set one up first with set-up-backup.";
    let no_file = "There is no key file. If keys were never switched on, switch them on first. If the key file is lost, restore it or start again.";
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let place = place()?;
    let second = text(place.path())?;
    let code = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Gateway,
        check_code: [1; 5],
    }
    .to_text();
    for arguments in [
        &["enter-check-code", &database, &code][..],
        &["change-recovery-key", &database, &public_key],
    ] {
        assert_eq!(fixture.refused(arguments)?, (1, no_backup.to_owned()));
    }
    let refused = fixture
        .add_second_place(place.path())?
        .err()
        .ok_or("set up without a backup")?;
    assert_eq!(refused.to_string(), no_backup);
    let absent = text(&fixture.other.path().join("absent.db"))?;
    assert_eq!(
        fixture
            .refused(&["change-recovery-key", &absent, &public_key])?
            .0,
        1
    );
    fs::remove_file(fixture.key_path())?;
    let [source, mount_point] = shared_memory()?;
    assert_eq!(
        fixture.refused(&[
            "set-up-backup",
            &database,
            &public_key,
            &second,
            &source,
            &mount_point
        ])?,
        (1, no_file.to_owned())
    );
    assert_eq!(fixture.refused(&["status"])?, (1, no_file.to_owned()));
    Ok(())
}

const UNKNOWN: &str = "Second place, copy tries, erasures to repeat and refusals: unknown, only the running Gateway knows them.";

#[test]
fn status_reads_the_key_file_when_its_lock_is_free() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let expected = format!(
        "The key file was read. What only the running Gateway knows is shown as unknown.\nKey file number: 1\nConfirmed copy: none\nDeletions not yet final: 0\nReceipt: none, because no copy is confirmed\nBackup: none. Set one up with set-up-backup.\n{NO_BACKUP_WARNING}\nReady keys: person data 0, room speech 0, person speech 0, memory 0\nKey file size: under 16 MiB\nLast restore: none\nCredential binding: not recorded\n{UNKNOWN}"
    );
    assert_eq!(fixture.done(&["status"])?, expected);
    // A status file that a stopped Gateway left is not read.
    fs::write(fixture.status_path(), "left over")?;
    assert_eq!(fixture.done(&["status"])?, expected);
    // The lock is free again.
    drop(fixture.hold()?);

    put(&fixture.note_path(), b"host+tpm2\n", 0o644)?;
    assert!(fixture
        .done(&["status"])?
        .contains("\nCredential binding: bound to a TPM when it was made\n"));

    fixture.credential(CREDENTIAL, &[2; 32])?;
    assert_eq!(
        fixture.refused(&["status"])?,
        (
            1,
            "The key file can't be read. The state directory has to belong to the service user with mode 0700, the key file and its lock file with mode 0600, and the key file has to open with this host's credential. If a restore was begun, run it again. Otherwise put them right, restore the key file or start again.".to_owned()
        )
    );
    Ok(())
}

#[test]
fn status_reads_the_status_file_while_the_lock_is_held() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let holder = fixture.hold()?;
    assert_eq!(
        fixture.refused(&["status"])?,
        (
            1,
            "The key file is in use and there is no status: the Gateway is starting or changing its key file, or another key command is running. Try again.".to_owned()
        )
    );
    write_resident_status_file(
        &fixture.status_path(),
        &holder.status(),
        ResidentTpmBindingV1::NotBound,
        &ResidentRunningStatusV1 {
            written: WallTime::from_micros(NOW),
            erasures_to_repeat: 2,
            erasures_nobody_can_ask: 1,
            erasures_refused: None,
            keys_refused: None,
        },
    )?;
    assert_eq!(
        fixture.done(&["status"])?,
        "The key file is in use. The status that the Gateway wrote at 2027-01-15 08:00:00 UTC:\nKey file number: 1\nConfirmed copy: none\nDeletions not yet final: 0\nReceipt: none, because no copy is confirmed\nBackup: none. Set one up with set-up-backup.\nNo proven backup of the key file. If the key file is lost, everything people did on this host becomes unreadable for good.\nReady keys: memory 0\nKey file size: under 16 MiB\nLast restore: none\nCredential binding: not bound\nSecond place: not named; last look: none yet\nCopy that isn't ours: nothing held back\nNext copy try: none\nCopy job: none\nErasures still to be repeated: 2\nOf those, nobody here can ask for: 1\nNew erasure requests: accepted\nKeys that an erasure can't delete: none"
    );
    fs::write(fixture.status_path(), "half a st")?;
    assert_eq!(
        fixture.refused(&["status"])?,
        (
            1,
            "The key file is in use and the status file can't be read. Try again.".to_owned()
        )
    );
    Ok(())
}

#[test]
fn every_refusal_of_the_key_file_says_what_to_do() {
    for (error, words) in [
        (
            ResidentKeyErrorV1::KeyFileNotRead,
            "The key file that is there couldn't be read. Nothing was changed. Check the disk, then run this again.",
        ),
        (
            ResidentKeyErrorV1::KeyFileTooLarge,
            "The key file that is there is larger than a key file can be. Nothing was changed. Put the right file back, then run this again.",
        ),
        (
            ResidentKeyErrorV1::NotWritten,
            "The key file wasn't changed. Check the disk and its free space, then run this again.",
        ),
        (
            ResidentKeyErrorV1::Closed,
            "A write failed, so what the key file holds isn't known. Check the disk, then run this again.",
        ),
        (
            ResidentKeyErrorV1::Entropy,
            "The system gave no random bytes. Run this again.",
        ),
        (
            ResidentKeyErrorV1::RestoreNotFinished,
            "The key file is written, but the record of its restore can't be finished. Check the disk, then run this again.",
        ),
    ] {
        let refused = ResidentCommandErrorV1::from(error);
        assert_eq!(refused.to_string(), words);
        assert_eq!(refused.exit_code(), 1);
    }
    // The key file was written for the backup before the place failed.
    for (cause, words) in [
        (
            ResidentKeyErrorV1::NotWritten,
            "The key file couldn't be written again. Check the disk and its free space.",
        ),
        (
            ResidentKeyErrorV1::Closed,
            "A later write of the key file failed. Check the disk.",
        ),
    ] {
        let refused = ResidentCommandErrorV1::SetUpWithoutPlace {
            checking_key: "key".to_owned(),
            cause,
        };
        assert_eq!(
            refused.to_string(),
            format!("The backup is set up, but the second place isn't. {words}\nChecking key: key\nPut that right, then run show-second-place and add-second-place.")
        );
    }
    assert_eq!(
        ResidentCommandErrorV1::from(ResidentKeyErrorV1::Full).to_string(),
        format!(
            "The key file operation was refused: {}.",
            ResidentKeyErrorV1::Full
        )
    );
}

#[test]
fn arguments_are_checked_before_anything_is_touched() -> TestResult {
    let usage = ResidentCommandErrorV1::Usage.to_string();
    assert!(usage.starts_with("Usage: piglor-gateway resident-keys <command>."));
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    for arguments in [
        &[][..],
        &["switch-on"],
        &["switch-on", "relative.db"],
        &["status", "/extra"],
        &["restore", "/database"],
        &["set-up-backup", "/database", &public_key, "/place"],
        &[
            "set-up-backup",
            "relative",
            &public_key,
            "/place",
            "s",
            "/m",
        ],
        &[
            "set-up-backup",
            "/database",
            &public_key,
            "relative",
            "s",
            "/m",
        ],
        &[
            "set-up-backup",
            "/database",
            &public_key,
            "/place",
            "s",
            "m",
        ],
        &["add-second-place", "/database", "/place"],
        &["add-second-place", "relative", "/place", "s", "/m"],
        &["add-second-place", "/database", "relative", "s", "/m"],
        &["add-second-place", "/database", "/place", "s", "m"],
        &["show-second-place", "relative", "/place"],
        &["show-second-place", "/database", "relative"],
        &["enter-check-code", "relative", "code"],
        &["change-recovery-key", "relative", &public_key],
    ] {
        let parsed = ResidentStoppedCommandV1::parse(
            &arguments
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            parsed.err().map(|error| error.to_string()),
            Some(usage.clone()),
            "{arguments:?}"
        );
    }
    Ok(())
}

#[test]
fn a_text_of_the_wrong_kind_is_named() {
    let inference = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Inference,
        check_code: [1; 5],
    }
    .to_text();
    let public_key_words =
        "That isn't a public recovery key. Give the pgpublic1 text that make-recovery-key showed.";
    let check_code_words = "That isn't a check code of the Gateway. Type the pgcheck1 text that open-copy showed for the Gateway's copy.";
    for (arguments, words) in [
        (
            &[
                "set-up-backup",
                "/database",
                "pgpublic1",
                "/place",
                "s",
                "/m",
            ][..],
            public_key_words,
        ),
        (
            &["change-recovery-key", "/database", "pgpublic1"],
            public_key_words,
        ),
        (
            &["enter-check-code", "/database", "12345"],
            check_code_words,
        ),
        (
            &["enter-check-code", "/database", &inference],
            check_code_words,
        ),
    ] {
        let parsed = ResidentStoppedCommandV1::parse(
            &arguments
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            parsed.err().map(|error| error.to_string()).as_deref(),
            Some(words),
            "{arguments:?}"
        );
    }
}

#[test]
fn every_command_of_a_host_has_its_own_unit() -> TestResult {
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let code = ResidentCheckCodeTextV1 {
        holder: ResidentHolderV1::Gateway,
        check_code: [1; 5],
    }
    .to_text();
    for (arguments, unit) in [
        (&["switch-on", "/db"][..], "switch-on"),
        (&["status"], "status"),
        (&["show-second-place", "/db", "/place"], "show-second-place"),
        (
            &["set-up-backup", "/db", &public_key, "/place", "s", "/m"],
            "set-up-backup",
        ),
        (
            &["add-second-place", "/db", "/place", "s", "/m"],
            "add-second-place",
        ),
        (&["enter-check-code", "/db", &code], "enter-check-code"),
        (
            &["change-recovery-key", "/db", &public_key],
            "change-recovery-key",
        ),
        (&["confirm-database", "/db"], "confirm-database"),
        (&["start-again", "/db"], "start-again"),
        (
            &["start-again-without-old-file", "/db"],
            "start-again-without-old-file",
        ),
    ] {
        let command = ResidentStoppedCommandV1::parse(
            &arguments
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )?;
        assert_eq!(
            command.credential_directory(),
            format!("/run/credentials/piglor-gateway-resident-keys-{unit}.service")
        );
    }
    Ok(())
}

/// A database that another command holds alone isn't opened: opening this
/// empty one would write its schema.
#[test]
fn a_database_that_is_held_alone_is_not_opened() -> TestResult {
    let directory = private_directory()?;
    let path = directory.path().join("gateway.db");
    fs::write(&path, [])?;
    let database = path.to_str().ok_or("a path that isn't text")?;

    let held = GatewayModeStoreLockV1::exclusive(database)?;
    assert_eq!(
        open_database(database).err().map(|error| error.to_string()),
        Some(ResidentCommandErrorV1::Database.to_string())
    );
    drop(held);
    assert_eq!(fs::metadata(&path)?.len(), 0);
    assert!(!directory.path().join("gateway.db-wal").exists());

    // A file that is no database is refused under the lock.
    fs::write(&path, [b'x'; 4096])?;
    assert_eq!(
        open_database(database).err().map(|error| error.to_string()),
        Some(ResidentCommandErrorV1::Database.to_string())
    );
    Ok(())
}

#[test]
fn a_newer_database_keeps_its_own_message() -> TestResult {
    let directory = private_directory()?;
    let path = directory.path().join("gateway.db");
    let database = path.to_str().ok_or("a path that isn't text")?;
    drop(SqliteStore::open(database)?);
    rusqlite::Connection::open(&path)?.execute_batch("PRAGMA user_version = 4")?;
    let refused = open_database(database)
        .err()
        .ok_or("the newer database opened")?;
    let message = "the database is newer than this program: its store version is 4";
    assert_eq!(refused.to_string(), message);
    // It is refused before anything is written.
    assert!(matches!(
        refused.refused(),
        ResidentCommandErrorV1::Refused(_)
    ));
    Ok(())
}
