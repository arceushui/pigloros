//! Restoring, starting again and confirming a database.

use pos_core::{
    EventStore as _, GatewayRevisionDraftV1, GatewayRevisionIdempotencyV1, GatewayRevisionKeyV1,
    GatewayRevisionKindV1, GatewayRevisionPortV1, GatewayRevisionStateV1, ResidentErasureClassV1,
    ResidentKeyStateV1, ResidentPersonDestructionV1,
};
use pos_crypto::person_record::{PersonKeyV1, PersonRowV1};
use pos_crypto::resident::copy::seal_resident_copy_v1;
use pos_crypto::resident::keys::ResidentSigningSeedV1;
use pos_crypto::resident::text::ResidentReceiptTextV1;
use pos_resident_keys::{ResidentRestoreCheckV1, ResidentStartRefusalV1};

use super::offline::{Script, Typed};
use super::*;
use crate::resident_keys::{ResidentHostCommandV1, ResidentKeyCommandV1, ResidentRestoreCommandV1};

/// The new file key of a command that writes the key file under it.
const NEW: [u8; 32] = [0x5b; 32];
/// A file key that the host doesn't have.
const OTHER: [u8; 32] = [0x77; 32];
const UNCHANGED: &str = "\nNothing was changed.";
const TYPE_IT: &str = "Type the private recovery key (spaces don't matter): ";
const AFTER: &str = "After starting the Gateway, note the new receipt and back up the database.";
const NEEDS_NEW_KEY: &str = "The key file is missing or can't be read. The state directory has to belong to the service user with mode 0700, and the key file and its lock file with mode 0600. If they do, or there is no key file, run start-again-without-old-file, which makes a new file key.";
const NOTHING_TO_AGREE: &str =
    "There is nothing to agree to: run this again without an agreement at the end.";
const NOT_WRITTEN: &str =
    "The key file wasn't changed. Check the disk and its free space, then run this again.";
const LOST_NOT_RECORDED: &str = "The new key file is written, but the database couldn't record the keys that it lacks. Don't start the Gateway: check the database, then run start-again, which records them and erases their revisions. After start-again-without-old-file, run that once more first, which puts the new credential in place.";
const UNREADABLE_LOSS: &str = "The key file that is there can't be opened. If it is replaced, any keys of rooms without a backup that are only in it are lost, and their number isn't known. To accept that, run this again with unreadable at the end.";

fn unknown(count: usize) -> String {
    format!("The database doesn't know {count} handed-out keys. If it is the right database, run this again with {count} at the end: those keys are then dropped.")
}

const fn room() -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::RoomSpeech {
        room: EntityId::from_ulid(Ulid::from_bytes([5; 16])),
    }
}

fn entry(key_id: [u8; 16]) -> TestResult<ResidentKeyEntryV1> {
    Ok(ResidentKeyEntryV1 {
        role: ResidentRoleV1::RoomSpeech,
        key: ResidentKeyV1::new(key_id, [8; 32])?,
    })
}

fn copy_path(place: &TempDir) -> PathBuf {
    place.path().join("resident-keys.v1.copy")
}

fn put_copy(place: &TempDir, file: &ResidentKeyFileV1) -> TestResult {
    put(&copy_path(place), &seal_resident_copy_v1(file)?, 0o600)?;
    Ok(())
}

impl Fixture {
    /// The credentials of a unit that makes a new file key.
    fn new_file_key(&self) -> TestResult {
        self.credential(CREDENTIAL, &NEW)?;
        self.credential(OLD_CREDENTIAL, &KEY)?;
        Ok(())
    }

    fn file_under(&self, key: &[u8; 32]) -> TestResult<ResidentKeyFileV1> {
        Ok(ResidentKeyFileV1::open(
            &fs::read(self.key_path())?,
            key,
            ResidentHolderV1::Gateway,
        )?)
    }

    fn seal_under(&self, key: &[u8; 32], file: &ResidentKeyFileV1) -> TestResult {
        put(&self.key_path(), &file.seal(key)?, 0o600)?;
        File::options()
            .write(true)
            .open(self.key_path())?
            .set_modified(UNIX_EPOCH + Duration::from_micros(NOW))?;
        Ok(())
    }

    /// Adds a handed-out key of a room to the key file.
    fn hand_out(&self, key_id: [u8; 16]) -> TestResult {
        let mut file = self.file()?;
        file.shared.keys.push(entry(key_id)?);
        file.host.handed_out.push(key_id);
        self.write_file(&file)
    }

    /// Adds the database's row of a room's key.
    fn room_row(&self, key_id: [u8; 16]) -> TestResult {
        let time = WallTime::from_micros(0);
        self.store()?
            .assign_resident_key(key_id, room(), false, time)?;
        Ok(())
    }

    fn row_state(&self, key_id: [u8; 16]) -> TestResult<Option<ResidentKeyStateV1>> {
        Ok(self.store()?.resident_key(key_id)?.map(|row| row.state))
    }

    fn key_ids(&self) -> TestResult<Vec<[u8; 16]>> {
        let file = self.file()?;
        Ok(file
            .shared
            .keys
            .iter()
            .map(|entry| entry.key.id())
            .collect())
    }

    /// Makes the database refuse every change of its rows of keys.
    pub(super) fn keep_rows(&self) -> TestResult<rusqlite::Connection> {
        let other = rusqlite::Connection::open(self.database()?)?;
        other.execute_batch(
            "CREATE TRIGGER keep_inserts BEFORE INSERT ON resident_records
             BEGIN SELECT RAISE(ABORT, 'kept'); END;
             CREATE TRIGGER keep_updates BEFORE UPDATE ON resident_records
             BEGIN SELECT RAISE(ABORT, 'kept'); END;",
        )?;
        Ok(other)
    }

    /// Stands where a new content of `name` is written first, so that it
    /// can't be written.
    fn block_writes_of(&self, name: &str) -> std::io::Result<()> {
        fs::create_dir(self.state.path().join(format!("{name}.new")))
    }

    /// What `restore` is given for this host, with no receipt.
    fn restore_words(&self, place: &TempDir, signer: &str) -> TestResult<Vec<String>> {
        Ok([
            "restore",
            &self.database()?,
            &text(place.path())?,
            signer,
            "none",
        ]
        .map(str::to_owned)
        .to_vec())
    }

    fn restore(
        &self,
        words: &[String],
        terminal: Option<&mut Script>,
    ) -> TestResult<Result<ResidentOutcomeV1, ResidentCommandErrorV1>> {
        let ResidentKeyCommandV1::Host(ResidentHostCommandV1::Restore(command)) =
            ResidentKeyCommandV1::parse(words)?
        else {
            return Err("not a restore".into());
        };
        Ok(command.execute(
            &ResidentHostV1 {
                credential_directory: self.credentials.path(),
                state_directory: self.state.path(),
                status_file: &self.status_path(),
                binding_note: &self.note_path(),
            },
            terminal,
            WallTime::from_micros(NOW),
        ))
    }

    /// The exit code and the words of a restore that is refused, with
    /// `typed` at the terminal.
    fn refused_restore(&self, words: &[String], typed: Vec<Typed>) -> TestResult<(u8, String)> {
        let error = self
            .restore(words, Some(&mut Script::new(typed)))?
            .err()
            .ok_or("the restore was not refused")?;
        Ok((error.exit_code(), error.to_string()))
    }
}

/// A host with a backup whose copy is at its second place.
struct Copied {
    fixture: Fixture,
    place: TempDir,
    private_key: String,
    signer: String,
    file: ResidentKeyFileV1,
}

impl Copied {
    fn new() -> TestResult<Self> {
        let place = place()?;
        let (fixture, pair) = Fixture::backed_up(&place)?;
        let signer = fixture.signer()?;
        let file = fixture.file()?;
        put_copy(&place, &file)?;
        fixture.new_file_key()?;
        Ok(Self {
            fixture,
            place,
            private_key: pair.private_text.to_string(),
            signer,
            file,
        })
    }

    fn words(&self) -> TestResult<Vec<String>> {
        self.fixture.restore_words(&self.place, &self.signer)
    }

    fn typed(&self) -> Vec<Typed> {
        vec![Typed::Line(self.private_key.clone())]
    }

    fn restored(&self, words: &[String]) -> TestResult<ResidentOutcomeV1> {
        let mut terminal = Script::new(self.typed());
        let outcome = self.fixture.restore(words, Some(&mut terminal))??;
        assert_eq!(terminal.shown, [TYPE_IT]);
        Ok(outcome)
    }

    /// The exit code and words of a restore that is refused with the right
    /// key typed, which leaves the key file as it was.
    fn refused(&self, words: &[String]) -> TestResult<(u8, String)> {
        let before = fs::read(self.fixture.key_path()).ok();
        let refused = self.fixture.refused_restore(words, self.typed())?;
        assert_eq!(fs::read(self.fixture.key_path()).ok(), before);
        assert!(!self
            .fixture
            .state
            .path()
            .join("resident-keys.v1.restored")
            .exists());
        Ok(refused)
    }
}

#[test]
fn confirming_destroys_the_unknown_keys_that_were_agreed() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fixture.hand_out([7; 16])?;
    fixture.hand_out([9; 16])?;
    fixture.room_row([9; 16])?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&["confirm-database", &database])?,
        (1, unknown(1))
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    let confirmed = "The database is confirmed: 1 handed-out keys that it doesn't know are destroyed.\nNext: start the Gateway.";
    // Exactly as many as agreed.
    assert_eq!(
        fixture.done(&["confirm-database", &database, "1"])?,
        confirmed
    );
    assert_eq!(fixture.key_ids()?, [[9; 16]]);
    // Fewer than agreed.
    fixture.hand_out([8; 16])?;
    assert_eq!(
        fixture.done(&["confirm-database", &database, "5"])?,
        confirmed
    );
    assert_eq!(fixture.key_ids()?, [[9; 16]]);
    Ok(())
}

#[test]
fn an_old_key_file_is_not_confirmed() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fixture.hand_out([7; 16])?;
    let file_id = fixture.file()?.shared.file_id;
    fixture.store()?.note_resident_key_file(
        ResidentHolderV1::Gateway,
        &ResidentFileNoteV1 {
            file: ResidentNotedFileV1 {
                file_id,
                number: NonZeroU64::new(9),
            },
            logged_erasures: Vec::new(),
            logged_grants: Vec::new(),
        },
    )?;
    let before = fs::read(fixture.key_path())?;
    let (code, words) = fixture.refused(&["confirm-database", &fixture.database()?, "1"])?;
    assert_eq!(code, 1);
    assert!(words.starts_with("The database notes a later number for this key file"));
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

/// Commits a revision of `person` as a row under their person key `[4; 16]`.
fn commit_revision(fixture: &Fixture, person: EntityId) -> TestResult<GatewayRevisionKeyV1> {
    commit_revision_of(fixture, person, 8)
}

/// [`commit_revision`] of the resource `[resource; 16]`.
fn commit_revision_of(
    fixture: &Fixture,
    person: EntityId,
    resource: u8,
) -> TestResult<GatewayRevisionKeyV1> {
    let kind = GatewayRevisionKindV1::Preference;
    let revision = GatewayRevisionKeyV1::new(kind, [resource; 16], NonZeroU64::MIN);
    // A store checks what a row names and opens none, so any key serves.
    let material = ResidentKeyV1::new([4; 16], [1; 32])?;
    let key = PersonKeyV1 {
        key: &material,
        person,
        epoch: 1,
    };
    let row = PersonRowV1::encrypt(key, revision, b"content")?;
    fixture
        .store()?
        .commit_gateway_revision(GatewayRevisionDraftV1::try_new(
            GatewayRevisionIdempotencyV1::new([1; 16], kind, [resource; 32], [3; 32]),
            [resource; 16],
            None,
            person,
            [9; 32],
            row.as_bytes().to_vec(),
        )?)?;
    Ok(revision)
}

#[test]
fn starting_again_keeps_the_assigned_keys_and_records_the_lost_ones() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fixture.hand_out([9; 16])?;
    fixture.room_row([9; 16])?;
    fixture.room_row([3; 16])?;
    let person = EntityId::from_ulid(Ulid::from_bytes([6; 16]));
    let digest = Hash::from_bytes([2; 32]);
    fixture.store()?.assign_resident_person_key(
        [4; 16],
        person,
        digest,
        WallTime::from_micros(0),
    )?;
    let revision = commit_revision(&fixture, person)?;
    fixture.hand_out([7; 16])?;
    let file_id = fixture.file_id()?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&["start-again", &database])?,
        (1, unknown(1))
    );
    assert_eq!(fs::read(fixture.key_path())?, before);

    let report = fixture.done(&["start-again", &database, "1"])?;
    assert_eq!(
        report,
        format!(
            "Started again: a new key file under the same file key.\nKey file: id {}, number 1.\nRecorded in the database as gone: 1 keys and 1 person keys.\nPreference and option revisions that no key opens, erased now: 1.\n{AFTER}",
            fixture.file_id()?
        )
    );
    assert_ne!(fixture.file_id()?, file_id);
    assert_eq!(fixture.key_ids()?, [[9; 16]]);
    for (key_id, state) in [
        ([3; 16], ResidentKeyStateV1::Destroyed),
        ([4; 16], ResidentKeyStateV1::Destroyed),
        ([9; 16], ResidentKeyStateV1::Active),
    ] {
        assert_eq!(fixture.row_state(key_id)?, Some(state));
    }
    assert!(matches!(
        fixture.store()?.load_gateway_revision(revision)?,
        Some(GatewayRevisionStateV1::Erased(_))
    ));
    Ok(())
}

/// An older database still shows a person key that an erasure of the log has
/// deleted, and one that waits to be destroyed. Starting again leaves their
/// rows and records to the next start, and turns their revisions into
/// tombstones, which it counts once.
#[test]
fn starting_again_erases_the_revisions_of_keys_an_older_database_still_shows() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let [logged, pending] = [6, 7].map(|byte| EntityId::from_ulid(Ulid::from_bytes([byte; 16])));
    for (key_id, person) in [([4; 16], logged), ([5; 16], pending)] {
        fixture.store()?.assign_resident_person_key(
            key_id,
            person,
            Hash::from_bytes([key_id[0]; 32]),
            WallTime::from_micros(0),
        )?;
    }
    let revisions = [
        commit_revision(&fixture, logged)?,
        commit_revision_of(&fixture, pending, 9)?,
    ];
    fixture.store()?.begin_resident_person_key_destruction(
        [5; 16],
        ResidentPersonDestructionV1::LogEntry(Hash::from_bytes([3; 32])),
    )?;
    let mut file = fixture.file()?;
    let erasure_id = Ulid::from_bytes([7; 16]);
    file.shared.log.push(ResidentLogEntryV1 {
        number: file.shared.number,
        time: WallTime::from_micros(NOW),
        deletion: ResidentDeletionV1::Erasure {
            person: logged,
            key_ids: vec![[4; 16]],
            erasure_id,
            request_digest: pos_core::local_erasure_request_v1(erasure_id)?,
            class: ResidentErasureClassV1::PrivateSubjectData,
        },
    });
    fixture.write_file(&file)?;
    let keys = || -> TestResult<_> {
        let store = fixture.store()?;
        let rows = [store.resident_key([4; 16])?, store.resident_key([5; 16])?];
        let registry = store.load_key_registry()?;
        Ok((rows, registry))
    };
    let before = keys()?;

    for erased in [2, 0] {
        let report = fixture.done(&["start-again", &database])?;
        assert_eq!(
            report,
            format!(
                "Started again: a new key file under the same file key.\nKey file: id {}, number 1.\nRecorded in the database as gone: 0 keys and 0 person keys.\nPreference and option revisions that no key opens, erased now: {erased}.\n{AFTER}",
                fixture.file_id()?
            )
        );
        // The first key stays active, and the second keeps waiting under its
        // authorization.
        assert_eq!(keys()?, before);
    }
    let states = before.0.map(|row| row.map(|row| row.state));
    assert_eq!(
        states,
        [
            Some(ResidentKeyStateV1::Active),
            Some(ResidentKeyStateV1::DestructionPending)
        ]
    );
    for revision in revisions {
        assert!(matches!(
            fixture.store()?.load_gateway_revision(revision)?,
            Some(GatewayRevisionStateV1::Erased(_))
        ));
    }
    Ok(())
}

/// A start-again that stops before it records the lost keys is finished by
/// another run, which still counts and erases the revisions.
#[test]
fn starting_again_again_erases_the_revisions_that_an_earlier_run_could_not() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let person = EntityId::from_ulid(Ulid::from_bytes([6; 16]));
    fixture.store()?.assign_resident_person_key(
        [4; 16],
        person,
        Hash::from_bytes([2; 32]),
        WallTime::from_micros(0),
    )?;
    let revision = commit_revision(&fixture, person)?;
    let other = rusqlite::Connection::open(&database)?;
    other.execute_batch(
        "CREATE TRIGGER keep_inserts BEFORE INSERT ON resident_records
         BEGIN SELECT RAISE(ABORT, 'kept'); END;
         CREATE TRIGGER keep_updates BEFORE UPDATE ON resident_records
         BEGIN SELECT RAISE(ABORT, 'kept'); END;",
    )?;
    assert_eq!(fixture.refused(&["start-again", &database])?.0, 1);
    assert!(matches!(
        fixture.store()?.load_gateway_revision(revision)?,
        Some(GatewayRevisionStateV1::Present(_))
    ));
    other.execute_batch("DROP TRIGGER keep_inserts; DROP TRIGGER keep_updates;")?;

    let report = fixture.done(&["start-again", &database])?;
    assert_eq!(
        report,
        format!(
            "Started again: a new key file under the same file key.\nKey file: id {}, number 1.\nRecorded in the database as gone: 0 keys and 1 person keys.\nPreference and option revisions that no key opens, erased now: 1.\n{AFTER}",
            fixture.file_id()?
        )
    );
    assert!(matches!(
        fixture.store()?.load_gateway_revision(revision)?,
        Some(GatewayRevisionStateV1::Erased(_))
    ));
    Ok(())
}

/// Starting again without the old key file erases every person's revisions.
#[test]
fn starting_again_without_the_old_file_erases_the_revisions() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let person = EntityId::from_ulid(Ulid::from_bytes([6; 16]));
    fixture.store()?.assign_resident_person_key(
        [4; 16],
        person,
        Hash::from_bytes([2; 32]),
        WallTime::from_micros(0),
    )?;
    let revision = commit_revision(&fixture, person)?;
    fs::remove_file(fixture.key_path())?;
    fixture.new_file_key()?;

    let report = fixture.done(&["start-again-without-old-file", &database])?;
    let file = fixture.file_under(&NEW)?;
    let id = format!("{:032x}", u128::from_be_bytes(file.shared.file_id));
    assert_eq!(
        report,
        format!(
            "Started again: a new key file under the new file key.\nKey file: id {id}, number 1.\nRecorded in the database as gone: 0 keys and 1 person keys.\nPreference and option revisions that no key opens, erased now: 1.\nIt has no backup. Set one up with set-up-backup if you want one.\n{AFTER}\n{SWITCHED_ON_TAIL}"
        )
    );
    assert!(matches!(
        fixture.store()?.load_gateway_revision(revision)?,
        Some(GatewayRevisionStateV1::Erased(_))
    ));
    Ok(())
}

#[test]
fn starting_again_keeps_the_backup() -> TestResult {
    let place = place()?;
    let (fixture, _) = Fixture::backed_up(&place)?;
    let signer = fixture.signer()?;
    let report = fixture.done(&["start-again", &fixture.database()?])?;
    assert_eq!(
        report,
        format!(
            "Started again: a new key file under the same file key.\nKey file: id {}, number 1.\nRecorded in the database as gone: 0 keys and 0 person keys.\nPreference and option revisions that no key opens, erased now: 0.\nChecking key: {signer}\nThe copy at the second place is of the old key file and isn't overwritten: remove it. No deletion is final until a new copy is confirmed.\n{AFTER}",
            fixture.file_id()?
        )
    );
    assert_eq!(fixture.signer()?, signer);
    Ok(())
}

#[test]
fn a_key_file_that_cannot_be_opened_needs_a_new_file_key() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let file = fixture.file()?;
    fixture.seal_under(&OTHER, &file)?;
    let refused = (1, NEEDS_NEW_KEY.to_owned());
    assert_eq!(fixture.refused(&["start-again", &database])?, refused);
    fs::remove_file(fixture.key_path())?;
    assert_eq!(fixture.refused(&["start-again", &database])?, refused);
    Ok(())
}

#[test]
fn lost_rows_that_cannot_be_recorded_are_recorded_by_another_run() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fixture.room_row([3; 16])?;
    let other = fixture.keep_rows()?;
    assert_eq!(
        fixture.refused(&["start-again", &database])?,
        (1, LOST_NOT_RECORDED.to_owned())
    );
    assert_eq!(
        fixture.row_state([3; 16])?,
        Some(ResidentKeyStateV1::Active)
    );
    other.execute_batch("DROP TRIGGER keep_inserts; DROP TRIGGER keep_updates;")?;
    fixture.done(&["start-again", &database])?;
    assert_eq!(
        fixture.row_state([3; 16])?,
        Some(ResidentKeyStateV1::Destroyed)
    );
    Ok(())
}

#[test]
fn lost_rows_of_a_new_file_key_are_recorded_as_the_message_says() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let command = ["start-again-without-old-file", &database];
    fixture.room_row([3; 16])?;
    fs::remove_file(fixture.key_path())?;
    fixture.new_file_key()?;
    let other = fixture.keep_rows()?;
    assert_eq!(
        fixture.refused(&command)?,
        (1, LOST_NOT_RECORDED.to_owned())
    );
    other.execute_batch("DROP TRIGGER keep_inserts; DROP TRIGGER keep_updates;")?;
    // Running the command again finishes that run, which records nothing.
    assert_eq!(fixture.run(&command)?.exit_code, 81);
    assert_eq!(
        fixture.row_state([3; 16])?,
        Some(ResidentKeyStateV1::Active)
    );
    // With the new credential in place, starting again records them.
    fixture.credential(CREDENTIAL, &NEW)?;
    fs::remove_file(fixture.credentials.path().join(OLD_CREDENTIAL))?;
    fixture.done(&["start-again", &database])?;
    assert_eq!(
        fixture.row_state([3; 16])?,
        Some(ResidentKeyStateV1::Destroyed)
    );
    Ok(())
}

#[test]
fn a_recovery_needs_its_credential_and_a_database_that_it_can_use() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let confirm = ["confirm-database", &database];
    assert_eq!(
        fixture.refused(&["confirm-database", "/absent/gateway.db"])?,
        (1, ResidentCommandErrorV1::NoDatabase.to_string())
    );
    fixture.damage_the_noted_files()?;
    assert_eq!(fixture.refused(&confirm)?, (1, UNUSABLE.to_owned()));
    fs::remove_file(fixture.credentials.path().join(CREDENTIAL))?;
    assert_eq!(
        fixture.refused(&confirm)?,
        (1, ResidentCommandErrorV1::NoCredential.to_string())
    );
    fixture.new_file_key()?;
    assert_eq!(
        fixture.refused(&["start-again-without-old-file", &database])?,
        (80, format!("{UNUSABLE}{UNCHANGED}"))
    );
    Ok(())
}

#[test]
fn a_unit_with_another_credential_writes_nothing() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fixture.new_file_key()?;
    fixture.credential("pigloros.other", &KEY)?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&["start-again-without-old-file", &database])?,
        (1, ResidentCommandErrorV1::CredentialRefused.to_string())
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

/// What a write left isn't known to be nothing, so the new credential stays.
#[test]
fn a_new_key_file_that_cannot_be_written_keeps_both_credentials() -> TestResult {
    let copied = Copied::new()?;
    fs::remove_file(copied.fixture.key_path())?;
    copied
        .fixture
        .block_writes_of("resident-keys.v1.restored")?;
    assert_eq!(
        copied.refused(&copied.words()?)?,
        (1, NOT_WRITTEN.to_owned())
    );
    assert!(!copied.fixture.key_path().exists());

    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fs::remove_file(fixture.key_path())?;
    fixture.new_file_key()?;
    fixture.block_writes_of("resident-keys.v1")?;
    assert_eq!(
        fixture.refused(&["start-again-without-old-file", &database])?,
        (1, NOT_WRITTEN.to_owned())
    );
    assert!(!fixture.key_path().exists());
    Ok(())
}

#[test]
fn starting_again_without_the_old_file_writes_one_under_the_new_key() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fixture.room_row([3; 16])?;
    fs::remove_file(fixture.key_path())?;
    fixture.new_file_key()?;
    let report = fixture.done(&["start-again-without-old-file", &database])?;
    let file = fixture.file_under(&NEW)?;
    let id = format!("{:032x}", u128::from_be_bytes(file.shared.file_id));
    assert_eq!(
        report,
        format!(
            "Started again: a new key file under the new file key.\nKey file: id {id}, number 1.\nRecorded in the database as gone: 1 keys and 0 person keys.\nPreference and option revisions that no key opens, erased now: 0.\nIt has no backup. Set one up with set-up-backup if you want one.\n{AFTER}\n{SWITCHED_ON_TAIL}"
        )
    );
    assert!(file.host.backup.is_none());
    assert_eq!(
        fixture.row_state([3; 16])?,
        Some(ResidentKeyStateV1::Destroyed)
    );
    // The script was stopped before it put the credential in place.
    fixture.seal_under(&NEW, &file)?;
    let outcome = fixture.run(&["start-again-without-old-file", &database])?;
    assert_eq!(outcome.exit_code, 81);
    assert_eq!(
        outcome.report,
        format!(
            "An earlier switch-on or starting again had written the key file under the new file key. It is on disk now.\nKey file: id {id}, number 1, written 2027-01-15 08:00:00 UTC.\nIf the next start is refused for lost keys, start again once more, which records them.\n{SWITCHED_ON_TAIL}"
        )
    );
    Ok(())
}

#[test]
fn starting_again_without_the_old_file_takes_a_new_recovery_key() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    fs::remove_file(fixture.key_path())?;
    fixture.new_file_key()?;
    let pair = ResidentRecoveryPairV1::generate()?;
    let public_key = pair.public_key.to_text();
    let report = fixture.done(&["start-again-without-old-file", &database, &public_key])?;
    let backup = fixture.file_under(&NEW)?.host.backup.ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, pair.public_key);
    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key: backup.signing_seed.checking_key(),
    }
    .to_text();
    assert!(report.contains(&format!(
        "\nNew checking key: {signer}\nA copy at the second place isn't overwritten: remove it. Set the place up with add-second-place, start the Gateway, and prove the new copy with open-copy and enter-check-code.\n{AFTER}\n"
    )));
    // A file that can't be opened is replaced with that backup once agreed.
    let file = fixture.file_under(&NEW)?;
    fixture.seal_under(&OTHER, &file)?;
    fixture.done(&[
        "start-again-without-old-file",
        &database,
        &public_key,
        "unreadable",
    ])?;
    let backup = fixture.file_under(&NEW)?.host.backup.ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, pair.public_key);
    Ok(())
}

#[test]
fn starting_again_without_the_old_file_replaces_only_what_was_agreed() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let command = ["start-again-without-old-file", &database];
    let agreed = ["start-again-without-old-file", &database, "unreadable"];
    let file = fixture.file()?;
    fixture.new_file_key()?;
    let before = fs::read(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&command)?,
        (
            80,
            format!("The key file that is there opens with this host's credential. Use start-again.{UNCHANGED}")
        )
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    fixture.seal_under(&OTHER, &file)?;
    assert_eq!(
        fixture.refused(&command)?,
        (80, format!("{UNREADABLE_LOSS}{UNCHANGED}"))
    );
    assert_eq!(fixture.run(&agreed)?.exit_code, 0);
    fs::remove_file(fixture.key_path())?;
    assert_eq!(
        fixture.refused(&agreed)?,
        (80, format!("{NOTHING_TO_AGREE}{UNCHANGED}"))
    );
    assert_eq!(
        fixture.refused(&["start-again-without-old-file", "/absent/gateway.db"])?,
        (
            80,
            format!("There is no database at that path. Give the path of the Gateway's database.{UNCHANGED}")
        )
    );
    assert!(!fixture.key_path().exists());
    Ok(())
}

/// A file that can't be checked may be healthy, so the new credential stays.
#[test]
fn starting_again_without_the_old_file_keeps_both_credentials_when_unsure() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let database = fixture.database()?;
    let command = ["start-again-without-old-file", &database];
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let place = place()?;
    fixture.set_up_backup(&public_key, place.path())?;
    let mut file = fixture.file()?;
    fixture.new_file_key()?;

    let running = fixture.hold()?;
    let (code, words) = fixture.refused(&command)?;
    assert_eq!(code, 1);
    assert!(words.starts_with("The key file is in use."));
    drop(running);

    fs::set_permissions(fixture.key_path(), Permissions::from_mode(0o644))?;
    let (code, words) = fixture.refused(&command)?;
    assert_eq!(code, 1);
    assert!(words.starts_with("The key file that is there isn't a private file"));
    fs::set_permissions(fixture.key_path(), Permissions::from_mode(0o600))?;

    file.host.just_restored = true;
    fixture.seal_under(&NEW, &file)?;
    let (code, words) = fixture.refused(&command)?;
    assert_eq!(code, 1);
    assert!(words.starts_with("Refused, nothing was changed: the key file was just restored"));

    fs::remove_file(fixture.credentials.path().join(CREDENTIAL))?;
    fs::remove_file(fixture.credentials.path().join(OLD_CREDENTIAL))?;
    let (code, words) = fixture.refused(&command)?;
    assert_eq!(code, 1);
    assert!(words.starts_with("The unit has no new resident key credential."));
    Ok(())
}

#[test]
fn a_restore_writes_the_key_file_and_a_second_run_finishes_it() -> TestResult {
    let copied = Copied::new()?;
    let Copied { fixture, place, .. } = &copied;
    fs::remove_file(fixture.key_path())?;
    let outcome = copied.restored(&copied.words()?)?;
    let file = fixture.file_under(&NEW)?;
    assert!(file.host.just_restored);
    let signer = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key: file
            .host
            .backup
            .as_ref()
            .ok_or("no backup")?
            .signing_seed
            .checking_key(),
    }
    .to_text();
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(
        outcome.report,
        format!(
            "The key file is restored from the copy at the second place, under the new file key.\nNew checking key: {signer}\nThe check code counts as not entered, so prove the copy again. Change the recovery key, which was typed on this host. Keep the old checking key until the next copy is confirmed, then destroy it. The old host has to stay switched off.\n{SWITCHED_ON_TAIL}"
        )
    );

    let words = copied.words()?;
    let finished = format!(
        "An earlier restore had written the key file under the new file key. It is on disk now.\nKey file: id {:032x}, number {}, written 2027-01-15 08:00:00 UTC.\nChecking key: {signer}\n{SWITCHED_ON_TAIL}",
        u128::from_be_bytes(file.shared.file_id),
        file.shared.number,
    );
    let done = "It was restored from the copy that you named, so your restore is done.";
    let other = "The copy that you named isn't the one that it was restored from, so your restore wasn't made. Run it again.";
    let unread =
        "The copy that you named can't be read, so it couldn't be compared. Run the restore again.";
    let no_mark = "\nThe second place has no mark. Set it up with add-second-place.";
    let again = || -> TestResult<(u8, String)> {
        let outcome = fixture.restore(&words, None)??;
        Ok((outcome.exit_code, outcome.report))
    };
    let mark = place.path().join("resident-keys.v1.place");
    fs::remove_file(&mark)?;
    assert_eq!(again()?, (0, format!("{finished}\n{done}")));
    assert!(mark.is_file());

    put_copy(place, &copied.file)?;
    assert_eq!(again()?, (81, format!("{finished}\n{other}")));
    fs::remove_file(&mark)?;
    assert_eq!(again()?, (81, format!("{finished}\n{other}{no_mark}")));
    assert!(!mark.exists());
    fs::remove_file(copy_path(place))?;
    assert_eq!(again()?, (81, format!("{finished}\n{unread}{no_mark}")));
    Ok(())
}

#[test]
fn a_restore_says_that_the_second_place_has_no_mark() -> TestResult {
    let copied = Copied::new()?;
    fs::remove_file(copied.fixture.key_path())?;
    fs::remove_file(copied.place.path().join("resident-keys.v1.place"))?;
    fs::create_dir(copied.place.path().join("resident-keys.v1.place.new"))?;
    let outcome = copied.restored(&copied.words()?)?;
    assert!(outcome
        .report
        .contains("\nThe second place has no mark. Set it up with add-second-place.\n"));
    Ok(())
}

#[test]
fn a_restore_over_a_key_file_is_refused_unless_it_is_older() -> TestResult {
    let copied = Copied::new()?;
    let words = copied.words()?;
    assert_eq!(
        copied.refused(&words)?,
        (
            80,
            format!("The key file that is there can be read and isn't older than the copy. To go back on purpose, or if a start is refused for this file, move it away by hand first.{UNCHANGED}")
        )
    );
    let mut other = copied.file.clone();
    other.shared.file_id = [6; 16];
    copied.fixture.write_file(&other)?;
    assert_eq!(
        copied.refused(&words)?,
        (
            80,
            format!("The key file that is there can be read and isn't the copy's: keys were written under a new file id since. To go back on purpose, move it away by hand first.{UNCHANGED}")
        )
    );
    Ok(())
}

#[test]
fn a_restore_loses_only_what_was_agreed() -> TestResult {
    let copied = Copied::new()?;
    let words = copied.words()?;
    let with = |agreed: &str| {
        let mut words = words.clone();
        words.push(agreed.to_owned());
        words
    };
    let mut older = copied.file.clone();
    older.shared.number -= 1;
    older.host.kept_out_keys.push(entry([7; 16])?);
    copied.fixture.write_file(&older)?;
    let kept_out = format!("The key file that is there has 1 keys of rooms without a backup, which would be lost. To accept that, run this again with 1 at the end.{UNCHANGED}");
    for refused in [words.clone(), with("2"), with("unreadable")] {
        assert_eq!(copied.refused(&refused)?, (80, kept_out.clone()));
    }
    let outcome = copied.restored(&with("1"))?;
    assert!(outcome
        .report
        .contains("\n1 keys of rooms without a backup were lost with the replaced file.\n"));

    let copied = Copied::new()?;
    let mut words = copied.words()?;
    copied.fixture.seal_under(&OTHER, &copied.file)?;
    assert_eq!(
        copied.refused(&words)?,
        (80, format!("{UNREADABLE_LOSS}{UNCHANGED}"))
    );
    words.push("unreadable".to_owned());
    let outcome = copied.restored(&words)?;
    assert!(outcome.report.contains(
        "\nKeys of rooms without a backup that were only in the replaced file are lost.\n"
    ));

    let copied = Copied::new()?;
    let mut words = copied.words()?;
    fs::remove_file(copied.fixture.key_path())?;
    words.push("3".to_owned());
    assert_eq!(
        copied.refused(&words)?,
        (80, format!("{NOTHING_TO_AGREE}{UNCHANGED}"))
    );
    Ok(())
}

#[test]
fn a_restore_is_checked_against_the_receipt_and_the_database() -> TestResult {
    let copied = Copied::new()?;
    let Copied { fixture, file, .. } = &copied;
    fs::remove_file(fixture.key_path())?;
    let words = copied.words()?;
    let receipt = |file_id| -> TestResult<Vec<String>> {
        let receipt = ResidentReceiptTextV1 {
            holder: ResidentHolderV1::Gateway,
            file_id,
            number: file.shared.number,
            time: WallTime::from_micros(NOW),
        };
        let mut words = words.clone();
        words[4] = receipt.to_text()?;
        Ok(words)
    };
    assert_eq!(
        copied.refused(&receipt([9; 16])?)?,
        (
            80,
            format!("The receipt names another key file or a later copy than the one there. Give the latest copy, or check the receipt.{UNCHANGED}")
        )
    );
    let note = |file_id, number| -> TestResult {
        fixture.store()?.note_resident_key_file(
            ResidentHolderV1::Gateway,
            &ResidentFileNoteV1 {
                file: ResidentNotedFileV1 {
                    file_id,
                    number: NonZeroU64::new(number),
                },
                logged_erasures: Vec::new(),
                logged_grants: Vec::new(),
            },
        )?;
        Ok(())
    };
    note([9; 16], 1)?;
    assert_eq!(
        copied.refused(&words)?,
        (
            80,
            format!("The database noted another key file last. If this is the copy you mean, give its receipt.{UNCHANGED}")
        )
    );
    assert_eq!(
        copied.restored(&receipt(file.shared.file_id)?)?.exit_code,
        0
    );

    fs::remove_file(fixture.key_path())?;
    fs::remove_file(fixture.state.path().join("resident-keys.v1.restored"))?;
    note(file.shared.file_id, file.shared.number + 1)?;
    assert_eq!(
        copied.refused(&words)?,
        (
            80,
            format!("The database notes a later copy of this key file than the one there. Give the latest copy.{UNCHANGED}")
        )
    );
    Ok(())
}

#[test]
fn a_restore_without_its_copy_key_terminal_or_database_is_refused() -> TestResult {
    let copied = Copied::new()?;
    let Copied { fixture, place, .. } = &copied;
    fs::remove_file(fixture.key_path())?;
    let words = copied.words()?;

    let wrong = ResidentRecoveryPairV1::generate()?.private_text.to_string();
    let mut terminal = Script::new([
        Typed::Line(wrong.clone()),
        Typed::Line("nonsense".to_owned()),
        Typed::Line(wrong),
    ]);
    let refused = fixture
        .restore(&words, Some(&mut terminal))?
        .err()
        .ok_or("restored with a wrong key")?;
    assert_eq!(
        (refused.exit_code(), refused.to_string()),
        (
            80,
            format!("That isn't the recovery key of this copy. Nothing was shown. Find the right key and run the command again.{UNCHANGED}")
        )
    );
    let again = "That isn't it. Try again.";
    assert_eq!(terminal.shown, [TYPE_IT, again, TYPE_IT, again, TYPE_IT]);
    assert_eq!(
        fixture.refused_restore(&words, vec![Typed::Ends])?,
        (
            80,
            format!("The input ended (Ctrl-D). Run the command again.{UNCHANGED}")
        )
    );
    let no_terminal = fixture
        .restore(&words, None)?
        .err()
        .ok_or("restored without a terminal")?;
    assert_eq!(no_terminal.exit_code(), 80);
    assert!(no_terminal
        .to_string()
        .starts_with("This command needs a terminal"));

    let mut other_signer = words.clone();
    other_signer[3] = ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key: ResidentSigningSeedV1::from_bytes([3; 32]).checking_key(),
    }
    .to_text();
    let (code, words_said) = copied.refused(&other_signer)?;
    assert_eq!(code, 80);
    assert!(words_said.starts_with("The copy there can't be opened ("));

    let mut no_database = words.clone();
    no_database[1] = "/absent/gateway.db".to_owned();
    let (code, words_said) = copied.refused(&no_database)?;
    assert_eq!(code, 80);
    assert!(words_said.starts_with("There is no database at that path."));

    fs::set_permissions(place.path(), Permissions::from_mode(0o755))?;
    assert_eq!(
        copied.refused(&words)?,
        (80, format!("{REFUSED_PLACE}{UNCHANGED}"))
    );
    fs::set_permissions(place.path(), Permissions::from_mode(0o700))?;
    fs::remove_file(copy_path(place))?;
    let (code, words_said) = copied.refused(&words)?;
    assert_eq!(code, 80);
    assert!(words_said.starts_with("No copy can be read at that directory."));

    fixture.damage_the_noted_files()?;
    assert_eq!(
        copied.refused(&words)?,
        (80, format!("{UNUSABLE}{UNCHANGED}"))
    );
    Ok(())
}

/// A file that can't be checked may be healthy, so the new credential stays.
#[test]
fn a_restore_keeps_both_credentials_when_unsure() -> TestResult {
    let copied = Copied::new()?;
    let words = copied.words()?;
    let running = copied.fixture.hold()?;
    let (code, words_said) = copied.refused(&words)?;
    assert_eq!(code, 1);
    assert!(words_said.starts_with("The key file is in use."));
    drop(running);
    fs::set_permissions(copied.fixture.key_path(), Permissions::from_mode(0o644))?;
    let (code, words_said) = copied.refused(&words)?;
    assert_eq!(code, 1);
    assert!(words_said.starts_with("The key file that is there isn't a private file"));
    Ok(())
}

/// A switching on that was stopped after it wrote is finished, and the restore
/// that was asked for isn't made.
#[test]
fn a_restore_finishes_an_earlier_switching_on() -> TestResult {
    let copied = Copied::new()?;
    let fresh = Fixture::switched_on()?;
    let file = fresh.file()?;
    fresh.seal_under(&NEW, &file)?;
    fresh.new_file_key()?;
    let words = fresh.restore_words(&copied.place, &copied.signer)?;
    let outcome = fresh.restore(&words, None)??;
    assert_eq!(outcome.exit_code, 81);
    assert_eq!(
        outcome.report,
        format!(
            "An earlier switch-on or starting again had written the key file under the new file key. It is on disk now.\nKey file: id {:032x}, number 1, written 2027-01-15 08:00:00 UTC.\nIf the next start is refused for lost keys, start again once more, which records them.\n{SWITCHED_ON_TAIL}",
            u128::from_be_bytes(file.shared.file_id)
        )
    );
    Ok(())
}

#[test]
fn what_a_restore_is_given_is_checked() -> TestResult {
    let signer = |holder| {
        ResidentSignerTextV1 {
            holder,
            checking_key: ResidentSigningSeedV1::from_bytes([3; 32]).checking_key(),
        }
        .to_text()
    };
    let gateway = signer(ResidentHolderV1::Gateway);
    let receipt = ResidentReceiptTextV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [9; 16],
        number: 4,
        time: WallTime::from_micros(NOW),
    };
    let receipt_text = receipt.to_text()?;
    let parse = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(ToString::to_string).collect();
        ResidentKeyCommandV1::parse(&words)
    };
    let nothing = ResidentRestoreCheckV1::default();
    for (words, receipt, agreed) in [
        (
            &["restore", "/db", "/place", &gateway, "none"][..],
            None,
            nothing,
        ),
        (
            &["restore", "/db", "/place", &gateway, &receipt_text, "3"],
            Some(receipt),
            ResidentRestoreCheckV1 {
                kept_out_lost: 3,
                ..nothing
            },
        ),
        (
            &["restore", "/db", "/place", &gateway, "none", "unreadable"],
            None,
            ResidentRestoreCheckV1 {
                replaces_unreadable: true,
                ..nothing
            },
        ),
    ] {
        let ResidentKeyCommandV1::Host(ResidentHostCommandV1::Restore(command)) = parse(words)?
        else {
            return Err("not a restore".into());
        };
        assert_eq!(command.database, "/db");
        assert_eq!(command.second_place, PathBuf::from("/place"));
        assert_eq!(command.receipt, receipt);
        assert_eq!(command.agreed, agreed);
        assert_eq!(format!("{command:?}"), "ResidentRestoreCommandV1 { .. }");
    }
    assert_eq!(
        ResidentRestoreCommandV1::CREDENTIAL_DIRECTORY,
        "/run/credentials/piglor-gateway-resident-keys-restore.service"
    );
    let inference = signer(ResidentHolderV1::Inference);
    let usage = ResidentCommandErrorV1::Usage.to_string();
    let checking_key = ResidentCommandErrorV1::CheckingKeyText.to_string();
    for (words, expected) in [
        (&["restore", "/db", "/place", &gateway][..], &usage),
        (&["restore", "db", "/place", &gateway, "none"], &usage),
        (&["restore", "/db", "place", &gateway, "none"], &usage),
        (&["restore", "/db", "/place", &gateway, "none", "all"], &usage),
        (&["restore", "/db", "/place", "text", "none"], &checking_key),
        (&["restore", "/db", "/place", &inference, "none"], &checking_key),
        (
            &["restore", "/db", "/place", &gateway, "text"],
            &"That isn't a receipt. Give the pgreceipt1 text that the status showed, or none if there is none.".to_owned(),
        ),
        (&["confirm-database", "db"], &usage),
        (&["confirm-database", "db", "1"], &usage),
        (&["confirm-database", "/db", "many"], &usage),
        (&["start-again", "db"], &usage),
        (&["start-again", "db", "1"], &usage),
        (&["start-again", "/db", "many"], &usage),
        (&["start-again-without-old-file", "db"], &usage),
        (
            &["start-again-without-old-file", "/db", "text"],
            &ResidentCommandErrorV1::PublicKeyText.to_string(),
        ),
    ] {
        let refused = parse(words).err().ok_or("the arguments passed")?;
        assert_eq!(&refused.to_string(), expected, "{words:?}");
    }
    Ok(())
}

/// The script drops the new credential after a refusal, so an error that
/// follows a write must not become one.
#[test]
fn an_error_that_follows_a_write_is_not_a_refusal() {
    let error = ResidentCommandErrorV1::LostNotRecorded.refused();
    assert_eq!(
        (error.exit_code(), error.to_string()),
        (1, LOST_NOT_RECORDED.to_owned())
    );
}

#[test]
fn every_refusal_of_a_recovery_says_what_to_do() {
    for (error, words) in [
        (
            ResidentKeyErrorV1::DeletionDoesNotFit,
            "The deletion log is too long for a new key file.",
        ),
        (
            ResidentKeyErrorV1::LossNotAgreed,
            "The key file that is there changed while you were asked. Run this again.",
        ),
        (
            ResidentStartRefusalV1::DatabaseTooOld.into(),
            "The database is too old to know what to delete. Put back a newer database, then run this again.",
        ),
        (
            ResidentStartRefusalV1::ResidentStoreDamaged.into(),
            "The database is damaged: its rows of keys contradict the key registry or the deletion log. Put back a good copy of the database, then run this again.",
        ),
    ] {
        assert_eq!(ResidentCommandErrorV1::from(error).to_string(), words);
    }
}
