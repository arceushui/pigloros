//! What the database gives the commands of the inference service, and what it
//! records for them.

use pos_core::{ResidentKeyStateV1, ResidentStartQueryV1};
use pos_crypto::resident::channel::{
    ResidentInferenceFactsV1, ResidentLostKeysV1, ResidentSwitchOnFactsV1,
};
use pos_crypto::resident::text::{ResidentNotedTextV1, ResidentNotedV1};

use super::*;
use crate::resident_keys::provenance::ProvenanceCommandV1;

const NOT_A_LIST: &str = "Nothing was recorded: that isn't a list of lost provenance keys of this database. Run start-again of the provenance keys once more, which makes the list again.";

const fn provenance(room: u8) -> ResidentKeyAssignmentV1 {
    ResidentKeyAssignmentV1::Provenance {
        room: room_of(room),
    }
}

const fn room_of(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

fn ask(words: &[&str]) -> Result<Vec<u8>, String> {
    let words: Vec<String> = words.iter().map(ToString::to_string).collect();
    ProvenanceCommandV1::parse(&words)
        .and_then(|command| command.execute())
        .map_err(|error| error.to_string())
}

impl Fixture {
    fn assign(&self, key_id: u8, assignment: ResidentKeyAssignmentV1) -> TestResult {
        let time = WallTime::from_micros(0);
        self.store()?
            .assign_resident_key([key_id; 16], assignment, false, time)?;
        Ok(())
    }

    /// Notes a key file of the inference service.
    fn note_provenance_file(&self, file_id: u8, number: Option<u64>) -> TestResult {
        self.store()?.note_resident_key_file(
            ResidentHolderV1::Inference,
            &ResidentFileNoteV1 {
                file: ResidentNotedFileV1 {
                    file_id: [file_id; 16],
                    number: number.and_then(NonZeroU64::new),
                },
                logged_erasures: Vec::new(),
                logged_grants: Vec::new(),
            },
        )?;
        Ok(())
    }

    fn lost_file(&self, bytes: &[u8]) -> TestResult<String> {
        let path = self.other.path().join("lost");
        fs::write(&path, bytes)?;
        text(&path)
    }

    fn key_state(&self, key_id: u8) -> TestResult<Option<(ResidentKeyStateV1, bool)>> {
        let row = self.store()?.resident_key([key_id; 16])?;
        Ok(row.map(|row| (row.state, row.lost)))
    }
}

#[test]
fn switching_on_is_told_what_the_database_has() -> TestResult {
    let bare = Fixture::bare()?;
    let facts = |fixture: &Fixture| -> TestResult<ResidentSwitchOnFactsV1> {
        let answer = ask(&["switch-on-facts", &fixture.database()?])?;
        Ok(ResidentSwitchOnFactsV1::from_bytes(&answer)?)
    };
    let nothing = ResidentSwitchOnFactsV1 {
        erasure_identity: false,
        file_noted: false,
        active_row: false,
    };
    assert_eq!(facts(&bare)?, nothing);

    let fixture = Fixture::new()?;
    // What the Gateway's own holder has says nothing of the other.
    fixture.note_a_key_file()?;
    let identity = ResidentSwitchOnFactsV1 {
        erasure_identity: true,
        ..nothing
    };
    assert_eq!(facts(&fixture)?, identity);
    fixture.note_provenance_file(6, None)?;
    let noted = ResidentSwitchOnFactsV1 {
        file_noted: true,
        ..identity
    };
    assert_eq!(facts(&fixture)?, noted);
    fixture.assign(3, provenance(5))?;
    let active = ResidentSwitchOnFactsV1 {
        active_row: true,
        ..noted
    };
    assert_eq!(facts(&fixture)?, active);
    Ok(())
}

#[test]
fn the_facts_hold_the_rows_and_files_of_the_inference_service_alone() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.assign(4, provenance(6))?;
    fixture.assign(3, provenance(5))?;
    fixture.assign(7, ResidentKeyAssignmentV1::RoomSpeech { room: room_of(5) })?;
    fixture.note_a_key_file()?;
    fixture.note_provenance_file(9, Some(8))?;
    let answer = ask(&["facts", &fixture.database()?])?;
    let facts = ResidentInferenceFactsV1::from_bytes(&answer)?;
    let stored = fixture
        .store()?
        .resident_start_facts(&ResidentStartQueryV1 {
            holder: ResidentHolderV1::Inference,
            log_grants: Vec::new(),
            principal_grant: None,
        })?;
    assert_eq!(facts, ResidentInferenceFactsV1::of(&stored));
    let key_ids: Vec<[u8; 16]> = facts.keys.iter().map(|row| row.key_id).collect();
    assert_eq!(key_ids, [[3; 16], [4; 16]]);
    assert_eq!(facts.files.len(), 1);
    Ok(())
}

#[test]
fn each_noted_file_has_its_text() -> TestResult {
    let fixture = Fixture::new()?;
    let noted = || -> TestResult<Vec<ResidentNotedV1>> {
        let answer = String::from_utf8(ask(&["noted", &fixture.database()?])?)?;
        assert!(answer.ends_with('\n'));
        answer
            .lines()
            .map(|line| -> TestResult<ResidentNotedV1> {
                let text = ResidentNotedTextV1::from_text(line)?;
                assert_eq!(text.holder, ResidentHolderV1::Inference);
                Ok(text.noted)
            })
            .collect()
    };
    fixture.note_a_key_file()?;
    assert_eq!(noted()?, [ResidentNotedV1::Nothing]);
    fixture.note_provenance_file(8, Some(4))?;
    fixture.note_provenance_file(9, None)?;
    assert_eq!(
        noted()?,
        [
            ResidentNotedV1::Last {
                file_id: [9; 16],
                number: 0,
            },
            ResidentNotedV1::Earlier {
                file_id: [8; 16],
                number: 4,
            },
        ]
    );
    Ok(())
}

#[test]
fn lost_keys_are_recorded_once_or_again() -> TestResult {
    let fixture = Fixture::new()?;
    let database = fixture.database()?;
    for (key_id, room) in [(3, 5), (4, 6), (5, 7)] {
        fixture.assign(key_id, provenance(room))?;
    }
    let lost = |key_ids: &[[u8; 16]]| -> TestResult<String> {
        let key_ids = key_ids.to_vec();
        fixture.lost_file(&ResidentLostKeysV1 { key_ids }.to_bytes()?)
    };
    let both = lost(&[[3; 16], [4; 16]])?;
    for _ in 0..2 {
        assert_eq!(
            ask(&["record-lost", &database, &both])?,
            b"Recorded in the database as gone: 2 provenance keys.\n"
        );
    }
    let gone = Some((ResidentKeyStateV1::Destroyed, true));
    assert_eq!(fixture.key_state(3)?, gone);
    assert_eq!(fixture.key_state(4)?, gone);
    let active = Some((ResidentKeyStateV1::Active, false));
    assert_eq!(fixture.key_state(5)?, active);

    assert_eq!(
        ask(&["record-lost", &database, &lost(&[])?])?,
        b"Recorded in the database as gone: 0 provenance keys.\n"
    );
    Ok(())
}

/// The list comes from another service, so it can't end a key of the Gateway.
#[test]
fn a_list_that_names_another_key_records_nothing() -> TestResult {
    let fixture = Fixture::new()?;
    let database = fixture.database()?;
    fixture.assign(3, provenance(5))?;
    fixture.assign(7, ResidentKeyAssignmentV1::RoomSpeech { room: room_of(5) })?;
    for other in [7, 8] {
        let key_ids = vec![[3; 16], [other; 16]];
        let path = fixture.lost_file(&ResidentLostKeysV1 { key_ids }.to_bytes()?)?;
        let refused = ask(&["record-lost", &database, &path]);
        assert_eq!(refused, Err(NOT_A_LIST.to_owned()));
    }
    let garbage = fixture.lost_file(b"garbage")?;
    let absent = text(&fixture.other.path().join("absent"))?;
    for path in [garbage, absent] {
        let refused = ask(&["record-lost", &database, &path]);
        assert_eq!(refused, Err(NOT_A_LIST.to_owned()));
    }
    let active = Some((ResidentKeyStateV1::Active, false));
    assert_eq!(fixture.key_state(3)?, active);
    assert_eq!(fixture.key_state(7)?, active);
    Ok(())
}

#[test]
fn a_database_that_keeps_its_rows_is_named() -> TestResult {
    let fixture = Fixture::new()?;
    let database = fixture.database()?;
    fixture.assign(3, provenance(5))?;
    let key_ids = vec![[3; 16]];
    let path = fixture.lost_file(&ResidentLostKeysV1 { key_ids }.to_bytes()?)?;
    let keeping = fixture.keep_rows()?;
    assert_eq!(
        ask(&["record-lost", &database, &path]),
        Err("The lost provenance keys couldn't all be recorded. Check the database, then run start-again of the provenance keys once more, which names them again.".to_owned())
    );
    drop(keeping);
    Ok(())
}

#[test]
fn a_database_that_cant_be_read_is_refused() -> TestResult {
    let fixture = Fixture::new()?;
    let absent = ResidentCommandErrorV1::NoDatabase.to_string();
    assert_eq!(ask(&["facts", "/absent/gateway.db"]), Err(absent));
    let database = rusqlite::Connection::open(fixture.database()?)?;
    database.execute(
        "INSERT INTO resident_records (kind, record_key, record) VALUES (1, x'01', x'ff')",
        [],
    )?;
    drop(database);
    let database = fixture.database()?;
    for command in ["switch-on-facts", "facts", "noted"] {
        assert_eq!(
            ask(&[command, &database]),
            Err(UNUSABLE.to_owned()),
            "{command}"
        );
    }
    Ok(())
}

#[test]
fn the_arguments_are_checked_first() {
    for words in [
        &[][..],
        &["facts"],
        &["facts", "gateway.db"],
        &["facts", "/gateway.db", "more"],
        &["other", "/gateway.db"],
        &["record-lost", "/gateway.db"],
        &["record-lost", "/gateway.db", "lost"],
        &["record-lost", "gateway.db", "/lost"],
    ] {
        let refused = ask(words).err().unwrap_or_default();
        assert!(
            refused.starts_with("Usage: piglor-gateway provenance-keys <command>"),
            "{words:?}: {refused}"
        );
    }
}
