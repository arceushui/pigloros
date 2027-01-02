use pos_core::{ResidentHolderV1, ResidentRoleV1};

use super::*;
use crate::resident::channel::{
    ResidentChannelAnswerV1, ResidentChannelFileV1, ResidentChannelKeyV1, ResidentChannelPlaceV1,
    ResidentChannelStateV1,
};
use crate::resident::key_file::{ResidentLogEntryV1, ResidentReceiptNoteV1, MAX_RESIDENT_KEYS};

const HELLO: &str = "84445243413101008101";
const MISSING: &str = "844452434131010180";
const UNREADABLE: &str = "844452434131010280";
const READ: &str = "
    8444524341310103828a50444444444444444444444444444444440501f5f4f50482
    84501111111111111111111111111111111100f5f484501212121212121212121212
    121212121200f4f58285021b00066517289880000250565656565656565656565656
    5656565681507777777777777777777777777777777785051b000665172898800102
    50555555555555555555555555555555558250787878787878787878787878787878
    78507979797979797979797979797979797981028203f5";
const READ_NEW: &str = "
    8444524341310103828a50444444444444444444444444444444440100f4f5f4f680
    8080f6";
const STALE: &str = "844452434131010480";
const BEGUN: &str = "844452434131010580";
const BEGUN_LEFT: &str = "
    84445243413101058183025055555555555555555555555555555555825078787878
    7878787878787878787878785079797979797979797979797979797979";
const FINISHED: &str = "844452434131010682504444444444444444444444444444444405";
const FINISHED_UNCONFIRMED: &str = "8444524341310106825044444444444444444444444444444444f6";
const STATE: &str = "
    84445243413101078718208250444444444444444444444444444444440682051b00
    0665172898800302f58200f6f4";
const STATE_EMPTY: &str = "84445243413101078700f6f600f4f6f5";
const RESERVED: &str = "8444524341310108815011111111111111111111111111111111";
const NONE_LEFT: &str = "844452434131010881f6";
const DONE: &str = "844452434131010980";
const DESTROYED: &str = "844452434131010a8182504444444444444444444444444444444406";
const DESTROYED_NOT_FINAL: &str = "844452434131010a81f6";
const DOES_NOT_FIT: &str = "844452434131010b80";

const fn key(id: [u8; 16], handed_out: bool, kept_out_of_copy: bool) -> ResidentChannelKeyV1 {
    ResidentChannelKeyV1 {
        key_id: id,
        role: ResidentRoleV1::Provenance,
        handed_out,
        kept_out_of_copy,
    }
}

fn file() -> ResidentChannelFileV1 {
    ResidentChannelFileV1 {
        file_id: [0x44; 16],
        number: 5,
        dropped_through: 1,
        just_restored: true,
        stands_in: false,
        backup: true,
        confirmed_number: Some(4),
        keys: vec![key([0x11; 16], true, false), key([0x12; 16], false, true)],
        log: vec![
            ResidentLogEntryV1 {
                number: 2,
                time: at(0),
                deletion: ResidentDeletionV1::RetentionEnded {
                    room: room(0x56),
                    key_ids: vec![[0x77; 16]],
                },
            },
            ResidentLogEntryV1 {
                number: 5,
                time: at(1),
                deletion: retention(),
            },
        ],
        held_numbers: vec![2],
    }
}

/// A file as it is made, without a backup.
const fn new_file() -> ResidentChannelFileV1 {
    ResidentChannelFileV1 {
        file_id: [0x44; 16],
        number: 1,
        dropped_through: 0,
        just_restored: false,
        stands_in: true,
        backup: false,
        confirmed_number: None,
        keys: Vec::new(),
        log: Vec::new(),
        held_numbers: Vec::new(),
    }
}

const fn state() -> ResidentChannelStateV1 {
    ResidentChannelStateV1 {
        ready: 32,
        note: Some(noted(6)),
        receipt: Some(ResidentReceiptNoteV1 {
            number: 5,
            time: at(3),
        }),
        deletions_not_final: 2,
        backup_proven: true,
        second_place: Some(ResidentChannelPlaceV1::Away),
        full: false,
    }
}

const fn empty_state() -> ResidentChannelStateV1 {
    ResidentChannelStateV1 {
        ready: 0,
        note: None,
        receipt: None,
        deletions_not_final: 0,
        backup_proven: false,
        second_place: None,
        full: true,
    }
}

fn answers() -> Vec<(&'static str, ResidentChannelAnswerV1)> {
    use ResidentChannelAnswerV1 as Answer;
    let holder = ResidentHolderV1::Inference;
    let confirmed = ResidentChannelPlaceV1::Confirmed { writable: true };
    let key_id = Some([0x11; 16]);
    let note = Some(noted(6));
    vec![
        (HELLO, Answer::Hello { holder }),
        (MISSING, Answer::Missing),
        (UNREADABLE, Answer::Unreadable),
        (
            READ,
            Answer::Read {
                file: file(),
                second_place: Some(confirmed),
            },
        ),
        (
            READ_NEW,
            Answer::Read {
                file: new_file(),
                second_place: None,
            },
        ),
        (STALE, Answer::Stale),
        (BEGUN, Answer::Begun { left: Vec::new() }),
        (
            BEGUN_LEFT,
            Answer::Begun {
                left: vec![retention()],
            },
        ),
        (FINISHED, Answer::Finished { note: noted(5) }),
        (FINISHED_UNCONFIRMED, Answer::Finished { note: noted(0) }),
        (STATE, Answer::State(state())),
        (STATE_EMPTY, Answer::State(empty_state())),
        (RESERVED, Answer::Reserved { key_id }),
        (NONE_LEFT, Answer::Reserved { key_id: None }),
        (DONE, Answer::Done),
        (DESTROYED, Answer::Destroyed { note }),
        (DESTROYED_NOT_FINAL, Answer::Destroyed { note: None }),
        (DOES_NOT_FIT, Answer::DoesNotFit),
    ]
}

#[test]
fn answers_match_their_vectors() -> TestResult {
    for (vector, answer) in answers() {
        let bytes = hex(vector);
        assert_eq!(answer.to_bytes()?, bytes, "{answer:?}");
        assert_eq!(ResidentChannelAnswerV1::from_bytes(&bytes)?, answer);
    }
    Ok(())
}

#[test]
fn every_answer_of_a_look_is_told() -> TestResult {
    for second_place in [
        ResidentChannelPlaceV1::Away,
        ResidentChannelPlaceV1::NotOurs,
        ResidentChannelPlaceV1::Empty { writable: true },
        ResidentChannelPlaceV1::Empty { writable: false },
        ResidentChannelPlaceV1::Confirmed { writable: false },
        ResidentChannelPlaceV1::Replaceable { writable: true },
    ] {
        let answer = ResidentChannelAnswerV1::State(ResidentChannelStateV1 {
            second_place: Some(second_place),
            ..state()
        });
        let read = ResidentChannelAnswerV1::from_bytes(&answer.to_bytes()?)?;
        assert_eq!(read, answer);
    }
    Ok(())
}

const fn read_answer(file: ResidentChannelFileV1) -> ResidentChannelAnswerV1 {
    ResidentChannelAnswerV1::Read {
        file,
        second_place: None,
    }
}

#[test]
fn the_keys_and_log_of_a_file_may_be_in_any_order() -> TestResult {
    let mut given = file();
    given.keys.reverse();
    given.log.reverse();
    let bytes = read_answer(given).to_bytes()?;
    assert_eq!(
        ResidentChannelAnswerV1::from_bytes(&bytes)?,
        read_answer(file())
    );
    Ok(())
}

#[test]
fn a_file_has_no_more_keys_than_a_key_file_holds() -> TestResult {
    let keys = |count: usize| ResidentChannelFileV1 {
        keys: (1_u128..)
            .take(count)
            .map(|id| key(id.to_be_bytes(), false, false))
            .collect(),
        ..new_file()
    };
    let most = read_answer(keys(MAX_RESIDENT_KEYS)).to_bytes()?;
    assert!(ResidentChannelAnswerV1::from_bytes(&most).is_ok());
    let more = read_answer(keys(MAX_RESIDENT_KEYS + 1)).to_bytes();
    assert_eq!(more, Err(BOUND));
    Ok(())
}

fn file_changes() -> Vec<Refusal> {
    let numbers = |given: &[u64]| Value::Array(given.iter().copied().map(uint).collect());
    vec![
        ("answer members", READ, push(&[3], uint(0)), LAYOUT),
        ("file members", READ, push(&[3, 0], uint(0)), LAYOUT),
        (
            "file id of zeros",
            READ,
            put(&[3, 0, 0], bytes_of(0, 16)),
            FIELD,
        ),
        (
            "dropped through the number",
            READ_NEW,
            put(&[3, 0, 2], uint(1)),
            FIELD,
        ),
        (
            "number below the log's",
            READ,
            put(&[3, 0, 1], uint(4)),
            FIELD,
        ),
        (
            "confirmed stand-in",
            READ,
            put(&[3, 0, 4], Value::Bool(true)),
            FIELD,
        ),
        (
            "confirmed above the number",
            READ,
            put(&[3, 0, 6], uint(6)),
            FIELD,
        ),
        ("keys out of order", READ, swap(&[3, 0, 7], 0, 1), FIELD),
        ("a key twice", READ, repeat(&[3, 0, 7], 0), FIELD),
        ("key members", READ, push(&[3, 0, 7, 0], uint(0)), LAYOUT),
        (
            "key id of zeros",
            READ,
            put(&[3, 0, 7, 0, 0], bytes_of(0, 16)),
            FIELD,
        ),
        (
            "a Gateway's role",
            READ,
            put(&[3, 0, 7, 0, 1], uint(1)),
            FIELD,
        ),
        ("unknown role", READ, put(&[3, 0, 7, 0, 1], uint(5)), FIELD),
        (
            "ended permission",
            READ,
            put(&[3, 0, 8, 1], permission(&[5, T])),
            FIELD,
        ),
        ("log out of order", READ, swap(&[3, 0, 8], 0, 1), FIELD),
        (
            "held out of order",
            READ,
            put(&[3, 0, 9], numbers(&[5, 2])),
            FIELD,
        ),
        ("held twice", READ, put(&[3, 0, 9], numbers(&[2, 2])), FIELD),
        (
            "held and not logged",
            READ,
            put(&[3, 0, 9], numbers(&[2, 3])),
            FIELD,
        ),
        ("place members", READ, push(&[3, 1], uint(0)), LAYOUT),
        ("unknown place", READ, put(&[3, 1, 0], uint(5)), FIELD),
        ("away and writable", READ, put(&[3, 1, 0], uint(0)), FIELD),
        ("writable or not", READ, put(&[3, 1, 1], Value::Null), FIELD),
    ]
}

fn other_changes() -> Vec<Refusal> {
    let magic = || put(&[0], Value::Bytes(b"RCQ1".to_vec()));
    vec![
        ("magic", DONE, magic(), LAYOUT),
        ("version", DONE, put(&[1], uint(2)), LAYOUT),
        ("members", DONE, push(&[], uint(0)), LAYOUT),
        ("unknown kind", DONE, put(&[2], uint(12)), LAYOUT),
        ("the Gateway", HELLO, put(&[3, 0], uint(0)), FIELD),
        ("unknown holder", HELLO, put(&[3, 0], uint(2)), FIELD),
        ("hello members", HELLO, push(&[3], uint(0)), LAYOUT),
        ("missing body", MISSING, push(&[3], uint(0)), LAYOUT),
        ("unreadable body", UNREADABLE, push(&[3], uint(0)), LAYOUT),
        ("stale body", STALE, push(&[3], uint(0)), LAYOUT),
        ("done body", DONE, push(&[3], uint(0)), LAYOUT),
        ("no fit body", DOES_NOT_FIT, push(&[3], uint(0)), LAYOUT),
        (
            "ended permission",
            BEGUN,
            push(&[3], permission(&[])),
            FIELD,
        ),
        (
            "entry with a time",
            BEGUN,
            push(&[3], permission(&[T])),
            BOUND,
        ),
        ("note members", FINISHED, push(&[3], uint(0)), LAYOUT),
        (
            "note of zeros",
            FINISHED,
            put(&[3, 0], bytes_of(0, 16)),
            FIELD,
        ),
        ("noted zero", FINISHED, put(&[3, 1], uint(0)), FIELD),
        ("state members", STATE, push(&[3], uint(0)), LAYOUT),
        ("receipt zero", STATE, put(&[3, 2, 0], uint(0)), FIELD),
        ("receipt members", STATE, push(&[3, 2], uint(0)), LAYOUT),
        (
            "reserved zeros",
            RESERVED,
            put(&[3, 0], bytes_of(0, 16)),
            FIELD,
        ),
        ("reserved members", RESERVED, push(&[3], uint(0)), LAYOUT),
        ("destroyed members", DESTROYED, push(&[3], uint(0)), LAYOUT),
    ]
}

#[test]
fn every_other_answer_is_refused() -> TestResult {
    let documents: Vec<&str> = answers().into_iter().map(|(vector, _)| vector).collect();
    let mut changes = file_changes();
    changes.extend(other_changes());
    refuses(ResidentChannelAnswerV1::from_bytes, &documents, changes)
}

#[test]
fn an_answer_that_would_be_refused_isnt_written() {
    let other_log = ResidentChannelFileV1 {
        log: vec![ResidentLogEntryV1 {
            number: 5,
            time: at(1),
            deletion: erasure(),
        }],
        held_numbers: Vec::new(),
        ..file()
    };
    for answer in [
        read_answer(other_log),
        ResidentChannelAnswerV1::Hello {
            holder: ResidentHolderV1::Gateway,
        },
        ResidentChannelAnswerV1::Begun {
            left: vec![erasure()],
        },
    ] {
        assert_eq!(answer.to_bytes(), Err(FIELD), "{answer:?}");
    }
}

#[test]
fn the_debug_forms_of_answers_show_no_id() {
    let forms = format!(
        "{:?} {:?} {:?}",
        file(),
        file().keys[0],
        read_answer(file())
    );
    assert_eq!(
        forms,
        "ResidentChannelFileV1 { number: 5, keys: 2, log: 2, .. } \
         ResidentChannelKeyV1 { role: Provenance, handed_out: true, kept_out_of_copy: false, .. } \
         ResidentChannelAnswerV1 { kind: 3, .. }"
    );
}
