use pos_core::{
    ResidentDestructionReasonV1, ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1,
    ResidentPersonRecordStateV1, ResidentPersonRecordV1, ResidentRetentionEndV1,
    ResidentStartFactsV1,
};

use super::*;
use crate::resident::channel::{
    ResidentInferenceFactsV1, ResidentLostKeysV1, ResidentSwitchOnFactsV1,
};

const SWITCH_ON: &str = "854452534f3101f5f4f5";
const FACTS: &str = "
    86445249463101838750010101010101010101010101010101015055555555555555
    555555555555555555f400f4f4008750020202020202020202020202020202025056
    565656565656565656565656565656f502f5f41b0006651728988000875003030303
    0303030303030303030303035057575757575757575757575757575757f401f4f51b
    0006651728988001828250575757575757575757575757575757571b000665172898
    80028250585858585858585858585858585858581b00066517289880038282504444
    444444444444444444444444444405825043434343434343434343434343434343f6
    1b0006651728988004";
const LOST: &str = "
    8344524c4b3101825011111111111111111111111111111111501212121212121212
    1212121212121212";

const fn row(id: u8, of: u8, state: ResidentKeyStateV1) -> ResidentKeyRowV1 {
    ResidentKeyRowV1 {
        key_id: [id; 16],
        assignment: ResidentKeyAssignmentV1::Provenance { room: room(of) },
        kept_out_of_copy: false,
        state,
        lost: false,
        reason: None,
        highest_time_read: WallTime::from_micros(0),
    }
}

fn facts() -> ResidentInferenceFactsV1 {
    ResidentInferenceFactsV1 {
        keys: vec![
            row(1, 0x55, ResidentKeyStateV1::Active),
            ResidentKeyRowV1 {
                kept_out_of_copy: true,
                lost: true,
                highest_time_read: at(0),
                ..row(2, 0x56, ResidentKeyStateV1::Destroyed)
            },
            ResidentKeyRowV1 {
                reason: Some(ResidentDestructionReasonV1::RetentionEnding(room(0x57))),
                highest_time_read: at(1),
                ..row(3, 0x57, ResidentKeyStateV1::DestructionPending)
            },
        ],
        retentions: vec![(room(0x57), at(2)), (room(0x58), at(3))],
        files: vec![
            noted(5),
            ResidentNotedFileV1 {
                file_id: [0x43; 16],
                number: None,
            },
        ],
        highest_time: at(4),
    }
}

fn lost() -> ResidentLostKeysV1 {
    ResidentLostKeysV1 {
        key_ids: vec![[0x11; 16], [0x12; 16]],
    }
}

#[test]
fn the_switch_on_facts_match_their_vector() -> TestResult {
    let facts = ResidentSwitchOnFactsV1 {
        erasure_identity: true,
        file_noted: false,
        active_row: true,
    };
    assert_eq!(facts.to_bytes(), hex(SWITCH_ON));
    assert_eq!(ResidentSwitchOnFactsV1::from_bytes(&hex(SWITCH_ON))?, facts);
    let magic = put(&[0], Value::Bytes(b"RIF1".to_vec()));
    refuses(
        ResidentSwitchOnFactsV1::from_bytes,
        &[SWITCH_ON],
        vec![
            ("magic", SWITCH_ON, magic, LAYOUT),
            ("version", SWITCH_ON, put(&[1], uint(2)), LAYOUT),
            ("members", SWITCH_ON, push(&[], uint(0)), LAYOUT),
            ("a number", SWITCH_ON, put(&[3], uint(1)), LAYOUT),
        ],
    )
}

#[test]
fn the_facts_of_the_inference_service_match_their_vector() -> TestResult {
    assert_eq!(facts().to_bytes()?, hex(FACTS));
    assert_eq!(ResidentInferenceFactsV1::from_bytes(&hex(FACTS))?, facts());
    let magic = put(&[0], Value::Bytes(b"RSO1".to_vec()));
    refuses(
        ResidentInferenceFactsV1::from_bytes,
        &[FACTS],
        vec![
            ("magic", FACTS, magic, LAYOUT),
            ("version", FACTS, put(&[1], uint(2)), LAYOUT),
            ("members", FACTS, push(&[], uint(0)), LAYOUT),
            ("row members", FACTS, push(&[2, 0], uint(0)), LAYOUT),
            (
                "key id of zeros",
                FACTS,
                put(&[2, 0, 0], bytes_of(0, 16)),
                FIELD,
            ),
            (
                "room of zeros",
                FACTS,
                put(&[2, 0, 1], bytes_of(0, 16)),
                FIELD,
            ),
            ("no room", FACTS, put(&[2, 0, 1], Value::Null), LAYOUT),
            ("unknown state", FACTS, put(&[2, 0, 3], uint(3)), FIELD),
            ("rows out of order", FACTS, swap(&[2], 0, 1), FIELD),
            ("a row twice", FACTS, repeat(&[2], 0), FIELD),
            ("ending members", FACTS, push(&[3, 0], uint(0)), LAYOUT),
            (
                "ending of zeros",
                FACTS,
                put(&[3, 0, 0], bytes_of(0, 16)),
                FIELD,
            ),
            ("endings out of order", FACTS, swap(&[3], 0, 1), FIELD),
            ("an ending twice", FACTS, repeat(&[3], 0), FIELD),
            (
                "file id of zeros",
                FACTS,
                put(&[4, 0, 0], bytes_of(0, 16)),
                FIELD,
            ),
            ("noted zero", FACTS, put(&[4, 0, 1], uint(0)), FIELD),
        ],
    )
}

#[test]
fn a_row_that_the_layout_cant_hold_isnt_written() {
    let pending = row(1, 0x55, ResidentKeyStateV1::DestructionPending);
    let speech = ResidentKeyAssignmentV1::RoomSpeech { room: room(0x55) };
    let request = ErasureReferenceV1::from_digest(array(REQUEST_DIGEST));
    for refused in [
        ResidentKeyRowV1 {
            assignment: speech,
            ..pending
        },
        ResidentKeyRowV1 {
            assignment: speech,
            reason: Some(ResidentDestructionReasonV1::RetentionEnding(room(0x55))),
            ..pending
        },
        ResidentKeyRowV1 {
            reason: Some(ResidentDestructionReasonV1::RetentionEnding(room(0x56))),
            ..pending
        },
        ResidentKeyRowV1 {
            reason: Some(ResidentDestructionReasonV1::Erasure(request)),
            ..pending
        },
    ] {
        let facts = ResidentInferenceFactsV1 {
            keys: vec![refused],
            ..facts()
        };
        assert_eq!(facts.to_bytes(), Err(FIELD), "{refused:?}");
    }
}

#[test]
fn what_the_gateways_start_judges_is_left_out() {
    let keys = vec![[3; 16]];
    let ended = |(room, time): (EntityId, WallTime)| ResidentRetentionEndV1 {
        room,
        time,
        keys: Vec::new(),
    };
    let expected = ResidentStartFactsV1 {
        keys: facts().keys,
        person_records: Vec::new(),
        files: facts().files,
        erasures: Vec::new(),
        ended_grants: Vec::new(),
        retentions: facts().retentions.into_iter().map(ended).collect(),
        log_grants: Vec::new(),
        withdrawn: Vec::new(),
        repeats: Vec::new(),
        highest_time: at(4),
        principal_actors: Vec::new(),
    };
    let mut store = expected.clone();
    store.person_records.push(ResidentPersonRecordV1 {
        person: Some(room(0x66)),
        epoch: 1,
        state: ResidentPersonRecordStateV1::Active,
    });
    store.principal_actors.push(room(0x66));
    store.retentions[0].keys = keys;
    let taken = ResidentInferenceFactsV1::of(&store);
    assert_eq!(taken, facts());
    assert_eq!(taken.into_start_facts(), expected);
}

#[test]
fn the_lost_keys_match_their_vector() -> TestResult {
    let mut given = lost();
    given.key_ids.reverse();
    assert_eq!(given.to_bytes()?, hex(LOST));
    assert_eq!(ResidentLostKeysV1::from_bytes(&hex(LOST))?, lost());
    let none = ResidentLostKeysV1 {
        key_ids: Vec::new(),
    };
    assert_eq!(ResidentLostKeysV1::from_bytes(&none.to_bytes()?)?, none);
    for key_ids in [vec![[0; 16]], vec![[1; 16], [1; 16]]] {
        assert_eq!(ResidentLostKeysV1 { key_ids }.to_bytes(), Err(FIELD));
    }
    let magic = put(&[0], Value::Bytes(b"RIF1".to_vec()));
    refuses(
        ResidentLostKeysV1::from_bytes,
        &[LOST],
        vec![
            ("magic", LOST, magic, LAYOUT),
            ("version", LOST, put(&[1], uint(2)), LAYOUT),
            ("members", LOST, push(&[], uint(0)), LAYOUT),
            ("keys out of order", LOST, swap(&[2], 0, 1), FIELD),
        ],
    )
}

#[test]
fn the_debug_forms_of_files_show_no_id() {
    assert_eq!(
        format!("{:?} {:?}", facts(), lost()),
        "ResidentInferenceFactsV1 { keys: 3, retentions: 2, files: 2, .. } \
         ResidentLostKeysV1 { key_ids: 2 }"
    );
}
