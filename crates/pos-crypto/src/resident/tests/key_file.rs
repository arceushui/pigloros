use aes_gcm_siv::{AeadInOut, Aes256GcmSiv, KeyInit};
use ciborium::Value;
use pos_core::{ResidentHolderV1, ResidentRoleV1, WallTime};

use super::{
    all, broken_shared_rules, bytes_of, entry, expected_error, file_nonce, hex, items, push, put,
    repeat, swap, to_bytes, to_value, uint, vector_file, Change, TestResult, FILE_KEY, T,
};
use crate::resident::key_file::{
    decode_shared, encode_shared, ResidentCopyNoteV1, ResidentDeletionV1, ResidentFirstHeldV1,
    ResidentKeyEntryV1, ResidentKeyFileV1, ResidentLogEntryV1, MAX_RESIDENT_KEYS,
    MAX_RESIDENT_KEY_FILE_BYTES,
};
use crate::resident::keys::ResidentKeyV1;
use crate::resident::ResidentErrorV1;

const SEALED_DIGEST: &str = "0a0a95b7a393649755807eb3b0ad5b2b04a9380bc6bf1a054c57a7ea9615d396";

fn open(bytes: &[u8]) -> Result<ResidentKeyFileV1, ResidentErrorV1> {
    ResidentKeyFileV1::open(bytes, &FILE_KEY, ResidentHolderV1::Gateway)
}

/// Encrypts any plaintext as `RKE1`, to show what a reader refuses.
fn encrypt(holder: u64, plaintext: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let nonce = file_nonce()?;
    let mut value = vec![
        Value::Bytes(b"RKE1".to_vec()),
        uint(1),
        uint(holder),
        Value::Bytes(nonce.to_vec()),
    ];
    let associated_data = to_bytes(&Value::Array(value.clone()))?;
    let mut sealed = plaintext.to_vec();
    let tag = Aes256GcmSiv::new((&FILE_KEY).into())
        .encrypt_inout_detached(
            (&nonce).into(),
            &associated_data,
            sealed.as_mut_slice().into(),
        )
        .map_err(|_| "encryption failed")?;
    sealed.extend_from_slice(&tag);
    value.push(Value::Bytes(sealed));
    to_bytes(&Value::Array(value))
}

fn plaintext_value() -> Result<Value, Box<dyn std::error::Error>> {
    to_value(&vector_file()?.plaintext()?)
}

fn read_changed(
    change: &Change,
) -> Result<Result<ResidentKeyFileV1, ResidentErrorV1>, Box<dyn std::error::Error>> {
    let mut value = plaintext_value()?;
    change(&mut value)?;
    Ok(open(&encrypt(0, &to_bytes(&value)?)?))
}

#[test]
fn the_key_file_matches_the_published_vector() -> TestResult {
    let file = vector_file()?;
    assert_eq!(encode_shared(&file.shared).len(), 420);
    let plaintext = file.plaintext()?;
    assert_eq!(plaintext.len(), 694);
    let sealed = file.seal_with_nonce(&FILE_KEY, &file_nonce()?)?;
    assert_eq!(sealed.len(), 734);
    assert_eq!(file.encoded_len(), 734);
    assert_eq!(
        blake3::hash(&sealed).as_bytes().to_vec(),
        hex(SEALED_DIGEST)
    );
    assert_eq!(encrypt(0, &plaintext)?, sealed);

    let read = open(&sealed)?;
    assert_eq!(read.plaintext()?, plaintext);
    assert_eq!(read.shared.log, file.shared.log);
    assert_eq!(read.shared.number, 5);
    assert_eq!(read.host.receipt, file.host.receipt);
    assert_eq!(read.host.first_held, file.host.first_held);
    Ok(())
}

#[test]
fn lists_are_written_in_order_whatever_order_they_are_given_in() -> TestResult {
    let mut file = vector_file()?;
    file.host
        .kept_out_keys
        .push(entry(0x32, 9, ResidentRoleV1::Memory)?);
    file.host.begun_copies = vec![
        ResidentCopyNoteV1 {
            number: 5,
            digest: [2; 32],
        },
        ResidentCopyNoteV1 {
            number: 5,
            digest: [1; 32],
        },
    ];
    let ordered = file.plaintext()?;
    let length = file.encoded_len();
    file.shared.keys.reverse();
    file.shared.log.reverse();
    file.host.kept_out_keys.reverse();
    file.host.handed_out.reverse();
    file.host.begun_copies.reverse();
    file.host.held_keys.reverse();
    file.host.first_held.reverse();
    assert_eq!(file.plaintext()?, ordered);
    assert_eq!(file.encoded_len(), length);
    Ok(())
}

#[test]
fn every_changed_byte_of_the_key_file_is_refused() -> TestResult {
    let sealed = vector_file()?.seal_with_nonce(&FILE_KEY, &file_nonce()?)?;
    for index in 0..sealed.len() {
        for change in 1..=u8::MAX {
            let mut changed = sealed.clone();
            changed[index] ^= change;
            let read = open(&changed).map(|_| ());
            // The nonce, the ciphertext and the tag.
            if (9..21).contains(&index) || index >= 24 {
                assert_eq!(
                    read,
                    Err(ResidentErrorV1::AuthenticationFailed),
                    "byte {index} xor {change}"
                );
            } else {
                assert!(read.is_err(), "byte {index} xor {change}");
            }
        }
    }
    Ok(())
}

#[test]
fn the_key_file_is_bound_to_its_key_and_holder() -> TestResult {
    let file = vector_file()?;
    let sealed = file.seal_with_nonce(&FILE_KEY, &file_nonce()?)?;
    let other_key = ResidentKeyFileV1::open(&sealed, &[0xc2; 32], ResidentHolderV1::Gateway);
    assert!(matches!(
        other_key,
        Err(ResidentErrorV1::AuthenticationFailed)
    ));
    let other_holder = ResidentKeyFileV1::open(&sealed, &FILE_KEY, ResidentHolderV1::Inference);
    assert!(matches!(
        other_holder,
        Err(ResidentErrorV1::ContextMismatch)
    ));
    // A Gateway file inside an envelope that names the inference service.
    let relabelled = ResidentKeyFileV1::open(
        &encrypt(1, &file.plaintext()?)?,
        &FILE_KEY,
        ResidentHolderV1::Inference,
    );
    assert!(matches!(relabelled, Err(ResidentErrorV1::ContextMismatch)));
    Ok(())
}

#[test]
fn a_fresh_nonce_is_drawn_for_every_write() -> TestResult {
    let file = vector_file()?;
    let first = file.seal(&FILE_KEY)?;
    let second = file.seal(&FILE_KEY)?;
    assert_ne!(first, second);
    assert_eq!(open(&first)?.plaintext()?, file.plaintext()?);
    let failed = file.seal_with_entropy(&FILE_KEY, |_| Err(getrandom::Error::UNSUPPORTED));
    assert_eq!(failed, Err(ResidentErrorV1::EntropyUnavailable));
    Ok(())
}

/// One broken rule of `RKF1`, its host part included.
fn broken_file_rules() -> Vec<(&'static str, Change)> {
    let key =
        |id: u8, role: u64| Value::Array(vec![bytes_of(id, 16), uint(role), bytes_of(0xee, 32)]);
    let note = |number: u64, digest: u8| Value::Array(vec![uint(number), bytes_of(digest, 32)]);
    let held = |number: u64| Value::Array(vec![uint(number), uint(T)]);
    vec![
        ("file magic", put(&[0], Value::Bytes(b"RKF2".to_vec()))),
        ("file version", put(&[1], uint(2))),
        ("file members", push(&[], uint(0))),
        ("host members", push(&[3], uint(0))),
        ("kept-out role", put(&[3, 0, 0, 1], uint(0))),
        ("kept-out out of order", push(&[3, 0], key(0x32, 1))),
        (
            "a key in both lists",
            all(vec![
                put(&[3, 0], Value::Array(vec![key(0x11, 1)])),
                put(&[3, 1], Value::Array(vec![bytes_of(0x11, 16)])),
            ]),
        ),
        ("handed out out of order", swap(&[3, 1], 0, 1)),
        ("handed out twice", repeat(&[3, 1], 0)),
        ("handed out unknown key", push(&[3, 1], bytes_of(0x34, 16))),
        ("handed out zeros", put(&[3, 1, 0], bytes_of(0, 16))),
        ("confirmed above the file", put(&[3, 2, 0], uint(6))),
        ("confirmed members", push(&[3, 2], uint(0))),
        (
            "begun out of order",
            put(&[3, 3], Value::Array(vec![note(5, 2), note(5, 1)])),
        ),
        (
            "begun twice",
            put(&[3, 3], Value::Array(vec![note(5, 1), note(5, 1)])),
        ),
        ("begun below confirmed", push(&[3, 3], note(4, 1))),
        ("begun above the file", push(&[3, 3], note(6, 1))),
        (
            "begun is the confirmed one",
            Box::new(|value: &mut Value| {
                let confirmed = super::at(value, &[3, 2])?.clone();
                super::items(value, &[3, 3])?.push(confirmed);
                Ok(())
            }),
        ),
        ("held out of order", swap(&[3, 4], 0, 1)),
        ("held twice", repeat(&[3, 4], 0)),
        ("held kept-out key", push(&[3, 4], bytes_of(0x33, 16))),
        (
            "held without a confirmed copy",
            all(vec![put(&[3, 2], Value::Null), put(&[3, 7], Value::Null)]),
        ),
        ("first held out of order", swap(&[3, 5], 0, 1)),
        ("first held twice", repeat(&[3, 5], 0)),
        ("first held number not logged", push(&[3, 5], held(4))),
        ("first held members", push(&[3, 5, 0], uint(0))),
    ]
}

/// One broken rule between the backup, its code and its receipt.
fn broken_backup_rules() -> Vec<(&'static str, Change)> {
    let note = |number: u64, digest: u8| Value::Array(vec![uint(number), bytes_of(digest, 32)]);
    let no_backup = || {
        vec![
            put(&[2, 8], Value::Null),
            put(&[3, 2], Value::Null),
            put(&[3, 4], Value::Array(Vec::new())),
            put(&[3, 6], Value::Bool(false)),
            put(&[3, 7], Value::Null),
            put(&[3, 9], Value::Null),
        ]
    };
    let without_backup = |extra: Change| {
        let mut changes = no_backup();
        changes.push(extra);
        all(changes)
    };
    let low_order = Value::Array(vec![bytes_of(0xd1, 32), bytes_of(0, 32)]);
    vec![
        ("entered is no boolean", put(&[3, 6], uint(1))),
        (
            "entered without a code",
            without_backup(put(&[3, 6], Value::Bool(true))),
        ),
        (
            "backup without a code",
            all(vec![
                put(&[2, 8], Value::Null),
                put(&[3, 6], Value::Bool(false)),
            ]),
        ),
        (
            "code without a backup",
            all(vec![
                put(&[3, 2], Value::Null),
                put(&[3, 4], Value::Array(Vec::new())),
                put(&[3, 7], Value::Null),
                put(&[3, 9], Value::Null),
            ]),
        ),
        (
            "confirmed without a backup",
            without_backup(put(&[3, 2], note(5, 1))),
        ),
        (
            "begun without a backup",
            without_backup(put(&[3, 3], Value::Array(vec![note(5, 1)]))),
        ),
        ("receipt above the confirmed copy", put(&[3, 7, 0], uint(6))),
        (
            "receipt without a confirmed copy",
            all(vec![
                put(&[3, 2], Value::Null),
                put(&[3, 4], Value::Array(Vec::new())),
            ]),
        ),
        ("low-order backup key", put(&[3, 9], low_order)),
        ("backup members", push(&[3, 9], uint(0))),
    ]
}

#[test]
fn a_file_that_breaks_a_rule_is_refused() -> TestResult {
    assert!(read_changed(&all(Vec::new()))?.is_ok());
    for (rule, change) in broken_file_rules().into_iter().chain(broken_backup_rules()) {
        let read = read_changed(&change)?.map(|_| ());
        assert_eq!(read, Err(expected_error(rule)), "{rule}");
    }
    for (rule, change) in broken_shared_rules() {
        let in_file: Change = Box::new(move |value: &mut Value| change(super::at(value, &[2])?));
        let read = read_changed(&in_file)?.map(|_| ());
        assert_eq!(read, Err(expected_error(rule)), "{rule}");
    }
    let mut trailing = vector_file()?.plaintext()?.to_vec();
    trailing.push(0);
    let read = open(&encrypt(0, &trailing)?).map(|_| ());
    assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding));
    Ok(())
}

#[test]
fn a_shared_part_alone_follows_the_same_rules() -> TestResult {
    let shared = encode_shared(&vector_file()?.shared);
    assert!(decode_shared(&shared).is_ok());
    for (rule, change) in broken_shared_rules() {
        let mut value = to_value(&shared)?;
        change(&mut value)?;
        let read = decode_shared(&to_bytes(&value)?).map(|_| ());
        assert_eq!(read, Err(expected_error(rule)), "{rule}");
    }
    Ok(())
}

fn pop(path: &'static [usize]) -> Change {
    Box::new(move |value| items(value, path)?.pop().map(drop).ok_or("no such item"))
}

/// The file itself, its magic and version, and every element of the shared
/// part, by its path from the root of `RKF1`, with one entry of each of the
/// three kinds in the log.
const SHARED_ELEMENTS: &[&[usize]] = &[
    &[],
    &[0],
    &[1],
    &[2],
    &[2, 0],
    &[2, 1],
    &[2, 2],
    &[2, 3],
    &[2, 4],
    &[2, 5],
    &[2, 5, 0],
    &[2, 5, 0, 0],
    &[2, 5, 0, 1],
    &[2, 5, 0, 2],
    &[2, 6],
    &[2, 6, 0],
    &[2, 6, 0, 0],
    &[2, 6, 0, 1],
    &[2, 6, 0, 2],
    &[2, 6, 0, 3],
    &[2, 6, 0, 4],
    &[2, 6, 0, 5],
    &[2, 6, 0, 6],
    &[2, 6, 0, 6, 0],
    &[2, 6, 0, 6, 1],
    &[2, 6, 0, 7],
    &[2, 6, 0, 8],
    &[2, 6, 1],
    &[2, 6, 1, 0],
    &[2, 6, 1, 1],
    &[2, 6, 1, 2],
    &[2, 6, 1, 3],
    &[2, 6, 1, 4],
    &[2, 6, 1, 4, 0],
    &[2, 6, 2],
    &[2, 6, 2, 0],
    &[2, 6, 2, 1],
    &[2, 6, 2, 2],
    &[2, 6, 2, 3],
    &[2, 6, 2, 4],
    &[2, 6, 2, 5],
    &[2, 6, 2, 6],
    &[2, 6, 2, 7],
    &[2, 7],
    &[2, 8],
];

/// Every element of the host part, likewise. The list of begun copies is empty
/// in the vector file, so its members have cases of their own.
const HOST_ELEMENTS: &[&[usize]] = &[
    &[3],
    &[3, 0],
    &[3, 0, 0],
    &[3, 0, 0, 0],
    &[3, 0, 0, 1],
    &[3, 0, 0, 2],
    &[3, 1],
    &[3, 1, 0],
    &[3, 2],
    &[3, 2, 0],
    &[3, 2, 1],
    &[3, 3],
    &[3, 4],
    &[3, 4, 0],
    &[3, 5],
    &[3, 5, 0],
    &[3, 5, 0, 0],
    &[3, 5, 0, 1],
    &[3, 6],
    &[3, 7],
    &[3, 7, 0],
    &[3, 7, 1],
    &[3, 8],
    &[3, 9],
    &[3, 9, 0],
    &[3, 9, 1],
];

#[test]
fn an_element_of_another_type_is_refused() -> TestResult {
    // No layout holds a text string, so it is of another type everywhere.
    let text = || Value::Text("x".to_owned());
    for path in SHARED_ELEMENTS.iter().chain(HOST_ELEMENTS) {
        let read = read_changed(&put(path, text()))?.map(|_| ());
        assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding), "{path:?}");
    }
    let note = |number, digest| Value::Array(vec![Value::Array(vec![number, digest])]);
    let members: [(&'static [usize], Value); 4] = [
        (&[2, 6, 2, 4], Value::Array(vec![text()])),
        (&[3, 3], Value::Array(vec![text()])),
        (&[3, 3], note(text(), bytes_of(1, 32))),
        (&[3, 3], note(uint(5), text())),
    ];
    for (path, value) in members {
        let read = read_changed(&put(path, value))?.map(|_| ());
        assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding), "{path:?}");
    }
    Ok(())
}

#[test]
fn short_content_is_refused() -> TestResult {
    let strings: [(&'static [usize], usize); 15] = [
        (&[2, 0], 3),
        (&[2, 3], 15),
        (&[2, 5, 0, 0], 15),
        (&[2, 5, 0, 2], 31),
        (&[2, 6, 0, 3], 15),
        (&[2, 6, 0, 4], 15),
        (&[2, 6, 0, 7], 31),
        (&[2, 6, 2, 5], 15),
        (&[2, 6, 2, 6], 31),
        (&[2, 8], 4),
        (&[3, 1, 0], 15),
        (&[3, 2, 1], 31),
        (&[3, 4, 0], 15),
        (&[3, 9, 0], 31),
        (&[3, 9, 1], 31),
    ];
    for (path, length) in strings {
        let read = read_changed(&put(path, bytes_of(1, length)))?.map(|_| ());
        assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding), "{path:?}");
    }
    let arrays: [&'static [usize]; 12] = [
        &[],
        &[2],
        &[2, 5, 0],
        &[2, 6, 0],
        &[2, 6, 0, 6],
        &[2, 6, 1],
        &[2, 6, 2],
        &[3],
        &[3, 2],
        &[3, 5, 0],
        &[3, 7],
        &[3, 9],
    ];
    for path in arrays {
        let read = read_changed(&pop(path))?.map(|_| ());
        assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding), "{path:?}");
    }
    let plaintext = vector_file()?.plaintext()?;
    let cut = &plaintext[..plaintext.len() - 1];
    let read = open(&encrypt(0, cut)?).map(|_| ());
    assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding));
    let mut trailing = encode_shared(&vector_file()?.shared).to_vec();
    trailing.push(0);
    let read = decode_shared(&trailing).map(|_| ());
    assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding));
    Ok(())
}

#[test]
fn a_broken_envelope_of_the_key_file_is_refused() -> TestResult {
    let sealed = vector_file()?.seal_with_nonce(&FILE_KEY, &file_nonce()?)?;
    let text = || Value::Text("x".to_owned());
    let encoding = ResidentErrorV1::InvalidEncoding;
    let cases: Vec<(Change, ResidentErrorV1)> = vec![
        (put(&[], text()), encoding),
        (put(&[0], text()), encoding),
        (put(&[1], text()), encoding),
        (put(&[2], text()), encoding),
        (put(&[2], uint(2)), ResidentErrorV1::InvalidField),
        (put(&[3], text()), encoding),
        (put(&[3], bytes_of(1, 11)), encoding),
        (put(&[4], text()), encoding),
        (put(&[4], bytes_of(1, 15)), ResidentErrorV1::InvalidField),
        (
            put(&[4], bytes_of(1, 16)),
            ResidentErrorV1::AuthenticationFailed,
        ),
        (pop(&[]), encoding),
        (push(&[], uint(0)), encoding),
    ];
    for (index, (change, error)) in cases.iter().enumerate() {
        let mut value = to_value(&sealed)?;
        change(&mut value)?;
        let read = open(&to_bytes(&value)?).map(|_| ());
        assert_eq!(read, Err(*error), "case {index}");
    }
    let mut trailing = sealed.clone();
    trailing.push(0);
    for bytes in [&sealed[..sealed.len() - 1], &trailing] {
        assert_eq!(open(bytes).map(|_| ()), Err(encoding));
    }
    Ok(())
}

#[test]
fn the_gateway_holds_person_data_keys() -> TestResult {
    let mut file = vector_file()?;
    file.shared.keys[0].role = ResidentRoleV1::PersonData;
    let read = open(&file.seal(&FILE_KEY)?)?;
    assert_eq!(read.shared.keys[0].role, ResidentRoleV1::PersonData);
    assert_eq!(ResidentRoleV1::PersonData.code(), 4);
    Ok(())
}

#[test]
fn what_the_rules_allow_is_accepted() -> TestResult {
    let no_backup: Change = all(vec![
        put(&[2, 8], Value::Null),
        put(&[3, 2], Value::Null),
        put(&[3, 4], Value::Array(Vec::new())),
        put(&[3, 6], Value::Bool(false)),
        put(&[3, 7], Value::Null),
        put(&[3, 9], Value::Null),
    ]);
    let accepted: Vec<Change> = vec![
        no_backup,
        put(&[2, 7], uint(0)),
        put(
            &[3, 3],
            Value::Array(vec![
                Value::Array(vec![uint(5), bytes_of(1, 32)]),
                Value::Array(vec![uint(5), bytes_of(2, 32)]),
            ]),
        ),
        put(&[3, 7], Value::Null),
        put(&[3, 8], Value::Bool(true)),
        all(vec![
            put(&[3, 7], Value::Null),
            put(&[3, 8], Value::Bool(true)),
        ]),
        put(&[3, 6], Value::Bool(false)),
        put(&[2, 5, 0, 1], uint(4)),
        put(&[2, 6, 0, 5], Value::Null),
        put(&[2, 6, 0, 8], uint(1)),
        put(&[2, 6, 2, 7], uint(1)),
    ];
    for (index, change) in accepted.iter().enumerate() {
        assert!(read_changed(change)?.is_ok(), "case {index}");
    }
    Ok(())
}

#[test]
fn the_inference_service_holds_provenance_keys_and_retention_entries() -> TestResult {
    let mut file = vector_file()?;
    file.shared.holder = ResidentHolderV1::Inference;
    for entry in &mut file.shared.keys {
        entry.role = ResidentRoleV1::Provenance;
    }
    file.host.kept_out_keys[0].role = ResidentRoleV1::Provenance;
    file.shared.log = vec![vector_file()?.shared.log[1].clone()];
    file.host.first_held.remove(0);
    let sealed = file.seal(&FILE_KEY)?;
    assert!(ResidentKeyFileV1::open(&sealed, &FILE_KEY, ResidentHolderV1::Inference).is_ok());
    for index in [0, 2] {
        let mut other = file.clone();
        other
            .shared
            .log
            .push(vector_file()?.shared.log[index].clone());
        assert_eq!(
            other.seal(&FILE_KEY),
            Err(ResidentErrorV1::InvalidField),
            "entry {index}"
        );
    }
    Ok(())
}

#[test]
fn the_inference_service_holds_no_other_keys() -> TestResult {
    let mut file = vector_file()?;
    file.shared.holder = ResidentHolderV1::Inference;
    file.shared.log.clear();
    file.host.first_held.clear();
    for entry in &mut file.shared.keys {
        entry.role = ResidentRoleV1::Provenance;
    }
    file.host.kept_out_keys[0].role = ResidentRoleV1::Provenance;
    assert!(file.seal(&FILE_KEY).is_ok());

    let mut shared_speech = file.clone();
    shared_speech.shared.keys[0].role = ResidentRoleV1::RoomSpeech;
    let mut kept_out_speech = file;
    kept_out_speech.host.kept_out_keys[0].role = ResidentRoleV1::RoomSpeech;
    for other in [shared_speech, kept_out_speech] {
        assert_eq!(other.seal(&FILE_KEY), Err(ResidentErrorV1::InvalidField));
    }
    Ok(())
}

#[test]
fn the_dropped_number_stays_below_the_file_number() -> TestResult {
    let mut file = vector_file()?;
    file.shared.log.clear();
    file.host.first_held.clear();
    file.shared.dropped_through = 4;
    assert!(file.seal(&FILE_KEY).is_ok());
    file.shared.dropped_through = 5;
    assert_eq!(file.seal(&FILE_KEY), Err(ResidentErrorV1::InvalidField));
    Ok(())
}

#[test]
fn the_check_code_is_not_shown() -> TestResult {
    let shown = format!("{:?}", vector_file()?.shared);
    assert!(
        shown.contains("check_code: Some(\"<redacted>\")"),
        "{shown}"
    );
    assert!(!shown.contains("[1, 2, 3, 4, 5]"), "{shown}");
    Ok(())
}

#[test]
fn one_erasure_may_be_logged_in_several_steps() -> TestResult {
    let mut file = vector_file()?;
    let step = |number, key_ids| -> Result<ResidentLogEntryV1, ResidentErrorV1> {
        let mut entry = vector_file()?.shared.log[2].clone();
        entry.number = number;
        if let ResidentDeletionV1::Erasure { key_ids: keys, .. } = &mut entry.deletion {
            *keys = key_ids;
        }
        Ok(entry)
    };
    file.shared.log = vec![
        step(2, Vec::new())?,
        step(3, vec![[1; 16]])?,
        step(4, vec![[2; 16], [3; 16]])?,
    ];
    file.host.first_held.clear();
    let read = open(&file.seal(&FILE_KEY)?)?;
    assert_eq!(read.shared.log, file.shared.log);
    Ok(())
}

#[test]
fn the_counted_length_reserves_one_note_for_each_unnoted_number() -> TestResult {
    let mut file = vector_file()?;
    assert_eq!(file.counted_len(), file.encoded_len());
    file.host.first_held.clear();
    assert_eq!(file.counted_len(), file.encoded_len() + 38);

    let entry = file.shared.log[0].clone();
    file.shared.log = [2, 3, 3, 4, 5, 5, 5]
        .map(|number| ResidentLogEntryV1 {
            number,
            ..entry.clone()
        })
        .to_vec();
    // The noted numbers, and how many log numbers are left without a note.
    let cases: [(&[u64], usize); 6] = [
        (&[], 4),
        (&[2], 3),
        (&[5], 3),
        (&[2, 3], 2),
        (&[2, 3, 5], 1),
        (&[2, 3, 4, 5], 0),
    ];
    for (noted, unnoted) in cases {
        file.host.first_held = noted
            .iter()
            .map(|&number| ResidentFirstHeldV1 {
                number,
                time: WallTime::from_micros(T),
            })
            .collect();
        let expected = file.encoded_len() + 19 * unnoted;
        assert_eq!(file.counted_len(), expected, "{noted:?}");
    }
    Ok(())
}

fn numbered_key(index: usize, role: ResidentRoleV1) -> Result<ResidentKeyEntryV1, ResidentErrorV1> {
    let mut id = [1; 16];
    id[8..].copy_from_slice(&(index as u64).to_be_bytes());
    ResidentKeyV1::new(id, [2; 32]).map(|key| ResidentKeyEntryV1 { role, key })
}

#[test]
fn a_file_holds_at_most_65536_keys() -> TestResult {
    let mut file = vector_file()?;
    file.host.handed_out.clear();
    file.host.held_keys.clear();
    file.shared.keys = (0..MAX_RESIDENT_KEYS - 1)
        .map(|index| numbered_key(index, ResidentRoleV1::Memory))
        .collect::<Result<_, _>>()?;
    assert!(open(&file.seal(&FILE_KEY)?).is_ok());
    file.host
        .kept_out_keys
        .push(numbered_key(MAX_RESIDENT_KEYS, ResidentRoleV1::Memory)?);
    assert_eq!(file.seal(&FILE_KEY), Err(ResidentErrorV1::InvalidField));

    file.shared
        .keys
        .push(numbered_key(MAX_RESIDENT_KEYS - 1, ResidentRoleV1::Memory)?);
    assert!(decode_shared(&encode_shared(&file.shared)).is_ok());
    file.shared
        .keys
        .push(numbered_key(MAX_RESIDENT_KEYS + 1, ResidentRoleV1::Memory)?);
    assert!(matches!(
        decode_shared(&encode_shared(&file.shared)),
        Err(ResidentErrorV1::InvalidField)
    ));

    // Keys kept out of copies count against the same limit.
    file.shared.keys.clear();
    file.host.kept_out_keys = (0..=MAX_RESIDENT_KEYS)
        .map(|index| numbered_key(index, ResidentRoleV1::Memory))
        .collect::<Result<_, _>>()?;
    assert_eq!(file.seal(&FILE_KEY), Err(ResidentErrorV1::InvalidField));
    Ok(())
}

/// Adds notes of begun copies, 36 bytes each, and retention keys, 17 bytes
/// each, that fill the file to `length` bytes. The fixed part of the log entry
/// that holds the keys comes on top.
fn file_of_length(length: usize) -> Result<ResidentKeyFileV1, Box<dyn std::error::Error>> {
    let note = |index: usize| {
        let mut digest = [1; 32];
        digest[..8].copy_from_slice(&(index as u64).to_be_bytes());
        ResidentCopyNoteV1 { number: 5, digest }
    };
    let id = |index: usize| {
        let mut id = [1; 16];
        id[..8].copy_from_slice(&(index as u64).to_be_bytes());
        id
    };
    let mut file = vector_file()?;
    // Past 65,535 notes the array head no longer grows.
    file.host.begun_copies = (0..70_000).map(note).collect();
    let base = file.encoded_len();
    let notes = (length - base) / 36 - 40;
    let gap = length - base - 36 * notes;
    // 36 is 2 more than a multiple of 17, so some count below 17 fits.
    let (extra, keys) = (0..17)
        .find_map(|extra| {
            let left = gap - 36 * extra;
            // Above 23 ids the array head stays one length.
            (41..=200)
                .find(|keys| 17 * keys == left)
                .map(|keys| (extra, keys))
        })
        .ok_or("no filling fits")?;
    file.host
        .begun_copies
        .extend((70_000..70_000 + notes + extra).map(note));
    file.shared.log.push(ResidentLogEntryV1 {
        number: 4,
        time: WallTime::from_micros(T),
        deletion: ResidentDeletionV1::RetentionEnded {
            room: pos_core::EntityId::from_ulid(super::ulid(0x55)),
            key_ids: (0..keys).map(id).collect(),
        },
    });
    Ok(file)
}

#[test]
fn a_file_longer_than_64_mib_is_neither_written_nor_read() -> TestResult {
    // The added entry has a fixed part; measure it once and take it off.
    let probe = file_of_length(4 << 20)?;
    let fixed = probe.encoded_len() - (4 << 20);
    let at_limit = file_of_length(MAX_RESIDENT_KEY_FILE_BYTES - fixed)?;
    assert_eq!(at_limit.encoded_len(), MAX_RESIDENT_KEY_FILE_BYTES);
    let sealed = at_limit.seal(&FILE_KEY)?;
    assert_eq!(sealed.len(), MAX_RESIDENT_KEY_FILE_BYTES);
    assert!(open(&sealed).is_ok());

    let above = file_of_length(MAX_RESIDENT_KEY_FILE_BYTES + 1 - fixed)?;
    assert_eq!(above.encoded_len(), MAX_RESIDENT_KEY_FILE_BYTES + 1);
    assert_eq!(above.seal(&FILE_KEY), Err(ResidentErrorV1::BoundsExceeded));

    for (length, error) in [
        (
            MAX_RESIDENT_KEY_FILE_BYTES,
            ResidentErrorV1::InvalidEncoding,
        ),
        (
            MAX_RESIDENT_KEY_FILE_BYTES + 1,
            ResidentErrorV1::BoundsExceeded,
        ),
    ] {
        assert_eq!(open(&vec![0; length]).map(|_| ()), Err(error));
    }
    Ok(())
}
