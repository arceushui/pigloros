use super::*;
use crate::resident::authorization::{
    resident_log_entry_authorization, resident_lost_key_authorization,
};
use crate::resident::key_file::unnumbered_entry;

const LOG_ENTRY_BYTES: &str = "871b000665172898800203506666666666666666666666666666666681507a7a\
    7a7a7a7a7a7a7a7a7a7a7a7a7a7a50bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb58200d1441251bad59080c1b3b33\
    f1a6210a41ece4d651a1d967463b5de2423cc0b500";
const LOG_ENTRY_DIGEST: &str = "6cee538ee78d3c62e0ae4f6626830126d2128531e3edf87c3f3529239c0b64f4";
const LOST_KEY_DIGEST: &str = "f84e3d1998f35b0ecaafa2e8e255f18dee52b6ed16e4d6eaf8835f53430649bf";

/// The entry of the published test values, under any number.
fn naming(number: u64) -> ResidentLogEntryV1 {
    ResidentLogEntryV1 {
        number,
        time: WallTime::from_micros(T + 2),
        deletion: ResidentDeletionV1::Erasure {
            person: EntityId::from_ulid(ulid(0x66)),
            key_ids: vec![[0x7a; 16]],
            erasure_id: ulid(0xbb),
            request_digest: ErasureReferenceV1::from_digest(array(REQUEST_DIGEST)),
            class: ResidentErasureClassV1::PrivateSubjectData,
        },
    }
}

#[test]
fn a_named_key_has_the_digest_of_its_entry_without_the_number() {
    let digest = Some(Hash::from_bytes(array(LOG_ENTRY_DIGEST)));
    for number in [3, 900] {
        let entry = naming(number);
        assert_eq!(unnumbered_entry(&entry).as_slice(), hex(LOG_ENTRY_BYTES));
        assert_eq!(resident_log_entry_authorization(&entry), digest);
    }
}

#[test]
fn only_an_erasure_entry_has_a_digest() {
    for entry in vector_log() {
        let erasure = matches!(entry.deletion, ResidentDeletionV1::Erasure { .. });
        assert_eq!(resident_log_entry_authorization(&entry).is_some(), erasure);
    }
}

#[test]
fn a_lost_key_has_the_digest_of_its_id_person_and_epoch() {
    let person = EntityId::from_ulid(ulid(0x66));
    let digest = Hash::from_bytes(array(LOST_KEY_DIGEST));
    assert_eq!(
        resident_lost_key_authorization([0x7a; 16], person, 1),
        digest
    );
    assert_ne!(
        resident_lost_key_authorization([0x7a; 16], person, 2),
        digest
    );
    assert_ne!(
        resident_lost_key_authorization([0x7b; 16], person, 1),
        digest
    );
}
