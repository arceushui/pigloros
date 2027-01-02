use super::{array, hex, repeat, resident_key, swap, to_bytes, to_value, uint, TestResult};
use crate::resident::keys::ResidentKeyV1;
use crate::resident::record::{
    content_key, info, open_resident_record_v1, resident_record_keys_v1, seal_resident_record_v1,
    seal_with_entropy, seal_with_salt, ResidentRecordContextV1, MAX_RESIDENT_RECORD_BYTES,
};
use crate::resident::ResidentErrorV1;
use ciborium::Value;
use pos_core::ResidentRoleV1;

const ONE_KEY_RECORD: &str = "
    8844525352310101487265636f72642d310181501111111111111111111111111111
    11115820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d
    1e1f55f701f42c6923c8d83873c69fac586a8192814c836a";
const ONE_KEY_INFO: &str = "
    0000001a5069676c6f724f532e5265736964656e745265636f72642e7631
    00000001010000001011111111111111111111111111111111";
const ONE_KEY_SECRET: &str = "
    28f70fe4522176064a84b753a9fa8c6397468c0f7bba38708f91d4837f32e1ce
    b63af2aaec60894ef2aa9cb3";
const ONE_KEY_DIGEST_KEY: &str = "e6ac02d7a731c3cf4a1ed2fa77f8b8e7f580137e3ea6bfe0e442aef3851e0b5f";
const THREE_KEY_RECORD: &str = "
    8844525352310101487265636f72642d310283501111111111111111111111111111
    11115022222222222222222222222222222222503333333333333333333333333333
    33335820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d
    1e1f552e935cb84a883041740c45381ce269c3a5fe0a3018";
const THREE_KEY_SECRET: &str = "
    4170539525720527f829fe702f5ca184de3a2bf1791ff718b05b93c54d669d66
    0e11c3b66016d3543600dbf3";
const THREE_KEY_DIGEST_KEY: &str =
    "4cc9aba96c06083f1f97fb9aa4e3bbf01abacc1e598434555c3a47f690a5f85f";

const fn context(role: ResidentRoleV1) -> ResidentRecordContextV1<'static> {
    ResidentRecordContextV1 {
        record_type: 1,
        record_id: b"record-1",
        role,
    }
}

fn one_key() -> Result<Vec<ResidentKeyV1>, ResidentErrorV1> {
    Ok(vec![resident_key(0x11, 0xa1)?])
}

fn three_keys() -> Result<Vec<ResidentKeyV1>, ResidentErrorV1> {
    Ok(vec![
        resident_key(0x33, 0xa3)?,
        resident_key(0x11, 0xa1)?,
        resident_key(0x22, 0xa2)?,
    ])
}

fn salt() -> [u8; 32] {
    super::counting_bytes()
}

#[test]
fn records_match_the_published_vectors() -> TestResult {
    let one = (
        one_key()?,
        ResidentRoleV1::RoomSpeech,
        ONE_KEY_RECORD,
        ONE_KEY_SECRET,
        ONE_KEY_DIGEST_KEY,
        92,
    );
    let three = (
        three_keys()?,
        ResidentRoleV1::PersonSpeech,
        THREE_KEY_RECORD,
        THREE_KEY_SECRET,
        THREE_KEY_DIGEST_KEY,
        126,
    );
    for (keys, role, record, secret, digest_key, length) in [one, three] {
        let sealed = seal_with_salt(context(role), &keys, &salt(), b"hello")?;
        assert_eq!(sealed.bytes, hex(record));
        assert_eq!(sealed.bytes.len(), length);
        assert_eq!(*sealed.digest_key, array::<32>(digest_key));
        let opened = open_resident_record_v1(&hex(record), context(role), &keys)?;
        assert_eq!(opened.plaintext.as_slice(), b"hello");
        assert_eq!(*opened.digest_key, array::<32>(digest_key));

        let mut sorted: Vec<&ResidentKeyV1> = keys.iter().collect();
        sorted.sort_by_key(|key| key.id());
        let ids: Vec<[u8; 16]> = sorted.iter().map(|key| key.id()).collect();
        let (key, nonce) = content_key(&sorted, role, &ids, &salt())?;
        assert_eq!([key.as_slice(), &nonce].concat(), hex(secret));
    }
    assert_eq!(
        info(
            "PiglorOS.ResidentRecord.v1",
            ResidentRoleV1::RoomSpeech,
            &[[0x11; 16]]
        ),
        hex(ONE_KEY_INFO)
    );
    Ok(())
}

#[test]
fn every_changed_byte_of_a_record_is_refused() -> TestResult {
    for (keys, role, record) in [
        (one_key()?, ResidentRoleV1::RoomSpeech, ONE_KEY_RECORD),
        (
            three_keys()?,
            ResidentRoleV1::PersonSpeech,
            THREE_KEY_RECORD,
        ),
    ] {
        let original = hex(record);
        for index in 0..original.len() {
            for change in 1..=u8::MAX {
                let mut changed = original.clone();
                changed[index] ^= change;
                let read = open_resident_record_v1(&changed, context(role), &keys).map(|_| ());
                // The salt, the ciphertext and the tag.
                let length = original.len();
                if (length - 54..length - 22).contains(&index) || index >= length - 21 {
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
    }
    Ok(())
}

#[test]
fn a_record_cannot_stand_in_for_another() -> TestResult {
    let keys = three_keys()?;
    let role = ResidentRoleV1::PersonSpeech;
    let record = hex(THREE_KEY_RECORD);
    let open = |context: ResidentRecordContextV1<'_>, keys: &[ResidentKeyV1]| {
        open_resident_record_v1(&record, context, keys).map(|_| ())
    };
    let mut other_type = context(role);
    other_type.record_type = 2;
    let mut other_id = context(role);
    other_id.record_id = b"record-2";
    for other in [other_type, other_id, context(ResidentRoleV1::Memory)] {
        assert_eq!(open(other, &keys), Err(ResidentErrorV1::ContextMismatch));
    }
    assert_eq!(
        open(context(role), &keys[..2]),
        Err(ResidentErrorV1::ContextMismatch)
    );
    let mut renamed = keys.clone();
    renamed[0] = resident_key(0x44, 0xa3)?;
    assert_eq!(
        open(context(role), &renamed),
        Err(ResidentErrorV1::ContextMismatch)
    );
    let mut rekeyed = keys;
    rekeyed[0] = resident_key(0x33, 0xa4)?;
    assert_eq!(
        open(context(role), &rekeyed),
        Err(ResidentErrorV1::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn a_record_that_breaks_a_rule_is_not_read() -> TestResult {
    let keys = three_keys()?;
    let role = ResidentRoleV1::PersonSpeech;
    let refused = |change: super::Change| -> Result<_, Box<dyn std::error::Error>> {
        let mut value = to_value(&hex(THREE_KEY_RECORD))?;
        change(&mut value)?;
        Ok(open_resident_record_v1(&to_bytes(&value)?, context(role), &keys).map(|_| ()))
    };
    for change in [
        swap(&[5], 0, 1),
        repeat(&[5], 0),
        super::put(&[5, 0], super::bytes_of(0, 16)),
        super::put(&[2], uint(0)),
        super::put(&[2], uint(65_536)),
        super::put(&[3], Value::Bytes(Vec::new())),
        super::put(&[4], uint(4)),
        super::put(&[4], uint(5)),
        super::put(&[4], uint(1)),
        super::put(&[5], Value::Array(Vec::new())),
        super::put(&[7], super::bytes_of(0, 15)),
    ] {
        assert_eq!(refused(change)?, Err(ResidentErrorV1::InvalidField));
    }
    for change in [
        super::put(&[0], Value::Bytes(b"RSR2".to_vec())),
        super::put(&[1], uint(2)),
        super::push(&[], uint(0)),
    ] {
        assert_eq!(refused(change)?, Err(ResidentErrorV1::InvalidEncoding));
    }
    let ids = (1..=65).map(|id| super::bytes_of(id, 16)).collect();
    for change in [
        super::put(&[3], super::bytes_of(1, 65)),
        super::put(&[5], Value::Array(ids)),
    ] {
        assert_eq!(refused(change)?, Err(ResidentErrorV1::BoundsExceeded));
    }
    let mut trailing = hex(THREE_KEY_RECORD);
    trailing.push(0);
    let read = open_resident_record_v1(&trailing, context(role), &keys).map(|_| ());
    assert_eq!(read, Err(ResidentErrorV1::InvalidEncoding));
    Ok(())
}

#[test]
fn a_record_names_its_role_and_keys() -> TestResult {
    let ids = vec![[0x11; 16], [0x22; 16], [0x33; 16]];
    assert_eq!(
        resident_record_keys_v1(&hex(THREE_KEY_RECORD)),
        Ok((ResidentRoleV1::PersonSpeech, ids))
    );
    let mut trailing = hex(THREE_KEY_RECORD);
    trailing.push(0);
    assert_eq!(
        resident_record_keys_v1(&trailing),
        Err(ResidentErrorV1::InvalidEncoding)
    );
    assert_eq!(
        resident_record_keys_v1(&vec![0; MAX_RESIDENT_RECORD_BYTES + 1]),
        Err(ResidentErrorV1::BoundsExceeded)
    );
    Ok(())
}

#[test]
fn sealing_applies_the_rules_of_reading() -> TestResult {
    let keys = three_keys()?;
    let seal = |context: ResidentRecordContextV1<'_>, keys: &[ResidentKeyV1]| {
        seal_resident_record_v1(context, keys, b"x").map(|sealed| sealed.bytes.len())
    };
    let role = ResidentRoleV1::PersonSpeech;
    let mut zero_type = context(role);
    zero_type.record_type = 0;
    let mut empty_id = context(role);
    empty_id.record_id = b"";
    let long = [7; 65];
    let mut long_id = context(role);
    long_id.record_id = &long;
    let refused = Err(ResidentErrorV1::InvalidField);
    for other in [zero_type, empty_id, long_id] {
        assert_eq!(seal(other, &keys), refused);
    }
    long_id.record_id = &long[..64];
    assert!(seal(long_id, &keys).is_ok());

    let mut last_type = context(role);
    last_type.record_type = u16::MAX;
    let sealed = seal_resident_record_v1(last_type, &keys, b"x")?;
    assert!(open_resident_record_v1(&sealed.bytes, last_type, &keys).is_ok());

    assert_eq!(seal(context(role), &[]), refused);
    for single in [ResidentRoleV1::Provenance, ResidentRoleV1::RoomSpeech] {
        assert!(seal(context(single), &keys[..1]).is_ok());
        assert_eq!(seal(context(single), &keys[..2]), refused);
    }
    assert_eq!(
        seal(context(ResidentRoleV1::PersonData), &keys[..1]),
        refused
    );
    let twice = [keys[0].clone(), keys[0].clone()];
    assert_eq!(seal(context(role), &twice), refused);

    let many = (1..=65)
        .map(|index| ResidentKeyV1::new([index; 16], [index; 32]))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(seal(context(ResidentRoleV1::Memory), &many[..64]).is_ok());
    assert_eq!(seal(context(ResidentRoleV1::Memory), &many), refused);
    Ok(())
}

#[test]
fn a_record_is_at_most_256_kib() -> TestResult {
    let keys = one_key()?;
    let role = ResidentRoleV1::RoomSpeech;
    let seal = |length| seal_resident_record_v1(context(role), &keys, &vec![0; length]);
    let overhead = seal(65_536)?.bytes.len() - 65_536;
    let largest = MAX_RESIDENT_RECORD_BYTES - overhead;
    let sealed = seal(largest)?;
    assert_eq!(sealed.bytes.len(), MAX_RESIDENT_RECORD_BYTES);
    assert!(open_resident_record_v1(&sealed.bytes, context(role), &keys).is_ok());
    assert!(matches!(
        seal(largest + 1),
        Err(ResidentErrorV1::BoundsExceeded)
    ));
    for (length, error) in [
        (MAX_RESIDENT_RECORD_BYTES, ResidentErrorV1::InvalidEncoding),
        (
            MAX_RESIDENT_RECORD_BYTES + 1,
            ResidentErrorV1::BoundsExceeded,
        ),
    ] {
        let zeros = vec![0; length];
        let opened = open_resident_record_v1(&zeros, context(role), &keys);
        assert_eq!(opened.map(|_| ()), Err(error));
    }
    Ok(())
}

#[test]
fn each_record_draws_its_own_salt() -> TestResult {
    let keys = one_key()?;
    let role = ResidentRoleV1::RoomSpeech;
    let first = seal_resident_record_v1(context(role), &keys, b"hello")?;
    let second = seal_resident_record_v1(context(role), &keys, b"hello")?;
    assert_ne!(first.bytes, second.bytes);
    assert_ne!(*first.digest_key, *second.digest_key);
    let opened = open_resident_record_v1(&first.bytes, context(role), &keys)?;
    assert_eq!(*opened.digest_key, *first.digest_key);
    let failed = seal_with_entropy(context(role), &keys, b"hello", |_| {
        Err(getrandom::Error::UNSUPPORTED)
    });
    assert!(matches!(failed, Err(ResidentErrorV1::EntropyUnavailable)));
    Ok(())
}

#[test]
fn a_resident_key_shows_its_id_and_digest_but_not_its_bytes() -> TestResult {
    let key = resident_key(0x11, 0xa1)?;
    assert_eq!(key.id(), [0x11; 16]);
    assert_eq!(
        key.material_digest(),
        crate::key_roles::key_material_digest(&[0xa1; 32])
    );
    assert_eq!(format!("{key:?}"), "ResidentKeyV1(<redacted>)");
    assert_eq!(
        ResidentKeyV1::new([0; 16], [1; 32]).map(|_| ()),
        Err(ResidentErrorV1::InvalidField)
    );
    Ok(())
}
