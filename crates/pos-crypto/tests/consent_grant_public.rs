use ciborium::Value;
use pos_core::{ConsentGrantPolicyV1, EntityId};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
    ConsentGrantErrorV1, ConsentGrantPayloadV1, ConsentPurposeCiphertextV1,
    CONSENT_GRANTED_V1_EVENT_TYPE, MAX_CONSENT_GRANT_BYTES,
};
use pos_crypto::person_record::PersonRecordErrorV1;
use pos_crypto::subject_ciphertext::{
    SubjectCiphertextErrorV1, SubjectCiphertextV1, SubjectCiphertextV2,
};
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CIPHERTEXT: &str = concat!(
    "9044534443310178287375626a6563743a3030303130323033303430353036303730",
    "38303930613062306330643065306650000102030405060708090a0b0c0d0e0f00",
    "010150202122232425262728292a2b2c2d2e2f0150303132333435363738393a3b",
    "3c3d3e3f72636f6e73656e742e6772616e7465642e76310167707572706f736558",
    "2029912e16e26659a32c9cbe72ad2faee631968da84ca4b992240d8542ed0876c9",
    "4c00000000000000000000000155ce7d381b6e03fcbcf76cc067b39356cdf25044",
    "a214",
);
/// The same context and field as [`CIPHERTEXT`] in the `SDC2` layout, which
/// has a salt where `SDC1` has a counter.
const PERSON_CIPHERTEXT: &str = concat!(
    "9044534443320278287375626a6563743a3030303130323033303430353036303730",
    "38303930613062306330643065306650000102030405060708090a0b0c0d0e0f0001",
    "0150202122232425262728292a2b2c2d2e2f0150303132333435363738393a3b3c3d",
    "3e3f72636f6e73656e742e6772616e7465642e76310167707572706f736558202991",
    "2e16e26659a32c9cbe72ad2faee631968da84ca4b992240d8542ed0876c958206061",
    "62636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f55ce7d38",
    "1b6e03fcbcf76cc067b39356cdf25044a214",
);
const HEADER: &str = concat!(
    "8c44434756310150000102030405060708090a0b0c0d0e0f50101112131415161718",
    "191a1b1c1d1e1f5820475f23ebef0a90c913df736d1dcded89772b09624ebc485f",
    "676de429730fe00c0101f4f4000001",
);
const PURPOSE_DIGEST: [u8; 32] = [
    0x47, 0x5f, 0x23, 0xeb, 0xef, 0x0a, 0x90, 0xc9, 0x13, 0xdf, 0x73, 0x6d, 0x1d, 0xcd, 0xed, 0x89,
    0x77, 0x2b, 0x09, 0x62, 0x4e, 0xbc, 0x48, 0x5f, 0x67, 0x6d, 0xe4, 0x29, 0x73, 0x0f, 0xe0, 0x0c,
];

fn hex(value: &str) -> TestResult<Vec<u8>> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn encode(values: &[Value]) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(values, &mut bytes)?;
    Ok(bytes)
}

fn outer() -> TestResult<Vec<Value>> {
    let mut values: Vec<Value> = ciborium::de::from_reader(hex(HEADER)?.as_slice())?;
    values.insert(5, Value::Bytes(hex(CIPHERTEXT)?));
    Ok(values)
}

fn inner() -> TestResult<Vec<Value>> {
    Ok(ciborium::de::from_reader(hex(CIPHERTEXT)?.as_slice())?)
}

fn owner(ciphertext: &[u8]) -> TestResult<ConsentPurposeCiphertextV1> {
    let ciphertext = SubjectCiphertextV1::from_bytes(ciphertext)?;
    Ok(ConsentPurposeCiphertextV1::Owner(ciphertext))
}

fn person(ciphertext: &[u8]) -> TestResult<ConsentPurposeCiphertextV1> {
    let ciphertext = SubjectCiphertextV2::from_bytes(ciphertext)?;
    Ok(ConsentPurposeCiphertextV1::Person(ciphertext))
}

fn person_inner() -> TestResult<Vec<Value>> {
    Ok(ciborium::de::from_reader(
        hex(PERSON_CIPHERTEXT)?.as_slice(),
    )?)
}

const fn policy() -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: EntityId::from_ulid(Ulid::from_bytes([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ])),
        grantee_id: EntityId::from_ulid(Ulid::from_bytes([
            16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        ])),
        purpose_digest: PURPOSE_DIGEST,
        modalities: 1,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 0,
        expiry_secs: 0,
        grant_seq: 1,
    }
}

#[test]
fn accepted_vector_preserves_all_clear_policy_without_keys() -> TestResult {
    let policy = policy();
    let ciphertext = SubjectCiphertextV1::from_bytes(&hex(CIPHERTEXT)?)?;
    let purpose = ConsentPurposeCiphertextV1::Owner(ciphertext.clone());
    let payload = ConsentGrantPayloadV1::new(policy, purpose.clone())?;
    assert_eq!(payload.as_bytes(), encode(&outer()?)?);
    assert_eq!(payload.public_header(), hex(HEADER)?);
    assert_eq!(consent_policy_public_header(&policy)?, hex(HEADER)?);
    assert_eq!(payload.policy(), &policy);
    assert_eq!(payload.encrypted_purpose(), &purpose);
    assert_eq!(ciphertext.event_type(), CONSENT_GRANTED_V1_EVENT_TYPE);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(payload.as_bytes())?,
        payload
    );
    assert_eq!(payload.clone(), payload);
    assert!(!format!("{payload:?}").is_empty());
    Ok(())
}

#[test]
fn accepted_vector_carries_the_person_key_purpose_form() -> TestResult {
    let policy = policy();
    let purpose = person(&hex(PERSON_CIPHERTEXT)?)?;
    let payload = ConsentGrantPayloadV1::new(policy, purpose.clone())?;
    let mut values = outer()?;
    values[5] = Value::Bytes(hex(PERSON_CIPHERTEXT)?);
    assert_eq!(payload.as_bytes(), encode(&values)?);
    assert_eq!(payload.public_header(), hex(HEADER)?);
    assert_eq!(payload.encrypted_purpose(), &purpose);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(payload.as_bytes())?,
        payload
    );
    let ciphertext = SubjectCiphertextV2::from_bytes(&hex(PERSON_CIPHERTEXT)?)?;
    let owner = SubjectCiphertextV1::from_bytes(&hex(CIPHERTEXT)?)?;
    assert_eq!(ciphertext.subject_id(), owner.subject_id());
    assert_eq!(ciphertext.epoch(), owner.epoch());
    assert_eq!(ciphertext.key_use(), owner.key_use());
    assert_eq!(ciphertext.origin_timeline_id(), owner.origin_timeline_id());
    assert_eq!(ciphertext.origin_logical_seq(), owner.origin_logical_seq());
    assert_eq!(ciphertext.event_id(), owner.event_id());
    assert_eq!(ciphertext.event_type(), CONSENT_GRANTED_V1_EVENT_TYPE);
    assert_eq!(ciphertext.schema_version(), 1);
    assert_eq!(ciphertext.field_tag(), "purpose");
    assert_eq!(ciphertext.ciphertext_and_tag(), owner.ciphertext_and_tag());
    Ok(())
}

#[test]
fn rejects_the_same_substitutions_of_the_person_key_purpose_form() -> TestResult {
    for (index, value) in [
        (6, Value::Integer(0.into())),
        (8, Value::Integer(2.into())),
        (10, Value::Text("subject.data.v1".into())),
        (11, Value::Integer(2.into())),
        (12, Value::Text("other".into())),
        (15, Value::Bytes(vec![0; 16])),
    ] {
        let mut values = person_inner()?;
        values[index] = value;
        assert_eq!(
            ConsentGrantPayloadV1::new(policy(), person(&encode(&values)?)?),
            Err(ConsentGrantErrorV1::InvalidPolicy),
            "field {index}"
        );
    }
    let bad_subject = ConsentGrantPolicyV1 {
        subject_id: policy().grantee_id,
        ..policy()
    };
    assert_eq!(
        ConsentGrantPayloadV1::new(bad_subject, person(&hex(PERSON_CIPHERTEXT)?)?),
        Err(ConsentGrantErrorV1::InvalidPolicy)
    );
    let mut values = person_inner()?;
    values[15] = Value::Bytes(vec![0; 128 + 2 + 16 + 1]);
    assert_eq!(
        ConsentGrantPayloadV1::new(policy(), person(&encode(&values)?)?),
        Err(ConsentGrantErrorV1::BoundsExceeded)
    );
    let mut truncated = outer()?;
    let mut nested = hex(PERSON_CIPHERTEXT)?;
    nested.pop();
    truncated[5] = Value::Bytes(nested);
    assert!(matches!(
        ConsentGrantPayloadV1::from_bytes(&encode(&truncated)?),
        Err(ConsentGrantErrorV1::PersonCiphertext(
            PersonRecordErrorV1::InvalidEncoding { .. }
        ))
    ));
    Ok(())
}

#[test]
fn permits_v1_policy_extremes_without_changing_session_or_expiry_semantics() -> TestResult {
    let mut values = outer()?;
    values[6] = Value::Integer(15.into());
    values[7] = Value::Integer(0.into());
    values[8] = Value::Bool(true);
    values[9] = Value::Bool(true);
    values[10] = Value::Integer(u16::MAX.into());
    values[11] = Value::Integer(u32::MAX.into());
    let payload = ConsentGrantPayloadV1::from_bytes(&encode(&values)?)?;
    let expected = ConsentGrantPolicyV1 {
        modalities: 15,
        min_geo_resolution: 0,
        fork_permitted: true,
        export_permitted: true,
        retention_days: u16::MAX,
        expiry_secs: u32::MAX,
        ..policy()
    };
    assert_eq!(payload.policy(), &expected);
    values.remove(5);
    assert_eq!(payload.public_header(), encode(&values)?);
    assert_eq!(consent_policy_public_header(&expected)?, encode(&values)?);
    let mut no_modalities = outer()?;
    no_modalities[6] = Value::Integer(0.into());
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&encode(&no_modalities)?)?
            .policy()
            .modalities,
        0
    );
    Ok(())
}

#[test]
fn rejects_every_invalid_clear_policy_and_numeric_overflow() -> TestResult {
    let original = outer()?;
    for (index, value) in [
        (0, Value::Bytes(b"CGV2".to_vec())),
        (1, Value::Integer(2.into())),
        (2, Value::Bytes(vec![0; 16])),
        (3, Value::Bytes(vec![0; 16])),
        (4, Value::Bytes(vec![0; 31])),
        (4, Value::Bytes(vec![0; 33])),
        (6, Value::Integer(16.into())),
        (6, Value::Integer(256.into())),
        (7, Value::Integer(2.into())),
        (7, Value::Integer(256.into())),
        (10, Value::Integer(65_536.into())),
        (11, Value::Integer(0x1_0000_0000_u64.into())),
        (12, Value::Integer(0.into())),
        (12, Value::Integer(2.into())),
        (2, Value::Bytes(vec![1; 16])),
    ] {
        let mut values = original.clone();
        values[index] = value;
        assert!(
            ConsentGrantPayloadV1::from_bytes(&encode(&values)?).is_err(),
            "field {index}"
        );
    }
    let nil = EntityId::from_ulid(Ulid::nil());
    for bad in [
        ConsentGrantPolicyV1 {
            subject_id: nil,
            ..policy()
        },
        ConsentGrantPolicyV1 {
            grantee_id: nil,
            ..policy()
        },
        ConsentGrantPolicyV1 {
            modalities: 16,
            ..policy()
        },
        ConsentGrantPolicyV1 {
            min_geo_resolution: 2,
            ..policy()
        },
        ConsentGrantPolicyV1 {
            grant_seq: 0,
            ..policy()
        },
    ] {
        assert_eq!(
            consent_policy_public_header(&bad),
            Err(ConsentGrantErrorV1::InvalidPolicy)
        );
        assert_eq!(
            ConsentGrantPayloadV1::new(bad, owner(&hex(CIPHERTEXT)?)?),
            Err(ConsentGrantErrorV1::InvalidPolicy)
        );
    }
    Ok(())
}

#[test]
fn rejects_nested_subject_sequence_use_type_schema_and_tag_substitution() -> TestResult {
    for (index, value) in [
        (6, Value::Integer(0.into())),
        (8, Value::Integer(2.into())),
        (10, Value::Text("subject.data.v1".into())),
        (11, Value::Integer(2.into())),
        (12, Value::Text("other".into())),
    ] {
        let mut values = inner()?;
        values[index] = value;
        let nested = owner(&encode(&values)?)?;
        assert_eq!(
            ConsentGrantPayloadV1::new(policy(), nested),
            Err(ConsentGrantErrorV1::InvalidPolicy)
        );
    }
    let bad_subject = ConsentGrantPolicyV1 {
        subject_id: policy().grantee_id,
        ..policy()
    };
    assert_eq!(
        ConsentGrantPayloadV1::new(bad_subject, owner(&hex(CIPHERTEXT)?)?),
        Err(ConsentGrantErrorV1::InvalidPolicy)
    );
    let mut values = outer()?;
    values[5] = Value::Bytes(vec![0]);
    assert!(ConsentGrantPayloadV1::from_bytes(&encode(&values)?).is_err());
    Ok(())
}

#[test]
fn rejects_wrong_types_truncation_trailing_and_noncanonical_encodings() -> TestResult {
    let original = outer()?;
    let bytes = encode(&original)?;
    for end in 0..bytes.len() {
        assert!(
            ConsentGrantPayloadV1::from_bytes(&bytes[..end]).is_err(),
            "prefix {end}"
        );
    }
    for index in 0..13 {
        let mut values = original.clone();
        values[index] = Value::Null;
        assert!(
            ConsentGrantPayloadV1::from_bytes(&encode(&values)?).is_err(),
            "null field {index}"
        );
    }
    for head in [0x8c, 0x8e, 0x9f, 0xac, 0xc0] {
        let mut altered = bytes.clone();
        altered[0] = head;
        assert!(ConsentGrantPayloadV1::from_bytes(&altered).is_err());
    }
    let mut overlong = vec![0x98, 13];
    overlong.extend_from_slice(&bytes[1..]);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&overlong),
        Err(ConsentGrantErrorV1::InvalidEncoding)
    );
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&trailing),
        Err(ConsentGrantErrorV1::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn bounds_purpose_and_complete_payload_before_consumer_access() -> TestResult {
    let mut values = inner()?;
    values[15] = Value::Bytes(vec![0; 16]);
    assert_eq!(
        ConsentGrantPayloadV1::new(policy(), owner(&encode(&values)?)?),
        Err(ConsentGrantErrorV1::InvalidPolicy)
    );
    let mut tag_only_grant = outer()?;
    tag_only_grant[5] = Value::Bytes(encode(&values)?);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&encode(&tag_only_grant)?),
        Err(ConsentGrantErrorV1::InvalidPolicy)
    );
    values[15] = Value::Bytes(vec![0; 1 + 16]);
    let minimum = ConsentGrantPayloadV1::new(policy(), owner(&encode(&values)?)?)?;
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(minimum.as_bytes())?,
        minimum
    );
    values[15] = Value::Bytes(vec![0; 128 + 2 + 16]);
    let maximum = ConsentGrantPayloadV1::new(policy(), owner(&encode(&values)?)?)?;
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(maximum.as_bytes())?,
        maximum
    );
    values[15] = Value::Bytes(vec![0; 128 + 2 + 16 + 1]);
    assert_eq!(
        ConsentGrantPayloadV1::new(policy(), owner(&encode(&values)?)?),
        Err(ConsentGrantErrorV1::BoundsExceeded)
    );
    let mut padded_grant = encode(&outer()?)?;
    padded_grant.resize(MAX_CONSENT_GRANT_BYTES, 0);
    assert_eq!(padded_grant.len(), MAX_CONSENT_GRANT_BYTES);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&padded_grant),
        Err(ConsentGrantErrorV1::InvalidEncoding)
    );
    padded_grant.push(0);
    assert_eq!(padded_grant.len(), MAX_CONSENT_GRANT_BYTES + 1);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&padded_grant),
        Err(ConsentGrantErrorV1::BoundsExceeded)
    );
    let mut bytes = encode(&outer()?)?;
    let purpose_offset = 1 + 5 + 1 + 17 + 17 + 34;
    bytes.truncate(purpose_offset);
    bytes.extend_from_slice(&[0x5a, 0, 4, 0, 1]);
    assert_eq!(
        ConsentGrantPayloadV1::from_bytes(&bytes),
        Err(ConsentGrantErrorV1::BoundsExceeded)
    );
    Ok(())
}

#[test]
fn errors_are_closed_and_disclose_no_purpose() {
    for error in [
        ConsentGrantErrorV1::InvalidEncoding,
        ConsentGrantErrorV1::InvalidPolicy,
        ConsentGrantErrorV1::BoundsExceeded,
        ConsentGrantErrorV1::Ciphertext(SubjectCiphertextErrorV1::InvalidEncoding { ordinal: 0 }),
        ConsentGrantErrorV1::PersonCiphertext(PersonRecordErrorV1::AuthenticationFailed),
    ] {
        assert!(!error.to_string().is_empty());
        assert!(!error.to_string().contains("demo"));
    }
}

#[test]
fn purpose_digest_is_the_unkeyed_derivation_over_both_parties_and_the_purpose() -> TestResult {
    let policy = policy();
    let (subject, grantee) = (policy.subject_id, policy.grantee_id);
    let demo = consent_purpose_plaintext("demo")?;
    assert_eq!(demo, b"\x64demo");
    let baseline = consent_purpose_digest(subject, grantee, &demo);
    assert_eq!(baseline, PURPOSE_DIGEST);
    let other_purpose = consent_purpose_plaintext("demp")?;
    for changed in [
        consent_purpose_digest(grantee, grantee, &demo),
        consent_purpose_digest(subject, subject, &demo),
        consent_purpose_digest(grantee, subject, &demo),
        consent_purpose_digest(subject, grantee, &other_purpose),
    ] {
        assert_ne!(changed, baseline);
    }
    Ok(())
}

#[test]
fn purpose_plaintext_is_a_canonical_text_string_bounded_at_128_bytes() -> TestResult {
    assert_eq!(consent_purpose_plaintext("")?, vec![0x60]);
    let longest = "p".repeat(128);
    let encoded = consent_purpose_plaintext(&longest)?;
    assert_eq!(&encoded[..3], &[0x78, 128, b'p']);
    assert_eq!(encoded.len(), 130);
    assert_eq!(
        consent_purpose_plaintext(&"p".repeat(129)),
        Err(ConsentGrantErrorV1::BoundsExceeded)
    );
    Ok(())
}
