#![cfg(any(test, feature = "test-support"))]
//! The grant's receipt identity: the request plaintext, the request MAC and
//! the retry identity, each against bytes computed independently.

use std::os::unix::fs::PermissionsExt;

use pos_core::owner_consent_permit::mint_owner_consent_permit;
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::generate_keypair;
use ulid::Ulid;

use super::*;
use crate::sqlite::subject_append_receipts::APPEND_MAC_KEY_FILE_NAME;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SUBJECT: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x22; 16]));
const GRANTEE: EntityId = EntityId::from_ulid(Ulid::from_bytes([0x33; 16]));
const DOCUMENT: &[u8] = b"grants = []\n";

const PLAINTEXT: &str = concat!(
    "22222222222222222222222222222222",
    "33333333333333333333333333333333",
    "03010001001e00000e106464656d6f",
);
const REQUEST_MAC: &str = "fc11c5c68f5ec252fb788423bfe44db4088658f4a4cd496fe937a49ef6468360";
const RETRY_IDENTITY: &str = "97828b6a10a37f057dae2ef859ad7bb9e22f75d36713109a3d23b9aa0eb8dec4";
const OPERATION_KEY: &str = "9e110236feb940366b2e73efed4e9584e0dd2248fc12f75ae369072936a98fd3";

fn hex(text: &str) -> Vec<u8> {
    let nibble = |digit: u8| {
        if digit.is_ascii_digit() {
            digit - b'0'
        } else {
            digit - b'a' + 10
        }
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

const fn terms() -> ConsentGrantTermsV1 {
    ConsentGrantTermsV1 {
        grantee_id: GRANTEE,
        modalities: 3,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: true,
        retention_days: 30,
        expiry_secs: 3600,
    }
}

/// Distinct, non-repeating bytes for one seed.
fn pattern<const N: usize>(seed: u8) -> [u8; N] {
    let mut next = seed;
    std::array::from_fn(|_| {
        next = next.wrapping_mul(31).wrapping_add(17);
        next
    })
}

/// A key file of derived bytes, so the request MAC has a fixed expected value.
fn fixed_mac_key(directory: &std::path::Path) -> TestResult<SubjectAppendMacKeyV1> {
    let path = directory.join(APPEND_MAC_KEY_FILE_NAME);
    std::fs::write(&path, pattern::<32>(7))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(SubjectAppendMacKeyV1::load_or_create(directory)?)
}

fn with_request<T>(
    terms: ConsentGrantTermsV1,
    (grant_ordinal, document): (u32, &[u8]),
    check: impl FnOnce(&OwnerConsentGrantAppendV1<'_>) -> T,
) -> TestResult<T> {
    let (key, _) = generate_keypair();
    let signing = SigningKeyMaterial::new(key);
    Ok(check(&OwnerConsentGrantAppendV1 {
        timeline_id: TimelineId::new(),
        epoch: 1,
        terms,
        purpose: "demo",
        grant_ordinal,
        document,
        permit: mint_owner_consent_permit()?,
        signing: &signing,
    }))
}

fn retry(terms: ConsentGrantTermsV1, ordinal: u32, document: &[u8]) -> TestResult<[u8; 32]> {
    with_request(terms, (ordinal, document), |request| {
        retry_identity(SUBJECT, request)
    })
}

#[test]
fn the_request_plaintext_is_the_42_byte_clear_fields_then_the_purpose() {
    let plaintext = request_plaintext(SUBJECT, &terms(), b"\x64demo");
    assert_eq!(plaintext, hex(PLAINTEXT));
    assert_eq!(plaintext.len(), 42 + 5);
    // Each clear field has its own position: changing one changes only its bytes.
    let changed = |edit: fn(&mut ConsentGrantTermsV1)| {
        let mut other = terms();
        edit(&mut other);
        request_plaintext(SUBJECT, &other, b"\x64demo")
    };
    let differing = |bytes: Vec<u8>| -> Vec<usize> {
        (0..plaintext.len())
            .filter(|index| bytes[*index] != plaintext[*index])
            .collect()
    };
    assert_eq!(differing(changed(|t| t.modalities = 4)), [32]);
    assert_eq!(differing(changed(|t| t.min_geo_resolution = 0)), [33]);
    assert_eq!(differing(changed(|t| t.fork_permitted = true)), [34]);
    assert_eq!(differing(changed(|t| t.export_permitted = false)), [35]);
    assert_eq!(differing(changed(|t| t.retention_days = 0x0102)), [36, 37]);
    assert_eq!(
        differing(changed(|t| t.expiry_secs = 0x0102_0304)),
        [38, 39, 40, 41]
    );
}

#[test]
fn the_golden_request_mac_is_the_keyed_hash_of_the_grant_request() -> TestResult {
    let directory = tempfile::tempdir()?;
    let key = fixed_mac_key(directory.path())?;
    let mac = |terms: &ConsentGrantTermsV1, purpose: &[u8]| {
        key.request_mac(
            CONSENT_GRANTED_V1_EVENT_TYPE,
            &request_plaintext(SUBJECT, terms, purpose),
        )
    };
    let golden = mac(&terms(), b"\x64demo")?;
    assert_eq!(golden.to_vec(), hex(REQUEST_MAC));
    // A changed modality, expiry, grantee or purpose is a different request.
    let mut modality = terms();
    modality.modalities = 7;
    let mut expiry = terms();
    expiry.expiry_secs = 3601;
    let mut grantee = terms();
    grantee.grantee_id = SUBJECT;
    for changed in [
        mac(&modality, b"\x64demo")?,
        mac(&expiry, b"\x64demo")?,
        mac(&grantee, b"\x64demo")?,
        mac(&terms(), b"\x64demp")?,
    ] {
        assert_ne!(changed, golden);
    }
    Ok(())
}

#[test]
fn the_retry_identity_binds_subject_grantee_ordinal_and_document() -> TestResult {
    let golden = retry(terms(), 2, DOCUMENT)?;
    assert_eq!(golden.to_vec(), hex(RETRY_IDENTITY));
    assert_eq!(operation_key(SUBJECT, &golden).to_vec(), hex(OPERATION_KEY));
    let mut other_grantee = terms();
    other_grantee.grantee_id = SUBJECT;
    let mut other_terms = terms();
    other_terms.modalities = 7;
    assert_ne!(retry(other_grantee, 2, DOCUMENT)?, golden);
    assert_ne!(retry(terms(), 3, DOCUMENT)?, golden);
    assert_ne!(retry(terms(), 2, b"grants = [1]\n")?, golden);
    // The policy is not an input: two policies of one grantee share one identity.
    assert_eq!(retry(other_terms, 2, DOCUMENT)?, golden);
    let other_subject = with_request(terms(), (2, DOCUMENT), |request| {
        retry_identity(GRANTEE, request)
    })?;
    assert_ne!(other_subject, golden);
    Ok(())
}

#[test]
fn the_policy_carries_the_terms_the_digest_and_the_sequence() {
    let policy = policy(SUBJECT, &terms(), [9; 32], 5);
    assert_eq!(
        (policy.subject_id, policy.grantee_id, policy.purpose_digest),
        (SUBJECT, GRANTEE, [9; 32])
    );
    assert_eq!(
        (
            policy.modalities,
            policy.min_geo_resolution,
            policy.fork_permitted,
            policy.export_permitted
        ),
        (3, 1, false, true)
    );
    assert_eq!(
        (policy.retention_days, policy.expiry_secs, policy.grant_seq),
        (30, 3600, 5)
    );
}
