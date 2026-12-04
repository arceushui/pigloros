#![cfg(any(test, feature = "test-support"))]
//! I1 binding digest and I3 step 5 stitched checks.

use pos_core::{
    CanonicalBytes, ConsentGrantedV1, ConsentRevokedV1, EntityId, EventStore, TimelineId,
    EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_crypto::consent_grant::{ConsentGrantPayloadV1, ConsentGrantPolicyV1};
use pos_crypto::subject_ciphertext::SubjectCiphertextV1;
use ulid::Ulid;

use super::{
    grant_exists, grant_names_session, revocation_binding, revocation_exists,
    revocation_names_session, sql_integer, stitched_segments, Refusal, BINDING_DOMAIN,
};
use crate::sqlite::consent_revocation_types::ConsentRevocationRequestV1 as Request;
use crate::sqlite::SqliteStore;

type Failure = Box<dyn std::error::Error>;
type TestResult = Result<(), Failure>;

// The accepted section 6 consent-purpose SDC1 vector.
const CIPHERTEXT: &str = concat!(
    "9044534443310178287375626a6563743a3030303130323033303430353036303730",
    "38303930613062306330643065306650000102030405060708090a0b0c0d0e0f00",
    "010150202122232425262728292a2b2c2d2e2f0150303132333435363738393a3b",
    "3c3d3e3f72636f6e73656e742e6772616e7465642e76310167707572706f736558",
    "2029912e16e26659a32c9cbe72ad2faee631968da84ca4b992240d8542ed0876c9",
    "4c00000000000000000000000155ce7d381b6e03fcbcf76cc067b39356cdf25044",
    "a214",
);
const PURPOSE_DIGEST: [u8; 32] = [
    0x47, 0x5f, 0x23, 0xeb, 0xef, 0x0a, 0x90, 0xc9, 0x13, 0xdf, 0x73, 0x6d, 0x1d, 0xcd, 0xed, 0x89,
    0x77, 0x2b, 0x09, 0x62, 0x4e, 0xbc, 0x48, 0x5f, 0x67, 0x6d, 0xe4, 0x29, 0x73, 0x0f, 0xe0, 0x0c,
];

fn hex(value: &str) -> Result<Vec<u8>, Failure> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn entity(first: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes(std::array::from_fn(|index| {
        first.wrapping_add(u8::try_from(index).unwrap_or(0))
    })))
}

fn encrypted_payload() -> Result<Vec<u8>, Failure> {
    let policy = ConsentGrantPolicyV1 {
        subject_id: entity(0),
        grantee_id: entity(16),
        purpose_digest: PURPOSE_DIGEST,
        modalities: 1,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 0,
        expiry_secs: 0,
        grant_seq: 1,
    };
    let ciphertext = SubjectCiphertextV1::from_bytes(&hex(CIPHERTEXT)?)?;
    Ok(ConsentGrantPayloadV1::new(policy, ciphertext)?
        .as_bytes()
        .to_vec())
}

fn request(timeline: TimelineId, grantee: EntityId) -> Request {
    Request {
        timeline,
        subject_id: entity(0),
        grantee_id: grantee,
        grant_seq: 1,
    }
}

/// A store whose only Timeline holds one raw Event at sequence one.
fn store_with_event(kind: &str, payload: &[u8]) -> Result<(SqliteStore, TimelineId), Failure> {
    let mut store = SqliteStore::open_in_memory()?;
    let timeline = store.create_timeline("raw")?.id();
    insert_event(&store, timeline, kind, payload)?;
    Ok((store, timeline))
}

fn insert_event(
    store: &SqliteStore,
    timeline: TimelineId,
    kind: &str,
    payload: &[u8],
) -> Result<(), Failure> {
    store.conn.execute(
        "INSERT INTO events (timeline_id, seq, event_id, entity_id, event_type, payload,
             wall_time, schema_version, payload_hash, origin_timeline_id, origin_logical_seq)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, 0, 1, zeroblob(32), ?1, 1)",
        rusqlite::params![
            timeline.to_string(),
            pos_core::EventId::new().to_string(),
            entity(0).to_string(),
            kind,
            payload
        ],
    )?;
    store.conn.execute(
        "UPDATE timelines SET head_seq = 1 WHERE id = ?1",
        [timeline.to_string()],
    )?;
    Ok(())
}

fn segments(store: &SqliteStore, timeline: TimelineId) -> Result<Vec<super::Segment>, Failure> {
    let chain = SqliteStore::fork_chain_on(&store.conn, timeline)?;
    Ok(stitched_segments(&store.conn, &chain)?)
}

#[test]
fn the_binding_digest_hashes_the_domain_timeline_fence_and_payload() -> TestResult {
    let timeline = TimelineId::from_ulid(Ulid::from_bytes([3; 16]));
    let request = request(timeline, entity(16));
    let binding = revocation_binding(&request, 7)?;
    let payload = ConsentRevokedV1 {
        subject_id: request.subject_id,
        grantee_id: request.grantee_id,
        grant_seq: 1,
        fence_seq: 7,
    }
    .encode()?;
    assert_eq!(binding.payload, payload);
    let mut preimage = b"pigloros/consent-revocation-intent/v1\0".to_vec();
    preimage.extend_from_slice(&[3; 16]);
    preimage.extend_from_slice(&7_u64.to_be_bytes());
    preimage.extend_from_slice(payload.as_slice());
    assert_eq!(BINDING_DOMAIN, &preimage[..BINDING_DOMAIN.len()]);
    assert_eq!(binding.digest, *blake3::hash(&preimage).as_bytes());
    let other_fence = revocation_binding(&request, 8)?;
    assert_ne!(other_fence.digest, binding.digest);
    Ok(())
}

#[test]
fn a_zero_coordinate_has_no_canonical_form() {
    let timeline = TimelineId::from_ulid(Ulid::from_bytes([3; 16]));
    let mut zero_grant = request(timeline, entity(16));
    zero_grant.grant_seq = 0;
    assert_eq!(
        revocation_binding(&zero_grant, 7).err(),
        Some(Refusal::Corrupt)
    );
    let zero_fence = request(timeline, entity(16));
    assert!(revocation_binding(&zero_fence, 7).is_ok());
    assert_eq!(
        revocation_binding(&zero_fence, 0).err(),
        Some(Refusal::Corrupt)
    );
}

#[test]
fn a_sequence_is_saturated_into_the_signed_integer() {
    assert_eq!(sql_integer(0), 0);
    assert_eq!(sql_integer(41), 41);
    assert_eq!(sql_integer(u64::MAX), i64::MAX);
}

#[test]
fn an_encrypted_grant_names_its_subject_and_grantee_from_clear_policy() -> TestResult {
    let (store, timeline) = store_with_event(EVENT_TYPE_CONSENT_GRANTED_V1, &encrypted_payload()?)?;
    let segments = segments(&store, timeline)?;
    let named = request(timeline, entity(16));
    assert_eq!(grant_exists(&store.conn, &segments, &named), Ok(true));
    let other = request(timeline, entity(40));
    assert_eq!(grant_exists(&store.conn, &segments, &other), Ok(false));
    Ok(())
}

#[test]
fn an_encrypted_grant_of_another_subject_does_not_name_the_session() -> TestResult {
    let payload = encrypted_payload()?;
    let named = request(TimelineId::from_ulid(Ulid::from_bytes([3; 16])), entity(16));
    assert_eq!(grant_names_session(&payload, &named), Ok(true));
    let other = Request {
        subject_id: entity(40),
        ..named
    };
    assert_eq!(grant_names_session(&payload, &other), Ok(false));
    Ok(())
}

#[test]
fn an_undecodable_grant_is_corrupt() -> TestResult {
    let (control, control_timeline) =
        store_with_event(EVENT_TYPE_CONSENT_GRANTED_V1, &encrypted_payload()?)?;
    let control_segments = segments(&control, control_timeline)?;
    assert_eq!(
        grant_exists(
            &control.conn,
            &control_segments,
            &request(control_timeline, entity(16))
        ),
        Ok(true)
    );
    let (store, timeline) = store_with_event(EVENT_TYPE_CONSENT_GRANTED_V1, &[0])?;
    let segments = segments(&store, timeline)?;
    let named = request(timeline, entity(16));
    assert_eq!(
        grant_exists(&store.conn, &segments, &named),
        Err(Refusal::Corrupt)
    );
    Ok(())
}

#[test]
fn a_grant_of_another_type_at_the_sequence_is_not_a_grant() -> TestResult {
    let payload = CanonicalBytes::from_vec(vec![0]);
    let (store, timeline) = store_with_event("consent.revoked.v1", payload.as_slice())?;
    let segments = segments(&store, timeline)?;
    let named = request(timeline, entity(16));
    assert_eq!(grant_exists(&store.conn, &segments, &named), Ok(false));
    assert_eq!(
        revocation_exists(&store.conn, &segments, &named),
        Err(Refusal::Corrupt)
    );
    Ok(())
}

fn revoked_bytes(subject: EntityId, grantee: EntityId, grant_seq: u64) -> Result<Vec<u8>, Failure> {
    let revoked = ConsentRevokedV1 {
        subject_id: subject,
        grantee_id: grantee,
        grant_seq,
        fence_seq: 7,
    };
    Ok(revoked.encode()?.as_slice().to_vec())
}

fn names_session(subject: EntityId, grantee: EntityId, grant_seq: u64) -> Result<bool, Failure> {
    let payload = revoked_bytes(subject, grantee, grant_seq)?;
    let named = request(TimelineId::from_ulid(Ulid::from_bytes([3; 16])), entity(16));
    Ok(revocation_names_session(&payload, &named).map_err(|_| "corrupt")?)
}

#[test]
fn a_revocation_matching_subject_grantee_and_grant_names_the_session() -> TestResult {
    assert!(names_session(entity(0), entity(16), 1)?);
    Ok(())
}

#[test]
fn a_revocation_of_another_subject_does_not_name_the_session() -> TestResult {
    assert!(!names_session(entity(40), entity(16), 1)?);
    Ok(())
}

#[test]
fn a_revocation_of_another_grantee_does_not_name_the_session() -> TestResult {
    assert!(!names_session(entity(0), entity(40), 1)?);
    Ok(())
}

#[test]
fn a_revocation_of_another_grant_does_not_name_the_session() -> TestResult {
    assert!(!names_session(entity(0), entity(16), 2)?);
    Ok(())
}

fn v1_grant_names_session(subject: EntityId, grantee: EntityId) -> Result<bool, Failure> {
    let grant = ConsentGrantedV1 {
        subject_id: subject,
        grantee_id: grantee,
        purpose: "journal".to_owned(),
        modalities: pos_core::MODALITY_LOCATION,
        min_geo_resolution: 1,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 1,
        expiry_secs: 0,
        grant_seq: 1,
    };
    let payload = grant.encode()?;
    let named = request(TimelineId::from_ulid(Ulid::from_bytes([3; 16])), entity(16));
    Ok(grant_names_session(payload.as_slice(), &named).map_err(|_| "corrupt")?)
}

#[test]
fn a_v1_grant_matching_subject_and_grantee_names_the_session() -> TestResult {
    assert!(v1_grant_names_session(entity(0), entity(16))?);
    Ok(())
}

#[test]
fn a_v1_grant_of_another_subject_does_not_name_the_session() -> TestResult {
    assert!(!v1_grant_names_session(entity(40), entity(16))?);
    Ok(())
}

#[test]
fn a_v1_grant_of_another_grantee_does_not_name_the_session() -> TestResult {
    assert!(!v1_grant_names_session(entity(0), entity(40))?);
    Ok(())
}

#[test]
fn a_segment_locates_only_the_logical_sequences_it_holds() {
    let timeline = TimelineId::new();
    let segment = super::Segment {
        timeline,
        prefix: 2,
        visible: 3,
    };
    assert_eq!(segment.locate(0), None);
    assert_eq!(segment.locate(1), None);
    assert_eq!(segment.locate(2), None);
    assert_eq!(segment.locate(3), Some((timeline, 1)));
    assert_eq!(segment.locate(5), Some((timeline, 3)));
    assert_eq!(segment.locate(6), None);
    let root = super::Segment {
        timeline,
        prefix: 0,
        visible: 1,
    };
    assert_eq!(root.locate(0), None);
    assert_eq!(root.locate(1), Some((timeline, 1)));
}
