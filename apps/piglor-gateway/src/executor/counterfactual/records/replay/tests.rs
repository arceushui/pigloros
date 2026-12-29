//! Golden bytes come from an independent Python encoder of the same layouts.

use pos_conformance::{
    DigestSizeV1, DivergenceLocationKindV1, DivergenceMismatchKindV1, ReplayClaimV1,
    ReproducibilityClassV1, SafeErrorCodeV1, VerificationErrorV1, VerificationOutcomeV1,
};

use super::*;
use crate::executor::counterfactual::records::is_replay_claim;

const CORRUPT: RecordErrorV1 = RecordErrorV1::Corrupt;
const OUT_OF_BOUNDS: RecordErrorV1 = RecordErrorV1::OutOfBounds;
const CLAIM: &str = concat!(
    "8d645252513101781a30314a4641414141414141414141414141414141414141414141781a30314a46424242",
    "42424242424242424242424242424242424242781a30314a4643434343434343434343434343434343434343",
    "4343436f7265636f726465642d7265706c6179697265706c61792d7631784032323232323232323232323232",
    "3232323232323232323232323232323232323232323232323232323232323232323232323232323232323232",
    "323232323232326f7374727563747572616c2d6f6e6c79781a30314a46464646464646464646464646464646",
    "4646464646464678403333333333333333333333333333333333333333333333333333333333333333333333",
    "333333333333333333333333333333333333333333333333333333333382781a30314a464848484848484848",
    "4848484848484848484848484848781a30314a464a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a781a",
    "30314a464d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d",
);
const REQUEST: &str = concat!(
    "86781a30314a4643434343434343434343434343434343434343434343784031313131313131313131313131",
    "3131313131313131313131313131313131313131313131313131313131313131313131313131313131313131",
    "31313131313131781a30314a464d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d6f7265636f72646564",
    "2d7265706c6179697265706c61792d76316f7374727563747572616c2d6f6e6c79",
);
const CONTENT: &str = concat!(
    "8564525243310186781a30314a46434343434343434343434343434343434343434343437840313131313131",
    "3131313131313131313131313131313131313131313131313131313131313131313131313131313131313131",
    "3131313131313131313131313131781a30314a464d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d6f72",
    "65636f726465642d7265706c6179697265706c61792d76316f7374727563747572616c2d6f6e6c7978403836",
    "6435353330633663343932643764356435333236623133333834323131363432303336633731343436386236",
    "313964343131663238663166333264366261782765786163742d617574686f72697461746976652d77697468",
    "2d72656461637465642d7669657773",
);
const FAILED: &str = concat!(
    "87645252533101781a30314a464b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b666661696c6564f6f6",
    "82777265736f757263652d6c696d69742d6578636565646564f5",
);
const REQUEST_DIGEST: &str = "86d5530c6c492d7d5d5326b13384211642036c714468b619d411f28f1f32d6ba";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap_or_default())
        .collect()
}

/// `payload` with its first `from` replaced by `to`.
fn replaced(payload: &[u8], from: &str, to: &str) -> Vec<u8> {
    let mut old = Vec::new();
    cbor::text(&mut old, from);
    let mut new = Vec::new();
    cbor::text(&mut new, to);
    let at = payload
        .windows(old.len())
        .position(|window| window == old)
        .unwrap_or_default();
    [&payload[..at], &new, &payload[at + old.len()..]].concat()
}

fn ulid(letter: &str) -> Ulid {
    Ulid::from_string(&format!("01JF{}", letter.repeat(22))).unwrap_or_default()
}

fn request() -> ReplayRequestV1 {
    ReplayRequestV1 {
        export_id: ulid("C"),
        expected_manifest_digest: [0x11; 32],
        timeline_id: ulid("M"),
        profile_id: "replay-v1".to_owned(),
        minimum_replay_claim: RequestedClaimV1::StructuralOnly,
    }
}

fn claim() -> ReplayClaimRecordV1 {
    ReplayClaimRecordV1 {
        principal_id: ulid("A"),
        actor_entity_id: ulid("B"),
        export_id: ulid("C"),
        profile_id: "replay-v1".to_owned(),
        profile_digest: [0x22; 32],
        minimum_replay_claim: RequestedClaimV1::StructuralOnly,
        consent_ref: ulid("F"),
        mode_profile_digest: [0x33; 32],
        request_content_ref: EventRefV1 {
            timeline_id: ulid("H"),
            event_id: ulid("J"),
        },
        timeline_id: ulid("M"),
    }
}

fn content() -> ReplayContentV1 {
    let request_digest = unhex(REQUEST_DIGEST).try_into().unwrap_or_default();
    ReplayContentV1 {
        request: request(),
        request_digest,
        replay_claim: RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
    }
}

fn failed() -> ReplayResultRecordV1 {
    ReplayResultRecordV1 {
        claim_event_id: ulid("K"),
        outcome: ReplayOutcomeV1::Failed(FailureV1 {
            code: "resource-limit-exceeded".to_owned(),
            retryable: true,
        }),
    }
}

fn complete(vrr1: Vec<u8>, dvr1: Option<Vec<u8>>) -> ReplayResultRecordV1 {
    ReplayResultRecordV1 {
        claim_event_id: ulid("K"),
        outcome: ReplayOutcomeV1::Complete { vrr1, dvr1 },
    }
}

fn dvr1() -> Result<(Vec<u8>, [u8; 32]), pos_core::CoreError> {
    let mut report = DivergenceReportV1 {
        request_digest: [1; 32],
        manifest_digest: [2; 32],
        execution_profile_digest: [3; 32],
        fixture_digest: None,
        evaluator_digest: [5; 32],
        reproducibility_class: ReproducibilityClassV1::RecordedReplay,
        replay_claim: ReplayClaimV1::Exact,
        location_kind: DivergenceLocationKindV1::TimelineSeq,
        timeline_or_worldcut_id: [6; 16],
        timeline_seq_or_cut_ordinal: 7,
        tick: 0,
        scheduler_position: None,
        driver_or_plugin_id: Some("world".to_owned()),
        output_ordinal: None,
        mismatch_kind: DivergenceMismatchKindV1::CanonicalBytes,
        expected: DigestSizeV1 {
            digest: Some([11; 32]),
            size: Some(12),
        },
        actual: DigestSizeV1 {
            digest: Some([13; 32]),
            size: Some(14),
        },
        prior_matching_checkpoint_digest: None,
        follow_on_counts: Vec::new(),
        report_digest: [0; 32],
    };
    report.report_digest = report.digest()?;
    Ok((report.to_canonical_cbor()?, report.report_digest))
}

/// A `VRR1` that diverged with `report`, or verified exactly without one.
fn vrr1(report: Option<[u8; 32]>) -> Result<Vec<u8>, pos_core::CoreError> {
    let mut result = VerificationResultV1 {
        request_digest: [1; 32],
        manifest_digest: [2; 32],
        execution_profile_digest: [3; 32],
        trust_policy_snapshot_digest: [4; 32],
        artifact_closure_digest: [5; 32],
        fixture_digest: None,
        evaluator_digest: [6; 32],
        reproducibility_class: ReproducibilityClassV1::RecordedReplay,
        verification_outcome: report.map_or(VerificationOutcomeV1::VerifiedExact, |_| {
            VerificationOutcomeV1::Diverged
        }),
        replay_claim: ReplayClaimV1::Exact,
        authoritative_result_digest: Some([7; 32]),
        divergence_report_digest: report,
        first_error: None,
        checked_artifact_count: 2,
        provenance_digest: [8; 32],
        result_digest: [0; 32],
    };
    result.result_digest = result.digest()?;
    result.to_canonical_cbor()
}

/// The `RRS1` bytes of `state` and its three nullable fields.
fn result_bytes(
    state: &str,
    vrr1: Option<&Vec<u8>>,
    dvr1: Option<&Vec<u8>>,
    failure: Option<&FailureV1>,
) -> Vec<u8> {
    let mut out = Vec::new();
    put_header(&mut out, "RRS1", 7);
    put_ulid(&mut out, &ulid("K"));
    cbor::text(&mut out, state);
    put_opt(&mut out, vrr1, |out, bytes| cbor::bytes(out, bytes));
    put_opt(&mut out, dvr1, |out, bytes| cbor::bytes(out, bytes));
    put_opt(&mut out, failure, |out, failure| failure.write(out));
    out
}

fn result_error(payload: &[u8]) -> Option<RecordErrorV1> {
    ReplayResultRecordV1::from_payload(payload).err()
}

#[test]
fn the_claim_matches_its_vector() {
    let payload = unhex(CLAIM);
    assert_eq!(claim().to_payload(), Ok(payload.clone()));
    assert_eq!(ReplayClaimRecordV1::from_payload(&payload), Ok(claim()));
    assert!(is_replay_claim(&payload));
}

#[test]
fn the_request_matches_its_vector_and_digest() {
    let bytes = unhex(REQUEST);
    assert_eq!(request().to_bytes(), Ok(bytes.clone()));
    assert_eq!(ReplayRequestV1::from_bytes(&bytes), Ok(request()));
    assert_eq!(
        request().request_digest().map(|digest| digest.to_vec()),
        Ok(unhex(REQUEST_DIGEST))
    );
}

#[test]
fn the_content_and_the_failed_result_match_their_vectors() {
    let payload = unhex(CONTENT);
    assert_eq!(content().to_payload(), Ok(payload.clone()));
    assert_eq!(ReplayContentV1::from_payload(&payload), Ok(content()));
    let payload = unhex(FAILED);
    assert_eq!(failed().to_payload(), Ok(payload.clone()));
    assert_eq!(ReplayResultRecordV1::from_payload(&payload), Ok(failed()));
}

#[test]
fn a_claim_or_request_outside_its_values_is_refused() {
    let claim_bytes = unhex(CLAIM);
    for (from, to) in [
        ("recorded-replay", "profile-recomputation"),
        ("structural-only", "incompatible-profile"),
        ("structural-only", "no-claim"),
        ("replay-v1", "gateway-mode-v1"),
        ("RRQ1", "FRQ1"),
    ] {
        let payload = replaced(&claim_bytes, from, to);
        assert_eq!(ReplayClaimRecordV1::from_payload(&payload), Err(CORRUPT));
    }
    let request_bytes = unhex(REQUEST);
    for (from, to) in [
        ("recorded-replay", "profile-recomputation"),
        ("structural-only", "incompatible-profile"),
    ] {
        let bytes = replaced(&request_bytes, from, to);
        assert_eq!(ReplayRequestV1::from_bytes(&bytes), Err(CORRUPT));
    }
    let mut incompatible = request();
    incompatible.minimum_replay_claim = RequestedClaimV1::IncompatibleProfile;
    assert_eq!(incompatible.request_digest(), Err(OUT_OF_BOUNDS));
    let longer = [claim_bytes.as_slice(), &[0]].concat();
    assert_eq!(ReplayClaimRecordV1::from_payload(&longer), Err(CORRUPT));
}

type Decoder = fn(&[u8]) -> Option<RecordErrorV1>;

/// The vector of each record with its decoder.
fn vectors() -> [(Vec<u8>, Decoder); 4] {
    [
        (unhex(CLAIM), |bytes| {
            ReplayClaimRecordV1::from_payload(bytes).err()
        }),
        (unhex(REQUEST), |bytes| {
            ReplayRequestV1::from_bytes(bytes).err()
        }),
        (unhex(CONTENT), |bytes| {
            ReplayContentV1::from_payload(bytes).err()
        }),
        (unhex(FAILED), result_error),
    ]
}

/// `payload` with its first `from` bytes replaced by `to`.
fn spliced(payload: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = payload
        .windows(from.len())
        .position(|window| window == from)
        .unwrap_or_default();
    [&payload[..at], to, &payload[at + from.len()..]].concat()
}

/// `payload` behind another first byte and with `tail` after it.
fn reheaded(payload: &[u8], head: &[u8], tail: &[u8]) -> Vec<u8> {
    [head, payload.get(1..).unwrap_or_default(), tail].concat()
}

#[test]
fn a_non_canonical_head_or_a_wrong_array_length_is_refused() {
    for (payload, decode) in vectors() {
        assert_eq!(decode(&payload), None);
        let head = payload.first().copied().unwrap_or_default();
        for other in [
            reheaded(&payload, &[0x98, head & 0x1f], &[]),
            spliced(&payload, &[0x78, 0x1a], &[0x79, 0x00, 0x1a]),
            reheaded(&payload, &[0x9f], &[0xff]),
            reheaded(&payload, &[head + 1], &[0xf6]),
            reheaded(&payload, &[head - 1], &[]),
        ] {
            assert_eq!(decode(&other), Some(CORRUPT));
        }
    }
}

#[test]
fn another_version_is_refused() {
    let [claim, _, content, result] = vectors();
    for (magic, (payload, decode)) in [("RRQ1", claim), ("RRC1", content), ("RRS1", result)] {
        let from = [magic.as_bytes(), &[1]].concat();
        let to = [magic.as_bytes(), &[2]].concat();
        assert_eq!(decode(&spliced(&payload, &from, &to)), Some(CORRUPT));
    }
}

#[test]
fn a_non_canonical_ulid_is_refused() {
    for ((payload, decode), letter) in vectors().into_iter().zip(["A", "C", "C", "K"]) {
        let canonical = ulid(letter).to_string();
        let other = replaced(&payload, &canonical, &canonical.to_lowercase());
        assert_eq!(decode(&other), Some(CORRUPT));
    }
}

#[test]
fn an_uppercase_digest_is_refused() {
    let lower = "ab".repeat(32);
    let upper = lower.to_uppercase();
    let mut record = claim();
    record.profile_digest = [0xab; 32];
    let payload = record.to_payload().unwrap_or_default();
    assert_eq!(ReplayClaimRecordV1::from_payload(&payload), Ok(record));
    let other = replaced(&payload, &lower, &upper);
    assert_eq!(ReplayClaimRecordV1::from_payload(&other), Err(CORRUPT));
    let mut array = request();
    array.expected_manifest_digest = [0xab; 32];
    let bytes = array.to_bytes().unwrap_or_default();
    assert_eq!(ReplayRequestV1::from_bytes(&bytes), Ok(array));
    let other = replaced(&bytes, &lower, &upper);
    assert_eq!(ReplayRequestV1::from_bytes(&other), Err(CORRUPT));
    let upper = REQUEST_DIGEST.to_uppercase();
    let other = replaced(&unhex(CONTENT), REQUEST_DIGEST, &upper);
    assert_eq!(ReplayContentV1::from_payload(&other), Err(CORRUPT));
}

#[test]
fn a_content_record_holds_only_an_exact_record_claim() {
    let payload = unhex(CONTENT);
    let exact = replaced(&payload, "exact-authoritative-with-redacted-views", "exact");
    assert_eq!(
        ReplayContentV1::from_payload(&exact).map(|content| content.replay_claim),
        Ok(RequestedClaimV1::Exact)
    );
    for claim in [
        "structural-only",
        "unverifiable-artifacts-missing",
        "incompatible-profile",
    ] {
        let weaker = replaced(&payload, "exact-authoritative-with-redacted-views", claim);
        assert_eq!(ReplayContentV1::from_payload(&weaker), Err(CORRUPT));
    }
}

#[test]
fn a_content_record_agrees_only_with_the_claim_of_its_request() {
    assert!(content().agrees_with(&claim()));
    let changes: [fn(&mut ReplayClaimRecordV1); 4] = [
        |claim| claim.export_id = ulid("A"),
        |claim| claim.timeline_id = ulid("A"),
        |claim| claim.profile_id = "replay-airgapped-v1".to_owned(),
        |claim| claim.minimum_replay_claim = RequestedClaimV1::Exact,
    ];
    for change in changes {
        let mut other = claim();
        change(&mut other);
        assert!(!content().agrees_with(&other));
    }
    let mut stale = content();
    stale.request_digest = [0; 32];
    assert!(!stale.agrees_with(&claim()));
}

#[test]
fn a_complete_result_carries_its_records_exactly() -> Result<(), pos_core::CoreError> {
    let (report, digest) = dvr1()?;
    for record in [
        complete(vrr1(None)?, None),
        complete(vrr1(Some(digest))?, Some(report)),
    ] {
        let payload = record.to_payload();
        assert_eq!(
            payload.and_then(|bytes| ReplayResultRecordV1::from_payload(&bytes)),
            Ok(record)
        );
    }
    Ok(())
}

#[test]
fn a_result_whose_records_disagree_is_refused() -> Result<(), pos_core::CoreError> {
    let (report, digest) = dvr1()?;
    for record in [
        complete(vrr1(Some(digest))?, None),
        complete(vrr1(None)?, Some(report.clone())),
        complete(vrr1(Some([9; 32]))?, Some(report)),
        complete(vrr1(Some(digest))?, Some(vec![0x80])),
        complete(vrr1(None)?, Some(vec![0x80])),
        complete(vec![0x80], None),
    ] {
        assert_eq!(record.to_payload(), Err(OUT_OF_BOUNDS));
    }
    Ok(())
}

/// The largest `VRR1` its codec accepts: every optional field that may be set
/// beside an error, and each number and byte string at its bound.
fn largest_vrr1() -> Result<Vec<u8>, pos_core::CoreError> {
    let mut result = VerificationResultV1 {
        request_digest: [1; 32],
        manifest_digest: [2; 32],
        execution_profile_digest: [3; 32],
        trust_policy_snapshot_digest: [4; 32],
        artifact_closure_digest: [5; 32],
        fixture_digest: Some([9; 32]),
        evaluator_digest: [6; 32],
        reproducibility_class: ReproducibilityClassV1::RecordedReplay,
        verification_outcome: VerificationOutcomeV1::InvalidManifest,
        replay_claim: ReplayClaimV1::Exact,
        authoritative_result_digest: Some([7; 32]),
        divergence_report_digest: None,
        first_error: Some(VerificationErrorV1 {
            code: SafeErrorCodeV1::DigestMismatch,
            field_ordinal: Some(u16::MAX),
            canonical_coordinate: Some(vec![0xff; 128]),
            related_digest: Some([10; 32]),
        }),
        checked_artifact_count: 65_536,
        provenance_digest: [8; 32],
        result_digest: [0; 32],
    };
    result.result_digest = result.digest()?;
    result.to_canonical_cbor()
}

#[test]
fn the_largest_verification_result_is_far_below_its_field_limit() -> Result<(), pos_core::CoreError>
{
    let largest = largest_vrr1()?;
    assert_eq!(largest.len(), 525);
    let record = complete(largest, None);
    let payload = record.to_payload();
    assert_eq!(
        payload.and_then(|bytes| ReplayResultRecordV1::from_payload(&bytes)),
        Ok(record)
    );
    Ok(())
}

#[test]
fn a_result_outside_its_state_table_is_corrupt() -> Result<(), pos_core::CoreError> {
    let exact = vrr1(None)?;
    let (report, _) = dvr1()?;
    let failure = FailureV1 {
        code: "resource-limit-exceeded".to_owned(),
        retryable: true,
    };
    let (vrr, dvr, failed_with) = (Some(&exact), Some(&report), Some(&failure));
    for payload in [
        result_bytes("complete", None, None, None),
        result_bytes("complete", vrr, None, failed_with),
        result_bytes("failed", None, None, None),
        result_bytes("failed", vrr, None, failed_with),
        result_bytes("failed", None, dvr, failed_with),
        result_bytes("incomplete", vrr, None, None),
    ] {
        assert_eq!(result_error(&payload), Some(CORRUPT));
    }
    assert_eq!(
        result_error(&result_bytes("complete", vrr, None, None)),
        None
    );
    Ok(())
}

#[test]
fn the_result_size_limit_is_exact() {
    // A record of 8,192 bytes passes the size check and fails on its content.
    for (length, size, error) in [
        (8_143, MAX_REPLAY_RESULT_BYTES, OUT_OF_BOUNDS),
        (8_144, MAX_REPLAY_RESULT_BYTES + 1, RecordErrorV1::TooLarge),
    ] {
        let vrr1 = vec![0; length];
        assert_eq!(
            result_bytes("complete", Some(&vrr1), None, None).len(),
            size
        );
        assert_eq!(complete(vrr1, None).to_payload(), Err(error));
    }
}

#[test]
fn a_result_over_its_size_is_refused() {
    let large = complete(vec![0; MAX_REPLAY_RESULT_BYTES], None);
    assert_eq!(large.to_payload(), Err(RecordErrorV1::TooLarge));
    let bytes = result_bytes(
        "complete",
        Some(&vec![0; MAX_REPLAY_RESULT_BYTES]),
        None,
        None,
    );
    assert_eq!(result_error(&bytes), Some(CORRUPT));
}
