//! Public-interface tests for the `RCF2` and `SIV2` artifact codecs.
//!
//! The golden vectors come from `vectors/replicate_artifacts_v1.py`, an
//! encoder that shares no code with the library.

use ciborium::value::Value;
use pos_conformance::counterfactual::frontier_artifacts::{
    FrontierArtifactErrorV1, InvalidArtifactV2, RecomputationFrontierV2,
};
use pos_conformance::counterfactual::frontier_artifacts::{
    SuffixInvalidationReasonV2, SuffixInvalidationV2,
};
use pos_conformance::counterfactual::frontier_artifacts::{
    MAX_RECOMPUTATION_FRONTIER_BYTES_V1, MAX_SUFFIX_INVALIDATION_BYTES_V1,
    RECOMPUTATION_FRONTIER_MAGIC_V2, SUFFIX_INVALIDATION_MAGIC_V2,
};
use pos_conformance::{
    DependencyNodeV1, OwnerFrontierV1, RecomputationFrontierV1, SuffixInvalidationV1,
    UnknownEdgePolicyV1,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CONTROL_VECTOR: &str = include_str!("vectors/rcf2-control-v1.hex");
const INTERVENTION_VECTOR: &str = include_str!("vectors/rcf2-intervention-v1.hex");
const INVALIDATION_VECTOR: &str = include_str!("vectors/siv2-v1.hex");
const OUT_OF_BOUNDS: FrontierArtifactErrorV1 = FrontierArtifactErrorV1::FieldOutOfBounds;
const UNSUPPORTED: FrontierArtifactErrorV1 = FrontierArtifactErrorV1::UnsupportedVersion;
const ENCODING: FrontierArtifactErrorV1 = FrontierArtifactErrorV1::InvalidEncoding;
const UNKNOWN: FrontierArtifactErrorV1 = FrontierArtifactErrorV1::UnknownEnum;
const MISMATCH: FrontierArtifactErrorV1 = FrontierArtifactErrorV1::DigestMismatch;

fn node(tick: u64, scheduler_position: u32, owner_id: &str) -> DependencyNodeV1 {
    DependencyNodeV1 {
        tick,
        scheduler_position,
        owner_id: owner_id.to_owned(),
        output_ordinal: 0,
        schema_id: 7,
        artifact_digest: [9; 32],
    }
}

/// The frontier of a zero-Intervention control with no Driver step.
const fn control_frontier() -> RecomputationFrontierV2 {
    RecomputationFrontierV2 {
        frontier: RecomputationFrontierV1 {
            frontier_id: [1; 16],
            plan_digest: [2; 32],
            parent_cut_digest: [3; 32],
            dependency_graph_digest: [4; 32],
            intervention_seed_nodes: Vec::new(),
            affected_nodes: Vec::new(),
            owner_frontiers: Vec::new(),
            global_frontier_tick: 5,
            global_frontier_scheduler_position: 0,
            unknown_edge_policy: UnknownEdgePolicyV1::Reject,
            unknown_edge_coordinates: Vec::new(),
            endogenous_suffix_end_tick: 9,
            classification_bundle_digest: [5; 32],
            provenance_digest: [6; 32],
            frontier_digest: [0; 32],
        },
        replicate_input_digest: Some([14; 32]),
    }
}

fn intervention_frontier() -> RecomputationFrontierV2 {
    let mut record = control_frontier();
    record.replicate_input_digest = None;
    record.frontier.intervention_seed_nodes = vec![node(5, 0, "agent-a")];
    record.frontier.affected_nodes = vec![node(5, 0, "agent-a"), node(6, 1, "agent-b")];
    record.frontier.owner_frontiers = vec![OwnerFrontierV1 {
        owner_id: "agent-a".to_owned(),
        earliest_tick: 5,
        earliest_scheduler_position: 0,
        earliest_output_ordinal: 0,
        cause_node_digests: vec![[1; 32]],
    }];
    record
}

fn artifact(producer: DependencyNodeV1, reason: SuffixInvalidationReasonV2) -> InvalidArtifactV2 {
    InvalidArtifactV2 {
        artifact_class: "event".to_owned(),
        schema_id: 7,
        artifact_digest: [11; 32],
        producer,
        prior_generation: 0,
        reason,
    }
}

fn invalidation() -> SuffixInvalidationV2 {
    SuffixInvalidationV2(SuffixInvalidationV1 {
        invalidation_id: [1; 16],
        plan_digest: [2; 32],
        fork_id: [3; 16],
        prior_generation: 0,
        new_generation: 1,
        frontier_digest: [4; 32],
        invalid_start: node(5, 0, "agent-a"),
        invalid_end: node(9, 0, "agent-b"),
        invalid_artifacts: vec![
            artifact(
                node(5, 0, "agent-a"),
                SuffixInvalidationReasonV2::ReplicateSeed,
            ),
            artifact(
                node(6, 1, "agent-b"),
                SuffixInvalidationReasonV2::NewIntervention,
            ),
        ],
        invalid_checkpoint_digests: vec![[5; 32]],
        invalid_projection_digests: vec![[7; 32]],
        retained_exogenous_digests: vec![[8; 32]],
        reason: SuffixInvalidationReasonV2::NewIntervention,
        commit_timeline_id: [12; 16],
        commit_seq: 3,
        commit_tick: 5,
        provenance_digest: [13; 32],
        invalidation_digest: [0; 32],
    })
}

fn vector(hex: &str) -> TestResult<Vec<u8>> {
    let digits = hex.trim();
    let bytes = (0..digits.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&digits[start..start + 2], 16))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(bytes)
}

fn root_fields(encoded: &[u8]) -> TestResult<Vec<Value>> {
    match ciborium::from_reader::<Value, _>(encoded)? {
        Value::Array(fields) => Ok(fields),
        _ => Err("expected a CBOR array".into()),
    }
}

fn encode(fields: Vec<Value>) -> TestResult<Vec<u8>> {
    let mut encoded = Vec::new();
    ciborium::into_writer(&Value::Array(fields), &mut encoded)?;
    Ok(encoded)
}

fn replaced(encoded: &[u8], index: usize, value: Value) -> TestResult<Vec<u8>> {
    let mut fields = root_fields(encoded)?;
    fields[index] = value;
    encode(fields)
}

fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

#[test]
fn frontier_matches_the_golden_vectors() -> TestResult {
    assert_eq!(RECOMPUTATION_FRONTIER_MAGIC_V2, "RCF2");
    for (unsigned, hex) in [
        (control_frontier(), CONTROL_VECTOR),
        (intervention_frontier(), INTERVENTION_VECTOR),
    ] {
        let expected = vector(hex)?;
        let sealed = unsigned.clone().seal()?;
        assert_eq!(unsigned.digest()?, sealed.frontier.frontier_digest);
        assert_eq!(sealed.validate(), Ok(()));
        assert_eq!(sealed.to_canonical_cbor()?, expected);
        assert_eq!(
            RecomputationFrontierV2::from_canonical_cbor(&expected)?,
            sealed
        );
        assert_eq!(root_fields(&expected)?.len(), 18);
    }
    Ok(())
}

#[test]
fn frontier_needs_a_seed_unless_a_replicate_input_is_present() -> TestResult {
    let mut record = control_frontier();
    record.replicate_input_digest = None;
    assert_eq!(record.clone().seal(), Err(OUT_OF_BOUNDS));
    assert_eq!(record.validate(), Err(OUT_OF_BOUNDS));
    assert_eq!(record.to_canonical_cbor(), Err(OUT_OF_BOUNDS));
    // Field 16 of the seedless control vector set to null.
    let encoded = replaced(&vector(CONTROL_VECTOR)?, 16, Value::Null)?;
    assert_eq!(
        RecomputationFrontierV2::from_canonical_cbor(&encoded),
        Err(OUT_OF_BOUNDS)
    );
    Ok(())
}

#[test]
fn frontier_keeps_the_rcf1_content_rules() {
    let mut zero_digest = control_frontier();
    zero_digest.replicate_input_digest = Some([0; 32]);
    assert_eq!(zero_digest.seal(), Err(OUT_OF_BOUNDS));
    let mut zero_identity = control_frontier();
    zero_identity.frontier.frontier_id = [0; 16];
    assert_eq!(zero_identity.seal(), Err(OUT_OF_BOUNDS));
    let mut unordered = intervention_frontier();
    unordered.frontier.affected_nodes.reverse();
    assert_eq!(
        unordered.seal(),
        Err(FrontierArtifactErrorV1::NonCanonicalOrder)
    );
}

#[test]
fn frontier_rejects_other_schemas_malformed_fields_and_digests() -> TestResult {
    let encoded = vector(CONTROL_VECTOR)?;
    for (index, value, expected) in [
        (0, text("RCF1"), UNSUPPORTED),
        (1, uint(2), UNSUPPORTED),
        (16, text("seed"), ENCODING),
        (16, Value::Bytes(vec![1; 31]), ENCODING),
        (17, Value::Bytes(vec![1; 32]), MISMATCH),
    ] {
        let changed = replaced(&encoded, index, value)?;
        assert_eq!(
            RecomputationFrontierV2::from_canonical_cbor(&changed),
            Err(expected)
        );
    }
    let mut short = root_fields(&encoded)?;
    short.remove(16);
    assert_eq!(
        RecomputationFrontierV2::from_canonical_cbor(&encode(short)?),
        Err(ENCODING)
    );
    assert_eq!(
        RecomputationFrontierV1::from_canonical_cbor(&encoded),
        Err(UNSUPPORTED)
    );
    let oversized = vec![0; MAX_RECOMPUTATION_FRONTIER_BYTES_V1 + 1];
    assert_eq!(
        RecomputationFrontierV2::from_canonical_cbor(&oversized),
        Err(OUT_OF_BOUNDS)
    );
    let unsigned = control_frontier();
    assert_eq!(unsigned.validate(), Err(MISMATCH));
    assert_eq!(unsigned.to_canonical_cbor(), Err(MISMATCH));
    Ok(())
}

#[test]
fn invalidation_matches_the_golden_vector() -> TestResult {
    assert_eq!(SUFFIX_INVALIDATION_MAGIC_V2, "SIV2");
    let expected = vector(INVALIDATION_VECTOR)?;
    let unsigned = invalidation();
    let sealed = unsigned.clone().seal()?;
    assert_eq!(unsigned.digest()?, sealed.0.invalidation_digest);
    assert_eq!(sealed.validate(), Ok(()));
    assert_eq!(sealed.to_canonical_cbor()?, expected);
    assert_eq!(
        SuffixInvalidationV2::from_canonical_cbor(&expected)?,
        sealed
    );
    Ok(())
}

#[test]
fn invalidation_roundtrips_every_reason_with_its_wire_code() -> TestResult {
    for (code, reason) in (0..).zip([
        SuffixInvalidationReasonV2::NewIntervention,
        SuffixInvalidationReasonV2::ChangedIntervention,
        SuffixInvalidationReasonV2::UnknownEdgeFallback,
        SuffixInvalidationReasonV2::RetryAfterAtomicFailure,
        SuffixInvalidationReasonV2::TrustOrErasureChange,
        SuffixInvalidationReasonV2::ReplicateSeed,
    ]) {
        let mut record = invalidation();
        record.0.reason = reason;
        for entry in &mut record.0.invalid_artifacts {
            entry.reason = reason;
        }
        let sealed = record.seal()?;
        let encoded = sealed.to_canonical_cbor()?;
        assert_eq!(root_fields(&encoded)?[14], uint(code));
        assert_eq!(SuffixInvalidationV2::from_canonical_cbor(&encoded)?, sealed);
    }
    Ok(())
}

#[test]
fn an_artifact_carries_the_record_reason_or_replicate_seed() {
    let mut other = invalidation();
    other.0.invalid_artifacts[1].reason = SuffixInvalidationReasonV2::ChangedIntervention;
    assert_eq!(other.seal(), Err(OUT_OF_BOUNDS));
    // A record invalidated only by a replicate input admits no other reason.
    let mut seeded = invalidation();
    seeded.0.reason = SuffixInvalidationReasonV2::ReplicateSeed;
    assert_eq!(seeded.seal(), Err(OUT_OF_BOUNDS));
}

#[test]
fn invalidation_rejects_other_schemas_unknown_reasons_and_digests() -> TestResult {
    let encoded = vector(INVALIDATION_VECTOR)?;
    for (index, value, expected) in [
        (0, text("SIV1"), UNSUPPORTED),
        (1, uint(2), UNSUPPORTED),
        (14, uint(6), UNKNOWN),
        (17, Value::Bytes(vec![1; 32]), MISMATCH),
    ] {
        let changed = replaced(&encoded, index, value)?;
        assert_eq!(
            SuffixInvalidationV2::from_canonical_cbor(&changed),
            Err(expected)
        );
    }
    assert_eq!(
        SuffixInvalidationV1::from_canonical_cbor(&encoded),
        Err(UNSUPPORTED)
    );
    let oversized = vec![0; MAX_SUFFIX_INVALIDATION_BYTES_V1 + 1];
    assert_eq!(
        SuffixInvalidationV2::from_canonical_cbor(&oversized),
        Err(OUT_OF_BOUNDS)
    );
    assert_eq!(invalidation().validate(), Err(MISMATCH));
    assert_eq!(invalidation().to_canonical_cbor(), Err(MISMATCH));
    Ok(())
}

#[test]
fn siv1_never_carries_replicate_seed() -> TestResult {
    let mut fields = root_fields(&vector(INVALIDATION_VECTOR)?)?;
    fields[0] = text("SIV1");
    // The first artifact still holds reason 5.
    assert_eq!(
        SuffixInvalidationV1::from_canonical_cbor(&encode(fields.clone())?),
        Err(UNKNOWN)
    );
    fields[10] = Value::Array(Vec::new());
    fields[14] = uint(5);
    assert_eq!(
        SuffixInvalidationV1::from_canonical_cbor(&encode(fields)?),
        Err(UNKNOWN)
    );
    Ok(())
}
