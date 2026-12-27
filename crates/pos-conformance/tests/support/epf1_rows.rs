//! EPF1 records of the six release table rows, shared by the profile rule and
//! release table tests.

use pos_conformance::{
    hex_digest, ExecutionProfileCapabilitiesV1, ExecutionProfileCompatibilityV1,
    ExecutionProfileRowV1 as Row, ExecutionProfileV1, ReproducibilityClassV1,
    AIR_GAPPED_CLOSURE_PREFIX_V1, CLASSIFICATION_BUNDLE_PREFIX_V1, EVALUATOR_IDENTITY_PREFIX_V1,
    FAILURE_POLICY_PREFIX_V1, UNKNOWN_EDGE_POLICY_PREFIX_V1,
};

/// The reviewed source tree ID every test record names.
pub const TREE: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
/// The evaluator identity of [`TREE`].
pub const EVALUATOR_DIGEST: &str =
    "3541283c6fc35837c4cdba4d18d180050c6f0780b3aee82b39cbf207a33d7388";
/// The test failure-policy document.
pub const DOCUMENT: &[u8] = b"failure policy v1\n";
/// The BLAKE3 of [`DOCUMENT`].
pub const DOCUMENT_DIGEST: &str =
    "8b1c5e812acdae3e6e0f0b6eb14ca9e7c96ad63f26747f90beea9c1c41049a82";

/// Own a list of text values.
#[must_use]
pub fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// One typed artifact rule.
#[must_use]
pub fn entry(prefix: &str, value: &str) -> String {
    format!("{prefix}{value}")
}

/// The Air-Gapped closure entry.
#[must_use]
pub fn closure_entry() -> String {
    entry(AIR_GAPPED_CLOSURE_PREFIX_V1, &"cc".repeat(32))
}

/// The classification bundle digest of this source.
#[must_use]
pub fn classification_digest() -> [u8; 32] {
    *pos_core::factual_classification_bundle_digest().as_bytes()
}

/// The typed entries of a deterministic row.
#[must_use]
pub fn deterministic_entries() -> Vec<String> {
    vec![
        entry(
            CLASSIFICATION_BUNDLE_PREFIX_V1,
            &hex_digest(&classification_digest()),
        ),
        entry(EVALUATOR_IDENTITY_PREFIX_V1, EVALUATOR_DIGEST),
        entry(FAILURE_POLICY_PREFIX_V1, DOCUMENT_DIGEST),
        entry(UNKNOWN_EDGE_POLICY_PREFIX_V1, "reject"),
    ]
}

/// The typed entries of a row.
#[must_use]
pub fn typed_entries(row: Row) -> Vec<String> {
    match row {
        Row::LiveAirGapped => vec![closure_entry()],
        Row::DeterministicLocal => deterministic_entries(),
        Row::DeterministicAirGapped => [vec![closure_entry()], deterministic_entries()].concat(),
        _ => Vec::new(),
    }
}

/// All artifact rules of a row.
#[must_use]
pub fn rules(row: Row) -> Vec<String> {
    [owned(&["draft-rule"]), typed_entries(row)].concat()
}

/// The reproducibility classes of a row.
#[must_use]
pub fn classes(row: Row) -> Vec<ReproducibilityClassV1> {
    match row {
        Row::LiveLocal | Row::LiveAirGapped => vec![ReproducibilityClassV1::LiveUnverified],
        Row::ReplayLocal | Row::ReplayAirGapped => vec![ReproducibilityClassV1::RecordedReplay],
        _ => vec![
            ReproducibilityClassV1::ProfileRecomputation,
            ReproducibilityClassV1::CrossProfileConformance,
        ],
    }
}

/// An unsealed record that passes every rule of its row.
#[must_use]
pub fn profile(row: Row) -> ExecutionProfileV1 {
    ExecutionProfileV1 {
        profile_id: row.profile_id().to_owned(),
        semantic_version: "1.0.0".to_owned(),
        reproducibility_classes: classes(row),
        architecture_rules: owned(&["x86_64-linux"]),
        numeric_rules: owned(&["ieee754-binary64"]),
        scheduler_driver_order: owned(&["driver-a", "driver-b"]),
        tick_policy: "fixed-tick".to_owned(),
        schemas_and_upcasters: owned(&["schema-v1"]),
        artifact_rules: rules(row),
        capabilities_and_network: ExecutionProfileCapabilitiesV1 {
            network_allowed: false,
            capability_ids: Vec::new(),
        },
        deterministic_budgets: [1, 2, 3, 4, 5, 6, 7, 8],
        allowed_operational_differences: Vec::new(),
        compatibility: ExecutionProfileCompatibilityV1 {
            minimum_evaluator_version: "1.0.0".to_owned(),
            maximum_evaluator_version: "1.0.0".to_owned(),
        },
        previous_profile_digest: None,
        profile_digest: [0; 32],
    }
}

/// Encode a record under its own digest.
///
/// # Errors
///
/// Returns the codec error of an invalid record.
pub fn sealed(mut profile: ExecutionProfileV1) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    profile.profile_digest = profile.digest();
    profile.to_canonical_cbor().map_err(Into::into)
}
