//! Writes the six EPF1 files of a provisional release table for measurement runs.
//!
//! Every budget is the compiled hard cap, and the table that names these files
//! holds throwaway keys. It approves nothing and isn't shipped.
//!
//! `provisional_release_rows <directory> <source-tree-id> <closure-manifest>
//! <failure-policy>` writes one file per table row into `<directory>`.

use std::error::Error;
use std::path::Path;

use pos_conformance::{
    evaluator_identity_digest_v1, hex_digest, ExecutionProfileCapabilitiesV1,
    ExecutionProfileCompatibilityV1, ExecutionProfileRowV1 as Row, ExecutionProfileV1,
    ReproducibilityClassV1, AIR_GAPPED_CLOSURE_PREFIX_V1, CLASSIFICATION_BUNDLE_PREFIX_V1,
    DETERMINISTIC_BUDGET_HARD_CAPS_V1, EVALUATOR_IDENTITY_PREFIX_V1, FAILURE_POLICY_PREFIX_V1,
    UNKNOWN_EDGE_POLICY_PREFIX_V1,
};

/// The digests that the typed artifact rules of the rows name.
struct Named {
    closure: [u8; 32],
    evaluator: [u8; 32],
    failure_policy: [u8; 32],
}

const fn file_name(row: Row) -> &'static str {
    match row {
        Row::LiveLocal => "live-local.epf1",
        Row::LiveAirGapped => "live-air-gapped.epf1",
        Row::ReplayLocal => "replay-local.epf1",
        Row::ReplayAirGapped => "replay-air-gapped.epf1",
        Row::DeterministicLocal => "deterministic-local.epf1",
        Row::DeterministicAirGapped => "deterministic-air-gapped.epf1",
    }
}

fn classes(row: Row) -> Vec<ReproducibilityClassV1> {
    match row {
        Row::LiveLocal | Row::LiveAirGapped => vec![ReproducibilityClassV1::LiveUnverified],
        Row::ReplayLocal | Row::ReplayAirGapped => vec![ReproducibilityClassV1::RecordedReplay],
        Row::DeterministicLocal | Row::DeterministicAirGapped => vec![
            ReproducibilityClassV1::ProfileRecomputation,
            ReproducibilityClassV1::CrossProfileConformance,
        ],
    }
}

/// The untyped rule of every row, then the typed rules in ascending order.
fn artifact_rules(row: Row, named: &Named) -> Vec<String> {
    let mut rules = vec!["provisional-measurement-only".to_owned()];
    if matches!(row, Row::LiveAirGapped | Row::DeterministicAirGapped) {
        rules.push(format!(
            "{AIR_GAPPED_CLOSURE_PREFIX_V1}{}",
            hex_digest(&named.closure)
        ));
    }
    if matches!(row, Row::DeterministicLocal | Row::DeterministicAirGapped) {
        let classification = pos_core::factual_classification_bundle_digest();
        rules.extend([
            format!(
                "{CLASSIFICATION_BUNDLE_PREFIX_V1}{}",
                hex_digest(classification.as_bytes())
            ),
            format!(
                "{EVALUATOR_IDENTITY_PREFIX_V1}{}",
                hex_digest(&named.evaluator)
            ),
            format!(
                "{FAILURE_POLICY_PREFIX_V1}{}",
                hex_digest(&named.failure_policy)
            ),
            format!("{UNKNOWN_EDGE_POLICY_PREFIX_V1}full-suffix-from-cut"),
        ]);
    }
    rules
}

fn epf1(row: Row, named: &Named) -> Result<Vec<u8>, Box<dyn Error>> {
    let caps = DETERMINISTIC_BUDGET_HARD_CAPS_V1;
    let mut profile = ExecutionProfileV1 {
        profile_id: row.profile_id().to_owned(),
        semantic_version: "1.0.0".to_owned(),
        reproducibility_classes: classes(row),
        architecture_rules: vec!["x86_64-linux".to_owned()],
        numeric_rules: vec!["ieee754-binary64".to_owned()],
        scheduler_driver_order: vec!["driver-a".to_owned()],
        tick_policy: "fixed-tick".to_owned(),
        schemas_and_upcasters: vec!["schema-v1".to_owned()],
        artifact_rules: artifact_rules(row, named),
        capabilities_and_network: ExecutionProfileCapabilitiesV1 {
            network_allowed: false,
            capability_ids: Vec::new(),
        },
        deterministic_budgets: [
            caps.memory_bytes,
            caps.cpu_fuel,
            caps.host_calls,
            caps.event_count,
            caps.output_bytes,
            caps.storage_bytes,
            caps.execution_steps,
            caps.simulation_time_ns,
        ],
        allowed_operational_differences: Vec::new(),
        compatibility: ExecutionProfileCompatibilityV1 {
            minimum_evaluator_version: "1.0.0".to_owned(),
            maximum_evaluator_version: "1.0.0".to_owned(),
        },
        previous_profile_digest: None,
        profile_digest: [0; 32],
    };
    profile.profile_digest = profile.digest();
    profile.to_canonical_cbor().map_err(Into::into)
}

fn tree_bytes(text: &str) -> Option<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

fn digest_of(path: &str) -> std::io::Result<[u8; 32]> {
    std::fs::read(path).map(|bytes| *blake3::hash(&bytes).as_bytes())
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [directory, tree, closure_manifest, failure_policy] = arguments.as_slice() else {
        return Err(
            "usage: provisional_release_rows <directory> <source-tree-id> \
                    <closure-manifest> <failure-policy>"
                .into(),
        );
    };
    let tree = tree_bytes(tree).ok_or("the source tree ID is not hexadecimal")?;
    let named = Named {
        closure: digest_of(closure_manifest)?,
        evaluator: evaluator_identity_digest_v1(&tree)?,
        failure_policy: digest_of(failure_policy)?,
    };
    for row in Row::ALL {
        std::fs::write(
            Path::new(directory).join(file_name(row)),
            epf1(row, &named)?,
        )?;
    }
    Ok(())
}
