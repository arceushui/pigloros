//! Writes the six EPF1 files of a release table, checks a finished table and
//! shows what its records hold.
//!
//! It chooses no profile value: the input file states every one, and
//! `scripts/release_table.py` writes that file.
//!
//! `release_table_rows write <directory> <input.json>` writes one file per table
//! row into `<directory>`. `release_table_rows check <directory>` loads a
//! finished table with the rules of the release build.
//! `release_table_rows show <directory>` loads it the same way and prints, one
//! line per row, the scope, the profile ID, the semantic version and the
//! profile digest of its EPF1.

use std::collections::BTreeMap;
use std::error::Error;
use std::io::Write as _;
use std::path::Path;

use pos_conformance::{
    evaluator_identity_digest_v1, hex_digest, load_release_table_v1, DeploymentScopeV1,
    ExecutionProfileCapabilitiesV1, ExecutionProfileCompatibilityV1, ExecutionProfileRowV1 as Row,
    ExecutionProfileV1, ReproducibilityClassV1, AIR_GAPPED_CLOSURE_PREFIX_V1,
    CLASSIFICATION_BUNDLE_PREFIX_V1, EVALUATOR_IDENTITY_PREFIX_V1, FAILURE_POLICY_PREFIX_V1,
    UNKNOWN_EDGE_POLICY_PREFIX_V1,
};
use serde::Deserialize;

const USAGE: &str = "usage: release_table_rows write <directory> <input.json>\n       \
                     release_table_rows check <directory>\n       \
                     release_table_rows show <directory>";

/// The values the rows share and the six rows.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    source_tree_id: String,
    air_gapped_closure_digest: String,
    failure_policy_digest: String,
    rows: BTreeMap<String, Profile>,
}

/// The stated EPF1 fields of one row.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    semantic_version: String,
    architecture_rules: Vec<String>,
    numeric_rules: Vec<String>,
    scheduler_driver_order: Vec<String>,
    tick_policy: String,
    schemas_and_upcasters: Vec<String>,
    artifact_rules: Vec<String>,
    network_allowed: bool,
    capability_ids: Vec<String>,
    deterministic_budgets: [u64; 8],
    allowed_operational_differences: Vec<String>,
    minimum_evaluator_version: String,
    maximum_evaluator_version: String,
}

const fn row_name(row: Row) -> &'static str {
    match row {
        Row::LiveLocal => "live-local",
        Row::LiveAirGapped => "live-air-gapped",
        Row::ReplayLocal => "replay-local",
        Row::ReplayAirGapped => "replay-air-gapped",
        Row::DeterministicLocal => "deterministic-local",
        Row::DeterministicAirGapped => "deterministic-air-gapped",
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

/// The stated rules of the row, then its typed rules in ascending order.
fn artifact_rules(row: Row, profile: &Profile, input: &Input, evaluator: &str) -> Vec<String> {
    let mut rules = profile.artifact_rules.clone();
    if matches!(row, Row::LiveAirGapped | Row::DeterministicAirGapped) {
        rules.push(format!(
            "{AIR_GAPPED_CLOSURE_PREFIX_V1}{}",
            input.air_gapped_closure_digest
        ));
    }
    if matches!(row, Row::DeterministicLocal | Row::DeterministicAirGapped) {
        let classification = pos_core::factual_classification_bundle_digest();
        rules.extend([
            format!(
                "{CLASSIFICATION_BUNDLE_PREFIX_V1}{}",
                hex_digest(classification.as_bytes())
            ),
            format!("{EVALUATOR_IDENTITY_PREFIX_V1}{evaluator}"),
            format!("{FAILURE_POLICY_PREFIX_V1}{}", input.failure_policy_digest),
            format!("{UNKNOWN_EDGE_POLICY_PREFIX_V1}full-suffix-from-cut"),
        ]);
    }
    rules
}

fn epf1(
    row: Row,
    profile: &Profile,
    input: &Input,
    evaluator: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut record = ExecutionProfileV1 {
        profile_id: row.profile_id().to_owned(),
        semantic_version: profile.semantic_version.clone(),
        reproducibility_classes: classes(row),
        architecture_rules: profile.architecture_rules.clone(),
        numeric_rules: profile.numeric_rules.clone(),
        scheduler_driver_order: profile.scheduler_driver_order.clone(),
        tick_policy: profile.tick_policy.clone(),
        schemas_and_upcasters: profile.schemas_and_upcasters.clone(),
        artifact_rules: artifact_rules(row, profile, input, evaluator),
        capabilities_and_network: ExecutionProfileCapabilitiesV1 {
            network_allowed: profile.network_allowed,
            capability_ids: profile.capability_ids.clone(),
        },
        deterministic_budgets: profile.deterministic_budgets,
        allowed_operational_differences: profile.allowed_operational_differences.clone(),
        compatibility: ExecutionProfileCompatibilityV1 {
            minimum_evaluator_version: profile.minimum_evaluator_version.clone(),
            maximum_evaluator_version: profile.maximum_evaluator_version.clone(),
        },
        previous_profile_digest: None,
        profile_digest: [0; 32],
    };
    record.profile_digest = record.digest();
    record.to_canonical_cbor().map_err(Into::into)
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

fn write_rows(directory: &str, input: &str) -> Result<(), Box<dyn Error>> {
    let input: Input = serde_json::from_slice(&std::fs::read(input)?)?;
    let tree = tree_bytes(&input.source_tree_id).ok_or("the source tree ID is not hexadecimal")?;
    let evaluator = hex_digest(&evaluator_identity_digest_v1(&tree)?);
    if input.rows.len() != Row::ALL.len() {
        return Err("the input must hold exactly the six rows".into());
    }
    for row in Row::ALL {
        let name = row_name(row);
        let profile = input
            .rows
            .get(name)
            .ok_or_else(|| format!("the input has no row {name}"))?;
        std::fs::write(
            Path::new(directory).join(format!("{name}.epf1")),
            epf1(row, profile, &input, &evaluator)?,
        )?;
    }
    Ok(())
}

fn check(directory: &str) -> Result<(), Box<dyn Error>> {
    load_release_table_v1(Path::new(directory)).map_err(|error| error.to_string())?;
    Ok(())
}

fn show(directory: &str) -> Result<(), Box<dyn Error>> {
    let rows = load_release_table_v1(Path::new(directory)).map_err(|error| error.to_string())?;
    for row in rows {
        let record = ExecutionProfileV1::from_canonical_cbor(&row.epf1)?;
        let scope = match row.scope {
            DeploymentScopeV1::Local => "local",
            DeploymentScopeV1::AirGapped => "air-gapped",
        };
        writeln!(
            std::io::stdout(),
            "{scope} {} semantic_version={} profile_digest={}",
            row.profile_id,
            record.semantic_version,
            hex_digest(&record.profile_digest)
        )?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments.as_slice() {
        ["write", directory, input] => write_rows(directory, input),
        ["check", directory] => check(directory),
        ["show", directory] => show(directory),
        _ => Err(USAGE.into()),
    }
}
