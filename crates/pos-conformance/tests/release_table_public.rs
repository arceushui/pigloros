//! Public-interface tests for the release table build input.
//!
//! The keys, dossiers and documents are throwaway test values derived from fixed
//! bytes; none is a real key or dossier.

#[path = "support/epf1_rows.rs"]
pub mod epf1_rows;

use epf1_rows::{profile, sealed, DOCUMENT, DOCUMENT_DIGEST};
use pos_conformance::{
    draft_execution_profile_bytes_v1, hex_digest, host_verified_execution_profile_bytes_v1,
    load_release_table_v1, release_table_epf1_v1, shared_primitives::decode_hex_digest,
    BundleContractErrorV1, DeploymentScopeV1, ExecutionProfileContractErrorV1,
    ExecutionProfileRowV1 as Row, ExecutionProfileRuleErrorV1 as RuleError, ExecutionProfileV1,
    ReleaseTableErrorV1 as Error, ReleaseTupleV1, DETERMINISTIC_BUDGET_HARD_CAPS_V1,
    DRAFT_TRUST_POLICY_OPERATOR_KEY_V1, MAX_RELEASE_TABLE_FILE_BYTES_V1,
    MAX_RELEASE_TABLE_MANIFEST_BYTES_V1, RELEASE_TABLE_DIR_ENV_V1, RELEASE_TABLE_MANIFEST_V1,
};
use pos_core::test_trust_keys::{is_test_trust_key_v1, TEST_TRUST_KEYS_V1};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TREE_HEX: &str = "000102030405060708090a0b0c0d0e0f10111213";
const BLOB_ID: &str = "1111111111111111111111111111111111111111";
const DOCUMENT_NAME: &str = "failure-policy.md";
const DOCUMENT_PATH: &str = "docs/counterfactual-failure-policy.md";
/// Set by the build validation script to receive the valid test table.
const TABLE_OUT_ENV: &str = "PIGLOROS_TEST_RELEASE_TABLE_OUT";

/// A directory removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> TestResult<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "pigloros-release-table-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

const fn scope_text(scope: DeploymentScopeV1) -> &'static str {
    match scope {
        DeploymentScopeV1::Local => "local",
        DeploymentScopeV1::AirGapped => "air-gapped",
    }
}

fn file_name(row: Row, extension: &str) -> String {
    format!(
        "{}.{}.{extension}",
        row.profile_id(),
        scope_text(row.scope())
    )
}

/// A throwaway operator public key.
fn operator_key(seed: u8) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    hex_digest(&key.verifying_key().to_bytes())
}

fn scope_key(scope: DeploymentScopeV1) -> String {
    match scope {
        DeploymentScopeV1::Local => operator_key(0x81),
        DeploymentScopeV1::AirGapped => operator_key(0x82),
    }
}

/// A throwaway genesis digest, different per scope and from every key.
const fn genesis(scope: DeploymentScopeV1) -> [u8; 32] {
    match scope {
        DeploymentScopeV1::Local => [0x33; 32],
        DeploymentScopeV1::AirGapped => [0x44; 32],
    }
}

fn anchor(scope: DeploymentScopeV1) -> Value {
    json!({
        "policy_id": format!("test-{}", scope_text(scope)),
        "operator_public_key": scope_key(scope),
        "genesis_tps1_digest": hex_digest(&genesis(scope)),
    })
}

fn failure_item() -> Value {
    json!({ "path": DOCUMENT_PATH, "git_blob_id": BLOB_ID, "blake3": DOCUMENT_DIGEST })
}

fn dossier_block(row: Row) -> Value {
    let mut block = json!({
        "profile_id": row.profile_id(),
        "scope": scope_text(row.scope()),
        "signing_key_id": "deployment-operator",
        "signing_root_version": 1,
        "operator_public_key": scope_key(row.scope()),
    });
    if matches!(row, Row::DeterministicLocal | Row::DeterministicAirGapped) {
        block["failure_policy"] = failure_item();
    }
    block
}

fn dossier_text(block: &str) -> String {
    format!("# Throwaway test dossier\n\n```pigloros-release-row\n{block}\n```\n")
}

fn manifest_row(row: Row) -> Value {
    json!({
        "profile_id": row.profile_id(),
        "scope": scope_text(row.scope()),
        "epf1": file_name(row, "epf1"),
        "dossier": file_name(row, "md"),
    })
}

/// A test table before it is written; tests edit it first.
struct Table {
    profiles: Vec<ExecutionProfileV1>,
    blocks: Vec<Value>,
    manifest: Value,
}

impl Table {
    fn new() -> Self {
        let rows: Vec<Value> = Row::ALL.into_iter().map(manifest_row).collect();
        Self {
            profiles: Row::ALL.into_iter().map(profile).collect(),
            blocks: Row::ALL.into_iter().map(dossier_block).collect(),
            manifest: json!({
                "source_tree_id": TREE_HEX,
                "local_anchor": anchor(DeploymentScopeV1::Local),
                "air_gapped_anchor": anchor(DeploymentScopeV1::AirGapped),
                "failure_policy": {
                    "file": DOCUMENT_NAME,
                    "path": DOCUMENT_PATH,
                    "git_mode": "100644",
                },
                "rows": rows,
            }),
        }
    }

    fn write(&self, directory: &Path) -> TestResult {
        for ((row, record), block) in Row::ALL.into_iter().zip(&self.profiles).zip(&self.blocks) {
            std::fs::write(
                directory.join(file_name(row, "epf1")),
                sealed(record.clone())?,
            )?;
            std::fs::write(
                directory.join(file_name(row, "md")),
                dossier_text(&block.to_string()),
            )?;
        }
        std::fs::write(directory.join(DOCUMENT_NAME), DOCUMENT)?;
        write_manifest(directory, &self.manifest)
    }

    fn scratch(&self) -> TestResult<Scratch> {
        let scratch = Scratch::new()?;
        self.write(&scratch.0)?;
        Ok(scratch)
    }
}

fn write_manifest(directory: &Path, manifest: &Value) -> TestResult {
    std::fs::write(
        directory.join(RELEASE_TABLE_MANIFEST_V1),
        manifest.to_string(),
    )
    .map_err(Into::into)
}

fn load(directory: &Path) -> Result<Vec<ReleaseTupleV1<'static>>, Error> {
    load_release_table_v1(directory)
}

fn refusal(table: &Table) -> TestResult<Error> {
    let scratch = table.scratch()?;
    load(&scratch.0)
        .err()
        .ok_or_else(|| "the table was accepted".into())
}

fn assert_refused(edit: impl FnOnce(&mut Table), expected: &Error) -> TestResult {
    let mut table = Table::new();
    edit(&mut table);
    assert_eq!(&refusal(&table)?, expected);
    Ok(())
}

fn assert_accepted(edit: impl FnOnce(&mut Table)) -> TestResult {
    let mut table = Table::new();
    edit(&mut table);
    let scratch = table.scratch()?;
    assert_eq!(load(&scratch.0).map(|rows| rows.len()), Ok(6));
    Ok(())
}

/// Refusal of the valid table after `change` edited the written directory.
fn assert_directory_refused(
    change: impl FnOnce(&Path) -> TestResult,
    matches: impl FnOnce(&Error) -> bool,
) -> TestResult {
    let scratch = Table::new().scratch()?;
    change(&scratch.0)?;
    let error = load(&scratch.0).err().ok_or("the table was accepted")?;
    assert!(matches(&error), "unexpected refusal: {error}");
    Ok(())
}

fn first_dossier() -> String {
    file_name(Row::LiveLocal, "md")
}

fn row_index(row: Row) -> usize {
    Row::ALL.iter().position(|known| *known == row).unwrap_or(0)
}

#[test]
fn a_valid_table_returns_the_exact_bytes_per_row() -> TestResult {
    let scratch = Scratch::new()?;
    let directory =
        std::env::var_os(TABLE_OUT_ENV).map_or_else(|| scratch.0.clone(), PathBuf::from);
    Table::new().write(&directory)?;
    let rows = load(&directory)?;
    assert_eq!(rows.len(), 6);
    for (row, tuple) in Row::ALL.into_iter().zip(&rows) {
        let epf1 = std::fs::read(directory.join(file_name(row, "epf1")))?;
        let dossier = std::fs::read(directory.join(file_name(row, "md")))?;
        assert_eq!(
            release_table_epf1_v1(&rows, row.profile_id(), row.scope()),
            Some(epf1.as_slice())
        );
        assert_eq!(
            (tuple.profile_id.as_ref(), tuple.scope),
            (row.profile_id(), row.scope())
        );
        assert_eq!(tuple.epf1_digest, *blake3::hash(&epf1).as_bytes());
        assert_eq!(tuple.dossier_digest, *blake3::hash(&dossier).as_bytes());
        assert_eq!(tuple.source_tree_id, epf1_rows::TREE);
        assert_eq!(
            tuple.anchor_policy_id,
            format!("test-{}", scope_text(row.scope()))
        );
        assert_eq!(
            hex_digest(&tuple.operator_public_key),
            scope_key(row.scope())
        );
        assert_eq!(tuple.genesis_tps1_digest, genesis(row.scope()));
        assert_eq!(tuple.signing_key_id, "deployment-operator");
        assert_eq!(tuple.signing_root_version, 1);
        assert_eq!(tuple.deployment_tuple().epf1, epf1.as_slice());
    }
    Ok(())
}

#[test]
fn unknown_pairs_and_an_empty_table_are_refused() -> TestResult {
    let scratch = Table::new().scratch()?;
    let rows = load(&scratch.0)?;
    for (profile_id, scope) in [
        ("live-local-v1", DeploymentScopeV1::AirGapped),
        ("deterministic-air-gapped-v1", DeploymentScopeV1::Local),
        ("other-v1", DeploymentScopeV1::Local),
    ] {
        assert_eq!(release_table_epf1_v1(&rows, profile_id, scope), None);
    }
    for row in Row::ALL {
        assert_eq!(
            release_table_epf1_v1(&[], row.profile_id(), row.scope()),
            None
        );
    }
    Ok(())
}

#[test]
fn a_draft_profile_is_refused_in_its_row() -> TestResult {
    for row in [
        Row::ReplayLocal,
        Row::ReplayAirGapped,
        Row::DeterministicLocal,
        Row::DeterministicAirGapped,
    ] {
        let record = draft_execution_profile_bytes_v1(row.profile_id())?;
        let name = file_name(row, "epf1");
        assert_directory_refused(
            |directory| std::fs::write(directory.join(&name), record).map_err(Into::into),
            |error| *error == Error::Draft(name.clone()),
        )?;
    }
    Ok(())
}

#[test]
fn a_build_without_an_input_refuses_every_row() {
    assert_eq!(RELEASE_TABLE_DIR_ENV_V1, "PIGLOROS_RELEASE_TABLE_DIR");
    for row in Row::ALL {
        assert_eq!(
            host_verified_execution_profile_bytes_v1(row.profile_id(), row.scope()),
            Err(BundleContractErrorV1::ProfileInvalid)
        );
    }
}

#[test]
fn the_table_rules_apply() -> TestResult {
    assert_refused(
        |table| {
            if let Some(rows) = table.manifest["rows"].as_array_mut() {
                rows.remove(0);
            }
        },
        &Error::Rule(RuleError::MissingRow),
    )?;
    for row in [Row::DeterministicLocal, Row::DeterministicAirGapped] {
        assert_refused(
            |table| {
                if let Some(rows) = table.manifest["rows"].as_array_mut() {
                    rows.remove(row_index(row));
                }
            },
            &Error::Rule(RuleError::MissingRow),
        )?;
    }
    assert_refused(
        |table| {
            if let Some(rows) = table.manifest["rows"].as_array_mut() {
                rows.push(manifest_row(Row::LiveLocal));
            }
        },
        &Error::Rule(RuleError::DuplicateRow),
    )?;
    assert_refused(
        |table| table.manifest["rows"][0]["profile_id"] = json!("other-v1"),
        &Error::Rule(RuleError::UnknownRow),
    )?;
    assert_refused(
        |table| {
            table.profiles[row_index(Row::ReplayAirGapped)].deterministic_budgets[0] = 9;
        },
        &Error::Rule(RuleError::ReplayBytesDiffer),
    )?;
    assert_refused(
        |table| table.manifest["source_tree_id"] = json!("22".repeat(20)),
        &Error::Rule(RuleError::EvaluatorIdentityMismatch),
    )?;
    assert_refused(
        |table| table.manifest["failure_policy"]["git_mode"] = json!("100755"),
        &Error::Rule(RuleError::DossierFileMode),
    )?;
    assert_refused(
        |table| table.manifest["failure_policy"]["path"] = json!("docs/other.md"),
        &Error::Rule(RuleError::DossierPathMismatch),
    )
}

#[test]
fn undecodable_epf1_bytes_are_refused() -> TestResult {
    assert_directory_refused(
        |directory| {
            std::fs::write(directory.join(file_name(Row::LiveLocal, "epf1")), [0xff])
                .map_err(Into::into)
        },
        |error| {
            *error
                == Error::Rule(RuleError::InvalidEpf1(
                    ExecutionProfileContractErrorV1::InvalidEncoding,
                ))
        },
    )
}

#[test]
fn a_stated_digest_must_equal_the_bytes() -> TestResult {
    let scratch = Table::new().scratch()?;
    let mut table = Table::new();
    for (index, row) in Row::ALL.into_iter().enumerate() {
        for (field, extension) in [("epf1_blake3", "epf1"), ("dossier_blake3", "md")] {
            let bytes = std::fs::read(scratch.0.join(file_name(row, extension)))?;
            table.manifest["rows"][index][field] =
                json!(hex_digest(blake3::hash(&bytes).as_bytes()));
        }
    }
    let stated = table.scratch()?;
    assert_eq!(load(&stated.0).map(|rows| rows.len()), Ok(6));
    for (field, extension) in [("epf1_blake3", "epf1"), ("dossier_blake3", "md")] {
        for value in ["44".repeat(32), "not hex".to_owned()] {
            assert_refused(
                |table| table.manifest["rows"][0][field] = json!(value),
                &Error::StatedDigest(file_name(Row::LiveLocal, extension)),
            )?;
        }
    }
    Ok(())
}

#[test]
fn a_dossier_names_the_one_signing_root() -> TestResult {
    for (field, value) in [
        ("signing_key_id", json!("other-operator")),
        ("signing_root_version", json!(2)),
    ] {
        assert_refused(
            |table| table.blocks[0][field] = value,
            &Error::SigningRoot(first_dossier()),
        )?;
    }
    for value in [json!(operator_key(0x82)), json!("not a key")] {
        assert_refused(
            |table| table.blocks[0]["operator_public_key"] = value,
            &Error::OperatorKey(first_dossier()),
        )?;
    }
    Ok(())
}

/// The list is derived here from every seed in the trust fixtures, so that a new
/// one cannot be left out.
#[test]
fn the_test_keys_are_those_of_the_seeds_and_the_draft_authority() -> TestResult {
    let trust = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance/trust");
    let mut derived = vec![hex_digest(&DRAFT_TRUST_POLICY_OPERATOR_KEY_V1)];
    for entry in std::fs::read_dir(trust)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "seed")
        {
            let seed = decode_hex_digest(std::fs::read_to_string(path)?.trim_end())
                .ok_or("a seed is not 64 hex digits")?;
            let key = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
            derived.push(hex_digest(&key.to_bytes()));
        }
    }
    let mut listed = TEST_TRUST_KEYS_V1.map(str::to_owned).to_vec();
    derived.sort();
    listed.sort();
    assert_eq!(derived, listed);
    for key in derived {
        let key = decode_hex_digest(&key).ok_or("a key is not 64 hex digits")?;
        assert!(is_test_trust_key_v1(&key));
    }
    assert!(!is_test_trust_key_v1(&[0x81; 32]));
    Ok(())
}

#[test]
fn no_anchor_names_a_public_test_key() -> TestResult {
    for anchor in ["local_anchor", "air_gapped_anchor"] {
        for key in TEST_TRUST_KEYS_V1 {
            assert_refused(
                |table| table.manifest[anchor]["operator_public_key"] = json!(key),
                &Error::TestKey,
            )?;
        }
    }
    Ok(())
}

#[test]
fn a_dossier_names_its_own_row() -> TestResult {
    for (field, value) in [
        ("profile_id", json!("replay-v1")),
        ("scope", json!("air-gapped")),
    ] {
        assert_refused(
            |table| table.blocks[0][field] = value,
            &Error::DossierRow(first_dossier()),
        )?;
    }
    Ok(())
}

#[test]
fn the_two_scopes_have_different_operator_keys() -> TestResult {
    assert_refused(
        |table| {
            let key = scope_key(DeploymentScopeV1::Local);
            table.manifest["air_gapped_anchor"]["operator_public_key"] = json!(key);
            for (row, block) in Row::ALL.into_iter().zip(&mut table.blocks) {
                if row.scope() == DeploymentScopeV1::AirGapped {
                    block["operator_public_key"] = json!(key);
                }
            }
        },
        &Error::Rule(RuleError::AnchorShared),
    )
}

#[test]
fn hard_caps_have_their_compiled_values() {
    let caps = DETERMINISTIC_BUDGET_HARD_CAPS_V1;
    assert_eq!(
        cap_slots(),
        [
            1_073_741_824,
            1_000_000_000,
            1_000_000,
            1_000_000,
            67_108_864,
            1_073_741_824,
            1_000_000_000,
            86_400_000_000_000,
        ]
    );
    assert_eq!(caps.memory_bytes, 1 << 30);
}

const fn cap_slots() -> [u64; 8] {
    let caps = DETERMINISTIC_BUDGET_HARD_CAPS_V1;
    [
        caps.memory_bytes,
        caps.cpu_fuel,
        caps.host_calls,
        caps.event_count,
        caps.output_bytes,
        caps.storage_bytes,
        caps.execution_steps,
        caps.simulation_time_ns,
    ]
}

#[test]
fn a_ceiling_may_equal_its_hard_cap_and_not_exceed_it() -> TestResult {
    assert_accepted(|table| {
        for record in &mut table.profiles {
            record.deterministic_budgets = cap_slots();
        }
    })?;
    for (slot, cap) in cap_slots().into_iter().enumerate() {
        assert_refused(
            |table| table.profiles[0].deterministic_budgets[slot] = cap + 1,
            &Error::Budget(file_name(Row::LiveLocal, "epf1")),
        )?;
    }
    Ok(())
}

#[test]
fn only_the_deterministic_dossiers_carry_the_failure_policy_item() -> TestResult {
    assert_refused(
        |table| table.blocks[0]["failure_policy"] = failure_item(),
        &Error::FailurePolicyItem(first_dossier()),
    )?;
    assert_refused(
        |table| {
            let index = row_index(Row::DeterministicLocal);
            table.blocks[index]["failure_policy"] = Value::Null;
        },
        &Error::FailurePolicyItem(file_name(Row::DeterministicLocal, "md")),
    )
}

fn with_item(field: &'static str, value: Value) -> impl FnOnce(&mut Table) {
    move |table| {
        let index = row_index(Row::DeterministicAirGapped);
        table.blocks[index]["failure_policy"][field] = value;
    }
}

#[test]
fn the_failure_policy_items_are_checked() -> TestResult {
    assert_refused(
        with_item("git_blob_id", json!("55".repeat(20))),
        &Error::GitBlobId,
    )?;
    for value in ["55".repeat(19), "55".repeat(21), "AA".repeat(20)] {
        assert_refused(
            with_item("git_blob_id", json!(value)),
            &Error::Hex("git_blob_id"),
        )?;
    }
    assert_refused(with_item("blake3", json!("55")), &Error::Hex("blake3"))?;
    assert_refused(
        with_item("blake3", json!("55".repeat(32))),
        &Error::Rule(RuleError::DossierDigestMismatch),
    )?;
    assert_refused(
        with_item("path", json!("../failure-policy.md")),
        &Error::Rule(RuleError::DossierPath),
    )?;
    assert_directory_refused(
        |directory| {
            std::fs::write(directory.join(DOCUMENT_NAME), b"another document\n").map_err(Into::into)
        },
        |error| *error == Error::Rule(RuleError::DossierDigestMismatch),
    )
}

#[test]
fn malformed_manifest_values_are_refused() -> TestResult {
    for field in ["operator_public_key", "genesis_tps1_digest"] {
        assert_refused(
            |table| table.manifest["local_anchor"][field] = json!("AB".repeat(32)),
            &Error::Hex(if field == "operator_public_key" {
                "operator_public_key"
            } else {
                "genesis_tps1_digest"
            }),
        )?;
    }
    assert_refused(
        |table| table.manifest["source_tree_id"] = json!("22".repeat(19)),
        &Error::Hex("source_tree_id"),
    )
}

#[test]
fn the_manifest_and_block_refuse_unknown_fields() -> TestResult {
    let manifest_error = |error: &Error| matches!(error, Error::Manifest(_));
    let manifest_edits: [fn(&mut Value); 5] = [
        |manifest: &mut Value| manifest["extra"] = json!(1),
        |manifest: &mut Value| manifest["local_anchor"]["extra"] = json!(1),
        |manifest: &mut Value| manifest["failure_policy"]["extra"] = json!(1),
        |manifest: &mut Value| manifest["rows"][0]["extra"] = json!(1),
        |manifest: &mut Value| manifest["rows"][0]["scope"] = json!("Local"),
    ];
    for edit in manifest_edits {
        let mut table = Table::new();
        edit(&mut table.manifest);
        assert!(manifest_error(&refusal(&table)?));
    }
    assert_directory_refused(
        |directory| {
            std::fs::write(
                directory.join(RELEASE_TABLE_MANIFEST_V1),
                r#"{"source_tree_id":"a","source_tree_id":"b"}"#,
            )
            .map_err(Into::into)
        },
        manifest_error,
    )?;
    let block_edits: [fn(&mut Value); 2] = [
        |block: &mut Value| block["extra"] = json!(1),
        |block: &mut Value| block["signing_root_version"] = json!("1"),
    ];
    for edit in block_edits {
        let mut table = Table::new();
        edit(&mut table.blocks[0]);
        assert!(matches!(
            refusal(&table)?,
            Error::DossierFields(name, _) if name == first_dossier()
        ));
    }
    let mut table = Table::new();
    let index = row_index(Row::DeterministicLocal);
    table.blocks[index]["failure_policy"]["extra"] = json!(1);
    assert!(matches!(refusal(&table)?, Error::DossierFields(_, _)));
    Ok(())
}

/// What a list at a record position is told.
const NOT_AN_OBJECT: &str = "expected a JSON object";

#[test]
fn a_record_given_as_an_unnamed_list_is_refused() -> TestResult {
    let manifest_edits: [fn(&mut Value); 5] = [
        |manifest: &mut Value| {
            *manifest = json!([
                manifest["source_tree_id"],
                manifest["local_anchor"],
                manifest["air_gapped_anchor"],
                manifest["failure_policy"],
                manifest["rows"],
            ]);
        },
        |manifest: &mut Value| {
            let anchor = &mut manifest["local_anchor"];
            *anchor = json!([
                anchor["policy_id"],
                anchor["operator_public_key"],
                anchor["genesis_tps1_digest"],
            ]);
        },
        |manifest: &mut Value| {
            let anchor = &mut manifest["air_gapped_anchor"];
            *anchor = json!([
                anchor["policy_id"],
                anchor["operator_public_key"],
                anchor["genesis_tps1_digest"],
            ]);
        },
        |manifest: &mut Value| {
            manifest["failure_policy"] = json!([DOCUMENT_NAME, DOCUMENT_PATH, "100644"]);
        },
        |manifest: &mut Value| {
            let row = &mut manifest["rows"][0];
            *row = json!([
                row["profile_id"],
                row["scope"],
                row["epf1"],
                row["dossier"],
                null,
                null,
            ]);
        },
    ];
    for edit in manifest_edits {
        let mut table = Table::new();
        edit(&mut table.manifest);
        assert!(matches!(
            refusal(&table)?,
            Error::Manifest(message) if message.contains(NOT_AN_OBJECT)
        ));
    }
    let block_edits: [fn(&mut Value); 2] = [
        |block: &mut Value| {
            *block = json!([
                block["profile_id"],
                block["scope"],
                block["signing_key_id"],
                block["signing_root_version"],
                block["operator_public_key"],
                block["failure_policy"],
            ]);
        },
        |block: &mut Value| {
            block["failure_policy"] = json!([DOCUMENT_PATH, BLOB_ID, DOCUMENT_DIGEST]);
        },
    ];
    let index = row_index(Row::DeterministicLocal);
    for edit in block_edits {
        let mut table = Table::new();
        edit(&mut table.blocks[index]);
        assert!(matches!(
            refusal(&table)?,
            Error::DossierFields(name, message)
                if name == file_name(Row::DeterministicLocal, "md")
                    && message.contains(NOT_AN_OBJECT)
        ));
    }
    Ok(())
}

#[test]
fn a_repeated_field_of_a_nested_record_is_refused() -> TestResult {
    let block = dossier_block(Row::LiveLocal).to_string();
    let repeated = block.replacen('{', r#"{"scope":"local","#, 1);
    assert_directory_refused(
        with_first_dossier(dossier_text(&repeated).into_bytes()),
        |error| matches!(error, Error::DossierFields(name, _) if *name == first_dossier()),
    )
}

fn with_first_dossier(bytes: Vec<u8>) -> impl FnOnce(&Path) -> TestResult {
    move |directory| std::fs::write(directory.join(first_dossier()), bytes).map_err(Into::into)
}

#[test]
fn a_dossier_holds_exactly_one_block() -> TestResult {
    let block = dossier_block(Row::LiveLocal).to_string();
    let valid = dossier_text(&block);
    for text in [
        "# No block\n".to_owned(),
        format!("{valid}\n{valid}"),
        format!("The pigloros-release-row block follows.\n{valid}"),
        format!("```pigloros-release-row\n{block}\n"),
        format!("  ```pigloros-release-row\n{block}\n```\n"),
        format!("```pigloros-release-row {block}\n```\n"),
        valid.replace('\n', "\r\n"),
    ] {
        assert_directory_refused(with_first_dossier(text.into_bytes()), |error| {
            *error == Error::DossierBlock(first_dossier())
        })?;
    }
    assert_directory_refused(with_first_dossier(vec![0xff]), |error| {
        *error == Error::DossierBlock(first_dossier())
    })?;
    let scratch = Table::new().scratch()?;
    with_first_dossier(format!("```pigloros-release-row\n{block}\n```").into_bytes())(&scratch.0)?;
    assert_eq!(load(&scratch.0).map(|rows| rows.len()), Ok(6));
    Ok(())
}

#[test]
fn file_sizes_are_bounded() -> TestResult {
    let dossier = dossier_text(&dossier_block(Row::LiveLocal).to_string());
    let padded = |length: usize| {
        let mut bytes = dossier.clone().into_bytes();
        bytes.resize(length, b' ');
        bytes
    };
    let scratch = Table::new().scratch()?;
    with_first_dossier(padded(MAX_RELEASE_TABLE_FILE_BYTES_V1))(&scratch.0)?;
    assert_eq!(load(&scratch.0).map(|rows| rows.len()), Ok(6));
    assert_directory_refused(
        with_first_dossier(padded(MAX_RELEASE_TABLE_FILE_BYTES_V1 + 1)),
        |error| *error == Error::FileTooLarge(first_dossier()),
    )?;

    let mut manifest = Table::new().manifest.to_string().into_bytes();
    manifest.resize(MAX_RELEASE_TABLE_MANIFEST_BYTES_V1, b' ');
    let path = scratch.0.join(RELEASE_TABLE_MANIFEST_V1);
    with_first_dossier(dossier.clone().into_bytes())(&scratch.0)?;
    std::fs::write(&path, &manifest)?;
    assert_eq!(load(&scratch.0).map(|rows| rows.len()), Ok(6));
    manifest.push(b' ');
    std::fs::write(&path, &manifest)?;
    assert_eq!(
        load(&scratch.0),
        Err(Error::FileTooLarge(RELEASE_TABLE_MANIFEST_V1.to_owned()))
    );
    assert_eq!(MAX_RELEASE_TABLE_FILE_BYTES_V1, 1_048_576);
    assert_eq!(MAX_RELEASE_TABLE_MANIFEST_BYTES_V1, 65_536);
    Ok(())
}

#[test]
fn the_directory_path_is_absolute() {
    assert_eq!(
        load(Path::new("release-table")),
        Err(Error::RelativeDirectory)
    );
}

#[test]
fn file_names_are_plain_names_of_regular_files() -> TestResult {
    for name in ["", ".", "..", "../outside.epf1", "a/b", "a\\b"] {
        assert_refused(
            |table| table.manifest["rows"][0]["epf1"] = json!(name),
            &Error::FileName(name.to_owned()),
        )?;
    }
    for name in [
        RELEASE_TABLE_MANIFEST_V1.to_owned(),
        DOCUMENT_NAME.to_owned(),
        first_dossier(),
    ] {
        let unreadable = |error: &Error| matches!(error, Error::ReadFile(file, _) if *file == name);
        assert_directory_refused(
            |directory| std::fs::remove_file(directory.join(&name)).map_err(Into::into),
            unreadable,
        )?;
        assert_directory_refused(
            |directory| {
                let path = directory.join(&name);
                std::fs::remove_file(&path)?;
                std::fs::create_dir(path).map_err(Into::into)
            },
            unreadable,
        )?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_symlink_is_refused() -> TestResult {
    assert_directory_refused(
        |directory| {
            let target = directory.join("target.md");
            let link = directory.join(first_dossier());
            std::fs::rename(&link, &target)?;
            std::os::unix::fs::symlink(&target, &link).map_err(Into::into)
        },
        |error| matches!(error, Error::ReadFile(file, _) if *file == first_dossier()),
    )
}
