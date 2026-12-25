#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

//! Public-interface tests for the EPF1 deployment-table profile rules.

use pos_conformance::{
    budget_digest_v1, check_deterministic_pairing_v1, check_execution_profile_v1,
    check_failure_policy_dossier_item_v1, evaluator_identity_digest_v1, hex_digest,
    numeric_profile_digest_v1, scheduler_digest_v1, validate_artifact_rules_v1,
    validate_release_table_v1, ArtifactRuleValuesV1, DeploymentAnchorV1, DeploymentScopeV1,
    DeploymentTupleV1, ExecutionProfileCapabilitiesV1, ExecutionProfileCompatibilityV1,
    ExecutionProfileContractErrorV1, ExecutionProfileRowV1, ExecutionProfileRuleErrorV1,
    ExecutionProfileV1, FailurePolicyDossierItemV1, ReleaseFailurePolicyV1, ReproducibilityClassV1,
    ReviewedTreeFileV1, UnknownEdgePolicyV1, AIR_GAPPED_CLOSURE_PREFIX_V1, BUDGET_DIGEST_DOMAIN_V1,
    CLASSIFICATION_BUNDLE_PREFIX_V1, EVALUATOR_IDENTITY_DOMAIN_V1, EVALUATOR_IDENTITY_PREFIX_V1,
    FAILURE_POLICY_PREFIX_V1, NUMERIC_DIGEST_DOMAIN_V1, SCHEDULER_DIGEST_DOMAIN_V1,
    UNKNOWN_EDGE_POLICY_PREFIX_V1,
};

use ExecutionProfileRowV1 as Row;
use ExecutionProfileRuleErrorV1 as RuleError;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TREE: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const EVALUATOR_DIGEST: &str = "3541283c6fc35837c4cdba4d18d180050c6f0780b3aee82b39cbf207a33d7388";
const DOCUMENT: &[u8] = b"failure policy v1\n";
const DOCUMENT_DIGEST: &str = "8b1c5e812acdae3e6e0f0b6eb14ca9e7c96ad63f26747f90beea9c1c41049a82";
const PATH: &str = "docs/failure-policy.md";

fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn entry(prefix: &str, value: &str) -> String {
    format!("{prefix}{value}")
}

fn closure_entry() -> String {
    entry(AIR_GAPPED_CLOSURE_PREFIX_V1, &"cc".repeat(32))
}

fn classification_digest() -> [u8; 32] {
    *pos_core::factual_classification_bundle_digest().as_bytes()
}

fn document_digest() -> [u8; 32] {
    *blake3::hash(DOCUMENT).as_bytes()
}

fn deterministic_entries() -> Vec<String> {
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

fn typed_entries(row: Row) -> Vec<String> {
    match row {
        Row::LiveAirGapped => vec![closure_entry()],
        Row::DeterministicLocal => deterministic_entries(),
        Row::DeterministicAirGapped => [vec![closure_entry()], deterministic_entries()].concat(),
        _ => Vec::new(),
    }
}

fn rules(row: Row) -> Vec<String> {
    [owned(&["draft-rule"]), typed_entries(row)].concat()
}

fn classes(row: Row) -> Vec<ReproducibilityClassV1> {
    match row {
        Row::LiveLocal | Row::LiveAirGapped => vec![ReproducibilityClassV1::LiveUnverified],
        Row::ReplayLocal | Row::ReplayAirGapped => vec![ReproducibilityClassV1::RecordedReplay],
        _ => vec![
            ReproducibilityClassV1::ProfileRecomputation,
            ReproducibilityClassV1::CrossProfileConformance,
        ],
    }
}

fn profile(row: Row) -> ExecutionProfileV1 {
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

fn sealed(mut profile: ExecutionProfileV1) -> TestResult<Vec<u8>> {
    profile.profile_digest = profile.digest();
    profile.to_canonical_cbor().map_err(Into::into)
}

fn check(row: Row, profile: ExecutionProfileV1) -> TestResult<Result<(), RuleError>> {
    let bytes = sealed(profile)?;
    Ok(check_execution_profile_v1(row, &bytes, &TREE).map(|_| ()))
}

fn assert_rules_error(row: Row, rules: &[String], expected: RuleError) {
    assert_eq!(
        validate_artifact_rules_v1(row, rules),
        Err(expected),
        "rules were {rules:?}"
    );
}

/// The deterministic Local rules with the entry at `index` replaced.
fn with_entry(index: usize, replacement: String) -> Vec<String> {
    let mut values = rules(Row::DeterministicLocal);
    values[index] = replacement;
    values
}

const fn no_values() -> ArtifactRuleValuesV1 {
    ArtifactRuleValuesV1 {
        air_gapped_closure: None,
        classification_bundle: None,
        evaluator_identity: None,
        failure_policy: None,
        unknown_edge_policy: None,
    }
}

fn deterministic_values() -> TestResult<ArtifactRuleValuesV1> {
    Ok(ArtifactRuleValuesV1 {
        classification_bundle: Some(classification_digest()),
        evaluator_identity: Some(evaluator_identity_digest_v1(&TREE)?),
        failure_policy: Some(document_digest()),
        unknown_edge_policy: Some(UnknownEdgePolicyV1::Reject),
        ..no_values()
    })
}

#[test]
fn rows_have_the_closed_keys() {
    let keys: Vec<(&str, DeploymentScopeV1)> = Row::ALL
        .into_iter()
        .map(|row| (row.profile_id(), row.scope()))
        .collect();
    assert_eq!(
        keys,
        [
            ("live-local-v1", DeploymentScopeV1::Local),
            ("live-air-gapped-v1", DeploymentScopeV1::AirGapped),
            ("replay-v1", DeploymentScopeV1::Local),
            ("replay-v1", DeploymentScopeV1::AirGapped),
            ("deterministic-local-v1", DeploymentScopeV1::Local),
            ("deterministic-air-gapped-v1", DeploymentScopeV1::AirGapped),
        ]
    );
    let found: Vec<Option<Row>> = keys
        .into_iter()
        .map(|(id, scope)| Row::from_key(id, scope))
        .collect();
    assert_eq!(found, Row::ALL.map(Some));
    assert_eq!(
        Row::from_key("live-local-v1", DeploymentScopeV1::AirGapped),
        None
    );
}

#[test]
fn each_row_accepts_its_exact_cardinality() -> TestResult {
    let closure = ArtifactRuleValuesV1 {
        air_gapped_closure: Some([0xcc; 32]),
        ..no_values()
    };
    let air_gapped = ArtifactRuleValuesV1 {
        air_gapped_closure: Some([0xcc; 32]),
        ..deterministic_values()?
    };
    let expected = [
        no_values(),
        closure,
        no_values(),
        no_values(),
        deterministic_values()?,
        air_gapped,
    ];
    let actual: Result<Vec<_>, _> = Row::ALL
        .into_iter()
        .map(|row| validate_artifact_rules_v1(row, &rules(row)))
        .collect();
    assert_eq!(actual?, expected);
    Ok(())
}

#[test]
fn full_suffix_token_is_accepted() -> TestResult {
    let token = entry(UNKNOWN_EDGE_POLICY_PREFIX_V1, "full-suffix-from-cut");
    let values = validate_artifact_rules_v1(Row::DeterministicLocal, &with_entry(4, token))?;
    assert_eq!(
        values.unknown_edge_policy,
        Some(UnknownEdgePolicyV1::FullSuffixFromCut)
    );
    Ok(())
}

#[test]
fn unknown_prefix_rejects() {
    let values = [rules(Row::DeterministicLocal), owned(&["zzz-v1:00"])].concat();
    assert_rules_error(Row::DeterministicLocal, &values, RuleError::UnknownPrefix);
    assert_rules_error(Row::LiveLocal, &owned(&["a:b"]), RuleError::UnknownPrefix);
}

#[test]
fn missing_entry_rejects() {
    let mut values = rules(Row::DeterministicLocal);
    values.remove(1);
    assert_rules_error(Row::DeterministicLocal, &values, RuleError::MissingEntry);
    assert_rules_error(
        Row::LiveAirGapped,
        &owned(&["draft-rule"]),
        RuleError::MissingEntry,
    );
}

#[test]
fn duplicate_entry_rejects() {
    let second = entry(AIR_GAPPED_CLOSURE_PREFIX_V1, &"dd".repeat(32));
    let values = vec![closure_entry(), second];
    assert_rules_error(Row::LiveAirGapped, &values, RuleError::DuplicateEntry);
}

#[test]
fn forbidden_entry_rejects() {
    let values = [owned(&["draft-rule"]), vec![closure_entry()]].concat();
    assert_rules_error(Row::LiveLocal, &values, RuleError::ForbiddenEntry);
    assert_rules_error(Row::ReplayLocal, &values, RuleError::ForbiddenEntry);
}

#[test]
fn malformed_digest_values_reject() {
    let values = [
        "AB".repeat(32),
        "a".repeat(63),
        "a".repeat(65),
        "gg".repeat(32),
    ];
    for value in values {
        let rules = with_entry(2, entry(EVALUATOR_IDENTITY_PREFIX_V1, &value));
        assert_rules_error(Row::DeterministicLocal, &rules, RuleError::InvalidValue);
    }
}

#[test]
fn unknown_policy_tokens_reject() {
    for token in ["full_suffix_from_cut", "reject ", ""] {
        let rules = with_entry(4, entry(UNKNOWN_EDGE_POLICY_PREFIX_V1, token));
        assert_rules_error(
            Row::DeterministicLocal,
            &rules,
            RuleError::UnknownPolicyToken,
        );
    }
}

#[test]
fn typed_entry_before_untyped_rejects() {
    let values = vec![closure_entry(), "draft-rule".to_owned()];
    assert_rules_error(Row::LiveAirGapped, &values, RuleError::TypedBeforeUntyped);
}

#[test]
fn typed_entries_out_of_order_reject() {
    let mut values = rules(Row::DeterministicLocal);
    values.swap(1, 2);
    assert_rules_error(Row::DeterministicLocal, &values, RuleError::OutOfOrder);
}

#[test]
fn zero_digest_rejects() {
    let rules = with_entry(3, entry(FAILURE_POLICY_PREFIX_V1, &"00".repeat(32)));
    assert_rules_error(Row::DeterministicLocal, &rules, RuleError::ZeroDigest);
}

#[test]
fn prefix_entry_and_domain_lengths_are_exact() {
    let prefixes = [
        AIR_GAPPED_CLOSURE_PREFIX_V1,
        CLASSIFICATION_BUNDLE_PREFIX_V1,
        EVALUATOR_IDENTITY_PREFIX_V1,
        FAILURE_POLICY_PREFIX_V1,
        UNKNOWN_EDGE_POLICY_PREFIX_V1,
    ];
    assert_eq!(prefixes.map(str::len), [22, 25, 22, 18, 23]);
    let entries: Vec<usize> = typed_entries(Row::DeterministicAirGapped)
        .iter()
        .map(String::len)
        .collect();
    assert_eq!(entries, [86, 89, 86, 82, 29]);
    let long_token = entry(UNKNOWN_EDGE_POLICY_PREFIX_V1, "full-suffix-from-cut");
    assert_eq!(long_token.len(), 43);
    let domains = [
        EVALUATOR_IDENTITY_DOMAIN_V1,
        SCHEDULER_DIGEST_DOMAIN_V1,
        NUMERIC_DIGEST_DOMAIN_V1,
        BUDGET_DIGEST_DOMAIN_V1,
    ];
    assert_eq!(domains.map(<[u8]>::len), [46, 44, 42, 41]);
}

fn unhex(text: &str) -> TestResult<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).map_err(Into::into))
        .collect()
}

/// BLAKE3 over a domain and CBOR body that are both written out in hex.
fn preimage_digest(domain_hex: &str, body_hex: &str) -> TestResult<[u8; 32]> {
    let bytes = unhex(&format!("{domain_hex}00{body_hex}"))?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

#[test]
fn scheduler_digest_has_the_pinned_preimage() -> TestResult {
    let domain =
        "5069676c6f724f532e457865637574696f6e50726f66696c652e5363686564756c65724469676573742e7631";
    let body = "8282686472697665722d61686472697665722d626a66697865642d7469636b";
    let digest = scheduler_digest_v1(&profile(Row::DeterministicLocal));
    assert_eq!(SCHEDULER_DIGEST_DOMAIN_V1, unhex(domain)?);
    assert_eq!(digest, preimage_digest(domain, body)?);
    assert_eq!(
        hex_digest(&digest),
        "0cc5e823c5f280067962096f0be0e859d18fe89f7c5c589405107265bfdb1717"
    );
    Ok(())
}

#[test]
fn numeric_digest_has_the_pinned_preimage() -> TestResult {
    let domain =
        "5069676c6f724f532e457865637574696f6e50726f66696c652e4e756d657269634469676573742e7631";
    let body = "82816c7838365f36342d6c696e75788170696565653735342d62696e6172793634";
    let digest = numeric_profile_digest_v1(&profile(Row::DeterministicLocal));
    assert_eq!(NUMERIC_DIGEST_DOMAIN_V1, unhex(domain)?);
    assert_eq!(digest, preimage_digest(domain, body)?);
    assert_eq!(
        hex_digest(&digest),
        "c7686ec1af685cf6ed303e5612f200f9bceee985b77ba33861828ef5ab5435bb"
    );
    Ok(())
}

#[test]
fn budget_digest_has_the_pinned_preimage() -> TestResult {
    let domain =
        "5069676c6f724f532e457865637574696f6e50726f66696c652e4275646765744469676573742e7631";
    let body = "880102030405060708";
    let digest = budget_digest_v1(&profile(Row::DeterministicLocal));
    assert_eq!(BUDGET_DIGEST_DOMAIN_V1, unhex(domain)?);
    assert_eq!(digest, preimage_digest(domain, body)?);
    assert_eq!(
        hex_digest(&digest),
        "2f2ffb2aec15c09e28dbf5a1b58eccea5affeeaeb0b16ed3d5f146807a125703"
    );
    Ok(())
}

#[test]
fn evaluator_identity_has_the_pinned_preimage() -> TestResult {
    let preimage = [EVALUATOR_IDENTITY_DOMAIN_V1, &[0], &TREE].concat();
    assert_eq!(preimage.len(), 67);
    assert_eq!(
        preimage,
        unhex(
        "5069676c6f724f532e457865637574696f6e50726f66696c652e4576616c7561746f724964656e746974792e763100000102030405060708090a0b0c0d0e0f10111213"
        )?
    );
    assert_eq!(
        hex_digest(&evaluator_identity_digest_v1(&TREE)?),
        EVALUATOR_DIGEST
    );
    Ok(())
}

#[test]
fn evaluator_identity_takes_twenty_raw_bytes() {
    for width in [19, 21, 32] {
        assert_eq!(
            evaluator_identity_digest_v1(&vec![1; width]),
            Err(RuleError::TreeIdWidth)
        );
    }
    let text = "000102030405060708090a0b0c0d0e0f10111213";
    assert_eq!(
        evaluator_identity_digest_v1(text.as_bytes()),
        Err(RuleError::TreeIdWidth)
    );
    let preimage = [EVALUATOR_IDENTITY_DOMAIN_V1, &[0], text.as_bytes()].concat();
    assert_ne!(
        blake3::hash(&preimage).to_hex().to_string(),
        EVALUATOR_DIGEST
    );
}

#[test]
fn evaluator_entry_over_another_tree_rejects() -> TestResult {
    let bytes = sealed(profile(Row::DeterministicLocal))?;
    assert_eq!(
        check_execution_profile_v1(Row::DeterministicLocal, &bytes, &[9; 20]),
        Err(RuleError::EvaluatorIdentityMismatch)
    );
    assert_eq!(
        check_execution_profile_v1(Row::DeterministicLocal, &bytes, &[9; 19]),
        Err(RuleError::TreeIdWidth)
    );
    Ok(())
}

fn item() -> FailurePolicyDossierItemV1<'static> {
    FailurePolicyDossierItemV1 {
        path: PATH,
        blake3: document_digest(),
    }
}

const fn file() -> ReviewedTreeFileV1<'static> {
    ReviewedTreeFileV1 {
        path: PATH,
        git_mode: "100644",
        bytes: DOCUMENT,
    }
}

#[test]
fn failure_policy_bytes_have_the_pinned_digest() -> TestResult {
    let digest = check_failure_policy_dossier_item_v1(&item(), &file())?;
    assert_eq!(hex_digest(&digest), DOCUMENT_DIGEST);
    Ok(())
}

#[test]
fn dossier_item_must_match_the_tree_file() {
    let other_digest = FailurePolicyDossierItemV1 {
        blake3: [7; 32],
        ..item()
    };
    assert_eq!(
        check_failure_policy_dossier_item_v1(&other_digest, &file()),
        Err(RuleError::DossierDigestMismatch)
    );
    let other_path = FailurePolicyDossierItemV1 {
        path: "docs/other.md",
        ..item()
    };
    assert_eq!(
        check_failure_policy_dossier_item_v1(&other_path, &file()),
        Err(RuleError::DossierPathMismatch)
    );
}

#[test]
fn symlink_and_executable_documents_reject() {
    for git_mode in ["120000", "100755"] {
        let tree_file = ReviewedTreeFileV1 { git_mode, ..file() };
        assert_eq!(
            check_failure_policy_dossier_item_v1(&item(), &tree_file),
            Err(RuleError::DossierFileMode)
        );
    }
}

#[test]
fn non_plain_dossier_paths_reject() {
    for path in ["../a", "a/../b", "./a", "/a", "a//b", ""] {
        let named = FailurePolicyDossierItemV1 { path, ..item() };
        let tree_file = ReviewedTreeFileV1 { path, ..file() };
        assert_eq!(
            check_failure_policy_dossier_item_v1(&named, &tree_file),
            Err(RuleError::DossierPath),
            "path was {path:?}"
        );
    }
}

#[test]
fn rows_accept_their_own_records() -> TestResult {
    Row::ALL.into_iter().try_for_each(|row| {
        assert_eq!(check(row, profile(row))?, Ok(()), "row was {row:?}");
        Ok(())
    })
}

#[test]
fn non_epf1_bytes_reject() {
    assert_eq!(
        check_execution_profile_v1(Row::ReplayLocal, &[0xff], &TREE),
        Err(RuleError::InvalidEpf1(
            ExecutionProfileContractErrorV1::InvalidEncoding
        ))
    );
}

#[test]
fn profile_id_must_match_the_row() -> TestResult {
    assert_eq!(
        check(Row::ReplayLocal, profile(Row::LiveLocal))?,
        Err(RuleError::ProfileIdMismatch)
    );
    Ok(())
}

fn assert_field_rule(row: Row, edit: fn(&mut ExecutionProfileV1)) -> TestResult {
    let mut edited = profile(row);
    edit(&mut edited);
    assert_eq!(check(row, edited)?, Err(RuleError::FieldRule));
    Ok(())
}

#[test]
fn closed_rows_fix_classes_network_and_first_predecessor() -> TestResult {
    assert_field_rule(Row::ReplayLocal, |edited| {
        edited.reproducibility_classes = classes(Row::DeterministicLocal);
    })?;
    assert_field_rule(Row::DeterministicLocal, |edited| {
        edited.reproducibility_classes = classes(Row::ReplayLocal);
    })?;
    assert_field_rule(Row::DeterministicLocal, |edited| {
        edited.capabilities_and_network.network_allowed = true;
    })?;
    assert_field_rule(Row::ReplayAirGapped, |edited| {
        edited.capabilities_and_network.capability_ids = owned(&["net"]);
    })?;
    assert_field_rule(Row::ReplayLocal, |edited| {
        edited.previous_profile_digest = Some([1; 32]);
    })
}

#[test]
fn later_versions_must_name_a_predecessor() -> TestResult {
    assert_field_rule(Row::ReplayLocal, |edited| {
        "1.0.1".clone_into(&mut edited.semantic_version);
    })
}

#[test]
fn live_air_gapped_row_fixes_its_classes() -> TestResult {
    assert_field_rule(Row::LiveAirGapped, |edited| {
        edited.reproducibility_classes = classes(Row::ReplayLocal);
    })
}

#[test]
fn later_versions_may_name_a_predecessor() -> TestResult {
    let mut later = profile(Row::ReplayLocal);
    "1.0.1".clone_into(&mut later.semantic_version);
    later.previous_profile_digest = Some([1; 32]);
    assert_eq!(check(Row::ReplayLocal, later)?, Ok(()));
    Ok(())
}

fn pairing(edit: fn(&mut ExecutionProfileV1)) -> Result<(), RuleError> {
    let mut air_gapped = profile(Row::DeterministicAirGapped);
    edit(&mut air_gapped);
    check_deterministic_pairing_v1(&profile(Row::DeterministicLocal), &air_gapped)
}

#[test]
fn equal_pair_passes() {
    assert_eq!(pairing(|_| {}), Ok(()));
}

const FIELD_EDITS: [fn(&mut ExecutionProfileV1); 14] = [
    |p| "1.0.1".clone_into(&mut p.semantic_version),
    |p| p.reproducibility_classes.truncate(1),
    |p| p.architecture_rules = owned(&["other"]),
    |p| p.numeric_rules = owned(&["other"]),
    |p| p.scheduler_driver_order.reverse(),
    |p| "other".clone_into(&mut p.tick_policy),
    |p| p.schemas_and_upcasters = owned(&["other"]),
    |p| p.artifact_rules[3] = entry(EVALUATOR_IDENTITY_PREFIX_V1, &"ee".repeat(32)),
    |p| p.artifact_rules[4] = entry(FAILURE_POLICY_PREFIX_V1, &"ee".repeat(32)),
    |p| p.capabilities_and_network.network_allowed = true,
    |p| p.deterministic_budgets[0] = 9,
    |p| p.allowed_operational_differences = owned(&["other"]),
    |p| "2.0.0".clone_into(&mut p.compatibility.maximum_evaluator_version),
    |p| p.previous_profile_digest = Some([1; 32]),
];

#[test]
fn each_compared_field_must_be_equal() {
    FIELD_EDITS.into_iter().enumerate().for_each(|(at, edit)| {
        assert_eq!(
            pairing(edit),
            Err(RuleError::PairingDifference),
            "edit {at}"
        );
    });
}

#[test]
fn pair_needs_exactly_one_closure_entry() {
    assert_eq!(
        pairing(|p| {
            p.artifact_rules.remove(1);
        }),
        Err(RuleError::PairingClosure)
    );
    assert_eq!(
        pairing(|p| p.artifact_rules.insert(1, closure_entry())),
        Err(RuleError::PairingClosure)
    );
}

/// The EPF1 bytes of each row, in table order.
struct Table(Vec<Vec<u8>>);

impl Table {
    fn new() -> TestResult<Self> {
        Row::ALL
            .into_iter()
            .map(|row| sealed(profile(row)))
            .collect::<TestResult<_>>()
            .map(Self)
    }

    fn edited(rows: &[Row], edit: fn(&mut ExecutionProfileV1)) -> TestResult<Self> {
        let mut table = Self::new()?;
        rows.iter().try_for_each(|row| {
            let mut changed = profile(*row);
            edit(&mut changed);
            table.0[*row as usize] = sealed(changed)?;
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
        Ok(table)
    }

    fn tuples(&self) -> Vec<DeploymentTupleV1<'_>> {
        Row::ALL
            .into_iter()
            .zip(&self.0)
            .map(|(row, epf1)| DeploymentTupleV1 {
                profile_id: row.profile_id(),
                scope: row.scope(),
                epf1,
                source_tree_id: &TREE,
                anchor: anchor(row.scope()),
            })
            .collect()
    }
}

const fn anchor(scope: DeploymentScopeV1) -> DeploymentAnchorV1<'static> {
    let operator_key = match scope {
        DeploymentScopeV1::Local => [1; 32],
        DeploymentScopeV1::AirGapped => [2; 32],
    };
    DeploymentAnchorV1 {
        policy_id: "deployment",
        operator_key,
        genesis_tps1_digest: [3; 32],
    }
}

fn failure_policy() -> ReleaseFailurePolicyV1<'static> {
    ReleaseFailurePolicyV1 {
        local_item: item(),
        air_gapped_item: item(),
        file: file(),
    }
}

fn validate(tuples: &[DeploymentTupleV1<'_>]) -> Result<(), RuleError> {
    validate_release_table_v1(tuples, &failure_policy())
}

fn assert_table_error(table: &Table, expected: RuleError) {
    assert_eq!(validate(&table.tuples()), Err(expected));
}

#[test]
fn six_rows_pass() -> TestResult {
    assert_eq!(validate(&Table::new()?.tuples()), Ok(()));
    Ok(())
}

#[test]
fn seventh_duplicate_and_missing_rows_reject() -> TestResult {
    let table = Table::new()?;
    let mut tuples = table.tuples();
    tuples.push(tuples[0]);
    assert_eq!(validate(&tuples), Err(RuleError::DuplicateRow));
    tuples[6].profile_id = "other-v1";
    assert_eq!(validate(&tuples), Err(RuleError::UnknownRow));
    tuples.truncate(5);
    assert_eq!(validate(&tuples), Err(RuleError::MissingRow));
    Ok(())
}

#[test]
fn wrong_scope_rejects() -> TestResult {
    let table = Table::new()?;
    let mut tuples = table.tuples();
    tuples[4].scope = DeploymentScopeV1::AirGapped;
    assert_eq!(validate(&tuples), Err(RuleError::UnknownRow));
    Ok(())
}

#[test]
fn replay_rows_must_be_byte_identical() -> TestResult {
    let mut table = Table::new()?;
    table.0[Row::ReplayAirGapped as usize][10] ^= 1;
    assert_table_error(&table, RuleError::ReplayBytesDiffer);
    Ok(())
}

#[test]
fn two_anchors_in_one_scope_reject() -> TestResult {
    let table = Table::new()?;
    let mut tuples = table.tuples();
    tuples[2].anchor.genesis_tps1_digest = [4; 32];
    assert_eq!(validate(&tuples), Err(RuleError::AnchorMismatch));
    Ok(())
}

#[test]
fn one_anchor_in_two_scopes_rejects() -> TestResult {
    let table = Table::new()?;
    let mut tuples = table.tuples();
    for tuple in &mut tuples {
        tuple.anchor = anchor(DeploymentScopeV1::Local);
    }
    assert_eq!(validate(&tuples), Err(RuleError::AnchorShared));
    Ok(())
}

#[test]
fn two_source_identities_reject() -> TestResult {
    let table = Table::new()?;
    let mut tuples = table.tuples();
    tuples[1].source_tree_id = &[9; 20];
    assert_eq!(validate(&tuples), Err(RuleError::SourceIdentityMismatch));
    Ok(())
}

#[test]
fn row_errors_fail_the_table() -> TestResult {
    let table = Table::edited(&[Row::LiveLocal], |p| {
        p.artifact_rules.push("a:b".to_owned());
    })?;
    assert_table_error(&table, RuleError::UnknownPrefix);
    Ok(())
}

#[test]
fn air_gapped_rows_must_name_one_closure() -> TestResult {
    let table = Table::edited(&[Row::LiveAirGapped], |p| {
        p.artifact_rules[1] = entry(AIR_GAPPED_CLOSURE_PREFIX_V1, &"dd".repeat(32));
    })?;
    assert_table_error(&table, RuleError::ClosureMismatch);
    Ok(())
}

#[test]
fn unpaired_deterministic_rows_reject() -> TestResult {
    let table = Table::edited(&[Row::DeterministicAirGapped], |p| {
        "other".clone_into(&mut p.tick_policy);
    })?;
    assert_table_error(&table, RuleError::PairingDifference);
    Ok(())
}

#[test]
fn entries_must_match_the_named_document_and_source() -> TestResult {
    let rows = [Row::DeterministicLocal, Row::DeterministicAirGapped];
    let other_policy = Table::edited(&rows, |p| {
        let at = p.artifact_rules.len() - 2;
        p.artifact_rules[at] = entry(FAILURE_POLICY_PREFIX_V1, &"ee".repeat(32));
    })?;
    assert_table_error(&other_policy, RuleError::FailurePolicyMismatch);
    let other_bundle = Table::edited(&rows, |p| {
        let at = p.artifact_rules.len() - 4;
        p.artifact_rules[at] = entry(CLASSIFICATION_BUNDLE_PREFIX_V1, &"ee".repeat(32));
    })?;
    assert_table_error(&other_bundle, RuleError::ClassificationBundleMismatch);
    Ok(())
}

#[test]
fn both_dossier_items_are_checked() -> TestResult {
    let table = Table::new()?;
    let bad = FailurePolicyDossierItemV1 {
        blake3: [7; 32],
        ..item()
    };
    let policies = [
        ReleaseFailurePolicyV1 {
            local_item: bad,
            ..failure_policy()
        },
        ReleaseFailurePolicyV1 {
            air_gapped_item: bad,
            ..failure_policy()
        },
    ];
    for policy in policies {
        assert_eq!(
            validate_release_table_v1(&table.tuples(), &policy),
            Err(RuleError::DossierDigestMismatch)
        );
    }
    Ok(())
}
