//! The fixture execution profiles of a test host.
//!
//! One EPF1 record for each row of one deployment scope, the trust state that admits them and the
//! table that names them. None of them is a release record.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::{
    draft_trust_policy_snapshot_bytes_v1, evaluator_identity_digest_v1, hex_digest,
    DeploymentScopeV1, ExecutionProfileCapabilitiesV1, ExecutionProfileCompatibilityV1,
    ExecutionProfileRowV1 as Row, ExecutionProfileV1, ReleaseTupleV1, ReproducibilityClassV1,
    TrustPolicySnapshotV1, AIR_GAPPED_CLOSURE_PREFIX_V1, CLASSIFICATION_BUNDLE_PREFIX_V1,
    EVALUATOR_IDENTITY_PREFIX_V1, FAILURE_POLICY_PREFIX_V1, UNKNOWN_EDGE_POLICY_PREFIX_V1,
};
use pos_local_erasure_loader::deployment_trust::AIR_GAPPED_DRIFT_MARGIN_SECONDS;
use pos_plugin_society::SOCIETY_AREA_DRIVER_ORDER_V1;
use pos_store::trust_policy_registry::{
    DeploymentClockV1, DeploymentTrustPolicyRegistryV1, OperatorReleaseTrustV1,
};

/// The reviewed-source tree every fixture tuple names.
const TREE: [u8; 20] = [7; 20];
/// The failure-policy document of a scope without a bundle closure.
const FAILURE_DOCUMENT: [u8; 32] = [0xfd; 32];
/// The signing key of the Draft trust policy.
const KEY_ID: &str = "pigloros.fixture.conformance-authority";
/// The seed of the fixture operator key.
const OPERATOR_SEED: [u8; 32] = [41; 32];

/// The verified bundle closure of an Air-Gapped host: its manifest and member digests.
pub type Closure = ([u8; 32], Vec<[u8; 32]>);

/// The fixture profiles of one host, provisioned in a directory.
pub struct TestProfiles {
    /// The release table of the scope's rows.
    pub table: Vec<ReleaseTupleV1<'static>>,
    /// The trust state store that admits them.
    pub trust_state: PathBuf,
    scope: DeploymentScopeV1,
    live: Vec<u8>,
}

impl TestProfiles {
    /// Put the live profile of the scope in the host table of the calling thread.
    pub fn install_live(&self) {
        pos_runtime::install_test_host_execution_profile_v1(
            live_row(self.scope).profile_id(),
            self.scope,
            self.live.clone(),
        );
    }
}

const fn live_row(scope: DeploymentScopeV1) -> Row {
    match scope {
        DeploymentScopeV1::Local => Row::LiveLocal,
        DeploymentScopeV1::AirGapped => Row::LiveAirGapped,
    }
}

/// The entries of the record of `row` beyond the one every record has.
fn rules(row: Row, closure: Option<&Closure>) -> Option<Vec<String>> {
    evaluator_identity_digest_v1(&TREE).ok().map(|evaluator| {
        let mut rules = vec!["draft-rule".to_owned()];
        if let (Row::LiveAirGapped | Row::DeterministicAirGapped, Some((manifest, _))) =
            (row, closure)
        {
            rules.push(format!(
                "{AIR_GAPPED_CLOSURE_PREFIX_V1}{}",
                hex_digest(manifest)
            ));
        }
        if matches!(row, Row::DeterministicLocal | Row::DeterministicAirGapped) {
            let failure = closure
                .and_then(|(_, members)| members.first().copied())
                .unwrap_or(FAILURE_DOCUMENT);
            rules.extend([
                format!(
                    "{CLASSIFICATION_BUNDLE_PREFIX_V1}{}",
                    hex_digest(pos_core::factual_classification_bundle_digest().as_bytes())
                ),
                format!("{EVALUATOR_IDENTITY_PREFIX_V1}{}", hex_digest(&evaluator)),
                format!("{FAILURE_POLICY_PREFIX_V1}{}", hex_digest(&failure)),
                format!("{UNKNOWN_EDGE_POLICY_PREFIX_V1}full-suffix-from-cut"),
            ]);
        }
        rules
    })
}

/// The exact EPF1 bytes of `row`.
fn epf1(row: Row, closure: Option<&Closure>) -> Option<Vec<u8>> {
    let reproducibility_classes = match row {
        Row::LiveLocal | Row::LiveAirGapped => vec![ReproducibilityClassV1::LiveUnverified],
        Row::ReplayLocal | Row::ReplayAirGapped => vec![ReproducibilityClassV1::RecordedReplay],
        Row::DeterministicLocal | Row::DeterministicAirGapped => vec![
            ReproducibilityClassV1::ProfileRecomputation,
            ReproducibilityClassV1::CrossProfileConformance,
        ],
    };
    rules(row, closure).and_then(|artifact_rules| {
        let mut profile = ExecutionProfileV1 {
            profile_id: row.profile_id().to_owned(),
            semantic_version: "1.0.0".to_owned(),
            reproducibility_classes,
            architecture_rules: vec!["x86_64-linux".to_owned()],
            numeric_rules: vec!["ieee754-binary64".to_owned()],
            scheduler_driver_order: SOCIETY_AREA_DRIVER_ORDER_V1.map(str::to_owned).to_vec(),
            tick_policy: "fixed-tick".to_owned(),
            schemas_and_upcasters: vec!["schema-v1".to_owned()],
            artifact_rules,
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
        };
        profile.profile_digest = profile.digest();
        profile.to_canonical_cbor().ok()
    })
}

/// The Draft trust policy, valid without end and signed by the fixture operator.
fn genesis() -> Option<(TrustPolicySnapshotV1, Vec<u8>)> {
    draft_trust_policy_snapshot_bytes_v1()
        .ok()
        .and_then(|bytes| TrustPolicySnapshotV1::from_canonical_cbor(&bytes).ok())
        .and_then(|mut snapshot| {
            "9999-12-31T23:59:59Z".clone_into(&mut snapshot.offline_valid_through);
            snapshot
                .operator_signature_message_v1()
                .ok()
                .map(|message| {
                    let operator = SigningKey::from_bytes(&OPERATOR_SEED);
                    snapshot.operator_signature = operator.sign(&message).to_bytes();
                    snapshot
                })
        })
        .and_then(|snapshot| {
            snapshot
                .to_canonical_cbor()
                .ok()
                .map(|signed| (snapshot, signed))
        })
}

/// The release table of the rows of `scope`, under the trust policy of the fixture operator.
fn release_table(
    scope: DeploymentScopeV1,
    closure: Option<&Closure>,
    (policy_id, operator_public_key, genesis_digest): (&str, [u8; 32], [u8; 32]),
) -> Option<Vec<ReleaseTupleV1<'static>>> {
    Row::ALL
        .into_iter()
        .filter(|row| row.scope() == scope)
        .map(|row| {
            epf1(row, closure).map(|bytes| ReleaseTupleV1 {
                scope,
                profile_id: row.profile_id().into(),
                epf1_digest: *blake3::hash(&bytes).as_bytes(),
                epf1: bytes.into(),
                source_tree_id: TREE,
                dossier_digest: [0xd0; 32],
                anchor_policy_id: policy_id.to_owned().into(),
                operator_public_key,
                genesis_tps1_digest: genesis_digest,
                signing_key_id: KEY_ID,
                signing_root_version: 1,
            })
        })
        .collect()
}

/// Provision the fixture trust state of `scope` in `directory` and give the profiles it admits.
///
/// `None` when the fixture cannot be built or written.
#[must_use]
pub fn provision_test_profiles(
    directory: &Path,
    scope: DeploymentScopeV1,
    closure: Option<&Closure>,
) -> Option<TestProfiles> {
    genesis().and_then(|(snapshot, genesis)| {
        let genesis_digest = *blake3::hash(&genesis).as_bytes();
        let operator_public_key = SigningKey::from_bytes(&OPERATOR_SEED)
            .verifying_key()
            .to_bytes();
        let clock = match scope {
            DeploymentScopeV1::Local => DeploymentClockV1::Local,
            DeploymentScopeV1::AirGapped => DeploymentClockV1::AirGapped {
                drift_margin_seconds: AIR_GAPPED_DRIFT_MARGIN_SECONDS,
            },
        };
        let release = OperatorReleaseTrustV1::new(
            snapshot.policy_id.clone(),
            operator_public_key,
            genesis_digest,
            clock,
        );
        let trust_state = directory.join("profile-trust-state.db");
        DeploymentTrustPolicyRegistryV1::provision_explicit(&trust_state, &release, &genesis)
            .ok()
            .and_then(|()| {
                let policy = (
                    snapshot.policy_id.as_str(),
                    operator_public_key,
                    genesis_digest,
                );
                release_table(scope, closure, policy)
            })
            .and_then(|table| {
                let live = table
                    .iter()
                    .find(|tuple| tuple.profile_id == live_row(scope).profile_id())
                    .map(|tuple| tuple.epf1.to_vec());
                live.map(|live| TestProfiles {
                    table,
                    trust_state,
                    scope,
                    live,
                })
            })
    })
}
