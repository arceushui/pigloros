//! Installation and the per-request check over constructed release tables and
//! real trust state stores.

use std::{
    path::PathBuf,
    time::{Duration, UNIX_EPOCH},
};

use ed25519_dalek::{Signer, SigningKey};
use pos_conformance::{
    evaluator_identity_digest_v1, hex_digest, ExecutionProfileCapabilitiesV1,
    ExecutionProfileCompatibilityV1, ExecutionProfileV1, ReproducibilityClassV1,
    TrustPolicySnapshotV1, AIR_GAPPED_CLOSURE_PREFIX_V1, CLASSIFICATION_BUNDLE_PREFIX_V1,
    EVALUATOR_IDENTITY_PREFIX_V1, FAILURE_POLICY_PREFIX_V1, UNKNOWN_EDGE_POLICY_PREFIX_V1,
};
use pos_core::{decision_previews_timeline, EntityId, TimelineId};
use pos_plugin_society::SOCIETY_AREA_DRIVER_ORDER_V1;
use pos_runtime::{ExportReplayReleaseV1, ExportTrustContinuityV1, PreviewRequestV1};
use ulid::Ulid;

use super::*;
use crate::{
    counterfactual_routes::{CounterfactualErrorV1, NoAdmissionInputsV1},
    decision_preview::{
        test_seam::{seam_snapshot, SEAM_PROFILE_DIGEST},
        tests::{on_host, permit, seed, served, served_granting},
    },
    executor::{
        counterfactual::{
            admission::tests::{ensemble_of, fork_of},
            records::ConditionV1,
        },
        decision_preview::tests::actor,
    },
    local_principal::LocalConsentGrantDraftV1,
    mode_profile::test_binding,
    simulated_action::ReleaseActionCatalogueV1,
    GatewayOperationV1,
};

/// The compiled GMP1 records, which are never EPF1 records.
mod compiled_gmp1 {
    include!(concat!(env!("OUT_DIR"), "/gateway_mode_profiles.rs"));
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub(crate) type Row = ExecutionProfileRowV1;

const TREE: [u8; 20] = [7; 20];
const CLOSURE: [u8; 32] = [0xcc; 32];
const FAILURE_DOCUMENT: [u8; 32] = [0xfd; 32];
/// The closure the Air-Gapped deterministic rows name, as a host verifies it.
pub(crate) const VERIFIED_CLOSURE: VerifiedClosureV1<'static> = (CLOSURE, &[FAILURE_DOCUMENT]);
const KEY_ID: &str = "pigloros.fixture.conformance-authority";
/// `9999-12-31T23:59:59Z`, the expiry of the genesis trust policy.
const EXPIRY: u64 = 253_402_300_799;
pub(crate) const LOCAL: DeploymentScopeV1 = DeploymentScopeV1::Local;
pub(crate) const AIR_GAPPED: DeploymentScopeV1 = DeploymentScopeV1::AirGapped;

fn operator() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

fn signed(mut snapshot: TrustPolicySnapshotV1) -> TestResult<Vec<u8>> {
    let message = snapshot.operator_signature_message_v1()?;
    snapshot.operator_signature = operator().sign(&message).to_bytes();
    Ok(snapshot.to_canonical_cbor()?)
}

/// The exact EPF1 bytes of one row, whose deterministic rows give unknown
/// edges the policy `unknown_edges`.
fn epf1(row: Row, unknown_edges: &str) -> TestResult<Vec<u8>> {
    let mut artifact_rules = vec!["draft-rule".to_owned()];
    if matches!(row, Row::LiveAirGapped | Row::DeterministicAirGapped) {
        artifact_rules.push(format!(
            "{AIR_GAPPED_CLOSURE_PREFIX_V1}{}",
            hex_digest(&CLOSURE)
        ));
    }
    if matches!(row, Row::DeterministicLocal | Row::DeterministicAirGapped) {
        artifact_rules.extend([
            format!(
                "{CLASSIFICATION_BUNDLE_PREFIX_V1}{}",
                hex_digest(pos_core::factual_classification_bundle_digest().as_bytes())
            ),
            format!(
                "{EVALUATOR_IDENTITY_PREFIX_V1}{}",
                hex_digest(&evaluator_identity_digest_v1(&TREE)?)
            ),
            format!(
                "{FAILURE_POLICY_PREFIX_V1}{}",
                hex_digest(&FAILURE_DOCUMENT)
            ),
            format!("{UNKNOWN_EDGE_POLICY_PREFIX_V1}{unknown_edges}"),
        ]);
    }
    let reproducibility_classes = match row {
        Row::LiveLocal | Row::LiveAirGapped => vec![ReproducibilityClassV1::LiveUnverified],
        Row::ReplayLocal | Row::ReplayAirGapped => vec![ReproducibilityClassV1::RecordedReplay],
        Row::DeterministicLocal | Row::DeterministicAirGapped => vec![
            ReproducibilityClassV1::ProfileRecomputation,
            ReproducibilityClassV1::CrossProfileConformance,
        ],
    };
    let mut profile = ExecutionProfileV1 {
        profile_id: row.profile_id().to_owned(),
        semantic_version: "1.0.0".to_owned(),
        reproducibility_classes,
        architecture_rules: vec!["x86_64-linux".to_owned()],
        numeric_rules: vec!["ieee754-binary64".to_owned()],
        scheduler_driver_order: match row {
            Row::DeterministicLocal | Row::DeterministicAirGapped => {
                SOCIETY_AREA_DRIVER_ORDER_V1.map(str::to_owned).to_vec()
            }
            _ => vec!["driver-a".to_owned()],
        },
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
    Ok(profile.to_canonical_cbor()?)
}

/// The record `bytes`, under the Driver order `drivers`.
fn reordered(bytes: &[u8], drivers: &[&str]) -> TestResult<Vec<u8>> {
    let mut profile = ExecutionProfileV1::from_canonical_cbor(bytes)?;
    profile.scheduler_driver_order = drivers.iter().map(|&driver| driver.to_owned()).collect();
    profile.profile_digest = profile.digest();
    Ok(profile.to_canonical_cbor()?)
}

/// One deployment: its provisioned trust state store and the EPF1 of each row.
pub(crate) struct Deployment {
    directory: tempfile::TempDir,
    scope: DeploymentScopeV1,
    snapshot: TrustPolicySnapshotV1,
    genesis: Vec<u8>,
    genesis_digest: [u8; 32],
    operator_key: [u8; 32],
    profiles: Vec<(Row, Vec<u8>)>,
}

impl Deployment {
    pub(crate) fn provisioned(scope: DeploymentScopeV1) -> TestResult<Self> {
        Self::provisioned_with(scope, "reject")
    }

    /// [`Self::provisioned`] whose deterministic rows give unknown edges the
    /// policy `unknown_edges`.
    pub(crate) fn provisioned_with(
        scope: DeploymentScopeV1,
        unknown_edges: &str,
    ) -> TestResult<Self> {
        let bytes = pos_conformance::draft_trust_policy_snapshot_bytes_v1()?;
        let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?;
        "9999-12-31T23:59:59Z".clone_into(&mut snapshot.offline_valid_through);
        let genesis = signed(snapshot.clone())?;
        let profiles = Row::ALL
            .into_iter()
            .map(|row| epf1(row, unknown_edges).map(|bytes| (row, bytes)))
            .collect::<TestResult<Vec<_>>>()?;
        let deployment = Self {
            directory: tempfile::tempdir()?,
            scope,
            genesis_digest: *blake3::hash(&genesis).as_bytes(),
            operator_key: operator().verifying_key().to_bytes(),
            snapshot,
            genesis,
            profiles,
        };
        DeploymentTrustPolicyRegistryV1::provision_explicit(
            &deployment.path(),
            &deployment.release(),
            &deployment.genesis,
        )?;
        Ok(deployment)
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.directory.path().join("trust-state.db")
    }

    fn release(&self) -> OperatorReleaseTrustV1 {
        let clock = match self.scope {
            DeploymentScopeV1::Local => DeploymentClockV1::Local,
            DeploymentScopeV1::AirGapped => DeploymentClockV1::AirGapped {
                drift_margin_seconds: AIR_GAPPED_DRIFT_MARGIN_SECONDS,
            },
        };
        OperatorReleaseTrustV1::new(
            self.snapshot.policy_id.clone(),
            self.operator_key,
            self.genesis_digest,
            clock,
        )
    }

    pub(crate) fn bytes(&self, row: Row) -> &[u8] {
        self.profiles
            .iter()
            .find(|(known, _)| *known == row)
            .map_or(&[], |(_, bytes)| bytes.as_slice())
    }

    /// The exact bytes of the provisioned trust policy.
    pub(crate) fn genesis(&self) -> &[u8] {
        &self.genesis
    }

    pub(crate) fn digest(&self, row: Row) -> [u8; 32] {
        *blake3::hash(self.bytes(row)).as_bytes()
    }

    /// The tuples of `rows`, those of the other scope under another anchor.
    pub(crate) fn tuples(&self, rows: &[Row]) -> Vec<ReleaseTupleV1<'_>> {
        rows.iter()
            .map(|&row| ReleaseTupleV1 {
                scope: row.scope(),
                profile_id: row.profile_id().into(),
                epf1: self.bytes(row).into(),
                epf1_digest: self.digest(row),
                source_tree_id: TREE,
                dossier_digest: [0xd0; 32],
                anchor_policy_id: self.snapshot.policy_id.as_str().into(),
                operator_public_key: self.operator_key,
                genesis_tps1_digest: if row.scope() == self.scope {
                    self.genesis_digest
                } else {
                    [9; 32]
                },
                signing_key_id: KEY_ID,
                signing_root_version: 1,
            })
            .collect()
    }

    fn compose(
        &self,
        tuples: &[ReleaseTupleV1<'_>],
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> (Option<DeploymentProfilesV1>, Vec<String>) {
        let (profiles, refused) =
            DeploymentProfilesV1::compose(tuples, &self.path(), self.scope, closure);
        (profiles, texts(&refused))
    }

    /// The port of every row, with nothing refused.
    fn installed(&self) -> TestResult<DeploymentProfilesV1> {
        let documents = [FAILURE_DOCUMENT];
        let (profiles, refused) =
            self.compose(&self.tuples(&Row::ALL), Some((CLOSURE, &documents)));
        assert_eq!(refused, Vec::<String>::new());
        Ok(profiles.ok_or("nothing was composed")?)
    }

    /// Install one successor trust policy, as the operator command does.
    pub(crate) fn advance(&self, change: impl FnOnce(&mut TrustPolicySnapshotV1)) -> TestResult {
        let mut successor = self.snapshot.clone();
        successor.epoch = 2;
        successor.previous_snapshot_digest = Some(self.genesis_digest);
        change(&mut successor);
        DeploymentTrustPolicyRegistryV1::open_current(&self.path(), self.release())?
            .advance_explicit(&signed(successor)?)?;
        Ok(())
    }

    /// Install the successor of the one [`Self::advance`] stored that
    /// accepts every row again.
    pub(crate) fn restore(&self) -> TestResult {
        let stored: Vec<u8> = rusqlite::Connection::open(self.path())?.query_row(
            "SELECT exact_bytes FROM deployment_trust_state",
            [],
            |row| row.get(0),
        )?;
        let mut successor = self.snapshot.clone();
        successor.epoch = 3;
        successor.previous_snapshot_digest = Some(*blake3::hash(&stored).as_bytes());
        DeploymentTrustPolicyRegistryV1::open_current(&self.path(), self.release())?
            .advance_explicit(&signed(successor)?)?;
        Ok(())
    }

    /// Store one signed successor valid through `through`, past the check
    /// `advance_explicit` makes of it.
    pub(crate) fn store_successor_valid_through(&self, through: &str) -> TestResult {
        let mut successor = self.snapshot.clone();
        successor.epoch = 2;
        successor.previous_snapshot_digest = Some(self.genesis_digest);
        through.clone_into(&mut successor.offline_valid_through);
        let bytes = signed(successor)?;
        let digest = blake3::hash(&bytes);
        let connection = rusqlite::Connection::open(self.path())?;
        connection.execute(
            "UPDATE deployment_trust_state SET epoch = 2, full_digest = ?1, exact_bytes = ?2",
            rusqlite::params![digest.as_bytes().as_slice(), bytes],
        )?;
        connection.execute(
            "INSERT INTO deployment_trust_audit(action, epoch, full_digest)
             VALUES ('operator-successor', 2, ?1)",
            rusqlite::params![digest.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// The stored epoch, clock mark and audit length.
    fn state(&self) -> TestResult<(i64, i64, i64)> {
        Ok(rusqlite::Connection::open(self.path())?.query_row(
            "SELECT epoch, utc_high_water, (SELECT count(*) FROM deployment_trust_audit)
             FROM deployment_trust_state",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    }
}

fn texts(refused: &[InstallErrorV1]) -> Vec<String> {
    refused.iter().map(ToString::to_string).collect()
}

/// The raw digest and live-row verdict `port` answers at `now`.
fn answer(
    port: &DeploymentProfilesV1,
    profile_id: &str,
    now: SystemTime,
) -> Option<([u8; 32], bool)> {
    port.installed_at(profile_id, now)
        .map(|(_, digest, live, ..)| (digest, live))
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[test]
fn the_compiled_table_opens_a_store_only_for_a_scope_it_holds() {
    for scope in [LOCAL, AIR_GAPPED] {
        let missing = PathBuf::from("/nonexistent/trust-state.db");
        let (profiles, refused) =
            DeploymentProfilesV1::compose(COMPILED_RELEASE_TABLE_V1, &missing, scope, None);
        assert!(profiles.is_none());
        assert_eq!(
            refused.is_empty(),
            COMPILED_RELEASE_TABLE_V1
                .iter()
                .all(|tuple| tuple.scope != scope)
        );
    }
}

#[test]
fn each_mode_installs_the_scope_of_the_same_name() {
    assert_eq!(deployment_scope(GatewayModeProfileIdV1::Local), LOCAL);
    assert_eq!(
        deployment_scope(GatewayModeProfileIdV1::AirGapped),
        AIR_GAPPED
    );
}

#[test]
fn no_draft_or_gmp1_bytes_are_installed() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let rows = [Row::LiveLocal, Row::ReplayLocal, Row::DeterministicLocal];
    let constructed = deployment.tuples(&Row::ALL);
    for profile_id in [
        "deterministic-local-v1",
        "deterministic-air-gapped-v1",
        "replay-v1",
    ] {
        let draft = draft_execution_profile_bytes_v1(profile_id)?;
        assert!(
            constructed
                .iter()
                .chain(COMPILED_RELEASE_TABLE_V1)
                .all(|tuple| *blake3::hash(&tuple.epf1).as_bytes()
                    != *blake3::hash(&draft).as_bytes())
        );
    }
    let replay_draft = draft_execution_profile_bytes_v1("replay-v1")?;
    let deterministic_draft = draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    // The row rules alone do not tell the Draft `replay-v1` record apart.
    assert!(check_execution_profile_v1(Row::ReplayLocal, &replay_draft, &TREE).is_ok());
    let not_an_epf1 = |row: Row, bytes: &[u8]| {
        check_execution_profile_v1(row, bytes, &TREE)
            .err()
            .map(|error| InstallErrorV1::Rules(row.profile_id(), error))
            .ok_or("the bytes pass the row rules")
    };
    let local_gmp1 = compiled_gmp1::GATEWAY_MODE_LOCAL_V1;
    let air_gapped_gmp1 = compiled_gmp1::GATEWAY_MODE_AIR_GAPPED_V1;
    for (row, bytes, cause) in [
        (
            Row::ReplayLocal,
            replay_draft.as_slice(),
            InstallErrorV1::Draft("replay-v1"),
        ),
        (
            Row::DeterministicLocal,
            deterministic_draft.as_slice(),
            InstallErrorV1::Rules(
                "deterministic-local-v1",
                ExecutionProfileRuleErrorV1::MissingEntry,
            ),
        ),
        (
            Row::ReplayLocal,
            local_gmp1,
            not_an_epf1(Row::ReplayLocal, local_gmp1)?,
        ),
        (
            Row::DeterministicLocal,
            air_gapped_gmp1,
            not_an_epf1(Row::DeterministicLocal, air_gapped_gmp1)?,
        ),
    ] {
        let mut tuples = deployment.tuples(&rows);
        for tuple in &mut tuples {
            if tuple.profile_id == row.profile_id() {
                tuple.epf1 = bytes.into();
            }
        }
        let (port, refused) = deployment.compose(&tuples, None);
        let port = port.ok_or("nothing was composed")?;
        assert_eq!(refused, texts(&[cause]));
        assert!(port.installed_epf1(row.profile_id()).is_none());
        // The live row and the untouched one.
        assert_eq!(port.installed.len(), 2);
    }
    Ok(())
}

#[test]
fn a_deterministic_row_under_another_driver_order_is_not_installed() -> TestResult {
    let [first, second, third] = SOCIETY_AREA_DRIVER_ORDER_V1;
    for (scope, row) in [
        (LOCAL, Row::DeterministicLocal),
        (AIR_GAPPED, Row::DeterministicAirGapped),
    ] {
        let deployment = Deployment::provisioned(scope)?;
        for drivers in [
            &[second, first, third][..],
            &[first, second],
            &[first, second, third, "driver-a"],
        ] {
            let bytes = reordered(deployment.bytes(row), drivers)?;
            let mut tuples = deployment.tuples(&Row::ALL);
            for tuple in &mut tuples {
                if tuple.profile_id == row.profile_id() {
                    tuple.epf1 = bytes.as_slice().into();
                }
            }
            let (port, refused) = deployment.compose(&tuples, Some(VERIFIED_CLOSURE));
            let port = port.ok_or("nothing was composed")?;
            assert_eq!(
                refused,
                texts(&[InstallErrorV1::DriverOrder(row.profile_id())])
            );
            assert!(port.installed_epf1(row.profile_id()).is_none());
            // The live row and the Replay row.
            assert_eq!(port.installed.len(), 2);
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_release_composition_installs_no_profile_in_either_mode() -> TestResult {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    for mode in [
        GatewayModeProfileIdV1::Local,
        GatewayModeProfileIdV1::AirGapped,
    ] {
        assert!(served
            .gateway
            .clone()
            .with_release_profiles(&test_binding(mode, []))
            .decision_previews
            .installed
            .is_none());
    }
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[test]
fn a_local_deployment_installs_the_rows_of_its_scope() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let port = deployment.installed()?;
    let now = SystemTime::now();
    for (profile_id, row) in [
        ("live-local-v1", Row::LiveLocal),
        ("replay-v1", Row::ReplayLocal),
        ("deterministic-local-v1", Row::DeterministicLocal),
    ] {
        assert_eq!(
            answer(&port, profile_id, now),
            Some((deployment.digest(row), true)),
            "{profile_id}"
        );
    }
    for profile_id in [
        "live-air-gapped-v1",
        "deterministic-air-gapped-v1",
        "unknown-v1",
    ] {
        assert_eq!(answer(&port, profile_id, now), None, "{profile_id}");
    }
    let (profile_id, _, _, snapshot, _) = port
        .installed_epf1("replay-v1")
        .ok_or("replay-v1 is not installed")?;
    assert_eq!((profile_id.as_str(), snapshot.epoch), ("replay-v1", 1));
    Ok(())
}

#[test]
fn an_absent_tuple_is_not_installed_and_an_absent_live_tuple_never_passes() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (port, refused) = deployment.compose(&deployment.tuples(&[Row::ReplayLocal]), None);
    let port = port.ok_or("nothing was composed")?;
    assert_eq!(refused, Vec::<String>::new());
    let now = SystemTime::now();
    assert_eq!(
        answer(&port, "replay-v1", now),
        Some((deployment.digest(Row::ReplayLocal), false))
    );
    assert_eq!(answer(&port, "deterministic-local-v1", now), None);
    assert_eq!(answer(&port, "live-local-v1", now), None);
    Ok(())
}

pub(crate) type Change = fn(&mut TrustPolicySnapshotV1, [u8; 32]);

pub(crate) fn revoke_digest(snapshot: &mut TrustPolicySnapshotV1, digest: [u8; 32]) {
    snapshot.revoked_artifact_digests = vec![digest];
}

pub(crate) fn revoke_signing_key(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    snapshot.revoked_key_ids = vec![KEY_ID.to_owned()];
}

pub(crate) fn replace_signing_root(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    for root in &mut snapshot.trust_roots {
        root.root_version = 2;
    }
}

pub(crate) fn remove_minimum(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    snapshot
        .minimum_versions
        .retain(|minimum| minimum.artifact_kind != "execution-profile");
}

pub(crate) fn raise_minimum(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    for minimum in &mut snapshot.minimum_versions {
        "2.0.0".clone_into(&mut minimum.semantic_version);
    }
}

#[test]
fn a_successor_that_refuses_the_tuple_takes_effect_on_the_next_request() -> TestResult {
    let changes: [Change; 5] = [
        revoke_digest,
        revoke_signing_key,
        replace_signing_root,
        remove_minimum,
        raise_minimum,
    ];
    for change in changes {
        let deployment = Deployment::provisioned(LOCAL)?;
        let port = deployment.installed()?;
        assert!(answer(&port, "replay-v1", SystemTime::now()).is_some());
        let digest = deployment.digest(Row::ReplayLocal);
        deployment.advance(|successor| change(successor, digest))?;
        let advanced = deployment.state()?;
        assert_eq!(answer(&port, "replay-v1", SystemTime::now()), None);
        assert_eq!(deployment.state()?, advanced);
    }
    Ok(())
}

#[test]
fn a_revoked_live_tuple_fails_only_the_live_verdict() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let port = deployment.installed()?;
    let digest = deployment.digest(Row::LiveLocal);
    deployment.advance(|successor| revoke_digest(successor, digest))?;
    assert_eq!(
        answer(&port, "replay-v1", SystemTime::now()),
        Some((deployment.digest(Row::ReplayLocal), false))
    );
    assert_eq!(answer(&port, "live-local-v1", SystemTime::now()), None);
    Ok(())
}

#[test]
fn the_deployment_clock_rule_applies_to_every_request_without_a_write() -> TestResult {
    let local = Deployment::provisioned(LOCAL)?;
    let port = local.installed()?;
    assert!(answer(&port, "replay-v1", at(EXPIRY)).is_some());
    assert_eq!(answer(&port, "replay-v1", at(EXPIRY + 1)), None);
    assert!(answer(&port, "live-local-v1", at(EXPIRY)).is_some());
    assert_eq!(answer(&port, "live-local-v1", at(EXPIRY + 1)), None);

    let air_gapped = Deployment::provisioned(AIR_GAPPED)?;
    let port = air_gapped.installed()?;
    let installed = air_gapped.state()?;
    assert!(answer(
        &port,
        "replay-v1",
        at(EXPIRY - AIR_GAPPED_DRIFT_MARGIN_SECONDS)
    )
    .is_some());
    assert_eq!(
        answer(
            &port,
            "replay-v1",
            at(EXPIRY - AIR_GAPPED_DRIFT_MARGIN_SECONDS + 1)
        ),
        None
    );
    // Before the stored UTC high-water mark.
    assert_eq!(answer(&port, "replay-v1", at(1)), None);
    let live = "live-air-gapped-v1";
    let last = EXPIRY - AIR_GAPPED_DRIFT_MARGIN_SECONDS;
    assert!(answer(&port, live, at(last)).is_some());
    assert_eq!(answer(&port, live, at(last + 1)), None);
    assert_eq!(answer(&port, live, at(1)), None);
    assert_eq!(air_gapped.state()?, installed);
    Ok(())
}

#[test]
fn an_unreadable_trust_state_refuses_the_request() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let port = deployment.installed()?;
    rusqlite::Connection::open(deployment.path())?
        .execute("DELETE FROM deployment_trust_audit", [])?;
    assert_eq!(answer(&port, "replay-v1", SystemTime::now()), None);
    Ok(())
}

/// The answer of a Replay row whose EPF1 is `epf1`, under `tps1` after `continuity`.
fn replay_release_of(
    epf1: &[u8],
    tps1: &[u8],
    continuity: Option<ExportTrustContinuityV1>,
) -> TestResult<ExportReplayReleaseV1> {
    Ok(ExportReplayReleaseV1 {
        epf1: epf1.to_vec(),
        tps1: tps1.to_vec(),
        continuity,
        evaluator_digest: evaluator_identity_digest_v1(&TREE)?,
    })
}

/// The TPS1 bytes the deployment's trust state holds.
fn stored_tps1(deployment: &Deployment) -> TestResult<Vec<u8>> {
    Ok(rusqlite::Connection::open(deployment.path())?.query_row(
        "SELECT exact_bytes FROM deployment_trust_state",
        [],
        |row| row.get(0),
    )?)
}

#[test]
fn the_replay_release_of_each_mode_names_the_policy_before_it() -> TestResult {
    for (scope, row) in [
        (LOCAL, Row::ReplayLocal),
        (AIR_GAPPED, Row::ReplayAirGapped),
    ] {
        let deployment = Deployment::provisioned(scope)?;
        let port = deployment.installed()?;
        assert_eq!(
            port.replay_release(),
            Some(replay_release_of(
                deployment.bytes(row),
                deployment.genesis(),
                None
            )?)
        );
        deployment.advance(|_| {})?;
        let continuity = ExportTrustContinuityV1 {
            previous_epoch: 1,
            previous_digest: deployment.genesis_digest,
        };
        assert_eq!(
            port.replay_release(),
            Some(replay_release_of(
                deployment.bytes(row),
                &stored_tps1(&deployment)?,
                Some(continuity)
            )?)
        );
    }
    Ok(())
}

#[test]
fn there_is_no_replay_release_without_an_admitted_replay_row() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let (port, _) = deployment.compose(&deployment.tuples(&[Row::LiveLocal]), None);
    assert_eq!(port.ok_or("nothing was composed")?.replay_release(), None);
    let port = deployment.installed()?;
    deployment.advance(|snapshot| {
        revoke_digest(snapshot, deployment.digest(Row::ReplayLocal));
    })?;
    assert_eq!(port.replay_release(), None);
    Ok(())
}

#[test]
fn a_trust_state_without_its_records_answers_no_replay_release() -> TestResult {
    for tamper in [
        "DELETE FROM deployment_trust_audit WHERE epoch = 1",
        "DELETE FROM deployment_trust_audit",
    ] {
        let deployment = Deployment::provisioned(LOCAL)?;
        let port = deployment.installed()?;
        deployment.advance(|_| {})?;
        rusqlite::Connection::open(deployment.path())?.execute(tamper, [])?;
        assert_eq!(port.replay_release(), None);
        assert!(port.replay_trust().is_none());
    }
    Ok(())
}

#[test]
fn the_replay_trust_says_why_there_is_no_replay_profile() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let port = deployment.installed()?;
    assert!(matches!(
        port.replay_trust(),
        Some(ReplayTrustV1::Installed(_))
    ));
    let (live, _) = deployment.compose(&deployment.tuples(&[Row::LiveLocal]), None);
    let current = stored_tps1(&deployment)?;
    assert!(matches!(
        live.ok_or("nothing was composed")?.replay_trust(),
        Some(ReplayTrustV1::NotInstalled(Some(tps1))) if tps1 == current
    ));
    let changes: [(Change, bool); 5] = [
        (revoke_digest, true),
        (revoke_signing_key, true),
        (replace_signing_root, false),
        (remove_minimum, false),
        (raise_minimum, false),
    ];
    for (change, revokes) in changes {
        let deployment = Deployment::provisioned(LOCAL)?;
        let port = deployment.installed()?;
        let digest = deployment.digest(Row::ReplayLocal);
        deployment.advance(|successor| change(successor, digest))?;
        let current = stored_tps1(&deployment)?;
        // The running Gateway, then one composed under the successor.
        let (restarted, _) = deployment.compose(&deployment.tuples(&Row::ALL), None);
        for port in [port, restarted.ok_or("nothing was composed")?] {
            match port.replay_trust() {
                Some(ReplayTrustV1::Revoked) => assert!(revokes),
                Some(ReplayTrustV1::NotInstalled(Some(tps1))) => {
                    assert!(!revokes);
                    assert_eq!(tps1, current);
                }
                other => return Err(format!("{other:?}").into()),
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_gateway_answers_the_replay_release_of_its_installed_profiles() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    assert_eq!(served.gateway.export_replay_release(), None);
    // A port without its own answer has no Replay release.
    let mut without = served.gateway.clone();
    without.decision_previews.installed = Some(Arc::new(LiveRefused));
    assert_eq!(without.export_replay_release(), None);
    for gateway in [&served.gateway, &without] {
        assert!(matches!(
            gateway.replay_trust_now(),
            Some(ReplayTrustV1::NotInstalled(None))
        ));
    }
    drop(without);
    let gateway = served.gateway.clone().with_table_profiles(
        &deployment.tuples(&Row::ALL),
        &deployment.path(),
        LOCAL,
        None,
    );
    assert_eq!(
        gateway.export_replay_release(),
        Some(replay_release_of(
            deployment.bytes(Row::ReplayLocal),
            deployment.genesis(),
            None
        )?)
    );
    drop(gateway);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[test]
fn a_tuple_that_fails_installation_leaves_the_others_installed() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let rows = [Row::LiveLocal, Row::ReplayLocal, Row::DeterministicLocal];
    let mut wrong_bytes = deployment.tuples(&rows);
    for tuple in &mut wrong_bytes {
        if tuple.profile_id == "deterministic-local-v1" {
            tuple.epf1 = deployment.bytes(Row::ReplayLocal).into();
        }
    }
    let mut wrong_key = deployment.tuples(&rows);
    for tuple in &mut wrong_key {
        if tuple.profile_id == "deterministic-local-v1" {
            tuple.signing_key_id = "unknown-key";
        }
    }
    let row = "deterministic-local-v1";
    for (tuples, cause) in [
        (
            wrong_bytes,
            InstallErrorV1::Rules(row, ExecutionProfileRuleErrorV1::ProfileIdMismatch),
        ),
        (
            wrong_key,
            InstallErrorV1::Refused(row, TrustPolicyRegistryErrorV1::UnsupportedRoot),
        ),
    ] {
        let (port, refused) = deployment.compose(&tuples, None);
        let port = port.ok_or("nothing was composed")?;
        assert_eq!(refused, texts(&[cause]));
        let now = SystemTime::now();
        assert!(answer(&port, "replay-v1", now).is_some());
        assert_eq!(answer(&port, row, now), None);
    }
    Ok(())
}

#[test]
fn air_gapped_rows_need_the_verified_bundle_closure() -> TestResult {
    let deployment = Deployment::provisioned(AIR_GAPPED)?;
    let every = deployment.tuples(&Row::ALL);
    let without_deterministic = deployment.tuples(&[Row::LiveAirGapped, Row::ReplayAirGapped]);
    let documents = [FAILURE_DOCUMENT];
    let none: [[u8; 32]; 0] = [];
    for (tuples, closure, replay, deterministic) in [
        (&every, Some((CLOSURE, &documents[..])), true, true),
        // No bundle closure was verified at startup.
        (&every, None, false, false),
        // Another manifest than the deterministic record names.
        (&every, Some(([1; 32], &documents[..])), false, false),
        // The failure-policy document is not a member.
        (&every, Some((CLOSURE, &none[..])), true, false),
        // No deterministic record names the closure.
        (
            &without_deterministic,
            Some((CLOSURE, &documents[..])),
            false,
            false,
        ),
    ] {
        let (port, refused) = deployment.compose(tuples, closure);
        let port = port.ok_or("nothing was composed")?;
        let now = SystemTime::now();
        assert_eq!(answer(&port, "replay-v1", now).is_some(), replay);
        // The live row needs the closure exactly as the replay row does.
        assert_eq!(answer(&port, "live-air-gapped-v1", now).is_some(), replay);
        assert_eq!(
            answer(&port, "deterministic-air-gapped-v1", now).is_some(),
            deterministic
        );
        assert!(refused
            .iter()
            .all(|text| text.ends_with("closure is not verified for it")));
    }
    Ok(())
}

#[test]
fn a_tuple_under_another_anchor_installs_nothing_in_its_scope() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let mut tuples = deployment.tuples(&[Row::ReplayLocal, Row::DeterministicLocal]);
    for tuple in &mut tuples {
        if tuple.profile_id == "replay-v1" {
            tuple.genesis_tps1_digest = [3; 32];
        }
    }
    let (port, refused) = deployment.compose(&tuples, None);
    assert!(port.is_none());
    assert_eq!(refused, texts(&[InstallErrorV1::Anchor]));
    Ok(())
}

#[test]
fn a_successor_committed_during_composition_installs_nothing() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&Row::ALL);
    let (registry, current) = open_trust_state(&tuples, &deployment.path(), LOCAL)?;
    assert_eq!(current, deployment.genesis);
    deployment.advance(|_| {})?;
    let (port, refused) =
        DeploymentProfilesV1::install_all(registry, &current, &tuples, LOCAL, None);
    assert!(port.installed.is_empty());
    let mut log = Vec::new();
    report(&mut log, &refused);
    let log = String::from_utf8(log)?;
    assert_eq!(log.lines().count(), 3);
    assert!(log.lines().all(|line| line.ends_with("StaleSnapshot")));
    Ok(())
}

/// A Replay tuple startup could not check gives a Replay no answer once the
/// policy reads as valid; one the policy refused stays not installed.
#[test]
fn only_a_refusal_by_the_policy_makes_the_replay_profile_absent() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&[Row::ReplayLocal]);
    let (registry, current) = open_trust_state(&tuples, &deployment.path(), LOCAL)?;
    deployment.advance(|_| {})?;
    let (stale, _) = DeploymentProfilesV1::install_all(registry, &current, &tuples, LOCAL, None);
    assert!(stale.installed.is_empty());
    assert!(stale.replay_trust().is_none());

    let deployment = Deployment::provisioned(LOCAL)?;
    let digest = deployment.digest(Row::ReplayLocal);
    deployment.advance(|successor| raise_minimum(successor, digest))?;
    let (refused, _) = deployment.compose(&deployment.tuples(&[Row::ReplayLocal]), None);
    let refused = refused.ok_or("nothing was composed")?;
    deployment.restore()?;
    let current = stored_tps1(&deployment)?;
    assert!(matches!(
        refused.replay_trust(),
        Some(ReplayTrustV1::NotInstalled(Some(tps1))) if tps1 == current
    ));
    Ok(())
}

/// A policy that admits the tuple right after one that refused the installed
/// row gives no answer: the next request finds the row admitted.
#[test]
fn a_tuple_admitted_right_after_a_refusal_gives_no_answer() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let port = deployment.installed()?;
    let current = stored_tps1(&deployment)?;
    let registry = port.registry.lock().unwrap_or_else(PoisonError::into_inner);
    let now = SystemTime::now();
    assert!(port
        .replay_trust_without_row(&registry, true, now)
        .is_none());
    assert!(matches!(
        port.replay_trust_without_row(&registry, false, now),
        Some(ReplayTrustV1::NotInstalled(Some(tps1))) if tps1 == current
    ));
    drop(registry);
    Ok(())
}

#[tokio::test]
async fn a_trust_state_that_does_not_open_leaves_the_gateway_serving() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&Row::ALL);
    let missing = deployment.directory.path().join("missing.db");
    let (port, refused) = DeploymentProfilesV1::compose(&tuples, &missing, LOCAL, None);
    assert!(port.is_none());
    assert!(matches!(
        refused.as_slice(),
        [InstallErrorV1::TrustState(_)]
    ));
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    let request = seed(&served).await?;
    let gateway = served
        .gateway
        .clone()
        .with_registration_for_test(true)
        .with_table_profiles(&tuples, &missing, LOCAL, None);
    // The release's Replay profile is unknown, not absent.
    assert!(gateway.replay_trust_now().is_none());
    assert_eq!(gateway.export_replay_release(), None);
    let port = gateway
        .decision_previews
        .installed
        .as_ref()
        .ok_or("no port")?;
    assert!(port.installed_epf1("replay-v1").is_none());
    assert_eq!(
        outcome(&gateway, "k-1", request).await?,
        "IncompatibleProfile"
    );
    // A release without a Replay tuple, or without any, has none to wait for.
    for rows in [&[Row::LiveLocal][..], &[]] {
        let tuples = deployment.tuples(rows);
        let without = served
            .gateway
            .clone()
            .with_table_profiles(&tuples, &missing, LOCAL, None);
        assert!(matches!(
            without.replay_trust_now(),
            Some(ReplayTrustV1::NotInstalled(None))
        ));
        drop(without);
    }
    drop(gateway);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// The receipt of one `createDecisionPreview`, or its refusal.
async fn outcome(gateway: &Gateway, key: &str, request: PreviewRequestV1) -> TestResult<String> {
    let permit = permit(gateway).await?;
    Ok(gateway
        .create_decision_preview(permit, key, request)
        .await
        .map_or_else(
            |error| format!("{error:?}"),
            |receipt| format!("{receipt:?}"),
        ))
}

/// A port whose live tuple the trust policy refused.
struct LiveRefused;

impl InstalledProfilesV1 for LiveRefused {
    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
        seam_snapshot().map(|snapshot| {
            (
                profile_id.to_owned(),
                SEAM_PROFILE_DIGEST,
                false,
                snapshot,
                None,
            )
        })
    }
}

#[tokio::test]
async fn an_installed_profile_serves_no_preview_without_an_active_registration() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&Row::ALL);
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    let request = seed(&served).await?;
    let installed =
        served
            .gateway
            .clone()
            .with_table_profiles(&tuples, &deployment.path(), LOCAL, None);
    for profile_id in ["deterministic-local-v1", "live-local-v1", "replay-v1"] {
        let port = installed
            .decision_previews
            .installed
            .as_ref()
            .ok_or("nothing was composed")?;
        assert!(port.installed_epf1(profile_id).is_some());
        let request = PreviewRequestV1 {
            profile_id: profile_id.to_owned(),
            ..request.clone()
        };
        assert_eq!(
            outcome(&installed, "k-1", request).await?,
            "IncompatibleProfile"
        );
    }
    let mut live_refused = served.gateway.clone().with_registration_for_test(true);
    live_refused.decision_previews.installed = Some(Arc::new(LiveRefused));
    assert_eq!(
        outcome(&live_refused, "k-1", request).await?,
        "IncompatibleProfile"
    );
    let recorded = on_host(&installed, |host| {
        host.command_sender()
            .and_then(|mut commands| commands.records_timeline(decision_previews_timeline()))
            .map_err(|error| format!("{error:?}"))
    })
    .await?;
    assert!(!recorded);
    drop((installed, live_refused));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn an_admitted_preview_outlives_the_revocation_of_its_profile() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    let request = seed(&served).await?;
    let gateway = served
        .gateway
        .clone()
        .with_installed_profiles_for_test(Arc::new(deployment.installed()?))
        .with_registration_for_test(true);
    // An installed `replay-v1` serves no preview, registered or not.
    let replay = PreviewRequestV1 {
        profile_id: "replay-v1".to_owned(),
        ..request.clone()
    };
    assert_eq!(
        outcome(&gateway, "k-0", replay).await?,
        "IncompatibleProfile"
    );
    let receipt = gateway
        .create_decision_preview(permit(&gateway).await?, "k-1", request.clone())
        .await
        .map_err(|error| format!("{error:?}"))?;
    let digest = deployment.digest(Row::DeterministicLocal);
    assert_eq!(receipt.claim.profile_digest, digest);
    let read = gateway
        .read_decision_preview(permit(&gateway).await?, receipt.preview_id)
        .await
        .map_err(|error| format!("{error:?}"))?;

    deployment.advance(|successor| revoke_digest(successor, digest))?;
    assert_eq!(
        outcome(&gateway, "k-1", request.clone()).await?,
        format!("{receipt:?}")
    );
    let again = gateway
        .read_decision_preview(permit(&gateway).await?, receipt.preview_id)
        .await
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(again, read);
    assert_eq!(
        outcome(&gateway, "k-2", request).await?,
        "IncompatibleProfile"
    );
    drop(gateway);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn installed_deterministic_rows_compose_no_fork_or_ensemble() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&Row::ALL);
    let directory = tempfile::tempdir()?;
    let grant = LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
        export_permitted: true,
        fork_permitted: true,
    };
    let operations = [
        GatewayOperationV1::CREATE_FORK,
        GatewayOperationV1::CREATE_ENSEMBLE,
    ];
    let catalogue = (
        &ReleaseActionCatalogueV1 { registers: false }
            as &dyn crate::simulated_action::InstalledActionCatalogueV1,
        &[] as &[EntityId],
    );
    let served = served_granting(&directory, &operations, catalogue, None, grant).await?;
    // The release admission inputs, on a host with its erasure composition.
    let gateway = served
        .gateway
        .clone()
        .with_admission_inputs_for_test(Arc::new(NoAdmissionInputsV1), true)
        .with_registration_for_test(true)
        .with_table_profiles(&tuples, &deployment.path(), LOCAL, None);
    let port = gateway
        .decision_previews
        .installed
        .as_ref()
        .ok_or("nothing was composed")?;
    assert!(port.installed_epf1("deterministic-local-v1").is_some());
    let (preview_id, parent) = (Ulid::from(1_u128), TimelineId::new());
    let conditions = [ConditionV1::Ordinary, ConditionV1::Adversarial];
    for (operation, request) in operations.into_iter().zip([
        fork_of(preview_id, parent),
        ensemble_of(preview_id, parent, conditions),
    ]) {
        let refused = gateway
            .create_counterfactual(
                gateway
                    .authorize_operation(operation, Some(actor()?), None, None)
                    .await?,
                "k",
                request,
            )
            .await;
        assert!(matches!(
            refused,
            Err(CounterfactualErrorV1::IncompatibleProfile)
        ));
    }
    drop(gateway);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}
