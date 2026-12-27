//! Installation and the per-request check over constructed release tables and
//! real trust state stores.

use std::{
    path::PathBuf,
    time::{Duration, UNIX_EPOCH},
};

use ed25519_dalek::{Signer, SigningKey};
use pos_conformance::{
    evaluator_identity_digest_v1, hex_digest, DeploymentAnchorV1, ExecutionProfileCapabilitiesV1,
    ExecutionProfileCompatibilityV1, ExecutionProfileV1, ReproducibilityClassV1,
    TrustPolicySnapshotV1, AIR_GAPPED_CLOSURE_PREFIX_V1, CLASSIFICATION_BUNDLE_PREFIX_V1,
    EVALUATOR_IDENTITY_PREFIX_V1, FAILURE_POLICY_PREFIX_V1, UNKNOWN_EDGE_POLICY_PREFIX_V1,
};
use pos_core::decision_previews_timeline;
use pos_runtime::PreviewRequestV1;

use super::*;
use crate::{
    decision_preview::{
        test_seam::{seam_snapshot, SEAM_PROFILE_DIGEST},
        tests::{on_host, permit, seam, seed, served},
    },
    mode_profile::test_binding,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Row = ExecutionProfileRowV1;

const TREE: [u8; 20] = [7; 20];
const CLOSURE: [u8; 32] = [0xcc; 32];
const FAILURE_DOCUMENT: [u8; 32] = [0xfd; 32];
const MARGIN: u64 = 60;
const KEY_ID: &str = "pigloros.fixture.conformance-authority";
/// `9999-12-31T23:59:59Z`, the expiry of the genesis trust policy.
const EXPIRY: u64 = 253_402_300_799;
const LOCAL: DeploymentScopeV1 = DeploymentScopeV1::Local;
const AIR_GAPPED: DeploymentScopeV1 = DeploymentScopeV1::AirGapped;

fn operator() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

fn signed(mut snapshot: TrustPolicySnapshotV1) -> TestResult<Vec<u8>> {
    let message = snapshot.operator_signature_message_v1()?;
    snapshot.operator_signature = operator().sign(&message).to_bytes();
    Ok(snapshot.to_canonical_cbor()?)
}

/// The exact EPF1 bytes of one row.
fn epf1(row: Row) -> TestResult<Vec<u8>> {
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
            format!("{UNKNOWN_EDGE_POLICY_PREFIX_V1}reject"),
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
        scheduler_driver_order: vec!["driver-a".to_owned()],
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

/// One deployment: its provisioned trust state store and the EPF1 of each row.
struct Deployment {
    directory: tempfile::TempDir,
    scope: DeploymentScopeV1,
    snapshot: TrustPolicySnapshotV1,
    genesis: Vec<u8>,
    genesis_digest: [u8; 32],
    operator_key: [u8; 32],
    profiles: Vec<(Row, Vec<u8>)>,
}

impl Deployment {
    fn provisioned(scope: DeploymentScopeV1) -> TestResult<Self> {
        let bytes = pos_conformance::draft_trust_policy_snapshot_bytes_v1()?;
        let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?;
        "9999-12-31T23:59:59Z".clone_into(&mut snapshot.offline_valid_through);
        let genesis = signed(snapshot.clone())?;
        let profiles = Row::ALL
            .into_iter()
            .map(|row| epf1(row).map(|bytes| (row, bytes)))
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

    fn path(&self) -> PathBuf {
        self.directory.path().join("trust-state.db")
    }

    fn release(&self) -> OperatorReleaseTrustV1 {
        let clock = match self.scope {
            DeploymentScopeV1::Local => DeploymentClockV1::Local,
            DeploymentScopeV1::AirGapped => DeploymentClockV1::AirGapped {
                drift_margin_seconds: MARGIN,
            },
        };
        OperatorReleaseTrustV1::new(
            self.snapshot.policy_id.clone(),
            self.operator_key,
            self.genesis_digest,
            clock,
        )
    }

    fn bytes(&self, row: Row) -> &[u8] {
        self.profiles
            .iter()
            .find(|(known, _)| *known == row)
            .map_or(&[], |(_, bytes)| bytes.as_slice())
    }

    fn digest(&self, row: Row) -> [u8; 32] {
        *blake3::hash(self.bytes(row)).as_bytes()
    }

    /// The tuples of `rows`, those of the other scope under another anchor.
    fn tuples(&self, rows: &[Row]) -> Vec<ReleaseTupleV1<'_>> {
        rows.iter()
            .map(|&row| {
                let genesis_tps1_digest = if row.scope() == self.scope {
                    self.genesis_digest
                } else {
                    [9; 32]
                };
                let tuple = DeploymentTupleV1 {
                    profile_id: row.profile_id(),
                    scope: row.scope(),
                    epf1: self.bytes(row),
                    source_tree_id: &TREE,
                    anchor: DeploymentAnchorV1 {
                        policy_id: &self.snapshot.policy_id,
                        operator_key: self.operator_key,
                        genesis_tps1_digest,
                    },
                };
                (tuple, KEY_ID, 1)
            })
            .collect()
    }

    fn compose(
        &self,
        tuples: &[ReleaseTupleV1<'_>],
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> (Option<DeploymentProfilesV1>, Vec<String>) {
        let (profiles, refused) =
            DeploymentProfilesV1::compose(table(tuples), &self.path(), self.scope, closure);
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
    fn advance(&self, change: impl FnOnce(&mut TrustPolicySnapshotV1)) -> TestResult {
        let mut successor = self.snapshot.clone();
        successor.epoch = 2;
        successor.previous_snapshot_digest = Some(self.genesis_digest);
        change(&mut successor);
        DeploymentTrustPolicyRegistryV1::open_current(&self.path(), self.release())?
            .advance_explicit(&signed(successor)?)?;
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

const fn table<'a>(tuples: &'a [ReleaseTupleV1<'a>]) -> ReleaseTableV1<'a> {
    ReleaseTableV1 {
        tuples,
        air_gapped_drift_margin_seconds: MARGIN,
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
        .map(|(_, digest, live, _)| (digest, live))
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[test]
fn the_release_table_installs_nothing_and_holds_no_draft_profile() -> TestResult {
    for scope in [LOCAL, AIR_GAPPED] {
        let missing = PathBuf::from("/nonexistent/trust-state.db");
        let (profiles, refused) =
            DeploymentProfilesV1::compose(RELEASE_TABLE, &missing, scope, None);
        assert!(profiles.is_none() && refused.is_empty());
    }
    for profile_id in [
        "deterministic-local-v1",
        "deterministic-air-gapped-v1",
        "replay-v1",
    ] {
        let draft = pos_conformance::draft_execution_profile_bytes_v1(profile_id)?;
        assert!(RELEASE_TABLE
            .tuples
            .iter()
            .all(|(tuple, _, _)| tuple.epf1 != draft));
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
        let gateway = served
            .gateway
            .clone()
            .with_release_profiles(&test_binding(mode, []));
        assert!(gateway.decision_previews.installed.is_none());
    }
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[test]
fn a_local_deployment_installs_its_replay_and_deterministic_rows() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let port = deployment.installed()?;
    let now = SystemTime::now();
    assert_eq!(
        answer(&port, "replay-v1", now),
        Some((deployment.digest(Row::ReplayLocal), true))
    );
    assert_eq!(
        answer(&port, "deterministic-local-v1", now),
        Some((deployment.digest(Row::DeterministicLocal), true))
    );
    for profile_id in ["deterministic-air-gapped-v1", "live-local-v1", "unknown-v1"] {
        assert_eq!(answer(&port, profile_id, now), None, "{profile_id}");
    }
    let (profile_id, _, _, snapshot) = port
        .installed_epf1("replay-v1")
        .ok_or("replay-v1 is not installed")?;
    assert_eq!((profile_id.as_str(), snapshot.epoch), ("replay-v1", 1));
    assert!(!port.registration_succeeded());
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
    Ok(())
}

type Change = fn(&mut TrustPolicySnapshotV1, [u8; 32]);

fn revoke_digest(snapshot: &mut TrustPolicySnapshotV1, digest: [u8; 32]) {
    snapshot.revoked_artifact_digests = vec![digest];
}

fn revoke_signing_key(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    snapshot.revoked_key_ids = vec![KEY_ID.to_owned()];
}

fn replace_signing_root(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    for root in &mut snapshot.trust_roots {
        root.root_version = 2;
    }
}

fn remove_minimum(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
    snapshot
        .minimum_versions
        .retain(|minimum| minimum.artifact_kind != "execution-profile");
}

fn raise_minimum(snapshot: &mut TrustPolicySnapshotV1, _digest: [u8; 32]) {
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
    Ok(())
}

#[test]
fn the_deployment_clock_rule_applies_to_every_request_without_a_write() -> TestResult {
    let local = Deployment::provisioned(LOCAL)?;
    let port = local.installed()?;
    assert!(answer(&port, "replay-v1", at(EXPIRY)).is_some());
    assert_eq!(answer(&port, "replay-v1", at(EXPIRY + 1)), None);

    let air_gapped = Deployment::provisioned(AIR_GAPPED)?;
    let port = air_gapped.installed()?;
    let installed = air_gapped.state()?;
    assert!(answer(&port, "replay-v1", at(EXPIRY - MARGIN)).is_some());
    assert_eq!(answer(&port, "replay-v1", at(EXPIRY - MARGIN + 1)), None);
    // Before the stored UTC high-water mark.
    assert_eq!(answer(&port, "replay-v1", at(1)), None);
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

#[test]
fn a_tuple_that_fails_installation_leaves_the_others_installed() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let rows = [Row::LiveLocal, Row::ReplayLocal, Row::DeterministicLocal];
    let mut wrong_bytes = deployment.tuples(&rows);
    for (tuple, _, _) in &mut wrong_bytes {
        if tuple.profile_id == "deterministic-local-v1" {
            tuple.epf1 = deployment.bytes(Row::ReplayLocal);
        }
    }
    let mut wrong_key = deployment.tuples(&rows);
    for (tuple, signing_key_id, _) in &mut wrong_key {
        if tuple.profile_id == "deterministic-local-v1" {
            *signing_key_id = "unknown-key";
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
    for (tuple, _, _) in &mut tuples {
        if tuple.profile_id == "replay-v1" {
            tuple.anchor.genesis_tps1_digest = [3; 32];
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
    let (registry, current) = open_trust_state(table(&tuples), &deployment.path(), LOCAL)?;
    assert_eq!(current, deployment.genesis);
    deployment.advance(|_| {})?;
    let (port, refused) =
        DeploymentProfilesV1::install_all(registry, &current, table(&tuples), LOCAL, None);
    assert!(port.installed.is_empty());
    let mut log = Vec::new();
    report(&mut log, &refused);
    let log = String::from_utf8(log)?;
    assert_eq!(log.lines().count(), 2);
    assert!(log.lines().all(|line| line.ends_with("StaleSnapshot")));
    Ok(())
}

#[tokio::test]
async fn a_trust_state_that_does_not_open_leaves_the_gateway_serving() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&Row::ALL);
    let missing = deployment.directory.path().join("missing.db");
    let (port, refused) = DeploymentProfilesV1::compose(table(&tuples), &missing, LOCAL, None);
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
        .with_table_profiles(table(&tuples), &missing, LOCAL, None);
    assert!(gateway.decision_previews.installed.is_none());
    assert_eq!(
        outcome(&gateway, "k-1", request).await?,
        "IncompatibleProfile"
    );
    drop(gateway);
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

/// The receipt of one `createDecisionPreview`, or its refusal.
async fn outcome(gateway: &Gateway, key: &str, request: PreviewRequestV1) -> TestResult<String> {
    Ok(gateway
        .create_decision_preview(permit(gateway).await?, key, request)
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
        seam_snapshot()
            .map(|snapshot| (profile_id.to_owned(), SEAM_PROFILE_DIGEST, false, snapshot))
    }

    fn registration_succeeded(&self) -> bool {
        true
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
            .with_table_profiles(table(&tuples), &deployment.path(), LOCAL, None);
    for profile_id in ["deterministic-local-v1", "replay-v1"] {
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
    let mut live_refused = served.gateway.clone();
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
async fn a_preview_reads_the_same_whatever_is_installed_afterwards() -> TestResult {
    let deployment = Deployment::provisioned(LOCAL)?;
    let tuples = deployment.tuples(&Row::ALL);
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await?;
    let request = seed(&served).await?;
    let admitting = seam(&served.gateway);
    let receipt = admitting
        .create_decision_preview(permit(&admitting).await?, "k-1", request.clone())
        .await
        .map_err(|error| format!("{error:?}"))?;
    let read = admitting
        .read_decision_preview(permit(&admitting).await?, receipt.preview_id)
        .await
        .map_err(|error| format!("{error:?}"))?;
    let installed =
        served
            .gateway
            .clone()
            .with_table_profiles(table(&tuples), &deployment.path(), LOCAL, None);
    let digest = deployment.digest(Row::DeterministicLocal);
    deployment.advance(|successor| revoke_digest(successor, digest))?;
    for gateway in [&served.gateway, &installed] {
        assert_eq!(
            outcome(gateway, "k-1", request.clone()).await?,
            format!("{receipt:?}")
        );
        let again = gateway
            .read_decision_preview(permit(gateway).await?, receipt.preview_id)
            .await
            .map_err(|error| format!("{error:?}"))?;
        assert_eq!(again, read);
    }
    drop((admitting, installed));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}
