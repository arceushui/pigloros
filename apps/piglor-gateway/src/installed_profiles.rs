//! The installed execution profiles of one Gateway.
//!
//! Composition opens the bound scope's deployment trust state once and installs
//! in it each tuple of the release table for that scope. Every fresh request
//! then checks its tuple and the scope's live tuple against one read of the
//! current trust policy, so a successor TPS1 takes effect without a restart.

use std::{
    io,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::SystemTime,
};

use pos_conformance::{
    budget_digest_v1, check_execution_profile_v1, counterfactual::plan::PlanExecutionProfileRefV1,
    draft_execution_profile_bytes_v1, evaluator_identity_digest_v1, numeric_profile_digest_v1,
    scheduler_digest_v1, CheckedExecutionProfileV1, DeploymentScopeV1, DeploymentTupleV1,
    ExecutionProfileRowV1, ExecutionProfileRuleErrorV1, ExecutionProfileV1, ReleaseTupleV1,
    UnknownEdgePolicyV1, COMPILED_RELEASE_TABLE_V1,
};
use pos_local_erasure_loader::deployment_trust::{
    AIR_GAPPED_DRIFT_MARGIN_SECONDS, DEPLOYMENT_TRUST_STATE_PATH,
};
use pos_plugin_society::SOCIETY_AREA_DRIVER_ORDER_V1;
use pos_runtime::{ExportReplayReleaseV1, ExportTrustContinuityV1};
use pos_store::trust_policy_registry::{
    CurrentTrustPolicyV1, DeploymentClockV1, DeploymentTrustPolicyRegistryV1, Epf1TrustVerdictV1,
    GatewayEpf1TrustRequestV1, OperatorReleaseTrustV1, TrustPolicyRegistryErrorV1,
};

use crate::{
    decision_preview::{InstalledEpf1V1, InstalledProfilesV1, ReplayReleaseV1, ReplayTrustV1},
    mode_profile::{GatewayModeBindingV1, GatewayModeProfileIdV1},
    Gateway,
};

/// The Air-Gapped bundle closure verified at this startup: its manifest digest
/// and its member digests.
pub(crate) type VerifiedClosureV1<'a> = ([u8; 32], &'a [[u8; 32]]);

/// Why one tuple, or every tuple, was not installed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InstallErrorV1 {
    /// The table gives the scope no single trust anchor.
    #[error("no execution profile is installed: the scope has no single trust anchor")]
    Anchor,
    /// The trust state store did not open or could not be read.
    #[error("no execution profile is installed: the trust state did not open: {0:?}")]
    TrustState(TrustPolicyRegistryErrorV1),
    /// The EPF1 breaks a rule of its row.
    #[error("{0} is not installed: {1}")]
    Rules(&'static str, ExecutionProfileRuleErrorV1),
    /// The EPF1 is the Draft test record of its profile.
    #[error("{0} is not installed: it is the Draft test record")]
    Draft(&'static str),
    /// A deterministic EPF1 names another Driver order than this program's.
    #[error("{0} is not installed: it names another Driver order")]
    DriverOrder(&'static str),
    /// The Air-Gapped bundle closure is not the one the tuple needs.
    #[error("{0} is not installed: the Air-Gapped bundle closure is not verified for it")]
    Closure(&'static str),
    /// The current trust policy refused the tuple.
    #[error("{0} is not installed: the trust policy refused it: {1:?}")]
    Refused(&'static str, TrustPolicyRegistryErrorV1),
}

/// Whether `error` refused the Replay tuple without saying anything lasting of
/// it: the trust state did not let the policy be asked.
fn defers_replay(error: &InstallErrorV1) -> bool {
    use TrustPolicyRegistryErrorV1 as Refusal;
    matches!(
        error,
        InstallErrorV1::Refused(profile_id, refusal)
            if *profile_id == ExecutionProfileRowV1::ReplayLocal.profile_id()
                && !matches!(
                    refusal,
                    Refusal::Revoked
                        | Refusal::UnsupportedRoot
                        | Refusal::UnsupportedVersion
                        | Refusal::InvalidEpf1
                )
    )
}

/// One tuple's exact EPF1 bytes, reviewed source tree and signing claims.
struct ClaimV1 {
    epf1: Vec<u8>,
    source_tree_id: [u8; 20],
    signing_key_id: String,
    signing_root_version: u64,
}

impl ClaimV1 {
    fn of(tuple: &ReleaseTupleV1<'_>) -> Self {
        Self {
            epf1: tuple.epf1.to_vec(),
            source_tree_id: tuple.source_tree_id,
            signing_key_id: tuple.signing_key_id.to_owned(),
            signing_root_version: tuple.signing_root_version,
        }
    }

    fn request(&self) -> GatewayEpf1TrustRequestV1<'_> {
        GatewayEpf1TrustRequestV1 {
            exact_epf1: &self.epf1,
            signing_key_id: &self.signing_key_id,
            signing_root_version: self.signing_root_version,
        }
    }
}

/// The plan values of one installed deterministic EPF1, each read or derived
/// from the record itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProfilePlanValuesV1 {
    pub(crate) execution_profile: PlanExecutionProfileRefV1,
    pub(crate) classification_bundle_digest: [u8; 32],
    pub(crate) unknown_edge_policy: UnknownEdgePolicyV1,
    pub(crate) scheduler_digest: [u8; 32],
    pub(crate) numeric_profile_digest: [u8; 32],
    pub(crate) budget_digest: [u8; 32],
    pub(crate) failure_policy_digest: [u8; 32],
    pub(crate) evaluator_identity_digest: [u8; 32],
    /// The whole record, which a Fork is admitted under.
    pub(crate) record: Arc<ExecutionProfileV1>,
}

impl ProfilePlanValuesV1 {
    /// The values of `checked`; only a deterministic row carries them all.
    fn of(checked: &CheckedExecutionProfileV1) -> Option<Self> {
        let profile = &checked.profile;
        let values = checked.values;
        let execution_profile = PlanExecutionProfileRefV1::from_execution_profile_v1(profile).ok();
        execution_profile
            .zip(values.classification_bundle)
            .zip(values.unknown_edge_policy.zip(values.failure_policy))
            .zip(values.evaluator_identity)
            .map(
                |(
                    (
                        (execution_profile, classification_bundle_digest),
                        (unknown_edge_policy, failure_policy_digest),
                    ),
                    evaluator_identity_digest,
                )| Self {
                    execution_profile,
                    classification_bundle_digest,
                    unknown_edge_policy,
                    scheduler_digest: scheduler_digest_v1(profile),
                    numeric_profile_digest: numeric_profile_digest_v1(profile),
                    budget_digest: budget_digest_v1(profile),
                    failure_policy_digest,
                    evaluator_identity_digest,
                    record: Arc::new(profile.clone()),
                },
            )
    }
}

/// One row installed under the trust policy, with what it fixes.
type InstalledRowV1 = (ExecutionProfileRowV1, ClaimV1, Option<ProfilePlanValuesV1>);

/// The deployment scope of the execution mode `mode`.
const fn deployment_scope(mode: GatewayModeProfileIdV1) -> DeploymentScopeV1 {
    match mode {
        GatewayModeProfileIdV1::Local => DeploymentScopeV1::Local,
        GatewayModeProfileIdV1::AirGapped => DeploymentScopeV1::AirGapped,
    }
}

/// The live row of `scope`, whose verdict every answer carries.
const fn live_row(scope: DeploymentScopeV1) -> ExecutionProfileRowV1 {
    match scope {
        DeploymentScopeV1::Local => ExecutionProfileRowV1::LiveLocal,
        DeploymentScopeV1::AirGapped => ExecutionProfileRowV1::LiveAirGapped,
    }
}

/// The Replay row of `scope`.
const fn replay_row(scope: DeploymentScopeV1) -> ExecutionProfileRowV1 {
    match scope {
        DeploymentScopeV1::Local => ExecutionProfileRowV1::ReplayLocal,
        DeploymentScopeV1::AirGapped => ExecutionProfileRowV1::ReplayAirGapped,
    }
}

/// The first tuple of `table` keyed by `row`.
fn tuple_of<'t, 'a>(
    table: &'t [ReleaseTupleV1<'a>],
    row: ExecutionProfileRowV1,
) -> Option<&'t ReleaseTupleV1<'a>> {
    table
        .iter()
        .find(|tuple| ExecutionProfileRowV1::from_key(&tuple.profile_id, tuple.scope) == Some(row))
}

/// Whether the verified closure is the one `row` needs.
///
/// A Local row needs none. Both Air-Gapped rows name theirs through the
/// deterministic record, whose failure-policy document is a member of it.
fn closure_holds(
    row: ExecutionProfileRowV1,
    table: &[ReleaseTupleV1<'_>],
    closure: Option<VerifiedClosureV1<'_>>,
) -> bool {
    let deterministic = ExecutionProfileRowV1::DeterministicAirGapped;
    row.scope() == DeploymentScopeV1::Local
        || closure.zip(tuple_of(table, deterministic)).is_some_and(
            |((manifest, members), tuple)| {
                check_execution_profile_v1(deterministic, &tuple.epf1, &tuple.source_tree_id)
                    .is_ok_and(|checked| {
                        checked.values.air_gapped_closure == Some(manifest)
                            && (row != deterministic
                                || checked
                                    .values
                                    .failure_policy
                                    .is_some_and(|digest| members.contains(&digest)))
                    })
            },
        )
}

/// Whether `epf1` is the Draft test record of `profile_id`.
///
/// The row rules accept the Draft `replay-v1` record, and the trust policy
/// checks no signature over an EPF1.
fn is_draft(profile_id: &str, epf1: &[u8]) -> bool {
    draft_execution_profile_bytes_v1(profile_id).is_ok_and(|draft| draft == epf1)
}

/// Whether `profile` names the Driver order this program runs.
///
/// Only a deterministic row runs Drivers.
fn driver_order_holds(row: ExecutionProfileRowV1, profile: &ExecutionProfileV1) -> bool {
    !matches!(
        row,
        ExecutionProfileRowV1::DeterministicLocal | ExecutionProfileRowV1::DeterministicAirGapped
    ) || profile.scheduler_driver_order == SOCIETY_AREA_DRIVER_ORDER_V1
}

/// Install one tuple: the rules of its row, no Draft record, the Driver order
/// this program runs, its bundle closure, then every check of the trust policy
/// `current_tps1`, which is passed unchanged.
fn install(
    registry: &mut DeploymentTrustPolicyRegistryV1,
    current_tps1: &[u8],
    (table, closure): (&[ReleaseTupleV1<'_>], Option<VerifiedClosureV1<'_>>),
    row: ExecutionProfileRowV1,
    tuple: &ReleaseTupleV1<'_>,
) -> Result<InstalledRowV1, InstallErrorV1> {
    let profile_id = row.profile_id();
    check_execution_profile_v1(row, &tuple.epf1, &tuple.source_tree_id)
        .map_err(|error| InstallErrorV1::Rules(profile_id, error))
        .and_then(|checked| {
            (!is_draft(profile_id, &tuple.epf1))
                .then_some(checked)
                .ok_or(InstallErrorV1::Draft(profile_id))
        })
        .and_then(|checked| {
            driver_order_holds(row, &checked.profile)
                .then(|| ProfilePlanValuesV1::of(&checked))
                .ok_or(InstallErrorV1::DriverOrder(profile_id))
        })
        .and_then(|values| {
            closure_holds(row, table, closure)
                .then(|| (ClaimV1::of(tuple), values))
                .ok_or(InstallErrorV1::Closure(profile_id))
        })
        .and_then(|(claim, values)| {
            registry
                .with_admitted_epf1(current_tps1, claim.request(), |_| Ok(()))
                .map_err(|error| InstallErrorV1::Refused(profile_id, error))
                .map(|()| (row, claim, values))
        })
}

/// Open the trust state at `trust_state` under the anchor `table` gives
/// `scope`, and read its current TPS1 bytes.
fn open_trust_state(
    table: &[ReleaseTupleV1<'_>],
    trust_state: &Path,
    scope: DeploymentScopeV1,
) -> Result<(DeploymentTrustPolicyRegistryV1, Vec<u8>), InstallErrorV1> {
    let tuples: Vec<DeploymentTupleV1<'_>> =
        table.iter().map(ReleaseTupleV1::deployment_tuple).collect();
    let clock = match scope {
        DeploymentScopeV1::Local => DeploymentClockV1::Local,
        DeploymentScopeV1::AirGapped => DeploymentClockV1::AirGapped {
            drift_margin_seconds: AIR_GAPPED_DRIFT_MARGIN_SECONDS,
        },
    };
    tuples
        .iter()
        .find_map(|tuple| OperatorReleaseTrustV1::select(&tuples, tuple.profile_id, clock))
        .ok_or(InstallErrorV1::Anchor)
        .and_then(|release| {
            DeploymentTrustPolicyRegistryV1::open_current(trust_state, release)
                .and_then(|registry| {
                    registry
                        .current_trust_policy()
                        .map(|current| (registry, current.bytes().to_vec()))
                })
                .map_err(InstallErrorV1::TrustState)
        })
}

/// Whether `row` is the Replay row of its scope.
const fn is_replay_row(row: ExecutionProfileRowV1) -> bool {
    matches!(
        row,
        ExecutionProfileRowV1::ReplayLocal | ExecutionProfileRowV1::ReplayAirGapped
    )
}

/// The answer for the Replay `claim` admitted under `current`, which succeeds
/// the policy of `previous_epoch`.
fn replay_answer(
    claim: &ClaimV1,
    current: &CurrentTrustPolicyV1,
    previous_epoch: Option<u64>,
) -> Option<ExportReplayReleaseV1> {
    let continuity = previous_epoch
        .zip(current.snapshot().previous_snapshot_digest)
        .map(
            |(previous_epoch, previous_digest)| ExportTrustContinuityV1 {
                previous_epoch,
                previous_digest,
            },
        );
    evaluator_identity_digest_v1(&claim.source_tree_id)
        .ok()
        .map(|evaluator_digest| ExportReplayReleaseV1 {
            epf1: claim.epf1.clone(),
            tps1: current.bytes().to_vec(),
            continuity,
            evaluator_digest,
        })
}

/// What the trust policy current at `now` says when no installed Replay row
/// answers; `None` when the trust state gives no answer.
///
/// A policy that already revoked the release's Replay tuple `claim` at startup
/// kept it from being installed, so it is checked here all the same. With
/// `retry_if_admitted`, a policy that admits the tuple gives no answer instead
/// of saying it is not installed.
fn uninstalled_replay_trust(
    registry: &DeploymentTrustPolicyRegistryV1,
    claim: Option<&ClaimV1>,
    retry_if_admitted: bool,
    now: SystemTime,
) -> Option<ReplayTrustV1> {
    let requests: Vec<_> = claim.into_iter().map(ClaimV1::request).collect();
    registry.verify_current_epf1s(&requests, now).ok().and_then(
        |(current, verdicts)| match verdicts.first() {
            Some(Err(TrustPolicyRegistryErrorV1::Revoked)) => Some(ReplayTrustV1::Revoked),
            Some(Ok(_)) if retry_if_admitted => None,
            _ => Some(ReplayTrustV1::NotInstalled(Some(current.bytes().to_vec()))),
        },
    )
}

/// The installed profiles of one deployment scope, over the one trust state
/// registry instance of the process.
pub(crate) struct DeploymentProfilesV1 {
    registry: Mutex<DeploymentTrustPolicyRegistryV1>,
    /// Only [`install`] makes an entry.
    installed: Vec<InstalledRowV1>,
    live: Option<ClaimV1>,
    /// The release's Replay tuple of the scope, installed or not.
    replay: Option<ClaimV1>,
    /// Whether startup could not check that tuple; see [`defers_replay`].
    replay_deferred: bool,
    /// The operator key of that tuple's release anchor.
    operator_key: Option<[u8; 32]>,
}

impl DeploymentProfilesV1 {
    /// Install the tuples `table` holds for `scope`.
    ///
    /// Nothing is opened for a scope without a tuple. Each refusal is returned
    /// beside what did install.
    pub(crate) fn compose(
        table: &[ReleaseTupleV1<'_>],
        trust_state: &Path,
        scope: DeploymentScopeV1,
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> (Option<Self>, Vec<InstallErrorV1>) {
        if table.iter().all(|tuple| tuple.scope != scope) {
            return (None, Vec::new());
        }
        open_trust_state(table, trust_state, scope).map_or_else(
            |error| (None, vec![error]),
            |(registry, current_tps1)| {
                let (profiles, refused) =
                    Self::install_all(registry, &current_tps1, table, scope, closure);
                (Some(profiles), refused)
            },
        )
    }

    /// The profiles of `scope` installed in `registry` under `current_tps1`.
    fn install_all(
        mut registry: DeploymentTrustPolicyRegistryV1,
        current_tps1: &[u8],
        table: &[ReleaseTupleV1<'_>],
        scope: DeploymentScopeV1,
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> (Self, Vec<InstallErrorV1>) {
        let live = live_row(scope);
        let (passed, failed): (Vec<_>, Vec<_>) = ExecutionProfileRowV1::ALL
            .into_iter()
            .filter(|row| row.scope() == scope)
            .filter_map(|row| tuple_of(table, row).map(|tuple| (row, tuple)))
            .map(|(row, tuple)| install(&mut registry, current_tps1, (table, closure), row, tuple))
            .partition(Result::is_ok);
        let refused: Vec<_> = failed.into_iter().filter_map(Result::err).collect();
        let replay = tuple_of(table, replay_row(scope));
        let profiles = Self {
            registry: Mutex::new(registry),
            installed: passed.into_iter().flatten().collect(),
            live: tuple_of(table, live).map(ClaimV1::of),
            replay: replay.map(ClaimV1::of),
            replay_deferred: refused.iter().any(defers_replay),
            operator_key: replay.map(|tuple| tuple.operator_public_key),
        };
        (profiles, refused)
    }

    /// Check `requests` against one read of the current trust policy, holding
    /// the registry only for that read.
    fn verify(
        &self,
        requests: &[GatewayEpf1TrustRequestV1<'_>],
        now: SystemTime,
    ) -> Result<(CurrentTrustPolicyV1, Vec<Epf1TrustVerdictV1>), TrustPolicyRegistryErrorV1> {
        self.registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .verify_current_epf1s(requests, now)
    }

    /// The installed EPF1 of `profile_id` under the trust policy current at
    /// `now`, with the live tuple's verdict from the same read.
    fn installed_at(&self, profile_id: &str, now: SystemTime) -> Option<InstalledEpf1V1> {
        let (_, claim, values) = self
            .installed
            .iter()
            .find(|(row, ..)| row.profile_id() == profile_id)?;
        let requests: Vec<_> = std::iter::once(claim)
            .chain(&self.live)
            .map(ClaimV1::request)
            .collect();
        let (current, verdicts) = self.verify(&requests, now).ok()?;
        let mut verdicts = verdicts.into_iter();
        let (raw_digest, _) = verdicts.next().and_then(Result::ok)?;
        let live_passed = matches!(verdicts.next(), Some(Ok(_)));
        Some((
            profile_id.to_owned(),
            raw_digest,
            live_passed,
            current.snapshot().clone(),
            values.clone(),
        ))
    }
}

impl DeploymentProfilesV1 {
    /// What the trust policy current at `now` says of the installed Replay
    /// row, with the policy before it from the same read of the store; `None`
    /// when the trust state gives no answer.
    fn replay_trust_at(&self, now: SystemTime) -> Option<ReplayTrustV1> {
        use TrustPolicyRegistryErrorV1 as Refusal;
        let row = self.installed.iter().find(|(row, ..)| is_replay_row(*row));
        let registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        let checked = row.map(|(_, claim, _)| {
            registry
                .verify_current_epf1_with_previous_epoch(claim.request(), now)
                .map(|(current, epoch)| replay_answer(claim, &current, epoch))
        });
        match checked {
            Some(Ok(answer)) => answer
                .zip(self.operator_key)
                .map(|(release, operator_key)| {
                    ReplayTrustV1::Installed(ReplayReleaseV1 {
                        release,
                        operator_key,
                    })
                }),
            Some(Err(Refusal::Revoked)) => Some(ReplayTrustV1::Revoked),
            None
            | Some(Err(
                Refusal::UnsupportedRoot | Refusal::UnsupportedVersion | Refusal::InvalidEpf1,
            )) => self.replay_trust_without_row(&registry, row.is_some(), now),
            Some(Err(_)) => None,
        }
    }

    /// What the trust policy says of the Replay tuple once no installed row
    /// answers.
    ///
    /// An admitted answer is a retry when nothing installs the tuple before a
    /// restart, and when the installed row was `refused` by the read before
    /// this one: a successor was installed between the two.
    fn replay_trust_without_row(
        &self,
        registry: &DeploymentTrustPolicyRegistryV1,
        refused: bool,
        now: SystemTime,
    ) -> Option<ReplayTrustV1> {
        let retry = self.replay_deferred || refused;
        uninstalled_replay_trust(registry, self.replay.as_ref(), retry, now)
    }

    /// The answer of the installed Replay row, when it is admitted at `now`.
    fn replay_release_at(&self, now: SystemTime) -> Option<ExportReplayReleaseV1> {
        self.replay_trust_at(now)
            .and_then(ReplayTrustV1::into_release)
    }
}

impl InstalledProfilesV1 for DeploymentProfilesV1 {
    fn replay_trust(&self) -> Option<ReplayTrustV1> {
        self.replay_trust_at(SystemTime::now())
    }

    fn replay_release(&self) -> Option<ExportReplayReleaseV1> {
        self.replay_release_at(SystemTime::now())
    }

    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
        self.installed_at(profile_id, SystemTime::now())
    }
}

/// The port of a release whose trust state did not open.
///
/// It installs nothing and gives a Replay no answer, so a waiting Replay is
/// repeated instead of finding its profile absent.
struct UnopenedTrustV1;

impl InstalledProfilesV1 for UnopenedTrustV1 {
    fn installed_epf1(&self, _profile_id: &str) -> Option<InstalledEpf1V1> {
        None
    }

    fn replay_trust(&self) -> Option<ReplayTrustV1> {
        None
    }
}

/// The port of `profiles`, or without them that of an unopened trust state
/// when the release holds a Replay tuple, `has_replay`, for the scope.
fn installed_port(
    profiles: Option<DeploymentProfilesV1>,
    refused: &[InstallErrorV1],
    has_replay: bool,
) -> Option<Arc<dyn InstalledProfilesV1>> {
    profiles
        .map(|profiles| Arc::new(profiles) as Arc<dyn InstalledProfilesV1>)
        .or_else(|| {
            (has_replay && matches!(refused, [InstallErrorV1::TrustState(_)]))
                .then(|| Arc::new(UnopenedTrustV1) as Arc<dyn InstalledProfilesV1>)
        })
}

/// Write each refusal to `log`; a failed write changes nothing.
fn report(log: &mut dyn io::Write, refused: &[InstallErrorV1]) {
    for error in refused {
        drop(writeln!(log, "piglor-gateway: {error}"));
    }
}

impl Gateway {
    /// This Gateway with the release table's profiles of `mode` installed. A
    /// refusal is reported and never fails the composition.
    pub(crate) fn with_release_profiles(self, mode: &GatewayModeBindingV1) -> Self {
        let scope = deployment_scope(mode.mode_id());
        self.with_table_profiles(
            COMPILED_RELEASE_TABLE_V1,
            Path::new(DEPLOYMENT_TRUST_STATE_PATH),
            scope,
            mode.verified_closure(),
        )
    }

    /// This Gateway with the profiles of `scope` installed from `table`.
    pub(crate) fn with_table_profiles(
        mut self,
        table: &[ReleaseTupleV1<'_>],
        trust_state: &Path,
        scope: DeploymentScopeV1,
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> Self {
        let (profiles, refused) = DeploymentProfilesV1::compose(table, trust_state, scope, closure);
        report(&mut io::stderr().lock(), &refused);
        let has_replay = tuple_of(table, replay_row(scope)).is_some();
        self.decision_previews.installed = installed_port(profiles, &refused, has_replay);
        self
    }
}

// Public so the launch composition tests share its fixtures.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
