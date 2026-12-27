//! The installed execution profiles of one Gateway.
//!
//! Composition opens the bound scope's deployment trust state once and installs
//! in it each `replay-v1` and `deterministic-*` tuple of the release table.
//! Every fresh request then checks its tuple and the scope's live tuple
//! against one read of the current trust policy, so a successor TPS1 takes
//! effect without a restart.

use std::{
    io::{self, Write as _},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::SystemTime,
};

use pos_conformance::{
    check_execution_profile_v1, DeploymentScopeV1, DeploymentTupleV1, ExecutionProfileRowV1,
    ExecutionProfileRuleErrorV1,
};
use pos_local_erasure_loader::deployment_trust::DEPLOYMENT_TRUST_STATE_PATH;
use pos_store::trust_policy_registry::{
    DeploymentClockV1, DeploymentTrustPolicyRegistryV1, GatewayEpf1TrustRequestV1,
    OperatorReleaseTrustV1, TrustPolicyRegistryErrorV1,
};

use crate::{
    decision_preview::{InstalledEpf1V1, InstalledProfilesV1},
    mode_profile::{GatewayModeBindingV1, GatewayModeProfileIdV1},
    Gateway,
};

/// One tuple of the release table, with the signing key id and root version
/// its dossier names.
pub(crate) type ReleaseTupleV1<'a> = (DeploymentTupleV1<'a>, &'a str, u64);

/// The release table of one build.
#[derive(Clone, Copy)]
pub(crate) struct ReleaseTableV1<'a> {
    /// Its tuples.
    pub(crate) tuples: &'a [ReleaseTupleV1<'a>],
    /// The maximum clock drift its Air-Gapped dossiers allow.
    pub(crate) air_gapped_drift_margin_seconds: u64,
}

/// The table compiled into this build. No release has qualified a tuple.
const RELEASE_TABLE: ReleaseTableV1<'static> = ReleaseTableV1 {
    tuples: &[],
    air_gapped_drift_margin_seconds: 0,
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
    /// The Air-Gapped bundle closure is not the one the tuple needs.
    #[error("{0} is not installed: the Air-Gapped bundle closure is not verified for it")]
    Closure(&'static str),
    /// The current trust policy refused the tuple.
    #[error("{0} is not installed: the trust policy refused it: {1:?}")]
    Refused(&'static str, TrustPolicyRegistryErrorV1),
}

/// One tuple's exact EPF1 bytes and signing claims.
struct ClaimV1 {
    epf1: Vec<u8>,
    signing_key_id: String,
    signing_root_version: u64,
}

impl ClaimV1 {
    fn of((tuple, signing_key_id, signing_root_version): ReleaseTupleV1<'_>) -> Self {
        Self {
            epf1: tuple.epf1.to_vec(),
            signing_key_id: signing_key_id.to_owned(),
            signing_root_version,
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

/// The live row of `scope`, which registration uses.
const fn live_row(scope: DeploymentScopeV1) -> ExecutionProfileRowV1 {
    match scope {
        DeploymentScopeV1::Local => ExecutionProfileRowV1::LiveLocal,
        DeploymentScopeV1::AirGapped => ExecutionProfileRowV1::LiveAirGapped,
    }
}

/// The first tuple of `table` keyed by `row`.
fn tuple_of(table: ReleaseTableV1<'_>, row: ExecutionProfileRowV1) -> Option<ReleaseTupleV1<'_>> {
    table.tuples.iter().copied().find(|(tuple, _, _)| {
        ExecutionProfileRowV1::from_key(tuple.profile_id, tuple.scope) == Some(row)
    })
}

/// Whether the verified closure is the one `row` needs.
///
/// A Local row needs none. Both Air-Gapped rows name theirs through the
/// deterministic record, whose failure-policy document is a member of it.
fn closure_holds(
    row: ExecutionProfileRowV1,
    table: ReleaseTableV1<'_>,
    closure: Option<VerifiedClosureV1<'_>>,
) -> bool {
    let deterministic = ExecutionProfileRowV1::DeterministicAirGapped;
    row.scope() == DeploymentScopeV1::Local
        || closure.zip(tuple_of(table, deterministic)).is_some_and(
            |((manifest, members), (tuple, _, _))| {
                check_execution_profile_v1(deterministic, tuple.epf1, tuple.source_tree_id)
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

/// Install one tuple: the rules of its row, its bundle closure, then every
/// check of the trust policy `current_tps1`, which is passed unchanged.
fn install(
    registry: &mut DeploymentTrustPolicyRegistryV1,
    current_tps1: &[u8],
    (table, closure): (ReleaseTableV1<'_>, Option<VerifiedClosureV1<'_>>),
    row: ExecutionProfileRowV1,
    entry: ReleaseTupleV1<'_>,
) -> Result<(ExecutionProfileRowV1, ClaimV1), InstallErrorV1> {
    let profile_id = row.profile_id();
    check_execution_profile_v1(row, entry.0.epf1, entry.0.source_tree_id)
        .map_err(|error| InstallErrorV1::Rules(profile_id, error))
        .and_then(|_| {
            closure_holds(row, table, closure)
                .then(|| ClaimV1::of(entry))
                .ok_or(InstallErrorV1::Closure(profile_id))
        })
        .and_then(|claim| {
            registry
                .with_admitted_epf1(current_tps1, claim.request(), |_| Ok(()))
                .map_err(|error| InstallErrorV1::Refused(profile_id, error))
                .map(|()| (row, claim))
        })
}

/// Open the trust state at `trust_state` under the anchor `table` gives
/// `scope`, and read its current TPS1 bytes.
fn open_trust_state(
    table: ReleaseTableV1<'_>,
    trust_state: &Path,
    scope: DeploymentScopeV1,
) -> Result<(DeploymentTrustPolicyRegistryV1, Vec<u8>), InstallErrorV1> {
    let tuples: Vec<DeploymentTupleV1<'_>> =
        table.tuples.iter().map(|(tuple, _, _)| *tuple).collect();
    let clock = match scope {
        DeploymentScopeV1::Local => DeploymentClockV1::Local,
        DeploymentScopeV1::AirGapped => DeploymentClockV1::AirGapped {
            drift_margin_seconds: table.air_gapped_drift_margin_seconds,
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

/// The installed profiles of one deployment scope, over the one trust state
/// registry instance of the process.
pub(crate) struct DeploymentProfilesV1 {
    registry: Mutex<DeploymentTrustPolicyRegistryV1>,
    /// Only [`install`] makes an entry.
    installed: Vec<(ExecutionProfileRowV1, ClaimV1)>,
    live: Option<ClaimV1>,
}

impl DeploymentProfilesV1 {
    /// Install the tuples `table` holds for `scope`.
    ///
    /// Nothing is opened for a scope without a tuple. Each refusal is returned
    /// beside what did install.
    pub(crate) fn compose(
        table: ReleaseTableV1<'_>,
        trust_state: &Path,
        scope: DeploymentScopeV1,
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> (Option<Self>, Vec<InstallErrorV1>) {
        if table
            .tuples
            .iter()
            .all(|(tuple, _, _)| tuple.scope != scope)
        {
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
        table: ReleaseTableV1<'_>,
        scope: DeploymentScopeV1,
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> (Self, Vec<InstallErrorV1>) {
        let live = live_row(scope);
        let (passed, failed): (Vec<_>, Vec<_>) = ExecutionProfileRowV1::ALL
            .into_iter()
            .filter(|row| row.scope() == scope && *row != live)
            .filter_map(|row| tuple_of(table, row).map(|entry| (row, entry)))
            .map(|(row, entry)| install(&mut registry, current_tps1, (table, closure), row, entry))
            .partition(Result::is_ok);
        let profiles = Self {
            registry: Mutex::new(registry),
            installed: passed.into_iter().flatten().collect(),
            live: tuple_of(table, live).map(ClaimV1::of),
        };
        (
            profiles,
            failed.into_iter().filter_map(Result::err).collect(),
        )
    }

    /// The installed EPF1 of `profile_id` under the trust policy current at
    /// `now`, with the live tuple's verdict from the same read.
    fn installed_at(&self, profile_id: &str, now: SystemTime) -> Option<InstalledEpf1V1> {
        let (_, claim) = self
            .installed
            .iter()
            .find(|(row, _)| row.profile_id() == profile_id)?;
        let requests: Vec<_> = std::iter::once(claim)
            .chain(&self.live)
            .map(ClaimV1::request)
            .collect();
        let read = self
            .registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .verify_current_epf1s(&requests, now);
        let (current, verdicts) = read.ok()?;
        let mut verdicts = verdicts.into_iter();
        let (raw_digest, _) = verdicts.next().and_then(Result::ok)?;
        let live_passed = matches!(verdicts.next(), Some(Ok(_)));
        Some((
            profile_id.to_owned(),
            raw_digest,
            live_passed,
            current.snapshot().clone(),
        ))
    }
}

impl InstalledProfilesV1 for DeploymentProfilesV1 {
    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
        self.installed_at(profile_id, SystemTime::now())
    }

    /// No composition registers the live Gateway action entry.
    fn registration_succeeded(&self) -> bool {
        false
    }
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
        let scope = match mode.mode_id() {
            GatewayModeProfileIdV1::Local => DeploymentScopeV1::Local,
            GatewayModeProfileIdV1::AirGapped => DeploymentScopeV1::AirGapped,
        };
        // No startup check verifies an Air-Gapped bundle closure.
        self.with_table_profiles(
            RELEASE_TABLE,
            Path::new(DEPLOYMENT_TRUST_STATE_PATH),
            scope,
            None,
        )
    }

    /// This Gateway with the profiles of `scope` installed from `table`.
    fn with_table_profiles(
        mut self,
        table: ReleaseTableV1<'_>,
        trust_state: &Path,
        scope: DeploymentScopeV1,
        closure: Option<VerifiedClosureV1<'_>>,
    ) -> Self {
        let (profiles, refused) = DeploymentProfilesV1::compose(table, trust_state, scope, closure);
        report(&mut io::stderr().lock(), &refused);
        self.decision_previews.installed =
            profiles.map(|profiles| Arc::new(profiles) as Arc<dyn InstalledProfilesV1>);
        self
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
