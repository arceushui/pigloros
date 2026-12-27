//! Profile rules layered above the EPF1 codec for the installed deployment table.
//!
//! The codec accepts any non-empty list of unique artifact rules. These pure
//! functions decide which typed entries each table row carries, derive the
//! digests a plan binds, and check a whole release table. They install nothing.
//! The signing key ID and signing root version a dossier names are checked by
//! the release table loader, not here.

use crate::{
    decode_hex_digest, domain_digest, strictly_ordered, ExecutionProfileContractErrorV1,
    ExecutionProfileV1, ReproducibilityClassV1, UnknownEdgePolicyV1,
};
use serde::Serialize;
use std::collections::BTreeSet;

/// Typed-entry prefix naming the Air-Gapped closure manifest digest.
pub const AIR_GAPPED_CLOSURE_PREFIX_V1: &str = "air-gapped-closure-v1:";
/// Typed-entry prefix naming the factual classification bundle digest.
pub const CLASSIFICATION_BUNDLE_PREFIX_V1: &str = "classification-bundle-v1:";
/// Typed-entry prefix naming the evaluator identity digest.
pub const EVALUATOR_IDENTITY_PREFIX_V1: &str = "evaluator-identity-v1:";
/// Typed-entry prefix naming the failure-policy document digest.
pub const FAILURE_POLICY_PREFIX_V1: &str = "failure-policy-v1:";
/// Typed-entry prefix naming the unknown-edge policy token.
pub const UNKNOWN_EDGE_POLICY_PREFIX_V1: &str = "unknown-edge-policy-v1:";

/// Digest domain of the evaluator identity.
pub const EVALUATOR_IDENTITY_DOMAIN_V1: &[u8] = b"PiglorOS.ExecutionProfile.EvaluatorIdentity.v1";
/// Digest domain of the scheduler digest.
pub const SCHEDULER_DIGEST_DOMAIN_V1: &[u8] = b"PiglorOS.ExecutionProfile.SchedulerDigest.v1";
/// Digest domain of the numeric profile digest.
pub const NUMERIC_DIGEST_DOMAIN_V1: &[u8] = b"PiglorOS.ExecutionProfile.NumericDigest.v1";
/// Digest domain of the budget digest.
pub const BUDGET_DIGEST_DOMAIN_V1: &[u8] = b"PiglorOS.ExecutionProfile.BudgetDigest.v1";

const TYPED_PREFIXES: [&str; 5] = [
    AIR_GAPPED_CLOSURE_PREFIX_V1,
    CLASSIFICATION_BUNDLE_PREFIX_V1,
    EVALUATOR_IDENTITY_PREFIX_V1,
    FAILURE_POLICY_PREFIX_V1,
    UNKNOWN_EDGE_POLICY_PREFIX_V1,
];
const REPLAY_PROFILE_ID: &str = "replay-v1";
const FIRST_SEMANTIC_VERSION: &str = "1.0.0";
const REGULAR_FILE_MODE: &str = "100644";

/// Why a profile, dossier item, or release table breaks the profile rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExecutionProfileRuleErrorV1 {
    /// The record is not a valid EPF1.
    #[error("invalid EPF1 record")]
    InvalidEpf1(#[source] ExecutionProfileContractErrorV1),
    /// A typed entry has a prefix outside the closed registry.
    #[error("unknown typed artifact-rule prefix")]
    UnknownPrefix,
    /// An untyped entry follows a typed entry.
    #[error("typed artifact rule precedes an untyped rule")]
    TypedBeforeUntyped,
    /// Typed entries are not in ascending bytewise order.
    #[error("typed artifact rules are out of order")]
    OutOfOrder,
    /// One prefix appears twice.
    #[error("duplicate typed artifact rule")]
    DuplicateEntry,
    /// A required typed entry is absent.
    #[error("required typed artifact rule is missing")]
    MissingEntry,
    /// The row does not allow a typed entry that is present.
    #[error("typed artifact rule is forbidden for this row")]
    ForbiddenEntry,
    /// A digest value is not 64 lower-case hexadecimal characters.
    #[error("typed artifact rule digest is malformed")]
    InvalidValue,
    /// A digest value is all zeros.
    #[error("typed artifact rule digest is zero")]
    ZeroDigest,
    /// The unknown-edge policy token is not known.
    #[error("unknown unknown-edge policy token")]
    UnknownPolicyToken,
    /// The source tree object ID is not 20 bytes.
    #[error("source tree object ID is not 20 bytes")]
    TreeIdWidth,
    /// The evaluator identity entry does not match the source identity.
    #[error("evaluator identity does not match the source identity")]
    EvaluatorIdentityMismatch,
    /// The dossier path is not a plain repository-relative path.
    #[error("dossier path is not repository-relative")]
    DossierPath,
    /// The named file is not a regular non-executable file.
    #[error("failure-policy document is not a regular file")]
    DossierFileMode,
    /// The dossier path does not name the reviewed-tree file.
    #[error("dossier path does not match the reviewed-tree file")]
    DossierPathMismatch,
    /// The dossier digest does not match the reviewed-tree file.
    #[error("dossier digest does not match the reviewed-tree file")]
    DossierDigestMismatch,
    /// The failure-policy entry does not match the dossier-named document.
    #[error("failure-policy entry does not match the document")]
    FailurePolicyMismatch,
    /// The classification bundle entry does not match this source.
    #[error("classification bundle entry does not match the source")]
    ClassificationBundleMismatch,
    /// The EPF1 profile ID is not the row's profile ID.
    #[error("EPF1 profile ID does not match the row")]
    ProfileIdMismatch,
    /// A fixed EPF1 field differs from the row's rule.
    #[error("EPF1 field breaks the row rule")]
    FieldRule,
    /// The Air-Gapped record does not carry exactly one closure entry.
    #[error("paired Air-Gapped record needs exactly one closure entry")]
    PairingClosure,
    /// The paired records differ beyond the allowed fields.
    #[error("paired deterministic records differ")]
    PairingDifference,
    /// The profile ID and scope are not one of the six rows.
    #[error("tuple is not a table row")]
    UnknownRow,
    /// Two tuples have the same profile ID and scope.
    #[error("duplicate table row")]
    DuplicateRow,
    /// A table row has no tuple.
    #[error("table row is missing")]
    MissingRow,
    /// The two replay rows do not carry the same bytes.
    #[error("replay rows are not byte-identical")]
    ReplayBytesDiffer,
    /// One scope names two trust anchors.
    #[error("one scope has two trust anchors")]
    AnchorMismatch,
    /// Two scopes name the same operator public key.
    #[error("two scopes share one operator public key")]
    AnchorShared,
    /// The rows name more than one source identity.
    #[error("table rows have different source identities")]
    SourceIdentityMismatch,
    /// The two Air-Gapped rows name different closures.
    #[error("Air-Gapped rows name different closures")]
    ClosureMismatch,
}

type RuleResult<T = ()> = Result<T, ExecutionProfileRuleErrorV1>;

fn require(condition: bool, error: ExecutionProfileRuleErrorV1) -> RuleResult {
    condition.then_some(()).ok_or(error)
}

/// The closed deployment scope of a table row.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeploymentScopeV1 {
    /// A Local deployment.
    Local,
    /// An Air-Gapped deployment.
    AirGapped,
}

/// One of the six rows of the installed deployment table.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ExecutionProfileRowV1 {
    /// `live-local-v1`, Local scope.
    LiveLocal,
    /// `live-air-gapped-v1`, Air-Gapped scope.
    LiveAirGapped,
    /// `replay-v1`, Local scope.
    ReplayLocal,
    /// `replay-v1`, Air-Gapped scope.
    ReplayAirGapped,
    /// `deterministic-local-v1`, Local scope.
    DeterministicLocal,
    /// `deterministic-air-gapped-v1`, Air-Gapped scope.
    DeterministicAirGapped,
}

impl ExecutionProfileRowV1 {
    /// Every table row in table order.
    pub const ALL: [Self; 6] = [
        Self::LiveLocal,
        Self::LiveAirGapped,
        Self::ReplayLocal,
        Self::ReplayAirGapped,
        Self::DeterministicLocal,
        Self::DeterministicAirGapped,
    ];

    /// Find the row for a profile ID in one scope.
    #[must_use]
    pub fn from_key(profile_id: &str, scope: DeploymentScopeV1) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|row| row.profile_id() == profile_id && row.scope() == scope)
    }

    /// The profile ID of this row.
    #[must_use]
    pub const fn profile_id(self) -> &'static str {
        match self {
            Self::LiveLocal => "live-local-v1",
            Self::LiveAirGapped => "live-air-gapped-v1",
            Self::ReplayLocal | Self::ReplayAirGapped => REPLAY_PROFILE_ID,
            Self::DeterministicLocal => "deterministic-local-v1",
            Self::DeterministicAirGapped => "deterministic-air-gapped-v1",
        }
    }

    /// The deployment scope of this row.
    #[must_use]
    pub const fn scope(self) -> DeploymentScopeV1 {
        match self {
            Self::LiveLocal | Self::ReplayLocal | Self::DeterministicLocal => {
                DeploymentScopeV1::Local
            }
            Self::LiveAirGapped | Self::ReplayAirGapped | Self::DeterministicAirGapped => {
                DeploymentScopeV1::AirGapped
            }
        }
    }

    pub(super) const fn is_deterministic(self) -> bool {
        matches!(
            self,
            Self::DeterministicLocal | Self::DeterministicAirGapped
        )
    }

    /// Which typed entries the row requires, in [`TYPED_PREFIXES`] order.
    const fn required_entries(self) -> [bool; 5] {
        let closure = matches!(self, Self::LiveAirGapped | Self::DeterministicAirGapped);
        let deterministic = self.is_deterministic();
        [
            closure,
            deterministic,
            deterministic,
            deterministic,
            deterministic,
        ]
    }

    /// The class list of a fully closed row, or `None` for a live row.
    const fn closed_classes(self) -> Option<&'static [ReproducibilityClassV1]> {
        match self {
            Self::LiveLocal | Self::LiveAirGapped => None,
            Self::ReplayLocal | Self::ReplayAirGapped => {
                Some(&[ReproducibilityClassV1::RecordedReplay])
            }
            Self::DeterministicLocal | Self::DeterministicAirGapped => Some(&[
                ReproducibilityClassV1::ProfileRecomputation,
                ReproducibilityClassV1::CrossProfileConformance,
            ]),
        }
    }
}

/// The values carried by the typed artifact rules of one profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactRuleValuesV1 {
    /// Air-Gapped closure manifest digest.
    pub air_gapped_closure: Option<[u8; 32]>,
    /// Factual classification bundle digest.
    pub classification_bundle: Option<[u8; 32]>,
    /// Evaluator identity digest.
    pub evaluator_identity: Option<[u8; 32]>,
    /// Failure-policy document digest.
    pub failure_policy: Option<[u8; 32]>,
    /// Unknown-edge policy.
    pub unknown_edge_policy: Option<UnknownEdgePolicyV1>,
}

type EntrySlots<'a> = [Option<&'a str>; 5];

fn typed_tail(rules: &[String]) -> &[String] {
    let start = rules
        .iter()
        .position(|rule| rule.contains(':'))
        .unwrap_or(rules.len());
    &rules[start..]
}

fn fill_slot<'a>(slots: &mut EntrySlots<'a>, rule: &'a str) -> RuleResult {
    let (prefix, value) = rule
        .find(':')
        .map(|colon| rule.split_at(colon + 1))
        .ok_or(ExecutionProfileRuleErrorV1::TypedBeforeUntyped)?;
    let index = TYPED_PREFIXES
        .iter()
        .position(|known| *known == prefix)
        .ok_or(ExecutionProfileRuleErrorV1::UnknownPrefix)?;
    require(
        slots[index].replace(value).is_none(),
        ExecutionProfileRuleErrorV1::DuplicateEntry,
    )
}

fn check_cardinality(row: ExecutionProfileRowV1, slots: &EntrySlots<'_>) -> RuleResult {
    let pairs = || slots.iter().zip(row.required_entries());
    require(
        pairs().all(|(slot, required)| slot.is_none() || required),
        ExecutionProfileRuleErrorV1::ForbiddenEntry,
    )?;
    require(
        pairs().all(|(slot, required)| slot.is_some() || !required),
        ExecutionProfileRuleErrorV1::MissingEntry,
    )
}

fn parse_digest(value: &str) -> RuleResult<[u8; 32]> {
    let digest = decode_hex_digest(value).ok_or(ExecutionProfileRuleErrorV1::InvalidValue)?;
    require(digest != [0; 32], ExecutionProfileRuleErrorV1::ZeroDigest).map(|()| digest)
}

fn parse_policy(value: &str) -> RuleResult<UnknownEdgePolicyV1> {
    [
        ("reject", UnknownEdgePolicyV1::Reject),
        (
            "full-suffix-from-cut",
            UnknownEdgePolicyV1::FullSuffixFromCut,
        ),
    ]
    .into_iter()
    .find(|(token, _)| *token == value)
    .map(|(_, policy)| policy)
    .ok_or(ExecutionProfileRuleErrorV1::UnknownPolicyToken)
}

type DigestPair = (Option<[u8; 32]>, Option<[u8; 32]>);

fn parse_digest_pair(first: Option<&str>, second: Option<&str>) -> RuleResult<DigestPair> {
    first.map(parse_digest).transpose().and_then(|first| {
        second
            .map(parse_digest)
            .transpose()
            .map(|second| (first, second))
    })
}

fn parse_slots(slots: EntrySlots<'_>) -> RuleResult<ArtifactRuleValuesV1> {
    let [closure, bundle, evaluator, failure, policy] = slots;
    let (air_gapped_closure, classification_bundle) = parse_digest_pair(closure, bundle)?;
    let (evaluator_identity, failure_policy) = parse_digest_pair(evaluator, failure)?;
    let unknown_edge_policy = policy.map(parse_policy).transpose()?;
    Ok(ArtifactRuleValuesV1 {
        air_gapped_closure,
        classification_bundle,
        evaluator_identity,
        failure_policy,
        unknown_edge_policy,
    })
}

/// Check the typed artifact rules of one row and return their values.
///
/// # Errors
///
/// Returns the first broken prefix, order, cardinality, or value rule.
pub fn validate_artifact_rules_v1(
    row: ExecutionProfileRowV1,
    rules: &[String],
) -> Result<ArtifactRuleValuesV1, ExecutionProfileRuleErrorV1> {
    let tail = typed_tail(rules);
    let mut slots: EntrySlots<'_> = [None; 5];
    tail.iter()
        .try_for_each(|rule| fill_slot(&mut slots, rule))?;
    require(
        strictly_ordered(tail),
        ExecutionProfileRuleErrorV1::OutOfOrder,
    )?;
    let values = parse_slots(slots)?;
    check_cardinality(row, &slots).map(|()| values)
}

/// Digest a 20-byte reviewed-source Git tree object ID as the evaluator identity.
///
/// # Errors
///
/// Returns [`ExecutionProfileRuleErrorV1::TreeIdWidth`] for any other width.
pub fn evaluator_identity_digest_v1(
    tree_id: &[u8],
) -> Result<[u8; 32], ExecutionProfileRuleErrorV1> {
    <[u8; 20]>::try_from(tree_id)
        .map(|tree_id| domain_digest(EVALUATOR_IDENTITY_DOMAIN_V1, &tree_id))
        .map_err(|_| ExecutionProfileRuleErrorV1::TreeIdWidth)
}

fn derived_digest<T: Serialize>(domain: &[u8], fields: &T) -> [u8; 32] {
    let mut encoded = Vec::new();
    drop(ciborium::into_writer(fields, &mut encoded));
    domain_digest(domain, &encoded)
}

/// Derive the scheduler digest from the scheduler order and tick policy.
#[must_use]
pub fn scheduler_digest_v1(profile: &ExecutionProfileV1) -> [u8; 32] {
    derived_digest(
        SCHEDULER_DIGEST_DOMAIN_V1,
        &(&profile.scheduler_driver_order, &profile.tick_policy),
    )
}

/// Derive the numeric profile digest from the architecture and numeric rules.
#[must_use]
pub fn numeric_profile_digest_v1(profile: &ExecutionProfileV1) -> [u8; 32] {
    derived_digest(
        NUMERIC_DIGEST_DOMAIN_V1,
        &(&profile.architecture_rules, &profile.numeric_rules),
    )
}

/// Derive the budget digest from the eight deterministic budgets.
#[must_use]
pub fn budget_digest_v1(profile: &ExecutionProfileV1) -> [u8; 32] {
    derived_digest(BUDGET_DIGEST_DOMAIN_V1, &profile.deterministic_budgets)
}

/// The failure-policy item a deterministic dossier records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FailurePolicyDossierItemV1<'a> {
    /// Repository-relative path of the document.
    pub path: &'a str,
    /// BLAKE3 of the document bytes.
    pub blake3: [u8; 32],
}

/// A file as the build tooling read it from the reviewed source tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewedTreeFileV1<'a> {
    /// Repository-relative path in the tree.
    pub path: &'a str,
    /// Git file mode as six octal digits.
    pub git_mode: &'a str,
    /// Exact blob content.
    pub bytes: &'a [u8],
}

fn plain_relative_path(path: &str) -> bool {
    path.split('/')
        .all(|component| !matches!(component, "" | "." | ".."))
}

/// Check a dossier failure-policy item against its file and return the digest.
///
/// The Git blob ID is checked by the build tooling, which owns the tree.
///
/// # Errors
///
/// Returns the first broken path, file-mode, or digest rule.
pub fn check_failure_policy_dossier_item_v1(
    item: &FailurePolicyDossierItemV1<'_>,
    file: &ReviewedTreeFileV1<'_>,
) -> Result<[u8; 32], ExecutionProfileRuleErrorV1> {
    require(
        plain_relative_path(item.path),
        ExecutionProfileRuleErrorV1::DossierPath,
    )?;
    require(
        item.path == file.path,
        ExecutionProfileRuleErrorV1::DossierPathMismatch,
    )?;
    require(
        file.git_mode == REGULAR_FILE_MODE,
        ExecutionProfileRuleErrorV1::DossierFileMode,
    )?;
    require(
        *blake3::hash(file.bytes).as_bytes() == item.blake3,
        ExecutionProfileRuleErrorV1::DossierDigestMismatch,
    )
    .map(|()| item.blake3)
}

/// A decoded profile that passed every rule of its row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedExecutionProfileV1 {
    /// The row the profile was checked against.
    pub row: ExecutionProfileRowV1,
    /// The decoded EPF1 record.
    pub profile: ExecutionProfileV1,
    /// The values of its typed artifact rules.
    pub values: ArtifactRuleValuesV1,
}

fn check_closed_fields(
    profile: &ExecutionProfileV1,
    classes: &[ReproducibilityClassV1],
) -> RuleResult {
    let access = &profile.capabilities_and_network;
    require(
        profile.reproducibility_classes == classes,
        ExecutionProfileRuleErrorV1::FieldRule,
    )?;
    require(
        !access.network_allowed && access.capability_ids.is_empty(),
        ExecutionProfileRuleErrorV1::FieldRule,
    )?;
    require(
        (profile.semantic_version == FIRST_SEMANTIC_VERSION)
            == profile.previous_profile_digest.is_none(),
        ExecutionProfileRuleErrorV1::FieldRule,
    )
}

fn check_field_rules(row: ExecutionProfileRowV1, profile: &ExecutionProfileV1) -> RuleResult {
    require(
        profile.profile_id == row.profile_id(),
        ExecutionProfileRuleErrorV1::ProfileIdMismatch,
    )?;
    require(
        row != ExecutionProfileRowV1::LiveAirGapped
            || profile.reproducibility_classes == [ReproducibilityClassV1::LiveUnverified],
        ExecutionProfileRuleErrorV1::FieldRule,
    )?;
    row.closed_classes()
        .map_or(Ok(()), |classes| check_closed_fields(profile, classes))
}

fn check_evaluator_identity(entry: Option<[u8; 32]>, tree_id: &[u8]) -> RuleResult {
    entry.map_or(Ok(()), |entry| {
        evaluator_identity_digest_v1(tree_id).and_then(|expected| {
            require(
                entry == expected,
                ExecutionProfileRuleErrorV1::EvaluatorIdentityMismatch,
            )
        })
    })
}

/// Decode one row's EPF1 bytes and apply its field and typed-entry rules.
///
/// # Errors
///
/// Returns the first broken codec, field, typed-entry, or identity rule.
pub fn check_execution_profile_v1(
    row: ExecutionProfileRowV1,
    epf1: &[u8],
    source_tree_id: &[u8],
) -> Result<CheckedExecutionProfileV1, ExecutionProfileRuleErrorV1> {
    let profile = ExecutionProfileV1::from_canonical_cbor(epf1)
        .map_err(ExecutionProfileRuleErrorV1::InvalidEpf1)?;
    check_field_rules(row, &profile)?;
    let values = validate_artifact_rules_v1(row, &profile.artifact_rules)?;
    check_evaluator_identity(values.evaluator_identity, source_tree_id)?;
    Ok(CheckedExecutionProfileV1 {
        row,
        profile,
        values,
    })
}

/// Check that the Air-Gapped deterministic record matches its Local pair.
///
/// Only the profile ID, the one closure entry, and the profile digest may differ.
///
/// # Errors
///
/// Returns a closure-count error or a difference in any other field.
pub fn check_deterministic_pairing_v1(
    local: &ExecutionProfileV1,
    air_gapped: &ExecutionProfileV1,
) -> Result<(), ExecutionProfileRuleErrorV1> {
    let (closures, rest): (Vec<String>, Vec<String>) = air_gapped
        .artifact_rules
        .iter()
        .cloned()
        .partition(|rule| rule.starts_with(AIR_GAPPED_CLOSURE_PREFIX_V1));
    require(
        closures.len() == 1,
        ExecutionProfileRuleErrorV1::PairingClosure,
    )?;
    let mut paired = air_gapped.clone();
    paired.artifact_rules = rest;
    paired.profile_id.clone_from(&local.profile_id);
    paired.profile_digest = local.profile_digest;
    require(
        paired == *local,
        ExecutionProfileRuleErrorV1::PairingDifference,
    )
}

/// The trust anchor a release tuple names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeploymentAnchorV1<'a> {
    /// Trust policy identifier.
    pub policy_id: &'a str,
    /// Operator public key.
    pub operator_key: [u8; 32],
    /// Digest of the genesis TPS1.
    pub genesis_tps1_digest: [u8; 32],
}

/// The parts of one release tuple that the table rules read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeploymentTupleV1<'a> {
    /// Requested profile ID.
    pub profile_id: &'a str,
    /// Deployment scope.
    pub scope: DeploymentScopeV1,
    /// Exact EPF1 bytes.
    pub epf1: &'a [u8],
    /// Reviewed-source Git tree object ID.
    pub source_tree_id: &'a [u8],
    /// Trust anchor of the tuple.
    pub anchor: DeploymentAnchorV1<'a>,
}

impl DeploymentTupleV1<'_> {
    fn row(&self) -> Option<ExecutionProfileRowV1> {
        ExecutionProfileRowV1::from_key(self.profile_id, self.scope)
    }
}

/// The failure-policy document and the two dossier items that name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseFailurePolicyV1<'a> {
    /// Item of the `deterministic-local-v1` dossier.
    pub local_item: FailurePolicyDossierItemV1<'a>,
    /// Item of the `deterministic-air-gapped-v1` dossier.
    pub air_gapped_item: FailurePolicyDossierItemV1<'a>,
    /// The document in the reviewed tree.
    pub file: ReviewedTreeFileV1<'a>,
}

fn check_keys(tuples: &[DeploymentTupleV1<'_>]) -> RuleResult {
    let mut seen = BTreeSet::new();
    tuples.iter().try_for_each(|tuple| {
        let row = tuple.row().ok_or(ExecutionProfileRuleErrorV1::UnknownRow)?;
        require(seen.insert(row), ExecutionProfileRuleErrorV1::DuplicateRow)
    })
}

fn check_shared_values(tuples: &[DeploymentTupleV1<'_>]) -> RuleResult {
    require(
        tuples
            .windows(2)
            .all(|pair| pair[0].source_tree_id == pair[1].source_tree_id),
        ExecutionProfileRuleErrorV1::SourceIdentityMismatch,
    )
    .and_then(|()| check_anchors(tuples))
}

/// One release anchor per scope, and no operator public key in two scopes.
fn check_anchors(tuples: &[DeploymentTupleV1<'_>]) -> RuleResult {
    require(
        tuples.iter().all(|left| {
            tuples
                .iter()
                .all(|right| left.scope != right.scope || left.anchor == right.anchor)
        }),
        ExecutionProfileRuleErrorV1::AnchorMismatch,
    )?;
    require(
        tuples.iter().all(|left| {
            tuples.iter().all(|right| {
                left.scope == right.scope || left.anchor.operator_key != right.anchor.operator_key
            })
        }),
        ExecutionProfileRuleErrorV1::AnchorShared,
    )
}

fn check_replay_bytes(tuples: &[DeploymentTupleV1<'_>]) -> RuleResult {
    let replay: Vec<&[u8]> = tuples
        .iter()
        .filter(|tuple| tuple.profile_id == REPLAY_PROFILE_ID)
        .map(|tuple| tuple.epf1)
        .collect();
    require(
        replay.windows(2).all(|pair| pair[0] == pair[1]),
        ExecutionProfileRuleErrorV1::ReplayBytesDiffer,
    )
}

fn check_table_row(
    tuples: &[DeploymentTupleV1<'_>],
    row: ExecutionProfileRowV1,
) -> RuleResult<CheckedExecutionProfileV1> {
    tuples
        .iter()
        .find(|tuple| tuple.row() == Some(row))
        .ok_or(ExecutionProfileRuleErrorV1::MissingRow)
        .and_then(|tuple| check_execution_profile_v1(row, tuple.epf1, tuple.source_tree_id))
}

fn check_paired_rows(checked: &[CheckedExecutionProfileV1]) -> RuleResult {
    let closures: BTreeSet<[u8; 32]> = checked
        .iter()
        .filter_map(|entry| entry.values.air_gapped_closure)
        .collect();
    require(
        closures.len() == 1,
        ExecutionProfileRuleErrorV1::ClosureMismatch,
    )?;
    let deterministic: Vec<&ExecutionProfileV1> = checked
        .iter()
        .filter(|entry| entry.row.is_deterministic())
        .map(|entry| &entry.profile)
        .collect();
    deterministic
        .windows(2)
        .try_for_each(|pair| check_deterministic_pairing_v1(pair[0], pair[1]))
}

fn check_bound_values(
    checked: &[CheckedExecutionProfileV1],
    failure_policy: [u8; 32],
) -> RuleResult {
    let bundle = *pos_core::factual_classification_bundle_digest().as_bytes();
    checked.iter().try_for_each(|entry| {
        require(
            entry
                .values
                .failure_policy
                .is_none_or(|value| value == failure_policy),
            ExecutionProfileRuleErrorV1::FailurePolicyMismatch,
        )?;
        require(
            entry
                .values
                .classification_bundle
                .is_none_or(|value| value == bundle),
            ExecutionProfileRuleErrorV1::ClassificationBundleMismatch,
        )
    })
}

fn check_release_failure_policy(policy: &ReleaseFailurePolicyV1<'_>) -> RuleResult<[u8; 32]> {
    check_failure_policy_dossier_item_v1(&policy.local_item, &policy.file)
        .and_then(|_| check_failure_policy_dossier_item_v1(&policy.air_gapped_item, &policy.file))
}

fn check_tuple_set(tuples: &[DeploymentTupleV1<'_>]) -> RuleResult {
    check_keys(tuples)
        .and_then(|()| check_shared_values(tuples))
        .and_then(|()| check_replay_bytes(tuples))
}

/// Check that release tuples form exactly the six-row table.
///
/// # Errors
///
/// Returns the first broken key, sharing, row, pairing, or binding rule.
pub fn validate_release_table_v1(
    tuples: &[DeploymentTupleV1<'_>],
    failure_policy: &ReleaseFailurePolicyV1<'_>,
) -> Result<(), ExecutionProfileRuleErrorV1> {
    check_tuple_set(tuples)?;
    let checked = ExecutionProfileRowV1::ALL
        .into_iter()
        .map(|row| check_table_row(tuples, row))
        .collect::<RuleResult<Vec<_>>>()?;
    check_paired_rows(&checked)?;
    check_release_failure_policy(failure_policy)
        .and_then(|digest| check_bound_values(&checked, digest))
}
