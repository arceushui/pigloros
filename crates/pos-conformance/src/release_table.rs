//! The release table of EPF1 tuples that a release build compiles in.
//!
//! A release builder names an input directory. The build script loads it with
//! [`load_release_table_v1`] and embeds exactly the bytes that passed, so the
//! build script compiles this file too.

use crate::{
    decode_hex_digest, validate_release_table_v1, DeploymentAnchorV1, DeploymentScopeV1,
    DeploymentTupleV1, ExecutionProfileRowV1, ExecutionProfileRuleErrorV1, ExecutionProfileV1,
    FailurePolicyDossierItemV1, ReleaseFailurePolicyV1, ReviewedTreeFileV1,
    DETERMINISTIC_BUDGET_HARD_CAPS_V1,
};
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::io::Read as _;
use std::marker::PhantomData;
use std::path::Path;

/// Build environment variable naming the absolute input directory.
pub const RELEASE_TABLE_DIR_ENV_V1: &str = "PIGLOROS_RELEASE_TABLE_DIR";
/// File name of the manifest in the input directory.
pub const RELEASE_TABLE_MANIFEST_V1: &str = "release-table.json";
/// Info string of the one machine-readable block of a dossier.
pub const RELEASE_DOSSIER_BLOCK_V1: &str = "pigloros-release-row";
/// The only signing key ID a row may name.
pub const RELEASE_TABLE_SIGNING_KEY_ID_V1: &str = "deployment-operator";
/// The only signing root version a row may name.
pub const RELEASE_TABLE_SIGNING_ROOT_VERSION_V1: u64 = 1;
/// Largest manifest the loader reads.
pub const MAX_RELEASE_TABLE_MANIFEST_BYTES_V1: usize = 64 * 1024;
/// Largest EPF1, dossier, or failure-policy document the loader reads.
pub const MAX_RELEASE_TABLE_FILE_BYTES_V1: usize = 1024 * 1024;
/// The declaration of the repository's Draft test profiles, which no row may hold.
const DRAFT_AUTHORITY: &str =
    include_str!("../../../fixtures/conformance/support/draft-execution-authority.json");

/// The public keys whose private halves are in this repository: the keys of the
/// seeds in `fixtures/conformance/trust/` and the Draft authority's key. No
/// release table and no release trust credential may name one.
pub const TEST_TRUST_KEYS_V1: [&str; 7] = [
    // report-signing
    "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
    // evaluator-release
    "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
    // history-signing
    "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48",
    // trap-reproduction
    "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
    // ni-evidence
    "34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746",
    // operator
    "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce",
    // the Draft authority
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
];

/// Whether `key` is one of [`TEST_TRUST_KEYS_V1`].
#[must_use]
pub fn is_test_trust_key_v1(key: &[u8; 32]) -> bool {
    TEST_TRUST_KEYS_V1
        .iter()
        .any(|test_key| decode_hex_digest(test_key) == Some(*key))
}

/// Why a release table input is refused. A refused input fails the build.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReleaseTableErrorV1 {
    /// The input directory is not named by an absolute path.
    #[error("the input directory path is not absolute")]
    RelativeDirectory,
    /// A file name is not a plain name inside the input directory.
    #[error("{0:?} is not a plain file name")]
    FileName(String),
    /// A file is absent, unreadable, a symlink, or not a regular file.
    #[error("{0}: cannot read a regular file: {1}")]
    ReadFile(String, String),
    /// A file is larger than its bound.
    #[error("{0} is larger than its size limit")]
    FileTooLarge(String),
    /// The manifest is not the strict JSON record.
    #[error("malformed manifest: {0}")]
    Manifest(String),
    /// A value is not lower-case hexadecimal of its exact length.
    #[error("{0} is not lower-case hexadecimal of its exact length")]
    Hex(&'static str),
    /// A digest the manifest states is not the digest of the file.
    #[error("{0} does not have the digest the manifest states")]
    StatedDigest(String),
    /// A dossier is not UTF-8 with exactly one machine-readable block.
    #[error("{0} is not a UTF-8 dossier with exactly one release row block")]
    DossierBlock(String),
    /// The block of a dossier is not the strict JSON record.
    #[error("{0}: malformed release row block: {1}")]
    DossierFields(String, String),
    /// A dossier names another profile ID or scope than its row.
    #[error("{0} names another row")]
    DossierRow(String),
    /// A dossier names a signing key ID or root version that is not allowed.
    #[error("{0}: the signing key ID or root version is not allowed")]
    SigningRoot(String),
    /// A dossier does not state the operator public key of its scope's anchor.
    #[error("{0}: the operator public key is not the key of the scope's anchor")]
    OperatorKey(String),
    /// A deterministic dossier lacks the failure-policy item, or another has one.
    #[error("{0}: exactly the deterministic dossiers carry a failure-policy item")]
    FailurePolicyItem(String),
    /// The two deterministic dossiers name different Git blobs.
    #[error("the deterministic dossiers name different Git blob IDs")]
    GitBlobId,
    /// An anchor names one of [`TEST_TRUST_KEYS_V1`].
    #[error("an anchor's operator public key is a public test key of this repository")]
    TestKey,
    /// A record is one of the repository's Draft test profiles.
    #[error("{0} is a repository Draft test profile")]
    Draft(String),
    /// A budget ceiling is above its compiled hard cap.
    #[error("{0}: a budget ceiling is above the compiled hard cap")]
    Budget(String),
    /// A rule of the profiles or of the whole table is broken.
    #[error("table rule: {0}")]
    Rule(#[from] ExecutionProfileRuleErrorV1),
}

/// One checked row of the release table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseTupleV1<'a> {
    /// Deployment scope of the row.
    pub scope: DeploymentScopeV1,
    /// Profile ID of the row.
    pub profile_id: Cow<'a, str>,
    /// Exact EPF1 bytes.
    pub epf1: Cow<'a, [u8]>,
    /// BLAKE3 of the EPF1 bytes.
    pub epf1_digest: [u8; 32],
    /// Reviewed-source Git tree object ID.
    pub source_tree_id: [u8; 20],
    /// BLAKE3 of the whole qualification dossier.
    pub dossier_digest: [u8; 32],
    /// Trust policy ID of the scope's anchor.
    pub anchor_policy_id: Cow<'a, str>,
    /// Operator public key of the scope's anchor.
    pub operator_public_key: [u8; 32],
    /// Genesis TPS1 digest of the scope's anchor.
    pub genesis_tps1_digest: [u8; 32],
    /// Signing key ID the dossier names.
    pub signing_key_id: &'a str,
    /// Signing root version the dossier names.
    pub signing_root_version: u64,
}

impl ReleaseTupleV1<'_> {
    /// The parts of this tuple that the table rules and anchor selection read.
    #[must_use]
    pub fn deployment_tuple(&self) -> DeploymentTupleV1<'_> {
        DeploymentTupleV1 {
            profile_id: &self.profile_id,
            scope: self.scope,
            epf1: &self.epf1,
            source_tree_id: &self.source_tree_id,
            anchor: DeploymentAnchorV1 {
                policy_id: &self.anchor_policy_id,
                operator_key: self.operator_public_key,
                genesis_tps1_digest: self.genesis_tps1_digest,
            },
        }
    }
}

/// Return the EPF1 bytes of the row with this profile ID and scope.
#[must_use]
pub fn release_table_epf1_v1<'a>(
    table: &'a [ReleaseTupleV1<'_>],
    profile_id: &str,
    scope: DeploymentScopeV1,
) -> Option<&'a [u8]> {
    table
        .iter()
        .find(|tuple| tuple.profile_id == profile_id && tuple.scope == scope)
        .map(|tuple| tuple.epf1.as_ref())
}

/// A record that must be a JSON object: a derived record alone also accepts
/// its fields as an unnamed list.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(ObjectVisitor(PhantomData))
            .map(Self)
    }
}

struct ObjectVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
    type Value = T;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    source_tree_id: String,
    local_anchor: Object<ManifestAnchor>,
    air_gapped_anchor: Object<ManifestAnchor>,
    failure_policy: Object<ManifestDocument>,
    rows: Vec<Object<ManifestRow>>,
}

impl Manifest {
    const fn anchor(&self, scope: DeploymentScopeV1) -> &ManifestAnchor {
        match scope {
            DeploymentScopeV1::Local => &self.local_anchor.0,
            DeploymentScopeV1::AirGapped => &self.air_gapped_anchor.0,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestAnchor {
    policy_id: String,
    operator_public_key: String,
    genesis_tps1_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestDocument {
    file: String,
    path: String,
    git_mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestRow {
    profile_id: String,
    scope: DeploymentScopeV1,
    epf1: String,
    dossier: String,
    epf1_blake3: Option<String>,
    dossier_blake3: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DossierBlock {
    profile_id: String,
    scope: DeploymentScopeV1,
    signing_key_id: String,
    signing_root_version: u64,
    operator_public_key: String,
    failure_policy: Option<Object<DossierFailurePolicy>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DossierFailurePolicy {
    path: String,
    git_blob_id: String,
    blake3: String,
}

struct FailureItem {
    path: String,
    git_blob_id: [u8; 20],
    blake3: [u8; 32],
}

struct LoadedRow {
    table_row: ExecutionProfileRowV1,
    tuple: ReleaseTupleV1<'static>,
    failure_policy: Option<FailureItem>,
}

fn ensure(condition: bool, error: ReleaseTableErrorV1) -> Result<(), ReleaseTableErrorV1> {
    condition.then_some(()).ok_or(error)
}

fn digest_field(value: &str, field: &'static str) -> Result<[u8; 32], ReleaseTableErrorV1> {
    decode_hex_digest(value).ok_or(ReleaseTableErrorV1::Hex(field))
}

/// A Git object ID: 40 lower-case hexadecimal characters.
fn object_id(value: &str, field: &'static str) -> Result<[u8; 20], ReleaseTableErrorV1> {
    let mut id = [0; 20];
    decode_hex_digest(&format!("{value:0<64}"))
        .filter(|_| value.len() == 40)
        .map(|padded| {
            id.copy_from_slice(&padded[..20]);
            id
        })
        .ok_or(ReleaseTableErrorV1::Hex(field))
}

fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map(|_| bytes)
}

/// Read a regular file that is not a symlink, at most one byte past `limit`.
fn read_regular_file(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    std::fs::symlink_metadata(path).and_then(|metadata| {
        if metadata.is_file() {
            read_bounded(path, limit)
        } else {
            Err(std::io::Error::other("not a regular file"))
        }
    })
}

fn read_input_file(
    directory: &Path,
    name: &str,
    limit: usize,
) -> Result<Vec<u8>, ReleaseTableErrorV1> {
    ensure(
        !matches!(name, "" | "." | "..") && !name.contains(['/', '\\']),
        ReleaseTableErrorV1::FileName(name.to_owned()),
    )?;
    let bytes = read_regular_file(&directory.join(name), limit)
        .map_err(|error| ReleaseTableErrorV1::ReadFile(name.to_owned(), error.to_string()))?;
    ensure(
        bytes.len() <= limit,
        ReleaseTableErrorV1::FileTooLarge(name.to_owned()),
    )
    .map(|()| bytes)
}

fn read_manifest(directory: &Path) -> Result<Manifest, ReleaseTableErrorV1> {
    ensure(
        directory.is_absolute(),
        ReleaseTableErrorV1::RelativeDirectory,
    )?;
    let bytes = read_input_file(
        directory,
        RELEASE_TABLE_MANIFEST_V1,
        MAX_RELEASE_TABLE_MANIFEST_BYTES_V1,
    )?;
    serde_json::from_slice(&bytes)
        .map(|Object(manifest)| manifest)
        .map_err(|error| ReleaseTableErrorV1::Manifest(error.to_string()))
}

/// Read one row file and compute its digest; a stated digest must equal it.
fn read_hashed(
    directory: &Path,
    name: &str,
    stated: Option<&str>,
) -> Result<(Vec<u8>, [u8; 32]), ReleaseTableErrorV1> {
    let bytes = read_input_file(directory, name, MAX_RELEASE_TABLE_FILE_BYTES_V1)?;
    let digest = *blake3::hash(&bytes).as_bytes();
    ensure(
        stated.is_none_or(|stated| decode_hex_digest(stated) == Some(digest)),
        ReleaseTableErrorV1::StatedDigest(name.to_owned()),
    )
    .map(|()| (bytes, digest))
}

/// A decoded record in the shape of a Draft profile declaration.
fn draft_declaration(profile: &ExecutionProfileV1) -> Value {
    let classes: Vec<String> = profile
        .reproducibility_classes
        .iter()
        .map(|class| format!("{class:?}"))
        .collect();
    json!({
        "profile_id": profile.profile_id,
        "semantic_version": profile.semantic_version,
        "network_allowed": profile.capabilities_and_network.network_allowed,
        "capability_ids": profile.capabilities_and_network.capability_ids,
        "reproducibility_classes": classes,
        "architecture_rules": profile.architecture_rules,
        "numeric_rules": profile.numeric_rules,
        "scheduler_driver_order": profile.scheduler_driver_order,
        "tick_policy": profile.tick_policy,
        "schemas_and_upcasters": profile.schemas_and_upcasters,
        "artifact_rules": profile.artifact_rules,
        "deterministic_budgets": profile.deterministic_budgets,
        "allowed_operational_differences": profile.allowed_operational_differences,
        "minimum_evaluator_version": profile.compatibility.minimum_evaluator_version,
        "maximum_evaluator_version": profile.compatibility.maximum_evaluator_version,
        "previous_profile_digest": profile.previous_profile_digest,
    })
}

#[derive(Deserialize)]
struct DraftAuthority {
    execution_profiles: Vec<Value>,
    replay_execution_profiles: Vec<Value>,
}

/// Whether the record is a Draft profile, or the declaration cannot be read.
fn is_draft(profile: &ExecutionProfileV1) -> bool {
    let declaration = draft_declaration(profile);
    serde_json::from_str::<DraftAuthority>(DRAFT_AUTHORITY)
        .ok()
        .is_none_or(|authority| {
            authority
                .execution_profiles
                .iter()
                .chain(&authority.replay_execution_profiles)
                .any(|declared| *declared == declaration)
        })
}

/// Check one record on its own: not a Draft profile, and no budget above its cap.
fn check_record(name: &str, epf1: &[u8]) -> Result<(), ReleaseTableErrorV1> {
    let profile = ExecutionProfileV1::from_canonical_cbor(epf1)
        .map_err(ExecutionProfileRuleErrorV1::InvalidEpf1)?;
    ensure(
        !is_draft(&profile),
        ReleaseTableErrorV1::Draft(name.to_owned()),
    )?;
    let caps = DETERMINISTIC_BUDGET_HARD_CAPS_V1;
    let limits = [
        caps.memory_bytes,
        caps.cpu_fuel,
        caps.host_calls,
        caps.event_count,
        caps.output_bytes,
        caps.storage_bytes,
        caps.execution_steps,
        caps.simulation_time_ns,
    ];
    ensure(
        profile
            .deterministic_budgets
            .iter()
            .zip(limits)
            .all(|(budget, limit)| *budget <= limit),
        ReleaseTableErrorV1::Budget(name.to_owned()),
    )
}

/// The text inside the one release row block of a dossier.
fn dossier_block(text: &str) -> Option<String> {
    let framed = format!("\n{text}\n");
    if framed.matches(RELEASE_DOSSIER_BLOCK_V1).count() != 1 {
        return None;
    }
    let (_, rest) = framed.split_once(&format!("\n```{RELEASE_DOSSIER_BLOCK_V1}\n"))?;
    rest.split_once("\n```\n")
        .map(|(block, _)| block.to_owned())
}

fn parse_dossier(name: &str, bytes: &[u8]) -> Result<DossierBlock, ReleaseTableErrorV1> {
    let block = std::str::from_utf8(bytes)
        .ok()
        .and_then(dossier_block)
        .ok_or_else(|| ReleaseTableErrorV1::DossierBlock(name.to_owned()))?;
    serde_json::from_str(&block)
        .map(|Object(block)| block)
        .map_err(|error| ReleaseTableErrorV1::DossierFields(name.to_owned(), error.to_string()))
}

/// The operator public key of an anchor, which is no test key.
fn anchor_key(value: &str) -> Result<[u8; 32], ReleaseTableErrorV1> {
    digest_field(value, "operator_public_key").and_then(|key| {
        ensure(!is_test_trust_key_v1(&key), ReleaseTableErrorV1::TestKey).map(|()| key)
    })
}

/// Check what a dossier names against its row and the anchor of its scope.
fn check_dossier(
    table_row: ExecutionProfileRowV1,
    operator_public_key: [u8; 32],
    name: &str,
    block: &DossierBlock,
) -> Result<(), ReleaseTableErrorV1> {
    ensure(
        block.profile_id == table_row.profile_id() && block.scope == table_row.scope(),
        ReleaseTableErrorV1::DossierRow(name.to_owned()),
    )?;
    ensure(
        block.signing_key_id == RELEASE_TABLE_SIGNING_KEY_ID_V1
            && block.signing_root_version == RELEASE_TABLE_SIGNING_ROOT_VERSION_V1,
        ReleaseTableErrorV1::SigningRoot(name.to_owned()),
    )?;
    ensure(
        decode_hex_digest(&block.operator_public_key) == Some(operator_public_key),
        ReleaseTableErrorV1::OperatorKey(name.to_owned()),
    )?;
    ensure(
        block.failure_policy.is_some() == table_row.is_deterministic(),
        ReleaseTableErrorV1::FailurePolicyItem(name.to_owned()),
    )
}

fn parse_failure_item(item: DossierFailurePolicy) -> Result<FailureItem, ReleaseTableErrorV1> {
    let git_blob_id = object_id(&item.git_blob_id, "git_blob_id")?;
    digest_field(&item.blake3, "blake3").map(|blake3| FailureItem {
        path: item.path,
        git_blob_id,
        blake3,
    })
}

fn load_row(
    directory: &Path,
    manifest: &Manifest,
    row: &ManifestRow,
) -> Result<LoadedRow, ReleaseTableErrorV1> {
    let table_row = ExecutionProfileRowV1::from_key(&row.profile_id, row.scope)
        .ok_or(ExecutionProfileRuleErrorV1::UnknownRow)?;
    let anchor = manifest.anchor(row.scope);
    let operator_public_key = anchor_key(&anchor.operator_public_key)?;
    let genesis_tps1_digest = digest_field(&anchor.genesis_tps1_digest, "genesis_tps1_digest")?;
    let source_tree_id = object_id(&manifest.source_tree_id, "source_tree_id")?;
    let (epf1, epf1_digest) = read_hashed(directory, &row.epf1, row.epf1_blake3.as_deref())?;
    check_record(&row.epf1, &epf1)?;
    let (dossier, dossier_digest) =
        read_hashed(directory, &row.dossier, row.dossier_blake3.as_deref())?;
    let block = parse_dossier(&row.dossier, &dossier)?;
    check_dossier(table_row, operator_public_key, &row.dossier, &block)?;
    let failure_policy = block
        .failure_policy
        .map(|Object(item)| parse_failure_item(item))
        .transpose()?;
    Ok(LoadedRow {
        table_row,
        failure_policy,
        tuple: ReleaseTupleV1 {
            scope: row.scope,
            profile_id: Cow::Owned(row.profile_id.clone()),
            epf1: Cow::Owned(epf1),
            epf1_digest,
            source_tree_id,
            dossier_digest,
            anchor_policy_id: Cow::Owned(anchor.policy_id.clone()),
            operator_public_key,
            genesis_tps1_digest,
            signing_key_id: RELEASE_TABLE_SIGNING_KEY_ID_V1,
            signing_root_version: RELEASE_TABLE_SIGNING_ROOT_VERSION_V1,
        },
    })
}

fn failure_item(
    rows: &[LoadedRow],
    table_row: ExecutionProfileRowV1,
) -> Result<&FailureItem, ReleaseTableErrorV1> {
    rows.iter()
        .find(|row| row.table_row == table_row)
        .and_then(|row| row.failure_policy.as_ref())
        .ok_or_else(|| ExecutionProfileRuleErrorV1::MissingRow.into())
}

const fn dossier_item(item: &FailureItem) -> FailurePolicyDossierItemV1<'_> {
    FailurePolicyDossierItemV1 {
        path: item.path.as_str(),
        blake3: item.blake3,
    }
}

/// Apply the rules that need every row.
fn check_table(
    directory: &Path,
    document: &ManifestDocument,
    rows: &[LoadedRow],
) -> Result<(), ReleaseTableErrorV1> {
    let local = failure_item(rows, ExecutionProfileRowV1::DeterministicLocal)?;
    let air_gapped = failure_item(rows, ExecutionProfileRowV1::DeterministicAirGapped)?;
    ensure(
        local.git_blob_id == air_gapped.git_blob_id,
        ReleaseTableErrorV1::GitBlobId,
    )?;
    let bytes = read_input_file(directory, &document.file, MAX_RELEASE_TABLE_FILE_BYTES_V1)?;
    let tuples: Vec<DeploymentTupleV1<'_>> = rows
        .iter()
        .map(|row| row.tuple.deployment_tuple())
        .collect();
    let failure_policy = ReleaseFailurePolicyV1 {
        local_item: dossier_item(local),
        air_gapped_item: dossier_item(air_gapped),
        file: ReviewedTreeFileV1 {
            path: &document.path,
            git_mode: &document.git_mode,
            bytes: &bytes,
        },
    };
    validate_release_table_v1(&tuples, &failure_policy).map_err(Into::into)
}

/// Load the release table from its input directory and check all of it.
///
/// Digests are computed from the bytes read here. The Git blob ID and the
/// source tree ID are checked against the repository by the release tooling.
///
/// # Errors
///
/// Returns the first broken input, record, dossier, or table rule.
pub fn load_release_table_v1(
    directory: &Path,
) -> Result<Vec<ReleaseTupleV1<'static>>, ReleaseTableErrorV1> {
    let manifest = read_manifest(directory)?;
    let rows = manifest
        .rows
        .iter()
        .map(|Object(row)| load_row(directory, &manifest, row))
        .collect::<Result<Vec<_>, _>>()?;
    check_table(directory, &manifest.failure_policy.0, &rows)?;
    Ok(rows.into_iter().map(|row| row.tuple).collect())
}
