//! The records of a Subject Export that can be replayed.
//!
//! - `EXQ3`, the claim of one volume ([`ExportClaimV3`]);
//! - `EXV1`, the export seal ([`ExportSealV1`]): the expected results, a
//!   secret and the pinned inputs. No export member ever holds it;
//! - `EXP1`, the replay-records member ([`ExportReplayRecordsV1`]);
//! - `EXM3`, the manifest of one volume, which lists a record digest on each
//!   part of a Timeline that has a record and the `EXP1` member last
//!   ([`ExportManifestV3`]), with its digest and the payload the export key
//!   signs;
//! - the answers a Replay-input port gives: [`ExportReplayReleaseV1`] and
//!   [`ExportReplayReducersV1`].
//!
//! The codecs follow the rules of the other export records, and the normative
//! byte layouts are frozen by `subject_export/export_v2_vectors.json`. Only
//! Linux can build the `ReproManifestV1` bytes an `EXP1` entry holds.

use std::collections::BTreeMap;
use std::time::Duration;

use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, CanonicalBytes, EntityId, ErasureArtifactClassV1, ErasureReferenceV1,
    ErasureReplayClaimV1, EventId, GatewayModeBindingRecordV1, RegisteredArtifactV1,
    ReplayClaimEvaluatorV1, TimelineId,
};
use pos_state::ProjectionRegistry;
use ulid::Ulid;

use super::{
    cbor, export_accepts, export_claim_code_v1, export_claim_input_v1, export_claim_is_valid,
    export_claim_series_is_valid, export_class_code_v1, export_domain_digest,
    export_include_is_valid, export_member_evaluation, export_owner_ref_v1, export_ref_of,
    export_row_is_valid, export_state_code_v1, export_strictly_ascending, export_table_code,
    read_export_claim_revision, read_export_claim_timeline, read_export_evaluator_row,
    read_export_event_id, read_export_include, read_export_manifest_row_items, read_export_mode,
    read_export_position, read_export_series, write_export_cut, write_export_evaluator_row,
    write_export_event_id, write_export_id, write_export_include, write_export_manifest_row,
    write_export_mode, write_export_optional, write_export_position, write_export_series,
    ExportClaimV3, ExportDataSourceV1, ExportEvaluationV1, ExportEvaluatorRowV1, ExportIncludeV1,
    ExportManifestRowV1, ExportMemberContentV1, ExportMemberEvaluationV1, ExportReaderV1,
    ExportSeriesV1, SubjectExportClassV1, SubjectExportErrorV1, CBOR_NULL, EXPORT_OPTIONALITIES_V1,
    MAX_EXPORT_CLAIM_BYTES_V1, MAX_EXPORT_DATA_MEMBERS_V1, MAX_EXPORT_MANIFEST_BYTES_V1,
    MAX_EXPORT_MODE_PROFILES_V1, RECORD_VERSION,
};

#[cfg(target_os = "linux")]
mod rebuild;
#[cfg(target_os = "linux")]
pub use rebuild::{export_replay_records_v1, ExportReplayMemberV1};

/// The licence a new export seal holds.
pub const EXPORT_REPLAY_LICENCE_V1: &[u8] =
    b"Personal data exported at the request of its subject. No licence to others is granted.";
/// The most bytes of inherited Events one export reads for its results.
pub const MAX_EXPORT_REPLAY_READ_BYTES_V1: u64 = 8 * 1024 * 1024;
/// The time all folds of one export have together.
pub const EXPORT_REPLAY_TIME_LIMIT_V1: Duration = Duration::from_secs(1);
/// The largest `EXV1` seal, in bytes.
pub const MAX_EXPORT_SEAL_BYTES_V1: usize = 4 * 1024 * 1024;
/// The largest `EXP1` member, in bytes; it does not count toward `export_bytes`.
pub const MAX_EXPORT_REPLAY_RECORDS_BYTES_V1: usize = 8 * 1024 * 1024;
/// The largest `ReproManifestV1` of an `EXP1` entry, in bytes.
pub const MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1: usize = 16 * 1024;
/// The most Plugin versions of one seal.
pub const MAX_EXPORT_PLUGIN_VERSIONS_V1: usize = 256;

const MANIFEST_V3_DOMAIN: &[u8] = b"PiglorOS.GatewayExportManifest.v3\0";
const SIGNATURE_DOMAIN: &[u8] = b"PiglorOS.GatewayExportManifestSignature.v1\0";
const REPRO_MANIFEST_DOMAIN: &[u8] = b"PiglorOS.ReproManifest.v1\0";
const CLAIM_MAGIC: &str = "EXQ3";
const SEAL_MAGIC: &str = "EXV1";
const RECORDS_MAGIC: &str = "EXP1";
const MANIFEST_MAGIC: &str = "EXM3";
const CLAIM_FIELDS: usize = 13;
const SEAL_FIELDS: usize = 11;
const SEAL_RESULT_FIELDS: usize = 5;
const RECORDS_FIELDS: usize = 6;
const SHARED_FIELDS: usize = 4;
const ENTRY_FIELDS: usize = 5;
const MANIFEST_FIELDS: usize = 14;
const MANIFEST_ROW_FIELDS: usize = 10;
/// The second item of the `EXP1` source key, after the export ID.
const RECORDS_SOURCE_MARK: u64 = 1;
/// The evaluator row of the `EXP1` member.
const RECORDS_EVALUATOR: ExportEvaluatorRowV1 = ExportEvaluatorRowV1 {
    artifact_class: ErasureArtifactClassV1::Export,
    data_class: ArtifactDataClassV1::StructuralAuditMetadata,
    transition_rule: ArtifactTransitionRuleV1::PreserveExact,
    current_claim: ErasureReplayClaimV1::Exact,
    state: ArtifactStateV1::Retained,
};

/// The policy before the pinned trust policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportTrustContinuityV1 {
    /// The epoch of that policy.
    pub previous_epoch: u64,
    /// Its digest.
    pub previous_digest: [u8; 32],
}

/// What the installed release answers to a Replay-input port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReplayReleaseV1 {
    /// The exact EPF1 bytes of the Replay profile.
    pub epf1: Vec<u8>,
    /// The exact TPS1 bytes of the current trust policy.
    pub tps1: Vec<u8>,
    /// The policy before it, or `None` for the first one.
    pub continuity: Option<ExportTrustContinuityV1>,
    /// The evaluator identity of the release.
    pub evaluator_digest: [u8; 32],
}

/// A fresh set of Reducers that a Replay-input port answers for one fold.
#[derive(Debug)]
pub struct ExportReplayReducersV1 {
    /// The Reducers, with no State yet.
    pub projections: ProjectionRegistry,
    /// The version of each Plugin, by name.
    pub plugin_versions: BTreeMap<String, String>,
}

/// The inputs every record of one export shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReplaySharedV1 {
    /// The exact EPF1 bytes.
    pub epf1: Vec<u8>,
    /// The exact TPS1 bytes.
    pub tps1: Vec<u8>,
    /// The policy before the TPS1, or `None` for the first one.
    pub continuity: Option<ExportTrustContinuityV1>,
    /// The licence of the export, never empty.
    pub licence: Vec<u8>,
}

/// The stored result of one Timeline of a seal.
///
/// Its `Debug` form holds no digest: the history digest never leaves the seal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExportSealResultV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// The Events of its full logical history.
    pub event_count: u64,
    /// Whether that history holds anything the export hides.
    pub hidden: bool,
    /// The authoritative result digest.
    pub result_digest: [u8; 32],
    /// The digest of every field of those Events.
    pub history_digest: [u8; 32],
}

impl std::fmt::Debug for ExportSealResultV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExportSealResultV1")
            .field("timeline_id", &self.timeline_id)
            .field("event_count", &self.event_count)
            .finish_non_exhaustive()
    }
}

/// Why a readable Timeline has no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportSkipReasonV1 {
    /// It was past a read, time or size limit (reason 1).
    PastLimit,
    /// An ancestor of it was not readable (reason 2).
    AncestorUnreadable,
}

/// A Timeline without a record, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSkippedTimelineV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// Why it has no record.
    pub reason: ExportSkipReasonV1,
}

/// The `EXV1` export seal.
///
/// Its `Debug` form is empty: it holds the secret of the commitments.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportSealV1 {
    /// The secret of the export, fresh for each one.
    pub secret: [u8; 32],
    /// The inputs every record shares.
    pub shared: ExportReplaySharedV1,
    /// The evaluator identity of the release that made the export.
    pub evaluator_digest: [u8; 32],
    /// The version of each Plugin whose Reducer was folded, by name.
    pub plugin_versions: BTreeMap<String, String>,
    /// The results, ascending by Timeline.
    pub results: Vec<ExportSealResultV1>,
    /// The Timelines without a result, ascending by Timeline.
    pub skipped: Vec<ExportSkippedTimelineV1>,
}

impl ExportSealV1 {
    /// The seal of a new export under `release`, with the fixed licence.
    #[must_use]
    pub fn new(
        secret: [u8; 32],
        release: ExportReplayReleaseV1,
        plugin_versions: BTreeMap<String, String>,
        results: Vec<ExportSealResultV1>,
        skipped: Vec<ExportSkippedTimelineV1>,
    ) -> Self {
        Self {
            secret,
            shared: ExportReplaySharedV1 {
                epf1: release.epf1,
                tps1: release.tps1,
                continuity: release.continuity,
                licence: EXPORT_REPLAY_LICENCE_V1.to_vec(),
            },
            evaluator_digest: release.evaluator_digest,
            plugin_versions,
            results,
            skipped,
        }
    }
}

impl std::fmt::Debug for ExportSealV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExportSealV1")
            .finish_non_exhaustive()
    }
}

/// How the expected value of one record is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportExpectedFormV1 {
    /// The result digest itself (disclosure 0).
    Plain,
    /// A keyed commitment to it (disclosure 1).
    Commitment,
}

/// The record of one Timeline in an `EXP1` member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReplayEntryV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// The Events of its full logical history.
    pub event_count: u64,
    /// The exact `ReproManifestV1` bytes.
    pub manifest: Vec<u8>,
    /// How `expected` is published.
    pub expected_form: ExportExpectedFormV1,
    /// The expected result, or the commitment to it.
    pub expected: [u8; 32],
}

/// The `EXP1` replay-records member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReplayRecordsV1 {
    /// The export.
    pub export_id: EventId,
    /// The shared inputs, or `None` once the seal is erased.
    pub shared: Option<ExportReplaySharedV1>,
    /// The records, ascending by Timeline.
    pub entries: Vec<ExportReplayEntryV1>,
    /// The Timelines without a record, ascending by Timeline.
    pub skipped: Vec<ExportSkippedTimelineV1>,
}

/// One data-member row of an `EXM3` manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportManifestMemberV3 {
    /// The part or revision the row lists.
    pub row: ExportManifestRowV1,
    /// The digest of the Timeline's `ReproManifestV1`, when it has one.
    pub record_digest: Option<[u8; 32]>,
}

/// The `EXM3` export manifest, member 0 of a volume.
///
/// It does not say whether it is signed: the signature is outside its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportManifestV3 {
    /// The volume, which is the ID of its claim Event.
    pub export_id: EventId,
    /// The 16 ID bytes of the Principal.
    pub principal_id: [u8; 16],
    /// The acting subject.
    pub actor_entity_id: EntityId,
    /// The requested classes.
    pub include: ExportIncludeV1,
    /// The bindings of the exported commits, ascending by epoch.
    pub produced_under: Vec<GatewayModeBindingRecordV1>,
    /// The place of the volume in its series; `series_id` is always set, and
    /// the first volume's is its own `export_id`.
    pub series: ExportSeriesV1,
    /// The data members, in member order.
    pub members: Vec<ExportManifestMemberV3>,
    /// The bytes of the `EXP1` member, the last one, in a volume with a seal.
    pub replay_records: Option<ExportMemberContentV1>,
}

/// The `EXQ3` bytes of the claim of one volume.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when the claim includes no class, pins
/// more than 64 epochs or 1,022 data members, is unordered, pins a Timeline or
/// revision of a class it does not include or more than one results root, has
/// a seal without `events`, has parts or a series field that do not fit its
/// volume, or would pass 32 KiB.
pub fn encode_export_claim_v3(
    claim: &ExportClaimV3,
    is_results_root: &dyn Fn(EntityId, TimelineId) -> bool,
) -> Result<Vec<u8>, SubjectExportErrorV1> {
    let mut out = Vec::new();
    cbor::array(&mut out, CLAIM_FIELDS);
    cbor::text(&mut out, CLAIM_MAGIC);
    cbor::unsigned(&mut out, RECORD_VERSION);
    cbor::bytes(&mut out, &claim.principal_id);
    write_export_id(&mut out, claim.actor_entity_id.inner());
    write_export_include(&mut out, claim.include);
    write_export_event_id(&mut out, claim.consent_ref);
    cbor::bytes(&mut out, &claim.consent_digest);
    cbor::bytes(&mut out, &claim.mode_profile_digest);
    cbor::array(&mut out, claim.produced_under_epochs.len());
    for epoch in &claim.produced_under_epochs {
        cbor::unsigned(&mut out, epoch.get());
    }
    write_export_cut(&mut out, claim);
    write_export_optional(&mut out, claim.seal_id, |out, seal| cbor::bytes(out, &seal));
    write_export_series(&mut out, &claim.series);
    let valid = [
        export_claim_is_valid(claim, is_results_root),
        out.len() <= MAX_EXPORT_CLAIM_BYTES_V1,
    ];
    export_when(&valid, out)
}

/// Read a stored `EXQ3` payload back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for a payload over 32 KiB, or one that
/// does not decode to a valid claim with exactly these bytes.
pub fn decode_export_claim_v3(
    payload: &[u8],
    is_results_root: &dyn Fn(EntityId, TimelineId) -> bool,
) -> Result<ExportClaimV3, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(payload, MAX_EXPORT_CLAIM_BYTES_V1);
    let claim = read_export_claim(&mut reader);
    let encoded = encode_export_claim_v3(&claim, is_results_root);
    export_accepts(claim, payload, encoded)
}

fn read_export_claim(reader: &mut ExportReaderV1<'_>) -> ExportClaimV3 {
    reader.export_count(CLAIM_FIELDS);
    reader.export_text();
    reader.export_uint();
    ExportClaimV3 {
        principal_id: reader.export_fixed(),
        actor_entity_id: EntityId::from_ulid(Ulid::from_bytes(reader.export_fixed())),
        include: read_export_include(reader),
        consent_ref: read_export_event_id(reader),
        consent_digest: reader.export_fixed(),
        mode_profile_digest: reader.export_fixed(),
        produced_under_epochs: reader
            .export_list(MAX_EXPORT_MODE_PROFILES_V1, ExportReaderV1::export_nonzero),
        timelines: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, read_export_claim_timeline),
        revisions: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, read_export_claim_revision),
        seal_id: reader.export_optional(ExportReaderV1::export_fixed::<16>),
        series: read_export_series(reader),
    }
}

/// The `EXV1` bytes of a seal.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] for an empty licence, more than 256
/// Plugin versions, unordered or repeated Timelines, a Timeline both with a
/// result and skipped, more than 1,022 Timelines, or bytes over 4 MiB.
pub fn encode_export_seal_v1(seal: &ExportSealV1) -> Result<Vec<u8>, SubjectExportErrorV1> {
    let mut out = Vec::new();
    cbor::array(&mut out, SEAL_FIELDS);
    cbor::text(&mut out, SEAL_MAGIC);
    cbor::unsigned(&mut out, RECORD_VERSION);
    cbor::bytes(&mut out, &seal.secret);
    write_export_shared_items(&mut out, &seal.shared);
    cbor::bytes(&mut out, &seal.evaluator_digest);
    cbor::array(&mut out, seal.plugin_versions.len());
    for (name, version) in &seal.plugin_versions {
        cbor::array(&mut out, 2);
        cbor::text(&mut out, name);
        cbor::text(&mut out, version);
    }
    cbor::array(&mut out, seal.results.len());
    for result in &seal.results {
        write_export_seal_result(&mut out, result);
    }
    write_export_skipped(&mut out, &seal.skipped);
    let timelines: Vec<TimelineId> = seal.results.iter().map(|r| r.timeline_id).collect();
    let valid = [
        !seal.shared.licence.is_empty(),
        seal.plugin_versions.len() <= MAX_EXPORT_PLUGIN_VERSIONS_V1,
        export_record_timelines_are_valid(&timelines, &seal.skipped),
        out.len() <= MAX_EXPORT_SEAL_BYTES_V1,
    ];
    export_when(&valid, out)
}

/// Read an `EXV1` seal back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for bytes over 4 MiB, or bytes that do
/// not decode to a valid seal with exactly these bytes.
pub fn decode_export_seal_v1(bytes: &[u8]) -> Result<ExportSealV1, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(bytes, MAX_EXPORT_SEAL_BYTES_V1);
    let seal = read_export_seal(&mut reader);
    let encoded = encode_export_seal_v1(&seal);
    export_accepts(seal, bytes, encoded)
}

/// The `EXP1` bytes of a replay-records member.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] for entries or skipped Timelines without
/// shared inputs, an empty licence, unordered or repeated Timelines, a
/// Timeline both with a record and skipped, more than 1,022 Timelines, a
/// manifest over 16 KiB, or bytes over 8 MiB.
pub fn encode_export_replay_records_v1(
    records: &ExportReplayRecordsV1,
) -> Result<Vec<u8>, SubjectExportErrorV1> {
    let mut out = Vec::new();
    cbor::array(&mut out, RECORDS_FIELDS);
    cbor::text(&mut out, RECORDS_MAGIC);
    cbor::unsigned(&mut out, RECORD_VERSION);
    write_export_id(&mut out, records.export_id.inner());
    write_export_optional(&mut out, records.shared.as_ref(), |out, shared| {
        cbor::array(out, SHARED_FIELDS);
        write_export_shared_items(out, shared);
    });
    cbor::array(&mut out, records.entries.len());
    for entry in &records.entries {
        write_export_replay_entry(&mut out, entry);
    }
    write_export_skipped(&mut out, &records.skipped);
    let timelines: Vec<TimelineId> = records.entries.iter().map(|e| e.timeline_id).collect();
    let empty = records.entries.is_empty() && records.skipped.is_empty();
    let shared_is_valid = records
        .shared
        .as_ref()
        .map_or(empty, |shared| !shared.licence.is_empty());
    let valid = [
        shared_is_valid,
        export_record_timelines_are_valid(&timelines, &records.skipped),
        records
            .entries
            .iter()
            .all(|entry| entry.manifest.len() <= MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1),
        out.len() <= MAX_EXPORT_REPLAY_RECORDS_BYTES_V1,
    ];
    export_when(&valid, out)
}

/// Read an `EXP1` member back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for bytes over 8 MiB, or bytes that do
/// not decode to a valid member with exactly these bytes.
pub fn decode_export_replay_records_v1(
    member_bytes: &[u8],
) -> Result<ExportReplayRecordsV1, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(member_bytes, MAX_EXPORT_REPLAY_RECORDS_BYTES_V1);
    let records = read_export_replay_records(&mut reader);
    let encoded = encode_export_replay_records_v1(&records);
    export_accepts(records, member_bytes, encoded)
}

/// The `record_digest` of one `ReproManifestV1`.
#[must_use]
pub fn export_record_digest_v1(manifest_bytes: &[u8]) -> [u8; 32] {
    export_domain_digest(REPRO_MANIFEST_DOMAIN, manifest_bytes)
}

/// The stable `ref` of the `EXP1` member of export `export_id`.
#[must_use]
pub fn export_replay_records_ref_v1(export_id: EventId) -> [u8; 32] {
    let mut source_key = Vec::new();
    write_export_records_key(&mut source_key, export_id);
    export_ref_of(
        export_class_code_v1(SubjectExportClassV1::ReproManifest),
        &source_key,
    )
}

/// The evaluator input the `EXM3` row of the `EXP1` member publishes.
///
/// It is `Required` and `Retained` under `PreserveExact`, owned as the
/// `repro-manifest` class: a member that lost entries is itself intact.
#[must_use]
pub fn export_replay_records_claim_input_v1(export_id: EventId) -> ArtifactClaimInputV1 {
    let owner = export_owner_ref_v1(SubjectExportClassV1::ReproManifest);
    ArtifactClaimInputV1 {
        registration: RegisteredArtifactV1::new(
            RECORDS_EVALUATOR.artifact_class,
            ErasureReferenceV1::from_digest(export_replay_records_ref_v1(export_id)),
            RECORDS_EVALUATOR.data_class,
            None,
            ErasureReferenceV1::from_digest(owner),
            ArtifactOptionalityV1::Required,
            RECORDS_EVALUATOR.transition_rule,
        ),
        current_claim: RECORDS_EVALUATOR.current_claim,
        state: RECORDS_EVALUATOR.state,
    }
}

/// Evaluate a manifest's members with [`ReplayClaimEvaluatorV1`], the `EXP1`
/// member last.
///
/// Each member's state and claim are its own evaluated `redaction_state` and
/// `to`; the volume's claim is the weakest required claim of its data members,
/// and `Exact` for a volume without any. The `EXP1` member is always exact.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when the manifest includes no class,
/// lists more than 64 or unordered bindings, more than 1,022 or unordered
/// data members, parts of more than one results root, a member of a class it
/// does not include, a fact of the other class, content on a frozen Timeline
/// or no content on any other member, a byte size over 8 MiB, a series field
/// that does not fit its volume number, a record digest on a member that is
/// not a Timeline with bytes or in a manifest without `EXP1`, or an `EXP1`
/// member over 8 MiB or without `events`.
pub fn evaluate_export_manifest_v3(
    manifest: &ExportManifestV3,
) -> Result<ExportEvaluationV1, SubjectExportErrorV1> {
    let inputs: Vec<ArtifactClaimInputV1> = manifest
        .members
        .iter()
        .map(|member| export_claim_input_v1(&member.row))
        .collect();
    let records = manifest.replay_records.map(|_| {
        export_member_evaluation(export_replay_records_claim_input_v1(manifest.export_id))
    });
    let members = inputs
        .iter()
        .copied()
        .map(export_member_evaluation)
        .chain(records)
        .collect();
    let replay_claim = ReplayClaimEvaluatorV1::evaluate(ErasureReplayClaimV1::Exact, &inputs)
        .map_or(ErasureReplayClaimV1::Exact, |evaluation| {
            evaluation.replay_claim()
        });
    export_manifest_is_valid(manifest)
        .then_some(ExportEvaluationV1 {
            replay_claim,
            members,
        })
        .ok_or(SubjectExportErrorV1::Invalid)
}

/// The `EXM3` bytes of a manifest.
///
/// # Errors
/// The [`SubjectExportErrorV1::Invalid`] refusals of
/// [`evaluate_export_manifest_v3`].
pub fn encode_export_manifest_v3(
    manifest: &ExportManifestV3,
) -> Result<Vec<u8>, SubjectExportErrorV1> {
    let evaluation = evaluate_export_manifest_v3(manifest)?;
    let mut out = Vec::new();
    write_export_manifest_head(&mut out, manifest);
    cbor::unsigned(&mut out, export_claim_code_v1(evaluation.replay_claim));
    cbor::array(&mut out, evaluation.members.len());
    for (member, evaluated) in manifest.members.iter().zip(&evaluation.members) {
        cbor::array(&mut out, MANIFEST_ROW_FIELDS);
        write_export_manifest_row(&mut out, &member.row, *evaluated);
        write_export_optional(&mut out, member.record_digest, |out, digest| {
            cbor::bytes(out, &digest);
        });
    }
    let records = evaluation.members.iter().skip(manifest.members.len());
    for (content, evaluated) in manifest.replay_records.iter().zip(records) {
        write_export_records_row(&mut out, manifest.export_id, content, *evaluated);
    }
    Ok(out)
}

/// The array head and fields 0 to 11 of a manifest.
fn write_export_manifest_head(out: &mut Vec<u8>, manifest: &ExportManifestV3) {
    cbor::array(out, MANIFEST_FIELDS);
    cbor::text(out, MANIFEST_MAGIC);
    cbor::unsigned(out, RECORD_VERSION);
    write_export_event_id(out, manifest.export_id);
    cbor::bytes(out, &manifest.principal_id);
    write_export_id(out, manifest.actor_entity_id.inner());
    write_export_include(out, manifest.include);
    cbor::array(out, manifest.produced_under.len());
    for mode in &manifest.produced_under {
        write_export_mode(out, mode);
    }
    let series = manifest.series;
    write_export_optional(out, series.series_id, write_export_event_id);
    cbor::unsigned(out, series.volume);
    write_export_optional(out, series.previous_export_id, write_export_event_id);
    write_export_optional(out, series.start, write_export_position);
    write_export_optional(out, series.next, write_export_position);
}

/// Read an `EXM3` manifest back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for bytes over 256 KiB, or bytes that
/// do not decode to a valid manifest with exactly these bytes, including its
/// stated claims, states and evaluator rows.
pub fn decode_export_manifest_v3(
    manifest_bytes: &[u8],
) -> Result<ExportManifestV3, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(manifest_bytes, MAX_EXPORT_MANIFEST_BYTES_V1);
    let manifest = read_export_manifest(&mut reader);
    let encoded = encode_export_manifest_v3(&manifest);
    export_accepts(manifest, manifest_bytes, encoded)
}

/// The manifest digest of one `EXM3`.
#[must_use]
pub fn export_manifest_digest_v3(manifest_bytes: &[u8]) -> [u8; 32] {
    export_domain_digest(MANIFEST_V3_DOMAIN, manifest_bytes)
}

/// The payload the export key signs for the manifest with `manifest_digest`.
///
/// It is signed as a role-bound signature, which binds the key's identity.
#[must_use]
pub fn export_manifest_signature_payload_v1(manifest_digest: [u8; 32]) -> CanonicalBytes {
    CanonicalBytes::from_vec([SIGNATURE_DOMAIN, &manifest_digest].concat())
}

/// `out` when every rule holds.
fn export_when(rules: &[bool], out: Vec<u8>) -> Result<Vec<u8>, SubjectExportErrorV1> {
    rules
        .iter()
        .all(|rule| *rule)
        .then_some(out)
        .ok_or(SubjectExportErrorV1::Invalid)
}

/// Whether the Timelines with a result or record and the skipped ones are each
/// ascending, share none and fit an export that has a seal.
fn export_record_timelines_are_valid(
    recorded: &[TimelineId],
    skipped: &[ExportSkippedTimelineV1],
) -> bool {
    let skipped: Vec<TimelineId> = skipped.iter().map(|s| s.timeline_id).collect();
    export_strictly_ascending(recorded)
        && export_strictly_ascending(&skipped)
        && !skipped.iter().any(|timeline| recorded.contains(timeline))
        && recorded.len() + skipped.len() <= MAX_EXPORT_DATA_MEMBERS_V1
}

fn export_manifest_is_valid(manifest: &ExportManifestV3) -> bool {
    let epochs: Vec<_> = manifest
        .produced_under
        .iter()
        .map(GatewayModeBindingRecordV1::binding_epoch)
        .collect();
    let sources: Vec<ExportDataSourceV1> = manifest
        .members
        .iter()
        .map(|member| member.row.source)
        .collect();
    let sealed = manifest.replay_records.is_some();
    [
        export_include_is_valid(manifest.include),
        epochs.len() <= MAX_EXPORT_MODE_PROFILES_V1,
        export_strictly_ascending(&epochs),
        sources.len() <= MAX_EXPORT_DATA_MEMBERS_V1,
        export_strictly_ascending(&sources),
        export_has_one_root(&sources),
        export_manifest_series_is_valid(manifest.export_id, manifest.series),
        manifest.members.iter().all(|member| {
            export_row_is_valid(&member.row, manifest.include)
                && export_record_digest_is_allowed(member, sealed)
        }),
        export_records_are_allowed(manifest),
    ]
    .into_iter()
    .all(std::convert::identity)
}

/// Whether every `ensemble` row among `sources` is a part of one root.
fn export_has_one_root(sources: &[ExportDataSourceV1]) -> bool {
    let mut roots: Vec<TimelineId> = sources
        .iter()
        .filter_map(|source| match source {
            ExportDataSourceV1::Ensemble(root, _) => Some(*root),
            _ => None,
        })
        .collect();
    roots.dedup();
    roots.len() <= 1
}

/// A manifest always names its series; otherwise its series field follows the
/// rules of a claim's.
fn export_manifest_series_is_valid(export_id: EventId, series: ExportSeriesV1) -> bool {
    let first = series.volume == 1;
    let claimed = ExportSeriesV1 {
        series_id: series.series_id.filter(|_| !first),
        ..series
    };
    series.series_id.is_some()
        && (!first || series.series_id == Some(export_id))
        && export_claim_series_is_valid(&claimed)
}

/// Only a volume with `events` can end with an `EXP1` member.
fn export_records_are_allowed(manifest: &ExportManifestV3) -> bool {
    manifest.replay_records.is_none_or(|content| {
        manifest.include.events
            && usize::try_from(content.byte_size)
                .is_ok_and(|size| size <= MAX_EXPORT_REPLAY_RECORDS_BYTES_V1)
    })
}

/// Only a Timeline with bytes in a volume with a seal can have a record.
const fn export_record_digest_is_allowed(member: &ExportManifestMemberV3, sealed: bool) -> bool {
    member.record_digest.is_none()
        || sealed
            && member.row.content.is_some()
            && matches!(member.row.source, ExportDataSourceV1::Timeline(..))
}

fn write_export_records_key(out: &mut Vec<u8>, export_id: EventId) {
    cbor::array(out, 2);
    write_export_id(out, export_id.inner());
    cbor::unsigned(out, RECORDS_SOURCE_MARK);
}

fn write_export_records_row(
    out: &mut Vec<u8>,
    export_id: EventId,
    content: &ExportMemberContentV1,
    evaluated: ExportMemberEvaluationV1,
) {
    cbor::array(out, MANIFEST_ROW_FIELDS);
    cbor::unsigned(
        out,
        export_class_code_v1(SubjectExportClassV1::ReproManifest),
    );
    write_export_records_key(out, export_id);
    cbor::bytes(out, &export_replay_records_ref_v1(export_id));
    cbor::unsigned(out, export_state_code_v1(evaluated.state));
    cbor::unsigned(out, export_claim_code_v1(evaluated.replay_claim));
    cbor::unsigned(
        out,
        export_table_code(&EXPORT_OPTIONALITIES_V1, ArtifactOptionalityV1::Required),
    );
    cbor::bytes(out, &content.digest);
    cbor::unsigned(out, content.byte_size);
    write_export_evaluator_row(out, RECORDS_EVALUATOR);
    out.push(CBOR_NULL);
}

/// The four shared inputs: fields 3 to 6 of a seal.
fn write_export_shared_items(out: &mut Vec<u8>, shared: &ExportReplaySharedV1) {
    cbor::bytes(out, &shared.epf1);
    cbor::bytes(out, &shared.tps1);
    write_export_optional(out, shared.continuity, |out, continuity| {
        cbor::array(out, 2);
        cbor::unsigned(out, continuity.previous_epoch);
        cbor::bytes(out, &continuity.previous_digest);
    });
    cbor::bytes(out, &shared.licence);
}

fn write_export_seal_result(out: &mut Vec<u8>, result: &ExportSealResultV1) {
    cbor::array(out, SEAL_RESULT_FIELDS);
    write_export_id(out, result.timeline_id.inner());
    cbor::unsigned(out, result.event_count);
    cbor::boolean(out, result.hidden);
    cbor::bytes(out, &result.result_digest);
    cbor::bytes(out, &result.history_digest);
}

fn write_export_skipped(out: &mut Vec<u8>, skipped: &[ExportSkippedTimelineV1]) {
    cbor::array(out, skipped.len());
    for timeline in skipped {
        cbor::array(out, 2);
        write_export_id(out, timeline.timeline_id.inner());
        cbor::unsigned(out, export_skip_code(timeline.reason));
    }
}

fn write_export_replay_entry(out: &mut Vec<u8>, entry: &ExportReplayEntryV1) {
    cbor::array(out, ENTRY_FIELDS);
    write_export_id(out, entry.timeline_id.inner());
    cbor::unsigned(out, entry.event_count);
    cbor::bytes(out, &entry.manifest);
    cbor::unsigned(out, export_form_code(entry.expected_form));
    cbor::bytes(out, &entry.expected);
}

const fn export_skip_code(reason: ExportSkipReasonV1) -> u64 {
    match reason {
        ExportSkipReasonV1::PastLimit => 1,
        ExportSkipReasonV1::AncestorUnreadable => 2,
    }
}

const fn export_skip_of(code: u64) -> ExportSkipReasonV1 {
    if code == 2 {
        ExportSkipReasonV1::AncestorUnreadable
    } else {
        ExportSkipReasonV1::PastLimit
    }
}

const fn export_form_code(form: ExportExpectedFormV1) -> u64 {
    match form {
        ExportExpectedFormV1::Plain => 0,
        ExportExpectedFormV1::Commitment => 1,
    }
}

const fn export_form_of(code: u64) -> ExportExpectedFormV1 {
    if code == 1 {
        ExportExpectedFormV1::Commitment
    } else {
        ExportExpectedFormV1::Plain
    }
}

fn read_export_timeline_id(reader: &mut ExportReaderV1<'_>) -> TimelineId {
    TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed()))
}

fn read_export_shared_items(reader: &mut ExportReaderV1<'_>) -> ExportReplaySharedV1 {
    ExportReplaySharedV1 {
        epf1: reader.export_bytes().to_vec(),
        tps1: reader.export_bytes().to_vec(),
        continuity: reader.export_optional(|reader| {
            reader.export_count(2);
            ExportTrustContinuityV1 {
                previous_epoch: reader.export_uint(),
                previous_digest: reader.export_fixed(),
            }
        }),
        licence: reader.export_bytes().to_vec(),
    }
}

fn read_export_seal(reader: &mut ExportReaderV1<'_>) -> ExportSealV1 {
    reader.export_count(SEAL_FIELDS);
    reader.export_text();
    reader.export_uint();
    ExportSealV1 {
        secret: reader.export_fixed(),
        shared: read_export_shared_items(reader),
        evaluator_digest: reader.export_fixed(),
        plugin_versions: reader
            .export_list(MAX_EXPORT_PLUGIN_VERSIONS_V1, |reader| {
                reader.export_count(2);
                (
                    reader.export_text().to_owned(),
                    reader.export_text().to_owned(),
                )
            })
            .into_iter()
            .collect(),
        results: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, read_export_seal_result),
        skipped: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, read_export_skipped),
    }
}

fn read_export_seal_result(reader: &mut ExportReaderV1<'_>) -> ExportSealResultV1 {
    reader.export_count(SEAL_RESULT_FIELDS);
    ExportSealResultV1 {
        timeline_id: read_export_timeline_id(reader),
        event_count: reader.export_uint(),
        hidden: reader.export_bool(),
        result_digest: reader.export_fixed(),
        history_digest: reader.export_fixed(),
    }
}

fn read_export_skipped(reader: &mut ExportReaderV1<'_>) -> ExportSkippedTimelineV1 {
    reader.export_count(2);
    ExportSkippedTimelineV1 {
        timeline_id: read_export_timeline_id(reader),
        reason: export_skip_of(reader.export_uint()),
    }
}

fn read_export_replay_records(reader: &mut ExportReaderV1<'_>) -> ExportReplayRecordsV1 {
    reader.export_count(RECORDS_FIELDS);
    reader.export_text();
    reader.export_uint();
    ExportReplayRecordsV1 {
        export_id: EventId::from_ulid(Ulid::from_bytes(reader.export_fixed())),
        shared: reader.export_optional(|reader| {
            reader.export_count(SHARED_FIELDS);
            read_export_shared_items(reader)
        }),
        entries: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, read_export_replay_entry),
        skipped: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, read_export_skipped),
    }
}

fn read_export_replay_entry(reader: &mut ExportReaderV1<'_>) -> ExportReplayEntryV1 {
    reader.export_count(ENTRY_FIELDS);
    ExportReplayEntryV1 {
        timeline_id: read_export_timeline_id(reader),
        event_count: reader.export_uint(),
        manifest: reader.export_bytes().to_vec(),
        expected_form: export_form_of(reader.export_uint()),
        expected: reader.export_fixed(),
    }
}

/// One `EXM3` row: a data member, or the `EXP1` member.
type ExportRowReadV3 = (
    Option<ExportManifestMemberV3>,
    Option<ExportMemberContentV1>,
);

fn read_export_manifest(reader: &mut ExportReaderV1<'_>) -> ExportManifestV3 {
    reader.export_count(MANIFEST_FIELDS);
    reader.export_text();
    reader.export_uint();
    let export_id = read_export_event_id(reader);
    let principal_id = reader.export_fixed();
    let actor_entity_id = EntityId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let include = read_export_include(reader);
    let produced_under = reader
        .export_list(MAX_EXPORT_MODE_PROFILES_V1, read_export_mode)
        .into_iter()
        .flatten()
        .collect();
    let series = ExportSeriesV1 {
        series_id: reader.export_optional(read_export_event_id),
        volume: reader.export_uint(),
        previous_export_id: reader.export_optional(read_export_event_id),
        start: reader.export_optional(read_export_position),
        next: reader.export_optional(read_export_position),
    };
    reader.export_uint();
    let (members, records): (Vec<_>, Vec<_>) = reader
        .export_list(MAX_EXPORT_DATA_MEMBERS_V1 + 1, read_export_manifest_row)
        .into_iter()
        .unzip();
    ExportManifestV3 {
        export_id,
        principal_id,
        actor_entity_id,
        include,
        produced_under,
        series,
        members: members.into_iter().flatten().collect(),
        replay_records: records.into_iter().flatten().next(),
    }
}

fn read_export_manifest_row(reader: &mut ExportReaderV1<'_>) -> ExportRowReadV3 {
    reader.export_count(MANIFEST_ROW_FIELDS);
    let class_code = reader.export_uint();
    read_export_row_of_class(reader, class_code)
}

/// The rest of a manifest row of `class_code`.
fn read_export_row_of_class(reader: &mut ExportReaderV1<'_>, class_code: u64) -> ExportRowReadV3 {
    if class_code == export_class_code_v1(SubjectExportClassV1::ReproManifest) {
        (None, read_export_records_row(reader))
    } else {
        let row = read_export_manifest_row_items(reader, class_code);
        let record_digest = reader.export_optional(ExportReaderV1::export_fixed::<32>);
        let member = row.map(|row| ExportManifestMemberV3 { row, record_digest });
        (member, None)
    }
}

/// The items of the `EXP1` row after its class code.
fn read_export_records_row(reader: &mut ExportReaderV1<'_>) -> Option<ExportMemberContentV1> {
    reader.export_count(2);
    reader.export_fixed::<16>();
    reader.export_uint();
    reader.export_fixed::<32>();
    reader.export_uint();
    reader.export_uint();
    reader.export_uint();
    let digest = reader.export_optional(ExportReaderV1::export_fixed::<32>);
    let byte_size = reader.export_optional(ExportReaderV1::export_uint);
    read_export_evaluator_row(reader);
    reader.export_null();
    digest
        .zip(byte_size)
        .map(|(digest, byte_size)| ExportMemberContentV1 { digest, byte_size })
}
