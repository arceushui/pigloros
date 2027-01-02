//! The ADR-142 Subject Export records (Redmine #1402, slice S1).
//!
//! This module holds the parts of a Subject Export that need no store and no
//! Gateway:
//!
//! - the member records: `EXE3`, one part of the `events` member of a
//!   Timeline ([`ExportEventsMemberV1`]); `EXR1`, the member of one
//!   Preference or `OptionSpec` revision ([`ExportRevisionMemberV1`]); and
//!   `EXC2`, one part of the `ensemble` member of the actor's counterfactual
//!   results root ([`ExportEnsembleMemberV1`]);
//! - the positions of a series of volumes ([`ExportSeriesV1`]);
//! - the code tables of ADR-142 P13, including the replay-claim codes that
//!   `pos-core` keeps private;
//! - the P17 member-state mapping onto [`ReplayClaimEvaluatorV1`]: one fixed
//!   registration per member class, where only the state input follows the
//!   store facts;
//! - every digest domain: member `ref`, member `digest`, Timeline digest,
//!   manifest digest, owner references, claim key, request digest, successor
//!   correlation, receipt `cut`, `idempotency_key_digest` and
//!   `provenance.digest`.
//!
//! Every record is RFC 8949 deterministic CBOR of a definite-length array. A
//! decoder refuses an input over its bound before it reads anything, and it
//! accepts a record only when the record re-encodes to exactly the same
//! bytes, so an unknown, missing, extra or out-of-order field, trailing bytes
//! and any non-canonical encoding are refused (ADR-058, ADR-041 A6). The
//! normative byte layouts are frozen by `subject_export/export_v2_vectors.json`.
//!
//! The claim and the manifest, and the records of an export that can be
//! replayed, are in [`replay_records`].

pub mod replay_records;

use std::num::NonZeroU64;
use std::time::Instant;

use pos_core::{
    is_subject_controlled_event_type, ArtifactClaimInputV1, ArtifactDataClassV1,
    ArtifactOptionalityV1, ArtifactRedactionStateV1, ArtifactStateV1, ArtifactTransitionRuleV1,
    CorrelationId, EntityId, ErasureArtifactClassV1, ErasureHostErrorV1, ErasureReferenceV1,
    ErasureReplayClaimV1, Event, EventId, GatewayModeBindingRecordV1, GatewayModeProfileRefV1,
    GatewayRevisionKeyV1, GatewayRevisionKindV1, GatewayRevisionStateV1, KeyIdentityV1, KeyRoleV1,
    Kind, OwnerIdV1, RegisteredArtifactV1, ReplayClaimEvaluatorV1, TimelineId,
};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::community_plugin_host::cbor;
use crate::scenario_room::hex;

/// The Event type of the claim of a first volume, whose payload is `EXQ3`.
pub const SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1: &str = "export.request.v1";
/// The Event type of the claim of a follow-on volume, whose payload is `EXQ3`.
pub const SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1: &str = "export.volume.v1";
/// The `schema_version` of a `createExport` request.
pub const SUBJECT_EXPORT_REQUEST_SCHEMA_VERSION_V1: u64 = 1;
/// The largest `EXQ3` claim payload, in bytes.
pub const MAX_EXPORT_CLAIM_BYTES_V1: usize = 32 * 1024;
/// The most members of one volume, the manifest included (`export_members`).
pub const MAX_EXPORT_MEMBERS_V1: usize = 1_024;
/// The most data members of one volume: every member but the manifest and the
/// replay records, which therefore always fit.
pub const MAX_EXPORT_DATA_MEMBERS_V1: usize = MAX_EXPORT_MEMBERS_V1 - 2;
/// The largest encoded member, in bytes (`export_member_bytes`).
pub const MAX_EXPORT_MEMBER_BYTES_V1: usize = 8 * 1024 * 1024;
/// The largest encoded total of the data members of one volume (`export_bytes`).
pub const MAX_EXPORT_BYTES_V1: usize = 16 * 1024 * 1024;
/// The most bytes the members of one volume are read from
/// (`export_read_bytes`).
pub const MAX_EXPORT_READ_BYTES_V1: u64 = 16 * 1024 * 1024;
/// The most bytes one part of a Timeline is read from.
pub const MAX_EXPORT_PART_READ_BYTES_V1: u64 = 8 * 1024 * 1024;
/// The bytes a build counts per Event read, on top of its payload and type.
pub const EXPORT_READ_EVENT_OVERHEAD_V1: u64 = 64;
/// The largest `EXM3` manifest, in bytes (`repro_manifest_bytes`).
pub const MAX_EXPORT_MANIFEST_BYTES_V1: usize = 256 * 1024;
/// The most `produced_under` entries of one volume (`export_mode_profiles`).
pub const MAX_EXPORT_MODE_PROFILES_V1: usize = 64;
/// The most Events one export read asks the store for at a time.
pub const EXPORT_READ_CHUNK_EVENTS_V1: usize = 256;
/// One export read stops after the Event that brings it to this many counted
/// bytes.
pub const EXPORT_READ_CALL_BYTES_V1: usize = 2 * 1024 * 1024;

/// The member classes, in ascending class code order.
pub const EXPORT_CLASSES_V1: [SubjectExportClassV1; 4] = [
    SubjectExportClassV1::ReproManifest,
    SubjectExportClassV1::Events,
    SubjectExportClassV1::Revisions,
    SubjectExportClassV1::Ensemble,
];
/// The code of each member class, in its declaration order; 3 to 5 are reserved.
const EXPORT_CLASS_CODES: [u64; 4] = [0, 1, 2, 6];
/// The name of each member class, in its declaration order.
const EXPORT_CLASS_NAMES: [&str; 4] = ["repro-manifest", "events", "revisions", "ensemble"];
/// The member states, indexed by their state code (the redaction rank).
pub const EXPORT_MEMBER_STATES_V1: [ArtifactRedactionStateV1; 4] = [
    ArtifactRedactionStateV1::None,
    ArtifactRedactionStateV1::RedactedViews,
    ArtifactRedactionStateV1::StructuralOnly,
    ArtifactRedactionStateV1::EvidenceMissing,
];
/// The replay claims, indexed by their claim code.
pub const EXPORT_REPLAY_CLAIMS_V1: [ErasureReplayClaimV1; 5] = [
    ErasureReplayClaimV1::Exact,
    ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews,
    ErasureReplayClaimV1::StructuralOnly,
    ErasureReplayClaimV1::UnverifiableArtifactsMissing,
    ErasureReplayClaimV1::IncompatibleProfile,
];
/// The optionalities, indexed by their optionality code.
pub const EXPORT_OPTIONALITIES_V1: [ArtifactOptionalityV1; 2] = [
    ArtifactOptionalityV1::Required,
    ArtifactOptionalityV1::Optional,
];
/// The artifact classes of an evaluator row, in `pos-core` declaration order.
pub const EXPORT_ARTIFACT_CLASSES_V1: [ErasureArtifactClassV1; 7] = [
    ErasureArtifactClassV1::TimelineReplay,
    ErasureArtifactClassV1::ReproManifest,
    ErasureArtifactClassV1::CausalTrace,
    ErasureArtifactClassV1::CalibrationReport,
    ErasureArtifactClassV1::Export,
    ErasureArtifactClassV1::ForkOrSnapshot,
    ErasureArtifactClassV1::ConformanceReport,
];
/// The transition rules of an evaluator row, in `pos-core` declaration order.
pub const EXPORT_TRANSITION_RULES_V1: [ArtifactTransitionRuleV1; 4] = [
    ArtifactTransitionRuleV1::PreserveExact,
    ArtifactTransitionRuleV1::RedactViews,
    ArtifactTransitionRuleV1::RetainStructure,
    ArtifactTransitionRuleV1::Remove,
];
/// The artifact states of an evaluator row, in `pos-core` declaration order.
pub const EXPORT_ARTIFACT_STATES_V1: [ArtifactStateV1; 12] = [
    ArtifactStateV1::Retained,
    ArtifactStateV1::TransitionApplied,
    ArtifactStateV1::MissingParentCut,
    ArtifactStateV1::MissingFrozenInput,
    ArtifactStateV1::MissingKey,
    ArtifactStateV1::MissingSchema,
    ArtifactStateV1::MissingPlugin,
    ArtifactStateV1::MissingModel,
    ArtifactStateV1::MissingRuntime,
    ArtifactStateV1::MissingRequiredOutput,
    ArtifactStateV1::Erased,
    ArtifactStateV1::Invalidated,
];
/// Every store fact a data member can have, in mapping order.
pub const EXPORT_MEMBER_FACTS_V1: [SubjectExportMemberFactV1; 6] = [
    SubjectExportMemberFactV1::TimelineReadable,
    SubjectExportMemberFactV1::TimelineWithheld,
    SubjectExportMemberFactV1::TimelineFrozen,
    SubjectExportMemberFactV1::TimelineHidden,
    SubjectExportMemberFactV1::RevisionPresent,
    SubjectExportMemberFactV1::RevisionErased,
];

const CLAIM_KEY_CONTEXT: &str = "PiglorOS Gateway SubjectExportRequest v1";
const MEMBER_REF_DOMAIN: &[u8] = b"PiglorOS.GatewayExportMemberRef.v1\0";
const MEMBER_DOMAIN: &[u8] = b"PiglorOS.GatewayExportMember.v1\0";
const TIMELINE_DOMAIN: &[u8] = b"PiglorOS.GatewayExportTimeline.v1\0";
const SUCCESSOR_DOMAIN: &[u8] = b"PiglorOS.GatewaySubjectExportSuccessor.v1\0";
const OWNER_DOMAIN: &[u8] = b"PiglorOS.GatewayExportOwner.v1\0";
const REQUEST_DOMAIN: &[u8] = b"PiglorOS.GatewaySubjectExportRequest.v2\0";
const CUT_DOMAIN: &[u8] = b"PiglorOS.GatewaySubjectExportCut.v2\0";
const PROVENANCE_DOMAIN: &[u8] = b"PiglorOS.GatewaySubjectExportProvenance.v1\0";
const PROVENANCE_ORIGIN: &str = "host-derived";
/// The disclosed form of one record Event, `None` for an Event that is not
/// exported.
type ExportDiscloseV1<'record> =
    dyn Fn(&Event) -> Result<Option<Vec<u8>>, SubjectExportErrorV1> + 'record;
const EVENTS_MAGIC: &str = "EXE3";
const REVISION_MAGIC: &str = "EXR1";
const ENSEMBLE_MAGIC: &str = "EXC2";
const RECORD_VERSION: u64 = 1;
const EVENT_SCHEMA_VERSION: u64 = 1;
const EVENTS_FIELDS: usize = 9;
const REVISION_FIELDS: usize = 9;
/// Room for what an `EXR1` record holds besides its content.
const REVISION_FRAME_BYTES: usize = 512;
const CLAIM_TIMELINE_FIELDS: usize = 4;
const SERIES_FIELDS: usize = 5;
const POSITION_FIELDS: usize = 4;
const TIMELINE_SECTION: u64 = 1;
const REVISION_SECTION: u64 = 2;
const ROOT_SECTION: u64 = 3;
const EVALUATOR_ROW_FIELDS: usize = 5;
const KEPT_FIELDS: usize = 13;
const WITHHELD_FIELDS: usize = 3;
const KEPT_TAG: u64 = 0;
const WITHHELD_TAG: u64 = 1;
const DISCLOSED_TAG: u64 = 2;
const DISCLOSED_FIELDS: usize = 9;
const NOT_EXPORTED_CODE: u64 = 2;
const SUBJECT_CONTROLLED_CODE: u64 = 1;
const OTHER_ENTITY_CODE: u64 = 2;
const CBOR_UNSIGNED: u8 = 0;
const CBOR_BYTES: u8 = 2;
const CBOR_TEXT: u8 = 3;
const CBOR_ARRAY: u8 = 4;
const CBOR_FALSE: u8 = 0xf4;
const CBOR_TRUE: u8 = 0xf5;
const CBOR_NULL: u8 = 0xf6;

type Registration = (
    ErasureArtifactClassV1,
    ArtifactDataClassV1,
    ArtifactTransitionRuleV1,
);

/// The fixed registration of every `events` member (ADR-142 P17).
const TIMELINE_REGISTRATION: Registration = (
    ErasureArtifactClassV1::TimelineReplay,
    ArtifactDataClassV1::PrivateSubjectData,
    ArtifactTransitionRuleV1::RedactViews,
);
/// The fixed registration of every `revisions` member (ADR-142 P17).
const REVISION_REGISTRATION: Registration = (
    ErasureArtifactClassV1::Export,
    ArtifactDataClassV1::PrivateSubjectData,
    ArtifactTransitionRuleV1::RetainStructure,
);
/// The registration and state input of each [`SubjectExportMemberFactV1`], in
/// its declaration order.
const MEMBER_EVALUATOR_INPUTS: [(Registration, ArtifactStateV1); 6] = [
    (TIMELINE_REGISTRATION, ArtifactStateV1::Retained),
    (TIMELINE_REGISTRATION, ArtifactStateV1::TransitionApplied),
    (TIMELINE_REGISTRATION, ArtifactStateV1::Invalidated),
    (
        TIMELINE_REGISTRATION,
        ArtifactStateV1::MissingRequiredOutput,
    ),
    (REVISION_REGISTRATION, ArtifactStateV1::Retained),
    (REVISION_REGISTRATION, ArtifactStateV1::TransitionApplied),
];
/// Never answered: a one-row evaluation always succeeds.
const UNEVALUATED: ExportMemberEvaluationV1 = ExportMemberEvaluationV1 {
    state: ArtifactRedactionStateV1::EvidenceMissing,
    replay_claim: ErasureReplayClaimV1::UnverifiableArtifactsMissing,
};

/// Why a Subject Export record is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SubjectExportErrorV1 {
    /// A record to encode, or a build input, breaks a rule of its format.
    #[error("the subject export record is invalid")]
    Invalid,
    /// A stored or received record does not decode to one with its bytes.
    #[error("the subject export record is corrupt")]
    Corrupt,
}

/// The class of one export member (ADR-142 P8 and P13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubjectExportClassV1 {
    /// The `EXM3` manifest, member 0 of every volume.
    ReproManifest,
    /// One part of a Timeline's member.
    Events,
    /// One `EXR1` revision member.
    Revisions,
    /// One part of the member of the actor's counterfactual results root.
    Ensemble,
}

/// The data classes a request includes, at least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExportIncludeV1 {
    /// Whether the export includes the subject's Timelines.
    pub events: bool,
    /// Whether the export includes the subject's revisions.
    pub revisions: bool,
    /// Whether the export includes the subject's counterfactual requests and
    /// results.
    pub ensemble: bool,
}

/// The store fact that decides one data member's state (ADR-142 P17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubjectExportMemberFactV1 {
    /// The Timeline is readable under the `Export` fence and nothing is withheld.
    TimelineReadable,
    /// The Timeline is readable, with at least one withheld row (P9).
    TimelineWithheld,
    /// The Timeline's `Export` fence answers `AccessFrozen`.
    TimelineFrozen,
    /// The store hides the whole Timeline for geographic evidence.
    TimelineHidden,
    /// The revision is stored with its content.
    RevisionPresent,
    /// The revision was erased; only its tombstone remains.
    RevisionErased,
}

/// The five published evaluator values of one data member (ADR-142 P13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportEvaluatorRowV1 {
    /// The ADR-060 artifact class fixed for the member class.
    pub artifact_class: ErasureArtifactClassV1,
    /// The data class fixed for the member class.
    pub data_class: ArtifactDataClassV1,
    /// The transition rule fixed for the member class.
    pub transition_rule: ArtifactTransitionRuleV1,
    /// The claim before the state applies, always `Exact`.
    pub current_claim: ErasureReplayClaimV1,
    /// The state input that follows the store facts.
    pub state: ArtifactStateV1,
}

/// The identity of one data member: a part of a Timeline or a revision key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExportDataSourceV1 {
    /// One part of the `events` member of a Timeline, from the local sequence
    /// of its first row.
    Timeline(TimelineId, u64),
    /// The `revisions` member of one revision.
    Revision(GatewayRevisionKeyV1),
    /// One part of the `ensemble` member of the actor's counterfactual results
    /// root, from the local sequence of its first row.
    Ensemble(TimelineId, u64),
}

/// One pinned Timeline of a volume's cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportClaimTimelineV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// Its segment-local head.
    pub local_head: u64,
    /// Whether it was readable, neither frozen nor hidden, at creation.
    pub available_at_creation: bool,
    /// The first local sequences of its second and later parts in the volume.
    pub later_parts: Vec<u64>,
}

/// One pinned revision of a volume's cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportClaimRevisionV1 {
    /// The revision.
    pub key: GatewayRevisionKeyV1,
    /// Whether it was stored, that is not erased, at creation.
    pub available_at_creation: bool,
}

/// A position inside the parts of one Timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportPartPositionV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// The local sequence of the first row from there on.
    pub first_local_seq: u64,
    /// The head of the Timeline the series reads to, `None` exactly when
    /// `first_local_seq` is 1.
    pub local_head: Option<u64>,
}

/// Where a volume starts, or where the next one does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportPositionV1 {
    /// A part of a Timeline of the `events` members.
    Timeline(ExportPartPositionV1),
    /// A revision.
    Revision(GatewayRevisionKeyV1),
    /// A part of the counterfactual results root.
    Root(ExportPartPositionV1),
}

/// The place of one volume in its series.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSeriesV1 {
    /// The export ID of the first volume; a claim of the first volume, which
    /// cannot hold its own ID, has `None`.
    pub series_id: Option<EventId>,
    /// The number of the volume, from 1.
    pub volume: u64,
    /// The volume before this one.
    pub previous_export_id: Option<EventId>,
    /// The first item of this volume.
    pub start: Option<ExportPositionV1>,
    /// The first item this volume did not take, `None` for the last volume.
    pub next: Option<ExportPositionV1>,
}

impl ExportSeriesV1 {
    /// The series field of the claim of a first volume.
    #[must_use]
    pub const fn first_volume(next: Option<ExportPositionV1>) -> Self {
        Self {
            series_id: None,
            volume: 1,
            previous_export_id: None,
            start: None,
            next,
        }
    }
}

/// The `EXQ3` payload of the claim Event of one volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportClaimV3 {
    /// The 16 ID bytes of the Principal.
    pub principal_id: [u8; 16],
    /// The acting subject.
    pub actor_entity_id: EntityId,
    /// The requested classes.
    pub include: ExportIncludeV1,
    /// The consent the creation was decided under.
    pub consent_ref: EventId,
    /// That consent's ADR-039 consent ID.
    pub consent_digest: [u8; 32],
    /// The digest of the Gateway execution-mode profile of the binding the
    /// claim commits under.
    pub mode_profile_digest: [u8; 32],
    /// The distinct exported binding epochs, ascending, at most 64.
    pub produced_under_epochs: Vec<NonZeroU64>,
    /// The pinned Timelines of this volume, ascending by ID.
    pub timelines: Vec<ExportClaimTimelineV1>,
    /// The pinned revisions of this volume, ascending by key.
    pub revisions: Vec<ExportClaimRevisionV1>,
    /// The export seal, for a volume with replay records.
    pub seal_id: Option<[u8; 16]>,
    /// The place of this volume in its series.
    pub series: ExportSeriesV1,
}

impl ExportClaimV3 {
    /// The first and last local sequence of each part of `timeline` in this
    /// volume, in order. An empty Timeline is one part without rows.
    #[must_use]
    pub fn parts_of(&self, timeline: &ExportClaimTimelineV1) -> Vec<(u64, u64)> {
        let position = |bound: Option<ExportPositionV1>| {
            match bound {
                Some(ExportPositionV1::Timeline(part) | ExportPositionV1::Root(part)) => Some(part),
                _ => None,
            }
            .filter(|part| part.timeline_id == timeline.timeline_id)
        };
        let first = position(self.series.start).map_or(1, |part| part.first_local_seq);
        let end = position(self.series.next).map_or(timeline.local_head, |part| {
            part.first_local_seq.saturating_sub(1)
        });
        let firsts: Vec<u64> = std::iter::once(first)
            .chain(timeline.later_parts.iter().copied())
            .collect();
        let lasts = firsts
            .iter()
            .skip(1)
            .map(|next| next.saturating_sub(1))
            .chain(std::iter::once(end));
        firsts.iter().copied().zip(lasts).collect()
    }

    /// The number of data members of this volume.
    #[must_use]
    pub fn data_member_count(&self) -> usize {
        let parts: usize = self
            .timelines
            .iter()
            .map(|timeline| 1 + timeline.later_parts.len())
            .sum();
        parts + self.revisions.len()
    }
}

/// Why one Event of an `events` member is withheld (ADR-142 P9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportWithheldReasonV1 {
    /// The Event type is subject-controlled (reason 1).
    SubjectControlledType,
    /// The Event is another entity's (reason 2).
    OtherEntity,
}

/// The envelope inputs a kept signed Event's signature covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSignedContextV1 {
    /// The Event signature.
    pub signature: [u8; 64],
    /// The signing role and epoch.
    pub identity: KeyIdentityV1,
    /// The Timeline of the Event's first commit.
    pub origin_timeline_id: TimelineId,
    /// The logical sequence of the Event's first commit.
    pub origin_logical_seq: u64,
    /// The Event's wall time, in microseconds.
    pub wall_time_micros: u64,
}

/// One kept Event of an `events` member; its local sequence is its position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportKeptEventV1 {
    /// The Event ID.
    pub event_id: EventId,
    /// The Event's entity, always the acting subject.
    pub entity: EntityId,
    /// The Event type.
    pub event_type: Kind,
    /// The stored payload.
    pub payload: Vec<u8>,
    /// The stored payload hash.
    pub payload_hash: [u8; 32],
    /// The causing Event, if any.
    pub causation_id: Option<EventId>,
    /// The correlation, if any.
    pub correlation_id: Option<CorrelationId>,
    /// The signature and its signing context, for a signed Event.
    pub signed: Option<ExportSignedContextV1>,
}

/// One row of an `events` member, in local sequence order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportEventRowV1 {
    /// An Event the actor may see.
    Kept(Box<ExportKeptEventV1>),
    /// An Event the export withholds, with only its position and reason.
    Withheld(ExportWithheldReasonV1),
}

/// The Fork coordinates of an `events` member of a Fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportForkPointV1 {
    /// The parent Timeline.
    pub parent: TimelineId,
    /// The parent sequence the Fork was cut at.
    pub fork_seq: u64,
}

/// One `EXE3` part of the `events` member of a Timeline.
///
/// A Fork holds no chain hash of its parent: the hash covers every parent
/// Event without a secret, so it would let a reader test guesses about a
/// withheld one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEventsMemberV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// Whether the actor owns the Timeline, so that field 3 names it.
    pub actor_owned: bool,
    /// The Fork coordinates, or `None` for a root.
    pub fork: Option<ExportForkPointV1>,
    /// The head of the Timeline, the same in every part.
    pub local_head: u64,
    /// The local sequence of the first row of this part.
    pub first_local_seq: u64,
    /// One row per local sequence of the part.
    pub rows: Vec<ExportEventRowV1>,
}

/// Why one Event of an `ensemble` member is withheld.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportEnsembleWithheldV1 {
    /// The Event type is subject-controlled (reason 1).
    SubjectControlledType,
    /// The Event is no counterfactual record, so it is not exported (reason 2).
    NotExported,
}

/// One Event of an `ensemble` member as it is disclosed.
///
/// It is a form of the stored Event, not its exact bytes: the record holds no
/// payload hash, signature or digest over another Event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportDisclosedEventV1 {
    /// The Event ID.
    pub event_id: EventId,
    /// The Event's entity, which need not be the acting subject.
    pub entity: EntityId,
    /// The Event type.
    pub event_type: Kind,
    /// The disclosed form of the stored record, which the host builds.
    pub record: Vec<u8>,
    /// The causing Event, if any.
    pub causation_id: Option<EventId>,
    /// The correlation, if any.
    pub correlation_id: Option<CorrelationId>,
}

/// One row of an `ensemble` member, in local sequence order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportEnsembleRowV1 {
    /// A counterfactual record in its disclosed form.
    Disclosed(Box<ExportDisclosedEventV1>),
    /// Any other Event, with only its position and reason.
    Withheld(ExportEnsembleWithheldV1),
}

/// One `EXC2` part of the `ensemble` member of the actor's counterfactual
/// results root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEnsembleMemberV1 {
    /// The actor's counterfactual results root.
    pub timeline_id: TimelineId,
    /// The head of the root, the same in every part.
    pub local_head: u64,
    /// The local sequence of the first row of this part.
    pub first_local_seq: u64,
    /// One row per local sequence of the part.
    pub rows: Vec<ExportEnsembleRowV1>,
}

/// The content of a stored revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportRevisionContentV1 {
    /// The revision's content digest.
    pub digest: [u8; 32],
    /// The stored content, wiped when dropped. The debug form doesn't
    /// show it.
    pub content: Zeroizing<Vec<u8>>,
    /// The binding the revision was committed under.
    pub mode: GatewayModeBindingRecordV1,
}

/// The `EXR1` member of one revision (ADR-142 P11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportRevisionMemberV1 {
    /// The revision.
    pub key: GatewayRevisionKeyV1,
    /// The subject the revision is scoped to.
    pub subject: EntityId,
    /// The content of a stored revision, or `None` once it is erased.
    pub present: Option<ExportRevisionContentV1>,
}

/// The served bytes of one available data member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportMemberContentV1 {
    /// The member digest of the bytes.
    pub digest: [u8; 32],
    /// The number of bytes.
    pub byte_size: u64,
}

/// One data-member row of an `EXM1` manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportManifestRowV1 {
    /// The member's identity.
    pub source: ExportDataSourceV1,
    /// The store fact that decides its state.
    pub fact: SubjectExportMemberFactV1,
    /// Its bytes, or `None` exactly when its evidence is missing.
    pub content: Option<ExportMemberContentV1>,
}

/// The evaluated state and claim of one data member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportMemberEvaluationV1 {
    /// The evaluated redaction state.
    pub state: ArtifactRedactionStateV1,
    /// The evaluated claim.
    pub replay_claim: ErasureReplayClaimV1,
}

/// The evaluation of one manifest: the export's claim and each member's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEvaluationV1 {
    /// The weakest required claim, `Exact` for an export without data members.
    pub replay_claim: ErasureReplayClaimV1,
    /// The state and claim of each data member, in member order.
    pub members: Vec<ExportMemberEvaluationV1>,
}

/// The lifecycle state of one export (ADR-142 P19).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubjectExportLifecycleV1 {
    /// Every member available at creation still is.
    Exported,
    /// A member available at creation is now missing or structural only.
    Degraded,
}

/// The inputs of one `provenance.digest` (ADR-142 P38).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportProvenanceInputV1<'a> {
    /// The 16 ID bytes of the Principal.
    pub principal_id: [u8; 16],
    /// The acting subject.
    pub actor_entity_id: EntityId,
    /// The export.
    pub export_id: EventId,
    /// The exact `EXQ3` bytes of the claim.
    pub claim_payload: &'a [u8],
    /// The digest of this read's `EXM3`.
    pub manifest_digest: [u8; 32],
    /// The binding of the claim's commit.
    pub mode: &'a GatewayModeBindingRecordV1,
}

/// The read totals and deadline of one export build (ADR-142 P28).
///
/// It is deliberately not `Copy`: a silent copy would lose the charges made
/// to it. Pass it by mutable reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReadBudgetV1 {
    /// The instant the build's time budget ends.
    pub deadline: Instant,
    /// The read bytes the build may still spend (`export_read_bytes`).
    pub remaining_read_bytes: u64,
}

/// Why one export read stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExportReadErrorV1 {
    /// The host refused or failed the read, including an `AccessFrozen` fence.
    #[error("the host refused the export read")]
    Host(ErasureHostErrorV1),
    /// The consent authority refused the read before any data was read.
    #[error("the consent authority refused the export read")]
    Consent(pos_core::ConsentAuthorityErrorV1),
    /// The store returned fewer Events than the pinned head.
    #[error("the export read is incomplete")]
    Incomplete,
    /// The build's read bytes passed `export_read_bytes`.
    #[error("the export read passed its byte budget")]
    ReadBytesExceeded,
    /// The build's deadline passed.
    #[error("the export read passed its deadline")]
    DeadlineExceeded,
}

/// The ADR-142 P13 code of a member class.
#[must_use]
pub const fn export_class_code_v1(class: SubjectExportClassV1) -> u64 {
    EXPORT_CLASS_CODES[class as usize]
}

/// The ADR-142 P13 code of a member state.
#[must_use]
pub fn export_state_code_v1(state: ArtifactRedactionStateV1) -> u64 {
    export_table_code(&EXPORT_MEMBER_STATES_V1, state)
}

/// The ADR-142 P13 code of a replay claim, the order of `ErasureReplayClaimV1`.
#[must_use]
pub fn export_claim_code_v1(claim: ErasureReplayClaimV1) -> u64 {
    export_table_code(&EXPORT_REPLAY_CLAIMS_V1, claim)
}

/// The name of a member class, as the contract and the owner reference spell it.
#[must_use]
pub const fn export_class_name_v1(class: SubjectExportClassV1) -> &'static str {
    EXPORT_CLASS_NAMES[class as usize]
}

/// The class of one data member.
#[must_use]
pub const fn export_source_class_v1(source: ExportDataSourceV1) -> SubjectExportClassV1 {
    match source {
        ExportDataSourceV1::Revision(_) => SubjectExportClassV1::Revisions,
        ExportDataSourceV1::Timeline(..) | ExportDataSourceV1::Ensemble(..) => {
            export_timeline_class(source)
        }
    }
}

/// The evaluator row of a data member with store fact `fact` (ADR-142 P17).
///
/// The registration is fixed per member class; only the state input follows
/// the fact, and the claim before it is always `Exact`.
#[must_use]
pub const fn export_member_state_v1(fact: SubjectExportMemberFactV1) -> ExportEvaluatorRowV1 {
    let (registration, state) = MEMBER_EVALUATOR_INPUTS[fact as usize];
    let (artifact_class, data_class, transition_rule) = registration;
    ExportEvaluatorRowV1 {
        artifact_class,
        data_class,
        transition_rule,
        current_claim: ErasureReplayClaimV1::Exact,
        state,
    }
}

/// The evaluator input a manifest row publishes (ADR-142 P13, D5).
///
/// It is rebuilt from the row's evaluator values, its `ref` as the artifact
/// digest, `Required`, no key role and the owner reference of its class, so
/// an offline consumer reaches the same input from the decoded `EXM1` alone.
#[must_use]
pub fn export_claim_input_v1(row: &ExportManifestRowV1) -> ArtifactClaimInputV1 {
    let evaluator = export_row_evaluator(row);
    let owner = export_owner_ref_v1(export_source_class_v1(row.source));
    ArtifactClaimInputV1 {
        registration: RegisteredArtifactV1::new(
            evaluator.artifact_class,
            ErasureReferenceV1::from_digest(export_member_ref_v1(row.source)),
            evaluator.data_class,
            None,
            ErasureReferenceV1::from_digest(owner),
            ArtifactOptionalityV1::Required,
            evaluator.transition_rule,
        ),
        current_claim: evaluator.current_claim,
        state: evaluator.state,
    }
}

/// The stable `ref` of one data member (ADR-142 P12).
#[must_use]
pub fn export_member_ref_v1(source: ExportDataSourceV1) -> [u8; 32] {
    let mut source_key = Vec::new();
    write_export_source_key(&mut source_key, source);
    export_ref_of(
        export_class_code_v1(export_source_class_v1(source)),
        &source_key,
    )
}

/// The stable `ref` of the manifest member of export `export_id`.
#[must_use]
pub fn export_manifest_ref_v1(export_id: EventId) -> [u8; 32] {
    let mut source_key = Vec::new();
    cbor::array(&mut source_key, 1);
    write_export_id(&mut source_key, export_id.inner());
    export_ref_of(
        export_class_code_v1(SubjectExportClassV1::ReproManifest),
        &source_key,
    )
}

/// The member `digest` of the bytes served for one member (ADR-142 P12).
#[must_use]
pub fn export_member_digest_v1(member_bytes: &[u8]) -> [u8; 32] {
    export_domain_digest(MEMBER_DOMAIN, member_bytes)
}

/// The digest of a Timeline's member over the digests of all its parts, in
/// order.
#[must_use]
pub fn export_timeline_digest_v1(part_digests: &[[u8; 32]]) -> [u8; 32] {
    let mut input = Vec::new();
    cbor::array(&mut input, part_digests.len());
    for digest in part_digests {
        cbor::bytes(&mut input, digest);
    }
    export_domain_digest(TIMELINE_DOMAIN, &input)
}

/// The per-class `owner` reference of an evaluator row (ADR-142 P12).
#[must_use]
pub fn export_owner_ref_v1(class: SubjectExportClassV1) -> [u8; 32] {
    export_domain_digest(OWNER_DOMAIN, export_class_name_v1(class).as_bytes())
}

/// The claim key of one `createExport` request (ADR-142 P24).
///
/// It is the BLAKE3 derive-key of the 16 Principal ID bytes, the 16 actor
/// ULID bytes and the raw `Idempotency-Key` bytes, with no separator.
#[must_use]
pub fn subject_export_claim_key_v1(
    principal_id: [u8; 16],
    actor_entity_id: EntityId,
    idempotency_key: &str,
) -> [u8; 32] {
    let actor = actor_entity_id.inner().to_bytes();
    let material = [&principal_id[..], &actor[..], idempotency_key.as_bytes()].concat();
    blake3::derive_key(CLAIM_KEY_CONTEXT, &material)
}

/// The entity of a claim Event: the ULID of its claim key's first 16 bytes.
#[must_use]
pub fn export_claim_entity_v1(claim_key: &[u8; 32]) -> EntityId {
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&claim_key[..16]);
    EntityId::from_ulid(Ulid::from_bytes(prefix))
}

/// The `request_digest` an exact retry is recognized by: the requested
/// classes and the volume it continues from.
#[must_use]
pub fn subject_export_request_digest_v1(
    include: ExportIncludeV1,
    continue_from: Option<EventId>,
) -> [u8; 32] {
    let mut input = Vec::new();
    cbor::array(&mut input, 3);
    cbor::unsigned(&mut input, SUBJECT_EXPORT_REQUEST_SCHEMA_VERSION_V1);
    write_export_include(&mut input, include);
    write_export_optional(&mut input, continue_from, write_export_event_id);
    export_domain_digest(REQUEST_DOMAIN, &input)
}

/// The correlation of the claim of the volume after `previous_export_id`, by
/// which it is found.
#[must_use]
pub fn export_successor_correlation_v1(previous_export_id: EventId) -> CorrelationId {
    let digest = export_domain_digest(SUCCESSOR_DOMAIN, &previous_export_id.inner().to_bytes());
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&digest[..16]);
    CorrelationId::from_ulid(Ulid::from_bytes(prefix))
}

/// The receipt `cut` of a claim: its pinned Timelines and revisions and its
/// start and next positions.
#[must_use]
pub fn export_cut_digest_v1(claim: &ExportClaimV3) -> [u8; 32] {
    let mut input = Vec::new();
    cbor::array(&mut input, 4);
    write_export_cut(&mut input, claim);
    write_export_optional(&mut input, claim.series.start, write_export_position);
    write_export_optional(&mut input, claim.series.next, write_export_position);
    export_domain_digest(CUT_DOMAIN, &input)
}

/// The receipt `idempotency_key_digest`: plain BLAKE3 of the key bytes.
#[must_use]
pub fn export_idempotency_key_digest_v1(idempotency_key: &str) -> [u8; 32] {
    *blake3::hash(idempotency_key.as_bytes()).as_bytes()
}

/// The `provenance.digest` of one export read (ADR-142 P38).
#[must_use]
pub fn subject_export_provenance_digest_v1(input: &ExportProvenanceInputV1<'_>) -> [u8; 32] {
    let profile = input.mode.profile();
    let mut out = Vec::new();
    cbor::array(&mut out, 9);
    cbor::text(&mut out, PROVENANCE_ORIGIN);
    cbor::text(&mut out, &Ulid::from_bytes(input.principal_id).to_string());
    cbor::text(&mut out, &input.actor_entity_id.to_string());
    cbor::text(&mut out, &input.export_id.to_string());
    cbor::text(&mut out, &hex(blake3::hash(input.claim_payload).as_bytes()));
    cbor::text(&mut out, &hex(&input.manifest_digest));
    cbor::text(&mut out, profile.profile_id());
    cbor::text(&mut out, &hex(&profile.profile_digest()));
    cbor::unsigned(&mut out, input.mode.binding_epoch().get());
    export_domain_digest(PROVENANCE_DOMAIN, &out)
}

/// The rows of one `events` member from its own-segment Events (ADR-142 P9, P10).
///
/// `events` hold local sequences from 1. An Event of a subject-controlled
/// type is withheld with reason 1, whoever wrote it; otherwise an Event of
/// another entity is withheld with reason 2; every other Event is kept.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when the Events are not exactly local
/// sequences 1 to `local_head`, or when a kept Event carries a signature
/// without its identity or first-commit origin, or an identity alone.
pub fn export_event_rows_v1(
    events: &[Event],
    local_head: u64,
    actor: EntityId,
) -> Result<Vec<ExportEventRowV1>, SubjectExportErrorV1> {
    export_rows_to_head(export_event_rows_from_v1(events, 1, actor), local_head)
}

/// The rows of the part of an `events` member from local sequence `first`.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when the Events are not the local
/// sequences from `first`, or a kept Event carries a signature without its
/// identity or first-commit origin, or an identity alone.
pub fn export_event_rows_from_v1(
    events: &[Event],
    first: u64,
    actor: EntityId,
) -> Result<Vec<ExportEventRowV1>, SubjectExportErrorV1> {
    (first..)
        .zip(events)
        .map(|(position, event)| export_event_row(position, event, actor))
        .collect()
}

/// The `EXE3` bytes of one part of a Timeline of `actor`'s export.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when a kept row is another entity's or
/// of a subject-controlled type, the rows do not fit the head, or the bytes
/// would pass 8 MiB.
pub fn encode_export_events_member_v1(
    member: &ExportEventsMemberV1,
    actor: EntityId,
) -> Result<Vec<u8>, SubjectExportErrorV1> {
    let head = ExportEventsHeadV1 {
        timeline_id: member.timeline_id,
        actor_owned: member.actor_owned,
        fork: member.fork,
        local_head: member.local_head,
        first_local_seq: member.first_local_seq,
    };
    let rows = cbor::length(member.rows.len());
    let fits = export_part_fits(member.first_local_seq, member.local_head, rows);
    let mut writer = ExportMemberWriterV1::events(head, actor, Some(rows), true);
    writer.push_event_rows(&member.rows);
    writer
        .finish()
        .ok()
        .filter(|_| fits)
        .map(export_kept_bytes)
        .ok_or(SubjectExportErrorV1::Invalid)
}

/// Whether `rows` rows from `first` stay within a head of `local_head`.
const fn export_part_fits(first: u64, local_head: u64, rows: u64) -> bool {
    first != 0 && first.saturating_add(rows) <= local_head.saturating_add(1)
}

/// The kept bytes of `written`, which the caller owns from here.
fn export_kept_bytes(written: ExportWrittenMemberV1) -> Vec<u8> {
    written
        .bytes
        .map_or_else(Vec::new, |mut bytes| std::mem::take(&mut *bytes))
}

/// What an `events` part says about its Timeline, before its rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportEventsHeadV1 {
    /// The Timeline.
    pub timeline_id: TimelineId,
    /// Whether the actor owns the Timeline, so that field 3 names it.
    pub actor_owned: bool,
    /// The Fork coordinates, or `None` for a root.
    pub fork: Option<ExportForkPointV1>,
    /// The head of the Timeline.
    pub local_head: u64,
    /// The local sequence of the first row of the part.
    pub first_local_seq: u64,
}

/// What an `ensemble` part says about the results root, before its rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportEnsembleHeadV1 {
    /// The results root.
    pub timeline_id: TimelineId,
    /// The head of the root.
    pub local_head: u64,
    /// The local sequence of the first row of the part.
    pub first_local_seq: u64,
}

/// A part whose rows were all written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportWrittenMemberV1 {
    /// The member digest of its bytes; `None` from a writer that was not told
    /// the row count, whose caller hashes the bytes itself.
    pub digest: Option<[u8; 32]>,
    /// The length of its bytes.
    pub byte_size: u64,
    /// Whether a row is withheld.
    pub withheld: bool,
    /// The bytes, when the writer holds them, wiped when dropped.
    pub bytes: Option<Zeroizing<Vec<u8>>>,
}

/// Where the rows of a writer go.
enum ExportRowSinkV1 {
    /// The row count is known, so the head is hashed first and each row as it
    /// is written.
    Hashed {
        rows: u64,
        digest: Box<blake3::Hasher>,
        kept: Option<Zeroizing<Vec<u8>>>,
    },
    /// The row count is known only at the end, so the rows are held.
    Held(Zeroizing<Vec<u8>>),
}

/// The digest of a hashed part, and the bytes the writer held.
type ExportSunkV1 = (Option<[u8; 32]>, Option<Zeroizing<Vec<u8>>>);

impl ExportRowSinkV1 {
    /// What is left of a part of `written` rows under `prefix`, `size` bytes
    /// long; `None` when a hashed part does not hold the rows it was started
    /// with.
    fn finished(self, prefix: &[u8], (written, size): (u64, usize)) -> Option<ExportSunkV1> {
        match self {
            Self::Hashed { rows, digest, kept } => (rows == written).then(|| {
                let digest = Some(*digest.finalize().as_bytes());
                (digest, kept)
            }),
            Self::Held(held) => {
                let opening = export_part_head(prefix, written);
                let mut bytes = Zeroizing::new(Vec::with_capacity(size));
                bytes.extend_from_slice(&opening);
                bytes.extend_from_slice(&held);
                Some((None, Some(bytes)))
            }
        }
    }
}

/// One `EXE3` or `EXC2` part, written as its rows are given.
pub struct ExportMemberWriterV1 {
    actor: EntityId,
    first: u64,
    written: u64,
    disclosable: bool,
    withheld: bool,
    /// The bytes before the head of the row array.
    prefix: Vec<u8>,
    /// The length of the rows written.
    body: usize,
    sink: ExportRowSinkV1,
}

impl ExportMemberWriterV1 {
    /// Start a part of the `events` member of `head`, with `rows` rows when
    /// their number is known.
    #[must_use]
    pub fn events(
        head: ExportEventsHeadV1,
        actor: EntityId,
        rows: Option<u64>,
        keep_bytes: bool,
    ) -> Self {
        let mut out = Vec::new();
        cbor::array(&mut out, EVENTS_FIELDS);
        cbor::text(&mut out, EVENTS_MAGIC);
        cbor::unsigned(&mut out, RECORD_VERSION);
        write_export_id(&mut out, head.timeline_id.inner());
        let owner = head.actor_owned.then_some(actor.inner());
        write_export_optional(&mut out, owner, write_export_id);
        let fork = head.fork;
        write_export_optional(
            &mut out,
            fork.map(|fork| fork.parent.inner()),
            write_export_id,
        );
        write_export_optional(&mut out, fork.map(|fork| fork.fork_seq), cbor::unsigned);
        cbor::unsigned(&mut out, head.local_head);
        cbor::unsigned(&mut out, head.first_local_seq);
        Self::started(out, actor, head.first_local_seq, (rows, keep_bytes))
    }

    /// Start a part of the `ensemble` member of `head`, with `rows` rows when
    /// their number is known.
    #[must_use]
    pub fn ensemble(
        head: ExportEnsembleHeadV1,
        actor: EntityId,
        rows: Option<u64>,
        keep_bytes: bool,
    ) -> Self {
        let mut out = Vec::new();
        cbor::array(&mut out, EVENTS_FIELDS);
        cbor::text(&mut out, ENSEMBLE_MAGIC);
        cbor::unsigned(&mut out, RECORD_VERSION);
        write_export_id(&mut out, head.timeline_id.inner());
        write_export_id(&mut out, actor.inner());
        out.push(CBOR_NULL);
        out.push(CBOR_NULL);
        cbor::unsigned(&mut out, head.local_head);
        cbor::unsigned(&mut out, head.first_local_seq);
        Self::started(out, actor, head.first_local_seq, (rows, keep_bytes))
    }

    fn started(
        prefix: Vec<u8>,
        actor: EntityId,
        first: u64,
        (rows, keep_bytes): (Option<u64>, bool),
    ) -> Self {
        let sink = rows.map_or_else(
            || ExportRowSinkV1::Held(Zeroizing::default()),
            |rows| {
                let head = export_part_head(&prefix, rows);
                let mut digest = Box::new(blake3::Hasher::new());
                digest.update(MEMBER_DOMAIN);
                digest.update(&head);
                let kept = keep_bytes.then(|| Zeroizing::new(head));
                ExportRowSinkV1::Hashed { rows, digest, kept }
            },
        );
        Self {
            actor,
            first,
            written: 0,
            disclosable: true,
            withheld: false,
            prefix,
            body: 0,
            sink,
        }
    }

    /// The local sequence of the next row.
    #[must_use]
    pub const fn next_position(&self) -> u64 {
        self.first.saturating_add(self.written)
    }

    /// The number of rows written.
    #[must_use]
    pub const fn rows(&self) -> u64 {
        self.written
    }

    /// The length of the whole part if `rows` more rows of `bytes` bytes were
    /// its last ones.
    #[must_use]
    pub fn size_with(&self, rows: u64, bytes: usize) -> usize {
        export_part_head(&self.prefix, self.written.saturating_add(rows))
            .len()
            .saturating_add(self.body)
            .saturating_add(bytes)
    }

    /// Write the next rows of an `events` part.
    pub fn push_event_rows(&mut self, rows: &[ExportEventRowV1]) {
        for row in rows {
            self.disclosable &= export_row_is_disclosable(row, self.actor);
            self.withheld |= matches!(row, ExportEventRowV1::Withheld(_));
            let mut out = Zeroizing::new(Vec::new());
            write_export_row(&mut out, self.next_position(), row);
            self.append_row(&out);
        }
    }

    /// Write the next rows of an `ensemble` part.
    pub fn push_ensemble_rows(&mut self, rows: &[ExportEnsembleRowV1]) {
        for row in rows {
            self.disclosable &= export_ensemble_row_is_disclosable(row);
            self.withheld |= matches!(row, ExportEnsembleRowV1::Withheld(_));
            let mut out = Zeroizing::new(Vec::new());
            write_export_ensemble_row(&mut out, self.next_position(), row);
            self.append_row(&out);
        }
    }

    fn append_row(&mut self, bytes: &[u8]) {
        self.written = self.written.saturating_add(1);
        self.body = self.body.saturating_add(bytes.len());
        match &mut self.sink {
            ExportRowSinkV1::Hashed { digest, kept, .. } => {
                digest.update(bytes);
                if let Some(kept) = kept {
                    export_extend_wiped(kept, bytes);
                }
            }
            ExportRowSinkV1::Held(held) => export_extend_wiped(held, bytes),
        }
    }

    /// The written part.
    ///
    /// # Errors
    /// [`SubjectExportErrorV1::Invalid`] when the rows written are not the
    /// rows it was started with, a row may not be disclosed, or the bytes
    /// pass 8 MiB.
    pub fn finish(self) -> Result<ExportWrittenMemberV1, SubjectExportErrorV1> {
        let size = self.size_with(0, 0);
        let allowed = self.disclosable && size <= MAX_EXPORT_MEMBER_BYTES_V1;
        let (withheld, written) = (self.withheld, self.written);
        self.sink
            .finished(&self.prefix, (written, size))
            .filter(|_| allowed)
            .map(|(digest, bytes)| ExportWrittenMemberV1 {
                digest,
                byte_size: cbor::length(size),
                withheld,
                bytes,
            })
            .ok_or(SubjectExportErrorV1::Invalid)
    }
}

/// The bytes of a part up to its first row.
fn export_part_head(prefix: &[u8], rows: u64) -> Vec<u8> {
    let mut head = prefix.to_vec();
    cbor::array(&mut head, usize::try_from(rows).unwrap_or(usize::MAX));
    head
}

/// The read bytes of one Event: its stored payload and type, plus 64.
#[must_use]
pub fn export_event_read_cost_v1(event: &Event) -> u64 {
    cbor::length(event.payload.len() + event.event_type.as_str().len())
        .saturating_add(EXPORT_READ_EVENT_OVERHEAD_V1)
}

/// The encoded length of the `events` row at local sequence `position`.
#[must_use]
pub fn export_event_row_len_v1(position: u64, row: &ExportEventRowV1) -> usize {
    let mut out = Zeroizing::new(Vec::new());
    write_export_row(&mut out, position, row);
    out.len()
}

/// The encoded length of the `ensemble` row at local sequence `position`.
#[must_use]
pub fn export_ensemble_row_len_v1(position: u64, row: &ExportEnsembleRowV1) -> usize {
    let mut out = Zeroizing::new(Vec::new());
    write_export_ensemble_row(&mut out, position, row);
    out.len()
}

/// Append `bytes` to `kept`, moving to a larger buffer by hand so that the
/// one left behind is wiped.
fn export_extend_wiped(kept: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) {
    let needed = kept.len().saturating_add(bytes.len());
    if needed > kept.capacity() {
        let room = needed.max(kept.capacity().saturating_mul(2));
        let mut grown = Zeroizing::new(Vec::with_capacity(room));
        grown.extend_from_slice(kept);
        *kept = grown;
    }
    kept.extend_from_slice(bytes);
}

/// Read an `EXE3` part of `actor`'s export back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for bytes over 8 MiB, an `owner` that
/// is neither null nor `actor`, or bytes that do not decode to a valid member
/// with exactly these bytes.
pub fn decode_export_events_member_v1(
    member_bytes: &[u8],
    actor: EntityId,
) -> Result<ExportEventsMemberV1, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(member_bytes, MAX_EXPORT_MEMBER_BYTES_V1);
    let member = read_export_events_member(&mut reader, actor);
    let encoded = encode_export_events_member_v1(&member, actor);
    export_accepts(member, member_bytes, encoded)
}

/// The rows of the part of the `ensemble` member from local sequence `first`
/// of the results root's own Events.
///
/// An Event of a subject-controlled
/// type is withheld with reason 1. `disclose` answers the disclosed record of
/// a counterfactual Event, whatever its entity, and `None` for any other
/// Event, which is withheld with reason 2.
///
/// # Errors
/// The first error of `disclose`, and [`SubjectExportErrorV1::Invalid`] when
/// the Events are not the local sequences from `first`.
pub fn export_ensemble_rows_from_v1(
    events: &[Event],
    first: u64,
    disclose: &ExportDiscloseV1<'_>,
) -> Result<Vec<ExportEnsembleRowV1>, SubjectExportErrorV1> {
    (first..)
        .zip(events)
        .map(|(position, event)| export_ensemble_row(position, event, disclose))
        .collect()
}

/// The `EXC2` bytes of one part of the `ensemble` member of `actor`'s export.
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when a disclosed row is of a
/// subject-controlled type, the rows do not fit the head, or the bytes would
/// pass 8 MiB.
pub fn encode_export_ensemble_member_v1(
    member: &ExportEnsembleMemberV1,
    actor: EntityId,
) -> Result<Vec<u8>, SubjectExportErrorV1> {
    let head = ExportEnsembleHeadV1 {
        timeline_id: member.timeline_id,
        local_head: member.local_head,
        first_local_seq: member.first_local_seq,
    };
    let rows = cbor::length(member.rows.len());
    let fits = export_part_fits(member.first_local_seq, member.local_head, rows);
    let mut writer = ExportMemberWriterV1::ensemble(head, actor, Some(rows), true);
    writer.push_ensemble_rows(&member.rows);
    writer
        .finish()
        .ok()
        .filter(|_| fits)
        .map(export_kept_bytes)
        .ok_or(SubjectExportErrorV1::Invalid)
}

/// Read an `EXC2` part of `actor`'s export back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for bytes over 8 MiB, an `owner` that is
/// not `actor`, or bytes that do not decode to a valid member with exactly
/// these bytes; a kept row is one of them.
pub fn decode_export_ensemble_member_v1(
    member_bytes: &[u8],
    actor: EntityId,
) -> Result<ExportEnsembleMemberV1, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(member_bytes, MAX_EXPORT_MEMBER_BYTES_V1);
    let member = read_export_ensemble_member(&mut reader);
    let encoded = encode_export_ensemble_member_v1(&member, actor);
    export_accepts(member, member_bytes, encoded)
}

impl From<&GatewayRevisionStateV1> for ExportRevisionMemberV1 {
    fn from(state: &GatewayRevisionStateV1) -> Self {
        let tombstone = state.tombstone();
        let present = match state {
            GatewayRevisionStateV1::Present(record) => Some(ExportRevisionContentV1 {
                digest: tombstone.digest(),
                content: Zeroizing::new(record.content().to_vec()),
                mode: record.mode().clone(),
            }),
            GatewayRevisionStateV1::Erased(_) => None,
        };
        Self {
            key: tombstone.key(),
            subject: tombstone.subject(),
            present,
        }
    }
}

/// The `EXR1` bytes of one revision member of `actor`'s export (ADR-142 P11).
///
/// # Errors
/// [`SubjectExportErrorV1::Invalid`] when the revision's subject is not
/// `actor`, or the bytes would pass 8 MiB.
pub fn encode_export_revision_member_v1(
    member: &ExportRevisionMemberV1,
    actor: EntityId,
) -> Result<Vec<u8>, SubjectExportErrorV1> {
    // Room for the whole record, so that no copy of the content is left
    // behind by a reallocation.
    let present = member.present.as_ref();
    let content = present.map_or(0, |stored| stored.content.len());
    let mut out = Vec::with_capacity(content.saturating_add(REVISION_FRAME_BYTES));
    cbor::array(&mut out, REVISION_FIELDS);
    cbor::text(&mut out, REVISION_MAGIC);
    cbor::unsigned(&mut out, RECORD_VERSION);
    write_export_revision_key(&mut out, member.key);
    write_export_id(&mut out, member.subject.inner());
    write_export_optional(&mut out, present, |out, present| {
        cbor::bytes(out, &present.digest);
    });
    write_export_optional(&mut out, present, |out, present| {
        cbor::bytes(out, &present.content);
    });
    write_export_optional(&mut out, present, |out, present| {
        write_export_mode(out, &present.mode);
    });
    (member.subject == actor && out.len() <= MAX_EXPORT_MEMBER_BYTES_V1)
        .then_some(out)
        .ok_or(SubjectExportErrorV1::Invalid)
}

/// Read an `EXR1` member of `actor`'s export back.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for bytes over 8 MiB, a subject that is
/// not `actor`, or bytes that do not decode to a member with exactly these
/// bytes; fields 6 to 8 are null together or present together.
pub fn decode_export_revision_member_v1(
    member_bytes: &[u8],
    actor: EntityId,
) -> Result<ExportRevisionMemberV1, SubjectExportErrorV1> {
    let mut reader = ExportReaderV1::export_over(member_bytes, MAX_EXPORT_MEMBER_BYTES_V1);
    let member = read_export_revision_member(&mut reader);
    let encoded = encode_export_revision_member_v1(&member, actor);
    export_accepts(member, member_bytes, encoded)
}

/// The lifecycle of an export from each member's creation bit and fact (ADR-142 P19).
///
/// It is `Degraded` exactly when a member available at creation is now a
/// frozen or hidden Timeline or an erased revision.
#[must_use]
pub fn export_lifecycle_v1(
    members: &[(bool, SubjectExportMemberFactV1)],
) -> SubjectExportLifecycleV1 {
    let degraded = members.iter().any(|(available, fact)| {
        *available
            && matches!(
                fact,
                SubjectExportMemberFactV1::TimelineFrozen
                    | SubjectExportMemberFactV1::TimelineHidden
                    | SubjectExportMemberFactV1::RevisionErased
            )
    });
    if degraded {
        SubjectExportLifecycleV1::Degraded
    } else {
        SubjectExportLifecycleV1::Exported
    }
}

/// The position of `value` in its code table.
///
/// Every table lists every variant of its enum, so `value` is always found
/// and the `u64::MAX` default is never answered. It is an eagerly built
/// argument of `map_or`, not a branch, so it adds no region; the code tests
/// pin each variant's code by literal pairs.
fn export_table_code<T: Copy + PartialEq>(table: &[T], value: T) -> u64 {
    table
        .iter()
        .position(|item| *item == value)
        .map_or(u64::MAX, cbor::length)
}

/// The class of a member that is one Timeline.
const fn export_timeline_class(source: ExportDataSourceV1) -> SubjectExportClassV1 {
    if matches!(source, ExportDataSourceV1::Ensemble(..)) {
        SubjectExportClassV1::Ensemble
    } else {
        SubjectExportClassV1::Events
    }
}

/// Whether `include` requests the class of `source`.
const fn export_source_is_included(source: ExportDataSourceV1, include: ExportIncludeV1) -> bool {
    match source {
        ExportDataSourceV1::Timeline(..) => include.events,
        ExportDataSourceV1::Revision(_) => include.revisions,
        ExportDataSourceV1::Ensemble(..) => include.ensemble,
    }
}

/// The evaluator row a manifest row publishes: that of its fact, with the
/// artifact class of the `ensemble` member for that member.
const fn export_row_evaluator(row: &ExportManifestRowV1) -> ExportEvaluatorRowV1 {
    let evaluator = export_member_state_v1(row.fact);
    if matches!(row.source, ExportDataSourceV1::Ensemble(..)) {
        ExportEvaluatorRowV1 {
            artifact_class: ErasureArtifactClassV1::ForkOrSnapshot,
            ..evaluator
        }
    } else {
        evaluator
    }
}

const fn export_fact_is_timeline(fact: SubjectExportMemberFactV1) -> bool {
    matches!(
        fact,
        SubjectExportMemberFactV1::TimelineReadable
            | SubjectExportMemberFactV1::TimelineWithheld
            | SubjectExportMemberFactV1::TimelineFrozen
            | SubjectExportMemberFactV1::TimelineHidden
    )
}

fn export_include_is_valid(include: ExportIncludeV1) -> bool {
    [include.events, include.revisions, include.ensemble].contains(&true)
}

/// Whether `include` requests the member that a claim pins: the `ensemble`
/// member for a results root, else an `events` member.
const fn export_timeline_is_included(is_root: bool, include: ExportIncludeV1) -> bool {
    if is_root {
        include.ensemble
    } else {
        include.events
    }
}

fn export_strictly_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn export_domain_digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn export_ref_of(class_code: u64, source_key: &[u8]) -> [u8; 32] {
    let mut input = Vec::new();
    cbor::array(&mut input, 2);
    cbor::unsigned(&mut input, class_code);
    input.extend_from_slice(source_key);
    export_domain_digest(MEMBER_REF_DOMAIN, &input)
}

/// Whether a claim names a seal only when it includes events.
const fn export_seal_is_included(seal_id: Option<[u8; 16]>, include: ExportIncludeV1) -> bool {
    seal_id.is_none() || include.events
}

fn export_claim_is_valid(
    claim: &ExportClaimV3,
    is_results_root: &dyn Fn(EntityId, TimelineId) -> bool,
) -> bool {
    let include = claim.include;
    let is_root = |timeline: &TimelineId| is_results_root(claim.actor_entity_id, *timeline);
    let timelines: Vec<TimelineId> = claim.timelines.iter().map(|t| t.timeline_id).collect();
    let revisions: Vec<GatewayRevisionKeyV1> = claim.revisions.iter().map(|r| r.key).collect();
    [
        export_include_is_valid(include),
        claim.produced_under_epochs.len() <= MAX_EXPORT_MODE_PROFILES_V1,
        export_strictly_ascending(&claim.produced_under_epochs),
        export_strictly_ascending(&timelines),
        export_strictly_ascending(&revisions),
        claim.data_member_count() <= MAX_EXPORT_DATA_MEMBERS_V1,
        timelines
            .iter()
            .all(|timeline| export_timeline_is_included(is_root(timeline), include)),
        timelines
            .iter()
            .filter(|timeline| is_root(timeline))
            .count()
            <= 1,
        include.revisions || revisions.is_empty(),
        export_seal_is_included(claim.seal_id, include),
        export_claim_series_is_valid(&claim.series),
        claim
            .timelines
            .iter()
            .all(|timeline| export_claim_parts_are_valid(claim, timeline)),
    ]
    .into_iter()
    .all(std::convert::identity)
}

/// Whether the series field of a claim holds what its volume number allows.
fn export_claim_series_is_valid(series: &ExportSeriesV1) -> bool {
    let follows = series.volume > 1;
    [
        series.volume != 0,
        series.series_id.is_some() == follows,
        series.previous_export_id.is_some() == follows,
        series.start.is_some() == follows,
        series.start.is_none_or(export_position_is_valid),
        series.next.is_none_or(export_position_is_valid),
        series
            .start
            .zip(series.next)
            .is_none_or(export_position_advances),
    ]
    .into_iter()
    .all(std::convert::identity)
}

/// Whether `next` comes after `start` in the order of a series' items.
fn export_position_advances((start, next): (ExportPositionV1, ExportPositionV1)) -> bool {
    use ExportPositionV1::{Revision, Root, Timeline};
    match (start, next) {
        (Timeline(start), Timeline(next)) => {
            (start.timeline_id, start.first_local_seq) < (next.timeline_id, next.first_local_seq)
        }
        (Root(start), Root(next)) => {
            start.timeline_id == next.timeline_id && start.first_local_seq < next.first_local_seq
        }
        (Revision(start), Revision(next)) => start < next,
        (Timeline(_), Revision(_) | Root(_)) | (Revision(_), Root(_)) => true,
        (Revision(_) | Root(_), Timeline(_)) | (Root(_), Revision(_)) => false,
    }
}

/// A position in a Timeline names a head exactly past its first row, and a
/// first row within it.
fn export_position_is_valid(position: ExportPositionV1) -> bool {
    match position {
        ExportPositionV1::Revision(_) => true,
        ExportPositionV1::Timeline(part) | ExportPositionV1::Root(part) => {
            part.first_local_seq != 0
                && part.local_head.is_some() == (part.first_local_seq > 1)
                && part
                    .local_head
                    .is_none_or(|head| part.first_local_seq <= head)
        }
    }
}

/// Whether the later parts of `timeline` start in ascending order inside its
/// share of the volume, and a position that names it agrees with its head.
fn export_claim_parts_are_valid(claim: &ExportClaimV3, timeline: &ExportClaimTimelineV1) -> bool {
    let parts = claim.parts_of(timeline);
    let later = &timeline.later_parts;
    let agrees = [claim.series.start, claim.series.next]
        .into_iter()
        .flatten()
        .all(|position| export_position_agrees(position, timeline));
    agrees
        && (later.is_empty() || timeline.available_at_creation)
        && parts.windows(2).all(|pair| pair[0].0 < pair[1].0)
        && parts
            .iter()
            .skip(1)
            .all(|(first, last)| first <= last && *last <= timeline.local_head)
}

/// A position that names `timeline` past its first row names its head.
fn export_position_agrees(position: ExportPositionV1, timeline: &ExportClaimTimelineV1) -> bool {
    match position {
        ExportPositionV1::Revision(_) => true,
        ExportPositionV1::Timeline(part) | ExportPositionV1::Root(part) => {
            part.timeline_id != timeline.timeline_id
                || part
                    .local_head
                    .is_none_or(|head| head == timeline.local_head)
        }
    }
}

fn export_row_is_valid(row: &ExportManifestRowV1, include: ExportIncludeV1) -> bool {
    let timeline = !matches!(row.source, ExportDataSourceV1::Revision(_));
    let without_bytes = matches!(
        row.fact,
        SubjectExportMemberFactV1::TimelineFrozen | SubjectExportMemberFactV1::TimelineHidden
    );
    [
        export_fact_is_timeline(row.fact) == timeline,
        row.content.is_none() == without_bytes,
        row.content.is_none_or(|content| {
            usize::try_from(content.byte_size).is_ok_and(|size| size <= MAX_EXPORT_MEMBER_BYTES_V1)
        }),
        export_source_is_included(row.source, include),
        !matches!(
            row.source,
            ExportDataSourceV1::Timeline(_, 0) | ExportDataSourceV1::Ensemble(_, 0)
        ),
    ]
    .into_iter()
    .all(std::convert::identity)
}

/// The state and claim of one member, evaluated alone.
///
/// The evaluator refuses only an empty input, more than 4,096 inputs or a
/// duplicate identity, none of which one input can be, so the
/// `UNEVALUATED` default is never answered. Like the default of
/// `export_table_code` it is an eager `map_or` argument, not a branch.
fn export_member_evaluation(input: ArtifactClaimInputV1) -> ExportMemberEvaluationV1 {
    ReplayClaimEvaluatorV1::evaluate(ErasureReplayClaimV1::Exact, &[input]).map_or(
        UNEVALUATED,
        |evaluation| ExportMemberEvaluationV1 {
            state: evaluation.redaction_state(),
            replay_claim: evaluation.replay_claim(),
        },
    )
}

fn export_event_row(
    position: u64,
    event: &Event,
    actor: EntityId,
) -> Result<ExportEventRowV1, SubjectExportErrorV1> {
    let row = export_withheld_reason(event, actor).map_or_else(
        || export_kept_row(event).map(|kept| ExportEventRowV1::Kept(Box::new(kept))),
        |reason| Ok(ExportEventRowV1::Withheld(reason)),
    );
    row.and_then(|row| {
        (event.seq.as_u64() == position)
            .then_some(row)
            .ok_or(SubjectExportErrorV1::Invalid)
    })
}

fn export_withheld_reason(event: &Event, actor: EntityId) -> Option<ExportWithheldReasonV1> {
    if is_subject_controlled_event_type(&event.event_type) {
        Some(ExportWithheldReasonV1::SubjectControlledType)
    } else {
        (event.entity != actor).then_some(ExportWithheldReasonV1::OtherEntity)
    }
}

fn export_kept_row(event: &Event) -> Result<ExportKeptEventV1, SubjectExportErrorV1> {
    export_signed_context(event).map(|signed| ExportKeptEventV1 {
        event_id: event.id,
        entity: event.entity,
        event_type: event.event_type.clone(),
        payload: event.payload.as_slice().to_vec(),
        payload_hash: *event.payload_hash.as_bytes(),
        causation_id: event.causation_id,
        correlation_id: event.correlation_id,
        signed,
    })
}

const fn export_signed_context(
    event: &Event,
) -> Result<Option<ExportSignedContextV1>, SubjectExportErrorV1> {
    match (event.signature, event.signature_identity, event.origin) {
        (Some(signature), Some(identity), Some(origin)) => Ok(Some(ExportSignedContextV1 {
            signature: *signature.as_bytes(),
            identity,
            origin_timeline_id: origin.origin_timeline_id,
            origin_logical_seq: origin.origin_logical_seq.as_u64(),
            wall_time_micros: event.wall_time.as_micros(),
        })),
        (None, None, _) => Ok(None),
        _ => Err(SubjectExportErrorV1::Invalid),
    }
}

fn export_row_is_disclosable(row: &ExportEventRowV1, actor: EntityId) -> bool {
    match row {
        ExportEventRowV1::Kept(kept) => {
            kept.entity == actor && !is_subject_controlled_event_type(&kept.event_type)
        }
        ExportEventRowV1::Withheld(_) => true,
    }
}

/// The rows of a member, when there is exactly one for each sequence to its head.
fn export_rows_to_head<T>(
    rows: Result<Vec<T>, SubjectExportErrorV1>,
    local_head: u64,
) -> Result<Vec<T>, SubjectExportErrorV1> {
    rows.and_then(|rows| {
        (cbor::length(rows.len()) == local_head)
            .then_some(rows)
            .ok_or(SubjectExportErrorV1::Invalid)
    })
}

fn export_ensemble_row(
    position: u64,
    event: &Event,
    disclose: &ExportDiscloseV1<'_>,
) -> Result<ExportEnsembleRowV1, SubjectExportErrorV1> {
    let row = if is_subject_controlled_event_type(&event.event_type) {
        Ok(ExportEnsembleRowV1::Withheld(
            ExportEnsembleWithheldV1::SubjectControlledType,
        ))
    } else {
        disclose(event).map(|record| export_disclosed_row(event, record))
    };
    row.and_then(|row| {
        (event.seq.as_u64() == position)
            .then_some(row)
            .ok_or(SubjectExportErrorV1::Invalid)
    })
}

/// The row of `event`: disclosed with its `record`, withheld without one.
fn export_disclosed_row(event: &Event, record: Option<Vec<u8>>) -> ExportEnsembleRowV1 {
    record.map_or(
        ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::NotExported),
        |record| {
            ExportEnsembleRowV1::Disclosed(Box::new(ExportDisclosedEventV1 {
                event_id: event.id,
                entity: event.entity,
                event_type: event.event_type.clone(),
                record,
                causation_id: event.causation_id,
                correlation_id: event.correlation_id,
            }))
        },
    )
}

fn export_ensemble_row_is_disclosable(row: &ExportEnsembleRowV1) -> bool {
    match row {
        ExportEnsembleRowV1::Disclosed(disclosed) => {
            !is_subject_controlled_event_type(&disclosed.event_type)
        }
        ExportEnsembleRowV1::Withheld(_) => true,
    }
}

const fn export_ensemble_withheld_code(reason: ExportEnsembleWithheldV1) -> u64 {
    match reason {
        ExportEnsembleWithheldV1::SubjectControlledType => SUBJECT_CONTROLLED_CODE,
        ExportEnsembleWithheldV1::NotExported => NOT_EXPORTED_CODE,
    }
}

const fn export_ensemble_withheld_of(code: u64) -> ExportEnsembleWithheldV1 {
    if code == SUBJECT_CONTROLLED_CODE {
        ExportEnsembleWithheldV1::SubjectControlledType
    } else {
        ExportEnsembleWithheldV1::NotExported
    }
}

fn write_export_ensemble_row(out: &mut Vec<u8>, position: u64, row: &ExportEnsembleRowV1) {
    match row {
        ExportEnsembleRowV1::Disclosed(disclosed) => {
            write_export_disclosed_row(out, position, disclosed);
        }
        ExportEnsembleRowV1::Withheld(reason) => {
            cbor::array(out, WITHHELD_FIELDS);
            cbor::unsigned(out, WITHHELD_TAG);
            cbor::unsigned(out, position);
            cbor::unsigned(out, export_ensemble_withheld_code(*reason));
        }
    }
}

fn write_export_disclosed_row(out: &mut Vec<u8>, position: u64, row: &ExportDisclosedEventV1) {
    cbor::array(out, DISCLOSED_FIELDS);
    cbor::unsigned(out, DISCLOSED_TAG);
    write_export_id(out, row.event_id.inner());
    write_export_id(out, row.entity.inner());
    cbor::text(out, row.event_type.as_str());
    cbor::bytes(out, &row.record);
    cbor::unsigned(out, position);
    write_export_optional(out, row.causation_id.map(|id| id.inner()), write_export_id);
    write_export_optional(
        out,
        row.correlation_id.map(|id| id.inner()),
        write_export_id,
    );
    cbor::unsigned(out, EVENT_SCHEMA_VERSION);
}

const fn export_withheld_code(reason: ExportWithheldReasonV1) -> u64 {
    match reason {
        ExportWithheldReasonV1::SubjectControlledType => SUBJECT_CONTROLLED_CODE,
        ExportWithheldReasonV1::OtherEntity => OTHER_ENTITY_CODE,
    }
}

const fn export_withheld_reason_of(code: u64) -> ExportWithheldReasonV1 {
    if code == SUBJECT_CONTROLLED_CODE {
        ExportWithheldReasonV1::SubjectControlledType
    } else {
        ExportWithheldReasonV1::OtherEntity
    }
}

fn export_fact_of(
    source: ExportDataSourceV1,
    state_code: u64,
) -> Option<SubjectExportMemberFactV1> {
    let timeline = !matches!(source, ExportDataSourceV1::Revision(_));
    EXPORT_MEMBER_FACTS_V1.into_iter().find(|fact| {
        export_fact_is_timeline(*fact) == timeline
            && export_table_code(
                &EXPORT_ARTIFACT_STATES_V1,
                export_member_state_v1(*fact).state,
            ) == state_code
    })
}

fn write_export_id(out: &mut Vec<u8>, id: Ulid) {
    cbor::bytes(out, &id.to_bytes());
}

fn write_export_optional<T>(
    out: &mut Vec<u8>,
    value: Option<T>,
    write: impl FnOnce(&mut Vec<u8>, T),
) {
    out.extend(value.is_none().then_some(CBOR_NULL));
    if let Some(value) = value {
        write(out, value);
    }
}

fn write_export_include(out: &mut Vec<u8>, include: ExportIncludeV1) {
    let codes: Vec<u64> = [
        (include.events, SubjectExportClassV1::Events),
        (include.revisions, SubjectExportClassV1::Revisions),
        (include.ensemble, SubjectExportClassV1::Ensemble),
    ]
    .into_iter()
    .filter(|(included, _)| *included)
    .map(|(_, class)| export_class_code_v1(class))
    .collect();
    cbor::array(out, codes.len());
    for code in codes {
        cbor::unsigned(out, code);
    }
}

fn write_export_revision_key(out: &mut Vec<u8>, key: GatewayRevisionKeyV1) {
    cbor::unsigned(out, u64::from(key.kind().code()));
    cbor::bytes(out, &key.resource_id());
    cbor::unsigned(out, key.revision().get());
}

fn write_export_source_key(out: &mut Vec<u8>, source: ExportDataSourceV1) {
    match source {
        ExportDataSourceV1::Timeline(timeline, first)
        | ExportDataSourceV1::Ensemble(timeline, first) => {
            cbor::array(out, 2);
            write_export_id(out, timeline.inner());
            cbor::unsigned(out, first);
        }
        ExportDataSourceV1::Revision(key) => {
            cbor::array(out, 3);
            write_export_revision_key(out, key);
        }
    }
}

fn write_export_cut(out: &mut Vec<u8>, claim: &ExportClaimV3) {
    cbor::array(out, claim.timelines.len());
    for timeline in &claim.timelines {
        write_export_claim_timeline(out, timeline);
    }
    cbor::array(out, claim.revisions.len());
    for revision in &claim.revisions {
        cbor::array(out, 4);
        write_export_revision_key(out, revision.key);
        cbor::boolean(out, revision.available_at_creation);
    }
}

fn write_export_claim_timeline(out: &mut Vec<u8>, timeline: &ExportClaimTimelineV1) {
    cbor::array(out, CLAIM_TIMELINE_FIELDS);
    write_export_id(out, timeline.timeline_id.inner());
    cbor::unsigned(out, timeline.local_head);
    cbor::boolean(out, timeline.available_at_creation);
    cbor::array(out, timeline.later_parts.len());
    for first in &timeline.later_parts {
        cbor::unsigned(out, *first);
    }
}

fn write_export_event_id(out: &mut Vec<u8>, id: EventId) {
    write_export_id(out, id.inner());
}

fn write_export_position(out: &mut Vec<u8>, position: ExportPositionV1) {
    cbor::array(out, POSITION_FIELDS);
    match position {
        ExportPositionV1::Timeline(part) => {
            write_export_part_position(out, TIMELINE_SECTION, part);
        }
        ExportPositionV1::Revision(key) => {
            cbor::unsigned(out, REVISION_SECTION);
            write_export_revision_key(out, key);
        }
        ExportPositionV1::Root(part) => write_export_part_position(out, ROOT_SECTION, part),
    }
}

fn write_export_part_position(out: &mut Vec<u8>, section: u64, part: ExportPartPositionV1) {
    cbor::unsigned(out, section);
    write_export_id(out, part.timeline_id.inner());
    cbor::unsigned(out, part.first_local_seq);
    write_export_optional(out, part.local_head, cbor::unsigned);
}

fn write_export_series(out: &mut Vec<u8>, series: &ExportSeriesV1) {
    cbor::array(out, SERIES_FIELDS);
    write_export_optional(out, series.series_id, write_export_event_id);
    cbor::unsigned(out, series.volume);
    write_export_optional(out, series.previous_export_id, write_export_event_id);
    write_export_optional(out, series.start, write_export_position);
    write_export_optional(out, series.next, write_export_position);
}

fn write_export_mode(out: &mut Vec<u8>, mode: &GatewayModeBindingRecordV1) {
    cbor::array(out, 3);
    cbor::text(out, mode.profile().profile_id());
    cbor::bytes(out, &mode.profile().profile_digest());
    cbor::unsigned(out, mode.binding_epoch().get());
}

fn write_export_row(out: &mut Vec<u8>, position: u64, row: &ExportEventRowV1) {
    match row {
        ExportEventRowV1::Kept(kept) => write_export_kept_row(out, position, kept),
        ExportEventRowV1::Withheld(reason) => {
            cbor::array(out, WITHHELD_FIELDS);
            cbor::unsigned(out, WITHHELD_TAG);
            cbor::unsigned(out, position);
            cbor::unsigned(out, export_withheld_code(*reason));
        }
    }
}

fn write_export_kept_row(out: &mut Vec<u8>, position: u64, kept: &ExportKeptEventV1) {
    cbor::array(out, KEPT_FIELDS);
    cbor::unsigned(out, KEPT_TAG);
    write_export_id(out, kept.event_id.inner());
    write_export_id(out, kept.entity.inner());
    cbor::text(out, kept.event_type.as_str());
    cbor::bytes(out, &kept.payload);
    cbor::bytes(out, &kept.payload_hash);
    cbor::unsigned(out, position);
    write_export_optional(out, kept.causation_id.map(|id| id.inner()), write_export_id);
    write_export_optional(
        out,
        kept.correlation_id.map(|id| id.inner()),
        write_export_id,
    );
    cbor::unsigned(out, EVENT_SCHEMA_VERSION);
    let signed = kept.signed.as_ref();
    write_export_optional(out, signed, |out, signed| {
        cbor::bytes(out, &signed.signature);
    });
    write_export_optional(out, signed, |out, signed| {
        write_export_identity(out, &signed.identity);
    });
    write_export_optional(out, signed, write_export_context);
}

fn write_export_identity(out: &mut Vec<u8>, identity: &KeyIdentityV1) {
    cbor::array(out, 3);
    cbor::text(out, identity.owner_id.as_str());
    cbor::unsigned(out, u64::from(identity.role.code()));
    cbor::unsigned(out, identity.epoch);
}

fn write_export_context(out: &mut Vec<u8>, signed: &ExportSignedContextV1) {
    cbor::array(out, 3);
    write_export_id(out, signed.origin_timeline_id.inner());
    cbor::unsigned(out, signed.origin_logical_seq);
    cbor::unsigned(out, signed.wall_time_micros);
}

fn write_export_evaluator_row(out: &mut Vec<u8>, row: ExportEvaluatorRowV1) {
    cbor::array(out, EVALUATOR_ROW_FIELDS);
    cbor::unsigned(
        out,
        export_table_code(&EXPORT_ARTIFACT_CLASSES_V1, row.artifact_class),
    );
    cbor::unsigned(out, u64::from(row.data_class));
    cbor::unsigned(
        out,
        export_table_code(&EXPORT_TRANSITION_RULES_V1, row.transition_rule),
    );
    cbor::unsigned(out, export_claim_code_v1(row.current_claim));
    cbor::unsigned(
        out,
        export_table_code(&EXPORT_ARTIFACT_STATES_V1, row.state),
    );
}

fn write_export_manifest_row(
    out: &mut Vec<u8>,
    row: &ExportManifestRowV1,
    evaluated: ExportMemberEvaluationV1,
) {
    cbor::unsigned(
        out,
        export_class_code_v1(export_source_class_v1(row.source)),
    );
    write_export_source_key(out, row.source);
    cbor::bytes(out, &export_member_ref_v1(row.source));
    cbor::unsigned(out, export_state_code_v1(evaluated.state));
    cbor::unsigned(out, export_claim_code_v1(evaluated.replay_claim));
    cbor::unsigned(
        out,
        export_table_code(&EXPORT_OPTIONALITIES_V1, ArtifactOptionalityV1::Required),
    );
    write_export_optional(out, row.content, |out, content| {
        cbor::bytes(out, &content.digest);
    });
    write_export_optional(out, row.content, |out, content| {
        cbor::unsigned(out, content.byte_size);
    });
    write_export_evaluator_row(out, export_row_evaluator(row));
}

fn export_accepts<T>(
    value: T,
    original: &[u8],
    encoded: Result<Vec<u8>, SubjectExportErrorV1>,
) -> Result<T, SubjectExportErrorV1> {
    encoded
        .is_ok_and(|bytes| bytes == original)
        .then_some(value)
        .ok_or(SubjectExportErrorV1::Corrupt)
}

fn read_export_claim_timeline(reader: &mut ExportReaderV1<'_>) -> ExportClaimTimelineV1 {
    reader.export_count(CLAIM_TIMELINE_FIELDS);
    ExportClaimTimelineV1 {
        timeline_id: TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed())),
        local_head: reader.export_uint(),
        available_at_creation: reader.export_bool(),
        later_parts: reader.export_list(MAX_EXPORT_DATA_MEMBERS_V1, ExportReaderV1::export_uint),
    }
}

fn read_export_claim_revision(reader: &mut ExportReaderV1<'_>) -> ExportClaimRevisionV1 {
    reader.export_count(4);
    ExportClaimRevisionV1 {
        key: read_export_revision_key(reader),
        available_at_creation: reader.export_bool(),
    }
}

fn read_export_event_id(reader: &mut ExportReaderV1<'_>) -> EventId {
    EventId::from_ulid(Ulid::from_bytes(reader.export_fixed()))
}

fn read_export_position(reader: &mut ExportReaderV1<'_>) -> ExportPositionV1 {
    reader.export_count(POSITION_FIELDS);
    match reader.export_uint() {
        REVISION_SECTION => ExportPositionV1::Revision(read_export_revision_key(reader)),
        ROOT_SECTION => ExportPositionV1::Root(read_export_part_position(reader)),
        // Any other code re-encodes to other bytes, which refuses the record.
        _ => ExportPositionV1::Timeline(read_export_part_position(reader)),
    }
}

fn read_export_part_position(reader: &mut ExportReaderV1<'_>) -> ExportPartPositionV1 {
    ExportPartPositionV1 {
        timeline_id: TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed())),
        first_local_seq: reader.export_uint(),
        local_head: reader.export_optional(ExportReaderV1::export_uint),
    }
}

fn read_export_series(reader: &mut ExportReaderV1<'_>) -> ExportSeriesV1 {
    reader.export_count(SERIES_FIELDS);
    ExportSeriesV1 {
        series_id: reader.export_optional(read_export_event_id),
        volume: reader.export_uint(),
        previous_export_id: reader.export_optional(read_export_event_id),
        start: reader.export_optional(read_export_position),
        next: reader.export_optional(read_export_position),
    }
}

fn read_export_include(reader: &mut ExportReaderV1<'_>) -> ExportIncludeV1 {
    let codes = reader.export_list(3, ExportReaderV1::export_uint);
    ExportIncludeV1 {
        events: codes.contains(&export_class_code_v1(SubjectExportClassV1::Events)),
        revisions: codes.contains(&export_class_code_v1(SubjectExportClassV1::Revisions)),
        ensemble: codes.contains(&export_class_code_v1(SubjectExportClassV1::Ensemble)),
    }
}

fn read_export_revision_key(reader: &mut ExportReaderV1<'_>) -> GatewayRevisionKeyV1 {
    let kind = u8::try_from(reader.export_uint())
        .ok()
        .and_then(|code| GatewayRevisionKindV1::from_code(code).ok())
        .unwrap_or(GatewayRevisionKindV1::Preference);
    let resource_id = reader.export_fixed();
    GatewayRevisionKeyV1::new(kind, resource_id, reader.export_nonzero())
}

fn read_export_mode(reader: &mut ExportReaderV1<'_>) -> Option<GatewayModeBindingRecordV1> {
    reader.export_count(3);
    let profile_id = reader.export_text();
    let profile_digest = reader.export_fixed();
    let binding_epoch = reader.export_nonzero();
    GatewayModeProfileRefV1::try_new(profile_id, profile_digest)
        .ok()
        .map(|profile| GatewayModeBindingRecordV1::new(profile, binding_epoch))
}

fn read_export_events_member(
    reader: &mut ExportReaderV1<'_>,
    actor: EntityId,
) -> ExportEventsMemberV1 {
    reader.export_count(EVENTS_FIELDS);
    reader.export_text();
    reader.export_uint();
    let timeline_id = TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let owner = reader.export_optional(ExportReaderV1::export_fixed::<16>);
    let parent = reader.export_optional(ExportReaderV1::export_fixed::<16>);
    let fork_seq = reader.export_optional(ExportReaderV1::export_uint);
    let local_head = reader.export_uint();
    let first_local_seq = reader.export_uint();
    let rows = reader.export_list(usize::MAX, read_export_row);
    let fork = parent
        .zip(fork_seq)
        .map(|(parent, fork_seq)| ExportForkPointV1 {
            parent: TimelineId::from_ulid(Ulid::from_bytes(parent)),
            fork_seq,
        });
    ExportEventsMemberV1 {
        timeline_id,
        actor_owned: owner == Some(actor.inner().to_bytes()),
        fork,
        local_head,
        first_local_seq,
        rows,
    }
}

fn read_export_ensemble_member(reader: &mut ExportReaderV1<'_>) -> ExportEnsembleMemberV1 {
    reader.export_count(EVENTS_FIELDS);
    reader.export_text();
    reader.export_uint();
    let timeline_id = TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    reader.export_fixed::<16>();
    reader.export_null();
    reader.export_null();
    let local_head = reader.export_uint();
    let first_local_seq = reader.export_uint();
    let rows = reader.export_list(usize::MAX, read_export_ensemble_row);
    ExportEnsembleMemberV1 {
        timeline_id,
        local_head,
        first_local_seq,
        rows,
    }
}

fn read_export_ensemble_row(reader: &mut ExportReaderV1<'_>) -> ExportEnsembleRowV1 {
    reader.export_count(DISCLOSED_FIELDS);
    if reader.export_uint() == DISCLOSED_TAG {
        ExportEnsembleRowV1::Disclosed(Box::new(read_export_disclosed(reader)))
    } else {
        reader.export_uint();
        ExportEnsembleRowV1::Withheld(export_ensemble_withheld_of(reader.export_uint()))
    }
}

fn read_export_disclosed(reader: &mut ExportReaderV1<'_>) -> ExportDisclosedEventV1 {
    let event_id = EventId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let entity = EntityId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let event_type = Kind::new(reader.export_text());
    let record = reader.export_bytes().to_vec();
    reader.export_uint();
    let causation_id = reader
        .export_optional(ExportReaderV1::export_fixed::<16>)
        .map(|id| EventId::from_ulid(Ulid::from_bytes(id)));
    let correlation_id = reader
        .export_optional(ExportReaderV1::export_fixed::<16>)
        .map(|id| CorrelationId::from_ulid(Ulid::from_bytes(id)));
    reader.export_uint();
    ExportDisclosedEventV1 {
        event_id,
        entity,
        event_type,
        record,
        causation_id,
        correlation_id,
    }
}

fn read_export_row(reader: &mut ExportReaderV1<'_>) -> ExportEventRowV1 {
    reader.export_count(KEPT_FIELDS);
    if reader.export_uint() == KEPT_TAG {
        ExportEventRowV1::Kept(Box::new(read_export_kept(reader)))
    } else {
        reader.export_uint();
        ExportEventRowV1::Withheld(export_withheld_reason_of(reader.export_uint()))
    }
}

fn read_export_kept(reader: &mut ExportReaderV1<'_>) -> ExportKeptEventV1 {
    let event_id = EventId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let entity = EntityId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let event_type = Kind::new(reader.export_text());
    let payload = reader.export_bytes().to_vec();
    let payload_hash = reader.export_fixed();
    reader.export_uint();
    let causation_id = reader
        .export_optional(ExportReaderV1::export_fixed::<16>)
        .map(|id| EventId::from_ulid(Ulid::from_bytes(id)));
    let correlation_id = reader
        .export_optional(ExportReaderV1::export_fixed::<16>)
        .map(|id| CorrelationId::from_ulid(Ulid::from_bytes(id)));
    reader.export_uint();
    let signature = reader.export_optional(ExportReaderV1::export_fixed::<64>);
    let identity = reader.export_optional(read_export_identity).flatten();
    let context = reader.export_optional(read_export_context);
    let signed = signature.zip(identity).zip(context).map(
        |((signature, identity), (origin_timeline_id, origin_logical_seq, wall_time_micros))| {
            ExportSignedContextV1 {
                signature,
                identity,
                origin_timeline_id,
                origin_logical_seq,
                wall_time_micros,
            }
        },
    );
    ExportKeptEventV1 {
        event_id,
        entity,
        event_type,
        payload,
        payload_hash,
        causation_id,
        correlation_id,
        signed,
    }
}

fn read_export_identity(reader: &mut ExportReaderV1<'_>) -> Option<KeyIdentityV1> {
    reader.export_count(3);
    let owner = OwnerIdV1::new(reader.export_text()).ok();
    let role = u8::try_from(reader.export_uint())
        .ok()
        .and_then(|code| KeyRoleV1::from_code(code).ok());
    let epoch = reader.export_uint();
    owner
        .zip(role)
        .map(|(owner, role)| KeyIdentityV1::from_parts(owner, role, epoch))
}

fn read_export_context(reader: &mut ExportReaderV1<'_>) -> (TimelineId, u64, u64) {
    reader.export_count(3);
    (
        TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed())),
        reader.export_uint(),
        reader.export_uint(),
    )
}

fn read_export_revision_member(reader: &mut ExportReaderV1<'_>) -> ExportRevisionMemberV1 {
    reader.export_count(REVISION_FIELDS);
    reader.export_text();
    reader.export_uint();
    let key = read_export_revision_key(reader);
    let subject = EntityId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let digest = reader.export_optional(ExportReaderV1::export_fixed::<32>);
    let content = reader.export_optional(|reader| Zeroizing::new(reader.export_bytes().to_vec()));
    let mode = reader.export_optional(read_export_mode).flatten();
    ExportRevisionMemberV1 {
        key,
        subject,
        present: digest
            .zip(content)
            .zip(mode)
            .map(|((digest, content), mode)| ExportRevisionContentV1 {
                digest,
                content,
                mode,
            }),
    }
}

/// The nine items of a manifest row after its class code.
fn read_export_manifest_row_items(
    reader: &mut ExportReaderV1<'_>,
    class_code: u64,
) -> Option<ExportManifestRowV1> {
    let source = read_export_source(reader, class_code);
    reader.export_fixed::<32>();
    reader.export_uint();
    reader.export_uint();
    reader.export_uint();
    let digest = reader.export_optional(ExportReaderV1::export_fixed::<32>);
    let byte_size = reader.export_optional(ExportReaderV1::export_uint);
    let state_code = read_export_evaluator_row(reader);
    let content = digest
        .zip(byte_size)
        .map(|(digest, byte_size)| ExportMemberContentV1 { digest, byte_size });
    export_fact_of(source, state_code).map(|fact| ExportManifestRowV1 {
        source,
        fact,
        content,
    })
}

/// Read one evaluator row and give its state code.
fn read_export_evaluator_row(reader: &mut ExportReaderV1<'_>) -> u64 {
    reader.export_count(EVALUATOR_ROW_FIELDS);
    reader.export_uint();
    reader.export_uint();
    reader.export_uint();
    reader.export_uint();
    reader.export_uint()
}

fn read_export_source(reader: &mut ExportReaderV1<'_>, class_code: u64) -> ExportDataSourceV1 {
    reader.export_count(3);
    if class_code == export_class_code_v1(SubjectExportClassV1::Revisions) {
        ExportDataSourceV1::Revision(read_export_revision_key(reader))
    } else {
        read_export_timeline_source(reader, class_code)
    }
}

/// The source of a row that is one Timeline.
fn read_export_timeline_source(
    reader: &mut ExportReaderV1<'_>,
    class_code: u64,
) -> ExportDataSourceV1 {
    let timeline = TimelineId::from_ulid(Ulid::from_bytes(reader.export_fixed()));
    let first = reader.export_uint();
    if class_code == export_class_code_v1(SubjectExportClassV1::Ensemble) {
        ExportDataSourceV1::Ensemble(timeline, first)
    } else {
        ExportDataSourceV1::Timeline(timeline, first)
    }
}

/// A reader of the definite-length CBOR items the records use.
///
/// A malformed item reads as a default, and the decoder refuses the record
/// because the default does not re-encode to the input bytes. A malformed
/// head, an over-bound length or count, and a byte string of the wrong
/// fixed length also exhaust the reader. Every length and count is bounded
/// by the remaining input, and a list stops reading once the input is
/// exhausted, so each list item consumes at least one input byte: no list
/// allocates more items than the input holds bytes.
struct ExportReaderV1<'a> {
    rest: &'a [u8],
}

impl<'a> ExportReaderV1<'a> {
    /// A reader over `bytes`, or over nothing when they exceed `maximum`.
    const fn export_over(bytes: &'a [u8], maximum: usize) -> Self {
        let rest: &'a [u8] = if bytes.len() <= maximum { bytes } else { &[] };
        Self { rest }
    }

    /// The argument of the next head of major type `major`, or 0.
    fn export_head(&mut self, major: u8) -> u64 {
        let input: &'a [u8] = self.rest;
        let parsed = input
            .split_first()
            .filter(|(initial, _)| *initial >> 5 == major)
            .and_then(|(initial, rest)| export_head_argument(*initial & 0x1f, rest));
        let (argument, rest) = parsed.unwrap_or((0, &[]));
        self.rest = rest;
        argument
    }

    fn export_uint(&mut self) -> u64 {
        self.export_head(CBOR_UNSIGNED)
    }

    fn export_nonzero(&mut self) -> NonZeroU64 {
        NonZeroU64::new(self.export_uint()).unwrap_or(NonZeroU64::MIN)
    }

    /// The next length of major type `major`, or 0 with the reader exhausted
    /// when it passes `maximum` or the remaining input.
    fn export_length(&mut self, major: u8, maximum: usize) -> usize {
        let length = usize::try_from(self.export_head(major));
        let bound = maximum.min(self.rest.len());
        let length = length.ok().filter(|length| *length <= bound);
        if length.is_none() {
            self.rest = &[];
        }
        length.unwrap_or(0)
    }

    fn export_count(&mut self, maximum: usize) -> usize {
        self.export_length(CBOR_ARRAY, maximum)
    }

    fn export_take(&mut self, major: u8, maximum: usize) -> &'a [u8] {
        let length = self.export_length(major, maximum);
        let input: &'a [u8] = self.rest;
        let (taken, rest) = input.split_at(length);
        self.rest = rest;
        taken
    }

    fn export_bytes(&mut self) -> &'a [u8] {
        self.export_take(CBOR_BYTES, usize::MAX)
    }

    /// A byte string of exactly `N` bytes, or zeros with the reader exhausted.
    fn export_fixed<const N: usize>(&mut self) -> [u8; N] {
        let fixed = <[u8; N]>::try_from(self.export_take(CBOR_BYTES, N));
        if fixed.is_err() {
            self.rest = &[];
        }
        fixed.unwrap_or([0; N])
    }

    fn export_text(&mut self) -> &'a str {
        std::str::from_utf8(self.export_take(CBOR_TEXT, usize::MAX)).unwrap_or_default()
    }

    fn export_bool(&mut self) -> bool {
        let input: &'a [u8] = self.rest;
        let (first, rest) = input.split_first().unwrap_or((&CBOR_FALSE, &[]));
        self.rest = rest;
        *first == CBOR_TRUE
    }

    /// Consume the next item when it is a null.
    const fn export_null(&mut self) -> bool {
        if let [CBOR_NULL, rest @ ..] = self.rest {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn export_optional<T>(&mut self, read: impl FnOnce(&mut Self) -> T) -> Option<T> {
        (!self.export_null()).then(|| read(self))
    }

    /// At most `count` items, reading none once the input is exhausted.
    ///
    /// The vector grows with the items read, never with the stated count.
    fn export_list<T>(&mut self, maximum: usize, mut read: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let count = self.export_count(maximum);
        let mut items = Vec::new();
        for _ in 0..count {
            if self.rest.is_empty() {
                break;
            }
            items.push(read(self));
        }
        items
    }
}

/// A head's argument from its additional information and the bytes after it.
fn export_head_argument(info: u8, rest: &[u8]) -> Option<(u64, &[u8])> {
    match info {
        0..=23 => Some((u64::from(info), rest)),
        24..=27 => rest
            .split_at_checked(1 << (info - 24))
            .map(|(argument, rest)| (export_big_endian(argument), rest)),
        _ => None,
    }
}

fn export_big_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |value, byte| (value << 8) + u64::from(*byte))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
