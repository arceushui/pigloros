//! Shared machinery of the ADR-062 Revision 8 execution steps.
//!
//! [`crate::recorded_replay`] and `profile_recomputation` of the experiment host
//! share one result shape, one refusal vocabulary, one `VRR1` sealing path and
//! one digest scheme. It is the accepted `RecordedReplay` digest scheme, not
//! the `pos-conformance` `AuthoritativeFixture` / EV1 scheme.
//!
//! Each digest is BLAKE3 over a domain string, a zero byte and the listed
//! fields; integers are big endian:
//!
//! | Field | Domain | Fields |
//! |---|---|---|
//! | Event identity | `PiglorOS.RecordedReplayEventIdentity.v1` | Event id bytes, entity id bytes, Event type |
//! | Event schema | `PiglorOS.RecordedReplayEventSchema.v1` | Event type, zero byte, schema version (`u32`) |
//! | Checkpoint | `PiglorOS.RecordedReplayCheckpoint.v1` | canonical CBOR of the Projection Snapshot |
//! | Authoritative result | `PiglorOS.RecordedReplayResult.v1` | the Event count (`u64`), then per Event in Timeline Order: Timeline id, sequence (`u64`), identity digest, schema digest, BLAKE3 of the payload; then the checkpoint count (`u64`) and per checkpoint: Timeline id, Fold Cursor, tick (`u64`), digest, size (`u64`); then the typed-failure count (`u64`) and per typed failure in coordinate order: Timeline id, Fold Cursor (`u64`), tick (`u64`), scheduler position (`u32`), Driver id length (`u64`), Driver id UTF-8 bytes, output ordinal (`u32`), the outcome tag (one byte: 0 output, 1 typed failure), the canonical byte length (`u64`), the canonical bytes (for a host failure, the code `u16` then the sub-code `u16`) |
//! | Provenance | `PiglorOS.RecordedReplayProvenance.v1` | canonical request digest, the primary closure member's artifact digest (32 zero bytes if absent), BLAKE3 of the licence member (32 zero bytes if absent or empty) |
//!
//! Every Event and the one Projection checkpoint have tick 0. The checkpoint
//! is keyed by the stream's Timeline id (for `RecordedReplay`, the export's
//! Timeline id) and the Fold Cursor of the last Event (0 when there is
//! none); its size is the canonical CBOR length. Every Driver output a
//! built stream carries is a typed failure. A `RecordedReplay` stream has
//! none, so its typed-failure count is 0. The scheme is recorded on the
//! wiki page `ADR-062_R8_Recorded_Replay_Digests`, sections 2 and 6.
//!
//! # Closure binding
//!
//! The closure members are bound to the
//! request's `artifact_closure_digest`. The composition, accepted in section
//! 4 of the note, is BLAKE3 over `PiglorOS.RecordedReplayClosure.v1`, a zero
//! byte, the member count (`u64`, always 2) and then each member in role
//! order as its one-byte role and its 32-byte artifact digest:
//!
//! | Role | Member | Artifact digest |
//! |---|---|---|
//! | 1 | exported Timeline (`RecordedReplay`) | the export's ADR-060 artifact digest |
//! | 2 | recomputation subject (`ProfileRecomputation`, `CrossProfileConformance`, `LiveUnverified`) | the subject's artifact digest |
//! | 3 | licence | BLAKE3 of the licence member bytes |
//!
//! The execution member is exactly one of roles 1 and 2: the two are never
//! both present, and the same digest under different roles gives different
//! closures. A present but empty licence counts as absent: it is refused at
//! closure presence (`ClosureIncomplete`) and never hashed. The composition
//! is recorded on the wiki note `ADR-062_R8_Recorded_Replay_Digests`,
//! section 4.
//!
//! A complete member set whose composition is not the request's digest is
//! refused at `artifact_closure` with `DigestMismatch` (`InvalidManifest`),
//! unless the preflight reports an earlier coordinate first: the preflight
//! is run with `Incomplete` closure evidence, and its `ClosureIncomplete` is
//! replaced by the mismatch.

use std::collections::{BTreeMap, HashMap};

use crate::{
    preflight_verification_v1, ArtifactClosureStatusV1, DivergenceReportV1, ReplayClaimV1,
    ReproducibilityClassV1, SafeErrorCodeV1, TrustPolicySnapshotV1, TrustSignatureStatusV1,
    VerificationErrorV1, VerificationOutcomeV1, VerificationPreflightCoordinateV1,
    VerificationPreflightErrorV1, VerificationPreflightEvidenceV1, VerificationPreflightInputV1,
    VerificationPreflightResultV1, VerificationResultV1, PLUGIN_OPERATOR_ROLE_V1,
};
use pos_core::{AuthorityErrorV1, CoreError, Event, StateRegistry, TimelineId, TimelineMeta};
use pos_state::ProjectionRegistry;

use crate::authoritative_comparison::{
    first_divergence_v1, result_divergence_v1, AuthoritativeStreamV1, CheckpointDigestV1,
    ComparedEventV1, DivergenceContextV1, TickBoundaryCoordinateV1, TimelinePositionV1,
};

const EVENT_IDENTITY_DOMAIN_V1: &[u8] = b"PiglorOS.RecordedReplayEventIdentity.v1";
const EVENT_SCHEMA_DOMAIN_V1: &[u8] = b"PiglorOS.RecordedReplayEventSchema.v1";
const CHECKPOINT_DOMAIN_V1: &[u8] = b"PiglorOS.RecordedReplayCheckpoint.v1";
const AUTHORITATIVE_RESULT_DOMAIN_V1: &[u8] = b"PiglorOS.RecordedReplayResult.v1";
const PROVENANCE_DOMAIN_V1: &[u8] = b"PiglorOS.RecordedReplayProvenance.v1";
const CLOSURE_DOMAIN_V1: &[u8] = b"PiglorOS.RecordedReplayClosure.v1";
const EXPORTED_TIMELINE_ROLE_V1: u8 = 1;
const RECOMPUTATION_SUBJECT_ROLE_V1: u8 = 2;
const LICENCE_ROLE_V1: u8 = 3;

/// The `artifact_closure_digest` of a `RecordedReplay` closure: the exported
/// Timeline's ADR-060 artifact digest and the licence member bytes, composed
/// as the module documentation states.
#[must_use]
pub fn recorded_replay_closure_digest_v1(export_digest: [u8; 32], licence: &[u8]) -> [u8; 32] {
    closure_digest(EXPORTED_TIMELINE_ROLE_V1, export_digest, licence)
}

/// The `artifact_closure_digest` of a recomputation closure: the frozen
/// subject's artifact digest and the licence member bytes, composed as the
/// module documentation states.
#[must_use]
pub fn recomputation_closure_digest_v1(subject_digest: [u8; 32], licence: &[u8]) -> [u8; 32] {
    closure_digest(RECOMPUTATION_SUBJECT_ROLE_V1, subject_digest, licence)
}

fn closure_digest(role: u8, primary: [u8; 32], licence: &[u8]) -> [u8; 32] {
    let mut digest = domain_hasher(CLOSURE_DOMAIN_V1);
    digest.update(&2_u64.to_be_bytes());
    digest.update(&[role]);
    digest.update(&primary);
    digest.update(&[LICENCE_ROLE_V1]);
    digest.update(blake3::hash(licence).as_bytes());
    *digest.finalize().as_bytes()
}

/// The ADR-058 preflight trust-signature evidence of `snapshot`.
///
/// `Valid` only when the TPS1 operator signature authenticates through
/// [`TrustPolicySnapshotV1::verify_operator_signature_v1`] under the host's
/// release-pinned `operator_key` and the deployment-operator role; any
/// authentication failure is `Invalid`, which the preflight refuses with
/// `SignatureInvalid` at `trust_signature`. The key is the host's own pinned
/// input, never one of the snapshot's `trust_roots`.
#[must_use]
pub fn trust_signature_evidence_v1(
    snapshot: &TrustPolicySnapshotV1,
    operator_key: &[u8; 32],
) -> TrustSignatureStatusV1 {
    snapshot
        .verify_operator_signature_v1(operator_key, PLUGIN_OPERATOR_ROLE_V1)
        .map_or(TrustSignatureStatusV1::Invalid, |()| {
            TrustSignatureStatusV1::Valid
        })
}

/// The result of one verification execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationExecutionOutcomeV1 {
    /// The sealed `VRR1`, validated by the pos-conformance codec.
    pub result: VerificationResultV1,
    /// The `DVR1` whose digest the result carries, when it diverged.
    pub divergence: Option<DivergenceReportV1>,
}

/// One closed refusal before or during execution.
#[derive(Clone, Copy)]
pub struct Refusal {
    pub(crate) outcome: VerificationOutcomeV1,
    pub(crate) replay_claim: ReplayClaimV1,
    pub(crate) code: SafeErrorCodeV1,
    pub(crate) coordinate: Option<VerificationPreflightCoordinateV1>,
}

/// The preflight's closure refusal, reported when a closure member is missing.
const CLOSURE_INCOMPLETE: Refusal = Refusal {
    outcome: VerificationOutcomeV1::UnverifiableArtifactsMissing,
    replay_claim: ReplayClaimV1::UnverifiableArtifactsMissing,
    code: SafeErrorCodeV1::ClosureIncomplete,
    coordinate: Some(VerificationPreflightCoordinateV1::ArtifactClosure),
};

/// The claim an `UnverifiableArtifactsMissing` result reports: a
/// `StructuralOnly` claim stays distinct, every other claim is missing.
const fn missing_claim(claim: ReplayClaimV1) -> ReplayClaimV1 {
    match claim {
        ReplayClaimV1::StructuralOnly => ReplayClaimV1::StructuralOnly,
        ReplayClaimV1::Exact
        | ReplayClaimV1::ExactAuthoritativeWithRedactedViews
        | ReplayClaimV1::UnverifiableArtifactsMissing
        | ReplayClaimV1::IncompatibleProfile => ReplayClaimV1::UnverifiableArtifactsMissing,
    }
}

/// An `UnverifiableArtifactsMissing` refusal at `replay_claim`.
pub(crate) const fn missing(claim: ReplayClaimV1) -> Refusal {
    Refusal {
        outcome: VerificationOutcomeV1::UnverifiableArtifactsMissing,
        replay_claim: missing_claim(claim),
        code: SafeErrorCodeV1::ProvenanceMissing,
        coordinate: Some(VerificationPreflightCoordinateV1::ReplayClaim),
    }
}

/// An `IncompatibleProfile` refusal.
#[must_use]
pub const fn incompatible(
    code: SafeErrorCodeV1,
    coordinate: VerificationPreflightCoordinateV1,
) -> Refusal {
    Refusal {
        outcome: VerificationOutcomeV1::IncompatibleProfile,
        replay_claim: ReplayClaimV1::IncompatibleProfile,
        code,
        coordinate: Some(coordinate),
    }
}

/// A `ResourceLimitExceeded` refusal; the manifest `resource_limit` counts
/// Events.
#[must_use]
pub const fn resource_limit_exceeded(claim: ReplayClaimV1) -> Refusal {
    Refusal {
        outcome: VerificationOutcomeV1::ResourceLimitExceeded,
        replay_claim: claim,
        code: SafeErrorCodeV1::ResourceLimitExceeded,
        coordinate: None,
    }
}

/// Map the preflight's first error to a refusal. A closure or provenance
/// error is `UnverifiableArtifactsMissing`, a profile error is
/// `IncompatibleProfile`, and every other code is `InvalidManifest`.
pub(crate) const fn preflight_refusal(
    error: VerificationPreflightErrorV1,
    declared_claim: ReplayClaimV1,
) -> Refusal {
    let (outcome, replay_claim) = match error.code() {
        SafeErrorCodeV1::ClosureIncomplete | SafeErrorCodeV1::ProvenanceMissing => (
            VerificationOutcomeV1::UnverifiableArtifactsMissing,
            missing_claim(declared_claim),
        ),
        SafeErrorCodeV1::ProfileUnsupported | SafeErrorCodeV1::ProfileClassMismatch => (
            VerificationOutcomeV1::IncompatibleProfile,
            ReplayClaimV1::IncompatibleProfile,
        ),
        SafeErrorCodeV1::InvalidEncoding
        | SafeErrorCodeV1::UnsupportedVersion
        | SafeErrorCodeV1::FieldOutOfBounds
        | SafeErrorCodeV1::NonCanonicalOrder
        | SafeErrorCodeV1::DigestMismatch
        | SafeErrorCodeV1::SignatureInvalid
        | SafeErrorCodeV1::TrustRootUnknown
        | SafeErrorCodeV1::TrustSnapshotRollback
        | SafeErrorCodeV1::ArtifactRevoked
        // The preflight never reports a resource limit; it is listed so that
        // a new safe error code fails to compile here.
        | SafeErrorCodeV1::ResourceLimitExceeded => {
            (VerificationOutcomeV1::InvalidManifest, declared_claim)
        }
    };
    Refusal {
        outcome,
        replay_claim,
        code: error.code(),
        coordinate: Some(error.coordinate()),
    }
}

/// Run the unchanged preflight with `Incomplete` closure evidence and
/// return its refusal; used when a closure member is missing. There is no
/// licence coordinate (ADR-062 Revision 8, Q5).
#[must_use]
pub fn refuse_incomplete_closure(preflight: VerificationPreflightInputV1<'_>) -> Refusal {
    let declared_claim = preflight.manifest.replay_claim;
    let preflight = VerificationPreflightInputV1 {
        evidence: VerificationPreflightEvidenceV1 {
            artifact_closure: ArtifactClosureStatusV1::Incomplete,
            ..preflight.evidence
        },
        ..preflight
    };
    // An incomplete closure always fails the preflight, at the latest with
    // `ClosureIncomplete` at `artifact_closure`.
    preflight_verification_v1(&preflight)
        .err()
        .map_or(CLOSURE_INCOMPLETE, |error| {
            preflight_refusal(error, declared_claim)
        })
}

/// Run the preflight for a complete member set composing `closure_digest`.
///
/// When it is not the request's `artifact_closure_digest`, the set is refused
/// at `artifact_closure` with `DigestMismatch`, after any error the preflight
/// reports at an earlier coordinate.
///
/// # Errors
/// Returns the closed refusal of the preflight's first error.
pub fn preflight_bound_closure(
    preflight: &VerificationPreflightInputV1<'_>,
    closure_digest: [u8; 32],
) -> Result<VerificationPreflightResultV1, Refusal> {
    let declared_claim = preflight.manifest.replay_claim;
    if closure_digest == preflight.request.artifact_closure_digest {
        preflight_verification_v1(preflight)
            .map_err(|error| preflight_refusal(error, declared_claim))
    } else {
        // The ordering is the preflight's own, not this function's: the
        // unchanged preflight runs with `Incomplete` closure evidence, so any
        // error at a coordinate it checks before `artifact_closure` is its
        // first error, and only its `ClosureIncomplete` becomes the mismatch.
        // `closure_members_that_do_not_compose_the_request_digest_are_refused`
        // in `tests/recorded_replay.rs` pins this with a format-version error.
        let refusal = refuse_incomplete_closure(VerificationPreflightInputV1 {
            evidence: preflight.evidence.clone(),
            ..*preflight
        });
        Err(if refusal.code == SafeErrorCodeV1::ClosureIncomplete {
            Refusal {
                outcome: VerificationOutcomeV1::InvalidManifest,
                replay_claim: declared_claim,
                code: SafeErrorCodeV1::DigestMismatch,
                coordinate: Some(VerificationPreflightCoordinateV1::ArtifactClosure),
            }
        } else {
            refusal
        })
    }
}

/// Admit only the listed reproducibility classes; any other class is
/// `IncompatibleProfile` at `profile_class`.
///
/// # Errors
/// Returns the `IncompatibleProfile` refusal when the class is not listed.
pub fn admit_class(
    admitted: VerificationPreflightResultV1,
    classes: &[ReproducibilityClassV1],
) -> Result<VerificationPreflightResultV1, Refusal> {
    if classes.contains(&admitted.reproducibility_class) {
        Ok(admitted)
    } else {
        Err(incompatible(
            SafeErrorCodeV1::ProfileClassMismatch,
            VerificationPreflightCoordinateV1::ProfileClass,
        ))
    }
}

/// The number of Events, saturating at `u64::MAX`.
#[must_use]
pub fn event_count(events: &[Event]) -> u64 {
    u64::try_from(events.len()).unwrap_or(u64::MAX)
}

/// Fold `events` into `projections` from empty State and read its Snapshot.
///
/// The read is under the erasure fence of `timeline` and, when `ancestry` is
/// given, of every Timeline of it.
///
/// # Errors
/// Returns the `UnverifiableArtifactsMissing` refusal when an erasure fence
/// denies the Snapshot read or `ancestry` is not the Timeline's.
pub fn rebuild_projections(
    projections: &mut ProjectionRegistry,
    claim: ReplayClaimV1,
    timeline: TimelineId,
    ancestry: Option<&[TimelineMeta]>,
    events: &[Event],
) -> Result<HashMap<String, StateRegistry>, Refusal> {
    projections.clear_state();
    projections.fold_events(timeline, events);
    fenced_snapshot(projections, timeline, ancestry).map_err(|_| missing(claim))
}

/// Read the Snapshot of the folded `timeline` under its erasure fence and
/// that of every Timeline of `ancestry`, when one is given.
///
/// The ancestry is bound here because clearing the State drops it.
pub(crate) fn fenced_snapshot(
    projections: &mut ProjectionRegistry,
    timeline: TimelineId,
    ancestry: Option<&[TimelineMeta]>,
) -> Result<HashMap<String, StateRegistry>, AuthorityErrorV1> {
    ancestry
        .map_or(Ok(()), |ancestry| {
            projections.bind_fork_ancestry(timeline, ancestry)
        })
        .and_then(|()| projections.state_snapshot(timeline))
}

/// The authoritative stream of `events` and their Projection `snapshot`,
/// addressed by `timeline_id`; `event_id` gives the Event id bytes the
/// identity digest covers.
///
/// # Errors
/// Returns the codec error when the Snapshot cannot be encoded as canonical
/// CBOR.
pub fn authoritative_stream<S: std::hash::BuildHasher>(
    timeline_id: [u8; 16],
    events: &[Event],
    snapshot: &HashMap<String, StateRegistry, S>,
    event_id: impl Fn(&Event) -> [u8; 16],
) -> Result<AuthoritativeStreamV1, CoreError> {
    checkpoint_digest(snapshot).map(|checkpoint| AuthoritativeStreamV1 {
        events: events
            .iter()
            .map(|event| compared_event(timeline_id, event_id(event), event))
            .collect(),
        checkpoints: BTreeMap::from([(checkpoint_coordinate(timeline_id, events), checkpoint)]),
        ..AuthoritativeStreamV1::default()
    })
}

/// The digest of one Projection `snapshot`.
///
/// # Errors
/// Returns the codec error when the Snapshot cannot be encoded as canonical
/// CBOR.
pub(crate) fn checkpoint_digest<S: std::hash::BuildHasher>(
    snapshot: &HashMap<String, StateRegistry, S>,
) -> Result<CheckpointDigestV1, CoreError> {
    pos_crypto::canonical::encode(snapshot).map(|bytes| {
        let bytes = bytes.as_slice();
        let mut digest = domain_hasher(CHECKPOINT_DOMAIN_V1);
        digest.update(bytes);
        CheckpointDigestV1 {
            digest: *digest.finalize().as_bytes(),
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        }
    })
}

/// The coordinate of the one Projection checkpoint of `events`.
pub(crate) fn checkpoint_coordinate(
    timeline_id: [u8; 16],
    events: &[Event],
) -> TickBoundaryCoordinateV1 {
    TickBoundaryCoordinateV1 {
        timeline_id,
        fold_cursor: events.last().map_or(0, |event| event.seq.as_u64()),
        tick: 0,
    }
}

fn compared_event(
    timeline_id: [u8; 16],
    event_id: [u8; 16],
    event: &Event,
) -> (TimelinePositionV1, ComparedEventV1) {
    let position = TimelinePositionV1 {
        timeline_id,
        seq: event.seq.as_u64(),
    };
    let (identity, schema) = event_marks(event_id, event);
    let compared = ComparedEventV1 {
        tick: 0,
        identity,
        schema,
        payload: event.payload.as_slice().to_vec(),
    };
    (position, compared)
}

/// The identity and schema digests of one compared Event.
fn event_marks(event_id: [u8; 16], event: &Event) -> ([u8; 32], [u8; 32]) {
    let event_type = event.event_type.as_str().as_bytes();
    let mut identity = domain_hasher(EVENT_IDENTITY_DOMAIN_V1);
    identity.update(&event_id);
    identity.update(&event.entity.inner().to_bytes());
    identity.update(event_type);
    let mut schema = domain_hasher(EVENT_SCHEMA_DOMAIN_V1);
    schema.update(event_type);
    schema.update(&[0]);
    schema.update(&event.schema_version.as_u32().to_be_bytes());
    (
        *identity.finalize().as_bytes(),
        *schema.finalize().as_bytes(),
    )
}

/// The authoritative result digest, taken one Event at a time.
pub(crate) struct ResultDigestV1(blake3::Hasher);

impl ResultDigestV1 {
    /// The digest of a result of `events` Events, before the first one.
    pub(crate) fn new(events: usize) -> Self {
        let mut digest = domain_hasher(AUTHORITATIVE_RESULT_DOMAIN_V1);
        digest.update(&count(events));
        Self(digest)
    }

    /// Add the Event `event` of the Timeline `timeline_id`, under its own id.
    pub(crate) fn event(&mut self, timeline_id: [u8; 16], event: &Event) {
        let (identity, schema) = event_marks(event.id.inner().to_bytes(), event);
        let position = TimelinePositionV1 {
            timeline_id,
            seq: event.seq.as_u64(),
        };
        self.compared(position, identity, schema, event.payload.as_slice());
    }

    fn compared(
        &mut self,
        position: TimelinePositionV1,
        identity: [u8; 32],
        schema: [u8; 32],
        payload: &[u8],
    ) {
        self.0.update(&position.timeline_id);
        self.0.update(&position.seq.to_be_bytes());
        self.0.update(&identity);
        self.0.update(&schema);
        self.0.update(blake3::hash(payload).as_bytes());
    }

    /// The digest, with the checkpoints and typed failures of `actual`.
    pub(crate) fn finish(mut self, actual: &AuthoritativeStreamV1) -> [u8; 32] {
        let digest = &mut self.0;
        digest.update(&count(actual.checkpoints.len()));
        for (coordinate, checkpoint) in &actual.checkpoints {
            digest.update(&coordinate.timeline_id);
            digest.update(&coordinate.fold_cursor.to_be_bytes());
            digest.update(&coordinate.tick.to_be_bytes());
            digest.update(&checkpoint.digest);
            digest.update(&checkpoint.size.to_be_bytes());
        }
        digest_typed_failures(digest, actual);
        *self.0.finalize().as_bytes()
    }
}

pub(crate) fn authoritative_result_digest(actual: &AuthoritativeStreamV1) -> [u8; 32] {
    let mut digest = ResultDigestV1::new(actual.events.len());
    for (position, event) in &actual.events {
        digest.compared(*position, event.identity, event.schema, &event.payload);
    }
    digest.finish(actual)
}

/// Append the typed-failure count and each typed failure's coordinate and
/// canonical bytes to the result digest.
fn digest_typed_failures(digest: &mut blake3::Hasher, actual: &AuthoritativeStreamV1) {
    digest.update(&count(actual.driver_outputs.len()));
    for (coordinate, output) in &actual.driver_outputs {
        digest.update(&coordinate.timeline_id);
        digest.update(&coordinate.fold_cursor.to_be_bytes());
        digest.update(&coordinate.tick.to_be_bytes());
        digest.update(&coordinate.scheduler_position.to_be_bytes());
        digest.update(&count(coordinate.driver_id.len()));
        digest.update(coordinate.driver_id.as_bytes());
        digest.update(&coordinate.output_ordinal.to_be_bytes());
        let bytes = output.outcome.canonical_bytes();
        digest.update(&[output.outcome.tag_v1()]);
        digest.update(&count(bytes.len()));
        digest.update(bytes);
    }
}

fn count(length: usize) -> [u8; 8] {
    u64::try_from(length).unwrap_or(u64::MAX).to_be_bytes()
}

fn domain_hasher(domain: &[u8]) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0]);
    hasher
}

/// The identity fields every result of one run carries.
pub struct ResultHeader {
    request_digest: [u8; 32],
    manifest_digest: [u8; 32],
    execution_profile_digest: [u8; 32],
    trust_policy_snapshot_digest: [u8; 32],
    artifact_closure_digest: [u8; 32],
    fixture_digest: Option<[u8; 32]>,
    evaluator_digest: [u8; 32],
    reproducibility_class: ReproducibilityClassV1,
    checked_artifact_count: u64,
    provenance_digest: [u8; 32],
}

/// The outcome-specific fields of one result.
struct Verdict {
    outcome: VerificationOutcomeV1,
    replay_claim: ReplayClaimV1,
    authoritative_result_digest: Option<[u8; 32]>,
    divergence_report_digest: Option<[u8; 32]>,
    first_error: Option<VerificationErrorV1>,
}

fn first_error(
    code: SafeErrorCodeV1,
    coordinate: Option<VerificationPreflightCoordinateV1>,
) -> VerificationErrorV1 {
    VerificationErrorV1 {
        code,
        field_ordinal: None,
        canonical_coordinate: coordinate.map(|coordinate| coordinate.to_string().into_bytes()),
        related_digest: None,
    }
}

impl ResultHeader {
    /// The header of one run. `member_digest` is the artifact digest of the
    /// closure's primary member (the exported Timeline or the recomputation
    /// subject), when it is supplied.
    #[must_use]
    pub fn new(
        preflight: &VerificationPreflightInputV1<'_>,
        member_digest: Option<[u8; 32]>,
        licence: Option<&[u8]>,
        fixture_digest: Option<[u8; 32]>,
    ) -> Self {
        let request = preflight.request;
        let licence_digest = licence
            .filter(|bytes| !bytes.is_empty())
            .map_or([0; 32], |bytes| *blake3::hash(bytes).as_bytes());
        let mut provenance = domain_hasher(PROVENANCE_DOMAIN_V1);
        provenance.update(&preflight.canonical_request_digest);
        provenance.update(&member_digest.unwrap_or([0; 32]));
        provenance.update(&licence_digest);
        Self {
            request_digest: preflight.canonical_request_digest,
            manifest_digest: request.manifest_digest,
            execution_profile_digest: request.execution_profile_digest,
            trust_policy_snapshot_digest: request.trust_policy_snapshot_digest,
            artifact_closure_digest: request.artifact_closure_digest,
            fixture_digest,
            evaluator_digest: request.evaluator_digest,
            reproducibility_class: request.reproducibility_class,
            checked_artifact_count: u64::from(member_digest.is_some())
                + u64::from(licence_digest != [0; 32]),
            provenance_digest: *provenance.finalize().as_bytes(),
        }
    }

    /// Seal a refusal: one closed first error and no comparison.
    ///
    /// # Errors
    /// Returns the codec error when the result cannot be sealed as a `VRR1`.
    pub fn refuse(&self, refusal: Refusal) -> Result<VerificationExecutionOutcomeV1, CoreError> {
        self.seal(Verdict {
            outcome: refusal.outcome,
            replay_claim: refusal.replay_claim,
            authoritative_result_digest: None,
            divergence_report_digest: None,
            first_error: Some(first_error(refusal.code, refusal.coordinate)),
        })
        .map(|result| VerificationExecutionOutcomeV1 {
            result,
            divergence: None,
        })
    }

    /// Seal a run whose admitted claim cannot be exact: the actual result is
    /// recorded but never compared, so the outcome is
    /// `UnverifiableArtifactsMissing` with the admitted claim.
    ///
    /// # Errors
    /// Returns the codec error when the result cannot be sealed as a `VRR1`.
    pub fn unverified(
        &self,
        replay_claim: ReplayClaimV1,
        actual: &AuthoritativeStreamV1,
    ) -> Result<VerificationExecutionOutcomeV1, CoreError> {
        self.seal(Verdict {
            outcome: VerificationOutcomeV1::UnverifiableArtifactsMissing,
            replay_claim: missing_claim(replay_claim),
            authoritative_result_digest: Some(authoritative_result_digest(actual)),
            divergence_report_digest: None,
            first_error: Some(first_error(
                SafeErrorCodeV1::ProvenanceMissing,
                Some(VerificationPreflightCoordinateV1::ReplayClaim),
            )),
        })
        .map(|result| VerificationExecutionOutcomeV1 {
            result,
            divergence: None,
        })
    }

    /// Compare the actual stream with the expected one: `VerifiedExact`, or
    /// `Diverged` with the `DVR1` of the first divergence.
    ///
    /// # Errors
    /// Returns the codec error when the first divergence has a coordinate the
    /// closed `DVR1` shape rejects or the result cannot be sealed as a `VRR1`.
    pub fn compare(
        &self,
        replay_claim: ReplayClaimV1,
        expected: &AuthoritativeStreamV1,
        actual: &AuthoritativeStreamV1,
    ) -> Result<VerificationExecutionOutcomeV1, CoreError> {
        let result_digest = authoritative_result_digest(actual);
        first_divergence_v1(&self.context(replay_claim), expected, actual)
            .and_then(|divergence| self.conclude(replay_claim, result_digest, divergence))
    }

    /// Compare the published form of a result with the one stored value:
    /// `VerifiedExact`, or `Diverged` with a `DVR1` at `checkpoint`.
    pub(crate) fn compare_published(
        &self,
        replay_claim: ReplayClaimV1,
        checkpoint: TickBoundaryCoordinateV1,
        expected: [u8; 32],
        actual: [u8; 32],
    ) -> Result<VerificationExecutionOutcomeV1, CoreError> {
        result_divergence_v1(&self.context(replay_claim), checkpoint, expected, actual)
            .and_then(|divergence| self.conclude(replay_claim, actual, divergence))
    }

    const fn context(&self, replay_claim: ReplayClaimV1) -> DivergenceContextV1 {
        DivergenceContextV1 {
            request_digest: self.request_digest,
            manifest_digest: self.manifest_digest,
            execution_profile_digest: self.execution_profile_digest,
            fixture_digest: self.fixture_digest,
            evaluator_digest: self.evaluator_digest,
            reproducibility_class: self.reproducibility_class,
            replay_claim,
        }
    }

    /// Seal a compared run; `divergence` decides the outcome.
    fn conclude(
        &self,
        replay_claim: ReplayClaimV1,
        authoritative_result_digest: [u8; 32],
        divergence: Option<DivergenceReportV1>,
    ) -> Result<VerificationExecutionOutcomeV1, CoreError> {
        let outcome = if divergence.is_some() {
            VerificationOutcomeV1::Diverged
        } else {
            VerificationOutcomeV1::VerifiedExact
        };
        self.seal(Verdict {
            outcome,
            replay_claim,
            authoritative_result_digest: Some(authoritative_result_digest),
            divergence_report_digest: divergence.as_ref().map(|report| report.report_digest),
            first_error: None,
        })
        .map(|result| VerificationExecutionOutcomeV1 { result, divergence })
    }

    /// Set the result digest and pass the result through the `VRR1` codec.
    fn seal(&self, verdict: Verdict) -> Result<VerificationResultV1, CoreError> {
        let mut result = VerificationResultV1 {
            request_digest: self.request_digest,
            manifest_digest: self.manifest_digest,
            execution_profile_digest: self.execution_profile_digest,
            trust_policy_snapshot_digest: self.trust_policy_snapshot_digest,
            artifact_closure_digest: self.artifact_closure_digest,
            fixture_digest: self.fixture_digest,
            evaluator_digest: self.evaluator_digest,
            reproducibility_class: self.reproducibility_class,
            verification_outcome: verdict.outcome,
            replay_claim: verdict.replay_claim,
            authoritative_result_digest: verdict.authoritative_result_digest,
            divergence_report_digest: verdict.divergence_report_digest,
            first_error: verdict.first_error,
            checked_artifact_count: self.checked_artifact_count,
            provenance_digest: self.provenance_digest,
            result_digest: [0; 32],
        };
        result
            .digest()
            .and_then(|digest| {
                result.result_digest = digest;
                result.to_canonical_cbor()
            })
            .and_then(|bytes| VerificationResultV1::from_canonical_cbor(&bytes))
    }
}
