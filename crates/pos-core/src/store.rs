//! Event store port and timeline export/import helpers.
//!
//! # Which export / import path?
//!
//! | Intent | Export | Import | Notes |
//! |--------|--------|--------|-------|
//! | Independent clone | [`export_timeline`] | [`import_timeline`] | Remints timeline/event ids; converts to drafts (signatures dropped) |
//! | Identity `CoW` | [`export_timeline_own`] | [`import_timeline_with_id`] | Parent first, then child; forks need `parent_fork_hash` |
//! | Verified identity | [`export_timeline_own`] | Pending `TimelineEventEnvelopeV1` verifier (#202) | Resolve exact owner/role/epoch trust anchors before normative envelope verification |
//!
//! Prefer [`export_timeline_own`] (alias: [`export_timeline_cow`]) for copy-on-write sync.
//! [`export_timeline_raw`] is the same function kept for existing call sites.
//!
//! # `CoW` sync order
//!
//! 1. `export_timeline_own(src, root, root_artifact, &root_evaluation)`
//!    → `import_timeline_with_id(dst, …)`
//! 2. `export_timeline_own(src, child, child_artifact, &child_evaluation)`
//!    → `import_timeline_with_id(dst, …)`
//!
//! Importing a forked child before its parent fails (`TimelineNotFound`).

use crate::{
    clock::{Seq, WallTime},
    consent::{ConsentAppendPermit, OwnerConsentPermitV1},
    crypto::Hash,
    error::CoreError,
    event::{CanonicalBytes, Event, EventDraft},
    hasher::Hasher,
    ids::{EventId, TimelineId},
    timeline::{Timeline, TimelineMeta},
    ErasureContainmentErrorV1, ErasureContainmentGateV1, ErasureTopologyTransitionPermitV1,
};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// Exact identities and public signing material for one prepared protected append.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreparedSubjectAppendAuthorizationV1 {
    pub encryption_identity: crate::KeyIdentityV1,
    pub encryption_material_digest: Hash,
    pub signing_identity: crate::KeyIdentityV1,
    pub signing_material_digest: Hash,
    pub signing_public_key: crate::PublicKey,
}

/// Opaque, fixed-size identity for a retried external append.
///
/// An application derives this from its external identity using a keyed hash.
/// The `EventStore` persists only these digest bytes; it never receives the
/// raw message or the deduplication preimage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AppendDedupKey([u8; 32]);

impl AppendDedupKey {
    #[must_use]
    pub const fn from_keyed_hash(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Opaque, fixed-size scope that owns one or more deduplication identities.
///
/// Applications use this to revoke all removable deduplication state for one
/// external principal without persisting that principal's raw identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AppendDedupScope([u8; 32]);

impl AppendDedupScope {
    #[must_use]
    pub const fn from_keyed_hash(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// A deduplication identity and its revocable ownership scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendIdentity {
    pub dedup_key: AppendDedupKey,
    pub scope: AppendDedupScope,
}

impl AppendIdentity {
    #[must_use]
    pub const fn new(dedup_key: AppendDedupKey, scope: AppendDedupScope) -> Self {
        Self { dedup_key, scope }
    }
}

/// The fixed retention horizon for an append identity.
///
/// The horizon is part of the append-or-duplicate storage contract rather
/// than a caller-selected expiry policy.
pub const APPEND_IDENTITY_RETENTION_MICROS: u64 = 7 * 24 * 60 * 60 * 1_000_000;

/// Canonical caller-owned fields used to compare identified retries.
/// Generated Event metadata, including `wall_time`, is intentionally absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendIntent {
    pub entity: crate::EntityId,
    pub event_type: crate::Kind,
    pub payload: crate::CanonicalBytes,
    pub causation_id: Option<crate::EventId>,
    pub correlation_id: Option<crate::CorrelationId>,
    pub schema_version: crate::SchemaVersion,
}

impl AppendIntent {
    #[must_use]
    pub fn new(draft: &EventDraft) -> Self {
        Self {
            entity: draft.entity,
            event_type: draft.event_type.clone(),
            payload: draft.payload.clone(),
            causation_id: draft.causation_id,
            correlation_id: draft.correlation_id,
            schema_version: draft.schema_version,
        }
    }

    #[must_use]
    pub fn into_draft(self) -> EventDraft {
        EventDraft {
            entity: self.entity,
            event_type: self.event_type,
            payload: self.payload,
            wall_time: None,
            causation_id: self.causation_id,
            correlation_id: self.correlation_id,
            schema_version: self.schema_version,
        }
    }
}

/// Result of one bounded physical cleanup pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgeOutcome {
    pub removed: usize,
    pub more_may_remain: bool,
}

/// Checked seven-day expiry calculation; saturation is forbidden.
///
/// # Errors
/// Returns [`CoreError::Storage`] when the timestamp would overflow.
pub fn checked_append_identity_expires_at(admitted_at: WallTime) -> Result<WallTime, CoreError> {
    admitted_at
        .as_micros()
        .checked_add(APPEND_IDENTITY_RETENTION_MICROS)
        .map(WallTime::from_micros)
        .ok_or_else(|| CoreError::Storage("append identity expiry overflow".to_owned()))
}

/// Return the fixed expiry for an identity admitted at `admitted_at`.
#[must_use]
pub const fn append_identity_expires_at(admitted_at: WallTime) -> WallTime {
    WallTime::from_micros(
        admitted_at
            .as_micros()
            .saturating_add(APPEND_IDENTITY_RETENTION_MICROS),
    )
}

/// Result of atomically appending one externally identified Event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendOrDuplicateOutcome {
    /// The Event was durably appended for the first time.
    Appended(Box<Event>),
    /// The same identity and retained canonical content had already been appended.
    Duplicate { event_id: EventId },
    /// The identity was already used for different retained canonical content.
    Conflict,
}

/// Range of sequence numbers to read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeqRange {
    pub from: Seq,
    /// Inclusive upper bound. `None` means read to the end.
    pub to: Option<Seq>,
}

/// Work and field bounds applied before Events are cloned or materialised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventReadBounds {
    payload_bytes: usize,
    event_type_bytes: usize,
    fork_depth: usize,
    events: usize,
    total_bytes: usize,
    max_elapsed_micros: u64,
    stop_bytes: usize,
    stop_event_bytes: usize,
}

impl EventReadBounds {
    #[must_use]
    pub const fn new(
        max_payload_bytes: usize,
        max_event_type_bytes: usize,
        max_fork_depth: usize,
        max_events: usize,
    ) -> Self {
        Self::new_with_total_bytes(
            max_payload_bytes,
            max_event_type_bytes,
            max_fork_depth,
            max_events,
            usize::MAX,
        )
    }

    #[must_use]
    pub const fn new_with_total_bytes(
        max_payload_bytes: usize,
        max_event_type_bytes: usize,
        max_fork_depth: usize,
        max_events: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            payload_bytes: max_payload_bytes,
            event_type_bytes: max_event_type_bytes,
            fork_depth: max_fork_depth,
            events: max_events,
            total_bytes: max_total_bytes,
            max_elapsed_micros: u64::MAX,
            stop_bytes: usize::MAX,
            stop_event_bytes: 0,
        }
    }

    #[must_use]
    pub const fn new_with_total_bytes_and_elapsed(
        max_payload_bytes: usize,
        max_event_type_bytes: usize,
        max_fork_depth: usize,
        max_events: usize,
        max_total_bytes: usize,
        max_elapsed_micros: u64,
    ) -> Self {
        Self {
            payload_bytes: max_payload_bytes,
            event_type_bytes: max_event_type_bytes,
            fork_depth: max_fork_depth,
            events: max_events,
            total_bytes: max_total_bytes,
            max_elapsed_micros,
            stop_bytes: usize::MAX,
            stop_event_bytes: 0,
        }
    }

    #[must_use]
    pub const fn max_payload_bytes(self) -> usize {
        self.payload_bytes
    }

    #[must_use]
    pub const fn max_event_type_bytes(self) -> usize {
        self.event_type_bytes
    }

    #[must_use]
    pub const fn max_fork_depth(self) -> usize {
        self.fork_depth
    }

    #[must_use]
    pub const fn max_events(self) -> usize {
        self.events
    }

    #[must_use]
    pub const fn max_total_bytes(self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub const fn with_max_total_bytes(self, max_total_bytes: usize) -> Self {
        Self {
            total_bytes: max_total_bytes,
            ..self
        }
    }

    #[must_use]
    pub const fn max_elapsed_micros(self) -> u64 {
        self.max_elapsed_micros
    }

    /// Make the read stop after the Event that brings it to `stop_bytes`.
    ///
    /// Each Event counts its payload bytes, its type name bytes and
    /// `per_event_bytes`. A read that stops answers fewer Events than the
    /// range holds and is no error; it answers at least one Event.
    #[must_use]
    pub const fn with_stop_after_bytes(self, stop_bytes: usize, per_event_bytes: usize) -> Self {
        Self {
            stop_bytes,
            stop_event_bytes: per_event_bytes,
            ..self
        }
    }

    /// Whether the read stops at a byte count.
    #[must_use]
    pub const fn stops_at_bytes(self) -> bool {
        self.stop_bytes != usize::MAX
    }

    /// How many Events of these payload-and-type sizes the read still takes.
    ///
    /// `counted` carries the count from one part of the read to the next, and
    /// the Event that brings it to the stop is taken.
    pub fn take_before_stop(
        self,
        counted: &mut usize,
        sizes: impl IntoIterator<Item = usize>,
    ) -> usize {
        sizes
            .into_iter()
            .take_while(|size| {
                let takes = *counted < self.stop_bytes.max(1);
                if takes {
                    *counted = counted
                        .saturating_add(*size)
                        .saturating_add(self.stop_event_bytes);
                }
                takes
            })
            .count()
    }

    /// How many of the opened `events` the read answers.
    #[must_use]
    pub fn events_before_stop(self, events: &[Event]) -> usize {
        let sizes = events.iter().map(|event| {
            event
                .payload
                .len()
                .saturating_add(event.event_type.as_str().len())
        });
        self.take_before_stop(&mut 0, sizes)
    }
}

impl SeqRange {
    #[must_use]
    pub const fn from_seq(from: Seq) -> Self {
        Self { from, to: None }
    }

    #[must_use]
    pub const fn bounded(from: Seq, to: Seq) -> Self {
        Self { from, to: Some(to) }
    }

    #[must_use]
    pub const fn all() -> Self {
        Self {
            from: Seq::ZERO,
            to: None,
        }
    }
}

/// A portable snapshot of a timeline and all its events.
///
/// Used for export/import across different `EventStore` backends.
/// Identity-preserving exports retain each Event's first-commit origin;
/// flattened Fork exports assign new origin context to reminted Events.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TimelineExport {
    pub timeline: Timeline,
    pub events: Vec<Event>,
    /// Expected parent hash-chain tip at [`TimelineMeta::fork_point`].
    ///
    /// Set by [`export_timeline_own`] / [`export_timeline_raw`] for forked timelines so
    /// [`import_timeline_with_id`] can reject divergent parent history.
    /// Always `None` for roots and for flattened logical [`export_timeline`] snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_fork_hash: Option<Hash>,
}

impl TimelineExport {
    /// Whether each payload buffer in this export is exclusively owned by it.
    ///
    /// A host that needs to wipe an export snapshot must first establish this
    /// property: wiping a shared buffer would mutate data still owned by a
    /// different caller.
    #[must_use]
    pub fn plaintext_staging_is_exclusively_owned(&self) -> bool {
        event_plaintext_staging_is_exclusively_owned(&self.events)
    }

    /// Zeroize the export-owned plaintext buffers and strings used for staging.
    ///
    /// Returns false without changing the export when a payload is shared.
    /// Hosts should check [`Self::plaintext_staging_is_exclusively_owned`] before they
    /// materialize any ciphertext.
    pub fn zeroize_plaintext_staging(&mut self) -> bool {
        if !self.plaintext_staging_is_exclusively_owned() {
            return false;
        }
        if let Some(name) = &mut self.timeline.meta.name {
            name.zeroize();
        }
        zeroize_event_plaintext_staging(&mut self.events)
    }
}

fn event_plaintext_staging_is_exclusively_owned(events: &[Event]) -> bool {
    events.iter().all(|event| event.payload.is_uniquely_owned())
}

/// Zeroize event-owned plaintext buffers and type strings used for staging.
///
/// Returns `false` without changing `events` when a payload buffer is shared.
/// This is opt-in because [`CanonicalBytes`] supports cheap shared clones; a
/// caller must not wipe bytes still owned by another caller.
#[must_use]
pub fn zeroize_event_plaintext_staging(events: &mut [Event]) -> bool {
    if !event_plaintext_staging_is_exclusively_owned(events) {
        return false;
    }
    events.iter_mut().all(|event| {
        event.event_type.zeroize();
        event.payload.zeroize_if_uniquely_owned()
    })
}

fn export_claim_reads_unsupported() -> CoreError {
    CoreError::Storage("export claim reads are unsupported by this EventStore".to_owned())
}

/// The kernel's event-store abstraction. Implementations live in `pos-store`.
///
/// All methods are synchronous — no async in the kernel.
/// `Send` is required; `Sync` is not — multi-threaded callers wrap in `Arc<Mutex<_>>`.
///
/// # Provider independence
/// Timeline lifecycle and identity-preserving import go through this trait.
/// Export/import helpers live as free functions alongside the trait so callers can
/// hold `Box<dyn EventStore>` and swap backends without changing call sites.
pub trait EventStore: Send {
    /// Atomically persist an owner-verified immutable artifact-registration closure.
    ///
    /// This seam lets callers returned by the standard store factory use the
    /// same backend for Timeline data and artifact catalogs. Stores that do
    /// not retain artifact catalogs fail closed by default.
    ///
    /// # Errors
    /// Returns a closed persistence error when the backend does not support
    /// this catalog or cannot commit the complete closure atomically.
    fn commit_artifact_registration_batch(
        &mut self,
        _batch: crate::PreparedArtifactRegistrationBatchV1,
    ) -> Result<
        crate::ArtifactRegistrationCommitOutcomeV1,
        crate::ArtifactRegistrationPersistenceErrorV1,
    > {
        Err(crate::ArtifactRegistrationPersistenceErrorV1::StorageFailure)
    }

    /// Read one exact owner-specific artifact-registration row.
    ///
    /// # Errors
    /// Returns a closed persistence error when a retained row is corrupt or
    /// the backend cannot determine its current value.
    fn read_artifact_registration(
        &self,
        _owner_id: &crate::OwnerIdV1,
        _registration_address: Hash,
    ) -> Result<
        Option<crate::ArtifactRegistrationCatalogRowV1>,
        crate::ArtifactRegistrationPersistenceErrorV1,
    > {
        Err(crate::ArtifactRegistrationPersistenceErrorV1::StorageFailure)
    }

    /// Read every artifact-registration row bound to one source Timeline.
    ///
    /// # Errors
    /// Returns a closed persistence error when more than `max` rows are
    /// bound, a bound row is corrupt, or the backend cannot determine the
    /// current rows.
    fn artifact_registrations_for_timeline(
        &self,
        _timeline: TimelineId,
        _max: usize,
    ) -> Result<
        Vec<crate::ArtifactRegistrationCatalogRowV1>,
        crate::ArtifactRegistrationPersistenceErrorV1,
    > {
        Err(crate::ArtifactRegistrationPersistenceErrorV1::StorageFailure)
    }

    /// Open or resume an exact local adapter-recording session in this store.
    ///
    /// # Errors
    /// Returns a storage error when this adapter does not retain recordings.
    fn adapter_recording_open_session(
        &mut self,
        _session: crate::AdapterRecordingSessionV1,
    ) -> Result<(), crate::AdapterRecordingStoreErrorV1> {
        Err(crate::AdapterRecordingStoreErrorV1::StorageFailure)
    }

    /// Reserve one adapter invocation before any provider effect.
    ///
    /// # Errors
    /// Returns a storage error when this adapter does not retain recordings.
    fn adapter_recording_reserve_call(
        &mut self,
        _owner_reference: Hash,
        _run_operation_id: Hash,
        _reservation: crate::AdapterCallReservationV1,
    ) -> Result<crate::AdapterCallReservationOutcomeV1, crate::AdapterRecordingStoreErrorV1> {
        Err(crate::AdapterRecordingStoreErrorV1::StorageFailure)
    }

    /// Persist one exact adapter response before returning it to the Plugin.
    ///
    /// # Errors
    /// Returns a storage error when this adapter does not retain recordings.
    fn adapter_recording_complete_call(
        &mut self,
        _owner_reference: Hash,
        _run_operation_id: Hash,
        _global_call_index: u64,
        _output_bytes: Vec<u8>,
    ) -> Result<(), crate::AdapterRecordingStoreErrorV1> {
        Err(crate::AdapterRecordingStoreErrorV1::StorageFailure)
    }

    /// Close a complete adapter recording and return exact MAT1 bytes.
    ///
    /// # Errors
    /// Returns a storage error when this adapter does not retain recordings.
    fn adapter_recording_close_session(
        &mut self,
        _owner_reference: Hash,
        _run_operation_id: Hash,
    ) -> Result<Vec<u8>, crate::AdapterRecordingStoreErrorV1> {
        Err(crate::AdapterRecordingStoreErrorV1::StorageFailure)
    }

    /// Read exact MAT1 bytes from a closed adapter recording.
    ///
    /// # Errors
    /// Returns a storage error when this adapter does not retain recordings.
    fn adapter_recording_read_closed_session(
        &self,
        _owner_reference: Hash,
        _run_operation_id: Hash,
    ) -> Result<Option<Vec<u8>>, crate::AdapterRecordingStoreErrorV1> {
        Err(crate::AdapterRecordingStoreErrorV1::StorageFailure)
    }

    /// Abort an open adapter recording.
    ///
    /// # Errors
    /// Returns a storage error when this adapter does not retain recordings.
    fn adapter_recording_abort_session(
        &mut self,
        _owner_reference: Hash,
        _run_operation_id: Hash,
    ) -> Result<(), crate::AdapterRecordingStoreErrorV1> {
        Err(crate::AdapterRecordingStoreErrorV1::StorageFailure)
    }

    /// Bind the host-owned erasure containment gate used by protected store
    /// operations. Adapters retain the gate for their lifetime and must check
    /// it inside the same logical boundary as the protected effect.
    ///
    /// The default refuses the binding. A third-party adapter must explicitly
    /// implement this seam before a Gateway can claim host-owned erasure
    /// containment; silently accepting the gate would leave a compatibility
    /// bypass around the fail-closed boundary.
    ///
    /// A host-managed adapter must also reject direct Timeline topology
    /// mutations after binding. Root creation, Fork creation, identity imports,
    /// and deletion must use the host-transition permit seams so the host can
    /// publish the verified successor inventory atomically with the mutation.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter rejects the binding.
    fn bind_erasure_gate(&mut self, _gate: Arc<ErasureContainmentGateV1>) -> Result<(), CoreError> {
        Err(CoreError::Storage(
            "EventStore does not implement erasure containment binding".to_owned(),
        ))
    }

    /// Bind this adapter to the Gateway consent authority that owns protected
    /// appends for its lifetime.
    ///
    /// Concrete adapters should reject a second, different binding and reject
    /// consent appends until one is installed.  The default keeps third-party
    /// adapters source-compatible; such adapters must still enforce their own
    /// host boundary before overriding [`Self::append_unshared_consent_revocation`].
    ///
    /// # Errors
    /// Returns a binding error when the adapter rejects the supplied authority.
    fn bind_consent_authority(&mut self, _permit: ConsentAppendPermit) -> Result<(), CoreError> {
        Ok(())
    }

    /// Bind this adapter to the owner process's consent permit.
    ///
    /// The owner composition root binds it before any consumer gets a handle.
    /// Concrete adapters accept the same permit again, refuse a different
    /// one, and refuse it while a Gateway [`ConsentAppendPermit`] is bound.
    /// The default fails closed: an adapter that does not implement the
    /// binding cannot carry owner consent.
    ///
    /// # Errors
    /// Returns a binding error when the adapter rejects the supplied permit.
    fn bind_owner_consent_permit(
        &mut self,
        _permit: OwnerConsentPermitV1,
    ) -> Result<(), CoreError> {
        Err(CoreError::Storage(
            "EventStore does not implement the owner consent permit binding".to_owned(),
        ))
    }

    /// Create a new root timeline with the given name.
    ///
    /// # Errors
    /// Returns a [`CoreError::Storage`] error on I/O failure.
    fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError>;

    /// Persist a preallocated root Timeline while the host owns the
    /// topology-transition fence. The caller supplies the candidate identity
    /// so successor proof can complete before durable mutation.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot provide this
    /// preallocated host-transition seam.
    fn create_timeline_for_host_transition_with_meta(
        &mut self,
        _permit: &ErasureTopologyTransitionPermitV1,
        _meta: TimelineMeta,
    ) -> Result<Timeline, CoreError> {
        Err(CoreError::Storage(
            "preallocated host topology transitions are unsupported by this EventStore".to_owned(),
        ))
    }

    /// Append one or more draft events to a timeline, returning the committed events.
    ///
    /// Batching is required for performance: single-row commit is too slow for `SQLite` WAL.
    /// Adapters refuse fresh `persona.preference` Events for an entity with a
    /// durable `SubjectDataEncryption` registry record, including tombstones,
    /// using registry state inside the append's write boundary (ADR-097 r4 B4).
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] if the timeline does not exist.
    /// Returns [`CoreError::SubjectPlaintextPreferenceRefused`] for the subject
    /// plaintext refusal.
    fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError>;

    /// Atomically append a complete draft batch when it fits the owned-event ceiling.
    ///
    /// `Some` contains every committed Event. `None` means the batch would exceed
    /// `max_owned_events` and no Event was appended.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend does not implement an
    /// atomic bounded append, or the same errors as [`Self::append`].
    fn append_bounded(
        &mut self,
        _timeline: TimelineId,
        _drafts: &[EventDraft],
        _max_owned_events: u64,
    ) -> Result<Option<Vec<Event>>, CoreError> {
        Err(CoreError::Storage(
            "atomic bounded append is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Atomically append one Gateway-owned V1 consent revocation and persist
    /// its bounded append-identity cleanup marker in the same adapter commit.
    ///
    /// A committed revocation is always restart-visible to cleanup recovery.
    /// No owned-event ceiling applies: a revocation is never refused for one.
    ///
    /// This is the append of the unshared, in-memory revocation port only. It
    /// keeps no journal and takes no lease generation; a leased authority
    /// revokes through the host's journal instead.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend does not implement the
    /// atomic revocation-and-marker boundary, and
    /// [`CoreError::ConsentAppendRefused`] when the adapter refused the append
    /// before writing anything.
    fn append_unshared_consent_revocation(
        &mut self,
        _timeline: TimelineId,
        _drafts: &[EventDraft],
        _permit: ConsentAppendPermit,
        _cleanup_scope: AppendDedupScope,
    ) -> Result<Vec<Event>, CoreError> {
        Err(CoreError::Storage(
            "atomic consent revocation cleanup is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Atomically append one externally identified draft or report its prior admission.
    ///
    /// Implementations must persist the opaque identity and Event in the same
    /// transaction, derive the fixed seven-day expiry from `admitted_at`, and
    /// compare retained Event content themselves on a repeated identity. Call
    /// [`Self::purge_expired_append_identities`] from asynchronous maintenance,
    /// never from this admission path.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend does not implement
    /// atomic append-or-duplicate, or the same errors as [`Self::append`].
    fn append_or_duplicate(
        &mut self,
        _timeline: TimelineId,
        _identity: AppendIdentity,
        _admitted_at: WallTime,
        _draft: EventDraft,
    ) -> Result<AppendOrDuplicateOutcome, CoreError> {
        Err(CoreError::Storage(
            "atomic append-or-duplicate is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Append using a canonical intent and the store-owned admission clock.
    ///
    /// # Errors
    /// Returns a backend or clock error when admission cannot be committed.
    fn append_intent_or_duplicate(
        &mut self,
        _timeline: TimelineId,
        _identity: AppendIdentity,
        _intent: AppendIntent,
    ) -> Result<AppendOrDuplicateOutcome, CoreError> {
        Err(CoreError::Storage(
            "store-owned identified append is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Append an identified intent subject to an owned-event ceiling.
    ///
    /// The identity lookup always precedes the ceiling check, so a retry can
    /// recover its original Event even when the Timeline is already full.
    /// `Some` contains the normal append-or-duplicate outcome; `None` means a
    /// new append would exceed `max_owned_events`.
    ///
    /// # Errors
    /// Returns a backend or clock error when admission cannot be committed.
    fn append_intent_or_duplicate_bounded(
        &mut self,
        timeline: TimelineId,
        identity: AppendIdentity,
        intent: AppendIntent,
        max_owned_events: u64,
    ) -> Result<Option<AppendOrDuplicateOutcome>, CoreError> {
        let _ = max_owned_events;
        self.append_intent_or_duplicate(timeline, identity, intent)
            .map(Some)
    }

    /// Read one Event by its durable identifier without materialising a
    /// Timeline range. Adapters must override this with an indexed lookup;
    /// the compatibility default reports no retained Event.
    ///
    /// # Errors
    /// Returns the same storage errors as [`Self::read`].
    fn read_event_by_id(
        &self,
        _timeline: TimelineId,
        _event_id: EventId,
    ) -> Result<Option<Event>, CoreError> {
        Ok(None)
    }

    /// Remove at most `limit` expired identities using the store-owned clock.
    ///
    /// # Errors
    /// Returns a backend or clock error when cleanup cannot complete.
    fn purge_expired_append_identities_bounded(
        &mut self,
        _limit: std::num::NonZeroUsize,
    ) -> Result<PurgeOutcome, CoreError> {
        Err(CoreError::Storage(
            "bounded append identity cleanup is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Delete append identities whose fixed retention horizon has passed.
    ///
    /// This maintenance operation is intentionally separate from admission so
    /// normal ingress remains one bounded lookup and one atomic write.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend does not implement
    /// append identity cleanup.
    fn purge_expired_append_identities(&mut self, _now: WallTime) -> Result<usize, CoreError> {
        Err(CoreError::Storage(
            "append identity cleanup is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Remove all append identities owned by one revocable opaque scope.
    ///
    /// Applications call this outside the admission path when an external
    /// principal is revoked or withdrawn. It cannot remove Timeline Events.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend does not implement
    /// append identity withdrawal cleanup.
    fn remove_append_identities(&mut self, _scope: AppendDedupScope) -> Result<usize, CoreError> {
        Err(CoreError::Storage(
            "append identity withdrawal cleanup is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Remove at most `limit` append identities owned by one revocable scope.
    ///
    /// The bounded form is the consent-revocation invalidation seam. Callers
    /// must schedule another pass when `more_may_remain` is true; a revocation
    /// never performs an unbounded scan on the write path.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend does not implement
    /// bounded append identity withdrawal cleanup.
    fn remove_append_identities_bounded(
        &mut self,
        _scope: AppendDedupScope,
        _limit: std::num::NonZeroUsize,
    ) -> Result<PurgeOutcome, CoreError> {
        Err(CoreError::Storage(
            "bounded append identity withdrawal cleanup is unsupported by this EventStore"
                .to_owned(),
        ))
    }

    /// Return one durable revocation-cleanup scope, if the adapter has one.
    ///
    /// Adapters may persist this marker when a bounded scope cleanup reports
    /// remaining identities. Returning the marker without consuming it keeps
    /// retries safe across process restarts and transient store failures.
    ///
    /// # Errors
    /// Returns a storage error when the adapter cannot inspect its pending cleanup marker.
    fn pending_append_identity_cleanup(&mut self) -> Result<Option<AppendDedupScope>, CoreError> {
        Ok(None)
    }

    /// Read events from a timeline in a seq range.
    ///
    /// For a forked timeline, this transparently stitches `parent[0..fork_seq]` + child events.
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] if the timeline does not exist.
    fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError>;

    /// Read events while refusing any selected variable field or aggregate byte
    /// budget outside `bounds`.
    ///
    /// Implementations that support this capability must seek to `range.from`,
    /// examine and materialise no more than [`EventReadBounds::max_events`],
    /// enforce every field bound before materialising that field, and enforce
    /// the Fork-depth bound while walking ancestry rather than after collecting
    /// it. The safe default refuses the operation; it never falls back to
    /// [`Self::read`], because doing so could allocate or scan
    /// attacker-controlled data before checking its bounds.
    ///
    /// # Errors
    /// Returns [`CoreError::PayloadTooLarge`],
    /// [`CoreError::EventMetadataTooLarge`], or
    /// [`CoreError::ReadBytesTooLarge`], or
    /// [`CoreError::ReadTimeTooLarge`], or
    /// [`CoreError::ForkDepthTooLarge`] when a selected request exceeds a
    /// bound; [`CoreError::Storage`] when the adapter does not implement bounded
    /// reads; or the same errors as [`Self::read`].
    fn read_bounded(
        &self,
        _timeline: TimelineId,
        _range: SeqRange,
        _bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        Err(CoreError::Storage(
            "bounded event reads are unsupported by this EventStore".to_owned(),
        ))
    }

    /// Read events stored directly on this timeline (no fork stitching or renumbering).
    ///
    /// Used by [`export_timeline_own`] for identity-preserving fork sync.
    ///
    /// Default: delegates to [`Self::read`] (logical / stitched). Real `CoW` stores must
    /// override this; test stubs may keep the default.
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] if the timeline does not exist.
    fn read_own(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.read(timeline, range)
    }

    /// Create a forked child timeline at `at_seq`.
    ///
    /// The child is copy-on-write: it stores only its own events going forward.
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] if the parent does not exist, or
    /// [`CoreError::ForkBeyondHead`] if `at_seq` exceeds the parent's head.
    fn fork(&mut self, parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError>;

    /// Persist a preallocated Fork while the host owns the topology-transition
    /// fence. The caller supplies the child identity so successor proof can
    /// complete before durable mutation. The preallocated metadata must name
    /// the same parent and fork position passed to the adapter.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot provide this
    /// preallocated host-transition seam or the Fork metadata contradicts the
    /// requested parent/position.
    fn fork_for_host_transition_with_meta(
        &mut self,
        _permit: &ErasureTopologyTransitionPermitV1,
        _parent: TimelineId,
        _at_seq: Seq,
        _meta: TimelineMeta,
    ) -> Result<Timeline, CoreError> {
        Err(CoreError::Storage(
            "preallocated host topology transitions are unsupported by this EventStore".to_owned(),
        ))
    }

    /// List all known timelines.
    ///
    /// # Errors
    /// Returns a [`CoreError::Storage`] error on I/O failure.
    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError>;

    /// Count root Timelines, stopping once `maximum + 1` roots are seen.
    ///
    /// Implementations must not clone or materialise Timeline metadata. The
    /// safe default refuses the operation so quota enforcement cannot silently
    /// fall back to [`Self::list_timelines`].
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] if the adapter does not implement the
    /// bounded scalar count or its underlying query fails.
    fn root_timeline_count_bounded(&self, _maximum: usize) -> Result<usize, CoreError> {
        Err(CoreError::Storage(
            "bounded root Timeline counts are unsupported by this EventStore".to_owned(),
        ))
    }

    /// Get a specific timeline's metadata.
    ///
    /// Returns `Ok(None)` if the timeline does not exist.
    ///
    /// # Errors
    /// Returns a [`CoreError::Storage`] error on I/O failure.
    fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError>;

    /// Get Timeline metadata for a trusted host topology transition.
    ///
    /// Unlike [`Self::get_timeline`], this seam must inspect the durable
    /// record without applying ordinary protected-read visibility. The
    /// execution host uses it only while deciding whether a transition may
    /// proceed; it must not be exposed as a generic reader.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot inspect its
    /// durable topology.
    fn get_timeline_for_host_transition(
        &self,
        _permit: &ErasureTopologyTransitionPermitV1,
        _id: TimelineId,
    ) -> Result<Option<Timeline>, CoreError> {
        Err(CoreError::Storage(
            "host topology metadata lookup is unsupported by this EventStore".to_owned(),
        ))
    }

    /// List the Timelines of one subject's export scope for the erasure host,
    /// access-frozen and geographic-evidence ones included.
    ///
    /// The rows are those [`crate::select_subject_timeline_scope`] selects
    /// from the Timeline metadata: the Timelines `owner` owns and their Fork
    /// descendants, whatever the owner, without the `excluded` host
    /// Timelines, in ascending Timeline order and at most `maximum + 1` of
    /// them, those before `from` left out. Only the output is bounded: the cost
    /// of the metadata scan is that of every Timeline of the store, so
    /// `maximum` is no bound on work;
    /// the fence and the geographic rule run only on the selected rows.
    ///
    /// Each row says whether the erasure fence refuses a read of that
    /// Timeline (`frozen` means `AccessFrozen` only: any other refusal, such
    /// as an unavailable boundary, fails the call) and whether the store's
    /// generic visibility rule hides it for geographic evidence (`withheld`).
    /// No Event is read, and a frozen or withheld Timeline's metadata row is
    /// reported where [`Self::list_timelines`] hides it.
    ///
    /// The `permit` is minted only by the erasure host from the gate this
    /// store is bound to ([`crate::ErasureContainmentGateV1::host_timeline_read_permit`]),
    /// so the read is not available to a holder of the store alone.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot inspect its
    /// durable topology or does not implement this host read, and the
    /// containment error of a store without a usable erasure gate or given a
    /// permit of another gate.
    fn list_subject_timeline_scope_for_host(
        &self,
        _permit: &crate::HostTimelineReadPermitV1,
        _owner: crate::EntityId,
        _excluded: &[TimelineId],
        _from: Option<TimelineId>,
        _maximum: usize,
    ) -> Result<Vec<crate::HostTimelineScopeRowV1>, CoreError> {
        Err(CoreError::Storage(
            "host subject Timeline scope reads are unsupported by this EventStore".to_owned(),
        ))
    }

    /// The claim Event of a Subject Export whose entity is `entity` on the
    /// `exports` Timeline `timeline`, by an index of the claim Event types.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot read it or does
    /// not implement this read, and the refusals of
    /// [`Self::read_event_by_id`].
    fn read_export_claim_by_entity(
        &self,
        _timeline: TimelineId,
        _entity: crate::EntityId,
    ) -> Result<Option<Event>, CoreError> {
        Err(export_claim_reads_unsupported())
    }

    /// The `export.volume.v1` claim Event whose correlation is `correlation`
    /// on `timeline`, by an index of that Event type.
    ///
    /// # Errors
    /// The same as [`Self::read_export_claim_by_entity`].
    fn read_export_claim_by_correlation(
        &self,
        _timeline: TimelineId,
        _correlation: crate::CorrelationId,
    ) -> Result<Option<Event>, CoreError> {
        Err(export_claim_reads_unsupported())
    }

    /// The number of `export.request.v1` Events on `timeline`, or
    /// `maximum + 1` when there are more, by an index of that Event type.
    ///
    /// # Errors
    /// The same as [`Self::read_export_claim_by_entity`].
    fn count_export_requests(
        &self,
        _timeline: TimelineId,
        _maximum: usize,
    ) -> Result<usize, CoreError> {
        Err(export_claim_reads_unsupported())
    }

    /// Find one Timeline by name for a trusted host topology transition.
    ///
    /// This is the name-based counterpart to
    /// [`Self::get_timeline_for_host_transition`]. It must not hide a record
    /// merely because an ordinary protected read is currently frozen.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot inspect its
    /// durable topology.
    fn find_timeline_by_name_for_host_transition(
        &self,
        _permit: &ErasureTopologyTransitionPermitV1,
        _name: &str,
    ) -> Result<Option<Timeline>, CoreError> {
        Err(CoreError::Storage(
            "host topology metadata lookup is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Return the last logical sequence visible through a stitched Timeline.
    ///
    /// [`Timeline::head`] is the head of that Timeline's own persisted segment.
    /// For a Fork, this method also includes inherited history and is therefore
    /// the boundary callers must use with [`Self::read`] and [`Self::fork`].
    /// Adapters must compute this from bounded metadata rather than materialising
    /// the Timeline's Events.
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] when `id` is unknown, a storage
    /// integrity error for malformed Fork ancestry, or a fail-closed unsupported
    /// error when an adapter has not implemented logical Timeline boundaries.
    fn logical_head(&self, _id: TimelineId) -> Result<Seq, CoreError> {
        Err(CoreError::Storage(
            "logical Timeline heads are unsupported by this EventStore".to_owned(),
        ))
    }

    /// Create a timeline using caller-supplied metadata (preserves [`TimelineId`]).
    ///
    /// Required for identity-preserving import across shared-world nodes.
    ///
    /// The default implementation returns an unsupported-operation error.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] if the id already exists or the backend cannot
    /// honour the requested identity. Returns [`CoreError::TimelineNotFound`] if a
    /// fork parent is missing. Returns [`CoreError::ForkBeyondHead`] if `fork_point.1`
    /// exceeds the parent's head.
    fn create_timeline_with_meta(&mut self, _meta: TimelineMeta) -> Result<Timeline, CoreError> {
        Err(CoreError::Storage(
            "create_timeline_with_meta not supported by this store".to_owned(),
        ))
    }

    /// Append already-committed events, preserving event ids, seqs, and payload hashes.
    ///
    /// This persistence/import seam preserves historical Events. Fresh
    /// authoring uses the draft or authorized signing seams, whose privacy
    /// checks run before dispatching their committed Event here.
    ///
    /// Used by [`import_timeline_with_id`]. Implementations must be all-or-nothing for the
    /// batch (no partial apply on validation failure). Seqs must be contiguous from
    /// `head + 1`, and each [`EventId`] must be unique in the store.
    ///
    /// The default implementation returns an unsupported-operation error.
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] if the timeline does not exist, or
    /// [`CoreError::Storage`] on conflict / validation failure.
    fn append_committed(
        &mut self,
        _timeline: TimelineId,
        _events: &[Event],
    ) -> Result<(), CoreError> {
        Err(CoreError::Storage(
            "append_committed not supported by this store".to_owned(),
        ))
    }

    /// Delete a timeline and its events.
    ///
    /// Used to roll back a failed [`import_timeline_with_id`] after create succeeded.
    ///
    /// The default implementation returns an unsupported-operation error.
    ///
    /// ADR-099 revision 13: an admitted Fork, meaning a Timeline for which the
    /// store holds a `FAR1` of any origin, is never deleted, so its provenance
    /// lives as long as the store and its id can never be re-created.
    ///
    /// # Errors
    /// Adapters check in this order, and a refusal mutates nothing:
    /// [`CoreError::ErasureContainmentUnavailable`] when direct topology
    /// changes need a host permit; geographic concealment as
    /// [`CoreError::TimelineNotFound`]; [`CoreError::Storage`] if the timeline
    /// still has dependent forks; [`CoreError::AdmittedForkNotDeletable`] for an
    /// admitted Fork; then [`CoreError::TimelineNotFound`] if the timeline does
    /// not exist, even when an orphan `FAR1` names its id. Any I/O failure is
    /// [`CoreError::Storage`].
    fn delete_timeline(&mut self, _id: TimelineId) -> Result<(), CoreError> {
        Err(CoreError::Storage(
            "delete_timeline not supported by this store".to_owned(),
        ))
    }

    /// CoW-aware hash-chain value at `at_seq` on `timeline` (inclusive).
    ///
    /// Used by [`export_timeline_own`] / [`import_timeline_with_id`] to bind fork imports
    /// to parent history.
    ///
    /// The default implementation returns an unsupported-operation error.
    ///
    /// # Errors
    /// Returns [`CoreError::TimelineNotFound`] if the timeline (or an ancestor) is missing,
    /// or [`CoreError::Storage`] if the backend does not support hash chains.
    fn chain_hash_at(&self, _timeline: TimelineId, _at_seq: Seq) -> Result<Hash, CoreError> {
        Err(CoreError::Storage(
            "chain_hash_at not supported by this store".to_owned(),
        ))
    }

    /// Create a timeline and append committed events as one logical import.
    ///
    /// Must roll back a successful create if append or the final fetch fails (via
    /// [`Self::delete_timeline`], or a stronger transactional rollback).
    ///
    /// Default fails closed (object-safe). Prefer overriding with
    /// [`import_committed_with_rollback`] or a transactional backend.
    ///
    /// # Errors
    /// Returns the same classes of error as create/append/get, or a combined rollback error.
    fn import_committed(
        &mut self,
        _meta: TimelineMeta,
        _events: &[Event],
    ) -> Result<Timeline, CoreError> {
        Err(CoreError::Storage(
            "import_committed not supported by this store".to_owned(),
        ))
    }

    /// Load the durable owner-scoped key registry owned by this store, when present.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the backend cannot read the registry
    /// snapshot, or [`CoreError::Serialization`] when the snapshot cannot be
    /// decoded or violates the registry invariants.
    fn load_key_registry(&self) -> Result<Option<crate::KeyRegistryStateV1>, CoreError> {
        Ok(None)
    }

    /// Replace the durable owner-scoped key registry owned by this store.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot persist the
    /// registry snapshot, or [`CoreError::Serialization`] when the supplied
    /// registry is invalid or violates the replacement invariants.
    fn save_key_registry(
        &mut self,
        _registry: &crate::KeyRegistryStateV1,
    ) -> Result<(), CoreError> {
        Err(CoreError::Storage(
            "durable key registry is unsupported by this EventStore".to_owned(),
        ))
    }

    /// Initialize a named ledger Timeline and its durable signing registry.
    ///
    /// Durable adapters should override this operation with one transaction
    /// covering registry validation/persistence and Timeline creation. The
    /// default composes the existing seams and rolls back a newly created
    /// Timeline if registry persistence fails.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the registry changed since the
    /// caller authorized it, when the backend cannot persist the registry or
    /// create the Timeline, or when rollback itself fails.
    #[cfg_attr(test, inline(never))]
    fn initialize_timeline_with_key_registry(
        &mut self,
        name: &str,
        expected_registry: &crate::KeyRegistryStateV1,
    ) -> Result<Timeline, CoreError> {
        let persisted = self.load_key_registry()?;
        if persisted
            .as_ref()
            .is_some_and(|current| current != expected_registry)
        {
            return Err(CoreError::Storage(
                "durable key registry changed during ledger initialization".to_owned(),
            ));
        }

        let Some(timeline) = self
            .list_timelines()?
            .into_iter()
            .find(|timeline| timeline.meta.name.as_deref() == Some(name))
        else {
            let timeline = self.create_timeline(name)?;
            if persisted.is_some() {
                return Ok(timeline);
            }
            return persist_registry_after_timeline_creation(self, timeline, expected_registry);
        };
        if persisted.is_none() {
            self.save_key_registry(expected_registry)?;
        }
        Ok(timeline)
    }

    /// Atomically persist a preallocated ledger Timeline and its signing
    /// registry while the host owns the topology-transition fence. The
    /// preallocated identity lets the host verify the successor inventory
    /// before this durable mutation.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the adapter cannot provide this
    /// preallocated host-transition seam.
    #[cfg_attr(test, inline(never))]
    fn initialize_timeline_with_key_registry_for_host_transition_with_meta(
        &mut self,
        _permit: &ErasureTopologyTransitionPermitV1,
        _meta: &TimelineMeta,
        _expected_registry: &crate::KeyRegistryStateV1,
    ) -> Result<(Timeline, bool), CoreError> {
        Err(CoreError::Storage(
            "preallocated host topology transitions are unsupported by this EventStore".to_owned(),
        ))
    }
    /// Atomically recheck a registry snapshot, create, and append one
    /// authorized non-Timeline or unsigned Event.
    ///
    /// Adapters must hold one serialization boundary from registry recheck
    /// through Event insertion and commit or rollback. A
    /// `TimelineIntegritySigning` signature must use
    /// [`Self::append_timeline_signed_authorized`]. Unsupported adapters fail
    /// closed instead of composing separate lookup and append calls.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the persisted registry differs from
    /// `expected_registry`, the registry is unavailable, or the append fails.
    fn append_signed_authorized(
        &mut self,
        _timeline: TimelineId,
        _expected_registry: &crate::KeyRegistryStateV1,
        _create_event: &mut dyn FnMut(&crate::KeyRegistryStateV1, Seq) -> Result<Event, CoreError>,
    ) -> Result<(), CoreError> {
        Err(CoreError::Storage(
            "transactional key registry signing is unavailable for this EventStore".to_owned(),
        ))
    }

    /// Finalize, authorize, sign, insert, and commit one Timeline Event atomically.
    ///
    /// The adapter assigns the Event ID, local and origin sequence, wall time,
    /// and payload hash before it invokes `sign`. The callback receives only
    /// the immutable exact envelope and payload, while the adapter holds the
    /// registry serialization boundary through commit or rollback. A signature
    /// is returned only as part of a committed Event. Unsupported adapters
    /// fail closed.
    ///
    /// # Errors
    /// Rejects unavailable or changed registry state, invalid envelope fields,
    /// failed authorization or signing, and any insertion or commit failure.
    fn append_timeline_signed_authorized(
        &mut self,
        _timeline: TimelineId,
        _expected_registry: &crate::KeyRegistryStateV1,
        _draft: EventDraft,
        _identity: crate::KeyIdentityV1,
        _material_digest: Hash,
        _public_verification_key: crate::PublicKey,
        _sign: &mut dyn FnMut(
            &mut crate::KeyRegistryStateV1,
            &crate::TimelineEventEnvelopeV1,
            &CanonicalBytes,
        ) -> Result<crate::Signature, CoreError>,
    ) -> Result<Event, CoreError> {
        Err(CoreError::Storage(
            "atomic Timeline signing is unavailable for this EventStore".to_owned(),
        ))
    }

    /// Persist the `DestructionPending` state and return the resulting snapshot.
    ///
    /// This is intentionally separate from [`Self::complete_key_registry_destruction`].
    /// An owned-material adapter must delete its private bytes between these
    /// durable commits; a crash in that interval therefore leaves authorization
    /// revoked and the request recoverable rather than falsely claiming a final
    /// tombstone.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the registry is unavailable, the
    /// request is invalid, the key is a person key with a resident key row,
    /// which changes only together with its record, or persistence fails.
    fn begin_key_registry_destruction(
        &mut self,
        _request: crate::KeyDestructionRequestV1,
    ) -> Result<
        (
            crate::KeyDestructionBeginOutcomeV1,
            crate::KeyRegistryStateV1,
        ),
        CoreError,
    > {
        Err(CoreError::Storage(
            "transactional key registry destruction is unavailable for this EventStore".to_owned(),
        ))
    }

    /// Persist the final `Destroyed` tombstone after private-material deletion
    /// has been acknowledged by the owned-material adapter.
    ///
    /// # Errors
    /// Returns [`CoreError::Storage`] when the registry is unavailable, the
    /// request/receipt is invalid, the key is a person key with a resident key
    /// row, or persistence fails.
    fn complete_key_registry_destruction(
        &mut self,
        _request: crate::KeyDestructionRequestV1,
        _deletion_receipt: crate::Hash,
    ) -> Result<(crate::KeyDestructionOutcomeV1, crate::KeyRegistryStateV1), CoreError> {
        Err(CoreError::Storage(
            "transactional key registry destruction is unavailable for this EventStore".to_owned(),
        ))
    }
}

/// Map the payload-free erasure decision into the `EventStore` error domain.
#[must_use]
pub const fn erasure_containment_error(error: ErasureContainmentErrorV1) -> CoreError {
    match error {
        ErasureContainmentErrorV1::AccessFrozen => CoreError::ErasureAccessFrozen,
        ErasureContainmentErrorV1::RecoveryUnavailable => CoreError::ErasureContainmentUnavailable,
    }
}

impl crate::AdapterRecordingStoreV1 for dyn EventStore + '_ {
    fn open_adapter_recording_session(
        &mut self,
        session: crate::AdapterRecordingSessionV1,
    ) -> Result<(), crate::AdapterRecordingStoreErrorV1> {
        EventStore::adapter_recording_open_session(self, session)
    }

    fn reserve_adapter_call(
        &mut self,
        owner_reference: Hash,
        run_operation_id: Hash,
        reservation: crate::AdapterCallReservationV1,
    ) -> Result<crate::AdapterCallReservationOutcomeV1, crate::AdapterRecordingStoreErrorV1> {
        EventStore::adapter_recording_reserve_call(
            self,
            owner_reference,
            run_operation_id,
            reservation,
        )
    }

    fn complete_adapter_call(
        &mut self,
        owner_reference: Hash,
        run_operation_id: Hash,
        global_call_index: u64,
        output_bytes: Vec<u8>,
    ) -> Result<(), crate::AdapterRecordingStoreErrorV1> {
        EventStore::adapter_recording_complete_call(
            self,
            owner_reference,
            run_operation_id,
            global_call_index,
            output_bytes,
        )
    }

    fn close_adapter_recording_session(
        &mut self,
        owner_reference: Hash,
        run_operation_id: Hash,
    ) -> Result<Vec<u8>, crate::AdapterRecordingStoreErrorV1> {
        EventStore::adapter_recording_close_session(self, owner_reference, run_operation_id)
    }

    fn read_closed_adapter_recording_session(
        &self,
        owner_reference: Hash,
        run_operation_id: Hash,
    ) -> Result<Option<Vec<u8>>, crate::AdapterRecordingStoreErrorV1> {
        EventStore::adapter_recording_read_closed_session(self, owner_reference, run_operation_id)
    }

    fn abort_adapter_recording_session(
        &mut self,
        owner_reference: Hash,
        run_operation_id: Hash,
    ) -> Result<(), crate::AdapterRecordingStoreErrorV1> {
        EventStore::adapter_recording_abort_session(self, owner_reference, run_operation_id)
    }
}

fn persist_registry_after_timeline_creation<S: EventStore + ?Sized>(
    store: &mut S,
    timeline: Timeline,
    expected_registry: &crate::KeyRegistryStateV1,
) -> Result<Timeline, CoreError> {
    if let Err(error) = store.save_key_registry(expected_registry) {
        return match store.delete_timeline(timeline.id()) {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(CoreError::Storage(format!(
                "ledger initialization failed ({error}); Timeline rollback also failed ({rollback_error})"
            ))),
        };
    }
    Ok(timeline)
}

/// Export a timeline's **logical** event stream as a portable snapshot.
///
/// Uses [`EventStore::read`], which stitches parent history into forked children and
/// renumbers seqs. [`Timeline::head`] is rewritten to the logical stream head (last
/// event seq, or zero if empty).
///
/// When the source was a fork, `fork_point` is cleared and every event receives a
/// **fresh** [`EventId`] (causation links remapped within the export; signatures
/// cleared, origin rebound to the new root). That yields an independent root
/// that will not collide with parent `EventId`s on import. For `CoW` fork
/// round-trips that must keep `fork_point` and
/// original ids, use [`export_timeline_own`].
///
/// # Errors
/// Returns [`CoreError::ArtifactUnavailable`] when the evaluated export
/// closure is not authoritative, or [`CoreError::TimelineNotFound`] if the
/// timeline does not exist.
pub fn export_timeline(
    store: &dyn EventStore,
    id: TimelineId,
    artifact_digest: crate::ErasureReferenceV1,
    evaluation: &crate::ReplayClaimEvaluationV1,
) -> Result<TimelineExport, CoreError> {
    evaluation
        .require_authoritative_use(crate::ErasureArtifactClassV1::Export, artifact_digest)
        .map_err(|_| CoreError::ArtifactUnavailable)
        .and_then(|()| {
            export_timeline_using(
                store.get_timeline(id),
                || store.read(id, SeqRange::all()),
                id,
            )
        })
        .map(|mut export| {
            let was_fork = export.timeline.meta.fork_point.take().is_some();
            if was_fork {
                materialize_fork_export_as_root(&mut export);
            }
            export.parent_fork_hash = None;
            export.timeline.head = export
                .events
                .last()
                .map_or(crate::clock::Seq::ZERO, |event| event.seq);
            export
        })
}

/// Export only events stored on this timeline (no stitch / renumber) — preferred `CoW` name.
///
/// Preserves [`TimelineMeta::fork_point`] so [`import_timeline_with_id`] can recreate
/// a copy-on-write child. **Parent timeline must already exist at the destination.**
/// Records [`TimelineExport::parent_fork_hash`] so the destination can reject a
/// divergent parent history.
///
/// Same implementation as [`export_timeline_raw`] (kept for existing call sites) and
/// [`export_timeline_cow`].
///
/// # Errors
/// Returns [`CoreError::ArtifactUnavailable`] when the evaluated export
/// closure is not authoritative, or [`CoreError::TimelineNotFound`] if the
/// timeline does not exist.
pub fn export_timeline_own(
    store: &dyn EventStore,
    id: TimelineId,
    artifact_digest: crate::ErasureReferenceV1,
    evaluation: &crate::ReplayClaimEvaluationV1,
) -> Result<TimelineExport, CoreError> {
    export_timeline_raw(store, id, artifact_digest, evaluation)
}

/// Alias for [`export_timeline_own`] (copy-on-write / identity-preserving export).
pub use export_timeline_own as export_timeline_cow;

/// Export only events stored on this timeline (no stitch / renumber).
///
/// Prefer [`export_timeline_own`], which has the same behavior.
///
/// Preserves [`TimelineMeta::fork_point`] so [`import_timeline_with_id`] can recreate
/// a copy-on-write child. Parent timeline must already exist at the destination.
/// Records [`TimelineExport::parent_fork_hash`] so the destination can reject a
/// divergent parent history.
///
/// # Errors
/// Returns [`CoreError::ArtifactUnavailable`] when the evaluated export
/// closure is not authoritative, or [`CoreError::TimelineNotFound`] if the
/// timeline does not exist.
pub fn export_timeline_raw(
    store: &dyn EventStore,
    id: TimelineId,
    artifact_digest: crate::ErasureReferenceV1,
    evaluation: &crate::ReplayClaimEvaluationV1,
) -> Result<TimelineExport, CoreError> {
    evaluation
        .require_authoritative_use(crate::ErasureArtifactClassV1::Export, artifact_digest)
        .map_err(|_| CoreError::ArtifactUnavailable)
        .and_then(|()| {
            export_timeline_using(
                store.get_timeline(id),
                || store.read_own(id, SeqRange::all()),
                id,
            )
        })
        .and_then(|mut export| {
            if let Some((parent, at_seq)) = export.timeline.meta.fork_point {
                store
                    .chain_hash_at(parent, at_seq)
                    .inspect_err(|_| {
                        let _ = export.zeroize_plaintext_staging();
                    })
                    .map(|parent_hash| {
                        export.parent_fork_hash = Some(parent_hash);
                        export
                    })
            } else {
                Ok(export)
            }
        })
}

/// Import a previously exported timeline as a **new** logical clone.
///
/// Creates a fresh [`TimelineId`], converts events to [`EventDraft`]s, and appends
/// via [`EventStore::append`] — so **event ids are reminted**, seqs restart from the
/// store. This changes Event identity and sequence, so the imported drafts
/// clear signatures and signature identities (`EventDraft` has neither field).
///
/// For identity-preserving `CoW` sync, use [`export_timeline_own`] +
/// [`import_timeline_with_id`] instead. Crypto-checked identity import remains
/// unavailable until the normative `TimelineEventEnvelopeV1` verifier is added
/// under #202.
///
/// # Errors
/// Returns a [`CoreError::Storage`] error if the timeline already exists or on I/O failure.
pub fn import_timeline(
    store: &mut dyn EventStore,
    export: TimelineExport,
) -> Result<Timeline, CoreError> {
    let TimelineExport {
        timeline,
        events,
        parent_fork_hash: _,
    } = export;
    let name = timeline.meta.name.unwrap_or_default();
    ensure_import_events_are_non_geographic(&events).and_then(|()| {
        let create_result = store.create_timeline(&name);
        import_timeline_using(create_result, events, |timeline_id, drafts| {
            store.append(timeline_id, drafts)
        })
    })
}

/// Import a timeline snapshot preserving the original [`TimelineId`] and event IDs.
///
/// Requires the backend to implement [`EventStore::create_timeline_with_meta`],
/// [`EventStore::append_committed`], [`EventStore::delete_timeline`], and
/// [`EventStore::chain_hash_at`] (Memory + `SQLite` do; test stubs may not).
///
/// An owned Timeline that isn't a host one is refused; moving a person's data
/// to another host is the export route's work.
///
/// Forked exports must come from [`export_timeline_own`] (own events + `fork_point` +
/// `parent_fork_hash`). Logical [`export_timeline`] snapshots of forks are flattened
/// (no `fork_point`).
///
/// **Import parent before child.** A forked child whose parent is missing at the
/// destination will fail.
///
/// Uses [`EventStore::import_committed`] so backends can apply create+append atomically.
/// The default import rolls back via delete on any failure after create, including a
/// failed final timeline fetch. If rollback delete also fails, the combined error is
/// returned (the id may remain occupied).
///
/// Signatures are persisted as opaque blobs. This is a trusted replication
/// primitive and makes no cryptographic integrity claim about signed Events.
/// A caller must not treat an Event imported here as verified merely because
/// its signature bytes were preserved. `TimelineIntegritySigning` requires
/// verification of the complete `TimelineEventEnvelopeV1`; payload-only
/// `verify_for_role` is insufficient. Untrusted signed input belongs at a
/// verified import boundary with the normative Timeline envelope verifier.
///
/// # Errors
/// Returns a [`CoreError::Storage`] error if a timeline with that ID already exists,
/// if the backend returns a different id, if a fork parent is missing / beyond head /
/// hash-mismatched, or on I/O failure.
pub fn import_timeline_with_id(
    store: &mut dyn EventStore,
    export: TimelineExport,
) -> Result<Timeline, CoreError> {
    let TimelineExport {
        timeline,
        events,
        parent_fork_hash,
    } = export;

    ensure_import_keeps_no_owned_identity(&timeline.meta).and_then(|()| {
        ensure_import_events_are_non_geographic(&events)?;
        if let Some((parent, at_seq)) = timeline.meta.fork_point {
            let expected = parent_fork_hash.ok_or_else(|| {
                CoreError::Storage(
                    "forked import requires parent_fork_hash (use export_timeline_own)".to_owned(),
                )
            })?;
            let actual = store.chain_hash_at(parent, at_seq)?;
            if actual != expected {
                return Err(CoreError::Storage(
                    "fork parent chain hash mismatch".to_owned(),
                ));
            }
        }

        store.import_committed(timeline.meta, &events)
    })
}

/// An owned Timeline, unless a host one, is sealed under its owner's key, so
/// its stored bytes and chain can't move to another store with its ids.
fn ensure_import_keeps_no_owned_identity(meta: &TimelineMeta) -> Result<(), CoreError> {
    if meta.owner.is_some() && !crate::fixed_host_timelines().contains(&meta.id) {
        Err(CoreError::Storage(
            "an owned Timeline can't be copied with its ids".to_owned(),
        ))
    } else {
        Ok(())
    }
}

/// Refuse protected evidence before a generic import creates or mutates a Timeline.
fn ensure_import_events_are_non_geographic(events: &[Event]) -> Result<(), CoreError> {
    if events
        .iter()
        .any(|event| crate::is_geographic_event_type(&event.event_type))
    {
        Err(CoreError::Storage(
            "generic import of geographic evidence is disabled".to_owned(),
        ))
    } else {
        Ok(())
    }
}

/// Default create→append→fetch import with delete-based rollback.
///
/// Used by [`MemoryStore`](../../../../pos-store) and test stubs. `SQLite` overrides
/// [`EventStore::import_committed`] with a single transaction instead.
///
/// # Errors
/// Returns create/append/get errors, or a combined error when rollback delete fails.
pub fn import_committed_with_rollback(
    store: &mut dyn EventStore,
    meta: TimelineMeta,
    events: &[Event],
) -> Result<Timeline, CoreError> {
    let expected_id = meta.id;
    let created = store.create_timeline_with_meta(meta)?;
    if created.id() != expected_id {
        return Err(rollback_import(
            store,
            created.id(),
            CoreError::Storage("store did not honour requested TimelineId".to_owned()),
        ));
    }
    if let Err(err) = store.append_committed(expected_id, events) {
        return Err(rollback_import(store, expected_id, err));
    }
    match store.get_timeline(expected_id) {
        Ok(Some(tl)) => Ok(tl),
        Ok(None) => Err(rollback_import(
            store,
            expected_id,
            CoreError::TimelineNotFound(expected_id),
        )),
        Err(err) => Err(rollback_import(store, expected_id, err)),
    }
}

/// Delete a partially imported timeline; if delete fails, combine with the original error.
fn rollback_import(store: &mut dyn EventStore, id: TimelineId, err: CoreError) -> CoreError {
    match store.delete_timeline(id) {
        Ok(()) => err,
        Err(del_err) => CoreError::Storage(format!(
            "import failed ({err}); rollback delete also failed ({del_err})"
        )),
    }
}

/// Flatten a forked logical export into an independent root: new event ids, remapped
/// causation, cleared signatures (they bound the old identities).
fn materialize_fork_export_as_root(export: &mut TimelineExport) {
    use crate::ids::EventId;
    use std::collections::HashMap;

    let new_ids: Vec<EventId> = export.events.iter().map(|_| EventId::new()).collect();
    let id_map: HashMap<EventId, EventId> = export
        .events
        .iter()
        .zip(new_ids.iter().copied())
        .map(|(event, new_id)| (event.id, new_id))
        .collect();
    for (event, new_id) in export.events.iter_mut().zip(new_ids) {
        event.id = new_id;
        if let Some(cid) = event.causation_id {
            event.causation_id = id_map.get(&cid).copied();
        }
        event.signature = None;
        event.signature_identity = None;
        event.origin = Some(crate::EventOriginV1 {
            origin_timeline_id: export.timeline.id(),
            origin_logical_seq: event.seq,
        });
    }
}

/// Validate a committed-event batch before apply: sort, contiguous seqs from `head+1`,
/// payload-hash integrity via `hasher`, and unique event ids (via `id_is_taken`).
///
/// # Errors
/// Returns [`CoreError::Storage`] when validation fails.
pub fn validate_committed_batch(
    head: Seq,
    events: &[Event],
    id_is_taken: &mut dyn FnMut(&crate::ids::EventId) -> bool,
    hasher: &dyn Hasher,
) -> Result<Vec<Event>, CoreError> {
    if events.is_empty() {
        return Ok(Vec::new());
    }

    let mut ordered = events.to_vec();
    ordered.sort_by_key(|e| e.seq.as_u64());

    let mut expected = head.next();
    let mut seen = std::collections::HashSet::new();
    for event in &ordered {
        validate_event_signature(event)?;
        if event.seq.as_u64() == 0 {
            return Err(CoreError::Storage(
                "committed event seq must be >= 1".to_owned(),
            ));
        }
        if event.seq != expected {
            return Err(CoreError::Storage(format!(
                "committed event seq {} is not contiguous (expected {})",
                event.seq.as_u64(),
                expected.as_u64()
            )));
        }
        if !seen.insert(event.id) || id_is_taken(&event.id) {
            return Err(CoreError::Storage(format!(
                "duplicate EventId on committed import: {}",
                event.id
            )));
        }
        if hasher.hash_payload(&event.payload) != event.payload_hash {
            return Err(CoreError::Storage(
                "payload_hash mismatch on committed import".to_owned(),
            ));
        }
        expected = expected.next();
    }
    Ok(ordered)
}

/// Validate the owner/role/epoch binding of a committed event signature.
///
/// An unsigned event has neither field. A signed event must carry a non-zero
/// Timeline-integrity identity; an identity without a signature is never valid.
/// The former ADR-041 subject-data-key signed-event shape is rejected rather
/// than interpreted as a compatibility case. Existing historical signatures
/// remain mathematically verifiable through their retained public keys, but
/// no private key migration or re-issuance is supported.
///
/// # Errors
///
/// Returns [`CoreError::Storage`] when the two fields are inconsistent or the
/// identity is not eligible to sign.
pub fn validate_event_signature(event: &Event) -> Result<(), CoreError> {
    match (event.signature.as_ref(), event.signature_identity) {
        (None, None) => Ok(()),
        (Some(_), None) => Err(CoreError::Storage(
            "signed event must carry an owner/role/epoch identity".to_owned(),
        )),
        (Some(_), Some(identity)) => {
            if identity.epoch == 0 || identity.role != crate::KeyRoleV1::TimelineIntegritySigning {
                return Err(CoreError::Storage(
                    "signed event must carry a TimelineIntegritySigning owner/role/epoch identity"
                        .to_owned(),
                ));
            }
            Ok(())
        }
        (None, Some(_)) => Err(CoreError::Storage(
            "signed event must carry a signature for its owner/role/epoch identity".to_owned(),
        )),
    }
}

fn export_timeline_using<F>(
    timeline_result: Result<Option<Timeline>, CoreError>,
    read_events: F,
    id: TimelineId,
) -> Result<TimelineExport, CoreError>
where
    F: FnOnce() -> Result<Vec<Event>, CoreError>,
{
    let Some(mut timeline) = timeline_result? else {
        return Err(CoreError::TimelineNotFound(id));
    };
    let timeline_name = timeline.meta.name.take().map(Zeroizing::new);
    let events = read_events()?;
    timeline.meta.name = timeline_name.map(|mut name| std::mem::take(&mut *name));
    Ok(TimelineExport {
        timeline,
        events,
        parent_fork_hash: None,
    })
}

fn import_timeline_using<A>(
    create_result: Result<Timeline, CoreError>,
    events: Vec<Event>,
    append: A,
) -> Result<Timeline, CoreError>
where
    A: FnOnce(TimelineId, &[EventDraft]) -> Result<Vec<Event>, CoreError>,
{
    let tl = create_result?;
    let drafts: Vec<EventDraft> = events
        .into_iter()
        .map(|e| {
            let mut draft = EventDraft::new(e.entity, e.event_type, e.payload);
            draft.causation_id = e.causation_id;
            draft.correlation_id = e.correlation_id;
            draft.schema_version = e.schema_version;
            draft.wall_time = Some(e.wall_time);
            draft
        })
        .collect();
    append(tl.id(), &drafts)?;
    Ok(tl)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::{
        clock::{Seq, WallTime},
        consent::ConsentAuthority,
        consent_authority::ConsentAuthorityOriginV1,
        crypto::Hash,
        event::{CanonicalBytes, EventDraft, Kind, SchemaVersion},
        ids::{EntityId, EventId, TimelineId},
        timeline::{Timeline, TimelineMeta},
    };
    use std::fmt::Debug;

    #[test]
    fn only_an_owned_timeline_that_is_no_host_one_keeps_its_ids_to_itself() {
        let owned = TimelineMeta::root_owned("owned", EntityId::new());
        assert!(matches!(
            ensure_import_keeps_no_owned_identity(&owned),
            Err(CoreError::Storage(text)) if text == "an owned Timeline can't be copied with its ids"
        ));
        let host = TimelineMeta {
            id: crate::local_principal_consent_timeline(),
            ..owned
        };
        for copied in [host, TimelineMeta::root("unowned")] {
            assert!(ensure_import_keeps_no_owned_identity(&copied).is_ok());
        }
    }

    const EXPORT_DIGEST: crate::ErasureReferenceV1 =
        crate::ErasureReferenceV1::from_digest([201; 32]);

    fn export_evaluation() -> crate::ReplayClaimEvaluationV1 {
        export_evaluation_for(
            crate::ArtifactStateV1::Retained,
            crate::ArtifactTransitionRuleV1::PreserveExact,
        )
    }

    fn export_evaluation_for(
        state: crate::ArtifactStateV1,
        transition_rule: crate::ArtifactTransitionRuleV1,
    ) -> crate::ReplayClaimEvaluationV1 {
        crate::ReplayClaimEvaluatorV1::evaluate(
            crate::ErasureReplayClaimV1::Exact,
            &[crate::ArtifactClaimInputV1 {
                registration: crate::RegisteredArtifactV1::new(
                    crate::ErasureArtifactClassV1::Export,
                    EXPORT_DIGEST,
                    crate::ArtifactDataClassV1::StructuralAuditMetadata,
                    None,
                    crate::ErasureReferenceV1::from_digest([202; 32]),
                    crate::ArtifactOptionalityV1::Required,
                    transition_rule,
                ),
                current_claim: crate::ErasureReplayClaimV1::Exact,
                state,
            }],
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
    }

    #[test]
    fn export_rejects_erased_artifact_before_reading_store_bytes() {
        let store = TrivialStore::new();
        let evaluation = export_evaluation_for(
            crate::ArtifactStateV1::Erased,
            crate::ArtifactTransitionRuleV1::Remove,
        );
        let result = super::export_timeline(&store, TimelineId::new(), EXPORT_DIGEST, &evaluation);
        match result {
            Err(CoreError::ArtifactUnavailable) => {}
            other => std::panic::resume_unwind(Box::new(format!(
                "expected unavailable export, got {other:?}"
            ))),
        }
    }

    fn export_timeline(
        store: &dyn EventStore,
        id: TimelineId,
    ) -> Result<TimelineExport, CoreError> {
        super::export_timeline(store, id, EXPORT_DIGEST, &export_evaluation())
    }

    fn export_timeline_raw(
        store: &dyn EventStore,
        id: TimelineId,
    ) -> Result<TimelineExport, CoreError> {
        super::export_timeline_raw(store, id, EXPORT_DIGEST, &export_evaluation())
    }

    fn export_timeline_own(
        store: &dyn EventStore,
        id: TimelineId,
    ) -> Result<TimelineExport, CoreError> {
        super::export_timeline_own(store, id, EXPORT_DIGEST, &export_evaluation())
    }

    fn export_timeline_cow(
        store: &dyn EventStore,
        id: TimelineId,
    ) -> Result<TimelineExport, CoreError> {
        super::export_timeline_cow(store, id, EXPORT_DIGEST, &export_evaluation())
    }

    trait TestResultExt<T, E> {
        fn test_err(self) -> Result<E, Box<dyn std::error::Error>>;
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error>>;
    }

    impl<T, E: Debug> TestResultExt<T, E> for Result<T, E> {
        fn test_err(self) -> Result<E, Box<dyn std::error::Error>> {
            self.err().ok_or_else(|| "expected an error".into())
        }

        fn test_ok(self) -> Result<T, Box<dyn std::error::Error>> {
            self.map_err(|error| format!("unexpected error: {error:?}").into())
        }
    }

    trait TestOptionExt<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error>>;
    }

    impl<T> TestOptionExt<T> for Option<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error>> {
            self.ok_or_else(|| "expected a value".into())
        }
    }

    // The EventStore trait lives here; implementations are in pos-store.
    // These tests verify the trait contract is sound (not that it compiles with an impl).

    /// Minimal in-memory store used only for trait-level tests in pos-core.
    struct TrivialStore {
        counter: u64,
    }

    impl TrivialStore {
        fn new() -> Self {
            Self { counter: 0 }
        }
    }

    /// Store that fails selected operations for export/import error-path coverage.
    struct FlakyStore {
        mode: FlakyMode,
        counter: u64,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FlakyMode {
        GetTimelineErr,
        GetTimelineMissing,
        ReadErr,
        CreateTimelineErr,
        AppendErr,
        Healthy,
    }

    impl FlakyStore {
        fn new(mode: FlakyMode) -> Self {
            Self { mode, counter: 0 }
        }

        fn healthy_timeline() -> Timeline {
            Timeline::new(TimelineMeta::root("flaky"))
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl EventStore for FlakyStore {
        fn create_timeline(&mut self, _name: &str) -> Result<Timeline, CoreError> {
            if self.mode == FlakyMode::CreateTimelineErr {
                return Err(CoreError::Storage("create_timeline failed".to_owned()));
            }
            Ok(Self::healthy_timeline())
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            if self.mode == FlakyMode::AppendErr {
                return Err(CoreError::Storage("append failed".to_owned()));
            }
            let events = drafts
                .iter()
                .map(|d| {
                    self.counter += 1;
                    Event {
                        id: EventId::new(),
                        entity: d.entity,
                        event_type: d.event_type.clone(),
                        payload: d.payload.clone(),
                        wall_time: d.wall_time.unwrap_or_else(WallTime::now),
                        seq: Seq::from_u64(self.counter),
                        causation_id: d.causation_id,
                        correlation_id: d.correlation_id,
                        schema_version: d.schema_version,
                        signature: None,
                        signature_identity: None,
                        origin: None,
                        payload_hash: Hash::from_bytes([0u8; 32]),
                    }
                })
                .collect();
            Ok(events)
        }

        fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            if self.mode == FlakyMode::ReadErr {
                return Err(CoreError::Storage("read failed".to_owned()));
            }
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: Seq,
            _name: &str,
        ) -> Result<Timeline, CoreError> {
            Ok(Timeline::new(TimelineMeta::root("fork")))
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            Ok(Vec::new())
        }

        fn get_timeline(&self, _id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            match self.mode {
                FlakyMode::GetTimelineErr => {
                    Err(CoreError::Storage("get_timeline failed".to_owned()))
                }
                FlakyMode::GetTimelineMissing => Ok(None),
                _ => Ok(Some(Self::healthy_timeline())),
            }
        }
    }

    impl EventStore for TrivialStore {
        fn create_timeline(&mut self, _name: &str) -> Result<Timeline, CoreError> {
            let meta = TimelineMeta::root("test");
            Ok(Timeline::new(meta))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            let events = drafts
                .iter()
                .map(|d| {
                    self.counter += 1;
                    Event {
                        id: EventId::new(),
                        entity: d.entity,
                        event_type: d.event_type.clone(),
                        payload: d.payload.clone(),
                        wall_time: d.wall_time.unwrap_or_else(WallTime::now),
                        seq: Seq::from_u64(self.counter),
                        causation_id: d.causation_id,
                        correlation_id: d.correlation_id,
                        schema_version: d.schema_version,
                        signature: None,
                        signature_identity: None,
                        origin: None,
                        payload_hash: Hash::from_bytes([0u8; 32]),
                    }
                })
                .collect();
            Ok(events)
        }

        fn append_bounded(
            &mut self,
            _timeline: TimelineId,
            _drafts: &[EventDraft],
            _max_owned_events: u64,
        ) -> Result<Option<Vec<Event>>, CoreError> {
            Err(CoreError::Storage(
                "generic bounded adapter rejects consent drafts".to_owned(),
            ))
        }

        fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: Seq,
            _name: &str,
        ) -> Result<Timeline, CoreError> {
            let meta = TimelineMeta::root("fork");
            Ok(Timeline::new(meta))
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            Ok(Vec::new())
        }

        fn get_timeline(&self, _id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            Ok(None)
        }
    }

    #[test]
    fn event_store_recording_bridge_preserves_fail_closed_defaults() {
        let owner_reference = Hash::from_bytes([1; 32]);
        let run_operation_id = Hash::from_bytes([2; 32]);
        let world_handle = crate::WorldReplayHandleV1::new(crate::WorldReplayHandleInputV1 {
            owner_reference,
            timeline_id: TimelineId::new(),
            cut_id: 1,
            commit_receipt_digest: Hash::from_bytes([3; 32]),
            recording_receipt_digest: Hash::from_bytes([4; 32]),
            logical_head: 0,
            stitched_head_hash: Hash::from_bytes([5; 32]),
        })
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let admission = crate::AdapterAdmissionV1::new(crate::AdapterAdmissionInputV1 {
            owner_reference,
            configuration_generation: 1,
            scope_digest: Hash::from_bytes([6; 32]),
            entries: Vec::new(),
        })
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let schema_digest = crate::public_adapter_schema_digest_v1();
        let session = crate::AdapterRecordingSessionV1::new(
            owner_reference,
            world_handle,
            run_operation_id,
            admission,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let invocation = crate::AdapterInvocationV1::new(crate::AdapterInvocationInputV1 {
            adapter_id: "adapter".to_owned(),
            provider_id: "provider".to_owned(),
            operation_id: "read".to_owned(),
            protocol_version: 1,
            request_schema_digest: schema_digest,
            response_schema_digest: schema_digest,
            configuration_digest: Hash::from_bytes([9; 32]),
            global_call_index: 0,
            exact_request_payload: Vec::new(),
        })
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let reservation = crate::AdapterCallReservationV1::new(
            crate::PluginId::new(),
            0,
            invocation,
            Hash::from_bytes([10; 32]),
            0,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let concrete_store = TrivialStore::new();
        let mut store: Box<dyn EventStore> = Box::new(concrete_store);
        let unavailable = crate::AdapterRecordingStoreErrorV1::StorageFailure;

        assert_eq!(
            crate::AdapterRecordingStoreV1::open_adapter_recording_session(&mut *store, session,),
            Err(unavailable)
        );
        assert_eq!(
            crate::AdapterRecordingStoreV1::reserve_adapter_call(
                &mut *store,
                owner_reference,
                run_operation_id,
                reservation,
            ),
            Err(unavailable)
        );
        assert_eq!(
            crate::AdapterRecordingStoreV1::complete_adapter_call(
                &mut *store,
                owner_reference,
                run_operation_id,
                0,
                Vec::new(),
            ),
            Err(unavailable)
        );
        assert_eq!(
            crate::AdapterRecordingStoreV1::close_adapter_recording_session(
                &mut *store,
                owner_reference,
                run_operation_id,
            ),
            Err(unavailable)
        );
        assert_eq!(
            crate::AdapterRecordingStoreV1::read_closed_adapter_recording_session(
                &*store,
                owner_reference,
                run_operation_id,
            ),
            Err(unavailable)
        );
        assert_eq!(
            crate::AdapterRecordingStoreV1::abort_adapter_recording_session(
                &mut *store,
                owner_reference,
                run_operation_id,
            ),
            Err(unavailable)
        );
    }

    #[test]
    fn stores_without_recording_support_fail_closed_for_every_recording_operation() {
        let owner_reference = Hash::from_bytes([1; 32]);
        let run_operation_id = Hash::from_bytes([2; 32]);
        let world_handle = crate::WorldReplayHandleV1::new(crate::WorldReplayHandleInputV1 {
            owner_reference,
            timeline_id: TimelineId::new(),
            cut_id: 1,
            commit_receipt_digest: Hash::from_bytes([3; 32]),
            recording_receipt_digest: Hash::from_bytes([4; 32]),
            logical_head: 0,
            stitched_head_hash: Hash::from_bytes([5; 32]),
        })
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let admission = crate::AdapterAdmissionV1::new(crate::AdapterAdmissionInputV1 {
            owner_reference,
            configuration_generation: 1,
            scope_digest: Hash::from_bytes([6; 32]),
            entries: Vec::new(),
        })
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let schema_digest = crate::public_adapter_schema_digest_v1();
        let session = crate::AdapterRecordingSessionV1::new(
            owner_reference,
            world_handle,
            run_operation_id,
            admission,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let invocation = crate::AdapterInvocationV1::new(crate::AdapterInvocationInputV1 {
            adapter_id: "adapter".to_owned(),
            provider_id: "provider".to_owned(),
            operation_id: "read".to_owned(),
            protocol_version: 1,
            request_schema_digest: schema_digest,
            response_schema_digest: schema_digest,
            configuration_digest: Hash::from_bytes([9; 32]),
            global_call_index: 0,
            exact_request_payload: Vec::new(),
        })
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let reservation = crate::AdapterCallReservationV1::new(
            crate::PluginId::new(),
            0,
            invocation,
            Hash::from_bytes([10; 32]),
            0,
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let mut store = TrivialStore::new();
        let unavailable = crate::AdapterRecordingStoreErrorV1::StorageFailure;

        assert_eq!(
            EventStore::adapter_recording_open_session(&mut store, session),
            Err(unavailable)
        );
        assert_eq!(
            EventStore::adapter_recording_reserve_call(
                &mut store,
                owner_reference,
                run_operation_id,
                reservation,
            ),
            Err(unavailable)
        );
        assert_eq!(
            EventStore::adapter_recording_complete_call(
                &mut store,
                owner_reference,
                run_operation_id,
                0,
                Vec::new(),
            ),
            Err(unavailable)
        );
        assert_eq!(
            EventStore::adapter_recording_close_session(
                &mut store,
                owner_reference,
                run_operation_id,
            ),
            Err(unavailable)
        );
        assert_eq!(
            EventStore::adapter_recording_read_closed_session(
                &store,
                owner_reference,
                run_operation_id,
            ),
            Err(unavailable)
        );
        assert_eq!(
            EventStore::adapter_recording_abort_session(
                &mut store,
                owner_reference,
                run_operation_id,
            ),
            Err(unavailable)
        );
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum InitializationFailure {
        None,
        Load,
        List,
        Create,
        Save,
    }

    struct RegistryStore {
        registry: Option<crate::KeyRegistryStateV1>,
        timeline: Option<Timeline>,
        appended: bool,
        initialization_failure: InitializationFailure,
    }

    impl RegistryStore {
        fn new(registry: crate::KeyRegistryStateV1) -> Self {
            Self {
                registry: Some(registry),
                timeline: Some(Timeline::new(TimelineMeta::root("registry"))),
                appended: false,
                initialization_failure: InitializationFailure::None,
            }
        }
    }

    impl EventStore for RegistryStore {
        fn create_timeline(&mut self, _name: &str) -> Result<Timeline, CoreError> {
            if self.initialization_failure == InitializationFailure::Create {
                return Err(CoreError::Storage("create_timeline failed".to_owned()));
            }
            Ok(Timeline::new(TimelineMeta::root("registry-created")))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            _drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: Seq,
            _name: &str,
        ) -> Result<Timeline, CoreError> {
            Ok(Timeline::new(TimelineMeta::root("registry-fork")))
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            if self.initialization_failure == InitializationFailure::List {
                return Err(CoreError::Storage("list_timelines failed".to_owned()));
            }
            Ok(self.timeline.clone().into_iter().collect())
        }

        fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            Ok(self.timeline.clone().filter(|timeline| timeline.id() == id))
        }

        fn load_key_registry(&self) -> Result<Option<crate::KeyRegistryStateV1>, CoreError> {
            if self.initialization_failure == InitializationFailure::Load {
                return Err(CoreError::Storage("load_key_registry failed".to_owned()));
            }
            Ok(self.registry.clone())
        }

        fn save_key_registry(
            &mut self,
            registry: &crate::KeyRegistryStateV1,
        ) -> Result<(), CoreError> {
            if self.initialization_failure == InitializationFailure::Save {
                return Err(CoreError::Storage("save_key_registry failed".to_owned()));
            }
            self.registry = Some(registry.clone());
            Ok(())
        }

        fn append_committed(
            &mut self,
            _timeline: TimelineId,
            _events: &[Event],
        ) -> Result<(), CoreError> {
            self.appended = true;
            Ok(())
        }
    }

    #[test]
    fn default_key_registry_methods_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = TrivialStore::new();
        assert!(store.load_key_registry()?.is_none());
        let error = store
            .save_key_registry(&crate::KeyRegistryStateV1::new())
            .test_err()?;
        assert!(error.to_string().contains("unsupported"));

        let mut create_event = |_registry: &crate::KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        let error = store
            .append_signed_authorized(
                TimelineId::new(),
                &crate::KeyRegistryStateV1::new(),
                &mut create_event,
            )
            .test_err()?;
        assert!(error.to_string().contains("unavailable"));

        let identity =
            crate::KeyIdentityV1::new("test-owner", crate::KeyRoleV1::TimelineIntegritySigning, 1);
        let mut sign = |_: &mut crate::KeyRegistryStateV1,
                        _: &crate::TimelineEventEnvelopeV1,
                        _: &CanonicalBytes| {
            Err::<crate::Signature, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        let error = store
            .append_timeline_signed_authorized(
                TimelineId::new(),
                &crate::KeyRegistryStateV1::new(),
                EventDraft::new(
                    EntityId::new(),
                    Kind::new("test.timeline"),
                    CanonicalBytes::from_static(b"test"),
                ),
                identity,
                Hash::from_bytes([1; 32]),
                crate::PublicKey::from_bytes([2; 32]),
                &mut sign,
            )
            .test_err()?;
        assert!(error
            .to_string()
            .contains("atomic Timeline signing is unavailable"));

        let error = store
            .begin_key_registry_destruction(crate::KeyDestructionRequestV1::new(
                crate::KeyIdentityV1::new(
                    "test-owner",
                    crate::KeyRoleV1::TimelineIntegritySigning,
                    1,
                ),
                crate::Hash::from_bytes([1; 32]),
                crate::Hash::from_bytes([2; 32]),
            ))
            .test_err()?;
        assert!(error.to_string().contains("unavailable"));
        Ok(())
    }

    #[test]
    fn registry_snapshot_does_not_grant_transactional_authorization(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let identity =
            crate::KeyIdentityV1::new("test-owner", crate::KeyRoleV1::TimelineIntegritySigning, 1);
        let material_digest = crate::Hash::from_bytes([1; 32]);
        let mut registry = crate::KeyRegistryStateV1::new();
        registry.register_key(crate::KeyRegistrationV1::new(
            identity,
            material_digest,
            Some(crate::PublicKey::from_bytes([2; 32])),
        ))?;

        let mut store = RegistryStore::new(registry.clone());
        let timeline = store.timeline.as_ref().map(Timeline::id).test_ok()?;
        let mut callback_called = false;
        let mut create_event = |_registry: &crate::KeyRegistryStateV1, _seq: Seq| {
            callback_called = true;
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        assert!(store
            .append_signed_authorized(timeline, &registry, &mut create_event)
            .test_err()?
            .to_string()
            .contains("transactional key registry signing is unavailable"));
        assert!(!callback_called);
        assert!(!store.appended);

        let request = crate::KeyDestructionRequestV1::new(
            identity,
            material_digest,
            crate::Hash::from_bytes([3; 32]),
        );
        assert!(store
            .begin_key_registry_destruction(request)
            .test_err()?
            .to_string()
            .contains("transactional key registry destruction is unavailable"));
        assert!(store
            .complete_key_registry_destruction(request, crate::deletion_receipt(&request))
            .test_err()?
            .to_string()
            .contains("transactional key registry destruction is unavailable"));
        assert_eq!(store.registry, Some(registry));
        Ok(())
    }

    #[test]
    fn default_timeline_initialization_propagates_backend_failures(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for failure in [
            InitializationFailure::Load,
            InitializationFailure::List,
            InitializationFailure::Create,
            InitializationFailure::Save,
        ] {
            let mut store = RegistryStore::new(crate::KeyRegistryStateV1::new());
            store.initialization_failure = failure;
            store.timeline = match failure {
                InitializationFailure::Create => None,
                _ => Some(Timeline::new(TimelineMeta::root("ledger"))),
            };
            if failure == InitializationFailure::Save {
                store.registry = None;
            }
            let error = store
                .initialize_timeline_with_key_registry("ledger", &crate::KeyRegistryStateV1::new())
                .test_err()?;
            assert!(!error.to_string().is_empty());
        }
        Ok(())
    }

    #[test]
    fn append_or_duplicate_defaults_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = TrivialStore::new();
        let identity = AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([1; 32]),
            AppendDedupScope::from_keyed_hash([2; 32]),
        );
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("test.append"),
            CanonicalBytes::from_vec(Vec::new()),
        );
        let append_error = store
            .append_or_duplicate(
                TimelineId::new(),
                identity,
                WallTime::from_micros(3),
                draft.clone(),
            )
            .test_err()?;
        assert!(append_error.to_string().contains("append-or-duplicate"));
        let cleanup_error = store
            .purge_expired_append_identities(WallTime::from_micros(3))
            .test_err()?;
        assert!(cleanup_error.to_string().contains("cleanup"));
        let intent_error = store
            .append_intent_or_duplicate(TimelineId::new(), identity, AppendIntent::new(&draft))
            .test_err()?;
        assert!(intent_error.to_string().contains("store-owned"));
        let bounded_intent_error = store
            .append_intent_or_duplicate_bounded(
                TimelineId::new(),
                identity,
                AppendIntent::new(&draft),
                1,
            )
            .test_err()?;
        assert!(bounded_intent_error.to_string().contains("store-owned"));
        assert!(store
            .read_event_by_id(TimelineId::new(), EventId::new())
            .test_ok()?
            .is_none());
        let bounded_error = store
            .purge_expired_append_identities_bounded(std::num::NonZeroUsize::new(1).test_ok()?)
            .test_err()?;
        assert!(bounded_error.to_string().contains("bounded"));
        let withdrawal_error = store
            .remove_append_identities(AppendDedupScope::from_keyed_hash([2; 32]))
            .test_err()?;
        assert!(withdrawal_error.to_string().contains("withdrawal"));
        let bounded_withdrawal_error = store
            .remove_append_identities_bounded(
                AppendDedupScope::from_keyed_hash([2; 32]),
                std::num::NonZeroUsize::new(1).test_ok()?,
            )
            .test_err()?;
        assert!(bounded_withdrawal_error.to_string().contains("bounded"));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_requires_preserving_backend(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let entity = EntityId::new();
        let dummy_event = Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("test.event"),
            payload: CanonicalBytes::from_vec(b"hello".to_vec()),
            wall_time: WallTime::from_micros(1_000),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        };
        let meta = TimelineMeta::root("original");
        let timeline = Timeline::new(meta);
        let export = TimelineExport {
            timeline,
            events: vec![dummy_event],
            parent_fork_hash: None,
        };

        let mut store = TrivialStore::new();
        let err = import_timeline_with_id(&mut store, export).test_err()?;
        assert!(
            matches!(
                err,
                CoreError::Storage(ref msg)
                    if msg.contains("import_committed")
                        || msg.contains("create_timeline_with_meta")
            ),
            "expected Wave 6 import rejected by stub defaults, got {err:?}"
        );

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_accepts_missing_name() {
        let mut meta = TimelineMeta::root("named");
        meta.name = None;
        let export = TimelineExport {
            timeline: Timeline::new(meta),
            events: vec![],
            parent_fork_hash: None,
        };
        let mut store = TrivialStore::new();
        assert!(import_timeline(&mut store, export).is_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn the_default_owner_consent_permit_binding_fails_closed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut store = FlakyStore::new(FlakyMode::Healthy);
        let error = store
            .bind_owner_consent_permit(crate::owner_consent_permit::fresh_permit()?)
            .test_err()?;
        assert_eq!(
            error.to_string(),
            "storage error: EventStore does not implement the owner consent permit binding"
        );
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn event_store_defaults_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = FlakyStore::new(FlakyMode::Healthy);
        let id = TimelineId::new();
        let result = store.append_bounded(
            TimelineId::new(),
            &[EventDraft::new(
                EntityId::new(),
                Kind::new("test.event"),
                CanonicalBytes::from_vec(Vec::new()),
            )],
            1,
        );
        assert!(result
            .test_err()?
            .to_string()
            .contains("atomic bounded append"));
        let err = store
            .append_unshared_consent_revocation(
                id,
                &[],
                ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
                    .serving_append_permit()?,
                AppendDedupScope::from_keyed_hash([8; 32]),
            )
            .test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        let pending = store.pending_append_identity_cleanup().test_ok()?;
        assert!(pending.is_none());
        let err = store.logical_head(id).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        assert!(store.read_own(id, SeqRange::all()).is_ok());
        let err = store
            .create_timeline_with_meta(TimelineMeta::root("x"))
            .test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        let err = store.append_committed(id, &[]).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        let err = store.delete_timeline(id).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        let err = store.chain_hash_at(id, Seq::ZERO).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        let err = store
            .import_committed(TimelineMeta::root("y"), &[])
            .test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        let mut unsupported_catalog_store = TrivialStore::new();
        assert_eq!(
            EventStore::commit_artifact_registration_batch(
                &mut unsupported_catalog_store,
                crate::PreparedArtifactRegistrationBatchV1::empty_for_test(),
            ),
            Err(crate::ArtifactRegistrationPersistenceErrorV1::StorageFailure)
        );
        assert_eq!(
            EventStore::read_artifact_registration(
                &unsupported_catalog_store,
                &crate::OwnerIdV1::from_static("unsupported-event-store-test"),
                Hash::zero(),
            ),
            Err(crate::ArtifactRegistrationPersistenceErrorV1::StorageFailure)
        );
        assert_eq!(
            EventStore::artifact_registrations_for_timeline(
                &unsupported_catalog_store,
                TimelineId::new(),
                1,
            ),
            Err(crate::ArtifactRegistrationPersistenceErrorV1::StorageFailure)
        );

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_committed_with_rollback_surfaces_create_meta_err(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Hit the `?` error path on create_timeline_with_meta inside the helper.
        let mut store = TrivialStore::new();
        let err =
            import_committed_with_rollback(&mut store, TimelineMeta::root("x"), &[]).test_err()?;
        assert!(
            matches!(err, CoreError::Storage(ref m) if m.contains("create_timeline_with_meta")),
            "got {err:?}"
        );

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn create_timeline_with_meta_stub_rejects() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = TrivialStore::new();
        let err = store
            .create_timeline_with_meta(TimelineMeta::root("x"))
            .test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn append_committed_stub_rejects() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = TrivialStore::new();
        let err = store.append_committed(TimelineId::new(), &[]).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_events_uses_append() -> Result<(), Box<dyn std::error::Error>> {
        let entity = EntityId::new();
        let dummy_event = Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("test.event"),
            payload: CanonicalBytes::from_vec(b"hello".to_vec()),
            wall_time: WallTime::from_micros(1_000),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        };
        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("with-events")),
            events: vec![dummy_event],
            parent_fork_hash: None,
        };
        let mut store = TrivialStore::new();
        let imported = import_timeline(&mut store, export).test_ok()?;
        assert!(!imported.id().to_string().is_empty());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn generic_import_accepts_signed_source_as_an_unsigned_clone(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let entity = EntityId::new();
        for (signature, signature_identity) in [
            (Some(crate::Signature::from_bytes([1u8; 64])), None),
            (
                None,
                Some(crate::KeyIdentityV1::new(
                    "test-owner",
                    crate::KeyRoleV1::TimelineIntegritySigning,
                    1,
                )),
            ),
        ] {
            let event = Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new("test.event"),
                payload: CanonicalBytes::from_vec(b"signed payload".to_vec()),
                wall_time: WallTime::from_micros(1_000),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature,
                signature_identity,
                origin: None,
                payload_hash: Hash::from_bytes([0u8; 32]),
            };
            let export = TimelineExport {
                timeline: Timeline::new(TimelineMeta::root("signed-events")),
                events: vec![event],
                parent_fork_hash: None,
            };
            import_timeline(&mut TrivialStore::new(), export).test_ok()?;
        }
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_append_committed_err() -> Result<(), Box<dyn std::error::Error>> {
        struct AppendFailStore {
            created: Option<TimelineId>,
            deleted: bool,
        }
        impl EventStore for AppendFailStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }

            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
            fn create_timeline_with_meta(
                &mut self,
                meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                let tl = Timeline::new(meta);
                self.created = Some(tl.id());
                Ok(tl)
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("append_committed failed".to_owned()))
            }
            fn delete_timeline(&mut self, id: TimelineId) -> Result<(), CoreError> {
                assert_eq!(Some(id), self.created);
                self.deleted = true;
                Ok(())
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let entity = EntityId::new();
        let event = Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("t"),
            payload: CanonicalBytes::from_vec(b"x".to_vec()),
            wall_time: WallTime::from_micros(1),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        };
        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("x")),
            events: vec![event],
            parent_fork_hash: None,
        };
        let mut store = AppendFailStore {
            created: None,
            deleted: false,
        };
        let err = import_timeline_with_id(&mut store, export).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));
        assert!(
            store.deleted,
            "failed append must roll back via delete_timeline"
        );

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_surfaces_rollback_delete_failure(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct AppendAndDeleteFailStore {
            created: Option<TimelineId>,
        }
        impl EventStore for AppendAndDeleteFailStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
            fn create_timeline_with_meta(
                &mut self,
                meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                let tl = Timeline::new(meta);
                self.created = Some(tl.id());
                Ok(tl)
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("append_committed failed".to_owned()))
            }
            fn delete_timeline(&mut self, id: TimelineId) -> Result<(), CoreError> {
                assert_eq!(Some(id), self.created);
                Err(CoreError::Storage("delete failed".to_owned()))
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("x")),
            events: vec![Event {
                id: EventId::new(),
                entity: EntityId::new(),
                event_type: Kind::new("t"),
                payload: CanonicalBytes::from_vec(b"x".to_vec()),
                wall_time: WallTime::from_micros(1),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0u8; 32]),
            }],
            parent_fork_hash: None,
        };
        let err = import_timeline_with_id(&mut AppendAndDeleteFailStore { created: None }, export)
            .test_err()?;
        match err {
            CoreError::Storage(msg) => {
                assert!(msg.contains("import failed"));
                assert!(msg.contains("rollback delete also failed"));
            }
            other => return Err(format!("unexpected {other:?}").into()),
        }

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_success() -> Result<(), Box<dyn std::error::Error>> {
        struct HappyStore {
            timeline: Option<Timeline>,
        }
        impl EventStore for HappyStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }

            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(self.timeline.clone().filter(|t| t.id() == id))
            }
            fn create_timeline_with_meta(
                &mut self,
                meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                let tl = Timeline::new(meta);
                self.timeline = Some(tl.clone());
                Ok(tl)
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                if let Some(tl) = &mut self.timeline {
                    tl.head = Seq::from_u64(1);
                }
                Ok(())
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                self.timeline = None;
                Ok(())
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let timeline = Timeline::new(TimelineMeta::root("keep-id"));
        let expected = timeline.id();
        let export = TimelineExport {
            timeline,
            events: vec![],
            parent_fork_hash: None,
        };
        let imported =
            import_timeline_with_id(&mut HappyStore { timeline: None }, export).test_ok()?;
        assert_eq!(imported.id(), expected);

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_rejects_wrong_returned_id() -> Result<(), Box<dyn std::error::Error>>
    {
        struct LieStore;
        impl EventStore for LieStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }

            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
            fn create_timeline_with_meta(
                &mut self,
                _meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Ok(Timeline::new(TimelineMeta::root("lied")))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Ok(())
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Ok(())
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("wanted")),
            events: vec![],
            parent_fork_hash: None,
        };
        let err = import_timeline_with_id(&mut LieStore, export).test_err()?;
        assert!(
            matches!(err, CoreError::Storage(ref msg) if msg.contains("honour")),
            "{err:?}"
        );

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_fork_requires_preserving_create(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // TrivialStore rejects create_timeline_with_meta — fork import needs a real backend.
        let parent = TimelineId::new();
        let meta = TimelineMeta::forked_from(parent, Seq::from_u64(1), "child");
        let export = TimelineExport {
            timeline: Timeline::new(meta),
            events: vec![],
            parent_fork_hash: None,
        };
        let mut store = TrivialStore::new();
        let err = import_timeline_with_id(&mut store, export).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)), "{err:?}");

        Ok(())
    }

    fn validation_test_event(seq: u64, id: crate::ids::EventId) -> Event {
        Event {
            id,
            entity: crate::ids::EntityId::new(),
            event_type: Kind::new("test.validation"),
            payload: CanonicalBytes::from_vec(b"x".to_vec()),
            wall_time: WallTime::now(),
            seq: Seq::from_u64(seq),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::zero(),
        }
    }

    #[test]
    fn a_stopping_bound_takes_through_the_event_that_reaches_it() {
        let plain = EventReadBounds::new(1, 2, 3, 4);
        assert!(!plain.stops_at_bytes());
        let bounds = plain.with_stop_after_bytes(10, 1);
        assert!(bounds.stops_at_bytes());
        let mut counted = 0;
        assert_eq!(bounds.take_before_stop(&mut counted, [4, 4, 4]), 2);
        assert_eq!(counted, 10);
        assert_eq!(bounds.take_before_stop(&mut counted, [4]), 0);
        let none = plain.with_stop_after_bytes(0, 0);
        assert_eq!(none.take_before_stop(&mut 0, [4, 4]), 1);
        // Each fixture Event has a 1-byte payload and a 15-byte type name.
        let events = [
            validation_test_event(1, EventId::new()),
            validation_test_event(2, EventId::new()),
            validation_test_event(3, EventId::new()),
        ];
        let reached = plain.with_stop_after_bytes(34, 1);
        assert_eq!(reached.events_before_stop(&events), 2);
        let passed = plain.with_stop_after_bytes(35, 1);
        assert_eq!(passed.events_before_stop(&events), 3);
        assert_eq!(plain.events_before_stop(&events), 3);
    }

    #[test]
    fn event_plaintext_staging_scrub_preserves_shared_buffers() {
        let shared_event = validation_test_event(1, EventId::new());
        let retained = shared_event.payload.clone();
        let mut shared_events = vec![shared_event];
        assert!(!zeroize_event_plaintext_staging(&mut shared_events));
        assert_eq!(shared_events[0].event_type.as_str(), "test.validation");
        assert_eq!(shared_events[0].payload.as_slice(), b"x");
        assert_eq!(retained.as_slice(), b"x");

        let mut unique_events = vec![validation_test_event(2, EventId::new())];
        assert!(zeroize_event_plaintext_staging(&mut unique_events));
        assert_eq!(unique_events[0].event_type.as_str(), "");
        assert!(unique_events[0].payload.is_empty());
    }

    #[test]
    fn timeline_export_plaintext_staging_scrubs_optional_names() {
        let mut named = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("plaintext staging")),
            events: vec![validation_test_event(1, EventId::new())],
            parent_fork_hash: None,
        };
        assert!(named.zeroize_plaintext_staging());
        assert_eq!(named.timeline.meta.name.as_deref(), Some(""));

        let mut unnamed_meta = TimelineMeta::root("plaintext staging");
        unnamed_meta.name = None;
        let mut unnamed = TimelineExport {
            timeline: Timeline::new(unnamed_meta),
            events: vec![validation_test_event(1, EventId::new())],
            parent_fork_hash: None,
        };
        assert!(unnamed.zeroize_plaintext_staging());
        assert!(unnamed.timeline.meta.name.is_none());
    }

    struct ValidationTestHasher {
        should_match: bool,
    }

    impl Hasher for ValidationTestHasher {
        fn genesis_hash(&self) -> Hash {
            Hash::zero()
        }
        fn hash_payload(&self, _payload: &CanonicalBytes) -> Hash {
            if self.should_match {
                Hash::zero()
            } else {
                Hash::from_bytes([1u8; 32])
            }
        }
        fn hash_event(
            &self,
            previous_hash: &Hash,
            _event_id_bytes: &[u8],
            _payload: &CanonicalBytes,
        ) -> Hash {
            *previous_hash
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn validate_committed_batch_rejects_gaps_duplicates_and_hashes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let match_hasher = ValidationTestHasher { should_match: true };
        let mismatch_hasher = ValidationTestHasher {
            should_match: false,
        };
        let id = crate::ids::EventId::new();
        let err = validate_committed_batch(
            Seq::ZERO,
            &[validation_test_event(2, id)],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("contiguous")));

        let err = validate_committed_batch(
            Seq::ZERO,
            &[validation_test_event(1, id), validation_test_event(2, id)],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("duplicate")));

        let err = validate_committed_batch(
            Seq::ZERO,
            &[validation_test_event(1, crate::ids::EventId::new())],
            &mut |_| true,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("duplicate")));

        let err = validate_committed_batch(
            Seq::ZERO,
            &[validation_test_event(1, crate::ids::EventId::new())],
            &mut |_| false,
            &mismatch_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("payload_hash")));

        let err = validate_committed_batch(
            Seq::ZERO,
            &[validation_test_event(0, crate::ids::EventId::new())],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains(">= 1")));
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn validate_committed_batch_rejects_incomplete_signature_and_sorts(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let match_hasher = ValidationTestHasher { should_match: true };
        let mut signature_without_identity = validation_test_event(1, crate::ids::EventId::new());
        signature_without_identity.signature = Some(crate::Signature::from_bytes([1; 64]));
        let err = validate_committed_batch(
            Seq::ZERO,
            &[signature_without_identity],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(
            matches!(err, CoreError::Storage(ref m) if m.contains("owner/role/epoch identity"))
        );

        let mut identity_without_signature = validation_test_event(1, crate::ids::EventId::new());
        identity_without_signature.signature_identity = Some(crate::KeyIdentityV1::new(
            "test-owner",
            crate::KeyRoleV1::TimelineIntegritySigning,
            1,
        ));
        let err = validate_committed_batch(
            Seq::ZERO,
            &[identity_without_signature],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("signature for its")));

        let mut zero_epoch_signature = validation_test_event(1, crate::ids::EventId::new());
        zero_epoch_signature.signature = Some(crate::Signature::from_bytes([1; 64]));
        zero_epoch_signature.signature_identity = Some(crate::KeyIdentityV1::new(
            "test-owner",
            crate::KeyRoleV1::TimelineIntegritySigning,
            0,
        ));
        let err = validate_committed_batch(
            Seq::ZERO,
            &[zero_epoch_signature],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("TimelineIntegritySigning")));

        let mut encryption_signature = validation_test_event(1, crate::ids::EventId::new());
        encryption_signature.signature = Some(crate::Signature::from_bytes([1; 64]));
        encryption_signature.signature_identity = Some(crate::KeyIdentityV1::new(
            "test-owner",
            crate::KeyRoleV1::SubjectDataEncryption,
            1,
        ));
        let err = validate_committed_batch(
            Seq::ZERO,
            &[encryption_signature],
            &mut |_| false,
            &match_hasher,
        )
        .test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("TimelineIntegritySigning")));

        let ok =
            validate_committed_batch(Seq::ZERO, &[], &mut |_| false, &match_hasher).test_ok()?;
        assert!(ok.is_empty());

        let e1 = validation_test_event(1, crate::ids::EventId::new());
        let e2 = validation_test_event(2, crate::ids::EventId::new());
        let accepted = validate_committed_batch(
            Seq::ZERO,
            &[e2.clone(), e1.clone()],
            &mut |_| false,
            &match_hasher,
        )
        .test_ok()?;
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[0].id, e1.id);
        assert_eq!(accepted[1].id, e2.id);
        Ok(())
    }

    // Counted under llvm-cov: exercises `chain_hash_at` Err through the `?` on raw export.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_raw_chain_hash_err_arm_counted() -> Result<(), Box<dyn std::error::Error>> {
        struct HashFail {
            id: TimelineId,
            shared_payload: CanonicalBytes,
        }
        impl EventStore for HashFail {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                let mut event = validation_test_event(1, EventId::new());
                event.payload = self.shared_payload.clone();
                Ok(vec![event])
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta =
                    TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Err(CoreError::Storage("hash boom".to_owned()))
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let shared_payload = CanonicalBytes::from_vec(b"shared raw export payload".to_vec());
        let retained_payload = shared_payload.clone();
        let err = export_timeline_raw(&HashFail { id, shared_payload }, id).test_err()?;
        assert!(
            err.to_string().contains("hash boom"),
            "expected hash boom error, got {err:?}"
        );
        assert_eq!(retained_payload.as_slice(), b"shared raw export payload");

        Ok(())
    }

    // Prefer export_timeline_own in new code; own/cow wrap raw (legacy name).
    #[test]
    fn export_timeline_own_matches_raw_alias() -> Result<(), Box<dyn std::error::Error>> {
        struct RootStore {
            id: TimelineId,
        }
        impl EventStore for RootStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta = TimelineMeta::root("root");
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let store = RootStore { id };
        let own = export_timeline_own(&store, id).test_ok()?;
        let cow = export_timeline_cow(&store, id).test_ok()?;
        let raw = export_timeline_raw(&store, id).test_ok()?;
        assert_eq!(own.timeline.id(), raw.timeline.id());
        assert_eq!(cow.timeline.id(), raw.timeline.id());
        assert!(own.parent_fork_hash.is_none());

        Ok(())
    }

    // Counted under llvm-cov: root raw export takes the None fork_point arm.
    #[test]
    fn export_timeline_raw_root_clears_parent_fork_hash_arm(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct RootStore {
            id: TimelineId,
        }
        impl EventStore for RootStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta = TimelineMeta::root("root");
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let raw = export_timeline_raw(&RootStore { id }, id).test_ok()?;
        assert!(raw.timeline.meta.fork_point.is_none());
        assert!(raw.parent_fork_hash.is_none());

        Ok(())
    }

    // Counted under llvm-cov: matching parent_fork_hash takes the equality arm.
    #[test]
    fn import_timeline_with_id_accepts_matching_parent_fork_hash(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct MatchStore {
            created: Option<Timeline>,
        }
        impl EventStore for MatchStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(self.created.clone().filter(|t| t.id() == id))
            }
            fn create_timeline_with_meta(
                &mut self,
                meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                let tl = Timeline::new(meta);
                self.created = Some(tl.clone());
                Ok(tl)
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Ok(())
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Ok(())
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let mut meta = TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
        meta.id = TimelineId::new();
        let export = TimelineExport {
            timeline: Timeline::new(meta),
            events: vec![],
            parent_fork_hash: Some(Hash::zero()),
        };
        let imported =
            import_timeline_with_id(&mut MatchStore { created: None }, export).test_ok()?;
        assert!(imported.meta.fork_point.is_some());

        Ok(())
    }

    // Counted under llvm-cov: `chain_hash_at` Err through import_timeline_with_id's `?`.
    #[test]
    fn import_timeline_with_id_chain_hash_err_arm_counted() -> Result<(), Box<dyn std::error::Error>>
    {
        struct HashFailStore;
        impl EventStore for HashFailStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Err(CoreError::Storage("import hash boom".to_owned()))
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let mut meta = TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
        meta.id = TimelineId::new();
        let export = TimelineExport {
            timeline: Timeline::new(meta),
            events: vec![],
            parent_fork_hash: Some(Hash::zero()),
        };
        let err = import_timeline_with_id(&mut HashFailStore, export).test_err()?;
        assert!(matches!(
            err,
            CoreError::Storage(ref m) if m.contains("import hash boom")
        ));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_flattens_empty_fork_meta() -> Result<(), Box<dyn std::error::Error>> {
        struct ForkStore {
            id: TimelineId,
        }
        impl EventStore for ForkStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let meta = TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
                let mut meta = meta;
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let export = export_timeline(&ForkStore { id }, id).test_ok()?;
        assert!(export.timeline.meta.fork_point.is_none());
        assert!(export.events.is_empty());

        let raw = export_timeline_raw(&ForkStore { id }, id).test_ok()?;
        assert!(raw.timeline.meta.fork_point.is_some());
        assert!(raw.parent_fork_hash.is_some());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_raw_propagates_chain_hash_err() -> Result<(), Box<dyn std::error::Error>> {
        struct HashFailStore {
            id: TimelineId,
        }
        impl EventStore for HashFailStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta =
                    TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Err(CoreError::Storage("hash failed".to_owned()))
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let err = export_timeline_raw(&HashFailStore { id }, id).test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("hash failed")));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_raw_propagates_read_own_err() -> Result<(), Box<dyn std::error::Error>> {
        struct ReadOwnFail {
            id: TimelineId,
        }
        impl EventStore for ReadOwnFail {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn read_own(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("read_own failed".to_owned()))
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                Ok(Some(Timeline::new(TimelineMeta::root("r"))))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let err = export_timeline_raw(&ReadOwnFail { id }, id).test_err()?;
        assert!(matches!(err, CoreError::Storage(ref m) if m.contains("read_own")));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_requires_parent_fork_hash() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut meta = TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
        meta.id = TimelineId::new();
        let export = TimelineExport {
            timeline: Timeline::new(meta),
            events: vec![],
            parent_fork_hash: None,
        };
        let err = import_timeline_with_id(&mut TrivialStore::new(), export).test_err()?;
        assert!(matches!(
            err,
            CoreError::Storage(ref m) if m.contains("parent_fork_hash")
        ));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_rejects_parent_fork_hash_mismatch(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct HashOkStore;
        impl EventStore for HashOkStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let mut meta = TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
        meta.id = TimelineId::new();
        // Any non-zero expected hash mismatches HashOkStore's zero chain hash.
        let mut expected = [0u8; 32];
        expected[0] = 1;
        let export = TimelineExport {
            timeline: Timeline::new(meta),
            events: vec![],
            parent_fork_hash: Some(Hash::from_bytes(expected)),
        };
        let err = import_timeline_with_id(&mut HashOkStore, export).test_err()?;
        assert!(matches!(
            err,
            CoreError::Storage(ref m) if m.contains("chain hash mismatch")
        ));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_sets_head_from_stitched_events() -> Result<(), Box<dyn std::error::Error>> {
        struct ForkWithEvents {
            id: TimelineId,
            event: Event,
        }
        impl EventStore for ForkWithEvents {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(vec![self.event.clone()])
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta =
                    TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
                meta.id = self.id;
                let mut tl = Timeline::new(meta);
                tl.head = Seq::from_u64(1); // child-local head; logical export overrides
                Ok(Some(tl))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let entity = crate::ids::EntityId::new();
        let event = Event {
            id: crate::ids::EventId::new(),
            entity,
            event_type: Kind::new("t"),
            payload: CanonicalBytes::from_vec(b"x".to_vec()),
            wall_time: WallTime::now(),
            seq: Seq::from_u64(3),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: Some(crate::Signature::from_bytes([1u8; 64])),
            signature_identity: None,
            origin: None,
            payload_hash: Hash::zero(),
        };
        let original_id = event.id;
        let export = export_timeline(&ForkWithEvents { id, event }, id).test_ok()?;
        assert!(export.timeline.meta.fork_point.is_none());
        assert_eq!(export.events.len(), 1);
        assert_eq!(export.timeline.head, Seq::from_u64(3));
        // Fork flatten remints EventIds so parent history cannot collide on import.
        assert_ne!(export.events[0].id, original_id);
        assert!(export.events[0].signature.is_none());

        Ok(())
    }

    // Intentionally NOT coverage(off): keeps materialize_fork_export_as_root arms counted
    // under llvm-cov when other flatten tests are coverage(off).
    #[test]
    fn export_timeline_flatten_causation_arms_counted() -> Result<(), Box<dyn std::error::Error>> {
        struct S {
            id: TimelineId,
            events: Vec<Event>,
        }
        impl EventStore for S {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(self.events.clone())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta =
                    TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn chain_hash_at(&self, _: TimelineId, _: Seq) -> Result<Hash, CoreError> {
                Ok(Hash::zero())
            }
            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let entity = EntityId::new();
        let a = EventId::new();
        let b = EventId::new();
        let outside = EventId::new();
        let mk = |eid: EventId, seq: u64, causation: Option<EventId>| Event {
            id: eid,
            entity,
            event_type: Kind::new("t"),
            payload: CanonicalBytes::from_vec(b"x".to_vec()),
            wall_time: WallTime::now(),
            seq: Seq::from_u64(seq),
            causation_id: causation,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: Some(crate::Signature::from_bytes([9u8; 64])),
            signature_identity: None,
            origin: None,
            payload_hash: Hash::zero(),
        };
        let export = export_timeline(
            &S {
                id,
                events: vec![
                    mk(a, 1, None),
                    mk(b, 2, Some(a)),
                    mk(EventId::new(), 3, Some(outside)),
                ],
            },
            id,
        )
        .test_ok()?;
        assert_eq!(export.events[1].causation_id, Some(export.events[0].id));
        assert!(export.events[2].causation_id.is_none());
        assert!(export.events.iter().all(|e| e.signature.is_none()));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_remaps_causation_within_fork_flatten(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct ForkWithCausation {
            id: TimelineId,
            events: Vec<Event>,
        }
        impl EventStore for ForkWithCausation {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(self.events.clone())
            }
            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
                if id != self.id {
                    return Ok(None);
                }
                let mut meta =
                    TimelineMeta::forked_from(TimelineId::new(), Seq::from_u64(1), "child");
                meta.id = self.id;
                Ok(Some(Timeline::new(meta)))
            }
            fn create_timeline_with_meta(
                &mut self,
                _: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let id = TimelineId::new();
        let entity = EntityId::new();
        let first_id = EventId::new();
        let second_id = EventId::new();
        let outside = EventId::new();
        let mk = |eid: EventId, seq: u64, causation: Option<EventId>| Event {
            id: eid,
            entity,
            event_type: Kind::new("t"),
            payload: CanonicalBytes::from_vec(b"x".to_vec()),
            wall_time: WallTime::now(),
            seq: Seq::from_u64(seq),
            causation_id: causation,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::zero(),
        };
        let export = export_timeline(
            &ForkWithCausation {
                id,
                events: vec![
                    mk(first_id, 1, None),
                    mk(second_id, 2, Some(first_id)),
                    mk(EventId::new(), 3, Some(outside)),
                ],
            },
            id,
        )
        .test_ok()?;
        assert_ne!(export.events[0].id, first_id);
        assert_eq!(export.events[1].causation_id, Some(export.events[0].id));
        assert!(export.events[2].causation_id.is_none());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_get_timeline_err() -> Result<(), Box<dyn std::error::Error>> {
        struct GetFailStore;
        impl EventStore for GetFailStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }

            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Err(CoreError::Storage("get failed".to_owned()))
            }
            fn create_timeline_with_meta(
                &mut self,
                meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Ok(Timeline::new(meta))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Ok(())
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Ok(())
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("x")),
            events: vec![],
            parent_fork_hash: None,
        };
        let err = import_timeline_with_id(&mut GetFailStore, export).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_with_id_missing_after_create() -> Result<(), Box<dyn std::error::Error>> {
        struct VanishStore;
        impl EventStore for VanishStore {
            fn create_timeline(&mut self, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn read(&self, _: TimelineId, _: SeqRange) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }

            fn fork(&mut self, _: TimelineId, _: Seq, _: &str) -> Result<Timeline, CoreError> {
                Err(CoreError::Storage("unused".to_owned()))
            }
            fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
                Ok(Vec::new())
            }
            fn get_timeline(&self, _: TimelineId) -> Result<Option<Timeline>, CoreError> {
                Ok(None)
            }
            fn create_timeline_with_meta(
                &mut self,
                meta: TimelineMeta,
            ) -> Result<Timeline, CoreError> {
                Ok(Timeline::new(meta))
            }
            fn append_committed(&mut self, _: TimelineId, _: &[Event]) -> Result<(), CoreError> {
                Ok(())
            }
            fn delete_timeline(&mut self, _: TimelineId) -> Result<(), CoreError> {
                Ok(())
            }

            fn import_committed(
                &mut self,
                meta: TimelineMeta,
                events: &[Event],
            ) -> Result<Timeline, CoreError> {
                import_committed_with_rollback(self, meta, events)
            }
        }

        let export = TimelineExport {
            timeline: Timeline::new(TimelineMeta::root("x")),
            events: vec![],
            parent_fork_hash: None,
        };
        let err = import_timeline_with_id(&mut VanishStore, export).test_err()?;
        assert!(matches!(err, CoreError::TimelineNotFound(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn delete_timeline_stub_rejects() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = TrivialStore::new();
        let err = store.delete_timeline(TimelineId::new()).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn trivial_store_read_returns_empty() -> Result<(), Box<dyn std::error::Error>> {
        let store = TrivialStore::new();
        let id = crate::ids::TimelineId::new();
        let result = store.read(id, SeqRange::all()).test_ok()?;
        assert!(result.is_empty());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bounded_capability_defaults_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let store = TrivialStore::new();
        let bounds = EventReadBounds::new(1, 2, 3, 4);
        assert_eq!(bounds.max_payload_bytes(), 1);
        assert_eq!(bounds.max_event_type_bytes(), 2);
        assert_eq!(bounds.max_fork_depth(), 3);
        assert_eq!(bounds.max_events(), 4);
        let read_error = store
            .read_bounded(TimelineId::new(), SeqRange::all(), bounds)
            .test_err()?;
        assert!(read_error.to_string().contains("bounded event reads"));
        let count_error = store.root_timeline_count_bounded(1).test_err()?;
        assert!(count_error.to_string().contains("bounded root Timeline"));
        let permit = crate::ErasureContainmentGateV1::new_test_open().host_timeline_read_permit();
        let scope_error = store
            .list_subject_timeline_scope_for_host(&permit, crate::EntityId::new(), &[], None, 1)
            .test_err()?;
        assert!(scope_error
            .to_string()
            .contains("host subject Timeline scope reads"));
        let claim_errors = [
            store
                .read_export_claim_by_entity(TimelineId::new(), crate::EntityId::new())
                .test_err()?,
            store
                .read_export_claim_by_correlation(TimelineId::new(), crate::CorrelationId::new())
                .test_err()?,
            store
                .count_export_requests(TimelineId::new(), 1)
                .test_err()?,
        ];
        for error in claim_errors {
            assert!(error.to_string().contains("export claim reads"));
        }

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn trivial_store_fork_returns_timeline() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = TrivialStore::new();
        let id = crate::ids::TimelineId::new();
        let tl = store.fork(id, Seq::ZERO, "fork").test_ok()?;
        assert!(!tl.id().to_string().is_empty());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn trivial_store_list_timelines_returns_empty() -> Result<(), Box<dyn std::error::Error>> {
        let store = TrivialStore::new();
        assert!(store.list_timelines().test_ok()?.is_empty());

        Ok(())
    }

    #[test]
    fn append_intent_round_trip_excludes_generated_metadata() {
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("intent"),
            CanonicalBytes::from_vec(vec![1, 2]),
        );
        let intent = AppendIntent::new(&draft);
        assert_eq!(intent.into_draft().wall_time, None);
        assert!(checked_append_identity_expires_at(WallTime::from_micros(u64::MAX)).is_err());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn trivial_store_get_timeline_returns_none() -> Result<(), Box<dyn std::error::Error>> {
        let store = TrivialStore::new();
        let id = crate::ids::TimelineId::new();
        assert!(store.get_timeline(id).test_ok()?.is_none());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seq_range_all_starts_at_zero() {
        let r = SeqRange::all();
        assert_eq!(r.from, Seq::ZERO);
        assert!(r.to.is_none());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seq_range_from_seq() {
        let r = SeqRange::from_seq(Seq::from_u64(5));
        assert_eq!(r.from, Seq::from_u64(5));
        assert!(r.to.is_none());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn seq_range_bounded() {
        let r = SeqRange::bounded(Seq::from_u64(3), Seq::from_u64(10));
        assert_eq!(r.from, Seq::from_u64(3));
        assert_eq!(r.to, Some(Seq::from_u64(10)));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_get_timeline_err_propagates() -> Result<(), Box<dyn std::error::Error>> {
        let store = FlakyStore::new(FlakyMode::GetTimelineErr);
        let id = TimelineId::new();
        let err = export_timeline(&store, id).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_missing_timeline_returns_not_found() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = FlakyStore::new(FlakyMode::GetTimelineMissing);
        let id = TimelineId::new();
        let err = export_timeline(&store, id).test_err()?;
        assert!(matches!(err, CoreError::TimelineNotFound(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn export_timeline_read_err_propagates() -> Result<(), Box<dyn std::error::Error>> {
        let store = FlakyStore::new(FlakyMode::ReadErr);
        let id = TimelineId::new();
        let err = export_timeline(&store, id).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_create_timeline_err_propagates() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = FlakyStore::new(FlakyMode::CreateTimelineErr);
        let export = TimelineExport {
            timeline: FlakyStore::healthy_timeline(),
            events: vec![],
            parent_fork_hash: None,
        };
        let err = import_timeline(&mut store, export).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn import_timeline_append_err_propagates() -> Result<(), Box<dyn std::error::Error>> {
        let entity = EntityId::new();
        let dummy_event = Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("test.event"),
            payload: CanonicalBytes::from_vec(b"hello".to_vec()),
            wall_time: WallTime::from_micros(1_000),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        };
        let export = TimelineExport {
            timeline: FlakyStore::healthy_timeline(),
            events: vec![dummy_event],
            parent_fork_hash: None,
        };
        let mut store = FlakyStore::new(FlakyMode::AppendErr);
        let err = import_timeline(&mut store, export).test_err()?;
        assert!(matches!(err, CoreError::Storage(_)));

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn flaky_store_healthy_export_succeeds() -> Result<(), Box<dyn std::error::Error>> {
        let store = FlakyStore::new(FlakyMode::Healthy);
        let id = TimelineId::new();
        let export = export_timeline(&store, id).test_ok()?;
        assert!(export.events.is_empty());

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn flaky_store_healthy_import_with_events_succeeds() -> Result<(), Box<dyn std::error::Error>> {
        let entity = EntityId::new();
        let dummy_event = Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("test.event"),
            payload: CanonicalBytes::from_vec(b"data".to_vec()),
            wall_time: WallTime::from_micros(1_000),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        };
        let export = TimelineExport {
            timeline: FlakyStore::healthy_timeline(),
            events: vec![dummy_event],
            parent_fork_hash: None,
        };
        let mut store = FlakyStore::new(FlakyMode::Healthy);
        let imported = import_timeline(&mut store, export).test_ok()?;
        assert!(!imported.id().to_string().is_empty());

        Ok(())
    }

    #[test]
    fn erasure_containment_errors_keep_their_public_meaning() {
        assert!(matches!(
            erasure_containment_error(ErasureContainmentErrorV1::AccessFrozen),
            CoreError::ErasureAccessFrozen
        ));
        assert!(matches!(
            erasure_containment_error(ErasureContainmentErrorV1::RecoveryUnavailable),
            CoreError::ErasureContainmentUnavailable
        ));
    }
}

#[cfg(test)]
mod key_registry_coverage {
    use crate::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::{CanonicalBytes, EventDraft, Kind, SchemaVersion},
        ids::{EntityId, EventId, TimelineId},
        key_registry::{KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1},
        timeline::{Timeline, TimelineMeta},
        CoreError, ErasureContainmentGateV1, ErasureTopologyTransitionPermitV1,
        ErasureVerifiedInventoryV1, Event, EventStore, PublicKey, SeqRange,
    };

    struct MinimalStore {
        timeline: Timeline,
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl MinimalStore {
        fn new() -> Self {
            Self {
                timeline: Timeline::new(TimelineMeta::root("minimal-key-registry")),
            }
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl EventStore for MinimalStore {
        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            Ok(Timeline::new(TimelineMeta::root(name)))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            _drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            Ok(Timeline::new(TimelineMeta::root(name)))
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            Ok(vec![self.timeline.clone()])
        }

        fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            Ok((self.timeline.id() == id).then(|| self.timeline.clone()))
        }
    }

    struct PersistedStore {
        registry: KeyRegistryStateV1,
        timeline: Option<Timeline>,
        committed: bool,
        failure: PersistedFailure,
    }

    #[derive(Clone, Copy)]
    enum PersistedFailure {
        None,
        Load,
        Timeline,
        Save,
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl PersistedStore {
        fn new(registry: KeyRegistryStateV1) -> Self {
            Self {
                registry,
                timeline: Some(Timeline::new(TimelineMeta::root("persisted-key-registry"))),
                committed: false,
                failure: PersistedFailure::None,
            }
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl EventStore for PersistedStore {
        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            Ok(Timeline::new(TimelineMeta::root(name)))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            _drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            Ok(Timeline::new(TimelineMeta::root(name)))
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            Ok(self.timeline.clone().into_iter().collect())
        }

        fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            if matches!(self.failure, PersistedFailure::Timeline) {
                return Err(CoreError::Storage("timeline lookup failed".to_owned()));
            }
            Ok(self.timeline.clone().filter(|timeline| timeline.id() == id))
        }

        fn load_key_registry(&self) -> Result<Option<KeyRegistryStateV1>, CoreError> {
            if matches!(self.failure, PersistedFailure::Load) {
                return Err(CoreError::Storage("registry lookup failed".to_owned()));
            }
            Ok(Some(self.registry.clone()))
        }

        fn save_key_registry(&mut self, registry: &KeyRegistryStateV1) -> Result<(), CoreError> {
            if matches!(self.failure, PersistedFailure::Save) {
                return Err(CoreError::Storage("registry persistence failed".to_owned()));
            }
            self.registry = registry.clone();
            Ok(())
        }

        fn append_committed(
            &mut self,
            _timeline: TimelineId,
            _events: &[Event],
        ) -> Result<(), CoreError> {
            self.committed = true;
            Ok(())
        }

        fn append_signed_authorized(
            &mut self,
            timeline: TimelineId,
            expected_registry: &KeyRegistryStateV1,
            create_event: &mut dyn FnMut(&KeyRegistryStateV1, Seq) -> Result<Event, CoreError>,
        ) -> Result<(), CoreError> {
            let persisted = self
                .load_key_registry()?
                .ok_or_else(|| CoreError::Storage("registry unavailable".to_owned()))?;
            if persisted != *expected_registry {
                return Err(CoreError::Storage(
                    "durable key registry changed during signing".to_owned(),
                ));
            }
            let head = self
                .get_timeline(timeline)?
                .ok_or(CoreError::TimelineNotFound(timeline))?;
            let event = create_event(&persisted, head.head.next())?;
            self.append_committed(timeline, &[event])
        }

        fn begin_key_registry_destruction(
            &mut self,
            request: crate::KeyDestructionRequestV1,
        ) -> Result<(crate::KeyDestructionBeginOutcomeV1, KeyRegistryStateV1), CoreError> {
            let mut registry = self.load_key_registry()?.ok_or_else(|| {
                CoreError::Storage("durable key registry is unavailable".to_owned())
            })?;
            let outcome = registry
                .begin_key_destruction(request)
                .map_err(|error| CoreError::Storage(format!("ledger key destruction: {error}")))?;
            self.save_key_registry(&registry)?;
            Ok((outcome, registry))
        }

        fn complete_key_registry_destruction(
            &mut self,
            request: crate::KeyDestructionRequestV1,
            deletion_receipt: Hash,
        ) -> Result<(crate::KeyDestructionOutcomeV1, KeyRegistryStateV1), CoreError> {
            let mut registry = self.load_key_registry()?.ok_or_else(|| {
                CoreError::Storage("durable key registry is unavailable".to_owned())
            })?;
            let outcome = registry
                .complete_key_destruction(request, deletion_receipt)
                .map_err(|error| CoreError::Storage(format!("ledger key destruction: {error}")))?;
            self.save_key_registry(&registry)?;
            Ok((outcome, registry))
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn registered_state(
    ) -> Result<(KeyRegistryStateV1, KeyIdentityV1, Hash), Box<dyn std::error::Error>> {
        let identity = KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1);
        let material_digest = Hash::from_bytes([3; 32]);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material_digest,
            Some(PublicKey::from_bytes([4; 32])),
        ))?;
        Ok((registry, identity, material_digest))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn event_at(seq: Seq) -> Event {
        Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("registry.coverage"),
            payload: CanonicalBytes::from_static(b"payload"),
            wall_time: WallTime::from_micros(1),
            seq,
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn authorized_registry_error_paths(
        store: &mut PersistedStore,
        registry: &KeyRegistryStateV1,
        identity: KeyIdentityV1,
        material_digest: Hash,
        timeline: TimelineId,
    ) {
        let mut load_failure = PersistedStore::new(registry.clone());
        load_failure.failure = PersistedFailure::Load;
        let mut load_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        assert!(matches!(
            load_failure.append_signed_authorized(timeline, registry, &mut load_callback,),
            Err(CoreError::Storage(_))
        ));

        let mut timeline_failure = PersistedStore::new(registry.clone());
        timeline_failure.failure = PersistedFailure::Timeline;
        let mut timeline_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        assert!(matches!(
            timeline_failure.append_signed_authorized(timeline, registry, &mut timeline_callback,),
            Err(CoreError::Storage(_))
        ));

        let mut missing_timeline = PersistedStore::new(registry.clone());
        missing_timeline.timeline = None;
        let mut missing_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        assert!(matches!(
            missing_timeline.append_signed_authorized(timeline, registry, &mut missing_callback,),
            Err(CoreError::TimelineNotFound(_))
        ));

        let mut callback_failure = |_registry: &KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback failed".to_owned()))
        };
        assert!(matches!(
            store.append_signed_authorized(timeline, registry, &mut callback_failure),
            Err(CoreError::Storage(_))
        ));

        let invalid_request = crate::KeyDestructionRequestV1::new(
            identity,
            Hash::from_bytes([9; 32]),
            Hash::from_bytes([2; 32]),
        );
        assert!(matches!(
            store.begin_key_registry_destruction(invalid_request),
            Err(CoreError::Storage(_))
        ));

        let mut load_destroy_failure = PersistedStore::new(registry.clone());
        load_destroy_failure.failure = PersistedFailure::Load;
        assert!(matches!(
            load_destroy_failure.begin_key_registry_destruction(
                crate::KeyDestructionRequestV1::new(
                    identity,
                    material_digest,
                    Hash::from_bytes([2; 32]),
                )
            ),
            Err(CoreError::Storage(_))
        ));

        let mut save_failure = PersistedStore::new(registry.clone());
        save_failure.failure = PersistedFailure::Save;
        assert!(matches!(
            save_failure.begin_key_registry_destruction(crate::KeyDestructionRequestV1::new(
                identity,
                material_digest,
                Hash::from_bytes([2; 32]),
            )),
            Err(CoreError::Storage(_))
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn default_key_registry_trait_contracts() -> Result<(), CoreError> {
        let mut store = MinimalStore::new();
        assert!(store.load_key_registry()?.is_none());
        assert!(matches!(
            store.save_key_registry(&KeyRegistryStateV1::new()),
            Err(CoreError::Storage(_))
        ));
        let mut callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        assert!(matches!(
            store.append_signed_authorized(
                TimelineId::new(),
                &KeyRegistryStateV1::new(),
                &mut callback,
            ),
            Err(CoreError::Storage(_))
        ));
        assert!(matches!(
            store.begin_key_registry_destruction(crate::KeyDestructionRequestV1::new(
                KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1),
                Hash::from_bytes([1; 32]),
                Hash::from_bytes([2; 32]),
            )),
            Err(CoreError::Storage(_))
        ));
        assert!(matches!(
            store.initialize_timeline_with_key_registry(
                "minimal-key-registry",
                &KeyRegistryStateV1::new(),
            ),
            Err(CoreError::Storage(_))
        ));
        let inventory =
            ErasureVerifiedInventoryV1::from_verified_recovery(Vec::new(), Vec::new(), 1)
                .map_err(|_| CoreError::Storage("test inventory construction failed".to_owned()))?;
        let gate = ErasureContainmentGateV1::new_fail_closed();
        let mut transition = |permit: &ErasureTopologyTransitionPermitV1| {
            assert!(store
                .create_timeline_for_host_transition_with_meta(
                    permit,
                    TimelineMeta::root("minimal-host-transition-with-meta"),
                )
                .is_err());
            assert!(store
                .fork_for_host_transition_with_meta(
                    permit,
                    TimelineId::new(),
                    Seq::ZERO,
                    TimelineMeta::forked_from(
                        TimelineId::new(),
                        Seq::ZERO,
                        "minimal-host-fork-with-meta",
                    ),
                )
                .is_err());
            assert!(store
                .get_timeline_for_host_transition(permit, TimelineId::new())
                .is_err());
            assert!(store
                .find_timeline_by_name_for_host_transition(permit, "minimal-host-name")
                .is_err());
            assert!(store
                .initialize_timeline_with_key_registry_for_host_transition_with_meta(
                    permit,
                    &TimelineMeta::root("minimal-host-ledger-with-meta"),
                    &KeyRegistryStateV1::new(),
                )
                .is_err());
            Ok((inventory.clone(), ()))
        };
        assert!(gate
            .install_from_verified_inventory_transition(&mut transition)
            .is_ok());
        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn explicit_key_registry_trait_contracts() -> Result<(), Box<dyn std::error::Error>> {
        let (registry, identity, material_digest) = registered_state()?;
        let mut store = PersistedStore::new(registry.clone());
        let timeline = store
            .timeline
            .as_ref()
            .map(Timeline::id)
            .ok_or("missing coverage timeline")?;
        let mut callback = |_registry: &KeyRegistryStateV1, seq: Seq| Ok(event_at(seq));
        store.append_signed_authorized(timeline, &registry, &mut callback)?;
        assert!(store.committed);

        let mut mismatch_callback = |_registry: &KeyRegistryStateV1, _seq: Seq| {
            Err::<Event, _>(CoreError::Storage("callback must not run".to_owned()))
        };
        assert!(matches!(
            store.append_signed_authorized(
                timeline,
                &KeyRegistryStateV1::new(),
                &mut mismatch_callback,
            ),
            Err(CoreError::Storage(_))
        ));
        authorized_registry_error_paths(&mut store, &registry, identity, material_digest, timeline);

        let request = crate::KeyDestructionRequestV1::new(
            identity,
            material_digest,
            Hash::from_bytes([2; 32]),
        );
        store.begin_key_registry_destruction(request)?;
        let (_, destroyed) =
            store.complete_key_registry_destruction(request, crate::deletion_receipt(&request))?;
        assert!(destroyed.key_record(identity).is_some());
        Ok(())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[test]
    fn complete_key_registry_destruction_propagates_load_and_save_failures(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (registry, identity, material_digest) = registered_state()?;
        let request = crate::KeyDestructionRequestV1::new(
            identity,
            material_digest,
            Hash::from_bytes([2; 32]),
        );

        let mut load_failure = PersistedStore::new(registry.clone());
        load_failure.failure = PersistedFailure::Load;
        assert!(matches!(
            load_failure
                .complete_key_registry_destruction(request, crate::deletion_receipt(&request),),
            Err(CoreError::Storage(_))
        ));

        let mut save_failure = PersistedStore::new(registry);
        save_failure.begin_key_registry_destruction(request)?;
        save_failure.failure = PersistedFailure::Save;
        assert!(matches!(
            save_failure
                .complete_key_registry_destruction(request, crate::deletion_receipt(&request),),
            Err(CoreError::Storage(_))
        ));
        Ok(())
    }

    #[test]
    fn existing_timeline_without_registry_propagates_save_failure() {
        let mut store = MinimalStore::new();
        assert!(store
            .initialize_timeline_with_key_registry(
                "minimal-key-registry",
                &KeyRegistryStateV1::new(),
            )
            .is_err());

        let registry = KeyRegistryStateV1::new();
        let mut persisted = PersistedStore::new(registry.clone());
        assert!(persisted
            .initialize_timeline_with_key_registry("persisted-key-registry", &registry)
            .is_ok());
    }
}
