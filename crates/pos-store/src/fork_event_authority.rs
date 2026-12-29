//! Store-owned ADR-099 revision 10/11 classifier and append authority boundary.
//!
//! The durable records live in `pos-core`; this module deliberately keeps the
//! live authority capability in `pos-store`, alongside the non-cloneable
//! admission session that establishes its store binding. The session yields
//! its one permit issuer only to the protected composition root that opened
//! it, and every permit dies with that issuer's live scope.

use std::sync::{Arc, Weak};

use pos_core::{
    CounterfactualBasisV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualInvalidationCommandV1, CounterfactualInvalidationOutcomeV1,
    CounterfactualStoreErrorV1, CounterfactualTickOutcomeV1, Event, EventDraft,
    EventOriginRecordV1, ForkAdmissionRecordInputV1, ForkAdmissionRecordV1, ForkAppendOperationV1,
    ForkAppendSourceIdentityV1, ForkClassifierRegistrationV1, ForkClassifierSourceV1,
    ForkClassifierTableV1, ForkEventAppendRequestV1, ForkEventClassifierV1,
    ForkInterventionAdmissionV1, Hash, ImportedForkAdmissionRecordV1,
    ImportedForkAttributionAdmissionV1, ImportedForkClassifierGraphV1, PipelineDraftBatchV1,
    TickDependencyRecordV1, TimelineId, MAX_FORK_EVENT_REGISTRAR_BYTES_V1,
};

use crate::ForkAdmissionAuthoritySessionV1;

/// Closed outcomes for the local classified-append authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ForkEventAuthorityErrorV1 {
    /// The host request cannot produce a valid canonical record.
    #[error("invalid Fork Event authority request")]
    InvalidRequest = 0,
    /// The live session or its host-issued source scope is unavailable.
    #[error("Fork Event authority is unauthenticated")]
    Unauthenticated = 1,
    /// The host-resolved source is absent from the child's admitted classifier.
    #[error("Fork Event source is rejected by the admitted classifier")]
    ClassifierRejected = 2,
    /// A stable operation ID was reused with unequal durable inputs.
    #[error("Fork Event authority conflicts with a committed operation")]
    Conflict = 3,
    /// The immutable FAR1/classifier/provenance graph is incomplete or unequal.
    #[error("Fork Event authority is corrupt")]
    CorruptAuthority = 4,
    /// The adapter cannot determine whether its transaction committed.
    #[error("Fork Event authority storage outcome is indeterminate")]
    StorageIndeterminate = 5,
    /// The adapter's attached Gateway mode-binding epoch is stale (ADR-134
    /// §8); the append committed nothing.
    #[error("Fork Event append found the Gateway mode binding stale")]
    ModeBindingStale = 6,
    /// A person key of the child's history is gone, so the history reads as
    /// erased.
    #[error("Fork Event history is erased")]
    Erased = 7,
    /// A person key of the child's history can't be used now.
    #[error("Fork Event history can't be read now")]
    Unavailable = 8,
}

impl ForkEventAuthorityErrorV1 {
    /// The number of authority errors, the length of a table indexed by the
    /// error's explicit, append-only discriminant: the last variant's plus one.
    pub const COUNT: usize = Self::Unavailable as usize + 1;
}

/// The error of a suffix read of a child whose history the person keys don't
/// allow. None for a failure of another kind, which the read reports itself.
pub(crate) const fn history_key_error(
    error: &pos_core::CoreError,
) -> Option<ForkEventAuthorityErrorV1> {
    match error {
        pos_core::CoreError::ErasureAccessFrozen => Some(ForkEventAuthorityErrorV1::Erased),
        pos_core::CoreError::ErasureContainmentUnavailable => {
            Some(ForkEventAuthorityErrorV1::Unavailable)
        }
        _ => None,
    }
}

/// Refuses a suffix read whose history the person keys don't allow. A failure
/// of another kind is left to the read.
pub(crate) fn refuse_unkeyed_history(
    keys: Result<(), pos_core::CoreError>,
) -> Result<(), ForkEventAuthorityErrorV1> {
    keys.err()
        .and_then(|error| history_key_error(&error))
        .map_or(Ok(()), Err)
}

/// The authority error of stored history that did not open: the key failure,
/// or corrupt authority for a failure of another kind.
pub(crate) fn history_open_error(error: &pos_core::CoreError) -> ForkEventAuthorityErrorV1 {
    history_key_error(error).unwrap_or(ForkEventAuthorityErrorV1::CorruptAuthority)
}

/// The authority error of a classified-append write step that uses a person
/// key. Nothing is committed yet, so a key that is gone or can't be used keeps
/// its own error; any other failure is that of a write step.
pub(crate) fn keyed_write_error(error: &pos_core::CoreError) -> ForkEventAuthorityErrorV1 {
    history_key_error(error).unwrap_or_else(|| error.into())
}

/// The authority error of a failed classified-append write step: a stale
/// mode binding committed nothing and keeps its own error; any other step
/// failure leaves the outcome indeterminate.
impl From<&pos_core::CoreError> for ForkEventAuthorityErrorV1 {
    fn from(error: &pos_core::CoreError) -> Self {
        match error {
            pos_core::CoreError::ModeBindingStale => Self::ModeBindingStale,
            _ => Self::StorageIndeterminate,
        }
    }
}

/// Closed ADR-099 revision 12 provenance rejections of a classified
/// counterfactual commit or append.
///
/// `InvalidRequest` is deliberately overloaded: an imported Fork, a classified
/// call on an unclassified Fork, a permit for a source that is not
/// host-internal, and a draft carrying a `WallTime` override are all host
/// programming errors with one remedy, so they share one code.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ClassifiedProvenanceErrorV1 {
    /// The host request cannot be served by the classified counterfactual path.
    #[error("invalid classified counterfactual request")]
    InvalidRequest,
    /// The live session or the host-internal permit is unavailable.
    #[error("classified counterfactual authority is unauthenticated")]
    Unauthenticated,
    /// The immutable FAR1/classifier/provenance graph is incomplete or unequal.
    #[error("classified counterfactual authority is corrupt")]
    CorruptAuthority,
}

/// Closed outcomes of a classified counterfactual commit or append.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ClassifiedCounterfactualErrorV1 {
    /// A storage, record, or fence error of the counterfactual write path.
    /// `OutcomeUnknown` leaves the commit in doubt.
    #[error("classified counterfactual storage failed")]
    Store(#[source] CounterfactualStoreErrorV1),
    /// The ADR-099 provenance of the classified Events was rejected.
    #[error("classified counterfactual provenance was rejected")]
    Provenance(#[source] ClassifiedProvenanceErrorV1),
}

impl From<CounterfactualStoreErrorV1> for ClassifiedCounterfactualErrorV1 {
    fn from(error: CounterfactualStoreErrorV1) -> Self {
        Self::Store(error)
    }
}

/// The total ADR-099 revision 12 mapping of a classified-append authority
/// error, indexed by its discriminant. `ClassifierRejected` and `Conflict`
/// cannot follow a host-internal source and a fresh operation, so they can
/// only mean corrupt authority; an indeterminate step inside the
/// counterfactual transaction is a known rollback, and a stale mode binding
/// keeps its own error. The oracle test
/// `every_authority_error_routes_through_the_classified_table` fails to
/// compile until a new error is routed here.
const CLASSIFIED_AUTHORITY_ERRORS: [ClassifiedCounterfactualErrorV1;
    ForkEventAuthorityErrorV1::COUNT] = [
    ClassifiedCounterfactualErrorV1::Provenance(ClassifiedProvenanceErrorV1::InvalidRequest),
    ClassifiedCounterfactualErrorV1::Provenance(ClassifiedProvenanceErrorV1::Unauthenticated),
    ClassifiedCounterfactualErrorV1::Provenance(ClassifiedProvenanceErrorV1::CorruptAuthority),
    ClassifiedCounterfactualErrorV1::Provenance(ClassifiedProvenanceErrorV1::CorruptAuthority),
    ClassifiedCounterfactualErrorV1::Provenance(ClassifiedProvenanceErrorV1::CorruptAuthority),
    ClassifiedCounterfactualErrorV1::Store(CounterfactualStoreErrorV1::StorageFailure),
    ClassifiedCounterfactualErrorV1::Store(CounterfactualStoreErrorV1::ModeBindingStale),
    ClassifiedCounterfactualErrorV1::Store(CounterfactualStoreErrorV1::StorageFailure),
    ClassifiedCounterfactualErrorV1::Store(CounterfactualStoreErrorV1::StorageFailure),
];

const _: () = assert!(CLASSIFIED_AUTHORITY_ERRORS.len() == ForkEventAuthorityErrorV1::COUNT);

/// An authority error past the table fails closed as corrupt authority.
impl From<ForkEventAuthorityErrorV1> for ClassifiedCounterfactualErrorV1 {
    fn from(error: ForkEventAuthorityErrorV1) -> Self {
        CLASSIFIED_AUTHORITY_ERRORS
            .get(error as usize)
            .copied()
            .unwrap_or(Self::Provenance(
                ClassifiedProvenanceErrorV1::CorruptAuthority,
            ))
    }
}

/// Committed classifier-registration receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkClassifierRegistrationReceiptV1 {
    /// Admitted child Fork whose table was committed.
    pub child_timeline_id: TimelineId,
    /// Durable FCT1 digest.
    pub classifier_revision_digest: Hash,
    /// Durable FCR1 digest.
    pub registration_digest: Hash,
}

/// Committed classified append receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkClassifiedAppendReceiptV1 {
    /// The committed Event in Timeline Order.
    pub event: Event,
    /// The committed FOP1 evidence.
    pub operation: ForkAppendOperationV1,
}

/// Nonserializable host capability for one immutable FCS1/FCT1 registration.
///
/// Only [`ForkEventPermitIssuerPortV1::issue_classifier_registrar_permit`]
/// creates one, through the live session's one [`ForkEventPermitIssuerV1`],
/// after the protected Gateway composition root selected the FCS1 row from its
/// activation-scoped FCP1 profile. The permit is bound to the store instance,
/// live session, child, FAR1 digest, and selected FCS1; it dies with its
/// issuer, and any other or non-live session refuses it.
pub struct ForkClassifierRegistrarPermitV1 {
    pub(crate) store_id: Hash,
    pub(crate) session_identity: Hash,
    pub(crate) child_timeline_id: TimelineId,
    pub(crate) fork_admission_digest: Hash,
    pub(crate) source: ForkClassifierSourceV1,
    pub(crate) scope: Weak<()>,
}

/// Nonserializable host capability for one classified append source scope.
///
/// Only [`ForkEventPermitIssuerPortV1::issue_append_source_permit`] creates
/// one, after it revalidated the complete FAR1/FCS1/FCT1/FCR1 closure, the
/// profile-selected FCS1, and the issuer's live source scope. Every append
/// and recovery rechecks that scope: deregistering the adapter, dropping the
/// issuer, or opening a new session makes the permit fail closed.
pub struct ForkAppendSourcePermitV1 {
    pub(crate) store_id: Hash,
    pub(crate) session_identity: Hash,
    pub(crate) child_timeline_id: TimelineId,
    pub(crate) fork_admission_digest: Hash,
    pub(crate) classifier_revision_digest: Hash,
    pub(crate) registration_digest: Hash,
    pub(crate) registrar_identifier: String,
    pub(crate) source: ForkAppendSourceIdentityV1,
    pub(crate) scope: Weak<()>,
}

/// The one Fork Event permit issuer and live adapter registry of a session.
///
/// The protected Gateway composition root takes it exactly once from the
/// session it opened with the host signing credential
/// ([`ForkAdmissionAuthoritySessionV1::take_event_permit_issuer`]). The
/// registry is keyed by the host-assigned adapter registration identity,
/// which is the adapter identifier that FEQ1 and FOP1 record; each activation
/// names one exact route/schema pair. Deregistration revokes every permit
/// issued for that adapter. The whole registry dies with the issuer, and any
/// other or non-live session refuses every permit it issued.
///
/// Its only constructor is crate-private, so outside code cannot mint an
/// issuer even with a live session's identity:
///
/// ```compile_fail
/// fn mint(
///     store_id: pos_core::Hash,
///     session: &pos_store::ForkAdmissionAuthoritySessionV1,
/// ) -> pos_store::ForkEventPermitIssuerV1 {
///     pos_store::ForkEventPermitIssuerV1::for_session(store_id, session.identity())
/// }
/// ```
///
/// Permit fields are private, so outside code cannot forge or rescope a
/// permit either:
///
/// ```compile_fail
/// fn forge(
///     permit: pos_store::ForkAppendSourcePermitV1,
///     child: pos_store::TimelineId,
/// ) -> pos_store::ForkAppendSourcePermitV1 {
///     pos_store::ForkAppendSourcePermitV1 {
///         child_timeline_id: child,
///         ..permit
///     }
/// }
/// ```
///
/// Only the owner of the live session can take its single issuer:
///
/// ```
/// fn take(
///     session: &mut pos_store::ForkAdmissionAuthoritySessionV1,
/// ) -> Option<pos_store::ForkEventPermitIssuerV1> {
///     session.take_event_permit_issuer()
/// }
/// # let _ = take;
/// ```
pub struct ForkEventPermitIssuerV1 {
    store_id: Hash,
    session_identity: Hash,
    host_scope: Arc<()>,
    external_scopes: Vec<(ForkAppendSourceIdentityV1, Arc<()>)>,
}

impl ForkEventPermitIssuerV1 {
    /// Bind the one issuer of a newly opened session; see
    /// [`ForkAdmissionAuthoritySessionV1::take_event_permit_issuer`].
    pub(crate) fn for_session(store_id: Hash, session_identity: Hash) -> Self {
        Self {
            store_id,
            session_identity,
            host_scope: Arc::new(()),
            external_scopes: Vec::new(),
        }
    }

    /// Activate one host-assigned adapter registration for an exact
    /// route/schema scope.
    ///
    /// Host-internal sources need no scope, and an adapter identifier outside
    /// the FOP1 bounds is never trusted, so neither is recorded.
    pub fn trust_external_source(&mut self, source: ForkAppendSourceIdentityV1) {
        if matches!(
            &source,
            ForkAppendSourceIdentityV1::ExternalInput { adapter_identifier, .. }
                if !adapter_identifier.is_empty()
                    && adapter_identifier.len() <= MAX_FORK_EVENT_REGISTRAR_BYTES_V1
        ) && self.source_scope(&source).is_none()
        {
            self.external_scopes.push((source, Arc::new(())));
        }
    }

    /// Revoke every live scope of one adapter registration. Permits already
    /// issued for those scopes stop authorizing appends immediately.
    pub fn revoke_external_adapter(&mut self, adapter_identifier: &str) {
        self.external_scopes.retain(|(source, _)| {
            !matches!(source, ForkAppendSourceIdentityV1::ExternalInput { adapter_identifier: candidate, .. } if candidate == adapter_identifier)
        });
    }

    /// Whether this issuer belongs to the given store instance and session.
    pub(crate) fn matches(&self, session: &ForkAdmissionAuthoritySessionV1) -> bool {
        self.store_id == session.store_id() && self.session_identity == session.identity()
    }

    /// The live scope of a host-internal source or active external scope.
    fn source_scope(&self, source: &ForkAppendSourceIdentityV1) -> Option<Weak<()>> {
        match source {
            ForkAppendSourceIdentityV1::HostInternal => Some(Arc::downgrade(&self.host_scope)),
            ForkAppendSourceIdentityV1::ExternalInput { .. } => self
                .external_scopes
                .iter()
                .find(|(candidate, _)| candidate == source)
                .map(|(_, scope)| Arc::downgrade(scope)),
        }
    }

    /// Shared issuance precondition order for both adapters: this issuer
    /// must belong to the presented session, and then that session must be
    /// the store's live session.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` for a foreign issuer, or the store's
    /// live-session error.
    pub(crate) fn authorize(
        &self,
        session: &ForkAdmissionAuthoritySessionV1,
        live_session: impl FnOnce() -> Result<(), ForkEventAuthorityErrorV1>,
    ) -> Result<(), ForkEventAuthorityErrorV1> {
        if self.matches(session) {
            live_session()
        } else {
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        }
    }

    /// The live scope that will bind an append permit for `source`.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when an external source has no active scope.
    pub(crate) fn live_source_scope(
        &self,
        source: &ForkAppendSourceIdentityV1,
    ) -> Result<Weak<()>, ForkEventAuthorityErrorV1> {
        self.source_scope(source)
            .ok_or(ForkEventAuthorityErrorV1::Unauthenticated)
    }

    /// Build a registrar permit for the validated local FAR1 and selected FCS1.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when the selected FCS1 names another room
    /// revision descriptor than the admitted FAR1.
    pub(crate) fn registrar_permit(
        &self,
        admission: &ForkAdmissionRecordV1,
        source: ForkClassifierSourceV1,
    ) -> Result<ForkClassifierRegistrarPermitV1, ForkEventAuthorityErrorV1> {
        (admission.input().room_revision_descriptor_hash
            == source.input().room_revision_descriptor_hash)
            .then(|| ForkClassifierRegistrarPermitV1 {
                store_id: self.store_id,
                session_identity: self.session_identity,
                child_timeline_id: admission.input().child_timeline_id,
                fork_admission_digest: admission.digest(),
                source,
                scope: Arc::downgrade(&self.host_scope),
            })
            .ok_or(ForkEventAuthorityErrorV1::Unauthenticated)
    }

    /// Build an append permit from a validated FAR1/FCT1/FCR1 closure.
    ///
    /// The protected composition root's profile-selected FCS1 must be the
    /// durable FCS1: the validated FCT1 binds the durable FCS1 digest, and
    /// equal canonical-byte digests mean equal bytes (ADR-099 r11 section 3).
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when the selected FCS1 is not the durable FCS1, and
    /// `Unauthenticated` when the admitted FCT1 does not classify `source`.
    pub(crate) fn append_permit(
        &self,
        scope: Weak<()>,
        graph: (
            ForkAdmissionRecordV1,
            ForkClassifierTableV1,
            ForkClassifierRegistrationV1,
        ),
        selected: &ForkClassifierSourceV1,
        source: ForkAppendSourceIdentityV1,
    ) -> Result<ForkAppendSourcePermitV1, ForkEventAuthorityErrorV1> {
        let (admission, table, registration) = graph;
        if table.input().source_configuration_revision_digest != selected.digest() {
            return Err(ForkEventAuthorityErrorV1::Conflict);
        }
        ForkEventClassifierV1::from_table(&table)
            .classify_identity(&source)
            .map_err(|_| ForkEventAuthorityErrorV1::Unauthenticated)
            .map(|_| ForkAppendSourcePermitV1 {
                store_id: self.store_id,
                session_identity: self.session_identity,
                child_timeline_id: admission.input().child_timeline_id,
                fork_admission_digest: admission.digest(),
                classifier_revision_digest: table.digest(),
                registration_digest: registration.digest(),
                registrar_identifier: table.input().registrar_identifier.clone(),
                source,
                scope,
            })
    }
}

impl ForkClassifierRegistrarPermitV1 {
    pub(crate) const fn source(&self) -> &ForkClassifierSourceV1 {
        &self.source
    }
    pub(crate) const fn fork_admission_digest(&self) -> Hash {
        self.fork_admission_digest
    }
    /// Whether this permit is still live for this store instance, session,
    /// and child.
    pub(crate) fn authorizes(
        &self,
        session: &ForkAdmissionAuthoritySessionV1,
        child_timeline_id: TimelineId,
    ) -> bool {
        self.store_id == session.store_id()
            && self.session_identity == session.identity()
            && self.child_timeline_id == child_timeline_id
            && self.scope.strong_count() > 0
    }
}

impl ForkAppendSourcePermitV1 {
    pub(crate) const fn source(&self) -> &ForkAppendSourceIdentityV1 {
        &self.source
    }
    pub(crate) const fn child_timeline_id(&self) -> TimelineId {
        self.child_timeline_id
    }
    /// Whether this permit was issued for this store instance and session
    /// and its issuer still holds the exact source scope.
    pub(crate) fn is_live_for(&self, session: &ForkAdmissionAuthoritySessionV1) -> bool {
        self.store_id == session.store_id()
            && self.session_identity == session.identity()
            && self.scope.strong_count() > 0
    }
    /// Whether this permit names exactly the child's durable FAR1, FCT1, FCR1
    /// and registrar.
    pub(crate) fn names_scope(
        &self,
        admission: &ForkAdmissionRecordV1,
        table: &ForkClassifierTableV1,
        registration: &ForkClassifierRegistrationV1,
    ) -> bool {
        self.fork_admission_digest == admission.digest()
            && self.classifier_revision_digest == table.digest()
            && self.registration_digest == registration.digest()
            && self.registrar_identifier == table.input().registrar_identifier
    }
}

/// ADR-099 r11 read-only FCP1 preflight shared by both adapters: every durable
/// FCS1 must equal one activation-profile row byte-for-byte. A durable source
/// for another registrar, or one absent from or unequal to the profile,
/// blocks activation.
///
/// # Errors
///
/// Returns `Conflict` when any durable FCS1 is not a profile row.
pub(crate) fn preflight_classifier_sources<'a>(
    durable: impl IntoIterator<Item = &'a ForkClassifierSourceV1>,
    profile: &[ForkClassifierSourceV1],
) -> Result<(), ForkEventAuthorityErrorV1> {
    durable
        .into_iter()
        .all(|source| profile.contains(source))
        .then_some(())
        .ok_or(ForkEventAuthorityErrorV1::Conflict)
}

/// Return the durable FAR1 only when a registrar permit names its digest.
///
/// # Errors
///
/// Returns `Unauthenticated` when the permit was issued for another FAR1.
pub(crate) fn permitted_fork_admission(
    permitted_admission_digest: Hash,
    admission: ForkAdmissionRecordV1,
) -> Result<ForkAdmissionRecordV1, ForkEventAuthorityErrorV1> {
    (admission.digest() == permitted_admission_digest)
        .then_some(admission)
        .ok_or(ForkEventAuthorityErrorV1::Unauthenticated)
}

/// Store bridge that issues permits only after rereading authority.
pub trait ForkEventPermitIssuerPortV1 {
    /// Read the one validated local FAR1 for protected profile selection.
    ///
    /// # Errors
    ///
    /// Returns an error when local durable admission authority is absent or corrupt.
    fn read_validated_local_fork_admission(
        &self,
        child_timeline_id: TimelineId,
    ) -> Result<ForkAdmissionRecordV1, ForkEventAuthorityErrorV1>;

    /// Read-only ADR-099 r11 preflight of every durable FCS1 against one
    /// activation profile. It writes no authority record.
    ///
    /// # Errors
    ///
    /// Every adapter returns `Conflict` when a durable FCS1 is not exactly
    /// one profile row. Only the `SQLite` adapter, which decodes its rows from
    /// stored bytes, also returns `CorruptAuthority` for a malformed or
    /// mis-keyed durable FCS1 and `StorageIndeterminate` when its rows cannot
    /// be read; the Memory adapter holds typed rows and returns only
    /// `Conflict`.
    fn preflight_fork_classifier_profile(
        &self,
        profile_sources: &[ForkClassifierSourceV1],
    ) -> Result<(), ForkEventAuthorityErrorV1>;

    /// Issue a permit for the admitted child's selected classifier source.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is not live, the source does not match
    /// the admitted child, or durable admission authority is unavailable.
    fn issue_classifier_registrar_permit(
        &self,
        issuer: &ForkEventPermitIssuerV1,
        session: &ForkAdmissionAuthoritySessionV1,
        child_timeline_id: TimelineId,
        source: ForkClassifierSourceV1,
    ) -> Result<ForkClassifierRegistrarPermitV1, ForkEventAuthorityErrorV1>;

    /// Issue a source-scoped append permit after checking durable authority.
    ///
    /// `selected_source` is the composition root's activation-profile FCS1
    /// row for the child's durable FAR1 descriptor; it must be the durable
    /// FCS1 before a permit is issued or reissued.
    ///
    /// # Errors
    ///
    /// Returns an error if the session or source scope is unavailable, the
    /// selected FCS1 is not the durable FCS1, or the admitted classifier and
    /// registration graph cannot be verified.
    fn issue_append_source_permit(
        &self,
        issuer: &ForkEventPermitIssuerV1,
        session: &ForkAdmissionAuthoritySessionV1,
        child_timeline_id: TimelineId,
        selected_source: &ForkClassifierSourceV1,
        source: ForkAppendSourceIdentityV1,
    ) -> Result<ForkAppendSourcePermitV1, ForkEventAuthorityErrorV1>;
}

/// Store-owned classifier registration, append, recovery, and suffix-read port.
///
/// Every mutating or recovery call receives the exact live ADR-106 session.
/// A durable session identity alone is never accepted as authority.
pub trait ForkEventProvenanceAuthorityPortV1 {
    /// Register the one immutable classifier for an empty locally admitted Fork.
    ///
    /// # Errors
    ///
    /// Returns an error when the session is not live, the source conflicts with
    /// durable classifier state, or the adapter cannot commit the registration.
    fn register_classifier(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        permit: &ForkClassifierRegistrarPermitV1,
        operation_id: Hash,
        child_timeline_id: TimelineId,
    ) -> Result<ForkClassifierRegistrationReceiptV1, ForkEventAuthorityErrorV1>;

    /// Append one Event with the host-resolved source scope.
    ///
    /// # Errors
    ///
    /// Returns an error when the session, classifier, request, or durable
    /// provenance state is invalid, or the adapter cannot determine the commit outcome.
    fn append_classified(
        &mut self,
        session: &ForkAdmissionAuthoritySessionV1,
        permit: &ForkAppendSourcePermitV1,
        operation_id: Hash,
        draft: EventDraft,
    ) -> Result<ForkClassifiedAppendReceiptV1, ForkEventAuthorityErrorV1>;

    /// Recover a stable append operation after an indeterminate outcome.
    ///
    /// # Errors
    ///
    /// Returns an error when the session, recovery request, or durable
    /// provenance state is invalid.
    fn recover_classified_append(
        &self,
        session: &ForkAdmissionAuthoritySessionV1,
        permit: &ForkAppendSourcePermitV1,
        operation_id: Hash,
        draft: &EventDraft,
    ) -> Result<Option<ForkClassifiedAppendReceiptV1>, ForkEventAuthorityErrorV1>;

    /// Read the validated child suffix provenance in Timeline Order.
    ///
    /// This is read validator (b) of ADR-105 r6 R6.9: it accepts a local Fork
    /// and a code-2 imported Fork, each under its own origin rules. The result
    /// is evidence, never write authority: no permit, registration, or append
    /// follows from reading an imported Fork.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored suffix is incomplete or fails provenance validation.
    fn read_fork_event_suffix(
        &self,
        child_timeline_id: TimelineId,
        from_logical_seq: u64,
    ) -> Result<
        Vec<(
            EventOriginRecordV1,
            Option<ForkInterventionAdmissionV1>,
            ForkAppendOperationV1,
        )>,
        ForkEventAuthorityErrorV1,
    >;
}

/// One transaction's classified append authority, lent by the host.
///
/// It borrows the live ADR-106 session and exactly one host-internal append
/// permit for one classified counterfactual commit or append. It is neither
/// cloneable nor serializable, and holding it proves nothing: the store
/// decides at commit time whether the session and the permit are live.
pub struct ClassifiedTickAuthorityV1<'a> {
    session: &'a ForkAdmissionAuthoritySessionV1,
    permit: &'a ForkAppendSourcePermitV1,
}

impl<'a> ClassifiedTickAuthorityV1<'a> {
    /// Lend `session` and `permit` for one classified counterfactual call.
    #[must_use]
    pub const fn new(
        session: &'a ForkAdmissionAuthoritySessionV1,
        permit: &'a ForkAppendSourcePermitV1,
    ) -> Self {
        Self { session, permit }
    }

    /// The lent session.
    #[must_use]
    pub const fn session(&self) -> &'a ForkAdmissionAuthoritySessionV1 {
        self.session
    }

    /// The lent permit.
    #[must_use]
    pub const fn permit(&self) -> &'a ForkAppendSourcePermitV1 {
        self.permit
    }
}

/// ADR-099 revision 12 counterfactual commit and append on classified Forks.
///
/// The classified analogues of the two recording write methods: each appends
/// every draft as one host-internal `(0,0)` classified Event with exactly one
/// `EOR1` and one `FOP1` and no `FIA1`, atomically with the generation or the
/// later Tick and its dependency record, under the session and the one
/// host-internal permit of a [`ClassifiedTickAuthorityV1`]. The `FOP1`
/// operation ID of draft `i` is
/// `BLAKE3("pigloros/counterfactual-tick-operation-index/v1" ||
/// operation_base || u32be(i))`. Generic Forks keep the recording methods,
/// and each Fork kind has exactly one write path.
///
/// # Adapter obligations
///
/// - **Check order.** Run the checks once per transaction, in this order, and
///   write nothing before the last one passes:
///   1. adapter integer bounds of the generation and Ticks (`SQLite` only),
///      before any fence;
///   2. the Fork's erasure write fence, then the transaction scope, then the
///      live session (`Unauthenticated`), before the Fork is resolved, so a
///      caller without a live session learns nothing about the Fork;
///   3. the Fork: a visible counterfactual Fork (`ForkNotFound`) whose `FAR1`
///      is present and local; an unclassified or imported Fork is
///      `InvalidRequest`;
///   4. the record and basis checks of the recording method, in its order
///      (record before basis for the invalidation, basis before record for a
///      later Tick);
///   5. the draft guard: the non-geographic guard, concealed as
///      `ForkNotFound`, then no draft may carry a `WallTime` override;
///   6. one authority reread: the permit names this Fork, is live, is scoped
///      to the Fork's `FAR1`, `FCT1` and registrar, and is host-internal;
///   7. the derived operation IDs, none of which may already name a `FOP1`;
///   8. the Events with their `EOR1` and `FOP1`, then the generation or Tick
///      rows and the dependency record.
/// - **Atomicity.** Every rejection, including one at a draft after the
///   first, leaves no Event, `EOR1`, `FOP1`, generation, quarantine, artifact
///   or dependency row. Only an in-doubt transaction finish is
///   `OutcomeUnknown`; its recovery is the recording method's (the committed
///   receipt, or the persisted basis), since the provenance commits in the
///   same transaction. An adapter without transactions runs every fallible
///   step before its first mutation.
/// - **Not idempotent.** Replaying a committed call fails the basis recheck,
///   and a prior `FOP1` under a derived operation ID is corrupt authority.
/// - **Unsupported Forks.** A Fork whose `FAR1` was imported (origin code 2)
///   is unsupported by these recording methods.
/// - **No deletion.** An admitted Fork is never deleted (ADR-099 revision
///   13): the generic `delete_timeline` refuses it with
///   `AdmittedForkNotDeletable` before any mutation. Its `FOP1` rows therefore
///   never outlive it and its Timeline ID is never re-created, so a Seq or
///   operation ID collision on this path is corrupt state.
pub trait ClassifiedCounterfactualStorePortV1: CounterfactualDependencyRecordingPortV1 {
    /// Commit a classified Fork's invalidation and its first Tick with its
    /// dependency record.
    ///
    /// # Errors
    ///
    /// `Store(e)` carries every error of the recording invalidation commit;
    /// `OutcomeUnknown` leaves the commit in doubt, to be resolved through the
    /// committed receipt. `Provenance(Unauthenticated)` is a session or permit
    /// that is not live, a permit for another Fork, or one that does not name
    /// the Fork's durable authority. `Provenance(InvalidRequest)` is an
    /// unclassified or imported Fork, a permit whose source is not
    /// host-internal, or a draft carrying a `WallTime` override.
    /// `Provenance(CorruptAuthority)` is a corrupt authority graph or an
    /// existing `FOP1` under a derived operation ID.
    fn commit_classified_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        operation_base: Hash,
    ) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1>;

    /// Append one later Tick of a classified Fork with its dependency record.
    ///
    /// # Errors
    ///
    /// `Store(e)` carries every error of the recording Tick append;
    /// `OutcomeUnknown` leaves the Tick in doubt, to be resolved through the
    /// persisted basis. The `Provenance` errors are those of
    /// [`Self::commit_classified_counterfactual_invalidation`].
    fn append_classified_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
        authority: &ClassifiedTickAuthorityV1<'_>,
        operation_base: Hash,
    ) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1>;
}

/// Build the canonical request digest input for a classified append.
///
/// # Errors
///
/// Returns an error when the supplied append fields cannot form a canonical request.
pub(crate) fn fork_append_request(
    operation_id: Hash,
    child_timeline_id: TimelineId,
    source: &ForkAppendSourceIdentityV1,
    draft: &EventDraft,
) -> Result<ForkEventAppendRequestV1, ForkEventAuthorityErrorV1> {
    ForkEventAppendRequestV1::new(ForkEventAppendRequestV1 {
        operation_id,
        child_timeline_id,
        source: source.clone(),
        entity_id: draft.entity,
        event_type: draft.event_type.as_str().to_owned(),
        payload: draft.payload.as_slice().to_vec(),
        causation_id: draft.causation_id,
        correlation_id: draft.correlation_id,
        wall_time_override: draft.wall_time,
    })
    .map_err(|_| ForkEventAuthorityErrorV1::InvalidRequest)
}

/// ADR-099 revision 12 domain of one classified counterfactual operation ID.
const COUNTERFACTUAL_TICK_OPERATION_INDEX_DOMAIN: &[u8] =
    b"pigloros/counterfactual-tick-operation-index/v1";

/// Derive the `FOP1` operation IDs of the first `count` drafts of one
/// classified counterfactual batch: `BLAKE3(domain || operation_base ||
/// u32be(i))` for draft `i`, so the store never needs the plan.
pub(crate) fn derive_operation_ids(operation_base: Hash, count: usize) -> Vec<Hash> {
    (0_u32..)
        .take(count)
        .map(|index| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(COUNTERFACTUAL_TICK_OPERATION_INDEX_DOMAIN);
            hasher.update(operation_base.as_bytes());
            hasher.update(&index.to_be_bytes());
            Hash::from_bytes(*hasher.finalize().as_bytes())
        })
        .collect()
}

/// A classified counterfactual Event is stamped by the store clock, so no
/// draft of its batch may carry a `WallTime` override.
pub(crate) fn without_wall_time_override(
    drafts: &PipelineDraftBatchV1,
) -> Result<(), ClassifiedCounterfactualErrorV1> {
    if drafts
        .drafts()
        .iter()
        .any(|draft| draft.wall_time.is_some())
    {
        Err(ClassifiedCounterfactualErrorV1::Provenance(
            ClassifiedProvenanceErrorV1::InvalidRequest,
        ))
    } else {
        Ok(())
    }
}

/// Selects which authority origins a Fork operation accepts.
///
/// Writes, issuance reads, and recovery reads require [`Self::LocalOnly`].
/// Fork suffix reads, committed publication reads, and protected Replay
/// accept either origin through [`Self::CodeTwoAware`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthorityValidatorV1 {
    /// Validator (a): `FAR1` origin exactly `Local`, an `FCC1` Fork-admission
    /// row naming `D_FAR1`, and `FCS1` resolved only from the local custody
    /// store. It rejects every code-2 `FAR1`.
    LocalOnly,
    /// Validator (b): validator (a) for a local `FAR1`, and for a code-2
    /// `FAR1` the import admission row and the imported `FCS1` store.
    CodeTwoAware,
}

/// The authority origin of a `FAR1` that a validator accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ValidatedOriginV1 {
    /// The local `[1]` origin.
    Local,
    /// The code-2 `[2, authority_origin_digest]` origin.
    Imported(Hash),
}

impl ValidatedOriginV1 {
    /// ADR-105 r6 P9: a local classified Event is unsigned, and an imported
    /// one carries its verified `TimelineIntegritySigning` signature.
    pub(crate) const fn requires_signature(self) -> bool {
        matches!(self, Self::Imported(_))
    }

    /// The code-2 digest, for a public result that must disclose the origin.
    pub(crate) const fn imported_digest(self) -> Option<Hash> {
        match self {
            Self::Local => None,
            Self::Imported(digest) => Some(digest),
        }
    }
}

/// One `FAR1` that a validator accepted: its fields, its ADR-099 digest over
/// its exact bytes, and its origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ValidatedAdmissionV1 {
    digest: Hash,
    fields: ForkAdmissionRecordInputV1,
    origin: ValidatedOriginV1,
    import: Option<ValidatedImportV1>,
}

/// The import admission that selects the retained key evidence of a code-2
/// `FAR1` (ADR-105 erratum E12): the import operation ID keys the `IKR1` and
/// `IKT1` rows, and the full-envelope digest must equal the stored one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ValidatedImportV1 {
    pub(crate) import_operation_id: Hash,
    pub(crate) full_envelope_digest: Hash,
}

impl ValidatedAdmissionV1 {
    /// A local `FAR1` that validator (a) accepted.
    pub(crate) fn local(record: &ForkAdmissionRecordV1) -> Self {
        Self {
            digest: record.digest(),
            fields: record.input().clone(),
            origin: ValidatedOriginV1::Local,
            import: None,
        }
    }

    /// A code-2 `FAR1` that validator (b) accepted with its import admission.
    pub(crate) fn imported(
        record: &ImportedForkAdmissionRecordV1,
        admission: &ImportedForkAttributionAdmissionV1,
    ) -> Self {
        Self {
            digest: record.digest(),
            fields: record.fields().clone(),
            origin: ValidatedOriginV1::Imported(record.authority_origin_digest()),
            import: Some(ValidatedImportV1 {
                import_operation_id: admission.input().import_operation_id,
                full_envelope_digest: admission.input().full_envelope_digest,
            }),
        }
    }

    pub(crate) const fn digest(&self) -> Hash {
        self.digest
    }

    pub(crate) const fn fields(&self) -> &ForkAdmissionRecordInputV1 {
        &self.fields
    }

    pub(crate) const fn origin(&self) -> ValidatedOriginV1 {
        self.origin
    }

    /// The import admission of a code-2 `FAR1`, none for a local one.
    pub(crate) const fn import(&self) -> Option<ValidatedImportV1> {
        self.import
    }
}

/// The accepted `FAR1` and `FCT1` of one child's classified authority graph.
pub(crate) struct ValidatedGraphV1 {
    pub(crate) admission: ValidatedAdmissionV1,
    pub(crate) table: ForkClassifierTableV1,
}

/// ADR-105 r6 R6.9 (b), `FAR1` admission: the stored import admission `IFA1`
/// names exactly this child, this code-2 origin, and this `FAR1` digest.
pub(crate) fn imported_admission_matches(
    admission: &ImportedForkAdmissionRecordV1,
    record: &ImportedForkAttributionAdmissionV1,
    child_timeline_id: TimelineId,
) -> bool {
    let fields = record.input();
    admission.fields().child_timeline_id == child_timeline_id
        && fields.child_timeline_id == child_timeline_id
        && fields.authority_origin_digest == admission.authority_origin_digest()
        && fields.fork_admission_digest == admission.digest()
}

/// ADR-105 r6 R6.9 (b), `FCS1` resolution: the imported triple satisfies
/// rows G1-G8 against the accepted code-2 `FAR1`, with the same check that
/// the import ran.
pub(crate) fn imported_graph_matches(
    graph: &ImportedForkClassifierGraphV1,
    admission: &ValidatedAdmissionV1,
) -> bool {
    graph.matches_admission(admission.fields(), admission.digest())
}

/// Whether a stored classified Event carries exactly the content its `FOP1` binds.
///
/// ADR-105 r6 R6.5 P8 and R6.9: every adapter requires the `FOP1` `WallTime`,
/// payload hash, and origin (this child at the `FOP1` logical sequence).
///
/// The signature arm follows P9 by the validated origin: a local child's
/// Event is unsigned, as ADR-099 local append inserts it, and a code-2
/// child's Event carries the signature that #202 verified at import. P9 checks
/// the stored signature's presence only, deliberately: a trusted read does not
/// revalidate the envelope, so it does not verify the Ed25519 signature again.
pub(crate) fn classified_event_matches_operation(
    event: &Event,
    operation: &ForkAppendOperationV1,
    origin: ValidatedOriginV1,
) -> bool {
    let input = operation.input();
    event.wall_time == input.wall_time
        && event.payload_hash == input.payload_hash
        && event.signature.is_some() == origin.requires_signature()
        && event.origin.is_some_and(|event_origin| {
            event_origin.origin_timeline_id == input.child_timeline_id
                && event_origin.origin_logical_seq.as_u64() == input.logical_seq
        })
}

/// Whether a recovered classified Event carries exactly the retried draft's content.
///
/// The `FOP1` request digest binds the draft, but only this comparison binds
/// the stored Event's entity, Event type, payload, causation, and correlation
/// to it. `WallTime`, payload hash, signature, and origin are `FOP1` fields,
/// checked by [`classified_event_matches_operation`]. The schema version is
/// not compared: `SchemaVersion` has the single value V1.
fn classified_event_matches_draft(event: &Event, draft: &EventDraft) -> bool {
    event.entity == draft.entity
        && event.event_type == draft.event_type
        && event.payload == draft.payload
        && event.causation_id == draft.causation_id
        && event.correlation_id == draft.correlation_id
}

/// Apply the one classified-append recovery rule to a stored `FOP1`.
///
/// Every adapter checks, in this order:
/// 1. a retried request whose digest differs from the `FOP1` request is a
///    `Conflict`, before any stored Event is read;
/// 2. `validated_event` rereads the authority graph and the committed Event
///    exactly bound by the `FOP1`, and fails with the adapter's error;
/// 3. a stored Event whose content differs from the retried draft is
///    `CorruptAuthority`: the equal request digest proves the draft is the
///    one the `FOP1` committed, so only the stored Event can be wrong.
pub(crate) fn recover_classified_operation<F>(
    validated_event: F,
    operation: ForkAppendOperationV1,
    permit: &ForkAppendSourcePermitV1,
    operation_id: Hash,
    draft: &EventDraft,
) -> Result<Option<ForkClassifiedAppendReceiptV1>, ForkEventAuthorityErrorV1>
where
    F: FnOnce(&ForkAppendOperationV1) -> Result<Event, ForkEventAuthorityErrorV1>,
{
    fork_append_request(
        operation_id,
        permit.child_timeline_id(),
        permit.source(),
        draft,
    )
    .and_then(|request| {
        (operation.input().request_digest == request.digest())
            .then_some(())
            .ok_or(ForkEventAuthorityErrorV1::Conflict)
    })
    .and_then(|()| validated_event(&operation))
    .and_then(|event| {
        classified_event_matches_draft(&event, draft)
            .then_some(Some(ForkClassifiedAppendReceiptV1 { event, operation }))
            .ok_or(ForkEventAuthorityErrorV1::CorruptAuthority)
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    mod local_replay;

    use std::error::Error;
    #[cfg(feature = "sqlite")]
    use std::path::Path;

    use ciborium::value::Value;
    use pos_core::hasher::Hasher;
    use pos_core::{
        fork_authentication::{
            principal_digest_v1, AuthenticatedPrincipalRecordV1, ForkAuthenticationAdapterPolicyV1,
            ForkAuthenticationPolicyV1,
        },
        CanonicalBytes, EntityId, EventDraft, EventStore, ForkAdmissionHostCommandV1,
        ForkAdmissionOperationResultV1, ForkAdmissionReceiptV1, ForkClassifierSourceInputV1,
        ForkClassifierSourceV1, ForkEventSourceDescriptorV1, ForkExternalInputRouteV1, Hash,
        KeyDestructionRequestV1, KeyIdentityV1, KeyRegistrationV1, KeyRegistryStateV1, KeyRoleV1,
        Kind, PrincipalRefV1, PublicKey, Signature, TimelineId, WallTime,
    };
    use pos_crypto::chain::Blake3Hasher;
    use pos_crypto::fork_authentication::{
        verify_authenticated_principal_evidence_v1, ForkAuthenticationAdapterSigningKeyV1,
        ForkHostSigningKeyV1, VerifiedAuthenticatedPrincipalEvidenceV1,
    };
    use pos_crypto::{
        key_roles::{
            destroy_registered_signing_key, sign_for_registered_role, KeyDestructionPersistence,
            SigningKeyMaterial,
        },
        signing::generate_keypair,
    };
    #[cfg(feature = "sqlite")]
    use rusqlite::{params, Connection};

    use super::*;
    #[cfg(feature = "sqlite")]
    use crate::classified_fork_fixture::database_rows_at;
    #[cfg(feature = "sqlite")]
    use crate::sqlite::SqliteStore;
    use crate::{
        memory::MemoryStore, ForkAdmissionAuthorityBootstrapPortV1, ForkAdmissionAuthorityPortV1,
        ForkManifestPublicationErrorV1, ForkManifestPublicationPortV1,
        ForkManifestPublicationRequestV1,
    };
    #[cfg(feature = "sqlite")]
    use pos_core::CoreError;

    fn encode(value: &Value) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes)?;
        Ok(bytes)
    }

    #[cfg(feature = "sqlite")]
    fn replace_cbor_field(
        bytes: &[u8],
        index: usize,
        replacement: Value,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut value: Value = ciborium::from_reader(bytes)?;
        let Value::Array(fields) = &mut value else {
            return Err("durable provenance record must be an array".into());
        };
        let Some(field) = fields.get_mut(index) else {
            return Err("durable provenance record field is missing".into());
        };
        *field = replacement;
        encode(&value)
    }

    fn policy(
        adapter: &ForkAuthenticationAdapterSigningKeyV1,
    ) -> Result<ForkAuthenticationPolicyV1, Box<dyn Error>> {
        Ok(ForkAuthenticationPolicyV1::new(vec![
            ForkAuthenticationAdapterPolicyV1 {
                adapter_id: "fork-event.test".to_owned(),
                verifying_key: adapter.public_key(),
                minimum_assurance: 1,
                registry_bindings: vec![Hash::from_bytes([3; 32])],
            },
        ])?)
    }

    fn open_session<S: ForkAdmissionAuthorityBootstrapPortV1>(
        store: &mut S,
        host: &ForkHostSigningKeyV1,
        policy: &ForkAuthenticationPolicyV1,
    ) -> Result<ForkAdmissionAuthoritySessionV1, Box<dyn Error>> {
        let host_key = PublicKey::from_bytes(host.public_key());
        let initialize = store.begin_fork_admission_initialize(host_key, policy.digest()?)?;
        let initialize_signature = host.sign_initialize(&initialize.to_canonical_cbor()?)?;
        store.finalize_fork_admission_initialize(&initialize, &initialize_signature)?;
        reopen_session(store, host, policy)
    }

    fn reopen_session<S: ForkAdmissionAuthorityBootstrapPortV1>(
        store: &mut S,
        host: &ForkHostSigningKeyV1,
        policy: &ForkAuthenticationPolicyV1,
    ) -> Result<ForkAdmissionAuthoritySessionV1, Box<dyn Error>> {
        let open = store.begin_fork_admission_open(
            PublicKey::from_bytes(host.public_key()),
            policy.digest()?,
        )?;
        let signature = host.sign_open(&open.to_canonical_cbor()?)?;
        Ok(store.finalize_fork_admission_open(&open, &signature)?)
    }

    fn evidence(
        adapter: &ForkAuthenticationAdapterSigningKeyV1,
        policy: &ForkAuthenticationPolicyV1,
    ) -> Result<VerifiedAuthenticatedPrincipalEvidenceV1, Box<dyn Error>> {
        let record = AuthenticatedPrincipalRecordV1 {
            principal: PrincipalRefV1::try_new([4; 16], "test.local")?,
            adapter_id: "fork-event.test".to_owned(),
            assurance: 1,
            issued_at: 0,
            expires_at: u64::MAX,
            registry_binding: Hash::from_bytes([3; 32]),
            operation_nonce: [5; 32],
        };
        Ok(verify_authenticated_principal_evidence_v1(
            policy,
            adapter.sign_authenticated_principal(record)?,
        )?)
    }

    fn command<S: ForkAdmissionAuthorityBootstrapPortV1>(
        store: &S,
        host: &ForkHostSigningKeyV1,
        verified: &VerifiedAuthenticatedPrincipalEvidenceV1,
        session: &ForkAdmissionAuthoritySessionV1,
        operation_id: [u8; 32],
        kind: &str,
        parent: Option<TimelineId>,
    ) -> Result<ForkAdmissionHostCommandV1, Box<dyn Error>> {
        let principal = principal_digest_v1(&verified.evidence().record().principal)?;
        let mut inner = vec![
            Value::Text(kind.to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(
                store
                    .fork_admission_host_record()?
                    .store_id()
                    .as_bytes()
                    .to_vec(),
            ),
            Value::Bytes(session.identity().as_bytes().to_vec()),
            Value::Bytes(operation_id.to_vec()),
            Value::Bytes(verified.evidence().digest()?.as_bytes().to_vec()),
            Value::Bytes(principal.as_bytes().to_vec()),
        ];
        match parent {
            Some(parent) => inner.extend([
                Value::Bytes(parent.inner().to_bytes().to_vec()),
                Value::Integer(0.into()),
                Value::Integer(0.into()),
                Value::Bytes(vec![8; 32]),
                Value::Bytes(vec![9; 32]),
                Value::Integer(1.into()),
                Value::Text("classified-child".to_owned()),
            ]),
            None => inner.push(Value::Text("test-owner".to_owned())),
        }
        let inner = encode(&Value::Array(inner))?;
        let signature = host.sign_command(&inner, verified)?;
        let command = encode(&Value::Array(vec![
            Value::Text("FAC1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(inner),
            Value::Bytes(verified.evidence().to_canonical_cbor()?),
            Value::Bytes(signature.as_bytes().to_vec()),
        ]))?;
        Ok(ForkAdmissionHostCommandV1::from_canonical_cbor(&command)?)
    }

    fn draft(payload: &[u8]) -> EventDraft {
        EventDraft::new(
            EntityId::new(),
            Kind::new("fork.event.test"),
            CanonicalBytes::from_vec(payload.to_vec()),
        )
        .with_wall_time(WallTime::from_micros(10))
    }

    /// An additional issuer for an already opened session.
    ///
    /// Production obtains the one issuer with
    /// `ForkAdmissionAuthoritySessionV1::take_event_permit_issuer`; these
    /// in-crate store tests also need foreign and second issuers.
    fn issuer_for(session: &ForkAdmissionAuthoritySessionV1) -> ForkEventPermitIssuerV1 {
        ForkEventPermitIssuerV1::for_session(session.store_id(), session.identity())
    }

    /// Hand-built registrar permit for one store, child, and FAR1 digest,
    /// live while `issuer` lives.
    ///
    /// Only rejection paths use it; accepted registrations use the issuer.
    fn registrar_permit(
        issuer: &ForkEventPermitIssuerV1,
        store_id: Hash,
        child_timeline_id: TimelineId,
        fork_admission_digest: Hash,
        source: ForkClassifierSourceV1,
    ) -> ForkClassifierRegistrarPermitV1 {
        ForkClassifierRegistrarPermitV1 {
            store_id,
            session_identity: issuer.session_identity,
            child_timeline_id,
            fork_admission_digest,
            source,
            scope: Arc::downgrade(&issuer.host_scope),
        }
    }

    /// Hand-built append permit carrying the fixture's complete authority
    /// scope, live while the fixture issuer lives.
    ///
    /// Rejection tests override one field with struct update syntax; these
    /// defence-in-depth cases are unreachable through the issuer.
    fn append_permit(
        fixture: &LifecycleFixtureV1,
        source: ForkAppendSourceIdentityV1,
    ) -> ForkAppendSourcePermitV1 {
        ForkAppendSourcePermitV1 {
            store_id: fixture.store_id,
            session_identity: fixture.session.identity(),
            child_timeline_id: fixture.fork.child_id,
            fork_admission_digest: fixture.fork.admission_digest,
            classifier_revision_digest: fixture.registration.classifier_revision_digest,
            registration_digest: fixture.registration.registration_digest,
            registrar_identifier: fixture.source.input().registrar_identifier.clone(),
            source,
            scope: Arc::downgrade(&fixture.issuer.host_scope),
        }
    }

    struct LifecycleFixtureV1 {
        session: ForkAdmissionAuthoritySessionV1,
        issuer: ForkEventPermitIssuerV1,
        store_id: Hash,
        fork: ForkAdmissionReceiptV1,
        source: ForkClassifierSourceV1,
        registration: ForkClassifierRegistrationReceiptV1,
        external: ForkEventSourceDescriptorV1,
        external_non_intervention: ForkEventSourceDescriptorV1,
    }

    fn assert_lifecycle<S>(store: &mut S) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let host_receipt = assert_host_append(store, &fixture)?;
        assert_external_append(store, &fixture, &host_receipt)
    }

    fn assert_generic_fork_append_is_rejected<S>(store: &mut S) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        assert!(matches!(
            store.append(fixture.fork.child_id, &[draft(b"unclassified-fork-event")]),
            Err(pos_core::CoreError::Storage(message))
                if message == "admitted Fork Events require classified append authority"
        ));
        assert!(store
            .read_fork_event_suffix(fixture.fork.child_id, 1)?
            .is_empty());
        Ok(())
    }

    fn create_lifecycle<S>(store: &mut S) -> Result<LifecycleFixtureV1, Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        // ADR-106 r3: an admitted Fork needs an available bound erasure gate.
        store.bind_erasure_gate(std::sync::Arc::new(
            pos_core::ErasureContainmentGateV1::new_test_open(),
        ))?;
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let mut session = open_session(store, &host, &policy)?;
        let mut issuer = session
            .take_event_permit_issuer()
            .ok_or("a new session yields its issuer once")?;
        assert!(session.take_event_permit_issuer().is_none());
        let verified = evidence(&adapter, &policy)?;
        let principal = command(store, &host, &verified, &session, [43; 32], "POC1", None)?;
        assert!(matches!(
            store.execute_fork_admission_command(&session, &policy, &principal)?,
            ForkAdmissionOperationResultV1::PrincipalOwner(_)
        ));
        let parent = store.create_timeline("classified-parent")?;
        let command = command(
            store,
            &host,
            &verified,
            &session,
            [44; 32],
            "FCC1",
            Some(parent.id()),
        )?;
        let ForkAdmissionOperationResultV1::Fork(fork) =
            store.execute_fork_admission_command(&session, &policy, &command)?
        else {
            return Err("FCC1 did not return a Fork receipt".into());
        };
        let store_id = store.fork_admission_host_record()?.store_id();
        let external =
            ForkEventSourceDescriptorV1::new("gateway.action.v1", Hash::from_bytes([45; 32]))?;
        let external_non_intervention =
            ForkEventSourceDescriptorV1::new("bridge.sample.v1", Hash::from_bytes([59; 32]))?;
        let source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: Hash::from_bytes([8; 32]),
            registrar_identifier: "fork-event.test".to_owned(),
            routes: vec![
                ForkExternalInputRouteV1::new(external.clone(), true),
                ForkExternalInputRouteV1::new(external_non_intervention.clone(), false),
            ],
        })?;
        issuer.trust_external_source(ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: external.clone(),
        });
        let registration =
            register_classifier(store, &issuer, &session, store_id, &source, fork.child_id)?;
        Ok(LifecycleFixtureV1 {
            session,
            issuer,
            store_id,
            fork,
            source,
            registration,
            external,
            external_non_intervention,
        })
    }

    #[test]
    fn issuer_tracks_external_scopes_by_adapter() -> Result<(), Box<dyn Error>> {
        let mut store = MemoryStore::new();
        let fixture = create_lifecycle(&mut store)?;
        let external = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: fixture.external.clone(),
        };
        let retained = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "other.adapter".to_owned(),
            source: fixture.external.clone(),
        };
        let longest = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "a".repeat(MAX_FORK_EVENT_REGISTRAR_BYTES_V1),
            source: fixture.external,
        };

        assert!(fixture
            .issuer
            .source_scope(&ForkAppendSourceIdentityV1::HostInternal)
            .is_some());
        assert!(fixture.issuer.source_scope(&external).is_some());

        let mut issuer = fixture.issuer;
        issuer.trust_external_source(external.clone());
        issuer.trust_external_source(retained.clone());
        issuer.trust_external_source(longest.clone());
        issuer.trust_external_source(ForkAppendSourceIdentityV1::HostInternal);
        assert_eq!(issuer.external_scopes.len(), 3);
        issuer.revoke_external_adapter("gateway.adapter");

        assert!(issuer
            .source_scope(&ForkAppendSourceIdentityV1::HostInternal)
            .is_some());
        assert!(issuer.source_scope(&external).is_none());
        assert!(issuer.source_scope(&retained).is_some());
        assert!(issuer.source_scope(&longest).is_some());
        Ok(())
    }

    fn assert_permit_issuer_rejects_unadmitted_inputs<S>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let unknown_source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: Hash::from_bytes([57; 32]),
            registrar_identifier: "unadmitted-registrar".to_owned(),
            routes: vec![ForkExternalInputRouteV1::new(
                fixture.external.clone(),
                true,
            )],
        })?;
        assert_eq!(
            store
                .issue_classifier_registrar_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    unknown_source,
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );

        let registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            fixture.source.clone(),
        )?;
        let invalid_registrar = ForkClassifierRegistrarPermitV1 {
            fork_admission_digest: Hash::zero(),
            ..registrar
        };
        assert_eq!(
            store
                .register_classifier(
                    &fixture.session,
                    &invalid_registrar,
                    Hash::from_bytes([58; 32]),
                    fixture.fork.child_id,
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );

        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    ForkAppendSourceIdentityV1::ExternalInput {
                        adapter_identifier: "untrusted-adapter".to_owned(),
                        source: fixture.external,
                    }
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        Ok(())
    }

    fn assert_permit_issuer_rejects_missing_admission<S>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let unadmitted_child = TimelineId::new();

        assert_eq!(
            store
                .issue_classifier_registrar_permit(
                    &fixture.issuer,
                    &fixture.session,
                    unadmitted_child,
                    fixture.source.clone(),
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    unadmitted_child,
                    &fixture.source,
                    ForkAppendSourceIdentityV1::HostInternal
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        Ok(())
    }

    fn assert_permit_issuer_rejects_inactive_or_mismatched_session<S>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let current_session = reopen_session(store, &host, &policy)?;
        let current_issuer = issuer_for(&current_session);
        let mismatched_source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: Hash::from_bytes([57; 32]),
            registrar_identifier: fixture.source.input().registrar_identifier.clone(),
            routes: fixture.source.input().routes.clone(),
        })?;

        assert_eq!(
            store
                .issue_classifier_registrar_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    fixture.source.clone(),
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    ForkAppendSourceIdentityV1::HostInternal
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            store
                .issue_classifier_registrar_permit(
                    &current_issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    fixture.source.clone(),
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            store
                .issue_classifier_registrar_permit(
                    &current_issuer,
                    &current_session,
                    fixture.fork.child_id,
                    mismatched_source,
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        Ok(())
    }

    fn assert_permit_issuer_rejects_revoked_or_unclassified_external_scope<S>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let external = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: fixture.external.clone(),
        };
        let unclassified = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: ForkEventSourceDescriptorV1::new(
                "gateway.unclassified.v1",
                Hash::from_bytes([61; 32]),
            )?,
        };
        // A malformed adapter scope is never trusted, so it cannot be issued.
        let mut invalid_issuer = issuer_for(&fixture.session);
        for adapter_identifier in [
            String::new(),
            "a".repeat(MAX_FORK_EVENT_REGISTRAR_BYTES_V1 + 1),
        ] {
            let invalid_source = ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier,
                source: fixture.external.clone(),
            };
            invalid_issuer.trust_external_source(invalid_source.clone());
            assert!(invalid_issuer.source_scope(&invalid_source).is_none());
            assert_eq!(
                store
                    .issue_append_source_permit(
                        &invalid_issuer,
                        &fixture.session,
                        fixture.fork.child_id,
                        &fixture.source,
                        invalid_source
                    )
                    .err(),
                Some(ForkEventAuthorityErrorV1::Unauthenticated)
            );
        }
        let mut issuer = fixture.issuer;
        issuer.trust_external_source(unclassified.clone());

        assert_eq!(
            store
                .issue_append_source_permit(
                    &issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    unclassified
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );

        issuer.revoke_external_adapter("gateway.adapter");
        assert_eq!(
            store
                .issue_append_source_permit(
                    &issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    external
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert!(store
            .issue_append_source_permit(
                &issuer,
                &fixture.session,
                fixture.fork.child_id,
                &fixture.source,
                ForkAppendSourceIdentityV1::HostInternal
            )
            .is_ok());
        Ok(())
    }

    /// Drives key destruction through the store's durable two-phase registry
    /// transition, as an owned-material adapter does in production.
    struct StoreKeyDestruction<'a, S: ?Sized>(&'a mut S);

    impl<S: EventStore + ?Sized> KeyDestructionPersistence for StoreKeyDestruction<'_, S> {
        type Error = pos_core::CoreError;

        fn begin(
            &mut self,
            request: KeyDestructionRequestV1,
        ) -> Result<pos_core::KeyDestructionBeginOutcomeV1, Self::Error> {
            self.0
                .begin_key_registry_destruction(request)
                .map(|(outcome, _)| outcome)
        }

        fn complete(
            &mut self,
            request: KeyDestructionRequestV1,
            deletion_receipt: Hash,
        ) -> Result<pos_core::KeyDestructionOutcomeV1, Self::Error> {
            self.0
                .complete_key_registry_destruction(request, deletion_receipt)
                .map(|(outcome, _)| outcome)
        }
    }

    trait PublicationTestStoreV1:
        EventStore
        + ForkAdmissionAuthorityBootstrapPortV1
        + ForkAdmissionAuthorityPortV1
        + ForkEventProvenanceAuthorityPortV1
        + ForkEventPermitIssuerPortV1
        + ForkManifestPublicationPortV1
    {
    }

    impl<S> PublicationTestStoreV1 for S where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1
            + ForkManifestPublicationPortV1
    {
    }

    struct PublicationFixtureV1 {
        identity: KeyIdentityV1,
        material: SigningKeyMaterial,
        registry: KeyRegistryStateV1,
        request: ForkManifestPublicationRequestV1,
    }

    /// Register the creator's attribution key and build a request for the
    /// admitted child at `head`.
    fn publication_fixture<S: EventStore>(
        store: &mut S,
        lifecycle: &LifecycleFixtureV1,
        operation: u8,
        head: u64,
    ) -> Result<PublicationFixtureV1, Box<dyn Error>> {
        let (private_key, _) = generate_keypair();
        let material = SigningKeyMaterial::new(private_key);
        let identity = KeyIdentityV1::new("test-owner", KeyRoleV1::SubjectAttributionSigning, 1);
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
        store.save_key_registry(&registry)?;
        let request = ForkManifestPublicationRequestV1 {
            operation_id: Hash::from_bytes([operation; 32]),
            child_timeline_id: lifecycle.fork.child_id,
            expected_final_logical_head: head,
            signing_identity: identity,
            private_material_digest: material.material_digest(),
            public_verification_key: material.public_verification_key(),
            expected_registry: registry.clone(),
        };
        Ok(PublicationFixtureV1 {
            identity,
            material,
            registry,
            request,
        })
    }

    fn commit_fork_publication<S: ForkManifestPublicationPortV1>(
        store: &mut S,
        fixture: &PublicationFixtureV1,
        request: ForkManifestPublicationRequestV1,
    ) -> Result<pos_core::ForkPublicationReceiptV1, ForkManifestPublicationErrorV1> {
        commit_counting_signer(store, fixture, request).0
    }

    /// Commit with the fixture's real signer and count its invocations. The
    /// signer refuses any held authorization other than the fixture's key.
    fn commit_counting_signer<S: ForkManifestPublicationPortV1>(
        store: &mut S,
        fixture: &PublicationFixtureV1,
        request: ForkManifestPublicationRequestV1,
    ) -> (
        Result<pos_core::ForkPublicationReceiptV1, ForkManifestPublicationErrorV1>,
        usize,
    ) {
        let calls = std::cell::Cell::new(0_usize);
        let mut signing_registry = fixture.registry.clone();
        let expected = (
            fixture.identity,
            fixture.material.material_digest(),
            fixture.material.public_verification_key(),
        );
        let result = store.commit_authorized(request, |held, bytes| {
            calls.set(calls.get() + 1);
            let observed = (
                held.identity(),
                held.private_material_digest(),
                held.public_verification_key(),
            );
            if observed != expected {
                return Err(pos_core::KeyRegistryErrorV1::SigningKeyMismatch);
            }
            sign_for_registered_role(
                &mut signing_registry,
                &fixture.material,
                fixture.identity,
                &CanonicalBytes::from_vec(bytes.to_vec()),
            )
        });
        (result, calls.get())
    }

    /// Commit with a signer that only records whether it was invoked.
    fn commit_without_signing<S: ForkManifestPublicationPortV1>(
        store: &mut S,
        request: ForkManifestPublicationRequestV1,
    ) -> (
        Result<pos_core::ForkPublicationReceiptV1, ForkManifestPublicationErrorV1>,
        bool,
    ) {
        let invoked = std::cell::Cell::new(false);
        let result = store.commit_authorized(request, |_, _| {
            invoked.set(true);
            Err::<Signature, _>("publication signer was invoked")
        });
        (result, invoked.get())
    }

    fn append_intervention<S>(
        store: &mut S,
        lifecycle: &LifecycleFixtureV1,
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkEventProvenanceAuthorityPortV1 + ForkEventPermitIssuerPortV1,
    {
        let permit = store.issue_append_source_permit(
            &lifecycle.issuer,
            &lifecycle.session,
            lifecycle.fork.child_id,
            &lifecycle.source,
            ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier: "gateway.adapter".to_owned(),
                source: lifecycle.external.clone(),
            },
        )?;
        store.append_classified(
            &lifecycle.session,
            &permit,
            Hash::from_bytes([95; 32]),
            draft(b"published-intervention"),
        )?;
        Ok(())
    }

    /// An empty admitted Fork publishes at head 0 with the zero genesis chain
    /// hash; exact retries recover without signing and conflicts never sign.
    fn assert_fork_publication_success<S: PublicationTestStoreV1>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>> {
        let lifecycle = create_lifecycle(store)?;
        let fixture = publication_fixture(store, &lifecycle, 91, 0)?;
        let (receipt, calls) = commit_counting_signer(store, &fixture, fixture.request.clone());
        assert_eq!(calls, 1);
        let receipt = receipt?;
        assert_eq!(
            commit_without_signing(store, fixture.request.clone()),
            (Ok(receipt), false)
        );
        let mut conflict = fixture.request.clone();
        conflict.private_material_digest = Hash::from_bytes([92; 32]);
        assert_eq!(
            commit_without_signing(store, conflict),
            (Err(ForkManifestPublicationErrorV1::Conflict), false)
        );
        let mut occupied = fixture.request.clone();
        occupied.operation_id = Hash::from_bytes([97; 32]);
        assert_eq!(
            commit_without_signing(store, occupied),
            (Err(ForkManifestPublicationErrorV1::Conflict), false)
        );
        let committed = store.read_committed(lifecycle.fork.child_id, 0)?;
        assert_eq!(committed.receipt, receipt);
        assert_eq!(committed.record_id, receipt.signed_manifest_record_id);
        assert_eq!(committed.binding.input().operation_id, receipt.operation_id);
        assert_eq!(
            committed.operation.input().final_chain_head_hash,
            Hash::zero()
        );
        let signed =
            pos_core::SignedForkReproManifestV1::from_canonical_cbor(&committed.outer_bytes)?;
        assert_eq!(signed.record_id(), receipt.signed_manifest_record_id);
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 1),
            Err(ForkManifestPublicationErrorV1::PublicationMissing)
        );
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, u64::MAX),
            Err(ForkManifestPublicationErrorV1::PublicationMissing)
        );
        Ok(())
    }

    #[test]
    fn fork_manifest_publication_succeeds_and_reads_in_memory() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_success(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn fork_manifest_publication_succeeds_and_reads_in_sqlite() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_success(&mut SqliteStore::open_in_memory()?)
    }

    /// Every pre-signing rejection leaves no graph and never invokes the signer.
    fn assert_fork_publication_rejections<S: PublicationTestStoreV1>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>> {
        let lifecycle = create_lifecycle(store)?;
        let unregistered =
            KeyIdentityV1::new("test-owner", KeyRoleV1::SubjectAttributionSigning, 1);
        let unavailable = ForkManifestPublicationRequestV1 {
            operation_id: Hash::from_bytes([93; 32]),
            child_timeline_id: lifecycle.fork.child_id,
            expected_final_logical_head: 0,
            signing_identity: unregistered,
            private_material_digest: Hash::from_bytes([94; 32]),
            public_verification_key: PublicKey::from_bytes([94; 32]),
            expected_registry: KeyRegistryStateV1::new(),
        };
        assert_eq!(
            commit_without_signing(store, unavailable),
            (
                Err(ForkManifestPublicationErrorV1::RegistryUnavailable),
                false
            )
        );
        let fixture = publication_fixture(store, &lifecycle, 93, 0)?;
        let plain = store.create_timeline("unadmitted-publication-child")?;
        let mut requests = Vec::new();
        let mut zero_epoch = fixture.request.clone();
        zero_epoch.signing_identity =
            KeyIdentityV1::new("test-owner", KeyRoleV1::SubjectAttributionSigning, 0);
        zero_epoch.operation_id = Hash::zero();
        requests.push((zero_epoch, ForkManifestPublicationErrorV1::InvalidEpoch));
        let mut wrong_role = fixture.request.clone();
        wrong_role.signing_identity =
            KeyIdentityV1::new("test-owner", KeyRoleV1::TimelineIntegritySigning, 1);
        wrong_role.operation_id = Hash::zero();
        requests.push((
            wrong_role,
            ForkManifestPublicationErrorV1::SigningRoleRequired,
        ));
        let mut invalid = fixture.request.clone();
        invalid.operation_id = Hash::zero();
        requests.push((invalid, ForkManifestPublicationErrorV1::InvalidRequest));
        let mut changed = fixture.request.clone();
        changed.expected_registry = KeyRegistryStateV1::new();
        changed.expected_final_logical_head = 1;
        requests.push((changed, ForkManifestPublicationErrorV1::RegistryChanged));
        // An unregistered identity for another owner fails authorization
        // before the admitted creator is ever compared.
        let mut foreign = fixture.request.clone();
        foreign.signing_identity =
            KeyIdentityV1::new("other-owner", KeyRoleV1::SubjectAttributionSigning, 1);
        requests.push((foreign, ForkManifestPublicationErrorV1::NotFound));
        let mut stale = fixture.request.clone();
        stale.expected_final_logical_head = 1;
        requests.push((stale, ForkManifestPublicationErrorV1::SequenceOrHeadChanged));
        let mut unadmitted = fixture.request.clone();
        unadmitted.child_timeline_id = plain.id();
        requests.push((unadmitted, ForkManifestPublicationErrorV1::CorruptAuthority));
        for (request, expected) in requests {
            assert_eq!(
                commit_without_signing(store, request),
                (Err(expected), false)
            );
        }
        assert_eq!(
            commit_without_signing(store, fixture.request.clone()),
            (Err(ForkManifestPublicationErrorV1::SigningFailed), true)
        );
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 0),
            Err(ForkManifestPublicationErrorV1::PublicationMissing)
        );
        assert!(commit_fork_publication(store, &fixture, fixture.request.clone()).is_ok());
        Ok(())
    }

    #[test]
    fn fork_manifest_publication_rejects_before_signing_in_memory() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_rejections(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn fork_manifest_publication_rejects_before_signing_in_sqlite() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_rejections(&mut SqliteStore::open_in_memory()?)
    }

    /// Register a fresh attribution-signing key for `identity`.
    fn register_signing_key(
        registry: &mut KeyRegistryStateV1,
        identity: KeyIdentityV1,
    ) -> Result<SigningKeyMaterial, Box<dyn Error>> {
        let (private_key, _) = generate_keypair();
        let material = SigningKeyMaterial::new(private_key);
        registry.register_key(KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        ))?;
        Ok(material)
    }

    /// ADR-099 registry vectors: material/public-key mismatch, creator
    /// mismatch, inactive, destruction-pending, and destroyed keys each return
    /// their distinct error without invoking the signer.
    fn assert_fork_publication_registry_vectors<S: PublicationTestStoreV1>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>> {
        let lifecycle = create_lifecycle(store)?;
        let fixture = publication_fixture(store, &lifecycle, 81, 0)?;
        let mut material = fixture.request.clone();
        material.private_material_digest = Hash::from_bytes([82; 32]);
        let mut public_key = fixture.request.clone();
        public_key.public_verification_key = PublicKey::from_bytes([83; 32]);
        for request in [material, public_key] {
            assert_eq!(
                commit_without_signing(store, request),
                (
                    Err(ForkManifestPublicationErrorV1::SigningKeyMismatch),
                    false
                )
            );
        }
        let mut registry = fixture.registry.clone();
        let other = KeyIdentityV1::new("other-owner", KeyRoleV1::SubjectAttributionSigning, 1);
        let other_material = register_signing_key(&mut registry, other)?;
        let rotated = KeyIdentityV1::new("test-owner", KeyRoleV1::SubjectAttributionSigning, 2);
        let mut rotated_material = register_signing_key(&mut registry, rotated)?;
        store.save_key_registry(&registry)?;
        let creator = ForkManifestPublicationRequestV1 {
            signing_identity: other,
            private_material_digest: other_material.material_digest(),
            public_verification_key: other_material.public_verification_key(),
            expected_registry: registry.clone(),
            ..fixture.request
        };
        assert_eq!(
            commit_without_signing(store, creator),
            (
                Err(ForkManifestPublicationErrorV1::PrincipalOwnerConflict),
                false
            )
        );
        let inactive = ForkManifestPublicationRequestV1 {
            expected_registry: registry.clone(),
            ..fixture.request
        };
        assert_eq!(
            commit_without_signing(store, inactive),
            (Err(ForkManifestPublicationErrorV1::InactiveKey), false)
        );
        let destruction = KeyDestructionRequestV1::new(
            rotated,
            rotated_material.material_digest(),
            Hash::from_bytes([84; 32]),
        );
        let (_, pending_registry) = store.begin_key_registry_destruction(destruction)?;
        let pending = ForkManifestPublicationRequestV1 {
            signing_identity: rotated,
            private_material_digest: rotated_material.material_digest(),
            public_verification_key: rotated_material.public_verification_key(),
            expected_registry: pending_registry,
            ..fixture.request
        };
        assert_eq!(
            commit_without_signing(store, pending.clone()),
            (
                Err(ForkManifestPublicationErrorV1::DestructionPending),
                false
            )
        );
        destroy_registered_signing_key(
            &mut rotated_material,
            destruction,
            &mut StoreKeyDestruction(store),
        )?;
        let durable = store
            .load_key_registry()?
            .ok_or("durable key registry is missing")?;
        let destroyed = ForkManifestPublicationRequestV1 {
            expected_registry: durable,
            ..pending
        };
        assert_eq!(
            commit_without_signing(store, destroyed),
            (Err(ForkManifestPublicationErrorV1::Destroyed), false)
        );
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 0),
            Err(ForkManifestPublicationErrorV1::PublicationMissing)
        );
        Ok(())
    }

    #[test]
    fn fork_manifest_publication_registry_vectors_in_memory() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_registry_vectors(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn fork_manifest_publication_registry_vectors_in_sqlite() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_registry_vectors(&mut SqliteStore::open_in_memory()?)
    }

    /// A classified intervention is listed in the published `FRM1`, a second
    /// head publishes beside an earlier graph, and a later key destruction
    /// keeps the graph readable through its tombstone.
    fn assert_fork_publication_read_accepts_retained_destroyed_key<S: PublicationTestStoreV1>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>> {
        let lifecycle = create_lifecycle(store)?;
        let mut fixture = publication_fixture(store, &lifecycle, 96, 1)?;
        let initial = ForkManifestPublicationRequestV1 {
            operation_id: Hash::from_bytes([86; 32]),
            expected_final_logical_head: 0,
            ..fixture.request.clone()
        };
        let initial = commit_fork_publication(store, &fixture, initial)?;
        append_intervention(store, &lifecycle)?;
        let receipt = commit_fork_publication(store, &fixture, fixture.request.clone())?;
        assert_ne!(
            receipt.signed_manifest_record_id,
            initial.signed_manifest_record_id
        );
        let committed = store.read_committed(lifecycle.fork.child_id, 1)?;
        let signed =
            pos_core::SignedForkReproManifestV1::from_canonical_cbor(&committed.outer_bytes)?;
        assert_eq!(signed.manifest().input().intervention_sequences, vec![1]);
        assert_ne!(
            committed.operation.input().final_chain_head_hash,
            Hash::zero()
        );
        let destruction = KeyDestructionRequestV1::new(
            fixture.identity,
            fixture.material.material_digest(),
            Hash::from_bytes([94; 32]),
        );
        // Destruction is persisted in two phases (pending, then tombstone):
        // the registry rejects any replacement that drops private material
        // whose destruction was not already durably pending.
        destroy_registered_signing_key(
            &mut fixture.material,
            destruction,
            &mut StoreKeyDestruction(store),
        )?;
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 1)?.receipt,
            receipt
        );
        assert_eq!(
            commit_without_signing(store, fixture.request.clone()),
            (Ok(receipt), false)
        );
        Ok(())
    }

    #[test]
    fn fork_manifest_read_accepts_retained_destroyed_key_in_memory() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_read_accepts_retained_destroyed_key(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn fork_manifest_read_accepts_retained_destroyed_key_in_sqlite() -> Result<(), Box<dyn Error>> {
        assert_fork_publication_read_accepts_retained_destroyed_key(
            &mut SqliteStore::open_in_memory()?,
        )
    }

    /// Publish once in a durable `SQLite` file and return its fixture.
    #[cfg(feature = "sqlite")]
    fn durable_publication(path: &Path) -> Result<PublicationFixtureV1, Box<dyn Error>> {
        let mut store = sqlite_store_at(path)?;
        let lifecycle = create_lifecycle(&mut store)?;
        let fixture = publication_fixture(&mut store, &lifecycle, 91, 0)?;
        commit_fork_publication(&mut store, &fixture, fixture.request.clone())?;
        Ok(fixture)
    }

    /// The public registry port cannot drop a retained key, so a durable
    /// registry row without it is substituted directly; trusted read reports
    /// a publication conflict and recovery a corrupt or conflicting graph.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_read_rejects_missing_retained_key() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("publication-missing-key.sqlite");
        let request = durable_publication(&path)?.request;
        let mut empty = Vec::new();
        ciborium::into_writer(&KeyRegistryStateV1::new(), &mut empty)?;
        assert_eq!(
            Connection::open(&path)?.execute(
                "UPDATE key_registry SET state_cbor = ?1 WHERE singleton = 1",
                params![empty],
            )?,
            1
        );
        let mut store = sqlite_store_at(&path)?;
        assert_eq!(
            store.read_committed(request.child_timeline_id, 0),
            Err(ForkManifestPublicationErrorV1::PublicationConflict)
        );
        assert_eq!(
            commit_without_signing(&mut store, request),
            (
                Err(ForkManifestPublicationErrorV1::CorruptOrConflicting),
                false
            )
        );
        Ok(())
    }

    /// ADR-099 revision 13: the generic delete refuses a published admitted
    /// Fork, changes no row, and leaves its sidecar readable and the Fork
    /// appendable.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_published_admitted_fork_is_not_deletable() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("publication-delete.sqlite");
        let mut store = sqlite_store_at(&path)?;
        let lifecycle = create_lifecycle(&mut store)?;
        let fixture = publication_fixture(&mut store, &lifecycle, 91, 0)?;
        commit_fork_publication(&mut store, &fixture, fixture.request.clone())?;
        let child = lifecycle.fork.child_id;
        let before = database_rows_at(&path)?;
        let refused = store.delete_timeline(child);
        assert!(
            matches!(refused, Err(CoreError::AdmittedForkNotDeletable(id)) if id == child),
            "{refused:?}"
        );
        assert_eq!(database_rows_at(&path)?, before);
        let committed = store.read_committed(child, 0)?;
        assert_eq!(committed.receipt.final_logical_head, 0);
        let permit = store.issue_append_source_permit(
            &lifecycle.issuer,
            &lifecycle.session,
            child,
            &lifecycle.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        let operation = Hash::from_bytes([97; 32]);
        let event = draft(b"after-refusal");
        let appended = store.append_classified(&lifecycle.session, &permit, operation, event)?;
        assert_eq!(appended.operation.input().child_timeline_id, child);
        assert_eq!(appended.event.seq.as_u64(), 1);
        assert_eq!(store.read_fork_event_suffix(child, 1)?.len(), 1);
        Ok(())
    }

    /// One refused generic call, with the admitted Fork's id masked.
    #[cfg(feature = "sqlite")]
    type MaskedErrorV1 = (std::mem::Discriminant<pos_core::CoreError>, String);

    /// What both adapters must agree on after refusing to delete a published
    /// admitted Fork (ADR-099 revision 13).
    #[cfg(feature = "sqlite")]
    #[derive(Debug, PartialEq, Eq)]
    struct RefusedDeletionV1 {
        /// The refused delete.
        deleted: MaskedErrorV1,
        /// The refused re-creation of the Fork's id from its own metadata.
        recreated: MaskedErrorV1,
        /// The committed sidecar's final logical head, read after both.
        head: u64,
        /// The Seq of a fresh host-internal classified append after both.
        appended: u64,
        /// The validated suffix length from logical Seq 1 after the append.
        suffix: usize,
    }

    /// Publish an empty admitted Fork, refuse its delete and its re-creation,
    /// read its sidecar back unchanged, and append to it once more.
    #[cfg(feature = "sqlite")]
    fn refused_published_deletion<S: PublicationTestStoreV1>(
        store: &mut S,
    ) -> Result<RefusedDeletionV1, Box<dyn Error>> {
        let lifecycle = create_lifecycle(store)?;
        let fixture = publication_fixture(store, &lifecycle, 91, 0)?;
        let receipt = commit_fork_publication(store, &fixture, fixture.request.clone())?;
        let child = lifecycle.fork.child_id;
        let meta = store.get_timeline(child)?.ok_or("the Fork exists")?.meta;
        let deleted = store.delete_timeline(child).err();
        let deleted = deleted.ok_or("the delete must fail")?;
        let recreated = store.create_timeline_with_meta(meta).err();
        let recreated = recreated.ok_or("the re-creation must fail")?;
        let committed = store.read_committed(child, 0)?;
        assert_eq!(committed.receipt, receipt);
        let permit = store.issue_append_source_permit(
            &lifecycle.issuer,
            &lifecycle.session,
            child,
            &lifecycle.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        let operation = Hash::from_bytes([97; 32]);
        let event = draft(b"after-refusal");
        let appended = store.append_classified(&lifecycle.session, &permit, operation, event)?;
        assert_eq!(appended.operation.input().child_timeline_id, child);
        let suffix = store.read_fork_event_suffix(child, 1)?.len();
        let id = child.to_string();
        let masked = |error: &pos_core::CoreError| {
            let text = error.to_string().replace(&id, "<fork>");
            (std::mem::discriminant(error), text)
        };
        Ok(RefusedDeletionV1 {
            deleted: masked(&deleted),
            recreated: masked(&recreated),
            head: committed.receipt.final_logical_head,
            appended: appended.event.seq.as_u64(),
            suffix,
        })
    }

    /// ADR-099 revision 13, test 2 publication case on both adapters: the
    /// same refusal, re-creation failure, readable sidecar, and later append.
    #[cfg(feature = "sqlite")]
    #[test]
    fn adapters_refuse_a_published_fork_delete_alike() -> Result<(), Box<dyn Error>> {
        let memory = refused_published_deletion(&mut MemoryStore::new())?;
        let sqlite = refused_published_deletion(&mut SqliteStore::open_in_memory()?)?;
        assert_eq!(memory, sqlite);
        assert_eq!(memory.deleted.1, "admitted Fork cannot be deleted: <fork>");
        let duplicate = "storage error: timeline already exists: <fork>";
        assert_eq!(memory.recreated.1, duplicate);
        assert_eq!((memory.head, memory.appended, memory.suffix), (0, 1, 1));
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_read_rejects_substituted_admission_source() -> Result<(), Box<dyn Error>>
    {
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("publication-far1-substitution.sqlite");
        let child_timeline_id = durable_publication(&path)?.request.child_timeline_id;
        let connection = Connection::open(&path)?;
        let bytes: Vec<u8> = connection.query_row(
            "SELECT far1_cbor FROM fork_admissions WHERE child_id = ?1",
            params![child_timeline_id.to_string()],
            |row| row.get(0),
        )?;
        let substituted = replace_cbor_field(&bytes, 4, Value::Text("other-owner".to_owned()))?;
        assert_eq!(
            connection.execute(
                "UPDATE fork_admissions SET far1_cbor = ?1 WHERE child_id = ?2",
                params![substituted, child_timeline_id.to_string()],
            )?,
            1
        );
        assert_eq!(
            sqlite_store_at(&path)?.read_committed(child_timeline_id, 0),
            Err(ForkManifestPublicationErrorV1::PublicationConflict)
        );
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_read_rejects_missing_or_corrupt_graph_rows(
    ) -> Result<(), Box<dyn Error>> {
        for (index, tamper) in [
            "DELETE FROM fork_publication_artifacts",
            "DELETE FROM fork_publication_operations",
            "UPDATE fork_publication_operations SET fpo1_cbor = x'00'",
            "UPDATE fork_publication_bindings SET fpb1_cbor = x'00'",
            "UPDATE fork_publication_artifacts SET fpa1_cbor = x'00'",
        ]
        .into_iter()
        .enumerate()
        {
            let directory = tempfile::tempdir()?;
            let path = directory
                .path()
                .join(format!("publication-graph-{index}.sqlite"));
            let child_timeline_id = durable_publication(&path)?.request.child_timeline_id;
            Connection::open(&path)?.execute_batch(tamper)?;
            assert_eq!(
                sqlite_store_at(&path)?.read_committed(child_timeline_id, 0),
                Err(ForkManifestPublicationErrorV1::PublicationConflict)
            );
        }
        Ok(())
    }

    /// ADR-099 recovery: an orphan `FPB1` or `FPA1` that references an absent
    /// operation, a partial graph, and a noncanonical `FPO1` all fail closed
    /// without signing; an orphan `FPA1`, `FPO1`, or relocated `FPB1` at the
    /// freshly signed record ID fails after the single signer call and
    /// before any insert.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_commit_rejects_orphan_or_partial_graph() -> Result<(), Box<dyn Error>> {
        let orphan_artifact =
            "DELETE FROM fork_publication_operations; DELETE FROM fork_publication_bindings;";
        let orphan_operation =
            "DELETE FROM fork_publication_bindings; DELETE FROM fork_publication_artifacts;";
        let orphan_binding = "UPDATE fork_publication_bindings SET final_logical_head = 7; \
             DELETE FROM fork_publication_operations; DELETE FROM fork_publication_artifacts;";
        for (index, (tamper, operation, calls)) in [
            ("DELETE FROM fork_publication_operations", 91, 0),
            (orphan_artifact, 91, 0),
            (orphan_artifact, 98, 1),
            (orphan_operation, 98, 1),
            (orphan_binding, 98, 1),
            ("DELETE FROM fork_publication_artifacts", 91, 0),
            (
                "UPDATE fork_publication_operations SET fpo1_cbor = x'00'",
                91,
                0,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let directory = tempfile::tempdir()?;
            let path = directory
                .path()
                .join(format!("publication-orphan-{index}.sqlite"));
            let fixture = durable_publication(&path)?;
            Connection::open(&path)?.execute_batch(tamper)?;
            let mut store = sqlite_store_at(&path)?;
            let request = ForkManifestPublicationRequestV1 {
                operation_id: Hash::from_bytes([operation; 32]),
                ..fixture.request.clone()
            };
            assert_eq!(
                commit_counting_signer(&mut store, &fixture, request),
                (
                    Err(ForkManifestPublicationErrorV1::CorruptOrConflicting),
                    calls
                )
            );
        }
        Ok(())
    }

    /// A failing insert after signing rolls back every row of the graph.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_commit_rolls_back_failed_insert() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("publication-insert-failure.sqlite");
        let mut store = sqlite_store_at(&path)?;
        let lifecycle = create_lifecycle(&mut store)?;
        let fixture = publication_fixture(&mut store, &lifecycle, 91, 0)?;
        let control = Connection::open(&path)?;
        control.execute_batch(
            "CREATE TRIGGER deny_publication_artifact
             BEFORE INSERT ON fork_publication_artifacts
             BEGIN SELECT RAISE(ABORT, 'deny'); END;",
        )?;
        assert_eq!(
            commit_counting_signer(&mut store, &fixture, fixture.request.clone()),
            (Err(ForkManifestPublicationErrorV1::StorageIndeterminate), 1)
        );
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 0),
            Err(ForkManifestPublicationErrorV1::PublicationMissing)
        );
        control.execute_batch("DROP TRIGGER deny_publication_artifact")?;
        let receipt = commit_fork_publication(&mut store, &fixture, fixture.request.clone())?;
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 0)?.receipt,
            receipt
        );
        Ok(())
    }

    /// A publication signer that unwinds instead of returning.
    #[cfg(feature = "sqlite")]
    fn unwinding_signer(
        _: &crate::HeldRegistryAuthorizationV1,
        _: &[u8],
    ) -> Result<Signature, &'static str> {
        std::panic::resume_unwind(Box::new("publication signer unwound"))
    }

    /// An unwinding signer leaves no open `BEGIN IMMEDIATE` behind.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_commit_rolls_back_unwinding_signer() -> Result<(), Box<dyn Error>> {
        let mut store = SqliteStore::open_in_memory()?;
        let lifecycle = create_lifecycle(&mut store)?;
        let fixture = publication_fixture(&mut store, &lifecycle, 91, 0)?;
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.commit_authorized(fixture.request.clone(), unwinding_signer)
        }));
        assert!(unwound.is_err());
        let receipt = commit_fork_publication(&mut store, &fixture, fixture.request.clone())?;
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 0)?.receipt,
            receipt
        );
        Ok(())
    }

    /// The trusted read re-derives the `FRM1` intervention vector from the
    /// durable classified rows, so a substituted intervention row is rejected.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_fork_manifest_read_rejects_substituted_intervention_rows(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("publication-intervention-substitution.sqlite");
        let mut store = sqlite_store_at(&path)?;
        let lifecycle = create_lifecycle(&mut store)?;
        append_intervention(&mut store, &lifecycle)?;
        let fixture = publication_fixture(&mut store, &lifecycle, 96, 1)?;
        commit_fork_publication(&mut store, &fixture, fixture.request.clone())?;
        assert_eq!(
            Connection::open(&path)?.execute("DELETE FROM fork_intervention_admissions", [])?,
            1
        );
        assert_eq!(
            store.read_committed(lifecycle.fork.child_id, 1),
            Err(ForkManifestPublicationErrorV1::PublicationConflict)
        );
        Ok(())
    }

    fn register_classifier<S>(
        store: &mut S,
        issuer: &ForkEventPermitIssuerV1,
        session: &ForkAdmissionAuthoritySessionV1,
        store_id: Hash,
        source: &ForkClassifierSourceV1,
        child_timeline_id: TimelineId,
    ) -> Result<ForkClassifierRegistrationReceiptV1, Box<dyn Error>>
    where
        S: ForkEventProvenanceAuthorityPortV1 + ForkEventPermitIssuerPortV1,
    {
        let registrar = store.issue_classifier_registrar_permit(
            issuer,
            session,
            child_timeline_id,
            source.clone(),
        )?;
        assert_eq!(
            store.register_classifier(
                session,
                &registrar_permit(
                    issuer,
                    Hash::from_bytes([54; 32]),
                    child_timeline_id,
                    registrar.fork_admission_digest(),
                    source.clone(),
                ),
                Hash::from_bytes([46; 32]),
                child_timeline_id,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        // A permit from another session, or whose issuer scope ended, never
        // authorizes registration.
        for stale_registrar in [
            ForkClassifierRegistrarPermitV1 {
                session_identity: Hash::from_bytes([55; 32]),
                ..registrar_permit(
                    issuer,
                    store_id,
                    child_timeline_id,
                    registrar.fork_admission_digest(),
                    source.clone(),
                )
            },
            ForkClassifierRegistrarPermitV1 {
                scope: Weak::new(),
                ..registrar_permit(
                    issuer,
                    store_id,
                    child_timeline_id,
                    registrar.fork_admission_digest(),
                    source.clone(),
                )
            },
        ] {
            assert_eq!(
                store.register_classifier(
                    session,
                    &stale_registrar,
                    Hash::from_bytes([46; 32]),
                    child_timeline_id,
                ),
                Err(ForkEventAuthorityErrorV1::Unauthenticated)
            );
        }
        assert_eq!(
            store.register_classifier(session, &registrar, Hash::zero(), child_timeline_id),
            Err(ForkEventAuthorityErrorV1::InvalidRequest)
        );
        let registration = store.register_classifier(
            session,
            &registrar,
            Hash::from_bytes([46; 32]),
            child_timeline_id,
        )?;
        assert_eq!(
            store.register_classifier(
                session,
                &registrar,
                Hash::from_bytes([46; 32]),
                child_timeline_id,
            )?,
            registration
        );
        Ok(registration)
    }

    /// The operation id of the host-internal append in every lifecycle fixture.
    const HOST_OPERATION_ID: Hash = Hash::from_bytes([47; 32]);

    fn assert_host_append<S>(
        store: &mut S,
        fixture: &LifecycleFixtureV1,
    ) -> Result<ForkClassifiedAppendReceiptV1, Box<dyn Error>>
    where
        S: ForkEventProvenanceAuthorityPortV1 + ForkEventPermitIssuerPortV1,
    {
        let host_permit = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &ForkAppendSourcePermitV1 {
                    fork_admission_digest: Hash::from_bytes([55; 32]),
                    ..append_permit(fixture, ForkAppendSourceIdentityV1::HostInternal,)
                },
                HOST_OPERATION_ID,
                draft(b"wrong-admission"),
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &ForkAppendSourcePermitV1 {
                    registrar_identifier: "foreign-registrar".to_owned(),
                    ..append_permit(fixture, ForkAppendSourceIdentityV1::HostInternal,)
                },
                HOST_OPERATION_ID,
                draft(b"wrong-registrar"),
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        let host_draft = draft(b"host-internal");
        let receipt = store.append_classified(
            &fixture.session,
            &host_permit,
            HOST_OPERATION_ID,
            host_draft.clone(),
        )?;
        let registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            fixture.source.clone(),
        )?;
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &registrar,
                Hash::from_bytes([46; 32]),
                fixture.fork.child_id,
            )?,
            fixture.registration
        );
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &host_permit,
                HOST_OPERATION_ID,
                host_draft.clone(),
            )?,
            receipt
        );
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                &host_permit,
                Hash::from_bytes([48; 32]),
                &host_draft,
            )?,
            None
        );
        Ok(receipt)
    }

    fn assert_external_append<S>(
        store: &mut S,
        fixture: &LifecycleFixtureV1,
        host_receipt: &ForkClassifiedAppendReceiptV1,
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkAdmissionAuthorityBootstrapPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let permit = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier: "gateway.adapter".to_owned(),
                source: fixture.external.clone(),
            },
        )?;
        let external_draft = draft(b"external-intervention");
        let receipt = store.append_classified(
            &fixture.session,
            &permit,
            Hash::from_bytes([49; 32]),
            external_draft.clone(),
        )?;
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                &permit,
                Hash::from_bytes([49; 32]),
                &external_draft,
            )?,
            Some(receipt.clone())
        );
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &permit,
                Hash::from_bytes([49; 32]),
                draft(b"conflict"),
            ),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                &permit,
                Hash::from_bytes([49; 32]),
                &draft(b"conflict"),
            ),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        let suffix = store.read_fork_event_suffix(fixture.fork.child_id, 1)?;
        assert_eq!(suffix.len(), 2);
        assert!(suffix[0].1.is_none());
        assert!(suffix[1].1.is_some());
        assert_eq!(suffix[0].2, host_receipt.operation);
        assert_eq!(suffix[1].2, receipt.operation);
        let bridge_source = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "bridge.adapter".to_owned(),
            source: fixture.external_non_intervention.clone(),
        };
        let mut bridge_issuer = issuer_for(&fixture.session);
        bridge_issuer.trust_external_source(bridge_source.clone());
        let non_intervention_permit = store.issue_append_source_permit(
            &bridge_issuer,
            &fixture.session,
            fixture.fork.child_id,
            &fixture.source,
            bridge_source,
        )?;
        let non_intervention_receipt = store.append_classified(
            &fixture.session,
            &non_intervention_permit,
            Hash::from_bytes([60; 32]),
            draft(b"external-observation"),
        )?;
        let suffix = store.read_fork_event_suffix(fixture.fork.child_id, 1)?;
        assert_eq!(suffix.len(), 3);
        assert!(suffix[2].1.is_none());
        assert_eq!(suffix[2].2, non_intervention_receipt.operation);
        assert_eq!(
            store
                .read_fork_event_suffix(fixture.fork.child_id, receipt.event.seq.as_u64())?
                .len(),
            2
        );
        assert_classifier_registration_is_immutable(store, fixture)?;
        assert_append_scope_is_immutable(store, fixture);
        assert_external_rejections(store, fixture, &permit, &external_draft, receipt)
    }

    fn assert_classifier_registration_is_immutable<S>(
        store: &mut S,
        fixture: &LifecycleFixtureV1,
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkEventProvenanceAuthorityPortV1 + ForkEventPermitIssuerPortV1,
    {
        let mismatched_admission_source =
            ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
                room_revision_descriptor_hash: Hash::from_bytes([54; 32]),
                registrar_identifier: fixture.source.input().registrar_identifier.clone(),
                routes: fixture.source.input().routes.clone(),
            })?;
        // A permit that does not bind this child and its FAR1 digest does not
        // authenticate the registration, whatever source it carries.
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &registrar_permit(
                    &fixture.issuer,
                    fixture.store_id,
                    TimelineId::new(),
                    fixture.fork.admission_digest,
                    mismatched_admission_source.clone(),
                ),
                Hash::from_bytes([56; 32]),
                fixture.fork.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        // The issuer never selects a source for another room revision.
        assert_eq!(
            store
                .issue_classifier_registrar_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    mismatched_admission_source.clone(),
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        // Defence in depth, unreachable via the issuer: the issuer refuses a
        // source for another room revision (asserted above), so only this
        // hand-built, correctly bound permit can carry one. The store still
        // rechecks the immutable FAR1 descriptor and reports a conflict.
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &registrar_permit(
                    &fixture.issuer,
                    fixture.store_id,
                    fixture.fork.child_id,
                    fixture.fork.admission_digest,
                    mismatched_admission_source,
                ),
                Hash::from_bytes([56; 32]),
                fixture.fork.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        let replacement_source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: fixture.source.input().room_revision_descriptor_hash,
            registrar_identifier: "replacement-registrar.v1".to_owned(),
            routes: vec![ForkExternalInputRouteV1::new(
                fixture.external.clone(),
                false,
            )],
        })?;
        let replacement_registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            replacement_source,
        )?;
        let original_registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            fixture.source.clone(),
        )?;
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &replacement_registrar,
                Hash::from_bytes([46; 32]),
                fixture.fork.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &original_registrar,
                Hash::from_bytes([57; 32]),
                fixture.fork.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        Ok(())
    }

    fn assert_append_scope_is_immutable<S>(store: &mut S, fixture: &LifecycleFixtureV1)
    where
        S: ForkEventProvenanceAuthorityPortV1,
    {
        let missing_child = ForkAppendSourcePermitV1 {
            child_timeline_id: TimelineId::new(),
            ..append_permit(fixture, ForkAppendSourceIdentityV1::HostInternal)
        };
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &missing_child,
                Hash::from_bytes([58; 32]),
                draft(b"missing-admitted-child"),
            ),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        // A permit issued for another FCR1 no longer names the admitted scope.
        let stale_registration = ForkAppendSourcePermitV1 {
            registration_digest: Hash::from_bytes([89; 32]),
            ..append_permit(fixture, ForkAppendSourceIdentityV1::HostInternal)
        };
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &stale_registration,
                Hash::from_bytes([89; 32]),
                draft(b"stale-registration"),
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
    }

    fn assert_external_rejections<S>(
        store: &mut S,
        fixture: &LifecycleFixtureV1,
        permit: &ForkAppendSourcePermitV1,
        external_draft: &EventDraft,
        receipt: ForkClassifiedAppendReceiptV1,
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkAdmissionAuthorityBootstrapPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let rejected = append_permit(
            fixture,
            ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier: "gateway.adapter".to_owned(),
                source: ForkEventSourceDescriptorV1::new(
                    "gateway.unknown.v1",
                    Hash::from_bytes([50; 32]),
                )?,
            },
        );
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &rejected,
                Hash::from_bytes([51; 32]),
                draft(b"reject"),
            ),
            Err(ForkEventAuthorityErrorV1::ClassifierRejected)
        );
        let foreign_store = ForkAppendSourcePermitV1 {
            store_id: Hash::from_bytes([52; 32]),
            ..append_permit(fixture, ForkAppendSourceIdentityV1::HostInternal)
        };
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &foreign_store,
                Hash::from_bytes([53; 32]),
                draft(b"foreign"),
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_stale_session_and_recovery_rejections(
            store,
            fixture,
            permit,
            external_draft,
            receipt,
            &foreign_store,
        )
    }

    fn assert_stale_session_and_recovery_rejections<S>(
        store: &mut S,
        fixture: &LifecycleFixtureV1,
        permit: &ForkAppendSourcePermitV1,
        external_draft: &EventDraft,
        receipt: ForkClassifiedAppendReceiptV1,
        foreign_store: &ForkAppendSourcePermitV1,
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkAdmissionAuthorityBootstrapPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let current = reopen_session(store, &host, &policy)?;
        let stale_issuer_result = store.issue_append_source_permit(
            &fixture.issuer,
            &current,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::HostInternal,
        );
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &registrar_permit(
                    &fixture.issuer,
                    fixture.store_id,
                    fixture.fork.child_id,
                    fixture.fork.admission_digest,
                    fixture.source.clone(),
                ),
                Hash::from_bytes([46; 32]),
                fixture.fork.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            stale_issuer_result.err(),
            Some(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        let mut current_issuer = issuer_for(&current);
        assert!(store
            .issue_append_source_permit(
                &current_issuer,
                &current,
                fixture.fork.child_id,
                &fixture.source,
                ForkAppendSourceIdentityV1::HostInternal,
            )
            .is_ok());
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                permit,
                Hash::from_bytes([49; 32]),
                external_draft,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        // A reopen discards every earlier permit: it stays bound to the old
        // session even when presented with the new live session.
        assert_eq!(
            store.recover_classified_append(
                &current,
                permit,
                Hash::from_bytes([49; 32]),
                external_draft,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            store.recover_classified_append(
                &current,
                foreign_store,
                Hash::from_bytes([49; 32]),
                external_draft,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_reissued_permit_recovers(
            store,
            fixture,
            &current,
            &mut current_issuer,
            (permit, external_draft, receipt),
        )
    }

    /// After a reopen, only a permit reissued for the new session and its
    /// renewed adapter scope recovers the same FOP1 operation.
    fn assert_reissued_permit_recovers<S>(
        store: &S,
        fixture: &LifecycleFixtureV1,
        current: &ForkAdmissionAuthoritySessionV1,
        current_issuer: &mut ForkEventPermitIssuerV1,
        (permit, external_draft, receipt): (
            &ForkAppendSourcePermitV1,
            &EventDraft,
            ForkClassifiedAppendReceiptV1,
        ),
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkEventProvenanceAuthorityPortV1 + ForkEventPermitIssuerPortV1,
    {
        let missing_child = ForkAppendSourcePermitV1 {
            child_timeline_id: TimelineId::new(),
            session_identity: current.identity(),
            scope: Arc::downgrade(&current_issuer.host_scope),
            ..append_permit(fixture, ForkAppendSourceIdentityV1::HostInternal)
        };
        assert_eq!(
            store.recover_classified_append(
                current,
                &missing_child,
                Hash::from_bytes([49; 32]),
                external_draft,
            ),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        // Same-operation recovery needs a permit reissued under the new
        // session for the renewed adapter scope.
        current_issuer.trust_external_source(permit.source().clone());
        let reissued = store.issue_append_source_permit(
            current_issuer,
            current,
            fixture.fork.child_id,
            &fixture.source,
            permit.source().clone(),
        )?;
        assert_eq!(
            store.recover_classified_append(
                current,
                &reissued,
                Hash::from_bytes([49; 32]),
                external_draft,
            )?,
            Some(receipt)
        );
        Ok(())
    }
    /// Payload whose host payload hash is absent under [`ZeroPayloadHashHasher`].
    const ZERO_HASH_PAYLOAD: &[u8] = b"zero-payload-hash";

    /// BLAKE3 hashing, except one sentinel payload whose payload hash is zero.
    struct ZeroPayloadHashHasher;

    impl Hasher for ZeroPayloadHashHasher {
        fn genesis_hash(&self) -> Hash {
            Blake3Hasher.genesis_hash()
        }

        fn hash_payload(&self, payload: &CanonicalBytes) -> Hash {
            if payload.as_slice() == ZERO_HASH_PAYLOAD {
                Hash::zero()
            } else {
                Blake3Hasher.hash_payload(payload)
            }
        }

        fn hash_event(
            &self,
            previous_hash: &Hash,
            event_id_bytes: &[u8],
            payload: &CanonicalBytes,
        ) -> Hash {
            Blake3Hasher.hash_event(previous_hash, event_id_bytes, payload)
        }
    }

    /// A provenance derivation failure leaves neither an Event nor a record.
    fn assert_invalid_payload_hash_append_leaves_no_state<S>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let permit = append_permit(&fixture, ForkAppendSourceIdentityV1::HostInternal);
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &permit,
                Hash::from_bytes([64; 32]),
                draft(ZERO_HASH_PAYLOAD),
            ),
            Err(ForkEventAuthorityErrorV1::InvalidRequest)
        );
        assert!(store
            .read_fork_event_suffix(fixture.fork.child_id, 1)?
            .is_empty());
        let receipt = store.append_classified(
            &fixture.session,
            &permit,
            Hash::from_bytes([65; 32]),
            draft(b"after-rejected-provenance"),
        )?;
        assert_eq!(receipt.event.seq.as_u64(), 1);
        Ok(())
    }

    #[test]
    fn memory_classified_append_rejects_invalid_provenance_before_mutation(
    ) -> Result<(), Box<dyn Error>> {
        assert_invalid_payload_hash_append_leaves_no_state(&mut MemoryStore::with_hasher(Box::new(
            ZeroPayloadHashHasher,
        )))
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_append_rolls_back_invalid_provenance() -> Result<(), Box<dyn Error>> {
        assert_invalid_payload_hash_append_leaves_no_state(
            &mut SqliteStore::open_in_memory_with_hasher(Box::new(ZeroPayloadHashHasher))?,
        )
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_append_maps_non_constraint_operation_insert_failure(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("classified-append-insert-fault.sqlite");
        let mut store = sqlite_store_at(&path)?;
        let fixture = create_lifecycle(&mut store)?;
        let permit = append_permit(&fixture, ForkAppendSourceIdentityV1::HostInternal);
        Connection::open(&path)?.execute_batch(
            "CREATE TABLE injected_insert_fault (value INTEGER);
             CREATE TRIGGER inject_fork_append_operation_fault
             BEFORE INSERT ON fork_append_operations
             BEGIN INSERT INTO injected_insert_fault VALUES (1); END;
             DROP TABLE injected_insert_fault;",
        )?;

        assert_eq!(
            store.append_classified(
                &fixture.session,
                &permit,
                Hash::from_bytes([66; 32]),
                draft(b"operation-insert-fault"),
            ),
            Err(ForkEventAuthorityErrorV1::StorageIndeterminate)
        );
        assert!(store
            .read_fork_event_suffix(fixture.fork.child_id, 1)?
            .is_empty());
        Ok(())
    }

    /// Admit one more local child Fork under the fixture's live session.
    fn admit_fork<S>(
        store: &mut S,
        fixture: &LifecycleFixtureV1,
        operation_id: [u8; 32],
        parent_name: &str,
    ) -> Result<ForkAdmissionReceiptV1, Box<dyn Error>>
    where
        S: EventStore + ForkAdmissionAuthorityBootstrapPortV1 + ForkAdmissionAuthorityPortV1,
    {
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let verified = evidence(&adapter, &policy)?;
        let parent = store.create_timeline(parent_name)?;
        let command = command(
            store,
            &host,
            &verified,
            &fixture.session,
            operation_id,
            "FCC1",
            Some(parent.id()),
        )?;
        match store.execute_fork_admission_command(&fixture.session, &policy, &command)? {
            ForkAdmissionOperationResultV1::Fork(fork) => Ok(fork),
            ForkAdmissionOperationResultV1::PrincipalOwner(_) => {
                Err("FCC1 did not return a Fork receipt".into())
            }
        }
    }

    /// One FCS1 is shared by every Fork that selects it; a different FCS1
    /// under the same descriptor and registrar is a conflict.
    fn assert_classifier_source_is_shared_across_forks<S>(
        store: &mut S,
    ) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let shared = admit_fork(store, &fixture, [73; 32], "shared-source-parent")?;
        let shared_registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            shared.child_id,
            fixture.source.clone(),
        )?;
        let receipt = store.register_classifier(
            &fixture.session,
            &shared_registrar,
            Hash::from_bytes([74; 32]),
            shared.child_id,
        )?;
        assert_eq!(receipt.child_timeline_id, shared.child_id);
        let conflicting = admit_fork(store, &fixture, [75; 32], "conflicting-source-parent")?;
        let conflicting_source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: fixture.source.input().room_revision_descriptor_hash,
            registrar_identifier: fixture.source.input().registrar_identifier.clone(),
            routes: vec![ForkExternalInputRouteV1::new(
                fixture.external.clone(),
                false,
            )],
        })?;
        let conflicting_registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            conflicting.child_id,
            conflicting_source,
        )?;
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &conflicting_registrar,
                Hash::from_bytes([76; 32]),
                conflicting.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        Ok(())
    }

    /// Invalid requests, unadmitted children, and stale sessions fail closed.
    fn assert_port_request_rejections<S>(store: &mut S) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let fixture = create_lifecycle(store)?;
        let permit_for = |source| append_permit(&fixture, source);
        let host_permit = permit_for(ForkAppendSourceIdentityV1::HostInternal);
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &host_permit,
                Hash::zero(),
                draft(b"zero-operation"),
            ),
            Err(ForkEventAuthorityErrorV1::InvalidRequest)
        );
        let unadmitted_child = TimelineId::new();
        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &registrar_permit(
                    &fixture.issuer,
                    fixture.store_id,
                    unadmitted_child,
                    fixture.fork.admission_digest,
                    fixture.source.clone(),
                ),
                Hash::from_bytes([70; 32]),
                unadmitted_child,
            ),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        let host_draft = draft(b"host-request");
        store.append_classified(
            &fixture.session,
            &host_permit,
            Hash::from_bytes([71; 32]),
            host_draft.clone(),
        )?;
        let invalid_source = permit_for(ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: String::new(),
            source: fixture.external.clone(),
        });
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                &invalid_source,
                Hash::from_bytes([71; 32]),
                &host_draft,
            ),
            Err(ForkEventAuthorityErrorV1::InvalidRequest)
        );
        assert_eq!(
            store.read_fork_event_suffix(TimelineId::new(), 1),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        reopen_session(store, &host, &policy(&adapter)?)?;
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &host_permit,
                Hash::from_bytes([72; 32]),
                draft(b"stale-session"),
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        Ok(())
    }

    #[test]
    fn memory_classifier_source_is_shared_across_forks() -> Result<(), Box<dyn Error>> {
        assert_classifier_source_is_shared_across_forks(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classifier_source_is_shared_across_forks() -> Result<(), Box<dyn Error>> {
        assert_classifier_source_is_shared_across_forks(&mut SqliteStore::open_in_memory()?)
    }

    #[test]
    fn memory_port_rejects_invalid_requests_and_stale_sessions() -> Result<(), Box<dyn Error>> {
        assert_port_request_rejections(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_port_rejects_invalid_requests_and_stale_sessions() -> Result<(), Box<dyn Error>> {
        assert_port_request_rejections(&mut SqliteStore::open_in_memory()?)
    }

    #[test]
    fn memory_classified_append_port_preserves_provenance_and_authority(
    ) -> Result<(), Box<dyn Error>> {
        assert_lifecycle(&mut MemoryStore::new())
    }

    #[test]
    fn memory_rejects_generic_append_to_admitted_fork() -> Result<(), Box<dyn Error>> {
        assert_generic_fork_append_is_rejected(&mut MemoryStore::new())
    }

    #[test]
    fn memory_permit_issuer_rejects_unadmitted_inputs() -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_unadmitted_inputs(&mut MemoryStore::new())
    }

    #[test]
    fn memory_permit_issuer_rejects_missing_admission() -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_missing_admission(&mut MemoryStore::new())
    }

    #[test]
    fn memory_permit_issuer_rejects_each_missing_durable_graph_record() -> Result<(), Box<dyn Error>>
    {
        let mut store = MemoryStore::new();
        let fixture = create_lifecycle(&mut store)?;
        store.test_remove_fork_classifier_table(fixture.fork.child_id);
        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    ForkAppendSourceIdentityV1::HostInternal
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::CorruptAuthority)
        );

        let mut store = MemoryStore::new();
        let fixture = create_lifecycle(&mut store)?;
        store.test_remove_fork_classifier_registration(fixture.fork.child_id);
        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    ForkAppendSourceIdentityV1::HostInternal
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::CorruptAuthority)
        );

        let mut store = MemoryStore::new();
        let fixture = create_lifecycle(&mut store)?;
        store.test_remove_fork_classifier_source(
            fixture.source.input().room_revision_descriptor_hash,
            &fixture.source.input().registrar_identifier,
        );
        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    fixture.fork.child_id,
                    &fixture.source,
                    ForkAppendSourceIdentityV1::HostInternal
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        Ok(())
    }

    #[test]
    fn memory_permit_issuer_rejects_inactive_or_mismatched_session() -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_inactive_or_mismatched_session(&mut MemoryStore::new())
    }

    #[test]
    fn memory_permit_issuer_rejects_revoked_or_unclassified_external_scope(
    ) -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_revoked_or_unclassified_external_scope(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_append_port_preserves_provenance_and_authority(
    ) -> Result<(), Box<dyn Error>> {
        assert_lifecycle(&mut SqliteStore::open_in_memory()?)
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_rejects_generic_append_to_admitted_fork() -> Result<(), Box<dyn Error>> {
        assert_generic_fork_append_is_rejected(&mut SqliteStore::open_in_memory()?)
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_permit_issuer_rejects_unadmitted_inputs() -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_unadmitted_inputs(&mut SqliteStore::open_in_memory()?)
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_permit_issuer_rejects_missing_admission() -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_missing_admission(&mut SqliteStore::open_in_memory()?)
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_permit_issuer_rejects_each_missing_or_corrupt_durable_graph_record(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for case in 0..5 {
            let path = directory
                .path()
                .join(format!("issuer-corruption-{case}.sqlite"));
            let mut store = sqlite_store_at(&path)?;
            let fixture = create_lifecycle(&mut store)?;
            let conn = Connection::open(&path)?;
            match case {
                0 => {
                    conn.execute("DELETE FROM fork_classifier_tables", [])?;
                }
                1 => {
                    conn.execute(
                        "UPDATE fork_classifier_tables SET fct1_cbor = ?1 WHERE child_id = ?2",
                        params![vec![0_u8], fixture.fork.child_id.to_string()],
                    )?;
                }
                2 => {
                    conn.execute(
                        "UPDATE fork_classifier_registrations SET fcr1_cbor = ?1 WHERE child_id = ?2",
                        params![vec![0_u8], fixture.fork.child_id.to_string()],
                    )?;
                }
                3 => {
                    conn.execute_batch("DROP TABLE fork_classifier_registrations")?;
                }
                4 => {
                    conn.execute("DELETE FROM fork_classifier_sources", [])?;
                }
                _ => return Err("unexpected durable graph corruption case".into()),
            }
            drop(conn);

            assert_eq!(
                store
                    .issue_append_source_permit(
                        &fixture.issuer,
                        &fixture.session,
                        fixture.fork.child_id,
                        &fixture.source,
                        ForkAppendSourceIdentityV1::HostInternal
                    )
                    .err(),
                Some(ForkEventAuthorityErrorV1::CorruptAuthority)
            );
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_permit_issuer_rejects_inactive_or_mismatched_session() -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_inactive_or_mismatched_session(
            &mut SqliteStore::open_in_memory()?,
        )
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_permit_issuer_rejects_revoked_or_unclassified_external_scope(
    ) -> Result<(), Box<dyn Error>> {
        assert_permit_issuer_rejects_revoked_or_unclassified_external_scope(
            &mut SqliteStore::open_in_memory()?,
        )
    }

    #[cfg(feature = "sqlite")]
    fn sqlite_store_at(path: &Path) -> Result<SqliteStore, Box<dyn Error>> {
        Ok(SqliteStore::open(
            path.to_str().ok_or("non-UTF-8 temporary path")?,
        )?)
    }

    #[cfg(feature = "sqlite")]
    fn durable_sqlite_fixture(
        path: &Path,
    ) -> Result<(LifecycleFixtureV1, EventDraft), Box<dyn Error>> {
        let mut store = sqlite_store_at(path)?;
        let fixture = create_lifecycle(&mut store)?;
        assert_host_append(&mut store, &fixture)?;
        let permit = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier: "gateway.adapter".to_owned(),
                source: fixture.external.clone(),
            },
        )?;
        let external_draft = draft(b"external-intervention");
        store.append_classified(
            &fixture.session,
            &permit,
            Hash::from_bytes([49; 32]),
            external_draft.clone(),
        )?;
        Ok((fixture, external_draft))
    }

    /// Reopen the session and issue the fixture adapter's external permit.
    ///
    /// The caller must keep the returned issuer alive while it uses the
    /// permit: a dropped issuer revokes the permit's live scope, which
    /// ADR-099 r10 checks before it reads any durable recovery evidence.
    #[cfg(feature = "sqlite")]
    fn reopened_external_permit(
        store: &mut SqliteStore,
        fixture: &LifecycleFixtureV1,
    ) -> Result<
        (
            ForkAdmissionAuthoritySessionV1,
            ForkEventPermitIssuerV1,
            ForkAppendSourcePermitV1,
        ),
        Box<dyn Error>,
    > {
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let session = reopen_session(store, &host, &policy)?;
        let mut issuer = issuer_for(&session);
        issuer.trust_external_source(ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: fixture.external.clone(),
        });
        let permit = store.issue_append_source_permit(
            &issuer,
            &session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier: "gateway.adapter".to_owned(),
                source: fixture.external.clone(),
            },
        )?;
        Ok((session, issuer, permit))
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_append_rebuilds_durable_graph_after_reopen() -> Result<(), Box<dyn Error>>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("classified-append.sqlite");
        let (fixture, external_receipt, external_draft) = {
            let mut store = sqlite_store_at(&path)?;
            let fixture = create_lifecycle(&mut store)?;
            let host_receipt = assert_host_append(&mut store, &fixture)?;
            let external_permit = store.issue_append_source_permit(
                &fixture.issuer,
                &fixture.session,
                fixture.fork.child_id,
                &fixture.source,
                ForkAppendSourceIdentityV1::ExternalInput {
                    adapter_identifier: "gateway.adapter".to_owned(),
                    source: fixture.external.clone(),
                },
            )?;
            let external_draft = draft(b"external-intervention");
            let external_receipt = store.append_classified(
                &fixture.session,
                &external_permit,
                Hash::from_bytes([49; 32]),
                external_draft.clone(),
            )?;
            assert_eq!(
                store
                    .read_fork_event_suffix(fixture.fork.child_id, 1)?
                    .len(),
                2
            );
            assert_eq!(host_receipt.event.seq.as_u64(), 1);
            (fixture, external_receipt, external_draft)
        };

        let mut store = sqlite_store_at(&path)?;
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let session = reopen_session(&mut store, &host, &policy)?;
        let mut issuer = issuer_for(&session);
        issuer.trust_external_source(ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: fixture.external.clone(),
        });
        let external_permit = store.issue_append_source_permit(
            &issuer,
            &session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::ExternalInput {
                adapter_identifier: "gateway.adapter".to_owned(),
                source: fixture.external.clone(),
            },
        )?;
        assert_eq!(
            store.recover_classified_append(
                &session,
                &external_permit,
                Hash::from_bytes([49; 32]),
                &external_draft,
            )?,
            Some(external_receipt)
        );
        let host_permit = store.issue_append_source_permit(
            &issuer,
            &session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        store.append_classified(
            &session,
            &host_permit,
            Hash::from_bytes([56; 32]),
            draft(b"host-after-reopen"),
        )?;
        assert_eq!(
            store
                .read_fork_event_suffix(fixture.fork.child_id, 1)?
                .len(),
            3
        );
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_append_fails_closed_when_each_durable_evidence_row_is_tampered(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for (index, table, column, expected) in [
            (
                0,
                "fork_classifier_sources",
                "fcs1_cbor",
                ForkEventAuthorityErrorV1::CorruptAuthority,
            ),
            (
                1,
                "fork_classifier_tables",
                "fct1_cbor",
                ForkEventAuthorityErrorV1::CorruptAuthority,
            ),
            (
                2,
                "fork_classifier_registrations",
                "fcr1_cbor",
                ForkEventAuthorityErrorV1::CorruptAuthority,
            ),
            (
                3,
                "fork_append_operations",
                "fop1_cbor",
                ForkEventAuthorityErrorV1::StorageIndeterminate,
            ),
            (
                4,
                "fork_event_origins",
                "eor1_cbor",
                ForkEventAuthorityErrorV1::CorruptAuthority,
            ),
            (
                5,
                "fork_intervention_admissions",
                "fia1_cbor",
                ForkEventAuthorityErrorV1::CorruptAuthority,
            ),
        ] {
            let path = directory.path().join(format!("tampered-{index}.sqlite"));
            let (fixture, external_draft) = durable_sqlite_fixture(&path)?;
            let mut store = sqlite_store_at(&path)?;
            let (session, issuer, permit) = reopened_external_permit(&mut store, &fixture)?;
            let connection = Connection::open(&path)?;
            let operation_id = Hash::from_bytes([49; 32]);
            let changed = if table == "fork_append_operations" {
                connection.execute(
                    &format!("UPDATE {table} SET {column} = ?1 WHERE operation_id = ?2"),
                    params![vec![0_u8], operation_id.as_bytes().as_slice()],
                )?
            } else if table == "fork_event_origins" || table == "fork_intervention_admissions" {
                connection.execute(
                    &format!(
                        "UPDATE {table} SET {column} = ?1 WHERE event_id = (\
                         SELECT event_id FROM fork_append_operations WHERE operation_id = ?2)"
                    ),
                    params![vec![0_u8], operation_id.as_bytes().as_slice()],
                )?
            } else {
                connection.execute(
                    &format!("UPDATE {table} SET {column} = ?1"),
                    params![vec![0_u8]],
                )?
            };
            assert_eq!(changed, 1, "{table}.{column} must target one row");
            assert_eq!(
                store.recover_classified_append(
                    &session,
                    &permit,
                    Hash::from_bytes([49; 32]),
                    &external_draft,
                ),
                Err(expected),
                "{table}.{column} must fail closed"
            );
            drop(issuer);
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_recovery_fails_closed_when_authority_graph_rows_are_missing(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for (index, table, predicate) in [
            (0, "fork_admissions", "WHERE child_id = ?1"),
            (
                1,
                "fork_admission_operations",
                "WHERE kind = 2 AND child_id = ?1",
            ),
            (2, "fork_classifier_sources", "WHERE ?1 IS NOT NULL"),
            (3, "fork_classifier_tables", "WHERE child_id = ?1"),
            (4, "fork_classifier_registrations", "WHERE child_id = ?1"),
        ] {
            let path = directory
                .path()
                .join(format!("missing-authority-{index}.sqlite"));
            let (fixture, external_draft) = durable_sqlite_fixture(&path)?;
            let mut store = sqlite_store_at(&path)?;
            let (session, issuer, permit) = reopened_external_permit(&mut store, &fixture)?;
            let changed = Connection::open(&path)?.execute(
                &format!("DELETE FROM {table} {predicate}"),
                params![fixture.fork.child_id.to_string()],
            )?;
            assert_eq!(changed, 1, "{table} fixture must be present");

            assert_eq!(
                store.recover_classified_append(
                    &session,
                    &permit,
                    Hash::from_bytes([49; 32]),
                    &external_draft,
                ),
                Err(ForkEventAuthorityErrorV1::CorruptAuthority),
                "missing {table} must make classified recovery unavailable"
            );
            drop(issuer);
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_suffix_fails_closed_when_each_durable_evidence_row_is_tampered(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for (index, table, column) in [
            (0, "fork_classifier_sources", "fcs1_cbor"),
            (1, "fork_classifier_tables", "fct1_cbor"),
            (2, "fork_classifier_registrations", "fcr1_cbor"),
            (3, "fork_append_operations", "fop1_cbor"),
            (4, "fork_event_origins", "eor1_cbor"),
            (5, "fork_intervention_admissions", "fia1_cbor"),
        ] {
            let path = directory
                .path()
                .join(format!("suffix-tampered-{index}.sqlite"));
            let (fixture, _) = durable_sqlite_fixture(&path)?;
            let connection = Connection::open(&path)?;
            let affected = connection.execute(
                &format!(
                    "UPDATE {table} SET {column} = ?1 WHERE rowid = (SELECT MIN(rowid) FROM {table})"
                ),
                params![vec![0_u8]],
            )?;
            assert_eq!(affected, 1, "{table}.{column} fixture must be present");
            let store = sqlite_store_at(&path)?;
            assert_eq!(
                store.read_fork_event_suffix(fixture.fork.child_id, 1),
                Err(ForkEventAuthorityErrorV1::CorruptAuthority),
                "{table}.{column} must make the suffix unavailable"
            );
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_suffix_rejects_missing_or_orphaned_durable_evidence(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for (index, table, predicate) in [
            (0, "fork_classifier_sources", ""),
            (1, "fork_classifier_tables", ""),
            (2, "fork_classifier_registrations", ""),
            (
                3,
                "fork_append_operations",
                " WHERE operation_id = ?1",
            ),
            (
                4,
                "fork_event_origins",
                " WHERE event_id = (SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
            ),
            (
                5,
                "fork_intervention_admissions",
                " WHERE event_id = (SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
            ),
        ] {
            let path = directory.path().join(format!("missing-{index}.sqlite"));
            let (fixture, _) = durable_sqlite_fixture(&path)?;
            let connection = Connection::open(&path)?;
            let changed = if predicate.is_empty() {
                connection.execute(&format!("DELETE FROM {table}"), [])?
            } else {
                let operation_id = Hash::from_bytes([49; 32]);
                connection.execute(
                    &format!("DELETE FROM {table}{predicate}"),
                    params![operation_id.as_bytes().as_slice()],
                )?
            };
            assert_eq!(changed, 1, "{table} fixture must be present");
            let store = sqlite_store_at(&path)?;
            assert_eq!(
                store.read_fork_event_suffix(fixture.fork.child_id, 1),
                Err(ForkEventAuthorityErrorV1::CorruptAuthority),
                "missing {table} must make the suffix unavailable"
            );
        }

        let path = directory.path().join("orphaned-events.sqlite");
        let (fixture, _) = durable_sqlite_fixture(&path)?;
        let store = sqlite_store_at(&path)?;
        let changed = Connection::open(&path)?.execute(
            "DELETE FROM events WHERE timeline_id = ?1",
            params![fixture.fork.child_id.to_string()],
        )?;
        assert_eq!(changed, 2);
        assert_eq!(
            store.read_fork_event_suffix(fixture.fork.child_id, 1),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_suffix_rejects_orphaned_canonical_provenance() -> Result<(), Box<dyn Error>>
    {
        let directory = tempfile::tempdir()?;
        for (index, is_origin) in [(0, true), (1, false)] {
            let kind = if is_origin { "origin" } else { "intervention" };
            let path = directory
                .path()
                .join(format!("orphaned-{kind}-{index}.sqlite"));
            let (fixture, _) = durable_sqlite_fixture(&path)?;
            let event_id = pos_core::EventId::new();
            let connection = Connection::open(&path)?;
            if is_origin {
                let origin = EventOriginRecordV1::new(pos_core::EventOriginRecordInputV1 {
                    fork_timeline_id: fixture.fork.child_id,
                    logical_seq: 99,
                    event_id,
                    classification: pos_core::ForkEventClassificationV1::new(
                        pos_core::ForkEventOriginKindV1::HostInternal,
                        false,
                    )?,
                    classifier_revision_digest: fixture.registration.classifier_revision_digest,
                    fork_admission_digest: fixture.fork.admission_digest,
                })?;
                connection.execute(
                    "INSERT INTO fork_event_origins (event_id, eor1_cbor) VALUES (?1, ?2)",
                    params![event_id.to_string(), origin.to_canonical_cbor()],
                )?;
            } else {
                let intervention =
                    ForkInterventionAdmissionV1::new(pos_core::ForkInterventionAdmissionInputV1 {
                        operation_id: Hash::from_bytes([61; 32]),
                        fork_timeline_id: fixture.fork.child_id,
                        logical_seq: 99,
                        event_id,
                        payload_hash: Hash::from_bytes([62; 32]),
                        room_revision_descriptor_hash: fixture
                            .source
                            .input()
                            .room_revision_descriptor_hash,
                        classifier_revision_digest: fixture.registration.classifier_revision_digest,
                        fork_admission_digest: fixture.fork.admission_digest,
                    })?;
                connection.execute(
                    "INSERT INTO fork_intervention_admissions (event_id, fia1_cbor) \
                     VALUES (?1, ?2)",
                    params![event_id.to_string(), intervention.to_canonical_cbor()],
                )?;
            }
            let store = sqlite_store_at(&path)?;
            assert_eq!(
                store.read_fork_event_suffix(fixture.fork.child_id, 1),
                Err(ForkEventAuthorityErrorV1::CorruptAuthority),
                "orphaned canonical {kind} must make the suffix unavailable"
            );
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_suffix_rejects_semantically_inconsistent_evidence(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for (index, table, column, field, replacement) in [
            (
                0,
                "fork_append_operations",
                "fop1_cbor",
                3,
                Value::Bytes(vec![3; 16]),
            ),
            (
                1,
                "fork_append_operations",
                "fop1_cbor",
                4,
                Value::Integer(3.into()),
            ),
            (
                2,
                "fork_event_origins",
                "eor1_cbor",
                3,
                Value::Integer(3.into()),
            ),
            (
                3,
                "fork_intervention_admissions",
                "fia1_cbor",
                4,
                Value::Integer(3.into()),
            ),
        ] {
            let path = directory
                .path()
                .join(format!("inconsistent-{index}.sqlite"));
            let (fixture, _) = durable_sqlite_fixture(&path)?;
            let connection = Connection::open(&path)?;
            let operation_id = Hash::from_bytes([49; 32]);
            let bytes = if table == "fork_append_operations" {
                connection.query_row(
                    &format!("SELECT {column} FROM {table} WHERE operation_id = ?1"),
                    params![operation_id.as_bytes().as_slice()],
                    |row| row.get::<_, Vec<u8>>(0),
                )?
            } else {
                connection.query_row(
                    &format!(
                        "SELECT {column} FROM {table} WHERE event_id = (\
                         SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)"
                    ),
                    params![operation_id.as_bytes().as_slice()],
                    |row| row.get::<_, Vec<u8>>(0),
                )?
            };
            let replacement = replace_cbor_field(&bytes, field, replacement)?;
            let changed = if table == "fork_append_operations" {
                connection.execute(
                    &format!("UPDATE {table} SET {column} = ?1 WHERE operation_id = ?2"),
                    params![replacement, operation_id.as_bytes().as_slice()],
                )?
            } else {
                connection.execute(
                    &format!(
                        "UPDATE {table} SET {column} = ?1 WHERE event_id = (\
                         SELECT event_id FROM fork_append_operations WHERE operation_id = ?2)"
                    ),
                    params![replacement, operation_id.as_bytes().as_slice()],
                )?
            };
            assert_eq!(changed, 1, "{table}.{column} fixture must be present");
            let store = sqlite_store_at(&path)?;
            assert_eq!(
                store.read_fork_event_suffix(fixture.fork.child_id, 1),
                Err(ForkEventAuthorityErrorV1::CorruptAuthority),
                "inconsistent {table}.{column} must make the suffix unavailable"
            );
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_recovery_rejects_event_content_that_diverges_from_request(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("recovery-content-mismatch.sqlite");
        let (fixture, external_draft) = durable_sqlite_fixture(&path)?;
        let operation_id = Hash::from_bytes([49; 32]);
        let changed = Connection::open(&path)?.execute(
            "UPDATE events SET payload = ?1 WHERE event_id = (\
             SELECT event_id FROM fork_append_operations WHERE operation_id = ?2)",
            params![
                b"tampered-event-content".to_vec(),
                operation_id.as_bytes().as_slice()
            ],
        )?;
        assert_eq!(changed, 1);
        let mut store = sqlite_store_at(&path)?;
        let (session, issuer, permit) = reopened_external_permit(&mut store, &fixture)?;
        assert_eq!(
            store.recover_classified_append(&session, &permit, operation_id, &external_draft),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        drop(issuer);
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_append_rolls_back_when_provenance_persistence_fails(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("classified-append-rollback.sqlite");
        let mut store = sqlite_store_at(&path)?;
        let fixture = create_lifecycle(&mut store)?;
        let permit = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            fixture.fork.child_id,
            &fixture.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        Connection::open(&path)?.execute_batch(
            "CREATE TRIGGER reject_fork_event_origin
             BEFORE INSERT ON fork_event_origins
             BEGIN SELECT RAISE(ABORT, 'injected provenance failure'); END;",
        )?;

        assert_eq!(
            store.append_classified(
                &fixture.session,
                &permit,
                Hash::from_bytes([61; 32]),
                draft(b"rollback-on-origin-failure"),
            ),
            Err(ForkEventAuthorityErrorV1::StorageIndeterminate)
        );
        assert!(store
            .read_fork_event_suffix(fixture.fork.child_id, 1)?
            .is_empty());
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classifier_registration_rolls_back_when_source_persistence_fails(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory
            .path()
            .join("classifier-registration-rollback.sqlite");
        let mut store = sqlite_store_at(&path)?;
        let fixture = create_lifecycle(&mut store)?;
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let policy = policy(&adapter)?;
        let verified = evidence(&adapter, &policy)?;
        let parent = store.create_timeline("classifier-registration-parent")?;
        let command = command(
            &store,
            &host,
            &verified,
            &fixture.session,
            [62; 32],
            "FCC1",
            Some(parent.id()),
        )?;
        let ForkAdmissionOperationResultV1::Fork(fork) =
            store.execute_fork_admission_command(&fixture.session, &policy, &command)?
        else {
            return Err("FCC1 did not return a Fork receipt".into());
        };
        let source = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: fixture.source.input().room_revision_descriptor_hash,
            registrar_identifier: "registration-failure.test".to_owned(),
            routes: fixture.source.input().routes.clone(),
        })?;
        Connection::open(&path)?.execute_batch(
            "CREATE TRIGGER reject_fork_classifier_source
             BEFORE INSERT ON fork_classifier_sources
             BEGIN SELECT RAISE(ABORT, 'injected classifier source failure'); END;",
        )?;
        let registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            fork.child_id,
            source,
        )?;

        assert_eq!(
            store.register_classifier(
                &fixture.session,
                &registrar,
                Hash::from_bytes([63; 32]),
                fork.child_id,
            ),
            Err(ForkEventAuthorityErrorV1::StorageIndeterminate)
        );
        assert_eq!(
            Connection::open(&path)?.query_row(
                "SELECT COUNT(*) FROM fork_classifier_tables WHERE child_id = ?1",
                params![fork.child_id.to_string()],
                |row| row.get::<_, i64>(0),
            )?,
            0
        );
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_suffix_rejects_operation_with_wrong_logical_sequence(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("classified-suffix-sequence.sqlite");
        let (fixture, _) = durable_sqlite_fixture(&path)?;
        let operation_id = Hash::from_bytes([49; 32]);
        let connection = Connection::open(&path)?;
        let bytes = connection.query_row(
            "SELECT fop1_cbor FROM fork_append_operations WHERE operation_id = ?1",
            params![operation_id.as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )?;
        let replacement = replace_cbor_field(&bytes, 4, Value::Integer(3.into()))?;
        assert_eq!(
            connection.execute(
                "UPDATE fork_append_operations SET fop1_cbor = ?1 WHERE operation_id = ?2",
                params![replacement, operation_id.as_bytes().as_slice()],
            )?,
            1
        );

        assert_eq!(
            sqlite_store_at(&path)?.read_fork_event_suffix(fixture.fork.child_id, 1),
            Err(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        Ok(())
    }

    const fn tamper_wall_time(event: &mut Event) {
        event.wall_time = WallTime::from_micros(11);
    }

    const fn tamper_signature(event: &mut Event) {
        event.signature = Some(Signature::from_bytes([0; 64]));
    }

    const fn tamper_payload_hash(event: &mut Event) {
        event.payload_hash = Hash::from_bytes([9; 32]);
    }

    const fn tamper_origin(event: &mut Event) {
        if let Some(origin) = &mut event.origin {
            origin.origin_logical_seq = pos_core::Seq::from_u64(999_999);
        }
    }

    fn tamper_origin_child(event: &mut Event) {
        if let Some(origin) = &mut event.origin {
            origin.origin_timeline_id = TimelineId::new();
        }
    }

    const fn remove_origin(event: &mut Event) {
        event.origin = None;
    }

    /// One named Event tamper for the per-field shared-rule table.
    type EventTamperCaseV1 = (&'static str, fn(&mut Event));

    /// ADR-105 r6 R6.5 P8/P9: the shared rule rejects each field on its own.
    #[test]
    fn classified_event_rule_rejects_each_mismatched_field() -> Result<(), Box<dyn Error>> {
        let mut store = MemoryStore::new();
        let fixture = create_lifecycle(&mut store)?;
        let receipt = assert_host_append(&mut store, &fixture)?;
        assert!(classified_event_matches_operation(
            &receipt.event,
            &receipt.operation,
            ValidatedOriginV1::Local
        ));
        let tampers: [EventTamperCaseV1; 6] = [
            ("wall-time", tamper_wall_time),
            ("payload-hash", tamper_payload_hash),
            ("origin-child", tamper_origin_child),
            ("origin-seq", tamper_origin),
            ("origin-missing", remove_origin),
            ("signature", tamper_signature),
        ];
        for (name, tamper) in tampers {
            let mut event = receipt.event.clone();
            tamper(&mut event);
            assert!(
                !classified_event_matches_operation(
                    &event,
                    &receipt.operation,
                    ValidatedOriginV1::Local
                ),
                "{name} must not match its FOP1"
            );
        }
        Ok(())
    }

    /// ADR-105 r6 P9 by origin: a code-2 child's Event must carry its stored
    /// signature, and a local child's Event must not.
    #[test]
    fn classified_event_rule_applies_the_signature_rule_of_its_origin() -> Result<(), Box<dyn Error>>
    {
        let mut store = MemoryStore::new();
        let fixture = create_lifecycle(&mut store)?;
        let receipt = assert_host_append(&mut store, &fixture)?;
        let imported = ValidatedOriginV1::Imported(Hash::from_bytes([7; 32]));
        let mut signed = receipt.event.clone();
        tamper_signature(&mut signed);
        for (event, origin, accepted) in [
            (&receipt.event, ValidatedOriginV1::Local, true),
            (&receipt.event, imported, false),
            (&signed, ValidatedOriginV1::Local, false),
            (&signed, imported, true),
        ] {
            assert_eq!(
                classified_event_matches_operation(event, &receipt.operation, origin),
                accepted
            );
        }
        assert_eq!(imported.imported_digest(), Some(Hash::from_bytes([7; 32])));
        assert_eq!(ValidatedOriginV1::Local.imported_digest(), None);
        Ok(())
    }

    /// One local classified-Event tamper, expressed for each adapter.
    struct ClassifiedEventTamperV1 {
        name: &'static str,
        memory: fn(&mut Event),
        #[cfg(feature = "sqlite")]
        sqlite: &'static str,
    }

    /// ADR-105 r6 R6.5 P8/P9: the stored Event keeps the `FOP1` `WallTime`,
    /// payload hash, and origin, and ADR-099 local append stores it unsigned.
    ///
    /// Each tamper touches only the committed Timeline Event, never the `FOP1`.
    const CLASSIFIED_EVENT_TAMPERS: [ClassifiedEventTamperV1; 4] = [
        ClassifiedEventTamperV1 {
            name: "wall-time",
            memory: tamper_wall_time,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET wall_time = 11 WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "signature",
            memory: tamper_signature,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET signature = zeroblob(64) WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "payload-hash",
            memory: tamper_payload_hash,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET payload_hash = zeroblob(32) WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "origin",
            memory: tamper_origin,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET origin_logical_seq = 999999 WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
    ];

    /// A host-internal append with its live permit and exact replay draft.
    struct HostAppendFixtureV1 {
        lifecycle: LifecycleFixtureV1,
        permit: ForkAppendSourcePermitV1,
        draft: EventDraft,
    }

    /// Append the host Event and prove each read entry point accepts it.
    fn host_append_fixture<S>(store: &mut S) -> Result<HostAppendFixtureV1, Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let lifecycle = create_lifecycle(store)?;
        let receipt = assert_host_append(store, &lifecycle)?;
        let permit = store.issue_append_source_permit(
            &lifecycle.issuer,
            &lifecycle.session,
            lifecycle.fork.child_id,
            &lifecycle.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        let event = &receipt.event;
        let draft = EventDraft::new(
            event.entity,
            event.event_type.clone(),
            event.payload.clone(),
        )
        .with_wall_time(event.wall_time);
        assert_eq!(
            store
                .read_fork_event_suffix(lifecycle.fork.child_id, 1)?
                .len(),
            1
        );
        assert_eq!(
            store.append_classified(
                &lifecycle.session,
                &permit,
                HOST_OPERATION_ID,
                draft.clone()
            )?,
            receipt
        );
        assert_eq!(
            store.recover_classified_append(
                &lifecycle.session,
                &permit,
                HOST_OPERATION_ID,
                &draft
            )?,
            Some(receipt)
        );
        Ok(HostAppendFixtureV1 {
            lifecycle,
            permit,
            draft,
        })
    }

    /// The suffix-read, append-replay, and recovery errors for the host Event.
    fn classified_entry_point_errors<S>(
        store: &mut S,
        fixture: &HostAppendFixtureV1,
    ) -> [Option<ForkEventAuthorityErrorV1>; 3]
    where
        S: ForkEventProvenanceAuthorityPortV1,
    {
        let session = &fixture.lifecycle.session;
        [
            store
                .read_fork_event_suffix(fixture.lifecycle.fork.child_id, 1)
                .err(),
            store
                .append_classified(
                    session,
                    &fixture.permit,
                    HOST_OPERATION_ID,
                    fixture.draft.clone(),
                )
                .err(),
            store
                .recover_classified_append(
                    session,
                    &fixture.permit,
                    HOST_OPERATION_ID,
                    &fixture.draft,
                )
                .err(),
        ]
    }

    /// Run one tamper through every `MemoryStore` classified read entry point.
    fn memory_tampered_entry_points(
        tamper: fn(&mut Event),
    ) -> Result<[Option<ForkEventAuthorityErrorV1>; 3], Box<dyn Error>> {
        let mut store = MemoryStore::new();
        let fixture = host_append_fixture(&mut store)?;
        store.test_tamper_classified_event(HOST_OPERATION_ID, tamper);
        Ok(classified_entry_point_errors(&mut store, &fixture))
    }

    #[test]
    fn memory_classified_reads_reject_tampered_timeline_event() -> Result<(), Box<dyn Error>> {
        for tamper in CLASSIFIED_EVENT_TAMPERS {
            let name = tamper.name;
            assert_eq!(
                memory_tampered_entry_points(tamper.memory)?,
                [Some(ForkEventAuthorityErrorV1::CorruptAuthority); 3],
                "{name} must make every MemoryStore classified read unavailable"
            );
        }
        Ok(())
    }

    /// ADR-105 r6 R6.9 adapter parity: the same tampered durable graph gives
    /// the same suffix, replay, and recovery results on both adapters.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_classified_reads_match_memory_for_tampered_timeline_event(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let operation_id = HOST_OPERATION_ID.as_bytes().to_vec();
        for tamper in CLASSIFIED_EVENT_TAMPERS {
            let name = tamper.name;
            let path = directory.path().join(format!("tampered-{name}.sqlite"));
            let mut store = sqlite_store_at(&path)?;
            let fixture = host_append_fixture(&mut store)?;
            let connection = Connection::open(&path)?;
            let changed = connection.execute(tamper.sqlite, params![operation_id])?;
            assert_eq!(changed, 1, "{name} fixture must be present");
            let memory = memory_tampered_entry_points(tamper.memory)?;
            assert_eq!(
                memory,
                [Some(ForkEventAuthorityErrorV1::CorruptAuthority); 3]
            );
            assert_eq!(
                classified_entry_point_errors(&mut store, &fixture),
                memory,
                "{name} must give the same results on SQLite as on MemoryStore"
            );
        }
        Ok(())
    }

    fn tamper_entity(event: &mut Event) {
        event.entity = EntityId::new();
    }

    fn tamper_event_type(event: &mut Event) {
        event.event_type = Kind::new("fork.event.tampered");
    }

    fn tamper_payload(event: &mut Event) {
        event.payload = CanonicalBytes::from_vec(b"tampered-event-content".to_vec());
    }

    const fn tamper_causation(event: &mut Event) {
        event.causation_id = Some(event.id);
    }

    fn tamper_correlation(event: &mut Event) {
        event.correlation_id = Some(pos_core::CorrelationId::new());
    }

    /// Stored Event content that the `FOP1` binds only through its request
    /// digest. Each tamper touches only the committed Timeline Event.
    const RECOVERED_CONTENT_TAMPERS: [ClassifiedEventTamperV1; 5] = [
        ClassifiedEventTamperV1 {
            name: "entity",
            memory: tamper_entity,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET entity_id = '01ARZ3NDEKTSV4RRFFQ69G5FAV' \
                     WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "event-type",
            memory: tamper_event_type,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET event_type = 'fork.event.tampered' WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "payload",
            memory: tamper_payload,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET payload = X'00' WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "causation",
            memory: tamper_causation,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET causation_id = event_id WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
        ClassifiedEventTamperV1 {
            name: "correlation",
            memory: tamper_correlation,
            #[cfg(feature = "sqlite")]
            sqlite: "UPDATE events SET correlation_id = '01ARZ3NDEKTSV4RRFFQ69G5FAV' \
                     WHERE event_id = (\
                     SELECT event_id FROM fork_append_operations WHERE operation_id = ?1)",
        },
    ];

    /// Recovery results for the retried host draft, then for a different request.
    type RecoveryErrorsV1 = [Option<ForkEventAuthorityErrorV1>; 2];

    /// Recovery results before, then after, one stored-content tamper.
    type RecoveryParityV1 = [RecoveryErrorsV1; 2];

    /// ADR-105 r6 R6.9: an intact graph recovers the retried draft, a stored
    /// Event unequal to that draft is corrupt authority, and a different
    /// request is a `Conflict` before any stored Event is read.
    const EXPECTED_RECOVERY: RecoveryParityV1 = [
        [None, Some(ForkEventAuthorityErrorV1::Conflict)],
        [
            Some(ForkEventAuthorityErrorV1::CorruptAuthority),
            Some(ForkEventAuthorityErrorV1::Conflict),
        ],
    ];

    fn recovery_errors<S>(store: &S, fixture: &HostAppendFixtureV1) -> RecoveryErrorsV1
    where
        S: ForkEventProvenanceAuthorityPortV1,
    {
        let different = EventDraft {
            payload: CanonicalBytes::from_vec(b"different-request".to_vec()),
            ..fixture.draft.clone()
        };
        [&fixture.draft, &different].map(|draft| {
            store
                .recover_classified_append(
                    &fixture.lifecycle.session,
                    &fixture.permit,
                    HOST_OPERATION_ID,
                    draft,
                )
                .err()
        })
    }

    /// Recover the host Event on `MemoryStore` before and after one tamper.
    fn memory_tampered_recovery(
        tamper: fn(&mut Event),
    ) -> Result<RecoveryParityV1, Box<dyn Error>> {
        let mut store = MemoryStore::new();
        let fixture = host_append_fixture(&mut store)?;
        let intact = recovery_errors(&store, &fixture);
        store.test_tamper_classified_event(HOST_OPERATION_ID, tamper);
        Ok([intact, recovery_errors(&store, &fixture)])
    }

    #[test]
    fn memory_recovery_rejects_stored_content_unequal_to_draft() -> Result<(), Box<dyn Error>> {
        for tamper in RECOVERED_CONTENT_TAMPERS {
            let name = tamper.name;
            assert_eq!(
                memory_tampered_recovery(tamper.memory)?,
                EXPECTED_RECOVERY,
                "{name} must make MemoryStore recovery corrupt authority"
            );
        }
        Ok(())
    }

    /// ADR-105 r6 R6.9 adapter parity: the same stored-content tamper gives
    /// the same recovery results on both adapters.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_recovery_matches_memory_for_tampered_event_content() -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let operation_id = HOST_OPERATION_ID.as_bytes().to_vec();
        for tamper in RECOVERED_CONTENT_TAMPERS {
            let name = tamper.name;
            let path = directory.path().join(format!("recovered-{name}.sqlite"));
            let mut store = sqlite_store_at(&path)?;
            let fixture = host_append_fixture(&mut store)?;
            let intact = recovery_errors(&store, &fixture);
            let connection = Connection::open(&path)?;
            let changed = connection.execute(tamper.sqlite, params![operation_id])?;
            assert_eq!(changed, 1, "{name} fixture must be present");
            let memory = memory_tampered_recovery(tamper.memory)?;
            assert_eq!(memory, EXPECTED_RECOVERY);
            assert_eq!(
                [intact, recovery_errors(&store, &fixture)],
                memory,
                "{name} must give the same recovery results on SQLite as on MemoryStore"
            );
        }
        Ok(())
    }

    /// ADR-099 r10 section 411 and r11 section 3: deregistration revokes an
    /// issued permit, each append and recovery requires the exact current
    /// scope, and every permit ends with its issuer.
    fn assert_live_scope_is_required_at_append<S>(store: &mut S) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        let mut fixture = create_lifecycle(store)?;
        let child = fixture.fork.child_id;
        let external = ForkAppendSourceIdentityV1::ExternalInput {
            adapter_identifier: "gateway.adapter".to_owned(),
            source: fixture.external.clone(),
        };
        let permit = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            child,
            &fixture.source,
            external.clone(),
        )?;
        let committed_draft = draft(b"before-revocation");
        let committed = store.append_classified(
            &fixture.session,
            &permit,
            Hash::from_bytes([80; 32]),
            committed_draft.clone(),
        )?;

        fixture.issuer.revoke_external_adapter("gateway.adapter");
        assert_eq!(
            store.append_classified(
                &fixture.session,
                &permit,
                Hash::from_bytes([81; 32]),
                draft(b"after-revocation"),
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                &permit,
                Hash::from_bytes([80; 32]),
                &committed_draft,
            ),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(store.read_fork_event_suffix(child, 1)?.len(), 1);

        // A profile row unequal to the durable FCS1 cannot reissue a permit.
        let unequal = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: fixture.source.input().room_revision_descriptor_hash,
            registrar_identifier: fixture.source.input().registrar_identifier.clone(),
            routes: vec![ForkExternalInputRouteV1::new(
                fixture.external.clone(),
                false,
            )],
        })?;
        assert_eq!(
            store
                .issue_append_source_permit(
                    &fixture.issuer,
                    &fixture.session,
                    child,
                    &unequal,
                    ForkAppendSourceIdentityV1::HostInternal,
                )
                .err(),
            Some(ForkEventAuthorityErrorV1::Conflict)
        );

        // Renewing the adapter scope reissues a permit for exact recovery.
        fixture.issuer.trust_external_source(external.clone());
        let reissued = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            child,
            &fixture.source,
            external,
        )?;
        assert_eq!(
            store.recover_classified_append(
                &fixture.session,
                &reissued,
                Hash::from_bytes([80; 32]),
                &committed_draft,
            )?,
            Some(committed)
        );

        assert_permits_end_with_their_issuer(store, fixture, &reissued)
    }

    /// Dropping the issuer ends every permit it issued, including registrar
    /// permits, so no Event or registration can follow.
    fn assert_permits_end_with_their_issuer<S>(
        store: &mut S,
        fixture: LifecycleFixtureV1,
        reissued: &ForkAppendSourcePermitV1,
    ) -> Result<(), Box<dyn Error>>
    where
        S: ForkEventProvenanceAuthorityPortV1 + ForkEventPermitIssuerPortV1,
    {
        let child = fixture.fork.child_id;
        let host = store.issue_append_source_permit(
            &fixture.issuer,
            &fixture.session,
            child,
            &fixture.source,
            ForkAppendSourceIdentityV1::HostInternal,
        )?;
        let registrar = store.issue_classifier_registrar_permit(
            &fixture.issuer,
            &fixture.session,
            child,
            fixture.source.clone(),
        )?;
        let LifecycleFixtureV1 {
            session, issuer, ..
        } = fixture;
        drop(issuer);
        for (permit, operation) in [(&host, 82), (reissued, 83)] {
            assert_eq!(
                store.append_classified(
                    &session,
                    permit,
                    Hash::from_bytes([operation; 32]),
                    draft(b"after-issuer"),
                ),
                Err(ForkEventAuthorityErrorV1::Unauthenticated)
            );
        }
        assert_eq!(
            store.register_classifier(&session, &registrar, Hash::from_bytes([46; 32]), child),
            Err(ForkEventAuthorityErrorV1::Unauthenticated)
        );
        assert_eq!(store.read_fork_event_suffix(child, 1)?.len(), 1);
        Ok(())
    }

    #[test]
    fn memory_append_requires_the_live_issuer_scope() -> Result<(), Box<dyn Error>> {
        assert_live_scope_is_required_at_append(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_append_requires_the_live_issuer_scope() -> Result<(), Box<dyn Error>> {
        assert_live_scope_is_required_at_append(&mut SqliteStore::open_in_memory()?)
    }

    #[test]
    fn a_session_yields_one_issuer_bound_to_it() -> Result<(), Box<dyn Error>> {
        let mut store = MemoryStore::new();
        let host = ForkHostSigningKeyV1::from_seed([41; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([42; 32])?;
        let mut session = open_session(&mut store, &host, &policy(&adapter)?)?;
        let issuer = session
            .take_event_permit_issuer()
            .ok_or("a new session yields its issuer")?;
        assert!(session.take_event_permit_issuer().is_none());
        assert!(issuer.matches(&session));
        let reopened = reopen_session(&mut store, &host, &policy(&adapter)?)?;
        assert!(!issuer.matches(&reopened));
        Ok(())
    }

    /// ADR-099 r11 migration step 2: the read-only preflight accepts only
    /// durable FCS1 rows that are exact profile rows.
    fn assert_profile_preflight_and_admission_read<S>(store: &mut S) -> Result<(), Box<dyn Error>>
    where
        S: EventStore
            + ForkAdmissionAuthorityBootstrapPortV1
            + ForkAdmissionAuthorityPortV1
            + ForkEventProvenanceAuthorityPortV1
            + ForkEventPermitIssuerPortV1,
    {
        assert_eq!(store.preflight_fork_classifier_profile(&[]), Ok(()));
        let fixture = create_lifecycle(store)?;
        let other = ForkClassifierSourceV1::new(ForkClassifierSourceInputV1 {
            room_revision_descriptor_hash: Hash::from_bytes([90; 32]),
            registrar_identifier: fixture.source.input().registrar_identifier.clone(),
            routes: Vec::new(),
        })?;
        assert_eq!(
            store.preflight_fork_classifier_profile(&[fixture.source.clone(), other.clone()]),
            Ok(())
        );
        assert_eq!(
            store.preflight_fork_classifier_profile(&[other]),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        assert_eq!(
            store.preflight_fork_classifier_profile(&[]),
            Err(ForkEventAuthorityErrorV1::Conflict)
        );
        assert_eq!(
            store
                .read_validated_local_fork_admission(fixture.fork.child_id)?
                .digest(),
            fixture.fork.admission_digest
        );
        assert_eq!(
            store
                .read_validated_local_fork_admission(TimelineId::new())
                .err(),
            Some(ForkEventAuthorityErrorV1::CorruptAuthority)
        );
        Ok(())
    }

    #[test]
    fn memory_profile_preflight_requires_exact_profile_rows() -> Result<(), Box<dyn Error>> {
        assert_profile_preflight_and_admission_read(&mut MemoryStore::new())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_profile_preflight_requires_exact_profile_rows() -> Result<(), Box<dyn Error>> {
        assert_profile_preflight_and_admission_read(&mut SqliteStore::open_in_memory()?)
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_profile_preflight_fails_closed_on_malformed_durable_sources(
    ) -> Result<(), Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        for (case, expected) in [
            ("malformed", ForkEventAuthorityErrorV1::CorruptAuthority),
            ("mis-keyed", ForkEventAuthorityErrorV1::CorruptAuthority),
            (
                "mis-registered",
                ForkEventAuthorityErrorV1::CorruptAuthority,
            ),
            (
                "unreadable",
                ForkEventAuthorityErrorV1::StorageIndeterminate,
            ),
        ] {
            let path = directory.path().join(format!("preflight-{case}.sqlite"));
            let store = {
                let mut store = sqlite_store_at(&path)?;
                let fixture = create_lifecycle(&mut store)?;
                assert_eq!(
                    store.preflight_fork_classifier_profile(std::slice::from_ref(&fixture.source)),
                    Ok(())
                );
                store
            };
            let conn = Connection::open(&path)?;
            match case {
                "malformed" => {
                    conn.execute(
                        "UPDATE fork_classifier_sources SET fcs1_cbor = ?1",
                        params![vec![0_u8]],
                    )?;
                }
                "mis-keyed" => {
                    conn.execute(
                        "UPDATE fork_classifier_sources SET descriptor_hash = ?1",
                        params![vec![91_u8; 32]],
                    )?;
                }
                "mis-registered" => {
                    conn.execute(
                        "UPDATE fork_classifier_sources SET registrar_identifier = ?1",
                        params!["another-registrar"],
                    )?;
                }
                _ => conn.execute_batch("DROP TABLE fork_classifier_sources")?,
            }
            drop(conn);
            assert_eq!(store.preflight_fork_classifier_profile(&[]), Err(expected));
        }
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod code_two_barrier_tests {
    //! In-crate evidence for the ADR-105 r6 R6.9 and R6.10 escalation barrier that
    //! the public port cannot reach.
    //!
    //! The public tests prove that both permit issuers and publication issuance
    //! refuse a code-2 child. `register_classifier`, `append_classified`, and
    //! `recover_classified_append` need a permit, and a permit is never issued for
    //! an imported child, so this module forges one that names the imported `FAR1`
    //! with every field that a valid permit would carry. Validator (a) must still
    //! refuse each call, on both adapters, for an empty child with the classifier
    //! triple null, an empty child with it present, and a nonempty child.

    use std::sync::Arc;

    use pos_core::{
        store::SeqRange, CanonicalBytes, EntityId, EventDraft, ForkAppendSourceIdentityV1,
        ForkAttributionImportClosureV1, Kind,
    };

    use super::{ForkAppendSourcePermitV1, ForkClassifierRegistrarPermitV1};
    #[cfg(feature = "sqlite")]
    use crate::sqlite::SqliteStore;
    use crate::{
        fae1_fixture::{
            gateway_source, hash, open_session, pin_policy, request_for, Fallible, Port, Shape,
            Spec, World, GATEWAY_REGISTRAR, PARENT_CUT,
        },
        memory::MemoryStore,
        ForkEventAuthorityErrorV1,
    };

    fn forged_barrier<S: Port>(store: &mut S, shape: Shape) -> Fallible<()> {
        let world = World::new(shape, false)?;
        let built = world.build(&Spec {
            registrar: GATEWAY_REGISTRAR,
            ..Spec::default()
        })?;
        world.seed_destination(store)?;
        pin_policy(store, &built.policy)?;
        store.import_verified(&request_for(&world, &built))?;
        let closure = ForkAttributionImportClosureV1::validate(&built.envelope)?;
        let child = world.child_at(0)?.id;
        let before = store.read_own(child, SeqRange::all())?;
        let session = open_session(store)?;
        let live = Arc::new(());
        let store_id = store.fork_admission_host_record()?.store_id();
        let graph = closure.classifier();
        let registrar_permit = ForkClassifierRegistrarPermitV1 {
            store_id,
            session_identity: session.identity(),
            child_timeline_id: child,
            fork_admission_digest: closure.fork_admission_digest(),
            source: gateway_source()?,
            scope: Arc::downgrade(&live),
        };
        let append_permit = ForkAppendSourcePermitV1 {
            store_id,
            session_identity: session.identity(),
            child_timeline_id: child,
            fork_admission_digest: closure.fork_admission_digest(),
            classifier_revision_digest: graph.map_or(hash(1), |graph| graph.table.digest()),
            registration_digest: graph.map_or(hash(2), |graph| graph.registration.digest()),
            registrar_identifier: GATEWAY_REGISTRAR.to_owned(),
            source: ForkAppendSourceIdentityV1::HostInternal,
            scope: Arc::downgrade(&live),
        };
        let corrupt = Some(ForkEventAuthorityErrorV1::CorruptAuthority);
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("fae1.import.test"),
            CanonicalBytes::from_vec(vec![1]),
        );
        // The registration retry of the imported FCR1 is refused too.
        let retried = graph.map_or(hash(0xd1), |graph| graph.registration.input().operation_id);
        for operation in [hash(0xd1), retried] {
            assert_eq!(
                store
                    .register_classifier(&session, &registrar_permit, operation, child)
                    .err(),
                corrupt
            );
        }
        assert_eq!(
            store
                .append_classified(&session, &append_permit, hash(0xd2), draft.clone())
                .err(),
            corrupt
        );
        assert_eq!(
            store
                .recover_classified_append(&session, &append_permit, hash(0xd2), &draft)
                .err(),
            corrupt
        );
        // Nothing changed, and read (b) still accepts the complete import.
        assert_eq!(store.read_own(child, SeqRange::all())?, before);
        let suffix = store.read_fork_event_suffix(child, PARENT_CUT + 1)?;
        assert_eq!(u64::try_from(suffix.len())?, shape.events());
        Ok(())
    }

    const SHAPES: [Shape; 3] = [
        Shape::Mixed,
        Shape::EmptyClassified,
        Shape::EmptyUnclassified,
    ];

    #[test]
    fn memory_refuses_forged_registration_and_append_permits_for_a_code_two_child() -> Fallible<()>
    {
        for shape in SHAPES {
            forged_barrier(&mut MemoryStore::new(), shape)?;
        }
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_refuses_forged_registration_and_append_permits_for_a_code_two_child() -> Fallible<()>
    {
        for shape in SHAPES {
            forged_barrier(&mut SqliteStore::open_in_memory()?, shape)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod classified_counterfactual_tests {
    //! Unit vectors for the ADR-099 revision 12 classified counterfactual
    //! error mapping and operation IDs.

    use pos_core::CounterfactualStoreErrorV1;
    #[cfg(feature = "sqlite")]
    use pos_core::Hash;

    use super::{
        ClassifiedCounterfactualErrorV1 as Classified, ClassifiedProvenanceErrorV1 as Provenance,
        ForkEventAuthorityErrorV1 as Authority,
    };

    /// The exhaustive oracle of the classified table: a new authority error
    /// fails to compile here until it is routed.
    const fn oracle_classified(error: Authority) -> Classified {
        match error {
            Authority::InvalidRequest => Classified::Provenance(Provenance::InvalidRequest),
            Authority::Unauthenticated => Classified::Provenance(Provenance::Unauthenticated),
            Authority::ClassifierRejected | Authority::Conflict | Authority::CorruptAuthority => {
                Classified::Provenance(Provenance::CorruptAuthority)
            }
            Authority::StorageIndeterminate | Authority::Erased | Authority::Unavailable => {
                Classified::Store(CounterfactualStoreErrorV1::StorageFailure)
            }
            Authority::ModeBindingStale => {
                Classified::Store(CounterfactualStoreErrorV1::ModeBindingStale)
            }
        }
    }

    /// The exhaustive successor of each variant, `None` after the last: a new
    /// variant fails to compile here until it joins the walk.
    const fn next_authority_error(variant: Authority) -> Option<Authority> {
        match variant {
            Authority::InvalidRequest => Some(Authority::Unauthenticated),
            Authority::Unauthenticated => Some(Authority::ClassifierRejected),
            Authority::ClassifierRejected => Some(Authority::Conflict),
            Authority::Conflict => Some(Authority::CorruptAuthority),
            Authority::CorruptAuthority => Some(Authority::StorageIndeterminate),
            Authority::StorageIndeterminate => Some(Authority::ModeBindingStale),
            Authority::ModeBindingStale => Some(Authority::Erased),
            Authority::Erased => Some(Authority::Unavailable),
            Authority::Unavailable => None,
        }
    }

    #[test]
    fn every_authority_error_routes_through_the_classified_table() {
        let mut walked = 0;
        let mut last = Authority::InvalidRequest;
        let mut current = Some(Authority::InvalidRequest);
        while let Some(variant) = current {
            assert_eq!(variant as usize, walked);
            assert_eq!(
                Classified::from(variant),
                oracle_classified(variant),
                "{variant:?}"
            );
            last = variant;
            walked += 1;
            current = next_authority_error(variant);
        }
        assert_eq!(walked, Authority::COUNT);
        assert_eq!(last as usize, Authority::COUNT - 1);
    }

    #[test]
    fn every_authority_error_maps_onto_one_closed_classified_error() {
        let cases = [
            (
                Authority::InvalidRequest,
                Classified::Provenance(Provenance::InvalidRequest),
            ),
            (
                Authority::Unauthenticated,
                Classified::Provenance(Provenance::Unauthenticated),
            ),
            (
                Authority::ClassifierRejected,
                Classified::Provenance(Provenance::CorruptAuthority),
            ),
            (
                Authority::Conflict,
                Classified::Provenance(Provenance::CorruptAuthority),
            ),
            (
                Authority::CorruptAuthority,
                Classified::Provenance(Provenance::CorruptAuthority),
            ),
            (
                Authority::StorageIndeterminate,
                Classified::Store(CounterfactualStoreErrorV1::StorageFailure),
            ),
            (
                Authority::ModeBindingStale,
                Classified::Store(CounterfactualStoreErrorV1::ModeBindingStale),
            ),
            (
                Authority::Erased,
                Classified::Store(CounterfactualStoreErrorV1::StorageFailure),
            ),
            (
                Authority::Unavailable,
                Classified::Store(CounterfactualStoreErrorV1::StorageFailure),
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(Classified::from(error), expected, "{error:?}");
        }
        assert_eq!(
            Authority::from(&pos_core::CoreError::ModeBindingStale),
            Authority::ModeBindingStale
        );
        assert_eq!(
            Authority::from(&pos_core::CoreError::Storage(String::new())),
            Authority::StorageIndeterminate
        );
        for error in [
            CounterfactualStoreErrorV1::OutcomeUnknown,
            CounterfactualStoreErrorV1::ForkNotFound,
        ] {
            assert_eq!(Classified::from(error), Classified::Store(error));
        }
    }

    #[test]
    fn classified_errors_name_their_kind_and_keep_their_source() {
        let store = Classified::Store(CounterfactualStoreErrorV1::StorageFailure);
        assert_eq!(
            store.to_string(),
            "classified counterfactual storage failed"
        );
        let provenance = Classified::Provenance(Provenance::Unauthenticated);
        assert_eq!(
            provenance.to_string(),
            "classified counterfactual provenance was rejected"
        );
        for (error, text) in [
            (
                Provenance::InvalidRequest,
                "invalid classified counterfactual request",
            ),
            (
                Provenance::Unauthenticated,
                "classified counterfactual authority is unauthenticated",
            ),
            (
                Provenance::CorruptAuthority,
                "classified counterfactual authority is corrupt",
            ),
        ] {
            assert_eq!(error.to_string(), text);
        }
        let sources = [store, provenance]
            .map(|error| std::error::Error::source(&error).map(ToString::to_string));
        assert_eq!(
            sources,
            [
                Some(CounterfactualStoreErrorV1::StorageFailure.to_string()),
                Some(Provenance::Unauthenticated.to_string()),
            ]
        );
    }

    fn hex(hash: Hash) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        hash.as_bytes()
            .iter()
            .flat_map(|byte| {
                [
                    char::from(DIGITS[usize::from(byte >> 4)]),
                    char::from(DIGITS[usize::from(byte & 15)]),
                ]
            })
            .collect()
    }

    #[test]
    fn operation_ids_hash_the_domain_the_base_and_the_big_endian_index() {
        let base = Hash::from_bytes([0x42; 32]);
        let derived = super::derive_operation_ids(base, 2);
        // BLAKE3("pigloros/counterfactual-tick-operation-index/v1" || base ||
        // u32be(i)), computed independently with `b3sum`.
        let expected = [
            "9a6b126ea7ded0da216bfca981e35a61827315591a0b0fae4b0b103c69249442",
            "408e2f29760049c4086978ba27ea561773101f89ceeb5e6004c2bac61b85c618",
        ];
        assert_eq!(derived.into_iter().map(hex).collect::<Vec<_>>(), expected);
        // A prefix of a longer batch is the shorter batch, and another base
        // derives other IDs.
        let longer = super::derive_operation_ids(base, 3);
        let shorter = super::derive_operation_ids(base, 2);
        assert_eq!(longer.get(..2), Some(shorter.as_slice()));
        let other = super::derive_operation_ids(Hash::from_bytes([0x43; 32]), 1);
        assert_ne!(other.first(), longer.first());
        assert!(super::derive_operation_ids(base, 0).is_empty());
    }
}
