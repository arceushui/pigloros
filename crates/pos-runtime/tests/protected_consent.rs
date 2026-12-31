use pos_core::{
    clock::{Seq, WallTime},
    crypto::Hash,
    event::{CanonicalBytes, Event, EventDraft, Kind, SchemaVersion},
    ids::{EntityId, EventId, TimelineId},
    ActionApprover, ActionRejected, Capability, ConsentAuthority, ConsentAuthorityOriginV1,
    ConsentCapabilityToken, ConsentError, ConsentGate, ConsentGrantPolicyV1,
    ErasureContainmentGateV1, PipelineCommitReceiptV1, PipelineSecurityRevisionsV1, Plugin,
    PluginId, ProposedAction, Reducer, State,
};
use pos_runtime::{
    schema::EventTypeSchema, ActionRejectionOriginV1, ActionSubmissionError, Driver,
    LocalScheduledAdmissionHostV1, ObservationView, OutputPolicyBindingV1, OutputPolicySourceV1,
    PluginRegistry as RuntimePluginRegistry, RuntimeError, StepOutput, TimelineHistorySegment,
};
use pos_store::{memory::MemoryStore, EventStore};
use std::{
    fmt::Debug,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex},
    time::Duration,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The host-owned activation Event type (ADR-061 revision 7 decision 9).
const RESERVED_ACTIVATION_TYPE: &str = "pigloros.plugin.release-activated";

/// The one-member Fork ancestry of a fixture Timeline with no parent.
fn root_ancestry(timeline: pos_core::TimelineId) -> Vec<pos_core::TimelineMeta> {
    vec![pos_core::TimelineMeta {
        id: timeline,
        ..pos_core::TimelineMeta::root("root")
    }]
}

fn test_ok<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!(
            "unexpected success-path error: {error:?}"
        )))
    })
}

fn test_err<T: Debug, E>(result: Result<T, E>) -> E {
    match result {
        Ok(value) => {
            std::panic::resume_unwind(Box::new(format!("unexpected error-path value: {value:?}")))
        }
        Err(error) => error,
    }
}

fn admission_store() -> MemoryStore {
    let mut store = MemoryStore::new();
    test_ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
    store
}

/// Publish the local admission fence for `timeline` before a pass is staged.
fn observe(
    registry: &RuntimePluginRegistry,
    store: &mut MemoryStore,
    timeline: TimelineId,
) -> PipelineSecurityRevisionsV1 {
    test_ok(
        test_ok(LocalScheduledAdmissionHostV1::shared(
            &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        ))
        .observe(registry, store, timeline),
    )
}

/// Admit the staged pass through the local host's atomic admission.
fn admit(
    registry: &mut RuntimePluginRegistry,
    store: &mut MemoryStore,
    revisions: PipelineSecurityRevisionsV1,
    commit_head: Seq,
    commit_now_secs: u64,
) -> Result<Option<PipelineCommitReceiptV1>, RuntimeError> {
    test_ok(LocalScheduledAdmissionHostV1::shared(
        &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
    ))
    .admit(registry, store, revisions, commit_head, commit_now_secs)
}

fn register_protected_schema(registry: &mut RuntimePluginRegistry) {
    test_ok(registry.schemas.register(EventTypeSchema {
        event_type: Kind::new("protected.event"),
        description: "protected Driver output".to_owned(),
        json_schema: None,
    }));
}

struct TestBindingPlugin {
    id: PluginId,
    event_type: Kind,
}

impl Plugin for TestBindingPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        "agent"
    }

    fn version(&self) -> &'static str {
        "test"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![self.event_type.clone()],
            ..Capability::default()
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn register_output_driver(
    registry: &mut RuntimePluginRegistry,
    event_type: &str,
    driver: Box<dyn Driver>,
) {
    let plugin_id = PluginId::new();
    let binding_plugin = TestBindingPlugin {
        id: plugin_id,
        event_type: Kind::new(event_type),
    };
    let binding = test_ok(OutputPolicyBindingV1::from_source(
        &binding_plugin,
        OutputPolicySourceV1::Generated,
        &[],
        "deterministic-local-v1",
    ));
    test_ok(registry.register_test_driver_with_verified_output_policy(plugin_id, binding, driver));
    test_ok(registry.compose_non_participant_drivers());
}

/// Bind the host-owned erasure gate for all ordinary live-registry fixtures.
/// Individual tests that exercise an unbound consent gate still call
/// `without_consent_gate`, which leaves erasure containment bound.
struct PluginRegistry(RuntimePluginRegistry);

impl PluginRegistry {
    fn new() -> Self {
        Self(
            RuntimePluginRegistry::new()
                .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())),
        )
    }

    fn new_replay() -> RuntimePluginRegistry {
        RuntimePluginRegistry::new_replay()
    }

    #[must_use]
    fn with_consent_authority(self, authority: ConsentAuthority) -> RuntimePluginRegistry {
        self.0.with_consent_authority(authority)
    }

    #[must_use]
    fn with_consent_gate(self, gate: Arc<dyn ConsentGate>) -> RuntimePluginRegistry {
        self.0.with_consent_gate(gate)
    }

    #[must_use]
    fn without_consent_gate(self) -> RuntimePluginRegistry {
        self.0.without_consent_gate()
    }

    #[must_use]
    fn with_resource_limit(self, limit: u64) -> RuntimePluginRegistry {
        self.0.with_resource_limit(limit)
    }

    fn into_authorized_projections(
        self,
        timeline: TimelineId,
        timeline_head: Seq,
        now_secs: u64,
        token: Option<&ConsentCapabilityToken>,
        public_events: Option<&[Event]>,
    ) -> Result<pos_state::ProjectionRegistry, RuntimeError> {
        self.0
            .into_authorized_projections(timeline, timeline_head, now_secs, token, public_events)
    }
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for PluginRegistry {
    type Target = RuntimePluginRegistry;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for PluginRegistry {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

struct ProtectedEventDriver {
    entity: EntityId,
}

impl Driver for ProtectedEventDriver {
    fn name(&self) -> &'static str {
        "protected-event"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            self.entity,
            Kind::new("protected.event"),
            CanonicalBytes::from_static(b"protected"),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct SensitiveEventDriver {
    entity: EntityId,
    event_type: &'static str,
}

impl Driver for SensitiveEventDriver {
    fn name(&self) -> &'static str {
        "sensitive-event"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            self.entity,
            Kind::new(self.event_type),
            CanonicalBytes::from_static(b"sensitive"),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct MismatchedSubjectDriver {
    entity: EntityId,
}

struct MismatchedRetentionDriver {
    entity: EntityId,
}

impl Driver for MismatchedRetentionDriver {
    fn name(&self) -> &'static str {
        "mismatched-retention-subject"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            self.entity,
            Kind::new("retention.extend.v1"),
            CanonicalBytes::from_static(b"protected"),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

impl Driver for MismatchedSubjectDriver {
    fn name(&self) -> &'static str {
        "mismatched-subject"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            self.entity,
            Kind::new("geo.position.v1"),
            CanonicalBytes::from_static(b"protected"),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct SubscribedDriver {
    key: pos_runtime::ProjectionKey,
}

struct EmptyDriver;

impl Driver for EmptyDriver {
    fn name(&self) -> &'static str {
        "empty-public-seam"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct AnchoredEmptyDriver;

impl Driver for AnchoredEmptyDriver {
    fn name(&self) -> &'static str {
        "anchored-empty-public-seam"
    }

    fn requires_snapshot_anchor(&self) -> bool {
        true
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct ProjectionPlugin {
    id: PluginId,
}

impl Plugin for ProjectionPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        "projection-public-seam"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new("projection.public")],
            owned_entity_kinds: Vec::new(),
            has_driver: false,
            has_reducer: true,
        }
    }
}

struct ConfiguredPlugin {
    id: PluginId,
    name: &'static str,
    capability: Capability,
}

impl Plugin for ConfiguredPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn capability(&self) -> Capability {
        self.capability.clone()
    }
}

fn configured_plugin(
    name: &'static str,
    event_types: &[&str],
    has_driver: bool,
    has_reducer: bool,
) -> ConfiguredPlugin {
    ConfiguredPlugin {
        id: PluginId::new(),
        name,
        capability: Capability {
            owned_event_types: event_types.iter().map(|event| Kind::new(*event)).collect(),
            owned_entity_kinds: Vec::new(),
            has_driver,
            has_reducer,
        },
    }
}

struct AcceptingApprover;

impl ActionApprover for AcceptingApprover {
    fn approve(&self, proposal: &ProposedAction) -> Result<EventDraft, ActionRejected> {
        Ok(EventDraft::new(
            proposal.actor_entity_id,
            proposal.event_type.clone(),
            proposal.payload.clone(),
        ))
    }
}

struct CountingReducer;

impl Reducer for CountingReducer {
    fn initial(&self) -> State {
        State::new()
    }

    fn apply(&self, state: &mut State, _: &Event) {
        let count = state
            .get("count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        state.set("count", serde_json::Value::Number((count + 1).into()));
    }
}

fn projection_event(entity: EntityId, event_type: &str, seq: u64) -> Event {
    Event {
        id: EventId::new(),
        entity,
        event_type: Kind::new(event_type),
        payload: CanonicalBytes::from_static(b"projection"),
        wall_time: WallTime::from_micros(1),
        seq: Seq::from_u64(seq),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    }
}

struct RestoreTrackingDriver {
    aborts: Arc<Mutex<u32>>,
    commits: Arc<Mutex<u32>>,
}

impl Driver for RestoreTrackingDriver {
    fn name(&self) -> &'static str {
        "restore-tracking"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn commit_restore_from_history(&mut self) {
        *self
            .commits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
    }

    fn abort_restore_from_history(&mut self) {
        *self
            .aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct RestoreFailureDriver {
    aborts: Arc<Mutex<u32>>,
}

impl Driver for RestoreFailureDriver {
    fn name(&self) -> &'static str {
        "restore-failure"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn stage_restore_from_history(
        &mut self,
        _: &pos_runtime::DriverRecoveryEvidence,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::InvalidRecoveryEvidence {
            reason: "public restore failure",
        })
    }

    fn abort_restore_from_history(&mut self) {
        *self
            .aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct PanickingRestoreDriver;

impl Driver for PanickingRestoreDriver {
    fn name(&self) -> &'static str {
        "restore-panic"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn commit_restore_from_history(&mut self) {
        std::panic::resume_unwind(Box::new("public restore commit panic"));
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct FailingStepDriver;

impl Driver for FailingStepDriver {
    fn name(&self) -> &'static str {
        "step-failure"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Err(RuntimeError::InvalidRecoveryEvidence {
            reason: "public step failure",
        })
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct PanickingAbortDriver;

impl Driver for PanickingAbortDriver {
    fn name(&self) -> &'static str {
        "abort-panic"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            EntityId::new(),
            Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE),
            CanonicalBytes::from_static(b"geographic"),
        )]))
    }

    fn abort_step(&mut self) {
        std::panic::resume_unwind(Box::new("public abort panic"));
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct PanickingCommitDriver;

impl Driver for PanickingCommitDriver {
    fn name(&self) -> &'static str {
        "commit-panic"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn commit_step(&mut self) {
        std::panic::resume_unwind(Box::new("public commit panic"));
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct OverflowCadencedDriver;

impl Driver for OverflowCadencedDriver {
    fn name(&self) -> &'static str {
        "overflow-cadence"
    }

    fn tick_interval(&self) -> Duration {
        Duration::from_nanos(1)
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct CadencedDraftDriver {
    entity: EntityId,
}

impl Driver for CadencedDraftDriver {
    fn name(&self) -> &'static str {
        "cadenced-draft"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            self.entity,
            Kind::new("runtime.public.cadence"),
            CanonicalBytes::from_static(b"cadence"),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

impl Driver for SubscribedDriver {
    fn name(&self) -> &'static str {
        "subscribed"
    }

    fn subscriptions(&self) -> &[pos_runtime::ProjectionKey] {
        std::slice::from_ref(&self.key)
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn grant(subject_id: EntityId) -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id,
        grantee_id: EntityId::new(),
        purpose_digest: [0; 32],
        modalities: pos_core::MODALITY_LOCATION,
        min_geo_resolution: 0,
        fork_permitted: false,
        export_permitted: false,
        retention_days: 1,
        expiry_secs: 0,
        grant_seq: 1,
    }
}

#[test]
fn protected_public_seam_checks_timeline_and_rechecks_at_commit_head() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("protected-commit-head")).id();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let grant = grant(subject);
    let token = authority.record_grant_on_timeline(timeline, &grant);
    let mut registry = PluginRegistry::new().with_consent_authority(authority.clone());
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );
    let revisions = observe(&registry, &mut store, timeline);

    let drafts = test_ok(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token.clone(),
        1,
        &[],
    ));
    assert_eq!(drafts.len(), 1);

    test_ok(authority.record_revocation_on_timeline(
        timeline,
        &pos_core::ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        },
    ));
    let error = test_err(admit(
        &mut registry,
        &mut store,
        revisions,
        Seq::from_u64(1),
        2,
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::Revoked)
    ));

    let wrong_timeline = TimelineId::new();
    let error = test_err(registry.step_all_anchored_protected(
        wrong_timeline,
        &root_ancestry(wrong_timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn protected_public_seam_fails_closed_without_a_bound_gate() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new();
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );

    let error = test_err(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

struct MismatchedDraftGate {
    returned: ConsentCapabilityToken,
}

impl ConsentGate for MismatchedDraftGate {
    fn check_consent(
        &self,
        _: TimelineId,
        _: EntityId,
        _: &Kind,
        _: u64,
        _: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError> {
        Ok(self.returned.clone())
    }

    fn validate_token(
        &self,
        _: TimelineId,
        token: &ConsentCapabilityToken,
        _: u64,
        _: u64,
    ) -> Result<(), ConsentError> {
        if token == &self.returned {
            Ok(())
        } else {
            Err(ConsentError::NoConsent)
        }
    }
}

#[test]
fn protected_public_seam_rejects_a_gate_that_returns_a_different_token() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let issuing_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = issuing_authority.record_grant_on_timeline(timeline, &grant(subject));
    let other_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let returned = other_authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry =
        PluginRegistry::new().with_consent_gate(Arc::new(MismatchedDraftGate { returned }));
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );

    let error = test_err(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn protected_public_seam_rejects_a_draft_for_a_different_subject() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let other_subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut registry,
        "geo.position.v1",
        Box::new(MismatchedSubjectDriver {
            entity: other_subject,
        }),
    );

    let error = test_err(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn protected_public_seam_rejects_a_retention_draft_for_a_different_subject() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut registry,
        "retention.extend.v1",
        Box::new(MismatchedRetentionDriver {
            entity: EntityId::new(),
        }),
    );

    let error = test_err(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

struct RejectingDraftGate;

impl ConsentGate for RejectingDraftGate {
    fn check_consent(
        &self,
        _: TimelineId,
        _: EntityId,
        _: &Kind,
        _: u64,
        _: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError> {
        Err(ConsentError::NoConsent)
    }

    fn validate_token(
        &self,
        _: TimelineId,
        _: &ConsentCapabilityToken,
        _: u64,
        _: u64,
    ) -> Result<(), ConsentError> {
        Err(ConsentError::NoConsent)
    }
}

#[test]
fn ordinary_public_seam_routes_every_draft_through_the_bound_gate() {
    let timeline = TimelineId::new();
    let mut registry = PluginRegistry::new().with_consent_gate(Arc::new(RejectingDraftGate));
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver {
            entity: EntityId::new(),
        }),
    );

    let error = test_err(registry.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

struct CommitFenceGate {
    token: ConsentCapabilityToken,
    observed_now_secs: Arc<Mutex<Vec<u64>>>,
}

impl ConsentGate for CommitFenceGate {
    fn check_consent(
        &self,
        _: TimelineId,
        _: EntityId,
        _: &Kind,
        _: u64,
        _: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError> {
        Ok(self.token.clone())
    }

    fn validate_token(
        &self,
        _: TimelineId,
        _: &ConsentCapabilityToken,
        _: u64,
        now_secs: u64,
    ) -> Result<(), ConsentError> {
        self.observed_now_secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(now_secs);
        if now_secs >= 2 {
            Err(ConsentError::Expired)
        } else {
            Ok(())
        }
    }
}

#[test]
fn protected_public_seam_revalidates_at_the_fresh_commit_fence_time() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("protected-fresh-time")).id();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let observed_now_secs = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new(CommitFenceGate {
        token: token.clone(),
        observed_now_secs: observed_now_secs.clone(),
    });
    let mut registry = PluginRegistry::new().with_consent_gate(gate);
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );

    let revisions = observe(&registry, &mut store, timeline);
    let drafts = test_ok(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert_eq!(drafts.len(), 1);
    let error = test_err(admit(&mut registry, &mut store, revisions, Seq::ZERO, 2));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::Expired)
    ));

    assert_eq!(
        *observed_now_secs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![1, 2]
    );
}

#[test]
fn protected_append_fence_rejects_before_store_append() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("protected-fence"));
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline.id(), &grant(subject));
    let observed_now_secs = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new(CommitFenceGate {
        token: token.clone(),
        observed_now_secs,
    });
    let mut registry = PluginRegistry::new().with_consent_gate(gate);
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );
    let revisions = observe(&registry, &mut store, timeline.id());
    let drafts = test_ok(registry.step_all_anchored_protected(
        timeline.id(),
        &root_ancestry(timeline.id()),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert_eq!(drafts.len(), 1);

    let error = test_err(admit(&mut registry, &mut store, revisions, Seq::ZERO, 2));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::Expired)
    ));
    assert_eq!(
        test_ok(store.logical_head(timeline.id())),
        Seq::ZERO,
        "a rejected consent fence must not append drafts"
    );
}

#[test]
fn protected_public_seam_aborts_when_the_gate_rejects_a_draft() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_gate(Arc::new(RejectingDraftGate));
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );

    let error = test_err(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert!(matches!(
        error,
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
#[cfg_attr(coverage_nightly, coverage(off))]
fn ordinary_step_and_tick_enforce_projection_and_draft_boundaries() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));

    let mut step_with_projection = PluginRegistry::new().with_consent_authority(authority.clone());
    step_with_projection.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(subject),
    }));
    assert!(matches!(
        test_err(step_with_projection.step_all(timeline, &root_ancestry(timeline))),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));

    let mut tick_with_projection = PluginRegistry::new().with_consent_authority(authority.clone());
    tick_with_projection.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(subject),
    }));
    assert!(matches!(
        test_err(tick_with_projection.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));

    let mut protected_with_projection =
        PluginRegistry::new().with_consent_authority(authority.clone());
    protected_with_projection.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(subject),
    }));
    test_ok(protected_with_projection.compose_non_participant_drivers());
    assert!(protected_with_projection
        .step_all_anchored_protected(timeline, &root_ancestry(timeline), Seq::ZERO, token, 0, &[])
        .is_ok());

    let mut ordinary_step = PluginRegistry::new().with_consent_authority(authority.clone());
    register_output_driver(
        &mut ordinary_step,
        "geo.position.v1",
        Box::new(MismatchedSubjectDriver { entity: subject }),
    );
    assert!(matches!(
        test_err(ordinary_step.step_all(timeline, &root_ancestry(timeline))),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));

    let mut ordinary_tick = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut ordinary_tick,
        "geo.position.v1",
        Box::new(MismatchedSubjectDriver { entity: subject }),
    );
    assert!(matches!(
        test_err(ordinary_tick.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn protected_cadenced_public_seam_stages_and_commits() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("protected-cadence")).id();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );

    register_protected_schema(&mut registry);
    let revisions = observe(&registry, &mut store, timeline);

    let drafts = test_ok(registry.tick_cadenced_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        0,
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert_eq!(drafts.len(), 1);
    let receipt = test_ok(
        test_ok(admit(&mut registry, &mut store, revisions, Seq::ZERO, 1))
            .ok_or("expected a committed batch"),
    );
    assert_eq!(receipt.committed_events().len(), 1);
    assert_eq!(test_ok(store.logical_head(timeline)), Seq::from_u64(1));
}

#[test]
fn public_registry_recovery_and_unprotected_transactions_run() {
    let timeline = TimelineId::new();
    let mut registry = PluginRegistry::new();
    registry.register_test_driver(Box::new(EmptyDriver));
    test_ok(registry.compose_non_participant_drivers());

    let event = Event {
        id: EventId::new(),
        entity: EntityId::new(),
        event_type: Kind::new("public.recovery.v1"),
        payload: CanonicalBytes::from_static(b"recovery"),
        wall_time: WallTime::from_micros(1),
        seq: Seq::from_u64(1),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    };
    test_ok(registry.restore_driver_state(
        &[TimelineHistorySegment::new(timeline, Seq::from_u64(1))],
        &[event],
    ));
    assert!(
        test_ok(registry.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO,))
            .is_empty()
    );
    test_ok(registry.commit_step_at(Seq::ZERO, 0));
    assert!(test_ok(registry.tick_cadenced(timeline, &root_ancestry(timeline), 0)).is_empty());

    let mut projection_registry = PluginRegistry::new();
    projection_registry.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(EntityId::new()),
    }));
    test_ok(projection_registry.compose_non_participant_drivers());
    assert!(matches!(
        test_err(projection_registry.step_all_anchored(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
        )),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn public_registry_rejects_recovery_that_does_not_start_at_one() {
    let timeline = TimelineId::new();
    let first_event_is_not_one = [projection_event(EntityId::new(), "recovery.event", 2)];
    assert!(matches!(
        test_err(PluginRegistry::new().restore_driver_state(
            &[TimelineHistorySegment::new(timeline, Seq::from_u64(2))],
            &first_event_is_not_one,
        )),
        RuntimeError::InvalidRecoveryEvidence {
            reason: "source Events must begin at sequence 1"
        }
    ));
}

#[test]
fn public_registry_rejects_noncontiguous_recovery_events() {
    let timeline = TimelineId::new();
    let events_are_not_contiguous = [
        projection_event(EntityId::new(), "recovery.event", 1),
        projection_event(EntityId::new(), "recovery.event", 3),
    ];
    assert!(matches!(
        test_err(PluginRegistry::new().restore_driver_state(
            &[TimelineHistorySegment::new(timeline, Seq::from_u64(3))],
            &events_are_not_contiguous,
        )),
        RuntimeError::InvalidRecoveryEvidence {
            reason: "source Events must be contiguous"
        }
    ));
}

#[test]
fn public_registry_rejects_recovery_that_does_not_reach_its_bound() {
    let timeline = TimelineId::new();
    let events_do_not_reach_the_bound = [projection_event(EntityId::new(), "recovery.event", 1)];
    assert!(matches!(
        test_err(PluginRegistry::new().restore_driver_state(
            &[TimelineHistorySegment::new(timeline, Seq::from_u64(2))],
            &events_do_not_reach_the_bound,
        )),
        RuntimeError::InvalidRecoveryEvidence {
            reason: "source Events must reach the final Timeline bound"
        }
    ));
}

#[test]
fn public_registry_steps_a_registered_driverless_plugin() {
    let timeline = TimelineId::new();
    let mut driverless = PluginRegistry::new();
    let plugin = configured_plugin("driverless", &[], false, false);
    test_ok(driverless.register_generated(&plugin, None, None));
    assert!(
        test_ok(driverless.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO,))
            .is_empty()
    );
    test_ok(driverless.commit_step_at(Seq::ZERO, 0));
    assert!(test_ok(driverless.tick_cadenced(timeline, &root_ancestry(timeline), 0)).is_empty());
}

#[test]
fn public_registry_steps_and_commits_without_drivers() {
    let timeline = TimelineId::new();
    let mut empty = PluginRegistry::new();
    test_ok(empty.commit_step_at(Seq::ZERO, 0));
    assert!(test_ok(empty.step_all(timeline, &root_ancestry(timeline))).is_empty());
}

#[test]
fn public_registry_steps_an_empty_output_driver() {
    let timeline = TimelineId::new();
    let mut empty_driver = PluginRegistry::new();
    empty_driver.register_test_driver(Box::new(EmptyDriver));
    assert!(test_ok(empty_driver.step_all(timeline, &root_ancestry(timeline))).is_empty());
    assert!(test_ok(empty_driver.tick_cadenced(timeline, &root_ancestry(timeline), 0)).is_empty());
}

#[test]
fn public_registry_requires_a_consent_gate_for_unanchored_steps() {
    let timeline = TimelineId::new();
    let mut no_gate = PluginRegistry::new().without_consent_gate();
    assert!(matches!(
        test_err(no_gate.step_all(timeline, &root_ancestry(timeline))),
        RuntimeError::ConsentOperationUnavailable
    ));
    let mut no_gate_tick = PluginRegistry::new().without_consent_gate();
    no_gate_tick.register_test_driver(Box::new(EmptyDriver));
    assert!(matches!(
        test_err(no_gate_tick.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::ConsentOperationUnavailable
    ));
}

#[test]
fn public_registry_requires_consent_for_subscribed_projections() {
    let timeline = TimelineId::new();
    let mut subscribed_tick = PluginRegistry::new();
    subscribed_tick.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(EntityId::new()),
    }));
    assert!(matches!(
        test_err(subscribed_tick.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
    let mut subscribed_anchored = PluginRegistry::new();
    subscribed_anchored.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(EntityId::new()),
    }));
    test_ok(subscribed_anchored.compose_non_participant_drivers());
    assert!(matches!(
        test_err(subscribed_anchored.step_all_anchored(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
        )),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn public_registry_distinguishes_public_and_protected_projection_events() {
    let timeline = TimelineId::new();
    drop(test_ok(PluginRegistry::new().into_authorized_projections(
        timeline,
        Seq::from_u64(1),
        0,
        None,
        Some(&[projection_event(EntityId::new(), "public.event", 1)]),
    )));
    assert!(matches!(
        PluginRegistry::new().into_authorized_projections(
            timeline,
            Seq::from_u64(1),
            0,
            None,
            Some(&[projection_event(EntityId::new(), "persona.profile.v1", 1)]),
        ),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));
}

#[test]
fn public_registry_rejects_a_protected_driver_without_matching_consent() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut protected = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut protected,
        "persona.profile.v1",
        Box::new(SensitiveEventDriver {
            entity: EntityId::new(),
            event_type: "persona.profile.v1",
        }),
    );
    assert!(matches!(
        test_err(protected.step_all_anchored_protected(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
            token,
            1,
            &[],
        )),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn public_registry_rechecks_revocation_when_committing() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("revocation-commit")).id();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let consent_grant = grant(subject);
    let token = authority.record_grant_on_timeline(timeline, &consent_grant);
    let mut revoked = PluginRegistry::new().with_consent_authority(authority.clone());
    register_output_driver(
        &mut revoked,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );
    let revisions = observe(&revoked, &mut store, timeline);
    let drafts = test_ok(revoked.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert_eq!(drafts.len(), 1);
    test_ok(authority.record_revocation_on_timeline(
        timeline,
        &pos_core::ConsentRevokedV1 {
            subject_id: subject,
            grantee_id: consent_grant.grantee_id,
            grant_seq: consent_grant.grant_seq,
            fence_seq: 1,
        },
    ));
    assert!(matches!(
        test_err(admit(
            &mut revoked,
            &mut store,
            revisions,
            Seq::from_u64(1),
            2,
        )),
        RuntimeError::Consent(ConsentError::Revoked)
    ));
}

#[test]
fn public_registry_requires_a_gate_for_protected_projection_state() {
    let timeline = TimelineId::new();
    let projection_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let projection_subject = EntityId::new();
    let projection_token =
        projection_authority.record_grant_on_timeline(timeline, &grant(projection_subject));
    drop(test_ok(
        PluginRegistry::new()
            .with_consent_authority(projection_authority)
            .into_authorized_projections(timeline, Seq::ZERO, 0, Some(&projection_token), None),
    ));
    assert!(matches!(
        PluginRegistry::new()
            .without_consent_gate()
            .projection_state_for_reducer(
                timeline,
                &root_ancestry(timeline),
                Seq::ZERO,
                0,
                &projection_token,
                "missing",
                projection_subject,
            ),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));
}

#[test]
fn public_registry_reports_abort_and_commit_panics() {
    let timeline = TimelineId::new();
    let mut aborting = PluginRegistry::new();
    aborting.register_test_driver(Box::new(PanickingAbortDriver));
    test_ok(aborting.compose_non_participant_drivers());
    assert!(matches!(
        test_err(aborting.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO)),
        RuntimeError::GeographicDraft { .. }
    ));
    assert!(matches!(
        test_err(aborting.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO)),
        RuntimeError::DriverCommitPanicked { .. }
    ));
}

#[test]
fn public_registry_reports_a_cadenced_commit_panic() {
    let timeline = TimelineId::new();
    let mut committing = PluginRegistry::new();
    committing.register_test_driver(Box::new(PanickingCommitDriver));
    test_ok(committing.compose_non_participant_drivers());
    test_ok(committing.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO));
    test_ok(committing.commit_step_at(Seq::ZERO, 0));
    assert!(matches!(
        test_err(committing.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::DriverCommitPanicked { .. }
    ));
}

#[test]
fn public_registry_rejects_a_second_step_while_one_is_pending() {
    let timeline = TimelineId::new();
    let mut pending = PluginRegistry::new();
    test_ok(pending.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO));
    assert!(matches!(
        test_err(pending.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::PendingDriverStep
    ));
    pending.abort_step();
}

#[test]
fn public_registry_requires_a_snapshot_anchor_when_requested() {
    let timeline = TimelineId::new();
    let mut unanchored = PluginRegistry::new();
    unanchored.register_test_driver(Box::new(AnchoredEmptyDriver));
    assert!(matches!(
        test_err(unanchored.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::MissingSnapshotAnchor { .. }
    ));
}

#[test]
fn public_registry_propagates_driver_step_failures() {
    let timeline = TimelineId::new();
    let mut step_failure = PluginRegistry::new();
    step_failure.register_test_driver(Box::new(FailingStepDriver));
    assert!(matches!(
        test_err(step_failure.step_all(timeline, &root_ancestry(timeline))),
        RuntimeError::InvalidRecoveryEvidence {
            reason: "public step failure"
        }
    ));
    let mut tick_failure = PluginRegistry::new();
    tick_failure.register_test_driver(Box::new(FailingStepDriver));
    assert!(matches!(
        test_err(tick_failure.tick_cadenced(timeline, &root_ancestry(timeline), 0)),
        RuntimeError::InvalidRecoveryEvidence {
            reason: "public step failure"
        }
    ));
}

#[test]
fn public_registry_deduplicates_subscriptions_before_authorization() {
    let timeline = TimelineId::new();
    let duplicate_key = pos_runtime::ProjectionKey::new(EntityId::new());
    let mut duplicate_subscriptions = PluginRegistry::new();
    duplicate_subscriptions.register_test_driver(Box::new(SubscribedDriver {
        key: duplicate_key.clone(),
    }));
    duplicate_subscriptions.register_test_driver(Box::new(SubscribedDriver { key: duplicate_key }));
    test_ok(duplicate_subscriptions.compose_non_participant_drivers());
    assert!(matches!(
        test_err(duplicate_subscriptions.step_all_anchored(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
        )),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));
}

#[test]
fn public_registry_enforces_the_driver_resource_limit() {
    let timeline = TimelineId::new();
    let mut limited = PluginRegistry::new().with_resource_limit(0);
    register_output_driver(
        &mut limited,
        "runtime.public.cadence",
        Box::new(CadencedDraftDriver {
            entity: EntityId::new(),
        }),
    );
    assert!(matches!(
        test_err(limited.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO)),
        RuntimeError::ResourceExhausted { .. }
    ));
}

#[test]
fn public_registry_requires_authorization_context_for_projections() {
    let timeline = TimelineId::new();
    assert!(matches!(
        PluginRegistry::new().into_authorized_projections(timeline, Seq::ZERO, 0, None, None,),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));
}

#[test]
fn public_registry_rejects_oversized_actions() {
    let mut action_registry = PluginRegistry::new();
    let action_plugin = configured_plugin("action", &["action.type"], false, false);
    test_ok(action_registry.register_generated_with_approver(
        &action_plugin,
        None,
        None,
        Some(Box::new(AcceptingApprover)),
        [Kind::new("action.type")],
    ));
    let actor = EntityId::new();
    let oversized = ProposedAction::new(
        Kind::new("action.type"),
        actor,
        CanonicalBytes::from_vec(vec![0; 5000]),
        Kind::new("action.type.submit"),
    );
    assert!(matches!(
        action_registry.submit_action(TimelineId::new(), &oversized),
        Err(ActionSubmissionError::Rejected {
            origin: ActionRejectionOriginV1::Registry,
            reason: ActionRejected::PayloadTooLarge { .. },
        })
    ));
}

#[test]
fn public_registry_fails_closed_before_action_approval() {
    let action_plugin = configured_plugin("fenced-action", &["action.type"], false, false);
    let proposal = ProposedAction::new(
        Kind::new("action.type"),
        EntityId::new(),
        CanonicalBytes::from_static(b"payload"),
        Kind::new("action.type.submit"),
    );
    let timeline = TimelineId::new();

    let mut unavailable = RuntimePluginRegistry::new();
    test_ok(unavailable.register_generated_with_approver(
        &action_plugin,
        None,
        None,
        Some(Box::new(AcceptingApprover)),
        [Kind::new("action.type")],
    ));
    assert!(matches!(
        unavailable.submit_action(timeline, &proposal),
        Err(ActionSubmissionError::ErasureContainment(
            pos_core::ErasureContainmentErrorV1::RecoveryUnavailable
        ))
    ));

    let mut missing = RuntimePluginRegistry::new().without_erasure_gate();
    test_ok(missing.register_generated_with_approver(
        &action_plugin,
        None,
        None,
        Some(Box::new(AcceptingApprover)),
        [Kind::new("action.type")],
    ));
    assert!(matches!(
        missing.submit_action(timeline, &proposal),
        Err(ActionSubmissionError::ErasureOperationUnavailable)
    ));
}

#[test]
fn public_registry_rejects_unknown_actions_in_live_and_replay_modes() {
    let actor = EntityId::new();
    let unknown = ProposedAction::new(
        Kind::new("unknown.type"),
        actor,
        CanonicalBytes::from_static(b"unknown"),
        Kind::new("unknown.type.submit"),
    );
    let timeline = TimelineId::new();
    assert!(matches!(
        PluginRegistry::new().submit_action(timeline, &unknown),
        Err(ActionSubmissionError::Rejected {
            origin: ActionRejectionOriginV1::Registry,
            reason: ActionRejected::UnknownEventType,
        })
    ));
    assert!(matches!(
        PluginRegistry::new_replay()
            .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
            .submit_action(timeline, &unknown),
        Err(ActionSubmissionError::Rejected {
            origin: ActionRejectionOriginV1::Registry,
            reason: ActionRejected::UnknownEventType,
        })
    ));
}

#[test]
fn public_registry_requires_a_gate_for_protected_admission() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("protected-missing-gate")).id();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(EntityId::new()));
    let mut protected_missing_gate = PluginRegistry::new().with_consent_authority(authority);
    let revisions = observe(&protected_missing_gate, &mut store, timeline);
    test_ok(protected_missing_gate.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        0,
        &[],
    ));
    protected_missing_gate = protected_missing_gate.without_consent_gate();
    assert!(matches!(
        admit(
            &mut protected_missing_gate,
            &mut store,
            revisions,
            Seq::ZERO,
            0,
        ),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));
}

#[test]
fn public_registry_requires_a_gate_for_public_admission() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("public-missing-gate")).id();
    let mut public_missing_gate = PluginRegistry::new();
    let revisions = observe(&public_missing_gate, &mut store, timeline);
    test_ok(public_missing_gate.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO));
    let mut public_missing_gate = public_missing_gate.without_consent_gate();
    assert!(matches!(
        admit(
            &mut public_missing_gate,
            &mut store,
            revisions,
            Seq::ZERO,
            0,
        ),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));
}

#[test]
fn public_cadence_executes_driver_output_through_the_consent_boundary() {
    let timeline = TimelineId::new();
    let entity = EntityId::new();
    let mut registry = PluginRegistry::new();
    register_output_driver(
        &mut registry,
        "runtime.public.cadence",
        Box::new(CadencedDraftDriver { entity }),
    );

    let drafts = test_ok(registry.tick_cadenced(timeline, &root_ancestry(timeline), 0));
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].entity, entity);
    assert_eq!(drafts[0].event_type.as_str(), "runtime.public.cadence");

    let drafts = test_ok(registry.tick_cadenced(timeline, &root_ancestry(timeline), 1));
    assert!(drafts.is_empty());
}

#[test]
fn public_registry_gate_projection_and_control_marker_seams_are_distinguishable() {
    let mut unbound = PluginRegistry::new().without_consent_gate();
    assert!(unbound.clone_consent_gate().is_none());
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let protected_token =
        authority.record_grant_on_timeline(TimelineId::new(), &grant(EntityId::new()));
    let unbound_timeline = TimelineId::new();
    assert!(matches!(
        test_err(unbound.step_all_anchored_protected(
            unbound_timeline,
            &root_ancestry(unbound_timeline),
            Seq::ZERO,
            protected_token,
            1,
            &[],
        )),
        RuntimeError::ConsentOperationUnavailable
    ));

    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let unrelated = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_authority(authority);
    test_ok(registry.register_generated(
        &ProjectionPlugin {
            id: PluginId::new(),
        },
        Some(Box::new(CountingReducer)),
        None,
    ));

    registry.fold_events(
        timeline,
        &[
            projection_event(subject, "projection.public", 1),
            projection_event(subject, "projection.public", 2),
            projection_event(unrelated, "projection.public", 3),
            projection_event(subject, pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE, 4),
        ],
    );
    let projections = test_ok(registry.into_authorized_projections(
        timeline,
        Seq::from_u64(4),
        1,
        Some(&token),
        None,
    ));
    assert_eq!(
        test_ok(projections.state_for_reducer(timeline, "projection-public-seam", &subject))
            .and_then(|state| state.get("count").and_then(serde_json::Value::as_u64)),
        Some(2)
    );
    assert!(
        test_ok(projections.state_for_reducer(timeline, "projection-public-seam", &unrelated))
            .is_none()
    );
}

#[test]
fn authorized_projection_snapshot_retain_subject_is_explicit() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let unrelated = EntityId::new();
    let mut projections = pos_state::ProjectionRegistry::new()
        .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
    projections.register("projection-public-seam", Box::new(CountingReducer));
    projections.fold_events(
        timeline,
        &[
            projection_event(subject, "projection.public", 1),
            projection_event(subject, "projection.public", 2),
            projection_event(unrelated, "projection.public", 3),
        ],
    );
    projections.retain_subject(&subject);
    assert_eq!(
        test_ok(projections.state_for_reducer(timeline, "projection-public-seam", &subject))
            .and_then(|state| state.get("count").and_then(serde_json::Value::as_u64)),
        Some(2)
    );
    assert!(
        test_ok(projections.state_for_reducer(timeline, "projection-public-seam", &unrelated))
            .is_none()
    );
}

#[test]
fn protected_projection_seams_reject_foreign_subjects_and_missing_or_foreign_gates() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let foreign_subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut foreign_projection = PluginRegistry::new().with_consent_authority(authority);
    foreign_projection.register_test_driver(Box::new(SubscribedDriver {
        key: pos_runtime::ProjectionKey::new(foreign_subject),
    }));
    test_ok(foreign_projection.compose_non_participant_drivers());
    assert!(matches!(
        test_err(foreign_projection.step_all_anchored_protected(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
            token.clone(),
            1,
            &[],
        )),
        RuntimeError::Consent(ConsentError::NoConsent)
    ));

    let no_gate = PluginRegistry::new().without_consent_gate();
    assert!(matches!(
        no_gate.into_authorized_projections(timeline, Seq::ZERO, 1, Some(&token), None),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));
    let no_gate_projection = PluginRegistry::new().without_consent_gate();
    assert!(matches!(
        no_gate_projection.projection_state_for_reducer(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
            1,
            &token,
            "projection-public-seam",
            subject,
        ),
        Err(RuntimeError::ConsentOperationUnavailable)
    ));

    let foreign_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let foreign_gate = PluginRegistry::new().with_consent_authority(foreign_authority);
    assert!(matches!(
        foreign_gate.into_authorized_projections(timeline, Seq::ZERO, 1, Some(&token), None),
        Err(RuntimeError::Consent(ConsentError::NoConsent))
    ));
}

#[test]
fn protected_draft_seam_rejects_a_modality_not_in_the_presented_token() {
    let timeline = TimelineId::new();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut registry,
        "persona.profile.v1",
        Box::new(SensitiveEventDriver {
            entity: subject,
            event_type: "persona.profile.v1",
        }),
    );

    assert!(matches!(
        test_err(registry.step_all_anchored_protected(
            timeline,
            &root_ancestry(timeline),
            Seq::ZERO,
            token,
            1,
            &[],
        )),
        RuntimeError::Consent(ConsentError::ModalityNotGranted)
    ));
}

#[test]
fn public_restore_failure_aborts_prior_driver_and_reports_commit_panic() {
    let timeline = TimelineId::new();
    let restore_event = projection_event(EntityId::new(), "restore.event", 1);
    let restore_segments = [TimelineHistorySegment::new(timeline, Seq::from_u64(1))];
    let tracking_aborts = Arc::new(Mutex::new(0));
    let tracking_commits = Arc::new(Mutex::new(0));
    let failing_aborts = Arc::new(Mutex::new(0));
    let mut registry = PluginRegistry::new();
    let driverless = configured_plugin("restore-driverless", &[], false, false);
    test_ok(registry.register_generated(&driverless, None, None));
    registry.register_test_driver(Box::new(RestoreTrackingDriver {
        aborts: Arc::clone(&tracking_aborts),
        commits: Arc::clone(&tracking_commits),
    }));
    registry.register_test_driver(Box::new(RestoreFailureDriver {
        aborts: Arc::clone(&failing_aborts),
    }));
    test_ok(registry.step_all(timeline, &root_ancestry(timeline)));

    assert!(matches!(
        registry.restore_driver_state(&restore_segments, std::slice::from_ref(&restore_event)),
        Err(RuntimeError::InvalidRecoveryEvidence { .. })
    ));
    assert_eq!(
        *tracking_aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        1
    );
    assert_eq!(
        *failing_aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        1
    );
    assert_eq!(
        *tracking_commits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        0
    );

    let mut panicking = PluginRegistry::new();
    panicking.register_test_driver(Box::new(PanickingRestoreDriver));
    test_ok(panicking.step_all(timeline, &root_ancestry(timeline)));
    assert!(matches!(
        panicking.restore_driver_state(&restore_segments, std::slice::from_ref(&restore_event)),
        Err(RuntimeError::DriverRestorePanicked { .. })
    ));

    let successful_commits = Arc::new(Mutex::new(0));
    let mut successful = PluginRegistry::new();
    let successful_driverless =
        configured_plugin("successful-restore-driverless", &[], false, false);
    test_ok(successful.register_generated(&successful_driverless, None, None));
    successful.register_test_driver(Box::new(RestoreTrackingDriver {
        aborts: Arc::new(Mutex::new(0)),
        commits: Arc::clone(&successful_commits),
    }));
    test_ok(
        successful.restore_driver_state(&restore_segments, std::slice::from_ref(&restore_event)),
    );
    assert_eq!(
        *successful_commits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        1
    );
}

#[test]
fn public_cadence_and_empty_registry_cover_ready_and_overflow_boundaries() {
    let timeline = TimelineId::new();
    assert!(test_ok(PluginRegistry::new().step_all(timeline, &root_ancestry(timeline))).is_empty());

    let mut registry = PluginRegistry::new();
    registry.register_test_driver(Box::new(OverflowCadencedDriver));
    assert!(
        test_ok(registry.tick_cadenced(timeline, &root_ancestry(timeline), u128::MAX,)).is_empty()
    );
    assert!(matches!(
        test_err(registry.tick_cadenced(timeline, &root_ancestry(timeline), u128::MAX)),
        RuntimeError::CadenceOverflow { .. }
    ));
}

#[test]
fn public_registry_rejects_invalid_capabilities() {
    for event_type in [
        pos_core::GEOGRAPHIC_EVENT_TYPE,
        pos_core::GEOGRAPHIC_CELL_EVENT_TYPE,
        pos_core::EVENT_TYPE_CONSENT_GRANTED_V1,
        pos_core::EVENT_TYPE_CONSENT_REVOKED_V1,
    ] {
        assert!(PluginRegistry::new()
            .register_generated(
                &configured_plugin("reserved", &[event_type], false, false),
                None,
                None,
            )
            .is_err());
    }
    assert!(PluginRegistry::new()
        .register_generated(
            &configured_plugin("driver-required", &[], true, false),
            None,
            None,
        )
        .is_err());
    assert!(PluginRegistry::new()
        .register_generated(
            &configured_plugin("unexpected-driver", &[], false, false),
            None,
            Some(Box::new(EmptyDriver)),
        )
        .is_err());
    assert!(PluginRegistry::new()
        .register_generated(
            &configured_plugin("reducer-required", &[], false, true),
            None,
            None,
        )
        .is_err());
    assert!(PluginRegistry::new()
        .register_generated(
            &configured_plugin("unexpected-reducer", &[], false, false),
            Some(Box::new(CountingReducer)),
            None,
        )
        .is_err());
}

#[test]
fn public_registry_rejects_invalid_approver_routes() {
    let mut approvers = PluginRegistry::new();
    let owned = configured_plugin("approver", &["action.type"], false, false);
    test_ok(approvers.register_generated_with_approver(
        &owned,
        None,
        None,
        Some(Box::new(AcceptingApprover)),
        [Kind::new("action.type")],
    ));
    assert!(approvers
        .register_generated_with_approver(
            &configured_plugin("missing-approver", &["missing.type"], false, false),
            None,
            None,
            None,
            [Kind::new("missing.type")],
        )
        .is_err());
    assert!(approvers
        .register_generated_with_approver(
            &configured_plugin("foreign-approver", &["owned.type"], false, false),
            None,
            None,
            Some(Box::new(AcceptingApprover)),
            [Kind::new("not-owned.type")],
        )
        .is_err());
    assert!(approvers
        .register_generated_with_approver(
            &configured_plugin("duplicate-approver", &["action.type"], false, false),
            None,
            None,
            Some(Box::new(AcceptingApprover)),
            [Kind::new("action.type")],
        )
        .is_err());
}

#[test]
fn public_registry_reports_registered_plugin_metadata() {
    let mut registry = PluginRegistry::new();
    assert!(registry.is_empty());
    let plugin = configured_plugin("metadata", &["metadata.event"], false, false);
    test_ok(registry.register_generated(&plugin, None, None));
    assert!(registry.contains(&plugin.id));
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.plugin_names().collect::<Vec<_>>(), ["metadata"]);
    let composition = registry.composition();
    assert_eq!(composition.plugins[0].name, "metadata");
    assert_eq!(composition.plugins[0].version, "0.1.0");
    assert!(PluginRegistry::new_replay().is_empty());
    assert!(PluginRegistry::new()
        .with_consent_gate(Arc::new(ConsentAuthority::new(
            ConsentAuthorityOriginV1::Unshared
        )))
        .clone_consent_gate()
        .is_some());
}

#[test]
fn public_registry_reports_driver_metadata_and_ticks() {
    assert!(PluginRegistry::default().is_empty());
    let mut normal = PluginRegistry::default();
    normal.register_test_driver(Box::new(EmptyDriver));
    assert_eq!(
        normal.plugin_names().collect::<Vec<_>>(),
        ["empty-public-seam"]
    );
    let composition = normal.composition();
    assert_eq!(composition.plugins[0].name, "empty-public-seam");
    assert_eq!(composition.plugins[0].version, "0.1.0");
    let timeline = TimelineId::new();
    assert!(test_ok(normal.tick_cadenced(timeline, &root_ancestry(timeline), 0)).is_empty());
}

#[test]
fn public_registry_requires_snapshot_anchors() {
    let timeline = TimelineId::new();
    let mut unanchored = PluginRegistry::default();
    unanchored.register_test_driver(Box::new(AnchoredEmptyDriver));
    assert!(matches!(
        test_err(unanchored.step_all(timeline, &root_ancestry(timeline))),
        RuntimeError::MissingSnapshotAnchor { .. }
    ));
}

#[test]
fn public_registry_commits_and_admits_empty_anchored_steps() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("registry-metadata"));
    let mut anchored = PluginRegistry::new();
    assert!(test_ok(anchored.tick_cadenced_anchored(
        timeline.id(),
        &root_ancestry(timeline.id()),
        0,
        Seq::ZERO,
    ))
    .is_empty());
    test_ok(anchored.commit_step_at(Seq::ZERO, 0));

    let mut admitted = PluginRegistry::new();
    let revisions = observe(&admitted, &mut store, timeline.id());
    test_ok(admitted.step_all_anchored(timeline.id(), &root_ancestry(timeline.id()), Seq::ZERO));
    assert!(test_ok(admit(&mut admitted, &mut store, revisions, Seq::ZERO, 0)).is_none());
    assert_eq!(test_ok(store.logical_head(timeline.id())), Seq::ZERO);
}

/// Admission ports that lose a scheduled pass's outcome before the store
/// commits it.
struct LostOutcomePorts<'a>(&'a mut MemoryStore);

impl pos_core::PipelineAdmissionPortV1 for LostOutcomePorts<'_> {
    fn admit_pipeline_batch(
        &mut self,
        _: &pos_core::PipelineAdmissionBasisV1,
    ) -> Result<pos_core::PipelineOutcomeV1, pos_core::CoreError> {
        Err(pos_core::CoreError::StorageOutcomeUnknown(
            "injected lost admission outcome".to_owned(),
        ))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn purge_expired_pipeline_receipts_bounded(
        &mut self,
        limit: std::num::NonZeroUsize,
    ) -> Result<pos_core::store::PurgeOutcome, pos_core::CoreError> {
        pos_core::PipelineAdmissionPortV1::purge_expired_pipeline_receipts_bounded(
            &mut *self.0,
            limit,
        )
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn lookup_pipeline_receipt(
        &mut self,
        timeline: pos_core::TimelineId,
        key: pos_core::AppendDedupKey,
        attempt_id: pos_core::PipelineAttemptIdV1,
    ) -> Result<pos_core::PipelineReceiptLookupV1, pos_core::CoreError> {
        pos_core::PipelineAdmissionPortV1::lookup_pipeline_receipt(
            &mut *self.0,
            timeline,
            key,
            attempt_id,
        )
    }
}

impl pos_core::FactualPrefixReadPortV1 for LostOutcomePorts<'_> {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn last_committed_factual_tick(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<pos_core::FactualHeadV1, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::last_committed_factual_tick(&*self.0, timeline)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn cut_tick_at(
        &self,
        timeline: pos_core::TimelineId,
        seq: pos_core::Seq,
    ) -> Result<pos_core::FactualCutV1, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::cut_tick_at(&*self.0, timeline, seq)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn nodes_for_committed_events(
        &self,
        timeline: pos_core::TimelineId,
        seqs: &[pos_core::Seq],
    ) -> Result<Vec<Option<pos_core::DependencyNodeRecordV1>>, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::nodes_for_committed_events(&*self.0, timeline, seqs)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn nodes_by_digest(
        &self,
        timeline: pos_core::TimelineId,
        digests: &[pos_core::Hash],
    ) -> Result<Vec<Option<pos_core::factual_dependency::BoundFactualNodeV1>>, pos_core::CoreError>
    {
        pos_core::FactualPrefixReadPortV1::nodes_by_digest(&*self.0, timeline, digests)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn last_step_node(
        &self,
        timeline: pos_core::TimelineId,
        owner: &pos_core::FactualOwnerIdV1,
    ) -> Result<Option<pos_core::DependencyNodeRecordV1>, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::last_step_node(&*self.0, timeline, owner)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn factual_set_counts(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<pos_core::RecordedSetCountsV1, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::factual_set_counts(&*self.0, timeline)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn next_factual_segment(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<pos_core::FactualNextSegmentV1, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::next_factual_segment(&*self.0, timeline)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fold_cursor(
        &self,
        timeline: pos_core::TimelineId,
    ) -> Result<Option<pos_core::FactualFoldCursorV1>, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::fold_cursor(&*self.0, timeline)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn fold_window(
        &self,
        timeline: pos_core::TimelineId,
        after: pos_core::Seq,
        through: pos_core::Seq,
    ) -> Result<pos_core::FactualFoldWindowV1, pos_core::CoreError> {
        pos_core::FactualPrefixReadPortV1::fold_window(&*self.0, timeline, after, through)
    }
}

impl pos_core::PipelineAdmissionFencePublisherV1 for LostOutcomePorts<'_> {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn set_pipeline_admission_fence(
        &mut self,
        timeline: TimelineId,
        fence: pos_core::PipelineAdmissionFenceV1,
    ) -> Result<(), pos_core::CoreError> {
        pos_core::PipelineAdmissionFencePublisherV1::set_pipeline_admission_fence(
            &mut *self.0,
            timeline,
            fence,
        )
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn pipeline_admission_fence(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::PipelineAdmissionFenceV1>, pos_core::CoreError> {
        pos_core::PipelineAdmissionFencePublisherV1::pipeline_admission_fence(&*self.0, timeline)
    }
}

impl pos_core::AuthorityPersistencePortV1 for LostOutcomePorts<'_> {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bind_authority_persistence(
        &mut self,
        binding: pos_core::AuthorityPersistenceBindingV1,
    ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
        pos_core::AuthorityPersistencePortV1::bind_authority_persistence(&mut *self.0, binding)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn issue_capability_grant(
        &mut self,
        permit: pos_core::AuthorityMutationPermitV1,
        grant: &pos_core::CapabilityGrantV1,
    ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1> {
        pos_core::AuthorityPersistencePortV1::issue_capability_grant(&mut *self.0, permit, grant)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn revoke_capability_grant(
        &mut self,
        permit: pos_core::AuthorityMutationPermitV1,
        revocation: &pos_core::CapabilityRevocationV1,
    ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1> {
        pos_core::AuthorityPersistencePortV1::revoke_capability_grant(
            &mut *self.0,
            permit,
            revocation,
        )
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn load_authority(
        &self,
        leaf_grant_id: Hash,
    ) -> Result<pos_core::PersistedAuthorityV1, pos_core::AuthorityPersistenceErrorV1> {
        pos_core::AuthorityPersistencePortV1::load_authority(&*self.0, leaf_grant_id)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn record_authorization_denial(
        &mut self,
        permit: pos_core::AuthorizationDenialPermitV1,
    ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
        pos_core::AuthorityPersistencePortV1::record_authorization_denial(&mut *self.0, permit)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn load_authorization_denials(
        &self,
        from: u64,
        limit: usize,
    ) -> Result<
        Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>,
        pos_core::AuthorityPersistenceErrorV1,
    > {
        pos_core::AuthorityPersistencePortV1::load_authorization_denials(&*self.0, from, limit)
    }
}

/// Recovery of an in-doubt protected pass resubmits inside the consent token
/// fence, so it fails closed once the consent gate is unbound.
#[test]
fn protected_recovery_fails_closed_after_the_consent_gate_is_unbound() {
    let mut store = admission_store();
    let timeline = test_ok(store.create_timeline("protected-recovery-missing-gate")).id();
    let subject = EntityId::new();
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let token = authority.record_grant_on_timeline(timeline, &grant(subject));
    let mut registry = PluginRegistry::new().with_consent_authority(authority);
    register_output_driver(
        &mut registry,
        "protected.event",
        Box::new(ProtectedEventDriver { entity: subject }),
    );
    register_protected_schema(&mut registry);
    let host = test_ok(LocalScheduledAdmissionHostV1::shared(
        &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
    ));
    let revisions = test_ok(host.observe(&registry, &mut store, timeline));
    let drafts = test_ok(registry.step_all_anchored_protected(
        timeline,
        &root_ancestry(timeline),
        Seq::ZERO,
        token,
        1,
        &[],
    ));
    assert_eq!(drafts.len(), 1);

    let lost = test_err(host.admit(
        &mut registry,
        &mut LostOutcomePorts(&mut store),
        revisions,
        Seq::ZERO,
        1,
    ));
    assert!(matches!(
        lost,
        RuntimeError::Store(pos_core::CoreError::StorageOutcomeUnknown(_))
    ));

    let mut unbound = registry.without_consent_gate();
    assert!(matches!(
        test_err(unbound.recover_scheduled_pass(&mut store)),
        RuntimeError::ConsentOperationUnavailable
    ));
    assert_eq!(test_ok(store.logical_head(timeline)), Seq::ZERO);
}

struct ReservedDraftDriver {
    event_type: &'static str,
}

impl Driver for ReservedDraftDriver {
    fn name(&self) -> &'static str {
        "reserved-draft"
    }

    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::new(vec![EventDraft::new(
            EntityId::new(),
            Kind::new(self.event_type),
            CanonicalBytes::from_static(b"activation"),
        )]))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// R7-A3: the host-owned activation type is rejected from a Driver even when its Plugin owns it,
/// and the rejected pass leaves nothing pending and nothing committed.
#[test]
fn a_driver_draft_of_the_reserved_activation_type_is_rejected_and_discarded() -> TestResult {
    let mut store = admission_store();
    let timeline = store.create_timeline("reserved-activation")?.id();
    let mut registry = PluginRegistry::new();
    register_output_driver(
        &mut registry,
        RESERVED_ACTIVATION_TYPE,
        Box::new(ReservedDraftDriver {
            event_type: RESERVED_ACTIVATION_TYPE,
        }),
    );
    let owned = registry.plugin_ownership_rows();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].0, [RESERVED_ACTIVATION_TYPE]);
    for round in 0..2 {
        let result = registry.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO);
        let rejected = matches!(&result, Err(RuntimeError::ReservedHostDraft { .. }));
        assert!(rejected, "round {round}: unexpected result {result:?}");
        if let Err(error) = result {
            assert!(error.to_string().contains(RESERVED_ACTIVATION_TYPE));
        }
    }
    assert_eq!(store.logical_head(timeline)?, Seq::ZERO);
    Ok(())
}

#[test]
fn subject_data_driver_drafts_are_refused_without_pending_or_committed_output() -> TestResult {
    let mut store = admission_store();
    let timeline = store.create_timeline("subject-data-driver")?.id();
    let ancestry = root_ancestry(timeline);
    let mut registry = PluginRegistry::new();
    register_output_driver(
        &mut registry,
        "plugin.allowed.v1",
        Box::new(ReservedDraftDriver {
            event_type: "subject.data.v1",
        }),
    );
    for _ in 0..2 {
        let error = test_err(registry.step_all_anchored(timeline, &ancestry, Seq::ZERO));
        assert!(matches!(&error, RuntimeError::ReservedHostDraft { .. }));
        assert!(error.to_string().contains("subject.data.v1"));
        let error = test_err(registry.tick_cadenced_anchored(timeline, &ancestry, 0, Seq::ZERO));
        assert!(matches!(&error, RuntimeError::ReservedHostDraft { .. }));
        assert!(error.to_string().contains("subject.data.v1"));
    }
    assert_eq!(store.logical_head(timeline)?, Seq::ZERO);

    let mut allowed = PluginRegistry::new();
    register_output_driver(
        &mut allowed,
        "plugin.allowed.v1",
        Box::new(ReservedDraftDriver {
            event_type: "plugin.allowed.v1",
        }),
    );
    let output = allowed.step_all_anchored(timeline, &ancestry, Seq::ZERO)?;
    assert_eq!(output.len(), 1);
    assert_eq!(output[0].event_type.as_str(), "plugin.allowed.v1");
    Ok(())
}
