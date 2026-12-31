//! Plugin registry — the single registration point for all plugins.
//!
//! A plugin registers its `Capability` here. The registry wires:
//! - event type schemas into `SchemaRegistry`
//! - reducers into `ProjectionRegistry`
//! - drivers into the runtime's step loop

use indexmap::IndexMap;

use pos_core::{
    clock::Seq,
    event::{Event, EventDraft, Kind},
    ids::{PluginId, TimelineId},
    local_cut_owner::{
        local_cut_owner_intent_digest_v1, prepare_local_cut_owner_commit_v1, LocalCutOwnerCommitV1,
        LocalCutOwnerErrorV1, LocalCutOwnerPersistencePortV1, LocalCutOwnerRequestV1,
        LocalCutOwnerVerifierV1,
    },
    manifest_owner_admission::{
        manifest_owner_admission_intent_digest_v1, prepare_manifest_owner_admission_v1,
        ManifestOwnerAdmissionCommitV1, ManifestOwnerAdmissionErrorV1,
        ManifestOwnerAdmissionPersistencePortV1, ManifestOwnerAdmissionRequestV1,
        ManifestOwnerAdmissionVerifierV1,
    },
    manifest_owner_link::{
        ManifestAdmissionCatalogInputV1, ManifestAdmissionCatalogRowV1, ManifestAdmissionCatalogV1,
    },
    manifest_owner_link_verifier::{
        verify_manifest_owner_link_v1, ManifestOwnerLinkAuthorityV1, ManifestOwnerLinkReadPortV1,
        ManifestOwnerLinkReleaseV1, ManifestOwnerLinkRequestV1, ManifestOwnerLinkUseFenceV1,
        ManifestOwnerLinkVerificationErrorV1,
    },
    ActionApprover, ActionRejected, Capability, ConsentAuthority, ConsentAuthorityOriginV1,
    ConsentCapabilityToken, ConsentError, ConsentGate, ErasureContainmentErrorV1,
    ErasureContainmentGateV1, ErasureGate, ErasureProtectedOperationV1, FactualOwnerIdV1,
    FactualPriorNodeV1, Hash, OwnerIdV1, Plugin, ProposedAction, Reducer,
    ScheduledObservationProfileV1, Timeline, TimelineMeta, MAX_PROPOSED_ACTION_PAYLOAD_BYTES,
};
use pos_state::{AuthorizedObservationV1, ProjectionRegistry};

use crate::output_admission::OutputPolicySourceV1;
use crate::{
    composition::{
        AdmittedCompositionV1, AdmittedManifestPolicySourceV1, DomainImplementationKindV1,
        ManifestRegistrationErrorV1, ManifestSlotErrorV1, ManifestSlotV1, ModelClosureV1,
        PluginAvailabilityV1, PluginComposition, PluginCompositionErrorV1, PluginExecutionModeV1,
        PluginIsolationV1, PluginPinFieldV1, PluginPinV1, PluginRegistrationV1,
        RegisteredEventSchema, RegisteredModel, RegisteredPlugin, RequiredPluginCompositionV1,
        RequiredPluginV1, ResolvedPluginCompositionV1, ResolvedPluginV1,
    },
    counterfactual::declared_observation::DeclaredDriverObservationV1,
    driver::{
        CommittedForkHandoff, Driver, DriverRecoveryEvidence, InterventionInputV1,
        InterventionTargetV1, ObservationSnapshot, ProjectionKey, SnapshotAnchor, StepOutput,
        TimelineHistorySegment, MAX_INTERVENTION_TARGETS_V1,
        MAX_INTERVENTION_TARGET_FIELD_BYTES_V1,
    },
    error::{ActionRejectionOriginV1, ActionSubmissionError, RuntimeError},
    output_admission::{OutputAdmissionV1, OutputPolicyBindingV1, OutputPolicyClosureV1},
    recorder::{RunMode, RECORDER_EVENT_TYPE},
    registry::factual_dependencies::{split_output, StagedFactual},
    schema::{EventTypeSchema, SchemaRegistry},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod action_origin_tests;
mod adapter;
mod authorized_pass;
mod availability;
mod catalogue;
mod factual_dependencies;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod factual_dependencies_tests;
mod fallback_facts;
mod fallback_swap;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod fallback_swap_tests;
mod fold_catalogue;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod fold_tests;
#[cfg(target_os = "linux")]
mod fork_steps;
mod human_admission;
mod local_seal;
mod manifest_roster;
mod owner_id;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod owner_id_tests;
mod pass_state;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod pass_state_tests;
mod prepared;
mod profile_composition;
mod scenario_room_catalogue;
mod scheduled_admission;
mod staged_catalogue;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test_ext;

use pass_state::{CarriedSet, ForwardedPair, PassCut};

pub use adapter::{
    ClosedAdapterTranscriptV1, LocalAdapterErrorV1, LocalAdapterIdempotencyKeyV1,
    LocalAdapterProviderResponseV1, LocalAdapterProviderV1, LocalAdapterSessionV1,
};
pub use authorized_pass::{AuthorizedDriverViewV1, AuthorizedViewAuthorityV1};
pub use catalogue::{
    CatalogueDriverV1, HostCatalogueEntryV1, InstalledPluginFactoryV1, InstalledPluginProductV1,
    NoActionApproverV1, PluginRunInputsV1, EMPTY_CONFIGURATION_DETAILS_V1,
};
pub use fallback_swap::FallbackSwapRefusalV1;
pub use fold_catalogue::HostFoldEntryV1;
pub use human_admission::{
    HumanActionAdmissionErrorV1, HumanActionAdmissionV1, HumanActionReceiptV1,
};
pub use manifest_roster::ManifestRosterBuildErrorV1;
pub use prepared::PreparedRegistrationV1;
pub use profile_composition::{ScheduledDriverBindingV1, ScheduledProfileErrorV1};
pub use scheduled_admission::ScheduledPassAdmissionV1;
#[cfg(any(test, feature = "test-support"))]
pub use staged_catalogue::is_reviewed_staged_factory;
pub use staged_catalogue::{
    fold_detached_candidate_v1, HostProjectionProviderV1, StagedGrowthBoundV1,
    StagedReducerAdmissionErrorV1, StagedReducerAdmissionV1,
};

/// Recover an exact owner-admission retry from durable state without a live
/// Plugin registry or coordinator signer.
///
/// This is the recovery entry point after an unknown commit reply or process
/// restart. The persistence boundary returns only the recorded transaction
/// result for the exact unsigned request digest; conflicting operation reuse
/// remains a closed error.
///
/// # Errors
/// Returns request-shape, conflict, corruption, or storage errors reported by
/// the request codec and owner persistence boundary.
pub fn recover_manifest_owner_admission_retry_v1<S: ManifestOwnerAdmissionPersistencePortV1>(
    request: &ManifestOwnerAdmissionRequestV1,
    store: &S,
) -> Result<Option<ManifestOwnerAdmissionCommitV1>, ManifestOwnerAdmissionErrorV1> {
    let intent_digest = manifest_owner_admission_intent_digest_v1(request)?;
    store.resolve_manifest_owner_admission_retry_v1(
        request.catalog.as_input().owner_id,
        request.operation_id,
        intent_digest,
    )
}

/// Recover an exact local-cut owner retry without a live Plugin registry or
/// coordinator signer.
///
/// # Errors
/// Returns request-shape, conflict, corruption, or storage failures from the
/// installed persistence boundary.
pub fn recover_local_cut_owner_retry_v1<S: LocalCutOwnerPersistencePortV1>(
    request: &LocalCutOwnerRequestV1,
    store: &S,
) -> Result<Option<LocalCutOwnerCommitV1>, LocalCutOwnerErrorV1> {
    let intent_digest = local_cut_owner_intent_digest_v1(request)?;
    store.resolve_local_cut_owner_retry_v1(
        request.seal.as_input().owner_id,
        request.operation_id,
        intent_digest,
    )
}

struct PendingRegistrationCallbacksV1<I> {
    driver: Option<Box<dyn Driver>>,
    approver: Option<Box<dyn ActionApprover>>,
    approver_event_types: I,
}

fn extend_unique_subscriptions(
    subscriptions: &mut Vec<ProjectionKey>,
    seen: &mut HashSet<ProjectionKey>,
    keys: &[ProjectionKey],
) {
    for key in keys {
        if seen.insert(key.clone()) {
            subscriptions.push(key.clone());
        }
    }
}

/// One host pre-registered Event type (ADR-024 Revision 1 Decision 3).
struct HostEventTypeV1 {
    event_type: &'static str,
    description: &'static str,
    /// Whether one Plugin registration may claim the type. A claim records
    /// ownership and keeps the host schema.
    claimable: bool,
}

/// The host pre-registered Event types. Only the Recorder type is claimable.
const HOST_EVENT_TYPES: [HostEventTypeV1; 2] = [
    HostEventTypeV1 {
        event_type: RECORDER_EVENT_TYPE,
        description: "Internal: nondeterministic output recorded by the Recorder",
        claimable: true,
    },
    HostEventTypeV1 {
        event_type: pos_core::EVENT_TYPE_CONSENT_REVOKED_V1,
        description: "Gateway-owned durable consent revocation marker",
        claimable: false,
    },
];

/// Whether a Plugin registration may claim this type: every type that is not
/// host pre-registered, plus the closed claimable host set.
fn plugin_claimable_event_type(kind: &Kind) -> bool {
    HOST_EVENT_TYPES
        .iter()
        .find(|host| host.event_type == kind.as_str())
        .is_none_or(|host| host.claimable)
}

/// Whether `event` is host projection input: every Event except the
/// consent-closed control marker. The visible registry, detached candidates
/// and staged plans share it.
pub(crate) fn is_host_projection_event(event: &Event) -> bool {
    event.event_type.as_str() != pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE
}

/// The host's projection input selected by [`is_host_projection_event`].
fn host_projection_events(events: &[Event]) -> Vec<Event> {
    events
        .iter()
        .filter(|event| is_host_projection_event(event))
        .cloned()
        .collect()
}

pub(crate) fn driver_visible_event(event: &Event) -> bool {
    !pos_core::is_consent_event_type(&event.event_type)
        && !pos_core::is_geographic_event_type(&event.event_type)
        && event.event_type.as_str() != pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE
}

/// The Driver-visible Events of a validated prefix, and its restored head.
fn visible_and_head(events: &[Event]) -> (Vec<Event>, Seq) {
    let visible = events
        .iter()
        .filter(|event| driver_visible_event(event))
        .cloned()
        .collect();
    let restored_head = events.last().map_or(Seq::ZERO, |event| event.seq);
    (visible, restored_head)
}

/// Stage one Driver's restore, aborting the stage when the Driver refuses it.
fn stage_driver_restore(
    driver: &mut dyn Driver,
    timeline_segments: &[TimelineHistorySegment],
    visible_events: &[Event],
) -> Result<(), RuntimeError> {
    let evidence =
        DriverRecoveryEvidence::from_events(timeline_segments, visible_events, |header| {
            driver.needs_recovery_payload(header)
        });
    driver
        .stage_restore_from_history(&evidence)
        .inspect_err(|_| driver.abort_restore_from_history())
}

/// Commit one Driver's staged restore; a panic poisons the registry.
fn commit_driver_restore(
    driver: &mut dyn Driver,
    poisoned: &mut Option<String>,
) -> Result<(), RuntimeError> {
    let name = driver.name().to_owned();
    let committed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        driver.commit_restore_from_history();
    }));
    committed.map_err(|_| {
        *poisoned = Some(name.clone());
        RuntimeError::DriverRestorePanicked { name }
    })
}

/// Reset a restored entry's pass state to the restored head.
fn reset_restored_entry(entry: &mut PluginEntry, restored_head: Seq, history: HistoryInputV1) {
    entry.event_cursor = restored_head;
    entry.pass_state.carried.clear();
    entry.pass_state.history = history;
    entry.chain = StepChainV1::Lookup;
}

/// Whether this pass's consent shows a subscribed committed Event.
///
/// A subject-controlled Event (ADR-021 Revision 4 Decision 2) is shown only
/// inside a protected pass whose validated token names its entity and grants
/// its modality (ADR-039; ADR-021 Revision 3 Decision 1; ADR-024 Revision 1
/// Decision 5). A public pass sees none.
///
/// Registration admits a consent-sensitive subscription only for a Driver
/// that reads the full verified prefix (ADR-021 Revision 4 Decision 1). That
/// prefix is filtered again every pass, so a hidden Event is delivered after
/// a later grant and is never lost behind an Event cursor.
pub(crate) fn consent_visible_event(operation: &OperationContext, event: &Event) -> bool {
    // `consent.*` Events are already excluded upstream by `driver_visible_event`.
    !pos_core::is_subject_controlled_event_type(&event.event_type)
        || matches!(operation, OperationContext::Protected { token, .. }
            if token.subject_id() == event.entity
                && token.authorize_event_type(&event.event_type).is_ok())
}

/// The committed Events one Driver may observe through its registered Event
/// subscriptions: its subscribed types, minus host-owned consent and
/// geographic Events and minus subject-controlled Events this pass may not
/// show it.
///
/// A Driver without Event subscriptions observes no committed Event, so the
/// prefix is neither filtered nor copied for it.
fn subscribed_driver_events(
    committed_events: &[Event],
    event_subscriptions: &[Kind],
    operation: &OperationContext,
) -> Vec<Event> {
    if event_subscriptions.is_empty() {
        return Vec::new();
    }
    committed_events
        .iter()
        .filter(|event| subscribed_event_visible(event, event_subscriptions, operation))
        .cloned()
        .collect()
}

/// Whether one committed Event is subscribed, Driver-visible and shown by this
/// pass's consent.
fn subscribed_event_visible(
    event: &Event,
    event_subscriptions: &[Kind],
    operation: &OperationContext,
) -> bool {
    event_subscriptions.contains(&event.event_type)
        && driver_visible_event(event)
        && consent_visible_event(operation, event)
}

/// The subscribed Events a pass forwards: those whose `seq` is in the sorted
/// `forwarded` pairs.
fn forwarded_event_rows(subscribed: &[Event], forwarded: &[ForwardedPair]) -> Vec<Event> {
    subscribed
        .iter()
        .filter(|event| {
            forwarded
                .binary_search_by_key(&event.seq, |pair| pair.0)
                .is_ok()
        })
        .cloned()
        .collect()
}

/// The segment the pass's Tick declares, or the refusal of a Timeline that
/// cannot take one more worst-case Tick.
///
/// A full segment is closed by the Tick itself, so a Timeline is refused only
/// when it cannot open another: the recorded dependency set then reserves one
/// full record (ADR-064 Revision 3, R3.10). The scheduled and authorized
/// admission paths, the human path and the local host's `observe` all read
/// the segment through this one check.
///
/// # Errors
/// Returns the store's error, mapped by `store`, when the segment cannot be
/// read, or the refusal, mapped by `declaration`.
fn next_segment_with<P, E>(
    port: &P,
    timeline: TimelineId,
    store: fn(pos_core::CoreError) -> E,
    declaration: fn(pos_core::FactualDependencyErrorV1) -> E,
) -> Result<pos_core::FactualSegmentBindingV1, E>
where
    P: pos_core::FactualPrefixReadPortV1 + ?Sized,
{
    port.next_factual_segment(timeline)
        .map_err(store)
        .and_then(|next| {
            next.declarable()
                .map_err(|refusal| declaration(refusal.into()))
        })
}

/// [`next_segment_with`] with the runtime errors.
///
/// # Errors
/// Returns the store's error when the segment cannot be read, or
/// [`RuntimeError::DependencyDeclaration`] for the refusal.
pub(crate) fn next_segment<P>(
    port: &P,
    timeline: TimelineId,
) -> Result<pos_core::FactualSegmentBindingV1, RuntimeError>
where
    P: pos_core::FactualPrefixReadPortV1 + ?Sized,
{
    next_segment_with(
        port,
        timeline,
        RuntimeError::Store,
        RuntimeError::DependencyDeclaration,
    )
}

/// Vet one Driver's output with the single chain every Driver output path
/// shares: the anchored non-participant pass, public cadence, live
/// stepping, and the participant-authorized pass (ADR-021 Revision 3
/// Decision 4, #484).
///
/// Host-owned Event types are rejected first. Every draft must then carry
/// an Event type its own Plugin owns, so a Driver can never emit another
/// Plugin's Event type on any path. Last, the Plugin's output-admission
/// declaration enforces its per-type and batch budgets.
fn validate_driver_output(entry: &PluginEntry, output: &StepOutput) -> Result<(), RuntimeError> {
    reject_host_owned_drafts(output)
        .and_then(|()| reject_unowned_plugin_drafts(output, &entry.owned_event_types))
        .and_then(|()| validate_plugin_output(entry, output.drafts()))
}

/// Consume a validated [`StepOutput`] into its drafts, in output order.
fn staged_drafts(output: StepOutput) -> Vec<EventDraft> {
    output
        .outputs
        .into_iter()
        .map(|declared| declared.draft)
        .collect()
}

/// Return the one-member Fork ancestry of a fixture Timeline with no parent.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn root_ancestry(timeline: TimelineId) -> Vec<TimelineMeta> {
    vec![TimelineMeta {
        id: timeline,
        ..TimelineMeta::root("root")
    }]
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_paths {
    use super::*;
    use crate::driver::{ObservationView, StepOutput, TimelineHistorySegment};
    use pos_core::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::{CanonicalBytes, Kind, SchemaVersion},
        ids::{EntityId, EventId, TimelineId},
        Event,
    };
    use std::sync::{Arc, Mutex};

    fn gated_registry() -> PluginRegistry {
        PluginRegistry::new().with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
    }

    struct RestoreDriver {
        committed: Arc<Mutex<bool>>,
    }

    impl Driver for RestoreDriver {
        fn name(&self) -> &'static str {
            "coverage-restore"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        fn commit_restore_from_history(&mut self) {
            *self
                .committed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    struct RestoreFailureDriver {
        aborts: Arc<Mutex<u32>>,
    }

    struct RecoveryVisibilityDriver {
        observed: Arc<Mutex<Vec<(String, bool)>>>,
    }

    impl Driver for RecoveryVisibilityDriver {
        fn name(&self) -> &'static str {
            "coverage-recovery-visibility"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        fn needs_recovery_payload(&self, _: &crate::driver::RecoveryEventHeader) -> bool {
            true
        }

        fn stage_restore_from_history(
            &mut self,
            evidence: &DriverRecoveryEvidence,
        ) -> Result<(), RuntimeError> {
            self.observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(evidence.events().iter().map(|event| {
                    (
                        event.header().event_type().as_str().to_owned(),
                        event.payload().is_some(),
                    )
                }));
            Ok(())
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    fn recovery_filters_geographic_events_before_driver_evidence() {
        let timeline = TimelineId::new();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(RecoveryVisibilityDriver {
            observed: Arc::clone(&observed),
        }));
        let event = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("ordinary.event"),
            payload: CanonicalBytes::from_static(b"ordinary"),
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
        let mut location = event.clone();
        location.event_type = Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE);
        location.seq = Seq::from_u64(2);
        let mut cell = event.clone();
        cell.event_type = Kind::new(pos_core::GEOGRAPHIC_CELL_EVENT_TYPE);
        cell.seq = Seq::from_u64(3);
        let mut marker = event.clone();
        marker.event_type = Kind::new(pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE);
        marker.seq = Seq::from_u64(4);
        let events = vec![event, location, cell, marker];
        registry.fold_events(timeline, &events);
        assert!(registry
            .restore_driver_state(
                &[TimelineHistorySegment::new(timeline, Seq::from_u64(4))],
                &events,
            )
            .is_ok());
        assert_eq!(
            observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            [("ordinary.event".to_owned(), true)]
        );
    }

    impl Driver for RestoreFailureDriver {
        fn name(&self) -> &'static str {
            "coverage-restore-failure"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        fn stage_restore_from_history(
            &mut self,
            _: &DriverRecoveryEvidence,
        ) -> Result<(), RuntimeError> {
            Err(RuntimeError::InvalidRecoveryEvidence {
                reason: "coverage restore failure",
            })
        }

        fn abort_restore_from_history(&mut self) {
            *self
                .aborts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    fn restore_with_history_commits_and_advances_driver_cursor() {
        let timeline = TimelineId::new();
        let committed = Arc::new(Mutex::new(false));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(RestoreDriver {
            committed: Arc::clone(&committed),
        }));
        assert!(registry
            .step_all(timeline, &root_ancestry(timeline))
            .is_ok());
        let event = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("coverage.restore"),
            payload: CanonicalBytes::from_static(b"history"),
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
        let result = registry.restore_driver_state(
            &[TimelineHistorySegment::new(timeline, Seq::from_u64(1))],
            &[event],
        );
        assert!(result.is_ok());
        assert!(*committed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
        assert!(registry
            .restore_driver_state(&[TimelineHistorySegment::new(timeline, Seq::ZERO)], &[],)
            .is_ok());
    }

    #[test]
    fn transaction_cleanup_ignores_unresolvable_staged_identifiers() {
        let id = PluginId::new();
        let mut registry = gated_registry();
        registry.pending_step = Some(PendingStep {
            timeline: TimelineId::new(),
            driver_ids: vec![id],
            cadence_updates: Vec::new(),
            event_cursors: Vec::new(),
            operation: OperationContext::Public,
            staged_drafts: Vec::new(),
            authorized: None,
            scheduled: None,
            forwarded: Vec::new(),
            factual: StagedFactual::default(),
        });
        registry.abort_step();

        registry.pending_step = Some(PendingStep {
            timeline: TimelineId::new(),
            driver_ids: vec![id],
            cadence_updates: vec![(id, 1)],
            event_cursors: vec![(id, Seq::ZERO)],
            operation: OperationContext::Public,
            staged_drafts: Vec::new(),
            authorized: None,
            scheduled: None,
            forwarded: Vec::new(),
            factual: StagedFactual::default(),
        });
        assert!(registry.commit_step_at(Seq::ZERO, 0).is_ok());
    }

    #[test]
    fn restore_failure_aborts_drivers_that_staged_before_the_failure() {
        let timeline = TimelineId::new();
        let aborts = Arc::new(Mutex::new(0));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(RestoreDriver {
            committed: Arc::new(Mutex::new(false)),
        }));
        registry.register_test_driver(Box::new(RestoreFailureDriver {
            aborts: Arc::clone(&aborts),
        }));

        assert!(matches!(
            registry
                .restore_driver_state(&[TimelineHistorySegment::new(timeline, Seq::ZERO)], &[],),
            Err(RuntimeError::InvalidRecoveryEvidence { .. })
        ));
        assert_eq!(
            *aborts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            1
        );
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_entrypoints {
    use super::*;
    use crate::driver::{Driver, ObservationView, StepOutput, TimelineHistorySegment};
    use pos_core::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::{CanonicalBytes, Event, EventDraft, Kind, SchemaVersion},
        ids::{EntityId, EventId, TimelineId},
        output_policy::{
            OutputAuthorityV1, OutputDeclarationV1, OutputFidelityV1, OutputPolicyInputV1,
            OutputPolicyV1,
        },
        ConsentAuthority, ConsentGrantPolicyV1, ExecutableBudgetPolicyInputV1,
        ExecutableBudgetPolicyV1, FidelityBudgetV1, PluginCpuReservationV1, WorkloadProfileV1,
    };
    use std::sync::Arc;

    fn gated_registry() -> PluginRegistry {
        PluginRegistry::new().with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
    }

    fn register_output_driver(
        registry: &mut PluginRegistry,
        event_type: &str,
        driver: Box<dyn Driver>,
    ) {
        let plugin_id = pos_core::PluginId::new();
        let budget = ExecutableBudgetPolicyV1::new(ExecutableBudgetPolicyInputV1 {
            revision: 1,
            workload_profile: WorkloadProfileV1::Interactive,
            cut_budget_family: 0,
            max_event_bytes: 4_096,
            fidelity_budgets: [
                FidelityBudgetV1 {
                    level: 0,
                    max_events: 1_000,
                    max_bytes: 64 * 1024 * 1024,
                    max_cpu_us: 500_000,
                    shared_host_cpu_reservation_us: 0,
                },
                FidelityBudgetV1 {
                    level: 1,
                    max_events: 1_000,
                    max_bytes: 64 * 1024 * 1024,
                    max_cpu_us: 250_000,
                    shared_host_cpu_reservation_us: 0,
                },
                FidelityBudgetV1 {
                    level: 2,
                    max_events: 1_000,
                    max_bytes: 16 * 1024 * 1024,
                    max_cpu_us: 50_000,
                    shared_host_cpu_reservation_us: 0,
                },
            ],
            plugin_cpu_reservations: vec![PluginCpuReservationV1 {
                plugin_id,
                cpu_reservations_us: [10; 3],
            }],
            accounting_semantics: 0,
            worldcut_meter: pos_core::WorldCutMeterIdentityV1::NotInstalled,
            max_pass_wall_duration_us: 1_000,
        })
        .unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("invalid output budget: {error:?}")))
        });
        let declaration = OutputDeclarationV1::new(
            event_type.to_owned(),
            OutputAuthorityV1::Authoritative,
            OutputFidelityV1::L0,
            4_096,
            None,
            None,
        )
        .unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("invalid output declaration: {error:?}")))
        });
        let policy = OutputPolicyV1::new(OutputPolicyInputV1 {
            plugin_id,
            plugin_version: "test".to_owned(),
            implementation_hash: Hash::from_bytes([0x42; 32]),
            base_configuration_digest: Hash::from_bytes([0x43; 32]),
            executable_profile_hash: budget.digest(),
            retention_policy_hash: Hash::from_bytes([0x44; 32]),
            policy_revision: 1,
            output_declarations: vec![declaration],
        })
        .unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("invalid output policy: {error:?}")))
        });
        registry
            .register_test_driver_with_output_policy(plugin_id, "test", policy, budget, driver)
            .unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "failed to register output driver: {error:?}"
                )))
            });
    }

    struct NoopDriver;

    impl Driver for NoopDriver {
        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::new(vec![EventDraft::new(
                EntityId::new(),
                Kind::new("coverage.public.tick"),
                CanonicalBytes::from_static(b"coverage"),
            )]))
        }

        fn name(&self) -> &'static str {
            "coverage-registry-driver"
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    struct CommitTrackingDriver {
        committed: std::sync::Arc<std::sync::Mutex<bool>>,
    }

    impl Driver for CommitTrackingDriver {
        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        fn name(&self) -> &'static str {
            "coverage-commit-tracking-driver"
        }

        fn commit_restore_from_history(&mut self) {
            *self
                .committed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    fn restore_and_cadence_entrypoints_update_driver_state() {
        let mut registry = gated_registry();
        register_output_driver(&mut registry, "coverage.public.tick", Box::new(NoopDriver));
        let timeline = TimelineId::new();
        let restore_event = event("coverage.restore", 1);
        assert!(registry
            .restore_driver_state(
                &[TimelineHistorySegment::new(timeline, Seq::from_u64(1))],
                &[restore_event],
            )
            .is_ok());
        assert!(registry
            .tick_cadenced(timeline, &root_ancestry(timeline), u128::MAX)
            .is_ok_and(|drafts| drafts.len() == 1));
    }

    #[test]
    fn restore_commit_and_cursor_paths_are_exercised_at_a_public_seam() {
        let committed = std::sync::Arc::new(std::sync::Mutex::new(false));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(CommitTrackingDriver {
            committed: std::sync::Arc::clone(&committed),
        }));
        let timeline = TimelineId::new();
        assert!(registry
            .step_all(timeline, &root_ancestry(timeline))
            .is_ok());
        let restore_event = event("coverage.restore.commit", 1);
        assert!(registry
            .restore_driver_state(
                &[TimelineHistorySegment::new(timeline, Seq::from_u64(1))],
                &[restore_event],
            )
            .is_ok());
        assert!(*committed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }

    #[test]
    fn public_entrypoints_fail_closed_when_the_consent_gate_is_unbound() {
        let timeline = TimelineId::new();
        assert!(matches!(
            PluginRegistry::new()
                .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
                .without_consent_gate()
                .tick_cadenced(timeline, &root_ancestry(timeline), 0),
            Err(RuntimeError::ConsentOperationUnavailable)
        ));
        assert!(matches!(
            PluginRegistry::new()
                .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
                .without_consent_gate()
                .step_all(timeline, &root_ancestry(timeline)),
            Err(RuntimeError::ConsentOperationUnavailable)
        ));
    }

    fn event(event_type: &str, seq: u64) -> Event {
        Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new(event_type),
            payload: CanonicalBytes::from_static(b"coverage"),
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

    #[test]
    fn authorized_projection_public_and_protected_evidence_paths_are_explicit() {
        let timeline = TimelineId::new();
        assert!(matches!(
            PluginRegistry::new().into_authorized_projections(timeline, Seq::ZERO, 0, None, None,),
            Err(RuntimeError::ConsentOperationUnavailable)
        ));
        assert!(PluginRegistry::new()
            .into_authorized_projections(timeline, Seq::ZERO, 0, None, Some(&[]))
            .is_ok());

        for protected_type in [
            "consent.granted.v1",
            pos_core::GEOGRAPHIC_EVENT_TYPE,
            "persona.profile.v1",
            "timeline.fork.created.v1",
            "retention.policy.v1",
        ] {
            assert!(matches!(
                PluginRegistry::new().into_authorized_projections(
                    timeline,
                    Seq::from_u64(1),
                    0,
                    None,
                    Some(&[event(protected_type, 1)]),
                ),
                Err(RuntimeError::ConsentOperationUnavailable)
            ));
        }

        let subject = EntityId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let token = authority.record_grant_on_timeline(
            timeline,
            &ConsentGrantPolicyV1 {
                subject_id: subject,
                grantee_id: EntityId::new(),
                purpose_digest: [0; 32],
                modalities: 0,
                min_geo_resolution: 0,
                fork_permitted: false,
                export_permitted: false,
                retention_days: 0,
                expiry_secs: 0,
                grant_seq: 1,
            },
        );
        assert!(PluginRegistry::new()
            .with_consent_authority(authority)
            .into_authorized_projections(timeline, Seq::ZERO, 0, Some(&token), None)
            .is_ok());
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    mod marker_driver {
        use super::*;
        use std::sync::{Arc, Mutex};

        pub(super) struct DriverImpl {
            pub(super) observed: Arc<Mutex<Vec<String>>>,
        }

        impl Driver for DriverImpl {
            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::empty())
            }

            fn name(&self) -> &'static str {
                "coverage-visibility-driver"
            }

            fn needs_recovery_payload(&self, _: &crate::driver::RecoveryEventHeader) -> bool {
                true
            }

            fn stage_restore_from_history(
                &mut self,
                evidence: &crate::driver::DriverRecoveryEvidence,
            ) -> Result<(), RuntimeError> {
                self.observed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(
                        evidence
                            .events()
                            .iter()
                            .map(|event| event.header().event_type().as_str().to_owned()),
                    );
                Ok(())
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }
    }

    #[test]
    fn public_recovery_seam_hides_host_control_markers() {
        let timeline = TimelineId::new();
        let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(marker_driver::DriverImpl {
            observed: std::sync::Arc::clone(&observed),
        }));
        let events = vec![
            event("ordinary.event", 1),
            event(pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE, 2),
        ];

        registry.fold_events(timeline, &events);
        assert!(registry
            .restore_driver_state(
                &[TimelineHistorySegment::new(timeline, Seq::from_u64(2))],
                &events,
            )
            .is_ok());
        assert_eq!(
            *observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec!["ordinary.event".to_owned()]
        );
    }
}

fn validate_recovery_evidence(
    timeline_segments: &[TimelineHistorySegment],
    events: &[Event],
) -> Result<(), RuntimeError> {
    let unique = timeline_segments
        .iter()
        .enumerate()
        .all(|(index, segment)| {
            !timeline_segments[..index]
                .iter()
                .any(|prior| prior.timeline_id() == segment.timeline_id())
        });
    let ordered = timeline_segments
        .windows(2)
        .all(|pair| pair[0].through() <= pair[1].through());
    let Some(last_segment) = timeline_segments.last() else {
        return Err(RuntimeError::InvalidRecoveryEvidence {
            reason: "Timeline ancestry is empty",
        });
    };
    if !unique || !ordered {
        return Err(RuntimeError::InvalidRecoveryEvidence {
            reason: "Timeline ancestry is duplicate or unordered",
        });
    }
    let expected_through = last_segment.through();
    if events.is_empty() && expected_through == Seq::ZERO {
        return Ok(());
    }
    if events.first().map_or(Seq::ZERO, |event| event.seq) != Seq::from_u64(1) {
        return Err(RuntimeError::InvalidRecoveryEvidence {
            reason: "source Events must begin at sequence 1",
        });
    }
    for pair in events.windows(2) {
        if pair[1].seq != Seq::from_u64(pair[0].seq.as_u64().saturating_add(1)) {
            return Err(RuntimeError::InvalidRecoveryEvidence {
                reason: "source Events must be contiguous",
            });
        }
    }
    if events.last().map_or(Seq::ZERO, |event| event.seq) != expected_through {
        return Err(RuntimeError::InvalidRecoveryEvidence {
            reason: "source Events must reach the final Timeline bound",
        });
    }
    Ok(())
}

fn reject_host_owned_drafts(output: &StepOutput) -> Result<(), RuntimeError> {
    output
        .drafts()
        .find_map(host_owned_draft_error)
        .map_or(Ok(()), Err)
}

/// The closed error for a draft of a host-owned Event type, if it is one.
fn host_owned_draft_error(draft: &EventDraft) -> Option<RuntimeError> {
    let kind = draft.event_type.as_str();
    let owned = || kind.to_owned();
    if pos_core::is_consent_event_type(&draft.event_type)
        || kind == pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE
    {
        Some(RuntimeError::ConsentDraft {
            event_type: owned(),
        })
    } else if pos_core::is_geographic_event_type(&draft.event_type) {
        Some(RuntimeError::GeographicDraft {
            event_type: owned(),
        })
    } else if is_reserved_host_draft_type(kind) {
        Some(RuntimeError::ReservedHostDraft {
            event_type: owned(),
        })
    } else {
        None
    }
}

/// Host-owned types refused in both Plugin ownership and drafts (ADR-119
/// section 4.7 and ADR-024 revision 3 C1).
const RESTRICTED_HOST_EVENT_TYPES_V1: [&str; 3] = [
    pos_core::COMPOSITION_FALLBACK_DECLARED_EVENT_TYPE_V1,
    pos_core::COMPOSITION_FALLBACK_ACTIVATED_EVENT_TYPE_V1,
    pos_crypto::subject_data::SUBJECT_DATA_EVENT_TYPE,
];

/// Whether no Plugin may draft `kind`: the ADR-061 release activation type
/// and the shared host-owned types.
fn is_reserved_host_draft_type(kind: &str) -> bool {
    kind == crate::community_plugin_host::PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1
        || RESTRICTED_HOST_EVENT_TYPES_V1.contains(&kind)
}

/// Whether `kind` is one of the shared types no Plugin may own.
fn is_restricted_host_kind(kind: &Kind) -> bool {
    let kind = kind.as_str();
    RESTRICTED_HOST_EVENT_TYPES_V1.contains(&kind)
}

/// One reserved-ownership rule: which types are reserved, and the closed
/// error for a Plugin that claims one, from its name and the type.
type ReservedOwnershipV1 = (fn(&Kind) -> bool, fn(String, String) -> RuntimeError);

/// The reserved-ownership rules, checked in order over every owned type.
const RESERVED_OWNERSHIP_V1: [ReservedOwnershipV1; 3] = [
    (pos_core::is_geographic_event_type, reserved_geographic),
    (pos_core::is_consent_event_type, reserved_consent),
    (is_restricted_host_kind, reserved_host),
];

const fn reserved_geographic(name: String, event_type: String) -> RuntimeError {
    RuntimeError::ReservedGeographicEventType { name, event_type }
}

const fn reserved_consent(name: String, event_type: String) -> RuntimeError {
    RuntimeError::ReservedConsentEventType { name, event_type }
}

const fn reserved_host(name: String, event_type: String) -> RuntimeError {
    RuntimeError::ReservedHostEventType { name, event_type }
}

/// The error of the first owned type `rule` reserves, if any.
fn reserved_ownership_error(
    name: &str,
    owned: &[Kind],
    &(reserved, error): &ReservedOwnershipV1,
) -> Option<RuntimeError> {
    owned
        .iter()
        .find(|kind| reserved(kind))
        .map(|kind| error(name.to_owned(), kind.as_str().to_owned()))
}

fn reject_unowned_plugin_drafts(
    output: &StepOutput,
    owned_event_types: &[Kind],
) -> Result<(), RuntimeError> {
    if output
        .drafts()
        .all(|draft| owned_event_types.contains(&draft.event_type))
    {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

/// The closed authority error for an input whose source is not authorized.
const fn unauthorized() -> RuntimeError {
    RuntimeError::Authority(pos_core::AuthorityErrorV1::UnauthorizedSource)
}

/// Enforce the Plugin's output-admission budgets on drafts that already
/// passed the ownership check in [`validate_driver_output`].
///
/// Every registration path either binds an output-admission declaration
/// whose declared Event types equal the Plugin's owned types, or registers
/// an entry that owns no Event type and has no declaration. An entry without
/// a declaration therefore reaches this check only with an empty batch.
fn validate_plugin_output<'a>(
    entry: &PluginEntry,
    drafts: impl IntoIterator<Item = &'a EventDraft>,
) -> Result<(), RuntimeError> {
    entry.output_admission.as_ref().map_or(Ok(()), |admission| {
        admission.validate_batch(drafts).map_err(Into::into)
    })
}

fn reset_admission_usage(entry: &PluginEntry) {
    if let Some(admission) = entry.output_admission.as_ref() {
        admission.reset_usage();
    }
}

fn commit_driver_entry(entry: &mut PluginEntry) -> Option<String> {
    reset_admission_usage(entry);
    let driver = entry.driver.as_mut()?;
    let name = driver.name().to_owned();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driver.commit_step()))
        .is_err()
        .then_some(name)
}

fn invoke_driver(
    driver: &mut dyn Driver,
    timeline: pos_core::ids::TimelineId,
    observations: crate::driver::ObservationView<'_>,
) -> Result<StepOutput, RuntimeError> {
    let name = driver.name().to_owned();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        driver.step(timeline, observations)
    }))
    .map_err(|_| RuntimeError::DriverPanicked { name })?
}

/// A registered plugin entry.
struct PluginEntry {
    name: String,
    version: String,
    owned_event_types: Vec<Kind>,
    /// Whether the entry was registered from a Plugin, so an ADR-041 room
    /// may name it; an entry `register_driver` added has no Plugin.
    from_plugin: bool,
    driver: Option<Box<dyn Driver>>,
    approver: Option<Box<dyn ActionApprover>>,
    last_tick: Option<u128>,
    event_cursor: Seq,
    registration: Option<PluginRegistrationV1>,
    output_admission: Option<OutputAdmissionV1>,
    manifest_slot: Option<ManifestSlotV1>,
    event_observation: DriverEventObservation,
    /// What the registry retains of the Driver between passes.
    pass_state: PassState,
    /// Where the Driver's next step node finds its previous step node
    /// (R3.4.2(c), R3.8.1).
    chain: StepChainV1,
}

/// The consumed-history node a Driver's next recorded step must declare.
#[derive(Clone, Debug, Eq, PartialEq)]
enum HistoryInputV1 {
    /// No Event was consumed outside a recorded step.
    None,
    /// A node over the consumed Events, identified by its content digest,
    /// that the Driver's next step node must record.
    Pending { content: Hash },
    /// A node with this content digest that an earlier Tick of this runtime
    /// recorded; the Driver's next step node declares it.
    Recorded {
        content: Hash,
        node: FactualPriorNodeV1,
    },
}

impl HistoryInputV1 {
    /// The content digest the next history node chains onto: the zero digest
    /// when there is none.
    const fn content(&self) -> Hash {
        match self {
            Self::None => Hash::zero(),
            Self::Pending { content } | Self::Recorded { content, .. } => *content,
        }
    }

    /// The content digest of the node the next step node must record.
    const fn pending_content(&self) -> Option<pos_core::Hash> {
        match self {
            Self::Pending { content } => Some(*content),
            Self::None | Self::Recorded { .. } => None,
        }
    }
}

/// Where a Driver's next step node finds its previous step node (R3.4.2(c)).
#[derive(Clone, Debug, Eq, PartialEq)]
enum StepChainV1 {
    /// The edge resolves through `last_step_node` against the committed
    /// prefix: after registration and after a restore.
    Lookup,
    /// This runtime committed the Driver's latest step node.
    Recorded { node: FactualPriorNodeV1 },
}

/// The prefix a Fork pass gives a verified-prefix Driver as its recovery
/// evidence: the Fork's inherited Events, ending at the parent cut. The pass's
/// committed Events continue past it with the provisional window.
#[derive(Clone, Copy)]
struct ForkEvidence<'a> {
    prefix: &'a [Event],
    parent_cut_seq: Seq,
}

impl<'a> ForkEvidence<'a> {
    /// The Events to validate and the `Seq` they must end at: a Fork pass's
    /// prefix, or else the whole committed list through `observed_through`.
    fn or_committed(
        fork: Option<Self>,
        committed: &'a [Event],
        observed_through: Seq,
    ) -> (&'a [Event], Seq) {
        fork.map_or((committed, observed_through), |evidence| {
            (evidence.prefix, evidence.parent_cut_seq)
        })
    }
}

/// The Events one Driver step sees: the committed prefix the host filters and
/// the pairs the pass forwards to the Driver.
#[derive(Clone, Copy)]
struct DriverEvents<'a> {
    committed: &'a [Event],
    forwarded: &'a [ForwardedPair],
    interventions: &'a [InterventionInputV1],
    fork_evidence: Option<ForkEvidence<'a>>,
}

/// The committed prefix of an anchored pass and the Interventions delivered
/// to its Drivers.
#[derive(Clone, Copy)]
struct PassInputs<'a> {
    events: &'a [Event],
    interventions: &'a [InterventionInputV1],
    fork_evidence: Option<ForkEvidence<'a>>,
}

impl<'a> PassInputs<'a> {
    /// A pass over `events` that delivers no Intervention.
    const fn committed(events: &'a [Event]) -> Self {
        Self {
            events,
            interventions: &[],
            fork_evidence: None,
        }
    }
}

/// What the registry retains of one Driver between factual passes.
struct PassState {
    /// The Driver's owner ID in a factual Tick (ADR-064 Revision 3, R3.2.4),
    /// derived once at registration.
    owner_id: FactualOwnerIdV1,
    /// The payload hash and Event type of every Event forwarded to the Driver
    /// since its last recorded step node (R3.4.8). An ingress node's schema ID
    /// is a function of the Event type (R3.3.2, R3.4.4).
    carried: CarriedSet,
    /// The consumed history the Driver's next recorded step node must cover
    /// (R3.4.10).
    history: HistoryInputV1,
}

impl PassState {
    /// The state of a new entry: nothing carried and no history.
    const fn new(owner_id: FactualOwnerIdV1) -> Self {
        Self {
            owner_id,
            carried: BTreeMap::new(),
            history: HistoryInputV1::None,
        }
    }
}

/// One Driver's Event-observation declarations, captured once at
/// registration (ADR-021 Revision 4 Decision 1).
///
/// The host reads only this snapshot for Event delivery, consent filtering,
/// the Event cursor rule and, for its model closure, the composition's models.
/// A later change in the Driver's answers has no effect and never fails a pass.
/// An entry without a Driver holds the empty default.
#[derive(Default)]
struct DriverEventObservation {
    event_subscriptions: Vec<Kind>,
    verified_prefix_required: bool,
    intervention_targets: Vec<InterventionTargetV1>,
    model_closure: Option<ModelClosureV1>,
}

impl DriverEventObservation {
    /// Capture the declarations of `driver`, if any.
    ///
    /// # Errors
    /// Returns [`PluginCompositionErrorV1::CursorSubscriptionToConsentSensitiveType`]
    /// for a Driver that does not read the full verified prefix but
    /// subscribes to a consent-sensitive type.
    fn capture(driver: Option<&dyn Driver>) -> Result<Self, PluginCompositionErrorV1> {
        driver.map_or_else(|| Ok(Self::default()), Self::capture_driver)
    }

    fn capture_driver(driver: &dyn Driver) -> Result<Self, PluginCompositionErrorV1> {
        let observation = Self {
            event_subscriptions: driver.event_subscriptions().to_vec(),
            verified_prefix_required: driver.requires_verified_event_prefix(),
            intervention_targets: driver.intervention_targets(),
            model_closure: driver.model_closure(),
        };
        observation
            .cursor_subscription_to_consent_sensitive_type()
            .or_else(|| invalid_intervention_targets(&observation.intervention_targets))
            .map_or_else(|| Ok(observation), Err)
    }

    fn declared(&self) -> DeclaredDriverObservationV1 {
        DeclaredDriverObservationV1 {
            verified_prefix_required: self.verified_prefix_required,
            event_subscriptions: self.event_subscriptions.clone(),
        }
    }

    /// The `interventions` this Driver declared a target for, in plan order.
    fn delivered(&self, interventions: &[InterventionInputV1]) -> Vec<InterventionInputV1> {
        interventions
            .iter()
            .filter(|intervention| {
                self.intervention_targets.iter().any(|target| {
                    target.matches(intervention.target_schema_id(), intervention.target_field())
                })
            })
            .cloned()
            .collect()
    }

    /// The first consent-sensitive subscription of a cursor-based Driver.
    fn cursor_subscription_to_consent_sensitive_type(&self) -> Option<PluginCompositionErrorV1> {
        let cursor = !self.verified_prefix_required;
        self.event_subscriptions
            .iter()
            .find(|event_type| cursor && pos_core::is_consent_sensitive_event_type(event_type))
            .map(cursor_subscription_error)
    }
}

/// The closed composition error for a malformed, oversized or duplicate target set.
fn invalid_intervention_targets(
    targets: &[InterventionTargetV1],
) -> Option<PluginCompositionErrorV1> {
    let invalid = targets.len() > MAX_INTERVENTION_TARGETS_V1
        || targets.iter().any(target_is_malformed)
        || has_duplicate_target(targets);
    invalid.then_some(PluginCompositionErrorV1::InvalidInterventionTargets)
}

fn target_is_malformed(target: &InterventionTargetV1) -> bool {
    let field = &target.target_field;
    target.target_schema_id == 0
        || field.is_empty()
        || field.len() > MAX_INTERVENTION_TARGET_FIELD_BYTES_V1
        || field.chars().any(char::is_control)
}

fn has_duplicate_target(targets: &[InterventionTargetV1]) -> bool {
    targets
        .iter()
        .enumerate()
        .any(|(index, target)| targets[..index].contains(target))
}

/// The closed composition error for a consent-sensitive cursor subscription.
fn cursor_subscription_error(event_type: &Kind) -> PluginCompositionErrorV1 {
    PluginCompositionErrorV1::CursorSubscriptionToConsentSensitiveType {
        event_type: event_type.as_str().to_owned(),
    }
}

#[cfg(any(test, feature = "test-support"))]
struct GeneratedDriverPlugin {
    id: PluginId,
    name: &'static str,
}

#[cfg(any(test, feature = "test-support"))]
impl Plugin for GeneratedDriverPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn capability(&self) -> Capability {
        Capability::default()
    }
}

struct RegistrationOptions {
    registration: Option<PluginRegistrationV1>,
    output_admission: Option<OutputAdmissionV1>,
    reducer_slot: ReducerSlotV1,
    manifest_slot: Option<ManifestSlotV1>,
}

/// How a registered reducer is keyed in the projection registry.
#[derive(Clone, Copy)]
enum ReducerSlotV1 {
    /// Name-keyed slot used by plain generated fixtures.
    #[cfg(any(test, feature = "test-support"))]
    ByName,
    /// Slot keyed by the registering `PluginId`, so same-name reducers coexist.
    ByPluginId,
}

const fn plugin_name(entry: &PluginEntry) -> &str {
    entry.name.as_str()
}

// The BLAKE3 digest of the `EPF1` a closure retains. `None` without a closure or with an empty
// (Generated) member.
fn retained_execution_profile_digest(entry: &PluginEntry) -> Option<Hash> {
    let closure = entry.output_admission.as_ref();
    let closure = closure.and_then(OutputAdmissionV1::closure);
    let profile = closure.map(OutputPolicyClosureV1::execution_profile_artifact);
    let profile = profile.filter(|bytes| !bytes.is_empty());
    profile.map(|bytes| Hash::from_bytes(*blake3::hash(bytes).as_bytes()))
}

// The first field in which a registration differs from a required Plugin.
fn mismatched_pin_field(
    entry: &PluginEntry,
    pin: &PluginPinV1,
    expected: &RequiredPluginV1,
) -> Option<PluginPinFieldV1> {
    if entry.version != expected.version() {
        Some(PluginPinFieldV1::Version)
    } else if pin.configuration_digest() != expected.pin().configuration_digest() {
        Some(PluginPinFieldV1::ConfigurationDigest)
    } else if pin.implementation_kind() != expected.pin().implementation_kind() {
        Some(PluginPinFieldV1::ImplementationKind)
    } else if pin.isolation() != expected.pin().isolation() {
        Some(PluginPinFieldV1::Isolation)
    } else if pin.roles() != expected.pin().roles() {
        Some(PluginPinFieldV1::Roles)
    } else if retained_execution_profile_digest(entry) != expected.execution_profile_digest() {
        Some(PluginPinFieldV1::ExecutionProfile)
    } else {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
fn plugin_ownership_row(entry: &PluginEntry) -> (Vec<String>, Option<Vec<u8>>) {
    let owned = entry.owned_event_types.iter().map(Kind::as_str);
    let mut owned_event_types: Vec<String> = owned.map(str::to_owned).collect();
    owned_event_types.sort_unstable();
    let admission = entry.output_admission.as_ref();
    let closure = admission.and_then(OutputAdmissionV1::closure);
    let closure_bytes = closure.map(OutputPolicyClosureV1::to_canonical_bytes);
    (owned_event_types, closure_bytes)
}

struct PendingStep {
    timeline: pos_core::ids::TimelineId,
    driver_ids: Vec<PluginId>,
    cadence_updates: Vec<(PluginId, u128)>,
    event_cursors: Vec<(PluginId, Seq)>,
    operation: OperationContext,
    staged_drafts: Vec<EventDraft>,
    authorized: Option<AuthorizedPendingStep>,
    /// Shared base cut and snapshot digest of an anchored scheduled pass.
    scheduled: Option<(Seq, Hash)>,
    /// The `(seq, payload_hash)` pairs each stepped Driver was forwarded, in
    /// `driver_ids` order (R3.4.7). A commit that records no Tick appends them
    /// to the Drivers' carried sets.
    forwarded: Vec<Vec<ForwardedPair>>,
    /// What the factual Tick declaration of the pass is built from (R3.8.1).
    factual: StagedFactual,
}

/// Participant-authorized views of one staged scheduled pass.
///
/// The observations are retained in host schedule order so admission can
/// revalidate each one against current authority; the base cut and the
/// digest binding every Driver's authorized view enter the admission basis.
struct AuthorizedPendingStep {
    observations: Vec<AuthorizedObservationV1>,
    observed_through: Seq,
    view_digest: Hash,
}

/// Explicit host operation authorization for a Driver Tick or projection read.
///
/// `Public` is deliberately explicit at every host call site. `Protected` is
/// only usable when it carries a capability issued by the authority bound to
/// this registry.
#[derive(Clone)]
pub enum OperationContext {
    Public,
    Protected {
        token: ConsentCapabilityToken,
        now_secs: u64,
    },
}

#[derive(Clone, Copy)]
enum AnchoredSelection {
    All,
    Cadenced { now_ns: u128 },
}

/// Driver name reported when a pass exceeds the host Tick draft budget.
const HOST_TICK_BUDGET_DRIVER: &str = "host-tick-budget";

type AnchoredSelectionResult = (Vec<PluginId>, Vec<(PluginId, u128)>, Vec<ProjectionKey>);

/// The central plugin registry.
///
/// Plugins register here; the registry wires their components into the
/// appropriate sub-registries. Iteration order (`step_all`, `plugin_names`) is
/// guaranteed to match registration order.
pub struct PluginRegistry {
    /// `IndexMap` preserves insertion order — `step_all` / `plugin_names` are stable.
    plugins: IndexMap<PluginId, PluginEntry>,
    manifest_batch: Option<ManifestAdmissionCatalogV1>,
    manifest_identity: Arc<()>,
    manifest_owner_admission_verifier: Option<Box<dyn ManifestOwnerAdmissionVerifierV1>>,
    local_cut_owner_verifier: Option<Box<dyn LocalCutOwnerVerifierV1>>,
    registration_revision: u64,
    local_adapters: Vec<adapter::RegisteredLocalAdapterV1>,
    approver_map: IndexMap<Kind, PluginId>,
    pub schemas: SchemaRegistry,
    projections: ProjectionRegistry,
    pending_step: Option<PendingStep>,
    /// Composition-time scheduled observation profile of each Driver.
    scheduled_profiles: profile_composition::ScheduledBindings,
    /// Scheduled pass whose admission outcome is unknown; only an exact
    /// retry of its retained basis or an explicit abort may resolve it. Boxed
    /// so the rarely used retained basis does not enlarge every registry.
    in_doubt_admission: Option<Box<scheduled_admission::InDoubtAdmission>>,
    run_mode: RunMode,
    composition_mode: PluginExecutionModeV1,
    resource_limit: Option<u64>,
    poisoned_driver: Option<String>,
    restored_binding: Option<(TimelineId, Seq)>,
    consent_gate: Option<Arc<dyn ConsentGate>>,
    erasure_gate: Option<Arc<dyn ErasureGate>>,
    /// Whether the current gate was supplied by the host composition root.
    /// The constructor's fail-closed gate can be replaced exactly once.
    erasure_gate_bound: bool,
}

impl PluginRegistry {
    /// Fix the complete owner-supplied PluginId/slot batch before registration.
    ///
    /// This records a structural candidate only. It does not authenticate an
    /// owner transaction or make the batch eligible for a `WorldCut` claim.
    ///
    /// # Errors
    /// Rejects a reused or nonempty registry, nonlocal mode, or empty batch.
    pub fn prepare_manifest_registration(
        &mut self,
        batch: ManifestAdmissionCatalogV1,
    ) -> Result<(), ManifestRegistrationErrorV1> {
        if !self.plugins.is_empty()
            || self.run_mode != RunMode::Live
            || self.composition_mode != PluginExecutionModeV1::Local
        {
            return Err(ManifestRegistrationErrorV1::RegistryState);
        }
        if self.manifest_batch.is_some() {
            return Err(ManifestRegistrationErrorV1::BatchState);
        }
        if batch.as_input().rows.is_empty() {
            return Err(ManifestRegistrationErrorV1::EmptyBatch);
        }
        self.manifest_batch = Some(batch);
        Ok(())
    }

    /// Verify the complete pre-registered batch against actual `PluginId` keys.
    ///
    /// # Errors
    /// Rejects any missing, extra, changed, unpinned or unverified Plugin.
    pub fn admit_complete_manifest_registration(
        &self,
    ) -> Result<AdmittedCompositionV1, ManifestRegistrationErrorV1> {
        let batch = self
            .manifest_batch
            .as_ref()
            .ok_or(ManifestRegistrationErrorV1::BatchState)?;
        self.validate_complete_manifest_batch(batch)?;
        self.admitted_composition_for(batch.clone())
    }

    /// Bind a validated complete catalog to this registry's current identity
    /// and its derived local adapter admission.
    fn admitted_composition_for(
        &self,
        catalog: ManifestAdmissionCatalogV1,
    ) -> Result<AdmittedCompositionV1, ManifestRegistrationErrorV1> {
        let adapter_admission = self
            .adapter_admission_for_catalog(&catalog)
            .map_err(|_| ManifestRegistrationErrorV1::IncompleteBatch)?;
        Ok(self.bind_admitted_composition(catalog, adapter_admission))
    }

    /// Bind a validated catalog and its adapter admission to this registry's
    /// current identity and registration revision.
    fn bind_admitted_composition(
        &self,
        catalog: ManifestAdmissionCatalogV1,
        adapter_admission: pos_core::AdapterAdmissionV1,
    ) -> AdmittedCompositionV1 {
        AdmittedCompositionV1 {
            registry_identity: Arc::clone(&self.manifest_identity),
            registration_revision: self.registration_revision,
            catalog,
            adapter_admission,
        }
    }

    /// Admit every Plugin already registered in this local registry.
    ///
    /// Unlike the installed-source path, this derives the complete catalog
    /// from the actual in-process entries and the host-authored slot each one
    /// was registered with via [`Self::register_local`]. It requires no EPF1 or
    /// deployment qualification. The returned capability is tied to this
    /// registry instance and expires after any registration change.
    ///
    /// Admission completes each Plugin's generated executable budget (ADR-088
    /// R3). Every local Plugin shares one execution profile, so every closure
    /// must reserve CPU for the whole composition: one row per registered
    /// Plugin, sorted by `PluginId`, each with that Plugin's own values. The
    /// registry re-derives each EBP1, the EOP1 that names it, the OPC1 closure
    /// and the native pin before it seals the batch, so EOP1 digests and pins
    /// read before admission are superseded. A failed admission changes
    /// nothing.
    ///
    /// # Errors
    /// Rejects an empty, replay, air-gapped, already sealed, unpinned,
    /// slotless, or incomplete registry, and a composition of more than 256
    /// Plugins, whose reservation table does not fit one EBP1.
    pub fn admit_local_manifest_registration(
        &mut self,
        owner_id: OwnerIdV1,
        configuration_generation: u64,
    ) -> Result<AdmittedCompositionV1, ManifestRegistrationErrorV1> {
        if self.run_mode != RunMode::Live || self.composition_mode != PluginExecutionModeV1::Local {
            return Err(ManifestRegistrationErrorV1::RegistryState);
        }
        if self.manifest_batch.is_some() {
            return Err(ManifestRegistrationErrorV1::BatchState);
        }
        if self.plugins.is_empty() {
            return Err(ManifestRegistrationErrorV1::EmptyBatch);
        }
        let owner_reference = pos_core::ArtifactRegistrationV1::owner_reference(&owner_id);
        let reservations = self.composition_cpu_reservations();
        let mut rows = Vec::with_capacity(self.plugins.len());
        let mut sealed = Vec::with_capacity(self.plugins.len());
        for (plugin_id, entry) in &self.plugins {
            // This requires the available native pin, so the local catalog
            // never contains an unpinned row.
            let (row, parts) = Self::sealed_local_entry(*plugin_id, entry, &reservations)?;
            rows.push(row);
            sealed.push(parts);
        }
        rows.sort_unstable_by(|left, right| left.stable_slot.cmp(&right.stable_slot));
        let catalog = ManifestAdmissionCatalogV1::new(ManifestAdmissionCatalogInputV1 {
            owner_id: *owner_reference.as_bytes(),
            configuration_generation,
            rows,
        })
        .map_err(|_| ManifestRegistrationErrorV1::IncompleteBatch)?;
        let adapter_admission = self
            .adapter_admission_for_catalog(&catalog)
            .map_err(|_| ManifestRegistrationErrorV1::IncompleteBatch)?;

        self.install_sealed_entries(sealed);
        self.registration_revision += 1;
        self.manifest_batch = Some(catalog.clone());
        Ok(self.bind_admitted_composition(catalog, adapter_admission))
    }

    /// The host-authored slot a local entry was registered with.
    fn local_entry_slot(
        plugin_id: PluginId,
        entry: &PluginEntry,
    ) -> Result<String, ManifestRegistrationErrorV1> {
        entry
            .manifest_slot
            .as_ref()
            .map(|slot| slot.as_str().to_owned())
            .ok_or_else(|| ManifestRegistrationErrorV1::MissingSlot {
                plugin_name: entry.name.clone(),
                plugin_id,
            })
    }

    /// The `(slot, PluginId)` pairs recorded by [`Self::register_local`], in
    /// slot order.
    ///
    /// The embedding application writes this list into its reproduction
    /// recipe so a later run can supply the same slots. Slots are declared
    /// only at registration, and a slot cannot be added, changed or exported
    /// later, so no extra or unrecorded slot can exist. Plugins added through
    /// the other `register_*` methods carry no slot and are omitted here; they
    /// make admission fail with `MissingSlot`, so record this list only for a
    /// registry built entirely with `register_local`.
    #[must_use]
    pub fn recorded_manifest_slots(&self) -> Vec<(ManifestSlotV1, PluginId)> {
        let mut recorded = Vec::with_capacity(self.plugins.len());
        for (plugin_id, entry) in &self.plugins {
            if let Some(slot) = &entry.manifest_slot {
                recorded.push((slot.clone(), *plugin_id));
            }
        }
        recorded.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        recorded
    }

    /// Revalidate the same static batch for a later owner generation.
    ///
    /// The native owner still authenticates the generation and performs its
    /// own CAS; this method only proves the registry's unchanged static facts.
    ///
    /// # Errors
    /// Rejects another owner or any static Plugin/slot/policy/closure change.
    pub fn revalidate_manifest_registration(
        &self,
        batch: ManifestAdmissionCatalogV1,
    ) -> Result<AdmittedCompositionV1, ManifestRegistrationErrorV1> {
        let original = self
            .manifest_batch
            .as_ref()
            .ok_or(ManifestRegistrationErrorV1::BatchState)?;
        if batch.as_input().owner_id != original.as_input().owner_id
            || batch.as_input().rows != original.as_input().rows
        {
            return Err(ManifestRegistrationErrorV1::IncompleteBatch);
        }
        self.validate_complete_manifest_batch(&batch)?;
        self.admitted_composition_for(batch)
    }

    /// Whether the capability belongs to this unmodified registry and the
    /// owner-authenticated configuration generation.
    ///
    /// The caller must obtain `owner_configuration_generation` from the
    /// actual owner transaction; this registry does not authenticate it.
    #[must_use]
    pub fn is_admitted_composition_current_for_generation(
        &self,
        admitted: &AdmittedCompositionV1,
        owner_configuration_generation: u64,
    ) -> bool {
        Arc::ptr_eq(&self.manifest_identity, &admitted.registry_identity)
            && self.registration_revision == admitted.registration_revision
            && admitted.catalog.as_input().configuration_generation
                == owner_configuration_generation
            && self.manifest_batch_is_current(admitted)
    }

    /// Whether the retained complete batch and its derived adapter admission
    /// still match an admitted composition.
    fn manifest_batch_is_current(&self, admitted: &AdmittedCompositionV1) -> bool {
        let batch_matches = self.manifest_batch.as_ref().is_some_and(|batch| {
            batch.as_input().owner_id == admitted.catalog.as_input().owner_id
                && batch.as_input().rows == admitted.catalog.as_input().rows
        });
        batch_matches
            && matches!(
                self.adapter_admission_for_catalog(&admitted.catalog),
                Ok(ref current) if current == &admitted.adapter_admission
            )
    }

    /// Extract exact EOP1/OPC1 bytes from the current complete owner capability.
    ///
    /// Every registry Plugin must still match the private capability. This
    /// includes reducer-only zero-output Plugins; WCS1 producer rows are not
    /// used to discover the returned set.
    ///
    /// # Errors
    /// Rejects a stale capability, incomplete registry, or unavailable exact
    /// EOP1/OPC1 native bytes.
    pub fn admitted_manifest_policy_sources(
        &self,
        admitted: &AdmittedCompositionV1,
    ) -> Result<Vec<AdmittedManifestPolicySourceV1>, ManifestRegistrationErrorV1> {
        let generation = admitted.catalog.as_input().configuration_generation;
        if !self.is_admitted_composition_current_for_generation(admitted, generation) {
            return Err(ManifestRegistrationErrorV1::IncompleteBatch);
        }
        self.policy_sources_for(&admitted.catalog)
    }

    /// Exact EOP1/OPC1 bytes for every row of a complete catalog, without the currentness check.
    ///
    /// Callers either checked an `AdmittedCompositionV1` first or pass the registry's own retained
    /// batch; the complete-batch check below still rejects any drift from the registered Plugins.
    fn policy_sources_for(
        &self,
        catalog: &ManifestAdmissionCatalogV1,
    ) -> Result<Vec<AdmittedManifestPolicySourceV1>, ManifestRegistrationErrorV1> {
        self.validate_complete_manifest_batch(catalog)?;
        let mut sources = Vec::with_capacity(catalog.as_input().rows.len());
        for row in &catalog.as_input().rows {
            let entry = self
                .plugins
                .get(&row.plugin_id)
                .ok_or(ManifestRegistrationErrorV1::IncompleteBatch)?;
            let admission = entry
                .output_admission
                .as_ref()
                .ok_or(ManifestRegistrationErrorV1::UnverifiedRegistration)?;
            let closure = admission
                .closure()
                .ok_or(ManifestRegistrationErrorV1::UnverifiedRegistration)?;
            let eop1_bytes = admission.policy().to_canonical_cbor();
            let opc1_bytes = closure.to_canonical_bytes();
            if admission.policy_digest() != row.eop1_native_digest
                || closure.manifest_closure_hash() != row.closure_hash
                || admission.policy().fields().plugin_id != row.plugin_id
                || admission.policy().fields().plugin_version != row.plugin_version
                || admission.policy().fields().implementation_hash != row.implementation_hash
            {
                return Err(ManifestRegistrationErrorV1::IncompleteBatch);
            }
            sources.push(AdmittedManifestPolicySourceV1::from_registry(
                row, eop1_bytes, opc1_bytes,
            ));
        }
        sources.sort_unstable_by_key(AdmittedManifestPolicySourceV1::plugin_id);
        Ok(sources)
    }

    /// Prepare and commit an admission while the private complete Plugin
    /// capability is still current.
    ///
    /// The request catalog and each supplied EOP1/OPC1 byte copy must match
    /// this registry's current `AdmittedCompositionV1`. This runtime owner
    /// hook validates every OPC1 member through
    /// `OutputPolicyClosureV1::from_manifest_canonical_bytes_v1` before the
    /// core owner derives the scope's member leaves from exactly those bytes:
    /// EOP1, EBP1 and RTP1 by their native decoders, CFG1 by its canonical
    /// framing, and the implementation artifact by its length and identity.
    /// An empty (Generated) EPF1 is accepted everywhere; a non-empty EPF1 is
    /// decoded natively on Linux and rejected as `InvalidBatch` on other
    /// hosts. Stores therefore never need the EPF1 decoder. The
    /// trusted owner verifier then checks the owner pre-state and complete
    /// Timeline scopes, verifies native policy semantics, classifies every
    /// scope member leaf, and signs each MSR1 before the store
    /// commits the complete batch with its generation CAS. An exact durable
    /// retry is resolved before this method consults the live registry or
    /// coordinator verifier.
    ///
    /// # Errors
    /// Returns `OwnerRejected` when no owner verifier is installed, the
    /// complete capability is stale, or the request catalog differs from the
    /// admitted catalog. Returns `InvalidBatch` when a policy copy names an
    /// unknown Plugin or its EOP1/OPC1 bytes differ from, or fail to decode
    /// as, the admitted sources.
    /// Forwards malformed requests, owner-verification failures, and atomic
    /// persistence conflicts from the core owner-admission boundary.
    pub fn commit_admitted_manifest_owner_admission_v1<
        S: ManifestOwnerAdmissionPersistencePortV1,
    >(
        &self,
        admitted: &AdmittedCompositionV1,
        request: ManifestOwnerAdmissionRequestV1,
        store: &mut S,
    ) -> Result<ManifestOwnerAdmissionCommitV1, ManifestOwnerAdmissionErrorV1> {
        if let Some(retry) = recover_manifest_owner_admission_retry_v1(&request, store)? {
            return Ok(retry);
        }
        let verifier = self
            .manifest_owner_admission_verifier
            .as_deref()
            .ok_or(ManifestOwnerAdmissionErrorV1::OwnerRejected)?;
        let sources = self
            .admitted_manifest_policy_sources(admitted)
            .map_err(|_| ManifestOwnerAdmissionErrorV1::OwnerRejected)?;
        if &request.catalog != admitted.catalog() {
            return Err(ManifestOwnerAdmissionErrorV1::OwnerRejected);
        }
        for timeline in &request.timelines {
            for copies in &timeline.policy_copies {
                let source = sources
                    .iter()
                    .find(|source| source.plugin_id() == copies.plugin_id)
                    .ok_or(ManifestOwnerAdmissionErrorV1::InvalidBatch)?;
                if copies.eop1_bytes.as_slice() != source.eop1_bytes()
                    || copies.opc1_bytes.as_slice() != source.opc1_bytes()
                {
                    return Err(ManifestOwnerAdmissionErrorV1::InvalidBatch);
                }
                if OutputPolicyClosureV1::from_manifest_canonical_bytes_v1(
                    &copies.opc1_bytes,
                    &copies.eop1_bytes,
                )
                .is_err()
                {
                    return Err(ManifestOwnerAdmissionErrorV1::InvalidBatch);
                }
            }
        }
        let owner_id = request.catalog.as_input().owner_id;
        let current_state = store.read_manifest_owner_state_v1(owner_id)?;
        let prepared =
            prepare_manifest_owner_admission_v1(request, verifier, current_state.as_ref())?;
        store.commit_manifest_owner_admission_v1(prepared)
    }

    /// Prepare and atomically commit an authenticated local cut through the
    /// registry-bound installed owner service.
    ///
    /// Recovery resolves an exact durable operation before this method inspects
    /// the live registry or asks the installed coordinator to sign again. The
    /// active complete #418 admission is loaded from the same store and must
    /// match this registry's still-current admitted composition.
    ///
    /// # Errors
    /// Returns `OwnerRejected` when the registry capability or installed owner
    /// service is unavailable or stale. Other errors preserve the closed
    /// local-cut persistence and structural boundary.
    pub fn commit_admitted_local_cut_owner_v1<
        S: ManifestOwnerAdmissionPersistencePortV1 + LocalCutOwnerPersistencePortV1,
    >(
        &self,
        admitted: &AdmittedCompositionV1,
        request: LocalCutOwnerRequestV1,
        store: &mut S,
    ) -> Result<LocalCutOwnerCommitV1, LocalCutOwnerErrorV1> {
        if let Some(retry) = recover_local_cut_owner_retry_v1(&request, store)? {
            return Ok(retry);
        }
        let owner_id = request.seal.as_input().owner_id;
        let admission_state = store
            .read_manifest_owner_state_v1(owner_id)?
            .ok_or(LocalCutOwnerErrorV1::OwnerRejected)?;
        if !self.is_admitted_composition_current_for_generation(
            admitted,
            request.seal.as_input().configuration_generation,
        ) || admitted.catalog().as_input().owner_id != owner_id
            || admission_state.configuration_generation
                != request.seal.as_input().configuration_generation
        {
            return Err(LocalCutOwnerErrorV1::OwnerRejected);
        }
        let mut admissions = Vec::with_capacity(admission_state.timelines.len());
        for timeline_id in &admission_state.timelines {
            let snapshot = store
                .read_manifest_owner_admission_v1(
                    owner_id,
                    admission_state.configuration_generation,
                    *timeline_id,
                )?
                .ok_or(LocalCutOwnerErrorV1::OwnerRejected)?;
            if &snapshot.catalog != admitted.catalog() {
                return Err(LocalCutOwnerErrorV1::OwnerRejected);
            }
            admissions.push(snapshot);
        }
        let current_state = store.read_local_cut_owner_state_v1(owner_id)?;
        let verifier = self
            .local_cut_owner_verifier
            .as_deref()
            .ok_or(LocalCutOwnerErrorV1::OwnerRejected)?;
        let prepared = prepare_local_cut_owner_commit_v1(
            request,
            current_state.as_ref(),
            &admission_state,
            &admissions,
            verifier,
        )?;
        store.commit_local_cut_owner_v1(prepared)
    }

    /// Verify one historical owner link through this registry's installed
    /// coordinator and admission hooks.
    ///
    /// The hooks re-verify the selected cut's LCQ1 and every kind-14 MSR1
    /// with the same key roles that authenticated them at commit time; the
    /// live Plugin registry is never consulted.
    ///
    /// # Errors
    /// Returns `CompositionUnavailable` when either installed hook is absent,
    /// otherwise the closed result of [`pos_core::verify_manifest_owner_link_v1`].
    pub fn verify_manifest_owner_link_v1<S: ManifestOwnerLinkReadPortV1 + ?Sized>(
        &self,
        store: &S,
        request: &ManifestOwnerLinkRequestV1,
        fence: ManifestOwnerLinkUseFenceV1<'_, '_>,
    ) -> Result<ManifestOwnerLinkReleaseV1, ManifestOwnerLinkVerificationErrorV1> {
        let (Some(local_cut), Some(admission)) = (
            self.local_cut_owner_verifier.as_deref(),
            self.manifest_owner_admission_verifier.as_deref(),
        ) else {
            return Err(ManifestOwnerLinkVerificationErrorV1::CompositionUnavailable);
        };
        let authority = ManifestOwnerLinkAuthorityV1 {
            local_cut,
            admission,
        };
        verify_manifest_owner_link_v1(store, request, authority, fence)
    }

    fn validate_complete_manifest_batch(
        &self,
        batch: &ManifestAdmissionCatalogV1,
    ) -> Result<(), ManifestRegistrationErrorV1> {
        if self.plugins.len() != batch.as_input().rows.len() {
            return Err(ManifestRegistrationErrorV1::IncompleteBatch);
        }
        for row in &batch.as_input().rows {
            let entry = self
                .plugins
                .get(&row.plugin_id)
                .ok_or(ManifestRegistrationErrorV1::IncompleteBatch)?;
            Self::validate_manifest_entry(row, entry)?;
        }
        Ok(())
    }

    fn validate_manifest_entry(
        row: &ManifestAdmissionCatalogRowV1,
        entry: &PluginEntry,
    ) -> Result<(), ManifestRegistrationErrorV1> {
        let recorded = entry.manifest_slot.as_ref().map(ManifestSlotV1::as_str);
        if recorded != Some(row.stable_slot.as_str()) {
            return Err(ManifestRegistrationErrorV1::SlotMismatch);
        }
        let registration = entry.registration.as_ref();
        let admission = entry.output_admission.as_ref();
        Self::validate_manifest_parts(row, entry, registration, admission)
    }

    /// Check one catalog row against an entry's name and version and the given pin and
    /// admission, which are either the entry's own or their re-derived local replacements.
    fn validate_manifest_parts(
        row: &ManifestAdmissionCatalogRowV1,
        entry: &PluginEntry,
        registration: Option<&PluginRegistrationV1>,
        admission: Option<&OutputAdmissionV1>,
    ) -> Result<(), ManifestRegistrationErrorV1> {
        use crate::composition::ManifestRegistrationErrorV1::UnverifiedRegistration;
        let registration = registration.ok_or(UnverifiedRegistration)?;
        let admission = admission.ok_or(UnverifiedRegistration)?;
        let Some(closure) = admission.closure() else {
            return Err(UnverifiedRegistration);
        };
        // A retained closure is only constructed together with its owner token.
        if registration.availability() != PluginAvailabilityV1::Available
            || registration.pin().implementation_kind() != DomainImplementationKindV1::Plugin
            || registration.pin().isolation() != PluginIsolationV1::OperatorTrustedNative
            || registration.pin().configuration_digest() != admission.policy_digest()
        {
            return Err(UnverifiedRegistration);
        }
        if entry.name != row.plugin_name
            || entry.version != row.plugin_version
            || admission.plugin_id() != row.plugin_id
            || admission.policy().fields().implementation_hash != row.implementation_hash
            || admission.policy_digest() != row.eop1_native_digest
            || closure.manifest_closure_hash() != row.closure_hash
        {
            return Err(ManifestRegistrationErrorV1::PluginMismatch);
        }
        Ok(())
    }

    /// Return an immutable, deterministic description of the effective
    /// registration topology.
    ///
    /// Plugin order is preserved and schemas are sorted so equality is
    /// independent of registration-map iteration order. The result compares
    /// metadata only, never opaque plugin code.
    #[must_use]
    pub fn composition(&self) -> PluginComposition {
        let plugins = self
            .plugins
            .iter()
            .map(|(id, entry)| RegisteredPlugin {
                id: *id,
                name: entry.name.clone(),
                version: entry.version.clone(),
                pin: entry
                    .registration
                    .as_ref()
                    .map(|registration| registration.pin().clone()),
            })
            .collect();

        let mut schemas: Vec<_> = self
            .schemas
            .iter()
            .map(|schema| RegisteredEventSchema {
                event_type: schema.event_type.as_str().to_owned(),
                json_schema: schema.json_schema.clone(),
            })
            .collect();
        schemas.sort_unstable_by(|left, right| left.event_type.cmp(&right.event_type));

        let models = self
            .plugins
            .iter()
            .filter_map(|(id, entry)| {
                let closure = entry.event_observation.model_closure;
                closure.map(|closure| RegisteredModel {
                    plugin_id: *id,
                    closure,
                })
            })
            .collect();

        PluginComposition {
            plugins,
            schemas,
            models,
        }
    }

    /// The `EPF1` digest of each Plugin, in Plugin order.
    ///
    /// Pins do not cover `EPF1`, so a caller that must refuse a registry under
    /// another execution profile compares these beside [`Self::composition`].
    #[must_use]
    pub fn execution_profile_digests(&self) -> Vec<(PluginId, Option<Hash>)> {
        self.plugins
            .iter()
            .map(|(id, entry)| (*id, retained_execution_profile_digest(entry)))
            .collect()
    }

    /// Resolve a complete ordered set of required domain implementations.
    ///
    /// Resolution is exact: it never substitutes another implementation that
    /// claims the same role, and it returns no partial evidence.
    ///
    /// # Errors
    /// Returns a closed composition error when mode, identity, order, pin,
    /// `EPF1`, or availability differs from the host registration snapshot.
    pub fn resolve_required_composition(
        &self,
        required: &RequiredPluginCompositionV1,
    ) -> Result<ResolvedPluginCompositionV1, PluginCompositionErrorV1> {
        if self.composition_mode != required.mode() {
            return Err(PluginCompositionErrorV1::ExecutionModeMismatch);
        }

        for expected in required.plugins() {
            if !self.plugins.contains_key(&expected.plugin_id()) {
                return Err(PluginCompositionErrorV1::MissingImplementation {
                    plugin_id: expected.plugin_id(),
                });
            }
        }
        if self
            .plugins
            .keys()
            .copied()
            .ne(required.plugins().iter().map(RequiredPluginV1::plugin_id))
        {
            return Err(PluginCompositionErrorV1::ExecutionOrderMismatch);
        }

        let mut resolved = Vec::with_capacity(required.plugins().len());
        for expected in required.plugins() {
            let entry = &self.plugins[&expected.plugin_id()];
            let Some(registration) = entry.registration.as_ref() else {
                return Err(PluginCompositionErrorV1::UnpinnedImplementation {
                    plugin_id: expected.plugin_id(),
                });
            };
            let field = mismatched_pin_field(entry, registration.pin(), expected);
            if let Some(field) = field {
                return Err(PluginCompositionErrorV1::IncompatibleImplementation {
                    plugin_id: expected.plugin_id(),
                    field,
                });
            }
            if registration.availability() != PluginAvailabilityV1::Available {
                return Err(PluginCompositionErrorV1::ImplementationUnavailable {
                    plugin_id: expected.plugin_id(),
                    availability: registration.availability(),
                });
            }
            resolved.push(ResolvedPluginV1::new(
                expected.plugin_id(),
                entry.name.clone(),
                entry.version.clone(),
                registration.pin().clone(),
            ));
        }
        Ok(ResolvedPluginCompositionV1::new(required.mode(), resolved))
    }

    fn ensure_live_execution(&self) -> Result<(), RuntimeError> {
        if self.run_mode == RunMode::Live {
            Ok(())
        } else {
            Err(RuntimeError::ModeMismatch {
                expected: RunMode::Live.to_string(),
                got: self.run_mode.to_string(),
            })
        }
    }

    fn states_for_subscriptions(
        &self,
        timeline: TimelineId,
        subscriptions: &[ProjectionKey],
    ) -> Result<HashMap<ProjectionKey, pos_core::State>, RuntimeError> {
        let mut states = HashMap::new();
        for key in subscriptions {
            if let Some(state) = self.projections.state_for(timeline, key.entity_id())? {
                states.insert(key.clone(), state);
            }
        }
        Ok(states)
    }

    fn snapshot_for_subscriptions(
        &self,
        timeline: TimelineId,
        subscriptions: &[ProjectionKey],
    ) -> Result<ObservationSnapshot, RuntimeError> {
        self.states_for_subscriptions(timeline, subscriptions)
            .map(|states| {
                ObservationSnapshot::from_subscriptions(subscriptions.iter(), |key| {
                    states.get(key).cloned()
                })
            })
    }

    fn authorized_states_for_subscriptions(
        &self,
        timeline: TimelineId,
        observed_through: Seq,
        operation: &OperationContext,
        subscriptions: &[ProjectionKey],
    ) -> Result<HashMap<ProjectionKey, pos_core::State>, RuntimeError> {
        self.authorize_snapshot_subscriptions(
            timeline,
            observed_through,
            operation,
            subscriptions.iter(),
        )?;
        self.states_for_subscriptions(timeline, subscriptions)
    }

    /// Run `effect` under `timeline`'s fence only while every scope in its
    /// host-supplied Fork ancestry permits `operation`.
    fn with_erasure_fence<T>(
        &self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        operation: ErasureProtectedOperationV1,
        mut effect: impl FnMut(&Self) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let gate = self
            .erasure_gate
            .as_ref()
            .ok_or(RuntimeError::ErasureOperationUnavailable)?;
        let mut result = Err(RuntimeError::ErasureOperationUnavailable);
        let mut run = || {
            result = effect(self);
        };
        pos_core::with_fork_ancestry_fence(&**gate, timeline, ancestry, operation, &mut run)
            .map_err(RuntimeError::ErasureContainment)?;
        result
    }

    /// Mutable form of [`Self::with_erasure_fence`]; a refused fence aborts
    /// any staged step.
    fn with_erasure_mut_fence<T>(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        operation: ErasureProtectedOperationV1,
        mut effect: impl FnMut(&mut Self) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let gate = self
            .erasure_gate
            .clone()
            .ok_or(RuntimeError::ErasureOperationUnavailable)?;
        let mut result = Err(RuntimeError::ErasureOperationUnavailable);
        let fence_result = {
            let mut run = || {
                result = effect(self);
            };
            pos_core::with_fork_ancestry_fence(&*gate, timeline, ancestry, operation, &mut run)
        };
        self.finish_mut_fence(fence_result, result)
    }

    fn finish_mut_fence<T>(
        &mut self,
        fence_result: Result<(), ErasureContainmentErrorV1>,
        result: Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        match fence_result {
            Ok(()) => result,
            Err(error) => {
                self.abort_step();
                Err(RuntimeError::ErasureContainment(error))
            }
        }
    }

    fn snapshot_for_tick(
        &self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        timeline_head: Seq,
        operation: &OperationContext,
    ) -> Result<ObservationSnapshot, RuntimeError> {
        let mut seen = HashSet::new();
        let mut subscriptions = Vec::new();

        for entry in self
            .plugins
            .values()
            .filter_map(|entry| entry.driver.as_deref())
        {
            extend_unique_subscriptions(&mut subscriptions, &mut seen, entry.subscriptions());
        }

        self.with_erasure_fence(
            timeline,
            ancestry,
            ErasureProtectedOperationV1::Snapshot,
            |registry| {
                registry.authorize_snapshot_subscriptions(
                    timeline,
                    timeline_head,
                    operation,
                    subscriptions.iter(),
                )?;
                registry.snapshot_for_subscriptions(timeline, &subscriptions)
            },
        )
    }

    fn authorize_snapshot_subscriptions<'a>(
        &self,
        timeline: pos_core::ids::TimelineId,
        timeline_head: Seq,
        operation: &OperationContext,
        subscriptions: impl IntoIterator<Item = &'a ProjectionKey>,
    ) -> Result<(), RuntimeError> {
        let subscriptions: Vec<ProjectionKey> = subscriptions.into_iter().cloned().collect();
        match operation {
            OperationContext::Public if !subscriptions.is_empty() => {
                Err(RuntimeError::Consent(ConsentError::NoConsent))
            }
            OperationContext::Public => Ok(()),
            OperationContext::Protected { token, now_secs } => {
                let Some(gate) = self.consent_gate.as_ref() else {
                    return Err(RuntimeError::ConsentOperationUnavailable);
                };
                for key in &subscriptions {
                    gate.authorize_projection(
                        timeline,
                        *key.entity_id(),
                        timeline_head.as_u64(),
                        *now_secs,
                        token,
                    )
                    .map_err(RuntimeError::Consent)?;
                }
                Ok(())
            }
        }
    }

    #[must_use]
    pub fn new() -> Self {
        Self::new_with_mode(RunMode::Live, PluginExecutionModeV1::Local)
    }

    /// Create a live local registry with its owner admission service installed.
    ///
    /// The owner verifier is bound once at registry construction and is never
    /// selected per admission request. The local host must bind its actual
    /// coordinator admission role here; remote request data must not choose it.
    #[must_use]
    pub fn new_with_manifest_owner_admission_verifier(
        verifier: impl ManifestOwnerAdmissionVerifierV1 + 'static,
    ) -> Self {
        let mut registry = Self::new();
        registry.manifest_owner_admission_verifier = Some(Box::new(verifier));
        registry
    }

    /// Bind the installed local-cut owner service once at registry construction.
    ///
    /// The verifier is retained by this registry and cannot be selected by a
    /// prospective LCS2 request.
    #[must_use]
    pub fn with_local_cut_owner_verifier(
        mut self,
        verifier: impl LocalCutOwnerVerifierV1 + 'static,
    ) -> Self {
        if self.local_cut_owner_verifier.is_none() {
            self.local_cut_owner_verifier = Some(Box::new(verifier));
        }
        self
    }

    /// Create a live registry for an Air-Gapped execution profile.
    #[must_use]
    pub fn new_air_gapped() -> Self {
        Self::new_with_mode(RunMode::Live, PluginExecutionModeV1::AirGapped)
    }

    /// Create a projection-only registry for replay.
    #[must_use]
    pub fn new_replay() -> Self {
        Self::new_with_mode(RunMode::Replay, PluginExecutionModeV1::Replay)
    }

    fn new_with_mode(run_mode: RunMode, composition_mode: PluginExecutionModeV1) -> Self {
        let erasure_gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        // Auto-register the host types, including the Recorder's internal
        // event type so that Recorder::to_draft() output passes
        // SchemaRegistry::validate().
        let schemas =
            SchemaRegistry::with_host_schemas(HOST_EVENT_TYPES.map(|host| EventTypeSchema {
                event_type: pos_core::event::Kind::new(host.event_type),
                description: host.description.to_owned(),
                json_schema: None,
            }));
        Self {
            plugins: IndexMap::new(),
            manifest_batch: None,
            manifest_identity: Arc::new(()),
            manifest_owner_admission_verifier: None,
            local_cut_owner_verifier: None,
            registration_revision: 0,
            local_adapters: Vec::new(),
            approver_map: IndexMap::new(),
            schemas,
            // Keep both defaults fail-closed. The composition root must bind a
            // single shared gate through `bind_erasure_gate` before protected
            // runtime and projection work can proceed.
            projections: ProjectionRegistry::new(),
            pending_step: None,
            scheduled_profiles: profile_composition::ScheduledBindings::new(),
            in_doubt_admission: None,
            run_mode,
            composition_mode,
            resource_limit: None,
            poisoned_driver: None,
            restored_binding: None,
            // Every live registry has a host-owned gate, even before the
            // caller binds a durable authority. This default fails closed for
            // protected drafts instead of exposing an unguarded public path.
            consent_gate: Some(Arc::new(ConsentAuthority::new(
                ConsentAuthorityOriginV1::Unshared,
            ))),
            erasure_gate: Some(erasure_gate),
            erasure_gate_bound: false,
        }
    }

    /// Bound the number of Event drafts one atomic Tick may stage.
    #[must_use]
    pub const fn with_resource_limit(mut self, limit: u64) -> Self {
        self.resource_limit = Some(limit);
        self
    }

    /// Bind the concrete host-owned consent authority used for protected work.
    #[must_use]
    pub fn with_consent_authority(mut self, authority: ConsentAuthority) -> Self {
        self.consent_gate = Some(Arc::new(authority));
        self
    }

    /// Bind a host-owned consent gate used by protected Driver work.
    #[must_use]
    pub fn with_consent_gate(mut self, gate: Arc<dyn ConsentGate>) -> Self {
        self.consent_gate = Some(gate);
        self
    }

    /// Remove the host-owned consent gate so protected operations fail closed.
    ///
    /// This is useful for hosts that are not authorized to perform protected
    /// work. It never enables an unguarded path: protected validation returns
    /// [`RuntimeError::ConsentOperationUnavailable`] while public operations
    /// remain available.
    #[must_use]
    pub fn without_consent_gate(mut self) -> Self {
        self.consent_gate = None;
        self
    }

    /// Return the host-bound consent gate for a capability-scoped read.
    #[must_use]
    pub fn clone_consent_gate(&self) -> Option<Arc<dyn ConsentGate>> {
        self.consent_gate.clone()
    }

    /// Bind the host-owned erasure containment gate used for snapshots,
    /// Plugin input, proposed actions, and staged Event commits.
    #[must_use]
    pub fn with_erasure_gate(mut self, gate: Arc<dyn ErasureGate>) -> Self {
        self.bind_erasure_gate(gate);
        self
    }

    /// Bind the host-owned erasure gate in place for a shared Gateway/runtime
    /// composition.
    pub fn bind_erasure_gate(&mut self, gate: Arc<dyn ErasureGate>) {
        if self.erasure_gate_bound {
            return;
        }
        self.projections.bind_erasure_gate(Arc::clone(&gate));
        self.erasure_gate = Some(gate);
        self.erasure_gate_bound = true;
    }

    /// Remove the erasure gate so protected runtime operations fail closed.
    #[must_use]
    pub fn without_erasure_gate(mut self) -> Self {
        self.projections = self.projections.without_erasure_gate();
        self.erasure_gate = None;
        self
    }

    /// Return the host-bound erasure gate for consumers that share the same
    /// Tick Boundary fence as this registry.
    #[must_use]
    pub fn clone_erasure_gate(&self) -> Option<Arc<dyn ErasureGate>> {
        self.erasure_gate.clone()
    }

    /// Report whether this registry's erasure gate has been host-bound.
    #[must_use]
    pub const fn erasure_gate_is_bound(&self) -> bool {
        self.erasure_gate_bound
    }

    /// Fold a host-captured Event range into the registered reducers.
    ///
    /// State folded only through `fold_events` fences its source Timeline
    /// alone. A host serving a Fork must bind the Fork's ancestry chain (from
    /// [`pos_core::fork_ancestry()`]) through `refold_projection_events`,
    /// `projection_state_for_reducer` or `ProjectionRegistry::bind_fork_ancestry`.
    pub fn fold_events(&mut self, timeline: TimelineId, events: &[Event]) {
        let visible_events = host_projection_events(events);
        self.projections.fold_events(timeline, &visible_events);
    }

    /// Check whether the current projection state can still be used at this
    /// host inventory generation.
    ///
    /// # Errors
    /// Returns a closed source error for stale or unavailable projection state.
    pub fn validate_projection_source(&self, timeline: TimelineId) -> Result<(), RuntimeError> {
        self.projections.validate_fork_source(timeline)?;
        Ok(())
    }

    /// Rebuild projections from a host-captured completed Event prefix.
    ///
    /// `ancestry` is the Timeline's Fork ancestry from
    /// [`pos_core::fork_ancestry()`]; every scope in it must permit the
    /// `Snapshot`.
    ///
    /// # Errors
    /// Returns a closed source error when the Timeline cannot be authorized,
    /// the ancestry is invalid, or any contributing scope denies.
    pub fn refold_projection_events(
        &mut self,
        timeline: TimelineId,
        ancestry: &[TimelineMeta],
        events: &[Event],
        expected_generation: Option<pos_core::ErasureReferenceV1>,
    ) -> Result<(), RuntimeError> {
        let visible_events = host_projection_events(events);
        self.projections
            .refold_events(timeline, ancestry, &visible_events, expected_generation)?;
        Ok(())
    }

    /// Consume the registry after authorizing its final projection snapshot.
    ///
    /// A protected registry requires a token issued by the bound host authority;
    /// its returned projection snapshot is reduced to that token's subject.
    /// A token-less registry is only exportable when the caller supplies the
    /// completed durable Event prefix and every Event in that prefix is public.
    /// Registered schemas alone do not determine whether this particular run
    /// emitted protected Events, which keeps public Backtest runs valid.
    ///
    /// # Errors
    /// Returns a consent error when a protected registry lacks a valid capability,
    /// when a public caller supplies no Event-prefix evidence, or when that
    /// evidence contains a protected Event family.
    pub fn into_authorized_projections(
        mut self,
        timeline: pos_core::ids::TimelineId,
        timeline_head: Seq,
        now_secs: u64,
        token: Option<&ConsentCapabilityToken>,
        public_events: Option<&[Event]>,
    ) -> Result<ProjectionRegistry, RuntimeError> {
        if let Some(token) = token {
            self.consent_gate
                .as_ref()
                .ok_or(RuntimeError::ConsentOperationUnavailable)?
                .validate_token(timeline, token, timeline_head.as_u64(), now_secs)
                .map_err(RuntimeError::Consent)?;
            self.projections.retain_subject(&token.subject_id());
            return Ok(self.projections);
        }
        let Some(events) = public_events else {
            return Err(RuntimeError::ConsentOperationUnavailable);
        };
        if events.iter().any(|event| {
            pos_core::is_consent_event_type(&event.event_type)
                || pos_core::is_geographic_event_type(&event.event_type)
                || pos_core::is_consent_sensitive_event_type(&event.event_type)
        }) {
            return Err(RuntimeError::ConsentOperationUnavailable);
        }
        Ok(self.projections)
    }

    /// Read one projection state after the bound host gate authorizes its subject.
    ///
    /// The registry never exposes the projection registry through this seam. The
    /// caller must present a token issued by the same host-bound gate and bound
    /// to the requested subject and Timeline. `ancestry` is the Timeline's
    /// Fork ancestry from [`pos_core::fork_ancestry()`]; every scope in it must
    /// permit the `Snapshot`.
    ///
    /// # Errors
    /// Returns a consent error when the token is invalid, a missing-gate error
    /// when this registry has no host policy, or the closed erasure error when
    /// the ancestry is invalid or any contributing scope denies.
    pub fn projection_state_for_reducer(
        &self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        timeline_head: Seq,
        now_secs: u64,
        token: &ConsentCapabilityToken,
        reducer: &str,
        subject: pos_core::ids::EntityId,
    ) -> Result<Option<pos_core::State>, RuntimeError> {
        let gate = self
            .consent_gate
            .as_ref()
            .ok_or(RuntimeError::ConsentOperationUnavailable)?;
        self.with_erasure_fence(
            timeline,
            ancestry,
            ErasureProtectedOperationV1::Snapshot,
            |registry| {
                gate.authorize_projection(
                    timeline,
                    subject,
                    timeline_head.as_u64(),
                    now_secs,
                    token,
                )
                .map_err(RuntimeError::Consent)?;
                registry
                    .projections
                    .state_for_reducer(timeline, reducer, &subject)
                    .map_err(RuntimeError::from)
            },
        )
    }

    fn validate_operation(
        &self,
        timeline: pos_core::ids::TimelineId,
        operation: &OperationContext,
        timeline_head: Seq,
        commit_now_secs: Option<u64>,
    ) -> Result<(), RuntimeError> {
        match operation {
            OperationContext::Public => self
                .consent_gate
                .as_ref()
                .map(|_| ())
                .ok_or(RuntimeError::ConsentOperationUnavailable),
            OperationContext::Protected { token, now_secs } => {
                let validation_now_secs = commit_now_secs.unwrap_or(*now_secs);
                self.consent_gate
                    .as_ref()
                    .ok_or(RuntimeError::ConsentOperationUnavailable)
                    .and_then(|authority| {
                        authority
                            .validate_token(
                                timeline,
                                token,
                                timeline_head.as_u64(),
                                validation_now_secs,
                            )
                            .map_err(RuntimeError::Consent)
                    })
            }
        }
    }

    fn validate_protected_drafts(
        &self,
        timeline: pos_core::ids::TimelineId,
        operation: &OperationContext,
        timeline_head: Seq,
        drafts: &[pos_core::event::EventDraft],
    ) -> Result<(), RuntimeError> {
        let (protected_token, now_secs) = match operation {
            OperationContext::Protected { token, now_secs } => (Some(token), *now_secs),
            OperationContext::Public => (None, timeline_head.as_u64()),
        };
        let gate = self.consent_gate.as_ref();
        for draft in drafts {
            let Some(gate) = gate else {
                return Err(RuntimeError::ConsentOperationUnavailable);
            };
            let subject = protected_token.map_or(draft.entity, ConsentCapabilityToken::subject_id);
            match protected_token {
                Some(token) => {
                    if pos_core::is_consent_sensitive_event_type(&draft.event_type)
                        && draft.entity != token.subject_id()
                    {
                        return Err(RuntimeError::Consent(pos_core::ConsentError::NoConsent));
                    }
                    token
                        .authorize_event_type(&draft.event_type)
                        .map_err(RuntimeError::Consent)?;
                }
                None => gate
                    .authorize_event(
                        timeline,
                        subject,
                        &draft.event_type,
                        timeline_head.as_u64(),
                        now_secs,
                    )
                    .map_err(RuntimeError::Consent)?,
            }
        }
        Ok(())
    }

    fn reject_unanchored_drivers(&self) -> Result<(), RuntimeError> {
        self.plugins
            .values()
            .filter_map(|entry| entry.driver.as_deref())
            .find(|driver| driver.requires_snapshot_anchor())
            .map_or(Ok(()), |driver| {
                Err(RuntimeError::MissingSnapshotAnchor {
                    driver: driver.name().to_owned(),
                })
            })
    }

    pub(crate) fn ensure_no_pending_step(&self) -> Result<(), RuntimeError> {
        if let Some(name) = &self.poisoned_driver {
            return Err(RuntimeError::DriverCommitPanicked { name: name.clone() });
        }
        if self.has_unfinished_step() {
            Err(RuntimeError::PendingDriverStep)
        } else {
            Ok(())
        }
    }

    /// A staged pass or a retained in-doubt scheduled admission both block a
    /// new pass until it is committed, recovered, or aborted.
    const fn has_unfinished_step(&self) -> bool {
        self.pending_step.is_some() || self.in_doubt_admission.is_some()
    }

    fn abort_drivers(&mut self, driver_ids: &[PluginId]) -> Option<RuntimeError> {
        let mut first_error = None;
        self.plugins.values().for_each(reset_admission_usage);
        for id in driver_ids {
            if let Some(driver) = self
                .plugins
                .get_mut(id)
                .and_then(|entry| entry.driver.as_mut())
            {
                let name = driver.name().to_owned();
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driver.abort_step()))
                    .is_err()
                {
                    self.poisoned_driver = Some(name.clone());
                    first_error.get_or_insert(RuntimeError::DriverAbortPanicked { name });
                }
            }
        }
        first_error
    }

    fn invoke_selected_driver(
        &mut self,
        id: PluginId,
        timeline: pos_core::ids::TimelineId,
        snapshot: &ObservationSnapshot,
        inputs: PassInputs<'_>,
        forwarded: &[ForwardedPair],
        operation: &OperationContext,
    ) -> Result<StepOutput, RuntimeError> {
        let Some(entry) = self.plugins.get_mut(&id) else {
            return Err(RuntimeError::NoDriver {
                name: id.to_string(),
            });
        };
        Self::invoke_entry_driver(
            entry,
            timeline,
            snapshot,
            DriverEvents {
                committed: inputs.events,
                forwarded,
                interventions: inputs.interventions,
                fork_evidence: inputs.fork_evidence,
            },
            operation,
        )
    }

    /// Step one Driver. `events` is the committed prefix the host filtered and
    /// the `(seq, payload_hash)` pairs the pass forwards to this Driver
    /// (R3.4.7); only forwarded Events reach `ObservationView::events()`.
    fn invoke_entry_driver(
        entry: &mut PluginEntry,
        timeline: pos_core::ids::TimelineId,
        snapshot: &ObservationSnapshot,
        events: DriverEvents<'_>,
        operation: &OperationContext,
    ) -> Result<StepOutput, RuntimeError> {
        let DriverEvents {
            committed: committed_events,
            forwarded,
            interventions,
            fork_evidence,
        } = events;
        let Some(driver) = entry.driver.as_mut() else {
            return Err(RuntimeError::NoDriver {
                name: entry.name.clone(),
            });
        };
        let observation = &entry.event_observation;
        if observation.verified_prefix_required {
            let anchor = snapshot
                .view_for(driver.subscriptions())
                .anchor()
                .ok_or_else(|| RuntimeError::MissingSnapshotAnchor {
                    driver: driver.name().to_owned(),
                })?;
            let (evidence, through) = ForkEvidence::or_committed(
                fork_evidence,
                committed_events,
                anchor.observed_through(),
            );
            validate_recovery_evidence(
                &[TimelineHistorySegment::new(timeline, through)],
                evidence,
            )?;
        }
        let subscribed_events = subscribed_driver_events(
            committed_events,
            &observation.event_subscriptions,
            operation,
        );
        let forwarded_events = forwarded_event_rows(&subscribed_events, forwarded);
        let observations = snapshot.view_for_events_after(
            driver.subscriptions(),
            &forwarded_events,
            &observation.event_subscriptions,
            entry.event_cursor,
        );
        let observations = if observation.verified_prefix_required {
            observations.with_verified_prefix_events(subscribed_events)
        } else {
            observations
        };
        let observations = observations.with_interventions(observation.delivered(interventions));
        invoke_driver(driver.as_mut(), timeline, observations)
            .and_then(|output| validate_driver_output(entry, &output).map(|()| output))
    }

    fn collect_anchored_selection(
        &self,
        selection: AnchoredSelection,
    ) -> Result<AnchoredSelectionResult, RuntimeError> {
        let mut driver_ids = Vec::new();
        let mut cadence_updates = Vec::new();
        let mut seen_subscriptions = HashSet::new();
        let mut subscriptions = Vec::new();

        for (id, entry) in &self.plugins {
            let Some(driver) = entry.driver.as_deref() else {
                continue;
            };
            let selected = match selection {
                AnchoredSelection::All => true,
                AnchoredSelection::Cadenced { now_ns } => {
                    let interval_ns = driver.tick_interval().as_nanos();
                    match entry.last_tick {
                        Some(previous_ns) => {
                            let due_at = previous_ns.checked_add(interval_ns).ok_or_else(|| {
                                RuntimeError::CadenceOverflow {
                                    driver: entry.name.clone(),
                                    previous_ns,
                                    interval_ns,
                                }
                            })?;
                            now_ns >= due_at
                        }
                        None => true,
                    }
                }
            };
            if selected {
                driver_ids.push(*id);
                if let AnchoredSelection::Cadenced { now_ns } = selection {
                    cadence_updates.push((*id, now_ns));
                }
                extend_unique_subscriptions(
                    &mut subscriptions,
                    &mut seen_subscriptions,
                    driver.subscriptions(),
                );
            }
        }

        Ok((driver_ids, cadence_updates, subscriptions))
    }

    fn step_anchored_transaction(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        observed_through: Seq,
        selection: AnchoredSelection,
        inputs: PassInputs<'_>,
        operation: &OperationContext,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.ensure_live_execution()
            .and_then(|()| {
                self.require_scheduled_profile(ScheduledObservationProfileV1::NonParticipant)
            })
            .and_then(|()| {
                self.step_anchored_transaction_live(
                    timeline,
                    ancestry,
                    observed_through,
                    selection,
                    inputs,
                    operation,
                )
            })
    }

    fn step_anchored_transaction_live(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        observed_through: Seq,
        selection: AnchoredSelection,
        inputs: PassInputs<'_>,
        operation: &OperationContext,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.with_erasure_mut_fence(
            timeline,
            ancestry,
            ErasureProtectedOperationV1::PluginInput,
            |registry| {
                registry.step_anchored_transaction_live_unfenced(
                    timeline,
                    observed_through,
                    selection,
                    inputs,
                    operation.clone(),
                )
            },
        )
    }

    fn step_anchored_transaction_live_unfenced(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        observed_through: Seq,
        selection: AnchoredSelection,
        inputs: PassInputs<'_>,
        operation: OperationContext,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        let committed_events = inputs.events;
        self.ensure_no_pending_step()?;
        self.restored_binding = None;
        self.validate_operation(timeline, &operation, observed_through, None)?;
        let (driver_ids, cadence_updates, subscriptions) =
            self.collect_available_selection(selection)?;
        let mut event_cursors = Vec::new();

        let anchor = SnapshotAnchor::new(timeline, observed_through);
        let states = self.authorized_states_for_subscriptions(
            timeline,
            observed_through,
            &operation,
            &subscriptions,
        )?;
        let snapshot =
            ObservationSnapshot::from_anchored_subscriptions(anchor, subscriptions.iter(), |key| {
                states.get(key).cloned()
            });
        let scheduled = snapshot.anchored_digest();
        let cut = PassCut {
            observed_through,
            events: committed_events,
        };
        let plans = self.plan_pass_forwarding(&driver_ids, cut, &operation);
        let mut all_drafts = Vec::new();
        let mut staged_driver_ids = Vec::new();
        let mut forwarded = Vec::new();
        let mut factual = StagedFactual::default();
        for (id, plan) in driver_ids.into_iter().zip(plans) {
            let result = self.invoke_selected_driver(
                id,
                timeline,
                &snapshot,
                inputs,
                &plan.forwarded,
                &operation,
            );
            match result {
                Ok(output) => {
                    let (drafts, declaration) = split_output(output);
                    if let Err(error) = self
                        .validate_protected_drafts(timeline, &operation, observed_through, &drafts)
                        .and_then(|()| self.charge_pass_budget(all_drafts.len(), drafts.len()))
                    {
                        staged_driver_ids.push(id);
                        let _ = self.abort_drivers(&staged_driver_ids);
                        return Err(error);
                    }
                    staged_driver_ids.push(id);
                    event_cursors.push((id, plan.cursor));
                    factual.push_driver(all_drafts.len(), drafts.len(), declaration);
                    forwarded.push(plan.forwarded);
                    all_drafts.extend(drafts);
                }
                Err(error) => {
                    staged_driver_ids.push(id);
                    let _ = self.abort_drivers(&staged_driver_ids);
                    return Err(error);
                }
            }
        }

        let ids = &staged_driver_ids;
        let staged = !all_drafts.is_empty();
        factual.gather_prefix_digests(staged, &self.plugins, ids, cut, &operation);
        factual.gather_facts(&forwarded, committed_events, &operation);
        self.pending_step = Some(PendingStep {
            timeline,
            driver_ids: staged_driver_ids,
            cadence_updates,
            event_cursors,
            operation,
            staged_drafts: all_drafts.clone(),
            authorized: None,
            scheduled,
            forwarded,
            factual,
        });
        Ok(all_drafts)
    }

    /// Charge `added` drafts to a pass that has already staged `staged`,
    /// against the host Tick draft budget.
    fn charge_pass_budget(&self, staged: usize, added: usize) -> Result<(), RuntimeError> {
        let requested = u64::try_from(staged.saturating_add(added)).unwrap_or(u64::MAX);
        match self.resource_limit {
            Some(limit) if requested > limit => Err(RuntimeError::ResourceExhausted {
                driver: HOST_TICK_BUDGET_DRIVER.to_owned(),
                requested,
                limit,
            }),
            _ => Ok(()),
        }
    }

    fn commit_pending_step(&mut self, pending: PendingStep) {
        for id in &pending.driver_ids {
            if let Some(name) = self.plugins.get_mut(id).and_then(commit_driver_entry) {
                self.poisoned_driver = Some(name);
            }
        }
        // A pass that staged a draft records a Tick; any other pass records none.
        let recorded = !pending.staged_drafts.is_empty();
        pass_state::settle_carried_sets(
            &mut self.plugins,
            &pending.driver_ids,
            pending.forwarded,
            &pending.factual.event_facts,
            recorded,
        );
        factual_dependencies::settle_recorded_tick(
            &mut self.plugins,
            &pending.driver_ids,
            pending.factual.step_nodes,
            &pending.factual.history_recorded,
            recorded,
        );
        for (id, now_ns) in pending.cadence_updates {
            if let Some(entry) = self.plugins.get_mut(&id) {
                entry.last_tick = Some(now_ns);
            }
        }
        for (id, cursor) in pending.event_cursors {
            if let Some(entry) = self.plugins.get_mut(&id) {
                entry.event_cursor = cursor;
            }
        }
    }

    fn take_legacy_pending_step(&mut self) -> Result<Option<PendingStep>, RuntimeError> {
        self.pending_step.take().map_or(Ok(None), |pending| {
            if pending.authorized.is_some() {
                let _ = self.abort_drivers(&pending.driver_ids);
                Err(RuntimeError::AuthorityFenceRequired)
            } else {
                Ok(Some(pending))
            }
        })
    }

    /// Commit a staged step after revalidating it at the supplied fresh time.
    ///
    /// # Errors
    /// Returns an authorization error or [`RuntimeError::UnappendedDriverOutput`]
    /// and aborts every staged Driver on failure. This compatibility seam
    /// commits only empty-output steps; nonempty output must use
    /// [`Self::admit_scheduled_pass`], which appends only inside admission.
    pub fn commit_step_at(
        &mut self,
        timeline_head: Seq,
        commit_now_secs: u64,
    ) -> Result<(), RuntimeError> {
        self.commit_legacy_step_at(timeline_head, commit_now_secs)
    }

    fn commit_legacy_step_at(
        &mut self,
        timeline_head: Seq,
        commit_now_secs: u64,
    ) -> Result<(), RuntimeError> {
        let Some(pending) = self.take_legacy_pending_step()? else {
            return Ok(());
        };
        self.commit_checked_legacy_step(pending, timeline_head, commit_now_secs)
    }

    fn commit_checked_legacy_step(
        &mut self,
        pending: PendingStep,
        timeline_head: Seq,
        commit_now_secs: u64,
    ) -> Result<(), RuntimeError> {
        if !pending.staged_drafts.is_empty() {
            let _ = self.abort_drivers(&pending.driver_ids);
            return Err(RuntimeError::UnappendedDriverOutput);
        }
        if let Err(error) = self.validate_operation(
            pending.timeline,
            &pending.operation,
            timeline_head,
            Some(commit_now_secs),
        ) {
            let _ = self.abort_drivers(&pending.driver_ids);
            return Err(error);
        }
        self.commit_pending_step(pending);
        Ok(())
    }

    /// Abort the Driver and cadence state staged by an anchored step.
    ///
    /// An in-doubt scheduled admission is abandoned as well; the host then
    /// rebuilds Driver state only from committed history.
    pub fn abort_step(&mut self) {
        let in_doubt = self
            .in_doubt_admission
            .take()
            .map(|in_doubt| in_doubt.pending);
        for pending in self.pending_step.take().into_iter().chain(in_doubt) {
            let _ = self.abort_drivers(&pending.driver_ids);
        }
    }

    /// Restore every Driver's append-committed state from validated history.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ModeMismatch`] when the registry is in Replay
    /// mode, [`RuntimeError::PendingDriverStep`] if a transaction is active, or
    /// the first Driver-specific durable-history validation error.
    pub fn restore_driver_state(
        &mut self,
        timeline_segments: &[TimelineHistorySegment],
        events: &[Event],
    ) -> Result<(), RuntimeError> {
        self.ensure_live_execution()?;
        self.restore_driver_state_live(timeline_segments, events)
    }

    /// Fork the restored parent in the host store and transfer Driver bindings
    /// to the child returned by that same committed operation.
    ///
    /// # Errors
    /// Returns a mode, recovered-prefix, pending-step, Driver, or store error.
    pub fn fork_restored_timeline(
        &mut self,
        store: &mut dyn pos_core::EventStore,
        parent: TimelineId,
        at_seq: Seq,
        name: &str,
    ) -> Result<Timeline, RuntimeError> {
        self.ensure_live_execution()?;
        self.ensure_no_pending_step()?;
        if self.restored_binding != Some((parent, at_seq)) {
            return Err(RuntimeError::InvalidRecoveryEvidence {
                reason: "Fork point differs from the restored Timeline prefix",
            });
        }
        self.projections.validate_fork_source(parent)?;
        let child = store.fork(parent, at_seq, name)?;
        self.adopt_committed_fork_or_rollback(store, parent, child.id())?;
        self.commit_fork_drivers_or_rollback(store, parent, child.id())?;
        self.restored_binding = None;
        Ok(child)
    }

    fn adopt_committed_fork_or_rollback(
        &mut self,
        store: &mut dyn pos_core::EventStore,
        parent: TimelineId,
        child: TimelineId,
    ) -> Result<(), RuntimeError> {
        let adopted = pos_core::fork_ancestry(&*store, child)
            .map_err(|_| pos_core::AuthorityErrorV1::SourceUnavailable)
            .and_then(|ancestry| {
                self.projections
                    .adopt_committed_fork(parent, child, &ancestry)
            });
        if let Err(error) = adopted {
            self.restored_binding = None;
            store.delete_timeline(child)?;
            return Err(RuntimeError::Authority(error));
        }
        Ok(())
    }

    fn commit_fork_drivers_or_rollback(
        &mut self,
        store: &mut dyn pos_core::EventStore,
        parent: TimelineId,
        child: TimelineId,
    ) -> Result<(), RuntimeError> {
        let handoff = CommittedForkHandoff::new(parent, child);
        for entry in self.plugins.values_mut() {
            if let Some(driver) = entry.driver.as_mut() {
                let name = driver.name().to_owned();
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    driver.commit_fork_timeline(&handoff);
                }))
                .is_err()
                {
                    self.poisoned_driver = Some(name.clone());
                    self.restored_binding = None;
                    return match store.delete_timeline(child) {
                        Ok(()) => Err(RuntimeError::DriverForkPanicked { name }),
                        Err(source) => Err(RuntimeError::DriverForkRollbackFailed { name, source }),
                    };
                }
            }
        }
        Ok(())
    }

    fn restore_driver_state_live(
        &mut self,
        timeline_segments: &[TimelineHistorySegment],
        events: &[Event],
    ) -> Result<(), RuntimeError> {
        self.ensure_no_pending_step()?;
        validate_recovery_evidence(timeline_segments, events)?;
        // Consent is host control-plane history. Validate the full durable
        // prefix above, then ensure Drivers never receive grant/revocation
        // headers or payloads during recovery.
        let (visible_events, restored_head) = visible_and_head(events);
        let history = pass_state::restored_history(&visible_events, restored_head);
        let mut staged_driver_count = 0;
        let mut failure = None;
        for entry in self.plugins.values_mut() {
            let Some(driver) = entry.driver.as_mut() else {
                continue;
            };
            let staged = stage_driver_restore(driver.as_mut(), timeline_segments, &visible_events);
            if let Err(error) = staged {
                failure = Some(error);
                break;
            }
            staged_driver_count += 1;
        }
        if let Some(error) = failure {
            for entry in self.plugins.values_mut() {
                if staged_driver_count == 0 {
                    break;
                }
                let Some(driver) = entry.driver.as_mut() else {
                    continue;
                };
                driver.abort_restore_from_history();
                staged_driver_count -= 1;
            }
            return Err(error);
        }
        for entry in self.plugins.values_mut() {
            let Some(driver) = entry.driver.as_mut() else {
                continue;
            };
            commit_driver_restore(driver.as_mut(), &mut self.poisoned_driver)?;
            reset_restored_entry(entry, restored_head, history.clone());
        }
        self.restored_binding = timeline_segments
            .last()
            .map(|segment| (segment.timeline_id(), segment.through()));
        Ok(())
    }

    /// Register a local Plugin with a deterministic policy derived from its
    /// declared event namespace and the bounded local Interactive profile.
    ///
    /// This ordinary open-source path records local metadata and enforces the
    /// Plugin's output policy. It does not claim installed-source, deployment,
    /// or release provenance.
    ///
    /// # Errors
    /// Returns policy-construction or registration errors before mutation.
    pub fn register_generated(
        &mut self,
        plugin: &dyn Plugin,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
    ) -> Result<(), RuntimeError> {
        let binding = Self::generated_output_binding(plugin)?;
        self.register_with_verified_output_policy_inner(
            plugin,
            binding,
            reducer,
            PendingRegistrationCallbacksV1 {
                driver,
                approver: None,
                approver_event_types: std::iter::empty(),
            },
            RegistrationOptions {
                registration: None,
                output_admission: None,
                reducer_slot: ReducerSlotV1::ByPluginId,
                manifest_slot: None,
            },
        )
    }

    /// Register a local Plugin in the host's stable manifest slot and bind it
    /// to the caller's domain roles.
    ///
    /// This is the short path for ordinary open-source local compositions.
    /// The runtime builds a same-process output policy and an available native
    /// pin; no EPF1, installed bundle, or deployment qualification is needed.
    /// The roles remain explicit because they describe application semantics.
    ///
    /// A **slot** is a stable, host-authored name for this Plugin's place in
    /// your composition. It is 1-64 ASCII bytes from `A-Z a-z 0-9 . _ -`,
    /// unique within the registry, and independent of the Plugin name and its
    /// run-local `PluginId`, so two same-name Plugins keep distinct slots and a
    /// fresh run can reuse the same slots. The Plugin cannot choose it and it
    /// cannot be attached later. Declare it here, once; read the recorded set
    /// back with [`Self::recorded_manifest_slots`] to store it in your recipe.
    /// A slot must not contain participant names, secrets or other private
    /// text.
    ///
    /// ```text
    /// let mut registry = PluginRegistry::new();
    /// // Two Plugins that share a name keep their own slots.
    /// registry.register_local(&north, ManifestSlotV1::try_new("weather-north")?,
    ///     vec!["weather.north".to_owned()], None, None)?;
    /// registry.register_local(&south, ManifestSlotV1::try_new("weather-south")?,
    ///     vec!["weather.south".to_owned()], None, None)?;
    /// // A reducer-only Plugin with no output also needs a slot.
    /// registry.register_local(&tally, ManifestSlotV1::try_new("tally")?,
    ///     vec!["tally".to_owned()], Some(reducer), None)?;
    /// let recipe_slots = registry.recorded_manifest_slots();
    /// let admitted = registry.admit_local_manifest_registration(owner, 1)?;
    /// ```
    ///
    /// The public test `manifest_slots_public` runs this same flow.
    ///
    /// The generated budget first reserves CPU for this Plugin alone; the
    /// complete composition table is added by
    /// [`Self::admit_local_manifest_registration`], which also replaces this
    /// Plugin's EOP1 digest and pin.
    ///
    /// # Errors
    /// Returns a duplicate-slot, policy, pin, duplicate-role, or Plugin
    /// registration error before mutation.
    pub fn register_local(
        &mut self,
        plugin: &dyn Plugin,
        slot: ManifestSlotV1,
        roles: Vec<String>,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
    ) -> Result<(), RuntimeError> {
        let binding = self.local_output_binding(plugin, &slot)?;
        let pin = crate::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            binding.policy().digest(),
            roles,
        )?;
        self.register_with_verified_output_policy_inner(
            plugin,
            binding,
            reducer,
            PendingRegistrationCallbacksV1 {
                driver,
                approver: None,
                approver_event_types: std::iter::empty(),
            },
            RegistrationOptions {
                registration: Some(PluginRegistrationV1::new(
                    pin,
                    PluginAvailabilityV1::Available,
                )),
                output_admission: None,
                reducer_slot: ReducerSlotV1::ByPluginId,
                manifest_slot: Some(slot),
            },
        )
    }

    /// The generated binding for a local Plugin, after its slot is known free.
    fn local_output_binding(
        &self,
        plugin: &dyn Plugin,
        slot: &ManifestSlotV1,
    ) -> Result<OutputPolicyBindingV1, RuntimeError> {
        self.ensure_manifest_slot_free(plugin, slot)?;
        Self::generated_output_binding(plugin)
    }

    /// Reject a slot another registered Plugin already holds.
    fn ensure_manifest_slot_free(
        &self,
        plugin: &dyn Plugin,
        slot: &ManifestSlotV1,
    ) -> Result<(), ManifestSlotErrorV1> {
        let taken = self
            .plugins
            .values()
            .any(|entry| entry.manifest_slot.as_ref() == Some(slot));
        if taken {
            return Err(ManifestSlotErrorV1::Duplicate {
                slot: slot.as_str().to_owned(),
                plugin: plugin.name().to_owned(),
            });
        }
        Ok(())
    }

    fn generated_output_binding(
        plugin: &dyn Plugin,
    ) -> Result<OutputPolicyBindingV1, RuntimeError> {
        Self::generated_output_binding_with_configuration_details(plugin, &[])
    }

    /// Build every generated binding. The duplicate-declaration check runs
    /// before any policy is built, so no generated binding can skip it and a
    /// type listed twice fails with the closed ownership error rather than as
    /// a malformed policy (ADR-024 Revision 1).
    fn generated_output_binding_with_configuration_details(
        plugin: &dyn Plugin,
        configuration_details: &[u8],
    ) -> Result<OutputPolicyBindingV1, RuntimeError> {
        crate::output_admission::reject_duplicate_declaration(plugin)
            .map_err(RuntimeError::from)
            .and_then(|()| {
                Self::generated_output_binding_with_budget_input_and_details(
                    plugin,
                    plugin.version(),
                    Self::generated_budget_input(plugin),
                    configuration_details,
                )
            })
            .and_then(|(policy, budget)| {
                OutputPolicyBindingV1::from_source_with_policy(
                    plugin,
                    OutputPolicySourceV1::Generated,
                    policy,
                    budget,
                    configuration_details,
                    "deterministic-local-v1",
                )
                .map_err(RuntimeError::from)
            })
    }

    /// The shared generated budget, reserving CPU for `plugin` alone.
    ///
    /// Local admission later widens the reservation table to the complete
    /// composition; see [`Self::admit_local_manifest_registration`].
    fn generated_budget_input(plugin: &dyn Plugin) -> pos_core::ExecutableBudgetPolicyInputV1 {
        pos_core::ExecutableBudgetPolicyInputV1 {
            revision: 1,
            workload_profile: pos_core::WorkloadProfileV1::Interactive,
            cut_budget_family: 0,
            max_event_bytes: 4_096,
            fidelity_budgets: [
                pos_core::FidelityBudgetV1 {
                    level: 0,
                    max_events: 1_000,
                    max_bytes: 64 * 1024 * 1024,
                    max_cpu_us: 500_000,
                    shared_host_cpu_reservation_us: 0,
                },
                pos_core::FidelityBudgetV1 {
                    level: 1,
                    max_events: 1_000,
                    max_bytes: 64 * 1024 * 1024,
                    max_cpu_us: 250_000,
                    shared_host_cpu_reservation_us: 0,
                },
                pos_core::FidelityBudgetV1 {
                    level: 2,
                    max_events: 1_000,
                    max_bytes: 16 * 1024 * 1024,
                    max_cpu_us: 50_000,
                    shared_host_cpu_reservation_us: 0,
                },
            ],
            plugin_cpu_reservations: vec![pos_core::PluginCpuReservationV1 {
                plugin_id: plugin.id(),
                cpu_reservations_us: [10; 3],
            }],
            accounting_semantics: 0,
            worldcut_meter: pos_core::WorldCutMeterIdentityV1::NotInstalled,
            max_pass_wall_duration_us: 1_000,
        }
    }

    #[cfg(test)]
    fn generated_output_binding_with_budget_input(
        plugin: &dyn Plugin,
        plugin_version: &str,
        budget_input: pos_core::ExecutableBudgetPolicyInputV1,
    ) -> Result<
        (
            pos_core::output_policy::OutputPolicyV1,
            pos_core::ExecutableBudgetPolicyV1,
        ),
        RuntimeError,
    > {
        Self::generated_output_binding_with_budget_input_and_details(
            plugin,
            plugin_version,
            budget_input,
            &[],
        )
    }

    fn generated_output_binding_with_budget_input_and_details(
        plugin: &dyn Plugin,
        plugin_version: &str,
        budget_input: pos_core::ExecutableBudgetPolicyInputV1,
        configuration_details: &[u8],
    ) -> Result<
        (
            pos_core::output_policy::OutputPolicyV1,
            pos_core::ExecutableBudgetPolicyV1,
        ),
        RuntimeError,
    > {
        let budget = pos_core::ExecutableBudgetPolicyV1::new(budget_input).map_err(|error| {
            RuntimeError::CapabilityMismatch {
                name: plugin.name().to_owned(),
                reason: error.to_string(),
            }
        })?;
        let configuration_artifact =
            crate::canonical_plugin_configuration_v1(plugin, configuration_details).map_err(
                |error| RuntimeError::CapabilityMismatch {
                    name: plugin.name().to_owned(),
                    reason: error.to_string(),
                },
            )?;
        let source = OutputPolicySourceV1::Generated;
        let mut declarations = plugin
            .capability()
            .owned_event_types
            .into_iter()
            .map(|event_type| {
                pos_core::output_policy::OutputDeclarationV1::new(
                    event_type.as_str().to_owned(),
                    pos_core::output_policy::OutputAuthorityV1::Authoritative,
                    pos_core::output_policy::OutputFidelityV1::L0,
                    4_096,
                    None,
                    None,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| RuntimeError::CapabilityMismatch {
                name: plugin.name().to_owned(),
                reason: error.to_string(),
            })?;
        declarations.sort_by(|left, right| left.event_type().cmp(right.event_type()));
        let policy = pos_core::output_policy::OutputPolicyV1::new(
            pos_core::output_policy::OutputPolicyInputV1 {
                plugin_id: plugin.id(),
                plugin_version: plugin_version.to_owned(),
                implementation_hash: source.implementation_artifact_hash(plugin),
                base_configuration_digest: crate::host_artifact_hash_v1(
                    b"pigloros.base-configuration.v1",
                    &configuration_artifact,
                ),
                executable_profile_hash: budget.digest(),
                retention_policy_hash: crate::reviewed_retention_policy_hash_v1(),
                policy_revision: 1,
                output_declarations: declarations,
            },
        )
        .map_err(|error| RuntimeError::CapabilityMismatch {
            name: plugin.name().to_owned(),
            reason: error.to_string(),
        })?;
        Ok((policy, budget))
    }

    /// Register a local Plugin with an owner-selected role pin.
    ///
    /// The metadata-derived implementation identity is scoped to this local
    /// registry and is not installed-source or release evidence.
    ///
    /// # Errors
    /// Returns a registration or closed composition error before mutation.
    pub fn register_pinned_generated(
        &mut self,
        plugin: &dyn Plugin,
        registration: PluginRegistrationV1,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
    ) -> Result<(), RuntimeError> {
        self.register_pinned_generated_with_approver(
            plugin,
            registration,
            reducer,
            driver,
            None,
            std::iter::empty(),
        )
    }

    /// Register a pinned local Plugin with an optional action approver.
    ///
    /// # Errors
    /// Returns a registration or closed composition error before mutating the registry.
    pub fn register_pinned_generated_with_approver(
        &mut self,
        plugin: &dyn Plugin,
        registration: PluginRegistrationV1,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
        approver: Option<Box<dyn ActionApprover>>,
        approver_event_types: impl IntoIterator<Item = Kind>,
    ) -> Result<(), RuntimeError> {
        let binding = Self::generated_output_binding(plugin)?;
        self.register_with_verified_output_policy_inner(
            plugin,
            binding,
            reducer,
            PendingRegistrationCallbacksV1 {
                driver,
                approver,
                approver_event_types,
            },
            RegistrationOptions {
                registration: Some(registration),
                output_admission: None,
                reducer_slot: ReducerSlotV1::ByPluginId,
                manifest_slot: None,
            },
        )
    }

    /// Register a plugin with a generated policy and action approver.
    ///
    /// # Errors
    /// Returns policy-construction, capability, or registration errors.
    pub fn register_generated_with_approver(
        &mut self,
        plugin: &dyn Plugin,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
        approver: Option<Box<dyn ActionApprover>>,
        approver_event_types: impl IntoIterator<Item = Kind>,
    ) -> Result<(), RuntimeError> {
        let binding = Self::generated_output_binding(plugin)?;
        self.register_with_verified_output_policy_inner(
            plugin,
            binding,
            reducer,
            PendingRegistrationCallbacksV1 {
                driver,
                approver,
                approver_event_types,
            },
            RegistrationOptions {
                registration: None,
                output_admission: None,
                reducer_slot: ReducerSlotV1::ByPluginId,
                manifest_slot: None,
            },
        )
    }

    /// Register a Plugin with a complete host-authorized output binding.
    ///
    /// Release registration has no policy-only or generated fallback.  The
    /// installed authority resolves the exact implementation, configuration,
    /// execution-profile, and retention artifacts; the runtime validates and
    /// mints the retained closure before mutating the registry.
    ///
    /// # Errors
    /// Returns a registration, identity, artifact, or capability error before
    /// mutating the registry.
    #[cfg(any(test, feature = "test-support"))]
    pub fn register_with_verified_output_policy(
        &mut self,
        plugin: &dyn Plugin,
        binding: OutputPolicyBindingV1,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
    ) -> Result<(), RuntimeError> {
        self.register_with_verified_output_policy_and_approver(
            plugin,
            binding,
            reducer,
            driver,
            None,
            std::iter::empty(),
        )
    }

    /// Register a Plugin with a verified closure and optional action approver.
    ///
    /// # Errors
    /// Returns the runtime registration or output-admission error when the
    /// authority, ownership, or approver route is invalid.
    #[cfg(any(test, feature = "test-support"))]
    pub fn register_with_verified_output_policy_and_approver(
        &mut self,
        plugin: &dyn Plugin,
        binding: OutputPolicyBindingV1,
        reducer: Option<Box<dyn Reducer>>,
        driver: Option<Box<dyn Driver>>,
        approver: Option<Box<dyn ActionApprover>>,
        approver_event_types: impl IntoIterator<Item = Kind>,
    ) -> Result<(), RuntimeError> {
        self.register_with_verified_output_policy_inner(
            plugin,
            binding,
            reducer,
            PendingRegistrationCallbacksV1 {
                driver,
                approver,
                approver_event_types,
            },
            RegistrationOptions {
                registration: None,
                output_admission: None,
                reducer_slot: ReducerSlotV1::ByName,
                manifest_slot: None,
            },
        )
    }

    /// Register one installed Plugin with its verified callbacks and exact
    /// available session pin.
    ///
    /// Wave 8 has no installed EPF1 execution profile, so no binding can carry
    /// installed profile provenance. This seam therefore fails closed before
    /// any registry mutation; the installed success path arrives with Wave 9
    /// (#467/#462) together with a real installed EPF1.
    ///
    /// # Errors
    /// Always returns [`crate::OutputAdmissionErrorV1::ArtifactInvalid`] for
    /// `EPF1` without mutating the registry.
    pub fn register_installed_output<P: Plugin>(
        &mut self,
        _plugin: &P,
        _binding: OutputPolicyBindingV1,
        _registration: PluginRegistrationV1,
        _reducer: Option<Box<dyn Reducer>>,
    ) -> Result<(), RuntimeError> {
        Err(crate::OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }.into())
    }

    /// Register one installed Plugin in its owner-preassigned stable slot.
    ///
    /// Wave 8 has no installed EPF1 execution profile, so this seam fails
    /// closed before any registry mutation exactly like
    /// [`Self::register_installed_output`]. The manifest-slot success path
    /// arrives with Wave 9 (#467/#462). This method never mints an owner
    /// receipt or claims Replay.
    ///
    /// # Errors
    /// Always returns [`crate::OutputAdmissionErrorV1::ArtifactInvalid`] for
    /// `EPF1` without mutating the registry.
    pub fn register_installed_output_in_manifest_slot<P: Plugin>(
        &mut self,
        _plugin: &P,
        _binding: OutputPolicyBindingV1,
        _registration: PluginRegistrationV1,
        _reducer: Option<Box<dyn Reducer>>,
        _stable_slot: &str,
    ) -> Result<(), RuntimeError> {
        Err(crate::OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }.into())
    }

    fn register_with_verified_output_policy_inner<I: IntoIterator<Item = Kind>>(
        &mut self,
        plugin: &dyn Plugin,
        binding: OutputPolicyBindingV1,
        reducer: Option<Box<dyn Reducer>>,
        callbacks: PendingRegistrationCallbacksV1<I>,
        options: RegistrationOptions,
    ) -> Result<(), RuntimeError> {
        self.prepare_registration(plugin, binding, reducer, callbacks, options, None)
            .and_then(|prepared| self.install_prepared(prepared))
    }

    fn registration_context(
        &self,
        plugin: &dyn Plugin,
    ) -> Result<(PluginId, String, Capability), RuntimeError> {
        let id = plugin.id();
        let name = plugin.name().to_owned();

        if self.plugins.contains_key(&id) {
            return Err(RuntimeError::DuplicatePlugin { id, name });
        }

        Ok((id, name, plugin.capability()))
    }

    /// Resolve the registration context, then apply the reserved-type checks
    /// and the shared exclusive-ownership check before any other
    /// registration check or registry mutation (ADR-024 Revision 1 Decision 2).
    ///
    /// The order is fixed: a `PluginId` already in the registry fails first
    /// with [`RuntimeError::DuplicatePlugin`], so registering the same Plugin
    /// twice reports the duplicate registration, not a duplicate owner of
    /// its own types. Only a distinct registration that claims an owned
    /// type reaches [`PluginCompositionErrorV1::DuplicateEventTypeOwner`].
    ///
    /// `replacing` names the registration an ADR-119 swap replaces: the
    /// ownership check ignores its types, and the `PluginId` check does not.
    fn owned_registration_context(
        &self,
        plugin: &dyn Plugin,
        replacing: Option<PluginId>,
    ) -> Result<(PluginId, String, Capability), RuntimeError> {
        self.registration_context(plugin).and_then(|context| {
            Self::validate_reserved_owned_event_types(&context.1, &context.2)
                .and_then(|()| {
                    let owned = &context.2.owned_event_types;
                    self.validate_exclusive_event_types(owned, replacing)
                        .map_err(RuntimeError::from)
                })
                .map(|()| context)
        })
    }

    /// The one shared ownership check of every registration path that
    /// installs owned Event types (ADR-024 Revision 1 Decisions 1-3, 7).
    ///
    /// Its within-declaration arm (the first repeat of an earlier `Kind`) has
    /// the same semantics as `output_admission::reject_duplicate_declaration`.
    ///
    /// It rejects a type listed twice in one declaration, a type another
    /// registration already owns, and a host pre-registered type that no
    /// Plugin may claim. It reads the registry only, so a rejection leaves
    /// the registry unchanged, whichever overlapping Plugin registers first.
    /// An ADR-119 swap passes the primary it replaces as `replacing`, whose
    /// types the check then ignores.
    fn validate_exclusive_event_types(
        &self,
        owned_event_types: &[Kind],
        replacing: Option<PluginId>,
    ) -> Result<(), PluginCompositionErrorV1> {
        owned_event_types
            .iter()
            .enumerate()
            .find(|&(index, kind)| {
                owned_event_types[..index].contains(kind)
                    || !plugin_claimable_event_type(kind)
                    || self
                        .entries_other_than(replacing)
                        .any(|entry| entry.owned_event_types.contains(kind))
            })
            .map_or(Ok(()), |(_, kind)| {
                Err(PluginCompositionErrorV1::DuplicateEventTypeOwner {
                    event_type: kind.as_str().to_owned(),
                })
            })
    }

    /// Verify a test-support output admission and claim the Event types its
    /// declarations derive, through the same shared ownership check.
    ///
    /// It then captures the Driver's registration snapshot through the shared
    /// Driver rule (ADR-021 Revision 4 Decision 1).
    #[cfg(any(test, feature = "test-support"))]
    fn claim_test_admission(
        &self,
        admission: Result<OutputAdmissionV1, crate::OutputAdmissionErrorV1>,
        driver: &dyn Driver,
    ) -> Result<(OutputAdmissionV1, Vec<Kind>, DriverEventObservation), RuntimeError> {
        admission.map_err(RuntimeError::from).and_then(|admission| {
            let owned_event_types: Vec<Kind> = admission
                .policy()
                .fields()
                .output_declarations
                .iter()
                .map(|declaration| Kind::new(declaration.event_type()))
                .collect();
            self.validate_exclusive_event_types(&owned_event_types, None)
                .and_then(|()| DriverEventObservation::capture_driver(driver))
                .map_err(RuntimeError::from)
                .map(|observation| (admission, owned_event_types, observation))
        })
    }

    /// Reject a role another registration holds, ignoring the registration
    /// an ADR-119 swap replaces (`replacing`).
    fn validate_registration_roles(
        &self,
        registration: &PluginRegistrationV1,
        replacing: Option<PluginId>,
    ) -> Result<(), PluginCompositionErrorV1> {
        let duplicate = registration.pin().roles().iter().find(|role| {
            self.entries_other_than(replacing).any(|entry| {
                entry
                    .registration
                    .as_ref()
                    .is_some_and(|registered| registered.pin().roles().contains(role))
            })
        });
        duplicate.map_or(Ok(()), |role| {
            Err(PluginCompositionErrorV1::DuplicateRole { role: role.clone() })
        })
    }

    fn validate_reserved_owned_event_types(
        name: &str,
        cap: &Capability,
    ) -> Result<(), RuntimeError> {
        RESERVED_OWNERSHIP_V1
            .iter()
            .find_map(|rule| reserved_ownership_error(name, &cap.owned_event_types, rule))
            .map_or(Ok(()), Err)
    }

    fn install_reducer(
        &mut self,
        id: PluginId,
        name: &str,
        reducer: Option<Box<dyn Reducer>>,
        slot: ReducerSlotV1,
    ) -> Result<(), RuntimeError> {
        if let Some(reducer) = reducer {
            match slot {
                // The projection registry enforces the canonical name bound
                // and PluginId uniqueness before it adds the slot.
                ReducerSlotV1::ByPluginId => {
                    self.projections
                        .register_installed_reducer(id, name, reducer)
                        .map_err(|error| RuntimeError::CapabilityMismatch {
                            name: name.to_owned(),
                            reason: format!("installed projection slot rejected: {error:?}"),
                        })?;
                }
                #[cfg(any(test, feature = "test-support"))]
                ReducerSlotV1::ByName => self.projections.register(name, reducer),
            }
        }
        Ok(())
    }

    /// Returns `true` if a plugin with this id is registered.
    #[must_use]
    pub fn contains(&self, id: &PluginId) -> bool {
        self.plugins.contains_key(id)
    }

    /// Number of registered plugins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Returns `true` if no plugins are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Iterate over plugin names in registration order.
    pub fn plugin_names(&self) -> impl Iterator<Item = &str> {
        self.plugins.values().map(plugin_name)
    }

    /// Replay identities of the retained output-policy closures, in registration order.
    ///
    /// Test support for configuration-identity checks only. Production code reads the admitted
    /// roster through [`Self::manifest_plugin_roster`], which is keyed by slot and `PluginId`.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn retained_closure_replay_identities(&self) -> Vec<Hash> {
        let admissions = self
            .plugins
            .values()
            .filter_map(|entry| entry.output_admission.as_ref());
        admissions
            .filter_map(OutputAdmissionV1::closure)
            .map(OutputPolicyClosureV1::replay_identity_digest)
            .collect()
    }

    /// One row per registered Plugin, in registration order: its sorted owned Event types and
    /// the exact canonical bytes of its retained output-policy closure, if it has one.
    ///
    /// Test support for rollback snapshots only: a rejected registration must leave every row,
    /// including a Plugin without a closure and its owned Event types, unchanged.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn plugin_ownership_rows(&self) -> Vec<(Vec<String>, Option<Vec<u8>>)> {
        self.plugins.values().map(plugin_ownership_row).collect()
    }

    /// Register a direct driver in an explicit test-support harness.
    ///
    /// Ordinary builds cannot call this helper without the test-support feature.
    ///
    /// # Panics
    /// Panics when the shared Driver rule rejects the Driver's cursor
    /// subscription, unlike `register_driver`, which returns the error.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn register_test_driver(&mut self, driver: Box<dyn Driver>) {
        self.register_test_driver_with_configuration_details(driver, &[]);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn register_test_driver_with_configuration_details(
        &mut self,
        driver: Box<dyn Driver>,
        configuration_details: &[u8],
    ) {
        let plugin_id = pos_core::ids::PluginId::new();
        let plugin = GeneratedDriverPlugin {
            id: plugin_id,
            name: driver.name(),
        };
        let binding = Self::generated_output_binding_with_configuration_details(
            &plugin,
            configuration_details,
        )
        .unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!(
                "generated test-driver binding failed: {error}"
            )))
        });
        self.register_test_driver_with_verified_output_policy(plugin_id, binding, driver)
            .unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "generated test-driver registration failed: {error}"
                )))
            });
    }

    /// Register a direct fixture driver with a host-verified output binding.
    ///
    /// This test-support helper is for integration fixtures that exercise the
    /// production admission path without defining a full Plugin descriptor.
    /// The binding retains the complete closure before the driver is visible.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn register_test_driver_with_verified_output_policy(
        &mut self,
        plugin_id: PluginId,
        binding: OutputPolicyBindingV1,
        driver: Box<dyn Driver>,
    ) -> Result<(), RuntimeError> {
        if self.plugins.contains_key(&plugin_id) {
            return Err(RuntimeError::DuplicatePlugin {
                id: plugin_id,
                name: driver.name().to_owned(),
            });
        }
        let (policy, budget, artifacts, _source, owner_token) = binding.into_parts();
        let closure = OutputPolicyClosureV1::from_artifacts(
            &policy.to_canonical_cbor(),
            &budget.to_canonical_cbor(),
            artifacts.implementation_artifact(),
            artifacts.configuration_artifact(),
            artifacts.execution_profile_artifact(),
            artifacts.retention_policy_artifact(),
        )?;
        let plugin_version = closure.output_policy().fields().plugin_version.clone();
        let (admission, owned_event_types, event_observation) = self.claim_test_admission(
            OutputAdmissionV1::try_new_verified(plugin_id, &plugin_version, closure, owner_token),
            driver.as_ref(),
        )?;
        let name = driver.name().to_owned();
        let owner_id = self.factual_owner_id_for(None, admission.closure(), &name);
        self.plugins.insert(
            plugin_id,
            PluginEntry {
                name,
                version: plugin_version,
                owned_event_types,
                from_plugin: false,
                driver: Some(driver),
                approver: None,
                last_tick: None,
                event_cursor: Seq::ZERO,
                registration: None,
                output_admission: Some(admission),
                manifest_slot: None,
                event_observation,
                pass_state: PassState::new(owner_id),
                chain: StepChainV1::Lookup,
            },
        );
        // A Plugin registered outside a manifest slot can never match the
        // prepared batch, so drop the batch rather than leave it admissible.
        self.manifest_batch = None;
        self.registration_revision += 1;
        Ok(())
    }

    /// Register a driver without an output declaration.
    ///
    /// Drivers registered here can process empty steps. The entry owns no Event
    /// type, so the shared Driver output vetting rejects any proposed Event.
    /// The entry is unpinned, so this seam exists only for tests and explicit
    /// `test-support` builds; production Plugins use a verified policy binding.
    ///
    /// # Errors
    /// Returns [`PluginCompositionErrorV1::CursorSubscriptionToConsentSensitiveType`]
    /// without changing the registry when a cursor-based Driver subscribes to
    /// a consent-sensitive type (ADR-021 Revision 4 Decision 1).
    #[cfg(any(test, feature = "test-support"))]
    pub fn register_driver(&mut self, driver: Box<dyn Driver>) -> Result<(), RuntimeError> {
        DriverEventObservation::capture_driver(driver.as_ref())
            .map(|event_observation| self.insert_undeclared_driver(driver, event_observation))
            .map_err(RuntimeError::from)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn insert_undeclared_driver(
        &mut self,
        driver: Box<dyn Driver>,
        event_observation: DriverEventObservation,
    ) {
        self.restored_binding = None;
        let plugin_id = PluginId::new();
        let name = driver.name().to_owned();
        let owner_id = self.factual_owner_id_for(None, None, &name);
        self.plugins.insert(
            plugin_id,
            PluginEntry {
                name,
                version: "0.1.0".to_owned(),
                owned_event_types: Vec::new(),
                from_plugin: false,
                driver: Some(driver),
                approver: None,
                last_tick: None,
                event_cursor: Seq::ZERO,
                registration: None,
                output_admission: None,
                manifest_slot: None,
                event_observation,
                pass_state: PassState::new(owner_id),
                chain: StepChainV1::Lookup,
            },
        );
        // A Plugin registered outside a manifest slot can never match the
        // prepared batch, so drop the batch rather than leave it admissible.
        self.manifest_batch = None;
        self.registration_revision += 1;
    }

    #[cfg(test)]
    pub(crate) fn register_test_driver_with_output_policy(
        &mut self,
        plugin_id: PluginId,
        plugin_version: &str,
        policy: pos_core::output_policy::OutputPolicyV1,
        budget: pos_core::ExecutableBudgetPolicyV1,
        driver: Box<dyn Driver>,
    ) -> Result<(), RuntimeError> {
        if self.plugins.contains_key(&plugin_id) {
            return Err(RuntimeError::DuplicatePlugin {
                id: plugin_id,
                name: driver.name().to_owned(),
            });
        }
        let (admission, owned_event_types, event_observation) = self.claim_test_admission(
            OutputAdmissionV1::try_new(plugin_id, plugin_version, policy, budget),
            driver.as_ref(),
        )?;
        let name = driver.name().to_owned();
        let owner_id = self.factual_owner_id_for(None, admission.closure(), &name);
        self.plugins.insert(
            plugin_id,
            PluginEntry {
                name,
                version: plugin_version.to_owned(),
                owned_event_types,
                from_plugin: false,
                driver: Some(driver),
                approver: None,
                last_tick: None,
                event_cursor: Seq::ZERO,
                registration: None,
                output_admission: Some(admission),
                manifest_slot: None,
                event_observation,
                pass_state: PassState::new(owner_id),
                chain: StepChainV1::Lookup,
            },
        );
        // A Plugin registered outside a manifest slot can never match the
        // prepared batch, so drop the batch rather than leave it admissible.
        self.manifest_batch = None;
        self.registration_revision += 1;
        Ok(())
    }

    /// Submit a proposed action through the capability-checked envelope (ADR-057).
    ///
    /// The complete capability, payload, and approver invocation runs inside
    /// the Timeline's ADR-060 `ProposedAction` fence. This is a live-only
    /// boundary: replay accepts a [`pos_state::ProjectionRegistry`] and never
    /// receives a [`PluginRegistry`], so replay cannot submit actions.
    ///
    /// # Errors
    /// Returns a closed erasure error when the host fence is unavailable or
    /// frozen, or [`ActionSubmissionError::Rejected`] when capability,
    /// payload, ownership, or domain validation fails.
    pub fn submit_action(
        &self,
        timeline: pos_core::ids::TimelineId,
        proposal: &ProposedAction,
    ) -> Result<EventDraft, ActionSubmissionError> {
        let gate = self
            .erasure_gate
            .as_ref()
            .ok_or(ActionSubmissionError::ErasureOperationUnavailable)?;
        let mut result = Err(ActionSubmissionError::ErasureOperationUnavailable);
        let mut approve = || {
            result = self.approve_action(proposal);
        };
        gate.with_fence(
            timeline,
            ErasureProtectedOperationV1::ProposedAction,
            &mut approve,
        )
        .map_err(ActionSubmissionError::from)?;
        result
    }

    fn approve_action(
        &self,
        proposal: &ProposedAction,
    ) -> Result<EventDraft, ActionSubmissionError> {
        self.check_action_envelope(proposal).map_err(|reason| {
            ActionRejectionOriginV1::Registry.action_submission_rejection(reason)
        })?;
        self.approve_action_draft(proposal)
    }

    fn check_action_envelope(&self, proposal: &ProposedAction) -> Result<(), ActionRejected> {
        if self.run_mode == RunMode::Replay {
            return Err(ActionRejected::UnknownEventType);
        }
        if proposal.payload.len() > MAX_PROPOSED_ACTION_PAYLOAD_BYTES {
            return Err(ActionRejected::PayloadTooLarge {
                size: proposal.payload.len(),
                max: MAX_PROPOSED_ACTION_PAYLOAD_BYTES,
            });
        }

        let expected_capability = format!("{}.submit", proposal.event_type.as_str());
        if proposal.capability.as_str() != expected_capability {
            return Err(ActionRejected::CapabilityNotGranted);
        }
        Ok(())
    }

    /// Run the owning approver and check its draft, tagging each refusal with
    /// its ADR-141 §2 origin. The approver's own `Err` is tagged before the
    /// draft checks run, so it is never reported as an approved-output refusal.
    fn approve_action_draft(
        &self,
        proposal: &ProposedAction,
    ) -> Result<EventDraft, ActionSubmissionError> {
        let (approver, admission) = self
            .action_approver_and_admission(&proposal.event_type)
            .map_err(|reason| {
                ActionRejectionOriginV1::Registry.action_submission_rejection(reason)
            })?;
        let draft = Self::approved_action_draft(proposal, approver)?;
        admission.validate_action(&draft).map_err(|error| {
            ActionRejectionOriginV1::ApprovedOutput.action_submission_rejection(
                ActionRejected::DomainValidationFailed(format!(
                    "action output admission failed: {error}"
                )),
            )
        })?;
        Ok(draft)
    }

    /// The owning approver's draft for `proposal`, tagged `Approver` when the
    /// approver refuses and `ApprovedOutput` when its draft fails the checks.
    fn approved_action_draft(
        proposal: &ProposedAction,
        approver: &dyn ActionApprover,
    ) -> Result<EventDraft, ActionSubmissionError> {
        let raw_draft = approver.approve(proposal).map_err(|reason| {
            ActionRejectionOriginV1::Approver.action_submission_rejection(reason)
        })?;
        Self::validate_approver_draft(proposal, raw_draft).map_err(|reason| {
            ActionRejectionOriginV1::ApprovedOutput.action_submission_rejection(reason)
        })
    }

    fn action_approver_and_admission(
        &self,
        event_type: &Kind,
    ) -> Result<(&dyn ActionApprover, &OutputAdmissionV1), ActionRejected> {
        let Some(plugin_id) = self.approver_map.get(event_type) else {
            return Err(ActionRejected::UnknownEventType);
        };
        let Some(entry) = self.plugins.get(plugin_id) else {
            return Err(ActionRejected::UnknownEventType);
        };
        let Some(approver) = entry.approver.as_deref() else {
            return Err(ActionRejected::UnknownEventType);
        };
        let Some(admission) = entry.output_admission.as_ref() else {
            return Err(ActionRejected::DomainValidationFailed(
                "action approver has no bound output policy".to_owned(),
            ));
        };
        Ok((approver, admission))
    }

    fn validate_approver_draft(
        proposal: &ProposedAction,
        draft: EventDraft,
    ) -> Result<EventDraft, ActionRejected> {
        if draft.entity != proposal.actor_entity_id {
            return Err(ActionRejected::DomainValidationFailed(
                "approver returned an event for a different actor".to_owned(),
            ));
        }
        if draft.event_type != proposal.event_type {
            return Err(ActionRejected::DomainValidationFailed(
                "approver returned an event for a different event type".to_owned(),
            ));
        }
        Self::validate_approver_payload(&draft).map(|()| draft)
    }

    const fn validate_approver_payload(draft: &EventDraft) -> Result<(), ActionRejected> {
        if draft.payload.len() > MAX_PROPOSED_ACTION_PAYLOAD_BYTES {
            Err(ActionRejected::PayloadTooLarge {
                size: draft.payload.len(),
                max: MAX_PROPOSED_ACTION_PAYLOAD_BYTES,
            })
        } else {
            Ok(())
        }
    }

    /// Return the action approver registered for the given event type, if any.
    #[must_use]
    #[cfg(test)]
    fn approver_for(&self, event_type: &Kind) -> Option<&dyn ActionApprover> {
        self.approver_map
            .get(event_type)
            .and_then(|plugin_id| self.plugins.get(plugin_id))
            .and_then(|entry| entry.approver.as_deref())
    }

    /// Step ready drivers on cadence, returning all drafts from eligible plugins.
    ///
    /// Only drivers whose `tick_interval()` has elapsed since their last tick
    /// will fire. First-tick drivers always fire. `ancestry` is the
    /// Timeline's Fork ancestry from [`pos_core::fork_ancestry()`]; every scope
    /// in it must permit `PluginInput`. The registry is store-agnostic and
    /// trusts each `TimelineMeta`, so the host must never assemble the chain
    /// by hand.
    ///
    /// # Errors
    /// Propagates any [`RuntimeError`] from drivers. Returns
    /// [`RuntimeError::CadenceOverflow`] before snapshot creation or driver mutation
    /// when a prior tick plus the configured interval cannot fit in `u128` nanoseconds.
    /// Returns the closed erasure error for an invalid ancestry or a denying scope.
    ///
    /// # Panics
    ///
    /// Panics only if the registry's internal due-driver set refers to an entry
    /// whose registered driver disappeared without passing through a public API.
    pub fn tick_cadenced(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        now_ns: u128,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.ensure_live_execution()
            .and_then(|()| self.reject_participant_bound_drivers())
            .and_then(|()| {
                self.with_erasure_mut_fence(
                    timeline,
                    ancestry,
                    ErasureProtectedOperationV1::PluginInput,
                    |registry| registry.tick_cadenced_live(timeline, now_ns),
                )
            })
    }

    fn tick_cadenced_live(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        now_ns: u128,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.ensure_no_pending_step()?;
        self.reject_unanchored_drivers()?;
        self.validate_operation(timeline, &OperationContext::Public, Seq::ZERO, None)?;
        self.restored_binding = None;
        let mut all_drafts = Vec::new();
        let mut due_driver_ids = HashSet::new();
        let mut seen_subscriptions = HashSet::new();
        let mut due_subscriptions = Vec::new();

        for (id, entry) in &self.plugins {
            if let Some(driver) = entry.driver.as_deref() {
                let interval_ns = driver.tick_interval().as_nanos();
                let ready = match entry.last_tick {
                    Some(previous_ns) => {
                        let due_at = previous_ns.checked_add(interval_ns).ok_or_else(|| {
                            RuntimeError::CadenceOverflow {
                                driver: entry.name.clone(),
                                previous_ns,
                                interval_ns,
                            }
                        })?;
                        now_ns >= due_at
                    }
                    None => true,
                };
                if ready {
                    due_driver_ids.insert(*id);
                    extend_unique_subscriptions(
                        &mut due_subscriptions,
                        &mut seen_subscriptions,
                        driver.subscriptions(),
                    );
                }
            }
        }

        self.authorize_snapshot_subscriptions(
            timeline,
            Seq::ZERO,
            &OperationContext::Public,
            due_subscriptions.iter(),
        )?;
        // Public cadence admits no projection subscriptions. The consent
        // check above rejects them before any state is materialized.
        let snapshot = ObservationSnapshot::default();
        let mut stepped_driver_ids = Vec::new();
        let result = (|| {
            for (id, entry) in &mut self.plugins {
                let Some(driver) = entry.driver.as_mut() else {
                    continue;
                };
                if due_driver_ids.remove(id) {
                    stepped_driver_ids.push(*id);
                    let observations = snapshot.view_for(driver.subscriptions());
                    let output = invoke_driver(driver.as_mut(), timeline, observations)?;
                    validate_driver_output(entry, &output)?;
                    all_drafts.extend(staged_drafts(output));
                }
            }
            debug_assert!(due_driver_ids.is_empty());
            self.validate_protected_drafts(
                timeline,
                &OperationContext::Public,
                Seq::ZERO,
                &all_drafts,
            )?;
            Ok(all_drafts)
        })();
        match result {
            Ok(drafts) => {
                let stepped_driver_ids = stepped_driver_ids.into_iter().collect::<HashSet<_>>();
                for (id, entry) in &mut self.plugins {
                    if stepped_driver_ids.contains(id) {
                        entry.last_tick = Some(now_ns);
                        reset_admission_usage(entry);
                    }
                }
                Ok(drafts)
            }
            Err(error) => {
                let _ = self.abort_drivers(&stepped_driver_ids);
                Err(error)
            }
        }
    }

    /// Step cadence-ready Drivers against one host-owned immutable-prefix
    /// anchor, staging Driver and cadence state until commit or abort.
    ///
    /// # Errors
    /// Returns [`RuntimeError::PendingDriverStep`] when a prior anchored step is
    /// still pending, [`RuntimeError::CadenceOverflow`] when cadence arithmetic
    /// overflows, or propagates a selected Driver or draft validation error.
    ///
    /// # Panics
    /// Panics only if the internally collected due-Driver identifiers stop
    /// referring to their registered entries without passing through a public API.
    pub fn tick_cadenced_anchored(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        now_ns: u128,
        observed_through: Seq,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.step_anchored_transaction(
            timeline,
            ancestry,
            observed_through,
            AnchoredSelection::Cadenced { now_ns },
            PassInputs::committed(&[]),
            &OperationContext::Public,
        )
    }

    /// Step cadence-ready Drivers with a host-filtered committed Event prefix.
    ///
    /// # Errors
    /// Returns a staged-step, cadence, Driver, draft validation, or closed
    /// erasure error.
    pub fn tick_cadenced_anchored_with_events(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        now_ns: u128,
        observed_through: Seq,
        committed_events: &[Event],
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.step_anchored_transaction(
            timeline,
            ancestry,
            observed_through,
            AnchoredSelection::Cadenced { now_ns },
            PassInputs::committed(committed_events),
            &OperationContext::Public,
        )
    }

    /// Step cadence-ready Drivers under a host-issued protected capability.
    ///
    /// # Errors
    /// Returns a consent, staged-step, cadence, Driver, draft validation, or
    /// closed erasure error.
    pub fn tick_cadenced_anchored_protected(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        now_ns: u128,
        observed_through: Seq,
        token: ConsentCapabilityToken,
        now_secs: u64,
        committed_events: &[Event],
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.step_anchored_transaction(
            timeline,
            ancestry,
            observed_through,
            AnchoredSelection::Cadenced { now_ns },
            PassInputs::committed(committed_events),
            &OperationContext::Protected { token, now_secs },
        )
    }

    /// Number of plugins that have a driver registered.
    #[must_use]
    pub fn driver_count(&self) -> usize {
        self.plugins.values().filter(|e| e.driver.is_some()).count()
    }

    /// The Intervention targets the registered Drivers declared at
    /// registration, in registration order, each distinct target once.
    #[must_use]
    pub fn declared_intervention_targets(&self) -> Vec<InterventionTargetV1> {
        let mut targets: Vec<InterventionTargetV1> = Vec::new();
        for target in self
            .plugins
            .values()
            .flat_map(|entry| &entry.event_observation.intervention_targets)
        {
            if !targets.contains(target) {
                targets.push(target.clone());
            }
        }
        targets
    }

    /// What each registered Driver declared it observes, in registration
    /// order; an entry without a Driver contributes nothing.
    #[must_use]
    pub fn declared_driver_observations(&self) -> Vec<DeclaredDriverObservationV1> {
        self.plugins
            .values()
            .filter(|entry| entry.driver.is_some())
            .map(|entry| entry.event_observation.declared())
            .collect()
    }

    /// Step all plugins that have a driver, collecting their event drafts.
    ///
    /// Calls `driver.step(timeline, observations)` on each plugin that registered a driver.
    /// Returns all drafts from all drivers in registration order. `ancestry` is
    /// the Timeline's Fork ancestry from [`pos_core::fork_ancestry()`]; every
    /// scope in it must permit `PluginInput`. The registry is store-agnostic
    /// and trusts each `TimelineMeta`, so the host must never assemble the
    /// chain by hand. Like the anchored variants, a refused fence aborts any
    /// pending step.
    ///
    /// # Errors
    /// Propagates any [`RuntimeError`] from drivers, or returns the closed
    /// erasure error for an invalid ancestry or a denying scope.
    pub fn step_all(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.ensure_live_execution()
            .and_then(|()| self.reject_participant_bound_drivers())
            .and_then(|()| {
                self.with_erasure_mut_fence(
                    timeline,
                    ancestry,
                    ErasureProtectedOperationV1::PluginInput,
                    |registry| registry.step_all_live(timeline, ancestry),
                )
            })
    }

    fn step_all_live(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.ensure_no_pending_step()?;
        self.reject_unanchored_drivers()?;
        self.validate_operation(timeline, &OperationContext::Public, Seq::ZERO, None)?;
        self.restored_binding = None;
        let snapshot =
            self.snapshot_for_tick(timeline, ancestry, Seq::ZERO, &OperationContext::Public)?;
        let (all_drafts, staged_driver_ids) =
            self.collect_live_driver_outputs(timeline, &snapshot)?;
        if let Err(error) = self.validate_protected_drafts(
            timeline,
            &OperationContext::Public,
            Seq::ZERO,
            &all_drafts,
        ) {
            let _ = self.abort_drivers(&staged_driver_ids);
            return Err(error);
        }
        self.plugins.values().for_each(reset_admission_usage);
        Ok(all_drafts)
    }

    fn collect_live_driver_outputs(
        &mut self,
        timeline: TimelineId,
        snapshot: &ObservationSnapshot,
    ) -> Result<(Vec<EventDraft>, Vec<PluginId>), RuntimeError> {
        let mut all_drafts = Vec::new();
        let mut staged_driver_ids = Vec::new();
        let mut step_error = None;
        for (plugin_id, entry) in &mut self.plugins {
            if let Some(driver) = entry.driver.as_mut() {
                staged_driver_ids.push(*plugin_id);
                let observations = snapshot.view_for(driver.subscriptions());
                let step_result = invoke_driver(driver.as_mut(), timeline, observations)
                    .and_then(|output| validate_driver_output(entry, &output).map(|()| output));
                match step_result {
                    Ok(output) => all_drafts.extend(staged_drafts(output)),
                    Err(error) => {
                        step_error = Some(error);
                        break;
                    }
                }
            }
        }
        if let Some(error) = step_error {
            let _ = self.abort_drivers(&staged_driver_ids);
            return Err(error);
        }
        Ok((all_drafts, staged_driver_ids))
    }

    /// Step every Driver against one host-owned immutable-prefix anchor,
    /// staging Driver state until commit or abort.
    ///
    /// Every anchored and cadenced entry point takes `ancestry`, the
    /// Timeline's Fork ancestry from [`pos_core::fork_ancestry()`]. The
    /// registry is store-agnostic and trusts each `TimelineMeta`, so the host
    /// must never assemble the chain by hand; an invalid chain or any denying
    /// scope fails the pass with the closed erasure error.
    ///
    /// # Errors
    /// Returns [`RuntimeError::PendingDriverStep`] when a prior anchored step is
    /// still pending, or propagates a Driver or draft validation error.
    ///
    /// # Panics
    /// Panics only if the internally collected Driver identifiers stop
    /// referring to their registered entries without passing through a public API.
    pub fn step_all_anchored(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        observed_through: Seq,
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.step_anchored_transaction(
            timeline,
            ancestry,
            observed_through,
            AnchoredSelection::All,
            PassInputs::committed(&[]),
            &OperationContext::Public,
        )
    }

    /// Step all Drivers with a host-filtered committed Event prefix.
    ///
    /// # Errors
    /// Returns a staged-step, Driver, draft validation, or closed erasure error.
    pub fn step_all_anchored_with_events(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        observed_through: Seq,
        committed_events: &[Event],
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.step_anchored_transaction(
            timeline,
            ancestry,
            observed_through,
            AnchoredSelection::All,
            PassInputs::committed(committed_events),
            &OperationContext::Public,
        )
    }

    /// Step every Driver under a host-issued protected capability.
    ///
    /// # Errors
    /// Returns a consent, staged-step, Driver, draft validation, or closed
    /// erasure error.
    pub fn step_all_anchored_protected(
        &mut self,
        timeline: pos_core::ids::TimelineId,
        ancestry: &[TimelineMeta],
        observed_through: Seq,
        token: ConsentCapabilityToken,
        now_secs: u64,
        committed_events: &[Event],
    ) -> Result<Vec<pos_core::event::EventDraft>, RuntimeError> {
        self.step_anchored_transaction(
            timeline,
            ancestry,
            observed_through,
            AnchoredSelection::All,
            PassInputs::committed(committed_events),
            &OperationContext::Protected { token, now_secs },
        )
    }
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::catalogue::{seal_catalogue_bundle, CatalogueEvidenceV1, CatalogueLinksV1};
    use super::test_ext::{TestErrorExt, TestValueExt};
    use super::*;
    use crate::driver::{ObservationView, SnapshotAnchor, StepOutput};
    use pos_core::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::{CanonicalBytes, EventDraft, Kind, SchemaVersion},
        ids::{EntityId, EventId, PluginId, TimelineId},
        output_policy::{
            OutputAuthorityV1, OutputDeclarationV1, OutputFidelityV1, OutputPolicyInputV1,
            OutputPolicyV1,
        },
        Capability, ConsentGrantPolicyV1, ConsentRevokedV1, CoreError, ErasureContainmentErrorV1,
        Event, EventStore, ExecutableBudgetPolicyInputV1, ExecutableBudgetPolicyV1,
        FidelityBudgetV1, Plugin, PluginCpuReservationV1, Reducer, State, WorkloadProfileV1,
    };
    use pos_store::{open_store, StoreConfig};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    fn gated_registry() -> PluginRegistry {
        PluginRegistry::new().with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
    }

    fn register_output_driver(
        registry: &mut PluginRegistry,
        event_types: &[&str],
        driver: Box<dyn Driver>,
    ) {
        try_register_output_driver(registry, event_types, driver).test_ok();
        registry.compose_non_participant_drivers().test_ok();
    }

    fn try_register_output_driver(
        registry: &mut PluginRegistry,
        event_types: &[&str],
        driver: Box<dyn Driver>,
    ) -> Result<(), RuntimeError> {
        let plugin_id = PluginId::new();
        let budget = ExecutableBudgetPolicyV1::new(ExecutableBudgetPolicyInputV1 {
            revision: 1,
            workload_profile: WorkloadProfileV1::Interactive,
            cut_budget_family: 0,
            max_event_bytes: 4_096,
            fidelity_budgets: [
                FidelityBudgetV1 {
                    level: 0,
                    max_events: 1_000,
                    max_bytes: 64 * 1024 * 1024,
                    max_cpu_us: 500_000,
                    shared_host_cpu_reservation_us: 0,
                },
                FidelityBudgetV1 {
                    level: 1,
                    max_events: 1_000,
                    max_bytes: 64 * 1024 * 1024,
                    max_cpu_us: 250_000,
                    shared_host_cpu_reservation_us: 0,
                },
                FidelityBudgetV1 {
                    level: 2,
                    max_events: 1_000,
                    max_bytes: 16 * 1024 * 1024,
                    max_cpu_us: 50_000,
                    shared_host_cpu_reservation_us: 0,
                },
            ],
            plugin_cpu_reservations: vec![PluginCpuReservationV1 {
                plugin_id,
                cpu_reservations_us: [10; 3],
            }],
            accounting_semantics: 0,
            worldcut_meter: pos_core::WorldCutMeterIdentityV1::NotInstalled,
            max_pass_wall_duration_us: 1_000,
        })
        .test_ok();
        let declarations = event_types
            .iter()
            .map(|event_type| {
                OutputDeclarationV1::new(
                    (*event_type).to_owned(),
                    OutputAuthorityV1::Authoritative,
                    OutputFidelityV1::L0,
                    4_096,
                    None,
                    None,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .test_ok();
        let policy = OutputPolicyV1::new(OutputPolicyInputV1 {
            plugin_id,
            plugin_version: "test".to_owned(),
            implementation_hash: Hash::from_bytes([0x42; 32]),
            base_configuration_digest: Hash::from_bytes([0x43; 32]),
            executable_profile_hash: budget.digest(),
            retention_policy_hash: Hash::from_bytes([0x44; 32]),
            policy_revision: 1,
            output_declarations: declarations,
        })
        .test_ok();
        registry.register_test_driver_with_output_policy(plugin_id, "test", policy, budget, driver)
    }

    /// ADR-024 Revision 1: the policy-derived test-support path runs the
    /// shared ownership check and leaves the registry unchanged on rejection.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn policy_derived_test_driver_rejects_an_owned_event_type() {
        let mut registry = gated_registry();
        register_output_driver(
            &mut registry,
            &["shared.output"],
            Box::new(NamedNoopDriver("first-owner")),
        );
        let revision = registry.registration_revision;
        let error = try_register_output_driver(
            &mut registry,
            &["other.output", "shared.output"],
            Box::new(NamedNoopDriver("second-owner")),
        )
        .test_err();
        assert!(matches!(
            error,
            RuntimeError::Composition(PluginCompositionErrorV1::DuplicateEventTypeOwner {
                ref event_type
            }) if event_type == "shared.output"
        ));
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.registration_revision, revision);
    }

    struct NamedNoopDriver(&'static str);

    impl Driver for NamedNoopDriver {
        fn name(&self) -> &'static str {
            self.0
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    fn debug_test_driver_helpers_cover_success_and_failure_boundaries() {
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(NoopDriver));
        assert_eq!(registry.driver_count(), 1);

        let plugin = simple_plugin("fixture-driver", &["fixture.output"]);
        let binding = OutputPolicyBindingV1::from_source(
            &plugin,
            OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let wrong_id = PluginId::new();
        let mismatch = registry.register_test_driver_with_verified_output_policy(
            wrong_id,
            binding,
            Box::new(NoopDriver),
        );
        assert!(mismatch.is_err());

        let oversized_configuration =
            vec![b'x'; crate::reviewed_policy::MAX_PLUGIN_CONFIGURATION_ARTIFACT_BYTES_V1 + 1];
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            registry.register_test_driver_with_configuration_details(
                Box::new(NamedNoopDriver("oversized-configuration")),
                &oversized_configuration,
            );
        }));
        assert!(failure.is_err());
    }

    #[test]
    fn generated_producers_name_no_worldcut_meter() {
        let plugin = simple_plugin("profile-fixture", &["profile.output"]);
        assert_eq!(
            PluginRegistry::generated_budget_input(&plugin).worldcut_meter,
            pos_core::WorldCutMeterIdentityV1::NotInstalled
        );
        let binding = PluginRegistry::generated_output_binding(&plugin).test_ok();
        assert_eq!(
            binding.budget().fields().worldcut_meter,
            pos_core::WorldCutMeterIdentityV1::NotInstalled
        );
    }

    #[test]
    fn output_validation_and_action_lookup_fail_closed_without_admission() {
        struct UndeclaredOutputDriver;

        impl Driver for UndeclaredOutputDriver {
            fn name(&self) -> &'static str {
                "missing-admission"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![EventDraft::new(
                    EntityId::new(),
                    Kind::new("missing.output"),
                    CanonicalBytes::from_static(b"payload"),
                )]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut missing_admission_registry = gated_registry();
        missing_admission_registry
            .register_driver(Box::new(UndeclaredOutputDriver))
            .test_ok();
        let fresh_timeline = TimelineId::new();
        assert!(matches!(
            missing_admission_registry.step_all(fresh_timeline, &root_ancestry(fresh_timeline)),
            Err(RuntimeError::Authority(
                pos_core::AuthorityErrorV1::UnauthorizedSource
            ))
        ));

        let mut registry = gated_registry();
        let missing_id = PluginId::new();
        registry
            .approver_map
            .insert(Kind::new("missing.approver"), missing_id);
        assert!(matches!(
            registry.action_approver_and_admission(&Kind::new("missing.approver")),
            Err(ActionRejected::UnknownEventType)
        ));
        let no_approver_id = PluginId::new();
        let owner_id = registry.factual_owner_id_for(None, None, "no-approver");
        registry.plugins.insert(
            no_approver_id,
            PluginEntry {
                name: "no-approver".to_owned(),
                version: "test".to_owned(),
                owned_event_types: Vec::new(),
                from_plugin: false,
                driver: None,
                approver: None,
                last_tick: None,
                event_cursor: Seq::ZERO,
                registration: None,
                output_admission: None,
                manifest_slot: None,
                event_observation: DriverEventObservation::default(),
                pass_state: PassState::new(owner_id),
                chain: StepChainV1::Lookup,
            },
        );
        registry
            .approver_map
            .insert(Kind::new("no.approver"), no_approver_id);
        assert!(matches!(
            registry.action_approver_and_admission(&Kind::new("no.approver")),
            Err(ActionRejected::UnknownEventType)
        ));
        let missing_policy_id = PluginId::new();
        let owner_id = registry.factual_owner_id_for(None, None, "missing-policy");
        registry.plugins.insert(
            missing_policy_id,
            PluginEntry {
                name: "missing-policy".to_owned(),
                version: "test".to_owned(),
                owned_event_types: Vec::new(),
                from_plugin: false,
                driver: None,
                approver: Some(Box::new(MockActionApprover)),
                last_tick: None,
                event_cursor: Seq::ZERO,
                registration: None,
                output_admission: None,
                manifest_slot: None,
                event_observation: DriverEventObservation::default(),
                pass_state: PassState::new(owner_id),
                chain: StepChainV1::Lookup,
            },
        );
        registry
            .approver_map
            .insert(Kind::new("missing.policy"), missing_policy_id);
        assert!(matches!(
            registry.action_approver_and_admission(&Kind::new("missing.policy")),
            Err(ActionRejected::DomainValidationFailed(message))
                if message == "action approver has no bound output policy"
        ));
    }

    #[test]
    fn foreign_policy_declaration_is_rejected() {
        let plugin = simple_plugin("foreign-policy", &["owned.output"]);
        let valid_binding = OutputPolicyBindingV1::from_source(
            &plugin,
            OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let (valid_policy, budget, _, _, _) = valid_binding.into_parts();
        let fields = valid_policy.fields();
        let foreign_declaration = OutputDeclarationV1::new(
            "foreign.output".to_owned(),
            OutputAuthorityV1::Authoritative,
            OutputFidelityV1::L0,
            4_096,
            None,
            None,
        )
        .test_ok();
        let foreign_policy = OutputPolicyV1::new(OutputPolicyInputV1 {
            plugin_id: fields.plugin_id,
            plugin_version: fields.plugin_version.clone(),
            implementation_hash: fields.implementation_hash,
            base_configuration_digest: fields.base_configuration_digest,
            executable_profile_hash: fields.executable_profile_hash,
            retention_policy_hash: fields.retention_policy_hash,
            policy_revision: fields.policy_revision,
            output_declarations: vec![foreign_declaration],
        })
        .test_ok();
        let foreign_binding = OutputPolicyBindingV1::from_source_with_policy(
            &plugin,
            OutputPolicySourceV1::Generated,
            foreign_policy,
            budget,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let mut registry = gated_registry();
        assert!(matches!(
            registry.register_with_verified_output_policy(
                &plugin,
                foreign_binding,
                None,
                Some(Box::new(NoopDriver)),
            ),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
    }

    #[test]
    fn missing_owned_policy_declaration_is_rejected_before_registration() {
        let plugin = simple_plugin("missing-policy", &["first.output", "second.output"]);
        let valid_binding = OutputPolicyBindingV1::from_source(
            &plugin,
            OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let (valid_policy, budget, _, _, _) = valid_binding.into_parts();
        let fields = valid_policy.fields();
        let incomplete_policy = OutputPolicyV1::new(OutputPolicyInputV1 {
            plugin_id: fields.plugin_id,
            plugin_version: fields.plugin_version.clone(),
            implementation_hash: fields.implementation_hash,
            base_configuration_digest: fields.base_configuration_digest,
            executable_profile_hash: fields.executable_profile_hash,
            retention_policy_hash: fields.retention_policy_hash,
            policy_revision: fields.policy_revision,
            output_declarations: vec![fields.output_declarations[0].clone()],
        })
        .test_ok();
        let incomplete_binding = OutputPolicyBindingV1::from_source_with_policy(
            &plugin,
            OutputPolicySourceV1::Generated,
            incomplete_policy,
            budget,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let mut registry = gated_registry();
        assert!(matches!(
            registry.register_with_verified_output_policy(&plugin, incomplete_binding, None, None),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        assert!(!registry.contains(&plugin.id()));
    }

    #[test]
    fn generated_profile_cannot_enter_installed_registration() {
        let plugin = simple_plugin("fixture-profile", &["fixture.output"]);
        let binding = OutputPolicyBindingV1::from_source(
            &plugin,
            OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let pin = crate::composition::PluginPinV1::try_new(
            crate::composition::DomainImplementationKindV1::Plugin,
            crate::composition::PluginIsolationV1::OperatorTrustedNative,
            binding.policy().digest(),
            vec![crate::reviewed_policy::installed_plugin_role_v1(&plugin)],
        )
        .test_ok();
        let mut registry = gated_registry();
        assert!(matches!(
            registry.register_installed_output(
                &plugin,
                binding,
                PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available),
                None,
            ),
            Err(RuntimeError::OutputAdmission(
                crate::OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }
            ))
        ));
        assert!(!registry.contains(&plugin.id()));
    }

    /// Rebuild one retained closure around another `EPF1`, leaving its pin unchanged.
    #[cfg(target_os = "linux")]
    fn replace_execution_profile(registry: &mut PluginRegistry, id: PluginId, profile: &[u8]) {
        let entry = registry.plugins.get_mut(&id).test_ok();
        let admission = entry.output_admission.as_ref().test_ok();
        let closure = admission.closure().test_ok();
        let mut bytes = b"OPC1".to_vec();
        for member in [
            closure.output_policy_bytes(),
            closure.executable_budget_bytes(),
            closure.implementation_artifact(),
            closure.configuration_artifact(),
            profile,
            closure.retention_policy_artifact(),
        ] {
            bytes.extend_from_slice(&u64::try_from(member.len()).test_ok().to_be_bytes());
            bytes.extend_from_slice(member);
        }
        let eop1 = closure.output_policy_bytes();
        let changed =
            OutputPolicyClosureV1::from_manifest_canonical_bytes_v1(&bytes, eop1).test_ok();
        let resealed = admission.resealed(changed);
        entry.output_admission = Some(resealed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_requirement_refuses_the_same_pin_under_another_execution_profile() {
        let plugin = simple_plugin("profiled", &["profiled.output"]);
        let pin = crate::composition::PluginPinV1::try_new(
            crate::composition::DomainImplementationKindV1::Plugin,
            crate::composition::PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([1; 32]),
            vec!["profiled-role".to_owned()],
        )
        .test_ok();
        let mut registry = gated_registry();
        let registration = PluginRegistrationV1::new(pin.clone(), PluginAvailabilityV1::Available);
        registry
            .register_pinned_generated(&plugin, registration, None, None)
            .test_ok();
        let profile = |id| pos_conformance::draft_execution_profile_bytes_v1(id).test_ok();
        let local = profile("deterministic-local-v1");
        let air_gapped = profile("deterministic-air-gapped-v1");
        let digest = |bytes: &[u8]| Hash::from_bytes(*blake3::hash(bytes).as_bytes());
        let resolve = |registry: &PluginRegistry, named: Option<Hash>| {
            let required =
                RequiredPluginV1::try_new(plugin.id(), plugin.version(), pin.clone()).test_ok();
            let required = named
                .into_iter()
                .fold(required, RequiredPluginV1::with_execution_profile_digest);
            let composition =
                RequiredPluginCompositionV1::try_new(PluginExecutionModeV1::Local, vec![required])
                    .test_ok();
            registry
                .resolve_required_composition(&composition)
                .map(drop)
        };
        let refused = Err(PluginCompositionErrorV1::IncompatibleImplementation {
            plugin_id: plugin.id(),
            field: PluginPinFieldV1::ExecutionProfile,
        });

        // A Generated closure retains no `EPF1`.
        assert_eq!(registry.execution_profile_digests(), [(plugin.id(), None)]);
        assert_eq!(resolve(&registry, None), Ok(()));
        assert_eq!(resolve(&registry, Some(digest(&local))), refused);

        let composition = registry.composition();
        replace_execution_profile(&mut registry, plugin.id(), &local);
        assert_eq!(registry.composition(), composition);
        assert_eq!(
            registry.execution_profile_digests(),
            [(plugin.id(), Some(digest(&local)))]
        );
        assert_eq!(resolve(&registry, Some(digest(&local))), Ok(()));
        assert_eq!(resolve(&registry, Some(digest(&air_gapped))), refused);
        assert_eq!(resolve(&registry, None), refused);
    }

    #[test]
    fn duplicate_pinned_role_is_rejected_before_registration() {
        let first = simple_plugin("first-role", &["first.output"]);
        let second = simple_plugin("second-role", &["second.output"]);
        let pin = crate::composition::PluginPinV1::try_new(
            crate::composition::DomainImplementationKindV1::Plugin,
            crate::composition::PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([1; 32]),
            vec!["shared-role".to_owned()],
        )
        .test_ok();
        let registration = PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available);
        let mut registry = gated_registry();
        registry
            .register_pinned_generated(&first, registration.clone(), None, None)
            .test_ok();
        assert!(matches!(
            registry.register_pinned_generated(&second, registration, None, None),
            Err(RuntimeError::Composition(
                PluginCompositionErrorV1::DuplicateRole { .. }
            ))
        ));
        assert!(registry.contains(&first.id()));
        assert!(!registry.contains(&second.id()));
    }

    #[test]
    fn same_name_pinned_reducers_preserve_each_plugin_state_after_rejection() {
        let first = plugin_with_caps("same-name", &["first.output"], false, true);
        let second = plugin_with_caps("same-name", &["second.output"], false, true);
        let rejected = plugin_with_caps("same-name", &["third.output"], false, false);
        let registration = |role: &str| {
            let pin = crate::composition::PluginPinV1::try_new(
                crate::composition::DomainImplementationKindV1::Plugin,
                crate::composition::PluginIsolationV1::OperatorTrustedNative,
                Hash::from_bytes([1; 32]),
                vec![role.to_owned()],
            )
            .test_ok();
            PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available)
        };
        let mut registry = gated_registry();
        registry
            .register_pinned_generated(
                &first,
                registration("first-role"),
                Some(Box::new(CountReducer)),
                None,
            )
            .test_ok();
        let entity = EntityId::new();
        let timeline = TimelineId::new();
        registry.projections.apply_event(
            timeline,
            &Event {
                id: EventId::new(),
                entity,
                event_type: Kind::new("first.output"),
                payload: CanonicalBytes::from_static(b"fixture"),
                wall_time: WallTime::from_micros(1),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            },
        );
        registry
            .register_pinned_generated(
                &second,
                registration("second-role"),
                Some(Box::new(CountReducer)),
                None,
            )
            .test_ok();
        let count = |registry: &PluginRegistry, id| {
            registry
                .projections
                .state_for_plugin(timeline, id, &entity)
                .ok()
                .flatten()
                .and_then(|state| state.get("n").and_then(serde_json::Value::as_u64))
        };
        assert_eq!(count(&registry, first.id()), Some(1));
        assert_eq!(count(&registry, second.id()), None);
        assert!(matches!(
            registry.register_pinned_generated(
                &rejected,
                registration("third-role"),
                Some(Box::new(CountReducer)),
                None,
            ),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        assert_eq!(count(&registry, first.id()), Some(1));
        assert_eq!(count(&registry, second.id()), None);
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn invalid_installed_reducer_name_rejects_before_any_registry_change() {
        let plugin = plugin_with_caps("", &["invalid-name.output"], false, true);
        let pin = crate::composition::PluginPinV1::try_new(
            crate::composition::DomainImplementationKindV1::Plugin,
            crate::composition::PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([1; 32]),
            vec!["invalid-name-role".to_owned()],
        )
        .test_ok();
        let mut registry = gated_registry();
        let schemas_before = registry.schemas.len();
        let context = registry.registration_context(&plugin).test_ok();
        let callbacks = super::prepared::PreparedCallbacks {
            driver: None,
            reducer: Some(Box::new(CountReducer)),
            approver: None,
            approver_event_types: Vec::new(),
        };
        let options = RegistrationOptions {
            registration: Some(PluginRegistrationV1::new(
                pin,
                PluginAvailabilityV1::Available,
            )),
            output_admission: None,
            reducer_slot: ReducerSlotV1::ByPluginId,
            manifest_slot: None,
        };
        let prepared = registry
            .prepare_slice(&plugin, callbacks, context, options, None)
            .test_ok();
        assert!(matches!(
            registry.install_prepared(prepared),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.schemas.len(), schemas_before);
        assert!(registry.projections.reducer_names().is_empty());
    }

    #[test]
    fn duplicate_projection_slot_rejects_before_schema_mutation() {
        let mut registry = gated_registry();
        let id = PluginId::new();
        registry
            .install_reducer(
                id,
                "same",
                Some(Box::new(CountReducer)),
                ReducerSlotV1::ByPluginId,
            )
            .test_ok();
        let schemas_before = registry.schemas.len();
        assert!(matches!(
            registry.install_reducer(
                id,
                "other",
                Some(Box::new(CountReducer)),
                ReducerSlotV1::ByPluginId,
            ),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        assert_eq!(registry.schemas.len(), schemas_before);
        assert_eq!(registry.projections.reducer_names(), vec!["same"]);
    }

    #[test]
    fn test_driver_duplicate_is_rejected_before_policy_validation() {
        let mut registry = gated_registry();
        register_output_driver(&mut registry, &["duplicate.output"], Box::new(NoopDriver));
        let plugin_id =
            *registry.plugins.keys().next().unwrap_or_else(|| {
                std::panic::resume_unwind(Box::new("fixture plugin is missing"))
            });
        let (policy, budget) = {
            let entry = registry
                .plugins
                .get(&plugin_id)
                .unwrap_or_else(|| std::panic::resume_unwind(Box::new("fixture entry is missing")));
            let admission = entry.output_admission.as_ref().unwrap_or_else(|| {
                std::panic::resume_unwind(Box::new("fixture policy is missing"))
            });
            (admission.policy().clone(), admission.budget().clone())
        };
        let error = registry
            .register_test_driver_with_output_policy(
                plugin_id,
                "test",
                policy,
                budget,
                Box::new(NoopDriver),
            )
            .test_err();
        assert!(matches!(error, RuntimeError::DuplicatePlugin { .. }));
    }

    fn gated_store() -> Box<dyn pos_core::store::EventStore> {
        let mut store = open_store(StoreConfig::Memory).unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!(
                "opening the in-memory store failed: {error:?}"
            )))
        });
        store
            .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
            .unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "binding the in-memory erasure gate failed: {error:?}"
                )))
            });
        store
    }

    struct PanickingForkDriver;

    impl Driver for PanickingForkDriver {
        fn name(&self) -> &'static str {
            "panicking-fork-driver"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        fn commit_fork_timeline(&mut self, _: &CommittedForkHandoff) {
            std::panic::resume_unwind(Box::new("fork handoff fault"));
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    fn panicking_fork_handoff_rolls_back_child_and_faults_registry() {
        let mut store = gated_store();
        let parent = store.create_timeline("parent").test_ok();
        let mut registry = gated_registry();
        registry
            .register_driver(Box::new(PanickingForkDriver))
            .test_ok();
        registry
            .restore_driver_state(&[TimelineHistorySegment::new(parent.id(), Seq::ZERO)], &[])
            .test_ok();
        assert!(matches!(
            registry.fork_restored_timeline(store.as_mut(), parent.id(), Seq::ZERO, "child"),
            Err(RuntimeError::DriverForkPanicked { .. })
        ));
        assert_eq!(store.list_timelines().test_ok().len(), 1);
        assert!(matches!(
            registry.step_all(parent.id(), &root_ancestry(parent.id())),
            Err(RuntimeError::DriverCommitPanicked { .. })
        ));
    }

    #[test]
    fn failed_fork_rollback_surfaces_the_store_error() {
        struct FailedRollbackStore(Box<dyn pos_core::EventStore>);

        impl pos_core::EventStore for FailedRollbackStore {
            fn create_timeline(&mut self, name: &str) -> Result<pos_core::Timeline, CoreError> {
                self.0.create_timeline(name)
            }

            fn append(
                &mut self,
                timeline: TimelineId,
                drafts: &[EventDraft],
            ) -> Result<Vec<Event>, CoreError> {
                self.0.append(timeline, drafts)
            }

            fn read(
                &self,
                timeline: TimelineId,
                range: pos_core::store::SeqRange,
            ) -> Result<Vec<Event>, CoreError> {
                self.0.read(timeline, range)
            }

            fn fork(
                &mut self,
                timeline: TimelineId,
                at_seq: Seq,
                name: &str,
            ) -> Result<pos_core::Timeline, CoreError> {
                self.0.fork(timeline, at_seq, name)
            }

            fn list_timelines(&self) -> Result<Vec<pos_core::Timeline>, CoreError> {
                self.0.list_timelines()
            }

            fn get_timeline(
                &self,
                timeline: TimelineId,
            ) -> Result<Option<pos_core::Timeline>, CoreError> {
                self.0.get_timeline(timeline)
            }
        }

        let mut store = FailedRollbackStore(gated_store());
        let parent = store.create_timeline("parent").test_ok();
        let mut registry = gated_registry();
        registry
            .register_driver(Box::new(PanickingForkDriver))
            .test_ok();
        registry
            .restore_driver_state(&[TimelineHistorySegment::new(parent.id(), Seq::ZERO)], &[])
            .test_ok();
        assert!(matches!(
            registry.fork_restored_timeline(&mut store, parent.id(), Seq::ZERO, "child"),
            Err(RuntimeError::DriverForkRollbackFailed { .. })
        ));
        assert_eq!(store.list_timelines().test_ok().len(), 2);
    }

    #[test]
    fn restored_fork_rejects_replay_pending_steps_and_store_failure() {
        let mut store = gated_store();
        let parent = store.create_timeline("parent").test_ok();
        let mut replay = PluginRegistry::new_replay();
        assert!(matches!(
            replay.fork_restored_timeline(store.as_mut(), parent.id(), Seq::ZERO, "child"),
            Err(RuntimeError::ModeMismatch { .. })
        ));

        let mut pending = gated_registry();
        pending
            .step_all_anchored(parent.id(), &root_ancestry(parent.id()), Seq::ZERO)
            .test_ok();
        assert!(matches!(
            pending.fork_restored_timeline(store.as_mut(), parent.id(), Seq::ZERO, "child"),
            Err(RuntimeError::PendingDriverStep)
        ));
        pending.abort_step();

        let mut restored = gated_registry();
        restored
            .restore_driver_state(&[TimelineHistorySegment::new(parent.id(), Seq::ZERO)], &[])
            .test_ok();
        assert!(restored
            .fork_restored_timeline(&mut AppendFailStore, parent.id(), Seq::ZERO, "child")
            .is_err());
    }

    #[test]
    fn restored_fork_rolls_back_a_child_missing_from_the_host_inventory() {
        struct ForeignChildStore {
            child: Option<TimelineId>,
            delete_called: bool,
            fail_rollback: bool,
        }

        impl pos_core::EventStore for ForeignChildStore {
            fn create_timeline(&mut self, _: &str) -> Result<pos_core::Timeline, CoreError> {
                Err(CoreError::ArtifactUnavailable)
            }

            fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
                Err(CoreError::ArtifactUnavailable)
            }

            fn read(
                &self,
                _: TimelineId,
                _: pos_core::store::SeqRange,
            ) -> Result<Vec<Event>, CoreError> {
                Ok(Vec::new())
            }

            fn fork(
                &mut self,
                parent: TimelineId,
                at_seq: Seq,
                name: &str,
            ) -> Result<pos_core::Timeline, CoreError> {
                let child = pos_core::Timeline::new(pos_core::TimelineMeta::forked_from(
                    parent, at_seq, name,
                ));
                self.child = Some(child.id());
                Ok(child)
            }

            fn list_timelines(&self) -> Result<Vec<pos_core::Timeline>, CoreError> {
                Ok(Vec::new())
            }

            fn get_timeline(&self, _: TimelineId) -> Result<Option<pos_core::Timeline>, CoreError> {
                Ok(None)
            }

            fn delete_timeline(&mut self, child: TimelineId) -> Result<(), CoreError> {
                assert_eq!(self.child, Some(child));
                self.delete_called = true;
                if self.fail_rollback {
                    Err(CoreError::ArtifactUnavailable)
                } else {
                    self.child = None;
                    Ok(())
                }
            }
        }

        for fail_rollback in [false, true] {
            let mut host = crate::ErasureExecutionHostV1::open_verified_empty(
                pos_store::StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok();
            let parent = host
                .command_sender()
                .test_ok()
                .create_timeline("known-parent")
                .test_ok();
            let mut registry = PluginRegistry::new().with_erasure_gate(host.containment_gate());
            registry
                .restore_driver_state(&[TimelineHistorySegment::new(parent.id(), Seq::ZERO)], &[])
                .test_ok();
            let mut store = ForeignChildStore {
                child: None,
                delete_called: false,
                fail_rollback,
            };
            let result = registry.fork_restored_timeline(
                &mut store,
                parent.id(),
                Seq::ZERO,
                "foreign-child",
            );
            if fail_rollback {
                assert!(matches!(
                    result,
                    Err(RuntimeError::Store(CoreError::ArtifactUnavailable))
                ));
                assert!(store.child.is_some());
            } else {
                assert!(matches!(
                    result,
                    Err(RuntimeError::Authority(
                        pos_core::AuthorityErrorV1::SourceUnavailable
                    ))
                ));
                assert!(store.child.is_none());
            }
            assert!(store.delete_called);
        }
    }

    // ── Test helpers ──────────────────────────────────────────────────────────

    struct TestPlugin {
        id: PluginId,
        name: &'static str,
        cap: Capability,
    }

    impl Plugin for TestPlugin {
        fn id(&self) -> PluginId {
            self.id
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn capability(&self) -> Capability {
            self.cap.clone()
        }
    }

    fn simple_plugin(name: &'static str, event_types: &[&str]) -> TestPlugin {
        plugin_with_caps(name, event_types, false, false)
    }

    #[test]
    fn manifest_batch_rejects_generated_or_unpinned_fixture_registration() {
        let plugin = simple_plugin("fixture", &[]);
        let binding = PluginRegistry::generated_output_binding(&plugin).test_ok();
        let pin = crate::composition::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            binding.policy().digest(),
            vec![crate::installed_plugin_role_v1(&plugin)],
        )
        .test_ok();
        let batch = ManifestAdmissionCatalogV1::new(
            pos_core::manifest_owner_link::ManifestAdmissionCatalogInputV1 {
                owner_id: [1; 32],
                configuration_generation: 1,
                rows: vec![ManifestAdmissionCatalogRowV1 {
                    stable_slot: "fixture".to_owned(),
                    plugin_id: plugin.id(),
                    plugin_name: plugin.name().to_owned(),
                    plugin_version: plugin.version().to_owned(),
                    implementation_hash: Hash::from_bytes([1; 32]),
                    eop1_native_digest: Hash::from_bytes([2; 32]),
                    closure_hash: Hash::from_bytes([3; 32]),
                }],
            },
        )
        .test_ok();
        let mut registry = gated_registry();
        registry.prepare_manifest_registration(batch).test_ok();
        assert!(matches!(
            registry.register_installed_output_in_manifest_slot(
                &plugin,
                binding,
                PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available),
                None,
                "fixture",
            ),
            Err(RuntimeError::OutputAdmission(
                crate::OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }
            ))
        ));
        assert!(matches!(
            registry.register_generated(&plugin, None, None),
            Err(RuntimeError::ManifestRegistration(
                ManifestRegistrationErrorV1::BatchState
            ))
        ));
        assert!(registry.is_empty());
    }

    fn manifest_validation_fixture() -> (PluginRegistry, PluginId, ManifestAdmissionCatalogV1) {
        let plugin = simple_plugin("fixture", &[]);
        let binding = PluginRegistry::generated_output_binding(&plugin).test_ok();
        let pin = crate::composition::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            binding.policy().digest(),
            vec![crate::installed_plugin_role_v1(&plugin)],
        )
        .test_ok();
        let mut registry = gated_registry();
        registry
            .register_pinned_generated(
                &plugin,
                PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available),
                None,
                None,
            )
            .test_ok();
        let entry = registry.plugins.get(&plugin.id()).test_ok();
        let admission = entry.output_admission.as_ref().test_ok();
        let row = ManifestAdmissionCatalogRowV1 {
            stable_slot: "fixture".to_owned(),
            plugin_id: plugin.id(),
            plugin_name: plugin.name().to_owned(),
            plugin_version: plugin.version().to_owned(),
            implementation_hash: admission.policy().fields().implementation_hash,
            eop1_native_digest: admission.policy_digest(),
            closure_hash: admission.closure().test_ok().manifest_closure_hash(),
        };
        let catalog = ManifestAdmissionCatalogV1::new(
            pos_core::manifest_owner_link::ManifestAdmissionCatalogInputV1 {
                owner_id: [0x41; 32],
                configuration_generation: 1,
                rows: vec![row],
            },
        )
        .test_ok();
        registry
            .plugins
            .get_mut(&plugin.id())
            .test_ok()
            .manifest_slot = ManifestSlotV1::try_new("fixture").ok();
        registry.manifest_batch = Some(catalog.clone());
        (registry, plugin.id(), catalog)
    }

    #[test]
    fn manifest_batch_preparation_rejects_reuse_and_nonlocal_registry_state() {
        let (_, _, catalog) = manifest_validation_fixture();
        let mut registry = gated_registry();
        registry
            .prepare_manifest_registration(catalog.clone())
            .test_ok();
        assert!(matches!(
            registry.prepare_manifest_registration(catalog.clone()),
            Err(ManifestRegistrationErrorV1::BatchState)
        ));

        let (mut populated, _, _) = manifest_validation_fixture();
        populated.manifest_batch = None;
        assert!(matches!(
            populated.prepare_manifest_registration(catalog.clone()),
            Err(ManifestRegistrationErrorV1::RegistryState)
        ));

        let mut replay = gated_registry();
        replay.run_mode = RunMode::Replay;
        assert!(matches!(
            replay.prepare_manifest_registration(catalog.clone()),
            Err(ManifestRegistrationErrorV1::RegistryState)
        ));

        let mut air_gapped = gated_registry();
        air_gapped.composition_mode = PluginExecutionModeV1::AirGapped;
        assert!(matches!(
            air_gapped.prepare_manifest_registration(catalog),
            Err(ManifestRegistrationErrorV1::RegistryState)
        ));
    }

    /// Catalogs that differ from `catalog` only by owner, or only by one row.
    fn changed_manifest_catalogs(
        catalog: &ManifestAdmissionCatalogV1,
    ) -> (ManifestAdmissionCatalogV1, ManifestAdmissionCatalogV1) {
        let mut changed_owner = catalog.as_input().clone();
        changed_owner.owner_id = [0x42; 32];
        let mut changed_row = catalog.as_input().clone();
        changed_row.rows[0].plugin_version.push('x');
        (
            ManifestAdmissionCatalogV1::new(changed_owner).test_ok(),
            ManifestAdmissionCatalogV1::new(changed_row).test_ok(),
        )
    }

    #[test]
    fn manifest_admission_without_prepared_batch_is_batch_state() {
        assert!(matches!(
            PluginRegistry::new().admit_complete_manifest_registration(),
            Err(ManifestRegistrationErrorV1::BatchState)
        ));
    }

    #[test]
    fn synthetic_manifest_fixture_admits_for_its_own_generation_and_registry() {
        // The fixture edits private fields and is not an installed-source proof.
        let (registry, _, catalog) = manifest_validation_fixture();
        let admitted = registry.admit_complete_manifest_registration().test_ok();
        assert_eq!(admitted.catalog(), &catalog);
        assert!(registry.is_admitted_composition_current_for_generation(&admitted, 1));
        assert!(!registry.is_admitted_composition_current_for_generation(&admitted, 2));
        assert!(!PluginRegistry::new().is_admitted_composition_current_for_generation(&admitted, 1));
    }

    #[test]
    fn synthetic_manifest_fixture_revalidates_only_the_unchanged_batch() {
        let (registry, _, catalog) = manifest_validation_fixture();
        let (changed_owner, changed_row) = changed_manifest_catalogs(&catalog);
        assert!(matches!(
            registry.revalidate_manifest_registration(changed_owner),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
        assert!(matches!(
            registry.revalidate_manifest_registration(changed_row),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));

        let revalidated = registry
            .revalidate_manifest_registration(catalog.clone())
            .test_ok();
        assert_eq!(revalidated.catalog(), &catalog);
    }

    #[test]
    fn synthetic_manifest_fixture_capability_expires_on_registry_change() {
        let (mut registry, id, catalog) = manifest_validation_fixture();
        let admitted = registry.admit_complete_manifest_registration().test_ok();
        let (changed_owner, changed_row) = changed_manifest_catalogs(&catalog);
        registry.registration_revision += 1;
        assert!(!registry.is_admitted_composition_current_for_generation(&admitted, 1));
        registry.registration_revision -= 1;
        let saved_batch = registry.manifest_batch.take();
        assert!(!registry.is_admitted_composition_current_for_generation(&admitted, 1));
        registry.manifest_batch = saved_batch;
        registry.manifest_batch = Some(changed_owner);
        assert!(!registry.is_admitted_composition_current_for_generation(&admitted, 1));
        registry.manifest_batch = Some(changed_row);
        assert!(!registry.is_admitted_composition_current_for_generation(&admitted, 1));
        registry.manifest_batch = Some(catalog);
        registry.plugins.shift_remove(&id).test_ok();
        assert!(matches!(
            registry.admit_complete_manifest_registration(),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
    }

    #[test]
    fn manifest_revalidation_rejects_missing_batch_and_unverified_entry() {
        let (mut registry, id, catalog) = manifest_validation_fixture();
        assert!(matches!(
            PluginRegistry::new().revalidate_manifest_registration(catalog.clone()),
            Err(ManifestRegistrationErrorV1::BatchState)
        ));
        registry.plugins.get_mut(&id).test_ok().registration = None;
        assert!(matches!(
            registry.revalidate_manifest_registration(catalog),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
    }

    #[test]
    fn manifest_validation_rejects_missing_key_and_unverified_entry() {
        let (mut registry, id, catalog) = manifest_validation_fixture();
        registry
            .validate_complete_manifest_batch(&catalog)
            .test_ok();

        let other_id = PluginId::new();
        let entry = registry.plugins.shift_remove(&id).test_ok();
        registry.plugins.insert(other_id, entry);
        assert!(matches!(
            registry.validate_complete_manifest_batch(&catalog),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
        let entry = registry.plugins.shift_remove(&other_id).test_ok();
        registry.plugins.insert(id, entry);

        let saved_registration = registry.plugins.get_mut(&id).test_ok().registration.take();
        assert!(matches!(
            registry.validate_complete_manifest_batch(&catalog),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        registry.plugins.get_mut(&id).test_ok().registration = saved_registration;

        let saved_admission = registry
            .plugins
            .get_mut(&id)
            .test_ok()
            .output_admission
            .take();
        assert!(matches!(
            registry.validate_complete_manifest_batch(&catalog),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        registry.plugins.get_mut(&id).test_ok().output_admission = saved_admission;

        let verified = registry
            .plugins
            .get_mut(&id)
            .test_ok()
            .output_admission
            .take()
            .test_ok();
        let unverified = OutputAdmissionV1::try_new(
            id,
            &catalog.as_input().rows[0].plugin_version,
            verified.policy().clone(),
            verified.budget().clone(),
        )
        .test_ok();
        registry.plugins.get_mut(&id).test_ok().output_admission = Some(unverified);
        assert!(matches!(
            registry.validate_complete_manifest_batch(&catalog),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        registry.plugins.get_mut(&id).test_ok().output_admission = Some(verified);
        registry
            .validate_complete_manifest_batch(&catalog)
            .test_ok();
    }

    #[test]
    fn manifest_validation_rejects_unavailable_and_wrong_pin() {
        let (mut registry, id, catalog) = manifest_validation_fixture();
        let valid = registry
            .plugins
            .get(&id)
            .test_ok()
            .registration
            .as_ref()
            .test_ok()
            .clone();
        let disabled =
            PluginRegistrationV1::new(valid.pin().clone(), PluginAvailabilityV1::Disabled);
        registry.plugins.get_mut(&id).test_ok().registration = Some(disabled);
        assert!(matches!(
            registry.validate_complete_manifest_batch(&catalog),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        let wrong_pin = crate::composition::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([0x74; 32]),
            valid.pin().roles().to_vec(),
        )
        .test_ok();
        registry.plugins.get_mut(&id).test_ok().registration = Some(PluginRegistrationV1::new(
            wrong_pin,
            PluginAvailabilityV1::Available,
        ));
        assert!(matches!(
            registry.validate_complete_manifest_batch(&catalog),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        registry.plugins.get_mut(&id).test_ok().registration = Some(valid);
        registry
            .validate_complete_manifest_batch(&catalog)
            .test_ok();
    }

    #[test]
    fn manifest_batch_with_a_zero_owner_cannot_derive_an_adapter_admission() {
        let (mut registry, _, catalog) = manifest_validation_fixture();
        let mut zero_owner = catalog.as_input().clone();
        zero_owner.owner_id = [0; 32];
        let zero_owner = ManifestAdmissionCatalogV1::new(zero_owner).test_ok();
        registry.manifest_batch = Some(zero_owner.clone());
        assert!(matches!(
            registry.admit_complete_manifest_registration(),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
        assert!(matches!(
            registry.revalidate_manifest_registration(zero_owner),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
    }

    #[test]
    fn admitted_policy_sources_reject_stale_unverified_and_drifted_capabilities() {
        let (mut registry, id, catalog) = manifest_validation_fixture();
        let admitted = registry.admit_complete_manifest_registration().test_ok();
        let sources = registry
            .admitted_manifest_policy_sources(&admitted)
            .test_ok();
        let row = &catalog.as_input().rows[0];
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].stable_slot(), row.stable_slot);
        assert_eq!(sources[0].plugin_version(), row.plugin_version);
        assert_eq!(sources[0].implementation_hash(), row.implementation_hash);

        registry.registration_revision += 1;
        assert!(matches!(
            registry.admitted_manifest_policy_sources(&admitted),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
        registry.registration_revision -= 1;

        let saved_registration = registry.plugins.get_mut(&id).test_ok().registration.take();
        assert!(matches!(
            registry.admitted_manifest_policy_sources(&admitted),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        registry.plugins.get_mut(&id).test_ok().registration = saved_registration;

        // The entry and batch agree on a version that the retained EOP1 does not carry.
        let mut drifted = catalog.as_input().clone();
        drifted.rows[0].plugin_version.push('x');
        registry
            .plugins
            .get_mut(&id)
            .test_ok()
            .version
            .clone_from(&drifted.rows[0].plugin_version);
        registry.manifest_batch = Some(ManifestAdmissionCatalogV1::new(drifted).test_ok());
        let drifted_admitted = registry.admit_complete_manifest_registration().test_ok();
        assert!(matches!(
            registry.admitted_manifest_policy_sources(&drifted_admitted),
            Err(ManifestRegistrationErrorV1::IncompleteBatch)
        ));
    }

    // A gated registry holding one locally registered Plugin, and that Plugin's id.
    fn registered_local_fixture() -> (PluginRegistry, PluginId) {
        let plugin = simple_plugin("local-fixture", &[]);
        let mut registry = gated_registry();
        let slot = ManifestSlotV1::try_new("local-fixture").test_ok();
        let roles = vec!["local.fixture".to_owned()];
        registry
            .register_local(&plugin, slot, roles, None, None)
            .test_ok();
        (registry, plugin.id)
    }

    #[test]
    fn local_admission_rejects_unverified_or_unavailable_local_entries() {
        let owner = OwnerIdV1::from_static("local-admission-fixture");
        let (mut registry, id) = registered_local_fixture();

        let verified = registry
            .plugins
            .get_mut(&id)
            .test_ok()
            .output_admission
            .take()
            .test_ok();
        assert!(matches!(
            registry.admit_local_manifest_registration(owner, 1),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));

        let version = registry.plugins.get(&id).test_ok().version.clone();
        let unverified = OutputAdmissionV1::try_new(
            id,
            &version,
            verified.policy().clone(),
            verified.budget().clone(),
        )
        .test_ok();
        registry.plugins.get_mut(&id).test_ok().output_admission = Some(unverified);
        assert!(matches!(
            registry.admit_local_manifest_registration(owner, 1),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        registry.plugins.get_mut(&id).test_ok().output_admission = Some(verified);

        let valid = registry
            .plugins
            .get(&id)
            .test_ok()
            .registration
            .as_ref()
            .test_ok()
            .clone();
        let disabled =
            PluginRegistrationV1::new(valid.pin().clone(), PluginAvailabilityV1::Disabled);
        registry.plugins.get_mut(&id).test_ok().registration = Some(disabled);
        assert!(matches!(
            registry.admit_local_manifest_registration(owner, 1),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        assert!(registry.manifest_batch.is_none());

        registry.plugins.get_mut(&id).test_ok().registration = Some(valid);
        let admitted = registry
            .admit_local_manifest_registration(owner, 1)
            .test_ok();
        assert_eq!(admitted.catalog().as_input().rows[0].plugin_id, id);
    }

    #[test]
    fn local_admission_rejects_a_pin_that_does_not_bind_the_generated_policy() {
        let owner = OwnerIdV1::from_static("local-admission-fixture");
        let (mut registry, id) = registered_local_fixture();
        let entry = registry.plugins.get_mut(&id).test_ok();
        let valid = entry.registration.clone().test_ok();
        let generated = entry.output_admission.as_ref().test_ok().policy_digest();
        let foreign = crate::composition::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([7; 32]),
            valid.pin().roles().to_vec(),
        )
        .test_ok();
        let available = PluginAvailabilityV1::Available;
        entry.registration = Some(PluginRegistrationV1::new(foreign, available));
        assert!(matches!(
            registry.admit_local_manifest_registration(owner, 1),
            Err(ManifestRegistrationErrorV1::UnverifiedRegistration)
        ));
        assert!(registry.manifest_batch.is_none());
        let entry = registry.plugins.get(&id).test_ok();
        let kept = entry.output_admission.as_ref().test_ok().policy_digest();
        assert_eq!(kept, generated);
        let pin = entry.registration.as_ref().test_ok().pin();
        assert_eq!(pin.configuration_digest(), Hash::from_bytes([7; 32]));
    }

    #[test]
    fn manifest_validation_rejects_each_static_row_identity_mismatch() {
        enum Field {
            Name,
            Version,
            Id,
            Implementation,
            Eop1,
            Closure,
        }

        let (registry, id, catalog) = manifest_validation_fixture();
        let entry = registry.plugins.get(&id).test_ok();
        let original = &catalog.as_input().rows[0];
        let mut wrong_slot = original.clone();
        wrong_slot.stable_slot = "other".to_owned();
        assert!(matches!(
            PluginRegistry::validate_manifest_entry(&wrong_slot, entry),
            Err(ManifestRegistrationErrorV1::SlotMismatch)
        ));

        for field in [
            Field::Name,
            Field::Version,
            Field::Id,
            Field::Implementation,
            Field::Eop1,
            Field::Closure,
        ] {
            let mut row = original.clone();
            match field {
                Field::Name => row.plugin_name.push('x'),
                Field::Version => row.plugin_version.push('x'),
                Field::Id => row.plugin_id = PluginId::new(),
                Field::Implementation => row.implementation_hash = Hash::from_bytes([0x71; 32]),
                Field::Eop1 => row.eop1_native_digest = Hash::from_bytes([0x72; 32]),
                Field::Closure => row.closure_hash = Hash::from_bytes([0x73; 32]),
            }
            assert!(matches!(
                PluginRegistry::validate_manifest_entry(&row, entry),
                Err(ManifestRegistrationErrorV1::PluginMismatch)
            ));
        }
    }

    fn plugin_with_caps(
        name: &'static str,
        event_types: &[&str],
        has_driver: bool,
        has_reducer: bool,
    ) -> TestPlugin {
        TestPlugin {
            id: PluginId::new(),
            name,
            cap: Capability {
                owned_event_types: event_types.iter().map(|s| Kind::new(*s)).collect(),
                owned_entity_kinds: vec![],
                has_driver,
                has_reducer,
            },
        }
    }

    struct CatalogueFixtureConfiguration {
        plugin_id: PluginId,
        details: Vec<u8>,
        declares_reducer: bool,
        supplies_reducer: bool,
        /// Whether the Plugin declares a Driver, and whether one is supplied.
        driver: (bool, bool),
        builds: std::cell::Cell<usize>,
    }

    fn run_inputs(configuration: &CatalogueFixtureConfiguration) -> PluginRunInputsV1 {
        PluginRunInputsV1 {
            plugin_id: configuration.plugin_id,
            ..PluginRunInputsV1::unstepped()
        }
    }

    fn catalogue_configuration(
        plugin_id: PluginId,
        details: &[u8],
    ) -> CatalogueFixtureConfiguration {
        CatalogueFixtureConfiguration {
            plugin_id,
            details: details.to_vec(),
            declares_reducer: false,
            supplies_reducer: false,
            driver: (false, false),
            builds: std::cell::Cell::new(0),
        }
    }

    fn reducer_catalogue_configuration(
        declares_reducer: bool,
        supplies_reducer: bool,
    ) -> CatalogueFixtureConfiguration {
        CatalogueFixtureConfiguration {
            declares_reducer,
            supplies_reducer,
            ..catalogue_configuration(PluginId::new(), &[])
        }
    }

    // Nonproduction factory for catalogue mechanics; runtime tests cannot
    // build the Gateway's native Plugin.
    impl InstalledPluginFactoryV1 for TestPlugin {
        type Configuration = CatalogueFixtureConfiguration;
        type Plugin = Self;
        type Approver = MockActionApprover;

        fn configuration_details(configuration: &CatalogueFixtureConfiguration) -> Vec<u8> {
            configuration.details.clone()
        }

        fn build(
            configuration: &CatalogueFixtureConfiguration,
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<Self, MockActionApprover> {
            configuration.builds.set(configuration.builds.get() + 1);
            let reducer: Option<Box<dyn Reducer>> = if configuration.supplies_reducer {
                Some(Box::new(CountReducer))
            } else {
                None
            };
            InstalledPluginProductV1 {
                plugin: Self {
                    id: inputs.plugin_id,
                    name: "catalogue-fixture",
                    cap: Capability {
                        owned_event_types: vec![Kind::new("world.action.v1")],
                        has_driver: configuration.driver.0,
                        has_reducer: configuration.declares_reducer,
                        ..Capability::default()
                    },
                },
                reducer,
                driver: configuration
                    .driver
                    .1
                    .then(|| CatalogueDriverV1::new(NoopDriver)),
                approver: Some(MockActionApprover),
            }
        }
    }

    // The nonproduction specification is constructible only inside this crate's tests.
    const fn fixture_catalogue_entry() -> HostCatalogueEntryV1<TestPlugin> {
        HostCatalogueEntryV1 {
            spec: OutputPolicySourceV1::Generated,
            factory: std::marker::PhantomData,
        }
    }

    struct RevisedCatalogueFixturePlugin {
        id: PluginId,
    }

    impl Plugin for RevisedCatalogueFixturePlugin {
        fn id(&self) -> PluginId {
            self.id
        }

        fn name(&self) -> &'static str {
            "catalogue-fixture"
        }

        fn capability(&self) -> Capability {
            Capability {
                owned_event_types: vec![Kind::new("world.action.v1")],
                ..Capability::default()
            }
        }

        fn version(&self) -> &'static str {
            "99.0.0"
        }
    }

    fn catalogue_event(event_type: &str, entity: EntityId, seq: u64) -> Event {
        Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new(event_type),
            payload: CanonicalBytes::from_static(b"existing"),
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

    fn owned_policy_digests(registry: &PluginRegistry) -> Vec<(String, Hash)> {
        let admitted = registry.plugins.values().filter_map(|entry| {
            let admission = entry.output_admission.as_ref();
            admission.map(|admission| (entry.name.clone(), admission.policy_digest()))
        });
        admitted.collect()
    }

    fn reducer_count(
        registry: &PluginRegistry,
        timeline: TimelineId,
        id: PluginId,
        entity: &EntityId,
    ) -> Option<u64> {
        registry
            .projections
            .state_for_plugin(timeline, id, entity)
            .test_ok()
            .and_then(|state| state.get("n").and_then(serde_json::Value::as_u64))
    }

    #[test]
    fn gateway_catalogue_entry_rejects_a_foreign_product_for_every_evidence() {
        let selected = HostCatalogueEntryV1::<TestPlugin>::gateway();
        let configuration = catalogue_configuration(PluginId::new(), &[]);
        let mut registry = gated_registry();
        assert!(matches!(
            registry.register_from_host_catalogue_entry(
                &selected,
                &configuration,
                &run_inputs(&configuration),
                "live-local-v1"
            ),
            Err(RuntimeError::OutputAdmission(
                crate::OutputAdmissionErrorV1::PluginMismatch
            ))
        ));
        assert!(matches!(
            registry.register_host_catalogue_fixture(
                &selected,
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1"
            ),
            Err(RuntimeError::OutputAdmission(
                crate::OutputAdmissionErrorV1::PluginMismatch
            ))
        ));
        assert_eq!(configuration.builds.get(), 2);
        assert!(registry.is_empty());
        assert!(registry.approver_map.is_empty());
        assert_eq!(registry.projections.reducer_names().len(), 0);
    }

    #[test]
    fn catalogue_fixture_builds_once_without_pin_or_append_permission() {
        let configuration = catalogue_configuration(PluginId::new(), &[]);
        let mut registry = PluginRegistry::new().without_erasure_gate();
        registry
            .register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1",
            )
            .test_ok();
        assert_eq!(configuration.builds.get(), 1);
        assert_eq!(registry.composition().plugins.len(), 1);
        assert!(registry.composition().plugins[0].pin.is_none());
        assert_eq!(
            registry.approver_map.get(&Kind::new("world.action.v1")),
            Some(&configuration.plugin_id)
        );
        let proposal = ProposedAction::new(
            Kind::new("world.action.v1"),
            EntityId::new(),
            CanonicalBytes::from_static(b"fixture"),
            Kind::new("world.action.v1.submit"),
        );
        assert!(matches!(
            registry.submit_action(TimelineId::new(), &proposal),
            Err(ActionSubmissionError::ErasureOperationUnavailable)
        ));
    }

    #[test]
    fn catalogue_fixture_rejects_oversized_configuration_before_mutation() {
        let configuration = CatalogueFixtureConfiguration {
            details: vec![0; crate::MAX_PLUGIN_CONFIGURATION_DETAILS_BYTES_V1 + 1],
            ..catalogue_configuration(PluginId::new(), &[])
        };
        let mut registry = gated_registry();
        assert!(matches!(
            registry.register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1"
            ),
            Err(RuntimeError::OutputAdmission(
                crate::OutputAdmissionErrorV1::ArtifactInvalid {
                    kind: "configuration"
                }
            ))
        ));
        assert_eq!(configuration.builds.get(), 1);
        assert!(registry.is_empty());
    }

    #[test]
    fn only_installed_catalogue_evidence_attaches_the_candidate_pin() {
        let pin = crate::composition::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([1; 32]),
            vec!["catalogue-role".to_owned()],
        )
        .test_ok();
        assert_eq!(
            CatalogueEvidenceV1::Installed.registration(pin.clone()),
            Some(PluginRegistrationV1::new(
                pin.clone(),
                PluginAvailabilityV1::Available
            ))
        );
        assert_eq!(CatalogueEvidenceV1::Generated.registration(pin), None);
        assert_eq!(
            CatalogueEvidenceV1::Installed.binding_source(OutputPolicySourceV1::Gateway),
            OutputPolicySourceV1::Gateway
        );
    }

    #[test]
    fn catalogue_links_reject_each_broken_link() {
        let configuration = catalogue_configuration(PluginId::new(), b"frozen");
        let bundle = seal_catalogue_bundle(
            "deterministic-local-v1",
            &fixture_catalogue_entry(),
            (&configuration, &run_inputs(&configuration)),
            CatalogueEvidenceV1::Generated,
        )
        .test_ok();
        let foreign_configuration = catalogue_configuration(PluginId::new(), b"frozen");
        let foreign = seal_catalogue_bundle(
            "deterministic-local-v1",
            &fixture_catalogue_entry(),
            (&foreign_configuration, &run_inputs(&foreign_configuration)),
            CatalogueEvidenceV1::Generated,
        )
        .test_ok();
        assert_eq!(bundle.evidence.registration(bundle.pin.clone()), None);
        let links = bundle.links();
        assert_eq!(links.validate(), Ok(()));
        let identity = |kind: &'static str| -> Result<(), crate::OutputAdmissionErrorV1> {
            Err(crate::OutputAdmissionErrorV1::ArtifactIdentityMismatch { kind })
        };

        let other_plugin =
            plugin_with_caps("catalogue-fixture", &["world.action.v1"], false, false);
        assert_eq!(
            CatalogueLinksV1 {
                plugin: &other_plugin,
                ..links
            }
            .validate(),
            Err(crate::OutputAdmissionErrorV1::PluginMismatch)
        );
        let revised = RevisedCatalogueFixturePlugin {
            id: configuration.plugin_id,
        };
        assert_eq!(
            CatalogueLinksV1 {
                plugin: &revised,
                ..links
            }
            .validate(),
            Err(crate::OutputAdmissionErrorV1::PluginVersionMismatch)
        );
        let undeclared = Kind::new("world.undeclared.v1");
        assert_eq!(
            CatalogueLinksV1 {
                route: Some(&undeclared),
                ..links
            }
            .validate(),
            identity("declaration")
        );
        assert_eq!(
            CatalogueLinksV1 {
                route: None,
                ..links
            }
            .validate(),
            Ok(())
        );
        assert_eq!(
            CatalogueLinksV1 {
                budget: foreign.binding.budget(),
                ..links
            }
            .validate(),
            Err(crate::OutputAdmissionErrorV1::PolicyIdentityMismatch)
        );
        assert_eq!(
            CatalogueLinksV1 {
                retention_policy: b"RTP1-corrupt",
                ..links
            }
            .validate(),
            identity("RTP1")
        );
        assert_eq!(
            CatalogueLinksV1 {
                configuration: b"CFG1-corrupt",
                ..links
            }
            .validate(),
            identity("configuration")
        );
        assert_eq!(
            CatalogueLinksV1 {
                implementation: b"source-corrupt",
                ..links
            }
            .validate(),
            identity("implementation")
        );
        assert_eq!(
            CatalogueLinksV1 {
                pin: &foreign.pin,
                ..links
            }
            .validate(),
            identity("pin")
        );
    }

    #[test]
    fn catalogue_fixture_wires_the_selected_reducer_without_a_production_pin() {
        let mut registry = gated_registry();
        let first = plugin_with_caps("catalogue-fixture", &["first.output"], false, true);
        let pin = crate::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([1; 32]),
            vec!["first-role".to_owned()],
        )
        .test_ok();
        registry
            .register_pinned_generated(
                &first,
                PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available),
                Some(Box::new(CountReducer)),
                None,
            )
            .test_ok();
        let entity = EntityId::new();
        let timeline = TimelineId::new();
        registry
            .projections
            .apply_event(timeline, &catalogue_event("first.output", entity, 1));
        let configuration = reducer_catalogue_configuration(true, true);
        registry
            .register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1",
            )
            .test_ok();
        let second_id = configuration.plugin_id;
        assert_eq!(
            registry.projections.reducer_names(),
            vec!["catalogue-fixture"; 2]
        );
        assert_eq!(
            reducer_count(&registry, timeline, first.id(), &entity),
            Some(1)
        );
        assert_eq!(reducer_count(&registry, timeline, second_id, &entity), None);
        assert!(registry.composition().plugins[1].pin.is_none());
        registry
            .projections
            .apply_event(timeline, &catalogue_event("first.output", entity, 2));
        assert_eq!(
            reducer_count(&registry, timeline, first.id(), &entity),
            Some(2)
        );
        assert_eq!(
            reducer_count(&registry, timeline, second_id, &entity),
            Some(1)
        );
    }

    #[test]
    fn catalogue_rejects_missing_or_extra_reducer_without_partial_visibility() {
        let mut registry = gated_registry();
        let existing = plugin_with_caps("catalogue-fixture", &["first.output"], false, true);
        registry
            .register_generated(&existing, Some(Box::new(CountReducer)), None)
            .test_ok();
        let entity = EntityId::new();
        let timeline = TimelineId::new();
        registry
            .projections
            .apply_event(timeline, &catalogue_event("first.output", entity, 1));
        let schemas_before = registry.schemas.len();
        let policies_before = owned_policy_digests(&registry);
        for (declares_reducer, supplies_reducer) in [(true, false), (false, true)] {
            assert!(matches!(
                registry.register_host_catalogue_fixture(
                    &fixture_catalogue_entry(),
                    &reducer_catalogue_configuration(declares_reducer, supplies_reducer),
                    &PluginRunInputsV1::unstepped(),
                    "deterministic-local-v1",
                ),
                Err(RuntimeError::CapabilityMismatch { .. })
            ));
        }
        assert_eq!(registry.len(), 1);
        assert!(registry.contains(&existing.id()));
        assert_eq!(
            registry.projections.reducer_names(),
            vec!["catalogue-fixture"]
        );
        assert_eq!(
            registry
                .projections
                .state_for_reducer(timeline, "catalogue-fixture", &entity)
                .test_ok()
                .and_then(|state| state.get("n").and_then(serde_json::Value::as_u64)),
            Some(1)
        );
        assert_eq!(registry.schemas.len(), schemas_before);
        assert!(registry.approver_map.is_empty());
        assert_eq!(owned_policy_digests(&registry), policies_before);
    }

    #[test]
    fn catalogue_wires_a_driver_exactly_when_the_plugin_declares_one() {
        let mut registry = gated_registry();
        for driver in [(true, false), (false, true)] {
            let configuration = CatalogueFixtureConfiguration {
                driver,
                ..catalogue_configuration(PluginId::new(), &[])
            };
            assert!(matches!(
                registry.register_host_catalogue_fixture(
                    &fixture_catalogue_entry(),
                    &configuration,
                    &run_inputs(&configuration),
                    "deterministic-local-v1",
                ),
                Err(RuntimeError::CapabilityMismatch { .. })
            ));
            assert!(registry.is_empty());
        }
        let configuration = CatalogueFixtureConfiguration {
            driver: (true, true),
            ..catalogue_configuration(PluginId::new(), &[])
        };
        registry
            .register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1",
            )
            .test_ok();
        assert_eq!(registry.driver_count(), 1);
    }

    #[test]
    fn catalogue_same_name_distinct_plugin_ids_survive_a_failed_registration() {
        let mut registry = gated_registry();
        let first = plugin_with_caps("catalogue-fixture", &["first.output"], false, true);
        // A pinned registration keys the first Reducer by PluginId, so both
        // same-name slots stay individually addressable.
        let pin = crate::PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            Hash::from_bytes([1; 32]),
            vec!["first-role".to_owned()],
        )
        .test_ok();
        registry
            .register_pinned_generated(
                &first,
                PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available),
                Some(Box::new(CountReducer)),
                None,
            )
            .test_ok();
        let configuration = reducer_catalogue_configuration(true, true);
        registry
            .register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1",
            )
            .test_ok();
        let second_id = configuration.plugin_id;
        let entity = EntityId::new();
        let timeline = TimelineId::new();
        registry
            .projections
            .apply_event(timeline, &catalogue_event("first.output", entity, 1));
        registry
            .projections
            .apply_event(timeline, &catalogue_event("world.action.v1", entity, 2));
        let schemas_before = registry.schemas.len();
        let policies_before = owned_policy_digests(&registry);
        let routes_before = registry.approver_map.clone();
        let revision_before = registry.registration_revision;
        assert!(matches!(
            registry.register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1"
            ),
            Err(RuntimeError::DuplicatePlugin { .. })
        ));
        assert_eq!(registry.len(), 2);
        assert!(registry.contains(&first.id()));
        assert!(registry.contains(&second_id));
        assert_eq!(
            registry.projections.reducer_names(),
            vec!["catalogue-fixture"; 2]
        );
        assert_eq!(
            reducer_count(&registry, timeline, first.id(), &entity),
            Some(2)
        );
        assert_eq!(
            reducer_count(&registry, timeline, second_id, &entity),
            Some(2)
        );
        assert_eq!(registry.schemas.len(), schemas_before);
        assert_eq!(registry.approver_map, routes_before);
        assert_eq!(registry.registration_revision, revision_before);
        assert_eq!(owned_policy_digests(&registry), policies_before);
    }

    #[test]
    fn catalogue_duplicate_plugin_id_preserves_state_and_routes() {
        let mut registry = gated_registry();
        let configuration = reducer_catalogue_configuration(true, true);
        registry
            .register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1",
            )
            .test_ok();
        let entity = EntityId::new();
        let timeline = TimelineId::new();
        registry
            .projections
            .apply_event(timeline, &catalogue_event("world.action.v1", entity, 1));
        let schemas_before = registry.schemas.len();
        let policies_before = owned_policy_digests(&registry);
        let routes_before = registry.approver_map.clone();
        let revision_before = registry.registration_revision;
        assert!(matches!(
            registry.register_host_catalogue_fixture(
                &fixture_catalogue_entry(),
                &configuration,
                &run_inputs(&configuration),
                "deterministic-local-v1"
            ),
            Err(RuntimeError::DuplicatePlugin { .. })
        ));
        assert_eq!(configuration.builds.get(), 2);
        assert_eq!(registry.len(), 1);
        assert_eq!(
            registry.projections.reducer_names(),
            vec!["catalogue-fixture"]
        );
        assert_eq!(
            reducer_count(&registry, timeline, configuration.plugin_id, &entity),
            Some(1)
        );
        assert_eq!(registry.schemas.len(), schemas_before);
        assert_eq!(registry.approver_map, routes_before);
        assert_eq!(registry.registration_revision, revision_before);
        assert_eq!(owned_policy_digests(&registry), policies_before);
    }

    #[test]
    fn frozen_catalogue_configuration_changes_policy_identity() {
        let identity = |details: &[u8]| {
            let mut registry = PluginRegistry::new().without_erasure_gate();
            registry
                .register_host_catalogue_fixture(
                    &fixture_catalogue_entry(),
                    &catalogue_configuration(PluginId::new(), details),
                    &PluginRunInputsV1::unstepped(),
                    "deterministic-local-v1",
                )
                .test_ok();
            let entry = registry.plugins.values().next().test_ok();
            let admission = entry.output_admission.as_ref().test_ok();
            admission.closure().test_ok().replay_identity_digest()
        };
        assert_eq!(identity(b"first"), identity(b"first"));
        assert_ne!(identity(b"first"), identity(b"second"));
    }

    struct CountReducer;
    impl Reducer for CountReducer {
        fn initial(&self) -> State {
            State::new()
        }
        fn apply(&self, state: &mut State, _: &Event) {
            let n = state
                .get("n")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            state.set("n", serde_json::json!(n + 1));
        }
    }

    struct NoopDriver;
    impl crate::driver::Driver for NoopDriver {
        fn name(&self) -> &'static str {
            "noop"
        }
        fn step(
            &mut self,
            _: pos_core::ids::TimelineId,
            _: ObservationView<'_>,
        ) -> Result<crate::driver::StepOutput, RuntimeError> {
            Ok(crate::driver::StepOutput::empty())
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    struct PanickingDriver;
    impl crate::driver::Driver for PanickingDriver {
        fn name(&self) -> &'static str {
            "panicking"
        }

        fn step(
            &mut self,
            _: pos_core::ids::TimelineId,
            _: ObservationView<'_>,
        ) -> Result<crate::driver::StepOutput, RuntimeError> {
            std::panic::resume_unwind(Box::new("test driver panic"));
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    struct AbortPanickingDriver;
    impl crate::driver::Driver for AbortPanickingDriver {
        fn name(&self) -> &'static str {
            "abort-panicking"
        }

        fn step(
            &mut self,
            _: pos_core::ids::TimelineId,
            _: ObservationView<'_>,
        ) -> Result<crate::driver::StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        fn abort_step(&mut self) {
            std::panic::resume_unwind(Box::new("test abort panic"));
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[derive(Default)]
    struct TransactionState {
        steps: usize,
        commits: usize,
        aborts: usize,
        restores: usize,
        staged: bool,
        anchors: Vec<SnapshotAnchor>,
    }

    struct TransactionalDriver {
        name: &'static str,
        state: Arc<Mutex<TransactionState>>,
        interval: Duration,
        fail: bool,
    }

    impl Driver for TransactionalDriver {
        fn name(&self) -> &'static str {
            self.name
        }

        fn step(
            &mut self,
            _: TimelineId,
            observations: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            if self.fail {
                return Err(RuntimeError::NoDriver {
                    name: self.name.to_owned(),
                });
            }
            let mut state = self.state.lock().test_ok();
            state.steps += 1;
            state.staged = true;
            state.anchors.push(observations.anchor().test_ok());
            drop(state);
            Ok(StepOutput::empty())
        }

        fn tick_interval(&self) -> Duration {
            self.interval
        }

        fn requires_snapshot_anchor(&self) -> bool {
            true
        }

        fn commit_step(&mut self) {
            let mut state = self.state.lock().test_ok();
            assert!(state.staged);
            state.staged = false;
            state.commits += 1;
        }

        fn abort_step(&mut self) {
            let mut state = self.state.lock().test_ok();
            if state.staged {
                state.staged = false;
                state.aborts += 1;
            }
        }

        fn stage_restore_from_history(
            &mut self,
            _evidence: &DriverRecoveryEvidence,
        ) -> Result<(), RuntimeError> {
            self.state.lock().test_ok().restores += 1;
            Ok(())
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[derive(Default)]
    struct OutputTransactionState {
        staged: bool,
        commits: usize,
        aborts: usize,
    }

    struct OutputTransactionDriver {
        state: Arc<Mutex<OutputTransactionState>>,
        event_type: &'static str,
        poison_after_step: Option<Arc<ErasureContainmentGateV1>>,
    }

    impl Driver for OutputTransactionDriver {
        fn name(&self) -> &'static str {
            "output-transaction"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            self.state.lock().test_ok().staged = true;
            if let Some(gate) = &self.poison_after_step {
                gate.poison();
            }
            Ok(StepOutput::new(vec![EventDraft::new(
                EntityId::new(),
                Kind::new(self.event_type),
                CanonicalBytes::from_static(b"staged output"),
            )]))
        }

        fn commit_step(&mut self) {
            let mut state = self.state.lock().test_ok();
            state.staged = false;
            state.commits += 1;
        }

        fn abort_step(&mut self) {
            let mut state = self.state.lock().test_ok();
            if state.staged {
                state.staged = false;
                state.aborts += 1;
            }
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[test]
    fn anchored_step_converts_driver_panic_to_abortable_error() {
        let mut registry = gated_registry();
        let plugin = plugin_with_caps("panicking", &["probe.event"], true, false);
        registry
            .register_generated(&plugin, None, Some(Box::new(PanickingDriver)))
            .test_ok();
        registry.compose_non_participant_drivers().test_ok();

        let fresh_timeline = TimelineId::new();
        let error = registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .test_err();
        assert!(matches!(error, RuntimeError::DriverPanicked { .. }));
        registry.abort_step();
    }

    #[test]
    fn erasure_post_step_failure_aborts_staged_output() {
        let timeline = TimelineId::new();
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        let state = Arc::new(Mutex::new(OutputTransactionState::default()));
        let registry_gate: Arc<dyn ErasureGate> = gate.clone();
        let mut registry = PluginRegistry::new().with_erasure_gate(registry_gate);
        register_output_driver(
            &mut registry,
            &["probe.event"],
            Box::new(OutputTransactionDriver {
                state: Arc::clone(&state),
                event_type: "probe.event",
                poison_after_step: Some(gate),
            }),
        );

        assert!(matches!(
            registry.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO),
            Err(RuntimeError::ErasureContainment(
                ErasureContainmentErrorV1::RecoveryUnavailable
            ))
        ));
        let state = state.lock().test_ok();
        assert!(!state.staged);
        assert_eq!(state.commits, 0);
        assert_eq!(state.aborts, 1);
        drop(state);
    }

    #[test]
    fn legacy_commit_aborts_nonempty_staged_output() {
        let state = Arc::new(Mutex::new(OutputTransactionState::default()));
        let mut registry = gated_registry();
        register_output_driver(
            &mut registry,
            &["probe.event"],
            Box::new(OutputTransactionDriver {
                state: Arc::clone(&state),
                event_type: "probe.event",
                poison_after_step: None,
            }),
        );
        let fresh_timeline = TimelineId::new();
        registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .test_ok();

        let error = registry.commit_step_at(Seq::ZERO, 0).test_err();
        assert!(matches!(&error, RuntimeError::UnappendedDriverOutput));
        assert_eq!(
            error.to_string(),
            "nonempty Driver output must be appended before the step can be committed"
        );
        let state = state.lock().test_ok();
        assert!(!state.staged);
        assert_eq!(state.commits, 0);
        assert_eq!(state.aborts, 1);
        drop(state);
    }

    #[test]
    fn aborting_a_staged_driver_catches_a_driver_abort_panic() {
        let mut registry = gated_registry();
        let plugin = plugin_with_caps("abort-panicking", &[], true, false);
        registry
            .register_generated(&plugin, None, Some(Box::new(AbortPanickingDriver)))
            .test_ok();
        registry.compose_non_participant_drivers().test_ok();
        let fresh_timeline = TimelineId::new();
        registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .test_ok();
        registry.abort_step();
        assert!(registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .is_err());
    }

    #[test]
    fn resource_limit_aborts_before_collecting_a_later_driver_output() {
        struct BudgetDriver {
            aborted: Arc<Mutex<bool>>,
        }

        impl Driver for BudgetDriver {
            fn name(&self) -> &'static str {
                "budget"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![
                    EventDraft::new(
                        EntityId::new(),
                        Kind::new("budget.event"),
                        CanonicalBytes::from_static(b"one"),
                    ),
                    EventDraft::new(
                        EntityId::new(),
                        Kind::new("budget.event"),
                        CanonicalBytes::from_static(b"two"),
                    ),
                ]))
            }

            fn abort_step(&mut self) {
                *self.aborted.lock().test_ok() = true;
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let aborted = Arc::new(Mutex::new(false));
        let mut registry = gated_registry().with_resource_limit(1);
        register_output_driver(
            &mut registry,
            &["budget.event"][..],
            Box::new(BudgetDriver {
                aborted: Arc::clone(&aborted),
            }),
        );
        let fresh_timeline = TimelineId::new();
        let error = registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .test_err();
        assert!(matches!(error, RuntimeError::ResourceExhausted { .. }));
        assert!(*aborted.lock().test_ok());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn anchored_step_stages_until_commit_and_rejects_a_second_pending_step() {
        let timeline = TimelineId::new();
        let state = Arc::new(Mutex::new(TransactionState::default()));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(TransactionalDriver {
            name: "transactional",
            state: Arc::clone(&state),
            interval: Duration::from_nanos(100),
            fail: false,
        }));
        registry.compose_non_participant_drivers().test_ok();

        assert!(matches!(
            registry.step_all(timeline, &root_ancestry(timeline)),
            Err(RuntimeError::MissingSnapshotAnchor { .. })
        ));
        assert_eq!(state.lock().test_ok().steps, 0);

        assert!(registry
            .step_all_anchored(timeline, &root_ancestry(timeline), Seq::from_u64(7))
            .test_ok()
            .is_empty());
        {
            let observed = state.lock().test_ok();
            assert_eq!(observed.steps, 1);
            assert_eq!(observed.commits, 0);
            assert!(observed.staged);
            assert_eq!(
                observed.anchors,
                [SnapshotAnchor::new(timeline, Seq::from_u64(7))]
            );
            drop(observed);
        }
        assert!(matches!(
            registry.step_all_anchored(timeline, &root_ancestry(timeline), Seq::from_u64(7)),
            Err(RuntimeError::PendingDriverStep)
        ));
        assert!(matches!(
            registry.step_all(timeline, &root_ancestry(timeline)),
            Err(RuntimeError::PendingDriverStep)
        ));
        assert!(matches!(
            registry.tick_cadenced(timeline, &root_ancestry(timeline), 0),
            Err(RuntimeError::PendingDriverStep)
        ));
        assert_eq!(state.lock().test_ok().steps, 1);

        registry.commit_step_at(Seq::ZERO, 0).test_ok();
        assert_eq!(state.lock().test_ok().commits, 1);
        assert!(!state.lock().test_ok().staged);

        registry
            .step_all_anchored(timeline, &root_ancestry(timeline), Seq::from_u64(7))
            .test_ok();
        registry.abort_step();
        assert_eq!(state.lock().test_ok().aborts, 1);
        assert!(!state.lock().test_ok().staged);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn driver_history_restoration_runs_before_any_new_transaction() {
        let timeline = TimelineId::new();
        let state = Arc::new(Mutex::new(TransactionState::default()));
        let mut registry = gated_registry();
        let driverless = simple_plugin("restore-driverless", &[]);
        registry
            .register_generated(&driverless, None, None)
            .test_ok();
        registry.register_test_driver(Box::new(TransactionalDriver {
            name: "restoring",
            state: Arc::clone(&state),
            interval: Duration::from_nanos(1),
            fail: false,
        }));
        registry.compose_non_participant_drivers().test_ok();

        registry
            .restore_driver_state(&[TimelineHistorySegment::new(timeline, Seq::ZERO)], &[])
            .test_ok();
        assert_eq!(state.lock().test_ok().restores, 1);

        registry
            .step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO)
            .test_ok();
        assert!(matches!(
            registry.restore_driver_state(&[TimelineHistorySegment::new(timeline, Seq::ZERO)], &[]),
            Err(RuntimeError::PendingDriverStep)
        ));
        registry.abort_step();

        let event = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("restoration.fixture"),
            payload: CanonicalBytes::from_static(b"history"),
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
        registry
            .restore_driver_state(
                &[TimelineHistorySegment::new(timeline, Seq::from_u64(1))],
                &[event],
            )
            .test_ok();
        assert_eq!(state.lock().test_ok().restores, 2);
    }

    #[test]
    fn panicking_restore_commit_is_reported_and_poisoned() {
        struct RestoreCommitPanickingDriver;

        impl Driver for RestoreCommitPanickingDriver {
            fn name(&self) -> &'static str {
                "restore-commit-panicking"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::empty())
            }

            fn commit_restore_from_history(&mut self) {
                std::panic::resume_unwind(Box::new("restore commit panic"));
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let timeline = TimelineId::new();
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(RestoreCommitPanickingDriver));
        let error = registry
            .restore_driver_state(&[TimelineHistorySegment::new(timeline, Seq::ZERO)], &[])
            .test_err();
        assert!(matches!(error, RuntimeError::DriverRestorePanicked { .. }));
    }

    #[test]
    fn panicking_step_commit_marks_the_driver_poisoned() {
        struct StepCommitPanickingDriver;

        impl Driver for StepCommitPanickingDriver {
            fn name(&self) -> &'static str {
                "step-commit-panicking"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::empty())
            }

            fn commit_step(&mut self) {
                std::panic::resume_unwind(Box::new("step commit panic"));
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(StepCommitPanickingDriver));
        registry.compose_non_participant_drivers().test_ok();
        let fresh_timeline = TimelineId::new();
        registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .test_ok();
        registry.commit_step_at(Seq::ZERO, 0).test_ok();
        assert!(registry
            .step_all_anchored(fresh_timeline, &root_ancestry(fresh_timeline), Seq::ZERO)
            .is_err());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn failed_driver_recovery_aborts_every_earlier_staged_driver() {
        #[derive(Default)]
        struct RestoreState {
            staged: bool,
            commits: usize,
            aborts: usize,
        }

        struct RestoreDriver {
            state: Arc<Mutex<RestoreState>>,
            rejects: bool,
        }

        impl Driver for RestoreDriver {
            fn name(&self) -> &'static str {
                "restore-fixture"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::empty())
            }

            fn stage_restore_from_history(
                &mut self,
                _: &DriverRecoveryEvidence,
            ) -> Result<(), RuntimeError> {
                if self.rejects {
                    self.state.lock().test_ok().staged = true;
                    return Err(RuntimeError::NoDriver {
                        name: "rejected recovery".to_owned(),
                    });
                }
                self.state.lock().test_ok().staged = true;
                Ok(())
            }

            fn commit_restore_from_history(&mut self) {
                let mut state = self.state.lock().test_ok();
                assert!(state.staged);
                state.staged = false;
                state.commits += 1;
            }

            fn abort_restore_from_history(&mut self) {
                let mut state = self.state.lock().test_ok();
                if state.staged {
                    state.staged = false;
                    state.aborts += 1;
                }
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let first = Arc::new(Mutex::new(RestoreState::default()));
        let second = Arc::new(Mutex::new(RestoreState::default()));
        let mut registry = gated_registry();
        let driverless = simple_plugin("failed-restore-driverless", &[]);
        registry
            .register_generated(&driverless, None, None)
            .test_ok();
        registry.register_test_driver(Box::new(RestoreDriver {
            state: Arc::clone(&first),
            rejects: false,
        }));
        registry.register_test_driver(Box::new(RestoreDriver {
            state: Arc::clone(&second),
            rejects: true,
        }));

        assert!(registry
            .restore_driver_state(
                &[TimelineHistorySegment::new(TimelineId::new(), Seq::ZERO)],
                &[],
            )
            .is_err());
        let first = first.lock().test_ok();
        assert!(!first.staged);
        assert_eq!(first.commits, 0);
        assert_eq!(first.aborts, 1);
        drop(first);
        let second = second.lock().test_ok();
        assert!(!second.staged);
        assert_eq!(second.commits, 0);
        assert_eq!(second.aborts, 1);
        drop(second);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn anchored_partial_driver_failure_aborts_earlier_staged_state() {
        let timeline = TimelineId::new();
        let first = Arc::new(Mutex::new(TransactionState::default()));
        let failed = Arc::new(Mutex::new(TransactionState::default()));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(TransactionalDriver {
            name: "first",
            state: Arc::clone(&first),
            interval: Duration::from_nanos(1),
            fail: false,
        }));
        registry.register_test_driver(Box::new(TransactionalDriver {
            name: "failed",
            state: Arc::clone(&failed),
            interval: Duration::from_nanos(1),
            fail: true,
        }));
        registry.compose_non_participant_drivers().test_ok();

        assert!(registry
            .step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO)
            .is_err());
        let first = first.lock().test_ok();
        assert_eq!(first.steps, 1);
        assert_eq!(first.aborts, 1);
        assert!(!first.staged);
        drop(first);
        assert_eq!(failed.lock().test_ok().steps, 0);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn anchored_cadence_is_staged_and_legacy_preflights_all_registered_drivers() {
        let timeline = TimelineId::new();
        let state = Arc::new(Mutex::new(TransactionState::default()));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(TransactionalDriver {
            name: "cadenced-provider",
            state: Arc::clone(&state),
            interval: Duration::from_nanos(100),
            fail: false,
        }));
        registry.compose_non_participant_drivers().test_ok();

        assert!(registry
            .tick_cadenced_anchored_with_events(
                timeline,
                &root_ancestry(timeline),
                0,
                Seq::ZERO,
                &[],
            )
            .test_ok()
            .is_empty());
        registry.abort_step();
        registry
            .tick_cadenced_anchored(timeline, &root_ancestry(timeline), 0, Seq::ZERO)
            .test_ok();
        registry.commit_step_at(Seq::ZERO, 0).test_ok();
        assert_eq!(state.lock().test_ok().steps, 2);

        assert!(matches!(
            registry.tick_cadenced(timeline, &root_ancestry(timeline), 50),
            Err(RuntimeError::MissingSnapshotAnchor { .. })
        ));
        assert_eq!(state.lock().test_ok().steps, 2);

        assert!(registry
            .tick_cadenced_anchored(timeline, &root_ancestry(timeline), 50, Seq::ZERO)
            .test_ok()
            .is_empty());
        registry.commit_step_at(Seq::ZERO, 0).test_ok();
        assert_eq!(state.lock().test_ok().steps, 2);

        registry
            .tick_cadenced_anchored(timeline, &root_ancestry(timeline), 100, Seq::ZERO)
            .test_ok();
        registry.commit_step_at(Seq::ZERO, 0).test_ok();
        assert_eq!(state.lock().test_ok().steps, 3);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn register_plugin_wires_schemas() {
        let mut reg = gated_registry();
        let p = simple_plugin("world", &["world.observation", "world.action"]);
        reg.register_generated(&p, None, None).test_ok();
        assert!(reg.schemas.contains("world.observation"));
        assert!(reg.schemas.contains("world.action"));
        assert!(!reg.schemas.contains("agent.decision"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugins_cannot_claim_core_owned_geographic_event_types() {
        let plugin = simple_plugin("malicious-geo", &[pos_core::GEOGRAPHIC_EVENT_TYPE]);
        let error = PluginRegistry::new()
            .register_generated(&plugin, None, None)
            .test_err();
        assert!(error.to_string().contains(pos_core::GEOGRAPHIC_EVENT_TYPE));

        let cell = simple_plugin("future-geo", &[pos_core::GEOGRAPHIC_CELL_EVENT_TYPE]);
        let error = PluginRegistry::new()
            .register_generated(&cell, None, None)
            .test_err();
        assert!(error
            .to_string()
            .contains(pos_core::GEOGRAPHIC_CELL_EVENT_TYPE));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugins_cannot_claim_gateway_owned_consent_event_types() {
        for event_type in [
            pos_core::EVENT_TYPE_CONSENT_GRANTED_V1,
            pos_core::EVENT_TYPE_CONSENT_REVOKED_V1,
            "consent.future.v2",
        ] {
            let plugin = simple_plugin("malicious-consent", &[event_type]);
            assert!(matches!(
                PluginRegistry::new().register_generated(&plugin, None, None),
                Err(RuntimeError::ReservedConsentEventType { .. })
            ));
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugins_cannot_claim_restricted_host_event_types() {
        for reserved in [
            pos_core::COMPOSITION_FALLBACK_DECLARED_EVENT_TYPE_V1,
            pos_core::COMPOSITION_FALLBACK_ACTIVATED_EVENT_TYPE_V1,
            "subject.data.v1",
        ] {
            let plugin = simple_plugin("malicious-fallback", &["plugin.allowed.v1", reserved]);
            let mut registry = PluginRegistry::new();
            let result = registry.register_generated(&plugin, None, None);
            let refused = matches!(&result, Err(RuntimeError::ReservedHostEventType { .. }));
            assert!(
                refused && format!("{result:?}").contains(reserved),
                "{result:?}"
            );
            assert!(registry.is_empty());
            assert!(!registry.schemas.contains("plugin.allowed.v1"));
            assert!(!registry.schemas.contains(reserved));
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn drafts_of_every_reserved_host_type_are_refused() {
        fn draft(event_type: &str) -> EventDraft {
            EventDraft::new(
                EntityId::new(),
                Kind::new(event_type),
                CanonicalBytes::from_vec(Vec::new()),
            )
        }
        for reserved in [
            crate::community_plugin_host::PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1,
            pos_core::COMPOSITION_FALLBACK_DECLARED_EVENT_TYPE_V1,
            pos_core::COMPOSITION_FALLBACK_ACTIVATED_EVENT_TYPE_V1,
            "subject.data.v1",
        ] {
            let error = host_owned_draft_error(&draft(reserved));
            let refused = matches!(&error, Some(RuntimeError::ReservedHostDraft { .. }));
            assert!(
                refused && format!("{error:?}").contains(reserved),
                "{error:?}"
            );
        }
        let allowed = host_owned_draft_error(&draft("plugin.allowed.v1"));
        assert!(allowed.is_none());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn register_plugin_with_reducer_wires_projections() {
        let mut reg = gated_registry();
        let timeline = TimelineId::new();
        let p = plugin_with_caps("counter", &["counter.tick"], false, true);
        reg.register_generated(&p, Some(Box::new(CountReducer)), None)
            .test_ok();
        // Apply an event and verify the reducer ran
        let event = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("counter.tick"),
            payload: CanonicalBytes::from_vec(vec![]),
            wall_time: WallTime::from_micros(0),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0u8; 32]),
        };
        reg.projections.apply_event(timeline, &event);
        let state = reg
            .projections
            .state_for(timeline, &event.entity)
            .test_ok()
            .test_ok();
        assert_eq!(state.get("n").and_then(serde_json::Value::as_u64), Some(1));
        let mut protected = event;
        protected.event_type = Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE);
        reg.projections.apply_event(timeline, &protected);
        assert_eq!(
            reg.projections
                .state_for(timeline, &protected.entity)
                .test_ok()
                .and_then(|state| state.get("n").and_then(serde_json::Value::as_u64)),
            Some(1)
        );
    }

    #[test]
    fn capability_projection_and_gate_clone_are_bound_public_seams() {
        let timeline = TimelineId::new();
        let subject = EntityId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let token = authority.record_grant_on_timeline(
            timeline,
            &ConsentGrantPolicyV1 {
                subject_id: subject,
                grantee_id: EntityId::new(),
                purpose_digest: [0; 32],
                modalities: 0,
                min_geo_resolution: 0,
                fork_permitted: false,
                export_permitted: false,
                retention_days: 0,
                expiry_secs: 0,
                grant_seq: 1,
            },
        );
        let unbound = gated_registry();
        assert!(unbound.clone_consent_gate().is_some());
        assert!(PluginRegistry::new()
            .with_consent_gate(Arc::new(ConsentAuthority::new(
                ConsentAuthorityOriginV1::Unshared
            )))
            .clone_consent_gate()
            .is_some());
        assert!(matches!(
            unbound.projection_state_for_reducer(
                timeline,
                &root_ancestry(timeline),
                Seq::ZERO,
                0,
                &token,
                "projection",
                subject,
            ),
            Err(RuntimeError::Consent(_))
        ));

        let plugin = plugin_with_caps("projection", &["projection.event"], false, true);
        let mut bound = gated_registry().with_consent_authority(authority);
        bound
            .register_generated(&plugin, Some(Box::new(CountReducer)), None)
            .test_ok();
        assert!(bound.clone_consent_gate().is_some());
        let projection_event = |entity, seq| Event {
            id: EventId::new(),
            entity,
            event_type: Kind::new("projection.event"),
            payload: CanonicalBytes::from_static(b"projection"),
            wall_time: WallTime::from_micros(0),
            seq,
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        };
        bound
            .projections
            .apply_event(timeline, &projection_event(subject, Seq::from_u64(1)));
        let unrelated = EntityId::new();
        bound
            .projections
            .apply_event(timeline, &projection_event(unrelated, Seq::from_u64(2)));
        let state = bound
            .projection_state_for_reducer(
                timeline,
                &root_ancestry(timeline),
                Seq::ZERO,
                0,
                &token,
                "projection",
                subject,
            )
            .test_ok()
            .test_ok();
        assert_eq!(state.get("n").and_then(serde_json::Value::as_u64), Some(1));
        assert!(bound
            .projection_state_for_reducer(
                timeline,
                &root_ancestry(timeline),
                Seq::ZERO,
                0,
                &token,
                "missing",
                subject,
            )
            .test_ok()
            .is_none());
        let authorized = bound
            .into_authorized_projections(timeline, Seq::from_u64(2), 0, Some(&token), None)
            .test_ok();
        assert!(authorized
            .state_for_reducer(timeline, "projection", &unrelated)
            .test_ok()
            .is_none());
        assert!(authorized.state_for(timeline, &subject).test_ok().is_some());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn duplicate_plugin_returns_error() {
        let mut reg = PluginRegistry::new();
        let id = PluginId::new();
        let p1 = TestPlugin {
            id,
            name: "dup",
            cap: Capability::default(),
        };
        let p2 = TestPlugin {
            id,
            name: "dup",
            cap: Capability::default(),
        };
        reg.register_generated(&p1, None, None).test_ok();
        let err = reg.register_generated(&p2, None, None).test_err();
        assert!(matches!(err, RuntimeError::DuplicatePlugin { .. }));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn duplicate_plugin_does_not_consume_approver_event_types() {
        let mut reg = PluginRegistry::new();
        let id = PluginId::new();
        let plugin = TestPlugin {
            id,
            name: "dup",
            cap: Capability::default(),
        };
        reg.register_generated(&plugin, None, None).test_ok();

        let consumed = std::cell::Cell::new(false);
        let event_types = std::iter::once_with(|| {
            consumed.set(true);
            Kind::new("must.not.be.consumed")
        });
        let error = reg
            .register_generated_with_approver(&plugin, None, None, None, event_types)
            .test_err();

        assert!(matches!(error, RuntimeError::DuplicatePlugin { .. }));
        assert!(!consumed.get());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn contains_len_is_empty() {
        let mut reg = PluginRegistry::new();
        assert!(reg.is_empty());
        let p = simple_plugin("p", &[]);
        reg.register_generated(&p, None, None).test_ok();
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.driver_count(), 0);
        assert!(reg.contains(&p.id));
        assert!(!reg.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn tick_cadenced_skips_driverless_plugins() {
        let mut store = pos_store::open_store(pos_store::StoreConfig::Memory).test_ok();
        let tl = store.create_timeline("t").test_ok();
        let mut reg = gated_registry();
        let p = simple_plugin("p", &[]);
        reg.register_generated(&p, None, None).test_ok();
        let drafts = reg
            .tick_cadenced(tl.id(), &root_ancestry(tl.id()), 0)
            .test_ok();
        assert!(drafts.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_names_iterator() {
        let mut reg = gated_registry();
        let p1 = simple_plugin("alpha", &[]);
        let p2 = simple_plugin("beta", &[]);
        reg.register_generated(&p1, None, None).test_ok();
        reg.register_generated(&p2, None, None).test_ok();
        let names: Vec<&str> = reg.plugin_names().collect();
        assert!(names.contains(&"alpha"));
        assert!(names.contains(&"beta"));
        let versions: Vec<(&str, &str)> = reg
            .plugins
            .values()
            .map(|entry| (entry.name.as_str(), entry.version.as_str()))
            .collect();
        assert!(versions.contains(&("alpha", "0.1.0")));
        assert!(versions.contains(&("beta", "0.1.0")));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_all_calls_drivers_and_collects_drafts() {
        use crate::driver::{Driver, StepOutput};

        struct SimpleDriver {
            entity: EntityId,
            calls: u32,
        }
        impl Driver for SimpleDriver {
            fn name(&self) -> &'static str {
                "simple"
            }
            fn step(
                &mut self,
                _: pos_core::ids::TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                self.calls += 1;
                let draft = EventDraft::new(
                    self.entity,
                    Kind::new("driver.tick"),
                    CanonicalBytes::from_vec(vec![]),
                );
                Ok(StepOutput::new(vec![draft]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let tl = store.create_timeline("t").test_ok();

        let entity = EntityId::new();
        let p = plugin_with_caps("driven", &["driver.tick"], true, false);
        let driver = SimpleDriver { entity, calls: 0 };
        assert_eq!(driver.name(), "simple"); // force coverage of name()

        let mut reg = gated_registry();
        reg.register_generated(&p, None, Some(Box::new(driver)))
            .test_ok();
        assert_eq!(reg.driver_count(), 1);
        reg.compose_non_participant_drivers().test_ok();

        let drafts = reg.step_all(tl.id(), &root_ancestry(tl.id())).test_ok();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].event_type.as_str(), "driver.tick");

        let anchored = reg
            .step_all_anchored_with_events(tl.id(), &root_ancestry(tl.id()), Seq::ZERO, &[])
            .test_ok();
        assert_eq!(anchored.len(), 1);
        assert_eq!(anchored[0].event_type.as_str(), "driver.tick");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_all_no_drivers_returns_empty() {
        let mut store = gated_store();
        let tl = store.create_timeline("t").test_ok();
        let p = simple_plugin("nodrive", &[]);
        let mut reg = gated_registry();
        reg.register_generated(&p, None, None).test_ok();
        let drafts = reg.step_all(tl.id(), &root_ancestry(tl.id())).test_ok();
        assert!(drafts.is_empty());
    }

    #[test]
    fn direct_driver_selection_reports_missing_entries() {
        let mut registry = PluginRegistry::new();
        let snapshot = ObservationSnapshot::default();
        let missing = registry
            .invoke_selected_driver(
                PluginId::new(),
                TimelineId::new(),
                &snapshot,
                PassInputs::committed(&[]),
                &[],
                &OperationContext::Public,
            )
            .test_err();
        assert!(matches!(missing, RuntimeError::NoDriver { .. }));

        let plugin = simple_plugin("registered-without-driver", &[]);
        let plugin_id = plugin.id;
        registry.register_generated(&plugin, None, None).test_ok();
        let absent = registry
            .invoke_selected_driver(
                plugin_id,
                TimelineId::new(),
                &snapshot,
                PassInputs::committed(&[]),
                &[],
                &OperationContext::Public,
            )
            .test_err();
        assert!(matches!(absent, RuntimeError::NoDriver { .. }));
    }

    #[test]
    fn verified_prefix_driver_rejects_missing_anchor_and_extra_history() {
        struct PrefixDriver;

        impl Driver for PrefixDriver {
            fn name(&self) -> &'static str {
                "verified-prefix-test"
            }

            fn requires_verified_event_prefix(&self) -> bool {
                true
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::empty())
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("verified-prefix").test_ok();
        let mut registry = gated_registry();
        registry.register_driver(Box::new(PrefixDriver)).test_ok();
        let id = *registry.plugins.keys().next().test_ok();
        assert!(matches!(
            registry.invoke_selected_driver(
                id,
                timeline.id(),
                &ObservationSnapshot::default(),
                PassInputs::committed(&[]),
                &[],
                &OperationContext::Public,
            ),
            Err(RuntimeError::MissingSnapshotAnchor { .. })
        ));

        let snapshot = ObservationSnapshot::from_anchored_subscriptions(
            SnapshotAnchor::new(timeline.id(), Seq::ZERO),
            std::iter::empty::<&ProjectionKey>(),
            |_| None,
        );
        let committed = store
            .append(
                timeline.id(),
                &[EventDraft::new(
                    EntityId::new(),
                    Kind::new("ordinary.event"),
                    CanonicalBytes::from_static(b"extra"),
                )],
            )
            .test_ok();
        assert!(matches!(
            registry.invoke_selected_driver(
                id,
                timeline.id(),
                &snapshot,
                PassInputs::committed(&committed),
                &[],
                &OperationContext::Public,
            ),
            Err(RuntimeError::InvalidRecoveryEvidence { .. })
        ));
    }

    struct SubscribedEventDriver {
        subscriptions: Vec<Kind>,
        observed: Arc<Mutex<Vec<String>>>,
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl Driver for SubscribedEventDriver {
        fn name(&self) -> &'static str {
            "event-filter"
        }

        fn event_subscriptions(&self) -> &[Kind] {
            &self.subscriptions
        }

        fn step(
            &mut self,
            _: TimelineId,
            observations: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            self.observed.lock().test_ok().extend(
                observations
                    .events()
                    .iter()
                    .map(|event| event.event_type.as_str().to_owned()),
            );
            Ok(StepOutput::empty())
        }

        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn selected_driver_never_receives_gateway_owned_consent_events() {
        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut registry = gated_registry();
        let plugin_id = PluginId::new();
        let subscriptions = vec![
            Kind::new("ordinary.event"),
            Kind::new(pos_core::EVENT_TYPE_CONSENT_GRANTED_V1),
            Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE),
            Kind::new(pos_core::GEOGRAPHIC_CELL_EVENT_TYPE),
        ];
        // Inserted directly, bypassing the registration rule, so that even a
        // snapshot holding host-owned and geographic types is filtered.
        let owner_id = registry.factual_owner_id_for(None, None, "event-filter");
        registry.plugins.insert(
            plugin_id,
            PluginEntry {
                name: "event-filter".to_owned(),
                version: "0.1.0".to_owned(),
                owned_event_types: Vec::new(),
                from_plugin: false,
                driver: Some(Box::new(SubscribedEventDriver {
                    subscriptions: subscriptions.clone(),
                    observed: Arc::clone(&observed),
                })),
                approver: None,
                last_tick: None,
                event_cursor: Seq::ZERO,
                registration: None,
                output_admission: None,
                manifest_slot: None,
                event_observation: DriverEventObservation {
                    event_subscriptions: subscriptions,
                    verified_prefix_required: false,
                    intervention_targets: Vec::new(),
                    model_closure: None,
                },
                pass_state: PassState::new(owner_id),
                chain: StepChainV1::Lookup,
            },
        );

        let ordinary = Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("ordinary.event"),
            payload: CanonicalBytes::from_static(b"ordinary"),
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
        let mut consent = ordinary.clone();
        consent.event_type = Kind::new(pos_core::EVENT_TYPE_CONSENT_GRANTED_V1);
        let mut location = ordinary.clone();
        location.event_type = Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE);
        let mut cell = ordinary.clone();
        cell.event_type = Kind::new(pos_core::GEOGRAPHIC_CELL_EVENT_TYPE);

        registry
            .invoke_selected_driver(
                plugin_id,
                TimelineId::new(),
                &ObservationSnapshot::default(),
                PassInputs::committed(&[ordinary, consent, location, cell]),
                &[(Seq::from_u64(1), Hash::from_bytes([0; 32]))],
                &OperationContext::Public,
            )
            .test_ok();

        assert_eq!(
            observed.lock().test_ok().as_slice(),
            ["ordinary.event".to_owned()]
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn protected_operation_validation_fails_closed_and_checks_the_bound_authority() {
        let grant = ConsentGrantPolicyV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 1,
            expiry_secs: 0,
            grant_seq: 4,
        };
        let timeline = TimelineId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let operation = OperationContext::Protected { token, now_secs: 1 };

        let mut unbound = PluginRegistry::new();
        unbound.consent_gate = None;
        assert!(unbound
            .validate_operation(timeline, &operation, Seq::from_u64(3), None)
            .is_err_and(|error| matches!(error, RuntimeError::ConsentOperationUnavailable)));

        let bound = PluginRegistry::new().with_consent_authority(authority.clone());
        assert!(bound
            .validate_operation(timeline, &operation, Seq::from_u64(3), None)
            .is_ok());
        authority
            .record_revocation_on_timeline(
                timeline,
                &ConsentRevokedV1 {
                    subject_id: grant.subject_id,
                    grantee_id: grant.grantee_id,
                    grant_seq: grant.grant_seq,
                    fence_seq: 5,
                },
            )
            .test_ok();
        assert!(bound
            .validate_operation(timeline, &operation, Seq::from_u64(5), None)
            .is_err_and(|error| matches!(error, RuntimeError::Consent(_))));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn missing_consent_gate_rejects_snapshot_and_draft_authorization() {
        let timeline = TimelineId::new();
        let key = ProjectionKey::new(EntityId::new());
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = ConsentGrantPolicyV1 {
            subject_id: key.entity_id().to_owned(),
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: 0,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let registry = PluginRegistry::new().without_consent_gate();
        let operation = OperationContext::Protected { token, now_secs: 0 };
        assert!(matches!(
            registry.authorize_snapshot_subscriptions(
                timeline,
                Seq::ZERO,
                &operation,
                std::slice::from_ref(&key),
            ),
            Err(RuntimeError::ConsentOperationUnavailable)
        ));
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("missing-gate.event"),
            CanonicalBytes::from_static(b"coverage"),
        );
        assert!(matches!(
            registry.validate_protected_drafts(
                timeline,
                &OperationContext::Public,
                Seq::ZERO,
                std::slice::from_ref(&draft),
            ),
            Err(RuntimeError::ConsentOperationUnavailable)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_all_propagates_driver_error() {
        struct FailingDriver;

        impl Driver for FailingDriver {
            fn name(&self) -> &'static str {
                "failing"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Err(RuntimeError::NoDriver {
                    name: "failing".to_owned(),
                })
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("t").test_ok();
        let mut reg = gated_registry();
        reg.register_test_driver(Box::new(FailingDriver));

        let error = reg
            .step_all(timeline.id(), &root_ancestry(timeline.id()))
            .test_err();
        assert!(error.to_string().contains("failing"));

        let error = reg
            .tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 0)
            .test_err();
        assert!(error.to_string().contains("failing"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_all_aborts_every_staged_driver_when_a_later_driver_fails() {
        struct StagedDriver {
            name: &'static str,
            staged: Arc<Mutex<bool>>,
            fails: bool,
        }

        impl Driver for StagedDriver {
            fn name(&self) -> &'static str {
                self.name
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                *self
                    .staged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                if self.fails {
                    Err(RuntimeError::NoDriver {
                        name: self.name.to_owned(),
                    })
                } else {
                    Ok(StepOutput::empty())
                }
            }

            fn abort_step(&mut self) {
                *self
                    .staged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("step-all-rollback").test_ok();
        let first_staged = Arc::new(Mutex::new(false));
        let failing_staged = Arc::new(Mutex::new(false));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(StagedDriver {
            name: "first",
            staged: Arc::clone(&first_staged),
            fails: false,
        }));
        registry.register_test_driver(Box::new(StagedDriver {
            name: "failing",
            staged: Arc::clone(&failing_staged),
            fails: true,
        }));

        let error = registry
            .step_all(timeline.id(), &root_ancestry(timeline.id()))
            .test_err();

        assert!(error.to_string().contains("failing"));
        assert!(!*first_staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
        assert!(!*failing_staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn generic_driver_boundaries_reject_geographic_drafts() {
        struct GeographicDriver;
        impl Driver for GeographicDriver {
            fn name(&self) -> &'static str {
                "geographic"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![EventDraft::new(
                    EntityId::new(),
                    Kind::new("geo.location"),
                    CanonicalBytes::from_vec(Vec::new()),
                )]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("driver-geo").test_ok();
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(GeographicDriver));
        assert!(matches!(
            registry.step_all(timeline.id(), &root_ancestry(timeline.id())),
            Err(RuntimeError::GeographicDraft { .. })
        ));
        assert!(matches!(
            registry.tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 0),
            Err(RuntimeError::GeographicDraft { .. })
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn generic_driver_boundaries_reject_gateway_owned_consent_drafts() {
        struct ConsentDriver;
        impl crate::driver::Driver for ConsentDriver {
            fn name(&self) -> &'static str {
                "consent"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![EventDraft::new(
                    EntityId::new(),
                    Kind::new(pos_core::EVENT_TYPE_CONSENT_GRANTED_V1),
                    CanonicalBytes::from_vec(Vec::new()),
                )]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        struct AllowedDriver;
        impl crate::driver::Driver for AllowedDriver {
            fn name(&self) -> &'static str {
                "allowed"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![EventDraft::new(
                    EntityId::new(),
                    Kind::new("driver.allowed.v1"),
                    CanonicalBytes::from_vec(Vec::new()),
                )]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("driver-consent").test_ok();
        let mut registry = gated_registry();
        register_output_driver(
            &mut registry,
            &[pos_core::EVENT_TYPE_CONSENT_GRANTED_V1],
            Box::new(ConsentDriver),
        );
        assert!(matches!(
            registry.step_all(timeline.id(), &root_ancestry(timeline.id())),
            Err(RuntimeError::ConsentDraft { .. })
        ));
        assert!(matches!(
            registry.tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 0),
            Err(RuntimeError::ConsentDraft { .. })
        ));

        let mut allowed = gated_registry();
        register_output_driver(
            &mut allowed,
            &["driver.allowed.v1"],
            Box::new(AllowedDriver),
        );
        assert_eq!(
            allowed
                .tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 0)
                .test_ok()
                .len(),
            1
        );
    }

    /// A Driver that emits one Event once its subscribed projection reaches 1.
    struct ProjectionObservingDriver {
        target: ProjectionKey,
        entity: EntityId,
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    impl Driver for ProjectionObservingDriver {
        fn name(&self) -> &'static str {
            "observing"
        }

        fn subscriptions(&self) -> &[ProjectionKey] {
            std::slice::from_ref(&self.target)
        }

        fn step(
            &mut self,
            _: pos_core::ids::TimelineId,
            observations: ObservationView<'_>,
        ) -> Result<crate::driver::StepOutput, RuntimeError> {
            let observed = observations
                .state_for(&self.target)
                .and_then(|state| state.get("n"))
                .and_then(serde_json::Value::as_u64);
            let drafts = (observed == Some(1))
                .then(|| {
                    EventDraft::new(
                        self.entity,
                        Kind::new("driver.observed"),
                        CanonicalBytes::from_vec(vec![]),
                    )
                })
                .into_iter()
                .collect();
            Ok(crate::driver::StepOutput::new(drafts))
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn tick_cadenced_materializes_only_subscribed_projection_state() {
        let mut store = gated_store();
        let timeline = store.create_timeline("t").test_ok();
        let observed_entity = EntityId::new();
        let event = Event {
            id: EventId::new(),
            entity: observed_entity,
            event_type: Kind::new("counter.tick"),
            payload: CanonicalBytes::from_vec(vec![]),
            wall_time: WallTime::from_micros(0),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        };

        let mut reg = gated_registry();
        reg.projections.register("counter", Box::new(CountReducer));
        reg.projections.apply_event(timeline.id(), &event);
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = ConsentGrantPolicyV1 {
            subject_id: observed_entity,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: 0,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let token = authority.record_grant_on_timeline(timeline.id(), &grant);
        reg = reg.with_consent_authority(authority);
        register_output_driver(
            &mut reg,
            &["driver.observed"],
            Box::new(ProjectionObservingDriver {
                target: ProjectionKey::new(observed_entity),
                entity: observed_entity,
            }),
        );

        let drafts = reg
            .tick_cadenced_anchored_protected(
                timeline.id(),
                &root_ancestry(timeline.id()),
                0,
                Seq::ZERO,
                token.clone(),
                0,
                &[],
            )
            .test_ok();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].event_type.as_str(), "driver.observed");
        reg.abort_step();

        let drafts = reg
            .step_all_anchored_protected(
                timeline.id(),
                &root_ancestry(timeline.id()),
                Seq::ZERO,
                token.clone(),
                0,
                &[],
            )
            .test_ok();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].event_type.as_str(), "driver.observed");
        reg.abort_step();

        // The runtime fence remains open, while a missing projection fence
        // must still stop the protected Driver input path.
        reg.projections = std::mem::take(&mut reg.projections).without_erasure_gate();
        assert!(reg
            .step_all_anchored_protected(
                timeline.id(),
                &root_ancestry(timeline.id()),
                Seq::ZERO,
                token,
                0,
                &[],
            )
            .is_err());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn tick_cadenced_deduplicates_snapshot_subscriptions() {
        use crate::driver::ProjectionKey;

        struct DuplicateKeyDriver {
            keys: Vec<ProjectionKey>,
        }

        impl Driver for DuplicateKeyDriver {
            fn name(&self) -> &'static str {
                "dup-key-driver"
            }

            fn subscriptions(&self) -> &[ProjectionKey] {
                &self.keys
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::empty())
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("t").test_ok();
        let key = ProjectionKey::new(EntityId::new());
        let subject_id = key.entity_id().to_owned();
        let driver = DuplicateKeyDriver {
            keys: vec![key.clone(), key],
        };
        let plugin = plugin_with_caps("dup-key-plugin", &[], true, false);
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = ConsentGrantPolicyV1 {
            subject_id,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: 0,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let token = authority.record_grant_on_timeline(timeline.id(), &grant);
        let mut reg = gated_registry().with_consent_authority(authority);
        reg.register_generated(&plugin, None, Some(Box::new(driver)))
            .test_ok();
        reg.compose_non_participant_drivers().test_ok();

        let drafts = reg
            .tick_cadenced_anchored_protected(
                timeline.id(),
                &root_ancestry(timeline.id()),
                0,
                Seq::ZERO,
                token,
                0,
                &[],
            )
            .test_ok();
        assert!(drafts.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn snapshot_for_subscriptions_handles_duplicate_and_missing_projection_keys() {
        use crate::driver::ProjectionKey;

        let mut reg = gated_registry();
        let timeline = TimelineId::new();
        reg.projections.register("counter", Box::new(CountReducer));
        let observed_entity = EntityId::new();
        let missing_entity = EntityId::new();

        let event = Event {
            id: EventId::new(),
            entity: observed_entity,
            event_type: Kind::new("counter.tick"),
            payload: CanonicalBytes::from_vec(vec![]),
            wall_time: WallTime::from_micros(0),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        };
        reg.projections.apply_event(timeline, &event);

        let observed = ProjectionKey::new(observed_entity);
        let missing = ProjectionKey::new(missing_entity);
        let subscriptions = vec![observed.clone(), observed.clone(), missing.clone()];
        let snapshot = reg
            .snapshot_for_subscriptions(timeline, &subscriptions)
            .test_ok();
        let view = snapshot.view_for(&subscriptions);

        assert_eq!(view.len(), 2);
        assert_eq!(
            view.state_for(&observed)
                .and_then(|state| state.get("n").and_then(serde_json::Value::as_u64)),
            Some(1)
        );
        assert_eq!(view.state_for(&missing), None);

        // A split host binding must fail closed before exposing any state.
        reg.projections = std::mem::take(&mut reg.projections).without_erasure_gate();
        assert!(reg
            .snapshot_for_subscriptions(timeline, &subscriptions)
            .is_err());
        assert!(reg
            .refold_projection_events(timeline, &root_ancestry(timeline), &[], None)
            .is_err());
    }

    struct AppendFailStore;

    impl pos_core::store::EventStore for AppendFailStore {
        fn create_timeline(&mut self, _: &str) -> Result<pos_core::timeline::Timeline, CoreError> {
            Err(CoreError::Storage("create timeline unavailable".to_owned()))
        }

        fn append(&mut self, _: TimelineId, _: &[EventDraft]) -> Result<Vec<Event>, CoreError> {
            Err(CoreError::Storage("append unavailable".to_owned()))
        }

        fn read(
            &self,
            _: TimelineId,
            _: pos_core::store::SeqRange,
        ) -> Result<Vec<Event>, CoreError> {
            Ok(Vec::new())
        }

        fn fork(
            &mut self,
            _: TimelineId,
            _: Seq,
            _: &str,
        ) -> Result<pos_core::timeline::Timeline, CoreError> {
            Err(CoreError::Storage("fork unavailable".to_owned()))
        }

        fn list_timelines(&self) -> Result<Vec<pos_core::timeline::Timeline>, CoreError> {
            Ok(Vec::new())
        }

        fn get_timeline(
            &self,
            _: TimelineId,
        ) -> Result<Option<pos_core::timeline::Timeline>, CoreError> {
            Ok(None)
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn public_cadenced_tick_reaches_draft_fence_after_driver_output() {
        struct SensitiveDriver {
            subject: EntityId,
        }

        impl Driver for SensitiveDriver {
            fn name(&self) -> &'static str {
                "sensitive"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![EventDraft::new(
                    self.subject,
                    Kind::new("geo.position.v1"),
                    CanonicalBytes::from_static(b"sensitive"),
                )]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let timeline = TimelineId::new();
        let subject = EntityId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = ConsentGrantPolicyV1 {
            subject_id: subject,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 1,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let _token = authority.record_grant_on_timeline(timeline, &grant);
        let mut registry = gated_registry().with_consent_authority(authority);
        register_output_driver(
            &mut registry,
            &["geo.position.v1"],
            Box::new(SensitiveDriver { subject }),
        );
        assert!(matches!(
            registry
                .tick_cadenced(timeline, &root_ancestry(timeline), 0)
                .test_err(),
            RuntimeError::Consent(ConsentError::NoConsent)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn cadence_overflow_is_named_and_precedes_every_driver_step() {
        use std::{
            sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            },
            time::Duration,
        };

        struct CadenceDriver {
            name: &'static str,
            interval: Duration,
            steps: Arc<AtomicUsize>,
        }

        impl Driver for CadenceDriver {
            fn name(&self) -> &'static str {
                self.name
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                self.steps.fetch_add(1, Ordering::SeqCst);
                Ok(StepOutput::empty())
            }

            fn tick_interval(&self) -> Duration {
                self.interval
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let overflow_steps = Arc::new(AtomicUsize::new(0));
        let untouched_steps = Arc::new(AtomicUsize::new(0));
        let mut registry = gated_registry();
        registry.register_test_driver(Box::new(CadenceDriver {
            name: "overflow-driver",
            interval: Duration::from_nanos(2),
            steps: Arc::clone(&overflow_steps),
        }));
        registry.register_test_driver(Box::new(CadenceDriver {
            name: "must-not-step",
            interval: Duration::from_nanos(1),
            steps: Arc::clone(&untouched_steps),
        }));

        let timeline = TimelineId::new();
        registry
            .tick_cadenced(timeline, &root_ancestry(timeline), u128::MAX - 1)
            .test_ok();
        let error = registry
            .tick_cadenced(timeline, &root_ancestry(timeline), u128::MAX)
            .test_err();

        assert!(matches!(
            error,
            RuntimeError::CadenceOverflow {
                driver,
                previous_ns,
                interval_ns: 2,
            } if driver == "overflow-driver" && previous_ns == u128::MAX - 1
        ));
        assert_eq!(overflow_steps.load(Ordering::SeqCst), 1);
        assert_eq!(untouched_steps.load(Ordering::SeqCst), 1);

        let mut anchored = gated_registry();
        anchored.register_test_driver(Box::new(CadenceDriver {
            name: "anchored-overflow",
            interval: Duration::from_nanos(2),
            steps: Arc::new(AtomicUsize::new(0)),
        }));
        anchored.compose_non_participant_drivers().test_ok();
        anchored
            .tick_cadenced_anchored(timeline, &root_ancestry(timeline), u128::MAX - 1, Seq::ZERO)
            .test_ok();
        anchored.commit_step_at(Seq::ZERO, 0).test_ok();
        let error = anchored
            .tick_cadenced_anchored(timeline, &root_ancestry(timeline), u128::MAX, Seq::ZERO)
            .test_err();
        assert!(matches!(
            error,
            RuntimeError::CadenceOverflow {
                driver,
                previous_ns,
                interval_ns: 2,
            } if driver == "anchored-overflow" && previous_ns == u128::MAX - 1
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn cadence_keeps_registration_order_when_a_middle_driver_is_skipped() {
        use std::time::Duration;

        struct OrderedDriver {
            name: &'static str,
            interval: Duration,
        }

        impl Driver for OrderedDriver {
            fn name(&self) -> &'static str {
                self.name
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                Ok(StepOutput::new(vec![EventDraft::new(
                    EntityId::new(),
                    Kind::new(self.name),
                    CanonicalBytes::from_static(b"ordered"),
                )]))
            }

            fn tick_interval(&self) -> Duration {
                self.interval
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut registry = gated_registry();
        for (name, interval) in [
            ("cadence.first", Duration::from_nanos(1)),
            ("cadence.middle", Duration::from_nanos(2)),
            ("cadence.third", Duration::from_nanos(1)),
        ] {
            register_output_driver(
                &mut registry,
                &[name],
                Box::new(OrderedDriver { name, interval }),
            );
        }

        let timeline = TimelineId::new();
        assert_eq!(
            registry
                .tick_cadenced(timeline, &root_ancestry(timeline), 0)
                .test_ok()
                .len(),
            3
        );
        let drafts = registry
            .tick_cadenced(timeline, &root_ancestry(timeline), 1)
            .test_ok();
        assert_eq!(
            drafts
                .iter()
                .map(|draft| draft.event_type.as_str())
                .collect::<Vec<_>>(),
            vec!["cadence.first", "cadence.third"]
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn tick_cadenced_respects_driver_interval() {
        struct IntervalDriver;
        impl Driver for IntervalDriver {
            fn name(&self) -> &'static str {
                "interval-driver"
            }

            fn step(
                &mut self,
                _: TimelineId,
                _: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                let event = EventDraft::new(
                    EntityId::new(),
                    Kind::new("interval.tick"),
                    CanonicalBytes::from_vec(vec![]),
                );
                Ok(StepOutput::new(vec![event]))
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("t").test_ok();
        let plugin = plugin_with_caps("interval-plugin", &[], true, false);
        let mut reg = gated_registry();
        let _ = plugin;
        register_output_driver(&mut reg, &["interval.tick"], Box::new(IntervalDriver));

        let first = reg
            .tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 0)
            .test_ok();
        assert_eq!(first.len(), 1);

        let too_early = reg
            .tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 50_000_000)
            .test_ok();
        assert!(
            too_early.is_empty(),
            "interval gate should suppress a second tick"
        );

        let ready = reg
            .tick_cadenced(timeline.id(), &root_ancestry(timeline.id()), 100_000_000)
            .test_ok();
        assert_eq!(
            ready.len(),
            1,
            "interval gate should allow next eligible tick"
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_all_deduplicates_snapshot_subscriptions_across_drivers() {
        use crate::driver::ProjectionKey;
        use std::sync::{Arc, Mutex};

        struct SnapshotDriver {
            key: ProjectionKey,
            observed: Arc<Mutex<Vec<usize>>>,
        }

        impl Driver for SnapshotDriver {
            fn name(&self) -> &'static str {
                "snapshot-driver"
            }

            fn subscriptions(&self) -> &[ProjectionKey] {
                std::slice::from_ref(&self.key)
            }

            fn step(
                &mut self,
                _: TimelineId,
                observations: ObservationView<'_>,
            ) -> Result<StepOutput, RuntimeError> {
                self.observed.lock().test_ok().push(observations.len());
                Ok(StepOutput::empty())
            }

            #[cfg_attr(coverage_nightly, coverage(off))]
            fn model_closure(&self) -> Option<crate::ModelClosureV1> {
                None
            }
        }

        let mut store = gated_store();
        let timeline = store.create_timeline("t").test_ok();
        let shared_key = ProjectionKey::new(EntityId::new());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = pos_core::ConsentGrantPolicyV1 {
            subject_id: shared_key.entity_id().to_owned(),
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: 0,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let token = authority.record_grant_on_timeline(timeline.id(), &grant);
        let mut reg = gated_registry().with_consent_authority(authority);

        reg.register_test_driver(Box::new(SnapshotDriver {
            key: shared_key.clone(),
            observed: observed.clone(),
        }));
        reg.register_test_driver(Box::new(SnapshotDriver {
            key: shared_key,
            observed: observed.clone(),
        }));
        reg.compose_non_participant_drivers().test_ok();

        let drafts = reg
            .step_all_anchored_protected(
                timeline.id(),
                &root_ancestry(timeline.id()),
                Seq::ZERO,
                token,
                0,
                &[],
            )
            .test_ok();
        assert_eq!(drafts.len(), 0);

        assert_eq!(observed.lock().test_ok().as_slice(), [1, 1]);
        reg.commit_step_at(Seq::ZERO, 0).test_ok();
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_registry_default() {
        let reg = PluginRegistry::default();
        assert!(reg.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn schema_validation_after_registration() {
        let mut reg = PluginRegistry::new();
        let p = simple_plugin("agent", &["agent.decision"]);
        reg.register_generated(&p, None, None).test_ok();
        let valid = EventDraft::new(
            EntityId::new(),
            Kind::new("agent.decision"),
            CanonicalBytes::from_vec(vec![]),
        );
        let invalid = EventDraft::new(
            EntityId::new(),
            Kind::new("unknown.type"),
            CanonicalBytes::from_vec(vec![]),
        );
        reg.schemas.validate(&valid).test_ok();
        assert!(reg.schemas.validate(&invalid).is_err());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn register_rejects_capability_mismatch() {
        let mut reg = PluginRegistry::new();
        let p = plugin_with_caps("mismatch", &["x.y"], true, false);
        let err = reg.register_generated(&p, None, None).test_err();
        assert!(matches!(err, RuntimeError::CapabilityMismatch { .. }));

        let p2 = plugin_with_caps("mismatch2", &["x.y"], false, false);
        let err = reg
            .register_generated(&p2, Some(Box::new(CountReducer)), None)
            .test_err();
        assert!(matches!(err, RuntimeError::CapabilityMismatch { .. }));

        let p3 = plugin_with_caps("mismatch3", &["x.y"], false, true);
        let err = reg.register_generated(&p3, None, None).test_err();
        assert!(matches!(err, RuntimeError::CapabilityMismatch { .. }));

        let p4 = plugin_with_caps("mismatch4", &["x.y"], false, false);
        let mut noop = NoopDriver;
        assert_eq!(crate::driver::Driver::name(&noop), "noop");
        drop(crate::driver::Driver::step(
            &mut noop,
            TimelineId::new(),
            ObservationView::empty(),
        ));
        let err = reg
            .register_generated(&p4, None, Some(Box::new(noop)))
            .test_err();
        assert!(matches!(err, RuntimeError::CapabilityMismatch { .. }));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn composition_preserves_plugin_order_and_canonicalizes_unordered_registrations() {
        let first = TestPlugin {
            id: PluginId::new(),
            name: "first",
            cap: Capability {
                owned_event_types: vec![Kind::new("z.event")],
                owned_entity_kinds: vec![],
                has_driver: false,
                has_reducer: false,
            },
        };
        let second = TestPlugin {
            id: PluginId::new(),
            name: "second",
            cap: Capability {
                owned_event_types: vec![Kind::new("a.event")],
                owned_entity_kinds: vec![],
                has_driver: false,
                has_reducer: false,
            },
        };
        let mut registry = PluginRegistry::new();
        registry.register_generated(&first, None, None).test_ok();
        registry.register_generated(&second, None, None).test_ok();
        let composition = registry.composition();
        assert_eq!(
            composition
                .plugins
                .iter()
                .map(|plugin| plugin.name.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert_eq!(
            composition
                .schemas
                .iter()
                .map(|schema| schema.event_type.as_str())
                .collect::<Vec<_>>(),
            vec![
                "a.event",
                pos_core::EVENT_TYPE_CONSENT_REVOKED_V1,
                "runtime.recorded_output",
                "z.event",
            ]
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn restore_driver_state_rejects_empty_ancestry_and_accepts_zero_bound() {
        let mut registry = PluginRegistry::new();
        assert!(matches!(
            registry.restore_driver_state(&[], &[]),
            Err(RuntimeError::InvalidRecoveryEvidence {
                reason: "Timeline ancestry is empty"
            })
        ));

        let zero_segment = TimelineHistorySegment::new(TimelineId::new(), Seq::ZERO);
        registry
            .restore_driver_state(&[zero_segment], &[])
            .test_ok();
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn validate_recovery_evidence_rejects_duplicate_and_unordered_segments() {
        let timeline = TimelineId::new();
        let mut registry = PluginRegistry::new();
        let duplicate = [
            TimelineHistorySegment::new(timeline, Seq::from_u64(1)),
            TimelineHistorySegment::new(timeline, Seq::from_u64(2)),
        ];
        assert!(matches!(
            registry.restore_driver_state(&duplicate, &[]),
            Err(RuntimeError::InvalidRecoveryEvidence {
                reason: "Timeline ancestry is duplicate or unordered"
            })
        ));

        let unordered = [
            TimelineHistorySegment::new(TimelineId::new(), Seq::from_u64(2)),
            TimelineHistorySegment::new(TimelineId::new(), Seq::from_u64(1)),
        ];
        assert!(matches!(
            registry.restore_driver_state(&unordered, &[]),
            Err(RuntimeError::InvalidRecoveryEvidence {
                reason: "Timeline ancestry is duplicate or unordered"
            })
        ));
    }

    struct MockActionApprover;

    impl ActionApprover for MockActionApprover {
        fn approve(&self, proposal: &ProposedAction) -> Result<EventDraft, ActionRejected> {
            if proposal.payload.as_slice() == b"reject_me" {
                return Err(ActionRejected::DomainValidationFailed(
                    "rejected".to_owned(),
                ));
            }
            Ok(EventDraft::new(
                proposal.actor_entity_id,
                proposal.event_type.clone(),
                proposal.payload.clone(),
            ))
        }
    }

    struct OverPolicyActionApprover;

    impl ActionApprover for OverPolicyActionApprover {
        fn approve(&self, proposal: &ProposedAction) -> Result<EventDraft, ActionRejected> {
            Ok(EventDraft::new(
                proposal.actor_entity_id,
                proposal.event_type.clone(),
                CanonicalBytes::from_vec(vec![0; 5]),
            ))
        }
    }

    struct ForgingActionApprover {
        entity: EntityId,
        event_type: Kind,
    }

    impl ActionApprover for ForgingActionApprover {
        fn approve(&self, proposal: &ProposedAction) -> Result<EventDraft, ActionRejected> {
            Ok(EventDraft::new(
                self.entity,
                self.event_type.clone(),
                proposal.payload.clone(),
            ))
        }
    }

    struct CountingActionApprover(Arc<Mutex<usize>>);

    impl ActionApprover for CountingActionApprover {
        fn approve(&self, proposal: &ProposedAction) -> Result<EventDraft, ActionRejected> {
            *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
            Ok(EventDraft::new(
                proposal.actor_entity_id,
                proposal.event_type.clone(),
                proposal.payload.clone(),
            ))
        }
    }

    #[test]
    fn proposed_action_fence_rejects_before_plugin_invocation() {
        let plugin = plugin_with_caps("fenced_approver", &["action.type"], false, false);
        let invocations = Arc::new(Mutex::new(0));
        let proposal = ProposedAction::new(
            Kind::new("action.type"),
            EntityId::new(),
            CanonicalBytes::from_static(b"payload"),
            Kind::new("action.type.submit"),
        );
        let timeline = TimelineId::new();

        let mut unavailable = PluginRegistry::new()
            .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_fail_closed()));
        unavailable
            .register_generated_with_approver(
                &plugin,
                None,
                None,
                Some(Box::new(CountingActionApprover(Arc::clone(&invocations)))),
                [Kind::new("action.type")],
            )
            .test_ok();
        assert!(matches!(
            unavailable.submit_action(timeline, &proposal),
            Err(ActionSubmissionError::ErasureContainment(
                ErasureContainmentErrorV1::RecoveryUnavailable
            ))
        ));

        let mut missing = PluginRegistry::new().without_erasure_gate();
        missing
            .register_generated_with_approver(
                &plugin,
                None,
                None,
                Some(Box::new(CountingActionApprover(Arc::clone(&invocations)))),
                [Kind::new("action.type")],
            )
            .test_ok();
        assert!(matches!(
            missing.submit_action(timeline, &proposal),
            Err(ActionSubmissionError::ErasureOperationUnavailable)
        ));

        let frozen_gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        frozen_gate.freeze_timeline_for_test(timeline);
        let mut frozen = PluginRegistry::new().with_erasure_gate(frozen_gate);
        frozen
            .register_generated_with_approver(
                &plugin,
                None,
                None,
                Some(Box::new(CountingActionApprover(Arc::clone(&invocations)))),
                [Kind::new("action.type")],
            )
            .test_ok();
        assert!(matches!(
            frozen.submit_action(timeline, &proposal),
            Err(ActionSubmissionError::ErasureContainment(
                ErasureContainmentErrorV1::AccessFrozen
            ))
        ));
        assert_eq!(
            *invocations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            0
        );
    }

    fn registry_with_mock_action_approver() -> PluginRegistry {
        let plugin = plugin_with_caps("approver_plugin", &["action.type"], false, false);
        let mut reg = gated_registry();
        reg.register_generated_with_approver(
            &plugin,
            None,
            None,
            Some(Box::new(MockActionApprover)),
            [Kind::new("action.type")],
        )
        .test_ok();
        reg
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_registry_registers_one_owned_approver() {
        let mut reg = registry_with_mock_action_approver();

        assert!(reg.approver_for(&Kind::new("action.type")).is_some());
        assert!(reg.approver_for(&Kind::new("other.type")).is_none());

        let duplicate_plugin =
            plugin_with_caps("duplicate_approver", &["action.type"], false, false);
        let duplicate = reg
            .register_generated_with_approver(
                &duplicate_plugin,
                None,
                None,
                Some(Box::new(MockActionApprover)),
                [Kind::new("action.type")],
            )
            .test_err();
        assert!(matches!(
            duplicate,
            RuntimeError::Composition(PluginCompositionErrorV1::DuplicateEventTypeOwner {
                ref event_type
            }) if event_type == "action.type"
        ));

        let no_approver = plugin_with_caps("missing_approver", &["missing.type"], false, false);
        let missing = reg
            .register_generated_with_approver(
                &no_approver,
                None,
                None,
                None,
                [Kind::new("missing.type")],
            )
            .test_err();
        assert!(matches!(missing, RuntimeError::CapabilityMismatch { .. }));

        let foreign_type = plugin_with_caps("foreign_type", &["owned.type"], false, false);
        let foreign = reg
            .register_generated_with_approver(
                &foreign_type,
                None,
                None,
                Some(Box::new(MockActionApprover)),
                [Kind::new("not-owned.type")],
            )
            .test_err();
        assert!(matches!(foreign, RuntimeError::CapabilityMismatch { .. }));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_registry_submits_and_rejects_actions() {
        let reg = registry_with_mock_action_approver();
        let actor = EntityId::new();
        let valid = ProposedAction::new(
            Kind::new("action.type"),
            actor,
            CanonicalBytes::from_vec(b"ok_payload".to_vec()),
            Kind::new("action.type.submit"),
        );
        let action_timeline = TimelineId::new();
        let draft = reg.submit_action(action_timeline, &valid).test_ok();
        assert_eq!(draft.entity, actor);
        assert_eq!(draft.event_type.as_str(), "action.type");

        // Capability is enforced by the registry before the approver runs.
        let wrong_capability = ProposedAction::new(
            Kind::new("action.type"),
            actor,
            CanonicalBytes::from_vec(b"ok_payload".to_vec()),
            Kind::new("action.type.read"),
        );
        assert!(matches!(
            reg.submit_action(action_timeline, &wrong_capability),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::Registry,
                reason: ActionRejected::CapabilityNotGranted,
            })
        ));

        // Payload too large (>4096)
        let too_large = ProposedAction::new(
            Kind::new("action.type"),
            actor,
            CanonicalBytes::from_vec(vec![0u8; 5000]),
            Kind::new("action.type.submit"),
        );
        assert!(matches!(
            reg.submit_action(action_timeline, &too_large),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::Registry,
                reason: ActionRejected::PayloadTooLarge {
                    size: 5000,
                    max: 4096
                },
            })
        ));

        // Unknown event type
        let unknown = ProposedAction::new(
            Kind::new("unknown.type"),
            actor,
            CanonicalBytes::from_vec(b"ok".to_vec()),
            Kind::new("unknown.type.submit"),
        );
        assert!(matches!(
            reg.submit_action(action_timeline, &unknown),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::Registry,
                reason: ActionRejected::UnknownEventType,
            })
        ));

        // Domain validation failure
        let rejected = ProposedAction::new(
            Kind::new("action.type"),
            actor,
            CanonicalBytes::from_vec(b"reject_me".to_vec()),
            Kind::new("action.type.submit"),
        );
        assert!(matches!(
            reg.submit_action(action_timeline, &rejected),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::Approver,
                reason: ActionRejected::DomainValidationFailed(reason),
            }) if reason == "rejected"
        ));

        let replay = PluginRegistry::new_replay()
            .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
        assert!(matches!(
            replay.submit_action(action_timeline, &valid),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::Registry,
                reason: ActionRejected::UnknownEventType,
            })
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_registry_rejects_action_outputs_outside_registered_policy() {
        let plugin = plugin_with_caps("oversized_approver", &["action.type"], false, false);
        let mut reg = gated_registry();
        let plugin_id = plugin.id();
        let (policy, budget) = PluginRegistry::generated_output_binding_with_budget_input(
            &plugin,
            plugin.version(),
            ExecutableBudgetPolicyInputV1 {
                revision: 1,
                workload_profile: WorkloadProfileV1::Interactive,
                cut_budget_family: 0,
                max_event_bytes: 4,
                fidelity_budgets: [
                    FidelityBudgetV1 {
                        level: 0,
                        max_events: 1_000,
                        max_bytes: 64 * 1024 * 1024,
                        max_cpu_us: 500_000,
                        shared_host_cpu_reservation_us: 0,
                    },
                    FidelityBudgetV1 {
                        level: 1,
                        max_events: 1_000,
                        max_bytes: 64 * 1024 * 1024,
                        max_cpu_us: 250_000,
                        shared_host_cpu_reservation_us: 0,
                    },
                    FidelityBudgetV1 {
                        level: 2,
                        max_events: 1_000,
                        max_bytes: 16 * 1024 * 1024,
                        max_cpu_us: 50_000,
                        shared_host_cpu_reservation_us: 0,
                    },
                ],
                plugin_cpu_reservations: vec![PluginCpuReservationV1 {
                    plugin_id,
                    cpu_reservations_us: [10; 3],
                }],
                accounting_semantics: 0,
                worldcut_meter: pos_core::WorldCutMeterIdentityV1::NotInstalled,
                max_pass_wall_duration_us: 1_000,
            },
        )
        .test_ok();
        let binding = OutputPolicyBindingV1::from_source_with_policy(
            &plugin,
            OutputPolicySourceV1::Generated,
            policy,
            budget,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        reg.register_with_verified_output_policy_and_approver(
            &plugin,
            binding,
            None,
            None,
            Some(Box::new(OverPolicyActionApprover)),
            [Kind::new("action.type")],
        )
        .test_ok();
        let proposal = ProposedAction::new(
            Kind::new("action.type"),
            EntityId::new(),
            CanonicalBytes::from_static(b"small"),
            Kind::new("action.type.submit"),
        );
        let result = reg.submit_action(TimelineId::new(), &proposal);
        assert!(matches!(
            result,
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::ApprovedOutput,
                reason: ActionRejected::DomainValidationFailed(reason),
            }) if reason.contains("action output admission failed")
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn plugin_registry_rejects_approver_drafts_that_change_authority() {
        let actor = EntityId::new();
        let forged_actor = EntityId::new();
        let event_type = Kind::new("action.type");
        let proposal = ProposedAction::new(
            event_type.clone(),
            actor,
            CanonicalBytes::from_static(b"ok_payload"),
            Kind::new("action.type.submit"),
        );

        let plugin = plugin_with_caps("forged_actor", &["action.type"], false, false);
        let mut actor_registry = gated_registry();
        actor_registry
            .register_generated_with_approver(
                &plugin,
                None,
                None,
                Some(Box::new(ForgingActionApprover {
                    entity: forged_actor,
                    event_type: event_type.clone(),
                })),
                [event_type.clone()],
            )
            .test_ok();
        let action_timeline = TimelineId::new();
        assert!(matches!(
            actor_registry.submit_action(action_timeline, &proposal),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::ApprovedOutput,
                reason: ActionRejected::DomainValidationFailed(reason),
            }) if reason == "approver returned an event for a different actor"
        ));

        let forged_event_type = Kind::new("other.action.type");
        let plugin = plugin_with_caps("forged_event_type", &["action.type"], false, false);
        let mut event_type_registry = gated_registry();
        event_type_registry
            .register_generated_with_approver(
                &plugin,
                None,
                None,
                Some(Box::new(ForgingActionApprover {
                    entity: actor,
                    event_type: forged_event_type,
                })),
                [event_type],
            )
            .test_ok();
        assert!(matches!(
            event_type_registry.submit_action(action_timeline, &proposal),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::ApprovedOutput,
                reason: ActionRejected::DomainValidationFailed(reason),
            }) if reason == "approver returned an event for a different event type"
        ));
    }

    #[test]
    fn driverless_registry_ticks_without_drafts() {
        let mut driverless = gated_registry();
        let plugin = simple_plugin("coverage-driverless", &[]);
        driverless.register_generated(&plugin, None, None).test_ok();
        let fresh_timeline = TimelineId::new();
        driverless
            .tick_cadenced(fresh_timeline, &root_ancestry(fresh_timeline), 0)
            .test_ok();
        driverless.commit_step_at(Seq::ZERO, 0).test_ok();
    }

    #[test]
    fn replay_rejects_action_submission() {
        let proposal = ProposedAction::new(
            Kind::new("replay.event"),
            EntityId::new(),
            CanonicalBytes::from_static(b"coverage"),
            Kind::new("replay.event.submit"),
        );
        assert!(matches!(
            PluginRegistry::new_replay()
                .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
                .submit_action(TimelineId::new(), &proposal),
            Err(ActionSubmissionError::Rejected {
                origin: ActionRejectionOriginV1::Registry,
                reason: ActionRejected::UnknownEventType,
            })
        ));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_public_error_paths {
    use super::*;
    use crate::driver::{ObservationView, StepOutput};
    use pos_core::{
        clock::Seq,
        event::{CanonicalBytes, EventDraft, Kind},
        ids::{EntityId, TimelineId},
        ConsentGrantPolicyV1, ConsentRevokedV1,
    };
    use std::sync::Arc;

    fn gated_registry() -> PluginRegistry {
        PluginRegistry::new().with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
    }

    struct EmptyDriver;

    impl Driver for EmptyDriver {
        fn name(&self) -> &'static str {
            "coverage-public-empty"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    struct MismatchedSensitiveDriver {
        entity: EntityId,
    }

    impl Driver for MismatchedSensitiveDriver {
        fn name(&self) -> &'static str {
            "coverage-public-mismatch"
        }

        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::new(vec![EventDraft::new(
                self.entity,
                Kind::new("retention.extend.v1"),
                CanonicalBytes::from_static(b"coverage"),
            )]))
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    fn grant(subject_id: EntityId) -> ConsentGrantPolicyV1 {
        ConsentGrantPolicyV1 {
            subject_id,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: 0,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        }
    }

    fn revoke(authority: &ConsentAuthority, timeline: TimelineId, grant: &ConsentGrantPolicyV1) {
        assert!(authority
            .record_revocation_on_timeline(
                timeline,
                &ConsentRevokedV1 {
                    subject_id: grant.subject_id,
                    grantee_id: grant.grantee_id,
                    grant_seq: grant.grant_seq,
                    fence_seq: 1,
                },
            )
            .is_ok());
    }

    #[test]
    fn protected_step_rejects_sensitive_draft_for_another_subject() {
        let timeline = TimelineId::new();
        let subject = EntityId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let consent_grant = grant(subject);
        let token = authority.record_grant_on_timeline(timeline, &consent_grant);
        let mut mismatch = gated_registry().with_consent_authority(authority);
        mismatch.register_test_driver(Box::new(MismatchedSensitiveDriver {
            entity: EntityId::new(),
        }));
        assert!(mismatch.compose_non_participant_drivers().is_ok());
        assert!(mismatch
            .step_all_anchored_protected(
                timeline,
                &root_ancestry(timeline),
                Seq::ZERO,
                token,
                0,
                &[],
            )
            .is_err());
    }

    #[test]
    fn revocation_rejects_staged_commit() {
        let timeline = TimelineId::new();
        let subject = EntityId::new();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let consent_grant = grant(subject);
        let token = authority.record_grant_on_timeline(timeline, &consent_grant);
        let mut commit = gated_registry().with_consent_authority(authority.clone());
        commit.register_test_driver(Box::new(EmptyDriver));
        assert!(commit.compose_non_participant_drivers().is_ok());
        assert!(commit
            .step_all_anchored_protected(
                timeline,
                &root_ancestry(timeline),
                Seq::ZERO,
                token,
                0,
                &[],
            )
            .is_ok());
        revoke(&authority, timeline, &consent_grant);
        assert!(commit.commit_step_at(Seq::ZERO, 1).is_err());
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod erasure_gate_coverage {
    use super::*;

    #[test]
    fn with_erasure_gate_binds_the_shared_gate() {
        let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        let registry_gate = Arc::clone(&gate);
        let registry = PluginRegistry::new().with_erasure_gate(registry_gate);
        assert!(registry.clone_erasure_gate().is_some());
    }

    #[test]
    fn append_fence_rejects_missing_and_unavailable_erasure_gates() {
        let timeline = pos_core::ids::TimelineId::new();
        let mut missing = PluginRegistry::new();
        assert!(matches!(
            missing.step_all_anchored(
                timeline,
                &root_ancestry(timeline),
                pos_core::clock::Seq::ZERO,
            ),
            Err(RuntimeError::ErasureContainment(_))
        ));
        let mut missing = PluginRegistry::new()
            .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
        assert!(missing
            .step_all_anchored(
                timeline,
                &root_ancestry(timeline),
                pos_core::clock::Seq::ZERO,
            )
            .is_ok());
        missing.abort_step();

        let mut rejecting = PluginRegistry::new()
            .with_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
        // A second binding is ignored, so a host cannot replace the original
        // gate after composition and reopen the protected path.
        rejecting.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_fail_closed()));
        assert!(rejecting
            .step_all_anchored(
                timeline,
                &root_ancestry(timeline),
                pos_core::clock::Seq::ZERO,
            )
            .is_ok());
        assert!(rejecting
            .commit_step_at(pos_core::clock::Seq::ZERO, 0)
            .is_ok());
    }

    #[test]
    fn generated_binding_reports_invalid_budget_input() {
        struct BudgetFixturePlugin;
        impl Plugin for BudgetFixturePlugin {
            fn id(&self) -> PluginId {
                PluginId::new()
            }
            fn name(&self) -> &'static str {
                "invalid-budget"
            }
            fn capability(&self) -> Capability {
                Capability::default()
            }
        }
        let plugin = BudgetFixturePlugin;
        let result = PluginRegistry::generated_output_binding_with_budget_input(
            &plugin,
            plugin.version(),
            pos_core::ExecutableBudgetPolicyInputV1 {
                revision: 0,
                workload_profile: pos_core::WorkloadProfileV1::Interactive,
                cut_budget_family: 0,
                max_event_bytes: 1,
                fidelity_budgets: [pos_core::FidelityBudgetV1 {
                    level: 0,
                    max_events: 1,
                    max_bytes: 1,
                    max_cpu_us: 1,
                    shared_host_cpu_reservation_us: 0,
                }; 3],
                plugin_cpu_reservations: vec![],
                accounting_semantics: 0,
                worldcut_meter: pos_core::WorldCutMeterIdentityV1::NotInstalled,
                max_pass_wall_duration_us: 0,
            },
        );
        assert!(matches!(
            result,
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod erasure_gate_error_paths {
    use super::*;
    use pos_core::ids::TimelineId;

    #[test]
    fn missing_and_rejecting_gates_are_reported_at_each_runtime_fence() {
        let timeline = TimelineId::new();
        let mut missing = PluginRegistry::new().without_erasure_gate();
        assert!(matches!(
            missing.step_all(timeline, &root_ancestry(timeline)),
            Err(RuntimeError::ErasureOperationUnavailable)
        ));
        assert!(matches!(
            missing.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO),
            Err(RuntimeError::ErasureOperationUnavailable)
        ));

        let rejecting = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        let mut bound = PluginRegistry::new().with_erasure_gate(rejecting);
        assert!(matches!(
            bound.step_all(timeline, &root_ancestry(timeline)),
            Err(RuntimeError::ErasureContainment(_))
        ));
        assert!(matches!(
            bound.step_all_anchored(timeline, &root_ancestry(timeline), Seq::ZERO),
            Err(RuntimeError::ErasureContainment(_))
        ));
    }
}
