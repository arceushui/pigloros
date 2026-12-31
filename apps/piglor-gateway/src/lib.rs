#![forbid(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
//!
//! JSON HTTP envelope; CBOR payloads into [`pos_core::store::EventStore`]. The production serve
//! composition ([`local_principal::local_gateway`]) requires host-bound Principal authorization
//! ([`GatewayAuthorization`]) for every protected operation.
#![cfg_attr(
    all(coverage_nightly, any(test, feature = "test-support")),
    feature(coverage_attribute)
)]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod action_admission_tests;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` below.
pub mod authoring_context;
pub mod authorization;
pub mod bundle_closure;
#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_frozen_tests;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_quarantine_tests;
pub mod consent_read;
#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_snapshot_tests;
#[cfg(target_os = "linux")]
pub mod counterfactual_routes;
#[cfg(target_os = "linux")]
pub mod counterfactual_service;
#[cfg(not(target_os = "linux"))]
#[path = "counterfactual_service_closed.rs"]
pub mod counterfactual_service;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` below.
pub mod decision_preview;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod e2e_determinism;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` below.
pub mod erasure;
pub mod erasure_admissions;
pub mod executor;
pub mod export_signer;
pub mod gateway_signer;
// Public so its crate-only items satisfy both `unreachable_pub` and
// `clippy::redundant_pub_crate`: in a private module `pub(crate)` trips the
// latter and `pub` the former.
pub mod host_timelines;
mod http;
#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod installed_store_refusal_tests;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` above.
#[cfg(target_os = "linux")]
pub mod installed_profiles;
#[cfg(not(target_os = "linux"))]
#[path = "installed_profiles_closed.rs"]
pub mod installed_profiles;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` above.
pub mod launch_composition;
pub mod ledger_config;
#[cfg(target_os = "linux")]
pub mod local_erasure_composition;
#[cfg(not(target_os = "linux"))]
#[path = "local_erasure_composition_closed.rs"]
pub mod local_erasure_composition;
#[cfg(target_os = "linux")]
pub mod local_erasure_provision;
#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../../../crates/pos-local-erasure-loader/tests/support/signing.rs"]
pub mod local_erasure_signing_fixture;
#[cfg(target_os = "linux")]
pub mod local_fork_authentication;
#[cfg(target_os = "linux")]
pub mod local_fork_classifier_profile;
#[cfg(target_os = "linux")]
pub mod local_fork_coordinator;
#[cfg(target_os = "linux")]
pub mod local_fork_listener;
#[cfg(target_os = "linux")]
pub mod local_fork_service;
pub mod local_principal;
pub mod mode_profile;
pub mod operation;
pub mod origin_check;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod owner_mode_migration;
pub mod owntracks;
pub mod owntracks_http;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` above.
#[cfg(target_os = "linux")]
pub mod preview_evidence;
pub mod problem;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod profile_authority;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod profile_serve;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod profile_startup;
pub mod projection;
pub mod receipt_maintenance;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` above.
#[cfg(target_os = "linux")]
pub mod replay;
#[cfg(target_os = "linux")]
pub mod resident_keys;
#[cfg(target_os = "linux")]
pub mod resident_service;
pub mod revision;
pub mod scenario_room;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` above.
pub mod simulated_action;
pub mod startup;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod store_installation;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` above.
pub mod subject_export;
pub mod telemetry;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod test_composition;
#[cfg(target_os = "linux")]
pub mod trust_policy_operator;
pub mod world_bodies;

pub use authorization::{
    AirGappedAuthenticationAdapter, DenialEvidenceBatch, DenialEvidenceReceipt,
    GatewayAuthenticationAdapter, GatewayAuthenticationError, GatewayAuthenticationRequest,
    GatewayAuthorityDenial, GatewayAuthorityRecordV1, GatewayAuthoritySourceV1,
    GatewayAuthorization, GatewayAuthorizationAudit, GatewayAuthorizationDecision,
    GatewayAuthorizationError, GatewayAuthorizationRequest, GatewayAuthorizationTarget,
    GatewayConsentRecordV1, GatewayConsentRevocationV1, GatewayConsentV1,
    GatewayConsentedAuthorityV1, GatewayConsentsV1, GatewayOperationV1, GatewayPinnedAuthorityV1,
    LocalAuthenticationAdapter, PendingAuthorityDenial, RecordedAuthorityDenial,
    MAX_DENIAL_RECORDS_PER_MINUTE, MAX_DENIAL_RECORDS_PER_PRINCIPAL_PER_MINUTE,
};
#[cfg(test)]
pub use http::PROTECTED_ROUTES;
pub use http::{router, router_for_addr, spectator_router, AppState};
pub use launch_composition::PositiveRegistrationV1;
pub use ledger_config::{LedgerConfig, LedgerGateway, LedgerWriteMode};
pub use operation::{GatewayOperationPermitV1, OperationAuthority, OperationSpecV1};
#[cfg(test)]
use pos_core::store::{AppendIdentity, AppendIntent, AppendOrDuplicateOutcome};
#[cfg(test)]
use pos_core::ConsentAuthorityOriginV1;
#[cfg(test)]
use pos_core::ErasureContainmentGateV1;
use pos_core::{
    clock::{Seq, WallTime},
    event::{CanonicalBytes, Event, EventDraft, Kind},
    geo_admission::{GeoLocationAdmissionOutcome, GeoLocationAdmissionRequestV1},
    ids::{EntityId, EventId, TimelineId},
    is_subject_controlled_event_type,
    store::{AppendDedupScope, EventReadBounds, PurgeOutcome, SeqRange},
    timeline::Timeline,
    ActionRejected, Capability, ConsentAuthority, ConsentCapabilityToken, ConsentCodecError,
    ConsentError, ConsentRevokedV1, CoreError, ErasureGate, ErasureReferenceV1,
    FactualDependencyErrorV1, PipelineCommitReceiptV1, PipelineOutcomeV1, Plugin, PluginId,
    ProposedAction,
};
#[cfg(test)]
use pos_core::{geo_admission::GeoLocationAdmissionStore, store::EventStore};
use pos_plugin_society::{draft_signal, SocietyDimension, SocietySignal, EVENT_TYPE_SIGNAL};
use pos_plugin_world::{
    encode_actuator_pair_v1, ActionKindV1, WorldActionV1, WorldPlugin,
    EVENT_TYPE_ACTION_V1 as EVENT_TYPE_ACTION,
};
use pos_runtime::{
    counterfactual::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1, ActionRejectionOriginV1,
    ActionSubmissionError, ErasureExecutionHostV1, ErasureHostStatusV1,
    HumanActionAdmissionErrorV1, PersonDataSupportV1, PluginRegistry,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use thiserror::Error;
use tokio::sync::broadcast;
use ulid::Ulid;

#[cfg(test)]
fn gateway_binding_error(
    plugin_name: &str,
    error: pos_runtime::OutputAdmissionErrorV1,
) -> pos_runtime::RuntimeError {
    match error {
        error @ pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" } => {
            pos_runtime::RuntimeError::CapabilityMismatch {
                name: plugin_name.to_owned(),
                reason: error.to_string(),
            }
        }
        error => error.into(),
    }
}

#[cfg(test)]
fn gateway_output_binding<P: Plugin>(
    plugin: &P,
    configuration_details: &[u8],
) -> Result<pos_runtime::OutputPolicyBindingV1, pos_runtime::RuntimeError> {
    let mode = mode_profile::test_binding(mode_profile::GatewayModeProfileIdV1::Local, []);
    gateway_output_binding_with_profile(
        plugin,
        configuration_details,
        mode.registration_profile_id(),
    )
}

#[cfg(test)]
fn gateway_output_binding_with_profile<P: Plugin>(
    plugin: &P,
    configuration_details: &[u8],
    profile_id: &str,
) -> Result<pos_runtime::OutputPolicyBindingV1, pos_runtime::RuntimeError> {
    pos_runtime::OutputPolicyBindingV1::from_source(
        plugin,
        pos_runtime::OutputPolicySourceV1::Gateway,
        configuration_details,
        profile_id,
    )
    .map_err(|error| gateway_binding_error(plugin.name(), error))
}

/// Pre-registered Prediction Ledger entry view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LedgerEntryView {
    pub id: String,
    pub scenario: String,
    pub title: String,
    pub predicted_outcome: String,
    pub confidence: f64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brier_score: Option<f64>,
    pub verification_hash: String,
    pub timestamp: String,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_tests {
    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => {
                    std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
                }
            }
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| std::panic::resume_unwind(Box::new("expected test value")))
        }
    }

    use super::{
        gateway_output_binding, gateway_output_binding_with_profile, Gateway, GatewayActionPlugin,
        GatewayError, OwnTracksOwnerKey, EVENT_TYPE_ACTION,
    };
    use pos_core::{
        geo_admission::{
            GeoLocationAdmissionFenceV1, GeoLocationAdmissionInputV1, GeoLocationAdmissionRequestV1,
        },
        CanonicalBytes, Capability, ConsentError, ConsentGrantPolicyV1, ConsentRevokedV1, EntityId,
        EventDraft, EventStore, Kind, OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStore,
        Plugin, PluginId, Seq,
    };
    use pos_runtime::{
        DomainImplementationKindV1, HostCatalogueEntryV1, InstalledPluginFactoryV1,
        InstalledPluginProductV1, OutputAdmissionErrorV1, PluginAvailabilityV1, PluginIsolationV1,
        PluginPinV1, PluginRegistrationV1, PluginRegistry, PluginRunInputsV1, RuntimeError,
    };
    use pos_store::memory::MemoryStore;
    use std::path::Path;

    /// Geographic evidence about a person goes only to their own Timeline.
    fn owned_timeline(store: &mut MemoryStore, name: &str, owner: EntityId) -> pos_core::Timeline {
        store
            .create_timeline_with_meta(pos_core::TimelineMeta::root_owned(name, owner))
            .test_ok()
    }

    struct SameNameForeignPlugin {
        id: PluginId,
    }

    impl Plugin for SameNameForeignPlugin {
        fn id(&self) -> PluginId {
            self.id
        }

        fn name(&self) -> &'static str {
            "gateway-world-actions"
        }

        fn capability(&self) -> Capability {
            Capability {
                owned_event_types: vec![Kind::new("world.action.v1")],
                ..Capability::default()
            }
        }
    }

    fn consent_grant(subject_id: EntityId, grant_seq: u64) -> ConsentGrantPolicyV1 {
        ConsentGrantPolicyV1 {
            subject_id,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 1,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq,
        }
    }

    #[test]
    fn world_plugin_and_gateway_action_plugin_cannot_share_world_actions() {
        let mut registry = PluginRegistry::new();
        registry
            .register_generated(
                &GatewayActionPlugin {
                    id: PluginId::new(),
                },
                None,
                None,
            )
            .test_ok();
        let error = registry
            .register_generated(&super::WorldPlugin::new(), None, None)
            .err()
            .map(|error| error.to_string());
        assert_eq!(
            error,
            Some(
                RuntimeError::Composition(
                    pos_runtime::PluginCompositionErrorV1::DuplicateEventTypeOwner {
                        event_type: EVENT_TYPE_ACTION.to_owned(),
                    }
                )
                .to_string()
            )
        );
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn output_binding_tracks_delegated_world_source() {
        let plugin = GatewayActionPlugin {
            id: PluginId::new(),
        };
        assert!(matches!(
            gateway_output_binding(&plugin, &[]),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        let binding = pos_runtime::OutputPolicyBindingV1::from_source(
            &plugin,
            pos_runtime::OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        assert_eq!(
            binding.policy().fields().implementation_hash,
            pos_runtime::implementation_artifact_hash_v1(binding.implementation_artifact()),
        );
        let mut changed_source = binding.implementation_artifact().to_vec();
        *changed_source.last_mut().test_ok() ^= 1;
        assert!(matches!(
            pos_runtime::validate_output_policy_artifacts_v1(
                &binding.policy().to_canonical_cbor(),
                &binding.budget().to_canonical_cbor(),
                &changed_source,
                binding.configuration_artifact(),
                binding.execution_profile_artifact(),
                binding.retention_policy_artifact(),
            ),
            Err(OutputAdmissionErrorV1::ArtifactIdentityMismatch {
                kind: "implementation"
            })
        ));
    }

    #[test]
    fn installed_gateway_rejects_same_name_plugin_and_foreign_approver() {
        let plugin = GatewayActionPlugin {
            id: PluginId::new(),
        };
        let foreign = SameNameForeignPlugin { id: plugin.id };
        assert!(matches!(
            gateway_output_binding(&foreign, &[]),
            Err(RuntimeError::OutputAdmission(
                OutputAdmissionErrorV1::PluginMismatch
            ))
        ));
        assert!(matches!(
            gateway_output_binding(&plugin, &[]),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        let bound = pos_runtime::OutputPolicyBindingV1::from_source(
            &plugin,
            pos_runtime::OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok()
        .with_installed_action_approver(
            super::GatewayWorldActionApprover(super::WorldPlugin::new()),
            [Kind::new(EVENT_TYPE_ACTION)],
        )
        .test_ok();
        assert!(matches!(
            bound.with_installed_action_approver(
                super::GatewayWorldActionApprover(super::WorldPlugin::new()),
                [Kind::new(EVENT_TYPE_ACTION)],
            ),
            Err(OutputAdmissionErrorV1::CallbackMismatch { kind: "approver" })
        ));
        assert!(matches!(
            pos_runtime::OutputPolicyBindingV1::from_source(
                &plugin,
                pos_runtime::OutputPolicySourceV1::Generated,
                &[],
                "deterministic-local-v1",
            )
            .test_ok()
            .with_installed_action_approver(
                super::GatewayWorldActionApprover(super::WorldPlugin::new()),
                std::iter::repeat(Kind::new(EVENT_TYPE_ACTION)),
            ),
            Err(OutputAdmissionErrorV1::CallbackMismatch { kind: "approver" })
        ));
    }

    #[test]
    fn draft_world_approver_cannot_be_installed_without_qualified_profile() {
        let world = super::WorldPlugin::new();
        assert!(matches!(
            pos_runtime::OutputPolicyBindingV1::from_source(
                &world,
                pos_runtime::OutputPolicySourceV1::World,
                &[],
                "deterministic-local-v1",
            ),
            Err(OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" })
        ));
    }

    #[test]
    fn gateway_fixture_has_no_installed_pin_and_release_builder_fails_closed() {
        let registry = super::fixture_action_registry_builder(std::iter::empty(), None).test_ok();
        assert!(registry.composition().plugins[0].pin.is_none());
        for selection in ["live-local-v1", "live-air-gapped-v1"] {
            assert!(matches!(
                super::gateway_action_registry_builder(std::iter::empty(), None, selection),
                Err(RuntimeError::OutputAdmission(
                    OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }
                ))
            ));
        }
    }

    struct CountedGatewayConfiguration {
        frozen: super::FrozenGatewayActionConfiguration,
        builds: std::cell::Cell<usize>,
    }

    impl CountedGatewayConfiguration {
        fn new(bodies: Vec<EntityId>) -> Self {
            Self {
                frozen: super::FrozenGatewayActionConfiguration::resolve(bodies).test_ok(),
                builds: std::cell::Cell::new(0),
            }
        }
    }

    impl InstalledPluginFactoryV1 for CountedGatewayConfiguration {
        type Configuration = Self;
        type Plugin = GatewayActionPlugin;
        type Approver = super::GatewayWorldActionApprover;

        fn configuration_details(configuration: &Self) -> Vec<u8> {
            GatewayActionPlugin::configuration_details(&configuration.frozen)
        }

        fn build(
            configuration: &Self,
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<GatewayActionPlugin, super::GatewayWorldActionApprover>
        {
            configuration.builds.set(configuration.builds.get() + 1);
            GatewayActionPlugin::build(&configuration.frozen, inputs)
        }
    }

    struct ForeignApproverConfiguration;

    struct ForeignWorldApprover(super::WorldPlugin);

    impl pos_core::ActionApprover for ForeignWorldApprover {
        fn approve(
            &self,
            proposal: &pos_core::ProposedAction,
        ) -> Result<EventDraft, pos_core::ActionRejected> {
            pos_core::ActionApprover::approve(&self.0, proposal)
        }
    }

    impl InstalledPluginFactoryV1 for ForeignApproverConfiguration {
        type Configuration = Self;
        type Plugin = GatewayActionPlugin;
        type Approver = ForeignWorldApprover;

        fn configuration_details(_configuration: &Self) -> Vec<u8> {
            Vec::new()
        }

        fn build(
            _configuration: &Self,
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<GatewayActionPlugin, ForeignWorldApprover> {
            InstalledPluginProductV1 {
                plugin: GatewayActionPlugin {
                    id: inputs.plugin_id,
                },
                reducer: None,
                driver: None,
                approver: Some(ForeignWorldApprover(super::WorldPlugin::new())),
            }
        }
    }

    struct ExtraReducerConfiguration;

    struct ExtraReducer;

    impl pos_core::Reducer for ExtraReducer {
        fn initial(&self) -> pos_core::State {
            pos_core::State::new()
        }

        fn apply(&self, _state: &mut pos_core::State, _event: &pos_core::Event) {}
    }

    impl InstalledPluginFactoryV1 for ExtraReducerConfiguration {
        type Configuration = Self;
        type Plugin = GatewayActionPlugin;
        type Approver = super::GatewayWorldActionApprover;

        fn configuration_details(_configuration: &Self) -> Vec<u8> {
            Vec::new()
        }

        fn build(
            _configuration: &Self,
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<GatewayActionPlugin, super::GatewayWorldActionApprover>
        {
            let product = GatewayActionPlugin::build(
                &super::FrozenGatewayActionConfiguration::resolve(Vec::new()).test_ok(),
                inputs,
            );
            InstalledPluginProductV1 {
                reducer: Some(Box::new(ExtraReducer)),
                ..product
            }
        }
    }

    #[test]
    fn selected_gateway_entry_builds_once_and_fails_closed_at_installed_epf1() {
        let configuration = CountedGatewayConfiguration::new(Vec::new());
        let mut registry = PluginRegistry::new().without_erasure_gate();
        let schemas_before = registry.composition().schemas.len();
        assert!(matches!(
            registry.register_from_host_catalogue_entry(
                &HostCatalogueEntryV1::<CountedGatewayConfiguration>::gateway(),
                &configuration,
                &PluginRunInputsV1::unstepped(),
                "live-local-v1",
            ),
            Err(RuntimeError::OutputAdmission(
                OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }
            ))
        ));
        assert_eq!(configuration.builds.get(), 1);
        assert!(registry.is_empty());
        assert_eq!(registry.composition().schemas.len(), schemas_before);
    }

    struct MissingApproverConfiguration;

    impl InstalledPluginFactoryV1 for MissingApproverConfiguration {
        type Configuration = Self;
        type Plugin = GatewayActionPlugin;
        type Approver = super::GatewayWorldActionApprover;

        fn configuration_details(_configuration: &Self) -> Vec<u8> {
            Vec::new()
        }

        fn build(
            _configuration: &Self,
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<GatewayActionPlugin, super::GatewayWorldActionApprover>
        {
            let product = GatewayActionPlugin::build(
                &super::FrozenGatewayActionConfiguration::resolve(Vec::new()).test_ok(),
                inputs,
            );
            InstalledPluginProductV1 {
                approver: None,
                ..product
            }
        }
    }

    #[test]
    fn a_gateway_product_without_its_approver_is_refused() {
        let entry = HostCatalogueEntryV1::<MissingApproverConfiguration>::gateway();
        let missing = Err(
            RuntimeError::from(OutputAdmissionErrorV1::CallbackMismatch { kind: "approver" })
                .to_string(),
        );
        let mut registry = PluginRegistry::new().without_erasure_gate();
        let registered = registry.register_host_catalogue_fixture(
            &entry,
            &MissingApproverConfiguration,
            &PluginRunInputsV1::unstepped(),
            "deterministic-local-v1",
        );
        assert_eq!(registered.map_err(|error| error.to_string()), missing);
        assert!(registry.is_empty());
        let described = entry.scenario_room_catalogue_v1(&MissingApproverConfiguration);
        assert_eq!(
            described.map(drop).map_err(|error| error.to_string()),
            missing
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn production_registration_takes_epf1_only_from_the_host_table() {
        // Not the draft of the selected profile, so only the table can supply these bytes.
        let table_bytes =
            pos_conformance::draft_execution_profile_bytes_v1("deterministic-air-gapped-v1")
                .test_ok();
        pos_runtime::install_test_host_execution_profile_v1(
            "live-local-v1",
            pos_conformance::DeploymentScopeV1::Local,
            table_bytes.clone(),
        );
        let configuration = CountedGatewayConfiguration::new(vec![EntityId::new()]);
        let mut registry = PluginRegistry::new().without_erasure_gate();
        registry
            .register_from_host_catalogue_entry(
                &HostCatalogueEntryV1::<CountedGatewayConfiguration>::gateway(),
                &configuration,
                &PluginRunInputsV1::unstepped(),
                "live-local-v1",
            )
            .test_ok();
        assert!(registry.composition().plugins[0].pin.is_some());
        let rows = registry.plugin_ownership_rows();
        let closure = rows[0].1.as_deref().test_ok();
        let envelope =
            pos_core::OutputPolicyClosureEnvelopeV1::from_canonical_bytes_unbound_v1(closure)
                .test_ok();
        assert_eq!(envelope.execution_profile_artifact(), table_bytes);
        let budget = pos_core::ExecutableBudgetPolicyV1::from_canonical_cbor(
            envelope.executable_budget_bytes(),
        )
        .test_ok();
        assert_eq!(
            budget.fields().worldcut_meter,
            pos_core::WorldCutMeterIdentityV1::NotInstalled
        );
    }

    #[test]
    fn nonproduction_gateway_entry_builds_once_without_pin_or_admitted_composition() {
        let configuration = CountedGatewayConfiguration::new(vec![EntityId::new()]);
        let mut registry = PluginRegistry::new().without_erasure_gate();
        registry
            .register_host_catalogue_fixture(
                &HostCatalogueEntryV1::<CountedGatewayConfiguration>::gateway(),
                &configuration,
                &PluginRunInputsV1::unstepped(),
                "deterministic-local-v1",
            )
            .test_ok();
        assert_eq!(configuration.builds.get(), 1);
        let composition = registry.composition();
        assert_eq!(composition.plugins.len(), 1);
        let registered = &composition.plugins[0];
        assert_eq!(registered.name, "gateway-world-actions");
        assert!(registered.pin.is_none());
        assert_eq!(registry.retained_closure_replay_identities().len(), 1);
        let pin = PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            pos_core::Hash::from_bytes([1; 32]),
            vec!["gateway-role".to_owned()],
        )
        .test_ok();
        let required_plugin =
            pos_runtime::RequiredPluginV1::try_new(registered.id, registered.version.clone(), pin)
                .test_ok();
        let required = pos_runtime::RequiredPluginCompositionV1::try_new(
            pos_runtime::PluginExecutionModeV1::Local,
            vec![required_plugin],
        )
        .test_ok();
        assert!(matches!(
            registry.resolve_required_composition(&required),
            Err(pos_runtime::PluginCompositionErrorV1::UnpinnedImplementation { .. })
        ));
    }

    #[test]
    fn gateway_entry_rejects_foreign_approver_and_extra_reducer_without_mutation() {
        let mut registry = PluginRegistry::new().without_erasure_gate();
        let schemas_before = registry.composition().schemas.len();
        let foreign = HostCatalogueEntryV1::<ForeignApproverConfiguration>::gateway();
        for result in [
            registry.register_from_host_catalogue_entry(
                &foreign,
                &ForeignApproverConfiguration,
                &PluginRunInputsV1::unstepped(),
                "live-local-v1",
            ),
            registry.register_host_catalogue_fixture(
                &foreign,
                &ForeignApproverConfiguration,
                &PluginRunInputsV1::unstepped(),
                "deterministic-local-v1",
            ),
        ] {
            assert!(matches!(
                result,
                Err(RuntimeError::OutputAdmission(
                    OutputAdmissionErrorV1::CallbackMismatch { kind: "approver" }
                ))
            ));
        }
        assert!(matches!(
            registry.register_host_catalogue_fixture(
                &HostCatalogueEntryV1::<ExtraReducerConfiguration>::gateway(),
                &ExtraReducerConfiguration,
                &PluginRunInputsV1::unstepped(),
                "deterministic-local-v1",
            ),
            Err(RuntimeError::CapabilityMismatch { .. })
        ));
        assert!(registry.is_empty());
        assert_eq!(registry.composition().schemas.len(), schemas_before);
        assert!(registry.retained_closure_replay_identities().is_empty());
    }

    #[test]
    fn gateway_body_cap_leaves_room_for_the_frozen_configuration_prefix() {
        let max_bodies = super::max_gateway_bodies();
        let at_cap = super::FrozenGatewayActionConfiguration::resolve(
            (0..max_bodies).map(|_| EntityId::new()),
        )
        .test_ok();
        assert_eq!(at_cap.bodies.len(), max_bodies);
        let details = GatewayActionPlugin::configuration_details(&at_cap);
        assert!(details.len() <= pos_runtime::MAX_PLUGIN_CONFIGURATION_DETAILS_BYTES_V1);
        assert_eq!(
            details.len(),
            super::gateway_configuration_details_overhead() + 16 * max_bodies
        );
        assert!(matches!(
            super::FrozenGatewayActionConfiguration::resolve(
                (0..=max_bodies).map(|_| EntityId::new()),
            ),
            Err(pos_runtime::RuntimeError::OutputAdmission(
                pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid {
                    kind: "configuration"
                }
            ))
        ));
    }

    #[test]
    fn frozen_gateway_defaults_change_configuration_and_policy_identity() {
        let resolved = || super::FrozenGatewayActionConfiguration::resolve(Vec::new()).test_ok();
        let identity = |frozen: &super::FrozenGatewayActionConfiguration| {
            let mut registry = PluginRegistry::new().without_erasure_gate();
            registry
                .register_host_catalogue_fixture(
                    &HostCatalogueEntryV1::<GatewayActionPlugin>::gateway(),
                    frozen,
                    &PluginRunInputsV1::unstepped(),
                    "deterministic-local-v1",
                )
                .test_ok();
            registry.retained_closure_replay_identities()
        };
        let baseline = resolved();
        let changes = [
            super::FrozenGatewayActionConfiguration {
                catalogue_version: 2,
                ..resolved()
            },
            super::FrozenGatewayActionConfiguration {
                allowed_action_kinds: vec!["impulse".to_owned()],
                ..resolved()
            },
            super::FrozenGatewayActionConfiguration::resolve([EntityId::new()]).test_ok(),
        ];
        assert_eq!(identity(&baseline), identity(&resolved()));
        for revised in &changes {
            assert_ne!(
                GatewayActionPlugin::configuration_details(&baseline),
                GatewayActionPlugin::configuration_details(revised)
            );
            assert_ne!(identity(&baseline), identity(revised));
        }
    }

    #[test]
    fn gateway_fixture_routes_actions_to_the_frozen_world_approver() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let registry = super::gateway_action_registry_with_authority_and_erasure_gate(
            [body],
            None,
            std::sync::Arc::new(pos_core::ErasureContainmentGateV1::new_test_open()),
        );
        let submit = |body_entity_id, catalogue_version| {
            let payload = super::WorldActionV1 {
                actor_entity_id: actor,
                body_entity_id,
                action_kind: super::ActionKindV1::Impulse,
                params_cbor: super::encode_actuator_pair_v1(1.0, 0.0).test_ok(),
                action_scope: 0,
                catalogue_version,
                tick: 1,
            }
            .encode()
            .test_ok();
            registry.submit_action(
                pos_core::TimelineId::new(),
                &pos_core::ProposedAction::new(
                    Kind::new(EVENT_TYPE_ACTION),
                    actor,
                    payload,
                    Kind::new("world.action.v1.submit"),
                ),
            )
        };
        assert_eq!(
            submit(body, 1).test_ok().event_type,
            Kind::new(EVENT_TYPE_ACTION)
        );
        assert!(matches!(
            submit(EntityId::new(), 1),
            Err(pos_runtime::ActionSubmissionError::Rejected {
                origin: pos_runtime::ActionRejectionOriginV1::Approver,
                reason: pos_core::ActionRejected::DomainValidationFailed(_),
            })
        ));
        assert!(matches!(
            submit(body, 2),
            Err(pos_runtime::ActionSubmissionError::Rejected {
                origin: pos_runtime::ActionRejectionOriginV1::Approver,
                reason: pos_core::ActionRejected::DomainValidationFailed(_),
            })
        ));
    }

    #[repr(transparent)]
    struct WrappedGatewayActionPlugin(GatewayActionPlugin);

    impl Plugin for WrappedGatewayActionPlugin {
        fn id(&self) -> PluginId {
            self.0.id()
        }

        fn name(&self) -> &'static str {
            self.0.name()
        }

        fn capability(&self) -> Capability {
            self.0.capability()
        }

        fn version(&self) -> &'static str {
            self.0.version()
        }
    }

    #[test]
    fn installed_gateway_rejects_transparent_foreign_plugin_before_mutation() {
        let wrapped = WrappedGatewayActionPlugin(GatewayActionPlugin {
            id: PluginId::new(),
        });
        let plugin = &wrapped.0;
        let binding = pos_runtime::OutputPolicyBindingV1::from_source(
            plugin,
            pos_runtime::OutputPolicySourceV1::Generated,
            &[],
            "deterministic-local-v1",
        )
        .test_ok();
        let pin = PluginPinV1::try_new(
            DomainImplementationKindV1::Plugin,
            PluginIsolationV1::OperatorTrustedNative,
            binding.policy().digest(),
            vec![pos_runtime::installed_plugin_role_v1(plugin)],
        )
        .test_ok();
        let registration = PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available);
        let mut registry = PluginRegistry::new().without_erasure_gate();

        assert!(matches!(
            registry.register_installed_output(&wrapped, binding, registration, None),
            Err(RuntimeError::OutputAdmission(
                OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }
            ))
        ));
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn output_binding_rejects_unknown_profile_and_foreign_same_name_plugin() {
        let plugin = GatewayActionPlugin {
            id: PluginId::new(),
        };
        assert!(gateway_output_binding_with_profile(&plugin, &[], "unknown-profile",).is_err());
        assert!(gateway_output_binding(&SameNameForeignPlugin { id: plugin.id }, &[]).is_err());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn production_owntracks_constructor_enables_private_ingress() {
        let store = pos_store::sqlite::SqliteStore::open_in_memory().test_ok();
        let gateway = Gateway::new_with_owntracks_ingress(store, &OwnTracksOwnerKey([7; 32]));

        assert!(gateway.owntracks_enabled);
        drop(gateway);
    }

    #[cfg(unix)]
    fn private_owner_key(directory: &Path, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        std::fs::create_dir_all(directory).test_ok();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode)).test_ok();
        let key = directory.join("owner.key");
        std::fs::write(&key, [7_u8; 32]).test_ok();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).test_ok();
        key
    }

    #[cfg(unix)]
    #[test]
    fn owntracks_owner_key_ancestors_must_be_private_real_directories() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tempfile::tempdir().test_ok();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).test_ok();
        let root = root.path();

        let clean = private_owner_key(&root.join("clean"), 0o700);
        assert!(OwnTracksOwnerKey::load(&clean).is_ok());
        let read_only = private_owner_key(&root.join("read-only"), 0o755);
        assert!(OwnTracksOwnerKey::load(&read_only).is_ok());

        std::fs::create_dir(root.join("shared")).test_ok();
        let below_sticky = private_owner_key(&root.join("shared").join("private"), 0o700);
        std::fs::set_permissions(root.join("shared"), std::fs::Permissions::from_mode(0o1777))
            .test_ok();
        assert!(OwnTracksOwnerKey::load(&below_sticky).is_ok());

        for mode in [0o1770, 0o1707, 0o770, 0o707] {
            let parent = root.join(format!("parent-{mode:o}"));
            let key = private_owner_key(&parent, 0o700);
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).test_ok();
            assert!(OwnTracksOwnerKey::load(&key).is_err(), "{mode:o}");
        }

        for mode in [0o770, 0o707] {
            let open = root.join(format!("open-{mode:o}"));
            std::fs::create_dir(&open).test_ok();
            let key = private_owner_key(&open.join("private"), 0o700);
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(mode)).test_ok();
            assert!(OwnTracksOwnerKey::load(&key).is_err(), "{mode:o}");
        }

        std::fs::create_dir(root.join("real")).test_ok();
        private_owner_key(&root.join("real").join("private"), 0o700);
        symlink(root.join("real"), root.join("link")).test_ok();
        let through_link = root.join("link").join("private").join("owner.key");
        assert!(std::fs::read(&through_link).is_ok());
        assert!(OwnTracksOwnerKey::load(&through_link).is_err());

        std::fs::write(root.join("file"), [1_u8]).test_ok();
        std::fs::set_permissions(root.join("file"), std::fs::Permissions::from_mode(0o644))
            .test_ok();
        let under_file = root.join("file").join("owner.key");
        assert!(crate::validate_owner_key_ancestors(&under_file).is_err());
        assert!(OwnTracksOwnerKey::load(&under_file).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn owntracks_owner_key_load_requires_an_existing_private_32_byte_file() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let directory = std::env::temp_dir().join(format!(
            "piglor-gateway-owner-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .test_ok()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).test_ok();
        let path = directory.join("owner.key");
        std::fs::write(&path, [7_u8; 32]).test_ok();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).test_ok();

        assert!(OwnTracksOwnerKey::load(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).test_ok();
        assert!(OwnTracksOwnerKey::load(&path).is_err());
        assert!(OwnTracksOwnerKey::load(&directory.join("missing.key")).is_err());
        assert!(OwnTracksOwnerKey::load(&directory).is_err());

        let short_path = directory.join("short.key");
        std::fs::write(&short_path, [8_u8; 31]).test_ok();
        std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600)).test_ok();
        assert!(OwnTracksOwnerKey::load(&short_path).is_err());

        let target_path = directory.join("target.key");
        std::fs::write(&target_path, [9_u8; 32]).test_ok();
        std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o600)).test_ok();
        let symlink_path = directory.join("symlink.key");
        symlink(&target_path, &symlink_path).test_ok();
        assert!(OwnTracksOwnerKey::load(&symlink_path).is_err());

        let symlink_directory = directory.join("symlink-directory");
        symlink(&directory, &symlink_directory).test_ok();
        assert!(OwnTracksOwnerKey::load(&symlink_directory.join("owner.key")).is_err());

        let insecure_directory = directory.join("insecure");
        std::fs::create_dir(&insecure_directory).test_ok();
        std::fs::set_permissions(&insecure_directory, std::fs::Permissions::from_mode(0o777))
            .test_ok();
        assert!(OwnTracksOwnerKey::load(&insecure_directory.join("owner.key")).is_err());

        let non_directory = directory.join("not-a-directory");
        std::fs::write(&non_directory, [10_u8; 1]).test_ok();
        assert!(OwnTracksOwnerKey::load(&non_directory.join("owner.key")).is_err());
        assert!(OwnTracksOwnerKey::load(Path::new("/")).is_err());

        let relative_directory = format!(
            ".codex-owntracks-owner-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .test_ok()
                .as_nanos()
        );
        std::fs::create_dir(&relative_directory).test_ok();
        let relative_path = Path::new(&relative_directory).join("owner.key");
        std::fs::write(&relative_path, [11_u8; 32]).test_ok();
        std::fs::set_permissions(&relative_path, std::fs::Permissions::from_mode(0o600)).test_ok();
        assert!(OwnTracksOwnerKey::load(&relative_path).is_ok());
        std::fs::remove_dir_all(relative_directory).test_ok();

        std::fs::remove_dir_all(directory).test_ok();
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn fork_action_response_notice_lookup_and_read_share_logical_sequence() {
        let mut store = MemoryStore::new();
        Gateway::bind_test_erasure_gate(&mut store);
        let root = store.create_timeline("logical-root").test_ok();
        let entity = EntityId::new();
        store
            .append(
                root.id(),
                &[
                    EventDraft::new(
                        entity,
                        Kind::new("world.action.v1"),
                        CanonicalBytes::from_static(b"r1"),
                    ),
                    EventDraft::new(
                        entity,
                        Kind::new("world.action.v1"),
                        CanonicalBytes::from_static(b"r2"),
                    ),
                ],
            )
            .test_ok();
        let child = store
            .fork(root.id(), Seq::from_u64(2), "logical-child")
            .test_ok();
        let gateway = Gateway::new(Box::new(store));
        let mut notices = gateway.subscribe();
        let appended = gateway
            .append_action(
                &child.id().to_string(),
                &entity.to_string(),
                "world.action.v1",
                &serde_json::json!({"choice": "child"}),
            )
            .await
            .test_ok();
        assert_eq!(appended.seq, Seq::from_u64(3));
        assert_eq!(notices.recv().await.test_ok().seq, 3);

        let page = gateway
            .read_events_page(&child.id().to_string(), 0, 10)
            .await
            .test_ok();
        assert_eq!(
            page.events
                .iter()
                .map(|event| event.seq.as_u64())
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn privileged_geographic_admission_notifies_only_new_events() {
        let mut store = MemoryStore::default();
        let entity = EntityId::new();
        let timeline = owned_timeline(&mut store, "geo-gateway", entity);
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                entity,
                GeoLocationAdmissionFenceV1::new(7, ([1; 32], 8, [2; 32]), (1, false, 9)),
                [42; 32],
            ))
            .test_ok();
        let gateway = Gateway::new_with_geo_location_admission(store);
        let mut notices = gateway.subscribe();
        let token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity, 1));
        let request = || {
            GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
                timeline.id(),
                entity,
                CanonicalBytes::from_static(b"existing-v1-geo-location-payload"),
                7,
                ([1; 32], 8, [2; 32]),
                (1, false, 10),
                ([4; 32], [5; 32]),
            ))
        };

        assert!(gateway
            .admit_geo_location_with_consent(request(), &token, 0)
            .await
            .test_ok()
            .is_accepted());
        assert_eq!(notices.recv().await.test_ok().event_type, "geo.location");
        assert!(gateway
            .admit_geo_location_with_consent(request(), &token, 0)
            .await
            .test_ok()
            .is_duplicate());
        assert!(matches!(
            notices.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        drop(gateway);
    }

    type Check = Result<(), Box<dyn std::error::Error>>;

    fn is_quarantine_refusal(error: &crate::GatewayError) -> bool {
        matches!(
            error,
            crate::GatewayError::Consent(pos_core::ConsentError::Quarantined)
                | crate::GatewayError::ConsentAuthority(
                    pos_core::ConsentAuthorityErrorV1::Quarantined
                )
        )
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_quarantined_authority_refuses_geographic_admission() -> Check {
        let mut store = MemoryStore::default();
        let entity = EntityId::new();
        let timeline = owned_timeline(&mut store, "geo-quarantine", entity);
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                entity,
                GeoLocationAdmissionFenceV1::new(7, ([1; 32], 8, [2; 32]), (1, false, 9)),
                [42; 32],
            ))
            .test_ok();
        let gateway = Gateway::new_with_geo_location_admission(store);
        let token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity, 1));
        let request = || {
            GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
                timeline.id(),
                entity,
                CanonicalBytes::from_static(b"existing-v1-geo-location-payload"),
                7,
                ([1; 32], 8, [2; 32]),
                (1, false, 10),
                ([4; 32], [5; 32]),
            ))
        };
        assert!(gateway
            .admit_geo_location_with_consent(request(), &token, 0)
            .await
            .test_ok()
            .is_accepted());
        gateway
            .consent_authority
            .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        let refused = gateway
            .admit_geo_location_with_consent(request(), &token, 0)
            .await
            .err()
            .ok_or("a quarantined authority was served")?;
        assert!(is_quarantine_refusal(&refused));
        drop(gateway);
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_quarantined_authority_refuses_owntracks_ingress() -> Check {
        const OWNER_KEY: [u8; 32] = [17; 32];
        const HANDLE: [u8; 32] = [23; 32];
        const SECRET: [u8; 32] = [29; 32];

        let mut store = MemoryStore::default();
        let entity = EntityId::new();
        let timeline = owned_timeline(&mut store, "owntracks-quarantine", entity);
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
        material.extend_from_slice(&HANDLE);
        material.extend_from_slice(&SECRET);
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                entity,
                GeoLocationAdmissionFenceV1::new(7, ([1; 32], 8, [2; 32]), (1, false, 9)),
                *blake3::keyed_hash(&OWNER_KEY, &material).as_bytes(),
            ))
            .test_ok();
        let gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNER_KEY);
        let _token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity, 1));
        let payload = || CanonicalBytes::from_static(b"existing-v1-geo-location-payload");
        assert!(!gateway
            .admit_owntracks_ingress(HANDLE, SECRET, payload())
            .await
            .test_ok()
            .is_rate_limited());
        gateway
            .consent_authority
            .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        let refused = gateway
            .admit_owntracks_ingress(HANDLE, SECRET, payload())
            .await
            .err()
            .ok_or("a quarantined authority was served")?;
        assert!(is_quarantine_refusal(&refused));
        drop(gateway);
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_quarantined_authority_refuses_to_restore_consent_history() -> Check {
        let gateway = Gateway::new(Box::new(MemoryStore::default()));
        let timeline = gateway
            .create_timeline("restore-quarantine", None)
            .await
            .test_ok();
        gateway
            .restore_consent_history_locked(timeline.id())
            .await
            .test_ok();
        gateway
            .consent_authority
            .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        let refused = gateway
            .restore_consent_history_locked(timeline.id())
            .await
            .err()
            .ok_or("a quarantined authority was served")?;
        assert!(is_quarantine_refusal(&refused));
        drop(gateway);
        Ok(())
    }

    #[tokio::test]
    async fn privileged_geographic_admission_refuses_a_revoked_grant() {
        for revoked in [false, true] {
            let mut store = MemoryStore::default();
            let entity = EntityId::new();
            let timeline = owned_timeline(&mut store, "geo-revocation-fence", entity);
            store
                .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                    timeline.id(),
                    entity,
                    GeoLocationAdmissionFenceV1::new(7, ([1; 32], 8, [2; 32]), (1, false, 9)),
                    [42; 32],
                ))
                .test_ok();
            let gateway = Gateway::new_with_geo_location_admission(store);
            let token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity, 1));
            if revoked {
                gateway
                    .issue_consent_revocation(
                        &timeline.id().to_string(),
                        ConsentRevokedV1 {
                            subject_id: entity,
                            grantee_id: token.grantee_id(),
                            grant_seq: token.grant_seq(),
                            fence_seq: 1,
                        },
                    )
                    .await
                    .test_ok();
            }
            let input = GeoLocationAdmissionInputV1::new(
                timeline.id(),
                entity,
                CanonicalBytes::from_static(b"geo-payload"),
                7,
                ([1; 32], 8, [2; 32]),
                (1, false, 10),
                ([4; 32], [5; 32]),
            );
            let request = GeoLocationAdmissionRequestV1::from_input(input);
            let admitted = gateway
                .admit_geo_location_with_consent(request, &token, 0)
                .await;
            if revoked {
                assert!(matches!(
                    admitted,
                    Err(GatewayError::Consent(ConsentError::Revoked))
                ));
            } else {
                assert!(admitted.test_ok().is_accepted());
            }
            drop(gateway);
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn owntracks_ingress_rate_limits_after_authentication_and_notifies_only_acceptance() {
        const OWNER_KEY: [u8; 32] = [17; 32];
        const HANDLE: [u8; 32] = [23; 32];
        const SECRET: [u8; 32] = [29; 32];

        let mut store = MemoryStore::default();
        let entity = EntityId::new();
        let timeline = owned_timeline(&mut store, "owntracks-rate-limit", entity);
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
        material.extend_from_slice(&HANDLE);
        material.extend_from_slice(&SECRET);
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                entity,
                GeoLocationAdmissionFenceV1::new(7, ([1; 32], 8, [2; 32]), (1, false, 9)),
                *blake3::keyed_hash(&OWNER_KEY, &material).as_bytes(),
            ))
            .test_ok();
        let gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNER_KEY);
        let _token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity, 1));
        gateway
            .create_timeline("owntracks-generic-event-store", None)
            .await
            .test_ok();
        let mut notices = gateway.subscribe();
        let input = || {
            (
                HANDLE,
                SECRET,
                CanonicalBytes::from_static(b"existing-v1-geo-location-payload"),
            )
        };

        for _ in 0..5 {
            assert!(!gateway
                .admit_owntracks_ingress(input().0, input().1, input().2)
                .await
                .test_ok()
                .is_rate_limited());
        }
        assert!(gateway
            .admit_owntracks_ingress(input().0, input().1, input().2)
            .await
            .test_ok()
            .is_rate_limited());
        assert_eq!(notices.recv().await.test_ok().event_type, "geo.location");
        assert!(matches!(
            notices.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(!gateway
            .admit_owntracks_ingress(input().0, input().1, input().2)
            .await
            .test_ok()
            .is_rate_limited());
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn privileged_geographic_gateway_retains_generic_timeline_commands() {
        let gateway = Gateway::new_with_geo_location_admission(MemoryStore::default());

        let created = gateway
            .create_timeline("privileged-generic-command", None)
            .await
            .test_ok();

        assert_eq!(
            created.meta.name.as_deref(),
            Some("privileged-generic-command")
        );
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn generic_gateway_cannot_execute_geographic_admission() {
        let gateway = Gateway::new(Box::new(MemoryStore::default()));
        let result = gateway
            .admit_geo_location_from_core(GeoLocationAdmissionRequestV1::from_input(
                GeoLocationAdmissionInputV1::new(
                    pos_core::TimelineId::new(),
                    EntityId::new(),
                    CanonicalBytes::from_static(b"existing-v1-geo-location-payload"),
                    7,
                    ([1; 32], 8, [2; 32]),
                    (1, false, 9),
                    ([4; 32], [5; 32]),
                ),
            ))
            .await;
        assert!(matches!(
            result,
            Err(super::GatewayError::Store(
                pos_core::CoreError::GeographicAdmissionUnavailable
            ))
        ));
        let head = gateway
            .store
            .location_writer_head(pos_core::TimelineId::new(), EntityId::new())
            .await;
        assert!(matches!(
            head,
            Err(super::executor::StoreExecutorError::Store(
                pos_core::CoreError::GeographicAdmissionUnavailable
            ))
        ));
        drop(gateway);
    }
}

/// Maximum JSON request body size for HTTP handlers (1 MiB).
pub const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;

/// Maximum canonical payload accepted for one Gateway-authored Event (256 KiB).
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length accepted for imported Event type metadata (64 KiB).
///
/// At JSON's worst-case six-byte escaping expansion this occupies at most
/// 384 KiB. Together with the maximum payload's 512 KiB hex representation
/// and fixed Event fields, it remains below the 1 MiB response envelope.
/// The exact serialized-response check still governs decoded payload expansion.
pub const MAX_EVENT_TYPE_BYTES: usize = 64 * 1024;

/// Maximum number of parent links traversed by one bounded Event poll.
pub const MAX_FORK_DEPTH: usize = 64;

/// Maximum serialized JSON size for one Event polling response (1 MiB).
pub const MAX_EVENTS_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum synchronous store time budget for one bounded Event poll (5 seconds).
pub const MAX_EVENTS_READ_TIME_MICROS: u64 = 5_000_000;

/// Maximum number of Timeline events returned by one poll.
pub const MAX_EVENTS_PER_POLL: usize = 100;

/// Maximum number of root Timelines managed by one local Gateway process.
pub const MAX_TIMELINES: usize = 64;

/// Maximum number of owned events atomically accepted for one Timeline.
pub const MAX_EVENTS_PER_TIMELINE: u64 = 10_000;

/// Default broadcast channel capacity for live event fan-out.
pub const EVENT_BUS_CAPACITY: usize = 256;
/// The name stored for every Timeline that a client creates.
const CLIENT_TIMELINE_NAME: &str = "client";

const CONSENT_LOCK_STRIPES: usize = 64;
const CONSENT_LOCK_STRIPES_U64: u64 = 64;
const CONSENT_DEDUP_CLEANUP_BATCH: NonZeroUsize = match NonZeroUsize::new(256) {
    Some(value) => value,
    None => NonZeroUsize::MIN,
};
const CONSENT_DEDUP_CLEANUP_RETRY_DELAY_MILLIS: u64 = 50;

type ConsentHistoryLocks = Vec<Arc<tokio::sync::Mutex<()>>>;

fn new_consent_history_locks() -> Arc<ConsentHistoryLocks> {
    Arc::new(
        (0..CONSENT_LOCK_STRIPES)
            .map(|_| Arc::new(tokio::sync::Mutex::new(())))
            .collect(),
    )
}

fn new_pending_consent_cleanup() -> Arc<tokio::sync::Mutex<Vec<AppendDedupScope>>> {
    Arc::new(tokio::sync::Mutex::new(Vec::new()))
}

/// Shared Gateway handle (bounded `StoreExecutor` + live Event bus).
///
/// The supported local-first write boundary permits Gateway and experiment-host
/// processes to open one `SQLite` file through [`pos_core::store::EventStore`]. Adapter-owned immediate
/// transactions serialize appends and enforce each owned-Event ceiling atomically.
/// Direct SQL mutation that bypasses [`pos_core::store::EventStore`] remains outside this contract.
#[derive(Clone)]
pub struct Gateway {
    store: executor::StoreExecutor,
    bus: broadcast::Sender<EventNotice>,
    limits: GatewayLimits,
    owntracks_enabled: bool,
    consent_authority: ConsentAuthority,
    consent_history_locks: Arc<ConsentHistoryLocks>,
    pending_consent_cleanup: Arc<tokio::sync::Mutex<Vec<AppendDedupScope>>>,
    action_registry: Arc<PluginRegistry>,
    /// Whether the launch composition registered into it, or why not.
    registration: launch_composition::LaunchRegistrationV1,
    authorization: Option<Arc<GatewayAuthorization>>,
    /// Whether protected operations need [`Self::authorization`] (always set
    /// with it), so a composition without its authorizer fails closed.
    authorization_required: bool,
    local_erasure_wake: Arc<std::sync::OnceLock<local_erasure_composition::LocalErasureTriggerV1>>,
    decision_previews: decision_preview::DecisionPreviewsV1,
    /// The Subject Export limits, quota and build slot (ADR-142).
    subject_exports: subject_export::SubjectExportsV1,
    /// The installed World action registry, quota and in-flight slots of
    /// simulated actions (ADR-141).
    simulated_actions: simulated_action::SimulatedActionsV1,
    /// Whether receipt maintenance lets action admission proceed (ADR-141
    /// P38).
    action_readiness: simulated_action::ActionAdmissionReadinessV1,
    /// The counterfactual Timelines, quota and worker wake.
    counterfactual: counterfactual_service::CounterfactualStateV1,
    /// The counters and the line queue of this Gateway.
    telemetry: telemetry::TelemetryV1,
}

enum GatewayProtection {
    /// The in-process harness composition: nothing is protected.
    Unprotected,
    /// Every protected operation requires the authorizer; without one it
    /// answers `401`.
    Required(Option<Arc<GatewayAuthorization>>),
}

impl GatewayProtection {
    fn into_parts(self) -> (Option<Arc<GatewayAuthorization>>, bool) {
        match self {
            Self::Unprotected => (None, false),
            Self::Required(authorization) => (authorization, true),
        }
    }
}

const GATEWAY_ALLOWED_ACTION_KINDS: [&str; 2] = ["impulse", "target_velocity"];

const GATEWAY_CATALOGUE_VERSION: u32 = 1;

/// The name of the reviewed Gateway action entry.
const GATEWAY_ACTION_ENTRY: &str = "gateway-world-actions";

struct GatewayActionPlugin {
    id: PluginId,
}

impl Plugin for GatewayActionPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        GATEWAY_ACTION_ENTRY
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(EVENT_TYPE_ACTION)],
            ..Capability::default()
        }
    }
}

struct GatewayWorldActionApprover(WorldPlugin);

impl pos_core::ActionApprover for GatewayWorldActionApprover {
    fn approve(&self, proposal: &ProposedAction) -> Result<EventDraft, ActionRejected> {
        pos_core::ActionApprover::approve(&self.0, proposal)
    }
}

struct FrozenGatewayActionConfiguration {
    bodies: Vec<EntityId>,
    allowed_action_kinds: Vec<String>,
    catalogue_version: u32,
}

impl FrozenGatewayActionConfiguration {
    fn resolve(
        bodies: impl IntoIterator<Item = EntityId>,
    ) -> Result<Self, pos_runtime::RuntimeError> {
        canonical_gateway_bodies(bodies).map(|bodies| Self {
            bodies,
            allowed_action_kinds: GATEWAY_ALLOWED_ACTION_KINDS.map(str::to_owned).into(),
            catalogue_version: GATEWAY_CATALOGUE_VERSION,
        })
    }
}

impl pos_runtime::InstalledPluginFactoryV1 for GatewayActionPlugin {
    type Configuration = FrozenGatewayActionConfiguration;
    type Plugin = Self;
    type Approver = GatewayWorldActionApprover;

    fn configuration_details(configuration: &FrozenGatewayActionConfiguration) -> Vec<u8> {
        let mut details = Vec::new();
        details.extend_from_slice(&configuration.catalogue_version.to_le_bytes());
        details.extend_from_slice(&(configuration.allowed_action_kinds.len() as u64).to_le_bytes());
        for kind in &configuration.allowed_action_kinds {
            details.extend_from_slice(&(kind.len() as u64).to_le_bytes());
            details.extend_from_slice(kind.as_bytes());
        }
        for body in &configuration.bodies {
            details.extend_from_slice(&body.inner().to_bytes());
        }
        details
    }

    fn build(
        configuration: &FrozenGatewayActionConfiguration,
        inputs: &pos_runtime::PluginRunInputsV1,
    ) -> pos_runtime::InstalledPluginProductV1<Self, GatewayWorldActionApprover> {
        pos_runtime::InstalledPluginProductV1 {
            plugin: Self {
                id: inputs.plugin_id,
            },
            reducer: None,
            driver: None,
            approver: Some(GatewayWorldActionApprover(
                WorldPlugin::new()
                    .with_allowed_actions(configuration.allowed_action_kinds.clone())
                    .with_catalogue_version(configuration.catalogue_version)
                    .with_bodies(configuration.bodies.clone()),
            )),
        }
    }
}

fn gateway_action_registry_with(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
    register: impl FnOnce(
        &mut PluginRegistry,
        &pos_runtime::HostCatalogueEntryV1<GatewayActionPlugin>,
        &FrozenGatewayActionConfiguration,
        &pos_runtime::PluginRunInputsV1,
    ) -> Result<(), pos_runtime::RuntimeError>,
) -> Result<PluginRegistry, pos_runtime::RuntimeError> {
    let frozen = FrozenGatewayActionConfiguration::resolve(bodies)?;
    let mut registry = PluginRegistry::new().without_erasure_gate();
    register(
        &mut registry,
        &pos_runtime::HostCatalogueEntryV1::gateway(),
        &frozen,
        &pos_runtime::PluginRunInputsV1::unstepped(),
    )?;
    if let Some(authority) = authority {
        registry = registry.with_consent_authority(authority);
    }
    Ok(registry)
}

/// A new Gateway consent authority with its append permit, also bound to
/// `host` so every protected read of the host runs in its consent snapshot.
fn fenced_consent_authority(
    host: &mut ErasureExecutionHostV1,
) -> (ConsentAuthority, pos_core::ConsentAppendPermit) {
    let (authority, permit) = ConsentAuthority::new_with_permit();
    host.bind_consent_read_authority(authority.clone());
    (authority, permit)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn serving_permit(authority: &ConsentAuthority) -> pos_core::ConsentAppendPermit {
    authority
        .serving_append_permit()
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

#[cfg(test)]
fn gateway_action_registry() -> Arc<PluginRegistry> {
    gateway_action_registry_with_bodies(std::iter::empty())
}

#[cfg(test)]
fn gateway_action_registry_with_bodies(
    bodies: impl IntoIterator<Item = EntityId>,
) -> Arc<PluginRegistry> {
    gateway_action_registry_with_authority(bodies, None)
}

#[cfg(test)]
fn gateway_action_registry_with_authority(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
) -> Arc<PluginRegistry> {
    Arc::new(gateway_action_registry_builder_for_test(bodies, authority))
}

fn gateway_action_registry_builder(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
    registration_profile_id: &str,
) -> Result<PluginRegistry, pos_runtime::RuntimeError> {
    gateway_action_registry_with(bodies, authority, |registry, entry, frozen, inputs| {
        registry.register_from_host_catalogue_entry(entry, frozen, inputs, registration_profile_id)
    })
}

#[cfg(test)]
fn fixture_action_registry_builder(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
) -> Result<PluginRegistry, pos_runtime::RuntimeError> {
    fixture_action_registry_for_profile(bodies, authority, "deterministic-local-v1")
}

/// [`fixture_action_registry_builder`] with its fixture evidence generated
/// for `profile_id`; the simulated-action seam registers the mode's live
/// profile (ADR-141 P11).
///
/// # Errors
/// Returns an error when canonical body validation or fixture registration fails.
#[cfg(test)]
fn fixture_action_registry_for_profile(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
    profile_id: &str,
) -> Result<PluginRegistry, pos_runtime::RuntimeError> {
    gateway_action_registry_with(bodies, authority, |registry, entry, frozen, inputs| {
        registry.register_host_catalogue_fixture(entry, frozen, inputs, profile_id)
    })
}

#[cfg(test)]
pub(crate) fn gateway_with_erasure_host_and_authorization(
    mut host: ErasureExecutionHostV1,
    bodies: impl IntoIterator<Item = EntityId>,
    authorization: GatewayAuthorization,
) -> Result<Gateway, GatewayError> {
    let gate = host.containment_gate();
    let (consent_authority, permit) = fenced_consent_authority(&mut host);
    let store = executor::StoreExecutor::new_with_erasure_host(host, permit)?;
    let action_registry = fixture_action_registry_builder(bodies, Some(consent_authority.clone()))
        .map(|mut registry| {
            registry.bind_erasure_gate(gate);
            Arc::new(registry)
        });
    Gateway::from_host_components(
        store,
        broadcast::channel(EVENT_BUS_CAPACITY).0,
        GatewayLimits::LOCAL_DEFAULT,
        false,
        action_registry,
        consent_authority,
        GatewayProtection::Required(Some(Arc::new(test_local_authorization(authorization)))),
    )
    .map(|mut gateway| {
        gateway.store.lift_deadlines_for_test();
        gateway
    })
}

#[cfg(test)]
fn test_local_mode() -> mode_profile::GatewayModeBindingV1 {
    mode_profile::test_binding(mode_profile::GatewayModeProfileIdV1::Local, [])
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn test_local_authorization(authorization: GatewayAuthorization) -> GatewayAuthorization {
    authorization
        .with_mode_binding(&test_local_mode())
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string())))
}

fn gateway_configuration_details_overhead() -> usize {
    GATEWAY_ALLOWED_ACTION_KINDS
        .iter()
        .fold(size_of::<u32>() + size_of::<u64>(), |len, kind| {
            len + size_of::<u64>() + kind.len()
        })
}

fn max_gateway_bodies() -> usize {
    let available = pos_runtime::MAX_PLUGIN_CONFIGURATION_DETAILS_BYTES_V1
        .saturating_sub(gateway_configuration_details_overhead());
    available / 16
}

fn canonical_gateway_bodies(
    bodies: impl IntoIterator<Item = EntityId>,
) -> Result<Vec<EntityId>, pos_runtime::RuntimeError> {
    let max_bodies = max_gateway_bodies();
    let mut bodies = bodies.into_iter().take(max_bodies + 1).collect::<Vec<_>>();
    if bodies.len() > max_bodies {
        return Err(pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid {
            kind: "configuration",
        }
        .into());
    }
    bodies.sort_unstable();
    bodies.dedup();
    Ok(bodies)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn gateway_action_registry_builder_for_test(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
) -> PluginRegistry {
    fixture_action_registry_builder(bodies, authority).unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!(
            "gateway action registration must remain valid in test fixtures: {error:?}"
        )))
    })
}

fn bind_action_registry_erasure_gate(
    registry: Result<PluginRegistry, pos_runtime::RuntimeError>,
    gate: Arc<dyn ErasureGate>,
) -> Result<Arc<PluginRegistry>, pos_runtime::RuntimeError> {
    registry.map(|mut registry| {
        registry.bind_erasure_gate(gate);
        Arc::new(registry)
    })
}

fn gateway_empty_action_registry(
    authority: ConsentAuthority,
    gate: Arc<dyn ErasureGate>,
) -> PluginRegistry {
    PluginRegistry::new()
        .with_consent_authority(authority)
        .with_erasure_gate(gate)
}

#[cfg(test)]
fn gateway_action_registry_with_authority_and_erasure_gate(
    bodies: impl IntoIterator<Item = EntityId>,
    authority: Option<ConsentAuthority>,
    gate: Arc<dyn ErasureGate>,
) -> Arc<PluginRegistry> {
    let mut registry = gateway_action_registry_builder_for_test(bodies, authority);
    registry.bind_erasure_gate(gate);
    Arc::new(registry)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GatewayLimits {
    max_timelines: usize,
    max_events_per_timeline: u64,
}

impl GatewayLimits {
    const LOCAL_DEFAULT: Self = Self {
        max_timelines: MAX_TIMELINES,
        max_events_per_timeline: MAX_EVENTS_PER_TIMELINE,
    };
}

/// A bounded page of Timeline Events.
///
/// `next_cursor` is the generation-bound continuation for this page.
/// `next_from_seq` reports the inclusive sequence of the first omitted Event;
/// it can also be used to start a separate read.
#[derive(Debug, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<Event>,
    pub next_from_seq: Option<Seq>,
    pub next_cursor: Option<EventPageCursor>,
}

/// An opaque continuation bound to one Timeline and inventory generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventPageCursor {
    timeline_id: TimelineId,
    from_seq: Seq,
    inventory_generation: Option<ErasureReferenceV1>,
}

fn cursor_from_seq(timeline_id: &str, cursor: EventPageCursor) -> Result<u64, GatewayError> {
    if parse_timeline_id(timeline_id)? != cursor.timeline_id {
        return Err(GatewayError::InvalidId(
            "cursor timeline mismatch".to_owned(),
        ));
    }
    Ok(cursor.from_seq.as_u64())
}

fn page_at_cursor(
    bounded: GenerationBoundEventPage,
    cursor: EventPageCursor,
) -> Result<EventPage, GatewayError> {
    if bounded.inventory_generation != cursor.inventory_generation {
        return Err(GatewayError::StaleEventCursor);
    }
    Ok(bounded.page)
}

pub(crate) struct GenerationBoundEventPage {
    pub(crate) page: EventPage,
    pub(crate) inventory_generation: Option<ErasureReferenceV1>,
}

/// Event metadata published to Gateway subscribers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventNotice {
    pub timeline_id: String,
    pub event_id: String,
    pub entity_id: String,
    pub event_type: String,
    pub seq: u64,
}

/// Result of one admitted human action.
///
/// It carries the store's committed receipt and the committed Event that
/// receipt names; the tentative `ActionApprover` result never leaves host
/// admission. `duplicate` marks the retained receipt of an earlier commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedAction {
    receipt: PipelineCommitReceiptV1,
    event: Event,
    duplicate: bool,
}

impl AdmittedAction {
    pub(crate) const fn new(
        receipt: PipelineCommitReceiptV1,
        event: Event,
        duplicate: bool,
    ) -> Self {
        Self {
            receipt,
            event,
            duplicate,
        }
    }

    /// The authoritative committed receipt.
    #[must_use]
    pub const fn receipt(&self) -> &PipelineCommitReceiptV1 {
        &self.receipt
    }

    /// The committed Event the receipt names.
    #[must_use]
    pub const fn event(&self) -> &Event {
        &self.event
    }

    /// Whether an exact retry recovered an earlier committed receipt.
    #[must_use]
    pub const fn duplicate(&self) -> bool {
        self.duplicate
    }
}

/// Input to one authenticated human action admission.
#[derive(Clone, Debug)]
pub struct HumanActionRequest<'a> {
    /// Target Timeline identifier.
    pub timeline_id: &'a str,
    /// The proposed action; its actor is the acting `EntityId`, never the
    /// authenticated Principal.
    pub proposal: ProposedAction,
    /// Caller-generated idempotency key. A request without one is a single
    /// attempt that is never recognized as a retry.
    pub idempotency_key: Option<&'a str>,
    /// Logical sequence the caller observed. The action is admitted only if
    /// the Timeline's Logical Head still equals it; without one, the host
    /// binds the Logical Head it reads at admission.
    pub observed_through: Option<u64>,
}

/// API / domain errors for the gateway library.
#[derive(Debug, Error)]
pub enum GatewayError {
    /// Malformed ULID path/body field.
    #[error("invalid id: {0}")]
    InvalidId(String),
    /// An ingress identity was reused with a different canonical intent.
    #[error("ingress identity conflicts with retained canonical intent")]
    IngressConflict,
    /// A human action's observation cursor or domain state is no longer
    /// current at its admission serialization point.
    #[error("action observation is stale")]
    ActionObservationStale,
    /// The current trust policy refuses the live execution profile a fresh
    /// action needs; no approver ran and nothing was committed.
    #[error("the current trust policy refuses the live execution profile")]
    IncompatibleProfile,
    /// The host has no resident key file, so it takes no person's data.
    /// Nothing was stored.
    #[error("the host has no resident key file, so it takes no person's data")]
    NoResidentKeys,
    /// Requested poll page is outside the Gateway bounds.
    #[error("event poll limit must be between 1 and {maximum}")]
    InvalidPageLimit { maximum: usize },
    /// This Gateway process has reached its Timeline bound.
    #[error("timeline limit of {maximum} reached")]
    TimelineLimitReached { maximum: usize },
    /// The Timeline has reached its event bound.
    #[error("event limit of {maximum} reached")]
    EventLimitReached { maximum: u64 },
    /// A Gateway-authored Event payload exceeds the retrievable size budget.
    #[error("event payload exceeds maximum of {maximum} bytes")]
    EventPayloadTooLarge { maximum: usize },
    /// Imported Event metadata exceeds the retrievable size budget.
    #[error("event metadata field {field} exceeds maximum of {maximum} bytes")]
    EventMetadataTooLarge { field: &'static str, maximum: usize },
    /// An imported Fork chain exceeds the bounded polling traversal budget.
    #[error("fork depth exceeds maximum of {maximum}")]
    ForkDepthTooLarge { maximum: usize },
    /// Malformed event polling query.
    #[error("invalid events query: {0}")]
    InvalidEventsQuery(String),
    /// A continuation cursor belongs to an older host inventory generation.
    #[error("event cursor generation is stale")]
    StaleEventCursor,
    /// Authorization request fields failed host-side validation.
    #[error("invalid authorization request")]
    InvalidAuthorizationRequest,
    /// A single stored Event cannot fit in a bounded response.
    #[error("event response exceeds maximum of {maximum} bytes")]
    EventResponseTooLarge { maximum: usize },
    /// A bounded Event read exceeded its synchronous store time budget.
    #[error("event read exceeded maximum elapsed time of {maximum_micros} microseconds")]
    EventReadTimeExceeded { maximum_micros: u64 },
    /// A Subject Export build passed one of its size bounds (ADR-142 P30).
    ///
    /// The build's own running totals, its member count or its epoch count
    /// passed `maximum`; the refusal is permanent, because a pinned cut only
    /// grows.
    #[error("subject export exceeds its bound of {maximum}")]
    ExportBuildTooLarge { maximum: u64 },
    /// The deprecated aggregate-style read would silently truncate Events.
    #[error("compatibility read exceeds its bounded page of {maximum} events")]
    CompatibilityReadTruncated { maximum: usize },
    /// The committed prefix of a Projection cut holds more payload and type
    /// bytes than one fold reads.
    #[error("projection fold exceeds maximum of {maximum} bytes")]
    ProjectionFoldTooLarge { maximum: usize },
    /// Sensitive and absent resources share one bounded, non-enumerable shape.
    #[error("resource not found")]
    ResourceUnavailable,
    /// The person has no key that their new data can be sealed under, and
    /// none can be given now.
    #[error("no person key can be given now; try again later")]
    PersonKeyUnavailable,
    /// The bounded `StoreExecutor` queue cannot accept another command.
    #[error("store executor queue saturated")]
    StoreExecutorSaturated,
    /// The `StoreExecutor` is no longer accepting commands.
    #[error("store executor closed")]
    StoreExecutorClosed,
    /// A store command exceeded its bounded execution deadline.
    #[error("store executor command deadline exceeded")]
    StoreExecutorDeadlineExceeded,
    /// The supervised store worker is unhealthy.
    #[error("store executor unhealthy")]
    StoreExecutorUnhealthy,
    /// Underlying store failure.
    #[error(transparent)]
    Store(#[from] CoreError),
    /// Host consent fence rejected the protected operation.
    #[error(transparent)]
    Consent(#[from] ConsentError),
    /// The consent authority refused the operation.
    #[error(transparent)]
    ConsentAuthority(#[from] pos_core::ConsentAuthorityErrorV1),
    /// Ledger domain error.
    #[error(transparent)]
    Ledger(#[from] pos_plugin_ledger::LedgerError),
    /// Ledger prediction write is disabled (feature gate off).
    #[error("ledger write is disabled (set LEDGER_WRITE=1)")]
    LedgerWriteDisabled,
    /// Ledger store is not configured.
    #[error("ledger store not available")]
    LedgerUnavailable,
    /// The existing `OwnTracks` owner-key file failed the activation policy.
    #[error("OwnTracks owner-key file is unavailable")]
    OwnTracksOwnerKeyUnavailable,
    /// Rejections that carry no registry origin: the Gateway's own route and
    /// payload checks, and the not-admitted and contract families.
    #[error(transparent)]
    ActionRejected(#[from] ActionRejected),
    /// The action registry, the owning approver or the approved-output check
    /// refused a proposed action.
    #[error("{reason}")]
    ActionRejectedBy {
        /// Who refused the action.
        origin: ActionRejectionOriginV1,
        /// The action rejection.
        reason: ActionRejected,
    },
    /// Human action submission requires an authenticated action principal.
    #[error("human action authorization is unavailable")]
    ActionAuthorizationUnavailable,
    /// The trusted host could not derive its own admission inputs for a
    /// human action; a host fault, never a rejection of the proposal.
    #[error("human action admission is unavailable")]
    ActionAdmissionUnavailable,
    /// The Timeline's recorded dependency set accepts no further Tick; the
    /// limit is permanent, so retrying the same request cannot help.
    #[error("timeline dependency set is exhausted")]
    DependencySetExhausted,
    /// The provider-neutral host authority denied the operation; the
    /// denial's family selects its public problem. Only a
    /// [`RecordedAuthorityDenial`], whose ADN1 record the store committed,
    /// can carry it.
    #[error("{0}")]
    AuthorizationDenied(RecordedAuthorityDenial),
    /// The provider-neutral host authorization boundary is unavailable.
    #[error("authorization unavailable")]
    AuthorizationUnavailable,
    /// A denial's durable evidence could not be recorded, so the Gateway
    /// fails closed without answering the denial.
    #[error("authorization evidence unavailable")]
    AuthorizationEvidenceUnavailable,
    /// This Principal, or the host, reached its denial-record bound for the
    /// current window; the denial gets no record of its own (only the
    /// window's suppression count) and is not answered as a denial.
    #[error("authorization denial limit reached")]
    DenialRecordLimitReached {
        /// Whole seconds until the current window closes, at least 1.
        retry_after_seconds: u64,
    },
    /// Consent payload did not meet its closed V1 contract.
    #[error(transparent)]
    ConsentCodec(#[from] ConsentCodecError),
    /// A host revocation must bind the sequence it is about to commit.
    #[error("consent revocation fence does not match the current Timeline position")]
    ConsentRevocationFenceMismatch,
    /// Another revocation of the same consent is already recorded.
    #[error("consent revocation already recorded")]
    ConsentRevocationAlreadyRecorded,
    /// The revocation was refused before it began, so it is not in effect.
    #[error("Revocation is not in effect; retry.")]
    ConsentRevocationNotInEffect,
    /// The production action registry could not be bound to its declared policy.
    #[error("action registry initialization failed: {0}")]
    ActionRegistry(#[from] pos_runtime::RuntimeError),
}

/// An existing, owner-only `OwnTracks` activation key loaded from disk.
///
/// The key bytes are intentionally opaque to callers. The only public way to
/// construct this value is [`Self::load`], which rejects missing, unsafe, or
/// malformed owner-key files before the ingress-capable Gateway is created.
#[derive(Clone)]
pub struct OwnTracksOwnerKey([u8; 32]);

impl OwnTracksOwnerKey {
    /// Load an existing owner-only key without creating or rotating it.
    ///
    /// # Errors
    /// Returns a bounded error when the path, permissions, file type, or key
    /// length does not satisfy the local activation policy.
    pub fn load(path: &Path) -> Result<Self, GatewayError> {
        let absolute = absolute_owner_key_path(path)?;
        validate_owner_key_ancestors(&absolute)?;
        let metadata = std::fs::symlink_metadata(&absolute)
            .map_err(|_| GatewayError::OwnTracksOwnerKeyUnavailable)?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || owner_key_is_permissive(&metadata)
        {
            return Err(GatewayError::OwnTracksOwnerKeyUnavailable);
        }
        if metadata.len() != 32 {
            return Err(GatewayError::OwnTracksOwnerKeyUnavailable);
        }
        let bytes =
            std::fs::read(absolute).map_err(|_| GatewayError::OwnTracksOwnerKeyUnavailable)?;
        let bytes = bytes
            .try_into()
            .map_err(|_| GatewayError::OwnTracksOwnerKeyUnavailable)?;
        Ok(Self(bytes))
    }
}

#[cfg(unix)]
const OWNER_KEY_PLATFORM: Result<(), GatewayError> = Ok(());
#[cfg(not(unix))]
const OWNER_KEY_PLATFORM: Result<(), GatewayError> =
    Err(GatewayError::OwnTracksOwnerKeyUnavailable);

// One item per name with an internal `cfg` split: same-name `cfg` twins
// would be paired by line in the cargo-crap baseline.
fn absolute_owner_key_path(path: &Path) -> Result<PathBuf, GatewayError> {
    OWNER_KEY_PLATFORM.and_then(|()| {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .map_err(|_| GatewayError::OwnTracksOwnerKeyUnavailable)
        }
    })
}

// Without Unix the body is const-evaluable, but the Unix body is not.
#[cfg_attr(not(unix), allow(clippy::missing_const_for_fn))]
fn validate_owner_key_ancestors(path: &Path) -> Result<(), GatewayError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let parent = path
            .parent()
            .ok_or(GatewayError::OwnTracksOwnerKeyUnavailable)?;
        for (distance, ancestor) in parent.ancestors().enumerate() {
            let metadata = std::fs::symlink_metadata(ancestor)
                .map_err(|_| GatewayError::OwnTracksOwnerKeyUnavailable)?;
            let mode = metadata.mode();
            let writable_by_group_or_other = mode & 0o022 != 0;
            let sticky = mode & 0o1000 != 0;
            if !metadata.is_dir() || (writable_by_group_or_other && (distance == 0 || !sticky)) {
                return Err(GatewayError::OwnTracksOwnerKeyUnavailable);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    OWNER_KEY_PLATFORM
}

// Without Unix the body is const-evaluable, but the Unix body is not.
#[cfg_attr(not(unix), allow(clippy::missing_const_for_fn))]
fn owner_key_is_permissive(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        metadata.mode()
    };
    #[cfg(not(unix))]
    let mode = {
        let _ = metadata;
        0o777
    };
    mode & 0o077 != 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnTracksIngressResult {
    RateLimited,
    Accepted,
    Duplicate,
    Conflict,
    Unavailable,
}

impl OwnTracksIngressResult {
    #[cfg(test)]
    pub(crate) const fn is_rate_limited(self) -> bool {
        matches!(self, Self::RateLimited)
    }
}

impl From<executor::StoreExecutorError> for GatewayError {
    fn from(error: executor::StoreExecutorError) -> Self {
        match error {
            executor::StoreExecutorError::Saturated => Self::StoreExecutorSaturated,
            executor::StoreExecutorError::Closed => Self::StoreExecutorClosed,
            executor::StoreExecutorError::DeadlineExceeded => Self::StoreExecutorDeadlineExceeded,
            executor::StoreExecutorError::Unhealthy => Self::StoreExecutorUnhealthy,
            executor::StoreExecutorError::StaleGeneration => Self::StaleEventCursor,
            executor::StoreExecutorError::Store(CoreError::ConsentAuthority(refusal)) => {
                Self::ConsentAuthority(refusal)
            }
            executor::StoreExecutorError::Store(error) => Self::Store(error),
        }
    }
}

fn action_command_error(error: executor::ActionCommandError, maximum: u64) -> GatewayError {
    match error {
        executor::ActionCommandError::Executor(error) => error.into(),
        executor::ActionCommandError::Authorization(error) => map_authorization_error(&error),
        executor::ActionCommandError::Admission(error) => human_admission_failure(error, maximum),
        executor::ActionCommandError::Unadmitted(reason) => reason.gateway_error(),
    }
}

impl executor::UnadmittedActionV1 {
    /// The Gateway error that answers the refused command.
    const fn gateway_error(self) -> GatewayError {
        match self {
            Self::LiveRowRefused => GatewayError::IncompatibleProfile,
            #[cfg(test)]
            Self::NoAdmissionPort => GatewayError::ActionAuthorizationUnavailable,
        }
    }
}

fn human_admission_failure(error: HumanActionAdmissionErrorV1, maximum: u64) -> GatewayError {
    match error {
        HumanActionAdmissionErrorV1::Submission(error) => error.into(),
        HumanActionAdmissionErrorV1::IdempotencyConflict => GatewayError::IngressConflict,
        HumanActionAdmissionErrorV1::NotAdmitted(outcome) => {
            action_not_admitted_error(&outcome, maximum)
        }
        HumanActionAdmissionErrorV1::Contract(_) => GatewayError::ActionRejected(
            ActionRejected::DomainValidationFailed("approved action is not admissible".to_owned()),
        ),
        HumanActionAdmissionErrorV1::HostContract(_) => GatewayError::ActionAdmissionUnavailable,
        HumanActionAdmissionErrorV1::DependencyDeclaration(error) => {
            dependency_declaration_error(error)
        }
        HumanActionAdmissionErrorV1::Store(error) => GatewayError::Store(error),
    }
}

const fn dependency_declaration_error(error: FactualDependencyErrorV1) -> GatewayError {
    match error {
        FactualDependencyErrorV1::SetExhausted => GatewayError::DependencySetExhausted,
        FactualDependencyErrorV1::UndeclarableInput
        | FactualDependencyErrorV1::UnresolvedInput
        | FactualDependencyErrorV1::ClassRuleViolation
        | FactualDependencyErrorV1::Record(_)
        | FactualDependencyErrorV1::Segment(_) => GatewayError::ActionAdmissionUnavailable,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NotAdmitted {
    PolicyUnavailable = 0,
    LimitReached = 1,
    HostFault = 2,
    SetExhausted = 3,
    Stale = 4,
    ModeBindingStale = 5,
    Rejected = 6,
}

impl NotAdmitted {
    const COUNT: usize = Self::Rejected as usize + 1;
}

const NOT_ADMITTED_FAMILIES: [NotAdmitted; pos_core::PipelineOutcomeKindV1::COUNT] = [
    NotAdmitted::Rejected,
    NotAdmitted::Stale,
    NotAdmitted::HostFault,
    NotAdmitted::HostFault,
    NotAdmitted::PolicyUnavailable,
    NotAdmitted::LimitReached,
    NotAdmitted::Rejected,
    NotAdmitted::Rejected,
    NotAdmitted::Stale,
    NotAdmitted::Stale,
    NotAdmitted::Rejected,
    NotAdmitted::Rejected,
    NotAdmitted::HostFault,
    NotAdmitted::SetExhausted,
    NotAdmitted::ModeBindingStale,
];

const _: () = assert!(NOT_ADMITTED_FAMILIES.len() == pos_core::PipelineOutcomeKindV1::COUNT);

fn not_admitted_family(outcome: &PipelineOutcomeV1) -> NotAdmitted {
    family_of_kind(outcome.kind())
}

fn family_of_kind(kind: pos_core::PipelineOutcomeKindV1) -> NotAdmitted {
    NOT_ADMITTED_FAMILIES
        .get(kind as usize)
        .copied()
        .unwrap_or(NotAdmitted::HostFault)
}

fn action_not_admitted_error(outcome: &PipelineOutcomeV1, maximum: u64) -> GatewayError {
    not_admitted_error(not_admitted_family(outcome), maximum)
}

const NOT_ADMITTED_ERRORS: [fn(u64) -> GatewayError; NotAdmitted::COUNT] = [
    |_| GatewayError::AuthorizationUnavailable,
    |maximum| GatewayError::EventLimitReached { maximum },
    |_| GatewayError::ActionAdmissionUnavailable,
    |_| GatewayError::DependencySetExhausted,
    |_| GatewayError::ActionObservationStale,
    |_| GatewayError::Store(CoreError::ModeBindingStale),
    |_| {
        GatewayError::ActionRejected(ActionRejected::DomainValidationFailed(
            "action was not admitted".to_owned(),
        ))
    },
];

const _: () = assert!(NOT_ADMITTED_ERRORS.len() == NotAdmitted::COUNT);

const fn admission_unavailable(_maximum: u64) -> GatewayError {
    GatewayError::ActionAdmissionUnavailable
}

fn not_admitted_error(family: NotAdmitted, maximum: u64) -> GatewayError {
    NOT_ADMITTED_ERRORS
        .get(family as usize)
        .copied()
        .unwrap_or(admission_unavailable)(maximum)
}

impl From<ActionSubmissionError> for GatewayError {
    fn from(error: ActionSubmissionError) -> Self {
        match error {
            ActionSubmissionError::Rejected { origin, reason } => {
                Self::ActionRejectedBy { origin, reason }
            }
            ActionSubmissionError::ErasureOperationUnavailable => {
                CoreError::ErasureContainmentUnavailable.into()
            }
            ActionSubmissionError::ErasureContainment(error) => {
                pos_core::store::erasure_containment_error(error).into()
            }
        }
    }
}

fn accepted_event_coordinates(
    outcome: &GeoLocationAdmissionOutcome,
) -> Result<(EventId, Seq), GatewayError> {
    checked_event_coordinates(outcome.event_id(), outcome.event_seq())
}

fn checked_event_coordinates(
    event_id: Option<EventId>,
    seq: Option<Seq>,
) -> Result<(EventId, Seq), GatewayError> {
    let event_id = event_id.ok_or_else(|| {
        GatewayError::Store(CoreError::Storage(
            "accepted geographic admission is missing its Event ID".to_owned(),
        ))
    })?;
    let seq = seq.ok_or_else(|| {
        GatewayError::Store(CoreError::Storage(
            "accepted geographic admission is missing its Event sequence".to_owned(),
        ))
    })?;
    Ok((event_id, seq))
}

impl Gateway {
    #[cfg(test)]
    fn bind_test_erasure_gate(store: &mut dyn EventStore) -> Arc<ErasureContainmentGateV1> {
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        drop(store.bind_erasure_gate(Arc::clone(&gate)));
        gate
    }

    async fn enqueue_consent_cleanup(&self, scope: AppendDedupScope) {
        let mut pending = self.pending_consent_cleanup.lock().await;
        if !pending.contains(&scope) {
            pending.push(scope);
        }
    }

    async fn run_pending_consent_cleanup_worker(&self) {
        loop {
            match self.process_pending_consent_cleanup().await {
                Ok(Some(_)) => {
                    tokio::task::yield_now().await;
                }
                Ok(None) => break,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        CONSENT_DEDUP_CLEANUP_RETRY_DELAY_MILLIS,
                    ))
                    .await;
                }
            }
        }
    }

    fn schedule_pending_consent_cleanup(&self) {
        let gateway = self.clone();
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                gateway.run_pending_consent_cleanup_worker().await;
            });
        } else {
            drop(
                std::thread::Builder::new()
                    .name("piglor-consent-cleanup".to_owned())
                    .spawn(move || {
                        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        else {
                            return;
                        };
                        runtime.block_on(gateway.run_pending_consent_cleanup_worker());
                    }),
            );
        }
    }

    #[cfg(test)]
    const fn schedule_startup_consent_cleanup(self) -> Self {
        self
    }

    #[cfg(not(test))]
    fn schedule_startup_consent_cleanup(self) -> Self {
        self.schedule_pending_consent_cleanup();
        self
    }

    /// Run one bounded consent-revocation cleanup pass.
    ///
    /// The Gateway schedules this method after a revocation when a continuation
    /// is required. Hosts may also call it from their maintenance scheduler;
    /// each invocation removes at most the adapter batch limit.
    ///
    /// # Errors
    /// Returns the underlying bounded store error. A failed scope remains
    /// queued for the scheduler's persistent retry loop or a later maintenance
    /// invocation.
    pub async fn process_pending_consent_cleanup(
        &self,
    ) -> Result<Option<PurgeOutcome>, GatewayError> {
        let queued_scope = self.pending_consent_cleanup.lock().await.pop();
        let scope = match queued_scope {
            Some(scope) => Some(scope),
            None => self
                .store
                .pending_append_identity_cleanup()
                .await
                .map_err(GatewayError::from)?,
        };
        let Some(scope) = scope else {
            return Ok(None);
        };
        match self
            .store
            .remove_append_identities_bounded(scope, CONSENT_DEDUP_CLEANUP_BATCH)
            .await
        {
            Ok(outcome) => {
                if outcome.more_may_remain {
                    self.enqueue_consent_cleanup(scope).await;
                }
                Ok(Some(outcome))
            }
            Err(error) => {
                self.enqueue_consent_cleanup(scope).await;
                Err(error.into())
            }
        }
    }

    async fn lock_consent_timeline(
        &self,
        timeline: TimelineId,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let mut hasher = DefaultHasher::new();
        timeline.hash(&mut hasher);
        let stripe =
            usize::try_from(hasher.finish() % CONSENT_LOCK_STRIPES_U64).unwrap_or_default();
        let lock = Arc::clone(&self.consent_history_locks[stripe]);
        lock.lock_owned().await
    }

    async fn lock_consent_append(
        &self,
        timeline_id: &str,
    ) -> Result<
        (
            TimelineId,
            tokio::sync::OwnedMutexGuard<()>,
            pos_core::ConsentAppendPermit,
        ),
        GatewayError,
    > {
        let timeline = parse_timeline_id(timeline_id)?;
        let guard = self.lock_consent_timeline(timeline).await;
        let permit = self.consent_authority.serving_append_permit()?;
        Ok((timeline, guard, permit))
    }

    fn revocation_reservation_refusal(error: &pos_core::ConsentError) -> GatewayError {
        match error {
            pos_core::ConsentError::Revoked => GatewayError::ConsentRevocationAlreadyRecorded,
            other => GatewayError::Store(CoreError::Storage(other.to_string())),
        }
    }

    fn revocation_append_failure(&self, error: executor::StoreExecutorError) -> GatewayError {
        match error {
            executor::StoreExecutorError::Store(CoreError::Storage(message))
                if message == "consent revocation fence mismatch" =>
            {
                GatewayError::ConsentRevocationFenceMismatch
            }
            executor::StoreExecutorError::Store(CoreError::Storage(message))
                if message == executor::CONSENT_REVOCATION_ALREADY_RECORDED =>
            {
                GatewayError::ConsentRevocationAlreadyRecorded
            }
            other => self.fence_consent_append_failure(other),
        }
    }

    fn revocation_failure(&self, error: executor::StoreExecutorError) -> GatewayError {
        match error {
            executor::StoreExecutorError::Store(
                CoreError::StoreBusy | CoreError::ErasureContainmentUnavailable,
            ) => GatewayError::ConsentRevocationNotInEffect,
            other => self.revocation_append_failure(other),
        }
    }

    /// Map a failed consent append, quarantining the authority when the
    /// store's lease fence refused it.
    fn fence_consent_append_failure(&self, error: executor::StoreExecutorError) -> GatewayError {
        let error = GatewayError::from(error);
        if matches!(
            error,
            GatewayError::ConsentAuthority(pos_core::ConsentAuthorityErrorV1::LeaseFenced)
        ) {
            self.consent_authority
                .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        }
        error
    }

    #[cfg(test)]
    async fn restore_consent_history_locked(
        &self,
        timeline: TimelineId,
    ) -> Result<(), GatewayError> {
        self.restore_catch_up(timeline).await.map(|_| ())
    }

    async fn restore_consent_history_for_revocation(
        &self,
        timeline: TimelineId,
    ) -> Result<(), GatewayError> {
        self.restore_catch_up(timeline)
            .await?
            .ok_or(GatewayError::Store(CoreError::ErasureAccessFrozen))
    }

    /// Restore the history of `timeline`, or `None` when it is frozen and
    /// nothing is restored.
    async fn restore_catch_up(&self, timeline: TimelineId) -> Result<Option<()>, GatewayError> {
        let catch_up = self.read_serving_consent_history(timeline).await?;
        catch_up.map_or_else(
            || self.fence_frozen_timeline(timeline).map(|()| None),
            |items| self.restore_history_items(timeline, &items).map(Some),
        )
    }

    /// Fence every grant held in memory for a Timeline found frozen.
    fn fence_frozen_timeline(&self, timeline: TimelineId) -> Result<(), GatewayError> {
        pos_core::ConsentGate::fence_timeline_at(&self.consent_authority, timeline, 0)
            .map_err(GatewayError::from)
    }

    async fn read_serving_consent_history(
        &self,
        timeline: TimelineId,
    ) -> Result<executor::consent_history::ConsentCatchUp, GatewayError> {
        self.consent_authority.require_serving()?;
        let bounds = EventReadBounds::new(
            MAX_EVENT_PAYLOAD_BYTES,
            MAX_EVENT_TYPE_BYTES,
            MAX_FORK_DEPTH,
            usize::try_from(MAX_EVENTS_PER_TIMELINE).unwrap_or(usize::MAX),
        );
        let read = self
            .store
            .read_fenced_consent_catch_up(timeline, bounds, self.consent_authority.clone())
            .await;
        self.quarantine_on_frozen_refusal(&read);
        read.map_err(|error| self.fence_consent_append_failure(error))
    }

    fn quarantine_on_frozen_refusal(
        &self,
        read: &Result<executor::consent_history::ConsentCatchUp, executor::StoreExecutorError>,
    ) {
        if matches!(
            read,
            Err(executor::StoreExecutorError::Store(
                CoreError::ErasureAccessFrozen
            ))
        ) {
            self.consent_authority
                .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        }
    }

    fn restore_history_items(
        &self,
        timeline: TimelineId,
        items: &[consent_read::ConsentHistoryItem],
    ) -> Result<(), GatewayError> {
        let entries = consent_read::history_entries(items)?;
        self.consent_authority
            .restore_from_history_entries(timeline, &entries)
            .map_err(GatewayError::ConsentCodec)
    }

    #[cfg(test)]
    pub(crate) fn record_grant_for_test(
        &self,
        timeline: TimelineId,
        policy: &pos_core::ConsentGrantPolicyV1,
    ) -> ConsentCapabilityToken {
        self.consent_authority
            .record_grant_on_timeline(timeline, policy)
    }

    fn from_host_components(
        store: executor::StoreExecutor,
        bus: broadcast::Sender<EventNotice>,
        limits: GatewayLimits,
        owntracks_enabled: bool,
        action_registry: Result<Arc<PluginRegistry>, pos_runtime::RuntimeError>,
        consent_authority: ConsentAuthority,
        protection: GatewayProtection,
    ) -> Result<Self, GatewayError> {
        let action_registry = action_registry.map_err(GatewayError::ActionRegistry)?;
        let (authorization, authorization_required) = protection.into_parts();
        Ok(Self {
            store,
            bus,
            limits,
            owntracks_enabled,
            action_registry,
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization,
            authorization_required,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup())
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn new(store: Box<dyn EventStore>) -> Self {
        let mut store = store;
        let gate = Self::bind_test_erasure_gate(store.as_mut());
        let (bus, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_consent_authority(
                store,
                serving_permit(&consent_authority),
            ),
            bus,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                Some(consent_authority.clone()),
                gate,
            ),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup()
    }

    #[cfg(test)]
    pub(crate) fn new_with_erasure_gate(
        mut store: Box<dyn EventStore>,
        gate: Arc<ErasureContainmentGateV1>,
    ) -> Result<Self, GatewayError> {
        store.bind_erasure_gate(Arc::clone(&gate))?;
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self::from_host_components(
            executor::StoreExecutor::new_with_consent_authority(
                store,
                serving_permit(&consent_authority),
            ),
            broadcast::channel(EVENT_BUS_CAPACITY).0,
            GatewayLimits::LOCAL_DEFAULT,
            false,
            fixture_action_registry_builder(std::iter::empty(), Some(consent_authority.clone()))
                .map(|mut registry| {
                    registry.bind_erasure_gate(gate);
                    Arc::new(registry)
                }),
            consent_authority,
            GatewayProtection::Unprotected,
        )
    }

    /// Construct an unprotected Gateway for an in-process test harness.
    ///
    /// Every operation is served without a Principal decision. The
    /// gateway-client-conformance adapter and non-interference harnesses use
    /// it for their open composition. The Gateway's production binaries
    /// compose [`local_principal::local_gateway`] instead.
    ///
    /// Its command and shutdown deadlines are longer than a production Gateway's.
    ///
    /// # Errors
    /// Returns a store error if the recovered host cannot be bound.
    #[doc(hidden)]
    pub fn unprotected_for_harness(host: ErasureExecutionHostV1) -> Result<Self, GatewayError> {
        Self::with_empty_registry(
            host,
            GatewayProtection::Unprotected,
            executor::StoreExecutor::new_with_harness_host,
        )
    }

    pub(crate) fn new_with_erasure_host(
        host: ErasureExecutionHostV1,
        authorization: Option<GatewayAuthorization>,
    ) -> Result<Self, GatewayError> {
        Self::with_empty_registry(
            host,
            GatewayProtection::Required(authorization.map(Arc::new)),
            executor::StoreExecutor::new_with_erasure_host,
        )
    }

    fn with_empty_registry(
        mut host: ErasureExecutionHostV1,
        protection: GatewayProtection,
        executor: fn(
            ErasureExecutionHostV1,
            pos_core::ConsentAppendPermit,
        ) -> Result<executor::StoreExecutor, CoreError>,
    ) -> Result<Self, GatewayError> {
        let gate = host.containment_gate();
        let (consent_authority, permit) = fenced_consent_authority(&mut host);
        let store = executor(host, permit)?;
        Self::from_host_components(
            store,
            broadcast::channel(EVENT_BUS_CAPACITY).0,
            GatewayLimits::LOCAL_DEFAULT,
            false,
            Ok(Arc::new(gateway_empty_action_registry(
                consent_authority.clone(),
                gate,
            ))),
            consent_authority,
            protection,
        )
    }

    /// Construct an action-capable Gateway over one recovered erasure host,
    /// for tests only: it installs no execution profile, and neither its
    /// registration nor any request is checked against the trust policy.
    ///
    /// The host remains the exclusive owner of the [`pos_core::store::EventStore`]; the action
    /// registry receives only the same read-only containment gate used by the
    /// host command stream. Provider authentication and Gateway authorization
    /// therefore cannot enable a proposed action outside host containment.
    ///
    /// The bound execution mode `mode` selects the registration profile and
    /// enters every admission's execution-profile security revision.
    ///
    /// The reviewed Gateway entry registers only where `registration` allows
    /// it, and the host table alone then decides. A refused registration
    /// leaves the action registry empty and [`Self::registration_active`]
    /// false; it does not fail the composition.
    ///
    /// # Errors
    /// Returns [`CoreError::ModeBindingStale`] when the host's store is not
    /// bound to `mode`, [`GatewayError::AuthorizationUnavailable`] when `mode`
    /// refuses `authorization`, or a store error if the recovered host cannot
    /// be bound.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_erasure_host_and_authorization(
        host: ErasureExecutionHostV1,
        bodies: impl IntoIterator<Item = EntityId>,
        authorization: GatewayAuthorization,
        mode: &mode_profile::GatewayModeBindingV1,
        registration: PositiveRegistrationV1,
    ) -> Result<Self, GatewayError> {
        let gate = host.containment_gate();
        let empty_gate = Arc::clone(&gate);
        Self::authorized_with_registry(host, authorization, mode, |consent_authority| {
            Ok(gateway_empty_action_registry(consent_authority, empty_gate))
        })
        .map(|gateway| {
            let permit = registration.permit();
            gateway.with_launch_registration(permit, bodies, mode.registration_profile_id(), gate)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    fn authorized_with_registry(
        mut host: ErasureExecutionHostV1,
        authorization: GatewayAuthorization,
        mode: &mode_profile::GatewayModeBindingV1,
        registry: impl FnOnce(ConsentAuthority) -> Result<PluginRegistry, pos_runtime::RuntimeError>,
    ) -> Result<Self, GatewayError> {
        let gate = host.containment_gate();
        let (consent_authority, permit) = fenced_consent_authority(&mut host);
        let (store, authorization) = mode
            .bind_host_authorization(&mut host, authorization)
            .and_then(|authorization| {
                executor::StoreExecutor::new_with_erasure_host(host, permit)
                    .map(|store| (store, authorization))
                    .map_err(GatewayError::Store)
            })?;
        Self::from_host_components(
            store,
            broadcast::channel(EVENT_BUS_CAPACITY).0,
            GatewayLimits::LOCAL_DEFAULT,
            false,
            bind_action_registry_erasure_gate(registry(consent_authority.clone()), gate),
            consent_authority,
            GatewayProtection::Required(Some(Arc::new(authorization))),
        )
    }

    pub(crate) fn new_with_owntracks_erasure_host(
        mut host: ErasureExecutionHostV1,
        owner_key: &OwnTracksOwnerKey,
        authorization: Option<GatewayAuthorization>,
    ) -> Result<Self, GatewayError> {
        let gate = host.containment_gate();
        let (consent_authority, permit) = fenced_consent_authority(&mut host);
        let store =
            executor::StoreExecutor::new_with_owntracks_erasure_host(host, owner_key.0, permit)?;
        Self::from_host_components(
            store,
            broadcast::channel(EVENT_BUS_CAPACITY).0,
            GatewayLimits::LOCAL_DEFAULT,
            true,
            Ok(Arc::new(gateway_empty_action_registry(
                consent_authority.clone(),
                gate,
            ))),
            consent_authority,
            GatewayProtection::Required(authorization.map(Arc::new)),
        )
    }

    pub(crate) fn new_with_fork_admission_erasure_host(
        mut host: ErasureExecutionHostV1,
        owntracks_owner_key: Option<&OwnTracksOwnerKey>,
        slot: executor::ForkAdmissionSlotV1,
        authorization: Option<GatewayAuthorization>,
    ) -> Result<(Self, executor::ForkAdmissionSubmitterV1), GatewayError> {
        let gate = host.containment_gate();
        let (consent_authority, permit) = fenced_consent_authority(&mut host);
        let (store, submitter) = executor::StoreExecutor::new_with_fork_admission_host(
            host,
            owntracks_owner_key.map(|key| key.0),
            permit,
            slot,
        )?;
        let gateway = Self::from_host_components(
            store,
            broadcast::channel(EVENT_BUS_CAPACITY).0,
            GatewayLimits::LOCAL_DEFAULT,
            owntracks_owner_key.is_some(),
            Ok(Arc::new(gateway_empty_action_registry(
                consent_authority.clone(),
                gate,
            ))),
            consent_authority,
            GatewayProtection::Required(authorization.map(Arc::new)),
        )?;
        Ok((gateway, submitter))
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn new_with_world_bodies(
        store: Box<dyn EventStore>,
        bodies: impl IntoIterator<Item = EntityId>,
    ) -> Self {
        let mut store = store;
        let gate = Self::bind_test_erasure_gate(store.as_mut());
        let (bus, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_consent_authority(
                store,
                serving_permit(&consent_authority),
            ),
            bus,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                bodies,
                Some(consent_authority.clone()),
                gate,
            ),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn new_with_world_bodies_and_authorization(
        store: Box<dyn EventStore>,
        bodies: impl IntoIterator<Item = EntityId>,
        authorization: GatewayAuthorization,
    ) -> Self {
        #[cfg(test)]
        let mut store = store;
        #[cfg(test)]
        let test_gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        #[cfg(test)]
        drop(store.bind_erasure_gate(Arc::clone(&test_gate)));
        let (bus, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        #[cfg(test)]
        let action_registry = gateway_action_registry_with_authority_and_erasure_gate(
            bodies,
            Some(consent_authority.clone()),
            test_gate,
        );
        #[cfg(not(test))]
        let action_registry =
            gateway_action_registry_with_authority(bodies, Some(consent_authority.clone()));
        Self {
            store: executor::StoreExecutor::new_with_consent_authority(
                store,
                serving_permit(&consent_authority),
            ),
            bus,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            action_registry,
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: Some(Arc::new(test_local_authorization(authorization))),
            authorization_required: true,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn new_with_geo_location_admission<S>(store: S) -> Self
    where
        S: EventStore + GeoLocationAdmissionStore + 'static,
    {
        let mut store = store;
        let gate = Self::bind_test_erasure_gate(&mut store);
        let (bus, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_geo_location_admission(
                store,
                serving_permit(&consent_authority),
            ),
            bus,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                Some(consent_authority.clone()),
                gate,
            ),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn new_with_owntracks_ingress(
        store: pos_store::sqlite::SqliteStore,
        owner_key: &OwnTracksOwnerKey,
    ) -> Self {
        let mut store = store;
        let gate = Self::bind_test_erasure_gate(&mut store);
        let (bus, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_owntracks_ingress(
                store,
                owner_key.0,
                serving_permit(&consent_authority),
            ),
            bus,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: true,
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                Some(consent_authority.clone()),
                gate,
            ),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup()
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn new_with_owntracks_ingress_and_erasure_gate(
        mut store: pos_store::sqlite::SqliteStore,
        owner_key: &OwnTracksOwnerKey,
        gate: Arc<ErasureContainmentGateV1>,
    ) -> Result<Self, GatewayError> {
        store.bind_erasure_gate(Arc::clone(&gate))?;
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Ok(Self {
            store: executor::StoreExecutor::new_with_owntracks_ingress(
                store,
                owner_key.0,
                serving_permit(&consent_authority),
            ),
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: true,
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                Some(consent_authority.clone()),
                gate,
            ),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup())
    }

    #[cfg(test)]
    pub(crate) fn new_with_owntracks_ingress_for_test<S>(store: S, owner_key: [u8; 32]) -> Self
    where
        S: EventStore + GeoLocationAdmissionStore + pos_core::OwnTracksIngressStore + 'static,
    {
        let mut store = store;
        let gate = Self::bind_test_erasure_gate(&mut store);
        let (bus, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_owntracks_ingress(
                store,
                owner_key,
                serving_permit(&consent_authority),
            ),
            bus,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: true,
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                Some(consent_authority.clone()),
                gate,
            ),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
        .schedule_startup_consent_cleanup()
    }

    async fn admit_geo_location_from_core(
        &self,
        request: GeoLocationAdmissionRequestV1,
    ) -> Result<GeoLocationAdmissionOutcome, GatewayError> {
        let timeline = request.timeline();
        let entity = request.entity();
        let outcome = self.store.admit_geo_location(request).await?;
        if outcome.is_accepted() {
            let (event_id, seq) = accepted_event_coordinates(&outcome)?;
            self.publish_geographic_notice(timeline, event_id, entity, seq);
        }
        Ok(outcome)
    }

    /// Admit one geographic request after applying the host consent fence.
    ///
    /// A location about anyone but the Timeline's owner, then one on a frozen
    /// Timeline, is refused before consent is read.
    ///
    /// The host reads the authoritative logical head while holding the same
    /// per-Timeline lock used by grant and revocation writes. The token is
    /// checked against that head and the grant's geographic resolution floor
    /// before the dedicated geographic store capability is invoked.
    ///
    /// # Errors
    /// Returns [`GatewayError::Consent`] when the capability is stale,
    /// expired, or does not cover the requested resolution.
    pub async fn admit_geo_location_with_consent(
        &self,
        request: GeoLocationAdmissionRequestV1,
        token: &ConsentCapabilityToken,
        now_secs: u64,
    ) -> Result<GeoLocationAdmissionOutcome, GatewayError> {
        let consent_timeline_guard = self.lock_consent_timeline(request.timeline()).await;
        let timeline_head = self
            .person_writer_head(request.timeline(), request.entity())
            .await?;
        self.consent_authority.validate_on_timeline(
            request.timeline(),
            token,
            timeline_head.as_u64(),
            now_secs,
        )?;
        token.authorize_event_type(&Kind::new("geo.location"))?;
        token.authorize_geo_resolution(pos_core::GEO_LOCATION_V1_RESOLUTION)?;
        let admission = self.admit_geo_location_from_core(request).await;
        drop(consent_timeline_guard);
        admission
    }

    pub(crate) async fn admit_owntracks_ingress(
        &self,
        basic_handle: [u8; 32],
        basic_secret: [u8; 32],
        payload: CanonicalBytes,
    ) -> Result<OwnTracksIngressResult, GatewayError> {
        let prepared = self
            .store
            .prepare_owntracks_ingress(basic_handle, basic_secret, payload)
            .await?;
        let executor::PreparedOwnTracksIngressOutcome::Prepared(prepared) = prepared else {
            return Ok(OwnTracksIngressResult::RateLimited);
        };
        let request = (*prepared).into_admission_request();
        let timeline = request.timeline();
        let entity = request.entity();
        let _consent_timeline_guard = self.lock_consent_timeline(timeline).await;
        let timeline_head = self.person_writer_head(timeline, entity).await?;
        self.consent_authority
            .validate_location_subject_on_timeline(timeline, entity, timeline_head.as_u64(), 0)?;
        let admitting = self.store.admit_geo_location(request);
        let admission = self.telemetry.commit(admitting).await?;
        let result = classify_owntracks_admission(&admission)?;
        if matches!(result, OwnTracksIngressResult::Accepted) {
            let (event_id, seq) = accepted_event_coordinates(&admission)?;
            self.publish_geographic_notice(timeline, event_id, entity, seq);
        }
        Ok(result)
    }

    /// Subscribe to event notices published by this Gateway.
    ///
    /// Slow subscribers can see [`broadcast::error::RecvError::Lagged`]; resync via
    /// the bounded HTTP poll — the store is authoritative.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<EventNotice> {
        self.bus.subscribe()
    }

    /// Report whether the supervised `StoreExecutor` is open and ready to accept commands.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.store.is_ready()
    }

    /// Return the payload-free erasure recovery status owned by the Gateway's
    /// store executor. This status remains readable while individual
    /// protected operations are denied by containment.
    ///
    /// # Errors
    /// Returns a typed executor lifecycle error when the store worker is
    /// closed, unhealthy, saturated, or the bounded command deadline expires.
    pub async fn erasure_status(&self) -> Result<ErasureHostStatusV1, GatewayError> {
        self.store.erasure_status().await.map_err(Into::into)
    }

    /// Return whether this Gateway protects its operations: it has a
    /// provider-neutral host authorizer, or its composition requires one and
    /// fails closed without it.
    #[must_use]
    pub const fn has_authorization(&self) -> bool {
        self.authorization_required
    }

    pub(crate) const fn is_unprovisioned(&self) -> bool {
        self.authorization_required && self.authorization.is_none()
    }

    /// Drain queued store commands and join the dedicated worker.
    ///
    /// # Errors
    /// Returns a typed executor lifecycle error when the worker cannot drain,
    /// join, or complete within its bounded shutdown deadline.
    pub async fn shutdown(&self) -> Result<(), GatewayError> {
        self.wait_for_admitted_operations().await;
        self.flush_denial_markers_before_shutdown().await;
        self.store.shutdown().await.map_err(Into::into)
    }

    /// Run one bounded deduplication-maintenance pass.
    ///
    /// The server lifecycle supervisor owns scheduling and readiness; this
    /// method only submits a bounded command to the `StoreExecutor`.
    ///
    /// # Errors
    /// Returns [`GatewayError::Store`] when the bounded maintenance pass fails.
    pub async fn purge_expired_ingress_identities(
        &self,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, GatewayError> {
        Ok(self.store.purge(limit).await?)
    }

    /// Purge one bounded batch of expired human action admission receipts.
    ///
    /// An unexpired receipt stays retained so an exact retry recovers it;
    /// committed Events are never removed.
    ///
    /// # Errors
    /// Returns a store error when the host-owned admission store is
    /// unavailable or the purge fails.
    pub async fn purge_expired_action_receipts(
        &self,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, GatewayError> {
        self.store
            .purge_expired_action_receipts(limit)
            .await
            .map_err(GatewayError::from)
    }

    /// Create a root Timeline, owned by `owner` when one is given.
    ///
    /// The store keeps one fixed name for every Timeline a client creates, so
    /// a name is never stored; the returned Timeline carries `name`.
    ///
    /// The owner is recorded at creation. It is only ever the
    /// actor a decision admitted ([`operation::AdmittedActorV1`]): a
    /// protected composition passes it, and an unprotected one creates an
    /// unowned root. Forks, imported child
    /// Timelines and the host Timelines (the Consent Timeline, the
    /// authority Timeline and the Erasure Host Timeline) do not consume the
    /// root-Timeline ceiling.
    ///
    /// # Errors
    /// Returns [`GatewayError::NoResidentKeys`] on a database without a
    /// person key service, and [`GatewayError::Store`] on backend failure.
    pub async fn create_timeline(
        &self,
        name: &str,
        owner: Option<operation::AdmittedActorV1>,
    ) -> Result<Timeline, GatewayError> {
        let owner = owner.map(operation::AdmittedActorV1::entity_id);
        Box::pin(self.admit_person_root(owner)).await?;
        let created = self.store.create(CLIENT_TIMELINE_NAME.to_owned(), owner);
        let mut timeline = self.telemetry.commit(created).await?;
        timeline.meta.name = Some(name.to_owned());
        Ok(timeline)
    }

    /// [`Self::admit_root`] on a database that takes what a person writes.
    async fn admit_person_root(&self, owner: Option<EntityId>) -> Result<(), GatewayError> {
        self.require_person_data()?;
        self.admit_root(owner).await
    }

    /// Refuse a root past the ceiling, and give its owner a key before the
    /// Timeline is created.
    async fn admit_root(&self, owner: Option<EntityId>) -> Result<(), GatewayError> {
        let root_count = self.store.root_count(self.limits.max_timelines).await?;
        if root_count >= self.limits.max_timelines {
            return Err(GatewayError::TimelineLimitReached {
                maximum: self.limits.max_timelines,
            });
        }
        if let Some(person) = owner {
            self.assign_person_key(person).await?;
        }
        Ok(())
    }

    /// The head that a location of `subject` on `timeline` is written after,
    /// on a database that takes it.
    async fn person_writer_head(
        &self,
        timeline: TimelineId,
        subject: EntityId,
    ) -> Result<Seq, GatewayError> {
        self.require_person_data()?;
        Ok(self.store.location_writer_head(timeline, subject).await?)
    }

    /// Refuse a request that stores what a person wrote on a database that
    /// holds no key for it, before anything is looked up or stored.
    pub(crate) fn require_person_data(&self) -> Result<(), GatewayError> {
        if self.store.person_data_support() == PersonDataSupportV1::Refused {
            Err(GatewayError::NoResidentKeys)
        } else {
            Ok(())
        }
    }

    /// [`Self::require_person_data`], then refuse a client's write to a
    /// Timeline without an owner: nothing would seal it on disk.
    async fn require_client_write(&self, timeline: TimelineId) -> Result<(), GatewayError> {
        self.require_person_data()?;
        let sealed = self.store.person_data_support() == PersonDataSupportV1::Sealed;
        if !(sealed && self.authorization_required) {
            return Ok(());
        }
        if self.store.records_no_owner(timeline).await? {
            Err(GatewayError::ResourceUnavailable)
        } else {
            Ok(())
        }
    }

    /// Give `person` a key before the first write of theirs that needs one,
    /// such as creating a Timeline that they own. Answers whether this Gateway
    /// holds resident keys; one without them has none to give.
    ///
    /// # Errors
    /// Returns [`GatewayError::PersonKeyUnavailable`] while no key can be
    /// given.
    pub(crate) async fn assign_person_key(&self, person: EntityId) -> Result<bool, GatewayError> {
        #[cfg(target_os = "linux")]
        {
            use resident_service::ResidentPersonKeyErrorV1 as KeyError;
            match self.resident_person_key(person).await {
                Ok(_) => Ok(true),
                Err(KeyError::NoKeyFile) => Ok(false),
                Err(KeyError::Unavailable) => Err(GatewayError::PersonKeyUnavailable),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Only Linux holds resident keys.
            let _ = (self, person);
            Ok(false)
        }
    }

    pub(crate) fn host_timelines(&self) -> host_timelines::HostTimelinesV1 {
        self.store.host_timelines()
    }

    fn client_timeline(&self, timeline: TimelineId) -> Result<TimelineId, GatewayError> {
        if self.hidden_from_clients(timeline) {
            Err(GatewayError::ResourceUnavailable)
        } else {
            Ok(timeline)
        }
    }

    /// `timeline` when a listing may name it: any Timeline a client route may
    /// name, and the one counterfactual Fork `admitted` for the caller.
    fn listable_timeline(
        &self,
        timeline: TimelineId,
        admitted: Option<TimelineId>,
    ) -> Result<TimelineId, GatewayError> {
        if admitted == Some(timeline) {
            Ok(timeline)
        } else {
            self.client_timeline(timeline)
        }
    }

    /// Whether no client route may name `timeline`.
    fn hidden_from_clients(&self, timeline: TimelineId) -> bool {
        #[cfg(target_os = "linux")]
        let counterfactual = self
            .counterfactual
            .hides(timeline, self.authorization.as_deref());
        // No counterfactual Timeline exists without the executor.
        #[cfg(not(target_os = "linux"))]
        let counterfactual = {
            let counterfactual_service::CounterfactualStateV1 = self.counterfactual;
            false
        };
        counterfactual || self.host_timelines().contains(timeline)
    }

    /// Append one Gateway-owned consent revocation at its durable fence.
    ///
    /// The executor atomically verifies that the supplied fence matches the
    /// logical sequence committed by this revocation. A Gateway with an
    /// authorizer commits it under the exclusive authority fence, taken
    /// before the executor command, and recomposes the pinned consents
    /// before releasing it. The committed Event is returned even when the
    /// recomposition fails: a stale pin fails closed on the next decision.
    ///
    /// The fence waits for every admitted operation, so a caller must not
    /// hold an admitted operation permit while calling this: it would wait
    /// forever on its own fence.
    ///
    /// # Errors
    /// Returns a closed Timeline, fence, or bounded append error.
    pub async fn issue_consent_revocation(
        &self,
        timeline_id: &str,
        revocation: ConsentRevokedV1,
    ) -> Result<Event, GatewayError> {
        let _fence = self.exclusive_authority_fence().await;
        let result = self.revoke_and_recompose(timeline_id, revocation).await;
        result
    }

    /// Commit the revocation, then recompose the pinned consents; a failed
    /// recomposition does not hide the committed Event.
    async fn revoke_and_recompose(
        &self,
        timeline_id: &str,
        revocation: ConsentRevokedV1,
    ) -> Result<Event, GatewayError> {
        let event = self
            .issue_keyed_consent_revocation(timeline_id, revocation, None)
            .await?;
        self.recompose_pinned_consents().await.ok();
        Ok(event)
    }

    /// The exclusive authority fence of the authorizer, when there is one.
    ///
    /// It is never taken inside a store executor command, an erasure-host
    /// call or a store transaction.
    async fn exclusive_authority_fence(&self) -> Option<authorization::ExclusiveFence> {
        match &self.authorization {
            Some(authorization) => Some(authorization.exclusive_fence().await),
            None => None,
        }
    }

    /// Bring the pinned consents current with the store while the caller
    /// holds the exclusive authority fence.
    async fn recompose_pinned_consents(&self) -> Result<(), GatewayError> {
        match &self.authorization {
            Some(authorization) => self.current_consents(authorization).await.map(|_| ()),
            None => Ok(()),
        }
    }

    pub(crate) async fn issue_keyed_consent_revocation(
        &self,
        timeline_id: &str,
        revocation: ConsentRevokedV1,
        key: Option<pos_core::CorrelationId>,
    ) -> Result<Event, GatewayError> {
        let (timeline, _consent_timeline_guard, permit) =
            self.lock_consent_append(timeline_id).await?;
        revocation.encode()?;
        let reservation = match self
            .consent_authority
            .begin_revocation_on_timeline(timeline, &revocation)
        {
            Ok(reservation) => reservation,
            Err(pos_core::ConsentError::NoConsent) => {
                self.restore_consent_history_for_revocation(timeline)
                    .await?;
                self.consent_authority
                    .begin_revocation_on_timeline(timeline, &revocation)
                    .map_err(|_| {
                        GatewayError::Store(CoreError::Storage(
                            "consent revocation did not name an active grant".to_owned(),
                        ))
                    })?
            }
            Err(error) => return Err(Self::revocation_reservation_refusal(&error)),
        };
        let scope = ingress_dedup_scope(revocation.subject_id);
        let revoking = self.store.revoke_consent(
            timeline,
            (revocation.clone(), key),
            scope,
            permit,
            reservation,
            self.consent_authority.clone(),
        );
        let event = match self.telemetry.commit(revoking).await {
            Ok(event) => event,
            Err(error) => return Err(self.revocation_failure(error)),
        };
        self.enqueue_consent_cleanup(scope).await;
        #[cfg(not(test))]
        self.schedule_pending_consent_cleanup();
        let cleanup = self
            .store
            .remove_append_identities_bounded(scope, CONSENT_DEDUP_CLEANUP_BATCH)
            .await
            .map_err(GatewayError::from)?;
        if cleanup.more_may_remain {
            self.enqueue_consent_cleanup(scope).await;
        }
        Ok(event)
    }

    /// Poll one bounded page of Timeline events, starting at `from_seq` (inclusive).
    ///
    /// The store is read for `limit + 1` Events. Use the returned
    /// [`EventPage::next_cursor`] with [`Self::read_events_page_after`] to
    /// continue within the same inventory generation. A new `from_seq` call
    /// starts a separate read and does not promise a stable pagination view.
    ///
    /// # Errors
    /// Returns [`GatewayError::AuthorizationUnavailable`] when this Gateway
    /// has a configured authorization boundary; otherwise returns
    /// [`GatewayError::InvalidId`], [`GatewayError::InvalidPageLimit`], or
    /// [`GatewayError::Store`].
    ///
    /// ```no_run
    /// # async fn example(gateway: &piglor_gateway::Gateway, timeline: &str)
    /// # -> Result<(), piglor_gateway::GatewayError> {
    /// let page = gateway.read_events_page(timeline, 0, 100).await?;
    /// let _events = page.events;
    /// let _cursor = page.next_cursor;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn read_events_page(
        &self,
        timeline_id: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<EventPage, GatewayError> {
        self.read_events_page_at_generation(timeline_id, from_seq, limit, None)
            .await
            .map(|bounded| bounded.page)
    }

    /// Continue a Timeline page read at the generation recorded in `cursor`.
    ///
    /// # Errors
    /// Returns [`GatewayError::StaleEventCursor`] when the inventory changed,
    /// or [`GatewayError::InvalidId`] when the cursor belongs to another Timeline.
    /// Other errors match [`Self::read_events_page`].
    pub async fn read_events_page_after(
        &self,
        timeline_id: &str,
        cursor: EventPageCursor,
        limit: usize,
    ) -> Result<EventPage, GatewayError> {
        let from_seq = cursor_from_seq(timeline_id, cursor)?;
        let bounded = self
            .read_events_page_at_generation(
                timeline_id,
                from_seq,
                limit,
                cursor.inventory_generation,
            )
            .await?;
        page_at_cursor(bounded, cursor)
    }

    pub(crate) async fn read_events_page_at_generation(
        &self,
        timeline_id: &str,
        from_seq: u64,
        limit: usize,
        expected_generation: Option<ErasureReferenceV1>,
    ) -> Result<GenerationBoundEventPage, GatewayError> {
        if self.has_authorization() {
            return Err(GatewayError::AuthorizationUnavailable);
        }
        let asked = (timeline_id, from_seq, limit);
        self.read_events_page_unchecked(asked, expected_generation, None)
            .await
    }

    async fn read_events_page_unchecked(
        &self,
        (timeline_id, from_seq, limit): (&str, u64, usize),
        expected_generation: Option<ErasureReferenceV1>,
        admitted: Option<TimelineId>,
    ) -> Result<GenerationBoundEventPage, GatewayError> {
        const MAX_FILTER_SCAN_EVENTS: usize = 1_000;
        if limit == 0 || limit > MAX_EVENTS_PER_POLL {
            return Err(GatewayError::InvalidPageLimit {
                maximum: MAX_EVENTS_PER_POLL,
            });
        }
        let id = parse_timeline_id(timeline_id)
            .and_then(|timeline| self.listable_timeline(timeline, admitted))?;
        let mut next_seq = from_seq.max(1);
        let mut scanned = 0usize;
        let mut visible = Vec::with_capacity(limit + 1);
        let mut generation = expected_generation;
        loop {
            let chunk_size = (MAX_FILTER_SCAN_EVENTS - scanned).min(MAX_EVENTS_PER_POLL + 1);
            if chunk_size == 0 {
                return Err(GatewayError::ResourceUnavailable);
            }
            let range = SeqRange {
                from: Seq::from_u64(next_seq),
                to: Some(Seq::from_u64(
                    next_seq.saturating_add(chunk_size as u64 - 1),
                )),
            };
            let bounds = EventReadBounds::new_with_total_bytes_and_elapsed(
                MAX_EVENT_PAYLOAD_BYTES,
                MAX_EVENT_TYPE_BYTES,
                MAX_FORK_DEPTH,
                chunk_size,
                chunk_size * (MAX_EVENT_PAYLOAD_BYTES + MAX_EVENT_TYPE_BYTES),
                MAX_EVENTS_READ_TIME_MICROS,
            );
            let page = self
                .store
                .read_page(id, range, bounds, generation)
                .await
                .map_err(map_event_page_read_error)?;
            generation = page.generation.or(generation);
            let raw_count = page.events.len();
            let last_seq = page.events.last().map_or(next_seq, event_seq);
            scanned += raw_count;
            visible.extend(
                page.events
                    .into_iter()
                    .filter(|event| !is_withheld_event_type(&event.event_type)),
            );
            if visible.len() > limit || raw_count < chunk_size {
                break;
            }
            next_seq = last_seq.saturating_add(1);
        }
        let next_from_seq = visible
            .get(limit)
            .map(|event| Seq::from_u64(event_seq(event)));
        visible.truncate(limit);
        Ok(GenerationBoundEventPage {
            page: EventPage {
                events: visible,
                next_from_seq,
                next_cursor: next_from_seq.map(|from_seq| EventPageCursor {
                    timeline_id: id,
                    from_seq,
                    inventory_generation: generation,
                }),
            },
            inventory_generation: generation,
        })
    }

    /// Poll one page after a fresh Principal/authority decision.
    ///
    /// The commit fence is held through the store read, so a host authority
    /// replacement cannot race a protected read.  The same seam is used for
    /// exports and other Gateway-owned projections as they are added. Continue
    /// the same read with [`Self::read_events_page_authorized_after`].
    ///
    /// # Errors
    /// Returns [`GatewayError::AuthorizationUnavailable`],
    /// [`GatewayError::AuthorizationDenied`] or
    /// [`GatewayError::AuthorizationEvidenceUnavailable`] before delegating to
    /// the bounded Timeline read errors. The authority decision precedes the
    /// lookup, so a caller without a read grant receives the same denial for
    /// an unknown Timeline as for an existing one.
    pub async fn read_events_page_authorized(
        &self,
        timeline_id: &str,
        from_seq: u64,
        limit: usize,
        request: GatewayAuthorizationRequest,
    ) -> Result<EventPage, GatewayError> {
        self.read_events_page_authorized_at_generation(timeline_id, from_seq, limit, request, None)
            .await
            .map(|bounded| bounded.page)
    }

    /// Continue an authorized Timeline page read at the cursor's generation.
    /// The actor receives a fresh authority decision for this page.
    ///
    /// # Errors
    /// Returns [`GatewayError::StaleEventCursor`] when the inventory changed,
    /// or [`GatewayError::InvalidId`] when the cursor belongs to another Timeline.
    /// Other errors match [`Self::read_events_page_authorized`].
    pub async fn read_events_page_authorized_after(
        &self,
        timeline_id: &str,
        cursor: EventPageCursor,
        limit: usize,
        actor_entity_id: EntityId,
    ) -> Result<EventPage, GatewayError> {
        let from_seq = cursor_from_seq(timeline_id, cursor)?;
        let request = GatewayAuthorizationRequest::read(
            actor_entity_id,
            cursor.timeline_id,
            from_seq,
            limit,
            WallTime::now(),
        );
        let bounded = self
            .read_events_page_authorized_at_generation(
                timeline_id,
                from_seq,
                limit,
                request,
                cursor.inventory_generation,
            )
            .await?;
        page_at_cursor(bounded, cursor)
    }

    pub(crate) async fn read_events_page_authorized_at_generation(
        &self,
        timeline_id: &str,
        from_seq: u64,
        limit: usize,
        request: GatewayAuthorizationRequest,
        expected_generation: Option<ErasureReferenceV1>,
    ) -> Result<GenerationBoundEventPage, GatewayError> {
        let Some(authorization) = self.authorization.as_ref() else {
            return Err(GatewayError::AuthorizationUnavailable);
        };
        let target_timeline = match parse_timeline_id(timeline_id) {
            Ok(timeline) => timeline,
            Err(error) => return Err(error),
        };
        if !request.targets_read(target_timeline, from_seq, limit) {
            return Err(GatewayError::InvalidAuthorizationRequest);
        }
        let actor = request.actor_entity_id;
        let request = GatewayAuthorizationRequest::read(
            actor,
            target_timeline,
            from_seq,
            limit,
            WallTime::now(),
        );
        let fence = self.current_fence(authorization).await;
        let decision = match fence.authorize(authorization, request) {
            Ok(decision) => decision,
            Err(error) => {
                drop(fence);
                return Err(self.authorization_failure(authorization, error).await);
            }
        };
        let asked = (timeline_id, from_seq, limit);
        let caller = (&decision, actor, target_timeline);
        self.read_callers_page(fence, caller, asked, expected_generation)
            .await
    }

    /// One page of the Timeline `asked` for, which may be the counterfactual
    /// Fork of the caller's own claim, read under `fence`.
    async fn read_callers_page(
        &self,
        fence: operation::AuthorityFence,
        (decision, actor, timeline): (&GatewayAuthorizationDecision, EntityId, TimelineId),
        asked: (&str, u64, usize),
        expected_generation: Option<ErasureReferenceV1>,
    ) -> Result<GenerationBoundEventPage, GatewayError> {
        #[cfg(target_os = "linux")]
        let admitted = match self.listed_fork(decision, actor, timeline).await {
            Ok(admitted) => admitted,
            Err(refusal) => {
                drop(fence);
                return Err(self.answer_fork_refusal(refusal).await);
            }
        };
        // No counterfactual Timeline exists without the executor.
        #[cfg(not(target_os = "linux"))]
        let admitted = {
            let _ = (decision, actor, timeline);
            None
        };
        let page = normalize_protected_read_error(
            match self
                .read_events_page_unchecked(asked, expected_generation, admitted)
                .await
            {
                Err(GatewayError::Store(CoreError::TimelineNotFound(_))) => {
                    Err(GatewayError::ResourceUnavailable)
                }
                result => result,
            },
        );
        drop(fence);
        page
    }

    /// Compatibility shim for Timelines that fit in one bounded page.
    ///
    /// This method no longer aggregates the Timeline to exhaustion. New callers
    /// must use [`Self::read_events_page`] and follow `next_cursor`.
    ///
    /// # Errors
    /// Returns [`GatewayError::CompatibilityReadTruncated`] when more than one
    /// bounded page is available, in addition to the errors from
    /// [`Self::read_events_page`].
    #[deprecated(
        since = "0.1.0",
        note = "use read_events_page and follow EventPage::next_cursor"
    )]
    pub async fn read_events_from(
        &self,
        timeline_id: &str,
        from_seq: u64,
    ) -> Result<Vec<Event>, GatewayError> {
        let page = self
            .read_events_page(timeline_id, from_seq, MAX_EVENTS_PER_POLL)
            .await?;
        if page.next_from_seq.is_some() {
            return Err(GatewayError::CompatibilityReadTruncated {
                maximum: MAX_EVENTS_PER_POLL,
            });
        }
        Ok(page.events)
    }

    #[cfg(test)]
    pub(crate) async fn append_action(
        &self,
        timeline_id: &str,
        entity_id: &str,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> Result<Event, GatewayError> {
        if event_type != EVENT_TYPE_ACTION {
            return Err(GatewayError::ActionRejected(
                ActionRejected::UnknownEventType,
            ));
        }
        let timeline =
            parse_timeline_id(timeline_id).and_then(|timeline| self.client_timeline(timeline))?;
        let entity = parse_entity_id(entity_id)?;
        let bytes = json_to_cbor(payload);
        let draft = EventDraft::new(entity, Kind::new(EVENT_TYPE_ACTION), bytes);
        self.append_draft(timeline, draft).await
    }

    /// Submit one human action through Principal authorization and atomic
    /// host admission.
    ///
    /// The authenticated Principal is authorized before the owning Plugin's
    /// `ActionApprover` runs. Inside one store command the Gateway rechecks
    /// that authorization at its commit fence, publishes the Timeline's
    /// admission fence from the persisted authority chain, and either
    /// recovers the retained receipt of an exact retry without approval or
    /// approves the action and commits it through the admitted-batch port.
    /// The approval stays tentative until that commit, and only the committed
    /// receipt is returned. A rejected action is never retried. While the
    /// current trust policy refuses the live profile the action is registered
    /// under, only an exact retry is answered.
    ///
    /// # Errors
    /// Returns a stable, non-enumerating ID, authorization, domain,
    /// staleness, idempotency-conflict, incompatible-profile, budget, or store
    /// error. No error commits an Event.
    pub async fn submit_human_action(
        &self,
        request: HumanActionRequest<'_>,
    ) -> Result<AdmittedAction, GatewayError> {
        if let Some(authorization) = self.authorization.clone() {
            return Box::pin(self.admit_authorized_action(request, authorization)).await;
        }
        Err(GatewayError::ActionAuthorizationUnavailable)
    }

    async fn admit_authorized_action(
        &self,
        request: HumanActionRequest<'_>,
        authorization: Arc<GatewayAuthorization>,
    ) -> Result<AdmittedAction, GatewayError> {
        let timeline = parse_timeline_id(request.timeline_id)
            .and_then(|timeline| self.client_timeline(timeline))?;
        let fence = self.current_fence(&authorization).await;
        let maximum = self.limits.max_events_per_timeline;
        let admitted = match fence.authorize(
            &authorization,
            GatewayAuthorizationRequest::action(
                request.proposal.actor_entity_id,
                timeline,
                request.proposal.event_type.as_str(),
                request.proposal.capability.as_str(),
                WallTime::now(),
            ),
        ) {
            Ok(decision) => {
                self.require_client_write(timeline).await?;
                self.admit_when_ready((timeline, maximum), request, (&authorization, decision))
                    .await
            }
            Err(error) => Err(executor::ActionCommandError::Authorization(error)),
        };
        drop(fence);
        self.admission_outcome(&authorization, admitted, maximum)
            .await
    }

    /// Admit the decided action unless receipt maintenance holds admission.
    async fn admit_when_ready(
        &self,
        (timeline, maximum): (TimelineId, u64),
        request: HumanActionRequest<'_>,
        (authorization, decision): (&Arc<GatewayAuthorization>, GatewayAuthorizationDecision),
    ) -> Result<(AdmittedAction, GatewayAuthorizationDecision), executor::ActionCommandError> {
        if !self.action_readiness.admission_ready() {
            return Err(executor::ActionCommandError::unavailable());
        }
        let live_refused = self.submit_action_row_refused().await;
        let admitting = self.store.admit_action(
            timeline,
            Arc::clone(&self.action_registry),
            request.proposal,
            executor::AuthorizedActionContext::new(
                Arc::clone(authorization),
                decision,
                self.bus.clone(),
            )
            .with_live_refused(live_refused),
            executor::ActionAttemptRequest::new(request.idempotency_key, request.observed_through),
            maximum,
        );
        self.telemetry.commit(admitting).await
    }

    async fn admission_outcome(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        admitted: Result<
            (AdmittedAction, GatewayAuthorizationDecision),
            executor::ActionCommandError,
        >,
        maximum: u64,
    ) -> Result<AdmittedAction, GatewayError> {
        match admitted {
            Ok((action, _decision)) => Ok(action),
            Err(executor::ActionCommandError::Authorization(error)) => {
                Err(self.authorization_failure(authorization, error).await)
            }
            Err(error) => Err(action_command_error(error, maximum)),
        }
    }

    async fn authorization_failure(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        error: GatewayAuthorizationError,
    ) -> GatewayError {
        match error {
            GatewayAuthorizationError::Denied(pending) => {
                self.recorded_denial(authorization, pending).await
            }
            other => map_authorization_error(&other),
        }
    }

    async fn recorded_denial(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        pending: PendingAuthorityDenial,
    ) -> GatewayError {
        let batch = match authorization.admit_denial_record(pending) {
            Ok(batch) => batch,
            Err(suppression) => {
                self.schedule_denial_flush(authorization, suppression.flush_at);
                return GatewayError::DenialRecordLimitReached {
                    retry_after_seconds: whole_retry_seconds(suppression.retry_after),
                };
            }
        };
        match write_denial_evidence_detached(self.store.clone(), Arc::clone(authorization), batch)
            .await
        {
            Ok(Some(recorded)) => GatewayError::AuthorizationDenied(recorded),
            Ok(None) => GatewayError::AuthorizationEvidenceUnavailable,
            Err(error) => error.into(),
        }
    }

    async fn wait_for_admitted_operations(&self) {
        let Some(authorization) = &self.authorization else {
            return;
        };
        if tokio::time::timeout(
            executor::SHUTDOWN_DEADLINE,
            authorization.wait_for_admitted_operations(),
        )
        .await
        .is_err()
        {
            // Admitted operations still running are abandoned.
            self.telemetry.task(
                telemetry::TaskV1::Shutdown,
                telemetry::TaskStateV1::Failed,
                0,
            );
        }
    }

    async fn flush_denial_markers_before_shutdown(&self) {
        if let Some(authorization) = &self.authorization {
            let store = self.store.clone();
            let authorization = Arc::clone(authorization);
            drop(
                tokio::spawn(async move { flush_denial_markers(&store, &authorization).await })
                    .await,
            );
        }
    }

    fn schedule_denial_flush(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        flush_at: Option<std::time::Instant>,
    ) {
        if let Some(deadline) = flush_at {
            let store = self.store.downgrade();
            let authorization = Arc::clone(authorization);
            drop(tokio::spawn(async move {
                flush_expired_denial_window(&store, &authorization, deadline).await;
            }));
        }
    }

    /// Submit a proposed action without an idempotency key or cursor.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::submit_human_action`].
    pub async fn submit_proposed_action(
        &self,
        timeline_id: &str,
        proposal: ProposedAction,
    ) -> Result<AdmittedAction, GatewayError> {
        self.submit_human_action(HumanActionRequest {
            timeline_id,
            proposal,
            idempotency_key: None,
            observed_through: None,
        })
        .await
    }

    /// Submit a JSON action through the Gateway-owned action registry.
    ///
    /// # Errors
    /// Returns an ID, capability, validation, or store error.
    pub async fn submit_json_action(
        &self,
        timeline_id: &str,
        entity_id: &str,
        event_type: &str,
        payload: &serde_json::Value,
        capability: &str,
    ) -> Result<AdmittedAction, GatewayError> {
        self.submit_json_human_action(
            timeline_id,
            entity_id,
            event_type,
            payload,
            capability,
            None,
        )
        .await
    }

    /// Submit an identified JSON action; an exact retry recovers its receipt.
    ///
    /// # Errors
    /// Returns an ID, capability, validation, conflict, or store error.
    pub async fn submit_identified_json_action(
        &self,
        timeline_id: &str,
        entity_id: &str,
        event_type: &str,
        payload: &serde_json::Value,
        capability: &str,
        ingress_id: &str,
    ) -> Result<AdmittedAction, GatewayError> {
        self.submit_json_human_action(
            timeline_id,
            entity_id,
            event_type,
            payload,
            capability,
            Some(ingress_id),
        )
        .await
    }

    async fn submit_json_human_action(
        &self,
        timeline_id: &str,
        entity_id: &str,
        event_type: &str,
        payload: &serde_json::Value,
        capability: &str,
        idempotency_key: Option<&str>,
    ) -> Result<AdmittedAction, GatewayError> {
        let entity = match parse_entity_id(entity_id) {
            Ok(entity) => entity,
            Err(error) => return Err(error),
        };
        let proposal = match self.require_action_authorization().and_then(|()| {
            build_proposed_action(entity, event_type, payload, capability)
                .map_err(GatewayError::from)
        }) {
            Ok(proposal) => proposal,
            Err(error) => return Err(error),
        };
        self.submit_human_action(HumanActionRequest {
            timeline_id,
            proposal,
            idempotency_key,
            observed_through: None,
        })
        .await
    }

    const fn require_action_authorization(&self) -> Result<(), GatewayError> {
        if self.authorization.is_some() {
            Ok(())
        } else {
            Err(GatewayError::ActionAuthorizationUnavailable)
        }
    }

    /// Append one `society.signal` event.
    ///
    /// # Errors
    /// Returns a Gateway error if the Timeline or entity ID is invalid, the
    /// client Timeline is unavailable, the payload or response exceeds its
    /// bound, the event limit is reached, or the store operation fails.
    pub async fn append_signal(
        &self,
        timeline_id: &str,
        entity_id: &str,
        signal: &SocietySignal,
    ) -> Result<Event, GatewayError> {
        let (timeline, entity) = parse_timeline_id(timeline_id)
            .and_then(|timeline| self.client_timeline(timeline))
            .and_then(|timeline| parse_entity_id(entity_id).map(|entity| (timeline, entity)))?;
        let draft = draft_signal(entity, signal);
        debug_assert_eq!(draft.event_type.as_str(), EVENT_TYPE_SIGNAL);
        self.append_client_draft(timeline, draft).await
    }

    async fn append_client_draft(
        &self,
        timeline: TimelineId,
        draft: EventDraft,
    ) -> Result<Event, GatewayError> {
        self.require_client_write(timeline).await?;
        self.append_draft(timeline, draft).await
    }

    async fn append_draft(
        &self,
        timeline: TimelineId,
        draft: EventDraft,
    ) -> Result<Event, GatewayError> {
        if draft.payload.as_slice().len() > MAX_EVENT_PAYLOAD_BYTES {
            return Err(GatewayError::EventPayloadTooLarge {
                maximum: MAX_EVENT_PAYLOAD_BYTES,
            });
        }
        if draft_event_response_len(&draft) > MAX_EVENTS_RESPONSE_BYTES {
            return Err(GatewayError::EventResponseTooLarge {
                maximum: MAX_EVENTS_RESPONSE_BYTES,
            });
        }
        let event = {
            let appending = self.store.append(
                timeline,
                vec![draft],
                Some(self.limits.max_events_per_timeline),
            );
            let mut committed = match self.telemetry.commit(appending).await {
                Ok(committed) => committed,
                Err(executor::StoreExecutorError::Store(CoreError::Storage(message)))
                    if message == "event limit reached" =>
                {
                    return Err(GatewayError::EventLimitReached {
                        maximum: self.limits.max_events_per_timeline,
                    });
                }
                Err(error) => return Err(error.into()),
            };
            let last_committed = committed.pop();
            match last_committed {
                Some(event) => event,
                None => {
                    return Err(GatewayError::Store(CoreError::Storage(
                        "empty append".to_owned(),
                    )))
                }
            }
        };
        self.publish_event_notice(timeline, &event);
        Ok(event)
    }

    fn publish_event_notice(&self, timeline: TimelineId, event: &Event) {
        if pos_core::is_consent_event_type(&event.event_type) {
            return;
        }
        let notice = EventNotice {
            timeline_id: timeline.to_string(),
            event_id: event.id.to_string(),
            entity_id: event.entity.to_string(),
            event_type: event.event_type.as_str().to_owned(),
            seq: event.seq.as_u64(),
        };
        drop(self.bus.send(notice));
    }

    fn publish_geographic_notice(
        &self,
        timeline: TimelineId,
        event_id: pos_core::EventId,
        entity: EntityId,
        seq: Seq,
    ) {
        drop(self.bus.send(EventNotice {
            timeline_id: timeline.to_string(),
            event_id: event_id.to_string(),
            entity_id: entity.to_string(),
            event_type: pos_core::GEOGRAPHIC_EVENT_TYPE.to_owned(),
            seq: seq.as_u64(),
        }));
    }

    #[cfg(test)]
    fn with_bus_capacity(mut store: Box<dyn EventStore>, capacity: usize) -> Self {
        let gate = Self::bind_test_erasure_gate(store.as_mut());
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_consent_authority(
                store,
                serving_permit(&consent_authority),
            ),
            bus: broadcast::channel(capacity).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                None,
                gate,
            ),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
    }

    #[cfg(test)]
    fn with_executor_for_test(store: executor::StoreExecutor) -> Self {
        Self {
            store,
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            consent_authority: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            action_registry: gateway_action_registry(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
    }

    #[cfg(test)]
    fn with_limits(mut store: Box<dyn EventStore>, limits: GatewayLimits) -> Self {
        let gate = Self::bind_test_erasure_gate(store.as_mut());
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        Self {
            store: executor::StoreExecutor::new_with_consent_authority(
                store,
                serving_permit(&consent_authority),
            ),
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits,
            owntracks_enabled: false,
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            action_registry: gateway_action_registry_with_authority_and_erasure_gate(
                std::iter::empty(),
                None,
                gate,
            ),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
    }
}

fn whole_retry_seconds(retry_after: std::time::Duration) -> u64 {
    retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
        .max(1)
}

const DENIAL_FLUSH_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

async fn write_denial_evidence(
    store: &executor::StoreExecutor,
    authorization: &Arc<GatewayAuthorization>,
    batch: DenialEvidenceBatch,
) -> Result<DenialEvidenceReceipt, executor::StoreExecutorError> {
    let handed_out = batch.markers().to_vec();
    let receipt = store
        .record_denial_evidence(Arc::clone(authorization), batch)
        .await;
    authorization.settle_denial_markers(
        &handed_out,
        receipt
            .as_ref()
            .map_or(&[][..], DenialEvidenceReceipt::committed),
    );
    receipt
}

async fn write_denial_evidence_detached(
    store: executor::StoreExecutor,
    authorization: Arc<GatewayAuthorization>,
    batch: DenialEvidenceBatch,
) -> Result<Option<RecordedAuthorityDenial>, executor::StoreExecutorError> {
    tokio::spawn(async move {
        write_denial_evidence(&store, &authorization, batch)
            .await
            .map(|receipt| receipt.denial())
    })
    .await
    .unwrap_or(Ok(None))
}

async fn flush_denial_markers(
    store: &executor::StoreExecutor,
    authorization: &Arc<GatewayAuthorization>,
) -> bool {
    let batch = authorization.take_denial_markers();
    let handed_out = batch.markers().len();
    batch.is_empty()
        || write_denial_evidence(store, authorization, batch)
            .await
            .is_ok_and(|receipt| receipt.committed().len() == handed_out)
}

async fn flush_denial_markers_if_live(
    store: &executor::WeakStoreExecutor,
    authorization: &Arc<GatewayAuthorization>,
) -> bool {
    match store.upgrade() {
        Some(store) => flush_denial_markers(&store, authorization).await,
        None => true,
    }
}

async fn flush_expired_denial_window(
    store: &executor::WeakStoreExecutor,
    authorization: &Arc<GatewayAuthorization>,
    deadline: std::time::Instant,
) {
    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
    if !flush_denial_markers_if_live(store, authorization).await {
        tokio::time::sleep(DENIAL_FLUSH_RETRY_DELAY).await;
        flush_denial_markers_if_live(store, authorization).await;
    }
}

const fn map_authorization_error(error: &GatewayAuthorizationError) -> GatewayError {
    match error {
        GatewayAuthorizationError::AuthenticationUnavailable
        | GatewayAuthorizationError::AuthorityUnavailable => GatewayError::AuthorizationUnavailable,
        GatewayAuthorizationError::RequestUnavailable => GatewayError::InvalidAuthorizationRequest,
        GatewayAuthorizationError::Denied(_) => GatewayError::AuthorizationEvidenceUnavailable,
    }
}

fn ingress_dedup_scope(entity: EntityId) -> AppendDedupScope {
    let mut scope = blake3::Hasher::new_derive_key("pigloros ingress dedup scope v1");
    scope.update(b"entity:");
    scope.update(entity.to_string().as_bytes());
    AppendDedupScope::from_keyed_hash(*scope.finalize().as_bytes())
}

const fn event_seq(event: &Event) -> u64 {
    event.seq.as_u64()
}

fn build_proposed_action(
    entity: EntityId,
    event_type: &str,
    payload: &serde_json::Value,
    capability: &str,
) -> Result<ProposedAction, ActionRejected> {
    validate_world_action_route(event_type, capability).and_then(|()| {
        GatewayWorldActionPayload::deserialize(payload)
            .map_err(|_| {
                ActionRejected::DomainValidationFailed("invalid world.action.v1 payload".to_owned())
            })
            .and_then(GatewayWorldActionPayload::encode)
            .and_then(|bytes| {
                ProposedAction::try_new(Kind::new(event_type), entity, bytes, Kind::new(capability))
            })
    })
}

fn validate_world_action_route(event_type: &str, capability: &str) -> Result<(), ActionRejected> {
    if event_type != EVENT_TYPE_ACTION {
        return Err(ActionRejected::UnknownEventType);
    }
    if capability != "world.action.v1.submit" {
        return Err(ActionRejected::CapabilityNotGranted);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayWorldActionPayload {
    actor_entity_id: EntityId,
    body_entity_id: EntityId,
    action_kind: String,
    params: [serde_json::Number; 2],
    action_scope: u8,
    catalogue_version: u32,
    tick: u64,
}

impl GatewayWorldActionPayload {
    fn encode(self) -> Result<CanonicalBytes, ActionRejected> {
        let Self {
            actor_entity_id,
            body_entity_id,
            action_kind,
            params,
            action_scope,
            catalogue_version,
            tick,
        } = self;
        match action_kind.as_str() {
            "impulse" => Some(ActionKindV1::Impulse),
            "target_velocity" => Some(ActionKindV1::TargetVelocity),
            _ => None,
        }
        .ok_or_else(|| ActionRejected::DomainValidationFailed("unknown action kind".to_owned()))
        .and_then(|action_kind| {
            encode_gateway_actuator_params(&params).and_then(|params_cbor| {
                WorldActionV1 {
                    actor_entity_id,
                    body_entity_id,
                    action_kind,
                    params_cbor,
                    action_scope,
                    catalogue_version,
                    tick,
                }
                .encode()
                .map_err(|error| ActionRejected::DomainValidationFailed(error.to_string()))
            })
        })
    }
}

fn encode_gateway_actuator_params(
    params: &[serde_json::Number; 2],
) -> Result<Vec<u8>, ActionRejected> {
    let component = |value: &serde_json::Number| {
        Some(value)
            .filter(|number| number.is_f64())
            .and_then(serde_json::Number::as_f64)
            .ok_or_else(|| {
                ActionRejected::DomainValidationFailed(
                    "actuator parameters must be exactly two JSON floats".to_owned(),
                )
            })
    };
    component(&params[0])
        .and_then(|x| component(&params[1]).map(|z| (x, z)))
        .and_then(|(x, z)| {
            encode_actuator_pair_v1(x, z)
                .map_err(|error| ActionRejected::DomainValidationFailed(error.to_string()))
        })
}

fn parse_timeline_id(s: &str) -> Result<TimelineId, GatewayError> {
    Ulid::from_string(s)
        .map(TimelineId::from_ulid)
        .map_err(|e| GatewayError::InvalidId(e.to_string()))
}

fn parse_entity_id(s: &str) -> Result<EntityId, GatewayError> {
    Ulid::from_string(s)
        .map(EntityId::from_ulid)
        .map_err(|e| GatewayError::InvalidId(e.to_string()))
}

#[cfg(test)]
fn json_to_cbor(value: &serde_json::Value) -> CanonicalBytes {
    let mut buf = Vec::new();
    // `Vec<u8>` is an infallible CBOR sink; JSON values have no fallible
    // serializer hooks at this boundary.
    drop(ciborium::into_writer(value, &mut buf));
    CanonicalBytes::from_vec(buf)
}

fn serialized_json_len(value: &serde_json::Value) -> usize {
    let mut bytes = Vec::new();
    // `serde_json::Value` writes into `Vec<u8>` without an I/O failure mode.
    let _result = serde_json::to_writer(&mut bytes, value);
    bytes.len()
}

pub(crate) fn event_cursor(
    generation: ErasureReferenceV1,
    timeline_id: &str,
    from_seq: u64,
) -> String {
    format!(
        "v1.{}.{timeline_id}.{from_seq}",
        hex_encode(&generation.digest())
    )
}

fn draft_event_response_len(draft: &EventDraft) -> usize {
    let payload = draft.payload.as_slice();
    let view = EventView {
        id: "0".repeat(26),
        entity: draft.entity.to_string(),
        event_type: draft.event_type.as_str().to_owned(),
        seq: u64::MAX,
        payload: decode_cbor_json(payload),
        payload_hex: hex_encode(payload),
    };
    let value = serde_json::json!({
        "events": [view],
        "next_from_seq": u64::MAX,
        "next_cursor": event_cursor(
            ErasureReferenceV1::from_digest([0xff; 32]),
            &"0".repeat(26),
            u64::MAX,
        ),
    });
    serialized_json_len(&value)
}

/// Request body for `POST /v1/timelines`.
#[derive(Debug, Deserialize)]
pub struct CreateTimelineRequest {
    pub name: String,
}

/// Request body for `POST /v1/timelines/:id/actions`.
#[derive(Debug, Deserialize)]
pub struct ActionRequest {
    pub entity_id: String,
    /// Must be `world.action.v1` in the current Gateway foundation.
    #[serde(default = "default_action_type")]
    pub event_type: String,
    pub payload: serde_json::Value,
    /// Capability required to submit the action.
    pub capability: String,
}

fn default_action_type() -> String {
    EVENT_TYPE_ACTION.to_owned()
}

/// Request body for `POST /v1/timelines/:id/signals`.
#[derive(Debug, Deserialize)]
pub struct SignalRequest {
    pub entity_id: String,
    pub dimension: SocietyDimension,
    pub value: f64,
    pub subject: Option<String>,
    pub object: Option<String>,
}

impl SignalRequest {
    fn into_signal(self) -> SocietySignal {
        SocietySignal {
            dimension: self.dimension,
            value: self.value,
            subject: self.subject,
            object: self.object,
        }
    }
}

/// Validated query for `GET /v1/timelines/:id/events`.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct EventsQuery {
    pub from_seq: u64,
    pub limit: usize,
    #[serde(default)]
    pub cursor: Option<String>,
}

impl Default for EventsQuery {
    fn default() -> Self {
        Self {
            from_seq: 0,
            limit: MAX_EVENTS_PER_POLL,
            cursor: None,
        }
    }
}

/// JSON view of a committed event.
///
/// `payload` is the decoded CBOR body when it round-trips as JSON (actions posted
/// via this gateway). `payload_hex` is always the canonical stored bytes (lowercase hex).
#[derive(Debug, Serialize)]
pub struct EventView {
    pub id: String,
    pub entity: String,
    pub event_type: String,
    pub seq: u64,
    /// Decoded JSON when the stored CBOR payload is JSON-compatible; omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    /// Canonical CBOR bytes as lowercase hex (for clients that decode CBOR themselves).
    pub payload_hex: String,
}

impl TryFrom<&Event> for EventView {
    type Error = GatewayError;

    fn try_from(event: &Event) -> Result<Self, Self::Error> {
        if is_withheld_event_type(&event.event_type) {
            return Err(GatewayError::ResourceUnavailable);
        }
        let bytes = event.payload.as_slice();
        Ok(Self {
            id: event.id.to_string(),
            entity: event.entity.to_string(),
            event_type: event.event_type.as_str().to_owned(),
            seq: event.seq.as_u64(),
            payload: decode_cbor_json(bytes),
            payload_hex: hex_encode(bytes),
        })
    }
}

/// Whether no client is shown an Event of this type.
///
/// A counterfactual checkpoint holds digests of Events that may be withheld.
fn is_withheld_event_type(kind: &Kind) -> bool {
    is_subject_controlled_event_type(kind)
        || kind.as_str() == COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1
}

fn map_event_page_read_error(error: executor::StoreExecutorError) -> GatewayError {
    match error {
        executor::StoreExecutorError::Store(CoreError::PayloadTooLarge { .. }) => {
            GatewayError::EventPayloadTooLarge {
                maximum: MAX_EVENT_PAYLOAD_BYTES,
            }
        }
        executor::StoreExecutorError::Store(CoreError::EventMetadataTooLarge { field, .. }) => {
            GatewayError::EventMetadataTooLarge {
                field,
                maximum: MAX_EVENT_TYPE_BYTES,
            }
        }
        executor::StoreExecutorError::Store(CoreError::ForkDepthTooLarge { .. }) => {
            GatewayError::ForkDepthTooLarge {
                maximum: MAX_FORK_DEPTH,
            }
        }
        executor::StoreExecutorError::Store(CoreError::ReadBytesTooLarge { .. }) => {
            GatewayError::EventResponseTooLarge {
                maximum: MAX_EVENTS_RESPONSE_BYTES,
            }
        }
        executor::StoreExecutorError::Store(CoreError::ReadTimeTooLarge { .. })
        | executor::StoreExecutorError::DeadlineExceeded => GatewayError::EventReadTimeExceeded {
            maximum_micros: MAX_EVENTS_READ_TIME_MICROS,
        },
        error => error.into(),
    }
}

fn normalize_protected_read_error(
    result: Result<GenerationBoundEventPage, GatewayError>,
) -> Result<GenerationBoundEventPage, GatewayError> {
    result.map_err(|error| match error {
        GatewayError::EventPayloadTooLarge { .. }
        | GatewayError::EventMetadataTooLarge { .. }
        | GatewayError::ForkDepthTooLarge { .. }
        | GatewayError::EventResponseTooLarge { .. }
        | GatewayError::EventReadTimeExceeded { .. } => GatewayError::ResourceUnavailable,
        error => error,
    })
}

fn classify_owntracks_admission(
    admission: &GeoLocationAdmissionOutcome,
) -> Result<OwnTracksIngressResult, GatewayError> {
    if admission.is_accepted() {
        let _ = accepted_event_coordinates(admission)?;
        Ok(OwnTracksIngressResult::Accepted)
    } else if admission.is_duplicate() {
        Ok(OwnTracksIngressResult::Duplicate)
    } else if admission.is_conflict() {
        Ok(OwnTracksIngressResult::Conflict)
    } else {
        Ok(OwnTracksIngressResult::Unavailable)
    }
}

fn event_view_json(view: &EventView) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    object.insert("id".to_owned(), serde_json::Value::String(view.id.clone()));
    object.insert(
        "entity".to_owned(),
        serde_json::Value::String(view.entity.clone()),
    );
    object.insert(
        "event_type".to_owned(),
        serde_json::Value::String(view.event_type.clone()),
    );
    object.insert("seq".to_owned(), serde_json::json!(view.seq));
    if let Some(payload) = &view.payload {
        object.insert("payload".to_owned(), payload.clone());
    }
    object.insert(
        "payload_hex".to_owned(),
        serde_json::Value::String(view.payload_hex.clone()),
    );
    serde_json::Value::Object(object)
}

fn decode_cbor_json(bytes: &[u8]) -> Option<serde_json::Value> {
    ciborium::from_reader::<ciborium::Value, _>(bytes)
        .ok()
        .and_then(|value| serde_json::to_value(value).ok())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    const EXPORT_DIGEST: pos_core::ErasureReferenceV1 =
        pos_core::ErasureReferenceV1::from_digest([233; 32]);

    #[tokio::test]
    async fn foundation_gateway_starts_without_an_installed_action_profile() {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway = Gateway::unprotected_for_harness(host).test_ok();

        assert!(!gateway.has_authorization());
        let timeline = gateway.create_timeline("foundation", None).await.test_ok();
        let timeline_id = timeline.id().to_string();
        let page = gateway.read_events_page(&timeline_id, 0, 1).await.test_ok();
        assert!(page.events.is_empty());
        assert!(matches!(
            gateway
                .submit_json_action(
                    &timeline_id,
                    &EntityId::new().to_string(),
                    EVENT_TYPE_ACTION,
                    &serde_json::json!({}),
                    "world-action",
                )
                .await,
            Err(GatewayError::ActionAuthorizationUnavailable)
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn action_capable_host_gateway_holds_a_refused_registration() {
        for mode in [
            crate::mode_profile::GatewayModeProfileIdV1::Local,
            crate::mode_profile::GatewayModeProfileIdV1::AirGapped,
        ] {
            let mut host = ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok();
            let binding = crate::mode_profile::test_bound_host(&mut host, mode);
            let gateway = Gateway::new_with_erasure_host_and_authorization(
                host,
                [EntityId::new()],
                crate::authorization::test_sourced_authorization_for(EntityId::new()),
                &binding,
                crate::PositiveRegistrationV1::Allowed,
            )
            .test_ok();
            assert!(!gateway.registration_active());
            assert!(gateway.action_registry.composition().plugins.is_empty());
            gateway.shutdown().await.test_ok();
            drop(gateway);
        }
    }

    const fn oracle_family(kind: pos_core::PipelineOutcomeKindV1) -> NotAdmitted {
        match kind {
            pos_core::PipelineOutcomeKindV1::Rejected
            | pos_core::PipelineOutcomeKindV1::InvalidPluginResult
            | pos_core::PipelineOutcomeKindV1::InvalidProviderResult
            | pos_core::PipelineOutcomeKindV1::Committed
            | pos_core::PipelineOutcomeKindV1::RecoveredDuplicate => NotAdmitted::Rejected,
            pos_core::PipelineOutcomeKindV1::InvalidObservation
            | pos_core::PipelineOutcomeKindV1::DomainConflict
            | pos_core::PipelineOutcomeKindV1::AdmissionConflict => NotAdmitted::Stale,
            pos_core::PipelineOutcomeKindV1::AuthorityRevoked
            | pos_core::PipelineOutcomeKindV1::AuthorityExpired
            | pos_core::PipelineOutcomeKindV1::InvalidDependencyDeclaration => {
                NotAdmitted::HostFault
            }
            pos_core::PipelineOutcomeKindV1::PolicyIndeterminate => NotAdmitted::PolicyUnavailable,
            pos_core::PipelineOutcomeKindV1::ResourceExhausted => NotAdmitted::LimitReached,
            pos_core::PipelineOutcomeKindV1::DependencySetExhausted => NotAdmitted::SetExhausted,
            pos_core::PipelineOutcomeKindV1::ModeBindingStale => NotAdmitted::ModeBindingStale,
        }
    }

    const fn next_kind(
        variant: pos_core::PipelineOutcomeKindV1,
    ) -> Option<pos_core::PipelineOutcomeKindV1> {
        match variant {
            pos_core::PipelineOutcomeKindV1::Rejected => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidObservation)
            }
            pos_core::PipelineOutcomeKindV1::InvalidObservation => {
                Some(pos_core::PipelineOutcomeKindV1::AuthorityRevoked)
            }
            pos_core::PipelineOutcomeKindV1::AuthorityRevoked => {
                Some(pos_core::PipelineOutcomeKindV1::AuthorityExpired)
            }
            pos_core::PipelineOutcomeKindV1::AuthorityExpired => {
                Some(pos_core::PipelineOutcomeKindV1::PolicyIndeterminate)
            }
            pos_core::PipelineOutcomeKindV1::PolicyIndeterminate => {
                Some(pos_core::PipelineOutcomeKindV1::ResourceExhausted)
            }
            pos_core::PipelineOutcomeKindV1::ResourceExhausted => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidPluginResult)
            }
            pos_core::PipelineOutcomeKindV1::InvalidPluginResult => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidProviderResult)
            }
            pos_core::PipelineOutcomeKindV1::InvalidProviderResult => {
                Some(pos_core::PipelineOutcomeKindV1::DomainConflict)
            }
            pos_core::PipelineOutcomeKindV1::DomainConflict => {
                Some(pos_core::PipelineOutcomeKindV1::AdmissionConflict)
            }
            pos_core::PipelineOutcomeKindV1::AdmissionConflict => {
                Some(pos_core::PipelineOutcomeKindV1::Committed)
            }
            pos_core::PipelineOutcomeKindV1::Committed => {
                Some(pos_core::PipelineOutcomeKindV1::RecoveredDuplicate)
            }
            pos_core::PipelineOutcomeKindV1::RecoveredDuplicate => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidDependencyDeclaration)
            }
            pos_core::PipelineOutcomeKindV1::InvalidDependencyDeclaration => {
                Some(pos_core::PipelineOutcomeKindV1::DependencySetExhausted)
            }
            pos_core::PipelineOutcomeKindV1::DependencySetExhausted => {
                Some(pos_core::PipelineOutcomeKindV1::ModeBindingStale)
            }
            pos_core::PipelineOutcomeKindV1::ModeBindingStale => None,
        }
    }

    #[test]
    fn every_outcome_kind_routes_through_the_family_table() {
        let mut walked = 0;
        let mut last = pos_core::PipelineOutcomeKindV1::Rejected;
        let mut current = Some(pos_core::PipelineOutcomeKindV1::Rejected);
        while let Some(variant) = current {
            assert_eq!(variant as usize, walked);
            assert_eq!(
                family_of_kind(variant),
                oracle_family(variant),
                "{variant:?}"
            );
            last = variant;
            walked += 1;
            current = next_kind(variant);
        }
        assert_eq!(walked, pos_core::PipelineOutcomeKindV1::COUNT);
        assert_eq!(last as usize, pos_core::PipelineOutcomeKindV1::COUNT - 1);
    }

    fn oracle_error(family: NotAdmitted, maximum: u64) -> GatewayError {
        match family {
            NotAdmitted::PolicyUnavailable => GatewayError::AuthorizationUnavailable,
            NotAdmitted::LimitReached => GatewayError::EventLimitReached { maximum },
            NotAdmitted::HostFault => GatewayError::ActionAdmissionUnavailable,
            NotAdmitted::SetExhausted => GatewayError::DependencySetExhausted,
            NotAdmitted::Stale => GatewayError::ActionObservationStale,
            NotAdmitted::ModeBindingStale => GatewayError::Store(CoreError::ModeBindingStale),
            NotAdmitted::Rejected => GatewayError::ActionRejected(
                ActionRejected::DomainValidationFailed("action was not admitted".to_owned()),
            ),
        }
    }

    const fn next_family(variant: NotAdmitted) -> Option<NotAdmitted> {
        match variant {
            NotAdmitted::PolicyUnavailable => Some(NotAdmitted::LimitReached),
            NotAdmitted::LimitReached => Some(NotAdmitted::HostFault),
            NotAdmitted::HostFault => Some(NotAdmitted::SetExhausted),
            NotAdmitted::SetExhausted => Some(NotAdmitted::Stale),
            NotAdmitted::Stale => Some(NotAdmitted::ModeBindingStale),
            NotAdmitted::ModeBindingStale => Some(NotAdmitted::Rejected),
            NotAdmitted::Rejected => None,
        }
    }

    #[test]
    fn every_family_routes_through_the_error_table() {
        let mut walked = 0;
        let mut last = NotAdmitted::PolicyUnavailable;
        let mut current = Some(NotAdmitted::PolicyUnavailable);
        while let Some(variant) = current {
            assert_eq!(variant as usize, walked);
            assert_eq!(
                format!("{:?}", not_admitted_error(variant, 9)),
                format!("{:?}", oracle_error(variant, 9))
            );
            last = variant;
            walked += 1;
            current = next_family(variant);
        }
        assert_eq!(walked, NotAdmitted::COUNT);
        assert_eq!(last as usize, NotAdmitted::COUNT - 1);
        assert!(matches!(
            admission_unavailable(9),
            GatewayError::ActionAdmissionUnavailable
        ));
    }

    #[test]
    fn host_gateway_constructor_refuses_another_store_or_a_storeless_authorizer() {
        use crate::mode_profile::{test_binding, test_bound_host, GatewayModeProfileIdV1};
        let open = || {
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok()
        };
        let construct = |host, authorization, binding: &_| {
            Gateway::new_with_erasure_host_and_authorization(
                host,
                [EntityId::new()],
                authorization,
                binding,
                crate::PositiveRegistrationV1::Refused,
            )
        };
        assert!(matches!(
            construct(
                open(),
                crate::authorization::test_sourced_authorization_for(EntityId::new()),
                &test_binding(GatewayModeProfileIdV1::Local, []),
            ),
            Err(GatewayError::Store(CoreError::ModeBindingStale))
        ));

        let mut host = open();
        drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
        assert!(matches!(
            construct(
                host,
                crate::authorization::test_sourced_authorization_for(EntityId::new()),
                &test_binding(GatewayModeProfileIdV1::AirGapped, []),
            ),
            Err(GatewayError::Store(CoreError::ModeBindingStale))
        ));

        let mut host = open();
        let air_gapped = test_bound_host(&mut host, GatewayModeProfileIdV1::AirGapped);
        assert!(matches!(
            construct(
                host,
                crate::authorization::test_authorization_for(EntityId::new()),
                &air_gapped,
            ),
            Err(GatewayError::AuthorizationUnavailable)
        ));
    }

    #[test]
    fn host_gateway_constructors_fail_closed_when_containment_is_unavailable() {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        host.bind_consent_authority(crate::serving_permit(&ConsentAuthority::new(
            ConsentAuthorityOriginV1::Unshared,
        )))
        .test_ok();
        assert!(matches!(
            Gateway::unprotected_for_harness(host),
            Err(GatewayError::Store(CoreError::Storage(_)))
        ));

        let mut host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let binding = crate::mode_profile::test_bound_host(
            &mut host,
            crate::mode_profile::GatewayModeProfileIdV1::Local,
        );
        host.bind_consent_authority(crate::serving_permit(&ConsentAuthority::new(
            ConsentAuthorityOriginV1::Unshared,
        )))
        .test_ok();
        assert!(matches!(
            Gateway::new_with_erasure_host_and_authorization(
                host,
                std::iter::empty(),
                crate::authorization::test_authorization_for(EntityId::new()),
                &binding,
                crate::PositiveRegistrationV1::Refused,
            ),
            Err(GatewayError::Store(CoreError::Storage(_)))
        ));

        let mut host = ErasureExecutionHostV1::open_gateway_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        host.bind_consent_authority(crate::serving_permit(&ConsentAuthority::new(
            ConsentAuthorityOriginV1::Unshared,
        )))
        .test_ok();
        assert!(matches!(
            Gateway::new_with_owntracks_erasure_host(host, &OwnTracksOwnerKey([0; 32]), None),
            Err(GatewayError::Store(CoreError::Storage(_)))
        ));
    }

    fn export_evaluation() -> pos_core::ReplayClaimEvaluationV1 {
        pos_core::ReplayClaimEvaluatorV1::evaluate(
            pos_core::ErasureReplayClaimV1::Exact,
            &[pos_core::ArtifactClaimInputV1 {
                registration: pos_core::RegisteredArtifactV1::new(
                    pos_core::ErasureArtifactClassV1::Export,
                    EXPORT_DIGEST,
                    pos_core::ArtifactDataClassV1::StructuralAuditMetadata,
                    None,
                    pos_core::ErasureReferenceV1::from_digest([234; 32]),
                    pos_core::ArtifactOptionalityV1::Required,
                    pos_core::ArtifactTransitionRuleV1::PreserveExact,
                ),
                current_claim: pos_core::ErasureReplayClaimV1::Exact,
                state: pos_core::ArtifactStateV1::Retained,
            }],
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
    }

    fn seed_root(host: &mut ErasureExecutionHostV1) -> pos_core::TimelineId {
        let timeline = pos_core::TimelineId::new();
        host.command_sender()
            .and_then(|mut commands| commands.open_root_timeline(timeline, "probe"))
            .test_ok();
        timeline
    }

    async fn snapshot_read_outcomes(
        gateway: &Gateway,
        timeline: pos_core::TimelineId,
    ) -> (bool, bool) {
        let served = gateway.store.projection_head(timeline, false).await.is_ok();
        gateway
            .consent_authority
            .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        let refused = matches!(
            gateway.store.projection_head(timeline, false).await,
            Err(executor::StoreExecutorError::Store(
                CoreError::ConsentAuthority(_)
            ))
        );
        (served, refused)
    }

    fn memory_host() -> ErasureExecutionHostV1 {
        ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok()
    }

    #[tokio::test]
    async fn the_harness_gateway_allows_a_slow_disk() {
        let gateway = Gateway::unprotected_for_harness(memory_host()).test_ok();
        let long = std::time::Duration::from_secs(30);
        assert_eq!(gateway.store.deadlines_for_test(), (long, long));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn a_production_gateway_keeps_five_second_deadlines() {
        let gateway = Gateway::new_with_erasure_host(memory_host(), None).test_ok();
        let five = std::time::Duration::from_secs(5);
        assert_eq!(gateway.store.deadlines_for_test(), (five, five));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn the_harness_gateway_reads_inside_the_consent_snapshot() {
        let mut host = memory_host();
        let timeline = seed_root(&mut host);
        let gateway = Gateway::unprotected_for_harness(host).test_ok();
        assert_eq!(
            snapshot_read_outcomes(&gateway, timeline).await,
            (true, true)
        );
    }

    fn shown<T, E: std::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
        result.map_err(|error| format!("{error:?}"))
    }

    #[tokio::test]
    async fn the_authorized_gateway_reads_inside_the_consent_snapshot() -> Result<(), String> {
        let mut host = shown(ErasureExecutionHostV1::open_gateway_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        ))?;
        let mode = crate::mode_profile::GatewayModeProfileIdV1::Local;
        shown(crate::mode_profile::bind_test_store(
            host.gateway_mode_binding(),
            mode,
        ))?;
        let binding = crate::mode_profile::test_binding(mode, []);
        let timeline = pos_core::TimelineId::new();
        shown(
            host.command_sender()
                .and_then(|mut commands| commands.open_root_timeline(timeline, "probe")),
        )?;
        let gateway = shown(Gateway::authorized_with_registry(
            host,
            crate::authorization::test_sourced_authorization_for(EntityId::new()),
            &binding,
            |authority| {
                super::fixture_action_registry_for_profile(
                    [EntityId::new()],
                    Some(authority),
                    binding.registration_profile_id(),
                )
            },
        ))?;
        assert_eq!(
            snapshot_read_outcomes(&gateway, timeline).await,
            (true, true)
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_owntracks_gateway_reads_inside_the_consent_snapshot() {
        let mut host = ErasureExecutionHostV1::open_gateway_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let timeline = seed_root(&mut host);
        let gateway =
            Gateway::new_with_owntracks_erasure_host(host, &OwnTracksOwnerKey([0; 32]), None)
                .test_ok();
        assert_eq!(
            snapshot_read_outcomes(&gateway, timeline).await,
            (true, true)
        );
    }

    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => {
                    std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
                }
            }
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| std::panic::resume_unwind(Box::new("expected test value")))
        }
    }

    trait TestErrorExt<E> {
        fn test_err(self) -> E;
    }

    impl<T, E: std::fmt::Debug> TestErrorExt<E> for Result<T, E> {
        fn test_err(self) -> E {
            match self {
                Ok(_value) => std::panic::resume_unwind(Box::new("expected test error")),
                Err(error) => error,
            }
        }
    }

    use super::*;
    use pos_core::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::SchemaVersion,
        geo_admission::GeoLocationAdmissionIntentV1,
        ids::EventId,
        store::{export_timeline_own, import_timeline_with_id},
        timeline::TimelineMeta,
        ConsentGrantPolicyV1, ErasureContainmentGateV1, EVENT_TYPE_CONSENT_GRANTED_V1,
        EVENT_TYPE_CONSENT_REVOKED_V1,
    };
    use pos_store::{open_store, StoreConfig};
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Arc,
        },
        time::Duration,
    };
    use tokio::sync::broadcast;

    fn memory_gw() -> Gateway {
        let mut gateway = Gateway::new(open_store(StoreConfig::Memory).test_ok());
        gateway.store.lift_deadlines_for_test();
        gateway
    }

    #[tokio::test]
    async fn an_action_append_never_reaches_a_host_timeline() {
        let gateway = memory_gw();
        for host_timeline in [
            pos_local_erasure_loader::local_principal::local_principal_consent_timeline(),
            pos_local_erasure_loader::local_principal::local_principal_authority_timeline(),
        ] {
            assert!(matches!(
                gateway
                    .append_action(
                        &host_timeline.to_string(),
                        &EntityId::new().to_string(),
                        EVENT_TYPE_ACTION,
                        &serde_json::json!({}),
                    )
                    .await,
                Err(GatewayError::ResourceUnavailable)
            ));
        }
        drop(gateway);
    }

    fn consent_grant(subject_id: EntityId, grant_seq: u64) -> ConsentGrantPolicyV1 {
        ConsentGrantPolicyV1 {
            subject_id,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 1,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq,
        }
    }

    #[tokio::test]
    async fn gateway_consent_operations_reject_invalid_timeline_ids() {
        let gateway = memory_gw();
        let revocation_error = gateway
            .issue_consent_revocation(
                "not-a-timeline",
                ConsentRevokedV1 {
                    subject_id: EntityId::new(),
                    grantee_id: EntityId::new(),
                    grant_seq: 1,
                    fence_seq: 1,
                },
            )
            .await
            .test_err();
        assert!(matches!(revocation_error, GatewayError::InvalidId(_)));
        drop(gateway);
    }

    #[test]
    fn gateway_action_registry_exposes_the_host_action_schema() {
        let registry = gateway_action_registry();
        assert!(registry.schemas.contains(EVENT_TYPE_ACTION));
    }

    #[test]
    fn action_registry_erasure_gate_binds_a_built_registry() {
        let gate: Arc<dyn ErasureGate> =
            Arc::new(pos_core::ErasureContainmentGateV1::new_test_open());
        let bound =
            bind_action_registry_erasure_gate(fixture_action_registry_builder([], None), gate);
        assert!(bound.is_ok_and(|registry| registry.schemas.contains(EVENT_TYPE_ACTION)));
    }

    #[test]
    fn gateway_action_registry_builder_propagates_binding_errors() {
        let too_many_bodies = gateway_action_registry_builder(
            std::iter::repeat(EntityId::new()),
            None,
            "live-local-v1",
        );
        assert!(matches!(
            too_many_bodies,
            Err(pos_runtime::RuntimeError::OutputAdmission(
                pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid {
                    kind: "configuration"
                }
            ))
        ));

        let descriptor = GatewayActionPlugin {
            id: PluginId::new(),
        };
        let configuration_details: Vec<u8> = Vec::new();
        assert!(matches!(
            super::gateway_output_binding(&descriptor, &configuration_details),
            Err(pos_runtime::RuntimeError::CapabilityMismatch { .. })
        ));
        let invalid_profile = gateway_output_binding_with_profile(
            &descriptor,
            &configuration_details,
            "unknown-profile",
        );
        assert!(matches!(
            invalid_profile,
            Err(pos_runtime::RuntimeError::CapabilityMismatch { .. })
        ));

        assert!(matches!(
            Gateway::from_host_components(
                executor::StoreExecutor::new_with_consent_authority(
                    open_store(StoreConfig::Memory).test_ok(),
                    crate::serving_permit(&ConsentAuthority::new(
                        ConsentAuthorityOriginV1::Unshared
                    )),
                ),
                broadcast::channel(EVENT_BUS_CAPACITY).0,
                GatewayLimits::LOCAL_DEFAULT,
                false,
                Err(pos_runtime::RuntimeError::UnknownEventType(
                    "world.unowned".to_owned(),
                )),
                ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
                GatewayProtection::Unprotected,
            ),
            Err(GatewayError::ActionRegistry(
                pos_runtime::RuntimeError::UnknownEventType(_)
            ))
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn world_body_constructor_without_principal_is_fail_closed() {
        let body = EntityId::new();
        let gateway =
            Gateway::new_with_world_bodies(open_store(StoreConfig::Memory).test_ok(), [body]);
        assert!(!gateway.has_authorization());
        assert!(!gateway.owntracks_enabled);
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn action_submission_rejects_unauthorized_inputs_before_store_access() {
        let gateway = memory_gw();
        assert!(matches!(
            gateway
                .submit_json_action(
                    &TimelineId::new().to_string(),
                    &EntityId::new().to_string(),
                    EVENT_TYPE_ACTION,
                    &serde_json::json!({}),
                    "world.action.v1.submit",
                )
                .await,
            Err(GatewayError::ActionAuthorizationUnavailable)
        ));
        let proposal = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            EntityId::new(),
            CanonicalBytes::from_static(b"payload"),
            Kind::new("world.action.v1.submit"),
        );
        assert!(matches!(
            gateway
                .submit_proposed_action(&TimelineId::new().to_string(), proposal)
                .await,
            Err(GatewayError::ActionAuthorizationUnavailable)
        ));
        assert!(matches!(
            gateway
                .submit_json_action(
                    &TimelineId::new().to_string(),
                    "not-an-entity",
                    EVENT_TYPE_ACTION,
                    &serde_json::json!({}),
                    "world.action.v1.submit",
                )
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    "not-a-timeline",
                    &EntityId::new().to_string(),
                    EVENT_TYPE_ACTION,
                    &serde_json::json!({}),
                    "world.action.v1.submit",
                    "ingress-1",
                )
                .await,
            Err(GatewayError::ActionAuthorizationUnavailable)
        ));
        assert!(matches!(
            gateway
                .read_events_page_authorized(
                    &TimelineId::new().to_string(),
                    0,
                    1,
                    GatewayAuthorizationRequest::read(
                        EntityId::new(),
                        TimelineId::new(),
                        0,
                        1,
                        WallTime::now(),
                    ),
                )
                .await,
            Err(GatewayError::AuthorizationUnavailable)
        ));
        drop(gateway);
    }

    #[tokio::test]
    async fn authority_bound_gateway_rechecks_principal_before_action_commit() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let authorization = crate::authorization::test_authorization_for(actor);
        let audit_host = authorization.clone();
        let revoked_authority = crate::authorization::test_revoked_authority_for(actor);
        let gateway = super::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [body],
            authorization,
        )
        .test_ok();
        let timeline = gateway
            .create_timeline("authority-action", None)
            .await
            .test_ok();
        let payload = serde_json::json!({
            "actor_entity_id": actor,
            "body_entity_id": body,
            "action_kind": "impulse",
            "params": [1.0, 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1
        });
        let action = gateway
            .submit_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_ok();
        assert_eq!(action.event().entity, actor);
        let audits = audit_host.audits();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].actor_entity_id(), actor);
        assert_eq!(audits[0].event_id(), Some(action.event().id));
        assert_eq!(audits[0].principal().trust_domain(), "gateway.test");

        audit_host
            .replace_authority(revoked_authority)
            .await
            .test_ok();
        let revoked = gateway
            .submit_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_err();
        assert!(matches!(
            revoked,
            GatewayError::AuthorizationDenied(denial) if denial.denial() == GatewayAuthorityDenial::Revoked
        ));

        let denied = gateway
            .submit_json_action(
                &timeline.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_err();
        assert!(matches!(
            denied,
            GatewayError::AuthorizationDenied(denial) if denial.denial() == GatewayAuthorityDenial::Unauthorized
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn host_owned_action_command_fences_plugin_approval_and_append() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let authorization = crate::authorization::test_authorization_for(actor);
        let audit_host = authorization.clone();
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway =
            super::gateway_with_erasure_host_and_authorization(host, [body], authorization)
                .test_ok();
        let timeline = gateway
            .create_timeline("host-owned-action", None)
            .await
            .test_ok();
        let payload = serde_json::json!({
            "actor_entity_id": actor,
            "body_entity_id": body,
            "action_kind": "impulse",
            "params": [1.0, 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1
        });
        let action = gateway
            .submit_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_ok();
        assert_eq!(action.event().entity, actor);
        assert_eq!(audit_host.audits()[0].event_id(), Some(action.event().id));

        let missing = gateway
            .submit_json_action(
                &TimelineId::new().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_err();
        assert!(matches!(
            missing,
            GatewayError::Store(CoreError::TimelineNotFound(_))
        ));
        assert_eq!(audit_host.audits().len(), 1);

        let first = gateway
            .submit_identified_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
                "host-owned-action-1",
            )
            .await
            .test_ok();
        let duplicate = gateway
            .submit_identified_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
                "host-owned-action-1",
            )
            .await
            .test_ok();
        assert!(!first.duplicate());
        assert!(duplicate.duplicate());
        assert_eq!(duplicate.event().id, first.event().id);
        assert_eq!(audit_host.audits().len(), 3);
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn host_owned_action_rechecks_authentication_inside_the_erasure_fence() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let authorization = crate::authorization::test_authorization_reject_after_first_for(actor);
        let audit_host = authorization.clone();
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway =
            super::gateway_with_erasure_host_and_authorization(host, [body], authorization)
                .test_ok();
        let timeline = gateway
            .create_timeline("host-authority-commit-recheck", None)
            .await
            .test_ok();
        let payload = serde_json::json!({
            "actor_entity_id": actor,
            "body_entity_id": body,
            "action_kind": "impulse",
            "params": [1.0, 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1
        });

        let error = gateway
            .submit_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_err();
        assert!(matches!(error, GatewayError::AuthorizationUnavailable));
        assert!(audit_host.audits().is_empty());
        assert_eq!(
            gateway
                .store
                .protected_logical_head(timeline.id())
                .await
                .test_ok(),
            Seq::ZERO
        );
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn authorized_action_commands_preserve_the_event_ceiling_error() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let authorization = crate::authorization::test_authorization_for(actor);
        let audit_host = authorization.clone();
        let mut gateway = super::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [body],
            authorization,
        )
        .test_ok();
        let timeline = gateway
            .create_timeline("action-event-ceiling", None)
            .await
            .test_ok();
        let payload = serde_json::json!({
            "actor_entity_id": actor,
            "body_entity_id": body,
            "action_kind": "impulse",
            "params": [1.0, 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1
        });

        let first = gateway
            .submit_identified_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
                "generic-action-success",
            )
            .await
            .test_ok();
        let duplicate = gateway
            .submit_identified_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
                "generic-action-success",
            )
            .await
            .test_ok();
        assert!(!first.duplicate());
        assert!(duplicate.duplicate());
        assert_eq!(duplicate.event().id, first.event().id);
        gateway.limits.max_events_per_timeline = 1;

        let ordinary = gateway
            .submit_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_err();
        assert!(matches!(
            ordinary,
            GatewayError::EventLimitReached { maximum: 1 }
        ));
        let identified = gateway
            .submit_identified_json_action(
                &timeline.id().to_string(),
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
                "event-ceiling",
            )
            .await
            .test_err();
        assert!(matches!(
            identified,
            GatewayError::EventLimitReached { maximum: 1 }
        ));
        assert_eq!(audit_host.audits().len(), 2);
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    async fn assert_authority_proposed_action_boundaries(
        gateway: &Gateway,
        timeline_id: &str,
        actor: EntityId,
    ) {
        let proposal = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            actor,
            CanonicalBytes::from_static(b"payload"),
            Kind::new("world.action.v1.submit"),
        );

        assert!(matches!(
            gateway
                .submit_proposed_action("not-a-timeline", proposal.clone())
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway
                .submit_proposed_action(&TimelineId::new().to_string(), proposal.clone())
                .await,
            Err(GatewayError::Store(CoreError::TimelineNotFound(_)))
        ));
        let malformed = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            actor,
            CanonicalBytes::from_static(&[0xff]),
            Kind::new("world.action.v1.submit"),
        );
        assert!(matches!(
            gateway.submit_proposed_action(timeline_id, malformed).await,
            Err(GatewayError::ActionRejectedBy {
                origin: ActionRejectionOriginV1::Approver,
                reason: ActionRejected::DomainValidationFailed(_),
            })
        ));
    }

    async fn assert_authority_identified_action_boundaries(
        gateway: &Gateway,
        timeline_id: &str,
        actor: EntityId,
        payload: &serde_json::Value,
    ) {
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    "not-a-timeline",
                    &actor.to_string(),
                    EVENT_TYPE_ACTION,
                    payload,
                    "world.action.v1.submit",
                    "boundary-invalid-timeline",
                )
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    &TimelineId::new().to_string(),
                    &actor.to_string(),
                    EVENT_TYPE_ACTION,
                    payload,
                    "world.action.v1.submit",
                    "boundary-missing-timeline",
                )
                .await,
            Err(GatewayError::Store(CoreError::TimelineNotFound(_)))
        ));
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    timeline_id,
                    "not-an-entity",
                    EVENT_TYPE_ACTION,
                    payload,
                    "world.action.v1.submit",
                    "boundary-invalid-entity",
                )
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    timeline_id,
                    &EntityId::new().to_string(),
                    EVENT_TYPE_ACTION,
                    payload,
                    "world.action.v1.submit",
                    "boundary-denied-actor",
                )
                .await,
            Err(GatewayError::AuthorizationDenied(denial)) if denial.denial() == GatewayAuthorityDenial::Unauthorized
        ));
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    timeline_id,
                    &actor.to_string(),
                    EVENT_TYPE_ACTION,
                    payload,
                    "",
                    "boundary-empty-capability",
                )
                .await,
            Err(GatewayError::ActionRejected(
                ActionRejected::CapabilityNotGranted
            ))
        ));
        let malformed_payload = serde_json::json!({"malformed": true});
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    timeline_id,
                    &actor.to_string(),
                    EVENT_TYPE_ACTION,
                    &malformed_payload,
                    "world.action.v1.submit",
                    "boundary-malformed-payload",
                )
                .await,
            Err(GatewayError::ActionRejected(_))
        ));
        let oversized_payload = serde_json::json!({"data": "x".repeat(5000)});
        assert!(matches!(
            gateway
                .submit_identified_json_action(
                    timeline_id,
                    &actor.to_string(),
                    EVENT_TYPE_ACTION,
                    &oversized_payload,
                    "world.action.v1.submit",
                    "boundary-oversized-payload",
                )
                .await,
            Err(GatewayError::ActionRejected(_))
        ));
    }

    #[tokio::test]
    async fn authority_bound_gateway_action_paths_fail_closed_at_each_public_boundary() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let authorization = crate::authorization::test_authorization_for(actor);
        let audit_host = authorization.clone();
        let gateway = super::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [body],
            authorization,
        )
        .test_ok();
        let timeline = gateway
            .create_timeline("authority-action-boundaries", None)
            .await
            .test_ok();
        let timeline_id = timeline.id().to_string();
        assert_authority_proposed_action_boundaries(&gateway, &timeline_id, actor).await;
        let payload = serde_json::json!({
            "actor_entity_id": actor,
            "body_entity_id": body,
            "action_kind": "impulse",
            "params": [1.0, 0.0],
            "action_scope": 0,
            "catalogue_version": 1,
            "tick": 1
        });
        let malformed_request = gateway
            .submit_json_action(
                &timeline_id,
                &actor.to_string(),
                "",
                &payload,
                "world.action.v1.submit",
            )
            .await
            .test_err();
        assert!(matches!(
            malformed_request,
            GatewayError::ActionRejected(ActionRejected::UnknownEventType)
        ));
        assert_authority_identified_action_boundaries(&gateway, &timeline_id, actor, &payload)
            .await;
        let appended = gateway
            .submit_identified_json_action(
                &timeline_id,
                &actor.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
                "world.action.v1.submit",
                "boundary-success",
            )
            .await
            .test_ok();
        assert_eq!(appended.event().entity, actor);
        assert_eq!(audit_host.audits().len(), 1);
        assert_eq!(audit_host.audits()[0].event_id(), Some(appended.event().id));

        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn authority_bound_gateway_protects_reads_without_enumerating_missing_actor() {
        let actor = EntityId::new();
        let authorization = crate::authorization::test_authorization_for(actor);
        let gateway = Gateway::new_with_world_bodies_and_authorization(
            open_store(StoreConfig::Memory).test_ok(),
            [],
            authorization,
        );
        let timeline = gateway
            .create_timeline("authority-read", None)
            .await
            .test_ok();
        let unguarded_page = gateway
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_err();
        assert!(matches!(
            unguarded_page,
            GatewayError::AuthorizationUnavailable
        ));
        let denied = gateway
            .read_events_page_authorized(
                &timeline.id().to_string(),
                0,
                1,
                GatewayAuthorizationRequest::read(
                    EntityId::new(),
                    timeline.id(),
                    0,
                    1,
                    WallTime::now(),
                ),
            )
            .await
            .test_err();
        assert!(matches!(
            denied,
            GatewayError::AuthorizationEvidenceUnavailable
        ));
        let invalid_timeline = gateway
            .read_events_page_authorized(
                "not-a-timeline",
                0,
                1,
                GatewayAuthorizationRequest::read(actor, timeline.id(), 0, 1, WallTime::now()),
            )
            .await
            .test_err();
        assert!(matches!(invalid_timeline, GatewayError::InvalidId(_)));
        for (from_position, limit) in [(1, 1), (0, 2)] {
            let mismatched_range = gateway
                .read_events_page_authorized(
                    &timeline.id().to_string(),
                    0,
                    1,
                    GatewayAuthorizationRequest::read(
                        actor,
                        timeline.id(),
                        from_position,
                        limit,
                        WallTime::now(),
                    ),
                )
                .await
                .test_err();
            assert!(matches!(
                mismatched_range,
                GatewayError::InvalidAuthorizationRequest
            ));
        }

        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn authorized_public_page_cursor_preserves_read_authorization() {
        let actor = EntityId::new();
        let gateway = Gateway::new_with_world_bodies_and_authorization(
            open_store(StoreConfig::Memory).test_ok(),
            [],
            crate::authorization::test_authorization_for(actor),
        );
        let timeline = gateway
            .create_timeline("authorized-public-cursor", None)
            .await
            .test_ok();
        let id = timeline.id().to_string();
        for marker in 1..=2 {
            gateway
                .append_action(
                    &id,
                    &actor.to_string(),
                    EVENT_TYPE_ACTION,
                    &serde_json::json!({"marker": marker}),
                )
                .await
                .test_ok();
        }
        let request =
            GatewayAuthorizationRequest::read(actor, timeline.id(), 0, 1, WallTime::now());
        let first = gateway
            .read_events_page_authorized(&id, 0, 1, request)
            .await
            .test_ok();
        let cursor = first.next_cursor.test_ok();
        let second = gateway
            .read_events_page_authorized_after(&id, cursor, 1, actor)
            .await
            .test_ok();
        assert_eq!(second.events[0].seq.as_u64(), 2);
        assert!(second.next_cursor.is_none());
        assert!(matches!(
            gateway
                .read_events_page_authorized_after("not-a-timeline", cursor, 1, actor)
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway
                .read_events_page_authorized_after(
                    &TimelineId::new().to_string(),
                    cursor,
                    1,
                    actor,
                )
                .await,
            Err(GatewayError::InvalidId(_))
        ));
        assert!(matches!(
            gateway
                .read_events_page_authorized_after(&id, cursor, 1, EntityId::new())
                .await,
            Err(GatewayError::AuthorizationEvidenceUnavailable)
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn cursor_without_inventory_generation_cannot_continue_host_read() {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok();
        let gateway = Gateway::unprotected_for_harness(host).test_ok();
        let timeline = gateway
            .create_timeline("generationless-cursor", None)
            .await
            .test_ok();
        let cursor = EventPageCursor {
            timeline_id: timeline.id(),
            from_seq: Seq::from_u64(1),
            inventory_generation: None,
        };
        assert!(matches!(
            gateway
                .read_events_page_after(&timeline.id().to_string(), cursor, 1)
                .await,
            Err(GatewayError::StaleEventCursor)
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn authority_bound_gateway_rejects_action_capability_as_read() {
        let actor = EntityId::new();
        let timeline = TimelineId::new();
        let gateway = Gateway::new_with_world_bodies_and_authorization(
            open_store(StoreConfig::Memory).test_ok(),
            [],
            crate::authorization::test_action_only_authorization_for(actor),
        );
        let mut action_shaped_read = GatewayAuthorizationRequest::action(
            actor,
            timeline,
            EVENT_TYPE_ACTION,
            "world.action.v1.submit",
            WallTime::now(),
        );
        action_shaped_read.target = GatewayAuthorizationTarget::Read {
            timeline_id: timeline,
            from_position: Seq::ZERO,
            limit: 1,
        };
        let substituted_operation = gateway
            .read_events_page_authorized(&timeline.to_string(), 0, 1, action_shaped_read)
            .await
            .test_err();
        assert!(matches!(
            substituted_operation,
            GatewayError::AuthorizationEvidenceUnavailable
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn authority_bound_gateway_uses_host_time_for_read_expiry() {
        let actor = EntityId::new();
        let gateway = Gateway::new_with_world_bodies_and_authorization(
            open_store(StoreConfig::Memory).test_ok(),
            [],
            crate::authorization::test_expired_authorization_for(actor),
        );
        let timeline = gateway
            .create_timeline("expired-read", None)
            .await
            .test_ok();
        let request =
            GatewayAuthorizationRequest::read(actor, timeline.id(), 0, 1, WallTime::from_micros(1));
        let error = gateway
            .read_events_page_authorized(&timeline.id().to_string(), 0, 1, request)
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::AuthorizationEvidenceUnavailable
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn authority_bound_gateway_filters_subject_controlled_reads_and_normalizes_missing() {
        let actor = EntityId::new();
        for event_type in [
            "persona.profile",
            "model.fit",
            "export.bundle",
            "timeline.fork.created",
            "retention.policy",
        ] {
            let target = TimelineId::new();
            let gateway = Gateway::new_with_world_bodies_and_authorization(
                Box::new(ScriptedStore {
                    mode: ScriptMode::SubjectControlledRead(event_type),
                }),
                [],
                crate::authorization::test_authorization_for(actor),
            );
            let page = gateway
                .read_events_page_authorized(
                    &target.to_string(),
                    0,
                    1,
                    GatewayAuthorizationRequest::read(actor, target, 0, 1, WallTime::now()),
                )
                .await
                .test_ok();
            assert!(page.events.is_empty());
            assert_eq!(page.next_from_seq, None);
            gateway.shutdown().await.test_ok();
            drop(gateway);
        }

        for mode in [
            ScriptMode::ReadPayloadTooLarge,
            ScriptMode::ReadMetadataTooLarge,
            ScriptMode::ReadForkDepthTooLarge,
            ScriptMode::ReadBytesTooLarge,
            ScriptMode::ReadTimeTooLarge,
        ] {
            let target = TimelineId::new();
            let gateway = Gateway::new_with_world_bodies_and_authorization(
                Box::new(ScriptedStore { mode }),
                [],
                crate::authorization::test_authorization_for(actor),
            );
            let error = gateway
                .read_events_page_authorized(
                    &target.to_string(),
                    0,
                    1,
                    GatewayAuthorizationRequest::read(actor, target, 0, 1, WallTime::now()),
                )
                .await
                .test_err();
            assert_eq!(error.to_string(), "resource not found");
            gateway.shutdown().await.test_ok();
            drop(gateway);
        }

        let missing = Gateway::new_with_world_bodies_and_authorization(
            Box::new(ScriptedStore {
                mode: ScriptMode::MissingTimeline,
            }),
            [],
            crate::authorization::test_authorization_for(actor),
        );
        let missing_target = TimelineId::new();
        let missing_error = missing
            .read_events_page_authorized(
                &missing_target.to_string(),
                0,
                1,
                GatewayAuthorizationRequest::read(actor, missing_target, 0, 1, WallTime::now()),
            )
            .await
            .test_err();
        assert_eq!(missing_error.to_string(), "resource not found");
        missing.shutdown().await.test_ok();
        drop(missing);
    }

    #[tokio::test]
    async fn authority_unavailability_maps_through_the_public_read_seam() {
        let actor = EntityId::new();
        let gateway = Gateway::new_with_world_bodies_and_authorization(
            open_store(StoreConfig::Memory).test_ok(),
            [],
            crate::authorization::test_authorization_unavailable_for(actor),
        );
        let timeline = gateway
            .create_timeline("authority-unavailable", None)
            .await
            .test_ok();
        let error = gateway
            .read_events_page_authorized(
                &timeline.id().to_string(),
                0,
                1,
                GatewayAuthorizationRequest::read(actor, timeline.id(), 0, 1, WallTime::now()),
            )
            .await
            .test_err();
        assert!(matches!(error, GatewayError::AuthorizationUnavailable));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    struct TemporarySqliteFile {
        path: String,
    }

    impl TemporarySqliteFile {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "piglor-gateway-{label}-{}-{}.sqlite",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .test_ok()
                    .as_nanos(),
            ));
            Self {
                path: path.to_str().test_ok().to_owned(),
            }
        }
    }

    impl Drop for TemporarySqliteFile {
        fn drop(&mut self) {
            for suffix in ["", "-shm", "-wal"] {
                drop(std::fs::remove_file(format!("{}{suffix}", self.path)));
            }
        }
    }

    #[derive(Clone, Copy)]
    enum ScriptMode {
        FailCreate,
        FailList,
        FailGetTimeline,
        EmptyAppend,
        FailAppend,
        FailConsentRevocationAppend,
        FenceConsentRevocationAppend,
        FailRead,
        ReadPayloadTooLarge,
        ReadMetadataTooLarge,
        ReadForkDepthTooLarge,
        ReadBytesTooLarge,
        ReadTimeTooLarge,
        RejectListUse,
        GeographicRead(&'static str),
        ConsentRead(&'static str),
        SubjectControlledRead(&'static str),
        MissingTimeline,
    }

    struct ScriptedStore {
        mode: ScriptMode,
    }

    impl EventStore for ScriptedStore {
        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            if matches!(self.mode, ScriptMode::FailCreate) {
                return Err(CoreError::Storage("create failed".into()));
            }
            Ok(Timeline::new(TimelineMeta::root(name)))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            if matches!(self.mode, ScriptMode::FailAppend) {
                return Err(CoreError::Storage("append failed".into()));
            }
            if matches!(self.mode, ScriptMode::FailConsentRevocationAppend)
                && drafts
                    .iter()
                    .any(|draft| draft.event_type == Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1))
            {
                return Err(CoreError::Storage("revocation append failed".into()));
            }
            if matches!(self.mode, ScriptMode::EmptyAppend) {
                return Ok(Vec::new());
            }
            Ok(drafts
                .iter()
                .enumerate()
                .map(|(i, d)| Event {
                    id: EventId::new(),
                    entity: d.entity,
                    event_type: d.event_type.clone(),
                    payload: d.payload.clone(),
                    wall_time: d.wall_time.unwrap_or_else(WallTime::now),
                    seq: Seq::from_u64(i as u64 + 1),
                    causation_id: d.causation_id,
                    correlation_id: d.correlation_id,
                    schema_version: d.schema_version,
                    signature: None,
                    signature_identity: None,
                    origin: None,
                    payload_hash: Hash::from_bytes([0u8; 32]),
                })
                .collect())
        }

        fn append_bounded(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
            _max_owned_events: u64,
        ) -> Result<Option<Vec<Event>>, CoreError> {
            if matches!(self.mode, ScriptMode::FailGetTimeline) {
                return Err(CoreError::Storage("get timeline failed".into()));
            }
            self.append(timeline, drafts).map(Some)
        }

        fn append_unshared_consent_revocation(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
            _permit: pos_core::ConsentAppendPermit,
            _cleanup_scope: AppendDedupScope,
        ) -> Result<Vec<Event>, CoreError> {
            if matches!(self.mode, ScriptMode::FenceConsentRevocationAppend) {
                return Err(CoreError::ConsentAuthority(
                    pos_core::ConsentAuthorityErrorV1::LeaseFenced,
                ));
            }
            self.append(timeline, drafts)
        }

        fn read(&self, timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            if matches!(self.mode, ScriptMode::FailRead) {
                return Err(CoreError::Storage("read failed".into()));
            }
            if matches!(self.mode, ScriptMode::MissingTimeline) {
                return Err(CoreError::TimelineNotFound(timeline));
            }
            let bounded_error = match self.mode {
                ScriptMode::ReadPayloadTooLarge => Some(CoreError::PayloadTooLarge { size: 1 }),
                ScriptMode::ReadMetadataTooLarge => Some(CoreError::EventMetadataTooLarge {
                    field: "event_type",
                    size: 1,
                }),
                ScriptMode::ReadForkDepthTooLarge => {
                    Some(CoreError::ForkDepthTooLarge { depth: 1 })
                }
                ScriptMode::ReadBytesTooLarge => Some(CoreError::ReadBytesTooLarge { size: 1 }),
                ScriptMode::ReadTimeTooLarge => {
                    Some(CoreError::ReadTimeTooLarge { elapsed_micros: 1 })
                }
                _ => None,
            };
            if let Some(error) = bounded_error {
                return Err(error);
            }
            if let ScriptMode::GeographicRead(event_type)
            | ScriptMode::ConsentRead(event_type)
            | ScriptMode::SubjectControlledRead(event_type) = self.mode
            {
                let payload = CanonicalBytes::from_vec(b"protected".to_vec());
                return Ok(vec![Event {
                    id: EventId::new(),
                    entity: EntityId::new(),
                    event_type: Kind::new(event_type),
                    payload,
                    wall_time: WallTime::from_micros(1),
                    seq: Seq::from_u64(1),
                    causation_id: None,
                    correlation_id: None,
                    schema_version: SchemaVersion::V1,
                    signature: None,
                    signature_identity: None,
                    origin: None,
                    payload_hash: Hash::from_bytes([0; 32]),
                }]);
            }
            Ok(Vec::new())
        }

        fn read_bounded(
            &self,
            timeline: TimelineId,
            range: SeqRange,
            _bounds: EventReadBounds,
        ) -> Result<Vec<Event>, CoreError> {
            self.read(timeline, range)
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
            assert!(
                !matches!(self.mode, ScriptMode::RejectListUse),
                "Gateway root quota must not materialise Timeline lists"
            );
            if matches!(self.mode, ScriptMode::FailList) {
                return Err(CoreError::Storage("list failed".into()));
            }
            Ok(Vec::new())
        }

        fn root_timeline_count_bounded(&self, _maximum: usize) -> Result<usize, CoreError> {
            if matches!(self.mode, ScriptMode::FailList) {
                return Err(CoreError::Storage("root count failed".into()));
            }
            Ok(0)
        }

        fn get_timeline(&self, _id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            if matches!(self.mode, ScriptMode::FailGetTimeline) {
                return Err(CoreError::Storage("get timeline failed".into()));
            }
            if matches!(self.mode, ScriptMode::MissingTimeline) {
                return Ok(None);
            }
            Ok(Some(Timeline::new(TimelineMeta::root("scripted"))))
        }

        fn logical_head(&self, _id: TimelineId) -> Result<Seq, CoreError> {
            Ok(Seq::ZERO)
        }

        fn append_intent_or_duplicate_bounded(
            &mut self,
            _timeline: TimelineId,
            _identity: AppendIdentity,
            _intent: AppendIntent,
            _max_owned_events: u64,
        ) -> Result<Option<AppendOrDuplicateOutcome>, CoreError> {
            Err(CoreError::Storage("scripted bounded append failed".into()))
        }

        fn read_event_by_id(
            &self,
            _timeline: TimelineId,
            _event_id: EventId,
        ) -> Result<Option<Event>, CoreError> {
            Ok(None)
        }
    }

    struct BlockFirstRootCount {
        inner: Box<dyn EventStore>,
        started: tokio::sync::mpsc::UnboundedSender<()>,
        release: mpsc::Receiver<()>,
        block: AtomicBool,
    }

    impl EventStore for BlockFirstRootCount {
        fn bind_erasure_gate(
            &mut self,
            gate: Arc<ErasureContainmentGateV1>,
        ) -> Result<(), CoreError> {
            self.inner.bind_erasure_gate(gate)
        }

        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            self.inner.create_timeline(name)
        }

        fn append(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            self.inner.append(timeline, drafts)
        }

        fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
            self.inner.read(timeline, range)
        }

        fn read_bounded(
            &self,
            timeline: TimelineId,
            range: SeqRange,
            bounds: EventReadBounds,
        ) -> Result<Vec<Event>, CoreError> {
            self.inner.read_bounded(timeline, range, bounds)
        }

        fn fork(
            &mut self,
            parent: TimelineId,
            at_seq: Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            self.inner.fork(parent, at_seq, name)
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            self.inner.list_timelines()
        }

        fn root_timeline_count_bounded(&self, maximum: usize) -> Result<usize, CoreError> {
            if self.block.swap(false, Ordering::SeqCst) {
                self.started.send(()).test_ok();
                self.release.recv().test_ok();
            }
            self.inner.root_timeline_count_bounded(maximum)
        }

        fn get_timeline(&self, id: TimelineId) -> Result<Option<Timeline>, CoreError> {
            self.inner.get_timeline(id)
        }
    }

    #[tokio::test]
    async fn closed_executor_is_typed_at_gateway_seam() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(9);
        let _ = std::thread::spawn(move || drop(rx.blocking_recv()));
        let gateway =
            Gateway::with_executor_for_test(executor::StoreExecutor::from_sender_for_test(tx));

        assert!(matches!(
            gateway.create_timeline("closed", None).await,
            Err(GatewayError::StoreExecutorClosed)
        ));
        assert!(matches!(
            gateway
                .issue_consent_revocation(
                    &TimelineId::new().to_string(),
                    ConsentRevokedV1 {
                        subject_id: EntityId::new(),
                        grantee_id: EntityId::new(),
                        grant_seq: 1,
                        fence_seq: 1,
                    },
                )
                .await,
            Err(GatewayError::StoreExecutorClosed)
        ));
        drop(gateway);
    }

    #[tokio::test]
    async fn closed_queue_is_typed_at_gateway_seam() {
        let (tx, rx) = tokio::sync::mpsc::channel(9);
        drop(rx);
        let gateway =
            Gateway::with_executor_for_test(executor::StoreExecutor::from_sender_for_test(tx));

        assert!(matches!(
            gateway.create_timeline("closed-queue", None).await,
            Err(GatewayError::StoreExecutorClosed)
        ));
        drop(gateway);
    }

    #[tokio::test]
    async fn saturated_gateway_append_is_typed_and_does_not_mutate_or_publish() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        let timeline = store.create_timeline("saturation-target").test_ok();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = mpsc::channel();
        let gateway = Gateway::with_executor_for_test(executor::StoreExecutor::new(Box::new(
            BlockFirstRootCount {
                inner: store,
                started: started_tx,
                release: release_rx,
                block: AtomicBool::new(true),
            },
        )));
        let blocker_gateway = gateway.clone();
        let blocker =
            tokio::spawn(async move { blocker_gateway.store.root_count(MAX_TIMELINES).await });
        tokio::time::timeout(Duration::from_secs(1), started_rx.recv())
            .await
            .test_ok()
            .test_ok();

        let mut queued = Vec::new();
        for _ in 0..executor::QUEUE_CAPACITY {
            let queued_gateway = gateway.clone();
            queued.push(tokio::spawn(async move {
                queued_gateway
                    .purge_expired_ingress_identities(std::num::NonZeroUsize::new(1).test_ok())
                    .await
            }));
            tokio::task::yield_now().await;
        }
        let mut notices = gateway.subscribe();

        let error = gateway
            .append_action(
                &timeline.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({"choice": "saturated"}),
            )
            .await
            .test_err();

        assert!(matches!(error, GatewayError::StoreExecutorSaturated));
        release_tx.send(()).test_ok();
        let blocker_result = blocker.await.test_ok();
        assert!(blocker_result.is_ok(), "blocker result: {blocker_result:?}");
        for request in queued {
            assert!(request.await.is_ok());
        }
        assert!(matches!(
            notices.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));

        let page = gateway
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_ok();
        assert!(page.events.is_empty());
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn create_timeline_and_append_action_roundtrip() {
        let gw = memory_gw();
        let tl = gw.create_timeline("demo", None).await.test_ok();
        let entity = EntityId::new().to_string();
        let event = gw
            .append_action(
                &tl.id().to_string(),
                &entity,
                EVENT_TYPE_ACTION,
                &serde_json::json!({"dx": 1.0, "dy": 0.0}),
            )
            .await
            .test_ok();
        assert_eq!(event.event_type.as_str(), EVENT_TYPE_ACTION);
        let page = gw
            .read_events_page(&tl.id().to_string(), 0, MAX_EVENTS_PER_POLL)
            .await
            .test_ok();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].id, event.id);
        assert_eq!(page.next_from_seq, None);
        drop(gw);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn gateway_issues_only_canonical_revocation_events_at_the_bound_sequence() {
        let gateway = memory_gw();
        let timeline = gateway
            .create_timeline("consent-host", None)
            .await
            .test_ok();
        let mut notices = gateway.subscribe();
        let token =
            gateway.record_grant_for_test(timeline.id(), &consent_grant(EntityId::new(), 1));
        assert_eq!(token.grant_seq(), 1);

        let revocation = ConsentRevokedV1 {
            subject_id: token.subject_id(),
            grantee_id: token.grantee_id(),
            grant_seq: token.grant_seq(),
            fence_seq: 1,
        };
        let revocation_event = gateway
            .issue_consent_revocation(&timeline.id().to_string(), revocation.clone())
            .await
            .test_ok();
        assert_eq!(
            revocation_event.event_type.as_str(),
            EVENT_TYPE_CONSENT_REVOKED_V1
        );
        assert_eq!(
            ConsentRevokedV1::decode(&revocation_event.payload).test_ok(),
            revocation
        );
        assert!(matches!(
            notices.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        let already_fenced = gateway
            .issue_consent_revocation(&timeline.id().to_string(), revocation)
            .await
            .test_err();
        assert!(matches!(
            already_fenced,
            GatewayError::ConsentRevocationAlreadyRecorded
        ));
        drop(gateway);
    }

    async fn submit_subject_action(
        gateway: &Gateway,
        timeline_id: &str,
        (subject, body): (EntityId, EntityId),
        tick: usize,
        key: &str,
    ) -> AdmittedAction {
        gateway
            .submit_identified_json_action(
                timeline_id,
                &subject.to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({
                    "actor_entity_id": subject,
                    "body_entity_id": body,
                    "action_kind": "impulse",
                    "params": [1.0, 0.0],
                    "action_scope": 0,
                    "catalogue_version": 1,
                    "tick": tick
                }),
                "world.action.v1.submit",
                key,
            )
            .await
            .test_ok()
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn consent_revocation_removes_subject_ingress_dedup_identities() {
        let subject = EntityId::new();
        let body = EntityId::new();
        let authorization = crate::authorization::test_authorization_for(subject);
        let gateway = super::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [body],
            authorization,
        )
        .test_ok();
        let timeline = gateway
            .create_timeline("consent-dedup-cleanup", None)
            .await
            .test_ok();
        let timeline_id = timeline.id().to_string();
        let token = gateway.record_grant_for_test(timeline.id(), &consent_grant(subject, 1));
        let first =
            submit_subject_action(&gateway, &timeline_id, (subject, body), 0, "device-1:42").await;
        assert!(!first.duplicate());

        for index in 1..=CONSENT_DEDUP_CLEANUP_BATCH.get().saturating_mul(2) {
            let result = submit_subject_action(
                &gateway,
                &timeline_id,
                (subject, body),
                index,
                &format!("bulk-device:{index}"),
            )
            .await;
            assert!(!result.duplicate());
        }

        let fence_seq = gateway
            .store
            .protected_logical_head(timeline.id())
            .await
            .test_ok()
            .as_u64()
            .saturating_add(1);
        gateway
            .issue_consent_revocation(
                &timeline_id,
                ConsentRevokedV1 {
                    subject_id: token.subject_id(),
                    grantee_id: token.grantee_id(),
                    grant_seq: token.grant_seq(),
                    fence_seq,
                },
            )
            .await
            .test_ok();

        gateway.run_pending_consent_cleanup_worker().await;

        let mut retried = None;
        for _ in 0..32 {
            let _ = gateway.process_pending_consent_cleanup().await.test_ok();
            let result =
                submit_subject_action(&gateway, &timeline_id, (subject, body), 0, "device-1:42")
                    .await;
            if !result.duplicate() {
                retried = Some(result);
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(retried.is_some_and(|retried| retried.event().id != first.event().id));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn scheduled_consent_cleanup_retries_bounded_store_failures() {
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::FailList,
        }));
        gateway
            .enqueue_consent_cleanup(ingress_dedup_scope(EntityId::new()))
            .await;
        gateway.schedule_pending_consent_cleanup();
        tokio::time::sleep(Duration::from_millis(
            CONSENT_DEDUP_CLEANUP_RETRY_DELAY_MILLIS * 2,
        ))
        .await;
        assert!(gateway.process_pending_consent_cleanup().await.is_err());
        drop(gateway);
    }

    #[tokio::test]
    async fn scheduled_consent_cleanup_drains_queued_work() {
        let gateway = memory_gw();
        gateway
            .enqueue_consent_cleanup(ingress_dedup_scope(EntityId::new()))
            .await;
        gateway.schedule_pending_consent_cleanup();

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if gateway.pending_consent_cleanup.lock().await.is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .test_ok();
        drop(gateway);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn scheduled_consent_cleanup_uses_fallback_runtime_without_tokio() {
        let gateway = memory_gw();
        std::thread::spawn({
            let gateway = gateway.clone();
            move || gateway.schedule_pending_consent_cleanup()
        })
        .join()
        .test_ok();
        std::thread::sleep(Duration::from_millis(10));
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn append_draft_suppresses_consent_event_notice() {
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::FailList,
        }));
        let mut notices = gateway.subscribe();
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1),
            CanonicalBytes::from_static(b"scripted-consent"),
        );
        let event = gateway
            .append_draft(TimelineId::new(), draft)
            .await
            .test_ok();
        assert_eq!(event.event_type.as_str(), EVENT_TYPE_CONSENT_GRANTED_V1);
        assert!(matches!(
            notices.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        drop(gateway);
    }

    async fn gateway_with_consent_grant(
        max_events_per_timeline: u64,
    ) -> (Gateway, Timeline, ConsentCapabilityToken) {
        let gateway = Gateway::with_limits(
            open_store(StoreConfig::Memory).test_ok(),
            GatewayLimits {
                max_timelines: 1,
                max_events_per_timeline,
            },
        );
        let timeline = gateway
            .create_timeline("consent-revocation-test", None)
            .await
            .test_ok();
        let token =
            gateway.record_grant_for_test(timeline.id(), &consent_grant(EntityId::new(), 1));
        (gateway, timeline, token)
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn gateway_revocation_rejects_unknown_session_before_append() {
        let gateway = Gateway::with_limits(
            open_store(StoreConfig::Memory).test_ok(),
            GatewayLimits {
                max_timelines: 1,
                max_events_per_timeline: 1,
            },
        );
        let timeline = gateway
            .create_timeline("consent-revocation-unknown", None)
            .await
            .test_ok();
        let unknown = ConsentRevokedV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            grant_seq: 1,
            fence_seq: 1,
        };
        let unknown_error = gateway
            .issue_consent_revocation(&timeline.id().to_string(), unknown)
            .await
            .test_err();
        assert!(matches!(
            unknown_error,
            GatewayError::Store(CoreError::Storage(message))
                if message == "consent revocation did not name an active grant"
        ));
        assert!(gateway
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_ok()
            .events
            .is_empty());
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn gateway_revocation_rejects_stale_fence_before_append() {
        let (gateway, timeline, token) = gateway_with_consent_grant(1).await;
        let fence_error = gateway
            .issue_consent_revocation(
                &timeline.id().to_string(),
                ConsentRevokedV1 {
                    subject_id: token.subject_id(),
                    grantee_id: token.grantee_id(),
                    grant_seq: token.grant_seq(),
                    fence_seq: 2,
                },
            )
            .await
            .test_err();
        assert!(matches!(
            fence_error,
            GatewayError::ConsentRevocationFenceMismatch
        ));
        let page = gateway
            .read_events_page(&timeline.id().to_string(), 0, 2)
            .await
            .test_ok();
        assert!(page.events.is_empty());
        assert_eq!(page.next_from_seq, None);
        drop(gateway);
    }

    #[tokio::test]
    async fn consent_history_lock_is_shared_by_gateway_clones() {
        let gateway = memory_gw();
        let timeline = gateway
            .create_timeline("consent-lock", None)
            .await
            .test_ok()
            .id();
        let guard = gateway.lock_consent_timeline(timeline).await;
        let clone = gateway.clone();
        let revocation = ConsentRevokedV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            grant_seq: 1,
            fence_seq: 1,
        };
        let revoke_task = tokio::spawn(async move {
            clone
                .issue_consent_revocation(&timeline.to_string(), revocation)
                .await
        });

        tokio::task::yield_now().await;
        assert!(!revoke_task.is_finished());
        drop(guard);
        let error = revoke_task.await.test_ok().test_err();
        assert!(matches!(error, GatewayError::Store(CoreError::Storage(_))));
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn gateway_revocation_preserves_unclassified_append_errors_and_quarantines() {
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::FailConsentRevocationAppend,
        }));
        let timeline = gateway
            .create_timeline("consent-revocation-append-error", None)
            .await
            .test_ok();
        let token =
            gateway.record_grant_for_test(timeline.id(), &consent_grant(EntityId::new(), 1));
        let error = gateway
            .issue_consent_revocation(
                &timeline.id().to_string(),
                ConsentRevokedV1 {
                    subject_id: token.subject_id(),
                    grantee_id: token.grantee_id(),
                    grant_seq: token.grant_seq(),
                    fence_seq: Seq::ZERO.as_u64().saturating_add(1),
                },
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::Store(CoreError::Storage(message))
                if message == "revocation append failed"
        ));
        assert_eq!(
            gateway.consent_authority.state(),
            pos_core::ConsentAuthorityStateV1::Quarantined(
                pos_core::ConsentQuarantineCauseV1::Unknown
            )
        );
        drop(gateway);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_revocation_reservation_refusal_names_its_cause() {
        assert!(matches!(
            Gateway::revocation_reservation_refusal(&pos_core::ConsentError::Revoked),
            GatewayError::ConsentRevocationAlreadyRecorded
        ));
        let quarantined = pos_core::ConsentError::Quarantined;
        assert!(matches!(
            Gateway::revocation_reservation_refusal(&quarantined),
            GatewayError::Store(CoreError::Storage(message)) if message == quarantined.to_string()
        ));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_revocation_another_path_recorded_is_a_typed_refusal() {
        let gateway = memory_gw();
        let error = gateway.revocation_append_failure(executor::StoreExecutorError::Store(
            CoreError::Storage(executor::CONSENT_REVOCATION_ALREADY_RECORDED.to_owned()),
        ));
        assert!(matches!(
            error,
            GatewayError::ConsentRevocationAlreadyRecorded
        ));
        assert_eq!(
            gateway.consent_authority.state(),
            pos_core::ConsentAuthorityStateV1::Serving
        );
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_fenced_consent_revocation_quarantines_the_authority() {
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::FenceConsentRevocationAppend,
        }));
        let timeline = gateway
            .create_timeline("consent-revocation-fenced", None)
            .await
            .test_ok();
        let token =
            gateway.record_grant_for_test(timeline.id(), &consent_grant(EntityId::new(), 1));
        assert_eq!(
            gateway.consent_authority.state(),
            pos_core::ConsentAuthorityStateV1::Serving
        );
        let error = gateway
            .issue_consent_revocation(
                &timeline.id().to_string(),
                ConsentRevokedV1 {
                    subject_id: token.subject_id(),
                    grantee_id: token.grantee_id(),
                    grant_seq: token.grant_seq(),
                    fence_seq: Seq::ZERO.as_u64().saturating_add(1),
                },
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::ConsentAuthority(pos_core::ConsentAuthorityErrorV1::LeaseFenced)
        ));
        assert_eq!(
            gateway.consent_authority.state(),
            pos_core::ConsentAuthorityStateV1::Quarantined(
                pos_core::ConsentQuarantineCauseV1::Unknown
            )
        );
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_revocation_refused_before_it_began_is_not_in_effect() {
        let gateway = Gateway::new(open_store(StoreConfig::Memory).test_ok());
        for refusal in [
            CoreError::StoreBusy,
            CoreError::ErasureContainmentUnavailable,
        ] {
            assert!(matches!(
                gateway.revocation_failure(executor::StoreExecutorError::Store(refusal)),
                GatewayError::ConsentRevocationNotInEffect
            ));
        }
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn a_fenced_keyed_consent_revocation_quarantines_the_authority() {
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::FenceConsentRevocationAppend,
        }));
        let timeline = gateway
            .create_timeline("consent-keyed-revocation-fenced", None)
            .await
            .test_ok();
        let token =
            gateway.record_grant_for_test(timeline.id(), &consent_grant(EntityId::new(), 1));
        assert_eq!(
            gateway.consent_authority.state(),
            pos_core::ConsentAuthorityStateV1::Serving
        );
        let error = gateway
            .issue_keyed_consent_revocation(
                &timeline.id().to_string(),
                ConsentRevokedV1 {
                    subject_id: token.subject_id(),
                    grantee_id: token.grantee_id(),
                    grant_seq: token.grant_seq(),
                    fence_seq: Seq::ZERO.as_u64().saturating_add(1),
                },
                Some(pos_core::CorrelationId::new()),
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::ConsentAuthority(pos_core::ConsentAuthorityErrorV1::LeaseFenced)
        ));
        assert_eq!(
            gateway.consent_authority.state(),
            pos_core::ConsentAuthorityStateV1::Quarantined(
                pos_core::ConsentQuarantineCauseV1::Unknown
            )
        );
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn public_gateway_read_filters_geographic_events_from_an_adapter() {
        for event_type in [
            pos_core::GEOGRAPHIC_EVENT_TYPE,
            pos_core::GEOGRAPHIC_CELL_EVENT_TYPE,
        ] {
            let gateway = Gateway::new(Box::new(ScriptedStore {
                mode: ScriptMode::GeographicRead(event_type),
            }));
            let page = gateway
                .read_events_page(&TimelineId::new().to_string(), 0, 1)
                .await
                .test_ok();
            assert!(page.events.is_empty());
            assert_eq!(page.next_from_seq, None);
            drop(gateway);
        }
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::ConsentRead(pos_core::EVENT_TYPE_CONSENT_GRANTED_V1),
        }));
        let page = gateway
            .read_events_page(&TimelineId::new().to_string(), 0, 1)
            .await
            .test_ok();
        assert!(page.events.is_empty());
        assert_eq!(page.next_from_seq, None);
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn gateway_enforces_timeline_and_event_bounds() {
        let timeline_limited = Gateway::with_limits(
            open_store(StoreConfig::Memory).test_ok(),
            GatewayLimits {
                max_timelines: 1,
                max_events_per_timeline: 2,
            },
        );
        timeline_limited
            .create_timeline("one", None)
            .await
            .test_ok();
        let err = timeline_limited
            .create_timeline("two", None)
            .await
            .test_err();
        assert!(matches!(
            err,
            GatewayError::TimelineLimitReached { maximum: 1 }
        ));

        let event_limited = Gateway::with_limits(
            open_store(StoreConfig::Memory).test_ok(),
            GatewayLimits {
                max_timelines: 1,
                max_events_per_timeline: 1,
            },
        );
        let timeline = event_limited
            .create_timeline("events", None)
            .await
            .test_ok();
        let timeline_id = timeline.id().to_string();
        let entity_id = EntityId::new().to_string();
        event_limited
            .append_action(
                &timeline_id,
                &entity_id,
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_ok();
        let err = event_limited
            .append_action(
                &timeline_id,
                &entity_id,
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(
            err,
            GatewayError::EventLimitReached { maximum: 1 }
        ));
        drop(event_limited);
        drop(timeline_limited);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn root_limit_excludes_forks_and_imported_children() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let root = store.create_timeline("root").test_ok();
        store.fork(root.id(), Seq::ZERO, "fork").test_ok();
        let imported_child = TimelineMeta::forked_from(root.id(), Seq::ZERO, "imported-child");
        store.create_timeline_with_meta(imported_child).test_ok();

        let gateway = Gateway::with_limits(
            store,
            GatewayLimits {
                max_timelines: 2,
                max_events_per_timeline: 1,
            },
        );
        gateway.create_timeline("second-root", None).await.test_ok();
        let error = gateway.create_timeline("third-root", None).await.test_err();
        assert!(matches!(
            error,
            GatewayError::TimelineLimitReached { maximum: 2 }
        ));
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn create_timeline_uses_bounded_root_count_without_listing() {
        let gateway = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::RejectListUse,
        }));
        gateway.create_timeline("root", None).await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn child_event_limit_counts_owned_not_inherited_events() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let root = store.create_timeline("root").test_ok();
        let root_draft = EventDraft::new(
            EntityId::new(),
            Kind::new(EVENT_TYPE_ACTION),
            json_to_cbor(&serde_json::json!({})),
        );
        store.append(root.id(), &[root_draft]).test_ok();
        let child = store.fork(root.id(), Seq::from_u64(1), "child").test_ok();
        let gateway = Gateway::with_limits(
            store,
            GatewayLimits {
                max_timelines: 1,
                max_events_per_timeline: 1,
            },
        );
        let child_id = child.id().to_string();
        let entity_id = EntityId::new().to_string();
        gateway
            .append_action(
                &child_id,
                &entity_id,
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_ok();
        let error = gateway
            .append_action(
                &child_id,
                &entity_id,
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::EventLimitReached { maximum: 1 }
        ));
        let page = gateway
            .read_events_page(&child_id, 0, MAX_EVENTS_PER_POLL)
            .await
            .test_ok();
        assert_eq!(page.events.len(), 2);
        drop(gateway);
    }

    #[tokio::test]
    async fn ingress_identity_maintenance_purges_in_bounds_and_maps_store_failures() {
        let gateway = memory_gw();
        assert_eq!(
            gateway
                .purge_expired_ingress_identities(NonZeroUsize::new(1).test_ok())
                .await
                .test_ok()
                .removed,
            0
        );
        let purge_error = Gateway::new(Box::new(ScriptedStore {
            mode: ScriptMode::RejectListUse,
        }));
        assert!(purge_error
            .purge_expired_ingress_identities(NonZeroUsize::new(1).test_ok())
            .await
            .is_err());
        drop(purge_error);
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn sqlite_gateway_serializes_concurrent_limit_checks_and_appends() {
        let gateway = Gateway::with_limits(
            open_store(StoreConfig::Sqlite {
                path: ":memory:".to_owned(),
            })
            .test_ok(),
            GatewayLimits {
                max_timelines: 1,
                max_events_per_timeline: 1,
            },
        );
        let timeline = gateway.create_timeline("sqlite", None).await.test_ok();
        let timeline_id = timeline.id().to_string();
        let entity_id = EntityId::new().to_string();
        let first = gateway.clone();
        let second = gateway.clone();
        let payload_a = serde_json::json!({"writer": "a"});
        let payload_b = serde_json::json!({"writer": "b"});
        let (a, b) = tokio::join!(
            first.append_action(&timeline_id, &entity_id, EVENT_TYPE_ACTION, &payload_a,),
            second.append_action(&timeline_id, &entity_id, EVENT_TYPE_ACTION, &payload_b,)
        );
        assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
        let rejected = if let Err(error) = a {
            error
        } else {
            b.test_err()
        };
        assert!(matches!(
            rejected,
            GatewayError::EventLimitReached { maximum: 1 }
        ));
        let page = gateway
            .read_events_page(&timeline_id, 0, MAX_EVENTS_PER_POLL)
            .await
            .test_ok();
        assert_eq!(page.events.len(), 1);
        drop(first);
        drop(gateway);
        drop(second);
    }

    fn checked_sqlite_ceiling_result<T, E: std::fmt::Debug>(
        result: Result<T, E>,
        stage: &str,
    ) -> T {
        assert!(result.is_ok(), "{stage}: {:?}", result.as_ref().err());
        result.test_ok()
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn sqlite_gateway_enforces_full_event_ceiling_under_one_host() {
        let database = TemporarySqliteFile::new("atomic-ceiling");
        let path = database.path.clone();
        let open = || open_store(StoreConfig::Sqlite { path: path.clone() });
        let mut seed = checked_sqlite_ceiling_result(open(), "open seed");
        Gateway::bind_test_erasure_gate(seed.as_mut());
        let timeline = checked_sqlite_ceiling_result(seed.create_timeline("sqlite"), "create root");
        drop(seed);
        let mut seed = checked_sqlite_ceiling_result(open(), "reopen seed after root");
        Gateway::bind_test_erasure_gate(seed.as_mut());
        let entity = EntityId::new();
        let prefill = EventDraft::new(
            entity,
            Kind::new(EVENT_TYPE_ACTION),
            json_to_cbor(&serde_json::json!({"writer": "prefill"})),
        );
        checked_sqlite_ceiling_result(
            seed.append(
                timeline.id(),
                &vec![prefill; usize::try_from(MAX_EVENTS_PER_TIMELINE - 1).test_ok()],
            ),
            "prefill",
        );
        drop(seed);

        let gateway = Gateway::new(checked_sqlite_ceiling_result(open(), "open gateway"));
        let first = gateway.clone();
        let second = gateway.clone();
        let timeline_id = timeline.id().to_string();
        let entity_id = entity.to_string();
        let payload_a = serde_json::json!({"writer": "a"});
        let payload_b = serde_json::json!({"writer": "b"});
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let first_task = {
            let barrier = Arc::clone(&barrier);
            let timeline_id = timeline_id.clone();
            let entity_id = entity_id.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                first
                    .append_action(&timeline_id, &entity_id, EVENT_TYPE_ACTION, &payload_a)
                    .await
            })
        };
        let second_task = {
            let barrier = Arc::clone(&barrier);
            let timeline_id = timeline_id.clone();
            let entity_id = entity_id.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                second
                    .append_action(&timeline_id, &entity_id, EVENT_TYPE_ACTION, &payload_b)
                    .await
            })
        };
        barrier.wait().await;
        let (a, b) = tokio::join!(first_task, second_task);
        let a = checked_sqlite_ceiling_result(a, "join first");
        let b = checked_sqlite_ceiling_result(b, "join second");
        assert_eq!(
            usize::from(a.is_ok()) + usize::from(b.is_ok()),
            1,
            "first: {a:?}; second: {b:?}"
        );
        let rejected = if let Err(error) = a {
            error
        } else {
            b.test_err()
        };
        assert!(matches!(
            rejected,
            GatewayError::EventLimitReached {
                maximum: MAX_EVENTS_PER_TIMELINE
            }
        ));
        drop(gateway);
        let mut fresh = checked_sqlite_ceiling_result(open(), "open fresh");
        Gateway::bind_test_erasure_gate(fresh.as_mut());
        assert_eq!(
            checked_sqlite_ceiling_result(fresh.get_timeline(timeline.id()), "read root")
                .test_ok()
                .head,
            Seq::from_u64(MAX_EVENTS_PER_TIMELINE)
        );
        assert_eq!(
            checked_sqlite_ceiling_result(
                fresh.read_own(timeline.id(), SeqRange::all()),
                "read events",
            )
            .len(),
            usize::try_from(MAX_EVENTS_PER_TIMELINE).test_ok()
        );
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn sqlite_bounded_reads_page_forks_and_reject_external_oversize() {
        let mut store = open_store(StoreConfig::Sqlite {
            path: ":memory:".to_owned(),
        })
        .test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let root = store.create_timeline("root").test_ok();
        let small = EventDraft::new(
            EntityId::new(),
            Kind::new(EVENT_TYPE_ACTION),
            json_to_cbor(&serde_json::json!({})),
        );
        store
            .append(root.id(), std::slice::from_ref(&small))
            .test_ok();
        let child = store.fork(root.id(), Seq::from_u64(1), "child").test_ok();
        store
            .append(child.id(), std::slice::from_ref(&small))
            .test_ok();
        let gateway = Gateway::new(store);

        let first = gateway
            .read_events_page(&child.id().to_string(), 1, 1)
            .await
            .test_ok();
        assert_eq!(first.events.len(), 1);
        assert_eq!(first.events[0].seq.as_u64(), 1);
        assert_eq!(first.next_from_seq, Some(Seq::from_u64(2)));
        let beyond_head = gateway
            .read_events_page(&child.id().to_string(), 3, 1)
            .await
            .test_ok();
        assert!(beyond_head.events.is_empty());

        let mut external = open_store(StoreConfig::Sqlite {
            path: ":memory:".to_owned(),
        })
        .test_ok();
        Gateway::bind_test_erasure_gate(external.as_mut());
        let timeline = external.create_timeline("external").test_ok();
        let oversized = EventDraft::new(
            EntityId::new(),
            Kind::new("external.event"),
            CanonicalBytes::from_vec(vec![0; MAX_EVENT_PAYLOAD_BYTES + 1]),
        );
        external.append(timeline.id(), &[oversized]).test_ok();
        let error = Gateway::new(external)
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::EventPayloadTooLarge {
                maximum: MAX_EVENT_PAYLOAD_BYTES
            }
        ));
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn imported_oversized_event_type_returns_actionable_413_on_bundled_stores() {
        let mut source = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(source.as_mut());
        let timeline = source.create_timeline("import-source").test_ok();
        source
            .append(
                timeline.id(),
                &[EventDraft::new(
                    EntityId::new(),
                    Kind::new("x".repeat(MAX_EVENT_TYPE_BYTES + 1)),
                    CanonicalBytes::from_static(b"x"),
                )],
            )
            .test_ok();
        let export = export_timeline_own(
            source.as_ref(),
            timeline.id(),
            EXPORT_DIGEST,
            &export_evaluation(),
        )
        .test_ok();

        let destinations = [
            open_store(StoreConfig::Memory).test_ok(),
            open_store(StoreConfig::Sqlite {
                path: ":memory:".to_owned(),
            })
            .test_ok(),
        ];
        for mut destination in destinations {
            Gateway::bind_test_erasure_gate(destination.as_mut());
            import_timeline_with_id(destination.as_mut(), export.clone()).test_ok();
            let error = Gateway::new(destination)
                .read_events_page(&timeline.id().to_string(), 0, 1)
                .await
                .test_err();
            assert!(
                matches!(
                    error,
                    GatewayError::EventMetadataTooLarge {
                        field: "event_type",
                        maximum: MAX_EVENT_TYPE_BYTES
                    }
                ),
                "unexpected imported oversized-event error: {error:?}"
            );
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn imported_deep_fork_returns_actionable_413() {
        let mut source = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(source.as_mut());
        let root = source.create_timeline("root").test_ok();
        let mut timelines = vec![root];
        for depth in 1..=MAX_FORK_DEPTH + 1 {
            let parent = timelines.last().test_ok();
            let child = source
                .fork(parent.id(), Seq::ZERO, &format!("depth-{depth}"))
                .test_ok();
            timelines.push(child);
        }

        let mut destination = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(destination.as_mut());
        for timeline in &timelines {
            let export = export_timeline_own(
                source.as_ref(),
                timeline.id(),
                EXPORT_DIGEST,
                &export_evaluation(),
            )
            .test_ok();
            import_timeline_with_id(destination.as_mut(), export).test_ok();
        }
        let deepest = timelines.last().test_ok();
        let response = GatewayError::ForkDepthTooLarge {
            maximum: MAX_FORK_DEPTH,
        }
        .to_string();
        let error = Gateway::new(destination)
            .read_events_page(&deepest.id().to_string(), 0, 1)
            .await
            .test_err();

        assert_eq!(error.to_string(), response);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn gateway_rejects_payloads_that_cannot_fit_bounded_responses() {
        let gateway = memory_gw();
        let timeline = gateway.create_timeline("payload", None).await.test_ok();
        let payload = serde_json::json!({"data": "x".repeat(MAX_EVENT_PAYLOAD_BYTES)});
        let error = gateway
            .append_action(
                &timeline.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &payload,
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::EventPayloadTooLarge {
                maximum: MAX_EVENT_PAYLOAD_BYTES
            }
        ));

        let high_expansion = serde_json::json!({"data": "\0".repeat(160 * 1024)});
        let error = gateway
            .append_action(
                &timeline.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &high_expansion,
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::EventResponseTooLarge {
                maximum: MAX_EVENTS_RESPONSE_BYTES
            }
        ));

        let retrievable = serde_json::json!({"data": "x".repeat(240 * 1024)});
        gateway
            .append_action(
                &timeline.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &retrievable,
            )
            .await
            .test_ok();
        let page = gateway
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_ok();
        let response = serde_json::json!({
            "events": page
                .events
                .iter()
                .map(|event| EventView::try_from(event).test_ok())
                .collect::<Vec<_>>(),
            "next_from_seq": page.next_from_seq,
        });
        assert!(serde_json::to_vec(&response).test_ok().len() <= MAX_EVENTS_RESPONSE_BYTES);
        drop(gateway);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn event_type_bound_reserves_space_for_maximum_payload_hex() {
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("\0".repeat(MAX_EVENT_TYPE_BYTES)),
            CanonicalBytes::from_vec(vec![0xff; MAX_EVENT_PAYLOAD_BYTES]),
        );
        assert!(draft_event_response_len(&draft) <= MAX_EVENTS_RESPONSE_BYTES);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn scan_chunk_of_maximum_events_fits_the_page_byte_budget() {
        const EVENTS: usize = 61;
        const _: () = assert!(
            EVENTS * (MAX_EVENT_PAYLOAD_BYTES + MAX_EVENT_TYPE_BYTES)
                > (MAX_EVENTS_PER_POLL + 1) * (MAX_EVENT_PAYLOAD_BYTES - MAX_EVENT_TYPE_BYTES)
        );
        let mut store = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let timeline = store.create_timeline("maximum-events").test_ok();
        let entity = EntityId::new();
        for _ in 0..EVENTS {
            store
                .append(
                    timeline.id(),
                    &[EventDraft::new(
                        entity,
                        Kind::new("x".repeat(MAX_EVENT_TYPE_BYTES)),
                        CanonicalBytes::from_vec(vec![0xff; MAX_EVENT_PAYLOAD_BYTES]),
                    )],
                )
                .test_ok();
        }

        let page = Gateway::new(store)
            .read_events_page(&timeline.id().to_string(), 0, MAX_EVENTS_PER_POLL)
            .await
            .test_ok();

        assert_eq!(page.events.len(), EVENTS);
        assert_eq!(page.next_from_seq, None);
        assert!(page.next_cursor.is_none());
        for (seq, event) in (1_u64..).zip(&page.events) {
            assert_eq!(event.seq, Seq::from_u64(seq));
            assert_eq!(event.event_type.as_str().len(), MAX_EVENT_TYPE_BYTES);
            assert_eq!(event.payload.as_slice().len(), MAX_EVENT_PAYLOAD_BYTES);
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn admission_budgets_the_exact_worst_case_cursor_boundary() {
        let entity = EntityId::new();
        let mut boundary = None;
        for length in (MAX_EVENTS_RESPONSE_BYTES / 8 - 128)..=(MAX_EVENTS_RESPONSE_BYTES / 8) {
            let payload = serde_json::json!({"data": "\0".repeat(length)});
            let draft =
                EventDraft::new(entity, Kind::new(EVENT_TYPE_ACTION), json_to_cbor(&payload));
            let view = EventView {
                id: "0".repeat(26),
                entity: entity.to_string(),
                event_type: EVENT_TYPE_ACTION.to_owned(),
                seq: u64::MAX,
                payload: decode_cbor_json(draft.payload.as_slice()),
                payload_hex: hex_encode(draft.payload.as_slice()),
            };
            let null_cursor_len = serde_json::to_vec(&serde_json::json!({
                "events": [view],
                "next_from_seq": null,
            }))
            .test_ok()
            .len();
            let worst_cursor_len = draft_event_response_len(&draft);
            if null_cursor_len <= MAX_EVENTS_RESPONSE_BYTES
                && worst_cursor_len > MAX_EVENTS_RESPONSE_BYTES
            {
                boundary = Some(payload);
                break;
            }
        }
        let payload = boundary.test_ok();
        let gateway = memory_gw();
        let timeline = gateway
            .create_timeline("cursor-boundary", None)
            .await
            .test_ok();
        let error = gateway
            .append_action(
                &timeline.id().to_string(),
                &entity.to_string(),
                EVENT_TYPE_ACTION,
                &payload,
            )
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::EventResponseTooLarge {
                maximum: MAX_EVENTS_RESPONSE_BYTES
            }
        ));
        drop(gateway);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn events_query_remains_deserializable_for_library_callers() {
        let query: EventsQuery =
            serde_json::from_value(serde_json::json!({"from_seq": 7, "limit": 8})).test_ok();
        assert_eq!(
            query,
            EventsQuery {
                from_seq: 7,
                limit: 8,
                cursor: None,
            }
        );
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn event_page_rejects_zero_limit() {
        let gw = memory_gw();
        let timeline = gw.create_timeline("zero", None).await.test_ok();
        let err = gw
            .read_events_page(&timeline.id().to_string(), 0, 0)
            .await
            .test_err();
        assert!(matches!(
            err,
            GatewayError::InvalidPageLimit {
                maximum: MAX_EVENTS_PER_POLL
            }
        ));
        drop(gw);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn empty_event_page_has_no_cursor() {
        let gw = memory_gw();
        let timeline = gw.create_timeline("empty", None).await.test_ok();
        let page = gw
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_ok();
        assert!(page.events.is_empty());
        assert_eq!(page.next_from_seq, None);
        drop(gw);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn event_page_cursor_is_first_omitted_sequence_and_none_at_exhaustion() {
        let gateway = memory_gw();
        let timeline = gateway.create_timeline("cursor", None).await.test_ok();
        let timeline_id = timeline.id().to_string();
        let entity_id = EntityId::new().to_string();
        for value in 0..2 {
            gateway
                .append_action(
                    &timeline_id,
                    &entity_id,
                    EVENT_TYPE_ACTION,
                    &serde_json::json!({ "value": value }),
                )
                .await
                .test_ok();
        }
        let first = gateway.read_events_page(&timeline_id, 0, 1).await.test_ok();
        assert_eq!(first.events.len(), 1);
        assert_eq!(first.next_from_seq, Some(Seq::from_u64(2)));
        let exhausted = gateway
            .read_events_page_after(&timeline_id, first.next_cursor.test_ok(), 1)
            .await
            .test_ok();
        assert_eq!(exhausted.events.len(), 1);
        assert_eq!(exhausted.next_from_seq, None);
        drop(gateway);
    }

    #[tokio::test]
    async fn event_pages_filter_protected_events_before_deriving_cursors() {
        let gateway = memory_gw();
        let timeline = gateway.create_timeline("mixed-scope", None).await.test_ok();
        let timeline_id = timeline.id().to_string();
        let drafts = [
            EVENT_TYPE_ACTION,
            "persona.profile",
            EVENT_TYPE_ACTION,
            "retention.policy",
            EVENT_TYPE_ACTION,
        ]
        .into_iter()
        .map(|kind| {
            EventDraft::new(
                EntityId::new(),
                Kind::new(kind),
                json_to_cbor(&serde_json::json!({})),
            )
        })
        .collect::<Vec<_>>();
        gateway
            .store
            .append(timeline.id(), drafts, None)
            .await
            .test_ok();

        let first = gateway.read_events_page(&timeline_id, 0, 1).await.test_ok();
        assert_eq!(
            first.events.iter().map(event_seq).collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(first.next_from_seq, Some(Seq::from_u64(3)));
        let second = gateway
            .read_events_page_after(&timeline_id, first.next_cursor.test_ok(), 1)
            .await
            .test_ok();
        assert_eq!(
            second.events.iter().map(event_seq).collect::<Vec<_>>(),
            vec![3]
        );
        assert_eq!(second.next_from_seq, Some(Seq::from_u64(5)));
        let final_page = gateway
            .read_events_page_after(&timeline_id, second.next_cursor.test_ok(), 1)
            .await
            .test_ok();
        assert_eq!(
            final_page.events.iter().map(event_seq).collect::<Vec<_>>(),
            vec![5]
        );
        assert_eq!(final_page.next_from_seq, None);
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn event_pages_bound_protected_scans_and_resume_at_public_events() {
        let gateway = memory_gw();
        let timeline = gateway
            .create_timeline("protected-scan-cap", None)
            .await
            .test_ok();
        let mut drafts = (0..1_000)
            .map(|_| {
                EventDraft::new(
                    EntityId::new(),
                    Kind::new("persona.profile"),
                    json_to_cbor(&serde_json::json!({})),
                )
            })
            .collect::<Vec<_>>();
        drafts.extend((0..2).map(|_| {
            EventDraft::new(
                EntityId::new(),
                Kind::new(EVENT_TYPE_ACTION),
                json_to_cbor(&serde_json::json!({})),
            )
        }));
        gateway
            .store
            .append(timeline.id(), drafts, None)
            .await
            .test_ok();
        let id = timeline.id().to_string();
        assert!(matches!(
            gateway.read_events_page(&id, 0, 1).await,
            Err(GatewayError::ResourceUnavailable)
        ));
        let page = gateway.read_events_page(&id, 900, 1).await.test_ok();
        assert_eq!(
            page.events.iter().map(event_seq).collect::<Vec<_>>(),
            vec![1001]
        );
        assert_eq!(page.next_from_seq, Some(Seq::from_u64(1002)));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    async fn a_full_page_filled_by_one_scan_chunk_still_finds_the_next_public_event() {
        let gateway = memory_gw();
        let timeline = gateway
            .create_timeline("protected-chunk-boundary", None)
            .await
            .test_ok();
        let draft = |kind: &str| {
            EventDraft::new(
                EntityId::new(),
                Kind::new(kind),
                json_to_cbor(&serde_json::json!({})),
            )
        };
        let mut drafts = vec![draft(EVENT_TYPE_ACTION)];
        drafts.extend((0..MAX_EVENTS_PER_POLL).map(|_| draft("persona.profile")));
        drafts.push(draft(EVENT_TYPE_ACTION));
        gateway
            .store
            .append(timeline.id(), drafts, None)
            .await
            .test_ok();
        let page = gateway
            .read_events_page(&timeline.id().to_string(), 0, 1)
            .await
            .test_ok();
        assert_eq!(
            page.events.iter().map(event_seq).collect::<Vec<_>>(),
            vec![1]
        );
        let last = u64::try_from(MAX_EVENTS_PER_POLL).test_ok() + 2;
        assert_eq!(page.next_from_seq, Some(Seq::from_u64(last)));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[allow(deprecated)]
    async fn public_page_api_and_compatibility_shim_remain_bounded() {
        let gateway = memory_gw();
        let timeline = gateway.create_timeline("public-api", None).await.test_ok();
        let drafts: Vec<_> = (0..=MAX_EVENTS_PER_POLL)
            .map(|_| {
                EventDraft::new(
                    EntityId::new(),
                    Kind::new(EVENT_TYPE_ACTION),
                    json_to_cbor(&serde_json::json!({})),
                )
            })
            .collect();
        {
            gateway
                .store
                .append(timeline.id(), drafts, None)
                .await
                .test_ok();
        }
        let page: EventPage = gateway
            .read_events_page(&timeline.id().to_string(), 0, MAX_EVENTS_PER_POLL)
            .await
            .test_ok();
        assert_eq!(page.events.len(), MAX_EVENTS_PER_POLL);
        assert_eq!(page.next_from_seq, Some(Seq::from_u64(101)));
        let error = gateway
            .read_events_from(&timeline.id().to_string(), 0)
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::CompatibilityReadTruncated {
                maximum: MAX_EVENTS_PER_POLL
            }
        ));
        let final_event = gateway
            .read_events_from(&timeline.id().to_string(), 101)
            .await
            .test_ok();
        assert_eq!(final_event.len(), 1);
        let invalid = gateway.read_events_from("bad", 0).await.test_err();
        assert!(matches!(invalid, GatewayError::InvalidId(_)));
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn fork_with_more_than_ten_thousand_logical_events_pages_to_exhaustion() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let root = store.create_timeline("root").test_ok();
        let drafts: Vec<_> = (0..MAX_EVENTS_PER_TIMELINE)
            .map(|_| {
                EventDraft::new(
                    EntityId::new(),
                    Kind::new(EVENT_TYPE_ACTION),
                    json_to_cbor(&serde_json::json!({})),
                )
            })
            .collect();
        store.append(root.id(), &drafts).test_ok();
        let child = store
            .fork(root.id(), Seq::from_u64(10_000), "child")
            .test_ok();
        let gateway = Gateway::new(store);
        gateway
            .append_action(
                &child.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_ok();

        let mut cursor = None;
        let mut count = 0;
        loop {
            let page = match cursor {
                Some(cursor) => gateway
                    .read_events_page_after(&child.id().to_string(), cursor, MAX_EVENTS_PER_POLL)
                    .await
                    .test_ok(),
                None => gateway
                    .read_events_page(&child.id().to_string(), 0, MAX_EVENTS_PER_POLL)
                    .await
                    .test_ok(),
            };
            count += page.events.len();
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(count, 10_001);
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn append_action_rejects_other_types() {
        let gw = memory_gw();
        let tl = gw.create_timeline("demo", None).await.test_ok();
        let err = gw
            .append_action(
                &tl.id().to_string(),
                &EntityId::new().to_string(),
                "world.observation",
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(
            err,
            GatewayError::ActionRejected(ActionRejected::UnknownEventType)
        ));
        drop(gw);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn append_signal_and_bus_notice() {
        let gw = memory_gw();
        let mut rx = gw.subscribe();
        let tl = gw.create_timeline("society", None).await.test_ok();
        let signal = SocietySignal {
            dimension: SocietyDimension::Trust,
            value: 0.8,
            subject: None,
            object: None,
        };
        let event = gw
            .append_signal(&tl.id().to_string(), &EntityId::new().to_string(), &signal)
            .await
            .test_ok();
        let notice = rx.try_recv().test_ok();
        assert_eq!(notice.event_id, event.id.to_string());
        assert_eq!(notice.event_type, EVENT_TYPE_SIGNAL);
        drop(gw);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn invalid_ids_error() {
        let gw = memory_gw();
        let err = gw.read_events_page("not-a-ulid", 0, 1).await.test_err();
        assert!(matches!(err, GatewayError::InvalidId(_)));
        let err = gw
            .append_action(
                "not-a-ulid",
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::InvalidId(_)));
        let tl = gw.create_timeline("ids", None).await.test_ok();
        let err = gw
            .append_action(
                &tl.id().to_string(),
                "not-a-ulid",
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::InvalidId(_)));
        let err = gw
            .append_signal(
                &tl.id().to_string(),
                "not-a-ulid",
                &SocietySignal {
                    dimension: SocietyDimension::Trust,
                    value: 0.1,
                    subject: None,
                    object: None,
                },
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::InvalidId(_)));
        let err = gw
            .append_signal(
                "not-a-ulid",
                &EntityId::new().to_string(),
                &SocietySignal {
                    dimension: SocietyDimension::Trust,
                    value: 0.1,
                    subject: None,
                    object: None,
                },
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::InvalidId(_)));
        drop(gw);
    }

    #[test]
    fn accepted_coordinate_validation_reports_missing_metadata() {
        assert!(matches!(
            checked_event_coordinates(None, Some(Seq::from_u64(1))),
            Err(GatewayError::Store(CoreError::Storage(_)))
        ));
        assert!(matches!(
            checked_event_coordinates(Some(EventId::new()), None),
            Err(GatewayError::Store(CoreError::Storage(_)))
        ));

        let accepted = GeoLocationAdmissionOutcome::accepted(EventId::new(), Seq::from_u64(1));
        assert!(matches!(
            classify_owntracks_admission(&accepted),
            Ok(OwnTracksIngressResult::Accepted)
        ));
        let retained = GeoLocationAdmissionIntentV1::from_owner_keyed_bytes([1; 32]);
        let duplicate = GeoLocationAdmissionOutcome::classify_retained_intent(
            retained,
            retained,
            EventId::new(),
        );
        assert!(matches!(
            classify_owntracks_admission(&duplicate),
            Ok(OwnTracksIngressResult::Duplicate)
        ));
        let conflict = GeoLocationAdmissionOutcome::classify_retained_intent(
            retained,
            GeoLocationAdmissionIntentV1::from_owner_keyed_bytes([2; 32]),
            EventId::new(),
        );
        assert!(matches!(
            classify_owntracks_admission(&conflict),
            Ok(OwnTracksIngressResult::Conflict)
        ));
        assert!(matches!(
            classify_owntracks_admission(&GeoLocationAdmissionOutcome::unavailable()),
            Ok(OwnTracksIngressResult::Unavailable)
        ));
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn store_error_paths_create_and_list() {
        let fail_create = Gateway {
            store: executor::StoreExecutor::new(Box::new(ScriptedStore {
                mode: ScriptMode::FailCreate,
            })),
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            consent_authority: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            action_registry: gateway_action_registry(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        };
        assert!(matches!(
            fail_create.create_timeline("x", None).await,
            Err(GatewayError::Store(_))
        ));

        let fail_list = Gateway {
            store: executor::StoreExecutor::new(Box::new(ScriptedStore {
                mode: ScriptMode::FailList,
            })),
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            consent_authority: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            action_registry: gateway_action_registry(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        };
        assert!(matches!(
            fail_list.create_timeline("x", None).await,
            Err(GatewayError::Store(_))
        ));
        drop(fail_create);
        drop(fail_list);
    }

    #[test]
    fn erasure_gate_constructor_rejects_store_binding() {
        let rejected = Gateway::new_with_erasure_gate(
            Box::new(ScriptedStore {
                mode: ScriptMode::FailCreate,
            }),
            Arc::new(ErasureContainmentGateV1::new_fail_closed()),
        );
        assert!(matches!(rejected.as_ref(), Err(GatewayError::Store(_))));
        drop(rejected);
    }

    #[test]
    fn action_submission_maps_closed_erasure_gates() {
        let timeline = TimelineId::new();
        let proposal = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            EntityId::new(),
            CanonicalBytes::from_static(b"blocked"),
            Kind::new("world.action.v1.submit"),
        );
        let consent_authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let missing = Gateway {
            store: executor::StoreExecutor::new_with_consent_authority(
                open_store(StoreConfig::Memory).test_ok(),
                crate::serving_permit(&consent_authority),
            ),
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            action_registry: gateway_action_registry(),
            consent_authority,
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        };
        assert!(matches!(
            missing
                .action_registry
                .submit_action(timeline, &proposal)
                .map_err(GatewayError::from),
            Err(GatewayError::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        drop(missing);

        let unavailable = Gateway::new_with_erasure_gate(
            open_store(StoreConfig::Memory).test_ok(),
            Arc::new(ErasureContainmentGateV1::new_fail_closed()),
        )
        .test_ok();
        assert!(matches!(
            unavailable
                .action_registry
                .submit_action(timeline, &proposal)
                .map_err(GatewayError::from),
            Err(GatewayError::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        drop(unavailable);
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn scripted_gateway(mode: ScriptMode) -> Gateway {
        Gateway {
            store: executor::StoreExecutor::new(Box::new(ScriptedStore { mode })),
            bus: broadcast::channel(EVENT_BUS_CAPACITY).0,
            limits: GatewayLimits::LOCAL_DEFAULT,
            owntracks_enabled: false,
            consent_authority: ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared),
            consent_history_locks: new_consent_history_locks(),
            pending_consent_cleanup: new_pending_consent_cleanup(),
            action_registry: gateway_action_registry(),
            authorization: None,
            authorization_required: false,
            local_erasure_wake: Arc::default(),
            decision_previews: crate::decision_preview::DecisionPreviewsV1::default(),
            subject_exports: crate::subject_export::SubjectExportsV1::default(),
            simulated_actions: crate::simulated_action::SimulatedActionsV1::default(),
            action_readiness: crate::simulated_action::ActionAdmissionReadinessV1::default(),
            registration: crate::launch_composition::LaunchRegistrationV1::default(),
            counterfactual: crate::counterfactual_service::CounterfactualStateV1::default(),
            telemetry: crate::telemetry::TelemetryV1::default(),
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn store_error_paths_append_and_read() {
        let empty_append = scripted_gateway(ScriptMode::EmptyAppend);
        let tl = empty_append.create_timeline("e", None).await.test_ok();
        let err = empty_append
            .append_action(
                &tl.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::Store(_)));

        let fail_get_timeline = scripted_gateway(ScriptMode::FailGetTimeline);
        let err = fail_get_timeline
            .append_action(
                &TimelineId::new().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::Store(_)));

        let fail_append = scripted_gateway(ScriptMode::FailAppend);
        let tl = fail_append.create_timeline("a", None).await.test_ok();
        let err = fail_append
            .append_action(
                &tl.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_err();
        assert!(matches!(err, GatewayError::Store(_)));

        let fail_read = scripted_gateway(ScriptMode::FailRead);
        let err = fail_read
            .read_events_page(&TimelineId::new().to_string(), 0, 1)
            .await
            .test_err();
        assert!(matches!(err, GatewayError::Store(_)));
        drop(empty_append);
        drop(fail_append);
        drop(fail_get_timeline);
        drop(fail_read);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn read_error_boundaries_map_to_bounded_gateway_errors() {
        let cases = [
            (
                ScriptMode::ReadPayloadTooLarge,
                GatewayError::EventPayloadTooLarge {
                    maximum: MAX_EVENT_PAYLOAD_BYTES,
                },
            ),
            (
                ScriptMode::ReadMetadataTooLarge,
                GatewayError::EventMetadataTooLarge {
                    field: "event_type",
                    maximum: MAX_EVENT_TYPE_BYTES,
                },
            ),
            (
                ScriptMode::ReadForkDepthTooLarge,
                GatewayError::ForkDepthTooLarge {
                    maximum: MAX_FORK_DEPTH,
                },
            ),
            (
                ScriptMode::ReadBytesTooLarge,
                GatewayError::EventResponseTooLarge {
                    maximum: MAX_EVENTS_RESPONSE_BYTES,
                },
            ),
            (
                ScriptMode::ReadTimeTooLarge,
                GatewayError::EventReadTimeExceeded {
                    maximum_micros: MAX_EVENTS_READ_TIME_MICROS,
                },
            ),
        ];
        for (mode, expected) in cases {
            let gateway = scripted_gateway(mode);
            let error = gateway
                .read_events_page(&TimelineId::new().to_string(), 0, 1)
                .await
                .test_err();
            assert_eq!(error.to_string(), expected.to_string());
            drop(gateway);
        }
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn event_view_and_hex() {
        let gw = memory_gw();
        let tl = gw.create_timeline("x", None).await.test_ok();
        let event = gw
            .append_action(
                &tl.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({"k": "v"}),
            )
            .await
            .test_ok();
        let view = EventView::try_from(&event).test_ok();
        assert_eq!(view.event_type, EVENT_TYPE_ACTION);
        assert!(!view.payload_hex.is_empty());
        assert_eq!(view.payload, Some(serde_json::json!({"k": "v"})));
        assert_eq!(hex_encode(&[0x0a, 0xfb]), "0afb");

        let mut geographic = event;
        geographic.event_type = Kind::new(pos_core::GEOGRAPHIC_EVENT_TYPE);
        let error = EventView::try_from(&geographic).test_err();
        assert!(error.to_string().contains("not found"));
        let mut consent = geographic;
        consent.event_type = Kind::new(EVENT_TYPE_CONSENT_GRANTED_V1);
        assert!(matches!(
            EventView::try_from(&consent),
            Err(GatewayError::ResourceUnavailable)
        ));
        drop(gw);
    }

    /// A Gateway over a store holding one Timeline of these Event types.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn gateway_listing(config: StoreConfig, kinds: &[&str]) -> (Gateway, String) {
        let mut store = open_store(config).test_ok();
        Gateway::bind_test_erasure_gate(store.as_mut());
        let timeline = store.create_timeline("listed").test_ok().id();
        let entity = EntityId::new();
        let drafts: Vec<_> = kinds
            .iter()
            .map(|kind| {
                EventDraft::new(
                    entity,
                    Kind::new(*kind),
                    json_to_cbor(&serde_json::json!({})),
                )
            })
            .collect();
        store.append(timeline, &drafts).test_ok();
        (Gateway::new(store), timeline.to_string())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn listed_seqs(page: &EventPage) -> Vec<u64> {
        page.events.iter().map(event_seq).collect()
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn listed_events_leave_out_counterfactual_checkpoints() {
        const CHECKPOINT: &str = "counterfactual.checkpoint";
        for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
            let kinds = [EVENT_TYPE_ACTION, CHECKPOINT, CHECKPOINT, EVENT_TYPE_ACTION];
            let (gateway, timeline) = gateway_listing(config, &kinds);
            let whole = gateway.read_events_page(&timeline, 0, 10).await.test_ok();
            assert_eq!(listed_seqs(&whole), vec![1, 4]);
            assert_eq!(whole.next_from_seq, None);

            let first = gateway.read_events_page(&timeline, 0, 1).await.test_ok();
            assert_eq!(listed_seqs(&first), vec![1]);
            assert_eq!(first.next_from_seq, Some(Seq::from_u64(4)));

            let checkpoints_first = gateway.read_events_page(&timeline, 2, 1).await.test_ok();
            assert_eq!(listed_seqs(&checkpoints_first), vec![4]);
            assert_eq!(checkpoints_first.next_from_seq, None);
            gateway.shutdown().await.test_ok();
            drop(gateway);
        }

        let (gateway, timeline) = gateway_listing(StoreConfig::Memory, &[CHECKPOINT]);
        let only = gateway.read_events_page(&timeline, 0, 10).await.test_ok();
        assert_eq!(listed_seqs(&only), Vec::<u64>::new());
        assert_eq!(only.next_from_seq, None);
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn event_view_refuses_a_counterfactual_checkpoint() {
        let gateway = memory_gw();
        let timeline = gateway.create_timeline("x", None).await.test_ok();
        let mut event = gateway
            .append_action(
                &timeline.id().to_string(),
                &EntityId::new().to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({}),
            )
            .await
            .test_ok();
        event.event_type = Kind::new("counterfactual.checkpoint");
        assert!(matches!(
            EventView::try_from(&event),
            Err(GatewayError::ResourceUnavailable)
        ));
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn decode_cbor_json_roundtrip() {
        let value = serde_json::json!({"n": 1});
        let bytes = json_to_cbor(&value);
        assert_eq!(decode_cbor_json(bytes.as_slice()), Some(value));
        assert!(decode_cbor_json(&[0xff]).is_none());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn signal_request_into_signal() {
        let req = SignalRequest {
            entity_id: EntityId::new().to_string(),
            dimension: SocietyDimension::Opinion,
            value: 0.5,
            subject: Some("a".into()),
            object: None,
        };
        let signal = req.into_signal();
        assert_eq!(signal.dimension, SocietyDimension::Opinion);
        assert!((signal.value - 0.5).abs() < f64::EPSILON);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn subscribe_lag_signals_resync() {
        use tokio::sync::broadcast::error::TryRecvError;

        let gw = Gateway::with_bus_capacity(open_store(StoreConfig::Memory).test_ok(), 2);
        let mut rx = gw.subscribe();
        let tl = gw.create_timeline("lag", None).await.test_ok();
        let entity = EntityId::new().to_string();
        let id = tl.id().to_string();
        for _ in 0..3 {
            gw.append_action(&id, &entity, EVENT_TYPE_ACTION, &serde_json::json!({}))
                .await
                .test_ok();
        }
        assert!(matches!(
            rx.try_recv(),
            Ok(_) | Err(TryRecvError::Lagged(_))
        ));
        drop(gw);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn gateway_error_display() {
        let e = GatewayError::ActionRejected(ActionRejected::UnknownEventType);
        assert!(e.to_string().contains("unknown"));
        let e = GatewayError::InvalidId("bad".into());
        assert!(e.to_string().contains("invalid"));
        let e = GatewayError::InvalidPageLimit {
            maximum: MAX_EVENTS_PER_POLL,
        };
        assert!(e.to_string().contains("between"));
        let e = GatewayError::CompatibilityReadTruncated {
            maximum: MAX_EVENTS_PER_POLL,
        };
        assert!(e.to_string().contains("compatibility"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn executor_lifecycle_errors_map_to_gateway_errors() {
        assert!(matches!(
            GatewayError::from(executor::StoreExecutorError::DeadlineExceeded),
            GatewayError::StoreExecutorDeadlineExceeded
        ));
        assert!(matches!(
            GatewayError::from(executor::StoreExecutorError::Unhealthy),
            GatewayError::StoreExecutorUnhealthy
        ));
    }

    #[tokio::test]
    async fn raw_versioned_proposals_require_canonical_finite_payloads() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let gateway = super::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [body],
            crate::authorization::test_authorization_for(actor),
        )
        .test_ok();
        let timeline = gateway.create_timeline("raw-actions", None).await.test_ok();
        let timeline_id = timeline.id().to_string();
        let canonical = WorldActionV1 {
            actor_entity_id: actor,
            body_entity_id: body,
            action_kind: ActionKindV1::Impulse,
            params_cbor: encode_actuator_pair_v1(1.0, 0.0).test_ok(),
            action_scope: 0,
            catalogue_version: 1,
            tick: 1,
        }
        .encode()
        .test_ok();
        let mut invalid_payloads = vec![CanonicalBytes::from_vec(vec![0xff])];
        let mut indefinite = vec![0x9f];
        indefinite.extend_from_slice(&canonical.as_slice()[1..]);
        indefinite.push(0xff);
        invalid_payloads.push(CanonicalBytes::from_vec(indefinite));
        for params in [
            vec![0xff],
            vec![0x18, 1],
            vec![1, 2],
            vec![0xf9, 0x7e, 0],
            vec![0xa2, 2, 2, 1, 1],
            vec![0xa2, 1, 1, 1, 2],
            vec![0xa2, 0xf9, 0, 0, 1, 0xf9, 0x80, 0, 2],
            vec![0xa2, 0x18, 24, 1, 0x20, 2],
        ] {
            let mut fields =
                ciborium::from_reader::<Vec<ciborium::Value>, _>(canonical.as_slice()).test_ok();
            fields[5] = ciborium::Value::Bytes(params);
            let mut bytes = Vec::new();
            ciborium::into_writer(&fields, &mut bytes).test_ok();
            invalid_payloads.push(CanonicalBytes::from_vec(bytes));
        }
        for payload in invalid_payloads {
            let proposal = ProposedAction::new(
                Kind::new(EVENT_TYPE_ACTION),
                actor,
                payload,
                Kind::new("world.action.v1.submit"),
            );
            let error = gateway
                .submit_proposed_action(&timeline_id, proposal)
                .await
                .test_err();
            assert!(error.to_string().contains("domain validation failed"));
        }
        let legacy = ProposedAction::new(
            Kind::new("world.action"),
            actor,
            canonical.clone(),
            Kind::new("world.action.submit"),
        );
        let error = gateway
            .submit_proposed_action(&timeline_id, legacy)
            .await
            .test_err();
        assert!(matches!(
            error,
            GatewayError::AuthorizationDenied(denial) if denial.denial() == GatewayAuthorityDenial::Unauthorized
        ));
        let valid = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            actor,
            canonical.clone(),
            Kind::new("world.action.v1.submit"),
        );
        let action = gateway
            .submit_proposed_action(&timeline_id, valid)
            .await
            .test_ok();
        assert_eq!(action.event().payload, canonical);
        assert_eq!(
            gateway
                .store
                .protected_logical_head(timeline.id())
                .await
                .test_ok(),
            Seq::from_u64(1)
        );
        gateway.shutdown().await.test_ok();
        drop(gateway);
    }

    #[tokio::test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn submit_proposed_action_approves_and_rejects() {
        let actor = EntityId::new();
        let body = EntityId::new();
        let gw = super::gateway_with_erasure_host_and_authorization(
            ErasureExecutionHostV1::open_verified_empty(
                StoreConfig::Memory,
                pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
            )
            .test_ok(),
            [body],
            crate::authorization::test_authorization_for(actor),
        )
        .test_ok();
        let tl = gw.create_timeline("actions", None).await.test_ok();
        let action = WorldActionV1 {
            actor_entity_id: actor,
            body_entity_id: body,
            action_kind: ActionKindV1::Impulse,
            params_cbor: encode_actuator_pair_v1(1.0, 0.0).test_ok(),
            action_scope: 0,
            catalogue_version: 1,
            tick: 1,
        };
        let payload = action.encode().test_ok();

        let valid = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            actor,
            payload,
            Kind::new("world.action.v1.submit"),
        );
        let action = gw
            .submit_proposed_action(&tl.id().to_string(), valid)
            .await
            .test_ok();
        assert_eq!(action.event().entity, actor);
        assert_eq!(action.event().event_type.as_str(), EVENT_TYPE_ACTION);

        let bad_cap = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            actor,
            CanonicalBytes::from_vec(b"ok".to_vec()),
            Kind::new("wrong.capability"),
        );
        let err = gw
            .submit_proposed_action(&tl.id().to_string(), bad_cap)
            .await
            .test_err();
        assert!(matches!(
            err,
            GatewayError::AuthorizationDenied(denial) if denial.denial() == GatewayAuthorityDenial::Unauthorized
        ));

        let invalid = ProposedAction::new(
            Kind::new(EVENT_TYPE_ACTION),
            actor,
            CanonicalBytes::from_vec(vec![0xff]),
            Kind::new("world.action.v1.submit"),
        );
        let err = gw
            .submit_proposed_action(&tl.id().to_string(), invalid)
            .await
            .test_err();
        assert!(err.to_string().contains("domain validation failed"));
        drop(gw);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_entrypoints {
    use super::*;
    use pos_core::ErasureContainmentGateV1;
    use pos_runtime::ErasureExecutionHostV1;
    use pos_store::{open_store, StoreConfig};
    use std::error::Error;
    use std::sync::Arc;

    #[test]
    fn action_registry_entrypoint_builds_the_gateway_registry() {
        assert_eq!(gateway_action_registry().driver_count(), 0);
    }

    #[test]
    fn erasure_gate_constructors_cover_binding_success_and_rejection(
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        let gateway =
            Gateway::new_with_erasure_gate(open_store(StoreConfig::Memory)?, Arc::clone(&gate))?;
        drop(gateway);

        let owner_key = OwnTracksOwnerKey([7; 32]);
        let owntracks_gate = Arc::new(ErasureContainmentGateV1::new_fail_closed());
        let owntracks = Gateway::new_with_owntracks_ingress_and_erasure_gate(
            pos_store::sqlite::SqliteStore::open_in_memory()?,
            &owner_key,
            owntracks_gate,
        )?;
        drop(owntracks);
        Ok(())
    }

    #[tokio::test]
    async fn host_owned_gateway_sequences_the_complete_generic_store_surface(
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        let gateway = Gateway::unprotected_for_harness(host)?;
        assert_eq!(gateway.erasure_status().await?, ErasureHostStatusV1::Ready);
        let timeline = gateway.create_timeline("host-owned-gateway", None).await?;
        let entity = EntityId::new();
        gateway
            .append_action(
                &timeline.id().to_string(),
                &entity.to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({"dx": 1}),
            )
            .await?;
        gateway
            .append_action(
                &timeline.id().to_string(),
                &entity.to_string(),
                EVENT_TYPE_ACTION,
                &serde_json::json!({"dx": 2}),
            )
            .await?;
        assert_eq!(
            gateway
                .read_events_page(&timeline.id().to_string(), 0, 8)
                .await?
                .events
                .len(),
            2
        );
        let grant = pos_core::ConsentGrantPolicyV1 {
            subject_id: entity,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 1,
            expiry_secs: 0,
            grant_seq: 3,
        };
        let _token = gateway.record_grant_for_test(timeline.id(), &grant);
        gateway
            .issue_consent_revocation(
                &timeline.id().to_string(),
                ConsentRevokedV1 {
                    subject_id: grant.subject_id,
                    grantee_id: grant.grantee_id,
                    grant_seq: grant.grant_seq,
                    fence_seq: 3,
                },
            )
            .await?;
        let visible = gateway
            .read_events_page(&timeline.id().to_string(), 0, 8)
            .await?;
        assert_eq!(visible.events.len(), 2);
        assert_eq!(visible.next_from_seq, None);
        gateway
            .purge_expired_ingress_identities(NonZeroUsize::MIN)
            .await?;
        gateway.shutdown().await?;
        drop(gateway);
        Ok(())
    }
}
