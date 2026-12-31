//! Integration tests of this crate, built as one test program.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

// Shared deliberately with pos-store so both crates exercise the same classified
// Fork setup; it must move with that file.
#[cfg(target_os = "linux")]
#[path = "../../pos-store/tests/support/classified_fork_fixture.rs"]
pub mod classified;
#[path = "../../pos-core/tests/support/erasure.rs"]
pub mod erasure_support;
#[cfg(target_os = "linux")]
#[path = "common/host_errors.rs"]
pub mod host_errors;
#[cfg(target_os = "linux")]
#[path = "common/scripted_registry.rs"]
pub mod scripted_registry;

mod community_gate_mapping_public;
#[cfg(feature = "test-support")]
mod community_gate_public;
mod community_install_mapping_public;
#[cfg(feature = "test-support")]
mod community_install_public;
mod community_negotiated_tuple_public;
#[cfg(feature = "test-support")]
mod community_plugin_host_public;
mod community_prepared_invocation_public;
#[cfg(feature = "test-support")]
mod community_rollback_public;
#[cfg(feature = "test-support")]
mod community_trust_bytes_public;
mod composition_fallback_trigger_public;
mod counterfactual_coordinator_public;
mod counterfactual_declared_observation_public;
#[cfg(all(target_os = "linux", feature = "test-support"))]
mod counterfactual_evidence_public;
#[cfg(feature = "test-support")]
mod counterfactual_fork_steps_public;
#[cfg(feature = "test-support")]
mod counterfactual_suffix_public;
#[cfg(feature = "test-support")]
mod erasure_authority_view_public;
#[cfg(any(feature = "test-support", not(target_os = "linux")))]
mod erasure_coordinator_host_public;
mod erasure_host_public;
#[cfg(feature = "test-support")]
mod event_type_ownership;
#[cfg(feature = "test-support")]
mod human_admission;
#[cfg(feature = "test-support")]
mod inherited_scope_passes;
mod local_adapter_recording_public;
#[cfg(feature = "test-support")]
mod local_erasure_composition_public;
mod local_manifest_owner_public;
#[cfg(feature = "test-support")]
mod manifest_owner_admission_public;
#[cfg(feature = "test-support")]
mod manifest_owner_link_public;
mod manifest_roster_public;
mod manifest_slots_public;
#[cfg(target_os = "linux")]
mod model_closure_public;
#[cfg(feature = "test-support")]
mod output_admission_public;
#[cfg(feature = "test-support")]
mod participant_knowledge;
mod plugin_availability;
#[cfg(feature = "test-support")]
mod plugin_composition;
#[cfg(feature = "test-support")]
mod protected_consent;
#[cfg(feature = "test-support")]
mod recovery_evidence;
#[cfg(feature = "test-support")]
mod scheduled_admission;
#[cfg(feature = "test-support")]
mod staged_reducer_admission;
#[cfg(feature = "test-support")]
mod subscription_consent;
mod trusted_clock_handoff_public;
