//! Integration tests of this crate, built as one test program.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod common;
#[path = "support/coordinator.rs"]
pub mod coordinator_support;
#[path = "support/erasure.rs"]
pub mod erasure_support;
#[path = "support/community_nonce_properties.rs"]
pub mod nonce_properties;

mod adapter_admission_public;
mod adapter_artifact_registration_public;
mod adapter_transcript_public;
mod artifact_registration_commit_public;
mod artifact_registration_graph_public;
mod artifact_registration_public;
mod artifact_replay_claim_public;
#[cfg(feature = "authority-trust-root")]
mod authority_public;
mod canonical_bytes_wipe_public;
mod community_annotation_manifest_public;
mod community_annotation_records_public;
#[cfg(feature = "authority-trust-root")]
mod community_authority_catalogue_public;
mod community_authority_evidence_public;
mod community_budget_quote_public;
mod community_copy_inventory_public;
mod community_dependency_bundle_public;
mod community_durable_profile_public;
mod community_envelope_public;
mod community_event_drafts_public;
mod community_event_source_public;
mod community_evidence_records_public;
mod community_failure_public;
mod community_generation_admission_public;
mod community_guest_claim_public;
mod community_host_error_public;
mod community_initialization_public;
mod community_inventory_commit_public;
mod community_invocation_evidence_public;
mod community_key_intent_public;
mod community_key_role_public;
mod community_lifecycle_public;
mod community_member_progress_public;
mod community_member_step_public;
mod community_metadata_envelope_public;
mod community_metadata_scope_public;
mod community_native_graph_public;
mod community_observation_public;
mod community_owner_binding_public;
mod community_pass_installation_public;
mod community_pass_quote_public;
mod community_prepared_invocation_public;
mod community_protected_object_public;
mod community_protection_sizes_public;
mod community_quarantine_control_public;
mod community_quarantine_public;
mod community_quarantine_rules_public;
mod community_replay_recording_public;
mod community_reservation_head_public;
mod community_sealed_result_public;
mod community_selection_public;
mod community_state_revision_public;
mod community_terminal_public;
mod community_trap_reproduction_public;
mod composition_fallback_public;
mod consent_boundaries;
mod counterfactual_dependency_record_public;
mod counterfactual_store_public;
mod erasure_coordinator_mutation_regressions;
mod erasure_coordinator_receipt_coverage;
mod erasure_evidence_mutation_regressions;
mod erasure_finalize_public;
mod erasure_inventory_generation_public;
mod erasure_progress_preview_public;
mod erasure_recovery_integrity;
mod erasure_redaction_generation_bound;
mod erasure_rejoin_public;
mod executable_budget_public;
mod factual_dependency_public;
mod factual_segment_public;
mod fork_admission_authority_public;
mod fork_admission_command_public;
#[cfg(feature = "test-support")]
mod fork_ancestry_public;
mod fork_attribution_authority_envelope_public;
mod fork_attribution_authority_records_public;
mod fork_attribution_import_closure_public;
mod fork_attribution_public;
mod fork_authentication_public;
mod fork_event_provenance_public;
mod key_registry_historical_decryption;
mod key_registry_store;
#[cfg(feature = "authority-trust-root")]
mod knowledge_public;
mod local_cut_commit_public;
mod local_cut_heads_public;
mod local_cut_owner_public;
mod local_cut_seal_public;
#[cfg(feature = "test-support")]
mod local_cut_world_closure_public;
mod local_erasure_records_public;
mod manifest_owner_link_public;
mod manifest_plugin_roster_public;
mod manifest_roster_comparison_public;
mod output_policy_closure_envelope_public;
mod output_policy_public;
mod owntracks_enrollment;
mod pipeline_admission_public;
mod pipeline_evidence_public;
mod pipeline_public;
mod provisional_dependency_public;
mod repro_manifest_public;
mod repro_manifest_root_public;
mod resident_key_store_public;
mod subject_controlled_predicate;
mod timeline_envelope_public;
#[cfg(feature = "authority-trust-root")]
mod trusted_clock_public;
mod world_artifact_leaf;
mod world_closure_binding_public;
mod world_consumer_set_public;
mod world_dependency_directory_public;
mod world_dependency_packing_public;
mod world_event_occurrence_public;
mod world_history_records_public;
#[cfg(feature = "test-support")]
mod world_key_evidence_public;
mod world_recording_receipt_public;
mod world_replay_closure_public;
mod world_replay_handle_public;
mod world_retention_public;
