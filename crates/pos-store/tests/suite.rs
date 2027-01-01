//! Integration tests of this crate, built as one test program.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[path = "support/classified_fork_fixture.rs"]
pub mod classified;
#[cfg(target_os = "linux")]
#[path = "support/community_initialization_fixture.rs"]
pub mod community_initialization_fixture;
#[path = "support/composition_fallback_fixtures.rs"]
pub mod composition_fallback_fixtures;
#[path = "../../pos-core/tests/support/erasure.rs"]
pub mod erasure_support;
#[path = "support/fae1_fixture.rs"]
pub mod fae1;
#[cfg(feature = "test-support")]
#[path = "support/failing_keys.rs"]
pub mod failing_keys;
#[cfg(target_os = "linux")]
#[path = "support/plugin_trust_registry_fixtures.rs"]
pub mod plugin_trust_registry_fixtures;

mod admitted_fork_deletion_memory_public;
mod admitted_fork_deletion_sqlite_public;
mod append_subject_preferences_public;
mod artifact_registration_persistence_public;
#[cfg(feature = "sqlite")]
mod authority_persistence;
#[cfg(feature = "sqlite")]
mod authority_revocation_records;
mod classified_counterfactual_memory_public;
mod classified_counterfactual_sqlite_public;
mod community_artifact_protection_public;
mod community_control_batch_public;
mod community_initialization_planner_public;
mod community_initialization_view_public;
mod community_initialize_public;
mod community_initializer_public;
mod community_key_registry_public;
mod community_lifecycle_authority_public;
mod community_native_graph_public;
mod community_observation_public;
mod community_pass_control_batch_public;
mod community_quarantine_public;
mod composition_fallback_registry_memory_public;
mod composition_fallback_registry_sqlite_public;
mod consent_grant_append;
#[cfg(feature = "test-support")]
mod counterfactual_dependency_memory_prefix_public;
mod counterfactual_dependency_memory_public;
#[cfg(feature = "test-support")]
mod counterfactual_dependency_sqlite_public;
mod counterfactual_store_memory_public;
mod counterfactual_store_sqlite_public;
mod erasure_adapter_gap_coverage;
mod erasure_admissions;
#[cfg(feature = "sqlite")]
mod erasure_containment;
mod erasure_inventory;
mod erasure_persistence;
mod erasure_redaction_generation;
mod erasure_rejoin_public;
#[cfg(feature = "sqlite")]
mod export_claim_reads;
mod export_seal;
#[cfg(feature = "sqlite")]
mod factory_contract;
#[cfg(feature = "sqlite")]
mod fork_admission_authority;
mod fork_attribution_authority_import_public;
mod fork_attribution_issuer_policy_public;
mod fork_chain_hash_public;
mod fork_code_two_read_public;
mod fork_replay_authority_public;
mod fork_replay_budget_public;
mod fork_replay_lineage_public;
mod fork_replay_native_lengths_public;
mod gateway_mode_binding;
mod gateway_revision;
#[cfg(feature = "test-support")]
mod geographic_admission;
#[cfg(feature = "sqlite")]
mod geographic_boundary;
#[cfg(feature = "test-support")]
mod geographic_cell_admission;
#[cfg(feature = "test-support")]
mod geographic_replay_verifier;
mod historical_decryption;
#[cfg(feature = "sqlite")]
mod inherited_scope_gating;
mod key_registry;
mod local_cut_closure_evidence_public;
#[cfg(feature = "sqlite")]
mod local_erasure_adapter_public;
mod local_replica_residual_public;
#[cfg(feature = "sqlite")]
mod manifest_owner_admission_public;
#[cfg(feature = "test-support")]
mod owner_consent_permit_public;
#[cfg(feature = "test-support")]
mod owner_store_admission_public;
#[cfg(feature = "test-support")]
mod owner_store_installation_public;
#[cfg(feature = "sqlite")]
mod owntracks_enrollment;
#[cfg(feature = "sqlite")]
mod owntracks_ingress;
mod person_key_rows;
#[cfg(feature = "sqlite")]
mod pipeline_admission;
mod plugin_trust_registry_sqlite_evaluation_public;
mod plugin_trust_registry_sqlite_policy_public;
mod plugin_trust_registry_sqlite_public;
mod recipient_export_decryption_public;
#[cfg(feature = "test-support")]
mod recipient_export_publication_faults_public;
mod recipient_export_publication_public;
mod recipient_export_withdrawal_public;
mod recipient_key_owner_public;
mod resident_grant_endings;
mod resident_key_rows;
mod resident_store_failures;
mod second_writer_public;
mod sqlite_native_build_public;
#[cfg(feature = "test-support")]
mod subject_data_consumer_public;
mod timeline_origin_public;
mod timeline_signing_atomic_public;
mod timeline_verified_import_public;
mod trust_policy_current_public;
mod trusted_clock_memory_public;
mod trusted_clock_sqlite_public;
