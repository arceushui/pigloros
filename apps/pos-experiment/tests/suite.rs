//! Integration tests of this crate, built as one test program.
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(all(feature = "test-support", target_os = "linux"))]
#[path = "../../../crates/pos-store/tests/support/classified_fork_fixture.rs"]
pub mod classified;

#[cfg(feature = "test-support")]
mod agent_provider_replay;
#[cfg(feature = "test-support")]
mod erasure_conformance;
#[cfg(feature = "test-support")]
mod factual_counterfactual_end_to_end;
#[cfg(feature = "test-support")]
mod fork_artifacts;
mod non_interference_air_gapped;
#[cfg(feature = "test-support")]
mod non_interference_evidence;
#[cfg(feature = "test-support")]
mod non_interference_g_archive;
#[cfg(feature = "test-support")]
mod non_interference_g_fork;
#[cfg(feature = "test-support")]
mod non_interference_g_ops;
#[cfg(feature = "test-support")]
mod non_interference_g_plug;
#[cfg(feature = "test-support")]
mod non_interference_g_pub;
#[cfg(feature = "test-support")]
mod non_interference_harness;
#[cfg(feature = "test-support")]
mod pipeline_evaluation;
#[cfg(feature = "test-support")]
mod profile_recomputation;
#[cfg(feature = "test-support")]
mod replay_conformance_adapter;
#[cfg(feature = "test-support")]
mod replay_provider_dispatch_public;
#[cfg(feature = "test-support")]
mod scheduled_draft_ownership;
#[cfg(feature = "test-support")]
mod scheduled_profile_composition;
