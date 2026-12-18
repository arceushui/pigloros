#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

// Public modules keep crate-only items compatible with both `unreachable_pub`
// and Clippy's `redundant_pub_crate`.
pub mod adapter;
mod durable_invoker;
pub mod fallback;
pub mod frame;
pub mod host_composition;
pub mod ipc;
pub mod launch;
mod member;
mod outcome;
pub mod supervisor;
pub mod worker_process;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

// Test-only. The pass harness (the pass world, the stamping admission port and the lost-commit
// port) lives under `tests/support`, outside the `**/src/**/*.rs` production-coverage glob, like
// the signed-release world of `pos-plugin-publisher`: it serves this crate's pass tests and the
// tests of other crates that enable `test-support` from their `[dev-dependencies]`
// (`scripts/check_test_support_features.py` keeps the feature out of deployable graphs). The
// items are `pub` so that no consumer sees them as unused.
#[cfg(feature = "test-support")]
#[path = "../tests/support/mod.rs"]
pub mod pass_harness;

pub use adapter::{
    register_community_driver, CommunityDriverConfigV1, CommunityDriverSettingsV1,
    CommunityDriverV1, CommunityInvocationReceiptV1, CommunityPluginHandleV1, CommunityStateV1,
    InvocationBindingV1, InvocationContextSourceV1, InvocationContextV1, OutputUsageV1,
    ReceiptDispositionV1, MAX_RETAINED_RECEIPTS_V1,
};
pub use durable_invoker::{CommunityDurableMemberV1, CommunitySupervisedInvokerV1};
pub use fallback::{
    compose_restart_v1, effective_composition_v1, fallback_tenures_v1, fallback_trigger_cause_v1,
    CompositionBoundaryV1, FallbackBoundaryContextV1, FallbackBoundaryErrorV1,
    FallbackBoundaryStoreV1, FallbackCandidateInputV1, FallbackClosureErrorV1,
    FallbackEffectiveCompositionV1, FallbackEffectiveEntryV1, FallbackEntryOutcomeV1,
    FallbackReferenceV1, FallbackReleaseSupplyV1, FallbackRestartSlotV1, FallbackRestartV1,
    FallbackTenureEvidenceV1, FallbackTenureV1, FallbackTenuresV1,
    COMPOSITION_FALLBACK_ACTIVATE_GRANT_V1,
};
pub use frame::{FrameFaultV1, WorkerFrameLimitsV1};
pub use host_composition::{
    CommunityBootstrapRequestV1, CommunityDomainOpenedV1, CommunityInstalledCatalogueV1,
    CommunityLifecycleHostV1, MemoryCommunityDomainV1,
};
pub use ipc::{
    WorkerCallV1, WorkerEnvelopeErrorV1, WorkerOutcomeV1, WorkerRequestV1, WorkerReturnV1,
};
pub use launch::{
    WorkerProgramV1, WorkerResourceCeilingsV1, FORWARDED_ENVIRONMENT, RUNTIME_ENVIRONMENT,
};
pub use member::CommunityMemberV1;
pub use outcome::{CommunityPluginSubjectOutcomeV1, CommunityPluginSubjectResultV1};
pub use pos_plugin_release::ContentValidationV1;
pub use supervisor::{CommunityPluginSupervisorV1, MAX_WORKER_WATCHDOG};
pub use worker_process::{
    open_descriptors, prepare_worker_process, read_request, write_response, WorkerProcessErrorV1,
};
