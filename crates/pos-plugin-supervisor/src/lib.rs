#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

//! Community Plugin worker supervisor.
//!
//! The supervisor runs every community Plugin Component invocation in one
//! fresh worker subprocess that it launches directly. The core never loads a
//! Component in-process, and this crate does not link the Wasmtime runtime;
//! only the worker program does.
//!
//! Each invocation runs with:
//! - a dedicated worker process per invocation, inside the Wasmtime sandbox;
//! - a cleared environment and no inherited descriptor other than the two IPC
//!   pipes ([`launch`], [`worker_process`]);
//! - CPU, data (memory), file-size and core rlimit ceilings;
//! - kill-on-supervisor-exit through `PR_SET_PDEATHSIG`;
//! - bounded, length-prefixed canonical CBOR IPC ([`frame`], [`ipc`]);
//! - a wall-time watchdog that kills the worker ([`supervisor`]).
//!
//! This crate does not provide a denied network namespace or job-level
//! (cgroup) CPU, memory and output ceilings. It adds no namespace, cgroup or
//! seccomp layer. A worker compromised through
//! a Wasmtime defect is therefore not network-denied.
//!
//! Results from this Local execution boundary are engineering evidence only.
//! This crate does not compose Sandbox Provider admission, network isolation,
//! or kernel readback.
//!
//! The crate also exports the worker-side helpers (`prepare_worker_process`,
//! `read_request`, `write_response`, `open_descriptors`) and the frame and
//! envelope error types, so that the Component worker and the test probe share
//! one implementation of the worker's half of the protocol. The error types
//! are public only so those helpers can return them; every caller maps them
//! to a crash and discards the variants.
//!
//! The [`adapter`] module adapts the supervisor to pos-runtime's
//! `Driver` trait, so a community Plugin's output commits atomically through
//! the scheduled-pass pipeline.
//!
//! The [`CommunitySupervisedInvokerV1`] runs the durable community pass's invocations in
//! supervised workers.
//!
//! The [`CommunityMemberV1`] wraps a Driver's handle for pos-runtime's `CommunityPluginHostV1`,
//! which sequences each host pass.
//!
//! The [`fallback`] module activates an owner-declared fallback at a Tick
//! Boundary.
//!
//! The [`host_composition`] module holds the community lifecycle facade,
//! [`CommunityLifecycleHostV1`], which coordinates the sealed Store domain
//! and its installed metadata authority.
//!
//! [`CommunityPluginSubjectOutcomeV1`] is the stable per-Plugin outcome record
//! of a host pass for the subject adapter, which owns the EAI1/EAO1 wire code.
//! See the README.
//!
//! Launching a worker has one process-wide effect: see
//! [`CommunityPluginSupervisorV1`].
//!
//! The supervisor and worker are Linux-only: they rely on `prlimit`,
//! `PR_SET_PDEATHSIG` and `/proc/self/fd`.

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
