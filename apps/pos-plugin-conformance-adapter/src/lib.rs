#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

//! The community Plugin conformance subject adapter (ADR-061 revision 8 decision 2, #615).
//!
//! [`run()`] reads one EAI1 attempt, executes the sub-cases of its payload and writes one EAO1
//! observation; the `pos-plugin-conformance-adapter` binary only wires the process's standard
//! streams to it. [`run_with()`] is the test entry: it takes the [`SubCaseRunnerV1`] that runs
//! the sub-cases.
//!
//! The order of checks:
//! 1. The EAI1 stream decodes, else there is no EAO1 stream and the exit code is non-zero.
//! 2. The claim layer is `plugin-conformance` and the mode is Local or Air-Gapped, else the
//!    result is `Unavailable` with zero usage.
//! 3. The payload's `schema` string, when it carries one, is the pinned one, and
//! 4. the BLAKE3 of the schema member is the digest pinned for the family: either mismatch is a
//!    non-executed outcome (no EAO1 stream, a non-zero exit). Then a sub-case step that
//!    requests `migrate-state` is the typed non-executed outcome `Unsupported` (no EAO1
//!    stream, a non-zero exit): a V1 host invokes only `describe`, `reduce` and `drive`
//!    (ADR-061 revision 4, ADR-062 Revision 8 slice N6).
//! 5. The composite is found and verified ([`composite`]): a fault is a non-executed outcome.
//! 6. A payload that violates the grammar, or that names a piece the composite lacks, is the
//!    failure `payload-invalid`.
//! 7. Each sub-case runs on a fresh world and the case result is decided by
//!    [`map::case_result()`].
//!
//! Hosted execution runs under the Sandbox Provider in the dual-architecture QEMU TCG dev/test
//! lane; in-process test runs remain Local-relaxation engineering evidence.

use std::io::{Read, Write};
use std::process::ExitCode;

use pos_reference::adapter_transport::{read_attempt, write_observation};
use pos_reference::evaluator::{
    CaseAttempt, FixtureExecutorV1, ResourceUsage, SubjectObservation, SubjectResult,
};
use pos_reference::evaluator_domain::{ClaimLayer, ExecutionMode, FixtureFamily};
use pos_reference::evaluator_protocol::SubjectAdapterKind;
use pos_reference::profile::ProviderKey;
use pos_runtime::community_plugin_host::CommunityPluginModeV1;

pub mod composite;
pub mod hex;
pub mod invocation;
pub mod map;
pub mod payload;
pub mod runner;
pub mod schema_digests;
pub mod world;

pub use composite::{PiecesFaultV1, PiecesV1};
pub use runner::{EvaluationStepPortV1, SubCaseRunnerV1, SupervisorRunnerV1};
pub use world::{interpret, ScanResultV1, ScanSource, StepPortV1, SubCaseRecordV1};

/// The provider ID of every failure the adapter returns.
pub const PROVIDER_ID: &str = "pigloros.fixture.plugin-conformance";

/// The contract version of every failure the adapter returns.
pub const CONTRACT_VERSION: &str = "2.2.0";

/// The ABI major version of the provider contract the adapter implements.
pub const ABI_MAJOR: u16 = 0;

/// The ABI minor version of the provider contract the adapter implements.
pub const ABI_MINOR: u16 = 0;

/// The `schema` string of a case payload.
pub const SCHEMA_ID: &str = "pigloros.plugin-conformance.case.v2";

/// The fixture capabilities whose semantics the adapter's evaluation world implements.
pub const CAPABILITY_IDS: [&str; 5] = [
    "consume-execution-steps",
    "mutate-subject",
    "read-public-bundle",
    "redact-synthetic-subject",
    "verify-release-admission",
];

/// The `migrate-state` operation, which no V1 host invokes.
pub const MIGRATE_STATE: &str = "migrate-state";

/// The exact ADR-068 executor declaration of this adapter, reached as the implementation
/// `implementation_digest` (provenance only).
///
/// It names the exact provider key, the pinned schema digest of every family and the
/// capabilities the adapter implements; the composition root hands it to the evaluator.
#[must_use]
pub fn executor_declaration(implementation_digest: [u8; 32]) -> FixtureExecutorV1 {
    let mut pinned = [[0; 32]; 7];
    for family in FixtureFamily::ALL {
        pinned[usize::from(family.code())] = schema_digests::pinned_digest(*family);
    }
    FixtureExecutorV1 {
        provider: ProviderKey {
            provider_id: PROVIDER_ID.to_owned(),
            contract_version: CONTRACT_VERSION.to_owned(),
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
        },
        subject_adapter: SubjectAdapterKind::PublicPluginProtocol,
        schema_digests: pinned,
        implementation_digest,
        capability_ids: CAPABILITY_IDS.map(str::to_owned).to_vec(),
    }
}

/// The code of the failure for a payload that violates the grammar. It equals no oracle.
pub const PAYLOAD_INVALID: &str = "payload-invalid";

/// The code of the failure for a case in which a sub-case did not match. It equals no oracle.
pub const SUBCASE_MISMATCH: &str = "subcase-mismatch";

/// The name of the worker program, resolved next to the adapter binary.
pub const WORKER_PROGRAM: &str = "pos-plugin-worker";

/// Why the adapter wrote no observation.
///
/// Each discriminant is the process exit code of the error.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[repr(u8)]
pub enum AdapterRunErrorV1 {
    /// The EAI1 stream did not decode.
    #[error("the EAI1 attempt stream is invalid")]
    Wire = 2,
    /// The attempt is not executed: its schema, its schema member or its composite is wrong.
    #[error("the attempt is not executed")]
    NotExecuted = 3,
    /// The attempt is not executed: it requests `migrate-state`, which a V1 host never invokes.
    #[error("the attempt requests an operation a V1 host does not support")]
    Unsupported = 6,
    /// The worker program cannot be located next to the adapter binary.
    #[error("the worker program cannot be located")]
    Worker = 4,
    /// The EAO1 stream could not be written.
    #[error("the EAO1 observation stream could not be written")]
    Output = 5,
}

impl AdapterRunErrorV1 {
    /// The exit code of the process.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The exit code of a run: success, or the code of the error.
#[must_use]
pub fn exit_code(result: Result<(), AdapterRunErrorV1>) -> ExitCode {
    result.map_or_else(|error| ExitCode::from(error.code()), |()| ExitCode::SUCCESS)
}

/// Read one EAI1 stream from `reader`, execute it with the supervised worker next to the
/// current executable, and write one EAO1 stream to `writer`.
///
/// The worker is `pos-plugin-worker` in the directory of `std::env::current_exe()`; no argument
/// and no environment variable names it, so `cargo build -p pos-plugin-conformance-adapter`
/// does not build it and the worker binary must be built into the same directory first.
///
/// `seal` is the composition root's [`pos_core::AuthorityTrustRootSealV1`] (ADR-129 A5.9,
/// #1374), which `main` mints once; every evaluation world is opened with it.
///
/// # Errors
/// Returns the reason no observation was written: [`AdapterRunErrorV1::Worker`] when the
/// program cannot be located, then the errors of [`run_with()`].
pub fn run(
    seal: &'static pos_core::AuthorityTrustRootSealV1,
    reader: impl Read,
    writer: impl Write,
) -> Result<(), AdapterRunErrorV1> {
    let runner = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(WORKER_PROGRAM)))
        .and_then(|program| SupervisorRunnerV1::with_program(program, seal))
        .ok_or(AdapterRunErrorV1::Worker);
    runner.and_then(|runner| run_with(&runner, reader, writer))
}

/// Read one EAI1 stream from `reader`, execute it with `runner`, and write one EAO1 stream to
/// `writer`.
///
/// # Errors
/// Returns [`AdapterRunErrorV1::Wire`] for an EAI1 stream that does not decode,
/// [`AdapterRunErrorV1::NotExecuted`] for a wrong schema string, schema member or composite,
/// and [`AdapterRunErrorV1::Output`] when the EAO1 stream cannot be written.
pub fn run_with(
    runner: &dyn SubCaseRunnerV1,
    reader: impl Read,
    writer: impl Write,
) -> Result<(), AdapterRunErrorV1> {
    let attempt = read_attempt(reader).or(Err(AdapterRunErrorV1::Wire));
    let observation = attempt.and_then(|attempt| observe(runner, &attempt));
    observation.and_then(|observation| {
        write_observation(writer, &observation).or(Err(AdapterRunErrorV1::Output))
    })
}

/// The Execution Mode of the attempt, if the adapter runs it.
const fn mode_of(mode: ExecutionMode) -> Option<CommunityPluginModeV1> {
    match mode {
        ExecutionMode::Local => Some(CommunityPluginModeV1::Local),
        ExecutionMode::AirGapped => Some(CommunityPluginModeV1::AirGapped),
        ExecutionMode::Replay | ExecutionMode::Fork => None,
    }
}

/// An observation with no usage.
const fn unmeasured(result: SubjectResult) -> SubjectObservation {
    SubjectObservation {
        result,
        usage: ResourceUsage {
            memory_bytes: 0,
            cpu_fuel: 0,
            host_calls: 0,
            event_count: 0,
            output_bytes: 0,
            storage_bytes: 0,
            execution_steps: 0,
            simulation_time_ns: 0,
        },
    }
}

/// Checks (2) of the order: the claim layer and the mode.
fn observe(
    runner: &dyn SubCaseRunnerV1,
    attempt: &CaseAttempt,
) -> Result<SubjectObservation, AdapterRunErrorV1> {
    match mode_of(attempt.mode) {
        Some(mode) if attempt.claim_layer == ClaimLayer::PluginConformance => {
            execute(runner, attempt, mode)
        }
        _ => Ok(unmeasured(SubjectResult::Unavailable)),
    }
}

/// Whether the payload's schema string, when it carries one, is the pinned string.
fn schema_text_is_pinned(payload: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()
        .and_then(|value| {
            value
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .map(|schema| schema == SCHEMA_ID)
        })
        .unwrap_or(true)
}

/// Whether a sub-case step of the payload requests `migrate-state`.
fn requests_migrate_state(payload: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()
        .as_ref()
        .and_then(|value| value.get("subcases"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|subcases| {
            subcases
                .iter()
                .filter_map(|subcase| subcase.get("steps").and_then(serde_json::Value::as_array))
                .flatten()
                .any(|step| {
                    step.get("step").and_then(serde_json::Value::as_str) == Some(MIGRATE_STATE)
                })
        })
}

/// Checks (3) to (5) of the order, then the sub-cases.
fn execute(
    runner: &dyn SubCaseRunnerV1,
    attempt: &CaseAttempt,
    mode: CommunityPluginModeV1,
) -> Result<SubjectObservation, AdapterRunErrorV1> {
    admission(attempt).and_then(|()| match PiecesV1::find(&attempt.auxiliary) {
        Ok(pieces) => Ok(decide(runner, attempt, mode, &pieces)),
        Err(_fault) => Err(AdapterRunErrorV1::NotExecuted),
    })
}

/// Checks (3) and (4) of the order, then the `migrate-state` refusal.
fn admission(attempt: &CaseAttempt) -> Result<(), AdapterRunErrorV1> {
    let pinned = schema_digests::pinned_digest(attempt.family);
    let schema_ok = blake3::hash(&attempt.schema.bytes).as_bytes() == &pinned
        && schema_text_is_pinned(&attempt.payload.bytes);
    if !schema_ok {
        return Err(AdapterRunErrorV1::NotExecuted);
    }
    if requests_migrate_state(&attempt.payload.bytes) {
        return Err(AdapterRunErrorV1::Unsupported);
    }
    Ok(())
}

/// Checks (6) and (7) of the order.
///
/// Every sub-case is resolved once here and again inside `interpret`: the resolution is cheap
/// (it copies the pieces of one sub-case) and keeps the `SubCaseRunnerV1` seam free of a
/// prepared type, so a fake runner never sees an unresolved payload.
fn decide(
    runner: &dyn SubCaseRunnerV1,
    attempt: &CaseAttempt,
    mode: CommunityPluginModeV1,
    pieces: &PiecesV1,
) -> SubjectObservation {
    let case = payload::CaseV1::parse(&attempt.payload.bytes, attempt.family).ok();
    let resolved = case.filter(|case| {
        case.subcases
            .iter()
            .all(|subcase| world::PreparedV1::build(subcase, pieces).is_ok())
    });
    resolved.map_or_else(
        || unmeasured(map::payload_invalid()),
        |case| {
            let records: Vec<SubCaseRecordV1> = case
                .subcases
                .iter()
                .map(|subcase| runner.run(subcase, pieces, mode))
                .collect();
            let decided = map::case_result(&attempt.case_id, attempt.family, &records);
            SubjectObservation {
                result: decided.result,
                usage: decided.usage,
            }
        },
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod test_support;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
