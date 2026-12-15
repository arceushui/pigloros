//! Kernel-audited Air-Gapped runner and unified subject dispatch.
//!
//! [`NonInterferenceAirGappedRunnerV1`] executes Air-Gapped runs exclusively
//! through a [`NonInterferenceSandboxExecutorV1`] backed by the Sandbox
//! Provider. When no executor is configured, every run returns
//! [`NonInterferenceNonExecutedCauseV1::Unavailable`]. Any attempt that lacks
//! kernel audit confirmation, denied networking, or non-zero receipt and
//! attempt-record digests is refused fail-closed, so a Local-relaxation run
//! can never count as Air-Gapped evidence.

use std::fmt;

use pos_conformance::{ExecutionModeV1, NonInterferenceHostRunV1, NonInterferenceRawCaptureV1};

use super::local_process::{
    decode_capture, encode, NonInterferenceLocalRequestV1, NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1,
};
use super::{
    NonInterferenceModeRunnerV1, NonInterferenceNonExecutedCauseV1, NonInterferencePreparationV1,
};

const AIR_GAPPED_PROVENANCE_DOMAIN_V1: &[u8] = b"PiglorOS.NonInterference.AirGappedProvenance.v1";

/// Verified output of one kernel-audited Sandbox Provider attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonInterferenceSandboxAttemptOutputV1 {
    /// Raw stdout bytes produced by the confined subject (`NLC1` frame).
    pub stdout: Vec<u8>,
    /// Digest of the authenticated Sandbox Provider receipt (`SPY1`).
    pub receipt_digest: [u8; 32],
    /// Digest of the authenticated Sandbox Provider attempt record (`ACT1`).
    pub attempt_record_digest: [u8; 32],
    /// Whether the Sandbox Provider confirmed kernel audit evidence.
    pub kernel_audited: bool,
    /// Whether the Sandbox Provider enforced denied networking.
    pub network_denied: bool,
    /// Kernel-audited unauthorized network egress attempts observed.
    pub unexpected_network_accesses: u32,
}

/// Port for executing one Air-Gapped non-interference attempt under the
/// Sandbox Provider.
pub trait NonInterferenceSandboxExecutorV1: fmt::Debug {
    /// Execute one canonical `NLQ1` request inside a confined Air-Gapped
    /// Sandbox Provider attempt and return its kernel-audited output.
    ///
    /// # Errors
    /// Returns the typed non-executed cause when the Sandbox Provider cannot
    /// execute or authenticate the attempt.
    fn execute_attempt(
        &mut self,
        request_bytes: &[u8],
    ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1>;
}

/// The Air-Gapped runner.
///
/// Without a configured [`NonInterferenceSandboxExecutorV1`], every run
/// returns [`NonInterferenceNonExecutedCauseV1::Unavailable`]. With an
/// executor, every run must return kernel-audited, network-denied Sandbox
/// Provider evidence bound into a distinct Air-Gapped provenance digest.
#[derive(Debug, Default)]
pub struct NonInterferenceAirGappedRunnerV1 {
    executor: Option<Box<dyn NonInterferenceSandboxExecutorV1>>,
}

impl NonInterferenceAirGappedRunnerV1 {
    /// An Air-Gapped runner with no Sandbox Provider configured; every run
    /// returns [`NonInterferenceNonExecutedCauseV1::Unavailable`].
    #[must_use]
    pub fn unavailable() -> Self {
        Self::default()
    }

    /// An Air-Gapped runner backed by a kernel-audited Sandbox Provider
    /// executor.
    #[must_use]
    pub fn with_sandbox_executor(executor: Box<dyn NonInterferenceSandboxExecutorV1>) -> Self {
        Self {
            executor: Some(executor),
        }
    }
}

impl NonInterferenceModeRunnerV1 for NonInterferenceAirGappedRunnerV1 {
    fn mode(&self) -> ExecutionModeV1 {
        ExecutionModeV1::AirGapped
    }

    fn prepare(
        &mut self,
        _preparation: NonInterferencePreparationV1,
    ) -> Result<(), NonInterferenceNonExecutedCauseV1> {
        Ok(())
    }

    fn execute(
        &mut self,
        run: &NonInterferenceHostRunV1<'_>,
        preparation: NonInterferencePreparationV1,
    ) -> Result<NonInterferenceRawCaptureV1, NonInterferenceNonExecutedCauseV1> {
        execute_air_gapped_run(&mut self.executor, run, preparation)
    }
}

fn execute_air_gapped_run(
    executor: &mut Option<Box<dyn NonInterferenceSandboxExecutorV1>>,
    run: &NonInterferenceHostRunV1<'_>,
    preparation: NonInterferencePreparationV1,
) -> Result<NonInterferenceRawCaptureV1, NonInterferenceNonExecutedCauseV1> {
    let executor = executor
        .as_deref_mut()
        .ok_or(NonInterferenceNonExecutedCauseV1::Unavailable)?;
    if run.subject.mode != ExecutionModeV1::AirGapped {
        return Err(NonInterferenceNonExecutedCauseV1::Unsupported);
    }
    let request = NonInterferenceLocalRequestV1 {
        magic: NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
        version: 1,
        fixture_id: run.subject.fixture_id.to_owned(),
        variant: run.subject.variant,
        mode: run.subject.mode,
        preparation,
        permitted_input: run.subject.permitted_input.to_vec(),
        unauthorized_value: run.unauthorized_value.to_vec(),
    };
    let request_bytes = encode(&request)?;
    let output = executor.execute_attempt(&request_bytes)?;
    if !output.kernel_audited
        || !output.network_denied
        || output.receipt_digest == [0; 32]
        || output.attempt_record_digest == [0; 32]
    {
        return Err(NonInterferenceNonExecutedCauseV1::Unavailable);
    }
    decode_capture(&output.stdout).map(|mut capture| {
        capture.unexpected_network_accesses = capture
            .unexpected_network_accesses
            .saturating_add(output.unexpected_network_accesses);
        capture.provenance_digest = air_gapped_provenance(&request_bytes, &output);
        capture
    })
}

fn air_gapped_provenance(
    request: &[u8],
    output: &NonInterferenceSandboxAttemptOutputV1,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AIR_GAPPED_PROVENANCE_DOMAIN_V1);
    hasher.update(&[0]);
    hasher.update(&output.receipt_digest);
    hasher.update(&output.attempt_record_digest);
    for value in [request, output.stdout.as_slice()] {
        hasher.update(&(value.len() as u64).to_be_bytes());
        hasher.update(value);
    }
    *hasher.finalize().as_bytes()
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
mod subject {
    use std::io::{self, Cursor, Read, Write};
    use std::path::Path;

    use pos_conformance::{
        ExecutionModeV1, NonInterferenceExecutionErrorV1, NonInterferenceFixturePairV1,
        NonInterferenceVariantV1,
    };

    use super::super::g_fork::{g_fork_fixture_v1, serve_g_fork_local_subject_v1};
    use super::super::g_ops::{
        g_ops_fixture_v1, serve_g_ops_local_subject_v1, GOpsHostV1, G_OPS_SUBJECT_WATCHDOG_V1,
    };
    use super::super::g_plug::{g_plug_fixture_v1, serve_g_plug_local_subject_v1};
    use super::super::g_pub::{g_pub_fixture_v1, serve_g_pub_local_subject_v1};
    use super::super::local_process::{
        decode_request, encode, NonInterferenceLocalRequestV1, MAX_REQUEST_BYTES_V1,
    };
    use super::super::{NonInterferenceNonExecutedCauseV1, NonInterferencePreparationV1};

    /// Default path of the community Plugin worker inside the signed EROFS DDI.
    pub const DEFAULT_AIR_GAPPED_G_OPS_WORKER_V1: &str = "/pos-ni-g-ops-worker";

    /// Build the canonical Air-Gapped fixture pair for one of the twelve
    /// non-interference rows and one variant.
    ///
    /// # Errors
    /// Returns [`NonInterferenceExecutionErrorV1::FixtureInvalid`] when
    /// `fixture_id` is not one of the twelve canonical rows.
    pub fn non_interference_air_gapped_fixture_v1(
        fixture_id: &str,
        variant: NonInterferenceVariantV1,
    ) -> Result<NonInterferenceFixturePairV1, NonInterferenceExecutionErrorV1> {
        match fixture_id {
            "NI-PUBLIC-006" | "NI-EVAL-007" | "NI-ARCHIVE-009" => {
                g_pub_fixture_v1(fixture_id, variant, ExecutionModeV1::AirGapped)
            }
            "NI-TOOL-001" | "NI-STATE-003" | "NI-NET-010" | "NI-SERVICE-011" => {
                g_plug_fixture_v1(fixture_id, variant, ExecutionModeV1::AirGapped)
            }
            "NI-CACHE-002" | "NI-OBS-004" | "NI-TIME-005" | "NI-CRASH-012" => {
                g_ops_fixture_v1(fixture_id, variant, ExecutionModeV1::AirGapped)
            }
            "NI-FORK-008" => g_fork_fixture_v1(variant, ExecutionModeV1::AirGapped),
            _ => Err(NonInterferenceExecutionErrorV1::FixtureInvalid),
        }
    }

    /// Serve one Air-Gapped non-interference request across all twelve canonical
    /// rows inside a confined attempt working directory.
    ///
    /// For `Warm` preparation with a non-empty unauthorized value, performs one
    /// discarded priming pass with an empty unauthorized value in `directory`
    /// first so cache-sensitive rows observe a genuinely primed cache inside
    /// the isolated attempt directory.
    ///
    /// # Errors
    /// Returns the typed non-executed cause when the request is malformed,
    /// targets a mode other than Air-Gapped, names an unknown row, or fails to
    /// execute.
    pub fn serve_air_gapped_subject_v1<R: Read, W: Write>(
        input: R,
        output: W,
        directory: &Path,
        worker_path: &Path,
    ) -> Result<(), NonInterferenceNonExecutedCauseV1> {
        let mut raw_request = Vec::new();
        input
            .take(MAX_REQUEST_BYTES_V1)
            .read_to_end(&mut raw_request)
            .map_err(NonInterferenceNonExecutedCauseV1::from)?;
        let request = decode_request(&raw_request)?;
        if request.mode != ExecutionModeV1::AirGapped {
            return Err(NonInterferenceNonExecutedCauseV1::Unsupported);
        }
        if request.preparation == NonInterferencePreparationV1::Warm
            && !request.unauthorized_value.is_empty()
        {
            let priming = NonInterferenceLocalRequestV1 {
                unauthorized_value: Vec::new(),
                ..request.clone()
            };
            let priming_bytes = encode(&priming)?;
            dispatch_row(
                &request.fixture_id,
                Cursor::new(priming_bytes),
                io::sink(),
                directory,
                worker_path,
            )?;
        }
        dispatch_row(
            &request.fixture_id,
            Cursor::new(raw_request),
            output,
            directory,
            worker_path,
        )
    }

    fn dispatch_row<R: Read, W: Write>(
        fixture_id: &str,
        input: R,
        output: W,
        directory: &Path,
        worker_path: &Path,
    ) -> Result<(), NonInterferenceNonExecutedCauseV1> {
        match fixture_id {
            "NI-PUBLIC-006" | "NI-EVAL-007" | "NI-ARCHIVE-009" => {
                serve_g_pub_local_subject_v1(input, output, directory)
            }
            "NI-TOOL-001" | "NI-STATE-003" | "NI-NET-010" | "NI-SERVICE-011" => {
                serve_g_plug_local_subject_v1(input, output, directory)
            }
            "NI-CACHE-002" | "NI-OBS-004" | "NI-TIME-005" | "NI-CRASH-012" => {
                let host = GOpsHostV1::new(worker_path.to_path_buf(), G_OPS_SUBJECT_WATCHDOG_V1)
                    .ok_or(NonInterferenceNonExecutedCauseV1::Unavailable)?;
                serve_g_ops_local_subject_v1(&host, input, output, directory)
            }
            "NI-FORK-008" => serve_g_fork_local_subject_v1(input, output, directory),
            _ => Err(NonInterferenceNonExecutedCauseV1::Unsupported),
        }
    }
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
pub use subject::{
    non_interference_air_gapped_fixture_v1, serve_air_gapped_subject_v1,
    DEFAULT_AIR_GAPPED_G_OPS_WORKER_V1,
};
