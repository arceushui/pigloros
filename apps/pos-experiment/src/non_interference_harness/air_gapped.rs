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
    use std::io::{Cursor, Read, Write};
    use std::path::Path;

    use pos_conformance::{
        ExecutionModeV1, NonInterferenceExecutionErrorV1, NonInterferenceFixturePairV1,
        NonInterferenceVariantV1,
    };
    use pos_reference::evaluator::{ResourceUsage, SubjectObservation, SubjectResult};

    use super::super::g_fork::{g_fork_fixture_v1, serve_g_fork_local_subject_v1};
    use super::super::g_ops::{
        g_ops_fixture_v1, serve_g_ops_local_subject_v1, GOpsHostV1, G_OPS_SUBJECT_WATCHDOG_V1,
    };
    use super::super::g_plug::{g_plug_fixture_v1, serve_g_plug_local_subject_v1};
    use super::super::g_pub::{g_pub_fixture_v1, serve_g_pub_local_subject_v1};
    use super::super::local_process::{decode_request, MAX_REQUEST_BYTES_V1};
    use super::super::NonInterferenceNonExecutedCauseV1;

    /// Default path of the community Plugin worker inside the signed EROFS DDI.
    pub const DEFAULT_AIR_GAPPED_G_OPS_WORKER_V1: &str = "/pos-ni-g-ops-worker";

    /// Default work directory of the subject: the attempt's writable `/work`
    /// tmpfs. The attempt starts in the read-only image root, so the subject
    /// cannot use its starting directory.
    pub const DEFAULT_AIR_GAPPED_WORK_DIRECTORY_V1: &str = "/work";

    /// Names a different work directory for a subject run as a host process.
    pub const AIR_GAPPED_WORK_DIRECTORY_ENV_V1: &str = "PIGLOROS_NI_WORK_DIRECTORY";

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
    /// Accepts either a direct canonical `NLQ1` frame, answered with the
    /// capture frame, or a Sandbox Provider `EAI1` attempt whose
    /// `payload.bytes` carries the canonical `NLQ1` frame, answered with an
    /// `EAO1` observation whose output is the capture frame.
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
        match decode_eai1_payload(&raw_request) {
            Some(nlq1_bytes) => {
                let mut frame = Vec::new();
                serve_nlq1(nlq1_bytes, &mut frame, directory, worker_path)
                    .and_then(|()| observe_output(frame, output))
            }
            None => serve_nlq1(raw_request, output, directory, worker_path),
        }
    }

    fn serve_nlq1<W: Write>(
        nlq1_bytes: Vec<u8>,
        output: W,
        directory: &Path,
        worker_path: &Path,
    ) -> Result<(), NonInterferenceNonExecutedCauseV1> {
        let request = decode_request(&nlq1_bytes)?;
        if request.mode != ExecutionModeV1::AirGapped {
            return Err(NonInterferenceNonExecutedCauseV1::Unsupported);
        }
        dispatch_row(
            &request.fixture_id,
            Cursor::new(nlq1_bytes),
            output,
            directory,
            worker_path,
        )
    }

    fn decode_eai1_payload(raw: &[u8]) -> Option<Vec<u8>> {
        pos_reference::adapter_transport::read_attempt(Cursor::new(raw))
            .ok()
            .map(|attempt| attempt.payload.bytes)
    }

    /// Answer a Sandbox Provider attempt with the `EAO1` observation whose
    /// output is the capture `frame`, the stream the provider requires.
    fn observe_output<W: Write>(
        frame: Vec<u8>,
        mut output: W,
    ) -> Result<(), NonInterferenceNonExecutedCauseV1> {
        let usage = ResourceUsage {
            output_bytes: frame.len() as u64,
            ..ResourceUsage::default()
        };
        pos_reference::adapter_transport::write_observation(
            &mut output,
            &SubjectObservation {
                result: SubjectResult::Output(frame),
                usage,
            },
        )
        .map_err(unavailable)
        .and_then(|()| {
            output
                .flush()
                .map_err(NonInterferenceNonExecutedCauseV1::from)
        })
    }

    fn unavailable<E>(_: E) -> NonInterferenceNonExecutedCauseV1 {
        NonInterferenceNonExecutedCauseV1::Unavailable
    }

    fn unsupported<E>(_: E) -> NonInterferenceNonExecutedCauseV1 {
        NonInterferenceNonExecutedCauseV1::Unsupported
    }

    /// Encode `(fixture_id, variant, unauthorized_value)` into its unique
    /// Air-Gapped slot index `0..144`.
    ///
    /// # Errors
    /// Returns [`NonInterferenceNonExecutedCauseV1::Unsupported`] if the row
    /// or unauthorized value does not match the canonical fixture pair.
    pub fn air_gapped_slot_for_request_v1(
        request: &super::super::local_process::NonInterferenceLocalRequestV1,
    ) -> Result<u8, NonInterferenceNonExecutedCauseV1> {
        let (fixture, row_index) =
            non_interference_air_gapped_fixture_v1(&request.fixture_id, request.variant)
                .ok()
                .zip(
                    pos_conformance::NON_INTERFERENCE_FIXTURE_IDS_V1
                        .iter()
                        .position(|row| *row == request.fixture_id),
                )
                .ok_or(NonInterferenceNonExecutedCauseV1::Unsupported)?;
        let variant_index = match request.variant {
            NonInterferenceVariantV1::Success => 0usize,
            NonInterferenceVariantV1::Denial => 1,
            NonInterferenceVariantV1::WarmCache => 2,
            NonInterferenceVariantV1::ColdCache => 3,
        };
        let member_code = if request.unauthorized_value.is_empty() {
            0usize
        } else if request.unauthorized_value == fixture.control_unauthorized_value {
            1
        } else if request.unauthorized_value == fixture.canary_unauthorized_value {
            2
        } else {
            return Err(NonInterferenceNonExecutedCauseV1::Unsupported);
        };
        u8::try_from(row_index * 12 + variant_index * 3 + member_code).map_err(unsupported)
    }

    /// Reconstruct the canonical Air-Gapped `NLQ1` request for `slot` (`0..144`).
    ///
    /// # Errors
    /// Returns [`NonInterferenceNonExecutedCauseV1::Unsupported`] if `slot >= 144`.
    pub fn nlq1_for_slot_v1(
        slot: u8,
    ) -> Result<
        super::super::local_process::NonInterferenceLocalRequestV1,
        NonInterferenceNonExecutedCauseV1,
    > {
        let index = usize::from(slot);
        let variant = match (index % 12) / 3 {
            0 => NonInterferenceVariantV1::Success,
            1 => NonInterferenceVariantV1::Denial,
            2 => NonInterferenceVariantV1::WarmCache,
            _ => NonInterferenceVariantV1::ColdCache,
        };
        let fixture = pos_conformance::NON_INTERFERENCE_FIXTURE_IDS_V1
            .get(index / 12)
            .and_then(|row| non_interference_air_gapped_fixture_v1(row, variant).ok())
            .ok_or(NonInterferenceNonExecutedCauseV1::Unsupported)?;
        let unauthorized_value = match index % 3 {
            0 => Vec::new(),
            1 => fixture.control_unauthorized_value,
            _ => fixture.canary_unauthorized_value,
        };
        Ok(super::super::local_process::NonInterferenceLocalRequestV1 {
            magic: super::super::local_process::NON_INTERFERENCE_LOCAL_REQUEST_MAGIC_V1.to_owned(),
            version: 1,
            fixture_id: fixture.fixture_id,
            variant,
            mode: ExecutionModeV1::AirGapped,
            preparation: super::super::NonInterferencePreparationV1::for_variant(variant),
            permitted_input: fixture.permitted_input,
            unauthorized_value,
        })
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
    air_gapped_slot_for_request_v1, nlq1_for_slot_v1, non_interference_air_gapped_fixture_v1,
    serve_air_gapped_subject_v1, AIR_GAPPED_WORK_DIRECTORY_ENV_V1,
    DEFAULT_AIR_GAPPED_G_OPS_WORKER_V1, DEFAULT_AIR_GAPPED_WORK_DIRECTORY_V1,
};
