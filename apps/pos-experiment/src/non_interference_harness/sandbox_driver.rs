//! In-guest Sandbox Provider driver for Air-Gapped non-interference execution.
//!
//! Connects to the staged `pos-sandboxd` provider runtime via
//! [`GuestProviderClient`], executes every mode-A case of the twelve canonical
//! rows and four variants inside confined Air-Gapped attempts, publishes all
//! 48 verifier-accepted `NIA1` artifacts, combines them with the 144 existing
//! L/R/F `NIA1` artifacts to build and host-sign `NIR1`, verifies the `NIR1`
//! with the independent `pos_reference` verifier, and publishes it at its
//! content address.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{Cursor, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pos_conformance::{
    ExecutionModeV1, NonInterferenceExecutionArtifactV1, NonInterferenceVariantV1,
    NON_INTERFERENCE_FIXTURE_IDS_V1,
};
use pos_reference::evaluator_protocol::EvaluationRequest;
use pos_reference::provider_transport::guest::{
    rebind_spx1_input, GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution,
    GuestInstantClock, GuestProviderClient,
};
use pos_reference::sandbox_provider_protocol::{
    SandboxProviderReceipt, SandboxProviderResult, SandboxTerminalOutcome,
};
use pos_reference::selector::installation::authority::{
    AdmittedSelectorProvider, AuthenticatedSelectorBootstrap,
};
use pos_reference::selector::installation::InstalledSelectorState;
use pos_reference::{
    verify_non_interference_execution_artifact_v1, verify_non_interference_report_v1,
};
use serde::Serialize;

use super::fixture_evidence::non_interference_fixture_executor_key_v1;
use super::{
    build_non_interference_report_v1, hex, non_interference_air_gapped_fixture_v1,
    publish_non_interference_execution_v1, publish_non_interference_report_v1,
    NonInterferenceAirGappedRunnerV1, NonInterferenceHarnessV1, NonInterferenceNonExecutedCauseV1,
    NonInterferenceRunOutcomeV1, NonInterferenceSandboxAttemptOutputV1,
    NonInterferenceSandboxExecutorV1, NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1,
};

const EXECUTE_WINDOW: Duration = Duration::from_mins(2);
const VARIANTS: [NonInterferenceVariantV1; 4] = [
    NonInterferenceVariantV1::Success,
    NonInterferenceVariantV1::Denial,
    NonInterferenceVariantV1::WarmCache,
    NonInterferenceVariantV1::ColdCache,
];

fn err_display<E: fmt::Display>(error: E) -> String {
    error.to_string()
}

fn err_debug<E: fmt::Debug>(error: E) -> String {
    format!("{error:?}")
}

/// Summary written alongside the published mode-A `NIA1` and host-signed `NIR1`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AirGappedMatrixSummaryV1 {
    /// Content-addressed digests of the 48 executed mode-A `NIA1` artifacts,
    /// keyed by `<ROW>-<VARIANT>-A`.
    pub air_gapped_nia1: BTreeMap<String, String>,
    /// Total count of `NIA1` artifacts bound into `NIR1` (must be 192).
    pub total_nia1_count: usize,
    /// Content-addressed `report_digest` of the verified host-signed `NIR1`.
    pub nir1_report_digest: String,
    /// Verified `NIR1` passed every row/variant equality check.
    pub nir1_all_equal: bool,
}

/// Build a fresh `SPX1` request from a staged template, binding a unique
/// `attempt_id` and the exact `NLQ1` input payload descriptor.
///
/// # Errors
/// Returns [`NonInterferenceNonExecutedCauseV1::Unavailable`] if the canonical
/// `SPX1` cannot be encoded.
pub fn build_attempt_spx1_v1(
    template_spx1: &[u8],
    attempt_counter: u64,
    request_bytes: &[u8],
) -> Result<Vec<u8>, NonInterferenceNonExecutedCauseV1> {
    let mut attempt_id = [0u8; 16];
    attempt_id[..8].copy_from_slice(b"NI-AIR-G");
    attempt_id[8..].copy_from_slice(&attempt_counter.to_be_bytes());
    rebind_spx1_input(template_spx1, attempt_id, request_bytes)
        .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)
}

/// Check terminal outcome and kernel-audit invariants and construct the
/// [`NonInterferenceSandboxAttemptOutputV1`].
///
/// # Errors
/// Returns [`NonInterferenceNonExecutedCauseV1::Unavailable`] when the terminal
/// outcome is not `Completed`, `kernel_observation_evidence` is zero, or any
/// network transcript exists.
pub fn check_execution_outcome_v1(
    outcome: SandboxTerminalOutcome,
    kernel_observation_evidence: [u8; 32],
    has_network_transcripts: bool,
    spr1_bytes: &[u8],
    agr1_digest: [u8; 32],
    stdout: Vec<u8>,
) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
    if outcome != SandboxTerminalOutcome::Completed
        || kernel_observation_evidence == [0; 32]
        || has_network_transcripts
    {
        return Err(NonInterferenceNonExecutedCauseV1::Unavailable);
    }
    Ok(NonInterferenceSandboxAttemptOutputV1 {
        stdout,
        receipt_digest: *blake3::hash(spr1_bytes).as_bytes(),
        attempt_record_digest: agr1_digest,
        kernel_audited: true,
        network_denied: true,
        unexpected_network_accesses: 0,
    })
}

/// Validate signed `SPY1`/`SPR1` records and assemble the kernel-audited
/// [`NonInterferenceSandboxAttemptOutputV1`] for `stdout`.
///
/// # Errors
/// Returns [`NonInterferenceNonExecutedCauseV1::Unavailable`] when decoding or
/// kernel-audit invariants fail.
pub fn validate_execution_records_v1(
    result_bytes: &[u8],
    receipt_bytes: &[u8],
    agr1_digest: [u8; 32],
    stdout: Vec<u8>,
) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
    let result = SandboxProviderResult::from_canonical_cbor(result_bytes)
        .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)?;
    let receipt = SandboxProviderReceipt::from_canonical_cbor(receipt_bytes)
        .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)?;
    check_execution_outcome_v1(
        result.outcome,
        receipt.kernel_observation_evidence,
        !receipt.network_transcript_digests.is_empty(),
        receipt_bytes,
        agr1_digest,
        stdout,
    )
}

/// Extract verified stdout and kernel-audited evidence from a [`GuestExecution`].
///
/// # Errors
/// Returns [`NonInterferenceNonExecutedCauseV1::Unavailable`] when verified
/// stdout is missing or the signed records fail validation.
pub fn extract_attempt_output_v1(
    execution: &mut GuestExecution,
) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
    let stdout = execution
        .with_verified_output(|_, reader| {
            let mut buf = Vec::new();
            reader
                .read_to_end(&mut buf)
                .map_err(|_| pos_reference::selector::SelectorBoundaryError::ArtifactInvalid)?;
            Ok(buf)
        })
        .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)?
        .ok_or(NonInterferenceNonExecutedCauseV1::Unavailable)?;
    validate_execution_records_v1(
        execution.spy1_bytes(),
        execution.spr1_bytes(),
        execution.agr1_digest(),
        stdout,
    )
}

/// Sandbox Provider executor backed by an authenticated [`GuestExchange`].
#[derive(Debug)]
pub struct GuestSandboxExecutorV1<E = GuestProviderClient> {
    admitted: AdmittedSelectorProvider,
    exchange: E,
    evaluation: EvaluationRequest,
    template_spx1: Vec<u8>,
    commitment: GuestCommitment,
    attempt_counter: u64,
}

impl<E> GuestSandboxExecutorV1<E> {
    /// Assemble an executor from an already-admitted provider, exchange, and
    /// staged request template.
    #[must_use]
    pub const fn from_parts(
        admitted: AdmittedSelectorProvider,
        exchange: E,
        evaluation: EvaluationRequest,
        template_spx1: Vec<u8>,
        commitment: GuestCommitment,
    ) -> Self {
        Self {
            admitted,
            exchange,
            evaluation,
            template_spx1,
            commitment,
            attempt_counter: 0,
        }
    }

    /// Connect using caller-supplied admission, exchange binding, and clock.
    ///
    /// # Errors
    /// Returns a diagnostic string when staging files, admission, binding, or
    /// commitment derivation fails.
    pub fn connect_with(
        exports_dir: &Path,
        admit: impl FnOnce() -> Result<AdmittedSelectorProvider, String>,
        bind: impl FnOnce(&AdmittedSelectorProvider) -> Result<E, String>,
        now_secs: u64,
    ) -> Result<Self, String> {
        let (template_spx1, evaluation) = load_staged_templates_v1(exports_dir)?;
        let admitted = admit()?;
        let exchange = bind(&admitted)?;
        let commitment = GuestProviderClient::commitment(&admitted, &evaluation, 0, now_secs)
            .map_err(err_display)?;
        Ok(Self::from_parts(
            admitted,
            exchange,
            evaluation,
            template_spx1,
            commitment,
        ))
    }
}

/// Load staged `spx1` bytes and decoded `evaluation` from `exports_dir`.
///
/// # Errors
/// Returns a diagnostic message when either file cannot be read or decoded.
pub fn load_staged_templates_v1(
    exports_dir: &Path,
) -> Result<(Vec<u8>, EvaluationRequest), String> {
    let spx1_bytes = fs::read(exports_dir.join("spx1")).map_err(err_display)?;
    let evaluation_bytes = fs::read(exports_dir.join("evaluation")).map_err(err_display)?;
    let evaluation =
        EvaluationRequest::from_canonical_cbor(&evaluation_bytes).map_err(err_debug)?;
    Ok((spx1_bytes, evaluation))
}

impl GuestSandboxExecutorV1<GuestProviderClient> {
    /// Connect to the staged `pos-sandboxd` provider runtime process `main_pid`
    /// using the `spx1` and `evaluation` templates exported in `exports_dir`.
    ///
    /// # Errors
    /// Returns a diagnostic string when staging files, admission, socket
    /// binding, or commitment derivation fails.
    pub fn connect(exports_dir: &Path, main_pid: NonZeroU64) -> Result<Self, String> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(err_display)?;
        Self::connect_with(
            exports_dir,
            || {
                InstalledSelectorState::open()
                    .and_then(InstalledSelectorState::authenticate_bootstrap)
                    .and_then(AuthenticatedSelectorBootstrap::admit_provider)
                    .map_err(err_debug)
            },
            |admitted| {
                GuestProviderClient::for_admitted_provider(admitted, main_pid).map_err(err_debug)
            },
            now_secs,
        )
    }
}

impl<E: GuestExchange + fmt::Debug> NonInterferenceSandboxExecutorV1 for GuestSandboxExecutorV1<E> {
    fn execute_attempt(
        &mut self,
        request_bytes: &[u8],
    ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
        self.attempt_counter = self.attempt_counter.saturating_add(1);
        let spx1_bytes =
            build_attempt_spx1_v1(&self.template_spx1, self.attempt_counter, request_bytes)?;
        let job = GuestExecuteJob {
            evaluation: &self.evaluation,
            spx1: &spx1_bytes,
        };
        let mut cursor = Cursor::new(request_bytes);
        let mut execution = self
            .exchange
            .execute_when_open(
                self.admitted.provider(),
                &self.commitment,
                &job,
                &mut cursor,
                &GuestInstantClock::start(),
                EXECUTE_WINDOW,
            )
            .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)?;
        extract_attempt_output_v1(&mut execution)
    }
}

/// Execute all 48 Air-Gapped non-interference cases and publish `NIA1` and `NIR1`.
///
/// Publishes all 48 verified mode-A `NIA1` artifacts under `out_dir`, combines
/// them with the 144 existing L/R/F `NIA1` artifacts from `fixtures_root` to
/// build and verify `NIR1`, and writes `summary.json`.
///
/// # Errors
/// Returns a diagnostic message on any execution, verification, or I/O failure.
pub fn run_air_gapped_matrix_v1(
    executor: Box<dyn NonInterferenceSandboxExecutorV1>,
    fixtures_root: &Path,
    out_dir: &Path,
) -> Result<AirGappedMatrixSummaryV1, String> {
    let key = non_interference_fixture_executor_key_v1();
    let public = key.public_key();
    let mut harness = NonInterferenceHarnessV1::new(key, vec![public]).with_air_gapped_runner(
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(executor),
    );

    let mut all_artifacts = load_existing_non_air_gapped_nia1(fixtures_root, &public)?;
    let mut air_gapped_nia1 = BTreeMap::new();

    for row in NON_INTERFERENCE_FIXTURE_IDS_V1 {
        for variant in VARIANTS {
            let fixture =
                non_interference_air_gapped_fixture_v1(row, variant).map_err(err_display)?;
            let NonInterferenceRunOutcomeV1::Executed(execution) = harness.execute_case(&fixture)
            else {
                return Err(format!("case {row} {variant:?} did not execute"));
            };
            let bytes = execution.canonical_bytes().to_vec();
            let address = verify_non_interference_execution_artifact_v1(&bytes, &[public])
                .map_err(err_display)?;
            if !execution.artifact().equal {
                return Err(format!(
                    "case {row} {variant:?} diverged in Air-Gapped mode"
                ));
            }
            publish_non_interference_execution_v1(out_dir, &execution).map_err(err_display)?;
            air_gapped_nia1.insert(
                format!("{row}-{}-A", variant_letter(variant)),
                hex(&address),
            );
            all_artifacts.push(bytes);
        }
    }

    let signer = non_interference_fixture_executor_key_v1();
    let report = build_non_interference_report_v1(&all_artifacts, &[public], &signer)
        .map_err(err_display)?;
    let (published_nir1, report_digest) =
        publish_non_interference_report_v1(out_dir, &report).map_err(err_display)?;
    let nir1_bytes = fs::read(&published_nir1).map_err(err_display)?;
    let nir1_all_equal =
        verify_non_interference_report_v1(&nir1_bytes, &public, &[public], &all_artifacts)
            .map_err(err_display)?;
    let summary = AirGappedMatrixSummaryV1 {
        air_gapped_nia1,
        total_nia1_count: all_artifacts.len(),
        nir1_report_digest: hex(&report_digest),
        nir1_all_equal,
    };
    let summary_json = serde_json::to_vec_pretty(&summary).map_err(err_display)?;
    fs::write(out_dir.join("summary.json"), summary_json).map_err(err_display)?;
    Ok(summary)
}

fn load_existing_non_air_gapped_nia1(
    fixtures_root: &Path,
    public: &[u8; 32],
) -> Result<Vec<Vec<u8>>, String> {
    let dir = fixtures_root.join(NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1);
    let mut artifacts = Vec::new();
    for entry in fs::read_dir(&dir).map_err(err_display)? {
        let path = entry.map_err(err_display)?.path();
        let bytes = fs::read(&path).map_err(err_display)?;
        verify_non_interference_execution_artifact_v1(&bytes, &[*public]).map_err(err_display)?;
        let parsed =
            NonInterferenceExecutionArtifactV1::from_canonical_cbor(&bytes).map_err(err_display)?;
        if parsed.mode != ExecutionModeV1::AirGapped {
            artifacts.push(bytes);
        }
    }
    Ok(artifacts)
}

const fn variant_letter(variant: NonInterferenceVariantV1) -> &'static str {
    match variant {
        NonInterferenceVariantV1::Success => "S",
        NonInterferenceVariantV1::Denial => "D",
        NonInterferenceVariantV1::WarmCache => "W",
        NonInterferenceVariantV1::ColdCache => "C",
    }
}

/// CLI entrypoint for `pos-ni-air-gapped-driver`.
///
/// Arguments: `EXPORTS_DIR MAIN_PID FIXTURES_ROOT OUT_DIR`.
///
/// # Errors
/// Returns a diagnostic message on invalid arguments, connection failure, or
/// matrix execution failure.
pub fn run_driver_cli_v1(arguments: &[OsString]) -> Result<AirGappedMatrixSummaryV1, String> {
    let [exports_dir, main_pid_arg, fixtures_root, out_dir] = arguments else {
        return Err(
            "usage: pos-ni-air-gapped-driver EXPORTS_DIR MAIN_PID FIXTURES_ROOT OUT_DIR".to_owned(),
        );
    };
    let main_pid: NonZeroU64 = main_pid_arg
        .to_str()
        .ok_or_else(|| "MAIN_PID must be UTF-8".to_owned())?
        .parse()
        .map_err(err_display)?;
    let executor = GuestSandboxExecutorV1::connect(&PathBuf::from(exports_dir), main_pid)?;
    run_air_gapped_matrix_v1(
        Box::new(executor),
        &PathBuf::from(fixtures_root),
        &PathBuf::from(out_dir),
    )
}

/// Format a driver result to `stdout`/`stderr` and map it to a process exit code.
pub fn exit_status_v1(
    result: Result<AirGappedMatrixSummaryV1, String>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    match result {
        Ok(summary) => {
            drop(writeln!(
                stdout,
                "air_gapped_nia1={}\ttotal_nia1={}\tnir1={}",
                summary.air_gapped_nia1.len(),
                summary.total_nia1_count,
                summary.nir1_report_digest,
            ));
            ExitCode::SUCCESS
        }
        Err(error) => {
            drop(writeln!(stderr, "pos-ni-air-gapped-driver: {error}"));
            ExitCode::FAILURE
        }
    }
}
