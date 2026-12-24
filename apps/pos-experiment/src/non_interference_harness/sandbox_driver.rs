//! In-guest Sandbox Provider driver for Air-Gapped non-interference execution.
//!
//! Connects to the staged `pos-sandboxd` provider runtime via
//! [`GuestProviderClient`], executes every mode-A case of the twelve canonical
//! rows and four variants inside confined Air-Gapped attempts using
//! independently verifiable slotted `EVR1`/`SPX1`/`EAI1` requests, publishes
//! all 48 verifier-accepted `NIA1` artifacts, combines them with the 144
//! existing L/R/F `NIA1` artifacts to build and host-sign `NIR1`, verifies the
//! `NIR1` with the independent `pos_reference` verifier, and publishes it at
//! its content address.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::num::NonZeroU64;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pos_conformance::{
    ExecutionModeV1, NonInterferenceExecutionArtifactV1, NonInterferenceVariantV1,
    NON_INTERFERENCE_FIXTURE_IDS_V1,
};
use pos_reference::evaluator_protocol::EvaluationRequest;
use pos_reference::provider_admission::test_support::{
    StagedImage, StagedInstallation, StagedLimits, StagedProvider,
};
use pos_reference::provider_transport::guest::{
    build_ordinal_guest_attempt, CompletedAirGappedOutput, GuestExchange, GuestExecuteJob,
    GuestExecution, GuestInstantClock, GuestProviderClient,
};
use pos_reference::selector::installation::authority::{
    AdmittedSelectorProvider, AuthenticatedSelectorBootstrap,
};
use pos_reference::selector::installation::InstalledSelectorState;
use pos_reference::selector_test_support::air_gapped_corpus_with_payloads;
use pos_reference::{
    verify_non_interference_execution_artifact_v1, verify_non_interference_report_v1,
};
use serde::Serialize;

use super::air_gapped::{air_gapped_slot_for_request_v1, nlq1_for_slot_v1};
use super::fixture_evidence::non_interference_fixture_executor_key_v1;
use super::local_process::{decode_request, encode};
use super::{
    build_non_interference_report_v1, hex, non_interference_air_gapped_fixture_v1,
    publish_non_interference_execution_v1, publish_non_interference_report_v1,
    NonInterferenceAirGappedRunnerV1, NonInterferenceHarnessV1, NonInterferenceNonExecutedCauseV1,
    NonInterferenceRunOutcomeV1, NonInterferenceSandboxAttemptOutputV1,
    NonInterferenceSandboxExecutorV1, NonInterferenceSignedExecutionV1,
    NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1,
};

const EXECUTE_WINDOW: Duration = Duration::from_mins(2);
const NI_SLOT_COUNT: u8 = 144;

/// The number of Air-Gapped cases the driver runs at once.
///
/// Each worker has its own executor. The hosted guest has four virtual CPUs;
/// with four workers the longest exchange came within 30% of its watchdog.
pub const AIR_GAPPED_WORKERS_V1: usize = 3;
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

/// Convert a verified [`CompletedAirGappedOutput`] into a
/// [`NonInterferenceSandboxAttemptOutputV1`].
#[must_use]
pub fn attempt_output_from_completed_v1(
    output: CompletedAirGappedOutput,
) -> NonInterferenceSandboxAttemptOutputV1 {
    NonInterferenceSandboxAttemptOutputV1 {
        stdout: output.stdout,
        receipt_digest: output.receipt_digest,
        attempt_record_digest: output.agr1_digest,
        kernel_audited: true,
        network_denied: true,
        unexpected_network_accesses: 0,
    }
}

/// Extract verified stdout and kernel-audited evidence from a [`GuestExecution`].
///
/// # Errors
/// Returns [`NonInterferenceNonExecutedCauseV1::Unavailable`] when verified
/// stdout is missing or the signed records fail validation.
pub fn extract_attempt_output_v1(
    execution: &mut GuestExecution,
) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
    execution
        .completed_air_gapped_output()
        .map(attempt_output_from_completed_v1)
        .map_err(|_| NonInterferenceNonExecutedCauseV1::Unavailable)
}

/// Sandbox Provider executor backed by an authenticated [`GuestExchange`].
#[derive(Debug)]
pub struct GuestSandboxExecutorV1<E = GuestProviderClient> {
    admitted: AdmittedSelectorProvider,
    exchange: E,
    evaluation: EvaluationRequest,
    now_secs: u64,
}

impl<E> GuestSandboxExecutorV1<E> {
    /// Connect using caller-supplied admission, exchange binding, and clock.
    ///
    /// # Errors
    /// Returns a diagnostic string when staging files, admission, or binding
    /// fails.
    pub fn connect_with(
        exports_dir: &Path,
        main_pid: NonZeroU64,
        admit: impl FnOnce() -> Result<AdmittedSelectorProvider, String>,
        bind: impl FnOnce(&AdmittedSelectorProvider, NonZeroU64) -> Result<E, String>,
        now_secs: u64,
    ) -> Result<Self, String> {
        let evaluation_bytes = fs::read(exports_dir.join("evaluation")).map_err(err_display)?;
        let evaluation =
            EvaluationRequest::from_canonical_cbor(&evaluation_bytes).map_err(err_debug)?;
        let admitted = admit()?;
        let exchange = bind(&admitted, main_pid)?;
        Ok(Self {
            admitted,
            exchange,
            evaluation,
            now_secs,
        })
    }
}

impl GuestSandboxExecutorV1<GuestProviderClient> {
    /// Connect to the staged `pos-sandboxd` provider runtime process `main_pid`
    /// using the `evaluation` template exported in `exports_dir`.
    ///
    /// # Errors
    /// Returns a diagnostic string when staging files, admission, or socket
    /// binding fails.
    pub fn connect(exports_dir: &Path, main_pid: NonZeroU64) -> Result<Self, String> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        Self::connect_with(
            exports_dir,
            main_pid,
            admit_fixed_provider,
            bind_provider_socket,
            now_secs,
        )
    }
}

fn admit_fixed_provider() -> Result<AdmittedSelectorProvider, String> {
    InstalledSelectorState::open()
        .and_then(InstalledSelectorState::authenticate_bootstrap)
        .and_then(AuthenticatedSelectorBootstrap::admit_provider)
        .map_err(err_debug)
}

/// Bind a [`GuestProviderClient`] to `admitted`'s root-owned execute socket.
///
/// # Errors
/// Returns a diagnostic string when socket or process verification fails.
pub fn bind_provider_socket(
    admitted: &AdmittedSelectorProvider,
    main_pid: NonZeroU64,
) -> Result<GuestProviderClient, String> {
    GuestProviderClient::for_admitted_provider(admitted, main_pid).map_err(err_debug)
}

impl<E: GuestExchange + fmt::Debug> NonInterferenceSandboxExecutorV1 for GuestSandboxExecutorV1<E> {
    fn execute_attempt(
        &mut self,
        request_bytes: &[u8],
    ) -> Result<NonInterferenceSandboxAttemptOutputV1, NonInterferenceNonExecutedCauseV1> {
        let request = decode_request(request_bytes)?;
        let slot = air_gapped_slot_for_request_v1(&request)?;
        let ordinal = u16::from(slot);
        let attempt =
            build_ordinal_guest_attempt(&self.admitted, &self.evaluation, ordinal, self.now_secs)
                .map_err(|err| {
                    drop(writeln!(
                        std::io::stderr().lock(),
                        "pos-ni-air-gapped-driver: ordinal {ordinal} build_ordinal_guest_attempt failed: {err:?}",
                    ));
                    NonInterferenceNonExecutedCauseV1::Unavailable
                })?;
        let job = GuestExecuteJob {
            evaluation: &self.evaluation,
            spx1: &attempt.spx1,
        };
        let mut cursor = Cursor::new(&attempt.input);
        let mut execution = self
            .exchange
            .execute_when_open(
                self.admitted.provider(),
                &attempt.commitment,
                &job,
                &mut cursor,
                &GuestInstantClock::start(),
                EXECUTE_WINDOW,
            )
            .map_err(|err| {
                drop(writeln!(
                    std::io::stderr().lock(),
                    "pos-ni-air-gapped-driver: ordinal {ordinal} execute_when_open failed: {err:?}",
                ));
                NonInterferenceNonExecutedCauseV1::Unavailable
            })?;
        extract_attempt_output_v1(&mut execution).inspect_err(|_| {
            drop(writeln!(
                std::io::stderr().lock(),
                "pos-ni-air-gapped-driver: ordinal {ordinal} evidence rejected: {:?}",
                execution.report(),
            ));
        })
    }
}

/// Execute all 48 Air-Gapped non-interference cases and publish `NIA1` and `NIR1`.
///
/// Runs one case per executor at a time. Once every case ended, publishes the
/// 48 verified mode-A `NIA1` artifacts under `out_dir` in matrix order, combines
/// them with the 144 existing L/R/F `NIA1` artifacts from `fixtures_root` to
/// build and verify `NIR1`, and writes `summary.json`.
///
/// # Errors
/// Returns a diagnostic message on any execution, verification, or I/O failure.
pub fn run_air_gapped_matrix_v1<E: NonInterferenceSandboxExecutorV1 + Send + 'static>(
    executors: Vec<E>,
    fixtures_root: &Path,
    out_dir: &Path,
) -> Result<AirGappedMatrixSummaryV1, String> {
    let key = non_interference_fixture_executor_key_v1();
    let public = key.public_key();
    let mut all_artifacts = load_existing_non_air_gapped_nia1(fixtures_root, &public)?;
    let mut air_gapped_nia1 = BTreeMap::new();

    let cases: Vec<(&str, NonInterferenceVariantV1)> = NON_INTERFERENCE_FIXTURE_IDS_V1
        .iter()
        .flat_map(|row| VARIANTS.map(|variant| (*row, variant)))
        .collect();
    let executions = execute_cases(executors, &cases);
    for (&(row, variant), slot) in cases.iter().zip(&executions) {
        let execution = slot
            .get()
            .ok_or_else(|| format!("case {row} {variant:?} did not execute"))?;
        let bytes = execution.canonical_bytes().to_vec();
        let address = verify_non_interference_execution_artifact_v1(&bytes, &[public])
            .map_err(err_display)
            .and_then(|address| {
                publish_non_interference_execution_v1(out_dir, execution)
                    .map(|_| address)
                    .map_err(err_display)
            })?;
        air_gapped_nia1.insert(
            format!("{row}-{}-A", variant_letter(variant)),
            hex(&address),
        );
        all_artifacts.push(bytes);
    }

    let signer = non_interference_fixture_executor_key_v1();
    let report = build_non_interference_report_v1(&all_artifacts, &[public], &signer)
        .map_err(err_display)?;
    let (report_digest, nir1_all_equal) = publish_non_interference_report_v1(out_dir, &report)
        .map_err(err_display)
        .and_then(|(published_nir1, report_digest)| {
            fs::read(&published_nir1)
                .map_err(err_display)
                .and_then(|nir1_bytes| {
                    verify_non_interference_report_v1(
                        &nir1_bytes,
                        &public,
                        &[public],
                        &all_artifacts,
                    )
                    .map_err(err_display)
                })
                .map(|all_equal| (report_digest, all_equal))
        })?;
    let summary = AirGappedMatrixSummaryV1 {
        air_gapped_nia1,
        total_nia1_count: all_artifacts.len(),
        nir1_report_digest: hex(&report_digest),
        nir1_all_equal,
    };
    serde_json::to_vec_pretty(&summary)
        .map_err(err_display)
        .and_then(|json| fs::write(out_dir.join("summary.json"), json).map_err(err_display))?;
    Ok(summary)
}

/// Run `cases` on one thread per executor and return each signed execution at
/// its case's index.
///
/// Workers claim cases in order and claim no more once a case did not execute,
/// so every case before the first empty slot has executed.
fn execute_cases<E: NonInterferenceSandboxExecutorV1 + Send + 'static>(
    executors: Vec<E>,
    cases: &[(&str, NonInterferenceVariantV1)],
) -> Vec<OnceLock<NonInterferenceSignedExecutionV1>> {
    let executions: Vec<_> = cases.iter().map(|_| OnceLock::new()).collect();
    let next = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for executor in executors {
            scope.spawn(|| execute_claimed_cases(executor, cases, &executions, &next, &stopped));
        }
    });
    executions
}

fn execute_claimed_cases<E: NonInterferenceSandboxExecutorV1 + 'static>(
    executor: E,
    cases: &[(&str, NonInterferenceVariantV1)],
    executions: &[OnceLock<NonInterferenceSignedExecutionV1>],
    next: &AtomicUsize,
    stopped: &AtomicBool,
) {
    let key = non_interference_fixture_executor_key_v1();
    let public = key.public_key();
    let mut harness = NonInterferenceHarnessV1::new(key, vec![public]).with_air_gapped_runner(
        NonInterferenceAirGappedRunnerV1::with_sandbox_executor(Box::new(executor)),
    );
    while !stopped.load(Ordering::SeqCst) {
        let index = next.fetch_add(1, Ordering::SeqCst);
        let Some((&(row, variant), slot)) = cases.get(index).zip(executions.get(index)) else {
            break;
        };
        // A panic leaves the case without an execution; the harness it may have
        // left half-updated runs nothing more, because this stops the matrix.
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            non_interference_air_gapped_fixture_v1(row, variant)
                .ok()
                .map(|fixture| harness.execute_case(&fixture))
        }));
        match outcome.ok().flatten() {
            Some(NonInterferenceRunOutcomeV1::Executed(execution)) => {
                drop(slot.set(*execution));
            }
            _ => stopped.store(true, Ordering::SeqCst),
        }
    }
}

fn load_existing_non_air_gapped_nia1(
    fixtures_root: &Path,
    public: &[u8; 32],
) -> Result<Vec<Vec<u8>>, String> {
    let dir = fixtures_root.join(NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1);
    let mut artifacts = Vec::new();
    for entry in fs::read_dir(&dir).map_err(err_display)? {
        let bytes = entry
            .and_then(|item| fs::read(item.path()))
            .map_err(err_display)?;
        let parsed = verify_non_interference_execution_artifact_v1(&bytes, &[*public])
            .map_err(err_display)
            .and_then(|_| {
                NonInterferenceExecutionArtifactV1::from_canonical_cbor(&bytes).map_err(err_display)
            })?;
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
    run_driver_cli_with_v1(arguments, GuestSandboxExecutorV1::connect)
}

/// CLI entrypoint parameterized by the Sandbox Provider connector.
///
/// # Errors
/// Returns a diagnostic message on invalid arguments, connection failure, or
/// matrix execution failure.
pub fn run_driver_cli_with_v1<E: NonInterferenceSandboxExecutorV1 + Send + 'static>(
    arguments: &[OsString],
    mut connect: impl FnMut(&Path, NonZeroU64) -> Result<E, String>,
) -> Result<AirGappedMatrixSummaryV1, String> {
    let [exports_dir, main_pid_arg, fixtures_root, out_dir] = arguments else {
        return Err(
            "usage: pos-ni-air-gapped-driver EXPORTS_DIR MAIN_PID FIXTURES_ROOT OUT_DIR".to_owned(),
        );
    };
    let main_pid: NonZeroU64 = utf8_arg(main_pid_arg)?.parse().map_err(err_display)?;
    let exports_dir = PathBuf::from(exports_dir);
    let executors = (0..AIR_GAPPED_WORKERS_V1)
        .map(|_| connect(&exports_dir, main_pid))
        .collect::<Result<Vec<_>, _>>()?;
    run_air_gapped_matrix_v1(
        executors,
        &PathBuf::from(fixtures_root),
        &PathBuf::from(out_dir),
    )
}

fn utf8_arg(argument: &OsString) -> Result<&str, String> {
    argument
        .to_str()
        .ok_or_else(|| "CLI argument must be UTF-8".to_owned())
}

fn read_files<const N: usize>(paths: [&OsString; N]) -> Result<[Vec<u8>; N], String> {
    let mut files = [(); N].map(|()| Vec::new());
    for (file, path) in files.iter_mut().zip(paths) {
        *file = fs::read(path).map_err(err_display)?;
    }
    Ok(files)
}

/// The Air-Gapped attempt's file-size ceiling (ELM1 6), in bytes.
///
/// A G-OPS row's subject launches a community Plugin worker and sets the
/// worker's `RLIMIT_FSIZE`, as both soft and hard limit, to the supervisor's
/// ceiling for the G-OPS budget. The unprivileged adapter cannot raise the hard
/// limit it inherits from the attempt, so the attempt's ceiling is exactly the
/// worker's, taken from the supervisor itself.
pub const AIR_GAPPED_FILE_SIZE_BYTES_V1: u64 =
    pos_plugin_supervisor::WorkerResourceCeilingsV1::for_invocation(
        &super::g_ops::G_OPS_BUDGET_V1,
        super::g_ops::G_OPS_SUBJECT_WATCHDOG_V1,
    )
    .file_size_bytes;

/// Build the 144 canonical Air-Gapped `NLQ1` payloads (12 rows × 4 variants ×
/// 3 members) and the matching Air-Gapped `StagedLimits` for guest execution.
///
/// # Errors
/// Returns a diagnostic message if any canonical payload fails to encode.
pub fn air_gapped_corpus_payloads_v1() -> Result<(StagedLimits, Vec<Vec<u8>>), String> {
    let mut limits =
        StagedLimits::probing(256 * 1024 * 1024, 64, 57_000, 1024 * 1024, 16 * 1024 * 1024);
    limits.broker[3] = 1_000_000;
    limits.launch[3] = 1_000_000;
    limits.broker[6] = AIR_GAPPED_FILE_SIZE_BYTES_V1;
    limits.launch[6] = AIR_GAPPED_FILE_SIZE_BYTES_V1;
    limits.broker[16] = 57_000;
    limits.launch[16] = 57_000;
    limits.watchdog_ms = 57_000;
    (0..NI_SLOT_COUNT)
        .map(|slot| nlq1_for_slot_v1(slot).and_then(|nlq1| encode(&nlq1)))
        .collect::<Result<Vec<_>, _>>()
        .map(|payloads| (limits, payloads))
        .map_err(err_debug)
}

/// The Air-Gapped `StagedLimits` with the installed 144-case corpus.
fn air_gapped_corpus_v1(
) -> Result<(StagedLimits, pos_reference::selector_test_support::Corpus), String> {
    air_gapped_corpus_payloads_v1().and_then(|(limits, payloads)| {
        air_gapped_corpus_with_payloads(limits.watchdog_ms, limits.budget, &payloads)
            .map(|corpus| (limits, corpus))
            .map_err(err_display)
    })
}

/// Stage the 144-case Air-Gapped non-interference corpus, export `evaluation`
/// into `EXPORTS_DIR`, emit `staged\t<provider_exe>\n`, and hold until
/// `control` reaches EOF.
///
/// Arguments: `IMAGE CERT_DER KEY_DESC ADAPTER SPI1 KEY_FILE PROVIDER_BIN EXPORTS_DIR`.
///
/// # Errors
/// Returns a diagnostic message on invalid arguments, staging, or I/O failure.
pub fn run_stage_cli_with_v1<G>(
    arguments: &[OsString],
    mut control: impl Read,
    report: &mut impl Write,
    stage: impl FnOnce(
        &StagedProvider<'_>,
        &StagedLimits,
        &pos_reference::selector_test_support::Corpus,
    ) -> Result<(G, EvaluationRequest), String>,
    provider_executable: impl FnOnce(&G) -> &Path,
) -> Result<(), String> {
    let [image, cert, key_desc, adapter, spi1, key_file, provider_bin, exports_dir] = arguments
    else {
        return Err(
            "usage: pos-ni-air-gapped-driver stage IMAGE CERT_DER KEY_DESC ADAPTER SPI1 KEY_FILE PROVIDER_BIN EXPORTS_DIR"
                .to_owned(),
        );
    };
    let (key_description, key_file_name) = utf8_arg(key_desc)
        .and_then(|description| utf8_arg(key_file).map(|file_name| (description, file_name)))?;
    let ([image_bytes, cert_bytes, adapter_bytes, spi1_bytes], (limits, corpus)) =
        read_files([image, cert, adapter, spi1])
            .and_then(|files| air_gapped_corpus_v1().map(|staged| (files, staged)))?;
    let provider = StagedProvider {
        image: StagedImage {
            architecture: pos_reference::sandbox_provider_protocol::SandboxArchitecture::X86_64,
            image: &image_bytes,
            certificate: &cert_bytes,
            key_description,
            executable: &adapter_bytes,
            arguments: &[],
        },
        binary: Path::new(provider_bin),
        installation: &spi1_bytes,
        key_file_name,
    };
    let (guard, evaluation) = stage(&provider, &limits, &corpus)?;
    let provider_exe = provider_executable(&guard);
    evaluation
        .to_canonical_cbor()
        .map_err(err_debug)
        .and_then(|eval_bytes| {
            fs::write(Path::new(exports_dir).join("evaluation"), eval_bytes)
                .and_then(|()| writeln!(report, "staged\t{}", provider_exe.display()))
                .and_then(|()| report.flush())
                .and_then(|()| {
                    let mut drain = Vec::new();
                    control.read_to_end(&mut drain).map(|_| ())
                })
                .map_err(err_display)
        })?;
    drop(guard);
    Ok(())
}

/// Top-level CLI entrypoint of `pos-ni-air-gapped-driver`: `stage ...` stages
/// the 144-case corpus through the Sandbox Provider test installer, anything
/// else runs the Air-Gapped matrix.
pub fn run_driver_main_v1(
    arguments: &[OsString],
    control: impl Read,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    run_driver_main_with_v1(
        arguments,
        control,
        stdout,
        stderr,
        |provider, limits, corpus| {
            StagedInstallation::stage_provider_corpus(provider, limits, corpus, 1)
                .map_err(err_display)
        },
        StagedInstallation::provider_executable,
    )
}

/// [`run_driver_main_v1`] with the staging step as a parameter.
pub fn run_driver_main_with_v1<G>(
    arguments: &[OsString],
    control: impl Read,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    stage: impl FnOnce(
        &StagedProvider<'_>,
        &StagedLimits,
        &pos_reference::selector_test_support::Corpus,
    ) -> Result<(G, EvaluationRequest), String>,
    provider_executable: impl FnOnce(&G) -> &Path,
) -> ExitCode {
    if let Some((first, rest)) = arguments.split_first() {
        if first == "stage" {
            return match run_stage_cli_with_v1(rest, control, stdout, stage, provider_executable) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    drop(writeln!(stderr, "pos-ni-air-gapped-driver: {error}"));
                    ExitCode::FAILURE
                }
            };
        }
    }
    exit_status_v1(run_driver_cli_v1(arguments), stdout, stderr)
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
