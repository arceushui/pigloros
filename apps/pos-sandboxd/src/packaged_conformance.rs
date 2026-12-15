//! #444 packaged-closure conformance driver (feature `test-support`).
//!
//! Only the disposable QEMU TCG evidence guest runs it, through the
//! `pos-sandboxd-conformance` binary. [`run_mode`] runs the stager (`stage`)
//! when `stage` is the first argument: it stages the installation for the
//! composed provider runtime, holds it until its control input closes and
//! removes it. It runs the selector's side of one provider exchange
//! (`execute`) when that is the first argument. The `terminal-i13` mode
//! observes the inherited stdio of a separate stop-post fixture. Otherwise one run is one
//! case ([`run`]):
//!
//! 1. `ConformanceCase::stage` stages the signed test installation around
//!    one caller-built SIM1 DDI, its signer certificate and the exact bytes
//!    and arguments of the image's `/adapter`
//!    (`StagedInstallation::stage_image`, dev/test trust domain).
//! 2. [`activate`] admits that image through the production
//!    `ProviderImageSnapshot`, commits a planned attempt in the fixed
//!    registry, prepares its directory and calls the production
//!    [`activate_admitted_root`] against the packaged mountfsd and kernel.
//! 3. [`run`] then reports the outcome on one line, holds a mounted root
//!    until its control input closes, so the guest collector can record the
//!    live kernel state, releases it with the caller's [`Release`] (the
//!    production detach) and removes the attempt directory.
//!
//! The guest collector provisions the fixed runtime directories, records the
//! kernel state and passes everything to the host checker, which owns every
//! judgement. The I13 fixture creates its own transient test unit and does
//! not mint launch authority.

//! The recover-endpoints mode exercises the production selector cleanup
//! before the QEMU fixture restarts a provider that died under SIGKILL.

mod execute;
mod i13;
mod plugin;
mod stage;

use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::process::ExitCode;
use std::time::Duration;

use pos_reference::provider_admission::test_support::{StagedImage, StagedInstallation};
use pos_reference::provider_admission::{HeldImageAdmission, ProviderImageSnapshot};
use pos_reference::sandbox_provider_protocol::SandboxArchitecture;
use pos_reference::selector::{InstallationError, SelectorBoundaryError};

use crate::{
    activate_admitted_root, ImageActivationError, PlannedAttemptIntent, PreparedAttemptDirectory,
    SystemdAttemptRegistry, SystemdAttemptRegistryError, VerifiedRootMount,
};

/// The first argument that selects the stager mode (see `stage`).
const STAGE_MODE: &str = "stage";

/// The first argument that selects the execute mode (see `execute`).
const EXECUTE_MODE: &str = "execute";
/// The first argument that selects the describe mode (see `describe`).
const DESCRIBE_MODE: &str = "describe";
/// The first argument that selects production endpoint recovery.
const RECOVER_ENDPOINTS_MODE: &str = "recover-endpoints";
/// The first argument that stages the hosted plugin-conformance corpus.
const PLUGIN_STAGE_MODE: &str = "plugin-stage";
/// The first argument that verifies a hosted plugin-conformance CNR1 report.
const PLUGIN_VERIFY_REPORT_MODE: &str = "plugin-verify-report";

/// The most attempts of one concurrent run.
const MAX_ATTEMPTS: u8 = 8;

/// Whether `text` has only ASCII digits (no sign, no space) and no leading zero, which also
/// refuses zero itself. The empty text passes here and fails to parse.
fn is_canonical(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit()) && !text.starts_with('0')
}

/// The count of a concurrent run: a canonical 2 to [`MAX_ATTEMPTS`].
fn concurrent_attempts(count: &str) -> Option<u8> {
    is_canonical(count)
        .then(|| count.parse().ok())
        .flatten()
        .filter(|attempts| (2..=MAX_ATTEMPTS).contains(attempts))
}

/// The fixed nonzero `AttemptId` of every evidence case.
const ATTEMPT_ID: [u8; 16] = *b"pigloros-444-evd";

/// The absolute cleanup deadline a held root's detach gets after release.
const RELEASE_DEADLINE: Duration = Duration::from_mins(1);

/// The release of a held root from the attempt directory it is attached to.
pub type Release<'directory> =
    Pin<Box<dyn Future<Output = Result<(), ImageActivationError>> + Send + 'directory>>;

#[cfg(target_arch = "x86_64")]
const HOST_ARCHITECTURE: SandboxArchitecture = SandboxArchitecture::X86_64;
#[cfg(target_arch = "aarch64")]
const HOST_ARCHITECTURE: SandboxArchitecture = SandboxArchitecture::Aarch64;

/// Why a case could not reach activation, or its report could not be written.
#[derive(Debug, thiserror::Error)]
pub enum ConformanceError {
    /// The arguments are not `IMAGE CERTIFICATE_DER KEY_DESCRIPTION ADAPTER
    /// [ADAPTER_ARGUMENT...]`.
    #[error(
        "usage: pos-sandboxd-conformance IMAGE CERTIFICATE_DER KEY_DESCRIPTION ADAPTER \
         [ADAPTER_ARGUMENT...]"
    )]
    Usage,
    /// The stager's arguments are not `stage IMAGE CERTIFICATE_DER
    /// KEY_DESCRIPTION ADAPTER SPI1 KEY_FILE_NAME PROVIDER_BINARY
    /// EXPORT_DIRECTORY MEMORY_BYTES TASKS WATCHDOG_MS OUTPUT_BYTES WORK_BYTES
    /// [ADAPTER_ARGUMENT...]`, or a ceiling is not a canonical positive integer within the
    /// guest's fixed upper bound.
    #[error(
        "usage: pos-sandboxd-conformance stage IMAGE CERTIFICATE_DER KEY_DESCRIPTION ADAPTER \
         SPI1 KEY_FILE_NAME PROVIDER_BINARY EXPORT_DIRECTORY MEMORY_BYTES TASKS WATCHDOG_MS \
         OUTPUT_BYTES WORK_BYTES [--cpu-quota=PER_MILLION] \
         [--host-feature-failed|--revoked-reviewer-key=FILE] [ADAPTER_ARGUMENT...]"
    )]
    StageUsage,
    /// The execute arguments do not select a valid fixture and provider process.
    #[error(
        "usage: pos-sandboxd-conformance execute EXPORT_DIRECTORY MAIN_PID \
         [--cancel|--cancel-before-release|--cancel-running|--fail-input|--missing-host-feature|\
         --provider-death|--qualify|--revoke-running|--revoked-admission|--signal-adapter]"
    )]
    ExecuteUsage,
    /// The describe arguments are not an export directory and a provider process.
    #[error("usage: pos-sandboxd-conformance describe EXPORT_DIRECTORY MAIN_PID")]
    DescribeUsage,
    /// The endpoint-recovery mode has unexpected arguments.
    #[error("usage: pos-sandboxd-conformance recover-endpoints")]
    RecoverEndpointsUsage,
    /// The selector's side of the exchange could not be set up.
    #[error("the provider exchange could not be set up: {0}")]
    Execute(String),
    /// An input file, the control input or the report failed.
    #[error("conformance I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The test installation could not be staged around the image.
    #[error("staging the test installation failed: {0}")]
    Stage(String),
    /// The production endpoint recovery path refused stale provider endpoints.
    #[error("stale provider endpoint recovery failed: {0}")]
    RuntimeRecovery(#[from] SelectorBoundaryError),
    /// Production image admission refused the staged installation.
    #[error("provider image admission failed: {0}")]
    Admission(#[from] InstallationError),
    /// The fixed attempt registry refused the planned attempt.
    #[error("the attempt registry failed: {0}")]
    Registry(#[from] SystemdAttemptRegistryError),
}

/// One case's image, signer certificate, kernel key description, and the
/// adapter the image's `/adapter` holds, with its signed argument vector.
#[derive(Debug)]
struct ConformanceCase {
    image: Vec<u8>,
    certificate: Vec<u8>,
    key_description: String,
    adapter: Vec<u8>,
    adapter_arguments: Vec<String>,
}

impl ConformanceCase {
    /// Read `IMAGE CERTIFICATE_DER KEY_DESCRIPTION ADAPTER
    /// [ADAPTER_ARGUMENT...]`.
    ///
    /// # Errors
    /// Returns [`ConformanceError::Usage`] for fewer arguments or text
    /// arguments that are not UTF-8, and [`ConformanceError::Io`] when a
    /// file cannot be read.
    fn from_arguments(arguments: &[OsString]) -> Result<Self, ConformanceError> {
        let [image, certificate, description, adapter, adapter_arguments @ ..] = arguments else {
            return Err(ConformanceError::Usage);
        };
        // The text arguments first: a malformed one is a usage error before any I/O.
        let key_description = text(description)?;
        let adapter_arguments = adapter_arguments
            .iter()
            .map(text)
            .collect::<Result<_, _>>()?;
        Self::read(
            [image, certificate, adapter],
            key_description,
            adapter_arguments,
        )
    }

    /// Read the three files of a case whose text arguments are already text.
    fn read(
        [image, certificate, adapter]: [&OsString; 3],
        key_description: String,
        adapter_arguments: Vec<String>,
    ) -> Result<Self, ConformanceError> {
        Ok(Self {
            image: fs::read(image)?,
            certificate: fs::read(certificate)?,
            key_description,
            adapter: fs::read(adapter)?,
            adapter_arguments,
        })
    }

    /// Stage the signed test installation around this case's image, for the
    /// architecture this driver was built for.
    ///
    /// # Errors
    /// Returns [`ConformanceError::Stage`] when the image is not a three
    /// partition systemd-repart DDI, the fixed installation already exists,
    /// or the staged records are refused.
    fn stage(&self) -> Result<StagedInstallation, ConformanceError> {
        StagedInstallation::stage_image(&StagedImage {
            architecture: HOST_ARCHITECTURE,
            image: &self.image,
            certificate: &self.certificate,
            key_description: &self.key_description,
            executable: &self.adapter,
            arguments: &self.adapter_arguments,
        })
        .map_err(|error| ConformanceError::Stage(error.to_string()))
    }
}

/// The prepared attempt directory and the production activation outcome.
#[derive(Debug)]
pub struct ActivatedCase {
    /// The attempt directory the root was, or would have been, attached to.
    pub directory: PreparedAttemptDirectory,
    /// [`activate_admitted_root`]'s result for the staged image.
    pub outcome: Result<VerifiedRootMount, ImageActivationError>,
}

/// Admit the staged image, prepare one attempt and activate its root.
///
/// The fixed registry at `/run/pigloros/sandbox/registry` and its `attempts`
/// sibling must already exist, empty and private, as provider startup leaves
/// them. A refused activation is an outcome, not an error.
///
/// # Errors
/// Returns [`ConformanceError::Admission`] when production admission refuses
/// the staged installation, and [`ConformanceError::Registry`] when the
/// registry refuses the planned attempt or its directory.
pub async fn activate(staged: &StagedInstallation) -> Result<ActivatedCase, ConformanceError> {
    let snapshot = ProviderImageSnapshot::open(staged.request())?;
    let (admission, directory) = prepare(&snapshot)?;
    let outcome = activate_admitted_root(&admission, &directory).await;
    Ok(ActivatedCase { directory, outcome })
}

fn prepare(
    snapshot: &ProviderImageSnapshot,
) -> Result<(HeldImageAdmission<'_>, PreparedAttemptDirectory), ConformanceError> {
    snapshot
        .admit_held_image()
        .map_err(ConformanceError::Admission)
        .and_then(|admission| {
            SystemdAttemptRegistry::open()
                .and_then(|registry| {
                    PlannedAttemptIntent::new(
                        ATTEMPT_ID,
                        snapshot.image().manifest().manifest_digest,
                    )
                    .and_then(|intent| registry.commit_planned(&intent))
                })
                .and_then(|committed| committed.prepare_directory(&admission))
                .map(|directory| (admission, directory))
                .map_err(ConformanceError::Registry)
        })
}

/// One command-line argument as text.
fn text(argument: &OsString) -> Result<String, ConformanceError> {
    argument
        .to_str()
        .map(str::to_owned)
        .ok_or(ConformanceError::Usage)
}

/// The tokio runtime the driver runs on: one thread, with I/O and timers.
///
/// # Errors
/// Returns [`ConformanceError::Io`] when the runtime cannot be built.
pub fn runtime() -> Result<tokio::runtime::Runtime, ConformanceError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ConformanceError::Io)
}

/// The production report text of a mounted root: its mount ID and attempt
/// root path, for [`run`]'s `describe`.
#[must_use]
pub fn describe(mount: &VerifiedRootMount) -> String {
    format!("{}\t{}", mount.mount_id(), mount.root_directory().as_str())
}

/// The production detach of a held root, under a one-minute deadline from
/// now, for [`run`]'s `release`.
#[must_use]
pub fn release(mount: VerifiedRootMount, directory: &PreparedAttemptDirectory) -> Release<'_> {
    Box::pin(async move {
        mount
            .detach(directory, tokio::time::Instant::now() + RELEASE_DEADLINE)
            .await
            .map(drop)
    })
}

/// Run one case from `IMAGE CERTIFICATE_DER KEY_DESCRIPTION ADAPTER
/// [ADAPTER_ARGUMENT...]`.
///
/// Its report lines are, in order: the activation (`mounted` with
/// `describe`'s text, or `refused` with the error), the release (`detached`,
/// `failed` or `none`) and the attempt directory's removal. A mounted root is
/// held until `control` reaches end of input and then released by `release`.
///
/// # Errors
/// Returns the first [`ConformanceError`] that keeps the case from reaching
/// activation, or from reading `control` and writing `report`.
pub async fn run<Describe, Detach>(
    arguments: Vec<OsString>,
    control: impl Read + Send,
    report: &mut (impl Write + Send),
    describe: Describe,
    release: Detach,
) -> Result<(), ConformanceError>
where
    Describe: FnOnce(&VerifiedRootMount) -> String + Send,
    Detach: for<'directory> FnOnce(
            VerifiedRootMount,
            &'directory PreparedAttemptDirectory,
        ) -> Release<'directory>
        + Send,
{
    let case = ConformanceCase::from_arguments(&arguments)?;
    let staged = case.stage()?;
    let ActivatedCase { directory, outcome } = activate(&staged).await?;
    exercise(outcome, describe, release, &directory, control, report).await?;
    report_line(report, &removal_line(&directory.remove_unmounted()))
}

/// Run the stager when `arguments` start with `stage`, the execute mode when
/// they start with `execute`, the describe mode with `describe`, and one case
/// (see [`run`]) otherwise.
///
/// The stager (the `stage` module) stages the installation for a composed
/// provider runtime and holds it until `control` ends. The execute mode (the
/// `execute` module) is the selector's side of one exchange with that
/// runtime. The describe mode (the `execute::describe` module) asks that
/// runtime for its first describe and writes the SDY1 and SPM1 bytes.
///
/// # Errors
/// As [`run`], or the selected mode's.
pub async fn run_mode<Describe, Detach>(
    arguments: Vec<OsString>,
    control: impl Read + Send,
    report: &mut (impl Write + Send),
    describe: Describe,
    release: Detach,
) -> Result<(), ConformanceError>
where
    Describe: FnOnce(&VerifiedRootMount) -> String + Send,
    Detach: for<'directory> FnOnce(
            VerifiedRootMount,
            &'directory PreparedAttemptDirectory,
        ) -> Release<'directory>
        + Send,
{
    if let Some(mode) = Mode::select(&arguments) {
        return mode.run(&arguments[1..], control, report).await;
    }
    run(arguments, control, report, describe, release).await
}

/// A mode that [`run_mode`] runs instead of a case, chosen by the first
/// argument.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Synchronous(SynchronousMode),
    TerminalI13,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SynchronousMode {
    Stage,
    Execute,
    Describe,
    RecoverEndpoints,
    PluginStage,
    PluginVerifyReport,
}

impl Mode {
    /// The mode `arguments` start with, if any.
    fn select(arguments: &[OsString]) -> Option<Self> {
        let name = arguments.first()?.to_str()?;
        [
            (STAGE_MODE, Self::Synchronous(SynchronousMode::Stage)),
            (EXECUTE_MODE, Self::Synchronous(SynchronousMode::Execute)),
            (DESCRIBE_MODE, Self::Synchronous(SynchronousMode::Describe)),
            (
                RECOVER_ENDPOINTS_MODE,
                Self::Synchronous(SynchronousMode::RecoverEndpoints),
            ),
            (
                PLUGIN_STAGE_MODE,
                Self::Synchronous(SynchronousMode::PluginStage),
            ),
            (
                PLUGIN_VERIFY_REPORT_MODE,
                Self::Synchronous(SynchronousMode::PluginVerifyReport),
            ),
            ("terminal-i13", Self::TerminalI13),
        ]
        .into_iter()
        .find_map(|(flag, mode)| (name == flag).then_some(mode))
    }

    /// Run the mode with the arguments after its name.
    async fn run(
        self,
        arguments: &[OsString],
        control: impl Read + Send,
        report: &mut (impl Write + Send),
    ) -> Result<(), ConformanceError> {
        match self {
            Self::Synchronous(mode) => mode.run(arguments, control, report),
            Self::TerminalI13 => i13::run(arguments, report).await,
        }
    }
}

impl SynchronousMode {
    fn run(
        self,
        arguments: &[OsString],
        control: impl Read,
        report: &mut impl Write,
    ) -> Result<(), ConformanceError> {
        dispatch_synchronous_mode(self, arguments, control, report)
    }
}

fn dispatch_synchronous_mode(
    mode: SynchronousMode,
    arguments: &[OsString],
    control: impl Read,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    match mode {
        SynchronousMode::Stage => stage::run_stage(arguments, control, report),
        SynchronousMode::Execute => execute::run_execute(arguments, report),
        SynchronousMode::Describe => execute::run_describe(arguments, report),
        SynchronousMode::RecoverEndpoints => recover_endpoints(arguments),
        SynchronousMode::PluginStage => plugin::run_plugin_stage(arguments, control, report),
        SynchronousMode::PluginVerifyReport => plugin::run_plugin_verify_report(arguments, report),
    }
}

fn recover_endpoints(arguments: &[OsString]) -> Result<(), ConformanceError> {
    if arguments.is_empty() {
        pos_reference::root_selector::test_support::remove_stale_provider_endpoints()
            .map_err(ConformanceError::from)
    } else {
        Err(ConformanceError::RecoverEndpointsUsage)
    }
}

/// Report one activation outcome, hold a mounted root until `control`
/// reaches end of input, then release it from `held` and report the release.
///
/// A refused activation is reported, waits for `control` the same way and
/// is reported as having nothing to release.
async fn exercise<Root, Held, Describe, Detach>(
    outcome: Result<Root, ImageActivationError>,
    describe: Describe,
    release: Detach,
    held: &Held,
    control: impl Read + Send,
    report: &mut (impl Write + Send),
) -> Result<(), ConformanceError>
where
    Root: Send,
    Held: Sync,
    Describe: FnOnce(&Root) -> String + Send,
    Detach: for<'held> FnOnce(Root, &'held Held) -> Release<'held> + Send,
{
    let activation = outcome.as_ref().map_or_else(
        |error| format!("activation\trefused\t{error:?}"),
        |root| format!("activation\tmounted\t{}", describe(root)),
    );
    report_line(report, &activation)?;
    hold(control)?;
    let released = match outcome {
        Ok(root) => Some(release(root, held).await),
        Err(_) => None,
    };
    report_line(report, &release_line(released))
}

/// Read `control` to its end: the collector closes it once it has recorded
/// the held root.
fn hold(mut control: impl Read) -> Result<(), ConformanceError> {
    io::copy(&mut control, &mut io::sink())
        .map(|_| ())
        .map_err(ConformanceError::Io)
}

fn release_line(released: Option<Result<(), ImageActivationError>>) -> String {
    match released {
        None => "release\tnone".to_owned(),
        Some(Ok(())) => "release\tdetached".to_owned(),
        Some(Err(error)) => format!("release\tfailed\t{error:?}"),
    }
}

/// The report line for the attempt directory's removal.
fn removal_line(removed: &Result<(), SystemdAttemptRegistryError>) -> String {
    removed.as_ref().map_or_else(
        |error| format!("removal\tfailed\t{error:?}"),
        |()| "removal\tremoved".to_owned(),
    )
}

/// Write one report line and flush it, so the collector sees it at once.
fn report_line(report: &mut impl Write, line: &str) -> Result<(), ConformanceError> {
    writeln!(report, "{line}")
        .and_then(|()| report.flush())
        .map_err(ConformanceError::Io)
}

/// The process exit status for a run, reporting an error on `diagnostics`.
#[must_use]
pub fn exit_status(result: Result<(), ConformanceError>, diagnostics: &mut impl Write) -> ExitCode {
    result.map_or_else(
        |error| {
            drop(writeln!(diagnostics, "pos-sandboxd-conformance: {error}"));
            ExitCode::FAILURE
        },
        |()| ExitCode::SUCCESS,
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
