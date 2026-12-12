//! The stager mode of the #444 evidence driver (feature `test-support`).
//!
//! `pos-sandboxd-conformance stage IMAGE CERTIFICATE_DER KEY_DESCRIPTION
//! ADAPTER SPI1 KEY_FILE_NAME PROVIDER_BINARY EXPORT_DIRECTORY MEMORY_BYTES
//! TASKS WATCHDOG_MS OUTPUT_BYTES WORK_BYTES [--cpu-quota=PER_MILLION] [--concurrent=ATTEMPTS]
//! [ADAPTER_ARGUMENT...]` stages
//! the signed test installation around the caller's image, adapter and
//! provider binary ([`StagedInstallation::stage_provider_execution_limited`])
//! with the five ceilings the caller gives as the attempt's limits, so that
//! the composed `provider-runtime` can run as the staged binary. It writes the
//! selector's side of the staged execution into the existing
//! `EXPORT_DIRECTORY`, one new
//! private file each: the SPX1 request, the EVR1 evaluation and the EAI1
//! input, which the `execute` mode reads. With `--concurrent=ATTEMPTS` (2 to 8) the one installation
//! serves that many distinct attempts, and each attempt's three files are written to its own
//! directory `attempt-1` to `attempt-ATTEMPTS` of the export directory instead; the exchange
//! deadline is then twice the single attempt's, because every attempt mounts its image at once.
//! Its report is one line, `staged`
//! and the installed provider executable's path. It then holds the
//! installation until its control input closes, and removes it again.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use pos_reference::provider_admission::test_support::{
    ProviderDefect, StagedImage, StagedInstallation, StagedLimits, StagedProvider,
};

use super::execute::{ATTEMPT_DIRECTORY, EVALUATION_FILE, INPUT_FILE, SPX1_FILE};
use super::{
    concurrent_attempts, hold, is_canonical, report_line, ConformanceError, HOST_ARCHITECTURE,
};

/// ELM1 limit 3, `CpuQuotaPerMillion`: one whole CPU. The default fixture's 2000 (0.2 %) throttles
/// the unit's own namespace and mount setup so far under TCG that systemd's start timeout expires.
const CPU_LIMIT: usize = 3;
/// ELM1 limit 6, `LimitFSIZE`: 16 MiB, in place of the default fixture's 2000 bytes.
const FILE_SIZE_LIMIT: usize = 6;
/// ELM1 limit 16, the control and transfer window used by the staged guest.
const TRANSFER_WINDOW_LIMIT: usize = 16;
/// TCG can take longer than the default fixture's two seconds to verify input.
const GUEST_TRANSFER_WINDOW_MS: u64 = 5_000;

/// The most each ceiling may be: 128 MiB of memory, 256 tasks, a 57.999 s attempt watchdog, 1 MiB of
/// output and a 16 MiB work area. They are fixed upper bounds of the guest, not derived from the
/// suite's manifest ceilings (`pos-conformance` `provider_case_manifest`), which the guest
/// passes unchanged and which are each within them.
const GUEST_BOUNDS: [u64; 5] = [
    128 * 1024 * 1024,
    256,
    57_999,
    1024 * 1024,
    16 * 1024 * 1024,
];

/// The limits of the attempt that the guest runs for the five `ceilings` (memory, tasks, attempt
/// watchdog in ms, output, work area), with the given CPU quota and 16 MiB files, and the case's exchange
/// deadline of `StagedLimits::EXCHANGE_MS`, doubled when `attempts` run at once. The default
/// fixture's tiny limits (2000 bytes, 0.2 % of a CPU) kill or stall any real attempt.
const fn guest_limits(ceilings: [u64; 5], cpu_quota: u64, attempts: u8) -> StagedLimits {
    let [memory, tasks, watchdog, output, work] = ceilings;
    let mut limits = StagedLimits::probing(memory, tasks, watchdog, output, work);
    limits.broker[CPU_LIMIT] = cpu_quota;
    limits.launch[CPU_LIMIT] = cpu_quota;
    limits.broker[FILE_SIZE_LIMIT] = 16 * 1024 * 1024;
    limits.launch[FILE_SIZE_LIMIT] = 16 * 1024 * 1024;
    limits.broker[TRANSFER_WINDOW_LIMIT] = GUEST_TRANSFER_WINDOW_MS;
    limits.launch[TRANSFER_WINDOW_LIMIT] = GUEST_TRANSFER_WINDOW_MS;
    limits.watchdog_ms = StagedLimits::EXCHANGE_MS * (1 + (attempts > 1) as u64);
    limits
}

/// The limits at the most the guest stages.
#[cfg(test)]
const GUEST_LIMITS: StagedLimits = guest_limits(GUEST_BOUNDS, 1_000_000, 1);

/// The five ceiling arguments, in the order of [`GUEST_BOUNDS`].
fn ceilings(arguments: &[OsString; 5]) -> Result<[u64; 5], ConformanceError> {
    let mut values = [0; 5];
    for ((value, argument), bound) in values.iter_mut().zip(arguments).zip(GUEST_BOUNDS) {
        *value = ceiling(argument, bound)?;
    }
    Ok(values)
}

/// The contents of each of `paths`.
fn read_all<const N: usize>(paths: [&OsString; N]) -> io::Result<[Vec<u8>; N]> {
    let mut files = [(); N].map(|()| Vec::new());
    for (file, path) in files.iter_mut().zip(paths) {
        *file = fs::read(path)?;
    }
    Ok(files)
}

/// One ceiling argument: a canonical positive integer of at most `bound`.
fn ceiling(argument: &OsString, bound: u64) -> Result<u64, ConformanceError> {
    let text = text(argument)?;
    if !is_canonical(&text) {
        return Err(ConformanceError::StageUsage);
    }
    let value: u64 = text.parse().map_err(|_| ConformanceError::StageUsage)?;
    if value > bound {
        return Err(ConformanceError::StageUsage);
    }
    Ok(value)
}

/// Read the optional guest CPU quota before the adapter's arguments.
fn split_cpu_quota(arguments: &[OsString]) -> Result<(u64, &[OsString]), ConformanceError> {
    let option = arguments.split_first().and_then(|(first, rest)| {
        first
            .to_str()
            .and_then(|text| text.strip_prefix("--cpu-quota="))
            .map(|quota| (quota, rest))
    });
    match option {
        Some((quota, rest)) => Ok((ceiling(&OsString::from(quota), 1_000_000)?, rest)),
        None => Ok((1_000_000, arguments)),
    }
}

/// The CPU quota and the number of attempts, the options before the adapter's arguments.
fn split_run_options(arguments: &[OsString]) -> Result<(u64, u8, &[OsString]), ConformanceError> {
    let (quota, rest) = split_cpu_quota(arguments)?;
    let (attempts, rest) = split_concurrent(rest)?;
    Ok((quota, attempts, rest))
}

/// The number of attempts of the run: the option `--concurrent=ATTEMPTS` before the adapter's
/// arguments, or one.
fn split_concurrent(arguments: &[OsString]) -> Result<(u8, &[OsString]), ConformanceError> {
    let option = arguments.split_first().and_then(|(first, rest)| {
        first
            .to_str()
            .and_then(|text| text.strip_prefix("--concurrent="))
            .map(|count| (count, rest))
    });
    match option {
        Some((count, rest)) => Ok((
            concurrent_attempts(count).ok_or(ConformanceError::StageUsage)?,
            rest,
        )),
        None => Ok((1, arguments)),
    }
}

/// The defect option of a staged installation that provider admission refuses.
#[derive(Debug, Eq, PartialEq)]
enum DefectOption {
    None,
    HostFeatureFailed,
    RevokedReviewer(PathBuf),
}

impl DefectOption {
    /// The defect, with the fixture reviewer's seed read from its key file.
    fn resolve(&self) -> Result<ProviderDefect, ConformanceError> {
        match self {
            Self::None => Ok(ProviderDefect::None),
            Self::HostFeatureFailed => Ok(ProviderDefect::HostFeatureFailed),
            Self::RevokedReviewer(path) => fs::read_to_string(path)
                .map_err(ConformanceError::from)
                .and_then(|seed| {
                    ProviderDefect::revoked_reviewer(&seed)
                        .map_err(|error| ConformanceError::Stage(error.to_string()))
                }),
        }
    }
}

/// The defect that one leading argument names, if it names one.
fn defect_option(argument: &str) -> Result<Option<DefectOption>, ConformanceError> {
    if argument == "--host-feature-failed" {
        return Ok(Some(DefectOption::HostFeatureFailed));
    }
    match argument.strip_prefix("--revoked-reviewer-key=") {
        Some("") => Err(ConformanceError::StageUsage),
        Some(path) => Ok(Some(DefectOption::RevokedReviewer(PathBuf::from(path)))),
        None => Ok(None),
    }
}

/// The optional defect before the adapter's arguments.
fn split_defect(arguments: &[OsString]) -> Result<(DefectOption, &[OsString]), ConformanceError> {
    let named = match arguments.split_first() {
        Some((first, rest)) => first
            .to_str()
            .map(defect_option)
            .transpose()?
            .flatten()
            .map(|defect| (defect, rest)),
        None => None,
    };
    Ok(named.unwrap_or((DefectOption::None, arguments)))
}

/// Whether an adapter argument is one of the stager's own options.
fn is_stager_option(argument: &OsString) -> bool {
    argument.to_str().is_some_and(|text| {
        text == "--host-feature-failed"
            || text.starts_with("--revoked-reviewer-key=")
            || text.starts_with("--cpu-quota=")
            || text.starts_with("--concurrent=")
    })
}

/// Parse the staged quota, defect and adapter arguments before reading fixture files.
fn adapter_configuration(
    arguments: &[OsString],
) -> Result<(u64, u8, DefectOption, Vec<String>), ConformanceError> {
    let (quota, attempts, rest) = split_run_options(arguments)?;
    let (defect, arguments) = defect_and_arguments(rest)?;
    Ok((quota, attempts, defect, arguments))
}

/// The defect and the adapter's own text arguments, refusing a stager option among them.
fn defect_and_arguments(
    arguments: &[OsString],
) -> Result<(DefectOption, Vec<String>), ConformanceError> {
    let (defect, rest) = split_defect(arguments)?;
    if rest.iter().any(is_stager_option) {
        return Err(ConformanceError::StageUsage);
    }
    Ok((defect, rest.iter().map(text).collect::<Result<_, _>>()?))
}

/// One stager run's files, read from its arguments.
#[derive(Debug)]
struct StageCase {
    image: Vec<u8>,
    certificate: Vec<u8>,
    key_description: String,
    adapter: Vec<u8>,
    adapter_arguments: Vec<String>,
    ceilings: [u64; 5],
    cpu_quota: u64,
    attempts: u8,
    defect: DefectOption,
    spi1: Vec<u8>,
    key_file_name: String,
    provider_binary: PathBuf,
    export: PathBuf,
}

impl StageCase {
    /// Read `IMAGE CERTIFICATE_DER KEY_DESCRIPTION ADAPTER SPI1
    /// KEY_FILE_NAME PROVIDER_BINARY EXPORT_DIRECTORY MEMORY_BYTES TASKS
    /// WATCHDOG_MS OUTPUT_BYTES WORK_BYTES [--cpu-quota=PER_MILLION] [--concurrent=ATTEMPTS]
    /// [--host-feature-failed|--revoked-reviewer-key=FILE] [ADAPTER_ARGUMENT...]`, in that order
    /// with each option at most once.
    ///
    /// # Errors
    /// [`ConformanceError::StageUsage`] for fewer arguments, text
    /// arguments that are not UTF-8, and a ceiling that is not a positive
    /// integer within [`GUEST_BOUNDS`], and [`ConformanceError::Io`] when a
    /// file cannot be read.
    fn from_arguments(arguments: &[OsString]) -> Result<Self, ConformanceError> {
        let Some(([image, certificate, description, adapter, spi1, name, binary, export], rest)) =
            arguments.split_first_chunk()
        else {
            return Err(ConformanceError::StageUsage);
        };
        let Some((limits, rest)) = rest.split_first_chunk() else {
            return Err(ConformanceError::StageUsage);
        };
        // The text arguments first: a malformed one is a usage error before any I/O.
        let key_description = text(description)?;
        let key_file_name = text(name)?;
        let (cpu_quota, attempts, defect, adapter_arguments) = adapter_configuration(rest)?;
        let ceilings = ceilings(limits)?;
        let [image, certificate, adapter, spi1] = read_all([image, certificate, adapter, spi1])?;
        Ok(Self {
            image,
            certificate,
            key_description,
            adapter,
            adapter_arguments,
            ceilings,
            cpu_quota,
            attempts,
            defect,
            spi1,
            key_file_name,
            provider_binary: PathBuf::from(binary),
            export: PathBuf::from(export),
        })
    }

    /// Stage the installation and its execution fixture, and write the
    /// selector's side of it into the export directory.
    ///
    /// # Errors
    /// [`ConformanceError::Stage`] when the fixed installation exists, the
    /// image is not a three partition systemd-repart DDI, or any staged file
    /// is refused, and [`ConformanceError::Io`] when an export file cannot be
    /// created. The installation is removed again in that case.
    fn stage(&self) -> Result<StagedInstallation, ConformanceError> {
        let provider = StagedProvider {
            image: StagedImage {
                architecture: HOST_ARCHITECTURE,
                image: &self.image,
                certificate: &self.certificate,
                key_description: &self.key_description,
                executable: &self.adapter,
                arguments: &self.adapter_arguments,
            },
            binary: &self.provider_binary,
            installation: &self.spi1,
            key_file_name: &self.key_file_name,
        };
        let limits = guest_limits(self.ceilings, self.cpu_quota, self.attempts);
        self.defect
            .resolve()
            .and_then(|defect| stage_installation(defect, &provider, &limits, self.attempts))
            .and_then(|staged| self.export(staged))
    }

    /// Write the selector's side of the staged attempts into the export directory.
    fn export(&self, staged: StagedInstallation) -> Result<StagedInstallation, ConformanceError> {
        export_attempts(&self.export, &Self::attempt_files(&staged)).map(|()| staged)
    }

    /// The request, evaluation and input of every staged attempt, the first one first.
    fn attempt_files(staged: &StagedInstallation) -> Vec<AttemptFiles<'_>> {
        std::iter::once(AttemptFiles {
            request: staged.request(),
            evaluation: staged.evaluation(),
            input: staged.input(),
        })
        .chain(
            staged
                .further_attempts()
                .iter()
                .map(|attempt| AttemptFiles {
                    request: &attempt.request,
                    evaluation: &attempt.evaluation,
                    input: &attempt.input,
                }),
        )
        .collect()
    }
}

/// The request, evaluation and input of one staged attempt.
#[derive(Clone, Copy)]
struct AttemptFiles<'bytes> {
    request: &'bytes [u8],
    evaluation: &'bytes [u8],
    input: &'bytes [u8],
}

impl<'bytes> AttemptFiles<'bytes> {
    /// The files of the attempt under their names.
    const fn named(self) -> [(&'static str, &'bytes [u8]); 3] {
        [
            (SPX1_FILE, self.request),
            (EVALUATION_FILE, self.evaluation),
            (INPUT_FILE, self.input),
        ]
    }
}

/// Write the files of the attempts: those of the only attempt into `directory`, or those of each
/// of several into its own directory of it.
fn export_attempts(
    directory: &Path,
    attempts: &[AttemptFiles<'_>],
) -> Result<(), ConformanceError> {
    match attempts {
        [only] => write_export(directory, &only.named()),
        several => several.iter().zip(1..).try_for_each(|(files, number)| {
            let attempt = directory.join(format!("{ATTEMPT_DIRECTORY}{number}"));
            fs::create_dir(&attempt)?;
            write_export(&attempt, &files.named())
        }),
    }
}

/// Stage the provider installation, one that provider admission refuses when `defect` is set.
fn stage_installation(
    defect: ProviderDefect,
    provider: &StagedProvider<'_>,
    limits: &StagedLimits,
    attempts: u8,
) -> Result<StagedInstallation, ConformanceError> {
    StagedInstallation::stage_provider_with_defect(provider, limits, defect, attempts)
        .map_err(|error| ConformanceError::Stage(error.to_string()))
}

/// Write each of `files` as a new file of `directory`, readable and writable
/// by its owner only. A file that exists already is never overwritten, and a
/// failure removes the files this call created, so that a rerun starts clean.
///
/// # Errors
/// [`ConformanceError::Io`] when `directory` is missing, or a file exists or
/// cannot be written, and [`ConformanceError::Stage`] when, besides, a file this
/// call created could not be removed again (one that is already gone is no failure).
pub(super) fn write_export(
    directory: &Path,
    files: &[(&str, &[u8])],
) -> Result<(), ConformanceError> {
    export_files(directory, files, Write::write_all)
}

/// [`write_export`] with the write of each file's bytes as a parameter.
fn export_files(
    directory: &Path,
    files: &[(&str, &[u8])],
    write: impl Fn(&mut fs::File, &[u8]) -> io::Result<()>,
) -> Result<(), ConformanceError> {
    let mut created = Vec::new();
    let written = files.iter().try_for_each(|(name, bytes)| {
        let path = directory.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        created.push(path);
        write(&mut file, bytes)
    });
    let Err(error) = written else {
        return Ok(());
    };
    // Every created file is removed, whatever happens to an earlier one; the first removal failure
    // other than a file that is already gone is reported with the write error.
    let mut leftover = None;
    for path in &created {
        if let Err(cleanup) = fs::remove_file(path) {
            if cleanup.kind() != io::ErrorKind::NotFound && leftover.is_none() {
                leftover = Some(cleanup);
            }
        }
    }
    match leftover {
        None => Err(ConformanceError::Io(error)),
        Some(cleanup) => Err(ConformanceError::Stage(format!(
            "the export failed ({error}) and a created file was not removed: {cleanup}"
        ))),
    }
}

/// One command-line argument as text.
fn text(argument: &OsString) -> Result<String, ConformanceError> {
    argument
        .to_str()
        .map(str::to_owned)
        .ok_or(ConformanceError::StageUsage)
}

/// Run the stager: stage, report the provider executable, hold until
/// `control` reaches end of input, then remove the installation.
///
/// # Errors
/// The first [`ConformanceError`] that keeps the installation from being
/// staged, or from reading `control` and writing `report`.
pub(super) fn run_stage(
    arguments: &[OsString],
    control: impl Read,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let staged = StageCase::from_arguments(arguments)?.stage()?;
    report_line(
        report,
        &format!("staged\t{}", staged.provider_executable().display()),
    )?;
    hold(control)?;
    drop(staged);
    report_line(report, "unstaged")
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
