//! The execute mode of the #444 evidence driver (feature `test-support`).
//!
//! `pos-sandboxd-conformance execute EXPORT_DIRECTORY MAIN_PID [CASE_FLAG]` is the
//! selector's side of one SPX1 exchange with the composed `provider-runtime`
//! that systemd runs as the staged binary. It reads what the stager exported
//! (the SPX1 request, the EVR1 evaluation and the EAI1 input), admits the
//! fixed installation as the root selector does, derives the case's grant
//! commitment ([`GuestProviderClient::commitment`]) and runs the exchange
//! with the process `MAIN_PID` over the execute socket that SIC1 names. A
//! provider that is still opening answers SPE1 `11`. A refusal received
//! before [`EXECUTE_WINDOW`] expires can trigger a retry after a one-second
//! pause, even if the pause ends after the window. The window starts just
//! before the first exchange. The case's deadline bounds each exchange.
//!
//! The report (`GuestProviderClient::execute_report`) is, line by line, one of:
//!
//! - `execute<TAB>executed`, then one `NAME<TAB>VALUE` line of evidence per
//!   observation the selector made;
//! - `execute<TAB>refused<TAB>CODE`, the SPE1 failure code, or `undecodable`;
//! - `execute<TAB>failed<TAB>REASON`, an exchange that failed before an AGR1;
//! - `execute<TAB>unreportable`, an execution whose signed records cannot be
//!   reported.
//!
//! A provider that does not execute is an outcome, not an error: the guest
//! checker judges every line.

use std::ffi::OsString;
use std::fmt::Display;
use std::fs;
use std::io::{Cursor, Write};
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pos_reference::evaluator_protocol::EvaluationRequest;
use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution, GuestInstantClock,
    GuestProviderClient,
};
use pos_reference::selector::installation::authority::{
    AdmittedSelectorProvider, AuthenticatedSelectorBootstrap,
};
use pos_reference::selector::installation::InstalledSelectorState;

use super::{report_line, ConformanceError};
use crate::{MainProcess, TransientServiceUnitName};

mod cancel;
mod input_failure;
mod provider_death;
mod qualified;
mod released;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod fake_exchange;

/// The file the stager writes the SPX1 request to, and this mode reads.
pub(super) const SPX1_FILE: &str = "spx1";
/// The file of the EVR1 evaluation.
pub(super) const EVALUATION_FILE: &str = "evaluation";
/// The file of the EAI1 input.
pub(super) const INPUT_FILE: &str = "input";

/// The staged execution is the installation's case 0.
const CASE_ORDINAL: u16 = 0;

/// How long a refusal remains eligible for retry, measured from just before the first exchange.
const EXECUTE_WINDOW: Duration = Duration::from_mins(2);

/// One execute run's files and provider process, read from its arguments.
#[derive(Debug)]
struct ExecuteCase {
    spx1: Vec<u8>,
    evaluation: EvaluationRequest,
    input: Vec<u8>,
    main_pid: NonZeroU64,
    /// The qualification option, if any: without one the exchange is the plain historical one.
    action: Option<ExecuteAction>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecuteAction {
    Signed(SignedCase),
    ProviderDeath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignedCase {
    Run,
    Cancel,
    FailInput,
    SignalAdapter,
}

impl ExecuteCase {
    /// Read the export directory, runtime PID, and optional qualification case.
    ///
    /// # Errors
    /// [`ConformanceError::ExecuteUsage`] for another number of arguments or
    /// a `MAIN_PID` that is not a positive integer, [`ConformanceError::Io`]
    /// when a file cannot be read, and [`ConformanceError::Execute`] when the
    /// evaluation does not decode.
    fn from_arguments(arguments: &[OsString]) -> Result<Self, ConformanceError> {
        let (directory, main_pid, action) = parse_arguments(arguments)?;
        let evaluation = fs::read(directory.join(EVALUATION_FILE))?;
        Ok(Self {
            spx1: fs::read(directory.join(SPX1_FILE))?,
            evaluation: EvaluationRequest::from_canonical_cbor(&evaluation).map_err(refused)?,
            input: fs::read(directory.join(INPUT_FILE))?,
            main_pid,
            action,
        })
    }
}

fn parse_arguments(
    arguments: &[OsString],
) -> Result<(&Path, NonZeroU64, Option<ExecuteAction>), ConformanceError> {
    let [directory, main_pid, options @ ..] = arguments else {
        return Err(ConformanceError::ExecuteUsage);
    };
    let action = ExecuteAction::parse(options)?;
    let main_pid = main_pid
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or(ConformanceError::ExecuteUsage)?;
    Ok((Path::new(directory), main_pid, action))
}

impl ExecuteAction {
    fn parse(options: &[OsString]) -> Result<Option<Self>, ConformanceError> {
        match options {
            [] => Ok(None),
            [flag] => Self::from_flag(flag)
                .map(Some)
                .ok_or(ConformanceError::ExecuteUsage),
            _ => Err(ConformanceError::ExecuteUsage),
        }
    }

    fn from_flag(flag: &OsString) -> Option<Self> {
        [
            ("--qualify", Self::Signed(SignedCase::Run)),
            ("--cancel", Self::Signed(SignedCase::Cancel)),
            ("--fail-input", Self::Signed(SignedCase::FailInput)),
            ("--provider-death", Self::ProviderDeath),
            ("--signal-adapter", Self::Signed(SignedCase::SignalAdapter)),
        ]
        .into_iter()
        .find_map(|(name, action)| (flag == name).then_some(action))
    }
}

impl SignedCase {
    const fn report_marker(self) -> Option<&'static str> {
        match self {
            Self::Cancel => Some("cancel\tcancelled-and-cleaned"),
            Self::SignalAdapter => Some("signal\tadapter-killed"),
            _ => None,
        }
    }
}

/// A step of the selector's side that failed, as a [`ConformanceError`].
fn refused(error: impl Display) -> ConformanceError {
    ConformanceError::Execute(error.to_string())
}

/// Run one execute exchange against the provider `arguments` name and write
/// its report.
///
/// # Errors
/// The first [`ConformanceError`] that keeps the exchange from being asked
/// (arguments, files, admission of the installation, the commitment, the
/// client), or from writing `report`.
pub(super) fn run_execute(
    arguments: &[OsString],
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let case = ExecuteCase::from_arguments(arguments)?;
    match case.action {
        None => run_historical(case, report),
        Some(action) if crate::QUALIFY_TERMINAL_EVIDENCE => {
            QualifiedExecute::admit(&case, action)?.write_report(case, action, report)
        }
        Some(_) => Err(refused(
            "the selected case requires the qualified evidence profile",
        )),
    }
}

fn admit_provider() -> Result<AdmittedSelectorProvider, ConformanceError> {
    Ok(InstalledSelectorState::open()
        .and_then(InstalledSelectorState::authenticate_bootstrap)
        .and_then(AuthenticatedSelectorBootstrap::admit_provider)?)
}

fn run_historical(case: ExecuteCase, report: &mut impl Write) -> Result<(), ConformanceError> {
    let admitted = admit_provider()?;
    let grant =
        GuestProviderClient::commitment(&admitted, &case.evaluation, CASE_ORDINAL, unix_seconds())
            .map_err(refused)?;
    let client =
        GuestProviderClient::for_admitted_provider(&admitted, case.main_pid).map_err(refused)?;
    client
        .execute_report(
            admitted.provider(),
            &grant,
            &GuestExecuteJob {
                evaluation: &case.evaluation,
                spx1: &case.spx1,
            },
            &mut Cursor::new(case.input),
            &GuestInstantClock::start(),
            EXECUTE_WINDOW,
        )
        .iter()
        .try_for_each(|line| report_line(report, line))
}

struct QualifiedExecute {
    admitted: AdmittedSelectorProvider,
    grant: GuestCommitment,
    client: GuestProviderClient,
}

impl QualifiedExecute {
    fn admit(case: &ExecuteCase, action: ExecuteAction) -> Result<Self, ConformanceError> {
        let admitted = admit_provider()?;
        let grant = GuestProviderClient::commitment(
            &admitted,
            &case.evaluation,
            CASE_ORDINAL,
            unix_seconds(),
        )
        .map_err(refused)?;
        let client = if action == ExecuteAction::Signed(SignedCase::Cancel) {
            GuestProviderClient::for_admitted_provider_with_control(&admitted, case.main_pid)
        } else {
            GuestProviderClient::for_admitted_provider(&admitted, case.main_pid)
        }
        .map_err(refused)?;
        Ok(Self {
            admitted,
            grant,
            client,
        })
    }

    fn write_report(
        self,
        case: ExecuteCase,
        action: ExecuteAction,
        report: &mut impl Write,
    ) -> Result<(), ConformanceError> {
        let pid = u32::try_from(case.main_pid.get()).map_err(refused)?;
        let job = GuestExecuteJob {
            evaluation: &case.evaluation,
            spx1: &case.spx1,
        };
        let input = Cursor::new(case.input);
        match action {
            ExecuteAction::ProviderDeath => self.write_interruption(&job, input, pid, report),
            ExecuteAction::Signed(action) => self.write_signed(&job, input, pid, action, report),
        }
    }

    fn write_interruption(
        &self,
        job: &GuestExecuteJob<'_>,
        mut input: Cursor<Vec<u8>>,
        pid: u32,
        report: &mut impl Write,
    ) -> Result<(), ConformanceError> {
        let lines = provider_death::execute(
            &self.client,
            self.admitted.provider(),
            &self.grant,
            job,
            &mut input,
            (pid, self.admitted.provider().manifest().binary_digest),
            provider_death::observe_runtime,
            released::wait_for_adapter,
        )?;
        lines.iter().try_for_each(|line| report_line(report, line))
    }

    fn write_signed(
        &self,
        job: &GuestExecuteJob<'_>,
        input: Cursor<Vec<u8>>,
        pid: u32,
        action: SignedCase,
        report: &mut impl Write,
    ) -> Result<(), ConformanceError> {
        let mut execution = run_signed(
            &self.client,
            self.admitted.provider(),
            &self.grant,
            job,
            input,
            action,
            released::wait_for_adapter,
        )?;
        let verified = qualified::check(
            self.admitted.provider(),
            &self.grant,
            &execution,
            pid,
            action,
        )?;
        write_verified_report(&mut execution, verified, action, report)
    }
}

fn run_signed(
    client: &(impl GuestExchange + Sync),
    admitted: &pos_reference::sandbox_provider_protocol::AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    mut input: Cursor<Vec<u8>>,
    action: SignedCase,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
) -> Result<GuestExecution, ConformanceError> {
    match action {
        SignedCase::Cancel => cancel::execute(client, admitted, grant, job, &mut input, wait),
        SignedCase::FailInput => input_failure::execute(client, admitted, grant, job, input),
        SignedCase::SignalAdapter => released::execute(
            client,
            admitted,
            grant,
            job,
            &mut input,
            wait,
            |process, _, _| process.signal_qualification_kill().map_err(refused),
        )
        .map(|(execution, (), _)| execution),
        SignedCase::Run => client
            .execute_when_open(
                admitted,
                grant,
                job,
                &mut input,
                &GuestInstantClock::start(),
                EXECUTE_WINDOW,
            )
            .map_err(refused),
    }
}

fn write_verified_report(
    execution: &mut GuestExecution,
    verified: Vec<String>,
    action: SignedCase,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    execution
        .qualified_report()
        .map_err(refused)?
        .into_iter()
        .chain(verified)
        .chain(action.report_marker().map(str::to_owned))
        .chain(["bundle\tverified".to_owned()])
        .try_for_each(|line| report_line(report, &line))
}

/// The seconds since the Unix epoch on the system clock, or zero before it.
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
