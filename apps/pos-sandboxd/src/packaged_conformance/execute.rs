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
//! The control options `--cancel-before-release` and `--cancel-running` send a cancellation
//! request, and `--revoke-running` revokes the provider and sends none. Each reports the plain
//! rows above followed by the row `act<TAB>ACT<TAB>delivered`, which the guest collector moves
//! to its own file. A cancellation adds the row `sca1<TAB>recorded` when the provider's
//! authenticated SCA1 arrived before its answer. `--revoke-running` adds the row
//! `revoke<TAB>AGR1<TAB>RCU1_REQUEST<TAB>RCA1_DIGEST<TAB>cancelled`, which binds the
//! cancellation to the revocation request and its authenticated acknowledgement.
//!
//! The admission options `--revoked-admission` and `--missing-host-feature` run no exchange.
//! They report that the staged installation's provider admission is refused, as the rows
//! `execute<TAB>refused<TAB>CODE`, `request<TAB>REQUEST_ID` (the staged request's identity)
//! and the act row.
//!
//! The option `--broker-kill` kills the running provider once the adapter runs. The selector then
//! has no SPY1, only the provider's closed terminal, so it reports `execute<TAB>executed`, the
//! outcome `UnavailableAfterAdmission`, no events, the attempt's AGR1 and the act row. It needs
//! the qualified evidence profile.
//!
//! The option `--concurrent=N` runs the `N` attempts that the stager exported to
//! `EXPORT_DIRECTORY/attempt-1` to `attempt-N` at once, each against the one provider, and
//! reports every row of attempt `K` as `K<TAB>ROW`, with the row
//! `K<TAB>interval<TAB>START_NS<TAB>END_NS<TAB>ATTEMPT_HEX32` (the monotonic nanoseconds since the
//! run began at which the attempt's exchange started and at which it ended, and the attempt id)
//! after them.
//!
//! A provider that does not execute is an outcome, not an error: the guest
//! checker judges every line.

use std::ffi::OsString;
use std::fmt::Display;
use std::fs;
use std::io::{Cursor, Write};
use std::num::{NonZeroU64, NonZeroUsize};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Barrier;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pos_reference::evaluator_protocol::EvaluationRequest;
use pos_reference::provider_transport::guest::{
    admission_refusal, GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution,
    GuestInstantClock, GuestProviderClient,
};
use pos_reference::sandbox_provider_protocol::{SandboxExecuteRequest, SandboxProviderErrorCode};
use pos_reference::selector::installation::authority::{
    AdmittedSelectorProvider, AuthenticatedSelectorBootstrap,
};
use pos_reference::selector::installation::InstalledSelectorState;

use super::{concurrent_attempts, report_line, ConformanceError};
use crate::hex::lower_hex;
use crate::{MainProcess, TransientServiceUnitName};

mod cancel;
mod describe;
mod input_failure;
mod provider_death;
mod qualified;
mod released;
mod revoke;

pub(super) use self::describe::run_describe;
use self::released::Exchange;

/// The file the stager writes the SPX1 request to, and this mode reads.
pub(super) const SPX1_FILE: &str = "spx1";
/// The file of the EVR1 evaluation.
pub(super) const EVALUATION_FILE: &str = "evaluation";
/// The file of the EAI1 input.
pub(super) const INPUT_FILE: &str = "input";
/// The prefix of the directory of each attempt of a concurrent run, followed by its number from 1.
pub(super) const ATTEMPT_DIRECTORY: &str = "attempt-";

/// The staged execution is the installation's case 0.
const CASE_ORDINAL: u16 = 0;

/// How long a refusal remains eligible for retry, measured from just before the first exchange.
const EXECUTE_WINDOW: Duration = Duration::from_mins(2);

/// One execute run's files and provider process, read from its arguments.
#[derive(Debug)]
struct ExecuteCase {
    directory: PathBuf,
    spx1: Vec<u8>,
    evaluation: EvaluationRequest,
    input: Vec<u8>,
    main_pid: NonZeroU64,
    /// The case option, if any: without one the exchange is the plain historical one.
    action: Option<ExecuteAction>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecuteAction {
    Qualified(QualifiedAction),
    Control(ControlCase),
    Admission(AdmissionCase),
    Concurrent(NonZeroUsize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QualifiedAction {
    Signed(SignedCase),
    ProviderDeath,
    BrokerKill,
}

/// A conformance case that acts on the attempt and reports the plain exchange rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControlCase {
    CancelBeforeRelease,
    CancelRunning,
    RevokeRunning,
}

/// A conformance case whose provider admission is refused before any attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionCase {
    RevokedAdmission,
    MissingHostFeature,
}

impl AdmissionCase {
    /// The act the case delivers.
    const fn act(self) -> &'static str {
        match self {
            Self::RevokedAdmission => "revoke-fixture",
            Self::MissingHostFeature => "missing-feature",
        }
    }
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
        let first = match action {
            Some(ExecuteAction::Concurrent(_)) => directory.join(attempt_directory(1)),
            _ => directory.to_path_buf(),
        };
        Self::read(&first, directory, main_pid, action)
    }

    /// The files of one attempt in `files`, of the run whose export directory is `directory`.
    fn read(
        files: &Path,
        directory: &Path,
        main_pid: NonZeroU64,
        action: Option<ExecuteAction>,
    ) -> Result<Self, ConformanceError> {
        let evaluation = fs::read(files.join(EVALUATION_FILE))?;
        Ok(Self {
            directory: directory.to_path_buf(),
            spx1: fs::read(files.join(SPX1_FILE))?,
            evaluation: EvaluationRequest::from_canonical_cbor(&evaluation).map_err(refused)?,
            input: fs::read(files.join(INPUT_FILE))?,
            main_pid,
            action,
        })
    }
}

fn attempt_directory(number: usize) -> String {
    format!("{ATTEMPT_DIRECTORY}{number}")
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

    const fn signed(case: SignedCase) -> Self {
        Self::Qualified(QualifiedAction::Signed(case))
    }

    fn from_flag(flag: &OsString) -> Option<Self> {
        let attempts = flag
            .to_str()
            .and_then(|text| text.strip_prefix("--concurrent="))
            .and_then(concurrent_attempts)
            .and_then(|count| NonZeroUsize::new(usize::from(count)));
        attempts.map(Self::Concurrent).or_else(|| Self::named(flag))
    }

    fn named(flag: &OsString) -> Option<Self> {
        [
            ("--qualify", Self::signed(SignedCase::Run)),
            ("--cancel", Self::signed(SignedCase::Cancel)),
            ("--fail-input", Self::signed(SignedCase::FailInput)),
            (
                "--provider-death",
                Self::Qualified(QualifiedAction::ProviderDeath),
            ),
            (
                "--broker-kill",
                Self::Qualified(QualifiedAction::BrokerKill),
            ),
            ("--signal-adapter", Self::signed(SignedCase::SignalAdapter)),
            (
                "--cancel-before-release",
                Self::Control(ControlCase::CancelBeforeRelease),
            ),
            (
                "--cancel-running",
                Self::Control(ControlCase::CancelRunning),
            ),
            (
                "--revoke-running",
                Self::Control(ControlCase::RevokeRunning),
            ),
            (
                "--revoked-admission",
                Self::Admission(AdmissionCase::RevokedAdmission),
            ),
            (
                "--missing-host-feature",
                Self::Admission(AdmissionCase::MissingHostFeature),
            ),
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

/// What one execute run needs of the installed provider and of the host around it.
trait Environment: Sync {
    type Client: GuestExchange + Sync;

    fn admit(&self) -> Result<AdmittedSelectorProvider, ConformanceError>;

    fn now(&self) -> u64;

    fn client(
        &self,
        admitted: &AdmittedSelectorProvider,
        main_pid: NonZeroU64,
        with_control: bool,
    ) -> Result<Self::Client, ConformanceError>;

    fn runtime_digest(&self, admitted: &AdmittedSelectorProvider) -> [u8; 32];

    /// The SPE1 code that matches why the installed provider's admission is refused.
    fn admission_refusal(&self) -> Result<SandboxProviderErrorCode, ConformanceError>;

    fn observe_runtime(&self) -> Result<provider_death::ManagerIdentity, ConformanceError>;

    fn wait_for_adapter(
        &self,
        unit: &TransientServiceUnitName,
        exchanged: &AtomicBool,
    ) -> Result<MainProcess, ConformanceError>;

    fn wait_for_started_adapter(
        &self,
        unit: &TransientServiceUnitName,
        exchanged: &AtomicBool,
    ) -> Result<MainProcess, ConformanceError>;

    fn check(
        &self,
        admitted: &AdmittedSelectorProvider,
        grant: &GuestCommitment,
        execution: &GuestExecution,
        provider_pid: u32,
        action: SignedCase,
    ) -> Result<Vec<String>, ConformanceError>;
}

/// The installed provider and the systemd host that run it.
struct Installed;

impl Environment for Installed {
    type Client = GuestProviderClient;

    fn admit(&self) -> Result<AdmittedSelectorProvider, ConformanceError> {
        admit_provider()
    }

    fn now(&self) -> u64 {
        unix_seconds()
    }

    fn client(
        &self,
        admitted: &AdmittedSelectorProvider,
        main_pid: NonZeroU64,
        with_control: bool,
    ) -> Result<GuestProviderClient, ConformanceError> {
        if with_control {
            GuestProviderClient::for_admitted_provider_with_control(admitted, main_pid)
        } else {
            GuestProviderClient::for_admitted_provider(admitted, main_pid)
        }
        .map_err(refused)
    }

    fn runtime_digest(&self, admitted: &AdmittedSelectorProvider) -> [u8; 32] {
        admitted.provider().manifest().binary_digest
    }

    fn admission_refusal(&self) -> Result<SandboxProviderErrorCode, ConformanceError> {
        InstalledSelectorState::open()
            .and_then(InstalledSelectorState::authenticate_bootstrap)
            .map_err(ConformanceError::from)
            .and_then(refusal_of)
    }

    fn observe_runtime(&self) -> Result<provider_death::ManagerIdentity, ConformanceError> {
        provider_death::observe_runtime()
    }

    fn wait_for_adapter(
        &self,
        unit: &TransientServiceUnitName,
        exchanged: &AtomicBool,
    ) -> Result<MainProcess, ConformanceError> {
        released::wait_for_adapter(unit, exchanged)
    }

    fn wait_for_started_adapter(
        &self,
        unit: &TransientServiceUnitName,
        exchanged: &AtomicBool,
    ) -> Result<MainProcess, ConformanceError> {
        released::wait_for_started_adapter(unit, exchanged)
    }

    fn check(
        &self,
        admitted: &AdmittedSelectorProvider,
        grant: &GuestCommitment,
        execution: &GuestExecution,
        provider_pid: u32,
        action: SignedCase,
    ) -> Result<Vec<String>, ConformanceError> {
        qualified::check(admitted.provider(), grant, execution, provider_pid, action)
    }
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
    run_with(
        &Installed,
        crate::QUALIFY_TERMINAL_EVIDENCE,
        arguments,
        report,
    )
}

fn run_with<Host: Environment>(
    host: &Host,
    qualified: bool,
    arguments: &[OsString],
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let case = ExecuteCase::from_arguments(arguments)?;
    match case.action {
        None => run_historical(host, case, report),
        Some(action) => run_action(host, qualified, case, action, report),
    }
}

fn run_action<Host: Environment>(
    host: &Host,
    qualified: bool,
    case: ExecuteCase,
    action: ExecuteAction,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    match action {
        ExecuteAction::Control(control) => run_control(host, case, control, report),
        ExecuteAction::Admission(admission) => run_admission(host, &case, admission, report),
        ExecuteAction::Concurrent(attempts) => run_concurrent(host, &case, attempts.get(), report),
        ExecuteAction::Qualified(action) => run_qualified(host, qualified, case, action, report),
    }
}

fn run_qualified<Host: Environment>(
    host: &Host,
    qualified: bool,
    case: ExecuteCase,
    action: QualifiedAction,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    if !qualified {
        return Err(refused(
            "the selected case requires the qualified evidence profile",
        ));
    }
    QualifiedExecute::admit(host, &case, action)?.write_report(case, action, report)
}

fn refusal_of(
    bootstrap: AuthenticatedSelectorBootstrap,
) -> Result<SandboxProviderErrorCode, ConformanceError> {
    admission_refusal(bootstrap).map_err(refused)
}

fn admit_provider() -> Result<AdmittedSelectorProvider, ConformanceError> {
    Ok(InstalledSelectorState::open()
        .and_then(InstalledSelectorState::authenticate_bootstrap)
        .and_then(AuthenticatedSelectorBootstrap::admit_provider)?)
}

fn admit_case<Host: Environment>(
    host: &Host,
    case: &ExecuteCase,
    with_control: bool,
) -> Result<(AdmittedSelectorProvider, GuestCommitment, Host::Client), ConformanceError> {
    let admitted = host.admit()?;
    let grant =
        GuestProviderClient::commitment(&admitted, &case.evaluation, CASE_ORDINAL, host.now())
            .map_err(refused)?;
    let client = host.client(&admitted, case.main_pid, with_control)?;
    Ok((admitted, grant, client))
}

fn run_historical<Host: Environment>(
    host: &Host,
    case: ExecuteCase,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let (admitted, grant, client) = admit_case(host, &case, false)?;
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

fn run_control<Host: Environment>(
    host: &Host,
    case: ExecuteCase,
    control: ControlCase,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let (admitted, grant, client) = admit_case(host, &case, true)?;
    let exchange = Exchange {
        client: &client,
        admitted: admitted.provider(),
        grant: &grant,
        job: GuestExecuteJob {
            evaluation: &case.evaluation,
            spx1: &case.spx1,
        },
    };
    let mut input = Cursor::new(case.input);
    let (act, mut execution, rows) =
        control_execution(host, &exchange, &admitted, control, &mut input)?;
    execution
        .report()
        .map_err(refused)?
        .into_iter()
        .chain([format!("act\t{act}\tdelivered")])
        .chain(rows)
        .try_for_each(|line| report_line(report, &line))
}

fn control_execution<Host: Environment>(
    host: &Host,
    exchange: &Exchange<'_, Host::Client>,
    admitted: &AdmittedSelectorProvider,
    control: ControlCase,
    input: &mut Cursor<Vec<u8>>,
) -> Result<(&'static str, GuestExecution, Vec<String>), ConformanceError> {
    let wait = |unit: &TransientServiceUnitName, exchanged: &AtomicBool| {
        host.wait_for_started_adapter(unit, exchanged)
    };
    match control {
        ControlCase::CancelBeforeRelease => {
            cancel::execute_before_release(exchange, input).map(|(execution, recorded)| {
                ("cancel-before-release", execution, recorded_rows(recorded))
            })
        }
        ControlCase::CancelRunning => cancel::execute(exchange, input, wait)
            .map(|(execution, recorded)| ("cancel", execution, recorded_rows(recorded))),
        ControlCase::RevokeRunning => revoke::execute(exchange, admitted, input, wait)
            .map(|(execution, revoked)| ("revoke", execution, vec![revoked.row()])),
    }
}

/// The row that shows the provider acknowledged the recorded cancellation before it answered.
fn recorded_rows(recorded: bool) -> Vec<String> {
    recorded
        .then(|| "sca1\trecorded".to_owned())
        .into_iter()
        .collect()
}

fn run_admission<Host: Environment>(
    host: &Host,
    case: &ExecuteCase,
    admission: AdmissionCase,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let act = admission.act();
    let code = host.admission_refusal()?;
    let request = SandboxExecuteRequest::from_canonical_cbor(&case.spx1).map_err(refused)?;
    [
        format!("execute\trefused\t{code:?}"),
        format!("request\t{}", lower_hex(&request.request.request_id)),
        format!("act\t{act}\tdelivered"),
    ]
    .iter()
    .try_for_each(|line| report_line(report, line))
}

/// One attempt's report rows and the monotonic nanoseconds, since the run began, at which it was
/// released and at which it ended.
type AttemptRun = (Vec<String>, u128, u128);

/// The time between the starts of two consecutive attempts of a concurrent run. The attempts of one
/// run are held long enough to overlap despite it, and their terminal captures, each of which has
/// one second to finish, do not all fall due at the same moment.
pub(super) const ATTEMPT_SPACING: Duration = Duration::from_secs(1);

/// Run one attempt of a concurrent run once every attempt is prepared, and its `delay` after that.
fn concurrent_attempt<Host: Environment>(
    host: &Host,
    case: ExecuteCase,
    (release, origin, delay): (&Barrier, Instant, Duration),
) -> Result<AttemptRun, ConformanceError> {
    let prepared = catch_unwind(AssertUnwindSafe(|| admit_case(host, &case, false)));
    release.wait();
    std::thread::sleep(delay);
    let (admitted, grant, client) = prepared.unwrap_or_else(|stopped| resume_unwind(stopped))?;
    let started = origin.elapsed().as_nanos();
    let lines = client.execute_report(
        admitted.provider(),
        &grant,
        &GuestExecuteJob {
            evaluation: &case.evaluation,
            spx1: &case.spx1,
        },
        &mut Cursor::new(case.input),
        &GuestInstantClock::start(),
        EXECUTE_WINDOW,
    );
    Ok((lines, started, origin.elapsed().as_nanos()))
}

fn read_attempts(
    case: &ExecuteCase,
    attempts: usize,
) -> Result<Vec<ExecuteCase>, ConformanceError> {
    (1..=attempts)
        .map(|number| {
            let files = case.directory.join(attempt_directory(number));
            ExecuteCase::read(&files, &case.directory, case.main_pid, case.action)
        })
        .collect()
}

/// Run every attempt at once on its own thread, and give what each of them returned.
fn run_attempts<Host: Environment>(
    host: &Host,
    cases: Vec<ExecuteCase>,
) -> Vec<std::thread::Result<Result<AttemptRun, ConformanceError>>> {
    let release = Barrier::new(cases.len());
    let origin = Instant::now();
    std::thread::scope(|scope| {
        let workers: Vec<_> = cases
            .into_iter()
            .zip(0_u32..)
            .map(|(attempt, index)| {
                let release = &release;
                let delay = ATTEMPT_SPACING.saturating_mul(index);
                scope.spawn(move || concurrent_attempt(host, attempt, (release, origin, delay)))
            })
            .collect();
        workers
            .into_iter()
            .map(std::thread::ScopedJoinHandle::join)
            .collect()
    })
}

/// The rows of attempt `number`, each led by the number, with its interval and attempt identity
/// last.
fn attempt_rows(
    number: usize,
    identity: &str,
    outcome: std::thread::Result<Result<AttemptRun, ConformanceError>>,
) -> Result<Vec<String>, ConformanceError> {
    outcome
        .map_err(|_| refused("a concurrent attempt stopped unexpectedly"))
        .and_then(std::convert::identity)
        .map(|(lines, started, ended)| {
            lines
                .into_iter()
                .chain([format!("interval\t{started}\t{ended}\t{identity}")])
                .map(|line| format!("{number}\t{line}"))
                .collect()
        })
}

fn run_concurrent<Host: Environment>(
    host: &Host,
    case: &ExecuteCase,
    attempts: usize,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let cases = read_attempts(case, attempts)?;
    let identities = cases
        .iter()
        .map(attempt_identity)
        .collect::<Result<Vec<_>, _>>()?;
    (1..)
        .zip(identities)
        .zip(run_attempts(host, cases))
        .try_for_each(|((number, identity), outcome)| {
            attempt_rows(number, &identity, outcome)
                .and_then(|rows| rows.iter().try_for_each(|row| report_line(report, row)))
        })
}

/// The attempt identity of the case's SPX1 request as lower-case hex, the name of the attempt's
/// unit after its prefix.
fn attempt_identity(case: &ExecuteCase) -> Result<String, ConformanceError> {
    SandboxExecuteRequest::from_canonical_cbor(&case.spx1)
        .map(|request| lower_hex(&request.attempt_id))
        .map_err(refused)
}

struct QualifiedExecute<'host, Host: Environment> {
    host: &'host Host,
    admitted: AdmittedSelectorProvider,
    grant: GuestCommitment,
    client: Host::Client,
}

impl<'host, Host: Environment> QualifiedExecute<'host, Host> {
    fn admit(
        host: &'host Host,
        case: &ExecuteCase,
        action: QualifiedAction,
    ) -> Result<Self, ConformanceError> {
        admit_case(
            host,
            case,
            action == QualifiedAction::Signed(SignedCase::Cancel),
        )
        .map(|(admitted, grant, client)| Self {
            host,
            admitted,
            grant,
            client,
        })
    }

    fn write_report(
        self,
        case: ExecuteCase,
        action: QualifiedAction,
        report: &mut impl Write,
    ) -> Result<(), ConformanceError> {
        let pid = u32::try_from(case.main_pid.get()).map_err(refused)?;
        let job = GuestExecuteJob {
            evaluation: &case.evaluation,
            spx1: &case.spx1,
        };
        let input = Cursor::new(case.input);
        match action {
            QualifiedAction::Signed(action) => self.write_signed(&job, input, pid, action, report),
            interruption => self.write_interruption(&job, input, pid, interruption, report),
        }
    }

    fn write_interruption(
        &self,
        job: &GuestExecuteJob<'_>,
        mut input: Cursor<Vec<u8>>,
        pid: u32,
        action: QualifiedAction,
        report: &mut impl Write,
    ) -> Result<(), ConformanceError> {
        let lines = provider_death::execute(
            &self.client,
            self.admitted.provider(),
            &self.grant,
            job,
            &mut input,
            (pid, self.host.runtime_digest(&self.admitted)),
            || self.host.observe_runtime(),
            |unit, exchanged| {
                if action == QualifiedAction::BrokerKill {
                    self.host.wait_for_started_adapter(unit, exchanged)
                } else {
                    self.host.wait_for_adapter(unit, exchanged)
                }
            },
        )?;
        interruption_rows(action, lines)
            .iter()
            .try_for_each(|line| report_line(report, line))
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
            |unit, exchanged| self.host.wait_for_adapter(unit, exchanged),
        )?;
        let verified = self
            .host
            .check(&self.admitted, &self.grant, &execution, pid, action)?;
        write_verified_report(&mut execution, verified, action, report)
    }
}

/// The report of an interrupted exchange: its own rows, or for a broker kill the rows of a result
/// that the selector could not read, with the act.
fn interruption_rows(action: QualifiedAction, lines: [String; 3]) -> Vec<String> {
    match action {
        QualifiedAction::BrokerKill => {
            let [_, _, agr1] = lines;
            vec![
                "execute\texecuted".to_owned(),
                "outcome\tUnavailableAfterAdmission".to_owned(),
                "events\t".to_owned(),
                agr1,
                "act\tbroker-kill\tdelivered".to_owned(),
            ]
        }
        _ => lines.into(),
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
    let exchange = Exchange {
        client,
        admitted,
        grant,
        job: *job,
    };
    match action {
        SignedCase::Cancel => {
            cancel::execute(&exchange, &mut input, wait).map(|(execution, _)| execution)
        }
        SignedCase::FailInput => input_failure::execute(client, admitted, grant, job, input),
        SignedCase::SignalAdapter => {
            released::execute(&exchange, &mut input, wait, |process, _, _, _| {
                process.signal_qualification_kill().map_err(refused)
            })
            .map(|(execution, (), _)| execution)
        }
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
