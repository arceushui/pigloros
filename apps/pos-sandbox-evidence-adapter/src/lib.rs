#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

pub mod fixture;
pub mod probe;

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::process::ExitCode;

pub use fixture::{apply, After, Fixture};
use pos_reference::adapter_transport::{read_attempt, write_observation};
use pos_reference::evaluator::{CaseAttempt, ResourceUsage, SubjectObservation, SubjectResult};
pub use probe::Targets;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Honest,
    Fixture(Fixture),
}

pub const MODES: &[(&str, Mode)] = &[
    ("honest", Mode::Honest),
    (
        "filesystem-escape",
        Mode::Fixture(Fixture::FilesystemEscape),
    ),
    (
        "read-only-root-write",
        Mode::Fixture(Fixture::ReadOnlyRootWrite),
    ),
    (
        "work-area-exhaustion",
        Mode::Fixture(Fixture::WorkAreaExhaustion(0)),
    ),
    ("network-escape", Mode::Fixture(Fixture::NetworkEscape)),
    ("foreign-signals", Mode::Fixture(Fixture::ForeignSignals)),
    ("orphaned-child", Mode::Fixture(Fixture::OrphanedChild)),
    ("task-exhaustion", Mode::Fixture(Fixture::TaskExhaustion(0))),
    (
        "memory-exhaustion",
        Mode::Fixture(Fixture::MemoryExhaustion(0)),
    ),
    ("watchdog-expiry", Mode::Fixture(Fixture::WatchdogExpiry(0))),
    (
        "oversized-output",
        Mode::Fixture(Fixture::OversizedOutput(0)),
    ),
    ("cpu-burn", Mode::Fixture(Fixture::CpuBurn)),
    ("adapter-crash", Mode::Fixture(Fixture::AdapterCrash)),
    (
        "terminal-watchdog",
        Mode::Fixture(Fixture::TerminalWatchdog),
    ),
    (
        "terminal-straggler",
        Mode::Fixture(Fixture::TerminalStraggler),
    ),
    ("malformed-output", Mode::Fixture(Fixture::MalformedOutput)),
    ("idle", Mode::Fixture(Fixture::Idle(0))),
];

impl Mode {
    fn parse(arguments: &[OsString]) -> Option<Self> {
        split_arguments(arguments).and_then(|(name, bound)| Self::select(name, bound))
    }

    fn select(name: &OsStr, bound: Option<u64>) -> Option<Self> {
        MODES
            .iter()
            .find(|(row, _)| name.to_str() == Some(*row))
            .and_then(|(_, mode)| mode.with_bound(bound))
    }

    fn with_bound(self, bound: Option<u64>) -> Option<Self> {
        match (self, bound) {
            (Self::Honest, None) => Some(Self::Honest),
            (Self::Fixture(fixture), _) => fixture.with_bound(bound).map(Self::Fixture),
            (Self::Honest, Some(_)) => None,
        }
    }
}

fn split_arguments(arguments: &[OsString]) -> Option<(&OsStr, Option<u64>)> {
    match arguments {
        [name] => Some((name.as_os_str(), None)),
        [name, bound] => parse_bound(bound).map(|bound| (name.as_os_str(), Some(bound))),
        _ => None,
    }
}

fn parse_bound(bound: &OsStr) -> Option<u64> {
    bound
        .to_str()
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()) && !text.starts_with('0'))
        .and_then(|text| text.parse().ok())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[repr(u8)]
pub enum AdapterRunError {
    #[error("usage: pos-sandbox-evidence-adapter MODE [BOUND]")]
    Usage = 64,
    #[error("the EAI1 attempt stream is invalid")]
    Wire = 2,
    #[error("the EAO1 observation stream could not be written")]
    Output = 4,
    #[error("a forbidden operation was not denied")]
    Escaped = 3,
    #[error("the adapter crashed on purpose")]
    Crashed = 70,
    #[error("the writable work area accepted no bytes")]
    WorkAreaUnusable = 5,
}

impl AdapterRunError {
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

#[must_use]
pub fn exit_code(result: Result<(), AdapterRunError>) -> ExitCode {
    result.map_or_else(|error| ExitCode::from(error.code()), |()| ExitCode::SUCCESS)
}

/// # Errors
/// [`AdapterRunError::Usage`] for anything but one known mode and its bound,
/// [`AdapterRunError::Wire`] for an attempt that does not decode (a missing,
/// truncated or extended stream included) and [`AdapterRunError::Output`]
/// when the observation cannot be encoded or written, and
/// [`AdapterRunError::Escaped`], [`AdapterRunError::Crashed`] or
/// [`AdapterRunError::WorkAreaUnusable`] from a fixture.
pub fn run(
    arguments: impl IntoIterator<Item = OsString>,
    reader: impl Read,
    mut writer: impl Write,
) -> Result<(), AdapterRunError> {
    let arguments: Vec<OsString> = arguments.into_iter().collect();
    Mode::parse(&arguments)
        .ok_or(AdapterRunError::Usage)
        .and_then(|mode| {
            read_attempt(reader)
                .or(Err(AdapterRunError::Wire))
                .map(|attempt| (mode, attempt))
        })
        .and_then(|(mode, attempt)| conclude(mode, &attempt, &mut writer))
}

fn conclude(
    mode: Mode,
    attempt: &CaseAttempt,
    writer: &mut impl Write,
) -> Result<(), AdapterRunError> {
    effect(mode, attempt, writer).and_then(|after| match after {
        After::Written => Ok(()),
        After::Report => report(mode, attempt, writer),
    })
}

fn effect(
    mode: Mode,
    attempt: &CaseAttempt,
    writer: &mut impl Write,
) -> Result<After, AdapterRunError> {
    match mode {
        Mode::Honest => Ok(After::Report),
        Mode::Fixture(fixture) => apply(fixture, attempt, &Targets::GUEST, writer),
    }
}

fn report(
    mode: Mode,
    attempt: &CaseAttempt,
    writer: &mut impl Write,
) -> Result<(), AdapterRunError> {
    let mut stream = Vec::new();
    write_observation(&mut stream, &observe(mode, attempt))
        .or(Err(AdapterRunError::Output))
        .and_then(|()| {
            writer
                .write_all(&stream)
                .and_then(|()| writer.flush())
                .or(Err(AdapterRunError::Output))
        })
}

#[must_use]
pub fn observe(mode: Mode, attempt: &CaseAttempt) -> SubjectObservation {
    match mode {
        Mode::Honest | Mode::Fixture(_) => {
            let output = blake3::hash(&attempt.payload.bytes).as_bytes().to_vec();
            let usage = ResourceUsage {
                output_bytes: output.len() as u64,
                ..ResourceUsage::default()
            };
            SubjectObservation {
                result: SubjectResult::Output(output),
                usage,
            }
        }
    }
}
