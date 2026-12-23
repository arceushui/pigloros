//! The real Linux environment, observed from outside: each scenario runs in a
//! child process of this test binary, so hardening and descriptor state never
//! reach other tests. The pseudo-terminal scenario needs `/dev/ptmx` and
//! `/dev/pts`, and the full-device scenario needs `/dev/full`.
#![cfg(target_os = "linux")]

use std::error::Error;
use std::fs::File;
use std::io::Write;
use std::process::{Command, Stdio};

use piglor_owner::env::Env;
use piglor_owner::error::CliError;
use piglor_owner::linux_env::LinuxEnv;
use rustix::process::{dumpable_behavior, getrlimit, DumpableBehavior, Resource};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};

type TestResult = Result<(), Box<dyn Error>>;

const SCENARIO: &str = "PIGLOR_OWNER_SCENARIO";
const CHILD: &str = "owner_environment_child";

/// The body of every child process; it does nothing in an ordinary run.
#[test]
fn owner_environment_child() -> TestResult {
    match std::env::var(SCENARIO).as_deref() {
        Ok("pipes") => pipes(),
        Ok("terminals") => {
            terminals();
            Ok(())
        }
        Ok("hardened") => hardened(),
        _ => Ok(()),
    }
}

fn pipes() -> TestResult {
    let mut env = LinuxEnv::from_process();
    assert!(!env.stdin_is_terminal());
    assert!(!env.stdout_is_terminal());
    let input = env.read_stdin(5)?;
    env.write_stdout(&input)?;
    env.write_stderr(b"to-standard-error");
    Ok(())
}

fn terminals() {
    let env = LinuxEnv::from_process();
    assert!(env.stdin_is_terminal());
    assert!(env.stdout_is_terminal());
}

fn hardened() -> TestResult {
    LinuxEnv::from_process().harden()?;
    assert_eq!(dumpable_behavior()?, DumpableBehavior::NotDumpable);
    let limit = getrlimit(Resource::Core);
    assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    Ok(())
}

fn child(scenario: &str) -> Result<Command, Box<dyn Error>> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", CHILD, "--nocapture", "--test-threads=1"])
        .env(SCENARIO, scenario);
    Ok(command)
}

#[test]
fn pipes_are_not_terminals_and_carry_real_bytes_within_the_bound() -> TestResult {
    let mut process = child("pipes")?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    process
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(b"hello world")?;
    let output = process.wait_with_output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("hello"));
    assert!(!stdout.contains("hello world"));
    assert!(String::from_utf8(output.stderr)?.contains("to-standard-error"));
    Ok(())
}

#[test]
fn a_pseudo_terminal_on_stdin_and_stdout_reads_as_terminals() -> TestResult {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let open = || -> Result<File, Box<dyn Error>> {
        Ok(File::options()
            .read(true)
            .write(true)
            .open(name.to_str()?)?)
    };
    let status = child("terminals")?
        .stdin(open()?)
        .stdout(open()?)
        .stderr(Stdio::null())
        .status()?;
    assert!(status.success());
    drop(master);
    Ok(())
}

#[test]
fn hardening_is_visible_in_the_process_state_it_sets() -> TestResult {
    let status = child("hardened")?.stdout(Stdio::null()).status()?;
    assert!(status.success());
    Ok(())
}

#[test]
fn a_device_that_refuses_the_write_is_reported_as_an_output_failure() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_piglor-owner"))
        .arg("--help")
        .stdout(File::options().write(true).open("/dev/full")?)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, b"error: cannot write standard output\n");
    assert_eq!(CliError::OutputFailed.exit_code(), 1);
    Ok(())
}

#[test]
fn help_reaches_a_pipe_byte_for_byte() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_piglor-owner"))
        .arg("--help")
        .output()?;
    assert_eq!(output.stdout, piglor_owner::command::HELP.as_bytes());
    Ok(())
}

#[test]
fn a_process_without_a_controlling_terminal_is_refused_first() -> TestResult {
    let output = Command::new("setsid")
        .arg("--wait")
        .arg(env!("CARGO_BIN_EXE_piglor-owner"))
        .args(["enroll", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "store.db"])
        .env_remove("XDG_STATE_HOME")
        .env_remove("HOME")
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        CliError::InterfaceUnavailable.line().into_bytes()
    );
    Ok(())
}
