use super::*;
use crate::test_support::{Failure, Installed, SoftEnv, TestResult};

fn run(env: &mut SoftEnv, args: &[&str]) -> u8 {
    execute(env, args.iter().map(OsString::from))
}

#[test]
fn help_prints_the_usage_and_succeeds() {
    let mut env = SoftEnv::new();
    assert_eq!(run(&mut env, &["--help"]), 0);
    assert_eq!(env.stdout, HELP.as_bytes());
    assert!(env.stderr.is_empty());
}

#[test]
fn a_usage_error_exits_two_with_one_line_and_no_output() {
    let mut env = SoftEnv::new();
    assert_eq!(run(&mut env, &["bogus"]), 2);
    assert!(env.stdout.is_empty());
    assert_eq!(env.stderr, b"error: unknown command\n");
}

#[test]
fn a_failed_hardening_stops_a_command_with_one_line_and_no_output() {
    let mut env = SoftEnv::new();
    env.terminal = Some(Vec::new());
    env.failure = Some(Failure::Harden);
    assert_eq!(
        run(&mut env, &["enroll", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "s.db"]),
        1
    );
    assert!(env.stdout.is_empty());
    assert_eq!(env.stderr, b"error: process hardening failed\n");
}

#[test]
fn help_does_not_need_hardening() {
    let mut env = SoftEnv::new();
    env.failure = Some(Failure::Harden);
    assert_eq!(run(&mut env, &["--help"]), 0);
    assert_eq!(env.stdout, HELP.as_bytes());
}

#[test]
fn a_hardened_process_runs_the_command_and_reports_its_status() -> TestResult {
    let fixture = Installed::new()?;
    let subject = fixture.subject.to_string();
    let store = fixture.store_path();
    let store = store.to_str().ok_or("path")?;
    let mut env = fixture.env();
    env.terminal = Some(Vec::new());
    assert_eq!(run(&mut env, &["enroll", &subject, store]), 0);
    assert!(env.stdout.is_empty());
    assert!(env.stderr.is_empty());
    Ok(())
}
