use super::*;
use crate::test_support::{Failure, SoftEnv};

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
fn a_failure_exits_one_with_one_line_and_no_output() {
    let mut env = SoftEnv::new();
    env.failure = Some(Failure::Harden);
    assert_eq!(run(&mut env, &["--help"]), 1);
    assert!(env.stdout.is_empty());
    assert_eq!(env.stderr, b"error: process hardening failed\n");
}
