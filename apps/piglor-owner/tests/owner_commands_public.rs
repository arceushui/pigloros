//! The Linux owner executable: help, the usage exit status and the fixed
//! error line, with empty standard output on failure.
#![cfg(target_os = "linux")]

use std::process::Command;

fn owner() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_piglor-owner"));
    command.env_remove("XDG_STATE_HOME").env_remove("HOME");
    command
}

#[test]
fn help_prints_the_usage_and_succeeds() -> Result<(), Box<dyn std::error::Error>> {
    let output = owner().arg("--help").output()?;
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8(output.stdout)?.starts_with("usage: piglor-owner "));
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
fn a_usage_error_exits_two_with_one_fixed_line() -> Result<(), Box<dyn std::error::Error>> {
    let output = owner().output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"error: missing command\n");
    Ok(())
}

#[test]
fn an_invalid_argument_exits_two_with_one_fixed_line() -> Result<(), Box<dyn std::error::Error>> {
    let output = owner()
        .args(["enroll", "not-a-subject", "store.db"])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"error: invalid subject id\n");
    Ok(())
}
