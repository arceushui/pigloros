use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};

use super::*;
use crate::test_support::TestResult;

const FIDO: [u8; 34] = [
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

fn env_with(root: &Path, tty: &str, xdg: Option<&str>, home: Option<&str>) -> LinuxEnv {
    LinuxEnv::new(
        root.join("sys"),
        root.join("dev"),
        tty.into(),
        xdg.map(OsString::from),
        home.map(OsString::from),
    )
}

fn with_device(root: &Path) -> TestResult {
    let device = root.join("sys/hidraw0/device");
    std::fs::create_dir_all(&device)?;
    std::fs::write(device.join("report_descriptor"), FIDO)?;
    std::fs::create_dir_all(root.join("dev"))?;
    std::fs::write(root.join("dev/hidraw0"), b"")?;
    Ok(())
}

#[test]
fn the_state_directory_is_the_parent_of_the_e16_leaf() {
    assert_eq!(
        env_with(Path::new("/"), TTY, Some("/state"), Some("/home/u")).state_directory(),
        Ok(PathBuf::from("/state"))
    );
    assert_eq!(
        env_with(Path::new("/"), TTY, None, Some("/home/u")).state_directory(),
        Ok(PathBuf::from("/home/u/.local/state"))
    );
    for (xdg, home) in [(None, None), (Some("relative"), None), (None, Some("rel"))] {
        assert_eq!(
            env_with(Path::new("/"), TTY, xdg, home).state_directory(),
            Err(CliError::StateDirectoryUnavailable)
        );
    }
}

#[test]
fn the_process_environment_reads_its_variables_and_the_streams_answer() {
    let mut env = LinuxEnv::from_process();
    let stdin_terminal = env.stdin_is_terminal();
    assert_eq!(stdin_terminal, env.stdin_is_terminal());
    let stdout_terminal = env.stdout_is_terminal();
    assert_eq!(stdout_terminal, env.stdout_is_terminal());
    assert_eq!(env.read_stdin(0), Ok(Vec::new()));
    assert_eq!(env.write_stdout(&[]), Ok(()));
    env.write_stderr(&[]);
    let _clock = env.clock();
    let _random = env.random();
}

#[test]
fn hardening_succeeds() {
    assert_eq!(LinuxEnv::from_process().harden(), Ok(()));
}

#[test]
fn no_device_and_no_terminal_leave_no_authenticator() -> TestResult {
    let root = tempfile::tempdir()?;
    std::fs::create_dir_all(root.path().join("sys"))?;
    let mut env = env_with(root.path(), TTY, None, None);
    assert_eq!(
        env.authenticator().err(),
        Some(CliError::AuthenticatorUnavailable)
    );
    with_device(root.path())?;
    for tty in ["/dev/null", "/nonexistent/tty"] {
        let mut env = env_with(root.path(), tty, None, None);
        assert_eq!(
            env.authenticator().err(),
            Some(CliError::AuthenticatorUnavailable)
        );
    }
    Ok(())
}

#[test]
fn a_device_and_a_terminal_open_the_authenticator() -> TestResult {
    let root = tempfile::tempdir()?;
    with_device(root.path())?;
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let tty = name.to_str()?;
    let mut env = env_with(root.path(), tty, None, None);
    assert!(env.authenticator().is_ok());
    drop(master);
    Ok(())
}
