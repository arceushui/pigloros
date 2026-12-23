use std::path::Path;

use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};

use pos_owner_bridge::{MonotonicClock, SecureRandom};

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
fn the_state_base_names_how_the_e16_leaf_is_opened() {
    assert_eq!(
        env_with(Path::new("/"), TTY, Some("/state"), Some("/home/u")).state_base(),
        Ok(OwnerStateBase::Directory(PathBuf::from("/state")))
    );
    assert_eq!(
        env_with(Path::new("/"), TTY, None, Some("/home/u")).state_base(),
        Ok(OwnerStateBase::Home(PathBuf::from("/home/u")))
    );
    for (xdg, home) in [(None, None), (Some("relative"), None), (None, Some("rel"))] {
        assert_eq!(
            env_with(Path::new("/"), TTY, xdg, home).state_base(),
            Err(CliError::StateDirectoryUnavailable)
        );
    }
}

#[test]
fn the_environment_hands_out_the_system_clock_and_randomness() {
    let mut env = LinuxEnv::from_process();
    let before = env.clock().now();
    assert!(env.clock().now() >= before);
    let mut bytes = [0_u8; 32];
    assert_eq!(env.random().fill(&mut bytes), Ok(()));
    assert_ne!(bytes, [0_u8; 32]);
}

#[test]
fn the_terminal_opens_at_its_path_and_is_unavailable_without_one() {
    let mut env = env_with(Path::new("/"), "/dev/null", None, None);
    assert!(env
        .terminal()
        .is_ok_and(|mut terminal| terminal.write_all(b"x").is_ok()));
    let mut env = env_with(Path::new("/"), "/nonexistent/tty", None, None);
    assert_eq!(env.terminal().err(), Some(CliError::InterfaceUnavailable));
}

#[test]
fn only_a_real_terminal_satisfies_the_requirement() {
    for tty in ["/dev/null", "/nonexistent/tty"] {
        let mut env = env_with(Path::new("/"), tty, None, None);
        assert_eq!(env.require_terminal(), Err(CliError::InterfaceUnavailable));
    }
}

#[test]
fn a_rejected_descriptor_is_not_kept() -> TestResult {
    let root = tempfile::tempdir()?;
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let link = root.path().join("tty");
    std::os::unix::fs::symlink("/dev/null", &link)?;
    let mut env = env_with(root.path(), link.to_str().ok_or("path")?, None, None);
    assert_eq!(env.require_terminal(), Err(CliError::InterfaceUnavailable));
    std::fs::remove_file(&link)?;
    std::os::unix::fs::symlink(name.to_str()?, &link)?;
    assert_eq!(env.require_terminal(), Ok(()));
    drop(master);
    Ok(())
}

#[test]
fn the_required_terminal_is_the_one_used_afterwards() -> TestResult {
    let root = tempfile::tempdir()?;
    with_device(root.path())?;
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let link = root.path().join("tty");
    std::os::unix::fs::symlink(name.to_str()?, &link)?;
    let mut env = env_with(root.path(), link.to_str().ok_or("path")?, None, None);
    assert_eq!(env.require_terminal(), Ok(()));
    std::fs::remove_file(&link)?;
    assert!(env.authenticator().is_ok());
    let terminal = env.terminal()?;
    assert!(!rustix::fs::fcntl_getfl(&terminal)?.contains(OFlags::NONBLOCK));
    drop(master);
    Ok(())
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
fn a_fake_device_and_a_pseudo_terminal_from_dev_ptmx_open_the_authenticator() -> TestResult {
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

#[test]
fn input_left_on_the_terminal_is_discarded() -> TestResult {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let tty = name.to_str()?;
    let mut env = env_with(Path::new("/"), tty, None, None);
    let mut terminal = env.terminal()?;
    let mut writer = File::from(master.try_clone()?);
    writer.write_all(&[b'A'; 100])?;
    writer.write_all(b"\n")?;
    let mut head = [0_u8; 65];
    terminal.read_exact(&mut head)?;
    terminal.discard_input();
    let mut rest = File::options()
        .read(true)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits().cast_signed())
        .open(tty)?;
    let mut buffer = [0_u8; 64];
    assert_eq!(
        rest.read(&mut buffer).err().map(|error| error.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    drop(master);
    Ok(())
}
