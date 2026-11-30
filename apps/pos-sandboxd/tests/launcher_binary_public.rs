//! The `pos-sandboxd` binary's launcher mode, driven as a real process.
//!
//! The binary is statically linked and root-bound in production. These tests
//! run it unprivileged, so every launch ends before the adapter could run;
//! each asserts the exact refusal. The in-process tests in `pos-sandboxd`
//! cover the full ready/release exchange against real sockets.

use std::{
    error::Error,
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use pos_reference::sandbox_provider_protocol::{
    fdl1_digest, FdIdentity, FdLayoutEntry, FdRole, LaunchParameters, SandboxExecutionMode,
};
use rustix::net::{socketpair, AddressFamily, SocketFlags, SocketType};

type TestResult = Result<(), Box<dyn Error>>;

const BINARY: &str = env!("CARGO_BIN_EXE_pos-sandboxd");

struct RunningChild(Child);

impl Drop for RunningChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            self.0.kill().ok();
        }
        self.0.wait().ok();
    }
}

fn lpv1_hex() -> Result<String, Box<dyn Error>> {
    let layout = [FdLayoutEntry {
        fd_number: 3,
        role: FdRole::Release,
    }];
    let parameters = LaunchParameters::new(
        [1; 16],
        std::array::from_fn(|_| 2),
        [3; 32],
        "/adapter".to_owned(),
        vec!["--serve".to_owned()],
        fdl1_digest(SandboxExecutionMode::AirGapped, &layout)?,
        FdIdentity {
            mount_id: 1,
            inode: 2,
        },
    )?;
    Ok(hex(&parameters.to_canonical_cbor()?))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|nibble| char::from(DIGITS[usize::from(nibble)]))
        .collect()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn no_mode_and_unknown_modes_print_usage_and_exit_two() -> TestResult {
    for arguments in [
        &[][..],
        &["serve"][..],
        &["serve", "00"][..],
        &["launch-barrier"][..],
    ] {
        let output = Command::new(BINARY).args(arguments).output()?;
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(stderr(&output).starts_with("usage: pos-sandboxd launch-barrier"));
    }
    let extra = Command::new(BINARY)
        .args(["launch-barrier", "00", "extra"])
        .output()?;
    assert_eq!(extra.status.code(), Some(2));
    let extra = Command::new(BINARY)
        .args(["terminal-hold", "extra"])
        .output()?;
    assert_eq!(extra.status.code(), Some(2));
    Ok(())
}

#[test]
fn terminal_hold_keeps_the_binary_alive_until_stopped() -> TestResult {
    let mut child = RunningChild(
        Command::new(BINARY)
            .arg("terminal-hold")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let entry_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            child.0.try_wait()?.is_none(),
            "terminal-hold exited before sleeping"
        );
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.0.id()))?;
        let state = stat
            .rsplit_once(") ")
            .and_then(|(_, fields)| fields.chars().next());
        if state == Some('S') {
            break;
        }
        assert!(
            Instant::now() < entry_deadline,
            "terminal-hold did not enter sleep"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < deadline {
        assert!(child.0.try_wait()?.is_none(), "terminal-hold exited early");
        thread::sleep(Duration::from_millis(10));
    }
    child.0.kill()?;
    let status = child.0.wait()?;
    assert!(!status.success());
    Ok(())
}

#[test]
fn terminal_hold_exits_successfully_after_its_bound() -> TestResult {
    let mut child = RunningChild(
        Command::new(BINARY)
            .arg("terminal-hold")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let started = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(35);
    loop {
        if let Some(status) = child.0.try_wait()? {
            assert!(status.success(), "terminal-hold exited with {status}");
            assert!(
                started.elapsed() >= pos_sandboxd::launcher::TERMINAL_HOLD_LIMIT,
                "terminal-hold exited before its bound"
            );
            return Ok(());
        }
        assert!(
            Instant::now() < deadline,
            "terminal-hold did not exit after its bound"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_malformed_or_non_utf8_lpv1_is_refused() -> TestResult {
    for argument in [
        OsStr::new("zz"),
        OsStr::new("00"),
        OsStr::from_bytes(&[0xff]),
    ] {
        let output = Command::new(BINARY)
            .arg("launch-barrier")
            .arg(argument)
            .output()?;
        assert_eq!(output.status.code(), Some(64));
        assert_eq!(
            stderr(&output),
            "pos-sandboxd: launch parameters are not a valid LPV1\n"
        );
    }
    Ok(())
}

#[test]
fn a_launch_without_the_systemd_environment_is_refused() -> TestResult {
    let output = Command::new(BINARY)
        .args(["launch-barrier", &lpv1_hex()?])
        .env_clear()
        .output()?;
    assert_eq!(output.status.code(), Some(65));
    assert_eq!(
        stderr(&output),
        "pos-sandboxd: launch environment is invalid\n"
    );
    Ok(())
}

#[test]
fn a_launch_for_another_pid_is_refused() -> TestResult {
    let output = Command::new(BINARY)
        .args(["launch-barrier", &lpv1_hex()?])
        .env_clear()
        .env("LISTEN_PID", "1")
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "piglor-release-v1")
        .env("INVOCATION_ID", "0123456789abcdef0123456789abcdef")
        .output()?;
    assert_eq!(output.status.code(), Some(65));
    assert_eq!(
        stderr(&output),
        "pos-sandboxd: launch environment is invalid\n"
    );
    Ok(())
}

/// Start the launcher through `bash` so `LISTEN_PID` can name the launcher's own
/// pid (`bash` execs the binary and keeps its pid) and the release socket is
/// descriptor 3. The provider end is closed first, so the launch can never
/// block, and the peer is not the provider named in LPV1, so the peer check refuses.
#[test]
fn an_adopted_release_channel_from_another_process_is_refused() -> TestResult {
    let (provider, launcher) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    drop(provider);
    // Every inherited descriptor above 3 (the test runner's pipes, for
    // example) is closed first, so the layout check sees only the release
    // channel. Bash is used because dash cannot close descriptors above 9.
    let script = r#"exec 3<&0 0</dev/null
for entry in /proc/$$/fd/*; do
  number=${entry##*/}
  if [ "$number" -gt 3 ]; then eval "exec $number>&-" 2>/dev/null; fi
done
LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=piglor-release-v1 \
INVOCATION_ID=0123456789abcdef0123456789abcdef exec "$0" launch-barrier "$1""#;
    let output = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg(BINARY)
        .arg(lpv1_hex()?)
        .stdin(Stdio::from(launcher))
        .output()?;
    // The peer of the channel is this test, whose pidfd identity is not the one LPV1 names for the
    // provider, so the refusal is the peer check (status 67), as root or not.
    assert_eq!(output.status.code(), Some(67), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "pos-sandboxd: release channel peer is not the provider\n"
    );
    Ok(())
}
