//! Anchor and recheck the process systemd reports for the terminal-hold command.

use std::num::NonZeroU32;
use std::time::Duration;

use rustix::process::pidfd_send_signal;
use rustix::process::Signal;

use super::{alive, pidfd_exited, AsFd, Errno, KernelObservationError, MainProcess};
use crate::LauncherFacts;

const EXIT_POLL: Duration = Duration::from_millis(2);

impl MainProcess {
    pub(crate) fn open_terminal_helper(
        pid: NonZeroU32,
        launcher: &LauncherFacts,
    ) -> Result<Self, KernelObservationError> {
        let helper = Self::open(pid.get())?;
        helper.verify_helper_executable(launcher)?;
        Ok(helper)
    }

    pub(crate) fn verify_helper_executable(
        &self,
        launcher: &LauncherFacts,
    ) -> Result<(), KernelObservationError> {
        let pidfd = self.anchor.pidfd.as_fd();
        alive(pidfd)?;
        let executable = self.executable()?;
        if !launcher.matches_executable(&executable) {
            return Err(KernelObservationError::Executable);
        }
        alive(pidfd)
    }

    pub(crate) fn retire_helper(&self) -> Result<(), KernelObservationError> {
        match pidfd_send_signal(&self.anchor.pidfd, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(error) => Err(KernelObservationError::ControlSignal(error)),
        }
    }

    pub(crate) async fn wait_for_helper_exit(&self) -> Result<(), KernelObservationError> {
        wait_until_exited(|| pidfd_exited(self.anchor.pidfd.as_fd())).await
    }
}

async fn wait_until_exited(
    mut exited: impl FnMut() -> Result<bool, KernelObservationError>,
) -> Result<(), KernelObservationError> {
    while !exited()? {
        tokio::time::sleep(EXIT_POLL).await;
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test_fixtures::TestResult;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn the_control_pid_must_run_the_admitted_executable() -> TestResult {
        let file = std::fs::File::open("/proc/self/exe")?;
        let metadata = file.metadata()?;
        let mut launcher = LauncherFacts {
            path: String::new(),
            digest: [0; 32],
            length: metadata.len(),
            identity: (metadata.dev(), metadata.ino()),
        };
        let pid = NonZeroU32::new(std::process::id()).ok_or("the test has no PID")?;
        let helper = MainProcess::open_terminal_helper(pid, &launcher)?;
        launcher.length += 1;
        assert_eq!(
            helper.verify_helper_executable(&launcher),
            Err(KernelObservationError::Executable)
        );
        Ok(())
    }

    #[tokio::test]
    async fn helper_retirement_observes_the_held_pidfd() -> TestResult {
        use std::os::unix::process::ExitStatusExt as _;

        let mut child = echoed_helper()?;
        let observed = async {
            let pid = NonZeroU32::new(child.id()).ok_or("the helper has no PID")?;
            let file = std::fs::File::open(format!("/proc/{pid}/exe"))?;
            let metadata = file.metadata()?;
            let launcher = LauncherFacts {
                path: String::new(),
                digest: [0; 32],
                length: metadata.len(),
                identity: (metadata.dev(), metadata.ino()),
            };
            let helper = MainProcess::open_terminal_helper(pid, &launcher)?;
            helper.retire_helper()?;
            tokio::time::timeout(Duration::from_secs(1), helper.wait_for_helper_exit()).await??;
            Ok::<_, Box<dyn std::error::Error>>(helper)
        }
        .await;
        if observed.is_err() {
            child.kill().ok();
        }
        assert_eq!(child.wait()?.signal(), Some(Signal::KILL.as_raw()));
        // The pidfd still names the retired process, even after it was reaped.
        observed?.retire_helper()?;
        Ok(())
    }

    /// A child known to have completed `exec`: just after `spawn`, its `/proc/<pid>/exe` can
    /// still name this test binary.
    fn echoed_helper() -> TestResult<std::process::Child> {
        use std::process::Stdio;

        let mut child = std::process::Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        if let Err(error) = await_echo(&mut child) {
            child.kill().ok();
            child.wait()?;
            return Err(error.into());
        }
        Ok(child)
    }

    fn await_echo(child: &mut std::process::Child) -> std::io::Result<()> {
        use std::io::{Read as _, Write as _};

        let (stdin, stdout) = child
            .stdin
            .as_mut()
            .zip(child.stdout.as_mut())
            .ok_or_else(|| std::io::Error::other("the helper's stdio was not piped"))?;
        stdin.write_all(b"\n")?;
        stdout.read_exact(&mut [0])
    }

    fn dead_helper() -> TestResult<MainProcess> {
        let mut child = std::process::Command::new("sleep").arg("90").spawn()?;
        let helper = MainProcess::open(child.id())?;
        child.kill()?;
        child.wait()?;
        Ok(helper)
    }

    fn own_launcher() -> TestResult<LauncherFacts> {
        let metadata = std::fs::File::open("/proc/self/exe")?.metadata()?;
        Ok(LauncherFacts {
            path: String::new(),
            digest: [0; 32],
            length: metadata.len(),
            identity: (metadata.dev(), metadata.ino()),
        })
    }

    #[test]
    fn a_helper_that_exited_is_not_the_admitted_executable() -> TestResult {
        let helper = dead_helper()?;
        assert_eq!(
            helper.verify_helper_executable(&own_launcher()?),
            Err(KernelObservationError::Exited)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_helper_that_exited_has_already_retired() -> TestResult {
        let helper = dead_helper()?;
        helper.retire_helper()?;
        helper.wait_for_helper_exit().await?;
        Ok(())
    }

    #[test]
    fn an_unreadable_executable_or_signal_refusal_is_not_hidden() -> TestResult {
        if rustix::process::getuid().is_root() {
            return Ok(());
        }
        let init = MainProcess::open(1)?;
        assert_eq!(
            init.verify_helper_executable(&own_launcher()?),
            Err(KernelObservationError::Executable)
        );
        assert_eq!(
            init.retire_helper(),
            Err(KernelObservationError::ControlSignal(Errno::PERM))
        );
        Ok(())
    }

    #[tokio::test]
    async fn waiting_for_a_helper_returns_only_once_it_has_exited() -> TestResult {
        let mut child = std::process::Command::new("sleep").arg("90").spawn()?;
        let helper = MainProcess::open(child.id())?;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), helper.wait_for_helper_exit())
                .await
                .is_err()
        );
        child.kill()?;
        child.wait()?;
        assert_eq!(helper.wait_for_helper_exit().await, Ok(()));
        Ok(())
    }

    #[test]
    fn a_helper_that_has_exited_is_not_opened() -> TestResult {
        let mut child = std::process::Command::new("true").spawn()?;
        let pid = NonZeroU32::new(child.id()).ok_or("the child has no PID")?;
        child.wait()?;
        assert!(matches!(
            MainProcess::open_terminal_helper(pid, &own_launcher()?),
            Err(KernelObservationError::Pidfd(Errno::SRCH))
        ));
        Ok(())
    }

    #[test]
    fn a_helper_with_another_executable_is_not_opened() -> TestResult {
        let mut launcher = own_launcher()?;
        launcher.length += 1;
        let pid = NonZeroU32::new(std::process::id()).ok_or("the test has no PID")?;
        assert!(matches!(
            MainProcess::open_terminal_helper(pid, &launcher),
            Err(KernelObservationError::Executable)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn waiting_for_exit_polls_until_exited_and_surfaces_a_failed_poll() {
        let mut polls = 0;
        let waited = wait_until_exited(|| {
            polls += 1;
            Ok(polls == 3)
        })
        .await;
        assert_eq!((waited, polls), (Ok(()), 3));
        assert_eq!(
            wait_until_exited(|| Err(KernelObservationError::Exited)).await,
            Err(KernelObservationError::Exited)
        );
    }
}
