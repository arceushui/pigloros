//! Witness the authenticated attempt's adapter after `ReleaseV1`.

use std::future::Future;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use pos_reference::provider_transport::guest::{
    GuestCommitment, GuestExchange, GuestExecuteJob, GuestExecution, GuestInstantClock,
};
use pos_reference::sandbox_provider_protocol::{AdmittedSandboxProvider, SandboxExecuteRequest};

use super::{refused, ConformanceError, EXECUTE_WINDOW};
use crate::{
    MainProcess, SystemdTransientUnitTransport, TransientServiceUnitName, UnitIdentitySource,
};

const ADAPTER_PATH: &str = "/adapter";
const RELEASE_WINDOW: Duration = Duration::from_mins(2);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(super) fn execute<T: Send>(
    client: &(impl GuestExchange + Sync),
    admitted: &AdmittedSandboxProvider,
    grant: &GuestCommitment,
    job: &GuestExecuteJob<'_>,
    input: &mut Cursor<Vec<u8>>,
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<MainProcess, ConformanceError>
        + Send,
    effect: impl FnOnce(MainProcess, [u8; 16], [u8; 32]) -> Result<T, ConformanceError> + Send,
) -> Result<(GuestExecution, T, [u8; 16]), ConformanceError> {
    let staged = SandboxExecuteRequest::from_canonical_cbor(job.spx1).map_err(refused)?;
    let attempt_id = staged.attempt_id;
    let unit = TransientServiceUnitName::from_attempt_id(attempt_id).map_err(refused)?;
    let (notify, authenticated_grant) = sync_channel(1);
    let exchanged = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let ended = &exchanged;
        let worker = scope.spawn(move || {
            let agr1_digest = authenticated_grant
                .recv_timeout(EXECUTE_WINDOW.saturating_add(grant.watchdog))
                .map_err(refused)?;
            let process = wait(&unit, ended)?;
            effect(process, attempt_id, agr1_digest)
        });
        let execution = client.execute_observing_grant(
            admitted,
            grant,
            job,
            input,
            (&GuestInstantClock::start(), EXECUTE_WINDOW),
            move |digest| {
                notify.try_send(digest).ok();
            },
        );
        let execution = execution.map_err(refused);
        exchanged.store(true, Ordering::Release);
        let effected = worker
            .join()
            .map_err(|_| refused("the released adapter observer stopped unexpectedly"));
        Ok((execution?, effected??, attempt_id))
    })
}

/// Wait for the released adapter until `RELEASE_WINDOW` passes or `exchanged` is set, which
/// ends the wait: the exchange's own result then explains why no adapter appeared.
pub(super) fn wait_for_adapter(
    unit: &TransientServiceUnitName,
    exchanged: &AtomicBool,
) -> Result<MainProcess, ConformanceError> {
    let runtime = crate::packaged_conformance::runtime()?;
    runtime.block_on(async {
        tokio::time::timeout(RELEASE_WINDOW, poll_for_adapter(unit, exchanged))
            .await
            .map_err(|_| refused("the released adapter did not appear in its attempt unit"))?
    })
}

async fn poll_for_adapter(
    unit: &TransientServiceUnitName,
    exchanged: &AtomicBool,
) -> Result<MainProcess, ConformanceError> {
    let transport = SystemdTransientUnitTransport::connect_system()
        .await
        .map_err(refused)?;
    let found = poll_until_exchanged(exchanged, || {
        adapter_is_main_process(&transport, unit, ADAPTER_PATH)
    })
    .await;
    found
}

async fn poll_until_exchanged<T, F: Future<Output = Option<T>>>(
    exchanged: &AtomicBool,
    mut probe: impl FnMut() -> F,
) -> Result<T, ConformanceError> {
    while !exchanged.load(Ordering::Acquire) {
        if let Some(found) = probe().await {
            return Ok(found);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    Err(refused(
        "the exchange ended before the released adapter appeared",
    ))
}

/// Bracket the retained process descriptor by reads of the same unit invocation.
async fn adapter_is_main_process(
    transport: &(impl UnitIdentitySource + Sync),
    unit: &TransientServiceUnitName,
    adapter_path: &str,
) -> Option<MainProcess> {
    let identity = unit_identity(transport, unit).await?;
    let process = MainProcess::open(identity.1).ok()?;
    if !running_adapter(&process, adapter_path)? {
        return None;
    }
    let latest = unit_identity(transport, unit).await;
    latest
        .filter(|current| *current == identity)
        .map(|_| process)
}

async fn unit_identity(
    transport: &(impl UnitIdentitySource + Sync),
    unit: &TransientServiceUnitName,
) -> Option<([u8; 16], u32)> {
    let invocation = transport.invocation_id(unit).await.ok()?;
    let pid = transport.main_pid(unit).await.ok()?;
    (invocation != [0; 16]).then_some((invocation, pid))
}

fn running_adapter(process: &MainProcess, adapter_path: &str) -> Option<bool> {
    let executable = process.executable().ok()?;
    let image = crate::launcher::process_identity::descriptor_identity(executable)?;
    let adapter = process.adapter(adapter_path).ok()?;
    let termination_handler = process.catches_termination().ok()?;
    Some((image, termination_handler) == (adapter, true))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::{self, BufRead as _, BufReader};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;

    use super::*;
    use crate::test_fixtures::TestResult;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                self.0.kill().ok();
            }
            self.0.wait().ok();
        }
    }

    struct Unit {
        pid: u32,
        invocations: Mutex<std::array::IntoIter<[u8; 16], 2>>,
    }

    impl UnitIdentitySource for Unit {
        type Error = io::Error;

        async fn main_pid(&self, _: &TransientServiceUnitName) -> io::Result<u32> {
            Ok(self.pid)
        }

        async fn invocation_id(&self, _: &TransientServiceUnitName) -> io::Result<[u8; 16]> {
            self.invocations
                .lock()
                .map_err(|_| io::Error::other("poisoned test invocation list"))?
                .next()
                .ok_or_else(|| io::Error::other("test invocation list exhausted"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_adapter_ends_when_the_exchange_does() -> TestResult {
        let exchanged = AtomicBool::new(false);
        let mut polls = 0_u32;
        let waited = poll_until_exchanged(&exchanged, || {
            polls += 1;
            if polls == 3 {
                exchanged.store(true, Ordering::Release);
            }
            std::future::ready(None::<u8>)
        })
        .await;
        assert!(waited.is_err());
        assert_eq!(polls, 3);
        let found =
            poll_until_exchanged(&AtomicBool::new(false), || std::future::ready(Some(7_u8)))
                .await?;
        assert_eq!(found, 7);
        let ended =
            poll_until_exchanged(&AtomicBool::new(true), || std::future::ready(Some(7_u8))).await;
        assert!(ended.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn only_the_same_released_invocation_supplies_a_signal_target() -> TestResult {
        let mut child = ChildGuard(
            Command::new("/bin/sh")
                .args(["-c", "trap 'exit 0' TERM; printf 'ready\n'; read -r unused"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let stdout = child.0.stdout.take().ok_or("missing child stdout")?;
        let mut ready = String::new();
        BufReader::new(stdout).read_line(&mut ready)?;
        assert_eq!(ready, "ready\n");
        let pid = child.0.id();
        let executable = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        let executable = executable.to_str().ok_or("invalid test executable path")?;
        let name = TransientServiceUnitName::from_attempt_id([3; 16])?;
        for invocations in [[[0; 16], [1; 16]], [[1; 16], [2; 16]]] {
            let unit = Unit {
                pid,
                invocations: Mutex::new(invocations.into_iter()),
            };
            assert!(adapter_is_main_process(&unit, &name, executable)
                .await
                .is_none());
        }
        let unit = Unit {
            pid,
            invocations: Mutex::new([[1; 16]; 2].into_iter()),
        };
        let target = adapter_is_main_process(&unit, &name, executable)
            .await
            .ok_or("the unchanged invocation did not supply its process")?;
        target.signal_qualification_kill()?;
        assert_eq!(
            child.0.wait()?.signal(),
            Some(rustix::process::Signal::KILL.as_raw()),
        );
        Ok(())
    }
}
