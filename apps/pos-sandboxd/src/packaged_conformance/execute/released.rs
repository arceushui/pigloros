//! Witness the authenticated attempt's adapter after `ReleaseV1`.

use std::fmt::Display;
use std::future::Future;
use std::io::{Read, Seek};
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

/// One attempt's exchange with the provider: the guest client, the admitted provider, the grant
/// commitment and the execute job.
pub(super) struct Exchange<'a, Client> {
    pub(super) client: &'a Client,
    pub(super) admitted: &'a AdmittedSandboxProvider,
    pub(super) grant: &'a GuestCommitment,
    pub(super) job: GuestExecuteJob<'a>,
}

pub(super) fn execute<Adapter, T: Send>(
    exchange: &Exchange<'_, impl GuestExchange + Sync>,
    input: &mut (impl Read + Seek),
    wait: impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<Adapter, ConformanceError>
        + Send,
    effect: impl FnOnce(Adapter, [u8; 16], [u8; 32], &AtomicBool) -> Result<T, ConformanceError> + Send,
) -> Result<(GuestExecution, T, [u8; 16]), ConformanceError> {
    execute_holding(exchange, input, || {}, (wait, effect))
}

/// [`execute`], calling `on_grant` on the exchange's own thread as soon as the grant is
/// authenticated, before the exchange sends its input.
pub(super) fn execute_holding<Adapter, T: Send>(
    exchange: &Exchange<'_, impl GuestExchange + Sync>,
    input: &mut (impl Read + Seek),
    mut on_grant: impl FnMut(),
    (wait, effect): (
        impl FnOnce(&TransientServiceUnitName, &AtomicBool) -> Result<Adapter, ConformanceError> + Send,
        impl FnOnce(Adapter, [u8; 16], [u8; 32], &AtomicBool) -> Result<T, ConformanceError> + Send,
    ),
) -> Result<(GuestExecution, T, [u8; 16]), ConformanceError> {
    let Exchange {
        client,
        admitted,
        grant,
        job,
    } = exchange;
    let (attempt_id, unit) = staged_unit(job.spx1)?;
    let (notify, authenticated_grant) = sync_channel(1);
    let exchanged = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let ended = &exchanged;
        let worker = scope.spawn(move || {
            let agr1_digest = authenticated_grant
                .recv_timeout(EXECUTE_WINDOW.saturating_add(grant.watchdog))
                .map_err(refused)?;
            let process = wait(&unit, ended)?;
            effect(process, attempt_id, agr1_digest, ended)
        });
        let execution = client.execute_observing_grant(
            admitted,
            grant,
            job,
            input,
            (&GuestInstantClock::start(), EXECUTE_WINDOW),
            move |digest| {
                on_grant();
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

pub(super) fn staged_unit(
    spx1: &[u8],
) -> Result<([u8; 16], TransientServiceUnitName), ConformanceError> {
    SandboxExecuteRequest::from_canonical_cbor(spx1)
        .map_err(refused)
        .and_then(|staged| {
            TransientServiceUnitName::from_attempt_id(staged.attempt_id)
                .map_err(refused)
                .map(|unit| (staged.attempt_id, unit))
        })
}

/// Wait for the released adapter until `RELEASE_WINDOW` passes or `exchanged` is set, which
/// ends the wait: the exchange's own result then explains why no adapter appeared.
pub(super) fn wait_for_adapter(
    unit: &TransientServiceUnitName,
    exchanged: &AtomicBool,
) -> Result<MainProcess, ConformanceError> {
    wait_until(unit, exchanged, handling_adapter)
}

/// [`wait_for_adapter`] for an adapter that is running, whether or not it handles termination.
pub(super) fn wait_for_started_adapter(
    unit: &TransientServiceUnitName,
    exchanged: &AtomicBool,
) -> Result<MainProcess, ConformanceError> {
    wait_until(unit, exchanged, started_adapter)
}

fn wait_until(
    unit: &TransientServiceUnitName,
    exchanged: &AtomicBool,
    ready: fn(&MainProcess, &str) -> Option<bool>,
) -> Result<MainProcess, ConformanceError> {
    crate::packaged_conformance::runtime().and_then(|runtime| {
        runtime.block_on(within(
            RELEASE_WINDOW,
            poll_connected(
                SystemdTransientUnitTransport::connect_system(),
                unit,
                exchanged,
                ready,
            ),
        ))
    })
}

async fn within<T>(
    window: Duration,
    future: impl Future<Output = Result<T, ConformanceError>>,
) -> Result<T, ConformanceError> {
    tokio::time::timeout(window, future)
        .await
        .map_err(|_| refused("the released adapter did not appear in its attempt unit"))
        .and_then(std::convert::identity)
}

async fn poll_connected<Transport: UnitIdentitySource + Sync, Failure: Display>(
    connect: impl Future<Output = Result<Transport, Failure>>,
    unit: &TransientServiceUnitName,
    exchanged: &AtomicBool,
    ready: fn(&MainProcess, &str) -> Option<bool>,
) -> Result<MainProcess, ConformanceError> {
    let found = match connect.await {
        Ok(transport) => {
            poll_until_exchanged(exchanged, || {
                adapter_is_main_process(&transport, unit, ADAPTER_PATH, ready)
            })
            .await
        }
        Err(error) => Err(refused(error)),
    };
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
    ready: fn(&MainProcess, &str) -> Option<bool>,
) -> Option<MainProcess> {
    let identity = unit_identity(transport, unit).await?;
    let process = MainProcess::open(identity.1).ok()?;
    if !ready(&process, adapter_path)? {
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

fn handling_adapter(process: &MainProcess, adapter_path: &str) -> Option<bool> {
    let termination_handler = process.catches_termination().ok()?;
    started_adapter(process, adapter_path)
        .map(|started| (started, termination_handler) == (true, true))
}

fn started_adapter(process: &MainProcess, adapter_path: &str) -> Option<bool> {
    let executable = process.executable().ok()?;
    let image = crate::launcher::process_identity::descriptor_identity(executable)?;
    let adapter = process.adapter(adapter_path).ok()?;
    Some(image == adapter)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::{self, BufRead as _, BufReader, Cursor};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;

    use super::super::tests::fake_exchange::{execution, runtime_child, Case, FakeExchange};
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

    fn spawn_ready(script: &str) -> TestResult<(ChildGuard, u32)> {
        let mut child = ChildGuard(
            Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let stdout = child.0.stdout.take().ok_or("missing child stdout")?;
        let mut ready = String::new();
        BufReader::new(stdout).read_line(&mut ready)?;
        assert_eq!(ready, "ready\n");
        let pid = child.0.id();
        Ok((child, pid))
    }

    #[tokio::test]
    async fn only_the_same_released_invocation_supplies_a_signal_target() -> TestResult {
        let (mut child, pid) = spawn_ready("trap 'exit 0' TERM; printf 'ready\n'; read -r unused")?;
        let executable = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        let executable = executable.to_str().ok_or("invalid test executable path")?;
        let name = TransientServiceUnitName::from_attempt_id([3; 16])?;
        for invocations in [[[0; 16], [1; 16]], [[1; 16], [2; 16]]] {
            let unit = Unit {
                pid,
                invocations: Mutex::new(invocations.into_iter()),
            };
            assert!(
                adapter_is_main_process(&unit, &name, executable, handling_adapter)
                    .await
                    .is_none()
            );
        }
        let unit = Unit {
            pid,
            invocations: Mutex::new([[1; 16]; 2].into_iter()),
        };
        let target = adapter_is_main_process(&unit, &name, executable, handling_adapter)
            .await
            .ok_or("the unchanged invocation did not supply its process")?;
        target.signal_qualification_kill()?;
        assert_eq!(
            child.0.wait()?.signal(),
            Some(rustix::process::Signal::KILL.as_raw()),
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_process_that_is_not_the_signalling_adapter_is_not_a_target() -> TestResult {
        let (_child, pid) = spawn_ready("printf 'ready\n'; read -r unused")?;
        let executable = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        let executable = executable.to_str().ok_or("invalid test executable path")?;
        let name = TransientServiceUnitName::from_attempt_id([3; 16])?;
        let unit = Unit {
            pid,
            invocations: Mutex::new([[1; 16]; 2].into_iter()),
        };
        assert!(
            adapter_is_main_process(&unit, &name, executable, handling_adapter)
                .await
                .is_none()
        );
        let other = std::env::current_exe()?.canonicalize()?;
        let other = other.to_str().ok_or("invalid test executable path")?;
        assert_eq!(
            handling_adapter(&MainProcess::open(pid)?, other),
            Some(false)
        );
        assert_eq!(
            started_adapter(&MainProcess::open(pid)?, other),
            Some(false)
        );
        assert_eq!(
            started_adapter(&MainProcess::open(pid)?, executable),
            Some(true)
        );
        let (_handling, handling_pid) =
            spawn_ready("trap 'exit 0' TERM; printf 'ready\n'; read -r unused")?;
        assert_eq!(
            handling_adapter(&MainProcess::open(handling_pid)?, other),
            Some(false)
        );
        let started = Unit {
            pid,
            invocations: Mutex::new([[1; 16]; 2].into_iter()),
        };
        assert!(
            adapter_is_main_process(&started, &name, executable, started_adapter)
                .await
                .is_some()
        );
        let again = Unit {
            pid,
            invocations: Mutex::new([[1; 16]; 2].into_iter()),
        };
        assert!(
            adapter_is_main_process(&again, &name, "/another/adapter", handling_adapter)
                .await
                .is_none()
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_connection_is_polled_until_the_exchange_ends_or_it_fails() -> TestResult {
        let name = TransientServiceUnitName::from_attempt_id([3; 16])?;
        let unit = Unit {
            pid: std::process::id(),
            invocations: Mutex::new([[1; 16]; 2].into_iter()),
        };
        let exchanged = AtomicBool::new(false);
        let (polled, ()) = tokio::join!(
            poll_connected(
                std::future::ready(Ok::<_, String>(unit)),
                &name,
                &exchanged,
                handling_adapter
            ),
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                exchanged.store(true, Ordering::Release);
            }
        );
        assert_eq!(
            polled.err().map(|error| error.to_string()),
            Some(refusal(
                "the exchange ended before the released adapter appeared"
            ))
        );
        let unreachable = poll_connected(
            std::future::ready(Err::<Unit, _>("no bus")),
            &name,
            &AtomicBool::new(false),
            handling_adapter,
        )
        .await;
        assert_eq!(
            unreachable.err().map(|error| error.to_string()),
            Some(refusal("no bus"))
        );
        Ok(())
    }

    fn refusal(text: &str) -> String {
        format!("the provider exchange could not be set up: {text}")
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_is_bounded_by_its_window() {
        let late = within(
            Duration::from_secs(1),
            std::future::pending::<Result<u8, ConformanceError>>(),
        )
        .await;
        assert_eq!(
            late.err().map(|error| error.to_string()),
            Some(refusal(
                "the released adapter did not appear in its attempt unit"
            ))
        );
        let found = within(Duration::from_secs(1), async { Ok(4_u8) }).await;
        assert_eq!(found.ok(), Some(4));
        let failed = within(Duration::from_secs(1), async {
            Err::<u8, _>(refused("lost"))
        })
        .await;
        assert_eq!(
            failed.err().map(|error| error.to_string()),
            Some(refusal("lost"))
        );
    }

    #[test]
    fn the_production_wait_ends_with_an_exchange_that_already_ended() -> TestResult {
        let name = TransientServiceUnitName::from_attempt_id([3; 16])?;
        assert!(wait_for_adapter(&name, &AtomicBool::new(true)).is_err());
        assert!(wait_for_started_adapter(&name, &AtomicBool::new(true)).is_err());
        Ok(())
    }

    fn released_job() -> TestResult<(Case, FakeExchange)> {
        let case = Case::new([0x61; 16])?;
        let fake = FakeExchange::running(|_, granted| {
            granted([9; 32]);
            Ok(execution(b"spy1"))
        });
        Ok((case, fake))
    }

    #[test]
    fn the_effect_receives_the_released_adapter_the_attempt_and_the_grant() -> TestResult {
        let (case, fake) = released_job()?;
        let (_child, pid) = runtime_child()?;
        let units = Mutex::new(Vec::new());
        let (executed, effected, attempt) = execute(
            &case.exchange(&fake),
            &mut Cursor::new(Vec::new()),
            |unit: &TransientServiceUnitName, _: &AtomicBool| {
                units.lock().map(|mut seen| seen.push(unit.clone())).ok();
                MainProcess::open(pid).map_err(refused)
            },
            |_, attempt, digest, _| Ok((attempt, digest)),
        )?;
        assert_eq!(executed.spy1_bytes(), b"spy1");
        assert_eq!(effected, ([0x61; 16], [9; 32]));
        assert_eq!(attempt, [0x61; 16]);
        assert_eq!(
            units.lock().map(|seen| seen.clone()).ok(),
            Some(vec![TransientServiceUnitName::from_attempt_id([0x61; 16])?])
        );
        Ok(())
    }

    #[test]
    fn a_staged_request_that_is_not_an_spx1_is_refused_before_the_exchange() -> TestResult {
        let (case, fake) = released_job()?;
        let job = GuestExecuteJob {
            evaluation: &case.evaluation,
            spx1: b"not an spx1",
        };
        let refused_job = execute(
            &Exchange {
                job,
                ..case.exchange(&fake)
            },
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| {
                Err::<MainProcess, _>(refused("never waited"))
            },
            |_, _, _, _| Ok(()),
        );
        assert!(refused_job.is_err());
        let (attempt, unit) = staged_unit(&case.spx1)?;
        assert_eq!(attempt, [0x61; 16]);
        assert_eq!(unit, TransientServiceUnitName::from_attempt_id(attempt)?);
        assert!(staged_unit(b"not an spx1").is_err());
        Ok(())
    }

    #[test]
    fn an_adapter_that_never_appears_or_an_effect_that_fails_ends_the_run() -> TestResult {
        let (case, fake) = released_job()?;
        let missing = execute(
            &case.exchange(&fake),
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| {
                Err::<MainProcess, _>(refused("no adapter"))
            },
            |_, _, _, _| Ok(()),
        );
        assert_eq!(
            missing.err().map(|error| error.to_string()),
            Some(refusal("no adapter"))
        );
        let (_child, pid) = runtime_child()?;
        let failing = execute(
            &case.exchange(&fake),
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused),
            |_, _, _, _| Err::<(), _>(refused("effect failed")),
        );
        assert_eq!(
            failing.err().map(|error| error.to_string()),
            Some(refusal("effect failed"))
        );
        Ok(())
    }

    #[test]
    fn an_effect_that_stops_is_reported() -> TestResult {
        let (case, fake) = released_job()?;
        let (_child, pid) = runtime_child()?;
        let stopped = execute(
            &case.exchange(&fake),
            &mut Cursor::new(Vec::new()),
            |_: &TransientServiceUnitName, _: &AtomicBool| MainProcess::open(pid).map_err(refused),
            |_, _, _, _| -> Result<(), ConformanceError> {
                std::panic::resume_unwind(Box::new("the effect panicked"))
            },
        );
        assert_eq!(
            stopped.err().map(|error| error.to_string()),
            Some(refusal(
                "the released adapter observer stopped unexpectedly"
            ))
        );
        Ok(())
    }
}
