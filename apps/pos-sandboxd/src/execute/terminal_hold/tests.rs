use pos_reference::sandbox_provider_protocol::{
    CancelSource, LocalNetworkTermination, SandboxExecutionMode,
};

use super::super::AttemptCancel;
use super::*;
use crate::terminal_capture::custody_tests::{
    require_held, terminal_fixture, terminal_fixture_with_delayed_helper_exec,
    terminal_fixture_without_payload_pidfd, TerminalFixture, EXIT_CODE, INVOCATION, SIGNALLED,
};
use crate::test_fixtures::{capture_store, checked_root, TestResult, ATTEMPT, REQUEST};
use crate::{
    ActiveAttempt, AdmittedAttempt, AttemptCgroupError, AttemptLimitEventSource,
    ExecuteFailureCleanup, ReleaseResources, SystemdUnitResultError, TerminalServiceError,
};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::{
    fd::{AsFd, OwnedFd},
    unix::net::UnixStream,
};
use std::sync::{Arc, Mutex};

const LIMIT: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_secs(3);
const FIRST_WATCHDOG: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
enum SettleFault {
    None,
    UnpinFails,
    CgroupStaysPopulated,
    CgroupKillControlLost,
}

#[derive(Clone, Copy)]
enum MainKill {
    Acknowledged,
    Fails,
    Stalls,
}

#[derive(Clone, Copy)]
enum FixtureMode {
    Standard,
    DelayedHelperExec,
    PayloadPidfdUnavailable,
}

#[derive(Clone, Copy)]
enum ServiceMode {
    Success,
    TimeoutAfterCapture,
    RuntimeTimeoutWithWitness,
    RuntimeTimeoutWithoutWitness,
    NonzeroExit,
    Signalled,
}

impl ServiceMode {
    const fn runtime_timeout(self) -> bool {
        matches!(
            self,
            Self::RuntimeTimeoutWithWitness | Self::RuntimeTimeoutWithoutWitness
        )
    }

    const fn needs_running_witness(self) -> bool {
        matches!(self, Self::RuntimeTimeoutWithWitness)
    }
}

#[derive(Clone, Copy)]
enum ProcessObservation {
    RetirePayload {
        await_stop: bool,
    },
    ProtocolFailureKill,
    MainProcessKill,
    FailedKillFallback,
    CancelAfterFailedKillFallback,
    CancelAfterMainKillAttempt,
    CancelAfterMainKillAttemptOnly,
    CancelDuringFinalWatchdogAbort,
    CancelDuringFallbackStop,
    Untouched,
    RetireThenAcknowledgeKill,
    Escalate {
        wait_for_stop: bool,
        start_helper_during_kill: bool,
    },
}

impl ProcessObservation {
    const fn expects_stop_call(self) -> bool {
        match self {
            Self::RetirePayload { await_stop } => await_stop,
            Self::ProtocolFailureKill
            | Self::RetireThenAcknowledgeKill
            | Self::MainProcessKill
            | Self::Untouched
            | Self::CancelAfterMainKillAttemptOnly => false,
            Self::FailedKillFallback
            | Self::CancelAfterFailedKillFallback
            | Self::CancelDuringFallbackStop
            | Self::CancelAfterMainKillAttempt
            | Self::CancelDuringFinalWatchdogAbort => true,
            Self::Escalate { wait_for_stop, .. } => wait_for_stop,
        }
    }
}

#[derive(Clone, Copy)]
enum CaptureObservation {
    None,
    CancelAfterControlPid,
    ReleaseControlPidAfterEnforcement,
    HoldSettledResult,
}

impl CaptureObservation {
    const fn holds_settled_result(self) -> bool {
        matches!(self, Self::HoldSettledResult)
    }
}

#[derive(Clone, Copy)]
enum HelperSetup {
    Normal,
    Hidden,
    EndedBeforeObservation,
}

#[derive(Clone, Copy)]
enum NetworkObservation {
    None,
    LocalProtocolFailure,
    LocalServeFailure,
    LocalIdle,
}

#[derive(Clone, Copy)]
struct SupervisorScenario {
    fixture: FixtureMode,
    service: ServiceMode,
    cancel_before_capture: bool,
    keep_adapter_stdio: bool,
    main_kill: MainKill,
    helper: HelperSetup,
    processes: ProcessObservation,
    capture: CaptureObservation,
    network: NetworkObservation,
    settle: SettleFault,
    cleanup_grace: Duration,
    attempt_limit: Duration,
}

impl SupervisorScenario {
    const STANDARD: Self = Self {
        fixture: FixtureMode::Standard,
        service: ServiceMode::Success,
        cancel_before_capture: false,
        keep_adapter_stdio: false,
        main_kill: MainKill::Acknowledged,
        helper: HelperSetup::Normal,
        processes: ProcessObservation::RetirePayload { await_stop: false },
        capture: CaptureObservation::None,
        network: NetworkObservation::None,
        settle: SettleFault::None,
        cleanup_grace: GRACE,
        attempt_limit: FIRST_WATCHDOG,
    };

    const PAYLOAD_EXIT: Self = Self::STANDARD;
    const CANCELLED: Self = Self {
        cancel_before_capture: true,
        processes: ProcessObservation::RetirePayload { await_stop: true },
        ..Self::STANDARD
    };
    const ESCALATED: Self = Self {
        cancel_before_capture: true,
        processes: ProcessObservation::Escalate {
            wait_for_stop: true,
            start_helper_during_kill: false,
        },
        ..Self::STANDARD
    };
    const MISSING_HELPER: Self = Self {
        cancel_before_capture: true,
        helper: HelperSetup::Hidden,
        processes: ProcessObservation::Escalate {
            wait_for_stop: true,
            start_helper_during_kill: false,
        },
        ..Self::STANDARD
    };
    const HELPER_STARTS_DURING_KILL: Self = Self {
        cancel_before_capture: true,
        helper: HelperSetup::Hidden,
        processes: ProcessObservation::Escalate {
            wait_for_stop: true,
            start_helper_during_kill: true,
        },
        ..Self::STANDARD
    };
    const HELPER_ENDED_BEFORE_OBSERVATION: Self = Self {
        helper: HelperSetup::EndedBeforeObservation,
        processes: ProcessObservation::Untouched,
        ..Self::STANDARD
    };
    const CANCELLED_AFTER_CAPTURE: Self = Self {
        fixture: FixtureMode::DelayedHelperExec,
        capture: CaptureObservation::CancelAfterControlPid,
        ..Self::STANDARD
    };
    const HOLD_SETTLED_RESULT: Self = Self {
        capture: CaptureObservation::HoldSettledResult,
        ..Self::STANDARD
    };
    const RESULT_HELD_PAST_THE_EXTENSION: Self = Self {
        capture: CaptureObservation::HoldSettledResult,
        processes: ProcessObservation::RetireThenAcknowledgeKill,
        cleanup_grace: Duration::from_millis(760),
        attempt_limit: Duration::from_secs(5),
        ..Self::STANDARD
    };
    const HELPER_TIMEOUT: Self = Self {
        fixture: FixtureMode::DelayedHelperExec,
        processes: ProcessObservation::Escalate {
            wait_for_stop: false,
            start_helper_during_kill: false,
        },
        attempt_limit: Duration::from_secs(2),
        ..Self::STANDARD
    };
    const TIMEOUT_FIRST_VISIBLE_AFTER_CAPTURE: Self = Self {
        service: ServiceMode::TimeoutAfterCapture,
        ..Self::STANDARD
    };
    const TIMEOUT_WITH_WITNESS: Self = Self {
        service: ServiceMode::RuntimeTimeoutWithWitness,
        ..Self::STANDARD
    };
    const TIMEOUT_WITHOUT_WITNESS: Self = Self {
        service: ServiceMode::RuntimeTimeoutWithoutWitness,
        ..Self::STANDARD
    };
    const RUNTIME_TIMEOUT_HELPER_READ_CROSSES_ENFORCEMENT: Self = Self {
        fixture: FixtureMode::DelayedHelperExec,
        service: ServiceMode::RuntimeTimeoutWithWitness,
        processes: ProcessObservation::MainProcessKill,
        capture: CaptureObservation::ReleaseControlPidAfterEnforcement,
        attempt_limit: Duration::from_secs(1),
        ..Self::STANDARD
    };
    const PAYLOAD_PIDFD_UNAVAILABLE: Self = Self {
        fixture: FixtureMode::PayloadPidfdUnavailable,
        processes: ProcessObservation::Escalate {
            wait_for_stop: false,
            start_helper_during_kill: false,
        },
        ..Self::STANDARD
    };
    const LOCAL_PROTOCOL_FAILURE: Self = Self {
        network: NetworkObservation::LocalProtocolFailure,
        processes: ProcessObservation::ProtocolFailureKill,
        ..Self::STANDARD
    };
    const LOCAL_PROTOCOL_FAILURE_KILL_FAILS: Self = Self {
        network: NetworkObservation::LocalProtocolFailure,
        processes: ProcessObservation::FailedKillFallback,
        main_kill: MainKill::Fails,
        ..Self::STANDARD
    };
    const CANCELLED_DURING_LOCAL_PROTOCOL_FAILURE_KILL: Self = Self {
        network: NetworkObservation::LocalProtocolFailure,
        processes: ProcessObservation::CancelAfterMainKillAttempt,
        main_kill: MainKill::Stalls,
        ..Self::STANDARD
    };
    const CANCELLED_LOCAL_PROTOCOL_FAILURE: Self = Self {
        network: NetworkObservation::LocalProtocolFailure,
        processes: ProcessObservation::RetirePayload { await_stop: true },
        cancel_before_capture: true,
        ..Self::STANDARD
    };
    const WATCHDOG_KILL: Self = Self {
        processes: ProcessObservation::MainProcessKill,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const WATCHDOG_KILL_FAILS: Self = Self {
        main_kill: MainKill::Fails,
        processes: ProcessObservation::FailedKillFallback,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const WATCHDOG_KILL_STALLS: Self = Self {
        main_kill: MainKill::Stalls,
        processes: ProcessObservation::Untouched,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_AFTER_FAILED_WATCHDOG_KILL: Self = Self {
        main_kill: MainKill::Fails,
        processes: ProcessObservation::CancelAfterFailedKillFallback,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_WATCHDOG_KILL_DEADLINE: Self = Self {
        main_kill: MainKill::Stalls,
        processes: ProcessObservation::CancelAfterMainKillAttemptOnly,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_LOCAL_AFTER_FAILED_WATCHDOG_KILL: Self = Self {
        main_kill: MainKill::Stalls,
        processes: ProcessObservation::CancelAfterMainKillAttemptOnly,
        network: NetworkObservation::LocalIdle,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_LOCAL_WATCHDOG_KILL_DEADLINE: Self = Self {
        main_kill: MainKill::Stalls,
        processes: ProcessObservation::CancelAfterMainKillAttemptOnly,
        network: NetworkObservation::LocalIdle,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_LOCAL_DURING_WATCHDOG_FALLBACK_CONTROL_PID: Self = Self {
        main_kill: MainKill::Fails,
        processes: ProcessObservation::Untouched,
        network: NetworkObservation::LocalIdle,
        capture: CaptureObservation::CancelAfterControlPid,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_LOCAL_DURING_WATCHDOG_FALLBACK_STOP: Self = Self {
        main_kill: MainKill::Fails,
        processes: ProcessObservation::CancelDuringFallbackStop,
        network: NetworkObservation::LocalIdle,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const LOCAL_WATCHDOG_KILL_FAILS: Self = Self {
        main_kill: MainKill::Fails,
        processes: ProcessObservation::Untouched,
        network: NetworkObservation::LocalIdle,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const CANCELLED_DURING_FINAL_WATCHDOG_ABORT: Self = Self {
        main_kill: MainKill::Fails,
        processes: ProcessObservation::CancelDuringFinalWatchdogAbort,
        network: NetworkObservation::LocalIdle,
        attempt_limit: Duration::from_millis(100),
        ..Self::STANDARD
    };
    const LOCAL_SERVE_FAILURE: Self = Self {
        network: NetworkObservation::LocalServeFailure,
        processes: ProcessObservation::Untouched,
        ..Self::STANDARD
    };
    const ADAPTER_READ_STALLS: Self = Self {
        keep_adapter_stdio: true,
        ..Self::STANDARD
    };
    const NETWORK_JOIN_STALLS: Self = Self {
        network: NetworkObservation::LocalIdle,
        ..Self::STANDARD
    };
    const NONZERO_EXIT: Self = Self {
        service: ServiceMode::NonzeroExit,
        ..Self::STANDARD
    };
    const SIGNALLED: Self = Self {
        service: ServiceMode::Signalled,
        ..Self::STANDARD
    };
    const UNPIN_FAILS: Self = Self {
        settle: SettleFault::UnpinFails,
        ..Self::STANDARD
    };
    const LOCAL_WATCHDOG_KILL_FAILS_WITHOUT_CGROUP_KILL: Self = Self {
        settle: SettleFault::CgroupKillControlLost,
        ..Self::LOCAL_WATCHDOG_KILL_FAILS
    };
    const CGROUP_STAYS_POPULATED: Self = Self {
        settle: SettleFault::CgroupStaysPopulated,
        cleanup_grace: Duration::from_millis(1_500),
        ..Self::STANDARD
    };
}

struct TestConnector {
    panics: bool,
    fail_removal: bool,
}

struct OwnerNetworkPort {
    panics: bool,
    fail_removal: bool,
}

#[derive(Clone)]
enum OwnerAdapter {
    None,
    Malformed,
    Exchange(pos_reference::sandbox_provider_protocol::NetworkExchangePlan),
    Idle,
}

#[derive(Debug, thiserror::Error)]
#[error("owner-path test network setup failed")]
struct OwnerNetworkSetupError;

impl crate::SetupError for OwnerNetworkSetupError {
    fn setup_class(&self) -> crate::SetupClass {
        crate::SetupClass::Creation
    }

    fn removal(&self) -> Option<crate::NetworkRemovalFailure> {
        None
    }
}

impl crate::LocalNetworkPort for OwnerNetworkPort {
    type Connector = TestConnector;
    type Error = OwnerNetworkSetupError;

    fn establish(
        &self,
        attempt_id: [u8; 16],
        _endpoints: &[SocketAddr],
    ) -> Result<crate::EstablishedNetwork<Self::Connector>, Self::Error> {
        Ok(crate::EstablishedNetwork::new(
            attempt_id,
            TestConnector {
                panics: self.panics,
                fail_removal: self.fail_removal,
            },
        ))
    }
}

struct OwnerReleaseBarrier {
    evidence: Option<ReleaseOutcome>,
    cancel_after_release: Option<Arc<AttemptCancel>>,
}

impl LaunchBarrier for OwnerReleaseBarrier {
    type Error = std::io::Error;
    type Evidence = ReleaseOutcome;

    fn prepare(
        &mut self,
        _attempt: &AdmittedAttempt,
    ) -> Result<(crate::LauncherInvocation, zbus::OwnedFd), Self::Error> {
        let invocation = crate::test_fixtures::invocation()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let descriptor = std::fs::File::open("/dev/null")?;
        Ok((invocation, zbus::OwnedFd::from(OwnedFd::from(descriptor))))
    }

    async fn release(
        &mut self,
        _attempt: &ActiveAttempt,
        _cgroup: crate::CgroupView<'_>,
        _network: Option<&(dyn crate::NetworkReadback + Sync)>,
    ) -> Result<(), Self::Error> {
        if let Some(cancel) = &self.cancel_after_release {
            cancel.cancel(CancelSource::CancelRequest);
        }
        Ok(())
    }

    fn evidence(&mut self) -> Self::Evidence {
        self.evidence
            .take()
            .unwrap_or_else(|| ReleaseOutcome::new(None, None, None))
    }
}

struct OwnerExecutionHost {
    manager: crate::SystemdTransientUnitTransport,
    started: crate::SystemdVerifiedStart,
    cgroup: Mutex<Option<crate::BoundAttemptCgroup>>,
    adapter: OwnerAdapter,
    exchange: Mutex<Option<std::thread::JoinHandle<Option<Vec<u8>>>>>,
    activation: tokio::sync::watch::Sender<Option<Instant>>,
    running: Option<RunningTimeoutWitness>,
    keep_adapter_stdio: bool,
    held_stdio: Mutex<Vec<OwnedFd>>,
}

impl OwnerExecutionHost {
    fn exchange_response(&self) -> TestResult<Option<Vec<u8>>> {
        let exchange = self
            .exchange
            .lock()
            .map_err(|_| std::io::Error::other("the unit exchange lock was poisoned"))?
            .take();
        exchange
            .map(|exchange| {
                exchange
                    .join()
                    .map_err(|_| std::io::Error::other("the unit host-service thread panicked"))
            })
            .transpose()
            .map(Option::flatten)
            .map_err(Into::into)
    }

    fn enforcement_deadline(&self, watchdog: Duration) -> TestResult<Instant> {
        let activated = (*self.activation.borrow())
            .ok_or_else(|| std::io::Error::other("the unit has no activation timestamp"))?;
        Ok(activated
            .checked_add(watchdog)
            .and_then(|deadline| deadline.checked_add(Duration::from_nanos(WATCHDOG_GRACE_NS)))
            .ok_or_else(|| std::io::Error::other("the unit enforcement deadline overflowed"))?)
    }

    fn release_adapter_stdio(&self) -> TestResult {
        self.held_stdio
            .lock()
            .map_err(|_| std::io::Error::other("the held stdio lock was poisoned"))?
            .clear();
        Ok(())
    }
}

impl crate::UnitHost for OwnerExecutionHost {
    type Started = crate::SystemdVerifiedStart;
    type Cgroup = crate::BoundAttemptCgroup;
    type Error = std::io::Error;
    type Killer = crate::SystemdTransientUnitTransport;
    type Evidence = ReleaseResources;

    fn killer(&self) -> Self::Killer {
        self.manager.clone()
    }

    fn start_failure(_error: &Self::Error) -> crate::StartFailure {
        crate::StartFailure::default()
    }

    async fn start(
        &self,
        unit_name: crate::TransientServiceUnitName,
        request: crate::TransientUnitRequest,
    ) -> Result<Self::Started, Self::Error> {
        let mut unit_end = None;
        for property in request.requested_properties() {
            if self.keep_adapter_stdio
                && matches!(
                    property.name(),
                    "StandardInputFileDescriptor"
                        | "StandardOutputFileDescriptor"
                        | "StandardErrorFileDescriptor"
                )
            {
                if let crate::SystemdTransientUnitValue::StandardDescriptor(Some(descriptor)) =
                    property.value()
                {
                    self.held_stdio
                        .lock()
                        .map_err(|_| std::io::Error::other("the held stdio lock was poisoned"))?
                        .push(descriptor.as_fd().try_clone_to_owned()?);
                }
            }
            if property.name() == "ExtraFileDescriptors" {
                if let crate::SystemdTransientUnitValue::ExtraFileDescriptors(descriptors) =
                    property.value()
                {
                    unit_end = descriptors
                        .iter()
                        .find(|(_, name)| name == "piglor-host-service-v1")
                        .map(|(descriptor, _)| descriptor.as_fd().try_clone_to_owned())
                        .transpose()?;
                }
            }
        }
        match (&self.adapter, unit_end) {
            (OwnerAdapter::None, None) => {}
            (OwnerAdapter::None, Some(_)) => {
                return Err(std::io::Error::other(
                    "an air-gapped unit received a host-service descriptor",
                ));
            }
            (_, None) => {
                return Err(std::io::Error::other(
                    "the Local unit has no host-service descriptor",
                ));
            }
            (adapter, Some(unit_end)) => {
                let adapter = adapter.clone();
                let exchange = std::thread::spawn(move || {
                    let mut stream = UnixStream::from(unit_end);
                    match adapter {
                        OwnerAdapter::None => None,
                        OwnerAdapter::Malformed => {
                            stream.write_all(&[0, 0, 0, 0]).ok()?;
                            None
                        }
                        OwnerAdapter::Exchange(plan) => {
                            let request = pos_reference::sandbox_provider_protocol::
                                NetworkExchangeRequest::new(&plan, REQUEST)
                                .ok()?;
                            request.write_to(&mut stream).ok()?;
                            let reply = pos_reference::sandbox_provider_protocol::
                                NetworkExchangeReply::read_from(&mut stream, ATTEMPT, &plan)
                                .ok()?;
                            reply.response_bytes().map(<[u8]>::to_vec)
                        }
                        OwnerAdapter::Idle => {
                            stream.read_to_end(&mut Vec::new()).ok()?;
                            None
                        }
                    }
                });
                *self
                    .exchange
                    .lock()
                    .map_err(|_| std::io::Error::other("the unit exchange lock was poisoned"))? =
                    Some(exchange);
            }
        }
        crate::SystemdVerifiedStart::for_test_request(unit_name, self.started.unit_path(), &request)
            .map_err(std::io::Error::other)
    }

    async fn bind_cgroup(&self, _started: &Self::Started) -> Result<Self::Cgroup, Self::Error> {
        self.cgroup
            .lock()
            .map_err(|_| std::io::Error::other("the fixture cgroup lock was poisoned"))
            .and_then(|mut cgroup| {
                cgroup
                    .take()
                    .ok_or_else(|| std::io::Error::other("the fixture cgroup was already bound"))
            })
    }

    async fn release_evidence(
        &self,
        _started: &Self::Started,
        cgroup: &Self::Cgroup,
    ) -> Result<(u64, Self::Evidence), Self::Error> {
        let activated = crate::launcher::clock::monotonic_ns()?;
        self.activation.send_replace(Some(Instant::now()));
        let baseline = cgroup
            .capture_limit_events()
            .map_err(std::io::Error::other)?;
        let effective = cgroup
            .read_effective_limits()
            .map_err(std::io::Error::other)?;
        Ok((
            activated,
            ReleaseResources::new(activated, baseline, effective, None)
                .with_runtime_timeout(self.running),
        ))
    }

    fn evidence_timed(evidence: &Self::Evidence) -> bool {
        evidence.baseline().observed_at_ns().is_some()
    }

    async fn stop(&self, unit_name: crate::TransientServiceUnitName) -> Result<(), Self::Error> {
        crate::UnitHost::stop(&self.manager, unit_name)
            .await
            .map_err(std::io::Error::other)
    }

    async fn kill(&self, unit_name: crate::TransientServiceUnitName) -> Result<(), Self::Error> {
        crate::UnitHost::kill(&self.manager, unit_name)
            .await
            .map_err(std::io::Error::other)
    }

    async fn kill_main(
        &self,
        unit_name: crate::TransientServiceUnitName,
    ) -> Result<(), Self::Error> {
        crate::UnitHost::kill_main(&self.manager, unit_name)
            .await
            .map_err(std::io::Error::other)
    }

    async fn control_pid(
        &self,
        unit_name: &crate::TransientServiceUnitName,
    ) -> Option<std::num::NonZeroU32> {
        crate::UnitHost::control_pid(&self.manager, unit_name).await
    }
}

impl crate::NetworkReadback for TestConnector {
    fn readback(
        &self,
        _deadline: std::time::Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Transport)
    }
}

impl crate::RemoveNetwork for TestConnector {
    fn remove(&mut self) -> Result<(), crate::NetworkRemovalFailure> {
        if self.fail_removal {
            Err(crate::NetworkRemovalFailure::new("the kernel refused"))
        } else {
            Ok(())
        }
    }
}

impl NetworkEndpointConnector for TestConnector {
    fn connect(
        &mut self,
        endpoint: std::net::SocketAddr,
        timeout: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        if self.panics {
            std::panic::resume_unwind(Box::new("the connector failed"));
        }
        std::net::TcpStream::connect_timeout(&endpoint, timeout)
    }
}

fn local_remote() -> TestResult<(
    SocketAddr,
    std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request)?;
        stream.write_all(crate::test_fixtures::RESPONSE)?;
        Ok(request)
    });
    Ok((address, server))
}

fn owner_execution_inputs(
    fixture_attempt: &AdmittedAttempt,
    observation: NetworkObservation,
    watchdog: Duration,
) -> TestResult<(
    AdmittedAttempt,
    crate::ModePlan,
    OwnerAdapter,
    OwnerNetworkPort,
)> {
    let watchdog_ms = u64::try_from(watchdog.as_millis())?;
    let limits = crate::test_fixtures::execution_limits(watchdog_ms);
    match observation {
        NetworkObservation::None => Ok((
            fixture_attempt.clone().with_limits(limits),
            crate::ModePlan::AirGapped,
            OwnerAdapter::None,
            OwnerNetworkPort {
                panics: false,
                fail_removal: false,
            },
        )),
        NetworkObservation::LocalProtocolFailure
        | NetworkObservation::LocalServeFailure
        | NetworkObservation::LocalIdle => {
            let endpoint = SocketAddr::from(([127, 0, 0, 1], 9));
            let plan = crate::test_fixtures::plan()?;
            let capability = crate::test_fixtures::capability(endpoint);
            let admission = crate::test_fixtures::admission(
                ATTEMPT,
                crate::test_fixtures::grant_authority(),
                [4, 5, 6],
                vec![(plan.clone(), capability.clone())],
            );
            let attempt = AdmittedAttempt::for_test(
                ATTEMPT,
                fixture_attempt.authority(),
                SandboxExecutionMode::Local,
            )?
            .with_launcher(fixture_attempt.launcher().clone())
            .allowing(vec![capability])
            .with_limits(limits);
            let adapter = match observation {
                NetworkObservation::LocalProtocolFailure => OwnerAdapter::Malformed,
                NetworkObservation::LocalServeFailure => OwnerAdapter::Exchange(plan),
                NetworkObservation::LocalIdle => OwnerAdapter::Idle,
                NetworkObservation::None => {
                    return Err("an air-gapped attempt has no Local adapter".into());
                }
            };
            Ok((
                attempt,
                crate::ModePlan::Local {
                    admission: Box::new(admission),
                },
                adapter,
                OwnerNetworkPort {
                    panics: matches!(observation, NetworkObservation::LocalServeFailure),
                    fail_removal: false,
                },
            ))
        }
    }
}

struct SupervisorRun {
    execution: Result<SystemdExecution, SystemdFailure>,
    unpinned: bool,
    cgroup_killed: bool,
    cgroup_empty: bool,
    stop_calls: usize,
    started_at: Instant,
    completed_at: Instant,
    stop_seen: Option<Instant>,
    running: Option<RunningTimeoutWitness>,
    main_kill_calls: usize,
    enforcement: Instant,
    capture_release_at: Option<Instant>,
}

async fn run_supervisor(
    scenario: SupervisorScenario,
    settled_invocation: [u8; 16],
) -> TestResult<SupervisorRun> {
    let fixture = fixture_for(scenario, settled_invocation).await?;
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = fixture;
    let (store_root, capture_store) = capture_store()?;
    let cancel = Arc::new(AttemptCancel::new());
    let running = if scenario.service.needs_running_witness() {
        Some(
            manager
                .read_running_timeout_witness(&started, INVOCATION)
                .await?
                .ok_or("the manager did not supply an initial running witness")?,
        )
    } else {
        None
    };
    if scenario.capture.holds_settled_result() {
        processes.hold_settled_result();
    }
    let control_pid_gate = processes.control_pid_gate();
    let result_gate = processes.settled_result_gate();
    let (attempt, mode, adapter, network) =
        owner_execution_inputs(&attempt, scenario.network, scenario.attempt_limit)?;
    let recheck_attempt = attempt.clone();
    let (activation, activation_rx) = tokio::sync::watch::channel(None);
    let host = OwnerExecutionHost {
        manager: manager.clone(),
        started,
        cgroup: Mutex::new(Some(cgroup)),
        adapter,
        exchange: Mutex::new(None),
        activation,
        running,
        keep_adapter_stdio: scenario.keep_adapter_stdio,
        held_stdio: Mutex::new(Vec::new()),
    };
    let mut barrier = OwnerReleaseBarrier {
        evidence: Some(release),
        cancel_after_release: scenario.cancel_before_capture.then(|| Arc::clone(&cancel)),
    };
    let job = ExecuteJob {
        attempt,
        mode,
        capture_store,
        cancel: cancel.signal(),
    };
    let seconds = Duration::from_secs;
    let cleanup = CleanupBudget::new(
        scenario.cleanup_grace,
        seconds(7),
        seconds(8),
        seconds(9),
        LIMIT,
    )?;
    let started_at = Instant::now();
    let execution = manager.execute_terminal_hold(
        &host,
        &mut barrier,
        &network,
        job,
        move || Ok(checked_root(&recheck_attempt)),
        cleanup,
    );
    let (execution, observations) = tokio::join!(
        execution,
        observe_run(
            scenario,
            &mut processes,
            &cancel,
            control_pid_gate,
            result_gate,
            activation_rx,
            scenario.attempt_limit,
        ),
    );
    let completed_at = Instant::now();
    let enforcement = host.enforcement_deadline(scenario.attempt_limit)?;
    let _exchange_response = host.exchange_response()?;
    host.release_adapter_stdio()?;
    drop(store_root);
    finish_supervisor_run(
        execution,
        observations,
        &processes,
        started_at,
        completed_at,
        running,
        enforcement,
    )
}

fn finish_supervisor_run(
    execution: Result<SystemdExecution, SystemdFailure>,
    observations: std::io::Result<(Option<Instant>, Option<Instant>)>,
    processes: &crate::terminal_capture::custody_tests::FixtureProcesses,
    started_at: Instant,
    completed_at: Instant,
    running: Option<RunningTimeoutWitness>,
    enforcement: Instant,
) -> TestResult<SupervisorRun> {
    let (stop_seen, capture_release_at) = observations?;
    let (cgroup_killed, cgroup_empty) = (
        processes.cgroup_kill_requested()?,
        processes.cgroup_empty()?,
    );
    Ok(SupervisorRun {
        execution,
        unpinned: processes.unpinned(),
        cgroup_killed,
        cgroup_empty,
        stop_calls: processes.stop_calls(),
        started_at,
        completed_at,
        stop_seen,
        running,
        main_kill_calls: processes.main_kill_calls(),
        enforcement,
        capture_release_at,
    })
}

async fn observe_run(
    scenario: SupervisorScenario,
    processes: &mut crate::terminal_capture::custody_tests::FixtureProcesses,
    cancel: &AttemptCancel,
    control_pid_gate: Arc<crate::terminal_capture::custody_tests::ControlPidGate>,
    result_gate: Arc<crate::terminal_capture::custody_tests::SettledResultGate>,
    activation: tokio::sync::watch::Receiver<Option<Instant>>,
    watchdog: Duration,
) -> std::io::Result<(Option<Instant>, Option<Instant>)> {
    let (stop_seen, capture_release_at) = tokio::join!(
        observe_processes(scenario.processes, processes, cancel),
        observe_capture(
            scenario.capture,
            cancel,
            control_pid_gate,
            result_gate,
            activation,
            watchdog,
        ),
    );
    if scenario.processes.expects_stop_call() {
        assert_eq!(processes.stop_calls(), 1);
    }
    Ok((stop_seen?, capture_release_at?))
}

async fn fixture_for(
    scenario: SupervisorScenario,
    settled_invocation: [u8; 16],
) -> TestResult<TerminalFixture> {
    let mut fixture = match scenario.fixture {
        FixtureMode::Standard => {
            terminal_fixture(settled_invocation, scenario.service.runtime_timeout()).await?
        }
        FixtureMode::DelayedHelperExec => {
            terminal_fixture_with_delayed_helper_exec(
                settled_invocation,
                scenario.service.runtime_timeout(),
                true,
            )
            .await?
        }
        FixtureMode::PayloadPidfdUnavailable => {
            terminal_fixture_without_payload_pidfd(settled_invocation).await?
        }
    };
    match scenario.main_kill {
        MainKill::Acknowledged => {}
        MainKill::Fails => fixture.processes.fail_main_kill(),
        MainKill::Stalls => fixture.processes.stall_main_kill(),
    }
    match scenario.settle {
        SettleFault::None => {}
        SettleFault::UnpinFails => fixture.processes.fail_unpin(),
        SettleFault::CgroupStaysPopulated => fixture.processes.keep_cgroup_populated(),
        SettleFault::CgroupKillControlLost => fixture
            .processes
            .lose_cgroup_kill_control_when_main_kill_fails(),
    }
    match scenario.helper {
        HelperSetup::Normal => {}
        HelperSetup::Hidden => fixture.processes.hide_stop_post_helper(),
        HelperSetup::EndedBeforeObservation => {
            fixture.processes.finish_before_helper_observation()?;
        }
    }
    if matches!(
        scenario.capture,
        CaptureObservation::CancelAfterControlPid
            | CaptureObservation::ReleaseControlPidAfterEnforcement
    ) {
        fixture.processes.control_pid_gate().hold();
    }
    if matches!(
        scenario.processes,
        ProcessObservation::CancelDuringFallbackStop
    ) {
        fixture.processes.stall_stop();
    }
    if matches!(scenario.service, ServiceMode::TimeoutAfterCapture) {
        fixture.processes.timeout_after_settle();
    }
    match scenario.service {
        ServiceMode::NonzeroExit => fixture.processes.exit_with(EXIT_CODE),
        ServiceMode::Signalled => fixture.processes.exit_with(SIGNALLED),
        _ => {}
    }
    Ok(fixture)
}

async fn observe_processes(
    observation: ProcessObservation,
    processes: &mut crate::terminal_capture::custody_tests::FixtureProcesses,
    cancel: &AttemptCancel,
) -> std::io::Result<Option<Instant>> {
    match observation {
        ProcessObservation::Untouched => Ok(None),
        ProcessObservation::CancelAfterFailedKillFallback => {
            processes.await_failed_kill_fallback(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        ProcessObservation::CancelDuringFallbackStop => {
            processes.wait_for_stop_call(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        ProcessObservation::CancelAfterMainKillAttempt => {
            processes.wait_for_main_kill_attempt(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            processes.finish_after_retirement(true, LIMIT).await?;
            Ok(None)
        }
        ProcessObservation::CancelAfterMainKillAttemptOnly => {
            processes.wait_for_main_kill_attempt(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        ProcessObservation::CancelDuringFinalWatchdogAbort => {
            processes.wait_for_abort_kill(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            Ok(None)
        }
        ProcessObservation::RetirePayload { await_stop } => processes
            .finish_after_retirement(await_stop, LIMIT)
            .await
            .map(|()| None),
        ProcessObservation::RetireThenAcknowledgeKill => {
            processes.finish_after_retirement(false, LIMIT).await?;
            processes.acknowledge_escalation(LIMIT).await?;
            Ok(None)
        }
        ProcessObservation::ProtocolFailureKill => {
            processes.finish_after_main_kill(LIMIT).await.map(|()| None)
        }
        ProcessObservation::MainProcessKill => {
            processes.finish_after_main_kill(LIMIT).await.map(|()| None)
        }
        ProcessObservation::FailedKillFallback => processes
            .await_failed_kill_fallback(LIMIT)
            .await
            .map(|()| None),
        ProcessObservation::Escalate {
            wait_for_stop,
            start_helper_during_kill,
        } => processes
            .observe_fallback(LIMIT, wait_for_stop, start_helper_during_kill, false)
            .await
            .map(Some),
    }
}

async fn observe_capture(
    observation: CaptureObservation,
    cancel: &AttemptCancel,
    control_pid_gate: Arc<crate::terminal_capture::custody_tests::ControlPidGate>,
    result_gate: Arc<crate::terminal_capture::custody_tests::SettledResultGate>,
    mut activation: tokio::sync::watch::Receiver<Option<Instant>>,
    watchdog: Duration,
) -> std::io::Result<Option<Instant>> {
    match observation {
        CaptureObservation::None => Ok(None),
        CaptureObservation::CancelAfterControlPid => {
            control_pid_gate.wait_until_entered(LIMIT).await?;
            cancel.cancel(CancelSource::CancelRequest);
            control_pid_gate.release();
            Ok(None)
        }
        CaptureObservation::ReleaseControlPidAfterEnforcement => {
            control_pid_gate.wait_until_entered(LIMIT).await?;
            let activation_time = *activation
                .wait_for(Option::is_some)
                .await
                .map_err(std::io::Error::other)?;
            let activated = activation_time
                .ok_or_else(|| std::io::Error::other("the owner did not record activation"))?;
            let enforcement = activated
                .checked_add(watchdog)
                .and_then(|deadline| deadline.checked_add(Duration::from_nanos(WATCHDOG_GRACE_NS)))
                .and_then(|deadline| deadline.checked_add(Duration::from_millis(25)))
                .ok_or_else(|| std::io::Error::other("the enforcement deadline overflowed"))?;
            tokio::time::sleep_until(enforcement.into()).await;
            let released_at = Instant::now();
            control_pid_gate.release();
            Ok(Some(released_at))
        }
        CaptureObservation::HoldSettledResult => {
            result_gate.wait_until_entered(LIMIT).await?;
            Ok(None)
        }
    }
}

fn assert_settled_execution(execution: &SystemdExecution, ending: AttemptEnding) -> TestResult {
    assert_eq!(execution.attempt_id, ATTEMPT);
    assert_eq!(execution.ending, ending);
    assert!(matches!(execution.network, NetworkEvidence::None));
    assert_successful_terminal(
        execution
            .evidence
            .terminal()
            .ok_or("missing terminal evidence")?,
    )
}

fn assert_successful_terminal(terminal: &TerminalResources) -> TestResult {
    let snapshot = terminal.terminal().as_ref().map_err(ToString::to_string)?;
    assert_eq!(
        snapshot.raw(AttemptLimitEventSource::PidsEventsLocal),
        b"max 0\n"
    );
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.invocation_id(), INVOCATION);
    assert_eq!(service.result(), SystemdServiceResult::Success);
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn the_owner_captures_before_retirement_then_settles_the_empty_invocation() -> TestResult {
    let run = Box::pin(run_supervisor(SupervisorScenario::PAYLOAD_EXIT, INVOCATION)).await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert_settled_execution(&run.execution?, AttemptEnding::CgroupEmpty)?;
    assert!(run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_local_protocol_failure_kills_main_and_keeps_terminal_capture() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::LOCAL_PROTOCOL_FAILURE,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert!(run.unpinned);
    assert_eq!(run.main_kill_calls, 1);
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::ProtocolFailureKilled);
    assert_eq!(
        execution.network.termination(),
        Some(LocalNetworkTermination::ProtocolFailure)
    );
    assert!(execution.network.transcript_digests().is_empty());
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("the Local protocol failure lost terminal evidence")?;
    assert!(terminal.terminal().is_ok());
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn the_execute_owner_reports_failed_removal_after_a_successful_local_exchange() -> TestResult
{
    let fixture = terminal_fixture(INVOCATION, false).await?;
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt: fixture_attempt,
        release,
        mut processes,
    } = fixture;
    let (endpoint, remote) = local_remote()?;
    let plan = crate::test_fixtures::plan()?;
    let capability = crate::test_fixtures::capability(endpoint);
    let admission = crate::test_fixtures::admission(
        ATTEMPT,
        crate::test_fixtures::grant_authority(),
        [4, 5, 6],
        vec![(plan.clone(), capability.clone())],
    );
    let attempt = AdmittedAttempt::for_test(
        ATTEMPT,
        fixture_attempt.authority(),
        SandboxExecutionMode::Local,
    )?
    .with_launcher(fixture_attempt.launcher().clone())
    .allowing(vec![capability]);
    let recheck_attempt = attempt.clone();
    let mode = crate::ModePlan::Local {
        admission: Box::new(admission),
    };
    let (store_root, capture_store) = capture_store()?;
    let cancel = AttemptCancel::new();
    let job = ExecuteJob {
        attempt,
        mode,
        capture_store,
        cancel: cancel.signal(),
    };
    let (activation, _) = tokio::sync::watch::channel(None);
    let host = OwnerExecutionHost {
        manager: manager.clone(),
        started: started.clone(),
        cgroup: Mutex::new(Some(cgroup)),
        adapter: OwnerAdapter::Exchange(plan),
        exchange: Mutex::new(None),
        activation,
        running: None,
        keep_adapter_stdio: false,
        held_stdio: Mutex::new(Vec::new()),
    };
    let mut barrier = OwnerReleaseBarrier {
        evidence: Some(release),
        cancel_after_release: None,
    };
    let network = OwnerNetworkPort {
        panics: false,
        fail_removal: true,
    };
    let seconds = Duration::from_secs;
    let cleanup = CleanupBudget::new(seconds(1), seconds(2), seconds(3), seconds(4), seconds(5))?;
    let execution = manager.execute_terminal_hold(
        &host,
        &mut barrier,
        &network,
        job,
        move || Ok(checked_root(&recheck_attempt)),
        cleanup,
    );
    let (execution, process_result) =
        tokio::join!(execution, processes.finish_after_retirement(false, LIMIT),);
    process_result?;
    let execution = execution.map_err(|failure| failure.error)?;
    let response = host
        .exchange_response()?
        .ok_or("the unit did not receive a Local response")?;
    assert_eq!(response, crate::test_fixtures::RESPONSE);
    assert_eq!(
        remote
            .join()
            .map_err(|_| std::io::Error::other("the loopback remote thread panicked"))??,
        crate::test_fixtures::REQUEST,
    );
    assert!(matches!(execution.network, NetworkEvidence::Local(_)));
    assert_eq!(
        execution.network_removal,
        Some(crate::NetworkRemovalFailure::new("the kernel refused"))
    );
    drop(store_root);
    Ok(())
}

#[tokio::test]
async fn a_failed_local_protocol_kill_aborts_capture_with_no_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::LOCAL_PROTOCOL_FAILURE_KILL_FAILS,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    let Err(failure) = run.execution else {
        return Err("an unacknowledged Local kill cannot produce terminal evidence".into());
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn cancellation_during_a_local_protocol_kill_keeps_its_unacknowledged_result() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_DURING_LOCAL_PROTOCOL_FAILURE_KILL,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    let Err(failure) = run.execution else {
        return Err(
            "an in-flight unacknowledged Local kill cannot produce terminal evidence".into(),
        );
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn watchdog_main_kill_causes_the_helper_and_keeps_terminal_capture() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::WATCHDOG_KILL,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert_eq!(run.stop_calls, 0);
    assert_eq!(run.main_kill_calls, 1);
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::WatchdogKilled);
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("watchdog terminal capture was lost")?;
    assert!(terminal.terminal().is_ok());
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_watchdog_kill_aborts_capture_with_no_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::WATCHDOG_KILL_FAILS,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    let Err(failure) = run.execution else {
        return Err("an unacknowledged watchdog kill cannot produce terminal evidence".into());
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged watchdog kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn cancellation_before_local_protocol_failure_uses_stop_without_a_main_kill() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_LOCAL_PROTOCOL_FAILURE,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert!(!run.cgroup_killed);
    assert!(run.unpinned);
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 0);
    let execution = run.execution?;
    assert_eq!(
        execution.ending,
        AttemptEnding::Cancelled { watchdog: false }
    );
    assert_eq!(
        execution.network.termination(),
        Some(LocalNetworkTermination::ProtocolFailure)
    );
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("cancellation lost terminal evidence")?;
    assert!(terminal.terminal().is_ok());
    assert!(terminal.unpinned().is_ok());
    Ok(())
}

#[tokio::test]
async fn cancellation_requests_stop_and_keeps_the_same_terminal_custody_order() -> TestResult {
    let run = Box::pin(run_supervisor(SupervisorScenario::CANCELLED, INVOCATION)).await?;
    assert!(run.cgroup_empty);
    assert_settled_execution(
        &run.execution?,
        AttemptEnding::Cancelled { watchdog: false },
    )?;
    assert!(run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_settled_result_from_another_invocation_yields_no_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(SupervisorScenario::PAYLOAD_EXIT, [0x22; 16])).await?;
    let Err(failure) = run.execution else {
        return Err("another invocation cannot settle the attempt".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the qualified owner did not reject the terminal capture".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Settled(TerminalServiceError::Read(
            SystemdUnitResultError::InvocationMismatch
        )))
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn an_extra_cgroup_member_forfeits_capture_and_keeps_the_first_stop_deadlines() -> TestResult
{
    let run = Box::pin(run_supervisor(SupervisorScenario::ESCALATED, INVOCATION)).await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("a nonexclusive helper cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the qualified owner did not reject the terminal capture".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    let deadlines = evidence
        .terminal_deadlines()
        .ok_or("cleanup deadlines were lost")?;
    let stop_seen = run.stop_seen.ok_or("the first StopUnit was not observed")?;
    let grace = deadlines.shutdown().grace().into_std();
    assert!((run.started_at + GRACE..=stop_seen + GRACE).contains(&grace));
    assert_eq!(
        deadlines
            .released()
            .into_std()
            .checked_duration_since(grace),
        LIMIT.checked_sub(GRACE),
    );
    Ok(())
}

#[tokio::test]
async fn a_missing_stop_post_helper_fails_closed_and_escalates_the_cgroup() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::MISSING_HELPER,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("terminal evidence cannot be produced when the helper is missing".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed on the missing helper".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn an_unavailable_payload_pidfd_forfeits_terminal_capture_and_kills_the_cgroup() -> TestResult
{
    let run = Box::pin(run_supervisor(
        SupervisorScenario::PAYLOAD_PIDFD_UNAVAILABLE,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    assert_eq!(run.stop_calls, 0);
    let Err(failure) = run.execution else {
        return Err("terminal evidence cannot be captured without the payload pidfd".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed on an unavailable payload pidfd".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Process(
            crate::KernelObservationError::NoMainProcess
        ))
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_helper_starting_during_kill_unit_cannot_create_terminal_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::HELPER_STARTS_DURING_KILL,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("a helper appearing during escalation cannot create terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed during helper escalation".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_settled_result_read_held_past_its_limit_returns_before_the_grace_deadline() -> TestResult
{
    let run = Box::pin(run_supervisor(
        SupervisorScenario::HOLD_SETTLED_RESULT,
        INVOCATION,
    ))
    .await?;
    let Err(failure) = run.execution else {
        return Err("a held settled-result read cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not bound the settled-result read".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    let deadlines = evidence
        .terminal_deadlines()
        .ok_or("the original cleanup deadlines were lost")?;
    let grace = deadlines.shutdown().grace().into_std();
    assert!(run.completed_at < grace);
    assert!((run.started_at + GRACE..=run.completed_at + GRACE).contains(&grace));
    Ok(())
}

#[tokio::test]
async fn a_result_read_past_the_settle_cutoff_still_settles_within_the_reserve() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let cutoff = Instant::now() + LIMIT;
    let helper = require_held(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
            .await?,
    )?;
    let capture = helper.capture(cutoff).await?.retire(cutoff).await?;
    processes.finish_after_retirement(false, LIMIT).await?;
    processes.hold_settled_result();
    let result_gate = processes.settled_result_gate();
    let mut adapter = tokio::spawn(std::future::ready(
        crate::test_fixtures::adapter_io().ok_or("no adapter record")?,
    ));
    // The settle cutoff is already reached, so only the reserves remain.
    let settle_by = Instant::now();
    let window = SettleWindow {
        deadlines: TerminalDeadlines::bounded(settle_by, budget()?, settle_by + LIMIT),
        settle_by,
    };
    let settling = Box::pin(manager.settle_terminal_hold(
        &started,
        TerminalRunWitness {
            invocation_id: Some(INVOCATION),
            running_timeout: None,
        },
        capture,
        window,
        TerminalNetworkResult {
            evidence: NetworkEvidence::None,
            main_process_kill: MainProcessKill::NotRequested,
        },
        false,
        &mut adapter,
    ));
    let releasing = async {
        result_gate.wait_until_entered(LIMIT).await?;
        let released_at = Instant::now();
        result_gate.release();
        Ok::<_, std::io::Error>(released_at)
    };
    let (settled, released_at) = tokio::join!(settling, releasing);
    let settled = settled?;
    assert!(released_at? > settle_by);
    assert_successful_terminal(&settled.terminal)?;
    assert!(matches!(settled.network, NetworkEvidence::None));
    assert!(!settled.protocol_failure_killed);
    assert!(!settled.watchdog_kill);
    assert!(processes.unpinned());
    assert!(processes.cgroup_empty()?);
    assert!(!processes.cgroup_kill_requested()?);
    Ok(())
}

#[tokio::test]
async fn a_result_read_held_past_its_extension_fails_with_the_abort_window_intact() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::RESULT_HELD_PAST_THE_EXTENSION,
        INVOCATION,
    ))
    .await?;
    let Err(failure) = run.execution else {
        return Err("a held settled-result read cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not bound the settled-result read".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let grace = failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal_deadlines()
        .ok_or("the original cleanup deadlines were lost")?
        .shutdown()
        .grace()
        .into_std();
    assert!(run.completed_at < grace);
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn cancellation_after_capture_entry_keeps_terminal_custody() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_AFTER_CAPTURE,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert_eq!(run.stop_calls, 0);
    assert!(run.unpinned);
    assert_settled_execution(
        &run.execution?,
        AttemptEnding::Cancelled { watchdog: false },
    )?;
    Ok(())
}

#[tokio::test]
async fn a_successful_payload_with_a_helper_that_never_execs_forfeits_capture_and_kills_the_cgroup(
) -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::HELPER_TIMEOUT,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(run.cgroup_empty);
    let Err(failure) = run.execution else {
        return Err("a helper that never execs cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::Killed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the bounded helper timeout".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_stop_phase_timeout_first_seen_after_capture_fails_closed() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::TIMEOUT_FIRST_VISIBLE_AFTER_CAPTURE,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_empty);
    assert!(run.cgroup_killed);
    let Err(failure) = run.execution else {
        return Err("a changed stop-phase result cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not reject the changed stop-phase result".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Changed)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_settled_timeout_binds_the_original_running_witness_and_stop_post_capture() -> TestResult
{
    let run = Box::pin(run_supervisor(
        SupervisorScenario::TIMEOUT_WITH_WITNESS,
        INVOCATION,
    ))
    .await?;
    let running = run.running.ok_or("missing initial running witness")?;
    assert!(run.unpinned);
    let execution = run.execution?;
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("missing terminal evidence")?;
    let proof = terminal
        .timeout_proof()
        .ok_or("missing runtime timeout proof")?;
    assert_eq!(proof.invocation_id, INVOCATION);
    assert_eq!(proof.running_started_at, running.started_at);
    assert_eq!(proof.running_checked_at, running.checked_at);
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.result(), SystemdServiceResult::Timeout);
    assert_eq!(proof.stop_post_service, ServiceFacts::from(service));
    let observed = terminal
        .terminal()
        .as_ref()
        .map_err(ToString::to_string)?
        .observed_at_ns()
        .ok_or("terminal capture lacks a timestamp")?;
    assert!(proof.running_checked_at.get() <= observed);
    assert!(proof.running_started_at <= proof.active_exit);
    assert!((proof.active_exit.get()..=proof.stop_post_checked_at.get()).contains(&observed));
    Ok(())
}

#[tokio::test]
async fn runtime_timeout_keeps_the_release_witness_when_a_helper_read_crosses_enforcement(
) -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::RUNTIME_TIMEOUT_HELPER_READ_CROSSES_ENFORCEMENT,
        INVOCATION,
    ))
    .await?;
    assert!(
        run.capture_release_at
            .ok_or("the held helper read was not released")?
            > run.enforcement
    );
    let running = run
        .running
        .ok_or("the release-time running witness was lost")?;
    let execution = run.execution?;
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("the runtime timeout lacked terminal evidence")?;
    let proof = terminal
        .timeout_proof()
        .ok_or("the runtime timeout proof was lost across enforcement")?;
    assert_eq!(proof.running_started_at, running.started_at);
    assert_eq!(proof.running_checked_at, running.checked_at);
    let service = terminal.service().as_ref().map_err(ToString::to_string)?;
    assert_eq!(service.result(), SystemdServiceResult::Timeout);
    Ok(())
}

#[tokio::test]
async fn a_settled_timeout_without_a_running_witness_cannot_produce_terminal_evidence() -> TestResult
{
    let run = Box::pin(run_supervisor(
        SupervisorScenario::TIMEOUT_WITHOUT_WITNESS,
        INVOCATION,
    ))
    .await?;
    let Err(failure) = run.execution else {
        return Err("a timeout without a running witness cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the qualified owner did not reject the terminal capture".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::TimeoutProof)
    ));
    let evidence = failure.evidence.ok_or("release evidence was lost")?;
    assert!(evidence.release().release().is_some());
    assert!(evidence.terminal().is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn a_stalled_watchdog_kill_is_bounded_by_the_helper_schedule() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::WATCHDOG_KILL_STALLS,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.main_kill_calls, 1);
    assert!(run.completed_at < run.started_at + Duration::from_secs(8));
    assert!(run.cgroup_killed);
    let Err(failure) = run.execution else {
        return Err("a stalled kill cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail closed on the stalled kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    assert!(!run.unpinned);
    Ok(())
}

#[tokio::test]
async fn cancellation_after_an_unacknowledged_watchdog_kill_aborts_capture() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_AFTER_FAILED_WATCHDOG_KILL,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.stop_calls, 1);
    assert_eq!(run.main_kill_calls, 1);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("an unacknowledged watchdog kill cannot produce terminal evidence".into());
    };
    assert!(failure
        .evidence
        .as_ref()
        .is_some_and(|evidence| evidence.terminal().is_none()));
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged watchdog kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn local_cancellation_during_an_unacknowledged_watchdog_kill_has_no_follow_up_kill_or_stop(
) -> TestResult {
    for finish in [
        SupervisorScenario::CANCELLED_LOCAL_AFTER_FAILED_WATCHDOG_KILL,
        SupervisorScenario::CANCELLED_LOCAL_WATCHDOG_KILL_DEADLINE,
        SupervisorScenario::CANCELLED_LOCAL_DURING_WATCHDOG_FALLBACK_CONTROL_PID,
    ] {
        let run = Box::pin(run_supervisor(finish, INVOCATION)).await?;
        assert_eq!(run.main_kill_calls, 1);
        assert_eq!(run.stop_calls, 0);
        assert!(!run.cgroup_killed);
        assert!(!run.unpinned);
        let Err(failure) = run.execution else {
            return Err(
                "a Local cancellation after an unacknowledged watchdog kill cannot capture".into(),
            );
        };
        assert_eq!(failure.unit, UnitState::KillFailed);
        assert_eq!(
            failure.cleanup,
            ExecuteFailureCleanup::PreserveForReconciliation
        );
        let ExecuteError::TerminalCapture(error) = failure.error else {
            return Err("the owner did not preserve the uncertain unit for reconciliation".into());
        };
        assert!(matches!(
            error.downcast_ref::<TerminalCaptureError>(),
            Some(TerminalCaptureError::MainKillUnacknowledged)
        ));
        assert!(failure
            .evidence
            .ok_or("release evidence was lost")?
            .terminal()
            .is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_cancelled_watchdog_kill_deadline_without_a_local_network_is_not_preserved() -> TestResult
{
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_WATCHDOG_KILL_DEADLINE,
        INVOCATION,
    ))
    .await?;
    let Err(failure) = run.execution else {
        return Err("a stalled watchdog kill cannot produce terminal evidence".into());
    };
    assert_eq!(failure.cleanup, ExecuteFailureCleanup::Finish);
    Ok(())
}

#[tokio::test]
async fn an_uncancelled_local_watchdog_kill_failure_runs_abort_and_defers_cleanup_decision(
) -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::LOCAL_WATCHDOG_KILL_FAILS,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.main_kill_calls, 1);
    assert_eq!(run.stop_calls, 1);
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err(
            "an unacknowledged Local watchdog kill cannot capture terminal evidence".into(),
        );
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliationIfCancelled
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the unacknowledged watchdog kill".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn a_failed_cgroup_kill_while_reaping_a_local_watchdog_failure_preserves_the_attempt(
) -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::LOCAL_WATCHDOG_KILL_FAILS_WITHOUT_CGROUP_KILL,
        INVOCATION,
    ))
    .await?;
    let Err(failure) = run.execution else {
        return Err("an unreaped Local watchdog failure cannot capture terminal evidence".into());
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliation
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    Ok(())
}

#[tokio::test]
async fn cancellation_during_the_final_local_watchdog_abort_skips_cgroup_kill() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_DURING_FINAL_WATCHDOG_ABORT,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.main_kill_calls, 1);
    assert_eq!(run.stop_calls, 1);
    assert!(!run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err(
            "a Local cancellation cannot capture after an unacknowledged watchdog kill".into(),
        );
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliation
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn cancellation_during_local_watchdog_fallback_stop_preserves_the_attempt() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CANCELLED_LOCAL_DURING_WATCHDOG_FALLBACK_STOP,
        INVOCATION,
    ))
    .await?;
    assert_eq!(run.main_kill_calls, 1);
    assert_eq!(run.stop_calls, 1);
    assert!(!run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a cancelled fallback stop cannot produce terminal evidence".into());
    };
    assert_eq!(
        failure.cleanup,
        ExecuteFailureCleanup::PreserveForReconciliation
    );
    assert_eq!(failure.unit, UnitState::KillFailed);
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not preserve the cancelled fallback".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::MainKillUnacknowledged)
    ));
    Ok(())
}

#[tokio::test]
async fn a_failed_local_proxy_forfeits_capture_and_kills_the_unit() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::LOCAL_SERVE_FAILURE,
        INVOCATION,
    ))
    .await?;
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a failed proxy cannot produce terminal evidence".into());
    };
    assert_eq!(failure.unit, UnitState::KillFailed);
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not report the proxy failure".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::ProxyFailed)
    ));
    Ok(())
}

#[tokio::test]
async fn a_silent_adapter_channel_cannot_hold_the_settlement() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::ADAPTER_READ_STALLS,
        INVOCATION,
    ))
    .await?;
    assert!(run.completed_at < run.started_at + LIMIT);
    assert!(!run.cgroup_killed);
    assert!(run.unpinned);
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
    assert!(execution.evidence.terminal().is_some());
    Ok(())
}

#[tokio::test]
async fn a_stalled_network_join_fails_the_settlement_at_its_deadline() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::NETWORK_JOIN_STALLS,
        INVOCATION,
    ))
    .await?;
    assert!(run.completed_at < run.started_at + LIMIT);
    assert!(run.cgroup_killed);
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a stalled network join cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail the settlement".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn a_nonzero_exit_and_a_signal_are_settled_through_the_owner() -> TestResult {
    for (finish, result) in [
        (
            SupervisorScenario::NONZERO_EXIT,
            SystemdServiceResult::ExitCode,
        ),
        (SupervisorScenario::SIGNALLED, SystemdServiceResult::Signal),
    ] {
        let run = Box::pin(run_supervisor(finish, INVOCATION)).await?;
        assert!(run.cgroup_empty);
        assert!(!run.cgroup_killed);
        assert!(run.unpinned);
        let execution = run.execution?;
        assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
        let terminal = execution
            .evidence
            .terminal()
            .ok_or("missing terminal evidence")?;
        let service = terminal.service().as_ref().map_err(ToString::to_string)?;
        assert_eq!(service.result(), result);
    }
    Ok(())
}

fn budget() -> TestResult<CleanupBudget> {
    let seconds = Duration::from_secs;
    Ok(CleanupBudget::new(
        GRACE,
        seconds(7),
        seconds(8),
        seconds(9),
        LIMIT,
    )?)
}

fn exhausted() -> TestResult<TerminalDeadlines> {
    let now = Instant::now();
    Ok(TerminalDeadlines::bounded(now, budget()?, now))
}

fn owner_of<'a>(
    fixture: &'a mut TerminalFixture,
    cancel: &AttemptCancel,
) -> TestResult<TerminalOwner<'a>> {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        ..
    } = fixture;
    Ok(TerminalOwner {
        manager: &*manager,
        started: &*started,
        cgroup,
        attempt: &*attempt,
        release: &*release,
        cancel: cancel.signal(),
        proxy_failed: tokio::sync::watch::channel(false).1,
        kill_failed: tokio::sync::watch::channel(false).1,
        cleanup_budget: budget()?,
        enforcement: Instant::now() + LIMIT,
        call: LIMIT,
        running: None,
        network_is_local: false,
    })
}

#[test]
fn a_helper_schedule_without_time_left_has_no_cutoff() -> TestResult {
    let wait = HelperWait {
        schedule: Some(exhausted()?),
        ..HelperWait::default()
    };
    assert!(wait.cutoff(Instant::now() + LIMIT).is_none());
    let now = Instant::now();
    let open = TerminalDeadlines::bounded(now, budget()?, now + LIMIT);
    let helper = open.helper_cutoff().ok_or("no helper cutoff")?;
    let enforcement = now + Duration::from_millis(1);
    let pending = HelperWait {
        schedule: Some(open),
        ..HelperWait::default()
    };
    assert_eq!(pending.cutoff(enforcement), Some(enforcement));
    let enforced = HelperWait {
        watchdog_enforced: true,
        ..pending
    };
    assert_eq!(enforced.cutoff(enforcement), Some(helper));
    assert_eq!(HelperWait::default().cutoff(enforcement), Some(enforcement));
    Ok(())
}

#[tokio::test]
async fn a_replay_bound_serves_its_recorded_exchanges_without_a_proxy() -> TestResult {
    let (_root, store) = capture_store()?;
    let bound = Bound::<TestConnector>::Replay(Vec::new());
    let (served, protocol_failure) = serve_bound(bound, store, Instant::now() + LIMIT).await;
    assert!(matches!(
        served,
        Ok(NetworkEvidence::Replay(ref exchanges)) if exchanges.is_empty()
    ));
    assert!(!protocol_failure);
    Ok(())
}

#[tokio::test]
async fn the_owner_fails_closed_when_the_payload_pidfd_is_unavailable() -> TestResult {
    let mut fixture = terminal_fixture_without_payload_pidfd(INVOCATION).await?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let no_process = |result: Result<(), TerminalCaptureError>| {
        matches!(
            result,
            Err(TerminalCaptureError::Process(
                crate::KernelObservationError::NoMainProcess
            ))
        )
    };
    assert!(no_process(owner.main_running().map(|_| ())));
    let mut wait = HelperWait::default();
    assert!(no_process(
        owner.request_payload_stop(&mut wait).map(|_| ())
    ));
    cancel.cancel(CancelSource::CancelRequest);
    assert!(no_process(
        owner.await_sole_helper(&mut wait).await.map(|_| ())
    ));
    assert!(wait.stop_requested);
    let mut wait = HelperWait::default();
    assert!(no_process(owner.enforce_watchdog(&mut wait).await));
    let mut wait = HelperWait::default();
    let enforcement = owner.enforcement;
    assert!(no_process(
        owner.on_deadline(&mut wait, enforcement).await.map(|_| ())
    ));
    assert!(wait.watchdog_enforced);
    Ok(())
}

#[tokio::test]
async fn an_exhausted_helper_schedule_is_a_deadline_everywhere() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let spent = || HelperWait {
        schedule: exhausted().ok(),
        ..HelperWait::default()
    };
    let deadline = |result: Result<(), TerminalCaptureError>| {
        matches!(result, Err(TerminalCaptureError::Deadline))
    };
    assert!(deadline(owner.anchored_cutoff(&mut spent()).map(|_| ())));
    assert!(deadline(
        owner.await_sole_helper(&mut spent()).await.map(|_| ())
    ));
    assert!(deadline(
        owner.on_kill_failed(&mut spent()).await.map(|_| ())
    ));
    assert!(deadline(owner.enforce_watchdog(&mut spent()).await));
    assert!(deadline(
        owner.request_payload_stop(&mut spent()).map(|_| ())
    ));
    Ok(())
}

#[tokio::test]
async fn an_owner_without_a_released_invocation_cannot_observe_the_payload() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    fixture.release = ReleaseOutcome::new(None, None, None);
    let cancel = AttemptCancel::new();
    let owner = owner_of(&mut fixture, &cancel)?;
    assert!(matches!(
        owner.main_running(),
        Err(TerminalCaptureError::ReleasedInvocation)
    ));
    Ok(())
}

#[tokio::test]
async fn a_failed_unpin_fails_the_settlement_and_keeps_the_release_evidence() -> TestResult {
    let run = Box::pin(run_supervisor(SupervisorScenario::UNPIN_FAILS, INVOCATION)).await?;
    let Err(failure) = run.execution else {
        return Err("a failed unpin cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail the settlement".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Unpin(_))
    ));
    assert!(failure
        .evidence
        .ok_or("release evidence was lost")?
        .terminal()
        .is_none());
    Ok(())
}

#[tokio::test]
async fn a_cgroup_that_never_empties_fails_the_settlement_at_its_deadline() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::CGROUP_STAYS_POPULATED,
        INVOCATION,
    ))
    .await?;
    assert!(!run.unpinned);
    let Err(failure) = run.execution else {
        return Err("a populated cgroup cannot produce terminal evidence".into());
    };
    let ExecuteError::TerminalCapture(error) = failure.error else {
        return Err("the owner did not fail the settlement".into());
    };
    assert!(matches!(
        error.downcast_ref::<TerminalCaptureError>(),
        Some(TerminalCaptureError::Deadline)
    ));
    Ok(())
}

#[tokio::test]
async fn a_helper_that_cannot_be_captured_is_not_retired_or_timed() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let now = Instant::now();
    let deadlines = TerminalDeadlines::bounded(now, budget()?, now + LIMIT);
    let helper = require_held(
        manager
            .terminal_helper(&started, &cgroup, &attempt, &release, now + LIMIT)
            .await?,
    )?;
    std::fs::remove_file(processes.cgroup_file("pids.events.local"))?;
    assert!(matches!(
        capture_helper(
            helper,
            deadlines,
            #[cfg(feature = "test-support")]
            "attempt.service",
        )
        .await,
        Err(TerminalCaptureError::Cgroup(_))
    ));
    assert!(processes.helper_is_running()?);
    Ok(())
}

#[tokio::test]
async fn an_exhausted_capture_schedule_is_a_deadline_before_any_capture() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let helper = require_held(
        manager
            .terminal_helper(
                &started,
                &cgroup,
                &attempt,
                &release,
                Instant::now() + LIMIT,
            )
            .await?,
    )?;
    assert!(matches!(
        capture_helper(
            helper,
            exhausted()?,
            #[cfg(feature = "test-support")]
            "attempt.service",
        )
        .await,
        Err(TerminalCaptureError::Deadline)
    ));
    Ok(())
}

#[tokio::test]
async fn a_helper_lookup_passes_through_everything_but_a_deadline() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let mut wait = HelperWait::default();
    let cutoff = Instant::now() + LIMIT;
    assert!(matches!(
        owner.on_helper(&mut wait, cutoff, Ok(None)).await,
        Ok(None)
    ));
    assert!(matches!(
        owner
            .on_helper(&mut wait, cutoff, Err(TerminalCaptureError::Changed))
            .await,
        Err(TerminalCaptureError::Changed)
    ));
    assert!(matches!(
        owner
            .on_helper(&mut wait, cutoff, Err(TerminalCaptureError::Deadline))
            .await,
        Err(TerminalCaptureError::Deadline)
    ));
    Ok(())
}

#[tokio::test]
async fn a_found_helper_is_handed_back_by_the_event_and_a_missing_one_is_not() -> TestResult {
    let mut fixture = terminal_fixture(INVOCATION, false).await?;
    fixture.processes.exit_payload()?;
    let cancel = AttemptCancel::new();
    let mut owner = owner_of(&mut fixture, &cancel)?;
    let mut wait = HelperWait::default();
    let cutoff = Instant::now() + LIMIT;
    let HelperEvent::Helper(found) = owner.next_event(&mut wait, cutoff).await else {
        return Err("expected a helper event".into());
    };
    let helper = (*found)?;
    assert!(helper.is_some());
    assert!(matches!(
        owner.on_helper(&mut wait, cutoff, Ok(helper)).await,
        Ok(Some(_))
    ));
    assert!(matches!(
        owner.on_helper(&mut wait, cutoff, Ok(None)).await,
        Ok(None)
    ));
    Ok(())
}

#[tokio::test]
async fn a_settled_timeout_needs_the_stop_post_active_exit_as_well() -> TestResult {
    let TerminalFixture {
        manager,
        started,
        cgroup,
        attempt,
        release,
        mut processes,
    } = terminal_fixture(INVOCATION, false).await?;
    processes.exit_payload()?;
    let cutoff = Instant::now() + LIMIT;
    let capture = manager
        .terminal_helper(&started, &cgroup, &attempt, &release, cutoff)
        .await?;
    let capture = require_held(capture)?
        .capture(cutoff)
        .await?
        .retire(cutoff)
        .await?;
    let settled = crate::SystemdUnitResultObservation::for_test(&started, "timeout", 0, 0)?;
    let at = std::num::NonZeroU64::MIN;
    let running = crate::RunningTimeoutWitness {
        started_at: at,
        checked_at: at,
    };
    assert!(matches!(
        timeout_proof(&capture, &settled, Some(running)),
        Err(TerminalCaptureError::TimeoutProof)
    ));
    let success = crate::SystemdUnitResultObservation::for_test(&started, "success", 1, 0)?;
    assert!(matches!(
        timeout_proof(&capture, &success, Some(running)),
        Ok(None)
    ));
    Ok(())
}

#[tokio::test]
async fn an_ended_helper_uses_the_populated_zero_terminal_capture() -> TestResult {
    let run = Box::pin(run_supervisor(
        SupervisorScenario::HELPER_ENDED_BEFORE_OBSERVATION,
        INVOCATION,
    ))
    .await?;
    let execution = run.execution?;
    assert_eq!(execution.ending, AttemptEnding::CgroupEmpty);
    let terminal = execution
        .evidence
        .terminal()
        .ok_or("missing terminal evidence")?;
    let snapshot = terminal.terminal().as_ref().map_err(ToString::to_string)?;
    assert_eq!(
        snapshot.raw(AttemptLimitEventSource::PidsEventsLocal),
        b"max 1\n"
    );
    Ok(())
}

#[tokio::test]
async fn dropping_the_workers_reports_an_unclean_end_and_stops_both_tasks() -> TestResult {
    let (network_stopped, network_dropped) = tokio::sync::oneshot::channel::<()>();
    let (adapter_stopped, adapter_dropped) = tokio::sync::oneshot::channel::<()>();
    let (ended, observed) = tokio::sync::watch::channel(None);
    let workers = TerminalWorkers {
        network: tokio::spawn(async move {
            let _held = network_stopped;
            std::future::pending().await
        }),
        adapter: tokio::spawn(async move {
            let _held = adapter_stopped;
            std::future::pending().await
        }),
        ended,
    };
    assert_eq!(*observed.borrow(), None);
    drop(workers);
    assert_eq!(*observed.borrow(), Some(false));
    assert!(tokio::time::timeout(LIMIT, network_dropped).await?.is_err());
    assert!(tokio::time::timeout(LIMIT, adapter_dropped).await?.is_err());
    Ok(())
}

#[test]
fn a_settled_service_without_a_helper_has_ended_with_no_stop_post() {
    assert!(settled_without_stop_post("inactive", false));
    assert!(settled_without_stop_post("failed", false));
    assert!(!settled_without_stop_post("active", false));
    assert!(!settled_without_stop_post("inactive", true));
}

#[test]
fn a_failure_preserves_its_custody_only_after_an_unacknowledged_local_kill() {
    use super::super::ExecuteFailureCleanup as Cleanup;
    assert!(matches!(
        failure_cleanup(FailureCleanupFacts {
            local_watchdog_kill_unacknowledged: false,
            cancelled: true,
            abort_action: TerminalAbortAction::LeaveForReconciliation,
        }),
        Cleanup::Finish
    ));
    assert!(matches!(
        failure_cleanup(FailureCleanupFacts {
            local_watchdog_kill_unacknowledged: true,
            cancelled: true,
            abort_action: TerminalAbortAction::KillAll,
        }),
        Cleanup::PreserveForReconciliation
    ));
    assert!(matches!(
        failure_cleanup(FailureCleanupFacts {
            local_watchdog_kill_unacknowledged: true,
            cancelled: false,
            abort_action: TerminalAbortAction::LeaveForReconciliation,
        }),
        Cleanup::PreserveForReconciliation
    ));
    assert!(matches!(
        failure_cleanup(FailureCleanupFacts {
            local_watchdog_kill_unacknowledged: true,
            cancelled: false,
            abort_action: TerminalAbortAction::KillAll,
        }),
        Cleanup::PreserveForReconciliationIfCancelled
    ));
}

#[test]
fn an_attempt_ending_ranks_cancellation_then_protocol_failure_then_watchdog() {
    use AttemptEnding::{Cancelled, CgroupEmpty, ProtocolFailureKilled, WatchdogKilled};
    for (cancelled, protocol, watchdog, ending) in [
        (true, true, true, Cancelled { watchdog: true }),
        (true, false, false, Cancelled { watchdog: false }),
        (false, true, true, ProtocolFailureKilled),
        (false, false, true, WatchdogKilled),
        (false, false, false, CgroupEmpty),
    ] {
        assert_eq!(attempt_ending(cancelled, protocol, watchdog), ending);
    }
}

#[test]
fn a_failed_cgroup_kill_leaves_the_unit_kill_failed() {
    let acknowledged: Result<Result<(), ()>, ()> = Ok(Ok(()));
    let refused: Result<Result<(), ()>, ()> = Ok(Err(()));
    assert_eq!(
        unit_state_after_kill(&acknowledged, true),
        UnitState::Killed
    );
    assert_eq!(
        unit_state_after_kill(&acknowledged, false),
        UnitState::KillFailed
    );
    assert_eq!(unit_state_after_kill(&refused, true), UnitState::KillFailed);
}

#[cfg(feature = "test-support")]
#[test]
fn a_settle_step_report_names_the_unit_step_outcome_and_time_left() {
    let past = Instant::now();
    assert_eq!(
        settle_step_report("attempt.service", "network", past, true),
        "terminal-capture timing: unit attempt.service settle network ok=true remaining 0ns"
    );
    assert_eq!(
        settle_step_report("attempt.service", "unpin", past, false),
        "terminal-capture timing: unit attempt.service settle unpin ok=false remaining 0ns"
    );
}
