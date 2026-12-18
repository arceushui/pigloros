use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use pos_runtime::community_plugin_host::{
    negotiate_community_plugin_v1, CommunityPassAuthorizationV1, CommunityPluginExecutionProfileV1,
    CommunityPluginHostAbiV1, CommunityPluginHostErrorV1, GatedCommunityReleaseV1, HostInputs,
    InvocationReportV1, NegotiatedCommunityPluginV1, PluginDescriptorV1, PluginInvocationV1,
    PluginOutputV1, TrustDenialBasisV1,
};

use self::authorize::{check_describe, check_invocation};
use self::verify::{verify_descriptor, verify_output};
use crate::frame::{read_frame, require_end, write_frame, FrameFaultV1, WorkerFrameLimitsV1};
use crate::ipc::{
    decode_worker_response_v1, encode_worker_request_v1, WorkerCallV1, WorkerRequestV1,
    WorkerReturnV1,
};
use crate::launch::{launch, LaunchedWorker, WorkerProgramV1, WorkerResourceCeilingsV1};

mod authorize;
mod verify;

pub const MAX_WORKER_WATCHDOG: Duration = Duration::from_hours(1);
const EXIT_POLL: Duration = Duration::from_millis(1);

type Error = CommunityPluginHostErrorV1;

pub const UNAVAILABLE: Error = Error::ArtifactTrustDenied {
    basis: TrustDenialBasisV1::TrustStateUnavailable,
};
pub const NOT_ACTIVE: Error = Error::ArtifactTrustDenied {
    basis: TrustDenialBasisV1::NotActive,
};

pub(crate) fn negotiate_expected(
    gated: &GatedCommunityReleaseV1,
    host_abi: &CommunityPluginHostAbiV1,
    profile: &CommunityPluginExecutionProfileV1,
    expected_plugin_id: &str,
) -> Result<NegotiatedCommunityPluginV1, Error> {
    if gated.plugin_id() != expected_plugin_id {
        return Err(NOT_ACTIVE);
    }
    negotiate_community_plugin_v1(gated, host_abi, profile)
}

/// Launches one fresh worker per invocation under a wall-time watchdog.
///
/// # Calling thread
/// The worker binds `PR_SET_PDEATHSIG(SIGKILL)`, which Linux delivers when the
/// *thread* that spawned it exits, not when the process does. Call the
/// supervisor from a thread that outlives the call (not from a short-lived
/// pool or `spawn_blocking` thread), or a live invocation is killed and
/// reported as `WorkerCrashed`.
///
/// # Process-wide effect
/// Before every launch the supervisor marks close-on-exec every descriptor,
/// from 3 upwards, that the host process inherited without that flag. This
/// guarantees the worker inherits nothing but its pipes, and mutates the host
/// process rather than only the child: an application that relies on a
/// descriptor surviving an `exec` of its own must set the flag again after the
/// call.
#[derive(Clone, Debug)]
pub struct CommunityPluginSupervisorV1 {
    program: WorkerProgramV1,
    watchdog: Duration,
    launches: Arc<AtomicU64>,
}

impl CommunityPluginSupervisorV1 {
    #[must_use]
    pub fn new(program: WorkerProgramV1, watchdog: Duration) -> Option<Self> {
        (!watchdog.is_zero() && watchdog <= MAX_WORKER_WATCHDOG).then_some(Self {
            program,
            watchdog,
            launches: Arc::default(),
        })
    }

    #[must_use]
    pub const fn watchdog(&self) -> Duration {
        self.watchdog
    }

    #[must_use]
    pub fn worker_launches(&self) -> u64 {
        self.launches.load(Ordering::Relaxed)
    }

    /// # Errors
    /// Returns `ArtifactTrustDenied` if `authorization` is missing, closed, or mismatched,
    /// any closed worker invocation error, or `InvalidGuestOutput` on a mismatched descriptor.
    pub fn describe(
        &self,
        authorization: Option<CommunityPassAuthorizationV1>,
        negotiated: &NegotiatedCommunityPluginV1,
        component: &[u8],
        host_inputs: HostInputs,
    ) -> Result<InvocationReportV1<PluginDescriptorV1>, Error> {
        let call = WorkerCallV1::Describe;
        let launched = check_describe(authorization, negotiated, component)
            .and_then(|()| self.run(negotiated, component, host_inputs, call));
        match launched? {
            WorkerReturnV1::Described(report) => checked(report, |descriptor| {
                verify_descriptor(descriptor, negotiated)
            }),
            WorkerReturnV1::Produced(_) => Err(Error::WorkerCrashed),
        }
    }

    /// # Errors
    /// Returns [`Self::describe`] refusals, `InvalidInvocation` for out-of-bounds or
    /// unbound invocations, closed worker errors, or `InvalidGuestOutput`.
    pub fn reduce(
        &self,
        authorization: Option<CommunityPassAuthorizationV1>,
        negotiated: &NegotiatedCommunityPluginV1,
        component: &[u8],
        invocation: &PluginInvocationV1,
        host_inputs: HostInputs,
    ) -> Result<InvocationReportV1<PluginOutputV1>, Error> {
        check_invocation(authorization, negotiated, component, invocation)?;
        let call = WorkerCallV1::Reduce(invocation.clone());
        let outcome = self.run(negotiated, component, host_inputs, call)?;
        produced(outcome, negotiated, invocation)
    }

    /// # Errors
    /// Fails with the same error conditions as [`Self::reduce`].
    pub fn drive(
        &self,
        authorization: Option<CommunityPassAuthorizationV1>,
        negotiated: &NegotiatedCommunityPluginV1,
        component: &[u8],
        invocation: &PluginInvocationV1,
        host_inputs: HostInputs,
    ) -> Result<InvocationReportV1<PluginOutputV1>, Error> {
        check_invocation(authorization, negotiated, component, invocation)?;
        let call = WorkerCallV1::Drive(invocation.clone());
        let outcome = self.run(negotiated, component, host_inputs, call)?;
        produced(outcome, negotiated, invocation)
    }

    fn run(
        &self,
        negotiated: &NegotiatedCommunityPluginV1,
        component: &[u8],
        host_inputs: HostInputs,
        call: WorkerCallV1,
    ) -> Result<WorkerReturnV1, Error> {
        let limits = negotiated.limits().values();
        let request = {
            let request = WorkerRequestV1 {
                component: component.to_vec().into(),
                negotiation: negotiated.to_transport(),
                watchdog_millis: u64::try_from(self.watchdog.as_millis()).unwrap_or(u64::MAX),
                host_inputs,
                call,
            };
            encode_worker_request_v1(&request).map_err(|_| Error::InvalidInvocation)
        };
        let request = request?;
        let ceilings = WorkerResourceCeilingsV1::for_invocation(&limits, self.watchdog);
        let deadline = Instant::now() + self.watchdog;
        let worker =
            launch(&self.program, &ceilings, negotiated.mode()).ok_or(Error::WorkerCrashed)?;
        self.launches.fetch_add(1, Ordering::Relaxed);
        let frames = WorkerFrameLimitsV1::for_limits(&limits);
        let response = supervise(worker, &request, frames, deadline)?;
        decode_worker_response_v1(&response).map_err(|_| Error::WorkerCrashed)?
    }
}

fn produced(
    outcome: WorkerReturnV1,
    negotiated: &NegotiatedCommunityPluginV1,
    invocation: &PluginInvocationV1,
) -> Result<InvocationReportV1<PluginOutputV1>, Error> {
    let limits = negotiated.limits().values();
    match outcome {
        WorkerReturnV1::Produced(report) => {
            checked(report, |output| verify_output(output, invocation, &limits))
        }
        WorkerReturnV1::Described(_) => Err(Error::WorkerCrashed),
    }
}

fn checked<T>(
    report: InvocationReportV1<T>,
    verify: impl FnOnce(&T) -> bool,
) -> Result<InvocationReportV1<T>, Error> {
    let valid = report.result.as_ref().ok().is_none_or(verify);
    if valid {
        Ok(report)
    } else {
        Err(Error::InvalidGuestOutput)
    }
}

enum Ending {
    Replied(zeroize::Zeroizing<Vec<u8>>),
    Crashed,
    TimedOut,
}

fn supervise(
    worker: LaunchedWorker,
    request: &[u8],
    frames: WorkerFrameLimitsV1,
    deadline: Instant,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    let LaunchedWorker {
        mut process,
        mut stdin,
        mut stdout,
    } = worker;
    let (sender, receiver) = mpsc::channel();
    let ending = thread::scope(|scope| {
        scope.spawn(move || {
            // A worker that stops reading fails on its own; the reply decides.
            let _written = write_frame(&mut stdin, request, WorkerFrameLimitsV1::REQUEST_BYTES);
        });
        scope.spawn(move || {
            let reply = read_frame(&mut stdout, frames.response_bytes())
                .and_then(|bytes| require_end(&mut stdout).map(|()| bytes));
            drop(sender.send(reply));
        });
        let ending = await_reply(&receiver, &mut process.child, deadline);
        process.stop();
        ending
    });
    match ending {
        Ending::Replied(bytes) => Ok(bytes),
        Ending::Crashed => Err(Error::WorkerCrashed),
        Ending::TimedOut => Err(Error::OperationalWatchdogStop),
    }
}

fn await_reply(
    receiver: &mpsc::Receiver<Result<zeroize::Zeroizing<Vec<u8>>, FrameFaultV1>>,
    child: &mut std::process::Child,
    deadline: Instant,
) -> Ending {
    match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(bytes)) => await_exit(child, deadline).map_or(Ending::TimedOut, |success| {
            if success {
                Ending::Replied(bytes)
            } else {
                Ending::Crashed
            }
        }),
        Ok(Err(_)) => Ending::Crashed,
        Err(_) => Ending::TimedOut,
    }
}

fn await_exit(child: &mut std::process::Child, deadline: Instant) -> Option<bool> {
    loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            return Some(status.success());
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(EXIT_POLL);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::PathBuf;

    use pos_runtime::community_plugin_host::{GuestPluginErrorV1, MeteringV1, PluginErrorCodeV1};

    use super::*;

    fn report<T>(result: Result<T, GuestPluginErrorV1>) -> InvocationReportV1<T> {
        InvocationReportV1 {
            result,
            metering: MeteringV1 {
                startup_fuel: 1,
                call_fuel: 2,
                memory_bytes: 3,
                host_calls: 4,
            },
            operational_log: Vec::new(),
        }
    }

    #[test]
    fn returned_values_must_pass_the_supervisor_check() {
        assert_eq!(
            checked(report(Ok(1)), |value| *value == 1),
            Ok(report(Ok(1)))
        );
        assert_eq!(
            checked(report(Ok(2)), |value| *value == 1),
            Err(Error::InvalidGuestOutput)
        );
        let guest = GuestPluginErrorV1 {
            code: PluginErrorCodeV1::DeterministicBudgetExhausted,
            canonical_coordinate: None,
            related_digest: None,
        };
        let declared = report::<u8>(Err(guest));
        assert_eq!(checked(declared.clone(), |_| false), Ok(declared));
    }

    #[test]
    fn watchdogs_must_be_positive_and_bounded() {
        let program = WorkerProgramV1::new(PathBuf::from("/worker"));
        let supervisor = |watchdog| {
            program
                .clone()
                .and_then(|program| CommunityPluginSupervisorV1::new(program, watchdog))
        };
        assert!(supervisor(Duration::ZERO).is_none());
        assert!(supervisor(MAX_WORKER_WATCHDOG + Duration::from_nanos(1)).is_none());
        let longest = supervisor(MAX_WORKER_WATCHDOG);
        assert_eq!(
            longest.map(|supervisor| supervisor.watchdog()),
            Some(MAX_WORKER_WATCHDOG)
        );
        assert!(supervisor(Duration::from_nanos(1)).is_some());
    }
}
