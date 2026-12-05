//! A stand-in for the guest client's exchange calls, and the host fixtures the driver tests share.

use std::error::Error;
use std::io::{BufRead as _, Read, Seek};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use pos_reference::evaluator_protocol::EvaluationRequest;
use pos_reference::provider_admission::test_support::admitted_execution;
use pos_reference::provider_transport::guest::{
    GuestClock, GuestCommitment, GuestControlError, GuestExchange, GuestExecuteJob, GuestExecution,
    GuestProviderClient, GuestRefusal, GuestWaitError,
};
use pos_reference::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, SandboxCancelRequest, SandboxExecuteRequest,
};
use pos_reference::selector::installation::authority::AdmittedSelectorProvider;

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

pub(super) trait Staged: Read + Seek {}

impl<T: Read + Seek> Staged for T {}

type Run = dyn Fn(&mut dyn Staged, &mut dyn FnMut([u8; 32])) -> Result<GuestExecution, GuestWaitError>
    + Send
    + Sync;
type Cancel = dyn Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
    + Send
    + Sync;

pub(super) struct FakeExchange {
    run: Box<Run>,
    cancel: Box<Cancel>,
}

impl FakeExchange {
    /// An exchange that runs `run` and refuses every cancellation.
    pub(super) fn running(
        run: impl Fn(&mut dyn Staged, &mut dyn FnMut([u8; 32])) -> Result<GuestExecution, GuestWaitError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            run: Box::new(run),
            cancel: Box::new(|_| Err(GuestControlError::Refused(GuestRefusal::UnknownAttempt))),
        }
    }

    pub(super) fn cancelling(
        mut self,
        cancel: impl Fn(&SandboxCancelRequest) -> Result<AuthenticatedCancellation, GuestControlError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.cancel = Box::new(cancel);
        self
    }
}

impl GuestExchange for FakeExchange {
    fn execute_observing_grant(
        &self,
        _: &AdmittedSandboxProvider,
        _: &GuestCommitment,
        _: &GuestExecuteJob<'_>,
        input: &mut (impl Read + Seek),
        _: (&impl GuestClock, Duration),
        mut granted: impl FnMut([u8; 32]),
    ) -> Result<GuestExecution, GuestWaitError> {
        (self.run)(input, &mut granted)
    }

    fn cancel(
        &self,
        _: &AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        _: &[u8],
        _: Option<[u8; 32]>,
        _: Duration,
    ) -> Result<AuthenticatedCancellation, GuestControlError> {
        (self.cancel)(request)
    }
}

/// An admitted provider, its commitment and an SPX1 for one attempt, all held in memory.
pub(super) struct Case {
    pub(super) selector: AdmittedSelectorProvider,
    pub(super) grant: GuestCommitment,
    pub(super) evaluation: EvaluationRequest,
    pub(super) spx1: Vec<u8>,
}

impl Case {
    pub(super) fn new(attempt_id: [u8; 16]) -> Result<Self, String> {
        let (evaluation, selector) = admitted_execution().map_err(|error| error.to_string())?;
        let grant = GuestProviderClient::commitment(&selector, &evaluation, 0, 1_800_000_000)
            .map_err(|error| error.to_string())?;
        let spx1 = SandboxExecuteRequest::canonical_for_attempt_test(attempt_id)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            selector,
            grant,
            evaluation,
            spx1,
        })
    }

    pub(super) fn job(&self) -> GuestExecuteJob<'_> {
        GuestExecuteJob {
            evaluation: &self.evaluation,
            spx1: &self.spx1,
        }
    }

    pub(super) fn provider(&self) -> &AdmittedSandboxProvider {
        self.selector.provider()
    }
}

pub(super) fn execution(result: &[u8]) -> GuestExecution {
    GuestExecution::from_frames_for_test(
        b"agr1".to_vec(),
        b"spr1".to_vec(),
        result.to_vec(),
        vec![b"sau1".to_vec()],
    )
}

pub(super) struct ChildGuard(pub(super) Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            self.0.kill().ok();
        }
        self.0.wait().ok();
    }
}

/// A running process that exits on SIGTERM and otherwise waits on its stdin.
pub(super) fn runtime_child() -> Result<(ChildGuard, u32), String> {
    let mut child = ChildGuard(
        Command::new("/bin/sh")
            .args(["-c", "trap 'exit 0' TERM; printf 'ready\n'; read -r unused"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|error| error.to_string())?,
    );
    let stdout = child.0.stdout.take().ok_or("missing child stdout")?;
    let mut ready = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut ready)
        .map_err(|error| error.to_string())?;
    assert_eq!(ready, "ready\n");
    let pid = child.0.id();
    Ok((child, pid))
}

/// Whether `child` ends within a few seconds.
pub(super) fn ends(child: &Mutex<ChildGuard>) -> bool {
    (0..200).any(|_| {
        let ended = child
            .lock()
            .is_ok_and(|mut child| child.0.try_wait().ok().flatten().is_some());
        if !ended {
            std::thread::sleep(Duration::from_millis(50));
        }
        ended
    })
}
