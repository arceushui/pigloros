use std::{
    io::IoSlice,
    mem::MaybeUninit,
    os::fd::OwnedFd as StdOwnedFd,
    sync::atomic::{AtomicUsize, Ordering},
    thread::{self, JoinHandle},
};

use ed25519_dalek::{Signer, SigningKey};
use pos_reference::sandbox_provider_protocol::{
    KernelObservationStatus, LauncherReady, LauncherReadyFields, RuntimeSigned,
    SandboxProviderProtocolError, SelfDigested,
};
use rustix::{
    net::{recv, sendmsg, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, UCred},
    process::{getgid, getpid, getuid},
};

use std::os::fd::AsFd;

use super::*;
use crate::test_fixtures::{authority, TestResult, ATTEMPT, GRANT_DIGEST, RQE1_DIGEST};
use crate::KernelObservation;

const KEY_ID: &str = crate::test_fixtures::RUNTIME_KEY_ID;
const EXPECTED_READBACK: [u8; 32] = [5; 32];
const INVOCATION: [u8; 16] = [0x12; 16];
const GENEROUS_MS: u64 = 30_000;

/// The adapter the test attempts run: this test executable, at its
/// canonical path.
fn adapter_path() -> TestResult<String> {
    Ok(std::env::current_exe()?
        .to_str()
        .ok_or("a non-UTF-8 test executable path")?
        .to_owned())
}

/// The adapter's mount ID and inode beneath this process's root, as the
/// launcher of a unit with this process's root would report them.
fn adapter_identity() -> TestResult<FdIdentity> {
    let status = statx(
        CWD,
        adapter_path()?.as_str(),
        AtFlags::empty(),
        StatxFlags::INO.union(StatxFlags::MNT_ID),
    )?;
    Ok(FdIdentity {
        mount_id: status.stx_mnt_id,
        inode: status.stx_ino,
    })
}

/// Set for the child that [`parked_process`] starts.
const PARK: &str = "POS_SANDBOXD_TEST_PARK";

/// Parks until it is killed when [`parked_process`] starts it; returns at
/// once otherwise.
#[test]
fn parked_process_helper() {
    if std::env::var_os(PARK).is_some() {
        thread::sleep(Duration::from_mins(1));
    }
}

/// A live process that runs this test executable under this root.
fn parked_process() -> TestResult<std::process::Child> {
    Ok(std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "provider_barrier::tests::parked_process_helper",
            "--test-threads=1",
        ])
        .env(PARK, "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?)
}

/// The test attempt in `mode`, running the test adapter.
fn test_attempt(mode: SandboxExecutionMode) -> TestResult<AdmittedAttempt> {
    Ok(AdmittedAttempt::for_test(ATTEMPT, authority(), mode)?.running(adapter_path()?))
}

struct TestSigner {
    key: SigningKey,
    key_id: &'static str,
}

impl RuntimeAttestationSigner for TestSigner {
    fn runtime_attestation_key_id(&self) -> &str {
        self.key_id
    }

    fn sign<M: RuntimeSigned>(&self, record: &SelfDigested<M>) -> [u8; 64] {
        self.key.sign(&record.signature_message()).to_bytes()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the unit identity is unavailable")]
struct IdentityDown;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Normal,
    MainPidDown,
    InvocationDown,
    /// The second `InvocationID` read differs from the first.
    InvocationDrifts,
    /// The second `InvocationID` read fails.
    InvocationBreaksAfterFirstRead,
    /// `MainPID` never answers.
    Hangs,
    /// The second `MainPID` read never answers.
    HangsAfterFirstRead,
    /// The second `MainPID` read names another process.
    MainPidDrifts,
    /// The third `InvocationID` read, the recheck's observation, fails.
    InvocationBreaksOnRecheck,
    /// The third `MainPID` read, the recheck's observation, never answers.
    HangsOnRecheck,
}

struct TestIdentity {
    pid: u32,
    behaviour: Behaviour,
    invocation_reads: AtomicUsize,
    main_pid_reads: AtomicUsize,
}

impl TestIdentity {
    const fn new(pid: u32) -> Self {
        Self::behaving(pid, Behaviour::Normal)
    }

    fn main_pid_after(&self, reads: usize) -> Result<u32, IdentityDown> {
        match self.behaviour {
            Behaviour::MainPidDown => Err(IdentityDown),
            Behaviour::MainPidDrifts if reads > 0 => Ok(u32::MAX),
            _ => Ok(self.pid),
        }
    }

    fn main_pid_hangs(&self, reads: usize) -> bool {
        match self.behaviour {
            Behaviour::Hangs => true,
            Behaviour::HangsAfterFirstRead => reads > 0,
            Behaviour::HangsOnRecheck => reads == 2,
            _ => false,
        }
    }

    const fn behaving(pid: u32, behaviour: Behaviour) -> Self {
        Self {
            pid,
            behaviour,
            invocation_reads: AtomicUsize::new(0),
            main_pid_reads: AtomicUsize::new(0),
        }
    }
}

impl UnitIdentitySource for TestIdentity {
    type Error = IdentityDown;

    fn main_pid(
        &self,
        _unit_name: &TransientServiceUnitName,
    ) -> impl Future<Output = Result<u32, IdentityDown>> + Send {
        let reads = self.main_pid_reads.fetch_add(1, Ordering::SeqCst);
        let outcome = self.main_pid_after(reads);
        let hangs = self.main_pid_hangs(reads);
        async move {
            if hangs {
                std::future::pending::<()>().await;
            }
            outcome
        }
    }

    async fn invocation_id(
        &self,
        _unit_name: &TransientServiceUnitName,
    ) -> Result<[u8; 16], IdentityDown> {
        let reads = self.invocation_reads.fetch_add(1, Ordering::SeqCst);
        match self.behaviour {
            Behaviour::InvocationDown => Err(IdentityDown),
            Behaviour::InvocationBreaksAfterFirstRead if reads > 0 => Err(IdentityDown),
            Behaviour::InvocationBreaksOnRecheck if reads == 2 => Err(IdentityDown),
            Behaviour::InvocationDrifts if reads > 0 => Ok([0x13; 16]),
            _ => Ok(INVOCATION),
        }
    }
}

/// The cgroup view the barrier tests release with: the observation fakes
/// never read it, and the production readback tests bring their own.
fn cgroup_view() -> CgroupView<'static> {
    static STDIN: std::sync::OnceLock<std::io::Stdin> = std::sync::OnceLock::new();
    CgroupView::new(STDIN.get_or_init(std::io::stdin).as_fd(), (0x63, 0x67))
}

/// One fixed kernel observation, as two observations of an unchanged unit.
fn observation(main_pid: u32) -> TestResult<KernelObservation> {
    let namespaces = crate::ProviderNamespaces::observe()?;
    let provider = crate::NamespaceSet::for_test_shifted(namespaces.namespaces());
    let (_directory, procs) = crate::test_fixtures::cgroup_listing(main_pid)?;
    let provider = crate::ProviderNamespaces::for_test(provider);
    let unit = || Ok::<_, KernelObservationError>((main_pid, INVOCATION));
    let context = ObservationContext::new(
        CgroupView::new(procs.as_fd(), (0x63, 0x67)),
        crate::RootIdentity::FIXTURE,
        adapter_identity()?,
        [7; 32],
        false,
    );
    let readback = crate::KernelObservedReadback::new(
        provider,
        crate::test_fixtures::FakeUnitNetwork::isolated(),
    );
    let observed = readback.observe(&unit, &context)?;
    Ok(observed.observation().clone())
}

/// How the fake observation behaves after `ReadyV1`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Observing {
    /// The same observation, both times, without reading the unit.
    Stable,
    /// No observation at all.
    Unavailable,
    /// The recheck observes another `MainPID`.
    Changes,
    /// The recheck observes nothing.
    VanishesOnRecheck,
    /// Both observations read the unit identity through the barrier.
    ReadsUnit,
    /// The observation is no valid KOE1: its `MainPID` is zero.
    Invalid,
    /// Both observations require the context to read a Local network.
    ReadsNetwork,
    /// The first observation fails to read the Local network back.
    NetworkFirst(crate::ReadbackError),
    /// The recheck fails to read the Local network back.
    NetworkOnRecheck(crate::ReadbackError),
    /// The unit network check refuses, from the `n`th observation on.
    UnitNetwork(UnitNetworkError, usize),
}

struct TestObserved {
    behaviour: Observing,
    calls: AtomicUsize,
    first: KernelObservation,
    second: KernelObservation,
}

impl TestObserved {
    fn new(behaviour: Observing) -> TestResult<Self> {
        Ok(Self {
            behaviour,
            calls: AtomicUsize::new(0),
            first: observation(own_pid())?,
            second: observation(own_pid()).map(|first| first.with_main_pid_for_test(1))?,
        })
    }
}

impl ObservedReadback for TestObserved {
    fn observe(
        &self,
        unit: &dyn Fn() -> Result<(u32, [u8; 16]), KernelObservationError>,
        context: &ObservationContext<'_>,
    ) -> Result<ObservedUnit, ObservedReadbackUnavailable> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        // Only a Local attempt hands its network to the observation.
        assert_eq!(
            context.reads_network(),
            matches!(
                self.behaviour,
                Observing::ReadsNetwork
                    | Observing::NetworkFirst(_)
                    | Observing::NetworkOnRecheck(_)
            )
        );
        match (self.behaviour, call) {
            (Observing::NetworkFirst(class), 0) | (Observing::NetworkOnRecheck(class), 1..) => Err(
                ObservedReadbackUnavailable(KernelObservationError::Network(class)),
            ),
            (Observing::Unavailable, _) | (Observing::VanishesOnRecheck, 1..) => {
                Err(ObservedReadbackUnavailable(KernelObservationError::Exited))
            }
            (Observing::Changes, 1..) => Ok(ObservedUnit::new(&self.second)),
            (Observing::Invalid, _) => Ok(ObservedUnit::new(
                &self.first.clone().with_main_pid_for_test(0),
            )),
            (Observing::UnitNetwork(error, from), call) if call >= from => Err(
                ObservedReadbackUnavailable(KernelObservationError::UnitNetwork(error)),
            ),
            (Observing::ReadsUnit, _) => unit()
                .map(|_| ObservedUnit::new(&self.first))
                .map_err(ObservedReadbackUnavailable),
            _ => Ok(ObservedUnit::new(&self.first)),
        }
    }
}

#[derive(Clone, Copy)]
enum Refusal {
    None,
    Cancelled,
    RootFails,
    NoObservation,
}

type RootCheck = Box<dyn Fn() -> Result<CheckedRoot, ImageActivationError> + Send + Sync>;
type TestBarrier<S = TestSigner> = ProviderReleaseBarrier<S, TestIdentity, RootCheck, TestObserved>;

fn root_check(refusal: Refusal, attempt: &AdmittedAttempt) -> RootCheck {
    if matches!(refusal, Refusal::RootFails) {
        Box::new(|| Err(ImageActivationError::EvidenceMismatch))
    } else {
        let attempt = attempt.clone();
        Box::new(move || Ok(crate::test_fixtures::checked_root(&attempt)))
    }
}

fn test_signer() -> TestSigner {
    TestSigner {
        key: SigningKey::from_bytes(&crate::test_fixtures::RUNTIME_SEED),
        key_id: KEY_ID,
    }
}

/// A barrier for `attempt` whose manager reports `claimed_pid`.
fn barrier_with(
    attempt: &AdmittedAttempt,
    refusal: Refusal,
    identity: TestIdentity,
) -> TestResult<TestBarrier> {
    let observing = if matches!(refusal, Refusal::NoObservation) {
        Observing::Unavailable
    } else {
        Observing::Stable
    };
    let cancel = crate::AttemptCancel::new();
    if matches!(refusal, Refusal::Cancelled) {
        cancel.cancel(pos_reference::sandbox_provider_protocol::CancelSource::CancelRequest);
    }
    let cancelled = cancel.signal();
    let check = AuthorityCheck::new(
        root_check(refusal, attempt),
        TestObserved::new(observing)?,
        cancelled,
    );
    Ok(ProviderReleaseBarrier::new(
        attempt,
        fresh_nonce()?,
        test_signer(),
        identity,
        check,
    )?)
}

/// A barrier whose manager reports `claimed_pid`, plus its admitted attempt.
fn barrier_for(
    mode: SandboxExecutionMode,
    refusal: Refusal,
    claimed_pid: u32,
) -> TestResult<(TestBarrier, AdmittedAttempt)> {
    let attempt = test_attempt(mode)?;
    let barrier = barrier_with(&attempt, refusal, TestIdentity::new(claimed_pid))?;
    Ok((barrier, attempt))
}

fn own_pid() -> u32 {
    std::process::id()
}

fn ready_for<S, R>(
    barrier: &ProviderReleaseBarrier<S, TestIdentity, R, TestObserved>,
) -> TestResult<LauncherReady> {
    let parameters = &barrier.parameters;
    Ok(LauncherReady::new(LauncherReadyFields {
        attempt_id: parameters.attempt_id,
        nonce: parameters.nonce,
        launch_instance_id: INVOCATION,
        launcher_digest: barrier.admitted.launcher().digest,
        launcher_identity: observe_executable(own_pid())?,
        sim1_digest: parameters.sim1_digest,
        adapter_digest: barrier.adapter_digest,
        adapter_identity: adapter_identity()?,
        launch_parameter_digest: parameters.digest,
        expected_fdl1_digest: parameters.expected_fdl1_digest,
        observed_fdl1_digest: parameters.expected_fdl1_digest,
    })?)
}

fn send_ready(unit_end: &StdOwnedFd, bytes: &[u8]) -> Option<()> {
    let credentials = UCred {
        pid: getpid(),
        uid: getuid(),
        gid: getgid(),
    };
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    control
        .push(SendAncillaryMessage::ScmCredentials(credentials))
        .then_some(())?;
    sendmsg(
        unit_end,
        &[IoSlice::new(bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    )
    .ok()
    .map(|_| ())
}

fn receive_release(unit_end: &StdOwnedFd) -> Option<ExecutionRelease> {
    set_socket_timeout(unit_end, Timeout::Recv, Some(Duration::from_secs(5))).ok()?;
    let mut buffer = vec![0_u8; 4096];
    let (received, _) = recv(unit_end, &mut buffer, RecvFlags::empty()).ok()?;
    ExecutionRelease::from_canonical_cbor(&buffer[..received]).ok()
}

/// A launcher that answers with a correct `ReadyV1` and reports the release it
/// receives.
fn launcher<S: RuntimeAttestationSigner + Send + Sync>(
    barrier: &mut TestBarrier<S>,
) -> TestResult<JoinHandle<Option<ExecutionRelease>>> {
    let attempt = barrier.admitted.clone();
    let unit_end = StdOwnedFd::from(barrier.prepare(&attempt)?.1);
    let ready = ready_for(barrier)?.to_canonical_cbor()?;
    Ok(thread::spawn(move || {
        send_ready(&unit_end, &ready)?;
        receive_release(&unit_end)
    }))
}

fn active(attempt: AdmittedAttempt, milliseconds: u64) -> ActiveAttempt {
    ActiveAttempt::record(
        attempt,
        Instant::now() + Duration::from_millis(milliseconds),
        RQE1_DIGEST,
    )
}

fn monotonic_ns() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    u64::try_from(now.tv_sec).unwrap_or_default() * NANOSECONDS_PER_SECOND
        + u64::try_from(now.tv_nsec).unwrap_or_default()
}

fn check_release(barrier: &TestBarrier, received: Option<&ExecutionRelease>) -> TestResult {
    let sent = barrier.sent_release();
    assert_eq!(received, sent);
    let release = sent.ok_or("no release was sent")?;
    let fields = release.fields();
    assert_eq!(fields.attempt_id, ATTEMPT);
    assert_eq!(fields.nonce, barrier.parameters.nonce);
    assert_eq!(fields.expected_readback_digest, EXPECTED_READBACK);
    // The release binds the frozen KOE1, which binds the attempt's RQE1.
    let (_, frozen) = barrier.frozen.as_ref().ok_or("no frozen observation")?;
    assert_eq!(fields.observed_readback_digest, frozen.digest());
    assert_eq!(frozen.fields().attempt_id, ATTEMPT);
    assert_eq!(frozen.fields().agr1_digest, GRANT_DIGEST);
    assert_eq!(
        frozen.fields().requested_configuration_evidence,
        RQE1_DIGEST
    );
    assert_eq!(
        frozen.fields().status.ready1_digest(),
        Some(fields.ready1_digest)
    );
    assert_eq!(fields.runtime_attestation_key_id, KEY_ID);
    assert!(fields.deadline_monotonic_ns > monotonic_ns());
    release.verify_signature(barrier.admitted.runtime_key())?;
    Ok(())
}

fn check_authority(release: &ExecutionRelease) {
    let admitted = authority();
    assert_eq!(release.fields().trs1_digest, admitted.trs1_digest);
    assert_eq!(release.fields().rvs1_digest, admitted.rvs1_digest);
    assert_eq!(release.fields().apt1_digest, admitted.apt1_digest);
    assert_eq!(release.fields().trust_epoch, admitted.trust_epoch);
    assert_eq!(release.fields().revocation_epoch, admitted.revocation_epoch);
    assert_eq!(release.fields().policy_epoch, admitted.policy_epoch);
}

/// A network whose readback the observation fakes never ask for.
struct Unasked;

impl crate::NetworkReadback for Unasked {
    fn readback(
        &self,
        _deadline: Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Changed)
    }
}

/// Release a correct `ReadyV1` and return what the launcher received.
async fn released() -> TestResult<(TestBarrier, Option<ExecutionRelease>)> {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::Local, Refusal::None, own_pid())?;
    barrier.check.observed = TestObserved::new(Observing::ReadsNetwork)?;
    let launcher = launcher(&mut barrier)?;
    assert!(barrier.sent_release().is_none());
    barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), Some(&Unasked))
        .await?;
    let received = launcher.join().map_err(|_| "launcher thread")?;
    Ok((barrier, received))
}

/// Builds the production barrier over the root recheck the attempt
/// lifecycle lends it for the execution.
struct Production {
    nonce: [u8; 32],
    observed: TestObserved,
}

impl crate::BarrierFactory for Production {
    type Barrier<'r> =
        ProviderReleaseBarrier<TestSigner, TestIdentity, crate::RootRecheck<'r>, TestObserved>;
    type Error = BarrierError;

    fn barrier<'r>(
        self,
        attempt: &AdmittedAttempt,
        root: crate::RootRecheck<'r>,
        cancel: crate::CancelSignal,
    ) -> Result<Self::Barrier<'r>, BarrierError> {
        ProviderReleaseBarrier::new(
            attempt,
            self.nonce,
            test_signer(),
            TestIdentity::new(own_pid()),
            AuthorityCheck::new(root, self.observed, cancel),
        )
    }
}

/// The production barrier holds the lent root recheck in its
/// `AuthorityCheck`: it rechecks the root once at the frozen observation
/// and once more before it releases.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_factory_builds_the_production_barrier_over_the_lent_root_recheck() -> TestResult {
    let attempt = test_attempt(SandboxExecutionMode::AirGapped)?;
    let rechecks = AtomicUsize::new(0);
    let root = || {
        rechecks.fetch_add(1, Ordering::SeqCst);
        Ok(crate::test_fixtures::checked_root(&attempt))
    };
    let factory = Production {
        nonce: fresh_nonce()?,
        observed: TestObserved::new(Observing::Stable)?,
    };
    let mut barrier = crate::BarrierFactory::barrier(
        factory,
        &attempt,
        &root,
        crate::AttemptCancel::new().signal(),
    )?;
    let unit_end = StdOwnedFd::from(barrier.prepare(&attempt)?.1);
    let ready = ready_for(&barrier)?.to_canonical_cbor()?;
    let launcher = thread::spawn(move || {
        send_ready(&unit_end, &ready)?;
        receive_release(&unit_end)
    });
    barrier
        .release(&active(attempt.clone(), GENEROUS_MS), cgroup_view(), None)
        .await?;
    let received = launcher.join().map_err(|_| "launcher thread")?;
    assert!(received.is_some());
    assert_eq!(received.as_ref(), barrier.sent_release());
    assert_eq!(rechecks.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_valid_ready_is_released_once_with_the_admitted_bindings() -> TestResult {
    let (barrier, received) = released().await?;
    check_release(&barrier, received.as_ref())?;
    check_authority(&received.ok_or("no release received")?);
    check_channel_bounds(&barrier)
}

/// Both directions of the channel were bounded by the time left.
fn check_channel_bounds(barrier: &TestBarrier) -> TestResult {
    for direction in [Timeout::Recv, Timeout::Send] {
        let bound = rustix::net::sockopt::socket_timeout(&barrier.provider_end, direction)?;
        assert!(bound.is_some_and(|limit| limit <= Duration::from_millis(GENEROUS_MS)));
    }
    Ok(())
}

async fn refused(refusal: Refusal, claimed_pid: u32) -> TestResult<BarrierError> {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, refusal, claimed_pid)?;
    let launcher = launcher(&mut barrier)?;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(barrier.sent_release().is_none());
    // The launcher is never answered: closing the channel shows it no release.
    drop(barrier);
    assert_eq!(launcher.join().map_err(|_| "launcher thread")?, None);
    error.ok_or_else(|| "the release was not refused".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_attempt_is_not_released() -> TestResult {
    let error = refused(Refusal::Cancelled, own_pid()).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::Cancelled)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_root_recheck_is_not_released() -> TestResult {
    let error = refused(Refusal::RootFails, own_pid()).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::Root(_))
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_observed_readback_is_not_released() -> TestResult {
    let error = refused(Refusal::NoObservation, own_pid()).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::FirstObservation(_))
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ready_from_another_process_than_the_main_pid_is_not_released() -> TestResult {
    // A live process running this executable under this root: its `exe`
    // and adapter are observable, but the launcher (this process) is not
    // that process, so the kernel-supplied pid differs.
    let mut parked = parked_process()?;
    let error = refused(Refusal::None, parked.id()).await;
    parked.kill()?;
    parked.wait()?;
    assert!(matches!(
        error?,
        BarrierError::Release(ReleaseBarrierError::PidMismatch)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_launcher_is_cut_off_at_the_attempt_deadline() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    // Hold the unit's end open and send nothing.
    let _unit_end = barrier.prepare(&attempt)?.1;
    let started = Instant::now();
    let error = barrier
        .release(&active(attempt, 300), cgroup_view(), None)
        .await
        .err();
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(matches!(
        error,
        Some(BarrierError::Release(ReleaseBarrierError::ReadyUnavailable))
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_unit_identity_is_refused() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    barrier.identity.behaviour = Behaviour::MainPidDown;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::Identity(_))));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unit_identity_is_read_after_the_other_rechecks() -> TestResult {
    // Both the attempt is cancelled and the invocation drifts: the cancellation
    // is reported because the identity is read last.
    let attempt = test_attempt(SandboxExecutionMode::AirGapped)?;
    let identity = TestIdentity::behaving(own_pid(), Behaviour::InvocationDrifts);
    let mut barrier = barrier_with(&attempt, Refusal::Cancelled, identity)?;
    let launcher = launcher(&mut barrier)?;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(
        error,
        Some(BarrierError::Refused(RecheckRefusal::Cancelled))
    ));
    drop(barrier);
    assert_eq!(launcher.join().map_err(|_| "launcher thread")?, None);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manager_that_never_answers_is_cut_off_at_the_attempt_deadline() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    barrier.identity.behaviour = Behaviour::Hangs;
    let started = Instant::now();
    let error = barrier
        .release(&active(attempt, 300), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::Expired)));
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(barrier.sent_release().is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_invocation_id_is_refused() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    barrier.identity.behaviour = Behaviour::InvocationDown;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::Identity(_))));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_channel_that_takes_no_timeout_is_refused() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    barrier.provider_end = StdOwnedFd::from(std::fs::File::open("/dev/null")?);
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::Timeout(_))));
    Ok(())
}

#[test]
fn launch_parameters_that_do_not_fit_are_refused() -> TestResult {
    let attempt = test_attempt(SandboxExecutionMode::AirGapped)?.running("a".repeat(1 << 20));
    let barrier = barrier_with(&attempt, Refusal::None, TestIdentity::new(own_pid()));
    assert!(matches!(
        barrier
            .err()
            .and_then(|error| error.downcast::<BarrierError>().ok())
            .as_deref(),
        Some(BarrierError::Parameters(_))
    ));
    Ok(())
}

#[test]
fn a_nonce_source_that_cannot_supply_32_bytes_is_refused() {
    assert!(nonce_from(Path::new("/dev/null")).is_err());
    assert!(nonce_from(Path::new("/nonexistent/urandom")).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempt_past_its_deadline_is_not_released() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    let error = barrier
        .release(
            &ActiveAttempt::record(attempt, Instant::now(), RQE1_DIGEST),
            cgroup_view(),
            None,
        )
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::Expired)));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unobservable_launcher_is_refused() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, u32::MAX)?;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::LauncherIdentity)));
    Ok(())
}

#[tokio::test]
async fn a_current_thread_runtime_is_refused_without_panicking() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::RuntimeFlavor)));
    Ok(())
}

#[test]
fn no_runtime_at_all_is_refused() {
    assert!(matches!(
        require_multi_thread(),
        Err(BarrierError::RuntimeFlavor)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unit_end_is_handed_over_once_and_the_invocation_carries_the_parameters() -> TestResult
{
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    assert_eq!(
        barrier.prepare(&attempt)?.0,
        LauncherInvocation::from_parameters(&barrier.parameters)?
    );
    assert_eq!(barrier.parameters.adapter_path, adapter_path()?);
    assert_eq!(barrier.adapter_digest, [0x61; 32]);
    assert_eq!(barrier.parameters.arguments, ["--check"]);
    assert_eq!(barrier.parameters.sim1_digest, [0x51; 32]);
    assert!(matches!(
        barrier.prepare(&attempt),
        Err(BarrierError::UnitEndTaken)
    ));
    Ok(())
}

#[tokio::test]
async fn a_current_thread_runtime_is_refused_before_the_unit_would_start() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    assert!(matches!(
        barrier.prepare(&attempt),
        Err(BarrierError::RuntimeFlavor)
    ));
    Ok(())
}

/// Release against a unit whose identity misbehaves after `ReadyV1`; the
/// launcher is never answered.
async fn refused_with(behaviour: Behaviour, milliseconds: u64) -> TestResult<BarrierError> {
    let attempt = test_attempt(SandboxExecutionMode::AirGapped)?;
    let identity = TestIdentity::behaving(own_pid(), behaviour);
    let mut barrier = barrier_with(&attempt, Refusal::None, identity)?;
    let launcher = launcher(&mut barrier)?;
    let error = barrier
        .release(&active(attempt, milliseconds), cgroup_view(), None)
        .await
        .err();
    drop(barrier);
    assert_eq!(launcher.join().map_err(|_| "launcher thread")?, None);
    error.ok_or_else(|| "the release was not refused".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unit_whose_invocation_changes_after_ready_is_not_released() -> TestResult {
    let error = refused_with(Behaviour::InvocationDrifts, GENEROUS_MS).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::UnitChanged)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unit_whose_main_pid_changes_after_ready_is_not_released() -> TestResult {
    let error = refused_with(Behaviour::MainPidDrifts, GENEROUS_MS).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::UnitChanged)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_read_that_outlasts_the_deadline_is_not_released() -> TestResult {
    let error = refused_with(Behaviour::HangsAfterFirstRead, 3_000).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::Expired)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_identity_after_ready_is_not_released() -> TestResult {
    let error = refused_with(Behaviour::InvocationBreaksAfterFirstRead, GENEROUS_MS).await?;
    assert!(matches!(
        error,
        BarrierError::Refused(RecheckRefusal::Identity(_))
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_release_is_refused_after_the_first() -> TestResult {
    let (mut barrier, attempt) = barrier_for(
        SandboxExecutionMode::AirGapped,
        Refusal::Cancelled,
        own_pid(),
    )?;
    let launcher = launcher(&mut barrier)?;
    let attempt = active(attempt, GENEROUS_MS);
    assert!(barrier
        .release(&attempt, cgroup_view(), None)
        .await
        .is_err());
    assert!(matches!(
        barrier.release(&attempt, cgroup_view(), None).await.err(),
        Some(BarrierError::AlreadyAttempted)
    ));
    drop(barrier);
    assert_eq!(launcher.join().map_err(|_| "launcher thread")?, None);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_release_leaves_the_barrier_usable() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    let attempt = active(attempt, GENEROUS_MS);
    barrier.identity.behaviour = Behaviour::Hangs;
    // The caller gives up while the manager does not answer.
    assert!(tokio::time::timeout(
        Duration::from_millis(100),
        barrier.release(&attempt, cgroup_view(), None)
    )
    .await
    .is_err());
    assert!(barrier.sent_release().is_none());
    barrier.identity.behaviour = Behaviour::Normal;
    let launcher = launcher(&mut barrier)?;
    barrier.release(&attempt, cgroup_view(), None).await?;
    let received = launcher.join().map_err(|_| "launcher thread")?;
    check_release(&barrier, received.as_ref())
}

#[test]
fn the_expected_layout_depends_on_the_mode() -> TestResult {
    let local = layout_digest(SandboxExecutionMode::Local)?;
    let air_gapped = layout_digest(SandboxExecutionMode::AirGapped)?;
    assert_ne!(local, air_gapped);
    // The mode is part of the FDL1 record, so even equal layouts differ by mode.
    assert_ne!(air_gapped, layout_digest(SandboxExecutionMode::Fork)?);
    Ok(())
}

#[test]
fn a_local_barrier_expects_the_proxy_as_fd3_and_the_release_channel_as_fd4() -> TestResult {
    let (barrier, _attempt) = barrier_for(SandboxExecutionMode::Local, Refusal::None, 1)?;
    let layout = [
        FdLayoutEntry {
            fd_number: 3,
            role: FdRole::HostService,
        },
        FdLayoutEntry {
            fd_number: 4,
            role: FdRole::Release,
        },
    ];
    let expected = fdl1_digest(SandboxExecutionMode::Local, &layout)?;
    assert_eq!(barrier.parameters.expected_fdl1_digest, expected);
    Ok(())
}

#[test]
fn a_nonce_is_fresh_and_nonzero() -> TestResult {
    let first = fresh_nonce()?;
    let second = fresh_nonce()?;
    assert_ne!(first, second);
    assert_ne!(first, [0; 32]);
    Ok(())
}

#[test]
fn the_launcher_executable_is_observed_by_mount_and_inode() -> TestResult {
    let observed = observe_executable(own_pid())?;
    let metadata = std::fs::metadata("/proc/self/exe")?;
    assert_eq!(
        observed.inode,
        std::os::unix::fs::MetadataExt::ino(&metadata)
    );
    assert_ne!(observed.mount_id, 0);
    assert!(matches!(
        observe_executable(u32::MAX),
        Err(BarrierError::LauncherIdentity)
    ));
    Ok(())
}

#[test]
fn the_absolute_deadline_adds_every_component() {
    let remaining = Duration::new(2, 300);
    assert_eq!(absolute_deadline_ns(5, 250, remaining), Some(7_000_000_550));
    assert_eq!(absolute_deadline_ns(-1, 0, Duration::ZERO), None);
}

#[test]
fn clock_translation_never_extends_the_original_attempt_deadline() -> TestResult {
    let first = Instant::now();
    let deadline = first + Duration::from_secs(10);
    // The monotonic sample is 5s at `first`; sampling Instant 3s later must
    // shorten the signed absolute deadline, never move it from 15s to 18s.
    let order = RefCell::new(Vec::new());
    let (remaining, absolute) = release_window_with(
        deadline,
        || {
            order.borrow_mut().push("monotonic");
            (5, 0)
        },
        || {
            order.borrow_mut().push("instant");
            first + Duration::from_secs(3)
        },
    )?;
    assert_eq!(*order.borrow(), ["monotonic", "instant"]);
    assert_eq!(remaining, Duration::from_secs(7));
    assert_eq!(absolute, 12_000_000_000);
    assert!(matches!(
        release_window_at(deadline, deadline, 15, 0),
        Err(BarrierError::Expired)
    ));
    assert!(matches!(
        release_window_at(deadline, first, -100, 0),
        Err(BarrierError::Expired)
    ));
    assert!(matches!(remaining_until(first), Err(BarrierError::Expired)));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barrier_rejects_a_different_valid_attempt_before_handoff_or_identity_read() -> TestResult
{
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    let mut other = AdmittedAttempt::for_test(
        crate::test_fixtures::OTHER,
        authority(),
        SandboxExecutionMode::AirGapped,
    )?;
    assert!(matches!(
        barrier.prepare(&other),
        Err(BarrierError::AttemptMismatch)
    ));
    assert!(matches!(
        barrier
            .release(&active(other.clone(), GENEROUS_MS), cgroup_view(), None)
            .await,
        Err(BarrierError::AttemptMismatch)
    ));
    assert_eq!(barrier.identity.main_pid_reads.load(Ordering::SeqCst), 0);
    // Even a reused attempt ID cannot substitute another admitted authority.
    let mut changed = authority();
    changed.policy_epoch += 1;
    other = attempt.clone().with_authority(changed);
    assert!(matches!(
        barrier.prepare(&other),
        Err(BarrierError::AttemptMismatch)
    ));
    // Rejection consumed neither the release descriptor nor its single use.
    let result = assert_valid_attempt_still_releases(barrier, attempt).await;
    drop(other);
    result
}

async fn assert_valid_attempt_still_releases(
    mut barrier: TestBarrier,
    attempt: AdmittedAttempt,
) -> TestResult {
    let launcher = launcher(&mut barrier)?;
    barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await?;
    assert!(launcher.join().map_err(|_| "launcher thread")?.is_some());
    Ok(())
}

#[test]
fn an_executable_must_match_the_admitted_inode_length_and_actual_digest() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("launcher");
    std::fs::write(&path, b"admitted executable")?;
    let metadata = std::fs::metadata(&path)?;
    let facts = crate::LauncherFacts {
        path: path.to_string_lossy().into_owned(),
        digest: *blake3::hash(b"admitted executable").as_bytes(),
        length: metadata.len(),
        identity: (metadata.dev(), metadata.ino()),
    };
    verify_launcher(&File::open(&path)?, &facts)?;
    let mut wrong = facts.clone();
    wrong.identity.1 += 1;
    assert!(verify_launcher(&File::open(&path)?, &wrong).is_err());
    wrong = facts.clone();
    wrong.length += 1;
    assert!(verify_launcher(&File::open(&path)?, &wrong).is_err());
    wrong = facts;
    wrong.digest = [0x71; 32];
    assert!(verify_launcher(&File::open(&path)?, &wrong).is_err());
    // A descriptor whose bytes cannot be read must also fail closed.
    let unreadable = File::open(directory.path())?;
    let metadata = unreadable.metadata()?;
    wrong.identity = (metadata.dev(), metadata.ino());
    wrong.length = metadata.len();
    assert!(verify_launcher(&unreadable, &wrong).is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_substituted_running_launcher_cannot_self_assert_the_admitted_digest() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    // Keep the real MainPID/mount/inode but change the independently admitted
    // digest. A matching ReadyV1 claim must never replace a provider hash.
    barrier.admitted = barrier.admitted.clone().with_launcher_digest([0x71; 32]);
    let attempt = attempt.with_launcher_digest([0x71; 32]);
    barrier.check.root = root_check(Refusal::None, &attempt);
    let launcher = launcher(&mut barrier)?;
    assert!(matches!(
        barrier
            .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
            .await,
        Err(BarrierError::Refused(RecheckRefusal::UnitChanged))
    ));
    // The ReadyV1 was accepted before the launcher check refused it.
    let evidence = barrier.evidence();
    assert!(evidence.ready1_digest().is_some());
    assert!(evidence.observation().is_none());
    drop(barrier);
    assert!(launcher.join().map_err(|_| "launcher thread")?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recheck_for_another_admitted_context_cannot_authorize_release() -> TestResult {
    for different_owner in [true, false] {
        assert_foreign_root_refuses_release(|attempt| {
            if different_owner {
                AdmittedAttempt::for_test(
                    crate::test_fixtures::ATTEMPT,
                    authority(),
                    SandboxExecutionMode::AirGapped,
                )
            } else {
                let mut changed = attempt.authority();
                changed.policy_epoch += 1;
                Ok(attempt.clone().with_authority(changed))
            }
        })
        .await?;
    }
    Ok(())
}

async fn assert_foreign_root_refuses_release(
    substitute: impl FnOnce(&AdmittedAttempt) -> TestResult<AdmittedAttempt>,
) -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    // The barrier, job and Ready all agree. Same-owner substitutions vary only
    // the named authority or policy fact; rebuilding the same facts varies owner.
    assert!(crate::test_fixtures::checked_root(&attempt).matches_attempt(&attempt));
    let other = substitute(&attempt)?;
    barrier.check.root = root_check(Refusal::None, &other);
    let launcher = launcher(&mut barrier)?;
    assert!(matches!(
        barrier
            .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
            .await,
        Err(BarrierError::Refused(RecheckRefusal::Root(
            ImageActivationError::EvidenceMismatch
        )))
    ));
    assert!(barrier.sent_release().is_none());
    drop(barrier);
    assert_no_release_received(launcher)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_identity_roots_with_crossed_execution_policy_cannot_release() -> TestResult {
    for vary_limits in [true, false] {
        assert_foreign_root_refuses_release(|attempt| {
            let other = if vary_limits {
                let mut limits = crate::test_fixtures::execution_limits(5_000);
                limits[9].value += 1;
                attempt.clone().with_limits(limits)
            } else {
                attempt.clone().with_readback([0x79; 32])
            };
            Ok(other)
        })
        .await?;
    }
    Ok(())
}

fn assert_no_release_received(launcher: JoinHandle<Option<ExecutionRelease>>) -> TestResult {
    assert!(launcher.join().map_err(|_| "launcher thread")?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_runtime_key_cannot_substitute_the_signing_identity() -> TestResult {
    for (key_id, seed) in [
        ("foreign-runtime-key", crate::test_fixtures::RUNTIME_SEED),
        (KEY_ID, [0x53; 32]),
    ] {
        assert_foreign_signer_refuses_release(foreign_signer(key_id, &seed)).await?;
    }
    Ok(())
}

fn foreign_signer(key_id: &str, seed: &[u8; 32]) -> crate::KeyFileRuntimeSigner {
    crate::KeyFileRuntimeSigner::from_signing_key(SigningKey::from_bytes(seed), key_id.to_owned())
}

async fn assert_foreign_signer_refuses_release(signer: crate::KeyFileRuntimeSigner) -> TestResult {
    let (parts, attempt) = barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    let mut barrier = ProviderReleaseBarrier::new(
        &attempt,
        parts.parameters.nonce,
        signer,
        parts.identity,
        parts.check,
    )?;
    let launcher = launcher(&mut barrier)?;
    assert!(matches!(
        barrier
            .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
            .await,
        Err(BarrierError::Release(ReleaseBarrierError::Sign(_)))
    ));
    assert!(barrier.sent_release().is_none());
    drop(barrier);
    assert_no_release_received(launcher)
}

#[test]
fn the_release_window_is_the_time_left_on_the_monotonic_clock() -> TestResult {
    let before = monotonic_ns();
    let (remaining, absolute) = release_window(Instant::now() + Duration::from_secs(20))?;
    assert!(remaining <= Duration::from_secs(20));
    assert!(remaining > Duration::from_secs(19));
    assert!(absolute >= before + 19 * NANOSECONDS_PER_SECOND);
    assert!(absolute <= monotonic_ns() + 20 * NANOSECONDS_PER_SECOND);
    assert!(matches!(
        release_window(Instant::now()),
        Err(BarrierError::Expired)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recheck_resumed_after_the_original_deadline_cannot_release() -> TestResult {
    let (barrier, attempt) =
        barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
    let held = hold_launcher(File::open("/proc/self/exe")?, attempt.launcher())?;
    let bounded = Bounded {
        check: &barrier.check,
        admitted: &attempt,
        deadline_monotonic_ns: monotonic_ns(),
        deadline: Instant::now(),
        identity: &barrier.identity,
        unit_name: attempt.unit_name(),
        snapshot: UnitSnapshot {
            main_pid: own_pid(),
            invocation: INVOCATION,
            launcher: held.identity,
        },
        launcher: &held,
        refusal: RefCell::new(None),
        observing: super::Observing {
            cgroup: cgroup_view(),
            adapter: adapter_identity()?,
            observed_fdl1_digest: [7; 32],
            work: false,
            network: None,
        },
        ready: RefCell::new(None),
        requested_configuration_evidence: RQE1_DIGEST,
        frozen: RefCell::new(None),
    };
    // Model a valid Ready followed by provider preemption. Immediate manager
    // reads can complete even when Tokio's timeout is already due; the
    // original deadline must still forbid a release after the final recheck.
    let result = tokio::task::block_in_place(|| bounded.rechecked([1; 32]));
    assert!(matches!(result, Err(RecheckRefusal::Expired)));
    Ok(())
}

/// The kernel observation of ADR-069 R9 §4.4 around the release: frozen
/// after `ReadyV1`, re-derived by the recheck, and handed to the lifecycle.
mod kernel_observation {

    use super::*;

    async fn observed_with(
        observing: Observing,
        behaviour: Behaviour,
    ) -> TestResult<(ReleaseOutcome, Result<(), BarrierError>)> {
        observed_within(observing, behaviour, GENEROUS_MS).await
    }

    /// [`observed_with`] under a deadline `milliseconds` away.
    async fn observed_within(
        observing: Observing,
        behaviour: Behaviour,
        milliseconds: u64,
    ) -> TestResult<(ReleaseOutcome, Result<(), BarrierError>)> {
        observed_over(observing, behaviour, milliseconds, None).await
    }

    /// [`observed_within`], handing the release `network`.
    async fn observed_over(
        observing: Observing,
        behaviour: Behaviour,
        milliseconds: u64,
        network: Option<&(dyn crate::NetworkReadback + Sync)>,
    ) -> TestResult<(ReleaseOutcome, Result<(), BarrierError>)> {
        let attempt = test_attempt(SandboxExecutionMode::AirGapped)?;
        let identity = TestIdentity::behaving(own_pid(), behaviour);
        let mut barrier = barrier_with(&attempt, Refusal::None, identity)?;
        barrier.check.observed = TestObserved::new(observing)?;
        let launcher = launcher(&mut barrier)?;
        let released = barrier
            .release(&active(attempt, milliseconds), cgroup_view(), network)
            .await;
        let evidence = barrier.evidence();
        drop(barrier);
        let received = launcher.join().map_err(|_| "launcher thread")?;
        assert_eq!(received.as_ref(), evidence.release());
        Ok((evidence, released))
    }

    /// ADR-069 R14 §3.2: a Local attempt's network is part of both the
    /// first observation and the recheck, and is released only if both read
    /// it back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_local_network_is_handed_to_the_observation_and_the_recheck() -> TestResult {
        let (evidence, released) = observed_over(
            Observing::ReadsNetwork,
            Behaviour::Normal,
            GENEROUS_MS,
            Some(&Unasked),
        )
        .await?;
        released?;
        assert!(evidence.release().is_some());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_observation_that_cannot_read_the_network_back_is_status_2() -> TestResult {
        for class in [
            crate::ReadbackError::Transport,
            crate::ReadbackError::Changed,
        ] {
            let (evidence, released) = observed_over(
                Observing::NetworkFirst(class),
                Behaviour::Normal,
                GENEROUS_MS,
                Some(&Unasked),
            )
            .await?;
            let error = released.err().ok_or("released")?;
            assert!(matches!(
                error,
                BarrierError::Refused(RecheckRefusal::FirstObservation(_))
            ));
            // KOE1 status 2 records it: no barrier-failure code, no release.
            assert_eq!(error.barrier_failure(), None);
            assert!(evidence.release().is_none());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recheck_that_cannot_read_the_network_back_is_barrier_failure_6_or_7() -> TestResult {
        for (class, refusal, code) in [
            (
                crate::ReadbackError::Transport,
                matches_unavailable as fn(&RecheckRefusal) -> bool,
                BarrierFailure::RecheckObservationUnavailable,
            ),
            (
                crate::ReadbackError::Changed,
                matches_changed,
                BarrierFailure::RecheckObservationChanged,
            ),
        ] {
            let (evidence, released) = observed_over(
                Observing::NetworkOnRecheck(class),
                Behaviour::Normal,
                GENEROUS_MS,
                Some(&Unasked),
            )
            .await?;
            let error = released.err().ok_or("released")?;
            let BarrierError::Refused(ref cause) = error else {
                return Err("not refused".into());
            };
            assert!(refusal(cause), "{cause:?}");
            assert_eq!(error.barrier_failure(), Some(code));
            assert!(evidence.release().is_none());
            assert!(evidence.observation().is_some());
        }
        Ok(())
    }

    fn matches_unavailable(refusal: &RecheckRefusal) -> bool {
        matches!(refusal, RecheckRefusal::RecheckObservation(_))
    }

    fn matches_changed(refusal: &RecheckRefusal) -> bool {
        matches!(refusal, RecheckRefusal::ObservationChanged)
    }

    /// R9 barrier failure 8: the recheck's manager read failed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recheck_whose_identity_read_fails_records_barrier_failure_8() -> TestResult {
        let (evidence, released) =
            observed_with(Observing::ReadsUnit, Behaviour::InvocationBreaksOnRecheck).await?;
        let error = released.err().ok_or("released")?;
        assert!(matches!(
            error,
            BarrierError::Refused(RecheckRefusal::Identity(_))
        ));
        assert_eq!(
            error.barrier_failure(),
            Some(BarrierFailure::RecheckIdentityUnreadable)
        );
        assert!(evidence.release().is_none());
        Ok(())
    }

    /// R9 barrier failure 10: the recheck's manager read outlived the
    /// attempt deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recheck_whose_identity_read_outlives_the_deadline_records_barrier_failure_10(
    ) -> TestResult {
        let (evidence, released) =
            observed_within(Observing::ReadsUnit, Behaviour::HangsOnRecheck, 3_000).await?;
        let error = released.err().ok_or("released")?;
        assert!(matches!(
            error,
            BarrierError::Refused(RecheckRefusal::Expired)
        ));
        assert_eq!(
            error.barrier_failure(),
            Some(BarrierFailure::RecheckExpired)
        );
        assert!(evidence.release().is_none());
        Ok(())
    }

    /// A signer that outlasts the attempt deadline before it signs.
    struct SlowSigner(TestSigner, Duration);

    impl RuntimeAttestationSigner for SlowSigner {
        fn runtime_attestation_key_id(&self) -> &str {
            self.0.runtime_attestation_key_id()
        }

        fn sign<M: RuntimeSigned>(&self, record: &SelfDigested<M>) -> [u8; 64] {
            thread::sleep(self.1);
            self.0.sign(record)
        }
    }

    /// A release sent after the recheck, once the deadline then passed, is
    /// no barrier failure: the attempt has progress 2 (R9 §4.6.3).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_sent_before_the_deadline_passed_records_no_barrier_failure() -> TestResult {
        let (parts, attempt) =
            barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
        let mut barrier = ProviderReleaseBarrier::new(
            &attempt,
            parts.parameters.nonce,
            SlowSigner(test_signer(), Duration::from_millis(3_500)),
            parts.identity,
            parts.check,
        )?;
        let launcher = launcher(&mut barrier)?;
        let error = barrier
            .release(&active(attempt, 3_000), cgroup_view(), None)
            .await
            .err()
            .ok_or("no expiry")?;
        assert!(matches!(error, BarrierError::ExpiredAfterRelease));
        assert_eq!(error.barrier_failure(), None);
        let sent = barrier.sent_release().cloned();
        assert!(sent.is_some());
        drop(barrier);
        let received = launcher.join().map_err(|_| "launcher thread")?;
        assert_eq!(received, sent);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_released_unit_hands_its_ready_observation_and_release_to_the_lifecycle() -> TestResult
    {
        let (evidence, released) = observed_with(Observing::ReadsUnit, Behaviour::Normal).await?;
        released?;
        let release = evidence.release().ok_or("no release")?;
        assert_eq!(
            evidence.ready1_digest(),
            Some(release.fields().ready1_digest)
        );
        let frozen = evidence.kernel_observation_evidence().ok_or("no KOE1")?;
        assert_eq!(release.fields().observed_readback_digest, frozen.digest());
        let observation = evidence.observation().ok_or("no observation")?;
        assert_eq!(observation.main_pid(), own_pid());
        assert!(evidence.work().is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recheck_that_observes_other_kernel_state_is_not_released() -> TestResult {
        let (evidence, released) = observed_with(Observing::Changes, Behaviour::Normal).await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::ObservationChanged))
        ));
        // A denied release still names the ReadyV1 and the frozen observation.
        assert!(evidence.ready1_digest().is_some());
        assert!(evidence.observation().is_some());
        assert!(evidence.release().is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recheck_that_cannot_observe_again_is_not_released() -> TestResult {
        let (evidence, released) =
            observed_with(Observing::VanishesOnRecheck, Behaviour::Normal).await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::RecheckObservation(_)))
        ));
        assert!(evidence.observation().is_some());
        Ok(())
    }

    /// R14 N12: a unit network namespace that holds more than `lo` is KOE1
    /// status 2 at the first observation, whichever way the check failed,
    /// and at the recheck a change is 7 and a transport failure is 6.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_unit_network_check_refuses_the_release_by_class() -> TestResult {
        for error in [UnitNetworkError::Transport, UnitNetworkError::Changed] {
            let (evidence, released) =
                observed_with(Observing::UnitNetwork(error, 0), Behaviour::Normal).await?;
            assert!(matches!(
                released,
                Err(BarrierError::Refused(RecheckRefusal::FirstObservation(_)))
            ));
            assert!(evidence.observation().is_none());
            assert!(evidence.release().is_none());
        }
        let (evidence, released) = observed_with(
            Observing::UnitNetwork(UnitNetworkError::Changed, 1),
            Behaviour::Normal,
        )
        .await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::ObservationChanged))
        ));
        assert!(evidence.observation().is_some());
        assert!(evidence.release().is_none());
        let (evidence, released) = observed_with(
            Observing::UnitNetwork(UnitNetworkError::Transport, 1),
            Behaviour::Normal,
        )
        .await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::RecheckObservation(_)))
        ));
        assert!(evidence.observation().is_some());
        assert!(evidence.release().is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unavailable_first_observation_keeps_only_the_ready_digest() -> TestResult {
        let (evidence, released) = observed_with(Observing::Unavailable, Behaviour::Normal).await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::FirstObservation(_)))
        ));
        assert!(evidence.ready1_digest().is_some());
        assert!(evidence.observation().is_none());
        assert!(evidence.kernel_observation_evidence().is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_observation_that_is_no_valid_koe1_is_not_released() -> TestResult {
        let (evidence, released) = observed_with(Observing::Invalid, Behaviour::Normal).await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::FirstObservation(
                ObservedReadbackUnavailable(KernelObservationError::Evidence(
                    SandboxProviderProtocolError::FieldOutOfBounds
                ))
            )))
        ));
        assert!(evidence.ready1_digest().is_some());
        assert!(evidence.kernel_observation_evidence().is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_identity_unreadable_during_the_observation_is_not_released() -> TestResult {
        let (_evidence, released) = observed_with(
            Observing::ReadsUnit,
            Behaviour::InvocationBreaksAfterFirstRead,
        )
        .await?;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::FirstObservation(
                ObservedReadbackUnavailable(KernelObservationError::Identity)
            )))
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancellation_outranks_a_refusal_made_before_it_was_checked() -> TestResult {
        let attempt = test_attempt(SandboxExecutionMode::AirGapped)?;
        let mut barrier = barrier_with(&attempt, Refusal::Cancelled, TestIdentity::new(own_pid()))?;
        // The first observation fails before the binding reads the flag.
        barrier.check.observed = TestObserved::new(Observing::Unavailable)?;
        let launcher = launcher(&mut barrier)?;
        let released = barrier
            .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
            .await;
        assert!(matches!(
            released,
            Err(BarrierError::Refused(RecheckRefusal::Cancelled))
        ));
        drop(barrier);
        assert!(launcher.join().map_err(|_| "launcher thread")?.is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unreleased_barrier_has_no_evidence() -> TestResult {
        let (mut barrier, _attempt) =
            barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
        let evidence = barrier.evidence();
        assert!(evidence.ready1_digest().is_none());
        assert!(evidence.observation().is_none());
        assert!(evidence.release().is_none());
        Ok(())
    }

    #[test]
    fn an_unreadable_executable_is_a_changed_unit_only_for_another_main_pid() -> TestResult {
        let (barrier, attempt) =
            barrier_for(SandboxExecutionMode::AirGapped, Refusal::None, own_pid())?;
        let held = hold_launcher(File::open("/proc/self/exe")?, attempt.launcher())?;
        let bounded = Bounded {
            check: &barrier.check,
            admitted: &attempt,
            deadline_monotonic_ns: monotonic_ns(),
            deadline: Instant::now(),
            identity: &barrier.identity,
            unit_name: attempt.unit_name(),
            snapshot: UnitSnapshot {
                main_pid: own_pid(),
                invocation: INVOCATION,
                launcher: held.identity,
            },
            launcher: &held,
            refusal: RefCell::new(None),
            observing: super::super::Observing {
                cgroup: cgroup_view(),
                adapter: adapter_identity()?,
                observed_fdl1_digest: [7; 32],
                work: false,
                network: None,
            },
            ready: RefCell::new(None),
            requested_configuration_evidence: RQE1_DIGEST,
            frozen: RefCell::new(None),
        };
        assert!(matches!(
            bounded.unreadable(own_pid()),
            RecheckRefusal::ExecutableUnreadable
        ));
        assert!(matches!(
            bounded.unreadable(own_pid() + 1),
            RecheckRefusal::UnitChanged
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_production_readback_observes_the_launcher_through_procfs() -> TestResult {
        // No `/work` is requested: this test process has none to observe.
        let mut limits = crate::test_fixtures::execution_limits(GENEROUS_MS);
        limits[9].value = 0;
        let attempt = test_attempt(SandboxExecutionMode::AirGapped)?.with_limits(limits);
        let own = crate::ProviderNamespaces::observe()?;
        let provider = crate::ProviderNamespaces::for_test(crate::NamespaceSet::for_test_shifted(
            own.namespaces(),
        ));
        let readback = crate::KernelObservedReadback::new(
            provider,
            crate::test_fixtures::FakeUnitNetwork::isolated(),
        );
        let check = AuthorityCheck::new(
            root_check(Refusal::None, &attempt),
            readback,
            crate::AttemptCancel::new().signal(),
        );
        let mut barrier = ProviderReleaseBarrier::new(
            &attempt,
            fresh_nonce()?,
            test_signer(),
            TestIdentity::new(own_pid()),
            check,
        )?;
        let unit_end = StdOwnedFd::from(barrier.prepare(&attempt)?.1);
        let parameters = &barrier.parameters;
        let ready = LauncherReady::new(LauncherReadyFields {
            attempt_id: parameters.attempt_id,
            nonce: parameters.nonce,
            launch_instance_id: INVOCATION,
            launcher_digest: barrier.admitted.launcher().digest,
            launcher_identity: observe_executable(own_pid())?,
            sim1_digest: parameters.sim1_digest,
            adapter_digest: barrier.adapter_digest,
            adapter_identity: adapter_identity()?,
            launch_parameter_digest: parameters.digest,
            expected_fdl1_digest: parameters.expected_fdl1_digest,
            observed_fdl1_digest: parameters.expected_fdl1_digest,
        })?
        .to_canonical_cbor()?;
        let launcher = thread::spawn(move || {
            send_ready(&unit_end, &ready)?;
            receive_release(&unit_end)
        });
        let (_directory, procs) = crate::test_fixtures::cgroup_listing(own_pid())?;
        let identity = procs.metadata()?;
        let cgroup = CgroupView::new(procs.as_fd(), (identity.dev(), identity.ino()));
        barrier
            .release(&active(attempt, GENEROUS_MS), cgroup, None)
            .await?;
        let evidence = barrier.evidence();
        let received = launcher.join().map_err(|_| "launcher thread")?;
        assert_eq!(received.as_ref(), evidence.release());
        // The release binds the KOE1 of the production readback.
        let release = evidence.release().ok_or("no release")?;
        let frozen = evidence.kernel_observation_evidence().ok_or("no KOE1")?;
        assert_eq!(release.fields().observed_readback_digest, frozen.digest());
        let KernelObservationStatus::Observed {
            ready1_digest,
            observation: state,
        } = &frozen.fields().status
        else {
            return Err("the KOE1 is not observed".into());
        };
        assert_eq!(*ready1_digest, release.fields().ready1_digest);
        let observation = evidence.observation().ok_or("no observation")?;
        assert_eq!(observation.main_pid(), own_pid());
        assert_eq!(observation.invocation_id(), INVOCATION);
        assert_eq!(observation.launcher(), observe_executable(own_pid())?);
        assert_eq!(observation.adapter(), adapter_identity()?);
        assert_eq!(observation.root(), crate::RootIdentity::FIXTURE);
        assert_eq!(observation.cgroup().inode(), identity.ino());
        assert_eq!(observation.namespaces(), own.namespaces());
        assert_eq!(observation.provider_namespaces(), provider.namespaces());
        assert_eq!(
            observation.observed_fdl1_digest(),
            barrier.parameters.expected_fdl1_digest
        );
        assert_eq!(observation.work(), None);
        assert_eq!(**state, observation.evidence_state());
        Ok(())
    }
}

/// Every barrier failure records its R9 `barrier-failure` code (ADR-069 R9
/// §4.6.1, §4.6.3 and §11 O5).
#[test]
fn every_barrier_failure_records_its_r9_code() {
    use BarrierFailure as Code;
    let unavailable = || ObservedReadbackUnavailable(KernelObservationError::Exited);
    let refused = |refusal| BarrierError::Refused(refusal);
    let cases: Vec<(BarrierError, Option<Code>)> = vec![
        (
            BarrierError::Identity(Box::new(IdentityDown)),
            Some(Code::ReadyUnavailable),
        ),
        (BarrierError::LauncherIdentity, Some(Code::ReadyUnavailable)),
        (
            BarrierError::Timeout(io::Error::other("timeout")),
            Some(Code::ReadyUnavailable),
        ),
        (BarrierError::Expired, Some(Code::ReadyUnavailable)),
        (BarrierError::ExpiredAfterRelease, None),
        (
            BarrierError::Release(ReleaseBarrierError::ReadyUnavailable),
            Some(Code::ReadyUnavailable),
        ),
        (
            BarrierError::Release(ReleaseBarrierError::ReadyFraming),
            Some(Code::ReadyFraming),
        ),
        (
            BarrierError::Release(ReleaseBarrierError::PidMismatch),
            Some(Code::ReadyPidMismatch),
        ),
        (
            BarrierError::Release(ReleaseBarrierError::ReadyMalformed),
            Some(Code::ReadyMalformed),
        ),
        (
            BarrierError::Release(ReleaseBarrierError::ReadyMismatch),
            Some(Code::ReadyMismatch),
        ),
        (
            BarrierError::Release(ReleaseBarrierError::ReleaseSend),
            Some(Code::ReleaseSend),
        ),
        (BarrierError::Release(ReleaseBarrierError::Recheck), None),
        (
            BarrierError::Release(ReleaseBarrierError::Sign(
                crate::RuntimeSignerError::Unverified,
            )),
            None,
        ),
        (
            refused(RecheckRefusal::Root(ImageActivationError::EvidenceMismatch)),
            Some(Code::RecheckAuthority),
        ),
        (refused(RecheckRefusal::Cancelled), None),
        (
            refused(RecheckRefusal::FirstObservation(unavailable())),
            None,
        ),
        (
            refused(RecheckRefusal::RecheckObservation(unavailable())),
            Some(Code::RecheckObservationUnavailable),
        ),
        (
            refused(RecheckRefusal::ObservationChanged),
            Some(Code::RecheckObservationChanged),
        ),
        (
            refused(RecheckRefusal::Identity(Box::new(IdentityDown))),
            Some(Code::RecheckIdentityUnreadable),
        ),
        (refused(RecheckRefusal::Expired), Some(Code::RecheckExpired)),
        (
            refused(RecheckRefusal::ExecutableUnreadable),
            Some(Code::RecheckExecutableUnreadable),
        ),
        (
            refused(RecheckRefusal::UnitChanged),
            Some(Code::RecheckUnitChanged),
        ),
        (BarrierError::AttemptMismatch, None),
        (
            BarrierError::Parameters(SandboxProviderProtocolError::FieldOutOfBounds),
            None,
        ),
        (BarrierError::Channel(io::Error::other("channel")), None),
        (BarrierError::ProviderIdentity, None),
        (BarrierError::UnitEndTaken, None),
        (BarrierError::RuntimeFlavor, None),
        (BarrierError::AlreadyAttempted, None),
    ];
    for (error, code) in cases {
        assert_eq!(error.barrier_failure(), code, "{error:?}");
    }
}

/// A recheck's identity read that failed is barrier failure 8, one cut off
/// at the deadline is 10, and any other unavailable observation is 6.
#[test]
fn a_recheck_observation_keeps_the_cause_of_its_identity_read() {
    let unavailable = ObservedReadbackUnavailable;
    assert!(matches!(
        recheck_observation(unavailable(KernelObservationError::Identity)),
        RecheckRefusal::Identity(_)
    ));
    assert!(matches!(
        recheck_observation(unavailable(KernelObservationError::IdentityExpired)),
        RecheckRefusal::Expired
    ));
    assert!(matches!(
        recheck_observation(unavailable(KernelObservationError::Exited)),
        RecheckRefusal::RecheckObservation(_)
    ));
    assert_eq!(
        identity_error(&RecheckRefusal::Expired),
        KernelObservationError::IdentityExpired
    );
    assert_eq!(
        identity_error(&RecheckRefusal::Identity(Box::new(IdentityDown))),
        KernelObservationError::Identity
    );
}

/// A release sent after the deadline passed is no barrier failure: the
/// attempt has progress 2 (ADR-069 R9 §4.6.3).
#[test]
fn a_release_that_ends_past_the_deadline_is_no_barrier_failure() {
    assert!(matches!(
        released_by(Instant::now()),
        Err(BarrierError::ExpiredAfterRelease)
    ));
    assert!(released_by(Instant::now() + Duration::from_mins(1)).is_ok());
}

/// The adapter is observed beneath `/proc/<MainPID>/root` before any
/// `ReadyV1` is awaited; one that cannot be observed there releases nothing
/// and records `0 ReadyUnavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapter_unobservable_beneath_the_unit_root_is_refused_before_ready() -> TestResult {
    let attempt =
        test_attempt(SandboxExecutionMode::AirGapped)?.running("/missing/adapter".to_owned());
    let mut barrier = barrier_with(&attempt, Refusal::None, TestIdentity::new(own_pid()))?;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err()
        .ok_or("the release was not refused")?;
    assert!(matches!(
        error,
        BarrierError::AdapterIdentity(KernelObservationError::Adapter)
    ));
    assert_eq!(
        error.barrier_failure(),
        Some(BarrierFailure::ReadyUnavailable)
    );
    assert!(barrier.sent_release().is_none());
    Ok(())
}

#[test]
fn a_recheck_observation_that_found_other_state_is_a_change_and_the_rest_is_unavailable() {
    use rustix::io::Errno;

    let refusal = |error| recheck_observation(ObservedReadbackUnavailable(error));
    for changed in [
        KernelObservationError::Network(crate::ReadbackError::Changed),
        KernelObservationError::UnitNetwork(UnitNetworkError::Changed),
    ] {
        assert!(
            matches!(refusal(changed), RecheckRefusal::ObservationChanged),
            "{changed:?}"
        );
    }
    // The unit's own `/proc` reads keep the class they had: a unit that
    // exited or moved under the observation is unavailable, not changed.
    for unavailable in [
        KernelObservationError::IdentityChanged,
        KernelObservationError::Namespace(Errno::NOENT),
        KernelObservationError::Namespace(Errno::IO),
        KernelObservationError::Network(crate::ReadbackError::Transport),
        KernelObservationError::UnitNetwork(UnitNetworkError::Transport),
        KernelObservationError::Exited,
    ] {
        assert!(
            matches!(refusal(unavailable), RecheckRefusal::RecheckObservation(_)),
            "{unavailable:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_attempt_is_never_released_without_its_network() -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::Local, Refusal::None, own_pid())?;
    let error = barrier
        .release(&active(attempt, GENEROUS_MS), cgroup_view(), None)
        .await
        .err();
    assert!(matches!(error, Some(BarrierError::LocalNetworkMissing)));
    assert_eq!(error.and_then(|error| error.barrier_failure()), None);
    // Nothing was consumed or sent.
    assert!(barrier.sent_release().is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_release_of_a_local_barrier_is_already_attempted_not_missing_its_network(
) -> TestResult {
    let (mut barrier, attempt) =
        barrier_for(SandboxExecutionMode::Local, Refusal::Cancelled, own_pid())?;
    barrier.check.observed = TestObserved::new(Observing::ReadsNetwork)?;
    let launcher = launcher(&mut barrier)?;
    let attempt = active(attempt, GENEROUS_MS);
    assert!(barrier
        .release(&attempt, cgroup_view(), Some(&Unasked))
        .await
        .is_err());
    // Single use comes first: a second release without a network is refused
    // as attempted, not as missing its network.
    assert!(matches!(
        barrier.release(&attempt, cgroup_view(), None).await.err(),
        Some(BarrierError::AlreadyAttempted)
    ));
    drop(barrier);
    assert_eq!(launcher.join().map_err(|_| "launcher thread")?, None);
    Ok(())
}
use std::os::unix::fs::MetadataExt as _;
