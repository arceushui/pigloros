//! Shared fixtures of the Local execute-path tests.
#![cfg(target_os = "linux")]

use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Child, Command},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use pos_reference::{
    provider_admission::AdmittedAuthority,
    sandbox_provider_protocol::{
        AdmissionAuthority, DbusProperty, DbusValue, LocalNetworkAdmission, NetworkCapability,
        NetworkCaptureStore, NetworkEndpointConnector, NetworkExchangePlan, NetworkProxyLimits,
        SandboxExecutionMode,
    },
};

use crate::{ActiveAttempt, AdmittedAttempt};

// Shared test helpers remain reachable through this public, test-only module.
pub use crate::attempt_registry::{
    crash_io_now, in_lock_test_process, io_count, io_crashed, root_record_fixture, with_io_crash,
    with_io_fault,
};
pub use crate::restart::{
    restart_after_crash, CrashSurvivors, RestartClock, Restarted, UncertainProof, SHORT_DEADLINE,
    SINCE_REQUEST,
};
pub use crate::root_attachment::{
    attached_fixture_root, fake_root_release, recorded_identity, release_fake_root, released_root,
    FakeRecoveredRoots, FakeRootRelease,
};
pub use crate::system_bus::{
    peer_connections, TeardownFixture, TeardownManagerCalls, TeardownReset, TeardownStop,
};

/// The first file called `name` on `PATH`.
pub(crate) fn executable_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|path| path.is_file())
}

/// Spawn `sleep 90` and return it, with the metadata of its executable, once
/// `/proc/<pid>/exe` names that executable.
///
/// `spawn` can return while `/proc/<pid>/exe` still names this test binary,
/// because `exec` releases the parent before the child has its new address
/// space. Facts read from that link too early describe the wrong file.
pub(crate) fn spawn_sleep() -> io::Result<(Child, std::fs::Metadata)> {
    let executable = executable_path("sleep").ok_or(io::ErrorKind::NotFound)?;
    let metadata = std::fs::metadata(&executable)?;
    let mut child = Command::new(&executable).arg("90").spawn()?;
    if !runs_executable(child.id(), &metadata) {
        child.kill().ok();
        child.wait().ok();
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok((child, metadata))
}

/// Whether `/proc/<pid>/exe` names the file of `executable` within 10 s.
fn runs_executable(pid: u32, executable: &std::fs::Metadata) -> bool {
    let link = format!("/proc/{pid}/exe");
    let expected = (executable.dev(), executable.ino());
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::fs::metadata(&link).is_ok_and(|seen| (seen.dev(), seen.ino()) == expected) {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

/// A complete recheck token for in-process port tests without a kernel mount.
pub(crate) fn checked_root(attempt: &AdmittedAttempt) -> crate::CheckedRoot {
    crate::CheckedRoot::rechecked(
        crate::ActivatedRootDirectory::for_attempt(attempt.unit_name().attempt_component()),
        attempt.clone(),
        crate::RootIdentity::FIXTURE,
    )
}

pub(crate) fn provider_namespaces() -> crate::ProviderNamespaces {
    crate::ProviderNamespaces::for_test(
        *crate::KernelObservation::fixture([0x11; 16]).provider_namespaces(),
    )
}

pub(crate) fn sort_properties(
    properties: &mut [pos_reference::sandbox_provider_protocol::DbusProperty],
) {
    properties
        .sort_by(|left, right| (left.name.len(), &left.name).cmp(&(right.name.len(), &right.name)));
}

pub(crate) fn terminal_hold_rqe1_properties(
    root_directory: String,
    root_image_policy: String,
) -> (Vec<DbusProperty>, Vec<DbusProperty>) {
    let mut requested = crate::TransientUnitHardening::requested_properties()
        .iter()
        .map(|property| DbusProperty {
            name: property.name().to_owned(),
            value: match property.value() {
                crate::SystemdHardeningValue::Bool(value) => DbusValue::Bool(value),
                crate::SystemdHardeningValue::String(value) => DbusValue::String(value.to_owned()),
                crate::SystemdHardeningValue::U64(value) => DbusValue::U64(value),
                crate::SystemdHardeningValue::U32(value) => DbusValue::U32(value),
                crate::SystemdHardeningValue::I32(value) => DbusValue::I32(value),
                crate::SystemdHardeningValue::StringArray(values) => {
                    DbusValue::StringArray(values.iter().map(|value| (*value).to_owned()).collect())
                }
            },
        })
        .collect::<Vec<_>>();
    requested.extend(terminal_hold_path_properties(root_directory));
    requested.extend(terminal_hold_resource_properties());
    requested.extend(terminal_hold_execution_properties());
    sort_properties(&mut requested);
    let readback = terminal_hold_rqe1_readback(&requested, root_image_policy);
    (requested, readback)
}

fn terminal_hold_path_properties(root_directory: String) -> Vec<DbusProperty> {
    let launcher = "/.pigloros/release-launcher";
    vec![
        DbusProperty {
            name: "RootDirectory".to_owned(),
            value: DbusValue::String(root_directory),
        },
        DbusProperty {
            name: "BindReadOnlyPaths".to_owned(),
            value: DbusValue::BindPaths(vec![(
                "/usr/lib/pigloros/release-launcher".to_owned(),
                launcher.to_owned(),
                false,
                0,
            )]),
        },
        DbusProperty {
            name: "TemporaryFileSystem".to_owned(),
            value: DbusValue::StringPairs(vec![("/work".to_owned(), "size=4096".to_owned())]),
        },
    ]
}

fn terminal_hold_resource_properties() -> Vec<DbusProperty> {
    vec![
        DbusProperty {
            name: "MemoryMax".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "MemorySwapMax".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "TasksMax".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "CPUQuotaPerSecUSec".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "RuntimeMaxUSec".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "LimitNOFILE".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "LimitFSIZE".to_owned(),
            value: DbusValue::U64(1),
        },
        DbusProperty {
            name: "FileDescriptorStoreMax".to_owned(),
            value: DbusValue::U32(0),
        },
        DbusProperty {
            name: "ExtraFileDescriptors".to_owned(),
            value: DbusValue::DescriptorNames(vec!["piglor-release-v1".to_owned()]),
        },
    ]
}

fn terminal_hold_execution_properties() -> Vec<DbusProperty> {
    let launcher = "/.pigloros/release-launcher";
    let syscall_set = evidence_syscall_set();
    vec![
        DbusProperty {
            name: "SystemCallFilter".to_owned(),
            value: DbusValue::FlaggedStrings(true, syscall_set.requested_names),
        },
        DbusProperty {
            name: "RestrictAddressFamilies".to_owned(),
            value: DbusValue::FlaggedStrings(true, vec!["AF_UNIX".to_owned()]),
        },
        DbusProperty {
            name: "ExecStart".to_owned(),
            value: DbusValue::Commands(vec![(
                launcher.to_owned(),
                vec![launcher.to_owned(), "launch-barrier".to_owned()],
                false,
            )]),
        },
        DbusProperty {
            name: "ExecStopPost".to_owned(),
            value: DbusValue::Commands(vec![(
                launcher.to_owned(),
                vec![launcher.to_owned(), "terminal-hold".to_owned()],
                true,
            )]),
        },
        DbusProperty {
            name: "TimeoutStopUSec".to_owned(),
            value: DbusValue::U64(60_000_000),
        },
        DbusProperty {
            name: "StandardInputFileDescriptor".to_owned(),
            value: DbusValue::Descriptor,
        },
        DbusProperty {
            name: "StandardOutputFileDescriptor".to_owned(),
            value: DbusValue::Descriptor,
        },
        DbusProperty {
            name: "StandardErrorFileDescriptor".to_owned(),
            value: DbusValue::Descriptor,
        },
    ]
}

fn terminal_hold_rqe1_readback(
    requested: &[DbusProperty],
    root_image_policy: String,
) -> Vec<DbusProperty> {
    let mut readback = requested.to_vec();
    for property in &mut readback {
        property.value = terminal_hold_readback_value(property);
    }
    readback.push(DbusProperty {
        name: "RootImagePolicy".to_owned(),
        value: DbusValue::String(root_image_policy),
    });
    sort_properties(&mut readback);
    readback
}

fn terminal_hold_readback_value(property: &DbusProperty) -> DbusValue {
    match property.name.as_str() {
        "ExtraFileDescriptors" => DbusValue::StringArray(vec!["piglor-release-v1".to_owned()]),
        "StandardInputFileDescriptor"
        | "StandardOutputFileDescriptor"
        | "StandardErrorFileDescriptor" => DbusValue::String(String::new()),
        _ => property.value.clone(),
    }
}

/// One independently measured executable fixture per test process. Reusing
/// immutable facts avoids hashing the large instrumented test binary per case.
pub(crate) fn launcher_facts() -> TestResult<crate::LauncherFacts> {
    static FACTS: std::sync::OnceLock<crate::LauncherFacts> = std::sync::OnceLock::new();
    if let Some(facts) = FACTS.get() {
        return Ok(facts.clone());
    }
    let facts = measure_launcher_facts(&std::env::current_exe()?)?;
    Ok(FACTS.get_or_init(|| facts).clone())
}

fn measure_launcher_facts(path: &std::path::Path) -> TestResult<crate::LauncherFacts> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    Ok(crate::LauncherFacts {
        path: path.to_string_lossy().into_owned(),
        digest: pos_reference::sandbox_provider_protocol::blake3_digest_of(&file)?,
        length: metadata.len(),
        identity: (metadata.dev(), metadata.ino()),
    })
}

/// The attempt every fixture belongs to.
pub const ATTEMPT: [u8; 16] = [0x41; 16];
/// Another attempt, for substitution cases.
pub const OTHER: [u8; 16] = [0x42; 16];
/// The exact planned request.
pub const REQUEST: &[u8] = b"exact request";
/// The exact planned response.
pub const RESPONSE: &[u8] = b"exact response";

/// The result type of the tests.
pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Fixed, explicitly admitted runtime signing identity for in-process tests.
pub const RUNTIME_KEY_ID: &str = "runtime-key";
/// Seed belonging to that test-only admitted public key.
pub const RUNTIME_SEED: [u8; 32] = [0x52; 32];

/// The AGR1 self-digest of [`admitted`].
pub const GRANT_DIGEST: [u8; 32] = [0x53; 32];

/// The RQE1 self-digest of [`active`].
pub const RQE1_DIGEST: [u8; 32] = [0x54; 32];

/// The selected, pinned syscall record used by admitted attempt port tests.
pub fn syscall_set() -> TestResult<pos_reference::sandbox_provider_protocol::SandboxSyscallSet> {
    pos_reference::sandbox_provider_protocol::SandboxSyscallSet::from_canonical_cbor(include_bytes!(
        "../../../crates/pos-conformance/vectors/systemd-provider-v260.2/systemd-v260.2-x86_64.scs1.cbor"
    )).map_err(Into::into)
}

pub(crate) fn evidence_syscall_set() -> pos_reference::sandbox_provider_protocol::SandboxSyscallSet
{
    pos_reference::sandbox_provider_protocol::SandboxSyscallSet {
        architecture: pos_reference::sandbox_provider_protocol::SandboxArchitecture::X86_64,
        requested_names: vec!["read".to_owned()],
        expected_effective_names: vec!["read".to_owned()],
        syscall_set_digest: [0x56; 32],
    }
}

#[must_use]
pub const fn authority() -> AdmittedAuthority {
    AdmittedAuthority {
        apt1_digest: [1; 32],
        trs1_digest: [2; 32],
        rvs1_digest: [3; 32],
        trust_epoch: 4,
        revocation_epoch: 5,
        policy_epoch: 6,
    }
}

/// The request id of the fixture admission.
pub const REQUEST_ID: [u8; 16] = [0x1f; 16];

#[must_use]
pub const fn grant_authority() -> AdmissionAuthority {
    AdmissionAuthority {
        evr1_digest: [7; 32],
        fixture_contract_digest: [8; 32],
        fixture_digest: [9; 32],
        execution_profile_digest: [10; 32],
        lps1_digest: [11; 32],
        sim1_digest: [0x51; 32],
        apt1_digest: [1; 32],
        trs1_digest: [2; 32],
        rvs1_digest: [3; 32],
        spm1_digest: [12; 32],
        pcf1_digest: [13; 32],
        pcr1_digest: [14; 32],
        hcp1_digest: [15; 32],
    }
}

pub fn admitted() -> TestResult<AdmittedAttempt> {
    AdmittedAttempt::for_test(ATTEMPT, authority(), SandboxExecutionMode::Local)
}

pub fn active() -> TestResult<ActiveAttempt> {
    Ok(ActiveAttempt::record(
        admitted()?,
        Instant::now() + Duration::from_secs(30),
        RQE1_DIGEST,
    ))
}

#[must_use]
pub fn admission(
    attempt: [u8; 16],
    authority: AdmissionAuthority,
    epochs: [u64; 3],
    exchanges: Vec<(NetworkExchangePlan, NetworkCapability)>,
) -> LocalNetworkAdmission {
    LocalNetworkAdmission::fixture(
        attempt,
        authority,
        epochs,
        exchanges,
        NetworkProxyLimits {
            request_bytes: 1_048_576,
            response_bytes: 1_048_576,
            milliseconds: 30_000,
        },
    )
}

#[must_use]
pub fn capability(address: SocketAddr) -> NetworkCapability {
    NetworkCapability {
        capability_id: "execute".to_owned(),
        address: vec![127, 0, 0, 1],
        destination_port: address.port(),
        request_maximum: 1_048_576,
        response_maximum: 1_048_576,
    }
}

/// Connects to the planned endpoint, like a real connector would.
pub struct LoopbackConnector;

impl crate::NetworkReadback for LoopbackConnector {
    fn readback(
        &self,
        _deadline: std::time::Instant,
    ) -> Result<pos_reference::sandbox_provider_protocol::LocalNetworkReadback, crate::ReadbackError>
    {
        Err(crate::ReadbackError::Transport)
    }
}

impl crate::RemoveNetwork for LoopbackConnector {
    fn remove(&mut self) -> Result<(), crate::NetworkRemovalFailure> {
        Ok(())
    }
}

impl NetworkEndpointConnector for LoopbackConnector {
    fn connect(&mut self, endpoint: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&endpoint, timeout)
    }
}

/// A remote that answers one exchange and reports the request it received.
pub fn remote() -> TestResult<(SocketAddr, thread::JoinHandle<io::Result<Vec<u8>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let mut request = Vec::new();
        stream.read_to_end(&mut request)?;
        stream.write_all(RESPONSE)?;
        Ok(request)
    });
    Ok((address, server))
}

/// A temporary directory on tmpfs where `/dev/shm` exists, as the registry's `/run`.
///
/// # Errors
/// Returns a failure to create the directory.
pub fn registry_tempdir() -> io::Result<tempfile::TempDir> {
    tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir())
}

pub fn capture_store() -> TestResult<(tempfile::TempDir, Arc<NetworkCaptureStore>)> {
    let root = tempfile::tempdir()?;
    let store = NetworkCaptureStore::open(&File::open(root.path())?)?;
    Ok((root, Arc::new(store)))
}

pub fn plan() -> TestResult<NetworkExchangePlan> {
    Ok(NetworkExchangePlan::fixture(
        [9; 16], 0, "execute", REQUEST, RESPONSE,
    )?)
}

/// A Local proxy bound to a fresh attempt over `connector`, with the adapter
/// end of its channel. The admission plans one exchange with `address`.
///
/// # Errors
/// Fails if the channel or the binding cannot be created.
pub fn bound_proxy<C>(
    plan: NetworkExchangePlan,
    address: SocketAddr,
    connector: C,
) -> TestResult<(zbus::OwnedFd, crate::BoundLocalProxy, C)> {
    let (adapter, channel) = crate::HostServiceChannel::pair(ATTEMPT)?;
    let admission = admission(
        ATTEMPT,
        grant_authority(),
        [4, 5, 6],
        vec![(plan, capability(address))],
    );
    let checked = admitted()?
        .allowing(vec![capability(address)])
        .check_local(
            admission,
            crate::EstablishedNetwork::new(ATTEMPT, connector),
            channel,
        )?;
    let (binding, connector) = checked.bind();
    Ok((adapter, binding, connector))
}

/// The launcher-mode command of the fixture attempt.
///
/// # Errors
/// Fails if the fixture launch parameters cannot be encoded.
pub fn invocation() -> TestResult<crate::LauncherInvocation> {
    // One random nonce per test process, so every caller of the fixture builds
    // the same command without a hard-coded cryptographic value.
    static NONCE: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let nonce = if let Some(nonce) = NONCE.get() {
        *nonce
    } else {
        let fresh = crate::fresh_nonce()?;
        *NONCE.get_or_init(|| fresh)
    };
    let parameters = pos_reference::sandbox_provider_protocol::LaunchParameters::new(
        ATTEMPT,
        nonce,
        [0x51; 32],
        "/usr/bin/adapter".to_owned(),
        vec!["--check".to_owned()],
        [8; 32],
        pos_reference::sandbox_provider_protocol::FdIdentity {
            mount_id: 1,
            inode: 2,
        },
    )?;
    Ok(crate::LauncherInvocation::from_parameters(&parameters)?)
}

pub(crate) fn execution_limits(
    watchdog_ms: u64,
) -> Vec<pos_reference::sandbox_provider_protocol::SandboxLimit> {
    (0..=16)
        .zip([
            134_217_728,
            0,
            16,
            500_000,
            watchdog_ms,
            64,
            4_096,
            1_000,
            1_000,
            4_096,
            1_000,
            1_000,
            1_000,
            1_000,
            1_000,
            1_000,
            1_000,
        ])
        .map(
            |(limit_id, value)| pos_reference::sandbox_provider_protocol::SandboxLimit {
                limit_id,
                value,
            },
        )
        .collect()
}

pub mod staged_execution {
    use crate as pos_sandboxd;
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/staged_execution.rs"
    ));
}

pub mod attempt_directory {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/attempt_directory.rs"
    ));
}

/// The unit network check a test stands in with: it answers `verdict` and
/// records the identity of every namespace descriptor it was handed.
#[derive(Debug)]
pub(crate) struct FakeUnitNetwork {
    verdict: Result<(), crate::UnitNetworkError>,
    seen: std::sync::Mutex<Vec<(u64, u64)>>,
}

impl FakeUnitNetwork {
    /// A check that answers `verdict`.
    pub(crate) const fn answering(verdict: Result<(), crate::UnitNetworkError>) -> Self {
        Self {
            verdict,
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// A check that finds the namespace holds only `lo`.
    pub(crate) const fn isolated() -> Self {
        Self::answering(Ok(()))
    }

    /// The `st_dev` and `st_ino` of each descriptor checked, in order.
    pub(crate) fn seen(&self) -> Vec<(u64, u64)> {
        self.seen
            .lock()
            .map(|seen| seen.clone())
            .unwrap_or_default()
    }
}

impl crate::UnitNetworkCheck for FakeUnitNetwork {
    fn check(&self, namespace: std::os::fd::BorrowedFd<'_>) -> Result<(), crate::UnitNetworkError> {
        if let (Ok(status), Ok(mut seen)) = (rustix::fs::fstat(namespace), self.seen.lock()) {
            seen.push((status.st_dev, status.st_ino));
        }
        self.verdict
    }
}

/// A directory standing in for a bound cgroup whose `cgroup.procs` lists
/// `main_pid`, and that directory held open.
pub(crate) fn cgroup_listing(main_pid: u32) -> TestResult<(tempfile::TempDir, File)> {
    let directory = tempfile::tempdir()?;
    std::fs::write(
        directory.path().join("cgroup.procs"),
        format!("1\n{main_pid}\n"),
    )?;
    let held = File::open(directory.path())?;
    Ok((directory, held))
}

/// An admitted payload for tests: fixed input bytes, and an output
/// reservation of `output` bytes on its own ledger, made at most once.
#[derive(Debug)]
pub(crate) struct TestPayload {
    pub(crate) input: Vec<u8>,
    pub(crate) ledger: crate::StagingLedger,
    pub(crate) output: u64,
    pub(crate) reserved: std::sync::atomic::AtomicBool,
    pub(crate) fail_read: bool,
    /// Whether a second reservation is refused, as an admitted execution's is.
    pub(crate) single_use: bool,
}

impl Default for TestPayload {
    fn default() -> Self {
        Self {
            input: b"I".to_vec(),
            ledger: crate::StagingLedger::new(crate::StagingLimits {
                aggregate_bytes: 1 << 20,
            }),
            output: 1_000,
            reserved: std::sync::atomic::AtomicBool::new(false),
            fail_read: false,
            single_use: true,
        }
    }
}

impl TestPayload {
    /// A payload whose input is `input`.
    pub(crate) fn with_input(input: &[u8]) -> Self {
        Self {
            input: input.to_vec(),
            ..Self::default()
        }
    }
}

impl crate::adapter_stdio::AttemptPayload for TestPayload {
    fn input_len(&self) -> u64 {
        self.input.len() as u64
    }

    fn read_input_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::InvalidInput)?;
        let source = self
            .input
            .get(start..start + buffer.len())
            .filter(|_| !self.fail_read)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buffer.copy_from_slice(source);
        Ok(())
    }

    fn reserve_output(
        &self,
    ) -> Option<Result<crate::StagingCharge, crate::OutputReservationRefused>> {
        if self
            .reserved
            .swap(true, std::sync::atomic::Ordering::SeqCst)
            && self.single_use
        {
            return None;
        }
        Some(
            self.ledger
                .reserve_storage(self.output)
                .map_err(|error| match error {
                    crate::StagingError::CleanupFailed => {
                        crate::OutputReservationRefused::AdmissionClosed
                    }
                    _ => crate::OutputReservationRefused::AggregateExceeded,
                }),
        )
    }
}

/// An adapter feed of one byte and an empty capture, held under a charge of
/// no bytes; `None` only if a fresh ledger refused that charge.
pub(crate) fn adapter_io() -> Option<crate::AdapterIo> {
    crate::StagingLedger::new(crate::StagingLimits { aggregate_bytes: 0 })
        .reserve_storage(0)
        .ok()
        .map(crate::AdapterIo::for_test)
}

/// The one payload every [`AdmittedAttempt::for_test`] shares, so separately
/// built test attempts stay equal as before. It reserves as often as it is
/// asked; tests of the single reservation use their own payload.
pub(crate) fn shared_test_payload() -> Arc<dyn crate::adapter_stdio::AttemptPayload> {
    static SHARED: std::sync::OnceLock<Arc<TestPayload>> = std::sync::OnceLock::new();
    let shared = SHARED.get_or_init(|| {
        Arc::new(TestPayload {
            ledger: crate::StagingLedger::new(crate::StagingLimits {
                aggregate_bytes: u64::MAX / 2,
            }),
            single_use: false,
            ..TestPayload::default()
        })
    });
    Arc::clone(shared) as Arc<dyn crate::adapter_stdio::AttemptPayload>
}

/// The admission of an Air-Gapped attempt under the AGR1 digest
/// `grant_digest`: every ELM1 limit 1, a complete one-byte input transfer.
pub(crate) fn attempt_admission(grant_digest: [u8; 32]) -> crate::AttemptAdmission {
    let limits = (0..17)
        .map(
            |limit_id| pos_reference::sandbox_provider_protocol::SandboxLimit {
                limit_id,
                value: 1,
            },
        )
        .collect();
    crate::AttemptAdmission::new(
        crate::IssuedGrant::fixture(grant_digest, limits, SandboxExecutionMode::AirGapped),
        Some(pos_reference::sandbox_provider_protocol::TransferRecord {
            start: 1,
            deadline: 4,
            finish: 3,
            expected_bytes: 1,
            accepted_bytes: 1,
            complete: true,
        }),
    )
}

/// An admission under a signed test AGR1, with that AGR1's digest and the
/// signer and key of its runtime key ID, for the lifecycle tests.
#[derive(Debug)]
pub struct SignedAdmission {
    /// The admission.
    pub admission: crate::AttemptAdmission,
    /// The AGR1 digest.
    pub digest: [u8; 32],
    /// The signer of the AGR1's runtime key ID.
    pub signer: crate::KeyFileRuntimeSigner,
    /// Its public key.
    pub key: ed25519_dalek::VerifyingKey,
}

/// A Completed test attempt that ended and whose response is not retained
/// yet, for the serving tests.
pub struct PendingCompleted {
    /// The ended attempt.
    pub ended: crate::EndedAttempt<String>,
    /// The attempt.
    pub attempt_id: [u8; 16],
    /// The AGR1 the attempt was admitted under.
    pub agr1_digest: [u8; 32],
}

impl PendingCompleted {
    /// Sign and retain its response in `lifecycle` under the attempt
    /// records' test key.
    ///
    /// # Errors
    /// The lifecycle's refusal.
    pub fn retain(
        self,
        lifecycle: &crate::AttemptLifecycle,
    ) -> Result<Arc<crate::RetainedResponse>, Box<dyn Error + Send + Sync>> {
        lifecycle.retain_pending_for_test(self)
    }
}
