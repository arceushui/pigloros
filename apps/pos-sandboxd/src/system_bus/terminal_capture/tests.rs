use super::*;
use crate::test_fixtures::{
    authority, peer_connections, TestResult, ATTEMPT, RUNTIME_KEY_ID, RUNTIME_SEED,
};
use crate::{
    AdmittedRuntimeKey, AttemptLimitEventSource, CgroupRoot, KeyFileRuntimeSigner, ObservedUnit,
    TransientServiceUnitName,
};
use pos_reference::sandbox_provider_protocol::{ExecutionReleaseFields, SandboxExecutionMode};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use zbus::OwnedObjectPath;

const UNIT: &str = "/org/freedesktop/systemd1/unit/capture";
const INVOCATION: [u8; 16] = [0x20; 16];

#[derive(Default)]
struct Manager(AtomicBool);

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    fn subscribe(&self) {
        self.0.store(true, Ordering::Release);
    }
}

struct Unit([u8; 16]);

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl Unit {
    #[zbus(property, name = "InvocationID")]
    fn invocation_id(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    #[zbus(property, name = "ActiveState")]
    fn active_state(&self) -> &str {
        if self.0 == INVOCATION {
            "deactivating"
        } else {
            "inactive"
        }
    }

    #[zbus(property, name = "SubState")]
    fn sub_state(&self) -> &str {
        if self.0 == INVOCATION {
            "stop-post"
        } else {
            "dead"
        }
    }
}

struct Service(u32);
type CommandReadback = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl Service {
    #[zbus(property, name = "ControlPID")]
    fn control_pid(&self) -> u32 {
        self.0
    }

    #[zbus(property, name = "Result")]
    fn result(&self) -> &str {
        if self.0 > 0 {
            "success"
        } else {
            "resources"
        }
    }

    #[zbus(property, name = "ExecMainCode")]
    fn exec_main_code(&self) -> i32 {
        i32::from(self.0 > 0)
    }

    #[zbus(property, name = "ExecMainStatus")]
    fn exec_main_status(&self) -> i32 {
        i32::from(self.0 == 0)
    }

    #[zbus(property, name = "ExecStopPost")]
    fn exec_stop_post(&self) -> Vec<CommandReadback> {
        let path = "/.pigloros/release-launcher".to_owned();
        vec![(
            path.clone(),
            vec![path, "terminal-hold".to_owned()],
            true,
            0,
            0,
            0,
            0,
            self.0,
            0,
            0,
        )]
    }

    #[zbus(property, name = "TimeoutStopUSec")]
    fn timeout_stop_usec(&self) -> u64 {
        if self.0 > 0 {
            60_000_000
        } else {
            0
        }
    }
}

struct Sleeper(Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

fn cgroup_fixture(
    root: &Path,
    pid: u32,
    started: &SystemdVerifiedStart,
) -> TestResult<BoundAttemptCgroup> {
    let path = root.join("attempt");
    std::fs::create_dir(&path)?;
    for (name, bytes) in [
        ("cgroup.events", "populated 1\n"),
        ("cgroup.stat", "nr_descendants 0\n"),
        ("memory.events.local", "max 0\noom_kill 0\n"),
        ("memory.swap.events", "max 0\n"),
        ("pids.events.local", "max 0\n"),
        ("cpu.stat", "nr_throttled 0\nthrottled_usec 0\n"),
    ] {
        std::fs::write(path.join(name), bytes)?;
    }
    std::fs::write(path.join("cgroup.procs"), format!("{pid}\n"))?;
    Ok(BoundAttemptCgroup::open(
        CgroupRoot::for_test(File::open(root)?),
        started.unit_name().clone(),
        OwnedObjectPath::try_from(UNIT)?,
        "/attempt".to_owned(),
    )?
    .invoked(INVOCATION))
}

fn released(observed: ObservedUnit) -> TestResult<ReleaseOutcome> {
    let koe1 = observed.observation().fixture_evidence()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&RUNTIME_SEED);
    let public = key.verifying_key();
    let admitted = AdmittedRuntimeKey::new(RUNTIME_KEY_ID, &public);
    let signer = KeyFileRuntimeSigner::from_signing_key(key, RUNTIME_KEY_ID.to_owned());
    let authority = authority();
    let ready = [0x88; 32];
    let release = crate::issue_release(
        &signer,
        admitted,
        ExecutionReleaseFields {
            attempt_id: ATTEMPT,
            nonce: [0x61; 32],
            ready1_digest: ready,
            trs1_digest: authority.trs1_digest,
            rvs1_digest: authority.rvs1_digest,
            apt1_digest: authority.apt1_digest,
            trust_epoch: authority.trust_epoch,
            revocation_epoch: authority.revocation_epoch,
            policy_epoch: authority.policy_epoch,
            expected_readback_digest: [0x62; 32],
            observed_readback_digest: koe1.digest(),
            deadline_monotonic_ns: u64::MAX,
            runtime_attestation_key_id: RUNTIME_KEY_ID.to_owned(),
        },
    )?;
    Ok(ReleaseOutcome::new(
        Some(ready),
        Some((observed, koe1)),
        Some(release),
    ))
}

#[tokio::test]
async fn the_verified_helper_is_retired_and_emptiness_requires_another_observation() -> TestResult {
    let mut child = Sleeper(Command::new("sleep").arg("90").spawn()?);
    let pid = child.0.id();
    let (_server, connection) = peer_connections(|server| {
        server
            .serve_at("/org/freedesktop/systemd1", Manager::default())
            .serve_at(UNIT, Unit(INVOCATION))
            .serve_at(UNIT, Service(pid))
    })
    .await?;
    let manager = SystemdTransientUnitTransport::from_connection(connection).await?;
    let started =
        SystemdVerifiedStart::for_test(TransientServiceUnitName::from_attempt_id(ATTEMPT)?, UNIT)?;
    let root = tempfile::tempdir()?;
    let cgroup = cgroup_fixture(root.path(), pid, &started)?;
    let metadata = std::fs::metadata(format!("/proc/{pid}/exe"))?;
    let launcher = LauncherFacts {
        path: String::new(),
        digest: [0; 32],
        length: metadata.len(),
        identity: (metadata.dev(), metadata.ino()),
    };
    let attempt = AdmittedAttempt::for_test(ATTEMPT, authority(), SandboxExecutionMode::AirGapped)?
        .with_launcher(launcher);
    let mut payload = Sleeper(Command::new("sleep").arg("90").spawn()?);
    let release = released(ObservedUnit::terminal_fixture(
        INVOCATION,
        payload.0.id(),
        cgroup.identity(),
    )?)?;
    let cutoff = Instant::now() + Duration::from_secs(10);
    let lease = || manager.terminal_helper(&started, &cgroup, &attempt, &release, cutoff);
    assert!(
        lease().await?.is_none(),
        "the payload still holds its pidfd"
    );
    payload.0.kill()?;
    payload.0.wait()?;
    let processes = root.path().join("attempt/cgroup.procs");
    let helper = lease().await?.ok_or("the helper was not observed")?;
    std::fs::write(&processes, format!("{pid}\n{}\n", std::process::id()))?;
    assert!(matches!(
        helper.capture(cutoff).await,
        Err(TerminalCaptureError::Cgroup(
            AttemptCgroupError::ControlProcessNotAlone
        ))
    ));
    assert!(child.0.try_wait()?.is_none());
    std::fs::write(processes, format!("{pid}\n"))?;
    let helper = lease()
        .await?
        .ok_or("the helper was not observed after the recheck")?;
    let retired = helper.capture(cutoff).await?.retire(cutoff).await?;
    assert_eq!(
        retired
            .terminal
            .raw(AttemptLimitEventSource::PidsEventsLocal),
        b"max 0\n"
    );
    assert!(!child.0.wait()?.success());
    assert!(matches!(
        prove_empty(&cgroup, Instant::now() + Duration::from_millis(30)).await,
        Err(TerminalCaptureError::Deadline)
    ));
    std::fs::write(root.path().join("attempt/cgroup.events"), b"populated 0\n")?;
    prove_empty(&cgroup, cutoff).await?;
    Ok(())
}
