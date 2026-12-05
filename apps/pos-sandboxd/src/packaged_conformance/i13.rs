//! Observe the packaged stop-post helper inheriting an aborted launch's stdio.

use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::future::Future;
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;
use std::time::Duration;

use rustix::fs::{fcntl_getfl, fcntl_setfl, fstat, major, minor, OFlags};
use rustix::io::{ioctl_fionread, Errno};
use zbus::proxy::CacheProperties;
use zbus::OwnedObjectPath;
use zbus_systemd::systemd1::{ManagerProxy, ServiceProxy, UnitProxy};

use super::{report_line, ConformanceError};
use crate::{MainProcess, SystemdTransientUnitTransport, SystemdTransientUnitTransportError};

const OBSERVATION_LIMIT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(10);
const ABORT_STATUS: i32 = 64;

pub(super) async fn run(
    arguments: &[OsString],
    report: &mut (impl Write + Send),
) -> Result<(), ConformanceError> {
    let collector = Collector {
        connect: SystemdTransientUnitTransport::connect_system(),
        input: Path::new("/proc/self/fd/3"),
        output: io::stdin(),
        limit: OBSERVATION_LIMIT,
    };
    run_with(
        crate::QUALIFY_TERMINAL_EVIDENCE,
        arguments,
        report,
        collector,
    )
    .await
}

/// What the collector process holds: the system bus, the provider-side ends of
/// the stdio pipes and the time it observes for.
struct Collector<'a, C, O> {
    connect: C,
    input: &'a Path,
    output: O,
    limit: Duration,
}

async fn run_with<C, O>(
    qualified: bool,
    arguments: &[OsString],
    report: &mut (impl Write + Send),
    collector: Collector<'_, C, O>,
) -> Result<(), ConformanceError>
where
    C: Future<Output = Result<SystemdTransientUnitTransport, SystemdTransientUnitTransportError>>
        + Send,
    O: AsFd + Send + Sync,
{
    if !qualified {
        return Err(refused(
            "terminal-i13 requires a packaged qualification guest",
        ));
    }
    let (unit, launcher) = fixture_arguments(arguments)?;
    let descriptors = FixtureDescriptors::open(
        launcher,
        Path::new("/dev/null"),
        collector.input,
        collector.output,
    )?;
    let transport = collector.connect.await.map_err(refused)?;
    let (pid, stdio) = observe_stop_post(unit, &descriptors, &transport, collector.limit).await?;
    write_report(report, pid, stdio)
}

fn fixture_arguments(arguments: &[OsString]) -> Result<(&str, &Path), ConformanceError> {
    let [unit, launcher] = arguments else {
        return Err(refused(
            "terminal-i13 needs the fixture unit and launcher path",
        ));
    };
    let name = unit
        .to_str()
        .filter(|name| fixture_unit(name))
        .ok_or_else(|| refused("invalid terminal I13 fixture unit"))?;
    Ok((name, Path::new(launcher)))
}

fn fixture_unit(name: &str) -> bool {
    name.strip_prefix("piglor-i13-")
        .and_then(|suffix| suffix.strip_suffix(".service"))
        .is_some_and(|pid| pid.parse::<NonZeroU32>().is_ok())
}

struct FixtureDescriptors<O> {
    binary: Metadata,
    null: Metadata,
    input: Metadata,
    output: O,
}

impl<O> FixtureDescriptors<O> {
    /// The collector passes the two provider-side ends as `input` and `output`.
    fn open(launcher: &Path, null: &Path, input: &Path, output: O) -> io::Result<Self> {
        Ok(Self {
            binary: fs::metadata(launcher)?,
            null: fs::metadata(null)?,
            input: fs::metadata(input)?,
            output,
        })
    }
}

async fn observe_stop_post(
    unit: &str,
    descriptors: &FixtureDescriptors<impl AsFd + Sync>,
    transport: &SystemdTransientUnitTransport,
    limit: Duration,
) -> Result<(NonZeroU32, StdioWitness), ConformanceError> {
    let connection = transport.connection();
    observe_with(
        ManagerProxy::new(connection).await,
        connection,
        unit,
        descriptors,
        limit,
    )
    .await
}

async fn observe_with(
    manager: zbus::Result<ManagerProxy<'_>>,
    connection: &zbus::Connection,
    unit: &str,
    descriptors: &FixtureDescriptors<impl AsFd + Sync>,
    limit: Duration,
) -> Result<(NonZeroU32, StdioWitness), ConformanceError> {
    let manager = manager.map_err(refused)?;
    let observation = tokio::time::timeout(limit, async {
        let (witness, helper) =
            wait_for_helper(&manager, connection, unit, &descriptors.binary).await;
        let stdio = observe_stdio(&helper, descriptors)?;
        let after = read_manager(&manager, connection, unit).await;
        confirm_manager(after.as_ref(), &witness)?;
        Ok((witness.pid, stdio))
    })
    .await
    .map_err(refused)?;
    observation
}

async fn wait_for_helper(
    manager: &ManagerProxy<'_>,
    connection: &zbus::Connection,
    unit: &str,
    binary: &Metadata,
) -> (StopPost, MainProcess) {
    loop {
        // systemd may publish ControlPID before the helper has exec'd.
        let observed = read_manager(manager, connection, unit).await;
        if let Some(target) = observed.and_then(|witness| {
            opened_launcher(witness.pid, binary).map(|helper| (witness, helper))
        }) {
            return target;
        }
        tokio::time::sleep(POLL).await;
    }
}

fn opened_launcher(pid: NonZeroU32, binary: &Metadata) -> Option<MainProcess> {
    let helper = MainProcess::open(pid.get()).ok()?;
    let executable = helper
        .executable()
        .ok()
        .and_then(|file| file.metadata().ok())?;
    (identity(&executable) == identity(binary)).then_some(helper)
}

fn confirm_manager(after: Option<&StopPost>, before: &StopPost) -> Result<(), ConformanceError> {
    if after != Some(before) {
        return Err(refused(
            "the live helper or its unit changed during the I13 observation",
        ));
    }
    Ok(())
}

fn write_report(
    report: &mut impl Write,
    pid: NonZeroU32,
    StdioWitness { input, output }: StdioWitness,
) -> Result<(), ConformanceError> {
    for line in [
        "i13\tverified".to_owned(),
        format!("launcher-exit\t{ABORT_STATUS}"),
        format!("control-pid\t{pid}"),
        format!("stdin-pipe\t{}\t{}", input.0, input.1),
        format!("stdout-pipe\t{}\t{}", output.0, output.1),
        "stderr\t/dev/null".to_owned(),
        "stdout-queue\t0\teagain".to_owned(),
    ] {
        report_line(report, &line)?;
    }
    Ok(())
}

struct StdioWitness {
    input: (u64, u64),
    output: (u64, u64),
}

fn observe_stdio(
    helper: &MainProcess,
    fixture: &FixtureDescriptors<impl AsFd>,
) -> Result<StdioWitness, ConformanceError> {
    observe_stdio_with(|| helper.qualification_stdio(), fixture)
}

fn observe_stdio_with(
    mut read: impl FnMut() -> io::Result<[Metadata; 3]>,
    fixture: &FixtureDescriptors<impl AsFd>,
) -> Result<StdioWitness, ConformanceError> {
    let inherited = read()?;
    let witness = check_stdio(&inherited, fixture)?;
    require_empty(&fixture.output)?;
    // The second observation requires the same descriptors and a live pidfd
    // after the nonblocking read.
    let before = inherited.each_ref().map(identity);
    confirm_stdio(&read()?, before).map(|()| witness)
}

fn check_stdio(
    [stdin, stdout, stderr]: &[Metadata; 3],
    fixture: &FixtureDescriptors<impl AsFd>,
) -> Result<StdioWitness, ConformanceError> {
    let input_inode = matching_input(stdin, &fixture.input)?;
    let output_inode = matching_pipe(stdout, &fixture.output)?;
    require_null(stderr, &fixture.null)?;
    Ok(StdioWitness {
        input: (input_inode, stdin.ino()),
        output: (output_inode, stdout.ino()),
    })
}

fn confirm_stdio(after: &[Metadata; 3], before: [(u64, u64); 3]) -> Result<(), ConformanceError> {
    if after.each_ref().map(identity) != before {
        return Err(refused(
            "the live helper changed its stdio during the I13 observation",
        ));
    }
    Ok(())
}

fn matching_input(helper: &Metadata, endpoint: &Metadata) -> Result<u64, ConformanceError> {
    if !endpoint.file_type().is_fifo() || identity(helper) != identity(endpoint) {
        return Err(refused(
            "the helper did not inherit the observed stdin pipe",
        ));
    }
    Ok(endpoint.ino())
}

fn require_null(helper: &Metadata, null: &Metadata) -> Result<(), ConformanceError> {
    if !null.file_type().is_char_device()
        || (major(null.rdev()), minor(null.rdev())) != (1, 3)
        || identity(helper) != identity(null)
    {
        return Err(refused(
            "the helper did not inherit the verified /dev/null device",
        ));
    }
    Ok(())
}

#[derive(Eq, PartialEq)]
struct StopPost {
    path: OwnedObjectPath,
    pid: NonZeroU32,
    invocation: [u8; 16],
}

async fn read_manager(
    manager: &ManagerProxy<'_>,
    connection: &zbus::Connection,
    name: &str,
) -> Option<StopPost> {
    let path = manager.get_unit(name.to_owned()).await.ok()?;
    let invocation = read_stop_post_unit(connection, path.clone()).await?;
    let pid = read_aborted_service(connection, path.clone()).await?;
    Some(StopPost {
        path,
        pid,
        invocation,
    })
}

async fn read_stop_post_unit(
    connection: &zbus::Connection,
    path: OwnedObjectPath,
) -> Option<[u8; 16]> {
    stop_post_unit(
        UnitProxy::builder(connection)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await,
    )
    .await
}

async fn stop_post_unit(unit: zbus::Result<UnitProxy<'_>>) -> Option<[u8; 16]> {
    let unit = unit.ok()?;
    let active = unit.active_state().await.ok()?;
    let substate = unit.sub_state().await.ok()?;
    let invocation = unit.invocation_id().await.ok()?;
    parse_stop_post(invocation, &active, &substate)
}

fn parse_stop_post(raw: Vec<u8>, active: &str, substate: &str) -> Option<[u8; 16]> {
    let invocation = <[u8; 16]>::try_from(raw).ok()?;
    (invocation != [0; 16] && (active, substate) == ("deactivating", "stop-post"))
        .then_some(invocation)
}

async fn read_aborted_service(
    connection: &zbus::Connection,
    path: OwnedObjectPath,
) -> Option<NonZeroU32> {
    aborted_service(
        ServiceProxy::builder(connection)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await,
    )
    .await
}

async fn aborted_service(service: zbus::Result<ServiceProxy<'_>>) -> Option<NonZeroU32> {
    let service = service.ok()?;
    let pid = service.control_pid().await.ok();
    let result = service.result().await.ok()?;
    let code = service.exec_main_code().await.ok()?;
    let status = service.exec_main_status().await.ok()?;
    pid.and_then(|pid| parse_abort(pid, &result, code, status))
}

fn parse_abort(pid: u32, result: &str, code: i32, status: i32) -> Option<NonZeroU32> {
    // ExecMainCode = CLD_EXITED; the launcher's status is the parameter refusal.
    NonZeroU32::new(pid).filter(|_| (result, code, status) == ("exit-code", 1, ABORT_STATUS))
}

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn matching_pipe(metadata: &Metadata, end: &impl AsFd) -> Result<u64, ConformanceError> {
    matching_observed_pipe(metadata, fstat(end).map_err(io::Error::from))
}

fn matching_observed_pipe(
    metadata: &Metadata,
    observed: io::Result<rustix::fs::Stat>,
) -> Result<u64, ConformanceError> {
    let observed = observed?;
    if !metadata.file_type().is_fifo() || identity(metadata) != (observed.st_dev, observed.st_ino) {
        return Err(refused("the helper did not inherit the observed pipe"));
    }
    Ok(observed.st_ino)
}

fn require_empty(output: &impl AsFd) -> Result<(), ConformanceError> {
    let queued = fcntl_getfl(output)
        .and_then(|flags| fcntl_setfl(output, flags.union(OFlags::NONBLOCK)))
        .and_then(|()| ioctl_fionread(output))
        .map_err(io::Error::from)?;
    if queued != 0 || rustix::io::read(output, &mut [0]) != Err(Errno::AGAIN) {
        return Err(refused(
            "the live helper did not keep an empty stdout pipe open",
        ));
    }
    Ok(())
}

fn refused(error: impl std::fmt::Display) -> ConformanceError {
    ConformanceError::Execute(format!("I13: {error}"))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use zbus::fdo;

    use super::*;
    use crate::test_fixtures::{peer_connections, TestResult};

    const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/piglor_i13";
    const LIMIT: Duration = Duration::from_secs(20);

    struct Manager {
        unit: String,
        subscriptions: AtomicUsize,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Manager {
        fn subscribe(&self) {
            self.subscriptions.fetch_add(1, Ordering::SeqCst);
        }

        fn get_unit(&self, name: &str) -> fdo::Result<OwnedObjectPath> {
            if name == self.unit {
                OwnedObjectPath::try_from(UNIT_PATH).map_err(|e| fdo::Error::Failed(e.to_string()))
            } else {
                Err(fdo::Error::UnknownObject(name.to_owned()))
            }
        }
    }

    struct Unit {
        changing: bool,
        reads: AtomicUsize,
        sub_state: &'static str,
        failing: Option<&'static str>,
    }

    impl Unit {
        fn stopping() -> Self {
            Self {
                changing: false,
                reads: AtomicUsize::new(0),
                sub_state: "stop-post",
                failing: None,
            }
        }

        fn check(&self, property: &str) -> fdo::Result<()> {
            if self.failing == Some(property) {
                Err(fdo::Error::Failed(format!("{property} is unreadable")))
            } else {
                Ok(())
            }
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property, name = "ActiveState")]
        fn active_state(&self) -> fdo::Result<String> {
            self.check("ActiveState")
                .map(|()| "deactivating".to_owned())
        }

        #[zbus(property, name = "SubState")]
        fn sub_state(&self) -> fdo::Result<String> {
            self.check("SubState").map(|()| self.sub_state.to_owned())
        }

        #[zbus(property, name = "InvocationID")]
        fn invocation_id(&self) -> fdo::Result<Vec<u8>> {
            self.check("InvocationID").map(|()| {
                let read = self.reads.fetch_add(1, Ordering::SeqCst);
                let fill = if self.changing {
                    u8::try_from(read + 1).unwrap_or(u8::MAX)
                } else {
                    7
                };
                vec![fill; 16]
            })
        }
    }

    struct Service {
        pid: u32,
        result: &'static str,
        code: i32,
        status: i32,
        failing: Option<&'static str>,
    }

    impl Service {
        fn aborted(pid: u32) -> Self {
            Self {
                pid,
                result: "exit-code",
                code: 1,
                status: ABORT_STATUS,
                failing: None,
            }
        }

        fn read<T>(&self, property: &str, value: T) -> fdo::Result<T> {
            if self.failing == Some(property) {
                Err(fdo::Error::Failed(format!("{property} is unreadable")))
            } else {
                Ok(value)
            }
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Service")]
    impl Service {
        #[zbus(property, name = "ControlPID")]
        fn control_pid(&self) -> fdo::Result<u32> {
            self.read("ControlPID", self.pid)
        }

        #[zbus(property, name = "Result")]
        fn result(&self) -> fdo::Result<String> {
            self.read("Result", self.result.to_owned())
        }

        #[zbus(property, name = "ExecMainCode")]
        fn exec_main_code(&self) -> fdo::Result<i32> {
            self.read("ExecMainCode", self.code)
        }

        #[zbus(property, name = "ExecMainStatus")]
        fn exec_main_status(&self) -> fdo::Result<i32> {
            self.read("ExecMainStatus", self.status)
        }
    }

    async fn peers(
        name: &str,
        unit: Unit,
        service: Service,
    ) -> TestResult<(zbus::Connection, zbus::Connection)> {
        let manager = Manager {
            unit: name.to_owned(),
            subscriptions: AtomicUsize::new(0),
        };
        Ok(peer_connections(|server| {
            server
                .serve_at("/org/freedesktop/systemd1", manager)
                .serve_at(UNIT_PATH, unit)
                .serve_at(UNIT_PATH, service)
        })
        .await?)
    }

    async fn read(unit: Unit, service: Service) -> TestResult<Option<StopPost>> {
        let (_server, client) = peers("piglor-i13-1.service", unit, service).await?;
        let manager = ManagerProxy::new(&client).await?;
        let observed = read_manager(&manager, &client, "piglor-i13-1.service").await;
        Ok(observed)
    }

    #[tokio::test]
    async fn a_stop_post_helper_is_read_from_the_manager() -> TestResult {
        let post = read(Unit::stopping(), Service::aborted(4242))
            .await?
            .ok_or("the aborted launcher was not read")?;
        assert_eq!(post.path.as_str(), UNIT_PATH);
        assert_eq!(post.pid, NonZeroU32::new(4242).ok_or("zero")?);
        assert_eq!(post.invocation, [7; 16]);
        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_or_unqualified_unit_is_not_a_stop_post_helper() -> TestResult {
        for property in ["ActiveState", "SubState", "InvocationID"] {
            let unit = Unit {
                failing: Some(property),
                ..Unit::stopping()
            };
            assert!(
                read(unit, Service::aborted(4242)).await?.is_none(),
                "{property}"
            );
        }
        for property in ["ControlPID", "Result", "ExecMainCode", "ExecMainStatus"] {
            let service = Service {
                failing: Some(property),
                ..Service::aborted(4242)
            };
            assert!(
                read(Unit::stopping(), service).await?.is_none(),
                "{property}"
            );
        }
        let running = Unit {
            sub_state: "running",
            ..Unit::stopping()
        };
        assert!(read(running, Service::aborted(4242)).await?.is_none());
        assert!(read(Unit::stopping(), Service::aborted(0)).await?.is_none());
        let (_server, client) = peers(
            "piglor-i13-1.service",
            Unit::stopping(),
            Service::aborted(4242),
        )
        .await?;
        let manager = ManagerProxy::new(&client).await?;
        assert!(read_manager(&manager, &client, "another.service")
            .await
            .is_none());
        Ok(())
    }

    struct Helper(Child);

    impl Drop for Helper {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    fn sleep_binary() -> TestResult<PathBuf> {
        let path = std::env::var_os("PATH").ok_or("no PATH")?;
        std::env::split_paths(&path)
            .map(|directory| directory.join("sleep"))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| "no sleep binary".into())
    }

    struct Rig {
        _server: zbus::Connection,
        transport: SystemdTransientUnitTransport,
        helper: Helper,
        writer: io::PipeWriter,
        output: OwnedFd,
        inode: u64,
    }

    impl Rig {
        async fn new(unit: Unit, stdout_to_pipe: bool) -> TestResult<Self> {
            let (reader, writer) = io::pipe()?;
            let stdout = if stdout_to_pipe {
                Stdio::from(writer.try_clone()?)
            } else {
                Stdio::null()
            };
            let child = Command::new(sleep_binary()?)
                .arg("30")
                .stdin(reader.try_clone()?)
                .stdout(stdout)
                .stderr(Stdio::null())
                .spawn()?;
            let helper = Helper(child);
            let name = format!("piglor-i13-{}.service", helper.0.id());
            let (server, client) = peers(&name, unit, Service::aborted(helper.0.id())).await?;
            let inode = fstat(&reader)?.st_ino;
            let transport = SystemdTransientUnitTransport::from_connection(client).await?;
            Ok(Self {
                _server: server,
                transport,
                helper,
                writer,
                output: OwnedFd::from(reader),
                inode,
            })
        }

        fn unit_name(&self) -> String {
            format!("piglor-i13-{}.service", self.helper.0.id())
        }

        async fn run(
            self,
            unit: String,
            limit: Duration,
        ) -> TestResult<(Result<(), ConformanceError>, String)> {
            let arguments = [OsString::from(unit), sleep_binary()?.into_os_string()];
            let input = PathBuf::from(format!("/proc/self/fd/{}", self.writer.as_raw_fd()));
            let transport = self.transport;
            let collector = Collector {
                connect: async move { Ok(transport) },
                input: &input,
                output: self.output,
                limit,
            };
            let mut report = Vec::new();
            let result = run_with(true, &arguments, &mut report, collector).await;
            Ok((result, String::from_utf8(report)?))
        }
    }

    #[tokio::test]
    async fn the_helper_that_inherited_the_aborted_launcher_stdio_is_reported() -> TestResult {
        let rig = Rig::new(Unit::stopping(), true).await?;
        let (inode, pid) = (rig.inode, rig.helper.0.id());
        let unit = rig.unit_name();
        let (result, report) = rig.run(unit, LIMIT).await?;
        result?;
        assert_eq!(
            report,
            format!(
                "i13\tverified\nlauncher-exit\t64\ncontrol-pid\t{pid}\n\
                 stdin-pipe\t{inode}\t{inode}\nstdout-pipe\t{inode}\t{inode}\n\
                 stderr\t/dev/null\nstdout-queue\t0\teagain\n"
            )
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_helper_with_other_stdio_or_a_changing_unit_is_not_reported() -> TestResult {
        let stdout = Rig::new(Unit::stopping(), false).await?;
        let unit = stdout.unit_name();
        assert!(stdout.run(unit, LIMIT).await?.0.is_err());
        let changing = Unit {
            changing: true,
            ..Unit::stopping()
        };
        let changed = Rig::new(changing, true).await?;
        let unit = changed.unit_name();
        assert!(changed.run(unit, LIMIT).await?.0.is_err());
        let mut queued = Rig::new(Unit::stopping(), true).await?;
        queued.writer.write_all(b"x")?;
        let unit = queued.unit_name();
        assert!(queued.run(unit, LIMIT).await?.0.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn an_unknown_helper_unit_times_out() -> TestResult {
        let rig = Rig::new(Unit::stopping(), true).await?;
        let (result, report) = rig
            .run(
                "piglor-i13-1.service".to_owned(),
                Duration::from_millis(200),
            )
            .await?;
        assert!(result.is_err());
        assert!(report.is_empty());
        Ok(())
    }

    async fn refusal(
        qualified: bool,
        arguments: &[&str],
        input: &str,
    ) -> TestResult<ConformanceError> {
        let (output, _writer) = io::pipe()?;
        let collector = Collector {
            connect: std::future::ready(Err(SystemdTransientUnitTransportError::Connect(
                zbus::Error::Failure("no bus".to_owned()),
            ))),
            input: Path::new(input),
            output,
            limit: LIMIT,
        };
        let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
        let result = run_with(qualified, &arguments, &mut Vec::new(), collector).await;
        result
            .err()
            .ok_or_else(|| "the collector was not refused".into())
    }

    #[tokio::test]
    async fn the_collector_refuses_what_it_cannot_observe() -> TestResult {
        let arguments = ["piglor-i13-5.service", "/dev/null"];
        let error = refusal(false, &arguments, "/dev/null").await?;
        assert!(matches!(
            error,
            ConformanceError::Execute(ref message)
                if message == "I13: terminal-i13 requires a packaged qualification guest"
        ));
        let error = refusal(true, &[], "/dev/null").await?;
        assert!(matches!(
            error,
            ConformanceError::Execute(ref message)
                if message == "I13: terminal-i13 needs the fixture unit and launcher path"
        ));
        let missing_launcher = ["piglor-i13-5.service", "/nonexistent-launcher"];
        let error = refusal(true, &missing_launcher, "/dev/null").await?;
        assert!(matches!(error, ConformanceError::Io(_)));
        let error = refusal(true, &arguments, "/nonexistent-input").await?;
        assert!(matches!(error, ConformanceError::Io(_)));
        let error = refusal(true, &arguments, "/dev/null").await?;
        assert!(matches!(
            error,
            ConformanceError::Execute(ref message) if message.starts_with("I13: ")
        ));
        Ok(())
    }

    #[test]
    fn only_fixture_unit_names_are_accepted() {
        assert!(fixture_arguments(&["piglor-i13-123.service".into(), "/fixture".into()]).is_ok());
        assert!(fixture_arguments(&[]).is_err());
        for unit in [
            "piglor-i13-0.service",
            "piglor-i13-123.scope",
            "provider.service",
        ] {
            assert!(fixture_arguments(&[unit.into(), "/fixture".into()]).is_err());
        }
    }

    #[test]
    fn only_an_aborted_main_and_a_live_stop_post_control_pid_qualify() {
        assert_eq!(
            parse_stop_post(vec![7; 16], "deactivating", "stop-post"),
            Some([7; 16])
        );
        assert!(parse_stop_post(vec![7; 15], "deactivating", "stop-post").is_none());
        assert!(parse_stop_post(vec![0; 16], "deactivating", "stop-post").is_none());
        assert!(parse_stop_post(vec![7; 16], "deactivating", "stop-sigterm").is_none());
        assert!(parse_stop_post(vec![7; 16], "failed", "stop-post").is_none());
        assert_eq!(parse_abort(123, "exit-code", 1, 64), NonZeroU32::new(123));
        assert!(parse_abort(0, "exit-code", 1, 64).is_none());
        assert!(parse_abort(123, "signal", 1, 64).is_none());
        assert!(parse_abort(123, "exit-code", 2, 64).is_none());
        assert!(parse_abort(123, "exit-code", 1, 0).is_none());
    }

    #[test]
    fn stdio_checks_require_the_same_descriptors_and_the_null_device(
    ) -> Result<(), ConformanceError> {
        let (input_reader, input_writer) = io::pipe()?;
        let (output_reader, output_writer) = io::pipe()?;
        let fd_metadata = |fd| fs::metadata(format!("/proc/self/fd/{fd}"));
        let stdin = fd_metadata(input_reader.as_raw_fd())?;
        let input = fd_metadata(input_writer.as_raw_fd())?;
        let stdout = fd_metadata(output_writer.as_raw_fd())?;
        let null = fs::metadata("/dev/null")?;
        let zero = fs::metadata("/dev/zero")?;
        assert_eq!(matching_input(&stdin, &input)?, stdin.ino());
        assert!(matching_input(&stdin, &stdout).is_err());
        assert!(matching_input(&null, &null).is_err());
        assert_eq!(matching_pipe(&stdout, &output_reader)?, stdout.ino());
        assert!(matching_pipe(&stdout, &input_reader).is_err());
        require_null(&null, &null)?;
        assert!(require_null(&zero, &null).is_err());
        assert!(require_null(&zero, &zero).is_err());
        assert!(require_null(&stdout, &stdout).is_err());
        let before = [identity(&stdin), identity(&stdout), identity(&null)];
        assert!(confirm_stdio(&[stdin.clone(), stdout.clone(), zero], before).is_err());
        confirm_stdio(&[stdin, stdout, null], before)
    }

    #[test]
    fn the_retained_process_observes_the_same_standard_descriptors(
    ) -> crate::test_fixtures::TestResult {
        let live = MainProcess::open(std::process::id())?;
        let observed = live.qualification_stdio()?;
        for (fd, entry) in observed.iter().enumerate() {
            assert_eq!(
                identity(entry),
                identity(&fs::metadata(format!("/proc/self/fd/{fd}"))?)
            );
        }
        Ok(())
    }

    #[test]
    fn the_stdout_observation_rejects_queued_bytes_and_eof() -> Result<(), ConformanceError> {
        let (mut reader, mut writer) = io::pipe()?;
        require_empty(&reader)?;
        writer.write_all(b"x")?;
        assert!(require_empty(&reader).is_err());
        reader.read_exact(&mut [0])?;
        drop(writer);
        assert!(require_empty(&reader).is_err());
        Ok(())
    }

    fn unavailable() -> zbus::Error {
        zbus::Error::Failure("unavailable".to_owned())
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("closed"))
        }
    }

    struct Pipes {
        fixture: FixtureDescriptors<io::PipeReader>,
        triple: [Metadata; 3],
        _ends: [io::PipeWriter; 2],
    }

    fn pipes() -> TestResult<Pipes> {
        let (input_reader, input_writer) = io::pipe()?;
        let (output_reader, output_writer) = io::pipe()?;
        let fd_metadata = |fd| fs::metadata(format!("/proc/self/fd/{fd}"));
        let null = fs::metadata("/dev/null")?;
        let triple = [
            fd_metadata(input_reader.as_raw_fd())?,
            fd_metadata(output_writer.as_raw_fd())?,
            null.clone(),
        ];
        let fixture = FixtureDescriptors {
            binary: null.clone(),
            null,
            input: fd_metadata(input_writer.as_raw_fd())?,
            output: output_reader,
        };
        Ok(Pipes {
            fixture,
            triple,
            _ends: [input_writer, output_writer],
        })
    }

    #[test]
    fn every_fixture_path_must_be_readable() -> TestResult {
        let binary = sleep_binary()?;
        let null = Path::new("/dev/null");
        let open = |launcher: &Path, null: &Path, input: &Path| {
            FixtureDescriptors::open(launcher, null, input, io::stdin()).is_ok()
        };
        assert!(open(&binary, null, null));
        assert!(!open(Path::new("/nonexistent"), null, null));
        assert!(!open(&binary, Path::new("/nonexistent"), null));
        assert!(!open(&binary, null, Path::new("/nonexistent")));
        Ok(())
    }

    #[tokio::test]
    async fn an_unavailable_manager_proxy_refuses_the_observation() -> TestResult {
        let (_server, client) = peers(
            "piglor-i13-1.service",
            Unit::stopping(),
            Service::aborted(4242),
        )
        .await?;
        let pipes = pipes()?;
        let refused = observe_with(
            Err(unavailable()),
            &client,
            "piglor-i13-1.service",
            &pipes.fixture,
            LIMIT,
        )
        .await;
        assert!(matches!(
            refused,
            Err(ConformanceError::Execute(ref message)) if message.starts_with("I13: ")
        ));
        Ok(())
    }

    #[test]
    fn only_a_live_process_running_the_fixture_binary_is_opened() -> TestResult {
        let own = fs::metadata("/proc/self/exe")?;
        let pid = NonZeroU32::new(std::process::id()).ok_or("the test has no PID")?;
        assert!(opened_launcher(pid, &own).is_some());
        assert!(opened_launcher(pid, &fs::metadata("/dev/null")?).is_none());
        let mut reaped = Command::new("true").spawn()?;
        let gone = NonZeroU32::new(reaped.id()).ok_or("the child has no PID")?;
        let zombie = loop {
            let stat = fs::read_to_string(format!("/proc/{gone}/stat"))?;
            if stat.contains(") Z") {
                break MainProcess::open(gone.get());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(zombie.is_ok());
        assert!(opened_launcher(gone, &own).is_none());
        reaped.wait()?;
        assert!(opened_launcher(gone, &own).is_none());
        Ok(())
    }

    #[test]
    fn a_report_that_cannot_be_written_is_an_error() {
        let stdio = StdioWitness {
            input: (1, 2),
            output: (3, 4),
        };
        let pid = NonZeroU32::MIN;
        assert!(write_report(&mut Broken, pid, stdio).is_err());
    }

    #[test]
    fn each_stdio_reading_must_succeed_and_match_the_fixture() -> TestResult {
        let held = pipes()?;
        let (fixture, triple) = (&held.fixture, &held.triple);
        let observe = |fail_at: usize| {
            let mut calls = 0;
            observe_stdio_with(
                || {
                    calls += 1;
                    if calls == fail_at {
                        Err(io::Error::other("unreadable"))
                    } else {
                        Ok(triple.clone())
                    }
                },
                fixture,
            )
        };
        assert!(observe(1).is_err());
        assert!(observe(2).is_err());
        assert!(observe(3).is_ok());
        let [stdin, stdout, stderr] = triple;
        let zero = fs::metadata("/dev/zero")?;
        assert!(check_stdio(&[stdout.clone(), stdout.clone(), stderr.clone()], fixture).is_err());
        assert!(check_stdio(&[stdin.clone(), stdout.clone(), zero], fixture).is_err());
        Ok(())
    }

    #[test]
    fn a_descriptor_that_cannot_be_read_or_set_nonblocking_is_an_error() -> TestResult {
        let path = rustix::fs::open("/dev/null", OFlags::PATH, rustix::fs::Mode::empty())?;
        assert!(require_empty(&path).is_err());
        let (reader, _writer) = io::pipe()?;
        let observed = fstat(&reader).map_err(io::Error::from);
        let pipe = fs::metadata(format!("/proc/self/fd/{}", reader.as_raw_fd()))?;
        assert_eq!(matching_observed_pipe(&pipe, observed)?, pipe.ino());
        assert!(matching_observed_pipe(&pipe, Err(io::Error::other("no fstat"))).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn an_unbuilt_proxy_reads_nothing() {
        assert!(stop_post_unit(Err(unavailable())).await.is_none());
        assert!(aborted_service(Err(unavailable())).await.is_none());
    }
}
