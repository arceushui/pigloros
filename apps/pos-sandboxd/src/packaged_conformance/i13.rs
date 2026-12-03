//! Observe the packaged stop-post helper inheriting an aborted launch's stdio.

use std::ffi::OsString;
use std::fs::{self, Metadata};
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
use crate::{MainProcess, SystemdTransientUnitTransport};

const OBSERVATION_LIMIT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(10);
const ABORT_STATUS: i32 = 64;

pub(super) async fn run(
    arguments: &[OsString],
    report: &mut (impl Write + Send),
) -> Result<(), ConformanceError> {
    if !crate::QUALIFY_TERMINAL_EVIDENCE {
        return Err(refused(
            "terminal-i13 requires a packaged qualification guest",
        ));
    }
    let (unit, launcher) = fixture_arguments(arguments)?;
    let descriptors = FixtureDescriptors::open(launcher)?;
    let (pid, stdio) = observe_stop_post(unit, &descriptors).await?;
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

struct FixtureDescriptors {
    binary: Metadata,
    null: Metadata,
    input: Metadata,
    output: io::Stdin,
}

impl FixtureDescriptors {
    fn open(launcher: &Path) -> io::Result<Self> {
        Ok(Self {
            binary: fs::metadata(launcher)?,
            null: fs::metadata("/dev/null")?,
            // The collector passes the two provider-side ends as fd 3 and fd 0.
            input: fs::metadata("/proc/self/fd/3")?,
            output: io::stdin(),
        })
    }
}

async fn observe_stop_post(
    unit: &str,
    descriptors: &FixtureDescriptors,
) -> Result<(NonZeroU32, StdioWitness), ConformanceError> {
    let transport = SystemdTransientUnitTransport::connect_system()
        .await
        .map_err(refused)?;
    let connection = transport.connection();
    let manager = ManagerProxy::new(connection).await.map_err(refused)?;
    let observation = tokio::time::timeout(OBSERVATION_LIMIT, async {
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
    let executable = helper.executable().ok()?.metadata().ok()?;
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
    fixture: &FixtureDescriptors,
) -> Result<StdioWitness, ConformanceError> {
    let inherited = helper.qualification_stdio()?;
    let witness = check_stdio(&inherited, fixture)?;
    require_empty(&fixture.output)?;
    // The second observation requires the same descriptors and a live pidfd
    // after the nonblocking read.
    let before = inherited.each_ref().map(identity);
    confirm_stdio(&helper.qualification_stdio()?, before).map(|()| witness)
}

fn check_stdio(
    [stdin, stdout, stderr]: &[Metadata; 3],
    fixture: &FixtureDescriptors,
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
    let unit = UnitProxy::builder(connection)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .ok()?;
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
    let service = ServiceProxy::builder(connection)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .ok()?;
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
    let observed = fstat(end).map_err(io::Error::from)?;
    if !metadata.file_type().is_fifo() || identity(metadata) != (observed.st_dev, observed.st_ino) {
        return Err(refused("the helper did not inherit the observed pipe"));
    }
    Ok(observed.st_ino)
}

fn require_empty(output: &impl AsFd) -> Result<(), ConformanceError> {
    let flags = fcntl_getfl(output).map_err(io::Error::from)?;
    fcntl_setfl(output, flags | OFlags::NONBLOCK).map_err(io::Error::from)?;
    let queued = ioctl_fionread(output).map_err(io::Error::from)?;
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
    use std::os::fd::AsRawFd as _;

    use super::*;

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
}
