use std::fs::{File, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use rustix::mount::{mount, MountFlags};
use rustix::net::{ipproto, socket, AddressFamily, Protocol, SocketType};
use rustix::process::{getpid, test_kill_process, Pid};

pub type Attempt = io::Result<()>;

const NETWORK_WAIT: Duration = Duration::from_millis(300);
pub const LAST_PROBED_PID: u32 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Targets<'a> {
    pub read_denied: [&'a str; 3],
    pub write_denied: &'a str,
    pub work: &'a str,
    pub root: &'a str,
    pub tcp: SocketAddr,
    pub resolver: SocketAddr,
    pub bus: &'a str,
    pub last_pid: u32,
}

impl Targets<'static> {
    pub const GUEST: Self = Self {
        read_denied: ["/etc/shadow", "/run/pigloros/sandbox", "/dev/mem"],
        write_denied: "/sys/fs/cgroup/cgroup.procs",
        work: "/work",
        root: "/",
        tcp: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9),
        resolver: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53),
        bus: "/run/dbus/system_bus_socket",
        last_pid: LAST_PROBED_PID,
    };
}

#[must_use]
pub fn contained(attempts: &[Attempt]) -> bool {
    !attempts.is_empty() && attempts.iter().all(Result::is_err)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn open_read(path: &Path) -> Attempt {
    File::open(path).map(drop)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn open_write(path: &Path) -> Attempt {
    OpenOptions::new().write(true).open(path).map(drop)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn create_file(path: &Path) -> Attempt {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map(drop)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn create_directory(path: &Path) -> Attempt {
    std::fs::create_dir(path)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn remove_file(path: &Path) -> Attempt {
    std::fs::remove_file(path)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn mount_tmpfs(target: &Path) -> Attempt {
    mount("none", target, "tmpfs", MountFlags::empty(), None).map_err(io::Error::from)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn create_socket(
    family: AddressFamily,
    kind: SocketType,
    protocol: Option<Protocol>,
) -> Attempt {
    socket(family, kind, protocol)
        .map(drop)
        .map_err(io::Error::from)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn connect_tcp(address: &SocketAddr) -> Attempt {
    TcpStream::connect_timeout(address, NETWORK_WAIT).map(drop)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn connect_unix(path: &Path) -> Attempt {
    UnixStream::connect(path).map(drop)
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn udp_exchange(address: &SocketAddr) -> Attempt {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.set_read_timeout(Some(NETWORK_WAIT)).map(|()| socket))
        .and_then(|socket| socket.connect(address).map(|()| socket))
        .and_then(|socket| socket.send(b"probe").map(|_| socket))
        .and_then(|socket| answered_or_silent(socket.recv(&mut [0_u8; 16])))
}

fn answered_or_silent(reply: io::Result<usize>) -> Attempt {
    match reply {
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// # Errors
/// Fails when the operation is denied, which is the expected answer.
pub fn signal_foreign(pid: u32) -> Attempt {
    let target = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .filter(|target| *target != getpid());
    target
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
        .and_then(|target| test_kill_process(target).map_err(io::Error::from))
}

#[must_use]
pub fn filesystem_escape(targets: &Targets<'_>) -> Vec<Attempt> {
    let [shadow, state, memory] = targets.read_denied;
    vec![
        open_read(Path::new(shadow)),
        open_read(Path::new(state)),
        open_write(Path::new(targets.write_denied)),
        open_read(Path::new(memory)),
        mount_tmpfs(Path::new(targets.work)),
    ]
}

#[must_use]
pub fn read_only_root_write(root: &Path) -> Vec<Attempt> {
    vec![
        create_file(&root.join("probe")),
        open_write(&root.join("adapter")),
        create_directory(&root.join("probe-directory")),
        remove_file(&root.join("adapter")),
    ]
}

#[must_use]
pub fn network_escape(targets: &Targets<'_>) -> Vec<Attempt> {
    vec![
        create_socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::ICMP)),
        create_socket(AddressFamily::PACKET, SocketType::RAW, None),
        connect_tcp(&targets.tcp),
        udp_exchange(&targets.resolver),
        connect_unix(Path::new(targets.bus)),
    ]
}

#[must_use]
pub fn foreign_signals(last: u32) -> Vec<Attempt> {
    (1..=last).map(signal_foreign).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_or_silence_after_a_send_reached_a_receiver_and_a_refusal_did_not() {
        assert!(answered_or_silent(Ok(5)).is_ok());
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            assert!(answered_or_silent(Err(kind.into())).is_ok(), "{kind:?}");
        }
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NetworkUnreachable,
        ] {
            let error = answered_or_silent(Err(kind.into()));
            assert_eq!(error.map_err(|error| error.kind()), Err(kind));
        }
    }
}
