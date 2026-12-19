use std::io;
use std::net::TcpListener;

use thiserror::Error;

use crate::{BridgeError, UnavailableCode};

#[cfg(feature = "test-support")]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "linux")]
const IPV6_UNAVAILABLE_CODES: [i32; 2] = [97, 99];
#[cfg(target_os = "macos")]
const IPV6_UNAVAILABLE_CODES: [i32; 2] = [47, 49];
#[cfg(windows)]
const IPV6_UNAVAILABLE_CODES: [i32; 2] = [10047, 10049];
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const IPV6_UNAVAILABLE_CODES: [i32; 0] = [];

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum BindError {
    #[error("the loopback address is already in use")]
    InUse,
    #[error("the loopback address family is unavailable (error {0})")]
    Unavailable(i32),
    #[error("the loopback address could not be bound")]
    Other,
}

#[must_use]
pub fn classify_bind_error(error: &io::Error) -> BindError {
    match (error.kind(), error.raw_os_error()) {
        (io::ErrorKind::AddrInUse, _) => BindError::InUse,
        (_, Some(code)) if IPV6_UNAVAILABLE_CODES.contains(&code) => BindError::Unavailable(code),
        _ => BindError::Other,
    }
}

pub trait LoopbackBinder: Send {
    /// # Errors
    ///
    /// Returns the classified bind failure.
    fn bind_v4(&mut self) -> Result<TcpListener, BindError>;

    /// # Errors
    ///
    /// Returns the classified bind failure.
    fn bind_v6(&mut self) -> Result<TcpListener, BindError>;

    /// # Errors
    ///
    /// Returns the classified bind failure.
    fn probe_v6(&mut self) -> Result<(), BindError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv6Mode {
    Dual,
    Absent { startup_error: i32 },
}

#[derive(Debug)]
pub(super) struct LoopbackSockets {
    pub(super) v4: TcpListener,
    pub(super) v6: Option<TcpListener>,
    pub(super) mode: Ipv6Mode,
}

/// # Errors
///
/// Returns `Unavailable(LoopbackChanged)` when the probe succeeds or fails differently.
pub(super) fn check_ipv6_absent(
    binder: &mut dyn LoopbackBinder,
    startup_error: i32,
) -> Result<(), BridgeError> {
    match binder.probe_v6() {
        Err(BindError::Unavailable(code)) if code == startup_error => Ok(()),
        _ => Err(BridgeError::Unavailable(UnavailableCode::LoopbackChanged)),
    }
}

/// # Errors
///
/// Returns `Unavailable(PortUnavailable)` when IPv4 cannot be bound or IPv6 fails for any
/// reason other than absence, and `Unavailable(LoopbackChanged)` when the startup probe
/// disagrees with the startup failure.
pub(super) fn bind_loopback(
    binder: &mut dyn LoopbackBinder,
) -> Result<LoopbackSockets, BridgeError> {
    let port_unavailable = BridgeError::Unavailable(UnavailableCode::PortUnavailable);
    let v4 = binder.bind_v4().or(Err(port_unavailable))?;
    let v6_result = binder.bind_v6();
    match v6_result {
        Ok(v6) => Ok(LoopbackSockets {
            v4,
            v6: Some(v6),
            mode: Ipv6Mode::Dual,
        }),
        Err(BindError::Unavailable(startup_error)) => {
            check_ipv6_absent(binder, startup_error)?;
            Ok(LoopbackSockets {
                v4,
                v6: None,
                mode: Ipv6Mode::Absent { startup_error },
            })
        }
        Err(_) => Err(port_unavailable),
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug)]
pub struct StdBinder {
    port: u16,
}

#[cfg(feature = "test-support")]
impl StdBinder {
    #[must_use]
    pub const fn new(port: u16) -> Self {
        Self { port }
    }
}

#[cfg(feature = "test-support")]
fn classified(result: io::Result<TcpListener>) -> Result<TcpListener, BindError> {
    match result {
        Ok(listener) => Ok(listener),
        Err(error) => Err(classify_bind_error(&error)),
    }
}

#[cfg(feature = "test-support")]
impl LoopbackBinder for StdBinder {
    fn bind_v4(&mut self) -> Result<TcpListener, BindError> {
        classified(TcpListener::bind((Ipv4Addr::LOCALHOST, self.port)))
    }

    fn bind_v6(&mut self) -> Result<TcpListener, BindError> {
        classified(TcpListener::bind((Ipv6Addr::LOCALHOST, self.port)))
    }

    fn probe_v6(&mut self) -> Result<(), BindError> {
        classified(TcpListener::bind((Ipv6Addr::LOCALHOST, 0))).map(drop)
    }
}
