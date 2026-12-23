//! The real Linux environment: the process streams, the hidraw authenticator
//! on the controlling terminal, the OS randomness and the owner state directory.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pos_owner_bridge::encryptor_lock::state_dir::owner_state_dir;
use pos_owner_bridge::{OsRandom, SystemClock};
use pos_owner_ctap::hidraw::{DEV_DIR, SYSFS_HIDRAW};
use pos_owner_ctap::{harden_process, CtapAuthenticator, HidrawTransport, TtyPrompt};
use rustix::fs::{fcntl_setfl, OFlags};
use rustix::termios::{isatty, tcflush, QueueSelector};
use zeroize::Zeroizing;

use crate::env::{read_bounded, Env, TerminalIo};
use crate::error::CliError;

const TTY: &str = "/dev/tty";

/// The environment of the real process.
#[derive(Clone)]
pub struct LinuxEnv {
    sysfs: PathBuf,
    dev: PathBuf,
    tty: PathBuf,
    held_tty: Option<Arc<File>>,
    xdg_state_home: Option<OsString>,
    home: Option<OsString>,
}

impl LinuxEnv {
    /// The environment of this process: the system hidraw directories,
    /// `/dev/tty`, `XDG_STATE_HOME` and `HOME`.
    #[must_use]
    pub fn from_process() -> Self {
        Self::new(
            SYSFS_HIDRAW.into(),
            DEV_DIR.into(),
            TTY.into(),
            std::env::var_os("XDG_STATE_HOME"),
            std::env::var_os("HOME"),
        )
    }

    /// An environment over the given device directories, terminal and variables.
    #[must_use]
    pub const fn new(
        sysfs: PathBuf,
        dev: PathBuf,
        tty: PathBuf,
        xdg_state_home: Option<OsString>,
        home: Option<OsString>,
    ) -> Self {
        Self {
            sysfs,
            dev,
            tty,
            held_tty: None,
            xdg_state_home,
            home,
        }
    }

    fn open_tty(&self) -> io::Result<File> {
        File::options()
            .read(true)
            .write(true)
            .custom_flags(OFlags::NOCTTY.bits().cast_signed())
            .open(&self.tty)
    }

    /// A blocking handle on the terminal; a real terminal is opened only once.
    fn tty_handle(&mut self) -> io::Result<File> {
        let held = match self.held_tty.take() {
            Some(held) => held,
            None => Arc::new(self.open_tty()?),
        };
        let handle = held.try_clone();
        self.held_tty = Some(held).filter(|file| isatty(file));
        // The PIN prompt leaves the shared file description nonblocking.
        handle.inspect(|file| {
            fcntl_setfl(file, OFlags::empty()).ok();
        })
    }
}

impl TerminalIo for File {
    fn discard_input(&mut self) {
        tcflush(&*self, QueueSelector::IFlush).ok();
    }
}

impl Env for LinuxEnv {
    type Port = CtapAuthenticator<HidrawTransport, TtyPrompt, OsRandom>;
    type Clock = SystemClock;
    type Random = OsRandom;
    type Terminal = File;

    fn harden(&mut self) -> Result<(), CliError> {
        harden_process().or(Err(CliError::HardeningFailed))
    }

    fn stdin_is_terminal(&self) -> bool {
        isatty(io::stdin())
    }

    fn stdout_is_terminal(&self) -> bool {
        isatty(io::stdout())
    }

    fn read_stdin(&mut self, limit: usize) -> Result<Zeroizing<Vec<u8>>, CliError> {
        read_bounded(io::stdin().lock(), limit)
    }

    fn write_stdout(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(bytes)
            .and_then(|()| stdout.flush())
            .or(Err(CliError::OutputFailed))
    }

    fn write_stderr(&mut self, bytes: &[u8]) {
        io::stderr().lock().write_all(bytes).ok();
    }

    fn state_directory(&self) -> Result<PathBuf, CliError> {
        owner_state_dir(self.xdg_state_home.as_deref(), self.home.as_deref())
            .ok()
            .and_then(|leaf| leaf.parent().map(Path::to_path_buf))
            .ok_or(CliError::StateDirectoryUnavailable)
    }

    fn authenticator(&mut self) -> Result<Self::Port, CliError> {
        let transport = HidrawTransport::open_in(&self.sysfs, &self.dev)
            .or(Err(CliError::AuthenticatorUnavailable))?;
        let prompt = self
            .tty_handle()
            .or(Err(CliError::AuthenticatorUnavailable))
            .and_then(|file| {
                TtyPrompt::new(OwnedFd::from(file)).or(Err(CliError::AuthenticatorUnavailable))
            })?;
        Ok(CtapAuthenticator::new(transport, prompt, OsRandom))
    }

    fn clock(&self) -> Self::Clock {
        SystemClock
    }

    fn random(&mut self) -> Self::Random {
        OsRandom
    }

    fn require_terminal(&mut self) -> Result<(), CliError> {
        self.tty_handle()
            .ok()
            .filter(|file| isatty(file))
            .map(drop)
            .ok_or(CliError::InterfaceUnavailable)
    }

    fn terminal(&mut self) -> Result<Self::Terminal, CliError> {
        self.tty_handle().or(Err(CliError::InterfaceUnavailable))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
