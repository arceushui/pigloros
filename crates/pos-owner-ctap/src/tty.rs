use std::os::fd::OwnedFd;
use std::time::Instant;

use pos_owner_bridge::{BridgeError, LifecycleCode, MonotonicClock, UnavailableCode};
use rustix::fs::{fcntl_setfl, OFlags};
use rustix::io::{read, write};
use rustix::termios::{tcgetattr, tcsetattr, InputModes, LocalModes, OptionalActions, Termios};
use zeroize::Zeroizing;

use crate::fdwait::{wait_readable, Wait};
use crate::prompt::{Notice, PinBuffer, PinPrompt};

const CLIENT_FAILED: BridgeError = BridgeError::Lifecycle(LifecycleCode::ClientFailed);
const TIMEOUT: BridgeError = BridgeError::Lifecycle(LifecycleCode::InteractionTimeout);
const NO_TERMINAL: BridgeError = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);

const CANCEL: u8 = 0x03;

const QUIET_LOCAL: LocalModes = LocalModes::ECHO
    .union(LocalModes::ISIG)
    .union(LocalModes::IEXTEN);

struct Restore<'a> {
    fd: &'a OwnedFd,
    saved: Termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        tcsetattr(self.fd, OptionalActions::Flush, &self.saved).ok();
    }
}

pub struct TtyPrompt {
    fd: OwnedFd,
}

impl TtyPrompt {
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` when `fd` is not a terminal.
    pub fn new(fd: OwnedFd) -> Result<Self, BridgeError> {
        tcgetattr(&fd).or(Err(NO_TERMINAL))?;
        fcntl_setfl(&fd, OFlags::NONBLOCK).ok();
        Ok(Self { fd })
    }

    fn show(&self, mut text: &[u8]) {
        while !text.is_empty() {
            match write(&self.fd, text) {
                Ok(written) => text = text.get(written..).unwrap_or_default(),
                Err(_) => return,
            }
        }
    }

    fn collect(
        &self,
        pin: &mut PinBuffer,
        deadline: Instant,
        clock: &dyn MonotonicClock,
    ) -> Result<(), BridgeError> {
        let mut byte = Zeroizing::new([0_u8; 1]);
        loop {
            let remaining = deadline.saturating_duration_since(clock.now());
            if remaining.is_zero() {
                return Err(TIMEOUT);
            }
            // The poll is bounded by the time left, so an idle wait is the deadline itself.
            match wait_readable(&self.fd, remaining) {
                Wait::Idle => return Err(TIMEOUT),
                Wait::Gone => return Err(CLIENT_FAILED),
                Wait::Readable => match read(&self.fd, &mut byte[..]) {
                    Ok(1) => match byte[0] {
                        b'\n' | b'\r' => return Ok(()),
                        CANCEL => return Err(CLIENT_FAILED),
                        other => {
                            if !pin.push(other) {
                                return Err(CLIENT_FAILED);
                            }
                        }
                    },
                    _ => return Err(CLIENT_FAILED),
                },
            }
        }
    }
}

impl PinPrompt for TtyPrompt {
    fn read_pin(
        &mut self,
        retries: u64,
        pin: &mut PinBuffer,
        deadline: Instant,
        clock: &dyn MonotonicClock,
    ) -> Result<(), BridgeError> {
        let saved = tcgetattr(&self.fd)
            .and_then(|saved| {
                let mut quiet = saved.clone();
                quiet.local_modes.remove(QUIET_LOCAL);
                quiet.input_modes.remove(InputModes::IXON);
                tcsetattr(&self.fd, OptionalActions::Flush, &quiet).map(|()| saved)
            })
            .or(Err(CLIENT_FAILED))?;
        let restore = Restore {
            fd: &self.fd,
            saved,
        };
        self.show(format!("Security key PIN ({retries} attempts left): ").as_bytes());
        let result = self.collect(pin, deadline, clock);
        self.show(b"\n");
        drop(restore);
        result
    }

    fn notice(&mut self, notice: Notice) {
        let text = match notice {
            Notice::Touch => "Touch your security key.\n".to_owned(),
            Notice::UserVerification { retries } => {
                format!("Verify on your security key ({retries} attempts left).\n")
            }
            Notice::PinBlocked => {
                "The security key PIN is blocked: reset the key or power-cycle it.\n".to_owned()
            }
        };
        self.show(text.as_bytes());
    }
}
