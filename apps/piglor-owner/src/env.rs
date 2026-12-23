//! The process environment a command runs in: terminals, standard streams, the
//! authenticator, the clock and the randomness, all injectable.

use std::io::{ErrorKind, Read, Write};

use pos_owner_bridge::encryptor_lock::state_dir::OwnerStateBase;
use pos_owner_bridge::{MonotonicClock, OwnerAuthenticatorPort, SecureRandom};
use zeroize::Zeroizing;

use crate::error::CliError;

/// A controlling terminal that can drop the input it has not delivered.
pub trait TerminalIo: Read + Write {
    /// Discard the input received but not read, so that it never reaches the
    /// shell that started the command. A failure is ignored.
    fn discard_input(&mut self);
}

/// Everything a command takes from the process around it.
pub trait Env {
    /// The authenticator client the ceremonies run through.
    type Port: OwnerAuthenticatorPort;
    /// The monotonic clock of the ceremonies.
    type Clock: MonotonicClock + Clone;
    /// The randomness of the enrollment and the bridge.
    type Random: SecureRandom;
    /// The controlling terminal, read and written directly, never through
    /// the standard streams.
    type Terminal: TerminalIo;

    /// Make the process refuse inspection and core dumps before any secret exists.
    ///
    /// # Errors
    /// Returns `HardeningFailed` when the kernel refuses.
    fn harden(&mut self) -> Result<(), CliError>;

    /// Whether standard input is a terminal.
    fn stdin_is_terminal(&self) -> bool;

    /// Whether standard output is a terminal.
    fn stdout_is_terminal(&self) -> bool;

    /// Read standard input until its end or until `limit` bytes were read.
    ///
    /// # Errors
    /// Returns `InputUnreadable` when the read fails.
    fn read_stdin(&mut self, limit: usize) -> Result<Zeroizing<Vec<u8>>, CliError>;

    /// Write `bytes` to standard output.
    ///
    /// # Errors
    /// Returns `OutputFailed` when the write fails.
    fn write_stdout(&mut self, bytes: &[u8]) -> Result<(), CliError>;

    /// Write `bytes` to standard error, ignoring a failure.
    fn write_stderr(&mut self, bytes: &[u8]);

    /// Where the owner state leaf `pigloros` is resolved from.
    ///
    /// # Errors
    /// Returns `StateDirectoryUnavailable` when no absolute directory resolves.
    fn state_base(&self) -> Result<OwnerStateBase, CliError>;

    /// Open the authenticator client.
    ///
    /// # Errors
    /// Returns `AuthenticatorUnavailable` when no device or terminal opens.
    fn authenticator(&mut self) -> Result<Self::Port, CliError>;

    /// The clock of one ceremony.
    fn clock(&self) -> Self::Clock;

    /// The randomness of one ceremony.
    fn random(&mut self) -> Self::Random;

    /// Require a controlling terminal, and keep it for every later
    /// [`Self::terminal`] and [`Self::authenticator`].
    ///
    /// # Errors
    /// Returns `InterfaceUnavailable` when no terminal opens or what opens is
    /// not a terminal.
    fn require_terminal(&mut self) -> Result<(), CliError>;

    /// Open the controlling terminal without making it this process's
    /// controlling terminal.
    ///
    /// # Errors
    /// Returns `InterfaceUnavailable` when no terminal opens.
    fn terminal(&mut self) -> Result<Self::Terminal, CliError>;
}

/// Read the plaintext input of a command: at most `max` bytes, never from a terminal.
///
/// At most `max + 1` bytes are read from standard input.
///
/// # Errors
/// Returns `StdinIsTerminal` for a terminal, `InputTooLarge` when the input
/// is longer than `max`, and `InputUnreadable` when the read fails.
pub fn read_input<E: Env>(env: &mut E, max: usize) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if env.stdin_is_terminal() {
        return Err(CliError::StdinIsTerminal);
    }
    env.read_stdin(max.saturating_add(1)).and_then(|bytes| {
        if bytes.len() > max {
            Err(CliError::InputTooLarge)
        } else {
            Ok(bytes)
        }
    })
}

/// Refuse a terminal standard output.
///
/// # Errors
/// Returns `StdoutIsTerminal` for a terminal.
pub fn require_redirected_stdout<E: Env>(env: &E) -> Result<(), CliError> {
    if env.stdout_is_terminal() {
        Err(CliError::StdoutIsTerminal)
    } else {
        Ok(())
    }
}

/// Write `bytes` to standard output, never to a terminal.
///
/// A write that fails midway can leave part of `bytes` on standard output;
/// the command then fails with `OutputFailed` and never reports success.
///
/// # Errors
/// Returns `StdoutIsTerminal` for a terminal and `OutputFailed` when the write fails.
pub fn write_output<E: Env>(env: &mut E, bytes: &[u8]) -> Result<(), CliError> {
    require_redirected_stdout(env).and_then(|()| env.write_stdout(bytes))
}

/// Read from `reader` until its end or until `limit` bytes were read.
///
/// The buffer is allocated once at `limit` bytes, so no freed copy of the
/// input is left behind, and it is wiped on every path.
///
/// # Errors
/// Returns `InputUnreadable` when the read fails.
pub fn read_bounded(mut reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut bytes = Zeroizing::new(vec![0_u8; limit]);
    let mut filled = 0;
    while let Some(room) = bytes.get_mut(filled..).filter(|room| !room.is_empty()) {
        match reader.read(room) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(CliError::InputUnreadable),
        }
    }
    bytes.truncate(filled);
    Ok(bytes)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test_support::SoftEnv;

    #[test]
    fn input_is_bounded_and_refused_from_a_terminal() {
        let mut env = SoftEnv::new();
        env.stdin = vec![7; 10];
        assert_eq!(read_input(&mut env, 10).as_deref(), Ok(&vec![7; 10]));
        assert_eq!(read_input(&mut env, 9).err(), Some(CliError::InputTooLarge));
        assert_eq!(env.last_stdin_limit, 10);
        env.stdin_terminal = true;
        assert_eq!(
            read_input(&mut env, 10).err(),
            Some(CliError::StdinIsTerminal)
        );
    }

    #[test]
    fn output_is_refused_to_a_terminal_and_failures_are_reported() {
        let mut env = SoftEnv::new();
        assert_eq!(write_output(&mut env, b"ab"), Ok(()));
        assert_eq!(env.stdout, b"ab");
        env.stdout_terminal = true;
        assert_eq!(
            write_output(&mut env, b"cd"),
            Err(CliError::StdoutIsTerminal)
        );
        assert_eq!(
            require_redirected_stdout(&env),
            Err(CliError::StdoutIsTerminal)
        );
        assert_eq!(env.stdout, b"ab");
    }

    struct Broken(bool);

    impl Read for Broken {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0 {
                buffer[..2].copy_from_slice(b"zz");
                return Ok(2);
            }
            self.0 = true;
            Err(std::io::Error::other("broken"))
        }
    }

    struct Interrupted(u8);

    impl Read for Interrupted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => Err(ErrorKind::Interrupted.into()),
                2 => {
                    buffer[..2].copy_from_slice(b"zz");
                    Ok(2)
                }
                _ => Ok(0),
            }
        }
    }

    #[test]
    fn a_bounded_read_stops_at_the_limit_and_reports_a_failing_reader() {
        assert_eq!(
            read_bounded(&b"abcdef"[..], 4).as_deref(),
            Ok(&b"abcd".to_vec())
        );
        assert_eq!(read_bounded(&b"ab"[..], 4).as_deref(), Ok(&b"ab".to_vec()));
        assert_eq!(read_bounded(&b""[..], 0).as_deref(), Ok(&Vec::new()));
        assert_eq!(
            read_bounded(Broken(false), 4).err(),
            Some(CliError::InputUnreadable)
        );
        let mut interrupted = Interrupted(0);
        assert_eq!(
            read_bounded(&mut interrupted, 4).as_deref(),
            Ok(&b"zz".to_vec())
        );
    }
}
