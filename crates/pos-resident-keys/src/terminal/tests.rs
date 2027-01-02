//! The terminal, on a pseudo-terminal, and the typing of a recovery key.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::thread;
use std::time::{Duration, Instant};

use pos_crypto::resident::keys::ResidentRecoveryPairV1;
use rustix::fs::{fcntl_setfl, OFlags};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, LocalModes};
use zeroize::Zeroizing;

use super::{typed_recovery_key, ResidentTerminalV1, ResidentTtyV1};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The two ends of a new pseudo-terminal.
fn pseudo_terminal() -> TestResult<(File, File)> {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlags::NOCTTY.bits().cast_signed())
        .open(std::ffi::OsStr::from_bytes(name.as_bytes()))?;
    Ok((File::from(master), slave))
}

/// Reads what the terminal shows until it ends with `end`. The master doesn't
/// block, so that a terminal that shows nothing fails the test.
fn until(master: &mut File, end: &str) -> io::Result<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut shown = Vec::new();
    let mut byte = [0];
    while !shown.ends_with(end.as_bytes()) {
        match master.read_exact(&mut byte) {
            Ok(()) => shown.push(byte[0]),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(String::from_utf8_lossy(&shown).into_owned())
}

/// Whether the terminal echoes and makes signals of what is typed, as it
/// does when a shell hands it over.
fn echoes(terminal: &File) -> TestResult<bool> {
    let modes = tcgetattr(terminal)?.local_modes;
    Ok(modes.contains(LocalModes::ECHO) && modes.contains(LocalModes::ISIG))
}

/// Has `typed` typed at a prompt; gives what was read and all that was shown.
fn read(typed: &[u8]) -> TestResult<(io::Result<String>, String)> {
    let (mut master, slave) = pseudo_terminal()?;
    assert!(echoes(&slave)?);
    fcntl_setfl(&master, OFlags::NONBLOCK)?;
    let mut terminal = ResidentTtyV1::new(slave.as_fd(), slave.as_fd()).ok_or("not a terminal")?;
    let typed = typed.to_vec();
    let operator = thread::spawn(move || -> io::Result<String> {
        let prompted = until(&mut master, "Key: ");
        // Typed even without a prompt, so that the reader isn't left waiting.
        master.write_all(&typed)?;
        Ok(prompted? + &until(&mut master, "END\r\n")?)
    });
    let line = terminal.read_hidden("Key: ").map(|line| line.to_string());
    assert!(echoes(&slave)?, "the echo is on again");
    terminal.show("END")?;
    let shown = operator.join().map_err(|_| "the operator failed")??;
    Ok((line, shown))
}

#[test]
fn a_line_is_read_without_being_echoed() -> TestResult {
    let (line, shown) = read(b"very secret 1\n")?;
    assert_eq!(line?, "very secret 1");
    assert!(shown.starts_with("Key: "), "{shown:?}");
    assert!(!shown.contains("secret"), "{shown:?}");
    Ok(())
}

#[test]
fn a_line_has_at_most_256_bytes() -> TestResult {
    let mut typed = vec![b'x'; 256];
    typed.push(b'\n');
    assert_eq!(read(&typed)?.0?, "x".repeat(256));
    typed.insert(0, b'x');
    let refused = read(&typed)?.0.err().ok_or("a long line was read")?;
    assert_eq!(refused.to_string(), "the line is too long");
    // No key has a byte above ASCII, so none is kept.
    assert_eq!(read("a\u{e9}b\n".as_bytes())?.0?, "a??b");
    Ok(())
}

#[test]
fn an_input_that_ends_is_an_error() -> TestResult {
    // Ctrl-D at the start of a line.
    let (line, _) = read(b"\x04")?;
    assert_eq!(
        line.err().map(|error| error.kind()),
        Some(io::ErrorKind::UnexpectedEof)
    );
    Ok(())
}

#[test]
fn ctrl_c_ends_the_line_and_leaves_the_echo_on() -> TestResult {
    // No line end follows, and `read` checks the terminal's modes after.
    let (line, _) = read(b"half\x03")?;
    assert_eq!(
        line.err().map(|error| error.kind()),
        Some(io::ErrorKind::Interrupted)
    );
    Ok(())
}

#[test]
fn an_output_that_cannot_be_written_is_an_error() -> TestResult {
    let (master, slave) = pseudo_terminal()?;
    let name = ptsname(&master, Vec::new())?;
    let read_only = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOCTTY.bits().cast_signed())
        .open(std::ffi::OsStr::from_bytes(name.as_bytes()))?;
    let mut terminal =
        ResidentTtyV1::new(slave.as_fd(), read_only.as_fd()).ok_or("not a terminal")?;
    assert!(terminal.show("text").is_err());
    assert!(terminal.read_hidden("Key: ").is_err());
    assert!(echoes(&slave)?);
    // A terminal whose other end is gone takes no settings.
    let mut hung = ResidentTtyV1::new(slave.as_fd(), slave.as_fd()).ok_or("not a terminal")?;
    drop(master);
    assert!(hung.read_hidden("Key: ").is_err());
    Ok(())
}

/// What is shown can't be sent to a file.
#[test]
fn input_and_output_both_have_to_be_terminals() -> TestResult {
    let (_master, slave) = pseudo_terminal()?;
    let directory = tempfile::tempdir()?;
    let file = File::create(directory.path().join("file"))?;
    assert!(ResidentTtyV1::new(file.as_fd(), slave.as_fd()).is_none());
    assert!(ResidentTtyV1::new(slave.as_fd(), file.as_fd()).is_none());
    Ok(())
}

/// A terminal that keeps what it shows and types the given lines, and then is
/// gone.
struct Script {
    shown: Vec<String>,
    typed: VecDeque<String>,
}

impl Script {
    fn new(typed: &[&str]) -> Self {
        Self {
            shown: Vec::new(),
            typed: typed.iter().map(ToString::to_string).collect(),
        }
    }
}

impl ResidentTerminalV1 for Script {
    fn show(&mut self, text: &str) -> io::Result<()> {
        self.shown.push(text.to_owned());
        Ok(())
    }

    fn read_hidden(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        self.shown.push(prompt.to_owned());
        self.typed
            .pop_front()
            .map(Zeroizing::new)
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }
}

#[test]
fn a_recovery_key_is_typed_at_most_three_times() -> TestResult {
    const TYPE_IT: &str = "Type the private recovery key (spaces don't matter): ";
    const AGAIN: &str = "That isn't it. Try again.";
    let wanted = ResidentRecoveryPairV1::generate()?;
    let other = ResidentRecoveryPairV1::generate()?;
    let spaced = format!(" {} ", wanted.private_text.replacen('1', "1 ", 1));
    let ask = |typed: &[&str]| {
        let mut terminal = Script::new(typed);
        let key = typed_recovery_key(&mut terminal, |key| {
            key.public_key().id() == wanted.public_key.id()
        });
        (key.map(|key| key.is_some()), terminal.shown)
    };

    let (found, shown) = ask(&["nonsense", &other.private_text, &spaced]);
    assert!(found?);
    assert_eq!(shown, [TYPE_IT, AGAIN, TYPE_IT, AGAIN, TYPE_IT]);

    let (found, shown) = ask(&["", "", "", &spaced]);
    assert!(!found?);
    assert_eq!(shown, [TYPE_IT, AGAIN, TYPE_IT, AGAIN, TYPE_IT]);

    let (found, _) = ask(&[]);
    assert_eq!(
        found.err().map(|error| error.kind()),
        Some(io::ErrorKind::UnexpectedEof)
    );
    Ok(())
}
