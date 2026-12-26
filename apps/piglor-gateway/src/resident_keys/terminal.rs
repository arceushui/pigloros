//! The terminal that a private recovery key is shown on and typed at.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};

use rustix::termios::{isatty, tcgetattr, tcsetattr, LocalModes, OptionalActions, Termios};
use zeroize::Zeroizing;

/// The longest line that is read; a private recovery key has 70 characters.
const TYPED_LIMIT: usize = 256;

/// Shows text to the operator and reads what they type without echo.
pub trait ResidentTerminalV1 {
    /// Shows `text` and a line end.
    ///
    /// # Errors
    /// Returns the error of the terminal.
    fn show(&mut self, text: &str) -> io::Result<()>;

    /// Turns the echo off, shows `prompt` and reads one line.
    ///
    /// # Errors
    /// Returns the error of the terminal, one for an input that ends and one
    /// for a line above 256 bytes.
    fn read_hidden(&mut self, prompt: &str) -> io::Result<Zeroizing<String>>;
}

/// A terminal of the process.
#[derive(Debug)]
pub struct ResidentTtyV1 {
    input: File,
    output: File,
}

impl ResidentTtyV1 {
    /// The terminal on `input` and `output`, if both are terminals, so that
    /// nothing that is shown can go to a file or a pipe.
    #[must_use]
    pub fn new(input: BorrowedFd<'_>, output: BorrowedFd<'_>) -> Option<Self> {
        if !(isatty(input) && isatty(output)) {
            return None;
        }
        Some(Self {
            input: File::from(input.try_clone_to_owned().ok()?),
            output: File::from(output.try_clone_to_owned().ok()?),
        })
    }

    fn write(&self, text: &str) -> io::Result<()> {
        (&self.output).write_all(text.as_bytes())
    }
}

/// The echo of a terminal, off until this is dropped.
struct EchoOff<'a> {
    terminal: &'a File,
    before: Termios,
}

impl<'a> EchoOff<'a> {
    fn new(terminal: &'a File) -> io::Result<Self> {
        let before = tcgetattr(terminal.as_fd())?;
        let mut quiet = before.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        // What was typed ahead was echoed, so it is thrown away.
        tcsetattr(terminal.as_fd(), OptionalActions::Flush, &quiet)?;
        Ok(Self { terminal, before })
    }
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        // A terminal that is gone has no echo to turn on again.
        tcsetattr(self.terminal.as_fd(), OptionalActions::Now, &self.before).ok();
    }
}

impl ResidentTerminalV1 for ResidentTtyV1 {
    fn show(&mut self, text: &str) -> io::Result<()> {
        // Two writes, so that no copy of a secret is made to add the line end.
        self.write(text).and_then(|()| self.write("\n"))
    }

    fn read_hidden(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        let _echo_off = EchoOff::new(&self.input)?;
        self.write(prompt)?;
        // The capacity is never exceeded, so no copy is left behind.
        let mut typed = Zeroizing::new(String::with_capacity(TYPED_LIMIT));
        let mut byte = Zeroizing::new([0_u8; 1]);
        let mut fits = true;
        loop {
            (&self.input).read_exact(byte.as_mut_slice())?;
            if byte[0] == b'\n' {
                break;
            }
            if typed.len() < TYPED_LIMIT {
                typed.push(if byte[0].is_ascii() {
                    char::from(byte[0])
                } else {
                    '?'
                });
            } else {
                fits = false;
            }
        }
        self.write("\n")?;
        fits.then_some(typed)
            .ok_or_else(|| io::Error::other("the line is too long"))
    }
}
