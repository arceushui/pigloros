//! The terminal that a private recovery key is shown on and typed at, for the
//! commands of both holders.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd};

use pos_crypto::resident::keys::ResidentRecoveryKeyV1;
use rustix::termios::{
    isatty, tcgetattr, tcsetattr, LocalModes, OptionalActions, SpecialCodeIndex, Termios,
};
use zeroize::Zeroizing;

/// The longest line that is read; a private recovery key has 70 characters.
const TYPED_LIMIT: usize = 256;

/// The byte that Ctrl-C types.
const INTERRUPT: u8 = 3;

/// How often a private recovery key may be typed.
const ATTEMPTS: usize = 3;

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
    /// Returns the error of the terminal, one for an input that ends, one of
    /// the kind `Interrupted` for Ctrl-C and one for a line above 256 bytes.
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
        let terminals = isatty(input) && isatty(output);
        input
            .try_clone_to_owned()
            .ok()
            .zip(output.try_clone_to_owned().ok())
            .filter(|_| terminals)
            .map(|(input, output)| Self {
                input: File::from(input),
                output: File::from(output),
            })
    }

    fn write(&self, text: &str) -> io::Result<()> {
        (&self.output).write_all(text.as_bytes())
    }

    /// The line that is typed, up to its end.
    fn typed(&self) -> io::Result<Zeroizing<String>> {
        // The capacity is never exceeded, so no copy is left behind.
        let mut typed = Zeroizing::new(String::with_capacity(TYPED_LIMIT));
        let mut byte = Zeroizing::new([0_u8; 1]);
        let mut fits = true;
        loop {
            (&self.input).read_exact(byte.as_mut_slice())?;
            match byte[0] {
                b'\n' => break,
                INTERRUPT => return Err(io::ErrorKind::Interrupted.into()),
                other if typed.len() < TYPED_LIMIT => typed.push(if other.is_ascii() {
                    char::from(other)
                } else {
                    '?'
                }),
                _ => fits = false,
            }
        }
        fits.then_some(typed)
            .ok_or_else(|| io::Error::other("the line is too long"))
    }
}

/// The echo of a terminal, off until this is dropped.
struct EchoOff<'a> {
    terminal: &'a File,
    before: Termios,
}

impl<'a> EchoOff<'a> {
    fn new(terminal: &'a File) -> io::Result<Self> {
        tcgetattr(terminal.as_fd())
            .and_then(|before| {
                let mut quiet = before.clone();
                quiet.local_modes.remove(LocalModes::ECHO);
                // A signal would end the process with the echo off. Ctrl-C
                // is a byte instead, which also ends the line.
                quiet.local_modes.remove(LocalModes::ISIG);
                quiet.special_codes[SpecialCodeIndex::VEOL] = INTERRUPT;
                // What was typed ahead was echoed, so it is thrown away.
                tcsetattr(terminal.as_fd(), OptionalActions::Flush, &quiet)
                    .map(|()| Self { terminal, before })
            })
            .map_err(io::Error::from)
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
        EchoOff::new(&self.input).and_then(|_echo_off| {
            self.write(prompt).and_then(|()| {
                let typed = self.typed();
                self.write("\n").and(typed)
            })
        })
    }
}

/// Reads private recovery keys until one passes `accept`, at most three times.
///
/// # Errors
/// Returns the error of the terminal.
pub fn typed_recovery_key(
    terminal: &mut dyn ResidentTerminalV1,
    accept: impl Fn(&ResidentRecoveryKeyV1) -> bool,
) -> io::Result<Option<ResidentRecoveryKeyV1>> {
    for attempt in 1..=ATTEMPTS {
        let typed =
            terminal.read_hidden("Type the private recovery key (spaces don't matter): ")?;
        let mut text = Zeroizing::new(String::with_capacity(typed.len()));
        text.extend(typed.chars().filter(|character| !character.is_whitespace()));
        let key = ResidentRecoveryKeyV1::from_text(&text)
            .ok()
            .filter(|key| accept(key));
        if key.is_some() {
            return Ok(key);
        }
        if attempt < ATTEMPTS {
            terminal.show("That isn't it. Try again.")?;
        }
    }
    Ok(None)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
