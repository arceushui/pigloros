//! The typed confirmation of the destructive owner commands.

use std::io::Read;

use crate::command::Request;
use crate::env::{Env, TerminalIo};
use crate::error::CliError;

const PROMPT: &[u8] = b"Type the subject ID to confirm: ";

/// The longest line, without its newline, that confirms.
const MAX_LINE_BYTES: usize = 64;

/// Ask on the terminal for the subject ID and accept only its canonical
/// upper-case text.
///
/// There is one attempt. The terminal is opened directly, so standard input
/// and output are never used.
///
/// # Errors
/// Returns `InterfaceUnavailable` when the terminal does not open or take the
/// prompt, and `ConfirmationMismatch` for every line but the exact ID: a
/// different case, a trailing space or carriage return, a line of more than 64
/// bytes, an end of input before the newline or a failed read. Input still
/// queued on the terminal is then discarded.
pub fn confirm_subject<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    let terminal = env.terminal()?;
    confirm_on(terminal, &request.subject.inner().to_string())
}

fn confirm_on(mut terminal: impl TerminalIo, expected: &str) -> Result<(), CliError> {
    terminal
        .write_all(PROMPT)
        .and_then(|()| terminal.flush())
        .or(Err(CliError::InterfaceUnavailable))?;
    match read_line(&mut terminal) {
        Some(line) if line == expected.as_bytes() => Ok(()),
        _ => {
            terminal.discard_input();
            Err(CliError::ConfirmationMismatch)
        }
    }
}

/// The bytes before the first newline, read one at a time so that nothing
/// after the line is consumed; `None` unless the newline is within the limit.
fn read_line(mut reader: impl Read) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    for _ in 0..=MAX_LINE_BYTES {
        reader.read_exact(&mut byte).ok()?;
        match byte[0] {
            b'\n' => return Some(line),
            other => line.push(other),
        }
    }
    None
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
