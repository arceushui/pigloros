use std::io::{self, Write};
use std::sync::atomic::Ordering;

use super::*;
use crate::command::Command;
use crate::test_support::{Installed, SoftEnv, TestResult};

const LONG: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

fn asked(fixture: &Installed, typed: Option<&[u8]>) -> (Result<(), CliError>, Vec<u8>) {
    let mut env = SoftEnv {
        terminal: typed.map(<[u8]>::to_vec),
        ..fixture.env()
    };
    let result = confirm_subject(&mut env, &fixture.request(Command::Rotate, None));
    let written = env
        .terminal_output
        .lock()
        .map(|output| output.clone())
        .unwrap_or_default();
    (result, written)
}

fn typed_id(fixture: &Installed) -> String {
    fixture.subject.inner().to_string()
}

#[test]
fn the_exact_upper_case_id_confirms_and_the_prompt_is_fixed() -> TestResult {
    let fixture = Installed::new()?;
    let line = format!("{}\n", typed_id(&fixture));
    let (result, written) = asked(&fixture, Some(line.as_bytes()));
    assert_eq!(result, Ok(()));
    assert_eq!(written, b"Type the subject ID to confirm: ");
    Ok(())
}

#[test]
fn every_other_line_is_a_mismatch() -> TestResult {
    let fixture = Installed::new()?;
    let id = typed_id(&fixture);
    let cases: Vec<Vec<u8>> = vec![
        format!("{}\n", id.to_lowercase()).into_bytes(),
        format!("{id} \n").into_bytes(),
        format!(" {id}\n").into_bytes(),
        format!("{id}\r\n").into_bytes(),
        format!("{id}x\n").into_bytes(),
        id.clone().into_bytes(),
        Vec::new(),
        b"\n".to_vec(),
        format!("{LONG}\n").into_bytes(),
        format!("{}{}\n", id, "A".repeat(39)).into_bytes(),
        vec![b'A'; 65],
    ];
    for typed in cases {
        let (result, _) = asked(&fixture, Some(&typed));
        assert_eq!(result, Err(CliError::ConfirmationMismatch), "{typed:?}");
    }
    Ok(())
}

#[test]
fn a_line_of_sixty_four_bytes_is_read_and_a_longer_one_is_not() {
    let fits = [vec![b'A'; MAX_LINE_BYTES], vec![10]].concat();
    assert_eq!(read_line(fits.as_slice()), Some(vec![b'A'; MAX_LINE_BYTES]));
    let long = [vec![b'A'; MAX_LINE_BYTES + 1], vec![10]].concat();
    assert_eq!(read_line(long.as_slice()), None);
}

#[test]
fn no_terminal_is_an_unavailable_interface() -> TestResult {
    let fixture = Installed::new()?;
    let (result, written) = asked(&fixture, None);
    assert_eq!(result, Err(CliError::InterfaceUnavailable));
    assert!(written.is_empty());
    Ok(())
}

struct Broken {
    fail_write: bool,
}

impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read"))
    }
}

impl TerminalIo for Broken {
    fn discard_input(&mut self) {}
}

impl Write for Broken {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.fail_write {
            Err(io::Error::other("write"))
        } else {
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_terminal_that_fails_to_write_is_unavailable_and_one_that_fails_to_read_is_a_mismatch() {
    assert_eq!(
        confirm_on(Broken { fail_write: true }, LONG),
        Err(CliError::InterfaceUnavailable)
    );
    assert_eq!(
        confirm_on(Broken { fail_write: false }, LONG),
        Err(CliError::ConfirmationMismatch)
    );
}

#[test]
fn a_fixed_subject_is_confirmed_by_its_literal_upper_case_text() -> TestResult {
    let fixture = Installed::new()?;
    let subject = pos_core::EntityId::from_ulid(ulid::Ulid::from_string(LONG)?);
    let request = Request {
        subject,
        ..fixture.request(Command::Rotate, None)
    };
    for (line, expected) in [
        (format!("{LONG}\n"), Ok(())),
        (
            format!("{}\n", LONG.to_lowercase()),
            Err(CliError::ConfirmationMismatch),
        ),
    ] {
        let mut env = SoftEnv {
            terminal: Some(line.into_bytes()),
            ..fixture.env()
        };
        assert_eq!(confirm_subject(&mut env, &request), expected);
    }
    Ok(())
}

#[test]
fn only_a_mismatch_discards_the_pending_input() -> TestResult {
    let fixture = Installed::new()?;
    let id = typed_id(&fixture);
    for (line, discarded) in [
        (format!("{id}\n"), false),
        (format!("{id}x\n"), true),
        ("A".repeat(100), true),
    ] {
        let mut env = SoftEnv {
            terminal: Some(line.into_bytes()),
            ..fixture.env()
        };
        confirm_subject(&mut env, &fixture.request(Command::Rotate, None)).ok();
        assert_eq!(env.terminal_discarded.load(Ordering::Relaxed), discarded);
    }
    Ok(())
}
