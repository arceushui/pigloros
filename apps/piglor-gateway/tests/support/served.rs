//! The built Gateway as a child process, with every wait on it bounded.
//!
//! Its standard error is read on a thread, so a test that waits for a line the
//! Gateway never prints fails after [`WAIT`] instead of blocking on the pipe.

use std::io::{self, BufRead as _, BufReader};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// The longest wait for the Gateway to listen, and for it to end.
const WAIT: Duration = Duration::from_mins(1);

/// A spawned Gateway, killed if a failing test leaves it running.
pub struct Served {
    /// The Gateway process.
    pub child: Child,
    /// The standard error read so far.
    pub printed: Vec<u8>,
    lines: Receiver<io::Result<Vec<u8>>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

impl Served {
    /// Spawn `command` and read its standard error.
    ///
    /// # Errors
    /// When the process does not start.
    pub fn spawn(command: &mut Command) -> Result<Self, Box<dyn std::error::Error>> {
        let mut child = command.stderr(Stdio::piped()).spawn()?;
        let stderr = child.stderr.take();
        let (sender, lines) = mpsc::channel();
        let served = Self {
            child,
            printed: Vec::new(),
            lines,
        };
        let stderr = BufReader::new(stderr.ok_or("no standard error")?);
        std::thread::spawn(move || {
            for line in stderr.split(b'\n') {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(served)
    }

    /// Read one more line into `printed`; `false` once standard error closed.
    fn read_line(&mut self, deadline: Instant) -> Result<bool, Box<dyn std::error::Error>> {
        let left = deadline.saturating_duration_since(Instant::now());
        match self.lines.recv_timeout(left) {
            Ok(line) => {
                self.printed.extend(line?);
                self.printed.push(b'\n');
                Ok(true)
            }
            Err(RecvTimeoutError::Disconnected) => Ok(false),
            Err(error @ RecvTimeoutError::Timeout) => {
                let printed = String::from_utf8_lossy(&self.printed);
                Err(format!("waited too long for the Gateway ({error}): {printed}").into())
            }
        }
    }

    /// Wait for the Gateway to announce its listener and give the address, or
    /// `None` when it closes standard error without listening.
    ///
    /// # Errors
    /// When it neither listens nor ends within [`WAIT`].
    pub fn listening(&mut self) -> Result<Option<String>, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + WAIT;
        loop {
            let from = self.printed.len();
            if !self.read_line(deadline)? {
                return Ok(None);
            }
            let line = String::from_utf8_lossy(&self.printed[from..]);
            if let Some((_, address)) = line.split_once("listening on http://") {
                return Ok(Some(address.trim().to_owned()));
            }
        }
    }

    /// Read the rest of standard error and give the status the Gateway ended
    /// with.
    ///
    /// # Errors
    /// When it does not end within [`WAIT`].
    pub fn exit(&mut self) -> Result<ExitStatus, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + WAIT;
        while self.read_line(deadline)? {}
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err("waited too long for the Gateway to end".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
