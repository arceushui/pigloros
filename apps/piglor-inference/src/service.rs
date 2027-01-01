//! The running service: it serves one connection at a time, and remembers
//! between them what a connection leaves behind.

mod connection;

use std::fs;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::thread;
use std::time::Duration;

use pos_resident_keys::{ResidentKeyConfigV1, ResidentKeyErrorV1, ResidentStatusV1};
use zeroize::Zeroizing;

use crate::command::key_config;
use crate::end::ConnectionEndV1;
use crate::jobs::PlaceJobsV1;
use crate::socket::{peer_is, read_request};
use crate::status::{status_text, write_status_file, StandingV1};
use connection::{ConnectionV1, EventV1};

/// How long a start tries a key file whose lock another process holds.
const LOCK_LIMIT: Duration = Duration::from_secs(10);

/// What the service is told.
pub(crate) struct SettingsV1 {
    pub(crate) state_directory: PathBuf,
    /// The Gateway's state directory, whose file system the second place may
    /// not share.
    pub(crate) gateway_state_directory: PathBuf,
    pub(crate) second_place: Option<PathBuf>,
    pub(crate) status_file: PathBuf,
    pub(crate) gateway_uid: u32,
    /// None if the unit has no credential, as on a host without a key file.
    pub(crate) file_key: Option<Zeroizing<[u8; 32]>>,
    pub(crate) log: Box<dyn Write + Send>,
}

/// The service, with no key file open between two connections.
pub(crate) struct ServiceV1 {
    settings: SettingsV1,
    jobs: PlaceJobsV1,
    lock_limit: Duration,
    standing: StandingV1,
}

impl ServiceV1 {
    pub(crate) fn new(settings: SettingsV1) -> Self {
        Self {
            settings,
            jobs: PlaceJobsV1::default(),
            lock_limit: LOCK_LIMIT,
            standing: StandingV1::default(),
        }
    }

    /// Serves one connection after the other, until the socket fails.
    pub(crate) fn serve(&mut self, listener: &UnixListener) -> io::Error {
        self.write_status(None);
        loop {
            let accepted = listener.accept();
            match accepted {
                Ok((stream, _)) => self.connected(&stream),
                Err(error) => return error,
            }
        }
    }

    fn connected(&mut self, stream: &UnixStream) {
        let end = if peer_is(stream, self.settings.gateway_uid) {
            self.converse(stream)
        } else {
            ConnectionEndV1::WrongPeer
        };
        self.ended(end);
    }

    /// Answers the Gateway until the connection ends. The questions are read
    /// on a thread of their own, so that an end is noticed at once, whatever
    /// else is waited for.
    fn converse(&mut self, stream: &UnixStream) -> ConnectionEndV1 {
        let (events, received) = sync_channel(1);
        let heard = events.clone();
        thread::scope(|scope| {
            scope.spawn(move || listen(stream, &heard));
            // The key file is closed when this returns.
            let end = ConnectionV1::new(self, stream, events).run(&received);
            drop(received);
            stream.shutdown(Shutdown::Both).ok();
            end
        })
    }

    /// Remembers why a connection ended, unless the Gateway just closed it.
    fn ended(&mut self, end: ConnectionEndV1) {
        let kept = match end {
            ConnectionEndV1::Closed => None,
            ConnectionEndV1::Refused(_) => Some(&mut self.standing.refusal),
            _ => Some(&mut self.standing.trouble),
        };
        if let Some(kept) = kept {
            *kept = Some(end);
            writeln!(self.settings.log, "piglor-inference: {end}").ok();
        }
        self.write_status(None);
    }

    /// Forgets what came before a start that is finished. `record` is what
    /// that start had to say.
    fn start_finished(&mut self, record: Option<ResidentKeyErrorV1>) {
        self.standing = StandingV1 {
            refusal: None,
            trouble: record.map(ConnectionEndV1::KeyFile),
        };
    }

    /// Takes the status file away before a change that can make a deletion
    /// that it calls final not final.
    fn remove_status(&self) {
        fs::remove_file(&self.settings.status_file).ok();
    }

    /// Writes the status file. A write that fails leaves none, and is made
    /// again at the next change.
    fn write_status(&self, keys: Option<&ResidentStatusV1>) {
        let text = status_text(self.standing, keys);
        if write_status_file(&self.settings.status_file, &text).is_err() {
            self.remove_status();
        }
    }

    fn config(&self) -> ResidentKeyConfigV1 {
        key_config(
            &self.settings.state_directory,
            &self.settings.gateway_state_directory,
            self.settings.second_place.as_deref(),
        )
    }
}

/// Passes on each question, and then why there are no more, which ends the
/// connection and with it this loop.
fn listen(stream: &UnixStream, events: &SyncSender<EventV1>) {
    while events.send(EventV1::Heard(read_request(stream))).is_ok() {}
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
