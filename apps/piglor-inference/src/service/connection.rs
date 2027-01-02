//! One connection with the Gateway, which has at most one start. The key file
//! is open from that start until the connection ends.

use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, SyncSender};
use std::time::{Duration, Instant};

use pos_core::{ResidentHolderV1, ResidentRoleV1, WallTime};
use pos_crypto::resident::channel::{
    ResidentChannelAnswerV1, ResidentChannelFilePlanV1, ResidentChannelRequestV1,
};
use pos_resident_keys::{
    ResidentCopiedV1, ResidentKeyErrorV1, ResidentKeyHolder, ResidentLookJobV1, ResidentLookV1,
    ResidentPlaceAnswerV1,
};

use super::ServiceV1;
use crate::end::ConnectionEndV1;
use crate::socket::write_answer;
use crate::wire;

/// The pause between two tries of a held lock.
const LOCK_PAUSE: Duration = Duration::from_millis(100);
/// How long to wait at once for what comes next when nothing is due.
const QUIET: Duration = Duration::from_secs(1);

type Result<T> = std::result::Result<T, ConnectionEndV1>;

/// What a connection waits for.
pub(super) enum EventV1 {
    /// A question, or why there are no more.
    Heard(Result<ResidentChannelRequestV1>),
    Looked(ResidentLookV1),
    Copied(ResidentCopiedV1),
}

/// What a start that isn't answered yet waits for, and until when.
#[derive(Clone, Copy)]
enum WaitingV1 {
    Lock(Instant),
    Look(Instant),
}

pub(super) struct ConnectionV1<'a> {
    service: &'a mut ServiceV1,
    stream: &'a UnixStream,
    events: SyncSender<EventV1>,
    holder: Option<ResidentKeyHolder>,
    waiting: Option<WaitingV1>,
    /// Whether the start is finished.
    started: bool,
    /// Whether the last new keys didn't fit the key file.
    full: bool,
}

impl<'a> ConnectionV1<'a> {
    pub(super) const fn new(
        service: &'a mut ServiceV1,
        stream: &'a UnixStream,
        events: SyncSender<EventV1>,
    ) -> Self {
        Self {
            service,
            stream,
            events,
            holder: None,
            waiting: None,
            started: false,
            full: false,
        }
    }

    /// Goes on until the connection ends, which also ends every reservation.
    pub(super) fn run(mut self, received: &Receiver<EventV1>) -> ConnectionEndV1 {
        loop {
            if let Err(end) = self.step(received) {
                return end;
            }
        }
    }

    pub(super) fn step(&mut self, received: &Receiver<EventV1>) -> Result<()> {
        let limit = match self.waiting {
            Some(WaitingV1::Lock(_)) => LOCK_PAUSE,
            Some(WaitingV1::Look(until)) => until.saturating_duration_since(Instant::now()),
            None => QUIET,
        };
        match received.recv_timeout(limit) {
            Ok(EventV1::Heard(request)) => request.and_then(|request| self.heard(request)),
            Ok(EventV1::Looked(look)) => self.looked(&look),
            Ok(EventV1::Copied(copied)) => {
                self.copied(&copied);
                Ok(())
            }
            Err(_) => self.waited(),
        }
    }

    /// Nothing came in time.
    fn waited(&mut self) -> Result<()> {
        match self.waiting.take() {
            Some(WaitingV1::Lock(until)) => self.open(until),
            Some(WaitingV1::Look(_)) => self.say_file(Some(ResidentPlaceAnswerV1::Away)),
            None => Ok(()),
        }
    }

    fn heard(&mut self, request: ResidentChannelRequestV1) -> Result<()> {
        // A question is asked only once the one before it is answered.
        if self.waiting.is_some() {
            return Err(ConnectionEndV1::OutOfTurn);
        }
        match request {
            ResidentChannelRequestV1::Hello => self.say(&ResidentChannelAnswerV1::Hello {
                holder: ResidentHolderV1::Inference,
            }),
            ResidentChannelRequestV1::Refused(refusal) => Err(ConnectionEndV1::Refused(refusal)),
            ResidentChannelRequestV1::Start if !self.started => {
                // What is open of an earlier start holds the lock.
                self.holder = None;
                self.open(Instant::now() + self.service.lock_limit)
            }
            request => self.ask_holder(request),
        }
    }

    fn say(&self, answer: &ResidentChannelAnswerV1) -> Result<()> {
        write_answer(self.stream, answer)
    }

    /// Opens the key file anew, or waits while another process holds its lock.
    fn open(&mut self, until: Instant) -> Result<()> {
        let config = self.service.config();
        if !config.key_file_there() {
            return self.say(&ResidentChannelAnswerV1::Missing);
        }
        let file_key = self.service.settings.file_key.clone();
        let file_key = file_key.ok_or(ConnectionEndV1::NoCredential)?;
        match ResidentKeyHolder::open(config, file_key) {
            Ok(holder) => self.opened(holder),
            Err(ResidentKeyErrorV1::Busy)
                if !until.saturating_duration_since(Instant::now()).is_zero() =>
            {
                self.waiting = Some(WaitingV1::Lock(until));
                Ok(())
            }
            // A held lock doesn't make the file unreadable.
            Err(error @ ResidentKeyErrorV1::Busy) => Err(error.into()),
            Err(_) => self.say(&ResidentChannelAnswerV1::Unreadable),
        }
    }

    /// Looks at the second place before the start is answered, unless there is
    /// no backup or an earlier job is still out there.
    fn opened(&mut self, mut holder: ResidentKeyHolder) -> Result<()> {
        // A holder that was just opened refuses a look only without a backup.
        let job = holder.begin_look(WallTime::now()).ok();
        self.holder = Some(holder);
        match job {
            None => self.say_file(None),
            Some(_) if self.service.jobs.is_out() => {
                self.say_file(Some(ResidentPlaceAnswerV1::Away))
            }
            Some(job) => {
                let limit = self.service.jobs.start_limit;
                self.waiting = Some(WaitingV1::Look(Instant::now() + limit));
                self.send_look(job);
                Ok(())
            }
        }
    }

    /// Answers a start with what the open key file says.
    fn say_file(&self, second_place: Option<ResidentPlaceAnswerV1>) -> Result<()> {
        self.holder.as_ref().map_or(Ok(()), |holder| {
            self.say(&ResidentChannelAnswerV1::Read {
                file: wire::file(holder.facts()),
                second_place: second_place.map(wire::place),
            })
        })
    }

    fn send_look(&mut self, job: ResidentLookJobV1) {
        self.send_off(move || job.run(), EventV1::Looked);
    }

    fn send_off<T: 'static>(
        &mut self,
        job: impl FnOnce() -> T + Send + 'static,
        event: fn(T) -> EventV1,
    ) {
        let events = self.events.clone();
        self.service.jobs.send_off(job, move |answer| {
            // Nobody waits for the answer once its connection has ended.
            events.send(event(answer)).ok();
        });
    }

    /// Takes a look: for the start that waits for it, or else for a copy. One
    /// that came too late for its start is still noted.
    fn looked(&mut self, look: &ResidentLookV1) -> Result<()> {
        let now = WallTime::now();
        if matches!(self.waiting, Some(WaitingV1::Look(_))) {
            self.waiting = None;
            if let Some(holder) = self.holder.as_mut() {
                holder.take_look(look).ok();
            }
            return self.say_file(Some(look.answer()));
        }
        // A look can find a copy that isn't ours, which holds back what was
        // final.
        if self.started {
            self.service.remove_status();
        }
        // Before the start is finished this notes the look and gives no job.
        let job = self
            .holder
            .as_mut()
            .and_then(|holder| holder.prepare_copy(look, now).ok())
            .flatten();
        self.show_status();
        if let Some(job) = job {
            self.send_off(move || job.run(), EventV1::Copied);
        }
        Ok(())
    }

    /// Confirms a copy. What the store has to note of it goes out with the
    /// next state, and a copy that failed is tried again after a pause.
    fn copied(&mut self, copied: &ResidentCopiedV1) {
        if let Some(holder) = self.holder.as_mut() {
            holder.confirm(copied, WallTime::now()).ok();
        }
        self.show_status();
    }

    /// Writes the status file anew while a start is finished.
    fn show_status(&self) {
        if let Some(holder) = self.holder.as_ref().filter(|_| self.started) {
            self.service.write_status(Some(&holder.status()));
        }
    }

    /// Answers what needs the open key file, and looks after it once the start
    /// is finished.
    fn ask_holder(&mut self, request: ResidentChannelRequestV1) -> Result<()> {
        let holder = self.holder.as_mut().ok_or(ConnectionEndV1::OutOfTurn)?;
        let answer = match request {
            request @ ResidentChannelRequestV1::Destroy { .. } if self.started => {
                self.service.remove_status();
                use_keys(holder, request, self.full)?
            }
            request if self.started => use_keys(holder, request, self.full)?,
            ResidentChannelRequestV1::Begin(plan) => begin(holder, plan)?,
            ResidentChannelRequestV1::Finish => {
                let done = holder.finish_start()?;
                self.started = true;
                self.service.start_finished(done.record);
                ResidentChannelAnswerV1::Finished {
                    note: holder.store_note().file,
                }
            }
            _ => return Err(ConnectionEndV1::OutOfTurn),
        };
        write_answer(self.stream, &answer)?;
        if self.started {
            self.full = make_keys(holder)?;
            let look = due_look(holder, self.service.jobs.is_out());
            self.service.write_status(Some(&holder.status()));
            if let Some(job) = look {
                self.send_look(job);
            }
        }
        Ok(())
    }
}

/// Writes the file part of the plan.
fn begin(
    holder: &mut ResidentKeyHolder,
    plan: ResidentChannelFilePlanV1,
) -> Result<ResidentChannelAnswerV1> {
    match holder.begin_file_start(&wire::file_plan(plan), WallTime::now()) {
        Ok(left) => Ok(ResidentChannelAnswerV1::Begun { left: left.entries }),
        Err(ResidentKeyErrorV1::StalePlan) => Ok(ResidentChannelAnswerV1::Stale),
        Err(error) => Err(error.into()),
    }
}

/// Answers what is asked once the start is finished.
pub(super) fn use_keys(
    holder: &mut ResidentKeyHolder,
    request: ResidentChannelRequestV1,
    full: bool,
) -> Result<ResidentChannelAnswerV1> {
    let now = WallTime::now();
    match request {
        ResidentChannelRequestV1::Sync { noted } => {
            // What fails here is tried again at the next one.
            holder.drop_due_entries(now, noted).ok();
            Ok(ResidentChannelAnswerV1::State(wire::state(
                holder, noted, full,
            )))
        }
        ResidentChannelRequestV1::Reserve { kept_out_of_copy } => {
            // A key that can't be made now counts as none left.
            let key_id = if kept_out_of_copy {
                holder.make_kept_out_key(ResidentRoleV1::Provenance).ok()
            } else {
                holder.take_ready(ResidentRoleV1::Provenance).ok().flatten()
            };
            Ok(ResidentChannelAnswerV1::Reserved { key_id })
        }
        ResidentChannelRequestV1::HandOut { key_id } => match holder.mark_handed_out(key_id) {
            Err(ResidentKeyErrorV1::UnknownKey) if is_handed_out(holder, key_id) => {
                Ok(ResidentChannelAnswerV1::Done)
            }
            marked => marked
                .map(|()| ResidentChannelAnswerV1::Done)
                .map_err(Into::into),
        },
        ResidentChannelRequestV1::Release { key_id } => {
            holder.give_back(key_id);
            Ok(ResidentChannelAnswerV1::Done)
        }
        ResidentChannelRequestV1::Destroy { deletion, time } => {
            match holder.destroy(deletion, time, now) {
                Err(ResidentKeyErrorV1::DeletionDoesNotFit) => {
                    Ok(ResidentChannelAnswerV1::DoesNotFit)
                }
                destroyed => destroyed
                    .map(|note| ResidentChannelAnswerV1::Destroyed {
                        note: note.map(|note| note.file),
                    })
                    .map_err(Into::into),
            }
        }
        _ => Err(ConnectionEndV1::OutOfTurn),
    }
}

fn is_handed_out(holder: &ResidentKeyHolder, key_id: [u8; 16]) -> bool {
    let keys = holder.facts().keys;
    keys.iter()
        .any(|key| key.key_id == key_id && key.handed_out)
}

/// Makes the keys that are low, and says whether they didn't fit. Another
/// failure is tried again after the next question, but a key file that a
/// failed write has closed needs a new start.
fn make_keys(holder: &mut ResidentKeyHolder) -> Result<bool> {
    match holder.make_keys() {
        Err(error @ ResidentKeyErrorV1::Closed) => Err(error.into()),
        made => Ok(made == Err(ResidentKeyErrorV1::Full)),
    }
}

/// The look before a copy, if one is due and no job is out.
fn due_look(holder: &mut ResidentKeyHolder, out: bool) -> Option<ResidentLookJobV1> {
    let now = WallTime::now();
    let next = holder.status().next_copy_try.filter(|time| *time <= now);
    next.filter(|_| !out)
        .and_then(|_| holder.begin_look(now).ok())
}
