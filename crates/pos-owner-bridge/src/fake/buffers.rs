use std::time::Duration;

use crate::SurfaceEvent;

pub mod state {
    pub const EMPTY: u32 = 0;
    pub const WRITING: u32 = 1;
    pub const READY: u32 = 2;
    pub const CONSUMING: u32 = 3;
    pub const RELEASE_REQUESTED: u32 = 4;
    pub const RELEASING: u32 = 5;
    pub const FAILED: u32 = 6;
    pub const RECEIVED: u32 = 7;
}

pub mod offset {
    pub const GENERATION: usize = 12;
    pub const CEREMONY_ID: usize = 16;
    pub const PAYLOAD_LEN: usize = 36;
    pub const STATE: usize = 40;
    pub const PAYLOAD: usize = 64;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Request,
    Reply,
}

impl Role {
    const fn slot(self) -> usize {
        match self {
            Self::Request => 0,
            Self::Reply => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Actor {
    Host,
    Page,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogEntry {
    Post {
        pair: usize,
        generation: u32,
        at: Duration,
    },
    HostLoad {
        pair: usize,
        value: u32,
    },
    Cas {
        actor: Actor,
        pair: usize,
        current: u32,
        new: u32,
        won: bool,
        at: Duration,
    },
    Store {
        actor: Actor,
        pair: usize,
        value: u32,
        at: Duration,
    },
    HostCopy {
        pair: usize,
        state: u32,
    },
    ZeroClose {
        pair: usize,
        state: u32,
        at: Duration,
    },
    PageReceived {
        pair: usize,
        role: Role,
    },
    PageLost {
        pair: usize,
        role: Role,
    },
    PageWebAuthn {
        pair: usize,
        ceremony_id: [u8; 16],
        challenge: [u8; 32],
        prf_input: [u8; 32],
        user_handle: Option<[u8; 32]>,
    },
    PageAbort {
        pair: usize,
        at: Duration,
    },
    PageReleased {
        pair: usize,
        role: Role,
        at: Duration,
    },
    PageHandler {
        pair: usize,
        type_error: bool,
    },
    PageDeadline {
        at: Duration,
    },
    RequestWritten {
        pair: usize,
    },
    Opened {
        at: Duration,
    },
    ControllerClosed,
    ExitObserved,
    Finished,
    Violation(&'static str),
}

#[derive(Clone, Debug)]
pub struct Pair {
    pub generation: u32,
    pub ceremony_id: [u8; 16],
    pub request: Vec<u8>,
    pub payload: Vec<u8>,
    pub reply: Vec<u8>,
    pub state: u32,
    pub state_changed_at: Duration,
    pub host_closed: bool,
    pub delivered: [bool; 2],
    pub released: [bool; 2],
}

static NO_PAIR: Pair = Pair {
    generation: 0,
    ceremony_id: [0; 16],
    request: Vec::new(),
    payload: Vec::new(),
    reply: Vec::new(),
    state: 0,
    state_changed_at: Duration::ZERO,
    host_closed: true,
    delivered: [false; 2],
    released: [false; 2],
};

#[derive(Debug, Default)]
pub struct Buffers {
    pub pairs: Vec<Pair>,
    pub log: Vec<LogEntry>,
    pub now: Duration,
    events: Vec<(Duration, SurfaceEvent)>,
}

impl Buffers {
    pub fn add_pair(&mut self, pair: Pair) -> usize {
        self.pairs.push(pair);
        self.pairs.len() - 1
    }

    pub fn schedule(&mut self, at: Duration, event: SurfaceEvent) {
        self.events.push((at, event));
    }

    pub fn take_due(&mut self, now: Duration) -> Option<SurfaceEvent> {
        let earliest = self
            .events
            .iter()
            .enumerate()
            .filter(|(_, (at, _))| *at <= now)
            .min_by_key(|(_, (at, _))| *at)
            .map(|(index, _)| index)?;
        Some(self.events.remove(earliest).1)
    }

    #[must_use]
    pub fn next_event_time(&self) -> Option<Duration> {
        self.events.iter().map(|(at, _)| *at).min()
    }

    #[must_use]
    pub fn pair_at(&self, index: usize) -> &Pair {
        self.pairs.get(index).unwrap_or(&NO_PAIR)
    }

    #[must_use]
    pub fn state_of(&self, pair: usize) -> Option<u32> {
        self.pairs.get(pair).map(|pair| pair.state)
    }

    pub fn cas(&mut self, actor: Actor, pair: usize, current: u32, new: u32) -> bool {
        let at = self.now;
        let won = match self.pairs.get_mut(pair) {
            Some(slot) if slot.state == current => {
                slot.state = new;
                slot.state_changed_at = at;
                true
            }
            _ => false,
        };
        self.log.push(LogEntry::Cas {
            actor,
            pair,
            current,
            new,
            won,
            at,
        });
        won
    }

    pub fn store(&mut self, actor: Actor, pair: usize, value: u32) {
        let at = self.now;
        self.pairs.get_mut(pair).into_iter().for_each(|slot| {
            slot.state = value;
            slot.state_changed_at = at;
        });
        self.log.push(LogEntry::Store {
            actor,
            pair,
            value,
            at,
        });
    }

    pub fn teardown_page(&mut self) {
        for slot in &mut self.pairs {
            for (released, delivered) in slot.released.iter_mut().zip(slot.delivered) {
                *released = *released || delivered;
            }
        }
    }

    pub fn deliver(&mut self, pair: usize, role: Role) {
        self.pairs
            .get_mut(pair)
            .into_iter()
            .for_each(|slot| slot.delivered[role.slot()] = true);
        self.log.push(LogEntry::PageReceived { pair, role });
    }

    pub fn lose(&mut self, pair: usize, role: Role) {
        self.log.push(LogEntry::PageLost { pair, role });
    }

    pub fn release(&mut self, pair: usize, role: Role) {
        let at = self.now;
        self.pairs
            .get_mut(pair)
            .into_iter()
            .for_each(|slot| slot.released[role.slot()] = true);
        self.log.push(LogEntry::PageReleased { pair, role, at });
    }

    pub fn write_payload(&mut self, pair: usize, payload: &[u8]) {
        let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        self.pairs.get_mut(pair).into_iter().for_each(|slot| {
            slot.reply
                .get_mut(offset::PAYLOAD..offset::PAYLOAD + payload.len())
                .into_iter()
                .for_each(|target| target.copy_from_slice(payload));
            Self::set_word(&mut slot.reply, offset::PAYLOAD_LEN, length);
        });
    }

    pub fn set_reply_word(&mut self, pair: usize, at_offset: usize, value: u32) {
        self.pairs
            .get_mut(pair)
            .into_iter()
            .for_each(|slot| Self::set_word(&mut slot.reply, at_offset, value));
    }

    pub fn set_reply_byte(&mut self, pair: usize, at_offset: usize, value: u8) {
        self.pairs
            .get_mut(pair)
            .and_then(|slot| slot.reply.get_mut(at_offset))
            .into_iter()
            .for_each(|byte| *byte = value);
    }

    pub fn write_request(&mut self, pair: usize, now: Duration) {
        self.log.push(LogEntry::RequestWritten { pair });
        self.schedule(now, SurfaceEvent::RendererFailed);
    }

    pub fn zero_reply_payload(&mut self, pair: usize) {
        self.pairs
            .get_mut(pair)
            .and_then(|slot| slot.reply.get_mut(offset::PAYLOAD..))
            .into_iter()
            .for_each(|payload| payload.fill(0));
    }

    fn set_word(bytes: &mut [u8], at_offset: usize, value: u32) {
        bytes
            .get_mut(at_offset..at_offset + 4)
            .into_iter()
            .for_each(|word| word.copy_from_slice(&value.to_le_bytes()));
    }
}
