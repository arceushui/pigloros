use std::os::fd::AsFd;
use std::time::Duration;

use rustix::event::{poll, Nsecs, PollFd, PollFlags, Timespec};

const ENDED: PollFlags = PollFlags::ERR.union(PollFlags::HUP).union(PollFlags::NVAL);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wait {
    Idle,
    Readable,
    Gone,
}

pub fn wait_readable(fd: &impl AsFd, timeout: Duration) -> Wait {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let limit = Timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: Nsecs::from(timeout.subsec_nanos()),
    };
    poll(&mut fds, Some(&limit)).map_or(Wait::Gone, |_| {
        let found = fds[0].revents();
        if found.intersects(ENDED) {
            Wait::Gone
        } else if found.contains(PollFlags::IN) {
            Wait::Readable
        } else {
            Wait::Idle
        }
    })
}
