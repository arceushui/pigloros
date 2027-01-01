//! Jobs at the second place, whose disk can hang. They run away from the key
//! file, and one that is out is remembered across connections.

use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

/// How long a start waits for the second place.
const START_LOOK_LIMIT: Duration = Duration::from_secs(30);

/// A job at the second place.
pub(crate) type PlaceJobV1 = Box<dyn FnOnce() + Send>;

/// Runs each job on a thread of its own. Nothing waits for one that hangs.
pub(crate) struct PlaceJobsV1 {
    pub(crate) run: Box<dyn Fn(PlaceJobV1) + Send>,
    pub(crate) start_limit: Duration,
    /// Held by the job that was sent off last, until it ends.
    out: Weak<()>,
}

impl Default for PlaceJobsV1 {
    fn default() -> Self {
        Self {
            run: Box::new(detached),
            start_limit: START_LOOK_LIMIT,
            out: Weak::new(),
        }
    }
}

/// A thread that can't be made drops its job, which then gives no answer.
fn detached(job: PlaceJobV1) {
    thread::Builder::new()
        .name("piglor-key-place".to_owned())
        .spawn(job)
        .ok();
}

impl PlaceJobsV1 {
    /// Whether a job is still out.
    pub(crate) fn is_out(&self) -> bool {
        self.out.strong_count() > 0
    }

    /// Sends a job off. It counts as ended only after `tell` has passed its answer on, so
    /// no second job starts while the answer waits.
    pub(crate) fn send_off<T: 'static>(
        &mut self,
        job: impl FnOnce() -> T + Send + 'static,
        tell: impl FnOnce(T) + Send + 'static,
    ) {
        let token = Arc::new(());
        self.out = Arc::downgrade(&token);
        (self.run)(Box::new(move || {
            let answer = job();
            tell(answer);
            drop(token);
        }));
    }
}
