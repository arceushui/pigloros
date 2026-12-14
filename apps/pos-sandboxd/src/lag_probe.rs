//! Test-support: how late the provider runtime wakes a task.
//!
//! Once started on a Tokio runtime, one task sleeps for a short period in a
//! loop and reports each wake that came much later than asked, so a stalled
//! step can be put beside a runtime whose workers were busy. It grants and
//! decides nothing.

use std::sync::OnceLock;
use std::time::Duration;

use rustix::time::{clock_gettime, ClockId};

/// How long the probe sleeps between wakes.
const PERIOD: Duration = Duration::from_millis(10);
/// A wake later than this is reported.
const REPORTED: Duration = Duration::from_millis(20);

/// Start the probe on the current runtime, once per process; outside a
/// runtime it waits for a later call.
pub(crate) fn start() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        STARTED.get_or_init(|| {
            drop(runtime.spawn(async {
                loop {
                    let asked = tokio::time::Instant::now() + PERIOD;
                    tokio::time::sleep_until(asked).await;
                    let late = asked.elapsed();
                    if late > REPORTED {
                        crate::report(&format!(
                            "runtime lag: woke {late:?} late on {} at {}",
                            std::thread::current().name().unwrap_or("unnamed"),
                            now()
                        ));
                    }
                }
            }));
        });
    }
}

/// The monotonic clock of the `release timing:` lines, as `seconds.micros`.
pub(crate) fn now() -> String {
    let now = clock_gettime(ClockId::Monotonic);
    format!("{}.{:06}", now.tv_sec, now.tv_nsec / 1_000)
}
