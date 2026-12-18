use std::time::{Duration, Instant};

pub const MAX_POSTS: u8 = 8;

pub const RECEIPT_WINDOWS_MS: [u64; 8] = [250, 250, 500, 500, 1_000, 1_000, 2_000, 2_000];

pub const READINESS: Duration = Duration::from_secs(15);

pub const SERVED_SETTLE: Duration = Duration::from_millis(100);

pub const INTERACTION: Duration = Duration::from_mins(2);

pub const CHALLENGE_TTL: Duration = Duration::from_secs(150);

pub const RELEASE_WINDOW: Duration = Duration::from_secs(2);

pub const EXIT_WINDOW: Duration = Duration::from_secs(15);

pub const ENROLLMENT_BUDGET: Duration = Duration::from_mins(5);

pub const FAST_POLL: Duration = Duration::from_millis(10);

pub const SLOW_POLL: Duration = Duration::from_millis(50);

pub const FAST_POLL_SPAN: Duration = Duration::from_secs(1);

pub const TIMER_INTERVAL: Duration = FAST_POLL;

#[must_use]
pub fn receipt_window(post: u8) -> Duration {
    let index = usize::from(post).saturating_sub(1);
    let millis = RECEIPT_WINDOWS_MS.get(index).copied().unwrap_or(2_000);
    Duration::from_millis(millis)
}

#[must_use]
pub fn poll_interval(since_past_empty: Option<Duration>) -> Duration {
    match since_past_empty {
        Some(elapsed) if elapsed >= FAST_POLL_SPAN => SLOW_POLL,
        _ => FAST_POLL,
    }
}

#[must_use]
pub fn expired(now: Instant, since: Instant, limit: Duration) -> bool {
    now.saturating_duration_since(since) >= limit
}
