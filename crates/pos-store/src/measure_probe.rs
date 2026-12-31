//! Throwaway timers of the export measurement; this branch is never merged.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Time inside the cipher sessions of the person keys.
pub static CIPHER_NANOS: AtomicU64 = AtomicU64::new(0);
/// Calls of those sessions.
pub static CIPHER_CALLS: AtomicU64 = AtomicU64::new(0);
/// Time spent finding and lending person keys.
pub static LEND_NANOS: AtomicU64 = AtomicU64::new(0);

/// Run `work` and add its time to `slot`.
pub fn timed<T>(slot: &AtomicU64, work: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let out = work();
    let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    slot.fetch_add(nanos, Ordering::Relaxed);
    out
}

/// Time inside the geographic-evidence visibility query, and its calls.
pub static VISIBILITY_NANOS: AtomicU64 = AtomicU64::new(0);
pub static VISIBILITY_CALLS: AtomicU64 = AtomicU64::new(0);

/// Answer "no geographic evidence" without running the query.
pub static SKIP_VISIBILITY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
