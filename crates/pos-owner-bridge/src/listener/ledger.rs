use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::ServedSnapshot;

#[derive(Debug, Default)]
pub(super) struct ServedLedger {
    count: AtomicU32,
    integrity_failed: AtomicBool,
}

impl ServedLedger {
    pub(super) fn reset(&self) {
        self.count.store(0, Ordering::SeqCst);
        self.integrity_failed.store(false, Ordering::SeqCst);
    }

    pub(super) fn complete(&self, digest_ok: bool) {
        if !digest_ok {
            self.integrity_failed.store(true, Ordering::SeqCst);
        }
        self.count.fetch_add(1, Ordering::SeqCst);
    }

    #[must_use]
    pub(super) fn snapshot(&self) -> ServedSnapshot {
        ServedSnapshot {
            count: self.count.load(Ordering::SeqCst),
            integrity_ok: !self.integrity_failed.load(Ordering::SeqCst),
        }
    }
}
