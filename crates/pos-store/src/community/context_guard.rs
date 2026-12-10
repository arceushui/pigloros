//! The context latch and the context-wide guard (ADR-129 A5-5, proposal
//! R17.5).
//!
//! One object serves both roles. A call that finds another lifecycle call
//! active on the context gets `OperationActive` (15). Once the context has
//! latched closed, every later call gets `ContextClosed` (17), and 17 is
//! checked before 15. The latch is an in-memory flag: it is cleared only by
//! dropping the domain, no durable record changes, and a durable Commit
//! stands.
//!
//! `run_pass` holds the guard from entry to the end of a failure Abort, and
//! `seal_and_commit_pass` holds it from entry to the end of the Commit.
//! `install_pass_horizons` does not enter it yet.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;

use super::memory_domain::MemoryCommunityDomainV1;

/// The latch flag and the active-call flag of one context.
#[derive(Default)]
pub(super) struct ContextGuardV1 {
    latched: AtomicBool,
    active: AtomicBool,
}

impl ContextGuardV1 {
    /// Claim the active flag first, then read the latch. A latching call
    /// stores the latch before it drops its token, so a claim that wins after
    /// that drop always sees the latch (all accesses are `SeqCst`); reading
    /// the latch before the claim would miss it.
    fn enter(self: &Arc<Self>) -> Result<ContextCallV1, Error> {
        let was_active = self.active.swap(true, Ordering::SeqCst);
        match (self.latched.load(Ordering::SeqCst), was_active) {
            (true, true) => Err(Error::ContextClosed),
            (true, false) => {
                self.active.store(false, Ordering::SeqCst);
                Err(Error::ContextClosed)
            }
            (false, true) => Err(Error::OperationActive),
            (false, false) => Ok(ContextCallV1 {
                guard: Arc::clone(self),
            }),
        }
    }
}

/// One lifecycle call's hold on its context; dropping it ends the call.
///
/// The latch it can set survives the drop.
#[must_use]
pub struct ContextCallV1 {
    guard: Arc<ContextGuardV1>,
}

impl ContextCallV1 {
    /// Latch the context closed: every later call on it gives 17.
    pub fn latch(&self) {
        self.guard.latched.store(true, Ordering::SeqCst);
    }
}

#[cfg(target_os = "linux")]
impl ContextCallV1 {
    /// Whether this call may act on `guard`: `guard` has not latched (17,
    /// checked first) and this call holds it (15 otherwise).
    pub(super) fn check_holds(&self, guard: &Arc<ContextGuardV1>) -> Result<(), Error> {
        if guard.latched.load(Ordering::SeqCst) {
            Err(Error::ContextClosed)
        } else if Arc::ptr_eq(&self.guard, guard) {
            Ok(())
        } else {
            Err(Error::OperationActive)
        }
    }
}

impl Drop for ContextCallV1 {
    fn drop(&mut self) {
        self.guard.active.store(false, Ordering::SeqCst);
    }
}

impl MemoryCommunityDomainV1 {
    /// Begin one lifecycle call on this context.
    ///
    /// # Errors
    /// Returns `ContextClosed` (17) once the context has latched, otherwise
    /// `OperationActive` (15) while another call holds the context.
    pub fn enter_context(&self) -> Result<ContextCallV1, Error> {
        self.context.enter()
    }

    /// Run `call` as one lifecycle call, holding the context for its
    /// duration.
    ///
    /// # Errors
    /// The entry refusals of `enter_context`, otherwise `call`'s result.
    #[cfg(target_os = "linux")]
    pub(super) fn in_context<T>(
        &mut self,
        call: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let _held = self.enter_context()?;
        call(self)
    }
}

#[cfg(test)]
mod tests;
