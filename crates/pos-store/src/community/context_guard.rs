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
//! Status: A5-5 is an owner-approved-to-start proposal, not accepted ADR
//! text. This module only provides the object. No existing entry point calls
//! it yet: `run_pass` and the Commit pipeline (3d), the reset guard (4b) and
//! a follow-up for `initialize`, `set_quarantine_reason` and the Aborts wire
//! it, so that they do not collide with the open reset and materialization
//! stacks. The `record.live` check of an Abort keeps giving 15 until then.

use std::sync::atomic::{AtomicBool, Ordering};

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
    fn enter(&self) -> Result<ContextCallV1<'_>, Error> {
        let was_active = self.active.swap(true, Ordering::SeqCst);
        match (self.latched.load(Ordering::SeqCst), was_active) {
            (true, true) => Err(Error::ContextClosed),
            (true, false) => {
                self.active.store(false, Ordering::SeqCst);
                Err(Error::ContextClosed)
            }
            (false, true) => Err(Error::OperationActive),
            (false, false) => Ok(ContextCallV1 { guard: self }),
        }
    }
}

/// One lifecycle call's hold on its context; dropping it ends the call.
///
/// The latch it can set survives the drop.
pub struct ContextCallV1<'a> {
    guard: &'a ContextGuardV1,
}

impl ContextCallV1<'_> {
    /// Latch the context closed: every later call on it gives 17.
    pub fn latch(&self) {
        self.guard.latched.store(true, Ordering::SeqCst);
    }
}

impl Drop for ContextCallV1<'_> {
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
    pub fn enter_context(&self) -> Result<ContextCallV1<'_>, Error> {
        self.context.enter()
    }
}

#[cfg(test)]
mod tests;
