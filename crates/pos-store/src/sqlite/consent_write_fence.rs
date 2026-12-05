#![cfg(any(test, feature = "test-support"))]
//! The store fence of a Gateway consent write.
//!
//! A permit minted by a leased authority carries its lease generation. The
//! consent append reads `gateway_consent_lease.generation` first inside its own
//! `BEGIN IMMEDIATE` and refuses with `LeaseFenced` when the stored generation
//! differs, so no consent Event commits for a Gateway that lost the lease. The
//! caller quarantines its authority on that refusal. A permit of an unshared
//! authority carries no generation and is not fenced.
//!
//! Everything here stays test-support gated until owner activation.

use pos_core::{ConsentAppendPermit, ConsentAuthorityErrorV1, CoreError};

use super::gateway_consent_lease::require_current_consent_lease_generation;
use super::SqliteStore;

impl SqliteStore {
    /// Require the stored lease generation to equal the permit's, if it has one.
    ///
    /// Call it first inside the write's `BEGIN IMMEDIATE` transaction.
    ///
    /// # Errors
    /// Returns [`CoreError::ConsentAuthority`] with `LeaseFenced` when the
    /// generation differs, the row is missing or corrupt, or the read fails.
    pub(super) fn require_consent_write_fence(
        &self,
        permit: Option<ConsentAppendPermit>,
    ) -> Result<(), CoreError> {
        permit
            .and_then(|permit| permit.origin().generation())
            .map_or(Ok(()), |generation| {
                require_current_consent_lease_generation(&self.conn, generation)
                    .map_err(|_| CoreError::ConsentAuthority(ConsentAuthorityErrorV1::LeaseFenced))
            })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
