//! The Gateway consent lease generation and its one production constructor.
//!
//! The type lives in its own crate so that naming the constructor takes a
//! dependency on this crate. `pos-core` depends on it for the type, which it
//! re-exports, and `pos-store` for [`committed_lease_generation`], which the
//! consent lease calls after it commits a generation. No other crate may
//! depend on it, so for every other crate the constructor does not exist:
//! `scripts/check_consent_lease_generation.py` enforces the dependency list.
//!
//! ```
//! use std::num::NonZeroU64;
//! use pos_consent_lease_generation::{committed_lease_generation, ConsentLeaseGenerationV1};
//!
//! let generation: ConsentLeaseGenerationV1 = committed_lease_generation(NonZeroU64::MIN);
//! assert_eq!(generation.get(), 1);
//! ```
//!
//! The field is private:
//!
//! ```compile_fail,E0423
//! use std::num::NonZeroU64;
//! use pos_consent_lease_generation::ConsentLeaseGenerationV1;
//!
//! let _ = ConsentLeaseGenerationV1(NonZeroU64::MIN);
//! ```

#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use std::num::NonZeroU64;

/// A non-zero consent lease generation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConsentLeaseGenerationV1(NonZeroU64);

impl ConsentLeaseGenerationV1 {
    /// The generation `value`, or `None` for zero, for tests.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(generation) => Some(Self(generation)),
            None => None,
        }
    }

    /// The generation as an integer, always at least one.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// The generation that the consent lease has just committed as `value`.
///
/// Only the consent lease calls this, after its store write succeeded.
#[must_use]
pub const fn committed_lease_generation(value: NonZeroU64) -> ConsentLeaseGenerationV1 {
    ConsentLeaseGenerationV1(value)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_generation_is_never_zero() {
        assert_eq!(ConsentLeaseGenerationV1::new(0), None);
        assert_eq!(
            ConsentLeaseGenerationV1::new(7).map(ConsentLeaseGenerationV1::get),
            Some(7)
        );
        assert_eq!(committed_lease_generation(NonZeroU64::MIN).get(), 1);
    }
}
