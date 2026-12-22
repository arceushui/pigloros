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
//! let generation: ConsentLeaseGenerationV1 =
//!     committed_lease_generation(NonZeroU64::MIN, [7; 16]);
//! assert_eq!(generation.get(), 1);
//! ```
//!
//! The field is private:
//!
//! ```compile_fail,E0451
//! use std::num::NonZeroU64;
//! use pos_consent_lease_generation::ConsentLeaseGenerationV1;
//!
//! let _ = ConsentLeaseGenerationV1 {
//!     number: NonZeroU64::MIN,
//!     instance: [7; 16],
//! };
//! ```

#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU64;

/// A non-zero consent lease generation, tied to the store that committed it.
///
/// Beside the number it carries the random instance value the lease wrote with
/// it, so the same number from another store is a different generation. The
/// instance has no accessor and is neither printed nor hashed.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConsentLeaseGenerationV1 {
    number: NonZeroU64,
    instance: [u8; 16],
}

impl ConsentLeaseGenerationV1 {
    /// The generation `value` with an all-zero instance, or `None` for zero,
    /// for tests.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(number) => Some(Self {
                number,
                instance: [0; 16],
            }),
            None => None,
        }
    }

    /// The generation as an integer, always at least one.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.number.get()
    }

    /// Whether a store row holding `number` and `instance` is this generation.
    #[must_use]
    pub fn is_record(self, number: u64, instance: [u8; 16]) -> bool {
        self.number.get() == number && self.instance == instance
    }
}

impl fmt::Debug for ConsentLeaseGenerationV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ConsentLeaseGenerationV1")
            .field(&self.number)
            .finish()
    }
}

impl Hash for ConsentLeaseGenerationV1 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.number.hash(state);
    }
}

/// The generation that the consent lease has just committed as `number` with
/// the fresh `instance`.
///
/// Only the consent lease calls this, after its store write succeeded.
#[must_use]
pub const fn committed_lease_generation(
    number: NonZeroU64,
    instance: [u8; 16],
) -> ConsentLeaseGenerationV1 {
    ConsentLeaseGenerationV1 { number, instance }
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
        assert_eq!(
            committed_lease_generation(NonZeroU64::MIN, [7; 16]).get(),
            1
        );
    }

    #[test]
    fn a_generation_is_its_number_and_its_instance() {
        let committed = committed_lease_generation(NonZeroU64::MIN, [7; 16]);
        assert!(committed.is_record(1, [7; 16]));
        assert!(!committed.is_record(2, [7; 16]));
        assert!(!committed.is_record(1, [8; 16]));
        assert_ne!(
            committed,
            committed_lease_generation(NonZeroU64::MIN, [8; 16])
        );
        assert_eq!(format!("{committed:?}"), "ConsentLeaseGenerationV1(1)");
    }

    #[test]
    fn a_hash_covers_the_number_only() {
        use std::hash::DefaultHasher;
        let digest = |generation: ConsentLeaseGenerationV1| {
            let mut hasher = DefaultHasher::new();
            generation.hash(&mut hasher);
            hasher.finish()
        };
        assert_eq!(
            digest(committed_lease_generation(NonZeroU64::MIN, [7; 16])),
            digest(committed_lease_generation(NonZeroU64::MIN, [8; 16]))
        );
    }
}
