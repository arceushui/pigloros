//! The consent authority's origin, state and lease generation (ADR-137 L8, L9).
//!
//! A [`ConsentAuthority`] is created with an explicit
//! [`ConsentAuthorityOriginV1`]. In profile composition the origin is
//! `Leased` and carries the [`ConsentLeaseGenerationV1`] that the Gateway
//! consent lease committed; a store then binds only a leased permit. The
//! authority has the terminal state [`ConsentAuthorityStateV1::Quarantined`],
//! which nothing resets, and a quarantined authority mints no permit:
//! `serving_append_permit` is the only way to obtain one.

use std::fmt;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use crate::consent::{ConsentAppendPermit, ConsentAuthority};

/// A non-zero lease generation, the `G` of ADR-137 L5.
///
/// The intended source is a held Gateway consent lease, whose constructor
/// lives in a test-support-gated `pos-store` module until activation. The
/// constructors here are test-support gated too, so outside test-support
/// builds no code can name a generation and a `Leased` origin cannot be
/// forged.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConsentLeaseGenerationV1(NonZeroU64);

impl ConsentLeaseGenerationV1 {
    /// The generation `value`, or `None` for zero.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(generation) => Some(Self(generation)),
            None => None,
        }
    }

    /// The generation `value`, which is never zero.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn from_non_zero(value: NonZeroU64) -> Self {
        Self(value)
    }

    /// The generation as an integer, always at least one.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Where a [`ConsentAuthority`] got its authority (ADR-137 L8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentAuthorityOriginV1 {
    /// No profile: today's single-process V1 Gateway.
    Unshared,
    /// Profile composition: the generation of the held Gateway consent lease.
    Leased(ConsentLeaseGenerationV1),
}

impl ConsentAuthorityOriginV1 {
    /// The lease generation, or `None` for an unshared origin.
    #[must_use]
    pub const fn generation(self) -> Option<ConsentLeaseGenerationV1> {
        match self {
            Self::Unshared => None,
            Self::Leased(generation) => Some(generation),
        }
    }
}

/// Why the authority was quarantined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentQuarantineCauseV1 {
    /// The outcome of a journal write is unknown or its closure is unproved.
    Unknown,
    /// A retry bound ran out while a `Pending` row existed.
    RetryExhausted,
    /// A definite refusal that recurs until an operator acts.
    PermanentRefusal(ConsentPermanentRefusalV1),
}

/// The closed list of permanent refusals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentPermanentRefusalV1 {
    /// The Gateway's signing identity is absent, inactive, destroyed or pending destruction.
    SigningIdentityUnavailable,
}

impl ConsentQuarantineCauseV1 {
    const ALL: [Self; 3] = [
        Self::Unknown,
        Self::RetryExhausted,
        Self::PermanentRefusal(ConsentPermanentRefusalV1::SigningIdentityUnavailable),
    ];

    const fn code(self) -> u8 {
        match self {
            Self::Unknown => 1,
            Self::RetryExhausted => 2,
            Self::PermanentRefusal(ConsentPermanentRefusalV1::SigningIdentityUnavailable) => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|cause| cause.code() == code)
    }
}

/// The terminal state of a [`ConsentAuthority`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentAuthorityStateV1 {
    /// The authority serves routes, issuance and appends.
    Serving,
    /// The authority refuses everything, for the first cause it was given. It has no reset.
    Quarantined(ConsentQuarantineCauseV1),
}

/// Why the consent authority refused (ADR-137 L6, L9).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentAuthorityErrorV1 {
    /// The store's lease generation differs from the authority's, or its row
    /// is missing or corrupt. The authority is now quarantined.
    LeaseFenced,
    /// The read snapshot could not start. The authority stays serving and the
    /// caller may retry.
    Busy,
    /// The authority is quarantined.
    Quarantined,
}

impl fmt::Display for ConsentAuthorityErrorV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LeaseFenced => "consent authority lease fenced",
            Self::Busy => "consent authority busy",
            Self::Quarantined => "consent authority quarantined",
        })
    }
}

impl std::error::Error for ConsentAuthorityErrorV1 {}

/// The shared one-way cell behind [`ConsentAuthorityStateV1::Quarantined`].
///
/// Clones of an authority share it, nothing clears it, and the first cause stays.
#[derive(Clone, Debug, Default)]
pub(crate) struct QuarantineLatch(Arc<AtomicU8>);

fn decode_state(code: u8) -> ConsentAuthorityStateV1 {
    if code == 0 {
        return ConsentAuthorityStateV1::Serving;
    }
    ConsentAuthorityStateV1::Quarantined(
        ConsentQuarantineCauseV1::from_code(code).unwrap_or(ConsentQuarantineCauseV1::Unknown),
    )
}

impl ConsentAppendPermit {
    /// The origin of the authority that minted this permit.
    #[must_use]
    pub const fn origin(&self) -> ConsentAuthorityOriginV1 {
        self.origin
    }
}

impl ConsentAuthority {
    /// The origin this authority was created with.
    #[must_use]
    pub const fn origin(&self) -> ConsentAuthorityOriginV1 {
        self.origin
    }

    /// The authority's state, shared by every clone.
    #[must_use]
    pub fn state(&self) -> ConsentAuthorityStateV1 {
        decode_state(self.quarantine.0.load(Ordering::SeqCst))
    }

    /// Move the authority, and every clone, to the terminal quarantined state.
    ///
    /// The first cause is kept; later calls change nothing.
    pub fn quarantine(&self, cause: ConsentQuarantineCauseV1) {
        self.quarantine
            .0
            .compare_exchange(0, cause.code(), Ordering::SeqCst, Ordering::SeqCst)
            .ok();
    }

    /// Require that the authority is still serving.
    ///
    /// # Errors
    /// Returns [`ConsentAuthorityErrorV1::Quarantined`] once quarantined.
    pub fn require_serving(&self) -> Result<(), ConsentAuthorityErrorV1> {
        match self.state() {
            ConsentAuthorityStateV1::Serving => Ok(()),
            ConsentAuthorityStateV1::Quarantined(_) => Err(ConsentAuthorityErrorV1::Quarantined),
        }
    }

    /// Issue the append permit while the authority is serving.
    ///
    /// # Errors
    /// Returns [`ConsentAuthorityErrorV1::Quarantined`] once quarantined.
    pub fn serving_append_permit(&self) -> Result<ConsentAppendPermit, ConsentAuthorityErrorV1> {
        self.require_serving().map(|()| self.mint_append_permit())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn leased(extra: u64) -> ConsentAuthorityOriginV1 {
        ConsentAuthorityOriginV1::Leased(ConsentLeaseGenerationV1::from_non_zero(
            NonZeroU64::MIN.saturating_add(extra),
        ))
    }

    #[test]
    fn a_generation_is_never_zero() {
        assert_eq!(ConsentLeaseGenerationV1::new(0), None);
        assert_eq!(
            ConsentLeaseGenerationV1::new(7).map(ConsentLeaseGenerationV1::get),
            Some(7)
        );
        assert_eq!(
            ConsentLeaseGenerationV1::from_non_zero(NonZeroU64::MIN).get(),
            1
        );
    }

    #[test]
    fn an_origin_reports_its_generation() {
        assert_eq!(ConsentAuthorityOriginV1::Unshared.generation(), None);
        assert_eq!(leased(2).generation(), ConsentLeaseGenerationV1::new(3));
    }

    #[test]
    fn a_new_authority_is_unshared_and_serving() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        assert_eq!(authority.origin(), ConsentAuthorityOriginV1::Unshared);
        assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    }

    #[test]
    fn the_permit_carries_the_authority_origin() {
        let origin = leased(3);
        let authority = ConsentAuthority::new(origin);
        assert_eq!(authority.origin(), origin);
        assert_eq!(authority.mint_append_permit().origin(), origin);
        assert_ne!(
            authority.mint_append_permit(),
            ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared).mint_append_permit()
        );
    }

    #[test]
    fn quarantine_is_terminal_and_shared_by_clones() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let clone = authority.clone();
        assert!(authority.serving_append_permit().is_ok());
        clone.quarantine(ConsentQuarantineCauseV1::Unknown);
        assert_eq!(
            authority.state(),
            ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
        );
        assert_eq!(
            authority.serving_append_permit(),
            Err(ConsentAuthorityErrorV1::Quarantined)
        );
        authority.quarantine(ConsentQuarantineCauseV1::RetryExhausted);
        assert_eq!(
            clone.state(),
            ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
        );
    }

    const CAUSE_COUNT: usize = 3;

    const fn position(cause: ConsentQuarantineCauseV1) -> usize {
        match cause {
            ConsentQuarantineCauseV1::Unknown => 0,
            ConsentQuarantineCauseV1::RetryExhausted => 1,
            ConsentQuarantineCauseV1::PermanentRefusal(
                ConsentPermanentRefusalV1::SigningIdentityUnavailable,
            ) => 2,
        }
    }

    #[test]
    fn the_list_holds_every_cause_once() {
        assert_eq!(ConsentQuarantineCauseV1::ALL.len(), CAUSE_COUNT);
        let mut positions: Vec<usize> = ConsentQuarantineCauseV1::ALL
            .into_iter()
            .map(position)
            .collect();
        positions.sort_unstable();
        assert_eq!(positions, (0..CAUSE_COUNT).collect::<Vec<_>>());
    }

    #[test]
    fn every_cause_round_trips_through_its_code() {
        for cause in ConsentQuarantineCauseV1::ALL {
            assert_eq!(
                ConsentQuarantineCauseV1::from_code(cause.code()),
                Some(cause)
            );
        }
        assert_eq!(ConsentQuarantineCauseV1::from_code(0), None);
        assert_eq!(ConsentQuarantineCauseV1::from_code(4), None);
    }

    #[test]
    fn an_undecodable_code_is_quarantined_as_unknown() {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        authority.quarantine.0.store(99, Ordering::SeqCst);
        assert_eq!(
            authority.state(),
            ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
        );
        assert!(authority.require_serving().is_err());
    }

    #[test]
    fn every_cause_is_kept_and_reported() {
        for cause in ConsentQuarantineCauseV1::ALL {
            let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
            authority.quarantine(cause);
            assert_eq!(
                authority.state(),
                ConsentAuthorityStateV1::Quarantined(cause)
            );
        }
    }

    #[test]
    fn a_separate_authority_is_not_quarantined_with_another() {
        let first = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let second = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        first.quarantine(ConsentQuarantineCauseV1::Unknown);
        assert_eq!(second.state(), ConsentAuthorityStateV1::Serving);
    }

    #[test]
    fn refusals_have_fixed_text() {
        assert_eq!(
            ConsentAuthorityErrorV1::LeaseFenced.to_string(),
            "consent authority lease fenced"
        );
        assert_eq!(
            ConsentAuthorityErrorV1::Busy.to_string(),
            "consent authority busy"
        );
        assert_eq!(
            ConsentAuthorityErrorV1::Quarantined.to_string(),
            "consent authority quarantined"
        );
    }
}
