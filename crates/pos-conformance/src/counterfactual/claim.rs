//! What a counterfactual result claims, and the provider responses that claim
//! admits.
//!
//! The response to a provider request that depends on recomputed observations
//! is endogenous. A profile recomputation takes it only from a source that
//! gives it again for the same request. A recorded counterfactual also takes
//! the committed attempt of an admitted provider and, in replicate 0 of the
//! zero-Intervention control, the factual run's record on a Hit.

use super::result::CounterfactualTerminalErrorCodeV1;

/// What a counterfactual result claims, ordered from the strongest claim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum CounterfactualClaimV1 {
    /// `profile-recomputation`.
    #[default]
    ProfileRecomputation,
    /// `recorded-counterfactual`.
    RecordedCounterfactual,
}

/// Where the response to a provider request that depends on recomputed
/// observations comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndogenousResponseSourceV1 {
    /// A deterministic provider.
    DeterministicProvider,
    /// A frozen response-function fixture keyed by the exact canonical request
    /// digest.
    FrozenFixture,
    /// An admitted provider whose attempt is committed in its decision record
    /// before the attempt's action commits.
    CommittedAttempt,
    /// The factual run's recorded response or no-action outcome stored at the
    /// recomputed request's slot address.
    FactualSlot {
        /// The reader is replicate 0 of the zero-Intervention control.
        control_replicate_zero: bool,
        /// The stored check record equals the recomputed request's check record
        /// field by field.
        hit: bool,
    },
}

impl CounterfactualClaimV1 {
    /// Every claim with its wire text, in declaration order.
    pub const TEXTS: [(&'static str, Self); 2] = [
        ("profile-recomputation", Self::ProfileRecomputation),
        ("recorded-counterfactual", Self::RecordedCounterfactual),
    ];

    /// The wire text of the claim.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        Self::TEXTS[self as usize].0
    }

    /// Whether a run making this claim may take an endogenous response from
    /// `source`.
    ///
    /// # Errors
    /// [`CounterfactualTerminalErrorCodeV1::UnclosedEndogenousInput`] for a
    /// source the claim does not admit.
    pub const fn admit_endogenous_response(
        self,
        source: EndogenousResponseSourceV1,
    ) -> Result<(), CounterfactualTerminalErrorCodeV1> {
        use EndogenousResponseSourceV1 as Source;
        match (self, source) {
            (_, Source::DeterministicProvider | Source::FrozenFixture)
            | (
                Self::RecordedCounterfactual,
                Source::CommittedAttempt
                | Source::FactualSlot {
                    control_replicate_zero: true,
                    hit: true,
                },
            ) => Ok(()),
            _ => Err(CounterfactualTerminalErrorCodeV1::UnclosedEndogenousInput),
        }
    }
}
