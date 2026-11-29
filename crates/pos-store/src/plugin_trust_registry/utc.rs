//! The trusted UTC second of one registry transaction.

use pos_core::trusted_clock::PluginTrustWallSourceV1;

use super::error::PluginTrustPolicyRegistryErrorV1;

const MICROS_PER_SECOND: u64 = 1_000_000;

/// One signed UTC second sampled from the sealed `PluginTrustWallSourceV1` (ADR-061 revision 8).
///
/// The only public constructor is [`Self::from_source`] (crate-internal trusted-clock
/// reservations also convert via `from_micros`). Because
/// `PluginTrustWallSourceV1` is sealed, the source is either a trusted ADR-112 wall source or the
/// feature-gated fixture instant, which only the Plugin-conformance adapter may enable. No
/// caller, TPS1, PTR1, PRV1, or Plugin can supply another source.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TrustedUtcSecondV1(i64);

impl TrustedUtcSecondV1 {
    /// Sample `source` once and floor the microseconds to whole seconds.
    ///
    /// A sample is a non-negative microsecond count bounded by `i64::MAX`, so
    /// the integer division equals the floor and always fits an `i64`.
    ///
    /// # Errors
    /// Returns `TrustedTimeUnavailable` when the source fails.
    pub fn from_source(
        source: &mut impl PluginTrustWallSourceV1,
    ) -> Result<Self, PluginTrustPolicyRegistryErrorV1> {
        source
            .sample_plugin_trust()
            .or(Err(
                PluginTrustPolicyRegistryErrorV1::TrustedTimeUnavailable,
            ))
            .map(|sample| Self::from_micros(sample.as_micros()))
    }

    /// The whole second a trusted sample of `micros` microseconds falls in.
    ///
    /// Even `u64::MAX / 1_000_000` fits in an `i64`, so the saturation never applies.
    #[must_use]
    pub(crate) fn from_micros(micros: u64) -> Self {
        Self(i64::try_from(micros / MICROS_PER_SECOND).unwrap_or(i64::MAX))
    }

    /// The UTC second since the Unix epoch.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }
}
