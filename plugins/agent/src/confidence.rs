use serde::{Deserialize, Serialize};

/// Policy confidence expressed as a fraction in `0.0..=1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64")]
pub struct Confidence(f64);

/// A value outside the range supported by [`Confidence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("confidence must be between 0.0 and 1.0 inclusive")]
pub struct InvalidConfidence;

impl Confidence {
    pub(super) const CERTAIN: Self = Self(1.0);
    pub(super) const HALF: Self = Self(0.5);

    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl TryFrom<f64> for Confidence {
    type Error = InvalidConfidence;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if (0.0..=1.0).contains(&value) {
            Ok(Self(value))
        } else {
            Err(InvalidConfidence)
        }
    }
}
