use std::time::Instant;

use crate::UnavailableCode;

pub trait SecureRandom {
    /// # Errors
    ///
    /// Returns [`UnavailableCode::RngUnavailable`] when randomness cannot be produced.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), UnavailableCode>;
}

pub trait MonotonicClock {
    fn now(&self) -> Instant;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), UnavailableCode> {
        getrandom::fill(out).or(Err(UnavailableCode::RngUnavailable))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl MonotonicClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}
