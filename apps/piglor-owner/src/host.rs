//! The Linux ceremony host: every ceremony runs directly through the native client.

use pos_owner_bridge::ceremony::driver::CeremonyDriver;
use pos_owner_bridge::{
    BridgeConfig, CeremonyHost, CeremonyReply, MonotonicClock, OwnerAuthenticatorPort, OwnerBridge,
    QuarantinePoll,
};

use crate::env::Env;

/// A [`CeremonyHost`] that runs each ceremony through one authenticator client.
pub struct DirectHost<P: OwnerAuthenticatorPort, C: MonotonicClock> {
    port: P,
    clock: C,
}

impl<P: OwnerAuthenticatorPort, C: MonotonicClock> DirectHost<P, C> {
    /// A host over `port` and `clock`.
    pub const fn new(port: P, clock: C) -> Self {
        Self { port, clock }
    }
}

impl<P: OwnerAuthenticatorPort, C: MonotonicClock> CeremonyHost for DirectHost<P, C> {
    fn run(&mut self, mut driver: CeremonyDriver) -> CeremonyReply {
        let result = driver.run_direct(&mut self.port, &self.clock);
        CeremonyReply {
            result,
            driver: Some(driver),
        }
    }

    fn poll_quarantine(&mut self) -> QuarantinePoll {
        QuarantinePoll::default()
    }
}

/// The bridge of `env`: its authenticator, clock and randomness.
pub type EnvBridge<E> = OwnerBridge<
    DirectHost<<E as Env>::Port, <E as Env>::Clock>,
    <E as Env>::Random,
    <E as Env>::Clock,
>;

/// Build the bridge of one command from `env`.
///
/// # Errors
/// Returns `AuthenticatorUnavailable` when the authenticator does not open.
pub fn bridge<E: Env>(env: &mut E) -> Result<EnvBridge<E>, crate::error::CliError> {
    let clock = env.clock();
    env.authenticator().map(|port| {
        OwnerBridge::new(
            DirectHost::new(port, clock.clone()),
            env.random(),
            clock,
            BridgeConfig::default(),
        )
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
