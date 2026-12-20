#![cfg(any(test, feature = "test-support"))]

use std::time::Instant;

use crate::{BridgeError, MonotonicClock, ReplyImage, RequestImage};

pub trait OwnerAuthenticatorPort {
    /// # Errors
    ///
    /// Returns the classified failure: `Lifecycle(ClientFailed)` for
    /// CTAP and transport errors, `Lifecycle(InteractionTimeout)` at the deadline,
    /// `Unavailable(PrfUnsupported)` for an authenticator that fails the capability check or
    /// returns no usable `hmac-secret` output, and `Unavailable(InterfaceUnavailable)` when no
    /// terminal can take the PIN.
    fn perform(
        &mut self,
        request: &RequestImage,
        reply: &mut ReplyImage,
        deadline: Instant,
        clock: &dyn MonotonicClock,
    ) -> Result<usize, BridgeError>;
}
