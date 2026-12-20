use pos_owner_bridge_codec::OwnerBridgeCodecError;

use crate::{BridgeError, ProtocolCode};

mod consume;
pub mod driver;
pub mod plan;
mod release;
pub mod timing;

#[cfg(test)]
mod tests;

#[must_use]
pub(crate) const fn protocol_from_codec(error: OwnerBridgeCodecError) -> BridgeError {
    let code = match error {
        OwnerBridgeCodecError::NonCanonicalCbor => ProtocolCode::NonCanonical,
        OwnerBridgeCodecError::BoundsExceeded
        | OwnerBridgeCodecError::BufferTooSmall
        | OwnerBridgeCodecError::InvalidControlBounds => ProtocolCode::LengthOutOfBounds,
        _ => ProtocolCode::Malformed,
    };
    BridgeError::Protocol(code)
}

#[must_use]
pub(crate) const fn reply_error_from_codec(error: OwnerBridgeCodecError) -> BridgeError {
    match error {
        OwnerBridgeCodecError::Verification(reason) => {
            BridgeError::from_verification_reason(reason)
        }
        other => protocol_from_codec(other),
    }
}
