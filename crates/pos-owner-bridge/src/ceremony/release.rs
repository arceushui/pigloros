use pos_owner_bridge_codec::ControlState;

use crate::{BridgeError, OwnerWebSurface, ProtocolCode, SurfaceError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReleaseMode {
    Timing,
    Terminal,
}

const UNEXPECTED_STATE: BridgeError = BridgeError::Protocol(ProtocolCode::UnexpectedState);

#[must_use]
pub(super) const fn reachable(from: ControlState, to: ControlState) -> bool {
    use ControlState::{Empty, Failed, Ready, Received, Writing};
    match from {
        Empty => matches!(to, Received | Writing | Ready | Failed),
        Received => matches!(to, Writing | Ready | Failed),
        Writing => matches!(to, Ready | Failed),
        _ => false,
    }
}

/// # Errors
///
/// Returns the surface's classified failure, or `Protocol(UnexpectedState)` for a value
/// outside `0..=7`.
pub(super) fn read_state(surface: &dyn OwnerWebSurface) -> Result<ControlState, BridgeError> {
    let word = surface.reply_load_state().map_err(SurfaceError::error)?;
    ControlState::try_from(word).or(Err(UNEXPECTED_STATE))
}

fn attempt(
    surface: &dyn OwnerWebSurface,
    previous: &mut ControlState,
    first: bool,
    mode: ReleaseMode,
) -> Option<Result<Option<ControlState>, BridgeError>> {
    let observed = match read_state(surface) {
        Ok(observed) => observed,
        Err(error) => return Some(Err(error)),
    };
    let legal = if first {
        observed == *previous || reachable(*previous, observed)
    } else {
        reachable(*previous, observed)
    };
    if !legal {
        return Some(Err(UNEXPECTED_STATE));
    }
    if mode == ReleaseMode::Timing && observed != ControlState::Empty {
        return Some(Ok(Some(observed)));
    }
    match surface.reply_compare_exchange(observed as u32, ControlState::ReleaseRequested as u32) {
        Ok(true) => Some(Ok(None)),
        Ok(false) => {
            *previous = observed;
            None
        }
        Err(error) => Some(Err(error.error())),
    }
}

/// # Errors
///
/// Returns `Protocol(UnexpectedState)` on an illegal observation, or the surface's classified
/// failure. The caller must then stop using the state word.
pub(super) fn release_loop(
    surface: &dyn OwnerWebSurface,
    known: ControlState,
    mode: ReleaseMode,
) -> Result<Option<ControlState>, BridgeError> {
    let mut previous = known;
    let mut first = true;
    loop {
        if let Some(outcome) = attempt(surface, &mut previous, first, mode) {
            return outcome;
        }
        first = false;
    }
}

#[cfg(test)]
mod tests;
