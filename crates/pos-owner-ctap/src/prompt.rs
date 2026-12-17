use std::time::Instant;

use pos_owner_bridge::{BridgeError, MonotonicClock};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub const MAX_PIN_BYTES: usize = 63;

pub const MIN_PIN_CODE_POINTS: usize = 4;

pub struct PinBuffer {
    bytes: Zeroizing<[u8; MAX_PIN_BYTES + 1]>,
    length: usize,
}

impl Default for PinBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PinBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new([0; MAX_PIN_BYTES + 1]),
            length: 0,
        }
    }

    pub fn push(&mut self, byte: u8) -> bool {
        if self.length >= MAX_PIN_BYTES {
            return false;
        }
        self.bytes[self.length] = byte;
        self.length += 1;
        true
    }

    pub(crate) fn normalized(&self) -> Option<Self> {
        let text = std::str::from_utf8(&self.bytes[..self.length]).ok()?;
        let mut nfc = Self::new();
        let mut points = 0;
        let fits = text.nfc().all(|point| {
            points += 1;
            let mut utf8 = Zeroizing::<[u8; 4]>::default();
            point
                .encode_utf8(utf8.as_mut_slice())
                .bytes()
                .all(|byte| nfc.push(byte))
        });
        (fits && points >= MIN_PIN_CODE_POINTS).then_some(nfc)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice {
    Touch,
    UserVerification { retries: u64 },
    PinBlocked,
}

pub trait PinPrompt {
    /// # Errors
    /// Returns `Lifecycle(InteractionTimeout)` at deadline, `Unavailable(InterfaceUnavailable)`
    /// without a terminal, or `Lifecycle(ClientFailed)` on cancel or overlong PIN.
    fn read_pin(
        &mut self,
        retries: u64,
        pin: &mut PinBuffer,
        deadline: Instant,
        clock: &dyn MonotonicClock,
    ) -> Result<(), BridgeError>;

    fn notice(&mut self, notice: Notice);
}
