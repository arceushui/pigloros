use std::fmt;

use zeroize::Zeroizing;

pub struct PrfOutput<'a> {
    slot: &'a Zeroizing<[u8; 32]>,
}

impl<'a> PrfOutput<'a> {
    #[must_use]
    pub const fn new(slot: &'a Zeroizing<[u8; 32]>) -> Self {
        Self { slot }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.slot
    }
}

impl fmt::Debug for PrfOutput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrfOutput(<redacted>)")
    }
}
