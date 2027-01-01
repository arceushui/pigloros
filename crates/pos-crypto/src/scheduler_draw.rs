//! The draw of one named random stream from the scheduler's master seed.

use crate::subject_cbor::{byte_string, head, text, unsigned};
use hkdf::Hkdf;
use sha2::Sha256;

/// Where one draw is taken.
///
/// Nothing here depends on the content of a request, on Event sequence numbers
/// or on how many draws came before.
#[derive(Clone, Copy, Debug)]
pub struct DrawCoordinatesV1<'a> {
    pub run_id: [u8; 16],
    pub tick: u64,
    pub phase: u64,
    pub agent_id: [u8; 16],
    /// A registered stream name.
    pub stream_name: &'a str,
    pub ordinal: u16,
}

impl DrawCoordinatesV1<'_> {
    /// The canonical CBOR HKDF context.
    fn context(&self) -> Vec<u8> {
        let mut context = Vec::new();
        head(&mut context, 4, 5);
        byte_string(&mut context, &self.run_id);
        unsigned(&mut context, self.tick);
        unsigned(&mut context, self.phase);
        byte_string(&mut context, &self.agent_id);
        head(&mut context, 4, 2);
        text(&mut context, self.stream_name);
        unsigned(&mut context, u64::from(self.ordinal));
        context
    }
}

/// The draw at `coordinates`, or `None` if the expansion fails.
///
/// It is the first 8 bytes, big-endian, of
/// `HKDF-SHA256(master_seed, coordinates)` with an empty salt.
#[must_use]
pub fn scheduler_draw(master_seed: &[u8; 32], coordinates: &DrawCoordinatesV1<'_>) -> Option<u64> {
    let mut draw = [0; 8];
    Hkdf::<Sha256>::new(None, master_seed)
        .expand(&coordinates.context(), &mut draw)
        .ok()
        .map(|()| u64::from_be_bytes(draw))
}
