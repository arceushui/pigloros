//! The bytes behind the `provenance.digest` of an evidence resource, and the
//! digest of the Fork generations its cursors pin.

use pos_runtime::community_plugin_host::cbor;
use ulid::Ulid;

/// The domain of the provenance digest.
const PROVENANCE_DOMAIN: &[u8] = b"PiglorOS.GatewayPreviewEvidenceProvenance.v1\0";
/// The domain of the Fork generations digest.
const GENERATIONS_DOMAIN: &[u8] = b"PiglorOS.GatewayPreviewEvidenceForks.v1\0";
/// The CBOR null.
const NULL: u8 = 0xf6;

/// What the provenance digest covers of one Fork.
#[derive(Clone, Copy, Debug)]
pub(super) struct ForkLineV1 {
    /// The state of the Fork.
    pub(super) state: &'static str,
    /// Its committed generation.
    pub(super) fork_generation: Option<u64>,
    /// The digest of its disclosed result.
    pub(super) result: Option<[u8; 32]>,
}

fn put_digest(out: &mut Vec<u8>, digest: &[u8; 32]) {
    cbor::text(out, blake3::Hash::from_bytes(*digest).to_hex().as_str());
}

fn put_generation(out: &mut Vec<u8>, generation: Option<u64>) {
    match generation {
        Some(generation) => cbor::unsigned(out, generation),
        None => out.push(NULL),
    }
}

/// One `[ordinal, state, fork_generation, result digest]` line.
fn put_fork(out: &mut Vec<u8>, ordinal: u64, fork: &ForkLineV1) {
    cbor::array(out, 4);
    cbor::unsigned(out, ordinal);
    cbor::text(out, fork.state);
    put_generation(out, fork.fork_generation);
    match &fork.result {
        Some(result) => put_digest(out, result),
        None => out.push(NULL),
    }
}

/// The provenance digest of the evidence of the preview whose own digest is
/// `preview`.
///
/// The hashed bytes are the domain, then the canonical CBOR array of the
/// preview's digest and either null or the array of the ensemble claim ID and
/// every Fork's `[ordinal, state, fork_generation, result digest]` in ordinal
/// order. IDs are ULID text and digests lower-case hex text.
pub(super) fn evidence_digest(
    preview: &[u8; 32],
    ensemble: Option<(Ulid, &[ForkLineV1])>,
) -> [u8; 32] {
    let mut out = PROVENANCE_DOMAIN.to_vec();
    cbor::array(&mut out, 2);
    put_digest(&mut out, preview);
    match ensemble {
        Some((claim_event_id, forks)) => {
            cbor::array(&mut out, 2);
            cbor::text(&mut out, &claim_event_id.to_string());
            cbor::array(&mut out, forks.len());
            for (ordinal, fork) in (0..).zip(forks) {
                put_fork(&mut out, ordinal, fork);
            }
        }
        None => out.push(NULL),
    }
    *blake3::hash(&out).as_bytes()
}

/// The hex digest of every Fork generation in ordinal order.
pub(super) fn generations_digest(forks: &[ForkLineV1]) -> String {
    let mut out = GENERATIONS_DOMAIN.to_vec();
    cbor::array(&mut out, forks.len());
    for fork in forks {
        put_generation(&mut out, fork.fork_generation);
    }
    blake3::hash(&out).to_hex().to_string()
}
