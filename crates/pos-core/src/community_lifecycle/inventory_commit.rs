//! The `InventoryCommit` identity of one Commit (ADR-129 R16.2(2)).
//!
//! The digest names the exact set of ARD1 registrations a Commit transaction
//! commits and the inventory generation step it makes. It carries no
//! authority: the Commit writer re-derives it from its own transaction.

use super::{digest, CommunityLifecycleErrorV1 as Error, Result};
use crate::{encode_bytes, encode_hash, encode_head, ErasureArtifactClassV1, Hash, TimelineId};

/// One ARD1 registration the Commit transaction commits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommunityInventoryRefV1 {
    /// The registered artifact's class.
    pub artifact_class: ErasureArtifactClassV1,
    /// The registered artifact's digest.
    pub artifact_digest: Hash,
    /// The registration address of the ARD1.
    pub registration_address: Hash,
    /// The value the extractor derived for `required`.
    pub required: bool,
}

impl CommunityInventoryRefV1 {
    fn key(&self) -> (u64, &[u8; 32], &[u8; 32]) {
        (
            u64::from(self.artifact_class),
            self.artifact_digest.as_bytes(),
            self.registration_address.as_bytes(),
        )
    }

    fn encode(&self, out: &mut Vec<u8>) {
        encode_head(out, 4, 4);
        encode_head(out, 0, u64::from(self.artifact_class));
        encode_hash(out, self.artifact_digest);
        encode_hash(out, self.registration_address);
        out.push(if self.required { 0xf5 } else { 0xf4 });
    }
}

/// Derive `BLAKE3("PiglorOS.Community.InventoryCommit.v1\0" || preimage)`,
/// where the preimage is the preferred definite array
/// `[T, G, prior, prior + 1, refs, dispositions]`.
///
/// `refs` must be sorted by class, then digest, then address, bytewise, with
/// no duplicates. `dispositions` must be empty in V1; the parameter exists
/// only so that a nonempty list is refused.
///
/// # Errors
/// Returns `InvalidBinding` for a zero Timeline or generation or a nonempty
/// disposition list; then `BoundsExceeded` when `prior + 1` overflows; then
/// `InvalidBinding` for unsorted or duplicate refs. The first failing check
/// in that order wins.
pub fn community_inventory_commit_digest_v1(
    timeline: TimelineId,
    generation: [u8; 16],
    prior: u64,
    refs: &[CommunityInventoryRefV1],
    dispositions: &[Hash],
) -> Result<Hash> {
    check_identity(timeline, generation, dispositions)?;
    let next = prior.checked_add(1).ok_or(Error::BoundsExceeded)?;
    check_order(refs)?;
    let mut out = Vec::with_capacity(80 + refs.len() * 74);
    encode_head(&mut out, 4, 6);
    encode_bytes(&mut out, &timeline.inner().to_bytes(), 2);
    encode_bytes(&mut out, &generation, 2);
    encode_head(&mut out, 0, prior);
    encode_head(&mut out, 0, next);
    encode_head(&mut out, 4, refs.len() as u64);
    for entry in refs {
        entry.encode(&mut out);
    }
    encode_head(&mut out, 4, 0);
    Ok(digest(b"PiglorOS.Community.InventoryCommit.v1\0", &out))
}

fn check_identity(timeline: TimelineId, generation: [u8; 16], dispositions: &[Hash]) -> Result<()> {
    if timeline.inner().to_bytes() == [0; 16] || generation == [0; 16] || !dispositions.is_empty() {
        Err(Error::InvalidBinding)
    } else {
        Ok(())
    }
}

fn check_order(refs: &[CommunityInventoryRefV1]) -> Result<()> {
    for pair in refs.windows(2) {
        if pair[0].key() >= pair[1].key() {
            return Err(Error::InvalidBinding);
        }
    }
    Ok(())
}
