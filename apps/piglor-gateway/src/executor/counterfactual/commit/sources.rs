//! The store values a plan and a Fork provenance record bind.
//!
//! They are read from the room revision and the parent Timeline, so the
//! commit and a later rebuild of the same claim read the same values here.

use pos_core::{EntityId, ErasureHostErrorV1, Seq, TimelineId};
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1};

use crate::executor::{
    counterfactual::records::{ParentCutV1, RoomRevisionRefV1},
    scenario_room::{bound_revision, RoomStoreErrorV1},
};

/// The values of one room revision and parent cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitSourcesV1 {
    /// The room revision's descriptor hash.
    pub descriptor_hash: [u8; 32],
    /// The room revision's scheduler seed.
    pub scheduler_seed: [u8; 32],
    /// The room revision's Plugin composition hash.
    pub plugin_composition_hash: [u8; 32],
    /// The parent Timeline's chain hash at the cut.
    pub parent_cut_digest: [u8; 32],
}

/// Why the values of a room revision and parent cut were not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitSourcesErrorV1 {
    /// No listed revision of the room has the referenced provenance digest.
    RoomNotFound,
    /// The room revision did not decode.
    RoomUnreadable,
    /// The host refused or failed the room read.
    Room(ErasureHostErrorV1),
    /// The parent Timeline refused the read at the cut.
    Parent(ConsentSnapshotReadErrorV1<ErasureHostErrorV1>),
}

fn room_failure(error: &RoomStoreErrorV1) -> CommitSourcesErrorV1 {
    match error {
        RoomStoreErrorV1::NotFound => CommitSourcesErrorV1::RoomNotFound,
        RoomStoreErrorV1::Store(error) => CommitSourcesErrorV1::Room(error.into()),
        _ => CommitSourcesErrorV1::RoomUnreadable,
    }
}

/// Read the values of the referenced room revision and parent cut.
///
/// # Errors
/// The [`CommitSourcesErrorV1`] of the room read, then of the parent read.
pub fn load_commit_sources(
    host: &mut ErasureExecutionHostV1,
    room: &RoomRevisionRefV1,
    parent_cut: &ParentCutV1,
) -> Result<CommitSourcesV1, CommitSourcesErrorV1> {
    let descriptor = bound_revision(
        host,
        EntityId::from_ulid(room.room_id),
        room.revision,
        room.provenance_digest,
    )
    .map_err(|error| room_failure(&error))?;
    let parent = TimelineId::from_ulid(parent_cut.timeline_id);
    let seq = Seq::from_u64(parent_cut.seq);
    host.read_fenced(|reads| reads.export_chain_hash_at(parent, seq))
        .map_err(CommitSourcesErrorV1::Parent)
        .map(|digest| CommitSourcesV1 {
            descriptor_hash: *descriptor.descriptor_hash().as_bytes(),
            scheduler_seed: descriptor.input().scheduler_seed,
            plugin_composition_hash: *descriptor.plugin_composition_hash().as_bytes(),
            parent_cut_digest: *digest.as_bytes(),
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
