//! The store values a plan and a Fork provenance record bind.
//!
//! They are read from the room revision and the parent Timeline, so the
//! commit and a later rebuild of the same claim can read the same values here.

use pos_core::{ConsentAuthorityErrorV1, CoreError, EntityId, ErasureHostErrorV1, Seq, TimelineId};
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

/// The values of one room revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomSourcesV1 {
    /// The descriptor hash.
    pub descriptor_hash: [u8; 32],
    /// The scheduler seed.
    pub scheduler_seed: [u8; 32],
    /// The Plugin composition hash.
    pub plugin_composition_hash: [u8; 32],
}

/// Why the values of a room revision were not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomSourcesErrorV1 {
    /// No listed revision of the room has the referenced provenance digest.
    NotFound,
    /// The room revision did not decode.
    Unreadable,
    /// The host refused or failed the room read.
    Host(ErasureHostErrorV1),
    /// The consent authority refused the room read.
    Authority(ConsentAuthorityErrorV1),
}

/// Why the values of a room revision and parent cut were not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitSourcesErrorV1 {
    /// The room revision was not read.
    Room(RoomSourcesErrorV1),
    /// The parent Timeline refused the read at the cut.
    Parent(ConsentSnapshotReadErrorV1<ErasureHostErrorV1>),
}

fn room_failure(error: &RoomStoreErrorV1) -> RoomSourcesErrorV1 {
    match error {
        RoomStoreErrorV1::NotFound => RoomSourcesErrorV1::NotFound,
        RoomStoreErrorV1::Store(CoreError::ConsentAuthority(error)) => {
            RoomSourcesErrorV1::Authority(*error)
        }
        RoomStoreErrorV1::Store(error) => RoomSourcesErrorV1::Host(error.into()),
        _ => RoomSourcesErrorV1::Unreadable,
    }
}

/// Read the values of the referenced room revision.
///
/// # Errors
/// The [`RoomSourcesErrorV1`] of the read.
pub fn load_room_sources(
    host: &mut ErasureExecutionHostV1,
    room: &RoomRevisionRefV1,
) -> Result<RoomSourcesV1, RoomSourcesErrorV1> {
    bound_revision(
        host,
        EntityId::from_ulid(room.room_id),
        room.revision,
        room.provenance_digest,
    )
    .map_err(|error| room_failure(&error))
    .map(|descriptor| RoomSourcesV1 {
        descriptor_hash: *descriptor.descriptor_hash().as_bytes(),
        scheduler_seed: descriptor.input().scheduler_seed,
        plugin_composition_hash: *descriptor.plugin_composition_hash().as_bytes(),
    })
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
    let room = load_room_sources(host, room).map_err(CommitSourcesErrorV1::Room)?;
    let parent = TimelineId::from_ulid(parent_cut.timeline_id);
    let seq = Seq::from_u64(parent_cut.seq);
    host.read_fenced(|reads| reads.export_chain_hash_at(parent, seq))
        .map_err(CommitSourcesErrorV1::Parent)
        .map(|digest| CommitSourcesV1 {
            descriptor_hash: room.descriptor_hash,
            scheduler_seed: room.scheduler_seed,
            plugin_composition_hash: room.plugin_composition_hash,
            parent_cut_digest: *digest.as_bytes(),
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
