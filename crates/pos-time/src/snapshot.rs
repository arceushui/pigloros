use std::collections::HashMap;

use pos_core::{CoreError, EntityId, Seq, StateRegistry, TimelineId, WorldReplayClosureV1};
use pos_runtime::ErasureReadSenderV1;
use pos_state::ProjectionRegistry;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub timeline: TimelineId,
    pub at_seq: Seq,
    pub registry: HashMap<String, StateRegistry>,
    pub inventory_generation: [u8; 32],
}

/// # Errors
/// Always returns [`CoreError::ArtifactUnavailable`].
pub const fn snapshot(
    _sender: &ErasureReadSenderV1<'_>,
    _timeline: TimelineId,
    _registry: &ProjectionRegistry,
    _closure: &WorldReplayClosureV1,
) -> Result<Snapshot, CoreError> {
    Err(CoreError::ArtifactUnavailable)
}

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("snapshot artifact is unavailable for authoritative use")]
    ArtifactUnavailable,
    #[error("snapshot inventory generation is stale")]
    StaleGeneration,
    #[error("host or store error: {0}")]
    Store(CoreError),
    #[error("snapshot inconsistent: entity {entity:?} differs")]
    Inconsistent { entity: EntityId },
    #[error("snapshot contains state outside the current Timeline replay")]
    InconsistentState,
    #[error("snapshot sequence is beyond the Timeline's logical head")]
    SequenceBeyondHead,
}

impl From<CoreError> for SnapshotError {
    fn from(error: CoreError) -> Self {
        if matches!(error, CoreError::ArtifactUnavailable) {
            Self::ArtifactUnavailable
        } else {
            Self::Store(error)
        }
    }
}

/// # Errors
/// Always returns [`SnapshotError::ArtifactUnavailable`].
pub const fn verify_snapshot_consistency(
    _sender: &ErasureReadSenderV1<'_>,
    _snap: &Snapshot,
    _registry: &ProjectionRegistry,
    _closure: &WorldReplayClosureV1,
) -> Result<(), SnapshotError> {
    Err(SnapshotError::ArtifactUnavailable)
}
