//! The bounds of one volume of a series, and where it ends.
//!
//! A volume holds the longest run of items from its start that keeps its
//! encoded bytes, its read bytes, its members and its produced-under epochs
//! within their limits. A bound that is reached ends the volume; it refuses
//! nothing.

use std::{collections::BTreeSet, num::NonZeroU64};

use pos_core::{GatewayModeBindingPortV1, Seq, TimelineId};
use pos_runtime::{ExportPartPositionV1, ExportPositionV1};

use super::{build::ExportItemV1, BuildResult, ExportBuildErrorV1, ExportLimitsV1};

/// The state of a volume before the Timeline a build is in.
#[derive(Clone, Debug, Default)]
pub(super) struct ExportMarkV1 {
    pub(super) members: usize,
    pub(super) total: usize,
    read: u64,
    epochs: BTreeSet<NonZeroU64>,
}

/// What a build that makes a claim has taken into its volume.
#[derive(Debug, Default)]
pub(super) struct ExportVolumeV1 {
    pub(super) read: u64,
    pub(super) epochs: BTreeSet<NonZeroU64>,
    pub(super) mark: ExportMarkV1,
    /// The first item the volume does not take, once a bound ended it.
    pub(super) next: Option<ExportPositionV1>,
    pub(super) full: bool,
}

/// What the next member would bring into a volume.
#[derive(Clone, Copy, Debug)]
pub(super) struct ExportAddedV1 {
    /// The members and encoded bytes of the volume with it.
    pub(super) members: usize,
    pub(super) total: usize,
    pub(super) cost: u64,
    pub(super) epoch: Option<NonZeroU64>,
}

impl ExportVolumeV1 {
    /// Remember the volume as it is before the next Timeline.
    pub(super) fn mark_timeline(&mut self, members: usize, total: usize) {
        self.mark = ExportMarkV1 {
            members,
            total,
            read: self.read,
            epochs: self.epochs.clone(),
        };
    }

    /// Forget what the Timeline that is dropped added.
    pub(super) fn restore_mark(&mut self) {
        self.read = self.mark.read;
        self.epochs.clone_from(&self.mark.epochs);
    }

    /// End the volume before `next`.
    pub(super) const fn end(&mut self, next: ExportPositionV1) {
        self.next = Some(next);
        self.full = true;
    }

    /// Whether a member that brings `added` keeps every bound.
    pub(super) fn admits(&self, added: ExportAddedV1, limits: &ExportLimitsV1) -> bool {
        let epochs = self.epochs.len()
            + usize::from(
                added
                    .epoch
                    .is_some_and(|epoch| !self.epochs.contains(&epoch)),
            );
        [
            added.members <= limits.data_members,
            added.total <= limits.bytes,
            self.read.saturating_add(added.cost) <= limits.read_bytes,
            epochs <= limits.mode_profiles,
        ]
        .into_iter()
        .all(std::convert::identity)
    }
}

/// The position of the part of a Timeline whose first row is `first`.
pub(super) const fn export_part_position(
    timeline_id: TimelineId,
    (first, local_head): (u64, u64),
    ensemble: bool,
) -> ExportPositionV1 {
    let part = ExportPartPositionV1 {
        timeline_id,
        first_local_seq: first,
        local_head: if first > 1 { Some(local_head) } else { None },
    };
    if ensemble {
        ExportPositionV1::Root(part)
    } else {
        ExportPositionV1::Timeline(part)
    }
}

/// The position of an item no part of which was taken.
pub(super) const fn export_item_position(item: ExportItemV1) -> ExportPositionV1 {
    match item {
        ExportItemV1::Timeline {
            id,
            first,
            local_head,
            ensemble,
            ..
        } => export_part_position(id, (first, local_head), ensemble),
        ExportItemV1::Revision { key, .. } => ExportPositionV1::Revision(key),
    }
}

/// How many of the `count` commits from local sequence `first` of `timeline`
/// keep `epochs` within `maximum` distinct ones; their epochs are added.
///
/// # Errors
/// The failures of the binding port.
pub(super) fn export_epoch_fit(
    binding: &dyn GatewayModeBindingPortV1,
    timeline: TimelineId,
    (first, count): (u64, u64),
    (epochs, maximum): (&mut BTreeSet<NonZeroU64>, usize),
) -> BuildResult<u64> {
    if count == 0 {
        return Ok(0);
    }
    let last = first.saturating_add(count - 1);
    let found = binding
        .load_commit_epochs(timeline, Seq::from_u64(first), Seq::from_u64(last))
        .map_err(ExportBuildErrorV1::Binding)?;
    if epochs.union(&found).count() <= maximum {
        epochs.extend(found);
        return Ok(count);
    }
    for kept in 0..count {
        let epoch = binding
            .load_commit_epoch(timeline, Seq::from_u64(first.saturating_add(kept)))
            .map_err(ExportBuildErrorV1::Binding)?;
        if let Some(epoch) = epoch {
            if !epochs.contains(&epoch) && epochs.len() >= maximum {
                return Ok(kept);
            }
            epochs.insert(epoch);
        }
    }
    Ok(count)
}
