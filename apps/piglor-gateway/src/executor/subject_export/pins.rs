//! What a build pins before it reads any content, and the check that it still
//! holds.
//!
//! Nothing here opens an Event or a revision: each row is asked only whether it
//! is readable and under whose person key it is written.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::AtomicBool, Arc},
    time::Instant,
};

use pos_core::{
    CoreError, EntityId, ErasureHostErrorV1, ExportSealErrorV1, GatewayRevisionErrorV1,
    GatewayRevisionKeyV1, TimelineId, TimelineMeta,
};
use pos_runtime::{
    ErasureExecutionHostV1, ExportPersonKeyV1, ExportReadBudgetV1, ExportReadErrorV1,
    ExportRevisionRowV1, OpenedDataHoldV1,
};

use super::ExportResult;
use crate::{executor::consent_read::is_frozen, subject_export::SubjectExportFailureV1};

/// Which stored row a build pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ExportRowIdV1 {
    Timeline(TimelineId),
    Revision(GatewayRevisionKeyV1),
    Seal([u8; 16]),
}

/// What the store answers for one row without opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExportRowStateV1 {
    Readable,
    /// An erasure fence refuses it.
    Frozen,
    /// The store hides it for geographic evidence.
    Hidden,
    /// Its content is erased or absent.
    Erased,
}

/// One pinned row.
#[derive(Clone, Debug)]
pub(super) struct ExportRowV1 {
    pub(super) state: ExportRowStateV1,
    pub(super) key: Option<ExportPersonKeyV1>,
    /// The metadata of a Timeline the store finds.
    pub(super) meta: Option<TimelineMeta>,
}

impl ExportRowV1 {
    /// Whether the build may open the row's content.
    pub(super) fn readable(&self) -> bool {
        self.state == ExportRowStateV1::Readable && self.key.is_none_or(|key| key.active)
    }
}

/// The pinned rows of one build of `actor`'s export.
#[derive(Debug)]
pub(super) struct ExportPinsV1 {
    actor: EntityId,
    rows: BTreeMap<ExportRowIdV1, ExportRowV1>,
}

impl ExportPinsV1 {
    pub(super) const fn new(actor: EntityId) -> Self {
        Self {
            actor,
            rows: BTreeMap::new(),
        }
    }

    /// Pin `timeline` and every ancestor of it.
    ///
    /// # Errors
    /// The failures of the reads.
    pub(super) fn pin_timeline(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        timeline: TimelineId,
    ) -> ExportResult<()> {
        let mut next = Some(timeline);
        while let Some(id) =
            next.filter(|id| !self.rows.contains_key(&ExportRowIdV1::Timeline(*id)))
        {
            let row = observe_timeline(host, id)?;
            next = parent_of(row.meta.as_ref());
            self.rows.insert(ExportRowIdV1::Timeline(id), row);
        }
        Ok(())
    }

    /// Pin the revision or seal row `id`.
    ///
    /// # Errors
    /// The failures of the read.
    pub(super) fn pin_row(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        id: ExportRowIdV1,
    ) -> ExportResult<()> {
        observe(host, id, self.actor).map(|row| {
            self.rows.insert(id, row);
        })
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn freeze_for_test(&mut self, id: ExportRowIdV1) {
        if let Some(row) = self.rows.get_mut(&id) {
            row.state = ExportRowStateV1::Frozen;
        }
    }

    /// Keep the rows of `timelines` with their ancestors, of `revisions` and
    /// of the seal.
    pub(super) fn retain_taken(
        &mut self,
        timelines: &BTreeSet<TimelineId>,
        revisions: &BTreeSet<GatewayRevisionKeyV1>,
    ) {
        let mut chained = BTreeSet::new();
        for timeline in timelines {
            let mut next = Some(*timeline);
            while let Some(id) = next.filter(|id| chained.insert(*id)) {
                next = self
                    .row(ExportRowIdV1::Timeline(id))
                    .and_then(|row| parent_of(row.meta.as_ref()));
            }
        }
        self.rows.retain(|id, _| match id {
            ExportRowIdV1::Timeline(timeline) => chained.contains(timeline),
            ExportRowIdV1::Revision(key) => revisions.contains(key),
            ExportRowIdV1::Seal(_) => true,
        });
    }

    pub(super) fn row(&self, id: ExportRowIdV1) -> Option<&ExportRowV1> {
        self.rows.get(&id)
    }

    /// The pinned chain from `timeline` up to its root, or `None` when a
    /// Timeline of it was not readable.
    pub(super) fn ancestry(&self, timeline: TimelineId) -> Option<Vec<TimelineMeta>> {
        let mut chain = Vec::new();
        let mut next = Some(timeline);
        while let Some(id) = next {
            let meta = self
                .row(ExportRowIdV1::Timeline(id))
                .filter(|row| row.readable())
                .and_then(|row| row.meta.clone())?;
            next = parent_of(Some(&meta));
            chain.push(meta);
        }
        Some(chain)
    }

    /// The row check: whether every pinned row still answers as it did.
    ///
    /// # Errors
    /// The failures of the reads.
    pub(super) fn unchanged(&self, host: &mut ErasureExecutionHostV1) -> ExportResult<bool> {
        for (id, pinned) in &self.rows {
            let now = observe(host, *id, self.actor)?;
            if (now.state, now.key) != (pinned.state, pinned.key) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Hold each readable pinned Timeline, and each person under whose key a
    /// readable row is written, so that a key step waits for the build and
    /// sets `stop`.
    pub(super) fn holds(
        &self,
        host: &ErasureExecutionHostV1,
        stop: &Arc<AtomicBool>,
    ) -> Vec<OpenedDataHoldV1> {
        let readable = self.rows.iter().filter(|(_, row)| row.readable());
        let persons: BTreeSet<EntityId> = readable
            .clone()
            .filter_map(|(_, row)| row.key.map(|key| key.person))
            .collect();
        readable
            .filter_map(|(id, _)| match id {
                ExportRowIdV1::Timeline(timeline) => Some(*timeline),
                ExportRowIdV1::Revision(_) | ExportRowIdV1::Seal(_) => None,
            })
            .map(|timeline| host.hold_opened_data(timeline, Arc::clone(stop)))
            .chain(
                persons
                    .into_iter()
                    .map(|person| host.hold_opened_person_data(person, Arc::clone(stop))),
            )
            .collect()
    }
}

fn parent_of(meta: Option<&TimelineMeta>) -> Option<TimelineId> {
    meta.and_then(|meta| meta.fork_point)
        .map(|(parent, _)| parent)
}

/// The row `id` as the store answers for it now.
fn observe(
    host: &mut ErasureExecutionHostV1,
    id: ExportRowIdV1,
    actor: EntityId,
) -> ExportResult<ExportRowV1> {
    match id {
        ExportRowIdV1::Timeline(timeline) => observe_timeline(host, timeline),
        ExportRowIdV1::Revision(key) => observe_revision(host, key),
        ExportRowIdV1::Seal(seal_id) => observe_seal(host, seal_id, actor),
    }
}

fn observe_timeline(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> ExportResult<ExportRowV1> {
    let found = host.read_fenced(|reads| reads.timeline(timeline));
    let (state, meta) = if is_frozen(&found) {
        (ExportRowStateV1::Frozen, None)
    } else {
        match found.map_err(SubjectExportFailureV1::from)? {
            None => (ExportRowStateV1::Hidden, None),
            Some(found) => (export_fence_state(host, &found.meta)?, Some(found.meta)),
        }
    };
    host.read_sender()
        .and_then(|mut reads| reads.export_timeline_key(timeline))
        .map_err(SubjectExportFailureV1::from)
        .map(|key| ExportRowV1 { state, key, meta })
}

/// Whether the `Export` ancestry fence lets `meta` be read: an empty read,
/// which opens no Event.
fn export_fence_state(
    host: &mut ErasureExecutionHostV1,
    meta: &TimelineMeta,
) -> ExportResult<ExportRowStateV1> {
    let mut budget = ExportReadBudgetV1 {
        deadline: Instant::now(),
        remaining_read_bytes: 0,
    };
    let probe = host
        .read_sender()
        .map_err(ExportReadErrorV1::Host)
        .and_then(|mut reads| reads.read_export_timeline_member(meta, 1, 0, &mut budget));
    match probe {
        Ok(_) => Ok(ExportRowStateV1::Readable),
        Err(ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen)) => {
            Ok(ExportRowStateV1::Frozen)
        }
        Err(error) => Err(export_probe_failure(error)),
    }
}

/// A probe reads nothing, so it meets no bound.
fn export_probe_failure(error: ExportReadErrorV1) -> SubjectExportFailureV1 {
    match error {
        ExportReadErrorV1::Host(error) => error.into(),
        ExportReadErrorV1::Consent(refusal) => {
            SubjectExportFailureV1::Store(CoreError::ConsentAuthority(refusal))
        }
        _ => SubjectExportFailureV1::Internal,
    }
}

fn observe_revision(
    host: &mut ErasureExecutionHostV1,
    key: GatewayRevisionKeyV1,
) -> ExportResult<ExportRowV1> {
    host.read_sender()
        .map_err(SubjectExportFailureV1::from)
        .and_then(|mut reads| {
            reads
                .export_revision_row(key)
                .map_err(export_revision_row_failure)
        })
        .and_then(export_revision_state)
}

/// A pinned revision is never deleted, so a missing one is damage.
const fn export_revision_state(row: ExportRevisionRowV1) -> ExportResult<ExportRowV1> {
    let (state, key) = match row {
        ExportRevisionRowV1::Missing => return Err(SubjectExportFailureV1::Internal),
        ExportRevisionRowV1::Erased => (ExportRowStateV1::Erased, None),
        ExportRevisionRowV1::Sealed(key) => (ExportRowStateV1::Readable, Some(key)),
    };
    Ok(ExportRowV1 {
        state,
        key,
        meta: None,
    })
}

fn export_revision_row_failure(error: GatewayRevisionErrorV1) -> SubjectExportFailureV1 {
    if matches!(error, GatewayRevisionErrorV1::InvalidRecord) {
        SubjectExportFailureV1::Internal
    } else {
        ErasureHostErrorV1::RecoveryUnavailable.into()
    }
}

fn observe_seal(
    host: &mut ErasureExecutionHostV1,
    seal_id: [u8; 16],
    actor: EntityId,
) -> ExportResult<ExportRowV1> {
    host.read_sender()
        .map_err(SubjectExportFailureV1::from)
        .and_then(|mut reads| {
            reads
                .export_seal_key(seal_id, actor)
                .map_err(export_seal_row_failure)
        })
        .map(|key| ExportRowV1 {
            state: key.map_or(ExportRowStateV1::Erased, |_| ExportRowStateV1::Readable),
            key,
            meta: None,
        })
}

fn export_seal_row_failure(error: ExportSealErrorV1) -> SubjectExportFailureV1 {
    if matches!(error, ExportSealErrorV1::Unavailable) {
        ErasureHostErrorV1::RecoveryUnavailable.into()
    } else {
        SubjectExportFailureV1::Internal
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::ConsentAuthorityErrorV1;

    use super::*;

    #[test]
    fn a_probe_failure_keeps_its_cause() {
        let text = |error| format!("{:?}", export_probe_failure(error));
        let host = ErasureHostErrorV1::RecoveryUnavailable;
        assert!(text(ExportReadErrorV1::Host(host)).starts_with("Store("));
        let refusal = ConsentAuthorityErrorV1::Quarantined;
        assert!(text(ExportReadErrorV1::Consent(refusal)).starts_with("Store(ConsentAuthority"));
        assert_eq!(text(ExportReadErrorV1::Incomplete), "Internal");
    }

    #[test]
    fn a_row_failure_is_damage_or_a_store_that_cannot_answer() {
        let revision = |error| format!("{:?}", export_revision_row_failure(error));
        assert_eq!(revision(GatewayRevisionErrorV1::InvalidRecord), "Internal");
        assert!(revision(GatewayRevisionErrorV1::Unavailable).starts_with("Store("));
        let seal = |error| format!("{:?}", export_seal_row_failure(error));
        assert_eq!(seal(ExportSealErrorV1::InvalidRecord), "Internal");
        assert!(seal(ExportSealErrorV1::Unavailable).starts_with("Store("));
        let missing = export_revision_state(ExportRevisionRowV1::Missing);
        assert!(matches!(missing, Err(SubjectExportFailureV1::Internal)));
    }
}
