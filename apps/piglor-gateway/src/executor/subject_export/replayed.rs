//! The export a Replay is admitted against and runs, rebuilt from its claim.

use std::time::Instant;

use pos_core::{EntityId, ErasureHostErrorV1, Event, EventId, TimelineId, TimelineMeta};
use pos_runtime::{
    ConsentSnapshotReadErrorV1, ErasureExecutionHostV1, ExportDataSourceV1, ExportExpectedFormV1,
    ExportReadBudgetV1, ExportReadErrorV1, ExportReplaySharedV1, ExportSealV1,
    ExportTimelineReadV1,
};

use super::{
    export_binding_digest, export_manifest_content, export_pinned_events, rebuild_subject_export,
    replay::export_loaded_seal, stored_subject_export, ExportLimitsV1, ExportResult,
    RebuiltExportV1, StoredExportV1,
};
use crate::subject_export::SubjectExportFailureV1;

/// Whose export a Replay names.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReplayExportQueryV1 {
    pub(crate) export_id: EventId,
    pub(crate) principal_id: [u8; 16],
    pub(crate) actor: EntityId,
}

/// What the claim of an export records, without rebuilding it.
#[derive(Clone, Debug)]
pub(crate) struct ReplayExportClaimV1 {
    /// The one consent the export was made under.
    pub(crate) consent_ref: EventId,
    /// The Timelines of the `events` members.
    pub(crate) events: Vec<TimelineId>,
    /// Every Timeline that was available when the export was made.
    pub(crate) sources: Vec<TimelineId>,
}

/// What an export holds to replay one of its Timelines.
#[derive(Clone, Debug)]
pub(crate) struct ReplayExportRecordV1 {
    pub(crate) shared: ExportReplaySharedV1,
    /// The canonical `ReproManifestV1`.
    pub(crate) manifest: Vec<u8>,
    pub(crate) expected_form: ExportExpectedFormV1,
    pub(crate) expected: [u8; 32],
    /// The digest of the Timeline's member.
    pub(crate) member_digest: [u8; 32],
}

/// The full logical history of one exported Timeline.
#[derive(Debug)]
pub(crate) struct ReplayHistoryV1 {
    pub(crate) meta: TimelineMeta,
    pub(crate) ancestry: Vec<TimelineMeta>,
    pub(crate) events: Vec<Event>,
}

/// One export rebuilt from its claim.
pub(crate) struct ReplayExportV1 {
    stored: StoredExportV1,
    rebuilt: RebuiltExportV1,
}

fn stored_export(
    host: &mut ErasureExecutionHostV1,
    query: ReplayExportQueryV1,
) -> ExportResult<StoredExportV1> {
    stored_subject_export(host, query.export_id, query.principal_id, query.actor)
}

/// The claim of the export `query` names.
///
/// # Errors
/// [`SubjectExportFailureV1::NotFound`] for no claim or another caller's, and
/// the failures of the read.
pub(crate) fn replay_export_claim(
    host: &mut ErasureExecutionHostV1,
    query: ReplayExportQueryV1,
) -> ExportResult<ReplayExportClaimV1> {
    stored_export(host, query).map(|stored| ReplayExportClaimV1 {
        consent_ref: stored.claim.consent_ref,
        events: export_pinned_events(&stored.claim, &stored.roots)
            .map(|pinned| pinned.timeline_id)
            .collect(),
        sources: stored
            .claim
            .timelines
            .iter()
            .filter(|pinned| pinned.available_at_creation)
            .map(|pinned| pinned.timeline_id)
            .collect(),
    })
}

/// Rebuild the export `query` names, as a read of it does.
///
/// # Errors
/// The failures of the lookup and of the rebuild.
pub(crate) fn rebuild_replay_export(
    host: &mut ErasureExecutionHostV1,
    query: ReplayExportQueryV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<ReplayExportV1> {
    stored_export(host, query).and_then(|stored| {
        rebuild_subject_export(host, &stored, limits, now)
            .map(|rebuilt| ReplayExportV1 { stored, rebuilt })
    })
}

impl ReplayExportV1 {
    /// The digest of the rebuilt manifest, as a page of the export reports it.
    pub(crate) fn manifest_digest(&self) -> [u8; 32] {
        export_manifest_content(&self.rebuilt.manifest_bytes).digest
    }

    /// The digest of the current mode binding.
    pub(crate) fn mode_digest(&self, host: &mut ErasureExecutionHostV1) -> ExportResult<[u8; 32]> {
        export_binding_digest(host.gateway_mode_binding())
    }

    fn member_digest(&self, timeline: TimelineId) -> Option<[u8; 32]> {
        self.rebuilt
            .members
            .iter()
            .filter(|member| member.row.source == ExportDataSourceV1::Timeline(timeline))
            .find_map(|member| member.row.content.map(|content| content.digest))
    }

    /// The record of `timeline`, if the export holds one.
    pub(crate) fn record(&self, timeline: TimelineId) -> Option<ReplayExportRecordV1> {
        let records = &self.rebuilt.records.as_ref()?.records;
        let entry = records
            .entries
            .iter()
            .find(|entry| entry.timeline_id == timeline)?;
        records
            .shared
            .clone()
            .zip(self.member_digest(timeline))
            .map(|(shared, member_digest)| ReplayExportRecordV1 {
                shared,
                manifest: entry.manifest.clone(),
                expected_form: entry.expected_form,
                expected: entry.expected,
                member_digest,
            })
    }

    /// The seal of the export, `None` once it has none to open.
    ///
    /// # Errors
    /// The failures of the seal store.
    pub(crate) fn seal(
        &self,
        host: &mut ErasureExecutionHostV1,
    ) -> ExportResult<Option<ExportSealV1>> {
        let actor = self.stored.claim.actor_entity_id;
        self.stored.seal_id.map_or(Ok(None), |seal_id| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.with_export_seals(|port| port.load_export_seal_of(seal_id, actor))
                })
                .map_err(SubjectExportFailureV1::from)
                .and_then(export_loaded_seal)
        })
    }

    /// The full history of the `events` member `timeline`, inherited Events
    /// included, under `budget`.
    ///
    /// # Errors
    /// [`ExportReadErrorV1::Incomplete`] for a Timeline without a readable
    /// member, and the failures of the reads.
    pub(crate) fn history(
        &self,
        host: &mut ErasureExecutionHostV1,
        timeline: TimelineId,
        budget: &mut ExportReadBudgetV1,
    ) -> Result<ReplayHistoryV1, ExportReadErrorV1> {
        let read = self
            .rebuilt
            .members
            .iter()
            .filter(|member| member.row.source == ExportDataSourceV1::Timeline(timeline))
            .find_map(|member| member.read.as_ref())
            .ok_or(ExportReadErrorV1::Incomplete)?;
        let ancestry = host
            .read_fenced(|reads| reads.fork_ancestry(timeline))
            .map_err(ancestry_error)?;
        let own = ExportTimelineReadV1 {
            events: read.events.clone(),
        };
        host.read_sender()
            .map_err(ExportReadErrorV1::Host)
            .and_then(|mut reads| reads.read_export_logical_history(&read.meta, own, budget))
            .map(|events| ReplayHistoryV1 {
                meta: read.meta.clone(),
                ancestry,
                events,
            })
    }
}

/// Whether `error` says an erasure reached what was read.
pub(crate) const fn is_erased_history(error: &ExportReadErrorV1) -> bool {
    matches!(
        error,
        ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen) | ExportReadErrorV1::Incomplete
    )
}

/// The read error of an ancestry read that was refused.
const fn ancestry_error(
    error: ConsentSnapshotReadErrorV1<ErasureHostErrorV1>,
) -> ExportReadErrorV1 {
    match error {
        ConsentSnapshotReadErrorV1::Host(error) | ConsentSnapshotReadErrorV1::Read(error) => {
            ExportReadErrorV1::Host(error)
        }
        ConsentSnapshotReadErrorV1::Authority(refusal) => ExportReadErrorV1::Consent(refusal),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::ConsentAuthorityErrorV1;

    use super::*;

    #[test]
    fn an_ancestry_refusal_keeps_its_cause() {
        let frozen = ErasureHostErrorV1::AccessFrozen;
        for error in [
            ConsentSnapshotReadErrorV1::Host(frozen),
            ConsentSnapshotReadErrorV1::Read(frozen),
        ] {
            assert!(is_erased_history(&ancestry_error(error)));
        }
        let refusal = ConsentAuthorityErrorV1::Quarantined;
        assert!(matches!(
            ancestry_error(ConsentSnapshotReadErrorV1::Authority(refusal)),
            ExportReadErrorV1::Consent(kept) if kept == refusal
        ));
    }
}
