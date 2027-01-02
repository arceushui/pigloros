//! The export a Replay is admitted against and runs, rebuilt from its claim.

use pos_core::{EntityId, ErasureHostErrorV1, EventId, TimelineId};
use pos_runtime::{
    export_timeline_digest_v1, ErasureExecutionHostV1, ExportDataSourceV1, ExportExpectedFormV1,
    ExportReadErrorV1, ExportReplaySharedV1, ExportSealV1,
};

use super::{
    export_binding_digest, export_manifest_content, export_pinned_events,
    replay::export_loaded_seal, stored_subject_export, ExportResult, RebuiltExportV1,
    StoredExportV1,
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
}

/// What an export holds to replay one of its Timelines.
#[derive(Clone, Debug)]
pub(crate) struct ReplayExportRecordV1 {
    pub(crate) shared: ExportReplaySharedV1,
    /// The canonical `ReproManifestV1`.
    pub(crate) manifest: Vec<u8>,
    pub(crate) expected_form: ExportExpectedFormV1,
    pub(crate) expected: [u8; 32],
    /// The Timeline digest over `part_digests`.
    pub(crate) member_digest: [u8; 32],
    /// The digest of each part of the Timeline, in order.
    pub(crate) part_digests: Vec<[u8; 32]>,
}

/// One export rebuilt from its claim.
pub(crate) struct ReplayExportV1 {
    stored: StoredExportV1,
    rebuilt: RebuiltExportV1,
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
    stored_subject_export(host, query.export_id, query.principal_id, query.actor).map(|stored| {
        ReplayExportClaimV1 {
            consent_ref: stored.claim.consent_ref,
            events: export_pinned_events(&stored.claim, &stored.roots)
                .map(|pinned| pinned.timeline_id)
                .collect(),
        }
    })
}

impl ReplayExportV1 {
    pub(super) const fn new(stored: StoredExportV1, rebuilt: RebuiltExportV1) -> Self {
        Self { stored, rebuilt }
    }

    /// The digest of the rebuilt manifest, as a page of the export reports it.
    pub(crate) fn manifest_digest(&self) -> [u8; 32] {
        export_manifest_content(&self.rebuilt.manifest_bytes).digest
    }

    /// The digest of the current mode binding.
    pub(crate) fn mode_digest(host: &mut ErasureExecutionHostV1) -> ExportResult<[u8; 32]> {
        export_binding_digest(host.gateway_mode_binding())
    }

    /// The digests of the parts of `timeline`, when it has parts and every one
    /// has bytes.
    fn part_digests(&self, timeline: TimelineId) -> Option<Vec<[u8; 32]>> {
        self.rebuilt
            .members
            .iter()
            .filter(|member| {
                matches!(member.row.source, ExportDataSourceV1::Timeline(id, _) if id == timeline)
            })
            .map(|member| member.row.content.map(|content| content.digest))
            .collect::<Option<Vec<_>>>()
            .filter(|digests| !digests.is_empty())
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
            .zip(self.part_digests(timeline))
            .map(|(shared, part_digests)| ReplayExportRecordV1 {
                shared,
                manifest: entry.manifest.clone(),
                expected_form: entry.expected_form,
                expected: entry.expected,
                member_digest: export_timeline_digest_v1(&part_digests),
                part_digests,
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
        self.stored.claim.seal_id.map_or(Ok(None), |seal_id| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.with_export_seals(|port| port.load_export_seal_of(seal_id, actor))
                })
                .map_err(SubjectExportFailureV1::from)
                .and_then(export_loaded_seal)
        })
    }
}

/// Whether `error` says an erasure reached what was read.
pub(crate) const fn is_erased_history(error: ExportReadErrorV1) -> bool {
    matches!(
        error,
        ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen) | ExportReadErrorV1::Incomplete
    )
}
