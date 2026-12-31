//! The export seal of a new Subject Export and the replay records and
//! manifest signature of a read.
//!
//! A new export that can be replayed folds each readable Timeline's full
//! history once, keeps the results in a seal under the subject's person key
//! and names the seal in its claim. A read never computes a result: it
//! rebuilds the `EXP1` member from the seal and signs the manifest it has
//! just built.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use pos_conformance::{export_timeline_result_v1, ExportTimelineResultErrorV1};
use pos_core::{
    CoreError, EntityId, ErasureHostErrorV1, Event, EventId, ExportSealDraftV1, ExportSealErrorV1,
    ExportSealStateV1, KeyRegistryStateV1, TimelineId, TimelineMeta,
};
use pos_crypto::{key_roles::verify_for_role, signing::verifying_key_from_public_key};
use pos_plugin_world::WorldPlugin;
use pos_runtime::{
    decode_export_seal_v1, encode_export_replay_records_v1, encode_export_seal_v1,
    export_event_rows_v1, export_manifest_signature_payload_v1, export_replay_records_v1,
    ErasureExecutionHostV1, ExportClaimV1, ExportDataSourceV1, ExportEventRowV1,
    ExportReadBudgetV1, ExportReadErrorV1, ExportReplayMemberV1, ExportReplayReducersV1,
    ExportReplayReleaseV1, ExportSealResultV1, ExportSealV1, ExportSkipReasonV1,
    ExportSkippedTimelineV1, ExportTimelineReadV1, HostFoldEntryV1,
    MAX_EXPORT_SEALED_DATA_MEMBERS_V1,
};
use rand::RngExt as _;
use ulid::Ulid;

use super::{
    BuiltExportMemberV1, ExportBuiltRecordsV1, ExportLimitsV1, ExportMemberReadBackV1,
    ExportResult, StoredExportV1,
};
use crate::{
    export_signer::ExportSignerV1,
    subject_export::{SubjectExportFailureV1, SubjectExportSignatureV1},
};

/// The results of one export's Timelines, for its seal.
struct FoldedExportV1 {
    plugin_versions: BTreeMap<String, String>,
    results: Vec<ExportSealResultV1>,
    skipped: Vec<ExportSkippedTimelineV1>,
}

/// What one Timeline of an export is folded among.
struct FoldScopeV1<'a> {
    actor: EntityId,
    /// The `events` Timelines that have a member with bytes.
    reads: BTreeMap<TimelineId, &'a ExportMemberReadBackV1>,
    /// The Timelines the cut pins without bytes.
    unavailable: BTreeSet<TimelineId>,
}

/// The seal of the fresh export that `claim` and `built` make, committed, or
/// `None` for an export that has no seal.
///
/// An export has one when the installed release answers, a Timeline is
/// readable, its members leave room for `EXP1`, the subject has an active
/// person key, is not frozen and holds fewer seals than the limit.
///
/// # Errors
/// The retryable store failure when the seal store cannot answer, the
/// internal-failure arm and the store failures of the history reads.
pub(super) fn seal_new_export(
    host: &mut ErasureExecutionHostV1,
    claim: &ExportClaimV1,
    built: &[BuiltExportMemberV1],
    release: Option<&ExportReplayReleaseV1>,
    limits: &ExportLimitsV1,
) -> ExportResult<Option<[u8; 16]>> {
    release
        .filter(|_| export_can_seal(claim, built))
        .map(|release| {
            fold_export(host, claim, built, limits).and_then(|folded| {
                let seal = new_seal(release.clone(), folded);
                let members: Vec<_> = built.iter().filter_map(export_replay_member).collect();
                fit_export_seal(seal, &members, limits.replay_records_bytes)
                    .map_or(Ok(None), |seal| {
                        commit_new_seal(host, claim.actor_entity_id, &seal)
                    })
            })
        })
        .transpose()
        .map(Option::flatten)
}

/// The reads of the `events` members of `built` that have bytes.
fn sealable_reads(built: &[BuiltExportMemberV1]) -> impl Iterator<Item = &ExportMemberReadBackV1> {
    built
        .iter()
        .filter(|member| matches!(member.row.source, ExportDataSourceV1::Timeline(_)))
        .filter_map(|member| member.read.as_ref())
}

/// Whether the export has a Timeline to replay and room for `EXP1`.
fn export_can_seal(claim: &ExportClaimV1, built: &[BuiltExportMemberV1]) -> bool {
    claim.timelines.len() + claim.revisions.len() <= MAX_EXPORT_SEALED_DATA_MEMBERS_V1
        && sealable_reads(built).next().is_some()
}

/// A fresh set of World Reducers with its Plugin versions.
pub(crate) fn world_reducers() -> ExportResult<ExportReplayReducersV1> {
    HostFoldEntryV1::<WorldPlugin>::world()
        .replay_reducers_v1(&())
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// Fold every readable Timeline, ascending, under the Replay limits.
fn fold_export(
    host: &mut ErasureExecutionHostV1,
    claim: &ExportClaimV1,
    built: &[BuiltExportMemberV1],
    limits: &ExportLimitsV1,
) -> ExportResult<FoldedExportV1> {
    let scope = FoldScopeV1 {
        actor: claim.actor_entity_id,
        reads: sealable_reads(built)
            .map(|read| (read.meta.id, read))
            .collect(),
        unavailable: claim
            .timelines
            .iter()
            .filter(|pinned| !pinned.available_at_creation)
            .map(|pinned| pinned.timeline_id)
            .collect(),
    };
    let mut budget = ExportReadBudgetV1 {
        deadline: Instant::now() + limits.replay_time,
        remaining_read_bytes: limits.replay_read_bytes,
    };
    world_reducers().and_then(|reducers| {
        let folded = FoldedExportV1 {
            plugin_versions: reducers.plugin_versions,
            results: Vec::new(),
            skipped: Vec::new(),
        };
        scope
            .reads
            .iter()
            .try_fold(folded, |mut folded, (timeline_id, read)| {
                fold_timeline(host, &scope, read, &mut budget).map(|result| {
                    match result {
                        Ok(result) => folded.results.push(result),
                        Err(reason) => folded.skipped.push(ExportSkippedTimelineV1 {
                            timeline_id: *timeline_id,
                            reason,
                        }),
                    }
                    folded
                })
            })
    })
}

/// The result of one Timeline's full history, or why it has none.
fn fold_timeline(
    host: &mut ErasureExecutionHostV1,
    scope: &FoldScopeV1<'_>,
    read: &ExportMemberReadBackV1,
    budget: &mut ExportReadBudgetV1,
) -> ExportResult<Result<ExportSealResultV1, ExportSkipReasonV1>> {
    host.read_fenced(|reads| reads.fork_ancestry(read.meta.id))
        .map_err(SubjectExportFailureV1::from)
        .and_then(|ancestry| {
            if ancestry
                .iter()
                .any(|ancestor| scope.unavailable.contains(&ancestor.id))
            {
                return Ok(Err(ExportSkipReasonV1::AncestorUnreadable));
            }
            let own = ExportTimelineReadV1 {
                events: read.events.clone(),
            };
            host.read_sender()
                .map_err(ExportReadErrorV1::Host)
                .and_then(|mut reads| reads.read_export_logical_history(&read.meta, own, budget))
                .map_or_else(
                    |error| export_history_skip(error).map(Err),
                    |history| {
                        fold_logical_history(host, scope, &ancestry, &history, budget.deadline)
                    },
                )
        })
}

/// Why a Timeline whose inherited history was not read has no result.
fn export_history_skip(error: ExportReadErrorV1) -> ExportResult<ExportSkipReasonV1> {
    match error {
        ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen)
        | ExportReadErrorV1::Incomplete => Ok(ExportSkipReasonV1::AncestorUnreadable),
        ExportReadErrorV1::ReadBytesExceeded | ExportReadErrorV1::DeadlineExceeded => {
            Ok(ExportSkipReasonV1::PastLimit)
        }
        ExportReadErrorV1::Host(error) => Err(error.into()),
        ExportReadErrorV1::Consent(refusal) => Err(SubjectExportFailureV1::Store(
            CoreError::ConsentAuthority(refusal),
        )),
    }
}

/// Fold `history`, the full history of the Timeline `ancestry` starts at.
fn fold_logical_history(
    host: &ErasureExecutionHostV1,
    scope: &FoldScopeV1<'_>,
    ancestry: &[TimelineMeta],
    history: &[Event],
    deadline: Instant,
) -> ExportResult<Result<ExportSealResultV1, ExportSkipReasonV1>> {
    ancestry
        .first()
        .map(|meta| meta.id)
        .ok_or(SubjectExportFailureV1::Internal)
        .and_then(|timeline_id| {
            export_history_is_hidden(scope, ancestry, history).map(|hidden| (timeline_id, hidden))
        })
        .and_then(|(timeline_id, hidden)| {
            world_reducers().map(|reducers| (timeline_id, hidden, reducers))
        })
        .and_then(|(timeline_id, hidden, mut reducers)| {
            reducers
                .projections
                .bind_erasure_gate(host.containment_gate());
            export_timeline_result_v1(
                &mut reducers.projections,
                timeline_id,
                ancestry,
                history,
                || deadline.checked_duration_since(Instant::now()).is_some(),
            )
            .map_or_else(
                |error| export_fold_skip(&error).map(Err),
                |result| {
                    Ok(Ok(ExportSealResultV1 {
                        timeline_id,
                        event_count: result.event_count,
                        hidden,
                        result_digest: result.result_digest,
                        history_digest: result.history_digest,
                    }))
                },
            )
        })
}

/// Whether the history holds an Event the export withholds, or an ancestor
/// that is no `events` member of the export.
fn export_history_is_hidden(
    scope: &FoldScopeV1<'_>,
    ancestry: &[TimelineMeta],
    history: &[Event],
) -> ExportResult<bool> {
    let count = u64::try_from(history.len()).unwrap_or(u64::MAX);
    export_event_rows_v1(history, count, scope.actor)
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
        .map(|rows| {
            rows.iter()
                .any(|row| matches!(row, ExportEventRowV1::Withheld(_)))
                || ancestry
                    .iter()
                    .any(|ancestor| !scope.reads.contains_key(&ancestor.id))
        })
}

/// Why a Timeline whose history gave no result has none.
const fn export_fold_skip(error: &ExportTimelineResultErrorV1) -> ExportResult<ExportSkipReasonV1> {
    match error {
        ExportTimelineResultErrorV1::Stopped => Ok(ExportSkipReasonV1::PastLimit),
        ExportTimelineResultErrorV1::Unavailable => Ok(ExportSkipReasonV1::AncestorUnreadable),
        ExportTimelineResultErrorV1::NonCanonicalOrder
        | ExportTimelineResultErrorV1::Encoding(_) => Err(SubjectExportFailureV1::Internal),
    }
}

/// The seal of `folded` under a fresh secret.
fn new_seal(release: ExportReplayReleaseV1, folded: FoldedExportV1) -> ExportSealV1 {
    ExportSealV1::new(
        rand::rng().random(),
        release,
        folded.plugin_versions,
        folded.results,
        folded.skipped,
    )
}

/// `seal` with only the `kept` results; the others are past the limit.
fn keep_export_results(seal: &ExportSealV1, kept: &BTreeSet<TimelineId>) -> ExportSealV1 {
    let mut seal = seal.clone();
    let (results, cut): (Vec<_>, Vec<_>) = std::mem::take(&mut seal.results)
        .into_iter()
        .partition(|result| kept.contains(&result.timeline_id));
    seal.results = results;
    seal.skipped
        .extend(cut.iter().map(|result| ExportSkippedTimelineV1 {
            timeline_id: result.timeline_id,
            reason: ExportSkipReasonV1::PastLimit,
        }));
    seal.skipped.sort_by_key(|skipped| skipped.timeline_id);
    seal
}

/// The bytes of the `EXP1` member of `seal` beside `members`, and the number
/// of Timelines it names as skipped; `None` when it cannot be encoded.
fn export_records_size(
    seal: &ExportSealV1,
    members: &[ExportReplayMemberV1],
) -> Option<(usize, usize)> {
    // The export ID takes the same bytes whatever it is.
    export_replay_records_v1(EventId::from_ulid(Ulid::nil()), Some(seal), members)
        .and_then(|records| {
            encode_export_replay_records_v1(&records)
                .map(|bytes| (bytes.len(), records.skipped.len()))
        })
        .ok()
}

/// The bytes of the head of an `EXP1` list of `items`.
const fn export_list_head(items: usize) -> usize {
    match items {
        0..=23 => 1,
        24..=255 => 2,
        _ => 3,
    }
}

/// `seal` with each result, ascending by Timeline, that its `EXP1` member
/// still holds in `limit` bytes, or `None` when not even the skipped ones fit.
fn fit_export_seal(
    seal: ExportSealV1,
    members: &[ExportReplayMemberV1],
    limit: usize,
) -> Option<ExportSealV1> {
    let whole = export_records_size(&seal, members);
    if whole.is_some_and(|(bytes, _)| bytes <= limit) {
        return Some(seal);
    }
    let mut kept = BTreeSet::new();
    let (base, named) = export_records_size(&keep_export_results(&seal, &kept), members)
        .filter(|(bytes, _)| *bytes <= limit)?;
    // What each result adds on its own, without the two list heads, so that
    // no result needs the whole member to be encoded again.
    let priced = seal.results.iter().filter_map(|result| {
        let alone = BTreeSet::from([result.timeline_id]);
        let size = export_records_size(&keep_export_results(&seal, &alone), members);
        size.map(|(bytes, rest)| {
            let cost = bytes + export_list_head(named) - export_list_head(rest) - base;
            (result.timeline_id, cost)
        })
    });
    let mut added = 0;
    for (timeline_id, cost) in priced {
        let entries = kept.len() + 1;
        let heads = export_list_head(entries) + export_list_head(named.saturating_sub(entries));
        let size = base + added + cost + heads - export_list_head(0) - export_list_head(named);
        if size <= limit {
            added += cost;
            kept.insert(timeline_id);
        }
    }
    Some(keep_export_results(&seal, &kept))
}

/// Store `seal` under a fresh ID.
///
/// A seal too large to encode or store gives an export without one.
fn commit_new_seal(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    seal: &ExportSealV1,
) -> ExportResult<Option<[u8; 16]>> {
    let seal_id: [u8; 16] = rand::rng().random();
    encode_export_seal_v1(seal)
        .ok()
        .and_then(|bytes| ExportSealDraftV1::try_new(seal_id, actor, bytes).ok())
        .map_or(Ok(None), |draft| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.with_export_seals(|port| port.commit_export_seal(draft))
                })
                .map_err(SubjectExportFailureV1::from)
                .and_then(|committed| export_seal_commit_outcome(committed, seal_id))
        })
}

/// The retryable failure of a seal store that cannot answer for now.
fn export_seal_unavailable() -> SubjectExportFailureV1 {
    ErasureHostErrorV1::RecoveryUnavailable.into()
}

/// What a seal commit means for its export.
fn export_seal_commit_outcome(
    committed: Result<(), ExportSealErrorV1>,
    seal_id: [u8; 16],
) -> ExportResult<Option<[u8; 16]>> {
    match committed {
        Ok(()) => Ok(Some(seal_id)),
        Err(
            ExportSealErrorV1::SubjectFrozen
            | ExportSealErrorV1::PersonKeyNotActive
            | ExportSealErrorV1::SubjectSealLimit,
        ) => Ok(None),
        Err(ExportSealErrorV1::Unavailable) => Err(export_seal_unavailable()),
        Err(ExportSealErrorV1::InvalidRecord | ExportSealErrorV1::SealExists) => {
            Err(SubjectExportFailureV1::Internal)
        }
    }
}

/// The seal a claim names, or `None` once its content is erased.
pub(super) fn export_loaded_seal(
    loaded: Result<Option<ExportSealStateV1>, ExportSealErrorV1>,
) -> ExportResult<Option<ExportSealV1>> {
    match loaded {
        Ok(Some(ExportSealStateV1::Present(bytes))) => decode_export_seal_v1(&bytes)
            .ok()
            .map(Some)
            .ok_or(SubjectExportFailureV1::Internal),
        Ok(Some(ExportSealStateV1::Erased)) => Ok(None),
        Err(ExportSealErrorV1::Unavailable) => Err(export_seal_unavailable()),
        Ok(None) | Err(_) => Err(SubjectExportFailureV1::Internal),
    }
}

/// The `EXP1` member of a read, for an export that has a seal.
///
/// # Errors
/// The retryable store failure when the seal cannot be opened for now, and
/// the internal-failure arm.
pub(super) fn export_built_records(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    built: &[BuiltExportMemberV1],
) -> ExportResult<Option<ExportBuiltRecordsV1>> {
    let actor = stored.claim.actor_entity_id;
    stored
        .seal_id
        .map(|seal_id| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.with_export_seals(|port| port.load_export_seal_of(seal_id, actor))
                })
                .map_err(SubjectExportFailureV1::from)
                .and_then(export_loaded_seal)
                .and_then(|seal| export_records_of(stored.export_id, seal.as_ref(), built))
        })
        .transpose()
}

/// The `EXP1` member of `seal` beside the members of `built`.
fn export_records_of(
    export_id: EventId,
    seal: Option<&ExportSealV1>,
    built: &[BuiltExportMemberV1],
) -> ExportResult<ExportBuiltRecordsV1> {
    let members: Vec<ExportReplayMemberV1> =
        built.iter().filter_map(export_replay_member).collect();
    export_replay_records_v1(export_id, seal, &members)
        .and_then(|records| {
            encode_export_replay_records_v1(&records)
                .map(|bytes| ExportBuiltRecordsV1 { records, bytes })
        })
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// The Timeline of an `events` member that has bytes.
fn export_replay_member(member: &BuiltExportMemberV1) -> Option<ExportReplayMemberV1> {
    match (member.row.source, member.row.content, &member.read) {
        (ExportDataSourceV1::Timeline(timeline_id), Some(content), Some(read)) => {
            Some(ExportReplayMemberV1 {
                timeline_id,
                member_digest: content.digest,
                fork_seq: read.meta.fork_point.map(|(_, fork_seq)| fork_seq.as_u64()),
            })
        }
        _ => None,
    }
}

/// The export key's signature of the manifest with `manifest_digest`.
///
/// # Errors
/// The store failures of the key registry read, and the internal-failure arm
/// when the registry no longer authorizes the key.
pub(super) fn export_manifest_signature(
    host: &mut ErasureExecutionHostV1,
    signer: &ExportSignerV1,
    manifest_digest: [u8; 32],
) -> ExportResult<SubjectExportSignatureV1> {
    host.read_sender()
        .and_then(|mut reads| reads.key_registry())
        .map_err(SubjectExportFailureV1::from)
        .and_then(|registry| {
            registry
                .and_then(|mut registry| {
                    signer
                        .sign_export_manifest(&mut registry, manifest_digest)
                        .ok()
                })
                .ok_or(SubjectExportFailureV1::Internal)
        })
        .map(|signature| SubjectExportSignatureV1 {
            identity: signer.identity(),
            public_key: *signer.public_verification_key().as_bytes(),
            signature: *signature.as_bytes(),
        })
}

/// Whether the export key signs the manifest with `manifest_digest`, as the
/// key registry verifies it.
///
/// A serve without the key, and a registry that does not authorize or verify
/// it, have no signature.
///
/// # Errors
/// The failures of the key registry read.
pub(crate) fn export_manifest_signed(
    host: &mut ErasureExecutionHostV1,
    signer: Option<&ExportSignerV1>,
    manifest_digest: [u8; 32],
) -> Result<bool, ErasureHostErrorV1> {
    host.read_sender()
        .and_then(|mut reads| reads.key_registry())
        .map(|registry| {
            registry.zip(signer).is_some_and(|(registry, signer)| {
                registry_verifies(&registry, signer, manifest_digest)
            })
        })
}

fn registry_verifies(
    registry: &KeyRegistryStateV1,
    signer: &ExportSignerV1,
    manifest_digest: [u8; 32],
) -> bool {
    let identity = signer.identity();
    let payload = export_manifest_signature_payload_v1(manifest_digest);
    let signature = signer
        .sign_export_manifest(&mut registry.clone(), manifest_digest)
        .ok();
    let key = registry
        .key_record(identity)
        .and_then(|record| record.public_verification_key)
        .and_then(|key| verifying_key_from_public_key(&key).ok());
    key.zip(signature).is_some_and(|(key, signature)| {
        verify_for_role(&key, identity, &payload, &signature).is_ok()
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
