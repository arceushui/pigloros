//! `MemoryStore` adapter for the ADR-021 admitted-batch port.
//!
//! The adapter stages a complete batch on a clone of the target Timeline state
//! and installs it only after every fallible step succeeds. Cloning the full
//! per-Timeline state is acceptable here: `MemoryStore` is the unindexed
//! in-process reference adapter for tests and benchmarks, its admitted batches
//! are bounded by `MAX_PIPELINE_DRAFTS_PER_BATCH`, and the clone is the
//! simplest way to make every pre-install failure leave no partial state.

use std::num::NonZeroUsize;

use pos_core::{
    clock::{Seq, WallTime},
    crypto::Hash,
    error::CoreError,
    event::{Event, EventDraft},
    ids::TimelineId,
    store::{checked_append_identity_expires_at, AppendDedupKey, AppendDedupScope, PurgeOutcome},
    ErasureProtectedOperationV1, PersonKeyColumnV1, PersonRecordRefV1, PipelineAdmissionBasisV1,
    PipelineAdmissionFencePublisherV1, PipelineAdmissionFenceV1, PipelineAdmissionPortV1,
    PipelineAttemptIdV1, PipelineOutcomeV1, PipelineReceiptLookupV1,
};

use super::counterfactual_store::sealed::{timeline_key, SealedValuesV1};
use super::{gateway_mode_binding::commit_epoch_in_state, MemoryStore, TimelineState};
use crate::{
    committed_pipeline_receipt, evaluate_pipeline_admission,
    factual_tick_plan::{FactualInstallV1, PlannedTickV1},
    install_or_reject, pipeline_mode_binding_stale_outcome, recovered_pipeline_receipt,
    retained_pipeline_receipt, PipelinePersistedStateV1,
};

#[cfg(test)]
thread_local! {
    /// Test-only fault injected after staging and before installing a batch.
    static FAIL_NEXT_PIPELINE_INSTALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The table that a receipt's sealed values belong to, as `SQLite` names it.
const RECEIPTS_TABLE_NAME: &str = "pipeline_admission_receipts";

/// Retained exact-retry state for one committed admitted batch. Its attempt
/// and digests stay sealed until the record is known to be of the asked
/// Timeline.
#[derive(Clone)]
pub(super) struct PipelineReceiptRecordV1 {
    timeline: TimelineId,
    /// Subject-scoped cleanup group shared with append identities.
    pub(super) scope: AppendDedupScope,
    pub(super) expires_at: WallTime,
    values: SealedValuesV1,
    first_local_seq: u64,
    event_count: usize,
}

/// The opened values of one retained receipt record.
struct ReceiptValuesV1 {
    attempt_id: Vec<u8>,
    basis_digest: Vec<u8>,
    draft_batch_digest: Hash,
}

/// Run `use_row` on the record reference of one retained receipt.
fn with_receipt_row<T>(
    timeline: TimelineId,
    dedup_key: AppendDedupKey,
    use_row: impl FnOnce(&PersonRecordRefV1<'_>) -> T,
) -> T {
    let dedup_key = dedup_key.as_bytes();
    let row_key = [PersonKeyColumnV1::Blob(&dedup_key)];
    use_row(&PersonRecordRefV1 {
        timeline,
        table: RECEIPTS_TABLE_NAME,
        row_key: &row_key,
    })
}

impl MemoryStore {
    /// Remove admission state owned by a deleted Timeline.
    pub(super) fn forget_pipeline_admission_timeline(&mut self, timeline: TimelineId) {
        self.pipeline_admission_fences.remove(&timeline);
        self.pipeline_admission_receipts
            .retain(|_, record| record.timeline != timeline);
    }

    fn admit_visible_pipeline_batch(
        &mut self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        now: WallTime,
    ) -> Result<PipelineOutcomeV1, CoreError> {
        let key = basis.attempt().idempotency().dedup_key;
        // An expired receipt stays retained until a successful install
        // replaces it, so every rejection leaves the receipts unchanged.
        match self.pipeline_admission_receipts.get(&key) {
            Some(record) if record.expires_at > now => {
                self.recover_pipeline_receipt(timeline, basis, record)
            }
            Some(_) | None => self.commit_pipeline_batch(timeline, basis, now),
        }
    }

    fn recover_pipeline_receipt(
        &self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        record: &PipelineReceiptRecordV1,
    ) -> Result<PipelineOutcomeV1, CoreError> {
        if record.timeline != timeline {
            return Ok(PipelineOutcomeV1::AdmissionConflict);
        }
        let dedup_key = basis.attempt().idempotency().dedup_key;
        self.open_receipt(dedup_key, record).and_then(|values| {
            if values.basis_digest.as_slice() != basis.digest().as_bytes() {
                return Ok(PipelineOutcomeV1::AdmissionConflict);
            }
            self.retained_pipeline_events(timeline, record)
                .and_then(|(events, epoch)| {
                    recovered_pipeline_receipt(basis, timeline, &events, epoch)
                })
        })
    }

    /// Open the sealed values of a retained receipt record.
    fn open_receipt(
        &self,
        dedup_key: AppendDedupKey,
        record: &PipelineReceiptRecordV1,
    ) -> Result<ReceiptValuesV1, CoreError> {
        let corrupt = || CoreError::Storage("a retained pipeline receipt is corrupt".to_owned());
        let opened = with_receipt_row(record.timeline, dedup_key, |row| {
            record.values.open::<3>(self, row)
        });
        opened.and_then(|values| {
            values
                .ok()
                .and_then(|[attempt_id, basis_digest, draft_batch_digest]| {
                    <[u8; 32]>::try_from(draft_batch_digest)
                        .ok()
                        .map(|draft_batch_digest| ReceiptValuesV1 {
                            attempt_id,
                            basis_digest,
                            draft_batch_digest: Hash::from_bytes(draft_batch_digest),
                        })
                })
                .ok_or_else(corrupt)
        })
    }

    /// The committed logical Events a retained receipt record names, with the
    /// Gateway mode-binding epoch recorded for their commit.
    fn retained_pipeline_events(
        &self,
        timeline: TimelineId,
        record: &PipelineReceiptRecordV1,
    ) -> Result<(Vec<Event>, Option<std::num::NonZeroU64>), CoreError> {
        self.logical_prefix(timeline).and_then(|prefix| {
            let state = self.state(timeline);
            let mut events: Vec<Event> = state
                .events
                .iter()
                .skip_while(|event| event.seq.as_u64() < record.first_local_seq)
                .take(record.event_count)
                .cloned()
                .collect();
            self.open_events(timeline, &mut events)
                .and_then(|()| {
                    events
                        .into_iter()
                        .map(|event| Self::logical_event(prefix, event))
                        .collect::<Result<Vec<_>, _>>()
                })
                .map(|events| (events, commit_epoch_in_state(state, record.first_local_seq)))
        })
    }

    /// Resolve a basis-free receipt lookup for one visible Timeline.
    fn lookup_visible_pipeline_receipt(
        &self,
        timeline: TimelineId,
        key: AppendDedupKey,
        attempt_id: PipelineAttemptIdV1,
        now: WallTime,
    ) -> Result<PipelineReceiptLookupV1, CoreError> {
        match self.pipeline_admission_receipts.get(&key) {
            Some(record) if record.expires_at > now => {
                if record.timeline != timeline {
                    return Ok(PipelineReceiptLookupV1::Conflict);
                }
                self.open_receipt(key, record).and_then(|values| {
                    if values.attempt_id.as_slice() != attempt_id.as_bytes() {
                        return Ok(PipelineReceiptLookupV1::Conflict);
                    }
                    self.retained_pipeline_events(timeline, record)
                        .and_then(|(events, epoch)| {
                            retained_pipeline_receipt(
                                attempt_id,
                                timeline,
                                values.draft_batch_digest,
                                &events,
                                epoch,
                            )
                        })
                })
            }
            Some(_) | None => Ok(PipelineReceiptLookupV1::Absent),
        }
    }

    fn commit_pipeline_batch(
        &mut self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        now: WallTime,
    ) -> Result<PipelineOutcomeV1, CoreError> {
        let fence = self.pipeline_admission_fences.get(&timeline).copied();
        self.logical_prefix(timeline)
            .and_then(|prefix| {
                let owned_head = self.state(timeline).timeline.head.as_u64();
                crate::checked_logical_head(prefix, owned_head)
                    .map(|logical_head| (prefix, Seq::from_u64(logical_head)))
            })
            .and_then(|(prefix, logical_head)| {
                let persisted = PipelinePersistedStateV1 {
                    fence: fence.as_ref(),
                    logical_head,
                    erasure_inventory_generation: self.erasure_inventory_generation,
                };
                let evaluated = evaluate_pipeline_admission(basis, &persisted, |grant| {
                    self.authority_state.resolve(grant)
                });
                let first = logical_head.next();
                install_or_reject(evaluated, |next_fence| {
                    self.install_pipeline_batch(timeline, basis, now, prefix, first, next_fence)
                })
            })
    }

    /// Check the Tick declaration, then stage the complete batch and install
    /// every effect together. A refused declaration is the commit's outcome;
    /// nothing is appended or recorded. `first_seq` is the logical `seq` the
    /// batch's first Event takes.
    fn install_pipeline_batch(
        &mut self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        now: WallTime,
        prefix: u64,
        first_seq: Seq,
        next_fence: &PipelineAdmissionFenceV1,
    ) -> Result<PipelineOutcomeV1, CoreError> {
        let grant = next_fence.authority_grant();
        let planned = self.plan_factual_tick(timeline, basis, grant, first_seq);
        planned.and_then(|checked| match checked {
            PlannedTickV1::Install(install) => {
                self.stage_pipeline_batch(timeline, basis, now, prefix, next_fence, &install)
            }
            PlannedTickV1::Refused(refusal) => Ok(refusal.outcome()),
        })
    }

    /// Stage the complete batch on a copy of the Timeline, then install every
    /// effect, the Tick's dependency rows included, together. A failure before
    /// installation leaves no partial state.
    fn stage_pipeline_batch(
        &mut self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
        now: WallTime,
        prefix: u64,
        next_fence: &PipelineAdmissionFenceV1,
        install: &FactualInstallV1,
    ) -> Result<PipelineOutcomeV1, CoreError> {
        let mut staged = self.state(timeline).clone();
        let first_local_seq = staged.timeline.head.next().as_u64();
        self.stage_keyed_drafts(&mut staged, timeline, basis.batch().drafts())
            .and_then(|committed| {
                let epoch = commit_epoch_in_state(&staged, first_local_seq);
                committed
                    .iter()
                    .map(|event| Self::logical_event(prefix, event.clone()))
                    .collect::<Result<Vec<Event>, _>>()
                    .and_then(|events| committed_pipeline_receipt(basis, timeline, &events, epoch))
                    .and_then(|receipt| {
                        staged_receipt_expiry(now)
                            .map(|expires_at| (committed, receipt, expires_at))
                    })
            })
            .and_then(|(committed, receipt, expires_at)| {
                let record = basis.dependencies().record();
                let rows = self.seal_planned_factual_tick(timeline, record, install);
                let values = self.seal_receipt(timeline, basis);
                rows.and_then(|rows| {
                    values.map(|values| (committed, receipt, expires_at, rows, values))
                })
            })
            .map(|(committed, receipt, expires_at, rows, values)| {
                self.event_ids
                    .extend(committed.iter().map(|event| event.id));
                self.timelines.insert(timeline, staged);
                self.install_planned_factual_tick(timeline, rows);
                self.pipeline_admission_fences.insert(timeline, *next_fence);
                self.pipeline_admission_receipts.insert(
                    basis.attempt().idempotency().dedup_key,
                    PipelineReceiptRecordV1 {
                        timeline,
                        scope: basis.attempt().idempotency().scope,
                        expires_at,
                        values,
                        first_local_seq,
                        event_count: committed.len(),
                    },
                );
                PipelineOutcomeV1::Committed(receipt)
            })
    }

    /// Append `drafts` to the staged state of `timeline`, under its key.
    fn stage_keyed_drafts(
        &self,
        staged: &mut TimelineState,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        let hasher = self.hasher.as_ref();
        let mode = self.mode_binding.append_mode();
        self.timeline_key(timeline).and_then(|key| {
            drafts
                .iter()
                .map(|draft| {
                    Self::append_one_to_state(
                        staged,
                        draft,
                        hasher,
                        self.key_registry.as_ref(),
                        mode,
                        &key,
                    )
                })
                .collect()
        })
    }

    /// Seal the attempt and digests of the receipt of `basis`, with a new salt.
    fn seal_receipt(
        &self,
        timeline: TimelineId,
        basis: &PipelineAdmissionBasisV1,
    ) -> Result<SealedValuesV1, CoreError> {
        let attempt_id = basis.attempt().attempt_id().as_bytes();
        let basis_digest = basis.digest();
        let draft_batch_digest = basis.batch().digest();
        let values: [&[u8]; 3] = [
            &attempt_id,
            basis_digest.as_bytes(),
            draft_batch_digest.as_bytes(),
        ];
        timeline_key(self, timeline).and_then(|key| {
            let dedup_key = basis.attempt().idempotency().dedup_key;
            with_receipt_row(timeline, dedup_key, |row| {
                SealedValuesV1::seal(&key, row, &values)
            })
        })
    }
}

/// Compute the retained receipt horizon, the last fallible step before a
/// staged batch is installed.
fn staged_receipt_expiry(now: WallTime) -> Result<WallTime, CoreError> {
    #[cfg(test)]
    if FAIL_NEXT_PIPELINE_INSTALL.with(|fail| fail.replace(false)) {
        return Err(CoreError::Storage(
            "injected admitted-batch install failure".to_owned(),
        ));
    }
    checked_append_identity_expires_at(now)
}

impl PipelineAdmissionFencePublisherV1 for MemoryStore {
    fn set_pipeline_admission_fence(
        &mut self,
        timeline: TimelineId,
        fence: PipelineAdmissionFenceV1,
    ) -> Result<(), CoreError> {
        self.with_erasure_fence(timeline, ErasureProtectedOperationV1::Append, |store| {
            store
                .ensure_generic_timeline_visibility(timeline)
                .map(|()| {
                    store.pipeline_admission_fences.insert(timeline, fence);
                })
        })
    }

    fn pipeline_admission_fence(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<PipelineAdmissionFenceV1>, CoreError> {
        Ok(self.pipeline_admission_fences.get(&timeline).copied())
    }
}

impl PipelineAdmissionPortV1 for MemoryStore {
    fn admit_pipeline_batch(
        &mut self,
        basis: &PipelineAdmissionBasisV1,
    ) -> Result<PipelineOutcomeV1, CoreError> {
        let timeline = basis.attempt().observation().timeline_id();
        self.clock.now().and_then(|now| {
            self.with_erasure_fence(timeline, ErasureProtectedOperationV1::Append, |store| {
                store
                    .ensure_generic_fork_append_is_rejected(timeline)
                    .and_then(|()| store.ensure_generic_timeline_visibility(timeline))
                    .and_then(|()| store.admit_visible_pipeline_batch(timeline, basis, now))
                    .or_else(pipeline_mode_binding_stale_outcome)
            })
        })
    }

    fn lookup_pipeline_receipt(
        &mut self,
        timeline: TimelineId,
        key: AppendDedupKey,
        attempt_id: PipelineAttemptIdV1,
    ) -> Result<PipelineReceiptLookupV1, CoreError> {
        self.clock.now().and_then(|now| {
            self.with_erasure_fence(timeline, ErasureProtectedOperationV1::Append, |store| {
                store
                    .ensure_generic_timeline_visibility(timeline)
                    .and_then(|()| {
                        store.lookup_visible_pipeline_receipt(timeline, key, attempt_id, now)
                    })
            })
        })
    }

    fn purge_expired_pipeline_receipts_bounded(
        &mut self,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, CoreError> {
        self.clock.now().map(|now| {
            let mut expired = self
                .pipeline_admission_receipts
                .iter()
                .filter(|(_, record)| record.expires_at <= now)
                .map(|(key, record)| (record.expires_at, key.as_bytes()))
                .collect::<Vec<_>>();
            expired.sort_unstable();
            expired.truncate(limit.get());
            for (_, key) in &expired {
                self.pipeline_admission_receipts
                    .remove(&AppendDedupKey::from_keyed_hash(*key));
            }
            PurgeOutcome {
                removed: expired.len(),
                more_may_remain: expired.len() == limit.get(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pos_core::output_policy::OutputAuthorityV1;
    use pos_core::{
        assemble_factual_tick, AppendDedupScope, AppendIdentity, CanonicalBytes, EntityId,
        ErasureContainmentGateV1, EventDraft, EventStore, FactualDriverStepV1, FactualFoldCursorV1,
        FactualHeadV1, FactualOutputV1, FactualOwnerIdV1, FactualPrefixReadPortV1,
        FactualScheduledTickV1, FactualSegmentBindingV1, FactualTickContextV1,
        FactualTickDependenciesV1, FactualTickShapeV1, Kind, PipelineAdmissionBasisDraftV1,
        PipelineAttemptDraftV1, PipelineAttemptIdV1, PipelineAttemptV1, PipelineDraftBatchV1,
        PipelineEvidenceRefV1, PipelineIngressV1, PipelineObservationAnchorV1,
        PipelinePreconditionV1, PipelineSecurityRevisionsDraftV1, PipelineSecurityRevisionsV1,
        RecordedSetCountsV1, SeqRange, TentativePipelineResultV1, MAX_RECORDED_DEPENDENCY_NODES_V1,
        PIPELINE_CONTRACT_VERSION_V1,
    };
    use ulid::Ulid;

    use super::*;

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
        })
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn tick_dependencies(
        timeline: TimelineId,
        tick: u64,
        drafts: &[EventDraft],
    ) -> FactualTickDependenciesV1 {
        let context = FactualTickContextV1 {
            timeline_id: timeline,
            tick,
            attempt_id: ok(PipelineAttemptIdV1::try_new([1; 16])),
            evidence_digest: Hash::from_bytes([5; 32]),
            authority_grant: Hash::from_bytes([7; 32]),
            segment: FactualSegmentBindingV1::FIRST,
        };
        let outputs = drafts
            .iter()
            .map(|draft| FactualOutputV1 {
                draft: draft.clone(),
                authority: OutputAuthorityV1::Authoritative,
                direct_inputs: Vec::new(),
            })
            .collect();
        let driver = FactualDriverStepV1 {
            owner: FactualOwnerIdV1::new("plugin:test".to_owned()),
            policy_identity: Hash::from_bytes([8; 32]),
            step_inputs: Vec::new(),
            outputs,
        };
        let scheduled = FactualScheduledTickV1 {
            snapshot_digest: Hash::from_bytes([2; 32]),
            prefix_contents: Vec::new(),
            history_contents: Vec::new(),
            ingress_events: Vec::new(),
            drivers: vec![driver],
            fold: None,
        };
        let shape = FactualTickShapeV1::Scheduled(scheduled);
        ok(assemble_factual_tick(&context, &shape))
    }

    /// The record of a human action: one human-ingress node per draft.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn human_dependencies(
        timeline: TimelineId,
        tick: u64,
        drafts: &[EventDraft],
    ) -> FactualTickDependenciesV1 {
        let context = FactualTickContextV1 {
            timeline_id: timeline,
            tick,
            attempt_id: ok(PipelineAttemptIdV1::try_new([1; 16])),
            evidence_digest: Hash::from_bytes([5; 32]),
            authority_grant: Hash::from_bytes([7; 32]),
            segment: FactualSegmentBindingV1::FIRST,
        };
        let shape = FactualTickShapeV1::Human(drafts.to_vec());
        ok(assemble_factual_tick(&context, &shape))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn basis(timeline: TimelineId) -> PipelineAdmissionBasisV1 {
        basis_of(timeline, PipelineIngressV1::ScheduledAiDriver)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn basis_of(timeline: TimelineId, ingress: PipelineIngressV1) -> PipelineAdmissionBasisV1 {
        let attempt = ok(PipelineAttemptV1::try_from_draft(PipelineAttemptDraftV1 {
            contract_version: PIPELINE_CONTRACT_VERSION_V1,
            attempt_id: Some(ok(PipelineAttemptIdV1::try_new([1; 16]))),
            ingress: Some(ingress),
            observation: Some(ok(PipelineObservationAnchorV1::try_new(
                timeline,
                Seq::ZERO,
                Hash::from_bytes([2; 32]),
            ))),
            idempotency: Some(AppendIdentity::new(
                AppendDedupKey::from_keyed_hash([3; 32]),
                AppendDedupScope::from_keyed_hash([4; 32]),
            )),
        }));
        let drafts: Vec<EventDraft> = (0..2_u8)
            .map(|index| {
                EventDraft::new(
                    EntityId::from_ulid(Ulid::from(9_u128)),
                    Kind::new("world.action"),
                    CanonicalBytes::from_vec(vec![index]),
                )
            })
            .collect();
        let evidence = ok(PipelineEvidenceRefV1::try_new(Hash::from_bytes([5; 32])));
        let (dependencies, tentative_result) = match ingress {
            PipelineIngressV1::ScheduledAiDriver => (
                tick_dependencies(timeline, 1, &drafts),
                TentativePipelineResultV1::AiProviderValidation(evidence),
            ),
            PipelineIngressV1::HumanProposedAction => (
                human_dependencies(timeline, 1, &drafts),
                TentativePipelineResultV1::HumanDomainApproval(evidence),
            ),
        };
        ok(PipelineAdmissionBasisV1::try_from_draft(
            PipelineAdmissionBasisDraftV1 {
                contract_version: PIPELINE_CONTRACT_VERSION_V1,
                attempt: Some(attempt),
                tentative_result: Some(tentative_result),
                precondition: Some(PipelinePreconditionV1::ExpectedLogicalHead(Seq::ZERO)),
                security_revisions: Some(ok(PipelineSecurityRevisionsV1::try_from_draft(
                    PipelineSecurityRevisionsDraftV1 {
                        authority: Hash::from_bytes([6; 32]),
                        consent: Hash::from_bytes([6; 32]),
                        capability: Hash::from_bytes([6; 32]),
                        delegation: Hash::from_bytes([6; 32]),
                        policy: Hash::from_bytes([6; 32]),
                        execution_profile: Hash::from_bytes([6; 32]),
                        erasure: Hash::from_bytes([6; 32]),
                    },
                ))),
                batch: Some(ok(PipelineDraftBatchV1::try_new(drafts))),
                dependencies,
            },
        ))
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn injected_install_failure_leaves_no_partial_batch_or_receipt() {
        let mut store = MemoryStore::new();
        let timeline = ok(store.create_timeline("admission-fault")).id();
        ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
        let basis = basis(timeline);
        let fence = ok(PipelineAdmissionFenceV1::try_new(
            Hash::from_bytes([7; 32]),
            basis.security_revisions(),
            None,
            10,
        ));
        ok(store.set_pipeline_admission_fence(timeline, fence));
        let staged_fence = ok(fence.after_commit(2).ok_or("budget"));

        FAIL_NEXT_PIPELINE_INSTALL.with(|fail| fail.set(true));
        let failure = store.install_pipeline_batch(
            timeline,
            &basis,
            WallTime::from_micros(1),
            0,
            Seq::from_u64(1),
            &staged_fence,
        );

        assert!(failure.is_err());
        assert!(ok(store.read(timeline, SeqRange::all())).is_empty());
        assert_eq!(ok(store.pipeline_admission_fence(timeline)), Some(fence));
        assert!(store.pipeline_admission_receipts.is_empty());
        assert!(store.dependency_prefixes.sets.is_empty());
        assert_eq!(
            ok(store.last_committed_factual_tick(timeline)),
            FactualHeadV1 {
                tick: 0,
                last_seq: Seq::ZERO,
            }
        );
        let retried = ok(store.install_pipeline_batch(
            timeline,
            &basis,
            WallTime::from_micros(1),
            0,
            Seq::from_u64(1),
            &staged_fence,
        ));
        assert_eq!(ok(store.read(timeline, SeqRange::all())).len(), 2);
        assert_eq!(
            ok(store.pipeline_admission_fence(timeline)),
            Some(staged_fence)
        );
        let PipelineOutcomeV1::Committed(receipt) = retried else {
            std::panic::resume_unwind(Box::new(format!("expected a commit, got {retried:?}")));
        };
        assert_eq!(receipt.committed_events().len(), 2);
        assert_eq!(
            ok(store.last_committed_factual_tick(timeline)),
            FactualHeadV1 {
                tick: 1,
                last_seq: Seq::from_u64(2),
            }
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_retained_receipt_that_does_not_open_is_a_storage_error() {
        // Bytes that are no value list, and a list of three empty values.
        let corruptions: [&[u8]; 2] = [&[0], &[0x83, 0x40, 0x40, 0x40]];
        for corrupted in corruptions {
            let mut store = MemoryStore::new();
            let timeline = ok(store.create_timeline("admission-corrupt")).id();
            ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
            let basis = basis(timeline);
            let fence = ok(PipelineAdmissionFenceV1::try_new(
                Hash::from_bytes([7; 32]),
                basis.security_revisions(),
                None,
                10,
            ));
            ok(store.set_pipeline_admission_fence(timeline, fence));
            let staged_fence = ok(fence.after_commit(2).ok_or("budget"));
            ok(store.install_pipeline_batch(
                timeline,
                &basis,
                WallTime::from_micros(1),
                0,
                Seq::from_u64(1),
                &staged_fence,
            ));
            let key = basis.attempt().idempotency().dedup_key;
            let values = ok(timeline_key(&store, timeline).and_then(|sealing| {
                with_receipt_row(timeline, key, |row| {
                    SealedValuesV1::seal_encoded(&sealing, row, corrupted)
                })
            }));
            for record in store.pipeline_admission_receipts.values_mut() {
                record.values = values.clone();
            }

            let now = WallTime::from_micros(2);
            let retried = store.admit_visible_pipeline_batch(timeline, &basis, now);
            let attempt_id = basis.attempt().attempt_id();
            let looked = store.lookup_visible_pipeline_receipt(timeline, key, attempt_id, now);

            for fault in [retried.err(), looked.err()] {
                assert!(
                    matches!(&fault, Some(CoreError::Storage(text))
                        if text == "a retained pipeline receipt is corrupt"),
                    "{corrupted:?} {fault:?}"
                );
            }
        }
    }

    /// ADR-064 R4.3: a scheduled Tick installs one fold-head row with its
    /// rows, through the `observed_through` of its anchor; a human Tick none.
    /// The basis declares no fold node, so the row names no head.
    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_scheduled_tick_installs_one_fold_head_row_and_a_human_tick_none() {
        let ingresses = [
            (PipelineIngressV1::ScheduledAiDriver, 1),
            (PipelineIngressV1::HumanProposedAction, 0),
        ];
        for (ingress, rows) in ingresses {
            let mut store = MemoryStore::new();
            let timeline = ok(store.create_timeline("admission-fold-head")).id();
            ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
            let basis = basis_of(timeline, ingress);
            let fence = ok(PipelineAdmissionFenceV1::try_new(
                Hash::from_bytes([7; 32]),
                basis.security_revisions(),
                None,
                10,
            ));
            ok(store.set_pipeline_admission_fence(timeline, fence));
            let staged_fence = ok(fence.after_commit(2).ok_or("budget"));

            let outcome = ok(store.install_pipeline_batch(
                timeline,
                &basis,
                WallTime::from_micros(1),
                0,
                Seq::from_u64(1),
                &staged_fence,
            ));

            assert!(matches!(outcome, PipelineOutcomeV1::Committed(_)));
            let counts = store.dependency_row_counts(timeline);
            assert_eq!(counts[0], rows, "{ingress:?}");
            let cursor = ok(store.fold_cursor(timeline));
            let expected = (rows == 1).then_some(FactualFoldCursorV1 {
                scanned_through: Seq::ZERO,
                head: None,
            });
            assert_eq!(cursor, expected, "{ingress:?}");
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn an_exhausted_dependency_set_refuses_both_ingresses_and_commits_nothing() {
        let ingresses = [
            PipelineIngressV1::ScheduledAiDriver,
            PipelineIngressV1::HumanProposedAction,
        ];
        for ingress in ingresses {
            let mut store = MemoryStore::new();
            let timeline = ok(store.create_timeline("admission-exhausted")).id();
            ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
            let basis = basis_of(timeline, ingress);
            let fence = ok(PipelineAdmissionFenceV1::try_new(
                Hash::from_bytes([7; 32]),
                basis.security_revisions(),
                None,
                10,
            ));
            ok(store.set_pipeline_admission_fence(timeline, fence));
            let staged_fence = ok(fence.after_commit(2).ok_or("budget"));
            let full = RecordedSetCountsV1 {
                nodes: MAX_RECORDED_DEPENDENCY_NODES_V1,
                edges: 0,
                inputs: 0,
            };
            store.fill_factual_set_for_test(timeline, full);

            let outcome = ok(store.install_pipeline_batch(
                timeline,
                &basis,
                WallTime::from_micros(1),
                0,
                Seq::from_u64(1),
                &staged_fence,
            ));

            assert_eq!(outcome, PipelineOutcomeV1::DependencySetExhausted);
            assert!(ok(store.read(timeline, SeqRange::all())).is_empty());
            assert_eq!(ok(store.pipeline_admission_fence(timeline)), Some(fence));
            assert!(store.pipeline_admission_receipts.is_empty());
            assert_eq!(ok(store.next_factual_segment(timeline)).open_counts, full);
        }
    }
}
