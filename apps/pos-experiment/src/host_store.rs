/// Borrow a test store field as the read half of the factual admission port.
///
/// A field is either a boxed scheduled-admission store or a `MemoryStore`;
/// this one seam lets the forwarding macros reach either without a trait
/// import at each expansion site. The macros name it as `crate::FactualReadsV1`,
/// which resolves because this file is `include!`d at the crate root.
#[cfg(test)]
trait FactualReadsV1 {
    fn factual_reads(&self) -> &dyn pos_core::FactualPrefixReadPortV1;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl FactualReadsV1 for pos_store::memory::MemoryStore {
    fn factual_reads(&self) -> &dyn pos_core::FactualPrefixReadPortV1 {
        self
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl FactualReadsV1 for Box<dyn pos_runtime::ScheduledAdmissionStoreV1> {
    fn factual_reads(&self) -> &dyn pos_core::FactualPrefixReadPortV1 {
        &**self
    }
}

/// Forward the factual prefix reads of a test store decorator to one field
/// that holds the wrapped store.
#[cfg(test)]
macro_rules! forward_factual_prefix_reads {
    ($store:ty, $field:ident) => {
        impl pos_core::FactualPrefixReadPortV1 for $store {
            fn last_committed_factual_tick(
                &self,
                timeline: pos_core::TimelineId,
            ) -> Result<pos_core::FactualHeadV1, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.last_committed_factual_tick(timeline)
            }

            fn cut_tick_at(
                &self,
                timeline: pos_core::TimelineId,
                seq: pos_core::Seq,
            ) -> Result<pos_core::FactualCutV1, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.cut_tick_at(timeline, seq)
            }

            fn nodes_for_committed_events(
                &self,
                timeline: pos_core::TimelineId,
                seqs: &[pos_core::Seq],
            ) -> Result<Vec<Option<pos_core::DependencyNodeRecordV1>>, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.nodes_for_committed_events(timeline, seqs)
            }

            fn nodes_by_digest(
                &self,
                timeline: pos_core::TimelineId,
                digests: &[pos_core::Hash],
            ) -> Result<
                Vec<Option<pos_core::factual_dependency::BoundFactualNodeV1>>,
                pos_core::CoreError,
            > {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.nodes_by_digest(timeline, digests)
            }

            fn last_step_node(
                &self,
                timeline: pos_core::TimelineId,
                owner: &pos_core::FactualOwnerIdV1,
            ) -> Result<Option<pos_core::DependencyNodeRecordV1>, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.last_step_node(timeline, owner)
            }

            fn factual_set_counts(
                &self,
                timeline: pos_core::TimelineId,
            ) -> Result<pos_core::RecordedSetCountsV1, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.factual_set_counts(timeline)
            }

            fn next_factual_segment(
                &self,
                timeline: pos_core::TimelineId,
            ) -> Result<pos_core::FactualNextSegmentV1, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.next_factual_segment(timeline)
            }

            fn fold_cursor(
                &self,
                timeline: pos_core::TimelineId,
            ) -> Result<Option<pos_core::FactualFoldCursorV1>, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.fold_cursor(timeline)
            }

            fn fold_window(
                &self,
                timeline: pos_core::TimelineId,
                after: pos_core::Seq,
                through: pos_core::Seq,
            ) -> Result<pos_core::FactualFoldWindowV1, pos_core::CoreError> {
                let reads = crate::FactualReadsV1::factual_reads(&self.$field);
                reads.fold_window(timeline, after, through)
            }
        }
    };
}

/// Forward the scheduled-admission ports of a test store decorator to one
/// field that holds the wrapped store.
#[cfg(test)]
macro_rules! forward_scheduled_admission_ports {
    ($store:ty, $field:ident) => {
        impl pos_core::PipelineAdmissionPortV1 for $store {
            fn admit_pipeline_batch(
                &mut self,
                basis: &pos_core::PipelineAdmissionBasisV1,
            ) -> Result<pos_core::PipelineOutcomeV1, pos_core::CoreError> {
                self.$field.admit_pipeline_batch(basis)
            }

            fn purge_expired_pipeline_receipts_bounded(
                &mut self,
                limit: std::num::NonZeroUsize,
            ) -> Result<pos_core::store::PurgeOutcome, pos_core::CoreError> {
                self.$field.purge_expired_pipeline_receipts_bounded(limit)
            }

            fn lookup_pipeline_receipt(
                &mut self,
                timeline: pos_core::TimelineId,
                key: pos_core::AppendDedupKey,
                attempt_id: pos_core::PipelineAttemptIdV1,
            ) -> Result<pos_core::PipelineReceiptLookupV1, pos_core::CoreError> {
                self.$field
                    .lookup_pipeline_receipt(timeline, key, attempt_id)
            }
        }

        forward_factual_prefix_reads!($store, $field);
        forward_scheduled_admission_fence_and_authority!($store, $field);
    };
}

/// Forward only the admission-fence and authority ports of a test store
/// decorator that customizes its admitted-batch port.
#[cfg(test)]
macro_rules! forward_scheduled_admission_fence_and_authority {
    ($store:ty, $field:ident) => {
        impl pos_core::PipelineAdmissionFencePublisherV1 for $store {
            fn set_pipeline_admission_fence(
                &mut self,
                timeline: pos_core::TimelineId,
                fence: pos_core::PipelineAdmissionFenceV1,
            ) -> Result<(), pos_core::CoreError> {
                self.$field.set_pipeline_admission_fence(timeline, fence)
            }

            fn pipeline_admission_fence(
                &self,
                timeline: pos_core::TimelineId,
            ) -> Result<Option<pos_core::PipelineAdmissionFenceV1>, pos_core::CoreError> {
                self.$field.pipeline_admission_fence(timeline)
            }
        }

        impl pos_core::AuthorityPersistencePortV1 for $store {
            fn bind_authority_persistence(
                &mut self,
                binding: pos_core::AuthorityPersistenceBindingV1,
            ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
                self.$field.bind_authority_persistence(binding)
            }

            fn issue_capability_grant(
                &mut self,
                permit: pos_core::AuthorityMutationPermitV1,
                grant: &pos_core::CapabilityGrantV1,
            ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1>
            {
                self.$field.issue_capability_grant(permit, grant)
            }

            fn revoke_capability_grant(
                &mut self,
                permit: pos_core::AuthorityMutationPermitV1,
                revocation: &pos_core::CapabilityRevocationV1,
            ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1>
            {
                self.$field.revoke_capability_grant(permit, revocation)
            }

            fn load_authority(
                &self,
                leaf_grant_id: pos_core::Hash,
            ) -> Result<pos_core::PersistedAuthorityV1, pos_core::AuthorityPersistenceErrorV1> {
                self.$field.load_authority(leaf_grant_id)
            }

            fn record_authorization_denial(
                &mut self,
                permit: pos_core::AuthorizationDenialPermitV1,
            ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
                self.$field.record_authorization_denial(permit)
            }

            fn load_authorization_denials(
                &self,
                from: u64,
                limit: usize,
            ) -> Result<
                Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>,
                pos_core::AuthorityPersistenceErrorV1,
            > {
                self.$field.load_authorization_denials(from, limit)
            }
        }
    };
}

/// Private compatibility adapter over the host's generation-bound senders.
///
/// The concrete `MemoryStore` or `SQLite` adapter remains exclusively owned by
/// `ErasureExecutionHostV1`; experiment code cannot recover raw store or gate
/// publication authority through this wrapper.
struct HostedExperimentStore {
    host: Mutex<pos_runtime::ErasureExecutionHostV1>,
    gate: Arc<dyn pos_core::ErasureGate>,
}

impl HostedExperimentStore {
    /// Open `config` under the erasure authority the shared loader composes
    /// from this process's deployment trust source.
    fn open(config: pos_store::StoreConfig) -> Result<Self, LocalErasureOpenErrorV1> {
        Self::open_with_trust(config, &LocalErasureTrustSourceV1::from_environment())
    }

    /// Open `config` under the erasure authority composed from `source`:
    /// closed for a store without an erasure store identity, else the Local
    /// erasure authority with no executor, or a typed refusal.
    fn open_with_trust(
        config: pos_store::StoreConfig,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<Self, LocalErasureOpenErrorV1> {
        LocalErasureRecoveryV1::open_host(config, source).map(|host| {
            let gate = host.containment_gate();
            Self {
                host: Mutex::new(host),
                gate,
            }
        })
    }

    fn containment_gate(&self) -> Arc<dyn pos_core::ErasureGate> {
        Arc::clone(&self.gate)
    }

    fn with_host<T>(
        &self,
        operation: impl FnOnce(
            &mut pos_runtime::ErasureExecutionHostV1,
        ) -> Result<T, ErasureHostErrorV1>,
    ) -> Result<T, CoreError> {
        self.host
            .lock()
            .map_err(|_| CoreError::ErasureContainmentUnavailable)
            .and_then(|mut host| operation(&mut host).map_err(host_error))
    }

    /// Run one scheduled-admission operation on the host-owned store.
    fn with_admission<T>(
        &self,
        operation: impl FnOnce(&mut dyn pos_runtime::ScheduledAdmissionPortsV1) -> T,
    ) -> Result<T, CoreError> {
        self.with_host(|host| {
            host.command_sender()
                .and_then(|mut sender| sender.with_scheduled_admission(operation))
        })
    }
}

impl pos_core::PipelineAdmissionPortV1 for HostedExperimentStore {
    fn admit_pipeline_batch(
        &mut self,
        basis: &pos_core::PipelineAdmissionBasisV1,
    ) -> Result<pos_core::PipelineOutcomeV1, CoreError> {
        self.with_admission(|store| store.admit_pipeline_batch(basis))
            .and_then(std::convert::identity)
    }

    fn purge_expired_pipeline_receipts_bounded(
        &mut self,
        limit: std::num::NonZeroUsize,
    ) -> Result<pos_core::store::PurgeOutcome, CoreError> {
        self.with_admission(|store| store.purge_expired_pipeline_receipts_bounded(limit))
            .and_then(std::convert::identity)
    }

    fn lookup_pipeline_receipt(
        &mut self,
        timeline: TimelineId,
        key: pos_core::AppendDedupKey,
        attempt_id: pos_core::PipelineAttemptIdV1,
    ) -> Result<pos_core::PipelineReceiptLookupV1, CoreError> {
        self.with_admission(|store| store.lookup_pipeline_receipt(timeline, key, attempt_id))
            .and_then(std::convert::identity)
    }
}

impl pos_core::FactualPrefixReadPortV1 for HostedExperimentStore {
    fn last_committed_factual_tick(
        &self,
        timeline: TimelineId,
    ) -> Result<pos_core::FactualHeadV1, CoreError> {
        self.with_admission(|store| store.last_committed_factual_tick(timeline))
            .and_then(std::convert::identity)
    }

    fn cut_tick_at(
        &self,
        timeline: TimelineId,
        seq: Seq,
    ) -> Result<pos_core::FactualCutV1, CoreError> {
        self.with_admission(|store| store.cut_tick_at(timeline, seq))
            .and_then(std::convert::identity)
    }

    fn nodes_for_committed_events(
        &self,
        timeline: TimelineId,
        seqs: &[Seq],
    ) -> Result<Vec<Option<pos_core::DependencyNodeRecordV1>>, CoreError> {
        self.with_admission(|store| store.nodes_for_committed_events(timeline, seqs))
            .and_then(std::convert::identity)
    }

    fn nodes_by_digest(
        &self,
        timeline: TimelineId,
        digests: &[Hash],
    ) -> Result<Vec<Option<pos_core::factual_dependency::BoundFactualNodeV1>>, CoreError> {
        self.with_admission(|store| store.nodes_by_digest(timeline, digests))
            .and_then(std::convert::identity)
    }

    fn last_step_node(
        &self,
        timeline: TimelineId,
        owner: &pos_core::FactualOwnerIdV1,
    ) -> Result<Option<pos_core::DependencyNodeRecordV1>, CoreError> {
        self.with_admission(|store| store.last_step_node(timeline, owner))
            .and_then(std::convert::identity)
    }

    fn factual_set_counts(
        &self,
        timeline: TimelineId,
    ) -> Result<pos_core::RecordedSetCountsV1, CoreError> {
        self.with_admission(|store| store.factual_set_counts(timeline))
            .and_then(std::convert::identity)
    }

    fn next_factual_segment(
        &self,
        timeline: TimelineId,
    ) -> Result<pos_core::FactualNextSegmentV1, CoreError> {
        self.with_admission(|store| store.next_factual_segment(timeline))
            .and_then(std::convert::identity)
    }

    fn fold_cursor(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::FactualFoldCursorV1>, CoreError> {
        self.with_admission(|store| store.fold_cursor(timeline))
            .and_then(std::convert::identity)
    }

    fn fold_window(
        &self,
        timeline: TimelineId,
        after: Seq,
        through: Seq,
    ) -> Result<pos_core::FactualFoldWindowV1, CoreError> {
        self.with_admission(|store| store.fold_window(timeline, after, through))
            .and_then(std::convert::identity)
    }
}

impl pos_core::PipelineAdmissionFencePublisherV1 for HostedExperimentStore {
    fn set_pipeline_admission_fence(
        &mut self,
        timeline: TimelineId,
        fence: pos_core::PipelineAdmissionFenceV1,
    ) -> Result<(), CoreError> {
        self.with_admission(|store| store.set_pipeline_admission_fence(timeline, fence))
            .and_then(std::convert::identity)
    }

    fn pipeline_admission_fence(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<pos_core::PipelineAdmissionFenceV1>, CoreError> {
        self.with_admission(|store| store.pipeline_admission_fence(timeline))
            .and_then(std::convert::identity)
    }
}

/// Authority persistence through the host; a host failure is reported as the
/// closed `Unavailable` persistence error.
impl pos_core::AuthorityPersistencePortV1 for HostedExperimentStore {
    fn bind_authority_persistence(
        &mut self,
        binding: pos_core::AuthorityPersistenceBindingV1,
    ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
        self.with_admission(|store| store.bind_authority_persistence(binding))
            .unwrap_or(Err(pos_core::AuthorityPersistenceErrorV1::Unavailable))
    }

    fn issue_capability_grant(
        &mut self,
        permit: pos_core::AuthorityMutationPermitV1,
        grant: &pos_core::CapabilityGrantV1,
    ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1> {
        self.with_admission(|store| store.issue_capability_grant(permit, grant))
            .unwrap_or(Err(pos_core::AuthorityPersistenceErrorV1::Unavailable))
    }

    fn revoke_capability_grant(
        &mut self,
        permit: pos_core::AuthorityMutationPermitV1,
        revocation: &pos_core::CapabilityRevocationV1,
    ) -> Result<pos_core::AuthorityCommitOutcomeV1, pos_core::AuthorityPersistenceErrorV1> {
        self.with_admission(|store| store.revoke_capability_grant(permit, revocation))
            .unwrap_or(Err(pos_core::AuthorityPersistenceErrorV1::Unavailable))
    }

    fn load_authority(
        &self,
        leaf_grant_id: pos_core::Hash,
    ) -> Result<pos_core::PersistedAuthorityV1, pos_core::AuthorityPersistenceErrorV1> {
        self.with_admission(|store| store.load_authority(leaf_grant_id))
            .unwrap_or(Err(pos_core::AuthorityPersistenceErrorV1::Unavailable))
    }

    fn record_authorization_denial(
        &mut self,
        permit: pos_core::AuthorizationDenialPermitV1,
    ) -> Result<(), pos_core::AuthorityPersistenceErrorV1> {
        self.with_admission(|store| store.record_authorization_denial(permit))
            .unwrap_or(Err(pos_core::AuthorityPersistenceErrorV1::Unavailable))
    }

    fn load_authorization_denials(
        &self,
        from: u64,
        limit: usize,
    ) -> Result<
        Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>,
        pos_core::AuthorityPersistenceErrorV1,
    > {
        self.with_admission(|store| store.load_authorization_denials(from, limit))
            .unwrap_or(Err(pos_core::AuthorityPersistenceErrorV1::Unavailable))
    }
}

impl EventStore for HostedExperimentStore {
    fn bind_erasure_gate(
        &mut self,
        _gate: Arc<pos_core::ErasureContainmentGateV1>,
    ) -> Result<(), CoreError> {
        // The host owns the concrete gate; this adapter exposes only its read-only view.
        Err(CoreError::ErasureContainmentUnavailable)
    }

    fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
        self.with_host(|host| {
            host.command_sender()
                .and_then(|mut sender| sender.create_timeline(name))
        })
    }

    fn append(
        &mut self,
        timeline: TimelineId,
        drafts: &[EventDraft],
    ) -> Result<Vec<Event>, CoreError> {
        self.with_host(|host| {
            host.command_sender()
                .and_then(|mut sender| sender.append(timeline, drafts))
        })
    }

    fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
        self.read_bounded(
            timeline,
            range,
            EventReadBounds::new(usize::MAX, usize::MAX, usize::MAX, usize::MAX),
        )
    }

    fn read_bounded(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, CoreError> {
        self.with_host(|host| {
            host.read_sender()
                .and_then(|mut sender| sender.read_bounded(timeline, range, bounds))
        })
    }

    fn fork(&mut self, parent: TimelineId, at_seq: Seq, name: &str) -> Result<Timeline, CoreError> {
        self.with_host(|host| {
            host.command_sender()
                .and_then(|mut sender| sender.fork_timeline(parent, at_seq, name))
        })
    }

    fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
        self.with_host(|host| host.read_sender().and_then(|mut sender| sender.timelines()))
    }

    fn get_timeline(&self, timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
        self.with_host(|host| {
            host.read_sender()
                .and_then(|mut sender| sender.timeline(timeline))
        })
    }

    fn logical_head(&self, timeline: TimelineId) -> Result<Seq, CoreError> {
        self.with_host(|host| {
            host.read_sender()
                .and_then(|mut sender| sender.logical_head(timeline))
        })
    }
}

/// The store error of each erasure host error, indexed by its stable code
/// (`ErasureHostErrorV1::code`). The oracle test
/// `every_host_error_routes_through_the_experiment_table` fails to compile
/// until a new host error is routed here.
const HOST_ERRORS: [fn() -> CoreError; ErasureHostErrorV1::COUNT] = [
    containment_unavailable,
    || CoreError::ErasureAccessFrozen,
    containment_unavailable,
    experiment_operation_rejected,
    experiment_operation_rejected,
    experiment_operation_rejected,
    gateway_bound_store,
];

const _: () = assert!(HOST_ERRORS.len() == ErasureHostErrorV1::COUNT);

/// The store error of `error`; a host error past the table fails closed as
/// unavailable containment.
fn host_error(error: ErasureHostErrorV1) -> CoreError {
    HOST_ERRORS
        .get(error as usize)
        .copied()
        .unwrap_or(containment_unavailable)()
}

const fn containment_unavailable() -> CoreError {
    CoreError::ErasureContainmentUnavailable
}

fn gateway_bound_store() -> CoreError {
    CoreError::Storage(
        "the store is bound to a Gateway execution mode; only Gateway processes write it"
            .to_owned(),
    )
}

fn experiment_operation_rejected() -> CoreError {
    CoreError::Storage("erasure host rejected experiment operation".to_owned())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod host_store_tests {
    use super::*;
    use pos_core::{CanonicalBytes, Capability, EntityId, Kind, Plugin, PluginId, Reducer, State};
    use std::cell::Cell;

    struct ProjectionProbe {
        id: PluginId,
    }

    impl Plugin for ProjectionProbe {
        fn id(&self) -> PluginId {
            self.id
        }

        fn name(&self) -> &'static str {
            "projection-probe"
        }

        fn capability(&self) -> Capability {
            Capability {
                owned_event_types: vec![Kind::new("projection.public")],
                owned_entity_kinds: vec![],
                has_driver: false,
                has_reducer: true,
            }
        }
    }

    struct CountReducer;

    impl Reducer for CountReducer {
        fn initial(&self) -> State {
            State::new()
        }

        fn apply(&self, state: &mut State, _: &Event) {
            let count = state
                .get("count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            state.set("count", serde_json::json!(count + 1));
        }
    }

    struct FailSecondTimelineLookupStore {
        inner: Box<dyn pos_runtime::ScheduledAdmissionStoreV1>,
        lookups: Cell<u32>,
    }

    forward_scheduled_admission_ports!(FailSecondTimelineLookupStore, inner);

    impl EventStore for FailSecondTimelineLookupStore {
        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            self.inner.create_timeline(name)
        }

        fn append(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            self.inner.append(timeline, drafts)
        }

        fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
            self.inner.read(timeline, range)
        }

        fn fork(
            &mut self,
            parent: TimelineId,
            at_seq: Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            self.inner.fork(parent, at_seq, name)
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            self.inner.list_timelines()
        }

        fn get_timeline(&self, timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
            let call = self.lookups.get() + 1;
            self.lookups.set(call);
            if call == 2 {
                Err(CoreError::Storage(
                    "injected prefix lookup failure".to_owned(),
                ))
            } else {
                self.inner.get_timeline(timeline)
            }
        }

        fn logical_head(&self, timeline: TimelineId) -> Result<Seq, CoreError> {
            self.inner.logical_head(timeline)
        }
    }

    #[test]
    fn delegates_the_experiment_store_surface() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = HostedExperimentStore::open(pos_store::StoreConfig::Memory)?;
        assert!(store
            .bind_erasure_gate(Arc::new(pos_core::ErasureContainmentGateV1::new_test_open()))
            .is_err());

        let parent = store.create_timeline("parent")?;
        let drafts = [EventDraft::new(
            EntityId::new(),
            Kind::new("experiment.host.test"),
            CanonicalBytes::from_vec(b"payload".to_vec()),
        )];
        let appended = store.append(parent.id(), &drafts)?;
        assert_eq!(appended.len(), 1);
        assert_eq!(store.read(parent.id(), SeqRange::all())?.len(), 1);
        assert_eq!(
            store
                .read_bounded(
                    parent.id(),
                    SeqRange::all(),
                    EventReadBounds::new(16, 32, 4, 4),
                )?
                .len(),
            1
        );
        assert_eq!(store.logical_head(parent.id())?, Seq::from_u64(1));
        assert_eq!(
            store
                .get_timeline(parent.id())?
                .map(|timeline| timeline.id()),
            Some(parent.id())
        );
        assert_eq!(store.list_timelines()?.len(), 1);
        let child = store.fork(parent.id(), Seq::from_u64(1), "child")?;
        assert_eq!(child.meta.fork_point, Some((parent.id(), Seq::from_u64(1))));
        Ok(())
    }

    #[test]
    fn restored_fork_rejects_stale_projection_before_creating_child(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut store = HostedExperimentStore::open(pos_store::StoreConfig::Memory)?;
        let parent = store.create_timeline("projection-parent")?;
        let events = store.append(
            parent.id(),
            &[EventDraft::new(
                EntityId::new(),
                Kind::new("projection.public"),
                CanonicalBytes::from_vec(Vec::new()),
            )],
        )?;
        let head = events.last().map_or(Seq::ZERO, |event| event.seq);
        let mut registry =
            pos_runtime::PluginRegistry::new().with_erasure_gate(store.containment_gate());
        registry.fold_events(parent.id(), &events);
        registry.restore_driver_state(
            &[pos_runtime::TimelineHistorySegment::new(parent.id(), head)],
            &events,
        )?;

        let unrelated = store.create_timeline("new-generation")?;
        assert!(matches!(
            registry.fork_restored_timeline(&mut store, parent.id(), head, "stale-child"),
            Err(pos_runtime::RuntimeError::Authority(
                pos_core::AuthorityErrorV1::SourceUnavailable
            ))
        ));
        let timelines = store.list_timelines()?;
        assert_eq!(timelines.len(), 2);
        assert!(timelines
            .iter()
            .any(|timeline| timeline.id() == parent.id()));
        assert!(timelines
            .iter()
            .any(|timeline| timeline.id() == unrelated.id()));
        Ok(())
    }

    #[test]
    fn host_generation_change_refolds_the_captured_prefix() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut store = HostedExperimentStore::open(pos_store::StoreConfig::Memory)?;
        let timeline = store.create_timeline("projection-source")?;
        let entity = EntityId::new();
        let events = store.append(
            timeline.id(),
            &[EventDraft::new(
                entity,
                Kind::new("projection.public"),
                CanonicalBytes::from_vec(Vec::new()),
            )],
        )?;
        let mut registry =
            pos_runtime::PluginRegistry::new().with_erasure_gate(store.containment_gate());
        registry.register_generated(
            &ProjectionProbe {
                id: PluginId::new(),
            },
            Some(Box::new(CountReducer)),
            None,
        )?;
        registry.fold_events(timeline.id(), &events);
        assert!(registry.validate_projection_source(timeline.id()).is_ok());

        store.create_timeline("inventory-successor")?;
        assert!(registry.validate_projection_source(timeline.id()).is_err());
        registry.fold_events(timeline.id(), &events);
        assert!(registry.validate_projection_source(timeline.id()).is_err());

        let shared: SharedEventStore = Arc::new(Mutex::new(Box::new(store)));
        let captured = lock_store(&shared)
            .and_then(|store| capture_pending_range(&**store, timeline.id(), Seq::ZERO))?;
        let mut boundary = TickBoundaryCoordinator {
            folded_through: Seq::ZERO,
        };
        assert_eq!(
            fold_host_captured_range(&shared, &mut boundary, &mut registry, &captured)?,
            FoldedEventCount(1)
        );
        assert_eq!(boundary.folded_through, captured.through);
        assert!(registry.validate_projection_source(timeline.id()).is_ok());

        assert!(refold_host_projection_prefix(
            &shared,
            &mut registry,
            TimelineId::new(),
            captured.through
        )
        .is_err());
        let projections = registry.into_authorized_projections(
            timeline.id(),
            captured.through,
            0,
            None,
            Some(&events),
        )?;
        assert_eq!(
            projections
                .state_for_reducer(timeline.id(), "projection-probe", &entity)?
                .and_then(|state| state.get("count").and_then(serde_json::Value::as_u64)),
            Some(1)
        );
        let mut registry = pos_runtime::PluginRegistry::new().without_erasure_gate();
        assert!(
            fold_host_captured_range(&shared, &mut boundary, &mut registry, &captured).is_err()
        );
        Ok(())
    }

    #[test]
    fn session_refreshes_projection_source_after_inventory_change(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut experiment = Experiment::new(ExperimentConfig {
            name: "generation-refresh".to_owned(),
            stop: StopCondition::MaxTicks(1),
            store_config: pos_store::StoreConfig::Memory,
        });
        experiment.register_generated(
            &ProjectionProbe {
                id: PluginId::new(),
            },
            Some(Box::new(CountReducer)),
            None,
        )?;
        let mut session = experiment.start()?;
        let timeline = session.timeline.id();
        let entity = EntityId::new();
        lock_store(&session.store)?.append(
            timeline,
            &[EventDraft::new(
                entity,
                Kind::new("projection.public"),
                CanonicalBytes::from_vec(Vec::new()),
            )],
        )?;
        assert!(matches!(
            session.step_tick()?,
            TickOutcome::Advanced {
                folded_events: 1,
                ..
            }
        ));
        lock_store(&session.store)?.create_timeline("new-generation-before-tick")?;
        let (folded, committed) = session.prepare_tick()?;
        assert_eq!(folded, 0);
        assert_eq!(committed.len(), 1);
        assert!(session
            .registry
            .validate_projection_source(timeline)
            .is_ok());

        lock_store(&session.store)?.create_timeline("new-generation-before-result")?;
        let result = session.run_to_completion()?;
        assert_eq!(result.total_events, 1);
        assert_eq!(result.timeline_id, timeline);
        assert_eq!(
            result
                .projections
                .state_for_reducer(timeline, "projection-probe", &entity)?
                .and_then(|state| state.get("count").and_then(serde_json::Value::as_u64)),
            Some(1)
        );
        Ok(())
    }

    #[test]
    fn failed_projection_refresh_faults_the_session() -> Result<(), Box<dyn std::error::Error>> {
        let mut session = Experiment::new(ExperimentConfig {
            name: "failed-refresh".to_owned(),
            stop: StopCondition::MaxTicks(1),
            store_config: pos_store::StoreConfig::Memory,
        })
        .start()?;
        session.registry = std::mem::take(&mut session.registry).without_erasure_gate();
        let captured = lock_store(&session.store)
            .and_then(|store| capture_pending_range(&**store, session.timeline.id(), Seq::ZERO))?;
        assert!(session.fold_captured_range_or_fault(&captured).is_err());
        assert_eq!(session.health, SessionHealth::Faulted);

        let mut retry = Experiment::new(ExperimentConfig {
            name: "failed-tick-refresh".to_owned(),
            stop: StopCondition::MaxTicks(1),
            store_config: pos_store::StoreConfig::Memory,
        })
        .start()?;
        retry.registry = std::mem::take(&mut retry.registry).without_erasure_gate();
        assert!(retry.prepare_tick().is_err());
        assert_eq!(retry.health, SessionHealth::Faulted);

        let mut read_failure = Experiment::new(ExperimentConfig {
            name: "prefix-read-failure".to_owned(),
            stop: StopCondition::MaxTicks(1),
            store_config: pos_store::StoreConfig::Memory,
        })
        .start()?;
        {
            let mut store = lock_store(&read_failure.store)?;
            let inner = std::mem::replace(&mut *store, Box::new(test_memory_store()));
            *store = Box::new(FailSecondTimelineLookupStore {
                inner,
                lookups: Cell::new(0),
            });
        }
        assert!(read_failure.prepare_tick().is_err());

        let mut experiment = Experiment::new(ExperimentConfig {
            name: "failed-append-refresh".to_owned(),
            stop: StopCondition::MaxTicks(1),
            store_config: pos_store::StoreConfig::Memory,
        });
        experiment.register_generated(
            &ProjectionProbe {
                id: PluginId::new(),
            },
            Some(Box::new(CountReducer)),
            None,
        )?;
        let mut append_session = experiment.start()?;
        append_session.registry =
            std::mem::take(&mut append_session.registry).without_erasure_gate();
        assert!(append_session
            .append_events(&[EventDraft::new(
                EntityId::new(),
                Kind::new("projection.public"),
                CanonicalBytes::from_vec(Vec::new()),
            )])
            .is_err());
        assert_eq!(append_session.health, SessionHealth::Faulted);

        let mut terminal = Experiment::new(ExperimentConfig {
            name: "failed-result-refresh".to_owned(),
            stop: StopCondition::MaxTicks(0),
            store_config: pos_store::StoreConfig::Memory,
        })
        .start()?;
        terminal.registry = std::mem::take(&mut terminal.registry).without_erasure_gate();
        assert!(terminal.run_to_completion().is_err());
        Ok(())
    }

    const fn admission_hash(value: u8) -> pos_core::Hash {
        pos_core::Hash::from_bytes([value; 32])
    }

    /// One registry-attested root grant and its revocation.
    fn admission_authority_fixture() -> Result<
        (
            pos_core::AuthorityPersistenceHostV1,
            pos_core::CapabilityGrantV1,
            pos_core::CapabilityRevocationV1,
        ),
        Box<dyn std::error::Error>,
    > {
        let principal = pos_core::PrincipalRefV1::try_new([7; 16], "local.test")?;
        let authority_timeline = TimelineId::new();
        let grant =
            pos_core::CapabilityGrantV1::try_from_draft(pos_core::CapabilityGrantDraftV1 {
                grant_id: admission_hash(1),
                grantor: principal.clone(),
                grantee: pos_core::AuthorityGranteeV1::Principal(principal),
                trust_domain: "local.test".to_owned(),
                scope: pos_core::CapabilityScopeV1::try_from_draft(
                    pos_core::CapabilityScopeDraftV1 {
                        resources: vec!["world".to_owned()],
                        actions: vec!["act".to_owned()],
                        purposes: vec!["simulation".to_owned()],
                        audiences: vec!["local-host".to_owned()],
                        actor_entity_ids: vec![EntityId::new()],
                        subject_ids: Vec::new(),
                        participant_ids: Vec::new(),
                        plugin_id: None,
                        principal_roles: vec![pos_core::AuthorityRoleV1::Actor],
                        max_uses: 10,
                        budget: 100,
                        environment_constraints: vec!["local-only".to_owned()],
                    },
                )?,
                valid_from_position: Seq::from_u64(1),
                valid_until_position: Seq::from_u64(100),
                parent_grant_id: None,
                delegation_depth: 0,
                max_delegation_depth: 0,
                permitted_delegate_classes: Vec::new(),
                consent_references: Vec::new(),
                policy_revision: admission_hash(9),
                issuance_timeline: authority_timeline,
                issuance_seq: Seq::from_u64(1),
                revocation_epoch: 0,
                revocation_fence: None,
                authority_registry_digest: admission_hash(7),
            })?;
        let registry = pos_core::AuthorityRegistrySnapshotV1::try_new(
            &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
            admission_hash(7),
            vec![admission_hash(200)],
            vec![grant.binding_digest()?],
            Vec::new(),
        )?;
        let revocation = pos_core::CapabilityRevocationV1::try_from_draft(
            pos_core::CapabilityRevocationDraftV1 {
                grant_id: admission_hash(1),
                authority_timeline,
                fence_position: Seq::from_u64(2),
                revocation_epoch: 1,
                policy_revision: admission_hash(9),
                authority_registry_digest: admission_hash(7),
            },
        )?;
        Ok((
            pos_core::AuthorityPersistenceHostV1::new(&registry),
            grant,
            revocation,
        ))
    }

    #[test]
    fn hosted_store_forwards_every_scheduled_admission_port(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use pos_core::{
            AuthorityPersistencePortV1, PipelineAdmissionFencePublisherV1, PipelineAdmissionPortV1,
        };

        let mut store = HostedExperimentStore::open(pos_store::StoreConfig::Memory)?;
        let timeline = store.create_timeline("hosted-admission")?.id();
        let purged = store.purge_expired_pipeline_receipts_bounded(std::num::NonZeroUsize::MIN)?;
        assert_eq!(purged.removed, 0);
        assert!(store.pipeline_admission_fence(timeline)?.is_none());

        let (authority, grant, revocation) = admission_authority_fixture()?;
        store.bind_authority_persistence(authority.persistence_binding())?;
        store.issue_capability_grant(authority.authorize_grant(&grant)?, &grant)?;
        assert_eq!(
            store.load_authority(grant.grant_id())?.revocation_epoch(),
            0
        );
        store.revoke_capability_grant(
            authority.authorize_revocation(&grant, &revocation)?,
            &revocation,
        )?;
        assert_eq!(
            store.load_authority(grant.grant_id())?.revocation_epoch(),
            1
        );
        let mut bytes = [0_u8; pos_core::AUTHORIZATION_DENIAL_RECORD_BYTES];
        bytes[..4].copy_from_slice(b"ADN1");
        bytes[4] = 1;
        bytes[69] = pos_core::AuthorizationOutcomeV1::Expired.code();
        bytes[70] = u8::MAX;
        let denial = pos_core::AuthorizationDenialEvidenceV1::decode(&bytes)?;
        store.record_authorization_denial(authority.authorize_denial(denial))?;
        assert_eq!(store.load_authorization_denials(0, 8)?, vec![(1, denial)]);
        Ok(())
    }

    /// The forwarders run over an empty Timeline: the host exclusively owns its
    /// store and `seed_factual_prefix` is a Memory-adapter test seam that is
    /// unreachable through the hosted wrapper, so no prefix can be seeded here.
    /// The decorator forwarder test in `pos-runtime` seeds one and asserts the
    /// non-empty results.
    #[test]
    fn hosted_store_forwards_every_factual_prefix_read() -> Result<(), Box<dyn std::error::Error>> {
        use pos_core::{FactualCutV1, FactualHeadV1, FactualOwnerIdV1, FactualPrefixReadPortV1};

        let mut store = HostedExperimentStore::open(pos_store::StoreConfig::Memory)?;
        let timeline = store.create_timeline("hosted-factual-reads")?.id();
        assert_eq!(
            store.last_committed_factual_tick(timeline)?,
            FactualHeadV1 {
                tick: 0,
                last_seq: Seq::ZERO,
            }
        );
        assert_eq!(
            store.cut_tick_at(timeline, Seq::ZERO)?,
            FactualCutV1::Boundary { cut_tick: 0 }
        );
        assert_eq!(
            store.nodes_for_committed_events(timeline, &[Seq::from_u64(1)])?,
            vec![None]
        );
        assert_eq!(
            store.nodes_by_digest(timeline, &[admission_hash(5)])?,
            vec![None]
        );
        let owner = FactualOwnerIdV1::new("driver.absent".to_owned());
        assert!(store.last_step_node(timeline, &owner)?.is_none());
        assert_eq!(
            store.factual_set_counts(timeline)?,
            pos_core::RecordedSetCountsV1::default()
        );
        assert!(store.fold_cursor(timeline)?.is_none());
        assert_eq!(
            store.fold_window(timeline, Seq::ZERO, Seq::from_u64(1))?,
            pos_core::FactualFoldWindowV1::default()
        );
        Ok(())
    }

    /// One ordinary experiment Event draft.
    fn fold_read_draft(value: u8) -> EventDraft {
        EventDraft::new(
            EntityId::new(),
            Kind::new("experiment.host.test"),
            CanonicalBytes::from_vec(vec![value]),
        )
    }

    /// Insert a fold-head row of `timeline` without a head, scanned through
    /// `seq` 1, into the `SQLite` file while no store holds it, so the reads
    /// need no scheduled Tick.
    fn seed_fold_head(path: &std::path::Path, timeline: TimelineId) -> rusqlite::Result<()> {
        let zero = "0".repeat(64);
        let table = "counterfactual_dependency_fold_heads";
        let columns = "(timeline_id, tick, scanned_through, sealed)";
        // The Timeline has no owner, so the record holds the digest as it is.
        let head = format!("815820{zero}");
        let sql = format!("INSERT INTO {table} {columns} VALUES ('{timeline}', 1, 1, X'{head}');");
        rusqlite::Connection::open(path)?.execute_batch(&sql)
    }

    /// A seeded fold-head row and appended Events reach the caller through
    /// the hosted forwarders and the decorator forwarders alike, so neither
    /// forwards to a stub.
    #[test]
    fn hosted_and_decorated_stores_forward_non_empty_fold_reads(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use pos_core::{FactualFoldCursorV1, FactualPrefixReadPortV1};

        let directory = tempfile::tempdir()?;
        let cursor = Some(FactualFoldCursorV1 {
            scanned_through: Seq::from_u64(1),
            head: None,
        });
        let (after, through) = (Seq::ZERO, Seq::from_u64(2));
        let drafts = [fold_read_draft(1), fold_read_draft(2)];

        let hosted_path = directory.path().join("hosted.db");
        let hosted_text = hosted_path.to_string_lossy().into_owned();
        let config = || pos_store::StoreConfig::Sqlite {
            path: hosted_text.clone(),
        };
        let mut hosted = HostedExperimentStore::open(config())?;
        let timeline = hosted.create_timeline("hosted-fold-reads")?.id();
        hosted.append(timeline, &drafts)?;
        drop(hosted);
        seed_fold_head(&hosted_path, timeline)?;
        let hosted = HostedExperimentStore::open(config())?;
        assert_eq!(hosted.fold_cursor(timeline)?, cursor);
        let window = hosted.fold_window(timeline, after, through)?;
        let listed = window.events.iter().map(|event| event.payload_hash);
        let events = hosted.read(timeline, SeqRange::all())?;
        let appended = events.iter().map(|event| event.payload_hash);
        assert_eq!(listed.collect::<Vec<_>>(), appended.collect::<Vec<_>>());
        assert_eq!(window.events.len(), 2);

        let inner_path = directory.path().join("inner.db");
        let inner_text = inner_path.to_string_lossy().into_owned();
        let open_inner = || -> Result<pos_store::sqlite::SqliteStore, CoreError> {
            let mut store = pos_store::sqlite::SqliteStore::open(&inner_text)?;
            let gate = Arc::new(pos_core::ErasureContainmentGateV1::new_test_open());
            store.bind_erasure_gate(gate)?;
            Ok(store)
        };
        let mut inner = open_inner()?;
        let timeline = inner.create_timeline("decorated-fold-reads")?.id();
        inner.append(timeline, &drafts)?;
        drop(inner);
        seed_fold_head(&inner_path, timeline)?;
        let inner = open_inner()?;
        let expected = inner.fold_window(timeline, after, through)?;
        assert_eq!(expected.events.len(), 2);
        let decorated = FailSecondTimelineLookupStore {
            inner: Box::new(inner),
            lookups: Cell::new(0),
        };
        assert_eq!(decorated.fold_cursor(timeline)?, cursor);
        assert_eq!(decorated.fold_window(timeline, after, through)?, expected);
        Ok(())
    }

    #[test]
    fn poisoned_host_and_host_errors_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let store = HostedExperimentStore::open(pos_store::StoreConfig::Memory)?;
        drop(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || {
                let _guard = store
                    .host
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::panic::resume_unwind(Box::new("poison hosted experiment store"));
            },
        )));
        assert!(matches!(
            store.list_timelines(),
            Err(CoreError::ErasureContainmentUnavailable)
        ));

        assert!(matches!(
            host_error(ErasureHostErrorV1::AccessFrozen),
            CoreError::ErasureAccessFrozen
        ));
        for error in [
            ErasureHostErrorV1::RecoveryUnavailable,
            ErasureHostErrorV1::StaleGeneration,
        ] {
            assert!(matches!(
                host_error(error),
                CoreError::ErasureContainmentUnavailable
            ));
        }
        for error in [
            ErasureHostErrorV1::AuthorizationDenied,
            ErasureHostErrorV1::Conflict,
            ErasureHostErrorV1::AdapterFailure,
        ] {
            assert!(matches!(host_error(error), CoreError::Storage(_)));
        }
        assert!(host_error(ErasureHostErrorV1::ModeBindingStale)
            .to_string()
            .contains("bound to a Gateway execution mode"));
        Ok(())
    }

    /// The exhaustive oracle of the host error table: a new host error fails
    /// to compile here until it is routed.
    fn oracle_error(error: ErasureHostErrorV1) -> CoreError {
        match error {
            ErasureHostErrorV1::RecoveryUnavailable | ErasureHostErrorV1::StaleGeneration => {
                CoreError::ErasureContainmentUnavailable
            }
            ErasureHostErrorV1::AccessFrozen => CoreError::ErasureAccessFrozen,
            ErasureHostErrorV1::AuthorizationDenied
            | ErasureHostErrorV1::Conflict
            | ErasureHostErrorV1::AdapterFailure => experiment_operation_rejected(),
            ErasureHostErrorV1::ModeBindingStale => gateway_bound_store(),
        }
    }

    /// The exhaustive successor of each variant, `None` after the last: a new
    /// variant fails to compile here until it joins the walk.
    const fn next_host_error(variant: ErasureHostErrorV1) -> Option<ErasureHostErrorV1> {
        match variant {
            ErasureHostErrorV1::RecoveryUnavailable => Some(ErasureHostErrorV1::AccessFrozen),
            ErasureHostErrorV1::AccessFrozen => Some(ErasureHostErrorV1::StaleGeneration),
            ErasureHostErrorV1::StaleGeneration => Some(ErasureHostErrorV1::AuthorizationDenied),
            ErasureHostErrorV1::AuthorizationDenied => Some(ErasureHostErrorV1::Conflict),
            ErasureHostErrorV1::Conflict => Some(ErasureHostErrorV1::AdapterFailure),
            ErasureHostErrorV1::AdapterFailure => Some(ErasureHostErrorV1::ModeBindingStale),
            ErasureHostErrorV1::ModeBindingStale => None,
        }
    }

    #[test]
    fn every_host_error_routes_through_the_experiment_table() {
        let mut walked = 0;
        let mut last = ErasureHostErrorV1::RecoveryUnavailable;
        let mut current = Some(ErasureHostErrorV1::RecoveryUnavailable);
        while let Some(variant) = current {
            assert_eq!(variant as usize, walked);
            assert_eq!(
                format!("{:?}", host_error(variant)),
                format!("{:?}", oracle_error(variant))
            );
            last = variant;
            walked += 1;
            current = next_host_error(variant);
        }
        assert_eq!(walked, ErasureHostErrorV1::COUNT);
        assert_eq!(last as usize, ErasureHostErrorV1::COUNT - 1);
    }
}
