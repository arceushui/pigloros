//! `MemoryStore` adapter for the ADR-064 counterfactual storage port.
//!
//! Every write stages before it installs: the adapter rechecks the persisted
//! [`CounterfactualBasisV1`] against the committed state first, then appends
//! the Tick's Events to a scratch copy of the Fork Timeline's head metadata
//! (never its committed Events), builds the receipt or Tick outcome from the
//! staged head, and only then installs the staged Events and, for an
//! invalidation, applies the next generation in place. Installing is
//! infallible, so a conflict, an error, or an injected failure leaves the
//! store unchanged, and a commit copies neither the Fork's committed Events
//! nor the retained `RCF1`/`SIV1` bytes of earlier generations.
//!
//! # ADR gap decisions
//!
//! - **Host-published facts.** `MemoryStore` owns no counterfactual plan,
//!   dependency graph, or trust/revocation/erasure epoch. The host publishes
//!   them per Fork with
//!   [`CounterfactualStorePortV1::publish_counterfactual_facts`]; the first
//!   publication starts the Fork at generation 0, and a republication
//!   replaces only the facts, never the generation or the stored artifacts,
//!   so the generation never decreases. The adapter rechecks against
//!   whatever facts were published last.
//! - **Epoch monotonicity.** The store does not require a republished trust,
//!   revocation, or erasure epoch to be at least the previously published
//!   one; keeping the published epochs monotonic is a host obligation.
//! - **Logical Head.** The rechecked head is the Fork Timeline's committed
//!   logical head (inherited prefix plus its own Events), matching the
//!   admitted-batch adapter.
//! - **Recheck order.** The basis is rechecked before any Tick is staged, so
//!   a stale invalidation or later Tick reports its conflict even when its
//!   drafts could not be appended (including drafts the non-geographic/consent
//!   guard rejects), matching the `SQLite` adapter.
//! - **Tick admission.** The first and every later recomputation Tick apply
//!   the generic append guard `ensure_non_geographic_drafts`; a rejected
//!   draft is concealed as `ForkNotFound` and commits nothing.
//! - **Readable artifacts.** The committed `RCF1` and `SIV1` bytes become
//!   readable by their self-digests at the new generation. Bytes committed by
//!   an earlier generation stay readable at later generations unless they
//!   were quarantined: they are retained audit records by design, not
//!   authoritative Fork state. Staging later recomputed outputs is owned by
//!   the coordinator slices, not this adapter.
//! - **Quarantine by generation.** The adapter keeps, per artifact digest,
//!   its bytes with the latest generation that wrote them, and the latest
//!   [`CounterfactualInvalidationCommandV1::quarantines_through`] of a
//!   committed index or eviction set that named it, and resolves every read
//!   with [`ForkGenerationV1::resolve_read`]. Quarantined bytes written at or
//!   before that generation stay retained for audit only; the same bytes
//!   written again by a later generation are readable there. A quarantined
//!   digest this store holds no bytes for reads as absent.
//! - **Recovery read.** Every invalidation persists its receipt's
//!   [`CounterfactualGenerationRecordV1`] keyed by its new generation, and
//!   [`CounterfactualStorePortV1::committed_generation_receipt`] rebuilds the
//!   receipt from it, under the same erasure read fence as every other read.
//!   On a deleted or unpublished Fork it returns `ForkNotFound`, never
//!   `Ok(None)`, even when the deleted Fork committed that generation, so a
//!   recovering caller cannot mistake a deleted Fork for "nothing committed".
//! - **Outcome unknown.** Backend failures map through the crate's shared
//!   `CounterfactualStoreErrorV1::from`, so a `CoreError::StorageOutcomeUnknown`
//!   would surface as `OutcomeUnknown`. `MemoryStore` never produces one on
//!   these paths: every fallible step runs on staged copies, and installing
//!   is infallible, so a write either commits entirely or fails having
//!   committed nothing, and its state is always settled.
//! - **Deleted Forks.** Deleting a Fork Timeline purges its counterfactual
//!   state inside the generic `delete_timeline`, exactly like the `SQLite`
//!   adapter: the facts, artifacts, quarantine marks, and receipts go, and
//!   only the Fork's last generation stays as a floor that no port read can
//!   reach. A generic Fork re-created under the same id (identity-preserving
//!   import) is seeded at that floor when its facts are published, so the
//!   generation never decreases. An admitted (ADR-099) Fork is never deleted
//!   (ADR-099 revision 13): the delete refuses it before this purge runs, so
//!   it never gets a floor and its id is never re-created. Publication,
//!   reads, Tick appends, and commits on a deleted Fork still report
//!   `ForkNotFound`. Purge atomicity is structural here: the purge runs in
//!   infallible code right after the Timeline is removed, and the injected
//!   delete failure fires before any mutation, so no failure can leave a
//!   half-purged Fork.
//! - **ADR-060 clarification.** The purge is derived-state cleanup: the
//!   counterfactual rows are derived from the Fork Timeline, not erasure
//!   evidence. The generic `delete_timeline` still clears no erasure
//!   evidence, fence, or inventory, and this purge touches none of them. The floor stores only
//!   the Fork id and a generation number; if ADR-060 or ADR-064 ever treat
//!   Fork ids as erasable, it would need its own erasure path.
//! - **Containment.** The invalidation commit and later Tick appends add
//!   Events, so they run under the ADR-060 erasure write fence and, like every
//!   generic Fork append, are rejected on an ADR-099 admitted Fork whose
//!   appends are reserved for the classified append authority. The
//!   generation, basis, receipt, and artifact reads are derived from the Fork
//!   Timeline, so they run under the ADR-060 erasure read fence like every
//!   other `MemoryStore` Timeline read, and fail closed without a bound
//!   erasure gate. Both fences validate the bound erasure inventory
//!   generation. Publishing facts writes host-owned facts only, touches no
//!   Timeline Event or derived artifact, and is not fenced.
//! - **No data-version check.** The `SQLite` adapter also compares the
//!   database's `PRAGMA data_version` with the bound erasure inventory inside
//!   every counterfactual write transaction (publication, commit, and Tick
//!   append), because another connection may change the same file. A
//!   `MemoryStore` is owned by one handle and has no other writer, so it has
//!   no equivalent check.
//! - **Dependency record.** The dependency rows of a Fork generation live in
//!   its counterfactual state, so they commit with the Tick, are purged with
//!   the Fork, and share the fences above; the `dependency` child module
//!   documents the layout, the committed prefix of a parent Timeline (kept
//!   once per Timeline and purged with it), and the check order.
//! - **Classified Forks.** An ADR-099 admitted Fork keeps the generic guard
//!   above on the plain and recording methods; its counterfactual Ticks go
//!   through the ADR-099 revision 12 classified commit and append, which reuse
//!   the recording write path with a classified staging step and install each
//!   Event's `EOR1` and `FOP1` with it. The `classified` child module documents
//!   the check order.
//! - **Errors.** A missing, deleted, non-Fork, unpublished, or protected
//!   Timeline, and a Tick draft the generic append guard rejects, is
//!   `ForkNotFound`; a staged head that did not advance is `CorruptState`;
//!   every other backend failure, including a containment denial or an
//!   admitted Fork, is `StorageFailure`.

use std::collections::{BTreeMap, HashMap, HashSet};

use pos_core::{
    clock::Seq,
    crypto::Hash,
    error::CoreError,
    hasher::Hasher,
    ids::{EventId, TimelineId},
    CounterfactualBasisV1, CounterfactualFactsV1, CounterfactualGenerationReceiptV1,
    CounterfactualGenerationRecordV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    CounterfactualTickOutcomeV1, ErasureProtectedOperationV1, EventOriginRecordV1,
    ForkAppendOperationV1, ForkClassifiedEventV1, ForkGenerationV1, PersonColumnV1,
    PersonKeyColumnV1, PersonRecordRefV1, PipelineDraftBatchV1, StoredCounterfactualArtifactV1,
};

use super::{MemoryStore, TimelineState};
use crate::person_seal::PersonStoreKeyV1;
use crate::COUNTERFACTUAL_SEAL;
use sealed::{stored_digest, then_staged, timeline_key, SealedValuesV1, Staged};

mod classified;
mod dependency;
pub(super) mod sealed;

pub(super) use dependency::DependencyPrefixesV1;

/// Test-only fault injected at the staged head, after staging and before
/// installing anything.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InjectedFaultV1 {
    /// Staging fails with a backend error.
    Storage,
    /// The staged head reports no advance past the committed head.
    StalledHead,
}

#[cfg(test)]
thread_local! {
    /// Test-only fault consumed by the next staged Tick.
    static INJECTED_COUNTERFACTUAL_FAULT: std::cell::Cell<Option<InjectedFaultV1>> =
        const { std::cell::Cell::new(None) };
}

/// The tables whose rows this module seals, as `SQLite` names them.
const FORKS_TABLE_NAME: &str = "counterfactual_forks";
const GENERATIONS_TABLE_NAME: &str = "counterfactual_generations";
const ARTIFACTS_TABLE_NAME: &str = "counterfactual_artifacts";

/// Retained bytes of one artifact digest.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ArtifactBytesV1 {
    bytes: SealedValuesV1,
    /// Latest generation that wrote these bytes.
    written_generation: u64,
}

/// The published facts of a Fork: the plan and graph digests sealed, and the
/// epochs.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SealedFactsV1 {
    digests: SealedValuesV1,
    trust_epoch: u64,
    revocation_epoch: u64,
    erasure_epoch: u64,
}

impl SealedFactsV1 {
    fn seal(
        key: &PersonStoreKeyV1,
        fork: TimelineId,
        facts: &CounterfactualFactsV1,
    ) -> Result<Self, CoreError> {
        let id = fork.to_string();
        let row_key = [PersonKeyColumnV1::Text(&id)];
        let record = PersonRecordRefV1 {
            timeline: fork,
            table: FORKS_TABLE_NAME,
            row_key: &row_key,
        };
        let values: [&[u8]; 2] = [
            facts.plan_digest.as_bytes(),
            facts.dependency_graph_digest.as_bytes(),
        ];
        SealedValuesV1::seal(key, &record, &values).map(|digests| Self {
            digests,
            trust_epoch: facts.trust_epoch,
            revocation_epoch: facts.revocation_epoch,
            erasure_epoch: facts.erasure_epoch,
        })
    }

    fn open(&self, store: &MemoryStore, fork: TimelineId) -> Staged<CounterfactualFactsV1> {
        let id = fork.to_string();
        let row_key = [PersonKeyColumnV1::Text(&id)];
        let record = PersonRecordRefV1 {
            timeline: fork,
            table: FORKS_TABLE_NAME,
            row_key: &row_key,
        };
        then_staged(self.digests.open::<2>(store, &record), |[plan, graph]| {
            Ok(stored_digest(plan).and_then(|plan_digest| {
                stored_digest(graph).map(|dependency_graph_digest| CounterfactualFactsV1 {
                    plan_digest,
                    dependency_graph_digest,
                    trust_epoch: self.trust_epoch,
                    revocation_epoch: self.revocation_epoch,
                    erasure_epoch: self.erasure_epoch,
                })
            }))
        })
    }
}

/// The receipt record of one committed generation: its digests sealed, and
/// what an admission reads in clear.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SealedReceiptV1 {
    digests: SealedValuesV1,
    first_tick: u64,
    first_tick_head: Seq,
    trust_epoch: u64,
    revocation_epoch: u64,
    erasure_epoch: u64,
}

impl SealedReceiptV1 {
    fn seal(
        key: &PersonStoreKeyV1,
        fork: TimelineId,
        record: &CounterfactualGenerationRecordV1,
    ) -> Result<Self, CoreError> {
        let id = fork.to_string();
        let row_key = [
            PersonKeyColumnV1::Text(&id),
            PersonKeyColumnV1::Integer(stored_generation(record.generation.generation)),
        ];
        let row = PersonRecordRefV1 {
            timeline: fork,
            table: GENERATIONS_TABLE_NAME,
            row_key: &row_key,
        };
        let values: [&[u8]; 5] = [
            record.frontier_digest.as_bytes(),
            record.invalidation_digest.as_bytes(),
            record.facts.plan_digest.as_bytes(),
            record.facts.dependency_graph_digest.as_bytes(),
            record.declared_observation_digest.as_bytes(),
        ];
        SealedValuesV1::seal(key, &row, &values).map(|digests| Self {
            digests,
            first_tick: record.first_tick,
            first_tick_head: record.first_tick_head,
            trust_epoch: record.facts.trust_epoch,
            revocation_epoch: record.facts.revocation_epoch,
            erasure_epoch: record.facts.erasure_epoch,
        })
    }

    fn open(
        &self,
        store: &MemoryStore,
        at: ForkGenerationV1,
    ) -> Staged<CounterfactualGenerationRecordV1> {
        let id = at.fork.to_string();
        let row_key = [
            PersonKeyColumnV1::Text(&id),
            PersonKeyColumnV1::Integer(stored_generation(at.generation)),
        ];
        let row = PersonRecordRefV1 {
            timeline: at.fork,
            table: GENERATIONS_TABLE_NAME,
            row_key: &row_key,
        };
        then_staged(self.digests.open::<5>(store, &row), |values| {
            let [frontier, invalidation, plan, graph, observation] = values.map(stored_digest);
            Ok(frontier.and_then(|frontier_digest| {
                let facts = plan.and_then(|plan_digest| {
                    graph.map(|dependency_graph_digest| CounterfactualFactsV1 {
                        plan_digest,
                        dependency_graph_digest,
                        trust_epoch: self.trust_epoch,
                        revocation_epoch: self.revocation_epoch,
                        erasure_epoch: self.erasure_epoch,
                    })
                });
                invalidation.and_then(|invalidation_digest| {
                    facts.and_then(|facts| {
                        observation.map(|declared_observation_digest| {
                            CounterfactualGenerationRecordV1 {
                                generation: at,
                                frontier_digest,
                                invalidation_digest,
                                first_tick: self.first_tick,
                                first_tick_head: self.first_tick_head,
                                facts,
                                declared_observation_digest,
                            }
                        })
                    })
                })
            }))
        })
    }
}

/// A generation number as a row key column.
// The saturation is never reached: a generation grows by one per invalidation.
fn stored_generation(generation: u64) -> i64 {
    i64::try_from(generation).unwrap_or(i64::MAX)
}

/// The row of one artifact's bytes.
fn with_artifact_row<T>(
    fork: TimelineId,
    stored: &[u8],
    written_generation: u64,
    use_row: impl FnOnce(&PersonRecordRefV1<'_>) -> T,
) -> T {
    let id = fork.to_string();
    let row_key = [
        PersonKeyColumnV1::Text(&id),
        PersonKeyColumnV1::Blob(stored),
        PersonKeyColumnV1::Integer(stored_generation(written_generation)),
    ];
    use_row(&PersonRecordRefV1 {
        timeline: fork,
        table: ARTIFACTS_TABLE_NAME,
        row_key: &row_key,
    })
}

/// The sealed rows of one generation, ready to install without a further
/// fallible step.
struct SealedGenerationV1 {
    generation: u64,
    receipt: SealedReceiptV1,
    /// The sealed `RCF1` and `SIV1` digests and bytes.
    artifacts: Vec<(Vec<u8>, ArtifactBytesV1)>,
    /// The sealed digests the generation quarantines.
    quarantined: Vec<Vec<u8>>,
    through: u64,
}

impl SealedGenerationV1 {
    fn seal(
        key: &PersonStoreKeyV1,
        command: &CounterfactualInvalidationCommandV1,
        record: &CounterfactualGenerationRecordV1,
    ) -> Result<Self, CoreError> {
        let fork = command.fork();
        let generation = command.new_generation().generation;
        let column = PersonColumnV1::Artifact(fork);
        let artifacts = [
            (command.frontier().digest(), command.frontier().as_bytes()),
            (
                command.invalidation().digest(),
                command.invalidation().as_bytes(),
            ),
        ]
        .iter()
        .map(|(digest, bytes)| {
            key.seal_column(column, digest.as_bytes())
                .and_then(|stored| {
                    with_artifact_row(fork, &stored, generation, |row| {
                        SealedValuesV1::seal(key, row, &[bytes])
                    })
                    .map(|sealed| {
                        let artifact = ArtifactBytesV1 {
                            bytes: sealed,
                            written_generation: generation,
                        };
                        (stored, artifact)
                    })
                })
        })
        .collect::<Result<Vec<_>, CoreError>>();
        let quarantined = command
            .invalid_artifacts()
            .iter()
            .chain(command.evictions())
            .map(|digest| key.seal_column(column, digest.as_bytes()))
            .collect::<Result<Vec<_>, CoreError>>();
        SealedReceiptV1::seal(key, fork, record).and_then(|receipt| {
            artifacts.and_then(|artifacts| {
                quarantined.map(|quarantined| Self {
                    generation,
                    receipt,
                    artifacts,
                    quarantined,
                    through: command.quarantines_through(),
                })
            })
        })
    }
}

/// Committed counterfactual state of one Fork.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CounterfactualForkStateV1 {
    facts: SealedFactsV1,
    generation: u64,
    /// Retained bytes by sealed artifact digest.
    artifacts: BTreeMap<Vec<u8>, ArtifactBytesV1>,
    /// Latest generation each sealed digest was quarantined through.
    quarantined: BTreeMap<Vec<u8>, u64>,
    /// Receipt record of every committed generation, keyed by generation.
    receipts: BTreeMap<u64, SealedReceiptV1>,
    /// Provisional dependency rows of the one generation that has a record.
    /// Only the current generation's set is readable, so a dependency write
    /// replaces a set of any other generation.
    dependencies: Option<(u64, dependency::ForkDependencySetV1)>,
}

impl CounterfactualForkStateV1 {
    const fn new(facts: SealedFactsV1, generation: u64) -> Self {
        Self {
            facts,
            generation,
            artifacts: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            receipts: BTreeMap::new(),
            dependencies: None,
        }
    }

    /// The persisted basis every write is rechecked against.
    fn basis(
        &self,
        store: &MemoryStore,
        fork: TimelineId,
        fork_logical_head: Seq,
    ) -> Staged<CounterfactualBasisV1> {
        then_staged(self.facts.open(store, fork), |facts| {
            Ok(Ok(CounterfactualBasisV1 {
                fork_logical_head,
                generation: self.generation,
                facts,
            }))
        })
    }

    /// This store's view of one artifact digest, for
    /// [`ForkGenerationV1::resolve_read`].
    fn stored(
        &self,
        store: &MemoryStore,
        fork: TimelineId,
        digest: Hash,
    ) -> Staged<StoredCounterfactualArtifactV1> {
        let column = PersonColumnV1::Artifact(fork);
        timeline_key(store, fork)
            .and_then(|key| key.seal_column(column, digest.as_bytes()))
            .and_then(|stored| {
                self.artifacts.get(&stored).map_or(
                    Ok(Ok(StoredCounterfactualArtifactV1::Absent)),
                    |artifact| {
                        let written_generation = artifact.written_generation;
                        let opened = with_artifact_row(fork, &stored, written_generation, |row| {
                            artifact.bytes.open::<1>(store, row)
                        });
                        then_staged(opened, |[bytes]| {
                            Ok(Ok(StoredCounterfactualArtifactV1::Stored {
                                bytes,
                                written_generation,
                                quarantined_through: self.quarantined.get(&stored).copied(),
                            }))
                        })
                    },
                )
            })
    }

    /// The receipt record of a committed generation.
    fn receipt(
        &self,
        store: &MemoryStore,
        at: ForkGenerationV1,
    ) -> Staged<Option<CounterfactualGenerationRecordV1>> {
        self.receipts
            .get(&at.generation)
            .map_or(Ok(Ok(None)), |receipt| {
                then_staged(receipt.open(store, at), |record| Ok(Ok(Some(record))))
            })
    }

    /// Apply a whole sealed generation in place. Infallible, so it runs only
    /// after every fallible step of the commit succeeded.
    ///
    /// Generations only increase, so overwriting keeps the latest writing and
    /// quarantining generation per digest.
    fn advance(&mut self, sealed: SealedGenerationV1) {
        let through = sealed.through;
        self.generation = sealed.generation;
        self.quarantined.extend(
            sealed
                .quarantined
                .into_iter()
                .map(|digest| (digest, through)),
        );
        self.artifacts.extend(sealed.artifacts);
        self.receipts.insert(sealed.generation, sealed.receipt);
    }
}

/// One visible, published Fork's entries, looked up once so the recheck,
/// staging, and install all use the same Timeline and counterfactual state.
///
/// The store's `FOP1` and `EOR1` maps are borrowed beside them, disjointly, so
/// the install of a classified Tick adds its provenance with its Events.
struct ForkEntriesV1<'s> {
    fork: TimelineId,
    timeline: &'s mut TimelineState,
    counterfactual: &'s mut CounterfactualForkStateV1,
    event_ids: &'s mut HashSet<EventId>,
    fork_append_operations: &'s mut HashMap<Hash, ForkAppendOperationV1>,
    fork_event_origins: &'s mut HashMap<EventId, EventOriginRecordV1>,
    hasher: &'s dyn Hasher,
    key_registry: Option<&'s pos_core::KeyRegistryStateV1>,
    /// The Gateway mode-binding epochs each staged append compares.
    mode: super::gateway_mode_binding::MemoryModeAppendV1,
    /// What the Fork's rows are sealed under.
    key: PersonStoreKeyV1,
}

impl ForkEntriesV1<'_> {
    /// Stage one Tick's Events on a scratch copy of the Fork head that holds
    /// none of its committed Events. Nothing is installed, so a failure
    /// leaves no partial state. The caller has already run its append guard.
    fn stage_events(
        &self,
        drafts: &PipelineDraftBatchV1,
    ) -> Result<StagedTickV1, CounterfactualStoreErrorV1> {
        let mut timeline = self.timeline.scratch_head();
        drafts
            .drafts()
            .iter()
            .try_for_each(|draft| {
                MemoryStore::append_one_to_state(
                    &mut timeline,
                    draft,
                    self.hasher,
                    self.key_registry,
                    self.mode,
                    &self.key,
                )
                .map(drop)
            })
            .and_then(|()| staged_tick_head(&timeline))
            .map(|head| StagedTickV1 {
                timeline,
                head,
                provenance: Vec::new(),
            })
            .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
    }

    /// Install a staged Tick's Events on the Fork Timeline, and the `EOR1` and
    /// `FOP1` of each Event of a classified Tick. Infallible.
    fn install_tick(&mut self, tick: StagedTickV1) {
        let StagedTickV1 {
            timeline: staged,
            provenance,
            ..
        } = tick;
        self.event_ids
            .extend(staged.events.iter().map(|event| event.id));
        self.timeline.install(staged);
        self.install_provenance(provenance);
    }

    /// Install the staged `EOR1`/`FOP1` rows of a classified Tick; a generic
    /// Tick stages none.
    fn install_provenance(&mut self, provenance: Vec<StagedProvenanceV1>) {
        for row in provenance {
            self.fork_event_origins.insert(row.event_id, row.origin);
            let operation_id = row.operation.input().operation_id;
            self.fork_append_operations
                .insert(operation_id, row.operation);
        }
    }
}

/// Stage one Tick of a generic Fork: the generic append guard, then the
/// Events on a scratch copy of the Fork head. The staging step of a generic
/// Fork's invalidation and later Ticks.
fn stage_tick(
    entries: &ForkEntriesV1<'_>,
    drafts: &PipelineDraftBatchV1,
) -> Result<StagedTickV1, CounterfactualStoreErrorV1> {
    crate::ensure_non_geographic_drafts(drafts.drafts(), entries.fork)
        .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
        .and_then(|()| entries.stage_events(drafts))
}

/// One recomputation Tick staged on a scratch copy of the Fork head.
struct StagedTickV1 {
    /// The Fork's head metadata with only the Tick's Events appended.
    timeline: TimelineState,
    /// Fork Logical Head after the Tick.
    head: Seq,
    /// The `EOR1` and `FOP1` of each Event of a classified Tick, in Event
    /// order; empty for a generic Fork.
    provenance: Vec<StagedProvenanceV1>,
}

impl StagedTickV1 {
    /// The staged Events in logical form: each Event ID, logical `Seq`, wall
    /// time, and payload hash, which a classified Tick derives its provenance
    /// from.
    ///
    /// The local `Seq` is lifted by the Fork-point prefix, as `logical_event`
    /// does. Staging already checked that every lifted `Seq` fits, so the
    /// saturating sum is exact.
    fn logical_events(&self) -> impl Iterator<Item = ForkClassifiedEventV1> + '_ {
        let prefix = logical_prefix(&self.timeline);
        self.timeline
            .events
            .iter()
            .map(move |event| ForkClassifiedEventV1 {
                event_id: event.id,
                logical_seq: prefix.saturating_add(event.seq.as_u64()),
                wall_time: event.wall_time,
                payload_hash: event.payload_hash,
            })
    }
}

/// The staged `EOR1` and `FOP1` of one classified Event.
struct StagedProvenanceV1 {
    event_id: EventId,
    origin: EventOriginRecordV1,
    operation: ForkAppendOperationV1,
}

/// Map a fenced effect's storage error onto the port and flatten its result.
fn fenced_result<T, E: From<CounterfactualStoreErrorV1>>(
    result: Result<Result<T, E>, CoreError>,
) -> Result<T, E> {
    result
        .map_err(|error| E::from(pos_core::CounterfactualStoreErrorV1::from(&error)))
        .and_then(std::convert::identity)
}

/// The inherited logical prefix of one Timeline state.
fn logical_prefix(state: &TimelineState) -> u64 {
    state
        .timeline
        .meta
        .fork_point
        .map_or(0, |(_, fork)| fork.as_u64())
}

/// The logical head of one committed Timeline state: inherited prefix plus
/// own Events. Every committed Event's logical sequence was checked when it
/// was appended, so the sum cannot overflow.
fn committed_logical_head(state: &TimelineState) -> Seq {
    Seq::from_u64(logical_prefix(state).saturating_add(state.timeline.head.as_u64()))
}

/// The staged head after a Tick, the last fallible step before anything is
/// installed.
fn staged_tick_head(staged: &TimelineState) -> Result<Seq, CoreError> {
    #[cfg(test)]
    match INJECTED_COUNTERFACTUAL_FAULT.with(std::cell::Cell::take) {
        Some(InjectedFaultV1::Storage) => {
            return Err(CoreError::Storage(
                "injected counterfactual install failure".to_owned(),
            ));
        }
        Some(InjectedFaultV1::StalledHead) => return Ok(Seq::from_u64(logical_prefix(staged))),
        None => {}
    }
    crate::checked_logical_head(logical_prefix(staged), staged.timeline.head.as_u64())
        .map(Seq::from_u64)
}

impl MemoryStore {
    fn ensure_visible_fork(&self, fork: TimelineId) -> Result<(), CounterfactualStoreErrorV1> {
        self.ensure_generic_timeline_visibility(fork)
            .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
            .and_then(|()| {
                if self.state(fork).timeline.meta.fork_point.is_some() {
                    Ok(())
                } else {
                    Err(CounterfactualStoreErrorV1::ForkNotFound)
                }
            })
    }

    /// Drop every counterfactual row of a deleted Fork, keeping only the last
    /// generation as a floor that no port read can reach, and the committed
    /// dependency prefix of a deleted parent Timeline.
    pub(super) fn purge_counterfactual_state(&mut self, timeline: TimelineId) {
        self.dependency_prefixes.sets.remove(&timeline);
        if let Some(state) = self.counterfactual_forks.remove(&timeline) {
            self.counterfactual_generation_floors
                .insert(timeline, state.generation);
        }
    }

    fn counterfactual_fork(
        &self,
        fork: TimelineId,
    ) -> Result<&CounterfactualForkStateV1, CounterfactualStoreErrorV1> {
        self.ensure_visible_fork(fork).and_then(|()| {
            self.counterfactual_forks
                .get(&fork)
                .ok_or(CounterfactualStoreErrorV1::ForkNotFound)
        })
    }

    /// Borrow one visible, published Fork's entries for a write.
    fn fork_entries(
        &mut self,
        fork: TimelineId,
    ) -> Result<ForkEntriesV1<'_>, CounterfactualStoreErrorV1> {
        let key = self.ensure_visible_fork(fork).and_then(|()| {
            timeline_key(self, fork)
                .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
        })?;
        let mode = self.mode_binding.append_mode();
        let Self {
            ref mut timelines,
            ref mut counterfactual_forks,
            ref mut event_ids,
            ref mut fork_append_operations,
            ref mut fork_event_origins,
            ref hasher,
            ref key_registry,
            ..
        } = *self;
        let hasher: &dyn Hasher = hasher.as_ref();
        timelines
            .get_mut(&fork)
            .zip(counterfactual_forks.get_mut(&fork))
            .map(move |(timeline, counterfactual)| ForkEntriesV1 {
                fork,
                timeline,
                counterfactual,
                event_ids,
                fork_append_operations,
                fork_event_origins,
                hasher,
                key_registry: key_registry.as_ref(),
                mode,
                key,
            })
            .ok_or(CounterfactualStoreErrorV1::ForkNotFound)
    }

    /// The Fork's entries, and the Tick that `step` stages over them.
    fn staged_tick<E: From<CounterfactualStoreErrorV1>>(
        &mut self,
        fork: TimelineId,
        drafts: &PipelineDraftBatchV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<(ForkEntriesV1<'_>, StagedTickV1), E> {
        self.fork_entries(fork)
            .map_err(E::from)
            .and_then(|entries| step(&entries, drafts).map(|tick| (entries, tick)))
    }

    /// Stage an invalidation's first Tick, once its frontier matches the
    /// Fork's prefix.
    fn staged_first_tick<E: From<CounterfactualStoreErrorV1>>(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<(ForkEntriesV1<'_>, StagedTickV1), E> {
        let fork = command.fork();
        self.check_frontier_version(fork, command.frontier().sealed_prefix())?;
        self.staged_tick(fork, command.first_tick_drafts(), step)
    }

    /// The Fork's committed head, generation, and published facts.
    fn persisted_counterfactual_basis(
        &self,
        fork: TimelineId,
    ) -> Result<CounterfactualBasisV1, CounterfactualStoreErrorV1> {
        self.counterfactual_fork(fork).and_then(|state| {
            let head = committed_logical_head(self.state(fork));
            fenced_result(state.basis(self, fork, head))
        })
    }

    /// Recheck the persisted basis, stage the first Tick through the caller's
    /// staging `step`, build the receipt, seal the generation, and only then
    /// install the Tick and the generation.
    fn commit_visible_counterfactual<E: From<CounterfactualStoreErrorV1>>(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<CounterfactualInvalidationOutcomeV1, E> {
        let fork = command.fork();
        let persisted = self.persisted_counterfactual_basis(fork)?;
        if let Some(conflict) = command.expected_basis().first_conflict(&persisted) {
            return Ok(CounterfactualInvalidationOutcomeV1::InvalidationConflict(
                conflict,
            ));
        }
        let (mut entries, tick) = self.staged_first_tick(command, step)?;
        // The receipt is built and sealed before anything is installed, so
        // even its `CorruptState` rejection commits nothing.
        command
            .committed_receipt(&COUNTERFACTUAL_SEAL, tick.head)
            .and_then(|receipt| {
                SealedGenerationV1::seal(&entries.key, command, &receipt.record())
                    .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
                    .map(|sealed| (receipt, sealed))
            })
            .map(|(receipt, sealed)| {
                entries.install_tick(tick);
                entries.counterfactual.advance(sealed);
                CounterfactualInvalidationOutcomeV1::Committed(Box::new(receipt))
            })
            .map_err(E::from)
    }

    /// Recheck the persisted basis, stage one later Tick through the caller's
    /// staging `step`, build its outcome, and only then install the Tick.
    fn append_visible_counterfactual_tick<E: From<CounterfactualStoreErrorV1>>(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        step: impl Fn(&ForkEntriesV1<'_>, &PipelineDraftBatchV1) -> Result<StagedTickV1, E>,
    ) -> Result<CounterfactualTickOutcomeV1, E> {
        let persisted = self.persisted_counterfactual_basis(fork)?;
        if let Some(conflict) = expected.first_conflict(&persisted) {
            return Ok(CounterfactualTickOutcomeV1::Stale(conflict));
        }
        let (mut entries, tick) = self.staged_tick(fork, drafts, step)?;
        // The outcome is built before the Tick is installed, so even its
        // `CorruptState` rejection commits nothing.
        persisted
            .committed_tick(&COUNTERFACTUAL_SEAL, tick.head)
            .inspect(|_| entries.install_tick(tick))
            .map_err(E::from)
    }
}

impl CounterfactualStorePortV1 for MemoryStore {
    fn publish_counterfactual_facts(
        &mut self,
        fork: TimelineId,
        facts: CounterfactualFactsV1,
    ) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1> {
        self.ensure_visible_fork(fork)
            .and_then(|()| {
                timeline_key(self, fork)
                    .and_then(|key| SealedFactsV1::seal(&key, fork, &facts))
                    .map_err(|error| pos_core::CounterfactualStoreErrorV1::from(&error))
            })
            .map(|sealed| {
                let floor = self
                    .counterfactual_generation_floors
                    .get(&fork)
                    .copied()
                    .unwrap_or_default();
                let state = self
                    .counterfactual_forks
                    .entry(fork)
                    .or_insert_with(|| CounterfactualForkStateV1::new(sealed.clone(), floor));
                state.facts = sealed;
                ForkGenerationV1 {
                    fork,
                    generation: state.generation,
                }
            })
    }

    fn commit_counterfactual_invalidation(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, CounterfactualStoreErrorV1> {
        let fork = command.fork();
        let write = self.with_erasure_fence(fork, ErasureProtectedOperationV1::Append, |store| {
            store
                .ensure_generic_fork_append_is_rejected(fork)
                .map(|()| store.commit_visible_counterfactual(command, stage_tick))
        });
        fenced_result(write)
    }

    fn append_counterfactual_tick(
        &mut self,
        fork: TimelineId,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
    ) -> Result<CounterfactualTickOutcomeV1, CounterfactualStoreErrorV1> {
        let write = self.with_erasure_fence(fork, ErasureProtectedOperationV1::Append, |store| {
            store
                .ensure_generic_fork_append_is_rejected(fork)
                .map(|()| {
                    store.append_visible_counterfactual_tick(fork, expected, drafts, stage_tick)
                })
        });
        fenced_result(write)
    }

    fn current_fork_generation(
        &self,
        fork: TimelineId,
    ) -> Result<ForkGenerationV1, CounterfactualStoreErrorV1> {
        let read = self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
            Ok(store
                .counterfactual_fork(fork)
                .map(|state| ForkGenerationV1 {
                    fork,
                    generation: state.generation,
                }))
        });
        fenced_result(read)
    }

    fn current_counterfactual_basis(
        &self,
        fork: TimelineId,
    ) -> Result<CounterfactualBasisV1, CounterfactualStoreErrorV1> {
        let read = self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
            Ok(store.persisted_counterfactual_basis(fork))
        });
        fenced_result(read)
    }

    fn committed_generation_receipt(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<CounterfactualGenerationReceiptV1>, CounterfactualStoreErrorV1> {
        let fork = at.fork;
        let read = self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
            store.counterfactual_fork(fork).map_or_else(
                |rejected| Ok(Err(rejected)),
                |state| state.receipt(store, at),
            )
        });
        fenced_result(read).and_then(|record| {
            record
                .map(|record| {
                    CounterfactualGenerationReceiptV1::from_record(&COUNTERFACTUAL_SEAL, record)
                })
                .transpose()
        })
    }

    fn last_committed_tick(
        &self,
        at: ForkGenerationV1,
    ) -> Result<Option<u64>, CounterfactualStoreErrorV1> {
        let fork = at.fork;
        let read = self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
            Ok(store
                .counterfactual_fork(fork)
                .and_then(|state| state.last_committed_tick(at.generation)))
        });
        fenced_result(read)
    }

    fn read_generation_artifact(
        &self,
        at: ForkGenerationV1,
        artifact_digest: Hash,
    ) -> Result<Option<Vec<u8>>, CounterfactualStoreErrorV1> {
        let fork = at.fork;
        let read = self.with_erasure_read_fence(fork, ErasureProtectedOperationV1::Read, |store| {
            store.counterfactual_fork(fork).map_or_else(
                |rejected| Ok(Err(rejected)),
                |state| {
                    let stored = state.stored(store, fork, artifact_digest);
                    then_staged(stored, |stored| {
                        Ok(at.resolve_read(state.generation, stored))
                    })
                },
            )
        });
        fenced_result(read)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pos_core::counterfactual_store::test_fixtures::{
        frontier_frame, hash_field, id_field, invalidation_frame, invalidation_middle, uint,
    };
    use pos_core::{
        event::Event, CanonicalBytes, CounterfactualInvalidationInputV1, EntityId,
        ErasureContainmentGateV1, EventDraft, EventStore, ForkAdmissionRecordInputV1,
        ForkAdmissionRecordV1, ForkAttributionOriginV1, InvalidationConflictV1, Kind, OwnerIdV1,
        RecomputationFrontierBytesV1, SuffixInvalidationBytesV1,
    };

    use super::*;

    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
        })
    }

    /// Arm one fault for the next staged Tick.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn inject(fault: InjectedFaultV1) {
        INJECTED_COUNTERFACTUAL_FAULT.with(|armed| armed.set(Some(fault)));
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn draft(value: u8) -> EventDraft {
        EventDraft::new(
            EntityId::new(),
            Kind::new("counterfactual.tick"),
            CanonicalBytes::from_vec(vec![value]),
        )
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn command(fork: TimelineId) -> CounterfactualInvalidationCommandV1 {
        command_with_trust_epoch(fork, 0)
    }

    /// One invalidation command expecting `trust_epoch`.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn command_with_trust_epoch(
        fork: TimelineId,
        trust_epoch: u64,
    ) -> CounterfactualInvalidationCommandV1 {
        let frontier = ok(RecomputationFrontierBytesV1::try_from_canonical(
            frontier_frame(
                &[
                    id_field([1; 16]),
                    hash_field(Hash::from_bytes([5; 32])),
                    hash_field(Hash::from_bytes([2; 32])),
                    hash_field(Hash::from_bytes([3; 32])),
                    vec![0x01],
                ]
                .concat(),
                0,
            ),
        ));
        let invalidation = ok(SuffixInvalidationBytesV1::try_from_canonical(
            invalidation_frame(
                &[
                    id_field([4; 16]),
                    hash_field(Hash::from_bytes([5; 32])),
                    id_field(fork.inner().to_bytes()),
                    vec![0x00, 0x01],
                    hash_field(frontier.digest()),
                    invalidation_middle(),
                    // Commit coordinate: the Fork, its expected head, the first Tick.
                    vec![0x83],
                    id_field(fork.inner().to_bytes()),
                    uint(1),
                    uint(1),
                ]
                .concat(),
                0,
            ),
        ));
        ok(CounterfactualInvalidationCommandV1::try_new(
            CounterfactualInvalidationInputV1 {
                fork,
                fork_logical_head: Seq::from_u64(1),
                trust_epoch,
                revocation_epoch: 0,
                erasure_epoch: 0,
                frontier,
                invalidation,
                invalid_artifacts: vec![Hash::from_bytes([9; 32])],
                evictions: Vec::new(),
                first_tick: 1,
                first_tick_drafts: ok(PipelineDraftBatchV1::try_new(vec![draft(1)])),
                declared_observation_digest: Hash::from_bytes([9; 32]),
            },
        ))
    }

    /// The facts every test Fork is published with.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) const fn facts() -> CounterfactualFactsV1 {
        CounterfactualFactsV1 {
            plan_digest: Hash::from_bytes([5; 32]),
            dependency_graph_digest: Hash::from_bytes([3; 32]),
            trust_epoch: 0,
            revocation_epoch: 0,
            erasure_epoch: 0,
        }
    }

    /// A store with an open erasure gate and a published Fork at logical Seq 1.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn published_store() -> (MemoryStore, TimelineId) {
        let mut store = MemoryStore::new();
        ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
        let root = ok(store.create_timeline("counterfactual-root")).id();
        ok(store.append(root, &[draft(0)]));
        let fork = ok(store.fork(root, Seq::from_u64(1), "counterfactual-fork")).id();
        ok(store.publish_counterfactual_facts(fork, facts()));
        (store, fork)
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn injected_install_failure_leaves_the_store_unchanged() {
        let (mut store, fork) = published_store();
        let command = command(fork);
        let saved_state = store.counterfactual_forks.clone();
        let events = store.state(fork).events.clone();
        let head = store.state(fork).timeline.head;
        let chain_head = store.state(fork).chain_head;
        let event_ids = store.event_ids.clone();

        inject(InjectedFaultV1::Storage);
        let failure = store.commit_counterfactual_invalidation(&command);

        assert_eq!(failure, Err(CounterfactualStoreErrorV1::StorageFailure));
        assert_eq!(store.counterfactual_forks, saved_state);
        assert_eq!(store.state(fork).events, events);
        assert_eq!(store.state(fork).timeline.head, head);
        assert_eq!(store.state(fork).chain_head, chain_head);
        assert_eq!(store.event_ids, event_ids);
        let retried = store.commit_counterfactual_invalidation(&command);
        assert_eq!(
            retried,
            Ok(CounterfactualInvalidationOutcomeV1::Committed(Box::new(
                ok(command.committed_receipt(&COUNTERFACTUAL_SEAL, Seq::from_u64(2)))
            )))
        );
        assert_eq!(store.state(fork).events.len(), 1);
        assert_eq!(store.event_ids.len(), event_ids.len() + 1);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn conflict_is_reported_before_the_first_tick_is_staged() {
        let (mut store, fork) = published_store();
        let saved_state = store.counterfactual_forks.clone();

        // The armed fault stands in for a first Tick that cannot be staged.
        inject(InjectedFaultV1::Storage);
        let outcome = store.commit_counterfactual_invalidation(&command_with_trust_epoch(fork, 1));
        let staging_ran = INJECTED_COUNTERFACTUAL_FAULT
            .with(std::cell::Cell::take)
            .is_none();

        assert_eq!(
            outcome,
            Ok(CounterfactualInvalidationOutcomeV1::InvalidationConflict(
                InvalidationConflictV1::TrustEpoch
            ))
        );
        assert!(!staging_ran);
        assert_eq!(store.counterfactual_forks, saved_state);
        assert!(store.state(fork).events.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn admitted_fork_commit_fails_closed_without_committing() {
        let (mut store, fork) = published_store();
        store.fork_admissions.insert(
            fork,
            ok(ForkAdmissionRecordV1::new(ForkAdmissionRecordInputV1 {
                operation_id: Hash::from_bytes([1; 32]),
                principal_owner_binding_digest: Hash::from_bytes([2; 32]),
                creator: OwnerIdV1::from_static("test-owner"),
                parent_timeline_id: TimelineId::new(),
                child_timeline_id: fork,
                room_revision_descriptor_hash: Hash::from_bytes([3; 32]),
                parent_logical_head: 0,
                parent_chain_head_hash: Hash::from_bytes([4; 32]),
                completed_fold_cursor: 0,
                post_fold_tick_boundary: 0,
                plugin_composition_hash: Hash::from_bytes([5; 32]),
                attribution_required: false,
                origin: ForkAttributionOriginV1::Local,
            })),
        );
        let saved_state = store.counterfactual_forks.clone();
        let event_ids = store.event_ids.clone();
        let command = command(fork);

        assert_eq!(
            store.commit_counterfactual_invalidation(&command),
            Err(CounterfactualStoreErrorV1::StorageFailure)
        );
        assert_eq!(
            store.append_counterfactual_tick(
                fork,
                &command.expected_basis(),
                command.first_tick_drafts()
            ),
            Err(CounterfactualStoreErrorV1::StorageFailure)
        );
        assert_eq!(
            store.current_fork_generation(fork),
            Ok(ForkGenerationV1 {
                fork,
                generation: 0
            })
        );
        assert_eq!(store.counterfactual_forks, saved_state);
        assert!(store.state(fork).events.is_empty());
        assert_eq!(store.event_ids, event_ids);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn deleted_fork_is_not_found_and_its_state_is_purged() {
        let (mut store, fork) = published_store();
        let command = command(fork);
        ok(store.commit_counterfactual_invalidation(&command));
        assert_eq!(
            store
                .counterfactual_forks
                .get(&fork)
                .map(|state| (state.generation, state.artifacts.len())),
            Some((1, 2))
        );

        ok(store.delete_timeline(fork));

        assert_eq!(
            store.current_fork_generation(fork),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.read_generation_artifact(
                ForkGenerationV1 {
                    fork,
                    generation: 1
                },
                command.frontier().digest()
            ),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.commit_counterfactual_invalidation(&command),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.publish_counterfactual_facts(fork, facts()),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        // Only the generation floor of the purged Fork remains.
        assert!(!store.counterfactual_forks.contains_key(&fork));
        assert_eq!(store.counterfactual_generation_floors.get(&fork), Some(&1));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn geographic_evidence_protected_fork_is_not_found() {
        let (mut store, fork) = published_store();
        store.geographic_timelines.insert(fork);

        assert_eq!(
            store.publish_counterfactual_facts(fork, facts()),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.current_fork_generation(fork),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.read_generation_artifact(
                ForkGenerationV1 {
                    fork,
                    generation: 0
                },
                Hash::from_bytes([9; 32])
            ),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.commit_counterfactual_invalidation(&command(fork)),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.append_counterfactual_tick(
                fork,
                &command(fork).expected_basis(),
                command(fork).first_tick_drafts()
            ),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert_eq!(
            store.current_counterfactual_basis(fork),
            Err(CounterfactualStoreErrorV1::ForkNotFound)
        );
        assert!(store.state(fork).events.is_empty());
        assert_eq!(
            store
                .counterfactual_forks
                .get(&fork)
                .map(|state| state.generation),
            Some(0)
        );
    }

    /// Fork state, Events, chain head, and Event ID count of one Fork.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct ForkSnapshot {
        /// The Fork's counterfactual state, if published.
        state: Option<CounterfactualForkStateV1>,
        /// The Fork Timeline's own Events.
        events: Vec<Event>,
        /// The Fork Timeline's chain head.
        chain_head: Hash,
        /// How many Event IDs the store has recorded.
        event_id_count: usize,
    }

    /// Snapshot one Fork to prove nothing committed.
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn snapshot(store: &MemoryStore, fork: TimelineId) -> ForkSnapshot {
        ForkSnapshot {
            state: store.counterfactual_forks.get(&fork).cloned(),
            events: store.state(fork).events.clone(),
            chain_head: store.state(fork).chain_head,
            event_id_count: store.event_ids.len(),
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn stalled_first_tick_head_is_corrupt_and_commits_nothing() {
        let (mut store, fork) = published_store();
        let before = snapshot(&store, fork);

        inject(InjectedFaultV1::StalledHead);
        let outcome = store.commit_counterfactual_invalidation(&command(fork));

        assert_eq!(outcome, Err(CounterfactualStoreErrorV1::CorruptState));
        assert_eq!(snapshot(&store, fork), before);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn stalled_later_tick_head_is_corrupt_and_commits_nothing() {
        let (mut store, fork) = published_store();
        let receipt = match ok(store.commit_counterfactual_invalidation(&command(fork))) {
            CounterfactualInvalidationOutcomeV1::Committed(receipt) => receipt,
            other @ CounterfactualInvalidationOutcomeV1::InvalidationConflict(_) => {
                std::panic::resume_unwind(Box::new(format!("expected a commit, got {other:?}")))
            }
        };
        let expected = receipt.tick_basis(receipt.first_tick_head());
        let drafts = ok(PipelineDraftBatchV1::try_new(vec![draft(2)]));
        let before = snapshot(&store, fork);

        inject(InjectedFaultV1::StalledHead);
        let stalled = store.append_counterfactual_tick(fork, &expected, &drafts);
        inject(InjectedFaultV1::Storage);
        let failed = store.append_counterfactual_tick(fork, &expected, &drafts);

        assert_eq!(stalled, Err(CounterfactualStoreErrorV1::CorruptState));
        assert_eq!(failed, Err(CounterfactualStoreErrorV1::StorageFailure));
        assert_eq!(snapshot(&store, fork), before);
        assert_eq!(
            store.append_counterfactual_tick(fork, &expected, &drafts),
            Ok(CounterfactualTickOutcomeV1::Committed {
                head: Seq::from_u64(3)
            })
        );
    }

    /// A published Fork on a store bound at epoch 1 (ADR-134 §8).
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn bound_published_store() -> (MemoryStore, TimelineId) {
        use pos_core::{GatewayModeBindingHostV1, GatewayModeBindingPortV1};

        let mut store = MemoryStore::new();
        ok(store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open())));
        let profile = ok(pos_core::GatewayModeProfileRefV1::try_new(
            "gateway-mode-local-v1",
            [1; 32],
        ));
        ok(store.bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(profile)));
        let root = ok(store.create_timeline("counterfactual-root")).id();
        ok(store.append(root, &[draft(0)]));
        let fork = ok(store.fork(root, Seq::from_u64(1), "counterfactual-fork")).id();
        ok(store.publish_counterfactual_facts(fork, facts()));
        (store, fork)
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn a_stale_or_unattached_writer_installs_no_tick() {
        let (mut store, fork) = bound_published_store();
        let command = command(fork);
        let off_epoch = [None, std::num::NonZeroU64::new(2)];
        let before = snapshot(&store, fork);
        for attached in off_epoch {
            store.mode_binding.attach_epoch_for_test(attached);
            assert_eq!(
                store.commit_counterfactual_invalidation(&command),
                Err(CounterfactualStoreErrorV1::ModeBindingStale)
            );
            assert_eq!(snapshot(&store, fork), before);
        }

        store
            .mode_binding
            .attach_epoch_for_test(std::num::NonZeroU64::new(1));
        let receipt = match ok(store.commit_counterfactual_invalidation(&command)) {
            CounterfactualInvalidationOutcomeV1::Committed(receipt) => receipt,
            other @ CounterfactualInvalidationOutcomeV1::InvalidationConflict(_) => {
                std::panic::resume_unwind(Box::new(format!("expected a commit, got {other:?}")))
            }
        };
        let expected = receipt.tick_basis(receipt.first_tick_head());
        let drafts = ok(PipelineDraftBatchV1::try_new(vec![draft(2)]));
        let committed = snapshot(&store, fork);
        for attached in off_epoch {
            store.mode_binding.attach_epoch_for_test(attached);
            assert_eq!(
                store.append_counterfactual_tick(fork, &expected, &drafts),
                Err(CounterfactualStoreErrorV1::ModeBindingStale)
            );
            assert_eq!(snapshot(&store, fork), committed);
        }
    }
}
