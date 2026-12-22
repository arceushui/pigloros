use pos_core::counterfactual_store::test_fixtures::{
    draft, facts, frontier_frame, hash, hash_field, id_field, invalidation_frame,
    invalidation_middle, uint,
};
use pos_core::{
    ConsentAuthorityErrorV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationInputV1, CounterfactualInvalidationOutcomeV1, EntityId,
    ErasureHostErrorV1, PipelineDraftBatchV1, RecomputationFrontierBytesV1, Seq,
    SuffixInvalidationBytesV1,
};
use pos_runtime::ConsentSnapshotReadErrorV1;
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::executor::counterfactual::{
    commit::sources::tests::{must, open_host, parent, Sources},
    records::{ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1},
};

const CLAIM: u128 = 0x0c;
const CUT: u64 = 2;
const FIRST_TICK: u64 = 17;

/// A host holding one claim's room and parent.
struct Fixture {
    sources: Sources,
    record: ClaimRecordV1,
}

fn record(sources: &Sources) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Fork,
        principal_id: Ulid::from(3_u128),
        actor_entity_id: Ulid::from(0x52_u128),
        preview_id: Ulid::from(6_u128),
        scenario_room: sources.room.clone(),
        parent_cut: ParentCutV1 {
            timeline_id: parent().inner(),
            seq: CUT,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x22; 32],
        trust_policy_digest: [0x33; 32],
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(1_u128),
            grant: Ulid::from(2_u128),
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: Ulid::from(4_u128),
            event_id: Ulid::from(5_u128),
        },
        mode_profile_digest: [0x44; 32],
    }
}

/// The invalidation that commits generation 1 of `child`.
fn invalidation(child: TimelineId) -> CounterfactualInvalidationCommandV1 {
    let fields = [
        id_field([1; 16]),
        hash_field(hash(5)),
        hash_field(hash(2)),
        hash_field(hash(3)),
        vec![0x01],
    ]
    .concat();
    let frontier = must(RecomputationFrontierBytesV1::try_from_canonical(
        frontier_frame(&fields, 0),
    ));
    let fields = [
        id_field([1; 16]),
        hash_field(hash(5)),
        id_field(child.inner().to_bytes()),
        uint(0),
        uint(1),
        hash_field(frontier.digest()),
        invalidation_middle(),
        vec![0x83],
        id_field(child.inner().to_bytes()),
        uint(CUT),
        uint(FIRST_TICK),
    ]
    .concat();
    let invalidation = must(SuffixInvalidationBytesV1::try_from_canonical(
        invalidation_frame(&fields, 0),
    ));
    must(CounterfactualInvalidationCommandV1::try_new(
        CounterfactualInvalidationInputV1 {
            fork: child,
            fork_logical_head: Seq::from_u64(CUT),
            trust_epoch: 6,
            revocation_epoch: 7,
            erasure_epoch: 8,
            frontier,
            invalidation,
            invalid_artifacts: Vec::new(),
            evictions: Vec::new(),
            first_tick: FIRST_TICK,
            first_tick_drafts: must(PipelineDraftBatchV1::try_new(vec![draft(1)])),
        },
    ))
}

impl Fixture {
    fn over(config: StoreConfig) -> Self {
        let sources = Sources::over(config);
        let record = record(&sources);
        Self { sources, record }
    }

    fn new() -> Self {
        Self::over(StoreConfig::Memory)
    }

    fn fork(&mut self, member: u8) -> TimelineId {
        let operation = ErasureReferenceV1::from_digest(fork_operation(Ulid::from(CLAIM), member));
        let mut commands = must(self.sources.host.command_sender());
        must(commands.fork_timeline_identified(operation, parent(), Seq::from_u64(CUT), "member"))
            .id()
    }

    fn publish(&mut self, child: TimelineId) {
        let mut commands = must(self.sources.host.command_sender());
        let published = must(commands.with_counterfactual_store(child, |ports| {
            ports.publish_counterfactual_facts(child, facts())
        }));
        assert_eq!(published.map(|at| at.generation), Ok(0));
    }

    fn commit(&mut self, child: TimelineId) {
        self.publish(child);
        let command = invalidation(child);
        let mut commands = must(self.sources.host.command_sender());
        let outcome = must(commands.with_counterfactual_store(child, |ports| {
            ports.commit_counterfactual_invalidation(&command)
        }));
        assert!(matches!(
            outcome,
            Ok(CounterfactualInvalidationOutcomeV1::Committed(_))
        ));
    }

    fn held(&mut self, member: u8) -> Result<HeldMemberV1, WriteRefusalV1> {
        let claim = ClaimRefV1 {
            claim_event_id: Ulid::from(CLAIM),
            entity: EntityId::from_ulid(Ulid::from(0x0e_u128)),
            record: &self.record,
        };
        read_held_member(&mut self.sources.host, claim, member)
    }

    fn committed(&mut self, child: TimelineId) -> HeldMemberV1 {
        let parent_logical_head_digest = self.sources.chain_hash(CUT);
        HeldMemberV1::Committed {
            generation: CommittedGenerationV1 {
                timeline_id: child.inner(),
                fork_generation: 1,
                provenance: ForkProvenanceV1 {
                    descriptor_hash: self.sources.descriptor_hash,
                    parent_logical_head_seq: CUT,
                    parent_logical_head_digest,
                    tick_boundary_seq: CUT,
                    scheduler_seed: [4; 32],
                    plugin_composition_hash: self.sources.composition_hash,
                },
            },
            committed_through_tick: FIRST_TICK,
        }
    }
}

fn assert_each_stage(mut fixture: Fixture) {
    assert_eq!(fixture.held(0), Ok(HeldMemberV1::NoChild));
    let child = fixture.fork(0);
    let uncommitted = HeldMemberV1::Uncommitted {
        timeline_id: child.inner(),
    };
    assert_eq!(fixture.held(0), Ok(uncommitted.clone()));
    fixture.publish(child);
    assert_eq!(fixture.held(0), Ok(uncommitted));
    fixture.commit(child);
    let committed = fixture.committed(child);
    assert_eq!(fixture.held(0), Ok(committed));
    assert_eq!(fixture.held(1), Ok(HeldMemberV1::NoChild));
}

#[test]
fn a_member_is_read_at_each_stage() {
    assert_each_stage(Fixture::new());
}

#[test]
fn a_member_is_read_at_each_stage_over_sqlite() {
    assert_each_stage(Fixture::over(StoreConfig::SqliteInMemory));
}

#[test]
fn an_erased_fork_is_refused_as_erased() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.sources.host.freeze_timeline_for_test(child);
    assert_eq!(fixture.held(0), Err(WriteRefusalV1::Erased));
}

#[test]
fn a_committed_member_with_an_unbound_room_has_lost_it() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.record.scenario_room.provenance_digest = [9; 32];
    assert_eq!(fixture.held(0), Ok(HeldMemberV1::RoomLost));
}

/// Commit member 0 in a `SQLite` file, run `sql` on it, then read the member.
fn held_after(sql: &str) -> (TimelineId, Result<HeldMemberV1, WriteRefusalV1>) {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("held.db");
    let text = must(path.to_str().ok_or("temporary path is not UTF-8")).to_owned();
    let mut fixture = Fixture::over(StoreConfig::Sqlite { path: text.clone() });
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.sources.host = open_host(StoreConfig::Memory);
    let statements = format!("PRAGMA ignore_check_constraints = ON; {sql};");
    must(rusqlite::Connection::open(&path).and_then(|file| file.execute_batch(&statements)));
    fixture.sources.host = open_host(StoreConfig::Sqlite { path: text });
    (child, fixture.held(0))
}

#[test]
fn a_corrupt_generation_or_tick_is_refused() {
    let corruptions = [
        "DROP TRIGGER counterfactual_forks_generation_monotonic;
         UPDATE counterfactual_forks SET generation = -1",
        "DROP TRIGGER counterfactual_generations_immutable;
         UPDATE counterfactual_generations SET first_tick = -1",
    ];
    for sql in corruptions {
        assert_eq!(held_after(sql).1, Err(WriteRefusalV1::Refused), "{sql}");
    }
}

#[test]
fn a_generation_without_a_receipt_is_uncommitted() {
    let (child, held) = held_after("UPDATE counterfactual_forks SET generation = 2");
    let uncommitted = HeldMemberV1::Uncommitted {
        timeline_id: child.inner(),
    };
    assert_eq!(held, Ok(uncommitted));
}

#[test]
fn every_source_failure_has_its_answer() {
    let parent = |error| CommitSourcesErrorV1::Parent(ConsentSnapshotReadErrorV1::Read(error));
    let cases = [
        (
            parent(ErasureHostErrorV1::AccessFrozen),
            Err(WriteRefusalV1::Erased),
        ),
        (
            parent(ErasureHostErrorV1::ModeBindingStale),
            Err(WriteRefusalV1::Stale),
        ),
        (
            CommitSourcesErrorV1::Parent(ConsentSnapshotReadErrorV1::Authority(
                ConsentAuthorityErrorV1::Quarantined,
            )),
            Err(WriteRefusalV1::Refused),
        ),
        (
            CommitSourcesErrorV1::Room(ErasureHostErrorV1::AccessFrozen),
            Err(WriteRefusalV1::Erased),
        ),
        (
            CommitSourcesErrorV1::Room(ErasureHostErrorV1::ModeBindingStale),
            Err(WriteRefusalV1::Stale),
        ),
        (
            CommitSourcesErrorV1::RoomNotFound,
            Ok(HeldMemberV1::RoomLost),
        ),
        (
            CommitSourcesErrorV1::RoomUnreadable,
            Ok(HeldMemberV1::RoomLost),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(sources_answer(error), expected);
    }
}
