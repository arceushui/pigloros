use std::{fmt::Write as _, sync::Arc};

use pos_core::counterfactual_dependency::encode_row_values_v1;
use pos_core::counterfactual_store::test_fixtures::{
    draft, facts, frontier_frame, hash, hash_field, id_field, invalidation_frame,
    invalidation_middle, uint,
};
use pos_core::{
    CanonicalBytes, ConsentAuthorityErrorV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationInputV1, CounterfactualInvalidationOutcomeV1, EntityId,
    ErasureHostErrorV1, ErasureRecoveryLimitsV1, EventDraft, Hash, Kind, PipelineDraftBatchV1,
    RecomputationFrontierBytesV1, Seq, SuffixInvalidationBytesV1,
};
use pos_runtime::{ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::executor::counterfactual::{
    commit::{
        sources::tests::{must, parent, Sources},
        ACTOR_ROOT_NAME, CONTENT_EVENT_TYPE,
    },
    records::{
        ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EnsembleContentV1,
        EnsemblePlanRecordV1, EnsembleRequestV1, EventRefV1, ForkContentV1, ForkRequestV1,
        InterventionRequestV1, ParentCutV1, RequestedClaimV1,
    },
    timelines::actor_results_root,
};
use crate::executor::projection::fork_head;
use crate::local_fork_service::tests::ForkTestAuthority;

const CLAIM: u128 = 0x0c;
const CUT: u64 = 2;
const ACTOR: u128 = 0x52;
const ENTITY: u128 = 0x0e;
const FIRST_TICK: u64 = 17;
/// The plan's parent cut digest, which the parent Timeline does not have.
const CUT_DIGEST: [u8; 32] = [0x42; 32];

/// A host holding one claim's room and parent.
struct Fixture {
    sources: Sources,
    record: ClaimRecordV1,
}

fn request() -> ForkRequestV1 {
    ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: ParentCutV1 {
            timeline_id: parent().inner(),
            seq: CUT,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![InterventionRequestV1 {
            effective_tick: 5,
            ordinal: 0,
            target_entity_id: Ulid::from(9_u128),
            field: "price".to_owned(),
            value_micro: 1,
            rationale: None,
        }],
    }
}

fn content(plan_digest: [u8; 32]) -> ForkContentV1 {
    let request = request();
    ForkContentV1 {
        request_digest: must(request.request_digest()),
        request,
        plan_digest,
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    }
}

/// Write the claim's content Event, with `plan_digest`, to its actor root and
/// answer its reference.
fn write_content(sources: &mut Sources, plan_digest: [u8; 32]) -> EventRefV1 {
    let root = actor_results_root(Ulid::from(ACTOR), 1);
    let draft = EventDraft::new(
        EntityId::from_ulid(Ulid::from(ENTITY)),
        Kind::new(CONTENT_EVENT_TYPE),
        CanonicalBytes::from_vec(must(content(plan_digest).to_payload())),
    );
    let mut commands = must(sources.host.command_sender());
    if !must(commands.records_timeline(root)) {
        let owner = EntityId::from_ulid(Ulid::from(ACTOR));
        must(commands.create_owned_root_with_id(root, ACTOR_ROOT_NAME, owner));
    }
    let appended = must(commands.append(root, &[draft]));
    let event = must(appended.into_iter().next().ok_or("no content Event"));
    EventRefV1 {
        timeline_id: root.inner(),
        event_id: event.id.inner(),
    }
}

fn record(sources: &Sources, request_content_ref: EventRefV1) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Fork,
        principal_id: Ulid::from(3_u128),
        actor_entity_id: Ulid::from(ACTOR),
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
        request_content_ref,
        mode_profile_digest: [0x44; 32],
    }
}

/// The `RCF1` frame of the plan `hash(5)`, whose parent cut digest is
/// [`CUT_DIGEST`].
fn frontier_bytes() -> Vec<u8> {
    frontier_of(CUT_DIGEST)
}

/// The `RCF1` frame of the plan `hash(5)` with the parent cut digest `cut`.
fn frontier_of(cut: [u8; 32]) -> Vec<u8> {
    let fields = [
        id_field([1; 16]),
        hash_field(hash(5)),
        hash_field(Hash::from_bytes(cut)),
        hash_field(hash(3)),
        vec![0x01],
    ]
    .concat();
    frontier_frame(&fields, 0)
}

/// The `RCF1` values a resumed rebuild reads.
pub struct Admitted {
    pub plan: [u8; 32],
    pub cut: [u8; 32],
    pub suffix_end_tick: u64,
    pub provenance: [u8; 32],
}

/// The admission provenance digest of a claim member, built by hand.
#[must_use]
pub fn admission_provenance(claim_event_id: Ulid, member: u8) -> [u8; 32] {
    let material = [claim_event_id.to_bytes().as_slice(), &[member]].concat();
    let domain = "PiglorOS Gateway CounterfactualAdmissionProvenance v1";
    blake3::derive_key(domain, &material)
}

/// The fields of the `RCF1` that binds `admitted`, with empty lists.
#[must_use]
pub fn rcf1_fields(admitted: &Admitted) -> Vec<Vec<u8>> {
    vec![
        id_field([1; 16]),
        hash_field(Hash::from_bytes(admitted.plan)),
        hash_field(Hash::from_bytes(admitted.cut)),
        hash_field(hash(3)),
        vec![0x80],
        vec![0x80],
        vec![0x80],
        uint(0),
        uint(0),
        uint(0),
        vec![0x80],
        uint(admitted.suffix_end_tick),
        hash_field(hash(8)),
        hash_field(Hash::from_bytes(admitted.provenance)),
    ]
}

/// The invalidation that commits generation 1 of `child`.
#[must_use]
pub fn invalidation(child: TimelineId) -> CounterfactualInvalidationCommandV1 {
    invalidation_of(child, frontier_bytes())
}

/// The first generation of `child` under the `RCF1` frame `bytes`.
#[must_use]
pub fn invalidation_of(child: TimelineId, bytes: Vec<u8>) -> CounterfactualInvalidationCommandV1 {
    let frontier = must(RecomputationFrontierBytesV1::try_from_canonical(bytes));
    let fields = [
        id_field([1; 16]),
        hash_field(frontier.plan_digest()),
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
            declared_observation_digest: hash(9),
        },
    ))
}

/// A host whose authority admits Forks, which the closed composition refuses.
#[must_use]
pub fn fork_host(config: StoreConfig) -> ErasureExecutionHostV1 {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(ForkTestAuthority::default());
    let coordinator = ErasureReferenceV1::from_digest([30; 32]);
    let composition = must(ErasureCoordinatorCompositionV1::new(authority, coordinator));
    must(ErasureExecutionHostV1::open_with_authority(
        config,
        &composition,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

impl Fixture {
    fn over(config: StoreConfig) -> Self {
        let mut sources = Sources::on(fork_host(config));
        let content_ref = write_content(&mut sources, *hash(5).as_bytes());
        let record = record(&sources, content_ref);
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
            entity: EntityId::from_ulid(Ulid::from(ENTITY)),
            record: &self.record,
        };
        read_held_member(&mut self.sources.host, claim, member)
    }

    fn committed(&self, child: TimelineId) -> HeldMemberV1 {
        HeldMemberV1::Committed {
            generation: CommittedGenerationV1 {
                timeline_id: child.inner(),
                fork_generation: 1,
                provenance: ForkProvenanceV1 {
                    descriptor_hash: self.sources.descriptor_hash,
                    parent_logical_head_seq: CUT,
                    parent_logical_head_digest: CUT_DIGEST,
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
    let cut = Seq::from_u64(CUT);
    assert_eq!(fork_head(&mut fixture.sources.host, child), Ok((cut, 0)));
    let uncommitted = HeldMemberV1::Uncommitted {
        timeline_id: child.inner(),
    };
    assert_eq!(fixture.held(0), Ok(uncommitted.clone()));
    fixture.publish(child);
    assert_eq!(fixture.held(0), Ok(uncommitted));
    fixture.commit(child);
    let committed = fixture.committed(child);
    assert_eq!(fixture.held(0), Ok(committed));
    let head = must(must(fixture.sources.host.command_sender()).logical_head(child));
    assert!(head > cut);
    assert_eq!(fork_head(&mut fixture.sources.host, child), Ok((head, 1)));
    assert_eq!(fixture.held(1), Ok(HeldMemberV1::NoChild));
}

#[test]
fn a_member_is_read_at_each_stage() {
    assert_each_stage(Fixture::new());
}

#[test]
fn a_lost_receipt_record_answers_none_and_a_failed_read_does_not() {
    let lost = kept_receipt(Err(CounterfactualStoreErrorV1::CorruptState));
    assert_eq!(lost, Ok(None));
    let failed = CounterfactualStoreErrorV1::StorageFailure;
    assert_eq!(kept_receipt(Err(failed)), Err(failed));
}

#[test]
fn a_member_is_read_at_each_stage_over_sqlite() {
    assert_each_stage(Fixture::over(StoreConfig::SqliteInMemory));
}

#[test]
fn an_erased_fork_is_refused_as_erased() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.sources.host.freeze_timeline_for_test(child);
    assert_eq!(fixture.held(0), Err(WriteRefusalV1::Erased));
}

#[test]
fn an_erased_parent_is_refused_as_erased() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.sources.host.freeze_timeline_for_test(parent());
    assert_eq!(fixture.held(0), Err(WriteRefusalV1::Erased));
}

#[test]
fn an_uncommitted_member_of_an_erased_parent_goes_on() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.sources.host.freeze_timeline_for_test(parent());
    let uncommitted = HeldMemberV1::Uncommitted {
        timeline_id: child.inner(),
    };
    assert_eq!(fixture.held(0), Ok(uncommitted));
}

#[test]
fn an_uncommitted_erased_fork_is_refused_as_erased() {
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
    assert_eq!(fixture.held(0), Ok(HeldMemberV1::Lost));
}

#[test]
fn a_missing_or_short_parent_does_not_block_a_committed_member() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.commit(child);
    let cuts = [(Ulid::from(0x99_u128), CUT), (parent().inner(), 99)];
    for (timeline_id, seq) in cuts {
        fixture.record.parent_cut = ParentCutV1 { timeline_id, seq };
        let mut expected = fixture.committed(child);
        if let HeldMemberV1::Committed { generation, .. } = &mut expected {
            generation.provenance.parent_logical_head_seq = seq;
            generation.provenance.tick_boundary_seq = seq;
        }
        assert_eq!(fixture.held(0), Ok(expected));
    }
}

#[test]
fn a_frontier_of_another_plan_is_lost() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.record.request_content_ref = write_content(&mut fixture.sources, [8; 32]);
    assert_eq!(fixture.held(0), Ok(HeldMemberV1::Lost));
}

#[test]
fn a_committed_member_without_its_content_is_lost() {
    let mut fixture = Fixture::new();
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.record.request_content_ref.event_id = Ulid::from(5_u128);
    assert_eq!(fixture.held(0), Ok(HeldMemberV1::Lost));
}

/// Member 0 committed in a `SQLite` file that `sql` then changed.
fn changed(sql: &str) -> (tempfile::TempDir, Fixture) {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("held.db");
    let text = must(path.to_str().ok_or("temporary path is not UTF-8")).to_owned();
    let mut fixture = Fixture::over(StoreConfig::Sqlite { path: text.clone() });
    let child = fixture.fork(0);
    fixture.commit(child);
    fixture.sources.host = fork_host(StoreConfig::Memory);
    let statements = format!("PRAGMA ignore_check_constraints = ON; {sql};");
    must(rusqlite::Connection::open(&path).and_then(|file| file.execute_batch(&statements)));
    fixture.sources.host = fork_host(StoreConfig::Sqlite { path: text });
    (directory, fixture)
}

fn held_after(sql: &str) -> Result<HeldMemberV1, WriteRefusalV1> {
    let (_directory, mut fixture) = changed(sql);
    fixture.held(0)
}

#[test]
fn an_erased_parent_is_asked_before_the_records() {
    let (_directory, mut fixture) = changed(
        "DROP TRIGGER counterfactual_artifacts_immutable;
         UPDATE counterfactual_artifacts SET sealed = x'00'",
    );
    assert_eq!(fixture.held(0), Ok(HeldMemberV1::Lost));
    fixture.sources.host.freeze_timeline_for_test(parent());
    assert_eq!(fixture.held(0), Err(WriteRefusalV1::Erased));
}

#[test]
fn a_lost_record_of_a_committed_generation_is_lost() {
    let statements = [
        // No receipt for the current generation.
        "UPDATE counterfactual_forks SET generation = 2",
        // The Fork's own state row does not decode.
        "DROP TRIGGER counterfactual_forks_generation_monotonic;
         UPDATE counterfactual_forks SET generation = -1",
        "DROP TRIGGER counterfactual_generations_immutable;
         UPDATE counterfactual_generations SET first_tick = -1",
        "DROP TRIGGER counterfactual_artifacts_retained;
         DELETE FROM counterfactual_artifacts",
        "DROP TRIGGER counterfactual_artifacts_immutable;
         UPDATE counterfactual_artifacts SET generation = 5",
        "DROP TRIGGER counterfactual_artifacts_immutable;
         UPDATE counterfactual_artifacts SET sealed = x'00'",
    ];
    for sql in statements {
        assert_eq!(held_after(sql), Ok(HeldMemberV1::Lost), "{sql}");
    }
}

#[test]
fn another_frontier_stored_under_the_receipt_digest_is_lost() {
    // The parent has no owner, so a row's record holds its values as they are.
    let mut other = String::new();
    for byte in encode_row_values_v1(&[&frontier_of([0x43; 32])]) {
        must(write!(other, "{byte:02x}"));
    }
    let sql = format!(
        "DROP TRIGGER counterfactual_artifacts_immutable;
         UPDATE counterfactual_artifacts SET sealed = x'{other}'"
    );
    assert_eq!(held_after(&sql), Ok(HeldMemberV1::Lost));
}

#[test]
fn a_read_that_may_pass_is_refused() {
    let sql = "DROP TRIGGER counterfactual_artifacts_immutable;
               UPDATE counterfactual_artifacts SET sealed = 7";
    assert_eq!(held_after(sql), Err(WriteRefusalV1::Refused));
}

#[test]
fn every_store_failure_has_its_answer() {
    let lost = [
        CounterfactualStoreErrorV1::CorruptState,
        CounterfactualStoreErrorV1::InvalidArtifactReuse,
        CounterfactualStoreErrorV1::ForkNotFound,
    ];
    for error in lost {
        assert!(matches!(lost_for_good(error), Ok(ForkHeldV1::Lost)));
    }
    let failed = CounterfactualStoreErrorV1::StorageFailure;
    assert!(lost_for_good(failed).is_err_and(|error| error == failed));
    assert_eq!(store_refusal(failed), WriteRefusalV1::Refused);
    let stale = CounterfactualStoreErrorV1::ModeBindingStale;
    assert_eq!(store_refusal(stale), WriteRefusalV1::Stale);
}

#[test]
fn every_content_failure_has_its_answer() {
    let authority = ConsentAuthorityErrorV1::Quarantined;
    let cases = [
        (CommitErrorV1::Internal, Ok(HeldMemberV1::Lost)),
        (CommitErrorV1::Deleted, Err(WriteRefusalV1::Erased)),
        (
            CommitErrorV1::Host(ErasureHostErrorV1::ModeBindingStale),
            Err(WriteRefusalV1::Stale),
        ),
        (
            CommitErrorV1::Authority(authority),
            Err(WriteRefusalV1::Refused),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(content_answer(error), expected);
    }
}

#[test]
fn an_ensemble_member_has_its_own_plan_digest() {
    let fork = StoredContentV1::Fork(content([1; 32]));
    assert_eq!(stored_plan_digest(&fork, 0), Some([1; 32]));
    let forkless = EnsembleRequestV1 {
        preview_id: request().preview_id,
        parent_cut: request().parent_cut,
        horizon_ticks: 10,
        profile_id: request().profile_id,
        forks: Vec::new(),
        measures: Vec::new(),
    };
    let plan = EnsemblePlanRecordV1::launch(&forkless, [0; 32], &[[1; 32], [2; 32]]);
    let ensemble = StoredContentV1::Ensemble(EnsembleContentV1 {
        request: forkless,
        request_digest: [0; 32],
        ensemble_plan_digest: [0; 32],
        plan,
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    });
    assert_eq!(stored_plan_digest(&ensemble, 1), Some([2; 32]));
    assert_eq!(stored_plan_digest(&ensemble, 2), None);
}

#[test]
fn every_room_failure_has_its_answer() {
    let cases = [
        (
            RoomSourcesErrorV1::Host(ErasureHostErrorV1::AccessFrozen),
            Err(WriteRefusalV1::Refused),
        ),
        (
            RoomSourcesErrorV1::Host(ErasureHostErrorV1::ModeBindingStale),
            Err(WriteRefusalV1::Stale),
        ),
        (RoomSourcesErrorV1::NotFound, Ok(HeldMemberV1::Lost)),
        (RoomSourcesErrorV1::Unreadable, Ok(HeldMemberV1::Lost)),
        (RoomSourcesErrorV1::Erased, Err(WriteRefusalV1::Erased)),
        (
            RoomSourcesErrorV1::Authority(ConsentAuthorityErrorV1::Quarantined),
            Err(WriteRefusalV1::Refused),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(room_answer(error), expected);
    }
}
