use std::sync::{Arc, RwLock};

use pos_conformance::ReplayClaimV1;
use pos_core::counterfactual_store::test_fixtures::{facts, frontier_frame};
use pos_core::{
    CanonicalBytes, CounterfactualFactsV1, CounterfactualInvalidationOutcomeV1, EntityId,
    ErasureRecoveryLimitsV1, EventDraft, EventId, Hash, Kind, PluginId,
    RecomputationFrontierBytesV1, Timeline,
};
use pos_runtime::{
    ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1, ModelClosureV1,
    RegisteredEventSchema, RegisteredModel,
};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::executor::counterfactual::{
    commit::{
        sources::tests::{must, parent, Sources},
        CommitRequestV1,
    },
    held_member::tests::{admission_provenance, invalidation_of, rcf1_fields, Admitted},
    plan_rebuild::tests::{
        admission_of, ensemble_request, fork_request, installed, seed_tick, store_file,
        while_closed, Fixture,
    },
    run::{FailureAnswerV1, FailureCodeV1},
    timelines::actor_results_root,
    worker::ClaimEndV1,
};
use crate::local_fork_service::tests::ForkTestAuthority;

const CUT: u64 = 2;
const INCOMPATIBLE: ForkRefusalV1 = ForkRefusalV1::Check(FailureAnswerV1::Code {
    code: FailureCodeV1::IncompatibleProfile,
    retryable: false,
});
const INTERNAL: ForkRefusalV1 = ForkRefusalV1::Check(FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
});

/// A composition whose authority admits Forks, which the closed one refuses.
#[must_use]
pub fn fork_composition() -> ErasureCoordinatorCompositionV1 {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(ForkTestAuthority::default());
    let coordinator = ErasureReferenceV1::from_digest([30; 32]);
    must(ErasureCoordinatorCompositionV1::new(authority, coordinator))
}

/// A host of [`fork_composition`] over `config`.
#[must_use]
pub fn fork_host(config: StoreConfig) -> ErasureExecutionHostV1 {
    must(ErasureExecutionHostV1::open_with_authority(
        config,
        &fork_composition(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

fn committed(sources: Sources, request: CommitRequestV1) -> Fixture {
    Fixture::on(sources, request, ReplayClaimV1::StructuralOnly, &[])
}

/// One claim of `request` on a host that admits Forks.
fn claim_of(config: StoreConfig, request: CommitRequestV1) -> Fixture {
    committed(Sources::on(fork_host(config)), request)
}

fn fork_claim() -> Fixture {
    claim_of(StoreConfig::Memory, fork_request())
}

#[must_use]
pub fn composition(schema: Option<&str>) -> PluginComposition {
    let registered = |event_type: &str| RegisteredEventSchema {
        event_type: event_type.to_owned(),
        json_schema: None,
    };
    PluginComposition {
        plugins: Vec::new(),
        schemas: schema.into_iter().map(registered).collect(),
        models: Vec::new(),
    }
}

fn inputs(fixture: &Fixture) -> PreForkInputsV1 {
    PreForkInputsV1 {
        admission: admission_of(installed(&fixture.sources), "price"),
        installed: composition(None),
        built: composition(None),
        models_admitted: true,
    }
}

/// Run `call` on `timelines` behind the lock the Fork steps take.
fn behind_lock<T>(
    timelines: &mut CounterfactualTimelinesV1,
    call: impl FnOnce(&RwLock<CounterfactualTimelinesV1>) -> T,
) -> T {
    let set = RwLock::new(std::mem::take(timelines));
    let answer = call(&set);
    *timelines = must(set.into_inner());
    answer
}

fn fork(
    fixture: &mut Fixture,
    timelines: &mut CounterfactualTimelinesV1,
    member: u8,
    inputs: PreForkInputsV1,
) -> Result<ForkedMemberV1, ForkRefusalV1> {
    let claim = ClaimRefV1 {
        claim_event_id: fixture.committed.claim_event_id,
        entity: fixture.entity,
        record: &fixture.committed.claim,
    };
    let host = &mut fixture.sources.host;
    behind_lock(timelines, |set| {
        fork_member(host, set, claim, member, inputs)
    })
}

fn erased(fixture: &mut Fixture, child: Option<TimelineId>) -> bool {
    let claim = ClaimRefV1 {
        claim_event_id: fixture.committed.claim_event_id,
        entity: fixture.entity,
        record: &fixture.committed.claim,
    };
    member_input_erased(&mut fixture.sources.host, claim, child)
}

/// The child the store's Fork admission receipt of `member` names.
fn receipt_child(fixture: &mut Fixture, member: u8) -> Option<TimelineId> {
    let claim_event_id = fixture.committed.claim_event_id;
    let operation = ErasureReferenceV1::from_digest(fork_operation(claim_event_id, member));
    let mut commands = must(fixture.sources.host.command_sender());
    must(commands.fork_admission_child(operation))
}

fn timeline(fixture: &mut Fixture, id: TimelineId) -> Timeline {
    let read = must(fixture.sources.host.read_fenced(|reads| reads.timeline(id)));
    must(read.ok_or("no such Timeline"))
}

/// The Timeline of `member` carries the fixed name and parent cut, and both
/// the receipt and the set name it.
fn assert_member_timeline(
    fixture: &mut Fixture,
    timelines: &CounterfactualTimelinesV1,
    member: u8,
    child: TimelineId,
) {
    let claim_event_id = fixture.committed.claim_event_id;
    let meta = timeline(fixture, child).meta;
    let name = format!("counterfactual-fork-{claim_event_id}-{member}");
    assert_eq!(meta.name, Some(name));
    assert_eq!(meta.fork_point, Some((parent(), Seq::from_u64(CUT))));
    assert_eq!(receipt_child(fixture, member), Some(child));
    assert_eq!(timelines.member(claim_event_id, member), Some(child));
}

/// Every Timeline of the store with its head, in identifier order.
fn timelines_of(fixture: &mut Fixture) -> Vec<Timeline> {
    let mut reads = must(fixture.sources.host.read_sender());
    let mut all = must(reads.timelines());
    all.sort_by_key(|timeline| timeline.meta.id);
    all
}

fn assert_forked(config: StoreConfig) {
    let mut fixture = claim_of(config, fork_request());
    let mut timelines = CounterfactualTimelinesV1::default();
    let given = inputs(&fixture);
    let rebuilt = must(fixture.rebuild(0, installed(&fixture.sources)));
    let forked = must(fork(&mut fixture, &mut timelines, 0, given.clone()));
    assert_eq!(forked.rebuilt, rebuilt);
    assert_member_timeline(&mut fixture, &timelines, 0, forked.timeline_id);
    // A restart whose set never got the child, as after a crash between the
    // Fork and the set, gets the same Fork Timeline back and writes nothing.
    let written = timelines_of(&mut fixture);
    let mut restarted = CounterfactualTimelinesV1::default();
    let again = fork(&mut fixture, &mut restarted, 0, given);
    assert_eq!(again, Ok(forked.clone()));
    assert_eq!(timelines_of(&mut fixture), written);
    assert_member_timeline(&mut fixture, &restarted, 0, forked.timeline_id);
}

#[test]
fn a_checked_member_gets_its_fork_timeline() {
    assert_forked(StoreConfig::Memory);
}

#[test]
fn a_checked_member_gets_its_fork_timeline_over_sqlite() {
    assert_forked(StoreConfig::SqliteInMemory);
}

#[test]
fn each_ensemble_member_gets_its_own_fork_timeline() {
    let mut fixture = claim_of(StoreConfig::Memory, ensemble_request());
    let mut timelines = CounterfactualTimelinesV1::default();
    let given = inputs(&fixture);
    let first = must(fork(&mut fixture, &mut timelines, 0, given.clone()));
    let second = must(fork(&mut fixture, &mut timelines, 1, given));
    assert_ne!(first.timeline_id, second.timeline_id);
    assert_member_timeline(&mut fixture, &timelines, 0, first.timeline_id);
    assert_member_timeline(&mut fixture, &timelines, 1, second.timeline_id);
}

/// A refused member has no Fork Timeline and leaves the set empty.
fn assert_refused(mut fixture: Fixture, given: PreForkInputsV1, refusal: ForkRefusalV1) {
    let mut timelines = CounterfactualTimelinesV1::default();
    let answer = fork(&mut fixture, &mut timelines, 0, given);
    assert_eq!(answer, Err(refusal));
    assert_eq!(receipt_child(&mut fixture, 0), None);
    assert_eq!(timelines, CounterfactualTimelinesV1::default());
}

#[test]
fn a_structural_composition_that_differs_is_incompatible() {
    let fixture = fork_claim();
    let given = PreForkInputsV1 {
        built: composition(Some("world.observed")),
        ..inputs(&fixture)
    };
    assert_refused(fixture, given, INCOMPATIBLE);
}

#[test]
fn a_model_that_differs_is_incompatible() {
    let fixture = fork_claim();
    let mut given = inputs(&fixture);
    given.built.models.push(RegisteredModel {
        plugin_id: PluginId::new(),
        closure: ModelClosureV1::Hosted {
            hmc1: Hash::from_bytes([1; 32]),
        },
    });
    assert_refused(fixture, given, INCOMPATIBLE);
}

#[test]
fn a_model_the_profile_does_not_admit_is_incompatible() {
    let fixture = fork_claim();
    let given = PreForkInputsV1 {
        models_admitted: false,
        ..inputs(&fixture)
    };
    assert_refused(fixture, given, INCOMPATIBLE);
}

#[test]
fn a_plan_that_differs_from_the_stored_one_keeps_its_answer() {
    let fixture = fork_claim();
    let mut given = inputs(&fixture);
    given.admission.bindings.scheduler_digest = [0x99; 32];
    assert_refused(fixture, given, INTERNAL);
}

#[test]
fn a_structural_difference_decides_a_plan_that_also_differs() {
    let fixture = fork_claim();
    let mut given = PreForkInputsV1 {
        built: composition(Some("world.observed")),
        ..inputs(&fixture)
    };
    given.admission.bindings.scheduler_digest = [0x99; 32];
    assert_refused(fixture, given, INCOMPATIBLE);
}

#[test]
fn an_erased_parent_outranks_a_structural_difference() {
    let fixture = fork_claim();
    fixture.sources.host.freeze_timeline_for_test(parent());
    let given = PreForkInputsV1 {
        built: composition(Some("world.observed")),
        ..inputs(&fixture)
    };
    let refusal = ForkRefusalV1::Create(ErasureHostErrorV1::AccessFrozen);
    assert_refused(fixture, given, refusal);
}

#[test]
fn a_host_that_admits_no_fork_refuses_the_timeline() {
    let host = must(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    let fixture = committed(Sources::on(host), fork_request());
    let given = inputs(&fixture);
    let refusal = ForkRefusalV1::Create(ErasureHostErrorV1::AuthorizationDenied);
    assert_refused(fixture, given, refusal);
}

#[test]
fn an_erased_parent_is_refused_as_a_host_answer() {
    let fixture = fork_claim();
    fixture.sources.host.freeze_timeline_for_test(parent());
    let given = inputs(&fixture);
    let refusal = ForkRefusalV1::Create(ErasureHostErrorV1::AccessFrozen);
    assert_refused(fixture, given, refusal);
}

/// Poison the host by a lending that unwinds.
///
/// # Panics
/// When the lending does not unwind.
pub fn poison(host: &mut ErasureExecutionHostV1, timeline: TimelineId) {
    let mut commands = must(host.command_sender());
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        commands.with_counterfactual_store::<()>(timeline, |_| {
            std::panic::resume_unwind(Box::new("poison the test host"))
        })
    }));
    assert!(unwound.is_err());
}

#[test]
fn only_a_poisoned_host_is_seen_by_the_probe() {
    let mut fixture = fork_claim();
    let mut timelines = CounterfactualTimelinesV1::default();
    let given = inputs(&fixture);
    let forked = must(fork(&mut fixture, &mut timelines, 0, given.clone()));
    assert!(!host_poisoned(&mut fixture.sources.host));
    poison(&mut fixture.sources.host, forked.timeline_id);
    assert!(host_poisoned(&mut fixture.sources.host));
    let answer = fork(&mut fixture, &mut timelines, 0, given);
    let refusal = ForkRefusalV1::Create(ErasureHostErrorV1::RecoveryUnavailable);
    assert_eq!(answer, Err(refusal));
}

#[test]
fn an_erased_fork_or_parent_is_an_erased_input() {
    let mut fixture = fork_claim();
    let mut timelines = CounterfactualTimelinesV1::default();
    let given = inputs(&fixture);
    let child = must(fork(&mut fixture, &mut timelines, 0, given)).timeline_id;
    assert!(!erased(&mut fixture, None));
    assert!(!erased(&mut fixture, Some(child)));
    fixture.sources.host.freeze_timeline_for_test(child);
    assert!(erased(&mut fixture, Some(child)));
    assert!(!erased(&mut fixture, None));
}

#[test]
fn an_erased_room_is_an_erased_input() {
    let mut fixture = fork_claim();
    let room = fixture.sources.room_timeline;
    fixture.sources.host.freeze_timeline_for_test(room);
    assert!(erased(&mut fixture, None));
}

#[test]
fn an_erased_parent_is_an_erased_input() {
    let mut fixture = fork_claim();
    fixture.sources.host.freeze_timeline_for_test(parent());
    assert!(erased(&mut fixture, None));
}

/// Commit the first generation of `child` under the `RCF1` of `fields`.
fn commit_generation(
    fixture: &mut Fixture,
    child: TimelineId,
    fields: &[Vec<u8>],
) -> ForkGenerationV1 {
    let bytes = frontier_frame(&fields.concat(), 0);
    let frontier = must(RecomputationFrontierBytesV1::try_from_canonical(
        bytes.clone(),
    ));
    let published = CounterfactualFactsV1 {
        plan_digest: frontier.plan_digest(),
        ..facts()
    };
    let command = invalidation_of(child, bytes);
    let mut commands = must(fixture.sources.host.command_sender());
    let outcome = must(commands.with_counterfactual_store(child, |ports| {
        must(ports.publish_counterfactual_facts(child, published));
        ports.commit_counterfactual_invalidation(&command)
    }));
    assert!(matches!(
        outcome,
        Ok(CounterfactualInvalidationOutcomeV1::Committed(_))
    ));
    ForkGenerationV1 {
        fork: child,
        generation: 1,
    }
}

/// Member 0 of a claim with a committed generation.
struct Resumable {
    fixture: Fixture,
    forked: ForkedMemberV1,
    at: ForkGenerationV1,
}

impl Resumable {
    /// Fork member 0 and commit the first `fields` fields of its admitted
    /// `RCF1`, changed by `change`.
    fn on(mut fixture: Fixture, change: impl FnOnce(&mut Admitted), fields: usize) -> Self {
        let mut timelines = CounterfactualTimelinesV1::default();
        let given = inputs(&fixture);
        let forked = must(fork(&mut fixture, &mut timelines, 0, given));
        let plan = &forked.rebuilt.plan;
        let mut admitted = Admitted {
            plan: plan.plan_digest,
            cut: plan.parent_cut_digest,
            suffix_end_tick: plan.horizon_tick,
            provenance: admission_provenance(fixture.committed.claim_event_id, 0),
        };
        change(&mut admitted);
        let whole = rcf1_fields(&admitted);
        let at = commit_generation(&mut fixture, forked.timeline_id, &whole[..fields]);
        Self {
            fixture,
            forked,
            at,
        }
    }

    fn changed(change: impl FnOnce(&mut Admitted)) -> Self {
        Self::on(fork_claim(), change, 14)
    }

    fn resume_with(
        &mut self,
        timelines: &mut CounterfactualTimelinesV1,
        inputs: PreForkInputsV1,
    ) -> Result<ForkedMemberV1, ResumeRefusalV1> {
        let claim = ClaimRefV1 {
            claim_event_id: self.fixture.committed.claim_event_id,
            entity: self.fixture.entity,
            record: &self.fixture.committed.claim,
        };
        let host = &mut self.fixture.sources.host;
        let at = self.at;
        behind_lock(timelines, |set| {
            resume_fork(host, set, claim, 0, at, inputs)
        })
    }

    /// Resume over a set that does not hold the child yet, which it then does.
    fn resume(&mut self) -> Result<ForkedMemberV1, ResumeRefusalV1> {
        let given = inputs(&self.fixture);
        let mut timelines = CounterfactualTimelinesV1::default();
        let answer = self.resume_with(&mut timelines, given);
        let claim_event_id = self.fixture.committed.claim_event_id;
        let child = Some(self.forked.timeline_id);
        assert_eq!(timelines.member(claim_event_id, 0), child);
        answer
    }
}

const DELETED: ResumeRefusalV1 = ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted);
const CORRUPT: ResumeRefusalV1 = ResumeRefusalV1::Claim(ClaimEndV1::Corrupt);
const UNEXPLAINED: ResumeRefusalV1 = ResumeRefusalV1::Member(FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
});
const PROFILE_CHANGED: ResumeRefusalV1 = ResumeRefusalV1::Member(FailureAnswerV1::Code {
    code: FailureCodeV1::IncompatibleProfile,
    retryable: false,
});

/// A resumed member gets the plan and Fork Timeline of its first run, with no
/// Fork Timeline call.
fn assert_resumed(config: StoreConfig) {
    let fixture = claim_of(config, fork_request());
    let mut committed = Resumable::on(fixture, |_| {}, 14);
    let written = timelines_of(&mut committed.fixture);
    assert_eq!(committed.resume(), Ok(committed.forked.clone()));
    assert_eq!(timelines_of(&mut committed.fixture), written);
}

#[test]
fn a_committed_member_is_resumed() {
    assert_resumed(StoreConfig::Memory);
}

#[test]
fn a_committed_member_is_resumed_over_sqlite() {
    assert_resumed(StoreConfig::SqliteInMemory);
}

#[test]
fn a_resumed_member_does_not_read_its_parents_cut_tick() {
    let (_directory, path) = store_file();
    let mut sources = Sources::on(fork_host(StoreConfig::Sqlite { path: path.clone() }));
    while_closed(&mut sources, &path, fork_host, |file| seed_tick(file, 3));
    let mut resumable = Resumable::on(committed(sources, fork_request()), |_| {}, 14);
    assert_eq!(resumable.forked.rebuilt.plan.parent_cut_tick, 3);
    while_closed(&mut resumable.fixture.sources, &path, fork_host, |file| {
        let statements = "PRAGMA ignore_check_constraints = ON;
             DROP TRIGGER counterfactual_dependency_commit_ranges_immutable;
             UPDATE counterfactual_dependency_commit_ranges SET tick = -1;";
        let connection = must(rusqlite::Connection::open(file));
        must(connection.execute_batch(statements));
    });
    assert_eq!(resumable.resume(), Ok(resumable.forked.clone()));
}

#[test]
fn the_cut_tick_is_field_13_less_the_horizon() {
    // The horizon is 10 and the parent records no factual Tick.
    let mut below = Resumable::changed(|admitted| admitted.suffix_end_tick = 9);
    assert_eq!(below.resume(), Err(CORRUPT));
    let mut equal = Resumable::changed(|admitted| admitted.suffix_end_tick = 10);
    assert_eq!(equal.resume(), Ok(equal.forked.clone()));
    let mut above = Resumable::changed(|admitted| admitted.suffix_end_tick = 11);
    assert_eq!(above.resume(), Err(UNEXPLAINED));
}

#[test]
fn a_frontier_that_does_not_fit_is_corrupt() {
    let changes: [fn(&mut Admitted); 3] = [
        |admitted| admitted.provenance = [0x5a; 32],
        // Another member's admission digest.
        |admitted| admitted.provenance = admission_provenance(Ulid::from(1_u128), 0),
        |admitted| admitted.plan = [8; 32],
    ];
    for change in changes {
        assert_eq!(Resumable::changed(change).resume(), Err(CORRUPT));
    }
    // A frame that stops at its header has neither field.
    let mut short = Resumable::on(fork_claim(), |_| {}, 4);
    assert_eq!(short.resume(), Err(CORRUPT));
}

#[test]
fn the_parent_cut_digest_comes_from_the_frontier() {
    let mut other = Resumable::changed(|admitted| admitted.cut = [0x42; 32]);
    assert_eq!(other.resume(), Err(UNEXPLAINED));
}

/// Run the statements on the file of a committed `SQLite` member, then resume
/// generation `generation` of it.
fn resumed_after(
    statements: impl FnOnce(&Fixture) -> String,
    generation: u64,
) -> Result<ForkedMemberV1, ResumeRefusalV1> {
    let (_directory, path) = store_file();
    let sources = Sources::on(fork_host(StoreConfig::Sqlite { path: path.clone() }));
    let mut resumable = Resumable::on(committed(sources, fork_request()), |_| {}, 14);
    let statements = statements(&resumable.fixture);
    while_closed(&mut resumable.fixture.sources, &path, fork_host, |file| {
        let connection = must(rusqlite::Connection::open(file));
        must(connection.execute_batch(&statements));
    });
    resumable.at.generation = generation;
    resumable.resume()
}

#[test]
fn a_generation_without_a_receipt_is_corrupt() {
    let statements = |_: &Fixture| "UPDATE counterfactual_forks SET generation = 2".to_owned();
    assert_eq!(resumed_after(statements, 2), Err(CORRUPT));
}

#[test]
fn a_generation_the_fork_does_not_hold_is_unread() {
    let mut resumable = Resumable::changed(|_| {});
    resumable.at.generation = 2;
    assert_eq!(resumable.resume(), Err(ResumeRefusalV1::Unread));
}

#[test]
fn a_lost_room_ends_the_resumed_claim() {
    let mut resumable = Resumable::changed(|_| {});
    let room = &mut resumable.fixture.committed.claim.scenario_room;
    room.provenance_digest = [9; 32];
    assert_eq!(resumable.resume(), Err(CORRUPT));
}

#[test]
fn a_resumed_member_without_its_content_ends() {
    let mut missing = Resumable::changed(|_| {});
    let content = &mut missing.fixture.committed.claim.request_content_ref;
    content.event_id = Ulid::from(1_u128);
    assert_eq!(missing.resume(), Err(UNEXPLAINED));

    let mut erased = Resumable::changed(|_| {});
    let root = actor_results_root(Ulid::from(0x52_u128), 1);
    erased.fixture.sources.host.freeze_timeline_for_test(root);
    assert_eq!(erased.resume(), Err(DELETED));
}

#[test]
fn an_erased_fork_or_parent_ends_the_resumed_claim() {
    let mut fork_erased = Resumable::changed(|_| {});
    let child = fork_erased.forked.timeline_id;
    fork_erased
        .fixture
        .sources
        .host
        .freeze_timeline_for_test(child);
    assert_eq!(fork_erased.resume(), Err(DELETED));

    let mut parent_erased = Resumable::changed(|_| {});
    let host = &parent_erased.fixture.sources.host;
    host.freeze_timeline_for_test(parent());
    assert_eq!(parent_erased.resume(), Err(DELETED));
}

#[test]
fn a_resumed_member_still_has_its_pre_fork_check() {
    let mut structural = Resumable::changed(|_| {});
    let given = PreForkInputsV1 {
        built: composition(Some("world.observed")),
        ..inputs(&structural.fixture)
    };
    let mut timelines = CounterfactualTimelinesV1::default();
    let answer = structural.resume_with(&mut timelines, given);
    assert_eq!(answer, Err(PROFILE_CHANGED));

    let mut unadmitted = Resumable::changed(|_| {});
    let given = PreForkInputsV1 {
        models_admitted: false,
        ..inputs(&unadmitted.fixture)
    };
    let answer = unadmitted.resume_with(&mut timelines, given);
    assert_eq!(answer, Err(PROFILE_CHANGED));

    let mut differing = Resumable::changed(|_| {});
    let mut given = inputs(&differing.fixture);
    given.admission.bindings.scheduler_digest = [0x99; 32];
    let answer = differing.resume_with(&mut timelines, given);
    assert_eq!(answer, Err(UNEXPLAINED));
}

#[test]
fn a_failed_frontier_or_receipt_read_that_may_pass_writes_nothing() {
    for statements in [
        "DROP TRIGGER counterfactual_artifacts_immutable;
         UPDATE counterfactual_artifacts SET sealed = 7",
        "DROP TRIGGER counterfactual_generations_immutable;
         UPDATE counterfactual_generations SET first_tick = 'x'",
    ] {
        let answer = resumed_after(|_| statements.to_owned(), 1);
        assert_eq!(answer, Err(ResumeRefusalV1::Unread), "{statements}");
    }
}

#[test]
fn a_failed_content_read_that_may_pass_writes_nothing() {
    let statements = |fixture: &Fixture| {
        let claim = &fixture.committed.claim;
        let content = EventId::from_ulid(claim.request_content_ref.event_id);
        format!("UPDATE events SET wall_time = 'x' WHERE event_id = '{content}'")
    };
    assert_eq!(resumed_after(statements, 1), Err(ResumeRefusalV1::Unread));
}

// The room read is bounded to the room Event type, so an Event of a longer type
// makes the read itself fail.
#[test]
fn a_failed_room_read_that_may_pass_writes_nothing() {
    for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
        let mut resumable = Resumable::on(claim_of(config, fork_request()), |_| {}, 14);
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(0x0e_u128)),
            Kind::new("room.revision.v1.oversized"),
            CanonicalBytes::from_vec(vec![1]),
        );
        let sources = &mut resumable.fixture.sources;
        {
            let mut commands = must(sources.host.command_sender());
            must(commands.append(sources.room_timeline, &[draft]));
        }
        assert_eq!(resumable.resume(), Err(ResumeRefusalV1::Unread));
    }
}

#[test]
fn a_poisoned_host_holds_a_resumed_member() {
    let mut resumable = Resumable::changed(|_| {});
    let child = resumable.forked.timeline_id;
    poison(&mut resumable.fixture.sources.host, child);
    assert_eq!(resumable.resume(), Err(ResumeRefusalV1::Held));
}
