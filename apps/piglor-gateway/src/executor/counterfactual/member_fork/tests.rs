use std::sync::Arc;

use pos_conformance::ReplayClaimV1;
use pos_core::{ErasureRecoveryLimitsV1, Timeline};
use pos_runtime::{
    ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1, RegisteredEventSchema,
};
use pos_store::StoreConfig;

use super::*;
use crate::executor::counterfactual::{
    commit::{
        sources::tests::{must, parent, Sources},
        CommitRequestV1,
    },
    plan_rebuild::tests::{ensemble_request, fork_request, installed, Fixture},
    run::{FailureAnswerV1, FailureCodeV1},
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
    }
}

fn inputs(fixture: &Fixture) -> PreForkInputsV1 {
    PreForkInputsV1 {
        admitted: installed(&fixture.sources),
        installed: composition(None),
        built: composition(None),
    }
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
    fork_member(&mut fixture.sources.host, timelines, claim, member, inputs)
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
    let rebuilt = must(fixture.rebuild(0, given.admitted.clone()));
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
fn a_plan_that_differs_from_the_stored_one_keeps_its_answer() {
    let fixture = fork_claim();
    let mut given = inputs(&fixture);
    given.admitted.bindings.scheduler_digest = [0x99; 32];
    assert_refused(fixture, given, INTERNAL);
}

#[test]
fn a_structural_difference_decides_a_plan_that_also_differs() {
    let fixture = fork_claim();
    let mut given = PreForkInputsV1 {
        built: composition(Some("world.observed")),
        ..inputs(&fixture)
    };
    given.admitted.bindings.scheduler_digest = [0x99; 32];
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
fn an_erased_parent_is_an_erased_input() {
    let mut fixture = fork_claim();
    fixture.sources.host.freeze_timeline_for_test(parent());
    assert!(erased(&mut fixture, None));
}
