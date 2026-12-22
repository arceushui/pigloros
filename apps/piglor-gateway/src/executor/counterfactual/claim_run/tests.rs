use std::collections::VecDeque;

use pos_conformance::counterfactual::result::{
    CounterfactualResultV1, CounterfactualTerminalStateV1,
};
use pos_conformance::ReplayClaimV1;
use pos_core::{CounterfactualStoreErrorV1, ErasureHostErrorV1, ForkGenerationV1};
use pos_runtime::counterfactual::coordinator::CounterfactualPendingCommitV1;

use super::super::member_run::{
    AdmittedV1, ForkRefusalV1, GuardFailureV1, GuardedReadV1, SuffixOutcomeV1,
};
use super::super::records::{FailureV1, ForkProvenanceV1};
use super::*;

const CLAIM: u128 = 0x41;
const TIMELINE: u128 = 0x42;
const HELD: u128 = 0x43;

const CHECK_FAILED: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::CounterfactualIncomplete,
    retryable: false,
};

fn claim() -> Ulid {
    Ulid::from(CLAIM)
}

fn timeline() -> Ulid {
    Ulid::from(TIMELINE)
}

fn provenance() -> ForkProvenanceV1 {
    ForkProvenanceV1 {
        descriptor_hash: [1; 32],
        parent_logical_head_seq: 5,
        parent_logical_head_digest: [2; 32],
        tick_boundary_seq: 6,
        scheduler_seed: [3; 32],
        plugin_composition_hash: [4; 32],
    }
}

fn sealed() -> CounterfactualResultV1 {
    CounterfactualResultV1 {
        result_id: [5; 16],
        plan_digest: [6; 32],
        fork_id: [7; 16],
        fork_generation: 1,
        first_tick: 1,
        horizon_tick: 9,
        committed_through_tick: Some(9),
        checkpoints: Vec::new(),
        terminal_state: CounterfactualTerminalStateV1::Completed,
        terminal_error: None,
        suffix_digest: [8; 32],
        dependency_root: [9; 32],
        provenance_root: [10; 32],
        replay_claim: ReplayClaimV1::Exact,
        execution_profile_digest: [11; 32],
        trust_policy_snapshot_digest: [12; 32],
        evaluator_identity_digest: [13; 32],
        result_digest: [14; 32],
    }
}

/// How a member double answers the two steps that decide its run.
#[derive(Clone)]
struct Script {
    fork: Result<Ulid, ForkRefusalV1>,
    suffix: Result<SuffixOutcomeV1, GuardFailureV1>,
}

fn completes() -> Script {
    Script {
        fork: Ok(timeline()),
        suffix: Ok(SuffixOutcomeV1::Completed(sealed())),
    }
}

fn refused_fork(refusal: ForkRefusalV1) -> Script {
    Script {
        fork: Err(refusal),
        ..completes()
    }
}

fn fails() -> Script {
    refused_fork(ForkRefusalV1::Check(CHECK_FAILED))
}

fn stops_before_commit(cause: ConsentStopV1) -> Script {
    refused_fork(ForkRefusalV1::Guard(GuardFailureV1::Consent(cause)))
}

fn revoked_after_commit() -> Script {
    Script {
        suffix: Err(GuardFailureV1::Consent(ConsentStopV1::Revoked)),
        ..completes()
    }
}

struct MemberDouble(Script);

impl MemberPortsV1 for MemberDouble {
    type Snapshot = ();
    type Declared = ();

    async fn fork_step(&mut self) -> Result<Ulid, ForkRefusalV1> {
        self.0.fork
    }

    async fn host_poisoned(&mut self) -> bool {
        true
    }

    async fn input_erased(&mut self) -> bool {
        false
    }

    async fn guarded_read(&mut self, _: bool) -> Result<GuardedReadV1<()>, GuardFailureV1> {
        Ok(GuardedReadV1 {
            snapshot: (),
            revocation_epoch: 5,
            generation: None::<Result<ForkGenerationV1, CounterfactualStoreErrorV1>>,
        })
    }

    async fn declare(&mut self, (): &()) -> Result<(), StepFailureV1> {
        Ok(())
    }

    async fn publish(&mut self, (): &(), _: u64) -> Result<(), GuardFailureV1> {
        Ok(())
    }

    async fn admit(&mut self, (): &(), _: u64) -> Result<AdmittedV1, GuardFailureV1> {
        Ok(AdmittedV1 {
            fork_generation: 1,
            provenance: provenance(),
            committed_through_tick: 1,
        })
    }

    async fn resolve_pending(
        &mut self,
        _: CounterfactualPendingCommitV1,
    ) -> Result<AdmittedV1, GuardFailureV1> {
        Err(GuardFailureV1::StalePin)
    }

    async fn suffix_step(&mut self) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        self.0.suffix.clone()
    }

    async fn verify_recorded_graph(&mut self) -> Result<(), GuardFailureV1> {
        Ok(())
    }
}

/// A claim store whose unscripted calls succeed.
#[derive(Default)]
struct Store {
    states: VecDeque<Result<ClaimInputV1, WriteRefusalV1>>,
    written: VecDeque<Result<Vec<MemberResultV1>, WriteRefusalV1>>,
    appends: VecDeque<Result<(), WriteRefusalV1>>,
    marks: VecDeque<Result<(), WriteRefusalV1>>,
    scripts: BTreeMap<u8, Script>,
    held: BTreeMap<u8, ClosedMemberV1>,
    results: Vec<MemberResultV1>,
    markers: Vec<TerminalMarkerV1>,
    ran: Vec<u8>,
}

impl ClaimStorePortsV1 for Store {
    async fn input_state(&mut self) -> Result<ClaimInputV1, WriteRefusalV1> {
        self.states
            .pop_front()
            .unwrap_or(Ok(ClaimInputV1::Readable))
    }

    async fn written_results(&mut self) -> Result<Vec<MemberResultV1>, WriteRefusalV1> {
        self.written.pop_front().unwrap_or_else(|| Ok(Vec::new()))
    }

    async fn append_result(&mut self, result: &MemberResultV1) -> Result<(), WriteRefusalV1> {
        let answer = self.appends.pop_front().unwrap_or(Ok(()));
        self.results.extend(answer.is_ok().then(|| result.clone()));
        answer
    }

    async fn append_marker(&mut self, marker: &TerminalMarkerV1) -> Result<(), WriteRefusalV1> {
        let answer = self.marks.pop_front().unwrap_or(Ok(()));
        self.markers.extend(answer.is_ok().then(|| marker.clone()));
        answer
    }
}

impl ClaimRunPortsV1 for Store {
    type Member = MemberDouble;

    fn member_ports(&mut self, member: u8) -> MemberDouble {
        self.ran.push(member);
        MemberDouble(self.scripts.get(&member).cloned().unwrap_or_else(completes))
    }
}

impl ClosedClaimPortsV1 for Store {
    async fn closed_member(&mut self, member: u8) -> Result<ClosedMemberV1, WriteRefusalV1> {
        self.ran.push(member);
        self.held
            .get(&member)
            .cloned()
            .ok_or(WriteRefusalV1::Refused)
    }
}

#[derive(Default)]
struct Pauses(Vec<u32>);

impl BackoffV1 for Pauses {
    async fn pause(&mut self, repeats: u32) {
        self.0.push(repeats);
    }
}

#[derive(Default)]
struct Replays(Vec<(Ulid, Vec<u8>)>);

impl ReplayHandlerV1 for &mut Replays {
    async fn handle(&mut self, claim_event_id: Ulid, payload: &[u8]) -> ClaimOutcomeV1 {
        self.0.push((claim_event_id, payload.to_vec()));
        ClaimOutcomeV1::Marked
    }
}

fn dispatcher() -> ClaimDispatcherV1<&'static mut Replays> {
    ClaimDispatcherV1::new(None)
}

fn counterfactual(members: u8) -> HostWorkV1<'static> {
    HostWorkV1::Counterfactual {
        claim_event_id: claim(),
        members,
    }
}

async fn run(store: &mut Store, members: u8) -> (ClaimOutcomeV1, Vec<u32>) {
    let mut pauses = Pauses::default();
    let outcome = dispatcher()
        .run(counterfactual(members), store, &mut pauses)
        .await;
    (outcome, pauses.0)
}

async fn close(store: &mut Store, members: u8) -> (ClaimOutcomeV1, Vec<u32>) {
    let mut pauses = Pauses::default();
    let outcome = dispatcher()
        .end_closed(counterfactual(members), store, &mut pauses)
        .await;
    (outcome, pauses.0)
}

fn marker(state: MemberStateV1, code: Option<&str>) -> TerminalMarkerV1 {
    TerminalMarkerV1 {
        claim_event_id: claim(),
        state,
        code: code.map(str::to_owned),
    }
}

type Summary = (u8, MemberStateV1, Option<Ulid>, Option<String>);

fn summary(result: &MemberResultV1) -> Summary {
    let code = result.failure.as_ref().map(|failure| failure.code.clone());
    (result.member, result.state, result.timeline_id, code)
}

fn summaries(store: &Store) -> Vec<Summary> {
    store.results.iter().map(summary).collect()
}

fn done(member: u8) -> Summary {
    (member, MemberStateV1::Complete, Some(timeline()), None)
}

fn failed(member: u8, timeline_id: Option<Ulid>, code: &str) -> Summary {
    (
        member,
        MemberStateV1::Failed,
        timeline_id,
        Some(code.to_owned()),
    )
}

fn unstarted(member: u8) -> Summary {
    failed(member, None, "revoked")
}

fn written(member: u8, code: &str) -> MemberResultV1 {
    let failure = FailureV1 {
        code: code.to_owned(),
        retryable: false,
    };
    failed_result(claim(), member, None, failure)
}

fn holding<const N: usize>(results: [MemberResultV1; N]) -> Store {
    Store {
        written: VecDeque::from([Ok(Vec::from(results))]),
        ..Store::default()
    }
}

fn scripted<const N: usize>(scripts: [(u8, Script); N]) -> Store {
    Store {
        scripts: BTreeMap::from(scripts),
        ..Store::default()
    }
}

#[tokio::test]
async fn members_run_in_ordinal_order_and_the_claim_is_marked() {
    let mut store = Store::default();
    assert_eq!(run(&mut store, 3).await, (ClaimOutcomeV1::Marked, vec![]));
    assert_eq!(store.ran, [0, 1, 2]);
    assert_eq!(summaries(&store), [done(0), done(1), done(2)]);
    assert_eq!(store.markers, [marker(MemberStateV1::Complete, None)]);
}

#[tokio::test]
async fn a_failed_member_leaves_the_later_members_to_run() {
    let mut store = scripted([(0, fails())]);
    run(&mut store, 2).await;
    assert_eq!(
        summaries(&store),
        [failed(0, None, "counterfactual-incomplete"), done(1)]
    );
    assert_eq!(store.markers, [marker(MemberStateV1::Incomplete, None)]);
}

#[tokio::test]
async fn members_that_all_fail_mark_the_claim_failed() {
    let mut store = scripted([(0, fails())]);
    run(&mut store, 1).await;
    assert_eq!(store.markers, [marker(MemberStateV1::Failed, None)]);
}

#[tokio::test]
async fn a_revocation_ends_every_later_member_unstarted() {
    let mut store = scripted([(1, revoked_after_commit())]);
    run(&mut store, 3).await;
    assert_eq!(store.ran, [0, 1]);
    assert_eq!(
        summaries(&store),
        [
            done(0),
            (
                1,
                MemberStateV1::Incomplete,
                Some(timeline()),
                Some("revoked".to_owned())
            ),
            unstarted(2)
        ]
    );
    let expected = marker(MemberStateV1::Incomplete, Some("revoked"));
    assert_eq!(store.markers, [expected]);
}

#[tokio::test]
async fn a_missing_consent_before_any_commit_marks_the_claim_failed() {
    let mut store = scripted([(0, stops_before_commit(ConsentStopV1::NotFound))]);
    run(&mut store, 2).await;
    assert_eq!(store.ran, [0]);
    assert_eq!(
        summaries(&store),
        [failed(0, None, "consent-invalid"), unstarted(1)]
    );
    let expected = marker(MemberStateV1::Failed, Some("consent-invalid"));
    assert_eq!(store.markers, [expected]);
}

#[tokio::test]
async fn a_member_with_a_written_result_is_not_run_again() {
    let mut store = holding([written(0, "consent-invalid")]);
    run(&mut store, 2).await;
    assert_eq!(store.ran, [1]);
    assert_eq!(summaries(&store), [done(1)]);
    assert_eq!(store.markers, [marker(MemberStateV1::Incomplete, None)]);
}

#[tokio::test]
async fn a_written_revocation_keeps_the_claim_stopped() {
    let mut store = holding([written(0, "revoked")]);
    run(&mut store, 2).await;
    assert_eq!(store.ran, Vec::<u8>::new());
    assert_eq!(summaries(&store), [unstarted(1)]);
    let expected = marker(MemberStateV1::Failed, Some("revoked"));
    assert_eq!(store.markers, [expected]);
}

#[tokio::test]
async fn the_first_stop_code_names_the_cause_of_a_written_stop() {
    let mut store = holding([
        written(0, "incompatible-profile"),
        written(1, "consent-invalid"),
        written(2, "revoked"),
    ]);
    run(&mut store, 3).await;
    let expected = marker(MemberStateV1::Failed, Some("consent-invalid"));
    assert_eq!(store.markers, [expected]);
}

async fn corrupt_end(mut store: Store) -> Vec<TerminalMarkerV1> {
    run(&mut store, 2).await;
    assert_eq!(store.ran, Vec::<u8>::new());
    assert!(store.results.is_empty());
    store.markers
}

#[tokio::test]
async fn a_corrupt_record_ends_the_claim_with_the_marker_only() {
    let expected = [marker(MemberStateV1::Failed, Some("internal-safe-failure"))];
    let repeated = holding([written(0, "revoked"), written(0, "revoked")]);
    assert_eq!(corrupt_end(repeated).await, expected);
    let unknown = holding([written(2, "revoked")]);
    assert_eq!(corrupt_end(unknown).await, expected);
    let unreadable = Store {
        states: VecDeque::from([Ok(ClaimInputV1::Corrupt)]),
        ..Store::default()
    };
    assert_eq!(corrupt_end(unreadable).await, expected);
}

async fn erased_after(readable: usize) -> (Store, Vec<u8>) {
    let mut states: VecDeque<_> = (0..readable).map(|_| Ok(ClaimInputV1::Readable)).collect();
    states.push_back(Ok(ClaimInputV1::Erased));
    let mut store = Store {
        states,
        ..Store::default()
    };
    run(&mut store, 2).await;
    let expected = marker(MemberStateV1::Failed, Some("input-deleted"));
    assert_eq!(store.markers, [expected]);
    let ran = store.ran.clone();
    (store, ran)
}

#[tokio::test]
async fn an_erasure_at_any_gate_ends_the_claim_with_the_marker_only() {
    assert_eq!(erased_after(0).await.1, Vec::<u8>::new());
    assert_eq!(erased_after(1).await.1, Vec::<u8>::new());
    assert_eq!(erased_after(2).await.1, [0]);
    let (store, ran) = erased_after(3).await;
    assert_eq!(ran, [0, 1]);
    assert_eq!(summaries(&store), [done(0), done(1)]);
}

#[tokio::test]
async fn an_append_on_an_erased_root_writes_the_marker_only() {
    let mut store = Store {
        appends: VecDeque::from([Err(WriteRefusalV1::Erased)]),
        ..Store::default()
    };
    assert_eq!(run(&mut store, 2).await.0, ClaimOutcomeV1::Marked);
    assert_eq!(store.ran, [0]);
    let expected = marker(MemberStateV1::Failed, Some("input-deleted"));
    assert_eq!(store.markers, [expected]);
}

fn refusals(count: usize) -> VecDeque<Result<(), WriteRefusalV1>> {
    (0..count).map(|_| Err(WriteRefusalV1::Refused)).collect()
}

#[tokio::test]
async fn a_refused_result_append_is_repeated_up_to_the_bound() {
    let mut store = Store {
        appends: refusals(3),
        ..Store::default()
    };
    let (outcome, pauses) = run(&mut store, 1).await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(summaries(&store), [done(0)]);
}

#[tokio::test]
async fn a_result_append_refused_past_the_bound_writes_no_marker() {
    let mut store = Store {
        appends: refusals(4),
        ..Store::default()
    };
    let (outcome, pauses) = run(&mut store, 2).await;
    assert_eq!(outcome, ClaimOutcomeV1::Unwritten);
    assert_eq!(pauses, [1, 2, 3]);
    assert_eq!(store.ran, [0]);
    assert!(store.markers.is_empty());
}

#[tokio::test]
async fn refused_reads_are_repeated() {
    let mut store = Store {
        states: VecDeque::from([Err(WriteRefusalV1::Refused)]),
        written: VecDeque::from([Err(WriteRefusalV1::Refused)]),
        ..Store::default()
    };
    assert_eq!(
        run(&mut store, 1).await,
        (ClaimOutcomeV1::Marked, vec![1, 1])
    );
}

async fn mark_refused(refusal: VecDeque<Result<(), WriteRefusalV1>>) -> ClaimOutcomeV1 {
    let mut store = Store {
        marks: refusal,
        ..Store::default()
    };
    let (outcome, _) = run(&mut store, 1).await;
    assert!(store.markers.is_empty());
    outcome
}

#[tokio::test]
async fn a_refused_marker_leaves_the_claim_unmarked() {
    assert_eq!(mark_refused(refusals(4)).await, ClaimOutcomeV1::Unwritten);
    let erased = VecDeque::from([Err(WriteRefusalV1::Erased)]);
    assert_eq!(mark_refused(erased).await, ClaimOutcomeV1::Unwritten);
    let stale = VecDeque::from([Err(WriteRefusalV1::Stale)]);
    assert_eq!(mark_refused(stale).await, ClaimOutcomeV1::StaleStopped);
}

async fn stopped(script: Script) -> ClaimOutcomeV1 {
    let mut store = scripted([(0, script)]);
    let (outcome, _) = run(&mut store, 2).await;
    assert_eq!(store.ran, [0]);
    assert!(store.results.is_empty());
    assert!(store.markers.is_empty());
    outcome
}

#[tokio::test]
async fn a_stale_or_poisoned_member_writes_nothing() {
    let stale = GuardFailureV1::Step(StepFailureV1::StaleStop);
    assert_eq!(
        stopped(refused_fork(ForkRefusalV1::Guard(stale))).await,
        ClaimOutcomeV1::StaleStopped
    );
    let poisoned = ForkRefusalV1::Create(ErasureHostErrorV1::RecoveryUnavailable);
    assert_eq!(
        stopped(refused_fork(poisoned)).await,
        ClaimOutcomeV1::PoisonedStopped
    );
}

fn committed(tick: Option<u64>) -> ClosedMemberV1 {
    ClosedMemberV1::Committed {
        generation: CommittedGenerationV1 {
            timeline_id: timeline(),
            fork_generation: 2,
            provenance: provenance(),
        },
        committed_through_tick: tick,
    }
}

fn closed_failed(member: u8, timeline_id: Option<Ulid>) -> MemberResultV1 {
    let failure = FailureV1 {
        code: "temporarily-unavailable".to_owned(),
        retryable: false,
    };
    failed_result(claim(), member, timeline_id, failure)
}

fn closed_incomplete(member: u8, tick: Option<u64>) -> MemberResultV1 {
    MemberResultV1 {
        state: MemberStateV1::Incomplete,
        timeline_id: Some(timeline()),
        fork_generation: Some(2),
        committed_through_tick: tick,
        fork_provenance: Some(provenance()),
        ..closed_failed(member, None)
    }
}

#[tokio::test]
async fn the_closed_composition_ends_each_member_from_the_store() {
    let held = Ulid::from(HELD);
    let mut store = Store {
        held: BTreeMap::from([
            (0, ClosedMemberV1::NoChild),
            (1, ClosedMemberV1::Uncommitted { timeline_id: held }),
            (2, committed(None)),
            (3, committed(Some(7))),
        ]),
        ..Store::default()
    };
    assert_eq!(close(&mut store, 4).await.0, ClaimOutcomeV1::Marked);
    assert_eq!(
        store.results,
        [
            closed_failed(0, None),
            closed_failed(1, Some(held)),
            closed_incomplete(2, None),
            closed_incomplete(3, Some(7)),
        ]
    );
    assert!(store
        .results
        .iter()
        .all(|result| result.to_payload().is_ok()));
    assert_eq!(store.markers, [marker(MemberStateV1::Incomplete, None)]);
}

#[tokio::test]
async fn the_closed_composition_keeps_written_results_and_stops() {
    let mut store = holding([written(0, "revoked")]);
    close(&mut store, 2).await;
    assert_eq!(store.ran, Vec::<u8>::new());
    assert_eq!(summaries(&store), [unstarted(1)]);
    let expected = marker(MemberStateV1::Failed, Some("revoked"));
    assert_eq!(store.markers, [expected]);
}

#[tokio::test]
async fn the_closed_composition_marks_an_erased_claim_only() {
    let mut store = Store {
        states: VecDeque::from([Ok(ClaimInputV1::Erased)]),
        ..Store::default()
    };
    assert_eq!(close(&mut store, 1).await.0, ClaimOutcomeV1::Marked);
    assert!(store.results.is_empty());
    let expected = marker(MemberStateV1::Failed, Some("input-deleted"));
    assert_eq!(store.markers, [expected]);
}

async fn closed_unread(mut store: Store) -> ClaimOutcomeV1 {
    let (outcome, pauses) = close(&mut store, 1).await;
    assert!(pauses.is_empty());
    assert!(store.results.is_empty());
    assert!(store.markers.is_empty());
    outcome
}

#[tokio::test]
async fn the_closed_composition_does_not_repeat_a_refused_read() {
    let state = Store {
        states: VecDeque::from([Err(WriteRefusalV1::Refused)]),
        ..Store::default()
    };
    assert_eq!(closed_unread(state).await, ClaimOutcomeV1::Unwritten);
    let records = Store {
        written: VecDeque::from([Err(WriteRefusalV1::Stale)]),
        ..Store::default()
    };
    assert_eq!(closed_unread(records).await, ClaimOutcomeV1::StaleStopped);
    assert_eq!(
        closed_unread(Store::default()).await,
        ClaimOutcomeV1::Unwritten
    );
}

#[tokio::test]
async fn a_corrupt_claim_gets_the_marker_under_both_compositions() {
    let work = HostWorkV1::Corrupt {
        claim_event_id: claim(),
    };
    let mut store = Store::default();
    let mut pauses = Pauses::default();
    let ran = dispatcher().run(work, &mut store, &mut pauses).await;
    let closed = dispatcher().end_closed(work, &mut store, &mut pauses).await;
    assert_eq!([ran, closed], [ClaimOutcomeV1::Marked; 2]);
    let expected = marker(MemberStateV1::Failed, Some("internal-safe-failure"));
    assert_eq!(store.markers, [expected.clone(), expected]);
}

const fn replay_work() -> HostWorkV1<'static> {
    HostWorkV1::Replay {
        claim_event_id: Ulid::nil(),
        payload: &[1, 2],
    }
}

#[tokio::test]
async fn a_replay_claim_goes_to_the_registered_handler() {
    let mut replays = Replays::default();
    let mut dispatch = ClaimDispatcherV1::new(Some(&mut replays));
    let mut store = Store::default();
    let mut pauses = Pauses::default();
    let ran = dispatch.run(replay_work(), &mut store, &mut pauses).await;
    let closed = dispatch
        .end_closed(replay_work(), &mut store, &mut pauses)
        .await;
    assert_eq!([ran, closed], [ClaimOutcomeV1::Marked; 2]);
    assert_eq!(replays.0, vec![(Ulid::nil(), vec![1, 2]); 2]);
    assert!(store.markers.is_empty());
}

#[tokio::test]
async fn a_replay_claim_without_a_handler_is_left_alone() {
    let mut store = Store::default();
    let mut pauses = Pauses::default();
    let outcome = dispatcher()
        .run(replay_work(), &mut store, &mut pauses)
        .await;
    assert_eq!(outcome, ClaimOutcomeV1::Unhandled);
    assert!(store.markers.is_empty());
}

fn assert_send<T: Send>(_: &T) {}

fn generic_claims_are_send<P, H, B>(
    dispatch: &mut ClaimDispatcherV1<H>,
    ports: &mut P,
    backoff: &mut B,
) where
    P: ClaimRunPortsV1 + ClosedClaimPortsV1,
    H: ReplayHandlerV1,
    B: BackoffV1,
{
    assert_send(&dispatch.run(replay_work(), ports, backoff));
    assert_send(&dispatch.end_closed(replay_work(), ports, backoff));
}

#[test]
fn the_claim_futures_are_send_for_any_ports() {
    let mut store = Store::default();
    let mut pauses = Pauses::default();
    generic_claims_are_send(&mut dispatcher(), &mut store, &mut pauses);
}
