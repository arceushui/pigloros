//! The simulated-action store helpers on a bound in-memory host.
//!
//! ADR-141 C2 test plan: the last-action scan and its budgets, the factual
//! Timeline's shape, and the refusals the Gateway-level tests of
//! [`crate::simulated_action`] cannot provoke.

use pos_core::{
    CanonicalBytes, ErasureRecoveryLimitsV1, EventDraft, Kind, PipelineContractErrorV1,
    TimelineMeta, TimelineMode,
};
use pos_store::StoreConfig;

use super::*;
use crate::mode_profile::{test_bound_host, GatewayModeProfileIdV1};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
/// The `(event type, entity, payload bytes)` of each fixture Event.
type EventsV1<'a> = &'a [(&'a str, EntityId, usize)];

fn host() -> TestResult<ErasureExecutionHostV1> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    Ok(host)
}

/// Append one `(event type, entity, payload bytes)` Event to `factual`.
fn append_event(
    host: &mut ErasureExecutionHostV1,
    factual: TimelineId,
    (kind, entity, bytes): (&str, EntityId, usize),
) -> TestResult {
    let draft = EventDraft::new(
        entity,
        Kind::new(kind),
        CanonicalBytes::from_vec(vec![0; bytes]),
    );
    host.command_sender()?.append(factual, &[draft])?;
    Ok(())
}

/// A factual Timeline of `actor` holding `events`: `(event type, entity,
/// payload bytes)` in order.
fn factual_of(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    events: &[(&str, EntityId, usize)],
) -> TestResult<TimelineId> {
    let factual = TimelineId::new();
    host.command_sender()?
        .create_owned_root_with_id(factual, FACTUAL_TIMELINE_NAME, actor)?;
    for event in events {
        append_event(host, factual, *event)?;
    }
    Ok(factual)
}

/// The last action of `actor` with the scan's clock always at `elapsed`.
fn last(
    host: &mut ErasureExecutionHostV1,
    factual: TimelineId,
    actor: EntityId,
    elapsed: Duration,
) -> Result<LastSimulatedActionV1, String> {
    last_simulated_action(host, factual, actor, &mut || elapsed)
        .map_err(|error| format!("{error:?}"))
}

/// The Timeline, sequence and continuation of a found receipt.
fn found_receipt_fields(
    outcome: &LastSimulatedActionV1,
) -> Option<(TimelineId, Seq, Option<String>)> {
    match outcome {
        LastSimulatedActionV1::Receipt(receipt) => Some((
            receipt.timeline_id,
            receipt.seq,
            receipt.next_cursor.clone(),
        )),
        _ => None,
    }
}

/// The sequence of a found receipt, or the scan's other answer as text.
fn found_seq(outcome: &LastSimulatedActionV1) -> String {
    match outcome {
        LastSimulatedActionV1::Receipt(receipt) => receipt.seq.as_u64().to_string(),
        other => format!("{other:?}"),
    }
}

#[test]
fn the_scan_constants_are_pinned() {
    assert_eq!(LAST_ACTION_CHUNK_EVENTS, 4);
    assert_eq!(LAST_ACTION_CHUNK_SPAN, 3);
    assert_eq!(LAST_ACTION_SCAN_BYTES, 1_048_576);
    assert_eq!(LAST_ACTION_SCAN_TIME, Duration::from_secs(1));
    assert_eq!(
        last_action_bounds(),
        EventReadBounds::new(262_144, 65_536, 0, 4)
    );
}

/// The scan ends on an exhausted Timeline, and on a budget only once it is
/// exceeded, not when it is met.
#[test]
fn a_scan_ends_past_its_budgets() {
    let scan = |end, bytes| ActionScanV1 {
        factual: TimelineId::new(),
        actor: EntityId::new(),
        end,
        bytes,
    };
    let second = Duration::from_secs(1);
    let past = second + Duration::from_nanos(1);
    assert_eq!(
        scan(0, usize::MAX).scan_ended(past),
        Some(LastSimulatedActionV1::Absent)
    );
    assert_eq!(scan(1, 1_048_576).scan_ended(second), None);
    assert_eq!(
        scan(1, 1_048_577).scan_ended(Duration::ZERO),
        Some(LastSimulatedActionV1::Unavailable)
    );
    assert_eq!(
        scan(1, 0).scan_ended(past),
        Some(LastSimulatedActionV1::Unavailable)
    );
}

/// The scan walks back across chunk boundaries to the actor's highest
/// action, passing Events of other entities and types, and reports an
/// empty or action-less Timeline as absent.
#[test]
fn the_scan_finds_the_highest_action_of_the_actor() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let other = EntityId::new();
    let signal = "society.signal.v1";
    let cases: [(EventsV1, &str); 5] = [
        (&[], "Absent"),
        (
            &[(signal, actor, 8), (EVENT_TYPE_ACTION, other, 8)],
            "Absent",
        ),
        (
            &[
                (EVENT_TYPE_ACTION, actor, 8),
                (signal, actor, 8),
                (signal, actor, 8),
                (signal, actor, 8),
                (signal, actor, 8),
            ],
            "1",
        ),
        (
            &[
                (EVENT_TYPE_ACTION, actor, 8),
                (EVENT_TYPE_ACTION, actor, 8),
                (signal, actor, 8),
                (signal, actor, 8),
                (EVENT_TYPE_ACTION, other, 8),
            ],
            "2",
        ),
        (
            &[(EVENT_TYPE_ACTION, actor, 8), (EVENT_TYPE_ACTION, actor, 8)],
            "2",
        ),
    ];
    assert_scans_find(&mut host, actor, &cases)
}

/// Each of `cases` scans to its expected sequence, as text.
fn assert_scans_find(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    cases: &[(EventsV1<'_>, &str)],
) -> TestResult {
    for (events, expected) in cases {
        let factual = factual_of(host, actor, events)?;
        let outcome = last(host, factual, actor, Duration::ZERO)?;
        assert_eq!(found_seq(&outcome), *expected, "{events:?}");
    }
    Ok(())
}

/// A found receipt names the factual Timeline, the Event and the
/// `listEvents` continuation after it under the current generation.
#[test]
fn a_found_receipt_continues_after_its_event() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let factual = factual_of(&mut host, actor, &[(EVENT_TYPE_ACTION, actor, 8)])?;
    let found = last(&mut host, factual, actor, Duration::ZERO)?;
    let generation = host.containment_gate().inventory_generation()?;
    let cursor = event_cursor(generation, &factual.to_string(), 2);
    assert_eq!(
        found_receipt_fields(&found),
        Some((factual, Seq::from_u64(1), Some(cursor)))
    );
    Ok(())
}

/// The time budget is checked before each chunk: a scan past it withholds
/// the action even when the next chunk holds it.
#[test]
fn a_scan_past_its_time_budget_is_unavailable() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let factual = factual_of(&mut host, actor, &[(EVENT_TYPE_ACTION, actor, 8)])?;
    let past = Duration::from_secs(1) + Duration::from_nanos(1);
    assert_eq!(
        last(&mut host, factual, actor, past)?,
        LastSimulatedActionV1::Unavailable
    );
    assert_eq!(
        found_seq(&last(&mut host, factual, actor, Duration::from_secs(1))?),
        "1"
    );
    Ok(())
}

fn timeline(owner: Option<EntityId>, name: &str, fork_point: bool) -> Timeline {
    let mut timeline = Timeline::new(TimelineMeta {
        id: TimelineId::new(),
        mode: TimelineMode::Live,
        name: Some(name.to_owned()),
        owner,
        fork_point: fork_point.then(|| (TimelineId::new(), Seq::from_u64(1))),
    });
    timeline.head = Seq::from_u64(7);
    timeline
}

/// P15: only the shape the commit command creates is a factual Timeline.
#[test]
fn only_the_created_shape_is_a_factual_timeline() {
    let actor = EntityId::new();
    let shaped = timeline(Some(actor), FACTUAL_TIMELINE_NAME, false);
    assert_eq!(
        factual_shape(Some(&shaped), actor).ok(),
        Some(Seq::from_u64(7))
    );
    for misshapen in [
        timeline(Some(EntityId::new()), FACTUAL_TIMELINE_NAME, false),
        timeline(None, FACTUAL_TIMELINE_NAME, false),
        timeline(Some(actor), "decision-previews", false),
        timeline(Some(actor), FACTUAL_TIMELINE_NAME, true),
    ] {
        assert!(matches!(
            factual_shape(Some(&misshapen), actor),
            Err(DecisionPreviewErrorV1::Internal)
        ));
    }
    assert!(matches!(
        factual_shape(None, actor),
        Err(DecisionPreviewErrorV1::Internal)
    ));
}

/// A frozen read is withheld, any other host refusal a store failure.
#[test]
fn only_a_frozen_read_is_withheld() {
    assert!(matches!(unfrozen(Ok(3)), Ok(Some(3))));
    assert!(matches!(
        unfrozen::<()>(Err(pos_runtime::ConsentSnapshotReadErrorV1::Read(
            ErasureHostErrorV1::AccessFrozen
        ))),
        Ok(None)
    ));
    assert!(matches!(
        unfrozen::<()>(Err(pos_runtime::ConsentSnapshotReadErrorV1::Read(
            ErasureHostErrorV1::AdapterFailure
        ))),
        Err(DecisionPreviewErrorV1::Store(_))
    ));
}

/// An absent factual Timeline admits only a first attempt at sequence 0.
#[test]
fn an_absent_factual_timeline_needs_sequence_zero() {
    let attempt = |observed| ActionAttemptRequest::new(Some("k"), observed);
    assert!(matches!(first_observation(attempt(Some(0))), Ok(None)));
    for observed in [Some(1), None] {
        assert!(matches!(
            first_observation(attempt(observed)),
            Err(SimulatedCommitErrorV1::Refused(
                SimulatedActionErrorV1::Gateway(GatewayError::ActionObservationStale)
            ))
        ));
    }
}

/// An attempt the host cannot identify is its host-contract failure.
#[test]
fn an_unidentifiable_attempt_is_a_host_contract_failure() {
    assert!(matches!(
        host_contract_error(PipelineContractErrorV1::Incomplete),
        ActionCommandError::Admission(HumanActionAdmissionErrorV1::HostContract(
            PipelineContractErrorV1::Incomplete
        ))
    ));
}

/// The Events of `factual`, read back as the scan reads them.
fn events_of(host: &mut ErasureExecutionHostV1, factual: TimelineId) -> TestResult<Vec<Event>> {
    Ok(host
        .read_sender()?
        .read_bounded(factual, SeqRange::all(), last_action_bounds())?)
}

/// P20: the scan counts each Event's payload and type bytes, added.
#[test]
fn a_chunk_counts_its_payload_and_type_bytes() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let signal = "society.signal.v1";
    let factual = factual_of(&mut host, actor, &[(signal, actor, 8), (signal, actor, 5)])?;
    let events = events_of(&mut host, factual)?;
    let mut scan = ActionScanV1 {
        factual,
        actor,
        end: 2,
        bytes: 3,
    };
    assert_eq!(scan.found(&host, &events), None);
    assert_eq!(scan.bytes, 3 + 8 + 17 + 5 + 17);
    Ok(())
}

/// P20: a chunk that reads exactly the byte budget lets the scan go on to
/// the action behind it; one byte more withholds it.
#[test]
fn the_byte_budget_ends_a_scan_only_once_exceeded() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let signal = "society.signal.v1";
    // Four signals of 262,127 payload bytes and 17 type bytes are 1 MiB.
    for (extra, expected) in [(0, "1"), (1, "Unavailable")] {
        let events = [
            (EVENT_TYPE_ACTION, actor, 8),
            (signal, actor, 262_127),
            (signal, actor, 262_127),
            (signal, actor, 262_127),
            (signal, actor, 262_127 + extra),
        ];
        let factual = factual_of(&mut host, actor, &events)?;
        let outcome = last(&mut host, factual, actor, Duration::ZERO)?;
        assert_eq!(found_seq(&outcome), expected, "{extra}");
    }
    Ok(())
}

/// A frozen factual Timeline is withheld as deleted, whether the scan
/// finds it frozen at its start or between chunks.
#[test]
fn a_frozen_factual_timeline_is_withheld_as_deleted() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let factual = factual_of(&mut host, actor, &[(EVENT_TYPE_ACTION, actor, 8)])?;
    host.freeze_timeline_for_test(factual);
    assert_eq!(
        last(&mut host, factual, actor, Duration::ZERO)?,
        LastSimulatedActionV1::Deleted
    );
    let mut scan = ActionScanV1 {
        factual,
        actor,
        end: 1,
        bytes: 0,
    };
    assert_chunk_withheld_as_deleted(&mut host, &mut scan)
}

/// The chunk `scan` reads is withheld as deleted.
fn assert_chunk_withheld_as_deleted(
    host: &mut ErasureExecutionHostV1,
    scan: &mut ActionScanV1,
) -> TestResult {
    assert_eq!(
        scan.scan_chunk(host, Duration::ZERO)
            .map_err(|error| format!("{error:?}"))?,
        Some(LastSimulatedActionV1::Deleted)
    );
    Ok(())
}

/// A failed read of a committed Event leaves the commit indeterminate,
/// except a stale mode binding, which keeps its own answer.
#[test]
fn a_failed_committed_read_is_indeterminate_unless_the_binding_is_stale() {
    use crate::executor::{committed_read_failure, StoreExecutorError};
    let stale = committed_read_failure(ErasureHostErrorV1::ModeBindingStale);
    assert!(matches!(
        stale,
        ActionCommandError::Executor(StoreExecutorError::Store(
            pos_core::CoreError::ModeBindingStale
        ))
    ));
    for failure in [
        ErasureHostErrorV1::AccessFrozen,
        ErasureHostErrorV1::AdapterFailure,
    ] {
        let answer = committed_read_failure(failure);
        assert!(is_unavailable(&answer), "{failure:?}");
    }
}

/// A host refusal on the factual Timeline keeps the admission's answer: a
/// frozen Timeline is the deleted answer, any other refusal a store failure.
#[test]
fn a_host_refusal_on_the_factual_timeline_keeps_the_admission_answer() {
    assert!(matches!(
        commit_host_error(ErasureHostErrorV1::AccessFrozen),
        SimulatedCommitErrorV1::Action(ActionCommandError::Executor(StoreExecutorError::Store(
            pos_core::CoreError::ErasureAccessFrozen
        )))
    ));
    assert!(matches!(
        commit_host_error(ErasureHostErrorV1::AdapterFailure),
        SimulatedCommitErrorV1::Action(ActionCommandError::Executor(StoreExecutorError::Store(_)))
    ));
}

/// Whether `error` is the unavailable action path.
fn is_unavailable(error: &ActionCommandError) -> bool {
    matches!(
        error,
        ActionCommandError::Admission(HumanActionAdmissionErrorV1::HostContract(
            PipelineContractErrorV1::Incomplete
        ))
    )
}

/// A host that holds one Timeline.
fn host_with_timeline() -> TestResult<(ErasureExecutionHostV1, TimelineId)> {
    let mut host = host()?;
    let held = host.command_sender()?.create_timeline("held")?.id();
    Ok((host, held))
}

/// An Event the Timeline does not hold, and a Timeline the store does not
/// hold, both leave the commit indeterminate.
#[test]
fn an_unreadable_committed_event_is_unavailable() -> TestResult {
    let (mut host, held) = host_with_timeline()?;
    let mut sender = host.command_sender()?;
    let unknown = TimelineId::new();
    for timeline in [held, unknown] {
        let read = crate::executor::committed_event(&mut sender, timeline, EventId::new());
        assert!(read.err().is_some_and(|error| is_unavailable(&error)));
    }
    Ok(())
}

#[test]
fn a_fenced_read_refusal_keeps_its_kind_in_the_commit_error() {
    let refusal = FencedReadErrorV1::Authority(pos_core::ConsentAuthorityErrorV1::Busy);
    assert!(matches!(
        commit_read_error(refusal),
        SimulatedCommitErrorV1::Action(ActionCommandError::Executor(StoreExecutorError::Store(
            pos_core::CoreError::ConsentAuthority(pos_core::ConsentAuthorityErrorV1::Busy)
        )))
    ));
}
