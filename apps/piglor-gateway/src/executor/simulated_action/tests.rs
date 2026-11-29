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

/// A factual Timeline of `actor` holding `events`: `(event type, entity,
/// payload bytes)` in order.
fn factual_of(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    events: &[(&str, EntityId, usize)],
) -> TestResult<TimelineId> {
    let factual = TimelineId::new();
    let mut commands = host.command_sender()?;
    commands.create_owned_root_with_id(factual, FACTUAL_TIMELINE_NAME, actor)?;
    for (kind, entity, bytes) in events {
        let draft = EventDraft::new(
            *entity,
            Kind::new(*kind),
            CanonicalBytes::from_vec(vec![0; *bytes]),
        );
        commands.append(factual, &[draft])?;
    }
    drop(commands);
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
    for (events, expected) in cases {
        let factual = factual_of(&mut host, actor, events)?;
        let outcome = last(&mut host, factual, actor, Duration::ZERO)?;
        assert_eq!(found_seq(&outcome), expected, "{events:?}");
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
    let LastSimulatedActionV1::Receipt(receipt) = last(&mut host, factual, actor, Duration::ZERO)?
    else {
        return Err("the action is found".into());
    };
    let generation = host.containment_gate().inventory_generation()?;
    assert_eq!(receipt.timeline_id, factual);
    assert_eq!(receipt.seq, Seq::from_u64(1));
    assert_eq!(
        receipt.next_cursor,
        Some(event_cursor(generation, &factual.to_string(), 2))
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
        unfrozen::<()>(Err(ErasureHostErrorV1::AccessFrozen)),
        Ok(None)
    ));
    assert!(matches!(
        unfrozen::<()>(Err(ErasureHostErrorV1::AdapterFailure)),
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
