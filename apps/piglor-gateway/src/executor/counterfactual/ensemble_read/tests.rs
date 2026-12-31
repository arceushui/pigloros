use std::time::Duration;

use pos_core::{CanonicalBytes, EventId, Hash, Kind, SchemaVersion, WallTime};

use super::*;
use crate::{
    decision_preview::tests::{served_with, Served},
    projection::tests::{freeze, observation, observation_at, root_holding},
    simulated_action::ReleaseActionCatalogueV1,
};

fn measure(entity: EntityId, field: &str) -> MeasureRequestV1 {
    MeasureRequestV1 {
        state_schema_id: "world.body.v1".to_owned(),
        entity_id: entity.inner(),
        field: field.to_owned(),
    }
}

/// The Event a store would commit for a draft of `entity` at `seq`.
fn event(entity: EntityId, event_type: &str, payload: &[u8], seq: u64) -> Event {
    Event {
        id: EventId::new(),
        entity,
        event_type: Kind::new(event_type),
        payload: CanonicalBytes::from_vec(payload.to_vec()),
        wall_time: WallTime::from_micros(0),
        seq: Seq::from_u64(seq),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    }
}

fn observed_at(body: EntityId, pos_x: f32, seq: u64) -> Event {
    let draft = observation_at(body, seq, pos_x);
    event(
        body,
        draft.event_type.as_str(),
        draft.payload.as_slice(),
        seq,
    )
}

fn checkpoint(seq: u64) -> Event {
    event(
        EntityId::new(),
        COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1,
        &[1],
        seq,
    )
}

const fn ticks(head: u64, single: bool) -> ForkTicksV1 {
    ForkTicksV1 {
        head: Seq::from_u64(head),
        cut: 2,
        first_tick_head: 4,
        single,
    }
}

const fn micro(value_micro: i64, observed_seq: u64, in_horizon: bool) -> MeasureValueV1 {
    MeasureValueV1::Observed {
        value_micro,
        observed_seq,
        observed_in_horizon_tick: in_horizon,
    }
}

const ABSENT: MeasureValueV1 = MeasureValueV1::Unavailable(UnavailableV1::EntityAbsent);

#[test]
fn a_failed_call_repeats_probes_or_stops() {
    use ConsentAuthorityErrorV1::{Busy, LeaseFenced, Quarantined};
    use FaultV1::{Probe, Repeat, Stop};
    for (error, fault) in [
        (StoreExecutorError::Closed, Stop(ReadStopV1::Held)),
        (StoreExecutorError::Unhealthy, Stop(ReadStopV1::Held)),
        (StoreExecutorError::Saturated, Repeat),
        (StoreExecutorError::DeadlineExceeded, Repeat),
        (StoreExecutorError::StaleGeneration, Repeat),
    ] {
        assert_eq!(fault_of(&error), fault);
    }
    for (error, fault) in [
        (CoreError::ErasureAccessFrozen, Stop(ReadStopV1::Erased)),
        (CoreError::ModeBindingStale, Stop(ReadStopV1::Stale)),
        (CoreError::ErasureContainmentUnavailable, Probe),
        (
            CoreError::ConsentAuthority(LeaseFenced),
            Stop(ReadStopV1::Held),
        ),
        (
            CoreError::ConsentAuthority(Quarantined),
            Stop(ReadStopV1::Held),
        ),
        (CoreError::ConsentAuthority(Busy), Repeat),
    ] {
        assert_eq!(fault_of(&StoreExecutorError::Store(error)), fault);
    }
}

#[test]
fn a_receipt_read_stops_on_erasure_and_staleness_and_repeats_the_rest() {
    let cases: [(ForkRanV1<u8, u8>, Result<u8, FaultV1>); 7] = [
        (Ok(Some(Ok(Ok(7)))), Ok(7)),
        (
            Ok(Some(Err(WriteRefusalV1::Erased))),
            Err(FaultV1::Stop(ReadStopV1::Erased)),
        ),
        (
            Ok(Some(Err(WriteRefusalV1::Stale))),
            Err(FaultV1::Stop(ReadStopV1::Stale)),
        ),
        (
            Err(StoreExecutorError::Closed),
            Err(FaultV1::Stop(ReadStopV1::Held)),
        ),
        (Ok(Some(Err(WriteRefusalV1::Refused))), Err(FaultV1::Repeat)),
        (Ok(Some(Ok(Err(1)))), Err(FaultV1::Repeat)),
        (Ok(None), Err(FaultV1::Repeat)),
    ];
    for (ran, answer) in cases {
        assert_eq!(receipt_of(ran), answer);
    }
}

#[tokio::test]
async fn a_frozen_timeline_stops_a_chunk_read() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await;
    let timeline = TimelineId::new();
    let drafts = vec![observation(EntityId::new(), 1)];
    root_holding(&served.gateway, timeline, drafts).await;
    let range = SeqRange {
        from: Seq::from_u64(1),
        to: Some(Seq::from_u64(1)),
    };
    let read = served.gateway.measure_chunk(timeline, range).await;
    assert_eq!(read.map(|events| events.len()), Ok(1));
    freeze(&served.gateway, timeline).await;
    let read = served.gateway.measure_chunk(timeline, range).await;
    assert_eq!(read, Err(ReadStopV1::Erased));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[test]
fn a_chunk_holds_fifty_one_events_and_ends_at_the_head() {
    assert_eq!(chunk_end(1, 100), 51);
    assert_eq!(chunk_end(52, 200), 102);
    assert_eq!(chunk_end(52, 100), 100);
}

#[test]
fn a_fork_has_one_recomputed_tick_when_it_committed_its_first() {
    let first = (11, Seq::from_u64(4));
    let single = ForkTicksV1::of(Seq::from_u64(9), 2, first, Some(11));
    assert!(single.single);
    assert_eq!((single.head.as_u64(), single.cut), (9, 2));
    assert_eq!(single.first_tick_head, 4);
    assert!(!ForkTicksV1::of(Seq::from_u64(9), 2, first, Some(12)).single);
}

#[test]
fn a_value_is_stored_in_millionths_or_as_out_of_range() {
    assert_eq!(measured_value(1.5, 3, 2), micro(1_500_000, 3, true));
    assert_eq!(measured_value(1.5, 2, 2), micro(1_500_000, 2, false));
    assert_eq!(
        measured_value(f32::MAX, 3, 2),
        MeasureValueV1::Unavailable(UnavailableV1::OutOfRange)
    );
}

#[test]
fn a_member_keeps_the_last_observation_of_each_measured_body() {
    let [body, other, unseen] = [EntityId::new(), EntityId::new(), EntityId::new()];
    let measures = [
        measure(body, "pos_x"),
        measure(unseen, "pos_x"),
        measure(body, "no_such_field"),
    ];
    let mut fold = MemberFoldV1::new(&measures, ticks(9, false));
    let first = vec![observed_at(body, 1.0, 1), checkpoint(4)];
    assert_eq!(fold.chunk(first), Ok(()));
    let second = vec![
        checkpoint(6),
        observed_at(body, 2.0, 7),
        observed_at(other, 3.0, 8),
        checkpoint(9),
    ];
    assert_eq!(fold.chunk(second), Ok(()));
    assert_eq!(fold.before_horizon(), 6);
    assert_eq!(fold.values(), [micro(2_000_000, 7, true), ABSENT, ABSENT]);
}

#[test]
fn an_observation_before_the_horizon_tick_says_so() {
    let body = EntityId::new();
    let measures = [measure(body, "pos_x")];
    let mut fold = MemberFoldV1::new(&measures, ticks(8, false));
    let events = vec![observed_at(body, 1.0, 5), checkpoint(6), checkpoint(8)];
    assert_eq!(fold.chunk(events), Ok(()));
    assert_eq!(fold.values(), [micro(1_000_000, 5, false)]);
}

#[test]
fn the_horizon_starts_after_the_last_but_one_tick() {
    let measures = [];
    let mut fold = MemberFoldV1::new(&measures, ticks(9, true));
    assert_eq!(fold.before_horizon(), 2);
    fold.ticks.single = false;
    assert_eq!(fold.before_horizon(), 4);
    // A checkpoint of the first Tick is not after its head.
    assert_eq!(fold.chunk(vec![checkpoint(4), checkpoint(9)]), Ok(()));
    assert_eq!(fold.before_horizon(), 4);
    assert_eq!(fold.values(), []);
}

#[test]
fn a_chunk_out_of_order_is_inconsistent() {
    let measures = [];
    let mut fold = MemberFoldV1::new(&measures, ticks(9, false));
    assert_eq!(fold.chunk(vec![checkpoint(5)]), Ok(()));
    assert_eq!(
        fold.chunk(vec![checkpoint(5)]),
        Err(ReadStopV1::Inconsistent)
    );
}

async fn served(directory: &tempfile::TempDir) -> Served {
    let catalogue = (
        &ReleaseActionCatalogueV1 { registers: false }
            as &dyn crate::simulated_action::InstalledActionCatalogueV1,
        &[][..],
    );
    let Ok(served) = served_with(directory, &[], catalogue).await else {
        std::panic::resume_unwind(Box::new("no Gateway"));
    };
    served
}

#[tokio::test]
async fn a_read_is_repeated_three_times() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await;
    for fault in [FaultV1::Repeat, FaultV1::Probe] {
        let mut repeats = 0;
        for _ in 0..CHUNK_REPEATS {
            assert_eq!(
                served.gateway.repeats_read(fault, &mut repeats).await,
                Ok(())
            );
        }
        assert_eq!(
            served.gateway.repeats_read(fault, &mut repeats).await,
            Err(ReadStopV1::Unread)
        );
    }
    let stop = FaultV1::Stop(ReadStopV1::Stale);
    assert_eq!(
        served.gateway.repeats_read(stop, &mut 0).await,
        Err(ReadStopV1::Stale)
    );
    served.gateway.shutdown().await?;
    assert_eq!(
        served.gateway.repeats_read(FaultV1::Probe, &mut 0).await,
        Err(ReadStopV1::Held)
    );
    drop(served);
    Ok(())
}

#[tokio::test]
async fn the_first_unobserved_measure_is_named() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await;
    let [seen, unseen] = [EntityId::new(), EntityId::new()];
    let timeline = TimelineId::new();
    let drafts = vec![observation(seen, 1), observation(unseen, 2)];
    root_holding(&served.gateway, timeline, drafts).await;
    let budgets = ProjectionBudgetsV1::default();
    let both = [measure(seen, "pos_x"), measure(unseen, "pos_x")];
    let at_both = Seq::from_u64(2);
    let found = served
        .gateway
        .unobserved_measure(&both, timeline, at_both, budgets)
        .await?;
    assert_eq!(found, None);
    let at_first = Seq::from_u64(1);
    let found = served
        .gateway
        .unobserved_measure(&both, timeline, at_first, budgets)
        .await?;
    assert_eq!(found, Some(1));
    let found = served
        .gateway
        .unobserved_measure(&[], TimelineId::new(), at_first, budgets)
        .await?;
    assert_eq!(found, None);
    let no_time = ProjectionBudgetsV1 {
        time: Duration::ZERO,
        ..budgets
    };
    let refused = served
        .gateway
        .unobserved_measure(&both, timeline, at_both, no_time)
        .await;
    assert!(
        matches!(refused, Err(GatewayError::EventReadTimeExceeded { .. })),
        "{refused:?}"
    );
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}

#[tokio::test]
async fn a_member_without_a_fork_is_not_read() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let served = served(&directory).await;
    let result = MemberResultV1 {
        claim_event_id: ulid::Ulid::from(1_u128),
        member: 0,
        state: super::super::records::MemberStateV1::Complete,
        timeline_id: None,
        fork_generation: None,
        committed_through_tick: None,
        suffix_digest: None,
        cfr1_digest: None,
        failure: None,
        fork_provenance: None,
        labels: super::super::records::MemberLabelsV1::RECOMPUTED,
        ensemble: None,
    };
    let read = served.gateway.member_values(&result, &[], 2).await;
    assert_eq!(read, Err(ReadStopV1::Inconsistent));
    served.gateway.shutdown().await?;
    drop(served);
    Ok(())
}
