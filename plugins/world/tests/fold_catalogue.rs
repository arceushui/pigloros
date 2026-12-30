use std::sync::Arc;

use pos_core::{
    CanonicalBytes, EntityId, ErasureContainmentGateV1, Event, EventId, Hash, Kind, Plugin,
    SchemaVersion, Seq, TimelineId, WallTime,
};
use pos_plugin_world::{WorldObservationV1, WorldPlugin, EVENT_TYPE_OBSERVATION_V1};
use pos_runtime::{ExportReplayReducersV1, HostFoldEntryV1};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn world_reducers() -> Result<ExportReplayReducersV1, Box<dyn std::error::Error>> {
    let entry = HostFoldEntryV1::<WorldPlugin>::world();
    let mut reducers = entry.replay_reducers_v1(&())?;
    reducers
        .projections
        .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
    Ok(reducers)
}

fn observation(body: EntityId) -> Result<Event, Box<dyn std::error::Error>> {
    let payload: CanonicalBytes = WorldObservationV1 {
        body_entity_id: body,
        tick: 7,
        step_index: 0,
        pos_x: 1.5,
        pos_y: 2.0,
        pos_z: 3.0,
        orient_w: 1.0,
        orient_x: 0.0,
        orient_y: 0.0,
        orient_z: 0.0,
        vel_lin_x: 0.0,
        vel_lin_y: 0.0,
        vel_lin_z: 0.0,
        vel_ang_x: 0.0,
        vel_ang_y: 0.0,
        vel_ang_z: 0.0,
        sensor_kind: 0,
        sensor_value: vec![],
    }
    .encode()?;
    Ok(Event {
        id: EventId::new(),
        entity: body,
        event_type: Kind::new(EVENT_TYPE_OBSERVATION_V1),
        payload,
        wall_time: WallTime::from_micros(0),
        seq: Seq::from_u64(1),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    })
}

#[test]
fn the_world_fold_entry_names_the_world_plugin() -> TestResult {
    let reducers = world_reducers()?;
    let version = WorldPlugin::new().version().to_owned();
    let expected = [("world".to_owned(), version)];
    assert_eq!(reducers.plugin_versions, expected.into());
    Ok(())
}

#[test]
fn each_fold_gets_reducers_with_no_state() -> TestResult {
    let timeline = TimelineId::new();
    let body = EntityId::new();
    let mut first = world_reducers()?;
    first
        .projections
        .fold_events(timeline, &[observation(body)?]);
    let folded = first.projections.state_snapshot(timeline)?;
    let position = folded
        .get("world")
        .and_then(|states| states.get(&body))
        .and_then(|state| state.get("pos_x"))
        .and_then(serde_json::Value::as_f64);
    assert_eq!(position, Some(1.5));

    let fresh = world_reducers()?.projections.state_snapshot(timeline)?;
    assert_eq!(
        fresh.get("world").map(|states| states.get(&body).is_none()),
        Some(true)
    );
    Ok(())
}
