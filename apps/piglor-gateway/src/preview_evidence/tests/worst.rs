//! The evidence of a long society Fork, over the served route.
//!
//! The Gateway runs the first Tick. The later Ticks are written into the store
//! as the areas would have recorded them, because running them would take far
//! longer than the read. With `PIGLOROS_MEASURE_EVIDENCE` set, the Fork is the
//! largest one, 1,280 Ticks under 1,024 assignments to area A, and the read
//! keeps its served budget and prints how long it took. Otherwise the Fork is
//! only long enough to pass 1,024 Events, node rows and reactions, where a
//! chunk and a page end, and the budget, which a release build meets or
//! misses, is lifted.

use std::{
    io::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use pos_core::{
    counterfactual_dependency::encode_row_values_v1, factual_artifact_digest,
    factual_event_schema_id, factual_output_content_digest, store::EventStore, CanonicalBytes,
    CounterfactualDependencyReadPortV1, DependencyPageRequestV1, DependencyReadScopeV1, EntityId,
    ErasureContainmentGateV1, EventDraft, FactualNodeKeyV1, ForkGenerationV1, Hash, Kind,
    PersonColumnV1, PersonKeyColumnV1, PersonTickRefV1, PersonTickRowRefV1, PersonTickTableV1,
    TimelineId, FACTUAL_STEP_SCHEMA_ID_V1, MAX_DEPENDENCY_PAGE_ROWS_V1,
};
use pos_plugin_society::SocietyArea;
use pos_store::{
    person_seal::{PersonSealerV1, PersonStoreKeyV1},
    person_seal_test_support::initial_person_keys,
    sqlite::SqliteStore,
};
use rusqlite::{Connection, Transaction};
use serde_json::json;

use super::lab::{app_of, fork_timeline, lab, list, on_host, reactions, LabV1, PlanV1, TestResult};
use crate::{decision_preview::tests::send, Gateway};

/// The size of the Fork one run reads.
#[derive(Clone, Copy)]
struct SizeV1 {
    ticks: u64,
    /// The assignments to area A.
    assignments: u16,
}

/// The largest Fork, which is measured.
const LARGEST: SizeV1 = SizeV1 {
    ticks: 1_280,
    assignments: 1_024,
};
/// Three reactions a Tick: 1,029 of them.
const PAST_ONE_PAGE: SizeV1 = SizeV1 {
    ticks: 343,
    assignments: 1,
};
/// Set to read the largest Fork within the served budget and print how long it
/// took.
const MEASURE: &str = "PIGLOROS_MEASURE_EVIDENCE";

/// The columns every later node row copies from the first Tick's outputs.
struct Template {
    generation: i64,
    class: i64,
    origin: i64,
    provenance: Vec<u8>,
}

/// One area as the written Ticks name it: its owner, its last step node and
/// every output node so far.
#[derive(Default)]
struct Area {
    owner: String,
    step: Vec<u8>,
    outputs: Vec<Vec<u8>>,
}

/// The nodes the first Tick of `fork` recorded.
struct Chain {
    fork: TimelineId,
    template: Template,
    areas: [Area; 3],
    /// The nodes of the assignments, which area A names in every Tick.
    roots: Vec<Vec<u8>>,
}

/// The first Tick of `fork` as the store at `path` recorded it. Area A's first
/// output names every assignment and its own step. The rows are sealed, so
/// their values are read through the store.
fn first_tick(path: &str, store: &Connection, fork: TimelineId, size: SizeV1) -> TestResult<Chain> {
    // The columns that are in clear, from the last output of the first Tick.
    let (generation, class, origin): (i64, i64, i64) = store.query_row(
        "SELECT generation, class, origin FROM counterfactual_dependency_nodes
         WHERE timeline_id = ?1 AND tick = 1 AND scheduler_position > 0 AND output_ordinal > 0
         ORDER BY scheduler_position DESC, output_ordinal DESC LIMIT 1",
        [fork.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let mut reader = SqliteStore::open(path)?;
    reader.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let scope = DependencyReadScopeV1::ForkGeneration(ForkGenerationV1 {
        fork,
        generation: u64::try_from(generation)?,
    });
    let mut template = None;
    let mut areas = <[Area; 3]>::default();
    let mut roots = Vec::new();
    let mut after = None;
    loop {
        let request = DependencyPageRequestV1::try_new(scope, after, MAX_DEPENDENCY_PAGE_ROWS_V1)?;
        let page = reader.read_dependency_nodes(&request)?;
        for node in page.items() {
            let coordinate = node.coordinate();
            if coordinate.tick() != 1 || coordinate.scheduler_position() == 0 {
                continue;
            }
            let index = usize::try_from(coordinate.scheduler_position() - 1)?;
            let area = areas.get_mut(index).ok_or("a fourth area")?;
            coordinate.owner_id().clone_into(&mut area.owner);
            let digest = coordinate.artifact_digest().as_bytes().to_vec();
            if coordinate.output_ordinal() == 0 {
                area.step = digest;
                continue;
            }
            area.outputs.push(digest);
            if index == 0 {
                roots = node
                    .input_digests()
                    .iter()
                    .map(|input| input.as_bytes().to_vec())
                    .collect();
            }
            template = Some(Template {
                generation,
                class,
                origin,
                provenance: node.provenance_digest().as_bytes().to_vec(),
            });
        }
        after = page.next().cloned();
        if after.is_none() {
            break;
        }
    }
    roots.retain(|root| *root != areas[0].step);
    assert_eq!(roots.len(), usize::from(size.assignments));
    Ok(Chain {
        fork,
        template: template.ok_or("the first Tick recorded no output")?,
        areas,
        roots,
    })
}

/// The Events of one later Tick: one signal per area and the checkpoint.
fn tick_drafts(society: EntityId, tick: u64) -> [EventDraft; 4] {
    let draft = |kind: &str| {
        EventDraft::new(
            society,
            Kind::new(kind),
            CanonicalBytes::from_vec(tick.to_be_bytes().to_vec()),
        )
    };
    [
        draft(SocietyArea::A.event_type()),
        draft(SocietyArea::B.event_type()),
        draft(SocietyArea::C.event_type()),
        draft("counterfactual.checkpoint"),
    ]
}

/// One node row of a later Tick, before it is sealed.
struct NodeRow {
    position: usize,
    ordinal: u32,
    schema_id: u32,
    digest: Hash,
    inputs: Vec<Vec<u8>>,
}

/// The step and output nodes of the area at `index` in `tick`: A names every
/// assignment, B and C every earlier output of their neighbour.
fn area_rows(chain: &mut Chain, tick: u64, index: usize, draft: &EventDraft) -> [NodeRow; 2] {
    let position = index + 1;
    let fork = chain.fork;
    let owner = chain.areas[index].owner.clone();
    let node = |ordinal, schema_id| {
        let key = FactualNodeKeyV1 {
            tick,
            scheduler_position: u32::try_from(position).unwrap_or(u32::MAX),
            owner: &owner,
            output_ordinal: ordinal,
            schema_id,
        };
        factual_artifact_digest(fork, key, factual_output_content_digest(draft))
    };
    let step = node(0, FACTUAL_STEP_SCHEMA_ID_V1);
    let schema_id = factual_event_schema_id(draft.event_type.as_str());
    let output = node(1, schema_id);
    let mut inputs = index.checked_sub(1).map_or_else(
        || chain.roots.clone(),
        |from| chain.areas[from].outputs.clone(),
    );
    inputs.push(step.as_bytes().to_vec());
    let previous = vec![chain.areas[index].step.clone()];
    let area = &mut chain.areas[index];
    area.step = step.as_bytes().to_vec();
    area.outputs.push(output.as_bytes().to_vec());
    let row = |ordinal, schema_id, digest, inputs| NodeRow {
        position,
        ordinal,
        schema_id,
        digest,
        inputs,
    };
    [
        row(0, FACTUAL_STEP_SCHEMA_ID_V1, step, previous),
        row(1, schema_id, output, inputs),
    ]
}

/// Write the record of `tick` and its node `rows`, sealed under `key` as the
/// store seals them, so that the read pays for opening them.
fn insert_tick(
    write: &Transaction<'_>,
    chain: &Chain,
    key: &PersonStoreKeyV1,
    tick: u64,
    mut rows: Vec<NodeRow>,
) -> TestResult {
    // A table's rows are sealed in the record's order.
    rows.sort_unstable_by_key(|row| (row.position, row.ordinal));
    let template = &chain.template;
    let fork = chain.fork.to_string();
    let mut sealer = key.seal_tick(&PersonTickRefV1 {
        timeline: chain.fork,
        generation: u64::try_from(template.generation)?,
        tick,
    })?;
    let stored_tick = i64::try_from(tick)?;
    // The record row counts nothing against the capacity these Ticks are
    // written past, and names the key of the first Tick's.
    let recorded = write.execute(
        "INSERT INTO counterfactual_dependency_records
         (timeline_id, generation, record_tick, node_count, edge_count, input_count,
          salt, key_person, key_epoch)
         SELECT timeline_id, generation, ?3, 0, 0, 0, ?4, key_person, key_epoch
         FROM counterfactual_dependency_records
         WHERE timeline_id = ?1 AND generation = ?2 AND record_tick = 1",
        rusqlite::params![
            fork,
            template.generation,
            stored_tick,
            sealer.salt().map(|salt| salt.as_slice().to_vec())
        ],
    )?;
    assert_eq!(recorded, 1);
    let mut insert = write.prepare_cached(
        "INSERT INTO counterfactual_dependency_nodes
         (timeline_id, generation, tick, scheduler_position, owner_id, output_ordinal,
          schema_id, artifact_digest, class, origin, sealed, record_tick, record_position,
          first_edge, edge_count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, 0)",
    )?;
    for (place, mut row) in (0_u64..).zip(rows) {
        row.inputs.sort_unstable();
        let owner = chain.areas[row.position - 1].owner.as_str();
        let position = i64::try_from(row.position)?;
        let ordinal = i64::from(row.ordinal);
        let row_key = [
            PersonKeyColumnV1::Text(&fork),
            PersonKeyColumnV1::Integer(template.generation),
            PersonKeyColumnV1::Integer(stored_tick),
            PersonKeyColumnV1::Integer(position),
            PersonKeyColumnV1::Text(owner),
            PersonKeyColumnV1::Integer(ordinal),
        ];
        let record_bytes = sealer.seal(
            &PersonTickRowRefV1 {
                table: PersonTickTableV1::Nodes,
                row_key: &row_key,
                position: place,
            },
            &encode_row_values_v1(&[&row.inputs.concat(), &template.provenance]),
        )?;
        let column = PersonColumnV1::Node(chain.fork);
        insert.execute(rusqlite::params![
            fork,
            template.generation,
            stored_tick,
            position,
            owner,
            ordinal,
            i64::from(row.schema_id),
            key.seal_column(column, row.digest.as_bytes())?,
            template.class,
            template.origin,
            record_bytes,
            stored_tick,
            i64::try_from(place)?,
        ])?;
    }
    Ok(())
}

/// Record Ticks 2 to the last of `size` of `fork` in the lab's store.
async fn extend(lab: &LabV1, fork: TimelineId, size: SizeV1) -> TestResult {
    let drafts: Vec<EventDraft> = (2..=size.ticks)
        .flat_map(|tick| tick_drafts(lab.society, tick))
        .collect();
    let events = drafts.clone();
    on_host(&lab.gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| commands.append(fork, &events))
            .map(drop)
            .map_err(|error| format!("{error:?}"))
    })
    .await?;

    let path = lab.path()?;
    let mut store = Connection::open(&path)?;
    let mut chain = first_tick(&path, &store, fork, size)?;
    let write = store.transaction()?;
    let key = PersonSealerV1::new(initial_person_keys()).sqlite_timeline_key(&write, fork)?;
    for (tick, drafts) in (2..=size.ticks).zip(drafts.chunks_exact(4)) {
        // C first, so B's outputs are still those of earlier Ticks, and
        // likewise B before A.
        let rows = [2, 1, 0]
            .into_iter()
            .flat_map(|index| area_rows(&mut chain, tick, index, &drafts[index]))
            .collect();
        insert_tick(&write, &chain, &key, tick, rows)?;
    }
    write.commit()?;
    Ok(())
}

/// The evidence path of a lab whose first Fork is of `size`, and a Gateway
/// opened on its store.
async fn long_fork(size: SizeV1) -> TestResult<(String, (tempfile::TempDir, Gateway))> {
    let lab = lab(PlanV1 {
        horizon: 1,
        assignments: size.assignments,
        ..PlanV1::default()
    })
    .await?;
    let fork = fork_timeline(&lab, 0)?;
    extend(&lab, fork, size).await?;
    let uri = lab.uri();
    Ok((uri, lab.reopened().await?))
}

#[tokio::test]
async fn a_long_fork_is_read_over_the_route() -> TestResult {
    let measuring = std::env::var_os(MEASURE).is_some();
    let size = if measuring { LARGEST } else { PAST_ONE_PAGE };
    let (uri, (_directory, mut gateway)) = long_fork(size).await?;
    if !measuring {
        gateway.counterfactual.evidence.budget = Duration::from_mins(2);
    }
    let app = app_of(gateway);

    let started = Instant::now();
    let (status, answer) = send(&app, "GET", &uri, None, None).await?;
    let elapsed = started.elapsed();
    if measuring {
        writeln!(
            std::io::stderr(),
            "evidence of the largest Fork over the route: {elapsed:?}, within a budget of 5 s"
        )?;
    }

    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["claims"]["replay_claim"], "exact");
    assert_eq!(answer["availability"]["withheld"], json!([]));
    assert!(answer["next_cursor"].is_string());
    // The largest Fork's page ends at its bytes, the shorter one's at 1,024.
    if !measuring {
        assert_eq!(list(&answer["reactions"]).len(), 1_024);
    }
    let first = &list(&answer["reactions"])[0];
    assert_eq!(first["tick"], 1);
    assert_eq!(first["inputs_total"], size.assignments);
    let listed = usize::from(size.assignments).min(16);
    assert_eq!(list(&first["inputs"]).len(), listed);
    let knowledge = list(&answer["knowledge"]);
    assert_eq!(knowledge[0]["changes_total"], size.assignments);
    let all = reactions(&app, &uri).await?;
    // The long Fork's, and those of the other Fork's one Tick.
    assert_eq!(u64::try_from(all.len())?, 3 * size.ticks + 3);
    Ok(())
}
