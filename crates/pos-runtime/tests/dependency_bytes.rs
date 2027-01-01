//! Throwaway measurement of the SQLite bytes one factual Tick takes. Never
//! merged.
//!
//! Every Tick goes through `PluginRegistry::admit_scheduled_pass` on a
//! file-backed `SqliteStore`. Each resident is one Driver that hears `f`
//! residents and stages `3q + 1` drafts, with the direct inputs that give it
//! `2 + 3q` nodes and `3 + f + 5q + q/2` edges a Tick.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pos_core::{
    pipeline_authority_revision_v1, pipeline_delegation_revision_v1, pipeline_erasure_revision_v1,
    AppendDedupKey, AppendDedupScope, AppendIdentity, AuthorityGranteeV1,
    AuthorityPersistenceHostV1, AuthorityPersistencePortV1, AuthorityRegistrySnapshotV1,
    AuthorityRoleV1, CanonicalBytes, Capability, CapabilityGrantDraftV1, CapabilityGrantV1,
    CapabilityScopeDraftV1, CapabilityScopeV1, DelegateClassV1, EntityId, ErasureContainmentGateV1,
    EventDraft, EventStore, Hash, Kind, PersistedAuthorityV1, PipelineAdmissionFencePublisherV1,
    PipelineAdmissionFenceV1, PipelineAttemptIdV1, PipelineEvidenceRefV1,
    PipelineSecurityRevisionsDraftV1, PipelineSecurityRevisionsV1, Plugin, PluginId,
    PrincipalRefV1, Seq, SeqRange, TimelineId, TimelineMeta, DELEGATE_ACTION_V1,
};
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView, PluginRegistry, RuntimeError,
    ScheduledPassAdmissionV1, StepOutput,
};
use pos_store::sqlite::SqliteStore;
use rusqlite::Connection;
use ulid::Ulid;

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("unexpected error: {error:?}"))
}

const fn hash(value: u8) -> Hash {
    Hash::from_bytes([value; 32])
}

const GRANT: Hash = hash(1);

fn entity(value: u128) -> EntityId {
    EntityId::from_ulid(Ulid::from(value))
}

fn principal(value: u8) -> PrincipalRefV1 {
    ok(PrincipalRefV1::try_new([value; 16], "local.test"))
}

fn authority_timeline() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(30_u128))
}

fn root_grant() -> CapabilityGrantV1 {
    ok(CapabilityGrantV1::try_from_draft(CapabilityGrantDraftV1 {
        grant_id: GRANT,
        grantor: principal(1),
        grantee: AuthorityGranteeV1::Principal(principal(2)),
        trust_domain: "local.test".to_owned(),
        scope: ok(CapabilityScopeV1::try_from_draft(CapabilityScopeDraftV1 {
            resources: vec!["world".to_owned()],
            actions: vec!["act".to_owned(), DELEGATE_ACTION_V1.to_owned()],
            purposes: vec!["simulation".to_owned()],
            audiences: vec!["local-host".to_owned()],
            actor_entity_ids: vec![entity(10)],
            subject_ids: vec![entity(50)],
            participant_ids: vec![entity(20)],
            plugin_id: None,
            principal_roles: vec![AuthorityRoleV1::Actor],
            max_uses: 1 << 40,
            budget: 1 << 40,
            environment_constraints: vec!["local-only".to_owned()],
        })),
        valid_from_position: Seq::from_u64(1),
        valid_until_position: Seq::from_u64(1 << 40),
        parent_grant_id: None,
        delegation_depth: 0,
        max_delegation_depth: 2,
        permitted_delegate_classes: vec![DelegateClassV1::Principal],
        consent_references: vec![hash(8)],
        policy_revision: hash(9),
        issuance_timeline: authority_timeline(),
        issuance_seq: Seq::from_u64(1),
        revocation_epoch: 0,
        revocation_fence: None,
        authority_registry_digest: hash(7),
    }))
}

fn authority_host() -> AuthorityPersistenceHostV1 {
    AuthorityPersistenceHostV1::new(&ok(AuthorityRegistrySnapshotV1::try_new(
        &pos_core::AuthorityTrustRootSealV1::for_composition_root(),
        hash(7),
        vec![hash(200)],
        vec![ok(root_grant().binding_digest())],
        vec![],
    )))
}

fn revisions(authority: &PersistedAuthorityV1, erasure: Hash) -> PipelineSecurityRevisionsV1 {
    ok(PipelineSecurityRevisionsV1::try_from_draft(
        PipelineSecurityRevisionsDraftV1 {
            authority: pipeline_authority_revision_v1(authority),
            consent: hash(11),
            capability: hash(12),
            delegation: pipeline_delegation_revision_v1(authority),
            policy: hash(14),
            execution_profile: hash(15),
            erasure,
        },
    ))
}

/// The case: residents, request cap, heard residents, and whether the
/// Timeline is owned by a person (rows sealed under that person's key).
#[derive(Clone, Copy)]
struct Case {
    residents: usize,
    q: usize,
    f: usize,
    owned: bool,
}

struct Resident {
    name: &'static str,
    entity: EntityId,
    speech: &'static str,
    state: &'static str,
    work: &'static str,
    heard: Vec<Kind>,
    q: usize,
    tick: u64,
}

impl Driver for Resident {
    fn name(&self) -> &'static str {
        self.name
    }

    fn tick_interval(&self) -> Duration {
        Duration::from_nanos(10)
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.heard
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }

    fn step(
        &mut self,
        _: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        self.tick += 1;
        let heard: Vec<Seq> = observations
            .events()
            .iter()
            .map(|event| event.seq)
            .collect();
        let input = |index: usize| {
            heard
                .get(index % heard.len().max(1))
                .map(|seq| DirectInputRefV1::CommittedEvent { seq: *seq })
        };
        let mut outputs = Vec::new();
        for ordinal in 0..=3 * self.q {
            // 0: speech; 1: resident state; the rest: request outputs.
            let (kind, direct_inputs) = match ordinal {
                0 => (self.speech, input(0).into_iter().collect()),
                1 => (
                    self.state,
                    (0..self.q / 2).filter_map(|k| input(k + 1)).collect(),
                ),
                other if other <= 2 * self.q => (self.work, input(other).into_iter().collect()),
                _ => (self.work, Vec::new()),
            };
            let mut payload = [b'x'; 64];
            payload[..8].copy_from_slice(&self.tick.to_be_bytes());
            payload[8..24].copy_from_slice(&self.entity.inner().to_bytes());
            payload[24..32].copy_from_slice(&(ordinal as u64).to_be_bytes());
            outputs.push(DeclaredOutputV1 {
                draft: EventDraft::new(
                    self.entity,
                    Kind::new(kind),
                    CanonicalBytes::from_vec(payload.to_vec()),
                ),
                direct_inputs,
            });
        }
        Ok(StepOutput {
            step_inputs: Vec::new(),
            outputs,
        })
    }

    fn commit_step(&mut self) {}

    fn abort_step(&mut self) {}
}

struct ResidentPlugin {
    id: PluginId,
    name: &'static str,
    owned: Vec<Kind>,
}

impl Plugin for ResidentPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: self.owned.clone(),
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

fn register(registry: &mut PluginRegistry, case: Case) {
    for index in 0..case.residents {
        let name = leak(format!("resident{index:03}"));
        let speech = leak(format!("town.r{index:03}.speech"));
        let state = leak(format!("town.r{index:03}.state"));
        let work = leak(format!("town.r{index:03}.work"));
        let heard = (0..case.f)
            .map(|step| {
                let other = (index + step) % case.residents;
                Kind::new(format!("town.r{other:03}.speech"))
            })
            .collect();
        let plugin = ResidentPlugin {
            id: PluginId::new(),
            name,
            owned: vec![Kind::new(speech), Kind::new(state), Kind::new(work)],
        };
        let driver = Resident {
            name,
            entity: entity(1_000 + index as u128),
            speech,
            state,
            work,
            heard,
            q: case.q,
            tick: 0,
        };
        ok(registry.register_generated(&plugin, None, Some(Box::new(driver))));
    }
    ok(registry.compose_non_participant_drivers());
}

type Tables = Vec<(String, i64, i64, i64)>;

/// `(name, page bytes, payload bytes, pages)` of every table and index.
fn dbstat(conn: &Connection) -> Tables {
    let mut statement = ok(conn.prepare(
        "SELECT name, SUM(pgsize), SUM(payload), COUNT(*) FROM dbstat
         GROUP BY name ORDER BY 2 DESC",
    ));
    let rows = ok(statement.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    }));
    rows.map(ok).collect()
}

fn number(conn: &Connection, sql: &str) -> i64 {
    ok(conn.query_row(sql, [], |row| row.get(0)))
}

fn print_tables(label: &str, kind: &str, tables: &Tables) {
    for (name, bytes, payload, pages) in tables {
        println!("M|{label}|{kind}|{name}|{bytes}|{payload}|{pages}");
    }
}

/// Copy the database and its WAL while the store is idle, checkpoint the copy,
/// then report the file and every table and index.
///
/// The live file is never checkpointed by another connection: the store takes
/// that for an outside writer and refuses the next Tick.
fn sample(label: &str, path: &Path, tick: u64) {
    let copy_directory = ok(tempfile::tempdir());
    let copy = copy_directory.path().join("town.db");
    ok(std::fs::copy(path, &copy));
    let wal_bytes = ok(std::fs::copy(
        path.with_extension("db-wal"),
        copy.with_extension("db-wal"),
    ));
    let conn = ok(Connection::open(&copy));
    let (busy, log, moved): (i64, i64, i64) = ok(conn.query_row(
        "PRAGMA wal_checkpoint(TRUNCATE)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ));
    assert_eq!(busy, 0, "checkpoint was blocked");
    let file = ok(std::fs::metadata(&copy)).len();
    let free = number(&conn, "PRAGMA freelist_count");
    let page = number(&conn, "PRAGMA page_size");
    println!("M|{label}|SAMPLE|{tick}|file={file}|live_wal={wal_bytes}|free_pages={free}|page={page}|checkpoint={busy}/{log}/{moved}");
    for (name, bytes, _, _) in dbstat(&conn) {
        println!("M|{label}|S|{tick}|{name}|{bytes}");
    }
}

fn totals(label: &str, side: &Connection) {
    let (ticks, nodes, edges, inputs): (i64, f64, f64, f64) = ok(side.query_row(
        "SELECT COUNT(*), AVG(node_count), AVG(edge_count), AVG(input_count)
         FROM counterfactual_dependency_records WHERE record_tick > 3",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ));
    println!(
        "M|{label}|PERTICK|ticks={ticks}|nodes={nodes:.2}|edges={edges:.2}|inputs={inputs:.2}"
    );
    for (what, sql) in [
        (
            "node_sealed_bytes",
            "SELECT SUM(LENGTH(sealed)) FROM counterfactual_dependency_nodes",
        ),
        (
            "node_owner_bytes",
            "SELECT SUM(LENGTH(owner_id)) FROM counterfactual_dependency_nodes",
        ),
        (
            "node_digest_bytes",
            "SELECT SUM(LENGTH(artifact_digest)) FROM counterfactual_dependency_nodes",
        ),
        (
            "node_edges",
            "SELECT SUM(edge_count) FROM counterfactual_dependency_nodes",
        ),
        (
            "node_rows",
            "SELECT COUNT(*) FROM counterfactual_dependency_nodes",
        ),
        (
            "edge_block_rows",
            "SELECT COUNT(*) FROM counterfactual_dependency_edge_blocks",
        ),
        (
            "edge_block_bytes",
            "SELECT SUM(LENGTH(sealed)) FROM counterfactual_dependency_edge_blocks",
        ),
        (
            "record_rows",
            "SELECT COUNT(*) FROM counterfactual_dependency_records",
        ),
        (
            "edge_rows_recorded",
            "SELECT SUM(edge_count) FROM counterfactual_dependency_records",
        ),
        (
            "inputs_recorded",
            "SELECT SUM(input_count) FROM counterfactual_dependency_records",
        ),
        (
            "event_node_rows",
            "SELECT COUNT(*) FROM counterfactual_dependency_event_nodes",
        ),
        (
            "frontiers",
            "SELECT COUNT(*) FROM counterfactual_dependency_segment_frontiers",
        ),
        (
            "seal_edge_count",
            "SELECT COALESCE(SUM(edge_count), 0) FROM counterfactual_dependency_segment_seals",
        ),
        (
            "seal_node_count",
            "SELECT COALESCE(SUM(node_count), 0) FROM counterfactual_dependency_segment_seals",
        ),
        (
            "seal_last_tick",
            "SELECT COALESCE(MAX(last_tick), 0) FROM counterfactual_dependency_segment_seals",
        ),
        (
            "salted_records",
            "SELECT COUNT(salt) FROM counterfactual_dependency_records",
        ),
    ] {
        println!("M|{label}|TOTAL|{what}|{}", number(side, sql));
    }
}

/// Remove what compaction would remove from a vacuumed copy, as if every
/// segment were sealed, and report both vacuumed files.
fn compaction(label: &str, directory: &Path, side: &Connection) {
    let full = directory.join("full.db");
    let compact = directory.join("compact.db");
    ok(side.execute("VACUUM INTO ?1", [full.to_str()]));
    {
        let conn = ok(Connection::open(&full));
        print_tables(label, "VACFULL", &dbstat(&conn));
    }
    println!(
        "M|{label}|FILE|vacuum_full|{}",
        ok(std::fs::metadata(&full)).len()
    );
    ok(std::fs::rename(&full, &compact));
    let conn = ok(Connection::open(&compact));
    let triggers: Vec<String> = {
        let mut statement =
            ok(conn.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'"));
        let rows = ok(statement.query_map([], |row| row.get(0)));
        rows.map(ok).collect()
    };
    for trigger in triggers {
        ok(conn.execute_batch(&format!("DROP TRIGGER {trigger};")));
    }
    ok(conn.execute_batch(
        "DELETE FROM counterfactual_dependency_edge_blocks;
         DELETE FROM counterfactual_dependency_records;
         UPDATE counterfactual_dependency_nodes
            SET sealed = zeroblob(MAX(0, LENGTH(sealed) - 32 * edge_count));
         VACUUM;",
    ));
    print_tables(label, "VACCOMPACT", &dbstat(&conn));
    println!(
        "M|{label}|FILE|vacuum_compact|{}",
        ok(std::fs::metadata(&compact)).len()
    );
}

#[test]
#[ignore = "measurement"]
fn measure_1792() {
    let label = std::env::var("M_CASE").unwrap_or_else(|_| "20:2:20:1".to_owned());
    let parts: Vec<usize> = label.split(':').map(|part| ok(part.parse())).collect();
    let case = Case {
        residents: parts[0],
        q: parts[1],
        f: parts[2],
        owned: parts[3] == 1,
    };
    let directory = ok(tempfile::tempdir());
    let path = directory.path().join("town.db");
    let mut store = ok(SqliteStore::open(ok(path.to_str().ok_or("path"))));

    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    ok(store.bind_erasure_gate(Arc::clone(&gate)));
    let meta = if case.owned {
        TimelineMeta::root_owned("town", entity(20))
    } else {
        TimelineMeta::root("town")
    };
    let timeline = ok(store.create_timeline_with_meta(meta.clone())).id();
    assert_eq!(timeline, meta.id);
    let authority = authority_host();
    ok(store.bind_authority_persistence(authority.persistence_binding()));
    let root = root_grant();
    ok(store.issue_capability_grant(ok(authority.authorize_grant(&root)), &root));
    let current = revisions(
        &ok(store.load_authority(GRANT)),
        pipeline_erasure_revision_v1(gate.inventory_generation().ok()),
    );
    ok(store.set_pipeline_admission_fence(
        timeline,
        ok(PipelineAdmissionFenceV1::try_new(
            GRANT,
            current,
            None,
            1 << 40,
        )),
    ));

    let mut registry = PluginRegistry::new().with_erasure_gate(gate.clone());
    register(&mut registry, case);

    let side = ok(Connection::open(&path));
    let mode: String = ok(side.query_row("PRAGMA journal_mode", [], |row| row.get(0)));
    println!(
        "M|{label}|CONFIG|journal_mode={mode}|sqlite={}",
        rusqlite::version()
    );

    let interval = if case.residents > 50 { 50 } else { 250 };
    let ancestry = vec![meta];
    let most: u64 = std::env::var("M_MAX_TICKS").map_or(9_000, |text| ok(text.parse()));
    let started = Instant::now();
    let mut read_from = 1_u64;
    let mut stop_at = u64::MAX;
    let mut tick = 0_u64;
    while tick < stop_at.min(most) {
        tick += 1;
        let head = ok(store.logical_head(timeline));
        let recent = ok(store.read(
            timeline,
            SeqRange {
                from: Seq::from_u64(read_from),
                to: None,
            },
        ));
        read_from = head.as_u64() + 1;
        ok(registry.step_all_anchored_with_events(timeline, &ancestry, head, &recent));
        let mut attempt = [0_u8; 16];
        attempt[..8].copy_from_slice(&tick.to_be_bytes());
        let mut key = [61_u8; 32];
        key[..8].copy_from_slice(&tick.to_be_bytes());
        let admission = ScheduledPassAdmissionV1 {
            attempt_id: ok(PipelineAttemptIdV1::try_new(attempt)),
            idempotency: AppendIdentity::new(
                AppendDedupKey::from_keyed_hash(key),
                AppendDedupScope::from_keyed_hash([62; 32]),
            ),
            provider_validation: ok(PipelineEvidenceRefV1::try_new(hash(60))),
            security_revisions: current,
            authority_grant: GRANT,
            commit_head: head,
            commit_now_secs: 1,
        };
        match registry.admit_scheduled_pass(&mut store, &admission) {
            Ok(Some(_)) => {}
            other => {
                println!("M|{label}|REFUSED|tick={tick}|{other:?}");
                return;
            }
        }
        if stop_at == u64::MAX
            && number(
                &side,
                "SELECT COUNT(*) FROM counterfactual_dependency_segment_frontiers",
            ) > 0
        {
            // Run on past the boundary for a tenth of a segment.
            stop_at = tick + (tick / 10).max(40);
            println!(
                "M|{label}|ROLLOVER|tick={tick}|seconds={}",
                started.elapsed().as_secs()
            );
            sample(&label, &path, tick);
        } else if tick == 20 || tick % interval == 0 || tick == stop_at {
            sample(&label, &path, tick);
            println!(
                "M|{label}|ELAPSED|tick={tick}|seconds={}",
                started.elapsed().as_secs()
            );
        }
    }
    sample(&label, &path, tick);
    totals(&label, &side);
    drop(store);
    compaction(&label, directory.path(), &side);
}
