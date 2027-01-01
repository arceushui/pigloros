//! Throwaway measurement of what one factual Tick costs as history grows.
//! Never merged.
//!
//! Every Tick goes through `PluginRegistry::admit_scheduled_pass` on a
//! file-backed `SqliteStore`. Each resident is one Driver that hears `f`
//! residents and stages `3q + 1` drafts, with the direct inputs that give it
//! `2 + 3q` nodes and `3 + f + 5q + q/2` edges a Tick.

use std::collections::HashMap;
use std::process::{Child, Command, Stdio};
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
use pos_store::diag_trace::{self, Stat};
use pos_store::sqlite::SqliteStore;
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

const PHASES: [&str; 4] = ["head", "read", "step", "admit"];

#[derive(Default)]
struct Window {
    ticks: u64,
    wall: [f64; 4],
    sql: [f64; 4],
    statements: HashMap<(usize, String), Stat>,
}

impl Window {
    fn add(&mut self, phase: usize, wall: Duration) {
        self.wall[phase] += wall.as_secs_f64() * 1e3;
        for (sql, stat) in diag_trace::take() {
            self.sql[phase] += stat.nanos as f64 / 1e6;
            let total = self.statements.entry((phase, sql)).or_default();
            total.runs += stat.runs;
            total.nanos += stat.nanos;
            total.vm_steps += stat.vm_steps;
            total.fullscan_steps += stat.fullscan_steps;
            total.sorts += stat.sorts;
            total.autoindex += stat.autoindex;
        }
    }

    fn print(&self, label: &str, tick: u64, statements: bool) {
        let per = self.ticks.max(1) as f64;
        let phases: Vec<String> = (0..4)
            .map(|phase| {
                format!(
                    "{}={:.2}/{:.2}",
                    PHASES[phase],
                    self.wall[phase] / per,
                    self.sql[phase] / per
                )
            })
            .collect();
        println!(
            "M|{label}|PHASES|through={tick}|ticks={}|total_ms={:.2}|{}",
            self.ticks,
            self.wall.iter().sum::<f64>() / per,
            phases.join("|")
        );
        if !statements {
            return;
        }
        let mut sorted: Vec<_> = self.statements.iter().collect();
        sorted.sort_by(|a, b| b.1.nanos.cmp(&a.1.nanos));
        for ((phase, sql), stat) in sorted {
            let text = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            let text: String = text.chars().take(260).collect();
            println!(
                "M|{label}|Q|{tick}|{}|ms={:.4}|runs={:.2}|vm={:.0}|scan={:.0}|sort={:.2}|auto={:.2}|{text}",
                PHASES[*phase],
                stat.nanos as f64 / 1e6 / per,
                stat.runs as f64 / per,
                stat.vm_steps as f64 / per,
                stat.fullscan_steps as f64 / per,
                stat.sorts as f64 / per,
                stat.autoindex as f64 / per,
            );
        }
    }
}

fn perf_start(name: &str) -> Option<Child> {
    let child = Command::new("perf")
        .args(["record", "-F", "999", "-g", "-o", name, "-p"])
        .arg(std::process::id().to_string())
        .stdout(Stdio::null())
        .spawn()
        .ok();
    std::thread::sleep(Duration::from_secs(1));
    child
}

fn perf_stop(child: Option<Child>) {
    if let Some(mut child) = child {
        let _ = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status();
        let _ = child.wait();
    }
}

#[test]
#[ignore = "measurement"]
fn measure_1940() {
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

    let ancestry = vec![meta];
    let most: u64 = std::env::var("M_MAX_TICKS").map_or(1_500, |text| ok(text.parse()));
    let perf_dir = std::env::var("M_PERF_DIR").ok();
    let early = (101_u64, 200_u64);
    let late = (most - 99, most);
    let mut read_from = 1_u64;
    let mut block = Window::default();
    let mut chosen = Window::default();
    let mut perf = None;
    let _ = diag_trace::take();
    let started = Instant::now();
    for tick in 1..=most {
        if let Some(dir) = perf_dir.as_deref() {
            if tick == early.0 {
                perf = perf_start(&format!("{dir}/perf-early.data"));
            } else if tick == late.0 {
                perf = perf_start(&format!("{dir}/perf-late.data"));
            }
        }
        let mut window = Window::default();
        let clock = Instant::now();
        let head = ok(store.logical_head(timeline));
        window.add(0, clock.elapsed());
        let clock = Instant::now();
        let recent = ok(store.read(
            timeline,
            SeqRange {
                from: Seq::from_u64(read_from),
                to: None,
            },
        ));
        window.add(1, clock.elapsed());
        read_from = head.as_u64() + 1;
        let clock = Instant::now();
        ok(registry.step_all_anchored_with_events(timeline, &ancestry, head, &recent));
        window.add(2, clock.elapsed());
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
        let clock = Instant::now();
        match registry.admit_scheduled_pass(&mut store, &admission) {
            Ok(Some(_)) => {}
            other => {
                println!("M|{label}|REFUSED|tick={tick}|{other:?}");
                break;
            }
        }
        window.add(3, clock.elapsed());
        for into in [
            Some(&mut block),
            (tick >= early.0 && tick <= early.1 || tick >= late.0).then_some(&mut chosen),
        ]
        .into_iter()
        .flatten()
        {
            into.ticks += 1;
            for phase in 0..4 {
                into.wall[phase] += window.wall[phase];
                into.sql[phase] += window.sql[phase];
            }
            for (key, stat) in &window.statements {
                let total = into.statements.entry(key.clone()).or_default();
                total.runs += stat.runs;
                total.nanos += stat.nanos;
                total.vm_steps += stat.vm_steps;
                total.fullscan_steps += stat.fullscan_steps;
                total.sorts += stat.sorts;
                total.autoindex += stat.autoindex;
            }
        }
        if tick == early.1 || tick == late.1 {
            if perf_dir.is_some() {
                perf_stop(perf.take());
            }
            chosen.print(&label, tick, true);
            chosen = Window::default();
        }
        let every = if most > 2_000 { 250 } else { 100 };
        if tick % every == 0 || tick == 20 {
            block.print(&label, tick, false);
            let size: u64 = ["town.db", "town.db-wal"]
                .iter()
                .filter_map(|name| std::fs::metadata(directory.path().join(name)).ok())
                .map(|meta| meta.len())
                .sum();
            println!(
                "M|{label}|ELAPSED|tick={tick}|seconds={}|bytes={size}|head={}",
                started.elapsed().as_secs(),
                head.as_u64()
            );
            block = Window::default();
        }
    }
}
