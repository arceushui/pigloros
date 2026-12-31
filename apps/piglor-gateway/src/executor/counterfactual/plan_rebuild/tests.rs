use std::{
    sync::{Mutex, RwLock},
    time::Instant,
};

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::{ReplayClaimV1, UnknownEdgePolicyV1};
use pos_core::counterfactual_store::test_fixtures::{hash, SeededFactualTickV1};
use pos_core::{
    counterfactual_requests_timeline, CanonicalBytes, DependencyNodeCoordinateV1,
    DependencyNodeRecordV1, EntityId, Event, EventDraft, EventReadBounds, Kind,
    RecordedDependencyClassV1, RecordedNodeOriginV1, SeqRange, TickDependencyRecordV1,
};
use pos_store::{sqlite::SqliteStore, StoreConfig};
use ulid::Ulid;

use super::*;
use crate::executor::counterfactual::{
    commit::{
        commit_request, request_entity,
        sources::{
            tests::{must, open_host, parent, Sources},
            RoomSourcesV1,
        },
        CommitCommandV1, CommitErrorV1, CommitInputsV1, CommitLimitsV1, CommitRequestV1,
        CommitStateV1, CommittedClaimV1, RequesterV1, CONTENT_EVENT_TYPE,
    },
    member_fork::tests::{fork_host, poison},
    quota::{CounterfactualQuotaV1, QuotaLimitsV1},
    records::{
        value_descriptors, ConditionV1, ConsentRefsV1, CounterfactualKindV1, EnsembleForkRequestV1,
        EnsembleRequestV1, ForkRequestV1, ParentCutV1, RoomRevisionRefV1,
    },
    timelines::actor_results_root,
};
use crate::mode_profile::{test_attach_host, test_binding, GatewayModeProfileIdV1};

const PRINCIPAL: [u8; 16] = [0x51; 16];
const PRINCIPAL_TEXT: &str = "2HA58N2MAHA58N2MAHA58N2MAH";
const ACTOR: u128 = 0x52;
const DECISION: [u8; 32] = [0x77; 32];
const CUT: u64 = 2;
const INCOMPATIBLE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::IncompatibleProfile,
    retryable: false,
};

pub type Change = fn(&mut AdmittedInputsV1);

/// What the host binds, with every value the claim fixes deliberately wrong.
#[must_use]
pub fn installed(sources: &Sources) -> AdmittedInputsV1 {
    AdmittedInputsV1 {
        bindings: installed_bindings(sources.composition_hash),
        room: RoomRevisionRefV1 {
            room_id: Ulid::from(1_u128),
            revision: 2,
            provenance_digest: [0x99; 32],
        },
        mode_profile_digest: [0x4c; 32],
        profile_digest: [0x44; 32],
        schema_ids: vec![vec![7], vec![7]],
    }
}

/// What a host has installed when its Drivers declare `field` under the first
/// schema of `admitted`, or nothing when it has none.
#[must_use]
pub fn admission_of(admitted: AdmittedInputsV1, field: &str) -> InstalledAdmissionV1 {
    let first = admitted.schema_ids.iter().flatten().next();
    InstalledAdmissionV1 {
        targets: first
            .map(|schema| (*schema, field.to_owned()))
            .into_iter()
            .collect(),
        bindings: admitted.bindings,
        profile_digest: admitted.profile_digest,
        tick_events: 1,
    }
}

/// The host bindings of a room with the composition `composition`, with every
/// value the claim fixes deliberately wrong.
#[must_use]
pub fn installed_bindings(composition: [u8; 32]) -> PlanBindingsV1 {
    PlanBindingsV1 {
        plan_id: [0; 16],
        room_id: "another-room".to_owned(),
        room_digest: [0x99; 32],
        room_max_ticks: 5,
        intervention_policy: 0,
        parent_timeline_id: [0x99; 16],
        parent_cut_seq: 99,
        parent_cut_tick: 4,
        parent_cut_digest: [0x99; 32],
        classification_bundle_digest: [0x43; 32],
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        execution_profile: PlanExecutionProfileRefV1 {
            profile_id: "deterministic-local-v1".to_owned(),
            semantic_version: "1.0.0".to_owned(),
            profile_digest: [0x44; 32],
        },
        trust_policy: PlanTrustPolicyRefV1 {
            policy_id: "tps-1".to_owned(),
            epoch: 3,
            snapshot_digest: [0x45; 32],
        },
        plugin_composition_digest: composition,
        scheduler_digest: [0x47; 32],
        numeric_profile_digest: [0x48; 32],
        budget_digest: [0x49; 32],
        failure_policy_digest: [0x4a; 32],
        replay_claim: ReplayClaimV1::Exact,
        exogenous_descriptors: value_descriptors(&[([0x99; 32], [0x99; 32])], [0x99; 32]),
        fixed_policy_descriptors: Vec::new(),
    }
}

/// The commit inputs, with the room and parent values read by the shared loader
/// and then changed by `changes`.
struct Inputs<'a> {
    admitted: AdmittedInputsV1,
    room: RoomRevisionRefV1,
    changes: &'a [Change],
}

impl CommitInputsV1 for Inputs<'_> {
    fn admit(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        request: &CommitRequestV1,
    ) -> Result<AdmittedInputsV1, CommitErrorV1> {
        let cut = request.parent_cut();
        let sources = must(load_commit_sources(host, &self.room, cut));
        let mut admitted = self.admitted.clone();
        admitted.bindings = sources.bind(cut, admitted.bindings);
        admitted.bindings.parent_cut_tick = host_cut_tick(host, cut);
        admitted.room = self.room.clone();
        for change in self.changes {
            change(&mut admitted);
        }
        Ok(admitted)
    }
}

/// The Tick the parent cut `cut` ends.
fn host_cut_tick(host: &mut ErasureExecutionHostV1, cut: &ParentCutV1) -> u64 {
    let timeline = TimelineId::from_ulid(cut.timeline_id);
    let seq = Seq::from_u64(cut.seq);
    match must(host.read_fenced(|reads| reads.cut_tick_at(timeline, seq))) {
        FactualCutV1::Boundary { cut_tick } | FactualCutV1::MidTick { cut_tick, .. } => cut_tick,
    }
}

/// A committed factual Tick of one step node over the parent's two Events.
fn factual_tick(tick: u64) -> SeededFactualTickV1 {
    let owner = "factual".to_owned();
    let coordinate = DependencyNodeCoordinateV1::try_new(tick, 0, owner, 0, 40, hash(1));
    let step = must(DependencyNodeRecordV1::try_new(
        must(coordinate),
        RecordedDependencyClassV1::EndogenousRecomputed,
        RecordedNodeOriginV1::Committed,
        Vec::new(),
        hash(2),
    ));
    let origin = RecordedNodeOriginV1::Committed;
    SeededFactualTickV1 {
        record: must(TickDependencyRecordV1::try_new(
            tick,
            origin,
            vec![step],
            Vec::new(),
        )),
        first_seq: Seq::from_u64(1),
        last_seq: Seq::from_u64(2),
        event_nodes: Vec::new(),
    }
}

/// Run `work` on the `SQLite` file at `path` while its host is closed.
///
/// The host of `sources` is then opened again with `open` and attached to the
/// mode the file is bound to, as `serve` does after a restart.
pub fn while_closed(
    sources: &mut Sources,
    path: &str,
    open: fn(StoreConfig) -> ErasureExecutionHostV1,
    work: impl FnOnce(&str),
) {
    sources.host = open(StoreConfig::Memory);
    work(path);
    let reopened = open(StoreConfig::Sqlite {
        path: path.to_owned(),
    });
    let mode = test_binding(GatewayModeProfileIdV1::Local, []);
    sources.host = test_attach_host(reopened, &mode);
}

/// Record the factual Tick `tick` in the `SQLite` file at `path`.
pub fn seed_tick(path: &str, tick: u64) {
    seed_tick_on(path, parent(), tick);
}

/// [`seed_tick`] on the Timeline `timeline`.
pub fn seed_tick_on(path: &str, timeline: TimelineId, tick: u64) {
    let mut file = must(SqliteStore::open(path));
    must(file.seed_factual_prefix(timeline, &[factual_tick(tick)]));
}

/// A temporary directory and the path of a store file in it.
#[must_use]
pub fn store_file() -> (tempfile::TempDir, String) {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("rebuild.db");
    let text = must(path.to_str().ok_or("temporary path is not UTF-8")).to_owned();
    (directory, text)
}

fn intervention(value_micro: i64) -> InterventionRequestV1 {
    InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: Ulid::from(9_u128),
        field: "price".to_owned(),
        value_micro,
        rationale: None,
    }
}

fn cut() -> ParentCutV1 {
    ParentCutV1 {
        timeline_id: parent().inner(),
        seq: CUT,
    }
}

#[must_use]
pub fn fork_request() -> CommitRequestV1 {
    CommitRequestV1::Fork(ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![intervention(1)],
    })
}

#[must_use]
pub fn ensemble_request() -> CommitRequestV1 {
    let member = |condition, value_micro| EnsembleForkRequestV1 {
        label: "member".to_owned(),
        condition,
        interventions: vec![intervention(value_micro)],
    };
    CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![
            member(ConditionV1::Ordinary, 1),
            member(ConditionV1::Adversarial, 2),
        ],
        measures: Vec::new(),
    })
}

/// One claim committed through the commit command.
pub struct Fixture {
    pub sources: Sources,
    pub committed: CommittedClaimV1,
    pub entity: EntityId,
}

impl Fixture {
    fn over(config: StoreConfig, request: CommitRequestV1, claim: ReplayClaimV1) -> Self {
        Self::over_changed(config, request, claim, &[])
    }

    /// Commit with the inputs changed by `changes`.
    fn over_changed(
        config: StoreConfig,
        request: CommitRequestV1,
        claim: ReplayClaimV1,
        changes: &[Change],
    ) -> Self {
        Self::on(Sources::over(config), request, claim, changes)
    }

    /// Commit over the host of `sources`.
    #[must_use]
    pub fn on(
        sources: Sources,
        request: CommitRequestV1,
        claim: ReplayClaimV1,
        changes: &[Change],
    ) -> Self {
        let consent_refs = ConsentRefsV1 {
            room: Ulid::from(21_u128),
            grant: Ulid::from(22_u128),
        };
        Self::consenting(sources, request, claim, changes, consent_refs)
    }

    /// [`Self::on`] for a claim that names `consent_refs`.
    #[must_use]
    pub fn consenting(
        mut sources: Sources,
        request: CommitRequestV1,
        claim: ReplayClaimV1,
        changes: &[Change],
        consent_refs: ConsentRefsV1,
    ) -> Self {
        let mut admitted = installed(&sources);
        admitted.bindings.replay_claim = claim;
        let kind = request.kind();
        let command = CommitCommandV1 {
            requester: RequesterV1 {
                principal_id: PRINCIPAL,
                actor: Ulid::from(ACTOR),
                consent_epoch: 42,
                consent_decision_digest: DECISION,
                consent_refs,
                idempotency_key: b"key".to_vec(),
            },
            request,
            now: Instant::now(),
        };
        let limits = CommitLimitsV1 {
            max_roots: 64,
            host_roots: vec![counterfactual_requests_timeline()],
            actor_root_events: 100,
            requests_events: 100,
        };
        let quota = Mutex::new(CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED));
        let timelines = RwLock::default();
        let state = CommitStateV1 {
            quota: &quota,
            timelines: &timelines,
        };
        let mut inputs = Inputs {
            admitted,
            room: sources.room.clone(),
            changes,
        };
        let committed = must(commit_request(
            &mut sources.host,
            &mut inputs,
            &state,
            &limits,
            &command,
        ));
        let entity = request_entity(kind, PRINCIPAL, Ulid::from(ACTOR), b"key");
        Self {
            sources,
            committed,
            entity,
        }
    }

    fn fork() -> Self {
        Self::over(
            StoreConfig::Memory,
            fork_request(),
            ReplayClaimV1::StructuralOnly,
        )
    }

    /// Point the claim at a copy of its Fork content that names `cut`.
    fn recut(&mut self, cut: ParentCutV1) {
        let mut content = self.committed.content.clone();
        if let StoredContentV1::Fork(fork) = &mut content {
            fork.request.parent_cut = cut.clone();
            fork.request_digest = must(fork.request.request_digest());
        }
        let draft = EventDraft::new(
            self.entity,
            Kind::new(CONTENT_EVENT_TYPE),
            CanonicalBytes::from_vec(must(content.to_payload())),
        );
        let root = actor_results_root(Ulid::from(ACTOR), 1);
        let mut commands = must(self.sources.host.command_sender());
        let appended = must(commands.append(root, &[draft]));
        let event = must(appended.first().ok_or("no content Event"));
        self.committed.claim.request_content_ref.event_id = event.id.inner();
        self.committed.claim.parent_cut = cut;
    }

    fn stored_digests(&self) -> Vec<[u8; 32]> {
        match &self.committed.content {
            StoredContentV1::Fork(content) => vec![content.plan_digest],
            StoredContentV1::Ensemble(content) => content.plan.plan_digests(),
        }
    }

    /// Rebuild the plan of member `member` over `installed`.
    ///
    /// # Errors
    /// The refusal of the rebuild.
    pub fn rebuild(
        &mut self,
        member: u8,
        installed: AdmittedInputsV1,
    ) -> Result<RebuiltMemberV1, PlanRebuildErrorV1> {
        let claim = ClaimRefV1 {
            claim_event_id: self.committed.claim_event_id,
            entity: self.entity,
            record: &self.committed.claim,
        };
        let admission = admission_of(installed, "price");
        rebuild_member_plan(&mut self.sources.host, claim, member, admission, true)
    }

    fn rebuild_changed(
        &mut self,
        member: u8,
        changes: &[Change],
    ) -> Result<RebuiltMemberV1, PlanRebuildErrorV1> {
        let mut now = installed(&self.sources);
        for change in changes {
            change(&mut now);
        }
        self.rebuild(member, now)
    }

    fn refused(&mut self, member: u8, changes: &[Change]) -> PlanRebuildErrorV1 {
        must(self.rebuild_changed(member, changes).err().ok_or("rebuilt"))
    }
}

fn assert_identity(plan: &CounterfactualPlanV1, capability: &str) {
    let identities: Vec<_> = plan
        .interventions
        .iter()
        .map(|item| (item.principal_id.as_str(), item.capability.as_str()))
        .collect();
    assert_eq!(identities, vec![(PRINCIPAL_TEXT, capability)]);
}

/// Append an Event to the parent, so the cut lies below its head.
fn advance_parent(host: &mut ErasureExecutionHostV1) -> Vec<Event> {
    let draft = EventDraft::new(
        EntityId::from_ulid(Ulid::from(0x0e_u128)),
        Kind::new("world.observed"),
        CanonicalBytes::from_vec(vec![2]),
    );
    let mut commands = must(host.command_sender());
    must(commands.append(parent(), &[draft]));
    let bounds = EventReadBounds::new(64, 64, 0, 8);
    must(host.read_fenced(|reads| reads.read_bounded(parent(), SeqRange::all(), bounds)))
}

/// The chain over `events`, built by hand from 32 zero bytes.
fn chain(events: &[Event]) -> [u8; 32] {
    events.iter().fold([0; 32], |previous, event| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&previous);
        hasher.update(event.id.to_string().as_bytes());
        hasher.update(event.payload.as_slice());
        *hasher.finalize().as_bytes()
    })
}

/// The plan rebuilds over `sources`, whose parent cut ends the Tick `cut_tick`.
fn assert_fork_rebuild(sources: Sources, cut_tick: u64) {
    let claim = ReplayClaimV1::StructuralOnly;
    let mut fixture = Fixture::on(sources, fork_request(), claim, &[]);
    let events = advance_parent(&mut fixture.sources.host);
    assert_eq!(events.len(), 3);
    let cut_digest = chain(&events[..2]);
    let rebuilt = must(fixture.rebuild_changed(0, &[]));
    assert_eq!(fixture.stored_digests(), vec![rebuilt.plan.plan_digest]);
    assert_identity(&rebuilt.plan, "fork.create");
    assert_eq!(
        rebuilt.plan.room_id,
        fixture.sources.room.room_id.to_string()
    );
    assert_eq!(rebuilt.plan.room_digest, fixture.sources.descriptor_hash);
    assert_eq!(rebuilt.plan.parent_cut_tick, cut_tick);
    assert_eq!(rebuilt.plan.horizon_tick, cut_tick + 10);
    assert_eq!(rebuilt.plan.parent_cut_digest, cut_digest);
    assert_eq!(
        rebuilt.provenance,
        ForkProvenanceV1 {
            descriptor_hash: fixture.sources.descriptor_hash,
            parent_logical_head_seq: CUT,
            parent_logical_head_digest: cut_digest,
            tick_boundary_seq: CUT,
            scheduler_seed: [4; 32],
            plugin_composition_hash: fixture.sources.composition_hash,
        }
    );
}

#[test]
fn binding_the_sources_replaces_every_value_the_room_and_cut_fix() {
    let fixture = Sources::over(StoreConfig::Memory);
    let sources = CommitSourcesV1 {
        room: RoomSourcesV1 {
            room_id: EntityId::from_ulid(Ulid::from(0x31_u128)),
            max_ticks: 71,
            intervention_policy: 3,
            descriptor_hash: [0x32; 32],
            scheduler_seed: [0x36; 32],
            plugin_composition_hash: [0x37; 32],
            plugins: Vec::new(),
            scope: RoomScopeV1::default(),
            participants: Vec::new(),
        },
        parent_cut_digest: [0x33; 32],
    };
    let parent_cut = ParentCutV1 {
        timeline_id: Ulid::from(0x34_u128),
        seq: 35,
    };
    let given = installed(&fixture).bindings;
    let expected = PlanBindingsV1 {
        room_id: sources.room.room_id.to_string(),
        room_digest: [0x32; 32],
        room_max_ticks: 71,
        intervention_policy: 3,
        parent_timeline_id: parent_cut.timeline_id.to_bytes(),
        parent_cut_seq: 35,
        parent_cut_digest: [0x33; 32],
        ..given.clone()
    };

    assert_eq!(sources.bind(&parent_cut, given), expected);
}

#[test]
fn a_fork_rebuilds_the_plan_the_commit_stored() {
    assert_fork_rebuild(Sources::over(StoreConfig::Memory), 0);
}

#[test]
fn a_fork_rebuilds_the_plan_the_commit_stored_over_sqlite() {
    assert_fork_rebuild(Sources::over(StoreConfig::SqliteInMemory), 0);
}

#[test]
fn the_cut_tick_is_read_from_the_parent() {
    let (_directory, path) = store_file();
    let mut sources = Sources::over(StoreConfig::Sqlite { path: path.clone() });
    while_closed(&mut sources, &path, open_host, |file| seed_tick(file, 3));
    assert_fork_rebuild(sources, 3);
}

#[test]
fn a_cut_that_ends_no_tick_or_cannot_be_read_is_refused() {
    let (_directory, path) = store_file();
    let sources = Sources::over(StoreConfig::Sqlite { path: path.clone() });
    let mut request = fork_request();
    if let CommitRequestV1::Fork(fork) = &mut request {
        fork.parent_cut.seq = 1;
    }
    let claim = ReplayClaimV1::StructuralOnly;
    let mut fixture = Fixture::on(sources, request, claim, &[]);
    while_closed(&mut fixture.sources, &path, open_host, |file| {
        seed_tick(file, 3);
    });
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );

    while_closed(&mut fixture.sources, &path, open_host, |file| {
        let statements = "PRAGMA ignore_check_constraints = ON;
             DROP TRIGGER counterfactual_dependency_commit_ranges_immutable;
             UPDATE counterfactual_dependency_commit_ranges SET tick = -1;";
        let connection = must(rusqlite::Connection::open(file));
        must(connection.execute_batch(statements));
    });
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Host(ErasureHostErrorV1::AdapterFailure)
    );
}

#[test]
fn a_receipt_read_on_a_poisoned_host_holds_the_member() {
    let mut fixture = Fixture::on(
        Sources::on(fork_host(StoreConfig::Memory)),
        fork_request(),
        ReplayClaimV1::StructuralOnly,
        &[],
    );
    poison(&mut fixture.sources.host, parent());
    let claim = ClaimRefV1 {
        claim_event_id: fixture.committed.claim_event_id,
        entity: fixture.entity,
        record: &fixture.committed.claim,
    };
    let at = ForkGenerationV1 {
        fork: parent(),
        generation: 1,
    };
    let read = reload_receipt(&mut fixture.sources.host, claim, at);
    assert_eq!(read, Err(ResumeRefusalV1::Held));
}

#[test]
fn each_refused_read_of_a_committed_member_has_its_answer() {
    let deleted = ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted);
    assert_eq!(read_answer(WriteRefusalV1::Erased), deleted);
    assert_eq!(read_answer(WriteRefusalV1::Stale), ResumeRefusalV1::Stale);
    assert_eq!(
        read_answer(WriteRefusalV1::Refused),
        ResumeRefusalV1::Unread
    );

    let busy = ConsentAuthorityErrorV1::Busy;
    assert_eq!(authority_answer(busy), ResumeRefusalV1::Unread);
    for fenced in [
        ConsentAuthorityErrorV1::LeaseFenced,
        ConsentAuthorityErrorV1::Quarantined,
    ] {
        assert_eq!(authority_answer(fenced), ResumeRefusalV1::Held);
    }

    let stale = ErasureHostErrorV1::ModeBindingStale;
    let rooms = [
        (RoomSourcesErrorV1::NotFound, CORRUPT),
        (RoomSourcesErrorV1::Unreadable, CORRUPT),
        (RoomSourcesErrorV1::Erased, deleted),
        (
            RoomSourcesErrorV1::Host(ErasureHostErrorV1::AccessFrozen),
            ResumeRefusalV1::Unread,
        ),
        (RoomSourcesErrorV1::Host(stale), ResumeRefusalV1::Stale),
        (RoomSourcesErrorV1::Authority(busy), ResumeRefusalV1::Unread),
    ];
    for (error, expected) in rooms {
        assert_eq!(room_resume(error), expected);
    }

    let contents = [
        (
            InterventionValuesErrorV1::Missing,
            ResumeRefusalV1::Member(INTERNAL),
        ),
        (
            InterventionValuesErrorV1::Corrupt,
            ResumeRefusalV1::Member(INTERNAL),
        ),
        (InterventionValuesErrorV1::Erased, deleted),
        (
            InterventionValuesErrorV1::Host(ErasureHostErrorV1::ModeBindingStale),
            ResumeRefusalV1::Stale,
        ),
        (
            InterventionValuesErrorV1::Authority(busy),
            ResumeRefusalV1::Unread,
        ),
    ];
    for (error, expected) in contents {
        assert_eq!(content_resume(error), expected);
    }
}

#[test]
fn each_ensemble_member_rebuilds_its_own_stored_plan() {
    let mut fixture = Fixture::over(
        StoreConfig::Memory,
        ensemble_request(),
        ReplayClaimV1::StructuralOnly,
    );
    let digests = fixture.stored_digests();
    for (member, digest) in (0..).zip(digests) {
        let rebuilt = must(fixture.rebuild_changed(member, &[]));
        assert_eq!(rebuilt.plan.plan_digest, digest);
        assert_identity(&rebuilt.plan, "ensemble.create");
    }
    assert_eq!(
        fixture.refused(2, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn an_ensemble_without_an_adversarial_member_is_refused() {
    let mut request = ensemble_request();
    if let CommitRequestV1::Ensemble(ensemble) = &mut request {
        for fork in &mut ensemble.forks {
            fork.condition = ConditionV1::Ordinary;
        }
    }
    let mut fixture = Fixture::over(StoreConfig::Memory, request, ReplayClaimV1::StructuralOnly);
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
    assert_eq!(
        fixture.refused(0, &[|now| now.bindings.scheduler_digest = [0x55; 32]]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
    assert_eq!(
        fixture.refused(
            0,
            &[|now| now.bindings.plugin_composition_digest = [0x55; 32]]
        ),
        PlanRebuildErrorV1::Answer(INCOMPATIBLE)
    );
}

#[test]
fn the_requested_claim_comes_from_the_content_record() {
    let claims = [
        ReplayClaimV1::Exact,
        ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
        ReplayClaimV1::StructuralOnly,
        ReplayClaimV1::UnverifiableArtifactsMissing,
        ReplayClaimV1::IncompatibleProfile,
    ];
    for claim in claims {
        let mut fixture = Fixture::over(StoreConfig::Memory, fork_request(), claim);
        let mut now = installed(&fixture.sources);
        now.bindings.replay_claim = if claim == ReplayClaimV1::Exact {
            ReplayClaimV1::StructuralOnly
        } else {
            ReplayClaimV1::Exact
        };
        let rebuilt = must(fixture.rebuild(0, now));
        assert_eq!(rebuilt.plan.replay_claim, claim);
        assert_eq!(fixture.stored_digests(), vec![rebuilt.plan.plan_digest]);
    }
}

#[test]
fn a_changed_composition_profile_or_trust_policy_is_incompatible() {
    let mut fixture = Fixture::fork();
    let changes: [Change; 3] = [
        |now| now.bindings.plugin_composition_digest = [0x55; 32],
        |now| now.profile_digest = [0x55; 32],
        |now| now.bindings.trust_policy.snapshot_digest = [0x55; 32],
    ];
    for change in changes {
        assert_eq!(
            fixture.refused(0, &[change]),
            PlanRebuildErrorV1::Answer(INCOMPATIBLE)
        );
    }
}

#[test]
fn a_changed_structural_composition_is_incompatible() {
    let mut fixture = Fixture::fork();
    let now = admission_of(installed(&fixture.sources), "price");
    let claim = ClaimRefV1 {
        claim_event_id: fixture.committed.claim_event_id,
        entity: fixture.entity,
        record: &fixture.committed.claim,
    };
    assert_eq!(
        rebuild_member_plan(&mut fixture.sources.host, claim, 0, now, false).err(),
        Some(PlanRebuildErrorV1::Answer(INCOMPATIBLE))
    );
}

#[test]
fn another_difference_in_the_plan_is_internal() {
    let mut fixture = Fixture::fork();
    let changes: [Change; 3] = [
        |now| now.bindings.scheduler_digest = [0x55; 32],
        |now| now.schema_ids = vec![vec![8]],
        // No schema for the member, so no plan is derived.
        |now| now.schema_ids = Vec::new(),
    ];
    for change in changes {
        assert_eq!(
            fixture.refused(0, &[change]),
            PlanRebuildErrorV1::Answer(INTERNAL)
        );
    }
}

#[test]
fn a_changed_profile_decides_the_code_when_no_plan_derives() {
    let mut fixture = Fixture::fork();
    let changes: [Change; 2] = [
        |now| now.schema_ids = Vec::new(),
        |now| now.bindings.plugin_composition_digest = [0x55; 32],
    ];
    assert_eq!(
        fixture.refused(0, &changes),
        PlanRebuildErrorV1::Answer(INCOMPATIBLE)
    );
}

#[test]
fn a_fork_has_no_second_member() {
    let mut fixture = Fixture::fork();
    assert_eq!(
        fixture.refused(1, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn a_plan_past_the_bound_rooms_last_tick_is_refused() {
    let mut request = fork_request();
    if let CommitRequestV1::Fork(fork) = &mut request {
        fork.horizon_ticks = 700;
    }
    // A caller's limit of 1,000 admits the plan; the room's 600 does not.
    let permissive: Change = |now| now.bindings.room_max_ticks = 1_000;
    let claim = ReplayClaimV1::StructuralOnly;
    let mut fixture = Fixture::over_changed(StoreConfig::Memory, request, claim, &[permissive]);
    assert_eq!(
        fixture.refused(0, &[permissive]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn each_claim_rebuilds_at_its_own_cut() {
    for (seq, events_to_cut) in [(1, 1), (CUT, 2)] {
        let mut request = fork_request();
        if let CommitRequestV1::Fork(fork) = &mut request {
            fork.parent_cut.seq = seq;
        }
        let claim = ReplayClaimV1::StructuralOnly;
        let mut fixture = Fixture::over(StoreConfig::Memory, request, claim);
        let events = advance_parent(&mut fixture.sources.host);
        let rebuilt = must(fixture.rebuild_changed(0, &[]));
        assert_eq!(rebuilt.plan.parent_cut_seq, seq);
        assert_eq!(
            rebuilt.plan.parent_cut_digest,
            chain(&events[..events_to_cut])
        );
        assert_eq!(fixture.stored_digests(), vec![rebuilt.plan.plan_digest]);
    }
}

#[test]
fn members_with_two_interventions_rebuild_their_stored_plans() {
    let second = InterventionRequestV1 {
        ordinal: 1,
        ..intervention(3)
    };
    let mut fork = fork_request();
    if let CommitRequestV1::Fork(request) = &mut fork {
        request.interventions.push(second.clone());
    }
    let mut ensemble = ensemble_request();
    if let CommitRequestV1::Ensemble(request) = &mut ensemble {
        for member in &mut request.forks {
            member.interventions.push(second.clone());
        }
    }
    let two_schemas: Change = |now| now.schema_ids = vec![vec![7, 7], vec![7, 7]];
    for request in [fork, ensemble] {
        let claim = ReplayClaimV1::StructuralOnly;
        let mut fixture =
            Fixture::over_changed(StoreConfig::Memory, request, claim, &[two_schemas]);
        for (member, digest) in (0..).zip(fixture.stored_digests()) {
            let rebuilt = must(fixture.rebuild_changed(member, &[two_schemas]));
            assert_eq!(rebuilt.plan.plan_digest, digest);
            assert_eq!(rebuilt.plan.interventions.len(), 2);
        }
    }
}

#[test]
fn a_missing_parent_or_a_cut_above_the_head_is_a_host_refusal() {
    let cuts = [
        (
            Ulid::from(0x99_u128),
            CUT,
            ErasureHostErrorV1::RecoveryUnavailable,
        ),
        (parent().inner(), 99, ErasureHostErrorV1::AdapterFailure),
    ];
    for (timeline_id, seq, error) in cuts {
        for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
            let claim = ReplayClaimV1::StructuralOnly;
            let mut fixture = Fixture::over(config, fork_request(), claim);
            fixture.recut(ParentCutV1 { timeline_id, seq });
            assert_eq!(fixture.refused(0, &[]), PlanRebuildErrorV1::Host(error));
        }
    }
}

#[test]
fn a_claim_that_disagrees_with_its_content_is_internal() {
    let mut fixture = Fixture::fork();
    fixture.committed.claim.preview_id = Ulid::from(1_u128);
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn an_undecodable_room_revision_is_internal() {
    let mut fixture = Fixture::fork();
    fixture.sources.append_undecodable_revision();
    fixture.committed.claim.scenario_room.revision = 2;
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn a_lost_room_revision_is_internal() {
    let mut fixture = Fixture::fork();
    fixture.committed.claim.scenario_room.provenance_digest = [9; 32];
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn a_missing_or_foreign_content_record_is_internal() {
    let mut fixture = Fixture::fork();
    fixture.committed.claim.kind = CounterfactualKindV1::Ensemble;
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
    fixture.committed.claim.kind = CounterfactualKindV1::Fork;
    fixture.committed.claim.request_content_ref.event_id = Ulid::from(1_u128);
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INTERNAL)
    );
}

#[test]
fn an_erased_actor_root_deletes_the_input() {
    let mut fixture = Fixture::fork();
    let root = actor_results_root(Ulid::from(ACTOR), 1);
    fixture.sources.host.freeze_timeline_for_test(root);
    assert_eq!(
        fixture.refused(0, &[]),
        PlanRebuildErrorV1::Answer(INPUT_DELETED)
    );
}

#[test]
fn an_erased_parent_is_refused_by_the_host() {
    let mut fixture = Fixture::fork();
    fixture.sources.host.freeze_timeline_for_test(parent());
    let refused = fixture.refused(0, &[]);
    assert_eq!(
        refused,
        PlanRebuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen)
    );
}

#[test]
fn every_content_failure_has_its_answer() {
    let stale = ErasureHostErrorV1::StaleGeneration;
    let busy = ConsentAuthorityErrorV1::Busy;
    let internal = PlanRebuildErrorV1::Answer(INTERNAL);
    let cases = [
        (InterventionValuesErrorV1::Missing, internal),
        (InterventionValuesErrorV1::Corrupt, internal),
        (
            InterventionValuesErrorV1::Erased,
            PlanRebuildErrorV1::Answer(INPUT_DELETED),
        ),
        (
            InterventionValuesErrorV1::Host(stale),
            PlanRebuildErrorV1::Host(stale),
        ),
        (
            InterventionValuesErrorV1::Authority(busy),
            PlanRebuildErrorV1::Authority(busy),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(content_refusal(error), expected);
    }
}

#[test]
fn every_room_and_parent_failure_has_its_answer() {
    let frozen = ErasureHostErrorV1::AccessFrozen;
    let stale = ErasureHostErrorV1::ModeBindingStale;
    let fenced = ConsentAuthorityErrorV1::LeaseFenced;
    let internal = PlanRebuildErrorV1::Answer(INTERNAL);
    let room = CommitSourcesErrorV1::Room;
    let parent = CommitSourcesErrorV1::Parent;
    let cases = [
        (room(RoomSourcesErrorV1::NotFound), internal),
        (room(RoomSourcesErrorV1::Unreadable), internal),
        (
            room(RoomSourcesErrorV1::Erased),
            PlanRebuildErrorV1::Answer(INPUT_DELETED),
        ),
        (
            room(RoomSourcesErrorV1::Host(frozen)),
            PlanRebuildErrorV1::Host(frozen),
        ),
        (
            room(RoomSourcesErrorV1::Authority(fenced)),
            PlanRebuildErrorV1::Authority(fenced),
        ),
        (
            parent(ConsentSnapshotReadErrorV1::Host(stale)),
            PlanRebuildErrorV1::Host(stale),
        ),
        (
            parent(ConsentSnapshotReadErrorV1::Read(frozen)),
            PlanRebuildErrorV1::Host(frozen),
        ),
        (
            parent(ConsentSnapshotReadErrorV1::Authority(fenced)),
            PlanRebuildErrorV1::Authority(fenced),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(source_refusal(error), expected);
    }
}

#[test]
fn each_refusal_maps_to_the_pre_fork_step() {
    let adapter = ErasureHostErrorV1::AdapterFailure;
    let retry = ForkRefusalV1::Guard(GuardFailureV1::Step(stale_pin()));
    let cases = [
        (
            PlanRebuildErrorV1::Answer(INCOMPATIBLE),
            ForkRefusalV1::Check(INCOMPATIBLE),
        ),
        (
            PlanRebuildErrorV1::Host(adapter),
            ForkRefusalV1::Create(adapter),
        ),
        (
            PlanRebuildErrorV1::Authority(ConsentAuthorityErrorV1::Busy),
            retry,
        ),
        (
            PlanRebuildErrorV1::Authority(ConsentAuthorityErrorV1::LeaseFenced),
            ForkRefusalV1::Guard(GuardFailureV1::Held),
        ),
        (
            PlanRebuildErrorV1::Authority(ConsentAuthorityErrorV1::Quarantined),
            ForkRefusalV1::Guard(GuardFailureV1::Held),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.fork_refusal(), expected);
    }
}
