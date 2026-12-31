use std::{
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};

use pos_core::{CanonicalBytes, ErasureHostErrorV1, EventDraft, EventId, Kind, TimelineId};
use pos_runtime::{
    ErasureExecutionHostV1, PreviewClaimKeyV1, PreviewRequestV1, RoomParticipantKindV1,
    RoomParticipantV1,
};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::{
    executor::{
        counterfactual::{
            commit::{
                load_room_sources,
                sources::tests::{must, open_host},
                RequesterV1,
            },
            plan_rebuild::tests::{installed_bindings, seed_tick_on, store_file},
            quota::{CounterfactualQuotaV1, QuotaLimitsV1},
            records::{EnsembleForkRequestV1, EnsembleRequestV1, ForkRequestV1},
        },
        decision_preview::{
            admit_inputs, commit_preview, read_preview,
            tests::{actor, entity, interrupted, seeded, PRINCIPAL, SOCIETY},
            FreshPreviewV1, PreviewCommitV1, PreviewLimitsV1,
        },
    },
    mode_profile::{test_attach_host, test_binding, test_bound_host},
};

const EPF1: [u8; 32] = [1; 32];
const NO_AREAS: &str = "the room does not name the three society areas at 0.1.0";
const OTHER_ACTOR: &str = "01JC0GATEWAYQ0CA1ACT0R0000";

fn consent() -> EntityId {
    EntityId::from_ulid(Ulid::from(0x77_u128))
}

/// The preview of the fixture inputs under the claim key `key`, committed on
/// `host`.
fn admit_preview(host: &mut ErasureExecutionHostV1, key: &str) -> (Ulid, PreviewRequestV1) {
    let actor = must(actor());
    let request = must(seeded(host, consent()));
    let installed = Some((request.profile_id.clone(), EPF1));
    let (_, profile_digest) = must(admit_inputs(host, actor, &request, installed));
    let fresh = FreshPreviewV1 {
        principal_id: PRINCIPAL,
        actor,
        request: request.clone(),
        profile_digest,
    };
    let commit = PreviewCommitV1 {
        key: PreviewClaimKeyV1::derive(PRINCIPAL, actor, key),
        request_digest: request.digest(),
        fresh: Some(fresh),
    };
    let limits = PreviewLimitsV1 {
        max_events: 64,
        quota: Arc::default(),
    };
    let admitted = must(commit_preview(host, commit, &limits, Instant::now()));
    (admitted.preview_id.inner(), request)
}

/// Record the factual Timeline of `preview_id` with two Events, owned by the
/// fixture actor.
pub fn record_factual(host: &mut ErasureExecutionHostV1, preview_id: Ulid) -> TimelineId {
    let actor = must(actor());
    let timeline = factual_timeline_id(EventId::from_ulid(preview_id));
    let draft = EventDraft::new(
        actor,
        Kind::new("world.observed"),
        CanonicalBytes::from_vec(vec![1]),
    );
    let mut commands = must(host.command_sender());
    must(commands.create_owned_root_with_id(timeline, "decision-preview-factual", actor));
    must(commands.append(timeline, &[draft.clone(), draft]));
    timeline
}

/// What a host installs for the room `room`, with the Driver field `price`.
#[must_use]
pub fn installed_for(
    host: &mut ErasureExecutionHostV1,
    room: &RoomRevisionRefV1,
) -> InstalledAdmissionV1 {
    let composition = must(load_room_sources(host, room)).plugin_composition_hash;
    InstalledAdmissionV1 {
        bindings: installed_bindings(composition),
        profile_digest: [0x44; 32],
        targets: vec![(7, "price".to_owned())],
        tick_events: MAX_TICK_EVENTS,
    }
}

/// An Intervention of `price` on the fixture actor at Tick 5.
#[must_use]
pub fn price(value_micro: i64) -> InterventionRequestV1 {
    InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: must(actor()).inner(),
        field: "price".to_owned(),
        value_micro,
        rationale: None,
    }
}

/// A Fork of the two-Event factual Timeline `parent`.
#[must_use]
pub fn fork_of(preview_id: Ulid, parent: TimelineId) -> CommitRequestV1 {
    CommitRequestV1::Fork(ForkRequestV1 {
        preview_id,
        parent_cut: ParentCutV1 {
            timeline_id: parent.inner(),
            seq: 2,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![price(1)],
    })
}

/// An Ensemble of two members under `conditions`.
#[must_use]
pub fn ensemble_of(
    preview_id: Ulid,
    parent: TimelineId,
    conditions: [ConditionV1; 2],
) -> CommitRequestV1 {
    let forks = (1..)
        .zip(conditions)
        .map(|(value, condition)| EnsembleForkRequestV1 {
            label: "member".to_owned(),
            condition,
            interventions: vec![price(value)],
        })
        .collect();
    CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id,
        parent_cut: ParentCutV1 {
            timeline_id: parent.inner(),
            seq: 2,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks,
        measures: Vec::new(),
    })
}

/// A host with a committed preview and its factual Timeline.
struct Forkable {
    host: ErasureExecutionHostV1,
    preview: PreviewRequestV1,
    preview_id: Ulid,
    parent: TimelineId,
    admission: AdmissionV1,
}

impl Forkable {
    fn over(config: StoreConfig) -> Self {
        let mut host = open_host(config);
        drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
        Self::on(host)
    }

    fn on(mut host: ErasureExecutionHostV1) -> Self {
        let (preview_id, preview) = admit_preview(&mut host, "preview");
        let parent = record_factual(&mut host, preview_id);
        let room = room_ref(&preview.scenario_room);
        let actor = must(actor());
        let admission = AdmissionV1 {
            principal_id: PRINCIPAL,
            actor,
            subject: Some(actor),
            entity: actor,
            installed: installed_for(&mut host, &room),
        };
        Self {
            host,
            preview,
            preview_id,
            parent,
            admission,
        }
    }

    fn fork(&self) -> CommitRequestV1 {
        fork_of(self.preview_id, self.parent)
    }

    fn admit(&mut self, request: &CommitRequestV1) -> Result<AdmittedRequestV1, String> {
        admit_request(&mut self.host, &self.admission, request)
            .map_err(|error| format!("{error:?}"))
    }

    fn refused(&mut self, request: &CommitRequestV1) -> String {
        self.admit(request).err().unwrap_or_default()
    }

    /// The fork request changed by `change`.
    fn changed(&self, change: impl FnOnce(&mut ForkRequestV1)) -> CommitRequestV1 {
        let mut request = self.fork();
        if let CommitRequestV1::Fork(fork) = &mut request {
            change(fork);
        }
        request
    }

    fn expected(&mut self, schema_ids: Vec<Vec<u32>>) -> AdmittedRequestV1 {
        let room = room_ref(&self.preview.scenario_room);
        let cut = ParentCutV1 {
            timeline_id: self.parent.inner(),
            seq: 2,
        };
        let sources = must(load_commit_sources(&mut self.host, &room, &cut));
        let (_, mode_profile_digest) = must(current_binding(&mut self.host));
        let bound = sources.bind(&cut, self.admission.installed.bindings.clone());
        AdmittedRequestV1 {
            inputs: AdmittedInputsV1 {
                bindings: PlanBindingsV1 {
                    parent_cut_tick: 0,
                    ..bound
                },
                room,
                mode_profile_digest,
                profile_digest: [0x44; 32],
                schema_ids,
            },
            room_consent: consent(),
            factual_owner: Some(must(actor())),
            participants: vec![
                RoomParticipantV1 {
                    entity_id: must(actor()),
                    kind: RoomParticipantKindV1::Persona,
                },
                RoomParticipantV1 {
                    entity_id: must(entity(SOCIETY)),
                    kind: RoomParticipantKindV1::Society,
                },
            ],
        }
    }
}

const NOT_FOUND: &str = "NotFound";

fn rejected(detail: &str) -> String {
    format!("Rejected({detail:?})")
}

fn assert_admitted_values(config: StoreConfig) {
    let mut fixture = Forkable::over(config);
    let fork = fixture.fork();
    let expected = fixture.expected(vec![vec![7]]);
    assert_eq!(fixture.admit(&fork), Ok(expected));
    let conditions = [ConditionV1::Ordinary, ConditionV1::Adversarial];
    let ensemble = ensemble_of(fixture.preview_id, fixture.parent, conditions);
    let expected = fixture.expected(vec![vec![7], vec![7]]);
    assert_eq!(fixture.admit(&ensemble), Ok(expected));
}

#[test]
fn a_request_is_admitted_with_the_bound_values() {
    assert_admitted_values(StoreConfig::Memory);
}

#[test]
fn a_request_is_admitted_with_the_bound_values_over_sqlite() {
    assert_admitted_values(StoreConfig::SqliteInMemory);
}

#[test]
fn only_the_bound_mode_profile_is_compatible() {
    let mut fixture = Forkable::over(StoreConfig::Memory);
    let other = fixture.changed(|fork| fork.profile_id = "deterministic-air-gapped-v1".to_owned());
    assert_eq!(fixture.refused(&other), "IncompatibleProfile");
    let mut host = open_host(StoreConfig::Memory);
    drop(test_bound_host(
        &mut host,
        GatewayModeProfileIdV1::AirGapped,
    ));
    let admission = fixture.admission.clone();
    let error = admit_request(&mut host, &admission, &other).err();
    assert_eq!(format!("{error:?}"), "Some(NotFound)");
    let local = fixture.fork();
    let error = admit_request(&mut host, &admission, &local).err();
    assert_eq!(format!("{error:?}"), "Some(IncompatibleProfile)");
}

fn assert_preview_refusals(config: StoreConfig) {
    let mut fixture = Forkable::over(config);
    let fork = fixture.fork();
    let other = must(entity(OTHER_ACTOR));
    let admission = fixture.admission.clone();
    for changed in [
        AdmissionV1 {
            subject: None,
            ..admission.clone()
        },
        AdmissionV1 {
            subject: Some(other),
            ..admission.clone()
        },
        AdmissionV1 {
            actor: other,
            subject: Some(other),
            ..admission.clone()
        },
        AdmissionV1 {
            principal_id: [8; 16],
            ..admission.clone()
        },
    ] {
        fixture.admission = changed;
        assert_eq!(fixture.refused(&fork), NOT_FOUND);
    }
    fixture.admission = admission;
    let unknown = fixture.changed(|request| request.preview_id = Ulid::from(9_u128));
    assert_eq!(fixture.refused(&unknown), NOT_FOUND);
    let preview = fixture.preview.clone();
    let claimed = must(interrupted(
        &mut fixture.host,
        &preview,
        "interrupted",
        consent(),
        None,
    ));
    let unfinished = fixture.changed(|request| request.preview_id = claimed.inner());
    assert_eq!(fixture.refused(&unfinished), NOT_FOUND);
}

#[test]
fn only_the_requesters_committed_preview_is_forked() {
    assert_preview_refusals(StoreConfig::Memory);
}

#[test]
fn only_the_requesters_committed_preview_is_forked_over_sqlite() {
    assert_preview_refusals(StoreConfig::SqliteInMemory);
}

fn assert_cut_refusals(config: StoreConfig) {
    let mut fixture = Forkable::over(config);
    let (unrecorded, _) = admit_preview(&mut fixture.host, "no-actions");
    let without = fork_of(
        unrecorded,
        factual_timeline_id(EventId::from_ulid(unrecorded)),
    );
    assert_eq!(fixture.refused(&without), NOT_FOUND);
    let elsewhere = fixture.changed(|request| request.parent_cut.timeline_id = Ulid::from(9_u128));
    assert_eq!(fixture.refused(&elsewhere), NOT_FOUND);
    let above = fixture.changed(|request| request.parent_cut.seq = 3);
    assert_eq!(fixture.refused(&above), NOT_FOUND);
    let fork = fixture.fork();
    fixture.host.freeze_timeline_for_test(fixture.parent);
    assert_eq!(fixture.refused(&fork), NOT_FOUND);
}

#[test]
fn a_cut_the_requester_may_not_fork_is_not_found() {
    assert_cut_refusals(StoreConfig::Memory);
}

#[test]
fn a_cut_the_requester_may_not_fork_is_not_found_over_sqlite() {
    assert_cut_refusals(StoreConfig::SqliteInMemory);
}

#[test]
fn a_cut_inside_a_tick_is_not_found() {
    let (directory, path) = store_file();
    let file = || StoreConfig::Sqlite { path: path.clone() };
    let mut fixture = Forkable::over(file());
    let parent = fixture.parent;
    fixture.host = open_host(StoreConfig::Memory);
    seed_tick_on(&path, parent, 3);
    let mode = test_binding(GatewayModeProfileIdV1::Local, []);
    fixture.host = test_attach_host(open_host(file()), &mode);
    // The reopened host holds the requester's key again.
    must(fixture.host.assign_test_person_key(must(actor())));
    let inside = fixture.changed(|request| request.parent_cut.seq = 1);
    assert_eq!(fixture.refused(&inside), NOT_FOUND);
    // The cut that ends the Tick is admitted at that Tick.
    let fork = fixture.fork();
    let admitted = fixture.admit(&fork);
    let tick = admitted.map(|admitted| admitted.inputs.bindings.parent_cut_tick);
    assert_eq!(tick, Ok(3));
    drop(directory);
}

fn assert_shape_refusals(config: StoreConfig) {
    let mut fixture = Forkable::over(config);
    let fork = fixture.fork();
    fixture.admission.installed.tick_events = 1_024;
    assert_eq!(
        fixture.refused(&fork),
        rejected("one Tick needs 1024 Events and a Fork Tick holds at most 1023")
    );
    fixture.admission.installed.tick_events = 1;
    let ordinary = [ConditionV1::Ordinary, ConditionV1::Ordinary];
    let calm = ensemble_of(fixture.preview_id, fixture.parent, ordinary);
    assert_eq!(
        fixture.refused(&calm),
        rejected("an ensemble needs an adversarial condition")
    );
    let installed = fixture.admission.installed.clone();
    fixture
        .admission
        .installed
        .bindings
        .plugin_composition_digest = [9; 32];
    assert_eq!(fixture.refused(&fork), "IncompatibleProfile");
    let undeclared = rejected("a field is not declared by exactly one Driver");
    fixture.admission.installed = installed.clone();
    let colour = fixture.changed(|request| request.interventions[0].field = "colour".to_owned());
    assert_eq!(fixture.refused(&colour), undeclared);
    fixture.admission.installed.targets = vec![(7, "price".to_owned()), (8, "price".to_owned())];
    assert_eq!(fixture.refused(&fork), undeclared);
    fixture.admission.installed.targets = vec![(7, "price".to_owned()), (7, "price".to_owned())];
    let expected = fixture.expected(vec![vec![7]]);
    assert_eq!(fixture.admit(&fork), Ok(expected));
    fixture.admission.installed = installed;
    let stranger =
        fixture.changed(|request| request.interventions[0].target_entity_id = Ulid::from(9_u128));
    assert_eq!(
        fixture.refused(&stranger),
        rejected("a target is not intervenable")
    );
    let late = fixture.changed(|request| request.interventions[0].effective_tick = 11);
    let gapped = fixture.changed(|request| request.interventions[0].ordinal = 1);
    for request in [late, gapped] {
        assert_eq!(
            fixture.refused(&request),
            rejected("the Interventions are not admissible in this room and horizon")
        );
    }
}

/// A room's Plugin list of `named` pairs of name and version.
fn room_plugins(named: &[(&str, &str)]) -> Vec<RoomPluginRefV1> {
    named
        .iter()
        .map(|(plugin_id, version)| RoomPluginRefV1 {
            plugin_id: (*plugin_id).to_owned(),
            version: (*version).to_owned(),
        })
        .collect()
}

/// Participants of `kinds` under the entities 1, 2 and so on.
fn participants_of(kinds: &[RoomParticipantKindV1]) -> Vec<RoomParticipantV1> {
    (1_u128..)
        .zip(kinds)
        .map(|(id, kind)| RoomParticipantV1 {
            entity_id: EntityId::from_ulid(Ulid::from(id)),
            kind: *kind,
        })
        .collect()
}

#[test]
fn a_fork_needs_the_three_areas_one_society_and_area_fields_aimed_at_it() {
    use RoomParticipantKindV1::{Persona, Society};
    let areas = [
        ("gateway-world-actions", "0.1.0"),
        ("society-area-a", "0.1.0"),
        ("society-area-b", "0.1.0"),
        ("society-area-c", "0.1.0"),
    ];
    let one = participants_of(&[Persona, Society]);
    let checked = |named: &[(&str, &str)], participants: &[RoomParticipantV1], field, target| {
        let item = InterventionRequestV1 {
            field: String::from(field),
            target_entity_id: Ulid::from(target),
            ..price(1)
        };
        check_room(&room_plugins(named), participants, &[&[item]])
            .map_err(|error| format!("{error:?}"))
    };
    assert_eq!(checked(&areas, &one, "signal_a", 2_u128), Ok(()));
    assert_eq!(checked(&areas, &one, "price", 1), Ok(()));
    for field in ["signal_a", "signal_b", "signal_c"] {
        assert_eq!(
            checked(&areas, &one, field, 1),
            Err(rejected(
                "an area field targets a participant other than the society"
            ))
        );
    }
    let mut other_version = areas;
    other_version[1].1 = "0.2.0";
    for named in [&areas[..3], &other_version[..]] {
        assert_eq!(checked(named, &one, "price", 1), Err(rejected(NO_AREAS)));
    }
    for kinds in [&[Persona][..], &[Society, Society][..]] {
        assert_eq!(
            checked(&areas, &participants_of(kinds), "price", 1),
            Err(rejected(
                "the room does not have exactly one society participant"
            ))
        );
    }
}

#[test]
fn an_ensemble_of_one_condition_is_rejected() {
    let mut fixture = Forkable::over(StoreConfig::Memory);
    let pair = [ConditionV1::Ordinary, ConditionV1::Adversarial];
    let mut alone = ensemble_of(fixture.preview_id, fixture.parent, pair);
    if let CommitRequestV1::Ensemble(ensemble) = &mut alone {
        ensemble.forks.remove(0);
    }
    assert_eq!(
        fixture.refused(&alone),
        rejected("an ensemble needs two conditions")
    );
}

#[test]
fn an_inadmissible_request_is_rejected() {
    assert_shape_refusals(StoreConfig::Memory);
}

#[test]
fn an_inadmissible_request_is_rejected_over_sqlite() {
    assert_shape_refusals(StoreConfig::SqliteInMemory);
}

#[test]
fn a_failed_read_keeps_its_cause() {
    let frozen = FencedReadErrorV1::Read(ErasureHostErrorV1::AccessFrozen);
    assert_eq!(format!("{:?}", parent_refusal(frozen)), NOT_FOUND);
    let failed = FencedReadErrorV1::Read(ErasureHostErrorV1::AdapterFailure);
    let expected = AdmissionErrorV1::Preview(failed.into());
    assert_eq!(
        format!("{:?}", parent_refusal(failed)),
        format!("{expected:?}")
    );
    let parent = sources_refusal(CommitSourcesErrorV1::Parent(failed));
    assert_eq!(format!("{parent:?}"), format!("{expected:?}"));
    let room = CommitSourcesErrorV1::Room(
        crate::executor::counterfactual::commit::RoomSourcesErrorV1::NotFound,
    );
    assert_eq!(format!("{:?}", sources_refusal(room)), "Preview(Internal)");
    let internal = plan_refusal(CommitErrorV1::Internal);
    assert_eq!(format!("{internal:?}"), "Preview(Internal)");
    let not_found = AdmissionErrorV1::from(DecisionPreviewErrorV1::NotFound);
    assert_eq!(format!("{not_found:?}"), NOT_FOUND);
    let host = AdmissionErrorV1::from(ErasureHostErrorV1::ModeBindingStale);
    let stale = DecisionPreviewErrorV1::from(ErasureHostErrorV1::ModeBindingStale);
    assert_eq!(format!("{host:?}"), format!("Preview({stale:?})"));
}

fn command(request: CommitRequestV1) -> CommitCommandV1 {
    CommitCommandV1 {
        requester: RequesterV1 {
            principal_id: PRINCIPAL,
            actor: must(actor()).inner(),
            consent_epoch: 4,
            consent_decision_digest: [0x77; 32],
            consent_refs: ConsentRefsV1 {
                room: consent().inner(),
                grant: consent().inner(),
            },
            idempotency_key: b"key".to_vec(),
        },
        request,
        now: Instant::now(),
    }
}

/// Run `run` with the commit state and limits of an unused host.
fn with_commit_state<T>(run: impl FnOnce(&CommitStateV1<'_>, &CommitLimitsV1) -> T) -> T {
    let limits = CommitLimitsV1 {
        max_roots: 64,
        host_roots: Vec::new(),
        actor_root_events: 100,
        requests_events: 100,
    };
    let quota = Mutex::new(CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED));
    let timelines = RwLock::default();
    let state = CommitStateV1 {
        quota: &quota,
        timelines: &timelines,
    };
    run(&state, &limits)
}

fn commit(
    fixture: &mut Forkable,
    request: CommitRequestV1,
) -> Result<CommittedClaimV1, CommitRefusalV1> {
    let command = command(request);
    with_commit_state(|state, limits| {
        commit_admitted(
            &mut fixture.host,
            &fixture.admission,
            state,
            limits,
            &command,
        )
    })
}

/// Whether committing `request` would append.
fn appends(fixture: &mut Forkable, request: CommitRequestV1) -> bool {
    let command = command(request);
    with_commit_state(|state, limits| {
        commit_admitted_appends(
            &mut fixture.host,
            &fixture.admission,
            state,
            limits,
            &command,
        )
    })
}

fn assert_commit(config: StoreConfig) {
    let mut fixture = Forkable::over(config);
    let fork = fixture.fork();
    let installed = fixture.admission.installed.clone();
    fixture
        .admission
        .installed
        .bindings
        .plugin_composition_digest = [9; 32];
    assert!(!appends(&mut fixture, fork.clone()));
    let refused = commit(&mut fixture, fork.clone()).err();
    assert_eq!(
        format!("{refused:?}"),
        "Some(Admission(IncompatibleProfile))"
    );
    fixture.admission.installed = installed;
    assert!(appends(&mut fixture, fork.clone()));
    let committed = commit(&mut fixture, fork.clone());
    let retried = committed.as_ref().map(|claim| claim.retried).ok();
    assert_eq!(retried, Some(false));
    // An exact retry is answered from the claim, so it appends nothing.
    assert!(!appends(&mut fixture, fork));
    let other = fixture.changed(|request| request.label = "second".to_owned());
    let conflict = commit(&mut fixture, other).err();
    assert_eq!(format!("{conflict:?}"), "Some(Commit(IdempotencyConflict))");
}

#[test]
fn a_commit_checks_the_request_again() {
    assert_commit(StoreConfig::Memory);
}

#[test]
fn a_commit_checks_the_request_again_over_sqlite() {
    assert_commit(StoreConfig::SqliteInMemory);
}

fn assert_preview_digest(config: StoreConfig) {
    let mut fixture = Forkable::over(config);
    let actor = must(actor());
    let preview = EventId::from_ulid(fixture.preview_id);
    let read = must(read_preview(&mut fixture.host, preview, PRINCIPAL, actor));
    let expected = must(read.view).provenance_digest;
    assert_eq!(
        preview_digest(&mut fixture.host, fixture.preview_id, PRINCIPAL, actor)
            .map_err(|error| format!("{error:?}")),
        Ok(expected)
    );
    let unknown = preview_digest(&mut fixture.host, Ulid::from(9_u128), PRINCIPAL, actor);
    assert_eq!(format!("{:?}", unknown.err()), "Some(NotFound)".to_owned());
}

#[test]
fn the_preview_digest_is_the_one_the_preview_reads_with() {
    assert_preview_digest(StoreConfig::Memory);
}

#[test]
fn the_preview_digest_is_the_one_the_preview_reads_with_over_sqlite() {
    assert_preview_digest(StoreConfig::SqliteInMemory);
}
