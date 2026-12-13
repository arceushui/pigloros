//! The assembler over a real initialized domain, fed through `run_pass`.

use pos_core::community_lifecycle::{
    CommunityAbortReasonV1 as Reason, CommunityAbortV1, CommunityDurableProfileV1,
    CommunityLifecycleErrorV1 as Error, CommunityMetadataPolicyV1, CommunityNativeNodeReferenceV1,
    CommunityPassFrontierV1, CommunityPassKeyV1, CommunityPreparedInvocationInputV1,
    CommunityProfileMemberV1, CommunityScopeMemberV1, CommunityTypedInputRefV1, TimelinePositionV1,
};
use pos_core::{AuthorityTrustRootSealV1, ErasureArtifactClassV1, Hash, TimelineId};
use pos_crypto::plugin_execution::DeterministicBudgetV1;

use super::super::tests::{limits, prepared};
use super::super::{
    CommunityDrivenPassV1, CommunityFixtureFailureV1, CommunityFixtureWorkerV1,
    CommunityPassAuthorityV1, CommunityPassRunOutcomeV1, CommunityPassWorkerV1,
    CommunityWorkerLimitsV1,
};
use super::view::selected_passes;
use super::{
    steps_of, CommunityAssembledPassV1, CommunityPassMemberSuppliedV1,
    CommunityPassMintedSuppliedV1, CommunityPassObservationSuppliedV1, CommunityPassSuppliedV1,
};
use crate::community::pass_planner::tests::metadata;
use crate::community::pass_planner::{
    plan_community_pass_v1, CommunityPassInstallationV1, CommunityPassObservationUseV1,
    CommunityPassPlanV1, CommunityPassRequestV1,
};
use crate::community::pass_publish::tests::materialization::{minting_burn_as, minting_reserve};
use crate::community::pass_publish::tests::{publication, reference, Case, OPERATION, SAMPLE};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::{
    CommunityMintedObservationV1, CommunityObservationPublicationV1, CommunityObservationSourcesV1,
    MemoryCommunityDomainV1,
};
use crate::community_initialization_fixture::{
    hash, other_timeline, target, Bootstrapped, Fallible, Roster, HORIZON, SCHEMA,
};

/// The trust-root seal of the test composition.
const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

type TestResult = Fallible<()>;

pub(in crate::community) const STATE_LIMITS: [u64; 2] = [64, 64];

/// The request of a first pass: nothing has stepped yet.
pub(in crate::community) const REQUEST: CommunityPassRequestV1 = CommunityPassRequestV1 {
    tick: 1,
    simulation_time: 10,
    reservation_sample_micros: SAMPLE,
};

/// What the host supplies besides the observation.
pub(in crate::community) struct Scene {
    pub(in crate::community) refs: Vec<CommunityTypedInputRefV1<'static>>,
    /// The refs of the second member, when they differ.
    pub(in crate::community) alt: Vec<CommunityTypedInputRefV1<'static>>,
    pub(in crate::community) consumes: bool,
    pub(in crate::community) request: CommunityPassRequestV1,
    pub(in crate::community) control: Vec<[u8; 16]>,
    pub(in crate::community) timeline: TimelineId,
    /// The roster indices the host supplies a step for.
    pub(in crate::community) steps: Vec<usize>,
    /// The `provenance_root` of each member's CIN1, by roster index, when
    /// the host names one.
    pub(in crate::community) roots: Vec<[u8; 32]>,
}

impl Scene {
    pub(in crate::community) fn standard() -> Self {
        Self {
            refs: Vec::new(),
            alt: Vec::new(),
            consumes: false,
            request: REQUEST,
            control: vec![[0x71; 16], [0x72; 16]],
            timeline: target(),
            steps: vec![0, 1],
            roots: Vec::new(),
        }
    }
}

/// The CMB1 digests of the roster, which the view reads from the CGI1.
pub(in crate::community) fn member_digests(
    domain: &MemoryCommunityDomainV1,
) -> Fallible<Vec<Hash>> {
    let read = domain.pass_read(target())?;
    let digests = read
        .view()
        .members
        .iter()
        .map(|member| member.member_binding_digest)
        .collect();
    Ok(digests)
}

fn limits_of(bytes: u64) -> CommunityWorkerLimitsV1 {
    let base = limits();
    CommunityWorkerLimitsV1 {
        effective: DeterministicBudgetV1 {
            state_bytes: bytes,
            ..base.effective
        },
        ..base
    }
}

pub(in crate::community) fn members_of<'a>(
    digests: &[Hash],
    scene: &'a Scene,
) -> Fallible<Vec<CommunityPassMemberSuppliedV1<'a>>> {
    scene
        .steps
        .iter()
        .map(|index| {
            let held = *prepared(100 + u8::try_from(*index)?)?.as_input();
            Ok(CommunityPassMemberSuppliedV1 {
                roster_index: *index,
                prepared: CommunityPreparedInvocationInputV1 {
                    member_binding_digest: *digests.get(*index).ok_or("a member")?,
                    simulation_time: scene.request.simulation_time,
                    provenance_root: scene
                        .roots
                        .get(*index)
                        .copied()
                        .unwrap_or(held.provenance_root),
                    timeline_position: TimelinePositionV1 {
                        timeline_id: scene.timeline.inner().to_bytes(),
                        ..held.timeline_position
                    },
                    prior_state_schema_digest: *SCHEMA.as_bytes(),
                    ..held
                },
                step_inputs: if *index == 1 && !scene.alt.is_empty() {
                    &scene.alt
                } else {
                    &scene.refs
                },
                consumes_minted_observation: scene.consumes,
                limits: limits_of(STATE_LIMITS[*index]),
            })
        })
        .collect()
}

/// The host's values for the pass over `scene` and its `members`.
fn supplied_of<'a>(
    (profile, policy): (
        &'a CommunityDurableProfileV1<'a>,
        &'a CommunityMetadataPolicyV1,
    ),
    scene: &'a Scene,
    members: &'a [CommunityPassMemberSuppliedV1<'a>],
) -> CommunityPassSuppliedV1<'a> {
    let publication = publication(profile, policy);
    CommunityPassSuppliedV1 {
        installation: CommunityPassInstallationV1 {
            profile,
            state_limit_bytes: &STATE_LIMITS,
        },
        context: publication.context,
        timeline: scene.timeline,
        request: scene.request,
        reservation_operation_id: OPERATION,
        metadata_request_digest: publication.metadata_request_digest,
        roster_digest: hash(81),
        authority_request_digest: hash(88),
        source_closure_digest: hash(89),
        requested_evidence_horizon: 1_001,
        metadata_key: [0x61; 16],
        failure_cohort_key: [0x62; 16],
        trace_cohort_keys: [[0x65; 16], [0x66; 16]],
        members,
        control_operation_ids: &scene.control,
    }
}

/// The Run half's driver over `scene`, reusing the retained observation.
pub(in crate::community) fn driven_reused(
    case: &mut Case<'_>,
    scene: &Scene,
) -> Fallible<CommunityDrivenPassV1> {
    let Case {
        domain,
        profile,
        policy,
        ..
    } = case;
    let digests = member_digests(&domain.world.domain)?;
    let members = members_of(&digests, scene)?;
    let supplied = supplied_of((profile, policy), scene, &members);
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    let world = &mut domain.world;
    world
        .domain
        .drive_pass(
            &SEAL,
            (supplied, observation),
            CommunityPassAuthorityV1 {
                lifecycle: &mut world.authority,
                metadata: &mut domain.metadata,
            },
            (&mut CommunityFixtureWorkerV1::new(), &mut || true),
        )?
        .ok_or_else(|| "a due pass".into())
}

/// The pass `case` assembles over `scene` and `observation`, handed to
/// `check` with the domain.
pub(in crate::community) fn assembled<R>(
    case: &mut Case<'_>,
    scene: &Scene,
    observation: CommunityPassObservationSuppliedV1<'_>,
    check: impl FnOnce(&mut Bootstrapped, Option<CommunityAssembledPassV1<'_>>) -> R,
) -> Fallible<Result<R, Error>> {
    let Case {
        domain,
        profile,
        policy,
        ..
    } = case;
    let digests = member_digests(&domain.world.domain)?;
    let members = members_of(&digests, scene)?;
    let supplied = supplied_of((profile, policy), scene, &members);
    let assembled = domain.world.domain.assemble_pass(supplied, observation);
    Ok(assembled.map(|assembled| check(domain, assembled)))
}

/// `assembled` through `run_pass` over `domain`.
fn run_assembled<W: CommunityPassWorkerV1>(
    domain: &mut Bootstrapped,
    assembled: CommunityAssembledPassV1<'_>,
    worker: &mut W,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    assembled.with_run(|run| {
        let world = &mut domain.world;
        world.domain.run_pass(
            &SEAL,
            run,
            CommunityPassAuthorityV1 {
                lifecycle: &mut world.authority,
                metadata: &mut domain.metadata,
            },
            worker,
            &mut || true,
        )
    })
}

/// One call: assemble over `scene` and `observation`, then run.
fn drive<W: CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    scene: &Scene,
    observation: CommunityPassObservationSuppliedV1<'_>,
    worker: &mut W,
) -> Fallible<Result<CommunityPassRunOutcomeV1, Error>> {
    let ran = assembled(case, scene, observation, |domain, assembled| {
        assembled.map(|assembled| run_assembled(domain, assembled, worker))
    })?;
    match ran {
        Ok(Some(outcome)) => Ok(outcome),
        Ok(None) => Err("a due pass".into()),
        Err(error) => Ok(Err(error)),
    }
}

/// [`drive`] reusing the retained observation.
pub(in crate::community) fn drive_reused<W: CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    scene: &Scene,
    worker: &mut W,
) -> Fallible<Result<CommunityPassRunOutcomeV1, Error>> {
    let observation = CommunityPassObservationSuppliedV1::Reused(reference());
    drive(case, scene, observation, worker)
}

fn status(case: &Case<'_>) -> Option<CommunityPassStatusV1> {
    case.domain.world.domain.pass_status(target(), OPERATION)
}

fn released(case: &Case<'_>) -> bool {
    case.domain.world.domain.enter_context().is_ok()
}

/// Run `check` over a fresh case and its roster rows.
fn with_case<R>(
    check: impl FnOnce(&mut Case<'_>, &[CommunityProfileMemberV1<'_>]) -> Fallible<R>,
) -> Fallible<R> {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    case.install(HORIZON, HORIZON);
    check(&mut case, &rows)
}

/// Run `check` over a fresh case.
fn scene(check: impl FnOnce(&mut Case<'_>) -> TestResult) -> TestResult {
    with_case(|case, _| check(case))
}

#[test]
fn every_due_member_runs_and_the_pass_stays_reserved() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive_reused(case, &Scene::standard(), &mut worker)??;
        let CommunityPassRunOutcomeV1::Workers(outputs) = outcome else {
            return Err("workers".into());
        };
        assert_eq!(outputs.len(), 2);
        assert_eq!(worker.invoked(), [0, 1]);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(case.domain.world.domain.pass_is_live(target(), OPERATION));
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn the_assembled_run_carries_the_derived_demand_of_the_due_members() -> TestResult {
    scene(|case| {
        let observation = CommunityPassObservationSuppliedV1::Reused(reference());
        let facts = assembled(case, &Scene::standard(), observation, |_, assembled| {
            assembled.ok_or("a due pass").map(|assembled| {
                assembled.with_run(|run| {
                    let input = &run.reserve.input;
                    (
                        run.requests.len(),
                        input.pass.members.len(),
                        input.pass.trace_rows,
                        input.failure_reserve,
                    )
                })
            })
        })??;
        assert_eq!(facts?, (2, 2, 3, 6));
        Ok(())
    })
}

#[test]
fn a_failed_invocation_aborts_the_pass_under_the_assembled_scope() -> TestResult {
    scene(|case| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let outcome = drive_reused(case, &Scene::standard(), &mut worker)??;
        let CommunityPassRunOutcomeV1::Aborted(receipt) = outcome else {
            return Err("an Abort".into());
        };
        let abort = CommunityAbortV1::from_canonical_cbor(receipt.abort())?;
        assert!(matches!(
            abort.as_input().reason,
            Reason::ValidatedInvocationFailure
        ));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_due_member_without_a_supplied_step_is_refused() -> TestResult {
    scene(|case| {
        let scene = Scene {
            steps: vec![0],
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_reused(case, &scene, &mut worker)?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_timeline_with_no_selected_state_is_unavailable() -> TestResult {
    scene(|case| {
        let scene = Scene {
            timeline: other_timeline(),
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_reused(case, &scene, &mut worker)?;
        assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
        Ok(())
    })
}

#[test]
fn a_domain_without_installed_horizons_is_unavailable() -> TestResult {
    scene(|case| {
        case.domain.world.domain.pass_horizons = None;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_reused(case, &Scene::standard(), &mut worker)?;
        assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_pass_with_a_stale_request_is_refused_by_the_planner() -> TestResult {
    scene(|case| {
        let scene = Scene {
            request: CommunityPassRequestV1 {
                reservation_sample_micros: HORIZON,
                ..REQUEST
            },
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_reused(case, &scene, &mut worker)?;
        assert_eq!(result.err(), Some(Error::EvidenceExpired));
        Ok(())
    })
}

/// A native ref other than the retained observation, with one scope row.
fn read_ref(case: &mut Case<'_>, node: u32) -> Fallible<CommunityTypedInputRefV1<'static>> {
    let native = CommunityNativeNodeReferenceV1 {
        node_ordinal: node,
        ..reference()
    };
    register(case, CommunityTypedInputRefV1::Native(native))
}

/// `input` with one scope row the domain reads for it.
pub(in crate::community) fn register(
    case: &mut Case<'_>,
    input: CommunityTypedInputRefV1<'static>,
) -> Fallible<CommunityTypedInputRefV1<'static>> {
    let row = CommunityScopeMemberV1 {
        scope_reference: hash(0x44),
        source_timeline: target(),
        owner_reference: hash(0x45),
        retention_lease_reference: hash(0x46),
        not_after_micros: HORIZON,
    };
    case.domain
        .world
        .domain
        .pass_states
        .get_mut(&target())
        .ok_or("state")?
        .scope_rows
        .insert(input.digest(), vec![row]);
    Ok(input)
}

#[test]
fn the_steps_refs_are_bound_with_the_rows_the_domain_reads_for_them() -> TestResult {
    scene(|case| {
        let held = read_ref(case, 2)?;
        let scene = Scene {
            refs: vec![held, metadata(1)],
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive_reused(case, &scene, &mut worker)??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        Ok(())
    })
}

/// The quote digest the planner gives `members` over `sources`.
fn quote_digest(
    domain: &MemoryCommunityDomainV1,
    installation: CommunityPassInstallationV1<'_>,
    (members, request): (&[CommunityPassMemberSuppliedV1<'_>], CommunityPassRequestV1),
    sources: &CommunityObservationSourcesV1,
) -> Fallible<Hash> {
    let read = domain.pass_read(target())?;
    let CommunityPassPlanV1::Due(due) =
        plan_community_pass_v1(domain, installation, read.view(), request)?
    else {
        return Err("a due pass".into());
    };
    let usage = CommunityPassObservationUseV1::Minted(sources);
    Ok(due
        .quote(domain, &steps_of(members), usage)?
        .quote()
        .quote()
        .digest())
}

/// The quote digest the planner gives the members over `sources`.
fn budget_of(
    case: &Case<'_>,
    scene: &Scene,
    sources: &CommunityObservationSourcesV1,
) -> Fallible<Hash> {
    let domain = &case.domain.world.domain;
    let digests = member_digests(domain)?;
    let members = members_of(&digests, scene)?;
    let installation = CommunityPassInstallationV1 {
        profile: &case.profile,
        state_limit_bytes: &STATE_LIMITS,
    };
    quote_digest(domain, installation, (&members, scene.request), sources)
}

/// What a minting Reserve published.
struct Staged {
    sources: CommunityObservationSourcesV1,
    token: CommunityMintedObservationV1,
    publication: CommunityObservationPublicationV1,
}

/// The materialization the host staged and the Reserve it priced.
fn staged(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    scene: &Scene,
) -> Fallible<Staged> {
    let (sources, plan) = minting_burn_as(case, rows, false)?;
    let budget = budget_of(case, scene, &sources)?;
    let (input, publication) = minting_reserve(case, &sources, (plan, budget))?;
    let token = input.minted.ok_or("a token")?;
    Ok(Staged {
        sources,
        token,
        publication,
    })
}

/// A minting pass over the scene `make` builds, run.
fn mint(
    make: impl FnOnce(&mut Case<'_>) -> Fallible<Scene>,
) -> Fallible<(CommunityPassRunOutcomeV1, bool)> {
    with_case(|case, rows| {
        let scene = &make(case)?;
        let Staged {
            sources,
            token,
            publication,
        } = staged(case, rows, scene)?;
        let observation =
            CommunityPassObservationSuppliedV1::Minted(Box::new(CommunityPassMintedSuppliedV1 {
                sources: &sources,
                token,
                publication,
            }));
        let outcome = drive(
            case,
            scene,
            observation,
            &mut CommunityFixtureWorkerV1::new(),
        )??;
        Ok((outcome, released(case)))
    })
}

#[test]
fn a_minting_pass_reserves_its_materialization_and_runs_its_members() -> TestResult {
    let (outcome, released) = mint(|_| Ok(Scene::standard()))?;
    assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
    assert!(released);
    Ok(())
}

#[test]
fn a_member_that_consumes_the_minted_observation_binds_its_ref() -> TestResult {
    let (outcome, released) = mint(|_| {
        Ok(Scene {
            refs: vec![metadata(1)],
            consumes: true,
            ..Scene::standard()
        })
    })?;
    assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
    assert!(released);
    Ok(())
}

#[test]
fn the_minted_ref_is_ordered_after_an_older_native_step_ref() -> TestResult {
    let (outcome, _) = mint(|case| {
        Ok(Scene {
            refs: vec![read_ref(case, 2)?],
            consumes: true,
            ..Scene::standard()
        })
    })?;
    assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
    Ok(())
}

#[test]
fn members_with_refs_in_descending_order_are_bound_in_canonical_order() -> TestResult {
    scene(|case| {
        let (low, high) = (read_ref(case, 2)?, read_ref(case, 3)?);
        let scene = Scene {
            refs: vec![high],
            alt: vec![low],
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive_reused(case, &scene, &mut worker)??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        Ok(())
    })
}

#[test]
fn refs_of_every_kind_are_bound_in_the_order_the_cpv1_requires() -> TestResult {
    scene(|case| {
        let artifact = register(
            case,
            CommunityTypedInputRefV1::Artifact {
                owner_reference: hash(20),
                artifact_class: ErasureArtifactClassV1::TimelineReplay,
                artifact_digest: hash(21),
                registration_address: hash(22),
                source_scope_binding_digest: hash(23),
            },
        )?;
        let genesis = CommunityTypedInputRefV1::SourceGenesis {
            timeline: target(),
            genesis_chain_hash: hash(30),
        };
        let scene = Scene {
            refs: vec![genesis, metadata(1), artifact],
            ..Scene::standard()
        };
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive_reused(case, &scene, &mut worker)??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        Ok(())
    })
}

#[test]
fn a_pass_left_reserved_refuses_the_next_assembly() -> TestResult {
    scene(|case| {
        let mut worker = CommunityFixtureWorkerV1::new();
        drive_reused(case, &Scene::standard(), &mut worker)??;
        let observation = CommunityPassObservationSuppliedV1::Reused(reference());
        let again = assembled(case, &Scene::standard(), observation, |_, run| {
            run.is_some()
        })?;
        assert_eq!(again, Err(Error::PassUnresolved));
        Ok(())
    })
}

#[test]
fn a_state_of_another_generation_is_not_admitted_by_the_initialization() -> TestResult {
    scene(|case| {
        case.domain
            .world
            .domain
            .pass_states
            .get_mut(&target())
            .ok_or("state")?
            .generation = [0x99; 16];
        let read = case.domain.world.domain.pass_read(target());
        assert_eq!(read.err(), Some(Error::EvidenceUnavailable));
        Ok(())
    })
}

#[test]
fn an_initialization_is_admitted_for_its_own_timeline_only() -> TestResult {
    scene(|case| {
        let domain = &mut case.domain.world.domain;
        let generation = domain.pass_states.get(&target()).ok_or("state")?.generation;
        let key = *domain
            .initializations
            .keys()
            .next()
            .ok_or("an initialization")?;
        let moved = domain
            .initializations
            .remove(&key)
            .ok_or("an initialization")?;
        domain
            .initializations
            .insert((other_timeline(), key.1), moved);
        let own = domain.admitting_initialization(target(), generation);
        assert_eq!(own.err(), Some(Error::EvidenceUnavailable));
        assert!(domain
            .admitting_initialization(other_timeline(), generation)
            .is_ok());
        Ok(())
    })
}

fn key(generation: u8, ordinal: u64) -> Fallible<CommunityPassKeyV1> {
    Ok(CommunityPassKeyV1::new(
        target(),
        [generation; 16],
        ordinal,
    )?)
}

#[test]
fn the_passes_up_to_the_frontier_are_taken_in_ordinal_order_of_their_generation() -> TestResult {
    let passes = [
        (key(1, 3)?, 'c'),
        (key(1, 1)?, 'a'),
        (key(2, 2)?, 'x'),
        (key(1, 2)?, 'b'),
        (key(1, 9)?, 'z'),
    ];
    let committed = CommunityPassFrontierV1::Committed(key(1, 3)?);
    assert_eq!(selected_passes(passes, [1; 16], committed), ['a', 'b', 'c']);
    assert!(selected_passes(passes, [1; 16], CommunityPassFrontierV1::Initial).is_empty());
    Ok(())
}

/// The facts of the view the planner reads.
pub(in crate::community) struct ViewFacts {
    pub(in crate::community) tick: Option<u64>,
    pub(in crate::community) simulation_time: Option<u64>,
    pub(in crate::community) last_steps: Vec<Option<u64>>,
    pub(in crate::community) root_not_after_micros: u64,
}

/// T's view as the assembler reads it.
pub(in crate::community) fn view_facts(
    domain: &MemoryCommunityDomainV1,
) -> Result<ViewFacts, Error> {
    domain.pass_read(target()).map(|read| {
        let view = read.view();
        ViewFacts {
            tick: view.host_progress.host_tick(),
            simulation_time: view.host_progress.simulation_time(),
            last_steps: view
                .members
                .iter()
                .map(|member| member.last_step_simulation_time)
                .collect(),
            root_not_after_micros: view.selected_root_not_after_micros,
        }
    })
}

#[test]
fn a_timeline_that_exhausted_its_pass_ordinals_cannot_be_read() -> TestResult {
    scene(|case| {
        case.domain
            .world
            .domain
            .pass_states
            .get_mut(&target())
            .ok_or("state")?
            .highest_pass_ordinal = u64::MAX;
        let read = case.domain.world.domain.pass_read(target());
        assert_eq!(read.err(), Some(Error::CapacityExhausted));
        Ok(())
    })
}

#[test]
fn a_timeline_whose_metadata_key_is_gone_cannot_be_read() -> TestResult {
    scene(|case| {
        let domain = &mut case.domain.world.domain;
        let keys: Vec<_> = domain
            .initializations
            .values()
            .map(|committed| committed.metadata_key)
            .collect();
        for key in keys {
            domain.keys.remove(&key);
        }
        let read = domain.pass_read(target());
        assert_eq!(read.err(), Some(Error::EvidenceUnavailable));
        Ok(())
    })
}
