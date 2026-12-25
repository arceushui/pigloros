//! The pipeline from the guard to the end of the worker loop, over a real
//! initialized domain, the Reserve writer and the failure Abort.

use pos_core::community_lifecycle::{
    community_observation_materialization_id_v1, community_prepared_input_set_digest_v1,
    CommunityAbortReasonV1 as Reason, CommunityAbortV1, CommunityArtifactOperationV1,
    CommunityBudgetQuoteV1, CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityOriginalProvenanceInputV1, CommunityOriginalProvenanceV1, CommunityPassKeyV1,
    CommunityPluginHostErrorV1 as HostError, CommunityPreparedInvocationInputV1,
    CommunityPreparedInvocationV1, CommunityProfileMemberV1, CommunityScopeBindingInputV1,
    CommunityScopeBindingV1, CommunityScopeCoverageRowV1, CommunityScopeCoverageRowsV1,
    CommunityScopeMemberV1, CommunityScopeMembersV1, CommunityTypedInputRefV1,
    CommunityTypedInputRefsV1, ComponentTrapClassV1, TimelinePositionV1,
};
use pos_core::{AuthorityTrustRootSealV1, TimelineId};
use pos_crypto::plugin_execution::DeterministicBudgetV1;

use super::super::tests::{closes_at, declared, limits, prepared};
use super::super::{
    CommunityFixtureFailureV1, CommunityFixtureWorkerV1, CommunityPassWorkerOutputV1,
    CommunityPassWorkerV1, CommunityWorkerFailureV1, CommunityWorkerLimitsV1,
    CommunityWorkerRequestV1,
};
use super::{
    CommunityPassAbortInputV1, CommunityPassAuthorityV1, CommunityPassPlanInputV1,
    CommunityPassReserveV1, CommunityPassRunOutcomeV1, CommunityPassRunV1,
};
use crate::community::pass_abort::CommunityPassAbortScopeV1;
use crate::community::pass_planner::tests::{metadata, minted_sources};
use crate::community::pass_planner::{
    plan_community_pass_v1, CommunityPassInstallationV1, CommunityPassMemberViewV1,
    CommunityPassObservationUseV1, CommunityPassPlanV1, CommunityPassRequestV1,
    CommunityPassStepInputsV1, CommunityPassViewV1,
};
use crate::community::pass_publish::tests::abort::abort;
use crate::community::pass_publish::tests::materialization::{
    grouped_token, minting_burn_as, minting_reserve,
};
use crate::community::pass_publish::tests::{publication, reference, Case, OPERATION, SAMPLE};
use crate::community::pass_record::CommunityPassStatusV1;
use crate::community::pass_writer::{CommunityMintedObservationV1, CommunityReserveInputV1};
use crate::community::{CommunityObservationPublicationV1, CommunityObservationSourcesV1};
use crate::community_initialization_fixture::{
    hash, metadata_authority, metadata_registry, target, Fallible, Roster, GENERATION, HORIZON,
};

/// The trust-root seal of the test composition.
const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

type TestResult = Fallible<()>;

/// The CMB1 digests of the two due members, which the Reserve facts name.
const MEMBERS: [u8; 2] = [100, 101];

/// The pass scope bytes a live call holds.
#[derive(Clone)]
struct ScopeBytes {
    csb1: Vec<u8>,
    cpv1: Vec<u8>,
    cbq1: Vec<u8>,
    digests: [pos_core::Hash; 3],
    maxima: [u64; 3],
    /// What the CSB1 and CPV1 were built from, to build them again over
    /// another input identity.
    recipe: Option<(CommunityBudgetQuoteV1, [Option<pos_core::Hash>; 2], Shape)>,
}

/// What the CSB1 and CPV1 of a pass carry besides their digests.
#[derive(Clone)]
struct Shape {
    /// The input identity both records carry, unless pinned.
    identity: pos_core::Hash,
    /// The identities the CSB1 and the CPV1 keep whatever the Reserve's.
    pinned: [Option<pos_core::Hash>; 2],
    /// The incarnations the CSB1 and the CPV1 keep whatever the store's.
    pinned_incarnation: [Option<[u8; 16]>; 2],
    /// The pass ordinals the CSB1 and the CPV1 keep whatever the next one.
    pinned_ordinal: [Option<u64>; 2],
    incarnation: [u8; 16],
    ordinal: u64,
    policy: pos_core::Hash,
    rule_bundle: pos_core::Hash,
    /// The horizons the CSB1 and the CPV1 carry.
    horizon: [u64; 2],
    /// The Timeline and generation the CSB1 and the CPV1 and their operation
    /// keys carry.
    scope_frame: (TimelineId, [u8; 16]),
    provenance_frame: (TimelineId, [u8; 16]),
    members: Vec<CommunityScopeMemberV1>,
    coverage: Vec<CommunityScopeCoverageRowV1>,
    refs: Vec<CommunityTypedInputRefV1<'static>>,
}

impl Shape {
    /// The contents a pass of `case` has.
    fn standard(case: &Case<'_>) -> Self {
        let domain = &case.domain.world.domain;
        let highest = domain
            .pass_states
            .get(&target())
            .map_or(0, |state| state.highest_pass_ordinal);
        Self {
            identity: hash(90),
            pinned: [None, None],
            pinned_incarnation: [None, None],
            pinned_ordinal: [None, None],
            incarnation: domain.store_incarnation(),
            ordinal: highest + 1,
            policy: case.profile.as_input().source_catalogue_digest,
            rule_bundle: case.profile.as_input().execution_profile_digest,
            horizon: [HORIZON; 2],
            scope_frame: (target(), GENERATION),
            provenance_frame: (target(), GENERATION),
            members: Vec::new(),
            coverage: Vec::new(),
            refs: Vec::new(),
        }
    }
}

impl ScopeBytes {
    fn new(case: &Case<'_>, quote: &CommunityBudgetQuoteV1) -> Fallible<Self> {
        Self::linked(case, quote, [None, None])
    }

    /// The scope bytes whose CPV1 names `links` in place of the quote and
    /// scope binding it should chain to.
    fn linked(
        case: &Case<'_>,
        quote: &CommunityBudgetQuoteV1,
        links: [Option<pos_core::Hash>; 2],
    ) -> Fallible<Self> {
        Self::shaped(quote, links, &Shape::standard(case))
    }

    /// [`Self::linked`] over the CSB1 and CPV1 contents of `shape`.
    fn shaped(
        quote: &CommunityBudgetQuoteV1,
        links: [Option<pos_core::Hash>; 2],
        shape: &Shape,
    ) -> Fallible<Self> {
        let key = |(timeline, generation): (TimelineId, [u8; 16]), ordinal: u64| -> Fallible<_> {
            Ok(CommunityArtifactOperationV1::Pass(CommunityPassKeyV1::new(
                timeline, generation, ordinal,
            )?))
        };
        let scope = CommunityScopeBindingV1::new(CommunityScopeBindingInputV1 {
            store_incarnation: shape.pinned_incarnation[0].unwrap_or(shape.incarnation),
            timeline: shape.scope_frame.0,
            generation: shape.scope_frame.1,
            operation: key(
                shape.scope_frame,
                shape.pinned_ordinal[0].unwrap_or(shape.ordinal),
            )?,
            input_identity: shape.pinned[0].unwrap_or(shape.identity),
            coverage_rows: CommunityScopeCoverageRowsV1::from_rows(&shape.coverage),
            scope_members: CommunityScopeMembersV1::from_members(&shape.members),
            policy_revision: shape.policy,
            evidence_not_after_micros: shape.horizon[0],
        })?;
        let provenance = CommunityOriginalProvenanceV1::new(CommunityOriginalProvenanceInputV1 {
            store_incarnation: shape.pinned_incarnation[1].unwrap_or(shape.incarnation),
            timeline: shape.provenance_frame.0,
            generation: shape.provenance_frame.1,
            operation: key(
                shape.provenance_frame,
                shape.pinned_ordinal[1].unwrap_or(shape.ordinal),
            )?,
            input_identity: shape.pinned[1].unwrap_or(shape.identity),
            scope_binding_digest: links[1].unwrap_or_else(|| scope.digest()),
            source_root_refs: CommunityTypedInputRefsV1::from_references(&shape.refs),
            rule_bundle_digest: shape.rule_bundle,
            budget_identity: links[0].unwrap_or_else(|| quote.digest()),
            evidence_not_after_micros: shape.horizon[1],
        })?;
        Ok(Self {
            csb1: scope.to_canonical_cbor().to_vec(),
            cpv1: provenance.to_canonical_cbor().to_vec(),
            cbq1: quote.to_canonical_cbor().to_vec(),
            digests: [quote.digest(), scope.digest(), provenance.digest()],
            maxima: [
                quote.as_input().maximum_required_nodes,
                quote.as_input().maximum_required_edges,
                quote.as_input().maximum_required_bytes,
            ],
            recipe: Some((quote.clone(), links, shape.clone())),
        })
    }

    /// These scope bytes over the input identity `identity`: the CSB1 and
    /// CPV1 are built again, and the CBQ1 stays as it is.
    fn at(&self, identity: pos_core::Hash) -> Fallible<Self> {
        let Some((quote, links, shape)) = &self.recipe else {
            return Ok(self.clone());
        };
        let shape = Shape {
            identity,
            ..shape.clone()
        };
        let mut rebuilt = Self::shaped(quote, *links, &shape)?;
        rebuilt.cbq1.clone_from(&self.cbq1);
        Ok(rebuilt)
    }

    fn unset() -> Self {
        Self {
            csb1: Vec::new(),
            cpv1: Vec::new(),
            cbq1: Vec::new(),
            digests: [pos_core::Hash::zero(); 3],
            maxima: [0; 3],
            recipe: None,
        }
    }

    fn scope(&self) -> CommunityPassAbortScopeV1<'_> {
        CommunityPassAbortScopeV1 {
            csb1: &self.csb1,
            cpv1: &self.cpv1,
            cbq1: &self.cbq1,
        }
    }
}

/// What a call reads that is not the domain's: T's selected state, the
/// members' invocations and the failure Abort's inputs.
struct Parts {
    progress: CommunityHostProgressV1,
    members: Vec<CommunityPassMemberViewV1>,
    /// The due members' invocations the planner's steps carry, in due order.
    prepared: Vec<CommunityPreparedInvocationV1<'static>>,
    /// The invocations the requests carry.
    asked: Vec<CommunityPreparedInvocationV1<'static>>,
    /// The roster index of each request.
    indices: Vec<usize>,
    /// The State limit each request carries.
    state_bytes: u64,
    bytes: std::cell::RefCell<ScopeBytes>,
    /// The quote's erasure rows, own keys and scope set digest.
    demanded: Demanded,
    control_ids: Vec<[u8; 16]>,
    unresolved: bool,
    steps: usize,
    /// The refs every step reads.
    refs: Vec<CommunityTypedInputRefV1<'static>>,
    /// Whether the steps consume the minted observation.
    consumes: bool,
}

fn generation(case: &Case<'_>) -> Fallible<[u8; 16]> {
    Ok(case
        .domain
        .world
        .domain
        .pass_states
        .get(&target())
        .ok_or("state")?
        .generation)
}

fn progress(case: &Case<'_>) -> Fallible<CommunityHostProgressV1> {
    Ok(CommunityHostProgressV1::new(
        target(),
        generation(case)?,
        None,
        None,
    )?)
}

fn member_views() -> Vec<CommunityPassMemberViewV1> {
    MEMBERS
        .iter()
        .map(|member| CommunityPassMemberViewV1 {
            member_binding_digest: hash(*member),
            last_step_simulation_time: None,
        })
        .collect()
}

/// The invocation of `member` at the request's simulation time, on the
/// pass's Timeline.
fn framed(member: u8) -> Fallible<CommunityPreparedInvocationV1<'static>> {
    let held = *prepared(member)?.as_input();
    Ok(CommunityPreparedInvocationV1::new(
        CommunityPreparedInvocationInputV1 {
            simulation_time: REQUEST.simulation_time,
            timeline_position: TimelinePositionV1 {
                timeline_id: target().inner().to_bytes(),
                ..held.timeline_position
            },
            ..held
        },
    )?)
}

fn prepared_pair() -> Fallible<Vec<CommunityPreparedInvocationV1<'static>>> {
    Ok(vec![framed(MEMBERS[0])?, framed(MEMBERS[1])?])
}

/// The prepared invocations as the planner's steps, `count` of them.
fn steps_of<'a>(
    prepared: &'a [CommunityPreparedInvocationV1<'static>],
    count: usize,
    (refs, consumes): StepRefs<'a>,
) -> Vec<CommunityPassStepInputsV1<'a>> {
    prepared
        .iter()
        .take(count)
        .map(|prepared| CommunityPassStepInputsV1 {
            prepared_invocation: *prepared.as_input(),
            step_inputs: refs,
            consumes_minted_observation: consumes,
        })
        .collect()
}

/// The refs every step reads, and whether it consumes the minted observation.
type StepRefs<'a> = (&'a [CommunityTypedInputRefV1<'static>], bool);

const STATE_LIMITS: [u64; 2] = [64, 64];

fn plan_view<'a>(
    progress: &'a CommunityHostProgressV1,
    members: &'a [CommunityPassMemberViewV1],
    unresolved_pass: bool,
) -> CommunityPassViewV1<'a> {
    CommunityPassViewV1 {
        host_progress: progress,
        members,
        operation_active: false,
        unresolved_pass,
        selected_root_not_after_micros: HORIZON,
    }
}

const REQUEST: CommunityPassRequestV1 = CommunityPassRequestV1 {
    tick: 1,
    simulation_time: 10,
    reservation_sample_micros: SAMPLE,
};

/// The facts of the planner's demand that the Reserve carries.
struct Demanded {
    pass_rows: u64,
    own_keys: u64,
    scope_set_digest: pos_core::Hash,
}

/// The CBQ1 the planner quotes for the due members `prepared` over
/// `observation`, and its demand.
fn planned_quote(
    case: &Case<'_>,
    (progress, members): (&CommunityHostProgressV1, &[CommunityPassMemberViewV1]),
    (prepared, refs): (&[CommunityPreparedInvocationV1<'static>], StepRefs<'_>),
    observation: CommunityPassObservationUseV1<'_>,
) -> Fallible<(CommunityBudgetQuoteV1, Demanded)> {
    let port = &case.domain.world.domain;
    let installation = CommunityPassInstallationV1 {
        profile: &case.profile,
        state_limit_bytes: &STATE_LIMITS,
    };
    let view = plan_view(progress, members, false);
    let CommunityPassPlanV1::Due(due) = plan_community_pass_v1(port, installation, view, REQUEST)?
    else {
        return Err("a due pass".into());
    };
    let steps = steps_of(prepared, prepared.len(), refs);
    let quoted = due.quote(port, &steps, observation)?;
    let demanded = Demanded {
        pass_rows: quoted.demand().erasure_rows()[1],
        own_keys: quoted.demand().own_keys(),
        scope_set_digest: quoted.scope_set_digest(),
    };
    Ok((quoted.quote().quote().clone(), demanded))
}

impl Parts {
    fn new(case: &Case<'_>) -> Fallible<Self> {
        let mut parts = Self {
            progress: progress(case)?,
            members: member_views(),
            prepared: prepared_pair()?,
            asked: prepared_pair()?,
            indices: vec![0, 1],
            state_bytes: STATE_LIMITS[0],
            bytes: std::cell::RefCell::new(ScopeBytes::unset()),
            demanded: Demanded {
                pass_rows: 0,
                own_keys: 0,
                scope_set_digest: pos_core::Hash::zero(),
            },
            control_ids: vec![[0x71; 16], [0x72; 16]],
            unresolved: false,
            steps: 2,
            refs: Vec::new(),
            consumes: false,
        };
        parts.requote(case, CommunityPassObservationUseV1::Reused(reference()))?;
        Ok(parts)
    }

    /// The scope bytes of the quote the planner gives the current members.
    fn requote(
        &mut self,
        case: &Case<'_>,
        observation: CommunityPassObservationUseV1<'_>,
    ) -> TestResult {
        let view = (&self.progress, self.members.as_slice());
        let (quote, demanded) = planned_quote(
            case,
            view,
            (&self.prepared, (&self.refs, self.consumes)),
            observation,
        )?;
        self.bytes.replace(ScopeBytes::new(case, &quote)?);
        self.demanded = demanded;
        Ok(())
    }
}

/// The request's prepared-input-set digest over the pass facts' members.
/// The scope bytes follow it: the CSB1 and CPV1 carry the same identity, and
/// the Reserve's digests of them follow unless they were changed.
fn rebind_members(input: &mut CommunityReserveInputV1, parts: &Parts) -> TestResult {
    let mut pairs: Vec<(pos_core::Hash, pos_core::Hash)> = input
        .pass
        .members
        .iter()
        .map(|member| (member.cmb1_digest, member.cin1_digest))
        .collect();
    pairs.sort_by_key(|pair| pair.0);
    let identity = community_prepared_input_set_digest_v1(&pairs)?;
    input.request.prepared_input_set_digest = identity;
    let old = parts.bytes.borrow().digests;
    let rebuilt = parts.bytes.borrow().at(identity)?;
    for (slot, field) in [
        (1, &mut input.pass.csb1_digest),
        (2, &mut input.pass.cpv1_digest),
    ] {
        if *field == old[slot] {
            *field = rebuilt.digests[slot];
        }
    }
    parts.bytes.replace(rebuilt);
    Ok(())
}

/// The Reserve facts bound to the planner's quote and the scope bytes.
fn bound_input(case: &Case<'_>, parts: &Parts) -> Fallible<CommunityReserveInputV1> {
    bind(case.input(OPERATION)?, parts)
}

/// `input` bound to the planner's quote, the scope bytes and the requests.
fn bind(mut input: CommunityReserveInputV1, parts: &Parts) -> Fallible<CommunityReserveInputV1> {
    for (member, asked) in input.pass.members.iter_mut().zip(&parts.asked) {
        member.cin1_digest = asked.digest();
        member.trust_policy_snapshot_digest =
            pos_core::Hash::from_bytes(asked.as_input().trust_policy_snapshot_digest);
    }
    {
        let bytes = parts.bytes.borrow();
        input.pass.cbq1_digest = bytes.digests[0];
        input.pass.csb1_digest = bytes.digests[1];
        input.pass.cpv1_digest = bytes.digests[2];
        input.pass.quote_maxima = bytes.maxima;
    }
    rebind_members(&mut input, parts)?;
    input.pass_rows = parts.demanded.pass_rows;
    input.pass.own_keys = parts.demanded.own_keys;
    input.pass.scope_set_digest = parts.demanded.scope_set_digest;
    Ok(input)
}

/// One call of `run_pass` over `case`.
fn drive<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Fallible<Result<CommunityPassRunOutcomeV1, Error>> {
    let input = bound_input(case, parts)?;
    Ok(drive_with(case, parts, input, worker, gate))
}

fn drive_with<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    input: CommunityReserveInputV1,
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let observation = CommunityPassObservationUseV1::Reused(reference());
    run_with(case, parts, (input, observation, None), worker, gate)
}

/// A call whose plan mints the observation of `sources`.
fn drive_minted<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    (input, sources): (CommunityReserveInputV1, &CommunityObservationSourcesV1),
    publication: Option<CommunityObservationPublicationV1>,
    worker: &mut W,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let observation = CommunityPassObservationUseV1::Minted(sources);
    run_with(
        case,
        parts,
        (input, observation, publication),
        worker,
        &mut always(),
    )
}

fn run_with<W: super::CommunityPassWorkerV1>(
    case: &mut Case<'_>,
    parts: &Parts,
    (input, observation, published): (
        CommunityReserveInputV1,
        CommunityPassObservationUseV1<'_>,
        Option<CommunityObservationPublicationV1>,
    ),
    worker: &mut W,
    gate: &mut impl FnMut() -> bool,
) -> Result<CommunityPassRunOutcomeV1, Error> {
    let Case {
        domain,
        profile,
        policy,
        ..
    } = case;
    let steps = steps_of(&parts.prepared, parts.steps, (&parts.refs, parts.consumes));
    let requests: Vec<CommunityWorkerRequestV1<'_>> = parts
        .indices
        .iter()
        .zip(&parts.asked)
        .map(|(index, asked)| CommunityWorkerRequestV1 {
            roster_index: *index,
            prepared: asked,
            limits: CommunityWorkerLimitsV1 {
                effective: DeterministicBudgetV1 {
                    state_bytes: parts.state_bytes,
                    ..limits().effective
                },
                ..limits()
            },
        })
        .collect();
    let view = plan_view(&parts.progress, &parts.members, parts.unresolved);
    let bytes = parts.bytes.borrow();
    let run = CommunityPassRunV1 {
        plan: CommunityPassPlanInputV1 {
            installation: CommunityPassInstallationV1 {
                profile,
                state_limit_bytes: &STATE_LIMITS,
            },
            view,
            request: REQUEST,
            steps: &steps,
            observation,
        },
        reserve: CommunityPassReserveV1 {
            input,
            publication: publication(profile, policy),
            observation: published,
        },
        requests: &requests,
        abort: CommunityPassAbortInputV1 {
            scope: bytes.scope(),
            control_operation_ids: &parts.control_ids,
        },
    };
    let world = &mut domain.world;
    world.domain.run_pass(
        &SEAL,
        run,
        CommunityPassAuthorityV1 {
            lifecycle: &mut world.authority,
            metadata: &mut domain.metadata,
        },
        worker,
        gate,
    )
}

fn status(case: &Case<'_>) -> Option<CommunityPassStatusV1> {
    case.domain.world.domain.pass_status(target(), OPERATION)
}

fn live(case: &Case<'_>) -> bool {
    case.domain.world.domain.pass_is_live(target(), OPERATION)
}

/// Run `check` over a fresh case and its parts.
fn scene(check: impl FnOnce(&mut Case<'_>, Parts) -> TestResult) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    case.install(HORIZON, HORIZON);
    let parts = Parts::new(&case)?;
    check(&mut case, parts)
}

/// The CAB1 of an Aborted outcome.
fn abort_of(outcome: CommunityPassRunOutcomeV1) -> Fallible<CommunityAbortV1> {
    match outcome {
        CommunityPassRunOutcomeV1::Aborted(receipt) => {
            Ok(CommunityAbortV1::from_canonical_cbor(receipt.abort())?)
        }
        _ => Err("an Abort".into()),
    }
}

/// The reason of the CAB1 of an Aborted outcome.
fn abort_reason(outcome: CommunityPassRunOutcomeV1) -> Fallible<Reason> {
    Ok(abort_of(outcome)?.as_input().reason)
}

/// Whether a later call can enter the context: the last call released it.
fn released(case: &Case<'_>) -> bool {
    case.domain.world.domain.enter_context().is_ok()
}

fn always() -> impl FnMut() -> bool {
    || true
}

#[test]
fn every_due_member_runs_and_the_pass_stays_reserved() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        let CommunityPassRunOutcomeV1::Workers(outputs) = outcome else {
            return Err("workers".into());
        };
        assert_eq!(outputs.len(), 2);
        assert_eq!(worker.invoked(), [0, 1]);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(live(case));
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn no_due_member_reserves_nothing() -> TestResult {
    scene(|case, mut parts| {
        for member in &mut parts.members {
            member.last_step_simulation_time = Some(10);
        }
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::NoPass));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn a_failed_invocation_aborts_the_pass_and_the_later_member_still_runs() -> TestResult {
    scene(|case, parts| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert_eq!(worker.invoked(), [0, 1]);
        let abort = abort_of(outcome)?;
        let fields = abort.as_input();
        assert!(matches!(fields.reason, Reason::ValidatedInvocationFailure));
        assert!(fields.failure_evidence_digest.is_some());
        assert!(fields.quarantine_delta_digest.is_some());
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        assert!(!live(case));
        assert!(released(case));
        let controls = &case.domain.world.domain.quarantine_controls;
        assert!(controls.contains_key(&(target(), parts.control_ids[0])));
        assert!(!controls.contains_key(&(target(), parts.control_ids[1])));
        Ok(())
    })
}

/// A worker whose member of roster index 0 traps; the others succeed.
#[derive(Default)]
struct TrappingWorker(CommunityFixtureWorkerV1);

impl CommunityPassWorkerV1 for TrappingWorker {
    fn invoke(
        &mut self,
        request: &CommunityWorkerRequestV1<'_>,
    ) -> Result<CommunityPassWorkerOutputV1, CommunityWorkerFailureV1> {
        if request.roster_index == 0 {
            Err(CommunityWorkerFailureV1::host(HostError::ComponentTrap {
                class: ComponentTrapClassV1::Unreachable,
            }))
        } else {
            self.0.invoke(request)
        }
    }
}

#[test]
fn a_trapped_member_of_a_run_retains_its_input() -> TestResult {
    scene(|case, parts| {
        let mut worker = TrappingWorker::default();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(
            abort_reason(outcome)?,
            Reason::ValidatedInvocationFailure
        ));
        let domain = &case.domain.world.domain;
        assert_eq!(domain.retained_trap_inputs(target()).len(), 1);
        assert!(domain
            .trap_inputs_not_retained(target(), OPERATION)
            .is_empty());
        Ok(())
    })
}

#[test]
fn a_guest_declared_failure_aborts_the_pass() -> TestResult {
    scene(|case, parts| {
        let failure = CommunityFixtureFailureV1::GuestDeclared(declared(None));
        let mut worker = CommunityFixtureWorkerV1::new().failing(1, failure);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(
            abort_reason(outcome)?,
            Reason::ValidatedInvocationFailure
        ));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}

#[test]
fn a_launch_refusal_aborts_the_pass_with_its_own_reason() -> TestResult {
    scene(|case, parts| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Launch);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert_eq!(worker.invoked(), [0]);
        assert!(matches!(abort_reason(outcome)?, Reason::AdmissionRefused));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}

#[test]
fn a_refusal_after_a_failed_invocation_leaves_the_failed_invocation() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new()
            .failing(0, CommunityFixtureFailureV1::Invocation)
            .failing(1, CommunityFixtureFailureV1::Launch);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert_eq!(worker.invoked(), [0, 1]);
        assert!(matches!(
            abort_reason(outcome)?,
            Reason::ValidatedInvocationFailure
        ));
        Ok(())
    })
}

#[test]
fn every_due_member_needs_a_control_identity_before_anything_is_reserved() -> TestResult {
    for ids in [
        vec![],
        vec![[0x71; 16]],
        vec![[0x71; 16], [0; 16]],
        vec![[0x71; 16], [0x71; 16]],
    ] {
        scene(|case, mut parts| {
            parts.control_ids = ids.clone();
            let mut worker = CommunityFixtureWorkerV1::new();
            let result = drive(case, &parts, &mut worker, &mut always())?;
            assert_eq!(result.err(), Some(Error::InvalidBinding));
            assert_eq!(status(case), None);
            assert!(worker.invoked().is_empty());
            assert!(released(case));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn a_control_identity_the_domain_already_uses_is_refused_before_a_reserve() -> TestResult {
    scene(|case, parts| {
        case.domain
            .world
            .domain
            .materialization_ids
            .insert((target(), parts.control_ids[1]));
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_failure_that_records_nothing_latches_the_context() -> TestResult {
    scene(|case, parts| {
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::ContextClosing);
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(live(case));
        let mut later = CommunityFixtureWorkerV1::new();
        let again = drive(case, &parts, &mut later, &mut always())?;
        assert_eq!(again.err(), Some(Error::ContextClosed));
        assert!(later.invoked().is_empty());
        Ok(())
    })
}

#[test]
fn a_gate_that_fails_at_entry_latches_the_context_before_a_reserve() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut closes_at(1))?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        let enter = case.domain.world.domain.enter_context();
        assert_eq!(enter.err(), Some(Error::ContextClosed));
        Ok(())
    })
}

#[test]
fn a_gate_that_fails_before_a_delivery_latches_a_reserved_pass() -> TestResult {
    scene(|case, parts| {
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut closes_at(2))?;
        assert_eq!(result.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        let enter = case.domain.world.domain.enter_context();
        assert_eq!(enter.err(), Some(Error::ContextClosed));
        Ok(())
    })
}

#[test]
fn the_guard_gives_17_before_15() -> TestResult {
    scene(|case, parts| {
        let held = case.domain.world.domain.enter_context()?;
        let mut worker = CommunityFixtureWorkerV1::new();
        let busy = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(busy.err(), Some(Error::OperationActive));
        held.latch();
        let closed = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(closed.err(), Some(Error::ContextClosed));
        assert!(worker.invoked().is_empty());
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_planner_refuses_before_anything_is_reserved() -> TestResult {
    scene(|case, mut parts| {
        parts.unresolved = true;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::PassUnresolved));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_admission_refuses_a_full_retained_outcome_cap() -> TestResult {
    scene(|case, parts| {
        let domain = &mut case.domain.world.domain;
        let state = domain.pass_states.get_mut(&target()).ok_or("state")?;
        state
            .generations
            .entry(state.generation)
            .or_default()
            .outcomes = pos_core::community_lifecycle::COMMUNITY_RETAINED_PASS_OUTCOMES_V1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::CapacityExhausted));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_quote_refuses_steps_that_do_not_cover_the_due_set() -> TestResult {
    scene(|case, mut parts| {
        parts.steps = 1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        Ok(())
    })
}

#[test]
fn the_reserve_writer_refuses_facts_it_cannot_check() -> TestResult {
    scene(|case, parts| {
        let mut input = bound_input(case, &parts)?;
        input.pass.trace_rows += 1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(worker.invoked().is_empty());
        Ok(())
    })
}

/// One run over `case` whose Reserve input `edit` changes after it is bound.
fn refused_with(
    edit: impl FnOnce(&mut CommunityReserveInputV1, &mut Parts) -> TestResult,
) -> TestResult {
    scene(|case, mut parts| {
        let mut input = bound_input(case, &parts)?;
        edit(&mut input, &mut parts)?;
        rebind_members(&mut input, &parts)?;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(worker.invoked().is_empty());
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn the_reserve_must_name_the_members_by_the_requests_digests() -> TestResult {
    refused_with(|input, _| {
        input.pass.members[1].cmb1_digest = hash(0x66);
        Ok(())
    })
}

#[test]
fn the_reserve_must_record_the_requests_invocations() -> TestResult {
    refused_with(|input, _| {
        input.pass.members[1].cin1_digest = hash(0x77);
        Ok(())
    })
}

/// A call whose second member's quoted and requested invocation is `edit`ed.
fn refused_by_invocation(
    edit: impl FnOnce(&mut CommunityPreparedInvocationInputV1<'static>),
) -> TestResult {
    refused_with(|input, parts| {
        let mut held = *parts.asked[1].as_input();
        edit(&mut held);
        let changed = CommunityPreparedInvocationV1::new(held)?;
        input.pass.members[1].cin1_digest = changed.digest();
        parts.prepared[1] = CommunityPreparedInvocationV1::new(held)?;
        parts.asked[1] = changed;
        Ok(())
    })
}

#[test]
fn the_requests_must_carry_the_requests_simulation_time() -> TestResult {
    refused_by_invocation(|held| held.simulation_time += 1)
}

#[test]
fn the_requests_must_carry_the_reserves_timeline() -> TestResult {
    refused_by_invocation(|held| {
        held.timeline_position.timeline_id = other_timeline().inner().to_bytes();
    })
}

#[test]
fn the_requests_must_run_the_planned_invocations() -> TestResult {
    refused_with(|input, parts| {
        let held = *parts.asked[1].as_input();
        let changed = CommunityPreparedInvocationV1::new(CommunityPreparedInvocationInputV1 {
            simulation_time: held.simulation_time + 1,
            ..held
        })?;
        input.pass.members[1].cin1_digest = changed.digest();
        parts.asked[1] = changed;
        Ok(())
    })
}

#[test]
fn a_request_may_differ_from_the_planned_invocation_in_its_provenance_root() -> TestResult {
    scene(|case, mut parts| {
        let held = *parts.asked[1].as_input();
        parts.asked[1] = CommunityPreparedInvocationV1::new(CommunityPreparedInvocationInputV1 {
            provenance_root: [0xee; 32],
            ..held
        })?;
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        Ok(())
    })
}

#[test]
fn the_requests_must_carry_the_installed_state_limit() -> TestResult {
    refused_with(|_, parts| {
        parts.state_bytes += 1;
        Ok(())
    })
}

#[test]
fn the_requests_must_be_the_due_members() -> TestResult {
    refused_with(|_, parts| {
        parts.indices = vec![0, 2];
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_planned_quote_digest() -> TestResult {
    scene(|case, parts| {
        let (planned, _) = planned_quote(
            case,
            (&parts.progress, &parts.members),
            (&parts.prepared, (&parts.refs, parts.consumes)),
            CommunityPassObservationUseV1::Reused(reference()),
        )?;
        let mut fields = planned.as_input().clone();
        fields.due_members[0].negotiated_tuple_digest = hash(0x55);
        parts.bytes.replace(ScopeBytes::new(
            case,
            &CommunityBudgetQuoteV1::new(fields)?,
        )?);
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_planned_quote_maxima() -> TestResult {
    refused_with(|input, _| {
        input.pass.quote_maxima[2] += 1;
        Ok(())
    })
}

#[test]
fn the_reserve_must_use_the_planned_observation() -> TestResult {
    scene(|case, parts| {
        let mut input = bound_input(case, &parts)?;
        let mut other = reference();
        other.node_ordinal += 1;
        input.reused = Some(other);
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_with(case, &parts, input, &mut worker, &mut always());
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn the_pass_provenance_must_chain_to_its_quote_and_scope_binding() -> TestResult {
    for links in [[Some(hash(0x6a)), None], [None, Some(hash(0x6b))]] {
        scene(|case, parts| {
            let (quote, _) = planned_quote(
                case,
                (&parts.progress, &parts.members),
                (&parts.prepared, (&parts.refs, parts.consumes)),
                CommunityPassObservationUseV1::Reused(reference()),
            )?;
            parts
                .bytes
                .replace(ScopeBytes::linked(case, &quote, links)?);
            let mut worker = CommunityFixtureWorkerV1::new();
            let result = drive(case, &parts, &mut worker, &mut always())?;
            assert_eq!(result.err(), Some(Error::InvalidBinding));
            assert_eq!(status(case), None);
            assert!(released(case));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn the_pass_scope_bytes_must_be_the_reserves() -> TestResult {
    refused_with(|input, _| {
        input.pass.csb1_digest = hash(0x68);
        Ok(())
    })?;
    refused_with(|input, _| {
        input.pass.cpv1_digest = hash(0x69);
        Ok(())
    })?;
    scene(|case, parts| {
        parts.bytes.borrow_mut().cbq1.clear();
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive(case, &parts, &mut worker, &mut always())?;
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_reused_observation_needs_no_control_operation() -> TestResult {
    scene(|case, parts| {
        let domain = &mut case.domain.world.domain;
        let state = domain.pass_states.get_mut(&target()).ok_or("state")?;
        state
            .generations
            .entry(state.generation)
            .or_default()
            .materializations = pos_core::community_lifecycle::COMMUNITY_CONTROL_OPERATIONS_V1;
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        Ok(())
    })
}

#[test]
fn a_minted_observation_needs_a_control_operation() -> TestResult {
    scene(|case, parts| {
        let domain = &mut case.domain.world.domain;
        let state = domain.pass_states.get_mut(&target()).ok_or("state")?;
        state
            .generations
            .entry(state.generation)
            .or_default()
            .materializations = pos_core::community_lifecycle::COMMUNITY_CONTROL_OPERATIONS_V1;
        let sources = minted_sources(0)?;
        let mut input = bound_input(case, &parts)?;
        input.reused = None;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_minted(case, &parts, (input, &sources), None, &mut worker);
        assert_eq!(result.err(), Some(Error::CapacityExhausted));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_refused_launch_abort_hands_back_its_one_failure() -> TestResult {
    scene(|case, parts| {
        let mut denied = metadata_authority(&SEAL, metadata_registry(&SEAL)?, 0)?;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Launch);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        let CommunityPassRunOutcomeV1::AbortRefused(refusal) = outcome else {
            return Err("a refused Abort".into());
        };
        assert!(matches!(refusal.reason, Reason::AdmissionRefused));
        assert_eq!(refusal.failures.len(), 1);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(!live(case));
        Ok(())
    })
}

/// A minting Reserve over a burned ordinal, the sources it mints and the
/// parts whose quote is over those sources.
fn minting_scene(
    check: impl FnOnce(
        &mut Case<'_>,
        Parts,
        (CommunityReserveInputV1, CommunityObservationPublicationV1),
        CommunityObservationSourcesV1,
    ) -> TestResult,
) -> TestResult {
    minting_scene_over((Vec::new(), false), check)
}

/// [`minting_scene`] whose steps read `refs` and consume the observation
/// when `consumes`.
fn minting_scene_over(
    (refs, consumes): (Vec<CommunityTypedInputRefV1<'static>>, bool),
    check: impl FnOnce(
        &mut Case<'_>,
        Parts,
        (CommunityReserveInputV1, CommunityObservationPublicationV1),
        CommunityObservationSourcesV1,
    ) -> TestResult,
) -> TestResult {
    minting_scene_with((refs, consumes, false), check)
}

/// [`minting_scene_over`] whose materialization retains a CES1 the closure
/// holds when the third of `(refs, consumes, retained)` is set.
fn minting_scene_with(
    (refs, consumes, retained): (Vec<CommunityTypedInputRefV1<'static>>, bool, bool),
    check: impl FnOnce(
        &mut Case<'_>,
        Parts,
        (CommunityReserveInputV1, CommunityObservationPublicationV1),
        CommunityObservationSourcesV1,
    ) -> TestResult,
) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (parts, minted, sources) = staged_scene(&mut case, &rows, (refs, consumes, retained))?;
    check(&mut case, parts, minted, sources)
}

/// The parts, the minting Reserve and the sources of a minting scene over
/// `case`.
fn staged_scene(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    (refs, consumes, retained): (Vec<CommunityTypedInputRefV1<'static>>, bool, bool),
) -> Fallible<(
    Parts,
    (CommunityReserveInputV1, CommunityObservationPublicationV1),
    CommunityObservationSourcesV1,
)> {
    let (sources, plan) = minting_burn_as(case, rows, retained)?;
    let mut parts = Parts::new(case)?;
    parts.refs = refs;
    parts.consumes = consumes;
    parts.requote(case, CommunityPassObservationUseV1::Minted(&sources))?;
    let budget = parts.bytes.borrow().digests[0];
    let minted = minting_reserve(case, &sources, (plan, budget))?;
    Ok((parts, minted, sources))
}

#[test]
fn a_minting_pass_reserves_its_materialization_and_runs_its_members() -> TestResult {
    minting_scene(|case, parts, (input, observation), sources| {
        let input = bind(input, &parts)?;
        let id = community_observation_materialization_id_v1(target(), OPERATION)?;
        let mut worker = CommunityFixtureWorkerV1::new();
        let outcome = drive_minted(
            case,
            &parts,
            (input, &sources),
            Some(observation),
            &mut worker,
        )?;
        assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        let domain = &case.domain.world.domain;
        assert!(domain.materialization_ids.contains(&(target(), id)));
        assert_eq!(domain.burned_materialization, None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_control_identity_cannot_be_the_passes_own_materialization() -> TestResult {
    minting_scene(|case, mut parts, (input, observation), sources| {
        parts.control_ids[0] = community_observation_materialization_id_v1(target(), OPERATION)?;
        let input = bind(input, &parts)?;
        let mut worker = CommunityFixtureWorkerV1::new();
        let result = drive_minted(
            case,
            &parts,
            (input, &sources),
            Some(observation),
            &mut worker,
        );
        assert_eq!(result.err(), Some(Error::InvalidBinding));
        assert_eq!(status(case), None);
        assert!(released(case));
        Ok(())
    })
}

#[test]
fn a_refused_abort_ends_the_call_so_the_operator_can_abort_the_pass() -> TestResult {
    scene(|case, parts| {
        let mut denied = metadata_authority(&SEAL, metadata_registry(&SEAL)?, 0)?;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let mut worker =
            CommunityFixtureWorkerV1::new().failing(0, CommunityFixtureFailureV1::Invocation);
        let outcome = drive(case, &parts, &mut worker, &mut always())??;
        std::mem::swap(&mut case.domain.metadata, &mut denied);
        let CommunityPassRunOutcomeV1::AbortRefused(refusal) = outcome else {
            return Err("a refused Abort".into());
        };
        assert_eq!(refusal.error, Error::EvidenceUnavailable);
        assert_eq!(refusal.failures.len(), 1);
        assert_eq!(status(case), Some(CommunityPassStatusV1::Reserved));
        assert!(!live(case));
        assert!(released(case));
        abort(case)??;
        assert_eq!(status(case), Some(CommunityPassStatusV1::Aborted));
        Ok(())
    })
}

/// A call whose Reserve is bound after `edit` changed the parts the plan
/// reads, so that only the edited agreement is broken.
fn refused_after_requote(edit: impl FnOnce(&mut Parts) -> TestResult) -> TestResult {
    scene(|case, mut parts| {
        edit(&mut parts)?;
        parts.requote(case, CommunityPassObservationUseV1::Reused(reference()))?;
        let input = bound_input(case, &parts)?;
        assert_refused(case, &parts, input);
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_quoted_erasure_rows() -> TestResult {
    refused_with(|input, _| {
        input.pass_rows += 1;
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_quoted_own_keys() -> TestResult {
    refused_with(|input, _| {
        input.pass.own_keys += 1;
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_pass_scope_set() -> TestResult {
    refused_with(|input, _| {
        input.pass.scope_set_digest = hash(0x66);
        Ok(())
    })
}

/// `input` driven over `case`: it must be refused as an invalid binding
/// before anything is reserved.
fn assert_refused(case: &mut Case<'_>, parts: &Parts, input: CommunityReserveInputV1) {
    let mut worker = CommunityFixtureWorkerV1::new();
    let result = drive_with(case, parts, input, &mut worker, &mut always());
    assert_eq!(result.err(), Some(Error::InvalidBinding));
    assert_eq!(status(case), None);
    assert!(worker.invoked().is_empty());
    assert!(released(case));
}

#[test]
fn the_reserve_must_be_for_the_views_timeline() -> TestResult {
    scene(|case, parts| {
        let other = pos_core::TimelineId::from_ulid(ulid::Ulid::from_bytes([0x44; 16]));
        let mut input = bound_input(case, &parts)?;
        input.timeline = other;
        input.request.timeline = other;
        input.roster_quarantine_keys =
            crate::community::community_roster_quarantine_keys_v1(&case.profile, other)?;
        assert_refused(case, &parts, input);
        Ok(())
    })
}

#[test]
fn the_reserve_must_be_for_the_views_generation() -> TestResult {
    refused_after_requote(|parts| {
        parts.progress = CommunityHostProgressV1::new(target(), [0x45; 16], None, None)?;
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_planned_reservation_sample() -> TestResult {
    refused_with(|input, _| {
        input.reservation_sample_micros += 1;
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_installed_profile_digest() -> TestResult {
    scene(|case, parts| {
        let other = hash(0x67);
        let mut input = bound_input(case, &parts)?;
        input.request.profile_digest = other;
        let domain = &mut case.domain.world.domain;
        domain
            .pass_horizons
            .as_mut()
            .ok_or("horizons")?
            .profile_digest = other;
        domain
            .pass_states
            .get_mut(&target())
            .ok_or("state")?
            .profile_digest = other;
        assert_refused(case, &parts, input);
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_rosters_quarantine_keys() -> TestResult {
    refused_with(|input, _| {
        input.roster_quarantine_keys[0] = hash(0x65);
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_views_member_digests() -> TestResult {
    refused_after_requote(|parts| {
        parts.members[1].member_binding_digest = hash(0x69);
        Ok(())
    })
}

#[test]
fn the_requests_must_carry_the_due_roster_indices_in_due_order() -> TestResult {
    refused_with(|_, parts| {
        parts.indices = vec![1, 0];
        Ok(())
    })
}

#[test]
fn the_reserve_must_carry_the_due_roster_indices() -> TestResult {
    scene(|case, mut parts| {
        parts.members[0].last_step_simulation_time = Some(10);
        parts.prepared.remove(0);
        parts.asked.remove(0);
        parts.indices = vec![1];
        parts.steps = 1;
        parts.requote(case, CommunityPassObservationUseV1::Reused(reference()))?;
        let mut input = bound_input(case, &parts)?;
        input.pass.members.truncate(1);
        input.pass.members[0].roster_index = 0;
        input.pass.members[0].cmb1_digest = hash(MEMBERS[1]);
        rebind_members(&mut input, &parts)?;
        assert_refused(case, &parts, input);
        Ok(())
    })
}

fn other_timeline() -> TimelineId {
    TimelineId::from_ulid(ulid::Ulid::from_bytes([0x44; 16]))
}

/// A call whose pass scope bytes have the contents `shape_of` gives.
fn refused_by_scope_bytes(shape_of: impl FnOnce(&Case<'_>) -> Shape) -> TestResult {
    scene(|case, parts| {
        let shape = shape_of(case);
        let (quote, _) = planned_quote(
            case,
            (&parts.progress, &parts.members),
            (&parts.prepared, (&parts.refs, parts.consumes)),
            CommunityPassObservationUseV1::Reused(reference()),
        )?;
        parts
            .bytes
            .replace(ScopeBytes::shaped(&quote, [None, None], &shape)?);
        let input = bound_input(case, &parts)?;
        assert_refused(case, &parts, input);
        Ok(())
    })
}

#[test]
fn the_scope_binding_must_be_for_the_reserves_timeline() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        scope_frame: (other_timeline(), GENERATION),
        ..Shape::standard(case)
    })
}

#[test]
fn the_scope_binding_must_be_for_the_reserves_generation() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        scope_frame: (target(), [0x46; 16]),
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_be_for_the_reserves_timeline() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        provenance_frame: (other_timeline(), GENERATION),
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_be_for_the_reserves_generation() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        provenance_frame: (target(), [0x46; 16]),
        ..Shape::standard(case)
    })
}

#[test]
fn the_scope_binding_must_hold_the_quoted_scope_set() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        members: vec![scope_member()],
        ..Shape::standard(case)
    })
}

#[test]
fn the_scope_binding_must_cover_the_steps_refs() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        coverage: vec![CommunityScopeCoverageRowV1 {
            typed_input_ref_digest: hash(0x53),
            scope_set_digest: hash(0x54),
        }],
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_root_the_steps_refs() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        refs: vec![CommunityTypedInputRefV1::Native(reference())],
        ..Shape::standard(case)
    })
}

#[test]
fn the_scope_binding_must_be_of_this_store() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        pinned_incarnation: [Some([0x5b; 16]), None],
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_be_of_this_store() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        pinned_incarnation: [None, Some([0x5b; 16])],
        ..Shape::standard(case)
    })
}

#[test]
fn the_scope_binding_must_be_for_the_next_pass() -> TestResult {
    refused_by_scope_bytes(|case| {
        let standard = Shape::standard(case);
        Shape {
            pinned_ordinal: [Some(standard.ordinal + 1), None],
            ..standard
        }
    })
}

#[test]
fn the_provenance_must_be_for_the_next_pass() -> TestResult {
    refused_by_scope_bytes(|case| {
        let standard = Shape::standard(case);
        Shape {
            pinned_ordinal: [None, Some(standard.ordinal + 1)],
            ..standard
        }
    })
}

#[test]
fn the_scope_binding_must_pin_the_installed_source_policy() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        policy: hash(0x5c),
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_name_the_installed_rule_bundle() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        rule_bundle: hash(0x5d),
        ..Shape::standard(case)
    })
}

#[test]
fn the_scope_binding_must_carry_the_generation_horizon() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        horizon: [HORIZON - 1, HORIZON],
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_carry_the_generation_horizon() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        horizon: [HORIZON, HORIZON - 1],
        ..Shape::standard(case)
    })
}

#[test]
fn the_reserve_needs_the_installed_evidence_horizons() -> TestResult {
    scene(|case, parts| {
        let input = bound_input(case, &parts)?;
        case.domain.world.domain.pass_horizons = None;
        assert_refused(case, &parts, input);
        Ok(())
    })
}

fn scope_member() -> CommunityScopeMemberV1 {
    CommunityScopeMemberV1 {
        scope_reference: hash(0x50),
        source_timeline: target(),
        owner_reference: hash(0x51),
        retention_lease_reference: hash(0x52),
        not_after_micros: HORIZON,
    }
}

#[test]
fn the_reserve_must_carry_the_members_trust_policy_digest() -> TestResult {
    refused_with(|input, _| {
        input.pass.members[0].trust_policy_snapshot_digest = hash(0x62);
        Ok(())
    })
}

/// A minting call whose token `edit` changed.
fn minted_refused(edit: impl FnOnce(&mut CommunityMintedObservationV1)) -> TestResult {
    minted_refused_in(false, edit)
}

/// [`minted_refused`] over a materialization that retains one CES1 the
/// closure holds when `retained`.
fn minted_refused_in(
    retained: bool,
    edit: impl FnOnce(&mut CommunityMintedObservationV1),
) -> TestResult {
    minting_scene_with(
        (Vec::new(), false, retained),
        |case, parts, (input, observation), sources| {
            let mut input = bind(input, &parts)?;
            edit(input.minted.as_mut().ok_or("a minted token")?);
            let mut worker = CommunityFixtureWorkerV1::new();
            let result = drive_minted(
                case,
                &parts,
                (input, &sources),
                Some(observation),
                &mut worker,
            );
            assert_eq!(result.err(), Some(Error::InvalidBinding));
            assert_eq!(status(case), None);
            assert!(worker.invoked().is_empty());
            assert!(released(case));
            Ok(())
        },
    )
}

#[test]
fn a_minted_token_must_carry_the_quoted_graph() -> TestResult {
    minted_refused(|token| token.graph.registrations += 1)
}

#[test]
fn a_minted_token_must_carry_the_quoted_rows() -> TestResult {
    minted_refused(|token| token.rows += 1)
}

#[test]
fn a_minted_token_must_carry_the_quoted_scope() -> TestResult {
    minted_refused(|token| {
        token.scope.push(scope_member());
    })
}

#[test]
fn a_minted_token_must_read_its_scope_by_the_observation_ref() -> TestResult {
    minted_refused(|token| token.scope_reference = hash(0x55))
}

#[test]
fn a_minted_token_must_carry_the_quoted_additions() -> TestResult {
    minted_refused(|token| token.additions.nodes += 1)
}

#[test]
fn a_minted_tokens_record_bytes_must_not_be_overstated() -> TestResult {
    minted_refused(|token| token.additions.encoded_record_bytes += 1)
}

#[test]
fn a_minted_tokens_record_bytes_must_not_be_understated() -> TestResult {
    minted_refused(|token| token.additions.encoded_record_bytes -= 1)
}

#[test]
fn a_cbor_unsigned_integer_takes_the_width_of_its_head() {
    use super::binding::cbor_uint_width;
    for (value, width) in [
        (0, 1),
        (23, 1),
        (24, 2),
        (255, 2),
        (256, 3),
        (65_535, 3),
        (65_536, 5),
        (4_294_967_295, 5),
        (4_294_967_296, 9),
        (u64::MAX, 9),
    ] {
        assert_eq!(cbor_uint_width(value), width);
    }
}

#[test]
fn a_minted_token_must_carry_the_quoted_edges() -> TestResult {
    minted_refused(|token| token.additions.edges += 1)
}

/// A minting call whose steps read one metadata ref and consume the
/// observation, over scope bytes whose coverage rows and source roots carry
/// the observation's ref only when `(covered, rooted)` say so.
fn consuming_call(
    (covered, rooted): (bool, bool),
) -> Fallible<Result<CommunityPassRunOutcomeV1, Error>> {
    let held = metadata(1);
    let mut result = Err("a call".into());
    minting_scene_over(
        (vec![held], true),
        |case, parts, (input, observation), sources| {
            let native =
                CommunityTypedInputRefV1::Native(input.minted.as_ref().ok_or("token")?.reference);
            let all = [native, held];
            let pick = |with: bool| if with { all.to_vec() } else { vec![held] };
            let mut coverage: Vec<CommunityScopeCoverageRowV1> = pick(covered)
                .iter()
                .map(|reference| CommunityScopeCoverageRowV1 {
                    typed_input_ref_digest: reference.digest(),
                    scope_set_digest: hash(0x54),
                })
                .collect();
            coverage.sort_by_key(|row| row.typed_input_ref_digest);
            let (quote, _) = planned_quote(
                case,
                (&parts.progress, &parts.members),
                (&parts.prepared, (&parts.refs, parts.consumes)),
                CommunityPassObservationUseV1::Minted(&sources),
            )?;
            let shape = Shape {
                coverage,
                refs: pick(rooted),
                ..Shape::standard(case)
            };
            parts
                .bytes
                .replace(ScopeBytes::shaped(&quote, [None, None], &shape)?);
            let input = bind(input, &parts)?;
            let mut worker = CommunityFixtureWorkerV1::new();
            result = Ok(drive_minted(
                case,
                &parts,
                (input, &sources),
                Some(observation),
                &mut worker,
            ));
            Ok(())
        },
    )?;
    result
}

#[test]
fn the_scope_bytes_may_carry_the_steps_refs_and_the_consumed_observation() -> TestResult {
    let outcome = consuming_call((true, true))??;
    assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
    Ok(())
}

#[test]
fn the_scope_bytes_must_cover_the_consumed_observations_ref() -> TestResult {
    assert_eq!(
        consuming_call((false, true))?.err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn the_scope_bytes_must_root_the_consumed_observations_ref() -> TestResult {
    assert_eq!(
        consuming_call((true, false))?.err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn a_materialization_may_retain_a_ces1_the_closure_holds() -> TestResult {
    minting_scene_with(
        (Vec::new(), false, true),
        |case, parts, (input, observation), sources| {
            let input = bind(input, &parts)?;
            let mut worker = CommunityFixtureWorkerV1::new();
            let outcome = drive_minted(
                case,
                &parts,
                (input, &sources),
                Some(observation),
                &mut worker,
            )?;
            assert!(matches!(outcome, CommunityPassRunOutcomeV1::Workers(_)));
            Ok(())
        },
    )
}

#[test]
fn a_retained_ces1_is_not_counted_in_the_record_bytes() -> TestResult {
    minted_refused_in(true, |token| token.additions.encoded_record_bytes += 1)
}

#[test]
fn the_scope_binding_must_carry_the_reserves_input_identity() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        pinned: [Some(hash(0x5d)), None],
        ..Shape::standard(case)
    })
}

#[test]
fn the_provenance_must_carry_the_reserves_input_identity() -> TestResult {
    refused_by_scope_bytes(|case| Shape {
        pinned: [None, Some(hash(0x5d))],
        ..Shape::standard(case)
    })
}

#[test]
fn grouped_record_bytes_match_the_real_records_at_every_ordinal_width() -> TestResult {
    use super::binding::additions_bytes;
    for ordinal in [1, 24, 256, 65_536, 1 << 32] {
        let (token, quote) = grouped_token(ordinal)?;
        assert!(quote.terms.nodes > 1);
        assert_eq!(
            additions_bytes(&token, &quote),
            token.additions.encoded_record_bytes
        );
    }
    Ok(())
}
