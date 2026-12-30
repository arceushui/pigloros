//! The host reads that admit a new counterfactual request.
//!
//! One store command checks, in this order, the profile gate, the preview and
//! its factual parent cut, and the Interventions. The commit command runs the
//! same checks again before it appends anything. Every refusal of the preview,
//! its Timeline or the cut is the one [`AdmissionErrorV1::NotFound`].

use pos_core::{EntityId, ErasureHostErrorV1, EventId, FactualCutV1, Seq, TimelineId};
use pos_plugin_society::SocietyArea;
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::{
    ErasureExecutionHostV1, PreviewRevisionRefV1, RoomParticipantV1, RoomPluginRefV1,
};
use ulid::Ulid;

use super::{
    commit::{
        commit_appends, commit_request, horizon_of, load_commit_sources, pinned_authority,
        AdmittedInputsV1, CommitCommandV1, CommitErrorV1, CommitInputsV1, CommitLimitsV1,
        CommitRequestV1, CommitSourcesErrorV1, CommitSourcesV1, CommitStateV1, CommittedClaimV1,
        MemberPlanner, RoomSourcesV1,
    },
    host_inputs::authority::{target_is_intervenable, DeclaredTargetsV1, RoomScopeV1},
    records::{ConditionV1, ConsentRefsV1, InterventionRequestV1, ParentCutV1, RoomRevisionRefV1},
    replay_claim::requested_claim,
};
use crate::{
    decision_preview::DecisionPreviewErrorV1,
    executor::{
        consent_read::{is_frozen, FencedReadErrorV1, FencedReadV1},
        decision_preview::{
            bound_room, claimed_provenance, current_binding, owned_claim, preview_is_committed,
            scan, ClaimedPreviewV1,
        },
    },
    launch_composition::society_participant,
    mode_profile::GatewayModeProfileIdV1,
    simulated_action::factual_timeline_id,
};

/// The most Events one Fork Tick holds beside its checkpoint.
const MAX_TICK_EVENTS: u64 = 1_023;

/// What the host has installed for one execution profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledAdmissionV1 {
    /// The plan bindings the host fixes.
    ///
    /// The room, parent, requested-member and consent values are replaced, and
    /// before them the profile gate replaces every value the installed EPF1
    /// and its trust policy read fix.
    pub bindings: PlanBindingsV1,
    /// The raw digest of the EPF1, which the claim and its resources report.
    pub profile_digest: [u8; 32],
    /// Every intervention target a Driver declares, as its schema and field.
    pub targets: Vec<(u32, String)>,
    /// The most Events one Tick of the composition writes.
    pub tick_events: u64,
}

/// Who asks for a new counterfactual, and what is installed for its profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionV1 {
    /// The raw Principal identifier.
    pub principal_id: [u8; 16],
    /// The acting entity.
    pub actor: EntityId,
    /// The Principal's consent subject, when consents are provisioned.
    pub subject: Option<EntityId>,
    /// The claim-key entity of the request.
    pub entity: EntityId,
    /// What is installed for the requested profile.
    pub installed: InstalledAdmissionV1,
}

/// A request that passed the profile, preview, cut and Intervention checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedRequestV1 {
    /// What the plans are derived from.
    pub inputs: AdmittedInputsV1,
    /// The consent the bound room revision names.
    pub room_consent: EntityId,
    /// The owner of the factual Timeline.
    pub factual_owner: Option<EntityId>,
    /// Every participant of the bound room revision with its kind.
    pub participants: Vec<RoomParticipantV1>,
}

/// Why a request was not admitted.
#[derive(Debug)]
pub enum AdmissionErrorV1 {
    /// The preview, its factual Timeline or the parent cut is not one the
    /// requester may fork.
    NotFound,
    /// The profile is not the mode's deterministic one, or the room's Plugin
    /// composition is not the installed one.
    IncompatibleProfile,
    /// The Interventions or the ensemble are not admissible.
    Rejected(String),
    /// The preview records or the store did not answer.
    Preview(DecisionPreviewErrorV1),
}

impl From<DecisionPreviewErrorV1> for AdmissionErrorV1 {
    fn from(error: DecisionPreviewErrorV1) -> Self {
        match error {
            DecisionPreviewErrorV1::NotFound => Self::NotFound,
            error => Self::Preview(error),
        }
    }
}

impl From<ErasureHostErrorV1> for AdmissionErrorV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        Self::Preview(error.into())
    }
}

/// An erased factual Timeline is one the requester may not fork.
fn parent_refusal(error: FencedReadErrorV1) -> AdmissionErrorV1 {
    let read: FencedReadV1<()> = Err(error);
    if is_frozen(&read) {
        AdmissionErrorV1::NotFound
    } else {
        AdmissionErrorV1::Preview(error.into())
    }
}

/// The room was read for its consent just before, so a room that no longer
/// reads is the internal-failure arm.
fn sources_refusal(error: CommitSourcesErrorV1) -> AdmissionErrorV1 {
    match error {
        CommitSourcesErrorV1::Parent(error) => parent_refusal(error),
        CommitSourcesErrorV1::Room(_) => {
            AdmissionErrorV1::Preview(DecisionPreviewErrorV1::Internal)
        }
    }
}

/// A plan the request or the room refuses is the requester's fault; any other
/// cause is the Gateway's.
fn plan_refusal(error: CommitErrorV1) -> AdmissionErrorV1 {
    if error == CommitErrorV1::Rejected {
        AdmissionErrorV1::Rejected(
            "the Interventions are not admissible in this room and horizon".to_owned(),
        )
    } else {
        AdmissionErrorV1::Preview(DecisionPreviewErrorV1::Internal)
    }
}

/// The digest of the bound mode, when `profile_id` is its deterministic profile.
fn check_profile(
    host: &mut ErasureExecutionHostV1,
    profile_id: &str,
) -> Result<[u8; 32], AdmissionErrorV1> {
    let (mode, digest) = current_binding(host)?;
    let deterministic = match mode {
        GatewayModeProfileIdV1::Local => "deterministic-local-v1",
        GatewayModeProfileIdV1::AirGapped => "deterministic-air-gapped-v1",
    };
    (profile_id == deterministic)
        .then_some(digest)
        .ok_or(AdmissionErrorV1::IncompatibleProfile)
}

/// The requester's committed preview.
fn committed_preview(
    host: &mut ErasureExecutionHostV1,
    admission: &AdmissionV1,
    preview_id: Ulid,
) -> Result<ClaimedPreviewV1, AdmissionErrorV1> {
    if admission.subject != Some(admission.actor) {
        return Err(AdmissionErrorV1::NotFound);
    }
    let scanned = scan(host)?;
    let claimed = owned_claim(
        &scanned.events,
        EventId::from_ulid(preview_id),
        admission.principal_id,
        admission.actor,
    )?;
    preview_is_committed(host, &claimed)?
        .then_some(claimed)
        .ok_or(AdmissionErrorV1::NotFound)
}

/// The owner of the factual Timeline and the Tick the cut ends.
fn factual_cut(
    host: &mut ErasureExecutionHostV1,
    factual: TimelineId,
    cut: &ParentCutV1,
) -> Result<(Option<EntityId>, u64), AdmissionErrorV1> {
    let recorded = host
        .command_sender()
        .and_then(|mut commands| commands.records_timeline(factual))?;
    if !recorded || cut.timeline_id != factual.inner() {
        return Err(AdmissionErrorV1::NotFound);
    }
    let seq = Seq::from_u64(cut.seq);
    let timeline = host
        .read_fenced(|reads| reads.timeline(factual))
        .map_err(parent_refusal)?
        .filter(|timeline| timeline.head >= seq)
        .ok_or(AdmissionErrorV1::NotFound)?;
    host.read_fenced(|reads| reads.cut_tick_at(factual, seq))
        .map_err(parent_refusal)
        .and_then(|found| match found {
            FactualCutV1::Boundary { cut_tick } => Ok((timeline.meta.owner, cut_tick)),
            FactualCutV1::MidTick { .. } => Err(AdmissionErrorV1::NotFound),
        })
}

/// The Interventions of each member, in member order.
fn member_interventions(request: &CommitRequestV1) -> Vec<&[InterventionRequestV1]> {
    match request {
        CommitRequestV1::Fork(fork) => vec![&fork.interventions],
        CommitRequestV1::Ensemble(ensemble) => ensemble
            .forks
            .iter()
            .map(|fork| fork.interventions.as_slice())
            .collect(),
    }
}

/// Why the members do not make an ensemble; a Fork has no members to count.
fn ensemble_refusal(request: &CommitRequestV1) -> Option<&'static str> {
    let CommitRequestV1::Ensemble(ensemble) = request else {
        return None;
    };
    if ensemble.forks.len() < 2 {
        return Some("an ensemble needs two conditions");
    }
    (!ensemble
        .forks
        .iter()
        .any(|fork| fork.condition == ConditionV1::Adversarial))
    .then_some("an ensemble needs an adversarial condition")
}

/// The checks that need no store read: the Tick size and the ensemble shape.
fn check_shape(request: &CommitRequestV1, tick_events: u64) -> Result<(), AdmissionErrorV1> {
    if tick_events > MAX_TICK_EVENTS {
        return Err(AdmissionErrorV1::Rejected(format!(
            "one Tick needs {tick_events} Events and a Fork Tick holds at most {MAX_TICK_EVENTS}"
        )));
    }
    ensemble_refusal(request).map_or(Ok(()), |detail| {
        Err(AdmissionErrorV1::Rejected(detail.to_owned()))
    })
}

/// The one schema whose Drivers declare `field`.
fn schema_of(targets: &[(u32, String)], field: &str) -> Option<u32> {
    let mut schemas = targets
        .iter()
        .filter(|(_, declared)| declared.as_str() == field)
        .map(|(schema, _)| *schema);
    schemas
        .next()
        .filter(|first| schemas.all(|schema| schema == *first))
}

/// The declared schema of every Intervention, per member.
pub(super) fn member_schemas(
    members: &[&[InterventionRequestV1]],
    targets: &[(u32, String)],
) -> Result<Vec<Vec<u32>>, AdmissionErrorV1> {
    members
        .iter()
        .map(|member| {
            member
                .iter()
                .map(|item| schema_of(targets, &item.field))
                .collect::<Option<Vec<_>>>()
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            AdmissionErrorV1::Rejected("a field is not declared by exactly one Driver".to_owned())
        })
}

/// Stands for the consent decision that is not made yet: a plan holds no zero
/// digest.
const UNDECIDED_CONSENT: [u8; 32] = [0xff; 32];

/// Derive every member plan and check every target.
///
/// The consent values are not decided yet, so the plans carry placeholders and
/// are thrown away.
fn check_plans(
    admission: &AdmissionV1,
    request: &CommitRequestV1,
    inputs: &AdmittedInputsV1,
    scope: &RoomScopeV1,
) -> Result<(), AdmissionErrorV1> {
    let consent_refs = ConsentRefsV1 {
        room: Ulid::nil(),
        grant: Ulid::nil(),
    };
    let planner = MemberPlanner {
        consent_refs: &consent_refs,
        pinned: pinned_authority(request.kind(), admission.principal_id, 0, UNDECIDED_CONSENT),
        inputs,
        entity: admission.entity,
        request_digest: request.request_digest().unwrap_or_default(),
        horizon: horizon_of(request.horizon_ticks()),
    };
    let targets = DeclaredTargetsV1::new(admission.installed.targets.iter().cloned());
    let intervenable = (0_u8..)
        .zip(member_interventions(request))
        .map(|(member, requested)| {
            planner.member_plan(member, requested).map(|plan| {
                plan.interventions
                    .iter()
                    .all(|item| target_is_intervenable(scope, &targets, item))
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(plan_refusal)?;
    intervenable
        .iter()
        .all(|member| *member)
        .then_some(())
        .ok_or_else(|| AdmissionErrorV1::Rejected("a target is not intervenable".to_owned()))
}

const fn room_ref(reference: &PreviewRevisionRefV1) -> RoomRevisionRefV1 {
    RoomRevisionRefV1 {
        room_id: reference.id,
        revision: reference.revision.get(),
        provenance_digest: reference.digest,
    }
}

/// What the preview and its factual cut bind.
struct BoundCutV1 {
    room: RoomRevisionRefV1,
    mode_profile_digest: [u8; 32],
    parent_cut_tick: u64,
}

/// The version of the society area Plugins a room that can be forked names.
const AREA_VERSION: &str = "0.1.0";

/// The society participant of a room that names the three society areas and
/// has exactly one.
fn room_society(
    plugins: &[RoomPluginRefV1],
    participants: &[RoomParticipantV1],
) -> Result<EntityId, &'static str> {
    let named = |area: SocietyArea| {
        plugins
            .iter()
            .any(|plugin| plugin.plugin_id == area.plugin_name() && plugin.version == AREA_VERSION)
    };
    SocietyArea::all()
        .into_iter()
        .all(named)
        .then_some(())
        .ok_or("the room does not name the three society areas at 0.1.0")
        .and_then(|()| {
            society_participant(participants)
                .ok_or("the room does not have exactly one society participant")
        })
}

/// Refuse a room revision that no Fork can run, and an Intervention that aims
/// an area field at another participant than the society.
fn check_room(
    plugins: &[RoomPluginRefV1],
    participants: &[RoomParticipantV1],
    members: &[&[InterventionRequestV1]],
) -> Result<(), AdmissionErrorV1> {
    let area_field = |item: &&InterventionRequestV1| {
        SocietyArea::all()
            .iter()
            .any(|area| area.intervention_field() == item.field)
    };
    room_society(plugins, participants)
        .and_then(|society| {
            members
                .iter()
                .copied()
                .flatten()
                .filter(area_field)
                .all(|item| item.target_entity_id == society.inner())
                .then_some(())
                .ok_or("an area field targets a participant other than the society")
        })
        .map_err(|detail| AdmissionErrorV1::Rejected(detail.to_owned()))
}

/// Check the shape, the room and the composition, and answer the schemas of
/// the declared fields.
fn checked_schemas(
    admission: &AdmissionV1,
    request: &CommitRequestV1,
    room: &RoomSourcesV1,
) -> Result<Vec<Vec<u32>>, AdmissionErrorV1> {
    check_shape(request, admission.installed.tick_events)?;
    let members = member_interventions(request);
    check_room(&room.plugins, &room.participants, &members)?;
    let composition = admission.installed.bindings.plugin_composition_digest;
    if composition != room.plugin_composition_hash {
        return Err(AdmissionErrorV1::IncompatibleProfile);
    }
    member_schemas(&members, &admission.installed.targets)
}

/// Check the composition, the declared fields and every plan, and answer what
/// the plans are derived from.
fn bound_inputs(
    admission: &AdmissionV1,
    request: &CommitRequestV1,
    sources: &CommitSourcesV1,
    bound: BoundCutV1,
) -> Result<AdmittedInputsV1, AdmissionErrorV1> {
    let schema_ids = checked_schemas(admission, request, &sources.room)?;
    let inputs = AdmittedInputsV1 {
        bindings: PlanBindingsV1 {
            parent_cut_tick: bound.parent_cut_tick,
            replay_claim: requested_claim(sources.parent_cut_digest),
            ..sources.bind(request.parent_cut(), admission.installed.bindings.clone())
        },
        room: bound.room,
        mode_profile_digest: bound.mode_profile_digest,
        profile_digest: admission.installed.profile_digest,
        schema_ids,
    };
    check_plans(admission, request, &inputs, &sources.room.scope)?;
    Ok(inputs)
}

/// Check a new request against the profile gate, its preview and parent cut,
/// and its Interventions.
///
/// # Errors
/// The [`AdmissionErrorV1`] of the first check that fails, in that order.
pub fn admit_request(
    host: &mut ErasureExecutionHostV1,
    admission: &AdmissionV1,
    request: &CommitRequestV1,
) -> Result<AdmittedRequestV1, AdmissionErrorV1> {
    let mode_profile_digest = check_profile(host, request.profile_id())?;
    let claimed = committed_preview(host, admission, request.preview_id())?;
    let room_consent = bound_room(host, admission.actor, &claimed.claim.request.scenario_room)?;
    let factual = factual_timeline_id(EventId::from_ulid(request.preview_id()));
    let (factual_owner, parent_cut_tick) = factual_cut(host, factual, request.parent_cut())?;
    let room = room_ref(&claimed.claim.request.scenario_room);
    let sources =
        load_commit_sources(host, &room, request.parent_cut()).map_err(sources_refusal)?;
    let bound = BoundCutV1 {
        room,
        mode_profile_digest,
        parent_cut_tick,
    };
    let inputs = bound_inputs(admission, request, &sources, bound)?;
    Ok(AdmittedRequestV1 {
        inputs,
        room_consent,
        factual_owner,
        participants: sources.room.participants,
    })
}

/// The checks of [`admit_request`] run again inside the commit, keeping the
/// refusal they give.
struct RevalidationV1<'a> {
    admission: &'a AdmissionV1,
    refused: Option<AdmissionErrorV1>,
}

impl CommitInputsV1 for RevalidationV1<'_> {
    fn admit(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        request: &CommitRequestV1,
    ) -> Result<AdmittedInputsV1, CommitErrorV1> {
        admit_request(host, self.admission, request)
            .map(|admitted| admitted.inputs)
            .map_err(|refused| {
                self.refused = Some(refused);
                CommitErrorV1::Rejected
            })
    }
}

/// Why an admitted request was not committed.
#[derive(Debug)]
pub enum CommitRefusalV1 {
    /// A check run again inside the commit refused it.
    Admission(AdmissionErrorV1),
    /// The commit itself refused or failed.
    Commit(CommitErrorV1),
}

/// Whether [`commit_admitted`] would append for `command`, by the same checks.
/// Nothing is written.
pub fn commit_admitted_appends(
    host: &mut ErasureExecutionHostV1,
    admission: &AdmissionV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
) -> bool {
    let mut inputs = RevalidationV1 {
        admission,
        refused: None,
    };
    commit_appends(host, &mut inputs, state, limits, command)
}

/// Commit an admitted request, checking it again first.
///
/// # Errors
/// The refusal of the repeated checks, or else of the commit.
pub fn commit_admitted(
    host: &mut ErasureExecutionHostV1,
    admission: &AdmissionV1,
    state: &CommitStateV1<'_>,
    limits: &CommitLimitsV1,
    command: &CommitCommandV1,
) -> Result<CommittedClaimV1, CommitRefusalV1> {
    let mut inputs = RevalidationV1 {
        admission,
        refused: None,
    };
    let committed = commit_request(host, &mut inputs, state, limits, command);
    let refused = inputs.refused.map(CommitRefusalV1::Admission);
    committed.map_err(|error| refused.unwrap_or(CommitRefusalV1::Commit(error)))
}

/// The `provenance.digest` of the requester's preview `preview_id`.
///
/// # Errors
/// [`DecisionPreviewErrorV1::NotFound`] for no such preview, and the causes of
/// a failed read.
pub fn preview_digest(
    host: &mut ErasureExecutionHostV1,
    preview_id: Ulid,
    principal_id: [u8; 16],
    actor: EntityId,
) -> Result<[u8; 32], DecisionPreviewErrorV1> {
    let preview = EventId::from_ulid(preview_id);
    scan(host)
        .and_then(|scanned| owned_claim(&scanned.events, preview, principal_id, actor))
        .and_then(|claimed| claimed_provenance(host, &claimed))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
