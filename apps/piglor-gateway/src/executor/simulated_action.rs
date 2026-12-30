//! The simulated-action store commands (ADR-141, Redmine #306).
//!
//! Every simulated action of one Decision Preview commits on the preview's
//! factual Timeline: a root whose identity is derived from the preview ID,
//! owned by the preview's actor and created by the first fresh attempt
//! (ADR-141 P5, P6). Each `pub(crate)` function runs inside one store
//! command on the store worker:
//!
//! - `lookup_simulated_preview` finds the actor's `committed` preview and
//!   its consent reference (P13 steps 7 and 8);
//! - `commit_simulated_action` re-runs that lookup, finds an exact retry
//!   inside the factual Timeline's erasure fence, refuses a fresh attempt
//!   whose live row is refused, counts it, opens the factual Timeline under
//!   its two ceilings, and admits the action through the host admission;
//! - `retry_simulated_action` serves a Gateway without a World catalogue: the
//!   same lookups, then the retained receipt or a refusal.
//!
//! The Decision Preview read derives the preview's factual Timeline and its
//! last action with `preview_actions` (P20). Its backwards scan follows
//! ADR-141 erratum P20/§7 (owner-approved 2026-11-29): the store cannot skip
//! an oversized Event, so the scan reads chunks of four Events under the
//! Gateway-wide payload and type caps and checks its 1 MiB and 1 s budgets
//! between chunks, reading at most about 2.3 MiB.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use pos_core::{
    store::{EventReadBounds, SeqRange},
    AppendDedupKey, EntityId, ErasureHostErrorV1, Event, EventId, PipelineAttemptIdV1,
    PipelineContractErrorV1, PipelineReceiptLookupV1, Seq, Timeline, TimelineId,
};
use pos_runtime::{
    ErasureCommandSenderV1, ErasureExecutionHostV1, HumanActionAdmissionErrorV1, PluginRegistry,
    PreviewClaimV1,
};

use crate::{
    authorization::{GatewayAuthorization, GatewayAuthorizationDecision},
    decision_preview::DecisionPreviewErrorV1,
    event_cursor,
    simulated_action::{
        factual_timeline_id, DecisionPreviewActionsV1, LastSimulatedActionV1,
        SimulatedActionErrorV1, SimulatedActionOutcomeV1, SimulatedActionReceiptV1,
        SimulatedRefusalV1, FACTUAL_TIMELINE_NAME, MAX_FACTUAL_TIMELINES_PER_PRINCIPAL,
    },
    AdmittedAction, GatewayError, EVENT_TYPE_ACTION, MAX_EVENT_PAYLOAD_BYTES, MAX_EVENT_TYPE_BYTES,
};

use super::consent_read::{core_error, is_frozen, FencedReadErrorV1, FencedReadV1};
use super::{
    action_admission::{action_attempt_id, action_attempt_key},
    admit_host_action, committed_receipt_action,
    decision_preview::{is_claim, owned_claim, preview_is_committed, scan, PreviewQuotaV1},
    host_action_error, owned_creation_error, reauthorize_action, with_host_action_fence,
    ActionAttemptRequest, ActionCommandContext, ActionCommandError, AuthorizedActionContext,
    StoreExecutorError, UnadmittedActionV1,
};

/// The most Events one backwards chunk of the last-action scan reads.
const LAST_ACTION_CHUNK_EVENTS: usize = 4;
/// The sequences a chunk spans beyond its highest one.
const LAST_ACTION_CHUNK_SPAN: u64 = 3;
/// The most payload and type bytes one last-action scan reads (P20).
const LAST_ACTION_SCAN_BYTES: usize = 1024 * 1024;
/// The most time one last-action scan takes (P20).
const LAST_ACTION_SCAN_TIME: Duration = Duration::from_secs(1);

type PreviewResult<T> = Result<T, DecisionPreviewErrorV1>;

/// Why a commit command answered no receipt.
#[derive(Debug)]
pub(crate) enum SimulatedCommitErrorV1 {
    /// A typed refusal of ADR-141 section 5.
    Refused(SimulatedActionErrorV1),
    /// A failure of the #319 admission sequence; an authorization failure
    /// is answered only after the permit is released.
    Action(ActionCommandError),
}

impl From<DecisionPreviewErrorV1> for SimulatedCommitErrorV1 {
    fn from(error: DecisionPreviewErrorV1) -> Self {
        Self::Refused(SimulatedActionErrorV1::Preview(error))
    }
}

impl From<ActionCommandError> for SimulatedCommitErrorV1 {
    fn from(error: ActionCommandError) -> Self {
        Self::Action(error)
    }
}

type CommitResult<T> = Result<T, SimulatedCommitErrorV1>;

/// The ceilings and quota a fresh attempt is admitted against.
pub(crate) struct SimulatedLimitsV1 {
    /// The owned-Event ceiling of a Timeline (`events_per_timeline`).
    pub(crate) max_events: u64,
    /// The client root-Timeline ceiling (`root_timelines`, P8).
    pub(crate) max_roots: usize,
    /// The host Timelines the root ceiling leaves out.
    pub(crate) host_roots: Vec<TimelineId>,
    /// The per-minute quota of fresh attempts (P21).
    pub(crate) quota: Arc<Mutex<PreviewQuotaV1>>,
}

/// One attempt as the preview check and the receipt lookup need it; nothing
/// here depends on an installed action registry.
pub(crate) struct SimulatedRequestV1 {
    /// The preview the action is admitted against.
    pub(crate) preview_id: EventId,
    /// The acting Principal.
    pub(crate) principal_id: [u8; 16],
    /// The encoded proposal; its actor is the acting entity.
    pub(crate) proposal: pos_core::ProposedAction,
    /// The authorizer, the action decision and the Event bus.
    pub(crate) authorized: AuthorizedActionContext,
    /// The caller's key and the bound `observed_seq`.
    pub(crate) attempt: ActionAttemptRequest,
}

/// One commit command.
pub(crate) struct SimulatedCommitV1 {
    /// The attempt.
    pub(crate) request: SimulatedRequestV1,
    /// The installed World action registry.
    pub(crate) registry: Arc<PluginRegistry>,
    /// The ceilings and quota of a fresh attempt.
    pub(crate) limits: SimulatedLimitsV1,
}

impl SimulatedCommitV1 {
    /// The #319 admission context of this command on its factual Timeline.
    fn admission_context(&self) -> ActionCommandContext<'_> {
        let request = &self.request;
        ActionCommandContext {
            timeline: factual_timeline_id(request.preview_id),
            registry: self.registry.as_ref(),
            proposal: &request.proposal,
            authorization: request.authorized.authorization.as_ref(),
            decision: &request.authorized.decision,
            bus: &request.authorized.bus,
            attempt: request.attempt,
            maximum: self.limits.max_events,
            clock: request.authorized.clock,
            live_refused: request.authorized.live_refused,
        }
    }
}

/// What the receipt lookup of step 10.2 found.
enum SimulatedAttemptV1 {
    /// The retained receipt of an exact retry.
    Retained(Box<AdmittedAction>),
    /// A fresh attempt: the `decision-previews` Events and whether the
    /// factual Timeline is recorded.
    Fresh { events: Vec<Event>, recorded: bool },
}

/// The consent reference of the `committed` preview `preview_id` of
/// `principal_id` acting as `actor` (P13 steps 7 and 8).
///
/// # Errors
/// [`DecisionPreviewErrorV1::NotFound`] for an unknown, foreign or
/// not-`committed` preview alike, the internal-failure arm for a corrupt
/// payload, and the store failures of the reads.
pub(crate) fn lookup_simulated_preview(
    host: &mut ErasureExecutionHostV1,
    preview: (EventId, [u8; 16], EntityId),
) -> CommitResult<EntityId> {
    scan(host)
        .and_then(|scan| committed_preview(host, &scan.events, preview))
        .map_err(SimulatedCommitErrorV1::from)
}

/// The commit command of step 10.
///
/// # Errors
/// The refusals of steps 10.1 to 10.5 and the failures of the #319
/// admission; none commits an Event, though a refused first attempt keeps
/// the factual Timeline it opened (D18).
pub(crate) fn commit_simulated_action(
    host: &mut ErasureExecutionHostV1,
    commit: &SimulatedCommitV1,
    now: Instant,
) -> CommitResult<SimulatedActionOutcomeV1> {
    let context = commit.admission_context();
    let attempt = checked_attempt(host, &commit.request)?;
    let (action, retried) = admitted_attempt(host, (commit, &context), attempt, now)?;
    Ok(SimulatedActionOutcomeV1 {
        receipt: simulated_receipt(host, context.timeline, action.event()),
        retried,
    })
}

/// Whether [`commit_simulated_action`] would write for `commit`, so that the
/// actor needs a person key first: no receipt answers the attempt and it
/// passes every check made before the first write.
///
/// This writes, audits and counts nothing. The commit makes the same checks
/// again and gives the answer, so a check that fails here is `false`.
pub(crate) fn simulated_action_needs_key(
    host: &mut ErasureExecutionHostV1,
    commit: &SimulatedCommitV1,
    now: Instant,
) -> bool {
    checked_preview(host, &commit.request)
        .and_then(|(events, recorded)| {
            let looked_up = if recorded {
                fenced_retained(host, &commit.request).map(|(retained, _)| retained)
            } else {
                first_observation(commit.request.attempt)
            };
            if looked_up?.is_some() {
                return Ok(false);
            }
            require_live_row(commit.request.authorized.live_refused)?;
            let quota = &commit.limits.quota;
            let mut windows = quota.lock().unwrap_or_else(PoisonError::into_inner);
            let checked = windows.check(commit.request.principal_id, now);
            drop(windows);
            checked.map_err(quota_exceeded)?;
            if recorded {
                return Ok(true);
            }
            require_factual_room(host, commit, &events).map(|()| true)
        })
        .unwrap_or(false)
}

/// The refusal of a Principal whose window of fresh attempts is used.
const fn quota_exceeded(retry_after: Duration) -> SimulatedCommitErrorV1 {
    SimulatedCommitErrorV1::Refused(SimulatedActionErrorV1::QuotaExceeded { retry_after })
}

/// The action of a checked attempt and whether it was an exact retry: a
/// retained one is answered, a fresh one admitted.
fn admitted_attempt(
    host: &mut ErasureExecutionHostV1,
    (commit, context): (&SimulatedCommitV1, &ActionCommandContext<'_>),
    attempt: SimulatedAttemptV1,
    now: Instant,
) -> CommitResult<(AdmittedAction, bool)> {
    match attempt {
        SimulatedAttemptV1::Retained(action) => Ok((*action, true)),
        SimulatedAttemptV1::Fresh { events, recorded } => {
            let fresh = FreshAttemptV1 {
                events: &events,
                recorded,
                now,
            };
            fresh_action(host, commit, context, &fresh).map(|action| (action, false))
        }
    }
}

/// The `committed` check of step 8 among the `decision-previews` Events.
fn committed_preview(
    host: &mut ErasureExecutionHostV1,
    events: &[Event],
    (preview_id, principal_id, actor): (EventId, [u8; 16], EntityId),
) -> PreviewResult<EntityId> {
    let claimed = owned_claim(events, preview_id, principal_id, actor)?;
    preview_is_committed(host, &claimed).and_then(|committed| {
        committed
            .then_some(claimed.claim.consent_ref)
            .ok_or(DecisionPreviewErrorV1::NotFound)
    })
}

/// The store command of a Gateway without a World catalogue: step 10.1 and
/// the receipt lookup of step 10.2, and nothing after them.
///
/// # Errors
/// [`SimulatedRefusalV1::IncompatibleProfile`] where no receipt is retained,
/// and the refusals of the preview check and the lookup.
pub(crate) fn retry_simulated_action(
    host: &mut ErasureExecutionHostV1,
    request: &SimulatedRequestV1,
) -> CommitResult<SimulatedActionOutcomeV1> {
    checked_preview(host, request)
        .and_then(|(_, recorded)| {
            if recorded {
                retained_action(host, request)
            } else {
                Ok(None)
            }
        })
        .and_then(|retained| {
            retained.ok_or_else(|| {
                SimulatedCommitErrorV1::Refused(SimulatedRefusalV1::IncompatibleProfile.into())
            })
        })
        .map(|action| {
            let factual = factual_timeline_id(request.preview_id);
            SimulatedActionOutcomeV1 {
                receipt: simulated_receipt(host, factual, action.event()),
                retried: true,
            }
        })
}

/// Steps 10.1 and 10.2: the preview again, then the factual Timeline and
/// the receipt lookup inside its erasure fence.
fn checked_attempt(
    host: &mut ErasureExecutionHostV1,
    request: &SimulatedRequestV1,
) -> CommitResult<SimulatedAttemptV1> {
    checked_preview(host, request).and_then(|(events, recorded)| {
        let looked_up = if recorded {
            retained_action(host, request)
        } else {
            first_observation(request.attempt)
        };
        looked_up.map(|retained| {
            retained.map_or(SimulatedAttemptV1::Fresh { events, recorded }, |action| {
                SimulatedAttemptV1::Retained(Box::new(action))
            })
        })
    })
}

/// Step 10.1: the preview again, then the `decision-previews` Events and
/// whether the store records the factual Timeline.
fn checked_preview(
    host: &mut ErasureExecutionHostV1,
    request: &SimulatedRequestV1,
) -> CommitResult<(Vec<Event>, bool)> {
    let actor = request.proposal.actor_entity_id;
    let preview = (request.preview_id, request.principal_id, actor);
    let factual = factual_timeline_id(request.preview_id);
    scan(host)
        .and_then(|scan| committed_preview(host, &scan.events, preview).map(|_| scan.events))
        .map_err(SimulatedCommitErrorV1::from)
        // The shape check runs before the decision is re-authorized inside
        // the fence; it reveals nothing beyond the preview lookup, which
        // already proved the caller's own committed preview.
        .and_then(|events| {
            recorded_factual(host, factual, actor).map(|recorded| (events, recorded))
        })
}

/// Whether the store records the factual Timeline `factual`; a recorded
/// one must have the shape the commit command creates (P15).
fn recorded_factual(
    host: &mut ErasureExecutionHostV1,
    factual: TimelineId,
    actor: EntityId,
) -> CommitResult<bool> {
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(factual))
        .map_err(commit_host_error)
        .and_then(|recorded| {
            if recorded {
                shaped_factual(host, factual, actor)
            } else {
                Ok(false)
            }
        })
}

/// The metadata of the recorded factual Timeline `factual` has the shape
/// the commit command creates; a frozen one is refused as deleted.
fn shaped_factual(
    host: &mut ErasureExecutionHostV1,
    factual: TimelineId,
    actor: EntityId,
) -> CommitResult<bool> {
    host.read_fenced(|reads| reads.timeline(factual))
        .map_err(commit_read_error)
        .and_then(|timeline| {
            factual_shape(timeline.as_ref(), actor)
                .map(|_| true)
                .map_err(SimulatedCommitErrorV1::from)
        })
}

/// A fenced read refusal on the factual Timeline.
fn commit_read_error(error: FencedReadErrorV1) -> SimulatedCommitErrorV1 {
    SimulatedCommitErrorV1::Action(ActionCommandError::Executor(StoreExecutorError::Store(
        core_error(error),
    )))
}

/// A host refusal on the factual Timeline, answered as the admission answers
/// it (a frozen Timeline is `403 deleted`).
fn commit_host_error(error: ErasureHostErrorV1) -> SimulatedCommitErrorV1 {
    SimulatedCommitErrorV1::Action(host_action_error(error))
}

/// The head of a recorded factual Timeline whose owner is `actor`, whose
/// name is the factual name and which is no Fork; any other recorded
/// Timeline under the derived identity is the internal-failure arm (P15).
fn factual_shape(timeline: Option<&Timeline>, actor: EntityId) -> PreviewResult<Seq> {
    timeline
        .filter(|timeline| {
            timeline.meta.owner == Some(actor)
                && timeline.meta.name.as_deref() == Some(FACTUAL_TIMELINE_NAME)
                && timeline.meta.fork_point.is_none()
        })
        .map(|timeline| timeline.head)
        .ok_or(DecisionPreviewErrorV1::Internal)
}

/// Step 10.2 on a recorded factual Timeline: the retained receipt of an
/// exact retry, looked up inside its erasure fence after the decision is
/// re-authorized, so a retry on a frozen Timeline is refused, never
/// answered.
fn retained_action(
    host: &mut ErasureExecutionHostV1,
    request: &SimulatedRequestV1,
) -> CommitResult<Option<AdmittedAction>> {
    fenced_retained(host, request).map(|(retained, fenced)| {
        retained.inspect(|action| {
            let authorization = &request.authorized.authorization;
            audit_retry(authorization, &fenced, action.event().id);
        })
    })
}

/// [`retained_action`] before its audit: the retained receipt and the decision
/// re-authorized inside the fence.
fn fenced_retained(
    host: &mut ErasureExecutionHostV1,
    request: &SimulatedRequestV1,
) -> CommitResult<(Option<AdmittedAction>, GatewayAuthorizationDecision)> {
    let timeline = factual_timeline_id(request.preview_id);
    let authorized = &request.authorized;
    let looked_up = (timeline, &request.proposal, request.attempt);
    with_host_action_fence(host, timeline, |sender| {
        reauthorize_action(
            &authorized.authorization,
            &authorized.decision,
            authorized.clock,
        )
        .and_then(|fenced| {
            retained_retry(sender, &authorized.decision, looked_up)
                .map(|retained| (retained, fenced))
        })
    })
    .map_err(SimulatedCommitErrorV1::Action)
}

/// The action the store retains for this exact request, if it retries a
/// committed one. Both action routes answer a retry from it, and it needs no
/// action registry.
///
/// # Errors
/// An idempotency key another request holds, a store failure, or an attempt
/// the host cannot identify.
pub(super) fn retained_retry(
    sender: &mut ErasureCommandSenderV1<'_>,
    decision: &GatewayAuthorizationDecision,
    (timeline, proposal, attempt): (TimelineId, &pos_core::ProposedAction, ActionAttemptRequest),
) -> Result<Option<AdmittedAction>, ActionCommandError> {
    let key = action_attempt_key(decision, timeline, attempt);
    let dedup_key = AppendDedupKey::from_keyed_hash(*key.as_bytes());
    action_attempt_id(key, proposal, attempt)
        .map_err(host_contract_error)
        .and_then(|attempt_id| lookup_receipt(sender, timeline, (dedup_key, attempt_id)))
}

/// The host-contract failure of an attempt the host cannot identify.
const fn host_contract_error(error: PipelineContractErrorV1) -> ActionCommandError {
    ActionCommandError::Admission(HumanActionAdmissionErrorV1::HostContract(error))
}

/// Audit an exact retry again, as the #319 admission audits a recovered
/// duplicate with the decision re-authorized at the commit fence; its Event
/// was announced when it committed.
fn audit_retry(
    authorization: &GatewayAuthorization,
    fenced: &GatewayAuthorizationDecision,
    event_id: EventId,
) {
    authorization.record_audit_synchronously(fenced.audit().with_event_id(event_id));
}

/// The answer of an absent factual Timeline, which holds no receipt: a fresh
/// attempt when its request observed sequence 0, else a stale observation.
fn first_observation(attempt: ActionAttemptRequest) -> CommitResult<Option<AdmittedAction>> {
    if attempt.observed_through == Some(Seq::ZERO) {
        Ok(None)
    } else {
        Err(SimulatedCommitErrorV1::Refused(
            SimulatedActionErrorV1::Gateway(GatewayError::ActionObservationStale),
        ))
    }
}

/// The receipt the store retains for the attempt `(key, attempt_id)`.
fn lookup_receipt(
    sender: &mut ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
    (key, attempt_id): (AppendDedupKey, PipelineAttemptIdV1),
) -> Result<Option<AdmittedAction>, ActionCommandError> {
    sender
        .with_scheduled_admission(|ports| {
            ports
                .lookup_pipeline_receipt(timeline, key, attempt_id)
                .map_err(HumanActionAdmissionErrorV1::Store)
                .map_err(ActionCommandError::Admission)
        })
        .map_err(host_action_error)
        // Flatten the host's refusal and the lookup's own failure into one.
        .and_then(std::convert::identity)
        .and_then(|lookup| retained_receipt_lookup(sender, timeline, lookup))
}

/// The answer of one receipt lookup: a retained receipt is the committed
/// action of an exact retry, a key another request holds a conflict.
fn retained_receipt_lookup(
    sender: &mut ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
    lookup: PipelineReceiptLookupV1,
) -> Result<Option<AdmittedAction>, ActionCommandError> {
    match lookup {
        PipelineReceiptLookupV1::Absent => Ok(None),
        PipelineReceiptLookupV1::Retained(receipt) => {
            committed_receipt_action(sender, timeline, &receipt, true).map(Some)
        }
        PipelineReceiptLookupV1::Conflict => Err(ActionCommandError::Admission(
            HumanActionAdmissionErrorV1::IdempotencyConflict,
        )),
    }
}

/// A fresh attempt as step 10.2 left it.
struct FreshAttemptV1<'a> {
    events: &'a [Event],
    recorded: bool,
    now: Instant,
}

/// Steps 10.3 to 10.5 of a fresh attempt: count it, open the factual
/// Timeline when it is absent, then admit the action.
fn fresh_action(
    host: &mut ErasureExecutionHostV1,
    commit: &SimulatedCommitV1,
    context: &ActionCommandContext<'_>,
    fresh: &FreshAttemptV1<'_>,
) -> CommitResult<AdmittedAction> {
    require_live_row(context.live_refused).and_then(|()| {
        count_attempt(&commit.limits.quota, commit.request.principal_id, fresh.now)
    })?;
    if !fresh.recorded {
        open_factual(host, commit, fresh.events, context.timeline)?;
    }
    admit_host_action(host, context)
        .map(|(action, _)| action)
        .map_err(SimulatedCommitErrorV1::Action)
}

/// A fresh attempt needs a live row the current trust policy does not refuse.
const fn require_live_row(refused: bool) -> CommitResult<()> {
    if refused {
        Err(SimulatedCommitErrorV1::Action(
            ActionCommandError::Unadmitted(UnadmittedActionV1::LiveRowRefused),
        ))
    } else {
        Ok(())
    }
}

/// Step 10.3: count one fresh attempt of `principal_id` at `now`, unless
/// its window's attempts are used.
fn count_attempt(
    quota: &Mutex<PreviewQuotaV1>,
    principal_id: [u8; 16],
    now: Instant,
) -> CommitResult<()> {
    let mut windows = quota.lock().unwrap_or_else(PoisonError::into_inner);
    let checked = windows.check(principal_id, now);
    if checked.is_ok() {
        windows.count(principal_id, now);
    }
    drop(windows);
    checked.map_err(quota_exceeded)
}

/// The per-Principal ceiling, then the root ceiling, of a factual Timeline
/// yet to be created.
fn require_factual_room(
    host: &mut ErasureExecutionHostV1,
    commit: &SimulatedCommitV1,
    events: &[Event],
) -> CommitResult<()> {
    let held = factual_timelines_of(host, events, commit.request.principal_id)?;
    if held >= MAX_FACTUAL_TIMELINES_PER_PRINCIPAL {
        return Err(SimulatedCommitErrorV1::Refused(
            SimulatedRefusalV1::FactualTimelineLimit.into(),
        ));
    }
    require_factual_root_headroom(host, &commit.limits)
}

/// Step 10.4: the per-Principal ceiling, the root ceiling, then the
/// creation of the factual Timeline, owned by the actor (P36, P8, P6).
fn open_factual(
    host: &mut ErasureExecutionHostV1,
    commit: &SimulatedCommitV1,
    events: &[Event],
    factual: TimelineId,
) -> CommitResult<()> {
    require_factual_room(host, commit, events)?;
    host.command_sender()
        .and_then(|mut commands| {
            commands.create_owned_root_with_id(
                factual,
                FACTUAL_TIMELINE_NAME,
                commit.request.proposal.actor_entity_id,
            )
        })
        .map(drop)
        .map_err(|error| {
            SimulatedCommitErrorV1::Action(ActionCommandError::Executor(StoreExecutorError::Store(
                owned_creation_error(error),
            )))
        })
}

/// The factual Timelines of the previews of `principal_id` that still hold a
/// place: one the store records and that can still be read.
fn factual_timelines_of(
    host: &mut ErasureExecutionHostV1,
    events: &[Event],
    principal_id: [u8; 16],
) -> CommitResult<usize> {
    events
        .iter()
        .filter(|event| is_claim(event))
        .try_fold(0, |held, claim| {
            holds_factual(host, claim, principal_id).map(|holds| held + usize::from(holds))
        })
}

/// Whether the claim Event `claim` is a preview of `principal_id` whose
/// factual Timeline holds a place.
fn holds_factual(
    host: &mut ErasureExecutionHostV1,
    claim: &Event,
    principal_id: [u8; 16],
) -> CommitResult<bool> {
    let stored = PreviewClaimV1::from_payload(claim.payload.as_slice())
        .map_err(|_| DecisionPreviewErrorV1::Internal)?;
    if stored.principal_id != principal_id {
        return Ok(false);
    }
    let factual = factual_timeline_id(claim.id);
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(factual))
        .map_err(commit_host_error)
        .and_then(|recorded| {
            if recorded {
                still_open(host, factual)
            } else {
                Ok(false)
            }
        })
}

/// Whether the recorded Timeline `factual` can still be read. One that an
/// erasure has frozen, or whose owner's key is not active, holds no place any
/// more. A read that fails for another reason is no answer, so it refuses the
/// attempt and never frees a place.
fn still_open(host: &mut ErasureExecutionHostV1, factual: TimelineId) -> CommitResult<bool> {
    let read = host.read_fenced(|reads| reads.timeline(factual));
    if is_frozen(&read) {
        return Ok(false);
    }
    read.map(|_| true).map_err(commit_read_error)
}

/// The root ceiling of P8: the client roots, host Timelines left out, must
/// leave room for one more.
fn require_factual_root_headroom(
    host: &mut ErasureExecutionHostV1,
    limits: &SimulatedLimitsV1,
) -> CommitResult<()> {
    host.read_fenced(|reads| {
        reads.client_root_timeline_count_bounded(limits.max_roots, &limits.host_roots)
    })
    .map_err(commit_read_error)
    .and_then(|roots| root_headroom(roots, limits.max_roots))
}

/// Room for one more root when `roots` client roots are held under the
/// ceiling `max_roots`.
const fn root_headroom(roots: usize, max_roots: usize) -> CommitResult<()> {
    if roots < max_roots {
        Ok(())
    } else {
        Err(SimulatedCommitErrorV1::Refused(
            SimulatedActionErrorV1::Gateway(GatewayError::TimelineLimitReached {
                maximum: max_roots,
            }),
        ))
    }
}

/// The receipt of the Event `event` on the factual Timeline `factual`,
/// its `next_cursor` under the current inventory generation (P17, D21).
fn simulated_receipt(
    host: &ErasureExecutionHostV1,
    factual: TimelineId,
    event: &Event,
) -> SimulatedActionReceiptV1 {
    let next_cursor = host
        .containment_gate()
        .inventory_generation()
        .ok()
        .map(|generation| {
            event_cursor(
                generation,
                &factual.to_string(),
                event.seq.as_u64().saturating_add(1),
            )
        });
    SimulatedActionReceiptV1 {
        timeline_id: factual,
        event_id: event.id,
        seq: event.seq,
        next_cursor,
    }
}

/// The factual Timeline and the last action of the preview `preview_id` of
/// `actor`, derived on read (P20, D18).
///
/// # Errors
/// The internal-failure arm for a misshapen factual Timeline, and the
/// store failures of the reads.
pub(super) fn preview_actions(
    host: &mut ErasureExecutionHostV1,
    preview_id: EventId,
    actor: EntityId,
) -> PreviewResult<DecisionPreviewActionsV1> {
    let factual = factual_timeline_id(preview_id);
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(factual))
        .map_err(DecisionPreviewErrorV1::from)
        .and_then(|recorded| {
            let last = if recorded {
                let started = Instant::now();
                last_simulated_action(host, factual, actor, &mut || started.elapsed())
            } else {
                Ok(LastSimulatedActionV1::Absent)
            };
            last.map(|last_action| DecisionPreviewActionsV1 {
                factual_timeline_id: recorded.then_some(factual),
                last_action,
            })
        })
}

/// The last action of `actor` on the recorded factual Timeline `factual`.
///
/// The Timeline is scanned from its head backwards in chunks until an
/// action of `actor` is found, the Timeline is exhausted, or the scan read
/// more than its byte budget or took more than its time budget, as
/// `elapsed` reports it. A frozen Timeline is withheld as deleted.
fn last_simulated_action(
    host: &mut ErasureExecutionHostV1,
    factual: TimelineId,
    actor: EntityId,
    elapsed: &mut dyn FnMut() -> Duration,
) -> PreviewResult<LastSimulatedActionV1> {
    let read = host.read_fenced(|reads| reads.timeline(factual));
    unfrozen(read).and_then(|timeline| {
        timeline.map_or(Ok(LastSimulatedActionV1::Deleted), |timeline| {
            let shaped = factual_shape(timeline.as_ref(), actor);
            shaped.and_then(|head| scan_backwards(host, (factual, actor), head, elapsed))
        })
    })
}

/// Scan the factual Timeline `factual` of `actor` back from `head`.
fn scan_backwards(
    host: &mut ErasureExecutionHostV1,
    (factual, actor): (TimelineId, EntityId),
    head: Seq,
    elapsed: &mut dyn FnMut() -> Duration,
) -> PreviewResult<LastSimulatedActionV1> {
    let mut scan = ActionScanV1 {
        factual,
        actor,
        end: head.as_u64(),
        bytes: 0,
    };
    loop {
        // `Ok(None)` reads the next chunk; an answer or a failure ends the
        // scan.
        if let Some(ended) = scan.scan_chunk(host, elapsed()).transpose() {
            return ended;
        }
    }
}

/// `result`, with a frozen Timeline as `None`.
fn unfrozen<T>(result: FencedReadV1<T>) -> PreviewResult<Option<T>> {
    if is_frozen(&result) {
        return Ok(None);
    }
    result.map(Some).map_err(DecisionPreviewErrorV1::from)
}

/// One backwards last-action scan of a factual Timeline.
struct ActionScanV1 {
    factual: TimelineId,
    actor: EntityId,
    /// The highest sequence not yet read; 0 once the Timeline is exhausted.
    end: u64,
    /// The payload and type bytes read so far.
    bytes: usize,
}

impl ActionScanV1 {
    /// Read the next chunk after `elapsed` of scanning; `Some` ends the scan.
    fn scan_chunk(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        elapsed: Duration,
    ) -> PreviewResult<Option<LastSimulatedActionV1>> {
        if let Some(ended) = self.scan_ended(elapsed) {
            return Ok(Some(ended));
        }
        let from = self.end.saturating_sub(LAST_ACTION_CHUNK_SPAN).max(1);
        let range = SeqRange {
            from: Seq::from_u64(from),
            to: Some(Seq::from_u64(self.end)),
        };
        let read =
            host.read_fenced(|reads| reads.read_bounded(self.factual, range, last_action_bounds()));
        unfrozen(read).map(|chunk| {
            chunk.map_or(Some(LastSimulatedActionV1::Deleted), |events| {
                self.end = from - 1;
                self.found(host, &events)
            })
        })
    }

    /// The end of a scan before its next chunk: the Timeline is exhausted,
    /// or a budget is spent.
    fn scan_ended(&self, elapsed: Duration) -> Option<LastSimulatedActionV1> {
        if self.end == 0 {
            Some(LastSimulatedActionV1::Absent)
        } else if self.bytes > LAST_ACTION_SCAN_BYTES || elapsed > LAST_ACTION_SCAN_TIME {
            Some(LastSimulatedActionV1::Unavailable)
        } else {
            None
        }
    }

    /// Count the bytes of `events`, then the receipt of the highest action
    /// of the actor among them.
    fn found(
        &mut self,
        host: &ErasureExecutionHostV1,
        events: &[Event],
    ) -> Option<LastSimulatedActionV1> {
        let read: usize = events
            .iter()
            .map(|event| event.payload.as_slice().len() + event.event_type.as_str().len())
            .sum();
        self.bytes = self.bytes.saturating_add(read);
        events
            .iter()
            .rev()
            .find(|event| {
                event.event_type.as_str() == EVENT_TYPE_ACTION && event.entity == self.actor
            })
            .map(|event| {
                LastSimulatedActionV1::Receipt(simulated_receipt(host, self.factual, event))
            })
    }
}

/// The read bounds of one last-action chunk: every Event a Gateway route
/// writes fits them, so no chunk is refused for one oversized Event
/// (ADR-141 erratum P20/§7 (owner-approved 2026-11-29)).
pub(crate) const fn last_action_bounds() -> EventReadBounds {
    EventReadBounds::new(
        MAX_EVENT_PAYLOAD_BYTES,
        MAX_EVENT_TYPE_BYTES,
        0,
        LAST_ACTION_CHUNK_EVENTS,
    )
}

// Public so the Gateway-level tests share its fixtures, as
// `decision_preview::tests` does.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_tests;
