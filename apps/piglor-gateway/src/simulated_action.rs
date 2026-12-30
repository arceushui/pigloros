//! The simulated-action admission (ADR-141, Redmine #306), Gateway side.
//!
//! A simulated action is one `world.action.v1` `ProposedAction` admitted
//! against a `committed` Decision Preview of the acting entity and committed
//! on the preview's factual Timeline, a per-preview root the actor owns. This
//! module is the Gateway side of ADR-141 section 5 from step 4 on: the action
//! decision and its permit (P37), the installed-catalogue gate (D4), the
//! receipt-maintenance readiness latch (P38), the per-Principal in-flight
//! slot (P21), the preview lookup (D5), the preview's consent re-check with
//! its ADN1 denial evidence (D12) and the typed outcomes. Each store step
//! runs as one command on the store worker
//! ([`crate::executor::simulated_action`]).
//!
//! Nothing here names an HTTP type; [`route`] serves it.

use std::{
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use pos_core::{
    clock::WallTime, ConsentAuthority, EntityId, ErasureGate, EventId, ProposedAction, Seq,
    TimelineId,
};
use pos_runtime::{ErasureExecutionHostV1, PluginRegistry};
use ulid::Ulid;

use crate::{
    authorization::{
        GatewayAuthorization, GatewayAuthorizationDecision, GatewayAuthorizationRequest,
    },
    decision_preview::{DecisionPreviewErrorV1, InFlightSlotV1, InFlightV1},
    executor::{
        decision_preview::PreviewQuotaV1,
        simulated_action::{
            commit_simulated_action, lookup_simulated_preview, retry_simulated_action,
            simulated_action_needs_key, SimulatedCommitErrorV1, SimulatedCommitV1,
            SimulatedLimitsV1, SimulatedRequestV1,
        },
        ActionAttemptRequest, ActionCommandError, AuthorizedActionContext,
    },
    Gateway, GatewayError, GatewayOperationPermitV1,
};

/// The derivation context of a factual Timeline identity (ADR-141 P5).
const FACTUAL_TIMELINE_CONTEXT: &str = "pigloros gateway factual timeline v1";
/// The name a factual Timeline is created with; it is never looked up by
/// this name (ADR-141 P5).
pub(crate) const FACTUAL_TIMELINE_NAME: &str = "decision-preview-factual";
/// The most `submitSimulatedAction` requests one Principal has in flight.
pub(crate) const MAX_SIMULATED_ACTIONS_IN_FLIGHT: usize = 4;
/// The most fresh simulated-action attempts of one Principal per minute.
pub(crate) const MAX_SIMULATED_ACTIONS_PER_MINUTE: u32 = 60;
/// The most factual Timelines the previews of one Principal hold (P36).
pub(crate) const MAX_FACTUAL_TIMELINES_PER_PRINCIPAL: usize = 16;

/// The factual Timeline of the preview `preview_id` (ADR-141 P5).
///
/// It is the ULID of the first 16 bytes of
/// `BLAKE3.derive_key("pigloros gateway factual timeline v1", preview_id)`,
/// the preview ID taken as its 16 big-endian bytes.
#[must_use]
pub fn factual_timeline_id(preview_id: EventId) -> TimelineId {
    let digest = blake3::derive_key(FACTUAL_TIMELINE_CONTEXT, &preview_id.inner().to_bytes());
    let mut identity = [0; 16];
    identity.copy_from_slice(&digest[..16]);
    TimelineId::from_ulid(Ulid::from_bytes(identity))
}

/// The installed World action catalogue of one Gateway (ADR-141 §4).
pub(crate) trait InstalledActionCatalogueV1: Send + Sync {
    /// The action registry for `registration_profile_id`, if installed.
    ///
    /// The profile is the bound mode's ADR-134 section 7 field 9. The
    /// registry is configured with `bodies` and bound to the Gateway's
    /// `consent` authority and erasure `gate`. `Ok(None)` when no such
    /// catalogue is installed.
    ///
    /// # Errors
    /// The refusal of an installed catalogue that cannot be bound.
    fn world_action_registry(
        &self,
        registration_profile_id: &str,
        bodies: &[EntityId],
        consent: ConsentAuthority,
        gate: Arc<dyn ErasureGate>,
    ) -> Result<Option<Arc<PluginRegistry>>, pos_runtime::RuntimeError>;
}

/// The release catalogue port: the reviewed Gateway World entry, registered
/// with the installed EPF1 of the asked profile.
pub(crate) struct ReleaseActionCatalogueV1 {
    /// Whether this composition may register it; `false` answers no catalogue.
    pub(crate) registers: bool,
}

impl InstalledActionCatalogueV1 for ReleaseActionCatalogueV1 {
    fn world_action_registry(
        &self,
        registration_profile_id: &str,
        bodies: &[EntityId],
        consent: ConsentAuthority,
        gate: Arc<dyn ErasureGate>,
    ) -> Result<Option<Arc<PluginRegistry>>, pos_runtime::RuntimeError> {
        self.registers
            .then(|| {
                crate::bind_action_registry_erasure_gate(
                    crate::gateway_action_registry_builder(
                        bodies.iter().copied(),
                        Some(consent),
                        registration_profile_id,
                    ),
                    gate,
                )
            })
            .transpose()
    }
}

/// Why a Gateway has no World registry.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WorldCatalogueAbsentV1 {
    /// The catalogue port answered none.
    #[error("no catalogue is installed")]
    NotInstalled,
    /// An installed catalogue refused to bind.
    #[error("the catalogue did not bind: {0}")]
    Unbound(pos_runtime::RuntimeError),
}

/// Whether receipt maintenance lets action admission proceed.
///
/// A shared atomic state: every composition starts ready, and only the
/// receipt-maintenance supervisor of `serve` latches it.
#[derive(Clone, Debug)]
pub(crate) struct ActionAdmissionReadinessV1 {
    /// The latch and the claim in one word, so a hold and a claim never
    /// interleave.
    state: Arc<AtomicU8>,
    family: u64,
}

/// The state bit of a latched admission.
const LATCHED: u8 = 0b01;
/// The state bit of a claimed receipt maintenance.
const CLAIMED: u8 = 0b10;

/// The next family identity; an identity is never reused in a process.
static NEXT_FAMILY: AtomicU64 = AtomicU64::new(0);

impl Default for ActionAdmissionReadinessV1 {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            family: NEXT_FAMILY.fetch_add(1, Ordering::Relaxed),
        }
    }
}

impl ActionAdmissionReadinessV1 {
    /// Whether action admission may proceed.
    pub(crate) fn admission_ready(&self) -> bool {
        self.state.load(Ordering::Acquire) & LATCHED == 0
    }

    /// The identity of this Gateway and its clones.
    pub(crate) const fn family(&self) -> u64 {
        self.family
    }

    /// Latch admission unless the receipt maintenance is claimed. A hold
    /// before a claim always latches, and one after it never does.
    pub(crate) fn hold(&self) {
        self.state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state & CLAIMED == 0).then_some(state | LATCHED)
            })
            .unwrap_or_else(|unchanged| unchanged);
    }

    /// Whether this call is the first claim of the receipt maintenance of
    /// this Gateway and its clones.
    pub(crate) fn claim(&self) -> bool {
        self.state.fetch_or(CLAIMED, Ordering::AcqRel) & CLAIMED == 0
    }

    /// Let action admission proceed, or hold it until the next call.
    pub(crate) fn set_ready(&self, ready: bool) {
        if ready {
            self.state.fetch_and(!LATCHED, Ordering::AcqRel);
        } else {
            self.state.fetch_or(LATCHED, Ordering::AcqRel);
        }
    }
}

/// The simulated-action state one Gateway holds in memory.
#[derive(Clone)]
pub(crate) struct SimulatedActionsV1 {
    /// The installed World action registry, or why there is none; without one
    /// no fresh action is admitted and only an exact retry is answered.
    pub(crate) registry: Result<Arc<PluginRegistry>, Arc<WorldCatalogueAbsentV1>>,
    pub(crate) quota: Arc<Mutex<PreviewQuotaV1>>,
    in_flight: InFlightV1,
    /// The clock the commit fence re-authorizes at.
    fence_clock: fn() -> WallTime,
}

impl Default for SimulatedActionsV1 {
    fn default() -> Self {
        Self {
            registry: Err(Arc::new(WorldCatalogueAbsentV1::NotInstalled)),
            quota: Arc::new(Mutex::new(PreviewQuotaV1::with_maximum(
                MAX_SIMULATED_ACTIONS_PER_MINUTE,
            ))),
            in_flight: InFlightV1::default(),
            fence_clock: WallTime::now,
        }
    }
}

/// One `submitSimulatedAction` request after its route checks (P13 steps 1
/// to 3).
#[derive(Clone, Debug)]
pub struct SimulatedActionRequestV1 {
    /// The preview the action is admitted against.
    pub preview_id: EventId,
    /// The caller's `Idempotency-Key`.
    pub idempotency_key: String,
    /// The encoded `world.action.v1` proposal; its actor is `entity_id`.
    pub proposal: ProposedAction,
    /// The factual Timeline's Logical Head as observed (`0` before the
    /// first action).
    pub observed_seq: u64,
}

/// The receipt of one committed simulated action (ADR-141 P17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulatedActionReceiptV1 {
    /// The factual Timeline.
    pub timeline_id: TimelineId,
    /// The committed `world.action.v1` Event.
    pub event_id: EventId,
    /// Its sequence on the factual Timeline.
    pub seq: Seq,
    /// The `listEvents` continuation after the Event under the current
    /// inventory generation; `None` when the host binds no generation.
    pub next_cursor: Option<String>,
}

/// A `201` commit or a `200` exact retry of one simulated action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulatedActionOutcomeV1 {
    /// The receipt; a retry recomputes only its `next_cursor` (D21).
    pub receipt: SimulatedActionReceiptV1,
    /// Whether this is an exact retry of a committed action.
    pub retried: bool,
}

/// The last simulated action of a preview as its read derives it (P20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LastSimulatedActionV1 {
    /// The factual Timeline holds no action of the preview's actor.
    Absent,
    /// The receipt of the highest-sequence action of the preview's actor.
    Receipt(SimulatedActionReceiptV1),
    /// The bounded scan ended before an action was found.
    Unavailable,
    /// The factual Timeline is frozen by an erasure.
    Deleted,
}

/// What the simulated actions of one preview add to its read (ADR-141 P20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionPreviewActionsV1 {
    /// The factual Timeline once the store records it.
    pub factual_timeline_id: Option<TimelineId>,
    /// The last action, or why it is withheld.
    pub last_action: LastSimulatedActionV1,
}

/// Why a simulated action was not answered with its receipt (ADR-141 §5).
#[derive(Debug)]
pub enum SimulatedActionErrorV1 {
    /// A failure the served `submitAction` shares.
    ///
    /// An authority, consent or commit-fence denial (recorded as ADN1
    /// evidence first), a stale observation, an idempotency conflict, the
    /// root and Event ceilings, an admission or approval refusal, a store
    /// failure on the factual Timeline, or a store command that never ran.
    Gateway(GatewayError),
    /// A refusal of the shared Decision Preview lookup.
    ///
    /// Its `NotFound` answers an unknown, foreign or not-`committed`
    /// preview alike; its internal-failure arm also answers a misshapen
    /// factual Timeline and an undecodable claim. The route maps it by
    /// delegating to the Decision Preview route's `preview_problem`.
    Preview(DecisionPreviewErrorV1),
    /// A fixed refusal that carries no detail.
    Refused(SimulatedRefusalV1),
    /// The Principal used its per-minute attempts until the window closes.
    QuotaExceeded {
        /// The time left in the current window.
        retry_after: Duration,
    },
}

/// A fixed refusal of a simulated action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimulatedRefusalV1 {
    /// No World action catalogue is installed for the bound mode, and the
    /// request retries no committed action.
    IncompatibleProfile,
    /// Receipt maintenance holds action admission unready.
    AdmissionUnready,
    /// The Principal has its four requests in flight.
    InFlightLimit,
    /// The Principal's previews hold their sixteen factual Timelines.
    FactualTimelineLimit,
}

impl From<SimulatedRefusalV1> for SimulatedActionErrorV1 {
    fn from(refusal: SimulatedRefusalV1) -> Self {
        Self::Refused(refusal)
    }
}

/// The authority of one simulated action: its permit and its decision.
type SimulatedPermitV1 = (GatewayOperationPermitV1, GatewayAuthorizationDecision);

impl Gateway {
    /// Admit one simulated action (ADR-141 section 5 from step 4 on).
    ///
    /// The action is decided for `world.action.v1.submit` on its preview's
    /// factual Timeline, and the permit of that decision is held until the
    /// last store command settles. The readiness latch comes before any
    /// lookup; the preview must be the actor's own `committed` one, and its
    /// consent is re-checked before the commit command. That command finds an
    /// exact retry inside the factual Timeline's erasure fence, counts a
    /// fresh attempt, opens the factual Timeline under its ceilings, and
    /// admits the action through the host admission.
    ///
    /// Without a World catalogue the command stops after the lookup: it
    /// answers an exact retry, and any request that finds no preview or no
    /// receipt is [`SimulatedRefusalV1::IncompatibleProfile`].
    ///
    /// # Errors
    /// The typed refusals of [`SimulatedActionErrorV1`]; a denial is
    /// recorded as ADN1 evidence after the permit is released. None
    /// commits an Event.
    pub async fn submit_simulated_action(
        &self,
        request: SimulatedActionRequestV1,
    ) -> Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1> {
        let unavailable = GatewayError::ActionAuthorizationUnavailable;
        let authorization = self
            .authorization
            .clone()
            .ok_or(SimulatedActionErrorV1::Gateway(unavailable))?;
        let (authority, registry) = self
            .simulated_action_gated(&authorization, &request)
            .await?;
        let composed = registry.is_some();
        let outcome = self
            .admit_simulated_action(&authorization, authority, registry, request)
            .await;
        catalogue_answer(composed, outcome)
    }

    /// Steps 4 to 5a: the action decision, the installed catalogue, then
    /// the readiness latch.
    async fn simulated_action_gated(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        request: &SimulatedActionRequestV1,
    ) -> Result<(SimulatedPermitV1, Option<Arc<PluginRegistry>>), SimulatedActionErrorV1> {
        let authority = self.simulated_action_permit(authorization, request).await?;
        let registry = self.person_simulated_action_gate()?;
        Ok((authority, registry))
    }

    /// The action gate, on a database that takes what a person writes.
    fn person_simulated_action_gate(
        &self,
    ) -> Result<Option<Arc<PluginRegistry>>, SimulatedActionErrorV1> {
        let registry = self.simulated_action_gate()?;
        self.require_person_data()
            .map_err(SimulatedActionErrorV1::Gateway)?;
        Ok(registry)
    }

    /// Step 4: the action decision under the authority commit fence.
    async fn simulated_action_permit(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        request: &SimulatedActionRequestV1,
    ) -> Result<SimulatedPermitV1, SimulatedActionErrorV1> {
        let fence = self.current_fence(authorization).await;
        let decided = fence.authorize(
            authorization,
            GatewayAuthorizationRequest::action(
                request.proposal.actor_entity_id,
                factual_timeline_id(request.preview_id),
                request.proposal.event_type.as_str(),
                request.proposal.capability.as_str(),
                WallTime::now(),
            ),
        );
        match decided {
            Ok(decision) => Ok((
                GatewayOperationPermitV1::for_action(decision.clone(), fence),
                decision,
            )),
            Err(error) => {
                // The denial's evidence is written after the fence is
                // released, so an authority replacement never waits on it.
                drop(fence);
                Err(SimulatedActionErrorV1::Gateway(
                    self.authorization_failure(authorization, error).await,
                ))
            }
        }
    }

    /// Steps 5 and 5a: the installed catalogue, if any, then the readiness
    /// latch.
    fn simulated_action_gate(&self) -> Result<Option<Arc<PluginRegistry>>, SimulatedActionErrorV1> {
        if self.action_readiness.admission_ready() {
            Ok(self.simulated_actions.registry.as_ref().ok().cloned())
        } else {
            Err(SimulatedRefusalV1::AdmissionUnready.into())
        }
    }

    /// Steps 6 to 10 under the permit of `authority`.
    async fn admit_simulated_action(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        (permit, decision): SimulatedPermitV1,
        registry: Option<Arc<PluginRegistry>>,
        request: SimulatedActionRequestV1,
    ) -> Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1> {
        let principal_id = *decision.principal().principal_id();
        let slot = InFlightSlotV1::take(
            &self.simulated_actions.in_flight,
            principal_id,
            MAX_SIMULATED_ACTIONS_IN_FLIGHT,
        )
        .ok_or(SimulatedRefusalV1::InFlightLimit)?;
        let consent_ref = self
            .simulated_preview(authorization, principal_id, &request)
            .await?;
        let permit = self
            .preview_consent(permit, consent_ref)
            .await
            .map_err(SimulatedActionErrorV1::Gateway)?;
        let attempt = SimulatedRequestV1 {
            preview_id: request.preview_id,
            principal_id,
            attempt: ActionAttemptRequest::new(
                Some(&request.idempotency_key),
                Some(request.observed_seq),
            ),
            proposal: request.proposal,
            authorized: AuthorizedActionContext::new(
                Arc::clone(authorization),
                decision,
                self.bus.clone(),
            )
            .with_clock(self.simulated_actions.fence_clock),
        };
        let committed = self.simulated_store_command(attempt, registry).await;
        // Any denial is recorded after the permit is released.
        drop(permit);
        let answer = self.simulated_answer(authorization, committed).await;
        drop(slot);
        answer
    }

    /// Steps 7 and 8: the consent reference of the actor's `committed`
    /// preview.
    async fn simulated_preview(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        principal_id: [u8; 16],
        request: &SimulatedActionRequestV1,
    ) -> Result<EntityId, SimulatedActionErrorV1> {
        let key = (
            request.preview_id,
            principal_id,
            request.proposal.actor_entity_id,
        );
        let found = self
            .simulated_command(move |host| lookup_simulated_preview(host, key))
            .await;
        self.simulated_answer(authorization, found).await
    }

    /// The ceilings and quota the commit command admits a fresh attempt
    /// against.
    fn simulated_limits(&self) -> SimulatedLimitsV1 {
        SimulatedLimitsV1 {
            max_events: self.limits.max_events_per_timeline,
            max_roots: self.limits.max_timelines,
            host_roots: self.store.host_timelines().roots(),
            quota: Arc::clone(&self.simulated_actions.quota),
        }
    }

    /// The one store command of step 10: with a World registry the commit,
    /// else only the answer of an exact retry.
    async fn simulated_store_command(
        &self,
        attempt: SimulatedRequestV1,
        registry: Option<Arc<PluginRegistry>>,
    ) -> Result<SimulatedActionOutcomeV1, SimulatedCommitErrorV1> {
        match registry {
            Some(registry) => self.simulated_commit(attempt, registry).await,
            None => {
                self.simulated_command(move |host| retry_simulated_action(host, &attempt))
                    .await
            }
        }
    }

    /// Step 10: the commit command on the store worker, under the verdict of
    /// the route's live row. The actor gets a person key only for a commit
    /// that writes, so a retry or a refusal needs none.
    async fn simulated_commit(
        &self,
        mut request: SimulatedRequestV1,
        registry: Arc<PluginRegistry>,
    ) -> Result<SimulatedActionOutcomeV1, SimulatedCommitErrorV1> {
        let live_refused = self.simulated_row_refused().await;
        request.authorized = request.authorized.with_live_refused(live_refused);
        let commit = SimulatedCommitV1 {
            request,
            registry,
            limits: self.simulated_limits(),
        };
        Box::pin(self.commit_keyed_action(commit, Instant::now())).await
    }

    /// Give the actor a key if the commit writes, then commit.
    async fn commit_keyed_action(
        &self,
        commit: SimulatedCommitV1,
        now: Instant,
    ) -> Result<SimulatedActionOutcomeV1, SimulatedCommitErrorV1> {
        let (writes, commit) = self
            .simulated_command(move |host| {
                Ok((simulated_action_needs_key(host, &commit, now), commit))
            })
            .await?;
        if writes {
            // The factual Timeline is the actor's own.
            self.assign_person_key(commit.request.proposal.actor_entity_id)
                .await
                .map_err(SimulatedActionErrorV1::Gateway)
                .map_err(SimulatedCommitErrorV1::Refused)?;
        }
        let committing =
            self.simulated_command(move |host| commit_simulated_action(host, &commit, now));
        self.telemetry.commit(committing).await
    }

    /// Run one simulated-action store operation on the store worker; a
    /// command that never ran is an executor failure of the action path.
    async fn simulated_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, SimulatedCommitErrorV1>
            + Send
            + 'static,
    ) -> Result<T, SimulatedCommitErrorV1> {
        self.store
            .decision_preview(move |host| Ok(operation(host)))
            .await
            .map_err(|error| SimulatedCommitErrorV1::Action(ActionCommandError::Executor(error)))
            .and_then(|outcome| {
                // Only a test store without an erasure host answers the
                // outer preview error; a host answers the operation's own.
                outcome
                    .map_err(SimulatedCommitErrorV1::from)
                    .and_then(std::convert::identity)
            })
    }

    /// The answer to one store command: an authorization failure is
    /// answered through [`Self::authorization_failure`], which records a
    /// denial.
    async fn simulated_answer<T>(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        committed: Result<T, SimulatedCommitErrorV1>,
    ) -> Result<T, SimulatedActionErrorV1> {
        match committed {
            Ok(outcome) => Ok(outcome),
            Err(SimulatedCommitErrorV1::Refused(error)) => Err(error),
            Err(SimulatedCommitErrorV1::Action(error)) => {
                let failed = self.action_failure(authorization, error).await;
                Err(SimulatedActionErrorV1::Gateway(failed))
            }
        }
    }

    /// The Gateway's answer to a failed action command: an authorization
    /// failure records its denial.
    async fn action_failure(
        &self,
        authorization: &Arc<GatewayAuthorization>,
        error: ActionCommandError,
    ) -> GatewayError {
        match error {
            ActionCommandError::Authorization(error) => {
                self.authorization_failure(authorization, error).await
            }
            other => crate::action_command_error(other, self.limits.max_events_per_timeline),
        }
    }

    /// This Gateway with the World action registry `catalogue` answers for
    /// the bound mode's `registration_profile_id` (ADR-141 §4).
    ///
    /// It is consulted once, when the Gateway is composed. A catalogue that
    /// answers none or cannot be bound never fails the composition.
    #[must_use]
    pub(crate) fn with_simulated_actions(
        mut self,
        catalogue: &dyn InstalledActionCatalogueV1,
        registration_profile_id: &str,
        bodies: &[EntityId],
        gate: Arc<dyn ErasureGate>,
    ) -> Self {
        let consent = self.consent_authority.clone();
        self.simulated_actions.registry = catalogue
            .world_action_registry(registration_profile_id, bodies, consent, gate)
            .map_err(WorldCatalogueAbsentV1::Unbound)
            .and_then(|registry| registry.ok_or(WorldCatalogueAbsentV1::NotInstalled))
            .map_err(Arc::new);
        self
    }

    /// Whether the World catalogue answered a registry when this Gateway was
    /// composed.
    ///
    /// It never changes [`Self::registration_active`].
    #[must_use]
    pub const fn world_composed(&self) -> bool {
        self.simulated_actions.registry.is_ok()
    }

    /// This Gateway with `clock` as the time its commit fence re-authorizes
    /// a simulated action at.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) const fn with_fence_clock_for_test(mut self, clock: fn() -> WallTime) -> Self {
        self.simulated_actions.fence_clock = clock;
        self
    }
}

/// The answer of a Gateway that is `composed` with a World catalogue or not:
/// without one, an unknown preview answers as a missing receipt does.
fn catalogue_answer(
    composed: bool,
    outcome: Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1>,
) -> Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1> {
    match outcome {
        Err(SimulatedActionErrorV1::Preview(DecisionPreviewErrorV1::NotFound)) if !composed => {
            Err(SimulatedRefusalV1::IncompatibleProfile.into())
        }
        answered => answered,
    }
}

/// The `#[cfg(test)]` catalogue seam of ADR-141 P11.
///
/// It is never compiled into a release binary and adds no tuple to any
/// table: it registers the reviewed Gateway entry with generated fixture
/// evidence under the profile it is asked for.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod test_seam {
    use std::sync::Arc;

    use pos_core::{ConsentAuthority, EntityId, ErasureGate};
    use pos_runtime::PluginRegistry;

    use super::InstalledActionCatalogueV1;

    /// The seam port: the fixture registry of the asked profile.
    pub(crate) struct SeamActionCatalogueV1;

    impl InstalledActionCatalogueV1 for SeamActionCatalogueV1 {
        fn world_action_registry(
            &self,
            registration_profile_id: &str,
            bodies: &[EntityId],
            consent: ConsentAuthority,
            gate: Arc<dyn ErasureGate>,
        ) -> Result<Option<Arc<PluginRegistry>>, pos_runtime::RuntimeError> {
            crate::bind_action_registry_erasure_gate(
                crate::fixture_action_registry_for_profile(
                    bodies.iter().copied(),
                    Some(consent),
                    registration_profile_id,
                ),
                gate,
            )
            .map(Some)
        }
    }

    /// A catalogue whose installed registry cannot be bound.
    pub(crate) struct UnboundActionCatalogueV1;

    impl InstalledActionCatalogueV1 for UnboundActionCatalogueV1 {
        fn world_action_registry(
            &self,
            _registration_profile_id: &str,
            _bodies: &[EntityId],
            _consent: ConsentAuthority,
            _gate: Arc<dyn ErasureGate>,
        ) -> Result<Option<Arc<PluginRegistry>>, pos_runtime::RuntimeError> {
            Err(pos_runtime::OutputAdmissionErrorV1::ArtifactInvalid { kind: "EPF1" }.into())
        }
    }
}

pub mod route;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
