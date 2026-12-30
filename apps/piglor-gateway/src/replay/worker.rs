//! The worker's handler of Replay claims.
//!
//! Each step brings the consent authority current and runs one store command
//! under the shared authority fence. A step that could not run is repeated, and
//! after the bound the Replay fails as temporarily unavailable.

use std::{iter, sync::Arc, time::Duration};

use pos_core::{EntityId, EventId};
use ulid::Ulid;

use crate::{
    executor::counterfactual::{
        claim_ports::store::GatewayClaimStoreV1,
        claim_run::{ClaimOutcomeV1, ClaimStorePortsV1, ReplayHandlerV1, WriteRefusalV1},
        host::scan_requests,
        records::{replay::ReplayOutcomeV1, MemberStateV1},
        replay::{
            run::{give_up_replay, run_replay, ReplayRunV1, ReplayStepV1},
            StoredReplayV1,
        },
        worker::{terminal_marker, ClaimEndV1, ConsentStopV1, RETRY_BOUND},
    },
    Gateway,
};

/// The wait before the first repeat of a step; each later one doubles it.
const FIRST_REPEAT_DELAY: Duration = Duration::from_millis(100);

/// Runs Replay claims over one Gateway.
pub(crate) struct GatewayReplayHandlerV1 {
    gateway: Gateway,
}

/// How the claim's marker reads for a stored result.
pub(super) fn end_of(outcome: &ReplayOutcomeV1) -> ClaimEndV1 {
    let ReplayOutcomeV1::Failed(failure) = outcome else {
        return ClaimEndV1::Settled(MemberStateV1::Complete);
    };
    let cause = match failure.code.as_str() {
        "revoked" => ConsentStopV1::Revoked,
        "consent-invalid" => ConsentStopV1::NotFound,
        _ => return ClaimEndV1::Settled(MemberStateV1::Failed),
    };
    ClaimEndV1::ConsentStopped {
        cause,
        committed: false,
    }
}

/// What a marker append means for the claim.
pub(super) const fn marked(appended: Result<(), WriteRefusalV1>) -> ClaimOutcomeV1 {
    match appended {
        Ok(()) => ClaimOutcomeV1::Marked,
        Err(WriteRefusalV1::Stale) => ClaimOutcomeV1::StaleStopped,
        Err(_) => ClaimOutcomeV1::Unwritten,
    }
}

/// The end a last step gives the claim's marker, or how the claim is left
/// without one.
pub(super) fn step_end(step: &ReplayStepV1) -> Result<ClaimEndV1, ClaimOutcomeV1> {
    match step {
        ReplayStepV1::Recorded(outcome) => Ok(end_of(outcome)),
        ReplayStepV1::Erased => Ok(ClaimEndV1::InputDeleted),
        ReplayStepV1::Corrupt => Ok(ClaimEndV1::Corrupt),
        ReplayStepV1::Retry => Err(ClaimOutcomeV1::Unwritten),
        ReplayStepV1::Stale => Err(ClaimOutcomeV1::StaleStopped),
    }
}

impl GatewayReplayHandlerV1 {
    pub(crate) fn new(gateway: &Gateway) -> Self {
        Self {
            gateway: gateway.clone(),
        }
    }

    /// The stored claim `claim_event_id`: `None` when the read did not run,
    /// `Some(None)` when it does not decode.
    async fn stored(&self, claim_event_id: Ulid) -> Option<Option<StoredReplayV1>> {
        let command = self.gateway.store.run_on_host(move |host| {
            scan_requests(host).ok().map(|scan| {
                scan.events
                    .iter()
                    .find(|event| event.id.inner() == claim_event_id)
                    .and_then(StoredReplayV1::of)
            })
        });
        command.await.ok().flatten().flatten()
    }

    async fn run_of(&self, replay: Arc<StoredReplayV1>) -> ReplayRunV1 {
        ReplayRunV1 {
            replay,
            trust: self.gateway.replay_trust().await,
            signer: self.gateway.subject_exports.signer.clone(),
            stop: None,
            limits: self.gateway.subject_exports.limits,
            max_events: self.gateway.limits.max_events_per_timeline,
        }
    }

    /// One step under the authority fence, which is held until the store
    /// command ended.
    async fn step(&self, replay: &Arc<StoredReplayV1>) -> ReplayStepV1 {
        let mut run = self.run_of(Arc::clone(replay)).await;
        let actor = EntityId::from_ulid(replay.claim.actor_entity_id);
        let consent_ref = EventId::from_ulid(replay.claim.consent_ref);
        let Some((fence, stop)) = self.gateway.guard_replay_step(actor, consent_ref).await else {
            return ReplayStepV1::Retry;
        };
        run.stop = stop;
        let command = self
            .gateway
            .store
            .run_on_host(move |host| run_replay(host, &run));
        let outcome = command.await.ok().flatten();
        drop(fence);
        outcome.unwrap_or(ReplayStepV1::Retry)
    }

    /// Record that the steps kept failing.
    async fn give_up(&self, replay: &Arc<StoredReplayV1>) -> ReplayStepV1 {
        let run = self.run_of(Arc::clone(replay)).await;
        let command = self
            .gateway
            .store
            .run_on_host(move |host| give_up_replay(host, &run));
        command.await.ok().flatten().unwrap_or(ReplayStepV1::Retry)
    }

    async fn mark(&self, claim_event_id: Ulid, end: ClaimEndV1) -> ClaimOutcomeV1 {
        let marker = terminal_marker(claim_event_id, end);
        let appended = GatewayClaimStoreV1::corrupt(&self.gateway)
            .append_marker(&marker)
            .await;
        marked(appended)
    }

    /// Run the claim to its marker.
    async fn settle(&self, claim_event_id: Ulid) -> ClaimOutcomeV1 {
        let replay = match self.stored(claim_event_id).await {
            None => return ClaimOutcomeV1::Unread,
            Some(None) => return self.mark(claim_event_id, ClaimEndV1::Corrupt).await,
            Some(Some(replay)) => Arc::new(replay),
        };
        let mut step = self.step(&replay).await;
        let mut delays = iter::successors(Some(FIRST_REPEAT_DELAY), |delay| {
            Some(delay.saturating_mul(2))
        })
        .zip(0..RETRY_BOUND);
        while let Some((delay, _)) = delays
            .next()
            .filter(|_| matches!(step, ReplayStepV1::Retry))
        {
            tokio::time::sleep(delay).await;
            step = self.step(&replay).await;
        }
        if step == ReplayStepV1::Retry {
            step = self.give_up(&replay).await;
        }
        match step_end(&step) {
            Ok(end) => self.mark(claim_event_id, end).await,
            Err(outcome) => outcome,
        }
    }
}

impl ReplayHandlerV1 for GatewayReplayHandlerV1 {
    async fn handle(&mut self, claim_event_id: Ulid, _: &[u8]) -> ClaimOutcomeV1 {
        self.settle(claim_event_id).await
    }
}
