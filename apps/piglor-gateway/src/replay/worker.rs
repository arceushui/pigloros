//! The worker's handler of Replay claims.
//!
//! Each attempt reads the claim under the shared authority fence, builds its
//! export and folds its Timeline in short commands without the fence, and takes
//! the fence again for the command that writes the result. An attempt that
//! could not run is repeated, and after the bound the Replay fails as
//! temporarily unavailable.

use std::{
    iter,
    sync::Arc,
    time::{Duration, Instant},
};

use pos_core::{EntityId, EventId};
use pos_runtime::ErasureExecutionHostV1;
use ulid::Ulid;

use crate::{
    executor::counterfactual::{
        claim_ports::store::GatewayClaimStoreV1,
        claim_run::{ClaimOutcomeV1, ClaimStorePortsV1, ReplayHandlerV1, WriteRefusalV1},
        host::scan_requests,
        records::{replay::ReplayOutcomeV1, MemberStateV1},
        replay::{
            run::{
                check_replay, export_failure, finish_replay_run, give_up_replay, pin_replay_run,
                replay_fold_step, replay_gate, replay_refusal, replay_result, ReplayHistoryStateV1,
                ReplayOpenV1, ReplayPendingV1, ReplayRunV1, ReplayStepV1,
            },
            StoredReplayV1,
        },
        worker::{terminal_marker, ClaimEndV1, ConsentStopV1, RETRY_BOUND},
    },
    executor::subject_export::{ExportBuildV1, StoredExportV1},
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

    /// One attempt at the claim's result.
    async fn step(&self, replay: &Arc<StoredReplayV1>) -> ReplayStepV1 {
        let run = self.run_of(Arc::clone(replay)).await;
        Box::pin(self.attempt(run))
            .await
            .unwrap_or_else(|step| step)
    }

    /// The steps of one attempt, which ends early with how it ended.
    async fn attempt(&self, run: ReplayRunV1) -> Result<ReplayStepV1, ReplayStepV1> {
        self.fenced(run.clone(), |host, run| replay_gate(host, run).map(drop))
            .await??;
        let pinning = run.clone();
        let pinned = self
            .gateway
            .store
            .run_on_host(move |host| pin_replay_run(host, &pinning, Instant::now()))
            .await
            .ok()
            .flatten()
            .ok_or(ReplayStepV1::Retry)?;
        let pending = match pinned {
            Err(verdict) => replay_refusal(verdict, None)?,
            Ok((stored, build)) => Box::pin(self.folded(&run, stored, build)).await?,
        };
        let trust = self.gateway.replay_trust().await;
        let last = ReplayRunV1 {
            trust: Some(trust.ok_or(ReplayStepV1::Retry)?),
            ..run
        };
        let finished = self
            .fenced(last, move |host, run| finish_replay_run(host, run, pending))
            .await;
        finished
    }

    /// Run `operation` under the shared authority fence, with how the claim's
    /// consent stops it; the fence is held until the store command ended.
    async fn fenced<T: Send + 'static>(
        &self,
        mut run: ReplayRunV1,
        operation: impl FnOnce(&mut ErasureExecutionHostV1, &ReplayRunV1) -> T + Send + 'static,
    ) -> Result<T, ReplayStepV1> {
        let actor = EntityId::from_ulid(run.replay.claim.actor_entity_id);
        let consent_ref = EventId::from_ulid(run.replay.claim.consent_ref);
        let Some((fence, stop)) = self.gateway.guard_replay_step(actor, consent_ref).await else {
            return Err(ReplayStepV1::Retry);
        };
        run.stop = stop;
        let command = self
            .gateway
            .store
            .run_on_host(move |host| operation(host, &run));
        let outcome = command.await.ok().flatten();
        drop(fence);
        outcome.ok_or(ReplayStepV1::Retry)
    }

    /// Whether the pinned consents still let the claim's next step run.
    fn consented(&self, run: &ReplayRunV1) -> bool {
        #[cfg(test)]
        self.gateway.pause_between_steps();
        let actor = EntityId::from_ulid(run.replay.claim.actor_entity_id);
        let consent_ref = EventId::from_ulid(run.replay.claim.consent_ref);
        self.gateway
            .pinned_replay_stop(actor, consent_ref)
            .is_none()
    }

    /// Build the export, check it and fold the claim's Timeline, without the
    /// authority fence.
    async fn folded(
        &self,
        run: &ReplayRunV1,
        stored: StoredExportV1,
        build: ExportBuildV1,
    ) -> Result<ReplayPendingV1, ReplayStepV1> {
        let wanted = || self.consented(run);
        let stepped = Box::pin(self.gateway.store.run_export_build(build, &wanted)).await;
        let build = match stepped {
            Ok(build) => build.ok_or(ReplayStepV1::Retry)?,
            Err(failure) => return replay_refusal(export_failure(&failure), None),
        };
        let checking = run.clone();
        let checked = self
            .gateway
            .store
            .run_read_step(move |host| check_replay(host, &checking, (stored, build)))
            .await
            .ok_or(ReplayStepV1::Retry)??;
        match checked {
            ReplayPendingV1::Open(open, history) => self.fold(run, open, history).await,
            refused @ ReplayPendingV1::Refused(..) => Ok(refused),
        }
    }

    /// Fold the Timeline one command at a time, then take its result off the
    /// store worker.
    async fn fold(
        &self,
        run: &ReplayRunV1,
        mut open: Box<ReplayOpenV1>,
        mut history: ReplayHistoryStateV1,
    ) -> Result<ReplayPendingV1, ReplayStepV1> {
        loop {
            history = match history {
                ReplayHistoryStateV1::Folding(fold) => {
                    if !self.consented(run) {
                        return Err(ReplayStepV1::Retry);
                    }
                    let step = move |host: &mut ErasureExecutionHostV1| {
                        let stepped = replay_fold_step(host, &open, fold);
                        (open, stepped)
                    };
                    let ran = self.gateway.store.run_read_step(step).await;
                    let (kept, stepped) = ran.ok_or(ReplayStepV1::Retry)?;
                    open = kept;
                    match stepped {
                        Ok(state) => state,
                        Err(verdict) => return replay_refusal(verdict, Some(open.into_build())),
                    }
                }
                ReplayHistoryStateV1::Ready(fold) => {
                    tokio::task::spawn_blocking(move || replay_result(*fold))
                        .await
                        .unwrap_or(Err(ReplayStepV1::Retry))?
                }
                done => return Ok(ReplayPendingV1::Open(open, done)),
            };
        }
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
