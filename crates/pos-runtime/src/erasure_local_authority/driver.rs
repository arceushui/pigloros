//! `LocalErasureDriverV1`: the only lifecycle caller of the single-host
//! erasure authority (ADR-136 §1, §5 and §6; ticket #1431).
//!
//! The driver runs every lifecycle command of a Local request through the
//! host: authorization, the access freeze, each attempt's dispatch, the
//! owner work of the dispatched commands through `LocalErasureExecutorV1`,
//! each acknowledgement and each receipt. It prepares each step from the
//! committed state, has `LocalErasureSignerV1` sign what needs a signature,
//! and submits the lifecycle command, so it chooses nothing a signature or
//! admission covers. Every step is one durable transition, so a crash
//! anywhere resumes at the next step on restart.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use pos_core::{
    ErasureAcknowledgementOutcomeV1, ErasureAcknowledgementV1, ErasureHostErrorV1,
    ErasureLifecycleV1, ErasureOwnerCommandV1, ErasureOwnerResultV1, ErasureReceiptInputV1,
    ErasureReceiptV1, ErasureReferenceV1, ErasureReplayClaimV1, ErasureRetryAdmissionV1,
    ErasureStateTransitionV1,
};

use super::freeze::LOCAL_FREEZE_POSITION;
use super::{
    LocalErasureExecutorV1, LocalErasureSignerV1, LocalErasureSigningRequestV1,
    LOCAL_ERASURE_MAX_REPREPARE_V1,
};
use crate::erasure_host::{LocalAttemptPreparationV1, LocalFreezePreparationV1, LocalOwnerRunV1};
use crate::{ErasureCommandSenderV1, ErasureExecutionHostV1};

/// The one durable transition [`LocalErasureDriverV1::step`] committed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalErasureStepV1 {
    /// The request was authorized under its own ERAZ1.
    Authorized,
    /// The request was rejected at the authorize stage under `CA(ELREJ1)`,
    /// because its ERAZ1 no longer verifies.
    Rejected,
    /// Access was frozen under a purpose-0 ELS1.
    Frozen,
    /// The freeze committed `Rejected(ScopeInvalid)` under `CA(ERAZ1)`.
    FreezeRejected,
    /// This attempt was admitted and dispatched. Boxed only to keep the
    /// variants a similar size.
    Dispatched(Box<ErasureRetryAdmissionV1>),
    /// This owner result was acknowledged under a purpose-1 ELS1.
    Acknowledged(Box<ErasureOwnerResultV1>),
    /// The active attempt closed with this receipt under a purpose-2 ELS1.
    Finalized(Box<ErasureReceiptV1>),
    /// A `timeline-payload` check read one page and has pages left. Nothing
    /// is committed, and the next call reads the next page.
    Unfinished,
    /// Nothing is due: the request is complete or rejected, a partial
    /// failure that is not retried automatically, or not held by the host.
    Idle,
}

/// What one [`LocalErasureDriverV1::advance`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalErasureAdvanceV1 {
    /// The one transition committed, [`LocalErasureStepV1::Idle`] when none
    /// was.
    pub step: LocalErasureStepV1,
    /// The requests passed over because their step failed, committing
    /// nothing, in the host's request order.
    pub deferred: Vec<ErasureReferenceV1>,
}

/// The outcome of the startup sweep (ADR-136 §5; owner decision Q13 on
/// #1431).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalErasureSweepV1 {
    /// This many unreferenced objects were deleted.
    Swept(usize),
    /// A read failed or a tag held more than 4,096 objects, so nothing was
    /// deleted; startup goes on.
    Skipped,
}

/// The single-host erasure driver of one deployment.
pub struct LocalErasureDriverV1 {
    signer: LocalErasureSignerV1,
    /// The commands held back in the pass that [`Self::advance`] is in the
    /// middle of.
    refused: Mutex<RefusedV1>,
    /// The purges tried for requests whose local replica a refused key step
    /// holds back. A restart purges once more.
    purges: Mutex<BTreeMap<ErasureReferenceV1, PurgeV1>>,
}

/// The pause after a purge that failed, doubled after each further failure.
/// Every try rewrites the whole database, and other commands wait for it.
const FIRST_PURGE_PAUSE: Duration = Duration::from_mins(1);
/// The longest pause between two tries of a purge.
const LONGEST_PURGE_PAUSE: Duration = Duration::from_hours(1);

/// Where the purge ahead of one request's local replica stands.
#[derive(Clone, Copy)]
enum PurgeV1 {
    Done,
    Failed { pause: Duration, until: Instant },
}

/// The commands of one pass that are held back, by their obligations: the
/// owners of one target share a command identity. Each try of a key step copies
/// and measures a whole key file, so a pass tries a command once.
type RefusedV1 = BTreeSet<ErasureReferenceV1>;

/// The transition of an access freeze under `provenance` (ADR-136 §6: the
/// freeze position is 1).
const fn freeze_transition(provenance: ErasureReferenceV1) -> ErasureStateTransitionV1 {
    ErasureStateTransitionV1 {
        lifecycle: ErasureLifecycleV1::AccessFrozen,
        freeze_position: Some(LOCAL_FREEZE_POSITION),
        pending_owners: Vec::new(),
        failed_owners: Vec::new(),
        acknowledged_targets: Vec::new(),
        replay_claim: ErasureReplayClaimV1::Exact,
        provenance,
    }
}

/// The acknowledgement of `result` under the ELS1 `evidence`.
const fn acknowledgement(
    result: &ErasureOwnerResultV1,
    evidence: ErasureReferenceV1,
) -> ErasureAcknowledgementV1 {
    let destruction = result.command().destruction;
    ErasureAcknowledgementV1 {
        obligation: destruction.obligation,
        target: destruction.target,
        owner: destruction.owner,
        evidence,
        outcome: if result.error().is_none() {
            ErasureAcknowledgementOutcomeV1::Acknowledged
        } else {
            ErasureAcknowledgementOutcomeV1::Negative
        },
    }
}

/// Run one prepare, sign and command sequence, preparing again while the
/// command finds the signed body stale, at most `max_reprepare` times in
/// all (ADR-136 §5, *Stale snapshot*). This bounds the unreferenced ELS1
/// objects one step leaves to `max_reprepare`; past it the step is
/// deferred to the next pass with its last error.
fn reprepared<T>(
    mut sequence: impl FnMut() -> Result<T, ErasureHostErrorV1>,
) -> Result<T, ErasureHostErrorV1> {
    let mut outcome = sequence();
    for _ in 1..LOCAL_ERASURE_MAX_REPREPARE_V1 {
        if !matches!(
            outcome,
            Err(ErasureHostErrorV1::StaleGeneration | ErasureHostErrorV1::AuthorizationDenied)
        ) {
            break;
        }
        outcome = sequence();
    }
    outcome
}

impl LocalErasureDriverV1 {
    /// A driver that signs with `signer`.
    #[must_use]
    pub const fn new(signer: LocalErasureSignerV1) -> Self {
        Self {
            signer,
            refused: Mutex::new(BTreeSet::new()),
            purges: Mutex::new(BTreeMap::new()),
        }
    }

    /// The startup sweep of unreferenced ELS1, ELO1, ELAD1, ELCG1, ELNEG1
    /// and ELRP1 objects, run once the verified inventory is installed and
    /// before routes open (ADR-136 §5, *Sweep*). It keeps the closure of
    /// every committed reference and every object of an active attempt,
    /// deletes at most 4,096 objects, and is skipped, never failed, on a
    /// read error or more than 4,096 objects of one tag.
    pub fn sweep(host: &mut ErasureExecutionHostV1) -> LocalErasureSweepV1 {
        host.command_sender()
            .ok()
            .and_then(|mut sender| sender.sweep_local_erasure_objects())
            .map_or(LocalErasureSweepV1::Skipped, LocalErasureSweepV1::Swept)
    }

    /// Drive every request the host holds as far as it goes now, and
    /// return how many of them were deferred to the next pass by an error.
    ///
    /// # Errors
    /// The payload-free error of a host whose requests cannot be listed.
    pub fn run(&self, host: &mut ErasureExecutionHostV1) -> Result<usize, ErasureHostErrorV1> {
        host.command_sender()
            .and_then(|mut sender| sender.local_erasure_requests())
            .map(|requests| {
                requests
                    .into_iter()
                    .filter(|request| self.drive(host, *request).is_err())
                    .count()
            })
    }

    /// Commit the one durable transition the first request with one due
    /// needs, in the host's request order, and return it with the
    /// requests passed over before it; the step is
    /// [`LocalErasureStepV1::Idle`] when no request has one due. A paged check
    /// commits its result only after its last page, so each earlier call ends
    /// in [`LocalErasureStepV1::Unfinished`].
    ///
    /// A request whose step fails is passed over and counted in
    /// [`LocalErasureAdvanceV1::deferred`], and it resumes on a later call.
    /// Its step committed nothing, except that a key command that failed
    /// after its first transaction leaves the destruction pending. A serving
    /// host calls this once per store command, so every other command of the
    /// host interleaves between two transitions (ADR-136 §5; owner decision
    /// D7 of 2026-11-18 on #1413).
    ///
    /// The calls up to the next [`LocalErasureStepV1::Idle`] are one pass,
    /// which tries a refused key command once.
    ///
    /// # Errors
    /// The payload-free error of a host whose requests cannot be listed.
    pub fn advance(
        &self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<LocalErasureAdvanceV1, ErasureHostErrorV1> {
        host.command_sender()
            .and_then(|mut sender| sender.local_erasure_requests())
            .map(|requests| {
                let mut deferred = Vec::new();
                let mut pass = std::mem::take(&mut *self.refused());
                let step = requests
                    .into_iter()
                    .find_map(|request| match self.step_in(host, request, &mut pass) {
                        Ok(LocalErasureStepV1::Idle) => None,
                        Ok(step) => Some(step),
                        Err(_) => {
                            deferred.push(request);
                            None
                        }
                    })
                    .unwrap_or(LocalErasureStepV1::Idle);
                self.keep_refused(&step, pass);
                LocalErasureAdvanceV1 { step, deferred }
            })
    }

    /// Step `request` until nothing is due, and return the last step taken,
    /// [`LocalErasureStepV1::Idle`] when none was.
    ///
    /// # Errors
    /// The first step's error; the request resumes from there on the next
    /// pass.
    pub fn drive(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        let mut last = LocalErasureStepV1::Idle;
        let mut pass = RefusedV1::new();
        loop {
            match self.step_in(host, request, &mut pass)? {
                LocalErasureStepV1::Idle => return Ok(last),
                step => last = step,
            }
        }
    }

    /// Commit the one durable transition `request` needs next.
    ///
    /// - `submitted`: authorize it under its ERAZ1, or, when the authority
    ///   refuses that ERAZ1 with `AuthorizationDenied`, reject it under a
    ///   retained ELREJ1. The rejection is permanent, whatever the cause,
    ///   including a root-grant chain that advanced while the host was
    ///   down: the subject must resubmit (owner decision (c) of the #1431
    ///   review).
    /// - `authorized`: freeze it under a purpose-0 ELS1 over the prepared
    ///   body, after the preparation retained ELB1, ELLR1, TPS1 and ELB1S;
    ///   or commit the freeze rejection of a closure over its bound under
    ///   its ERAZ1 (Q11).
    /// - frozen with an active attempt: run the outbox through the executor,
    ///   which fences key destruction on the store's Erasure Host Timeline,
    ///   and acknowledge the first owner result under a purpose-1 ELS1;
    ///   once every command is acknowledged, finalize the receipt under a
    ///   purpose-2 ELS1.
    /// - frozen without one: dispatch the attempt that is due, attempt 0 or
    ///   an automatic retry of a transient negative (Q10), after its ELB1
    ///   is retained.
    ///
    /// # Errors
    /// The payload-free error of the step: a signer refusal, an admission
    /// refusal such as a retry refused while another request of the subject
    /// holds it, an expired TPS1 or bundle, or a store or key file failure.
    /// The step commits nothing more then, except that a key command that
    /// failed after its first transaction leaves the destruction pending.
    pub fn step(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        self.step_in(host, request, &mut RefusedV1::new())
    }

    /// Keep what a pass holds back while it goes on. A pass that found nothing
    /// due has ended, and the next one tries everything again.
    fn keep_refused(&self, step: &LocalErasureStepV1, pass: RefusedV1) {
        if *step != LocalErasureStepV1::Idle {
            *self.refused() = pass;
        }
    }

    /// The held commands of the pass of [`Self::advance`].
    fn refused(&self) -> std::sync::MutexGuard<'_, RefusedV1> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Self::step`] in a pass that has held back the commands of `pass`.
    fn step_in(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        pass: &mut RefusedV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        host.read_sender()
            .and_then(|mut reads| reads.erasure_state(request))
            .and_then(|state| {
                state.map_or(Ok(LocalErasureStepV1::Idle), |state| {
                    let authorization = state.request().authorization();
                    match state.lifecycle() {
                        ErasureLifecycleV1::Submitted => {
                            Self::authorize(host, request, authorization)
                        }
                        ErasureLifecycleV1::Authorized => self.freeze(host, request, authorization),
                        ErasureLifecycleV1::Complete | ErasureLifecycleV1::Rejected => {
                            Ok(LocalErasureStepV1::Idle)
                        }
                        ErasureLifecycleV1::AccessFrozen
                        | ErasureLifecycleV1::DestructionDispatched
                        | ErasureLifecycleV1::AwaitingAcknowledgements
                        | ErasureLifecycleV1::PartialFailure => self.attempt(host, request, pass),
                    }
                })
            })
    }

    /// Authorize a submitted request, or reject it at the authorize stage
    /// when its ERAZ1 no longer verifies. Every `AuthorizationDenied` at
    /// this stage is a permanent rejection that needs a resubmission; any
    /// other error defers the step.
    fn authorize(
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        authorization: ErasureReferenceV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        host.command_sender().and_then(|mut sender| {
            match sender.authorize_erasure_request(request, authorization) {
                Ok(_) => Ok(LocalErasureStepV1::Authorized),
                Err(ErasureHostErrorV1::AuthorizationDenied) => sender
                    .reject_local_erasure(request)
                    .map(|_| LocalErasureStepV1::Rejected),
                Err(error) => Err(error),
            }
        })
    }

    /// Freeze an authorized request, or commit its freeze rejection.
    fn freeze(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        authorization: ErasureReferenceV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        reprepared(|| {
            host.command_sender()
                .and_then(|mut sender| sender.prepare_local_freeze(request))
                .and_then(|preparation| match preparation {
                    LocalFreezePreparationV1::Sign(body) => self
                        .signer
                        .sign(
                            host,
                            LocalErasureSigningRequestV1::FreezeAuthorization { request, body },
                        )
                        .map(|signature| (signature, LocalErasureStepV1::Frozen)),
                    LocalFreezePreparationV1::CommitsRejection => {
                        Ok((authorization, LocalErasureStepV1::FreezeRejected))
                    }
                })
                .and_then(|(provenance, step)| {
                    host.command_sender()
                        .and_then(|mut sender| {
                            sender.freeze_access(request, &freeze_transition(provenance))
                        })
                        .map(|_| step)
                })
        })
    }

    /// The next attempt step of a frozen request: run the active attempt's
    /// outbox through the executor, which fences key destruction on the
    /// store's Erasure Host Timeline, up to its first owner result, and
    /// acknowledge that; with the outbox empty, finalize the active attempt
    /// or dispatch the attempt that is due.
    ///
    /// The outbox orders keys first and the local replica last, so the
    /// replica's purge runs once per attempt, after every other owner. A key
    /// whose step the key file refuses does not stop the others: the rest is
    /// erased, and the attempt stays open until that key is destroyed.
    fn attempt(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        pass: &mut RefusedV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        host.command_sender()
            .and_then(|mut sender| {
                sender
                    .dispatched_owner_commands(request)
                    .and_then(|commands| {
                        first_result(&commands, |command| run_once(&mut sender, command, pass))
                    })
            })
            .and_then(|executed| self.after_outbox(host, request, &executed))
    }

    /// The step that follows a try of the request's owner commands.
    fn after_outbox(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        executed: &OutboxV1<ErasureOwnerResultV1>,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        match executed {
            OutboxV1::Ran(result) => self.acknowledged(host, request, result),
            OutboxV1::Empty => self.next_attempt(host, request),
            waiting => self.waiting(host, request, waiting),
        }
    }

    /// The step of an outbox that made no owner result and isn't empty: a check
    /// with pages left goes on, and a held outbox is purged ahead.
    fn waiting(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        executed: &OutboxV1<ErasureOwnerResultV1>,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        if matches!(executed, OutboxV1::Unfinished) {
            Ok(LocalErasureStepV1::Unfinished)
        } else {
            self.purge_ahead(host, request);
            Err(ErasureHostErrorV1::AdapterFailure)
        }
    }

    /// Purge the database file once for `request`, whose outbox holds only
    /// refused and waiting commands, so what has been erased doesn't stay in
    /// it until the local replica can run. A purge that fails holds nothing
    /// up and is tried again in a pass after its pause.
    fn purge_ahead(&self, host: &mut ErasureExecutionHostV1, request: ErasureReferenceV1) {
        purge_if_due(&self.purges, request, Instant::now(), || {
            host.command_sender()
                .and_then(|mut sender| sender.purge_erased_residue())
                .is_ok()
        });
    }

    /// Acknowledge `result` under a purpose-1 ELS1 over its ELO1.
    fn acknowledged(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
        result: &ErasureOwnerResultV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        self.signer
            .sign(
                host,
                LocalErasureSigningRequestV1::OwnerResult {
                    owner_result: result.owner_result(),
                },
            )
            .and_then(|evidence| {
                host.command_sender().and_then(|mut sender| {
                    sender.acknowledge_erasure(request, acknowledgement(result, evidence))
                })
            })
            .map(|_| LocalErasureStepV1::Acknowledged(Box::new(*result)))
    }

    /// Finalize the active attempt, or dispatch the attempt that is due.
    fn next_attempt(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        host.command_sender()
            .and_then(|mut sender| sender.prepare_local_attempt(request))
            .and_then(|preparation| match preparation {
                LocalAttemptPreparationV1::Active => self.finalized(host, request),
                LocalAttemptPreparationV1::Dispatch(admission) => host
                    .command_sender()
                    .and_then(|mut sender| sender.dispatch_erasure_destruction(request, &admission))
                    .map(|_| LocalErasureStepV1::Dispatched(admission)),
                LocalAttemptPreparationV1::Idle => Ok(LocalErasureStepV1::Idle),
            })
    }

    /// Finalize the active attempt under a purpose-2 ELS1 over its ERCB1.
    fn finalized(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
    ) -> Result<LocalErasureStepV1, ErasureHostErrorV1> {
        reprepared(|| {
            host.command_sender()
                .and_then(|mut sender| sender.prepare_local_receipt(request))
                .and_then(|preparation| {
                    self.signer
                        .sign(
                            host,
                            LocalErasureSigningRequestV1::ReceiptBody {
                                request,
                                body: preparation.body,
                            },
                        )
                        .map(|signature| ErasureReceiptInputV1 {
                            signature,
                            ..preparation.input
                        })
                })
                .and_then(|input| {
                    host.command_sender()
                        .and_then(|mut sender| sender.finalize_erasure_request(request, &input))
                })
                .map(|receipt| LocalErasureStepV1::Finalized(Box::new(receipt)))
        })
    }
}

/// Run `command`, unless `pass` has held it back. A command that is held back
/// is kept in `pass`: a refused or held key command, or one that waits for
/// such a key.
fn run_once(
    sender: &mut ErasureCommandSenderV1<'_>,
    command: &ErasureOwnerCommandV1,
    pass: &mut RefusedV1,
) -> Result<LocalOwnerRunV1, ErasureHostErrorV1> {
    let id = command.destruction.obligation;
    if pass.contains(&id) {
        return Ok(LocalOwnerRunV1::Held);
    }
    let outcome = LocalErasureExecutorV1::run(sender, command);
    if outcome == Ok(LocalOwnerRunV1::Held) {
        pass.insert(id);
    }
    outcome
}

/// What a run of an attempt's outbox came to.
#[derive(Debug, Eq, PartialEq)]
enum OutboxV1<R> {
    /// There is no command.
    Empty,
    /// The owner result that a command made durable.
    Ran(R),
    /// Every command is held back: refused, or waiting for one that was.
    Held,
    /// A command read one page of its check and has pages left.
    Unfinished,
}

/// What a run that ends the walk over the outbox came to, none for a command
/// that is held back.
fn ending<R>(run: LocalOwnerRunV1<R>) -> Option<OutboxV1<R>> {
    match run {
        LocalOwnerRunV1::Ran(result) => Some(OutboxV1::Ran(result)),
        LocalOwnerRunV1::Unfinished => Some(OutboxV1::Unfinished),
        LocalOwnerRunV1::Held => None,
    }
}

/// Run the outbox `commands` in order up to the first that makes an owner
/// result durable or has pages left to check, passing over each command that
/// is held back.
///
/// # Errors
/// That of the first command that fails, after which none runs.
fn first_result<C, R>(
    commands: &[C],
    mut run: impl FnMut(&C) -> Result<LocalOwnerRunV1<R>, ErasureHostErrorV1>,
) -> Result<OutboxV1<R>, ErasureHostErrorV1> {
    for command in commands {
        if let Some(ended) = ending(run(command)?) {
            return Ok(ended);
        }
    }
    Ok(if commands.is_empty() {
        OutboxV1::Empty
    } else {
        OutboxV1::Held
    })
}

/// Run `purge` for `request` if it is due at `now`: never again once it has
/// succeeded, and after a failure only when its pause is over.
fn purge_if_due<K: Ord>(
    purges: &Mutex<BTreeMap<K, PurgeV1>>,
    request: K,
    now: Instant,
    purge: impl FnOnce() -> bool,
) {
    let mut purges = purges.lock().unwrap_or_else(PoisonError::into_inner);
    let pause = match purges.get(&request) {
        None => Some(FIRST_PURGE_PAUSE),
        Some(&PurgeV1::Failed { pause, until }) if until <= now => {
            Some(pause.saturating_mul(2).min(LONGEST_PURGE_PAUSE))
        }
        Some(PurgeV1::Done | PurgeV1::Failed { .. }) => None,
    };
    if let Some(pause) = pause {
        let next = if purge() {
            PurgeV1::Done
        } else {
            PurgeV1::Failed {
                pause,
                until: now + pause,
            }
        };
        purges.insert(request, next);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// A sequence that fails with each of `errors`, then succeeds.
    fn counted(errors: &[ErasureHostErrorV1]) -> (Result<usize, ErasureHostErrorV1>, usize) {
        let mut calls = 0;
        let outcome = reprepared(|| {
            calls += 1;
            errors.get(calls - 1).map_or(Ok(calls), |error| Err(*error))
        });
        (outcome, calls)
    }

    #[test]
    fn a_stale_body_is_prepared_again_at_most_max_reprepare_times_in_all() {
        assert_eq!(LOCAL_ERASURE_MAX_REPREPARE_V1, 3);
        // A first success runs once.
        assert_eq!(counted(&[]), (Ok(1), 1));
        // A stale generation or a refused, stale signed body is prepared
        // again, and a later success ends the step.
        assert_eq!(
            counted(&[
                ErasureHostErrorV1::StaleGeneration,
                ErasureHostErrorV1::AuthorizationDenied
            ]),
            (Ok(3), 3)
        );
        // Three stale bodies defer the step with the last error.
        assert_eq!(
            counted(&[ErasureHostErrorV1::StaleGeneration; 4]),
            (Err(ErasureHostErrorV1::StaleGeneration), 3)
        );
        // Any other error defers it at once.
        assert_eq!(
            counted(&[ErasureHostErrorV1::Conflict]),
            (Err(ErasureHostErrorV1::Conflict), 1)
        );
    }

    /// Run [`first_result`] over commands that each give their entry of
    /// `outcomes`, and report how many ran.
    fn ran(
        outcomes: &[Result<Option<usize>, ErasureHostErrorV1>],
    ) -> (Result<OutboxV1<usize>, ErasureHostErrorV1>, usize) {
        let mut calls = 0;
        let result = first_result(outcomes, |outcome| {
            calls += 1;
            outcome.map(LocalOwnerRunV1::from)
        });
        (result, calls)
    }

    #[test]
    fn a_held_command_is_passed_over_up_to_the_first_result() {
        assert_eq!(ran(&[]), (Ok(OutboxV1::Empty), 0));
        assert_eq!(ran(&[Ok(Some(1)), Ok(Some(2))]), (Ok(OutboxV1::Ran(1)), 1));
        assert_eq!(
            ran(&[Ok(None), Ok(None), Ok(Some(3))]),
            (Ok(OutboxV1::Ran(3)), 3)
        );
        assert_eq!(ran(&[Ok(None), Ok(None)]), (Ok(OutboxV1::Held), 2));
    }

    #[test]
    fn an_unfinished_check_ends_the_step_with_no_result() {
        let mut calls = 0;
        let outcome = first_result(&[1, 2, 3], |command| {
            calls += 1;
            Ok::<_, ErasureHostErrorV1>(if *command == 1 {
                LocalOwnerRunV1::<usize>::Held
            } else {
                LocalOwnerRunV1::Unfinished
            })
        });
        assert_eq!((outcome, calls), (Ok(OutboxV1::Unfinished), 2));
    }

    #[test]
    fn a_failed_command_ends_the_pass_after_a_held_one() {
        // A store that fails or whose commit is uncertain, a host that is
        // poisoned or closed, a stale host and a command that cannot run yet.
        for error in [
            ErasureHostErrorV1::AdapterFailure,
            ErasureHostErrorV1::RecoveryUnavailable,
            ErasureHostErrorV1::StaleGeneration,
            ErasureHostErrorV1::Conflict,
        ] {
            assert_eq!(
                ran(&[Ok(None), Err(error), Ok(Some(1))]),
                (Err(error), 2),
                "{error:?}"
            );
        }
    }

    /// The minutes after `start`, out of `minutes`, at which a purge of
    /// request 1 runs when each of its tries ends as `succeeds` says.
    fn tried(start: Instant, minutes: u64, succeeds: impl Fn(u64) -> bool) -> Vec<u64> {
        let purges = Mutex::default();
        let mut tried = Vec::new();
        for minute in 0..minutes {
            purge_if_due(&purges, 1, start + Duration::from_mins(minute), || {
                tried.push(minute);
                succeeds(minute)
            });
        }
        tried
    }

    #[test]
    fn a_failed_purge_waits_longer_each_time_up_to_an_hour() {
        let start = Instant::now();
        assert_eq!(
            tried(start, 250, |_| false),
            [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]
        );
    }

    #[test]
    fn a_purge_that_succeeded_never_runs_again_and_each_request_has_its_own() {
        let start = Instant::now();
        assert_eq!(tried(start, 100, |minute| minute == 3), [0, 1, 3]);
        let purges = Mutex::default();
        let mut tried = Vec::new();
        for request in [1, 1, 2, 2] {
            purge_if_due(&purges, request, start, || {
                tried.push(request);
                true
            });
        }
        assert_eq!(tried, [1, 2]);
    }
}
