//! The run of one counterfactual claim over ports, from its members to its marker.
//!
//! Members run in ordinal order and each writes one result record. Once every
//! member is terminal the claim gets its host terminal marker. An erased claim
//! gets the marker only. A read or write that keeps being refused ends the run
//! with no marker, so a later start resumes the claim from what the store holds:
//! its written results, each open member's Fork Timeline and generation, and
//! the two claimed consents. A committed generation is resumed, never admitted
//! again.

use std::collections::BTreeMap;
use std::future::Future;

use ulid::Ulid;

use super::{
    member_run::{
        resume_member, run_member, BackoffV1, MemberOutcomeV1, MemberPortsV1, NoResultV1,
    },
    records::{FailureV1, MemberResultV1, MemberStateV1, TerminalMarkerV1},
    run::{FailureAnswerV1, FailureCodeV1, StepFailureV1},
    worker::{
        ensemble_state, failed_result, failure_code_text, incomplete_result, next_step,
        terminal_marker, AttemptLedgerV1, ClaimEndV1, CommittedGenerationV1, ConsentStopV1,
        NextStepV1,
    },
};

const INTERNAL: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
};
const CLOSED_CODE: FailureCodeV1 = FailureCodeV1::TemporarilyUnavailable;

/// Whether the records a claim depends on can still be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimInputV1 {
    /// The claim's inputs read.
    Readable,
    /// An input of the claim is erased.
    Erased,
    /// A content or result record of the claim is corrupt.
    Corrupt,
}

/// Why a store port did not read or write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteRefusalV1 {
    /// The Timeline lies in an erased scope.
    Erased,
    /// The store's mode binding is stale.
    Stale,
    /// The command was refused and may succeed when repeated.
    Refused,
}

/// What the store holds of a member that has no result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeldMemberV1 {
    /// The member has no Fork Timeline.
    NoChild,
    /// The member has a Fork Timeline and no committed generation.
    Uncommitted {
        /// The member's Fork Timeline.
        timeline_id: Ulid,
    },
    /// The member committed a generation.
    Committed {
        /// The committed generation.
        generation: CommittedGenerationV1,
        /// The last committed Tick.
        committed_through_tick: u64,
    },
    /// A record of the member is missing, corrupt or not of the claim's plan,
    /// which ends the claim. That is a record of its committed generation, or
    /// a Fork state that does not decode, where a commit is unknown.
    Lost,
}

/// The reads and record writes of one claim.
pub trait ClaimStorePortsV1: Send {
    /// Whether the claim's actor root and content Event still read.
    ///
    /// Without a Local erasure composition an erased parent also answers
    /// erased.
    fn input_state(&mut self) -> impl Future<Output = Result<ClaimInputV1, WriteRefusalV1>> + Send;

    /// The results already written for this claim's members.
    fn written_results(
        &mut self,
    ) -> impl Future<Output = Result<Vec<MemberResultV1>, WriteRefusalV1>> + Send;

    /// Check both claimed consents and answer how they stop the claim.
    ///
    /// The read runs under the held authority fence, from the pinned
    /// authority. A pin that stays stale answers refused, so after the bound
    /// the run ends unread with nothing written and a later start checks again.
    fn consent_stop(
        &mut self,
    ) -> impl Future<Output = Result<Option<ConsentStopV1>, WriteRefusalV1>> + Send;

    /// Read what the store holds of member `member`.
    fn held_member(
        &mut self,
        member: u8,
    ) -> impl Future<Output = Result<HeldMemberV1, WriteRefusalV1>> + Send;

    /// Append a member's result to the actor root unless it has one.
    fn append_result(
        &mut self,
        result: &MemberResultV1,
    ) -> impl Future<Output = Result<(), WriteRefusalV1>> + Send;

    /// Read the measured values and append the claim's Ensemble result,
    /// unless it has one. Every member has a result when this is called.
    fn write_ensemble_result(&mut self) -> impl Future<Output = ResultStepV1> + Send;

    /// Append the claim's terminal marker unless it has one.
    fn append_marker(
        &mut self,
        marker: &TerminalMarkerV1,
    ) -> impl Future<Output = Result<(), WriteRefusalV1>> + Send;
}

/// What the Ensemble result step did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultStepV1 {
    /// The claim has its result.
    Written,
    /// The actor root is erased, so only the marker can be written.
    ActorErased,
    /// The mode binding moved.
    Stale,
    /// Nothing can be read or written until the process restarts.
    Held,
    /// Nothing was written; a later pass tries again.
    Unwritten,
}

/// The ports of a claim whose members can run.
pub trait ClaimRunPortsV1: ClaimStorePortsV1 {
    /// The guarded steps of one member.
    type Member: MemberPortsV1;

    /// The guarded steps of member `member`.
    fn member_ports(&mut self, member: u8) -> Self::Member;
}

/// The handler of Replay claims.
pub trait ReplayHandlerV1: Send {
    /// Run the Replay claim whose raw host payload is `payload`.
    fn handle(
        &mut self,
        claim_event_id: Ulid,
        payload: &[u8],
    ) -> impl Future<Output = ClaimOutcomeV1> + Send;
}

/// One claim of the host Timeline that has no marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostWorkV1<'a> {
    /// A Fork or Ensemble claim that decoded.
    Counterfactual {
        /// The claim Event.
        claim_event_id: Ulid,
        /// The claim's member count.
        members: u8,
    },
    /// A claim that did not decode.
    Corrupt {
        /// The claim Event.
        claim_event_id: Ulid,
    },
    /// A Replay claim.
    Replay {
        /// The claim Event.
        claim_event_id: Ulid,
        /// The raw claim payload.
        payload: &'a [u8],
    },
}

/// How the work on one claim ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimOutcomeV1 {
    /// The claim has its terminal marker.
    Marked,
    /// A read kept being refused; the claim has no marker.
    Unread,
    /// A record write kept being refused; the claim has no marker.
    Unwritten,
    /// The store's mode binding is stale: stop the process.
    StaleStopped,
    /// The host is poisoned or the consent read authority is fenced: write
    /// nothing and stop every member.
    PoisonedStopped,
    /// No handler is registered for this claim.
    Unhandled,
    /// The claim has every member result and waits, without a marker, for a
    /// process with a Local erasure composition to write its Ensemble result.
    Waiting,
}

/// Sends each host claim to its run.
#[derive(Debug)]
pub struct ClaimDispatcherV1<H> {
    replay: Option<H>,
}

impl<H: ReplayHandlerV1> ClaimDispatcherV1<H> {
    /// Register the Replay handler, if there is one.
    #[must_use]
    pub const fn new(replay: Option<H>) -> Self {
        Self { replay }
    }

    /// Work on a claim under the Local erasure composition.
    pub async fn run<P: ClaimRunPortsV1, B: BackoffV1>(
        &mut self,
        work: HostWorkV1<'_>,
        ports: &mut P,
        backoff: &mut B,
    ) -> ClaimOutcomeV1 {
        match work {
            HostWorkV1::Counterfactual {
                claim_event_id,
                members,
            } => {
                Claim::new(ports, backoff, claim_event_id, members)
                    .run()
                    .await
            }
            HostWorkV1::Corrupt { claim_event_id } => {
                Claim::new(ports, backoff, claim_event_id, 0)
                    .mark(ClaimEndV1::Corrupt)
                    .await
            }
            HostWorkV1::Replay {
                claim_event_id,
                payload,
            } => self.replay(claim_event_id, payload).await,
        }
    }

    /// Work on a claim under the closed erasure composition.
    ///
    /// No member runs and no consent is checked: each open member gets its
    /// result from what the store holds. Reads are not repeated.
    pub async fn end_closed<P: ClaimStorePortsV1, B: BackoffV1>(
        &mut self,
        work: HostWorkV1<'_>,
        ports: &mut P,
        backoff: &mut B,
    ) -> ClaimOutcomeV1 {
        match work {
            HostWorkV1::Counterfactual {
                claim_event_id,
                members,
            } => {
                Claim::new(ports, backoff, claim_event_id, members)
                    .end_closed()
                    .await
            }
            HostWorkV1::Corrupt { claim_event_id } => {
                Claim::new(ports, backoff, claim_event_id, 0)
                    .mark(ClaimEndV1::Corrupt)
                    .await
            }
            HostWorkV1::Replay {
                claim_event_id,
                payload,
            } => self.replay(claim_event_id, payload).await,
        }
    }

    async fn replay(&mut self, claim_event_id: Ulid, payload: &[u8]) -> ClaimOutcomeV1 {
        match &mut self.replay {
            Some(handler) => handler.handle(claim_event_id, payload).await,
            None => ClaimOutcomeV1::Unhandled,
        }
    }
}

/// Why the walk over a claim's members did not reach its own end.
#[derive(Clone, Copy)]
enum Halt {
    Mark(ClaimEndV1),
    Stop(ClaimOutcomeV1),
}

const fn halt_of(refusal: WriteRefusalV1, gave_up: ClaimOutcomeV1) -> Halt {
    match refusal {
        WriteRefusalV1::Erased => Halt::Mark(ClaimEndV1::InputDeleted),
        WriteRefusalV1::Stale => Halt::Stop(ClaimOutcomeV1::StaleStopped),
        WriteRefusalV1::Refused => Halt::Stop(gave_up),
    }
}

const fn unread(refusal: WriteRefusalV1) -> Halt {
    halt_of(refusal, ClaimOutcomeV1::Unread)
}

const fn check_input(state: ClaimInputV1) -> Result<(), Halt> {
    match state {
        ClaimInputV1::Readable => Ok(()),
        ClaimInputV1::Erased => Err(Halt::Mark(ClaimEndV1::InputDeleted)),
        ClaimInputV1::Corrupt => Err(Halt::Mark(ClaimEndV1::Corrupt)),
    }
}

/// The repeats one read or write has used.
#[derive(Default)]
struct Patience {
    ledger: AttemptLedgerV1,
    repeats: u32,
}

impl Patience {
    async fn bear<B: BackoffV1>(
        &mut self,
        refusal: WriteRefusalV1,
        gave_up: ClaimOutcomeV1,
        backoff: &mut B,
    ) -> Result<(), Halt> {
        if refusal != WriteRefusalV1::Refused {
            return Err(halt_of(refusal, gave_up));
        }
        let retry = StepFailureV1::Retry { then: INTERNAL };
        if next_step(retry, &mut self.ledger) != NextStepV1::RepeatStep {
            return Err(halt_of(refusal, gave_up));
        }
        self.repeats += 1;
        backoff.pause(self.repeats).await;
        Ok(())
    }
}

macro_rules! persist {
    ($claim:ident, $gave_up:ident, $call:expr_2021) => {{
        let mut patience = Patience::default();
        loop {
            let answer = $call.await;
            match answer {
                Ok(value) => break Ok(value),
                Err(refusal) => {
                    let gave_up = ClaimOutcomeV1::$gave_up;
                    let backoff = &mut *$claim.backoff;
                    let borne = patience.bear(refusal, gave_up, backoff).await;
                    if let Err(halt) = borne {
                        break Err(halt);
                    }
                }
            }
        }
    }};
}

fn closed_failure() -> FailureV1 {
    FailureV1 {
        code: failure_code_text(CLOSED_CODE).to_owned(),
        retryable: false,
    }
}

/// The result of a member that ends on what the store holds of it.
fn held_result(claim: Ulid, member: u8, held: HeldMemberV1, failure: FailureV1) -> MemberResultV1 {
    match held {
        HeldMemberV1::NoChild | HeldMemberV1::Lost => failed_result(claim, member, None, failure),
        HeldMemberV1::Uncommitted { timeline_id } => {
            failed_result(claim, member, Some(timeline_id), failure)
        }
        HeldMemberV1::Committed {
            generation,
            committed_through_tick,
        } => incomplete_result(
            claim,
            member,
            &generation,
            committed_through_tick,
            None,
            failure,
        ),
    }
}

/// Pass a held member on, unless a record of it is lost, which ends the whole
/// claim as a corrupt one does.
const fn unless_lost(held: HeldMemberV1) -> Result<HeldMemberV1, Halt> {
    match held {
        HeldMemberV1::Lost => Err(Halt::Mark(ClaimEndV1::Corrupt)),
        held => Ok(held),
    }
}

/// The Fork Timeline of a member that has one and committed nothing.
const fn uncommitted_child(held: &HeldMemberV1) -> Option<Ulid> {
    match held {
        HeldMemberV1::Uncommitted { timeline_id } => Some(*timeline_id),
        _ => None,
    }
}

/// How the claim goes on after a member run without a result.
const fn halt_without_result(none: NoResultV1) -> Halt {
    match none {
        NoResultV1::ClaimEnds(end) => Halt::Mark(end),
        NoResultV1::Unread => Halt::Stop(ClaimOutcomeV1::Unread),
        NoResultV1::Stale => Halt::Stop(ClaimOutcomeV1::StaleStopped),
        NoResultV1::Poisoned => Halt::Stop(ClaimOutcomeV1::PoisonedStopped),
    }
}

fn carries_stop(result: &MemberResultV1) -> bool {
    result.failure.as_ref().is_some_and(|failure| {
        [ConsentStopV1::Revoked, ConsentStopV1::NotFound]
            .into_iter()
            .any(|cause| cause.failure().code == failure.code)
    })
}

struct Claim<'a, P, B> {
    ports: &'a mut P,
    backoff: &'a mut B,
    id: Ulid,
    members: u8,
    results: BTreeMap<u8, MemberResultV1>,
    stop: Option<ConsentStopV1>,
}

impl<'a, P: ClaimStorePortsV1, B: BackoffV1> Claim<'a, P, B> {
    const fn new(ports: &'a mut P, backoff: &'a mut B, id: Ulid, members: u8) -> Self {
        Self {
            ports,
            backoff,
            id,
            members,
            results: BTreeMap::new(),
            stop: None,
        }
    }

    /// Take over the written results; a repeated or unknown member is corrupt.
    fn adopt(&mut self, written: Vec<MemberResultV1>) -> Result<(), Halt> {
        for result in written {
            let member = result.member;
            if member >= self.members || self.results.insert(member, result).is_some() {
                return Err(Halt::Mark(ClaimEndV1::Corrupt));
            }
        }
        Ok(())
    }

    fn open_members(&self) -> Vec<u8> {
        (0..self.members)
            .filter(|member| !self.results.contains_key(member))
            .collect()
    }

    /// Whether a consent stop found on resume still applies to the claim.
    ///
    /// It does not when every member had already ended on its own.
    fn stop_applies(&self) -> bool {
        !self.open_members().is_empty() || self.results.values().any(carries_stop)
    }

    fn end(&self) -> ClaimEndV1 {
        let states: Vec<MemberStateV1> = self.results.values().map(|result| result.state).collect();
        let committed = self
            .results
            .values()
            .any(|result| result.fork_generation.is_some());
        self.stop.map_or_else(
            || ClaimEndV1::Settled(ensemble_state(&states)),
            |cause| ClaimEndV1::ConsentStopped { cause, committed },
        )
    }

    async fn record(&mut self, result: MemberResultV1) -> Result<(), Halt> {
        persist!(self, Unwritten, self.ports.append_result(&result))?;
        self.results.insert(result.member, result);
        Ok(())
    }

    async fn mark(&mut self, end: ClaimEndV1) -> ClaimOutcomeV1 {
        let marker = terminal_marker(self.id, end);
        let appended = persist!(self, Unwritten, self.ports.append_marker(&marker));
        match appended {
            Ok(()) => ClaimOutcomeV1::Marked,
            Err(Halt::Stop(outcome)) => outcome,
            Err(Halt::Mark(_)) => ClaimOutcomeV1::Unwritten,
        }
    }

    /// Write an Ensemble's result, which precedes its marker; a Fork has none.
    async fn seal(&mut self) -> Result<(), Halt> {
        if self.members < 2 {
            return Ok(());
        }
        match self.ports.write_ensemble_result().await {
            ResultStepV1::Written => Ok(()),
            ResultStepV1::ActorErased => Err(Halt::Mark(ClaimEndV1::InputDeleted)),
            ResultStepV1::Stale => Err(Halt::Stop(ClaimOutcomeV1::StaleStopped)),
            ResultStepV1::Held => Err(Halt::Stop(ClaimOutcomeV1::PoisonedStopped)),
            ResultStepV1::Unwritten => Err(Halt::Stop(ClaimOutcomeV1::Unwritten)),
        }
    }

    /// [`Claim::seal`] without a member read, which the closed composition
    /// cannot do: a claim with a completed member waits without a marker.
    async fn seal_closed(&mut self) -> Result<(), Halt> {
        let complete = self
            .results
            .values()
            .any(|result| result.state == MemberStateV1::Complete);
        if self.members > 1 && complete {
            return Err(Halt::Stop(ClaimOutcomeV1::Waiting));
        }
        self.seal().await
    }

    async fn conclude(&mut self, walked: Result<ClaimEndV1, Halt>) -> ClaimOutcomeV1 {
        match walked {
            Ok(end) | Err(Halt::Mark(end)) => self.mark(end).await,
            Err(Halt::Stop(outcome)) => outcome,
        }
    }
}

impl<P: ClaimRunPortsV1, B: BackoffV1> Claim<'_, P, B> {
    async fn run(&mut self) -> ClaimOutcomeV1 {
        let walked = self.walk().await;
        self.conclude(walked).await
    }

    async fn gate(&mut self) -> Result<(), Halt> {
        let state = persist!(self, Unread, self.ports.input_state())?;
        check_input(state)
    }

    async fn load(&mut self) -> Result<(), Halt> {
        self.gate().await?;
        let written = persist!(self, Unread, self.ports.written_results())?;
        self.adopt(written)?;
        let stop = persist!(self, Unread, self.ports.consent_stop())?;
        self.stop = stop.filter(|_| self.stop_applies());
        Ok(())
    }

    async fn walk(&mut self) -> Result<ClaimEndV1, Halt> {
        self.load().await?;
        self.run_open().await?;
        self.finish().await?;
        Ok(self.end())
    }

    /// Stop for a process fault first, then seal.
    async fn finish(&mut self) -> Result<(), Halt> {
        self.gate().await?;
        self.seal().await
    }

    async fn run_open(&mut self) -> Result<(), Halt> {
        for member in self.open_members() {
            self.member(member).await?;
        }
        Ok(())
    }

    async fn member(&mut self, member: u8) -> Result<(), Halt> {
        self.gate().await?;
        let result = self.result_of(member).await?;
        self.record(result).await
    }

    async fn result_of(&mut self, member: u8) -> Result<MemberResultV1, Halt> {
        let held = persist!(self, Unread, self.ports.held_member(member)).and_then(unless_lost)?;
        match self.stop {
            Some(cause) => Ok(held_result(self.id, member, held, cause.failure())),
            None => self.drive(member, held).await,
        }
    }

    async fn drive(&mut self, member: u8, held: HeldMemberV1) -> Result<MemberResultV1, Halt> {
        let mut ports = self.ports.member_ports(member);
        let outcome = match held {
            HeldMemberV1::Committed {
                generation,
                committed_through_tick,
            } => {
                let backoff = &mut *self.backoff;
                let tick = committed_through_tick;
                resume_member(&mut ports, backoff, self.id, member, &generation, tick).await
            }
            unfinished => {
                let child = uncommitted_child(&unfinished);
                run_member(&mut ports, &mut *self.backoff, self.id, member, child).await
            }
        };
        self.absorb(outcome)
    }

    fn absorb(&mut self, outcome: MemberOutcomeV1) -> Result<MemberResultV1, Halt> {
        match outcome {
            MemberOutcomeV1::Ended(result) => Ok(result),
            MemberOutcomeV1::ConsentStopped { cause, result } => {
                self.stop = Some(cause);
                Ok(result)
            }
            MemberOutcomeV1::NoResult(none) => Err(halt_without_result(none)),
        }
    }
}

impl<P: ClaimStorePortsV1, B: BackoffV1> Claim<'_, P, B> {
    async fn end_closed(&mut self) -> ClaimOutcomeV1 {
        let walked = self.walk_closed().await;
        self.conclude(walked).await
    }

    async fn load_closed(&mut self) -> Result<(), Halt> {
        let state = self.ports.input_state().await.map_err(unread)?;
        check_input(state)?;
        let written = self.ports.written_results().await.map_err(unread)?;
        self.adopt(written)
    }

    async fn walk_closed(&mut self) -> Result<ClaimEndV1, Halt> {
        self.load_closed().await?;
        self.close_open().await?;
        self.seal_closed().await?;
        Ok(self.end())
    }

    async fn close_open(&mut self) -> Result<(), Halt> {
        for member in self.open_members() {
            self.closed_member(member).await?;
        }
        Ok(())
    }

    async fn closed_member(&mut self, member: u8) -> Result<(), Halt> {
        let read = self.ports.held_member(member).await.map_err(unread);
        let held = read.and_then(unless_lost)?;
        let result = held_result(self.id, member, held, closed_failure());
        self.record(result).await
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
