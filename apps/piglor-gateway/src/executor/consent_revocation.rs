//! The Gateway's consent revocation port over the host's journal.

use super::consent_history::{host_catch_up, ConsentCatchUp};
use super::revocation_command::{
    refusal_to_core, request_of, revocation_draft, unjournaled, RevocationAppend,
};
use super::{
    await_command_result, host_error_to_core, send_store_result, CommandLifecycle, ExecutorState,
    ExecutorStore, StoreExecutor, StoreExecutorError, WorkerCommandV1,
    CONSENT_REVOCATION_ALREADY_RECORDED as ALREADY_RECORDED,
};
use crate::authorization::ExclusiveFence;
use crate::consent_read::history_entries;
use pos_core::{
    store::EventReadBounds, ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1,
    ConsentGate, ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, ConsentRevocationReservation,
    ConsentRevokedV1, CoreError, CorrelationId, Event, EventId, TimelineId,
};
use pos_runtime::{ConsentRevocationJournalV1, ErasureCommandSenderV1, ErasureExecutionHostV1};
use pos_store::sqlite::consent_revocation_coordinator::{
    recover_consent_revocation, run_consent_revocation, ConsentReservationV1,
    ConsentRevocationPortV1, ConsentRevocationResolutionV1, PendingConsentRevocationV1,
};
use pos_store::sqlite::consent_revocation_types::{
    ConsentAuthorityErrorV1 as StoreAuthorityError, ConsentRevocationAppendV1,
    ConsentRevocationIntentV1, ConsentRevocationJournalErrorV1 as Refusal,
    ConsentRevocationPublishedStateV1, ConsentRevocationRequestV1,
};
use pos_store::sqlite::consent_revocation_writers::ConsentRevocationAppendRequestV1;
use std::{cell::RefCell, sync::Arc, time::Instant};
use tokio::sync::oneshot;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// The coordinator's port over the host journal, the catch-up and the authority.
///
/// The Gateway begins the reservation before the command and settles it after
/// the reply, so the port only records what the coordinator asked for.
struct HostPort<'a> {
    host: &'a mut ErasureExecutionHostV1,
    authority: &'a ConsentAuthority,
    generation: ConsentLeaseGenerationV1,
    permit: ConsentAppendPermit,
    correlation: Option<CorrelationId>,
    /// The caller's fence; a recovery has none to check.
    expected_fence: Option<u64>,
    reserved: Option<u64>,
    settled: Option<ConsentReservationV1>,
    committed: Option<Event>,
}

const COMMITTED_ON_FROZEN: &str =
    "consent revocation committed but its event is unreadable on a frozen timeline";
const NO_ACTIVE_GRANT: &str = "consent revocation did not name an active grant";

fn journal_of(
    host: &mut ErasureExecutionHostV1,
) -> Result<ConsentRevocationJournalV1<'_>, Refusal> {
    host.command_sender()
        .and_then(ErasureCommandSenderV1::consent_revocation_journal)
        .map_err(|_| Refusal::Indeterminate)
        .and_then(|journal| journal.ok_or(Refusal::Indeterminate))
}

fn catch_up_bounds() -> EventReadBounds {
    EventReadBounds::new(
        crate::MAX_EVENT_PAYLOAD_BYTES,
        crate::MAX_EVENT_TYPE_BYTES,
        crate::MAX_FORK_DEPTH,
        usize::try_from(crate::MAX_EVENTS_PER_TIMELINE).unwrap_or(usize::MAX),
    )
}

fn restore_catch_up(
    authority: &ConsentAuthority,
    timeline: TimelineId,
    read: ConsentCatchUp,
    reserved: Option<&ConsentRevokedV1>,
) -> Result<(), Refusal> {
    read.map_or_else(
        || {
            authority
                .fence_timeline_at(timeline, 0)
                .map_err(|_| Refusal::Indeterminate)
        },
        |items| {
            history_entries(&items)
                .map_err(|_| Refusal::Indeterminate)
                .and_then(|entries| {
                    authority
                        .restore_reserving(timeline, &entries, reserved)
                        .map_err(|_| Refusal::Indeterminate)
                })
        },
    )
}

fn release_resynced(held: Option<&RefCell<ConsentRevocationReservation>>) {
    if let Some(held) = held {
        held.borrow_mut().release_resynced();
    }
}

impl HostPort<'_> {
    fn with_journal<T>(
        &mut self,
        run: impl FnOnce(
            &ConsentRevocationJournalV1<'_>,
            ConsentLeaseGenerationV1,
        ) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let generation = self.generation;
        journal_of(self.host).and_then(|journal| run(&journal, generation))
    }

    fn append_request(
        &self,
        pending: &PendingConsentRevocationV1,
    ) -> Result<ConsentRevocationAppendRequestV1, Refusal> {
        revocation_draft(pending, self.correlation).map(|draft| ConsentRevocationAppendRequestV1 {
            timeline: pending.request.timeline,
            draft,
            permit: self.permit,
            cleanup_scope: crate::ingress_dedup_scope(pending.request.subject_id),
            operation_id: pending.operation_id,
        })
    }

    fn committed_event(
        &mut self,
        timeline: TimelineId,
        event_id: EventId,
    ) -> Result<Event, CoreError> {
        let missing = || CoreError::Storage("consent revocation event is missing".to_owned());
        self.host
            .read_sender()
            .and_then(|mut sender| sender.event_by_id(timeline, event_id))
            .map_err(host_error_to_core)
            .and_then(|event| event.ok_or_else(missing))
    }

    fn read_back(&mut self, timeline: TimelineId, event_id: EventId) -> Result<Event, CoreError> {
        match self.committed_event(timeline, event_id) {
            Err(CoreError::ErasureAccessFrozen) => self.frozen_commit(timeline),
            Err(error) => {
                self.authority.quarantine(ConsentQuarantineCauseV1::Unknown);
                Err(error)
            }
            event => event,
        }
    }

    fn catch_up_timeline(
        &mut self,
        timeline: TimelineId,
        reserved: Option<&ConsentRevokedV1>,
    ) -> Result<(), Refusal> {
        host_catch_up(self.host, Some(self.authority), timeline, catch_up_bounds())
            .map_err(catch_up_refusal)
            .and_then(|read| restore_catch_up(self.authority, timeline, read, reserved))
    }

    fn quarantined(&self) -> CoreError {
        self.authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        CoreError::ConsentAuthority(ConsentAuthorityErrorV1::Quarantined)
    }

    fn fence_row_verified(&mut self, timeline: TimelineId) -> bool {
        self.host
            .read_sender()
            .and_then(|mut sender| sender.timeline_has_fence_rows(timeline))
            .unwrap_or(false)
    }

    /// The Event this port appended, once a verified fence row explains why
    /// it cannot be read back.
    fn frozen_commit(&mut self, timeline: TimelineId) -> Result<Event, CoreError> {
        if self.fence_row_verified(timeline)
            && restore_catch_up(self.authority, timeline, None, None).is_ok()
        {
            let missing = || CoreError::Storage(COMMITTED_ON_FROZEN.to_owned());
            return self.committed.take().ok_or_else(missing);
        }
        Err(self.quarantined())
    }

    fn resynced(
        &mut self,
        timeline: TimelineId,
        message: &str,
        held: Option<&RefCell<ConsentRevocationReservation>>,
    ) -> CoreError {
        if self.catch_up_timeline(timeline, None).is_ok() {
            release_resynced(held);
            return CoreError::Storage(message.to_owned());
        }
        self.quarantined()
    }

    fn reply(
        &mut self,
        timeline: TimelineId,
        outcome: Result<ConsentRevocationResolutionV1, Refusal>,
        held: Option<&RefCell<ConsentRevocationReservation>>,
    ) -> Result<Event, CoreError> {
        match outcome {
            Ok(ConsentRevocationResolutionV1::Committed { event_id }) => {
                self.read_back(timeline, event_id)
            }
            Ok(ConsentRevocationResolutionV1::SessionResolved) => {
                Err(self.resynced(timeline, ALREADY_RECORDED, held))
            }
            Err(Refusal::NoConsent) => Err(self.resynced(timeline, NO_ACTIVE_GRANT, held)),
            Err(refusal) => Err(refusal_to_core(refusal)),
        }
    }
}

impl ConsentRevocationPortV1 for HostPort<'_> {
    fn begin_intent(
        &mut self,
        request: &ConsentRevocationRequestV1,
        published: ConsentRevocationPublishedStateV1,
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        let expected_fence = self.expected_fence;
        self.with_journal(|journal, generation| {
            journal.begin_intent(
                request,
                generation,
                published,
                expected_fence,
                &mut std::thread::sleep,
            )
        })
    }

    fn append(
        &mut self,
        pending: &PendingConsentRevocationV1,
    ) -> Result<ConsentRevocationAppendV1, Refusal> {
        let request = self.append_request(pending)?;
        self.with_journal(|journal, generation| {
            journal.append(&request, generation, &mut std::thread::sleep)
        })
        .map(|(appended, committed)| {
            self.committed = committed;
            appended
        })
    }

    fn catch_up(&mut self, successor: &PendingConsentRevocationV1) -> Result<(), Refusal> {
        let request = successor.request;
        let reserved = ConsentRevokedV1 {
            subject_id: request.subject_id,
            grantee_id: request.grantee_id,
            grant_seq: request.grant_seq,
            fence_seq: successor.requested_fence.saturating_sub(1),
        };
        self.catch_up_timeline(request.timeline, Some(&reserved))
    }

    fn install_reservation(&mut self, requested_fence: u64) {
        self.reserved = Some(requested_fence);
    }

    fn settle_reservation(&mut self, settlement: ConsentReservationV1) {
        self.settled = Some(settlement);
    }

    fn catch_up_journal_timelines(&mut self) -> Result<(), Refusal> {
        self.with_journal(|journal, generation| {
            journal.timelines(generation, &mut std::thread::sleep)
        })
        .and_then(|timelines| {
            timelines
                .into_iter()
                .try_for_each(|timeline| self.catch_up_timeline(timeline, None))
        })
    }

    fn verify_journal(&mut self) -> Result<(), Refusal> {
        self.with_journal(|journal, generation| journal.verify(generation, &mut std::thread::sleep))
    }

    fn restamp_pending(&mut self) -> Result<Option<PendingConsentRevocationV1>, Refusal> {
        self.with_journal(|journal, generation| {
            journal.restamp_pending(generation, &mut std::thread::sleep)
        })
    }

    fn publish(&mut self) {}

    fn quarantine(&mut self, cause: ConsentQuarantineCauseV1) {
        self.authority.quarantine(cause);
    }
}

fn catch_up_refusal(error: CoreError) -> Refusal {
    match error {
        CoreError::ConsentAuthority(error) => Refusal::Authority(store_authority_error(error)),
        error => Refusal::from(error),
    }
}

const fn store_authority_error(error: ConsentAuthorityErrorV1) -> StoreAuthorityError {
    match error {
        ConsentAuthorityErrorV1::LeaseFenced => StoreAuthorityError::LeaseFenced,
        ConsentAuthorityErrorV1::Busy => StoreAuthorityError::Busy,
        ConsentAuthorityErrorV1::Quarantined => StoreAuthorityError::Quarantined,
    }
}

const fn host_port<'a>(
    host: &'a mut ErasureExecutionHostV1,
    authority: &'a ConsentAuthority,
    generation: ConsentLeaseGenerationV1,
    (permit, correlation): (ConsentAppendPermit, Option<CorrelationId>),
) -> HostPort<'a> {
    HostPort {
        host,
        authority,
        generation,
        permit,
        correlation,
        expected_fence: None,
        reserved: None,
        settled: None,
        committed: None,
    }
}

fn run_on_host(
    host: &mut ErasureExecutionHostV1,
    append: &RevocationAppend<'_>,
    generation: ConsentLeaseGenerationV1,
) -> Result<Event, CoreError> {
    let mut port = host_port(
        host,
        append.authority,
        generation,
        (append.permit, append.correlation),
    );
    port.expected_fence = Some(append.revocation.fence_seq);
    let outcome = run_consent_revocation(
        &mut port,
        &request_of(append),
        ConsentRevocationPublishedStateV1::Active,
    );
    port.reply(append.timeline, outcome, append.reservation)
}

/// Run the revocation of a leased authority through the host's journal.
///
/// A host without a journal, or one that cannot open it, is refused and never
/// handed to the unjournaled append.
pub(super) fn journaled_revocation(
    store: &mut ExecutorStore,
    append: &RevocationAppend<'_>,
) -> Result<Event, CoreError> {
    let generation = append
        .authority
        .origin()
        .generation()
        .ok_or_else(unjournaled)?;
    let host = journaled_host(store).ok_or_else(unjournaled)?;
    run_on_host(host, append, generation)
}

fn journaled_host(store: &mut ExecutorStore) -> Option<&mut ErasureExecutionHostV1> {
    match store {
        ExecutorStore::Host(host, _) => {
            let host = host.as_mut();
            let opened = journal_of(host).is_ok();
            opened.then_some(host)
        }
        #[cfg(test)]
        ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => None,
    }
}

fn recover(
    host: &mut ErasureExecutionHostV1,
    authority: &ConsentAuthority,
) -> Result<Option<ConsentRevocationResolutionV1>, CoreError> {
    let generation = authority.origin().generation().ok_or_else(|| {
        CoreError::Storage("consent authority holds no lease generation".to_owned())
    })?;
    let permit = authority.serving_append_permit().map_err(CoreError::from)?;
    let mut port = host_port(host, authority, generation, (permit, None));
    recover_consent_revocation(&mut port).map_err(refusal_to_core)
}

type Recovered = Option<ConsentRevocationResolutionV1>;

struct RecoverConsentRevocationCommand {
    authority: ConsentAuthority,
    reply: oneshot::Sender<Result<Recovered, StoreExecutorError>>,
}

impl WorkerCommandV1 for RecoverConsentRevocationCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self { authority, reply } = *self;
        let recovered = match &mut state.store {
            ExecutorStore::Host(host, _) => recover(host, &authority),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => {
                Err(super::host_command_rejected())
            }
        };
        send_store_result(reply, recovered);
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

impl StoreExecutor {
    /// Re-drive the journal's `Pending` row under the authority's lease generation.
    ///
    /// The exclusive authority fence must be held, so a recovered revocation
    /// cannot commit while an admitted operation still decides on the pinned
    /// consents; `_fence` is that proof, obtainable only from an authorizer's
    /// exclusive fence acquisition. No production caller recovers `Pending`
    /// revocations yet.
    ///
    /// # Errors
    /// Returns the readback, write or quarantine refusal, or the executor's failure.
    pub(crate) async fn recover_consent_revocation(
        &self,
        authority: ConsentAuthority,
        _fence: &ExclusiveFence,
    ) -> Result<Recovered, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            RecoverConsentRevocationCommand { authority, reply }
        )))
    }
}
