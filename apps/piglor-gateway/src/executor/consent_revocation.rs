//! The Gateway's consent revocation port over the host's journal.

use super::consent_history::{host_catch_up, ConsentCatchUp};
use super::{
    await_command_result, host_command_rejected, host_error_to_core, send_store_result,
    CommandLifecycle, ExecutorState, ExecutorStore, RevocationAppend, StoreExecutor,
    StoreExecutorError, WorkerCommandV1,
};
use crate::consent_read::history_entries;
use pos_core::{
    store::EventReadBounds, ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1,
    ConsentGate, ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, ConsentRevokedV1, CoreError,
    CorrelationId, Event, EventDraft, EventId, Kind, TimelineId, EVENT_TYPE_CONSENT_REVOKED_V1,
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
use std::{sync::Arc, time::Instant};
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
    reserved: Option<u64>,
    settled: Option<ConsentReservationV1>,
    appended: Option<TimelineId>,
}

fn journal_of(
    host: &mut ErasureExecutionHostV1,
) -> Result<ConsentRevocationJournalV1<'_>, Refusal> {
    host.command_sender()
        .and_then(ErasureCommandSenderV1::consent_revocation_journal)
        .map_err(|_| Refusal::Indeterminate)
        .and_then(|journal| journal.ok_or(Refusal::Indeterminate))
}

fn revocation_draft(
    pending: &PendingConsentRevocationV1,
    correlation: Option<CorrelationId>,
) -> Result<EventDraft, Refusal> {
    let request = pending.request;
    ConsentRevokedV1 {
        subject_id: request.subject_id,
        grantee_id: request.grantee_id,
        grant_seq: request.grant_seq,
        fence_seq: pending.requested_fence,
    }
    .encode()
    .map_err(|_| Refusal::Corrupt)
    .map(|payload| {
        let mut draft = EventDraft::new(
            request.subject_id,
            Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
            payload,
        );
        draft.correlation_id = correlation;
        draft
    })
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
                        .restore_from_history_entries(timeline, &entries)
                        .map_err(|_| Refusal::Indeterminate)
                })
        },
    )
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

    fn committed_event(&mut self, event_id: EventId) -> Result<Event, CoreError> {
        let missing = || CoreError::Storage("consent revocation event is missing".to_owned());
        let timeline = self.appended.ok_or_else(missing)?;
        self.host
            .read_sender()
            .and_then(|mut sender| sender.event_by_id(timeline, event_id))
            .map_err(host_error_to_core)
            .and_then(|event| event.ok_or_else(missing))
    }

    fn event_of(&mut self, resolution: ConsentRevocationResolutionV1) -> Result<Event, CoreError> {
        match resolution {
            ConsentRevocationResolutionV1::Committed { event_id } => self.committed_event(event_id),
            ConsentRevocationResolutionV1::SessionResolved => Err(CoreError::Storage(
                "consent revocation resolved without an event".to_owned(),
            )),
        }
    }
}

impl ConsentRevocationPortV1 for HostPort<'_> {
    fn begin_intent(
        &mut self,
        request: &ConsentRevocationRequestV1,
        published: ConsentRevocationPublishedStateV1,
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        self.with_journal(|journal, generation| {
            journal.begin_intent(request, generation, published, &mut std::thread::sleep)
        })
    }

    fn append(
        &mut self,
        pending: &PendingConsentRevocationV1,
    ) -> Result<ConsentRevocationAppendV1, Refusal> {
        self.appended = Some(pending.request.timeline);
        let request = self.append_request(pending)?;
        self.with_journal(|journal, generation| {
            journal.append(&request, generation, &mut std::thread::sleep)
        })
    }

    fn catch_up(&mut self, successor: &PendingConsentRevocationV1) -> Result<(), Refusal> {
        let timeline = successor.request.timeline;
        host_catch_up(self.host, Some(self.authority), timeline, catch_up_bounds())
            .map_err(|_| Refusal::Indeterminate)
            .and_then(|read| restore_catch_up(self.authority, timeline, read))
    }

    fn install_reservation(&mut self, requested_fence: u64) {
        self.reserved = Some(requested_fence);
    }

    fn settle_reservation(&mut self, settlement: ConsentReservationV1) {
        self.settled = Some(settlement);
    }

    fn verify_journal(&mut self) -> Result<(), Refusal> {
        self.with_journal(|journal, generation| journal.verify(generation, &mut std::thread::sleep))
    }

    fn restamp_pending(&mut self) -> Result<Option<PendingConsentRevocationV1>, Refusal> {
        self.with_journal(|journal, generation| {
            journal
                .restamp_pending(generation, &mut std::thread::sleep)
                .and_then(|restamped| {
                    restamped
                        .map(|operation_id| {
                            journal
                                .pending_row(operation_id)
                                .map(|(request, requested_fence)| PendingConsentRevocationV1 {
                                    operation_id,
                                    request,
                                    requested_fence,
                                })
                        })
                        .transpose()
                })
        })
    }

    fn publish(&mut self) {}

    fn quarantine(&mut self, cause: ConsentQuarantineCauseV1) {
        self.authority.quarantine(cause);
    }
}

const fn authority_error(error: StoreAuthorityError) -> ConsentAuthorityErrorV1 {
    match error {
        StoreAuthorityError::LeaseFenced => ConsentAuthorityErrorV1::LeaseFenced,
        StoreAuthorityError::Busy => ConsentAuthorityErrorV1::Busy,
        StoreAuthorityError::Quarantined => ConsentAuthorityErrorV1::Quarantined,
    }
}

fn refusal_to_core(refusal: Refusal) -> CoreError {
    match refusal {
        Refusal::Authority(error) => CoreError::ConsentAuthority(authority_error(error)),
        other => CoreError::Storage(other.to_string()),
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
        reserved: None,
        settled: None,
        appended: None,
    }
}

fn run_on_host(
    host: &mut ErasureExecutionHostV1,
    append: &RevocationAppend<'_>,
    generation: ConsentLeaseGenerationV1,
) -> Result<Option<Vec<Event>>, CoreError> {
    let mut port = host_port(
        host,
        append.authority,
        generation,
        (append.permit, append.correlation),
    );
    let request = ConsentRevocationRequestV1 {
        timeline: append.timeline,
        subject_id: append.revocation.subject_id,
        grantee_id: append.revocation.grantee_id,
        grant_seq: append.revocation.grant_seq,
    };
    run_consent_revocation(
        &mut port,
        &request,
        ConsentRevocationPublishedStateV1::Active,
    )
    .map_err(refusal_to_core)
    .and_then(|resolution| port.event_of(resolution))
    .map(|event| Some(vec![event]))
}

/// Run the revocation through the journal when the host has one and the
/// authority holds a lease generation, and `None` when it has not.
pub(super) fn journaled_revocation(
    store: &mut ExecutorStore,
    append: &RevocationAppend<'_>,
) -> Option<Result<Option<Vec<Event>>, CoreError>> {
    let generation = append.authority.origin().generation()?;
    let ExecutorStore::Host(host, _) = store else {
        return None;
    };
    let has_journal = journal_of(host).is_ok();
    has_journal.then(|| run_on_host(host, append, generation))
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
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => Err(host_command_rejected()),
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
    /// # Errors
    /// Returns the readback, write or quarantine refusal, or the executor's failure.
    pub(crate) async fn recover_consent_revocation(
        &self,
        authority: ConsentAuthority,
    ) -> Result<Recovered, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            RecoverConsentRevocationCommand { authority, reply }
        )))
    }
}
