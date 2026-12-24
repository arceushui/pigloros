//! The Gateway's one consent revocation command and its unshared, in-memory port.

use super::{ExecutorState, ExecutorStore, StoreExecutorError, WorkerCommandV1};
use pos_core::{
    store::AppendDedupScope, ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1,
    ConsentQuarantineCauseV1, ConsentRevocationReservation, ConsentRevokedV1, CoreError,
    CorrelationId, Event, EventDraft, Kind, TimelineId, EVENT_TYPE_CONSENT_REVOKED_V1,
};
use pos_store::sqlite::consent_revocation_coordinator::{
    run_consent_revocation, ConsentReservationV1, ConsentRevocationPortV1,
    ConsentRevocationResolutionV1, PendingConsentRevocationV1,
};
use pos_store::sqlite::consent_revocation_types::{
    ConsentAuthorityErrorV1 as StoreAuthorityError, ConsentRevocationAbortV1,
    ConsentRevocationAppendV1, ConsentRevocationIntentV1,
    ConsentRevocationJournalErrorV1 as Refusal, ConsentRevocationOperationIdV1,
    ConsentRevocationPublishedStateV1, ConsentRevocationReceiptV1, ConsentRevocationRequestV1,
};
use std::cell::RefCell;
use tokio::sync::oneshot;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

const FENCE_MISMATCH: &str = "consent revocation fence mismatch";
const NO_EVENT: &str = "consent revocation ended without an event";

/// What one revocation append needs, whichever port runs it.
pub(super) struct RevocationAppend<'a> {
    pub(super) timeline: TimelineId,
    pub(super) revocation: &'a ConsentRevokedV1,
    pub(super) correlation: Option<CorrelationId>,
    pub(super) permit: ConsentAppendPermit,
    pub(super) cleanup_scope: AppendDedupScope,
    pub(super) authority: &'a ConsentAuthority,
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    pub(super) reservation: Option<&'a RefCell<ConsentRevocationReservation>>,
}

/// The session that `append` revokes.
pub(super) const fn request_of(append: &RevocationAppend<'_>) -> ConsentRevocationRequestV1 {
    ConsentRevocationRequestV1 {
        timeline: append.timeline,
        subject_id: append.revocation.subject_id,
        grantee_id: append.revocation.grantee_id,
        grant_seq: append.revocation.grant_seq,
    }
}

/// The `consent.revoked.v1` draft for `pending`.
pub(super) fn revocation_draft(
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

pub(super) fn unjournaled() -> CoreError {
    CoreError::Storage(
        "a leased consent authority needs a host with a revocation journal".to_owned(),
    )
}

pub(super) const fn authority_error(error: StoreAuthorityError) -> ConsentAuthorityErrorV1 {
    match error {
        StoreAuthorityError::LeaseFenced => ConsentAuthorityErrorV1::LeaseFenced,
        StoreAuthorityError::Busy => ConsentAuthorityErrorV1::Busy,
        StoreAuthorityError::Quarantined => ConsentAuthorityErrorV1::Quarantined,
    }
}

pub(super) fn refusal_to_core(refusal: Refusal) -> CoreError {
    match refusal {
        Refusal::Authority(error) => CoreError::ConsentAuthority(authority_error(error)),
        other => unproved_refusal(other),
    }
}

fn unproved_refusal(refusal: Refusal) -> CoreError {
    match refusal {
        Refusal::RetryBoundExhausted => CoreError::StoreBusy,
        Refusal::ContainmentUnavailable => CoreError::ErasureContainmentUnavailable,
        other => CoreError::Storage(other.to_string()),
    }
}

/// A busy store may have committed the unshared append, so it is never
/// reported as a refusal that began nothing.
fn unshared_failure(error: CoreError) -> CoreError {
    match error {
        CoreError::StoreBusy => CoreError::Storage(CoreError::StoreBusy.to_string()),
        other => other,
    }
}

const NOTHING_WRITTEN: ConsentRevocationAppendV1 = ConsentRevocationAppendV1::Receipt(
    ConsentRevocationReceiptV1::Aborted(ConsentRevocationAbortV1::SessionResolved),
);

/// Whether the store refused the append before it wrote anything.
///
/// Each listed refusal is raised by the fence or the adapter before the
/// effect, or after a rollback; the unshared append reports a committed write
/// through its events, so any other failure may have left the revocation
/// durable.
const fn refused_without_write(error: &CoreError) -> bool {
    matches!(
        error,
        CoreError::TimelineNotFound(_)
            | CoreError::ErasureAccessFrozen
            | CoreError::ErasureContainmentUnavailable
            | CoreError::ModeBindingStale
            | CoreError::ConsentAppendRefused(_)
    )
}

/// The revocation port of an authority without a lease.
///
/// The intent and the reservation live in process memory only: no journal row
/// is written and nothing survives the process, so the caller retries an
/// unfinished revocation. It is the only caller of the store's unshared
/// revocation append.
struct UnsharedPort<'a> {
    store: &'a mut ExecutorStore,
    append: &'a RevocationAppend<'a>,
    outcome: Option<Result<Event, CoreError>>,
}

impl UnsharedPort<'_> {
    fn append_event(&mut self, draft: EventDraft) -> Result<Event, CoreError> {
        let append = self.append;
        let drafts = [draft];
        self.store
            .execute(
                |host| {
                    host.command_sender().and_then(|mut sender| {
                        sender.append_unshared_consent_revocation(
                            append.timeline,
                            &drafts,
                            append.permit,
                            append.cleanup_scope,
                        )
                    })
                },
                |store| {
                    store.append_unshared_consent_revocation(
                        append.timeline,
                        &drafts,
                        append.permit,
                        append.cleanup_scope,
                    )
                },
            )
            .and_then(|events| {
                events
                    .into_iter()
                    .next()
                    .ok_or_else(|| CoreError::Storage(NO_EVENT.to_owned()))
            })
    }

    fn append_draft(&mut self, draft: EventDraft) -> Result<ConsentRevocationAppendV1, Refusal> {
        let result = self.append_event(draft);
        let step = result
            .as_ref()
            .map(|event| {
                ConsentRevocationAppendV1::Receipt(ConsentRevocationReceiptV1::Committed {
                    event_id: event.id,
                })
            })
            .or_else(|error| {
                refused_without_write(error)
                    .then_some(NOTHING_WRITTEN)
                    .ok_or(Refusal::Indeterminate)
            });
        self.outcome = Some(result);
        step
    }

    fn reply(
        self,
        outcome: Result<ConsentRevocationResolutionV1, Refusal>,
    ) -> Result<Event, CoreError> {
        self.outcome.map_or_else(
            || {
                Err(outcome
                    .map_or_else(refusal_to_core, |_| CoreError::Storage(NO_EVENT.to_owned())))
            },
            |result| result.map_err(unshared_failure),
        )
    }
}

impl ConsentRevocationPortV1 for UnsharedPort<'_> {
    fn begin_intent(
        &mut self,
        _request: &ConsentRevocationRequestV1,
        _published: ConsentRevocationPublishedStateV1,
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        Ok(ConsentRevocationIntentV1::Recorded {
            operation_id: ConsentRevocationOperationIdV1::fresh(),
            requested_fence: self.append.revocation.fence_seq,
        })
    }

    fn append(
        &mut self,
        pending: &PendingConsentRevocationV1,
    ) -> Result<ConsentRevocationAppendV1, Refusal> {
        revocation_draft(pending, self.append.correlation)
            .and_then(|draft| self.append_draft(draft))
    }

    fn catch_up(&mut self, _successor: &PendingConsentRevocationV1) -> Result<(), Refusal> {
        Ok(())
    }

    fn install_reservation(&mut self, _requested_fence: u64) {}

    fn settle_reservation(&mut self, _settlement: ConsentReservationV1) {}

    fn catch_up_journal_timelines(&mut self) -> Result<(), Refusal> {
        Ok(())
    }

    fn verify_journal(&mut self) -> Result<(), Refusal> {
        Ok(())
    }

    fn restamp_pending(&mut self) -> Result<Option<PendingConsentRevocationV1>, Refusal> {
        Ok(None)
    }

    fn publish(&mut self) {}

    fn quarantine(&mut self, cause: ConsentQuarantineCauseV1) {
        self.append.authority.quarantine(cause);
    }
}

fn unshared_revocation(
    store: &mut ExecutorStore,
    append: &RevocationAppend<'_>,
) -> Result<Event, CoreError> {
    let mut port = UnsharedPort {
        store,
        append,
        outcome: None,
    };
    let outcome = run_consent_revocation(
        &mut port,
        &request_of(append),
        ConsentRevocationPublishedStateV1::Active,
    );
    port.reply(outcome)
}

pub(super) fn revoke_on_store(
    store: &mut ExecutorStore,
    append: &RevocationAppend<'_>,
) -> Result<Event, CoreError> {
    if append.authority.origin().generation().is_some() {
        #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
        return super::consent_revocation::journaled_revocation(store, append);
        #[cfg(not(all(target_os = "linux", any(test, feature = "test-support"))))]
        return Err(unjournaled());
    }
    unshared_revocation(store, append)
}

/// Check the revocation's fence against the head.
///
/// A frozen Timeline refuses a leased authority the head read; its journal
/// checks the fence against the head it reads.
fn check_fence(store: &mut ExecutorStore, append: &RevocationAppend<'_>) -> Result<(), CoreError> {
    let leased = append.authority.origin().generation().is_some();
    match store.protected_logical_head(append.timeline) {
        Err(CoreError::ErasureAccessFrozen) if leased => Ok(()),
        head => head.and_then(|head| {
            if append.revocation.fence_seq == head.as_u64().saturating_add(1) {
                Ok(())
            } else {
                Err(CoreError::Storage(FENCE_MISMATCH.to_owned()))
            }
        }),
    }
}

fn revoke(store: &mut ExecutorStore, append: &RevocationAppend<'_>) -> Result<Event, CoreError> {
    check_fence(store, append).and_then(|()| revoke_on_store(store, append))
}

pub(super) fn publish_revocation(
    reservation: ConsentRevocationReservation,
    authority: &ConsentAuthority,
    timeline: TimelineId,
    revocation: &ConsentRevokedV1,
    event_seq: u64,
) -> Result<(), pos_core::ConsentError> {
    reservation.commit_durable().or_else(|_| {
        let committed = ConsentRevokedV1 {
            fence_seq: event_seq,
            ..*revocation
        };
        authority.record_revocation_on_timeline(timeline, &committed)
    })
}

fn settle_revocation(
    result: Result<Event, CoreError>,
    reservation: Option<ConsentRevocationReservation>,
    (authority, timeline, revocation): (&ConsentAuthority, TimelineId, &ConsentRevokedV1),
    reply: oneshot::Sender<Result<Event, StoreExecutorError>>,
) {
    let settled = match result {
        Ok(event) => reservation
            .map_or(Ok(()), |reservation| {
                publish_revocation(
                    reservation,
                    authority,
                    timeline,
                    revocation,
                    event.seq.as_u64(),
                )
            })
            .map(|()| event)
            .map_err(|_| {
                CoreError::Storage("consent revocation session disappeared after append".to_owned())
            }),
        Err(error) => {
            let _was_pending = reservation.map(ConsentRevocationReservation::abort_durable);
            Err(error)
        }
    };
    drop(reply.send(settled.map_err(StoreExecutorError::Store)));
}

/// Revoke one grant under the reservation the caller took for it.
///
/// A leased authority takes none on a frozen Timeline, where no grant is
/// published and the journal's own checks decide.
pub(super) struct RevokeConsentCommand {
    pub(super) timeline: TimelineId,
    pub(super) revocation: (ConsentRevokedV1, Option<CorrelationId>),
    pub(super) cleanup_scope: AppendDedupScope,
    pub(super) permit: ConsentAppendPermit,
    pub(super) reservation: Option<ConsentRevocationReservation>,
    pub(super) authority: ConsentAuthority,
    pub(super) reply: oneshot::Sender<Result<Event, StoreExecutorError>>,
}

impl WorkerCommandV1 for RevokeConsentCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            timeline,
            revocation: (revocation, correlation),
            cleanup_scope,
            permit,
            reservation,
            authority,
            reply,
        } = *self;
        let reservation = reservation.map(RefCell::new);
        let result = revoke(
            &mut state.store,
            &RevocationAppend {
                timeline,
                revocation: &revocation,
                correlation,
                permit,
                cleanup_scope,
                authority: &authority,
                #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
                reservation: reservation.as_ref(),
            },
        );
        settle_revocation(
            result,
            reservation.map(RefCell::into_inner),
            (&authority, timeline, &revocation),
            reply,
        );
    }

    fn expire_unrun(self: Box<Self>) {
        let Self {
            reservation, reply, ..
        } = *self;
        let _was_pending = reservation.map(ConsentRevocationReservation::abort_durable);
        drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}
