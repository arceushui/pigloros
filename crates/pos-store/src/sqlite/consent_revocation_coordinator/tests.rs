#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The outcome table and the recovery steps over a scripted port.

use std::collections::VecDeque;

use pos_core::{
    ConsentPermanentRefusalV1, ConsentQuarantineCauseV1 as Cause, EntityId, EventId, TimelineId,
};

use super::{
    recover_consent_revocation, run_consent_revocation, ConsentReservationV1 as Settle,
    ConsentRevocationPortV1, ConsentRevocationResolutionV1 as Resolution,
    PendingConsentRevocationV1 as Pending, K_REDRIVE,
};
use crate::sqlite::consent_revocation_types::{
    ConsentAuthorityErrorV1, ConsentRevocationAbortV1, ConsentRevocationAppendV1 as Append,
    ConsentRevocationIntentV1, ConsentRevocationJournalErrorV1 as Refusal,
    ConsentRevocationOperationIdV1 as Operation, ConsentRevocationPublishedStateV1 as Published,
    ConsentRevocationReceiptV1 as Receipt, ConsentRevocationRequestV1 as Request,
};

type Run = Result<Resolution, Refusal>;

const QUARANTINED: Refusal = Refusal::Authority(ConsentAuthorityErrorV1::Quarantined);

#[derive(Debug, Eq, PartialEq)]
enum Call {
    Intent,
    Append(Operation, u64),
    CatchUp(Operation, u64),
    Install(u64),
    Settle(Settle),
    CatchUpJournal,
    Verify,
    Restamp,
    Publish,
    Quarantine(Cause),
}

struct Fake {
    intent: Result<ConsentRevocationIntentV1, Refusal>,
    appends: VecDeque<Result<Append, Refusal>>,
    catch_up: Result<(), Refusal>,
    journal_catch_up: Result<(), Refusal>,
    verify: Result<(), Refusal>,
    restamp: Result<Option<Pending>, Refusal>,
    calls: Vec<Call>,
}

impl Fake {
    fn new() -> Self {
        Self {
            intent: Ok(recorded(1, 5)),
            appends: VecDeque::new(),
            catch_up: Ok(()),
            journal_catch_up: Ok(()),
            verify: Ok(()),
            restamp: Ok(None),
            calls: Vec::new(),
        }
    }

    fn appending(outcomes: impl IntoIterator<Item = Append>) -> Self {
        let mut fake = Self::new();
        fake.appends.extend(outcomes.into_iter().map(Ok));
        fake
    }

    fn refusing(refusal: Refusal) -> Self {
        let mut fake = Self::new();
        fake.appends.push_back(Err(refusal));
        fake
    }
}

impl ConsentRevocationPortV1 for Fake {
    fn begin_intent(
        &mut self,
        _: &Request,
        _: Published,
    ) -> Result<ConsentRevocationIntentV1, Refusal> {
        self.calls.push(Call::Intent);
        self.intent
    }

    fn append(&mut self, pending: &Pending) -> Result<Append, Refusal> {
        self.calls
            .push(Call::Append(pending.operation_id, pending.requested_fence));
        self.appends.pop_front().unwrap_or(Err(Refusal::Corrupt))
    }

    fn catch_up(&mut self, successor: &Pending) -> Result<(), Refusal> {
        self.calls.push(Call::CatchUp(
            successor.operation_id,
            successor.requested_fence,
        ));
        self.catch_up
    }

    fn install_reservation(&mut self, requested_fence: u64) {
        self.calls.push(Call::Install(requested_fence));
    }

    fn settle_reservation(&mut self, settlement: Settle) {
        self.calls.push(Call::Settle(settlement));
    }

    fn catch_up_journal_timelines(&mut self) -> Result<(), Refusal> {
        self.calls.push(Call::CatchUpJournal);
        self.journal_catch_up
    }

    fn verify_journal(&mut self) -> Result<(), Refusal> {
        self.calls.push(Call::Verify);
        self.verify
    }

    fn restamp_pending(&mut self) -> Result<Option<Pending>, Refusal> {
        self.calls.push(Call::Restamp);
        self.restamp
    }

    fn publish(&mut self) {
        self.calls.push(Call::Publish);
    }

    fn quarantine(&mut self, cause: Cause) {
        self.calls.push(Call::Quarantine(cause));
    }
}

fn op(number: u8) -> Operation {
    Operation::from_bytes([number; 16])
}

fn event() -> EventId {
    EventId::new()
}

fn recorded(number: u8, fence: u64) -> ConsentRevocationIntentV1 {
    ConsentRevocationIntentV1::Recorded {
        operation_id: op(number),
        requested_fence: fence,
    }
}

fn request() -> Request {
    Request {
        timeline: TimelineId::new(),
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        grant_seq: 2,
    }
}

fn pending(number: u8, fence: u64) -> Pending {
    Pending {
        operation_id: op(number),
        request: request(),
        requested_fence: fence,
    }
}

fn committed(id: EventId) -> Append {
    Append::Receipt(Receipt::Committed { event_id: id })
}

fn resolved() -> Append {
    Append::Receipt(Receipt::Aborted(ConsentRevocationAbortV1::SessionResolved))
}

fn moved(number: u8, fence: u64) -> Append {
    Append::CoordinateChanged {
        successor: op(number),
        requested_fence: fence,
    }
}

fn run(fake: &mut Fake) -> Run {
    run_consent_revocation(fake, &request(), Published::Active)
}

fn quarantined(cause: Cause) -> Call {
    Call::Quarantine(cause)
}

#[test]
fn a_committed_append_promotes_the_reservation() {
    let id = event();
    let mut fake = Fake::appending([committed(id)]);
    assert_eq!(run(&mut fake), Ok(Resolution::Committed { event_id: id }));
    assert_eq!(
        fake.calls,
        vec![
            Call::Intent,
            Call::Install(5),
            Call::Append(op(1), 5),
            Call::Settle(Settle::Promote),
        ]
    );
}

#[test]
fn an_already_revoked_session_records_nothing() {
    let mut fake = Fake::new();
    fake.intent = Ok(ConsentRevocationIntentV1::AlreadyRevoked);
    assert_eq!(run(&mut fake), Ok(Resolution::SessionResolved));
    assert_eq!(fake.calls, vec![Call::Intent]);
}

#[test]
fn an_intent_that_never_began_leaves_the_authority_serving() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::RetryBoundExhausted);
    assert_eq!(run(&mut fake), Err(Refusal::RetryBoundExhausted));
    assert_eq!(fake.calls, vec![Call::Intent]);
}

#[test]
fn a_refused_intent_is_returned_unchanged() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::NoConsent);
    assert_eq!(run(&mut fake), Err(Refusal::NoConsent));
    assert_eq!(fake.calls, vec![Call::Intent]);
}

#[test]
fn an_intent_of_unknown_outcome_quarantines() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::Indeterminate);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls, vec![Call::Intent, quarantined(Cause::Unknown)]);
}

#[test]
fn a_session_resolved_by_an_existing_revocation_releases_the_reservation() {
    let mut fake = Fake::appending([resolved()]);
    assert_eq!(run(&mut fake), Ok(Resolution::SessionResolved));
    assert_eq!(fake.calls.last(), Some(&Call::Settle(Settle::Release)));
}

#[test]
fn a_missing_grant_is_refused_and_releases_the_reservation() {
    let mut fake = Fake::refusing(Refusal::NoConsent);
    assert_eq!(run(&mut fake), Err(Refusal::NoConsent));
    assert_eq!(fake.calls.last(), Some(&Call::Settle(Settle::Release)));
    assert!(!fake.calls.contains(&quarantined(Cause::Unknown)));
}

#[test]
fn a_moved_coordinate_catches_up_then_appends_the_successor_and_keeps_the_reservation() {
    let id = event();
    let mut fake = Fake::appending([moved(2, 6), committed(id)]);
    assert_eq!(run(&mut fake), Ok(Resolution::Committed { event_id: id }));
    assert_eq!(
        fake.calls,
        vec![
            Call::Intent,
            Call::Install(5),
            Call::Append(op(1), 5),
            Call::CatchUp(op(2), 6),
            Call::Append(op(2), 6),
            Call::Settle(Settle::Promote),
        ]
    );
}

#[test]
fn k_redrive_successors_are_run_before_the_chain_is_cut() {
    let id = event();
    let mut moves: Vec<_> = (0..K_REDRIVE).map(|n| moved(2, 6 + u64::from(n))).collect();
    moves.push(committed(id));
    let mut fake = Fake::appending(moves);
    assert_eq!(run(&mut fake), Ok(Resolution::Committed { event_id: id }));
    let appends = fake
        .calls
        .iter()
        .filter(|call| matches!(call, Call::Append(..)))
        .count();
    assert_eq!(K_REDRIVE, 8);
    assert_eq!(appends, 9);
}

#[test]
fn a_failed_catch_up_quarantines_before_the_successor_is_appended() {
    let mut fake = Fake::appending([moved(2, 6), committed(event())]);
    fake.catch_up = Err(Refusal::Indeterminate);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(
        fake.calls,
        vec![
            Call::Intent,
            Call::Install(5),
            Call::Append(op(1), 5),
            Call::CatchUp(op(2), 6),
            quarantined(Cause::Unknown),
        ]
    );
}

#[test]
fn an_exhausted_successor_chain_quarantines_with_the_row_pending() {
    let moves: Vec<_> = (0..=K_REDRIVE).map(|_| moved(2, 6)).collect();
    let mut fake = Fake::appending(moves);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls.last(), Some(&quarantined(Cause::RetryExhausted)));
    assert_eq!(
        fake.calls
            .iter()
            .filter(|call| matches!(call, Call::Append(..)))
            .count(),
        9
    );
    assert!(!fake
        .calls
        .iter()
        .any(|call| matches!(call, Call::Settle(_))));
}

fn refusal_cause(refusal: Refusal) -> Option<Call> {
    let mut fake = Fake::refusing(refusal);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    fake.calls.pop()
}

#[test]
fn a_permanent_refusal_quarantines_with_its_cause() {
    assert_eq!(
        refusal_cause(Refusal::SigningIdentityUnavailable),
        Some(quarantined(Cause::PermanentRefusal(
            ConsentPermanentRefusalV1::SigningIdentityUnavailable
        )))
    );
}

#[test]
fn an_exhausted_begin_bound_with_a_pending_row_quarantines() {
    assert_eq!(
        refusal_cause(Refusal::RetryBoundExhausted),
        Some(quarantined(Cause::RetryExhausted))
    );
}

#[test]
fn an_unknown_outcome_quarantines_without_a_cause() {
    assert_eq!(
        refusal_cause(Refusal::Indeterminate),
        Some(quarantined(Cause::Unknown))
    );
}

#[test]
fn a_transient_containment_refusal_once_a_row_is_pending_quarantines_on_the_first_refusal() {
    let mut fake = Fake::refusing(Refusal::ContainmentUnavailable);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls.last(), Some(&quarantined(Cause::RetryExhausted)));
    assert!(!fake.calls.contains(&quarantined(Cause::Unknown)));
    let appends = fake
        .calls
        .iter()
        .filter(|call| matches!(call, Call::Append(..)))
        .count();
    assert_eq!(appends, 1);
}

#[test]
fn a_transient_containment_refusal_without_a_pending_row_leaves_the_authority_serving() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::ContainmentUnavailable);
    assert_eq!(run(&mut fake), Err(Refusal::ContainmentUnavailable));
    assert_eq!(fake.calls, vec![Call::Intent]);
}

#[test]
fn a_busy_journal_at_the_first_step_is_returned_and_the_authority_keeps_serving() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::JournalBusy);
    assert_eq!(run(&mut fake), Err(Refusal::JournalBusy));
    assert_eq!(fake.calls, vec![Call::Intent]);
}

#[test]
fn a_fenced_lease_at_the_first_step_quarantines() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced));
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls, vec![Call::Intent, quarantined(Cause::Unknown)]);
}

#[test]
fn a_corrupt_row_at_the_first_step_quarantines() {
    let mut fake = Fake::new();
    fake.intent = Err(Refusal::Corrupt);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls, vec![Call::Intent, quarantined(Cause::Unknown)]);
}

#[test]
fn a_fenced_lease_quarantines_without_a_cause() {
    assert_eq!(
        refusal_cause(Refusal::Authority(ConsentAuthorityErrorV1::LeaseFenced)),
        Some(quarantined(Cause::Unknown))
    );
}

#[test]
fn a_receipt_that_contradicts_the_row_quarantines() {
    let aborted = Append::Receipt(Receipt::Aborted(
        ConsentRevocationAbortV1::CoordinateChanged,
    ));
    let mut fake = Fake::appending([aborted]);
    assert_eq!(run(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls.last(), Some(&quarantined(Cause::Unknown)));
}

#[test]
fn recovery_with_no_pending_row_publishes() {
    let mut fake = Fake::new();
    assert_eq!(recover_consent_revocation(&mut fake), Ok(None));
    assert_eq!(
        fake.calls,
        vec![
            Call::CatchUpJournal,
            Call::Verify,
            Call::Restamp,
            Call::Publish
        ]
    );
}

#[test]
fn recovery_redrives_the_pending_row_before_it_publishes() {
    let id = event();
    let mut fake = Fake::appending([committed(id)]);
    fake.restamp = Ok(Some(pending(3, 9)));
    assert_eq!(
        recover_consent_revocation(&mut fake),
        Ok(Some(Resolution::Committed { event_id: id }))
    );
    assert_eq!(
        fake.calls,
        vec![
            Call::CatchUpJournal,
            Call::Verify,
            Call::Restamp,
            Call::Install(9),
            Call::Append(op(3), 9),
            Call::Settle(Settle::Promote),
            Call::Publish,
        ]
    );
}

#[test]
fn recovery_follows_a_successor_with_fresh_budgets() {
    let id = event();
    let mut fake = Fake::appending([moved(4, 10), committed(id)]);
    fake.restamp = Ok(Some(pending(3, 9)));
    assert_eq!(
        recover_consent_revocation(&mut fake),
        Ok(Some(Resolution::Committed { event_id: id }))
    );
    assert!(fake.calls.contains(&Call::Append(op(4), 10)));
}

#[test]
fn recovery_resolves_a_session_that_is_already_revoked() {
    let mut fake = Fake::appending([resolved()]);
    fake.restamp = Ok(Some(pending(3, 9)));
    assert_eq!(
        recover_consent_revocation(&mut fake),
        Ok(Some(Resolution::SessionResolved))
    );
    assert_eq!(fake.calls.last(), Some(&Call::Publish));
}

#[test]
fn a_failed_journal_catch_up_quarantines_before_the_readback() {
    let mut fake = Fake::new();
    fake.journal_catch_up = Err(Refusal::RetryBoundExhausted);
    assert_eq!(recover_consent_revocation(&mut fake), Err(QUARANTINED));
    assert_eq!(
        fake.calls,
        vec![Call::CatchUpJournal, quarantined(Cause::RetryExhausted)]
    );
}

#[test]
fn a_failed_readback_quarantines_and_never_publishes() {
    let mut fake = Fake::new();
    fake.verify = Err(Refusal::InventoryIncomplete);
    assert_eq!(recover_consent_revocation(&mut fake), Err(QUARANTINED));
    assert_eq!(
        fake.calls,
        vec![
            Call::CatchUpJournal,
            Call::Verify,
            quarantined(Cause::Unknown)
        ]
    );
}

#[test]
fn a_transient_containment_refusal_at_recovery_quarantines_as_retry_exhausted() {
    let mut fake = Fake::new();
    fake.restamp = Err(Refusal::ContainmentUnavailable);
    assert_eq!(recover_consent_revocation(&mut fake), Err(QUARANTINED));
    assert_eq!(fake.calls.last(), Some(&quarantined(Cause::RetryExhausted)));
}

#[test]
fn a_failed_restamp_quarantines_and_never_publishes() {
    let mut fake = Fake::new();
    fake.restamp = Err(Refusal::RetryBoundExhausted);
    assert_eq!(recover_consent_revocation(&mut fake), Err(QUARANTINED));
    assert_eq!(
        fake.calls,
        vec![
            Call::CatchUpJournal,
            Call::Verify,
            Call::Restamp,
            quarantined(Cause::RetryExhausted)
        ]
    );
}

#[test]
fn a_redriven_row_that_stays_pending_keeps_the_authority_quarantined() {
    let mut fake = Fake::refusing(Refusal::SigningIdentityUnavailable);
    fake.restamp = Ok(Some(pending(3, 9)));
    assert_eq!(recover_consent_revocation(&mut fake), Err(QUARANTINED));
    assert!(!fake.calls.contains(&Call::Publish));
    assert_eq!(
        fake.calls.last(),
        Some(&quarantined(Cause::PermanentRefusal(
            ConsentPermanentRefusalV1::SigningIdentityUnavailable
        )))
    );
}

#[test]
fn a_missing_grant_on_recovery_is_resolved_and_published() {
    let mut fake = Fake::refusing(Refusal::NoConsent);
    fake.restamp = Ok(Some(pending(3, 9)));
    assert_eq!(
        recover_consent_revocation(&mut fake),
        Ok(Some(Resolution::SessionResolved))
    );
    assert_eq!(fake.calls.last(), Some(&Call::Publish));
}
