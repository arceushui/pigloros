use std::borrow::Cow;

use pos_core::{
    local_erasure_receipt_body_reference_v1, ErasureAcknowledgementOutcomeV1,
    ErasureAcknowledgementProvenanceV1, ErasureAttemptQuotaReservationV1, ErasureErrorV1,
    ErasureLifecycleV1, ErasureReceiptInputV1, ErasureReceiptV1, ErasureReferenceV1,
    ErasureRequestV1, ErasureRetryAdmissionV1, ErasureVerifiedStateV1, LocalErasureBundleV1,
    LocalErasureOwnerResultV1, LocalErasureSignaturePurposeV1, LocalErasureSignatureV1,
    LOCAL_ERASURE_ATTEMPT_WINDOW_V1,
};

use super::authority::LocalErasureAuthorityV1;
use super::freeze::{verified_signature, LOCAL_FREEZE_POSITION};
use super::LOCAL_ERASURE_QUOTA_ATTEMPTS_V1;
use crate::ErasureAuthorityReadViewV1;

const fn is_pre_terminal(lifecycle: ErasureLifecycleV1) -> bool {
    matches!(
        lifecycle,
        ErasureLifecycleV1::Submitted
            | ErasureLifecycleV1::Authorized
            | ErasureLifecycleV1::AccessFrozen
            | ErasureLifecycleV1::DestructionDispatched
            | ErasureLifecycleV1::AwaitingAcknowledgements
    )
}

const FIRST_ATTEMPT_POSITION: u64 = LOCAL_FREEZE_POSITION + 1;

const fn within_quota(ordinal: u64) -> bool {
    ordinal < LOCAL_ERASURE_QUOTA_ATTEMPTS_V1
}

fn issue_position(attempt: &ErasureRetryAdmissionV1, lifecycle: ErasureLifecycleV1) -> Option<u64> {
    if lifecycle == ErasureLifecycleV1::Complete {
        u64::try_from(attempt.unresolved_obligations().len())
            .ok()
            .and_then(|executed| attempt.admitted_position().checked_add(executed))
    } else {
        Some(attempt.deadline_position())
    }
}

fn issues_at(
    attempt: &ErasureRetryAdmissionV1,
    lifecycle: ErasureLifecycleV1,
    position: u64,
) -> Result<(), ErasureErrorV1> {
    (issue_position(attempt, lifecycle) == Some(position))
        .then_some(())
        .ok_or(ErasureErrorV1::PolicyConflict)
}

const fn outcome_of(result: &LocalErasureOwnerResultV1) -> ErasureAcknowledgementOutcomeV1 {
    if result.error.is_none() {
        ErasureAcknowledgementOutcomeV1::Acknowledged
    } else {
        ErasureAcknowledgementOutcomeV1::Negative
    }
}

fn binds_acknowledgement(
    result: &LocalErasureOwnerResultV1,
    acknowledgement: &ErasureAcknowledgementProvenanceV1,
) -> bool {
    result.request == acknowledgement.request()
        && result.attempt == acknowledgement.attempt()
        && result.obligation == acknowledgement.obligation()
        && result.command == acknowledgement.command()
        && result.owner_ref == acknowledgement.owner()
        && outcome_of(result) == acknowledgement.outcome()
}

impl LocalErasureAuthorityV1 {
    fn revoked(&self, bundle: &LocalErasureBundleV1) -> bool {
        self.revoked_key_ids
            .iter()
            .any(|key_id| *key_id == bundle.issued_by || *key_id == bundle.signer_key_id)
    }

    fn live_bundle(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        trust: ErasureReferenceV1,
    ) -> Option<Cow<'_, LocalErasureBundleV1>> {
        self.pinned_bundle(view, trust)
            .filter(|bundle| !self.revoked(bundle))
    }

    fn pins_revoked(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        trust: Option<ErasureReferenceV1>,
    ) -> bool {
        trust
            .and_then(|trust| self.pinned_bundle(view, trust))
            .is_some_and(|bundle| self.revoked(&bundle))
    }

    pub(super) fn subject_held_by(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        state: &ErasureVerifiedStateV1,
    ) -> bool {
        let lifecycle = state.lifecycle();
        let request = state.request().reference();
        let pre_terminal = is_pre_terminal(lifecycle);
        !matches!(
            lifecycle,
            ErasureLifecycleV1::Complete | ErasureLifecycleV1::Rejected
        ) && view.active_attempt(request).map_or(true, |active| {
            active.map_or_else(
                || {
                    pre_terminal
                        && !self.pins_revoked(view, view.frozen_trust(request).ok().flatten())
                },
                |attempt| !self.pins_revoked(view, Some(attempt.trust())),
            )
        })
    }

    fn subject_held_elsewhere(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
    ) -> bool {
        view.verified_requests()
            .into_iter()
            .filter(|state| {
                state.request().subject() == erq1.subject()
                    && state.request().reference() != erq1.reference()
            })
            .any(|state| self.subject_held_by(view, state))
    }

    fn attempt_positions(
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Option<(u64, u64)> {
        admission.source_receipt().map_or_else(
            || Some((FIRST_ATTEMPT_POSITION, erq1.horizon_position())),
            |source| {
                view.retained_object(source)
                    .and_then(|bytes| ErasureReceiptV1::from_canonical_cbor(&bytes).ok())
                    .and_then(|receipt| receipt.issue_position().checked_add(1))
                    .and_then(|admitted| {
                        admitted
                            .checked_add(LOCAL_ERASURE_ATTEMPT_WINDOW_V1)
                            .map(|deadline| (admitted, deadline))
                    })
            },
        )
    }

    fn binds_attempt(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> bool {
        Self::derives_attempt(view, erq1, admission)
            && view
                .retained_object(admission.trust())
                .and_then(|bytes| LocalErasureBundleV1::from_canonical_cbor(&bytes).ok())
                .is_some_and(|bundle| bundle == self.bundle)
            && view.frozen_trust(erq1.reference()) == Ok(Some(admission.trust()))
    }

    fn derives_attempt(
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> bool {
        within_quota(admission.attempt_ordinal())
            && admission.authorization_provenance() == erq1.authorization()
            && admission.policy() == erq1.policy()
            && Self::attempt_positions(view, erq1, admission)
                == Some((admission.admitted_position(), admission.deadline_position()))
    }

    pub(super) fn attempt_verified(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        erq1: &ErasureRequestV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<(), ErasureErrorV1> {
        (Self::derives_attempt(view, erq1, admission)
            && self.pinned_bundle(view, admission.trust()).is_some())
        .then_some(())
        .ok_or(ErasureErrorV1::PolicyConflict)
    }

    pub(super) fn attempt_admitted(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        admission: &ErasureRetryAdmissionV1,
    ) -> Result<ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
        view.verified_request(admission.request())
            .map(|state| state.request().clone())
            .ok_or(ErasureErrorV1::PolicyConflict)
            .and_then(|erq1| {
                self.verified_authorization(view, &erq1, false)
                    .map(|_| erq1)
            })
            .and_then(|erq1| {
                (self.binds_attempt(view, &erq1, admission)
                    && !self.subject_held_elsewhere(view, &erq1))
                .then_some(ErasureAttemptQuotaReservationV1::new(
                    admission.reference(),
                    admission.reference(),
                ))
                .ok_or(ErasureErrorV1::PolicyConflict)
            })
    }

    fn owner_result(
        view: &dyn ErasureAuthorityReadViewV1,
        bundle: &LocalErasureBundleV1,
        evidence: &[u8],
    ) -> Option<LocalErasureOwnerResultV1> {
        LocalErasureSignatureV1::from_canonical_cbor(evidence)
            .ok()
            .map(|signature| signature.signed_digest)
            .filter(|digest| {
                verified_signature(
                    bundle,
                    LocalErasureSignaturePurposeV1::OwnerResult,
                    *digest,
                    evidence,
                )
            })
            .and_then(|digest| view.retained_object(digest))
            .and_then(|bytes| LocalErasureOwnerResultV1::from_canonical_cbor(&bytes).ok())
    }

    pub(super) fn acknowledgement_admitted(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.live_bundle(view, acknowledgement.trust())
            .ok_or(ErasureErrorV1::TrustSnapshotInvalid)
            .and_then(|bundle| Self::acknowledgement_signed(view, &bundle, acknowledgement))
    }

    pub(super) fn acknowledgement_verified(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        self.pinned_bundle(view, acknowledgement.trust())
            .ok_or(ErasureErrorV1::TrustSnapshotInvalid)
            .and_then(|bundle| Self::acknowledgement_signed(view, &bundle, acknowledgement))
    }

    fn acknowledgement_signed(
        view: &dyn ErasureAuthorityReadViewV1,
        bundle: &LocalErasureBundleV1,
        acknowledgement: &ErasureAcknowledgementProvenanceV1,
    ) -> Result<(), ErasureErrorV1> {
        view.retained_object(acknowledgement.evidence())
            .filter(|_| {
                bundle
                    .owners
                    .iter()
                    .any(|row| row.owner_ref == acknowledgement.owner())
            })
            .and_then(|evidence| Self::owner_result(view, bundle, &evidence))
            .filter(|result| binds_acknowledgement(result, acknowledgement))
            .map(drop)
            .ok_or(ErasureErrorV1::Unauthorized)
    }

    pub(super) fn receipt_admitted(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        input: &ErasureReceiptInputV1,
    ) -> Result<(), ErasureErrorV1> {
        view.active_attempt(input.request)
            .ok()
            .flatten()
            .ok_or(ErasureErrorV1::ProvenanceMissing)
            .and_then(|attempt| {
                self.live_bundle(view, attempt.trust())
                    .ok_or(ErasureErrorV1::TrustSnapshotInvalid)
                    .and_then(|bundle| {
                        issues_at(&attempt, input.lifecycle, input.issue_position).map(|()| bundle)
                    })
            })
            .and_then(|bundle| {
                ErasureReceiptV1::new(input.clone())
                    .and_then(|receipt| Self::receipt_signed(view, &bundle, &receipt))
            })
    }

    pub(super) fn receipt_verified(
        &self,
        view: &dyn ErasureAuthorityReadViewV1,
        attempt: &ErasureRetryAdmissionV1,
        receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        self.pinned_bundle(view, attempt.trust())
            .ok_or(ErasureErrorV1::TrustSnapshotInvalid)
            .and_then(|bundle| {
                issues_at(attempt, receipt.lifecycle(), receipt.issue_position())
                    .and_then(|()| Self::receipt_signed(view, &bundle, receipt))
            })
    }

    fn receipt_signed(
        view: &dyn ErasureAuthorityReadViewV1,
        bundle: &LocalErasureBundleV1,
        receipt: &ErasureReceiptV1,
    ) -> Result<(), ErasureErrorV1> {
        local_erasure_receipt_body_reference_v1(receipt).and_then(|body| {
            view.retained_object(receipt.signature())
                .filter(|evidence| {
                    verified_signature(
                        bundle,
                        LocalErasureSignaturePurposeV1::ReceiptBody,
                        body,
                        evidence,
                    )
                })
                .map(drop)
                .ok_or(ErasureErrorV1::Unauthorized)
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn the_attempt_quota_admits_exactly_its_64_ordinals() {
        assert!(within_quota(0));
        assert!(within_quota(LOCAL_ERASURE_QUOTA_ATTEMPTS_V1 - 1));
        assert!(!within_quota(LOCAL_ERASURE_QUOTA_ATTEMPTS_V1));
        assert_eq!(LOCAL_ERASURE_QUOTA_ATTEMPTS_V1, 64);
    }
}
