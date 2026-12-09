//! Selector-side SCQ1 and SRQ1 requests and the authentication of their
//! signed SCY1 and SRY1 answers. The SRY1 rules are ADR-069 R15 §3.5 and N8.
//! The SCY1 comparison with an accepted SPY1 digest is an addition to them.

use super::{AdmittedSandboxProvider, SandboxAdmissionError};
use crate::sandbox_provider_protocol::{
    ReconciliationEvidence, ReconciliationEvidenceFields, RequestAuthority, SandboxCancelRecorded,
    SandboxCancelRequest, SandboxCancelResponse, SandboxProviderError, SandboxProviderErrorCode,
    SandboxProviderOperation, SandboxProviderProtocolError, SandboxReconcileRequest,
    SandboxReconcileResponse,
};

/// How far an answer was checked against the terminal response the caller
/// supplied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalEvidenceCheck {
    /// The caller supplied an accepted terminal response and the answer
    /// agrees with it: for SRY1 the recomputed tuple digest equals the signed
    /// one (R15 §3.5 rule 2), for SCY1 the bound SPY1 digest equals the
    /// supplied one.
    Compared,
    /// The caller supplied no accepted terminal response, so only the key,
    /// signature and identities were checked (R15 §3.5 rule 3).
    Unverified,
}

/// One SRY1 that passed every selector check.
///
/// Only [`AdmittedSandboxProvider::authenticate_reconcile_response`] builds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedReconciliation {
    response: SandboxReconcileResponse,
    check: TerminalEvidenceCheck,
}

impl AuthenticatedReconciliation {
    /// The signed response.
    #[must_use]
    pub const fn response(&self) -> &SandboxReconcileResponse {
        &self.response
    }

    /// How the evidence digest was checked.
    #[must_use]
    pub const fn check(&self) -> TerminalEvidenceCheck {
        self.check
    }
}

/// One SCY1 that passed every selector check.
///
/// Only [`AdmittedSandboxProvider::authenticate_cancel_response`] builds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedCancellation {
    response: SandboxCancelResponse,
    check: TerminalEvidenceCheck,
}

impl AuthenticatedCancellation {
    /// The signed response.
    #[must_use]
    pub const fn response(&self) -> &SandboxCancelResponse {
        &self.response
    }

    /// Whether the bound SPY1 digest was compared with the accepted one.
    #[must_use]
    pub const fn check(&self) -> TerminalEvidenceCheck {
        self.check
    }
}

#[cfg(feature = "test-support")]
impl AuthenticatedCancellation {
    /// A cancellation that no provider answered, for tests of code that reads one.
    #[must_use]
    pub const fn from_response_for_test(
        response: SandboxCancelResponse,
        check: TerminalEvidenceCheck,
    ) -> Self {
        Self { response, check }
    }
}

const fn contradiction() -> SandboxAdmissionError {
    SandboxAdmissionError::Protocol(SandboxProviderProtocolError::InconsistentFields)
}

impl AdmittedSandboxProvider {
    const fn request_authority(&self, request_id: [u8; 16], nonce: [u8; 16]) -> RequestAuthority {
        RequestAuthority {
            request_id,
            apt1_digest: self.policy.policy_digest(),
            policy_epoch: self.policy.policy_epoch(),
            nonce,
        }
    }

    /// Build the SCQ1 that cancels `attempt_id`, bound to its AGR1 digest and
    /// to this provider's active APT1 and epoch.
    ///
    /// # Errors
    /// Rejects a zero request ID, nonce, attempt ID or AGR1 digest.
    pub fn cancel_request(
        &self,
        request_id: [u8; 16],
        nonce: [u8; 16],
        attempt_id: [u8; 16],
        agr1_digest: [u8; 32],
    ) -> Result<(SandboxCancelRequest, Vec<u8>), SandboxProviderProtocolError> {
        SandboxCancelRequest::canonical(
            self.request_authority(request_id, nonce),
            attempt_id,
            agr1_digest,
        )
    }

    /// Build the SRQ1 that reconciles `attempt_id`, bound to its AGR1 digest
    /// and to this provider's active APT1 and epoch.
    ///
    /// # Errors
    /// Rejects a zero request ID, nonce, attempt ID or AGR1 digest.
    pub fn reconcile_request(
        &self,
        request_id: [u8; 16],
        nonce: [u8; 16],
        attempt_id: [u8; 16],
        agr1_digest: [u8; 32],
    ) -> Result<(SandboxReconcileRequest, Vec<u8>), SandboxProviderProtocolError> {
        SandboxReconcileRequest::canonical(
            self.request_authority(request_id, nonce),
            attempt_id,
            agr1_digest,
        )
    }

    /// Authenticate one SCY1 against the SCQ1 it answers.
    ///
    /// The key ID is compared with the admitted manifest first, then the
    /// signature is verified under the admitted runtime key, then the request
    /// identities are checked. When the caller holds the attempt's accepted
    /// terminal SPY1, `accepted_spy1_digest` must equal the digest the SCY1
    /// binds. R15 §3.5 guarantees that equality on the provider side ("also
    /// equals every SCY1 SPY1 digest"); the selector check is an addition,
    /// not a prescribed rule, and refuses with `InconsistentFields` by
    /// analogy with SRY1. The production selector sends SCQ1 only when it
    /// holds no accepted terminal (exhausted recovery, rejected evidence, a
    /// hung-up evaluator) and always passes `None`, and it never reads
    /// `AuthenticatedCancellation::check`. The optional digest is a
    /// test-only surface, kept for the test-support guest client, which
    /// cancels an attempt it has just executed.
    ///
    /// # Errors
    /// Rejects a malformed, foreign-keyed, forged, unbound or contradicting
    /// response.
    pub fn authenticate_cancel_response(
        &self,
        bytes: &[u8],
        request: &SandboxCancelRequest,
        accepted_spy1_digest: Option<[u8; 32]>,
    ) -> Result<AuthenticatedCancellation, SandboxAdmissionError> {
        let response = SandboxCancelResponse::from_canonical_cbor(bytes)?;
        self.require_runtime_key_id(&response.runtime_attestation_key_id)?;
        response.verify_signature(&self.runtime_key)?;
        response.validate_for_request(request)?;
        accepted_spy1_digest
            .map_or(Ok(TerminalEvidenceCheck::Unverified), |accepted| {
                (accepted == response.terminal_spy1_digest)
                    .then_some(TerminalEvidenceCheck::Compared)
                    .ok_or_else(contradiction)
            })
            .map(|check| AuthenticatedCancellation { response, check })
    }

    /// Authenticate one SCA1 against the SCQ1 whose cancellation it
    /// acknowledges.
    ///
    /// The key ID is compared with the admitted manifest first, then the
    /// signature is verified under the admitted runtime key, then the
    /// request, attempt and AGR1 identities are checked.
    ///
    /// # Errors
    /// Rejects a malformed, foreign-keyed, forged or unbound record.
    pub fn authenticate_cancel_recorded(
        &self,
        bytes: &[u8],
        request: &SandboxCancelRequest,
    ) -> Result<SandboxCancelRecorded, SandboxAdmissionError> {
        let recorded = SandboxCancelRecorded::from_canonical_cbor(bytes)?;
        self.require_runtime_key_id(&recorded.runtime_attestation_key_id)?;
        recorded.verify_signature(&self.runtime_key)?;
        recorded.validate_for_request(request)?;
        Ok(recorded)
    }

    /// Authenticate one SRY1 against the SRQ1 it answers (R15 §3.5, N8).
    ///
    /// 1. The key ID is compared with the admitted manifest, then the
    ///    signature is verified under the admitted runtime key, then the
    ///    identities are validated against the request.
    /// 2. With `accepted` terminal digests, the selector recomputes
    ///    `reconciliation-evidence-v1` and requires a byte-equal digest. A
    ///    mismatch is a signed provider contradiction and is refused.
    /// 3. Without them, the digest is accepted on rule 1 alone and reported
    ///    as [`TerminalEvidenceCheck::Unverified`].
    ///
    /// # Errors
    /// Rejects a malformed, foreign-keyed, forged, unbound or contradicting
    /// response, and `accepted` digests that do not name the requested attempt.
    pub fn authenticate_reconcile_response(
        &self,
        bytes: &[u8],
        request: &SandboxReconcileRequest,
        accepted: Option<&ReconciliationEvidenceFields>,
    ) -> Result<AuthenticatedReconciliation, SandboxAdmissionError> {
        let response = SandboxReconcileResponse::from_canonical_cbor(bytes)?;
        self.require_runtime_key_id(&response.runtime_attestation_key_id)?;
        response.verify_signature(&self.runtime_key)?;
        response.validate_for_request(request)?;
        accepted
            .map_or(Ok(TerminalEvidenceCheck::Unverified), |fields| {
                recompute_matches(fields, request, &response)
                    .then_some(TerminalEvidenceCheck::Compared)
                    .ok_or_else(contradiction)
            })
            .map(|check| AuthenticatedReconciliation { response, check })
    }

    /// Authenticate one SPE1 answering a cancel or reconcile request and
    /// return its closed code.
    ///
    /// Every identity the request carries must be bound: the operation, the
    /// request ID, the request self-digest and the attempt ID (R15 §3.3).
    ///
    /// # Errors
    /// Rejects a malformed, foreign-keyed, forged or unbound SPE1.
    pub(crate) fn authenticate_control_error(
        &self,
        bytes: &[u8],
        operation: SandboxProviderOperation,
        request: &RequestAuthority,
        request_digest: [u8; 32],
        attempt_id: [u8; 16],
    ) -> Result<SandboxProviderErrorCode, SandboxAdmissionError> {
        let error = SandboxProviderError::from_canonical_cbor(bytes)?;
        self.require_runtime_key_id(&error.runtime_attestation_key_id)?;
        error.verify_signature(&self.runtime_key)?;
        let bound = u8::try_from(operation.wire_code())
            .is_ok_and(|code| error.operation == Some(code))
            && error.request_id == Some(request.request_id)
            && error.request_digest == Some(request_digest)
            && error.attempt_id == Some(attempt_id);
        bound.then_some(error.code).ok_or_else(contradiction)
    }

    fn require_runtime_key_id(&self, key_id: &str) -> Result<(), SandboxAdmissionError> {
        (key_id == self.manifest.runtime_attestation_key_id)
            .then_some(())
            .ok_or(SandboxAdmissionError::ConformanceMismatch)
    }
}

/// R15 §3.5 rule 2: the tuple names the requested attempt and AGR1, and its
/// digest equals the signed one.
fn recompute_matches(
    fields: &ReconciliationEvidenceFields,
    request: &SandboxReconcileRequest,
    response: &SandboxReconcileResponse,
) -> bool {
    fields.attempt_id == request.attempt_id
        && fields.agr1_digest == request.agr1_digest
        && ReconciliationEvidence::new(fields)
            .is_ok_and(|evidence| evidence.digest() == response.reconciliation_evidence_digest)
}

#[cfg(test)]
mod tests;
