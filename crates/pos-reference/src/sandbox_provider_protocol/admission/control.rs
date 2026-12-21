use super::{AdmittedSandboxProvider, SandboxAdmissionError};
use crate::sandbox_provider_protocol::{
    ReconciliationEvidence, ReconciliationEvidenceFields, RequestAuthority, SandboxCancelRecorded,
    SandboxCancelRequest, SandboxCancelResponse, SandboxProviderError, SandboxProviderErrorCode,
    SandboxProviderOperation, SandboxProviderProtocolError, SandboxReconcileRequest,
    SandboxReconcileResponse,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalEvidenceCheck {
    Compared,
    Unverified,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedReconciliation {
    response: SandboxReconcileResponse,
    check: TerminalEvidenceCheck,
}

impl AuthenticatedReconciliation {
    #[must_use]
    pub const fn response(&self) -> &SandboxReconcileResponse {
        &self.response
    }

    #[must_use]
    pub const fn check(&self) -> TerminalEvidenceCheck {
        self.check
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedCancellation {
    response: SandboxCancelResponse,
    check: TerminalEvidenceCheck,
}

impl AuthenticatedCancellation {
    #[must_use]
    pub const fn response(&self) -> &SandboxCancelResponse {
        &self.response
    }

    #[must_use]
    pub const fn check(&self) -> TerminalEvidenceCheck {
        self.check
    }
}

#[cfg(feature = "test-support")]
impl AuthenticatedCancellation {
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
