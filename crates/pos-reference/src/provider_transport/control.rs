//! Selector cancel and reconcile over the provider's execute socket
//! (ADR-069 R15 §3.3, §3.5 and N13).
//!
//! One SCQ1 or SRQ1 per connection. The answer is a signed SCY1 or SRY1, or an
//! authenticated SPE1 that is mapped to a closed refusal. An SCQ1 answer may be
//! preceded by one signed SCA1 that acknowledges the recorded cancellation.

use std::time::Duration;

use super::{
    record_magic, Deadline, ProviderControlError, ProviderControlRefusal, ProviderTransport,
    SandboxAdmissionError,
};
use crate::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, AuthenticatedReconciliation,
    ReconciliationEvidenceFields, RequestAuthority, SandboxCancelRequest, SandboxProviderOperation,
    SandboxProviderProtocolError, SandboxReconcileRequest,
};

/// The request identities an SPE1 answer must bind.
struct ControlRequest<'a> {
    operation: SandboxProviderOperation,
    authority: &'a RequestAuthority,
    request_digest: [u8; 32],
    attempt_id: [u8; 16],
    bytes: &'a [u8],
}

impl ProviderTransport {
    /// Send one SCQ1 and authenticate its SCY1.
    ///
    /// `accepted_spy1_digest` is the SPY1 digest the caller accepted, if any. The
    /// production selector passes `None`; the test-support guest client may not.
    ///
    /// # Errors
    /// [`ProviderControlError`] for an unreachable provider, an authenticated
    /// refusal, or an unauthenticated or contradicting answer.
    pub(crate) fn cancel(
        &self,
        admitted: &AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        bytes: &[u8],
        accepted_spy1_digest: Option<[u8; 32]>,
        timeout: Duration,
    ) -> Result<AuthenticatedCancellation, ProviderControlError> {
        self.cancel_observing(
            admitted,
            request,
            (bytes, accepted_spy1_digest),
            timeout,
            (|| {}, || {}),
        )
    }

    /// [`Self::cancel`], calling `sent` once the SCQ1 is written and its write
    /// side closed, before the SCY1 is read, and `recorded` once when the
    /// provider's SCA1 for the request has been authenticated, before the SCY1
    /// is read. `sent` is not called when the request is not written;
    /// `recorded` is not called when the provider sent no SCA1, and a second
    /// SCA1 is refused.
    ///
    /// # Errors
    /// As [`Self::cancel`], and a second or unauthenticated SCA1.
    pub(crate) fn cancel_observing(
        &self,
        admitted: &AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        (bytes, accepted_spy1_digest): (&[u8], Option<[u8; 32]>),
        timeout: Duration,
        (sent, recorded): (impl FnOnce(), impl FnOnce()),
    ) -> Result<AuthenticatedCancellation, ProviderControlError> {
        let control = ControlRequest {
            operation: SandboxProviderOperation::Cancel,
            authority: &request.request,
            request_digest: request.request_digest,
            attempt_id: request.attempt_id,
            bytes,
        };
        let mut recorded = Some(recorded);
        self.control_answer(admitted, &control, timeout, sent, |frame| {
            if !record_magic(frame).is_ok_and(|magic| magic == "SCA1") {
                return Ok(false);
            }
            let acknowledge = recorded.take().ok_or(ProviderControlError::Evidence(
                SandboxAdmissionError::Protocol(SandboxProviderProtocolError::InconsistentFields),
            ))?;
            admitted.authenticate_cancel_recorded(frame, request)?;
            acknowledge();
            Ok(true)
        })
        .and_then(|answer| {
            admitted
                .authenticate_cancel_response(&answer, request, accepted_spy1_digest)
                .map_err(ProviderControlError::from)
        })
    }

    /// Send one SRQ1 and authenticate its SRY1, recomputing the R15 tuple
    /// when `accepted` is given (N8).
    ///
    /// # Errors
    /// [`ProviderControlError`] for an unreachable provider, an authenticated
    /// refusal, or an unauthenticated or contradicting answer.
    pub(crate) fn reconcile(
        &self,
        admitted: &AdmittedSandboxProvider,
        request: &SandboxReconcileRequest,
        bytes: &[u8],
        accepted: Option<&ReconciliationEvidenceFields>,
        timeout: Duration,
    ) -> Result<AuthenticatedReconciliation, ProviderControlError> {
        let control = ControlRequest {
            operation: SandboxProviderOperation::Reconcile,
            authority: &request.request,
            request_digest: request.request_digest,
            attempt_id: request.attempt_id,
            bytes,
        };
        self.control_answer(admitted, &control, timeout, || {}, |_| Ok(false))
            .and_then(|answer| {
                admitted
                    .authenticate_reconcile_response(&answer, request, accepted)
                    .map_err(ProviderControlError::from)
            })
    }

    /// The answer frame, or the refusal an authenticated SPE1 carries. `sent` runs once the
    /// request is written, and `interim` consumes the frames that precede the
    /// answer.
    fn control_answer(
        &self,
        admitted: &AdmittedSandboxProvider,
        control: &ControlRequest<'_>,
        timeout: Duration,
        sent: impl FnOnce(),
        interim: impl FnMut(&[u8]) -> Result<bool, ProviderControlError>,
    ) -> Result<Vec<u8>, ProviderControlError> {
        Deadline::new(timeout)
            .map_err(ProviderControlError::from)
            .and_then(|deadline| {
                self.exchange_on_execute_socket(
                    control.bytes,
                    &deadline,
                    |process| self.require_admitted_process(process),
                    sent,
                    interim,
                )
            })
            .and_then(|(answer, _)| {
                if record_magic(&answer).is_ok_and(|magic| magic == "SPE1") {
                    admitted
                        .authenticate_control_error(
                            &answer,
                            control.operation,
                            control.authority,
                            control.request_digest,
                            control.attempt_id,
                        )
                        .map_err(ProviderControlError::from)
                        .and_then(|code| {
                            Err(ProviderControlError::Refused(
                                ProviderControlRefusal::from_code(code),
                            ))
                        })
                } else {
                    Ok(answer)
                }
            })
    }
}

#[cfg(test)]
mod tests;
