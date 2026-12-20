use std::thread;
use std::time::{Duration, Instant};

use super::recovery_pending::report_diagnostic;
use super::{DiagnosticSink, ProviderExecutor};
use crate::provider_transport::ProviderControlError;
use crate::sandbox_provider_protocol::{
    AdmittedSandboxProvider, ReconciliationEvidenceFields, SandboxAdmissionError,
    SandboxProviderOperation, SandboxProviderProtocolError, TerminalEvidenceCheck,
};
use crate::selector::SelectorBoundaryError;

const MAX_DISTINCT_REQUESTS: u8 = 4;
const PENDING_WAIT_LIMIT_ID: u8 = 16;
const CONTROL_MARGIN: Duration = Duration::from_secs(5);
const CLEANUP_CEILING: Duration = Duration::from_secs(5);
const RETRY_PAUSE: Duration = Duration::from_millis(100);
const REQUEST_ID_DOMAIN: &[u8] = b"PiglorOS.SelectorControlRequestId.v1\0";
const NONCE_DOMAIN: &[u8] = b"PiglorOS.SelectorControlNonce.v1\0";

fn derive(
    domain: &[u8],
    attempt_id: [u8; 16],
    operation: SandboxProviderOperation,
    index: u8,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&attempt_id);
    hasher.update(&operation.wire_code().to_be_bytes());
    hasher.update(&[index]);
    let digest = hasher.finalize();
    // The first 16 bytes of the hash; no literal initialises the identity.
    std::array::from_fn(|position| digest.as_bytes()[position])
}

fn control_interval(admitted: &AdmittedSandboxProvider) -> Duration {
    Duration::from_millis(admitted.broker_hard_caps()[usize::from(PENDING_WAIT_LIMIT_ID)].value)
}

pub(super) fn control_budget(admitted: &AdmittedSandboxProvider) -> Duration {
    control_interval(admitted).saturating_add(CONTROL_MARGIN)
}

pub(super) fn run_bound(admitted: &AdmittedSandboxProvider, watchdog: Duration) -> Duration {
    watchdog.saturating_add(control_interval(admitted))
}

pub(super) struct AttemptControl<'a, T: ProviderExecutor> {
    pub(super) transport: &'a T,
    pub(super) admitted: &'a AdmittedSandboxProvider,
    pub(super) attempt_id: [u8; 16],
    pub(super) agr1_digest: [u8; 32],
    pub(super) timeout: Duration,
    pub(super) active_wait: Duration,
    pub(super) diagnostics: &'a DiagnosticSink,
}

impl<T: ProviderExecutor> AttemptControl<'_, T> {
    fn identities(&self, operation: SandboxProviderOperation, index: u8) -> ([u8; 16], [u8; 16]) {
        (
            derive(REQUEST_ID_DOMAIN, self.attempt_id, operation, index),
            derive(NONCE_DOMAIN, self.attempt_id, operation, index),
        )
    }

    pub(super) fn reconcile(&self, accepted: Option<&ReconciliationEvidenceFields>) {
        let result = retrying(self.timeout, thread::sleep, |index, left| {
            let (request_id, nonce) = self.identities(SandboxProviderOperation::Reconcile, index);
            self.admitted
                .reconcile_request(request_id, nonce, self.attempt_id, self.agr1_digest)
                .map_err(protocol_failure)
                .and_then(|(request, bytes)| {
                    self.transport
                        .reconcile(self.admitted, &request, &bytes, accepted, left)
                })
        });
        match result {
            Ok(verified) if verified.check() == TerminalEvidenceCheck::Unverified => {
                self.report(
                    "provider reconcile digest is unverified",
                    &"no accepted terminal",
                );
            }
            Ok(_) => {}
            Err(error) => self.report("provider reconcile failed", &error),
        }
    }

    pub(super) fn settle_exhausted(&self) {
        self.cancel();
        self.reconcile(None);
    }

    const fn cancel_budget(&self) -> Duration {
        self.timeout
            .saturating_add(self.active_wait)
            .saturating_add(CLEANUP_CEILING)
    }

    pub(super) fn cancel(&self) {
        let result = retrying(self.cancel_budget(), thread::sleep, |index, left| {
            let (request_id, nonce) = self.identities(SandboxProviderOperation::Cancel, index);
            self.admitted
                .cancel_request(request_id, nonce, self.attempt_id, self.agr1_digest)
                .map_err(protocol_failure)
                .and_then(|(request, bytes)| {
                    self.transport
                        .cancel(self.admitted, &request, &bytes, None, left)
                })
        });
        if let Err(error) = result {
            self.report("provider cancel failed", &error);
        }
    }

    fn report(&self, what: &str, error: &impl std::fmt::Display) {
        report_diagnostic(self.diagnostics, what, error);
    }
}

fn protocol_failure(error: SandboxProviderProtocolError) -> ProviderControlError {
    ProviderControlError::from(SandboxAdmissionError::from(error))
}

fn remaining(budget: Duration, elapsed: Duration) -> Option<Duration> {
    budget.checked_sub(elapsed).filter(|left| !left.is_zero())
}

const fn is_transient(error: SelectorBoundaryError) -> bool {
    matches!(
        error,
        SelectorBoundaryError::SelectorUnavailable | SelectorBoundaryError::Io
    )
}

fn retrying<R>(
    budget: Duration,
    pause: impl Fn(Duration),
    mut attempt: impl FnMut(u8, Duration) -> Result<R, ProviderControlError>,
) -> Result<R, ProviderControlError> {
    let started = Instant::now();
    let mut index = 0;
    let mut repeated = false;
    loop {
        let Some(left) = remaining(budget, started.elapsed()) else {
            return Err(ProviderControlError::Boundary(
                SelectorBoundaryError::SelectorUnavailable,
            ));
        };
        match attempt(index, left) {
            Err(ProviderControlError::Boundary(error)) if !repeated && is_transient(error) => {
                repeated = true;
            }
            Err(ProviderControlError::Refused(refusal))
                if refusal.is_retryable() && index + 1 < MAX_DISTINCT_REQUESTS =>
            {
                index += 1;
                // Bounded by what remains of the one overall budget.
                pause(RETRY_PAUSE.min(budget.saturating_sub(started.elapsed())));
            }
            outcome => return outcome,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
