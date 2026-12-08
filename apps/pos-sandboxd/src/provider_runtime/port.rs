//! The execute port an `Open` runtime serves through (ADR-069 R11 §7.3 and
//! Amendment 1 §7.5).
//!
//! Restart reconciliation hands the runtime one [`ExecutePort`]: the
//! lifecycle over the reconciled registry and the staging ledger it shares
//! with source admission, the held staging directory and network capture
//! store of step 7, the provider namespaces, the SPI1 cleanup budget, and the
//! system bus transport with the multi-thread runtime that drives it. Both
//! outlive reconciliation: every admitted attempt runs on them.
//!
//! The port serves every mode: R11 Amendment 1 §7.5 row 9 is gone (#1488,
//! erratum G6). A `Local` attempt establishes its network through the
//! port's [`AttemptNetwork`], the SPI1 attempt range over the netlink
//! namespace control and the host egress, with the admission its issued
//! grant carries (ADR-069 R14 §3.6). Replay is evidence-only with empty plans
//! (#1488 journal 23125, G3): no FD 3 and no bytes reach the adapter.
//!
//! Each admitted attempt's launcher barrier is the production
//! [`ProviderReleaseBarrier`] over the runtime key, the manager's unit
//! identity and the kernel readback, with the attempt's own cancellation in
//! its `AuthorityCheck`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pos_reference::sandbox_provider_protocol::{
    NetworkCaptureStore, SandboxCancelRecorded, SandboxCancelRecordedFields, SandboxCancelRequest,
    SandboxCancelResponse, SandboxCancelResponseFields, SandboxExecutionMode,
    SandboxProviderErrorCode, SandboxReconcileRequest, SandboxReconcileResponse,
    SandboxReconcileResponseFields,
};
use tokio::runtime::Runtime;

use crate::{
    fresh_nonce, sign_verified, AdmittedAttempt, AdmittedRuntimeKey, AttemptLaunch,
    AttemptLifecycle, AttemptLifecycleError, AuthorityCheck, BarrierError, BarrierFactory,
    CancelSignal, CleanupBudget, HostEgress, IssuedGrant, KernelObservedReadback,
    KeyFileRuntimeSigner, ModePlan, NamespacedLocalNetwork, NetlinkNamespaceControl,
    NetlinkUnitNetwork, OwnedAttempt, ProviderNamespaces, ProviderReleaseBarrier, RetainedResponse,
    RootRecheck, RuntimeAttestationSigner, StagingDirectory, StagingLedger, SystemdAttemptSteps,
    SystemdTransientUnitTransport,
};

/// The Local network port of the SPI1 attempt range: each Local attempt
/// establishes its namespace, veth pair and firewall through it.
pub(super) type AttemptNetwork = NamespacedLocalNetwork<NetlinkNamespaceControl, HostEgress>;

/// What an `Open` runtime's execute port holds for the life of the process.
pub(super) struct ExecutePort {
    /// The lifecycle over the reconciled registry.
    pub(super) lifecycle: AttemptLifecycle,
    /// The ledger the lifecycle closes, which charges every source.
    pub(super) ledger: StagingLedger,
    /// The held, private staging directory (R11 §5.3).
    pub(super) staging: StagingDirectory,
    /// The held network capture store (R11 Amendment 1 §5.4).
    pub(super) captures: Arc<NetworkCaptureStore>,
    /// The provider's own namespaces, retained at step 7.
    pub(super) namespaces: ProviderNamespaces,
    /// The Local network port every Local attempt establishes through.
    pub(super) network: Arc<AttemptNetwork>,
    /// The SPI1 terminal cleanup budget.
    pub(super) budget: CleanupBudget,
    /// Execute admission closed after a provider signing fault (R9 §5).
    pub(super) closed: AtomicBool,
    // The bus connection is dropped before the runtime that drives it.
    /// The single system bus transport.
    pub(super) transport: SystemdTransientUnitTransport,
    /// The multi-thread runtime every attempt and wait runs on.
    pub(super) runtime: Runtime,
}

/// The network plan of an admitted attempt: `Replay`'s with no exchanges,
/// and the network plan of every other mode.
///
/// A Replay case has no exchange to resolve: the plans it reconstructs are
/// empty, because a non-empty SPX1 plan list fails the reconstruction
/// equality (R11 Amendment 1 §7.5 row 7).
pub(super) fn mode_plan(grant: &IssuedGrant) -> ModePlan {
    match grant.execution_mode() {
        SandboxExecutionMode::Replay => ModePlan::Replay {
            exchanges: Vec::new(),
        },
        other => network_plan(other, grant),
    }
}

/// `Local`'s admission, which its issued grant carries; `Fork`'s own plan;
/// and `AirGapped`'s for every other case.
///
/// A Local grant without an admission cannot be issued: `signed_grant` binds
/// one for every Local launch policy. Were one ever missing, the `AirGapped`
/// plan here is not the admitted mode, so `prepare` refuses it before any
/// network exists or unit starts (`ExecuteError::ModeMismatch`; the execute
/// test `nothing_starts_when_the_plan_is_not_the_admitted_mode`).
fn network_plan(mode: SandboxExecutionMode, grant: &IssuedGrant) -> ModePlan {
    match (mode, grant.local_network()) {
        (SandboxExecutionMode::Local, Some(admission)) => ModePlan::Local {
            admission: Box::new(admission.clone()),
        },
        (SandboxExecutionMode::Fork, _) => ModePlan::Fork,
        _ => ModePlan::AirGapped,
    }
}

/// The SPE1 code of a cancel or reconcile the lifecycle refused (ADR-069
/// R15 §3.3, N5, N7 and N11): an attempt this runtime does not hold under
/// the named AGR1 is unknown (`15`); one still active, not proved clean or
/// whose response faulted `14`; a request ID recorded with other bytes
/// `16`; a further distinct request ID once the attempt holds four `12`;
/// and a response still pending at the bound, or any other refusal, `11`.
pub(super) const fn control_code(error: &AttemptLifecycleError) -> SandboxProviderErrorCode {
    match error {
        AttemptLifecycleError::UnknownAttempt | AttemptLifecycleError::GrantMismatch => {
            SandboxProviderErrorCode::UnknownAttempt
        }
        AttemptLifecycleError::AttemptActive
        | AttemptLifecycleError::CleanupFailed
        | AttemptLifecycleError::ResponseUnavailable => SandboxProviderErrorCode::CleanupFailed,
        AttemptLifecycleError::RequestConflict => SandboxProviderErrorCode::RequestIdentityConflict,
        AttemptLifecycleError::ControlRequestsExhausted => SandboxProviderErrorCode::AdmissionBusy,
        _ => SandboxProviderErrorCode::SandboxUnavailable,
    }
}

/// Builds each attempt's production launcher barrier.
pub(super) struct RuntimeBarriers {
    signer: Arc<KeyFileRuntimeSigner>,
    transport: SystemdTransientUnitTransport,
    namespaces: ProviderNamespaces,
}

impl BarrierFactory for RuntimeBarriers {
    type Barrier<'r> = ProviderReleaseBarrier<
        Arc<KeyFileRuntimeSigner>,
        SystemdTransientUnitTransport,
        RootRecheck<'r>,
        KernelObservedReadback<NetlinkUnitNetwork>,
    >;
    type Error = BarrierError;

    fn barrier<'r>(
        self,
        attempt: &AdmittedAttempt,
        root: RootRecheck<'r>,
        cancel: CancelSignal,
    ) -> Result<Self::Barrier<'r>, BarrierError> {
        fresh_nonce()
            .map_err(BarrierError::Nonce)
            .and_then(|nonce| {
                ProviderReleaseBarrier::new(
                    attempt,
                    nonce,
                    self.signer,
                    self.transport,
                    AuthorityCheck::new(
                        root,
                        KernelObservedReadback::new(self.namespaces, NetlinkUnitNetwork),
                        cancel,
                    ),
                )
            })
    }
}

/// The bound cancellation, or the refusal it got; a cancellation whose SCA1
/// could not be produced is a provider fault whatever it then found, and
/// nothing is answered.
fn answered<T>(
    unacknowledged: bool,
    bound: Result<T, AttemptLifecycleError>,
) -> Result<T, Option<SandboxProviderErrorCode>> {
    if unacknowledged {
        Err(None)
    } else {
        bound.map_err(|error| Some(control_code(&error)))
    }
}

/// The canonical SCA1 that acknowledges the cancellation `request` made,
/// signed under the admitted key; `None` when it cannot be built or signed.
fn recorded_acknowledgement(
    request: &SandboxCancelRequest,
    (signer, key): (&KeyFileRuntimeSigner, AdmittedRuntimeKey<'_>),
) -> Option<Vec<u8>> {
    SandboxCancelRecorded::self_digested(SandboxCancelRecordedFields {
        request_id: request.request.request_id,
        attempt_id: request.attempt_id,
        agr1_digest: request.agr1_digest,
        runtime_attestation_key_id: signer.runtime_attestation_key_id().to_owned(),
    })
    .ok()
    .and_then(|record| sign_verified(signer, key, record).ok())
    .and_then(|verified| SandboxCancelRecorded::new(verified, key.key()).ok())
    .and_then(|recorded| recorded.to_canonical_cbor().ok())
}

impl ExecutePort {
    /// Whether execute admission is still open on the port.
    pub(super) fn open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    /// Close execute admission for the life of the process.
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Join an exact repeat of `attempt_id` whose SPX1 digests to
    /// `request_digest` (port step J), waiting at most until `until`;
    /// `None` once `until` passed (item P1).
    pub(super) fn join_until(
        &self,
        attempt_id: [u8; 16],
        request_digest: [u8; 32],
        until: Instant,
    ) -> Option<Result<Option<Arc<RetainedResponse>>, AttemptLifecycleError>> {
        self.runtime.block_on(async {
            tokio::time::timeout_at(
                until.into(),
                self.lifecycle.join(attempt_id, request_digest),
            )
            .await
            .ok()
        })
    }

    /// Answer the authenticated SCQ1 `request` (base §4, §10; ADR-069 R15
    /// §3.6 item 2(a)): cancel the attempt, wait for its signed terminal
    /// response, holding no lock, and sign an SCY1 that binds its SPY1
    /// digest: `0` when the attempt was already terminal and `1` when this
    /// request cancelled it. The wait follows the attempt until it ended,
    /// then waits for its response until `until`, or one control `interval`
    /// after the end when it was still active. An exact repeat is answered
    /// from the current state.
    ///
    /// A cancellation that took effect on a live attempt first hands
    /// `acknowledge` the signed SCA1 that says so, before any wait. It is
    /// not called for an attempt that already ended or for a refusal. The
    /// callee bounds the write: the serving path spends at most its response
    /// deadline (one second) writing the SCA1, then the wait begins.
    ///
    /// # Errors
    /// `Some` SPE1 code: the lifecycle's refusal (see [`control_code`]).
    /// `None` when the SCY1 cannot be built or signed under the admitted
    /// key: a provider fault, which emits nothing and closes execute
    /// admission (R9 §5). The response it would have bound stays delivered:
    /// no re-issue replaces it. An SCA1 that cannot be built or signed is
    /// the same fault, whatever the cancellation then finds: nothing is
    /// acknowledged and no SCY1 is built, admission closes, and the
    /// cancellation stays recorded.
    pub(super) fn cancel(
        &self,
        request: &SandboxCancelRequest,
        (until, interval): (Instant, Duration),
        (signer, key): (&KeyFileRuntimeSigner, AdmittedRuntimeKey<'_>),
        acknowledge: impl FnOnce(Vec<u8>),
    ) -> Result<Vec<u8>, Option<SandboxProviderErrorCode>> {
        let unacknowledged = std::cell::Cell::new(false);
        let bound = self.runtime.block_on(self.lifecycle.cancel_and_bind(
            request,
            until.into(),
            interval,
            || {
                if let Some(bytes) = recorded_acknowledgement(request, (signer, key)) {
                    acknowledge(bytes);
                } else {
                    self.close();
                    unacknowledged.set(true);
                }
            },
        ));
        let (result, response) = answered(unacknowledged.get(), bound)?;
        SandboxCancelResponse::self_digested(SandboxCancelResponseFields {
            request_id: request.request.request_id,
            attempt_id: request.attempt_id,
            result,
            terminal_spy1_digest: response.terminal_digests().0,
            runtime_attestation_key_id: signer.runtime_attestation_key_id().to_owned(),
        })
        .ok()
        .and_then(|record| sign_verified(signer, key, record).ok())
        .and_then(|verified| SandboxCancelResponse::new(verified, key.key()).ok())
        .and_then(|response| response.to_canonical_cbor().ok())
        .ok_or_else(|| self.fault())
    }

    /// Answer the authenticated SRQ1 `request` (ADR-069 R15 §3.3): reconcile
    /// the attempt, waiting on a pending response until `until`, holding no
    /// lock, and sign an SRY1 over the digest of its retained
    /// `reconciliation-evidence-v1`. A repeated request for the same AGR1
    /// gets the same digest, and an exact repeat the same bytes.
    ///
    /// # Errors
    /// `Some` SPE1 code: the lifecycle's refusal (see [`control_code`]).
    /// `None` when the SRY1 cannot be built or signed under the admitted
    /// key: a provider fault, which emits nothing and closes execute
    /// admission (R9 §5). The attempt stays reconciled.
    pub(super) fn reconcile(
        &self,
        request: &SandboxReconcileRequest,
        until: Instant,
        (signer, key): (&KeyFileRuntimeSigner, AdmittedRuntimeKey<'_>),
    ) -> Result<Vec<u8>, Option<SandboxProviderErrorCode>> {
        let reconciled = self
            .runtime
            .block_on(self.lifecycle.reconcile_within(request, until.into()))
            .map_err(|error| Some(control_code(&error)))?;
        SandboxReconcileResponse::self_digested(SandboxReconcileResponseFields {
            request_id: request.request.request_id,
            attempt_id: request.attempt_id,
            reconciliation_evidence_digest: reconciled.evidence_digest(),
            runtime_attestation_key_id: signer.runtime_attestation_key_id().to_owned(),
        })
        .ok()
        .and_then(|record| sign_verified(signer, key, record).ok())
        .and_then(|verified| SandboxReconcileResponse::new(verified, key.key()).ok())
        .and_then(|response| response.to_canonical_cbor().ok())
        .ok_or_else(|| self.fault())
    }

    /// A provider fault answering a control request: nothing is emitted and
    /// execute admission closes (R9 §5).
    fn fault(&self) -> Option<SandboxProviderErrorCode> {
        self.close();
        None
    }

    /// Run the owned attempt, whose network is `mode`, to its end and retain
    /// its signed terminal response.
    ///
    /// # Errors
    /// Those of [`AttemptLifecycle::retain_response`]: a response that
    /// cannot be signed is a provider fault, and nothing is emitted.
    pub(super) fn run(
        &self,
        owned: OwnedAttempt<'_>,
        mode: ModePlan,
        signer: &Arc<KeyFileRuntimeSigner>,
        key: AdmittedRuntimeKey<'_>,
    ) -> Result<Arc<RetainedResponse>, AttemptLifecycleError> {
        let steps = SystemdAttemptSteps::new(
            &self.transport,
            &*self.network,
            Arc::clone(&self.captures),
            crate::ACTIVE_EVIDENCE_PROFILE,
        );
        let launch = AttemptLaunch {
            mode,
            barrier: RuntimeBarriers {
                signer: Arc::clone(signer),
                transport: self.transport.clone(),
                namespaces: self.namespaces,
            },
        };
        let ended = self
            .runtime
            .block_on(owned.run(&steps, launch, self.budget));
        self.lifecycle.retain_response(ended, &**signer, key)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_reference::sandbox_provider_protocol::LocalNetworkAdmission;

    use super::*;

    /// The grant of an attempt admitted in `mode`, whose Local admission,
    /// if any, is `admission`.
    fn issued(mode: SandboxExecutionMode, admission: Option<LocalNetworkAdmission>) -> IssuedGrant {
        let grant = IssuedGrant::fixture(
            crate::test_fixtures::GRANT_DIGEST,
            crate::test_fixtures::execution_limits(1_000),
            mode,
        );
        match admission {
            Some(admission) => grant.with_local_network(admission),
            None => grant,
        }
    }

    #[test]
    fn every_mode_has_its_network_plan() {
        let admission = crate::test_fixtures::admission(
            crate::test_fixtures::ATTEMPT,
            crate::test_fixtures::grant_authority(),
            [4, 5, 6],
            Vec::new(),
        );
        assert!(matches!(
            mode_plan(&issued(SandboxExecutionMode::Fork, None)),
            ModePlan::Fork
        ));
        assert!(matches!(
            mode_plan(&issued(SandboxExecutionMode::Replay, None)),
            ModePlan::Replay { exchanges } if exchanges.is_empty()
        ));
        assert!(matches!(
            mode_plan(&issued(SandboxExecutionMode::AirGapped, None)),
            ModePlan::AirGapped
        ));
        // A Local case carries the admission its grant was issued with.
        assert!(matches!(
            mode_plan(&issued(SandboxExecutionMode::Local, Some(admission.clone()))),
            ModePlan::Local { admission: bound } if *bound == admission
        ));
        // A Local grant without one gets a plan that is not its mode, which
        // `prepare` refuses as `ModeMismatch` before anything starts (the
        // execute test `nothing_starts_when_the_plan_is_not_the_admitted_mode`
        // runs that refusal with a Local attempt and this plan).
        assert!(matches!(
            mode_plan(&issued(SandboxExecutionMode::Local, None)),
            ModePlan::AirGapped
        ));
    }

    /// The production barrier factory builds the release barrier over the
    /// runtime key, the manager's unit identity, the kernel readback and
    /// the attempt's own cancellation.
    #[test]
    fn the_runtime_barrier_factory_builds_the_production_barrier(
    ) -> crate::provider_runtime::tests::TestResult {
        let attempt = AdmittedAttempt::for_test(
            crate::test_fixtures::ATTEMPT,
            crate::test_fixtures::authority(),
            SandboxExecutionMode::AirGapped,
        )?;
        let (_tree, port) =
            crate::provider_runtime::tests::test_port(crate::StagingLimits { aggregate_bytes: 1 })?;
        let root = || Ok(crate::test_fixtures::checked_root(&attempt));
        let barriers = RuntimeBarriers {
            signer: Arc::new(KeyFileRuntimeSigner::from_signing_key(
                ed25519_dalek::SigningKey::from_bytes(&[4; 32]),
                "runtime".to_owned(),
            )),
            transport: port.transport.clone(),
            namespaces: port.namespaces,
        };
        let barrier = barriers.barrier(&attempt, &root, crate::AttemptCancel::new().signal())?;
        assert!(barrier.sent_release().is_none());
        Ok(())
    }

    #[test]
    fn an_unacknowledged_cancellation_is_a_fault_whatever_it_found() {
        use SandboxProviderErrorCode as Code;
        assert_eq!(answered(true, Ok(1)), Err(None));
        assert_eq!(
            answered::<u8>(true, Err(AttemptLifecycleError::CleanupFailed)),
            Err(None)
        );
        assert_eq!(answered(false, Ok(1)), Ok(1));
        assert_eq!(
            answered::<u8>(false, Err(AttemptLifecycleError::CleanupFailed)),
            Err(Some(Code::CleanupFailed))
        );
    }

    #[test]
    fn control_refusals_name_their_codes() {
        use SandboxProviderErrorCode as Code;
        for (error, code) in [
            (AttemptLifecycleError::UnknownAttempt, Code::UnknownAttempt),
            (AttemptLifecycleError::GrantMismatch, Code::UnknownAttempt),
            (AttemptLifecycleError::AttemptActive, Code::CleanupFailed),
            (AttemptLifecycleError::CleanupFailed, Code::CleanupFailed),
            (
                AttemptLifecycleError::ResponseUnavailable,
                Code::CleanupFailed,
            ),
            (
                AttemptLifecycleError::RequestConflict,
                Code::RequestIdentityConflict,
            ),
            (
                AttemptLifecycleError::ControlRequestsExhausted,
                Code::AdmissionBusy,
            ),
            (
                AttemptLifecycleError::ResponsePending,
                Code::SandboxUnavailable,
            ),
            (AttemptLifecycleError::Fenced, Code::SandboxUnavailable),
        ] {
            assert_eq!(control_code(&error), code, "{error:?}");
        }
    }
}
