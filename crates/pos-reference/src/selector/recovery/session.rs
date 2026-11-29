//! One recovery-peer session starts a peer, performs a bounded control
//! exchange and always attempts cleanup.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::authority::{
    fresh_challenge, require, Consumed, PreviousRuntimeTerminationProof,
    ProviderTerminationAuthority, Unconsumed,
};
use super::host::{exchange_error, ClockedStream, LeafIdentity};
use super::port::{
    RecoveryPeerLaunch, RecoveryPeerObservation, RecoverySlotTarget, VerifiedProviderBinary,
};
use super::{
    PendingRecoveryTarget, RecoveryError, RecoveryOperationId, RecoveryTransactionIdentity,
};
use crate::control_framing;
use crate::sandbox_provider_protocol::AuthenticatedRevocationAcknowledgement;
use crate::selector::runtime_lifecycle::{CgroupPath, ProviderLifecyclePort};

const PEER_START_TO_READINESS_BOUND: Duration = Duration::from_secs(5);
const EXCHANGE_BOUND: Duration = Duration::from_millis(100);
/// The forced cleanup's absolute bound, from the end of the exchange.
const CLEANUP_BOUND: Duration = Duration::from_secs(5);
/// One control frame's bound: an RCA1 is at most 16 MiB, in bytes.
const FRAME_LIMIT: usize = 16_777_216;

/// The selector's proof that the one recovery peer answered and was cleaned.
///
/// The peer of one operation answered with a valid RCA1 and server EOF, and
/// its slot was reconciled, its control group proven absent and its leaf
/// removed.
///
/// Its fields are private:
///
/// ```compile_fail,E0451
/// use pos_reference::selector::recovery::RecoveryPeerTerminationProof;
///
/// let _ = RecoveryPeerTerminationProof {
///     identity: todo!(),
///     operation: todo!(),
///     acknowledgement_digest: [0; 32],
///     acknowledgement: Vec::new(),
/// };
/// ```
///
/// It is not `Clone`:
///
/// ```compile_fail,E0277
/// use pos_reference::selector::recovery::RecoveryPeerTerminationProof;
///
/// fn duplicate<T: Clone>() {}
/// duplicate::<RecoveryPeerTerminationProof>();
/// ```
// Process identity, control-group absence and leaf absence are checked before
// this proof is minted. Only the acknowledgement and operation identity are
// needed afterwards.
#[derive(Debug)]
pub struct RecoveryPeerTerminationProof {
    pub(super) identity: RecoveryTransactionIdentity,
    pub(super) operation: RecoveryOperationId,
    pub(super) acknowledgement_digest: [u8; 32],
    acknowledgement: Vec<u8>,
}

impl RecoveryPeerTerminationProof {
    /// The exact RCA1 bytes the peer sent.
    pub(crate) fn acknowledgement_bytes(&self) -> &[u8] {
        &self.acknowledgement
    }
}

/// The session of one authorized peer start.
///
/// Its fields are private:
///
/// ```compile_fail,E0451
/// use pos_reference::selector::recovery::RecoveryPeerSession;
/// use pos_reference::selector::runtime_lifecycle::ProviderLifecyclePort;
///
/// fn forge<P: ProviderLifecyclePort>() -> RecoveryPeerSession<'static, P> {
///     RecoveryPeerSession {
///         target: todo!(),
///         proof: todo!(),
///         binary: todo!(),
///         guard: todo!(),
///     }
/// }
/// ```
///
/// It is not `Clone`:
///
/// ```compile_fail,E0277
/// use pos_reference::selector::recovery::RecoveryPeerSession;
/// use pos_reference::selector::runtime_lifecycle::ProviderLifecyclePort;
///
/// fn duplicate<T: Clone>() {}
/// fn session<P: ProviderLifecyclePort + 'static>() {
///     duplicate::<RecoveryPeerSession<'static, P>>();
/// }
/// ```
pub struct RecoveryPeerSession<'a, P: ProviderLifecyclePort + ?Sized> {
    pub(super) target: &'a PendingRecoveryTarget,
    pub(super) proof: PreviousRuntimeTerminationProof<Unconsumed>,
    pub(super) binary: VerifiedProviderBinary,
    pub(super) guard: CleanupGuard<'a, P>,
}

/// The two proofs and the authenticated RCA1 of one concluded session.
pub type ConcludedRecovery = (
    PreviousRuntimeTerminationProof<Consumed>,
    AuthenticatedRevocationAcknowledgement,
    RecoveryPeerTerminationProof,
);

/// What the exchange established before cleanup.
struct Exchanged {
    acknowledgement: AuthenticatedRevocationAcknowledgement,
    bytes: Vec<u8>,
}

impl<P: ProviderLifecyclePort + ?Sized> RecoveryPeerSession<'_, P> {
    /// Starts the peer, runs the 100 ms exchange, then always reconciles the
    /// slot under a fresh 5 s cleanup deadline.
    ///
    /// The pair of proofs is minted only after a valid RCA1, server EOF and
    /// a proven-clean cleanup.
    ///
    /// # Errors
    /// Returns a [`RecoveryError`] for any failure of the start, the
    /// selector's checks, the exchange or the cleanup. The SIR1 stays.
    pub fn conclude(mut self) -> Result<ConcludedRecovery, RecoveryError> {
        let target = self.target;
        self.guard.arm();
        let mut started = None;
        let exchanged = self.start_and_exchange(&mut started);
        // Whatever the exchange did, cleanup reconciles the slot under one
        // fresh 5 s deadline.
        let cleaned = self.guard.clean(started.as_ref());
        self.guard.disarm();
        exchanged.and_then(|exchanged| {
            cleaned.map(|()| {
                let acknowledgement_digest = exchanged.acknowledgement.acknowledgement_digest();
                (
                    self.proof.consume(),
                    exchanged.acknowledgement,
                    RecoveryPeerTerminationProof {
                        identity: target.identity.duplicate(),
                        operation: target.operation,
                        acknowledgement_digest,
                        acknowledgement: exchanged.bytes,
                    },
                )
            })
        })
    }

    /// Start the peer, capture its control group, verify its process and leaf,
    /// then exchange the request and acknowledgement.
    fn start_and_exchange(
        &self,
        started: &mut Option<CgroupPath>,
    ) -> Result<Exchanged, RecoveryError> {
        let authority = self.guard.authority;
        let host = authority.host();
        let target = self.target;
        let endpoint = target.endpoint_id();
        fresh_challenge()
            .and_then(|challenge| {
                host.deadline_after(PEER_START_TO_READINESS_BOUND)
                    .map(|deadline| (challenge, deadline))
            })
            .and_then(|(challenge, deadline)| {
                let launch = RecoveryPeerLaunch::new(
                    RecoverySlotTarget::new(challenge, target.recovery_lifecycle_scope_id()),
                    endpoint,
                    &self.binary,
                );
                let observed = authority
                    .port()
                    .start_recovery_peer(&launch, deadline)
                    .map_err(RecoveryError::Lifecycle);
                if let Ok(observed) = &observed {
                    *started = Some(observed.control_group().clone());
                }
                observed.and_then(|observed| {
                    require(
                        observed.challenge() == challenge
                            && observed.recovery_lifecycle_scope_id()
                                == target.recovery_lifecycle_scope_id(),
                        RecoveryError::Observation,
                    )
                    .map(|()| observed)
                })
            })
            .and_then(|observed| self.verify_started(&observed).map(|leaf| (observed, leaf)))
            .and_then(|(observed, leaf)| self.exchange(&observed, leaf))
    }

    /// Verify the started process and return its ready leaf identity.
    fn verify_started(
        &self,
        observed: &RecoveryPeerObservation,
    ) -> Result<LeafIdentity, RecoveryError> {
        let host = self.guard.authority.host();
        host.verify_peer_process(
            observed.main_pid(),
            observed.main_start_time_ticks(),
            observed.control_group(),
            (
                self.binary.digest(),
                self.target.records.provider_binary_length(),
            ),
        )
        .and_then(|()| host.ready_leaf(self.target.endpoint_id()))
    }

    /// Use one connection to send RCC1 and RCU1, then receive one RCA1 and
    /// server EOF before the 100 ms deadline. Check the leaf identity before
    /// and after the exchange, then authenticate the acknowledgement.
    fn exchange(
        &self,
        observed: &RecoveryPeerObservation,
        leaf: LeafIdentity,
    ) -> Result<Exchanged, RecoveryError> {
        let host = self.guard.authority.host();
        let target = self.target;
        let endpoint = target.endpoint_id();
        target
            .records
            .context_bytes()
            .map_err(RecoveryError::Boundary)
            .and_then(|context| {
                host.deadline_after(EXCHANGE_BOUND)
                    .map(|deadline| (context, deadline))
            })
            .and_then(|(context, deadline)| {
                host.connect_peer(endpoint, observed.main_pid())
                    .and_then(|stream| host.require_same_leaf(endpoint, leaf).map(|()| stream))
                    .and_then(|stream| self.converse(&stream, deadline, &context))
            })
            .and_then(|bytes| host.require_same_leaf(endpoint, leaf).map(|()| bytes))
            .and_then(|bytes| {
                target
                    .authenticate_recovery_acknowledgement(&bytes)
                    .map(|acknowledgement| Exchanged {
                        acknowledgement,
                        bytes,
                    })
            })
    }

    /// The framed request, client write EOF, then one RCA1 frame and server
    /// EOF, all by `deadline`.
    fn converse(
        &self,
        stream: &UnixStream,
        deadline: Instant,
        context: &[u8],
    ) -> Result<Vec<u8>, RecoveryError> {
        let mut clocked = self.guard.authority.host().clocked(stream, deadline);
        send_request(
            &mut clocked,
            [context, self.target.records.revocation_update_bytes()],
        )
        .and_then(|()| stream.shutdown(Shutdown::Write).map_err(exchange_error))
        .and_then(|()| receive_acknowledgement(&mut clocked))
    }
}

/// RCC1 then RCU1, one frame each.
fn send_request(clocked: &mut ClockedStream<'_>, frames: [&[u8]; 2]) -> Result<(), RecoveryError> {
    frames.into_iter().try_for_each(|frame| {
        control_framing::write_frame(&mut *clocked, frame, FRAME_LIMIT).map_err(exchange_error)
    })
}

/// One RCA1 frame and server EOF, before the deadline.
fn receive_acknowledgement(clocked: &mut ClockedStream<'_>) -> Result<Vec<u8>, RecoveryError> {
    control_framing::read_frame(&mut *clocked, FRAME_LIMIT)
        .ok()
        .flatten()
        .ok_or(RecoveryError::Exchange)
        .and_then(|bytes| {
            control_framing::require_eof(&mut *clocked)
                .map_err(exchange_error)
                .and_then(|()| require(clocked.within_deadline(), RecoveryError::Exchange))
                .map(|()| bytes)
        })
}

/// Cleanup guard armed immediately before starting the peer. `conclude`
/// attempts normal cleanup and disarms the guard; unwinding before then makes
/// `Drop` attempt cleanup.
pub(super) struct CleanupGuard<'a, P: ProviderLifecyclePort + ?Sized> {
    authority: &'a ProviderTerminationAuthority<P>,
    target: &'a PendingRecoveryTarget,
    armed: bool,
}

impl<'a, P: ProviderLifecyclePort + ?Sized> CleanupGuard<'a, P> {
    pub(super) const fn unarmed(
        authority: &'a ProviderTerminationAuthority<P>,
        target: &'a PendingRecoveryTarget,
    ) -> Self {
        Self {
            authority,
            target,
            armed: false,
        }
    }

    const fn arm(&mut self) {
        self.armed = true;
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }

    /// Under one fresh 5 s deadline, reconcile the slot, prove the peer's
    /// control group absent and remove the exact leaf.
    fn clean(&self, started: Option<&CgroupPath>) -> Result<(), RecoveryError> {
        let host = self.authority.host();
        host.deadline_after(CLEANUP_BOUND).and_then(|deadline| {
            self.authority
                .reconcile_slot(self.target, deadline, started)
                .and_then(|()| host.remove_stale_leaf(self.target.endpoint_id()))
                .and_then(|()| self.authority.require_within(deadline, Duration::ZERO))
        })
    }
}

impl<P: ProviderLifecyclePort + ?Sized> Drop for CleanupGuard<'_, P> {
    fn drop(&mut self) {
        if self.armed {
            // Unwinding: SIR1 stays and the selector stays closed whatever
            // this cleanup reports.
            let _cleanup = self.clean(None);
        }
    }
}
