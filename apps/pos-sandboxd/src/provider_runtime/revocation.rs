//! The provider-side revocation control responder (ADR-069 R11 §8).
//!
//! [`RevocationUpdateResponder`] owns every step of one RCC1/RCU1 → RCA1
//! exchange, in the normative order of R11 §8.3:
//!
//! 1. read RCC1, then RCU1, then the client's EOF, all by the deadline;
//! 2. decode RCC1: canonical, self-digested, attempt sets strictly
//!    increasing, nonzero and at most 256, the required set a subset of the
//!    live set;
//! 3. resolve the installed authority ([`InstalledAuthorityObjects`]) and
//!    authenticate RCU1 under it: the next epoch is exactly the current one
//!    plus one, under the unchanged TRS1. RCC1 must bind the exact RCU1
//!    bytes;
//! 4. fence: fence the [`AttemptStateSource`] without waiting, then await
//!    its view until only the source's sign-and-write reserve is left of the
//!    deadline; with no more than the reserve left, the view is not awaited
//!    and the snapshot stays untaken, but the attempts stay fenced;
//! 5. require every attempt of its view to be in RCC1's live set and to
//!    have proved its cleanup (R11 D8);
//! 6. build RCA1 (`remaining-matching-attempts = 0`), sign it through the
//!    one runtime-attestation signer, verify it, retain it with its RCC1
//!    and RCU1, and write it (R11 Amendment 2).
//!
//! Every other outcome writes no RCA1. Because a signed RCA1 is retained
//! before it is written, a write that fails, for example past the deadline,
//! loses nothing to a client that resends: a byte-identical RCC1 and RCU1
//! get the retained RCA1 bytes, with no new signature and without repeating
//! steps 3 to 5, and every other exchange afterwards gets zero bytes. The
//! recovery peer answers one connection only, so for it the retained RCA1
//! is never resent. The [`ExchangeObserver`] learns of the fence before the
//! source is fenced, and of the acknowledgement before its bytes are
//! written.
//!
//! The responder takes a stream that already passed the UID 0 peer check
//! and knows nothing of endpoints, units or modes. Its only variable input
//! is the [`AttemptStateSource`]: the live runtime's fenced lifecycle, or
//! the recovery peer's read-only registry (#349, R12).

use std::future::Future;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pos_reference::control_framing;
use pos_reference::sandbox_provider_protocol::{
    RecoveryCancellationContext, RevocationAcknowledgement, RevocationAcknowledgementFields,
    RevocationUpdateRequest, SandboxRevocationSnapshot, SandboxTrustSnapshot,
};
use pos_reference::selector::installation::authority::{
    AuthorityResolution, InstalledAuthorityObjects,
};

use crate::{sign_verified, AdmittedRuntimeKey, RuntimeAttestationSigner};

/// The framing bound of every provider record (ADR-069 §4).
const FRAME_LIMIT: usize = 16 * 1024 * 1024;

/// The live runtime's part of the exchange bound kept back for signing and
/// writing the RCA1: signing alone outlasted 6 ms under TCG, and a view taken
/// with less left would spend the one snapshot on an answer that cannot be
/// written.
pub(super) const SIGN_AND_WRITE_RESERVE: Duration = Duration::from_millis(50);

/// Reports one exchange step with the time left to the deadline, and hands
/// `value` back unchanged. Production carries nothing.
macro_rules! traced {
    ($step:expr_2021, $deadline:expr_2021, $value:expr_2021) => {{
        #[cfg(feature = "test-support")]
        {
            trace_step($step, $deadline, $value)
        }
        #[cfg(not(feature = "test-support"))]
        {
            $value
        }
    }};
}

#[cfg(feature = "test-support")]
fn trace_step<T>(step: &str, deadline: Instant, value: Option<T>) -> Option<T> {
    crate::report(&format!(
        "control-exchange timing: {step} ok={} remaining {:?}",
        value.is_some(),
        deadline.saturating_duration_since(Instant::now())
    ));
    value
}

/// One attempt of a fenced view, as the responder reads it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttemptCleanupState {
    /// The `AttemptId`.
    pub attempt_id: [u8; 16],
    /// Whether the attempt ended with its cleanup proved.
    pub cleanup_proved: bool,
}

/// The attempt state an acknowledgement is decided on (R11 §8.1).
pub trait AttemptStateSource {
    /// The part of the exchange bound this source keeps back for signing and
    /// writing the RCA1: the view is awaited only while more than this is
    /// left. A fixed constant per source.
    const SIGN_AND_WRITE_RESERVE: Duration;

    /// Fence admission without waiting for any attempt. It runs at step 4 of
    /// every exchange that reaches it, before the reserve is checked, so no
    /// path through step 4 leaves the attempts unfenced.
    fn fence(&self);

    /// Take the fenced view: wait for every cancelled attempt to end and
    /// yield every attempt, or `None` when the view cannot be taken.
    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send;
}

/// How the responder's owner learns how far an exchange got.
///
/// Each step is reported before it has an effect (R11 §7.1, §8.4). The
/// live runtime advances its control state; the recovery peer has none to
/// advance.
pub trait ExchangeObserver {
    /// Step 4 begins: the attempt state source is about to be fenced, and
    /// then awaited if more than its sign-and-write reserve is left.
    fn fencing(&self);

    /// An RCA1 acknowledging `next` under the unchanged `trust` is signed
    /// and about to be written.
    fn acknowledging(&self, trust: &SandboxTrustSnapshot, next: &SandboxRevocationSnapshot);
}

/// What one exchange did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeOutcome {
    /// A fresh RCA1 was written.
    Acknowledged,
    /// The retained RCA1 was written, whether or not an earlier write of it
    /// failed.
    Resent,
    /// No RCA1 was written whole; `fenced` once the exchange reached step 4,
    /// whether or not the attempt state source was then awaited and whatever
    /// it returned. An RCA1 signed in this exchange is retained for the
    /// resend even when its write failed.
    Refused {
        /// Whether the exchange reached the fence.
        fenced: bool,
    },
}

/// The last signed exchange, retained before its RCA1 is written.
#[derive(Debug)]
struct Acknowledged {
    rcc1: Vec<u8>,
    rcu1: Vec<u8>,
    rca1: Vec<u8>,
}

/// The one RCC1/RCU1 → RCA1 responder of a provider process.
///
/// Exchanges are answered one at a time.
#[derive(Debug)]
pub struct RevocationUpdateResponder<'a, S, A, O> {
    signer: &'a S,
    key: AdmittedRuntimeKey<'a>,
    resolution: AuthorityResolution,
    source: A,
    observer: O,
    acknowledged: Mutex<Option<Arc<Acknowledged>>>,
}

impl<'a, S, A, O> RevocationUpdateResponder<'a, S, A, O>
where
    S: RuntimeAttestationSigner,
    A: AttemptStateSource,
    O: ExchangeObserver,
{
    /// The responder that signs with `signer` under the admitted `key`,
    /// resolves RCU1 authority under `resolution`, reads attempt state from
    /// `source` and reports its steps to `observer`.
    pub const fn new(
        signer: &'a S,
        key: AdmittedRuntimeKey<'a>,
        resolution: AuthorityResolution,
        source: A,
        observer: O,
    ) -> Self {
        Self {
            signer,
            key,
            resolution,
            source,
            observer,
            acknowledged: Mutex::new(None),
        }
    }

    /// The observer the steps are reported to.
    pub const fn observer(&self) -> &O {
        &self.observer
    }

    /// Answer the exchange on `stream`, whose reads and writes end at
    /// `deadline`, as `deadline` also bounds the fence. The caller sends
    /// server write EOF after an RCA1.
    ///
    /// Once an RCA1 was signed, only a byte-identical RCC1 and RCU1 are
    /// answered, with the retained RCA1 (R11 §8.4 as amended by R11
    /// Amendment 2).
    pub fn respond(&self, stream: &mut (impl Read + Write), deadline: Instant) -> ExchangeOutcome {
        let frames = read_exchange(stream);
        let retained = self
            .acknowledged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match (retained, frames) {
            (Some(retained), Some((context_bytes, update_bytes)))
                if context_bytes == retained.rcc1 && update_bytes == retained.rcu1 =>
            {
                write_record(stream, &retained.rca1)
                    .map_or(ExchangeOutcome::Refused { fenced: false }, |()| {
                        ExchangeOutcome::Resent
                    })
            }
            (None, Some((context_bytes, update_bytes))) => {
                self.acknowledge(stream, context_bytes, update_bytes, deadline)
            }
            _ => ExchangeOutcome::Refused { fenced: false },
        }
    }

    /// Steps 2 to 6 for an exchange that is not a resend.
    ///
    /// A signed RCA1 is retained before it is written, because the observer
    /// already counts it acknowledged. If the write fails, for example past
    /// the deadline because signing outlasted the sign-and-write reserve,
    /// the byte-identical resend gets the same bytes (R11 Amendment 2)
    /// instead of a permanent fence with no acknowledgement. Nothing is
    /// signed twice. An exchange that reaches the fence and then refuses
    /// before signing leaves execute admission closed for the life of the
    /// process (R11 D9).
    fn acknowledge(
        &self,
        stream: &mut impl Write,
        context_bytes: Vec<u8>,
        update_bytes: Vec<u8>,
        deadline: Instant,
    ) -> ExchangeOutcome {
        let authenticated = RecoveryCancellationContext::from_canonical_cbor(&context_bytes)
            .ok()
            .zip(InstalledAuthorityObjects::resolve(&update_bytes, self.resolution).ok())
            .and_then(|(context, authority)| {
                RevocationUpdateRequest::authenticate(
                    &update_bytes,
                    authority.trust(),
                    authority.previous_revocation(),
                )
                .ok()
                .filter(|request| context.binds(request))
                .map(|request| (context, authority, request))
            });
        let Some((context, authority, request)) = authenticated else {
            return ExchangeOutcome::Refused { fenced: false };
        };
        self.observer.fencing();
        self.source.fence();
        let view = traced!("fenced_view", deadline, self.fenced_view(deadline));
        traced!(
            "view_filter",
            deadline,
            view.filter(|view| {
                view.iter().all(|attempt| {
                    attempt.cleanup_proved
                        && context
                            .previous_live_attempt_ids
                            .contains(&attempt.attempt_id)
                })
            })
        )
        .and_then(|_| {
            traced!(
                "sign",
                deadline,
                self.sign(RevocationAcknowledgementFields {
                    request_id: request.request_id,
                    revocation_digest: request.next_revocation.snapshot_digest(),
                    sir1_digest: context.sir1_digest,
                    previous_provider_binding_digest: context.previous_provider_binding_digest,
                    cancelled_attempt_ids: context.required_cancelled_attempt_ids.clone(),
                    runtime_attestation_key_id: self.signer.runtime_attestation_key_id().to_owned(),
                })
            )
        })
        .and_then(|acknowledgement_bytes| {
            self.observer
                .acknowledging(authority.trust(), &request.next_revocation);
            let retained = Arc::new(Acknowledged {
                rcc1: context_bytes,
                rcu1: update_bytes,
                rca1: acknowledgement_bytes,
            });
            *self
                .acknowledged
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&retained));
            traced!("write", deadline, write_record(stream, &retained.rca1).ok())
        })
        .map_or(ExchangeOutcome::Refused { fenced: true }, |()| {
            ExchangeOutcome::Acknowledged
        })
    }

    /// Step 4, after the source was fenced: its view, if it is taken before
    /// only the source's sign-and-write reserve is left of the exchange. A
    /// view not taken in time is dropped part-way and the snapshot stays
    /// untaken, so a later exchange may take it; the attempts stay fenced
    /// either way. The cutoff is read once the fence runtime is built and
    /// anchored to `deadline`, so the build cannot delay it; only a stall
    /// between that read and the first poll of the source can. The timeout's
    /// timer is created inside the runtime: the serving thread has no runtime
    /// of its own to register it with.
    fn fenced_view(&self, deadline: Instant) -> Option<Vec<AttemptCleanupState>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .ok();
        runtime.and_then(|runtime| self.view_before_cutoff(&runtime, deadline))
    }

    fn view_before_cutoff(
        &self,
        runtime: &tokio::runtime::Runtime,
        deadline: Instant,
    ) -> Option<Vec<AttemptCleanupState>> {
        let cutoff = fence_cutoff(deadline, Instant::now(), A::SIGN_AND_WRITE_RESERVE)?;
        let timed = runtime.block_on(async {
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(cutoff),
                self.source.attempt_states(),
            )
            .await
        });
        traced!("fenced_view_timeout", deadline, timed.ok()).flatten()
    }

    /// The canonical bytes of the signed, verified RCA1 of `fields`.
    fn sign(&self, fields: RevocationAcknowledgementFields) -> Option<Vec<u8>> {
        RevocationAcknowledgement::self_digested(fields)
            .ok()
            .and_then(|record| sign_verified(self.signer, self.key, record).ok())
            .and_then(|verified| RevocationAcknowledgement::new(verified, self.key.key()).ok())
            .and_then(|acknowledgement| acknowledgement.to_canonical_cbor().ok())
    }
}

/// The instant the view must be taken by: `reserve` before `deadline`, and
/// nothing unless that is still after `now`.
fn fence_cutoff(deadline: Instant, now: Instant, reserve: Duration) -> Option<Instant> {
    deadline.checked_sub(reserve).filter(|cutoff| *cutoff > now)
}

/// RCC1, RCU1 and the client's EOF, or `None` for any other stream.
fn read_exchange(stream: &mut impl Read) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut frame = || control_framing::read_frame(stream, FRAME_LIMIT).ok();
    frame()
        .flatten()
        .zip(frame().flatten())
        .filter(|_| matches!(frame(), Some(None)))
}

fn write_record(stream: &mut impl Write, bytes: &[u8]) -> Result<(), ()> {
    control_framing::write_frame(stream, bytes, FRAME_LIMIT).map_err(drop)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
