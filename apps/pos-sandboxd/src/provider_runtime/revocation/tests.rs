//! R11 §8 against the signed test installation staged as root in the
//! isolated container (invariants 20 to 22 and 26, live side).

use std::future::Future;
use std::io::{Cursor, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use pos_reference::provider_admission::test_support::StagedInstallation;
use pos_reference::sandbox_provider_protocol::{
    RevocationAcknowledgement, SandboxRevocationSnapshot, SandboxTrustSnapshot,
};
use pos_reference::selector::installation::authority::{
    AdmittedSelectorProvider, AuthorityResolution,
};

use super::{
    fence_cutoff, AttemptCleanupState, AttemptStateSource, ExchangeObserver, ExchangeOutcome,
    RevocationUpdateResponder, SIGN_AND_WRITE_RESERVE,
};
use crate::provider_runtime::tests::{
    bind_as_provider, cancellation_context, in_isolated_root, install_spi1, revocation_update,
    spi1, test_port, TestResult, RUNTIME_SEED,
};
use crate::provider_runtime::{AdmissionState, LiveAttempts};
use crate::{AdmittedRuntimeKey, KeyFileRuntimeSigner};

/// The exchange bound.
const BOUND: Duration = Duration::from_millis(100);

/// The deadline of an exchange that is expected to be answered, so that a
/// slow runner cannot turn its answer into a refusal.
const EXCHANGE: Duration = Duration::from_secs(1);

/// A view that is always `view`, counting how often it was fenced and taken.
struct Fixed {
    view: Option<Vec<AttemptCleanupState>>,
    fenced: AtomicUsize,
    taken: AtomicUsize,
}

impl Fixed {
    const fn new(view: Option<Vec<AttemptCleanupState>>) -> Self {
        Self {
            view,
            fenced: AtomicUsize::new(0),
            taken: AtomicUsize::new(0),
        }
    }
}

impl AttemptStateSource for &Fixed {
    const SIGN_AND_WRITE_RESERVE: Duration = SIGN_AND_WRITE_RESERVE;

    fn fence(&self) {
        self.fenced.fetch_add(1, Ordering::SeqCst);
    }

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        self.taken.fetch_add(1, Ordering::SeqCst);
        std::future::ready(self.view.clone())
    }
}

/// A view that is never taken: a running attempt.
struct Running;

impl AttemptStateSource for Running {
    const SIGN_AND_WRITE_RESERVE: Duration = SIGN_AND_WRITE_RESERVE;

    fn fence(&self) {}

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        std::future::pending()
    }
}

/// An empty view taken once, then refused, as the live fence is.
struct Once(AtomicBool);

impl AttemptStateSource for Once {
    const SIGN_AND_WRITE_RESERVE: Duration = SIGN_AND_WRITE_RESERVE;

    fn fence(&self) {}

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        std::future::ready((!self.0.swap(true, Ordering::SeqCst)).then(Vec::new))
    }
}

/// An observer that counts acknowledgements: each RCA1 is reported just
/// after it is signed, so the count is the number of signatures.
#[derive(Default)]
struct Counted(AtomicUsize);

impl ExchangeObserver for &Counted {
    fn fencing(&self) {}

    fn acknowledging(&self, _: &SandboxTrustSnapshot, _: &SandboxRevocationSnapshot) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// An empty view whose first fence never completes, and whose later calls
/// complete at once.
#[derive(Default)]
struct PendingFirst {
    fenced: AtomicUsize,
    calls: AtomicUsize,
    completed: AtomicUsize,
}

impl AttemptStateSource for &PendingFirst {
    const SIGN_AND_WRITE_RESERVE: Duration = SIGN_AND_WRITE_RESERVE;

    fn fence(&self) {
        self.fenced.fetch_add(1, Ordering::SeqCst);
    }

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        let source: &PendingFirst = self;
        let first = source.calls.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            if first {
                std::future::pending::<()>().await;
            }
            source.completed.fetch_add(1, Ordering::SeqCst);
            Some(Vec::new())
        }
    }
}

/// An observer with nothing to advance.
struct Quiet;

impl ExchangeObserver for Quiet {
    fn fencing(&self) {}

    fn acknowledging(&self, _: &SandboxTrustSnapshot, _: &SandboxRevocationSnapshot) {}
}

const fn proved(id: u8, cleanup_proved: bool) -> AttemptCleanupState {
    AttemptCleanupState {
        attempt_id: [id; 16],
        cleanup_proved,
    }
}

fn responder<'a, A: AttemptStateSource, O: ExchangeObserver>(
    admitted: &'a AdmittedSelectorProvider,
    signer: &'a KeyFileRuntimeSigner,
    source: A,
    observer: O,
) -> RevocationUpdateResponder<'a, KeyFileRuntimeSigner, A, O> {
    RevocationUpdateResponder::new(
        signer,
        AdmittedRuntimeKey::new("runtime", admitted.provider().runtime_attestation_key()),
        AuthorityResolution::Live {
            retained_revocation_digest: admitted.bootstrap().revocation().snapshot_digest(),
        },
        source,
        observer,
    )
}

/// Write `frames` to `client`, then EOF when `eof`.
fn send(client: &mut UnixStream, frames: &[&[u8]], eof: bool) -> TestResult {
    for frame in frames {
        client.write_all(&u32::try_from(frame.len())?.to_be_bytes())?;
        client.write_all(frame)?;
    }
    if eof {
        client.shutdown(std::net::Shutdown::Write)?;
    }
    Ok(())
}

/// Send `frames`, then EOF when `eof`, and answer them; the outcome and
/// every byte the client read.
fn exchange<A: AttemptStateSource, O: ExchangeObserver>(
    responder: &RevocationUpdateResponder<'_, KeyFileRuntimeSigner, A, O>,
    frames: &[&[u8]],
    eof: bool,
) -> TestResult<(ExchangeOutcome, Vec<u8>)> {
    exchange_within(responder, frames, eof, EXCHANGE)
}

/// [`exchange`] with `budget` from now as the deadline.
fn exchange_within<A: AttemptStateSource, O: ExchangeObserver>(
    responder: &RevocationUpdateResponder<'_, KeyFileRuntimeSigner, A, O>,
    frames: &[&[u8]],
    eof: bool,
    budget: Duration,
) -> TestResult<(ExchangeOutcome, Vec<u8>)> {
    let (mut client, server) = UnixStream::pair()?;
    send(&mut client, frames, eof)?;
    server.set_read_timeout(Some(BOUND))?;
    let outcome = responder.respond(&mut &server, Instant::now() + budget);
    drop(server);
    client.set_read_timeout(Some(BOUND))?;
    let mut read = Vec::new();
    client.read_to_end(&mut read)?;
    Ok((outcome, read))
}

/// The one RCA1 frame of `response`.
fn unframe(response: &[u8]) -> TestResult<&[u8]> {
    let (prefix, record) = response.split_at_checked(4).ok_or("no RCA1")?;
    assert_eq!(
        usize::try_from(u32::from_be_bytes(prefix.try_into()?))?,
        record.len()
    );
    Ok(record)
}

/// Invariants 20 and 22 and R11 §8.4: an acknowledgement, its resend, and
/// zero bytes for every malformed exchange (with no fence taken) and for
/// every exchange after the acknowledgement that is not byte-identical.
fn acknowledges_once_and_resends(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, next) = revocation_update(admitted, &[], 1)?;
    let context = cancellation_context(admitted, &update, vec![[5; 16]], vec![[5; 16]])?;
    let context_bytes = context.to_canonical_cbor()?;
    let source = Fixed::new(Some(vec![proved(5, true)]));
    let responder = responder(admitted, signer, &source, Quiet);
    let (other_update, _) = revocation_update(admitted, &[], 2)?;
    let mut corrupt = context_bytes.clone();
    *corrupt.last_mut().ok_or("empty RCC1")? ^= 1;
    for (frames, eof) in [
        (
            vec![context_bytes.as_slice(), other_update.as_slice()],
            true,
        ),
        (vec![corrupt.as_slice(), update.as_slice()], true),
        (vec![context_bytes.as_slice(), &b"\xff"[..]], true),
        (
            vec![context_bytes.as_slice(), update.as_slice(), &b"extra"[..]],
            true,
        ),
        (vec![context_bytes.as_slice(), update.as_slice()], false),
        (vec![context_bytes.as_slice()], true),
    ] {
        let (outcome, read) = exchange(&responder, &frames, eof)?;
        assert_eq!(outcome, ExchangeOutcome::Refused { fenced: false });
        assert!(read.is_empty());
    }
    assert_eq!(source.taken.load(Ordering::SeqCst), 0);
    let pair = [context_bytes.as_slice(), update.as_slice()];
    let (outcome, read) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Acknowledged);
    let acknowledgement = RevocationAcknowledgement::authenticate_for_context(
        unframe(&read)?,
        "runtime",
        admitted.provider().runtime_attestation_key(),
        &context,
        [70; 16],
        next,
    )?;
    assert_eq!(acknowledgement.cancelled_attempt_ids(), [[5; 16]]);
    // A byte-identical exchange gets the same bytes, without a fence.
    let (outcome, resent) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Resent);
    assert_eq!(resent, read);
    // Another valid exchange gets zero bytes: nothing is signed again.
    let other = cancellation_context(admitted, &other_update, Vec::new(), Vec::new())?;
    let other_bytes = other.to_canonical_cbor()?;
    let (outcome, read) = exchange(
        &responder,
        &[other_bytes.as_slice(), other_update.as_slice()],
        true,
    )?;
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: false });
    assert!(read.is_empty());
    // A pair that differs in only one frame is no resend either.
    for frames in [
        [context_bytes.as_slice(), other_update.as_slice()],
        [other_bytes.as_slice(), update.as_slice()],
    ] {
        let (outcome, read) = exchange(&responder, &frames, true)?;
        assert_eq!(outcome, ExchangeOutcome::Refused { fenced: false });
        assert!(read.is_empty());
    }
    assert_eq!(source.taken.load(Ordering::SeqCst), 1);
    let (outcome, again) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Resent);
    assert_eq!(again, resent);
    Ok(())
}

/// Invariant 21: an unproved, unlisted or running attempt, or a view that
/// cannot be taken, means no RCA1 once the fence was reached.
fn refuses_unclean_views(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, _) = revocation_update(admitted, &[], 3)?;
    let context_bytes =
        cancellation_context(admitted, &update, vec![[5; 16]], Vec::new())?.to_canonical_cbor()?;
    let pair = [context_bytes.as_slice(), update.as_slice()];
    for view in [
        Some(vec![proved(5, false)]),
        Some(vec![proved(6, true)]),
        None,
    ] {
        let source = Fixed::new(view);
        let (outcome, read) = exchange(&responder(admitted, signer, &source, Quiet), &pair, true)?;
        assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
        assert!(read.is_empty());
    }
    // A running attempt is cut at the deadline, not waited for.
    let started = Instant::now();
    let (outcome, read) = exchange_within(
        &responder(admitted, signer, Running, Quiet),
        &pair,
        true,
        BOUND,
    )?;
    assert!(started.elapsed() < BOUND * 10);
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
    assert!(read.is_empty());
    Ok(())
}

/// An RCA1 that was signed but could not be written is retained: the
/// byte-identical resend gets it, with no second view and no second
/// signature. The failed write stands in for one past the deadline.
fn an_unwritten_acknowledgement_is_resent(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, next) = revocation_update(admitted, &[], 4)?;
    let context = cancellation_context(admitted, &update, Vec::new(), Vec::new())?;
    let context_bytes = context.to_canonical_cbor()?;
    let pair = [context_bytes.as_slice(), update.as_slice()];
    let acknowledged = Counted::default();
    let responder = responder(
        admitted,
        signer,
        Once(AtomicBool::new(false)),
        &acknowledged,
    );
    // The client is gone before the answer: the write fails.
    let (mut client, server) = UnixStream::pair()?;
    send(&mut client, &pair, true)?;
    drop(client);
    assert_eq!(
        responder.respond(&mut &server, Instant::now() + EXCHANGE),
        ExchangeOutcome::Refused { fenced: true }
    );
    let (outcome, read) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Resent);
    RevocationAcknowledgement::authenticate_for_context(
        unframe(&read)?,
        "runtime",
        admitted.provider().runtime_attestation_key(),
        &context,
        [70; 16],
        next,
    )?;
    // Another valid exchange after the failed write gets zero bytes.
    let (other_update, _) = revocation_update(admitted, &[], 2)?;
    let other = cancellation_context(admitted, &other_update, Vec::new(), Vec::new())?
        .to_canonical_cbor()?;
    let (outcome, read) = exchange(
        &responder,
        &[other.as_slice(), other_update.as_slice()],
        true,
    )?;
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: false });
    assert!(read.is_empty());
    // Neither the resend nor the refusal signed anything.
    assert_eq!(acknowledged.0.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Invariant 40: an exchange that cannot leave the sign-and-write reserve
/// fences the attempts but does not take the view, so its refusal leaves the
/// snapshot for the retry, which gets a fresh window.
fn a_low_budget_fences_the_lifecycle_without_the_view(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, _) = revocation_update(admitted, &[], 7)?;
    let context_bytes =
        cancellation_context(admitted, &update, Vec::new(), Vec::new())?.to_canonical_cbor()?;
    let pair = [context_bytes.as_slice(), update.as_slice()];
    let source = Fixed::new(Some(Vec::new()));
    let responder = responder(admitted, signer, &source, Quiet);
    let (mut client, server) = UnixStream::pair()?;
    send(&mut client, &pair, true)?;
    server.set_read_timeout(Some(BOUND))?;
    let outcome = responder.respond(&mut &server, Instant::now() + SIGN_AND_WRITE_RESERVE / 2);
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
    assert_eq!(source.fenced.load(Ordering::SeqCst), 1);
    assert_eq!(source.taken.load(Ordering::SeqCst), 0);
    let (outcome, read) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Acknowledged);
    assert!(!read.is_empty());
    assert_eq!(source.fenced.load(Ordering::SeqCst), 2);
    assert_eq!(source.taken.load(Ordering::SeqCst), 1);
    Ok(())
}

/// A source with no reserve, as the recovery peer's, counting the views
/// taken.
struct Unreserved(AtomicUsize);

impl AttemptStateSource for &Unreserved {
    const SIGN_AND_WRITE_RESERVE: Duration = Duration::ZERO;

    fn fence(&self) {}

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Some(Vec::new()))
    }
}

/// A source whose reserve exceeds any exchange, counting the views taken.
struct Hoarding(AtomicUsize);

impl AttemptStateSource for &Hoarding {
    const SIGN_AND_WRITE_RESERVE: Duration = Duration::from_hours(1);

    fn fence(&self) {}

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Some(Vec::new()))
    }
}

/// The reserve is the source's own: on the same budget a source reserving
/// more than the exchange refuses without the view, and one reserving
/// nothing answers; with no reserve only an expired deadline refuses before
/// the view.
fn the_reserve_is_the_sources_own(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, _) = revocation_update(admitted, &[], 9)?;
    let context_bytes =
        cancellation_context(admitted, &update, Vec::new(), Vec::new())?.to_canonical_cbor()?;
    let pair = [context_bytes.as_slice(), update.as_slice()];
    let hoarding = Hoarding(AtomicUsize::new(0));
    let (outcome, read) = exchange(&responder(admitted, signer, &hoarding, Quiet), &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
    assert!(read.is_empty());
    assert_eq!(hoarding.0.load(Ordering::SeqCst), 0);
    let unreserved = Unreserved(AtomicUsize::new(0));
    let (outcome, _) = exchange_within(
        &responder(admitted, signer, &unreserved, Quiet),
        &pair,
        true,
        Duration::ZERO,
    )?;
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
    assert_eq!(unreserved.0.load(Ordering::SeqCst), 0);
    let (outcome, _) = exchange(
        &responder(admitted, signer, &unreserved, Quiet),
        &pair,
        true,
    )?;
    assert_eq!(outcome, ExchangeOutcome::Acknowledged);
    assert_eq!(unreserved.0.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Invariant 40 through the live source: an exchange with no more than the
/// reserve left fences the open lifecycle, closing its grants at once,
/// without taking the snapshot; the next exchange with a full budget takes
/// it. The live lifecycle admits only a verified staged input, which needs
/// the whole staging pipeline, so no attempt runs here: that the fence
/// cancels a running attempt and that the later snapshot waits for it are
/// proved on the lifecycle's own `fence_now` over a fake input. The fence
/// runtime has no seam to fail its build; that path starts after the fence,
/// which runs first on every path through step 4.
fn a_budget_refusal_fences_the_live_lifecycle(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (directory, port) = test_port(crate::StagingLimits {
        aggregate_bytes: 1 << 30,
    })?;
    let open = OnceLock::from(AdmissionState::Open(Box::new(port)));
    let grants = || match open.get() {
        Some(AdmissionState::Open(port)) => port.ledger.reserve_storage(0).is_ok(),
        _ => false,
    };
    assert!(grants());
    let (update, _) = revocation_update(admitted, &[], 10)?;
    let context_bytes =
        cancellation_context(admitted, &update, Vec::new(), Vec::new())?.to_canonical_cbor()?;
    let pair = [context_bytes.as_slice(), update.as_slice()];
    let responder = responder(admitted, signer, LiveAttempts(&open), Quiet);
    let (outcome, read) = exchange_within(&responder, &pair, true, Duration::ZERO)?;
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
    assert!(read.is_empty());
    assert!(!grants());
    let (outcome, read) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Acknowledged);
    assert!(!read.is_empty());
    drop(responder);
    drop(open);
    drop(directory);
    Ok(())
}

/// A fence still pending when the reserve begins is cut, and the retry takes
/// the view.
fn a_pending_fence_is_cut_before_the_reserve(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, _) = revocation_update(admitted, &[], 8)?;
    let context_bytes =
        cancellation_context(admitted, &update, Vec::new(), Vec::new())?.to_canonical_cbor()?;
    let pair = [context_bytes.as_slice(), update.as_slice()];
    let source = PendingFirst::default();
    let responder = responder(admitted, signer, &source, Quiet);
    let (outcome, read) = exchange_within(&responder, &pair, true, BOUND)?;
    assert_eq!(outcome, ExchangeOutcome::Refused { fenced: true });
    assert!(read.is_empty());
    assert_eq!(source.completed.load(Ordering::SeqCst), 0);
    // The cut view still fenced the source first.
    assert_eq!(source.fenced.load(Ordering::SeqCst), 1);
    let (outcome, _) = exchange(&responder, &pair, true)?;
    assert_eq!(outcome, ExchangeOutcome::Acknowledged);
    assert_eq!(source.completed.load(Ordering::SeqCst), 1);
    assert_eq!(source.fenced.load(Ordering::SeqCst), 2);
    Ok(())
}

/// The fence cutoff is the reserve before the deadline, and none unless it
/// is after now.
#[test]
fn the_fence_cutoff_is_the_reserve_before_the_deadline() {
    let tick = Duration::from_nanos(1);
    let now = Instant::now();
    let reserve = SIGN_AND_WRITE_RESERVE;
    assert_eq!(fence_cutoff(now, now, reserve), None);
    assert_eq!(
        fence_cutoff(now + Duration::from_nanos(49_999_999), now, reserve),
        None
    );
    assert_eq!(fence_cutoff(now + reserve, now, reserve), None);
    assert_eq!(
        fence_cutoff(now + reserve + tick, now, reserve),
        Some(now + tick)
    );
    assert_eq!(
        fence_cutoff(now + BOUND, now, reserve),
        Some(now + Duration::from_millis(50))
    );
    // With no reserve the cutoff is the deadline itself.
    assert_eq!(fence_cutoff(now, now, Duration::ZERO), None);
    assert_eq!(
        fence_cutoff(now + tick, now, Duration::ZERO),
        Some(now + tick)
    );
}

/// A 2 MiB frame is within the 16 MiB frame bound (ADR-069 §4): the whole
/// exchange is read to the client's EOF before the frame fails to decode as
/// RCC1, and no fence is taken.
fn reads_a_frame_above_one_mebibyte(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, _) = revocation_update(admitted, &[], 6)?;
    let mut bytes = Vec::new();
    for frame in [vec![0xff; 2 << 20], update] {
        bytes.extend(u32::try_from(frame.len())?.to_be_bytes());
        bytes.extend(frame);
    }
    let length = u64::try_from(bytes.len())?;
    let mut stream = Cursor::new(bytes);
    let source = Fixed::new(Some(Vec::new()));
    assert_eq!(
        responder(admitted, signer, &source, Quiet).respond(&mut stream, Instant::now() + EXCHANGE),
        ExchangeOutcome::Refused { fenced: false }
    );
    assert_eq!(stream.position(), length);
    assert_eq!(source.taken.load(Ordering::SeqCst), 0);
    Ok(())
}

/// The steps an observer saw, and what the client had read by then.
struct Recording<'a> {
    events: &'a Mutex<Vec<&'static str>>,
    client: UnixStream,
}

impl ExchangeObserver for Recording<'_> {
    fn fencing(&self) {
        self.events
            .lock()
            .map(|mut events| events.push("fencing"))
            .ok();
    }

    fn acknowledging(&self, _: &SandboxTrustSnapshot, _: &SandboxRevocationSnapshot) {
        // Nothing is written yet.
        let mut byte = [0; 1];
        let unwritten = self.client.set_nonblocking(true).is_ok()
            && matches!(
                (&self.client).read(&mut byte),
                Err(error) if error.kind() == ErrorKind::WouldBlock
            );
        let event = if unwritten {
            "acknowledging"
        } else {
            "acknowledging after the write"
        };
        self.events.lock().map(|mut events| events.push(event)).ok();
    }
}

/// A view that records when it is taken.
struct Logged<'a>(&'a Mutex<Vec<&'static str>>);

impl AttemptStateSource for Logged<'_> {
    const SIGN_AND_WRITE_RESERVE: Duration = SIGN_AND_WRITE_RESERVE;

    fn fence(&self) {
        self.0.lock().map(|mut events| events.push("fenced")).ok();
    }

    fn attempt_states(&self) -> impl Future<Output = Option<Vec<AttemptCleanupState>>> + Send {
        self.0.lock().map(|mut events| events.push("viewed")).ok();
        std::future::ready(Some(Vec::new()))
    }
}

/// The observer learns of the fence before the view is taken, and of the
/// acknowledgement before its bytes are written.
fn observes_each_step_before_it_happens(
    admitted: &AdmittedSelectorProvider,
    signer: &KeyFileRuntimeSigner,
) -> TestResult {
    let (update, _) = revocation_update(admitted, &[], 5)?;
    let context_bytes =
        cancellation_context(admitted, &update, Vec::new(), Vec::new())?.to_canonical_cbor()?;
    let events = Mutex::new(Vec::new());
    let (mut client, server) = UnixStream::pair()?;
    let observer = Recording {
        events: &events,
        client: client.try_clone()?,
    };
    let responder = responder(admitted, signer, Logged(&events), observer);
    send(
        &mut client,
        &[context_bytes.as_slice(), update.as_slice()],
        true,
    )?;
    assert_eq!(
        responder.respond(&mut &server, Instant::now() + EXCHANGE),
        ExchangeOutcome::Acknowledged
    );
    assert_eq!(
        *events.lock().map_err(|_| "poisoned")?,
        ["fencing", "fenced", "viewed", "acknowledging"]
    );
    Ok(())
}

/// Invariant 26, live side: the lifecycle's fence before and after the
/// runtime is `Open`. Invariant 40: the fence without the view closes
/// admission and leaves the snapshot to the view.
fn the_live_view_is_the_fenced_lifecycle() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let starting = OnceLock::new();
    // Before `Open` there is no lifecycle to fence.
    LiveAttempts(&starting).fence();
    assert_eq!(
        runtime.block_on(LiveAttempts(&starting).attempt_states()),
        Some(Vec::new())
    );
    assert_eq!(
        <LiveAttempts as AttemptStateSource>::SIGN_AND_WRITE_RESERVE,
        SIGN_AND_WRITE_RESERVE
    );
    let (directory, port) = test_port(crate::StagingLimits {
        aggregate_bytes: 1 << 30,
    })?;
    let open = OnceLock::from(AdmissionState::Open(Box::new(port)));
    let grants = || match open.get() {
        Some(AdmissionState::Open(port)) => port.ledger.reserve_storage(0).is_ok(),
        _ => false,
    };
    assert!(grants());
    // The fence without the view closes the ledger's grants at once, and
    // leaves the one snapshot to the view.
    LiveAttempts(&open).fence();
    assert!(!grants());
    assert_eq!(
        runtime.block_on(LiveAttempts(&open).attempt_states()),
        Some(Vec::new())
    );
    // The fence is permanent: no second view.
    assert_eq!(runtime.block_on(LiveAttempts(&open).attempt_states()), None);
    drop(open);
    drop(directory);
    Ok(())
}

#[test]
fn the_responder_acknowledges_only_clean_fenced_updates() -> TestResult {
    if !in_isolated_root(
        "provider_runtime::revocation::tests::the_responder_acknowledges_only_clean_fenced_updates",
    )? {
        return Ok(());
    }
    let staged = StagedInstallation::stage()?;
    install_spi1(&spi1(22)?, &RUNTIME_SEED)?;
    let (admitted, _, signer) = bind_as_provider()??;
    acknowledges_once_and_resends(&admitted, &signer)?;
    refuses_unclean_views(&admitted, &signer)?;
    an_unwritten_acknowledgement_is_resent(&admitted, &signer)?;
    a_low_budget_fences_the_lifecycle_without_the_view(&admitted, &signer)?;
    the_reserve_is_the_sources_own(&admitted, &signer)?;
    a_budget_refusal_fences_the_live_lifecycle(&admitted, &signer)?;
    a_pending_fence_is_cut_before_the_reserve(&admitted, &signer)?;
    reads_a_frame_above_one_mebibyte(&admitted, &signer)?;
    observes_each_step_before_it_happens(&admitted, &signer)?;
    the_live_view_is_the_fenced_lifecycle()?;
    drop(staged);
    Ok(())
}
