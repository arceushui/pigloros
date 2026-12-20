mod assets;
pub mod bind;
mod ledger;
mod serve;

#[cfg(feature = "test-support")]
mod fixture_assets;
#[cfg(feature = "test-support")]
mod fixtures;
#[cfg(feature = "test-support")]
pub use fixtures::FixtureProfile;

#[cfg(all(test, feature = "test-support"))]
mod tests;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{BridgeError, LoopbackPort, ServedSnapshot, UnavailableCode};
use bind::{bind_loopback, check_ipv6_absent, Ipv6Mode, LoopbackBinder};
use ledger::ServedLedger;
use serve::{serve_connection, ServeContext};

pub const MAX_CONCURRENT_CONNECTIONS: usize = 3;

const ACCEPT_POLL: Duration = Duration::from_millis(2);

const UNBOUND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerTimeouts {
    pub first_byte: Duration,
    pub header: Duration,
    pub idle: Duration,
}

const ADR_TIMEOUTS: ListenerTimeouts = ListenerTimeouts {
    first_byte: Duration::from_secs(1),
    header: Duration::from_secs(2),
    idle: Duration::from_secs(30),
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerConfig {
    timeouts: ListenerTimeouts,
    expected_digest: [u8; 32],
    response: &'static assets::Response,
}

impl ListenerConfig {
    #[must_use]
    pub const fn adr() -> Self {
        Self {
            timeouts: ADR_TIMEOUTS,
            expected_digest: assets::OWNER.digest,
            response: &assets::OWNER,
        }
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn new(timeouts: ListenerTimeouts, expected_digest: [u8; 32]) -> Self {
        Self {
            timeouts,
            expected_digest,
            response: &assets::OWNER,
        }
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn fixture(profile: FixtureProfile) -> Self {
        let response = profile.response();
        Self {
            timeouts: ADR_TIMEOUTS,
            expected_digest: response.digest,
            response,
        }
    }

    #[must_use]
    pub const fn timeouts(&self) -> ListenerTimeouts {
        self.timeouts
    }

    #[must_use]
    pub const fn expected_digest(&self) -> &[u8; 32] {
        &self.expected_digest
    }
}

#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerObservation {
    pub accepted: usize,
    pub handling: usize,
    pub reserved: usize,
    pub silent: usize,
    pub silent_eof: usize,
    pub silent_timeout: usize,
    pub silent_error: usize,
    pub complete: usize,
    pub too_large: usize,
}

#[cfg(feature = "test-support")]
#[derive(Debug, Default)]
struct Observations {
    accepted: AtomicUsize,
    handling: AtomicUsize,
    silent: AtomicUsize,
    silent_eof: AtomicUsize,
    silent_timeout: AtomicUsize,
    silent_error: AtomicUsize,
    complete: AtomicUsize,
    too_large: AtomicUsize,
}

#[derive(Debug, Default)]
struct Shared {
    stop: AtomicBool,
    active: AtomicUsize,
    #[cfg(feature = "test-support")]
    observations: Arc<Observations>,
}

impl Shared {
    fn try_acquire(&self) -> bool {
        self.active
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                (active < MAX_CONCURRENT_CONNECTIONS).then_some(active + 1)
            })
            .is_ok()
    }

    fn release(&self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct SlotGuard {
    shared: Arc<Shared>,
    #[cfg(feature = "test-support")]
    accepted: bool,
}

impl SlotGuard {
    fn acquire(shared: &Arc<Shared>) -> Option<Self> {
        shared.try_acquire().then(|| Self {
            shared: Arc::clone(shared),
            #[cfg(feature = "test-support")]
            accepted: false,
        })
    }

    #[cfg(feature = "test-support")]
    fn finish_handling(&self) {
        if self.accepted {
            self.shared
                .observations
                .handling
                .fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        #[cfg(feature = "test-support")]
        self.finish_handling();
        self.shared.release();
    }
}

type Work = Box<dyn FnOnce() + Send>;

fn dispatch(
    stream: TcpStream,
    accepted_at: Instant,
    slot: SlotGuard,
    context: &Arc<ServeContext>,
    spawn: impl FnOnce(Work) -> io::Result<()>,
) {
    let context = Arc::clone(context);
    let work: Work = Box::new(move || {
        let _slot = slot;
        if stream.set_nonblocking(false).is_ok() {
            serve_connection(stream, accepted_at, &context);
        }
    });
    // A failed spawn has already dropped the work, so there is nothing further to do.
    drop(spawn(work));
}

fn spawn_thread(work: Work) -> io::Result<()> {
    thread::Builder::new().spawn(work).map(drop)
}

fn spawn_thread_handle(work: Work) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().spawn(work)
}

fn start_accept_threads(
    sockets: impl IntoIterator<Item = TcpListener>,
    context: &Arc<ServeContext>,
    shared: &Arc<Shared>,
    configure: impl Fn(&TcpListener) -> io::Result<()>,
    spawn: impl Fn(Work) -> io::Result<JoinHandle<()>>,
) -> io::Result<Vec<JoinHandle<()>>> {
    let mut workers = Vec::new();
    for socket in sockets {
        let (worker_context, worker_shared) = (Arc::clone(context), Arc::clone(shared));
        let started = configure(&socket).and_then(|()| {
            spawn(Box::new(move || {
                accept_loop(&socket, &worker_context, &worker_shared, || {
                    thread::sleep(ACCEPT_POLL);
                });
            }))
        });
        match started {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                shared.stop.store(true, Ordering::SeqCst);
                for worker in workers {
                    // A started accept thread only stops; its join result carries nothing.
                    drop(worker.join());
                }
                return Err(error);
            }
        }
    }
    Ok(workers)
}

fn accept_loop(
    listener: &TcpListener,
    context: &Arc<ServeContext>,
    shared: &Arc<Shared>,
    mut pause: impl FnMut(),
) {
    while !shared.stop.load(Ordering::SeqCst) {
        let Some(slot) = SlotGuard::acquire(shared) else {
            pause();
            continue;
        };
        #[cfg(feature = "test-support")]
        let mut slot = slot;
        let accepted = listener.accept();
        if let Ok((stream, _)) = accepted {
            let accepted_at = Instant::now();
            #[cfg(feature = "test-support")]
            {
                slot.accepted = true;
                shared.observations.accepted.fetch_add(1, Ordering::SeqCst);
                shared.observations.handling.fetch_add(1, Ordering::SeqCst);
            }
            dispatch(stream, accepted_at, slot, context, spawn_thread);
        } else {
            drop(slot);
            pause();
        }
    }
}

pub struct LoopbackListener {
    ledger: Arc<ServedLedger>,
    #[cfg(feature = "test-support")]
    received: Arc<std::sync::atomic::AtomicU64>,
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
    v4_addr: SocketAddr,
    v6_addr: Option<SocketAddr>,
    mode: Ipv6Mode,
    binder: Box<dyn LoopbackBinder>,
}

impl LoopbackListener {
    /// # Errors
    ///
    /// Returns `Unavailable(PortUnavailable)` or `Unavailable(LoopbackChanged)` as
    /// `bind_loopback` does.
    pub fn start(
        mut binder: Box<dyn LoopbackBinder>,
        config: ListenerConfig,
    ) -> Result<Self, BridgeError> {
        let sockets = bind_loopback(binder.as_mut())?;
        let v4_addr = sockets.v4.local_addr().unwrap_or(UNBOUND);
        let v6_addr = sockets
            .v6
            .as_ref()
            .and_then(|socket| socket.local_addr().ok());
        let ledger = Arc::new(ServedLedger::default());
        #[cfg(feature = "test-support")]
        let received = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let shared = Arc::new(Shared::default());
        let context = Arc::new(ServeContext {
            ledger: Arc::clone(&ledger),
            timeouts: config.timeouts,
            expected_digest: config.expected_digest,
            response: config.response,
            #[cfg(feature = "test-support")]
            received: Arc::clone(&received),
            #[cfg(feature = "test-support")]
            observations: Arc::clone(&shared.observations),
        });
        let accepting = std::iter::once(sockets.v4).chain(sockets.v6);
        let workers = start_accept_threads(
            accepting,
            &context,
            &shared,
            |socket| socket.set_nonblocking(true),
            spawn_thread_handle,
        )
        .map_err(|_| BridgeError::Unavailable(UnavailableCode::PortUnavailable))?;
        Ok(Self {
            ledger,
            #[cfg(feature = "test-support")]
            received,
            shared,
            workers,
            v4_addr,
            v6_addr,
            mode: sockets.mode,
            binder,
        })
    }

    #[must_use]
    pub const fn v4_addr(&self) -> SocketAddr {
        self.v4_addr
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn received_request_count(&self) -> u64 {
        self.received.load(Ordering::SeqCst)
    }

    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn observation(&self) -> ListenerObservation {
        let o = &self.shared.observations;
        ListenerObservation {
            accepted: o.accepted.load(Ordering::SeqCst),
            handling: o.handling.load(Ordering::SeqCst),
            reserved: self.shared.active.load(Ordering::SeqCst),
            silent: o.silent.load(Ordering::SeqCst),
            silent_eof: o.silent_eof.load(Ordering::SeqCst),
            silent_timeout: o.silent_timeout.load(Ordering::SeqCst),
            silent_error: o.silent_error.load(Ordering::SeqCst),
            complete: o.complete.load(Ordering::SeqCst),
            too_large: o.too_large.load(Ordering::SeqCst),
        }
    }

    #[must_use]
    pub const fn v6_addr(&self) -> Option<SocketAddr> {
        self.v6_addr
    }

    #[must_use]
    pub const fn mode(&self) -> Ipv6Mode {
        self.mode
    }

    #[must_use]
    pub const fn is_running(&self) -> bool {
        !self.workers.is_empty()
    }

    pub fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        for worker in self.workers.drain(..) {
            // An accept thread that panicked has no result to report and nothing left to stop.
            drop(worker.join());
        }
    }
}

impl Drop for LoopbackListener {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl LoopbackPort for LoopbackListener {
    fn begin_navigation(&mut self) {
        self.ledger.reset();
    }

    fn served(&self) -> ServedSnapshot {
        self.ledger.snapshot()
    }

    fn probe_ipv6(&mut self) -> Result<(), BridgeError> {
        match self.mode {
            Ipv6Mode::Dual => Ok(()),
            Ipv6Mode::Absent { startup_error } => {
                check_ipv6_absent(self.binder.as_mut(), startup_error)
            }
        }
    }
}
