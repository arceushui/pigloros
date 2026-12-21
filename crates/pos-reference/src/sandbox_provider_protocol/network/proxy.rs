use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::ops::ControlFlow;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::net::{recv, RecvFlags};

use super::{
    NetworkCaptureStore, NetworkExchangeFailure, NetworkExchangeReply, NetworkExchangeRequest,
    NetworkExchangeTranscript,
};
use crate::control_framing;
use crate::sandbox_provider_protocol::codec::MAX_DOCUMENT_BYTES;
use crate::sandbox_provider_protocol::{
    LocalNetworkAdmission, NetworkCapability, NetworkExchangePlan, SandboxProviderProtocolError,
};

pub trait NetworkEndpointConnector {
    /// # Errors
    /// Any failure makes the exchange `RemoteUnavailable`.
    fn connect(&mut self, endpoint: SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalNetworkTermination {
    RemoteUnavailable,
    DigestMismatch,
    ProtocolFailure,
    CaptureFailure,
    ChannelFailure,
}

#[derive(Clone, Debug, PartialEq)]
#[must_use]
pub struct LocalNetworkSession {
    transcripts: Vec<NetworkExchangeTranscript>,
    termination: Option<LocalNetworkTermination>,
}

impl LocalNetworkSession {
    #[must_use]
    pub fn transcripts(&self) -> &[NetworkExchangeTranscript] {
        &self.transcripts
    }

    #[must_use]
    pub const fn termination(&self) -> Option<LocalNetworkTermination> {
        self.termination
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn fixture(termination: Option<LocalNetworkTermination>) -> Self {
        Self {
            transcripts: Vec::new(),
            termination,
        }
    }
}

pub trait LocalProxyBinding {
    type Channel: Read + Write + AsFd;

    fn parts(&mut self) -> (&LocalNetworkAdmission, &mut Self::Channel);
}

pub fn serve_proxy(
    binding: &mut impl LocalProxyBinding,
    connector: &mut impl NetworkEndpointConnector,
    store: &NetworkCaptureStore,
) -> LocalNetworkSession {
    let (admission, channel) = binding.parts();
    let limits = admission.limits();
    let mut proxy = Proxy {
        attempt_id: admission.grant().attempt_id,
        deadline: Instant::now() + Duration::from_millis(limits.milliseconds),
        request_budget: limits.request_bytes,
        response_budget: limits.response_bytes,
        transcripts: Vec::new(),
    };
    let served = admission.exchanges().try_for_each(|(plan, endpoint)| {
        match NetworkExchangeRequest::read_next(&mut *channel, plan) {
            // Only one NXQ1 may be outstanding: any byte already waiting
            // behind this request ends the session before forwarding.
            Ok(Some(_)) if request_pending(&*channel) => {
                ControlFlow::Break(Some(LocalNetworkTermination::ProtocolFailure))
            }
            Ok(Some(request)) => {
                proxy.exchange(&request, plan, endpoint, &mut *channel, connector, store)
            }
            Ok(None) => ControlFlow::Break(None),
            Err(_) => ControlFlow::Break(Some(LocalNetworkTermination::ProtocolFailure)),
        }
    });
    let termination = match served {
        ControlFlow::Break(termination) => termination,
        ControlFlow::Continue(()) => {
            (control_framing::read_frame(&mut *channel, MAX_DOCUMENT_BYTES) != Ok(None))
                .then_some(LocalNetworkTermination::ProtocolFailure)
        }
    };
    LocalNetworkSession {
        transcripts: proxy.transcripts,
        termination,
    }
}

struct Proxy {
    attempt_id: [u8; 16],
    deadline: Instant,
    request_budget: u64,
    response_budget: u64,
    transcripts: Vec<NetworkExchangeTranscript>,
}

impl Proxy {
    fn exchange(
        &mut self,
        request: &NetworkExchangeRequest,
        plan: &NetworkExchangePlan,
        endpoint: &NetworkCapability,
        channel: &mut (impl Write + AsFd),
        connector: &mut impl NetworkEndpointConnector,
        store: &NetworkCaptureStore,
    ) -> ControlFlow<Option<LocalNetworkTermination>> {
        match self.forward(request, plan, endpoint, connector) {
            Ok((reply, response_length)) => {
                // A frame sent while this exchange was in flight was a second
                // outstanding NXQ1: nothing is retained or released.
                if request_pending(&*channel) {
                    return ControlFlow::Break(Some(LocalNetworkTermination::ProtocolFailure));
                }
                if store.persist(&reply).is_err() {
                    return ControlFlow::Break(Some(LocalNetworkTermination::CaptureFailure));
                }
                if reply.write_to(channel).is_err() {
                    return ControlFlow::Break(Some(LocalNetworkTermination::ChannelFailure));
                }
                self.request_budget -= plan.request_length;
                self.response_budget -= response_length;
                self.transcripts.extend(reply.transcript().cloned());
                ControlFlow::Continue(())
            }
            Err(failure) => ControlFlow::Break(Some(
                if request.failed(failure).write_to(channel).is_err() {
                    LocalNetworkTermination::ChannelFailure
                } else {
                    match failure {
                        NetworkExchangeFailure::RemoteUnavailable => {
                            LocalNetworkTermination::RemoteUnavailable
                        }
                        NetworkExchangeFailure::DigestMismatch => {
                            LocalNetworkTermination::DigestMismatch
                        }
                    }
                },
            )),
        }
    }

    fn forward(
        &self,
        request: &NetworkExchangeRequest,
        plan: &NetworkExchangePlan,
        endpoint: &NetworkCapability,
        connector: &mut impl NetworkEndpointConnector,
    ) -> Result<(NetworkExchangeReply, u64), NetworkExchangeFailure> {
        if plan.request_length > self.request_budget {
            return Err(NetworkExchangeFailure::RemoteUnavailable);
        }
        let address = endpoint_address(endpoint);
        let limit = plan.response_maximum.min(self.response_budget);
        remaining(self.deadline)
            .and_then(|timeout| connector.connect(address, timeout))
            .and_then(|stream| {
                stream.peer_addr().and_then(|peer| {
                    if peer == address {
                        exchange_bytes(&stream, self.deadline, request.request_bytes(), limit)
                    } else {
                        Err(io::ErrorKind::AddrNotAvailable.into())
                    }
                })
            })
            .map_err(|_| NetworkExchangeFailure::RemoteUnavailable)
            .and_then(|response| {
                let length = response.len() as u64;
                if length > self.response_budget {
                    return Err(NetworkExchangeFailure::RemoteUnavailable);
                }
                request
                    .capture(self.attempt_id, &response)
                    .map(|reply| (reply, length))
                    .map_err(|error| match error {
                        SandboxProviderProtocolError::DigestMismatch => {
                            NetworkExchangeFailure::DigestMismatch
                        }
                        _ => NetworkExchangeFailure::RemoteUnavailable,
                    })
            })
    }
}

fn endpoint_address(endpoint: &NetworkCapability) -> SocketAddr {
    // Authenticated LPS1 admits only exact four- or sixteen-byte addresses.
    let address = &endpoint.address;
    let ip = <[u8; 16]>::try_from(address.as_slice()).map_or_else(
        |_| IpAddr::from([address[0], address[1], address[2], address[3]]),
        IpAddr::from,
    );
    SocketAddr::new(ip, endpoint.destination_port)
}

fn exchange_bytes(
    stream: &TcpStream,
    deadline: Instant,
    request: &[u8],
    limit: u64,
) -> io::Result<Vec<u8>> {
    send(stream, deadline, request)
        .and_then(|()| stream.shutdown(Shutdown::Write))
        .and_then(|()| {
            let mut response = Vec::new();
            DeadlineReader { stream, deadline }
                .take(limit.saturating_add(1))
                .read_to_end(&mut response)
                .map(|_| response)
        })
}

fn send(stream: &TcpStream, deadline: Instant, request: &[u8]) -> io::Result<()> {
    let mut writer = stream;
    let mut sent = 0;
    while sent < request.len() {
        sent += remaining(deadline)
            .and_then(|timeout| stream.set_write_timeout(Some(timeout)))
            .and_then(|()| writer.write(&request[sent..]))?;
    }
    Ok(())
}

struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        remaining(self.deadline)
            .and_then(|timeout| self.stream.set_read_timeout(Some(timeout)))
            .and_then(|()| self.stream.read(buffer))
    }
}

fn request_pending(channel: &impl AsFd) -> bool {
    let mut byte = [0_u8; 1];
    recv(
        channel,
        &mut byte,
        RecvFlags::PEEK.union(RecvFlags::DONTWAIT),
    )
    .map_or_else(|errno| errno != Errno::AGAIN, |(read, _)| read != 0)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|timeout| !timeout.is_zero())
        .ok_or(io::ErrorKind::TimedOut)
        .map_err(io::Error::from)
}
