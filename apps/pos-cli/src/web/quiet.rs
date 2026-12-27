//! Connections that end once nothing has moved on them for a while, so a stalled answer or a
//! reader that stopped does not hold them for ever.

use std::{
    future::Future as _,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::serve::Listener;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::{sleep, Instant, Sleep},
};

/// A listener whose connections are [`Quiet`].
pub(crate) struct QuietListener {
    listener: TcpListener,
    limit: Duration,
}

impl QuietListener {
    /// End each connection `listener` accepts once nothing moves on it for `limit`.
    pub(crate) const fn new(listener: TcpListener, limit: Duration) -> Self {
        Self { listener, limit }
    }
}

impl Listener for QuietListener {
    type Io = Quiet;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Quiet, SocketAddr) {
        let (stream, peer) = Listener::accept(&mut self.listener).await;
        (Quiet::new(stream, self.limit), peer)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// A connection that fails once no byte was read or written for its limit.
pub(crate) struct Quiet {
    stream: TcpStream,
    limit: Duration,
    deadline: Pin<Box<Sleep>>,
}

impl Quiet {
    /// Start the limit now.
    fn new(stream: TcpStream, limit: Duration) -> Self {
        let deadline = Box::pin(sleep(limit));
        Self {
            stream,
            limit,
            deadline,
        }
    }

    /// Fail if the limit has passed; otherwise wake the task when it does.
    fn overdue(&mut self, context: &mut Context<'_>) -> io::Result<()> {
        if self.deadline.as_mut().poll(context).is_ready() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    }

    /// Start the limit again if `moved` brought a result.
    fn restart_after<T>(&mut self, moved: Poll<T>) -> Poll<T> {
        if moved.is_ready() {
            self.deadline.as_mut().reset(Instant::now() + self.limit);
        }
        moved
    }
}

impl AsyncRead for Quiet {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(error) = self.overdue(context) {
            return Poll::Ready(Err(error));
        }
        let read = Pin::new(&mut self.stream).poll_read(context, buffer);
        self.restart_after(read)
    }
}

impl AsyncWrite for Quiet {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.overdue(context) {
            return Poll::Ready(Err(error));
        }
        let written = Pin::new(&mut self.stream).poll_write(context, bytes);
        self.restart_after(written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.overdue(context) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
