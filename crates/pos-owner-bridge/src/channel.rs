use std::sync::mpsc::{sync_channel, Receiver, RecvError, SyncSender, TryRecvError};

use crate::ceremony::driver::CeremonyDriver;
use crate::{
    BridgeError, CeremonyHost, CeremonyReply, QuarantineCode, QuarantinePoll, UnavailableCode,
};

const UNAVAILABLE: BridgeError = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);

const ABANDONED: BridgeError = BridgeError::Quarantine(QuarantineCode::CleanupTimeout);

pub enum SurfaceRequest {
    Run(Box<CeremonyDriver>),
    PollQuarantine,
}

enum Reply {
    Run(CeremonyReply),
    Poll(QuarantinePoll),
}

pub struct ChannelHost {
    requests: SyncSender<SurfaceRequest>,
    replies: Receiver<Reply>,
}

pub struct SurfaceEndpoint {
    requests: Receiver<SurfaceRequest>,
    replies: SyncSender<Reply>,
}

#[must_use]
pub fn channel() -> (ChannelHost, SurfaceEndpoint) {
    let (requests, incoming) = sync_channel(1);
    let (replies, outgoing) = sync_channel(1);
    (
        ChannelHost {
            requests,
            replies: outgoing,
        },
        SurfaceEndpoint {
            requests: incoming,
            replies,
        },
    )
}

impl CeremonyHost for ChannelHost {
    fn run(&mut self, driver: CeremonyDriver) -> CeremonyReply {
        if let Err(refused) = self.requests.send(SurfaceRequest::Run(Box::new(driver))) {
            let driver = match refused.0 {
                SurfaceRequest::Run(driver) => Some(*driver),
                SurfaceRequest::PollQuarantine => None,
            };
            return CeremonyReply {
                result: Err(UNAVAILABLE),
                driver,
            };
        }
        match self.replies.recv() {
            Ok(Reply::Run(reply)) => reply,
            Ok(Reply::Poll(_)) | Err(RecvError) => CeremonyReply {
                result: Err(ABANDONED),
                driver: None,
            },
        }
    }

    fn poll_quarantine(&mut self) -> QuarantinePoll {
        if self.requests.send(SurfaceRequest::PollQuarantine).is_err() {
            return QuarantinePoll::default();
        }
        match self.replies.recv() {
            Ok(Reply::Poll(poll)) => poll,
            Ok(Reply::Run(_)) | Err(RecvError) => QuarantinePoll::default(),
        }
    }
}

impl SurfaceEndpoint {
    #[must_use]
    pub fn recv(&self) -> Option<SurfaceRequest> {
        self.requests.recv().ok()
    }

    /// # Errors
    ///
    /// Returns `Empty` when no command is waiting and `Disconnected` once the owner side is gone.
    pub fn try_recv(&self) -> Result<SurfaceRequest, TryRecvError> {
        self.requests.try_recv()
    }

    #[must_use]
    pub fn reply_run(&self, reply: CeremonyReply) -> bool {
        self.replies.send(Reply::Run(reply)).is_ok()
    }

    #[must_use]
    pub fn reply_poll(&self, poll: QuarantinePoll) -> bool {
        self.replies.send(Reply::Poll(poll)).is_ok()
    }
}
