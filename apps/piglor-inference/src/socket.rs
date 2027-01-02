//! The service's socket: who may reach it, who the peer is, and the frames.

use std::fs::{self, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use pos_crypto::resident::channel::{
    resident_channel_frame_length_v1, resident_channel_frame_v1, ResidentChannelAnswerV1,
    ResidentChannelRequestV1,
};
use rustix::net::sockopt::socket_peercred;
use rustix::process::{getegid, geteuid};

use crate::end::ConnectionEndV1;

/// Binds a new socket that the service's group can connect to. What stands
/// under its name already is never replaced.
pub(crate) fn bind(path: &Path) -> io::Result<UnixListener> {
    check_directory(path.parent().unwrap_or(path))
        .and_then(|()| UnixListener::bind(path))
        .and_then(|listener| {
            fs::set_permissions(path, Permissions::from_mode(0o660)).map(|()| listener)
        })
}

/// The socket's directory has to be this service's, writable by no one else
/// and open to its group alone.
fn check_directory(path: &Path) -> io::Result<()> {
    fs::symlink_metadata(path).and_then(|found| {
        let ours = found.is_dir()
            && found.uid() == geteuid().as_raw()
            && found.gid() == getegid().as_raw()
            && found.mode() & 0o7777 == 0o750;
        ours.then_some(()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "its directory has to be the service's own with mode 0750",
            )
        })
    })
}

/// Whether the kernel says that the peer runs as this user.
pub(crate) fn peer_is(stream: &UnixStream, uid: u32) -> bool {
    socket_peercred(stream).is_ok_and(|peer| peer.uid.as_raw() == uid)
}

/// The id of a user in a table of the form of `/etc/passwd`.
pub(crate) fn user_id(table: &str, user: &str) -> Option<u32> {
    table
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&user))
        .and_then(|fields| fields.get(2).and_then(|id| id.parse().ok()))
}

/// Reads one whole question.
pub(crate) fn read_request(
    mut stream: &UnixStream,
) -> Result<ResidentChannelRequestV1, ConnectionEndV1> {
    let mut prefix = [0; 4];
    stream
        .read_exact(&mut prefix)
        .map_err(|_| ConnectionEndV1::Closed)?;
    resident_channel_frame_length_v1(prefix)
        .and_then(|length| {
            let mut document = Vec::new();
            // A document that the connection cuts short is malformed.
            stream.take(length as u64).read_to_end(&mut document).ok();
            ResidentChannelRequestV1::from_bytes(&document)
        })
        .map_err(|_| ConnectionEndV1::Malformed)
}

/// Writes one answer.
pub(crate) fn write_answer(
    mut stream: &UnixStream,
    answer: &ResidentChannelAnswerV1,
) -> Result<(), ConnectionEndV1> {
    answer
        .to_bytes()
        .and_then(|document| resident_channel_frame_v1(&document))
        .ok()
        .and_then(|frame| stream.write_all(&frame).ok())
        .ok_or(ConnectionEndV1::NotAnswered)
}
