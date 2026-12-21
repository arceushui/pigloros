use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;

use rustix::fs::{
    fchmod, mkdirat, openat2, renameat_with, statat, unlinkat, AtFlags, FileType, Mode, OFlags,
    RenameFlags, ResolveFlags,
};
use rustix::io::Errno;
use rustix::process::geteuid;
use rustix::rand::{getrandom, GetRandomFlags};

use crate::held_directory::entry_names;

use super::{
    content_digest, NetworkExchangePlan, NetworkExchangeReply, NetworkExchangeTranscript,
    RESPONSE_DOMAIN,
};

const RESPONSES: &str = "responses";
const TRANSCRIPTS: &str = "transcripts";
// A canonical NXT1 is well below this bound; it only limits retained-record reads.
const TRANSCRIPT_READ_LIMIT: u64 = 1024;
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, thiserror::Error)]
pub enum NetworkCaptureStoreError {
    #[error("unsafe network capture store")]
    UnsafeStore,
    #[error("network reply has no captured response")]
    NotCaptured,
    #[error("retained network capture differs from the new capture")]
    RetainedMismatch,
    #[error("captured network exchange is unavailable for Replay")]
    ReplayUnavailable,
    #[error("network capture store I/O failed")]
    Io(#[source] io::Error),
}

#[derive(Debug)]
pub struct NetworkCaptureStore {
    responses: File,
    transcripts: File,
}

impl NetworkCaptureStore {
    /// # Errors
    /// Returns [`NetworkCaptureStoreError::UnsafeStore`] for an unsafe root or
    /// retention directory and [`NetworkCaptureStoreError::Io`] when a directory
    /// cannot be created or opened.
    pub fn open(root: &File) -> Result<Self, NetworkCaptureStoreError> {
        checked_directory(root, false)
            .and_then(|()| {
                retention_directory(root, RESPONSES).and_then(|responses| {
                    retention_directory(root, TRANSCRIPTS).map(|transcripts| Self {
                        responses,
                        transcripts,
                    })
                })
            })
            .and_then(|store| {
                root.sync_all()
                    .map(|()| store)
                    .map_err(NetworkCaptureStoreError::Io)
            })
    }

    /// # Errors
    /// Rejects a failure reply and a conflicting retained record. An I/O error
    /// means the capture must not be released; a record may still have been
    /// published, so a later persist of the same capture verifies it.
    pub fn persist(&self, reply: &NetworkExchangeReply) -> Result<(), NetworkCaptureStoreError> {
        reply
            .response_bytes()
            .zip(reply.transcript())
            .ok_or(NetworkCaptureStoreError::NotCaptured)
            .and_then(|(response, transcript)| {
                retain(
                    &self.responses,
                    &content_digest(RESPONSE_DOMAIN, response),
                    response,
                )
                .and_then(|()| {
                    transcript
                        .to_canonical_cbor()
                        .map_err(io::Error::other)
                        .map_err(NetworkCaptureStoreError::Io)
                })
                .and_then(|record| retain(&self.transcripts, &transcript.digest(), &record))
            })
    }

    /// # Errors
    /// [`NetworkCaptureStoreError::UnsafeStore`] for any other entry, which is
    /// kept, and [`NetworkCaptureStoreError::Io`] when a directory cannot be
    /// listed or an entry inspected or removed. Entries are handled in
    /// directory order until then.
    pub fn sweep_unpublished(&self, owner: u32) -> Result<(), NetworkCaptureStoreError> {
        sweep(&self.responses, owner).and_then(|()| sweep(&self.transcripts, owner))
    }

    /// # Errors
    /// Returns [`NetworkCaptureStoreError::ReplayUnavailable`] when either record
    /// is missing or unreadable, or the retained capture does not match.
    pub fn replay(
        &self,
        attempt_id: [u8; 16],
        plan: &NetworkExchangePlan,
        transcript_digest: [u8; 32],
    ) -> Result<ReplayedNetworkExchange, NetworkCaptureStoreError> {
        read_bounded(
            &self.responses,
            &hexadecimal(&plan.expected_response_digest),
            plan.response_maximum,
        )
        .and_then(|response| {
            read_bounded(
                &self.transcripts,
                &hexadecimal(&transcript_digest),
                TRANSCRIPT_READ_LIMIT,
            )
            .map(|record| (response, record))
        })
        .ok()
        .and_then(|(response, record)| {
            NetworkExchangeTranscript::verify_replay(&record, attempt_id, plan, &response)
                .ok()
                .filter(|transcript| transcript.digest() == transcript_digest)
                .map(|transcript| ReplayedNetworkExchange {
                    transcript,
                    response,
                })
        })
        .ok_or(NetworkCaptureStoreError::ReplayUnavailable)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ReplayedNetworkExchange {
    transcript: NetworkExchangeTranscript,
    response: Vec<u8>,
}

impl ReplayedNetworkExchange {
    #[must_use]
    pub const fn transcript(&self) -> &NetworkExchangeTranscript {
        &self.transcript
    }

    #[must_use]
    pub fn response_bytes(&self) -> &[u8] {
        &self.response
    }
}

fn checked_directory(directory: &File, private: bool) -> Result<(), NetworkCaptureStoreError> {
    directory
        .metadata()
        .map_err(NetworkCaptureStoreError::Io)
        .and_then(|metadata| {
            let mode = metadata.mode() & 0o7777;
            let permitted = if private {
                mode == 0o700
            } else {
                mode & 0o022 == 0
            };
            if metadata.is_dir() && metadata.uid() == geteuid().as_raw() && permitted {
                Ok(())
            } else {
                Err(NetworkCaptureStoreError::UnsafeStore)
            }
        })
}

fn sweep(directory: &File, owner: u32) -> Result<(), NetworkCaptureStoreError> {
    entry_names(directory)
        .map_err(NetworkCaptureStoreError::Io)
        .and_then(|names| {
            names
                .iter()
                .try_for_each(|name| sweep_entry(directory, name, owner))
        })
}

fn sweep_entry(directory: &File, name: &CStr, owner: u32) -> Result<(), NetworkCaptureStoreError> {
    statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(io::Error::from)
        .map_err(NetworkCaptureStoreError::Io)
        .and_then(|entry| {
            let regular = FileType::from_raw_mode(entry.st_mode) == FileType::RegularFile;
            let name_bytes = name.to_bytes();
            if regular && temporary_name(name_bytes) {
                unlinkat(directory, name, AtFlags::empty())
                    .map_err(io::Error::from)
                    .map_err(NetworkCaptureStoreError::Io)
            } else if regular
                && lower_hex(name_bytes, 64)
                && entry.st_uid == owner
                && entry.st_mode & 0o7777 == 0o400
                && entry.st_nlink == 1
            {
                Ok(())
            } else {
                Err(NetworkCaptureStoreError::UnsafeStore)
            }
        })
}

fn temporary_name(name: &[u8]) -> bool {
    name.strip_prefix(b".partial-")
        .filter(|rest| rest.len() == 64 + 1 + 32 && rest[64] == b'-')
        .is_some_and(|rest| lower_hex(&rest[..64], 64) && lower_hex(&rest[65..], 32))
}

fn lower_hex(name: &[u8], length: usize) -> bool {
    name.len() == length
        && name
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn retention_directory(root: &File, name: &str) -> Result<File, NetworkCaptureStoreError> {
    // An existing entry is accepted only after the checks below; any other
    // creation failure surfaces when the directory cannot be opened.
    let created = mkdirat(root, name, Mode::RWXU).is_ok();
    openat2(
        root,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE,
    )
    .and_then(|directory| {
        // The umask may strip bits from a new directory; restore 0700.
        // An existing one is only checked.
        if created {
            fchmod(&directory, Mode::RWXU).map(|()| directory)
        } else {
            Ok(directory)
        }
    })
    .map(File::from)
    .map_err(io::Error::from)
    .map_err(NetworkCaptureStoreError::Io)
    .and_then(|directory| checked_directory(&directory, true).map(|()| directory))
}

fn retain(
    directory: &File,
    digest: &[u8; 32],
    bytes: &[u8],
) -> Result<(), NetworkCaptureStoreError> {
    let name = hexadecimal(digest);
    let mut nonce = [0_u8; 16];
    getrandom(&mut nonce, GetRandomFlags::empty())
        .map_err(io::Error::from)
        .and_then(|_| {
            let temporary = format!(".partial-{name}-{}", hexadecimal(&nonce));
            let published = write_new(directory, &temporary, bytes).and_then(|()| {
                renameat_with(
                    directory,
                    temporary.as_str(),
                    directory,
                    name.as_str(),
                    RenameFlags::NOREPLACE,
                )
                .or_else(|errno| (errno == Errno::EXIST).then_some(()).ok_or(errno))
                .map_err(io::Error::from)
            });
            unlinkat(directory, temporary.as_str(), AtFlags::empty()).ok();
            published.and_then(|()| directory.sync_all())
        })
        .and_then(|()| read_bounded(directory, &name, bytes.len() as u64))
        .map_err(NetworkCaptureStoreError::Io)
        .and_then(|retained| {
            if retained == bytes {
                Ok(())
            } else {
                Err(NetworkCaptureStoreError::RetainedMismatch)
            }
        })
}

fn write_new(directory: &File, name: &str, bytes: &[u8]) -> io::Result<()> {
    openat2(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR,
        RESOLVE,
    )
    .map(File::from)
    .map_err(io::Error::from)
    .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
}

fn read_bounded(directory: &File, name: &str, maximum: u64) -> io::Result<Vec<u8>> {
    openat2(
        directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE,
    )
    .map(File::from)
    .map_err(io::Error::from)
    .and_then(|file| {
        let mut bytes = Vec::new();
        file.take(maximum.saturating_add(1))
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    })
}

fn hexadecimal(bytes: &[u8]) -> String {
    let mut value = String::new();
    for byte in bytes {
        value.push(char::from(HEX[usize::from(byte >> 4)]));
        value.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    value
}
