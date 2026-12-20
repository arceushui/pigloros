use pos_owner_bridge_codec::{
    encode_cleanup_record, CeremonyId, CleanupRecordV1, ImagePathSha256, MAX_CLEANUP_RECORD_BYTES,
};
use thiserror::Error;

use crate::ceremony::driver::CeremonyDriver;
use crate::ceremony::plan::Verified;
use crate::{BridgeError, ProcessIdentity, UnavailableCode};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServedSnapshot {
    pub count: u32,
    pub integrity_ok: bool,
}

pub trait LoopbackPort {
    fn begin_navigation(&mut self);

    fn served(&self) -> ServedSnapshot;

    /// # Errors
    ///
    /// Returns `Unavailable(LoopbackChanged)` when the IPv6 loopback is no longer absent.
    fn probe_ipv6(&mut self) -> Result<(), BridgeError>;
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("the cleanup store could not complete the operation")]
pub struct CleanupError;

pub trait CleanupStore {
    /// # Errors
    ///
    /// Returns [`CleanupError`] when the record is not durable.
    fn write_record(&mut self, record: &[u8]) -> Result<(), CleanupError>;

    /// # Errors
    ///
    /// Returns [`CleanupError`] when the record could not be deleted.
    fn delete_record(&mut self, record: &[u8]) -> Result<(), CleanupError>;

    /// # Errors
    ///
    /// Returns [`CleanupError`] when the store cannot be read.
    fn records(&mut self) -> Result<Vec<Vec<u8>>, CleanupError>;

    /// # Errors
    ///
    /// Returns [`CleanupError`] when the folders cannot be listed.
    fn folders(&mut self) -> Result<Vec<String>, CleanupError>;

    /// # Errors
    ///
    /// Returns [`CleanupError`] when the folder could not be removed.
    fn remove_folder(&mut self, folder_name: &str) -> Result<(), CleanupError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeResult {
    Present,
    Absent,
    Indeterminate,
}

pub trait ProcessProbe {
    fn probe(
        &mut self,
        browser_pid: u32,
        creation_filetime: u64,
        image_path_sha256: &ImagePathSha256,
    ) -> ProbeResult;
}

pub struct CeremonyReply {
    pub result: Result<Verified, BridgeError>,
    pub driver: Option<CeremonyDriver>,
}

#[derive(Default)]
pub struct QuarantinePoll {
    pub driver: Option<CeremonyDriver>,
    pub remaining: bool,
}

#[derive(Default)]
pub struct QuarantineKeeper {
    held: Vec<CeremonyDriver>,
}

impl QuarantineKeeper {
    #[must_use]
    pub const fn new() -> Self {
        Self { held: Vec::new() }
    }

    pub fn finish(
        &mut self,
        driver: CeremonyDriver,
        result: Result<Verified, BridgeError>,
    ) -> CeremonyReply {
        let quarantined = matches!(result, Err(BridgeError::Quarantine(_)));
        let returned = if quarantined {
            self.held.push(driver);
            None
        } else {
            Some(driver)
        };
        CeremonyReply {
            result,
            driver: returned,
        }
    }

    pub fn poll(&mut self, mut cleaned: impl FnMut(&mut CeremonyDriver) -> bool) -> QuarantinePoll {
        let driver = self
            .held
            .iter_mut()
            .position(&mut cleaned)
            .map(|index| self.held.remove(index));
        QuarantinePoll {
            driver,
            remaining: !self.held.is_empty(),
        }
    }
}

pub trait CeremonyHost {
    fn run(&mut self, driver: CeremonyDriver) -> CeremonyReply;

    fn poll_quarantine(&mut self) -> QuarantinePoll;
}

/// # Errors
///
/// Returns `Unavailable(InterfaceUnavailable)` when the record cannot be encoded: a ceremony
/// must not continue without its durable record.
pub fn cleanup_record_bytes(
    ceremony_id: CeremonyId,
    folder_name: &str,
    identity: &ProcessIdentity,
) -> Result<Vec<u8>, BridgeError> {
    let mut buffer = [0_u8; MAX_CLEANUP_RECORD_BYTES];
    let unavailable = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);
    let length = CleanupRecordV1::new(
        ceremony_id,
        folder_name,
        identity.browser_pid,
        identity.creation_filetime,
        identity.image_path_sha256,
    )
    .and_then(|record| encode_cleanup_record(&record, &mut buffer))
    .or(Err(unavailable))?;
    Ok(buffer.split_at(length.min(buffer.len())).0.to_vec())
}

#[must_use]
pub fn folder_name(ceremony_id: &CeremonyId) -> String {
    let mut name = String::with_capacity(32);
    for byte in ceremony_id.as_bytes() {
        name.push(hex_digit(byte >> 4));
        name.push(hex_digit(byte & 0x0f));
    }
    name
}

fn hex_digit(nibble: u8) -> char {
    let digit = if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' - 10 + nibble
    };
    char::from(digit)
}
