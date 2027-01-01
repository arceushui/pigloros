//! The one command, and what it finds on its host.

use std::ffi::OsString;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use pos_local_erasure_loader::credentials::{CredentialDirectoryV1, CredentialErrorV1};
use pos_local_erasure_loader::CREDENTIALS_DIRECTORY_VARIABLE;
use rustix::process::geteuid;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::hardening::harden_process;
use crate::service::{ServiceV1, SettingsV1};
use crate::socket::{bind, user_id};

/// The credential of the file key that opens the provenance key file.
pub const PROVENANCE_KEYS_CREDENTIAL_NAME: &str = "pigloros.provenance-keys";

const FILE_KEY_BYTES: usize = 32;

/// Why the service doesn't start, or ended.
#[derive(Debug, Error)]
pub enum InferenceErrorV1 {
    #[error("usage: piglor-inference serve [--second-place <absolute directory>]")]
    Usage,
    #[error("the process can't be kept out of crash reports: {0}")]
    Hardening(#[from] rustix::io::Errno),
    #[error("the credential pigloros.provenance-keys is refused: it has to be the private 32-byte credential of this unit and its only one")]
    Credential,
    #[error("this host has no user {0} for the Gateway")]
    NoGatewayUser(String),
    #[error("the socket can't be used: {0}")]
    Socket(#[from] io::Error),
}

/// Where the service finds and puts things.
#[derive(Clone, Debug)]
pub struct InferenceHostV1 {
    /// None outside a unit with a credential.
    pub credential_directory: Option<PathBuf>,
    pub state_directory: PathBuf,
    pub gateway_state_directory: PathBuf,
    pub socket: PathBuf,
    pub status_file: PathBuf,
    /// The table in which the Gateway's user is looked up.
    pub users: PathBuf,
    pub gateway_user: String,
}

impl InferenceHostV1 {
    /// The places of an installed service, with the credential directory that
    /// systemd names.
    #[must_use]
    pub fn from_environment() -> Self {
        Self {
            credential_directory: std::env::var_os(CREDENTIALS_DIRECTORY_VARIABLE)
                .map(PathBuf::from),
            state_directory: PathBuf::from("/var/lib/pigloros-inference"),
            gateway_state_directory: PathBuf::from("/var/lib/pigloros"),
            socket: PathBuf::from("/run/pigloros-inference/keys.sock"),
            status_file: PathBuf::from("/run/pigloros-inference/keys.status.v1"),
            users: PathBuf::from("/etc/passwd"),
            gateway_user: "pigloros".to_owned(),
        }
    }
}

/// Runs the service, and returns only why it ended or couldn't start.
#[must_use]
pub fn serve(arguments: &[OsString], host: &InferenceHostV1) -> InferenceErrorV1 {
    match prepared(arguments, host) {
        Ok((mut service, listener)) => service.serve(&listener).into(),
        Err(error) => error,
    }
}

/// The process is hardened before anything reads the credential.
fn prepared(
    arguments: &[OsString],
    host: &InferenceHostV1,
) -> Result<(ServiceV1, UnixListener), InferenceErrorV1> {
    let second_place = second_place(arguments)?;
    harden_process()?;
    let settings = SettingsV1 {
        state_directory: host.state_directory.clone(),
        gateway_state_directory: host.gateway_state_directory.clone(),
        second_place,
        status_file: host.status_file.clone(),
        gateway_uid: gateway_uid(host)?,
        file_key: file_key(host.credential_directory.as_deref())?,
        log: Box::new(io::stderr()),
    };
    let listener = bind(&host.socket)?;
    Ok((ServiceV1::new(settings), listener))
}

/// The second place that the command names, if it is one that can be run.
fn second_place(arguments: &[OsString]) -> Result<Option<PathBuf>, InferenceErrorV1> {
    match arguments {
        [command] if command == "serve" => Ok(None),
        [command, flag, path]
            if command == "serve" && flag == "--second-place" && Path::new(path).is_absolute() =>
        {
            Ok(Some(PathBuf::from(path)))
        }
        _ => Err(InferenceErrorV1::Usage),
    }
}

fn gateway_uid(host: &InferenceHostV1) -> Result<u32, InferenceErrorV1> {
    std::fs::read(&host.users)
        .ok()
        .and_then(|table| user_id(&String::from_utf8_lossy(&table), &host.gateway_user))
        .ok_or_else(|| InferenceErrorV1::NoGatewayUser(host.gateway_user.clone()))
}

/// The file key in the unit's credential directory, or none if it holds no
/// credential.
fn file_key(
    directory: Option<&Path>,
) -> Result<Option<Zeroizing<[u8; FILE_KEY_BYTES]>>, InferenceErrorV1> {
    let Some(directory) = directory else {
        return Ok(None);
    };
    match CredentialDirectoryV1::open(directory, geteuid().as_raw()) {
        Err(CredentialErrorV1::Unavailable) => Ok(None),
        opened => opened
            .and_then(|directory| read_file_key(&directory))
            .map_err(|_| InferenceErrorV1::Credential),
    }
}

fn read_file_key(
    directory: &CredentialDirectoryV1,
) -> Result<Option<Zeroizing<[u8; FILE_KEY_BYTES]>>, CredentialErrorV1> {
    let names = directory.names()?;
    if names.is_empty() {
        return Ok(None);
    }
    if names != [PROVENANCE_KEYS_CREDENTIAL_NAME] {
        return Err(CredentialErrorV1::Invalid);
    }
    directory
        .read(PROVENANCE_KEYS_CREDENTIAL_NAME, FILE_KEY_BYTES)
        .and_then(|bytes| {
            let mut key = Zeroizing::new([0; FILE_KEY_BYTES]);
            (bytes.len() == FILE_KEY_BYTES)
                .then(|| key.copy_from_slice(&bytes))
                .map(|()| Some(key))
                .ok_or(CredentialErrorV1::Invalid)
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
