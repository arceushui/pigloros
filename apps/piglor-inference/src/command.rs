//! The command that serves, and what the program finds on its host.

use std::ffi::OsString;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use pos_core::{ResidentHolderV1, ResidentRoleV1};
use pos_local_erasure_loader::CREDENTIALS_DIRECTORY_VARIABLE;
use pos_resident_keys::ResidentKeyConfigV1;
use thiserror::Error;

use crate::credentials::{file_keys, FileKeyV1};
use crate::hardening::harden_process;
use crate::service::{ServiceV1, SettingsV1};
use crate::socket::{bind, user_id};

/// The credential of the file key that opens the provenance key file.
pub const PROVENANCE_KEYS_CREDENTIAL_NAME: &str = "pigloros.provenance-keys";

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
    /// The note of whether the credential was bound to a TPM.
    pub binding_note: PathBuf,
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
            binding_note: PathBuf::from("/etc/pigloros/provenance-keys.credential"),
            users: PathBuf::from("/etc/passwd"),
            gateway_user: "pigloros".to_owned(),
        }
    }
}

/// What the key file's holder is told about itself. The second place may not
/// share the file system of the Gateway's state directory.
pub(crate) fn key_config(
    state_directory: &Path,
    gateway_state_directory: &Path,
    second_place: Option<&Path>,
) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: ResidentHolderV1::Inference,
        state_directory: state_directory.to_path_buf(),
        roles: vec![ResidentRoleV1::Provenance],
        second_place: second_place.map(Path::to_path_buf),
        other_directories: vec![gateway_state_directory.to_path_buf()],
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
fn file_key(directory: Option<&Path>) -> Result<Option<FileKeyV1>, InferenceErrorV1> {
    file_keys(directory, false)
        .map(|keys| keys.map(|keys| keys.current))
        .map_err(|_| InferenceErrorV1::Credential)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
