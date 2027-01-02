//! The status, and the commands of the backup and its proof.

use std::path::Path;

use pos_core::{ResidentNotedFileV1, WallTime};
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;
use pos_resident_keys::{
    resident_utc_text, ResidentKeyErrorV1, ResidentKeyHolder, ResidentPlaceMountV1,
};

use super::words::OperatorErrorV1;
use super::{OutcomeV1, PlaceV1, Result};
use crate::command::{key_config, InferenceHostV1};
use crate::credentials::{file_keys, FileKeyV1};
use crate::status::{checking_key_text, key_lines, read_status_file, NO_PROVEN_BACKUP};

const PROVE_THE_COPY: &str = "Next: start the inference service and the Gateway. Once they are connected, the service writes a copy there. Then stop both, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code.";

/// The file key of a command that makes no new one.
fn file_key(host: &InferenceHostV1) -> Result<FileKeyV1> {
    file_keys(host.credential_directory.as_deref(), false)
        .map_err(|_| OperatorErrorV1::Credential)?
        .map(|keys| keys.current)
        .ok_or(OperatorErrorV1::NoCredential)
}

/// Opens the key file with the host's file key.
pub(super) fn opened(
    host: &InferenceHostV1,
    second_place: Option<&Path>,
) -> Result<ResidentKeyHolder> {
    let config = key_config(
        &host.state_directory,
        &host.gateway_state_directory,
        second_place,
    );
    file_key(host).and_then(|key| ResidentKeyHolder::open(config, key).map_err(Into::into))
}

/// Says what the key file holds, if its lock is free, and what the running
/// service last wrote of itself, which names the last refusal.
pub(super) fn status(host: &InferenceHostV1) -> OutcomeV1 {
    // The lock is gone again before anything is printed.
    let read = opened(host, None).map(|holder| key_lines(&holder.status()).join("\n"));
    let (keys, exit_code) = match read {
        Ok(lines) => (format!("The key file was read.\n{lines}"), 0),
        Err(OperatorErrorV1::KeyFile(ResidentKeyErrorV1::Busy)) => {
            ("The key file is in use.".to_owned(), 0)
        }
        Err(error) => (error.to_string(), 1),
    };
    let running = match read_status_file(&host.status_file) {
        Ok(Some(file)) => format!(
            "The running service said at {}:\n{}",
            resident_utc_text(file.written),
            file.text
        ),
        Ok(None) => "The service isn't running, or has written no status yet.".to_owned(),
        Err(_) => "The status file of the service can't be read. Try again.".to_owned(),
    };
    let binding = binding_text(&host.binding_note);
    OutcomeV1::with_code(
        format!("{keys}\nCredential binding: {binding}\n{running}"),
        exit_code,
    )
}

/// What the script noted when it made the credential.
fn binding_text(note: &Path) -> &'static str {
    match std::fs::read(note).as_deref() {
        Ok(b"host+tpm2\n") => "bound to a TPM when it was made",
        Ok(b"host\n") => "not bound",
        _ => "not recorded",
    }
}

fn mount_of(host: &InferenceHostV1, second_place: &Path) -> Result<ResidentPlaceMountV1> {
    key_config(
        &host.state_directory,
        &host.gateway_state_directory,
        Some(second_place),
    )
    .second_place_mount()
    .map_err(Into::into)
}

/// Prints what is mounted at a second place, for the operator to confirm.
pub(super) fn show_second_place(host: &InferenceHostV1, second_place: &Path) -> Result<OutcomeV1> {
    mount_of(host, second_place).map(|mount| {
        OutcomeV1::done(format!(
            "The second place passes the checks that write nothing.\nSource: {}\nMounted at: {}\nIf that is the disk you mean, give set-up-backup or add-second-place this source and this mount point after the directory.",
            mount.source, mount.mount_point,
        ))
    })
}

/// Refuses a second place that isn't mounted as the operator confirmed.
fn confirm_mount(host: &InferenceHostV1, place: &PlaceV1) -> Result<()> {
    let found = mount_of(host, &place.path)?;
    (found == place.mount)
        .then_some(())
        .ok_or(OperatorErrorV1::PlaceDiffers {
            source_found: found.source,
            mount_point_found: found.mount_point,
        })
}

/// Writes the mark at the second place that the holder is told of, and then
/// makes a new check code for it.
fn add_place(
    holder: &mut ResidentKeyHolder,
    noted: &[ResidentNotedFileV1],
    now: WallTime,
) -> std::result::Result<(), ResidentKeyErrorV1> {
    holder
        .begin_add_place(now, noted)
        .and_then(|job| holder.add_second_place(&job.run(), noted))
}

pub(super) fn set_up_backup(
    host: &InferenceHostV1,
    recovery: ResidentRecoveryPublicKeyV1,
    place: &PlaceV1,
    noted: &[ResidentNotedFileV1],
    now: WallTime,
) -> Result<OutcomeV1> {
    let mut holder = opened(host, Some(&place.path))?;
    confirm_mount(host, place)?;
    let checking_key = checking_key_text(holder.set_up_backup(recovery, noted)?);
    match add_place(&mut holder, noted, now) {
        Ok(()) => Ok(OutcomeV1::done(format!(
            "The backup is set up and the second place is ready.\nChecking key: {checking_key}\nKeep the checking key with the recovery key, away from the database backup.\nName this directory to the service in a drop-in of piglor-inference.service, with --second-place and in ReadWritePaths.\n{PROVE_THE_COPY}\n{NO_PROVEN_BACKUP}"
        ))),
        Err(cause) => Err(OperatorErrorV1::SetUpWithoutPlace {
            checking_key,
            cause,
        }),
    }
}

pub(super) fn add_second_place(
    host: &InferenceHostV1,
    place: &PlaceV1,
    noted: &[ResidentNotedFileV1],
    now: WallTime,
) -> Result<OutcomeV1> {
    let mut holder = opened(host, Some(&place.path))?;
    confirm_mount(host, place)?;
    add_place(&mut holder, noted, now)
        .map(|()| {
            OutcomeV1::done(format!(
                "The second place is ready. Copies hold a new check code, which isn't entered yet.\nName this directory to the service in a drop-in of piglor-inference.service, with --second-place and in ReadWritePaths.\n{PROVE_THE_COPY}\n{NO_PROVEN_BACKUP}"
            ))
        })
        .map_err(Into::into)
}

pub(super) fn enter_check_code(
    host: &InferenceHostV1,
    check_code: [u8; 5],
    noted: &[ResidentNotedFileV1],
) -> Result<OutcomeV1> {
    let mut holder = opened(host, None)?;
    holder
        .enter_check_code(check_code, noted)
        .map(|()| {
            OutcomeV1::done(
                "The check code is entered: the copy with this recovery key and second place is proven."
                    .to_owned(),
            )
        })
        .map_err(Into::into)
}

pub(super) fn change_recovery_key(
    host: &InferenceHostV1,
    recovery: ResidentRecoveryPublicKeyV1,
    noted: &[ResidentNotedFileV1],
) -> Result<OutcomeV1> {
    let mut holder = opened(host, None)?;
    let changed = holder.change_recovery_key(recovery, noted)?;
    Ok(OutcomeV1::done(if changed {
        format!("The recovery key is changed. Copies from now on are sealed to it and hold a new check code, which isn't entered yet.\nKeep the old private key until a new copy is proven, then destroy it.\n{PROVE_THE_COPY}\n{NO_PROVEN_BACKUP}")
    } else {
        "That is the present recovery key. Nothing was changed.".to_owned()
    }))
}
