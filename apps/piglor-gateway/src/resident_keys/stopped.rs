//! The commands of a host. Each takes the key file's lock.

use std::fmt::Display;
use std::path::Path;

use pos_core::{
    ErasureInventoryPersistencePortV1 as _, ResidentHolderV1, ResidentKeyStorePortV1 as _,
    ResidentNotedFileV1, ResidentRoleV1, WallTime,
};
use pos_crypto::resident::keys::{ResidentCheckingKeyV1, ResidentRecoveryPublicKeyV1};
use pos_crypto::resident::text::ResidentSignerTextV1;
use pos_resident_keys::{
    ResidentFileFactsV1, ResidentFinishedV1, ResidentKeyConfigV1, ResidentKeyErrorV1,
    ResidentKeyHolder,
};
use pos_store::sqlite::SqliteStore;

use super::credentials::{file_key, FileKey};
use super::status_file::{
    read_resident_status_file, resident_status_text, resident_utc_text, ResidentTpmBindingV1,
};
use super::{
    ResidentCommandErrorV1, ResidentHostV1, ResidentOutcomeV1, RESIDENT_EARLIER_RUN_EXIT_CODE,
};
use crate::mode_profile::{attach_offline_writer_v1, GatewayModeStoreLockV1};

/// The roles of the Gateway's keys.
const ROLES: [ResidentRoleV1; 4] = [
    ResidentRoleV1::PersonData,
    ResidentRoleV1::RoomSpeech,
    ResidentRoleV1::PersonSpeech,
    ResidentRoleV1::Memory,
];

const PUT_CREDENTIAL_IN_PLACE: &str =
    "The new credential has to be put in place before the Gateway starts; the script does that.";

fn config(
    host: &ResidentHostV1<'_>,
    database: Option<&str>,
    second_place: Option<&Path>,
) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: ResidentHolderV1::Gateway,
        state_directory: host.state_directory.to_path_buf(),
        roles: ROLES.to_vec(),
        second_place: second_place.map(Path::to_path_buf),
        other_directories: database
            .and_then(|database| Path::new(database).parent())
            .map(Path::to_path_buf)
            .into_iter()
            .collect(),
    }
}

fn database_error(error: impl Display) -> ResidentCommandErrorV1 {
    ResidentCommandErrorV1::Database(error.to_string())
}

/// Opens the Gateway's database as an offline writer. The lock lives as long
/// as the returned guard.
fn open_database(
    database: &str,
) -> Result<(GatewayModeStoreLockV1, SqliteStore), ResidentCommandErrorV1> {
    if !Path::new(database).is_file() {
        return Err(ResidentCommandErrorV1::NoDatabase);
    }
    let lock = GatewayModeStoreLockV1::shared(database).map_err(database_error)?;
    let mut store = SqliteStore::open(database).map_err(database_error)?;
    attach_offline_writer_v1(&mut store).map_err(database_error)?;
    Ok((lock, store))
}

/// Opens the key file and gives `change` what the database notes of the
/// Gateway's key files.
fn change<T>(
    host: &ResidentHostV1<'_>,
    database: &str,
    second_place: Option<&Path>,
    act: impl FnOnce(
        &mut ResidentKeyHolder,
        &[ResidentNotedFileV1],
    ) -> Result<T, ResidentCommandErrorV1>,
) -> Result<T, ResidentCommandErrorV1> {
    let key = required_key(host, false)?;
    let (_lock, store) = open_database(database)?;
    let noted = store
        .resident_key_files(ResidentHolderV1::Gateway)
        .map_err(database_error)?;
    let mut holder = ResidentKeyHolder::open(config(host, Some(database), second_place), key)?;
    act(&mut holder, &noted)
}

fn required_key(
    host: &ResidentHostV1<'_>,
    old_allowed: bool,
) -> Result<FileKey, ResidentCommandErrorV1> {
    file_key(host.credential_directory, old_allowed)?.ok_or(ResidentCommandErrorV1::NoCredential)
}

/// Whether a file is as switching on writes it.
const fn is_switched_on(facts: &ResidentFileFactsV1) -> bool {
    facts.number == 1 && facts.keys.is_empty() && facts.log.is_empty() && !facts.backup
}

/// The 32 hexadecimal digits of a file id.
fn file_id_text(file_id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(file_id))
}

fn checking_key_text(checking_key: ResidentCheckingKeyV1) -> String {
    ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key,
    }
    .to_text()
}

/// What switching on says of an earlier run that it finished.
fn finished(run: &ResidentFinishedV1, switched_on: bool) -> ResidentOutcomeV1 {
    let (what, exit_code) = if switched_on {
        ("An earlier run", 0)
    } else {
        ("An earlier starting again", RESIDENT_EARLIER_RUN_EXIT_CODE)
    };
    let written = run
        .time
        .map_or_else(|| "at an unknown time".to_owned(), resident_utc_text);
    let checking_key = run.checking_key.map_or_else(String::new, |checking_key| {
        format!("Checking key: {}\n", checking_key_text(checking_key))
    });
    let lost_keys = if switched_on {
        ""
    } else {
        "If the next start is refused for lost keys, start again once more, which records them.\n"
    };
    let report = format!(
        "{what} had written the key file under the new file key. It is on disk now.\nKey file: id {}, number {}, written {written}.\n{checking_key}{lost_keys}{PUT_CREDENTIAL_IN_PLACE}",
        file_id_text(run.file_id),
        run.number,
    );
    ResidentOutcomeV1 { report, exit_code }
}

/// The program's step of switching resident keys on: finishes an earlier run,
/// or writes the first key file under the new file key.
pub(super) fn switch_on(
    host: &ResidentHostV1<'_>,
    database: &str,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let key = required_key(host, true)?;
    let config = || config(host, Some(database), None);
    let there = ResidentKeyHolder::open(config(), key.clone())
        .ok()
        .map(|holder| holder.facts());
    if there.as_ref().is_some_and(|facts| facts.just_restored) {
        return Err(ResidentCommandErrorV1::RestoreUnfinished);
    }
    if let Some(run) = ResidentKeyHolder::finish_earlier_run(config(), &key)? {
        return Ok(finished(&run, there.as_ref().is_some_and(is_switched_on)));
    }
    let (_lock, mut store) = open_database(database)?;
    if store
        .erasure_store_identity()
        .map_err(database_error)?
        .is_none()
    {
        return Err(ResidentCommandErrorV1::NoErasureIdentity);
    }
    let holder = ResidentKeyHolder::create(config(), key, None).map_err(|error| match error {
        ResidentKeyErrorV1::Exists => ResidentCommandErrorV1::KeyFileThere,
        other => ResidentCommandErrorV1::KeyFile(other),
    })?;
    let facts = holder.facts();
    Ok(ResidentOutcomeV1::done(format!(
        "Resident keys are switched on: the key file is written under the new file key.\nKey file: id {}, number {}.\n{PUT_CREDENTIAL_IN_PLACE}",
        file_id_text(facts.file_id),
        facts.number,
    )))
}

/// Reads the key file if its lock is free, and the running Gateway's status
/// file if it isn't.
pub(super) fn status(
    host: &ResidentHostV1<'_>,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let key = required_key(host, false)?;
    // The holder, and with it the lock, is gone before anything is printed.
    let read = ResidentKeyHolder::open(config(host, None, None), key).map(|holder| holder.status());
    match read {
        Ok(status) => Ok(ResidentOutcomeV1::done(format!(
            "The key file was read. What only the running Gateway knows is shown as unknown.\n{}",
            resident_status_text(&status, ResidentTpmBindingV1::read(host.binding_note), None),
        ))),
        Err(ResidentKeyErrorV1::Busy) => read_resident_status_file(host.status_file)
            .map_err(|_| ResidentCommandErrorV1::StatusDamaged)?
            .ok_or(ResidentCommandErrorV1::NoStatus)
            .map(|file| {
                ResidentOutcomeV1::done(format!(
                    "The key file is in use. The status that the Gateway wrote at {}:\n{}",
                    resident_utc_text(file.written),
                    file.text,
                ))
            }),
        Err(error) => Err(error.into()),
    }
}

/// Makes a new check code for the second place that the holder is told of,
/// after writing its mark there.
fn add_place(
    holder: &mut ResidentKeyHolder,
    noted: &[ResidentNotedFileV1],
    now: WallTime,
) -> Result<(), ResidentKeyErrorV1> {
    holder
        .begin_add_place(now, noted)
        .and_then(|job| holder.add_second_place(&job.run(), noted))
}

pub(super) fn set_up_backup(
    host: &ResidentHostV1<'_>,
    database: &str,
    recovery: ResidentRecoveryPublicKeyV1,
    second_place: &Path,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    change(host, database, Some(second_place), |holder, noted| {
        let checking_key = checking_key_text(holder.set_up_backup(recovery, noted)?);
        match add_place(holder, noted, now) {
            Ok(()) => Ok(ResidentOutcomeV1::done(format!(
                "The backup is set up and the second place is ready.\nChecking key: {checking_key}\nKeep the checking key with the recovery key, away from the database backup.\nNext: start the Gateway, which writes the copy to the second place. Then stop it, open the copy on the offline machine with open-copy, and enter its check code with enter-check-code."
            ))),
            Err(cause) => Err(ResidentCommandErrorV1::SetUpWithoutPlace {
                checking_key,
                cause,
            }),
        }
    })
}

pub(super) fn add_second_place(
    host: &ResidentHostV1<'_>,
    database: &str,
    second_place: &Path,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    change(host, database, Some(second_place), |holder, noted| {
        add_place(holder, noted, now)?;
        Ok(ResidentOutcomeV1::done("The second place is ready. Copies hold a new check code, which isn't entered yet.\nNext: start the Gateway, which writes a copy there. Then stop it, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code.".to_owned()))
    })
}

pub(super) fn enter_check_code(
    host: &ResidentHostV1<'_>,
    database: &str,
    check_code: [u8; 5],
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    change(host, database, None, |holder, noted| {
        holder.enter_check_code(check_code, noted)?;
        Ok(ResidentOutcomeV1::done(
            "The check code is entered: the copy with this recovery key and second place is proven."
                .to_owned(),
        ))
    })
}

pub(super) fn change_recovery_key(
    host: &ResidentHostV1<'_>,
    database: &str,
    recovery: ResidentRecoveryPublicKeyV1,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    change(host, database, None, |holder, noted| {
        let report = if holder.change_recovery_key(recovery, noted)? {
            "The recovery key is changed. Copies from now on are sealed to it and hold a new check code, which isn't entered yet.\nKeep the old private key until a new copy is proven, then destroy it.\nNext: start the Gateway, which writes a new copy. Then stop it, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code."
        } else {
            "That is the present recovery key. Nothing was changed."
        };
        Ok(ResidentOutcomeV1::done(report.to_owned()))
    })
}
