//! The commands of a host. Each takes the key file's lock.

use std::path::{Path, PathBuf};

use pos_core::{
    ErasureInventoryPersistencePortV1 as _, ResidentHolderV1, ResidentKeyStateV1,
    ResidentKeyStorePortV1 as _, ResidentNotedFileV1, ResidentRoleV1, WallTime,
};
use pos_crypto::resident::keys::{ResidentCheckingKeyV1, ResidentRecoveryPublicKeyV1};
use pos_crypto::resident::text::ResidentSignerTextV1;
use pos_resident_keys::{
    ResidentFileFactsV1, ResidentFinishedV1, ResidentKeyConfigV1, ResidentKeyErrorV1,
    ResidentKeyHolder, ResidentPlaceMountV1,
};
use pos_store::sqlite::SqliteStore;

use super::credentials::{file_key, FileKey};
use super::status_file::{
    read_resident_status_file, resident_status_text, resident_utc_text, ResidentTpmBindingV1,
};
use super::{
    ResidentCommandErrorV1, ResidentHostV1, ResidentOutcomeV1, RESIDENT_EARLIER_RUN_EXIT_CODE,
};
use crate::mode_profile::{attach_offline_writer_v1, GatewayModeErrorV1, GatewayModeStoreLockV1};

/// The roles of the Gateway's keys.
const ROLES: [ResidentRoleV1; 4] = [
    ResidentRoleV1::PersonData,
    ResidentRoleV1::RoomSpeech,
    ResidentRoleV1::PersonSpeech,
    ResidentRoleV1::Memory,
];

pub(super) const PUT_CREDENTIAL_IN_PLACE: &str =
    "The new credential has to be put in place before the Gateway starts; the script does that.";

pub(super) fn config(
    host: &ResidentHostV1<'_>,
    database: Option<&str>,
    second_place: Option<&Path>,
) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: ResidentHolderV1::Gateway,
        state_directory: host.state_directory.to_path_buf(),
        roles: ROLES.to_vec(),
        second_place: second_place.map(Path::to_path_buf),
        // The database itself, and so the file system of what a link names.
        other_directories: database.map(PathBuf::from).into_iter().collect(),
    }
}

/// Opens the Gateway's database as an offline writer. The lock lives as long
/// as the returned guard.
pub(super) fn open_database(
    database: &str,
) -> Result<(GatewayModeStoreLockV1, SqliteStore), ResidentCommandErrorV1> {
    existing_database(database)?;
    GatewayModeStoreLockV1::shared(database)
        .map_err(lock_refusal)
        .and_then(|lock| {
            SqliteStore::open(database)
                .map_err(GatewayModeErrorV1::from_open)
                .map_err(lock_refusal)
                .and_then(|mut store| {
                    attach_offline_writer_v1(&mut store)
                        .map(|_| (lock, store))
                        .map_err(|_| ResidentCommandErrorV1::Database)
                })
        })
}

/// A database of another store version keeps its own message.
const fn lock_refusal(error: GatewayModeErrorV1) -> ResidentCommandErrorV1 {
    match error {
        GatewayModeErrorV1::StoreVersion(refusal) => ResidentCommandErrorV1::StoreVersion(refusal),
        _ => ResidentCommandErrorV1::Database,
    }
}

fn existing_database(database: &str) -> Result<(), ResidentCommandErrorV1> {
    Path::new(database)
        .is_file()
        .then_some(())
        .ok_or(ResidentCommandErrorV1::NoDatabase)
}

/// Refuses a second place that isn't mounted as the operator confirmed.
fn confirm_mount(
    config: &ResidentKeyConfigV1,
    confirmed: &ResidentPlaceMountV1,
) -> Result<(), ResidentCommandErrorV1> {
    let found = config.second_place_mount()?;
    (found == *confirmed)
        .then_some(())
        .ok_or(ResidentCommandErrorV1::PlaceDiffers {
            source_found: found.source,
            mount_point_found: found.mount_point,
        })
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
        .or(Err(ResidentCommandErrorV1::Database))?;
    let mut holder = ResidentKeyHolder::open(config(host, Some(database), second_place), key)?;
    act(&mut holder, &noted)
}

pub(super) fn required_key(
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
pub(super) fn file_id_text(file_id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(file_id))
}

pub(super) fn checking_key_text(checking_key: ResidentCheckingKeyV1) -> String {
    ResidentSignerTextV1 {
        holder: ResidentHolderV1::Gateway,
        checking_key,
    }
    .to_text()
}

/// What switching on says of an earlier run that it finished.
pub(super) fn finished(run: &ResidentFinishedV1, switched_on: bool) -> ResidentOutcomeV1 {
    let (what, exit_code) = if run.restore.is_some() {
        ("An earlier restore", RESIDENT_EARLIER_RUN_EXIT_CODE)
    } else if switched_on {
        ("An earlier run", 0)
    } else {
        ("An earlier starting again", RESIDENT_EARLIER_RUN_EXIT_CODE)
    };
    let report = finished_report(run, what, run.restore.is_none() && !switched_on);
    ResidentOutcomeV1 { report, exit_code }
}

/// Names the key file that an earlier run of `what` wrote. `lost_keys` says
/// that the database may not have recorded the keys that the file lacks.
pub(super) fn finished_report(run: &ResidentFinishedV1, what: &str, lost_keys: bool) -> String {
    let written = run
        .time
        .map_or_else(|| "at an unknown time".to_owned(), resident_utc_text);
    let checking_key = run.checking_key.map_or_else(String::new, |checking_key| {
        format!("Checking key: {}\n", checking_key_text(checking_key))
    });
    let lost_keys = if lost_keys {
        "If the next start is refused for lost keys, start again once more, which records them.\n"
    } else {
        ""
    };
    format!(
        "{what} had written the key file under the new file key. It is on disk now.\nKey file: id {}, number {}, written {written}.\n{checking_key}{lost_keys}{PUT_CREDENTIAL_IN_PLACE}",
        file_id_text(run.file_id),
        run.number,
    )
}

/// What switching on needs to know of the database.
struct SwitchOnFacts {
    /// Whether the database notes a key file of the Gateway.
    noted: bool,
    /// Whether it assigns a key that is in use.
    assigns: bool,
    identity: bool,
}

fn switch_on_facts(database: &str) -> Result<SwitchOnFacts, ResidentCommandErrorV1> {
    let (_lock, mut store) = open_database(database)?;
    let holder = ResidentHolderV1::Gateway;
    let noted = store.resident_key_files(holder).ok();
    let active = store.resident_keys(holder, ResidentKeyStateV1::Active).ok();
    let identity = store.erasure_store_identity().ok();
    noted
        .zip(active)
        .zip(identity)
        .map(|((noted, active), identity)| SwitchOnFacts {
            noted: !noted.is_empty(),
            assigns: !active.is_empty(),
            identity: identity.is_some(),
        })
        .ok_or(ResidentCommandErrorV1::Database)
}

/// What [`finish_unless_restored`] found.
pub(super) struct Earlier {
    /// What opening the key file with the new file key answered before.
    there: Result<ResidentFileFactsV1, ResidentKeyErrorV1>,
    /// The earlier run that was finished, if one wrote the key file.
    pub(super) run: Option<ResidentFinishedV1>,
}

/// Finishes an earlier run that wrote the key file under the new file key,
/// but refuses while that run was a restore that isn't finished.
pub(super) fn finish_unless_restored(
    key_file: &dyn Fn() -> ResidentKeyConfigV1,
    key: &FileKey,
) -> Result<Earlier, ResidentCommandErrorV1> {
    let there = ResidentKeyHolder::open(key_file(), key.clone()).map(|holder| holder.facts());
    // A file that can't be looked at now isn't finished unseen.
    if matches!(there, Err(ResidentKeyErrorV1::Busy)) {
        return Err(ResidentKeyErrorV1::Busy.into());
    }
    if there.as_ref().is_ok_and(|facts| facts.just_restored) {
        return Err(ResidentCommandErrorV1::RestoreUnfinished);
    }
    let run = ResidentKeyHolder::finish_earlier_run(key_file(), key)?;
    Ok(Earlier { there, run })
}

/// The program's step of switching resident keys on: finishes an earlier run,
/// or writes the first key file under the new file key.
pub(super) fn switch_on(
    host: &ResidentHostV1<'_>,
    database: &str,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let key = file_key(host.credential_directory, true)?
        .ok_or(ResidentCommandErrorV1::NoNewCredential)?;
    let config = || config(host, Some(database), None);
    let Earlier { there, run } = finish_unless_restored(&config, &key)?;
    let no_file = matches!(there, Err(ResidentKeyErrorV1::Missing));
    let facts = switch_on_facts(database)?;
    if let Some(run) = run {
        // A starting again may leave a file like a new one, but not a
        // database that assigns no key.
        let switched_on = !facts.assigns && there.as_ref().is_ok_and(is_switched_on);
        return Ok(finished(&run, switched_on));
    }
    // A file that is there is refused by the writing of a new one instead.
    if facts.noted && no_file {
        return Err(ResidentCommandErrorV1::KeyFileNoted);
    }
    if !facts.identity {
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

/// Prints what is mounted at a second place, for the operator to confirm.
pub(super) fn show_second_place(
    host: &ResidentHostV1<'_>,
    database: &str,
    second_place: &Path,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    existing_database(database)?;
    let mount = config(host, Some(database), Some(second_place)).second_place_mount()?;
    Ok(ResidentOutcomeV1::done(format!(
        "The second place passes the checks that write nothing.\nSource: {}\nMounted at: {}\nIf that is the disk you mean, give set-up-backup or add-second-place this source and this mount point after the directory.",
        mount.source, mount.mount_point,
    )))
}

pub(super) fn set_up_backup(
    host: &ResidentHostV1<'_>,
    database: &str,
    recovery: ResidentRecoveryPublicKeyV1,
    second_place: &Path,
    mount: &ResidentPlaceMountV1,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    change(host, database, Some(second_place), |holder, noted| {
        confirm_mount(&config(host, Some(database), Some(second_place)), mount)?;
        let checking_key = checking_key_text(holder.set_up_backup(recovery, noted)?);
        match add_place(holder, noted, now) {
            Ok(()) => Ok(ResidentOutcomeV1::done(format!(
                "The backup is set up and the second place is ready.\nChecking key: {checking_key}\nKeep the checking key with the recovery key, away from the database backup.\nNext: name this directory to the Gateway in a drop-in of piglor-gateway.service, with its serve option and in ReadWritePaths. Then start the Gateway, which writes the copy there. Then stop it, open the copy on the offline machine with open-copy, and enter its check code with enter-check-code."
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
    mount: &ResidentPlaceMountV1,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    change(host, database, Some(second_place), |holder, noted| {
        confirm_mount(&config(host, Some(database), Some(second_place)), mount)?;
        add_place(holder, noted, now)?;
        Ok(ResidentOutcomeV1::done("The second place is ready. Copies hold a new check code, which isn't entered yet.\nNext: name this directory to the Gateway in a drop-in of piglor-gateway.service, with its serve option and in ReadWritePaths. Then start the Gateway, which writes a copy there. Then stop it, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code.".to_owned()))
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

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::StoreVersionRefusalV1;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_newer_database_keeps_its_own_message() -> TestResult {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let path = database.to_str().ok_or("non-UTF-8 path")?;
        drop(SqliteStore::open(path)?);
        rusqlite::Connection::open(&database)?.execute_batch("PRAGMA user_version = 2")?;
        let refused = open_database(path)
            .err()
            .ok_or("the newer database opened")?;
        assert!(matches!(
            refused,
            ResidentCommandErrorV1::StoreVersion(StoreVersionRefusalV1::Newer { found: 2 })
        ));
        // It is refused before anything is written.
        assert!(matches!(
            refused.refused(),
            ResidentCommandErrorV1::Refused(_)
        ));
        Ok(())
    }

    #[test]
    fn a_held_lock_is_still_an_unusable_database() -> TestResult {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let path = database.to_str().ok_or("non-UTF-8 path")?;
        drop(SqliteStore::open(path)?);
        let _migrating = GatewayModeStoreLockV1::exclusive(path)?;
        assert!(matches!(
            open_database(path),
            Err(ResidentCommandErrorV1::Database)
        ));
        Ok(())
    }
}
