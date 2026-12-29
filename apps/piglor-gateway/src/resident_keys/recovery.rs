//! Restoring, starting again and confirming a database.

use std::collections::BTreeSet;

use pos_core::{
    ResidentHolderV1, ResidentKeyAssignmentV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1 as _, ResidentStartFactsV1, WallTime,
};
use pos_crypto::resident::keys::ResidentRecoveryPublicKeyV1;
use pos_resident_keys::{
    resident_start_query, ResidentFileStateV1, ResidentFinishedV1, ResidentKeyConfigV1,
    ResidentKeyErrorV1, ResidentKeyHolder, ResidentNewFileV1, ResidentRestoreCheckV1,
    ResidentRestoreV1, ResidentRestoredV1, ResidentStartRefusalV1, ResidentStartedAgainV1,
};
use pos_store::sqlite::SqliteStore;

use super::credentials::{file_keys, FileKeys};
use super::offline::key_of_place;
use super::stopped::{
    checking_key_text, config, file_id_text, finish_unless_restored, finished_report,
    open_database, required_key, PUT_CREDENTIAL_IN_PLACE,
};
use super::terminal::ResidentTerminalV1;
use super::{
    ResidentCommandErrorV1, ResidentHostV1, ResidentOutcomeV1, ResidentRestoreCommandV1,
    RESIDENT_EARLIER_RUN_EXIT_CODE,
};

const AFTER_STARTING_AGAIN: &str =
    "After starting the Gateway, note the new receipt and back up the database.";

/// The new file key of a command that writes the key file under it, and the
/// one that the host had.
fn new_keys(host: &ResidentHostV1<'_>) -> Result<FileKeys, ResidentCommandErrorV1> {
    file_keys(host.credential_directory, true)?.ok_or(ResidentCommandErrorV1::NoNewCredential)
}

/// What the database knows for a start of the Gateway's key file.
fn start_facts(
    store: &SqliteStore,
    file: &ResidentFileStateV1,
) -> Result<ResidentStartFactsV1, ResidentCommandErrorV1> {
    let query = resident_start_query(ResidentHolderV1::Gateway, file, None);
    store
        .resident_start_facts(&query)
        .or(Err(ResidentCommandErrorV1::Database))
}

/// Opens the key file with the host's file key and gives `act` what the
/// database knows of it.
fn with_facts<T>(
    host: &ResidentHostV1<'_>,
    database: &str,
    act: impl FnOnce(
        &mut ResidentKeyHolder,
        &ResidentStartFactsV1,
        &mut SqliteStore,
    ) -> Result<T, ResidentCommandErrorV1>,
) -> Result<T, ResidentCommandErrorV1> {
    let key = required_key(host, false)?;
    let (_lock, mut store) = open_database(database)?;
    let mut holder = ResidentKeyHolder::open(config(host, Some(database), None), key)?;
    let facts = start_facts(&store, &ResidentFileStateV1::Read(holder.facts()))?;
    act(&mut holder, &facts, &mut store)
}

/// The person keys that the database doesn't record as destroyed and the new
/// key file lacks.
fn gone_person_keys(
    store: &SqliteStore,
    holder: &ResidentKeyHolder,
) -> Result<Vec<[u8; 16]>, ResidentKeyStoreErrorV1> {
    let facts = holder.facts();
    let kept: BTreeSet<[u8; 16]> = facts.keys.iter().map(|key| key.key_id).collect();
    [
        ResidentKeyStateV1::Active,
        ResidentKeyStateV1::DestructionPending,
    ]
    .into_iter()
    .map(|state| store.resident_keys(ResidentHolderV1::Gateway, state))
    .collect::<Result<Vec<_>, _>>()
    .map(|rows| {
        rows.into_iter()
            .flatten()
            .filter(|row| matches!(row.assignment, ResidentKeyAssignmentV1::PersonData { .. }))
            .map(|row| row.key_id)
            .filter(|key_id| !kept.contains(key_id))
            .collect()
    })
}

/// Records in the database what a new key file lacks.
///
/// Its rows are recorded as lost and the revisions that no key opens now become
/// tombstones; the answer is how many those were. A person key that the new log
/// names, or that waits to be destroyed, keeps its row and its record for the
/// next start, and only its revisions and the content of its export seals go.
fn record_lost(
    store: &mut SqliteStore,
    holder: &ResidentKeyHolder,
    started: &ResidentStartedAgainV1,
) -> Result<usize, ResidentCommandErrorV1> {
    started
        .lost
        .iter()
        .try_for_each(|key_id| store.record_resident_key_lost(*key_id))
        .and_then(|()| {
            started
                .with_registry
                .iter()
                .try_fold(0, |revisions, action| {
                    store
                        .record_resident_person_key_lost(action.key_id)
                        .map(|tombstoned| revisions + tombstoned)
                })
        })
        // The keys recorded as lost are destroyed now, so these are the rest.
        .and_then(|lost| {
            gone_person_keys(store, holder).and_then(|left| {
                left.iter().try_fold(lost, |revisions, key_id| {
                    store
                        .tombstone_resident_person_revisions(*key_id)
                        .map(|tombstoned| revisions + tombstoned)
                })
            })
        })
        .or(Err(ResidentCommandErrorV1::LostNotRecorded))
}

/// Destroys the handed-out keys that a confirmed database doesn't know, no
/// more of them than the operator agreed to.
pub(super) fn confirm_database(
    host: &ResidentHostV1<'_>,
    database: &str,
    unknown_agreed: usize,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    with_facts(host, database, |holder, facts, _| {
        let unknown = holder.check_destroy_unknown(facts)?;
        if unknown > unknown_agreed {
            let refusal = ResidentStartRefusalV1::UnknownHandedOutKeys(unknown);
            return Err(ResidentKeyErrorV1::from(refusal).into());
        }
        holder
            .destroy_unknown(facts)
            .map(|destroyed| {
                ResidentOutcomeV1::done(format!(
                    "The database is confirmed: {destroyed} handed-out keys that it doesn't know are destroyed.\nNext: start the Gateway."
                ))
            })
            .map_err(ResidentCommandErrorV1::from)
    })
}

/// Starts again from a key file that the host's file key opens.
pub(super) fn start_again(
    host: &ResidentHostV1<'_>,
    database: &str,
    unknown_agreed: usize,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    with_facts(host, database, |holder, facts, store| {
        let started = holder.start_again(facts, unknown_agreed, now)?;
        let revisions = record_lost(store, holder, &started)?;
        let backup = holder.status().checking_key.map_or_else(String::new, |checking_key| {
            format!(
                "Checking key: {}\nThe copy at the second place is of the old key file and isn't overwritten: remove it. No deletion is final until a new copy is confirmed.\n",
                checking_key_text(checking_key)
            )
        });
        Ok(started_report(
            "Started again: a new key file under the same file key.",
            holder,
            (&started, revisions),
            &backup,
        ))
    })
    .map_err(|error| match error {
        ResidentCommandErrorV1::KeyFile(
            ResidentKeyErrorV1::Missing | ResidentKeyErrorV1::Unreadable,
        ) => ResidentCommandErrorV1::NeedsNewKey,
        other => other,
    })
}

/// What a new key file is called, what was recorded and what to do next.
fn started_report(
    what: &str,
    holder: &ResidentKeyHolder,
    (started, revisions): (&ResidentStartedAgainV1, usize),
    backup: &str,
) -> ResidentOutcomeV1 {
    let facts = holder.facts();
    ResidentOutcomeV1::done(format!(
        "{what}\nKey file: id {}, number {}.\nRecorded in the database as gone: {} keys and {} person keys.\nPreference and option revisions that no key opens, erased now: {revisions}.\n{backup}{AFTER_STARTING_AGAIN}",
        file_id_text(facts.file_id),
        facts.number,
        started.lost.len(),
        started.with_registry.len(),
    ))
}

/// What a command that needed no earlier run says of one that it finished.
fn earlier_run(run: &ResidentFinishedV1) -> ResidentOutcomeV1 {
    ResidentOutcomeV1 {
        report: finished_report(run, "An earlier switch-on or starting again", true),
        exit_code: RESIDENT_EARLIER_RUN_EXIT_CODE,
    }
}

/// The program's step of starting again without the old key file: writes a
/// new one under the new file key.
pub(super) fn start_again_without_old_file(
    host: &ResidentHostV1<'_>,
    database: &str,
    recovery: Option<ResidentRecoveryPublicKeyV1>,
    replace_unreadable: bool,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let keys = new_keys(host)?;
    let key_file = || config(host, Some(database), None);
    if let Some(run) = finish_unless_restored(&key_file, &keys.current)?.run {
        return Ok(earlier_run(&run));
    }
    let (_lock, mut store) = open_database(database).map_err(ResidentCommandErrorV1::refused)?;
    let given = ResidentNewFileV1 {
        new_file_key: &keys.current,
        present_file_key: keys.old.as_deref(),
        recovery,
    };
    let (holder, started) = write_anew(&store, key_file(), &given, replace_unreadable, now)
        .map_err(ResidentCommandErrorV1::refused)?;
    let revisions = record_lost(&mut store, &holder, &started)?;
    let backup = holder.status().checking_key.map_or_else(
        || "It has no backup. Set one up with set-up-backup if you want one.\n".to_owned(),
        |checking_key| {
            format!(
                "New checking key: {}\nA copy at the second place isn't overwritten: remove it. Set the place up with add-second-place, start the Gateway, and prove the new copy with open-copy and enter-check-code.\n",
                checking_key_text(checking_key)
            )
        },
    );
    let mut outcome = started_report(
        "Started again: a new key file under the new file key.",
        &holder,
        (&started, revisions),
        &backup,
    );
    outcome.report.push('\n');
    outcome.report.push_str(PUT_CREDENTIAL_IN_PLACE);
    Ok(outcome)
}

/// Writes the new key file, once the operator agreed to what it replaces.
fn write_anew(
    store: &SqliteStore,
    config: ResidentKeyConfigV1,
    given: &ResidentNewFileV1<'_>,
    replace_unreadable: bool,
    now: WallTime,
) -> Result<(ResidentKeyHolder, ResidentStartedAgainV1), ResidentCommandErrorV1> {
    let facts = start_facts(store, &ResidentFileStateV1::Missing)?;
    let replaces = ResidentKeyHolder::check_start_again_without_old_file(&config, given)?;
    if replaces != replace_unreadable {
        return Err(ResidentCommandErrorV1::LossDiffers(
            ResidentRestoreCheckV1 {
                replaces_unreadable: replaces,
                ..ResidentRestoreCheckV1::default()
            },
        ));
    }
    Ok(ResidentKeyHolder::start_again_without_old_file(
        config, given, replaces, &facts, now,
    )?)
}

/// The program's step of a restore.
pub(super) fn restore(
    host: &ResidentHostV1<'_>,
    command: &ResidentRestoreCommandV1,
    terminal: Option<&mut dyn ResidentTerminalV1>,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let keys = new_keys(host)?;
    let key_file = || config(host, Some(&command.database), Some(&command.second_place));
    if let Some(run) = ResidentKeyHolder::finish_earlier_run(key_file(), &keys.current)? {
        return Ok(finished_restore(&run));
    }
    restore_over(&key_file, command, &keys, terminal, now).map_err(ResidentCommandErrorV1::refused)
}

/// Restores over a key file that doesn't open with the new file key.
fn restore_over(
    key_file: &dyn Fn() -> ResidentKeyConfigV1,
    command: &ResidentRestoreCommandV1,
    keys: &FileKeys,
    terminal: Option<&mut dyn ResidentTerminalV1>,
    now: WallTime,
) -> Result<ResidentOutcomeV1, ResidentCommandErrorV1> {
    let (_lock, store) = open_database(&command.database)?;
    let noted = store
        .resident_key_files(ResidentHolderV1::Gateway)
        .or(Err(ResidentCommandErrorV1::Database))?;
    let given = ResidentRestoreV1 {
        new_file_key: &keys.current,
        checking_key: command.checking_key.checking_key,
        receipt: command.receipt,
        noted: &noted,
        present_file_key: keys.old.as_deref(),
    };
    let check = ResidentKeyHolder::check_restore(&key_file(), &given)?;
    if check != command.agreed {
        return Err(ResidentCommandErrorV1::LossDiffers(check));
    }
    let terminal = terminal.ok_or(ResidentCommandErrorV1::NoTerminal)?;
    let recovery_key = key_of_place(&command.second_place, command.checking_key, terminal)?;
    let restored = ResidentKeyHolder::restore(key_file(), &recovery_key, &given, check, now)?;
    Ok(restored_report(&restored, check))
}

fn restored_report(
    restored: &ResidentRestoredV1,
    check: ResidentRestoreCheckV1,
) -> ResidentOutcomeV1 {
    let lost = match (check.replaces_unreadable, check.kept_out_lost) {
        (true, _) => {
            "Keys of rooms without a backup that were only in the replaced file are lost.\n"
                .to_owned()
        }
        (false, 0) => String::new(),
        (false, lost) => {
            format!("{lost} keys of rooms without a backup were lost with the replaced file.\n")
        }
    };
    let mark = if restored.place_marked {
        ""
    } else {
        "The second place has no mark. Set it up with add-second-place.\n"
    };
    ResidentOutcomeV1::done(format!(
        "The key file is restored from the copy at the second place, under the new file key.\nNew checking key: {}\n{lost}{mark}The check code counts as not entered, so prove the copy again. Change the recovery key, which was typed on this host. Keep the old checking key until the next copy is confirmed, then destroy it. The old host has to stay switched off.\n{PUT_CREDENTIAL_IN_PLACE}",
        checking_key_text(restored.checking_key),
    ))
}

/// What a restore says of an earlier run that it finished. It is done only if
/// that run restored the copy that is named now.
fn finished_restore(run: &ResidentFinishedV1) -> ResidentOutcomeV1 {
    let Some(restore) = run.restore else {
        return earlier_run(run);
    };
    let (compared, exit_code) = match restore.named_copy {
        Some(true) => ("It was restored from the copy that you named, so your restore is done.", 0),
        Some(false) => (
            "The copy that you named isn't the one that it was restored from, so your restore wasn't made. Run it again.",
            RESIDENT_EARLIER_RUN_EXIT_CODE,
        ),
        None => (
            "The copy that you named can't be read, so it couldn't be compared. Run the restore again.",
            RESIDENT_EARLIER_RUN_EXIT_CODE,
        ),
    };
    let mark = if restore.place_marked {
        ""
    } else {
        "\nThe second place has no mark. Set it up with add-second-place."
    };
    ResidentOutcomeV1 {
        report: format!(
            "{}\n{compared}{mark}",
            finished_report(run, "An earlier restore", false)
        ),
        exit_code,
    }
}
