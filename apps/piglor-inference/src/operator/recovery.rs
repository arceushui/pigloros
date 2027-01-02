//! Switching on, confirming a database, starting again and restoring.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use pos_core::WallTime;
use pos_crypto::resident::channel::ResidentLostKeysV1;
use pos_crypto::resident::copy::{verify_resident_copy_v1, MAX_RESIDENT_COPY_BYTES};
use pos_crypto::resident::keys::{ResidentRecoveryKeyV1, ResidentRecoveryPublicKeyV1};
use pos_resident_keys::terminal::{typed_recovery_key, ResidentTerminalV1};
use pos_resident_keys::{
    resident_utc_text, ResidentFileFactsV1, ResidentFinishedV1, ResidentKeyConfigV1,
    ResidentKeyErrorV1, ResidentKeyHolder, ResidentNewFileV1, ResidentRestoreCheckV1,
    ResidentRestoreV1, ResidentRestoredV1, ResidentStartRefusalV1, ResidentStartedAgainV1,
};

use super::backup::opened;
use super::handed::{start_facts, switch_on_facts};
use super::words::OperatorErrorV1;
use super::{OutcomeV1, RestoreV1, Result, EARLIER_RUN_EXIT_CODE, INFERENCE};
use crate::command::{key_config, InferenceHostV1};
use crate::credentials::{file_keys, FileKeyV1, FileKeysV1};
use crate::status::{checking_key_text, NO_PROVEN_BACKUP};

const PUT_CREDENTIAL_IN_PLACE: &str =
    "The new credential has to be put in place before the service starts; the script does that.";

const AFTER_STARTING_AGAIN: &str = "The Gateway's database has to record the lost keys before the next start; the script does that.\nAfter starting both services, note the new receipt and back up the database.";

/// The copy's name at the second place.
const COPY: &str = "provenance-keys.v1.copy";

/// The new file key of a command that writes the key file under it, and the
/// one that the host had.
fn new_keys(host: &InferenceHostV1) -> Result<FileKeysV1> {
    file_keys(host.credential_directory.as_deref(), true)
        .map_err(|_| OperatorErrorV1::Credential)?
        .ok_or(OperatorErrorV1::NoNewCredential)
}

fn config(host: &InferenceHostV1, second_place: Option<&Path>) -> ResidentKeyConfigV1 {
    key_config(
        &host.state_directory,
        &host.gateway_state_directory,
        second_place,
    )
}

/// The 32 hexadecimal digits of a file id.
fn file_id_text(file_id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(file_id))
}

/// Names the key file that an earlier run of `what` wrote. `lost_keys` says
/// that the database may not have recorded the keys that the file lacks.
fn finished_report(run: &ResidentFinishedV1, what: &str, lost_keys: bool) -> String {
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

/// What a command that needed no earlier run says of one that it finished.
fn earlier_run(run: &ResidentFinishedV1, what: &str) -> OutcomeV1 {
    OutcomeV1::with_code(finished_report(run, what, true), EARLIER_RUN_EXIT_CODE)
}

/// What opening the key file with the new file key answers.
type There = std::result::Result<ResidentFileFactsV1, ResidentKeyErrorV1>;

/// Finishes an earlier run that wrote the key file under the new file key,
/// but refuses while that run was a restore that isn't finished. Also says
/// what the new file key opened before.
fn finish_unless_restored(
    host: &InferenceHostV1,
    key: &FileKeyV1,
) -> Result<(There, Option<ResidentFinishedV1>)> {
    let there =
        ResidentKeyHolder::open(config(host, None), key.clone()).map(|holder| holder.facts());
    // A file that can't be looked at now isn't finished unseen.
    if matches!(there, Err(ResidentKeyErrorV1::Busy)) {
        return Err(ResidentKeyErrorV1::Busy.into());
    }
    if there.as_ref().is_ok_and(|facts| facts.just_restored) {
        return Err(OperatorErrorV1::RestoreUnfinished);
    }
    ResidentKeyHolder::finish_earlier_run(config(host, None), key)
        .map(|run| (there, run))
        .map_err(Into::into)
}

/// Whether a file is as switching on writes it.
const fn is_switched_on(facts: &ResidentFileFactsV1) -> bool {
    facts.number == 1 && facts.keys.is_empty() && facts.log.is_empty() && !facts.backup
}

/// Finishes an earlier run, or writes the first key file under the new file
/// key.
pub(super) fn switch_on(host: &InferenceHostV1, facts: &Path) -> Result<OutcomeV1> {
    let keys = new_keys(host)?;
    let (there, run) = finish_unless_restored(host, &keys.current)?;
    let store = switch_on_facts(facts)?;
    if let Some(run) = run {
        // A starting again may leave a file like a new one, but not a
        // database that assigns no key.
        let switched_on = !store.active_row && there.as_ref().is_ok_and(is_switched_on);
        return Ok(if switched_on {
            let report = finished_report(&run, "An earlier run", false);
            OutcomeV1::done(format!("{report}\n{NO_PROVEN_BACKUP}"))
        } else {
            earlier_run(&run, "An earlier starting again")
        });
    }
    // A file that is there is refused by the writing of a new one instead.
    if store.file_noted && matches!(there, Err(ResidentKeyErrorV1::Missing)) {
        return Err(OperatorErrorV1::KeyFileNoted);
    }
    if !store.erasure_identity {
        return Err(OperatorErrorV1::NoErasureIdentity);
    }
    ResidentKeyHolder::create(config(host, None), keys.current, None)
        .map(|holder| {
            let facts = holder.facts();
            OutcomeV1::done(format!(
                "The provenance keys are switched on: the key file is written under the new file key.\nKey file: id {}, number {}.\n{PUT_CREDENTIAL_IN_PLACE}\n{NO_PROVEN_BACKUP}",
                file_id_text(facts.file_id),
                facts.number,
            ))
        })
        .map_err(|error| match error {
            ResidentKeyErrorV1::Exists => OperatorErrorV1::KeyFileThere,
            other => OperatorErrorV1::KeyFile(other),
        })
}

/// Destroys the handed-out keys that a confirmed database doesn't know, no
/// more of them than the operator agreed to.
pub(super) fn confirm_database(
    host: &InferenceHostV1,
    facts: &Path,
    unknown_agreed: usize,
) -> Result<OutcomeV1> {
    let facts = start_facts(facts)?;
    let mut holder = opened(host, None)?;
    let unknown = holder.check_destroy_unknown(&facts)?;
    if unknown > unknown_agreed {
        let refusal = ResidentStartRefusalV1::UnknownHandedOutKeys(unknown);
        return Err(ResidentKeyErrorV1::from(refusal).into());
    }
    holder
        .destroy_unknown(&facts)
        .map(|destroyed| {
            OutcomeV1::done(format!(
                "The database is confirmed: {destroyed} handed-out keys that it doesn't know are destroyed.\nNext: start the inference service and the Gateway."
            ))
        })
        .map_err(Into::into)
}

/// Says what starting again wrote, with the list of the lost keys.
fn started(
    what: &str,
    holder: &ResidentKeyHolder,
    started: ResidentStartedAgainV1,
    advice: &str,
) -> Result<OutcomeV1> {
    let facts = holder.facts();
    let lost = ResidentLostKeysV1 {
        key_ids: started.lost,
    };
    let report = format!(
        "{what}\nKey file: id {}, number {}.\nLost keys: {}.\n{advice}{AFTER_STARTING_AGAIN}",
        file_id_text(facts.file_id),
        facts.number,
        lost.key_ids.len(),
    );
    lost.to_bytes()
        .map(|lost| OutcomeV1 {
            lost: Some(lost),
            ..OutcomeV1::done(report)
        })
        .or(Err(OperatorErrorV1::NotHandedOver))
}

/// Starts again from a key file that the host's file key opens.
pub(super) fn start_again(
    host: &InferenceHostV1,
    facts: &Path,
    unknown_agreed: usize,
    now: WallTime,
) -> Result<OutcomeV1> {
    let facts = start_facts(facts)?;
    let mut holder = opened(host, None).map_err(|error| match error {
        OperatorErrorV1::KeyFile(ResidentKeyErrorV1::Missing | ResidentKeyErrorV1::Unreadable) => {
            OperatorErrorV1::NeedsNewKey
        }
        other => other,
    })?;
    let again = holder.start_again(&facts, unknown_agreed, now)?;
    let backup = holder.status().checking_key.map_or_else(String::new, |checking_key| {
        format!(
            "Checking key: {}\nThe copy at the second place is of the old key file and isn't overwritten: remove it. No deletion is final until a new copy is confirmed.\n",
            checking_key_text(checking_key)
        )
    });
    started(
        "Started again: a new key file under the same file key.",
        &holder,
        again,
        &backup,
    )
}

/// Starts again without the old key file: writes a new one under the new file
/// key.
pub(super) fn start_again_without_old_file(
    host: &InferenceHostV1,
    facts: &Path,
    recovery: Option<ResidentRecoveryPublicKeyV1>,
    replace_unreadable: bool,
    now: WallTime,
) -> Result<OutcomeV1> {
    let keys = new_keys(host)?;
    let (_, run) = finish_unless_restored(host, &keys.current)?;
    if let Some(run) = run {
        let what = "An earlier switch-on or starting again";
        return Ok(earlier_run(&run, what));
    }
    let given = ResidentNewFileV1 {
        new_file_key: &keys.current,
        present_file_key: keys.old.as_deref(),
        recovery,
    };
    let (holder, again) = write_anew(host, facts, &given, replace_unreadable, now)
        .map_err(OperatorErrorV1::refused)?;
    let backup = holder.status().checking_key.map_or_else(
        || "It has no backup. Set one up with set-up-backup if you want one.\n".to_owned(),
        |checking_key| {
            format!(
                "New checking key: {}\nA copy at the second place isn't overwritten: remove it. Set the place up with add-second-place, start both services, and prove the new copy with open-copy and enter-check-code.\n",
                checking_key_text(checking_key)
            )
        },
    );
    started(
        "Started again: a new key file under the new file key.",
        &holder,
        again,
        &format!("{backup}{PUT_CREDENTIAL_IN_PLACE}\n"),
    )
}

/// Writes the new key file, once the operator agreed to what it replaces.
fn write_anew(
    host: &InferenceHostV1,
    facts: &Path,
    given: &ResidentNewFileV1<'_>,
    replace_unreadable: bool,
    now: WallTime,
) -> Result<(ResidentKeyHolder, ResidentStartedAgainV1)> {
    let facts = start_facts(facts)?;
    let config = config(host, None);
    let replaces = ResidentKeyHolder::check_start_again_without_old_file(&config, given)?;
    if replaces != replace_unreadable {
        return Err(OperatorErrorV1::LossDiffers(ResidentRestoreCheckV1 {
            replaces_unreadable: replaces,
            ..ResidentRestoreCheckV1::default()
        }));
    }
    ResidentKeyHolder::start_again_without_old_file(config, given, replaces, &facts, now)
        .map_err(Into::into)
}

/// Restores the key file from the copy at the second place, under the new file
/// key.
pub(super) fn restore(
    host: &InferenceHostV1,
    command: &RestoreV1,
    terminal: Option<&mut dyn ResidentTerminalV1>,
    now: WallTime,
) -> Result<OutcomeV1> {
    let keys = new_keys(host)?;
    let config = || config(host, Some(&command.second_place));
    if let Some(run) = ResidentKeyHolder::finish_earlier_run(config(), &keys.current)? {
        return Ok(finished_restore(&run));
    }
    restore_over(&config, command, &keys, terminal, now).map_err(OperatorErrorV1::refused)
}

/// Restores over a key file that doesn't open with the new file key.
fn restore_over(
    config: &dyn Fn() -> ResidentKeyConfigV1,
    command: &RestoreV1,
    keys: &FileKeysV1,
    terminal: Option<&mut dyn ResidentTerminalV1>,
    now: WallTime,
) -> Result<OutcomeV1> {
    let given = ResidentRestoreV1 {
        new_file_key: &keys.current,
        checking_key: command.checking_key,
        receipt: command.receipt,
        noted: &command.noted,
        present_file_key: keys.old.as_deref(),
    };
    let check = ResidentKeyHolder::check_restore(&config(), &given)?;
    if check != command.agreed {
        return Err(OperatorErrorV1::LossDiffers(check));
    }
    let terminal = terminal.ok_or(OperatorErrorV1::NoTerminal)?;
    let recovery_key = recovery_key_of(command, terminal)?;
    ResidentKeyHolder::restore(config(), &recovery_key, &given, check, now)
        .map(|restored| restored_report(&restored, check))
        .map_err(Into::into)
}

/// The private recovery key that the copy is sealed to, typed at most three
/// times.
fn recovery_key_of(
    command: &RestoreV1,
    terminal: &mut dyn ResidentTerminalV1,
) -> Result<ResidentRecoveryKeyV1> {
    let mut bytes = Vec::new();
    let header = File::open(command.second_place.join(COPY))
        .and_then(|file| {
            file.take(MAX_RESIDENT_COPY_BYTES as u64)
                .read_to_end(&mut bytes)
        })
        .ok()
        .and_then(|_| verify_resident_copy_v1(&bytes, INFERENCE, command.checking_key).ok())
        .ok_or(OperatorErrorV1::CopyGone)?;
    typed_recovery_key(terminal, |key| {
        key.public_key().id() == header.recovery_key_id
    })?
    .ok_or(OperatorErrorV1::WrongRecoveryKey)
}

pub(super) fn restored_report(
    restored: &ResidentRestoredV1,
    check: ResidentRestoreCheckV1,
) -> OutcomeV1 {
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
    OutcomeV1::done(format!(
        "The key file is restored from the copy at the second place, under the new file key.\nNew checking key: {}\n{lost}{mark}The check code counts as not entered, so prove the copy again. Change the recovery key, which was typed on this host. Keep the old checking key until the next copy is confirmed, then destroy it. The old host has to stay switched off.\n{PUT_CREDENTIAL_IN_PLACE}",
        checking_key_text(restored.checking_key),
    ))
}

/// What a restore says of an earlier run that it finished. It is done only if
/// that run restored the copy that is named now.
pub(super) fn finished_restore(run: &ResidentFinishedV1) -> OutcomeV1 {
    let Some(restore) = run.restore else {
        return earlier_run(run, "An earlier switch-on or starting again");
    };
    let (compared, exit_code) = match restore.named_copy {
        Some(true) => ("It was restored from the copy that you named, so your restore is done.", 0),
        Some(false) => (
            "The copy that you named isn't the one that it was restored from, so your restore wasn't made. Run it again.",
            EARLIER_RUN_EXIT_CODE,
        ),
        None => (
            "The copy that you named can't be read, so it couldn't be compared. Run the restore again.",
            EARLIER_RUN_EXIT_CODE,
        ),
    };
    let mark = if restore.place_marked {
        ""
    } else {
        "\nThe second place has no mark. Set it up with add-second-place."
    };
    OutcomeV1::with_code(
        format!(
            "{}\n{compared}{mark}",
            finished_report(run, "An earlier restore", false)
        ),
        exit_code,
    )
}
