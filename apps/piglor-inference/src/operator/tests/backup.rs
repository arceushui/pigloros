//! Switching on, the status, and the backup and its proof.

use pos_crypto::resident::text::ResidentCheckCodeTextV1;
use pos_resident_keys::ResidentKeyHolder;

use super::*;
use crate::command::key_config;
use crate::status::write_status_file;

const PROVE_IT: &str = "Next: start the inference service and the Gateway. Once they are connected, the service writes a copy there. Then stop both, open that copy on the offline machine with open-copy, and enter its check code with enter-check-code.";

#[test]
fn switching_on_writes_the_first_key_file() -> TestResult {
    let fixture = Fixture::new()?;
    let report = fixture.switch_on()?;
    let file = fixture.file(&KEY)?;
    let id = file_id_text(file.shared.file_id);
    assert_eq!(
        report,
        format!("The provenance keys are switched on: the key file is written under the new file key.\nKey file: id {id}, number 1.\n{IN_PLACE}\n{NO_PROVEN}")
    );
    assert!(file.shared.keys.is_empty() && file.host.backup.is_none());

    // The script was stopped before it put the credential in place.
    fixture.credential(OLD_CREDENTIAL, &OTHER)?;
    let again = fixture.switch_on()?;
    assert!(
        again.starts_with(&format!(
            "An earlier run had written the key file under the new file key. It is on disk now.\nKey file: id {id}, number 1, written "
        )),
        "{again}"
    );
    assert!(
        again.ends_with(&format!("UTC.\n{IN_PLACE}\n{NO_PROVEN}")),
        "{again}"
    );
    Ok(())
}

#[test]
fn a_new_looking_file_of_a_database_that_assigns_keys_is_of_a_starting_again() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let facts = fixture.switch_on_facts(ResidentSwitchOnFactsV1 {
        active_row: true,
        ..READY
    })?;
    let outcome = fixture.run(&["switch-on", &facts], &[])?;
    assert_eq!(outcome.exit_code, 81);
    assert!(outcome
        .report
        .starts_with("An earlier starting again had written the key file"));
    assert!(outcome
        .report
        .ends_with(&format!("which records them.\n{IN_PLACE}")));
    Ok(())
}

/// Each way in which a file isn't as switching on writes it.
#[test]
fn another_file_under_the_new_key_is_of_a_starting_again() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let fresh = fixture.file(&KEY)?;
    let facts = fixture.switch_on_facts(READY)?;
    let mut later = fresh.clone();
    later.shared.number = 2;
    fixture.write_file(&KEY, &later)?;
    assert_eq!(fixture.run(&["switch-on", &facts], &[])?.exit_code, 81);

    let (copied, _) = Fixture::copied()?;
    let mut with_backup = copied.file(&KEY)?;
    with_backup.shared.number = 1;
    fixture.write_file(&KEY, &with_backup)?;
    assert_eq!(fixture.run(&["switch-on", &facts], &[])?.exit_code, 81);

    let mut with_a_key = fresh;
    with_a_key
        .shared
        .keys
        .push(super::recovery::entry([7; 16])?);
    fixture.write_file(&KEY, &with_a_key)?;
    assert_eq!(fixture.run(&["switch-on", &facts], &[])?.exit_code, 81);
    Ok(())
}

#[test]
fn switching_on_is_refused_without_a_change() -> TestResult {
    let fixture = Fixture::new()?;
    let had_a_file = ResidentSwitchOnFactsV1 {
        file_noted: true,
        ..READY
    };
    let noted = fixture.switch_on_facts(had_a_file)?;
    assert_eq!(
        fixture.refused(&["switch-on", &noted])?,
        (80, OperatorErrorV1::KeyFileNoted.to_string())
    );
    let bare = fixture.switch_on_facts(ResidentSwitchOnFactsV1 {
        erasure_identity: false,
        ..READY
    })?;
    assert_eq!(
        fixture.refused(&["switch-on", &bare])?,
        (80, OperatorErrorV1::NoErasureIdentity.to_string())
    );
    assert!(!fixture.key_path().exists());

    fs::create_dir(fixture.state.path().join("provenance-keys.v1.new"))?;
    let ready = fixture.switch_on_facts(READY)?;
    assert_eq!(
        fixture.refused(&["switch-on", &ready])?,
        (
            1,
            "The key file couldn't be written. Check the disk and its free space, then run this again."
                .to_owned()
        )
    );
    fs::remove_dir(fixture.state.path().join("provenance-keys.v1.new"))?;
    assert!(!fixture.key_path().exists());

    // The facts are of another command, and then there are none.
    let other = fixture.facts(Vec::new())?;
    for facts in [other.as_str(), "/absent/facts"] {
        assert_eq!(
            fixture.refused(&["switch-on", facts])?,
            (1, OperatorErrorV1::Facts.to_string())
        );
    }

    fixture.switch_on()?;
    fixture.new_file_key()?;
    let before = fs::read(fixture.key_path())?;
    for facts in [READY, had_a_file] {
        let facts = fixture.switch_on_facts(facts)?;
        assert_eq!(
            fixture.refused(&["switch-on", &facts])?,
            (80, OperatorErrorV1::KeyFileThere.to_string())
        );
    }
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

#[test]
fn a_command_needs_the_credentials_of_its_unit() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let facts = fixture.switch_on_facts(READY)?;
    let code = check_code(&fixture)?;
    let noted = nothing_noted()?;
    let enter = ["enter-check-code", code.as_str(), noted.as_str()];
    let switch_on = ["switch-on", facts.as_str()];

    // Only a command that makes a file key may find the old one.
    fixture.credential(OLD_CREDENTIAL, &OTHER)?;
    let refused = (1, OperatorErrorV1::Credential.to_string());
    assert_eq!(fixture.refused(&enter)?, refused);
    fixture.credential("pigloros.resident-keys", &KEY)?;
    assert_eq!(fixture.refused(&switch_on)?, refused);

    for name in [CREDENTIAL, OLD_CREDENTIAL, "pigloros.resident-keys"] {
        fs::remove_file(fixture.credentials.path().join(name))?;
    }
    assert_eq!(
        fixture.refused(&enter)?,
        (1, OperatorErrorV1::NoCredential.to_string())
    );
    assert_eq!(
        fixture.refused(&switch_on)?,
        (1, OperatorErrorV1::NoNewCredential.to_string())
    );
    Ok(())
}

/// The check code of the key file, or any if it has none.
fn check_code(fixture: &Fixture) -> TestResult<String> {
    let holder = INFERENCE;
    let check_code = fixture.file(&KEY)?.shared.check_code.unwrap_or([1; 5]);
    Ok(ResidentCheckCodeTextV1 { holder, check_code }.to_text())
}

#[test]
fn the_status_names_the_last_refusal_of_the_running_service() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let stopped = fixture.done(&["status"])?;
    assert!(
        stopped.starts_with("The key file was read.\nKey file number: 1\n"),
        "{stopped}"
    );
    assert!(
        stopped.ends_with("\nCredential binding: not recorded\nThe service isn't running, or has written no status yet."),
        "{stopped}"
    );

    write_status_file(
        &fixture.host().status_file,
        "Refused start: the provenance key file is lost or old",
    )?;
    for (note, words) in [
        ("host\n", "not bound"),
        ("host+tpm2\n", "bound to a TPM when it was made"),
        ("other\n", "not recorded"),
    ] {
        fs::write(fixture.host().binding_note, note)?;
        let refused = fixture.done(&["status"])?;
        assert!(
            refused.contains(&format!(
                "\nCredential binding: {words}\nThe running service said at 20"
            )),
            "{refused}"
        );
        assert!(
            refused.ends_with(" UTC:\nRefused start: the provenance key file is lost or old"),
            "{refused}"
        );
    }

    let config = key_config(fixture.state.path(), fixture.gateway.path(), None);
    let held = ResidentKeyHolder::open(config, Zeroizing::new(KEY))?;
    let busy = fixture.done(&["status"])?;
    assert!(
        busy.starts_with("The key file is in use.\nCredential binding: "),
        "{busy}"
    );
    drop(held);

    fs::remove_file(fixture.key_path())?;
    fs::write(fixture.host().status_file, "garbage")?;
    let missing = fixture.run(&["status"], &[])?;
    assert_eq!(missing.exit_code, 1);
    assert!(missing.report.starts_with(
        "There is no provenance key file. If the keys were never switched on, switch them on first."
    ));
    assert!(missing
        .report
        .ends_with("\nThe status file of the service can't be read. Try again."));
    Ok(())
}

#[test]
fn a_backup_is_set_up_and_proven() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let [source, mount_point] = shared_memory()?;
    let place = text(fixture.place.path())?;
    assert_eq!(
        fixture.done(&["show-second-place", &place])?,
        format!("The second place passes the checks that write nothing.\nSource: {source}\nMounted at: {mount_point}\nIf that is the disk you mean, give set-up-backup or add-second-place this source and this mount point after the directory.")
    );
    assert!(fs::read_dir(fixture.place.path())?.next().is_none());

    let pair = ResidentRecoveryPairV1::generate()?;
    let public_key = pair.public_key.to_text();
    let report = fixture.set_up_backup(&public_key)?;
    let signer = fixture.signer(&KEY)?;
    assert_eq!(
        report,
        format!("The backup is set up and the second place is ready.\nChecking key: {signer}\nKeep the checking key with the recovery key, away from the database backup.\nName this directory to the service in a drop-in of piglor-inference.service, with --second-place and in ReadWritePaths.\n{PROVE_IT}\n{NO_PROVEN}")
    );

    let noted = nothing_noted()?;
    let code = check_code(&fixture)?;
    assert_eq!(
        fixture.done(&["enter-check-code", &code, &noted])?,
        "The check code is entered: the copy with this recovery key and second place is proven."
    );
    assert!(fixture.file(&KEY)?.host.check_code_entered);

    // Another second place has a new code.
    assert_eq!(
        fixture.done(&["add-second-place", &place, &source, &mount_point, &noted])?,
        format!("The second place is ready. Copies hold a new check code, which isn't entered yet.\nName this directory to the service in a drop-in of piglor-inference.service, with --second-place and in ReadWritePaths.\n{PROVE_IT}\n{NO_PROVEN}")
    );
    assert!(!fixture.file(&KEY)?.host.check_code_entered);
    assert_eq!(
        fixture.refused(&["enter-check-code", &code, &noted])?,
        (
            1,
            "That isn't the check code of this key file. Nothing was changed. Open the newest copy on the offline machine and enter the code it shows.".to_owned()
        )
    );

    assert_eq!(
        fixture.done(&["change-recovery-key", &public_key, &noted])?,
        "That is the present recovery key. Nothing was changed."
    );
    let other = ResidentRecoveryPairV1::generate()?.public_key;
    assert_eq!(
        fixture.done(&["change-recovery-key", &other.to_text(), &noted])?,
        format!("The recovery key is changed. Copies from now on are sealed to it and hold a new check code, which isn't entered yet.\nKeep the old private key until a new copy is proven, then destroy it.\n{PROVE_IT}\n{NO_PROVEN}")
    );
    let backup = fixture.file(&KEY)?.host.backup.ok_or("no backup")?;
    assert_eq!(backup.recovery_public_key, other);
    Ok(())
}

#[test]
fn a_second_place_has_to_be_the_one_that_was_shown() -> TestResult {
    let fixture = Fixture::switched_on()?;
    let [source, mount_point] = shared_memory()?;
    let place = text(fixture.place.path())?;
    let noted = nothing_noted()?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let before = fs::read(fixture.key_path())?;
    let differs = (
        1,
        format!("Refused, nothing was changed: the second place is {source}, mounted at {mount_point}, which isn't what you gave. Check that the right disk is mounted, then run this again with what show-second-place prints."),
    );
    for (source, mount_point) in [("other", mount_point.as_str()), (source.as_str(), "/other")] {
        let place = [place.as_str(), source, mount_point, &noted];
        let set_up = [&["set-up-backup", &public_key][..], &place].concat();
        let add = [&["add-second-place"][..], &place].concat();
        assert_eq!(fixture.refused(&set_up)?, differs);
        assert_eq!(fixture.refused(&add)?, differs);
    }
    // The state directory's own file system.
    let beside = text(fixture.gateway.path())?;
    let (code, words) = fixture.refused(&["show-second-place", &beside])?;
    assert_eq!(code, 1);
    assert!(words.starts_with("The second place is refused."), "{words}");
    // There is no backup yet.
    let add = ["add-second-place", &place, &source, &mount_point, &noted];
    assert_eq!(
        fixture.refused(&add)?,
        (
            1,
            "There is no backup. Set one up first with set-up-backup.".to_owned()
        )
    );
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}

/// The mark can't be written, so the backup has no second place yet.
#[test]
fn a_backup_without_its_place_still_shows_the_checking_key() -> TestResult {
    let fixture = Fixture::switched_on()?;
    fs::create_dir(fixture.place.path().join("provenance-keys.v1.place.new"))?;
    let [source, mount_point] = shared_memory()?;
    let place = text(fixture.place.path())?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let noted = nothing_noted()?;
    let (code, words) = fixture.refused(&[
        "set-up-backup",
        &public_key,
        &place,
        &source,
        &mount_point,
        &noted,
    ])?;
    let signer = fixture.signer(&KEY)?;
    assert_eq!(code, 1);
    assert!(
        words.starts_with(
            "The backup is set up, but the second place isn't. The second place is refused."
        ),
        "{words}"
    );
    assert!(
        words.ends_with(&format!("\nChecking key: {signer}\nPut that right, then run show-second-place and add-second-place.")),
        "{words}"
    );
    Ok(())
}

/// No command changes a key file that is older than the database says.
#[test]
fn an_old_key_file_is_changed_by_no_command() -> TestResult {
    let (fixture, _) = Fixture::copied()?;
    let file_id = fixture.file(&KEY)?.shared.file_id;
    let later = ResidentNotedV1::Last {
        file_id,
        number: 99,
    };
    let noted = noted_text(later)?;
    let code = check_code(&fixture)?;
    let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
    let [source, mount_point] = shared_memory()?;
    let place = text(fixture.place.path())?;
    let before = fs::read(fixture.key_path())?;
    for command in [
        &["enter-check-code", &code, &noted][..],
        &["change-recovery-key", &public_key, &noted],
        &["add-second-place", &place, &source, &mount_point, &noted],
        &[
            "set-up-backup",
            &public_key,
            &place,
            &source,
            &mount_point,
            &noted,
        ],
    ] {
        let (code, words) = fixture.refused(command)?;
        assert_eq!(code, 1);
        assert!(
            words.starts_with("The Gateway's database notes a later number for this key file"),
            "{words}"
        );
    }
    assert_eq!(fs::read(fixture.key_path())?, before);
    Ok(())
}
