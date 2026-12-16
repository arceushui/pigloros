#![cfg(any(test, feature = "test-support"))]
//! Deletion interruption points, the pre-unlink identity recheck and the
//! confirmed absence.

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::super::{SubjectKeyArtifactKind, DIRECTORY_NAME};
use super::{
    DeletionStage, SubjectEncryptorLock, SubjectKeyArtifactBeginError, SubjectKeyArtifactName,
    SubjectKeyArtifactObservation, SubjectOwnerExclusiveGuard,
};
use crate::encryptor_lock_test_support::{write_private, Sandbox};
use crate::{BridgeError, UnavailableCode};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const UNAVAILABLE: BridgeError = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);
const OWNER: &str = "subject:0123456789abcdef0123456789abcdef";
const STAGES: [DeletionStage; 3] = [
    DeletionStage::Checked,
    DeletionStage::Unlinked,
    DeletionStage::DirectorySynced,
];

/// A held lock with an admitted, empty `subject-keys.v1`, and its path.
fn admitted() -> Result<(Sandbox, SubjectEncryptorLock, PathBuf), Box<dyn std::error::Error>> {
    let root = Sandbox::new()?;
    let lock = SubjectEncryptorLock::acquire(&root.0)?;
    lock.admit_artifact_directory()?;
    let directory = root.0.join("pigloros").join(DIRECTORY_NAME);
    Ok((root, lock, directory))
}

fn wrap() -> Result<SubjectKeyArtifactName, &'static str> {
    SubjectKeyArtifactName::new(SubjectKeyArtifactKind::Wrap, OWNER, 4)
        .ok_or("valid fixture name refused")
}

fn delete_observing(
    lock: &SubjectEncryptorLock,
    owner: &SubjectOwnerExclusiveGuard<'_>,
    name: &SubjectKeyArtifactName,
    after: impl FnMut(DeletionStage) -> io::Result<()>,
) -> Result<(), BridgeError> {
    lock.begin_subject_key_artifact_deletion(owner, name, &[])
        .map_err(|_| UNAVAILABLE)
        .and_then(|deletion| deletion.finish_observing(after))
}

fn fail_at(stop: DeletionStage) -> impl FnMut(DeletionStage) -> io::Result<()> {
    move |stage| {
        if stage == stop {
            Err(io::ErrorKind::Other.into())
        } else {
            Ok(())
        }
    }
}

#[test]
fn every_interruption_leaves_a_state_that_a_repeated_deletion_completes() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let (canonical, temporary) = (
        directory.join(name.canonical()),
        directory.join(name.temporary()),
    );
    write_private(&canonical, b"wrap")?;
    write_private(&temporary, b"torn wrap")?;
    let mut observed = Vec::new();
    delete_observing(&lock, &owner, &name, |stage| {
        observed.push(stage);
        Ok(())
    })?;
    assert_eq!(observed, STAGES);
    for stop in STAGES {
        write_private(&canonical, b"wrap")?;
        write_private(&temporary, b"torn wrap")?;
        assert_eq!(
            delete_observing(&lock, &owner, &name, fail_at(stop)),
            Err(UNAVAILABLE)
        );
        // Every check precedes the first unlink.
        let untouched = stop == DeletionStage::Checked;
        assert_eq!(canonical.exists(), untouched, "{stop:?}");
        assert_eq!(temporary.exists(), untouched, "{stop:?}");
        lock.delete_subject_key_artifact(&owner, &name)?;
        assert!(!canonical.exists() && !temporary.exists());
    }
    Ok(())
}

#[test]
fn a_file_substituted_after_the_checks_is_never_unlinked() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let canonical = directory.join(name.canonical());
    let moved = directory.join("moved");
    write_private(&canonical, b"checked")?;
    let result = delete_observing(&lock, &owner, &name, |stage| {
        if stage == DeletionStage::Checked {
            fs::rename(&canonical, &moved)?;
            write_private(&canonical, b"substituted")?;
        }
        Ok(())
    });
    assert_eq!(result, Err(UNAVAILABLE));
    assert_eq!(fs::read(&canonical)?, b"substituted");
    assert_eq!(fs::read(&moved)?, b"checked");
    Ok(())
}

#[test]
fn a_name_present_after_the_directory_sync_is_not_confirmed_absent() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    for reappearing in [name.canonical(), name.temporary()] {
        let path = directory.join(&reappearing);
        let result = delete_observing(&lock, &owner, &name, |stage| {
            if stage == DeletionStage::DirectorySynced {
                write_private(&path, b"reappeared")?;
            }
            Ok(())
        });
        assert_eq!(result, Err(UNAVAILABLE), "{reappearing}");
        assert_eq!(fs::read(&path)?, b"reappeared");
        fs::remove_file(&path)?;
    }
    Ok(())
}

fn observed(path: &Path) -> io::Result<SubjectKeyArtifactObservation> {
    fs::metadata(path).map(|metadata| SubjectKeyArtifactObservation {
        name: path
            .file_name()
            .map(|name| name.as_encoded_bytes().to_vec())
            .unwrap_or_default(),
        file_id: [metadata.dev(), metadata.ino()],
    })
}

#[test]
fn begin_observes_each_present_name_before_anything_is_unlinked() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let (canonical, temporary) = (
        directory.join(name.canonical()),
        directory.join(name.temporary()),
    );
    write_private(&canonical, b"wrap")?;
    write_private(&temporary, b"torn wrap")?;
    let deletion = lock.begin_subject_key_artifact_deletion(&owner, &name, &[])?;
    assert_eq!(
        deletion.observations(),
        [observed(&canonical)?, observed(&temporary)?]
    );
    assert_ne!(
        deletion.observations()[0].file_id,
        deletion.observations()[1].file_id
    );
    assert!(canonical.exists() && temporary.exists());
    deletion.finish()?;
    assert!(!canonical.exists() && !temporary.exists());
    Ok(())
}

#[test]
fn begin_observes_only_the_present_names_and_a_repeat_finds_none() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let temporary = directory.join(name.temporary());
    write_private(&temporary, b"torn wrap")?;
    let deletion = lock.begin_subject_key_artifact_deletion(&owner, &name, &[])?;
    assert_eq!(deletion.observations(), [observed(&temporary)?]);
    deletion.finish()?;
    let repeated = lock.begin_subject_key_artifact_deletion(&owner, &name, &[])?;
    assert!(repeated.observations().is_empty());
    repeated.finish()?;
    Ok(())
}

#[test]
fn dropping_a_begun_deletion_unlinks_nothing_and_releases_its_locks() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let canonical = directory.join(name.canonical());
    write_private(&canonical, b"wrap")?;
    drop(lock.begin_subject_key_artifact_deletion(&owner, &name, &[])?);
    assert_eq!(fs::read(&canonical)?, b"wrap");
    lock.delete_subject_key_artifact(&owner, &name)?;
    assert!(!canonical.exists());
    Ok(())
}

#[test]
fn begin_opens_and_observes_other_names_and_finish_deletes_them() -> TestResult {
    let (_root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let loose = directory.join("loose");
    let untouched = directory.join("untouched");
    write_private(&loose, b"wrap")?;
    write_private(&untouched, b"wrap")?;
    let deletion = lock.begin_subject_key_artifact_deletion(&owner, &name, &[b"loose".to_vec()])?;
    assert_eq!(deletion.observations(), [observed(&loose)?]);
    deletion.finish()?;
    assert!(!loose.exists());
    assert!(untouched.exists());
    Ok(())
}

#[test]
fn a_name_that_is_not_one_path_component_is_unavailable() -> TestResult {
    let (_root, lock, _directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    for other in [&b""[..], b".", b"..", b"a/b", b"a\0b", b"/etc/passwd"] {
        assert_eq!(
            lock.begin_subject_key_artifact_deletion(&owner, &wrap()?, &[other.to_vec()])
                .err(),
            Some(SubjectKeyArtifactBeginError::Unavailable),
            "{other:?}"
        );
    }
    Ok(())
}

#[test]
fn a_file_that_is_not_private_is_told_apart_from_contention() -> TestResult {
    let (root, lock, directory) = admitted()?;
    let owner = lock.try_lock_subject_owner_exclusive(OWNER)?;
    let name = wrap()?;
    let path = directory.join(name.canonical());
    write_private(&path, b"wrap")?;
    let held = fs::OpenOptions::new().read(true).write(true).open(&path)?;
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    assert_eq!(
        lock.begin_subject_key_artifact_deletion(&owner, &name, &[])
            .err(),
        Some(SubjectKeyArtifactBeginError::Unavailable)
    );
    drop(held);
    let linked = root.0.join("linked");
    fs::hard_link(&path, &linked)?;
    assert_eq!(
        lock.begin_subject_key_artifact_deletion(&owner, &name, &[])
            .err(),
        Some(SubjectKeyArtifactBeginError::NotPrivate)
    );
    fs::remove_file(&linked)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert_eq!(
        lock.begin_subject_key_artifact_deletion(&owner, &name, &[])
            .err(),
        Some(SubjectKeyArtifactBeginError::NotPrivate)
    );
    Ok(())
}
