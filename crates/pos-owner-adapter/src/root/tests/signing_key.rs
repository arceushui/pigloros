//! The owner signing key file: creation, reload, refusals and the registered
//! identity check.

use std::os::unix::fs::symlink;

use super::*;
use crate::root::signing_key::SIGNING_KEY_FILE_NAME;

fn key_path(fixture: &Fixture) -> std::path::PathBuf {
    fixture.leaf().join(SIGNING_KEY_FILE_NAME)
}

fn load(fixture: &Fixture, epoch: u64) -> TestResult<Result<SigningKeyMaterial, OwnerRootErrorV1>> {
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    let loaded = root.load_or_create_signing_identity(epoch);
    root.close()?;
    Ok(loaded)
}

fn refused_with(fixture: &Fixture, epoch: u64) -> TestResult<Option<OwnerRootErrorV1>> {
    Ok(load(fixture, epoch)?.err())
}

fn set_mode(path: &Path, mode: u32) -> TestResult {
    Ok(fs::set_permissions(path, Permissions::from_mode(mode))?)
}

fn mode_of(path: &Path) -> TestResult<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

fn seeded(fixture: &Fixture) -> TestResult {
    load(fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    Ok(())
}

#[test]
fn first_use_creates_a_private_key_and_registers_it_and_later_runs_load_it() -> TestResult {
    let fixture = installed(true)?;
    let first = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    let path = key_path(&fixture);
    assert_eq!(mode_of(&path)?, 0o600);
    assert_eq!(fs::metadata(&path)?.len(), 32);
    assert!(!fixture.leaf().join("owner-signing-key.v1.new").exists());
    let second = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    assert_eq!(first.material_digest(), second.material_digest());
    assert_eq!(
        first.public_verification_key(),
        second.public_verification_key()
    );
    Ok(())
}

#[test]
fn a_leftover_temporary_file_does_not_block_first_use() -> TestResult {
    let fixture = installed(true)?;
    OwnerRootV1::compose(&fixture.paths())?.close()?;
    fs::write(fixture.leaf().join("owner-signing-key.v1.new"), b"partial")?;
    seeded(&fixture)?;
    assert_eq!(fs::metadata(key_path(&fixture))?.len(), 32);
    assert!(!fixture.leaf().join("owner-signing-key.v1.new").exists());
    Ok(())
}

#[test]
fn a_wrong_mode_is_refused_and_left_in_place() -> TestResult {
    let fixture = installed(true)?;
    seeded(&fixture)?;
    let path = key_path(&fixture);
    let before = fs::read(&path)?;
    set_mode(&path, 0o640)?;
    assert_eq!(
        refused_with(&fixture, 1)?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert_eq!(mode_of(&path)?, 0o640);
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn a_wrong_size_is_refused_and_left_in_place() -> TestResult {
    let fixture = installed(true)?;
    seeded(&fixture)?;
    let path = key_path(&fixture);
    fs::write(&path, [7; 31])?;
    set_mode(&path, 0o600)?;
    assert_eq!(
        refused_with(&fixture, 1)?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    assert_eq!(fs::read(&path)?, vec![7; 31]);
    Ok(())
}

#[test]
fn a_symlink_a_directory_and_a_second_link_are_refused() -> TestResult {
    let fixture = installed(true)?;
    seeded(&fixture)?;
    let path = key_path(&fixture);
    let moved = fixture.leaf().join("moved");
    fs::rename(&path, &moved)?;
    symlink(&moved, &path)?;
    assert_eq!(
        refused_with(&fixture, 1)?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    assert_eq!(
        refused_with(&fixture, 1)?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    fs::remove_dir(&path)?;
    fs::rename(&moved, &path)?;
    fs::hard_link(&path, fixture.leaf().join("second-link"))?;
    assert_eq!(
        refused_with(&fixture, 1)?,
        Some(OwnerRootErrorV1::InterfaceUnavailable)
    );
    Ok(())
}

#[test]
fn a_lost_key_file_is_not_recreated_at_the_same_or_a_later_epoch() -> TestResult {
    let fixture = installed(true)?;
    seeded(&fixture)?;
    fs::remove_file(key_path(&fixture))?;
    for epoch in [1, 2] {
        assert_eq!(
            refused_with(&fixture, epoch)?,
            Some(OwnerRootErrorV1::SigningIdentityRefused)
        );
        assert!(!key_path(&fixture).exists());
        assert!(!fixture.leaf().join("owner-signing-key.v1.new").exists());
    }
    Ok(())
}

#[test]
fn a_key_that_differs_from_the_registered_identity_is_refused() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    root.register_signing_identity(1, &signing_material())?;
    fs::write(key_path(&fixture), derived::<32>("placed owner key"))?;
    set_mode(&key_path(&fixture), 0o600)?;
    assert_eq!(
        root.load_or_create_signing_identity(1).err(),
        Some(OwnerRootErrorV1::SigningIdentityRefused)
    );
    root.close()?;
    Ok(())
}

#[test]
fn a_new_epoch_registers_the_same_key() -> TestResult {
    let fixture = installed(true)?;
    let first = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    let second = load(&fixture, 2)?.map_err(|error| format!("{error:?}"))?;
    assert_eq!(first.material_digest(), second.material_digest());
    Ok(())
}

#[test]
fn epoch_zero_is_refused_by_the_registry() -> TestResult {
    let fixture = installed(true)?;
    assert_eq!(
        refused_with(&fixture, 0)?,
        Some(OwnerRootErrorV1::SigningIdentityRefused)
    );
    Ok(())
}

#[test]
fn an_unwritable_leaf_refuses_creation() -> TestResult {
    let fixture = installed(true)?;
    let mut root = OwnerRootV1::compose(&fixture.paths())?;
    set_mode(&fixture.leaf(), 0o500)?;
    let refused = root.load_or_create_signing_identity(1).err();
    set_mode(&fixture.leaf(), 0o700)?;
    root.close()?;
    assert_eq!(refused, Some(OwnerRootErrorV1::InterfaceUnavailable));
    assert!(!key_path(&fixture).exists());
    Ok(())
}

#[test]
fn a_second_link_left_by_an_interrupted_create_is_removed_on_the_next_load() -> TestResult {
    let fixture = installed(true)?;
    let first = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    let temporary = fixture.leaf().join("owner-signing-key.v1.new");
    fs::hard_link(key_path(&fixture), &temporary)?;
    let second = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    assert_eq!(first.material_digest(), second.material_digest());
    assert!(!temporary.exists());
    Ok(())
}

#[test]
fn epoch_zero_keeps_the_key_and_a_later_epoch_registers_the_same_key() -> TestResult {
    let fixture = installed(true)?;
    assert_eq!(
        refused_with(&fixture, 0)?,
        Some(OwnerRootErrorV1::SigningIdentityRefused)
    );
    let kept = fs::read(key_path(&fixture))?;
    let loaded = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    assert_eq!(fs::read(key_path(&fixture))?, kept);
    let reloaded = load(&fixture, 1)?.map_err(|error| format!("{error:?}"))?;
    assert_eq!(loaded.material_digest(), reloaded.material_digest());
    Ok(())
}
