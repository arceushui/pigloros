#![cfg(any(test, feature = "test-support"))]
//! First-ledger creation through public test APIs.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};

use pos_crypto::subject_nonce_ledger::{SubjectNonceLedgerV1, MAX_SUBJECT_NONCE_LEDGER_BYTES};
use pos_owner_bridge::encryptor_lock::linux::SubjectEncryptorLock;
use pos_owner_bridge::{BridgeError, UnavailableCode};

pub mod support;
use support::{write_private, Sandbox};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LEDGER: &str = "subject-nonce-ledger.v1";
const TEMPORARY: &str = "subject-nonce-ledger.v1.tmp";
const UNAVAILABLE: BridgeError = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);

fn empty_image() -> TestResult<Vec<u8>> {
    Ok(SubjectNonceLedgerV1::new(Vec::new())?.as_bytes().to_vec())
}

#[test]
fn an_absent_ledger_is_created_exactly_once_with_the_private_file_checks() -> TestResult {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire(&root.0)?;
    let leaf = root.0.join("pigloros");
    let image = empty_image()?;
    assert_eq!(guard.provision_nonce_ledger_if_absent(&image), Ok(true));
    assert_eq!(guard.read_nonce_ledger_bytes()?, image);
    let metadata = fs::metadata(leaf.join(LEDGER))?;
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(metadata.nlink(), 1);
    assert!(!leaf.join(TEMPORARY).exists());
    assert_eq!(guard.provision_nonce_ledger_if_absent(&image), Ok(false));
    assert_eq!(guard.read_nonce_ledger_bytes()?, image);
    assert_eq!(
        SubjectEncryptorLock::acquire(&root.0).err(),
        Some(UNAVAILABLE)
    );
    Ok(())
}

#[test]
fn a_present_ledger_is_never_replaced_whatever_it_holds() -> TestResult {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire(&root.0)?;
    let path = root.0.join("pigloros").join(LEDGER);
    write_private(&path, b"not a ledger")?;
    assert_eq!(
        guard.provision_nonce_ledger_if_absent(&empty_image()?),
        Ok(false)
    );
    assert_eq!(fs::read(&path)?, b"not a ledger");
    Ok(())
}

#[test]
fn a_symlink_at_the_ledger_name_counts_as_present_and_is_left_alone() -> TestResult {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire(&root.0)?;
    let path = root.0.join("pigloros").join(LEDGER);
    symlink(root.0.join("missing-target"), &path)?;
    assert_eq!(
        guard.provision_nonce_ledger_if_absent(&empty_image()?),
        Ok(false)
    );
    assert!(fs::symlink_metadata(&path)?.file_type().is_symlink());
    assert!(!root.0.join("missing-target").exists());
    Ok(())
}

#[test]
fn an_oversized_image_creates_nothing() -> TestResult {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire(&root.0)?;
    let oversized = vec![0_u8; MAX_SUBJECT_NONCE_LEDGER_BYTES + 1];
    assert_eq!(
        guard.provision_nonce_ledger_if_absent(&oversized),
        Err(UNAVAILABLE)
    );
    let leaf = root.0.join("pigloros");
    assert!(!leaf.join(LEDGER).exists());
    assert!(!leaf.join(TEMPORARY).exists());
    Ok(())
}

#[test]
fn a_blocked_temporary_slot_refuses_and_creates_no_ledger() -> TestResult {
    let root = Sandbox::new()?;
    let guard = SubjectEncryptorLock::acquire(&root.0)?;
    let leaf = root.0.join("pigloros");
    fs::create_dir(leaf.join(TEMPORARY))?;
    assert_eq!(
        guard.provision_nonce_ledger_if_absent(&empty_image()?),
        Err(UNAVAILABLE)
    );
    assert!(!leaf.join(LEDGER).exists());
    Ok(())
}
