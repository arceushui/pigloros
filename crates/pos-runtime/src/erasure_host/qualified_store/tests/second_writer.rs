#![cfg(any(test, feature = "test-support"))]
//! A second process commits to the installed store through the owner's real
//! composition path; the host stays Ready and its senders keep working.
//!
//! The second process is this test binary, re-executed with a role in its
//! environment and an exact filter for `child_entry`. It commits one write,
//! closes its store and releases its retired roots, then exits.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use pos_core::{
    ConsentAuthority, ConsentAuthorityOriginV1, CoreError, EntityId, ErasureProtectedOperationV1,
    Hash, PublicKey,
};
use pos_store::owner_store_binding::{
    OwnerStoreContextV1, ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1,
};
use pos_store::owner_store_composition::{release_retired_roots_in, OwnerStoreRootGuardV1};
use pos_store::owner_store_mode_lock::OwnerStoreModeLockKindV1;
use pos_store::sqlite::owner_store_adapters::{
    add_owned_root_timeline, register_owner_signing_key,
};

use super::{open, Fixture, TestResult, MAIN};
use crate::erasure_host::{ErasureExecutionHostV1, ErasureHostStatusV1};

const ROLE: &str = "PIGLOROS_SECOND_WRITER_ROLE";
const DIRECTORY: &str = "PIGLOROS_SECOND_WRITER_DIRECTORY";
const ROOT: &str = "root";
const REGISTER: &str = "register-";

pub(super) fn derived<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0_u8; N];
    blake3::Hasher::new()
        .update(label.as_bytes())
        .finalize_xof()
        .fill(&mut out);
    out
}

pub(super) fn refused<E: std::fmt::Debug>(error: E) -> String {
    format!("{error:?}")
}

/// The child half: a normal run of the test binary has no role and passes at once.
#[test]
fn child_entry() -> TestResult {
    let Ok(role) = std::env::var(ROLE) else {
        return Ok(());
    };
    commit(&PathBuf::from(std::env::var(DIRECTORY)?), &role)
}

#[derive(Clone, Copy)]
enum WriteV1 {
    Root,
    Register(u64),
}

fn parse(role: &str) -> Result<WriteV1, String> {
    if role == ROOT {
        return Ok(WriteV1::Root);
    }
    role.strip_prefix(REGISTER)
        .and_then(|digits| digits.parse::<u64>().ok())
        .map(WriteV1::Register)
        .ok_or_else(|| format!("unknown second writer role {role}"))
}

fn commit(directory: &Path, role: &str) -> TestResult {
    let write = parse(role)?;
    let mut store = open_store(directory)?;
    apply(&mut store, write)?;
    finish(store, directory)
}

pub(super) fn open_store(directory: &Path) -> Result<QualifiedSqliteStoreV1, String> {
    OwnerStoreRootGuardV1::lock_lease_free(directory, MAIN, OwnerStoreModeLockKindV1::Shared)
        .map_err(refused)?
        .open(Arc::new(OwnerStoreContextV1::default()))
        .map(|composed| composed.store)
        .map_err(refused)
}

fn write_once(
    binding: &mut ProtectedStoreFileBindingV1<'_>,
    write: WriteV1,
) -> Result<(), CoreError> {
    match write {
        WriteV1::Root => add_owned_root_timeline(binding, EntityId::new()).map(drop),
        WriteV1::Register(epoch) => register_owner_signing_key(
            binding,
            epoch,
            Hash::from_bytes(derived::<32>(&format!("second-writer-material-{epoch}"))),
            PublicKey::from_bytes(derived::<32>(&format!("second-writer-public-{epoch}"))),
        )
        .map(drop),
    }
}

fn apply(store: &mut QualifiedSqliteStoreV1, write: WriteV1) -> TestResult {
    store
        .guarded(|binding| write_once(binding, write))
        .map_err(refused)?
        .map_err(refused)?;
    Ok(())
}

fn finish(store: QualifiedSqliteStoreV1, directory: &Path) -> TestResult {
    store.close().map_err(refused)?;
    release_retired_roots_in(directory);
    Ok(())
}

fn run_second_writer(directory: &Path, role: &str) -> TestResult {
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "erasure_host::qualified_store::tests::second_writer::child_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env(DIRECTORY, directory)
        .stdin(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("second writer {role} failed: {status}").into())
    }
}

fn baseline_moved(host: &ErasureExecutionHostV1) -> Result<bool, String> {
    host.store
        .host_store_ref()
        .inventory_baseline_moved()
        .map_err(refused)
}

fn no_sleep(_: Duration) {}

#[test]
fn a_commit_that_leaves_the_inventory_unchanged_moves_the_baseline_without_harming_the_host(
) -> TestResult {
    let fixture = Fixture::new()?;
    let (view, generation) = fixture.view()?;
    let generation = generation.ok_or("a leased composition carries a generation")?;
    let mut host = open(view)?;
    let fenced = host.command_sender()?.create_timeline("fenced")?.id();
    let inventory = host.ready_generation()?;
    assert_eq!(baseline_moved(&host), Ok(false));

    run_second_writer(fixture.directory.path(), "register-1")?;
    assert_eq!(baseline_moved(&host), Ok(true));
    {
        let mut sender = host.command_sender()?;
        let mut ran = false;
        sender.with_protected_effect_fence(
            fenced,
            ErasureProtectedOperationV1::Read,
            &mut |_| ran = true,
        )?;
        assert!(ran);
    }
    assert_eq!(baseline_moved(&host), Ok(false));

    run_second_writer(fixture.directory.path(), "register-2")?;
    assert_eq!(baseline_moved(&host), Ok(true));
    {
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let mut sender = host.read_sender()?;
        let seen = sender.read_in_consent_snapshot(&authority, &mut no_sleep, |store| {
            store.list_timelines().map(|rows| rows.len())
        });
        assert!(matches!(seen, Ok(1)));
    }

    run_second_writer(fixture.directory.path(), "register-3")?;
    {
        let journal = host
            .command_sender()?
            .consent_revocation_journal()?
            .ok_or("the view carries a journal")?;
        assert_eq!(journal.verify(generation, &mut no_sleep), Ok(()));
    }
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(host.ready_generation()?, inventory);
    host.close().map_err(|_| "close")?;
    Ok(())
}

#[test]
fn a_root_timeline_added_by_the_second_writer_gives_the_next_sender_a_new_generation() -> TestResult
{
    let fixture = Fixture::new()?;
    let (view, _) = fixture.view()?;
    let mut host = open(view)?;
    let inventory = host.ready_generation()?;

    run_second_writer(fixture.directory.path(), ROOT)?;
    assert_eq!(baseline_moved(&host), Ok(true));
    let timelines = host.read_sender()?.timelines()?;
    assert_eq!(timelines.len(), 1);
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_ne!(host.ready_generation()?, inventory);
    assert_eq!(baseline_moved(&host), Ok(false));
    host.close().map_err(|_| "close")?;
    Ok(())
}
