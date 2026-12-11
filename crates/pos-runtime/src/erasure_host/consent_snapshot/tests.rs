#![cfg(target_os = "linux")]
use super::super::ErasureExecutionHostV1;
use super::ConsentSnapshotReadErrorV1 as Refused;
use super::ErasureHostErrorV1;
use pos_core::store::EventStore;
use pos_core::{
    ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, ErasureRecoveryLimitsV1,
    ErasureReferenceV1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use std::cell::Cell;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const QUARANTINED: ConsentAuthorityStateV1 =
    ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown);

fn no_sleep(_: Duration) {}

fn leased(generation: u64) -> Result<ConsentAuthority, Box<dyn std::error::Error>> {
    let generation = ConsentLeaseGenerationV1::new(generation).ok_or("zero generation")?;
    Ok(ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(
        generation,
    )))
}

fn unshared() -> ConsentAuthority {
    ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)
}

fn memory_host() -> Result<ErasureExecutionHostV1, ErasureHostErrorV1> {
    ErasureExecutionHostV1::recover_verified_empty(
        Box::new(MemoryStore::new().without_erasure_gate()),
        4,
    )
}

fn store_path(directory: &tempfile::TempDir) -> Result<String, Box<dyn std::error::Error>> {
    let path = directory.path().join("snapshot.sqlite");
    Ok(path.to_str().ok_or("non-UTF-8 path")?.to_owned())
}

fn prepared_path(
    generation: u32,
) -> Result<(tempfile::TempDir, String), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    SqliteStore::open(&path)?.plant_consent_lease_generation_for_test(generation)?;
    Ok((directory, path))
}

fn open_host_at(path: String) -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
    Ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?)
}

fn sqlite_host(
    generation: u32,
) -> Result<(ErasureExecutionHostV1, tempfile::TempDir), Box<dyn std::error::Error>> {
    let (directory, path) = prepared_path(generation)?;
    Ok((open_host_at(path)?, directory))
}

fn list_timelines(store: &dyn EventStore) -> Result<(), &'static str> {
    store.list_timelines().map(drop).map_err(|_| "read failed")
}

fn probe(
    host: &mut ErasureExecutionHostV1,
    authority: &ConsentAuthority,
) -> Result<(Result<(), Refused<&'static str>>, bool), ErasureHostErrorV1> {
    let ran = Cell::new(false);
    let mut sender = host.read_sender()?;
    let result = sender.read_in_consent_snapshot(authority, &mut no_sleep, |store| {
        ran.set(true);
        list_timelines(store)
    });
    Ok((result, ran.get()))
}

#[test]
fn a_memory_store_reads_for_a_serving_authority() -> TestResult {
    let mut host = memory_host()?;
    assert_eq!(probe(&mut host, &unshared())?, (Ok(()), true));
    assert_eq!(probe(&mut host, &leased(3)?)?, (Ok(()), true));
    Ok(())
}

#[test]
fn a_memory_store_refuses_a_quarantined_authority_without_reading() -> TestResult {
    let mut host = memory_host()?;
    let authority = unshared();
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        probe(&mut host, &authority)?,
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined)),
            false
        )
    );
    Ok(())
}

#[test]
fn a_failing_read_is_returned_as_the_read_failure() -> TestResult {
    let mut host = memory_host()?;
    let mut sender = host.read_sender()?;
    let result: Result<u8, Refused<&str>> =
        sender.read_in_consent_snapshot(&unshared(), &mut no_sleep, |_| Err("read failed"));
    assert_eq!(result, Err(Refused::Read("read failed")));
    Ok(())
}

#[test]
fn a_stale_sender_is_refused_without_reading() -> TestResult {
    let mut host = memory_host()?;
    let mut sender = host.read_sender()?;
    sender.generation = ErasureReferenceV1::from_digest([1; 32]);
    let ran = Cell::new(false);
    let result: Result<u8, Refused<&str>> =
        sender.read_in_consent_snapshot(&unshared(), &mut no_sleep, |_| {
            ran.set(true);
            Ok(1)
        });
    assert_eq!(
        result,
        Err(Refused::Host(ErasureHostErrorV1::StaleGeneration))
    );
    assert!(!ran.get());
    Ok(())
}

#[test]
fn a_current_generation_reads_inside_the_sqlite_snapshot() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    assert_eq!(probe(&mut host, &authority)?, (Ok(()), true));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(probe(&mut host, &unshared())?, (Ok(()), true));
    Ok(())
}

#[test]
fn another_generation_quarantines_the_authority_without_reading() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(4)?;
    assert_eq!(
        probe(&mut host, &authority)?,
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::LeaseFenced)),
            false
        )
    );
    assert_eq!(authority.state(), QUARANTINED);
    assert_eq!(
        probe(&mut host, &authority)?,
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined)),
            false
        )
    );
    Ok(())
}

#[test]
fn a_quarantined_authority_never_reaches_the_sqlite_store() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        probe(&mut host, &authority)?,
        (
            Err(Refused::Authority(ConsentAuthorityErrorV1::Quarantined)),
            false
        )
    );
    Ok(())
}

/// The fenced branch and its unfenced complement must change together with
/// the store fence gate, so dropping one alone fails here.
#[test]
fn the_snapshot_gates_of_the_runtime_and_the_store_change_together() {
    let runtime = include_str!("../consent_snapshot.rs");
    let store = include_str!("../../../../pos-store/src/sqlite/consent_authority_fence.rs");
    let gates = [
        (
            "runtime fenced gate",
            runtime,
            "#[cfg(all(target_os = \"linux\", any(test, feature = \"test-support\")))]\n        {\n            use pos_store::sqlite::consent_authority_fence::",
        ),
        (
            "runtime unfenced complement",
            runtime,
            "#[cfg(not(all(target_os = \"linux\", any(test, feature = \"test-support\"))))]\n        {\n            unused_backoff(sleep);",
        ),
        (
            "runtime unfenced begin complement",
            runtime,
            "#[cfg(not(all(target_os = \"linux\", any(test, feature = \"test-support\"))))]\n        {\n            let _unused_backoff = sleep;\n            authority.require_serving()\n        }",
        ),
        (
            "store fence gate",
            store,
            "#![cfg(any(test, feature = \"test-support\"))]",
        ),
    ];
    for (label, source, needle) in gates {
        assert!(source.contains(needle), "{label} changed alone");
    }
}
