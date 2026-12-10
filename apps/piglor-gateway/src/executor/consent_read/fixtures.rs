//! Hosts that read under a consent authority, for the read path tests.

use std::fmt::Debug;

use pos_core::{
    ConsentAuthority, ConsentAuthorityOriginV1, ConsentAuthorityStateV1, ConsentLeaseGenerationV1,
    ConsentQuarantineCauseV1, ErasureRecoveryLimitsV1,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};

pub(in crate::executor) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub(in crate::executor) type CallV1<'a> = &'a dyn Fn(&mut ErasureExecutionHostV1) -> String;
pub(in crate::executor) type PrepareV1<'a> = &'a dyn Fn(&mut ErasureExecutionHostV1) -> TestResult;

const REFUSAL: &str = "ConsentAuthority(";

/// The outcome of a read as text, empty on success.
pub(in crate::executor) fn error_text<T, E: Debug>(result: Result<T, E>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

#[allow(clippy::unnecessary_wraps)]
pub(in crate::executor) fn no_prepare(_: &mut ErasureExecutionHostV1) -> TestResult {
    Ok(())
}

fn leased(generation: u64) -> TestResult<ConsentAuthority> {
    let generation = ConsentLeaseGenerationV1::new(generation).ok_or("zero generation")?;
    Ok(ConsentAuthority::new(ConsentAuthorityOriginV1::Leased(
        generation,
    )))
}

fn store_path(directory: &tempfile::TempDir) -> TestResult<String> {
    let path = directory.path().join("read.sqlite");
    Ok(path.to_str().ok_or("non-UTF-8 path")?.to_owned())
}

fn plant(path: &str, stored: u32) -> TestResult {
    Ok(SqliteStore::open(path)?.plant_consent_lease_generation_for_test(stored)?)
}

fn prepared_path(stored: u32) -> TestResult<(tempfile::TempDir, String)> {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    plant(&path, stored)?;
    Ok((directory, path))
}

fn open_host_at(path: String) -> TestResult<ErasureExecutionHostV1> {
    Ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?)
}

fn sqlite_host(
    stored: u32,
    prepare: PrepareV1<'_>,
) -> TestResult<(ErasureExecutionHostV1, tempfile::TempDir)> {
    let (directory, path) = prepared_path(stored)?;
    let mut host = open_host_at(path)?;
    prepare(&mut host)?;
    Ok((host, directory))
}

fn bound_run(
    authority: &ConsentAuthority,
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<String> {
    let (mut host, _directory) = sqlite_host(3, prepare)?;
    host.bind_consent_read_authority(authority.clone());
    Ok(call(&mut host))
}

fn served(prepare: PrepareV1<'_>, call: CallV1<'_>) -> TestResult<bool> {
    let authority = leased(3)?;
    let text = bound_run(&authority, prepare, call)?;
    Ok(!text.contains(REFUSAL) && authority.state() == ConsentAuthorityStateV1::Serving)
}

fn fenced(prepare: PrepareV1<'_>, call: CallV1<'_>) -> TestResult<bool> {
    let authority = leased(4)?;
    let text = bound_run(&authority, prepare, call)?;
    Ok(text.contains("LeaseFenced") && quarantined(&authority))
}

fn quarantined(authority: &ConsentAuthority) -> bool {
    authority.state() == ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
}

fn refused_when_quarantined(prepare: PrepareV1<'_>, call: CallV1<'_>) -> TestResult<bool> {
    let authority = leased(3)?;
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    Ok(bound_run(&authority, prepare, call)?.contains("Quarantined"))
}

/// Whether a read is served at the stored generation, refused and
/// quarantined at another, and refused for a quarantined authority.
pub(in crate::executor) fn sqlite_outcomes(
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<[bool; 3]> {
    Ok([
        served(prepare, call)?,
        fenced(prepare, call)?,
        refused_when_quarantined(prepare, call)?,
    ])
}

/// Whether a read is served by an in-memory host under a serving authority.
pub(in crate::executor) fn memory_serves(
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<bool> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    prepare(&mut host)?;
    host.bind_consent_read_authority(ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared));
    Ok(!call(&mut host).contains(REFUSAL))
}
