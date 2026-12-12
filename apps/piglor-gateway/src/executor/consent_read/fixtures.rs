//! Hosts that read under a consent authority, for the read path tests.

use std::fmt::Debug;

use pos_core::{
    CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, EntityId, ErasureRecoveryLimitsV1,
    EventDraft, Kind, TimelineId,
};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};

pub(in crate::executor) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub(in crate::executor) type CallV1<'a> = &'a dyn Fn(&mut ErasureExecutionHostV1) -> String;
pub(in crate::executor) type PrepareV1<'a> = &'a dyn Fn(&mut ErasureExecutionHostV1) -> TestResult;

pub(in crate::executor) type Outcome = (&'static str, bool);

/// The names of the authority refusals a read text can carry.
const AUTHORITY_REFUSALS: [&str; 2] = ["LeaseFenced", "Quarantined"];

/// What [`sqlite_outcomes`] answers for a read the fence serves and refuses.
pub(in crate::executor) const SQLITE_OUTCOMES: [Outcome; 3] = [
    ("served", false),
    ("LeaseFenced", true),
    ("Quarantined", true),
];

/// What [`memory_outcomes`] answers for a read the fence serves and refuses.
pub(in crate::executor) const MEMORY_OUTCOMES: [&str; 2] = ["served", "Quarantined"];

/// The outcome of a read as text, empty on success.
pub(in crate::executor) fn error_text<T, E: Debug>(result: Result<T, E>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

/// [`error_text`] for a read that may fail for a reason other than the
/// authority: only an authority refusal is reported.
pub(in crate::executor) fn refusal_text<T, E: Debug>(result: Result<T, E>) -> String {
    let text = error_text(result);
    AUTHORITY_REFUSALS
        .into_iter()
        .find(|name| text.contains(name))
        .map_or_else(String::new, |_| text)
}

pub(in crate::executor) fn no_prepare(host: &mut ErasureExecutionHostV1) -> TestResult {
    let _sender = host.read_sender()?;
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

fn plant_redaction_generation(path: &str, generation: i64) -> TestResult {
    drop(SqliteStore::open(path)?);
    Ok(rusqlite::Connection::open(path)?
        .execute(
            "INSERT INTO erasure_redaction_generation (singleton, generation) VALUES (1, ?1)",
            [generation],
        )
        .map(drop)?)
}

fn raised_path(generation: i64) -> TestResult<(tempfile::TempDir, String)> {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    plant_redaction_generation(&path, generation)?;
    Ok((directory, path))
}

/// A `SQLite` host whose store holds the redaction generation `generation`.
pub(in crate::executor) fn host_at_redaction_generation(
    generation: i64,
) -> TestResult<(ErasureExecutionHostV1, tempfile::TempDir)> {
    let (directory, path) = raised_path(generation)?;
    Ok((open_host_at(path)?, directory))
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

fn quarantined(authority: &ConsentAuthority) -> bool {
    authority.state() == ConsentAuthorityStateV1::Quarantined(ConsentQuarantineCauseV1::Unknown)
}

fn classify(text: &str) -> &'static str {
    if text.is_empty() {
        return "served";
    }
    AUTHORITY_REFUSALS
        .into_iter()
        .find(|name| text.contains(name))
        .unwrap_or("failed")
}

fn sqlite_outcome(
    generation: u64,
    quarantine: bool,
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<Outcome> {
    let authority = leased(generation)?;
    if quarantine {
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    }
    let text = bound_run(&authority, prepare, call)?;
    Ok((classify(&text), quarantined(&authority)))
}

fn memory_outcome(
    quarantine: bool,
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<&'static str> {
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    prepare(&mut host)?;
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    if quarantine {
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    }
    host.bind_consent_read_authority(authority);
    Ok(classify(&call(&mut host)))
}

/// The classification of a read and whether its authority ended quarantined:
/// at the stored generation, at another generation, and for an authority
/// quarantined before the read.
pub(in crate::executor) fn sqlite_outcomes(
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<[Outcome; 3]> {
    Ok([
        sqlite_outcome(3, false, prepare, call)?,
        sqlite_outcome(4, false, prepare, call)?,
        sqlite_outcome(3, true, prepare, call)?,
    ])
}

/// The classification of a read by an in-memory host under a serving
/// authority and under a quarantined one.
pub(in crate::executor) fn memory_outcomes(
    prepare: PrepareV1<'_>,
    call: CallV1<'_>,
) -> TestResult<[&'static str; 2]> {
    Ok([
        memory_outcome(false, prepare, call)?,
        memory_outcome(true, prepare, call)?,
    ])
}

/// Open the root `timeline` and append one Event to it.
pub(in crate::executor) fn seed_root(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> TestResult {
    let mut commands = host.command_sender()?;
    commands.open_root_timeline(timeline, "seeded")?;
    let draft = EventDraft::new(
        EntityId::new(),
        Kind::new("seed"),
        CanonicalBytes::from_vec(vec![1]),
    );
    commands.append(timeline, &[draft])?;
    Ok(())
}

#[test]
fn a_read_is_classified_by_its_authority_refusal() {
    assert_eq!(classify(""), "served");
    assert_eq!(classify("Consent(LeaseFenced)"), "LeaseFenced");
    assert_eq!(classify("Authority(Quarantined)"), "Quarantined");
    assert_eq!(classify("TimelineNotFound"), "failed");
}

#[test]
fn only_an_authority_refusal_is_a_refusal_text() {
    assert_eq!(refusal_text(Err::<(), _>("TimelineNotFound")), "");
    assert_eq!(refusal_text(Ok::<(), &str>(())), "");
    assert_eq!(
        refusal_text(Err::<(), _>("Consent(LeaseFenced)")),
        "\"Consent(LeaseFenced)\""
    );
}
