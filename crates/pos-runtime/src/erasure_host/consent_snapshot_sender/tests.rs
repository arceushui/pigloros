#![cfg(target_os = "linux")]
use super::super::ErasureExecutionHostV1;
use super::ConsentSnapshotReadErrorV1 as Refused;
use super::ErasureReadSenderV1;
use crate::subject_export::{ExportReadBudgetV1, ExportReadErrorV1, ExportTimelineReadV1};
use pos_core::{
    ConsentAuthority, ConsentAuthorityErrorV1, ConsentAuthorityOriginV1, ConsentAuthorityStateV1,
    ConsentLeaseGenerationV1, ConsentQuarantineCauseV1, ErasureHostErrorV1,
    ErasureRecoveryLimitsV1, ErasureReferenceV1, TimelineId, TimelineMeta,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use std::cell::Cell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Read = Result<u64, Refused<&'static str>>;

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
    let path = directory.path().join("sender.sqlite");
    Ok(path.to_str().ok_or("non-UTF-8 path")?.to_owned())
}

fn prepared_path(
    generation: u32,
) -> Result<(tempfile::TempDir, String), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = store_path(&directory)?;
    plant_generation(&path, generation)?;
    Ok((directory, path))
}

fn plant_generation(path: &str, generation: u32) -> Result<(), Box<dyn std::error::Error>> {
    Ok(SqliteStore::open(path)?.plant_consent_lease_generation_for_test(generation)?)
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

fn nested_read(
    sender: &mut ErasureReadSenderV1<'_>,
    outer: &ConsentAuthority,
    inner: &ConsentAuthority,
) -> Result<Read, Refused<&'static str>> {
    sender.with_consent_snapshot(outer, &mut no_sleep, |sender| {
        Ok(generation_in(sender, inner, &Cell::new(false)))
    })
}

fn quarantining_read(sender: &mut ErasureReadSenderV1<'_>, authority: &ConsentAuthority) -> Read {
    sender.with_consent_snapshot(authority, &mut no_sleep, |_| {
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        Ok(1)
    })
}

fn failing_read(sender: &mut ErasureReadSenderV1<'_>, authority: &ConsentAuthority) -> Read {
    sender.with_consent_snapshot(authority, &mut no_sleep, |_| Err("read failed"))
}

fn panicking_read_unwinds(
    sender: &mut ErasureReadSenderV1<'_>,
    authority: &ConsentAuthority,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        sender
            .with_consent_snapshot::<u64, &str>(authority, &mut no_sleep, |_| {
                resume_unwind(Box::new("read panicked"))
            })
            .is_ok()
    }))
    .is_err()
}

fn generation_in(
    sender: &mut ErasureReadSenderV1<'_>,
    authority: &ConsentAuthority,
    ran: &Cell<bool>,
) -> Read {
    sender.with_consent_snapshot(authority, &mut no_sleep, |sender| {
        ran.set(true);
        sender
            .export_redaction_generation()
            .map_err(|_| "read failed")
    })
}

fn probe(
    host: &mut ErasureExecutionHostV1,
    authority: &ConsentAuthority,
) -> Result<(Read, bool), ErasureHostErrorV1> {
    let ran = Cell::new(false);
    let mut sender = host.read_sender()?;
    let result = generation_in(&mut sender, authority, &ran);
    Ok((result, ran.get()))
}

fn refused(error: ConsentAuthorityErrorV1) -> Read {
    Err(Refused::Authority(error))
}

#[test]
fn a_memory_store_reads_through_the_sender_for_a_serving_authority() -> TestResult {
    let mut host = memory_host()?;
    assert_eq!(probe(&mut host, &unshared())?, (Ok(0), true));
    assert_eq!(probe(&mut host, &leased(3)?)?, (Ok(0), true));
    Ok(())
}

#[test]
fn a_memory_store_refuses_a_quarantined_authority_without_reading() -> TestResult {
    let mut host = memory_host()?;
    let authority = unshared();
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        probe(&mut host, &authority)?,
        (refused(ConsentAuthorityErrorV1::Quarantined), false)
    );
    Ok(())
}

#[test]
fn a_memory_store_refuses_a_value_read_while_the_authority_was_quarantined() -> TestResult {
    let mut host = memory_host()?;
    let authority = unshared();
    let mut sender = host.read_sender()?;
    let result: Read = sender.with_consent_snapshot(&authority, &mut no_sleep, |_| {
        authority.quarantine(ConsentQuarantineCauseV1::Unknown);
        Ok(1)
    });
    assert_eq!(result, refused(ConsentAuthorityErrorV1::Quarantined));
    Ok(())
}

#[test]
fn a_failing_read_is_returned_as_the_read_failure() -> TestResult {
    let mut host = memory_host()?;
    let mut sender = host.read_sender()?;
    let result: Read =
        sender.with_consent_snapshot(&unshared(), &mut no_sleep, |_| Err("read failed"));
    assert_eq!(result, Err(Refused::Read("read failed")));
    Ok(())
}

#[test]
fn a_stale_sender_is_refused_without_reading() -> TestResult {
    let mut host = memory_host()?;
    let mut sender = host.read_sender()?;
    sender.generation = ErasureReferenceV1::from_digest([1; 32]);
    let ran = Cell::new(false);
    let result = generation_in(&mut sender, &unshared(), &ran);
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
    assert_eq!(probe(&mut host, &authority)?, (Ok(0), true));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(probe(&mut host, &unshared())?, (Ok(0), true));
    Ok(())
}

#[test]
fn the_sqlite_read_runs_inside_an_open_snapshot_that_is_closed_afterwards() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let mut sender = host.read_sender()?;
    let (outer, inner) = (leased(3)?, unshared());
    assert_eq!(
        nested_read(&mut sender, &outer, &inner),
        Ok(refused(ConsentAuthorityErrorV1::Quarantined))
    );
    assert_eq!(inner.state(), QUARANTINED);
    assert_eq!(generation_in(&mut sender, &outer, &Cell::new(false)), Ok(0));
    Ok(())
}

#[test]
fn another_generation_quarantines_the_authority_without_reading() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(4)?;
    assert_eq!(
        probe(&mut host, &authority)?,
        (refused(ConsentAuthorityErrorV1::LeaseFenced), false)
    );
    assert_eq!(authority.state(), QUARANTINED);
    assert_eq!(
        probe(&mut host, &authority)?,
        (refused(ConsentAuthorityErrorV1::Quarantined), false)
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
        (refused(ConsentAuthorityErrorV1::Quarantined), false)
    );
    Ok(())
}

#[test]
fn a_quarantine_during_the_sqlite_read_refuses_its_value() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    let mut sender = host.read_sender()?;
    assert_eq!(
        quarantining_read(&mut sender, &authority),
        refused(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}

#[test]
fn a_failing_sqlite_read_closes_the_snapshot() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    let mut sender = host.read_sender()?;
    assert_eq!(
        failing_read(&mut sender, &authority),
        Err(Refused::Read("read failed"))
    );
    assert_eq!(
        generation_in(&mut sender, &authority, &Cell::new(false)),
        Ok(0)
    );
    Ok(())
}

#[test]
fn a_panicking_sqlite_read_still_closes_the_snapshot() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    let mut sender = host.read_sender()?;
    assert!(panicking_read_unwinds(&mut sender, &authority));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    assert_eq!(
        generation_in(&mut sender, &authority, &Cell::new(false)),
        Ok(0)
    );
    Ok(())
}

type Fenced = Result<u64, Refused<ErasureHostErrorV1>>;
fn sender_generation(sender: &mut ErasureReadSenderV1<'_>) -> Result<u64, ErasureHostErrorV1> {
    sender.export_redaction_generation()
}

fn fenced_generation(
    host: &mut ErasureExecutionHostV1,
    authority: Option<ConsentAuthority>,
) -> Fenced {
    if let Some(authority) = authority {
        host.bind_consent_read_authority(authority);
    }
    host.read_fenced(sender_generation)
}

fn fenced_refusal(error: ConsentAuthorityErrorV1) -> Fenced {
    Err(Refused::Authority(error))
}

#[test]
fn an_unbound_host_reads_without_a_snapshot() -> TestResult {
    let mut host = memory_host()?;
    assert_eq!(fenced_generation(&mut host, None), Ok(0));
    Ok(())
}

#[test]
fn a_bound_memory_host_reads_for_a_serving_authority_and_refuses_a_quarantined_one() -> TestResult {
    let mut host = memory_host()?;
    let authority = unshared();
    assert_eq!(fenced_generation(&mut host, Some(authority.clone())), Ok(0));
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        fenced_generation(&mut host, None),
        fenced_refusal(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}

#[test]
fn a_bound_sqlite_host_reads_at_the_stored_generation() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    assert_eq!(fenced_generation(&mut host, Some(authority.clone())), Ok(0));
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn a_bound_sqlite_host_refuses_another_generation_and_quarantines_the_authority() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(4)?;
    assert_eq!(
        fenced_generation(&mut host, Some(authority.clone())),
        fenced_refusal(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(authority.state(), QUARANTINED);
    assert_eq!(
        fenced_generation(&mut host, None),
        fenced_refusal(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}

#[test]
fn a_poisoned_host_refuses_a_fenced_read_as_a_host_error() -> TestResult {
    let mut host = memory_host()?;
    host.poison();
    assert!(matches!(
        fenced_generation(&mut host, Some(unshared())),
        Err(Refused::Host(_))
    ));
    Ok(())
}

fn host_bound_to(
    authority: &ConsentAuthority,
) -> Result<ErasureExecutionHostV1, Box<dyn std::error::Error>> {
    let mut host = memory_host()?;
    host.bind_consent_authority(authority.serving_append_permit()?)?;
    Ok(host)
}

#[test]
fn a_host_bound_to_a_leased_permit_refuses_reads_until_a_read_authority_is_bound() -> TestResult {
    let mut host = host_bound_to(&leased(3)?)?;
    assert_eq!(
        fenced_generation(&mut host, None),
        fenced_refusal(ConsentAuthorityErrorV1::Quarantined)
    );
    assert_eq!(fenced_generation(&mut host, Some(unshared())), Ok(0));
    Ok(())
}

#[test]
fn a_host_bound_to_an_unshared_permit_reads_without_a_read_authority() -> TestResult {
    let mut host = host_bound_to(&unshared())?;
    assert_eq!(fenced_generation(&mut host, None), Ok(0));
    Ok(())
}

type Member = Result<ExportTimelineReadV1, ExportReadErrorV1>;

fn open_member(
    host: &mut ErasureExecutionHostV1,
) -> Result<TimelineMeta, Box<dyn std::error::Error>> {
    let id = TimelineId::new();
    host.command_sender()?.open_root_timeline(id, "member")?;
    member_meta(host, id)
}

fn member_meta(
    host: &mut ErasureExecutionHostV1,
    id: TimelineId,
) -> Result<TimelineMeta, Box<dyn std::error::Error>> {
    let recorded = host.read_sender()?.timeline(id)?;
    Ok(recorded.ok_or("not recorded")?.meta)
}

fn member_read(host: &mut ErasureExecutionHostV1, meta: &TimelineMeta) -> Member {
    let mut budget = ExportReadBudgetV1 {
        deadline: Instant::now() + Duration::from_mins(1),
        remaining_read_bytes: 1 << 20,
    };
    host.read_sender()
        .map_err(ExportReadErrorV1::Host)
        .and_then(|mut sender| sender.read_export_timeline_member(meta, 0, &mut budget))
}

fn member_refusal(error: ConsentAuthorityErrorV1) -> Member {
    Err(ExportReadErrorV1::Consent(error))
}

#[test]
fn a_memory_member_read_is_served_for_a_serving_authority_and_withheld_otherwise() -> TestResult {
    let mut host = memory_host()?;
    let authority = unshared();
    host.bind_consent_read_authority(authority.clone());
    let meta = open_member(&mut host)?;
    assert!(member_read(&mut host, &meta).is_ok());
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        member_read(&mut host, &meta),
        member_refusal(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}

#[test]
fn a_sqlite_member_read_is_served_at_the_stored_generation() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(3)?;
    host.bind_consent_read_authority(authority.clone());
    let meta = open_member(&mut host)?;
    assert!(member_read(&mut host, &meta).is_ok());
    assert_eq!(authority.state(), ConsentAuthorityStateV1::Serving);
    Ok(())
}

#[test]
fn a_sqlite_member_read_at_another_generation_is_withheld_and_quarantines() -> TestResult {
    let (mut host, _directory) = sqlite_host(3)?;
    let authority = leased(4)?;
    host.bind_consent_read_authority(authority.clone());
    let meta = open_member(&mut host)?;
    assert_eq!(
        member_read(&mut host, &meta),
        member_refusal(ConsentAuthorityErrorV1::LeaseFenced)
    );
    assert_eq!(authority.state(), QUARANTINED);
    Ok(())
}

#[test]
fn a_member_read_of_a_leased_host_without_a_read_authority_is_withheld() -> TestResult {
    let mut host = host_bound_to(&leased(3)?)?;
    let meta = open_member(&mut host)?;
    assert_eq!(
        member_read(&mut host, &meta),
        member_refusal(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}

#[test]
fn each_member_read_checks_the_authority_in_its_own_interval() -> TestResult {
    let mut host = memory_host()?;
    let authority = unshared();
    host.bind_consent_read_authority(authority.clone());
    let first = open_member(&mut host)?;
    let second = open_member(&mut host)?;
    assert!(member_read(&mut host, &first).is_ok());
    authority.quarantine(ConsentQuarantineCauseV1::Unknown);
    assert_eq!(
        member_read(&mut host, &second),
        member_refusal(ConsentAuthorityErrorV1::Quarantined)
    );
    Ok(())
}
