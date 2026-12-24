#![cfg(target_os = "linux")]
//! Public-interface tests for retention-checked removal: nothing is deleted before both CRT1
//! bounds are met, and a removed artifact can never be published again.

use crate::support::publication_fixture::{
    chs1, hex, sweep, tree_snapshot, Inputs, Sandbox, LIMITATIONS,
};
use crate::support::TestResult;
use ciborium::value::Value;
use pos_conformance::conformance_publication::{
    ConformancePublicationErrorV1 as Error, ConformancePublicationStorePortV1,
    ConformancePublisherV1, ConformanceRemovalV1, CreateOutcomeV1, FilesystemPublicationStoreV1,
    GovernancePublicationV1, PublishedHistoryV1, PublishedObjectKindV1, PublishedObjectV1,
    RemovalRequestV1, StoreEntryV1, StoreRecordKindV1,
};
use pos_conformance::{
    ConformanceArtifactKindV1 as ArtifactKind, ConformanceGovernanceErrorV1,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceHistoryV1, ConformancePromotionReportsV1,
    ConformancePromotionV1, ConformanceRetentionV1, ImplementationIdentityV1, ProfileLifecycleV1,
};
use std::fs;
use std::path::PathBuf;

type Publisher = ConformancePublisherV1<FilesystemPublicationStoreV1>;

const PROFILE: [u8; 32] = [5; 32];

const fn object(kind: PublishedObjectKindV1, name: [u8; 32]) -> PublishedObjectV1 {
    PublishedObjectV1 { kind, name }
}

fn object_dir(sandbox: &Sandbox, directory: &str, name: &[u8; 32]) -> PathBuf {
    sandbox
        .path("store")
        .join("objects")
        .join(directory)
        .join(hex(name))
}

fn retention(kind: ArtifactKind, digest: [u8; 32]) -> TestResult<ConformanceRetentionV1> {
    Ok(ConformanceRetentionV1::new(digest, kind, "2025-01-01", 0)?)
}

fn publish_records<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    history: &ConformanceHistoryV1,
    records: &[&[u8]],
) -> TestResult<PublishedHistoryV1> {
    let history = chs1(history)?;
    Ok(inputs.with_bundle(|trust| {
        publisher.publish_governance_v1(&GovernancePublicationV1 {
            segments: &[],
            history: &history,
            records,
            trust: *trust,
        })
    })?)
}

/// Publish a history of one CRT1 record of `kind` and `digest`; returns the record and history.
fn retire<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    profile: [u8; 32],
    kind: ArtifactKind,
    digest: [u8; 32],
) -> TestResult<(ConformanceRetentionV1, ConformanceHistoryV1)> {
    let record = retention(kind, digest)?;
    let history = ConformanceHistoryV1::new(profile).append(Kind::Retention, record.record_digest);
    publish_records(publisher, inputs, &history, &[&record.to_canonical_cbor()?])?;
    Ok((record, history))
}

const fn request<'a>(
    record: &ConformanceRetentionV1,
    profile: [u8; 32],
    today: &'a str,
    major: u64,
) -> RemovalRequestV1<'a> {
    RemovalRequestV1 {
        retention_record_digest: record.record_digest,
        profile_digest: profile,
        today,
        current_stable_major: major,
    }
}

/// A publisher over a new store, the standard inputs (for their trust) and a second handle.
fn empty() -> TestResult<(Sandbox, Publisher, Inputs, FilesystemPublicationStoreV1)> {
    let sandbox = Sandbox::new()?;
    let publisher = sandbox.publisher()?;
    let store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    Ok((sandbox, publisher, Inputs::new()?, store))
}

fn orphan_fixture_bundle(
    store: &mut FilesystemPublicationStoreV1,
    bytes: &[u8],
) -> TestResult<[u8; 32]> {
    let name = *blake3::hash(bytes).as_bytes();
    store.create(
        &StoreEntryV1::Object(object(PublishedObjectKindV1::FixtureBundle, name)),
        bytes,
    )?;
    Ok(name)
}

#[test]
fn a_retired_report_and_then_its_evaluator_are_removed_after_both_bounds() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let evaluator = inputs.report.evaluator_binary_digest;
    let (retired_report, history) = retire(
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    let removal =
        publisher.remove_retired_v1(&request(&retired_report, profile, "2027-01-01", 2))?;
    assert_eq!(removal.artifact_kind, ArtifactKind::Report);
    assert_eq!(removal.artifact_digest, report);
    assert_eq!(removal.removal_date, "2027-01-01");
    let store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let tombstone = StoreEntryV1::Removal {
        artifact_kind: ArtifactKind::Report,
        artifact_digest: report,
    };
    assert_eq!(
        store.read(&tombstone, 1 << 20)?,
        Some(removal.to_canonical_cbor()?)
    );
    assert!(!sandbox
        .path("store")
        .join("reports")
        .join(hex(&report))
        .exists());
    assert!(!object_dir(&sandbox, "attestation", &blake3_of(&inputs.envelope)).exists());
    assert_eq!(
        publisher
            .verify_published_report_v1(&report, inputs.pins)
            .err(),
        Some(Error::ReportNotPublished(report))
    );
    assert_eq!(
        inputs.publish(&mut publisher).err(),
        Some(Error::ReportRemoved(report))
    );

    let retired_evaluator = retention(ArtifactKind::EvaluatorBinary, evaluator)?;
    let history = history.append(Kind::Retention, retired_evaluator.record_digest);
    publish_records(
        &mut publisher,
        &inputs,
        &history,
        &[&retired_evaluator.to_canonical_cbor()?],
    )?;
    publisher.remove_retired_v1(&request(&retired_evaluator, profile, "2027-01-01", 2))?;
    assert!(!object_dir(&sandbox, "evaluator", &evaluator).exists());
    let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    assert_eq!(
        other.publish(&mut publisher).err(),
        Some(Error::ObjectRemoved(object(
            PublishedObjectKindV1::EvaluatorBinary,
            evaluator
        )))
    );
    Ok(())
}

fn blake3_of(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

#[test]
fn a_removal_before_either_bound_is_refused_and_changes_nothing() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    let too_early = Some(Error::Governance(
        ConformanceGovernanceErrorV1::RemovalTooEarly,
    ));
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2026-12-31", 2))
            .err(),
        too_early
    );
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 1))
            .err(),
        too_early
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn a_removed_object_is_gone_and_a_repeat_changes_nothing() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    let removal = publisher.remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))?;
    assert_eq!(removal.artifact_kind, ArtifactKind::FixtureBundle);
    assert!(!object_dir(&sandbox, "fixture-bundle", &name).exists());
    let after = tree_snapshot(&sandbox.path("store"))?;
    let repeated = publisher.remove_retired_v1(&request(&record, PROFILE, "2028-03-04", 3))?;
    assert_eq!(repeated, removal);
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, after);
    Ok(())
}

/// A store whose removals fail once `allowed` of them have succeeded.
struct FailingRemovals {
    inner: FilesystemPublicationStoreV1,
    allowed: usize,
}

impl ConformancePublicationStorePortV1 for FailingRemovals {
    fn read(&self, entry: &StoreEntryV1, max_bytes: usize) -> Result<Option<Vec<u8>>, Error> {
        self.inner.read(entry, max_bytes)
    }

    fn create(&mut self, entry: &StoreEntryV1, bytes: &[u8]) -> Result<CreateOutcomeV1, Error> {
        self.inner.create(entry, bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), Error> {
        if self.allowed == 0 {
            return Err(Error::StoreRead);
        }
        self.allowed -= 1;
        self.inner.remove(entry)
    }

    fn report_digests(&self) -> Result<Vec<[u8; 32]>, Error> {
        self.inner.report_digests()
    }

    fn latest_history_position(&self, profile: &[u8; 32]) -> Result<Option<u16>, Error> {
        self.inner.latest_history_position(profile)
    }
}

fn failing(
    sandbox: &Sandbox,
    allowed: usize,
) -> TestResult<ConformancePublisherV1<FailingRemovals>> {
    Ok(ConformancePublisherV1::new(FailingRemovals {
        inner: sandbox.store()?,
        allowed,
    }))
}

#[test]
fn a_stopped_object_removal_is_completed_by_repeating_it() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, 0)?;
    let inputs = Inputs::new()?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::StoreRead)
    );
    let tombstone = StoreEntryV1::Removal {
        artifact_kind: ArtifactKind::FixtureBundle,
        artifact_digest: name,
    };
    assert!(store.read(&tombstone, 1 << 20)?.is_some());
    assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());

    let mut resumed = ConformancePublisherV1::new(store.clone());
    let removal = resumed.remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))?;
    assert_eq!(
        store.read(&tombstone, 1 << 20)?,
        Some(removal.to_canonical_cbor()?)
    );
    assert!(!object_dir(&sandbox, "fixture-bundle", &name).exists());
    Ok(())
}

#[test]
fn a_stopped_report_removal_resumes_over_entries_already_gone() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, 1)?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, profile, "2027-01-01", 2))
            .err(),
        Some(Error::StoreRead)
    );
    let reports = sandbox.path("store").join("reports").join(hex(&report));
    assert!(reports.exists());
    assert!(!object_dir(&sandbox, "attestation", &blake3_of(&inputs.envelope)).exists());

    let mut resumed = ConformancePublisherV1::new(FilesystemPublicationStoreV1::open_v1(
        &sandbox.path("store"),
    )?);
    resumed.remove_retired_v1(&request(&record, profile, "2027-01-01", 2))?;
    assert!(!reports.exists());
    assert_eq!(
        resumed
            .verify_published_report_v1(&report, inputs.pins)
            .err(),
        Some(Error::ReportNotPublished(report))
    );
    Ok(())
}

/// A published report whose removal wrote its tombstone and then stopped after `allowed`
/// deletions.
fn stopped_report_removal(allowed: usize) -> TestResult<(Sandbox, Inputs, ConformanceRetentionV1)> {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, allowed)?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, profile, "2027-01-01", 2))
            .err(),
        Some(Error::StoreRead)
    );
    Ok((sandbox, inputs, record))
}

fn resume_publisher(sandbox: &Sandbox) -> TestResult<Publisher> {
    Ok(ConformancePublisherV1::new(
        FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?,
    ))
}

#[test]
fn a_report_whose_removal_started_no_longer_verifies() -> TestResult {
    let (sandbox, inputs, _) = stopped_report_removal(0)?;
    let report = inputs.report.report_digest;
    assert!(sandbox
        .path("store")
        .join("reports")
        .join(hex(&report))
        .exists());
    let publisher = resume_publisher(&sandbox)?;
    assert_eq!(
        publisher
            .verify_published_report_v1(&report, inputs.pins)
            .err(),
        Some(Error::ReportRemoved(report))
    );
    assert_eq!(
        inputs
            .with_bundle(|trust| publisher.verify_published_report_with_trust_v1(&report, trust))
            .err(),
        Some(Error::ReportRemoved(report))
    );
    Ok(())
}

#[test]
fn a_report_with_an_undecodable_index_can_still_be_removed() -> TestResult {
    let (sandbox, inputs, record) = stopped_report_removal(0)?;
    let report = inputs.report.report_digest;
    let reports = sandbox.path("store").join("reports").join(hex(&report));
    fs::write(reports.join("index.cpi1"), b"garbage")?;
    resume_publisher(&sandbox)?.remove_retired_v1(&request(
        &record,
        inputs.report.profile_digest,
        "2027-01-01",
        2,
    ))?;
    assert!(!reports.exists());
    Ok(())
}

#[test]
fn a_leftover_report_staging_directory_is_cleaned_after_the_index_is_gone() -> TestResult {
    let (sandbox, inputs, record) = stopped_report_removal(1)?;
    let report = inputs.report.report_digest;
    let reports = sandbox.path("store").join("reports");
    let staging = reports.join(format!(".removing-reports-{}", hex(&report)));
    fs::rename(reports.join(hex(&report)), &staging)?;
    resume_publisher(&sandbox)?.remove_retired_v1(&request(
        &record,
        inputs.report.profile_digest,
        "2027-01-01",
        2,
    ))?;
    assert!(!staging.exists());
    Ok(())
}

#[test]
fn an_index_naming_another_report_never_removes_that_reports_attestation() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, 0)?;
    let first = Inputs::new()?;
    let second = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    first.publish(&mut publisher)?;
    second.publish(&mut publisher)?;
    let report = first.report.report_digest;
    let profile = first.report.profile_digest;
    let (record, _) = retire(
        &mut publisher,
        &first,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, profile, "2027-01-01", 2))
            .err(),
        Some(Error::StoreRead)
    );
    let reports = sandbox.path("store").join("reports");
    fs::copy(
        reports
            .join(hex(&second.report.report_digest))
            .join("index.cpi1"),
        reports.join(hex(&report)).join("index.cpi1"),
    )?;
    let mut resumed = resume_publisher(&sandbox)?;
    resumed.remove_retired_v1(&request(&record, profile, "2027-01-01", 2))?;
    assert!(!reports.join(hex(&report)).exists());
    assert!(object_dir(&sandbox, "attestation", &blake3_of(&second.envelope)).exists());
    assert!(resumed
        .verify_published_report_v1(&second.report.report_digest, second.pins)
        .is_ok());
    Ok(())
}

#[test]
fn resuming_before_the_bounds_deletes_nothing() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, 0)?;
    let inputs = Inputs::new()?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::StoreRead)
    );
    let mut resumed = resume_publisher(&sandbox)?;
    let early = Some(Error::Governance(
        ConformanceGovernanceErrorV1::RemovalTooEarly,
    ));
    assert_eq!(
        resumed
            .remove_retired_v1(&request(&record, PROFILE, "2026-12-31", 2))
            .err(),
        early
    );
    assert_eq!(
        resumed
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 1))
            .err(),
        early
    );
    assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    Ok(())
}

#[test]
fn a_tombstone_under_another_retention_record_is_a_conflict() -> TestResult {
    let (_sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let first = retention(ArtifactKind::FixtureBundle, name)?;
    let second = ConformanceRetentionV1::new(name, ArtifactKind::FixtureBundle, "2025-06-01", 0)?;
    let history = ConformanceHistoryV1::new(PROFILE)
        .append(Kind::Retention, first.record_digest)
        .append(Kind::Retention, second.record_digest);
    publish_records(
        &mut publisher,
        &inputs,
        &history,
        &[&first.to_canonical_cbor()?, &second.to_canonical_cbor()?],
    )?;
    publisher.remove_retired_v1(&request(&first, PROFILE, "2027-06-01", 2))?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&second, PROFILE, "2027-06-01", 2))
            .err(),
        Some(Error::DigestConflict(StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        }))
    );
    Ok(())
}

#[test]
fn a_swapped_retention_record_is_refused_before_its_kind_is_judged() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (named, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    let swapped =
        ConformanceRetentionV1::new([1; 32], ArtifactKind::NormativeSpec, "2025-01-01", 0)?;
    fs::write(
        sandbox
            .path("store/records/crt1")
            .join(hex(&named.record_digest))
            .join("record.cbor"),
        swapped.to_canonical_cbor()?,
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&named, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::DigestConflict(StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            named.record_digest
        )))
    );
    Ok(())
}

#[test]
fn a_history_stored_under_another_profile_is_refused() -> TestResult {
    let (_sandbox, mut publisher, _inputs, mut store) = empty()?;
    let other = ConformanceHistoryV1::new([6; 32]).append(Kind::Retention, [1; 32]);
    store.create(
        &StoreEntryV1::History {
            profile_digest: PROFILE,
            position: 1,
        },
        &chs1(&other)?,
    )?;
    let record = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::ProfileMismatch
        ))
    );
    Ok(())
}

#[test]
fn a_stored_retention_record_under_another_digest_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (named, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    let swapped = ConformanceRetentionV1::new(name, ArtifactKind::FixtureBundle, "2025-06-01", 0)?;
    assert_ne!(named.record_digest, swapped.record_digest);
    fs::write(
        sandbox
            .path("store/records/crt1")
            .join(hex(&named.record_digest))
            .join("record.cbor"),
        swapped.to_canonical_cbor()?,
    )?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&named, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::DigestConflict(StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            named.record_digest
        )))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    Ok(())
}

#[test]
fn a_tombstone_that_disagrees_with_its_retention_record_is_refused_before_deleting() -> TestResult {
    type Edit = fn(&mut ConformanceRemovalV1);
    let edits: [Edit; 4] = [
        |removal| removal.retention_record_digest = [3; 32],
        |removal| removal.artifact_digest = [9; 32],
        |removal| removal.artifact_kind = ArtifactKind::ConformanceProfile,
        |removal| removal.profile_digest = [6; 32],
    ];
    for edit in edits {
        let (sandbox, mut publisher, inputs, mut store) = empty()?;
        let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
        let (record, _) = retire(
            &mut publisher,
            &inputs,
            PROFILE,
            ArtifactKind::FixtureBundle,
            name,
        )?;
        let mut forged = ConformanceRemovalV1 {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
            retention_record_digest: record.record_digest,
            profile_digest: PROFILE,
            removal_date: "2027-01-01".to_owned(),
            current_stable_major: 2,
            record_digest: [0; 32],
        };
        edit(&mut forged);
        forged.record_digest = forged.computed_record_digest();
        let tombstone = StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        };
        store.create(&tombstone, &forged.to_canonical_cbor()?)?;
        let before = tree_snapshot(&sandbox.path("store"))?;
        assert_eq!(
            publisher
                .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
                .err(),
            Some(Error::DigestConflict(tombstone))
        );
        assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
        assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    }
    Ok(())
}

#[test]
fn a_leftover_staging_directory_is_cleaned_by_the_next_removal() -> TestResult {
    let (sandbox, _publisher, _inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let entry = StoreEntryV1::Object(object(PublishedObjectKindV1::FixtureBundle, name));
    let staging = sandbox
        .path("store")
        .join("objects/fixture-bundle")
        .join(format!(".removing-objects-fixture-bundle-{}", hex(&name)));
    fs::create_dir(&staging)?;
    fs::write(staging.join("bundle.cfb1"), b"stale")?;
    store.remove(&entry)?;
    assert!(!staging.exists());
    assert!(!object_dir(&sandbox, "fixture-bundle", &name).exists());

    fs::create_dir(&staging)?;
    assert_eq!(
        store.remove(&entry).err(),
        Some(Error::ObjectMissing(entry))
    );
    assert!(!staging.exists());
    Ok(())
}

#[test]
fn a_retention_record_the_latest_history_does_not_name_is_refused() -> TestResult {
    let (_sandbox, mut publisher, inputs, _store) = empty()?;
    let unpublished = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    let not_published = Some(Error::RetentionRecordNotPublished);
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&unpublished, PROFILE, "2027-01-01", 2))
            .err(),
        not_published
    );
    let (receipt, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        [2; 32],
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&unpublished, PROFILE, "2027-01-01", 2))
            .err(),
        not_published
    );
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&receipt, [6; 32], "2027-01-01", 2))
            .err(),
        not_published
    );
    Ok(())
}

#[test]
fn a_stored_retention_record_that_no_history_names_is_not_a_removal_authority() -> TestResult {
    let (_sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (named, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        [2; 32],
    )?;
    let stored_only = retention(ArtifactKind::FixtureBundle, name)?;
    store.create(
        &StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            stored_only.record_digest,
        ),
        &stored_only.to_canonical_cbor()?,
    )?;
    assert_ne!(named.record_digest, stored_only.record_digest);
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&stored_only, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::RetentionRecordNotPublished)
    );
    Ok(())
}

fn candidate_promotion(profile: [u8; 32]) -> ConformancePromotionV1 {
    let identity = ImplementationIdentityV1 {
        implementation_id: "independent".to_owned(),
        source_digest: [10; 32],
        build_digest: [11; 32],
        binary_digest: [12; 32],
        public_contract_digest: [13; 32],
        organization_id: None,
    };
    let mut promotion = ConformancePromotionV1 {
        profile_digest: profile,
        from_lifecycle: ProfileLifecycleV1::Draft,
        to_lifecycle: ProfileLifecycleV1::Candidate,
        first_reports: ConformancePromotionReportsV1 {
            local_report_digest: [1; 32],
            air_gapped_report_digest: [2; 32],
        },
        second_reports: ConformancePromotionReportsV1 {
            local_report_digest: [3; 32],
            air_gapped_report_digest: [4; 32],
        },
        first_implementation: identity.clone(),
        second_implementation: identity,
        shared_code_audit_digest: [8; 32],
        waiver_conflict_snapshot_digest: [9; 32],
        approver_ids: vec!["approver".to_owned()],
        epoch: 1,
        record_digest: [0; 32],
    };
    promotion.record_digest = promotion.computed_record_digest();
    promotion
}

#[test]
fn a_removed_fixture_bundle_or_profile_cannot_be_published_again() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let profile = inputs.report.profile_digest;
    let promotion = candidate_promotion(profile);
    let retired_report = retention(ArtifactKind::Report, inputs.report.report_digest)?;
    let mut history = ConformanceHistoryV1::new(profile)
        .append(Kind::Promotion, promotion.record_digest)
        .append(Kind::Retention, retired_report.record_digest);
    publish_records(
        &mut publisher,
        &inputs,
        &history,
        &[
            &promotion.to_canonical_cbor()?,
            &retired_report.to_canonical_cbor()?,
        ],
    )?;
    publisher.remove_retired_v1(&request(&retired_report, profile, "2027-01-01", 2))?;
    let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    for (artifact, kind, digest) in [
        (
            ArtifactKind::FixtureBundle,
            PublishedObjectKindV1::FixtureBundle,
            inputs.report.fixture_bundle_digest,
        ),
        (
            ArtifactKind::ConformanceProfile,
            PublishedObjectKindV1::Profile,
            profile,
        ),
    ] {
        let retired = retention(artifact, digest)?;
        history = history.append(Kind::Retention, retired.record_digest);
        publish_records(
            &mut publisher,
            &inputs,
            &history,
            &[&retired.to_canonical_cbor()?],
        )?;
        let removal = publisher.remove_retired_v1(&request(&retired, profile, "2027-01-01", 2))?;
        assert_eq!(removal.artifact_kind, artifact);
        assert_eq!(
            other.publish(&mut publisher).err(),
            Some(Error::ObjectRemoved(object(kind, digest)))
        );
    }
    Ok(())
}

#[test]
fn artifact_kinds_the_store_does_not_hold_are_refused() -> TestResult {
    let (_sandbox, mut publisher, inputs, _store) = empty()?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::NormativeSpec,
        [1; 32],
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::NotStoredKind(ArtifactKind::NormativeSpec))
    );
    Ok(())
}

#[test]
fn an_unpublished_report_cannot_be_removed() -> TestResult {
    let (_sandbox, mut publisher, inputs, _store) = empty()?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::Report,
        [4; 32],
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::ReportNotPublished([4; 32]))
    );
    Ok(())
}

#[test]
fn objects_a_published_report_names_are_still_referenced() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (evaluator, _) = retire(
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::EvaluatorBinary,
        inputs.report.evaluator_binary_digest,
    )?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&evaluator, profile, "2027-01-01", 2))
            .err(),
        Some(Error::StillReferenced(report))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);

    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher)?;
    let promotion = candidate_promotion(profile);
    let retired_profile = retention(ArtifactKind::ConformanceProfile, profile)?;
    let history = ConformanceHistoryV1::new(profile)
        .append(Kind::Promotion, promotion.record_digest)
        .append(Kind::Retention, retired_profile.record_digest);
    publish_records(
        &mut publisher,
        &inputs,
        &history,
        &[
            &promotion.to_canonical_cbor()?,
            &retired_profile.to_canonical_cbor()?,
        ],
    )?;
    assert_eq!(
        publisher
            .remove_retired_v1(&request(&retired_profile, profile, "2027-01-01", 2))
            .err(),
        Some(Error::StillReferenced(report))
    );
    Ok(())
}

#[test]
fn permanent_entries_have_no_removal() -> TestResult {
    let (_sandbox, mut publisher, inputs, mut store) = empty()?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::NormativeSpec,
        [1; 32],
    )?;
    let missing = StoreEntryV1::Object(object(PublishedObjectKindV1::Limitations, [1; 32]));
    for permanent in [
        StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            record.record_digest,
        ),
        StoreEntryV1::Record(StoreRecordKindV1::ImpactSegment, [2; 32]),
        StoreEntryV1::Record(StoreRecordKindV1::ConflictSegment, [3; 32]),
        StoreEntryV1::History {
            profile_digest: PROFILE,
            position: 1,
        },
        StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::Report,
            artifact_digest: [1; 32],
        },
    ] {
        assert_eq!(
            store.remove(&permanent).err(),
            Some(Error::RemovalForbidden)
        );
    }
    assert_eq!(
        store.remove(&missing).err(),
        Some(Error::ObjectMissing(missing))
    );
    Ok(())
}

#[test]
fn the_tombstone_codec_is_canonical_and_bounded() -> TestResult {
    let mut removal = ConformanceRemovalV1 {
        artifact_kind: ArtifactKind::Report,
        artifact_digest: [1; 32],
        retention_record_digest: [2; 32],
        profile_digest: [3; 32],
        removal_date: "2027-01-01".to_owned(),
        current_stable_major: 2,
        record_digest: [0; 32],
    };
    removal.record_digest = removal.computed_record_digest();
    let canonical = removal.to_canonical_cbor()?;
    assert_eq!(
        ConformanceRemovalV1::from_canonical_cbor(&canonical)?,
        removal
    );
    assert_eq!(removal.validate(), Ok(()));
    let mut trailing = canonical.clone();
    trailing.push(0);
    assert!(ConformanceRemovalV1::from_canonical_cbor(&trailing).is_err());
    let mut altered = canonical;
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert_eq!(
        ConformanceRemovalV1::from_canonical_cbor(&altered).err(),
        Some(ConformanceGovernanceErrorV1::RecordDigestMismatch)
    );
    let out_of_bounds = Some(ConformanceGovernanceErrorV1::FieldOutOfBounds);
    for edit in [
        (|removal: &mut ConformanceRemovalV1| removal.artifact_kind = ArtifactKind::NormativeSpec)
            as fn(&mut ConformanceRemovalV1),
        |removal| removal.removal_date = "2027-02-30".to_owned(),
    ] {
        let mut edited = removal.clone();
        edit(&mut edited);
        edited.record_digest = edited.computed_record_digest();
        assert_eq!(edited.to_canonical_cbor().err(), out_of_bounds);
    }
    let mut unstorable = removal.clone();
    unstorable.artifact_kind = ArtifactKind::NormativeSpec;
    unstorable.record_digest = unstorable.computed_record_digest();
    assert_eq!(unstorable.validate().err(), out_of_bounds);
    for kind in [
        ArtifactKind::ConformanceProfile,
        ArtifactKind::FixtureBundle,
        ArtifactKind::EvaluatorBinary,
    ] {
        let mut stored = removal.clone();
        stored.artifact_kind = kind;
        stored.record_digest = stored.computed_record_digest();
        assert_eq!(stored.validate(), Ok(()));
    }
    Ok(())
}

#[test]
fn every_port_failure_while_removing_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let bundle = *blake3::hash(b"fixture bundle").as_bytes();
    let of_report = retention(ArtifactKind::Report, report)?;
    let of_bundle = retention(ArtifactKind::FixtureBundle, bundle)?;
    sweep(
        |sandbox, publisher| {
            inputs.publish(publisher)?;
            let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
            orphan_fixture_bundle(&mut store, b"fixture bundle")?;
            let history = ConformanceHistoryV1::new(profile)
                .append(Kind::Retention, of_report.record_digest)
                .append(Kind::Retention, of_bundle.record_digest);
            publish_records(
                publisher,
                &inputs,
                &history,
                &[
                    &of_report.to_canonical_cbor()?,
                    &of_bundle.to_canonical_cbor()?,
                ],
            )?;
            Ok(())
        },
        |publisher| {
            for _ in 0..2 {
                publisher.remove_retired_v1(&request(&of_bundle, profile, "2027-01-01", 2))?;
                publisher.remove_retired_v1(&request(&of_report, profile, "2027-01-01", 2))?;
            }
            Ok(())
        },
    )
}

#[test]
fn a_history_naming_a_retention_record_that_is_not_stored_is_refused() -> TestResult {
    let (_sandbox, mut publisher, _inputs, mut store) = empty()?;
    let record = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    let history = ConformanceHistoryV1::new(PROFILE).append(Kind::Retention, record.record_digest);
    store.create(
        &StoreEntryV1::History {
            profile_digest: PROFILE,
            position: 1,
        },
        &chs1(&history)?,
    )?;
    let ask = request(&record, PROFILE, "2027-01-01", 2);
    assert_eq!(
        publisher.remove_retired_v1(&ask).err(),
        Some(Error::RetentionRecordNotPublished)
    );
    store.create(
        &StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            record.record_digest,
        ),
        b"not a record",
    )?;
    assert!(matches!(
        publisher.remove_retired_v1(&ask).err(),
        Some(Error::Governance(_))
    ));
    Ok(())
}

#[test]
fn a_tombstone_that_does_not_decode_is_refused() -> TestResult {
    let (_sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    store.create(
        &StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        },
        b"not a tombstone",
    )?;
    assert!(matches!(
        publisher
            .remove_retired_v1(&request(&record, PROFILE, "2027-01-01", 2))
            .err(),
        Some(Error::Governance(_))
    ));
    Ok(())
}

#[test]
fn a_tombstone_field_of_the_wrong_type_is_refused() -> TestResult {
    let mut removal = ConformanceRemovalV1 {
        artifact_kind: ArtifactKind::Report,
        artifact_digest: [1; 32],
        retention_record_digest: [2; 32],
        profile_digest: [3; 32],
        removal_date: "2027-01-01".to_owned(),
        current_stable_major: 2,
        record_digest: [0; 32],
    };
    removal.record_digest = removal.computed_record_digest();
    let canonical = removal.to_canonical_cbor()?;
    for position in 2..=7 {
        let Value::Array(mut items) = ciborium::from_reader::<Value, _>(canonical.as_slice())?
        else {
            return Err("not an array".into());
        };
        items[position] = if position == 6 {
            Value::Bytes(vec![1])
        } else {
            Value::Text("x".to_owned())
        };
        let mut altered = Vec::new();
        ciborium::into_writer(&Value::Array(items), &mut altered)?;
        assert!(
            ConformanceRemovalV1::from_canonical_cbor(&altered).is_err(),
            "{position}"
        );
    }
    Ok(())
}
