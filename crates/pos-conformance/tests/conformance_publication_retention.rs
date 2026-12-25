#![cfg(target_os = "linux")]
//! Public-interface tests for retention-checked removal: nothing is deleted before both CRT1
//! bounds are met, and a removed artifact can never be published again.

pub mod support;

use ciborium::value::Value;
use pos_conformance::conformance_publication::{
    ConformancePublicationErrorV1 as Error, ConformancePublicationIndexV1,
    ConformancePublicationStorePortV1, ConformancePublisherV1, ConformanceRemovalV1,
    CreateOutcomeV1, FilesystemPublicationStoreV1, GovernancePublicationV1, PublishedHistoryV1,
    PublishedObjectKindV1, PublishedObjectV1, RemovalRequestV1, StoreEntryV1, StoreRecordKindV1,
};
use pos_conformance::{
    ConformanceArtifactKindV1 as ArtifactKind, ConformanceGovernanceErrorV1,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceHistoryV1, ConformancePromotionReportsV1,
    ConformancePromotionV1, ConformanceRetentionV1, ImplementationIdentityV1, ProfileLifecycleV1,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use support::publication_fixture::{
    chs1, forge_checkpoint, hex, manifest_key, manifest_value, newest_anchor, sweep, tree_snapshot,
    with_signer, Inputs, Sandbox, HISTORY_SEED, LIMITATIONS,
};
use support::TestResult;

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
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    history: &ConformanceHistoryV1,
    records: &[&[u8]],
) -> TestResult<PublishedHistoryV1> {
    let history = chs1(history)?;
    let anchor = sandbox.anchor()?;
    Ok(inputs.with_bundle(|trust| {
        let input = GovernancePublicationV1 {
            segments: &[],
            history: &[&history],
            records,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.publish_governance_v1(&input, anchor, signer)
        })
    })??)
}

/// Publish a history of one CRT1 record of `kind` and `digest`; returns the record and history.
fn retire<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    profile: [u8; 32],
    kind: ArtifactKind,
    digest: [u8; 32],
) -> TestResult<(ConformanceRetentionV1, ConformanceHistoryV1)> {
    let record = retention(kind, digest)?;
    let history = ConformanceHistoryV1::new(profile).append(Kind::Retention, record.record_digest);
    let bytes = record.to_canonical_cbor()?;
    publish_records(sandbox, publisher, inputs, &history, &[&bytes])?;
    Ok((record, history))
}

/// Ask `publisher` to remove what `record` retires, building on the newest checkpoint.
fn remove<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    record: &ConformanceRetentionV1,
    profile: [u8; 32],
    today: &str,
    major: u64,
) -> TestResult<Result<ConformanceRemovalV1, Error>> {
    let inputs = Inputs::new()?;
    let anchor = newest_anchor(&sandbox.path("store"))?;
    inputs.with_bundle(|trust| {
        let request = RemovalRequestV1 {
            retention_record_digest: record.record_digest,
            profile_digest: profile,
            today,
            current_stable_major: major,
            trust: *trust,
            anchor,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.remove_retired_v1(&request, signer)
        })
        .map(|removed| removed.map(|(removal, _)| removal))
    })
}

/// Bind `key` to `value` in the manifest, without any check.
fn force_binding(sandbox: &Sandbox, key: Vec<u8>, value: [u8; 32]) -> TestResult {
    let inserts = BTreeMap::from([(key, value)]);
    let store = sandbox.path("store");
    forge_checkpoint(&store, &Inputs::new()?, &inserts, &BTreeSet::new())?;
    Ok(())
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
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let evaluator = inputs.report.evaluator_binary_digest;
    let (retired_report, history) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    let removal = remove(
        &sandbox,
        &mut publisher,
        &retired_report,
        profile,
        "2027-01-01",
        2,
    )??;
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
            .verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)
            .err(),
        Some(Error::ReportRemoved(report))
    );
    assert_eq!(
        inputs.publish(&mut publisher, sandbox.anchor()?).err(),
        Some(Error::ReportRemoved(report))
    );

    let retired_evaluator = retention(ArtifactKind::EvaluatorBinary, evaluator)?;
    let history = history.append(Kind::Retention, retired_evaluator.record_digest);
    publish_records(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[&retired_evaluator.to_canonical_cbor()?],
    )?;
    remove(
        &sandbox,
        &mut publisher,
        &retired_evaluator,
        profile,
        "2027-01-01",
        2,
    )??;
    assert!(!object_dir(&sandbox, "evaluator", &evaluator).exists());
    let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    assert_eq!(
        other.publish(&mut publisher, sandbox.anchor()?).err(),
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
        &sandbox,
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
        remove(&sandbox, &mut publisher, &record, PROFILE, "2026-12-31", 2)?.err(),
        too_early
    );
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 1)?.err(),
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
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    let removal = remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)??;
    assert_eq!(removal.artifact_kind, ArtifactKind::FixtureBundle);
    assert!(!object_dir(&sandbox, "fixture-bundle", &name).exists());
    let after = tree_snapshot(&sandbox.path("store"))?;
    let repeated = remove(&sandbox, &mut publisher, &record, PROFILE, "2028-03-04", 3)??;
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
    type WriterLock =
        <FilesystemPublicationStoreV1 as ConformancePublicationStorePortV1>::WriterLock;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, Error> {
        self.inner.lock_writer()
    }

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

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, Error> {
        self.inner.checkpoint_sequences()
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
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::StoreRead)
    );
    let tombstone = StoreEntryV1::Removal {
        artifact_kind: ArtifactKind::FixtureBundle,
        artifact_digest: name,
    };
    assert!(store.read(&tombstone, 1 << 20)?.is_some());
    assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());

    let mut resumed = ConformancePublisherV1::new(store.clone());
    let removal = remove(&sandbox, &mut resumed, &record, PROFILE, "2027-01-01", 2)??;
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
    let mut publisher = failing(&sandbox, 4)?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, profile, "2027-01-01", 2)?.err(),
        Some(Error::StoreRead)
    );
    let reports = sandbox.path("store").join("reports").join(hex(&report));
    assert!(reports.exists());
    assert!(!object_dir(&sandbox, "attestation", &blake3_of(&inputs.envelope)).exists());

    let mut resumed = ConformancePublisherV1::new(FilesystemPublicationStoreV1::open_v1(
        &sandbox.path("store"),
    )?);
    remove(&sandbox, &mut resumed, &record, profile, "2027-01-01", 2)??;
    assert!(!reports.exists());
    assert_eq!(
        resumed
            .verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)
            .err(),
        Some(Error::ReportRemoved(report))
    );
    Ok(())
}

/// A published report whose removal wrote its tombstone and then stopped after `allowed`
/// deletions.
fn stopped_report_removal(allowed: usize) -> TestResult<(Sandbox, Inputs, ConformanceRetentionV1)> {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, allowed)?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::Report,
        report,
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, profile, "2027-01-01", 2)?.err(),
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
            .verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)
            .err(),
        Some(Error::ReportRemoved(report))
    );
    let anchor = sandbox.anchor()?;
    assert_eq!(
        inputs
            .with_bundle(|trust| {
                publisher.verify_published_report_with_trust_v1(&report, trust, anchor)
            })
            .err(),
        Some(Error::ReportRemoved(report))
    );
    Ok(())
}

#[test]
fn a_repeated_removal_with_an_undecodable_index_deletes_nothing() -> TestResult {
    let (sandbox, inputs, record) = stopped_report_removal(0)?;
    let report = inputs.report.report_digest;
    let reports = sandbox.path("store").join("reports").join(hex(&report));
    fs::write(reports.join("index.cpi1"), b"garbage")?;
    let profile = inputs.report.profile_digest;
    let mut publisher = resume_publisher(&sandbox)?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, profile, "2027-01-01", 2)?.err(),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::ReportIndex(
            report
        )))
    );
    assert!(reports.exists());
    assert_eq!(report_objects(&sandbox, &inputs), [true; 3]);
    Ok(())
}

#[test]
fn a_leftover_report_staging_directory_is_cleaned_after_the_index_is_gone() -> TestResult {
    let (sandbox, inputs, record) = stopped_report_removal(4)?;
    let report = inputs.report.report_digest;
    let reports = sandbox.path("store").join("reports");
    let staging = reports.join(format!(".removing-reports-{}", hex(&report)));
    fs::rename(reports.join(hex(&report)), &staging)?;
    remove(
        &sandbox,
        &mut resume_publisher(&sandbox)?,
        &record,
        inputs.report.profile_digest,
        "2027-01-01",
        2,
    )??;
    assert!(!staging.exists());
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
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::StoreRead)
    );
    let mut resumed = resume_publisher(&sandbox)?;
    let early = Some(Error::Governance(
        ConformanceGovernanceErrorV1::RemovalTooEarly,
    ));
    assert_eq!(
        remove(&sandbox, &mut resumed, &record, PROFILE, "2026-12-31", 2)?.err(),
        early
    );
    assert_eq!(
        remove(&sandbox, &mut resumed, &record, PROFILE, "2027-01-01", 1)?.err(),
        early
    );
    assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    Ok(())
}

#[test]
fn a_tombstone_under_another_retention_record_is_a_conflict() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let first = retention(ArtifactKind::FixtureBundle, name)?;
    let second = ConformanceRetentionV1::new(name, ArtifactKind::FixtureBundle, "2025-06-01", 0)?;
    let history = ConformanceHistoryV1::new(PROFILE)
        .append(Kind::Retention, first.record_digest)
        .append(Kind::Retention, second.record_digest);
    publish_records(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[&first.to_canonical_cbor()?, &second.to_canonical_cbor()?],
    )?;
    remove(&sandbox, &mut publisher, &first, PROFILE, "2027-06-01", 2)??;
    assert_eq!(
        remove(&sandbox, &mut publisher, &second, PROFILE, "2027-06-01", 2)?.err(),
        Some(Error::DigestConflict(StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        }))
    );
    Ok(())
}

#[test]
fn a_tombstone_left_by_a_stopped_removal_is_refused_for_another_retention_record() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, 0)?;
    let inputs = Inputs::new()?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let first = retention(ArtifactKind::FixtureBundle, name)?;
    let second = ConformanceRetentionV1::new(name, ArtifactKind::FixtureBundle, "2025-06-01", 0)?;
    let history = ConformanceHistoryV1::new(PROFILE)
        .append(Kind::Retention, first.record_digest)
        .append(Kind::Retention, second.record_digest);
    publish_records(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[&first.to_canonical_cbor()?, &second.to_canonical_cbor()?],
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &first, PROFILE, "2027-06-01", 2)?.err(),
        Some(Error::StoreRead)
    );
    // Dropping the newest checkpoint leaves the tombstone file unbound.
    fs::remove_dir_all(
        sandbox
            .path("store")
            .join("checkpoints")
            .join(sandbox.anchor()?.sequence.to_string()),
    )?;

    let before = tree_snapshot(&sandbox.path("store"))?;
    let mut resumed = resume_publisher(&sandbox)?;
    assert_eq!(
        remove(&sandbox, &mut resumed, &second, PROFILE, "2027-06-01", 2)?.err(),
        Some(Error::DigestConflict(StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        }))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    Ok(())
}

#[test]
fn a_swapped_retention_record_is_refused_before_its_kind_is_judged() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (named, _) = retire(
        &sandbox,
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
        remove(&sandbox, &mut publisher, &named, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::DigestConflict(StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            named.record_digest
        )))
    );
    Ok(())
}

#[test]
fn a_bound_segment_of_another_profile_is_refused() -> TestResult {
    let (sandbox, mut publisher, _inputs, mut store) = empty()?;
    let other = ConformanceHistoryV1::new([6; 32]).append(Kind::Retention, [1; 32]);
    let segment = other.segments()?.pop().ok_or("no segment")?;
    let entry = StoreEntryV1::History {
        profile_digest: PROFILE,
        record_digest: segment.record_digest,
    };
    store.create(&entry, &segment.to_canonical_cbor()?)?;
    force_binding(
        &sandbox,
        manifest_key(0, 0, &PROFILE),
        segment.record_digest,
    )?;
    let record = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::CheckpointEntryMismatch(entry))
    );
    Ok(())
}

#[test]
fn a_stored_retention_record_under_another_digest_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (named, _) = retire(
        &sandbox,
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
        remove(&sandbox, &mut publisher, &named, PROFILE, "2027-01-01", 2)?.err(),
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
            &sandbox,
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
        force_binding(&sandbox, manifest_key(2, 2, &name), forged.record_digest)?;
        let before = tree_snapshot(&sandbox.path("store"))?;
        assert_eq!(
            remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
            Some(Error::DigestConflict(tombstone))
        );
        assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
        assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    }
    Ok(())
}

#[test]
fn a_removal_stopped_before_its_checkpoint_commits_the_stored_tombstone_later() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = failing(&sandbox, 0)?;
    let inputs = Inputs::new()?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::StoreRead)
    );
    // Dropping the newest checkpoint leaves the tombstone file unbound.
    let newest = sandbox.anchor()?.sequence;
    fs::remove_dir_all(
        sandbox
            .path("store")
            .join("checkpoints")
            .join(newest.to_string()),
    )?;

    let mut resumed = resume_publisher(&sandbox)?;
    let removal = remove(&sandbox, &mut resumed, &record, PROFILE, "2028-03-04", 3)??;
    assert_eq!(removal.removal_date, "2027-01-01");
    assert_eq!(removal.current_stable_major, 2);
    assert_eq!(sandbox.anchor()?.sequence, newest);
    assert_eq!(
        manifest_value(&sandbox.path("store"), newest, &manifest_key(2, 2, &name))?,
        Some(removal.record_digest)
    );
    assert!(!object_dir(&sandbox, "fixture-bundle", &name).exists());
    Ok(())
}

#[test]
fn an_unbound_tombstone_that_fails_its_check_is_a_conflict() -> TestResult {
    for readable in [true, false] {
        let (sandbox, mut publisher, inputs, mut store) = empty()?;
        let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
        let (record, _) = retire(
            &sandbox,
            &mut publisher,
            &inputs,
            PROFILE,
            ArtifactKind::FixtureBundle,
            name,
        )?;
        let mut other = ConformanceRemovalV1 {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
            retention_record_digest: record.record_digest,
            profile_digest: [6; 32],
            removal_date: "2027-01-01".to_owned(),
            current_stable_major: 2,
            record_digest: [0; 32],
        };
        other.record_digest = other.computed_record_digest();
        let bytes = if readable {
            other.to_canonical_cbor()?
        } else {
            b"garbage".to_vec()
        };
        let tombstone = StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        };
        store.create(&tombstone, &bytes)?;
        let before = sandbox.anchor()?;
        assert_eq!(
            remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
            Some(Error::DigestConflict(tombstone))
        );
        assert_eq!(sandbox.anchor()?, before);
        assert!(object_dir(&sandbox, "fixture-bundle", &name).exists());
    }
    Ok(())
}

#[test]
fn an_unbound_tombstone_is_committed_only_with_a_date_and_major_the_request_allows() -> TestResult {
    // The request is made on the first day and major the record allows.
    for (date, major, accepted) in [
        ("2027-01-01", 2, true),
        ("2026-12-31", 2, false),
        ("2027-01-02", 2, false),
        ("2027-01-01", 3, false),
    ] {
        let (sandbox, mut publisher, inputs, mut store) = empty()?;
        let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
        let (record, _) = retire(
            &sandbox,
            &mut publisher,
            &inputs,
            PROFILE,
            ArtifactKind::FixtureBundle,
            name,
        )?;
        let mut planted = ConformanceRemovalV1 {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
            retention_record_digest: record.record_digest,
            profile_digest: PROFILE,
            removal_date: date.to_owned(),
            current_stable_major: major,
            record_digest: [0; 32],
        };
        planted.record_digest = planted.computed_record_digest();
        let tombstone = StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::FixtureBundle,
            artifact_digest: name,
        };
        store.create(&tombstone, &planted.to_canonical_cbor()?)?;
        let before = tree_snapshot(&sandbox.path("store"))?;
        let removed = remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?;
        if accepted {
            assert_eq!(removed?, planted);
        } else {
            assert_eq!(removed.err(), Some(Error::DigestConflict(tombstone)));
            assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
        }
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
    let (sandbox, mut publisher, inputs, _store) = empty()?;
    let unpublished = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    let not_published = Some(Error::RetentionRecordNotPublished);
    assert_eq!(
        remove(
            &sandbox,
            &mut publisher,
            &unpublished,
            PROFILE,
            "2027-01-01",
            2
        )?
        .err(),
        not_published
    );
    let (receipt, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        [2; 32],
    )?;
    assert_eq!(
        remove(
            &sandbox,
            &mut publisher,
            &unpublished,
            PROFILE,
            "2027-01-01",
            2
        )?
        .err(),
        not_published
    );
    assert_eq!(
        remove(&sandbox, &mut publisher, &receipt, [6; 32], "2027-01-01", 2)?.err(),
        not_published
    );
    Ok(())
}

#[test]
fn a_stored_retention_record_that_no_history_names_is_not_a_removal_authority() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (named, _) = retire(
        &sandbox,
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
        remove(
            &sandbox,
            &mut publisher,
            &stored_only,
            PROFILE,
            "2027-01-01",
            2
        )?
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
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let profile = inputs.report.profile_digest;
    let promotion = candidate_promotion(profile);
    let retired_report = retention(ArtifactKind::Report, inputs.report.report_digest)?;
    let mut history = ConformanceHistoryV1::new(profile)
        .append(Kind::Promotion, promotion.record_digest)
        .append(Kind::Retention, retired_report.record_digest);
    publish_records(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[
            &promotion.to_canonical_cbor()?,
            &retired_report.to_canonical_cbor()?,
        ],
    )?;
    remove(
        &sandbox,
        &mut publisher,
        &retired_report,
        profile,
        "2027-01-01",
        2,
    )??;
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
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&retired.to_canonical_cbor()?],
        )?;
        let removal = remove(&sandbox, &mut publisher, &retired, profile, "2027-01-01", 2)??;
        assert_eq!(removal.artifact_kind, artifact);
        assert_eq!(
            other.publish(&mut publisher, sandbox.anchor()?).err(),
            Some(Error::ObjectRemoved(object(kind, digest)))
        );
    }
    Ok(())
}

#[test]
fn artifact_kinds_the_store_does_not_hold_are_refused() -> TestResult {
    let (sandbox, mut publisher, inputs, _store) = empty()?;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::NormativeSpec,
        [1; 32],
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::NotStoredKind(ArtifactKind::NormativeSpec))
    );
    Ok(())
}

#[test]
fn an_unpublished_report_cannot_be_removed() -> TestResult {
    let (sandbox, mut publisher, inputs, _store) = empty()?;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::Report,
        [4; 32],
    )?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::ReportNotPublished([4; 32]))
    );
    Ok(())
}

#[test]
fn objects_a_published_report_names_are_still_referenced() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (evaluator, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        profile,
        ArtifactKind::EvaluatorBinary,
        inputs.report.evaluator_binary_digest,
    )?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        remove(
            &sandbox,
            &mut publisher,
            &evaluator,
            profile,
            "2027-01-01",
            2
        )?
        .err(),
        Some(Error::StillReferenced(report))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);

    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let promotion = candidate_promotion(profile);
    let retired_profile = retention(ArtifactKind::ConformanceProfile, profile)?;
    let history = ConformanceHistoryV1::new(profile)
        .append(Kind::Promotion, promotion.record_digest)
        .append(Kind::Retention, retired_profile.record_digest);
    publish_records(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[
            &promotion.to_canonical_cbor()?,
            &retired_profile.to_canonical_cbor()?,
        ],
    )?;
    assert_eq!(
        remove(
            &sandbox,
            &mut publisher,
            &retired_profile,
            profile,
            "2027-01-01",
            2
        )?
        .err(),
        Some(Error::StillReferenced(report))
    );
    Ok(())
}

#[test]
fn permanent_entries_have_no_removal() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::NormativeSpec,
        [1; 32],
    )?;
    let missing = StoreEntryV1::Object(object(PublishedObjectKindV1::Limitations, [1; 32]));
    let before = tree_snapshot(&sandbox.path("store"))?;
    for permanent in [
        StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Retention),
            record.record_digest,
        ),
        StoreEntryV1::Record(StoreRecordKindV1::ImpactSegment, [2; 32]),
        StoreEntryV1::Record(StoreRecordKindV1::ConflictSegment, [3; 32]),
        StoreEntryV1::History {
            profile_digest: PROFILE,
            record_digest: [1; 32],
        },
        StoreEntryV1::Checkpoint(1),
        StoreEntryV1::ManifestNode([1; 32]),
        StoreEntryV1::RevocationNode([1; 32]),
        StoreEntryV1::Removal {
            artifact_kind: ArtifactKind::Report,
            artifact_digest: [1; 32],
        },
        StoreEntryV1::Object(object(
            PublishedObjectKindV1::TrustPolicy,
            *blake3::hash(&inputs.chain[0]).as_bytes(),
        )),
        StoreEntryV1::Object(object(
            PublishedObjectKindV1::TrustSnapshot,
            *blake3::hash(&inputs.snapshots[0]).as_bytes(),
        )),
        StoreEntryV1::Object(object(
            PublishedObjectKindV1::BuildProvenance,
            *blake3::hash(&inputs.build_provenance).as_bytes(),
        )),
    ] {
        assert_eq!(
            store.remove(&permanent).err(),
            Some(Error::RemovalForbidden),
            "{permanent:?}"
        );
    }
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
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
            inputs.publish(publisher, sandbox.anchor()?)?;
            let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
            orphan_fixture_bundle(&mut store, b"fixture bundle")?;
            let history = ConformanceHistoryV1::new(profile)
                .append(Kind::Retention, of_report.record_digest)
                .append(Kind::Retention, of_bundle.record_digest);
            publish_records(
                sandbox,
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
        |sandbox, publisher| {
            for _ in 0..2 {
                for record in [&of_bundle, &of_report] {
                    remove(sandbox, publisher, record, profile, "2027-01-01", 2)
                        .map_err(|_| Error::NotAStore)??;
                }
            }
            Ok(())
        },
    )
}

#[test]
fn a_history_naming_a_retention_record_that_is_not_stored_is_refused() -> TestResult {
    let (sandbox, mut publisher, _inputs, mut store) = empty()?;
    let record = retention(ArtifactKind::FixtureBundle, [1; 32])?;
    let history = ConformanceHistoryV1::new(PROFILE).append(Kind::Retention, record.record_digest);
    let segment = history.segments()?.pop().ok_or("no segment")?;
    store.create(
        &StoreEntryV1::History {
            profile_digest: PROFILE,
            record_digest: segment.record_digest,
        },
        &segment.to_canonical_cbor()?,
    )?;
    force_binding(
        &sandbox,
        manifest_key(0, 0, &PROFILE),
        segment.record_digest,
    )?;
    let entry = StoreEntryV1::Record(
        StoreRecordKindV1::History(Kind::Retention),
        record.record_digest,
    );
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::ObjectMissing(entry))
    );
    store.create(&entry, b"not a record")?;
    assert!(matches!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        Some(Error::Governance(_))
    ));
    Ok(())
}

#[test]
fn a_bound_tombstone_that_is_missing_or_does_not_decode_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let (record, _) = retire(
        &sandbox,
        &mut publisher,
        &inputs,
        PROFILE,
        ArtifactKind::FixtureBundle,
        name,
    )?;
    force_binding(&sandbox, manifest_key(2, 2, &name), [7; 32])?;
    let tombstone = StoreEntryV1::Removal {
        artifact_kind: ArtifactKind::FixtureBundle,
        artifact_digest: name,
    };
    let refused = Some(Error::CheckpointEntryMismatch(tombstone));
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        refused
    );
    store.create(&tombstone, b"not a tombstone")?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, PROFILE, "2027-01-01", 2)?.err(),
        refused
    );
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

/// Whether the store holds the subject artifact, the limitations text and the evaluator release
/// of `inputs`.
fn report_objects(sandbox: &Sandbox, inputs: &Inputs) -> [bool; 3] {
    [
        ("subject", inputs.report.subject_artifact_digest),
        ("limitations", inputs.report.limitations_digest),
        ("evaluator-release", blake3_of(&inputs.evaluator_release)),
    ]
    .map(|(directory, name)| object_dir(sandbox, directory, &name).exists())
}

/// Retire the report of `inputs` as the next record of `history` and remove it.
fn retire_and_remove(
    sandbox: &Sandbox,
    publisher: &mut Publisher,
    inputs: &Inputs,
    history: &mut ConformanceHistoryV1,
) -> TestResult {
    let record = retention(ArtifactKind::Report, inputs.report.report_digest)?;
    *history = history
        .clone()
        .append(Kind::Retention, record.record_digest);
    let bytes = record.to_canonical_cbor()?;
    publish_records(sandbox, publisher, inputs, history, &[&bytes])?;
    let profile = inputs.report.profile_digest;
    remove(sandbox, publisher, &record, profile, "2027-01-01", 2)??;
    Ok(())
}

/// A second report over the same subject artifact, limitations text and evaluator release.
fn sharing_report() -> TestResult<Inputs> {
    Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])
}

#[test]
fn objects_of_a_report_go_with_the_last_report_that_names_them() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let other = sharing_report()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    other.publish(&mut publisher, sandbox.anchor()?)?;
    let mut history = ConformanceHistoryV1::new(inputs.report.profile_digest);

    retire_and_remove(&sandbox, &mut publisher, &inputs, &mut history)?;
    assert_eq!(report_objects(&sandbox, &other), [true; 3]);
    let report = other.report.report_digest;
    assert!(publisher
        .verify_published_report_v1(&report, other.pins, sandbox.anchor()?)
        .is_ok());

    retire_and_remove(&sandbox, &mut publisher, &other, &mut history)?;
    assert_eq!(report_objects(&sandbox, &other), [false; 3]);
    // The other objects of a report have their own retention, or are permanent.
    for (directory, name) in [
        ("profile", inputs.report.profile_digest),
        ("fixture-bundle", inputs.report.fixture_bundle_digest),
        ("evaluator", inputs.report.evaluator_binary_digest),
        ("build-provenance", blake3_of(&inputs.build_provenance)),
    ] {
        assert!(
            object_dir(&sandbox, directory, &name).exists(),
            "{directory}"
        );
    }
    Ok(())
}

#[test]
fn an_object_no_other_report_names_goes_while_the_shared_ones_stay() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let own_text = [LIMITATIONS, b"More limits.\n"].concat();
    let other = Inputs::build(&own_text, 7, |report| report.report_id = [2; 16])?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    other.publish(&mut publisher, sandbox.anchor()?)?;
    let mut history = ConformanceHistoryV1::new(inputs.report.profile_digest);
    retire_and_remove(&sandbox, &mut publisher, &inputs, &mut history)?;
    assert_eq!(report_objects(&sandbox, &inputs), [true, false, true]);
    assert_eq!(report_objects(&sandbox, &other), [true; 3]);
    Ok(())
}

#[test]
fn a_report_removal_stopped_at_any_deletion_is_completed_by_repeating_it() -> TestResult {
    // The three objects, the attestation and the index.
    for allowed in 0..5 {
        let (sandbox, inputs, record) = stopped_report_removal(allowed)?;
        let profile = inputs.report.profile_digest;
        let mut resumed = resume_publisher(&sandbox)?;
        remove(&sandbox, &mut resumed, &record, profile, "2027-01-01", 2)??;
        assert_eq!(report_objects(&sandbox, &inputs), [false; 3], "{allowed}");
        let report = hex(&inputs.report.report_digest);
        assert!(!sandbox.path("store/reports").join(report).exists());
        let attestation = blake3_of(&inputs.envelope);
        assert!(!object_dir(&sandbox, "attestation", &attestation).exists());
    }
    Ok(())
}

#[test]
fn a_removal_resumed_after_another_publication_keeps_what_that_report_names() -> TestResult {
    // The second report shares all three objects, or all but the limitations text.
    let own_text = [LIMITATIONS, b"More limits.\n"].concat();
    let cases = [
        (sharing_report()?, [true; 3]),
        (
            Inputs::build(&own_text, 7, |report| report.report_id = [2; 16])?,
            [true, false, true],
        ),
    ];
    for (other, first_left) in cases {
        let (sandbox, inputs, record) = stopped_report_removal(0)?;
        let mut resumed = resume_publisher(&sandbox)?;
        other.publish(&mut resumed, sandbox.anchor()?)?;
        // A second publication, so that the report is listed several checkpoints back. Its own
        // limitations text keeps it from naming the removed report's.
        let third_text = [LIMITATIONS, b"Third limits.\n"].concat();
        let third = Inputs::build(&third_text, 7, |report| report.report_id = [3; 16])?;
        third.publish(&mut resumed, sandbox.anchor()?)?;
        let profile = inputs.report.profile_digest;
        remove(&sandbox, &mut resumed, &record, profile, "2027-01-01", 2)??;
        assert_eq!(report_objects(&sandbox, &inputs), first_left);
        assert_eq!(report_objects(&sandbox, &other), [true; 3]);
        let attestation = blake3_of(&inputs.envelope);
        assert!(!object_dir(&sandbox, "attestation", &attestation).exists());
        let report = other.report.report_digest;
        assert!(resumed
            .verify_published_report_v1(&report, other.pins, sandbox.anchor()?)
            .is_ok());
    }
    Ok(())
}

#[test]
fn a_repeated_removal_deletes_nothing_for_an_index_the_manifest_did_not_hold() -> TestResult {
    let second = sharing_report()?;
    let edits: [fn(&mut ConformancePublicationIndexV1, &ConformancePublicationIndexV1); 3] = [
        |index, other| index.clone_from(other),
        |index, other| index.attestation_object = other.attestation_object,
        |index, _| index.subject_object = [9; 32],
    ];
    for edit in edits {
        let (sandbox, inputs, record) = stopped_report_removal(0)?;
        let mut publisher = resume_publisher(&sandbox)?;
        second.publish(&mut publisher, sandbox.anchor()?)?;
        let index_at = |report: &[u8; 32]| {
            sandbox
                .path("store/reports")
                .join(hex(report))
                .join("index.cpi1")
        };
        let report = inputs.report.report_digest;
        let path = index_at(&report);
        let other_path = index_at(&second.report.report_digest);
        let other = ConformancePublicationIndexV1::from_canonical_cbor(&fs::read(other_path)?)?;
        let mut index = ConformancePublicationIndexV1::from_canonical_cbor(&fs::read(&path)?)?;
        edit(&mut index, &other);
        index.record_digest = index.computed_record_digest();
        fs::write(&path, index.to_canonical_cbor()?)?;
        let before = tree_snapshot(&sandbox.path("store"))?;
        let profile = inputs.report.profile_digest;
        assert_eq!(
            remove(&sandbox, &mut publisher, &record, profile, "2027-01-01", 2)?.err(),
            Some(Error::CheckpointEntryMismatch(StoreEntryV1::ReportIndex(
                report
            )))
        );
        assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    }
    Ok(())
}

#[test]
fn an_object_a_trap_reproduction_index_names_is_kept() -> TestResult {
    let inputs = Inputs::new()?;
    let release = blake3_of(&inputs.evaluator_release);
    for (code, digest, left) in [
        (30, inputs.report.limitations_digest, [false, true, false]),
        (28, release, [false, false, true]),
    ] {
        let sandbox = Sandbox::new()?;
        let mut publisher = sandbox.publisher()?;
        inputs.publish(&mut publisher, sandbox.anchor()?)?;
        let mut key = manifest_key(3, code, &digest);
        key.extend_from_slice(&[1; 32]);
        force_binding(&sandbox, key, [2; 32])?;
        let mut history = ConformanceHistoryV1::new(inputs.report.profile_digest);
        retire_and_remove(&sandbox, &mut publisher, &inputs, &mut history)?;
        assert_eq!(report_objects(&sandbox, &inputs), left, "code {code}");
    }
    Ok(())
}

#[test]
fn a_later_report_writes_a_removed_object_again() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let mut key = manifest_key(3, 24, &blake3_of(&inputs.snapshots[0]));
    key.extend_from_slice(&inputs.report.report_digest);
    let root = sandbox.path("store");
    assert!(manifest_value(&root, sandbox.anchor()?.sequence, &key)?.is_some());

    let mut history = ConformanceHistoryV1::new(inputs.report.profile_digest);
    retire_and_remove(&sandbox, &mut publisher, &inputs, &mut history)?;
    assert_eq!(report_objects(&sandbox, &inputs), [false; 3]);
    assert_eq!(
        manifest_value(&root, sandbox.anchor()?.sequence, &key)?,
        None
    );

    sharing_report()?.publish(&mut publisher, sandbox.anchor()?)?;
    assert_eq!(report_objects(&sandbox, &inputs), [true; 3]);
    Ok(())
}

#[test]
fn a_repeated_removal_needs_the_checkpoints_that_listed_the_report() -> TestResult {
    let (sandbox, inputs, record) = stopped_report_removal(0)?;
    let newest = sandbox.anchor()?.sequence;
    let below = sandbox
        .path("store/checkpoints")
        .join((newest - 1).to_string())
        .join("checkpoint.json");
    let profile = inputs.report.profile_digest;
    let mut publisher = resume_publisher(&sandbox)?;
    let refused = Some(Error::HistoryRolledBack);
    fs::write(&below, b"another checkpoint")?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, profile, "2027-01-01", 2)?.err(),
        refused
    );
    fs::remove_file(&below)?;
    assert_eq!(
        remove(&sandbox, &mut publisher, &record, profile, "2027-01-01", 2)?.err(),
        refused
    );
    assert_eq!(report_objects(&sandbox, &inputs), [true; 3]);
    Ok(())
}

#[test]
fn a_removal_never_follows_a_linked_directory_or_a_staging_file() -> TestResult {
    let (sandbox, _publisher, _inputs, mut store) = empty()?;
    let name = orphan_fixture_bundle(&mut store, b"fixture bundle")?;
    let entry = StoreEntryV1::Object(object(PublishedObjectKindV1::FixtureBundle, name));
    let staging = format!(".removing-objects-fixture-bundle-{}", hex(&name));
    let directory = sandbox.path("store/objects/fixture-bundle");
    fs::write(directory.join(&staging), b"x")?;
    assert_eq!(store.remove(&entry).err(), Some(Error::UnsafeEntry));
    fs::remove_file(directory.join(&staging))?;

    let outside = sandbox.path("outside");
    fs::rename(&directory, &outside)?;
    fs::create_dir(outside.join(&staging))?;
    fs::write(outside.join(&staging).join("kept"), b"x")?;
    std::os::unix::fs::symlink(&outside, &directory)?;
    assert_eq!(store.remove(&entry).err(), Some(Error::UnsafeEntry));
    assert!(outside.join(&staging).join("kept").exists());

    fs::remove_file(&directory)?;
    assert_eq!(
        store.remove(&entry).err(),
        Some(Error::ObjectMissing(entry))
    );
    Ok(())
}
