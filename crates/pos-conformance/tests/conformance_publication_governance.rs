#![cfg(target_os = "linux")]
//! Public-interface tests for corrections, withdrawals and history publication: a report is
//! never rewritten, and every governance record enters through the append-only history.

pub mod support;

use pos_conformance::conformance_publication::{
    ConformancePublicationErrorV1 as Error, ConformancePublicationIndexV1,
    ConformancePublicationStorePortV1, ConformancePublisherV1, CreateOutcomeV1, EvidenceClassV1,
    FilesystemPublicationStoreV1, GovernancePublicationV1, LifecycleCeilingV1,
    PublicationOutcomeV1, PublishedHistoryV1, PublishedObjectKindV1, PublishedObjectV1,
    StoreEntryV1, StoreRecordKindV1,
};
use pos_conformance::ReportAttestationErrorV1;
use pos_conformance::{
    ClaimLayerV1, ConformanceAffectedReportV1, ConformanceArtifactKindV1,
    ConformanceConflictKindV1, ConformanceConflictResolutionV1, ConformanceConflictSegmentV1,
    ConformanceConflictV1, ConformanceCorrectionReasonV1, ConformanceCorrectionV1,
    ConformanceGovernanceErrorV1, ConformanceHistoryEntryV1,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceHistorySegmentV1, ConformanceHistoryV1,
    ConformanceImpactAnalysisV1, ConformanceImpactEffectV1, ConformanceImpactSegmentV1,
    ConformanceKeyRefusalV1, ConformancePromotionReportsV1, ConformancePromotionV1,
    ConformanceRetentionV1, ConformanceWithdrawalReasonV1, ConformanceWithdrawalSourceKindV1,
    ConformanceWithdrawalSourceV1, ConformanceWithdrawalV1, ImplementationIdentityV1,
    ProfileLifecycleV1,
};
use support::publication_fixture::{
    chs1, forge_checkpoint, hex, manifest_key, signer_key_id, sweep, tree_snapshot, with_signer,
    Inputs, Sandbox, HISTORY_SEED, LIMITATIONS,
};
use support::TestResult;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

type Publisher = ConformancePublisherV1<FilesystemPublicationStoreV1>;

/// A publisher over a new store holding the standard report.
fn published() -> TestResult<(Sandbox, Publisher, Inputs)> {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    Ok((sandbox, publisher, inputs))
}

fn governance<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    history: &ConformanceHistoryV1,
    records: &[&[u8]],
) -> TestResult<Result<PublishedHistoryV1, Error>> {
    governance_with(sandbox, publisher, inputs, history, records, &[])
}

fn governance_with<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    history: &ConformanceHistoryV1,
    records: &[&[u8]],
    segments: &[Vec<u8>],
) -> TestResult<Result<PublishedHistoryV1, Error>> {
    let history = chs1(history)?;
    governance_bytes(sandbox, publisher, inputs, &[&history], records, segments)
}

/// Publish the CHS1 bytes of `history` with `records` and `segments` on the newest checkpoint.
fn governance_bytes<S: ConformancePublicationStorePortV1>(
    sandbox: &Sandbox,
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    history: &[&[u8]],
    records: &[&[u8]],
    segments: &[Vec<u8>],
) -> TestResult<Result<PublishedHistoryV1, Error>> {
    let segments: Vec<&[u8]> = segments.iter().map(Vec::as_slice).collect();
    let anchor = sandbox.anchor()?;
    inputs.with_bundle(|trust| {
        let input = GovernancePublicationV1 {
            history,
            records,
            segments: &segments,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.publish_governance_v1(&input, anchor, signer)
        })
    })
}

/// Map a profile to the newest segment of `history`, without any check.
fn force_history(sandbox: &Sandbox, inputs: &Inputs, history: &ConformanceHistoryV1) -> TestResult {
    let newest = history.segments()?.pop().ok_or("an empty history")?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    store.create(
        &StoreEntryV1::History {
            profile_digest: history.profile_digest,
            record_digest: newest.record_digest,
        },
        &newest.to_canonical_cbor()?,
    )?;
    let inserts = BTreeMap::from([(
        manifest_key(0, 0, &history.profile_digest),
        newest.record_digest,
    )]);
    forge_checkpoint(&sandbox.path("store"), inputs, &inserts, &BTreeSet::new())?;
    Ok(())
}

/// Store an index under its report digest and bind it, without any check.
fn force_index(
    sandbox: &Sandbox,
    inputs: &Inputs,
    index: &ConformancePublicationIndexV1,
) -> TestResult {
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    store.create(
        &StoreEntryV1::ReportIndex(index.report_digest),
        &index.to_canonical_cbor()?,
    )?;
    let inserts = BTreeMap::from([(
        manifest_key(1, 0, &index.report_digest),
        index.record_digest,
    )]);
    forge_checkpoint(&sandbox.path("store"), inputs, &inserts, &BTreeSet::new())?;
    Ok(())
}

/// The stored bytes of the segment `digest` names.
fn stored_segment(
    sandbox: &Sandbox,
    directory: &str,
    digest: Option<[u8; 32]>,
) -> TestResult<Vec<u8>> {
    let digest = digest.ok_or("no segment")?;
    Ok(std::fs::read(
        sandbox
            .path("store/records")
            .join(directory)
            .join(hex(&digest))
            .join("record.cbor"),
    )?)
}

fn history_of(profile: [u8; 32], records: &[(Kind, [u8; 32])]) -> ConformanceHistoryV1 {
    records.iter().fold(
        ConformanceHistoryV1::new(profile),
        |history, (kind, digest)| history.append(*kind, *digest),
    )
}

fn withdrawal(
    report: [u8; 32],
    reason: ConformanceWithdrawalReasonV1,
    source: Option<ConformanceWithdrawalSourceV1>,
    epoch: u64,
    signer: [u8; 32],
) -> ConformanceWithdrawalV1 {
    let mut record = ConformanceWithdrawalV1 {
        withdrawn_report_digest: report,
        withdrawn_claim_layers: vec![ClaimLayerV1::ArtifactIntegrity],
        reason,
        source,
        epoch,
        signer_key_id: signer,
        record_digest: [0; 32],
    };
    record.record_digest = record.computed_record_digest();
    record
}

fn request_withdrawal(report: [u8; 32], epoch: u64) -> ConformanceWithdrawalV1 {
    withdrawal(
        report,
        ConformanceWithdrawalReasonV1::SubmitterRequest,
        None,
        epoch,
        signer_key_id(),
    )
}

/// A correction of `old` with its impact analysis listing `affected`, bound to each other,
/// and the bytes of the segments that hold the list.
fn correction(
    old: [u8; 32],
    affected: &[ConformanceAffectedReportV1],
) -> TestResult<(
    ConformanceCorrectionV1,
    ConformanceImpactAnalysisV1,
    Vec<Vec<u8>>,
)> {
    let mut correction = ConformanceCorrectionV1 {
        corrected_artifact_kind: ConformanceArtifactKindV1::FixtureBundle,
        old_digest: old,
        replacement_digest: [0x77; 32],
        impact_analysis_digest: [0; 32],
        reason: ConformanceCorrectionReasonV1::FixtureDefect,
        approver_ids: vec!["approver".to_owned()],
        epoch: 1,
        record_digest: [0; 32],
    };
    let segments = ConformanceImpactSegmentV1::list(affected)?;
    let mut impact = ConformanceImpactAnalysisV1 {
        correction_subject_digest: correction.correction_subject_digest(),
        report_count: u64::try_from(affected.len())?,
        first_segment: segments.first().map(|first| first.record_digest),
        record_digest: [0; 32],
    };
    impact.record_digest = impact.computed_record_digest();
    correction.impact_analysis_digest = impact.record_digest;
    correction.record_digest = correction.computed_record_digest();
    let segments = segments
        .iter()
        .map(ConformanceImpactSegmentV1::to_canonical_cbor)
        .collect::<Result<_, _>>()?;
    Ok((correction, impact, segments))
}

fn promotion(
    profile: [u8; 32],
    from: ProfileLifecycleV1,
    to: ProfileLifecycleV1,
) -> ConformancePromotionV1 {
    let identity = ImplementationIdentityV1 {
        implementation_id: "independent".to_owned(),
        source_digest: [10; 32],
        build_digest: [11; 32],
        binary_digest: [12; 32],
        public_contract_digest: [13; 32],
        organization_id: None,
    };
    let mut record = ConformancePromotionV1 {
        profile_digest: profile,
        from_lifecycle: from,
        to_lifecycle: to,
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
    record.record_digest = record.computed_record_digest();
    record
}

#[test]
fn a_correction_with_its_withdrawal_leaves_the_report_untouched_and_flags_it() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let (correction, impact, segments) = correction(
        inputs.report.fixture_bundle_digest,
        &[ConformanceAffectedReportV1 {
            report_digest: report,
            effect: ConformanceImpactEffectV1::Withdrawn,
        }],
    )?;
    let withdrawn = withdrawal(
        report,
        ConformanceWithdrawalReasonV1::Corrected,
        Some(ConformanceWithdrawalSourceV1 {
            kind: ConformanceWithdrawalSourceKindV1::Correction,
            record_digest: correction.record_digest,
        }),
        1,
        signer_key_id(),
    );
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, correction.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
            (Kind::Withdrawal, withdrawn.record_digest),
        ],
    );
    let records = [
        correction.to_canonical_cbor()?,
        impact.to_canonical_cbor()?,
        withdrawn.to_canonical_cbor()?,
    ];
    let record_refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    let before = tree_snapshot(&sandbox.path("store"))?;
    let receipt = governance_with(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &record_refs,
        &segments,
    )??;
    assert_eq!(receipt.checkpoint, sandbox.anchor()?);
    assert_eq!(receipt.checkpoint.sequence, 3);
    assert_eq!(receipt.profile_digest, inputs.report.profile_digest);
    assert_eq!(receipt.outcome, PublicationOutcomeV1::Published);
    let after = tree_snapshot(&sandbox.path("store"))?;
    for (path, entry) in &before {
        if path.starts_with("objects") || path.starts_with("reports") {
            assert_eq!(after.get(path), Some(entry), "{path} changed");
        }
    }
    let verified = publisher.verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)?;
    assert_eq!(verified.withdrawals.len(), 1);
    assert_eq!(verified.withdrawals[0].report, inputs.report);
    assert_eq!(
        verified.withdrawals[0].withdrawn_claim_layers,
        [ClaimLayerV1::ArtifactIntegrity]
    );
    assert_eq!(
        verified.withdrawals[0].withdrawal_digest,
        withdrawn.record_digest
    );
    assert_eq!(
        stored_segment(&sandbox, "impact-segment", impact.first_segment)?,
        segments[0]
    );
    let again = governance_with(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &record_refs,
        &segments,
    )??;
    assert_eq!(again.outcome, PublicationOutcomeV1::AlreadyPublished);
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, after);
    Ok(())
}

#[test]
fn a_history_grows_by_appending_and_flags_every_withdrawal() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let (first, second) = (request_withdrawal(report, 1), request_withdrawal(report, 2));
    let first_history = history_of(profile, &[(Kind::Withdrawal, first.record_digest)]);
    let first_bytes = first.to_canonical_cbor()?;
    let receipt = governance(
        &sandbox,
        &mut publisher,
        &inputs,
        &first_history,
        &[&first_bytes],
    )??;
    assert_eq!(receipt.checkpoint.sequence, 3);
    let second_history = first_history.append(Kind::Withdrawal, second.record_digest);
    let second_bytes = second.to_canonical_cbor()?;
    let receipt = governance(
        &sandbox,
        &mut publisher,
        &inputs,
        &second_history,
        &[&second_bytes],
    )??;
    assert_eq!(receipt.checkpoint.sequence, 4);
    assert_eq!(receipt.outcome, PublicationOutcomeV1::Published);
    let verified = publisher.verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)?;
    assert_eq!(verified.withdrawals.len(), 2);
    Ok(())
}

#[test]
fn a_correction_needs_its_impact_analysis_and_every_naming_report() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let old = inputs.report.fixture_bundle_digest;
    let profile = inputs.report.profile_digest;

    let (alone, ..) = correction(old, &[])?;
    let history = history_of(profile, &[(Kind::Correction, alone.record_digest)]);
    let alone_bytes = alone.to_canonical_cbor()?;
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &history, &[&alone_bytes])?.err(),
        Some(Error::CorrectionWithoutImpactAnalysis)
    );

    let (correction_without_report, impact_without_report, _) = correction(old, &[])?;
    let history = history_of(
        profile,
        &[
            (Kind::Correction, correction_without_report.record_digest),
            (Kind::ImpactAnalysis, impact_without_report.record_digest),
        ],
    );
    let records = [
        correction_without_report.to_canonical_cbor()?,
        impact_without_report.to_canonical_cbor()?,
    ];
    assert_eq!(
        governance(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&records[0], &records[1]]
        )?
        .err(),
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::AffectedReportMissing
        ))
    );

    let (correction, impact, segments) = correction(
        old,
        &[ConformanceAffectedReportV1 {
            report_digest: report,
            effect: ConformanceImpactEffectV1::Withdrawn,
        }],
    )?;
    let history = history_of(
        profile,
        &[
            (Kind::Correction, correction.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
        ],
    );
    let records = [correction.to_canonical_cbor()?, impact.to_canonical_cbor()?];
    assert_eq!(
        governance_with(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&records[0], &records[1]],
            &segments
        )?
        .err(),
        Some(Error::WithdrawalMissing(report))
    );
    Ok(())
}

#[test]
fn a_withdrawal_of_another_report_does_not_satisfy_a_correction() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let other = Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?;
    other.publish(&mut publisher, sandbox.anchor()?)?;
    let (first, second) = (inputs.report.report_digest, other.report.report_digest);
    let mut affected = vec![
        ConformanceAffectedReportV1 {
            report_digest: first,
            effect: ConformanceImpactEffectV1::Withdrawn,
        },
        ConformanceAffectedReportV1 {
            report_digest: second,
            effect: ConformanceImpactEffectV1::Unaffected,
        },
    ];
    affected.sort_by_key(|entry| entry.report_digest);
    let (correction, impact, segments) =
        correction(inputs.report.fixture_bundle_digest, &affected)?;
    let source = ConformanceWithdrawalSourceV1 {
        kind: ConformanceWithdrawalSourceKindV1::Correction,
        record_digest: correction.record_digest,
    };
    let foreign_source = ConformanceWithdrawalSourceV1 {
        kind: ConformanceWithdrawalSourceKindV1::Correction,
        record_digest: [0x42; 32],
    };
    for (report, source) in [(second, source), (first, foreign_source)] {
        let withdrawn = withdrawal(
            report,
            ConformanceWithdrawalReasonV1::Corrected,
            Some(source),
            1,
            signer_key_id(),
        );
        let history = history_of(
            inputs.report.profile_digest,
            &[
                (Kind::Correction, correction.record_digest),
                (Kind::ImpactAnalysis, impact.record_digest),
                (Kind::Withdrawal, withdrawn.record_digest),
            ],
        );
        let records = [
            correction.to_canonical_cbor()?,
            impact.to_canonical_cbor()?,
            withdrawn.to_canonical_cbor()?,
        ];
        let record_refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        assert_eq!(
            governance_with(
                &sandbox,
                &mut publisher,
                &inputs,
                &history,
                &record_refs,
                &segments
            )?
            .err(),
            Some(Error::WithdrawalMissing(first))
        );
    }
    Ok(())
}

#[test]
fn a_correction_of_a_digest_no_report_names_needs_no_affected_report() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let (correction, impact, _) = correction([0x99; 32], &[])?;
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, correction.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
        ],
    );
    let records = [correction.to_canonical_cbor()?, impact.to_canonical_cbor()?];
    let receipt = governance(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[&records[0], &records[1]],
    )??;
    assert_eq!(receipt.outcome, PublicationOutcomeV1::Published);
    Ok(())
}

/// `count` reports no store holds, strictly ascending.
fn unpublished_reports(count: u16) -> Vec<ConformanceAffectedReportV1> {
    (0..count)
        .map(|index| {
            let mut report_digest = [0; 32];
            report_digest[..2].copy_from_slice(&index.to_be_bytes());
            ConformanceAffectedReportV1 {
                report_digest,
                effect: ConformanceImpactEffectV1::RerunRequired,
            }
        })
        .collect()
}

#[test]
fn every_segment_of_an_impact_analysis_must_be_supplied_and_is_stored() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let (correction, impact, segments) = correction([0x99; 32], &unpublished_reports(4097))?;
    assert_eq!(segments.len(), 2);
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, correction.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
        ],
    );
    let records = [correction.to_canonical_cbor()?, impact.to_canonical_cbor()?];
    let record_refs = [records[0].as_slice(), records[1].as_slice()];
    let first = ConformanceImpactSegmentV1::from_canonical_cbor(&segments[0])?;
    let second = first.next_segment.ok_or("no second segment")?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        governance_with(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &record_refs,
            &segments[..1]
        )?
        .err(),
        Some(Error::ObjectMissing(StoreEntryV1::Record(
            StoreRecordKindV1::ImpactSegment,
            second
        )))
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    let extra = [segments.clone(), vec![b"not a segment".to_vec()]].concat();
    assert_eq!(
        governance_with(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &record_refs,
            &extra
        )?
        .err(),
        Some(Error::HistoryRecordsMismatch),
        "a segment no record names"
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    let reversed = [segments[1].clone(), segments[0].clone()];
    governance_with(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &record_refs,
        &reversed,
    )??;
    assert_eq!(
        stored_segment(&sandbox, "impact-segment", impact.first_segment)?,
        segments[0]
    );
    assert_eq!(
        stored_segment(&sandbox, "impact-segment", first.next_segment)?,
        segments[1]
    );
    Ok(())
}

#[test]
fn a_conflict_is_published_only_with_the_segments_of_its_reports() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let segments = ConformanceConflictSegmentV1::list(&[inputs.report.report_digest])?;
    let segment = segments.first().ok_or("no segment")?;
    let mut conflict = ConformanceConflictV1 {
        kind: ConformanceConflictKindV1::ConflictOfInterest,
        profile_digest: inputs.report.profile_digest,
        report_count: 2,
        first_segment: Some(segment.record_digest),
        first_coordinate: None,
        disclosure_digest: [5; 32],
        raised_by: "carol".to_owned(),
        epoch: 1,
        resolution: ConformanceConflictResolutionV1::Open,
        resolving_profile_digest: None,
        record_digest: [0; 32],
    };
    conflict.record_digest = conflict.computed_record_digest();
    let history = history_of(
        inputs.report.profile_digest,
        &[(Kind::Conflict, conflict.record_digest)],
    );
    let record = conflict.to_canonical_cbor()?;
    let supplied = [segment.to_canonical_cbor()?];
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &history, &[&record])?.err(),
        Some(Error::ObjectMissing(StoreEntryV1::Record(
            StoreRecordKindV1::ConflictSegment,
            segment.record_digest
        )))
    );
    assert_eq!(
        governance_with(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&record],
            &supplied
        )?
        .err(),
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::FieldOutOfBounds
        )),
        "a wrong report count"
    );
    conflict.report_count = 1;
    conflict.record_digest = conflict.computed_record_digest();
    let history = history_of(
        inputs.report.profile_digest,
        &[(Kind::Conflict, conflict.record_digest)],
    );
    let record = conflict.to_canonical_cbor()?;
    governance_with(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &[&record],
        &supplied,
    )??;
    assert_eq!(
        stored_segment(&sandbox, "conflict-segment", conflict.first_segment)?,
        supplied[0]
    );
    Ok(())
}

#[test]
fn a_withdrawal_needs_an_indexed_report_and_an_admitted_signer() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let profile = inputs.report.profile_digest;
    let unindexed = request_withdrawal([9; 32], 1);
    let history = history_of(profile, &[(Kind::Withdrawal, unindexed.record_digest)]);
    let bytes = unindexed.to_canonical_cbor()?;
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &history, &[&bytes])?.err(),
        Some(Error::ReportNotPublished([9; 32]))
    );

    let unadmitted = withdrawal(
        inputs.report.report_digest,
        ConformanceWithdrawalReasonV1::SubmitterRequest,
        None,
        1,
        [3; 32],
    );
    let history = history_of(profile, &[(Kind::Withdrawal, unadmitted.record_digest)]);
    let bytes = unadmitted.to_canonical_cbor()?;
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &history, &[&bytes])?.err(),
        Some(Error::WithdrawalSignerNotAdmitted(
            ConformanceKeyRefusalV1::UnknownRoot
        ))
    );
    Ok(())
}

#[test]
fn a_history_must_extend_the_published_one_and_bring_exactly_its_records() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let withdrawals: Vec<ConformanceWithdrawalV1> = (1..=3)
        .map(|epoch| request_withdrawal(report, epoch))
        .collect();
    let bytes = withdrawals
        .iter()
        .map(ConformanceWithdrawalV1::to_canonical_cbor)
        .collect::<Result<Vec<_>, _>>()?;
    let first = history_of(profile, &[(Kind::Withdrawal, withdrawals[0].record_digest)]);
    governance(&sandbox, &mut publisher, &inputs, &first, &[&bytes[0]])??;

    let fork = history_of(profile, &[(Kind::Withdrawal, withdrawals[1].record_digest)]);
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &fork, &[&bytes[1]])?.err(),
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::HistoryNotAppendOnly
        ))
    );

    let third = first
        .clone()
        .append(Kind::Withdrawal, withdrawals[1].record_digest)
        .append(Kind::Withdrawal, withdrawals[2].record_digest);
    let mismatch = || Some(Error::HistoryRecordsMismatch);
    assert_eq!(
        governance(
            &sandbox,
            &mut publisher,
            &inputs,
            &third,
            &[&bytes[0], &bytes[1], &bytes[2]]
        )?
        .err(),
        mismatch()
    );
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &third, &[&bytes[2]])?.err(),
        mismatch()
    );
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &first, &[])?.err(),
        mismatch()
    );
    Ok(())
}

/// A store in which another writer creates the next checkpoint, with the same bytes, first.
struct Racing(FilesystemPublicationStoreV1);

impl ConformancePublicationStorePortV1 for Racing {
    type WriterLock =
        <FilesystemPublicationStoreV1 as ConformancePublicationStorePortV1>::WriterLock;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, Error> {
        self.0.lock_writer()
    }

    fn read(&self, entry: &StoreEntryV1, max_bytes: usize) -> Result<Option<Vec<u8>>, Error> {
        self.0.read(entry, max_bytes)
    }

    fn create(&mut self, entry: &StoreEntryV1, bytes: &[u8]) -> Result<CreateOutcomeV1, Error> {
        if matches!(entry, StoreEntryV1::Checkpoint(_)) {
            self.0.create(entry, bytes)?;
        }
        self.0.create(entry, bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), Error> {
        self.0.remove(entry)
    }

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, Error> {
        self.0.checkpoint_sequences()
    }
}

#[test]
fn a_next_checkpoint_taken_first_is_a_conflict_and_a_rerun_finds_it_done() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let record = request_withdrawal(inputs.report.report_digest, 1);
    let history = history_of(
        inputs.report.profile_digest,
        &[(Kind::Withdrawal, record.record_digest)],
    );
    let bytes = record.to_canonical_cbor()?;
    let mut racer = ConformancePublisherV1::new(Racing(FilesystemPublicationStoreV1::open_v1(
        &sandbox.path("store"),
    )?));
    assert_eq!(
        governance(&sandbox, &mut racer, &inputs, &history, &[&bytes])?.err(),
        Some(Error::HistoryCheckpointConflict)
    );
    let rerun = governance(&sandbox, &mut publisher, &inputs, &history, &[&bytes])??;
    assert_eq!(rerun.outcome, PublicationOutcomeV1::AlreadyPublished);
    assert_eq!(rerun.checkpoint, sandbox.anchor()?);
    Ok(())
}

#[test]
fn a_profile_is_never_published_as_stable() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let profile = inputs.report.profile_digest;
    let to_candidate = promotion(
        profile,
        ProfileLifecycleV1::Draft,
        ProfileLifecycleV1::Candidate,
    );
    let to_stable = promotion(
        profile,
        ProfileLifecycleV1::Candidate,
        ProfileLifecycleV1::Stable,
    );
    let candidate_bytes = to_candidate.to_canonical_cbor()?;
    let stable_bytes = to_stable.to_canonical_cbor()?;
    let both = history_of(
        profile,
        &[
            (Kind::Promotion, to_candidate.record_digest),
            (Kind::Promotion, to_stable.record_digest),
        ],
    );
    assert_eq!(
        governance(
            &sandbox,
            &mut publisher,
            &inputs,
            &both,
            &[&candidate_bytes, &stable_bytes]
        )?
        .err(),
        Some(Error::StableLifecycleRefused)
    );

    let candidate = history_of(profile, &[(Kind::Promotion, to_candidate.record_digest)]);
    governance(
        &sandbox,
        &mut publisher,
        &inputs,
        &candidate,
        &[&candidate_bytes],
    )??;
    let report = inputs.report.report_digest;
    let verified = publisher.verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)?;
    assert_eq!(verified.lifecycle, ProfileLifecycleV1::Candidate);

    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    store.create(
        &StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Promotion),
            to_stable.record_digest,
        ),
        &stable_bytes,
    )?;
    force_history(&sandbox, &inputs, &both)?;
    assert_eq!(
        publisher
            .verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?)
            .err(),
        Some(Error::StableLifecycleRefused)
    );
    Ok(())
}

#[test]
fn an_indexed_attestation_that_is_not_a_statement_cannot_be_withdrawn() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let garbage: &[u8] = b"not an attestation";
    let attestation = *blake3::hash(garbage).as_bytes();
    let report = [0x42; 32];
    let mut index = ConformancePublicationIndexV1 {
        report_digest: report,
        attestation_object: attestation,
        subject_object: [1; 32],
        profile_digest: [2; 32],
        fixture_bundle_object: [3; 32],
        evaluator_object: [4; 32],
        evaluator_release_object: [8; 32],
        limitations_object: [5; 32],
        build_provenance_object: [7; 32],
        trust_policy_object: [6; 32],
        signer_key_id: signer_key_id(),
        claim_layers: vec![ClaimLayerV1::ArtifactIntegrity],
        evidence_class: EvidenceClassV1::LocalRelaxationEngineeringEvidence,
        lifecycle_ceiling: LifecycleCeilingV1::Candidate,
        record_digest: [0; 32],
    };
    index.record_digest = index.computed_record_digest();
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    store.create(
        &StoreEntryV1::Object(PublishedObjectV1 {
            kind: PublishedObjectKindV1::ReportAttestation,
            name: attestation,
        }),
        garbage,
    )?;
    force_index(&sandbox, &inputs, &index)?;
    let record = request_withdrawal(report, 1);
    let history = history_of([9; 32], &[(Kind::Withdrawal, record.record_digest)]);
    assert_eq!(
        governance(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&record.to_canonical_cbor()?]
        )?
        .err(),
        Some(Error::Attestation(ReportAttestationErrorV1::StatementShape))
    );
    Ok(())
}

type CorrectionHistory = (ConformanceHistoryV1, Vec<Vec<u8>>, Vec<Vec<u8>>, [u8; 32]);

/// A correction of the standard report's fixture bundle with its impact analysis and
/// withdrawal: the history, the records, the segments and the withdrawal digest.
fn correction_history(inputs: &Inputs) -> TestResult<CorrectionHistory> {
    let report = inputs.report.report_digest;
    let (correction, impact, segments) = correction(
        inputs.report.fixture_bundle_digest,
        &[ConformanceAffectedReportV1 {
            report_digest: report,
            effect: ConformanceImpactEffectV1::Withdrawn,
        }],
    )?;
    let withdrawn = withdrawal(
        report,
        ConformanceWithdrawalReasonV1::Corrected,
        Some(ConformanceWithdrawalSourceV1 {
            kind: ConformanceWithdrawalSourceKindV1::Correction,
            record_digest: correction.record_digest,
        }),
        1,
        signer_key_id(),
    );
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, correction.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
            (Kind::Withdrawal, withdrawn.record_digest),
        ],
    );
    let records = vec![
        correction.to_canonical_cbor()?,
        impact.to_canonical_cbor()?,
        withdrawn.to_canonical_cbor()?,
    ];
    Ok((history, records, segments, withdrawn.record_digest))
}

#[test]
fn every_port_failure_while_publishing_governance_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    let (history, records, segments, _) = correction_history(&inputs)?;
    let segment_refs: Vec<&[u8]> = segments.iter().map(Vec::as_slice).collect();
    let history = chs1(&history)?;
    let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    let digest = inputs.report.report_digest;
    sweep(
        |sandbox, publisher| {
            inputs.publish(publisher, sandbox.anchor()?)?;
            Ok(())
        },
        |sandbox, publisher| {
            let pin = || sandbox.anchor().map_err(|_| Error::NotAStore);
            for _ in 0..2 {
                let anchor = pin()?;
                inputs.with_bundle(|trust| {
                    let input = GovernancePublicationV1 {
                        history: &[&history],
                        records: &refs,
                        segments: &segment_refs,
                        trust: *trust,
                        valid_through: &inputs.valid_through,
                    };
                    with_signer(HISTORY_SEED, |signer| {
                        publisher.publish_governance_v1(&input, anchor, signer)
                    })
                    .map_err(|_| Error::StoreRead)?
                })?;
            }
            publisher.verify_published_report_v1(&digest, inputs.pins, pin()?)?;
            Ok(())
        },
    )
}

#[test]
fn governance_with_untrusted_pins_or_bad_bytes_is_refused() -> TestResult {
    let (sandbox, mut publisher, mut inputs) = published()?;
    let (history, records, ..) = correction_history(&inputs)?;
    let history_bytes = chs1(&history)?;
    let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
    let mut publish = |inputs: &Inputs, history: &[u8], records: &[&[u8]]| {
        governance_bytes(&sandbox, &mut publisher, inputs, &[history], records, &[])
            .map(Result::err)
    };
    assert_eq!(
        publish(&inputs, b"not a history", &refs)?,
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::InvalidEncoding
        ))
    );
    let other = withdrawal(
        inputs.report.report_digest,
        ConformanceWithdrawalReasonV1::SubmitterRequest,
        None,
        9,
        signer_key_id(),
    );
    let swapped = [
        records[0].as_slice(),
        records[1].as_slice(),
        &other.to_canonical_cbor()?,
    ];
    assert!(matches!(
        publish(&inputs, &history_bytes, &swapped)?,
        Some(Error::Governance(_))
    ));
    inputs.pins.operator_public_key = [1; 32];
    assert!(matches!(
        publish(&inputs, &history_bytes, &refs)?,
        Some(Error::TrustBundle(_))
    ));
    Ok(())
}

#[test]
fn a_history_beyond_one_segment_grows_from_the_stored_segments() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let record = ConformanceRetentionV1::new(
        [1; 32],
        ConformanceArtifactKindV1::NormativeSpec,
        "2025-01-01",
        0,
    )?;
    let bytes = record.to_canonical_cbor()?;
    let mut history = ConformanceHistoryV1::new(inputs.report.profile_digest);
    let mut previous_digest = history.profile_digest;
    for _ in 0..=4096 {
        let entry = ConformanceHistoryEntryV1 {
            previous_digest,
            record_kind: Kind::Retention,
            record_digest: record.record_digest,
        };
        previous_digest = entry.entry_digest();
        history.entries.push(entry);
    }
    let segments = history
        .segments()?
        .iter()
        .map(ConformanceHistorySegmentV1::to_canonical_cbor)
        .collect::<Result<Vec<_>, _>>()?;
    let records = vec![bytes.as_slice(); history.entries.len()];
    let first_digest = history.segments()?[0].record_digest;
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &history, &records)?.err(),
        Some(Error::ObjectMissing(StoreEntryV1::History {
            profile_digest: history.profile_digest,
            record_digest: first_digest,
        }))
    );
    let supplied = [segments[1].as_slice(), segments[0].as_slice()];
    governance_bytes(&sandbox, &mut publisher, &inputs, &supplied, &records, &[])??;

    let longer = history.append(Kind::Retention, record.record_digest);
    let receipt = governance(&sandbox, &mut publisher, &inputs, &longer, &[&bytes])??;
    assert_eq!(receipt.outcome, PublicationOutcomeV1::Published);
    let (read, stored) =
        publisher.checkpointed_history_v1(longer.profile_digest, inputs.pins, sandbox.anchor()?)?;
    assert_eq!(read, longer);
    assert_eq!(stored.len(), 4098);

    let other = history_of([8; 32], &[(Kind::Retention, record.record_digest)]);
    let unrelated = chs1(&other)?;
    let newest = chs1(&longer)?;
    assert_eq!(
        governance_bytes(
            &sandbox,
            &mut publisher,
            &inputs,
            &[&unrelated, &newest],
            &[&bytes],
            &[]
        )?
        .err(),
        Some(Error::HistoryRecordsMismatch)
    );
    assert_eq!(
        governance_bytes(&sandbox, &mut publisher, &inputs, &[], &[&bytes], &[])?.err(),
        Some(Error::HistoryRecordsMismatch)
    );
    Ok(())
}

#[test]
fn a_profile_without_a_history_has_an_empty_one() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let (history, records) =
        publisher.checkpointed_history_v1([8; 32], inputs.pins, sandbox.anchor()?)?;
    assert_eq!(history, ConformanceHistoryV1::new([8; 32]));
    assert!(records.is_empty());
    Ok(())
}

#[test]
fn a_correction_must_list_a_report_that_binds_the_digest_in_any_field() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    for bound in [[3; 32], [10; 32], [15; 32], [7; 32]] {
        let (record, impact, _) = correction(bound, &[])?;
        let history = history_of(
            inputs.report.profile_digest,
            &[
                (Kind::Correction, record.record_digest),
                (Kind::ImpactAnalysis, impact.record_digest),
            ],
        );
        let records = [record.to_canonical_cbor()?, impact.to_canonical_cbor()?];
        assert_eq!(
            governance(
                &sandbox,
                &mut publisher,
                &inputs,
                &history,
                &[&records[0], &records[1]]
            )?
            .err(),
            Some(Error::Governance(
                ConformanceGovernanceErrorV1::AffectedReportMissing
            )),
            "{bound:?}"
        );
    }
    fs::remove_file(
        sandbox
            .path("store/reports")
            .join(hex(&report))
            .join("index.cpi1"),
    )?;
    let (record, impact, _) = correction([3; 32], &[])?;
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, record.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
        ],
    );
    let records = [record.to_canonical_cbor()?, impact.to_canonical_cbor()?];
    assert_eq!(
        governance(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&records[0], &records[1]]
        )?
        .err(),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::ReportIndex(
            report
        )))
    );
    Ok(())
}

#[test]
fn a_withdrawal_through_an_index_of_another_report_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let fake = [0x43; 32];
    let store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let stored = store
        .read(&StoreEntryV1::ReportIndex(report), 1 << 20)?
        .ok_or("no index")?;
    let mut index = ConformancePublicationIndexV1::from_canonical_cbor(&stored)?;
    index.report_digest = fake;
    index.record_digest = index.computed_record_digest();
    force_index(&sandbox, &inputs, &index)?;
    let record = request_withdrawal(fake, 1);
    let history = history_of(
        inputs.report.profile_digest,
        &[(Kind::Withdrawal, record.record_digest)],
    );
    assert_eq!(
        governance(
            &sandbox,
            &mut publisher,
            &inputs,
            &history,
            &[&record.to_canonical_cbor()?]
        )?
        .err(),
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::ReportMismatch
        ))
    );
    Ok(())
}

#[test]
fn a_stored_history_whose_record_does_not_replay_fails_verification() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let record = request_withdrawal(inputs.report.report_digest, 1);
    let history = history_of(
        inputs.report.profile_digest,
        &[(Kind::Withdrawal, record.record_digest)],
    );
    store.create(
        &StoreEntryV1::Record(
            StoreRecordKindV1::History(Kind::Withdrawal),
            record.record_digest,
        ),
        b"other bytes",
    )?;
    force_history(&sandbox, &inputs, &history)?;
    assert!(matches!(
        publisher
            .verify_published_report_v1(
                &inputs.report.report_digest,
                inputs.pins,
                sandbox.anchor()?
            )
            .err(),
        Some(Error::Governance(_))
    ));
    Ok(())
}

#[test]
fn a_correction_counts_a_report_that_names_the_digest_only_outside_its_record() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let report = inputs.report.report_digest;
    let release = *blake3::hash(&inputs.evaluator_release).as_bytes();
    let (record, impact, _) = correction(release, &[])?;
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, record.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
        ],
    );
    let records = [record.to_canonical_cbor()?, impact.to_canonical_cbor()?];
    let refs = [records[0].as_slice(), records[1].as_slice()];
    assert_eq!(
        governance(&sandbox, &mut publisher, &inputs, &history, &refs)?.err(),
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::AffectedReportMissing
        ))
    );

    // A digest two fields of the report bind names it once.
    let (record, impact, segments) = correction(
        [7; 32],
        &[ConformanceAffectedReportV1 {
            report_digest: report,
            effect: ConformanceImpactEffectV1::RerunRequired,
        }],
    )?;
    let history = history_of(
        inputs.report.profile_digest,
        &[
            (Kind::Correction, record.record_digest),
            (Kind::ImpactAnalysis, impact.record_digest),
        ],
    );
    let records = [record.to_canonical_cbor()?, impact.to_canonical_cbor()?];
    let refs = [records[0].as_slice(), records[1].as_slice()];
    governance_with(
        &sandbox,
        &mut publisher,
        &inputs,
        &history,
        &refs,
        &segments,
    )??;
    Ok(())
}
