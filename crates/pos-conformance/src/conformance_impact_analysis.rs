//! The CIA1 conformance impact analysis and the CIS1 segments of its affected reports.
//!
//! The records are the exact deterministic-CBOR arrays
//!
//! ```text
//! [ "CIA1", 1, correction_subject_digest, report_count, first_segment / null, record_digest ]
//! [ "CIS1", 1, [[report_digest, effect], ...], next_segment / null, record_digest ]
//! ```
//!
//! A segment holds 1 to 4,096 entries, strictly ascending by report digest, and every segment
//! but the last is full. Each names the next one by record digest, and `first_segment` is
//! `null` exactly when `report_count` is 0. `correction_subject_digest` is the CCR1
//! correction subject digest, and the CCR1 names the CIA1 by its record digest, so the two
//! records bind each other without a digest cycle. Every report naming the corrected old
//! digest must appear.

use crate::{
    ConformanceCorrectionV1, ConformanceGovernanceErrorV1 as Error, ConformanceImpactEffectV1,
    GovernanceEncoder, GovernanceListSegmentV1, GovernanceRecordV1,
};
use ciborium::value::Value;

/// Magic of the CIA1 conformance impact analysis record.
pub const CONFORMANCE_IMPACT_ANALYSIS_MAGIC_V1: &str = "CIA1";
/// Magic of the CIS1 segment of affected reports.
pub const CONFORMANCE_IMPACT_SEGMENT_MAGIC_V1: &str = "CIS1";

/// One report a correction affects and the effect on it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceAffectedReportV1 {
    pub report_digest: [u8; 32],
    pub effect: ConformanceImpactEffectV1,
}

/// One CIA1 conformance impact analysis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceImpactAnalysisV1 {
    pub correction_subject_digest: [u8; 32],
    /// The number of affected reports in the segment chain.
    pub report_count: u64,
    /// The record digest of the first CIS1 segment; `None` when no report is affected.
    pub first_segment: Option<[u8; 32]>,
    pub record_digest: [u8; 32],
}

/// One CIS1 record: a run of at most 4,096 affected reports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceImpactSegmentV1 {
    pub affected_reports: Vec<ConformanceAffectedReportV1>,
    /// The record digest of the segment after this one; `None` for the last segment.
    pub next_segment: Option<[u8; 32]>,
    pub record_digest: [u8; 32],
}

impl ConformanceImpactAnalysisV1 {
    /// The record digest recomputed over every field before it.
    #[must_use]
    pub fn computed_record_digest(&self) -> [u8; 32] {
        crate::governance_record_digest(self)
    }

    /// Validate every field rule and the record digest.
    ///
    /// # Errors
    /// Returns the closed error of the first violation.
    pub fn validate(&self) -> Result<(), Error> {
        crate::governance_validate(self)
    }

    /// Encode the impact analysis as its canonical CIA1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the impact analysis is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CIA1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }

    /// The affected reports, in ascending report digest order. `load` returns the stored bytes
    /// of the segment with a record digest.
    ///
    /// # Errors
    /// Returns the validation error, the error of `load`, the decode or validation error of a
    /// segment, `RecordDigestMismatch` for bytes of another segment, `FieldOutOfBounds` for a
    /// short segment that is not the last or a wrong `report_count`, or `NonCanonicalOrder`.
    pub fn affected_reports<E: From<Error>>(
        &self,
        mut load: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<ConformanceAffectedReportV1>, E> {
        self.validate()?;
        self.walk(&mut load)
    }

    /// [`Self::affected_reports`] of a record already validated.
    fn walk<E: From<Error>>(
        &self,
        load: &mut impl FnMut(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<ConformanceAffectedReportV1>, E> {
        crate::governance_list_items::<ConformanceImpactSegmentV1, E>(
            self.report_count,
            self.first_segment,
            load,
        )
    }

    /// Validate this impact analysis for `correction` and the digests of every published
    /// report naming the corrected old digest, and return the affected reports.
    ///
    /// # Errors
    /// Returns either record's validation error, `CorrectionMismatch` unless the two records
    /// bind each other, an error of [`Self::affected_reports`], or `AffectedReportMissing`
    /// when a naming report has no entry.
    pub fn validate_for<E: From<Error>>(
        &self,
        correction: &ConformanceCorrectionV1,
        reports_naming_old_digest: &[[u8; 32]],
        mut load: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<ConformanceAffectedReportV1>, E> {
        self.check_binding(correction)?;
        let affected = self.walk(&mut load)?;
        check_naming(&affected, reports_naming_old_digest)?;
        Ok(affected)
    }

    /// [`Self::validate_for`] over the affected reports the caller already walked.
    pub(crate) fn validate_listed(
        &self,
        correction: &ConformanceCorrectionV1,
        affected: &[ConformanceAffectedReportV1],
        reports_naming_old_digest: &[[u8; 32]],
    ) -> Result<(), Error> {
        self.check_binding(correction)
            .and_then(|()| check_naming(affected, reports_naming_old_digest))
    }

    /// Refuse unless both records are valid and name each other.
    fn check_binding(&self, correction: &ConformanceCorrectionV1) -> Result<(), Error> {
        self.validate().and_then(|()| correction.validate())?;
        if self.correction_subject_digest == correction.correction_subject_digest()
            && correction.impact_analysis_digest == self.record_digest
        {
            Ok(())
        } else {
            Err(Error::CorrectionMismatch)
        }
    }
}

/// Every report naming the corrected old digest must have an entry.
fn check_naming(
    affected: &[ConformanceAffectedReportV1],
    reports_naming_old_digest: &[[u8; 32]],
) -> Result<(), Error> {
    if reports_naming_old_digest.iter().all(|digest| {
        affected
            .binary_search_by(|entry| entry.report_digest.cmp(digest))
            .is_ok()
    }) {
        Ok(())
    } else {
        Err(Error::AffectedReportMissing)
    }
}

impl GovernanceRecordV1 for ConformanceImpactAnalysisV1 {
    const MAGIC: &'static str = CONFORMANCE_IMPACT_ANALYSIS_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceImpactAnalysis.v1";
    const BODY_FIELDS: u64 = 3;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.bytes(&self.correction_subject_digest);
        encoder.uint(self.report_count);
        encoder.optional_digest(self.first_segment);
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [subject, count, first] = crate::governance_fields::<3>(body)?;
        let (report_count, first_segment) = crate::governance_list_head_fields(&count, first)?;
        Ok(Self {
            correction_subject_digest: crate::governance_fixed(subject)?,
            report_count,
            first_segment,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    fn check(&self) -> Result<(), Error> {
        crate::governance_list_head(self.report_count, self.first_segment)
    }
}

impl ConformanceImpactSegmentV1 {
    /// The segments that hold `affected_reports`, first segment first; an empty list has none.
    ///
    /// # Errors
    /// Returns `NonCanonicalOrder` unless the reports are strictly ascending by digest.
    pub fn list(affected_reports: &[ConformanceAffectedReportV1]) -> Result<Vec<Self>, Error> {
        crate::governance_list_segments(affected_reports)
    }

    /// The record digest recomputed over every field before it.
    #[must_use]
    pub fn computed_record_digest(&self) -> [u8; 32] {
        crate::governance_record_digest(self)
    }

    /// Validate the bounds, the order inside the segment and the record digest.
    ///
    /// # Errors
    /// Returns the closed error of the first violation.
    pub fn validate(&self) -> Result<(), Error> {
        crate::governance_validate(self)
    }

    /// Encode the segment as its canonical CIS1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the segment is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CIS1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }
}

impl GovernanceRecordV1 for ConformanceImpactSegmentV1 {
    const MAGIC: &'static str = CONFORMANCE_IMPACT_SEGMENT_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceImpactSegment.v1";
    const BODY_FIELDS: u64 = 2;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.open_array(self.affected_reports.len());
        for entry in &self.affected_reports {
            encoder.open_array(2);
            encoder.bytes(&entry.report_digest);
            encoder.uint(entry.effect.wire_code());
        }
        encoder.optional_digest(self.next_segment);
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [affected, next] = crate::governance_fields::<2>(body)?;
        Ok(Self {
            affected_reports: crate::governance_array(affected)?
                .into_iter()
                .map(decode_affected_report)
                .collect::<Result<_, _>>()?,
            next_segment: crate::governance_optional(next, crate::governance_fixed)?,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    fn check(&self) -> Result<(), Error> {
        crate::governance_list_segment(self)
    }
}

impl GovernanceListSegmentV1 for ConformanceImpactSegmentV1 {
    type Item = ConformanceAffectedReportV1;

    fn sealed(affected_reports: Vec<Self::Item>, next_segment: Option<[u8; 32]>) -> Self {
        let mut segment = Self {
            affected_reports,
            next_segment,
            record_digest: [0; 32],
        };
        segment.record_digest = segment.computed_record_digest();
        segment
    }

    fn next_segment(&self) -> Option<[u8; 32]> {
        self.next_segment
    }

    fn items(&self) -> &[Self::Item] {
        &self.affected_reports
    }

    fn into_items(self) -> Vec<Self::Item> {
        self.affected_reports
    }

    fn item_digest(item: &Self::Item) -> [u8; 32] {
        item.report_digest
    }
}

fn decode_affected_report(value: Value) -> Result<ConformanceAffectedReportV1, Error> {
    let [report, effect] = crate::governance_fields::<2>(crate::governance_array(value)?)?;
    Ok(ConformanceAffectedReportV1 {
        report_digest: crate::governance_fixed(report)?,
        effect: crate::governance_code(&effect, ConformanceImpactEffectV1::from_wire_code)?,
    })
}
