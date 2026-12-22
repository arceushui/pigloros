//! The CCF1 conformance conflict and the CCS1 segments of the reports it names.
//!
//! The records are the exact deterministic-CBOR arrays
//!
//! ```text
//! [ "CCF1", 1, kind, profile_digest, report_count, first_segment / null,
//!   first_coordinate / null, disclosure_digest, raised_by, epoch, resolution,
//!   resolving_profile_digest / null, record_digest ]
//! [ "CCS1", 1, [report_digest, ...], next_segment / null, record_digest ]
//! ```
//!
//! A segment holds 1 to 4,096 report digests in strictly ascending order, and every segment
//! but the last is full. Each names the next one by record digest, and `first_segment` is
//! `null` exactly when `report_count` is 0.
//!
//! An open conflict keeps the profile Candidate. A conflict is resolved only by a new profile
//! digest: a new normative spec or fixture digest always yields a new CPF1 digest.

use crate::{
    ConformanceConflictKindV1, ConformanceConflictResolutionV1,
    ConformanceGovernanceErrorV1 as Error, GovernanceEncoder, GovernanceListSegmentV1,
    GovernanceRecordV1, ProfileLifecycleV1,
};
use ciborium::value::Value;

/// Magic of the CCF1 conformance conflict record.
pub const CONFORMANCE_CONFLICT_MAGIC_V1: &str = "CCF1";
/// Magic of the CCS1 segment of report digests.
pub const CONFORMANCE_CONFLICT_SEGMENT_MAGIC_V1: &str = "CCS1";
/// Largest first canonical coordinate, as in CNR1.
pub const MAX_CONFORMANCE_CONFLICT_COORDINATE_BYTES_V1: usize = 128;

/// One CCF1 conformance conflict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceConflictV1 {
    pub kind: ConformanceConflictKindV1,
    pub profile_digest: [u8; 32],
    /// The number of report digests in the segment chain.
    pub report_count: u64,
    /// The record digest of the first CCS1 segment; `None` when the conflict names no report.
    pub first_segment: Option<[u8; 32]>,
    pub first_coordinate: Option<Vec<u8>>,
    pub disclosure_digest: [u8; 32],
    pub raised_by: String,
    pub epoch: u64,
    pub resolution: ConformanceConflictResolutionV1,
    pub resolving_profile_digest: Option<[u8; 32]>,
    pub record_digest: [u8; 32],
}

/// One CCS1 record: a run of at most 4,096 report digests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceConflictSegmentV1 {
    pub report_digests: Vec<[u8; 32]>,
    /// The record digest of the segment after this one; `None` for the last segment.
    pub next_segment: Option<[u8; 32]>,
    pub record_digest: [u8; 32],
}

impl ConformanceConflictV1 {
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

    /// Encode the conflict as its canonical CCF1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the conflict is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CCF1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }

    /// The report digests, in ascending order. `load` returns the stored bytes of the segment
    /// with a record digest.
    ///
    /// # Errors
    /// Returns the validation error, the error of `load`, the decode or validation error of a
    /// segment, `RecordDigestMismatch` for bytes of another segment, `FieldOutOfBounds` for a
    /// short segment that is not the last or a wrong `report_count`, or `NonCanonicalOrder`.
    pub fn report_digests<E: From<Error>>(
        &self,
        mut load: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<[u8; 32]>, E> {
        self.validate()?;
        crate::governance_list_items::<ConformanceConflictSegmentV1, E>(
            self.report_count,
            self.first_segment,
            &mut load,
        )
    }

    /// Whether the conflicted profile may hold `target`: an open conflict refuses Stable.
    ///
    /// # Errors
    /// Returns the validation error, or `OpenConflict` for Stable while the conflict is open.
    pub fn admits_lifecycle(&self, target: ProfileLifecycleV1) -> Result<(), Error> {
        self.validate().and_then(|()| {
            if self.resolution == ConformanceConflictResolutionV1::Open
                && target == ProfileLifecycleV1::Stable
            {
                Err(Error::OpenConflict)
            } else {
                Ok(())
            }
        })
    }
}

impl GovernanceRecordV1 for ConformanceConflictV1 {
    const MAGIC: &'static str = CONFORMANCE_CONFLICT_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceConflict.v1";
    const BODY_FIELDS: u64 = 10;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.uint(self.kind.wire_code());
        encoder.bytes(&self.profile_digest);
        encoder.uint(self.report_count);
        encoder.optional_digest(self.first_segment);
        encoder.optional(self.first_coordinate.as_deref(), GovernanceEncoder::bytes);
        encoder.bytes(&self.disclosure_digest);
        encoder.text(&self.raised_by);
        encoder.uint(self.epoch);
        encoder.uint(self.resolution.wire_code());
        encoder.optional(
            self.resolving_profile_digest
                .as_ref()
                .map(<[u8; 32]>::as_slice),
            GovernanceEncoder::bytes,
        );
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [kind, profile, count, first, coordinate, disclosure, raised_by, rest @ ..] =
            crate::governance_fields::<10>(body)?;
        let [epoch, resolution, resolving] = rest;
        let (report_count, first_segment) = crate::governance_list_head_fields(&count, first)?;
        Ok(Self {
            kind: crate::governance_code(&kind, ConformanceConflictKindV1::from_wire_code)?,
            profile_digest: crate::governance_fixed(profile)?,
            report_count,
            first_segment,
            first_coordinate: crate::governance_optional(coordinate, crate::governance_bytes)?,
            disclosure_digest: crate::governance_fixed(disclosure)?,
            raised_by: crate::governance_text(raised_by)?,
            epoch: crate::governance_uint(&epoch)?,
            resolution: crate::governance_code(
                &resolution,
                ConformanceConflictResolutionV1::from_wire_code,
            )?,
            resolving_profile_digest: crate::governance_optional(
                resolving,
                crate::governance_fixed,
            )?,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    fn check(&self) -> Result<(), Error> {
        if self.first_coordinate.as_ref().is_some_and(|coordinate| {
            coordinate.len() > MAX_CONFORMANCE_CONFLICT_COORDINATE_BYTES_V1
        }) || !crate::governance_identifier(&self.raised_by)
        {
            return Err(Error::FieldOutOfBounds);
        }
        crate::governance_epoch(self.epoch)?;
        crate::governance_list_head(self.report_count, self.first_segment)?;
        match (self.resolution, self.resolving_profile_digest) {
            (ConformanceConflictResolutionV1::Open, None) => Ok(()),
            (ConformanceConflictResolutionV1::ResolvedByNewProfileDigest, Some(digest))
                if digest != self.profile_digest =>
            {
                Ok(())
            }
            _ => Err(Error::InvalidResolution),
        }
    }
}

impl ConformanceConflictSegmentV1 {
    /// The segments that hold `report_digests`, first segment first; an empty list has none.
    ///
    /// # Errors
    /// Returns `NonCanonicalOrder` unless the digests are strictly ascending.
    pub fn list(report_digests: &[[u8; 32]]) -> Result<Vec<Self>, Error> {
        crate::governance_list_segments(report_digests)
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

    /// Encode the segment as its canonical CCS1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the segment is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CCS1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid records.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }
}

impl GovernanceRecordV1 for ConformanceConflictSegmentV1 {
    const MAGIC: &'static str = CONFORMANCE_CONFLICT_SEGMENT_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceConflictSegment.v1";
    const BODY_FIELDS: u64 = 2;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.digests(&self.report_digests);
        encoder.optional_digest(self.next_segment);
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [reports, next] = crate::governance_fields::<2>(body)?;
        Ok(Self {
            report_digests: crate::governance_digests(reports)?,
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

impl GovernanceListSegmentV1 for ConformanceConflictSegmentV1 {
    type Item = [u8; 32];

    fn sealed(report_digests: Vec<Self::Item>, next_segment: Option<[u8; 32]>) -> Self {
        let mut segment = Self {
            report_digests,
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
        &self.report_digests
    }

    fn into_items(self) -> Vec<Self::Item> {
        self.report_digests
    }

    fn item_digest(item: &Self::Item) -> [u8; 32] {
        *item
    }
}
