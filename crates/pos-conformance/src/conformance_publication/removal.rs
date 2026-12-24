//! The CRM1 removal tombstone and the retention-checked removal of a retired artifact.
//!
//! A CRM1 record is the exact deterministic-CBOR array
//!
//! ```text
//! [ "CRM1", 1, artifact_kind, artifact_digest, retention_record_digest, profile_digest,
//!   removal_date, current_stable_major, record_digest ]
//! ```
//!
//! The tombstone is published before the artifact is deleted, and it is never removed, so a
//! removed artifact cannot be published again. The record is a store-internal format, not a
//! wire value of the conformance records.

use super::{
    ConformancePublicationErrorV1, ConformancePublicationIndexV1,
    ConformancePublicationStorePortV1, ConformancePublisherV1, PublishedObjectKindV1,
    PublishedObjectV1, RemovalRequestV1, StoreEntryV1, StoreRecordKindV1,
};
use crate::{
    ConformanceArtifactKindV1, ConformanceGovernanceErrorV1 as Error,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceRetentionV1, GovernanceEncoder,
    GovernanceRecordV1, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
};
use ciborium::value::Value;

/// Magic of the CRM1 removal tombstone.
pub const CONFORMANCE_REMOVAL_MAGIC_V1: &str = "CRM1";

/// One CRM1 removal tombstone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceRemovalV1 {
    pub artifact_kind: ConformanceArtifactKindV1,
    pub artifact_digest: [u8; 32],
    /// The CRT1 record digest that allowed the removal.
    pub retention_record_digest: [u8; 32],
    pub profile_digest: [u8; 32],
    pub removal_date: String,
    pub current_stable_major: u64,
    pub record_digest: [u8; 32],
}

impl ConformanceRemovalV1 {
    /// The record digest recomputed over fields 0 through 7.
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

    /// Encode the tombstone as its canonical CRM1 bytes.
    ///
    /// # Errors
    /// Returns the validation error when the tombstone is invalid.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, Error> {
        crate::governance_encode(self)
    }

    /// Decode and validate exact canonical CRM1 bytes.
    ///
    /// # Errors
    /// Returns the closed error for oversized, malformed, non-canonical or invalid tombstones.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, Error> {
        crate::governance_decode(bytes)
    }
}

impl GovernanceRecordV1 for ConformanceRemovalV1 {
    const MAGIC: &'static str = CONFORMANCE_REMOVAL_MAGIC_V1;
    const DOMAIN: &'static [u8] = b"PiglorOS.ConformanceRemoval.v1";
    const BODY_FIELDS: u64 = 6;

    fn encode_body(&self, encoder: &mut GovernanceEncoder) {
        encoder.uint(self.artifact_kind.wire_code());
        encoder.bytes(&self.artifact_digest);
        encoder.bytes(&self.retention_record_digest);
        encoder.bytes(&self.profile_digest);
        encoder.text(&self.removal_date);
        encoder.uint(self.current_stable_major);
    }

    fn decode_body(body: Vec<Value>, record_digest: [u8; 32]) -> Result<Self, Error> {
        let [kind, artifact, retention, profile, date, major] =
            crate::governance_fields::<6>(body)?;
        Ok(Self {
            artifact_kind: crate::governance_code(
                &kind,
                ConformanceArtifactKindV1::from_wire_code,
            )?,
            artifact_digest: crate::governance_fixed(artifact)?,
            retention_record_digest: crate::governance_fixed(retention)?,
            profile_digest: crate::governance_fixed(profile)?,
            removal_date: crate::governance_text(date)?,
            current_stable_major: crate::governance_uint(&major)?,
            record_digest,
        })
    }

    fn stored_record_digest(&self) -> [u8; 32] {
        self.record_digest
    }

    fn check(&self) -> Result<(), Error> {
        if matches!(
            self.artifact_kind,
            ConformanceArtifactKindV1::ConformanceProfile
                | ConformanceArtifactKindV1::FixtureBundle
                | ConformanceArtifactKindV1::EvaluatorBinary
                | ConformanceArtifactKindV1::Report
        ) && crate::calendar_date(&self.removal_date).is_some()
        {
            Ok(())
        } else {
            Err(Error::FieldOutOfBounds)
        }
    }
}

/// What a retired artifact is in the store.
enum Target {
    Report([u8; 32]),
    Object(PublishedObjectV1),
}

impl Target {
    fn of(retention: &ConformanceRetentionV1) -> Result<Self, ConformancePublicationErrorV1> {
        let name = retention.retired_artifact_digest;
        let object = |kind| Ok(Self::Object(PublishedObjectV1 { kind, name }));
        match retention.retired_artifact_kind {
            ConformanceArtifactKindV1::Report => Ok(Self::Report(name)),
            ConformanceArtifactKindV1::ConformanceProfile => object(PublishedObjectKindV1::Profile),
            ConformanceArtifactKindV1::FixtureBundle => {
                object(PublishedObjectKindV1::FixtureBundle)
            }
            ConformanceArtifactKindV1::EvaluatorBinary => {
                object(PublishedObjectKindV1::EvaluatorBinary)
            }
            kind => Err(ConformancePublicationErrorV1::NotStoredKind(kind)),
        }
    }
}

impl<S: ConformancePublicationStorePortV1> ConformancePublisherV1<S> {
    /// Remove a retired report, profile, fixture bundle or evaluator binary after both CRT1
    /// bounds are met, and return the tombstone that was published first.
    ///
    /// A removal that stopped after its tombstone is completed by calling this again: the
    /// existing tombstone is returned and every entry already gone counts as removed. Once a
    /// report's tombstone exists the report no longer verifies.
    ///
    /// # Errors
    /// Returns `RetentionRecordNotPublished` unless the latest history of the profile names the
    /// stored CRT1, `NotStoredKind` for an artifact kind the store does not hold, the
    /// `RemovalTooEarly` governance error before both bounds, `ReportNotPublished` for an
    /// unindexed report, `StillReferenced` for an object a published report names, and
    /// `DigestConflict` when the stored CRT1 has another digest than the requested one or when
    /// the stored tombstone disagrees with the CRT1 or the request in its artifact kind,
    /// artifact digest, retention record digest or profile digest.
    ///
    /// A CRT1 belongs to the profile whose latest history names it and whose tombstone records
    /// that profile, so a removal resumed through another profile is refused.
    pub fn remove_retired_v1(
        &mut self,
        request: &RemovalRequestV1<'_>,
    ) -> Result<ConformanceRemovalV1, ConformancePublicationErrorV1> {
        let named = self
            .latest_history(&request.profile_digest)?
            .is_some_and(|history| {
                history.entries.iter().any(|entry| {
                    entry.record_kind == Kind::Retention
                        && entry.record_digest == request.retention_record_digest
                })
            });
        if !named {
            return Err(ConformancePublicationErrorV1::RetentionRecordNotPublished);
        }
        let retention_bytes = self
            .store
            .read(
                &StoreEntryV1::Record(
                    StoreRecordKindV1::History(Kind::Retention),
                    request.retention_record_digest,
                ),
                MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
            )?
            .ok_or(ConformancePublicationErrorV1::RetentionRecordNotPublished)?;
        let retention = ConformanceRetentionV1::from_canonical_cbor(&retention_bytes)
            .map_err(ConformancePublicationErrorV1::Governance)?;
        if retention.record_digest != request.retention_record_digest {
            return Err(ConformancePublicationErrorV1::DigestConflict(
                StoreEntryV1::Record(
                    StoreRecordKindV1::History(Kind::Retention),
                    request.retention_record_digest,
                ),
            ));
        }
        let target = Target::of(&retention)?;
        retention
            .check_removal(request.today, request.current_stable_major)
            .map_err(ConformancePublicationErrorV1::Governance)?;
        let tombstone = StoreEntryV1::Removal {
            artifact_kind: retention.retired_artifact_kind,
            artifact_digest: retention.retired_artifact_digest,
        };
        let removal = match self
            .store
            .read(&tombstone, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
        {
            Some(stored) => {
                let removal = ConformanceRemovalV1::from_canonical_cbor(&stored)
                    .map_err(ConformancePublicationErrorV1::Governance)?;
                let expected = (
                    retention.retired_artifact_kind,
                    retention.retired_artifact_digest,
                    request.retention_record_digest,
                    request.profile_digest,
                );
                let stored = (
                    removal.artifact_kind,
                    removal.artifact_digest,
                    removal.retention_record_digest,
                    removal.profile_digest,
                );
                if stored != expected {
                    return Err(ConformancePublicationErrorV1::DigestConflict(tombstone));
                }
                removal
            }
            None => self.publish_tombstone(request, &retention, &target)?,
        };
        let entries = match target {
            Target::Report(report_digest) => self.report_entries(&report_digest)?,
            Target::Object(object) => vec![StoreEntryV1::Object(object)],
        };
        for entry in &entries {
            match self.store.remove(entry) {
                Ok(()) | Err(ConformancePublicationErrorV1::ObjectMissing(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(removal)
    }

    /// The entries of a report to delete, the index last as the commit point. An index that
    /// does not decode, or that names another report, is deleted without an attestation, whose
    /// name it cannot give for this report, and an
    /// index that is already gone is still listed so that a leftover staging directory is
    /// cleaned.
    fn report_entries(
        &self,
        report_digest: &[u8; 32],
    ) -> Result<Vec<StoreEntryV1>, ConformancePublicationErrorV1> {
        let attestation = self
            .store
            .read(
                &StoreEntryV1::ReportIndex(*report_digest),
                MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
            )?
            .and_then(|bytes| ConformancePublicationIndexV1::from_canonical_cbor(&bytes).ok())
            .filter(|index| index.report_digest == *report_digest)
            .map(|index| {
                StoreEntryV1::Object(PublishedObjectV1 {
                    kind: PublishedObjectKindV1::ReportAttestation,
                    name: index.attestation_object,
                })
            });
        Ok(attestation
            .into_iter()
            .chain([StoreEntryV1::ReportIndex(*report_digest)])
            .collect())
    }

    /// Check that nothing still needs the artifact and publish its tombstone.
    fn publish_tombstone(
        &mut self,
        request: &RemovalRequestV1<'_>,
        retention: &ConformanceRetentionV1,
        target: &Target,
    ) -> Result<ConformanceRemovalV1, ConformancePublicationErrorV1> {
        match target {
            Target::Report(report_digest) => {
                self.require_index(report_digest)?;
            }
            Target::Object(object) => {
                if let Some(report_digest) = self.referencing_report(*object)? {
                    return Err(ConformancePublicationErrorV1::StillReferenced(
                        report_digest,
                    ));
                }
            }
        }
        let mut removal = ConformanceRemovalV1 {
            artifact_kind: retention.retired_artifact_kind,
            artifact_digest: retention.retired_artifact_digest,
            retention_record_digest: request.retention_record_digest,
            profile_digest: request.profile_digest,
            removal_date: request.today.to_owned(),
            current_stable_major: request.current_stable_major,
            record_digest: [0; 32],
        };
        removal.record_digest = removal.computed_record_digest();
        let bytes = removal
            .to_canonical_cbor()
            .map_err(ConformancePublicationErrorV1::Governance)?;
        self.put(
            StoreEntryV1::Removal {
                artifact_kind: removal.artifact_kind,
                artifact_digest: removal.artifact_digest,
            },
            &bytes,
        )?;
        Ok(removal)
    }

    /// The first indexed report that names `object`. Every index is read, so an undecodable
    /// index of any report refuses the call.
    fn referencing_report(
        &self,
        object: PublishedObjectV1,
    ) -> Result<Option<[u8; 32]>, ConformancePublicationErrorV1> {
        let mut found = None;
        for report_digest in self.store.report_digests()? {
            let names = self
                .require_index(&report_digest)?
                .objects()
                .contains(&object);
            let hit = names.then_some(report_digest);
            found = found.or(hit);
        }
        Ok(found)
    }
}
