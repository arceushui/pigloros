//! The CRM1 removal tombstone and the retention-checked removal of a retired artifact.
//!
//! A CRM1 record is the exact deterministic-CBOR array
//!
//! ```text
//! [ "CRM1", 1, artifact_kind, artifact_digest, retention_record_digest, profile_digest,
//!   removal_date, current_stable_major, record_digest ]
//! ```
//!
//! The tombstone and the checkpoint that binds it are published before the artifact is deleted.
//! The tombstone is never removed, so a removed artifact cannot be published again. The record is a store-internal format, not a
//! wire value of the conformance records.

use super::checkpoint::{admit_history_signer, trust_content, WriteRequest, Writing};
use super::references::{reference_keys, reference_prefix, report_key, tombstone_key};
use super::{
    admission, history_record, ConformanceHistoryAnchorV1, ConformancePublicationErrorV1,
    ConformancePublicationIndexV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    PublishedObjectKindV1, PublishedObjectV1, RemovalRequestV1, StoreEntryV1,
};
use crate::{
    ConformanceArtifactKindV1, ConformanceGovernanceErrorV1 as Error,
    ConformanceHistoryRecordKindV1 as Kind, ConformanceRetentionV1, GovernanceEncoder,
    GovernanceRecordV1, HistorySignerV1, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
};
use ciborium::value::Value;
use pos_core::KeyRegistrySigningPortV1;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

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

// The space 3 field codes under which a report binds a removable object of each kind. The codes
// from 25 on are those of trap reproduction indexes.
const SUBJECT_CODES: &[u8] = &[1];
const PROFILE_CODES: &[u8] = &[2];
const FIXTURE_BUNDLE_CODES: &[u8] = &[5];
const EVALUATOR_BINARY_CODES: &[u8] = &[7];
const LIMITATIONS_CODES: &[u8] = &[9, 30];
const EVALUATOR_RELEASE_CODES: &[u8] = &[11, 28];

/// What a retired artifact is in the store.
enum Target {
    Report([u8; 32]),
    /// An object and the field codes under which a report binds it.
    Object(PublishedObjectV1, &'static [u8]),
}

impl Target {
    fn of(retention: &ConformanceRetentionV1) -> Result<Self, ConformancePublicationErrorV1> {
        let name = retention.retired_artifact_digest;
        let object = |kind, codes| Ok(Self::Object(PublishedObjectV1 { kind, name }, codes));
        match retention.retired_artifact_kind {
            ConformanceArtifactKindV1::Report => Ok(Self::Report(name)),
            ConformanceArtifactKindV1::ConformanceProfile => {
                object(PublishedObjectKindV1::Profile, PROFILE_CODES)
            }
            ConformanceArtifactKindV1::FixtureBundle => {
                object(PublishedObjectKindV1::FixtureBundle, FIXTURE_BUNDLE_CODES)
            }
            ConformanceArtifactKindV1::EvaluatorBinary => object(
                PublishedObjectKindV1::EvaluatorBinary,
                EVALUATOR_BINARY_CODES,
            ),
            kind => Err(ConformancePublicationErrorV1::NotStoredKind(kind)),
        }
    }
}

impl<S: ConformancePublicationStorePortV1> ConformancePublisherV1<S> {
    /// Remove a retired report, profile, fixture bundle or evaluator binary after both CRT1
    /// bounds are met, and return the tombstone and the anchor of the checkpoint that binds it.
    ///
    /// A report's subject artifact, limitations text and evaluator release have no retention of
    /// their own: they go with the last report that names them.
    ///
    /// A removal that stopped before its checkpoint is completed by calling this again: a stored
    /// tombstone of the same artifact, CRT1 and profile is committed as it is, with the date and
    /// stable major it records, when both meet the CRT1 bounds and neither is later than the
    /// request's.
    ///
    /// A removal that stopped after its checkpoint is completed by calling this again with that
    /// checkpoint's anchor: the existing tombstone is returned and every entry already gone
    /// counts as removed. Once a report's tombstone is checkpointed the report no longer
    /// verifies.
    ///
    /// # Errors
    /// Returns `StoreWriterBusy` while another writer holds the store, the refusal of the history
    /// signer or of the current checkpoint,
    /// `RetentionRecordNotPublished` unless the checkpointed history of the profile names the
    /// CRT1, `NotStoredKind` for an artifact kind the store does not hold, the
    /// `RemovalTooEarly` governance error before both bounds, `ReportNotPublished` for a report
    /// the manifest does not hold, `StillReferenced` for an object a published report names, and
    /// `DigestConflict` when the stored CRT1 has another digest than the requested one or when
    /// the stored tombstone, checkpointed or not, disagrees with the CRT1 or the request in its
    /// artifact kind, artifact digest, retention record digest or profile digest, or when an
    /// uncheckpointed one records a date or stable major below a CRT1 bound or later than the
    /// request's.
    ///
    /// A CRT1 belongs to the profile whose history names it and whose tombstone records that
    /// profile, so a removal resumed through another profile is refused.
    pub fn remove_retired_v1<R: KeyRegistrySigningPortV1>(
        &mut self,
        request: &RemovalRequestV1<'_>,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<(ConformanceRemovalV1, ConformanceHistoryAnchorV1), ConformancePublicationErrorV1>
    {
        let _writer = self.store.lock_writer()?;
        let admission = admission(&request.trust)?;
        let trusted_second = request.trust.pins.trusted_utc_second;
        admit_history_signer(&admission, trusted_second, signer)?;
        let writing = self.writing(WriteRequest {
            admission: &admission,
            anchor: request.anchor,
            trusted_second,
            valid_through: request.valid_through,
        })?;
        let (retention, target) = self.retirement(&writing, request)?;
        let stored = self.tombstone(
            writing.manifest_root(),
            retention.retired_artifact_kind,
            retention.retired_artifact_digest,
        )?;
        let bound = if let Some(removal) = stored {
            check_tombstone(&removal, request, &retention)?;
            // The report left the manifest earlier; the checkpoint before that still lists it.
            let listed = match target {
                Target::Report(report_digest) => {
                    self.value_before(&writing, &report_key(&report_digest))?
                }
                Target::Object(..) => None,
            };
            Bound {
                removal,
                anchor: request.anchor,
                root: writing.manifest_root(),
                listed,
            }
        } else {
            let removal = self.uncommitted_tombstone(request, &retention)?;
            self.bind_removal(&writing, request, &target, removal, signer)?
        };
        let entries = match target {
            Target::Report(report_digest) => {
                self.report_entries(bound.root, &report_digest, bound.listed)?
            }
            Target::Object(object, _) => vec![StoreEntryV1::Object(object)],
        };
        for entry in &entries {
            match self.store.remove(entry) {
                Ok(()) | Err(ConformancePublicationErrorV1::ObjectMissing(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok((bound.removal, bound.anchor))
    }

    /// The tombstone to commit for a removal the manifest does not hold: the one a stopped
    /// removal left in the store, or else a new one.
    fn uncommitted_tombstone(
        &self,
        request: &RemovalRequestV1<'_>,
        retention: &ConformanceRetentionV1,
    ) -> Result<ConformanceRemovalV1, ConformancePublicationErrorV1> {
        let entry = StoreEntryV1::Removal {
            artifact_kind: retention.retired_artifact_kind,
            artifact_digest: retention.retired_artifact_digest,
        };
        let stored = self
            .store
            .read(&entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
            .and_then(|bytes| ConformanceRemovalV1::from_canonical_cbor(&bytes).ok());
        let Some(removal) = stored else {
            return Ok(tombstone_record(request, retention));
        };
        check_tombstone(&removal, request, retention)?;
        // Nothing has signed these two values yet, and the next checkpoint will.
        let plausible = retention
            .check_removal(&removal.removal_date, removal.current_stable_major)
            .is_ok()
            && removal.removal_date.as_str() <= request.today
            && removal.current_stable_major <= request.current_stable_major;
        if plausible {
            Ok(removal)
        } else {
            Err(tombstone_conflict(&removal))
        }
    }

    /// Commit a first removal under a new checkpoint.
    fn bind_removal<R: KeyRegistrySigningPortV1>(
        &mut self,
        writing: &Writing<'_>,
        request: &RemovalRequestV1<'_>,
        target: &Target,
        removal: ConformanceRemovalV1,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<Bound, ConformancePublicationErrorV1> {
        let listed = match target {
            Target::Report(report_digest) => {
                self.manifest_value(writing.manifest_root(), &report_key(report_digest))?
            }
            Target::Object(..) => None,
        };
        let deletes = self.removed_keys(writing, target)?;
        let (anchor, root) = self.commit_tombstone(writing, request, &removal, &deletes, signer)?;
        Ok(Bound {
            removal,
            anchor,
            root,
            listed,
        })
    }

    /// The CRT1 record the request names in the checkpointed history of its profile, once both
    /// of its bounds are met, and what it retires.
    fn retirement(
        &self,
        writing: &Writing<'_>,
        request: &RemovalRequestV1<'_>,
    ) -> Result<(ConformanceRetentionV1, Target), ConformancePublicationErrorV1> {
        let named = self
            .listed_history(writing.manifest_root(), request.profile_digest)?
            .is_some_and(|(_, history)| {
                history.entries.iter().any(|entry| {
                    entry.record_kind == Kind::Retention
                        && entry.record_digest == request.retention_record_digest
                })
            });
        if !named {
            return Err(ConformancePublicationErrorV1::RetentionRecordNotPublished);
        }
        let entry = history_record(Kind::Retention, request.retention_record_digest);
        let bytes = self.read_required(&entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?;
        let retention = ConformanceRetentionV1::from_canonical_cbor(&bytes)
            .map_err(ConformancePublicationErrorV1::Governance)?;
        if retention.record_digest != request.retention_record_digest {
            return Err(ConformancePublicationErrorV1::DigestConflict(entry));
        }
        let target = Target::of(&retention)?;
        retention
            .check_removal(request.today, request.current_stable_major)
            .map_err(ConformancePublicationErrorV1::Governance)?;
        Ok((retention, target))
    }

    /// The manifest keys a first removal deletes: those of a published report, and none for an
    /// object, which no published report may name.
    fn removed_keys(
        &self,
        writing: &Writing<'_>,
        target: &Target,
    ) -> Result<BTreeSet<Vec<u8>>, ConformancePublicationErrorV1> {
        let root = writing.manifest_root();
        match target {
            Target::Report(report_digest) => {
                let key = report_key(report_digest);
                let record_digest = self.manifest_value(root, &key)?.ok_or(
                    ConformancePublicationErrorV1::ReportNotPublished(*report_digest),
                )?;
                let index = self.listed_index(*report_digest, record_digest)?;
                let report = self.stored_report(&index)?;
                let snapshot = self.bound_snapshot(&index)?;
                Ok(reference_keys(&report, &index, snapshot)
                    .into_iter()
                    .chain([key])
                    .collect())
            }
            Target::Object(object, codes) => {
                self.check_unreferenced(root, *object, codes)?;
                Ok(BTreeSet::new())
            }
        }
    }

    /// Refuse an object that a published report binds in the field of its kind.
    fn check_unreferenced(
        &self,
        root: Option<[u8; 32]>,
        object: PublishedObjectV1,
        codes: &[u8],
    ) -> Result<(), ConformancePublicationErrorV1> {
        self.reports_binding(root, &object.name, codes)?
            .first()
            .map_or(Ok(()), |report| {
                Err(ConformancePublicationErrorV1::StillReferenced(*report))
            })
    }

    /// The digests of the published reports that bind `name` under one of `codes`.
    fn reports_binding(
        &self,
        root: Option<[u8; 32]>,
        name: &[u8; 32],
        codes: &[u8],
    ) -> Result<Vec<[u8; 32]>, ConformancePublicationErrorV1> {
        let mut reports = Vec::new();
        for code in codes {
            let prefix = reference_prefix(*code, name);
            for key in self.manifest_keys(root, &prefix)?.into_keys() {
                let mut report = [0; 32];
                report.copy_from_slice(&key[prefix.len()..]);
                reports.push(report);
            }
        }
        Ok(reports)
    }

    fn commit_tombstone<R: KeyRegistrySigningPortV1>(
        &mut self,
        writing: &Writing<'_>,
        request: &RemovalRequestV1<'_>,
        removal: &ConformanceRemovalV1,
        deletes: &BTreeSet<Vec<u8>>,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<(ConformanceHistoryAnchorV1, Option<[u8; 32]>), ConformancePublicationErrorV1> {
        let bytes = removal
            .to_canonical_cbor()
            .map_err(ConformancePublicationErrorV1::Governance)?;
        let inserts = BTreeMap::from([(
            tombstone_key(removal.artifact_kind, &removal.artifact_digest),
            removal.record_digest,
        )]);
        let update = self.manifest_update(writing.manifest_root(), &inserts, deletes)?;
        let mut content = trust_content(&request.trust, writing.request.admission)?;
        content.push((
            StoreEntryV1::Removal {
                artifact_kind: removal.artifact_kind,
                artifact_digest: removal.artifact_digest,
            },
            Cow::Owned(bytes),
        ));
        let root = update.root;
        let anchor = self.commit(writing, content, update, signer)?;
        Ok((anchor, root))
    }

    /// The entries of a report to delete: the objects no report of the manifest with root
    /// `root` names, then the attestation, and the index last, which names them when a stopped
    /// removal is repeated. The index must be the one the manifest held, whose record digest is
    /// `listed`; once it is gone every earlier deletion has completed, and it is still listed so
    /// that a leftover staging directory is cleaned.
    fn report_entries(
        &self,
        root: Option<[u8; 32]>,
        report_digest: &[u8; 32],
        listed: Option<[u8; 32]>,
    ) -> Result<Vec<StoreEntryV1>, ConformancePublicationErrorV1> {
        let index_entry = StoreEntryV1::ReportIndex(*report_digest);
        let Some(bytes) = self
            .store
            .read(&index_entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
        else {
            return Ok(vec![index_entry]);
        };
        self.indexed_entries(root, &bytes, index_entry, listed)
    }

    /// The entries to delete for a report whose index, `bytes`, is still stored at
    /// `index_entry`.
    fn indexed_entries(
        &self,
        root: Option<[u8; 32]>,
        bytes: &[u8],
        index_entry: StoreEntryV1,
        listed: Option<[u8; 32]>,
    ) -> Result<Vec<StoreEntryV1>, ConformancePublicationErrorV1> {
        let index = ConformancePublicationIndexV1::from_canonical_cbor(bytes)
            .ok()
            .filter(|index| Some(index.record_digest) == listed)
            .ok_or(ConformancePublicationErrorV1::CheckpointEntryMismatch(
                index_entry,
            ))?;
        let mut entries = Vec::new();
        for (kind, name, codes) in [
            (
                PublishedObjectKindV1::SubjectArtifact,
                index.subject_object,
                SUBJECT_CODES,
            ),
            (
                PublishedObjectKindV1::Limitations,
                index.limitations_object,
                LIMITATIONS_CODES,
            ),
            (
                PublishedObjectKindV1::EvaluatorRelease,
                index.evaluator_release_object,
                EVALUATOR_RELEASE_CODES,
            ),
        ] {
            if self.reports_binding(root, &name, codes)?.is_empty() {
                let object = PublishedObjectV1 { kind, name };
                entries.push(StoreEntryV1::Object(object));
            }
        }
        entries.push(StoreEntryV1::Object(PublishedObjectV1 {
            kind: PublishedObjectKindV1::ReportAttestation,
            name: index.attestation_object,
        }));
        entries.push(index_entry);
        Ok(entries)
    }
}

/// What a removal's checkpoint binds, and what deleting its files needs.
struct Bound {
    removal: ConformanceRemovalV1,
    anchor: ConformanceHistoryAnchorV1,
    /// The manifest root that names what stays.
    root: Option<[u8; 32]>,
    /// The CPI1 record digest the manifest held for a removed report.
    listed: Option<[u8; 32]>,
}

/// Refuse a stored tombstone that another retention record or profile wrote.
fn check_tombstone(
    removal: &ConformanceRemovalV1,
    request: &RemovalRequestV1<'_>,
    retention: &ConformanceRetentionV1,
) -> Result<(), ConformancePublicationErrorV1> {
    let expected = tombstone_record(request, retention);
    let fields = |removal: &ConformanceRemovalV1| {
        (
            removal.artifact_kind,
            removal.artifact_digest,
            removal.retention_record_digest,
            removal.profile_digest,
        )
    };
    if fields(removal) == fields(&expected) {
        Ok(())
    } else {
        Err(tombstone_conflict(&expected))
    }
}

/// The refusal of a stored tombstone at the entry of `removal`'s artifact.
const fn tombstone_conflict(removal: &ConformanceRemovalV1) -> ConformancePublicationErrorV1 {
    ConformancePublicationErrorV1::DigestConflict(StoreEntryV1::Removal {
        artifact_kind: removal.artifact_kind,
        artifact_digest: removal.artifact_digest,
    })
}

/// The tombstone of the artifact `retention` retires, as `request` asks for it.
fn tombstone_record(
    request: &RemovalRequestV1<'_>,
    retention: &ConformanceRetentionV1,
) -> ConformanceRemovalV1 {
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
    removal
}
