//! The publication of a minted materialization with its Reserve (#560
//! D1c-2b; ADR-129 R9.7 step 6, R11.1(4) and erratum items 6-9).
//!
//! A Reserve that mints a materialization commits its records in the same
//! guarded step as the Reserve's own keys and metadata:
//!
//! - the extractor verifies the materialization's batch before anything
//!   changes: its CSI1 head is the domain's own head for T and must equal
//!   the CRI1's expected head, so the caller cannot choose a head;
//! - the metadata records join the Reserve's own under the pass metadata key,
//!   exactly the materialization's CSB1, CPV1 and CAU1, each CMI1 and the CCI1
//!   of each cohort key (item 6: no COB1, no CBQ1);
//! - the artifact batch is the one fallible mutating step of the commit
//!   (`Conflict` for a registration already catalogued), so a refusal leaves
//!   the domain unchanged; the infallible commit that follows retains the
//!   cohort keys open (R16 closes every cohort key of the pass at Commit or
//!   Abort) and the COA1s.

use pos_core::community_lifecycle::{
    CommunityArtifactAdmissionV1, CommunityLifecycleErrorV1 as Error, CommunityMetadataSchemaV1,
    CommunityNativeNodeReferenceV1,
};
use pos_core::{AuthorityTrustRootSealV1, Hash};
use zeroize::Zeroizing;

use super::super::extractor::{
    prepare_community_artifact_batch_v1, CommunityArtifactBatchFormV1, CommunityArtifactBatchV1,
    CommunityObservationBatchInputV1, CommunityRetainedSourceV1,
};
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::observation::{
    CommunityObservationAuthorityV1, CommunityObservationEvidenceV1, CommunityStagedObservationV1,
};
use super::super::pass_writer::{CommunityMintedObservationV1, CommunityStagedReserveV1};
use super::super::protection::CommunityArtifactProtectorV1;
use super::super::vault::VaultKeyV1;
use super::PreparedReserveV1;

/// The trusted inputs of the materialization a Reserve mints. None of it
/// comes from a guest.
///
/// The publication is checked against the staged token for what it can
/// recompute: the Observation CPN1, the number of new records (the token's
/// `rows`), their horizon (`not_after_micros`) and the inventory generation
/// of every COA1. The horizon is that of the new records alone: a CES1 an
/// earlier materialization holds is reused only if its own horizon reaches
/// the pass's (R9.2): nothing in the domain checks a retained CES1's
/// horizon, because the publication does not carry it, so D3 owns that check
/// (ADR-129 I76). A record's horizon is that of its protecting key's intent,
/// and the pipeline mints the keys at one horizon; the extractor binds only a
/// CES1's and a CPN1's header to the horizon of its own fields (not a COV1's,
/// CPE1's or CIB1's), so `check_counted` enforces that every new record ends
/// at the token's horizon. The
/// token's `additions`, `graph`, `scope` and
/// `scope_reference` are the pass pipeline's counted facts (D3): they come
/// from the planner's quote and closure index, which the publication does
/// not carry, so D3 must derive them and the domain cannot recompute them.
pub struct CommunityObservationPublicationV1 {
    /// The Observation CPN1 the Reserve's minted observation names.
    pub reference: CommunityNativeNodeReferenceV1,
    /// `M_id`, the parent operation of every cohort key.
    pub operation_id: [u8; 16],
    /// The COB1 commitment every record binds.
    pub owner_binding_digest: Hash,
    /// The CPE1's `authority_request_digest`.
    pub authority_request_digest: Hash,
    /// The materialization's CSB1 and CPV1.
    pub evidence: CommunityObservationEvidenceV1,
    /// The materialization's CAU1.
    pub authority: CommunityObservationAuthorityV1,
    /// The staged records with their COA1s and CMI1s.
    pub staged: CommunityStagedObservationV1,
    /// The CES1s the closure already holds.
    pub retained_sources: Vec<CommunityRetainedSourceV1>,
    /// The cohort keys that protected the records: each owning Timeline's
    /// CES1 cohort and the union cohort.
    pub keys: Vec<CommunityArtifactProtectorV1>,
}

/// What a minted materialization adds to a prepared Reserve.
pub(super) struct PreparedObservationV1 {
    /// The extractor's verified batch.
    pub(super) batch: CommunityArtifactBatchV1,
    /// The cohort keys, retained open.
    pub(super) cohorts: Vec<VaultKeyV1>,
    /// The COA1 of each new record, retained with the Reserve.
    pub(super) admissions: Vec<CommunityArtifactAdmissionV1>,
    /// The metadata records sealed under the pass metadata key, in order.
    pub(super) records: Vec<MetadataRecordV1>,
}

impl PreparedObservationV1 {
    /// The protection IDs of the cohort keys.
    pub(super) fn key_ids(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.cohorts
            .iter()
            .map(|key| key.intent().as_input().protection_operation_id)
    }
}

impl MemoryCommunityDomainV1 {
    /// Verify the materialization a staged Reserve minted and prepare its
    /// metadata, leaving the domain untouched. A Reserve that mints carries
    /// exactly one publication, naming the Observation CPN1 it minted; one
    /// that reuses carries none (`InvalidBinding` otherwise).
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a missing, unexpected or mismatched
    /// publication, `EvidenceUnavailable` for a Timeline without pass state,
    /// `StaleFrontier` for a head that is not the CRI1's expected head, and
    /// the extractor's refusals.
    pub(super) fn prepare_observation(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: &CommunityStagedReserveV1,
        observation: Option<CommunityObservationPublicationV1>,
    ) -> Result<Option<PreparedObservationV1>, Error> {
        match (&staged.minted, observation) {
            (None, None) => Ok(None),
            (Some(minted), Some(observation)) if observation.reference == minted.reference => {
                self.observed(seal, (staged, minted), observation).map(Some)
            }
            _ => Err(Error::InvalidBinding),
        }
    }

    /// The verified batch, the cohort keys, the COA1s and the metadata
    /// plaintexts of one publication: the CSB1, CPV1 and CAU1, each CMI1,
    /// then each cohort key's CCI1.
    fn observed(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        observation: CommunityObservationPublicationV1,
    ) -> Result<PreparedObservationV1, Error> {
        check_counted(minted, &observation)?;
        self.check_generation(&observation)?;
        let batch = self.observation_batch(seal, staged, &observation)?;
        let CommunityObservationPublicationV1 {
            evidence,
            authority,
            staged: records,
            keys,
            ..
        } = observation;
        let mut plaintexts = vec![
            (CommunityMetadataSchemaV1::Csb1, evidence.scope_binding),
            (CommunityMetadataSchemaV1::Cpv1, evidence.provenance),
            (CommunityMetadataSchemaV1::Cau1, authority.evidence),
        ];
        let (admissions, materializations) = split_records(records);
        let (cohorts, copies) = split_keys(keys);
        plaintexts.extend(materializations);
        plaintexts.extend(copies);
        Ok(PreparedObservationV1 {
            batch,
            cohorts,
            admissions,
            records: plaintexts,
        })
    }

    /// Every COA1 admits at the domain's inventory generation the Reserve
    /// read, which is the CAU1's (erratum item 5).
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a COA1 of another generation.
    fn check_generation(
        &self,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<(), Error> {
        let current = observation.staged.records().iter().all(|record| {
            record.admission().as_input().admission_inventory_generation
                == self.inventory_generation
        });
        if current {
            Ok(())
        } else {
            Err(Error::EvidenceUnavailable)
        }
    }

    /// The extractor's batch over the publication's records, under its
    /// keys: the head it compares is the domain's own head of T.
    fn observation_batch(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<CommunityArtifactBatchV1, Error> {
        let (timeline, _) = staged.key;
        let head = self
            .pass_states
            .get(&timeline)
            .ok_or(Error::EvidenceUnavailable)?
            .head;
        let records = observation.staged.batch_records();
        let keys: Vec<&CommunityArtifactProtectorV1> = observation.keys.iter().collect();
        let input = CommunityObservationBatchInputV1 {
            store_incarnation: self.store_incarnation,
            timeline,
            generation: staged.record.reserved.reservation.pass_key.generation(),
            operation_id: observation.operation_id,
            owner_binding_digest: observation.owner_binding_digest,
            scope_cover_digest: observation.evidence.scope_binding_digest,
            authority_request_digest: observation.authority_request_digest,
            records: &records,
            retained_sources: &observation.retained_sources,
            current_head: head,
            expected_head: staged.request.expected_head_digest,
        };
        prepare_community_artifact_batch_v1(
            seal,
            CommunityArtifactBatchFormV1::Observation(input),
            &keys,
        )
    }

    /// Publish the materialization's ARD1 rows: the one fallible mutating
    /// step of a Reserve's commit, after every compare and before the
    /// infallible commit, so a `Conflict` leaves nothing changed.
    ///
    /// # Errors
    /// Returns `Conflict` for a registration address or artifact identity
    /// already catalogued and `InvalidBinding` for a row the catalogue codec
    /// refuses.
    pub(super) fn commit_observation_batch(
        &mut self,
        prepared: &PreparedReserveV1,
    ) -> Result<(), Error> {
        prepared.observation.as_ref().map_or(Ok(()), |observation| {
            self.store
                .commit_community_artifact_batch(&observation.batch)
        })
    }
}

/// The publication's new records are the ones the token counted: as many as
/// its `rows`, each ending at its `not_after_micros`.
///
/// # Errors
/// Returns `InvalidBinding` otherwise.
fn check_counted(
    minted: &CommunityMintedObservationV1,
    observation: &CommunityObservationPublicationV1,
) -> Result<(), Error> {
    let records = observation.staged.records();
    let ending = records
        .iter()
        .all(|record| record.protected().evidence_not_after_micros() == minted.not_after_micros);
    if records.len() as u64 == minted.rows && ending {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// One metadata record to seal and its plaintext.
pub(super) type MetadataRecordV1 = (CommunityMetadataSchemaV1, Zeroizing<Vec<u8>>);

/// The COA1s and the CMI1 plaintexts of the staged records, in order.
fn split_records(
    staged: CommunityStagedObservationV1,
) -> (Vec<CommunityArtifactAdmissionV1>, Vec<MetadataRecordV1>) {
    staged
        .into_records()
        .into_iter()
        .map(|record| {
            let (admission, materialization) = record.into_parts();
            (
                admission,
                (CommunityMetadataSchemaV1::Cmi1, materialization),
            )
        })
        .unzip()
}

/// The cohort keys and the CCI1 plaintext of each, in order.
fn split_keys(keys: Vec<CommunityArtifactProtectorV1>) -> (Vec<VaultKeyV1>, Vec<MetadataRecordV1>) {
    keys.into_iter()
        .map(|key| {
            let (vault, copy) = key.into_parts();
            (
                vault,
                (CommunityMetadataSchemaV1::Cci1, copy.to_canonical_cbor()),
            )
        })
        .unzip()
}
