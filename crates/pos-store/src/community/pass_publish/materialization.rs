//! Verification and publication of the materialization a Reserve mints.
//!
//! The extractor verifies the batch before anything changes. The artifact batch is the
//! one fallible mutating step of the commit, so a refusal leaves the domain unchanged.
//! Only an Abort closes the cohort keys; this commit closes none of the pass's keys.

use pos_core::community_lifecycle::{
    community_catalogue_owner_reference_v1, community_catalogue_owner_v1,
    community_event_source_authority_digest_v1, CommunityArtifactAdmissionV1,
    CommunityArtifactKindV1, CommunityArtifactOperationV1, CommunityArtifactPurposeV1,
    CommunityAuthorityEvidenceInputV1, CommunityAuthorityEvidenceV1, CommunityDurableProfileV1,
    CommunityKeyIntentInputV1, CommunityLifecycleErrorV1 as Error, CommunityMaterializationInputV1,
    CommunityMaterializationV1, CommunityMemberSlotsV1, CommunityMetadataSchemaV1,
    CommunityNativeNodeReferenceV1, CommunityOriginalProvenanceInputV1,
    CommunityOriginalProvenanceV1, CommunityProducerBindingV1, CommunityRecordKindsV1,
    CommunityScopeBindingInputV1, CommunityScopeBindingV1, CommunityTypedInputRefV1,
};
use std::collections::BTreeSet;

use pos_core::{
    ArtifactRegistrationCatalogRowV1, ArtifactRegistrationPersistencePortV1,
    AuthorityTrustRootSealV1, ErasureArtifactClassV1, Hash, OwnerIdV1, TimelineId,
};
use zeroize::Zeroizing;

use super::super::extractor::{
    prepare_community_artifact_batch_v1, CommunityArtifactBatchFormV1, CommunityArtifactBatchV1,
    CommunityArtifactRecordInputV1, CommunityObservationBatchInputV1, CommunityRetainedSourceV1,
};
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::observation::{
    fork_segments, holds_reads, scope_digest, CommunityObservationAuthorityV1,
    CommunityObservationEvidenceV1, CommunityStagedObservationV1, EVENT_READ_BOUNDS,
};
use super::super::pass_writer::{CommunityMintedObservationV1, CommunityStagedReserveV1};
use super::super::private_hash::scope_set_digest;
use super::super::protection::{CommunityArtifactProtectorV1, CommunityProtectionCohortV1};
use super::super::store_domain::CommunityStoreDomainV1;
use super::super::vault::VaultKeyV1;
use super::PreparedReserveV1;

/// The trusted inputs of the materialization a Reserve mints; none comes from a guest.
///
/// The domain recomputes the Observation CPN1, `M_id`, the new-record count and horizon,
/// the inventory generation of the CAU1 and every COA1, the sealed records' bindings to
/// the batch, the installed profile and the pass quote, the role, decision, scope and
/// multiplicity of the cohort keys, and the catalogue rows of retained CES1s. It cannot
/// recompute the token's `additions`, `graph`, `scope` and `scope_reference`, the fields
/// derived from the planner and the authority decisions, or a retained CES1's digest,
/// owner reference and scope binding; the caller must derive and check those. It reads
/// each retained CES1's horizon from the admission a committed Reserve of the Timeline
/// stored, and judges it against the pass's.
///
/// No CNT1 or counter row is sealed here.
pub struct CommunityObservationPublicationV1 {
    /// The Observation CPN1 the Reserve's minted observation names.
    pub reference: CommunityNativeNodeReferenceV1,
    /// `M_id`, the parent operation of every cohort key.
    pub operation_id: [u8; 16],
    /// The COB1 commitment every record binds.
    pub owner_binding_digest: Hash,
    /// The CPE1's `read` rows, one `[U, request_digest]` per owning Timeline, sorted by
    /// U. The CPE1's `authority_request_digest` is derived from them, and each cohort
    /// key's authority is checked against them.
    pub authority_rows: Vec<(TimelineId, Hash)>,
    /// Each owning Timeline's one-row scope set digest, the CES1
    /// `source_scope_binding_digest` its cohort key carries as its `scope_set_digest`.
    /// Empty for an empty cut.
    pub source_scopes: Vec<(TimelineId, Hash)>,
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
    /// publication: another Observation CPN1 or `M_id` than the Reserve's, a count or
    /// horizon other than the token's, a sealed CSB1, CPV1 or CAU1 that hashes to
    /// another digest than the one beside it or that the COA1s do not name, one that is
    /// not the batch's (its coordinates, operation, horizon, `input_identity`, objects,
    /// decision rows, source catalogue, execution profile, pass quote, coverage rows or
    /// typed refs), a CMI1 that does not bind the batch, a cohort key that is not scoped
    /// to the materialization or without exactly its role's record kinds, decision,
    /// scope set and cover, a role held twice or missing, source scopes that are not
    /// the CSB1's members and the batch's CES1 scopes, and a retained CES1 whose
    /// catalogue row is of another class or digest. `EvidenceUnavailable` for a CAU1 or
    /// a COA1 of another inventory generation, a retained CES1 nobody catalogued or no
    /// committed Reserve of the Timeline admitted, and a Timeline without pass state.
    /// `InvalidBinding` also for a retained CES1 whose claimed horizon is not its stored
    /// one. `EvidenceExpired` for a retained CES1 whose stored horizon is below the
    /// pass's. The facts, keys and scopes and the coordinates and
    /// `M_id` of the sealed records are checked before the evidence that moved or is
    /// gone, which comes before the rest of their content. `StaleFrontier` (the
    /// extractor's) for a head that is not the CRI1's expected head, and the
    /// extractor's other refusals. The codec's refusal for a sealed CSB1, CPV1 or CAU1
    /// that is not a record.
    pub(super) fn prepare_observation(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: &CommunityStagedReserveV1,
        (profile, observation): (
            &CommunityDurableProfileV1<'_>,
            Option<CommunityObservationPublicationV1>,
        ),
    ) -> Result<Option<PreparedObservationV1>, Error> {
        match (&staged.minted, observation) {
            (None, None) => Ok(None),
            (Some(minted), Some(observation)) if observation.reference == minted.reference => self
                .observed(seal, (staged, minted), (profile, observation))
                .map(Some),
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
        (profile, observation): (
            &CommunityDurableProfileV1<'_>,
            CommunityObservationPublicationV1,
        ),
    ) -> Result<PreparedObservationV1, Error> {
        let request = self.check_publication((staged, minted), (profile, &observation))?;
        let batch = self.observation_batch(seal, staged, (&observation, request))?;
        Ok(prepared(batch, observation))
    }

    /// Every check the domain makes on the publication itself, before the extractor
    /// reads its records, in this order: the sealed CSB1, CPV1 and CAU1 decoded (the
    /// codec's refusal for bytes that are not the record), the counts, sealed evidence,
    /// cohort keys and source scopes, the sealed records' coordinates and `M_id`, the
    /// evidence that moved or is gone (the inventory generation, the catalogued retained
    /// CES1s), then the rest of the sealed records' content. The CPE1's
    /// `authority_request_digest` it derives is the extractor's.
    pub(super) fn check_publication(
        &self,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        (profile, observation): (
            &CommunityDurableProfileV1<'_>,
            &CommunityObservationPublicationV1,
        ),
    ) -> Result<Hash, Error> {
        let sealed = SealedV1::decode(observation)?;
        let token = (staged, minted);
        let (request, expected) = self.check_facts(token, observation, &sealed)?;
        Self::check_coordinates(staged, observation, (&sealed, &expected, minted.reference))
            .and_then(|()| self.check_unavailable(staged, observation, &sealed))
            .and_then(|()| self.check_content(staged, (profile, observation), &sealed))
            .and_then(|()| self.check_retained_horizon(staged, observation))
            .map(|()| request)
    }

    /// The facts of the publication the domain recomputes without its state: the counts,
    /// the sealed evidence, the cohort keys and the source scopes. Gives the CPE1's
    /// `authority_request_digest` the `authority_rows` derive, with the binding the
    /// batch expects of every sealed record.
    fn check_facts(
        &self,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        observation: &CommunityObservationPublicationV1,
        sealed: &SealedV1<'_>,
    ) -> Result<(Hash, BindingV1), Error> {
        check_counted(minted, observation)?;
        check_evidence(observation, sealed)?;
        community_event_source_authority_digest_v1(&observation.authority_rows).and_then(
            |request| {
                let expected = self.batch_binding((staged, minted), observation)?;
                check_cohort_keys(observation, (request, sealed, &expected))
                    .map(|()| (request, expected))
            },
        )
    }

    /// The publication belongs to the Reserve's `M_id`, and the sealed CSB1, CPV1, CAU1
    /// and CMI1s bind the Reserve's coordinates, operation and horizon.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for any difference.
    fn check_coordinates(
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
        (sealed, expected, reference): (&SealedV1<'_>, &BindingV1, CommunityNativeNodeReferenceV1),
    ) -> Result<(), Error> {
        ensure(staged.materialization_id == Some(observation.operation_id))?;
        check_sealed_bindings(observation, (expected, reference), sealed)
    }

    /// The inventory generation of the CAU1 and every COA1 is the domain's and every
    /// retained CES1 is catalogued: evidence that moved or is gone is not a misbinding.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CAU1 or COA1 of another generation and a CES1
    /// nobody catalogued, and `InvalidBinding` for a catalogue row of another class or
    /// digest.
    fn check_unavailable(
        &self,
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
        sealed: &SealedV1<'_>,
    ) -> Result<(), Error> {
        self.check_generation(sealed.authority.as_input(), observation)?;
        self.check_catalogued(staged, observation)
    }

    /// The CAU1 binds the staged records' objects and a decision row for each authority
    /// row's request digest, the CSB1 and CPV1 carry the installed profile's source
    /// catalogue and execution profile and the pass quote, and their coverage rows and
    /// typed refs are the batch's CES1s or the cut's one `SourceGenesis`. Fields derived
    /// from the authority decisions and the planner are the caller's.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for any difference.
    fn check_content(
        &self,
        staged: &CommunityStagedReserveV1,
        (profile, observation): (
            &CommunityDurableProfileV1<'_>,
            &CommunityObservationPublicationV1,
        ),
        sealed: &SealedV1<'_>,
    ) -> Result<(), Error> {
        self.expected_rows(staged, observation)
            .and_then(|expected| {
                let found = sealed.authority.as_input();
                let pass = (profile, staged.record.reserved.cbq1_digest);
                ensure(
                    Self::follows_batch(found, observation) && names_pass(sealed, pass, &expected),
                )
            })
    }

    /// The `(typed ref digest, source scope)` the coverage rows must be: one for each CES1
    /// entry of the batch, or, when it has none, the cut's one `SourceGenesis` row, which
    /// is read only then.
    fn expected_rows(
        &self,
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<Vec<(Hash, Hash)>, Error> {
        let generation = staged.record.reserved.reservation.pass_key.generation();
        community_catalogue_owner_reference_v1(staged.key.0, generation).and_then(|owner| {
            let sources = batch_sources(observation, owner);
            if sources.is_empty() {
                self.genesis_row(staged.key.0).map(|row| vec![row])
            } else {
                Ok(sources)
            }
        })
    }

    /// The `(typed ref digest, empty scope)` of the `SourceGenesis` an empty cut names.
    fn genesis_row(&self, timeline: TimelineId) -> Result<(Hash, Hash), Error> {
        self.genesis_of(timeline)
            .and_then(|(root, genesis_chain_hash)| {
                let genesis = CommunityTypedInputRefV1::SourceGenesis {
                    timeline: root,
                    genesis_chain_hash,
                };
                scope_digest(&[]).map(|scope| (genesis.digest(), scope))
            })
    }

    /// The root of T's Fork chain and the pinned Hasher's genesis hash: the one
    /// `SourceGenesis` an empty cut names.
    pub(super) fn genesis_of(&self, timeline: TimelineId) -> Result<(TimelineId, Hash), Error> {
        let (events, hasher) = self.event_history();
        fork_segments(events, timeline, EVENT_READ_BOUNDS.max_fork_depth()).and_then(|segments| {
            segments
                .first()
                .map(|(root, _)| (*root, hasher.genesis_hash()))
                .ok_or(Error::EvidenceUnavailable)
        })
    }

    /// What the batch binds, with the `input_identity` of the batch's one CPE1.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a batch without exactly one CPE1.
    fn batch_binding(
        &self,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        observation: &CommunityObservationPublicationV1,
    ) -> Result<BindingV1, Error> {
        proof_identity(observation)
            .ok_or(Error::InvalidBinding)
            .map(|identity| {
                self.expected_binding((staged, minted), observation.operation_id, identity)
            })
    }

    /// What the batch binds in every sealed record of the materialization.
    pub(super) const fn expected_binding(
        &self,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        operation_id: [u8; 16],
        input_identity: Hash,
    ) -> BindingV1 {
        BindingV1 {
            store_incarnation: self.store_incarnation,
            timeline: staged.key.0,
            generation: staged.record.reserved.reservation.pass_key.generation(),
            operation: CommunityArtifactOperationV1::Control(operation_id),
            input_identity,
            not_after_micros: minted.not_after_micros,
        }
    }

    /// Whether the CAU1 `found` binds the staged records' objects and holds
    /// a decision row for the request digest of every authority row.
    fn follows_batch(
        found: &CommunityAuthorityEvidenceInputV1,
        observation: &CommunityObservationPublicationV1,
    ) -> bool {
        found.object_bindings == observation.staged.objects()
            && holds_reads(&observation.authority_rows, &found.decision_rows)
    }

    /// The CAU1 `found` and every COA1 are at the domain's inventory generation the
    /// Reserve read: a generation that moved is stale evidence, not a misbinding.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CAU1 or a COA1 of another
    /// generation.
    fn check_generation(
        &self,
        found: &CommunityAuthorityEvidenceInputV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<(), Error> {
        let staged: BTreeSet<u64> = observation
            .staged
            .records()
            .iter()
            .map(|record| record.admission().as_input().admission_inventory_generation)
            .collect();
        let current = BTreeSet::from([self.inventory_generation]);
        if found.inventory_generation == self.inventory_generation && staged == current {
            Ok(())
        } else {
            Err(Error::EvidenceUnavailable)
        }
    }

    /// Every retained CES1 outlives the pass: its horizon, as the admission a
    /// committed Reserve of the Timeline stored it, is at least the pass's.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CES1 no committed Reserve of the Timeline
    /// admitted, `InvalidBinding` for a claimed horizon other than the stored one and
    /// `EvidenceExpired` for a stored horizon below the pass's.
    fn check_retained_horizon(
        &self,
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<(), Error> {
        let horizon = staged.record.reserved.generation_horizon_micros;
        observation
            .retained_sources
            .iter()
            .try_for_each(|retained| {
                let stored = self
                    .stored_horizon(staged.key.0, retained)
                    .ok_or(Error::EvidenceUnavailable)?;
                ensure(stored == retained.evidence_not_after_micros)?;
                if stored < horizon {
                    Err(Error::EvidenceExpired)
                } else {
                    Ok(())
                }
            })
    }

    /// The horizon of the admission a committed Reserve of `timeline` stored for the
    /// retained CES1's registration.
    fn stored_horizon(
        &self,
        timeline: TimelineId,
        retained: &CommunityRetainedSourceV1,
    ) -> Option<u64> {
        self.reserve_publications
            .iter()
            .filter(|((owner, _), _)| *owner == timeline)
            .flat_map(|(_, committed)| committed.admissions.iter())
            .map(CommunityArtifactAdmissionV1::as_input)
            .find(|admitted| {
                admitted.registration_address == retained.edge.registration_address
                    && admitted.artifact_digest == retained.edge.artifact_digest
            })
            .map(|admitted| admitted.evidence_not_after_micros)
    }

    /// Every CES1 the closure already holds is catalogued under this `(T, G)` owner
    /// with the class and digest its edge names.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CES1 nobody catalogued, whichever the other
    /// CES1s are, and `InvalidBinding` for a row of another class or digest.
    pub(super) fn check_catalogued(
        &self,
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<(), Error> {
        let generation = staged.record.reserved.reservation.pass_key.generation();
        community_catalogue_owner_v1(staged.key.0, generation).and_then(|owner| {
            let held: Option<Vec<_>> = observation
                .retained_sources
                .iter()
                .map(|retained| self.catalogue_row(&owner, retained))
                .collect();
            let rows = held.ok_or(Error::EvidenceUnavailable)?;
            let edges = rows
                .iter()
                .zip(&observation.retained_sources)
                .filter(|(row, retained)| {
                    let edge = &retained.edge;
                    (row.artifact_class(), row.artifact_digest())
                        == (edge.artifact_class, edge.artifact_digest)
                        && edge.artifact_class == ErasureArtifactClassV1::TimelineReplay
                })
                .count();
            ensure(edges == rows.len())
        })
    }

    /// The catalogue row of one retained CES1's edge, if the owner has one.
    fn catalogue_row(
        &self,
        owner: &OwnerIdV1,
        retained: &CommunityRetainedSourceV1,
    ) -> Option<ArtifactRegistrationCatalogRowV1> {
        ArtifactRegistrationPersistencePortV1::read_artifact_registration(
            &self.store,
            owner,
            retained.edge.registration_address,
        )
        .ok()
        .flatten()
    }

    /// The extractor's batch over the publication's records, under its
    /// keys: the head it compares is the domain's own head of T.
    fn observation_batch(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: &CommunityStagedReserveV1,
        (observation, request): (&CommunityObservationPublicationV1, Hash),
    ) -> Result<CommunityArtifactBatchV1, Error> {
        let head = self
            .pass_states
            .get(&staged.key.0)
            .ok_or(Error::EvidenceUnavailable)?
            .head;
        let records = observation.staged.batch_records();
        let keys: Vec<&CommunityArtifactProtectorV1> = observation.keys.iter().collect();
        let input = self.batch_input(staged, (observation, request), (&records, head));
        prepare_community_artifact_batch_v1(
            seal,
            CommunityArtifactBatchFormV1::Observation(input),
            &keys,
        )
    }

    /// The extractor's input: the publication's facts, the domain's head of
    /// T and the CRI1's expected head.
    fn batch_input<'a>(
        &self,
        staged: &CommunityStagedReserveV1,
        (observation, request): (&'a CommunityObservationPublicationV1, Hash),
        (records, head): (&'a [CommunityArtifactRecordInputV1<'a>], Hash),
    ) -> CommunityObservationBatchInputV1<'a> {
        CommunityObservationBatchInputV1 {
            store_incarnation: self.store_incarnation,
            timeline: staged.key.0,
            generation: staged.record.reserved.reservation.pass_key.generation(),
            operation_id: observation.operation_id,
            owner_binding_digest: observation.owner_binding_digest,
            scope_cover_digest: observation.evidence.scope_binding_digest,
            provenance_digest: observation.evidence.provenance_digest,
            authority_request_digest: request,
            records,
            retained_sources: &observation.retained_sources,
            current_head: head,
            expected_head: staged.request.expected_head_digest,
        }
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
pub(super) fn check_counted(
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

/// What the sealed CSB1, CPV1 and CAU1 each bind of one materialization.
#[derive(PartialEq)]
pub(super) struct BindingV1 {
    pub(super) store_incarnation: [u8; 16],
    pub(super) timeline: TimelineId,
    pub(super) generation: [u8; 16],
    pub(super) operation: CommunityArtifactOperationV1,
    pub(super) input_identity: Hash,
    pub(super) not_after_micros: u64,
}

/// The CSB1's binding.
const fn scope_binding_of(input: &CommunityScopeBindingInputV1<'_>) -> BindingV1 {
    BindingV1 {
        store_incarnation: input.store_incarnation,
        timeline: input.timeline,
        generation: input.generation,
        operation: input.operation,
        input_identity: input.input_identity,
        not_after_micros: input.evidence_not_after_micros,
    }
}

/// The CPV1's binding.
const fn provenance_binding_of(input: &CommunityOriginalProvenanceInputV1<'_>) -> BindingV1 {
    BindingV1 {
        store_incarnation: input.store_incarnation,
        timeline: input.timeline,
        generation: input.generation,
        operation: input.operation,
        input_identity: input.input_identity,
        not_after_micros: input.evidence_not_after_micros,
    }
}

/// The CAU1's binding.
const fn authority_binding_of(input: &CommunityAuthorityEvidenceInputV1) -> BindingV1 {
    BindingV1 {
        store_incarnation: input.store_incarnation,
        timeline: input.timeline,
        generation: input.generation,
        operation: input.operation,
        input_identity: input.input_identity,
        not_after_micros: input.evidence_not_after_micros,
    }
}

/// Whether the CSB1 carries the profile's source catalogue, the CPV1 its execution
/// profile and the pass quote, and the coverage rows and typed refs are the batch's
/// ([`covers_batch`]).
fn names_pass(
    sealed: &SealedV1<'_>,
    (profile, cbq1): (&CommunityDurableProfileV1<'_>, Hash),
    expected: &[(Hash, Hash)],
) -> bool {
    let (scope, provenance) = (sealed.scope.as_input(), sealed.provenance.as_input());
    let installed = profile.as_input();
    scope.policy_revision == installed.source_catalogue_digest
        && provenance.rule_bundle_digest == installed.execution_profile_digest
        && provenance.budget_identity == cbq1
        && covers_batch(sealed, expected)
}

/// Whether the CSB1's coverage rows and the CPV1's typed input refs are those of the
/// batch's CES1s, each with its source scope, or of the one `SourceGenesis` of an empty
/// cut with the empty scope.
fn covers_batch(sealed: &SealedV1<'_>, expected: &[(Hash, Hash)]) -> bool {
    let rows_wanted: BTreeSet<(Hash, Hash)> = expected.iter().copied().collect();
    let digests_wanted: BTreeSet<Hash> = expected.iter().map(|row| row.0).collect();
    sealed
        .typed_refs()
        .zip(sealed.coverage_rows())
        .is_some_and(|(refs, rows)| {
            let digests: BTreeSet<Hash> = refs
                .iter()
                .copied()
                .map(CommunityTypedInputRefV1::digest)
                .collect();
            rows.iter().copied().collect::<BTreeSet<_>>() == rows_wanted
                && rows.len() == expected.len()
                && digests == digests_wanted
                && refs.len() == expected.len()
        })
}

/// The `(typed ref digest, source scope)` of every CES1 of the batch, new and
/// retained, one for each entry: the typed refs the CSB1 covers and the CPV1 lists.
fn batch_sources(
    observation: &CommunityObservationPublicationV1,
    owner: Hash,
) -> Vec<(Hash, Hash)> {
    let held = observation.retained_sources.iter().map(|retained| {
        let edge = &retained.edge;
        let reference = (retained.digest, edge.registration_address);
        source_row(owner, reference, retained.source_scope_binding_digest)
    });
    let fresh = ces_records(observation).map(|input| {
        let address = (
            input.logical_record_digest,
            input.materialization.registration_address,
        );
        source_row(owner, address, input.scope_binding_digest)
    });
    fresh.chain(held).collect()
}

/// The decoded CMI1 fields of every staged record.
fn staged_inputs(
    observation: &CommunityObservationPublicationV1,
) -> impl Iterator<Item = CommunityMaterializationInputV1> + '_ {
    observation.staged.records().iter().filter_map(|record| {
        CommunityMaterializationV1::from_canonical_cbor(record.materialization())
            .ok()
            .map(|cmi| *cmi.as_input())
    })
}

/// The CMI1 fields of every CES1 the batch's records mint.
fn ces_records(
    observation: &CommunityObservationPublicationV1,
) -> impl Iterator<Item = CommunityMaterializationInputV1> + '_ {
    staged_inputs(observation).filter(|input| input.record_magic == *b"CES1")
}

/// The `input_identity` of the batch: the logical digest of its one CPE1, none for a batch
/// without exactly one.
pub(super) fn proof_identity(observation: &CommunityObservationPublicationV1) -> Option<Hash> {
    let mut proofs = staged_inputs(observation)
        .filter(|input| input.record_magic == *b"CPE1")
        .map(|input| input.logical_record_digest);
    let (first, second) = (proofs.next(), proofs.next());
    first.filter(|_| second.is_none())
}

/// The source scopes of the CES1s the batch mints.
fn fresh_scopes(observation: &CommunityObservationPublicationV1) -> BTreeSet<Hash> {
    ces_records(observation)
        .map(|input| input.scope_binding_digest)
        .collect()
}

/// The source scopes of every CES1 of the batch, new and retained.
fn batch_scopes(observation: &CommunityObservationPublicationV1) -> BTreeSet<Hash> {
    let held = observation
        .retained_sources
        .iter()
        .map(|retained| retained.source_scope_binding_digest);
    fresh_scopes(observation).into_iter().chain(held).collect()
}

/// The typed ref digest of a CES1, from its own digest and registration address, and its
/// source scope.
fn source_row(
    owner: Hash,
    (source_digest, registration_address): (Hash, Hash),
    scope: Hash,
) -> (Hash, Hash) {
    let reference = CommunityTypedInputRefV1::Artifact {
        owner_reference: owner,
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: source_digest,
        registration_address,
        source_scope_binding_digest: scope,
    };
    (reference.digest(), scope)
}

/// `InvalidBinding` unless `holds`.
const fn ensure(holds: bool) -> Result<(), Error> {
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The CSB1, the CPV1 and the CAU1 all bind `expected`, the CPV1 names the
/// CSB1 beside it by digest, and every staged CMI1 binds the batch
/// ([`names_batch`]).
///
/// # Errors
/// Returns `InvalidBinding` for any difference.
fn check_sealed_bindings(
    observation: &CommunityObservationPublicationV1,
    (expected, reference): (&BindingV1, CommunityNativeNodeReferenceV1),
    sealed: &SealedV1<'_>,
) -> Result<(), Error> {
    let provenance = sealed.provenance.as_input();
    let bound = [
        scope_binding_of(sealed.scope.as_input()),
        provenance_binding_of(provenance),
        authority_binding_of(sealed.authority.as_input()),
    ];
    let names_scope = provenance.scope_binding_digest == observation.evidence.scope_binding_digest;
    ensure(names_scope && bound.iter().all(|binding| binding == expected))?;
    ensure(names_batch(observation, expected, reference))
}

/// Whether every staged CMI1 binds the batch: the store incarnation, Timeline,
/// generation and horizon of `expected`, and the producer its record has (the COV1 the
/// Observation CPN1 `reference`, every other record the `Control` request `H(CPE1)`).
/// A CMI1 that does not decode does not bind it.
fn names_batch(
    observation: &CommunityObservationPublicationV1,
    expected: &BindingV1,
    reference: CommunityNativeNodeReferenceV1,
) -> bool {
    let binding = staged_inputs(observation)
        .filter(|input| names_record(input, expected, reference))
        .count();
    binding == observation.staged.records().len()
}

/// Whether one CMI1 binds the batch ([`names_batch`]).
pub(super) fn names_record(
    input: &CommunityMaterializationInputV1,
    expected: &BindingV1,
    reference: CommunityNativeNodeReferenceV1,
) -> bool {
    let producer = if input.record_magic == *b"COV1" {
        CommunityProducerBindingV1::Native(reference)
    } else {
        CommunityProducerBindingV1::Control(expected.input_identity)
    };
    (
        input.store_incarnation,
        input.timeline,
        input.generation,
        input.evidence_not_after_micros,
        input.producer,
    ) == (
        expected.store_incarnation,
        expected.timeline,
        expected.generation,
        expected.not_after_micros,
        producer,
    )
}

/// The prepared materialization: its batch, cohort keys, COA1s and the
/// metadata plaintexts: the CSB1, CPV1 and CAU1, each CMI1, then each cohort
/// key's CCI1.
fn prepared(
    batch: CommunityArtifactBatchV1,
    observation: CommunityObservationPublicationV1,
) -> PreparedObservationV1 {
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
    PreparedObservationV1 {
        batch,
        cohorts,
        admissions,
        records: plaintexts,
    }
}

/// The sealed CSB1, CPV1 and CAU1 are the records whose digests the batch
/// and the Observation CPN1 name, and every COA1 admits under that CAU1.
///
/// # Errors
/// Returns `InvalidBinding` for bytes that hash to another digest than the
/// one beside them or a COA1 of another CAU1.
pub(super) fn check_evidence(
    observation: &CommunityObservationPublicationV1,
    sealed: &SealedV1<'_>,
) -> Result<(), Error> {
    let (evidence, authority) = (&observation.evidence, &observation.authority);
    let claimed = [
        evidence.scope_binding_digest,
        evidence.provenance_digest,
        authority.evidence_digest,
    ];
    let admitted: BTreeSet<Hash> = observation
        .staged
        .records()
        .iter()
        .map(|record| record.admission().as_input().authority_evidence_digest)
        .collect();
    if sealed.digests() == claimed && admitted == BTreeSet::from([authority.evidence_digest]) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The CSB1, CPV1 and CAU1 the publication seals, decoded once.
pub(super) struct SealedV1<'a> {
    scope: CommunityScopeBindingV1<'a>,
    provenance: CommunityOriginalProvenanceV1<'a>,
    authority: CommunityAuthorityEvidenceV1,
}

impl<'a> SealedV1<'a> {
    /// Decode the sealed bytes, the CSB1 first.
    ///
    /// # Errors
    /// Returns the codec's refusal for bytes that are not the record.
    pub(super) fn decode(
        observation: &'a CommunityObservationPublicationV1,
    ) -> Result<Self, Error> {
        let evidence = &observation.evidence;
        Ok(Self {
            scope: CommunityScopeBindingV1::from_canonical_cbor(&evidence.scope_binding)?,
            provenance: CommunityOriginalProvenanceV1::from_canonical_cbor(&evidence.provenance)?,
            authority: CommunityAuthorityEvidenceV1::from_canonical_cbor(
                &observation.authority.evidence,
            )?,
        })
    }

    /// The CPV1's typed input refs.
    fn typed_refs(&self) -> Option<Vec<CommunityTypedInputRefV1<'_>>> {
        let refs: Result<Vec<_>, Error> =
            self.provenance.as_input().source_root_refs.iter().collect();
        refs.ok()
    }

    /// The CSB1's coverage rows as `(typed ref digest, scope set digest)`.
    fn coverage_rows(&self) -> Option<Vec<(Hash, Hash)>> {
        let rows: Result<Vec<_>, Error> = self
            .scope
            .as_input()
            .coverage_rows
            .iter()
            .map(|row| row.map(|row| (row.typed_input_ref_digest, row.scope_set_digest)))
            .collect();
        rows.ok()
    }

    /// The `[source Timeline, one-row scope set digest]` of each of the CSB1's scope members.
    fn member_scopes(&self) -> Option<BTreeSet<(TimelineId, Hash)>> {
        let members: Result<BTreeSet<(TimelineId, Hash)>, Error> = self
            .scope
            .as_input()
            .scope_members
            .iter()
            .map(|member| {
                member.and_then(|member| {
                    scope_digest(&[member]).map(|digest| (member.source_timeline, digest))
                })
            })
            .collect();
        members.ok()
    }

    /// The `ScopeSet` digest of the CSB1's scope members: the union key's scope set.
    fn union_scope(&self) -> Result<Hash, Error> {
        self.scope
            .as_input()
            .scope_members
            .to_canonical_cbor()
            .map(|rows| scope_set_digest(&rows))
    }

    /// The digests of the CSB1, CPV1 and CAU1.
    fn digests(&self) -> [Hash; 3] {
        [
            self.scope.digest(),
            self.provenance.digest(),
            self.authority.digest(),
        ]
    }
}

/// Every cohort key is scoped to the Reserve's materialization, has its role's exact
/// record kinds and is bound to the decision and scope that authorize its records: the
/// union key to the CPE1's authority request digest `union_request`, the materialization's
/// scope set and its CSB1 cover; a CES1 cohort key to the `read` request digest and
/// source scope of one owning Timeline and to that scope as its cover. The
/// materialization has one union key and one CES1 key for each source scope of a CES1 it
/// mints, and its source scopes are the CSB1's members and those of its CES1s.
///
/// # Errors
/// Returns `InvalidBinding` for a key bound to neither role, a role held twice or
/// missing, and source scopes that are not the batch's.
fn check_cohort_keys(
    observation: &CommunityObservationPublicationV1,
    (union_request, sealed, expected): (Hash, &SealedV1<'_>, &BindingV1),
) -> Result<(), Error> {
    sealed.union_scope().and_then(|union_scope| {
        let bindings = KeyBindingsV1 {
            union_request,
            union_scope,
            union_cover: observation.evidence.scope_binding_digest,
            expected,
            authority_rows: &observation.authority_rows,
            source_scopes: &observation.source_scopes,
        };
        let bound = observation
            .keys
            .iter()
            .all(|key| key_is_bound(&bindings, key.key_intent().as_input(), key.cohort()));
        ensure(bound && has_one_key_per_role(observation) && names_scopes(sealed, observation))
    })
}

/// Whether the publication's source scopes are the CSB1's scope members, one
/// `[source Timeline, one-row scope set digest]` for each and a Timeline once, and their
/// distinct scopes are those of the batch's CES1s (none for a cut without any).
fn names_scopes(sealed: &SealedV1<'_>, observation: &CommunityObservationPublicationV1) -> bool {
    sealed.member_scopes().is_some_and(|expected| {
        let given: BTreeSet<(TimelineId, Hash)> =
            observation.source_scopes.iter().copied().collect();
        let timelines: BTreeSet<TimelineId> = given.iter().map(|row| row.0).collect();
        let scopes: BTreeSet<Hash> = given.iter().map(|row| row.1).collect();
        given == expected
            && given.len() == observation.source_scopes.len()
            && timelines.len() == given.len()
            && scopes == batch_scopes(observation)
    })
}

/// Whether there is exactly one union key and one CES1 key for each source scope of a
/// CES1 the batch mints, no two for one scope and none for a scope whose CES1s are all
/// retained.
fn has_one_key_per_role(observation: &CommunityObservationPublicationV1) -> bool {
    let intents = || {
        observation
            .keys
            .iter()
            .map(|key| key.key_intent().as_input())
    };
    let unions = intents()
        .filter(|intent| intent.allowed_record_kinds == union_kinds())
        .count();
    let scopes: Vec<Hash> = intents()
        .filter(|intent| intent.allowed_record_kinds == source_kinds())
        .map(|intent| intent.scope_set_digest)
        .collect();
    let distinct: BTreeSet<Hash> = scopes.iter().copied().collect();
    unions == 1 && distinct.len() == scopes.len() && distinct == fresh_scopes(observation)
}

/// The kinds the union cohort key allows: the COV1, the provenance records and nodes
/// and the input bundles, with the classification proof every key needs.
const fn union_kinds() -> CommunityRecordKindsV1 {
    source_kinds()
        .with(CommunityArtifactKindV1::PreparedInvocation)
        .with(CommunityArtifactKindV1::BoundedRecordBundle)
}

/// The kinds a CES1 cohort key allows: the CES1s, with the classification proof.
const fn source_kinds() -> CommunityRecordKindsV1 {
    CommunityRecordKindsV1::empty()
        .with(CommunityArtifactKindV1::ExecutionProvenance)
        .with(CommunityArtifactKindV1::ClassificationProof)
}

/// What the cohort keys are bound to: the CPE1's authority digest, the scope set and
/// CSB1 cover of the union key, each owning Timeline's `read` request digest and
/// source scope, and the coordinates, operation and horizon of the materialization.
pub(super) struct KeyBindingsV1<'a> {
    pub(super) union_request: Hash,
    pub(super) union_scope: Hash,
    pub(super) union_cover: Hash,
    pub(super) expected: &'a BindingV1,
    pub(super) authority_rows: &'a [(TimelineId, Hash)],
    pub(super) source_scopes: &'a [(TimelineId, Hash)],
}

/// Whether a key with `intent` and the scope `cover` is bound: scoped to the
/// materialization and bound for its role, which its exact record kinds name.
pub(super) fn key_is_bound(
    bound: &KeyBindingsV1<'_>,
    intent: &CommunityKeyIntentInputV1,
    cover: &CommunityProtectionCohortV1,
) -> bool {
    is_scoped_to(bound.expected, intent) && is_bound_for_role(bound, intent, cover)
}

/// Whether the key's parent operation, Timeline, generation, horizon, purpose and
/// member slots are those of the materialization's keys: `Control(M_id)` under the
/// Reserve's Timeline and generation, at its horizon, for no roster member.
fn is_scoped_to(expected: &BindingV1, intent: &CommunityKeyIntentInputV1) -> bool {
    (
        intent.parent_operation,
        intent.timeline,
        intent.generation,
        intent.evidence_not_after_micros,
        intent.purpose,
        intent.member_slots,
    ) == (
        expected.operation,
        expected.timeline,
        expected.generation,
        expected.not_after_micros,
        CommunityArtifactPurposeV1::ExecutionState,
        CommunityMemberSlotsV1::empty(),
    )
}

/// Whether a key is bound for its role: the union key carries the union digest, scope
/// set and CSB1 cover; a CES1 key carries the request and scope of the same owning
/// Timeline, and that scope as its cover. Any other kind set is bound to nothing.
fn is_bound_for_role(
    bound: &KeyBindingsV1<'_>,
    intent: &CommunityKeyIntentInputV1,
    cover: &CommunityProtectionCohortV1,
) -> bool {
    let kinds = intent.allowed_record_kinds;
    if kinds == union_kinds() {
        return (
            intent.authority_request_digest,
            intent.scope_set_digest,
            cover.scope_cover_digest,
        ) == (bound.union_request, bound.union_scope, bound.union_cover);
    }
    kinds == source_kinds()
        && cover.scope_cover_digest == intent.scope_set_digest
        && bound.authority_rows.iter().any(|(timeline, request)| {
            *request == intent.authority_request_digest
                && bound
                    .source_scopes
                    .contains(&(*timeline, intent.scope_set_digest))
        })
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
