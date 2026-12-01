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
//!   cohort keys open and the COA1s. Only an Abort closes the cohort keys
//!   (R16); no Commit closes any key of the pass yet, the metadata key
//!   included, which is the Commit path's (D3 and A5).

use pos_core::community_lifecycle::{
    community_catalogue_owner_v1, community_event_source_authority_digest_v1,
    CommunityArtifactAdmissionV1, CommunityArtifactKindV1, CommunityArtifactOperationV1,
    CommunityAuthorityEvidenceInputV1, CommunityAuthorityEvidenceV1, CommunityKeyIntentInputV1,
    CommunityLifecycleErrorV1 as Error, CommunityMaterializationInputV1,
    CommunityMaterializationV1, CommunityMetadataSchemaV1, CommunityNativeNodeReferenceV1,
    CommunityOriginalProvenanceInputV1, CommunityOriginalProvenanceV1, CommunityProducerBindingV1,
    CommunityScopeBindingInputV1, CommunityScopeBindingV1,
};
use pos_core::{
    ArtifactRegistrationPersistencePortV1, AuthorityTrustRootSealV1, Hash, OwnerIdV1, TimelineId,
};
use zeroize::Zeroizing;

use super::super::extractor::{
    prepare_community_artifact_batch_v1, CommunityArtifactBatchFormV1, CommunityArtifactBatchV1,
    CommunityArtifactRecordInputV1, CommunityObservationBatchInputV1, CommunityRetainedSourceV1,
};
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::observation::{
    holds_reads, CommunityObservationAuthorityV1, CommunityObservationEvidenceV1,
    CommunityStagedObservationV1,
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
/// of the CAU1 and of every COA1 (`EvidenceUnavailable` when it moved). The
/// horizon is that of the new records alone: a CES1 an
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
///
/// The sealed CSB1, CPV1 and CAU1 must hash to the digests beside them, the
/// Observation CPN1 and the records carry the CPV1's, and every COA1 admits
/// under the CAU1. Every cohort key is bound to the decision that authorizes
/// its records (erratum items 7 and 12): the union key's authority is the
/// CPE1's `authority_request_digest`, derived from `authority_rows`, and a
/// CES1 cohort key's is the `read` request digest of one owning Timeline whose
/// `source_scopes` row is the key's scope. Every retained CES1 must already
/// be catalogued under this `(T, G)` owner, with the class and digest of its
/// edge: R9.2 reuses only a CES1 committed in this domain. A key that no
/// record names is refused by the extractor.
///
/// Field audit of every record the publication seals or commits (`c` is
/// compared in this module, `x` by the extractor's batch check, `d` is D3's
/// because the domain cannot recompute it from its state, the token, the
/// publication or the retained edges):
///
/// - CSB1: incarnation, Timeline, generation, operation, `input_identity`
///   and horizon `c` (`check_sealed_bindings`); `coverage_rows`,
///   `scope_members` and `policy_revision` `d`.
/// - CPV1: the same six and `scope_binding_digest` `c`; `source_root_refs`,
///   `rule_bundle_digest` and `budget_identity` `d`.
/// - CAU1: the same six `c`, the inventory generation `c`
///   (`check_generation`), `object_bindings` `c` and a decision row for the
///   request digest of every authority row `c` (`follows_batch`);
///   `current_premise_digest`, `recipient_identity_digest`, `clock_bound`
///   and the other decision-row fields `d`.
/// - COA1: the object, ARD1 and scope cover come from the protected record
///   the batch holds `x`; its horizon `c` (`check_counted`), its inventory
///   generation `c` (`check_generation`) and its authority digest `c`
///   (`check_evidence`); its owner binding is the COW1's `x`.
/// - CMI1: store incarnation, Timeline, generation, horizon and producer `c`
///   (`names_batch`; the horizon is also implied by `check_counted` and the
///   incarnation by the extractor's CPN1 `node_binding`); the CPE1's logical
///   digest is enforced through its `Control(H(CPE1))` producer, which
///   staging sets from the same value; the other families' logical digests,
///   lengths, magic, class, ARD1 references and attestation address come
///   from the same protected record, COA1 and own bytes (private fields,
///   built by `stage`), and its scope cover is its COW1's `x`.
/// - COW1 and ARD1 (the batch): owner binding, scope cover, provenance,
///   coordinates, `M_id` and keys `x`; the new record count and horizon `c`
///   (`check_counted`); the cohort keys `c` (`check_cohort_keys`).
/// - CCI1 of the cohort keys: built by the domain from the keys.
/// - A retained CES1: the edge's class and artifact digest `c`
///   (`check_held`); its `digest` (`H(CES1)`), `owner_reference` and
///   `source_scope_binding_digest` `d`, as the retained horizon is (ADR-129
///   I76): the catalogue row binds neither.
///
/// No CNT1 or counter row is sealed here.
pub struct CommunityObservationPublicationV1 {
    /// The Observation CPN1 the Reserve's minted observation names.
    pub reference: CommunityNativeNodeReferenceV1,
    /// `M_id`, the parent operation of every cohort key.
    pub operation_id: [u8; 16],
    /// The COB1 commitment every record binds.
    pub owner_binding_digest: Hash,
    /// The CPE1's R9.5 `read` rows, one `[U, request_digest]` per owning
    /// Timeline, sorted by U. The CPE1's `authority_request_digest` is
    /// derived from them, so the extractor binds them to the CPE1, and each
    /// cohort key's authority is checked against them (erratum item 7).
    pub authority_rows: Vec<(TimelineId, Hash)>,
    /// Each owning Timeline's one-row scope set digest, the CES1
    /// `source_scope_binding_digest` its cohort key carries as its
    /// `scope_set_digest` (erratum item 12). Empty for an empty cut.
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
    /// publication: a different Observation CPN1, a count or horizon other
    /// than the token's, a sealed CSB1, CPV1 or CAU1 that hashes to another
    /// digest than the one beside it or that the COA1s do not name, a CAU1
    /// that is not the batch's (its coordinates, operation, objects, horizon,
    /// decision rows or `input_identity`), a cohort key bound to no decision,
    /// and a retained CES1 whose catalogue row is of another class or digest.
    /// `EvidenceUnavailable` for a CAU1 or a COA1 of another inventory
    /// generation (checked first, so a generation that moved is never a
    /// misbinding), a retained CES1 nobody catalogued and a Timeline without
    /// pass state. `StaleFrontier` (the extractor's) for a head that is not
    /// the CRI1's expected head, and the extractor's other refusals. The
    /// codec's refusal for a sealed CSB1, CPV1 or CAU1 that is not a record.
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
        let request = self.check_publication((staged, minted), &observation)?;
        let batch = self.observation_batch(seal, staged, (&observation, request))?;
        Ok(prepared(batch, observation))
    }

    /// Every check the domain makes on the publication itself, before the
    /// extractor reads its records, in this order: the sealed CSB1, CPV1
    /// and CAU1 decoded (the codec's refusal for bytes that are not the
    /// record), the counts and sealed evidence, the CAU1's generation and the
    /// sealed records' bindings, then the catalogued retained CES1s. The
    /// CPE1's `authority_request_digest` it derives is the extractor's.
    pub(super) fn check_publication(
        &self,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        observation: &CommunityObservationPublicationV1,
    ) -> Result<Hash, Error> {
        let sealed = SealedV1::decode(observation)?;
        let request = check_facts(minted, observation, &sealed)?;
        self.check_authority((staged, minted), observation, &sealed)?;
        self.check_catalogued(staged, observation)?;
        Ok(request)
    }

    /// The sealed CSB1, CPV1 and CAU1 are the ones the batch calls for. Each
    /// carries the domain's store incarnation, the Reserve's Timeline and
    /// generation, the `Control` operation `M_id`, the pass horizon and one
    /// `input_identity`, which every non-COV1 CMI1 names as its `Control`
    /// producer (the CPE1's CMI1 among them, whose producer staging sets from
    /// its own logical digest); every CMI1 binds the same coordinates and
    /// horizon. The CAU1 also carries the COW1 and ARD1 of the new records
    /// and a decision row for each authority row's request digest.
    ///
    /// The CAU1's `current_premise_digest`, `recipient_identity_digest`,
    /// `clock_bound` and the rest of its decision rows are not recomputable
    /// here, so they are D3's. So are the CSB1's `coverage_rows`,
    /// `scope_members` and `policy_revision` and the CPV1's
    /// `source_root_refs`, `rule_bundle_digest` and `budget_identity`: they
    /// derive from the typed refs of the new CES1s, the installed profile
    /// and the budget forecast, and the publication carries none of them
    /// (only the CES1 CMI1s and the retained edges).
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CAU1 or COA1 of another inventory
    /// generation (checked first) and `InvalidBinding` for any other value.
    fn check_authority(
        &self,
        (staged, minted): (&CommunityStagedReserveV1, &CommunityMintedObservationV1),
        observation: &CommunityObservationPublicationV1,
        sealed: &SealedV1<'_>,
    ) -> Result<(), Error> {
        let found = sealed.authority.as_input();
        self.check_generation(found, observation)?;
        let identity = found.input_identity;
        let expected = self.expected_binding((staged, minted), observation.operation_id, identity);
        check_sealed_bindings(observation, (&expected, minted.reference), sealed)?;
        ensure(Self::follows_batch(found, observation))
    }

    /// What the batch binds in every sealed record of the materialization.
    const fn expected_binding(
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

    /// The CAU1 `found` and every COA1 are at the domain's inventory
    /// generation the Reserve read (erratum item 5): a generation that moved
    /// is stale evidence, not a misbinding.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CAU1 or a COA1 of another
    /// generation.
    fn check_generation(
        &self,
        found: &CommunityAuthorityEvidenceInputV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<(), Error> {
        let current = found.inventory_generation == self.inventory_generation
            && observation.staged.records().iter().all(|record| {
                record.admission().as_input().admission_inventory_generation
                    == self.inventory_generation
            });
        if current {
            Ok(())
        } else {
            Err(Error::EvidenceUnavailable)
        }
    }

    /// Every CES1 the closure already holds is catalogued under this
    /// `(T, G)` owner with the class and digest its edge names: R9.2 reuses
    /// only a CES1 already committed in this domain.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a CES1 nobody catalogued, as for
    /// any evidence that is gone, and `InvalidBinding` for a row of another
    /// class or digest.
    fn check_catalogued(
        &self,
        staged: &CommunityStagedReserveV1,
        observation: &CommunityObservationPublicationV1,
    ) -> Result<(), Error> {
        let generation = staged.record.reserved.reservation.pass_key.generation();
        let owner = community_catalogue_owner_v1(staged.key.0, generation)?;
        observation
            .retained_sources
            .iter()
            .try_for_each(|retained| self.check_held(&owner, retained))
    }

    /// One retained CES1's catalogue row is the edge's.
    pub(super) fn check_held(
        &self,
        owner: &OwnerIdV1,
        retained: &CommunityRetainedSourceV1,
    ) -> Result<(), Error> {
        let edge = retained.edge;
        let row = ArtifactRegistrationPersistencePortV1::read_artifact_registration(
            &self.store,
            owner,
            edge.registration_address,
        )
        .ok()
        .flatten()
        .ok_or(Error::EvidenceUnavailable)?;
        if (row.artifact_class(), row.artifact_digest())
            == (edge.artifact_class, edge.artifact_digest)
        {
            Ok(())
        } else {
            Err(Error::InvalidBinding)
        }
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

/// What the sealed CSB1, CPV1 and CAU1 each bind of one materialization.
#[derive(PartialEq)]
struct BindingV1 {
    store_incarnation: [u8; 16],
    timeline: TimelineId,
    generation: [u8; 16],
    operation: CommunityArtifactOperationV1,
    input_identity: Hash,
    not_after_micros: u64,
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

/// Whether every staged CMI1 binds the batch: the store incarnation,
/// Timeline, generation and horizon of `expected`, the producer its record
/// has (the COV1 the Observation CPN1 `reference`, every other record the
/// `Control` request `H(CPE1)`; the CPE1's own producer is set by staging
/// from its logical digest, so that digest is enforced through it). A CMI1
/// that does not decode does not bind it, though the staging step built
/// every one of them.
///
/// A CMI1's other fields come from the protected record, its COA1 or the
/// bytes the staging step hashed (`protect_records` refuses a digest that is
/// not its record's own), and the record's fields are private, so the
/// CMI1s here come from that step. The extractor refuses a batch without
/// exactly one CPE1.
fn names_batch(
    observation: &CommunityObservationPublicationV1,
    expected: &BindingV1,
    reference: CommunityNativeNodeReferenceV1,
) -> bool {
    observation.staged.records().iter().all(|record| {
        CommunityMaterializationV1::from_canonical_cbor(record.materialization())
            .is_ok_and(|cmi| names_record(cmi.as_input(), expected, reference))
    })
}

/// Whether one CMI1 binds the batch ([`names_batch`]).
fn names_record(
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

/// The facts of the publication the domain recomputes without its state: the
/// counts, the sealed evidence and the cohort keys. Gives the CPE1's
/// `authority_request_digest` the `authority_rows` derive.
fn check_facts(
    minted: &CommunityMintedObservationV1,
    observation: &CommunityObservationPublicationV1,
    sealed: &SealedV1<'_>,
) -> Result<Hash, Error> {
    check_counted(minted, observation)?;
    check_evidence(observation, sealed)?;
    let request = community_event_source_authority_digest_v1(&observation.authority_rows)?;
    check_cohort_keys(observation, request).map(|()| request)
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
fn check_evidence(
    observation: &CommunityObservationPublicationV1,
    sealed: &SealedV1<'_>,
) -> Result<(), Error> {
    let (evidence, authority) = (&observation.evidence, &observation.authority);
    let claimed = [
        evidence.scope_binding_digest,
        evidence.provenance_digest,
        authority.evidence_digest,
    ];
    let admitted = observation.staged.records().iter().all(|record| {
        record.admission().as_input().authority_evidence_digest == authority.evidence_digest
    });
    if sealed.digests() == claimed && admitted {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The CSB1, CPV1 and CAU1 the publication seals, decoded once.
struct SealedV1<'a> {
    scope: CommunityScopeBindingV1<'a>,
    provenance: CommunityOriginalProvenanceV1<'a>,
    authority: CommunityAuthorityEvidenceV1,
}

impl<'a> SealedV1<'a> {
    /// Decode the sealed bytes, the CSB1 first.
    ///
    /// # Errors
    /// Returns the codec's refusal for bytes that are not the record.
    fn decode(observation: &'a CommunityObservationPublicationV1) -> Result<Self, Error> {
        let evidence = &observation.evidence;
        Ok(Self {
            scope: CommunityScopeBindingV1::from_canonical_cbor(&evidence.scope_binding)?,
            provenance: CommunityOriginalProvenanceV1::from_canonical_cbor(&evidence.provenance)?,
            authority: CommunityAuthorityEvidenceV1::from_canonical_cbor(
                &observation.authority.evidence,
            )?,
        })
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

/// Every cohort key is bound to the decision that authorizes its records
/// (erratum items 7 and 12): the union key to the CPE1's authority request
/// digest `union_request`, a CES1 cohort key to the R9.5 `read` request
/// digest and the source scope of one owning Timeline.
///
/// # Errors
/// Returns `InvalidBinding` for a key bound to neither.
fn check_cohort_keys(
    observation: &CommunityObservationPublicationV1,
    union_request: Hash,
) -> Result<(), Error> {
    let bindings = KeyBindingsV1 {
        union_request,
        authority_rows: &observation.authority_rows,
        source_scopes: &observation.source_scopes,
    };
    let bound = observation
        .keys
        .iter()
        .all(|key| key_is_bound(&bindings, key.key_intent().as_input()));
    if bound {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// What the cohort keys are bound to: the CPE1's authority digest and each
/// owning Timeline's `read` request digest and source scope.
pub(super) struct KeyBindingsV1<'a> {
    pub(super) union_request: Hash,
    pub(super) authority_rows: &'a [(TimelineId, Hash)],
    pub(super) source_scopes: &'a [(TimelineId, Hash)],
}

/// Whether `intent` is bound for its role: a key allowing a
/// `PreparedInvocation` is the union key and carries the union digest, any
/// other is a CES1 key and carries the request and scope of the same owning
/// Timeline.
pub(super) fn key_is_bound(bound: &KeyBindingsV1<'_>, intent: &CommunityKeyIntentInputV1) -> bool {
    if intent
        .allowed_record_kinds
        .contains(CommunityArtifactKindV1::PreparedInvocation)
    {
        return intent.authority_request_digest == bound.union_request;
    }
    bound.authority_rows.iter().any(|(timeline, request)| {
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
