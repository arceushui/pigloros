//! A Reserve that mints a materialization publishes it with its keys and
//! metadata in one commit (#560 D1c-2b; ADR-129 R9.7 step 6, erratum items
//! 6-9), over a real initialized domain and an empty cut of T's history.

use std::time::Duration;

use pos_core::community_lifecycle::{
    community_event_source_authority_digest_v1, ArtifactRefV1, CommunityArtifactKindV1,
    CommunityArtifactOperationV1, CommunityArtifactPurposeV1, CommunityClockBoundV1,
    CommunityDecisionRowV1, CommunityDurableBackendV1, CommunityDurableProfileInputV1,
    CommunityDurableProfileV1, CommunityLifecycleErrorV1 as Error, CommunityMemberSlotsV1,
    CommunityObjectBindingV1, CommunityPassGraphTermsV1, CommunityProfileMemberV1,
    CommunityProfileRetentionV1, CommunityRecordKindsV1, CommunityReducerBindingV1,
    CommunitySharedCountsV1, CommunitySourceCatalogueV1, CommunitySourceSchemaRuleV1,
};
use pos_core::store::EventStore;
use pos_core::{Hash, TimelineId};
use zeroize::Zeroizing;

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_writer::{
    CommunityMintedObservationV1, CommunityObservationCutV1, CommunityReserveInputV1,
    CommunityStagedReserveV1,
};
use super::{
    hash, publication, snapshot, target, Case, Fallible, Roster, TestResult, FAILURE, HORIZON,
    OPERATION, SEAL, SECOND,
};
use crate::community::{
    prepare_community_observation_v1, CommunityArtifactProtectorV1,
    CommunityObservationAuthorityInputV1, CommunityObservationBindingsV1,
    CommunityObservationConsumerV1, CommunityObservationEvidenceInputV1,
    CommunityObservationEvidenceV1, CommunityObservationInstallationV1,
    CommunityObservationMaterializationInputV1, CommunityObservationMaterializationV1,
    CommunityObservationPassV1, CommunityObservationPublicationV1, CommunityObservationRecordsV1,
    CommunityObservationSourcesV1, CommunityObservationStageInputV1,
    CommunityObservationUnionKeyV1, CommunityProtectionCohortV1,
};
use crate::community_initialization_fixture::GENERATION;
use pos_core::ArtifactRegistrationPersistencePortV1;

/// The installed observation encoder's schema ID.
const ENCODER: u32 = 0x4f42_0001;
/// The COB1 every record of the materialization binds.
const COB: Hash = hash(0x77);
/// The one source rule of the catalogue.
const RULES: [CommunitySourceSchemaRuleV1<'static>; 1] = [CommunitySourceSchemaRuleV1 {
    event_type: "world.action",
    schema_version: 1,
    extractor_rule: "pos.community.native-event",
    extractor_rule_version: 1,
}];

/// The CDP1 of `rows` over the Case's catalogues, with the source catalogue
/// `catalogue` the observation preparer checks.
fn observed_profile<'a>(
    case: &Case<'_>,
    rows: &'a [CommunityProfileMemberV1<'a>],
    catalogue: Hash,
) -> Fallible<CommunityDurableProfileV1<'a>> {
    Ok(CommunityDurableProfileV1::new(
        CommunityDurableProfileInputV1 {
            backend: CommunityDurableBackendV1::RetainedMemory,
            execution_profile_digest: hash(1),
            roster: rows,
            source_catalogue_digest: catalogue,
            authority_catalogue_digest: case.domain.world.catalogue,
            retention: CommunityProfileRetentionV1 {
                generation_not_after_micros: HORIZON,
                recovery_window_micros: 1,
                quarantine_not_after_micros: HORIZON,
                metadata_not_after_micros: HORIZON,
                recording_not_after_micros: HORIZON,
            },
        },
    )?)
}

/// The recorded consumer of the materialization.
const fn consumer() -> CommunityObservationConsumerV1 {
    CommunityObservationConsumerV1 {
        binding: CommunityReducerBindingV1 {
            consumer_identity_digest: hash(0x50),
            schema_digest: hash(0x61),
            reducer_digest: hash(0x62),
            configuration_digest: hash(0x63),
            admission_evidence_digest: hash(0x64),
            minimization_policy_digest: hash(0x65),
        },
        callback_bound: Duration::from_millis(1),
    }
}

/// Stage 1 over T's empty history, under the Case's pass generation.
fn observed_sources(
    case: &Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<CommunityObservationSourcesV1> {
    let domain = &case.domain.world.domain;
    let head = domain.store.logical_head(target())?;
    assert_eq!(head.as_u64(), 0, "an empty cut");
    let catalogue = CommunitySourceCatalogueV1::new(&RULES)?;
    let profile = observed_profile(case, rows, catalogue.digest())?;
    let input = CommunityObservationMaterializationInputV1 {
        timeline: target(),
        through_seq: 0,
        events: Vec::new(),
        consumers: vec![consumer()],
        timeline_scopes: vec![(target(), hash(0x70))],
        observation_artifact_ref: ArtifactRefV1 {
            schema_id: ENCODER,
            byte_length: 11,
            digest: [0x77; 32],
        },
        observation_bytes: Zeroizing::new(b"observation".to_vec()),
    };
    Ok(prepare_community_observation_v1(
        domain,
        CommunityObservationInstallationV1 {
            profile: &profile,
            source_catalogue: catalogue,
            observation_schema_id: ENCODER,
        },
        CommunityObservationPassV1 {
            generation: GENERATION,
            reservation_operation_id: OPERATION,
        },
        &CommunityObservationMaterializationV1::new(&SEAL, input),
    )?)
}

/// The union cohort key of the materialization, under the protection ID
/// `identified` when given.
fn union_key(
    sources: &CommunityObservationSourcesV1,
    cover: Hash,
    identified: Option<[u8; 16]>,
) -> Fallible<CommunityArtifactProtectorV1> {
    let kinds = [
        CommunityArtifactKindV1::PreparedInvocation,
        CommunityArtifactKindV1::ExecutionProvenance,
        CommunityArtifactKindV1::BoundedRecordBundle,
        CommunityArtifactKindV1::ClassificationProof,
    ];
    let cohort = CommunityProtectionCohortV1 {
        parent_operation: CommunityArtifactOperationV1::Control(sources.operation_id()),
        timeline: target(),
        generation: GENERATION,
        purpose: CommunityArtifactPurposeV1::ExecutionState,
        scope_set_digest: hash(0x71),
        scope_cover_digest: cover,
        evidence_not_after_micros: HORIZON,
        allowed_record_kinds: kinds
            .iter()
            .fold(CommunityRecordKindsV1::empty(), |allowed, kind| {
                allowed.with(*kind)
            }),
        member_slots: CommunityMemberSlotsV1::empty(),
        authority_request_digest: hash(0x44),
    };
    Ok(match identified {
        Some(id) => CommunityArtifactProtectorV1::provision_identified(&SEAL, cohort, id)?,
        None => CommunityArtifactProtectorV1::provision(&SEAL, cohort)?,
    })
}

/// The decision row of the pass's authority evidence.
const fn decision_row() -> CommunityDecisionRowV1 {
    CommunityDecisionRowV1 {
        decision_digest: hash(1),
        request_digest: hash(0x11),
        leaf_grant_id: hash(0x21),
        authority_timeline: target(),
        head_seq: 3,
        revocation_epoch: 0,
        policy_revision: hash(0x32),
    }
}

/// The authority rows of the materialization's CPE1: one `read` per owning
/// Timeline, T alone.
const fn authority_rows() -> [(TimelineId, Hash); 1] {
    [(target(), hash(0x90))]
}

/// The CSB1, CPV1 and CPE1 of the materialization with its stage-2 records.
struct Evidenced {
    evidence: CommunityObservationEvidenceV1,
    records: CommunityObservationRecordsV1,
}

/// Stage 1.5 and 2 over the empty cut, with the burned `ordinal`.
fn evidenced(
    domain: &MemoryCommunityDomainV1,
    sources: &CommunityObservationSourcesV1,
    ordinal: u64,
) -> Fallible<Evidenced> {
    let (incarnation, rows) = (domain.store_incarnation, authority_rows());
    let evidence = sources.evidence(CommunityObservationEvidenceInputV1 {
        store_incarnation: incarnation,
        source_registrations: &[],
        authority_rows: &rows,
        budget_identity: hash(0x66),
    })?;
    let records = sources.finish(CommunityObservationBindingsV1 {
        store_incarnation: incarnation,
        producer_ordinal: ordinal,
        source_registrations: &[],
        scope_binding_digest: evidence.scope_binding_digest,
        provenance_digest: evidence.provenance_digest,
        source_proof_digest: evidence.source_proof_digest,
        authority_rows: &rows,
    })?;
    Ok(Evidenced { evidence, records })
}

/// The decision rows of the pass's authority evidence.
const DECISIONS: [CommunityDecisionRowV1; 1] = [decision_row()];

/// The CAU1 input over the protected `objects` and the authority `rows`.
fn authority_input<'a>(
    domain: &MemoryCommunityDomainV1,
    objects: &'a [CommunityObjectBindingV1],
    rows: &'a [(TimelineId, Hash)],
) -> CommunityObservationAuthorityInputV1<'a> {
    CommunityObservationAuthorityInputV1 {
        store_incarnation: domain.store_incarnation,
        objects,
        inventory_generation: domain.inventory_generation,
        current_premise_digest: hash(0x44),
        decision_rows: &DECISIONS,
        recipient_identity_digest: hash(0x45),
        clock_bound: CommunityClockBoundV1 {
            reservation_id: 1,
            reservation_sample_micros: 500,
            decision_bound_micros: 600,
        },
        source_registrations: &[],
        authority_rows: rows,
    }
}

/// The materialization's records, protected, staged and bound to the CAU1.
fn publication_of(
    case: &Case<'_>,
    sources: &CommunityObservationSourcesV1,
    (ordinal, identified): (u64, Option<[u8; 16]>),
) -> Fallible<CommunityObservationPublicationV1> {
    let domain = &case.domain.world.domain;
    let Evidenced { evidence, records } = evidenced(domain, sources, ordinal)?;
    let mut key = union_key(sources, evidence.scope_binding_digest, identified)?;
    let mut union = CommunityObservationUnionKeyV1 {
        key: &mut key,
        owner_binding_digest: COB,
    };
    let held = sources.protect_sources(&mut [], &[], COB)?;
    let protected = sources.protect_records(&mut union, &evidence, held, &records)?;
    let (objects, rows) = (protected.objects(), authority_rows());
    let authority = sources.authority(&evidence, authority_input(domain, &objects, &rows))?;
    let stage = CommunityObservationStageInputV1 {
        seal: &SEAL,
        store_incarnation: domain.store_incarnation,
        inventory_generation: domain.inventory_generation,
        authority_evidence_digest: authority.evidence_digest,
    };
    Ok(CommunityObservationPublicationV1 {
        reference: records.observation_reference,
        operation_id: sources.operation_id(),
        owner_binding_digest: COB,
        authority_request_digest: community_event_source_authority_digest_v1(&rows)?,
        evidence,
        authority,
        staged: sources.stage(protected, stage)?,
        retained_sources: Vec::new(),
        keys: vec![key],
    })
}

/// A Reserve that mints the observation `publication` carries.
fn minting_input(
    case: &Case<'_>,
    publication: &CommunityObservationPublicationV1,
) -> Fallible<CommunityReserveInputV1> {
    let store = &case.domain.world.domain.store;
    let head = store.logical_head(target())?;
    let chain = store.chain_hash_at(target(), head)?;
    let mut input = case.input(OPERATION)?;
    input.reused = None;
    input.minted = Some(CommunityMintedObservationV1 {
        reference: publication.reference,
        graph: CommunityPassGraphTermsV1::default(),
        additions: CommunitySharedCountsV1::default(),
        rows: 3,
        scope_reference: hash(40),
        scope: Vec::new(),
        not_after_micros: HORIZON,
        cut: CommunityObservationCutV1 {
            through_seq: head.as_u64(),
            chain_heads: vec![(target(), head.as_u64(), chain)],
        },
    });
    Ok(input)
}

/// A staged minting Reserve and the publication of its materialization.
fn minted(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    identified: Option<[u8; 16]>,
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    let ordinal = case
        .domain
        .world
        .domain
        .burn_materialization_ordinal(&SEAL)?;
    let sources = observed_sources(case, rows)?;
    let observation = publication_of(case, &sources, (ordinal, identified))?;
    let input = minting_input(case, &observation)?;
    let staged = case.domain.world.domain.stage_reserve(input)?;
    Ok((staged, observation))
}

/// Publish the minting Reserve: its keys, its records, the materialization's
/// records and cohort key, and its ARD1 rows, in one commit.
#[test]
fn a_minting_reserve_publishes_its_materialization_with_its_keys() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, observation) = minted(&mut case, &rows, None)?;
    let union_id = observation.keys[0]
        .key_intent()
        .as_input()
        .protection_operation_id;
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let before = snapshot(domain);
    domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation))?;
    assert_eq!(domain.keys.len(), before.0 + 3);
    assert!(domain.keys.contains_key(&union_id));
    assert_eq!(domain.inventory_generation, before.1 + 1);
    let committed = domain
        .reserve_publications
        .get(&(target(), OPERATION))
        .ok_or("publication")?;
    // The CRI1, the CPR1, two CCI1s, the CSB1, CPV1 and CAU1, three CMI1s
    // and the union key's CCI1; the CSI1 is the selection.
    assert_eq!(committed.records.len(), 11);
    assert_eq!(domain.reserve_admissions(target(), OPERATION).len(), 3);
    assert!(domain.reserve_admissions(target(), SECOND).is_empty());
    let vault = domain.keys.get(&committed.metadata_key).ok_or("key")?;
    for sealed in &committed.records {
        vault.open(sealed)?;
    }
    assert_eq!(registered(domain)?, 3);
    Ok(())
}

/// The ARD1 rows the catalogue holds for T.
fn registered(domain: &MemoryCommunityDomainV1) -> Fallible<usize> {
    Ok(
        ArtifactRegistrationPersistencePortV1::artifact_registrations_for_timeline(
            &domain.store,
            target(),
            64,
        )?
        .len(),
    )
}

/// A change to a staged minting Reserve, its publication or the domain
/// before it publishes.
type Tamper = fn(
    &mut MemoryCommunityDomainV1,
    &mut CommunityStagedReserveV1,
    &mut Option<CommunityObservationPublicationV1>,
);

/// What refuses a minting Reserve: a publication missing or unexpected, one
/// naming another Observation CPN1, a head that moved since the CRI1 and a
/// Timeline without pass state.
fn refusals() -> [(Tamper, Error); 5] {
    [
        (
            |_, _, observation| *observation = None,
            Error::InvalidBinding,
        ),
        (|_, staged, _| staged.minted = None, Error::InvalidBinding),
        (
            |_, _, observation| {
                if let Some(observation) = observation {
                    observation.reference.node_ordinal += 1;
                }
            },
            Error::InvalidBinding,
        ),
        (
            |domain, _, _| {
                domain
                    .pass_states
                    .entry(target())
                    .and_modify(|state| state.head = hash(0x99));
            },
            Error::StaleFrontier,
        ),
        (
            |domain, _, _| {
                domain.pass_states.remove(&target());
            },
            Error::EvidenceUnavailable,
        ),
    ]
}

/// Each refusal leaves the keys, the selection, the pass records and the
/// catalogue as they were.
#[test]
fn a_misbound_publication_refuses_and_changes_nothing() -> TestResult {
    for (index, (tamper, verdict)) in refusals().into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let (mut staged, observation) = minted(&mut case, &rows, None)?;
        let publication = publication(&case.profile, &case.policy);
        let domain = &mut case.domain.world.domain;
        let mut observation = Some(observation);
        tamper(domain, &mut staged, &mut observation);
        let before = (snapshot(domain), registered(domain)?);
        let refused = domain.publish_reserved_pass(&SEAL, staged, publication, observation);
        assert_eq!(refused, Err(verdict), "case {index}");
        assert_eq!((snapshot(domain), registered(domain)?), before);
    }
    Ok(())
}

/// A cohort key whose protection ID is another key's refuses (`Conflict`),
/// before anything is published.
#[test]
fn a_cohort_key_sharing_an_id_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, observation) = minted(&mut case, &rows, Some(FAILURE))?;
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let before = (snapshot(domain), registered(domain)?);
    let refused = domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation));
    assert_eq!(refused, Err(Error::Conflict));
    assert_eq!((snapshot(domain), registered(domain)?), before);
    Ok(())
}

/// A registration the catalogue already holds refuses at the one fallible
/// mutating step (`Conflict`) and leaves the domain as it was: the batch is
/// published once, the writer's commit of it again refuses.
#[test]
fn a_catalogued_registration_refuses_the_batch_commit() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, observation) = minted(&mut case, &rows, None)?;
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let prepared =
        domain.prepare_reserve_records(&SEAL, &staged, publication, Some(observation))?;
    domain.commit_observation_batch(&prepared)?;
    let before = (snapshot(domain), registered(domain)?);
    assert_eq!(
        domain.commit_observation_batch(&prepared),
        Err(Error::Conflict)
    );
    assert_eq!((snapshot(domain), registered(domain)?), before);
    Ok(())
}
