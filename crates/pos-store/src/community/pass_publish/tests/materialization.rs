//! A Reserve that mints a materialization publishes it with its keys and
//! metadata in one commit, over a real initialized domain: an empty cut of T's
//! history, and a cut of its Events with a CES1 cohort key and retained CES1s.

use std::time::Duration;

use pos_core::community_lifecycle::{
    community_catalogue_owner_v1, community_event_source_authority_digest_v1, ArtifactRefV1,
    CommunityArtifactAdmissionInputV1, CommunityArtifactAdmissionV1, CommunityArtifactKindV1,
    CommunityArtifactOperationV1, CommunityArtifactPurposeV1, CommunityAuthorityEvidenceInputV1,
    CommunityAuthorityEvidenceV1, CommunityClockBoundV1, CommunityDecisionRowV1,
    CommunityDurableBackendV1, CommunityDurableProfileInputV1, CommunityDurableProfileV1,
    CommunityEventSourceV1, CommunityKeyIntentInputV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationInputV1, CommunityMaterializationV1, CommunityMemberSlotsV1,
    CommunityMetadataEnvelopeV1, CommunityObjectBindingV1, CommunityOriginalProvenanceInputV1,
    CommunityOriginalProvenanceV1, CommunityPassGraphTermsV1, CommunityProducerBindingV1,
    CommunityProfileMemberV1, CommunityProfileRetentionV1, CommunityProtectionSizesV1,
    CommunityRecordKindsV1, CommunityReducerBindingV1, CommunityScopeBindingInputV1,
    CommunityScopeBindingV1, CommunityScopeCoverageRowV1, CommunityScopeCoverageRowsV1,
    CommunityScopeMemberV1, CommunityScopeMembersV1, CommunitySharedCountsV1,
    CommunitySourceCatalogueV1, CommunitySourceSchemaRuleV1, CommunityTypedInputRefV1,
    CommunityTypedInputRefsV1, MAX_COMMUNITY_DIRECT_INPUTS_V1,
};
use pos_core::store::{EventStore, SeqRange};
use pos_core::{
    ArtifactChildEdgeV1, ArtifactOptionalityV1, ArtifactRegistrationCatalogRowV1,
    ArtifactRegistrationV1, CanonicalBytes, EntityId, ErasureArtifactClassV1, EventDraft, Hash,
    Kind, Seq, TimelineId,
};
use zeroize::Zeroizing;

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::observation::{scope_digest, CommunityObservationCutV1};
use super::super::super::pass_planner::CommunityPassMintedQuoteV1;
use super::super::super::pass_writer::{
    CommunityMintedObservationV1, CommunityReserveInputV1, CommunityStagedReserveV1,
};
use super::super::super::private_hash::scope_set_digest;
use super::super::super::sealer::SealedMetadataV1;
use super::super::super::vault::VaultKeyV1;
use super::super::materialization::{
    check_counted, check_evidence, key_is_bound, names_record, proof_identity, BindingV1,
    KeyBindingsV1, SealedV1,
};
use super::super::CommittedReserveV1;
use super::abort::{abort, seals};
use super::{
    hash, publication, snapshot, target, Case, Fallible, Roster, TestResult, CBQ1, FAILURE,
    HORIZON, METADATA, OPERATION, SEAL, SECOND, TRACE, TRACE_ANNOTATION,
};
use crate::community::{
    prepare_community_observation_v1, CommunityArtifactProtectorV1,
    CommunityObservationAuthorityInputV1, CommunityObservationBindingsV1,
    CommunityObservationConsumerV1, CommunityObservationEvidenceInputV1,
    CommunityObservationEvidenceV1, CommunityObservationInstallationV1,
    CommunityObservationMaterializationInputV1, CommunityObservationMaterializationV1,
    CommunityObservationPassV1, CommunityObservationProtectedSourcesV1,
    CommunityObservationPublicationV1, CommunityObservationRecordsV1,
    CommunityObservationSourceKeyV1, CommunityObservationSourcesV1,
    CommunityObservationStageInputV1, CommunityObservationUnionKeyV1, CommunityProtectedRecordV1,
    CommunityProtectionCohortV1, CommunityRecordEvidenceV1, CommunityRetainedSourceV1,
    CommunityStagedObservationV1, CommunityStagedRecordV1,
};
use crate::community::{CommunityObservationAuthorityV1, CommunityObservationEventV1};
use crate::community_initialization_fixture::GENERATION;
use pos_core::ArtifactRegistrationPersistencePortV1;

/// The installed observation encoder's schema ID.
const ENCODER: u32 = 0x4f42_0001;
/// The COB1 every record of the materialization binds.
const COB: Hash = hash(0x77);
/// The one source rule of the catalogue.
pub(super) const RULES: [CommunitySourceSchemaRuleV1<'static>; 1] = [CommunitySourceSchemaRuleV1 {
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

/// The Events of T up to its Logical Head, as the publisher folded them.
fn folded_events(
    domain: &MemoryCommunityDomainV1,
) -> Fallible<(u64, Vec<CommunityObservationEventV1>)> {
    let head = domain.store.logical_head(target())?;
    let range = SeqRange {
        from: Seq::from_u64(1),
        to: Some(head),
    };
    let stored = if head.as_u64() == 0 {
        Vec::new()
    } else {
        domain.store.read(target(), range)?
    };
    let events = stored
        .iter()
        .map(|event| CommunityObservationEventV1 {
            owning_timeline: target(),
            logical_seq: event.seq.as_u64(),
            event_id: event.id.inner().to_bytes(),
            payload_hash: event.payload_hash,
        })
        .collect();
    Ok((head.as_u64(), events))
}

/// Stage 1 over T's history up to its Logical Head, under the Case's pass
/// generation.
fn observed_sources(
    case: &Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<CommunityObservationSourcesV1> {
    observed_sources_at(case, rows, (GENERATION, OPERATION))
}

/// [`observed_sources`] under the pass generation and reservation operation `pass`.
fn observed_sources_at(
    case: &Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    (generation, operation): ([u8; 16], [u8; 16]),
) -> Fallible<CommunityObservationSourcesV1> {
    let domain = &case.domain.world.domain;
    let catalogue = CommunitySourceCatalogueV1::new(&RULES)?;
    let profile = observed_profile(case, rows, catalogue.digest())?;
    let input = materialization_input(domain)?;
    Ok(prepare_community_observation_v1(
        domain,
        CommunityObservationInstallationV1 {
            profile: &profile,
            source_catalogue: catalogue,
            observation_schema_id: ENCODER,
        },
        CommunityObservationPassV1 {
            generation,
            reservation_operation_id: operation,
        },
        &CommunityObservationMaterializationV1::new(&SEAL, input),
    )?)
}

/// The Events of T up to its Logical Head as the materialization's input.
fn materialization_input(
    domain: &MemoryCommunityDomainV1,
) -> Fallible<CommunityObservationMaterializationInputV1> {
    let (through_seq, events) = folded_events(domain)?;
    Ok(CommunityObservationMaterializationInputV1 {
        timeline: target(),
        through_seq,
        events,
        consumers: vec![consumer()],
        timeline_scopes: vec![(target(), hash(0x70))],
        observation_artifact_ref: ArtifactRefV1 {
            schema_id: ENCODER,
            byte_length: 11,
            digest: [0x77; 32],
        },
        observation_bytes: Zeroizing::new(b"observation".to_vec()),
    })
}

/// `count` Events of the source rule's type committed to T.
fn append_events(case: &mut Case<'_>, count: usize) -> TestResult {
    let drafts: Vec<EventDraft> = (0..count)
        .map(|index| {
            EventDraft::new(
                EntityId::new(),
                Kind::new(RULES[0].event_type),
                CanonicalBytes::from_vec(vec![u8::try_from(index).unwrap_or(0)]),
            )
        })
        .collect();
    // The fixture's store has its erasure gate bound already.
    case.domain.world.domain.store.append(target(), &drafts)?;
    Ok(())
}

/// The union cohort key of the materialization, under the protection ID
/// `identified` when given and bound to `bound` (authority request digest,
/// scope set digest).
fn union_key(
    sources: &CommunityObservationSourcesV1,
    cover: Hash,
    identified: Option<[u8; 16]>,
    bound: (Hash, Hash),
) -> Fallible<CommunityArtifactProtectorV1> {
    cohort_key(sources, cover, &UNION_KINDS, (identified, bound))
}

/// The kinds the union cohort key allows.
const UNION_KINDS: [CommunityArtifactKindV1; 4] = [
    CommunityArtifactKindV1::PreparedInvocation,
    CommunityArtifactKindV1::ExecutionProvenance,
    CommunityArtifactKindV1::BoundedRecordBundle,
    CommunityArtifactKindV1::ClassificationProof,
];

/// The kinds a CES1 cohort key allows.
const CES_KINDS: [CommunityArtifactKindV1; 2] = [
    CommunityArtifactKindV1::ExecutionProvenance,
    CommunityArtifactKindV1::ClassificationProof,
];

/// A cohort key of the materialization over `cover`, allowing `kinds`, under
/// the protection ID `identified` when given and bound to `bound` (authority
/// request digest, scope set digest).
fn cohort_key(
    sources: &CommunityObservationSourcesV1,
    cover: Hash,
    kinds: &[CommunityArtifactKindV1],
    (identified, bound): (Option<[u8; 16]>, (Hash, Hash)),
) -> Fallible<CommunityArtifactProtectorV1> {
    cohort_over(sources.operation_id(), cover, kinds, (identified, bound))
}

/// [`cohort_key`] of the materialization whose control identity is
/// `operation_id`.
fn cohort_over(
    operation_id: [u8; 16],
    cover: Hash,
    kinds: &[CommunityArtifactKindV1],
    bound: KeyBound,
) -> Fallible<CommunityArtifactProtectorV1> {
    let execution = (CommunityArtifactPurposeV1::ExecutionState, HORIZON);
    cohort_with(operation_id, cover, execution, (kinds, bound))
}

/// A key's protection ID when given, its authority request digest and its scope set digest.
type KeyBound = (Option<[u8; 16]>, (Hash, Hash));

/// [`cohort_over`] under the key `purpose` and the horizon.
fn cohort_with(
    operation_id: [u8; 16],
    cover: Hash,
    (purpose, horizon): (CommunityArtifactPurposeV1, u64),
    (kinds, bound): (&[CommunityArtifactKindV1], KeyBound),
) -> Fallible<CommunityArtifactProtectorV1> {
    let (identified, (authority, scope_set)) = bound;
    let cohort = CommunityProtectionCohortV1 {
        parent_operation: CommunityArtifactOperationV1::Control(operation_id),
        timeline: target(),
        generation: GENERATION,
        purpose,
        scope_set_digest: scope_set,
        scope_cover_digest: cover,
        evidence_not_after_micros: horizon,
        allowed_record_kinds: kinds
            .iter()
            .fold(CommunityRecordKindsV1::empty(), |allowed, kind| {
                allowed.with(*kind)
            }),
        member_slots: CommunityMemberSlotsV1::empty(),
        authority_request_digest: authority,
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
        request_digest: READ_REQUEST,
        leaf_grant_id: hash(0x21),
        authority_timeline: target(),
        head_seq: 3,
        revocation_epoch: 0,
        policy_revision: hash(0x32),
    }
}

/// The `read` request digest of T, the one owning Timeline.
const READ_REQUEST: Hash = hash(0x90);

/// The authority rows of the materialization's CPE1: one `read` per owning
/// Timeline, T alone.
const fn authority_rows() -> [(TimelineId, Hash); 1] {
    [(target(), READ_REQUEST)]
}

/// The CSB1, CPV1 and CPE1 of the materialization with its stage-2 records.
struct Evidenced {
    evidence: CommunityObservationEvidenceV1,
    records: CommunityObservationRecordsV1,
}

/// Stage 1.5 and 2 over the cut of `registrations`, with the burned `ordinal`.
fn evidenced(
    domain: &MemoryCommunityDomainV1,
    sources: &CommunityObservationSourcesV1,
    (ordinal, registrations): (u64, &[Hash]),
    budget_identity: Hash,
) -> Fallible<Evidenced> {
    let (incarnation, rows) = (domain.store_incarnation, authority_rows());
    let evidence = sources.evidence(CommunityObservationEvidenceInputV1 {
        store_incarnation: incarnation,
        source_registrations: registrations,
        authority_rows: &rows,
        budget_identity,
    })?;
    let records = sources.finish(CommunityObservationBindingsV1 {
        store_incarnation: incarnation,
        producer_ordinal: ordinal,
        source_registrations: registrations,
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
    (objects, registrations): (&'a [CommunityObjectBindingV1], &'a [Hash]),
    rows: &'a [(TimelineId, Hash)],
) -> CommunityObservationAuthorityInputV1<'a> {
    CommunityObservationAuthorityInputV1 {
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
        source_registrations: registrations,
        authority_rows: rows,
    }
}

/// What a materialization is built under: its burned ordinal, the protection
/// ID its union key takes when given, and whether its first CES1 is one an
/// earlier materialization already holds.
#[derive(Clone, Copy)]
pub(in crate::community) struct Plan {
    ordinal: u64,
    identified: Option<[u8; 16]>,
    retain_first: bool,
    keys: KeyFacts,
    cau1: Cau1Tamper,
    /// Added to the inventory generation the COA1s are staged at.
    coa1_offset: u64,
}

/// A change to the CAU1 fields before the COA1s are staged over its digest.
type Cau1Tamper = fn(&mut CommunityAuthorityEvidenceInputV1);

/// The CAU1 as the materialization built it.
fn keep(_: &mut CommunityAuthorityEvidenceInputV1) {}

/// `authority` rebuilt with `tamper` applied: a valid CAU1 with its own
/// digest, so that only a comparison with the batch can refuse it.
fn retamper(
    authority: &CommunityObservationAuthorityV1,
    tamper: Cau1Tamper,
) -> Fallible<CommunityObservationAuthorityV1> {
    let mut input = CommunityAuthorityEvidenceV1::from_canonical_cbor(&authority.evidence)?
        .as_input()
        .clone();
    tamper(&mut input);
    let rebuilt = CommunityAuthorityEvidenceV1::new(input)?;
    Ok(CommunityObservationAuthorityV1 {
        evidence: rebuilt.to_canonical_cbor(),
        evidence_digest: rebuilt.digest(),
    })
}

/// The decisions the cohort keys are bound to, each replaceable by a wrong
/// one: the union key's authority request digest, a CES1 key's authority
/// request digest and its scope set digest, and the union key's scope set and cover and a
/// CES1 key's cover.
#[derive(Clone, Copy, Default)]
struct KeyFacts {
    union_authority: Option<Hash>,
    ces_authority: Option<Hash>,
    ces_scope: Option<Hash>,
    union_scope: Option<Hash>,
    union_cover: Option<Hash>,
    ces_cover: Option<Hash>,
    early_ces: bool,
}

/// The CES1 phase of a materialization: its protected CES1s, the cohort key
/// that protected them and the CES1s an earlier materialization held.
struct CesPhase {
    held: CommunityObservationProtectedSourcesV1,
    key: Option<CommunityArtifactProtectorV1>,
    retained: Vec<CommunityRetainedSourceV1>,
    /// The catalogue row of each retained CES1, as its earlier
    /// materialization committed it.
    catalogued: Vec<ArtifactRegistrationCatalogRowV1>,
    /// The one-row scope set digest of T's CES1s, when it has any.
    scope: Option<Hash>,
}

/// `bytes` as a CES1 an earlier materialization registered under `key`.
fn retained_of(
    key: &mut CommunityArtifactProtectorV1,
    bytes: &[u8],
) -> Fallible<(CommunityRetainedSourceV1, ArtifactRegistrationCatalogRowV1)> {
    let source = CommunityEventSourceV1::from_canonical_cbor(bytes)?;
    let record = key.protect(
        CommunityArtifactKindV1::ExecutionProvenance,
        bytes,
        CommunityRecordEvidenceV1 {
            owner_binding_digest: COB,
            host_provenance_digest: source.digest(),
            children: &[],
        },
    )?;
    let registration = record.registration();
    let fields = source.as_input();
    let retained = CommunityRetainedSourceV1 {
        digest: source.digest(),
        edge: ArtifactChildEdgeV1 {
            artifact_class: registration.fields().artifact_class,
            artifact_digest: registration.fields().artifact_digest,
            registration_address: registration.address(),
            required: true,
        },
        owner_reference: fields.owner_reference,
        source_scope_binding_digest: fields.source_scope_binding_digest,
        evidence_not_after_micros: HORIZON,
    };
    Ok((retained, catalogue_row_of(&record)?))
}

/// Protect the CES1s of `sources` under T's cohort key (none for an empty
/// cut), the first of them held by an earlier materialization when asked.
fn ces_phase(
    sources: &CommunityObservationSourcesV1,
    (retain_first, facts): (bool, KeyFacts),
) -> Fallible<CesPhase> {
    let Some(first) = sources.event_sources().next() else {
        return empty_ces_phase(sources);
    };
    let scope = source_scope(first)?;
    let mut key = ces_key(sources, scope, facts)?;
    let (retained, catalogued) = retained_first(&mut key, first, retain_first)?;
    let mut keys = [CommunityObservationSourceKeyV1 {
        timeline: target(),
        key: &mut key,
    }];
    let held = sources.protect_sources(&mut keys, &retained, COB)?;
    let fresh = sources.event_sources().count() > retained.len();
    Ok(CesPhase {
        held,
        key: fresh.then_some(key),
        retained,
        catalogued,
        scope: Some(scope),
    })
}

/// The CES1 cohort key of a cut whose CES1s have the source scope `scope`.
fn ces_key(
    sources: &CommunityObservationSourcesV1,
    scope: Hash,
    facts: KeyFacts,
) -> Fallible<CommunityArtifactProtectorV1> {
    let bound = (
        facts.ces_authority.unwrap_or(READ_REQUEST),
        facts.ces_scope.unwrap_or(scope),
    );
    let horizon = if facts.early_ces {
        HORIZON - 1
    } else {
        HORIZON
    };
    let execution = (CommunityArtifactPurposeV1::ExecutionState, horizon);
    let (operation, kinds) = (sources.operation_id(), &CES_KINDS[..]);
    let cover = facts.ces_cover.unwrap_or(scope);
    cohort_with(operation, cover, execution, (kinds, (None, bound)))
}

/// The CES1 phase of a cut with no events.
fn empty_ces_phase(sources: &CommunityObservationSourcesV1) -> Fallible<CesPhase> {
    let held = sources.protect_sources(&mut [], &[], COB)?;
    Ok(CesPhase {
        held,
        key: None,
        retained: Vec::new(),
        catalogued: Vec::new(),
        scope: None,
    })
}

/// The scope set digest of the CES1 `source`.
fn source_scope(source: &[u8]) -> Fallible<Hash> {
    Ok(CommunityEventSourceV1::from_canonical_cbor(source)?
        .as_input()
        .source_scope_binding_digest)
}

/// The CES1 `first` as held by an earlier materialization, with its
/// catalogue row, when `retain_first`; nothing otherwise.
fn retained_first(
    key: &mut CommunityArtifactProtectorV1,
    first: &[u8],
    retain_first: bool,
) -> Fallible<(
    Vec<CommunityRetainedSourceV1>,
    Vec<ArtifactRegistrationCatalogRowV1>,
)> {
    if !retain_first {
        return Ok((Vec::new(), Vec::new()));
    }
    let (source, row) = retained_of(key, first)?;
    Ok((vec![source], vec![row]))
}

/// A cohort key with the CES1s it protected.
type KeyedSources<'a> = (
    &'a mut CommunityArtifactProtectorV1,
    CommunityObservationProtectedSourcesV1,
);

/// The CAU1 and the staged records of a materialization.
type Staged = (
    CommunityObservationAuthorityV1,
    CommunityStagedObservationV1,
);

/// The union records protected under `union`, with the CAU1 over them, and
/// the staged records.
fn staged_of(
    domain: &MemoryCommunityDomainV1,
    sources: &CommunityObservationSourcesV1,
    proof: &Evidenced,
    (key, held): KeyedSources<'_>,
    (plan, staging): (Plan, &CommunityObservationSourcesV1),
) -> Fallible<Staged> {
    let registrations = held.registrations();
    let mut union = CommunityObservationUnionKeyV1 {
        key,
        owner_binding_digest: COB,
    };
    let (evidence, records) = (&proof.evidence, &proof.records);
    let protected = sources.protect_records(&mut union, evidence, held, records)?;
    let (objects, rows) = (protected.objects(), authority_rows());
    let input = authority_input(domain, (&objects, &registrations), &rows);
    let authority = retamper(&sources.authority(evidence, input)?, plan.cau1)?;
    let stage = CommunityObservationStageInputV1 {
        store_incarnation: domain.store_incarnation,
        inventory_generation: domain.inventory_generation + plan.coa1_offset,
        authority_evidence_digest: authority.evidence_digest,
    };
    Ok((authority, staging.stage(&SEAL, protected, stage)?))
}

/// The materialization's records, protected, staged and bound to the CAU1,
/// with the CES1s it retains catalogued first, as the earlier materialization
/// that registered them left them.
fn publication_of(
    case: &mut Case<'_>,
    sources: &CommunityObservationSourcesV1,
    plan: Plan,
) -> Fallible<CommunityObservationPublicationV1> {
    catalogued_and_admitted(case, built_publication(case, sources, plan)?)
}

/// The publication of `built`, once its retained CES1s are catalogued and
/// admitted over T.
fn catalogued_and_admitted(
    case: &mut Case<'_>,
    (publication, catalogued): Built,
) -> Fallible<CommunityObservationPublicationV1> {
    let domain = &mut case.domain.world.domain;
    domain
        .store
        .bind_erasure_rows_for_test(target(), catalogued);
    admit_retained(domain, &publication.retained_sources, None)?;
    Ok(publication)
}

/// The earlier Reserve whose admissions hold the retained CES1s.
const HELD: [u8; 16] = [0x32; 16];

/// The admissions a committed earlier Reserve of T stored for `retained`, each at
/// `horizon` or, without one, at the CES1's own horizon.
fn admit_retained(
    domain: &mut MemoryCommunityDomainV1,
    retained: &[CommunityRetainedSourceV1],
    horizon: Option<u64>,
) -> TestResult {
    if retained.is_empty() {
        return Ok(());
    }
    let admissions = retained
        .iter()
        .map(|source| {
            CommunityArtifactAdmissionV1::new(CommunityArtifactAdmissionInputV1 {
                protected_object_address: source.digest,
                artifact_digest: source.edge.artifact_digest,
                registration_address: source.edge.registration_address,
                owner_binding_digest: COB,
                scope_cover_digest: source.source_scope_binding_digest,
                evidence_not_after_micros: horizon.unwrap_or(source.evidence_not_after_micros),
                admission_inventory_generation: 0,
                authority_evidence_digest: COB,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    domain.reserve_publications.insert(
        (target(), HELD),
        CommittedReserveV1 {
            metadata_key: HELD,
            evidence_not_after_micros: HORIZON,
            records: Vec::new(),
            admissions,
            cohort_keys: Vec::new(),
        },
    );
    Ok(())
}

/// A publication and the catalogue rows of its retained CES1s.
type Built = (
    CommunityObservationPublicationV1,
    Vec<ArtifactRegistrationCatalogRowV1>,
);

/// [`publication_of`] without cataloguing: the publication and the catalogue
/// rows of its retained CES1s.
fn built_publication(
    case: &Case<'_>,
    sources: &CommunityObservationSourcesV1,
    plan: Plan,
) -> Fallible<Built> {
    built_publication_by(case, sources, plan, (sources, CBQ1))
}

/// T's source scope rows: its one-row scope set digest, when it has Events.
fn scope_rows(scope: Option<Hash>) -> Vec<(TimelineId, Hash)> {
    scope.map(|scope| (target(), scope)).into_iter().collect()
}

/// [`built_publication`] with the records staged (their CMI1s and COA1s) by
/// `staging`, which may be another materialization's sources.
fn built_publication_by(
    case: &Case<'_>,
    sources: &CommunityObservationSourcesV1,
    plan: Plan,
    (staging, budget): (&CommunityObservationSourcesV1, Hash),
) -> Fallible<Built> {
    built_with_records(case, sources, plan, (staging, budget)).map(|(built, _)| built)
}

/// [`built_publication_by`] and the stage-2 records its publication was
/// built from.
fn built_with_records(
    case: &Case<'_>,
    sources: &CommunityObservationSourcesV1,
    plan: Plan,
    (staging, budget): (&CommunityObservationSourcesV1, Hash),
) -> Fallible<(Built, CommunityObservationRecordsV1)> {
    let domain = &case.domain.world.domain;
    let ces = ces_phase(sources, (plan.retain_first, plan.keys))?;
    let registrations = ces.held.registrations();
    let proof = evidenced(domain, sources, (plan.ordinal, &registrations), budget)?;
    let mut key = bound_union_key(sources, &proof.evidence, &plan)?;
    let held = (&mut key, ces.held);
    let (authority, staged) = staged_of(domain, sources, &proof, held, (plan, staging))?;
    let publication = CommunityObservationPublicationV1 {
        reference: proof.records.observation_reference,
        operation_id: sources.operation_id(),
        owner_binding_digest: COB,
        authority_rows: authority_rows().to_vec(),
        source_scopes: scope_rows(ces.scope),
        evidence: proof.evidence,
        authority,
        staged,
        retained_sources: ces.retained,
        keys: ces.key.into_iter().chain([key]).collect(),
    };
    Ok(((publication, ces.catalogued), proof.records))
}

/// The `ScopeSet` digest of the materialization's CSB1 scope members, the union key's
/// scope.
fn union_scope_of(evidence: &CommunityObservationEvidenceV1) -> Fallible<Hash> {
    let scope = CommunityScopeBindingV1::from_canonical_cbor(&evidence.scope_binding)?;
    Ok(scope_set_digest(
        &scope.as_input().scope_members.to_canonical_cbor()?,
    ))
}

/// The union cohort key `plan` binds to the authority request digest.
fn bound_union_key(
    sources: &CommunityObservationSourcesV1,
    evidence: &CommunityObservationEvidenceV1,
    plan: &Plan,
) -> Fallible<CommunityArtifactProtectorV1> {
    let request = community_event_source_authority_digest_v1(&authority_rows())?;
    let scope = plan
        .keys
        .union_scope
        .map_or_else(|| union_scope_of(evidence), Ok)?;
    let bound = (plan.keys.union_authority.unwrap_or(request), scope);
    let cover = plan
        .keys
        .union_cover
        .unwrap_or(evidence.scope_binding_digest);
    union_key(sources, cover, plan.identified, bound)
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
        rows: publication.staged.batch_records().len() as u64,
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

/// The observed sources of `rows` over a freshly burned ordinal, and the
/// plan that publishes them.
pub(in crate::community) fn minting_burn(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<(CommunityObservationSourcesV1, Plan)> {
    minting_plan(case, rows, (None, false), KeyFacts::default())
}

/// [`minting_burn`], or over two Events whose first CES1 the closure holds
/// and the observation retains when `retained`.
pub(in crate::community) fn minting_burn_as(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    retained: bool,
) -> Fallible<(CommunityObservationSourcesV1, Plan)> {
    if retained {
        minting_burn_holding(case, rows)
    } else {
        minting_burn(case, rows)
    }
}

fn minting_burn_holding(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<(CommunityObservationSourcesV1, Plan)> {
    append_events(case, 2)?;
    let (sources, plan) = minting_plan(case, rows, (None, true), KeyFacts::default())?;
    hold_first_source(case, &sources)?;
    Ok((sources, plan))
}

/// The selected closure of T holds the first CES1 of `sources`.
fn hold_first_source(case: &mut Case<'_>, sources: &CommunityObservationSourcesV1) -> Fallible<()> {
    let bytes = sources.event_sources().next().ok_or("a source")?;
    let digest = CommunityEventSourceV1::from_canonical_cbor(bytes)?.digest();
    case.domain
        .world
        .domain
        .pass_states
        .get_mut(&target())
        .ok_or("state")?
        .closure
        .insert(digest);
    Ok(())
}

/// The Reserve that mints `sources`' observation and the publication of its
/// materialization, whose provenance names the pass quote `budget`.
pub(in crate::community) fn minting_reserve(
    case: &mut Case<'_>,
    sources: &CommunityObservationSourcesV1,
    (plan, budget): (Plan, Hash),
) -> Fallible<(CommunityReserveInputV1, CommunityObservationPublicationV1)> {
    let (built, records) = built_with_records(case, sources, plan, (sources, budget))?;
    let quoted = real_token(sources, &built.0.retained_sources, &records)?;
    let observation = catalogued_and_admitted(case, built)?;
    let input = quoted_input(case, &observation, quoted)?;
    Ok((input, observation))
}

/// The token the real `records` give, over the CES1s the closure holds.
fn real_token(
    sources: &CommunityObservationSourcesV1,
    retained: &[CommunityRetainedSourceV1],
    records: &CommunityObservationRecordsV1,
) -> Fallible<CommunityMintedObservationV1> {
    let sizes = CommunityProtectionSizesV1::new(target(), GENERATION)?;
    Ok(sources.minted(&sizes, retained, records)?)
}

/// The minting Reserve of `observation` whose token has the counts and scope
/// of `quoted`.
fn quoted_input(
    case: &Case<'_>,
    observation: &CommunityObservationPublicationV1,
    quoted: CommunityMintedObservationV1,
) -> Fallible<CommunityReserveInputV1> {
    let mut input = minting_input(case, observation)?;
    let token = input.minted.as_mut().ok_or("a minted token")?;
    token.graph = quoted.graph;
    token.rows = quoted.rows;
    token.scope = quoted.scope;
    token.scope_reference = quoted.scope_reference;
    token.additions = quoted.additions;
    Ok(input)
}

/// The token and the quote of a cut that needs grouped inputs, over the real records at `ordinal`.
pub(in crate::community) fn grouped_token(
    ordinal: u64,
) -> Fallible<(CommunityMintedObservationV1, CommunityPassMintedQuoteV1)> {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (sources, records) = grouped_records(&mut case, &rows, ordinal)?;
    grouped_quote(&sources, &records)
}

/// The sources of more events than one node reads, and their records at
/// `ordinal`.
fn grouped_records(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    ordinal: u64,
) -> Fallible<(CommunityObservationSourcesV1, CommunityObservationRecordsV1)> {
    append_events(case, MAX_COMMUNITY_DIRECT_INPUTS_V1 + 1)?;
    let sources = observed_sources(case, rows)?;
    let registrations = distinct_registrations(sources.event_sources().count());
    let proof = evidenced(
        &case.domain.world.domain,
        &sources,
        (ordinal, &registrations),
        CBQ1,
    )?;
    Ok((sources, proof.records))
}

/// `count` distinct non-zero registration addresses.
fn distinct_registrations(count: usize) -> Vec<Hash> {
    (1..=count)
        .map(|index| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&u32::try_from(index).unwrap_or(u32::MAX).to_be_bytes());
            Hash::from_bytes(bytes)
        })
        .collect()
}

/// The token of `records` and the quote of `sources`, holding no CES1.
fn grouped_quote(
    sources: &CommunityObservationSourcesV1,
    records: &CommunityObservationRecordsV1,
) -> Fallible<(CommunityMintedObservationV1, CommunityPassMintedQuoteV1)> {
    let sizes = CommunityProtectionSizesV1::new(target(), GENERATION)?;
    let quote = sources.quote_terms(&sizes, |_| false)?;
    let token = sources.minted(&sizes, &[], records)?;
    let quoted = CommunityPassMintedQuoteV1 {
        graph: quote.graph,
        rows: quote.erasure_rows,
        scope: quote.scope,
        terms: quote.observation.terms,
        retained_bytes: quote.retained_bytes,
    };
    Ok((token, quoted))
}

/// A staged minting Reserve and the publication of its materialization.
fn minted(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    identified: Option<[u8; 16]>,
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    minted_over(case, rows, (identified, false))
        .map(|(staged, observation, _)| (staged, observation))
}

/// [`minted_over`] with the cohort keys bound to `keys`.
fn minted_keyed(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    (identified, retain_first): (Option<[u8; 16]>, bool),
    keys: KeyFacts,
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    let (sources, plan) = minting_plan(case, rows, (identified, retain_first), keys)?;
    staged_minting(case, &sources, plan)
}

/// [`minted`] with the first CES1 held by an earlier materialization when
/// `retain_first`, and the number of keys the materialization's quote counts.
fn minted_over(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    (identified, retain_first): (Option<[u8; 16]>, bool),
) -> Fallible<(
    CommunityStagedReserveV1,
    CommunityObservationPublicationV1,
    u64,
)> {
    let keys = KeyFacts::default();
    let (sources, plan) = minting_plan(case, rows, (identified, retain_first), keys)?;
    let quoted = quoted_keys(&sources, retain_first)?;
    let (staged, observation) = staged_minting(case, &sources, plan)?;
    Ok((staged, observation, quoted))
}

/// The observed sources of `rows` and the plan over a freshly burned
/// materialization ordinal.
fn minting_plan(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    (identified, retain_first): (Option<[u8; 16]>, bool),
    keys: KeyFacts,
) -> Fallible<(CommunityObservationSourcesV1, Plan)> {
    minting_plan_under(case, rows, (identified, retain_first), (keys, OPERATION))
}

/// A freshly burned materialization ordinal and the observed sources of `rows`.
fn burned_sources(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<(u64, CommunityObservationSourcesV1)> {
    let ordinal = case
        .domain
        .world
        .domain
        .burn_materialization_ordinal(&SEAL)?;
    Ok((ordinal, observed_sources(case, rows)?))
}

/// A plan of the empty cut over `ordinal`, with nothing tampered.
fn plain_plan(ordinal: u64) -> Plan {
    Plan {
        ordinal,
        identified: None,
        retain_first: false,
        keys: KeyFacts::default(),
        cau1: keep,
        coa1_offset: 0,
    }
}

/// [`minting_plan`] for a materialization of the reservation operation `operation`.
fn minting_plan_under(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    (identified, retain_first): (Option<[u8; 16]>, bool),
    (keys, operation): (KeyFacts, [u8; 16]),
) -> Fallible<(CommunityObservationSourcesV1, Plan)> {
    let ordinal = case
        .domain
        .world
        .domain
        .burn_materialization_ordinal(&SEAL)?;
    let sources = observed_sources_at(case, rows, (GENERATION, operation))?;
    let plan = Plan {
        ordinal,
        identified,
        retain_first,
        keys,
        cau1: keep,
        coa1_offset: 0,
    };
    Ok((sources, plan))
}

/// The publication of `sources` under `plan` and the Reserve that mints it,
/// staged.
fn staged_minting(
    case: &mut Case<'_>,
    sources: &CommunityObservationSourcesV1,
    plan: Plan,
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    let observation = publication_of(case, sources, plan)?;
    let input = minting_input(case, &observation)?;
    let staged = case.domain.world.domain.stage_reserve(input)?;
    Ok((staged, observation))
}

/// The store keys the materialization's quote counts, its first
/// CES1 retained when `retain_first`.
fn quoted_keys(sources: &CommunityObservationSourcesV1, retain_first: bool) -> Fallible<u64> {
    let held = sources
        .event_sources()
        .next()
        .map(|bytes| {
            CommunityEventSourceV1::from_canonical_cbor(bytes).map(|source| source.digest())
        })
        .transpose()?;
    let sizes = CommunityProtectionSizesV1::new(target(), GENERATION)?;
    let quote = sources.quote_terms(&sizes, |digest| retain_first && Some(digest) == held)?;
    Ok(quote.keys)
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
    let expected = sealed_bytes(&observation);
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let (before, held) = (snapshot(domain), registered(domain)?);
    domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation))?;
    assert_eq!(domain.keys.len(), before.0 + 3);
    assert!(domain.keys.contains_key(&union_id));
    assert_eq!(domain.inventory_generation, before.1 + 1);
    check_published(domain, &expected)?;
    // The three new records join the ten rows the initialization catalogued.
    assert_eq!(registered(domain)?, held + 3);
    Ok(())
}

/// A minting Reserve with trace cohort keys seals their CCI1s after the
/// failure key's, ahead of the materialization's records, and retains their
/// keys after the materialization's cohort keys.
#[test]
fn a_minting_reserve_provisions_its_trace_cohort_keys() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (sources, plan) = minting_plan(&mut case, &rows, (None, false), KeyFacts::default())?;
    let observation = publication_of(&mut case, &sources, plan)?;
    let mut input = minting_input(&case, &observation)?;
    input.pass.own_keys = 7;
    let staged = case.domain.world.domain.stage_reserve(input)?;
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let before = snapshot(domain);
    domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation))?;
    assert_eq!(domain.keys.len(), before.0 + 5);
    let committed = domain
        .reserve_publications
        .get(&(target(), OPERATION))
        .ok_or("publication")?;
    let magics: [&[u8; 4]; 13] = [
        b"CRI1", b"CPR1", b"CCI1", b"CCI1", b"CCI1", b"CCI1", b"CSB1", b"CPV1", b"CAU1", b"CMI1",
        b"CMI1", b"CMI1", b"CCI1",
    ];
    assert_eq!(committed.records.len(), magics.len());
    for (sealed, magic) in committed.records.iter().zip(magics) {
        let framed = CommunityMetadataEnvelopeV1::from_canonical_cbor(&sealed.envelope)?;
        assert_eq!(framed.schema().magic(), *magic);
    }
    assert_eq!(committed.cohort_keys.len(), 3);
    assert_eq!(committed.cohort_keys[1..], [TRACE, TRACE_ANNOTATION]);
    Ok(())
}

/// The Reserve's eleven sealed records and the three COA1s the publish retained.
fn check_published(domain: &MemoryCommunityDomainV1, expected: &[Vec<u8>]) -> TestResult {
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
    check_sealed(vault, &committed.records, expected)
}

/// The plaintexts the materialization seals, in order: the CSB1, the CPV1,
/// the CAU1 and each CMI1.
fn sealed_bytes(observation: &CommunityObservationPublicationV1) -> Vec<Vec<u8>> {
    let mut bytes = vec![
        observation.evidence.scope_binding.to_vec(),
        observation.evidence.provenance.to_vec(),
        observation.authority.evidence.to_vec(),
    ];
    bytes.extend(
        observation
            .staged
            .records()
            .iter()
            .map(|record| record.materialization().to_vec()),
    );
    bytes
}

/// The Reserve's eleven sealed records carry their schema label and open under
/// the metadata key in the order the pass seals them: the CRI1, the CPR1, the two
/// keys' CCI1s, the materialization's `expected` records, and its cohort key's CCI1, whose
/// content is checked by its schema label alone.
fn check_sealed(
    vault: &VaultKeyV1,
    records: &[SealedMetadataV1],
    expected: &[Vec<u8>],
) -> TestResult {
    let magics: [&[u8; 4]; 11] = [
        b"CRI1", b"CPR1", b"CCI1", b"CCI1", b"CSB1", b"CPV1", b"CAU1", b"CMI1", b"CMI1", b"CMI1",
        b"CCI1",
    ];
    assert_eq!(records.len(), magics.len());
    for (index, (sealed, magic)) in records.iter().zip(magics).enumerate() {
        let framed = CommunityMetadataEnvelopeV1::from_canonical_cbor(&sealed.envelope)?;
        assert_eq!(framed.schema().magic(), *magic, "slot {index}");
        let plaintext = vault.open(sealed)?;
        assert_eq!(plaintext[2..6], magic[..], "slot {index}");
        if (4..10).contains(&index) {
            assert_eq!(plaintext.as_slice(), expected[index - 4].as_slice());
        }
    }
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
/// naming another Observation CPN1, more records than the token counted, a
/// horizon other than the token's, a COA1 of another inventory generation, a
/// head that moved since the CRI1 and a Timeline without pass state.
fn refusals() -> Vec<(Tamper, Error)> {
    let mut all = Vec::from(count_refusals());
    all.extend(publication_refusals());
    all.extend(state_refusals());
    all
}

/// The token's count and horizon and the domain's inventory generation.
fn count_refusals() -> [(Tamper, Error); 3] {
    [
        (
            |_, staged, _| {
                if let Some(minted) = staged.minted.as_mut() {
                    minted.rows += 1;
                }
            },
            Error::InvalidBinding,
        ),
        (
            |_, staged, _| {
                if let Some(minted) = staged.minted.as_mut() {
                    minted.not_after_micros += 1;
                }
            },
            Error::InvalidBinding,
        ),
        (
            |domain, _, _| domain.inventory_generation += 1,
            Error::EvidenceUnavailable,
        ),
    ]
}

/// A publication or token missing, and another Observation CPN1.
fn publication_refusals() -> [(Tamper, Error); 3] {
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
    ]
}

/// A head that moved and a Timeline without pass state.
fn state_refusals() -> [(Tamper, Error); 2] {
    [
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

/// What a CAU1 that is not the batch's changes, one field each: an object row, the
/// `input_identity`, the store incarnation, the Timeline, the generation, the operation,
/// the horizon and a decision row.
fn cau1_refusals() -> [Cau1Tamper; 8] {
    [
        |input| input.object_bindings[0].registration_address = hash(0x5e),
        |input| input.input_identity = hash(0x5f),
        |input| input.store_incarnation[0] ^= 1,
        |input| input.timeline = TimelineId::new(),
        |input| input.generation[0] ^= 1,
        |input| input.operation = CommunityArtifactOperationV1::Control(SECOND),
        |input| input.evidence_not_after_micros -= 1,
        // One decision row keeps the rows ascending; a roster of several would
        // need the row re-sorted.
        |input| input.decision_rows[0].request_digest = hash(0x5d),
    ]
}

/// What the CSB1, CPV1 and CAU1 repeat: the store incarnation, Timeline,
/// generation, operation, `input_identity` and horizon.
type Shared = (
    [u8; 16],
    TimelineId,
    [u8; 16],
    CommunityArtifactOperationV1,
    Hash,
    u64,
);

/// A change to the fields the sealed records repeat.
type SharedTamper = fn(&mut Shared);

/// One change to each field the sealed records repeat.
fn shared_refusals() -> [SharedTamper; 6] {
    [
        |shared| shared.0[0] ^= 1,
        |shared| shared.1 = TimelineId::new(),
        |shared| shared.2[0] ^= 1,
        |shared| shared.3 = CommunityArtifactOperationV1::Control(SECOND),
        |shared| shared.4 = hash(0x5f),
        |shared| shared.5 -= 1,
    ]
}

/// The publication's CSB1 rebuilt with `tamper` applied to its shared fields,
/// beside its own new digest.
fn restamp_scope(
    observation: &mut CommunityObservationPublicationV1,
    tamper: SharedTamper,
) -> TestResult {
    let bytes = observation.evidence.scope_binding.clone();
    let mut input = *CommunityScopeBindingV1::from_canonical_cbor(&bytes)?.as_input();
    let mut shared = (
        input.store_incarnation,
        input.timeline,
        input.generation,
        input.operation,
        input.input_identity,
        input.evidence_not_after_micros,
    );
    tamper(&mut shared);
    (
        input.store_incarnation,
        input.timeline,
        input.generation,
        input.operation,
        input.input_identity,
        input.evidence_not_after_micros,
    ) = shared;
    let rebuilt = CommunityScopeBindingV1::new(input)?;
    observation.evidence.scope_binding = rebuilt.to_canonical_cbor();
    observation.evidence.scope_binding_digest = rebuilt.digest();
    name_scope(observation, rebuilt.digest())?;
    reprovision_union_key(observation)
}

/// The union key provisioned anew over the publication's CSB1 digest and scope members,
/// so that a rebuilt CSB1 is refused by no key check.
fn reprovision_union_key(observation: &mut CommunityObservationPublicationV1) -> TestResult {
    observation.keys.pop();
    push_bound_union_key(observation)
}

/// The publication's CPV1 rebuilt to name the CSB1 `digest`, beside its own
/// new digest.
fn name_scope(observation: &mut CommunityObservationPublicationV1, digest: Hash) -> TestResult {
    let bytes = observation.evidence.provenance.clone();
    let mut input = *CommunityOriginalProvenanceV1::from_canonical_cbor(&bytes)?.as_input();
    input.scope_binding_digest = digest;
    let rebuilt = CommunityOriginalProvenanceV1::new(input)?;
    observation.evidence.provenance = rebuilt.to_canonical_cbor();
    observation.evidence.provenance_digest = rebuilt.digest();
    Ok(())
}

/// [`restamp_scope`] for the CPV1.
fn restamp_provenance(
    observation: &mut CommunityObservationPublicationV1,
    tamper: SharedTamper,
) -> TestResult {
    let bytes = observation.evidence.provenance.clone();
    let mut input = *CommunityOriginalProvenanceV1::from_canonical_cbor(&bytes)?.as_input();
    let mut shared = (
        input.store_incarnation,
        input.timeline,
        input.generation,
        input.operation,
        input.input_identity,
        input.evidence_not_after_micros,
    );
    tamper(&mut shared);
    (
        input.store_incarnation,
        input.timeline,
        input.generation,
        input.operation,
        input.input_identity,
        input.evidence_not_after_micros,
    ) = shared;
    let rebuilt = CommunityOriginalProvenanceV1::new(input)?;
    observation.evidence.provenance = rebuilt.to_canonical_cbor();
    observation.evidence.provenance_digest = rebuilt.digest();
    Ok(())
}

/// A CSB1 or CPV1 whose field is not the batch's refuses, though it is a
/// valid record beside its own digest: the domain's checks of the publication
/// refuse it (`InvalidBinding`) before the extractor reads any record, and
/// the same publication unchanged passes them.
#[test]
fn a_csb1_or_cpv1_that_is_not_the_batchs_refuses_though_its_digest_is_its_own() -> TestResult {
    let restampers: [fn(&mut CommunityObservationPublicationV1, SharedTamper) -> TestResult; 2] =
        [restamp_scope, restamp_provenance];
    for (index, tamper) in shared_refusals().into_iter().enumerate() {
        for restamp in restampers {
            let roster = Roster::release_one()?;
            let rows = roster.rows()?;
            let mut case = Case::new(&roster, &rows)?;
            let (staged, mut observation) = minted(&mut case, &rows, None)?;
            let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
            let domain = &case.domain.world.domain;
            assert!(domain
                .check_publication((&staged, token), (&case.profile, &observation))
                .is_ok());
            restamp(&mut observation, tamper)?;
            let refused = domain.check_publication((&staged, token), (&case.profile, &observation));
            assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
        }
    }
    Ok(())
}

/// A CAU1 whose field is not the batch's refuses, though it is a valid CAU1
/// and the COA1s are staged over its own digest: only the comparison with the
/// batch refuses (`InvalidBinding`), and nothing changes.
#[test]
fn a_cau1_that_is_not_the_batchs_refuses_though_its_coa1s_name_it() -> TestResult {
    for (index, tamper) in cau1_refusals().into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let (sources, mut plan) =
            minting_plan(&mut case, &rows, (None, false), KeyFacts::default())?;
        plan.cau1 = tamper;
        let (staged, observation) = staged_minting(&mut case, &sources, plan)?;
        let publication = publication(&case.profile, &case.policy);
        let domain = &mut case.domain.world.domain;
        let before = (snapshot(domain), registered(domain)?);
        let refused = domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation));
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
        assert_eq!((snapshot(domain), registered(domain)?), before);
    }
    Ok(())
}

/// The CAU1 at the next inventory generation.
fn later_generation(input: &mut CommunityAuthorityEvidenceInputV1) {
    input.inventory_generation += 1;
}

/// The CAU1 at the next inventory generation and with another object row too.
fn later_generation_and_object(input: &mut CommunityAuthorityEvidenceInputV1) {
    later_generation(input);
    input.object_bindings[0].registration_address = hash(0x5e);
}

/// An inventory generation that moved is stale evidence (`EvidenceUnavailable`),
/// whether it is the CAU1's alone or the COA1s' alone, and
/// nothing changes.
#[test]
fn a_cau1_or_coa1s_at_another_inventory_generation_refuse_as_unavailable() -> TestResult {
    let cases = [
        (later_generation as Cau1Tamper, 0),
        (keep as Cau1Tamper, 1),
        (later_generation_and_object as Cau1Tamper, 0),
    ];
    for (index, (cau1, coa1_offset)) in cases.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let (sources, mut plan) =
            minting_plan(&mut case, &rows, (None, false), KeyFacts::default())?;
        (plan.cau1, plan.coa1_offset) = (cau1, coa1_offset);
        let (staged, observation) = staged_minting(&mut case, &sources, plan)?;
        let publication = publication(&case.profile, &case.policy);
        let domain = &mut case.domain.world.domain;
        let before = (snapshot(domain), registered(domain)?);
        let refused = domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation));
        assert_eq!(refused, Err(Error::EvidenceUnavailable), "case {index}");
        assert_eq!((snapshot(domain), registered(domain)?), before);
    }
    Ok(())
}

/// A minting Reserve and its publication, the records staged by another
/// materialization's sources at `generation`.
fn staged_at(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    generation: [u8; 16],
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    let (sources, plan) = minting_plan(case, rows, (None, false), KeyFacts::default())?;
    let later = observed_sources_at(case, rows, (generation, OPERATION))?;
    let (observation, _) = built_publication_by(case, &sources, plan, (&later, CBQ1))?;
    stage_built(case, observation)
}

/// The Reserve that stages `observation`'s materialization.
fn stage_built(
    case: &Case<'_>,
    observation: CommunityObservationPublicationV1,
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    let input = minting_input(case, &observation)?;
    let staged = case.domain.world.domain.stage_reserve(input)?;
    Ok((staged, observation))
}

/// A digest the publication claims for a sealed record, changed alone.
type ClaimTamper = fn(&mut CommunityObservationPublicationV1);

/// The CSB1's, the CPV1's and the CAU1's claimed digest.
const CLAIMS: [ClaimTamper; 3] = [
    |observation| observation.evidence.scope_binding_digest = hash(0x5d),
    |observation| observation.evidence.provenance_digest = hash(0x5d),
    |observation| observation.authority.evidence_digest = hash(0x5d),
];

/// A claimed digest that is not the digest of the sealed record beside it
/// refuses though the record is the batch's.
#[test]
fn a_claimed_digest_that_is_not_its_records_refuses() -> TestResult {
    for (index, tamper) in CLAIMS.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let (_, mut observation) = minted(&mut case, &rows, None)?;
        assert!(check_evidence(&observation, &SealedV1::decode(&observation)?).is_ok());
        tamper(&mut observation);
        let refused = check_evidence(&observation, &SealedV1::decode(&observation)?);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A CAU1 whose digest is its own but that the COA1s do not name refuses.
#[test]
fn a_cau1_that_the_coa1s_do_not_name_refuses_the_evidence() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (_, mut observation) = minted(&mut case, &rows, None)?;
    let (bytes, digest) = other_cau1(&observation.authority.evidence)?;
    observation.authority.evidence = bytes;
    observation.authority.evidence_digest = digest;
    let refused = check_evidence(&observation, &SealedV1::decode(&observation)?);
    assert_eq!(refused, Err(Error::InvalidBinding));
    Ok(())
}

/// A CMI1 of another generation refuses (`InvalidBinding`) though every sealed
/// record and COA1 is the batch's: the records are staged by another
/// materialization's sources at the next generation.
#[test]
fn a_cmi1_of_another_generation_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut later = GENERATION;
    later[0] ^= 1;
    let (staged, observation) = staged_at(&mut case, &rows, later)?;
    let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
    let domain = &case.domain.world.domain;
    let refused = domain.check_publication((&staged, token), (&case.profile, &observation));
    assert_eq!(refused, Err(Error::InvalidBinding));
    Ok(())
}

/// A COV1 whose producer is not the token's Observation CPN1 refuses
/// (`InvalidBinding`): the token and the publication name the next node
/// ordinal together, so the match between them still holds.
#[test]
fn a_cov1_produced_by_another_node_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (mut staged, mut observation) = minted(&mut case, &rows, None)?;
    observation.reference.node_ordinal += 1;
    let token = staged.minted.as_mut().ok_or("a minting Reserve")?;
    token.reference.node_ordinal += 1;
    let domain = &case.domain.world.domain;
    let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
    let refused = domain.check_publication((&staged, token), (&case.profile, &observation));
    assert_eq!(refused, Err(Error::InvalidBinding));
    Ok(())
}

/// A CPV1 that names another CSB1 by digest refuses, though it is a valid
/// record beside its own digest and every shared field is the batch's.
#[test]
fn a_cpv1_naming_another_csb1_refuses_though_its_digest_is_its_own() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, mut observation) = minted(&mut case, &rows, None)?;
    let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
    let domain = &case.domain.world.domain;
    assert!(domain
        .check_publication((&staged, token), (&case.profile, &observation))
        .is_ok());
    name_scope(&mut observation, hash(0x5c))?;
    let refused = domain.check_publication((&staged, token), (&case.profile, &observation));
    assert_eq!(refused, Err(Error::InvalidBinding));
    Ok(())
}

/// A cohort key whose protection ID is another key's refuses (`Conflict`),
/// before anything is published: the failure cohort key's, the pass metadata
/// key's, and one already in the vault.
#[test]
fn a_cohort_key_sharing_an_id_refuses() -> TestResult {
    for index in 0..3 {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let held = case.domain.world.domain.keys.keys().next().copied();
        let id = [Some(FAILURE), Some(METADATA), held][index].ok_or("a vault key")?;
        let (staged, observation) = minted(&mut case, &rows, Some(id))?;
        let publication = publication(&case.profile, &case.policy);
        let domain = &mut case.domain.world.domain;
        let before = (snapshot(domain), registered(domain)?);
        let refused = domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation));
        assert_eq!(refused, Err(Error::Conflict), "case {index}");
        assert_eq!((snapshot(domain), registered(domain)?), before);
    }
    Ok(())
}

/// The catalogue row of the first new record of `observation`, as its own
/// batch would publish it.
fn catalogue_row(
    observation: &CommunityObservationPublicationV1,
) -> Fallible<ArtifactRegistrationCatalogRowV1> {
    let record = observation
        .staged
        .records()
        .first()
        .ok_or("a new record")?
        .protected();
    catalogue_row_of(record)
}

/// The catalogue row of `record`, as a batch that published it would leave it.
fn catalogue_row_of(
    record: &CommunityProtectedRecordV1,
) -> Fallible<ArtifactRegistrationCatalogRowV1> {
    let registration = record.registration();
    ArtifactRegistrationCatalogRowV1::from_persisted(
        community_catalogue_owner_v1(target(), GENERATION)?,
        registration.fields().artifact_class,
        registration.fields().artifact_digest,
        registration.address(),
        record.object().to_vec(),
        registration.canonical_cbor(),
    )
    .map_err(|_| "the catalogue row".into())
}

/// A catalogue `Conflict` inside `publish_reserved_pass`: a row of the
/// materialization's own first record is already catalogued, the checks all
/// pass, and the batch commit refuses. Keys, selection, pass records and
/// sealed records are unchanged, which would not hold if the batch were
/// committed after the infallible commit.
#[test]
fn a_catalogue_conflict_inside_the_publish_changes_nothing() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (ordinal, sources) = burned_sources(&mut case, &rows)?;
    let first = publication_of(&mut case, &sources, plain_plan(ordinal))?;
    let (staged, first) = stage_built(&case, first)?;
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let row = catalogue_row(&first)?;
    domain.store.bind_erasure_rows_for_test(target(), vec![row]);
    let before = (snapshot(domain), registered(domain)?);
    let refused = domain.publish_reserved_pass(&SEAL, staged, publication, Some(first));
    assert_eq!(refused, Err(Error::Conflict));
    assert_eq!((snapshot(domain), registered(domain)?), before);
    assert!(domain.reserve_admissions(target(), OPERATION).is_empty());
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

/// A cut of T's Events publishes a CES1 cohort key besides the union key, and
/// a CES1 an earlier materialization holds is listed without being
/// published: the quote counts the metadata key, the CES1 cohort key and the
/// union key, and the Reserve provisions exactly those and
/// its failure cohort key.
#[test]
fn a_cut_with_events_publishes_its_cohort_keys_and_the_quoted_count() -> TestResult {
    for (retain_first, rows_published) in [(false, 5), (true, 4)] {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let (staged, observation, keys) = minted_over(&mut case, &rows, (None, retain_first))?;
        assert_eq!(keys, 3);
        let publication = publication(&case.profile, &case.policy);
        let domain = &mut case.domain.world.domain;
        let (before, held) = (snapshot(domain), registered(domain)?);
        let key = staged.key;
        let seeded = domain.pass_states[&key.0].registrations.clone();
        domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation))?;
        // The failure cohort key joins the materialization's keys.
        assert_eq!(domain.keys.len() as u64, before.0 as u64 + 1 + keys);
        assert_eq!(registered(domain)?, held + rows_published);
        let published: Vec<Hash> = domain.reserve_publications[&key]
            .admissions
            .iter()
            .map(|admission| admission.as_input().registration_address)
            .collect();
        assert!(!published.is_empty());
        let known = &domain.pass_states[&key.0].registrations;
        assert!(seeded.is_subset(known));
        assert!(published.iter().all(|address| known.contains(address)));
        assert_eq!(known.len(), seeded.len() + published.len());
        // An Abort keeps the observation for a later pass to retain.
        case.domain
            .world
            .domain
            .end_live_call(&SEAL, target(), OPERATION);
        abort(&mut case)??;
        let kept = case.domain.world.domain.registration_closure(key.0);
        assert!(published.iter().all(|address| kept.contains(address)));
    }
    Ok(())
}

/// A retained CES1 is reused only when the horizon its earlier Reserve stored
/// reaches the pass's and is the one the publication claims.
#[test]
fn a_retained_ces_must_reach_the_pass_horizon_its_reserve_stored() -> TestResult {
    let cases = [
        (Some(0), 0, Ok(())),
        (Some(1), 1, Err(Error::EvidenceExpired)),
        (Some(1), 0, Err(Error::InvalidBinding)),
        (Some(0), 1, Err(Error::InvalidBinding)),
        (None, 0, Err(Error::EvidenceUnavailable)),
    ];
    for (index, (stored_shortfall, claimed_shortfall, verdict)) in cases.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let (staged, mut observation, _) = minted_over(&mut case, &rows, (None, true))?;
        let horizon = staged.record.reserved.generation_horizon_micros;
        observation.retained_sources[0].evidence_not_after_micros = horizon - claimed_shortfall;
        let publication = publication(&case.profile, &case.policy);
        let domain = &mut case.domain.world.domain;
        domain.reserve_publications.remove(&(target(), HELD));
        if let Some(shortfall) = stored_shortfall {
            let stored = horizon - shortfall;
            admit_retained(domain, &observation.retained_sources, Some(stored))?;
        }
        let before = (snapshot(domain), registered(domain)?);
        let published = domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation));
        assert_eq!(published, verdict, "case {index}");
        if verdict.is_err() {
            assert_eq!(
                (snapshot(domain), registered(domain)?),
                before,
                "case {index}"
            );
        }
    }
    Ok(())
}

/// A protection that fails midway has used the nonces of its key: the union
/// key is treated as consumed, and a fresh key protects the records again
/// and publishes, while the consumed key never enters the vault.
#[test]
fn a_consumed_cohort_key_is_not_reused_and_a_fresh_key_publishes() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (ordinal, sources) = burned_sources(&mut case, &rows)?;
    let spent = spent_attempt(&case, &sources, ordinal)?;
    let observation = publication_of(&mut case, &sources, plain_plan(ordinal))?;
    let fresh = observation.keys[0]
        .key_intent()
        .as_input()
        .protection_operation_id;
    assert_ne!(fresh, spent);
    let (staged, observation) = stage_built(&case, observation)?;
    let publication = publication(&case.profile, &case.policy);
    let domain = &mut case.domain.world.domain;
    let (before, held) = (snapshot(domain), registered(domain)?);
    domain.publish_reserved_pass(&SEAL, staged, publication, Some(observation))?;
    assert!(domain.keys.contains_key(&fresh));
    assert!(!domain.keys.contains_key(&spent));
    assert_eq!(domain.keys.len(), before.0 + 3);
    assert_eq!(registered(domain)?, held + 3);
    assert_eq!(domain.reserve_admissions(target(), OPERATION).len(), 3);
    Ok(())
}

/// A union key that does not allow the CPE1's kind: the COV1 is protected,
/// the CPE1 is refused, and the key's protection ID is returned.
fn spent_attempt(
    case: &Case<'_>,
    sources: &CommunityObservationSourcesV1,
    ordinal: u64,
) -> Fallible<[u8; 16]> {
    let domain = &case.domain.world.domain;
    let Evidenced { evidence, records } = evidenced(domain, sources, (ordinal, &[]), CBQ1)?;
    let kinds = [
        CommunityArtifactKindV1::PreparedInvocation,
        CommunityArtifactKindV1::ClassificationProof,
    ];
    let bound = (hash(0x44), hash(0x71));
    let mut key = cohort_key(
        sources,
        evidence.scope_binding_digest,
        &kinds,
        (None, bound),
    )?;
    let id = key.key_intent().as_input().protection_operation_id;
    let held = sources.protect_sources(&mut [], &[], COB)?;
    let mut union = CommunityObservationUnionKeyV1 {
        key: &mut key,
        owner_binding_digest: COB,
    };
    let refused = sources.protect_records(&mut union, &evidence, held, &records);
    assert_eq!(refused.err(), Some(Error::InvalidBinding));
    Ok(id)
}

/// A swap of one sealed record of the publication for another valid record of
/// the same family, which hashes to another digest.
fn other_csb1(bytes: &[u8]) -> Fallible<(Zeroizing<Vec<u8>>, Hash)> {
    let record = CommunityScopeBindingV1::from_canonical_cbor(bytes)?;
    let mut input = *record.as_input();
    input.evidence_not_after_micros -= 1;
    let other = CommunityScopeBindingV1::new(input)?;
    Ok((other.to_canonical_cbor(), other.digest()))
}

/// [`other_csb1`] for a CPV1.
fn other_cpv1(bytes: &[u8]) -> Fallible<(Zeroizing<Vec<u8>>, Hash)> {
    let record = CommunityOriginalProvenanceV1::from_canonical_cbor(bytes)?;
    let mut input = *record.as_input();
    input.evidence_not_after_micros -= 1;
    let other = CommunityOriginalProvenanceV1::new(input)?;
    Ok((other.to_canonical_cbor(), other.digest()))
}

/// [`other_csb1`] for a CAU1, with its digest.
fn other_cau1(bytes: &[u8]) -> Fallible<(Zeroizing<Vec<u8>>, Hash)> {
    let record = CommunityAuthorityEvidenceV1::from_canonical_cbor(bytes)?;
    let mut input = record.as_input().clone();
    input.evidence_not_after_micros -= 1;
    let other = CommunityAuthorityEvidenceV1::new(input)?;
    Ok((other.to_canonical_cbor(), other.digest()))
}

/// A change to the publication of a [`Tamper`].
type Change = fn(&mut CommunityObservationPublicationV1);

/// `change` on the publication, if there is one.
fn with_publication(observation: &mut Option<CommunityObservationPublicationV1>, change: Change) {
    if let Some(observation) = observation {
        change(observation);
    }
}

/// The CSB1 bytes of another record, its claimed digest unchanged.
fn csb1_bytes(observation: &mut CommunityObservationPublicationV1) {
    if let Ok((bytes, _)) = other_csb1(&observation.evidence.scope_binding) {
        observation.evidence.scope_binding = bytes;
    }
}

/// The CPV1 bytes of another record, its claimed digest unchanged.
fn cpv1_bytes(observation: &mut CommunityObservationPublicationV1) {
    if let Ok((bytes, _)) = other_cpv1(&observation.evidence.provenance) {
        observation.evidence.provenance = bytes;
    }
}

/// The CAU1 bytes of another record, its claimed digest unchanged.
fn cau1_bytes(observation: &mut CommunityObservationPublicationV1) {
    if let Ok((bytes, _)) = other_cau1(&observation.authority.evidence) {
        observation.authority.evidence = bytes;
    }
}

/// Another CSB1 with its own digest, and the union key provisioned over it.
fn csb1_swapped(observation: &mut CommunityObservationPublicationV1) {
    if let Ok((bytes, digest)) = other_csb1(&observation.evidence.scope_binding) {
        observation.evidence.scope_binding = bytes;
        observation.evidence.scope_binding_digest = digest;
    }
    assert!(reprovision_union_key(observation).is_ok());
}

/// Another CPV1 with its own digest.
fn cpv1_swapped(observation: &mut CommunityObservationPublicationV1) {
    if let Ok((bytes, digest)) = other_cpv1(&observation.evidence.provenance) {
        observation.evidence.provenance = bytes;
        observation.evidence.provenance_digest = digest;
    }
}

/// Another CAU1 with its own digest, which the COA1s do not name.
fn cau1_swapped(observation: &mut CommunityObservationPublicationV1) {
    if let Ok((bytes, digest)) = other_cau1(&observation.authority.evidence) {
        observation.authority.evidence = bytes;
        observation.authority.evidence_digest = digest;
    }
}

/// What refuses a publication whose sealed evidence is not the batch's: a CSB1,
/// a CPV1 or a CAU1 that hashes to another digest than the one beside it, a
/// CAU1 swapped with its digest while the COA1s still name the first, and a
/// CSB1 or a CPV1 swapped with its digest, which the domain's bindings refuse.
fn evidence_refusals() -> [Tamper; 6] {
    [
        |_, _, observation| with_publication(observation, csb1_bytes),
        |_, _, observation| with_publication(observation, cpv1_bytes),
        |_, _, observation| with_publication(observation, csb1_swapped),
        |_, _, observation| with_publication(observation, cpv1_swapped),
        |_, _, observation| with_publication(observation, cau1_bytes),
        |_, _, observation| with_publication(observation, cau1_swapped),
    ]
}

/// Bytes that are no canonical record.
const JUNK: [u8; 1] = [0xff];

/// The CSB1 as junk.
fn junk_csb1(observation: &mut CommunityObservationPublicationV1) {
    observation.evidence.scope_binding = Zeroizing::new(JUNK.to_vec());
}

/// The CPV1 as junk.
fn junk_cpv1(observation: &mut CommunityObservationPublicationV1) {
    observation.evidence.provenance = Zeroizing::new(JUNK.to_vec());
}

/// The CAU1 as junk.
fn junk_cau1(observation: &mut CommunityObservationPublicationV1) {
    observation.authority.evidence = Zeroizing::new(JUNK.to_vec());
}

/// What refuses a publication whose sealed CSB1, CPV1 or CAU1 is not a
/// record: the codec's refusal of those bytes, each alone.
fn junk_refusals() -> [(Tamper, Option<Error>); 3] {
    [
        (
            |_, _, observation| with_publication(observation, junk_csb1),
            CommunityScopeBindingV1::from_canonical_cbor(&JUNK).err(),
        ),
        (
            |_, _, observation| with_publication(observation, junk_cpv1),
            CommunityOriginalProvenanceV1::from_canonical_cbor(&JUNK).err(),
        ),
        (
            |_, _, observation| with_publication(observation, junk_cau1),
            CommunityAuthorityEvidenceV1::from_canonical_cbor(&JUNK).err(),
        ),
    ]
}

/// Sealed evidence that is not the record refuses with the codec's error and
/// changes nothing.
#[test]
fn a_publication_whose_sealed_evidence_is_not_a_record_refuses() -> TestResult {
    for (index, (tamper, codec)) in junk_refusals().into_iter().enumerate() {
        let verdict = codec.ok_or("junk is no record")?;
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

/// Each sealed record and the keys must be the batch's: every swap refuses
/// (`InvalidBinding`) and changes nothing.
#[test]
fn a_publication_whose_evidence_is_not_the_batchs_refuses() -> TestResult {
    for (index, tamper) in evidence_refusals().into_iter().enumerate() {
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
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
        assert_eq!((snapshot(domain), registered(domain)?), before);
    }
    Ok(())
}

/// A cut with a retained CES1: the cohort keys' decisions and the retained
/// CES1's catalogue row are what refuse.
type KeyedRefusal = (KeyFacts, Tamper, Error);

/// What refuses a cut of T's Events whose first CES1 an earlier
/// materialization holds: the cohort keys' decisions and scope, a scope row of another
/// Timeline, and the retained CES1's catalogue row.
fn keyed_refusals() -> Vec<KeyedRefusal> {
    let mut all = key_refusals();
    all.extend(catalogue_refusals());
    all
}

/// No change to the publication.
fn nothing(
    _: &mut MemoryCommunityDomainV1,
    _: &mut CommunityStagedReserveV1,
    _: &mut Option<CommunityObservationPublicationV1>,
) {
}

/// The authority and scope of the keys, each wrong alone.
fn forged_key_facts() -> [KeyFacts; 5] {
    let wrong = hash(0x44);
    let union = community_event_source_authority_digest_v1(&authority_rows()).unwrap_or(wrong);
    [
        KeyFacts {
            ces_authority: Some(union),
            ..KeyFacts::default()
        },
        KeyFacts {
            union_authority: Some(READ_REQUEST),
            ..KeyFacts::default()
        },
        KeyFacts {
            union_authority: Some(wrong),
            ..KeyFacts::default()
        },
        KeyFacts {
            ces_authority: Some(wrong),
            ..KeyFacts::default()
        },
        KeyFacts {
            ces_scope: Some(hash(0x71)),
            ..KeyFacts::default()
        },
    ]
}

/// A key's authority or scope other than its role's, and a scope row of another
/// Timeline.
fn key_refusals() -> Vec<KeyedRefusal> {
    let mut all: Vec<KeyedRefusal> = forged_key_facts()
        .into_iter()
        .map(|keys| (keys, nothing as Tamper, Error::InvalidBinding))
        .collect();
    let moved: Tamper = |_, _, observation| with_publication(observation, move_source_scope);
    all.push((KeyFacts::default(), moved, Error::InvalidBinding));
    all
}

/// The source scope of another Timeline.
fn move_source_scope(observation: &mut CommunityObservationPublicationV1) {
    observation.source_scopes[0].0 = TimelineId::from_ulid(ulid::Ulid::from_bytes([0x79; 16]));
}

/// The retained CES1's edge of another class, of another digest and one nobody
/// catalogued.
fn catalogue_refusals() -> [KeyedRefusal; 3] {
    let facts = KeyFacts::default;
    [
        (
            facts(),
            |_, _, observation| with_publication(observation, edge_class),
            Error::InvalidBinding,
        ),
        (
            facts(),
            |_, _, observation| with_publication(observation, edge_digest),
            Error::InvalidBinding,
        ),
        (
            facts(),
            |_, _, observation| with_publication(observation, edge_address),
            Error::EvidenceUnavailable,
        ),
    ]
}

/// The retained edge's class changed.
fn edge_class(observation: &mut CommunityObservationPublicationV1) {
    observation.retained_sources[0].edge.artifact_class = ErasureArtifactClassV1::ReproManifest;
}

/// The retained edge's digest changed.
fn edge_digest(observation: &mut CommunityObservationPublicationV1) {
    observation.retained_sources[0].edge.artifact_digest = hash(0x31);
}

/// The retained edge's registration address changed.
fn edge_address(observation: &mut CommunityObservationPublicationV1) {
    observation.retained_sources[0].edge.registration_address = hash(0x31);
}

/// Each refusal of a cut with a retained CES1 changes nothing.
#[test]
fn a_cut_publication_with_unbound_keys_or_an_uncatalogued_ces_refuses() -> TestResult {
    for (index, (facts, tamper, verdict)) in keyed_refusals().into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let (mut staged, observation) = minted_keyed(&mut case, &rows, (None, true), facts)?;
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

/// An edge naming the catalogued row's address with one other field.
type EdgeTamper = fn(&mut ArtifactChildEdgeV1);

/// The class alone, then the digest alone, differ from the catalogued row.
const SINGLE_FIELD_EDGES: [EdgeTamper; 2] = [
    |edge| edge.artifact_class = ErasureArtifactClassV1::ReproManifest,
    |edge| edge.artifact_digest = hash(0x31),
];

/// The catalogue check compares the row with the edge field by field: the edge of
/// the catalogued address, differing from the row in only its class and,
/// separately, in only its digest, is refused and changes nothing.
#[test]
fn a_catalogue_row_differing_from_the_edge_in_one_field_refuses() -> TestResult {
    for (index, tamper) in SINGLE_FIELD_EDGES.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let keys = KeyFacts::default();
        let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
        let domain = &case.domain.world.domain;
        assert_eq!(domain.check_catalogued(&staged, &observation), Ok(()));
        tamper(&mut observation.retained_sources[0].edge);
        let before = (snapshot(domain), registered(domain)?);
        let refused = domain.check_catalogued(&staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
        assert_eq!((snapshot(domain), registered(domain)?), before);
    }
    Ok(())
}

/// A retained CES1 nobody catalogued is unavailable evidence even when another
/// retained CES1's row differs from its edge.
#[test]
fn a_missing_catalogue_row_is_unavailable_whatever_the_other_rows_are() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    append_events(&mut case, 2)?;
    let keys = KeyFacts::default();
    let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
    let mut missing = observation.retained_sources[0];
    missing.edge.registration_address = hash(0x31);
    edge_class(&mut observation);
    observation.retained_sources.push(missing);
    let domain = &case.domain.world.domain;
    let refused = domain.check_catalogued(&staged, &observation);
    assert_eq!(refused, Err(Error::EvidenceUnavailable));
    Ok(())
}

/// A key intent allowing `kinds`, bound to `authority` and `scope`.
fn intent_of(
    kinds: &[CommunityArtifactKindV1],
    authority: Hash,
    scope: Hash,
) -> CommunityKeyIntentInputV1 {
    CommunityKeyIntentInputV1 {
        protection_operation_id: [1; 16],
        parent_operation: CommunityArtifactOperationV1::Control([2; 16]),
        timeline: target(),
        generation: GENERATION,
        purpose: CommunityArtifactPurposeV1::ExecutionState,
        scope_set_digest: scope,
        evidence_not_after_micros: HORIZON,
        allowed_record_kinds: kinds
            .iter()
            .fold(CommunityRecordKindsV1::empty(), |allowed, kind| {
                allowed.with(*kind)
            }),
        member_slots: CommunityMemberSlotsV1::empty(),
        material_fingerprint: hash(3),
        authority_request_digest: authority,
    }
}

/// A cohort covering `cover`.
fn cohort_covering(cover: Hash) -> CommunityProtectionCohortV1 {
    CommunityProtectionCohortV1 {
        parent_operation: CommunityArtifactOperationV1::Control([2; 16]),
        timeline: target(),
        generation: GENERATION,
        purpose: CommunityArtifactPurposeV1::ExecutionState,
        scope_set_digest: hash(3),
        scope_cover_digest: cover,
        evidence_not_after_micros: HORIZON,
        allowed_record_kinds: CommunityRecordKindsV1::empty(),
        member_slots: CommunityMemberSlotsV1::empty(),
        authority_request_digest: hash(4),
    }
}

/// What the keys of [`intent_of`] are scoped to.
fn unit_binding() -> BindingV1 {
    BindingV1 {
        store_incarnation: [1; 16],
        timeline: target(),
        generation: GENERATION,
        operation: CommunityArtifactOperationV1::Control([2; 16]),
        input_identity: hash(1),
        not_after_micros: HORIZON,
    }
}

/// Rows of owning Timelines.
type TimelineRows<'a> = &'a [(TimelineId, Hash)];

/// The bindings of two owning Timelines, `rows` and `scopes` theirs.
const fn bindings<'a>(
    expected: &'a BindingV1,
    (rows, scopes): (TimelineRows<'a>, TimelineRows<'a>),
) -> KeyBindingsV1<'a> {
    KeyBindingsV1 {
        union_request: hash(0x93),
        union_scope: hash(0x94),
        union_cover: hash(0x95),
        expected,
        authority_rows: rows,
        source_scopes: scopes,
    }
}

/// Whether a key allowing `kinds` and carrying `values` (decision, scope set, cover) is
/// bound.
fn bound_as(
    bound: &KeyBindingsV1<'_>,
    kinds: &[CommunityArtifactKindV1],
    values: (Hash, Hash, Hash),
) -> bool {
    let (request, scope, cover) = values;
    key_is_bound(
        bound,
        &intent_of(kinds, request, scope),
        &cohort_covering(cover),
    )
}

/// With two owning Timelines a CES1 key is bound by the request and the scope
/// of the same owner and covers that scope, the union key by the union digest,
/// scope set and cover; each role takes only its own values.
#[test]
fn a_cohort_key_is_bound_to_one_owner_and_its_role() {
    let second = TimelineId::from_ulid(ulid::Ulid::from_bytes([0x79; 16]));
    let rows = [(target(), hash(0x91)), (second, hash(0x92))];
    let scopes = [(target(), hash(0x81)), (second, hash(0x82))];
    let expected = unit_binding();
    let bound = bindings(&expected, (&rows, &scopes));
    let ces = |request, scope, cover| bound_as(&bound, &CES_KINDS, (request, scope, cover));
    let union = |request, scope, cover| bound_as(&bound, &UNION_KINDS, (request, scope, cover));
    assert!(ces(hash(0x91), hash(0x81), hash(0x81)));
    assert!(ces(hash(0x92), hash(0x82), hash(0x82)));
    assert!(!ces(hash(0x91), hash(0x82), hash(0x82)));
    assert!(!ces(hash(0x92), hash(0x81), hash(0x81)));
    assert!(!ces(hash(0x93), hash(0x81), hash(0x81)));
    assert!(!ces(hash(0x91), hash(0x81), hash(0x82)));
    assert!(!ces(hash(0x93), hash(0x94), hash(0x95)));
    assert!(union(hash(0x93), hash(0x94), hash(0x95)));
    assert!(!union(hash(0x91), hash(0x94), hash(0x95)));
    assert!(!union(hash(0x93), hash(0x91), hash(0x95)));
    assert!(!union(hash(0x93), hash(0x94), hash(0x91)));
    assert!(!union(hash(0x91), hash(0x81), hash(0x81)));
}

/// A key whose record kinds are not exactly its role's is bound to nothing, though its
/// decision, scope and cover are the role's.
#[test]
fn a_cohort_key_with_other_record_kinds_is_bound_to_nothing() {
    let rows = [(target(), hash(0x91))];
    let scopes = [(target(), hash(0x81))];
    let expected = unit_binding();
    let bound = bindings(&expected, (&rows, &scopes));
    let ces = (hash(0x91), hash(0x81), hash(0x81));
    let union = (hash(0x93), hash(0x94), hash(0x95));
    let wider = |kinds: &[CommunityArtifactKindV1]| {
        [kinds, &[CommunityArtifactKindV1::StateContent]].concat()
    };
    assert!(!bound_as(&bound, &wider(&CES_KINDS), ces));
    assert!(!bound_as(&bound, &wider(&UNION_KINDS), union));
    assert!(!bound_as(&bound, &CES_KINDS[..1], ces));
    assert!(!bound_as(&bound, &UNION_KINDS[..3], union));
}

/// The parent operation, Timeline, generation, horizon, purpose and member slots of a
/// key intent, each changed alone.
fn scope_tampers() -> [fn(&mut CommunityKeyIntentInputV1); 6] {
    [
        |intent| intent.parent_operation = CommunityArtifactOperationV1::Control([3; 16]),
        |intent| intent.timeline = TimelineId::new(),
        |intent| intent.generation[0] ^= 1,
        |intent| intent.evidence_not_after_micros -= 1,
        |intent| intent.purpose = CommunityArtifactPurposeV1::LifecycleControl,
        |intent| {
            intent.member_slots =
                CommunityMemberSlotsV1::new(&[0]).unwrap_or(CommunityMemberSlotsV1::empty());
        },
    ]
}

/// A key that is not scoped to the materialization is bound to nothing, though its
/// role, decision, scope and cover are right.
#[test]
fn a_cohort_key_not_scoped_to_the_materialization_is_bound_to_nothing() {
    let rows = [(target(), hash(0x91))];
    let scopes = [(target(), hash(0x81))];
    let expected = unit_binding();
    let bound = bindings(&expected, (&rows, &scopes));
    let union = intent_of(&UNION_KINDS, hash(0x93), hash(0x94));
    let cover = cohort_covering(hash(0x95));
    assert!(key_is_bound(&bound, &union, &cover));
    for (index, tamper) in scope_tampers().into_iter().enumerate() {
        let mut intent = union;
        tamper(&mut intent);
        assert!(!key_is_bound(&bound, &intent, &cover), "case {index}");
    }
}

/// The check of one publication under its Reserve and profile.
fn check(
    case: &Case<'_>,
    staged: &CommunityStagedReserveV1,
    observation: &CommunityObservationPublicationV1,
) -> Result<Hash, Error> {
    let token = staged.minted.as_ref().ok_or(Error::InvalidBinding)?;
    let domain = &case.domain.world.domain;
    domain.check_publication((staged, token), (&case.profile, observation))
}

/// A materialization of another `M_id` than the Reserve derived refuses though every
/// record, key and CAU1 of it names that other `M_id` consistently.
#[test]
fn a_materialization_under_another_m_id_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let keys = KeyFacts::default();
    let (sources, plan) = minting_plan_under(&mut case, &rows, (None, false), (keys, SECOND))?;
    let (staged, observation) = staged_minting(&mut case, &sources, plan)?;
    assert_ne!(Some(observation.operation_id), staged.materialization_id);
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A CSB1 rebuilt with `change`, the CPV1 renamed to it, each beside its own digest.
fn rebuild_scope(
    observation: &mut CommunityObservationPublicationV1,
    change: fn(&mut CommunityScopeBindingInputV1<'_>),
) -> TestResult {
    let bytes = observation.evidence.scope_binding.clone();
    let mut input = *CommunityScopeBindingV1::from_canonical_cbor(&bytes)?.as_input();
    change(&mut input);
    let rebuilt = CommunityScopeBindingV1::new(input)?;
    observation.evidence.scope_binding = rebuilt.to_canonical_cbor();
    observation.evidence.scope_binding_digest = rebuilt.digest();
    name_scope(observation, rebuilt.digest())?;
    reprovision_union_key(observation)
}

/// A CPV1 rebuilt with `change`, beside its own digest.
fn rebuild_provenance(
    observation: &mut CommunityObservationPublicationV1,
    change: fn(&mut CommunityOriginalProvenanceInputV1<'_>),
) -> TestResult {
    let bytes = observation.evidence.provenance.clone();
    let mut input = *CommunityOriginalProvenanceV1::from_canonical_cbor(&bytes)?.as_input();
    change(&mut input);
    let rebuilt = CommunityOriginalProvenanceV1::new(input)?;
    observation.evidence.provenance = rebuilt.to_canonical_cbor();
    observation.evidence.provenance_digest = rebuilt.digest();
    Ok(())
}

/// A coverage row naming no input the CPV1 lists.
const FOREIGN_COVERAGE: [CommunityScopeCoverageRowV1; 1] = [CommunityScopeCoverageRowV1 {
    typed_input_ref_digest: hash(0x5a),
    scope_set_digest: hash(0x5b),
}];

/// What makes the CSB1 or CPV1 other than the profile's, the quote's or the refs'.
type PassTamper = fn(&mut CommunityObservationPublicationV1) -> TestResult;

/// The source catalogue, the execution profile, the pass quote and the coverage rows.
fn pass_refusals() -> [PassTamper; 4] {
    [
        |observation| rebuild_scope(observation, |input| input.policy_revision = hash(0x5c)),
        |observation| {
            rebuild_provenance(observation, |input| input.rule_bundle_digest = hash(0x5c))
        },
        |observation| rebuild_provenance(observation, |input| input.budget_identity = hash(0x5c)),
        |observation| {
            rebuild_scope(observation, |input| {
                input.coverage_rows = CommunityScopeCoverageRowsV1::from_rows(&FOREIGN_COVERAGE);
            })
        },
    ]
}

/// A CSB1 or CPV1 that carries another source catalogue, execution profile or pass
/// quote than the installed profile's and the Reserve's, or coverage rows that do not
/// name the CPV1's refs, refuses though each is a valid record beside its own digest.
#[test]
fn a_csb1_or_cpv1_that_is_not_the_profiles_or_the_quotes_refuses() -> TestResult {
    for (index, tamper) in pass_refusals().into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let (staged, mut observation) = minted(&mut case, &rows, None)?;
        assert!(check(&case, &staged, &observation).is_ok());
        tamper(&mut observation)?;
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A key of the union role carrying exactly its role's decision, scope set and cover.
fn push_bound_union_key(observation: &mut CommunityObservationPublicationV1) -> TestResult {
    let request = community_event_source_authority_digest_v1(&observation.authority_rows)?;
    let scope = union_scope_of(&observation.evidence)?;
    let cover = observation.evidence.scope_binding_digest;
    let key = cohort_over(
        observation.operation_id,
        cover,
        &UNION_KINDS,
        (None, (request, scope)),
    )?;
    observation.keys.push(key);
    Ok(())
}

/// A second CES1 key for the one source scope, carrying its decision and cover.
fn push_bound_source_key(observation: &mut CommunityObservationPublicationV1) -> TestResult {
    let scope = observation.source_scopes[0].1;
    let key = cohort_over(
        observation.operation_id,
        scope,
        &CES_KINDS,
        (None, (READ_REQUEST, scope)),
    )?;
    observation.keys.push(key);
    Ok(())
}

/// The CSB1's coverage rows rebuilt by `change`, beside their own digest.
fn rewrite_rows(
    observation: &mut CommunityObservationPublicationV1,
    change: impl FnOnce(&mut Vec<CommunityScopeCoverageRowV1>),
) -> TestResult {
    let bytes = observation.evidence.scope_binding.clone();
    let mut input = *CommunityScopeBindingV1::from_canonical_cbor(&bytes)?.as_input();
    let mut rows = input.coverage_rows.iter().collect::<Result<Vec<_>, _>>()?;
    change(&mut rows);
    input.coverage_rows = CommunityScopeCoverageRowsV1::from_rows(&rows);
    install_scope(observation, &CommunityScopeBindingV1::new(input)?)
}

/// The CSB1's scope members rebuilt by `change`, beside their own digest.
fn rewrite_members(
    observation: &mut CommunityObservationPublicationV1,
    change: impl FnOnce(&mut Vec<CommunityScopeMemberV1>),
) -> TestResult {
    let bytes = observation.evidence.scope_binding.clone();
    let mut input = *CommunityScopeBindingV1::from_canonical_cbor(&bytes)?.as_input();
    let mut members = input.scope_members.iter().collect::<Result<Vec<_>, _>>()?;
    change(&mut members);
    input.scope_members = CommunityScopeMembersV1::from_members(&members);
    install_scope(observation, &CommunityScopeBindingV1::new(input)?)
}

/// `rebuilt` as the publication's CSB1, the CPV1 named to it and the union key anew.
fn install_scope(
    observation: &mut CommunityObservationPublicationV1,
    rebuilt: &CommunityScopeBindingV1<'_>,
) -> TestResult {
    observation.evidence.scope_binding = rebuilt.to_canonical_cbor();
    observation.evidence.scope_binding_digest = rebuilt.digest();
    name_scope(observation, rebuilt.digest())?;
    reprovision_union_key(observation)
}

/// The CPV1's typed input refs rebuilt by `change`, beside its own digest.
fn rewrite_refs(
    observation: &mut CommunityObservationPublicationV1,
    change: impl FnOnce(&mut Vec<CommunityTypedInputRefV1<'_>>),
) -> TestResult {
    let bytes = observation.evidence.provenance.clone();
    let mut input = *CommunityOriginalProvenanceV1::from_canonical_cbor(&bytes)?.as_input();
    let mut refs = input
        .source_root_refs
        .iter()
        .collect::<Result<Vec<_>, _>>()?;
    change(&mut refs);
    input.source_root_refs = CommunityTypedInputRefsV1::from_references(&refs);
    let rebuilt = CommunityOriginalProvenanceV1::new(input)?;
    observation.evidence.provenance = rebuilt.to_canonical_cbor();
    observation.evidence.provenance_digest = rebuilt.digest();
    Ok(())
}

/// No coverage rows.
fn drop_rows(rows: &mut Vec<CommunityScopeCoverageRowV1>) {
    rows.clear();
}

/// No typed refs.
fn drop_refs(refs: &mut Vec<CommunityTypedInputRefV1<'_>>) {
    refs.clear();
}

/// What changes the coverage rows or the typed refs of a cut with Events: the rows
/// dropped, the refs dropped, a row's scope and a ref's scope changed.
fn cover_refusals() -> [PassTamper; 4] {
    [
        |observation| rewrite_rows(observation, drop_rows),
        |observation| rewrite_refs(observation, drop_refs),
        |observation| rewrite_rows(observation, |rows| rows[0].scope_set_digest = hash(0x5c)),
        |observation| {
            rewrite_refs(observation, |refs| {
                if let CommunityTypedInputRefV1::Artifact {
                    source_scope_binding_digest,
                    ..
                } = &mut refs[0]
                {
                    *source_scope_binding_digest = hash(0x5c);
                }
            })
        },
    ]
}

/// Coverage rows or typed refs that are not the batch's CES1s and their source scopes
/// refuse though each record is valid beside its own digest.
#[test]
fn coverage_rows_and_refs_that_are_not_the_batchs_sources_refuse() -> TestResult {
    for (index, tamper) in cover_refusals().into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let keys = KeyFacts::default();
        let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
        assert!(check(&case, &staged, &observation).is_ok());
        tamper(&mut observation)?;
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// An empty cut needs its one `SourceGenesis` ref and the empty scope: no refs and no
/// rows refuse.
#[test]
fn an_empty_cut_without_its_genesis_ref_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, mut observation) = minted(&mut case, &rows, None)?;
    assert!(check(&case, &staged, &observation).is_ok());
    rewrite_rows(&mut observation, drop_rows)?;
    rewrite_refs(&mut observation, drop_refs)?;
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// The publication's source scopes made the one-row scope digests of the CSB1's scope
/// members, each under T.
fn sync_source_scopes(observation: &mut CommunityObservationPublicationV1) -> TestResult {
    let bytes = observation.evidence.scope_binding.clone();
    let scope = CommunityScopeBindingV1::from_canonical_cbor(&bytes)?;
    observation.source_scopes = scope
        .as_input()
        .scope_members
        .iter()
        .map(|member| Ok((target(), scope_digest(&[member?])?)))
        .collect::<Fallible<Vec<_>>>()?;
    Ok(())
}

/// A scope member of T under another scope reference.
fn second_member() -> CommunityScopeMemberV1 {
    CommunityScopeMemberV1 {
        scope_reference: hash(0x71),
        source_timeline: target(),
        owner_reference: hash(0x72),
        retention_lease_reference: hash(0x73),
        not_after_micros: HORIZON,
    }
}

/// The digest of the typed ref of the CES1 registered at `address`.
fn ref_digest_at(observation: &CommunityObservationPublicationV1, address: Hash) -> Fallible<Hash> {
    let bytes = observation.evidence.provenance.clone();
    let provenance = CommunityOriginalProvenanceV1::from_canonical_cbor(&bytes)?;
    let refs = provenance
        .as_input()
        .source_root_refs
        .iter()
        .collect::<Result<Vec<_>, _>>()?;
    refs.iter()
        .copied()
        .find(|reference| is_ref_at(reference, address))
        .map(CommunityTypedInputRefV1::digest)
        .ok_or_else(|| "a typed ref of the CES1".into())
}

/// Whether `reference` is the Artifact ref registered at `address`.
fn is_ref_at(reference: &CommunityTypedInputRefV1<'_>, address: Hash) -> bool {
    matches!(
        reference,
        CommunityTypedInputRefV1::Artifact { registration_address, .. }
            if *registration_address == address
    )
}

/// The typed ref of the CES1 registered at `address` under another source scope.
fn rescope_ref(refs: &mut [CommunityTypedInputRefV1<'_>], (address, scope): (Hash, Hash)) {
    for reference in refs {
        if let CommunityTypedInputRefV1::Artifact {
            registration_address,
            source_scope_binding_digest,
            ..
        } = reference
        {
            if *registration_address == address {
                *source_scope_binding_digest = scope;
            }
        }
    }
}

/// The coverage row of the typed ref `old` as the row of `new` under `scope`.
fn rescope_row(rows: &mut [CommunityScopeCoverageRowV1], (old, new, scope): (Hash, Hash, Hash)) {
    for row in rows
        .iter_mut()
        .filter(|row| row.typed_input_ref_digest == old)
    {
        *row = CommunityScopeCoverageRowV1 {
            typed_input_ref_digest: new,
            scope_set_digest: scope,
        };
    }
}

/// The retained CES1 under another source scope: its retained entry, its typed ref and
/// its coverage row follow.
fn move_retained_scope(
    observation: &mut CommunityObservationPublicationV1,
    scope: Hash,
) -> TestResult {
    let address = observation.retained_sources[0].edge.registration_address;
    observation.retained_sources[0].source_scope_binding_digest = scope;
    let old = ref_digest_at(observation, address)?;
    rewrite_refs(observation, |refs| rescope_ref(refs, (address, scope)))?;
    let new = ref_digest_at(observation, address)?;
    rewrite_rows(observation, |rows| {
        rescope_row(rows, (old, new, scope));
        rows.sort_by_key(|row| row.typed_input_ref_digest);
    })
}

/// The Timeline's source scope twice, a fresh CES1's and a retained CES1's, each the
/// one-row digest of a scope member.
fn double_source_scope(observation: &mut CommunityObservationPublicationV1) -> TestResult {
    let member = second_member();
    rewrite_members(observation, move |members| members.push(member))?;
    move_retained_scope(observation, scope_digest(&[member])?)?;
    sync_source_scopes(observation)
}

/// A CSB1 whose scope members are not the source scopes' refuses though the source
/// scopes, the keys and the CES1s agree.
#[test]
fn source_scopes_that_are_not_the_csb1s_members_refuse() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    append_events(&mut case, 2)?;
    let keys = KeyFacts::default();
    let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
    assert!(check(&case, &staged, &observation).is_ok());
    rewrite_members(&mut observation, |members| {
        members[0].scope_reference = hash(0x4d);
    })?;
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A Timeline named twice in the source scopes refuses though the scopes are the CSB1's
/// scope members and the batch's CES1 scopes: a fresh CES1's and a retained CES1's.
#[test]
fn a_timeline_twice_in_the_source_scopes_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    append_events(&mut case, 2)?;
    let keys = KeyFacts::default();
    let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
    assert!(check(&case, &staged, &observation).is_ok());
    double_source_scope(&mut observation)?;
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// Keys without a union key refuse, whether none or only the CES1 key is present.
#[test]
fn a_publication_without_a_union_key_refuses() -> TestResult {
    for (index, keep) in [0_usize, 1].into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let keys = KeyFacts::default();
        let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
        assert!(check(&case, &staged, &observation).is_ok());
        observation.keys.truncate(keep);
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A cut with one Event whose CES1 an earlier materialization holds: it mints no CES1.
fn retained_cut(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<(CommunityStagedReserveV1, CommunityObservationPublicationV1)> {
    append_events(case, 1)?;
    minted_keyed(case, rows, (None, true), KeyFacts::default())
}

/// A scope member of T that no CES1 of the batch has.
fn extra_member(members: &mut Vec<CommunityScopeMemberV1>) {
    members.push(CommunityScopeMemberV1 {
        scope_reference: hash(0x70),
        source_timeline: target(),
        owner_reference: hash(0x71),
        retention_lease_reference: hash(0x72),
        not_after_micros: HORIZON,
    });
}

/// Scopes the batch's CES1s do not have: none though the retained CES1 has one, and a
/// member and source scope though the cut has no CES1.
#[test]
fn source_scopes_that_are_not_the_batchs_ces_scopes_refuse() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, mut retained) = retained_cut(&mut case, &rows)?;
    assert!(check(&case, &staged, &retained).is_ok());
    rewrite_members(&mut retained, Vec::clear)?;
    retained.source_scopes.clear();
    assert_eq!(check(&case, &staged, &retained), Err(Error::InvalidBinding));
    let mut case = Case::new(&roster, &rows)?;
    let (staged, mut empty) = minted(&mut case, &rows, None)?;
    rewrite_members(&mut empty, extra_member)?;
    sync_source_scopes(&mut empty)?;
    assert_eq!(check(&case, &staged, &empty), Err(Error::InvalidBinding));
    Ok(())
}

/// A CES1 key for a Timeline whose CES1s are all retained refuses.
#[test]
fn a_ces_key_for_a_scope_whose_ces_are_all_retained_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, mut observation) = retained_cut(&mut case, &rows)?;
    assert!(check(&case, &staged, &observation).is_ok());
    push_bound_source_key(&mut observation)?;
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A change to a typed input ref.
type RefTamper = fn(&mut CommunityTypedInputRefV1<'_>);

/// The ref of an empty cut as `change` forged it, with its coverage row following.
fn forge_genesis(
    observation: &mut CommunityObservationPublicationV1,
    change: RefTamper,
) -> TestResult {
    rewrite_refs(observation, |refs| change(&mut refs[0]))?;
    let bytes = observation.evidence.provenance.clone();
    let input = *CommunityOriginalProvenanceV1::from_canonical_cbor(&bytes)?.as_input();
    let digest = input
        .source_root_refs
        .iter()
        .next()
        .ok_or("a ref")??
        .digest();
    rewrite_rows(observation, move |rows| {
        rows[0].typed_input_ref_digest = digest;
    })
}

/// The ref of an empty cut as another kind.
fn artifact_ref(reference: &mut CommunityTypedInputRefV1<'_>) {
    *reference = CommunityTypedInputRefV1::Artifact {
        owner_reference: hash(0x5a),
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        artifact_digest: hash(0x5b),
        registration_address: hash(0x5c),
        source_scope_binding_digest: hash(0x5d),
    };
}

/// The genesis ref of an empty cut with another Timeline.
fn genesis_timeline(reference: &mut CommunityTypedInputRefV1<'_>) {
    if let CommunityTypedInputRefV1::SourceGenesis { timeline, .. } = reference {
        *timeline = TimelineId::new();
    }
}

/// The genesis ref of an empty cut with another genesis hash.
fn genesis_hash(reference: &mut CommunityTypedInputRefV1<'_>) {
    if let CommunityTypedInputRefV1::SourceGenesis {
        genesis_chain_hash, ..
    } = reference
    {
        *genesis_chain_hash = hash(0x5c);
    }
}

/// What forges the one ref of an empty cut: another kind, another Timeline and another
/// genesis hash, and a coverage row of another scope.
fn genesis_refusals() -> [PassTamper; 4] {
    [
        |observation| forge_genesis(observation, artifact_ref),
        |observation| forge_genesis(observation, genesis_timeline),
        |observation| forge_genesis(observation, genesis_hash),
        |observation| rewrite_rows(observation, |rows| rows[0].scope_set_digest = hash(0x5c)),
    ]
}

/// The one ref of an empty cut is its Fork root's `SourceGenesis` with the domain's
/// genesis hash and the empty scope: any other kind, field or scope refuses.
#[test]
fn an_empty_cut_with_another_genesis_ref_refuses() -> TestResult {
    for (index, tamper) in genesis_refusals().into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        let (staged, mut observation) = minted(&mut case, &rows, None)?;
        assert!(check(&case, &staged, &observation).is_ok());
        tamper(&mut observation)?;
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A publication of another `M_id` is a misbinding even though a retained CES1 of it is
/// uncatalogued: the publication is tied to the Reserve before the catalogue is read.
#[test]
fn a_publication_of_another_m_id_is_a_misbinding_before_the_catalogue_is_read() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    append_events(&mut case, 2)?;
    let keys = KeyFacts::default();
    let (sources, plan) = minting_plan_under(&mut case, &rows, (None, true), (keys, SECOND))?;
    let (staged, mut observation) = staged_minting(&mut case, &sources, plan)?;
    edge_address(&mut observation);
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// The genesis of a Timeline is its Fork chain root's, whichever Timeline of the chain
/// it is asked of.
#[test]
fn the_genesis_of_a_fork_child_is_its_roots() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let domain = &mut case.domain.world.domain;
    let child = domain.store.fork(target(), Seq::ZERO, "child")?.id();
    let root = domain.genesis_of(target())?;
    assert_eq!(root.0, target());
    assert_eq!(domain.genesis_of(child)?, root);
    Ok(())
}

/// The batch's identity is the logical digest of its one CPE1.
#[test]
fn the_batchs_identity_is_its_cpe1s_logical_digest() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (_, observation) = minted(&mut case, &rows, None)?;
    let proof = cmi1_of(&cmi1_inputs(&observation)?, *b"CPE1")?;
    let identity = proof_identity(&observation);
    assert_eq!(identity, Some(proof.logical_record_digest));
    Ok(())
}

/// The CAU1 with another `input_identity`.
fn forged_identity(input: &mut CommunityAuthorityEvidenceInputV1) {
    input.input_identity = hash(0x5f);
}

/// The `input_identity` of the sealed CSB1 and CPV1 forged.
fn forge_shared_identity(shared: &mut Shared) {
    shared.4 = hash(0x5f);
}

/// An `input_identity` forged alike in the CSB1, the CPV1 and the CAU1 refuses: it is the
/// batch's CPE1's, not what the sealed records agree on.
#[test]
fn an_identity_forged_across_the_sealed_records_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let keys = KeyFacts::default();
    let (sources, mut plan) = minting_plan(&mut case, &rows, (None, false), keys)?;
    plan.cau1 = forged_identity;
    let (staged, mut observation) = staged_minting(&mut case, &sources, plan)?;
    restamp_scope(&mut observation, forge_shared_identity)?;
    restamp_provenance(&mut observation, forge_shared_identity)?;
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A union key with the CES1 key it needs dropped refuses.
#[test]
fn a_publication_without_the_ces_key_it_needs_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    append_events(&mut case, 2)?;
    let keys = KeyFacts::default();
    let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
    assert!(check(&case, &staged, &observation).is_ok());
    observation.keys.remove(0);
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// One new record ending at another horizon than the others and the token refuses on its
/// own: the CES1s are protected under a key that ends earlier than the union key.
#[test]
fn records_ending_at_different_horizons_refuse_the_count() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    append_events(&mut case, 2)?;
    let keys = KeyFacts {
        early_ces: true,
        ..KeyFacts::default()
    };
    let (staged, observation) = minted_keyed(&mut case, &rows, (None, false), keys)?;
    let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
    assert_eq!(
        check_counted(token, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// A key of the presentation-trace purpose, whose records are of the `CausalTrace` class.
fn trace_key(operation: [u8; 16]) -> Fallible<CommunityArtifactProtectorV1> {
    let trace = (CommunityArtifactPurposeV1::PresentationTrace, HORIZON);
    let kinds = [
        CommunityArtifactKindV1::BoundedRecordBundle,
        CommunityArtifactKindV1::ClassificationProof,
    ];
    cohort_with(
        operation,
        hash(0x61),
        trace,
        (&kinds, (None, (hash(0x44), hash(0x45)))),
    )
}

/// The retained entry of a record protected under `key`, and its catalogue row.
fn retained_in_class(
    key: &mut CommunityArtifactProtectorV1,
    template: CommunityRetainedSourceV1,
) -> Fallible<(CommunityRetainedSourceV1, ArtifactRegistrationCatalogRowV1)> {
    let evidence = CommunityRecordEvidenceV1 {
        owner_binding_digest: COB,
        host_provenance_digest: hash(0x46),
        children: &[],
    };
    let record = key.protect(
        CommunityArtifactKindV1::BoundedRecordBundle,
        b"bundle",
        evidence,
    )?;
    let mut fields = record.registration().fields().clone();
    fields.optionality = ArtifactOptionalityV1::Required;
    let registration = ArtifactRegistrationV1::new(fields).map_err(|_| "the registration")?;
    let mut retained = template;
    retained.edge = ArtifactChildEdgeV1 {
        artifact_class: registration.fields().artifact_class,
        artifact_digest: registration.fields().artifact_digest,
        registration_address: registration.address(),
        required: true,
    };
    let row = ArtifactRegistrationCatalogRowV1::from_persisted(
        community_catalogue_owner_v1(target(), GENERATION)?,
        registration.fields().artifact_class,
        registration.fields().artifact_digest,
        registration.address(),
        record.object().to_vec(),
        registration.canonical_cbor(),
    )
    .map_err(|_| "the catalogue row")?;
    Ok((retained, row))
}

/// A retained CES1 catalogued in another class than `TimelineReplay` refuses though its
/// edge names that class and digest.
#[test]
fn a_retained_ces_catalogued_in_another_class_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, mut observation) = retained_cut(&mut case, &rows)?;
    let domain = &mut case.domain.world.domain;
    assert_eq!(domain.check_catalogued(&staged, &observation), Ok(()));
    let mut key = trace_key(observation.operation_id)?;
    let (retained, row) = retained_in_class(&mut key, observation.retained_sources[0])?;
    domain.store.bind_erasure_rows_for_test(target(), vec![row]);
    observation.retained_sources[0] = retained;
    let refused = domain.check_catalogued(&staged, &observation);
    assert_eq!(refused, Err(Error::InvalidBinding));
    Ok(())
}

/// Whether `record` is the CPE1.
fn is_proof(record: &CommunityStagedRecordV1) -> bool {
    CommunityMaterializationV1::from_canonical_cbor(record.materialization())
        .is_ok_and(|cmi| cmi.as_input().record_magic == *b"CPE1")
}

/// The publication's staged records without its CPE1.
fn drop_proof(observation: &mut CommunityObservationPublicationV1) {
    let empty = CommunityStagedObservationV1::from_records(Vec::new());
    let records = std::mem::replace(&mut observation.staged, empty).into_records();
    let kept = records
        .into_iter()
        .filter(|record| !is_proof(record))
        .collect();
    observation.staged = CommunityStagedObservationV1::from_records(kept);
}

/// The publication's staged records with the CPE1 of `other` beside its own.
fn add_proof(
    observation: &mut CommunityObservationPublicationV1,
    other: CommunityObservationPublicationV1,
) {
    let empty = CommunityStagedObservationV1::from_records(Vec::new());
    let mut records = std::mem::replace(&mut observation.staged, empty).into_records();
    records.extend(other.staged.into_records().into_iter().filter(is_proof));
    observation.staged = CommunityStagedObservationV1::from_records(records);
}

/// A batch with no CPE1, or with two, has no identity.
#[test]
fn a_batch_without_exactly_one_cpe1_has_no_identity() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (_, mut none) = minted(&mut case, &rows, None)?;
    drop_proof(&mut none);
    assert_eq!(proof_identity(&none), None);
    let (_, mut two) = minted(&mut case, &rows, None)?;
    let (sources, plan) = minting_plan(&mut case, &rows, (None, false), KeyFacts::default())?;
    add_proof(&mut two, publication_of(&mut case, &sources, plan)?);
    assert_eq!(proof_identity(&two), None);
    Ok(())
}

/// A batch without a CPE1 refuses though its sealed records, keys and counts agree: the
/// identity every sealed record carries is the CPE1's.
#[test]
fn a_batch_without_a_cpe1_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (mut staged, mut observation) = minted(&mut case, &rows, None)?;
    drop_proof(&mut observation);
    let token = staged.minted.as_mut().ok_or("a minting Reserve")?;
    token.rows -= 1;
    assert_eq!(
        check(&case, &staged, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// The first fresh CES1 listed again as a retained one, catalogued as such.
fn repeat_fresh_ces(
    case: &mut Case<'_>,
    observation: &mut CommunityObservationPublicationV1,
) -> TestResult {
    let record = observation.staged.records().first().ok_or("a record")?;
    let fresh = cmi1_of(&cmi1_inputs(observation)?, *b"CES1")?;
    let registration = record.protected().registration();
    let mut entry = observation.retained_sources[0];
    entry.digest = fresh.logical_record_digest;
    entry.source_scope_binding_digest = fresh.scope_binding_digest;
    entry.edge = ArtifactChildEdgeV1 {
        artifact_class: registration.fields().artifact_class,
        artifact_digest: registration.fields().artifact_digest,
        registration_address: registration.address(),
        required: true,
    };
    let row = catalogue_row_of(record.protected())?;
    let store = &mut case.domain.world.domain.store;
    store.bind_erasure_rows_for_test(target(), vec![row]);
    observation.retained_sources.push(entry);
    Ok(())
}

/// A retained entry that repeats another entry, a retained one or a fresh CES1, refuses
/// though the sealed rows and refs name it once.
#[test]
fn a_ces_listed_twice_in_the_batch_refuses() -> TestResult {
    type Repeat = fn(&mut Case<'_>, &mut CommunityObservationPublicationV1) -> TestResult;
    let repeat_retained: Repeat = |_, observation| {
        let entry = observation.retained_sources[0];
        observation.retained_sources.push(entry);
        Ok(())
    };
    let repeats: [Repeat; 2] = [repeat_retained, repeat_fresh_ces];
    for (index, repeat) in repeats.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let keys = KeyFacts::default();
        let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
        assert!(check(&case, &staged, &observation).is_ok());
        repeat(&mut case, &mut observation)?;
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A second union key, or a second CES1 key for one source scope, refuses though each
/// key is bound exactly as its role requires.
#[test]
fn a_second_cohort_key_of_a_role_refuses() -> TestResult {
    let pushes: [PassTamper; 2] = [push_bound_union_key, push_bound_source_key];
    for (index, push) in pushes.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let keys = KeyFacts::default();
        let (staged, mut observation) = minted_keyed(&mut case, &rows, (None, true), keys)?;
        assert!(check(&case, &staged, &observation).is_ok());
        push(&mut observation)?;
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A cohort key whose scope set or cover is not its role's refuses though its decision
/// is: the union key's scope set, the union key's cover and a CES1 key's cover.
#[test]
fn a_cohort_key_with_another_scope_or_cover_refuses() -> TestResult {
    let wrong = Some(hash(0x4c));
    let facts = [
        KeyFacts {
            union_scope: wrong,
            ..KeyFacts::default()
        },
        KeyFacts {
            union_cover: wrong,
            ..KeyFacts::default()
        },
        KeyFacts {
            ces_cover: wrong,
            ..KeyFacts::default()
        },
    ];
    for (index, facts) in facts.into_iter().enumerate() {
        let roster = Roster::release_one()?;
        let rows = roster.rows()?;
        let mut case = Case::new(&roster, &rows)?;
        append_events(&mut case, 2)?;
        let (staged, observation) = minted_keyed(&mut case, &rows, (None, true), facts)?;
        let refused = check(&case, &staged, &observation);
        assert_eq!(refused, Err(Error::InvalidBinding), "case {index}");
    }
    Ok(())
}

/// A record ending at another horizon than the token's refuses on its own.
#[test]
fn a_record_ending_at_another_horizon_than_the_token_refuses() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (mut staged, observation) = minted(&mut case, &rows, None)?;
    let token = staged.minted.as_mut().ok_or("a minting Reserve")?;
    assert_eq!(check_counted(token, &observation), Ok(()));
    token.not_after_micros += 1;
    assert_eq!(
        check_counted(token, &observation),
        Err(Error::InvalidBinding)
    );
    Ok(())
}

/// The decoded CMI1 inputs of the staged records.
fn cmi1_inputs(
    observation: &CommunityObservationPublicationV1,
) -> Fallible<Vec<CommunityMaterializationInputV1>> {
    observation
        .staged
        .records()
        .iter()
        .map(|record| {
            let decoded =
                CommunityMaterializationV1::from_canonical_cbor(record.materialization())?;
            Ok(*decoded.as_input())
        })
        .collect()
}

/// The first CMI1 of the record family `magic`.
fn cmi1_of(
    inputs: &[CommunityMaterializationInputV1],
    magic: [u8; 4],
) -> Fallible<CommunityMaterializationInputV1> {
    let found = inputs.iter().find(|input| input.record_magic == magic);
    Ok(*found.ok_or("a staged record of the family")?)
}

/// The store incarnation, Timeline, generation, horizon and producer of the CPE1's CMI1,
/// each changed alone.
fn cmi1_tampers() -> [fn(&mut CommunityMaterializationInputV1); 5] {
    [
        |input| input.store_incarnation[0] ^= 1,
        |input| input.timeline = TimelineId::new(),
        |input| input.generation[0] ^= 1,
        |input| input.evidence_not_after_micros -= 1,
        |input| input.producer = CommunityProducerBindingV1::Control(hash(0x5f)),
    ]
}

/// A CMI1 binds the store incarnation, Timeline, generation, horizon and producer of
/// the batch: each changed alone is refused.
#[test]
fn a_cmi1_binds_each_field_of_the_batch() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, observation) = minted(&mut case, &rows, None)?;
    let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
    let inputs = cmi1_inputs(&observation)?;
    let proof = cmi1_of(&inputs, *b"CPE1")?;
    let domain = &case.domain.world.domain;
    let operation = observation.operation_id;
    let expected =
        domain.expected_binding((&staged, token), operation, proof.logical_record_digest);
    assert!(inputs
        .iter()
        .all(|input| names_record(input, &expected, token.reference)));
    for (index, tamper) in cmi1_tampers().into_iter().enumerate() {
        let mut input = proof;
        tamper(&mut input);
        assert!(
            !names_record(&input, &expected, token.reference),
            "case {index}"
        );
    }
    Ok(())
}

/// A CMI1's `Control` producer is the batch's `H(CPE1)` and the COV1's producer is the
/// token's Observation CPN1: a forged identity and another node are refused.
#[test]
fn a_cmi1_producer_is_the_batchs_identity_and_node() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let (staged, observation) = minted(&mut case, &rows, None)?;
    let token = staged.minted.as_ref().ok_or("a minting Reserve")?;
    let inputs = cmi1_inputs(&observation)?;
    let (proof, value) = (cmi1_of(&inputs, *b"CPE1")?, cmi1_of(&inputs, *b"COV1")?);
    let domain = &case.domain.world.domain;
    let operation = observation.operation_id;
    let forged = domain.expected_binding((&staged, token), operation, hash(0x5f));
    assert!(!names_record(&proof, &forged, token.reference));
    let expected =
        domain.expected_binding((&staged, token), operation, proof.logical_record_digest);
    let mut other = token.reference;
    other.node_ordinal += 1;
    assert!(names_record(&value, &expected, token.reference));
    assert!(!names_record(&value, &expected, other));
    Ok(())
}

/// The protection IDs of the cohort keys a minting Reserve over a cut with Events
/// published.
pub(super) fn published_key_ids(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
) -> Fallible<Vec<[u8; 16]>> {
    append_events(case, 2)?;
    let (staged, observation, _) = minted_over(case, rows, (None, false))?;
    let ids: Vec<[u8; 16]> = observation
        .keys
        .iter()
        .map(|key| key.key_intent().as_input().protection_operation_id)
        .collect();
    let publication = publication(&case.profile, &case.policy);
    case.domain.world.domain.publish_reserved_pass(
        &SEAL,
        staged,
        publication,
        Some(observation),
    )?;
    Ok(ids)
}

/// An Abort of the pass closes every cohort key its minting Reserve
/// published, so none seals again: the CES1 cohort key and the union
/// key, which stay open until then.
#[test]
fn an_abort_closes_the_cohort_keys_of_the_minted_materialization() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let ids = published_key_ids(&mut case, &rows)?;
    assert_eq!(ids.len(), 2);
    for id in &ids {
        assert!(seals(&mut case, *id)?);
    }
    let domain = &mut case.domain.world.domain;
    domain.end_live_call(&SEAL, target(), OPERATION);
    abort(&mut case)??;
    for id in &ids {
        assert!(!seals(&mut case, *id)?);
    }
    // The failure cohort key is not among the materialization's: it stays
    // open, so the close is of the listed keys alone.
    assert!(seals(&mut case, FAILURE)?);
    Ok(())
}

/// Records tampered by `tamper` are refused by staging before any is protected, so
/// the union key burns no credit.
fn staging_refuses(tamper: fn(&mut CommunityObservationRecordsV1)) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let outcome = staging_outcome(&mut case, &rows, tamper)?;
    assert_eq!(outcome, (Some(Error::InvalidBinding), 0));
    Ok(())
}

/// The refusal of staging the records `tamper` changed, and the credits the union key
/// burned.
fn staging_outcome(
    case: &mut Case<'_>,
    rows: &[CommunityProfileMemberV1<'_>],
    tamper: fn(&mut CommunityObservationRecordsV1),
) -> Fallible<(Option<Error>, u32)> {
    let (ordinal, sources) = burned_sources(case, rows)?;
    let held = sources.protect_sources(&mut [], &[], COB)?;
    let Evidenced {
        evidence,
        mut records,
    } = evidenced(&case.domain.world.domain, &sources, (ordinal, &[]), CBQ1)?;
    tamper(&mut records);
    let mut key = union_key(
        &sources,
        evidence.scope_binding_digest,
        None,
        (hash(0x44), hash(0x71)),
    )?;
    let mut union = CommunityObservationUnionKeyV1 {
        key: &mut key,
        owner_binding_digest: COB,
    };
    let refused = sources.protect_records(&mut union, &evidence, held, &records);
    Ok((refused.err(), key.burned_credits()))
}

/// Staging derives nothing from a claimed digest: the CPE1's digest and the
/// Observation CPN1's reference, each changed alone, refuse before any record
/// is protected, so the union key burns no credit.
#[test]
fn staging_refuses_unsound_digests_before_burning_a_credit() -> TestResult {
    let tampers: [fn(&mut CommunityObservationRecordsV1); 2] = [
        |records| records.source_proof_digest = hash(0x31),
        |records| records.observation_reference.node_ordinal += 1,
    ];
    tampers.into_iter().try_for_each(staging_refuses)
}
