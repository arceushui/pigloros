//! The Commit transaction over a published Reserve: the read-only checks
//! before the writer, the writer's checks in their order, the atomic commit
//! and the retained receipt.

use pos_core::community_lifecycle::{
    CommunityArtifactKindV1, CommunityArtifactOperationV1, CommunityArtifactPurposeV1,
    CommunityBudgetQuoteInputV1, CommunityBudgetQuoteV1, CommunityCarriedEventsV1,
    CommunityClockBoundV1, CommunityClockLatchV1, CommunityCommitV1, CommunityCopyHolderV1,
    CommunityCopyInventoryInputV1, CommunityCopyInventoryV1, CommunityCopyStateV1,
    CommunityCurrentViewInputV1, CommunityCurrentViewV1, CommunityDecisionRowV1,
    CommunityDependencyBundleInputV1, CommunityDependencyBundleV1,
    CommunityDigestListV1 as Digests, CommunityDueMemberBudgetV1, CommunityEvidenceRootsV1,
    CommunityGraphCountsV1, CommunityGraphRootInputV1, CommunityGraphRootV1,
    CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationReferenceV1, CommunityMaterializationV1, CommunityMemberHeadV1,
    CommunityMemberHeadsV1, CommunityMemberProgressInputV1, CommunityMemberProgressV1,
    CommunityMemberSlotsV1, CommunityMetadataSchemaV1 as Schema, CommunityNativeNodeReferenceV1,
    CommunityNativeNodeReferencesV1, CommunityOriginalProvenanceInputV1,
    CommunityOriginalProvenanceV1, CommunityPassFrontierV1, CommunityPassKeyV1,
    CommunityProfileMemberV1, CommunityProgressReferenceV1, CommunityRecordKindsV1,
    CommunityReservationInputV1, CommunityReservationV1, CommunityScopeBindingInputV1,
    CommunityScopeBindingV1, CommunityScopeCoverageRowsV1, CommunityScopeMembersV1,
    CommunitySealedResultInputV1, CommunitySealedResultV1, CommunitySelectedHeadInputV1,
    CommunitySelectedHeadV1, CommunitySelectionInputV1, CommunitySelectionV1,
    CommunitySharedCountsV1, CommunityTimelineFloorV1, CommunityTimelineFloorsV1,
    CommunityTrustViewRowV1, CommunityTypedInputRefsV1,
};
use pos_core::{ErasureArtifactClassV1, Hash, Seq, TimelineId};

use super::super::super::pass_commit::{
    build_commit_records, CommunityCommitFactsV1, CommunityCommitRecordsV1,
};
use super::super::super::pass_record::{
    CommunityPassMemberDigestsV1, CommunityPassStatusV1, CommunityReservedPassV1,
};
use super::super::super::pass_transaction::{community_commit_selection_v1, minted_state_ref};
use super::super::super::private_hash::private_digest;
use super::super::super::protection::{
    CommunityArtifactProtectorV1, CommunityProtectedRecordV1, CommunityProtectionCohortV1,
    CommunityRecordEvidenceV1,
};
use super::super::super::quarantine::current_floor;
use super::super::super::MemoryCommunityDomainV1;
use super::{
    publication, target, Case, Fallible, Roster, TestResult, HORIZON, METADATA, OPERATION, SEAL,
};
use crate::community::{
    CommunityArtifactBatchV1, CommunityCommitAuthorityV1, CommunityCommitEffectsV1,
    CommunityCommitMetadataV1, CommunityCommitPlaintextsV1, CommunityCommitRecordNameV1,
    CommunityPassCommitCallV1, CommunityPassCommitReceiptV1, CommunityPassFinishPlaintextsV1,
    CommunityPassFinishV1, CommunityQuarantineContextV1, CommunityRecordProducerV1,
    CommunitySealInputV1,
};
use crate::community_initialization_fixture::hash;

pub(in crate::community) mod assemble_view;
mod finish;

static STEPS: [Hash; 1] = [hash(0x71)];
static REVISIONS: [Hash; 1] = [hash(0x72)];
static REQUIRED: [Hash; 1] = [hash(0x74)];

/// The writer's time, before the decision bound and the owner result's expiry.
const NOW: u64 = 150;
/// The decision bound of the call.
const BOUND: u64 = 200;
/// When the metadata decision's owner result expires.
const EXPIRES: u64 = 300;

fn row(byte: u8) -> CommunityDecisionRowV1 {
    CommunityDecisionRowV1 {
        decision_digest: hash(byte),
        request_digest: hash(byte + 1),
        leaf_grant_id: hash(byte + 2),
        authority_timeline: target(),
        head_seq: u64::from(byte),
        revocation_epoch: 1,
        policy_revision: hash(byte + 3),
    }
}

const fn graph_counts() -> CommunityGraphCountsV1 {
    CommunityGraphCountsV1 {
        registrations: 4,
        edges: 2,
        keys: 3,
        maximum_depth: 4,
        registration_bytes: 5,
        artifact_bytes: 6,
    }
}

fn head_digest(bytes: &[u8]) -> Hash {
    private_digest(b"PiglorOS.Community.CSH1.v1", &[bytes])
}

fn progress_digest(bytes: &[u8]) -> Hash {
    private_digest(b"PiglorOS.Community.CMS1.v1", &[bytes])
}

fn other_timeline() -> TimelineId {
    TimelineId::from_ulid(ulid::Ulid::from_bytes([0x77; 16]))
}

/// What a fixture varies from the consistent Commit.
#[derive(Clone, Copy)]
struct Spec {
    host_timeline: TimelineId,
    head_timeline: TimelineId,
    head_host_digest: Option<Hash>,
    listed_progress: Option<Hash>,
    sealed_bundle: Option<Hash>,
    sealed_head: Option<Hash>,
    budget_identity: Option<Hash>,
    provenance_scope: Option<Hash>,
    bundle_root: Option<Hash>,
}

impl Spec {
    fn standard() -> Self {
        Self {
            host_timeline: target(),
            head_timeline: target(),
            head_host_digest: None,
            listed_progress: None,
            sealed_bundle: None,
            sealed_head: None,
            budget_identity: None,
            provenance_scope: None,
            bundle_root: None,
        }
    }
}

/// Everything a Commit presents, built over a published Reserve that is then
/// latched Sealed.
struct Presented {
    quote: Vec<u8>,
    scope: Vec<u8>,
    provenance: Vec<u8>,
    sealed: Vec<u8>,
    bundle: Vec<u8>,
    root: Vec<u8>,
    progress: Vec<Vec<u8>>,
    host: Vec<u8>,
    head: Vec<u8>,
    batch: CommunityArtifactBatchV1,
    names: Vec<CommunityCommitRecordNameV1>,
    view: CommunityCurrentViewV1,
    copies: Vec<CommunityCopyInventoryV1>,
    metadata: Option<CommunityCommitMetadataV1>,
    effects: CommunityCommitEffectsV1,
    sealed_digest: Hash,
    evidence_horizon: u64,
    generation: [u8; 16],
    operation: CommunityArtifactOperationV1,
}

impl Presented {
    /// The member progress records as slices.
    fn refs(&self) -> Vec<&[u8]> {
        self.progress.iter().map(Vec::as_slice).collect()
    }

    fn authority(&self) -> CommunityCommitAuthorityV1 {
        CommunityCommitAuthorityV1 {
            execute_rows: vec![row(40), row(20), row(20)],
            source_rows: vec![row(10)],
            metadata: self.metadata,
            recipient_identity_digest: hash(74),
            clock_bound: CommunityClockBoundV1 {
                reservation_id: 1,
                reservation_sample_micros: 100,
                decision_bound_micros: BOUND,
            },
        }
    }

    fn finish<'a>(
        &'a self,
        context: CommunityQuarantineContextV1<'a>,
        progress: &'a [&'a [u8]],
        seal: CommunitySealInputV1<'a>,
    ) -> CommunityPassFinishV1<'a> {
        CommunityPassFinishV1 {
            seal,
            context,
            plaintexts: CommunityPassFinishPlaintextsV1 {
                quote: &self.quote,
                scope_binding: &self.scope,
                provenance: &self.provenance,
                graph_root: &self.root,
                member_progress: progress,
                host_progress: &self.host,
                selected_head: &self.head,
            },
            batch: &self.batch,
            names: &self.names,
            view: &self.view,
            copies: &self.copies,
            authority: self.authority(),
            effects: self.effects.clone(),
            writer_time_micros: NOW,
        }
    }

    fn call<'a>(
        &'a self,
        context: CommunityQuarantineContextV1<'a>,
        progress: &'a [&'a [u8]],
    ) -> CommunityPassCommitCallV1<'a> {
        CommunityPassCommitCallV1 {
            context,
            timeline: target(),
            reservation_operation_id: OPERATION,
            plaintexts: CommunityCommitPlaintextsV1 {
                quote: &self.quote,
                scope_binding: &self.scope,
                provenance: &self.provenance,
                sealed_result: &self.sealed,
                dependency_bundle: &self.bundle,
                graph_root: &self.root,
                member_progress: progress,
                host_progress: &self.host,
                selected_head: &self.head,
            },
            batch: &self.batch,
            names: &self.names,
            view: &self.view,
            copies: &self.copies,
            authority: self.authority(),
            effects: self.effects.clone(),
        }
    }
}

fn placeholder_head_ref() -> CommunityMaterializationReferenceV1 {
    CommunityMaterializationReferenceV1 {
        owner_reference: hash(0x71),
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        object_address: hash(0x72),
        artifact_digest: hash(0x73),
        registration_address: hash(0x74),
        attestation_address: hash(0x75),
    }
}

/// Up to two protected records of the pass.
fn records(
    generation: [u8; 16],
    parent: CommunityArtifactOperationV1,
    count: usize,
) -> Fallible<Vec<CommunityProtectedRecordV1>> {
    let mut protector = CommunityArtifactProtectorV1::provision(
        &SEAL,
        CommunityProtectionCohortV1 {
            parent_operation: parent,
            timeline: target(),
            generation,
            purpose: CommunityArtifactPurposeV1::ExecutionState,
            scope_set_digest: hash(40),
            scope_cover_digest: hash(41),
            evidence_not_after_micros: HORIZON,
            allowed_record_kinds: CommunityRecordKindsV1::empty()
                .with(CommunityArtifactKindV1::BoundedRecordBundle)
                .with(CommunityArtifactKindV1::ClassificationProof),
            member_slots: CommunityMemberSlotsV1::empty(),
            authority_request_digest: hash(42),
        },
    )?;
    let evidence = CommunityRecordEvidenceV1 {
        owner_binding_digest: hash(43),
        host_provenance_digest: hash(44),
        children: &[],
    };
    [b"bundle-a".as_slice(), b"bundle-b".as_slice()]
        .into_iter()
        .take(count)
        .map(|plaintext| {
            protector
                .protect(
                    CommunityArtifactKindV1::BoundedRecordBundle,
                    plaintext,
                    evidence,
                )
                .map_err(Into::into)
        })
        .collect()
}

/// The names of the batch's records: one state revision per due member,
/// each produced by a node.
fn names(incarnation: [u8; 16], states: &[Hash]) -> Vec<CommunityCommitRecordNameV1> {
    states
        .iter()
        .zip(80_u8..)
        .map(|(state, byte)| {
            let node = CommunityNativeNodeReferenceV1 {
                store_incarnation: incarnation,
                producer_ordinal: 9,
                node_ordinal: u32::from(byte),
                node_digest: hash(byte),
            };
            CommunityCommitRecordNameV1::new(
                *b"CSR1",
                *state,
                8,
                (CommunityRecordProducerV1::Node(node), hash(60)),
            )
        })
        .collect()
}

/// A batch of fresh records of the pass in `generation`, one per name.
fn fresh_batch(
    presented: &Presented,
    generation: [u8; 16],
    (root, closure): (Option<Hash>, Vec<Hash>),
) -> Fallible<CommunityArtifactBatchV1> {
    Ok(CommunityArtifactBatchV1::assembled_for_test(
        (target(), generation),
        records(
            presented.generation,
            presented.operation,
            presented.names.len(),
        )?,
        root,
        closure,
    ))
}

fn progress_bytes(binding: Hash, state_revision: Hash) -> Fallible<Vec<u8>> {
    Ok(
        CommunityMemberProgressV1::new(CommunityMemberProgressInputV1 {
            member_binding_digest: binding,
            state_revision_digest: state_revision,
            last_step_simulation_time: Some(40),
            forwarded_cursor: Seq::from_u64(3),
            carried_events: CommunityCarriedEventsV1::from_events(&[]),
            step_chain: CommunityProgressReferenceV1::None,
            history_input: CommunityProgressReferenceV1::None,
        })?
        .to_canonical_cbor()
        .to_vec(),
    )
}

fn host_bytes(timeline: TimelineId, generation: [u8; 16]) -> Fallible<(Vec<u8>, Hash)> {
    let host = CommunityHostProgressV1::new(timeline, generation, Some(4), Some(40))?;
    Ok((host.to_canonical_cbor(), host.digest()))
}

fn head_bytes(
    (timeline, generation): (TimelineId, [u8; 16]),
    (frontier, host_progress_digest): (CommunityPassFrontierV1, Hash),
    (mut members, profile_digest): (Vec<CommunityMemberHeadV1>, Hash),
) -> Fallible<Vec<u8>> {
    members.sort_by_key(|member| *member.member_binding_digest.as_bytes());
    Ok(CommunitySelectedHeadV1::new(CommunitySelectedHeadInputV1 {
        timeline,
        generation,
        frontier,
        member_heads: CommunityMemberHeadsV1::from_members(&members),
        event_logical_head: Seq::from_u64(1),
        profile_digest,
        host_progress_digest,
    })?
    .to_canonical_cbor()
    .to_vec())
}

/// Publish the Reserve and present a consistent Commit over it, with the
/// pass Sealed.
fn ready(case: &mut Case<'_>) -> Fallible<Presented> {
    publish(case)?;
    build(case, &Spec::standard())
}

fn publish(case: &mut Case<'_>) -> TestResult {
    let staged = case.stage(OPERATION)?;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    Ok(())
}

/// The state revision of the member of roster index `index`.
fn state_of(index: usize) -> Hash {
    hash(81 + 2 * u8::try_from(index).unwrap_or(0))
}

/// The records the builder derives for `presented`.
fn derived_records(case: &Case<'_>, presented: &Presented) -> Fallible<CommunityCommitRecordsV1> {
    let domain = &case.domain.world.domain;
    let reserved = &domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?
        .reserved;
    let refs = presented.refs();
    let call = presented.call(publication(&case.profile, &case.policy).context, &refs);
    let mut rows = call.authority.execute_rows.clone();
    rows.extend_from_slice(&call.authority.source_rows);
    rows.push(call.authority.metadata.ok_or("metadata")?.row);
    Ok(build_commit_records(
        &SEAL,
        &CommunityCommitFactsV1 {
            store_incarnation: domain.store_incarnation,
            reservation: reserved.reservation,
            sealed_result_digest: presented.sealed_digest,
            selected_head_digest: head_digest(&presented.head),
            dependency_bundle_digest: CommunitySealedResultV1::from_canonical_cbor(
                &presented.sealed,
            )?
            .as_input()
            .dependency_bundle_digest,
            inventory_generation: domain.inventory_generation,
            decision_rows: rows,
            current_view_digest: presented.view.digest(),
            recipient_identity_digest: call.authority.recipient_identity_digest,
            clock_bound: call.authority.clock_bound,
            generation_horizon_micros: reserved.generation_horizon_micros,
        },
        presented.batch.records(),
        &presented.names,
    )?)
}

/// The materialization reference of the state revision of roster member
/// `index` that the Commit mints.
fn minted_ref_of(
    case: &Case<'_>,
    presented: &Presented,
    index: usize,
) -> Fallible<CommunityMaterializationReferenceV1> {
    minted_state_ref(&derived_records(case, presented)?, state_of(index))
        .ok_or_else(|| "no state revision".into())
}

/// The head ref the Commit leaves, as the builder derives it.
fn head_ref_of(
    case: &Case<'_>,
    presented: &Presented,
) -> Fallible<CommunityMaterializationReferenceV1> {
    let domain = &case.domain.world.domain;
    let invokes_first = domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?
        .reserved
        .members
        .first()
        .is_some_and(|member| member.roster_index == 0);
    if invokes_first {
        minted_ref_of(case, presented, 0)
    } else {
        Ok(current_head_ref(case)?)
    }
}

fn current_head_ref(case: &Case<'_>) -> Fallible<CommunityMaterializationReferenceV1> {
    Ok(case
        .domain
        .world
        .domain
        .agreed_view(target())
        .ok_or("view")?
        .head_ref)
}

fn build(case: &mut Case<'_>, spec: &Spec) -> Fallible<Presented> {
    let profile_digest = case.profile.digest();
    let domain = &mut case.domain.world.domain;
    let reserved = &domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?
        .reserved;
    let reservation = reserved.reservation;
    let members = reserved.members.clone();
    let generation = reservation.pass_key.generation();
    let incarnation = domain.store_incarnation;
    let operation = CommunityArtifactOperationV1::Pass(reservation.pass_key);

    let parts = sealed_parts(spec, (&reservation, incarnation), profile_digest, &members)?;
    let (view, batch, copies) =
        domain_parts(domain, (generation, operation, members.len()), &parts)?;
    let mut presented = Presented {
        quote: parts.quote.0,
        scope: parts.scope.0,
        provenance: parts.provenance.0,
        sealed: parts.sealed.0,
        bundle: parts.bundle,
        root: parts.root.0,
        progress: parts.progress,
        host: parts.host,
        head: parts.head,
        batch,
        names: names(
            incarnation,
            &members
                .iter()
                .map(|member| state_of(member.roster_index))
                .collect::<Vec<_>>(),
        ),
        view,
        copies,
        metadata: Some(CommunityCommitMetadataV1 {
            row: row(30),
            expires_at_micros: EXPIRES,
        }),
        effects: default_effects(),
        sealed_digest: parts.sealed.1,
        evidence_horizon: reservation.evidence_not_after_micros,
        generation,
        operation,
    };
    presented.effects.head_ref = head_ref_of(case, &presented)?;
    Ok(presented)
}

/// The encodings a Commit presents that do not depend on the domain.
struct SealedParts {
    quote: Encoded,
    scope: Encoded,
    provenance: Encoded,
    progress: Vec<Vec<u8>>,
    host: Vec<u8>,
    head: Vec<u8>,
    root: Encoded,
    bundle: Vec<u8>,
    sealed: Encoded,
}

fn sealed_parts(
    spec: &Spec,
    (reservation, incarnation): (&CommunityReservationInputV1, [u8; 16]),
    profile_digest: Hash,
    members: &[CommunityPassMemberDigestsV1],
) -> Fallible<SealedParts> {
    let pass_key = reservation.pass_key;
    let generation = pass_key.generation();
    let operation = CommunityArtifactOperationV1::Pass(pass_key);
    let (quote, scope, provenance) =
        documents(spec, (incarnation, generation, operation), profile_digest)?;
    let (progress, listed, heads) = member_progress(members, spec.listed_progress)?;
    let (host, head) = selected_head(
        spec,
        (generation, pass_key),
        (heads, reservation.profile_digest),
    )?;
    let (root, bundle, sealed) = sealed_chain(spec, (reservation, incarnation), (&head, &listed))?;
    Ok(SealedParts {
        quote,
        scope,
        provenance,
        progress,
        host,
        head,
        root,
        bundle,
        sealed,
    })
}

/// The host progress and the selected head over the member heads.
fn selected_head(
    spec: &Spec,
    (generation, pass_key): ([u8; 16], CommunityPassKeyV1),
    (heads, profile_digest): (Vec<CommunityMemberHeadV1>, Hash),
) -> Fallible<(Vec<u8>, Vec<u8>)> {
    let (host, host_digest) = host_bytes(spec.host_timeline, generation)?;
    let head = head_bytes(
        (spec.head_timeline, generation),
        (
            frontier_of(spec, pass_key),
            spec.head_host_digest.unwrap_or(host_digest),
        ),
        (heads, profile_digest),
    )?;
    Ok((host, head))
}

fn frontier_of(spec: &Spec, pass_key: CommunityPassKeyV1) -> CommunityPassFrontierV1 {
    if spec.head_timeline == target() {
        CommunityPassFrontierV1::Committed(pass_key)
    } else {
        CommunityPassFrontierV1::Initial
    }
}

type DomainParts = (
    CommunityCurrentViewV1,
    CommunityArtifactBatchV1,
    Vec<CommunityCopyInventoryV1>,
);

/// The view, batch and copies over the domain, with the pass latched Sealed.
fn domain_parts(
    domain: &mut MemoryCommunityDomainV1,
    (generation, operation, members): ([u8; 16], CommunityArtifactOperationV1, usize),
    parts: &SealedParts,
) -> Fallible<DomainParts> {
    let view = current_view(domain, generation)?;
    let batch = CommunityArtifactBatchV1::assembled_for_test(
        (target(), generation),
        records(generation, operation, members)?,
        Some(parts.root.1),
        vec![hash(0x78)],
    );
    let copies = copy_rows(operation, generation)?;
    seal_pass_record(domain, parts)?;
    Ok((view, batch, copies))
}

/// A canonical encoding and its digest.
type Encoded = (Vec<u8>, Hash);

/// The budget quote, scope binding and provenance of the pass.
fn documents(
    spec: &Spec,
    (incarnation, generation, operation): ([u8; 16], [u8; 16], CommunityArtifactOperationV1),
    profile_digest: Hash,
) -> Fallible<(Encoded, Encoded, Encoded)> {
    let quote = CommunityBudgetQuoteV1::new(CommunityBudgetQuoteInputV1 {
        timeline: target(),
        generation,
        profile_digest,
        prior_shared_counts: CommunitySharedCountsV1::default(),
        due_members: vec![CommunityDueMemberBudgetV1 {
            member_binding_digest: hash(100),
            negotiated_tuple_digest: hash(88),
        }],
        maximum_required_nodes: 0,
        maximum_required_edges: 0,
        maximum_required_bytes: 16_384,
    })?;
    let scope = CommunityScopeBindingV1::new(CommunityScopeBindingInputV1 {
        store_incarnation: incarnation,
        timeline: target(),
        generation,
        operation,
        input_identity: hash(0x91),
        coverage_rows: CommunityScopeCoverageRowsV1::from_rows(&[]),
        scope_members: CommunityScopeMembersV1::from_members(&[]),
        policy_revision: hash(91),
        evidence_not_after_micros: HORIZON,
    })?;
    let provenance = CommunityOriginalProvenanceV1::new(CommunityOriginalProvenanceInputV1 {
        store_incarnation: incarnation,
        timeline: target(),
        generation,
        operation,
        input_identity: hash(0x91),
        scope_binding_digest: spec.provenance_scope.unwrap_or_else(|| scope.digest()),
        source_root_refs: CommunityTypedInputRefsV1::from_references(&[]),
        rule_bundle_digest: hash(92),
        budget_identity: spec.budget_identity.unwrap_or_else(|| quote.digest()),
        evidence_not_after_micros: HORIZON,
    })?;
    Ok((
        (quote.to_canonical_cbor().to_vec(), quote.digest()),
        (scope.to_canonical_cbor().to_vec(), scope.digest()),
        (provenance.to_canonical_cbor().to_vec(), provenance.digest()),
    ))
}

/// The progress bytes, their digests and the member heads they give.
type MemberProgress = (Vec<Vec<u8>>, Vec<Hash>, Vec<CommunityMemberHeadV1>);

fn member_progress(
    members: &[CommunityPassMemberDigestsV1],
    first_listed: Option<Hash>,
) -> Fallible<MemberProgress> {
    let progress = members
        .iter()
        .map(|member| progress_bytes(member.cmb1_digest, state_of(member.roster_index)))
        .collect::<Fallible<Vec<_>>>()?;
    let mut listed: Vec<Hash> = progress
        .iter()
        .map(|bytes| progress_digest(bytes))
        .collect();
    let heads = members
        .iter()
        .zip(&listed)
        .map(|(member, digest)| CommunityMemberHeadV1 {
            member_binding_digest: member.cmb1_digest,
            member_progress_digest: *digest,
        })
        .collect();
    if let Some(first) = listed.first_mut() {
        *first = first_listed.unwrap_or(*first);
    }
    Ok((progress, listed, heads))
}

/// The graph root, dependency bundle and sealed result over the head.
fn sealed_chain(
    spec: &Spec,
    (reservation, incarnation): (&CommunityReservationInputV1, [u8; 16]),
    (head, listed): (&[u8], &[Hash]),
) -> Fallible<(Encoded, Vec<u8>, Encoded)> {
    let pass_key = reservation.pass_key;
    let generation = pass_key.generation();
    let roots = [CommunityNativeNodeReferenceV1 {
        store_incarnation: incarnation,
        producer_ordinal: reservation.native_producer_ordinal,
        node_ordinal: 17,
        node_digest: hash(0xc0),
    }];
    let root = CommunityGraphRootV1::new(CommunityGraphRootInputV1 {
        store_incarnation: incarnation,
        timeline: target(),
        generation,
        profile_digest: reservation.profile_digest,
        selected_head_digest: head_digest(head),
        roots: CommunityNativeNodeReferencesV1::from_references(&roots),
        graph_counts: graph_counts(),
        evidence_not_after_micros: reservation.evidence_not_after_micros,
    })?;
    let bundle = CommunityDependencyBundleV1::new(CommunityDependencyBundleInputV1 {
        pass_key,
        native_producer_ordinal: reservation.native_producer_ordinal,
        graph_root_digest: spec.bundle_root.unwrap_or_else(|| root.digest()),
        factual_binding: None,
        required_node_digests: Digests::from_digests(&REQUIRED),
        optional_evidence_roots: CommunityEvidenceRootsV1 {
            presentation_trace: None,
            replay_recording: Some(hash(0x63)),
        },
        shared_counts: CommunitySharedCountsV1::default(),
        graph_counts: graph_counts(),
        evidence_not_after_micros: reservation.evidence_not_after_micros,
    })?;
    let sealed = CommunitySealedResultV1::new(CommunitySealedResultInputV1 {
        pass_key,
        reservation_digest: CommunityReservationV1::new(*reservation)?.digest(),
        invocation_step_digests: Digests::from_digests(&STEPS),
        event_draft_vector_digest: hash(0x60),
        event_draft_manifest_digest: hash(0x61),
        new_revision_digests: Digests::from_digests(&REVISIONS),
        new_member_progress_digests: Digests::from_digests(listed),
        candidate_head_digest: spec.sealed_head.unwrap_or_else(|| head_digest(head)),
        dependency_bundle_digest: spec.sealed_bundle.unwrap_or_else(|| bundle.digest()),
        annotation_manifest_digest: None,
        replay_recording_digest: hash(0x63),
        evidence_not_after_micros: reservation.evidence_not_after_micros,
    })?;
    Ok((
        (root.to_canonical_cbor().to_vec(), root.digest()),
        bundle.to_canonical_cbor().to_vec(),
        (sealed.to_canonical_cbor().to_vec(), sealed.digest()),
    ))
}

/// The pass's current view of the domain.
fn current_view(
    domain: &MemoryCommunityDomainV1,
    generation: [u8; 16],
) -> Fallible<CommunityCurrentViewV1> {
    let incarnation = domain.store_incarnation;
    let selected = domain.agreed_view(target()).copied().ok_or("view")?;
    Ok(CommunityCurrentViewV1::new(CommunityCurrentViewInputV1 {
        store_incarnation: incarnation,
        timeline: target(),
        generation,
        inventory_generation: domain.inventory_generation,
        frontier: selected.frontier,
        selected_head: Some(selected.head_ref),
        scope_rows: Vec::new(),
        authority_rows: Vec::new(),
        trust_rows: vec![CommunityTrustViewRowV1 {
            scope: "pigloros.trust".to_owned(),
            plugin_id: "pigloros.plugin".to_owned(),
            policy_digest: hash(0x21),
            policy_floor: 0,
            release_floor: 0,
            highest_trusted_utc_second: 0,
            active_manifest_digest: hash(0x22),
            active_release_digest: hash(0x23),
        }],
        key_rows: Vec::new(),
        clock_latch: CommunityClockLatchV1 {
            overrun_count: 0,
            latched: false,
        },
    })?)
}

/// The copy rows a Commit presents.
fn copy_rows(
    operation: CommunityArtifactOperationV1,
    generation: [u8; 16],
) -> Fallible<Vec<CommunityCopyInventoryV1>> {
    Ok(vec![CommunityCopyInventoryV1::new(
        CommunityCopyInventoryInputV1 {
            copy_id: [7; 16],
            revision: 2,
            predecessor: Some(hash(7)),
            parent_operation: operation,
            timeline: target(),
            generation,
            holder: CommunityCopyHolderV1::RetiredCell,
            holder_digest: hash(0x40),
            purpose: CommunityArtifactPurposeV1::ExecutionState,
            scope_set_digest: hash(0x41),
            object_commitment: None,
            state: CommunityCopyStateV1::DisposalPending,
            deadline_micros: HORIZON,
        },
    )?])
}

/// The effects a Commit declares, before the head ref is known.
fn default_effects() -> CommunityCommitEffectsV1 {
    CommunityCommitEffectsV1 {
        graph: graph_counts(),
        additions: CommunitySharedCountsV1::default(),
        annotations: 0,
        closure: Vec::new(),
        observation: None,
        scope_rows: Vec::new(),
        head_ref: placeholder_head_ref(),
        host_tick: 4,
    }
}

/// Latch the pass Sealed over the presented quote, scope binding, provenance
/// and sealed result, as the Reserve and Seal leave it.
fn seal_pass_record(domain: &mut MemoryCommunityDomainV1, parts: &SealedParts) -> TestResult {
    let record = domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?;
    record.reserved.cbq1_digest = parts.quote.1;
    record.reserved.csb1_digest = parts.scope.1;
    record.reserved.cpv1_digest = parts.provenance.1;
    record.sealed_result_digest = Some(parts.sealed.1);
    record.status = CommunityPassStatusV1::Sealed;
    Ok(())
}

/// Stage `presented` against the case.
fn stage(case: &Case<'_>, presented: &Presented) -> Result<(), Error> {
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    case.domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))
        .map(|_| ())
}

/// Stage and commit `presented` at `time`, holding the context.
fn commit_at(
    case: &mut Case<'_>,
    presented: &Presented,
    time: u64,
) -> Fallible<Result<CommunityPassCommitReceiptV1, Error>> {
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    Ok(domain.commit_staged_pass(&SEAL, &held, staged, time))
}

/// Everything a refused Commit must leave alone.
type Snapshot = (
    u64,
    Option<Hash>,
    Option<CommunityPassStatusV1>,
    usize,
    usize,
);

fn snapshot(domain: &MemoryCommunityDomainV1) -> Snapshot {
    (
        domain.inventory_generation,
        domain.selection.as_ref().map(|(_, sealed)| sealed.address),
        domain.pass_status(target(), OPERATION),
        domain.pending_reservations.len(),
        domain.pass_commits.len(),
    )
}

/// Rewrite T's floor in the selection the domain holds and seal it again
/// under the pass metadata key.
fn rewrite_selection(
    domain: &mut MemoryCommunityDomainV1,
    context: CommunityQuarantineContextV1<'_>,
    rewrite: impl FnOnce(&mut CommunityTimelineFloorV1<'_>),
) -> TestResult {
    let (anchor, bytes) = rewritten(domain, context, rewrite)?;
    reseal(domain, anchor, &bytes)
}

/// The floors with `rewrite` applied to the Timeline's row.
fn floors_with<'a>(
    floors: &CommunityTimelineFloorsV1<'a>,
    rewrite: impl FnOnce(&mut CommunityTimelineFloorV1<'_>),
) -> Fallible<Vec<CommunityTimelineFloorV1<'a>>> {
    let mut rows = floors.iter().collect::<Result<Vec<_>, Error>>()?;
    rewrite(
        rows.iter_mut()
            .find(|floor| floor.timeline == target())
            .ok_or("floor")?,
    );
    Ok(rows)
}

/// The anchor and the encoded successor selection.
type Rewritten = ((TimelineId, [u8; 16]), Vec<u8>);

/// The selection with `rewrite` applied, as the anchor and encoded bytes.
fn rewritten(
    domain: &MemoryCommunityDomainV1,
    context: CommunityQuarantineContextV1<'_>,
    rewrite: impl FnOnce(&mut CommunityTimelineFloorV1<'_>),
) -> Fallible<Rewritten> {
    let (anchor, current, _) = domain.read_selection(context)?;
    let selection = CommunitySelectionV1::from_canonical_cbor(&current)?;
    let fields = selection.as_input();
    let floors = floors_with(&fields.timeline_floors, rewrite)?;
    let successor = CommunitySelectionV1::new(CommunitySelectionInputV1 {
        store_incarnation: fields.store_incarnation,
        installed_catalogue_digest: fields.installed_catalogue_digest,
        native_profile_digest: fields.native_profile_digest,
        highest_native_producer_ordinal: fields.highest_native_producer_ordinal,
        timeline_floors: CommunityTimelineFloorsV1::from_floors(&floors),
        metadata_not_after_micros: fields.metadata_not_after_micros,
    })?;
    let encoded = successor.to_canonical_cbor().to_vec();
    Ok((anchor, encoded))
}

/// Seal `bytes` as the domain's selection under the metadata key.
fn reseal(
    domain: &mut MemoryCommunityDomainV1,
    anchor: (TimelineId, [u8; 16]),
    bytes: &[u8],
) -> TestResult {
    let scope = super::super::reserve_scope(
        domain.store_incarnation,
        (anchor.0, anchor.1),
        domain.keys.get(&METADATA).ok_or("key")?,
        HORIZON,
    )?;
    let sealed = domain
        .keys
        .get_mut(&METADATA)
        .ok_or("key")?
        .seal(&scope, Schema::Csi1, bytes)?;
    domain.selection = Some((METADATA, sealed));
    Ok(())
}

fn refused(case: &Case<'_>, presented: &Presented) -> Option<Error> {
    stage(case, presented).err()
}

/// The records the Commit sealed, in sealing order.
fn assert_sealed_records(domain: &MemoryCommunityDomainV1, presented: &Presented) -> TestResult {
    let records = domain.commit_records(target(), OPERATION)?;
    let members = presented.progress.len();
    let mut expected = vec![
        Schema::Cbq1,
        Schema::Csb1,
        Schema::Cpv1,
        Schema::Cps1,
        Schema::Cpd1,
        Schema::Cgr1,
    ];
    expected.extend(std::iter::repeat_n(Schema::Cms1, members));
    expected.extend([Schema::Cst1, Schema::Csh1, Schema::Cav1, Schema::Cau1]);
    expected.extend(std::iter::repeat_n(Schema::Cmi1, presented.names.len()));
    expected.push(Schema::Cci1);
    let schemas: Vec<Schema> = records.iter().map(|(schema, _)| *schema).collect();
    assert!(schemas == expected);
    let mut leading: Vec<&[u8]> = vec![
        &presented.quote,
        &presented.scope,
        &presented.provenance,
        &presented.sealed,
        &presented.bundle,
        &presented.root,
    ];
    leading.extend(presented.refs());
    leading.extend([presented.host.as_slice(), presented.head.as_slice()]);
    for ((_, plaintext), expected) in records.iter().zip(leading) {
        assert_eq!(plaintext.as_slice(), expected);
    }
    let view = 6 + members + 2;
    assert_eq!(
        records[view].1.as_slice(),
        presented.view.to_canonical_cbor().as_slice()
    );
    let first_materialization = view + 2;
    assert_eq!(
        records[first_materialization + presented.names.len()]
            .1
            .as_slice(),
        presented.copies[0].to_canonical_cbor().as_slice()
    );
    let materialization =
        CommunityMaterializationV1::from_canonical_cbor(&records[first_materialization].1)?;
    assert_eq!(materialization.as_input().record_magic, *b"CSR1");
    assert!(materialization.as_input().materialization == presented.effects.head_ref);
    Ok(())
}

#[test]
fn a_commit_seals_its_records_in_order_and_applies_atomically() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let before = case.domain.world.domain.inventory_generation;
    let receipt = commit_at(&mut case, &presented, NOW)??;

    let domain = &case.domain.world.domain;
    let commit = CommunityCommitV1::from_canonical_cbor(receipt.commit())?;
    assert_eq!(
        commit.as_input().sealed_result_digest,
        presented.sealed_digest
    );
    assert_eq!(
        commit.as_input().selected_head_digest,
        head_digest(&presented.head)
    );
    assert_eq!(
        receipt.commit_digest(),
        private_digest(b"PiglorOS.Community.CPC1.v1", &[receipt.commit()])
    );
    assert_eq!(
        (receipt.timeline(), receipt.reservation_operation_id()),
        (target(), OPERATION)
    );
    assert_eq!(
        domain.pass_status(target(), OPERATION),
        Some(CommunityPassStatusV1::Committed)
    );
    assert_eq!(domain.inventory_generation, before + 1);
    assert_eq!(domain.registration_closure(target()), vec![hash(0x78)]);
    assert_eq!(domain.committed_host_tick(target()), 4);
    assert!(domain.pending_reservations.is_empty());

    assert_sealed_records(domain, &presented)?;
    assert_eq!(domain.commit_admissions(target(), OPERATION).len(), 2);
    assert!(domain.commit_admissions(target(), [0x31; 16]).is_empty());

    let vault = domain.keys.get(&METADATA).ok_or("key")?;
    let retained = domain
        .pass_commits
        .get(&(target(), OPERATION))
        .ok_or("retained")?;
    assert_eq!(vault.open(&retained.sealed)?.as_slice(), receipt.commit());
    let (_, selection, _) =
        domain.read_selection(publication(&case.profile, &case.policy).context)?;
    let (generation, head) = current_floor(&selection, target())?;
    assert_eq!(head, head_digest(&presented.head));
    assert_eq!(
        Some(generation),
        domain
            .pass_states
            .get(&target())
            .map(|state| state.generation)
    );
    assert_eq!(
        domain.commit_leaf_grants(target(), OPERATION),
        Some([hash(22), hash(42)].as_slice())
    );
    assert_eq!(domain.original_commit(target(), OPERATION, 10)?, receipt);
    Ok(())
}

#[test]
fn a_pass_that_is_not_live_and_sealed_is_refused() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let key = (target(), OPERATION);

    for status in [
        CommunityPassStatusV1::Reserved,
        CommunityPassStatusV1::Committed,
    ] {
        case.domain
            .world
            .domain
            .pass_records
            .get_mut(&key)
            .ok_or("record")?
            .status = status;
        assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    }
    let record = case
        .domain
        .world
        .domain
        .pass_records
        .get_mut(&key)
        .ok_or("record")?;
    record.status = CommunityPassStatusV1::Sealed;
    record.live = false;
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    let record = case
        .domain
        .world
        .domain
        .pass_records
        .get_mut(&key)
        .ok_or("record")?;
    record.live = true;
    record.sealed_result_digest = Some(hash(0x99));
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    case.domain
        .world
        .domain
        .pass_records
        .get_mut(&key)
        .ok_or("record")?
        .sealed_result_digest = Some(presented.sealed_digest);
    stage(&case, &presented)?;

    case.domain.world.domain.pass_records.remove(&key);
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_presented_sealed_result_that_does_not_decode_is_refused() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut presented = ready(&mut case)?;
    presented.sealed = b"not a sealed result".to_vec();
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_refused_metadata_decision_is_refused_after_the_pass_checks() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut presented = ready(&mut case)?;
    presented.metadata = None;
    assert_eq!(refused(&case, &presented), Some(Error::EvidenceUnavailable));
    Ok(())
}

#[test]
fn presented_records_that_do_not_decode_are_refused() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    publish(&mut case)?;
    let corruptions: [fn(&mut Presented); 7] = [
        |presented| presented.bundle = b"junk".to_vec(),
        |presented| presented.provenance = b"junk".to_vec(),
        |presented| presented.scope = b"junk".to_vec(),
        |presented| presented.quote = b"junk".to_vec(),
        |presented| presented.root = b"junk".to_vec(),
        |presented| presented.host = b"junk".to_vec(),
        |presented| presented.head = b"junk".to_vec(),
    ];
    for corrupt in corruptions {
        let mut presented = ready_again(&mut case)?;
        corrupt(&mut presented);
        assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    }
    Ok(())
}

/// A fresh consistent presentation over the case's published Reserve.
fn ready_again(case: &mut Case<'_>) -> Fallible<Presented> {
    build(case, &Spec::standard())
}

#[test]
fn presented_records_that_do_not_agree_are_refused() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    ready(&mut case)?;

    let standard = Spec::standard();
    let specs = [
        Spec {
            budget_identity: Some(hash(0x98)),
            ..standard
        },
        Spec {
            provenance_scope: Some(hash(0x97)),
            ..standard
        },
        Spec {
            bundle_root: Some(hash(0x96)),
            ..standard
        },
        Spec {
            host_timeline: other_timeline(),
            head_host_digest: Some(
                CommunityHostProgressV1::new(
                    other_timeline(),
                    pass_generation(&case)?,
                    Some(4),
                    Some(40),
                )?
                .digest(),
            ),
            ..standard
        },
        Spec {
            head_timeline: other_timeline(),
            ..standard
        },
        Spec {
            head_host_digest: Some(hash(0x95)),
            ..standard
        },
        Spec {
            listed_progress: Some(hash(0x94)),
            ..standard
        },
        Spec {
            sealed_bundle: Some(hash(0x93)),
            ..standard
        },
        Spec {
            sealed_head: Some(hash(0x92)),
            ..standard
        },
    ];
    for (index, spec) in specs.into_iter().enumerate() {
        let presented = build(&mut case, &spec)?;
        assert_eq!(
            refused(&case, &presented),
            Some(Error::InvalidBinding),
            "spec {index}"
        );
    }

    let mut presented = build(&mut case, &standard)?;
    presented.batch = fresh_batch(
        &presented,
        presented.generation,
        (Some(hash(0x99)), Vec::new()),
    )?;
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));

    let presented = build(&mut case, &standard)?;
    case.domain
        .world
        .domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?
        .reserved
        .cbq1_digest = hash(0x98);
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));

    let presented = build(&mut case, &standard)?;
    assert_eq!(refused(&case, &presented), None);
    set_record_digest(&mut case, |reserved| &mut reserved.csb1_digest)?;
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));

    let presented = build(&mut case, &standard)?;
    assert_eq!(refused(&case, &presented), None);
    set_record_digest(&mut case, |reserved| &mut reserved.cpv1_digest)?;
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    Ok(())
}

/// Change one digest of the pass record, leaving every presented record
/// untouched.
fn set_record_digest(
    case: &mut Case<'_>,
    field: fn(&mut CommunityReservedPassV1) -> &mut Hash,
) -> TestResult {
    let record = case
        .domain
        .world
        .domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?;
    *field(&mut record.reserved) = hash(0x98);
    Ok(())
}

fn pass_generation(case: &Case<'_>) -> Fallible<[u8; 16]> {
    Ok(case
        .domain
        .world
        .domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?
        .reserved
        .reservation
        .pass_key
        .generation())
}

#[test]
fn the_effects_must_match_the_records() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    stage(&case, &presented)?;

    let mut graph = build(&mut case, &Spec::standard())?;
    graph.effects.graph.edges += 1;
    assert_eq!(refused(&case, &graph), Some(Error::InvalidBinding));

    let mut tick = build(&mut case, &Spec::standard())?;
    tick.effects.host_tick += 1;
    assert_eq!(refused(&case, &tick), Some(Error::InvalidBinding));

    let mut head = build(&mut case, &Spec::standard())?;
    head.effects.head_ref = placeholder_head_ref();
    assert_eq!(refused(&case, &head), Some(Error::InvalidBinding));

    let mut unchanged = build(&mut case, &Spec::standard())?;
    unchanged.effects.head_ref = current_head_ref(&case)?;
    assert_eq!(refused(&case, &unchanged), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn the_head_ref_is_the_first_roster_members_whatever_the_record_order() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut presented = ready(&mut case)?;
    presented.names.reverse();
    let derived = derived_records(&case, &presented)?;
    let reference = |position: usize| -> Fallible<CommunityMaterializationReferenceV1> {
        let bytes = derived.materializations().get(position).ok_or("cmi1")?;
        Ok(CommunityMaterializationV1::from_canonical_cbor(bytes)?
            .as_input()
            .materialization)
    };
    let first_member = reference(1)?;
    assert!(first_member != reference(0)?);
    presented.effects.head_ref = first_member;
    stage(&case, &presented)?;
    presented.effects.head_ref = reference(0)?;
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_pass_that_skips_the_first_member_keeps_the_head_ref() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    publish(&mut case)?;
    let record = case
        .domain
        .world
        .domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?;
    record.reserved.members.remove(0);

    let mut minted = build(&mut case, &Spec::standard())?;
    minted.effects.head_ref = minted_ref_of(&case, &minted, 1)?;
    assert_eq!(refused(&case, &minted), Some(Error::InvalidBinding));

    let presented = build(&mut case, &Spec::standard())?;
    let before = current_head_ref(&case)?;
    commit_at(&mut case, &presented, NOW)??;
    assert!(current_head_ref(&case)? == before);
    assert_eq!(
        case.domain.world.domain.pass_status(target(), OPERATION),
        Some(CommunityPassStatusV1::Committed)
    );
    Ok(())
}

#[test]
fn the_view_and_the_batch_must_be_the_domains() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let input = presented.view.as_input().clone();
    let committed_frontier = CommunityPassFrontierV1::Committed(
        case.domain
            .world
            .domain
            .pass_record(target(), OPERATION)
            .ok_or("record")?
            .reserved
            .reservation
            .pass_key,
    );
    let views = [
        CommunityCurrentViewInputV1 {
            timeline: other_timeline(),
            ..input.clone()
        },
        CommunityCurrentViewInputV1 {
            generation: [0x44; 16],
            ..input.clone()
        },
        CommunityCurrentViewInputV1 {
            inventory_generation: input.inventory_generation + 1,
            ..input.clone()
        },
        CommunityCurrentViewInputV1 {
            frontier: committed_frontier,
            ..input.clone()
        },
        CommunityCurrentViewInputV1 {
            selected_head: Some(placeholder_head_ref()),
            ..input
        },
    ];
    for view in views {
        let mut presented = build(&mut case, &Spec::standard())?;
        presented.view = CommunityCurrentViewV1::new(view)?;
        assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    }

    let mut foreign = build(&mut case, &Spec::standard())?;
    foreign.batch = fresh_batch(
        &foreign,
        [0x45; 16],
        (foreign.batch.graph_root_digest(), Vec::new()),
    )?;
    assert_eq!(refused(&case, &foreign), Some(Error::InvalidBinding));

    let mut short = build(&mut case, &Spec::standard())?;
    let mut one = records(short.generation, short.operation, 2)?;
    one.truncate(1);
    short.batch = CommunityArtifactBatchV1::assembled_for_test(
        (target(), short.generation),
        one,
        short.batch.graph_root_digest(),
        Vec::new(),
    );
    assert_eq!(refused(&case, &short), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_domain_without_its_reads_refuses_to_stage() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;

    let view = case
        .domain
        .world
        .domain
        .selected_views
        .remove(&target())
        .ok_or("view")?;
    assert_eq!(refused(&case, &presented), Some(Error::EvidenceUnavailable));
    case.domain
        .world
        .domain
        .selected_views
        .insert(target(), view);

    let key = case
        .domain
        .world
        .domain
        .keys
        .remove(&METADATA)
        .ok_or("key")?;
    assert_eq!(refused(&case, &presented), Some(Error::EvidenceUnavailable));
    case.domain.world.domain.keys.insert(METADATA, key);

    let bootstrap = case.domain.world.domain.bootstrap.take();
    assert_eq!(refused(&case, &presented), Some(Error::EvidenceUnavailable));
    case.domain.world.domain.bootstrap = bootstrap;
    stage(&case, &presented)?;
    Ok(())
}

#[test]
fn the_commit_builder_refuses_names_that_do_not_match_the_batch() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut presented = ready(&mut case)?;
    presented.names = vec![
        CommunityCommitRecordNameV1::new(
            *b"CSR1",
            Hash::zero(),
            8,
            (CommunityRecordProducerV1::Request, hash(60)),
        ),
        CommunityCommitRecordNameV1::new(
            *b"CPN1",
            hash(82),
            8,
            (CommunityRecordProducerV1::Request, hash(60)),
        ),
    ];
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn the_writer_checks_run_in_their_order() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut presented = ready(&mut case)?;
    let before = snapshot(&case.domain.world.domain);

    // The owner result expired before the writer: 12, no latch.
    presented.metadata = Some(CommunityCommitMetadataV1 {
        row: row(30),
        expires_at_micros: 190,
    });
    assert_eq!(
        commit_at(&mut case, &presented, 190)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert!(case.domain.world.domain.enter_context().is_ok());
    presented.metadata = Some(CommunityCommitMetadataV1 {
        row: row(30),
        expires_at_micros: EXPIRES,
    });

    // A stale generation: 5.
    let context = publication(&case.profile, &case.policy).context;
    rewrite_selection(&mut case.domain.world.domain, context, |floor| {
        floor.active_generation = Some([0x46; 16]);
    })?;
    assert_eq!(
        commit_at(&mut case, &presented, NOW)?.err(),
        Some(Error::StaleGeneration)
    );
    let generation = pass_generation(&case)?;
    let context = publication(&case.profile, &case.policy).context;
    rewrite_selection(&mut case.domain.world.domain, context, |floor| {
        floor.active_generation = Some(generation);
        floor.selected_head = Some(hash(0x47));
    })?;
    assert_eq!(
        commit_at(&mut case, &presented, NOW)?.err(),
        Some(Error::StaleFrontier)
    );
    assert_eq!(
        before.2,
        case.domain.world.domain.pass_status(target(), OPERATION)
    );
    assert_eq!(before.4, case.domain.world.domain.pass_commits.len());
    Ok(())
}

#[test]
fn a_writer_at_the_decision_bound_latches_the_context() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let before = snapshot(&case.domain.world.domain);
    assert_eq!(
        commit_at(&mut case, &presented, BOUND)?.err(),
        Some(Error::ContextClosed)
    );
    assert_eq!(snapshot(&case.domain.world.domain), before);
    assert_eq!(
        case.domain.world.domain.enter_context().err(),
        Some(Error::ContextClosed)
    );
    Ok(())
}

#[test]
fn a_prediction_that_changed_latches_the_context() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;

    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    case.domain.world.domain.inventory_generation += 1;
    let before = snapshot(&case.domain.world.domain);
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    assert_eq!(
        domain.commit_staged_pass(&SEAL, &held, staged, NOW).err(),
        Some(Error::ContextClosed)
    );
    drop(held);
    assert_eq!(snapshot(domain), before);
    assert_eq!(domain.enter_context().err(), Some(Error::ContextClosed));

    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    rewrite_selection(&mut case.domain.world.domain, context, |_| {})?;
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    assert_eq!(
        domain.commit_staged_pass(&SEAL, &held, staged, NOW).err(),
        Some(Error::ContextClosed)
    );
    Ok(())
}

#[test]
fn a_batch_that_binds_more_rows_than_the_entry_is_refused() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    case.domain
        .world
        .domain
        .pending_reservations
        .get_mut(&(target(), OPERATION))
        .ok_or("entry")?
        .rows = 1;
    assert_eq!(
        commit_at(&mut case, &presented, NOW)?.err(),
        Some(Error::InvalidBinding)
    );
    assert_eq!(
        case.domain.world.domain.pass_status(target(), OPERATION),
        Some(CommunityPassStatusV1::Sealed)
    );
    Ok(())
}

#[test]
fn a_seal_or_publication_refusal_is_an_uncertain_finish() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;

    // The pass metadata key cannot seal.
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    case.domain
        .world
        .domain
        .keys
        .get_mut(&METADATA)
        .ok_or("key")?
        .close();
    let before = snapshot(&case.domain.world.domain);
    assert_eq!(
        commit_at(&mut case, &presented, NOW)?.err(),
        Some(Error::ContextClosed)
    );
    assert_eq!(snapshot(&case.domain.world.domain), before);
    assert_eq!(
        case.domain.world.domain.enter_context().err(),
        Some(Error::ContextClosed)
    );

    // The key is gone between the staging and the writer: the selection
    // cannot be read, which latches nothing.
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    case.domain.world.domain.keys.remove(&METADATA);
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    assert_eq!(
        domain.commit_staged_pass(&SEAL, &held, staged, NOW).err(),
        Some(Error::EvidenceUnavailable)
    );
    drop(held);
    assert!(domain.enter_context().is_ok());

    // A registration is already catalogued.
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    case.domain
        .world
        .domain
        .store
        .commit_community_artifact_batch(&presented.batch)?;
    let before = snapshot(&case.domain.world.domain);
    assert_eq!(
        commit_at(&mut case, &presented, NOW)?.err(),
        Some(Error::ContextClosed)
    );
    assert_eq!(snapshot(&case.domain.world.domain), before);
    Ok(())
}

#[test]
fn a_call_that_holds_another_context_cannot_commit() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let other = Case::new(&roster, &rows)?;
    let foreign = other.domain.world.domain.enter_context()?;

    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    let before = snapshot(&case.domain.world.domain);
    assert_eq!(
        case.domain
            .world
            .domain
            .commit_staged_pass(&SEAL, &foreign, staged, NOW)
            .err(),
        Some(Error::OperationActive)
    );
    assert_eq!(snapshot(&case.domain.world.domain), before);
    assert!(case.domain.world.domain.enter_context().is_ok());
    drop(foreign);
    assert!(other.domain.world.domain.enter_context().is_ok());
    Ok(())
}

#[test]
fn a_latched_context_cannot_commit() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    held.latch();
    let before = snapshot(domain);
    assert_eq!(
        domain.commit_staged_pass(&SEAL, &held, staged, NOW).err(),
        Some(Error::ContextClosed)
    );
    assert_eq!(snapshot(domain), before);
    Ok(())
}

#[test]
fn a_latched_context_refuses_a_call_of_another_context() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    let other = Case::new(&roster, &rows)?;
    let foreign = other.domain.world.domain.enter_context()?;
    case.domain.world.domain.enter_context()?.latch();
    assert_eq!(
        case.domain
            .world
            .domain
            .commit_staged_pass(&SEAL, &foreign, staged, NOW)
            .err(),
        Some(Error::ContextClosed)
    );
    Ok(())
}

#[test]
fn a_call_that_latched_another_context_does_not_close_this_one() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    let other = Case::new(&roster, &rows)?;
    let foreign = other.domain.world.domain.enter_context()?;
    foreign.latch();
    assert_eq!(
        case.domain
            .world
            .domain
            .commit_staged_pass(&SEAL, &foreign, staged, NOW)
            .err(),
        Some(Error::OperationActive)
    );
    Ok(())
}

/// The first refusal of a Commit staged with the metadata result expiring at
/// `expires` and committed at `time`, after `disturb` changed the domain.
fn first_refusal<'a>(
    (roster, rows): (&Roster, &'a [CommunityProfileMemberV1<'a>]),
    (expires, time): (u64, u64),
    disturb: impl FnOnce(&mut MemoryCommunityDomainV1, CommunityQuarantineContextV1<'_>) -> TestResult,
) -> Fallible<Option<Error>> {
    let (mut case, presented) = ready_case(roster, rows, expires)?;
    let context = publication(&case.profile, &case.policy).context;
    let refs = presented.refs();
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context, &refs))?;
    disturb(&mut case.domain.world.domain, context)?;
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    Ok(domain.commit_staged_pass(&SEAL, &held, staged, time).err())
}

/// A published Reserve and a consistent Commit whose metadata result expires
/// at `expires`.
fn ready_case<'a>(
    roster: &Roster,
    rows: &'a [CommunityProfileMemberV1<'a>],
    expires: u64,
) -> Fallible<(Case<'a>, Presented)> {
    let mut case = Case::new(roster, rows)?;
    let mut presented = ready(&mut case)?;
    presented.metadata = Some(CommunityCommitMetadataV1 {
        row: row(30),
        expires_at_micros: expires,
    });
    Ok((case, presented))
}

#[test]
fn adjacent_writer_checks_fail_in_their_order() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let at = (&roster, rows.as_slice());

    // The bound before the owner result's expiry.
    assert_eq!(
        first_refusal(at, (190, BOUND), |_, _| Ok(()))?,
        Some(Error::ContextClosed)
    );
    // The owner result's expiry before the generation.
    assert_eq!(
        first_refusal(at, (190, 190), |domain, context| {
            rewrite_selection(domain, context, |floor| {
                floor.active_generation = Some([0x46; 16]);
            })
        })?,
        Some(Error::EvidenceUnavailable)
    );
    // The generation before the head and the moved inventory generation.
    assert_eq!(
        first_refusal(at, (EXPIRES, NOW), |domain, context| {
            domain.inventory_generation += 1;
            rewrite_selection(domain, context, |floor| {
                floor.active_generation = Some([0x46; 16]);
                floor.selected_head = Some(hash(0x47));
            })
        })?,
        Some(Error::StaleGeneration)
    );
    // The head before the moved inventory generation.
    assert_eq!(
        first_refusal(at, (EXPIRES, NOW), |domain, context| {
            domain.inventory_generation += 1;
            rewrite_selection(domain, context, |floor| {
                floor.selected_head = Some(hash(0x47));
            })
        })?,
        Some(Error::StaleFrontier)
    );
    Ok(())
}

#[test]
fn a_committed_pass_cannot_commit_again() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    commit_at(&mut case, &presented, NOW)??;
    assert_eq!(refused(&case, &presented), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_discovery_reads_the_retained_receipt_in_the_evidence_order() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let receipt = commit_at(&mut case, &presented, NOW)??;
    let horizon = presented.evidence_horizon;
    let domain = &mut case.domain.world.domain;

    assert_eq!(
        domain.original_commit(target(), OPERATION, horizon - 1)?,
        receipt
    );
    assert_eq!(
        domain.original_commit(target(), OPERATION, horizon).err(),
        Some(Error::EvidenceExpired)
    );
    assert_eq!(
        domain.original_commit(target(), [0x31; 16], 0).err(),
        Some(Error::EvidenceUnavailable)
    );
    assert!(domain.commit_leaf_grants(target(), [0x31; 16]).is_none());
    assert_eq!(
        domain.commit_records(target(), [0x31; 16]).err(),
        Some(Error::EvidenceUnavailable)
    );

    let retained = domain
        .pass_commits
        .get_mut(&(target(), OPERATION))
        .ok_or("retained")?;
    retained
        .sealed
        .envelope
        .iter_mut()
        .for_each(|byte| *byte ^= 1);
    assert_eq!(
        domain.original_commit(target(), OPERATION, 0).err(),
        Some(Error::EvidenceUnavailable)
    );
    let retained = domain
        .pass_commits
        .get_mut(&(target(), OPERATION))
        .ok_or("retained")?;
    retained
        .sealed
        .envelope
        .iter_mut()
        .for_each(|byte| *byte ^= 1);
    retained.records[0]
        .1
        .envelope
        .iter_mut()
        .for_each(|byte| *byte ^= 1);
    assert_eq!(
        domain.commit_records(target(), OPERATION).err(),
        Some(Error::EvidenceUnavailable)
    );
    let key = domain.keys.remove(&METADATA).ok_or("key")?;
    assert_eq!(
        domain.original_commit(target(), OPERATION, horizon).err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(
        domain.commit_records(target(), OPERATION).err(),
        Some(Error::EvidenceUnavailable)
    );
    domain.keys.insert(METADATA, key);
    Ok(())
}

#[test]
fn a_retained_commit_that_no_longer_matches_is_unavailable() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    commit_at(&mut case, &presented, NOW)??;
    let domain = &mut case.domain.world.domain;
    let other = domain
        .pass_commits
        .get(&(target(), OPERATION))
        .ok_or("retained")?
        .sealed
        .address;
    let retained = domain
        .pass_commits
        .get_mut(&(target(), OPERATION))
        .ok_or("retained")?;
    let swapped = retained.records.remove(0).1;
    assert_ne!(swapped.address, other);
    retained.sealed = swapped;
    assert_eq!(
        domain.original_commit(target(), OPERATION, 0).err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn the_successor_selection_names_the_floor_and_the_head() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let case = Case::new(&roster, &rows)?;
    let context = publication(&case.profile, &case.policy).context;
    let domain = &case.domain.world.domain;
    let (_, current, _) = domain.read_selection(context)?;
    let (generation, head) = current_floor(&current, target())?;

    let moved = community_commit_selection_v1(&current, target(), (generation, head, hash(0x50)))?;
    assert_eq!(current_floor(&moved, target())?, (generation, hash(0x50)));
    assert_eq!(
        community_commit_selection_v1(b"junk", target(), (generation, head, hash(0x50))).err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(
        community_commit_selection_v1(&current, other_timeline(), (generation, head, hash(0x50)))
            .err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(
        community_commit_selection_v1(&current, target(), ([0x48; 16], head, hash(0x50))).err(),
        Some(Error::StaleGeneration)
    );
    assert_eq!(
        community_commit_selection_v1(&current, target(), (generation, hash(0x49), hash(0x50)))
            .err(),
        Some(Error::StaleFrontier)
    );
    Ok(())
}
