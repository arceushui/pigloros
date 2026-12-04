//! The Commit transaction over a published Reserve: the read-only checks
//! before the writer, the writer's checks in their order, the atomic commit
//! and the retained receipt.

use pos_core::community_lifecycle::{
    CommunityArtifactKindV1, CommunityArtifactOperationV1, CommunityArtifactPurposeV1,
    CommunityBudgetQuoteInputV1, CommunityBudgetQuoteV1, CommunityClockBoundV1,
    CommunityClockLatchV1, CommunityCommitV1, CommunityCopyHolderV1, CommunityCopyInventoryInputV1,
    CommunityCopyInventoryV1, CommunityCopyStateV1, CommunityCurrentViewInputV1,
    CommunityCurrentViewV1, CommunityDecisionRowV1, CommunityDependencyBundleInputV1,
    CommunityDependencyBundleV1, CommunityDigestListV1 as Digests, CommunityDueMemberBudgetV1,
    CommunityEvidenceRootsV1, CommunityGraphCountsV1, CommunityGraphRootInputV1,
    CommunityGraphRootV1, CommunityLifecycleErrorV1 as Error, CommunityMaterializationReferenceV1,
    CommunityMemberSlotsV1, CommunityNativeNodeReferenceV1, CommunityNativeNodeReferencesV1,
    CommunityOriginalProvenanceInputV1, CommunityOriginalProvenanceV1, CommunityPassFrontierV1,
    CommunityRecordKindsV1, CommunityReservationV1, CommunityScopeBindingInputV1,
    CommunityScopeBindingV1, CommunityScopeCoverageRowsV1, CommunityScopeMembersV1,
    CommunitySealedResultInputV1, CommunitySealedResultV1, CommunitySelectionInputV1,
    CommunitySelectionV1, CommunitySharedCountsV1, CommunityTimelineFloorsV1,
    CommunityTrustViewRowV1, CommunityTypedInputRefsV1,
};
use pos_core::{ErasureArtifactClassV1, Hash};
use zeroize::Zeroizing;

use super::super::super::pass_record::CommunityPassStatusV1;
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
    CommunityPassCommitCallV1, CommunityQuarantineContextV1, CommunityRecordProducerV1,
};
use crate::community_initialization_fixture::hash;

static STEPS: [Hash; 1] = [hash(0x71)];
static REVISIONS: [Hash; 1] = [hash(0x72)];
static PROGRESS_DIGESTS: [Hash; 1] = [hash(0x73)];
static REQUIRED: [Hash; 1] = [hash(0x74)];
static PROGRESS: [&[u8]; 1] = [b"member-progress"];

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

/// Everything a Commit presents, built over a published Reserve that is then
/// latched Sealed.
struct Presented {
    quote: Vec<u8>,
    scope: Vec<u8>,
    provenance: Vec<u8>,
    sealed: Vec<u8>,
    bundle: Vec<u8>,
    root: Vec<u8>,
    host: Vec<u8>,
    head: Vec<u8>,
    batch: CommunityArtifactBatchV1,
    names: [CommunityCommitRecordNameV1; 2],
    view: CommunityCurrentViewV1,
    copies: Vec<CommunityCopyInventoryV1>,
    metadata: Option<CommunityCommitMetadataV1>,
    effects: CommunityCommitEffectsV1,
    sealed_digest: Hash,
    evidence_horizon: u64,
    generation: [u8; 16],
    incarnation: [u8; 16],
    operation: CommunityArtifactOperationV1,
}

impl Presented {
    fn call<'a>(
        &'a self,
        context: CommunityQuarantineContextV1<'a>,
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
                member_progress: &PROGRESS,
                host_progress: &self.host,
                selected_head: &self.head,
            },
            batch: &self.batch,
            names: &self.names,
            view: &self.view,
            copies: &self.copies,
            authority: CommunityCommitAuthorityV1 {
                decision_rows: vec![row(20), row(10), row(10)],
                metadata: self.metadata,
                recipient_identity_digest: hash(74),
                clock_bound: CommunityClockBoundV1 {
                    reservation_id: 1,
                    reservation_sample_micros: 100,
                    decision_bound_micros: BOUND,
                },
            },
            effects: self.effects.clone(),
        }
    }
}

fn head_ref() -> CommunityMaterializationReferenceV1 {
    CommunityMaterializationReferenceV1 {
        owner_reference: hash(0x71),
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        object_address: hash(0x72),
        artifact_digest: hash(0x73),
        registration_address: hash(0x74),
        attestation_address: hash(0x75),
    }
}

/// Two protected records of the pass.
fn records(
    generation: [u8; 16],
    parent: CommunityArtifactOperationV1,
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

/// The names of the batch's two records: the first produced by a node, the
/// second by the request.
fn names(incarnation: [u8; 16]) -> [CommunityCommitRecordNameV1; 2] {
    let node = CommunityNativeNodeReferenceV1 {
        store_incarnation: incarnation,
        producer_ordinal: 9,
        node_ordinal: 17,
        node_digest: hash(80),
    };
    [
        CommunityCommitRecordNameV1::new(
            *b"CSC1",
            hash(81),
            8,
            (CommunityRecordProducerV1::Node(node), hash(60)),
        ),
        CommunityCommitRecordNameV1::new(
            *b"CPN1",
            hash(82),
            8,
            (CommunityRecordProducerV1::Request, hash(60)),
        ),
    ]
}

/// A batch of two fresh records of the pass, of `generation`, carrying
/// `root` and the closure index.
fn fresh_batch(
    presented: &Presented,
    generation: [u8; 16],
    (root, closure): (Option<Hash>, Vec<Hash>),
) -> Fallible<CommunityArtifactBatchV1> {
    Ok(CommunityArtifactBatchV1::assembled_for_test(
        (target(), generation),
        records(presented.generation, presented.operation)?,
        root,
        closure,
    ))
}

/// Publish the Reserve and present a Commit over it, with the pass Sealed.
fn ready(case: &mut Case<'_>) -> Fallible<Presented> {
    let staged = case.stage(OPERATION)?;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    presented(case)
}

#[allow(clippy::too_many_lines)]
fn presented(case: &mut Case<'_>) -> Fallible<Presented> {
    let profile_digest = case.profile.digest();
    let domain = &mut case.domain.world.domain;
    let reservation = domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?
        .reserved
        .reservation;
    let pass_key = reservation.pass_key;
    let generation = pass_key.generation();
    let incarnation = domain.store_incarnation;
    let operation = CommunityArtifactOperationV1::Pass(pass_key);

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
        scope_binding_digest: scope.digest(),
        source_root_refs: CommunityTypedInputRefsV1::from_references(&[]),
        rule_bundle_digest: hash(92),
        budget_identity: quote.digest(),
        evidence_not_after_micros: HORIZON,
    })?;
    let head = b"selected-head".to_vec();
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
        selected_head_digest: head_digest(&head),
        roots: CommunityNativeNodeReferencesV1::from_references(&roots),
        graph_counts: graph_counts(),
        evidence_not_after_micros: reservation.evidence_not_after_micros,
    })?;
    let bundle = CommunityDependencyBundleV1::new(CommunityDependencyBundleInputV1 {
        pass_key,
        native_producer_ordinal: reservation.native_producer_ordinal,
        graph_root_digest: root.digest(),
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
        reservation_digest: CommunityReservationV1::new(reservation)?.digest(),
        invocation_step_digests: Digests::from_digests(&STEPS),
        event_draft_vector_digest: hash(0x60),
        event_draft_manifest_digest: hash(0x61),
        new_revision_digests: Digests::from_digests(&REVISIONS),
        new_member_progress_digests: Digests::from_digests(&PROGRESS_DIGESTS),
        candidate_head_digest: head_digest(&head),
        dependency_bundle_digest: bundle.digest(),
        annotation_manifest_digest: None,
        replay_recording_digest: hash(0x63),
        evidence_not_after_micros: reservation.evidence_not_after_micros,
    })?;

    let selected = domain.agreed_view(target()).copied().ok_or("view")?;
    let view = CommunityCurrentViewV1::new(CommunityCurrentViewInputV1 {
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
    })?;
    let batch = CommunityArtifactBatchV1::assembled_for_test(
        (target(), generation),
        records(generation, operation)?,
        Some(root.digest()),
        vec![hash(0x78)],
    );
    let names = names(incarnation);
    let copies = vec![CommunityCopyInventoryV1::new(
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
    )?];
    let state = domain.pass_states.get(&target()).ok_or("state")?;
    let effects = CommunityCommitEffectsV1 {
        graph: state.graph,
        additions: CommunitySharedCountsV1::default(),
        annotations: 0,
        closure: Vec::new(),
        observation: None,
        scope_rows: Vec::new(),
        head_ref: head_ref(),
        host_tick: 4,
    };

    let record = domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?;
    record.reserved.cbq1_digest = quote.digest();
    record.sealed_result_digest = Some(sealed.digest());
    record.status = CommunityPassStatusV1::Sealed;
    Ok(Presented {
        quote: quote.to_canonical_cbor().to_vec(),
        scope: scope.to_canonical_cbor().to_vec(),
        provenance: provenance.to_canonical_cbor().to_vec(),
        sealed: sealed.to_canonical_cbor().to_vec(),
        bundle: bundle.to_canonical_cbor().to_vec(),
        root: root.to_canonical_cbor().to_vec(),
        host: b"host-progress".to_vec(),
        head,
        batch,
        names,
        view,
        copies,
        metadata: Some(CommunityCommitMetadataV1 {
            row: row(30),
            expires_at_micros: EXPIRES,
        }),
        effects,
        sealed_digest: sealed.digest(),
        evidence_horizon: reservation.evidence_not_after_micros,
        generation,
        incarnation,
        operation,
    })
}

/// Stage `presented` against the case.
fn stage(case: &Case<'_>, presented: &Presented) -> Result<(), Error> {
    let context = publication(&case.profile, &case.policy).context;
    case.domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context))
        .map(|_| ())
}

/// Stage and commit `presented` at `time`, holding the context.
fn commit_at(
    case: &mut Case<'_>,
    presented: &Presented,
    time: u64,
) -> Fallible<Result<crate::community::CommunityPassCommitReceiptV1, Error>> {
    let context = publication(&case.profile, &case.policy).context;
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context))?;
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    Ok(domain.commit_staged_pass(&SEAL, &held, staged, time))
}

/// Everything a refused Commit must leave alone.
fn snapshot(
    domain: &MemoryCommunityDomainV1,
) -> (
    u64,
    Option<Hash>,
    Option<CommunityPassStatusV1>,
    usize,
    usize,
) {
    (
        domain.inventory_generation,
        domain.selection.as_ref().map(|(_, sealed)| sealed.address),
        domain.pass_status(target(), OPERATION),
        domain.pending_reservations.len(),
        domain.pass_commits.len(),
    )
}

/// The selection the domain holds, with T's floor rewritten and sealed
/// again under the pass metadata key.
fn rewrite_selection(
    domain: &mut MemoryCommunityDomainV1,
    context: CommunityQuarantineContextV1<'_>,
    rewrite: impl FnOnce(&mut pos_core::community_lifecycle::CommunityTimelineFloorV1<'_>),
) -> TestResult {
    let (anchor, current, _) = domain.read_selection(context)?;
    let selection = CommunitySelectionV1::from_canonical_cbor(&current)?;
    let fields = selection.as_input();
    let mut floors = fields
        .timeline_floors
        .iter()
        .collect::<Result<Vec<_>, Error>>()?;
    rewrite(
        floors
            .iter_mut()
            .find(|floor| floor.timeline == target())
            .ok_or("floor")?,
    );
    let successor = CommunitySelectionV1::new(CommunitySelectionInputV1 {
        store_incarnation: fields.store_incarnation,
        installed_catalogue_digest: fields.installed_catalogue_digest,
        native_profile_digest: fields.native_profile_digest,
        highest_native_producer_ordinal: fields.highest_native_producer_ordinal,
        timeline_floors: CommunityTimelineFloorsV1::from_floors(&floors),
        metadata_not_after_micros: fields.metadata_not_after_micros,
    })?;
    let generation = anchor.1;
    let scope = super::super::reserve_scope(
        domain.store_incarnation,
        (anchor.0, generation),
        domain.keys.get(&METADATA).ok_or("key")?,
        HORIZON,
    )?;
    let sealed = domain.keys.get_mut(&METADATA).ok_or("key")?.seal(
        &scope,
        pos_core::community_lifecycle::CommunityMetadataSchemaV1::Csi1,
        &successor.to_canonical_cbor(),
    )?;
    domain.selection = Some((METADATA, sealed));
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

    let retained = domain
        .pass_commits
        .get(&(target(), OPERATION))
        .ok_or("retained")?;
    assert_eq!(
        domain
            .keys
            .get(&METADATA)
            .ok_or("key")?
            .open(&retained.sealed)?
            .as_slice(),
        receipt.commit()
    );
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
        Some([hash(12), hash(22)].as_slice())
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
        assert_eq!(stage(&case, &presented).err(), Some(Error::InvalidBinding));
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
    assert_eq!(stage(&case, &presented).err(), Some(Error::InvalidBinding));
    let record = case
        .domain
        .world
        .domain
        .pass_records
        .get_mut(&key)
        .ok_or("record")?;
    record.live = true;
    record.sealed_result_digest = Some(hash(0x99));
    assert_eq!(stage(&case, &presented).err(), Some(Error::InvalidBinding));
    case.domain
        .world
        .domain
        .pass_records
        .get_mut(&key)
        .ok_or("record")?
        .sealed_result_digest = Some(presented.sealed_digest);
    stage(&case, &presented)?;

    let mut other = ready_clone(&presented)?;
    other.sealed = b"not a sealed result".to_vec();
    assert_eq!(stage(&case, &other).err(), Some(Error::InvalidBinding));
    case.domain.world.domain.pass_records.remove(&key);
    assert_eq!(stage(&case, &presented).err(), Some(Error::InvalidBinding));
    Ok(())
}

/// A second presentation over the same bytes with a fresh batch of records.
fn ready_clone(presented: &Presented) -> Fallible<Presented> {
    Ok(Presented {
        quote: presented.quote.clone(),
        scope: presented.scope.clone(),
        provenance: presented.provenance.clone(),
        sealed: presented.sealed.clone(),
        bundle: presented.bundle.clone(),
        root: presented.root.clone(),
        host: presented.host.clone(),
        head: presented.head.clone(),
        batch: fresh_batch(
            presented,
            presented.generation,
            (presented.batch.graph_root_digest(), vec![hash(0x78)]),
        )?,
        names: names(presented.incarnation),
        view: presented.view.clone(),
        copies: Vec::new(),
        metadata: presented.metadata,
        effects: presented.effects.clone(),
        sealed_digest: presented.sealed_digest,
        evidence_horizon: presented.evidence_horizon,
        generation: presented.generation,
        incarnation: presented.incarnation,
        operation: presented.operation,
    })
}

#[test]
fn a_refused_metadata_decision_is_refused_after_the_pass_checks() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let mut presented = ready(&mut case)?;
    presented.metadata = None;
    assert_eq!(
        stage(&case, &presented).err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn presented_records_that_do_not_rederive_are_refused() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;

    let fields: [fn(&mut Presented); 5] = [
        |presented| presented.bundle = b"junk".to_vec(),
        |presented| presented.provenance = b"junk".to_vec(),
        |presented| presented.scope = b"junk".to_vec(),
        |presented| presented.quote = b"junk".to_vec(),
        |presented| presented.root = b"junk".to_vec(),
    ];
    for corrupt in fields {
        let mut broken = ready_clone(&presented)?;
        corrupt(&mut broken);
        assert_eq!(stage(&case, &broken).err(), Some(Error::InvalidBinding));
    }

    let mut moved_head = ready_clone(&presented)?;
    moved_head.head = b"another head".to_vec();
    assert_eq!(stage(&case, &moved_head).err(), Some(Error::InvalidBinding));

    let mut other_bundle = ready_clone(&presented)?;
    other_bundle.bundle = other_dependency_bundle(&case)?;
    assert_eq!(
        stage(&case, &other_bundle).err(),
        Some(Error::InvalidBinding)
    );

    let mut other_root = ready_clone(&presented)?;
    other_root.batch = fresh_batch(
        &presented,
        presented.generation,
        (Some(hash(0x99)), Vec::new()),
    )?;
    assert_eq!(stage(&case, &other_root).err(), Some(Error::InvalidBinding));

    let record = case
        .domain
        .world
        .domain
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("record")?;
    record.reserved.cbq1_digest = hash(0x98);
    assert_eq!(stage(&case, &presented).err(), Some(Error::InvalidBinding));
    Ok(())
}

/// A valid CPD1 other than the presented one.
fn other_dependency_bundle(case: &Case<'_>) -> Fallible<Vec<u8>> {
    let reservation = case
        .domain
        .world
        .domain
        .pass_reservation(target(), OPERATION)
        .ok_or("record")?;
    Ok(
        CommunityDependencyBundleV1::new(CommunityDependencyBundleInputV1 {
            pass_key: reservation.pass_key,
            native_producer_ordinal: reservation.native_producer_ordinal,
            graph_root_digest: hash(0x66),
            factual_binding: None,
            required_node_digests: Digests::from_digests(&REQUIRED),
            optional_evidence_roots: CommunityEvidenceRootsV1 {
                presentation_trace: None,
                replay_recording: Some(hash(0x63)),
            },
            shared_counts: CommunitySharedCountsV1::default(),
            graph_counts: graph_counts(),
            evidence_not_after_micros: reservation.evidence_not_after_micros,
        })?
        .to_canonical_cbor()
        .to_vec(),
    )
}

#[test]
fn the_view_and_the_batch_must_be_the_domains() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let input = presented.view.as_input().clone();
    let views = [
        CommunityCurrentViewInputV1 {
            timeline: pass_other_timeline(),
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
            frontier: CommunityPassFrontierV1::Committed(
                case.domain
                    .world
                    .domain
                    .pass_reservation(target(), OPERATION)
                    .ok_or("record")?
                    .pass_key,
            ),
            ..input.clone()
        },
        CommunityCurrentViewInputV1 {
            selected_head: Some(head_ref()),
            ..input
        },
    ];
    for view in views {
        let mut broken = ready_clone(&presented)?;
        broken.view = CommunityCurrentViewV1::new(view)?;
        assert_eq!(stage(&case, &broken).err(), Some(Error::InvalidBinding));
    }

    let mut foreign = ready_clone(&presented)?;
    foreign.batch = fresh_batch(
        &presented,
        [0x45; 16],
        (presented.batch.graph_root_digest(), Vec::new()),
    )?;
    assert_eq!(stage(&case, &foreign).err(), Some(Error::InvalidBinding));

    let mut short = ready_clone(&presented)?;
    let mut one = records(presented.generation, presented.operation)?;
    one.truncate(1);
    short.batch = CommunityArtifactBatchV1::assembled_for_test(
        (target(), presented.generation),
        one,
        presented.batch.graph_root_digest(),
        Vec::new(),
    );
    assert_eq!(stage(&case, &short).err(), Some(Error::InvalidBinding));
    Ok(())
}

/// A Timeline other than T.
fn pass_other_timeline() -> pos_core::TimelineId {
    pos_core::TimelineId::from_ulid(ulid::Ulid::from_bytes([0x77; 16]))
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
    assert_eq!(
        stage(&case, &presented).err(),
        Some(Error::EvidenceUnavailable)
    );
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
    assert_eq!(
        stage(&case, &presented).err(),
        Some(Error::EvidenceUnavailable)
    );
    case.domain.world.domain.keys.insert(METADATA, key);

    let bootstrap = case.domain.world.domain.bootstrap.take();
    assert_eq!(
        stage(&case, &presented).err(),
        Some(Error::EvidenceUnavailable)
    );
    case.domain.world.domain.bootstrap = bootstrap;
    stage(&case, &presented)?;
    Ok(())
}

#[test]
fn the_commit_builder_refuses_names_that_do_not_match_the_batch() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let mut broken = ready_clone(&presented)?;
    broken.names = [
        CommunityCommitRecordNameV1::new(
            *b"CSC1",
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
    assert_eq!(stage(&case, &broken).err(), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn the_writer_checks_run_in_their_order() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let before = snapshot(&case.domain.world.domain);

    // The owner result expired before the writer: 12, no latch.
    let mut expiring = ready_clone(&presented)?;
    expiring.metadata = Some(CommunityCommitMetadataV1 {
        row: row(30),
        expires_at_micros: 190,
    });
    assert_eq!(
        commit_at(&mut case, &expiring, 190)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert!(case.domain.world.domain.enter_context().is_ok());

    // A stale generation: 5.
    let context = publication(&case.profile, &case.policy).context;
    rewrite_selection(&mut case.domain.world.domain, context, |floor| {
        floor.active_generation = Some([0x46; 16]);
    })?;
    assert_eq!(
        commit_at(&mut case, &presented, NOW)?.err(),
        Some(Error::StaleGeneration)
    );
    let generation = case
        .domain
        .world
        .domain
        .pass_states
        .get(&target())
        .ok_or("state")?
        .generation;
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
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context))?;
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
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context))?;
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

    // The key is gone between the checks and the commit.
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    let context = publication(&case.profile, &case.policy).context;
    let staged = case
        .domain
        .world
        .domain
        .stage_pass_commit(&SEAL, &presented.call(context))?;
    case.domain.world.domain.keys.remove(&METADATA);
    let domain = &mut case.domain.world.domain;
    let held = domain.enter_context()?;
    assert_eq!(
        domain.commit_staged_pass(&SEAL, &held, staged, NOW).err(),
        Some(Error::ContextClosed)
    );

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
fn a_committed_pass_cannot_commit_again() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let presented = ready(&mut case)?;
    commit_at(&mut case, &presented, NOW)??;
    assert_eq!(stage(&case, &presented).err(), Some(Error::InvalidBinding));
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
    retained.commit = Zeroizing::new(b"another commit".to_vec());
    assert_eq!(
        domain.original_commit(target(), OPERATION, 0).err(),
        Some(Error::EvidenceUnavailable)
    );
    let key = domain.keys.remove(&METADATA).ok_or("key")?;
    assert_eq!(
        domain.original_commit(target(), OPERATION, horizon).err(),
        Some(Error::EvidenceUnavailable)
    );
    domain.keys.insert(METADATA, key);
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
    let successor = super::super::super::pass_transaction::community_commit_selection_v1;

    let moved = successor(&current, target(), (generation, head, hash(0x50)))?;
    assert_eq!(current_floor(&moved, target())?, (generation, hash(0x50)));
    assert_eq!(
        successor(b"junk", target(), (generation, head, hash(0x50))).err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(
        successor(
            &current,
            pass_other_timeline(),
            (generation, head, hash(0x50))
        )
        .err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(
        successor(&current, target(), ([0x48; 16], head, hash(0x50))).err(),
        Some(Error::StaleGeneration)
    );
    assert_eq!(
        successor(&current, target(), (generation, hash(0x49), hash(0x50))).err(),
        Some(Error::StaleFrontier)
    );
    Ok(())
}
