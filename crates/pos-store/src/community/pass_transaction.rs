//! The Memory pass Commit transaction and its receipt.
//!
//! Like the writer's other transitions it has two halves.
//! [`MemoryCommunityDomainV1::stage_pass_commit`] reads the domain and
//! refuses without changing anything. In order it checks that the pass is
//! this call's live Sealed pass and the presented sealed result is the one
//! latched, that the caller's fresh metadata `write` decision was granted,
//! that the presented records re-derive from the pass record and each other,
//! and then derives the Commit's records over the verified batch.
//! [`MemoryCommunityDomainV1::commit_staged_pass`] runs the writer's checks
//! and the one atomic commit.
//!
//! The writer's checks run in one order: the writer's time against the
//! decision bound (the context latches), against the metadata owner result's
//! expiry, then the generation, the selected head, the inventory generation
//! and CSI1 address that the staging read (a change latches the context),
//! and last the rows the batch binds against the pending entry.
//!
//! The commit seals the Commit's metadata records under the pass metadata
//! key, publishes the batch, applies the writer's Commit, swaps in the
//! successor CSI1, advances the inventory generation once and retains the
//! sealed records, the admissions and the receipt. A seal or publication
//! refusal is an uncertain finish: the context latches and the call gives
//! `ContextClosed`.
//!
//! The effects the caller presents are cross-checked against the records the
//! transaction parsed: the graph counts against the dependency bundle, the
//! host Tick against the host progress and the head ref against the first
//! roster member's state revision when the pass invokes that member (the
//! current head ref otherwise).
//!
//! The decisions, the clock and the batch's extractor run belong to the
//! caller: it presents the metadata decision's outcome, the writer's time
//! and the verified batch.

use pos_core::community_lifecycle::{
    CommunityArtifactAdmissionV1, CommunityBudgetQuoteV1, CommunityClockBoundV1,
    CommunityCopyInventoryV1, CommunityCurrentViewV1, CommunityDecisionRowV1,
    CommunityDependencyBundleV1, CommunityGraphCountsV1, CommunityGraphRootV1,
    CommunityHostProgressV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationReferenceV1, CommunityMaterializationV1, CommunityMemberProgressV1,
    CommunityMetadataSchemaV1, CommunityMetadataScopeInputV1, CommunityMetadataScopeV1,
    CommunityNativeNodeReferenceV1, CommunityOriginalProvenanceV1, CommunityPassKeyV1,
    CommunityScopeBindingV1, CommunityScopeMemberV1, CommunityScopeMembersV1,
    CommunitySealedResultV1, CommunitySelectedHeadV1, CommunitySelectionInputV1,
    CommunitySelectionV1, CommunitySharedCountsV1, CommunityTimelineFloorV1,
    CommunityTimelineFloorsV1,
};
use pos_core::{AuthorityTrustRootSealV1, Hash, TimelineId};
use zeroize::Zeroizing;

use super::context_guard::ContextCallV1;
use super::extractor::CommunityArtifactBatchV1;
use super::memory_domain::MemoryCommunityDomainV1;
use super::pass_commit::{
    build_commit_records, CommunityCommitFactsV1, CommunityCommitRecordNameV1,
    CommunityCommitRecordsV1,
};
use super::pass_record::{CommunityPassRecordV1, CommunityPassStatusV1, CommunityReservedPassV1};
use super::pass_writer::{CommunityCommitInputV1, CommunityStagedCommitV1};
use super::private_hash::private_digest;
use super::quarantine::CommunityQuarantineContextV1;
use super::sealer::SealedMetadataV1;

/// The plaintext records the caller presents for the Commit to seal beside
/// the ones it derives.
#[derive(Clone, Copy)]
pub struct CommunityCommitPlaintextsV1<'a> {
    /// The pass quote.
    pub quote: &'a [u8],
    /// The pass scope binding.
    pub scope_binding: &'a [u8],
    /// The pass provenance.
    pub provenance: &'a [u8],
    /// The sealed result the Seal latched.
    pub sealed_result: &'a [u8],
    /// The dependency bundle.
    pub dependency_bundle: &'a [u8],
    /// The execution root of the new graph.
    pub graph_root: &'a [u8],
    /// The progress of each invoked member, in roster order.
    pub member_progress: &'a [&'a [u8]],
    /// The host progress.
    pub host_progress: &'a [u8],
    /// The selected head.
    pub selected_head: &'a [u8],
}

/// The outcome of the caller's fresh metadata `write` decision.
#[derive(Clone, Copy)]
pub struct CommunityCommitMetadataV1 {
    /// The decision's authority row.
    pub row: CommunityDecisionRowV1,
    /// When the decision's owner result expires.
    pub expires_at_micros: u64,
}

/// The authority the Commit's evidence names.
#[derive(Clone)]
pub struct CommunityCommitAuthorityV1 {
    /// The execute decision rows of the Reserve.
    pub execute_rows: Vec<CommunityDecisionRowV1>,
    /// The source decision rows of the Reserve.
    pub source_rows: Vec<CommunityDecisionRowV1>,
    /// The metadata `write` decision, or `None` when it was refused.
    pub metadata: Option<CommunityCommitMetadataV1>,
    /// The admitted recipient identity digest.
    pub recipient_identity_digest: Hash,
    /// The reservation and decision bound of the call.
    pub clock_bound: CommunityClockBoundV1,
}

/// What the Commit changes in the pass state beyond its records.
#[derive(Clone)]
pub struct CommunityCommitEffectsV1 {
    /// The new graph counts.
    pub graph: CommunityGraphCountsV1,
    /// The pass's actual additions, its annotations included.
    pub additions: CommunitySharedCountsV1,
    /// The Annotation nodes the Commit binds.
    pub annotations: u64,
    /// The logical digests of the CES1s added to the selected closure.
    pub closure: Vec<Hash>,
    /// The Observation node whose records join the selected closure.
    pub observation: Option<CommunityNativeNodeReferenceV1>,
    /// The scope rows of the nodes the Commit mints, by ref digest.
    pub scope_rows: Vec<(Hash, Vec<CommunityScopeMemberV1>)>,
    /// The head ref of the first roster member's revision in the new head.
    pub head_ref: CommunityMaterializationReferenceV1,
    /// The host Tick of the selected progress record.
    pub host_tick: u64,
}

/// One Commit's trusted inputs.
pub struct CommunityPassCommitCallV1<'a> {
    /// The installed composition the pass was reserved under.
    pub context: CommunityQuarantineContextV1<'a>,
    /// T.
    pub timeline: TimelineId,
    /// The reservation being committed.
    pub reservation_operation_id: [u8; 16],
    /// The records the Commit seals and re-derives against.
    pub plaintexts: CommunityCommitPlaintextsV1<'a>,
    /// The verified batch, one record per name, in the same order.
    pub batch: &'a CommunityArtifactBatchV1,
    /// The CMI1 names of the batch's records.
    pub names: &'a [CommunityCommitRecordNameV1],
    /// The current view the Commit's evidence binds.
    pub view: &'a CommunityCurrentViewV1,
    /// The copy rows the Commit changes.
    pub copies: &'a [CommunityCopyInventoryV1],
    /// The decisions and the clock.
    pub authority: CommunityCommitAuthorityV1,
    /// The pass state the Commit changes.
    pub effects: CommunityCommitEffectsV1,
}

/// The original outcome of one committed pass: its CPC1. A retry returns it
/// unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityPassCommitReceiptV1 {
    timeline: TimelineId,
    reservation_operation_id: [u8; 16],
    commit_digest: Hash,
    commit: Zeroizing<Vec<u8>>,
}

impl CommunityPassCommitReceiptV1 {
    /// The committed pass's Timeline.
    #[must_use]
    pub const fn timeline(&self) -> TimelineId {
        self.timeline
    }

    /// The committed pass's `reservation_operation_id`.
    #[must_use]
    pub const fn reservation_operation_id(&self) -> [u8; 16] {
        self.reservation_operation_id
    }

    /// `H(CPC1)`.
    #[must_use]
    pub const fn commit_digest(&self) -> Hash {
        self.commit_digest
    }

    /// The canonical CPC1.
    #[must_use]
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }
}

/// One committed pass, retained for its retry.
pub(super) struct CommittedPassCommitV1 {
    /// The protection ID of the pass metadata key that sealed the records.
    pub(super) metadata_key: [u8; 16],
    /// The records sealed before the successor CSI1, with their schemas, in
    /// order.
    pub(super) records: Vec<(CommunityMetadataSchemaV1, SealedMetadataV1)>,
    /// The sealed CPC1.
    pub(super) sealed: SealedMetadataV1,
    /// The canonical CPC1.
    pub(super) commit: Zeroizing<Vec<u8>>,
    /// `H(CPC1)`.
    pub(super) commit_digest: Hash,
    /// The COA1s of the registered records, in record order.
    pub(super) admissions: Vec<CommunityArtifactAdmissionV1>,
    /// The leaf grants of the Reserve's execute rows, ascending.
    pub(super) leaf_grants: Vec<Hash>,
    /// `H_r`: the original evidence is expired at or after it.
    pub(super) evidence_not_after_micros: u64,
}

/// A Commit that passed every read-only check and awaits its writer.
pub struct CommunityStagedPassCommitV1<'a> {
    key: (TimelineId, [u8; 16]),
    context: CommunityQuarantineContextV1<'a>,
    batch: &'a CommunityArtifactBatchV1,
    /// The records sealed before the successor CSI1, in order.
    leading: Vec<(CommunityMetadataSchemaV1, Zeroizing<Vec<u8>>)>,
    commit: Zeroizing<Vec<u8>>,
    commit_digest: Hash,
    admissions: Vec<CommunityArtifactAdmissionV1>,
    input: CommunityCommitInputV1,
    scope: CommunityMetadataScopeV1<'static>,
    metadata_key: [u8; 16],
    /// The CSI1 address that the staging read.
    read_selection: Hash,
    /// The inventory generation that the staging read.
    inventory_generation: u64,
    generation: [u8; 16],
    predecessor_head: Hash,
    decision_bound_micros: u64,
    metadata_expires_at_micros: u64,
    evidence_not_after_micros: u64,
    leaf_grants: Vec<Hash>,
}

impl MemoryCommunityDomainV1 {
    /// Check a Commit and derive its records, leaving the domain untouched.
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a pass that is not this call's live
    /// Sealed pass, a presented sealed result that is not the latched one,
    /// presented records that do not re-derive from the pass record or from
    /// each other, effects that do not match the records, a batch of another
    /// Timeline or generation or one that does not carry the presented
    /// execution root, a view that is not the domain's current one, and the
    /// Commit builder's refusals. `EvidenceUnavailable` for a refused
    /// metadata decision and for an unreadable selection or one sealed under
    /// a key the domain no longer holds.
    pub fn stage_pass_commit<'a>(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        call: &CommunityPassCommitCallV1<'a>,
    ) -> Result<CommunityStagedPassCommitV1<'a>, Error> {
        let (record, result) = self.live_sealed_pass(call)?;
        let metadata = call.authority.metadata.ok_or(Error::EvidenceUnavailable)?;
        let rederived = check_rederived(record, &result, call)?;
        self.stage_commit_records(seal, (record, &rederived), (&result, metadata), call)
    }

    /// The pass is this call's live Sealed pass and the presented sealed
    /// result is the latched one.
    fn live_sealed_pass<'s, 'a>(
        &'s self,
        call: &CommunityPassCommitCallV1<'a>,
    ) -> Result<(&'s CommunityPassRecordV1, CommunitySealedResultV1<'a>), Error> {
        let record = self
            .pass_record(call.timeline, call.reservation_operation_id)
            .filter(|record| record.status == CommunityPassStatusV1::Sealed && record.live)
            .ok_or(Error::InvalidBinding)?;
        invalid(CommunitySealedResultV1::from_canonical_cbor(
            call.plaintexts.sealed_result,
        ))
        .and_then(|result| {
            if record.sealed_result_digest == Some(result.digest()) {
                Ok((record, result))
            } else {
                Err(Error::InvalidBinding)
            }
        })
    }

    /// The Commit's records over the verified batch, and the facts the writer
    /// compares.
    fn stage_commit_records<'a>(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        (record, rederived): (&CommunityPassRecordV1, &CommunityRederivedV1),
        (result, metadata): (&CommunitySealedResultV1<'_>, CommunityCommitMetadataV1),
        call: &CommunityPassCommitCallV1<'a>,
    ) -> Result<CommunityStagedPassCommitV1<'a>, Error> {
        let reserved = &record.reserved;
        let pass_key = reserved.reservation.pass_key;
        let (anchor, _, read_selection) = self.read_selection(call.context)?;
        self.check_view(call, pass_key)?;
        if call.batch.coordinates() != (pass_key.timeline(), pass_key.generation()) {
            return Err(Error::InvalidBinding);
        }
        let records = build_commit_records(
            seal,
            &self.commit_facts(
                reserved,
                (
                    result.digest(),
                    result.as_input().candidate_head_digest,
                    result.as_input().dependency_bundle_digest,
                ),
                (&call.authority, call.view, metadata.row),
            ),
            call.batch.records(),
            call.names,
        )?;
        let current = self
            .agreed_view(call.timeline)
            .map(|selected| selected.head_ref);
        check_effects(call, (record, rederived), (&records, current))?;
        CommunityMetadataScopeV1::new(CommunityMetadataScopeInputV1 {
            store_incarnation: self.store_incarnation,
            metadata_anchor_timeline: anchor.0,
            metadata_anchor_generation: anchor.1,
            protection_operation_id: reserved.metadata_key,
            scope_members: CommunityScopeMembersV1::from_members(&[]),
            metadata_not_after_micros: call
                .context
                .binding
                .metadata_policy
                .as_input()
                .metadata_not_after_micros,
        })
        .map(|scope| CommunityStagedPassCommitV1 {
            key: (call.timeline, call.reservation_operation_id),
            context: call.context,
            batch: call.batch,
            leading: leading_records(call, &records),
            commit: Zeroizing::new(records.commit().to_vec()),
            commit_digest: records.commit_digest(),
            admissions: records.into_admissions(),
            input: commit_input(call, result.as_input().candidate_head_digest),
            scope,
            metadata_key: reserved.metadata_key,
            read_selection,
            inventory_generation: self.inventory_generation,
            generation: pass_key.generation(),
            predecessor_head: reserved.reservation.predecessor_head_digest,
            decision_bound_micros: call.authority.clock_bound.decision_bound_micros,
            metadata_expires_at_micros: metadata.expires_at_micros,
            evidence_not_after_micros: reserved.reservation.evidence_not_after_micros,
            leaf_grants: leaf_grants(&call.authority.execute_rows),
        })
    }

    /// The facts the Commit's records derive from.
    pub(super) fn commit_facts(
        &self,
        reserved: &CommunityReservedPassV1,
        (sealed_result_digest, selected_head_digest, dependency_bundle_digest): (Hash, Hash, Hash),
        (authority, view, metadata_row): (
            &CommunityCommitAuthorityV1,
            &CommunityCurrentViewV1,
            CommunityDecisionRowV1,
        ),
    ) -> CommunityCommitFactsV1 {
        let mut decision_rows = authority.execute_rows.clone();
        decision_rows.extend_from_slice(&authority.source_rows);
        decision_rows.push(metadata_row);
        CommunityCommitFactsV1 {
            store_incarnation: self.store_incarnation,
            reservation: reserved.reservation,
            sealed_result_digest,
            selected_head_digest,
            dependency_bundle_digest,
            inventory_generation: self.inventory_generation,
            decision_rows,
            current_view_digest: view.digest(),
            recipient_identity_digest: authority.recipient_identity_digest,
            clock_bound: authority.clock_bound,
            generation_horizon_micros: reserved.generation_horizon_micros,
        }
    }

    /// The presented view is the one the domain would read now: T, G, the
    /// inventory generation, the selected frontier and the head ref.
    fn check_view(
        &self,
        call: &CommunityPassCommitCallV1<'_>,
        pass_key: CommunityPassKeyV1,
    ) -> Result<(), Error> {
        let view = call.view.as_input();
        let selected = self
            .agreed_view(call.timeline)
            .ok_or(Error::EvidenceUnavailable)?;
        let facts = [
            view.timeline == pass_key.timeline(),
            view.generation == pass_key.generation(),
            view.inventory_generation == self.inventory_generation,
            view.frontier == selected.frontier,
            view.selected_head == Some(selected.head_ref),
        ];
        if facts.iter().all(|fact| *fact) {
            Ok(())
        } else {
            Err(Error::InvalidBinding)
        }
    }

    /// Run the writer's checks and commit a staged Commit atomically.
    ///
    /// `held` must be a call that holds this domain's context, and
    /// `writer_time_micros` is the call's trusted time at the writer.
    ///
    /// # Errors
    /// Returns `ContextClosed` once this domain's context has latched and
    /// `OperationActive` for a `held` call of another context. Then, in this
    /// order, `ContextClosed` for a writer time at or after the decision
    /// bound, `EvidenceUnavailable` for one at or after the metadata owner
    /// result's expiry, for an unreadable selection and for one with no floor
    /// for T, `StaleGeneration` and `StaleFrontier` for a moved generation or
    /// selected head, `ContextClosed` for an inventory generation or CSI1
    /// that moved since the staging, and `InvalidBinding` for a batch that
    /// binds more rows than the pass's pending entry. The context also
    /// latches, and the call gives `ContextClosed`, when the records cannot
    /// be sealed or published; no pass state changes then.
    pub fn commit_staged_pass(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        held: &ContextCallV1,
        staged: CommunityStagedPassCommitV1<'_>,
        writer_time_micros: u64,
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        held.check_holds(&self.context)?;
        let (successor, token) = self.fence_pass_commit(held, &staged, writer_time_micros)?;
        self.publish_pass_commit(seal, staged, (&successor, token))
            .map_err(|_| {
                held.latch();
                Error::ContextClosed
            })
    }

    /// The writer's checks, which return the successor CSI1 and the writer's
    /// token.
    fn fence_pass_commit(
        &self,
        held: &ContextCallV1,
        staged: &CommunityStagedPassCommitV1<'_>,
        writer_time_micros: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, CommunityStagedCommitV1), Error> {
        if writer_time_micros >= staged.decision_bound_micros {
            held.latch();
            return Err(Error::ContextClosed);
        }
        if writer_time_micros >= staged.metadata_expires_at_micros {
            return Err(Error::EvidenceUnavailable);
        }
        let (_, current, address) = self.read_selection(staged.context)?;
        let successor = community_commit_selection_v1(
            &current,
            staged.key.0,
            (
                staged.generation,
                staged.predecessor_head,
                staged.input.selected_head,
            ),
        )?;
        if self.inventory_generation != staged.inventory_generation
            || address != staged.read_selection
        {
            held.latch();
            return Err(Error::ContextClosed);
        }
        self.stage_commit(staged.input.clone())
            .map(|token| (successor, token))
    }

    /// Seal the Commit's records in order, publish the batch and apply the
    /// writer's Commit, then swap in the successor CSI1.
    ///
    /// The staged entry is the one the fence just checked, so the apply
    /// cannot refuse once the batch is published.
    fn publish_pass_commit(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: CommunityStagedPassCommitV1<'_>,
        (successor, token): (&[u8], CommunityStagedCommitV1),
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        let sealed = self.seal_commit_set(&staged, successor)?;
        self.store.commit_community_artifact_batch(staged.batch)?;
        self.apply_commit(seal, token)
            .map(|()| self.retain_commit(staged, sealed))
    }

    /// Seal the Commit's record set in order under the pass metadata key.
    fn seal_commit_set(
        &mut self,
        staged: &CommunityStagedPassCommitV1<'_>,
        successor: &[u8],
    ) -> Result<CommunitySealedCommitV1, Error> {
        self.keys
            .get_mut(&staged.metadata_key)
            .ok_or(Error::EvidenceUnavailable)
            .and_then(|vault| {
                let scope = &staged.scope;
                staged
                    .leading
                    .iter()
                    .map(|(schema, plaintext)| {
                        vault
                            .seal(scope, *schema, plaintext)
                            .map(|sealed| (*schema, sealed))
                    })
                    .collect::<Result<Vec<_>, Error>>()
                    .and_then(|records| {
                        vault
                            .seal(scope, CommunityMetadataSchemaV1::Csi1, successor)
                            .and_then(|selection| {
                                vault
                                    .seal(scope, CommunityMetadataSchemaV1::Cpc1, &staged.commit)
                                    .map(|commit| CommunitySealedCommitV1 {
                                        records,
                                        selection,
                                        commit,
                                    })
                            })
                    })
            })
    }

    /// Swap in the successor CSI1, advance the inventory generation and
    /// retain the Commit.
    fn retain_commit(
        &mut self,
        staged: CommunityStagedPassCommitV1<'_>,
        sealed: CommunitySealedCommitV1,
    ) -> CommunityPassCommitReceiptV1 {
        self.selection = Some((staged.metadata_key, sealed.selection));
        self.inventory_generation += 1;
        let original = CommittedPassCommitV1 {
            metadata_key: staged.metadata_key,
            records: sealed.records,
            sealed: sealed.commit,
            commit: staged.commit,
            commit_digest: staged.commit_digest,
            admissions: staged.admissions,
            leaf_grants: staged.leaf_grants,
            evidence_not_after_micros: staged.evidence_not_after_micros,
        };
        let receipt = receipt_of(staged.key, &original);
        self.pass_commits.insert(staged.key, original);
        receipt
    }

    /// The original receipt of the Commit of `(timeline,
    /// reservation_operation_id)`, as a discovery at `sample_micros` finds
    /// it.
    ///
    /// The retained sealed CPC1 and its key must be there (12); a sample at
    /// or after `H_r` is expired (13); then the CPC1 must still open as the
    /// retained bytes (12).
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` and `EvidenceExpired` as above.
    pub fn original_commit(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
        sample_micros: u64,
    ) -> Result<CommunityPassCommitReceiptV1, Error> {
        let key = (timeline, reservation_operation_id);
        let original = self
            .pass_commits
            .get(&key)
            .ok_or(Error::EvidenceUnavailable)?;
        let vault = self
            .keys
            .get(&original.metadata_key)
            .ok_or(Error::EvidenceUnavailable)?;
        if sample_micros >= original.evidence_not_after_micros {
            return Err(Error::EvidenceExpired);
        }
        let opened = vault.open(&original.sealed)?;
        if opened.as_slice() == original.commit.as_slice() {
            Ok(receipt_of(key, original))
        } else {
            Err(Error::EvidenceUnavailable)
        }
    }

    /// The records the Commit of `(timeline, reservation_operation_id)`
    /// sealed before the successor CSI1, opened under the pass metadata key:
    /// each schema with its plaintext, in sealing order.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a pass with no retained Commit, a
    /// missing key and a record that no longer opens.
    pub fn commit_records(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> Result<CommunityOpenedRecordsV1, Error> {
        self.pass_commits
            .get(&(timeline, reservation_operation_id))
            .ok_or(Error::EvidenceUnavailable)
            .and_then(|original| {
                self.keys
                    .get(&original.metadata_key)
                    .ok_or(Error::EvidenceUnavailable)
                    .and_then(|vault| {
                        original
                            .records
                            .iter()
                            .map(|(schema, sealed)| {
                                vault.open(sealed).map(|plaintext| (*schema, plaintext))
                            })
                            .collect()
                    })
            })
    }

    /// The COA1s the Commit of `(timeline, reservation_operation_id)`
    /// minted, in the order of its CMI1s: empty for a pass with no retained
    /// Commit.
    #[must_use]
    pub fn commit_admissions(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> &[CommunityArtifactAdmissionV1] {
        self.pass_commits
            .get(&(timeline, reservation_operation_id))
            .map(|original| original.admissions.as_slice())
            .unwrap_or_default()
    }

    /// The leaf grants of the Reserve's execute rows of the committed pass,
    /// ascending: the original principal's grants.
    #[must_use]
    pub fn commit_leaf_grants(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> Option<&[Hash]> {
        self.pass_commits
            .get(&(timeline, reservation_operation_id))
            .map(|original| original.leaf_grants.as_slice())
    }
}

/// A record schema with its opened plaintext.
pub type CommunityOpenedRecordsV1 = Vec<(CommunityMetadataSchemaV1, Zeroizing<Vec<u8>>)>;

/// The sealed records of one Commit.
struct CommunitySealedCommitV1 {
    records: Vec<(CommunityMetadataSchemaV1, SealedMetadataV1)>,
    selection: SealedMetadataV1,
    commit: SealedMetadataV1,
}

/// The receipt of a retained Commit.
fn receipt_of(
    key: (TimelineId, [u8; 16]),
    original: &CommittedPassCommitV1,
) -> CommunityPassCommitReceiptV1 {
    CommunityPassCommitReceiptV1 {
        timeline: key.0,
        reservation_operation_id: key.1,
        commit_digest: original.commit_digest,
        commit: original.commit.clone(),
    }
}

/// Map any refusal of a presented record to `InvalidBinding`.
fn invalid<T>(result: Result<T, Error>) -> Result<T, Error> {
    result.map_err(|_| Error::InvalidBinding)
}

/// What the presented records name that the effects must equal.
struct CommunityRederivedV1 {
    graph: CommunityGraphCountsV1,
    host_tick: u64,
}

/// The presented records agree with the pass record and with each other: the
/// bundle and the head the sealed result names, the quote, scope binding and
/// provenance the record holds, the provenance's budget and scope, the
/// execution root the batch and the bundle carry, and the progress records the
/// sealed result and the head name.
fn check_rederived(
    record: &CommunityPassRecordV1,
    result: &CommunitySealedResultV1<'_>,
    call: &CommunityPassCommitCallV1<'_>,
) -> Result<CommunityRederivedV1, Error> {
    let plaintexts = call.plaintexts;
    let bundle = invalid(CommunityDependencyBundleV1::from_canonical_cbor(
        plaintexts.dependency_bundle,
    ))?;
    let provenance = invalid(CommunityOriginalProvenanceV1::from_canonical_cbor(
        plaintexts.provenance,
    ))?;
    let scope = invalid(CommunityScopeBindingV1::from_canonical_cbor(
        plaintexts.scope_binding,
    ))?;
    let quote = invalid(CommunityBudgetQuoteV1::from_canonical_cbor(
        plaintexts.quote,
    ))?
    .digest();
    let root = invalid(CommunityGraphRootV1::from_canonical_cbor(
        plaintexts.graph_root,
    ))?
    .digest();
    let sealed = result.as_input();
    let (progress, host_tick) = progress_facts(record, result, plaintexts)?;
    let facts = [
        sealed.dependency_bundle_digest == bundle.digest(),
        sealed.candidate_head_digest == head_digest(plaintexts.selected_head),
        quote == record.reserved.cbq1_digest,
        scope.digest() == record.reserved.csb1_digest,
        provenance.digest() == record.reserved.cpv1_digest,
        provenance.as_input().budget_identity == quote,
        provenance.as_input().scope_binding_digest == scope.digest(),
        bundle.as_input().graph_root_digest == root,
        call.batch.graph_root_digest() == Some(root),
    ];
    if facts.iter().chain(progress.iter()).all(|fact| *fact) {
        Ok(CommunityRederivedV1 {
            graph: bundle.as_input().graph_counts,
            host_tick,
        })
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The facts of the progress records and the host Tick of the CST1: the CST1
/// and the selected head name T and G, the head names the CST1 it commits to,
/// and each CMS1 is the digest the sealed result lists, in order.
fn progress_facts(
    record: &CommunityPassRecordV1,
    result: &CommunitySealedResultV1<'_>,
    plaintexts: CommunityCommitPlaintextsV1<'_>,
) -> Result<([bool; 4], u64), Error> {
    let pass_key = record.reserved.reservation.pass_key;
    let host = invalid(CommunityHostProgressV1::from_canonical_cbor(
        plaintexts.host_progress,
    ))?;
    let selected = invalid(CommunitySelectedHeadV1::from_canonical_cbor(
        plaintexts.selected_head,
    ))?;
    let selected = selected.as_input();
    let coordinates = (pass_key.timeline(), pass_key.generation());
    let facts = [
        (host.timeline(), host.generation()) == coordinates,
        (selected.timeline, selected.generation) == coordinates,
        selected.host_progress_digest == host.digest(),
        result
            .as_input()
            .new_member_progress_digests
            .iter()
            .eq(plaintexts
                .member_progress
                .iter()
                .map(|progress| progress_digest(progress))),
    ];
    Ok((facts, host.host_tick().unwrap_or(0)))
}

/// The effects the caller presents are the ones the parsed records name.
fn check_effects(
    call: &CommunityPassCommitCallV1<'_>,
    (record, rederived): (&CommunityPassRecordV1, &CommunityRederivedV1),
    (records, current): (
        &CommunityCommitRecordsV1,
        Option<CommunityMaterializationReferenceV1>,
    ),
) -> Result<(), Error> {
    let effects = &call.effects;
    let facts = [
        effects.graph == rederived.graph,
        effects.host_tick == rederived.host_tick,
        expected_head_ref(call.plaintexts.member_progress, record, (records, current))
            == Some(effects.head_ref),
    ];
    if facts.iter().all(|fact| *fact) {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}

/// The head ref the Commit leaves: the first roster member's state revision
/// the Commit mints when that member is invoked, and the current head ref
/// otherwise.
pub(super) fn expected_head_ref(
    member_progress: &[&[u8]],
    record: &CommunityPassRecordV1,
    (records, current): (
        &CommunityCommitRecordsV1,
        Option<CommunityMaterializationReferenceV1>,
    ),
) -> Option<CommunityMaterializationReferenceV1> {
    record
        .reserved
        .members
        .first()
        .filter(|member| member.roster_index == 0)
        .map_or(current, |member| {
            member_progress
                .iter()
                .filter_map(|progress| {
                    CommunityMemberProgressV1::from_canonical_cbor(progress).ok()
                })
                .map(|progress| *progress.as_input())
                .find(|progress| progress.member_binding_digest == member.cmb1_digest)
                .and_then(|progress| minted_state_ref(records, progress.state_revision_digest))
        })
}

/// The materialization reference of the state revision with `logical_digest`
/// that the Commit mints.
pub(super) fn minted_state_ref(
    records: &CommunityCommitRecordsV1,
    logical_digest: Hash,
) -> Option<CommunityMaterializationReferenceV1> {
    records
        .materializations()
        .iter()
        .filter_map(|bytes| CommunityMaterializationV1::from_canonical_cbor(bytes).ok())
        .map(|materialization| *materialization.as_input())
        .find(|input| {
            input.record_magic == *b"CSR1" && input.logical_record_digest == logical_digest
        })
        .map(|input| input.materialization)
}

/// `H(CSH1)`.
fn head_digest(selected_head: &[u8]) -> Hash {
    private_digest(b"PiglorOS.Community.CSH1.v1", &[selected_head])
}

/// `H(CMS1)`.
fn progress_digest(progress: &[u8]) -> Hash {
    private_digest(b"PiglorOS.Community.CMS1.v1", &[progress])
}

/// The records the Commit seals before the successor CSI1, in order: the
/// quote, the scope binding, the provenance, the sealed result, the
/// dependency bundle, the execution root, each member's progress, the host
/// progress, the selected head, the view, the evidence, each CMI1 and each
/// copy row.
fn leading_records(
    call: &CommunityPassCommitCallV1<'_>,
    records: &CommunityCommitRecordsV1,
) -> Vec<(CommunityMetadataSchemaV1, Zeroizing<Vec<u8>>)> {
    let plaintexts = call.plaintexts;
    let owned = |bytes: &[u8]| Zeroizing::new(bytes.to_vec());
    let mut leading = vec![
        (CommunityMetadataSchemaV1::Cbq1, owned(plaintexts.quote)),
        (
            CommunityMetadataSchemaV1::Csb1,
            owned(plaintexts.scope_binding),
        ),
        (
            CommunityMetadataSchemaV1::Cpv1,
            owned(plaintexts.provenance),
        ),
        (
            CommunityMetadataSchemaV1::Cps1,
            owned(plaintexts.sealed_result),
        ),
        (
            CommunityMetadataSchemaV1::Cpd1,
            owned(plaintexts.dependency_bundle),
        ),
        (
            CommunityMetadataSchemaV1::Cgr1,
            owned(plaintexts.graph_root),
        ),
    ];
    leading.extend(
        plaintexts
            .member_progress
            .iter()
            .map(|progress| (CommunityMetadataSchemaV1::Cms1, owned(progress))),
    );
    leading.push((
        CommunityMetadataSchemaV1::Cst1,
        owned(plaintexts.host_progress),
    ));
    leading.push((
        CommunityMetadataSchemaV1::Csh1,
        owned(plaintexts.selected_head),
    ));
    leading.push((
        CommunityMetadataSchemaV1::Cav1,
        call.view.to_canonical_cbor(),
    ));
    leading.push((CommunityMetadataSchemaV1::Cau1, owned(records.evidence())));
    leading.extend(
        records
            .materializations()
            .iter()
            .map(|materialization| (CommunityMetadataSchemaV1::Cmi1, materialization.clone())),
    );
    leading.extend(
        call.copies
            .iter()
            .map(|copy| (CommunityMetadataSchemaV1::Cci1, copy.to_canonical_cbor())),
    );
    leading
}

/// The writer's input of the Commit.
fn commit_input(
    call: &CommunityPassCommitCallV1<'_>,
    selected_head: Hash,
) -> CommunityCommitInputV1 {
    let effects = call.effects.clone();
    CommunityCommitInputV1 {
        timeline: call.timeline,
        reservation_operation_id: call.reservation_operation_id,
        selected_head,
        graph: effects.graph,
        additions: effects.additions,
        annotations: effects.annotations,
        closure: effects.closure,
        observation: effects.observation,
        bound_rows: call.batch.records().len() as u64,
        scope_rows: effects.scope_rows,
        registration_closure: call.batch.closure_index().to_vec(),
        head_ref: effects.head_ref,
        host_tick: effects.host_tick,
    }
}

/// The leaf grants of the execute `rows`, ascending and without repeats.
fn leaf_grants(rows: &[CommunityDecisionRowV1]) -> Vec<Hash> {
    let mut grants: Vec<Hash> = rows.iter().map(|row| row.leaf_grant_id).collect();
    grants.sort_unstable();
    grants.dedup();
    grants
}

/// The successor CSI1 of a Commit: T's floor selects `head`, nothing else
/// changes.
///
/// `selection` names the generation and the head the floor must hold:
/// `(generation, expected_head, head)`.
///
/// # Errors
/// Returns `EvidenceUnavailable` for a CSI1 that does not decode or has no
/// floor for T, `StaleGeneration` for a floor of another active generation
/// and `StaleFrontier` for one that selects another head.
pub(super) fn community_commit_selection_v1(
    current: &[u8],
    timeline: TimelineId,
    selection: ([u8; 16], Hash, Hash),
) -> Result<Zeroizing<Vec<u8>>, Error> {
    CommunitySelectionV1::from_canonical_cbor(current)
        .map_err(|_| Error::EvidenceUnavailable)
        .and_then(|current| {
            let fields = current.as_input();
            fields
                .timeline_floors
                .iter()
                .collect::<Result<Vec<_>, Error>>()
                .and_then(|mut floors| {
                    select_head(&mut floors, timeline, selection).and_then(|()| {
                        CommunitySelectionV1::new(CommunitySelectionInputV1 {
                            store_incarnation: fields.store_incarnation,
                            installed_catalogue_digest: fields.installed_catalogue_digest,
                            native_profile_digest: fields.native_profile_digest,
                            highest_native_producer_ordinal: fields.highest_native_producer_ordinal,
                            timeline_floors: CommunityTimelineFloorsV1::from_floors(&floors),
                            metadata_not_after_micros: fields.metadata_not_after_micros,
                        })
                        .map(|successor| successor.to_canonical_cbor())
                    })
                })
        })
}

/// Point T's floor at `head` after checking its generation and head.
fn select_head(
    floors: &mut [CommunityTimelineFloorV1<'_>],
    timeline: TimelineId,
    (generation, expected_head, head): ([u8; 16], Hash, Hash),
) -> Result<(), Error> {
    let floor = floors
        .iter_mut()
        .find(|floor| floor.timeline == timeline)
        .ok_or(Error::EvidenceUnavailable)?;
    if floor.active_generation != Some(generation) {
        return Err(Error::StaleGeneration);
    }
    if floor.selected_head != Some(expected_head) {
        return Err(Error::StaleFrontier);
    }
    floor.selected_head = Some(head);
    Ok(())
}
