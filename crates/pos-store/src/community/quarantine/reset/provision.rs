//! The metadata key and sealed records of one reset.
//!
//! A reset provisions one metadata key and seals, in order, its CCI1, CAV1,
//! CAU1, CQC1, CQR1 and CQO1 under it, then closes the key for encryption.
//! The CAV1 states T's selection, the administrative and metadata decisions'
//! chains and the member's trust row only. The CAU1 binds no object and
//! holds exactly the administrative and metadata `write` decisions.

use pos_core::community_lifecycle::{
    community_recipient_identity_digest_v1, CommunityArtifactOperationV1,
    CommunityAuthorityEvidenceInputV1, CommunityAuthorityEvidenceV1, CommunityAuthorityViewRowV1,
    CommunityClockBoundV1, CommunityCurrentViewV1, CommunityDecisionRowV1, CommunityKeyIntentV1,
    CommunityLifecycleErrorV1 as Error, CommunityMetadataSchemaV1,
};
use pos_core::{AuthorizationRequestV1, Hash, TimelineId};
use zeroize::Zeroizing;

use super::{CommunityQuarantineResetCallV1, ResetAuthorityV1, ResetRecordsV1, ResetSealedV1};
use crate::community::current_view_head::{CommunityHeadViewV1, CommunityViewRowsV1};
use crate::community::lifecycle_authority::CommunityLifecycleAuthorityV1;
use crate::community::memory_domain::MemoryCommunityDomainV1;
use crate::community::pass_abort::decision_row;
use crate::community::quarantine::evidence::{metadata_key, MetadataFactsV1};
use crate::community::quarantine::MemberV1;
use crate::community::store_domain::CommunityStoreDomainV1;

/// What the sealed records of one reset are built from.
pub(super) struct SealFactsV1<'a> {
    pub(super) call: &'a CommunityQuarantineResetCallV1<'a>,
    pub(super) authority: &'a ResetAuthorityV1,
    pub(super) member: &'a MemberV1,
    pub(super) records: &'a ResetRecordsV1,
    /// The metadata horizon.
    pub(super) horizon: u64,
    /// The inventory generation the operation read, before the commit
    /// advances it.
    pub(super) inventory_generation: u64,
}

impl SealFactsV1<'_> {
    /// The facts of the reset's metadata key.
    const fn metadata(&self) -> MetadataFactsV1 {
        MetadataFactsV1 {
            control_operation_id: self.call.control_operation_id,
            timeline: self.call.timeline,
            generation: self.call.expected_generation,
            anchor: self.member.anchor,
            horizon: self.horizon,
            authority_request_digest: self.authority.metadata.request_digest,
        }
    }
}

impl MemoryCommunityDomainV1 {
    /// Provision the reset's metadata key and seal its records under it.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a head the pass state does not hold,
    /// a chain or trust row that cannot be read and a missing clock latch;
    /// `CapacityExhausted` when the key cannot seal; and the codec refusals.
    pub(super) fn seal_reset(
        &self,
        lifecycle: &CommunityLifecycleAuthorityV1,
        facts: &SealFactsV1<'_>,
    ) -> Result<ResetSealedV1, Error> {
        let metadata = facts.metadata();
        metadata_key(&metadata).and_then(|key| {
            let view = self.reset_view(lifecycle, facts, key.intent())?;
            let evidence = reset_evidence(self.store_incarnation, lifecycle, facts, &view)?;
            let records = facts.records;
            let plaintexts = [
                (CommunityMetadataSchemaV1::Cav1, view.to_canonical_cbor()),
                (CommunityMetadataSchemaV1::Cau1, evidence),
                (CommunityMetadataSchemaV1::Cqc1, records.request.clone()),
                (CommunityMetadataSchemaV1::Cqr1, records.revision.clone()),
                (CommunityMetadataSchemaV1::Cqo1, records.outcome.clone()),
            ];
            let sealed: Vec<_> = plaintexts
                .iter()
                .map(|(schema, plaintext)| (*schema, plaintext.as_slice()))
                .collect();
            self.seal_with(&metadata, Some(key), &sealed)
                .map(|(key, records)| ResetSealedV1 { key, records })
        })
    }

    /// T's selection with the administrative and metadata decisions'
    /// authority rows.
    fn reset_head(&self, facts: &SealFactsV1<'_>) -> Result<CommunityHeadViewV1, Error> {
        let authority = facts.authority;
        CommunityStoreDomainV1::authority_row(
            self,
            authority.leaf_grant_id,
            &authority.administrative_request,
        )
        .and_then(|row| {
            self.joined_head(
                facts.call.timeline,
                row,
                (
                    authority.metadata.leaf_grant_id,
                    &authority.metadata.request,
                ),
            )
        })
    }

    /// T's selection with the authority row of the administrative decision
    /// joined by the metadata `write` decision's (`metadata`: its leaf grant
    /// and request).
    pub(super) fn joined_head(
        &self,
        timeline: TimelineId,
        administrative: CommunityAuthorityViewRowV1,
        metadata: (Hash, &AuthorizationRequestV1),
    ) -> Result<CommunityHeadViewV1, Error> {
        self.head_view(timeline, vec![administrative], metadata)
    }

    /// The CAV1 of the reset, read inside its guard: T's selection with the
    /// administrative and metadata decisions' authority rows, the member's
    /// trust row only, the metadata key's row and the clock latch.
    fn reset_view(
        &self,
        lifecycle: &CommunityLifecycleAuthorityV1,
        facts: &SealFactsV1<'_>,
        key: &CommunityKeyIntentV1,
    ) -> Result<CommunityCurrentViewV1, Error> {
        let call = facts.call;
        self.reset_head(facts)
            .and_then(|head| {
                self.trust_row(
                    lifecycle.trust_scope(),
                    (call.implementation.plugin_id(), facts.member.pmf1_digest),
                )
                .map(|trust_row| (head, trust_row))
            })
            .and_then(|(head, trust_row)| {
                self.current_view(
                    head,
                    CommunityViewRowsV1 {
                        coordinates: (
                            call.timeline,
                            call.expected_generation,
                            facts.inventory_generation,
                        ),
                        trust_rows: vec![trust_row],
                        keys: &[key],
                    },
                )
            })
    }
}

/// The CAU1 of the reset: Control, `H(CQC1)`, no object row and exactly the
/// administrative decision and the metadata `write` decision.
fn reset_evidence(
    store_incarnation: [u8; 16],
    lifecycle: &CommunityLifecycleAuthorityV1,
    facts: &SealFactsV1<'_>,
    view: &CommunityCurrentViewV1,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let authority = facts.authority;
    CommunityAuthorityEvidenceV1::new(CommunityAuthorityEvidenceInputV1 {
        store_incarnation,
        timeline: facts.call.timeline,
        generation: facts.call.expected_generation,
        operation: CommunityArtifactOperationV1::Control(facts.call.control_operation_id),
        input_identity: facts.records.request_digest,
        object_bindings: vec![],
        inventory_generation: facts.inventory_generation,
        current_premise_digest: view.digest(),
        decision_rows: decision_rows(authority),
        recipient_identity_digest: community_recipient_identity_digest_v1(
            lifecycle.member_recipient(),
        ),
        clock_bound: CommunityClockBoundV1 {
            reservation_id: authority.reservation_id,
            reservation_sample_micros: authority.sample_micros,
            decision_bound_micros: authority.bound_micros,
        },
        evidence_not_after_micros: facts.horizon,
    })
    .map(|evidence| evidence.to_canonical_cbor())
}

/// The administrative and metadata `write` decisions' rows, sorted.
fn decision_rows(authority: &ResetAuthorityV1) -> Vec<CommunityDecisionRowV1> {
    let metadata = &authority.metadata;
    ordered_rows([
        decision_row(
            &authority.administrative_request,
            Hash::from_bytes(authority.authorization_ref.digest),
            authority.leaf_grant_id,
        ),
        decision_row(
            &metadata.request,
            metadata.decision_digest,
            metadata.leaf_grant_id,
        ),
    ])
}

/// `rows` in ascending order.
pub(super) fn ordered_rows(mut rows: [CommunityDecisionRowV1; 2]) -> Vec<CommunityDecisionRowV1> {
    rows.sort_unstable();
    rows.to_vec()
}
