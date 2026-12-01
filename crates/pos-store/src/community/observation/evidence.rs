//! The materialization's own CSB1 and CPV1 (ADR-129 revision 9, R9.7
//! "Bindings"; owner decision of 2026-11-28 on #560, an R9.7 erratum
//! candidate).
//!
//! They are `Control` records of identity `M_id` over `input_identity` =
//! `H(CPE1)`:
//!
//! - the CSB1 coverage rows are one `[typed input ref digest, scope set
//!   digest]` per Observation input (the CES1 refs, or the one
//!   `SourceGenesis` ref of an empty cut), and its scope members are the
//!   materialization's distinct scope rows;
//! - the CPV1 source roots are those same typed input refs, its rule bundle
//!   the CDP1 `execution_profile_digest` and its budget identity the pass's
//!   CBQ1 digest, for a materialization has no CBQ1 of its own.
//!
//! The Observation CPN1 carries the two digests, so the pipeline calls
//! [`CommunityObservationSourcesV1::evidence`] before
//! [`CommunityObservationSourcesV1::finish`], whose bindings carry the
//! evidence's `source_proof_digest`.
//!
//! The materialization's own CAU1 is `Control`, identity `M_id`, over the
//! same `H(CPE1)`; its decision rows are the pass's R9.5 `read` rows and
//! execute rows, and its object bindings are the COW1 addresses of its
//! records, sorted ascending ([`CommunityObservationSourcesV1::authority`]).

use pos_core::community_lifecycle::{
    CommunityArtifactOperationV1, CommunityAuthorityEvidenceInputV1, CommunityAuthorityEvidenceV1,
    CommunityClockBoundV1, CommunityDecisionRowV1, CommunityLifecycleErrorV1 as Error,
    CommunityObjectBindingV1, CommunityObservationEventRowV1, CommunityOriginalProvenanceInputV1,
    CommunityOriginalProvenanceV1, CommunityScopeBindingInputV1, CommunityScopeBindingV1,
    CommunityScopeCoverageRowV1, CommunityScopeCoverageRowsV1, CommunityScopeMembersV1,
    CommunityTypedInputRefV1, CommunityTypedInputRefsV1,
};
use pos_core::{Hash, TimelineId};
use zeroize::Zeroizing;

use super::{distinct_members, scope_set_digest, CommunityObservationSourcesV1};

/// Whether the decision rows hold the request digest of every authority row:
/// the R9.5 `read` decisions the CPE1 commits to.
pub(in crate::community) fn holds_reads(
    authority: &[(TimelineId, Hash)],
    decisions: &[CommunityDecisionRowV1],
) -> bool {
    authority
        .iter()
        .all(|(_, request)| decisions.iter().any(|row| row.request_digest == *request))
}

/// The canonical rows of the empty scope: the empty array.
const EMPTY_SCOPE_ROWS: [u8; 1] = [0x80];

/// Inputs of the materialization's CSB1 and CPV1 from the Reserve pipeline.
#[derive(Clone, Copy)]
pub struct CommunityObservationEvidenceInputV1<'a> {
    /// The domain's store incarnation.
    pub store_incarnation: [u8; 16],
    /// The CES1 ARD1 registration address of each row, in row order.
    pub source_registrations: &'a [Hash],
    /// One `[U, request_digest]` Event-history `read` row per owning
    /// Timeline, sorted by U (R9.5).
    pub authority_rows: &'a [(TimelineId, Hash)],
    /// The pass's CBQ1 digest.
    pub budget_identity: Hash,
}

/// What the materialization's CAU1 reads from the Reserve pipeline.
///
/// The view is the Reserve's own: the materialization commits in the
/// Reserve's transaction under its guard, so it reads the one current view.
#[derive(Clone, Copy)]
pub struct CommunityObservationAuthorityInputV1<'a> {
    /// The COW1 objects of the materialization's records, in any order.
    pub objects: &'a [CommunityObjectBindingV1],
    /// The inventory generation the verifier read.
    pub inventory_generation: u64,
    /// `H(CAV1)` of the current view the verifier read.
    pub current_premise_digest: Hash,
    /// The R9.5 `read` rows and the pass's execute rows, in any order.
    pub decision_rows: &'a [CommunityDecisionRowV1],
    /// The installed member recipient's identity digest.
    pub recipient_identity_digest: Hash,
    /// The call's trusted-clock reservation and decision bound.
    pub clock_bound: CommunityClockBoundV1,
    /// The registrations `evidence` was built over: `authority` recomputes
    /// `H(CPE1)` from them and refuses evidence of another cut.
    pub source_registrations: &'a [Hash],
    /// The authority rows `evidence` was built over.
    pub authority_rows: &'a [(TimelineId, Hash)],
}

/// The materialization's CAU1 with its digest.
pub struct CommunityObservationAuthorityV1 {
    /// Canonical CAU1.
    pub evidence: Zeroizing<Vec<u8>>,
    /// `H(CAU1)`, the digest the COA1 attestations bind.
    pub evidence_digest: Hash,
}

/// The materialization's CSB1 and CPV1 with their digests.
pub struct CommunityObservationEvidenceV1 {
    /// The domain's store incarnation the CSB1 and CPV1 bind, which the CAU1
    /// binds too: it is carried once.
    pub store_incarnation: [u8; 16],
    /// Canonical CSB1.
    pub scope_binding: Zeroizing<Vec<u8>>,
    /// `H(CSB1)`, the Observation CPN1's `scope_binding_digest`.
    pub scope_binding_digest: Hash,
    /// Canonical CPV1.
    pub provenance: Zeroizing<Vec<u8>>,
    /// `H(CPV1)`, the Observation CPN1's `provenance_digest`.
    pub provenance_digest: Hash,
    /// `H(CPE1)`, the `input_identity` of both records and of the CAU1.
    pub source_proof_digest: Hash,
}

impl CommunityObservationSourcesV1 {
    /// Stage 1.5: mint the CSB1 and CPV1 the Observation CPN1 binds.
    ///
    /// # Errors
    /// Returns `InvalidBinding` when the registrations do not match the rows
    /// or the authority rows are not exactly one per owning Timeline, and
    /// the record errors of CPE1, CSB1 and CPV1. A cut holds at most 4096
    /// Events, the CSB1 coverage-row bound, so no admitted cut exceeds it.
    ///
    /// `finish` takes the returned `source_proof_digest` and refuses other
    /// registrations or authority rows: a different value changes `H(CPE1)`
    /// away from the `input_identity` both records bind.
    pub fn evidence(
        &self,
        input: CommunityObservationEvidenceInputV1<'_>,
    ) -> Result<CommunityObservationEvidenceV1, Error> {
        let (proof, rows, _) = self.proof(input.source_registrations, input.authority_rows)?;
        let identity = proof.digest();
        let (scope_binding, scope_binding_digest) =
            self.scope_binding(input.store_incarnation, identity, &rows)?;
        let refs = self.input_refs(rows);
        let provenance = self.provenance(input, identity, (&refs, scope_binding_digest))?;
        Ok(CommunityObservationEvidenceV1 {
            store_incarnation: input.store_incarnation,
            scope_binding,
            scope_binding_digest,
            provenance: provenance.0,
            provenance_digest: provenance.1,
            source_proof_digest: identity,
        })
    }

    /// The CAU1 of this materialization, over the `H(CPE1)` of `evidence`.
    ///
    /// Its objects and decision rows are sorted here, so the caller's order
    /// does not matter; a repeated row or a repeated object address is
    /// refused. It binds the store incarnation of `evidence`.
    ///
    /// The decision rows must hold the R9.5 `read` row of every owning
    /// Timeline, the request digests the CPE1 commits to. The pass's execute
    /// rows have no input here (the `ExecutionAuthority` of R8.1(6) is the
    /// pass pipeline's), so this trusts the caller for the execute half and
    /// D3 binds it.
    ///
    /// # Errors
    /// The checks run in this order, and the first failing one answers:
    /// `InvalidBinding` for evidence that is not this cut's (its `H(CPE1)`
    /// differs from the one the input's registrations and authority rows
    /// give), or a repeated object address; then the CAU1 record's own
    /// refusals, `BoundsExceeded` for more than 2048 objects, no decision
    /// row or more than 2048 of them, and `InvalidBinding` for a zero or
    /// repeated row or identity; last, `InvalidBinding` for decision rows that
    /// miss the request digest of an authority row. So 2049 objects holding a
    /// repeated address give `InvalidBinding`, and 2049 distinct ones
    /// `BoundsExceeded`.
    pub fn authority(
        &self,
        evidence: &CommunityObservationEvidenceV1,
        input: CommunityObservationAuthorityInputV1<'_>,
    ) -> Result<CommunityObservationAuthorityV1, Error> {
        self.check_evidence_cut(evidence, &input)?;
        let object_bindings = distinct_objects(input.objects)?;
        let authority = CommunityAuthorityEvidenceV1::new(self.authority_fields(
            evidence,
            &input,
            object_bindings,
        ))?;
        if !holds_reads(input.authority_rows, input.decision_rows) {
            return Err(Error::InvalidBinding);
        }
        Ok(CommunityObservationAuthorityV1 {
            evidence: authority.to_canonical_cbor(),
            evidence_digest: authority.digest(),
        })
    }

    /// The evidence is this cut's: the input's registrations and authority
    /// rows give its `H(CPE1)`.
    fn check_evidence_cut(
        &self,
        evidence: &CommunityObservationEvidenceV1,
        input: &CommunityObservationAuthorityInputV1<'_>,
    ) -> Result<(), Error> {
        let (proof, _, _) = self.proof(input.source_registrations, input.authority_rows)?;
        if proof.digest() == evidence.source_proof_digest {
            Ok(())
        } else {
            Err(Error::InvalidBinding)
        }
    }

    /// The CAU1 fields over `identity`, with `object_bindings` already
    /// sorted and the decision rows sorted here.
    fn authority_fields(
        &self,
        evidence: &CommunityObservationEvidenceV1,
        input: &CommunityObservationAuthorityInputV1<'_>,
        object_bindings: Vec<CommunityObjectBindingV1>,
    ) -> CommunityAuthorityEvidenceInputV1 {
        let mut decision_rows = input.decision_rows.to_vec();
        decision_rows.sort();
        CommunityAuthorityEvidenceInputV1 {
            store_incarnation: evidence.store_incarnation,
            timeline: self.timeline,
            generation: self.generation,
            operation: self.control(),
            input_identity: evidence.source_proof_digest,
            object_bindings,
            inventory_generation: input.inventory_generation,
            current_premise_digest: input.current_premise_digest,
            decision_rows,
            recipient_identity_digest: input.recipient_identity_digest,
            clock_bound: input.clock_bound,
            evidence_not_after_micros: self.evidence_not_after_micros,
        }
    }

    /// The `Control` operation of this materialization: `M_id`.
    const fn control(&self) -> CommunityArtifactOperationV1 {
        CommunityArtifactOperationV1::Control(self.operation_id)
    }

    /// The CSB1 over the rows' refs, with each CES1 input's own scope set.
    fn scope_binding(
        &self,
        store_incarnation: [u8; 16],
        identity: Hash,
        rows: &[CommunityObservationEventRowV1],
    ) -> Result<(Zeroizing<Vec<u8>>, Hash), Error> {
        let coverage = self.coverage(rows);
        let members = distinct_members(&self.scope_rows());
        CommunityScopeBindingV1::new(CommunityScopeBindingInputV1 {
            store_incarnation,
            timeline: self.timeline,
            generation: self.generation,
            operation: self.control(),
            input_identity: identity,
            coverage_rows: CommunityScopeCoverageRowsV1::from_rows(&coverage),
            scope_members: CommunityScopeMembersV1::from_members(&members),
            policy_revision: self.policy_revision,
            evidence_not_after_micros: self.evidence_not_after_micros,
        })
        .map(|scope| (scope.to_canonical_cbor(), scope.digest()))
    }

    /// The CPV1 over `refs` bound to the CSB1 digest.
    fn provenance(
        &self,
        input: CommunityObservationEvidenceInputV1<'_>,
        identity: Hash,
        (refs, scope_binding_digest): (&[CommunityTypedInputRefV1<'_>], Hash),
    ) -> Result<(Zeroizing<Vec<u8>>, Hash), Error> {
        CommunityOriginalProvenanceV1::new(CommunityOriginalProvenanceInputV1 {
            store_incarnation: input.store_incarnation,
            timeline: self.timeline,
            generation: self.generation,
            operation: self.control(),
            input_identity: identity,
            scope_binding_digest,
            source_root_refs: CommunityTypedInputRefsV1::from_references(refs),
            rule_bundle_digest: self.rule_bundle_digest,
            budget_identity: input.budget_identity,
            evidence_not_after_micros: self.evidence_not_after_micros,
        })
        .map(|provenance| (provenance.to_canonical_cbor(), provenance.digest()))
    }

    /// One coverage row per input ref, strictly ascending by ref digest: a
    /// CES1 ref covers its source's one scope row, the `SourceGenesis` ref
    /// of an empty cut covers the empty scope.
    fn coverage(
        &self,
        rows: &[CommunityObservationEventRowV1],
    ) -> Vec<CommunityScopeCoverageRowV1> {
        if let Some((timeline, genesis_chain_hash)) = self.genesis {
            let genesis = CommunityTypedInputRefV1::SourceGenesis {
                timeline,
                genesis_chain_hash,
            };
            return vec![CommunityScopeCoverageRowV1 {
                typed_input_ref_digest: genesis.digest(),
                scope_set_digest: scope_set_digest(&EMPTY_SCOPE_ROWS),
            }];
        }
        let mut coverage: Vec<CommunityScopeCoverageRowV1> = rows
            .iter()
            .map(|row| CommunityScopeCoverageRowV1 {
                typed_input_ref_digest: row.source.typed_ref().digest(),
                scope_set_digest: row.source.source_scope_binding_digest,
            })
            .collect();
        coverage.sort_by_key(|row| row.typed_input_ref_digest);
        coverage
    }
}

/// The COW1 objects sorted ascending, each address once.
fn distinct_objects(
    objects: &[CommunityObjectBindingV1],
) -> Result<Vec<CommunityObjectBindingV1>, Error> {
    let mut sorted = objects.to_vec();
    sorted.sort();
    if sorted
        .windows(2)
        .any(|pair| pair[0].object_address == pair[1].object_address)
    {
        return Err(Error::InvalidBinding);
    }
    Ok(sorted)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::community_lifecycle::CommunityLifecycleErrorV1 as Error;

    use super::super::scope_digest;
    use super::{scope_set_digest, EMPTY_SCOPE_ROWS};

    /// The constant canonical rows of the empty scope are what the CSM1
    /// encoder gives for no members.
    #[test]
    fn the_empty_scope_rows_are_the_encoders_for_no_members() -> Result<(), Error> {
        assert_eq!(scope_set_digest(&EMPTY_SCOPE_ROWS), scope_digest(&[])?);
        Ok(())
    }
}
