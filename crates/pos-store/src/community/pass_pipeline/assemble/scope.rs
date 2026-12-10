//! The CSB1, CPV1 and CBQ1 bytes a pass's failure Abort and Commit are
//! bound to, built from the quote and the scope rows of the step refs.

use std::collections::{BTreeMap, BTreeSet};

use pos_core::community_lifecycle::{
    CommunityArtifactOperationV1, CommunityBudgetQuoteV1, CommunityLifecycleErrorV1 as Error,
    CommunityNativeNodeReferenceV1, CommunityOriginalProvenanceInputV1,
    CommunityOriginalProvenanceV1, CommunityPassKeyV1, CommunityScopeBindingInputV1,
    CommunityScopeBindingV1, CommunityScopeCoverageRowV1, CommunityScopeCoverageRowsV1,
    CommunityScopeMemberV1, CommunityScopeMembersV1, CommunityTypedInputRefV1,
    CommunityTypedInputRefsV1,
};
use pos_core::{Hash, TimelineId};

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_planner::{
    CommunityPassMintedQuoteV1, CommunityPassReadPortV1, CommunityPassStepInputsV1,
};
use super::super::super::private_hash::scope_set_digest;

/// What the CSB1 and the CPV1 carry besides the quote and the refs.
pub(super) struct ScopeFrameV1 {
    pub(super) store_incarnation: [u8; 16],
    pub(super) pass: CommunityPassKeyV1,
    pub(super) identity: Hash,
    pub(super) policy: Hash,
    pub(super) rule_bundle: Hash,
    pub(super) horizon: u64,
}

/// The pass's distinct refs, each with the scope rows it reads: the minted
/// observation's ref first, which sorts before every other ref, then the
/// steps' in first-appearance order.
pub(super) struct ScopedRefsV1<'a> {
    pub(super) refs: Vec<CommunityTypedInputRefV1<'a>>,
    rows: Vec<Vec<CommunityScopeMemberV1>>,
}

/// The canonical bytes and the digests of the quote, the CSB1 and the CPV1.
pub(super) struct ScopeBytesV1 {
    pub(super) csb1: Vec<u8>,
    pub(super) cpv1: Vec<u8>,
    pub(super) cbq1: Vec<u8>,
    pub(super) digests: [Hash; 3],
}

type RowKey = ([u8; 32], [u8; 16], [u8; 32], [u8; 32], u64);

const fn row_key(row: &CommunityScopeMemberV1) -> RowKey {
    (
        *row.scope_reference.as_bytes(),
        row.source_timeline.inner().to_bytes(),
        *row.owner_reference.as_bytes(),
        *row.retention_lease_reference.as_bytes(),
        row.not_after_micros,
    )
}

/// The rows once each, in the row order the records require.
fn ordered(rows: impl IntoIterator<Item = CommunityScopeMemberV1>) -> Vec<CommunityScopeMemberV1> {
    let keyed: BTreeMap<RowKey, CommunityScopeMemberV1> =
        rows.into_iter().map(|row| (row_key(&row), row)).collect();
    keyed.into_values().collect()
}

fn rows_digest(rows: &[CommunityScopeMemberV1]) -> Result<Hash, Error> {
    CommunityScopeMembersV1::from_members(rows)
        .to_canonical_cbor()
        .map(|bytes| scope_set_digest(&bytes))
}

/// A ref's scope rows: a Metadata or `SourceGenesis` ref has none, the others
/// are read from the domain.
fn input_rows(
    domain: &MemoryCommunityDomainV1,
    timeline: TimelineId,
    input: CommunityTypedInputRefV1<'_>,
) -> Result<Vec<CommunityScopeMemberV1>, Error> {
    match input {
        CommunityTypedInputRefV1::Metadata { .. }
        | CommunityTypedInputRefV1::SourceGenesis { .. } => Ok(Vec::new()),
        _ => domain.scope_rows(timeline, input),
    }
}

impl<'a> ScopedRefsV1<'a> {
    /// The minted observation's ref when a step consumes it, then the distinct
    /// refs of the steps.
    pub(super) fn read(
        domain: &MemoryCommunityDomainV1,
        timeline: TimelineId,
        steps: &[CommunityPassStepInputsV1<'a>],
        minted: Option<(CommunityNativeNodeReferenceV1, &CommunityPassMintedQuoteV1)>,
    ) -> Result<Self, Error> {
        let minted = minted.filter(|_| consumes(steps));
        let mut seen = BTreeSet::new();
        let refs: Vec<CommunityTypedInputRefV1<'a>> = minted
            .map(|(reference, _)| CommunityTypedInputRefV1::Native(reference))
            .into_iter()
            .chain(
                steps
                    .iter()
                    .flat_map(|step| step.step_inputs.iter().copied()),
            )
            .filter(|input| seen.insert(*input.digest().as_bytes()))
            .collect();
        refs.iter()
            .enumerate()
            .map(|(index, input)| match minted {
                Some((_, quote)) if index == 0 => Ok(quote.scope.clone()),
                _ => input_rows(domain, timeline, *input),
            })
            .collect::<Result<Vec<_>, Error>>()
            .map(|rows| Self { refs, rows })
    }

    fn members(&self) -> Vec<CommunityScopeMemberV1> {
        ordered(self.rows.iter().flatten().copied())
    }

    fn coverage(&self) -> Result<Vec<CommunityScopeCoverageRowV1>, Error> {
        self.refs
            .iter()
            .zip(&self.rows)
            .map(|(input, rows)| {
                rows_digest(&ordered(rows.iter().copied())).map(|scope| {
                    CommunityScopeCoverageRowV1 {
                        typed_input_ref_digest: input.digest(),
                        scope_set_digest: scope,
                    }
                })
            })
            .collect::<Result<Vec<_>, Error>>()
            .map(|mut rows| {
                rows.sort_by_key(|row| row.typed_input_ref_digest);
                rows
            })
    }

    /// The canonical CBQ1, CSB1 and CPV1 of the pass.
    ///
    /// # Errors
    /// The record refusals, which include a ref order the CPV1 cannot hold.
    pub(super) fn bytes(
        &self,
        frame: &ScopeFrameV1,
        quote: &CommunityBudgetQuoteV1,
    ) -> Result<ScopeBytesV1, Error> {
        let members = self.members();
        let operation = CommunityArtifactOperationV1::Pass(frame.pass);
        self.coverage().and_then(|coverage| {
            CommunityScopeBindingV1::new(CommunityScopeBindingInputV1 {
                store_incarnation: frame.store_incarnation,
                timeline: frame.pass.timeline(),
                generation: frame.pass.generation(),
                operation,
                input_identity: frame.identity,
                coverage_rows: CommunityScopeCoverageRowsV1::from_rows(&coverage),
                scope_members: CommunityScopeMembersV1::from_members(&members),
                policy_revision: frame.policy,
                evidence_not_after_micros: frame.horizon,
            })
            .and_then(|scope| {
                CommunityOriginalProvenanceV1::new(CommunityOriginalProvenanceInputV1 {
                    store_incarnation: frame.store_incarnation,
                    timeline: frame.pass.timeline(),
                    generation: frame.pass.generation(),
                    operation,
                    input_identity: frame.identity,
                    scope_binding_digest: scope.digest(),
                    source_root_refs: CommunityTypedInputRefsV1::from_references(&self.refs),
                    rule_bundle_digest: frame.rule_bundle,
                    budget_identity: quote.digest(),
                    evidence_not_after_micros: frame.horizon,
                })
                .map(|provenance| ScopeBytesV1 {
                    csb1: scope.to_canonical_cbor().to_vec(),
                    cpv1: provenance.to_canonical_cbor().to_vec(),
                    cbq1: quote.to_canonical_cbor().to_vec(),
                    digests: [quote.digest(), scope.digest(), provenance.digest()],
                })
            })
        })
    }
}

fn consumes(steps: &[CommunityPassStepInputsV1<'_>]) -> bool {
    steps.iter().any(|step| step.consumes_minted_observation)
}
