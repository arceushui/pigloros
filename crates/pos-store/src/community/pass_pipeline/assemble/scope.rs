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
use zeroize::Zeroizing;

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_planner::{
    input_rows, pass_scope_digest, row_key, CommunityPassMintedQuoteV1, CommunityPassStepInputsV1,
    RowKey,
};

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
/// observation's ref first, then the steps' in first-appearance order. The
/// CPV1 lists them in canonical order.
pub(super) struct ScopedRefsV1<'a> {
    pub(super) refs: Vec<CommunityTypedInputRefV1<'a>>,
    rows: Vec<Vec<CommunityScopeMemberV1>>,
}

/// The canonical bytes and the digests of the quote, the CSB1 and the CPV1.
pub(in crate::community) struct ScopeBytesV1 {
    pub(in crate::community) csb1: Zeroizing<Vec<u8>>,
    pub(in crate::community) cpv1: Zeroizing<Vec<u8>>,
    pub(in crate::community) cbq1: Zeroizing<Vec<u8>>,
    pub(super) digests: [Hash; 3],
}

/// The rows once each, in the row order the records require.
fn ordered(rows: impl IntoIterator<Item = CommunityScopeMemberV1>) -> Vec<CommunityScopeMemberV1> {
    let keyed: BTreeMap<RowKey, CommunityScopeMemberV1> =
        rows.into_iter().map(|row| (row_key(&row), row)).collect();
    keyed.into_values().collect()
}

const fn provenance_input<'r>(
    frame: &ScopeFrameV1,
    (scope_binding_digest, budget_identity): (Hash, Hash),
    refs: &'r [CommunityTypedInputRefV1<'r>],
) -> CommunityOriginalProvenanceInputV1<'r> {
    CommunityOriginalProvenanceInputV1 {
        store_incarnation: frame.store_incarnation,
        timeline: frame.pass.timeline(),
        generation: frame.pass.generation(),
        operation: CommunityArtifactOperationV1::Pass(frame.pass),
        input_identity: frame.identity,
        scope_binding_digest,
        source_root_refs: CommunityTypedInputRefsV1::from_references(refs),
        rule_bundle_digest: frame.rule_bundle,
        budget_identity,
        evidence_not_after_micros: frame.horizon,
    }
}

/// The canonical CPV1 over `refs` alone.
fn cpv1_over(
    frame: &ScopeFrameV1,
    refs: &[CommunityTypedInputRefV1<'_>],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    CommunityOriginalProvenanceV1::new(provenance_input(
        frame,
        (frame.identity, frame.identity),
        refs,
    ))
    .map(|provenance| provenance.to_canonical_cbor())
}

/// The ref's own encoding inside a one-ref CPV1, less its array head: the
/// bytes the CPV1 orders refs by. `empty` is the CPV1 over no refs, which
/// shares the one-ref CPV1's bytes before and after the refs array.
fn ordering_bytes<'b>(one: &'b [u8], empty: &[u8]) -> &'b [u8] {
    let before = empty.iter().zip(one).take_while(|(a, b)| a == b).count();
    let (prefix, rest) = empty.split_at(before);
    let suffix = rest.get(1..).unwrap_or_default();
    one.strip_prefix(prefix)
        .and_then(<[u8]>::split_first)
        .and_then(|(_, tail)| tail.strip_suffix(suffix))
        .and_then(<[u8]>::split_first)
        .map_or(&[], |(_, bytes)| bytes)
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
                pass_scope_digest(&rows.iter().map(row_key).collect()).map(|scope| {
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

    /// The refs in the canonical order the CPV1 requires.
    fn canonical_refs(
        &self,
        frame: &ScopeFrameV1,
    ) -> Result<Vec<CommunityTypedInputRefV1<'a>>, Error> {
        let keyed = self
            .refs
            .iter()
            .map(|input| cpv1_over(frame, &[*input]).map(|one| (one, *input)))
            .collect::<Result<Vec<_>, Error>>();
        cpv1_over(frame, &[]).and_then(|empty| {
            keyed.map(|mut keyed| {
                keyed.sort_by(|left, right| {
                    ordering_bytes(&left.0, &empty).cmp(ordering_bytes(&right.0, &empty))
                });
                keyed.into_iter().map(|(_, input)| input).collect()
            })
        })
    }

    /// The canonical CBQ1, CSB1 and CPV1 of the pass.
    ///
    /// # Errors
    /// The record refusals, which include two refs to one native coordinate.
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
                self.canonical_refs(frame).and_then(|refs| {
                    CommunityOriginalProvenanceV1::new(provenance_input(
                        frame,
                        (scope.digest(), quote.digest()),
                        &refs,
                    ))
                    .map(|provenance| ScopeBytesV1 {
                        csb1: scope.to_canonical_cbor(),
                        cpv1: provenance.to_canonical_cbor(),
                        cbq1: quote.to_canonical_cbor(),
                        digests: [quote.digest(), scope.digest(), provenance.digest()],
                    })
                })
            })
        })
    }
}

fn consumes(steps: &[CommunityPassStepInputsV1<'_>]) -> bool {
    steps.iter().any(|step| step.consumes_minted_observation)
}
