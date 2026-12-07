//! The checks that tie the caller's Reserve, requests and Abort inputs to
//! what the planner and the quote judged, before anything is reserved.

use pos_core::community_lifecycle::{
    CommunityBudgetQuoteV1, CommunityLifecycleErrorV1 as Error, CommunityNativeNodeReferenceV1,
    CommunityOriginalProvenanceV1, CommunityScopeBindingV1,
};

use super::super::super::pass_abort::CommunityPassAbortScopeV1;
use super::super::super::pass_planner::CommunityPassQuotedV1;
use super::super::super::pass_writer::CommunityReserveInputV1;
use super::super::CommunityWorkerRequestV1;

/// What the planner and the quote judged, and what the caller supplied.
pub(super) struct BindingV1<'a> {
    pub(super) due: &'a [usize],
    pub(super) quoted: &'a CommunityPassQuotedV1,
    pub(super) reserve: &'a CommunityReserveInputV1,
    pub(super) requests: &'a [CommunityWorkerRequestV1<'a>],
    pub(super) reused: Option<CommunityNativeNodeReferenceV1>,
    pub(super) scope: CommunityPassAbortScopeV1<'a>,
    pub(super) control_operation_ids: &'a [[u8; 16]],
}

impl BindingV1<'_> {
    /// # Errors
    /// `InvalidBinding` for the first input that does not agree with the
    /// plan.
    pub(super) fn check(&self) -> Result<(), Error> {
        self.check_roster()?;
        self.check_quote()?;
        self.check_observation()?;
        self.check_scope()?;
        self.check_controls()
    }

    fn check_roster(&self) -> Result<(), Error> {
        let facts = &self.reserve.pass.members;
        let due = self.due.iter().copied();
        let named = facts
            .iter()
            .map(|member| member.roster_index)
            .eq(due.clone());
        let asked = self
            .requests
            .iter()
            .map(|request| request.roster_index)
            .eq(due);
        let prepared = self
            .requests
            .iter()
            .map(|request| request.prepared.as_input().member_binding_digest)
            .eq(facts.iter().map(|member| member.cmb1_digest));
        agree(named && asked && prepared)
    }

    fn check_quote(&self) -> Result<(), Error> {
        let quote = self.quoted.quote().quote();
        let input = quote.as_input();
        let facts = &self.reserve.pass;
        let maxima = [
            input.maximum_required_nodes,
            input.maximum_required_edges,
            input.maximum_required_bytes,
        ];
        agree(facts.cbq1_digest == quote.digest() && facts.quote_maxima == maxima)
    }

    fn check_observation(&self) -> Result<(), Error> {
        let minting = self.reused.is_none();
        agree((self.reserve.minted.is_some(), self.reserve.reused) == (minting, self.reused))
    }

    fn check_scope(&self) -> Result<(), Error> {
        let facts = &self.reserve.pass;
        let csb1 = CommunityScopeBindingV1::from_canonical_cbor(self.scope.csb1)
            .map_err(|_| Error::InvalidBinding)?;
        let cpv1 = CommunityOriginalProvenanceV1::from_canonical_cbor(self.scope.cpv1)
            .map_err(|_| Error::InvalidBinding)?;
        let cbq1 = CommunityBudgetQuoteV1::from_canonical_cbor(self.scope.cbq1)
            .map_err(|_| Error::InvalidBinding)?;
        let chained = cpv1.as_input().budget_identity == cbq1.digest()
            && cpv1.as_input().scope_binding_digest == csb1.digest();
        agree(
            chained
                && cbq1.digest() == facts.cbq1_digest
                && csb1.digest() == facts.csb1_digest
                && cpv1.digest() == facts.cpv1_digest,
        )
    }

    fn check_controls(&self) -> Result<(), Error> {
        agree(self.due.iter().all(|index| {
            self.control_operation_ids
                .get(*index)
                .is_some_and(|id| *id != [0; 16])
        }))
    }
}

const fn agree(holds: bool) -> Result<(), Error> {
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}
