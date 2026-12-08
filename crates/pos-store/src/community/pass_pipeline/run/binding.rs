//! The checks that tie the caller's Reserve, requests and Abort inputs to
//! what the planner and the quote judged, before anything is reserved.

use std::collections::BTreeSet;

use pos_core::community_lifecycle::{
    community_observation_materialization_id_v1, CommunityBudgetQuoteV1,
    CommunityLifecycleErrorV1 as Error, CommunityNativeNodeReferenceV1,
    CommunityOriginalProvenanceV1, CommunityPreparedInvocationInputV1, CommunityScopeBindingV1,
};

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_abort::CommunityPassAbortScopeV1;
use super::super::super::pass_planner::{CommunityPassQuotedV1, CommunityPassStepInputsV1};
use super::super::super::pass_writer::CommunityReserveInputV1;
use super::super::super::store_domain::CommunityStoreDomainV1;
use super::super::CommunityWorkerRequestV1;

/// What the planner and the quote judged, and what the caller supplied.
pub(super) struct BindingV1<'a> {
    pub(super) due: &'a [usize],
    pub(super) quoted: &'a CommunityPassQuotedV1,
    pub(super) reserve: &'a CommunityReserveInputV1,
    pub(super) requests: &'a [CommunityWorkerRequestV1<'a>],
    pub(super) steps: &'a [CommunityPassStepInputsV1<'a>],
    pub(super) state_limit_bytes: &'a [u64],
    pub(super) reused: Option<CommunityNativeNodeReferenceV1>,
    pub(super) port: &'a MemoryCommunityDomainV1,
    pub(super) scope: CommunityPassAbortScopeV1<'a>,
    pub(super) control_operation_ids: &'a [[u8; 16]],
}

impl BindingV1<'_> {
    /// # Errors
    /// `InvalidBinding` for the first input that does not agree with the
    /// plan.
    pub(super) fn check(&self) -> Result<(), Error> {
        self.check_roster()?;
        self.check_requests()?;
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

    /// Each request runs the invocation the planner quoted and the Reserve
    /// records, under the State limit the installation fixes for its member.
    /// The request's State schema digest is not bound here: the installation
    /// carries no schema digests, so it is trusted as supplied.
    fn check_requests(&self) -> Result<(), Error> {
        // `check_roster` ran first, so the requests and the Reserve's members
        // are the due members, and the quote has one step for each.
        let members = &self.reserve.pass.members;
        let mut asked = self.requests.iter().zip(members).zip(self.steps);
        agree(asked.all(|((request, member), step)| {
            let held = request.prepared.as_input();
            let planned = CommunityPreparedInvocationInputV1 {
                provenance_root: held.provenance_root,
                ..step.prepared_invocation
            };
            let limit = self.state_limit_bytes.get(request.roster_index);
            request.prepared.digest() == member.cin1_digest
                && *held == planned
                && limit == Some(&request.limits.effective.state_bytes)
        }))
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

    /// Every due member has its own nonzero control identity, none of which
    /// the domain already uses or the pass's own materialization takes: the
    /// refusals a failure Abort would give for them are given before anything
    /// is reserved.
    fn check_controls(&self) -> Result<(), Error> {
        let ids = self.member_controls().ok_or(Error::InvalidBinding)?;
        let minted = self.materialization_id()?;
        let timeline = self.reserve.timeline;
        let distinct = ids.iter().collect::<BTreeSet<_>>().len() == ids.len();
        let free = ids
            .iter()
            .all(|id| !self.port.control_identity_used(timeline, *id) && Some(*id) != minted);
        agree(distinct && free)
    }

    fn member_controls(&self) -> Option<Vec<[u8; 16]>> {
        self.due
            .iter()
            .map(|index| {
                self.control_operation_ids
                    .get(*index)
                    .copied()
                    .filter(|id| *id != [0; 16])
            })
            .collect()
    }

    /// The identity the pass's own materialization joins the control
    /// identities under, when it mints one.
    fn materialization_id(&self) -> Result<Option<[u8; 16]>, Error> {
        self.reused
            .is_none()
            .then(|| {
                community_observation_materialization_id_v1(
                    self.reserve.timeline,
                    self.reserve.reservation_operation_id,
                )
            })
            .transpose()
    }
}

const fn agree(holds: bool) -> Result<(), Error> {
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}
