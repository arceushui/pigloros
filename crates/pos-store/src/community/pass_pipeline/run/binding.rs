//! The checks that tie the caller's Reserve, requests and Abort inputs to
//! what the planner and the quote judged, before anything is reserved.

use std::collections::BTreeSet;

use pos_core::community_lifecycle::{
    community_observation_materialization_id_v1, CommunityArtifactOperationV1,
    CommunityBudgetQuoteV1, CommunityLifecycleErrorV1 as Error, CommunityNativeNodeReferenceV1,
    CommunityOriginalProvenanceV1, CommunityPassKeyV1, CommunityPreparedInvocationInputV1,
    CommunityScopeBindingV1, CommunitySharedCountsV1, CommunityTypedInputRefV1,
};
use pos_core::Hash;

use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_abort::CommunityPassAbortScopeV1;
use super::super::super::pass_install::{
    community_roster_quarantine_keys_v1, reservation_horizons,
};
use super::super::super::pass_planner::{
    CommunityPassMintedQuoteV1, CommunityPassQuotedV1, CommunityPassStepInputsV1,
};
use super::super::super::pass_writer::{CommunityMintedObservationV1, CommunityReserveInputV1};
use super::super::super::private_hash::scope_set_digest;
use super::super::super::store_domain::CommunityStoreDomainV1;
use super::super::CommunityWorkerRequestV1;
use super::CommunityPassPlanInputV1;

/// What the planner and the quote judged, and what the caller supplied.
pub(super) struct BindingV1<'a> {
    pub(super) plan: CommunityPassPlanInputV1<'a>,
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
        self.check_demand()?;
        self.check_frame()?;
        self.check_observation()?;
        self.check_minted()?;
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
    /// The request's State schema digest and its fuel, memory and host-call
    /// limits are not bound here: the installation carries no schema digests
    /// or negotiated limits, so they are trusted as supplied.
    fn check_requests(&self) -> Result<(), Error> {
        // `check_roster` ran first, so the requests and the Reserve's members
        // are the due members, and the quote has one step for each.
        let members = &self.reserve.pass.members;
        let mut asked = self.requests.iter().zip(members).zip(self.steps);
        agree(asked.all(|((request, member), step)| {
            self.invocation_agrees(request, member.cin1_digest, step)
                && self.limits_agree(request, member.trust_policy_snapshot_digest)
        }))
    }

    /// The request holds the quoted invocation, of the pass's Timeline and
    /// simulation time.
    fn invocation_agrees(
        &self,
        request: &CommunityWorkerRequestV1<'_>,
        cin1_digest: Hash,
        step: &CommunityPassStepInputsV1<'_>,
    ) -> bool {
        let held = request.prepared.as_input();
        let planned = CommunityPreparedInvocationInputV1 {
            provenance_root: held.provenance_root,
            ..step.prepared_invocation
        };
        request.prepared.digest() == cin1_digest
            && *held == planned
            && held.simulation_time == self.plan.request.simulation_time
            && held.timeline_position.timeline_id == self.reserve.timeline.inner().to_bytes()
    }

    fn limits_agree(&self, request: &CommunityWorkerRequestV1<'_>, trust: Hash) -> bool {
        let held = request.prepared.as_input();
        let limit = self.state_limit_bytes.get(request.roster_index);
        trust == Hash::from_bytes(held.trust_policy_snapshot_digest)
            && limit == Some(&request.limits.effective.state_bytes)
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

    /// The facts the writer sizes the pass's entries and keys from are the
    /// quote's demand and scope set.
    fn check_demand(&self) -> Result<(), Error> {
        let demand = self.quoted.demand();
        let facts = &self.reserve.pass;
        agree(
            self.reserve.pass_rows == demand.erasure_rows()[1]
                && facts.own_keys == demand.own_keys()
                && facts.scope_set_digest == self.quoted.scope_set_digest(),
        )
    }

    /// The Reserve is for the Timeline and generation the view was read
    /// at, under the planner's sample, the installed profile and the
    /// roster's quarantine keys, and names the members' CMB1 digests the
    /// view and the quote carry.
    fn check_frame(&self) -> Result<(), Error> {
        let progress = self.plan.view.host_progress;
        let reserve = self.reserve;
        let profile = self.plan.installation.profile;
        let sampled =
            self.plan.request.reservation_sample_micros == reserve.reservation_sample_micros;
        agree(
            progress.timeline() == reserve.timeline
                && progress.generation() == reserve.generation
                && sampled
                && profile.digest() == reserve.request.profile_digest
                && self.keys_agree()
                && self.members_agree(),
        )
    }

    fn keys_agree(&self) -> bool {
        community_roster_quarantine_keys_v1(self.plan.installation.profile, self.reserve.timeline)
            .is_ok_and(|keys| keys == self.reserve.roster_quarantine_keys)
    }

    fn members_agree(&self) -> bool {
        let viewed = self
            .due
            .iter()
            .map(|index| self.plan.view.members.get(*index));
        self.reserve
            .pass
            .members
            .iter()
            .zip(viewed)
            .all(|(member, view)| {
                view.is_some_and(|view| view.member_binding_digest == member.cmb1_digest)
            })
    }

    fn check_observation(&self) -> Result<(), Error> {
        let minting = self.reused.is_none();
        let consumes = self
            .steps
            .iter()
            .any(|step| step.consumes_minted_observation);
        agree(
            (self.reserve.minted.is_some(), self.reserve.reused) == (minting, self.reused)
                && (minting || !consumes),
        )
    }

    /// The minted materialization's token is the quote's. The writer keeps
    /// its graph, scope and additions without recomputing them, so each is
    /// bound here, the record bytes exactly.
    fn check_minted(&self) -> Result<(), Error> {
        match (self.quoted.minted(), self.reserve.minted.as_ref()) {
            (Some(quote), Some(token)) => agree(token_agrees(token, quote)),
            _ => Ok(()),
        }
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
                && cpv1.digest() == facts.cpv1_digest
                && self.identity_agrees(&csb1, &cpv1)
                && self.evidence_agrees(&csb1, &cpv1)
                && self.scope_agrees(&csb1)
                && self.refs_agree(&csb1, &cpv1),
        )
    }

    /// The CSB1 and CPV1 are of this store, for the pass the Reserve will
    /// allocate, and the CSB1 pins the installed source policy. Their
    /// operation key carries their own Timeline and generation, so naming the
    /// next pass of the Reserve's Timeline binds the frame too.
    fn identity_agrees(
        &self,
        csb1: &CommunityScopeBindingV1<'_>,
        cpv1: &CommunityOriginalProvenanceV1<'_>,
    ) -> bool {
        let (scope, provenance) = (csb1.as_input(), cpv1.as_input());
        let incarnation = self.port.store_incarnation();
        let identity = self.reserve.request.prepared_input_set_digest;
        let operation = self.pass_operation();
        let policy = self
            .plan
            .installation
            .profile
            .as_input()
            .source_catalogue_digest;
        scope.store_incarnation == incarnation
            && provenance.store_incarnation == incarnation
            && Some(scope.operation) == operation
            && Some(provenance.operation) == operation
            && scope.policy_revision == policy
            && scope.input_identity == identity
            && provenance.input_identity == identity
    }

    /// The CPV1 names the installed execution profile as its rule bundle, and
    /// both records carry the generation horizon the Reserve will compute.
    fn evidence_agrees(
        &self,
        csb1: &CommunityScopeBindingV1<'_>,
        cpv1: &CommunityOriginalProvenanceV1<'_>,
    ) -> bool {
        let installed = self.plan.installation.profile.as_input();
        let horizon = self.port.pass_horizons.map(|policy| {
            reservation_horizons(policy.retention, policy.owners, 0).generation_micros
        });
        cpv1.as_input().rule_bundle_digest == installed.execution_profile_digest
            && horizon.is_some_and(|horizon| {
                csb1.as_input().evidence_not_after_micros == horizon
                    && cpv1.as_input().evidence_not_after_micros == horizon
            })
    }

    /// The operation of the pass the Reserve allocates: the next pass
    /// ordinal of T.
    fn pass_operation(&self) -> Option<CommunityArtifactOperationV1> {
        let state = self.port.pass_states.get(&self.reserve.timeline)?;
        let ordinal = state.highest_pass_ordinal.checked_add(1)?;
        CommunityPassKeyV1::new(self.reserve.timeline, self.reserve.generation, ordinal)
            .ok()
            .map(CommunityArtifactOperationV1::Pass)
    }

    /// The CSB1's scope members are the quote's pass scope.
    fn scope_agrees(&self, csb1: &CommunityScopeBindingV1<'_>) -> bool {
        csb1.as_input()
            .scope_members
            .to_canonical_cbor()
            .is_ok_and(|rows| scope_set_digest(&rows) == self.quoted.scope_set_digest())
    }

    /// The CSB1's coverage rows and the CPV1's source roots are the refs of
    /// the steps, and of the observation a step consumes.
    fn refs_agree(
        &self,
        csb1: &CommunityScopeBindingV1<'_>,
        cpv1: &CommunityOriginalProvenanceV1<'_>,
    ) -> bool {
        let expected = self.expected_refs();
        let covered: Result<BTreeSet<Hash>, Error> = csb1
            .as_input()
            .coverage_rows
            .iter()
            .map(|row| row.map(|row| row.typed_input_ref_digest))
            .collect();
        let rooted: Result<BTreeSet<Hash>, Error> = cpv1
            .as_input()
            .source_root_refs
            .iter()
            .map(|reference| reference.map(CommunityTypedInputRefV1::digest))
            .collect();
        covered.is_ok_and(|rows| rows == expected) && rooted.is_ok_and(|rows| rows == expected)
    }

    fn expected_refs(&self) -> BTreeSet<Hash> {
        let mut refs: BTreeSet<Hash> = self
            .steps
            .iter()
            .flat_map(|step| step.step_inputs.iter().map(|input| input.digest()))
            .collect();
        let consumed = self
            .steps
            .iter()
            .any(|step| step.consumes_minted_observation);
        let observation = self.reserve.minted.as_ref().map(|minted| minted.reference);
        refs.extend(
            observation
                .filter(|_| consumed)
                .map(|reference| CommunityTypedInputRefV1::Native(reference).digest()),
        );
        refs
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

/// The width in bytes of the CBOR encoding of the unsigned integer `value`.
pub(super) fn cbor_uint_width(value: u64) -> u64 {
    if value < 24 {
        1
    } else if u8::try_from(value).is_ok() {
        2
    } else if u16::try_from(value).is_ok() {
        3
    } else if u32::try_from(value).is_ok() {
        5
    } else {
        9
    }
}

/// The record bytes the token's materialization adds: the quote's
/// Observation row, measured with the producer ordinal at its widest nine
/// bytes, at the width the allocated ordinal takes, less the CES1s the
/// closure already holds. The ordinal is encoded in each of the `1 + g`
/// nodes and, when the inputs are grouped, in each of the `g` group
/// references the Observation node holds: `2 * nodes - 1` times. Nothing
/// else in the records depends on it.
pub(super) fn additions_bytes(
    token: &CommunityMintedObservationV1,
    quote: &CommunityPassMintedQuoteV1,
) -> u64 {
    let encodings = (2 * quote.terms.nodes).saturating_sub(1);
    let saved = (9 - cbor_uint_width(token.reference.producer_ordinal)) * encodings;
    quote
        .terms
        .bytes
        .saturating_sub(quote.retained_bytes)
        .saturating_sub(saved)
}

/// Whether the token a Reserve carries is what the quote derived.
fn token_agrees(token: &CommunityMintedObservationV1, quote: &CommunityPassMintedQuoteV1) -> bool {
    let counted = CommunitySharedCountsV1 {
        nodes: quote.terms.nodes,
        edges: quote.terms.edges,
        declared_inputs: 0,
        encoded_record_bytes: additions_bytes(token, quote),
    };
    token.graph == quote.graph
        && token.rows == quote.rows
        && token.scope == quote.scope
        && token.scope_reference == CommunityTypedInputRefV1::Native(token.reference).digest()
        && token.additions == counted
}

const fn agree(holds: bool) -> Result<(), Error> {
    if holds {
        Ok(())
    } else {
        Err(Error::InvalidBinding)
    }
}
