//! The Run-side assembler of the pass pipeline.
//!
//! [`MemoryCommunityDomainV1::assemble_pass`] turns the values the host
//! supplies into the [`CommunityPassRunV1`] that
//! [`MemoryCommunityDomainV1::run_pass`] takes. It reads the domain, never
//! writes it, and derives only what the pipeline defines:
//!
//! - from the domain: the generation, the selected head, the recorded-set
//!   counters, the next pass ordinal, the horizons and T's progress records;
//! - from the planner and the quote: the due set, the demand, the pass scope
//!   and the CBQ1, CSB1 and CPV1 bytes;
//! - from the due members' invocations: the prepared-input-set identity and
//!   each member's digests.
//!
//! Every other value is carried verbatim from the host. The run's own
//! binding checks refuse an input that does not agree with the plan.

mod candidate;
mod commit;
mod finish_driver;
mod inputs;
mod scope;
mod view;

use pos_core::community_lifecycle::{
    community_prepared_input_set_digest_v1, CommunityLifecycleErrorV1 as Error,
    CommunityNativeNodeReferenceV1, CommunityPassKeyV1, CommunityPreparedInvocationInputV1,
    CommunityPreparedInvocationV1, CommunityReservationRequestInputV1, CommunityTypedInputRefV1,
};
use pos_core::{Hash, TimelineId};

pub use self::candidate::{
    CommunityFinishCandidateV1, CommunityFinishMemberSuppliedV1, CommunityFinishSuppliedV1,
};
pub use self::commit::{CommunityFinishCommitSuppliedV1, CommunityFinishCommitV1};
pub use self::inputs::CommunityFinishBatchSuppliedV1;
pub(in crate::community) use self::scope::ScopeBytesV1;
use self::scope::{ScopeFrameV1, ScopedRefsV1};
use self::view::PassReadV1;
use super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::observation::CommunityObservationSourcesV1;
use super::super::pass_abort::CommunityPassAbortScopeV1;
use super::super::pass_install::{community_roster_quarantine_keys_v1, reservation_horizons};
use super::super::pass_planner::{
    plan_community_pass_v1, CommunityPassInstallationV1, CommunityPassObservationUseV1,
    CommunityPassPlanV1, CommunityPassQuotedV1, CommunityPassRequestV1, CommunityPassStepInputsV1,
};
use super::super::pass_publish::{
    CommunityObservationPublicationV1, CommunityReservePublicationV1,
};
use super::super::pass_record::CommunityPassMemberDigestsV1;
use super::super::pass_writer::{
    CommunityMintedObservationV1, CommunityReserveInputV1, CommunityReservePassFactsV1,
};
use super::super::quarantine::CommunityQuarantineContextV1;
use super::{
    CommunityPassAbortInputV1, CommunityPassPlanInputV1, CommunityPassReserveV1,
    CommunityPassRunV1, CommunityWorkerLimitsV1, CommunityWorkerRequestV1,
};

/// One due member's host-supplied step.
#[derive(Clone, Copy)]
pub struct CommunityPassMemberSuppliedV1<'a> {
    /// The member's rank in the roster's binding order.
    pub roster_index: usize,
    /// The member's exact CIN1 fields.
    pub prepared: CommunityPreparedInvocationInputV1<'a>,
    /// The member's CIR1 refs, except a ref to the observation the call mints.
    pub step_inputs: &'a [CommunityTypedInputRefV1<'a>],
    /// Whether the member's CIR1 also names the observation the call mints.
    pub consumes_minted_observation: bool,
    /// The limits the member's output must respect.
    pub limits: CommunityWorkerLimitsV1,
}

/// The materialization a pass mints, as the host staged it.
pub struct CommunityPassMintedSuppliedV1<'a> {
    /// The stage-1 result the quote prices.
    pub sources: &'a CommunityObservationSourcesV1,
    /// The token the Reserve carries.
    pub token: CommunityMintedObservationV1,
    /// The records the Reserve publishes with it.
    pub publication: CommunityObservationPublicationV1,
}

/// The observation the pass mints or reuses, as the host decided.
pub enum CommunityPassObservationSuppliedV1<'a> {
    /// A committed Observation CPN1 the pass reuses.
    Reused(CommunityNativeNodeReferenceV1),
    /// The materialization the pass mints.
    Minted(Box<CommunityPassMintedSuppliedV1<'a>>),
}

/// Everything the host supplies to assemble one pass of one Timeline.
pub struct CommunityPassSuppliedV1<'a> {
    /// The installed composition.
    pub installation: CommunityPassInstallationV1<'a>,
    /// The installed composition the Reserve's records are sealed under.
    pub context: CommunityQuarantineContextV1<'a>,
    /// T.
    pub timeline: TimelineId,
    /// The Tick, Simulation Time and trusted-clock sample of the call.
    pub request: CommunityPassRequestV1,
    /// The call's `reservation_operation_id`.
    pub reservation_operation_id: [u8; 16],
    /// The Reserve's metadata `write` decision's request digest.
    pub metadata_request_digest: Hash,
    /// The admitted roster identity of the pre-Reserve request.
    pub roster_digest: Hash,
    /// The current authority request of the pre-Reserve request.
    pub authority_request_digest: Hash,
    /// The admitted source closure of the pre-Reserve request.
    pub source_closure_digest: Hash,
    /// The requested evidence horizon of the pre-Reserve request.
    pub requested_evidence_horizon: u64,
    /// The protection ID of the pass's metadata key.
    pub metadata_key: [u8; 16],
    /// The protection ID of the failure cohort key.
    pub failure_cohort_key: [u8; 16],
    /// The protection IDs of the trace and annotation cohort keys.
    pub trace_cohort_keys: [[u8; 16]; 2],
    /// The steps of the members that may be due, by roster index.
    pub members: &'a [CommunityPassMemberSuppliedV1<'a>],
    /// The identity of each roster member's in-Abort `SetReason`, by roster
    /// index.
    pub control_operation_ids: &'a [[u8; 16]],
}

/// A pass assembled for `run_pass`; [`Self::with_run`] hands out its run.
pub struct CommunityAssembledPassV1<'a> {
    installation: CommunityPassInstallationV1<'a>,
    read: PassReadV1,
    request: CommunityPassRequestV1,
    steps: Vec<CommunityPassStepInputsV1<'a>>,
    observation: CommunityPassObservationUseV1<'a>,
    input: CommunityReserveInputV1,
    publication: CommunityReservePublicationV1<'a>,
    published: Option<CommunityObservationPublicationV1>,
    prepared: Vec<CommunityPreparedInvocationV1<'a>>,
    indices: Vec<usize>,
    limits: Vec<CommunityWorkerLimitsV1>,
    bytes: ScopeBytesV1,
    control_operation_ids: &'a [[u8; 16]],
}

impl CommunityAssembledPassV1<'_> {
    /// Hand the run to `run`, which owns it for the call.
    pub fn with_run<R>(self, run: impl FnOnce(CommunityPassRunV1<'_>) -> R) -> R {
        self.with_run_keeping_scope(run).0
    }

    /// [`Self::with_run`], also handing back the pass scope bytes the run
    /// borrowed.
    pub(in crate::community) fn with_run_keeping_scope<R>(
        self,
        run: impl FnOnce(CommunityPassRunV1<'_>) -> R,
    ) -> (R, ScopeBytesV1) {
        let requests: Vec<CommunityWorkerRequestV1<'_>> = self
            .indices
            .iter()
            .zip(&self.prepared)
            .zip(&self.limits)
            .map(|((index, prepared), limits)| CommunityWorkerRequestV1 {
                roster_index: *index,
                prepared,
                limits: *limits,
            })
            .collect();
        let ran = run(CommunityPassRunV1 {
            plan: CommunityPassPlanInputV1 {
                installation: self.installation,
                view: self.read.view(),
                request: self.request,
                steps: &self.steps,
                observation: self.observation,
            },
            reserve: CommunityPassReserveV1 {
                input: self.input,
                publication: self.publication,
                observation: self.published,
            },
            requests: &requests,
            abort: CommunityPassAbortInputV1 {
                scope: CommunityPassAbortScopeV1 {
                    csb1: &self.bytes.csb1,
                    cpv1: &self.bytes.cpv1,
                    cbq1: &self.bytes.cbq1,
                },
                control_operation_ids: self.control_operation_ids,
            },
        });
        (ran, self.bytes)
    }
}

/// The due members' steps and the quote they were priced in.
type Planned<'a> = (
    Vec<CommunityPassMemberSuppliedV1<'a>>,
    CommunityPassQuotedV1,
);

impl<'a> CommunityPassObservationSuppliedV1<'a> {
    fn usage(&self) -> CommunityPassObservationUseV1<'a> {
        match self {
            Self::Reused(reference) => CommunityPassObservationUseV1::Reused(*reference),
            Self::Minted(minted) => CommunityPassObservationUseV1::Minted(minted.sources),
        }
    }

    /// The token, the reused reference and the publication.
    fn split(
        self,
    ) -> (
        Option<CommunityMintedObservationV1>,
        Option<CommunityNativeNodeReferenceV1>,
        Option<CommunityObservationPublicationV1>,
    ) {
        match self {
            Self::Reused(reference) => (None, Some(reference), None),
            Self::Minted(minted) => {
                let CommunityPassMintedSuppliedV1 {
                    token, publication, ..
                } = *minted;
                (Some(token), None, Some(publication))
            }
        }
    }
}

/// The supplied steps of the due members, in due order.
fn chosen<'a>(
    due: &[usize],
    supplied: &[CommunityPassMemberSuppliedV1<'a>],
) -> Result<Vec<CommunityPassMemberSuppliedV1<'a>>, Error> {
    due.iter()
        .map(|index| {
            supplied
                .iter()
                .find(|member| member.roster_index == *index)
                .copied()
                .ok_or(Error::InvalidBinding)
        })
        .collect()
}

fn steps_of<'a>(
    members: &[CommunityPassMemberSuppliedV1<'a>],
) -> Vec<CommunityPassStepInputsV1<'a>> {
    members
        .iter()
        .map(|member| CommunityPassStepInputsV1 {
            prepared_invocation: member.prepared,
            step_inputs: member.step_inputs,
            consumes_minted_observation: member.consumes_minted_observation,
        })
        .collect()
}

fn prepared_of<'a>(
    members: &[CommunityPassMemberSuppliedV1<'a>],
) -> Result<Vec<CommunityPreparedInvocationV1<'a>>, Error> {
    members
        .iter()
        .map(|member| CommunityPreparedInvocationV1::new(member.prepared))
        .collect()
}

/// Each due member's digests, in roster order.
fn member_digests(
    members: &[CommunityPassMemberSuppliedV1<'_>],
    prepared: &[CommunityPreparedInvocationV1<'_>],
) -> Vec<CommunityPassMemberDigestsV1> {
    members
        .iter()
        .zip(prepared)
        .map(|(member, prepared)| CommunityPassMemberDigestsV1 {
            roster_index: member.roster_index,
            cmb1_digest: member.prepared.member_binding_digest,
            cin1_digest: prepared.digest(),
            trust_policy_snapshot_digest: Hash::from_bytes(
                member.prepared.trust_policy_snapshot_digest,
            ),
        })
        .collect()
}

/// The identity of the `[cmb1, cin1]` pairs, ordered by member digest.
fn input_set_digest(members: &[CommunityPassMemberDigestsV1]) -> Result<Hash, Error> {
    let mut pairs: Vec<(Hash, Hash)> = members
        .iter()
        .map(|member| (member.cmb1_digest, member.cin1_digest))
        .collect();
    pairs.sort_by_key(|pair| pair.0);
    community_prepared_input_set_digest_v1(&pairs)
}

impl MemoryCommunityDomainV1 {
    /// Assemble the run of one pass from the host's values, or `None` when
    /// no member is due.
    ///
    /// The domain is only read. The planner's and the quote's refusals are
    /// returned as they stand; `run_pass` plans again under its guard.
    ///
    /// # Errors
    /// `EvidenceUnavailable` for a Timeline whose selected state cannot be
    /// read, `InvalidBinding` for a due member the host supplied no step for,
    /// the planner's and the quote's refusals and the record refusals of the
    /// CSB1 and the CPV1.
    pub fn assemble_pass<'a>(
        &self,
        supplied: CommunityPassSuppliedV1<'a>,
        observation: CommunityPassObservationSuppliedV1<'a>,
    ) -> Result<Option<CommunityAssembledPassV1<'a>>, Error> {
        let read = self.pass_read(supplied.timeline)?;
        self.plan_and_quote(&read, &supplied, &observation)?
            .map_or_else(
                || Ok(None),
                |planned| {
                    self.assemble_due(read, planned, (supplied, observation))
                        .map(Some)
                },
            )
    }

    fn plan_and_quote<'a>(
        &self,
        read: &PassReadV1,
        supplied: &CommunityPassSuppliedV1<'a>,
        observation: &CommunityPassObservationSuppliedV1<'a>,
    ) -> Result<Option<Planned<'a>>, Error> {
        match plan_community_pass_v1(self, supplied.installation, read.view(), supplied.request)? {
            CommunityPassPlanV1::NoPass => Ok(None),
            CommunityPassPlanV1::Due(due) => {
                let members = chosen(due.due_members(), supplied.members)?;
                due.quote(self, &steps_of(&members), observation.usage())
                    .map(|quoted| Some((members, quoted)))
            }
        }
    }

    fn assemble_due<'a>(
        &self,
        read: PassReadV1,
        (members, quoted): Planned<'a>,
        (supplied, chosen): (
            CommunityPassSuppliedV1<'a>,
            CommunityPassObservationSuppliedV1<'a>,
        ),
    ) -> Result<CommunityAssembledPassV1<'a>, Error> {
        let steps = steps_of(&members);
        prepared_of(&members).and_then(|prepared| {
            let digests = member_digests(&members, &prepared);
            input_set_digest(&digests).and_then(|identity| {
                let observation = chosen.usage();
                let (minted, reused, published) = chosen.split();
                let reference = minted.as_ref().map(|token| token.reference);
                self.scope_bytes(&read, (&steps, &quoted, reference), (&supplied, identity))
                    .and_then(|bytes| {
                        reserve_input(
                            &read,
                            &supplied,
                            (&quoted, &bytes),
                            (digests, identity, (minted, reused)),
                        )
                        .map(|input| CommunityAssembledPassV1 {
                            installation: supplied.installation,
                            request: supplied.request,
                            observation,
                            input,
                            publication: CommunityReservePublicationV1 {
                                context: supplied.context,
                                metadata_request_digest: supplied.metadata_request_digest,
                            },
                            published,
                            indices: members.iter().map(|member| member.roster_index).collect(),
                            limits: members.iter().map(|member| member.limits).collect(),
                            control_operation_ids: supplied.control_operation_ids,
                            read,
                            steps,
                            prepared,
                            bytes,
                        })
                    })
            })
        })
    }

    /// The CBQ1, CSB1 and CPV1 of the pass the Reserve will allocate.
    fn scope_bytes(
        &self,
        read: &PassReadV1,
        (steps, quoted, minted): (
            &[CommunityPassStepInputsV1<'_>],
            &CommunityPassQuotedV1,
            Option<CommunityNativeNodeReferenceV1>,
        ),
        (supplied, identity): (&CommunityPassSuppliedV1<'_>, Hash),
    ) -> Result<ScopeBytesV1, Error> {
        let profile = supplied.installation.profile.as_input();
        let minted = minted.zip(quoted.minted());
        self.pass_horizons
            .map(|policy| {
                reservation_horizons(policy.retention, policy.owners, 0).generation_micros
            })
            .ok_or(Error::EvidenceUnavailable)
            .and_then(|horizon| {
                CommunityPassKeyV1::new(supplied.timeline, read.generation, read.next_ordinal).map(
                    |pass| ScopeFrameV1 {
                        store_incarnation: self.store_incarnation(),
                        pass,
                        identity,
                        policy: profile.source_catalogue_digest,
                        rule_bundle: profile.execution_profile_digest,
                        horizon,
                    },
                )
            })
            .and_then(|frame| {
                ScopedRefsV1::read(self, supplied.timeline, steps, minted)
                    .and_then(|scoped| scoped.bytes(&frame, quoted.quote().quote()))
            })
    }
}

/// The Reserve's writer inputs.
fn reserve_input(
    read: &PassReadV1,
    supplied: &CommunityPassSuppliedV1<'_>,
    (quoted, bytes): (&CommunityPassQuotedV1, &ScopeBytesV1),
    (members, identity, (minted, reused)): (
        Vec<CommunityPassMemberDigestsV1>,
        Hash,
        (
            Option<CommunityMintedObservationV1>,
            Option<CommunityNativeNodeReferenceV1>,
        ),
    ),
) -> Result<CommunityReserveInputV1, Error> {
    let quote = quoted.quote().quote().as_input();
    let trace_rows = members.len() as u64 + 1;
    community_roster_quarantine_keys_v1(supplied.installation.profile, supplied.timeline).map(
        |roster_quarantine_keys| CommunityReserveInputV1 {
            timeline: supplied.timeline,
            generation: read.generation,
            reservation_operation_id: supplied.reservation_operation_id,
            selected_head: read.head,
            prior_shared_counts: read.counters,
            roster_quarantine_keys,
            reservation_sample_micros: supplied.request.reservation_sample_micros,
            pass_rows: quoted.demand().erasure_rows()[1],
            failure_reserve: 2 * trace_rows,
            minted,
            reused,
            request: CommunityReservationRequestInputV1 {
                timeline: supplied.timeline,
                generation: read.generation,
                reservation_operation_id: supplied.reservation_operation_id,
                expected_head_digest: read.head,
                prepared_input_set_digest: identity,
                roster_digest: supplied.roster_digest,
                profile_digest: supplied.installation.profile.digest(),
                authority_request_digest: supplied.authority_request_digest,
                source_closure_digest: supplied.source_closure_digest,
                requested_evidence_horizon: supplied.requested_evidence_horizon,
            },
            pass: CommunityReservePassFactsV1 {
                cbq1_digest: bytes.digests[0],
                csb1_digest: bytes.digests[1],
                cpv1_digest: bytes.digests[2],
                quote_maxima: [
                    quote.maximum_required_nodes,
                    quote.maximum_required_edges,
                    quote.maximum_required_bytes,
                ],
                trace_rows,
                members,
                metadata_key: supplied.metadata_key,
                failure_cohort_key: supplied.failure_cohort_key,
                trace_cohort_keys: supplied.trace_cohort_keys,
                own_keys: quoted.demand().own_keys(),
                scope_set_digest: quoted.scope_set_digest(),
            },
        },
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(in crate::community) mod tests;
