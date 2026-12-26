//! The host side of a member's worker steps once its Fork Timeline exists.
//!
//! [`MemberStepsV1::declare`] dry-runs outside any fence, on the snapshot that
//! [`MemberStepsV1::guarded_read`] captured. Every other method is the body of
//! one guarded step: its caller holds the member guard across it. A step that
//! reads or checks the host revocation epoch takes the one the caller read under
//! that guard, and any refused host call on a poisoned host holds the member.

pub mod snapshot;

use std::num::NonZeroU64;

use pos_conformance::counterfactual::result::CounterfactualResultV1;
use pos_conformance::{ExecutionProfileV1, TrustPolicySnapshotV1};
use pos_core::{
    ConsentAuthorityErrorV1, CounterfactualGenerationReceiptV1, ErasureHostErrorV1,
    ReplayClaimEvaluationV1, TimelineId,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionRequestV1, CounterfactualForkAppendAuthorityV1,
    CounterfactualHostPreflightV1, CounterfactualPendingCommitV1,
};
use pos_runtime::counterfactual::host_ports::{
    CounterfactualHostPortsV1, CounterfactualInterventionValueReadPortV1,
};
use pos_runtime::{ErasureExecutionHostV1, PluginRegistry};
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;

use self::snapshot::DryRunSnapshotV1;
use super::{
    claim_records::ClaimRefV1,
    commit::{GatewayInterventionValuesV1, InterventionValuesErrorV1},
    host_inputs::{
        authority::{DeclaredTargetsV1, GatewayInterventionAuthorityV1},
        frozen::GatewayFrozenArtifactsV1,
    },
    member_fork::{host_poisoned, ForkedMemberV1},
    member_run::{AdmittedV1, GuardFailureV1, GuardedReadV1, SuffixOutcomeV1},
    records::worker_identities,
    run::{
        resolve_pending, DeclaredGenerationV1, FailureAnswerV1, FailureCodeV1, MemberExecutionV1,
        StepFailureV1, SuffixProgressV1,
    },
    worker::{lending_failure, revocation_unmoved, stale_pin},
};

/// The Gateway counts no erasures, so the erasure epoch of every plan is zero.
const ERASURE_EPOCH: u64 = 0;
/// The suffix step and the graph check read no epoch from the admission request.
const UNREAD_EPOCH: u64 = 0;

const INTERNAL: StepFailureV1 = StepFailureV1::Terminal(FailureAnswerV1::Code {
    code: FailureCodeV1::InternalSafeFailure,
    retryable: false,
});
const INPUT_DELETED: StepFailureV1 = StepFailureV1::Terminal(FailureAnswerV1::Code {
    code: FailureCodeV1::InputDeleted,
    retryable: false,
});
/// An unavailable recovery of a value read, on a host that is not poisoned.
const UNAVAILABLE_VALUES: StepFailureV1 = StepFailureV1::Retry {
    then: FailureAnswerV1::Code {
        code: FailureCodeV1::InternalSafeFailure,
        retryable: false,
    },
};

/// What the host supplies for the steps of one member, apart from its plan.
#[derive(Debug)]
pub struct MemberHostInputsV1 {
    /// The execution profile the member is admitted under.
    pub execution_profile: ExecutionProfileV1,
    /// The trust policy snapshot it is admitted under.
    pub trust_policy: TrustPolicySnapshotV1,
    /// The evaluation of the claim's requested replay claim.
    pub replay_claim: ReplayClaimEvaluationV1,
    /// The dependency graph bounds of the dry run and the recorded check.
    pub bounds: DependencyGraphBoundsV1,
    /// The identity of the evaluator that seals the result.
    pub evaluator_identity_digest: [u8; 32],
}

/// A member's admission and the receipt its suffix steps run under.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedMemberV1 {
    /// What the run records of the committed generation.
    pub admitted: AdmittedV1,
    /// The receipt of that generation.
    pub receipt: CounterfactualGenerationReceiptV1,
}

/// One member whose Fork Timeline exists, and what its steps run under.
///
/// The registry each method takes must be restored over the parent prefix and
/// bound to the member's consent gate.
#[derive(Clone, Copy, Debug)]
pub struct MemberStepsV1<'a> {
    /// The claim.
    pub claim: ClaimRefV1<'a>,
    /// The member's ordinal.
    pub member: u8,
    /// The member's Fork Timeline, plan and authority.
    pub forked: &'a ForkedMemberV1,
    /// The other host inputs.
    pub inputs: &'a MemberHostInputsV1,
}

/// How a step answers a failed read of the claim's Intervention values.
fn value_failure(error: InterventionValuesErrorV1) -> GuardFailureV1 {
    match error {
        InterventionValuesErrorV1::Missing | InterventionValuesErrorV1::Corrupt => {
            GuardFailureV1::Step(INTERNAL)
        }
        InterventionValuesErrorV1::Erased => GuardFailureV1::Step(INPUT_DELETED),
        InterventionValuesErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable) => {
            GuardFailureV1::Step(UNAVAILABLE_VALUES)
        }
        InterventionValuesErrorV1::Host(error) => GuardFailureV1::Step(lending_failure(error)),
        InterventionValuesErrorV1::Authority(ConsentAuthorityErrorV1::Busy) => {
            GuardFailureV1::Step(stale_pin())
        }
        InterventionValuesErrorV1::Authority(
            ConsentAuthorityErrorV1::LeaseFenced | ConsentAuthorityErrorV1::Quarantined,
        ) => GuardFailureV1::Held,
    }
}

/// The answer to a refused host call: a poisoned host holds the member.
fn unless_poisoned(host: &mut ErasureExecutionHostV1, answer: GuardFailureV1) -> GuardFailureV1 {
    if host_poisoned(host) {
        GuardFailureV1::Held
    } else {
        answer
    }
}

/// Run `step` in one lending of the Fork's counterfactual store.
fn lend<T>(
    host: &mut ErasureExecutionHostV1,
    fork: TimelineId,
    step: impl FnOnce(&mut dyn CounterfactualHostPortsV1) -> Result<T, StepFailureV1>,
) -> Result<T, GuardFailureV1> {
    let lent = host
        .command_sender()
        .and_then(|mut commands| commands.with_counterfactual_store(fork, step));
    lent.map_err(|error| unless_poisoned(host, GuardFailureV1::Lending(error)))
        .and_then(|outcome| outcome.map_err(GuardFailureV1::Step))
}

/// The run's answer for one bounded suffix step.
fn suffix_outcome(progress: SuffixProgressV1) -> Result<SuffixOutcomeV1, StepFailureV1> {
    match progress {
        SuffixProgressV1::Paused(resume) => Ok(SuffixOutcomeV1::Paused {
            committed_through_tick: resume.committed_through_tick,
        }),
        SuffixProgressV1::Completed(run) => {
            CounterfactualResultV1::from_canonical_cbor(&run.result)
                .map(SuffixOutcomeV1::Completed)
                .map_err(StepFailureV1::from)
        }
        SuffixProgressV1::Failed(failed) => Ok(SuffixOutcomeV1::Failed {
            failure: failed.failure,
            result: failed.result,
        }),
    }
}

impl MemberStepsV1<'_> {
    /// Read the claim's Intervention values, as each step that uses them does
    /// first. They are read again for each use, so an erasure is seen.
    fn values(
        &self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<GatewayInterventionValuesV1, GuardFailureV1> {
        GatewayInterventionValuesV1::load(host, self.claim.entity, self.claim.record)
            .map_err(|error| unless_poisoned(host, value_failure(error)))
    }

    /// The bytes of the plan's Intervention values that `values` holds.
    fn frozen_values(&self, values: &GatewayInterventionValuesV1) -> Vec<Vec<u8>> {
        let interventions = &self.forked.rebuilt.plan.interventions;
        interventions
            .iter()
            .filter_map(|item| values.value_bytes(&item.value_digest).ok().flatten())
            .collect()
    }

    /// Run `step` over the member's execution at `revocation_epoch`.
    fn with_execution<T>(
        &self,
        revocation_epoch: u64,
        targets: &DeclaredTargetsV1,
        values: &[Vec<u8>],
        step: impl FnOnce(&MemberExecutionV1<'_, GatewayInterventionAuthorityV1<'_>>) -> T,
    ) -> T {
        let rebuilt = &self.forked.rebuilt;
        let plan = &rebuilt.plan;
        let identities = worker_identities(self.claim.claim_event_id, self.member);
        let frozen = GatewayFrozenArtifactsV1::from_values(values.iter().map(Vec::as_slice));
        let authority =
            GatewayInterventionAuthorityV1::new(&rebuilt.authority, &rebuilt.scope, targets);
        let request = CounterfactualAdmissionRequestV1 {
            plan,
            fork: self.forked.timeline_id,
            fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
            execution_profile: &self.inputs.execution_profile,
            trust_policy: &self.inputs.trust_policy,
            preflight: CounterfactualHostPreflightV1 {
                room_id: &plan.room_id,
                room_digest: plan.room_digest,
                plugin_composition_digest: rebuilt.provenance.plugin_composition_hash,
                frozen_artifacts: &frozen,
                replay_claim: &self.inputs.replay_claim,
            },
            revocation_epoch,
            erasure_epoch: ERASURE_EPOCH,
            frontier_id: identities.frontier_id,
            invalidation_id: identities.invalidation_id,
            provenance_digest: identities.provenance_digest,
            invalid_checkpoint_digests: &[],
            invalid_projection_digests: &[],
        };
        step(&MemberExecutionV1::new(
            request,
            &authority,
            self.inputs.bounds,
            identities.result_id,
            self.inputs.evaluator_identity_digest,
        ))
    }

    /// Read the dry run's inputs, and for a restarted attempt the Fork's
    /// committed generation.
    ///
    /// # Errors
    /// The refusal of the value read or of the lending, or the step failure of
    /// the first snapshot read that fails.
    pub fn guarded_read(
        &self,
        host: &mut ErasureExecutionHostV1,
        restarted: bool,
        revocation_epoch: u64,
    ) -> Result<GuardedReadV1<DryRunSnapshotV1>, GuardFailureV1> {
        let values = self.values(host)?;
        let fork = self.forked.timeline_id;
        let plan = &self.forked.rebuilt.plan;
        let bounds = self.inputs.bounds;
        lend(host, fork, |ports| {
            let generation = restarted.then(|| ports.current_fork_generation(fork));
            DryRunSnapshotV1::capture(&*ports, plan, fork, bounds, revocation_epoch, values).map(
                |snapshot| GuardedReadV1 {
                    snapshot,
                    revocation_epoch,
                    generation,
                },
            )
        })
    }

    /// Dry-run the first generation over `snapshot`; it reads no host.
    ///
    /// # Errors
    /// The step failure of [`MemberExecutionV1::declare`].
    pub fn declare(
        &self,
        snapshot: &DryRunSnapshotV1,
        registry: &mut PluginRegistry,
    ) -> Result<DeclaredGenerationV1, StepFailureV1> {
        let targets = DeclaredTargetsV1::new(
            registry
                .declared_intervention_targets()
                .into_iter()
                .map(|target| (target.target_schema_id, target.target_field)),
        );
        self.with_execution(snapshot.revocation_epoch(), &targets, &[], |execution| {
            execution.declare(snapshot, registry, snapshot.values())
        })
    }

    /// Publish the declared facts, unless the revocation epoch moved from
    /// `read_epoch`.
    ///
    /// # Errors
    /// `Restart` for a moved epoch, with nothing written, else the refusal of
    /// the lending or of the store.
    pub fn publish(
        &self,
        host: &mut ErasureExecutionHostV1,
        declared: &DeclaredGenerationV1,
        read_epoch: u64,
        revocation_epoch: u64,
    ) -> Result<(), GuardFailureV1> {
        revocation_unmoved(read_epoch, revocation_epoch).map_err(GuardFailureV1::Step)?;
        let targets = DeclaredTargetsV1::default();
        lend(host, self.forked.timeline_id, |ports| {
            self.with_execution(revocation_epoch, &targets, &[], |execution| {
                execution.publish(ports, declared)
            })
        })
    }

    /// Admit the declared generation and commit its first Tick, unless the
    /// revocation epoch moved from `read_epoch`.
    ///
    /// # Errors
    /// `Restart` for a moved epoch, with nothing written, else the refusal of
    /// the value read, the lending or the admission.
    pub fn admit(
        &self,
        host: &mut ErasureExecutionHostV1,
        registry: &mut PluginRegistry,
        declared: &DeclaredGenerationV1,
        read_epoch: u64,
        revocation_epoch: u64,
    ) -> Result<AdmittedMemberV1, GuardFailureV1> {
        revocation_unmoved(read_epoch, revocation_epoch).map_err(GuardFailureV1::Step)?;
        let values = self.values(host)?;
        let frozen = self.frozen_values(&values);
        let targets = DeclaredTargetsV1::new(
            registry
                .declared_intervention_targets()
                .into_iter()
                .map(|target| (target.target_schema_id, target.target_field)),
        );
        lend(host, self.forked.timeline_id, |ports| {
            self.with_execution(revocation_epoch, &targets, &frozen, |execution| {
                execution.admit(ports, registry, declared, &values)
            })
        })
        .map(|receipt| self.admitted(receipt))
    }

    /// Resolve an admission whose commit outcome was unknown.
    ///
    /// # Errors
    /// The refusal of the lending or of [`resolve_pending`].
    pub fn resolve_pending(
        &self,
        host: &mut ErasureExecutionHostV1,
        pending: CounterfactualPendingCommitV1,
    ) -> Result<AdmittedMemberV1, GuardFailureV1> {
        lend(host, self.forked.timeline_id, |ports| {
            resolve_pending(ports, pending)
        })
        .map(|receipt| self.admitted(receipt))
    }

    /// An admission commits the first Tick, so that is the last one committed.
    fn admitted(&self, receipt: CounterfactualGenerationReceiptV1) -> AdmittedMemberV1 {
        AdmittedMemberV1 {
            admitted: AdmittedV1 {
                fork_generation: receipt.generation().generation,
                provenance: self.forked.rebuilt.provenance.clone(),
                committed_through_tick: receipt.first_tick(),
            },
            receipt,
        }
    }

    /// Commit at most `tick_budget` more Ticks of the admitted generation.
    ///
    /// # Errors
    /// The refusal of the value read, the lending or the suffix step.
    pub fn suffix_step(
        &self,
        host: &mut ErasureExecutionHostV1,
        registry: &mut PluginRegistry,
        receipt: CounterfactualGenerationReceiptV1,
        tick_budget: NonZeroU64,
    ) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        let values = self.values(host)?;
        let targets = DeclaredTargetsV1::default();
        lend(host, self.forked.timeline_id, |ports| {
            self.with_execution(UNREAD_EPOCH, &targets, &[], |execution| {
                execution.suffix_step(ports, registry, receipt, tick_budget, &values)
            })
            .and_then(suffix_outcome)
        })
    }

    /// Check the recorded dependency graph of the sealed generation.
    ///
    /// # Errors
    /// The refusal of the lending or of
    /// [`MemberExecutionV1::verify_recorded_graph`].
    pub fn verify_recorded_graph(
        &self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<(), GuardFailureV1> {
        let targets = DeclaredTargetsV1::default();
        lend(host, self.forked.timeline_id, |ports| {
            self.with_execution(UNREAD_EPOCH, &targets, &[], |execution| {
                execution.verify_recorded_graph(&*ports)
            })
        })
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
