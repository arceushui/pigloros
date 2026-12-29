//! The evidence of one Decision Preview: the room's Plugins and the consents
//! and, with an ensemble, its Forks, their reactions and what each Driver
//! could know.
//!
//! The resource is built on every read from the stored records and is stored
//! nowhere. The reactions and the knowledge are paged, each by its own cursor,
//! and every other member repeats on every page.

mod cursor;
mod provenance;
mod read;
mod render;
pub mod route;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

use std::{sync::Arc, time::Duration};

use pos_core::{CounterfactualStoreErrorV1, ErasureHostErrorV1};
use pos_runtime::counterfactual::evidence::{
    CounterfactualEvidenceErrorV1, MAX_EVIDENCE_DECLARED_INPUTS_V1,
};
use pos_runtime::counterfactual::suffix::CounterfactualSuffixErrorV1;
use pos_runtime::PluginRegistry;

use crate::{
    counterfactual_routes::CounterfactualErrorV1,
    decision_preview::DecisionPreviewErrorV1,
    executor::counterfactual::{
        commit::InterventionValuesErrorV1,
        plan_rebuild::{evidence_plan::FrontierRefusalV1, ResumeRefusalV1},
        read_models::CounterfactualReadErrorV1,
        worker::ClaimEndV1,
    },
    GatewayError,
};

/// How one Gateway reads preview evidence.
#[derive(Clone)]
pub(crate) struct EvidenceSettingsV1 {
    /// The installed Plugin registry, when it is not the Gateway's own.
    pub(crate) registry: Option<Arc<PluginRegistry>>,
    /// The time one read may take.
    pub(crate) budget: Duration,
    /// The most inputs one Fork may declare.
    pub(crate) declared_input_limit: usize,
    /// The most reactions of one page.
    pub(crate) reactions: usize,
    /// The bytes one answer stays within when it holds more than one reaction.
    pub(crate) answer_bytes: usize,
    /// The most knowledge entries of one page.
    pub(crate) knowledge_entries: usize,
    /// The bytes of one page of more than one knowledge entry.
    pub(crate) knowledge_bytes: usize,
    /// Where a test holds a read between two store commands.
    #[cfg(test)]
    pub(crate) gate: Option<Arc<CommandGateV1>>,
}

/// A read waits after a store command until the gate is opened.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct CommandGateV1 {
    /// How many store commands pass before the gate holds the read.
    pub(crate) pass: std::sync::atomic::AtomicUsize,
    /// One permit for every command the gate holds the read after.
    pub(crate) read: tokio::sync::Semaphore,
    /// The read goes on while this has a permit.
    pub(crate) open: tokio::sync::Semaphore,
}

#[cfg(test)]
impl Default for CommandGateV1 {
    fn default() -> Self {
        Self {
            pass: std::sync::atomic::AtomicUsize::new(0),
            read: tokio::sync::Semaphore::new(0),
            open: tokio::sync::Semaphore::new(0),
        }
    }
}

#[cfg(test)]
impl EvidenceSettingsV1 {
    /// Once the gate lets no more commands pass, report one to it and wait
    /// until it is open.
    async fn between_commands(&self) {
        use std::sync::atomic::Ordering::SeqCst;

        let Some(gate) = &self.gate else { return };
        // One read is held at a time, so nothing else changes the count.
        let pass = gate.pass.load(SeqCst);
        gate.pass.store(pass.saturating_sub(1), SeqCst);
        if pass == 0 {
            gate.read.add_permits(1);
            drop(gate.open.acquire().await);
        }
    }
}

impl Default for EvidenceSettingsV1 {
    fn default() -> Self {
        Self {
            registry: None,
            budget: Duration::from_secs(5),
            declared_input_limit: MAX_EVIDENCE_DECLARED_INPUTS_V1,
            reactions: 1_024,
            answer_bytes: 1 << 20,
            knowledge_entries: 512,
            knowledge_bytes: 512 << 10,
            #[cfg(test)]
            gate: None,
        }
    }
}

/// Why the evidence of a preview is refused.
#[derive(Debug)]
pub(crate) enum EvidenceErrorV1 {
    /// A refusal the counterfactual routes answer too.
    Refused(CounterfactualErrorV1),
    /// The preview has no result to show; `retryable` while it may get one.
    PreviewNotReady {
        /// Whether a retry may succeed.
        retryable: bool,
    },
    /// No Fork may be read; `retryable` while one still runs.
    Incomplete {
        /// Whether a retry may succeed.
        retryable: bool,
    },
    /// A Fork declares more inputs than one read may take.
    ReadLimit,
    /// A Fork has another generation than the read or its cursor saw.
    ForkChanged,
    /// The store was redacted since the read or its cursor began.
    Redacted,
    /// The read took more than its time budget.
    Budget(Duration),
}

impl From<CounterfactualErrorV1> for EvidenceErrorV1 {
    fn from(error: CounterfactualErrorV1) -> Self {
        Self::Refused(error)
    }
}

impl From<CounterfactualReadErrorV1> for EvidenceErrorV1 {
    fn from(error: CounterfactualReadErrorV1) -> Self {
        Self::Refused(error.into())
    }
}

impl From<DecisionPreviewErrorV1> for EvidenceErrorV1 {
    fn from(error: DecisionPreviewErrorV1) -> Self {
        Self::Refused(error.into())
    }
}

impl From<GatewayError> for EvidenceErrorV1 {
    fn from(error: GatewayError) -> Self {
        Self::Refused(error.into())
    }
}

/// How a refused lending of a Fork's store is answered: a frozen Timeline is
/// an erased one.
fn lending_failure(error: ErasureHostErrorV1) -> EvidenceErrorV1 {
    let read = match error {
        ErasureHostErrorV1::AccessFrozen => CounterfactualReadErrorV1::Deleted,
        other => CounterfactualReadErrorV1::Host(other),
    };
    read.into()
}

/// How a failed read of one Fork is answered.
fn fork_failure(error: CounterfactualEvidenceErrorV1) -> EvidenceErrorV1 {
    match error {
        CounterfactualEvidenceErrorV1::DeclaredInputLimit => EvidenceErrorV1::ReadLimit,
        CounterfactualEvidenceErrorV1::Erased => CounterfactualErrorV1::Deleted.into(),
        CounterfactualEvidenceErrorV1::Read(CounterfactualSuffixErrorV1::Store(
            CounterfactualStoreErrorV1::MixedForkGeneration,
        )) => EvidenceErrorV1::ForkChanged,
        CounterfactualEvidenceErrorV1::Read(CounterfactualSuffixErrorV1::Store(
            CounterfactualStoreErrorV1::StorageFailure,
        )) => CounterfactualErrorV1::Unavailable.into(),
        _ => CounterfactualErrorV1::Internal.into(),
    }
}

/// How a refused read of a generation's frontier is answered.
fn frontier_failure(refusal: FrontierRefusalV1) -> EvidenceErrorV1 {
    match refusal {
        FrontierRefusalV1::Erased => CounterfactualErrorV1::Deleted.into(),
        FrontierRefusalV1::Changed => EvidenceErrorV1::ForkChanged,
        FrontierRefusalV1::Corrupt => CounterfactualErrorV1::Internal.into(),
        FrontierRefusalV1::Unavailable => CounterfactualErrorV1::Unavailable.into(),
    }
}

/// How a refused rebuild of a Fork's plan is answered.
fn rebuild_failure(refusal: ResumeRefusalV1) -> EvidenceErrorV1 {
    match refusal {
        ResumeRefusalV1::Claim(ClaimEndV1::InputDeleted) => CounterfactualErrorV1::Deleted,
        ResumeRefusalV1::Unread | ResumeRefusalV1::Held | ResumeRefusalV1::Stale => {
            CounterfactualErrorV1::Unavailable
        }
        ResumeRefusalV1::Claim(_) | ResumeRefusalV1::Member(_) => CounterfactualErrorV1::Internal,
    }
    .into()
}

/// How a failed read of the claim's Intervention values is answered.
fn values_failure(error: InterventionValuesErrorV1) -> EvidenceErrorV1 {
    match error {
        InterventionValuesErrorV1::Erased => CounterfactualErrorV1::Deleted,
        InterventionValuesErrorV1::Missing | InterventionValuesErrorV1::Corrupt => {
            CounterfactualErrorV1::Internal
        }
        InterventionValuesErrorV1::Host(_) | InterventionValuesErrorV1::Authority(_) => {
            CounterfactualErrorV1::Unavailable
        }
    }
    .into()
}
