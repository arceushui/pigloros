use crate::protocol::{AgentDecisionRequestV1, ProviderAttempt};
use pos_runtime::ModelClosureV1;
use std::{
    collections::VecDeque,
    sync::{atomic::Ordering, Arc},
};

pub trait AgentDecisionProvider: Send + Sync {
    fn decide(&mut self, request: &AgentDecisionRequestV1) -> ProviderAttempt;

    /// The model this provider calls, or `None` when it calls none.
    fn model_closure(&self) -> Option<ModelClosureV1>;
}

#[derive(Clone, Debug)]
#[expect(
    clippy::disallowed_types,
    reason = "ADR-113 §7: the reducer-module type list applies only inside `reducer.rs`; \
              the fixture provider's call counter is an atomic"
)]
pub struct FixtureProviderCallCount(Arc<std::sync::atomic::AtomicUsize>);

impl FixtureProviderCallCount {
    #[must_use]
    pub fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

pub struct FixtureAgentDecisionProvider {
    attempts: VecDeque<ProviderAttempt>,
    call_count: FixtureProviderCallCount,
}

impl FixtureAgentDecisionProvider {
    #[must_use]
    #[expect(
        clippy::disallowed_types,
        reason = "ADR-113 §7: the reducer-module type list applies only inside `reducer.rs`; \
                  the fixture provider's call counter is an atomic"
    )]
    pub fn new(attempts: Vec<ProviderAttempt>) -> Self {
        Self {
            attempts: attempts.into(),
            call_count: FixtureProviderCallCount(Arc::new(std::sync::atomic::AtomicUsize::new(0))),
        }
    }

    #[must_use]
    pub fn call_count_handle(&self) -> FixtureProviderCallCount {
        self.call_count.clone()
    }

    #[must_use]
    pub fn call_count(&self) -> usize {
        self.call_count.get()
    }
}

impl AgentDecisionProvider for FixtureAgentDecisionProvider {
    fn decide(&mut self, _request: &AgentDecisionRequestV1) -> ProviderAttempt {
        self.call_count.0.fetch_add(1, Ordering::SeqCst);
        self.attempts
            .pop_front()
            .unwrap_or(ProviderAttempt::NoResponse)
    }

    fn model_closure(&self) -> Option<ModelClosureV1> {
        None
    }
}
