use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use zeroize::Zeroize;

use pos_core::PluginId;
use pos_plugin_release::ContentValidationV1;
use pos_runtime::community_plugin_host::{
    quarantine_for, CommunityPassAuthorizationV1, CommunityPluginHostErrorV1,
    EffectiveExecutionLimitsV1, GuestPluginErrorV1, MeteringV1, NegotiatedCommunityPluginV1,
};
use pos_runtime::{PluginAvailabilityV1, PluginRegistry, RuntimeError};

pub const MAX_RETAINED_RECEIPTS_V1: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityStateV1 {
    pub schema: [u8; 32],
    pub bytes: Vec<u8>,
}

impl Zeroize for CommunityStateV1 {
    fn zeroize(&mut self) {
        self.schema.zeroize();
        self.bytes.zeroize();
    }
}

impl Drop for CommunityStateV1 {
    fn drop(&mut self) {
        self.zeroize();
        #[cfg(test)]
        tests::observe_state_erasure(self);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputUsageV1 {
    pub event_count: u64,
    pub event_payload_bytes: u64,
    pub state_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptDispositionV1 {
    Staged,
    Committed,
    Discarded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityInvocationReceiptV1 {
    pub invocation_id: [u8; 16],
    pub negotiated: NegotiatedCommunityPluginV1,
    pub output_digest: Option<[u8; 32]>,
    pub metering: Option<MeteringV1>,
    pub output_usage: Option<OutputUsageV1>,
    pub dropped_trace_annotations: usize,
    pub failure: Option<CommunityPluginHostErrorV1>,
    pub guest_error: Option<GuestPluginErrorV1>,
    pub disposition: ReceiptDispositionV1,
    pub content_validation: ContentValidationV1,
}

impl CommunityInvocationReceiptV1 {
    #[must_use]
    pub const fn limits(&self) -> EffectiveExecutionLimitsV1 {
        self.negotiated.limits()
    }
}

#[derive(Debug)]
struct Inner {
    availability: PluginAvailabilityV1,
    last_failure: Option<CommunityPluginHostErrorV1>,
    receipts: VecDeque<CommunityInvocationReceiptV1>,
    committed: CommunityStateV1,
    slot: Option<CommunityPassAuthorizationV1>,
    pass_failure: Option<CommunityPluginHostErrorV1>,
    pass_invocation_id: Option<[u8; 16]>,
}

impl Inner {
    fn start_pass(
        &mut self,
        authorization: CommunityPassAuthorizationV1,
    ) -> Result<(), CommunityPluginHostErrorV1> {
        if self.slot.is_some() {
            return Err(CommunityPluginHostErrorV1::InvalidInvocation);
        }
        self.slot = Some(authorization);
        self.forget_pass_values();
        Ok(())
    }

    const fn forget_pass_values(&mut self) {
        self.pass_failure = None;
        self.pass_invocation_id = None;
    }
}

#[derive(Debug)]
pub(super) struct Shared {
    plugin_id: PluginId,
    inner: Mutex<Inner>,
}

impl Shared {
    pub(super) const fn new(plugin_id: PluginId, initial: CommunityStateV1) -> Self {
        Self {
            plugin_id,
            inner: Mutex::new(Inner {
                availability: PluginAvailabilityV1::Available,
                last_failure: None,
                receipts: VecDeque::new(),
                committed: initial,
                slot: None,
                pass_failure: None,
                pass_invocation_id: None,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) const fn plugin_id(&self) -> PluginId {
        self.plugin_id
    }

    pub(super) fn availability(&self) -> PluginAvailabilityV1 {
        self.lock().availability
    }

    pub(super) fn committed_state(&self) -> CommunityStateV1 {
        self.lock().committed.clone()
    }

    pub(super) fn record_failure(&self, error: CommunityPluginHostErrorV1) {
        let mut inner = self.lock();
        inner.last_failure = Some(error);
        inner.pass_failure = Some(error);
        if let Some(availability) = quarantine_for(error) {
            inner.availability = availability;
        }
    }

    pub(super) fn offer(
        &self,
        authorization: CommunityPassAuthorizationV1,
    ) -> Result<(), CommunityPluginHostErrorV1> {
        self.lock().start_pass(authorization)
    }

    pub(super) fn close(&self) {
        let mut inner = self.lock();
        inner.slot = None;
        inner.forget_pass_values();
    }

    pub(super) fn peek<T>(
        &self,
        read: impl FnOnce(&CommunityPassAuthorizationV1) -> T,
    ) -> Option<T> {
        self.lock().slot.as_ref().map(read)
    }

    pub(super) fn take_authorization(&self) -> Option<CommunityPassAuthorizationV1> {
        self.lock().slot.take()
    }

    pub(super) fn set_invocation_id(&self, invocation_id: [u8; 16]) {
        self.lock().pass_invocation_id = Some(invocation_id);
    }

    pub(super) fn push_receipt(&self, receipt: CommunityInvocationReceiptV1) {
        let mut inner = self.lock();
        inner.receipts.push_back(receipt);
        if inner.receipts.len() > MAX_RETAINED_RECEIPTS_V1 {
            inner.receipts.pop_front();
        }
    }

    pub(super) fn commit(&self, state: CommunityStateV1) {
        let mut inner = self.lock();
        inner.committed = state;
        settle(&mut inner.receipts, ReceiptDispositionV1::Committed);
    }

    pub(super) fn discard(&self) {
        settle(&mut self.lock().receipts, ReceiptDispositionV1::Discarded);
    }

    fn clear(&self) {
        let mut inner = self.lock();
        inner.availability = PluginAvailabilityV1::Available;
        inner.last_failure = None;
    }
}

fn settle(
    receipts: &mut VecDeque<CommunityInvocationReceiptV1>,
    disposition: ReceiptDispositionV1,
) {
    let keeps_usage = disposition == ReceiptDispositionV1::Committed;
    receipts
        .iter_mut()
        .filter(|receipt| receipt.disposition == ReceiptDispositionV1::Staged)
        .for_each(|receipt| {
            receipt.disposition = disposition;
            if !keeps_usage {
                receipt.output_usage = None;
            }
        });
}

#[derive(Clone, Debug)]
pub struct CommunityPluginHandleV1 {
    shared: Arc<Shared>,
}

impl CommunityPluginHandleV1 {
    pub(super) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    #[must_use]
    pub fn plugin_id(&self) -> PluginId {
        self.shared.plugin_id()
    }

    #[must_use]
    pub fn availability(&self) -> PluginAvailabilityV1 {
        self.shared.availability()
    }

    #[must_use]
    pub fn last_failure(&self) -> Option<CommunityPluginHostErrorV1> {
        self.shared.lock().last_failure
    }

    #[must_use]
    pub fn receipts(&self) -> Vec<CommunityInvocationReceiptV1> {
        self.shared.lock().receipts.iter().cloned().collect()
    }

    #[must_use]
    pub fn receipt_for(&self, invocation_id: [u8; 16]) -> Option<CommunityInvocationReceiptV1> {
        self.shared
            .lock()
            .receipts
            .iter()
            .rev()
            .find(|receipt| receipt.invocation_id == invocation_id)
            .cloned()
    }

    #[must_use]
    pub fn pass_failure(&self) -> Option<CommunityPluginHostErrorV1> {
        self.shared.lock().pass_failure
    }

    #[must_use]
    pub fn pass_invocation_id(&self) -> Option<[u8; 16]> {
        self.shared.lock().pass_invocation_id
    }

    /// # Errors
    /// Returns `InvalidInvocation` if an earlier authorization still occupies the slot.
    pub fn offer_authorization(
        &self,
        authorization: CommunityPassAuthorizationV1,
    ) -> Result<(), CommunityPluginHostErrorV1> {
        self.shared.offer(authorization)
    }

    pub fn record_refusal(&self, error: CommunityPluginHostErrorV1) {
        self.shared.record_failure(error);
    }

    pub fn close_pass(&self) {
        self.shared.close();
    }

    #[must_use]
    pub fn committed_state(&self) -> CommunityStateV1 {
        self.shared.committed_state()
    }

    /// # Errors
    /// Returns the registry composition error for an unregistered or unpinned plugin.
    pub fn sync_registry(&self, registry: &mut PluginRegistry) -> Result<(), RuntimeError> {
        registry.set_availability(self.plugin_id(), self.availability())
    }

    /// # Errors
    /// Returns the registry composition error for an unregistered or unpinned plugin.
    pub fn clear_quarantine(&self, registry: &mut PluginRegistry) -> Result<(), RuntimeError> {
        registry
            .set_availability(self.plugin_id(), PluginAvailabilityV1::Available)
            .map(|()| self.shared.clear())
    }
}

#[cfg(test)]
pub(super) mod tests;
