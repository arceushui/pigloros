//! The store ports of one claim over the Gateway's store executor.
//!
//! Each read or write is one store command, so it is linearized with every
//! other store write. A command that did not run, because the executor is
//! closed or past its deadline, is refused and may be repeated. The consent
//! check reads the claim's room once, then the pinned authority under the
//! shared authority commit fence.

use std::sync::Arc;

use pos_runtime::ErasureExecutionHostV1;

use super::StoredClaimV1;
use crate::{
    executor::counterfactual::{
        claim_consents::ClaimRoomV1,
        claim_records::{
            append_claim_marker, append_member_result, read_claim_inputs, read_member_results,
            ClaimRefV1, ParentCheckV1,
        },
        claim_run::{
            ClaimInputV1, ClaimStorePortsV1, HeldMemberV1, ResultStepV1, WriteRefusalV1,
        },
        held_member::read_held_member,
        records::{MemberResultV1, TerminalMarkerV1},
        worker::ConsentStopV1,
    },
    Gateway,
};

/// The store ports of one claim.
///
/// A claim that did not decode has no record: every read and result write of
/// it is refused, and only its marker can be written.
pub struct GatewayClaimStoreV1<'a> {
    gateway: &'a Gateway,
    claim: Option<Arc<StoredClaimV1>>,
    parent: ParentCheckV1,
    room: ClaimRoomV1,
}

impl<'a> GatewayClaimStoreV1<'a> {
    /// The ports of a claim that decoded; `parent` says whether its input
    /// check also reads the parent Timeline.
    #[must_use]
    pub fn new(gateway: &'a Gateway, claim: Arc<StoredClaimV1>, parent: ParentCheckV1) -> Self {
        Self {
            gateway,
            claim: Some(claim),
            parent,
            room: ClaimRoomV1::default(),
        }
    }

    /// The ports of a claim that did not decode.
    #[must_use]
    pub fn corrupt(gateway: &'a Gateway) -> Self {
        Self {
            gateway,
            claim: None,
            parent: ParentCheckV1::Skip,
            room: ClaimRoomV1::default(),
        }
    }

    /// The claim's room, which the member ports share.
    pub(super) fn room(&self) -> ClaimRoomV1 {
        self.room.clone()
    }

    fn claim(&self) -> Result<Arc<StoredClaimV1>, WriteRefusalV1> {
        self.claim.clone().ok_or(WriteRefusalV1::Refused)
    }

    /// Run `command` as one store command.
    async fn on_host<T: Send + 'static>(
        &self,
        command: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, WriteRefusalV1> + Send + 'static,
    ) -> Result<T, WriteRefusalV1> {
        let ran = self.gateway.store.run_on_host(command).await;
        ran.ok().flatten().unwrap_or(Err(WriteRefusalV1::Refused))
    }

    /// Run `command` on the claim's records as one store command.
    async fn on_claim<T: Send + 'static>(
        &self,
        command: impl FnOnce(&mut ErasureExecutionHostV1, ClaimRefV1<'_>) -> Result<T, WriteRefusalV1>
            + Send
            + 'static,
    ) -> Result<T, WriteRefusalV1> {
        let claim = self.claim()?;
        self.on_host(move |host| command(host, claim.claim_ref()))
            .await
    }
}

impl ClaimStorePortsV1 for GatewayClaimStoreV1<'_> {
    async fn input_state(&mut self) -> Result<ClaimInputV1, WriteRefusalV1> {
        let parent = self.parent;
        self.on_claim(move |host, claim| read_claim_inputs(host, claim, parent))
            .await
    }

    async fn written_results(&mut self) -> Result<Vec<MemberResultV1>, WriteRefusalV1> {
        self.on_claim(read_member_results).await
    }

    async fn consent_stop(&mut self) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
        let claim = self.claim()?;
        match self.room.participants(self.gateway, &claim.record).await {
            Ok(room) => self.gateway.claimed_consent_stop(&claim.record, room).await,
            Err(refusal) => Err(refusal),
        }
    }

    async fn held_member(&mut self, member: u8) -> Result<HeldMemberV1, WriteRefusalV1> {
        self.on_claim(move |host, claim| read_held_member(host, claim, member))
            .await
    }

    async fn append_result(&mut self, result: &MemberResultV1) -> Result<(), WriteRefusalV1> {
        let result = result.clone();
        let (claim_event_id, member, state) = (result.claim_event_id, result.member, result.state);
        let ceiling = self.gateway.limits.max_events_per_timeline;
        self.on_claim(move |host, claim| append_member_result(host, claim, &result, ceiling))
            .await
            .map(|appended| {
                self.gateway
                    .counterfactual
                    .member_ended(claim_event_id, member);
                self.gateway.telemetry.evaluator_result(state, appended);
            })
    }

    async fn write_ensemble_result(&mut self) -> ResultStepV1 {
        self.seal_ensemble().await.unwrap_or_else(|stop| stop)
    }

    async fn append_marker(&mut self, marker: &TerminalMarkerV1) -> Result<(), WriteRefusalV1> {
        let marker = marker.clone();
        let (claim_event_id, state) = (marker.claim_event_id, marker.state);
        let ceiling = self.gateway.limits.max_events_per_timeline;
        self.on_host(move |host| append_claim_marker(host, &marker, ceiling))
            .await
            .map(|appended| {
                self.gateway.counterfactual.claim_ended(claim_event_id);
                self.gateway.telemetry.fork_claim(state, appended);
            })
    }
}

mod seal;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
