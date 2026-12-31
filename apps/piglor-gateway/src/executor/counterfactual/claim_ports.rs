//! The production ports of one counterfactual claim's run.

use std::sync::Arc;

use pos_core::{EntityId, ForkGenerationV1, TimelineId};
use ulid::Ulid;

use self::member::{GatewayMemberPortsV1, MemberRunSetupV1};
use self::store::GatewayClaimStoreV1;
use super::{
    claim_records::{ClaimRefV1, ParentCheckV1},
    claim_run::{
        ClaimInputV1, ClaimRunPortsV1, ClaimStorePortsV1, HeldMemberV1, ResultStepV1,
        WriteRefusalV1,
    },
    records::{ClaimRecordV1, MemberResultV1, TerminalMarkerV1},
    worker::ConsentStopV1,
};
use crate::Gateway;

pub mod member;
pub mod store;

/// A claim as the host requests Timeline holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredClaimV1 {
    /// The claim Event.
    pub claim_event_id: Ulid,
    /// The claim Event's entity, which every record of the claim shares.
    pub entity: EntityId,
    /// The claim record.
    pub record: ClaimRecordV1,
}

impl StoredClaimV1 {
    /// The claim as the record reads and writes take it.
    #[must_use]
    pub const fn claim_ref(&self) -> ClaimRefV1<'_> {
        ClaimRefV1 {
            claim_event_id: self.claim_event_id,
            entity: self.entity,
            record: &self.record,
        }
    }
}

/// The ports of a claim whose members can run.
pub struct GatewayClaimRunV1<'a> {
    gateway: &'a Gateway,
    claim: Arc<StoredClaimV1>,
    store: GatewayClaimStoreV1<'a>,
    setup: Arc<MemberRunSetupV1>,
    committed: Option<(u8, ForkGenerationV1)>,
    uncommitted: Option<(u8, TimelineId)>,
}

impl<'a> GatewayClaimRunV1<'a> {
    /// The ports of `claim`, whose input reads check the parent as `parent`
    /// says and whose members run under `setup`.
    #[must_use]
    pub fn new(
        gateway: &'a Gateway,
        claim: Arc<StoredClaimV1>,
        parent: ParentCheckV1,
        setup: Arc<MemberRunSetupV1>,
    ) -> Self {
        let store = GatewayClaimStoreV1::new(gateway, Arc::clone(&claim), parent);
        Self {
            gateway,
            claim,
            store,
            setup,
            committed: None,
            uncommitted: None,
        }
    }
}

impl ClaimStorePortsV1 for GatewayClaimRunV1<'_> {
    async fn input_state(&mut self) -> Result<ClaimInputV1, WriteRefusalV1> {
        self.store.input_state().await
    }

    async fn written_results(&mut self) -> Result<Vec<MemberResultV1>, WriteRefusalV1> {
        self.store.written_results().await
    }

    async fn consent_stop(&mut self) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
        self.store.consent_stop().await
    }

    async fn held_member(&mut self, member: u8) -> Result<HeldMemberV1, WriteRefusalV1> {
        let held = self.store.held_member(member).await;
        if let Ok(HeldMemberV1::Committed { generation, .. }) = &held {
            let at = ForkGenerationV1 {
                fork: TimelineId::from_ulid(generation.timeline_id),
                generation: generation.fork_generation,
            };
            self.committed = Some((member, at));
        }
        if let Ok(HeldMemberV1::Uncommitted { timeline_id }) = &held {
            self.uncommitted = Some((member, TimelineId::from_ulid(*timeline_id)));
        }
        held
    }

    async fn append_result(&mut self, result: &MemberResultV1) -> Result<(), WriteRefusalV1> {
        self.store.append_result(result).await
    }

    async fn write_ensemble_result(&mut self) -> ResultStepV1 {
        self.store.write_ensemble_result().await
    }

    async fn append_marker(&mut self, marker: &TerminalMarkerV1) -> Result<(), WriteRefusalV1> {
        self.store.append_marker(marker).await
    }
}

impl<'a> ClaimRunPortsV1 for GatewayClaimRunV1<'a> {
    type Member = GatewayMemberPortsV1<'a>;

    fn member_ports(&mut self, member: u8) -> Self::Member {
        let committed = self
            .committed
            .filter(|(held, _)| *held == member)
            .map(|(_, at)| at);
        let uncommitted = self
            .uncommitted
            .filter(|(held, _)| *held == member)
            .map(|(_, child)| child);
        GatewayMemberPortsV1::new(
            self.gateway,
            Arc::clone(&self.claim),
            member,
            committed,
            uncommitted,
            self.store.room(),
            Arc::clone(&self.setup),
        )
    }
}
