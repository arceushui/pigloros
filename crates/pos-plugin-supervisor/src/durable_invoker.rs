//! The supervised invoker of the durable community pass.
//!
//! [`CommunitySupervisedInvokerV1`] implements the runtime's member invoker
//! over one worker supervisor. Each invocation runs the member's `drive`
//! export in one fresh supervised worker. Members are addressed by roster
//! index, and a member's Component, negotiated release and expected binding
//! digest are fixed when it is built from a gated release.
//!
//! Every launch consumes the member's one-shot pass authorization, which the
//! host offers before the pass runs and clears when the pass ends. The
//! supervisor's wall-time watchdog is the only stop it applies: the epoch
//! count of the invocation options does not cross the worker IPC.

use pos_core::Hash;
use pos_runtime::community_plugin_host::{
    negotiate_community_plugin_v1, CommunityMemberInvokerV1, CommunityPassAuthorizationV1,
    CommunityPluginExecutionProfileV1, CommunityPluginHostAbiV1, CommunityPluginHostErrorV1,
    GatedCommunityReleaseV1, InvocationOptionsV1, InvocationReportV1, NegotiatedCommunityPluginV1,
    PluginInvocationV1, PluginOutputV1,
};

use crate::supervisor::{CommunityPluginSupervisorV1, NOT_ACTIVE};

type Error = CommunityPluginHostErrorV1;

/// One member of the durable pass, built only from a gated release.
#[derive(Debug)]
pub struct CommunityDurableMemberV1 {
    binding_digest: Hash,
    negotiated: NegotiatedCommunityPluginV1,
    component: Vec<u8>,
    authorization: Option<CommunityPassAuthorizationV1>,
}

impl CommunityDurableMemberV1 {
    /// Negotiate `gated` and keep its Component bytes for the member whose
    /// binding digest is `binding_digest`.
    ///
    /// # Errors
    /// Returns `ArtifactTrustDenied{NotActive}` when the gated release is for
    /// another Plugin ID than `expected_plugin_id`, then the negotiation
    /// refusals.
    pub fn from_gated(
        gated: GatedCommunityReleaseV1,
        host_abi: &CommunityPluginHostAbiV1,
        profile: &CommunityPluginExecutionProfileV1,
        expected_plugin_id: &str,
        binding_digest: Hash,
    ) -> Result<Self, Error> {
        if gated.plugin_id() != expected_plugin_id {
            return Err(NOT_ACTIVE);
        }
        let negotiated = negotiate_community_plugin_v1(&gated, host_abi, profile)?;
        Ok(Self {
            binding_digest,
            negotiated,
            component: gated.into_component(),
            authorization: None,
        })
    }
}

/// A member invoker that runs each invocation in a supervised worker.
pub struct CommunitySupervisedInvokerV1 {
    supervisor: CommunityPluginSupervisorV1,
    members: Vec<CommunityDurableMemberV1>,
}

impl CommunitySupervisedInvokerV1 {
    /// An invoker over `members`, whose roster indexes are their positions.
    #[must_use]
    pub const fn new(
        supervisor: CommunityPluginSupervisorV1,
        members: Vec<CommunityDurableMemberV1>,
    ) -> Self {
        Self {
            supervisor,
            members,
        }
    }

    /// Offer the one-shot authorization of the pass for the member at
    /// `roster_index`.
    ///
    /// # Errors
    /// Returns `InvalidInvocation` for an index that is not a member's, or
    /// when an earlier authorization still occupies the member's slot; the
    /// offered authorization is dropped.
    pub fn offer_authorization(
        &mut self,
        roster_index: usize,
        authorization: CommunityPassAuthorizationV1,
    ) -> Result<(), Error> {
        let member = self
            .members
            .get_mut(roster_index)
            .filter(|member| member.authorization.is_none())
            .ok_or(Error::InvalidInvocation)?;
        member.authorization = Some(authorization);
        Ok(())
    }

    /// End the pass: drop every authorization that no launch consumed.
    pub fn close_pass(&mut self) {
        self.members
            .iter_mut()
            .for_each(|member| member.authorization = None);
    }
}

impl CommunityMemberInvokerV1 for CommunitySupervisedInvokerV1 {
    fn invoke(
        &mut self,
        roster_index: usize,
        member_binding_digest: Hash,
        invocation: &PluginInvocationV1,
        options: InvocationOptionsV1,
    ) -> Result<InvocationReportV1<PluginOutputV1>, Error> {
        let member = self
            .members
            .get_mut(roster_index)
            .filter(|member| member.binding_digest == member_binding_digest)
            .ok_or(Error::InvalidInvocation)?;
        self.supervisor.drive(
            member.authorization.take(),
            &member.negotiated,
            &member.component,
            invocation,
            options.host_inputs,
        )
    }
}
