use pos_core::Hash;
use pos_runtime::community_plugin_host::{
    CommunityMemberInvokerV1, CommunityPassAuthorizationV1, CommunityPluginExecutionProfileV1,
    CommunityPluginHostAbiV1, CommunityPluginHostErrorV1, GatedCommunityReleaseV1,
    InvocationOptionsV1, InvocationReportV1, NegotiatedCommunityPluginV1, PluginInvocationV1,
    PluginOutputV1,
};

use crate::supervisor::{negotiate_expected, CommunityPluginSupervisorV1};

type Error = CommunityPluginHostErrorV1;

#[derive(Debug)]
pub struct CommunityDurableMemberV1 {
    binding_digest: Hash,
    negotiated: NegotiatedCommunityPluginV1,
    component: Vec<u8>,
    authorization: Option<CommunityPassAuthorizationV1>,
}

impl CommunityDurableMemberV1 {
    /// # Errors
    /// Returns `ArtifactTrustDenied { NotActive }` if the gated release does not match
    /// `expected_plugin_id`, or any negotiation refusal.
    pub fn from_gated(
        gated: GatedCommunityReleaseV1,
        host_abi: &CommunityPluginHostAbiV1,
        profile: &CommunityPluginExecutionProfileV1,
        expected_plugin_id: &str,
        binding_digest: Hash,
    ) -> Result<Self, Error> {
        let negotiated = negotiate_expected(&gated, host_abi, profile, expected_plugin_id)?;
        Ok(Self {
            binding_digest,
            negotiated,
            component: gated.into_component(),
            authorization: None,
        })
    }
}

pub struct CommunitySupervisedInvokerV1 {
    supervisor: CommunityPluginSupervisorV1,
    members: Vec<CommunityDurableMemberV1>,
}

impl CommunitySupervisedInvokerV1 {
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

    /// # Errors
    /// Returns `InvalidInvocation` for an out-of-range index or an already-occupied slot.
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
