use pos_crypto::plugin_manifest::component_digest_v1;
use pos_runtime::community_plugin_host::{
    CommunityPassAuthorizationV1, CommunityPluginHostErrorV1, NegotiatedCommunityPluginV1,
    PluginInvocationV1,
};

use super::{NOT_ACTIVE, UNAVAILABLE};

type Error = CommunityPluginHostErrorV1;

pub(super) fn check_describe(
    authorization: Option<CommunityPassAuthorizationV1>,
    negotiated: &NegotiatedCommunityPluginV1,
    component: &[u8],
) -> Result<(), Error> {
    authorize(authorization, negotiated, component).map(drop)
}

pub(super) fn check_invocation(
    authorization: Option<CommunityPassAuthorizationV1>,
    negotiated: &NegotiatedCommunityPluginV1,
    component: &[u8],
    invocation: &PluginInvocationV1,
) -> Result<(), Error> {
    let authorization = authorize(authorization, negotiated, component)?;
    invocation.validate()?;
    require_bindings(&authorization, negotiated, invocation)
}

fn authorize(
    authorization: Option<CommunityPassAuthorizationV1>,
    negotiated: &NegotiatedCommunityPluginV1,
    component: &[u8],
) -> Result<CommunityPassAuthorizationV1, Error> {
    let authorization = authorization
        .filter(CommunityPassAuthorizationV1::is_pass_open)
        .ok_or(UNAVAILABLE)?;
    let identical = authorization.plugin_id() == negotiated.plugin_id()
        && authorization.pmf1_digest() == negotiated.pmf1_digest()
        && authorization.release_digest() == negotiated.release_digest()
        && authorization.component_digest() == component_digest_v1(component);
    identical.then_some(authorization).ok_or(NOT_ACTIVE)
}

fn require_bindings(
    authorization: &CommunityPassAuthorizationV1,
    negotiated: &NegotiatedCommunityPluginV1,
    invocation: &PluginInvocationV1,
) -> Result<(), Error> {
    let bound = invocation.timeline_position.tick == authorization.tick()
        && invocation.trust_policy_snapshot_digest == authorization.tps1_digest()
        && negotiated.execution_profile_digest() == Some(invocation.execution_profile_digest);
    bound.then_some(()).ok_or(Error::InvalidInvocation)
}
