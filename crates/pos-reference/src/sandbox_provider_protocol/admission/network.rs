use std::collections::BTreeMap;

use super::{AuthenticatedAdmissionGrant, SelectorGrantCommitment, MAX_NETWORK_PLANS};
use crate::sandbox_provider_protocol::{
    execution::validate_network_plans, LaunchPolicy, NetworkCapability, NetworkExchangePlan,
    NetworkExchangeRequest, SandboxExecutionMode, SandboxProviderProtocolError,
};

#[cfg(any(test, feature = "test-support"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod fixture;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkProxyLimits {
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub milliseconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalNetworkAdmission {
    grant: AuthenticatedAdmissionGrant,
    exchanges: Vec<(NetworkExchangePlan, NetworkCapability)>,
    limits: NetworkProxyLimits,
}

impl AuthenticatedAdmissionGrant {
    /// # Errors
    /// Rejects non-Local or foreign policy, mismatched selector commitments,
    /// reordered/missing/substituted plans, ambiguous capability IDs, unsupported
    /// retention, oversized requests, and plans exceeding endpoint byte bounds.
    pub fn bind_local_network(
        &self,
        commitment: &SelectorGrantCommitment,
        canonical_policy: &[u8],
        plans: &[NetworkExchangePlan],
    ) -> Result<LocalNetworkAdmission, SandboxProviderProtocolError> {
        LaunchPolicy::from_canonical_cbor(canonical_policy).and_then(|policy| {
            validate_binding(self, commitment, &policy, plans).and_then(|()| {
                endpoints(&policy).and_then(|endpoints| {
                    plans
                        .iter()
                        .map(|plan| bind_exchange(plan, &endpoints))
                        .collect::<Result<Vec<_>, _>>()
                        .map(|exchanges| LocalNetworkAdmission {
                            grant: self.clone(),
                            exchanges,
                            // The opaque commitment derives exactly all 17 ordered limits.
                            limits: NetworkProxyLimits {
                                request_bytes: commitment.effective_limits[10].value,
                                response_bytes: commitment.effective_limits[11].value,
                                milliseconds: commitment.effective_limits[12].value,
                            },
                        })
                })
            })
        })
    }
}

impl AuthenticatedAdmissionGrant {
    /// # Errors
    /// Rejects an undecodable policy, and every refusal of
    /// [`Self::bind_local_network`] for a Local one.
    pub fn local_network_if_local(
        &self,
        commitment: &SelectorGrantCommitment,
        canonical_policy: &[u8],
        plans: &[NetworkExchangePlan],
    ) -> Result<Option<LocalNetworkAdmission>, SandboxProviderProtocolError> {
        LaunchPolicy::from_canonical_cbor(canonical_policy).and_then(|policy| {
            (policy.execution_mode == SandboxExecutionMode::Local)
                .then(|| self.bind_local_network(commitment, canonical_policy, plans))
                .transpose()
        })
    }
}

impl LocalNetworkAdmission {
    #[must_use]
    pub fn planned_endpoints(&self) -> Vec<std::net::SocketAddr> {
        self.exchanges()
            .filter_map(|(_, capability)| {
                <[u8; 4]>::try_from(capability.address.as_slice())
                    .map(std::net::IpAddr::from)
                    .or_else(|_| {
                        <[u8; 16]>::try_from(capability.address.as_slice())
                            .map(std::net::IpAddr::from)
                    })
                    .ok()
                    .map(|address| {
                        std::net::SocketAddr::new(
                            address.to_canonical(),
                            capability.destination_port,
                        )
                    })
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    #[must_use]
    pub const fn grant(&self) -> &AuthenticatedAdmissionGrant {
        &self.grant
    }

    #[must_use]
    pub fn exchanges(
        &self,
    ) -> impl ExactSizeIterator<Item = (&NetworkExchangePlan, &NetworkCapability)> {
        self.exchanges
            .iter()
            .map(|(plan, endpoint)| (plan, endpoint))
    }

    #[must_use]
    pub const fn limits(&self) -> NetworkProxyLimits {
        self.limits
    }
}

fn validate_binding(
    grant: &AuthenticatedAdmissionGrant,
    commitment: &SelectorGrantCommitment,
    policy: &LaunchPolicy,
    plans: &[NetworkExchangePlan],
) -> Result<(), SandboxProviderProtocolError> {
    if policy.execution_mode != SandboxExecutionMode::Local {
        return Err(SandboxProviderProtocolError::InconsistentFields);
    }
    let actual = (
        [
            grant.authority.lps1_digest,
            grant.expected_launch_policy_digest,
            commitment.authority.launch_policy,
        ],
        grant.elm1_digest,
        grant.expected_readback_set_digest,
    );
    let expected = (
        [policy.policy_digest; 3],
        commitment.effective_limits_digest,
        commitment.expected_readback_set_digest,
    );
    if actual != expected {
        return Err(SandboxProviderProtocolError::InconsistentFields);
    }
    if plans.len() > MAX_NETWORK_PLANS {
        return Err(SandboxProviderProtocolError::FieldOutOfBounds);
    }
    validate_network_plans(plans).and_then(|()| {
        let digests = plans
            .iter()
            .map(|plan| plan.plan_digest)
            .collect::<Vec<_>>();
        if [digests.as_slice(); 2]
            == [
                grant.exchange_plan_digests.as_slice(),
                commitment.network_plan_digests.as_slice(),
            ]
        {
            Ok(())
        } else {
            Err(SandboxProviderProtocolError::InconsistentFields)
        }
    })
}

fn endpoints(
    policy: &LaunchPolicy,
) -> Result<BTreeMap<&str, &NetworkCapability>, SandboxProviderProtocolError> {
    let mut endpoints = BTreeMap::new();
    for capability in &policy.network_capabilities {
        if endpoints
            .insert(capability.capability_id.as_str(), capability)
            .is_some()
        {
            return Err(SandboxProviderProtocolError::InconsistentFields);
        }
    }
    Ok(endpoints)
}

fn bind_exchange(
    plan: &NetworkExchangePlan,
    endpoints: &BTreeMap<&str, &NetworkCapability>,
) -> Result<(NetworkExchangePlan, NetworkCapability), SandboxProviderProtocolError> {
    NetworkExchangeRequest::validate_plan(plan).and_then(|()| {
        endpoints
            .get(plan.capability_id.as_str())
            .ok_or(SandboxProviderProtocolError::InconsistentFields)
            .and_then(|endpoint| {
                let request_exceeds_bound = plan.request_length > endpoint.request_maximum;
                let response_exceeds_bound = plan.response_maximum > endpoint.response_maximum;
                if request_exceeds_bound || response_exceeds_bound {
                    Err(SandboxProviderProtocolError::FieldOutOfBounds)
                } else {
                    Ok((plan.clone(), (*endpoint).clone()))
                }
            })
    })
}
