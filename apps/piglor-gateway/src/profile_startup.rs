#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway's startup recovery in profile composition.
//!
//! The steps run over a host that has already recovered over its store: the
//! host must be `Ready` with its fence rows reconciled, the revocation signer
//! is installed, the leased consent authority is bound, and the interrupted
//! revocation is re-driven under the exclusive authority fence before the
//! Gateway is handed back. Any failure ends the startup, so the caller exits
//! instead of serving with consent routes refused. Local Principal
//! provisioning checks its document against the store first, then runs the
//! same steps under its own lease and opens no route.
//! This module is available only in tests and `test-support` builds.

use crate::{
    authorization::GatewayAuthorization,
    bind_action_registry_erasure_gate,
    executor::StoreExecutor,
    local_principal::{check_provisionable, provision_next_phase, LocalPrincipalProvisionV1},
    profile_authority::{bind_leased_consent_authority, LeasedAuthorityBindingErrorV1},
    Gateway, GatewayError, GatewayLimits, GatewayProtection, EVENT_BUS_CAPACITY,
};
use pos_core::{ConsentAppendPermit, ConsentAuthority, ConsentAuthorityErrorV1};
use pos_runtime::{
    ErasureExecutionHostV1, ErasureFenceReadyV1, GatewayRevocationSignerV1, PluginRegistry,
};
use std::sync::Arc;
use tokio::sync::broadcast;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Why the Gateway could not start in profile composition.
#[derive(Debug, thiserror::Error)]
pub enum ProfileStartupErrorV1 {
    /// The host is not `Ready` with its fence rows reconciled against the
    /// verified inventory.
    #[error("the erasure host is not ready with reconciled fence rows")]
    HostNotReconciled,
    /// The authority is quarantined and mints no permit.
    #[error(transparent)]
    Authority(#[from] ConsentAuthorityErrorV1),
    /// The leased authority could not be bound to the host.
    #[error(transparent)]
    Binding(#[from] LeasedAuthorityBindingErrorV1),
    /// The Gateway could not be built over the bound host.
    #[error("the gateway could not be built: {0}")]
    Construction(GatewayError),
    /// Re-driving the journal's pending revocation failed, which leaves the
    /// authority quarantined.
    #[error("consent revocation recovery failed: {0}")]
    Recovery(GatewayError),
}

/// What the startup needs besides the recovered host.
pub struct ProfileStartupInputsV1 {
    /// The Gateway's revocation signer, installed on the host.
    pub signer: GatewayRevocationSignerV1,
    /// The consent authority of the held lease generation.
    pub authority: ConsentAuthority,
    /// The authorizer whose exclusive fence the recovery runs under.
    pub authorization: Arc<GatewayAuthorization>,
}

/// The host records its readiness only while it is `Ready`, so a closed or
/// poisoned host fails this check too.
///
/// # Errors
/// Returns `HostNotReconciled` unless the host's fence rows are reconciled.
pub const fn ensure_reconciled(host: &ErasureExecutionHostV1) -> Result<(), ProfileStartupErrorV1> {
    match host.fence_readiness() {
        Some(ErasureFenceReadyV1::Reconciled) => Ok(()),
        _ => Err(ProfileStartupErrorV1::HostNotReconciled),
    }
}

async fn recover(
    gateway: &Gateway,
    authority: &ConsentAuthority,
    authorization: &GatewayAuthorization,
) -> Result<(), ProfileStartupErrorV1> {
    let fence = authorization.exclusive_fence().await;
    let recovered = gateway
        .store
        .recover_consent_revocation(authority.clone(), &fence)
        .await;
    drop(fence);
    recovered
        .map(|_| ())
        .map_err(|error| ProfileStartupErrorV1::Recovery(error.into()))
}

fn prepare_host(
    host: &mut ErasureExecutionHostV1,
    signer: GatewayRevocationSignerV1,
    authority: &ConsentAuthority,
) -> Result<ConsentAppendPermit, ProfileStartupErrorV1> {
    ensure_reconciled(host)?;
    let permit = authority.serving_append_permit()?;
    host.install_consent_revocation_signer(signer);
    bind_leased_consent_authority(host, authority)?;
    Ok(permit)
}

fn build_gateway(
    host: ErasureExecutionHostV1,
    permit: ConsentAppendPermit,
    authority: &ConsentAuthority,
    authorization: &Arc<GatewayAuthorization>,
    registry: impl FnOnce(ConsentAuthority) -> Result<PluginRegistry, pos_runtime::RuntimeError>,
) -> Result<Gateway, GatewayError> {
    let registry =
        bind_action_registry_erasure_gate(registry(authority.clone()), host.containment_gate());
    registry_or_close(host, registry)
        .and_then(|(host, registry)| assemble(host, registry, permit, (authority, authorization)))
}

fn registry_or_close(
    host: ErasureExecutionHostV1,
    registry: Result<Arc<PluginRegistry>, pos_runtime::RuntimeError>,
) -> Result<(ErasureExecutionHostV1, Arc<PluginRegistry>), GatewayError> {
    match registry {
        Ok(registry) => Ok((host, registry)),
        Err(refused) => {
            let _closed = host.close();
            Err(GatewayError::ActionRegistry(refused))
        }
    }
}

fn assemble(
    host: ErasureExecutionHostV1,
    registry: Arc<PluginRegistry>,
    permit: ConsentAppendPermit,
    (authority, authorization): (&ConsentAuthority, &Arc<GatewayAuthorization>),
) -> Result<Gateway, GatewayError> {
    let store = StoreExecutor::new_with_erasure_host(host, permit)?;
    let bus = broadcast::channel(EVENT_BUS_CAPACITY).0;
    Gateway::from_host_components(
        store,
        bus,
        GatewayLimits::LOCAL_DEFAULT,
        false,
        Ok(registry),
        authority.clone(),
        GatewayProtection::Required(Some(Arc::clone(authorization))),
    )
}

/// Start the Gateway over `host`: check readiness, install the signer, bind
/// the leased authority, build the Gateway and recover the journal.
///
/// `registry` builds the action registry from the Gateway's authority.
///
/// # Errors
/// Returns the first failing step. A refusal before the Gateway is built
/// closes the host; after it was built, a failure drains and closes it.
pub async fn start_profile_gateway(
    mut host: ErasureExecutionHostV1,
    inputs: ProfileStartupInputsV1,
    registry: impl FnOnce(ConsentAuthority) -> Result<PluginRegistry, pos_runtime::RuntimeError>,
) -> Result<Gateway, ProfileStartupErrorV1> {
    let ProfileStartupInputsV1 {
        signer,
        authority,
        authorization,
    } = inputs;
    let permit = match prepare_host(&mut host, signer, &authority) {
        Ok(permit) => permit,
        Err(refused) => {
            let _closed = host.close();
            return Err(refused);
        }
    };
    let gateway = build_gateway(host, permit, &authority, &authorization, registry)
        .map_err(ProfileStartupErrorV1::Construction)?;
    let recovered = recover(&gateway, &authority, &authorization).await;
    match recovered {
        Ok(()) => Ok(gateway),
        Err(error) => {
            drop(gateway.shutdown().await);
            Err(error)
        }
    }
}

/// Why the Local Principal could not be provisioned under the profile.
#[derive(Debug, thiserror::Error)]
pub enum ProfileProvisionErrorV1 {
    /// The startup steps failed before anything was provisioned.
    #[error(transparent)]
    Startup(#[from] ProfileStartupErrorV1),
    /// The Gateway could not run the provisioning or could not be closed.
    #[error(transparent)]
    Gateway(#[from] GatewayError),
    /// The Gateway's store has no erasure host to provision into.
    #[error("the gateway has no erasure host to provision into")]
    NoHost,
    /// The host refused the provisioning.
    #[error("the local principal could not be provisioned: {0}")]
    Provision(std::io::Error),
}

async fn provision_over(
    gateway: &Gateway,
    provision: LocalPrincipalProvisionV1,
) -> Result<(), ProfileProvisionErrorV1> {
    gateway
        .store
        .run_on_host(move |host| provision_next_phase(host, &provision))
        .await
        .map_err(GatewayError::from)?
        .ok_or(ProfileProvisionErrorV1::NoHost)?
        .map_err(ProfileProvisionErrorV1::Provision)
}

/// The host, once it is reconciled and its store admits `provision`; a
/// refusal closes it. Nothing is provisioned or recovered before this.
fn provisionable_host(
    mut host: ErasureExecutionHostV1,
    provision: &LocalPrincipalProvisionV1,
) -> Result<ErasureExecutionHostV1, ProfileProvisionErrorV1> {
    let checked = ensure_reconciled(&host)
        .map_err(ProfileProvisionErrorV1::from)
        .and_then(|()| {
            check_provisionable(&mut host, provision).map_err(ProfileProvisionErrorV1::Provision)
        });
    match checked {
        Ok(()) => Ok(host),
        Err(refused) => {
            let _closed = host.close();
            Err(refused)
        }
    }
}

/// Check the store, then start the Gateway the provisioning runs on.
async fn provisioning_gateway(
    host: ErasureExecutionHostV1,
    inputs: ProfileStartupInputsV1,
    provision: &LocalPrincipalProvisionV1,
) -> Result<Gateway, ProfileProvisionErrorV1> {
    let host = provisionable_host(host, provision)?;
    start_profile_gateway(host, inputs, |authority| {
        Ok(PluginRegistry::new().with_consent_authority(authority))
    })
    .await
    .map_err(ProfileProvisionErrorV1::Startup)
}

/// Provision `provision` into the store of `host` under the held lease.
///
/// It first refuses a store whose mode or recorded Principal does not admit
/// the document, before the startup recovery can write. It then runs the
/// startup steps of [`start_profile_gateway`] with no route, then the next
/// phase of the provisioning, then drains and closes the Gateway.
/// A document with consents commits its consent-bound grants here, after the
/// owner recorded its grants on the installed store.
///
/// # Errors
/// Returns the first failing step; the Gateway is closed after it was built.
pub async fn provision_local_principal_under_profile(
    host: ErasureExecutionHostV1,
    inputs: ProfileStartupInputsV1,
    provision: LocalPrincipalProvisionV1,
) -> Result<(), ProfileProvisionErrorV1> {
    let gateway = provisioning_gateway(host, inputs, &provision).await?;
    let provisioned = provision_over(&gateway, provision).await;
    let closed = close_after(&gateway, provisioned).await;
    drop(gateway);
    closed
}

async fn close_after(
    gateway: &Gateway,
    provisioned: Result<(), ProfileProvisionErrorV1>,
) -> Result<(), ProfileProvisionErrorV1> {
    let closed = gateway
        .shutdown()
        .await
        .map_err(ProfileProvisionErrorV1::from);
    provisioned.and(closed)
}
