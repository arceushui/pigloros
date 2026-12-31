#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! The Gateway's serve composition over an installed owner store.
//!
//! The steps run in this order, and the first refusal ends the startup: the
//! signer credential is opened, the store's in-child mode lock and consent
//! lease are taken and the lease generation committed, the Gateway's
//! revocation signer is loaded from the store's key registry, the host
//! recovers over the qualified store, the store's execution-mode binding is
//! checked, the Local Principal is loaded, and the profile startup recovers
//! the interrupted revocation. A refusal after the store was opened closes it.
//! This module is available only in tests and `test-support` builds.

use std::{io, path::Path, sync::Arc};

use pos_core::{ConsentLeaseGenerationV1, ErasureHostErrorV1, ErasureRecoveryLimitsV1, EventStore};
use pos_local_erasure_loader::{
    credentials::{open_exact_credentials, CredentialErrorV1, ExactCredentialsV1},
    revocation_signer::{
        load_registered_gateway_revocation_signer, GatewayRevocationSignerLoadErrorV1,
    },
    GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
};
use pos_runtime::{
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, GatewayRevocationSignerV1,
    PluginRegistry,
};
use pos_store::{
    factual_segment_plan::SegmentRolloverV1,
    owner_store_binding::OwnerStoreContextV1,
    owner_store_composition::{
        open_leased_owner_store_v1, OwnerStoreCompositionErrorV1, OwnerStoreCompositionV1,
    },
    sqlite::qualified_host_store::QualifiedHostStoreV1,
};

use crate::{
    authorization::GatewayAuthorization,
    gateway_signer::{active_gateway_signer_epoch_v1, gateway_revocation_signer_identity_v1},
    local_principal::load_host_local_principal,
    mode_profile::{
        bind_gateway_mode_v1, GatewayModeBindingV1, GatewayModeErrorV1, GatewayModeProfileIdV1,
        GatewayServeCompositionV1,
    },
    profile_authority::leased_consent_authority,
    profile_startup::{
        ensure_reconciled, start_profile_gateway, ProfileStartupErrorV1, ProfileStartupInputsV1,
    },
    Gateway,
};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

/// Why the Gateway could not start over the owner store. Every text is fixed
/// and carries no store path, credential or key material.
#[derive(Debug, thiserror::Error)]
pub enum ProfileServeErrorV1 {
    /// The store path has no absolute directory or no file name.
    #[error("the owner store path must be an absolute file path")]
    StorePath,
    /// The signer credential directory is not usable.
    #[error(transparent)]
    Credential(#[from] CredentialErrorV1),
    /// The store's lock, lease or open refused.
    #[error(transparent)]
    Store(#[from] OwnerStoreCompositionErrorV1),
    /// The store opened without a lease generation.
    #[error("the owner store opened without a consent lease generation")]
    NoLeaseGeneration,
    /// The store's key registry cannot be read.
    #[error("the owner store key registry cannot be read")]
    RegistryUnavailable,
    /// The store's key registry holds no active Gateway signer.
    #[error("the owner store has no active Gateway revocation signer")]
    NoActiveSigner,
    /// The signer could not be loaded.
    #[error(transparent)]
    Signer(#[from] GatewayRevocationSignerLoadErrorV1),
    /// The host did not recover over the store.
    #[error(transparent)]
    Host(#[from] ErasureHostErrorV1),
    /// The store is not bound to the requested execution mode.
    #[error(transparent)]
    Mode(#[from] GatewayModeErrorV1),
    /// The Local Principal could not be loaded.
    #[error("the local principal could not be loaded: {0}")]
    LocalPrincipal(#[from] io::Error),
    /// The store records no Local Principal.
    #[error("the owner store records no local principal")]
    NoLocalPrincipal,
    /// The profile startup refused.
    #[error(transparent)]
    Startup(#[from] ProfileStartupErrorV1),
}

/// What the serve composition needs from the command line and the unit.
pub struct ProfileServeInputsV1<'a> {
    /// The absolute path of the installed store's main file.
    pub sqlite_path: &'a str,
    /// The serve unit's credential directory, holding exactly the signer
    /// credential.
    pub credential_directory: &'a Path,
    /// The execution mode the store must be bound to.
    pub profile: GatewayModeProfileIdV1,
    /// The verified serve composition.
    pub composition: GatewayServeCompositionV1,
    /// Whether a full dependency segment is closed by the next Tick.
    pub segment_rollover: SegmentRolloverV1,
}

/// A started Gateway and the execution mode it is bound to.
pub struct ProfileServedV1 {
    /// The Gateway, its consent recovery done.
    pub gateway: Gateway,
    /// The store's execution-mode binding.
    pub mode: GatewayModeBindingV1,
}

/// A recovered host, the store's mode binding and its Local Principal.
type RecoveredHostV1 = (
    ErasureExecutionHostV1,
    GatewayModeBindingV1,
    GatewayAuthorization,
);

/// A recovered host with everything the profile startup needs.
struct PreparedHostV1 {
    host: ErasureExecutionHostV1,
    mode: GatewayModeBindingV1,
    startup: ProfileStartupInputsV1,
}

/// The absolute directory and the file name of the store's main file.
pub(crate) fn split_store_path(sqlite_path: &str) -> Option<(&Path, &str)> {
    sqlite_path
        .rsplit_once('/')
        .filter(|(directory, main)| !main.is_empty() && Path::new(directory).is_absolute())
        .map(|(directory, main)| (Path::new(directory), main))
}

/// The host view of a lease holder's store and its lease generation. A
/// composition without a generation is closed.
fn leased_view(
    composed: OwnerStoreCompositionV1,
) -> Result<(QualifiedHostStoreV1, ConsentLeaseGenerationV1), ProfileServeErrorV1> {
    let OwnerStoreCompositionV1 { store, generation } = composed;
    if let Some(generation) = generation {
        return Ok((
            QualifiedHostStoreV1::new(store, std::thread::sleep),
            generation,
        ));
    }
    let _closed = store.close();
    Err(ProfileServeErrorV1::NoLeaseGeneration)
}

/// Take the lock and the lease, commit the lease generation and wrap the
/// qualified store in the host view.
fn open_view(
    directory: &Path,
    main: &str,
) -> Result<(QualifiedHostStoreV1, ConsentLeaseGenerationV1), ProfileServeErrorV1> {
    leased_view(open_leased_owner_store_v1(
        directory,
        main,
        Arc::new(OwnerStoreContextV1::default()),
    )?)
}

/// The signer of the registry's active Gateway identity.
fn load_signer(
    view: &QualifiedHostStoreV1,
    credentials: &ExactCredentialsV1,
) -> Result<GatewayRevocationSignerV1, ProfileServeErrorV1> {
    let registry = view
        .load_key_registry()
        .map_err(|_| ProfileServeErrorV1::RegistryUnavailable)?
        .ok_or(ProfileServeErrorV1::NoActiveSigner)?;
    let epoch =
        active_gateway_signer_epoch_v1(&registry).ok_or(ProfileServeErrorV1::NoActiveSigner)?;
    load_registered_gateway_revocation_signer(
        credentials,
        &registry,
        gateway_revocation_signer_identity_v1(epoch),
    )
    .map_err(ProfileServeErrorV1::Signer)
}

/// The signer, or a closed store when it cannot be loaded.
fn signer_or_close(
    view: QualifiedHostStoreV1,
    credentials: &ExactCredentialsV1,
) -> Result<(QualifiedHostStoreV1, GatewayRevocationSignerV1), ProfileServeErrorV1> {
    match load_signer(&view, credentials) {
        Ok(signer) => Ok((view, signer)),
        Err(refused) => {
            let _closed = view.close();
            Err(refused)
        }
    }
}

/// The store's execution-mode binding and Local Principal over `host`, once
/// its fence rows are reconciled.
fn mode_and_principal(
    host: &mut ErasureExecutionHostV1,
    profile: GatewayModeProfileIdV1,
    composition: GatewayServeCompositionV1,
) -> Result<(GatewayModeBindingV1, GatewayAuthorization), ProfileServeErrorV1> {
    // This composition holds no key file, and the host says so before it
    // serves.
    host.serve_person_keys(None)
        .map_err(ProfileServeErrorV1::Host)
        .and_then(|()| ensure_reconciled(host).map_err(ProfileServeErrorV1::Startup))
        .and_then(|()| bound_principal(host, profile, composition))
}

fn bound_principal(
    host: &mut ErasureExecutionHostV1,
    profile: GatewayModeProfileIdV1,
    composition: GatewayServeCompositionV1,
) -> Result<(GatewayModeBindingV1, GatewayAuthorization), ProfileServeErrorV1> {
    let mode = bind_gateway_mode_v1(profile, composition, host)?;
    let authorization = load_host_local_principal(host, &mode)
        .map_err(ProfileServeErrorV1::LocalPrincipal)
        .and_then(|loaded| loaded.ok_or(ProfileServeErrorV1::NoLocalPrincipal))?;
    Ok((mode, authorization))
}

/// Recover the host over the view and check its mode and Local Principal,
/// closing the host when either refuses.
fn recovered_host(
    view: QualifiedHostStoreV1,
    inputs: ProfileServeInputsV1<'_>,
) -> Result<RecoveredHostV1, ProfileServeErrorV1> {
    ErasureExecutionHostV1::open_qualified_with_authority(
        view,
        &ErasureCoordinatorCompositionV1::closed().with_segment_rollover(inputs.segment_rollover),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .map_err(ProfileServeErrorV1::Host)
    .and_then(|host| checked_host(host, inputs))
}

/// Check the mode and Local Principal of `host`, closing it when either refuses.
fn checked_host(
    mut host: ErasureExecutionHostV1,
    inputs: ProfileServeInputsV1<'_>,
) -> Result<RecoveredHostV1, ProfileServeErrorV1> {
    match mode_and_principal(&mut host, inputs.profile, inputs.composition) {
        Ok((mode, authorization)) => Ok((host, mode, authorization)),
        Err(refused) => {
            let _closed = host.close();
            Err(refused)
        }
    }
}

/// The synchronous steps of the startup, up to the profile startup itself.
fn prepare_host(inputs: ProfileServeInputsV1<'_>) -> Result<PreparedHostV1, ProfileServeErrorV1> {
    let credentials = open_exact_credentials(
        inputs.credential_directory,
        &[GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME],
        rustix::process::geteuid().as_raw(),
    )?;
    let (directory, main) =
        split_store_path(inputs.sqlite_path).ok_or(ProfileServeErrorV1::StorePath)?;
    let (view, generation) = open_view(directory, main)?;
    let (view, signer) = signer_or_close(view, &credentials)?;
    let (host, mode, authorization) = recovered_host(view, inputs)?;
    Ok(PreparedHostV1 {
        host,
        mode,
        startup: ProfileStartupInputsV1 {
            signer,
            authority: leased_consent_authority(generation),
            authorization: Arc::new(authorization),
        },
    })
}

/// Start the Gateway over the installed owner store of `inputs`.
///
/// # Errors
/// Returns the first refused step. A refusal after the store was opened
/// closes the store; a refused close leaves its connection retained until the
/// process exits.
pub async fn start_owner_store_gateway(
    inputs: ProfileServeInputsV1<'_>,
) -> Result<ProfileServedV1, ProfileServeErrorV1> {
    let PreparedHostV1 {
        host,
        mode,
        startup,
    } = prepare_host(inputs)?;
    start_profile_gateway(host, startup, |authority| {
        Ok(PluginRegistry::new().with_consent_authority(authority))
    })
    .await
    .map_err(ProfileServeErrorV1::Startup)
    .map(|gateway| ProfileServedV1 { gateway, mode })
}
