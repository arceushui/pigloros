//! Process startup helpers shared by every Gateway serve path.
//!
//! The binary's plain serve path and the local Fork-admission serve path open
//! their one erasure host, announce the TCP listener, and stop a partially
//! started Gateway after a bind failure in exactly the same way.

use std::{
    future::Future,
    io::{self, Write as _},
    net::SocketAddr,
};

#[cfg(target_os = "linux")]
use std::pin::Pin;

use axum::Router;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::StoreConfig;
#[cfg(target_os = "linux")]
use tokio::net::TcpListener;

#[cfg(target_os = "linux")]
use crate::{
    counterfactual_service::{rebuild_counterfactual_state, RebuiltCounterfactualV1},
    local_erasure_composition::LocalErasureStartV1,
};
use crate::{
    mode_profile::{GatewayModeBindingV1, GatewayModeErrorV1},
    Gateway,
};

/// Which Gateway store capability the recovered host must provide.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayHostStoreV1 {
    /// The standard erasure host store.
    Standard,
    /// A store that also admits authenticated local `OwnTracks` ingress.
    OwnTracks,
}

/// Open and recover the one erasure host of `config` with `composition`.
///
/// # Errors
/// Returns the refusal of a database of another store version or of an unread
/// one, else a payload-free recovery error that carries only the closed host
/// error code.
pub fn open_recovered_erasure_host(
    config: StoreConfig,
    store: GatewayHostStoreV1,
    composition: &ErasureCoordinatorCompositionV1,
) -> io::Result<ErasureExecutionHostV1> {
    let limits = pos_core::ErasureRecoveryLimitsV1::compiled_maximum();
    // The host's errors are payload-free, so the version is read before it opens.
    require_store_version(&config).and_then(|()| {
        let host = match store {
            GatewayHostStoreV1::Standard => {
                ErasureExecutionHostV1::open_with_authority(config, composition, limits)
            }
            GatewayHostStoreV1::OwnTracks => {
                ErasureExecutionHostV1::open_gateway_with_authority(config, composition, limits)
            }
        };
        host.map_err(erasure_host_failure)
    })
}

/// Refuse the database of `config` when it has another store version.
fn require_store_version(config: &StoreConfig) -> io::Result<()> {
    match config {
        StoreConfig::Sqlite { path } => {
            pos_store::sqlite::SqliteStore::refuse_other_store_version(path)
                .map_err(crate::mode_profile::GatewayModeErrorV1::from_open)
                .map_err(io::Error::other)
        }
        StoreConfig::Memory | StoreConfig::SqliteInMemory => Ok(()),
    }
}

/// The payload-free startup error of a host that is not ready: it carries
/// only the closed host error code.
pub(crate) fn erasure_host_failure(error: pos_core::ErasureHostErrorV1) -> io::Error {
    io::Error::other(format!("erasure host recovery failed ({})", error.code()))
}

/// Announce the bound HTTP listener on standard error.
pub fn announce_listening(addr: SocketAddr) {
    // One write: the telemetry thread writes to the same file, and a line
    // written in parts can have one of its lines in the middle.
    let line = format!("piglor-gateway listening on http://{addr}\n");
    drop(io::stderr().write_all(line.as_bytes()));
}

/// The router of a bound Gateway: after it answers a stale-binding refusal
/// (`503`), the serve loop stops (ADR-134 §8).
pub fn bound_router(router: Router, mode: &GatewayModeBindingV1) -> Router {
    let signal = mode.stale_signal();
    router.layer(axum::middleware::map_response(
        move |response: axum::response::Response| {
            let signal = std::sync::Arc::clone(&signal);
            async move {
                if response
                    .extensions()
                    .get::<crate::mode_profile::ModeBindingStaleResponseV1>()
                    .is_some()
                {
                    signal.fire();
                }
                response
            }
        },
    ))
}

/// The graceful-shutdown future of a bound Gateway: the operator's
/// `shutdown`, or a write that found the binding stale.
pub fn shutdown_or_stale<S: Future<Output = ()> + Send + 'static>(
    shutdown: S,
    mode: &GatewayModeBindingV1,
) -> impl Future<Output = ()> + Send + 'static + use<S> {
    let signal = mode.stale_signal();
    async move {
        tokio::select! {
            () = shutdown => {}
            () = signal.wait() => {}
        }
    }
}

/// After the serve loop: a stale binding makes the process exit nonzero.
///
/// # Errors
/// Returns [`GatewayModeErrorV1::Stale`] when a write found the
/// binding stale.
pub fn stale_binding_exit(mode: &GatewayModeBindingV1) -> Result<(), GatewayModeErrorV1> {
    if mode.stale_signal().fired() {
        Err(GatewayModeErrorV1::Stale)
    } else {
        Ok(())
    }
}

/// Stop what a failed bind left started, then report the bind failure.
///
/// # Errors
/// Always returns `error`; a failed executor shutdown is not reported over it.
pub async fn stop_after_bind_failure(
    gateway: &Gateway,
    error: io::Error,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    drop(gateway.shutdown().await);
    Err(Box::new(error))
}

/// Bind TCP for `mode`, then rebuild the counterfactual state.
///
/// A serve path awaits this before it serves anything, and spawns the worker of
/// the rebuilt state once its Local erasure driver runs. `erasure` says whether
/// claim members can run.
///
/// # Errors
/// A bind failure, or a failed rebuild, which refuses startup.
#[cfg(target_os = "linux")]
pub async fn bind_with_counterfactual_rebuild(
    gateway: &Gateway,
    erasure: &LocalErasureStartV1,
    mode: &GatewayModeBindingV1,
) -> io::Result<(TcpListener, RebuiltCounterfactualV1)> {
    let listener = TcpListener::bind(mode.tcp_addr()).await?;
    // Boxed as a trait object so that the serve futures do not nest its type.
    let rebuilding: Pin<Box<dyn Future<Output = _> + Send + '_>> =
        Box::pin(rebuild_counterfactual_state(gateway, erasure, mode));
    let rebuilt = rebuilding.await;
    rebuilt
        .map(|rebuilt| (listener, rebuilt))
        .map_err(io::Error::other)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    use crate::local_erasure_composition::LocalErasureDriverTaskV1;

    fn harness() -> Gateway {
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let gateway = host.map(Gateway::unprotected_for_harness);
        match gateway {
            Ok(Ok(gateway)) => gateway,
            _ => std::panic::resume_unwind(Box::new("no harness Gateway")),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_listener_is_given_out_only_with_a_rebuilt_state() -> io::Result<()> {
        let mode = crate::mode_profile::test_binding(
            crate::mode_profile::GatewayModeProfileIdV1::Local,
            [],
        );
        let erasure = LocalErasureStartV1::default();
        let gateway = harness();
        let (listener, rebuilt) =
            bind_with_counterfactual_rebuild(&gateway, &erasure, &mode).await?;
        assert_ne!(listener.local_addr()?.port(), 0);
        let driver = LocalErasureDriverTaskV1::spawn(&gateway, LocalErasureStartV1::default());
        rebuilt.spawn(&driver).stop().await;
        driver.stop().await;

        // A rebuild that does not run refuses startup.
        drop(gateway.shutdown().await);
        let refused = bind_with_counterfactual_rebuild(&gateway, &erasure, &mode).await;
        assert_eq!(
            refused.err().map(|error| error.to_string()).as_deref(),
            Some("the store did not run the counterfactual rebuild")
        );
        drop(gateway);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_taken_address_fails_before_the_rebuild() -> io::Result<()> {
        let taken = std::net::TcpListener::bind("127.0.0.1:0")?;
        let composition = crate::mode_profile::GatewayServeCompositionV1 {
            tcp_addr: taken.local_addr()?,
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: std::collections::BTreeSet::new(),
            listed_hosts: std::collections::BTreeSet::new(),
            bundle: None,
        };
        let mode = crate::mode_profile::test_binding_of(
            crate::mode_profile::GatewayModeProfileIdV1::Local,
            composition,
        );
        let gateway = harness();
        let refused =
            bind_with_counterfactual_rebuild(&gateway, &LocalErasureStartV1::default(), &mode)
                .await;
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(io::ErrorKind::AddrInUse)
        );
        drop(gateway);
        Ok(())
    }

    #[tokio::test]
    async fn a_stale_binding_ends_the_serve_loop_and_exits_nonzero() {
        let mode = crate::mode_profile::test_binding(
            crate::mode_profile::GatewayModeProfileIdV1::Local,
            [],
        );
        assert_eq!(stale_binding_exit(&mode), Ok(()));
        shutdown_or_stale(async {}, &mode).await;
        let waiting = shutdown_or_stale(std::future::pending(), &mode);
        mode.stale_signal().fire();
        waiting.await;
        assert_eq!(stale_binding_exit(&mode), Err(GatewayModeErrorV1::Stale));
    }

    #[test]
    fn startup_recovery_error_is_payload_free() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let unopenable = directory
            .path()
            .to_str()
            .ok_or("temporary directory path is not UTF-8")?
            .to_owned();
        for store in [GatewayHostStoreV1::Standard, GatewayHostStoreV1::OwnTracks] {
            let error = open_recovered_erasure_host(
                StoreConfig::Sqlite {
                    path: unopenable.clone(),
                },
                store,
                &ErasureCoordinatorCompositionV1::closed(),
            )
            .err()
            .ok_or("an unopenable store recovered")?;
            assert!(error
                .to_string()
                .starts_with("erasure host recovery failed ("));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_names_a_newer_database() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let path = database.to_str().ok_or("non-UTF-8 path")?.to_owned();
        drop(pos_store::sqlite::SqliteStore::open(&path)?);
        rusqlite::Connection::open(&database)?.execute_batch("PRAGMA user_version = 4")?;
        let error = open_recovered_erasure_host(
            StoreConfig::Sqlite { path },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )
        .err()
        .ok_or("a newer database recovered")?;
        assert!(
            error.to_string().contains("newer than this program"),
            "{error}"
        );
        Ok(())
    }
}
