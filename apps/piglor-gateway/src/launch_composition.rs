//! The launch composition and its positive registration.
//!
//! A composition registers nothing positive unless the start option of `serve`
//! allows it and the mode's live profile is installed under the current trust
//! policy. A refusal never fails the composition: the Gateway holds it,
//! answers it through [`Gateway::registration_active`] and reports it to the
//! operator.
//!
//! An action route the composition registers admits a fresh action only while
//! the live profile passes that request's own trust policy read.

use std::{io, sync::Arc};

use pos_core::{EntityId, ErasureGate};
use pos_runtime::{HostCatalogueEntryV1, PluginRegistry, PluginRunInputsV1, RuntimeError};

use crate::{
    decision_preview::InstalledProfilesV1, gateway_empty_action_registry,
    simulated_action::ReleaseActionCatalogueV1, FrozenGatewayActionConfiguration, Gateway,
    GatewayActionPlugin, GATEWAY_ACTION_ENTRY,
};

/// Whether a composition may register positive entries, as the start option of
/// `serve` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PositiveRegistrationV1 {
    /// Nothing positive is registered.
    Refused,
    /// The launch composition registers where its own checks pass.
    Allowed,
}

impl PositiveRegistrationV1 {
    /// The refusal this option itself holds, before any other check.
    pub(crate) const fn permit(self) -> Result<(), RegistrationInactiveV1> {
        match self {
            Self::Refused => Err(RegistrationInactiveV1::NotAllowed),
            Self::Allowed => Ok(()),
        }
    }
}

/// Why registration is not active.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RegistrationInactiveV1 {
    /// The start option does not allow it.
    #[error("serve was not started with --allow-positive-registration")]
    NotAllowed,
    /// The mode's live profile is not installed under the current trust policy.
    #[error("the execution profile {0} is not installed")]
    LiveProfileNotInstalled(String),
    /// One entry of the launch composition did not register.
    #[error("{entry} did not register: {error}")]
    Entry {
        /// The entry's name.
        entry: &'static str,
        /// Why it was refused.
        error: RuntimeError,
    },
}

/// The registration result one Gateway holds. A Gateway whose composition
/// registered nothing was not allowed to.
#[derive(Clone)]
pub(crate) struct LaunchRegistrationV1 {
    result: Arc<Result<(), RegistrationInactiveV1>>,
    /// The live row a fresh `submitAction` must pass, where the composition
    /// registered the action entry.
    action_row: Option<LiveRowV1>,
    /// The live row a fresh `submitSimulatedAction` must pass, where the
    /// composition composed the World catalogue.
    simulated_row: Option<LiveRowV1>,
}

impl LaunchRegistrationV1 {
    /// `result` with no route gated.
    fn holding(result: Result<(), RegistrationInactiveV1>) -> Self {
        Self {
            result: Arc::new(result),
            action_row: None,
            simulated_row: None,
        }
    }
}

impl Default for LaunchRegistrationV1 {
    fn default() -> Self {
        Self::holding(Err(RegistrationInactiveV1::NotAllowed))
    }
}

/// The live profile as the installed-profile port answers it.
#[derive(Clone)]
struct LiveRowV1 {
    installed: Arc<dyn InstalledProfilesV1>,
    profile_id: Arc<str>,
}

impl LiveRowV1 {
    /// Whether the current trust policy refuses the row, in one read on a
    /// blocking thread; a read that fails refuses.
    async fn refuses(self) -> bool {
        !tokio::task::spawn_blocking(move || {
            self.installed
                .installed_epf1(&self.profile_id)
                .is_some_and(|(_, _, live_passed, _)| live_passed)
        })
        .await
        .unwrap_or_default()
    }
}

/// Whether `row` refuses a fresh action; a route without one is never refused.
async fn refused_by(row: Option<LiveRowV1>) -> bool {
    match row {
        Some(row) => row.refuses().await,
        None => false,
    }
}

/// One entry of the launch composition: its name and its registration into the
/// action registry.
pub(crate) type LaunchEntryV1<'a> = (
    &'static str,
    &'a dyn Fn(&mut PluginRegistry) -> Result<(), RuntimeError>,
);

/// Register `entries` into `registry` in order, stopping at the first refusal.
///
/// The action entry comes first: its refusal leaves the registry empty, and the
/// refusal of a later entry keeps the action entry.
fn register_launch_entries(
    registry: &mut PluginRegistry,
    entries: &[LaunchEntryV1<'_>],
) -> Result<(), RegistrationInactiveV1> {
    entries.iter().try_for_each(|(entry, register)| {
        register(registry).map_err(|error| RegistrationInactiveV1::Entry { entry, error })
    })
}

/// Register the reviewed Gateway action entry under `profile_id`, with the
/// EPF1 the host table holds for it.
fn register_gateway_action_entry(
    registry: &mut PluginRegistry,
    configuration: &FrozenGatewayActionConfiguration,
    profile_id: &str,
) -> Result<(), RuntimeError> {
    registry.register_from_host_catalogue_entry(
        &HostCatalogueEntryV1::<GatewayActionPlugin>::gateway(),
        configuration,
        &PluginRunInputsV1::unstepped(),
        profile_id,
    )
}

/// Whether a composition may register under the live profile `profile_id`:
/// `registration` allows it and `installed` admits the profile under the
/// current trust policy.
fn registration_permit(
    registration: PositiveRegistrationV1,
    installed: Option<&dyn InstalledProfilesV1>,
    profile_id: &str,
) -> Result<(), RegistrationInactiveV1> {
    registration.permit().and_then(|()| {
        installed
            .and_then(|profiles| profiles.installed_epf1(profile_id))
            .map(drop)
            .ok_or_else(|| RegistrationInactiveV1::LiveProfileNotInstalled(profile_id.to_owned()))
    })
}

impl Gateway {
    /// Whether every entry of the launch composition registered when this
    /// Gateway was composed.
    ///
    /// A fresh request is served under it only while the live profile also
    /// passes that request's own trust policy read.
    #[must_use]
    pub fn registration_active(&self) -> bool {
        self.registration.result.is_ok()
    }

    /// Whether the current trust policy refuses a fresh `submitAction`.
    pub(crate) async fn submit_action_row_refused(&self) -> bool {
        refused_by(self.registration.action_row.clone()).await
    }

    /// Whether the current trust policy refuses a fresh
    /// `submitSimulatedAction`.
    pub(crate) async fn simulated_row_refused(&self) -> bool {
        refused_by(self.registration.simulated_row.clone()).await
    }

    /// This Gateway with the launch composition registered as its action
    /// registry when `permit` allows it, configured with `bodies`.
    pub(crate) fn with_launch_registration(
        mut self,
        permit: Result<(), RegistrationInactiveV1>,
        bodies: impl IntoIterator<Item = EntityId>,
        profile_id: &str,
        gate: Arc<dyn ErasureGate>,
    ) -> Self {
        let registered = permit
            .and_then(|()| {
                FrozenGatewayActionConfiguration::resolve(bodies).map_err(|error| {
                    RegistrationInactiveV1::Entry {
                        entry: GATEWAY_ACTION_ENTRY,
                        error,
                    }
                })
            })
            .and_then(|configuration| {
                let action = |registry: &mut PluginRegistry| {
                    register_gateway_action_entry(registry, &configuration, profile_id)
                };
                let mut registry =
                    gateway_empty_action_registry(self.consent_authority.clone(), gate);
                let registered =
                    register_launch_entries(&mut registry, &[(GATEWAY_ACTION_ENTRY, &action)]);
                self.action_registry = Arc::new(registry);
                registered
            });
        self.registration = LaunchRegistrationV1::holding(registered);
        self
    }

    /// The launch composition of a `serve` Gateway, over the profiles already
    /// installed on it and the live profile `profile_id`.
    ///
    /// Where `registration` allows it and the live profile is installed, the
    /// World catalogue and the launch entries register, configured with
    /// `bodies`, and each route so registered is gated on the live profile.
    /// Either way the result is reported to standard error.
    pub(crate) fn with_launch_composition(
        self,
        registration: PositiveRegistrationV1,
        bodies: &[EntityId],
        profile_id: &str,
        gate: Arc<dyn ErasureGate>,
    ) -> Self {
        let installed = self.decision_previews.installed.clone();
        let permit = registration_permit(registration, installed.as_deref(), profile_id);
        let catalogue = ReleaseActionCatalogueV1 {
            registers: permit.is_ok(),
        };
        let mut gateway = self
            .with_simulated_actions(&catalogue, profile_id, bodies, Arc::clone(&gate))
            .with_launch_registration(permit, bodies.iter().copied(), profile_id, gate);
        let row = installed.map(|installed| LiveRowV1 {
            installed,
            profile_id: Arc::from(profile_id),
        });
        gateway.registration.action_row =
            row.clone().filter(|_| !gateway.action_registry.is_empty());
        gateway.registration.simulated_row = row.filter(|_| gateway.world_composed());
        gateway.report_composition(&mut io::stderr().lock());
        gateway
    }

    /// Write whether registration is active and the World catalogue composed,
    /// with each cause; a failed write changes nothing.
    fn report_composition(&self, log: &mut dyn io::Write) {
        let registration = self.registration.result.as_ref().as_ref().map_or_else(
            |reason| format!("registration is inactive: {reason}"),
            |()| "registration is active".to_owned(),
        );
        let world = self.simulated_actions.registry.as_ref().map_or_else(
            |reason| format!("no World catalogue is composed: {reason}"),
            |_| "the World catalogue is composed".to_owned(),
        );
        for line in [registration, world] {
            drop(writeln!(log, "piglor-gateway: {line}"));
        }
    }

    /// This Gateway with `active` as its `registration_active` answer.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[must_use]
    pub(crate) fn with_registration_for_test(mut self, active: bool) -> Self {
        self.registration = LaunchRegistrationV1::holding(
            active
                .then_some(())
                .ok_or(RegistrationInactiveV1::NotAllowed),
        );
        self
    }
}

// Public so the Fork-admission composition test shares its fixtures.
#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
