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

use pos_core::{EntityId, ErasureGate, PluginId};
use pos_plugin_society::{SocietyArea, SocietyAreaPlugin};
use pos_runtime::{
    HostCatalogueEntryV1, PluginComposition, PluginRegistry, PluginRunInputsV1, RuntimeError,
};
#[cfg(target_os = "linux")]
use pos_runtime::{RoomParticipantKindV1, RoomParticipantV1};

#[cfg(target_os = "linux")]
use crate::executor::counterfactual::{
    claim_ports::member::{ForkRegistryPortV1, ForkRegistryV1},
    claim_records::ClaimRefV1,
};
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
                .is_some_and(|(_, _, live_passed, ..)| live_passed)
        })
        .await
        .unwrap_or_default()
    }
}

/// Whether `row` refuses a fresh action; a route without one is never refused.
async fn refused_by(row: Option<LiveRowV1>) -> bool {
    let Some(row) = row else {
        return false;
    };
    row.refuses().await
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
    plugin_id: PluginId,
    profile_id: &str,
) -> Result<(), RuntimeError> {
    registry.register_from_host_catalogue_entry(
        &HostCatalogueEntryV1::<GatewayActionPlugin>::gateway(),
        configuration,
        &PluginRunInputsV1 {
            plugin_id,
            ..PluginRunInputsV1::unstepped()
        },
        profile_id,
    )
}

/// Register the reviewed entry of `area` under `profile_id`.
fn register_society_area_entry(
    registry: &mut PluginRegistry,
    area: SocietyArea,
    inputs: &PluginRunInputsV1,
    profile_id: &str,
) -> Result<(), RuntimeError> {
    registry.register_from_host_catalogue_entry(
        &HostCatalogueEntryV1::<SocietyAreaPlugin>::society_areas(),
        &area,
        inputs,
        profile_id,
    )
}

/// The name of the step that composes the area Drivers.
const DRIVER_COMPOSITION: &str = "society-area-drivers";

/// The Plugin ids the composition root chooses, one per entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LaunchPluginIdsV1 {
    pub(crate) action: PluginId,
    /// In the order of [`SocietyArea::all`].
    pub(crate) areas: [PluginId; 3],
}

impl LaunchPluginIdsV1 {
    /// A new id for each entry.
    pub(crate) fn fresh() -> Self {
        Self {
            action: PluginId::new(),
            areas: SocietyArea::all().map(|_| PluginId::new()),
        }
    }
}

/// What every registry of the launch entries is built from.
pub(crate) struct LaunchCompositionV1 {
    ids: LaunchPluginIdsV1,
    configuration: FrozenGatewayActionConfiguration,
    profile_id: Arc<str>,
    gate: Arc<dyn ErasureGate>,
}

impl LaunchCompositionV1 {
    /// Register every entry into `registry` in list order, the area Drivers
    /// on `society`, then compose the Drivers as non-participants.
    fn register_into(
        &self,
        registry: &mut PluginRegistry,
        society: EntityId,
    ) -> Result<(), RegistrationInactiveV1> {
        let profile_id: &str = &self.profile_id;
        let action = |registry: &mut PluginRegistry| {
            register_gateway_action_entry(
                registry,
                &self.configuration,
                self.ids.action,
                profile_id,
            )
        };
        let [first, second, third] = self.ids.areas.map(|plugin_id| PluginRunInputsV1 {
            plugin_id,
            driver_entity: society,
        });
        let area_a = |registry: &mut PluginRegistry| {
            register_society_area_entry(registry, SocietyArea::A, &first, profile_id)
        };
        let area_b = |registry: &mut PluginRegistry| {
            register_society_area_entry(registry, SocietyArea::B, &second, profile_id)
        };
        let area_c = |registry: &mut PluginRegistry| {
            register_society_area_entry(registry, SocietyArea::C, &third, profile_id)
        };
        register_launch_entries(
            registry,
            &[
                (GATEWAY_ACTION_ENTRY, &action),
                (SocietyArea::A.plugin_name(), &area_a),
                (SocietyArea::B.plugin_name(), &area_b),
                (SocietyArea::C.plugin_name(), &area_c),
                (
                    DRIVER_COMPOSITION,
                    &PluginRegistry::compose_non_participant_drivers,
                ),
            ],
        )
    }
}

/// The launch composition and the composition of the installed registry it
/// built, from which each Fork's registry is built and compared.
pub(crate) type InstalledLaunchV1 = (LaunchCompositionV1, PluginComposition);

/// The one `society` participant of `participants`; `None` when there is none
/// or more than one.
#[cfg(target_os = "linux")]
pub(crate) fn society_participant(participants: &[RoomParticipantV1]) -> Option<EntityId> {
    let mut societies = participants
        .iter()
        .filter(|participant| participant.kind == RoomParticipantKindV1::Society)
        .map(|participant| participant.entity_id);
    societies.next().filter(|_| societies.next().is_none())
}

#[cfg(target_os = "linux")]
impl ForkRegistryPortV1 for InstalledLaunchV1 {
    fn fork_registry(
        &self,
        _: ClaimRefV1<'_>,
        participants: &[RoomParticipantV1],
    ) -> Option<ForkRegistryV1> {
        let (composition, installed) = self;
        // An admitted room has one `society` participant. A room that no
        // longer reads is refused by the Fork step itself.
        let society = society_participant(participants)
            .unwrap_or_else(|| PluginRunInputsV1::unstepped().driver_entity);
        let mut registry = PluginRegistry::new().with_erasure_gate(Arc::clone(&composition.gate));
        composition
            .register_into(&mut registry, society)
            .ok()
            .map(|()| ForkRegistryV1 {
                installed: installed.clone(),
                registry,
            })
    }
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
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_launch_registration(
        self,
        permit: Result<(), RegistrationInactiveV1>,
        bodies: impl IntoIterator<Item = EntityId>,
        profile_id: &str,
        gate: Arc<dyn ErasureGate>,
    ) -> Self {
        let ids = LaunchPluginIdsV1::fresh();
        self.composing_launch(permit, ids, bodies, profile_id, gate)
            .0
    }

    /// This Gateway with the launch composition registered under the Plugin ids
    /// `ids` when `permit` allows it, with the installed composition when every
    /// entry registered.
    fn composing_launch(
        mut self,
        permit: Result<(), RegistrationInactiveV1>,
        ids: LaunchPluginIdsV1,
        bodies: impl IntoIterator<Item = EntityId>,
        profile_id: &str,
        gate: Arc<dyn ErasureGate>,
    ) -> (Self, Option<InstalledLaunchV1>) {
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
                let composition = LaunchCompositionV1 {
                    ids,
                    configuration,
                    profile_id: Arc::from(profile_id),
                    gate,
                };
                let mut registry = gateway_empty_action_registry(
                    self.consent_authority.clone(),
                    Arc::clone(&composition.gate),
                );
                // The installed registry is never stepped, so its area Drivers
                // emit on an entity nothing uses.
                let unused = PluginRunInputsV1::unstepped().driver_entity;
                let registered = composition.register_into(&mut registry, unused);
                let installed = registry.composition();
                self.action_registry = Arc::new(registry);
                registered.map(|()| (composition, installed))
            });
        let (result, installed) = registered.map_or_else(
            |refusal| (Err(refusal), None),
            |installed| (Ok(()), Some(installed)),
        );
        self.registration = LaunchRegistrationV1::holding(result);
        (self, installed)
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
        let ids = LaunchPluginIdsV1::fresh();
        let (gateway, launched) = self.composing_serve(ids, registration, bodies, profile_id, gate);
        #[cfg(target_os = "linux")]
        {
            gateway.with_release_forks(launched)
        }
        // Non-Linux builds serve no Forks.
        #[cfg(not(target_os = "linux"))]
        {
            drop(launched);
            gateway
        }
    }

    /// [`Self::with_launch_composition`] under the Plugin ids `ids`, with the
    /// installed composition when every entry registered.
    pub(crate) fn composing_serve(
        self,
        ids: LaunchPluginIdsV1,
        registration: PositiveRegistrationV1,
        bodies: &[EntityId],
        profile_id: &str,
        gate: Arc<dyn ErasureGate>,
    ) -> (Self, Option<InstalledLaunchV1>) {
        let installed = self.decision_previews.installed.clone();
        let permit = registration_permit(registration, installed.as_deref(), profile_id);
        let catalogue = ReleaseActionCatalogueV1 {
            registers: permit.is_ok(),
        };
        let (mut gateway, launched) = self
            .with_simulated_actions(&catalogue, profile_id, bodies, Arc::clone(&gate))
            .composing_launch(permit, ids, bodies.iter().copied(), profile_id, gate);
        let row = installed.map(|installed| LiveRowV1 {
            installed,
            profile_id: Arc::from(profile_id),
        });
        gateway.registration.action_row =
            row.clone().filter(|_| !gateway.action_registry.is_empty());
        gateway.registration.simulated_row = row.filter(|_| gateway.world_composed());
        gateway.report_composition(&mut io::stderr().lock());
        (gateway, launched)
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
