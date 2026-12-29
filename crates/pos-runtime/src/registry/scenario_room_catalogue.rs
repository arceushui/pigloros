use std::collections::BTreeSet;

use pos_core::{Kind, Plugin};

use super::catalogue::{
    first_broken_link, HostCatalogueEntryV1, InstalledPluginFactoryV1, PluginRunInputsV1,
};
use super::{PluginEntry, PluginRegistry};
use crate::composition::PluginAvailabilityV1;
use crate::error::RuntimeError;
#[cfg(target_os = "linux")]
use crate::scenario_room::PluginDriverViewV1;
use crate::scenario_room::{
    capability_set_hash_v1, plugin_composition_hash, RoomPluginEvidenceV1, RoomPluginRefV1,
    RoomPluginTrustV1, ScenarioRoomCatalogueV1, ScenarioRoomDescriptorV1, ScenarioRoomErrorV1,
    MAX_ROOM_PLUGIN_MAY_WRITE_V1,
};

impl PluginRegistry {
    /// Return Plugin registrations available for use in a Scenario Room.
    ///
    /// Includes unpinned registrations and pinned registrations whose
    /// availability is `Available`. Entries added by `register_driver` and
    /// disabled, unavailable, revoked, trapped, or exhausted registrations
    /// are omitted. Each entry includes its name, version, and hash of owned
    /// event types.
    #[must_use]
    pub fn scenario_room_catalogue_v1(&self) -> ScenarioRoomCatalogueV1 {
        ScenarioRoomCatalogueV1::from_registered(
            self.plugins
                .values()
                .filter(|entry| {
                    entry.from_plugin
                        && entry.registration.as_ref().is_none_or(|registration| {
                            registration.availability() == PluginAvailabilityV1::Available
                        })
                })
                .map(catalogued),
        )
    }

    /// The composition hash of a Scenario Room that names every Plugin this
    /// registry offers.
    ///
    /// # Errors
    /// `PluginNotBundled` when two of them share a name and version.
    pub fn room_composition_hash_v1(&self) -> Result<pos_core::Hash, ScenarioRoomErrorV1> {
        let catalogue = self.scenario_room_catalogue_v1();
        let mut plugins: Vec<RoomPluginRefV1> = catalogue
            .plugins()
            .map(|(plugin_id, version, _)| RoomPluginRefV1 {
                plugin_id: plugin_id.to_owned(),
                version: version.to_owned(),
            })
            .collect();
        plugins.sort_by(|left, right| {
            (&left.plugin_id, &left.version).cmp(&(&right.plugin_id, &right.version))
        });
        plugin_composition_hash(&plugins, &catalogue)
    }

    /// Describe the Plugins `room` names against the installed registry.
    ///
    /// Each Plugin gets its capability-set hash and `may_write` only while the
    /// installed Plugins, whatever their availability, still give the room
    /// revision's composition hash.
    #[must_use]
    pub fn scenario_room_plugin_evidence_v1(
        &self,
        room: &ScenarioRoomDescriptorV1,
    ) -> Vec<RoomPluginEvidenceV1> {
        let installed = ScenarioRoomCatalogueV1::from_registered(
            self.plugins
                .values()
                .filter(|entry| entry.from_plugin)
                .map(catalogued),
        );
        let plugins = &room.input().plugins;
        let composed =
            plugin_composition_hash(plugins, &installed) == Ok(room.plugin_composition_hash());
        plugins
            .iter()
            .map(|reference| {
                let entry = self.installed_plugin(reference);
                RoomPluginEvidenceV1 {
                    plugin_id: reference.plugin_id.clone(),
                    version: reference.version.clone(),
                    capability_set_hash: installed.resolve(reference).ok().filter(|_| composed),
                    may_write: entry.filter(|_| composed).and_then(may_write),
                    trust_state: entry.and_then(trust_state),
                }
            })
            .collect()
    }

    /// The one installed Plugin `reference` names.
    fn installed_plugin(&self, reference: &RoomPluginRefV1) -> Option<&PluginEntry> {
        let wanted = (reference.plugin_id.as_str(), reference.version.as_str());
        let mut matches = self.plugins.values().filter(|entry| {
            entry.from_plugin && (entry.name.as_str(), entry.version.as_str()) == wanted
        });
        matches.next().filter(|_| matches.next().is_none())
    }

    /// The Drivers of the Plugins that own an Event type, in registration
    /// order.
    #[cfg(target_os = "linux")]
    pub(crate) fn plugin_drivers_v1(&self) -> impl Iterator<Item = PluginDriverViewV1<'_>> {
        self.plugins
            .values()
            .filter(|entry| entry.driver.is_some() && !entry.owned_event_types.is_empty())
            .map(|entry| PluginDriverViewV1 {
                plugin_id: &entry.name,
                writes: &entry.owned_event_types,
                reads: &entry.event_observation.event_subscriptions,
                targets: &entry.event_observation.intervention_targets,
            })
    }
}

/// The catalogue row of one installed Plugin.
fn catalogued(entry: &PluginEntry) -> (&str, &str, pos_core::Hash) {
    (
        entry.name.as_str(),
        entry.version.as_str(),
        capability_set_hash_v1(entry.owned_event_types.iter()),
    )
}

/// The owned Event types of `entry`, unless there are too many to list.
fn may_write(entry: &PluginEntry) -> Option<Vec<String>> {
    let names: BTreeSet<&str> = entry.owned_event_types.iter().map(Kind::as_str).collect();
    let listed = (names.len() <= MAX_ROOM_PLUGIN_MAY_WRITE_V1).then_some(names);
    listed.map(|names| names.into_iter().map(str::to_owned).collect())
}

/// The trust state of an installed Plugin.
fn trust_state(entry: &PluginEntry) -> Option<RoomPluginTrustV1> {
    let availability = entry
        .registration
        .as_ref()
        .map_or(PluginAvailabilityV1::Available, |registration| {
            registration.availability()
        });
    match availability {
        PluginAvailabilityV1::Available => Some(RoomPluginTrustV1::Admitted),
        PluginAvailabilityV1::Revoked => Some(RoomPluginTrustV1::Revoked),
        PluginAvailabilityV1::Disabled
        | PluginAvailabilityV1::Unavailable
        | PluginAvailabilityV1::Trapped
        | PluginAvailabilityV1::ResourceExhausted => None,
    }
}

impl<F: InstalledPluginFactoryV1> HostCatalogueEntryV1<F> {
    /// Build a Scenario Room catalogue from the reviewed factory's Plugin
    /// product. This checks the Plugin link and the approver link, including
    /// that an approver is present when the entry names one, before reading its
    /// name, version, and capability-set hash. It does not register, admit, or
    /// run the product.
    ///
    /// The factory builds its product before the link checks.
    ///
    /// # Errors
    /// Returns a link error when the built Plugin or approver does not match
    /// the reviewed entry.
    pub fn scenario_room_catalogue_v1(
        &self,
        frozen_configuration: &F::Configuration,
    ) -> Result<ScenarioRoomCatalogueV1, RuntimeError> {
        let product = F::build(frozen_configuration, &PluginRunInputsV1::unstepped());
        first_broken_link([
            (
                self.spec.accepts_plugin(&product.plugin),
                crate::OutputAdmissionErrorV1::PluginMismatch,
            ),
            (
                self.spec
                    .accepts_product_approver(product.approver.as_ref()),
                crate::OutputAdmissionErrorV1::CallbackMismatch { kind: "approver" },
            ),
        ])
        .map(|()| {
            let capability = product.plugin.capability();
            ScenarioRoomCatalogueV1::from_registered(std::iter::once((
                product.plugin.name(),
                product.plugin.version(),
                capability_set_hash_v1(capability.owned_event_types.iter()),
            )))
        })
        .map_err(RuntimeError::from)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{Capability, Kind, PluginId};

    use super::*;
    use crate::scenario_room::RoomPluginRefV1;
    use crate::{InstalledPluginProductV1, NoActionApproverV1};

    struct DescribedPlugin(PluginId);

    impl Plugin for DescribedPlugin {
        fn id(&self) -> PluginId {
            self.0
        }

        fn name(&self) -> &'static str {
            "described-actions"
        }

        fn capability(&self) -> Capability {
            Capability {
                owned_event_types: vec![Kind::new("described.action.v1")],
                ..Capability::default()
            }
        }
    }

    struct DescribedFactory;

    impl InstalledPluginFactoryV1 for DescribedFactory {
        type Configuration = ();
        type Plugin = DescribedPlugin;
        type Approver = NoActionApproverV1;

        fn configuration_details(_configuration: &()) -> Vec<u8> {
            Vec::new()
        }

        fn build(
            _configuration: &(),
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<DescribedPlugin, NoActionApproverV1> {
            InstalledPluginProductV1 {
                plugin: DescribedPlugin(inputs.plugin_id),
                reducer: None,
                driver: None,
                approver: None,
            }
        }
    }

    struct ApprovedFactory;

    impl InstalledPluginFactoryV1 for ApprovedFactory {
        type Configuration = ();
        type Plugin = DescribedPlugin;
        type Approver = NoActionApproverV1;

        fn configuration_details(_configuration: &()) -> Vec<u8> {
            Vec::new()
        }

        fn build(
            _configuration: &(),
            inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<DescribedPlugin, NoActionApproverV1> {
            InstalledPluginProductV1 {
                plugin: DescribedPlugin(inputs.plugin_id),
                reducer: None,
                driver: None,
                approver: Some(NoActionApproverV1),
            }
        }
    }

    #[test]
    fn a_generated_entry_accepts_a_product_with_an_approver() {
        let entry = HostCatalogueEntryV1::<ApprovedFactory> {
            spec: crate::output_admission::OutputPolicySourceV1::Generated,
            factory: std::marker::PhantomData,
        };
        assert!(entry.scenario_room_catalogue_v1(&()).is_ok());
    }

    #[test]
    fn a_registry_composition_hash_is_that_of_a_room_naming_all_it_offers(
    ) -> Result<(), RuntimeError> {
        let mut registry = PluginRegistry::new();
        let empty = registry.room_composition_hash_v1();
        registry.register_generated(&DescribedPlugin(PluginId::new()), None, None)?;
        let named = [RoomPluginRefV1 {
            plugin_id: "described-actions".to_owned(),
            version: "0.1.0".to_owned(),
        }];
        let catalogue = registry.scenario_room_catalogue_v1();
        let composed = registry.room_composition_hash_v1();
        assert!(composed.is_ok());
        assert_eq!(composed, plugin_composition_hash(&named, &catalogue));
        assert_ne!(composed, empty);
        Ok(())
    }

    /// An entry whose reviewed source accepts its product describes that
    /// one Plugin, and only it.
    #[test]
    fn an_accepted_entry_describes_its_one_plugin() -> Result<(), RuntimeError> {
        let entry = HostCatalogueEntryV1::<DescribedFactory> {
            spec: crate::output_admission::OutputPolicySourceV1::Generated,
            factory: std::marker::PhantomData,
        };
        let catalogue = entry.scenario_room_catalogue_v1(&())?;
        let reference = |plugin_id: &str| RoomPluginRefV1 {
            plugin_id: plugin_id.to_owned(),
            version: "0.1.0".to_owned(),
        };
        let expected_digest = capability_set_hash_v1([Kind::new("described.action.v1")].iter());
        assert_eq!(
            catalogue.resolve(&reference("described-actions")),
            Ok(expected_digest)
        );
        assert_eq!(
            catalogue.plugins().collect::<Vec<_>>(),
            vec![("described-actions", "0.1.0", expected_digest)]
        );
        assert!(catalogue.resolve(&reference("other")).is_err());
        Ok(())
    }
}
