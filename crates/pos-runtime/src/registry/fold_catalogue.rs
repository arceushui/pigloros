//! Reviewed catalogue entries that are used only to fold.
//!
//! Such an entry cannot register a Plugin. Each call builds the entry's
//! factory once, keeps the Reducer and the Plugin version and drops the rest of
//! the product, so no State passes from one fold to the next.

use std::{any::type_name, collections::BTreeMap, marker::PhantomData};

use pos_core::Plugin;
use pos_state::ProjectionRegistry;

use super::catalogue::{InstalledPluginFactoryV1, PluginRunInputsV1};
use crate::{
    error::RuntimeError,
    output_admission::{OutputAdmissionErrorV1, OutputPolicySourceV1},
    subject_export::replay_records::ExportReplayReducersV1,
};

/// One reviewed entry of the closed host catalogue that is used only to fold.
///
/// A caller cannot author its own entry, because the fields are private.
///
/// ```compile_fail
/// struct Foreign;
/// let _entry = pos_runtime::HostFoldEntryV1::<Foreign> {
///     spec: unimplemented!(),
///     factory: std::marker::PhantomData,
/// };
/// ```
pub struct HostFoldEntryV1<F> {
    spec: OutputPolicySourceV1,
    factory: PhantomData<fn() -> F>,
}

impl<F: InstalledPluginFactoryV1> HostFoldEntryV1<F> {
    /// Select the reviewed World fold entry for the World factory.
    ///
    /// This compiles for any factory type `F`. Only the World Plugin's own
    /// factory gives a Reducer: any other is refused when it is built.
    #[must_use]
    pub const fn world() -> Self {
        Self {
            spec: OutputPolicySourceV1::World,
            factory: PhantomData,
        }
    }

    /// Build a fresh set of Reducers, with no State, and the version of each
    /// Plugin, for one fold.
    ///
    /// # Errors
    /// Rejects a factory that is not the Plugin's own type, before building
    /// it, then a foreign Plugin and a product without a Reducer.
    pub fn replay_reducers_v1(
        &self,
        frozen_configuration: &F::Configuration,
    ) -> Result<ExportReplayReducersV1, RuntimeError> {
        (type_name::<F>() == type_name::<F::Plugin>())
            .then(|| F::build(frozen_configuration, &PluginRunInputsV1::unstepped()))
            .ok_or(OutputAdmissionErrorV1::CallbackMismatch { kind: "reducer" })
            .and_then(|product| {
                self.spec
                    .accepts_plugin(&product.plugin)
                    .then_some(())
                    .ok_or(OutputAdmissionErrorV1::PluginMismatch)
                    .and_then(|()| {
                        product
                            .reducer
                            .ok_or(OutputAdmissionErrorV1::CallbackMismatch { kind: "reducer" })
                    })
                    .map(|reducer| {
                        let name = product.plugin.name();
                        let mut projections = ProjectionRegistry::new();
                        projections.register(name, reducer);
                        ExportReplayReducersV1 {
                            projections,
                            plugin_versions: BTreeMap::from([(
                                name.to_owned(),
                                product.plugin.version().to_owned(),
                            )]),
                        }
                    })
            })
            .map_err(RuntimeError::from)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    use pos_core::{
        Capability, ErasureContainmentGateV1, Event, PluginId, Reducer, State, TimelineId,
    };

    use super::*;
    use crate::registry::{InstalledPluginProductV1, NoActionApproverV1};

    struct FoldPlugin;

    impl Plugin for FoldPlugin {
        fn id(&self) -> PluginId {
            PluginId::new()
        }

        fn name(&self) -> &'static str {
            "fold-fixture"
        }

        fn capability(&self) -> Capability {
            Capability {
                owned_event_types: vec![],
                owned_entity_kinds: vec![],
                has_driver: false,
                has_reducer: true,
            }
        }
    }

    struct FoldReducer;

    impl Reducer for FoldReducer {
        fn initial(&self) -> State {
            State::new()
        }

        fn apply(&self, _state: &mut State, _event: &Event) {}
    }

    fn product(reducer: bool) -> InstalledPluginProductV1<FoldPlugin, NoActionApproverV1> {
        InstalledPluginProductV1 {
            plugin: FoldPlugin,
            reducer: reducer.then(|| Box::new(FoldReducer) as Box<dyn Reducer>),
            driver: None,
            approver: None,
        }
    }

    /// The Plugin's own factory; the configuration says whether it builds a
    /// Reducer.
    impl InstalledPluginFactoryV1 for FoldPlugin {
        type Configuration = bool;
        type Plugin = Self;
        type Approver = NoActionApproverV1;

        fn configuration_details(configuration: &bool) -> Vec<u8> {
            vec![u8::from(*configuration)]
        }

        fn build(
            configuration: &bool,
            _inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<Self, NoActionApproverV1> {
            product(*configuration)
        }
    }

    /// A factory of the same Plugin that is not the Plugin's own type; its
    /// configuration records that it was built.
    struct OtherFactory;

    impl InstalledPluginFactoryV1 for OtherFactory {
        type Configuration = AtomicBool;
        type Plugin = FoldPlugin;
        type Approver = NoActionApproverV1;

        fn configuration_details(_configuration: &AtomicBool) -> Vec<u8> {
            vec![]
        }

        fn build(
            configuration: &AtomicBool,
            _inputs: &PluginRunInputsV1,
        ) -> InstalledPluginProductV1<FoldPlugin, NoActionApproverV1> {
            configuration.store(true, Ordering::SeqCst);
            product(true)
        }
    }

    /// An entry that accepts the fixture Plugin.
    const fn fixture_entry<F>() -> HostFoldEntryV1<F> {
        HostFoldEntryV1 {
            spec: OutputPolicySourceV1::Generated,
            factory: PhantomData,
        }
    }

    fn shown(result: Result<ExportReplayReducersV1, RuntimeError>) -> String {
        format!("{:?}", result.map(|reducers| reducers.plugin_versions))
    }

    fn expected(error: OutputAdmissionErrorV1) -> String {
        format!(
            "{:?}",
            Err::<BTreeMap<String, String>, _>(RuntimeError::from(error))
        )
    }

    #[test]
    fn the_own_factory_gives_its_reducer_and_version() -> Result<(), Box<dyn std::error::Error>> {
        let mut built = fixture_entry::<FoldPlugin>().replay_reducers_v1(&true)?;
        let version = "0.1.0".to_owned();
        assert_eq!(
            built.plugin_versions,
            BTreeMap::from([("fold-fixture".to_owned(), version)])
        );
        built
            .projections
            .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()));
        let snapshot = built.projections.state_snapshot(TimelineId::new())?;
        assert_eq!(snapshot.keys().collect::<Vec<_>>(), ["fold-fixture"]);
        Ok(())
    }

    #[test]
    fn a_product_without_a_reducer_is_refused() {
        assert_eq!(
            shown(fixture_entry::<FoldPlugin>().replay_reducers_v1(&false)),
            expected(OutputAdmissionErrorV1::CallbackMismatch { kind: "reducer" })
        );
    }

    #[test]
    fn another_factory_of_the_plugin_is_refused_without_a_build() {
        let built = AtomicBool::new(false);
        assert_eq!(
            shown(fixture_entry::<OtherFactory>().replay_reducers_v1(&built)),
            expected(OutputAdmissionErrorV1::CallbackMismatch { kind: "reducer" })
        );
        assert!(!built.load(Ordering::SeqCst));
    }

    #[test]
    fn the_world_entry_refuses_a_foreign_plugin() {
        let entry = HostFoldEntryV1::<FoldPlugin>::world();
        assert_eq!(
            shown(entry.replay_reducers_v1(&true)),
            expected(OutputAdmissionErrorV1::PluginMismatch)
        );
    }
}
