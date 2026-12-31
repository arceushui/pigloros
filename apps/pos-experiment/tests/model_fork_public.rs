//! Public-interface tests for the model check of an ordinary Fork.

use pos_core::{
    event::Kind,
    ids::{PluginId, TimelineId},
    plugin::{Capability, Plugin},
    Hash,
};
use pos_experiment::{Experiment, ExperimentConfig, ExperimentError, StopCondition};
use pos_runtime::{
    Driver, ModelClosureV1, ObservationView, PluginRegistry, RuntimeError, StepOutput,
};
use pos_store::StoreConfig;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
struct ProviderPlugin(PluginId);

impl Plugin for ProviderPlugin {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn id(&self) -> PluginId {
        self.0
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn name(&self) -> &'static str {
        "provider"
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new("provider.output")],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

struct ProviderDriver(Option<ModelClosureV1>);

impl Driver for ProviderDriver {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn name(&self) -> &'static str {
        "provider"
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<ModelClosureV1> {
        self.0
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
const fn local(mac1: u8, mee1: u8) -> ModelClosureV1 {
    ModelClosureV1::Local {
        mac1: Hash::from_bytes([mac1; 32]),
        mee1: Hash::from_bytes([mee1; 32]),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
const fn hosted(hmc1: u8) -> ModelClosureV1 {
    ModelClosureV1::Hosted {
        hmc1: Hash::from_bytes([hmc1; 32]),
    }
}

/// Fork a session whose provider runs `parent` into a registry whose provider
/// runs `child`.
#[cfg_attr(coverage_nightly, coverage(off))]
fn fork(
    parent: Option<ModelClosureV1>,
    child: Option<ModelClosureV1>,
) -> TestResult<Result<(), ExperimentError>> {
    let plugin = ProviderPlugin(PluginId::new());
    let mut experiment = Experiment::new(ExperimentConfig {
        name: "model-fork".to_owned(),
        stop: StopCondition::MaxTicks(1),
        store_config: StoreConfig::Memory,
    })
    .with_fork_registry_factory(move |_| {
        let mut registry = PluginRegistry::new();
        let driver: Box<dyn Driver> = Box::new(ProviderDriver(child));
        registry.register_generated(&plugin, None, Some(driver))?;
        Ok(registry)
    });
    experiment.register_generated(&plugin, None, Some(Box::new(ProviderDriver(parent))))?;
    let mut session = experiment.start()?;
    Ok(session.fork("child").map(drop))
}

#[test]
fn a_fork_under_the_parents_model_is_admitted() -> TestResult {
    fork(Some(local(1, 2)), Some(local(1, 2)))??;
    fork(Some(hosted(3)), Some(hosted(3)))??;
    // A live Fork only reports where the model runs.
    fork(Some(local(1, 2)), Some(local(1, 9)))??;
    Ok(())
}

#[test]
fn a_fork_under_another_model_is_incompatible() -> TestResult {
    let changes = [
        (Some(local(1, 2)), Some(local(9, 2))),
        (Some(hosted(3)), Some(hosted(9))),
        (Some(local(3, 2)), Some(hosted(3))),
        (Some(local(1, 2)), None),
        (None, Some(local(1, 2))),
    ];
    for (parent, child) in changes {
        assert!(matches!(
            fork(parent, child)?,
            Err(ExperimentError::IncompatibleForkRegistry)
        ));
    }
    Ok(())
}
