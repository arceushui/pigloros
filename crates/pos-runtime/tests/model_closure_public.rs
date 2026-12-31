//! Public-interface tests for the models a Plugin composition reports and the
//! execution profiles that admit them.

use pos_conformance::{draft_execution_profile_bytes_v1, ExecutionProfileV1};
use pos_core::{
    event::Kind,
    ids::{PluginId, TimelineId},
    plugin::{Capability, Plugin},
    Hash,
};
use pos_runtime::{
    Driver, ModelClosureV1, ObservationView, PluginComposition, PluginRegistry, RegisteredModel,
    RuntimeError, StepOutput,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAC1: Hash = Hash::from_bytes([0x11; 32]);
const MEE1: Hash = Hash::from_bytes([0x22; 32]);
const HMC1: Hash = Hash::from_bytes([0x33; 32]);
const LOCAL: ModelClosureV1 = ModelClosureV1::Local {
    mac1: MAC1,
    mee1: MEE1,
};
const HOSTED: ModelClosureV1 = ModelClosureV1::Hosted { hmc1: HMC1 };

struct ProviderPlugin(PluginId);

impl Plugin for ProviderPlugin {
    fn id(&self) -> PluginId {
        self.0
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn name(&self) -> &'static str {
        "provider"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(format!("provider.{}", self.0))],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

/// A Driver that answers its model closure and counts how often it is asked.
struct ProviderDriver {
    closure: Option<ModelClosureV1>,
    asked: Arc<AtomicUsize>,
}

impl Driver for ProviderDriver {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn name(&self) -> &'static str {
        "provider"
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn model_closure(&self) -> Option<ModelClosureV1> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.closure
    }
}

/// A Driver that is not a model provider.
struct PlainDriver;

impl Driver for PlainDriver {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn name(&self) -> &'static str {
        "plain"
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step(&mut self, _: TimelineId, _: ObservationView<'_>) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn register(registry: &mut PluginRegistry, driver: Box<dyn Driver>) -> TestResult<PluginId> {
    let id = PluginId::new();
    registry.register_generated(&ProviderPlugin(id), None, Some(driver))?;
    Ok(id)
}

fn provider(closure: Option<ModelClosureV1>) -> Box<dyn Driver> {
    Box::new(ProviderDriver {
        closure,
        asked: Arc::default(),
    })
}

fn composed(closures: &[ModelClosureV1]) -> TestResult<PluginComposition> {
    let mut registry = PluginRegistry::new();
    for closure in closures {
        register(&mut registry, provider(Some(*closure)))?;
    }
    Ok(registry.composition())
}

fn profile(edit: impl FnOnce(&mut ExecutionProfileV1)) -> TestResult<ExecutionProfileV1> {
    let bytes = draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    let mut profile = ExecutionProfileV1::from_canonical_cbor(&bytes)?;
    edit(&mut profile);
    Ok(profile)
}

#[test]
fn a_model_closure_names_its_configuration_and_environment() {
    assert_eq!(LOCAL.configuration_digest(), MAC1);
    assert_eq!(LOCAL.environment_digest(), Some(MEE1));
    assert_eq!(HOSTED.configuration_digest(), HMC1);
    assert_eq!(HOSTED.environment_digest(), None);
}

#[test]
fn a_composition_lists_each_providers_model_in_plugin_order() -> TestResult {
    let mut registry = PluginRegistry::new();
    let hosted = register(&mut registry, provider(Some(HOSTED)))?;
    register(&mut registry, provider(None))?;
    register(&mut registry, Box::new(PlainDriver))?;
    let local = register(&mut registry, provider(Some(LOCAL)))?;
    assert_eq!(
        registry.composition().models,
        [
            RegisteredModel {
                plugin_id: hosted,
                closure: HOSTED,
            },
            RegisteredModel {
                plugin_id: local,
                closure: LOCAL,
            },
        ]
    );
    Ok(())
}

#[test]
fn a_model_closure_is_read_once_at_registration() -> TestResult {
    let asked = Arc::new(AtomicUsize::new(0));
    let mut registry = PluginRegistry::new();
    let driver = ProviderDriver {
        closure: Some(LOCAL),
        asked: Arc::clone(&asked),
    };
    register(&mut registry, Box::new(driver))?;
    assert_eq!(registry.composition(), registry.composition());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn a_deterministic_profile_must_admit_every_model_of_a_composition() -> TestResult {
    let rule = format!("model-execution-environment-v1:{}", "22".repeat(32));
    let named = profile(|profile| profile.architecture_rules.push(rule))?;
    let unnamed = profile(|_| {})?;
    let replay = profile(|profile| "replay-v1".clone_into(&mut profile.profile_id))?;

    assert!(composed(&[])?.models_admitted_by(&unnamed));
    assert!(composed(&[LOCAL])?.models_admitted_by(&named));
    assert!(!composed(&[LOCAL])?.models_admitted_by(&unnamed));
    assert!(!composed(&[HOSTED])?.models_admitted_by(&named));
    assert!(!composed(&[LOCAL, HOSTED])?.models_admitted_by(&named));
    assert!(composed(&[LOCAL, HOSTED])?.models_admitted_by(&replay));
    Ok(())
}
