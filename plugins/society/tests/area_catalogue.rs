#![cfg(all(feature = "installed-factory", target_os = "linux"))]

use pos_core::{EntityId, PluginId};
use pos_plugin_society::{SocietyArea, SocietyAreaPlugin, SOCIETY_AREA_DRIVER_ORDER_V1};
use pos_runtime::{
    CatalogueDriverV1, Driver, HostCatalogueEntryV1, InstalledPluginFactoryV1,
    InstalledPluginProductV1, NoActionApproverV1, ObservationView, OutputAdmissionErrorV1,
    PluginRegistry, PluginRunInputsV1, RuntimeError, StepOutput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Product = InstalledPluginProductV1<SocietyAreaPlugin, NoActionApproverV1>;

fn built(area: SocietyArea, inputs: &PluginRunInputsV1) -> Product {
    <SocietyAreaPlugin as InstalledPluginFactoryV1>::build(&area, inputs)
}

fn inputs(plugin_id: PluginId) -> PluginRunInputsV1 {
    PluginRunInputsV1 {
        plugin_id,
        driver_entity: EntityId::new(),
    }
}

/// The three areas, registered in order with the installed evidence.
fn installed(ids: [PluginId; 3]) -> TestResult<PluginRegistry> {
    pos_runtime::install_test_host_execution_profile_v1(
        "live-local-v1",
        pos_conformance::DeploymentScopeV1::Local,
        pos_conformance::draft_execution_profile_bytes_v1("deterministic-local-v1")?,
    );
    let entry = HostCatalogueEntryV1::<SocietyAreaPlugin>::society_areas();
    let mut registry = PluginRegistry::new().without_erasure_gate();
    for (area, plugin_id) in SocietyArea::all().into_iter().zip(ids) {
        registry.register_from_host_catalogue_entry(
            &entry,
            &area,
            &inputs(plugin_id),
            "live-local-v1",
        )?;
    }
    Ok(registry)
}

#[test]
fn the_catalogue_registers_the_areas_with_their_drivers_in_order() -> TestResult {
    let registry = installed([PluginId::new(), PluginId::new(), PluginId::new()])?;
    let composition = registry.composition();
    let names: Vec<&str> = composition
        .plugins
        .iter()
        .map(|plugin| plugin.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["society-area-a", "society-area-b", "society-area-c"]
    );
    assert!(composition
        .plugins
        .iter()
        .all(|plugin| plugin.pin.is_some()));
    assert_eq!(registry.driver_count(), 3);
    let targets: Vec<String> = registry
        .declared_intervention_targets()
        .into_iter()
        .map(|target| target.target_field)
        .collect();
    assert_eq!(targets, ["signal_a", "signal_b", "signal_c"]);
    assert_eq!(
        SOCIETY_AREA_DRIVER_ORDER_V1,
        [
            "society-area-a-driver",
            "society-area-b-driver",
            "society-area-c-driver"
        ]
    );
    Ok(())
}

#[test]
fn other_driver_entities_change_no_identity() -> TestResult {
    let ids = [PluginId::new(), PluginId::new(), PluginId::new()];
    let (first, second) = (installed(ids)?, installed(ids)?);
    assert_eq!(first.composition(), second.composition());
    // The closures hold CFG1 and EOP1.
    assert_eq!(
        first.plugin_ownership_rows(),
        second.plugin_ownership_rows()
    );
    assert_eq!(
        first.retained_closure_replay_identities(),
        second.retained_closure_replay_identities()
    );
    Ok(())
}

#[test]
fn a_room_can_describe_an_area_without_an_approver() -> TestResult {
    let entry = HostCatalogueEntryV1::<SocietyAreaPlugin>::society_areas();
    let mut registry = PluginRegistry::new().without_erasure_gate();
    registry.register_host_catalogue_fixture(
        &entry,
        &SocietyArea::B,
        &inputs(PluginId::new()),
        "deterministic-local-v1",
    )?;
    assert_eq!(
        entry.scenario_room_catalogue_v1(&SocietyArea::B)?,
        registry.scenario_room_catalogue_v1()
    );
    Ok(())
}

#[test]
fn an_area_has_the_empty_configuration_details() {
    assert_eq!(
        <SocietyAreaPlugin as InstalledPluginFactoryV1>::configuration_details(&SocietyArea::A),
        pos_runtime::EMPTY_CONFIGURATION_DETAILS_V1
    );
}

/// How a factory of this test differs from the reviewed one.
#[derive(Clone, Copy)]
enum Change {
    NoDriver,
    ForeignDriver,
    Approver,
    OtherId,
}

struct ForeignDriver;

impl Driver for ForeignDriver {
    fn name(&self) -> &'static str {
        "foreign"
    }

    fn step(
        &mut self,
        _timeline: pos_core::TimelineId,
        _observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        Ok(StepOutput::empty())
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

struct ChangedFactory;

impl InstalledPluginFactoryV1 for ChangedFactory {
    type Configuration = Change;
    type Plugin = SocietyAreaPlugin;
    type Approver = NoActionApproverV1;

    fn configuration_details(_change: &Change) -> Vec<u8> {
        pos_runtime::EMPTY_CONFIGURATION_DETAILS_V1.to_vec()
    }

    fn build(change: &Change, run: &PluginRunInputsV1) -> Product {
        let product = built(SocietyArea::A, run);
        match change {
            Change::NoDriver => Product {
                driver: None,
                ..product
            },
            Change::ForeignDriver => Product {
                driver: Some(CatalogueDriverV1::new(ForeignDriver)),
                ..product
            },
            Change::Approver => Product {
                approver: Some(NoActionApproverV1),
                ..product
            },
            Change::OtherId => built(SocietyArea::A, &inputs(PluginId::new())),
        }
    }
}

fn refusal(change: Change) -> Option<RuntimeError> {
    let mut registry = PluginRegistry::new().without_erasure_gate();
    let refused = registry.register_host_catalogue_fixture(
        &HostCatalogueEntryV1::<ChangedFactory>::society_areas(),
        &change,
        &inputs(PluginId::new()),
        "deterministic-local-v1",
    );
    assert!(registry.is_empty());
    refused.err()
}

#[test]
fn a_product_that_differs_from_the_reviewed_entry_is_refused() {
    assert!(matches!(
        refusal(Change::NoDriver),
        Some(RuntimeError::CapabilityMismatch { .. })
    ));
    assert!(matches!(
        refusal(Change::ForeignDriver),
        Some(RuntimeError::OutputAdmission(
            OutputAdmissionErrorV1::CallbackMismatch { kind: "driver" }
        ))
    ));
    assert!(matches!(
        refusal(Change::Approver),
        Some(RuntimeError::OutputAdmission(
            OutputAdmissionErrorV1::CallbackMismatch { kind: "approver" }
        ))
    ));
    assert!(matches!(
        refusal(Change::OtherId),
        Some(RuntimeError::OutputAdmission(
            OutputAdmissionErrorV1::PluginMismatch
        ))
    ));
}
