#[test]
fn factory_type_name_is_on_the_reviewed_staged_list() {
    assert!(pos_runtime::is_reviewed_staged_factory(
        std::any::type_name::<pos_plugin_rule_agent::RuleAgentPlugin>()
    ));
}

#[test]
fn reviewed_admission_of_the_factory_needs_conformance_evidence() {
    let mut provider = pos_runtime::HostProjectionProviderV1::default();
    assert_eq!(
        provider.admit::<pos_plugin_rule_agent::RuleAgentPlugin>(std::sync::Arc::new(())),
        Err(pos_runtime::StagedReducerAdmissionErrorV1::ConformanceEvidenceMissing)
    );
}

#[test]
fn the_factory_takes_the_plugin_id_the_host_chose() {
    let inputs = pos_runtime::PluginRunInputsV1::unstepped();
    let product =
        <pos_plugin_rule_agent::RuleAgentPlugin as pos_runtime::InstalledPluginFactoryV1>::build(
            &(),
            &inputs,
        );
    assert_eq!(pos_core::Plugin::id(&product.plugin), inputs.plugin_id);
}
