#[test]
fn factory_type_name_is_on_the_reviewed_staged_list() {
    assert!(pos_runtime::is_reviewed_staged_factory(
        std::any::type_name::<pos_plugin_synthetic_obs::SyntheticObsPlugin>()
    ));
}

#[test]
fn reviewed_admission_of_the_factory_needs_conformance_evidence() {
    let mut provider = pos_runtime::HostProjectionProviderV1::default();
    assert_eq!(
        provider.admit::<pos_plugin_synthetic_obs::SyntheticObsPlugin>(std::sync::Arc::new(())),
        Err(pos_runtime::StagedReducerAdmissionErrorV1::ConformanceEvidenceMissing)
    );
}
