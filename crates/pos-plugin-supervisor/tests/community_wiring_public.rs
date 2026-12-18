use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use pos_core::{PluginId, TimelineId};
use pos_crypto::plugin_execution::PluginCapabilityDescriptorV1;
use pos_crypto::plugin_manifest::component_digest_v1;
use pos_plugin_release::ContentValidationV1;
use pos_plugin_supervisor::test_support::{
    self, err, negotiated_under, ok, AuthorizationFields, NOT_ACTIVE, SMALL_BUDGET, TICK,
    TPS1_DIGEST, UNAVAILABLE,
};
use pos_plugin_supervisor::{
    CommunityDriverConfigV1, CommunityDriverSettingsV1, CommunityDriverV1, CommunityPluginHandleV1,
    CommunityPluginSupervisorV1, CommunityStateV1, InvocationBindingV1, InvocationContextSourceV1,
    InvocationContextV1, ReceiptDispositionV1, WorkerProgramV1,
};
use pos_runtime::community_plugin_host::{
    CommunityPassV1, CommunityPluginExecutionProfileV1, CommunityPluginHostAbiV1,
    CommunityPluginHostErrorV1, GatedCommunityReleaseV1, HostInputs, NegotiatedCommunityPluginV1,
};
use pos_runtime::{Driver, ObservationView, PluginCompositionErrorV1, RuntimeError, StepOutput};

type Error = CommunityPluginHostErrorV1;

const PROBE: &str = env!("CARGO_BIN_EXE_pos-plugin-worker-probe");
const MISSING: &str = "/nonexistent/pos-plugin-worker";
const PLUGIN: &str = "plugin-a";
const DRAFT: &[u8] = b"draft:community.alpha";
const INVOCATION_ID: [u8; 16] = [0x11; 16];

#[derive(Default)]
struct Log {
    calls: usize,
    bindings: Vec<InvocationBindingV1>,
    refusals: VecDeque<Error>,
}

type SharedLog = Arc<Mutex<Log>>;

fn locked(log: &SharedLog) -> MutexGuard<'_, Log> {
    log.lock().unwrap_or_else(PoisonError::into_inner)
}

fn record(log: &SharedLog, binding: InvocationBindingV1) -> Option<Error> {
    let mut log = locked(log);
    log.calls += 1;
    log.bindings.push(binding);
    log.refusals.pop_front()
}

struct Source(SharedLog);

impl InvocationContextSourceV1 for Source {
    fn context(
        &mut self,
        _: TimelineId,
        _: &ObservationView<'_>,
        binding: InvocationBindingV1,
    ) -> Result<InvocationContextV1, Error> {
        let refusal = record(&self.0, binding);
        refusal.map_or_else(
            || {
                Ok(InvocationContextV1 {
                    invocation: test_support::bound(
                        test_support::invocation(b"observation"),
                        binding,
                    ),
                    host_inputs: HostInputs { simulation_time: 1 },
                })
            },
            Err,
        )
    }
}

fn driver_settings(program: &str) -> (CommunityDriverSettingsV1, SharedLog) {
    let log = SharedLog::default();
    let watchdog = Duration::from_mins(1);
    let supervisor = WorkerProgramV1::new(PathBuf::from(program))
        .and_then(|program| CommunityPluginSupervisorV1::new(program, watchdog));
    let settings = CommunityDriverSettingsV1 {
        plugin_id: PluginId::new(),
        name: "wiring",
        tick_interval: Duration::from_millis(100),
        subscriptions: Vec::new(),
        supervisor: supervisor
            .unwrap_or_else(|| std::panic::resume_unwind(Box::new("invalid supervisor"))),
        source: Box::new(Source(Arc::clone(&log))),
        initial_state: CommunityStateV1 {
            schema: [9; 32],
            bytes: b"initial".to_vec(),
        },
    };
    (settings, log)
}

struct Rig {
    driver: CommunityDriverV1,
    handle: CommunityPluginHandleV1,
    log: SharedLog,
    record: NegotiatedCommunityPluginV1,
    component: Vec<u8>,
}

impl Rig {
    fn under(program: &str, component: &[u8], profile: &CommunityPluginExecutionProfileV1) -> Self {
        let (settings, log) = driver_settings(program);
        let config = test_support::config_under(PLUGIN, component, profile, settings);
        let (driver, handle) = CommunityDriverV1::new(config);
        Self {
            driver,
            handle,
            log,
            record: negotiated_under(PLUGIN, SMALL_BUDGET, Vec::new(), profile),
            component: component.to_vec(),
        }
    }

    fn new(program: &str, component: &[u8]) -> Self {
        Self::under(program, component, &test_support::fixture_profile())
    }

    fn authorization(&self) -> AuthorizationFields {
        AuthorizationFields::for_release(&self.record, &self.component)
    }

    fn offer_with(&self, fields: &AuthorizationFields, pass: &CommunityPassV1) {
        let authorization = fields.issue(pass);
        let () = ok(self.handle.offer_authorization(authorization));
    }

    fn offer(&self) {
        self.offer_with(&self.authorization(), &test_support::open_pass());
    }

    fn step(&mut self) -> Result<StepOutput, RuntimeError> {
        let observation = ObservationView::empty();
        self.driver.step(TimelineId::new(), observation)
    }

    fn refused(&mut self) -> Error {
        match err(self.step()) {
            RuntimeError::CommunityPlugin(error) => error,
            other => std::panic::resume_unwind(Box::new(format!("{other:?}"))),
        }
    }

    fn calls(&self) -> usize {
        locked(&self.log).calls
    }

    fn refuse_next(&self, error: Error) {
        locked(&self.log).refusals.push_back(error);
    }
}

#[test]
fn an_empty_slot_is_refused_before_the_source_runs() {
    let mut rig = Rig::new(MISSING, DRAFT);
    assert_eq!(rig.refused(), UNAVAILABLE);
    assert_eq!(rig.calls(), 0);
    assert_eq!(rig.handle.pass_failure(), Some(UNAVAILABLE));
    assert_eq!(rig.handle.pass_invocation_id(), None);
    assert!(rig.handle.receipts().is_empty());
}

#[test]
fn a_second_step_in_the_same_pass_finds_the_slot_empty() {
    let mut rig = Rig::new(PROBE, DRAFT);
    rig.offer();
    let _staged = ok(rig.step());
    assert_eq!(rig.calls(), 1);
    assert_eq!(rig.refused(), UNAVAILABLE);
    assert_eq!(rig.calls(), 1);
    assert_eq!(rig.handle.receipts().len(), 1);
}

#[test]
fn a_step_that_fails_before_the_launch_keeps_the_authorization_until_the_pass_closes() {
    let mut rig = Rig::new(PROBE, DRAFT);
    rig.offer();
    rig.refuse_next(Error::InvalidManifest);
    assert_eq!(rig.refused(), Error::InvalidManifest);
    assert!(rig.handle.receipts().is_empty());
    let _staged = ok(rig.step());
    assert_eq!(rig.calls(), 2);
    rig.offer();
    rig.handle.close_pass();
    assert_eq!(rig.refused(), UNAVAILABLE);
    assert_eq!(rig.calls(), 2);
}

#[test]
fn an_authorization_of_a_closed_pass_is_refused_with_no_worker() {
    let mut rig = Rig::new(MISSING, DRAFT);
    let pass = test_support::open_pass();
    rig.offer_with(&rig.authorization(), &pass);
    pass.close_for_test();
    assert_eq!(rig.refused(), UNAVAILABLE);
    assert_eq!(rig.calls(), 1);
    let receipts = rig.handle.receipts();
    assert_eq!(receipts[0].failure, Some(UNAVAILABLE));
}

#[test]
fn a_context_error_outranks_a_foreign_authorization() {
    let mut rig = Rig::new(MISSING, DRAFT);
    let mut foreign = rig.authorization();
    foreign.plugin_id.push('x');
    rig.offer_with(&foreign, &test_support::open_pass());
    rig.refuse_next(Error::InvalidManifest);
    assert_eq!(rig.refused(), Error::InvalidManifest);
    assert_eq!(rig.refused(), NOT_ACTIVE);
    assert_eq!(rig.calls(), 2);
}

#[test]
fn the_source_receives_the_bindings_and_a_copy_of_them_launches() {
    let mut rig = Rig::new(PROBE, DRAFT);
    rig.offer();
    let _staged = ok(rig.step());
    let expected = InvocationBindingV1 {
        tick: TICK,
        tps1_digest: TPS1_DIGEST,
        execution_profile_digest: rig.record.execution_profile_digest(),
    };
    assert!(expected.execution_profile_digest.is_some());
    assert_eq!(locked(&rig.log).bindings, [expected]);
}

#[test]
fn a_record_without_a_profile_digest_is_an_invalid_invocation() {
    let profile = test_support::profile_without_digest();
    let mut rig = Rig::under(MISSING, DRAFT, &profile);
    rig.offer();
    assert_eq!(rig.refused(), Error::InvalidInvocation);
    let seen = locked(&rig.log).bindings[0];
    assert_eq!(seen.execution_profile_digest, None);
    assert_eq!(seen.tick, TICK);
    assert_eq!(seen.tps1_digest, TPS1_DIGEST);
}

#[test]
fn other_bytes_than_the_authorization_names_are_not_active() {
    let mut rig = Rig::new(PROBE, DRAFT);
    let mut wrong = rig.authorization();
    wrong.component_digest = component_digest_v1(b"draft:community.beta");
    rig.offer_with(&wrong, &test_support::open_pass());
    assert_eq!(rig.refused(), NOT_ACTIVE);
    assert_eq!(rig.handle.pass_invocation_id(), Some(INVOCATION_ID));
    assert_eq!(rig.handle.pass_failure(), Some(NOT_ACTIVE));
    rig.handle.close_pass();
    rig.offer();
    let _staged = ok(rig.step());
}

#[test]
fn a_receipt_records_the_content_validation_and_the_profile_digest() {
    let mut rig = Rig::new(PROBE, DRAFT);
    rig.offer();
    let _staged = ok(rig.step());
    let receipts = rig.handle.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0].content_validation,
        ContentValidationV1::NotPerformed
    );
    let digest = receipts[0].negotiated.execution_profile_digest();
    assert!(digest.is_some());
    let bound = locked(&rig.log).bindings[0].execution_profile_digest;
    assert_eq!(digest, bound);
}

#[test]
fn a_driver_is_built_only_for_the_expected_plugin_id() {
    let gated = || test_support::gated_with(PLUGIN, SMALL_BUDGET, Vec::new(), Vec::new());
    let build = |expected: &str, gated| {
        let (settings, _log) = driver_settings(MISSING);
        let abi = CommunityPluginHostAbiV1::v1();
        CommunityDriverConfigV1::from_gated(
            gated,
            &abi,
            &test_support::fixture_profile(),
            expected,
            settings,
        )
    };
    assert!(build(PLUGIN, gated()).is_ok());
    assert_eq!(build("plugin-b", gated()).err(), Some(NOT_ACTIVE));
    let mut required = test_support::optional_capability();
    required.required = true;
    assert_eq!(
        build(PLUGIN, with_capability(required)).err(),
        Some(Error::CapabilityDenied { index: 0 })
    );
}

fn with_capability(capability: PluginCapabilityDescriptorV1) -> GatedCommunityReleaseV1 {
    test_support::gated_with(PLUGIN, SMALL_BUDGET, vec![capability], Vec::new())
}

#[test]
fn an_offer_into_an_occupied_slot_is_refused_and_keeps_the_first() {
    let mut rig = Rig::new(PROBE, DRAFT);
    rig.offer();
    let mut later = rig.authorization();
    later.tick += 5;
    rig.refuse_next(Error::InvalidManifest);
    assert_eq!(rig.refused(), Error::InvalidManifest);
    let second = later.issue(&test_support::open_pass());
    let refused = rig.handle.offer_authorization(second);
    assert_eq!(refused, Err(Error::InvalidInvocation));
    assert_eq!(rig.handle.pass_failure(), Some(Error::InvalidManifest));
    let _staged = ok(rig.step());
    let bindings = locked(&rig.log).bindings.clone();
    assert!(bindings.iter().all(|binding| binding.tick == TICK));
}

#[test]
fn the_pass_failure_and_the_invocation_id_live_for_one_pass() {
    let mut rig = Rig::new(PROBE, DRAFT);
    assert_eq!(rig.handle.pass_failure(), None);
    assert_eq!(rig.handle.pass_invocation_id(), None);
    rig.offer();
    rig.refuse_next(Error::InvalidManifest);
    assert_eq!(rig.refused(), Error::InvalidManifest);
    assert_eq!(rig.handle.pass_failure(), Some(Error::InvalidManifest));
    assert_eq!(rig.handle.pass_invocation_id(), None);
    let _staged = ok(rig.step());
    assert_eq!(rig.handle.pass_invocation_id(), Some(INVOCATION_ID));
    assert_eq!(rig.handle.pass_failure(), Some(Error::InvalidManifest));
    rig.offer();
    assert_eq!(rig.handle.pass_failure(), None);
    assert_eq!(rig.handle.pass_invocation_id(), None);
    let _staged = ok(rig.step());
    rig.handle.record_refusal(Error::WorkerCrashed);
    assert_eq!(rig.handle.pass_failure(), Some(Error::WorkerCrashed));
    assert_eq!(rig.handle.last_failure(), Some(Error::WorkerCrashed));
    assert_eq!(rig.handle.pass_invocation_id(), Some(INVOCATION_ID));
    rig.handle.close_pass();
    assert_eq!(rig.handle.pass_failure(), None);
    assert_eq!(rig.handle.pass_invocation_id(), None);
    assert_eq!(rig.handle.last_failure(), Some(Error::WorkerCrashed));
}

#[test]
fn an_unavailable_plugin_keeps_the_authorization_and_records_no_pass_failure() {
    let mut rig = Rig::new(MISSING, DRAFT);
    rig.handle.record_refusal(Error::WorkerCrashed);
    rig.handle.close_pass();
    rig.offer();
    assert!(matches!(
        err(rig.step()),
        RuntimeError::Composition(PluginCompositionErrorV1::ImplementationUnavailable { .. })
    ));
    assert_eq!(rig.calls(), 0);
    assert_eq!(rig.handle.pass_failure(), None);
    let occupied = test_support::open_pass();
    let again = rig.authorization().issue(&occupied);
    let refused = rig.handle.offer_authorization(again);
    assert_eq!(refused, Err(Error::InvalidInvocation));
}

#[test]
fn receipt_for_returns_the_newest_match() {
    use ReceiptDispositionV1::{Committed, Staged};
    let mut rig = Rig::new(PROBE, DRAFT);
    rig.offer();
    let _first = ok(rig.step());
    rig.driver.commit_step();
    rig.offer();
    let _second = ok(rig.step());
    let dispositions: Vec<_> = rig
        .handle
        .receipts()
        .iter()
        .map(|receipt| receipt.disposition)
        .collect();
    assert_eq!(dispositions, [Committed, Staged]);
    let newest = rig.handle.receipt_for(INVOCATION_ID);
    assert_eq!(newest.map(|receipt| receipt.disposition), Some(Staged));
    assert!(rig.handle.receipt_for([0x77; 16]).is_none());
}
