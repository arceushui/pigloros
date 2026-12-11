//! Black-box tests of the supervised invoker of the durable community pass.
//!
//! The members' Components are the probe worker's mode tokens, so each test
//! picks what its worker does by the bytes it gives the member.

use std::path::PathBuf;
use std::time::Duration;

use pos_core::Hash;
use pos_plugin_supervisor::test_support::{
    self, err, fixture_profile, gated_with, negotiated_with, ok, NOT_ACTIVE, SMALL_BUDGET,
    UNAVAILABLE,
};
use pos_plugin_supervisor::{
    CommunityDurableMemberV1, CommunityPluginSupervisorV1, CommunitySupervisedInvokerV1,
    WorkerProgramV1,
};
use pos_runtime::community_plugin_host::{
    CommunityMemberInvokerV1, CommunityPluginHostAbiV1, CommunityPluginHostErrorV1, HostInputs,
    InvocationOptionsV1, InvocationReportV1, NegotiatedCommunityPluginV1, PluginInvocationV1,
    PluginOutputV1,
};

type Error = CommunityPluginHostErrorV1;
type Produced = Result<InvocationReportV1<PluginOutputV1>, Error>;

const PROBE: &str = env!("CARGO_BIN_EXE_pos-plugin-worker-probe");
const PLUGIN: &str = "plugin-a";
const OPTIONS: InvocationOptionsV1 = InvocationOptionsV1 {
    host_inputs: HostInputs { simulation_time: 7 },
    watchdog_epochs: 9,
};

const fn digest(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn negotiated() -> NegotiatedCommunityPluginV1 {
    negotiated_with(PLUGIN, SMALL_BUDGET, Vec::new())
}

fn invocation() -> PluginInvocationV1 {
    test_support::invocation_for(b"observation", &negotiated())
}

fn member(component: &[u8], binding: u8) -> CommunityDurableMemberV1 {
    ok(CommunityDurableMemberV1::from_gated(
        gated_with(PLUGIN, SMALL_BUDGET, Vec::new(), component.to_vec()),
        &CommunityPluginHostAbiV1::v1(),
        &fixture_profile(),
        PLUGIN,
        digest(binding),
    ))
}

fn supervisor(program: &str) -> CommunityPluginSupervisorV1 {
    WorkerProgramV1::new(PathBuf::from(program))
        .and_then(|program| CommunityPluginSupervisorV1::new(program, Duration::from_mins(1)))
        .unwrap_or_else(|| std::panic::resume_unwind(Box::new("invalid supervisor")))
}

fn offer(invoker: &mut CommunitySupervisedInvokerV1, index: usize, component: &[u8]) {
    let authorization = test_support::authorization_for(&negotiated(), component);
    assert!(invoker.offer_authorization(index, authorization).is_ok());
}

fn invoke(invoker: &mut CommunitySupervisedInvokerV1, index: usize, binding: u8) -> Produced {
    invoker.invoke(index, digest(binding), &invocation(), OPTIONS)
}

fn single(component: &[u8]) -> (CommunitySupervisedInvokerV1, CommunityPluginSupervisorV1) {
    let worker = supervisor(PROBE);
    let invoker = CommunitySupervisedInvokerV1::new(worker.clone(), vec![member(component, 1)]);
    (invoker, worker)
}

#[test]
fn an_offered_authorization_launches_one_worker_whose_output_returns() {
    let (mut invoker, worker) = single(b"output");
    offer(&mut invoker, 0, b"output");
    let output = ok(ok(invoke(&mut invoker, 0, 1)).result);
    assert_eq!(output.next_state_bytes, b"next");
    assert_eq!(worker.worker_launches(), 1);
}

#[test]
fn the_authorization_is_consumed_by_the_launch() {
    let (mut invoker, worker) = single(b"output");
    offer(&mut invoker, 0, b"output");
    assert!(invoke(&mut invoker, 0, 1).is_ok());
    assert_eq!(err(invoke(&mut invoker, 0, 1)), UNAVAILABLE);
    assert_eq!(worker.worker_launches(), 1);
}

#[test]
fn an_invocation_without_an_offer_is_refused_before_any_worker() {
    let (mut invoker, worker) = single(b"output");
    assert_eq!(err(invoke(&mut invoker, 0, 1)), UNAVAILABLE);
    assert_eq!(worker.worker_launches(), 0);
}

#[test]
fn closing_the_pass_drops_the_offered_authorization() {
    let (mut invoker, worker) = single(b"output");
    offer(&mut invoker, 0, b"output");
    invoker.close_pass();
    assert_eq!(err(invoke(&mut invoker, 0, 1)), UNAVAILABLE);
    assert_eq!(worker.worker_launches(), 0);
}

#[test]
fn an_authorization_for_other_component_bytes_is_not_active() {
    let (mut invoker, worker) = single(b"output");
    offer(&mut invoker, 0, b"other");
    assert_eq!(err(invoke(&mut invoker, 0, 1)), NOT_ACTIVE);
    assert_eq!(worker.worker_launches(), 0);
}

#[test]
fn an_unknown_roster_index_is_refused() {
    let (mut invoker, worker) = single(b"output");
    offer(&mut invoker, 0, b"output");
    assert_eq!(err(invoke(&mut invoker, 1, 1)), Error::InvalidInvocation);
    assert_eq!(worker.worker_launches(), 0);
}

#[test]
fn another_binding_digest_is_refused_and_keeps_the_authorization() {
    let (mut invoker, worker) = single(b"output");
    offer(&mut invoker, 0, b"output");
    assert_eq!(err(invoke(&mut invoker, 0, 2)), Error::InvalidInvocation);
    assert_eq!(worker.worker_launches(), 0);
    assert!(invoke(&mut invoker, 0, 1).is_ok());
    assert_eq!(worker.worker_launches(), 1);
}

#[test]
fn an_offer_for_an_unknown_index_or_an_occupied_slot_is_refused() {
    let (mut invoker, _worker) = single(b"output");
    let authorization = || test_support::authorization_for(&negotiated(), b"output");
    assert_eq!(
        err(invoker.offer_authorization(1, authorization())),
        Error::InvalidInvocation
    );
    assert!(invoker.offer_authorization(0, authorization()).is_ok());
    assert_eq!(
        err(invoker.offer_authorization(0, authorization())),
        Error::InvalidInvocation
    );
}

#[test]
fn each_member_runs_its_own_component() {
    let worker = supervisor(PROBE);
    let mut invoker = CommunitySupervisedInvokerV1::new(
        worker.clone(),
        vec![member(b"output", 1), member(b"guest-error", 2)],
    );
    offer(&mut invoker, 0, b"output");
    offer(&mut invoker, 1, b"guest-error");
    assert!(ok(invoke(&mut invoker, 1, 2)).result.is_err());
    assert!(ok(invoke(&mut invoker, 0, 1)).result.is_ok());
    assert_eq!(worker.worker_launches(), 2);
}

#[test]
fn a_member_cannot_be_built_from_another_plugins_release() {
    let refused = CommunityDurableMemberV1::from_gated(
        gated_with("plugin-b", SMALL_BUDGET, Vec::new(), Vec::new()),
        &CommunityPluginHostAbiV1::v1(),
        &fixture_profile(),
        PLUGIN,
        digest(1),
    );
    assert_eq!(err(refused), NOT_ACTIVE);
}

#[test]
fn a_member_whose_release_fails_negotiation_is_refused() {
    let mut required = test_support::optional_capability();
    required.required = true;
    let refused = CommunityDurableMemberV1::from_gated(
        gated_with(PLUGIN, SMALL_BUDGET, vec![required], Vec::new()),
        &CommunityPluginHostAbiV1::v1(),
        &fixture_profile(),
        PLUGIN,
        digest(1),
    );
    assert_eq!(err(refused), Error::CapabilityDenied { index: 0 });
}

#[test]
fn the_worker_is_called_through_drive_with_the_options_host_inputs() {
    let (mut invoker, _worker) = single(b"echo-call");
    offer(&mut invoker, 0, b"echo-call");
    let output = ok(ok(invoke(&mut invoker, 0, 1)).result);
    assert_eq!(output.next_state_bytes, b"drive:7");
}
