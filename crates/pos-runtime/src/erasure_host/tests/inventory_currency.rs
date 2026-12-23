//! The host keeps its installed inventory current when another process commits.

use super::*;

const NEVER: usize = usize::MAX;

fn limits() -> ErasureRecoveryLimitsV1 {
    ErasureRecoveryLimitsV1::compiled_maximum()
}

fn host_with_control() -> (ErasureExecutionHostV1, Arc<CurrencyControlV1>, TimelineId) {
    let store = fault_store(FaultModeV1::Passthrough);
    let control = Arc::clone(&store.currency);
    let mut host = test_ok(ErasureExecutionHostV1::recover_with_composition(
        Box::new(store),
        &ErasureCoordinatorCompositionV1::closed(),
        limits(),
    ));
    let timeline = test_ok(test_ok(host.command_sender()).create_timeline("fenced")).id();
    (host, control, timeline)
}

fn run_fenced_effect(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> (Result<(), ErasureHostErrorV1>, bool) {
    let mut ran = false;
    let result = host.command_sender().and_then(|mut sender| {
        sender.with_protected_effect_fence(
            timeline,
            ErasureProtectedOperationV1::ProposedAction,
            &mut |_| ran = true,
        )
    });
    (result, ran)
}

fn generation(host: &ErasureExecutionHostV1) -> ErasureReferenceV1 {
    test_ok(host.ready_generation())
}

#[test]
fn a_moved_baseline_is_reinstalled_before_each_kind_of_sender() {
    let (mut host, control, _) = host_with_control();
    let before = generation(&host);
    for read in [false, true] {
        control.moved.store(true, Ordering::SeqCst);
        if read {
            test_ok(host.read_sender());
        } else {
            test_ok(host.command_sender());
        }
        assert!(!control.moved.load(Ordering::SeqCst));
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        assert_eq!(generation(&host), before);
    }
}

#[test]
fn an_unmoved_baseline_costs_no_reinstall() {
    let (mut host, control, _) = host_with_control();
    control.snapshots_until_refusal.store(0, Ordering::SeqCst);
    test_ok(host.command_sender());
    test_ok(host.read_sender());
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
}

#[test]
fn a_root_added_by_the_second_writer_gives_the_next_sender_a_new_generation() {
    let (mut host, control, _) = host_with_control();
    let before = generation(&host);
    control.moved.store(true, Ordering::SeqCst);
    control.add_timeline.store(true, Ordering::SeqCst);
    test_ok(host.command_sender());
    assert_ne!(generation(&host), before);
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
}

#[test]
fn a_stale_begin_with_the_same_generation_is_retried_once() {
    let (mut host, control, timeline) = host_with_control();
    control.stale_begins.store(1, Ordering::SeqCst);
    let (result, ran) = run_fenced_effect(&mut host, timeline);
    assert_eq!(result, Ok(()));
    assert!(ran);
    assert_eq!(control.stale_begins.load(Ordering::SeqCst), 0);
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
}

#[test]
fn a_stale_begin_under_a_changed_generation_is_returned_and_the_host_stays_ready() {
    let (mut host, control, timeline) = host_with_control();
    let before = generation(&host);
    control.stale_begins.store(1, Ordering::SeqCst);
    control.add_timeline.store(true, Ordering::SeqCst);
    let (result, ran) = run_fenced_effect(&mut host, timeline);
    assert_eq!(result, Err(ErasureHostErrorV1::StaleGeneration));
    assert!(!ran);
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_ne!(generation(&host), before);
    assert_eq!(run_fenced_effect(&mut host, timeline), (Ok(()), true));
}

#[test]
fn a_begin_that_is_stale_twice_is_returned_and_the_host_stays_ready() {
    let (mut host, control, timeline) = host_with_control();
    control.stale_begins.store(2, Ordering::SeqCst);
    let (result, ran) = run_fenced_effect(&mut host, timeline);
    assert_eq!(result, Err(ErasureHostErrorV1::StaleGeneration));
    assert!(!ran);
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    assert_eq!(run_fenced_effect(&mut host, timeline), (Ok(()), true));
}

#[test]
fn a_retried_begin_that_fails_otherwise_poisons_the_host() {
    let (mut host, control, timeline) = host_with_control();
    control.stale_begins.store(1, Ordering::SeqCst);
    control.fail_begin_after_stale.store(true, Ordering::SeqCst);
    let (result, ran) = run_fenced_effect(&mut host, timeline);
    assert_eq!(result, Err(ErasureHostErrorV1::AdapterFailure));
    assert!(!ran);
    assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
}

#[test]
fn a_reinstall_that_fails_poisons_the_host_wherever_it_fails() {
    for refused_after in [0, 1] {
        let (mut host, control, _) = host_with_control();
        control.moved.store(true, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(refused_after, Ordering::SeqCst);
        assert!(host.command_sender().is_err());
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
        assert_eq!(
            host.read_sender().err(),
            Some(ErasureHostErrorV1::RecoveryUnavailable)
        );

        let (mut host, control, timeline) = host_with_control();
        control.stale_begins.store(1, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(refused_after, Ordering::SeqCst);
        let (result, ran) = run_fenced_effect(&mut host, timeline);
        assert!(result.is_err());
        assert!(!ran);
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }
}

#[test]
fn a_closed_host_whose_retry_fails_otherwise_is_poisoned() {
    for refused_after in [0, 1] {
        let (mut host, control, _) = host_with_control();
        control.moved.store(true, Ordering::SeqCst);
        control.busy.store(true, Ordering::SeqCst);
        control.snapshots_until_refusal.store(0, Ordering::SeqCst);
        assert!(host.command_sender().is_err());
        assert_eq!(host.status(), ErasureHostStatusV1::Closed);

        control.busy.store(false, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(refused_after, Ordering::SeqCst);
        assert!(host.command_sender().is_err());
        assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
    }
}

#[test]
fn a_reinstall_refused_as_busy_leaves_the_host_closed_until_the_next_sender() {
    for refused_after in [0, 1] {
        let (mut host, control, timeline) = host_with_control();
        control.moved.store(true, Ordering::SeqCst);
        control.busy.store(true, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(refused_after, Ordering::SeqCst);
        assert_eq!(
            host.command_sender().err(),
            Some(ErasureHostErrorV1::RecoveryUnavailable)
        );
        assert_eq!(host.status(), ErasureHostStatusV1::Closed);
        assert_eq!(host.fence_readiness(), None);

        control.busy.store(false, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(NEVER, Ordering::SeqCst);
        control.moved.store(false, Ordering::SeqCst);
        test_ok(host.command_sender());
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
        assert!(host.fence_readiness().is_some());

        control.stale_begins.store(1, Ordering::SeqCst);
        control.busy.store(true, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(refused_after, Ordering::SeqCst);
        let (result, ran) = run_fenced_effect(&mut host, timeline);
        assert_eq!(result, Err(ErasureHostErrorV1::RecoveryUnavailable));
        assert!(!ran);
        assert_eq!(host.status(), ErasureHostStatusV1::Closed);
        assert_eq!(host.fence_readiness(), None);

        control.busy.store(false, Ordering::SeqCst);
        control
            .snapshots_until_refusal
            .store(NEVER, Ordering::SeqCst);
        assert_eq!(run_fenced_effect(&mut host, timeline), (Ok(()), true));
        assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    }
}

#[test]
fn a_probe_refused_as_busy_leaves_the_host_ready() {
    let (mut host, control, _) = host_with_control();
    control.probe.store(PROBE_BUSY, Ordering::SeqCst);
    assert_eq!(
        host.command_sender().err(),
        Some(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(
        host.read_sender().err(),
        Some(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Ready);
    control.probe.store(PROBE_ANSWERS, Ordering::SeqCst);
    test_ok(host.command_sender());
}

#[test]
fn a_quarantined_probe_poisons_the_host() {
    let (mut host, control, _) = host_with_control();
    control.probe.store(PROBE_QUARANTINED, Ordering::SeqCst);
    assert_eq!(
        host.command_sender().err(),
        Some(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Poisoned);
}

#[test]
fn a_closed_host_without_an_authority_is_not_refreshed() {
    let mut host = test_ok(ErasureExecutionHostV1::new_closed(Box::new(
        MemoryStore::new().without_erasure_gate(),
    )));
    assert_eq!(
        host.command_sender().err(),
        Some(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(host.status(), ErasureHostStatusV1::Closed);
}
