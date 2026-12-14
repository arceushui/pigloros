pub mod common;

use std::sync::LazyLock;

use common::{execution, invocation, ok, options, BUDGET, RUST_GUEST};
use pos_crypto::plugin_execution::DeterministicBudgetV1;
use pos_plugin_host::{ComponentHost, GuestExport, LoadedComponent};
use pos_runtime::community_plugin_host::{
    plugin_output_digest_v1, CommunityPluginHostErrorV1, InvocationOptionsV1, InvocationReportV1,
    PluginOutputV1, PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1,
};

const PROBE_GUEST: &[u8] = include_bytes!(
    "../../../plugins/community/examples/compatibility-prototype/fixtures/probe-guest.wasm"
);
const OPTIONS: InvocationOptionsV1 = options(42, 1);
const EXPORTS: [GuestExport; 2] = [GuestExport::Reduce, GuestExport::Drive];
const UNSELECTED: [&[u8]; 5] = [
    b"observation",
    b"reserve",
    b"bad-digest\0",
    b"fallback-declare",
    b"fallback-activated ",
];
const DECLARED: &str = "pigloros.composition.fallback-declared";
const ACTIVATED: &str = "pigloros.composition.fallback-activated";
const TYPE_SELECTORS: [(&[u8], &str); 3] = [
    (b"reserved", PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1),
    (b"fallback-declared", DECLARED),
    (b"fallback-activated", ACTIVATED),
];

type Outcome = Result<InvocationReportV1<PluginOutputV1>, CommunityPluginHostErrorV1>;

struct Guests {
    host: ComponentHost,
    rust: LoadedComponent,
    probe: LoadedComponent,
}

static GUESTS: LazyLock<Guests> = LazyLock::new(|| {
    let host = ok(ComponentHost::new(), "pinned engine");
    let rust = ok(host.load(RUST_GUEST), "Rust guest");
    let probe = ok(host.load(PROBE_GUEST), "probe guest");
    Guests { host, rust, probe }
});

fn run(guest: &LoadedComponent, export: GuestExport, observation: &[u8]) -> Outcome {
    let host = &GUESTS.host;
    let execution = execution(BUDGET);
    let invocation = invocation(observation);
    if export == GuestExport::Drive {
        host.drive(guest, &execution, &invocation, OPTIONS)
    } else {
        host.reduce(guest, &execution, &invocation, OPTIONS)
    }
}

#[test]
fn unselected_observations_behave_exactly_like_the_rust_guest() {
    for export in EXPORTS {
        for bytes in UNSELECTED {
            let expected = ok(run(&GUESTS.rust, export, bytes), "Rust guest");
            let probe = ok(run(&GUESTS.probe, export, bytes), "probe guest");
            assert_eq!(probe.result, expected.result, "{export:?} {bytes:?}");
            let log = expected.operational_log;
            assert_eq!(probe.operational_log, log, "{export:?} {bytes:?}");
        }
        let trap = run(&GUESTS.rust, export, b"trap").err();
        assert!(trap.is_some(), "{export:?}");
        let probe = run(&GUESTS.probe, export, b"trap").err();
        assert_eq!(probe, trap, "{export:?}");
    }
}

fn drafts_the_reserved_type(export: GuestExport, selector: &[u8], reserved: &str) {
    let rust = ok(run(&GUESTS.rust, export, selector), "Rust guest");
    let mut expected = ok(rust.result, "Rust guest output");
    reserved.clone_into(&mut expected.event_drafts[0].event_type);
    expected.output_digest = plugin_output_digest_v1(&expected);
    let probe = ok(run(&GUESTS.probe, export, selector), "probe guest");
    assert_eq!(probe.operational_log, rust.operational_log, "{export:?}");
    let output = ok(probe.result, "probe guest output");
    let types: Vec<&str> = output
        .event_drafts
        .iter()
        .map(|draft| draft.event_type.as_str())
        .collect();
    assert_eq!(types, [reserved], "{export:?} {reserved}");
    let digest = plugin_output_digest_v1(&output);
    assert_eq!(output.output_digest, digest, "{export:?} {reserved}");
    assert_eq!(output, expected, "{export:?} {reserved}");
}

#[test]
fn each_type_selector_drafts_its_reserved_host_type_under_a_valid_digest() {
    for export in EXPORTS {
        for (selector, reserved) in TYPE_SELECTORS {
            drafts_the_reserved_type(export, selector, reserved);
        }
    }
}

#[test]
fn the_bad_digest_selector_is_invalid_guest_output() {
    for export in EXPORTS {
        let rust = ok(run(&GUESTS.rust, export, b"bad-digest"), "Rust guest");
        assert!(rust.result.is_ok(), "{export:?}");
        let failure = run(&GUESTS.probe, export, b"bad-digest").err();
        let invalid = CommunityPluginHostErrorV1::InvalidGuestOutput;
        assert_eq!(failure, Some(invalid), "{export:?}");
    }
}

fn drive_under(budget: DeterministicBudgetV1) -> Option<CommunityPluginHostErrorV1> {
    let execution = execution(budget);
    let invocation = invocation(b"observation");
    GUESTS
        .host
        .drive(&GUESTS.probe, &execution, &invocation, OPTIONS)
        .err()
}

struct Bound {
    name: &'static str,
    exact: DeterministicBudgetV1,
    below: DeterministicBudgetV1,
    error: CommunityPluginHostErrorV1,
}

const BOUNDS: [Bound; 5] = [
    Bound {
        name: "host_calls",
        exact: DeterministicBudgetV1 {
            host_calls: 3,
            ..BUDGET
        },
        below: DeterministicBudgetV1 {
            host_calls: 2,
            ..BUDGET
        },
        error: CommunityPluginHostErrorV1::HostCallLimitExceeded,
    },
    Bound {
        name: "event_bytes",
        exact: DeterministicBudgetV1 {
            event_bytes: 8,
            ..BUDGET
        },
        below: DeterministicBudgetV1 {
            event_bytes: 7,
            ..BUDGET
        },
        error: CommunityPluginHostErrorV1::OutputLimitExceeded,
    },
    Bound {
        name: "state_bytes",
        exact: DeterministicBudgetV1 {
            state_bytes: 8,
            ..BUDGET
        },
        below: DeterministicBudgetV1 {
            state_bytes: 7,
            ..BUDGET
        },
        error: CommunityPluginHostErrorV1::OutputLimitExceeded,
    },
    Bound {
        name: "log_calls",
        exact: DeterministicBudgetV1 {
            log_calls: 1,
            ..BUDGET
        },
        below: DeterministicBudgetV1 {
            log_calls: 0,
            ..BUDGET
        },
        error: CommunityPluginHostErrorV1::OutputLimitExceeded,
    },
    Bound {
        name: "log_bytes",
        exact: DeterministicBudgetV1 {
            log_bytes: 5,
            ..BUDGET
        },
        below: DeterministicBudgetV1 {
            log_bytes: 4,
            ..BUDGET
        },
        error: CommunityPluginHostErrorV1::OutputLimitExceeded,
    },
];

#[test]
fn the_probe_guest_reaches_each_call_and_output_limit_exactly() {
    for bound in BOUNDS {
        assert_eq!(drive_under(bound.exact), None, "{}", bound.name);
        let failure = drive_under(bound.below);
        assert_eq!(failure, Some(bound.error), "{}", bound.name);
    }
}
