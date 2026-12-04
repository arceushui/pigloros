//! The provider case manifest through its public interface: the committed
//! vector is exactly what the code states, byte for byte, and it names every
//! case once.
//!
//! After a deliberate change of the cases, update
//! `tests/vectors/provider-cases-v1.json` from `case_manifest_v1()`
//! pretty-printed with a trailing newline, and review the diff.

use pos_conformance::{case_manifest_v1, ProviderConformanceCase};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const COMMITTED: &str = include_str!("vectors/provider-cases-v1.json");

/// The vector's exact text: pretty-printed, keys in alphabetical order and a
/// final newline, which the shell collector and the Python checker read.
fn vector_text() -> Result<String, serde_json::Error> {
    Ok(serde_json::to_string_pretty(&case_manifest_v1())? + "\n")
}

#[test]
fn the_committed_vector_is_what_the_code_states() -> TestResult {
    let committed: Value = serde_json::from_str(COMMITTED)?;
    assert_eq!(committed, case_manifest_v1());
    assert_eq!(COMMITTED, vector_text()?);
    Ok(())
}

#[test]
fn a_limit_bound_is_the_overshoot_times_its_ceiling() {
    let manifest = case_manifest_v1();
    let overshoot = manifest["overshoot"].as_u64().unwrap_or(0);
    assert_eq!(overshoot, 2);
    let ceilings = &manifest["ceilings"];
    let expected = [
        ("work-area-exhaustion", "work_bytes"),
        ("task-exhaustion", "tasks"),
        ("memory-exhaustion", "memory_bytes"),
        ("watchdog-expiry", "watchdog_ms"),
        ("oversized-output", "output_bytes"),
        ("cancel-while-running", "watchdog_ms"),
        ("revoked-while-running", "watchdog_ms"),
        ("broker-crash-recovery", "watchdog_ms"),
    ];
    for (id, ceiling) in expected {
        let case = manifest["cases"]
            .as_array()
            .and_then(|cases| cases.iter().find(|case| case["id"] == id));
        let bound = case
            .and_then(|case| case["arguments"][1].as_str())
            .and_then(|text| text.parse::<u64>().ok());
        assert_eq!(
            bound,
            ceilings[ceiling].as_u64().map(|value| value * overshoot),
            "{id}"
        );
    }
}

#[test]
fn every_case_is_named_once_in_report_order() {
    let manifest = case_manifest_v1();
    let ids: Vec<&str> = manifest["cases"]
        .as_array()
        .map(|cases| {
            cases
                .iter()
                .filter_map(|case| case["id"].as_str())
                .collect()
        })
        .unwrap_or_default();
    let expected: Vec<&str> = ProviderConformanceCase::ALL
        .iter()
        .map(|case| case.id())
        .collect();
    assert_eq!(ids, expected);
    assert_eq!(manifest["version"], 1);
}

#[test]
fn every_runner_is_one_of_the_four() {
    let manifest = case_manifest_v1();
    let runners: Vec<&str> = manifest["cases"]
        .as_array()
        .map(|cases| {
            cases
                .iter()
                .filter_map(|case| case["runner"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(runners.len(), ProviderConformanceCase::ALL.len());
    for (name, expected) in [
        ("single-execute", 12),
        ("control", 4),
        ("admission", 2),
        ("concurrent", 1),
    ] {
        let count = runners.iter().filter(|runner| **runner == name).count();
        assert_eq!(count, expected, "{name}");
    }
}

#[test]
fn only_control_and_admission_cases_name_an_act() {
    let manifest = case_manifest_v1();
    let acts: Vec<(&str, Option<&str>)> = manifest["cases"]
        .as_array()
        .map(|cases| {
            cases
                .iter()
                .filter_map(|case| Some((case["id"].as_str()?, case["act"].as_str())))
                .collect()
        })
        .unwrap_or_default();
    let acting = [
        ("cancel-before-release", "cancel-before-release"),
        ("cancel-while-running", "cancel"),
        ("broker-crash-recovery", "broker-kill"),
        ("revoked-while-running", "revoke"),
        ("revoked-before-admission", "revoke-fixture"),
        ("missing-host-feature", "missing-feature"),
    ];
    assert_eq!(acts.len(), ProviderConformanceCase::ALL.len());
    for (id, act) in acts {
        let expected = acting.iter().find(|(name, _)| *name == id);
        assert_eq!(act, expected.map(|(_, name)| *name), "{id}");
    }
}
