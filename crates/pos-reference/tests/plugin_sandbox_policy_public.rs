//! Contract tests for the Plugin conformance Sandbox Provider policy profile.

use std::collections::BTreeSet;
use std::error::Error;

use ciborium::value::Value;
use pos_reference::sandbox_provider_protocol::{
    LaunchPolicy, SandboxArchitecture, SandboxExecutionMode, SandboxLimit, SandboxSyscallSet,
    MAX_WATCHDOG_MS,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const POLICY_JSON: &str =
    include_str!("../../pos-conformance/tests/vectors/plugin-sandbox-policy-v1.json");
const GUEST_SYSCALLS_X86_64: &str =
    include_str!("../src/selector/installation/guest-syscalls-x86_64.txt");
const GUEST_SYSCALLS_AARCH64: &str =
    include_str!("../src/selector/installation/guest-syscalls-aarch64.txt");

#[derive(serde::Deserialize)]
struct PolicyVector {
    schema: String,
    sim1: Sim1Spec,
    lps1: Lps1Spec,
    elm1_limits: Vec<Elm1LimitSpec>,
    required_syscalls: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Sim1Spec {
    executable_path: String,
    worker_path: String,
    arguments: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Lps1Spec {
    policy_id: String,
    execution_modes: Vec<String>,
    network_capabilities: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Elm1LimitSpec {
    limit_id: u8,
    name: String,
    value: u64,
}

fn parse_syscalls(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn encode_self_digested(magic: &str, unsigned_fields: Vec<Value>) -> TestResult<Vec<u8>> {
    let unsigned = Value::Array(unsigned_fields);
    let mut unsigned_bytes = Vec::new();
    ciborium::into_writer(&unsigned, &mut unsigned_bytes)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(format!("PiglorOS.{magic}.v1\0").as_bytes());
    hasher.update(&unsigned_bytes);
    let digest = *hasher.finalize().as_bytes();
    let wrapped = Value::Array(vec![unsigned, Value::Bytes(digest.to_vec())]);
    let mut encoded = Vec::new();
    ciborium::into_writer(&wrapped, &mut encoded)?;
    Ok(encoded)
}

#[test]
fn plugin_sandbox_policy_satisfies_elm1_lps1_and_sim1_invariants() -> TestResult {
    let vector: PolicyVector = serde_json::from_str(POLICY_JSON)?;
    assert_eq!(vector.schema, "pigloros.plugin-sandbox-policy.v1");
    assert_eq!(vector.sim1.executable_path, "/adapter");
    assert_eq!(vector.sim1.worker_path, "/pos-plugin-worker");
    assert!(vector.sim1.arguments.is_empty());
    assert!(vector.lps1.network_capabilities.is_empty());
    assert_eq!(vector.lps1.execution_modes, vec!["local", "air-gapped"]);

    assert_eq!(vector.elm1_limits.len(), 17);
    let expected_names = [
        "MemoryMax",
        "MemorySwapMax",
        "TasksMax",
        "CpuQuotaPerMillion",
        "RuntimeMaxMs",
        "LimitNOFILE",
        "LimitFSIZE",
        "InputBytes",
        "OutputBytes",
        "WorkBytes",
        "NetworkRequestBytes",
        "NetworkResponseBytes",
        "NetworkTimeoutMs",
        "ConcurrentAttempts",
        "QueueCeiling",
        "BrokerStagingBytes",
        "TransferWindowMs",
    ];
    let limits: Vec<SandboxLimit> = vector
        .elm1_limits
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            assert_eq!(usize::from(entry.limit_id), index);
            assert_eq!(entry.name, expected_names[index]);
            assert_ne!(entry.value, u64::MAX);
            SandboxLimit {
                limit_id: entry.limit_id,
                value: entry.value,
            }
        })
        .collect();

    assert!(limits[0].value >= 256 * 1024 * 1024, "MemoryMax >= 256 MiB");
    assert!(limits[2].value >= 64, "TasksMax >= 64");
    assert!(
        limits[4].value >= 1 && limits[4].value <= MAX_WATCHDOG_MS,
        "RuntimeMaxMs within provable watchdog ceiling"
    );
    assert!(limits[5].value >= 64, "LimitNOFILE >= 64");
    assert!(
        limits[6].value >= 128 * 1024 * 1024,
        "LimitFSIZE >= 128 MiB to allow supervisor prlimit(RLIMIT_FSIZE)"
    );
    assert!(limits[7].value >= 64 * 1024 * 1024, "InputBytes >= 64 MiB");
    assert!(limits[8].value >= 1024 * 1024, "OutputBytes >= 1 MiB");
    assert_eq!(limits[9].value, 0, "WorkBytes == 0");
    assert_eq!(limits[10].value, 0, "NetworkRequestBytes == 0");
    assert_eq!(limits[11].value, 0, "NetworkResponseBytes == 0");
    assert_eq!(limits[12].value, 0, "NetworkTimeoutMs == 0");
    assert!(limits[13].value >= 1, "ConcurrentAttempts >= 1");
    assert!(limits[14].value >= 1, "QueueCeiling >= 1");
    assert!(
        limits[15].value >= 64 * 1024 * 1024,
        "BrokerStagingBytes >= 64 MiB"
    );
    assert!(limits[16].value >= 1_000, "TransferWindowMs >= 1000 ms");

    let limit_values: Vec<Value> = limits
        .iter()
        .map(|limit| {
            Value::Array(vec![
                Value::Integer(limit.limit_id.into()),
                Value::Integer(limit.value.into()),
            ])
        })
        .collect();
    for (mode_code, expected_mode) in [
        (0_u64, SandboxExecutionMode::Local),
        (1_u64, SandboxExecutionMode::AirGapped),
    ] {
        let encoded = encode_self_digested(
            "LPS1",
            vec![
                Value::Text("LPS1".to_owned()),
                Value::Integer(1.into()),
                Value::Text(vector.lps1.policy_id.clone()),
                Value::Integer(mode_code.into()),
                Value::Bytes(vec![0x22; 32]),
                Value::Array(limit_values.clone()),
                Value::Array(Vec::new()),
            ],
        )?;
        let decoded = LaunchPolicy::from_canonical_cbor(&encoded)?;
        assert_eq!(decoded.policy_id, vector.lps1.policy_id);
        assert_eq!(decoded.execution_mode, expected_mode);
        assert_eq!(decoded.effective_limits, limits);
        assert!(decoded.network_capabilities.is_empty());
    }
    Ok(())
}

#[test]
fn guest_syscall_allow_lists_include_plugin_worker_and_wasmtime_syscalls() -> TestResult {
    let vector: PolicyVector = serde_json::from_str(POLICY_JSON)?;
    for (arch_code, expected_arch, raw) in [
        (0_u64, SandboxArchitecture::X86_64, GUEST_SYSCALLS_X86_64),
        (1_u64, SandboxArchitecture::Aarch64, GUEST_SYSCALLS_AARCH64),
    ] {
        let names = parse_syscalls(raw);
        let name_set: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        for required in &vector.required_syscalls {
            assert!(
                name_set.contains(required.as_str()),
                "{expected_arch:?}: missing required syscall {required}"
            );
        }
        let name_values: Vec<Value> = names.iter().cloned().map(Value::Text).collect();
        let encoded = encode_self_digested(
            "SCS1",
            vec![
                Value::Text("SCS1".to_owned()),
                Value::Integer(1.into()),
                Value::Integer(arch_code.into()),
                Value::Array(name_values.clone()),
                Value::Array(name_values),
            ],
        )?;
        let decoded = SandboxSyscallSet::from_canonical_cbor(&encoded)?;
        assert_eq!(decoded.architecture, expected_arch);
        assert_eq!(decoded.requested_names, names);
    }
    Ok(())
}
