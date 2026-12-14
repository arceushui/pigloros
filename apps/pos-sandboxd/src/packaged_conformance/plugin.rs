//! Staging and report verification for hosted plugin-conformance execution.

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use pos_reference::evaluator::FixtureExecutorV1;
use pos_reference::evaluator_protocol::{
    CaseStatus, ConformanceReport, EvaluationRequest, SubjectAdapterKind,
};
use pos_reference::profile::ProviderKey;
use pos_reference::provider_admission::test_support::{
    StagedImage, StagedInstallation, StagedLimits, StagedProvider,
};
use pos_reference::selector_test_support::{
    real_provider_corpus, sign_executor_declarations, trust_policy_operator_public_key_hex,
    write_evaluator_package, Corpus, RealFamilyMembers, RealProviderFixtures,
};
use serde_json::Value;

use super::{hold, report_line, text, ConformanceError, HOST_ARCHITECTURE};

const LAYER: &str = "plugin-conformance";
const FAMILIES: [&str; 7] = [
    "positive",
    "denied",
    "malformed",
    "resource-exhaustion",
    "deletion-redaction",
    "downgrade",
    "independent-evaluation",
];
const BUDGET_COUNTERS: [&str; 8] = [
    "memory_bytes",
    "cpu_fuel",
    "host_calls",
    "event_count",
    "output_bytes",
    "storage_bytes",
    "execution_steps",
    "simulation_time_ns",
];
const CAPABILITY_IDS: [&str; 5] = [
    "consume-execution-steps",
    "mutate-subject",
    "read-public-bundle",
    "redact-synthetic-subject",
    "verify-release-admission",
];

const PLUGIN_ELM1: [u64; 17] = [
    268_435_456, // 0: MemoryMax (256 MiB)
    0,           // 1: MemorySwapMax
    64,          // 2: TasksMax
    1_000_000,   // 3: CpuQuotaPerMillion (100%)
    57_000,      // 4: RuntimeMaxMs (57s)
    64,          // 5: LimitNOFILE
    134_217_728, // 6: LimitFSIZE (128 MiB)
    67_108_864,  // 7: InputBytes (64 MiB)
    1_048_576,   // 8: OutputBytes (1 MiB)
    0,           // 9: WorkBytes
    0,           // 10: NetworkRequestBytes
    0,           // 11: NetworkResponseBytes
    0,           // 12: NetworkTimeoutMs
    8,           // 13: ConcurrentAttempts
    64,          // 14: QueueCeiling
    134_217_728, // 15: BrokerStagingBytes (128 MiB)
    57_000,      // 16: TransferWindowMs (57s)
];

fn stage_err(message: impl Into<String>) -> ConformanceError {
    ConformanceError::Stage(message.into())
}

fn display_err<E: std::fmt::Display>(error: E) -> ConformanceError {
    ConformanceError::Stage(error.to_string())
}

fn json_text(value: &Value, field: &str) -> Result<String, ConformanceError> {
    value[field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| stage_err(format!("{field} is not text")))
}

fn json_u64(value: &Value, field: &str) -> Result<u64, ConformanceError> {
    value[field]
        .as_u64()
        .ok_or_else(|| stage_err(format!("{field} is not u64")))
}

fn load_family(
    fixture_root: &Path,
    provider: &Value,
    name: &str,
) -> Result<RealFamilyMembers, ConformanceError> {
    let contract = &provider["fixture_contracts"][name];
    let mut budget = [0; 8];
    for (slot, counter) in budget.iter_mut().zip(BUDGET_COUNTERS) {
        *slot = json_u64(&contract["deterministic_budget"], counter)?;
    }
    let oracle = fs::read(fixture_root.join(format!("oracles/{LAYER}/{name}.json")))?;
    let oracle_json: Value = serde_json::from_slice(&oracle).map_err(display_err)?;
    let failure_code = oracle_json["oracle"]["code_id"].as_str().map(str::to_owned);
    let auxiliary = json_text(&provider["auxiliary"][name][0], "path")?;
    let capabilities = contract["minimum_capability_ids"]
        .as_array()
        .ok_or_else(|| stage_err("minimum_capability_ids missing"))?;
    let mut capability_ids = Vec::with_capacity(capabilities.len());
    for entry in capabilities {
        let Some(id) = entry.as_str() else {
            return Err(stage_err("capability id is not text"));
        };
        capability_ids.push(id.to_owned());
    }
    Ok(RealFamilyMembers {
        case_id: format!("{LAYER}-{name}"),
        schema: fs::read(fixture_root.join(json_text(&provider["schemas"], name)?))?,
        payload: fs::read(fixture_root.join(format!("inputs/{LAYER}/{name}.json")))?,
        evidence: fs::read(fixture_root.join(format!("expected/{LAYER}/{name}.json")))?,
        oracle,
        failure_code,
        auxiliary_input: Some(fs::read(fixture_root.join(auxiliary))?),
        budget,
        watchdog_ms: json_u64(contract, "watchdog_ms")?,
        capability_ids,
    })
}

fn load_plugin_fixtures(fixture_root: &Path) -> Result<RealProviderFixtures, ConformanceError> {
    let raw = fs::read(fixture_root.join(format!("providers/{LAYER}/provider.json")))?;
    let provider: Value = serde_json::from_slice(&raw).map_err(display_err)?;
    let families = FAMILIES
        .iter()
        .map(|name| load_family(fixture_root, &provider, name))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RealProviderFixtures {
        provider_id: json_text(&provider, "provider_id")?,
        contract_version: json_text(&provider, "contract_version")?,
        abi_major: json_u64(&provider, "abi_major")?,
        abi_minor: json_u64(&provider, "abi_minor")?,
        families,
    })
}

const fn plugin_limits() -> StagedLimits {
    StagedLimits {
        broker: PLUGIN_ELM1,
        launch: PLUGIN_ELM1,
        watchdog_ms: PLUGIN_ELM1[4],
        budget: [1; 8],
    }
}

fn plugin_executor(
    fixtures: &RealProviderFixtures,
    implementation_digest: [u8; 32],
) -> Result<FixtureExecutorV1, ConformanceError> {
    let mut schema_digests = [[0; 32]; 7];
    for (slot, family) in schema_digests.iter_mut().zip(&fixtures.families) {
        *slot = *blake3::hash(&family.schema).as_bytes();
    }
    Ok(FixtureExecutorV1 {
        provider: ProviderKey {
            provider_id: fixtures.provider_id.clone(),
            contract_version: fixtures.contract_version.clone(),
            abi_major: u16::try_from(fixtures.abi_major).map_err(display_err)?,
            abi_minor: u16::try_from(fixtures.abi_minor).map_err(display_err)?,
        },
        subject_adapter: SubjectAdapterKind::PublicPluginProtocol,
        schema_digests,
        implementation_digest,
        capability_ids: CAPABILITY_IDS.iter().map(|cap| (*cap).to_owned()).collect(),
    })
}

fn parse_mode(argument: &OsString) -> Result<u64, ConformanceError> {
    match text(argument)?.as_str() {
        "0" | "local" => Ok(0),
        "1" | "air-gapped" => Ok(1),
        _ => Err(ConformanceError::StageUsage),
    }
}

fn write_plugin_exports(
    export_dir: &Path,
    evaluator_bin: &Path,
    corpus: &Corpus,
    evaluation: &EvaluationRequest,
    fixtures: &RealProviderFixtures,
) -> Result<(), ConformanceError> {
    let requirement = evaluation
        .sandbox_requirement
        .as_ref()
        .ok_or_else(|| stage_err("evaluation missing sandbox_requirement"))?;
    let executor = plugin_executor(fixtures, requirement.sim1_digest)?;
    let tps1_digest = *blake3::hash(&corpus.trust_policy).as_bytes();
    let fed1 = sign_executor_declarations(
        tps1_digest,
        requirement.sim1_digest,
        std::slice::from_ref(&executor),
    )
    .map_err(display_err)?;
    fs::write(
        export_dir.join("request.cbor"),
        evaluation.to_canonical_cbor().map_err(display_err)?,
    )?;
    fs::write(export_dir.join("archive.cbor"), &corpus.archive)?;
    fs::write(export_dir.join("trust-policy.cbor"), &corpus.trust_policy)?;
    fs::write(export_dir.join("executors.cbor"), fed1)?;
    fs::write(
        export_dir.join("operator-key.hex"),
        trust_policy_operator_public_key_hex(),
    )?;
    write_evaluator_package(export_dir, evaluator_bin).map_err(display_err)
}

struct StageArgs {
    image: PathBuf,
    certificate: PathBuf,
    key_description: String,
    adapter: PathBuf,
    spi1: PathBuf,
    key_file_name: String,
    provider_binary: PathBuf,
    evaluator_binary: PathBuf,
    fixture_root: PathBuf,
    mode: u64,
    export_dir: PathBuf,
}

impl StageArgs {
    fn parse(arguments: &[OsString]) -> Result<Self, ConformanceError> {
        let [image, certificate, description, adapter, spi1, key_file, provider_binary, evaluator_binary, fixture_root, mode_arg, export_dir] =
            arguments
        else {
            return Err(ConformanceError::StageUsage);
        };
        Ok(Self {
            image: PathBuf::from(image),
            certificate: PathBuf::from(certificate),
            key_description: text(description)?,
            adapter: PathBuf::from(adapter),
            spi1: PathBuf::from(spi1),
            key_file_name: text(key_file)?,
            provider_binary: PathBuf::from(provider_binary),
            evaluator_binary: PathBuf::from(evaluator_binary),
            fixture_root: PathBuf::from(fixture_root),
            mode: parse_mode(mode_arg)?,
            export_dir: PathBuf::from(export_dir),
        })
    }
}

fn run_plugin_stage_with<G, S>(
    arguments: &[OsString],
    control: impl Read,
    report: &mut impl Write,
    stage: S,
) -> Result<(), ConformanceError>
where
    S: FnOnce(
        &StagedProvider<'_>,
        &StagedLimits,
        &Corpus,
        u64,
    ) -> Result<(G, PathBuf, EvaluationRequest), ConformanceError>,
{
    let args = StageArgs::parse(arguments)?;
    let fixtures = load_plugin_fixtures(&args.fixture_root)?;
    let corpus = real_provider_corpus(
        &fixtures,
        4,
        SubjectAdapterKind::PublicPluginProtocol,
        args.mode,
    )
    .map_err(display_err)?;
    let image_bytes = fs::read(&args.image)?;
    let cert_bytes = fs::read(&args.certificate)?;
    let adapter_bytes = fs::read(&args.adapter)?;
    let spi1_bytes = fs::read(&args.spi1)?;
    let provider = StagedProvider {
        image: StagedImage {
            architecture: HOST_ARCHITECTURE,
            image: &image_bytes,
            certificate: &cert_bytes,
            key_description: &args.key_description,
            executable: &adapter_bytes,
            arguments: &[],
        },
        binary: &args.provider_binary,
        installation: &spi1_bytes,
        key_file_name: &args.key_file_name,
    };
    let limits = plugin_limits();
    let (guard, provider_exe, evaluation) = stage(&provider, &limits, &corpus, args.mode)?;
    write_plugin_exports(
        &args.export_dir,
        &args.evaluator_binary,
        &corpus,
        &evaluation,
        &fixtures,
    )?;
    report_line(report, &format!("staged\t{}", provider_exe.display()))?;
    hold(control)?;
    drop(guard);
    Ok(())
}

/// Stage the plugin-conformance corpus and signed DDI, export evaluator inputs,
/// print `staged\t<provider_executable>`, and hold until `control` reaches EOF.
pub(super) fn run_plugin_stage(
    arguments: &[OsString],
    control: impl Read,
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    run_plugin_stage_with(
        arguments,
        control,
        report,
        |provider, limits, corpus, mode| {
            StagedInstallation::stage_provider_corpus(provider, limits, corpus, mode)
                .map(|(staged, eval)| {
                    let exe = staged.provider_executable().to_path_buf();
                    (staged, exe, eval)
                })
                .map_err(display_err)
        },
    )
}

fn verify_plugin_report_bytes(
    report_bytes: &[u8],
    fixture_root: &Path,
    mode: u64,
    out: &mut impl Write,
) -> Result<(), ConformanceError> {
    let parsed = ConformanceReport::from_canonical_cbor(report_bytes).map_err(display_err)?;
    if parsed.cases.len() != FAMILIES.len() {
        return Err(stage_err(format!(
            "expected {} cases in CNR1 report, found {}",
            FAMILIES.len(),
            parsed.cases.len()
        )));
    }
    for name in FAMILIES {
        let case_id = format!("{LAYER}-{name}");
        let case = parsed
            .cases
            .iter()
            .find(|entry| entry.case_id == case_id)
            .ok_or_else(|| stage_err(format!("missing case {case_id}")))?;
        if case.outcome != CaseStatus::Pass {
            return Err(stage_err(format!(
                "case {case_id} did not pass: {:?}",
                case.outcome
            )));
        }
        if u64::from(case.mode.code()) != mode {
            return Err(stage_err(format!(
                "case {case_id} mode mismatch: expected {mode}, got {}",
                case.mode.code()
            )));
        }
        let oracle_bytes = fs::read(fixture_root.join(format!("oracles/{LAYER}/{name}.json")))?;
        let oracle_json: Value = serde_json::from_slice(&oracle_bytes).map_err(display_err)?;
        let observed = if oracle_json["oracle"]["kind"].as_str() == Some("canonical-output") {
            let expected = *blake3::hash(&oracle_bytes).as_bytes();
            if case.actual_digest != Some(expected) {
                return Err(stage_err(format!("case {case_id} digest mismatch")));
            }
            blake3::Hash::from_bytes(expected).to_hex().to_string()
        } else {
            if case.actual_digest.is_some() {
                return Err(stage_err(format!(
                    "case {case_id} unexpectedly carried digest"
                )));
            }
            json_text(&oracle_json["oracle"], "code_id")?
        };
        report_line(out, &format!("{case_id}\tpass\t{observed}"))?;
    }
    Ok(())
}

/// Decode a `CNR1` report and verify all 7 plugin-conformance families passed
/// in `MODE` with oracle-matching digests or typed failure codes.
pub(super) fn run_plugin_verify_report(
    arguments: &[OsString],
    report: &mut impl Write,
) -> Result<(), ConformanceError> {
    let [report_path, fixture_root, mode_arg] = arguments else {
        return Err(ConformanceError::StageUsage);
    };
    let mode = parse_mode(mode_arg)?;
    let bytes = fs::read(report_path)?;
    verify_plugin_report_bytes(&bytes, Path::new(fixture_root), mode, report)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::error::Error;

    use pos_reference::evaluator_domain::{
        ClaimLayer, ExecutionMode, RedactionState, ReplayClaim, SafeErrorCode,
    };
    use pos_reference::evaluator_protocol::{
        CaseOutcome, ImplementationIdentity, IndependenceEvidence, RequiredProviderCapability,
        SandboxRequirement,
    };
    use pos_reference::executor_declarations::decode_and_verify;
    use pos_reference::selector_test_support::trust_policy_operator;

    use super::*;
    use crate::packaged_conformance::{Mode, SynchronousMode};

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance")
    }

    fn sample_requirement(sim1: [u8; 32]) -> SandboxRequirement {
        SandboxRequirement {
            lps1_digest: [0x11; 32],
            sim1_digest: sim1,
            required_provider_capability: RequiredProviderCapability {
                capability_id: "read-public-bundle".to_owned(),
                capability_version: 1,
                minimum_strength: 1,
            },
            apt1_digest: [0x22; 32],
            policy_epoch: 4,
        }
    }

    fn sample_report(dir: &Path, mode: ExecutionMode) -> TestResult<ConformanceReport> {
        let mut cases: Vec<CaseOutcome> = FAMILIES
            .iter()
            .map(|name| -> TestResult<CaseOutcome> {
                let oracle_bytes = fs::read(dir.join(format!("oracles/{LAYER}/{name}.json")))?;
                let oracle_json: Value = serde_json::from_slice(&oracle_bytes)?;
                let is_output = oracle_json["oracle"]["kind"].as_str() == Some("canonical-output");
                let actual_digest = is_output.then(|| *blake3::hash(&oracle_bytes).as_bytes());
                let actual_error = (!is_output).then_some(SafeErrorCode::InvalidEncoding);
                Ok(CaseOutcome {
                    case_id: format!("{LAYER}-{name}"),
                    fixture_digest: [0x11; 32],
                    execution_profile_digest: [0x22; 32],
                    mode,
                    claim_layer: ClaimLayer::PluginConformance,
                    outcome: CaseStatus::Pass,
                    first_coordinate: None,
                    expected_digest: actual_digest,
                    actual_digest,
                    expected_error: actual_error,
                    actual_error,
                    replay_claim: ReplayClaim::Exact,
                    redaction_state: RedactionState::Unredacted,
                    provenance_digest: [0x33; 32],
                })
            })
            .collect::<TestResult<Vec<_>>>()?;
        cases.sort_by(|left, right| left.case_id.as_bytes().cmp(right.case_id.as_bytes()));
        let mut report = ConformanceReport {
            report_id: [0x01; 16],
            subject_artifact_digest: [0x40; 32],
            profile_digest: [0x30; 32],
            normative_spec_digest: [0x31; 32],
            execution_profile_digest: [0x22; 32],
            fixture_bundle_digest: [0x20; 32],
            evaluator_source_digest: [0x50; 32],
            evaluator_binary_digest: [0x60; 32],
            evaluator_protocol_digest: [0x70; 32],
            implementation: ImplementationIdentity {
                implementation_id: "pos-plugin-conformance-adapter".to_owned(),
                source_digest: [0x51; 32],
                build_digest: [0x52; 32],
                binary_digest: [0x53; 32],
                public_contract_digest: [0x54; 32],
                organization_id: None,
            },
            independence: IndependenceEvidence {
                technical_independent: true,
                authorship_independent: true,
                organizational_independent: true,
                declaration_digest: [0x80; 32],
                shared_code_audit_digest: [0x90; 32],
                reviewer_ids: vec!["reviewer-one".to_owned()],
            },
            cases,
            replay_claim: ReplayClaim::Exact,
            redaction_state: RedactionState::Unredacted,
            limitations_digest: [0x71; 32],
            evaluator_build_provenance_digest: [0x72; 32],
            report_digest: [0; 32],
        };
        report.report_digest = report.digest()?;
        Ok(report)
    }

    #[test]
    fn stages_with_closure_signs_fed1_and_exports_all_inputs() -> TestResult {
        let dir = fixtures_dir();
        let temp = tempfile::tempdir()?;
        let dummy = temp.path().join("dummy");
        fs::write(&dummy, b"payload")?;
        let export_dir = temp.path().join("exports");
        fs::create_dir(&export_dir)?;
        let exe = std::env::current_exe()?;
        let sim1 = [0x55; 32];
        let args = vec![
            dummy.clone().into_os_string(),
            dummy.clone().into_os_string(),
            OsString::from("desc"),
            dummy.clone().into_os_string(),
            dummy.into_os_string(),
            OsString::from("runtime.ed25519"),
            exe.clone().into_os_string(),
            exe.into_os_string(),
            dir.into_os_string(),
            OsString::from("0"),
            export_dir.clone().into_os_string(),
        ];
        let mut out = Vec::new();
        run_plugin_stage_with(
            &args,
            &b""[..],
            &mut out,
            |provider, limits, corpus, mode| {
                assert_eq!(mode, 0);
                assert_eq!(limits.broker, PLUGIN_ELM1);
                assert_eq!(limits.launch, PLUGIN_ELM1);
                assert_eq!(limits.watchdog_ms, PLUGIN_ELM1[4]);
                assert_eq!(limits.budget, [1; 8]);
                assert_eq!(provider.key_file_name, "runtime.ed25519");
                let mut eval =
                    EvaluationRequest::from_canonical_cbor(&corpus.request).map_err(display_err)?;
                eval.request_id[14..].copy_from_slice(&0_u16.to_be_bytes());
                eval.subject_artifact_digest = sim1;
                eval.sandbox_requirement = Some(sample_requirement(sim1));
                eval.output_capability.capability_digest = eval
                    .expected_output_capability_digest()
                    .map_err(display_err)?;
                eval.request_digest = eval.digest().map_err(display_err)?;
                Ok((
                    (),
                    PathBuf::from("/var/lib/pigloros/sandbox/provider"),
                    eval,
                ))
            },
        )?;
        assert_eq!(
            String::from_utf8(out)?,
            "staged\t/var/lib/pigloros/sandbox/provider\n"
        );
        let tps1 = fs::read(export_dir.join("trust-policy.cbor"))?;
        let fed1 = fs::read(export_dir.join("executors.cbor"))?;
        let verified = decode_and_verify(
            &fed1,
            &trust_policy_operator()?,
            *blake3::hash(&tps1).as_bytes(),
            sim1,
        )?;
        assert_eq!(verified.executors.len(), 1);
        assert_eq!(verified.executors[0].implementation_digest, sim1);
        assert!(!fs::read(export_dir.join("request.cbor"))?.is_empty());
        assert!(!fs::read(export_dir.join("archive.cbor"))?.is_empty());
        assert_eq!(
            fs::read_to_string(export_dir.join("operator-key.hex"))?,
            trust_policy_operator_public_key_hex()
        );
        assert!(export_dir.join("provenance.json").is_file());
        Ok(())
    }

    #[test]
    fn mode_selection_argument_and_json_errors() -> TestResult {
        assert_eq!(
            Mode::select(&[OsString::from("plugin-stage")]),
            Some(Mode::Synchronous(SynchronousMode::PluginStage))
        );
        assert_eq!(
            Mode::select(&[OsString::from("plugin-verify-report")]),
            Some(Mode::Synchronous(SynchronousMode::PluginVerifyReport))
        );
        assert_eq!(parse_mode(&OsString::from("0"))?, 0);
        assert_eq!(parse_mode(&OsString::from("local"))?, 0);
        assert_eq!(parse_mode(&OsString::from("1"))?, 1);
        assert_eq!(parse_mode(&OsString::from("air-gapped"))?, 1);
        assert!(parse_mode(&OsString::from("2")).is_err());
        assert!(SynchronousMode::PluginStage
            .run(&[], &b""[..], &mut Vec::new())
            .is_err());
        assert!(SynchronousMode::PluginVerifyReport
            .run(&[], &b""[..], &mut Vec::new())
            .is_err());

        let obj = serde_json::json!({"n": 1, "s": "ok"});
        assert!(json_text(&obj, "n").is_err());
        assert!(json_u64(&obj, "s").is_err());

        let fixtures = load_plugin_fixtures(&fixtures_dir())?;
        let corpus =
            real_provider_corpus(&fixtures, 4, SubjectAdapterKind::PublicPluginProtocol, 0)?;
        let evaluation = EvaluationRequest::from_canonical_cbor(&corpus.request)?;
        let temp = tempfile::tempdir()?;
        let exe = std::env::current_exe()?;
        assert!(write_plugin_exports(temp.path(), &exe, &corpus, &evaluation, &fixtures).is_err());

        let bad_provider = serde_json::json!({
            "fixture_contracts": {
                "positive": {
                    "deterministic_budget": {
                        "memory_bytes": 1, "cpu_fuel": 1, "host_calls": 1, "event_count": 1,
                        "output_bytes": 1, "storage_bytes": 1, "execution_steps": 1,
                        "simulation_time_ns": 1
                    },
                    "minimum_capability_ids": [123]
                }
            },
            "auxiliary": {"positive": [{"path": "oracles/plugin-conformance/positive.json"}]}
        });
        assert!(load_family(&fixtures_dir(), &bad_provider, "positive").is_err());
        let missing_caps = serde_json::json!({
            "fixture_contracts": {
                "positive": {
                    "deterministic_budget": {
                        "memory_bytes": 1, "cpu_fuel": 1, "host_calls": 1, "event_count": 1,
                        "output_bytes": 1, "storage_bytes": 1, "execution_steps": 1,
                        "simulation_time_ns": 1
                    }
                }
            },
            "auxiliary": {"positive": [{"path": "oracles/plugin-conformance/positive.json"}]}
        });
        assert!(load_family(&fixtures_dir(), &missing_caps, "positive").is_err());
        Ok(())
    }

    #[test]
    fn verifies_cnr1_report_via_file_and_checks_rows() -> TestResult {
        let dir = fixtures_dir();
        let report = sample_report(&dir, ExecutionMode::Local)?;
        let bytes = report.to_canonical_cbor()?;
        let temp = tempfile::tempdir()?;
        let report_path = temp.path().join("report.cbor");
        fs::write(&report_path, &bytes)?;

        let mut out = Vec::new();
        run_plugin_verify_report(
            &[
                report_path.into_os_string(),
                dir.clone().into_os_string(),
                OsString::from("0"),
            ],
            &mut out,
        )?;
        let text = String::from_utf8(out)?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 7);
        let pos_oracle = fs::read(dir.join("oracles/plugin-conformance/positive.json"))?;
        let pos_hex = blake3::hash(&pos_oracle).to_hex().to_string();
        assert_eq!(
            lines[0],
            format!("plugin-conformance-positive\tpass\t{pos_hex}")
        );
        let denied_oracle: Value = serde_json::from_slice(&fs::read(
            dir.join("oracles/plugin-conformance/denied.json"),
        )?)?;
        let denied_code = json_text(&denied_oracle["oracle"], "code_id")?;
        assert_eq!(
            lines[1],
            format!("plugin-conformance-denied\tpass\t{denied_code}")
        );
        Ok(())
    }

    #[test]
    fn rejects_cnr1_report_faults() -> TestResult {
        let dir = fixtures_dir();
        let report = sample_report(&dir, ExecutionMode::Local)?;
        let bytes = report.to_canonical_cbor()?;

        assert!(verify_plugin_report_bytes(b"bad", &dir, 0, &mut Vec::new()).is_err());
        assert!(verify_plugin_report_bytes(&bytes, &dir, 1, &mut Vec::new()).is_err());

        let mut failed = report.clone();
        if let Some(pos) = failed
            .cases
            .iter_mut()
            .find(|c| c.case_id == "plugin-conformance-positive")
        {
            pos.outcome = CaseStatus::Fail;
            pos.actual_digest = Some([0x99; 32]);
        }
        failed.report_digest = failed.digest()?;
        assert!(
            verify_plugin_report_bytes(&failed.to_canonical_cbor()?, &dir, 0, &mut Vec::new())
                .is_err()
        );

        let mut bad_digest = report.clone();
        if let Some(pos) = bad_digest
            .cases
            .iter_mut()
            .find(|c| c.case_id == "plugin-conformance-positive")
        {
            pos.expected_digest = Some([0x99; 32]);
            pos.actual_digest = Some([0x99; 32]);
        }
        bad_digest.report_digest = bad_digest.digest()?;
        assert!(verify_plugin_report_bytes(
            &bad_digest.to_canonical_cbor()?,
            &dir,
            0,
            &mut Vec::new()
        )
        .is_err());

        let mut unexpected_digest = report.clone();
        if let Some(denied) = unexpected_digest
            .cases
            .iter_mut()
            .find(|c| c.case_id == "plugin-conformance-denied")
        {
            denied.expected_digest = Some([0x99; 32]);
            denied.actual_digest = Some([0x99; 32]);
            denied.expected_error = None;
            denied.actual_error = None;
        }
        unexpected_digest.report_digest = unexpected_digest.digest()?;
        assert!(verify_plugin_report_bytes(
            &unexpected_digest.to_canonical_cbor()?,
            &dir,
            0,
            &mut Vec::new()
        )
        .is_err());

        let mut wrong_id = report.clone();
        wrong_id.cases[0].case_id = "plugin-conformance-aaother".to_owned();
        wrong_id.report_digest = wrong_id.digest()?;
        assert!(verify_plugin_report_bytes(
            &wrong_id.to_canonical_cbor()?,
            &dir,
            0,
            &mut Vec::new()
        )
        .is_err());

        let mut truncated = report.clone();
        truncated.cases.pop();
        truncated.report_digest = truncated.digest()?;
        assert!(verify_plugin_report_bytes(
            &truncated.to_canonical_cbor()?,
            &dir,
            0,
            &mut Vec::new()
        )
        .is_err());

        let mut extra = report;
        let mut extra_case = extra.cases[0].clone();
        extra_case.case_id = "plugin-conformance-zextra".to_owned();
        extra.cases.push(extra_case);
        extra.report_digest = extra.digest()?;
        assert!(
            verify_plugin_report_bytes(&extra.to_canonical_cbor()?, &dir, 0, &mut Vec::new())
                .is_err()
        );
        Ok(())
    }
}
