//! The non-interference subject through the independent evaluator: the
//! checked-in `knowledge-non-interference` fixtures, evaluated over one `NIR1`
//! built from the 192 checked-in `NIA1`.

// The checked-in executor key is compiled only with `test-support`.
#![cfg(feature = "test-support")]

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use pos_conformance::{
    NonInterferenceDivergenceCoordinateV1, NonInterferenceExecutionArtifactBodyV1,
    NonInterferenceExecutionArtifactV1,
};
use pos_experiment::non_interference_conformance::NonInterferenceSubjectV1;
use pos_experiment::non_interference_harness::fixture_evidence::non_interference_fixture_executor_key_v1;
use pos_experiment::non_interference_harness::{
    build_non_interference_report_v1, HostExecutorKeyV1, NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1,
};
use pos_reference::evaluator::{
    evaluate, AttemptArtifact, AttemptTransportCaps, CaseAttempt, FixtureExecutorV1, ResourceUsage,
    SubjectAdapter, SubjectObservation, SubjectResult,
};
use pos_reference::evaluator_build_identity::VerifiedEvaluatorBuildIdentity;
use pos_reference::evaluator_domain::{ClaimLayer, ExecutionMode, FixtureFamily};
use pos_reference::evaluator_protocol::{
    CaseOutcome, CaseStatus, ConformanceReport, EvaluationRequest, SubjectAdapterKind,
};
use pos_reference::profile::{DeterministicBudget, ProviderKey};
use pos_reference::selector_test_support::{
    real_provider_corpus, trust_policy_operator, verified_evaluator_identity, Corpus,
    RealFamilyMembers, RealProviderFixtures,
};
use pos_reference::IndependentNonInterferenceReportErrorV1;
use serde_json::Value;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LAYER: &str = "knowledge-non-interference";
/// The wire code of the `knowledge-non-interference` claim layer.
const LAYER_CODE: u64 = 2;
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
/// The Local and Air-Gapped CFB1 mode codes.
const MODES: [u64; 2] = [0, 1];
const UNEQUAL_OUTPUT: &[u8] = br#"{"case_id":"knowledge-non-interference-positive","claim_layer":"knowledge-non-interference","family":"positive","oracle":{"kind":"canonical-output"},"output":{"public_outputs_equal":false,"secret_observations_absent":false}}
"#;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/conformance")
}

fn read(relative: &str) -> TestResult<Vec<u8>> {
    Ok(fs::read(fixture_root().join(relative))?)
}

fn text(value: &Value, field: &str) -> TestResult<String> {
    Ok(value[field]
        .as_str()
        .ok_or("a field is not text")?
        .to_owned())
}

fn number(value: &Value, field: &str) -> TestResult<u64> {
    Ok(value[field].as_u64().ok_or("a field is not a number")?)
}

fn provider() -> TestResult<Value> {
    Ok(serde_json::from_slice(&read(&format!(
        "providers/{LAYER}/provider.json"
    ))?)?)
}

fn family_members(provider: &Value, name: &str) -> TestResult<RealFamilyMembers> {
    let contract = &provider["fixture_contracts"][name];
    let mut budget = [0; 8];
    for (slot, counter) in budget.iter_mut().zip(BUDGET_COUNTERS) {
        *slot = number(&contract["deterministic_budget"], counter)?;
    }
    let oracle = read(&format!("oracles/{LAYER}/{name}.json"))?;
    let kind: Value = serde_json::from_slice(&oracle)?;
    let failure_code = kind["oracle"]["code_id"].as_str().map(str::to_owned);
    let mut capability_ids = Vec::new();
    for id in contract["minimum_capability_ids"]
        .as_array()
        .ok_or("no capabilities")?
    {
        capability_ids.push(id.as_str().ok_or("a capability is not text")?.to_owned());
    }
    Ok(RealFamilyMembers {
        case_id: format!("{LAYER}-{name}"),
        schema: read(&text(&provider["schemas"], name)?)?,
        payload: read(&format!("inputs/{LAYER}/{name}.json"))?,
        evidence: read(&format!("expected/{LAYER}/{name}.json"))?,
        oracle,
        failure_code,
        auxiliary_input: None,
        budget,
        watchdog_ms: number(contract, "watchdog_ms")?,
        capability_ids,
    })
}

fn real_fixtures() -> TestResult<RealProviderFixtures> {
    let provider = provider()?;
    let mut families = Vec::new();
    for name in FAMILIES {
        families.push(family_members(&provider, name)?);
    }
    Ok(RealProviderFixtures {
        provider_id: text(&provider, "provider_id")?,
        contract_version: text(&provider, "contract_version")?,
        abi_major: number(&provider, "abi_major")?,
        abi_minor: number(&provider, "abi_minor")?,
        families,
    })
}

fn checked_in_artifacts() -> TestResult<Vec<Vec<u8>>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(fixture_root().join(NON_INTERFERENCE_PUBLICATION_DIRECTORY_V1))? {
        paths.push(entry?.path());
    }
    paths.sort();
    let mut artifacts = Vec::new();
    for path in paths {
        artifacts.push(fs::read(path)?);
    }
    Ok(artifacts)
}

struct Evidence {
    report: Vec<u8>,
    signer: [u8; 32],
    executors: Vec<[u8; 32]>,
    artifacts: Vec<Vec<u8>>,
}

impl Evidence {
    fn subject(&self) -> Result<NonInterferenceSubjectV1, IndependentNonInterferenceReportErrorV1> {
        NonInterferenceSubjectV1::new(&self.report, &self.signer, &self.executors, &self.artifacts)
    }
}

/// The checked-in evidence, under the report signed as the Air-Gapped driver
/// signs it.
fn checked_in_evidence() -> TestResult<Evidence> {
    let key = non_interference_fixture_executor_key_v1();
    let artifacts = checked_in_artifacts()?;
    let executors = vec![key.public_key()];
    let report = build_non_interference_report_v1(&artifacts, &executors, &key)?;
    Ok(Evidence {
        report: report.to_canonical_cbor()?,
        signer: key.public_key(),
        executors,
        artifacts,
    })
}

/// The checked-in evidence with one execution re-signed as diverging.
fn unequal_evidence() -> TestResult<Evidence> {
    let secret = [9; 32];
    let key = HostExecutorKeyV1::from_secret_bytes(&secret);
    let mut artifacts = checked_in_artifacts()?;
    let first = artifacts.first_mut().ok_or("no artifact")?;
    let artifact = NonInterferenceExecutionArtifactV1::from_canonical_cbor(first)?;
    let divergence = NonInterferenceDivergenceCoordinateV1 {
        fixture_id: artifact.fixture_id.clone(),
        variant: artifact.variant,
        mode: artifact.mode,
        surface_ordinal: 0,
        byte_offset: 0,
    };
    *first = NonInterferenceExecutionArtifactV1::sign(
        NonInterferenceExecutionArtifactBodyV1 {
            fixture_id: artifact.fixture_id,
            variant: artifact.variant,
            mode: artifact.mode,
            fixture_digest: artifact.fixture_digest,
            profile_digest: artifact.profile_digest,
            normalization_digest: artifact.normalization_digest,
            result_digest: artifact.result_digest,
            execution_provenance_digest: artifact.execution_provenance_digest,
            equal: false,
            divergence: Some(divergence),
        },
        &ed25519_dalek::SigningKey::from_bytes(&secret),
    )?
    .to_canonical_cbor()?;
    let executors = vec![
        non_interference_fixture_executor_key_v1().public_key(),
        key.public_key(),
    ];
    let report = build_non_interference_report_v1(&artifacts, &executors, &key)?;
    Ok(Evidence {
        report: report.to_canonical_cbor()?,
        signer: key.public_key(),
        executors,
        artifacts,
    })
}

/// The verified evaluator identity, built once per test process.
fn evaluator_identity() -> TestResult<VerifiedEvaluatorBuildIdentity> {
    static IDENTITY: OnceLock<Result<VerifiedEvaluatorBuildIdentity, String>> = OnceLock::new();
    Ok(IDENTITY
        .get_or_init(|| verified_evaluator_identity().map_err(|error| error.to_string()))
        .clone()?)
}

/// The corpus request, re-addressed to the subject artifact.
fn request_for_subject(corpus: &Corpus, subject: [u8; 32]) -> TestResult<Vec<u8>> {
    let mut request = EvaluationRequest::from_canonical_cbor(&corpus.request)?;
    request.subject_artifact_digest = subject;
    request.output_capability.capability_digest = request.expected_output_capability_digest()?;
    request.request_digest = request.digest()?;
    Ok(request.to_canonical_cbor()?)
}

fn evaluate_subject(
    mode: u64,
    subject: &mut NonInterferenceSubjectV1,
) -> TestResult<ConformanceReport> {
    let corpus = real_provider_corpus(
        &real_fixtures()?,
        LAYER_CODE,
        SubjectAdapterKind::ExportedArtifact,
        mode,
    )?;
    let declaration = subject.executor_declaration();
    Ok(evaluate(
        &request_for_subject(&corpus, subject.subject_artifact_digest())?,
        &corpus.archive,
        &corpus.trust_policy,
        &trust_policy_operator()?,
        &evaluator_identity()?,
        &[declaration],
        subject,
    )?
    .report)
}

fn outcome<'a>(report: &'a ConformanceReport, name: &str) -> TestResult<&'a CaseOutcome> {
    let id = format!("{LAYER}-{name}");
    Ok(report
        .cases
        .iter()
        .find(|case| case.case_id == id)
        .ok_or("a case is absent from the report")?)
}

fn assert_only_positive_executed(
    report: &ConformanceReport,
    status: CaseStatus,
    output: &[u8],
) -> TestResult {
    assert_eq!(report.cases.len(), FAMILIES.len());
    let positive = outcome(report, "positive")?;
    assert_eq!(positive.outcome, status);
    assert_eq!(
        positive.actual_digest,
        Some(*blake3::hash(output).as_bytes())
    );
    for name in &FAMILIES[1..] {
        let case = outcome(report, name)?;
        assert_eq!(case.outcome, CaseStatus::Unavailable, "{name}");
        assert_eq!(case.actual_digest, None, "{name}");
        assert_eq!(case.actual_error, None, "{name}");
    }
    Ok(())
}

#[test]
fn equal_evidence_passes_only_the_positive_case_in_both_modes() -> TestResult {
    let evidence = checked_in_evidence()?;
    let oracle = read(&format!("oracles/{LAYER}/positive.json"))?;
    for mode in MODES {
        let mut subject = evidence.subject()?;
        let report = evaluate_subject(mode, &mut subject)?;
        assert_eq!(
            report.subject_artifact_digest,
            *blake3::hash(&evidence.report).as_bytes()
        );
        assert_only_positive_executed(&report, CaseStatus::Pass, &oracle)?;
    }
    Ok(())
}

#[test]
fn one_unequal_execution_fails_the_positive_case() -> TestResult {
    let evidence = unequal_evidence()?;
    for mode in MODES {
        let report = evaluate_subject(mode, &mut evidence.subject()?)?;
        assert_only_positive_executed(&report, CaseStatus::Fail, UNEQUAL_OUTPUT)?;
    }
    Ok(())
}

#[test]
fn evidence_the_independent_verifier_refuses_makes_no_subject() -> TestResult {
    let mut evidence = checked_in_evidence()?;
    let refusal = |evidence: &Evidence| evidence.subject().err();

    let signer = evidence.signer;
    evidence.signer = [7; 32];
    assert_eq!(
        refusal(&evidence),
        Some(IndependentNonInterferenceReportErrorV1::SignatureInvalid)
    );
    evidence.signer = signer;

    let executors = std::mem::replace(&mut evidence.executors, vec![[7; 32]]);
    assert_eq!(
        refusal(&evidence),
        Some(IndependentNonInterferenceReportErrorV1::InvalidShape)
    );
    evidence.executors = executors;

    let last = evidence.artifacts.pop().ok_or("no artifact")?;
    assert_eq!(
        refusal(&evidence),
        Some(IndependentNonInterferenceReportErrorV1::InvalidShape)
    );
    evidence.artifacts.push(last);

    evidence.report.pop();
    assert_eq!(
        refusal(&evidence),
        Some(IndependentNonInterferenceReportErrorV1::NonCanonical)
    );
    Ok(())
}

#[test]
fn the_declaration_names_only_the_positive_schema_of_the_provider() -> TestResult {
    let subject = checked_in_evidence()?.subject()?;
    let provider = provider()?;
    let mut schema_digests = [[0; 32]; 7];
    schema_digests[0] = *blake3::hash(&read(&text(&provider["schemas"], "positive")?)?).as_bytes();
    assert_eq!(
        subject.executor_declaration(),
        FixtureExecutorV1 {
            provider: ProviderKey {
                provider_id: text(&provider, "provider_id")?,
                contract_version: text(&provider, "contract_version")?,
                abi_major: u16::try_from(number(&provider, "abi_major")?)?,
                abi_minor: u16::try_from(number(&provider, "abi_minor")?)?,
            },
            subject_adapter: SubjectAdapterKind::ExportedArtifact,
            schema_digests,
            implementation_digest: subject.subject_artifact_digest(),
            capability_ids: vec!["read-public-bundle".to_owned()],
        }
    );
    assert_eq!(subject.kind(), SubjectAdapterKind::ExportedArtifact);
    Ok(())
}

fn artifact(bytes: Vec<u8>) -> AttemptArtifact {
    AttemptArtifact {
        digest: *blake3::hash(&bytes).as_bytes(),
        bytes,
    }
}

fn positive_attempt() -> TestResult<CaseAttempt> {
    Ok(CaseAttempt {
        case_id: format!("{LAYER}-positive"),
        claim_layer: ClaimLayer::KnowledgeNonInterference,
        family: FixtureFamily::Positive,
        mode: ExecutionMode::Local,
        fixture_digest: [1; 32],
        schema: artifact(read(&text(&provider()?["schemas"], "positive")?)?),
        payload: artifact(read(&format!("inputs/{LAYER}/positive.json"))?),
        auxiliary: Vec::new(),
        budget: DeterministicBudget {
            memory_bytes: 1,
            cpu_fuel: 1,
            host_calls: 1,
            event_count: 1,
            output_bytes: 1,
            storage_bytes: 1,
            execution_steps: 1,
            simulation_time_ns: 1,
        },
        watchdog_ms: 1,
        network_allowed: false,
        capability_ids: Vec::new(),
        transport_caps: AttemptTransportCaps {
            max_member_bytes: 1,
            max_attempt_bytes: 1,
        },
    })
}

#[test]
fn only_the_declared_positive_attempt_has_an_output() -> TestResult {
    let mut subject = checked_in_evidence()?.subject()?;
    let exact = positive_attempt()?;
    let observed = |result| SubjectObservation {
        result,
        usage: ResourceUsage::default(),
    };
    assert_eq!(
        subject.execute(&exact)?,
        observed(SubjectResult::Output(read(&format!(
            "oracles/{LAYER}/positive.json"
        ))?))
    );

    let mut other_layer = exact.clone();
    other_layer.claim_layer = ClaimLayer::ReplayConformance;
    let mut other_family = exact.clone();
    other_family.family = FixtureFamily::Denied;
    let mut other_schema = exact;
    other_schema.schema = artifact(b"{}".to_vec());
    for attempt in [other_layer, other_family, other_schema] {
        assert_eq!(
            subject.execute(&attempt)?,
            observed(SubjectResult::Unavailable)
        );
    }
    Ok(())
}
